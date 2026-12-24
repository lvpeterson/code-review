"""Go framework and middleware catalog, loaded from ``data/go_tables.json``.

The JSON is shared with the go-ir helper and the tree-sitter front end; this
module is the Python reader.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

TABLES_PATH = Path(__file__).parent / "data" / "go_tables.json"


_TOKEN_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")


def _tokens(name: str) -> list[str]:
    return [t.lower() for t in _TOKEN_RE.findall(name)]


def _matches(import_path: str, prefix: str) -> bool:
    """True if import_path is prefix or a deeper/versioned path under it."""
    return import_path == prefix or import_path.startswith(prefix + "/")


def is_version_element(element: str) -> bool:
    """True for a Go module major-version path element: v2, v3, ... v10 (never v0, v1 or v01)."""
    digits = element[1:]
    return (element[:1] == "v" and digits.isascii() and digits.isdigit()
            and digits[0] != "0" and element != "v1")


def pkg_candidates(import_path: str) -> list[str]:
    """The import path itself, then the same path with one /vN element removed (each in turn).

    A catalog row written without a version matches every major version of its package,
    including a version that comes before a subpackage (``mongo-driver/v2/mongo``).
    Paths without a /vN element (``gopkg.in/yaml.v2``) match only themselves; there is no
    plain prefix matching.
    """
    parts = import_path.split("/")
    out = [import_path]
    for i in range(1, len(parts)):
        if is_version_element(parts[i]):
            cand = "/".join(parts[:i] + parts[i + 1:])
            if cand not in out:
                out.append(cand)
    return out


def _candidate_majors(import_path: str) -> list[tuple[str, int]]:
    """``pkg_candidates`` with the major version each candidate stands for.

    The path itself carries its own major (the first /vN element, else 1); a candidate made by removing
    /vN stands for major N. A row's ``min_major`` and ``max_major`` are compared with this number.
    """
    parts = import_path.split("/")
    own = next((int(p[1:]) for p in parts[1:] if is_version_element(p)), 1)
    out = [(import_path, own)]
    for i in range(1, len(parts)):
        if is_version_element(parts[i]):
            cand = "/".join(parts[:i] + parts[i + 1:])
            if all(cand != c for c, _ in out):
                out.append((cand, int(parts[i][1:])))
    return out


TAINT_SECTIONS = ("sources", "sinks", "conversions", "sanitizers", "propagators", "identity", "data_access",
                  "persist", "serializers")


def _taint_rows(taint: dict, section: str) -> list[dict]:
    if section not in TAINT_SECTIONS:
        raise KeyError(section)
    return taint["data_access"]["matchers"] if section == "data_access" else taint[section]


def _check_version_range(section: str, row: dict) -> None:
    """Reject a ``min_major`` or ``max_major`` that is not an integer >= 1, or a ``min_major`` above ``max_major``."""
    for limit in ("min_major", "max_major"):
        v = row.get(limit)
        if v is not None and (isinstance(v, bool) or not isinstance(v, int) or v < 1):
            raise ValueError("%s row %s %s.%s: %s must be an integer >= 1, got %r"
                             % (section, row.get("pkg"), row.get("recv"), row.get("name"), limit, v))
    lo, hi = row.get("min_major"), row.get("max_major")
    if lo is not None and hi is not None and lo > hi:
        raise ValueError("%s row %s %s.%s: min_major %d is above max_major %d"
                         % (section, row.get("pkg"), row.get("recv"), row.get("name"), lo, hi))


def _in_version_range(row: dict, major: int) -> bool:
    """A row matches when ``min_major <= major <= max_major``; either limit may be absent."""
    lo, hi = row.get("min_major"), row.get("max_major")
    return (lo is None or lo <= major) and (hi is None or major <= hi)


def _build_taint_index(taint: dict) -> dict:
    """section -> import path -> {(recv, name): [rows in file order]}. Raises ValueError for a bad version range."""
    index: dict = {}
    for section in TAINT_SECTIONS:
        by_pkg: dict = {}
        for row in _taint_rows(taint, section):
            _check_version_range(section, row)
            by_pkg.setdefault(row["pkg"], {}).setdefault((row["recv"], row["name"]), []).append(row)
        index[section] = by_pkg
    return index


@dataclass(frozen=True)
class Tables:
    frameworks: dict[str, dict]
    middleware_catalog: list[dict]
    benign_middleware: list[dict]
    auth_names: frozenset[str]
    auth_stems: frozenset[str]
    weak_stems: frozenset[str]
    weak_context: frozenset[str]
    taint: dict = field(default_factory=dict)
    watch: dict = field(default_factory=lambda: {"calls": [], "types": [], "secret_names": []})
    auth_lookups: list = field(default_factory=list)
    _taint_index: dict = field(default_factory=dict, repr=False, compare=False)

    def catalog_entry(self, import_path: str | None, symbol: str | None) -> dict | None:
        """Best catalog entry (longest import-path prefix wins), or None.

        Benign entries come back as ``{"behaviour": "benign", ...}``.
        """
        if not import_path or not symbol:
            return None
        best: dict | None = None
        for entry in self.middleware_catalog:
            if entry["symbol"] == symbol and _matches(import_path, entry["import_path"]):
                if best is None or len(entry["import_path"]) > len(best["import_path"]):
                    best = entry
        if best is not None:
            return best
        for entry in self.benign_middleware:
            if entry["symbol"] == symbol and _matches(import_path, entry["import_path"]):
                return {"import_path": entry["import_path"], "symbol": symbol, "behaviour": "benign",
                        "note": None, "delegates_to_arg": None, "caveat": None}
        return None

    def catalog_behaviour(self, import_path: str | None, symbol: str | None) -> str | None:
        entry = self.catalog_entry(import_path, symbol)
        return entry["behaviour"] if entry else None

    def looks_like_auth(self, name: str) -> bool:
        if not name:
            return False
        if name in self.auth_names:
            return True
        toks = _tokens(name)
        joined = {a + b for a, b in zip(toks, toks[1:])}
        words = set(toks) | joined
        if words & self.auth_stems:
            return True
        return bool(words & self.weak_stems) and bool(set(toks) & self.weak_context)

    def taint_match(self, section: str, pkg: str | None, recv: str | None, name: str) -> dict | None:
        """The first catalog row for an API, or None (see ``taint_match_all`` for the rest).

        ``recv`` is the type that declares the method, without ``*``; None for a function.
        Rows on the exact import path win over version-less rows; within one path an exact
        name wins over the ``*`` rows of a package-wide propagator. A call whose package is
        unknown (``pkg`` None or empty) matches nothing: use ``taint_match_by_name``.
        Raises KeyError for an unknown section.
        """
        rows = self.taint_match_all(section, pkg, recv, name)
        return rows[0] if rows else None

    def taint_match_all(self, section: str, pkg: str | None, recv: str | None, name: str) -> list[dict]:
        """Every row of the best-matching tier, in file order.

        Only sinks (one row per class and condition) and identity (one row per ``yields``) may list
        one API several times, and any section may list it again for a different version range
        (ranges of one key never overlap). A row with
        ``max_major`` N is skipped for a path of a later major version, a row with ``min_major`` N for
        an earlier one (an unversioned path is major 1), and the lookup falls through to the next
        name tier and the next candidate path.
        """
        if section not in TAINT_SECTIONS:
            raise KeyError(section)
        if not pkg:
            return []
        recv = recv or None
        by_pkg = self._taint_index[section]
        for path, major in _candidate_majors(pkg):
            rows = by_pkg.get(path)
            if rows is None:
                continue
            for key in ((recv, name), (recv, "*"), ("*", "*")):
                hit = [r for r in rows.get(key, ()) if _in_version_range(r, major)]
                if hit:
                    return hit
        return []

    def taint_match_by_name(self, section: str, recv: str | None, name: str) -> list[dict]:
        """Every row whose type and name equal the arguments, in any package (``*`` rows excluded).

        For calls whose package did not resolve: the caller reports the result as a name-only match.
        """
        recv = recv or None
        return [r for r in _taint_rows(self.taint, section)
                if r["recv"] == recv and r["name"] == name]

    def auth_lookup(self, pkg: str | None, recv: str | None, name: str) -> bool:
        """True for a token parse or session lookup: an identity row with ``verified_by``, or a row of
        ``auth_lookups`` (GO-ERR-004). ``recv`` is the declaring type without ``*``, None for a function."""
        if not pkg:
            return False
        recv = recv or None
        if any(r.get("verified_by") for r in self.taint_match_all("identity", pkg, recv, name)):
            return True
        cands = pkg_candidates(pkg)
        return any(r["name"] == name and (r["recv"] or None) == recv and r["pkg"] in cands
                   for r in self.auth_lookups)

    def watch_call(self, pkg: str | None, recv: str | None, name: str) -> dict | None:
        """The ``watch.calls`` row for an API, or None. A row's ``pkg`` matches every major version."""
        if not pkg:
            return None
        recv = recv or None
        cands = pkg_candidates(pkg)
        for row in self.watch["calls"]:
            if row["name"] == name and (row["recv"] or None) == recv and row["pkg"] in cands:
                return row
        return None

    def watch_type(self, pkg: str | None, name: str) -> dict | None:
        """The ``watch.types`` row for a named type, or None."""
        if not pkg:
            return None
        cands = pkg_candidates(pkg)
        for row in self.watch["types"]:
            if row["name"] == name and row["pkg"] in cands:
                return row
        return None

    def is_secret_name(self, name: str) -> bool:
        """True when a name token, or two adjacent tokens joined, equals a ``watch.secret_names`` entry.

        ``API_KEY`` gives ``api``, ``key`` and ``apikey``; ``passwordless`` is one token and matches nothing.
        """
        if not name:
            return False
        toks = _tokens(name)
        words = set(toks) | {a + b for a, b in zip(toks, toks[1:])}
        return any("".join(_tokens(e)) in words for e in self.watch["secret_names"])

    def framework_for_import(self, import_path: str) -> str | None:
        best: tuple[int, str] | None = None
        for fw, spec in self.frameworks.items():
            for prefix in spec["import_paths"]:
                if _matches(import_path, prefix) and (best is None or len(prefix) > best[0]):
                    best = (len(prefix), fw)
        return best[1] if best else None


@lru_cache(maxsize=1)
def load_tables() -> Tables:
    data = json.loads(TABLES_PATH.read_text(encoding="utf-8"))
    vocab = data["auth_name_vocabulary"]
    return Tables(
        frameworks=data["frameworks"],
        middleware_catalog=data["middleware_catalog"],
        benign_middleware=data["benign_middleware"],
        auth_names=frozenset(vocab["names"]),
        auth_stems=frozenset(vocab["stems"]),
        weak_stems=frozenset(vocab["weak_stems"]),
        weak_context=frozenset(vocab["weak_context"]),
        taint=data["taint"],
        watch=data["watch"],
        auth_lookups=data["auth_lookups"],
        _taint_index=_build_taint_index(data["taint"]),
    )
