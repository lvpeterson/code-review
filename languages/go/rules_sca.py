"""Supply chain rules for Go: GO-SCA-001..004 (and GO-SCA-005 through ``buildfiles``).

Text only. The module inventory comes from ``gomod.read_modules``; the advisory and end-of-support table is bundled
(``data/go_advisories.json``), dated, and never updated at scan time. Nothing here uses the Go helper, so a finding is
the same in a degraded run, and none of it runs or follows a scanned file.

Confidence: definite when the file settles which version is built (a vendored version of a module that is not
replaced, or a ``require`` in a module with ``go`` 1.17 or later that is not in a workspace and not replaced). When the
version that is really built is uncertain the finding is REVIEW, with the reason. Inputs are untrusted: regexes are
linear, a Dockerfile over 1 MB is skipped with a note, and no exception leaves ``check_project`` or ``notes``.
"""
from __future__ import annotations

import functools
import json
import posixpath
import re
from datetime import date
from pathlib import Path

from core.fsutil import walk
from core.models import Finding
from languages.go import buildfiles, gomod
from languages.go.model import GoModel

REVIEW = "REVIEW"
TABLE_PATH = Path(__file__).parent / "data" / "go_advisories.json"
MAX_BYTES = 1024 * 1024
_GO_NEW_ENOUGH = (1, 17)
_SEVERITY = {"critical": "high", "high": "high", "moderate": "medium", "medium": "medium", "low": "low"}
_RANK = {"low": 0, "medium": 1, "high": 2}
_SENSITIVE_PREFIXES = ("golang.org/x/", "google.golang.org/", "github.com/gin-gonic/")
_MISSING_SUMS_LISTED = 5


def _today() -> date:
    return date.today()


# -- versions ----------------------------------------------------------------------------------------------------------
_SEMVER = re.compile(r"v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.\-]+))?(?:\+[0-9A-Za-z.\-]+)?", re.ASCII)
_MAX_DIGITS = 12      # a longer number is not a version: int() of a hostile 5000-digit string raises
_OP = re.compile(r"(<=|>=|==|<|>|=)?(.+)")


def _parse(s: str, loose: bool = False):
    """(major, minor, patch, prerelease identifiers) or None. Build metadata (+incompatible) is ignored. A pseudo
    version is a prerelease of the version it follows, so it compares correctly."""
    m = _SEMVER.fullmatch(s.strip()) if isinstance(s, str) else None
    if not m:
        return None
    major, minor, patch, pre = m.groups()
    if not loose and (minor is None or patch is None):
        return None
    if any(g is not None and len(g) > _MAX_DIGITS for g in (major, minor, patch)):
        return None
    return (int(major), int(minor or 0), int(patch or 0), tuple(pre.split(".")) if pre else ())


def _num_key(x: str) -> tuple[int, str]:
    x = x.lstrip("0")
    return len(x), x          # numeric order of an all-digit string, without int()


def _cmp_pre(a: tuple, b: tuple) -> int:
    if not a and not b:
        return 0
    if not a:
        return 1          # a release is above its prereleases
    if not b:
        return -1
    for x, y in zip(a, b):
        xn, yn = x.isdigit(), y.isdigit()
        if xn and yn:
            kx, ky = _num_key(x), _num_key(y)
            if kx != ky:
                return -1 if kx < ky else 1
        elif xn != yn:
            return -1 if xn else 1     # a numeric identifier is below an alphanumeric one
        elif x != y:
            return -1 if x < y else 1
    return (len(a) > len(b)) - (len(a) < len(b))


def _cmp(a, b) -> int:
    if a[:3] != b[:3]:
        return -1 if a[:3] < b[:3] else 1
    return _cmp_pre(a[3], b[3])


def parse_range(range_: str):
    """list of alternatives, each a list of (operator, version); None when the range does not parse."""
    if not isinstance(range_, str) or not range_.strip():
        return None
    text = re.sub(r"(<=|>=|==|<|>|=)\s+", r"\1", range_)
    alts = []
    for part in text.split("||"):
        toks = part.split()
        if not toks:
            return None
        comps = []
        for t in toks:
            if t == "*":
                continue
            m = _OP.fullmatch(t)
            v = _parse(m.group(2), loose=True) if m else None
            if v is None:
                return None
            comps.append(((m.group(1) or "=").replace("==", "="), v))
        alts.append(comps)
    return alts


def version_in(range_: str, version: str) -> bool | None:
    """True when ``version`` is in ``range_``; None when the version (or the range) does not parse."""
    v = _parse(version)
    alts = parse_range(range_)
    if v is None or alts is None:
        return None
    for comps in alts:
        ok = True
        for op, bound in comps:
            c = _cmp(v, bound)
            ok = ok and {"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0, "=": c == 0}[op]
            if not ok:
                break
        if ok:
            return True
    return False


_GOVER = re.compile(r"(\d{1,4})\.(\d{1,4})(?:\.(\d{1,4}))?((?:alpha|beta|rc)\d{0,6})?", re.ASCII)
_PRE_RANK = {"alpha": 0, "beta": 1, "rc": 2}


def _go_split(s: str):
    """(match, rest) for a Go version at the start of s, or None."""
    m = _GOVER.match(s.strip()) if isinstance(s, str) else None
    return (m, s.strip()[m.end():]) if m else None


def go_version_key(s: str):
    """Sort key for a Go version, in the order the go command uses: 1.9 < 1.10, 1.21 < 1.21rc1 < 1.21.0. None when it
    does not parse."""
    sp = _go_split(s)
    if sp is None or sp[1]:
        return None
    major, minor, patch, pre = sp[0].groups()
    if pre:
        word = re.match(r"[a-z]+", pre).group(0)
        num = int(pre[len(word):] or 0)
        return (int(major), int(minor), -1, _PRE_RANK[word], num)
    if patch is None:
        return (int(major), int(minor), -2, 0, 0)
    return (int(major), int(minor), int(patch), 0, 0)


def _family(s: str):
    """(major, minor) of a Go version, tolerating a tag suffix ("-alpine"); None when it has no minor part."""
    sp = _go_split(s)
    if sp is None or (sp[1] and not sp[1].startswith("-")):
        return None
    return int(sp[0].group(1)), int(sp[0].group(2))


# -- the table ---------------------------------------------------------------------------------------------------------
def _row_ok(r, keys) -> bool:
    return isinstance(r, dict) and all(isinstance(r.get(k), str) and r.get(k, "").strip() for k in keys)


def load_table(path: Path | None = None) -> tuple[dict | None, list[str]]:
    """The bundled table as {"as_of", "modules": {path: [rows]}, "unmaintained": {path: row}, "go": {family: eol}} and
    notes. None when the file cannot be used at all."""
    path = Path(path or TABLE_PATH)
    notes: list[str] = []
    try:
        if path.stat().st_size > 8 * MAX_BYTES:
            raise ValueError("file too large")
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict):
            raise ValueError("not an object")
    except (OSError, ValueError, RecursionError) as ex:
        return None, [f"Go advisory table could not be read ({type(ex).__name__}); no module was checked for GO-SCA-001 or GO-SCA-002"]
    as_of = data.get("as_of")
    try:
        date.fromisoformat(as_of)
    except (TypeError, ValueError):
        as_of = None
        notes.append("Go advisory table has no valid as_of date")
    modules: dict[str, list[dict]] = {}
    skipped = 0
    for r in data.get("modules") if isinstance(data.get("modules"), list) else []:
        if (_row_ok(r, ("module", "advisory", "affected", "url", "severity")) and parse_range(r["affected"]) is not None
                and (not r.get("fixed") or _parse(r["fixed"], loose=True) is not None)):
            modules.setdefault(r["module"], []).append(r)
        else:
            skipped += 1
    unmaintained: dict[str, dict] = {}
    for r in data.get("unmaintained") if isinstance(data.get("unmaintained"), list) else []:
        if _row_ok(r, ("module", "url")):
            unmaintained[r["module"]] = r
        else:
            skipped += 1
    go: dict[tuple[int, int], date | None] = {}
    for r in data.get("go_releases") if isinstance(data.get("go_releases"), list) else []:
        fam = _family(r.get("version")) if isinstance(r, dict) else None
        eol = None
        try:
            if isinstance(r, dict) and r.get("eol"):
                eol = date.fromisoformat(r["eol"])
        except (TypeError, ValueError):
            fam = None
        if fam is None:
            skipped += 1
        else:
            go[fam] = eol
    if skipped:
        notes.append(f"Go advisory table: {skipped} row(s) could not be read and were skipped")
    return {"as_of": as_of, "modules": modules, "unmaintained": unmaintained, "go": go}, notes


# -- inventory ---------------------------------------------------------------------------------------------------------
def modules(model: GoModel) -> tuple[list[gomod.GoModule], list[str]]:
    """The module inventory of the scan, read once per model: (modules, notes)."""
    got = model.cache.get("go_modules")
    if got is None:
        got = gomod.read_modules(model.root)
        model.cache["go_modules"] = got
    return got


def _go_at_least(m: gomod.GoModule, want: tuple[int, int]) -> bool:
    fam = _family(m.go[0]) if m.go else None
    return fam is not None and fam >= want


def _matching_replace(m: gomod.GoModule, q: gomod.Require) -> gomod.Replace | None:
    best = None
    for r in m.replaces:
        if r.old == q.path and r.old_version == q.version:
            return r
        if r.old == q.path and r.old_version is None:
            best = best or r
    return best


class _Where:
    """Line numbers inside go.sum, go.work.sum and vendor/modules.txt, read once each (linear, size capped, inside the scan
    root only). The inventory keeps no line numbers, and a finding must point at the file the version came from."""

    def __init__(self, root: Path):
        self.root = root
        self._done: dict[tuple[str, str], dict] = {}

    def _index(self, rel: str, kind: str) -> dict:
        got = self._done.get((rel, kind))
        if got is not None:
            return got
        idx: dict = {}
        try:
            p = self.root / rel
            if p.is_file() and gomod._inside(self.root.resolve(), p) and p.stat().st_size <= 16 * MAX_BYTES:
                for no, raw in enumerate(p.read_bytes().decode("utf-8-sig", errors="replace").split("\n"), 1):
                    parts = raw.split()
                    if kind == "sum" and len(parts) == 3 and not parts[1].endswith("/go.mod"):
                        idx.setdefault((parts[0], parts[1]), no)
                    elif kind == "vendor" and len(parts) >= 3 and parts[0] == "#":
                        idx.setdefault(parts[1], no)
        except (OSError, ValueError):
            pass
        self._done[(rel, kind)] = idx
        return idx

    def sum(self, mod_rel: str, path: str, version: str) -> tuple[str, int] | None:
        """(file, line) of the go.sum row, or of the go.work.sum of an enclosing workspace."""
        base = posixpath.dirname(mod_rel)
        cands = [posixpath.join(base, "go.sum")]
        while True:
            cands.append(posixpath.join(base, "go.work.sum"))
            if not base:
                break
            base = posixpath.dirname(base)
        for rel in cands:
            line = self._index(rel, "sum").get((path, version))
            if line:
                return rel, line
        return None

    def vendor(self, mod_rel: str, path: str) -> tuple[str, int] | None:
        rel = posixpath.join(posixpath.dirname(mod_rel), "vendor", "modules.txt")
        line = self._index(rel, "vendor").get(path)
        return (rel, line) if line else None


# -- GO-SCA-001 --------------------------------------------------------------------------------------------------------
class _Hit:
    __slots__ = ("path", "version", "source", "reasons", "rows", "file", "line", "unparsable")

    def __init__(self, path, version, source, reasons, rows, file, line, unparsable=False):
        self.path, self.version, self.source, self.reasons = path, version, source, reasons
        self.rows, self.file, self.line, self.unparsable = rows, file, line, unparsable


def _rows_for(table: dict, path: str, version: str) -> tuple[list[dict], bool]:
    rows = table["modules"].get(path, [])
    if not rows:
        return [], False
    if _parse(version) is None:
        return list(rows), True
    return [r for r in rows if version_in(r["affected"], version) is True], False


def _uncertain(m: gomod.GoModule) -> list[str]:
    why = []
    if m.in_workspace:
        why.append("the module is part of a go.work workspace, so a higher version may be the one built")
    if not _go_at_least(m, _GO_NEW_ENOUGH):
        why.append("go.mod has no `go` directive or one before 1.17, so go.mod need not list the version that is built")
    return why


def _sca001_module(m: gomod.GoModule, table: dict, out: dict, unmaintained: dict, indirect: set,
                   where: _Where | None = None) -> None:
    required = {q.path for q in m.requires}

    def unmaint(path: str, q: gomod.Require, file: str, line: int) -> None:
        row = table["unmaintained"].get(path)
        if row is None:
            return
        if q.indirect:
            indirect.add(path)       # named in the note of the scan, not a finding
        else:
            unmaintained.setdefault((m.rel, path), (row, file, line))

    for q in m.requires:
        rep = _matching_replace(m, q)
        vend = (m.vendored or {}).get(q.path)
        if rep is None:
            if vend is not None:
                version, source, reasons = vend, "vendor/modules.txt", []
            else:
                version, source, reasons = q.version, "the require line", _uncertain(m)
            rows, bad = _rows_for(table, q.path, version)
            if rows:
                out.setdefault((m.rel, q.path), []).append(_Hit(
                    q.path, version, source, ([f"the version `{version}` cannot be compared"] if bad else []) + reasons,
                    rows, m.rel, q.line, bad))
            unmaint(q.path, q, m.rel, q.line)
            continue
        rep_at = f"{rep.file or m.rel}:{rep.line}"
        if rep.new == q.path and rep.new_version:
            reasons = _uncertain(m) + ([] if rep.file in ("", m.rel) else [f"the replace comes from {rep.file}"])
            rows, bad = _rows_for(table, q.path, rep.new_version)
            if rows:
                out.setdefault((m.rel, q.path), []).append(_Hit(
                    q.path, rep.new_version, f"the replace at {rep_at}",
                    ([f"the version `{rep.new_version}` cannot be compared"] if bad else []) + reasons,
                    rows, rep.file or m.rel, rep.line, bad))
            unmaint(q.path, q, m.rel, q.line)
            continue
        # replaced by a path or by another module: the old module's code is not what is built
        rows, bad = _rows_for(table, q.path, q.version)
        if rows:
            target = rep.new + (f" {rep.new_version}" if rep.new_version else "")
            kind = "a local path" if rep.is_local else "another module"
            out.setdefault((m.rel, q.path), []).append(_Hit(
                q.path, q.version, "the require line",
                [f"the module is replaced by {kind} (`{target}`, {rep_at}), so the code built may or may not carry the flaw"],
                rows, rep.file or m.rel, rep.line, bad))
        if not rep.is_local and rep.new_version:
            rows, bad = _rows_for(table, rep.new, rep.new_version)
            if rows:
                out.setdefault((m.rel, rep.new), []).append(_Hit(
                    rep.new, rep.new_version, f"the replace at {rep_at}",
                    ([f"the version `{rep.new_version}` cannot be compared"] if bad else []) + _uncertain(m),
                    rows, rep.file or m.rel, rep.line, bad))
            unmaint(rep.new, q, rep.file or m.rel, rep.line)
    # a version known only from go.sum (zip hash) of a module the go.mod does not require
    replaced = {r.old: f"{r.file or m.rel}:{r.line}" for r in m.replaces}

    def swapped(path: str) -> list[str]:
        return [f"a replace for the module is in force ({replaced[path]}), so another version may be built"] if path in replaced else []

    for (path, version), zip_hash in sorted((m.sums or {}).items()):
        if not zip_hash or path in required or path in (m.vendored or {}):
            continue
        if path in table["unmaintained"] and path not in replaced:
            indirect.add(path)       # built through a dependency (no require line): named in the note, not a finding
        rows, bad = _rows_for(table, path, version)
        if rows:
            at = where.sum(m.rel, path, version) if where else None
            out.setdefault((m.rel, path), []).append(_Hit(
                path, version, "go.sum", ["the version appears only in go.sum, with its zip hash, so it may be built through a "
                                          "dependency or be left over from an earlier upgrade"] + swapped(path),
                rows, at[0] if at else m.rel, at[1] if at else 1, bad))
    # a vendored module the go.mod does not list (go.mod before 1.17 leaves out indirect ones): vendor/modules.txt is what is built
    for path, version in sorted((m.vendored or {}).items()):
        if path in required:
            continue
        if path in table["unmaintained"] and path not in replaced:
            indirect.add(path)
        rows, bad = _rows_for(table, path, version)
        if rows:
            at = where.vendor(m.rel, path) if where else None
            out.setdefault((m.rel, path), []).append(_Hit(
                path, version, "vendor/modules.txt", ([f"the version `{version}` cannot be compared"] if bad else []) + swapped(path),
                rows, at[0] if at else m.rel, at[1] if at else 1, bad))


def _cap(s: str) -> str:
    return s[:1].upper() + s[1:]


def _lowest_fix(rows: list[dict]) -> str:
    fixes = [(r.get("fixed") or "") for r in rows]
    if any(not f for f in fixes):
        missing = ", ".join(r["advisory"] for r in rows if not r.get("fixed"))
        return f"no fixed version is listed for {missing}"
    best = max(fixes, key=functools.cmp_to_key(lambda a, b: _cmp(_parse(a, loose=True), _parse(b, loose=True))))
    return f"the lowest version that fixes all of them is {best}"


def _sca001_findings(out: dict) -> list[Finding]:
    findings = []
    for (rel, path), hits in sorted(out.items()):
        rows: dict[str, dict] = {}
        for h in hits:
            for r in h.rows:
                rows.setdefault(r["advisory"], r)
        reasons = []
        for h in hits:
            for why in h.reasons:
                if why not in reasons:
                    reasons.append(why)
        review = any(h.reasons for h in hits)
        versions = ", ".join(dict.fromkeys(f"{h.version} (from {h.source})" for h in hits))
        sev = max((_SEVERITY.get(str(r.get("severity")).lower(), "medium") for r in rows.values()), key=_RANK.get)
        listing = "; ".join(
            f"{r['advisory']}" + (f" ({', '.join(x for x in (r.get('cve'), r.get('ghsa')) if x)})" if (r.get("cve") or r.get("ghsa")) else "") + (f": {r['summary']}" if r.get("summary") else "")
            + f" <{r['url']}>" for r in rows.values())
        first = hits[0]
        unrated = [r["advisory"] for r in rows.values() if r.get("rated") is False]
        desc = (f"{path} {versions} is in the range of {len(rows)} known advisor{'y' if len(rows) == 1 else 'ies'} in the "
                f"bundled table: {listing}. {_cap(_lowest_fix(list(rows.values())))}.")
        if unrated:
            desc += (f" GitHub gives no severity for {', '.join(unrated)}; medium was assumed for "
                     + ("it" if len(unrated) == 1 else "them") + ".")
        if review:
            desc += " It is REVIEW because " + "; ".join(reasons) + "."
        findings.append(Finding(
            check_id="GO-SCA-001", severity=sev,
            title=f"Known vulnerable module {path}", description=desc,
            file=first.file, line=first.line, route=None, confidence=REVIEW if review else None))
    return findings


def _sca001_unmaintained(unmaintained: dict) -> list[Finding]:
    out = []
    for (rel, path), (row, file, line) in sorted(unmaintained.items()):
        use = row.get("use")
        sev = _SEVERITY.get(str(row.get("severity") or "medium").lower(), "medium")
        out.append(Finding(
            check_id="GO-SCA-001", severity=sev, title=f"Unmaintained module {path}",
            description=(f"{path} is no longer maintained" + (f": {row['summary']}" if row.get("summary") else "")
                         + f" <{row['url']}>. " + (f"Use {use} instead." if use else "No successor is named; move to a maintained module.")),
            file=file, line=line, route=None, confidence=None))
    return out


# -- GO-SCA-002 --------------------------------------------------------------------------------------------------------
def _eol(table: dict, fam: tuple[int, int]):
    """(date, note) when Go release family fam is past end of support, else None."""
    today = _today()
    go = table["go"]
    if fam in go:
        d = go[fam]
        return (d, "") if d is not None and d < today else None
    if not go or fam > max(go):
        return None
    for newer in sorted(k for k in go if k > fam):
        d = go[newer]
        if d is not None and d < today:
            return d, f" (older than Go {newer[0]}.{newer[1]}, which ended support on {d.isoformat()})"
    return None


def _sca002_directive(m: gomod.GoModule, table: dict) -> list[Finding]:
    cands = []
    for name, tup in (("go", m.go), ("toolchain", m.toolchain)):
        if tup is not None and go_version_key(tup[0]) is not None:
            cands.append((go_version_key(tup[0]), name, tup))
    if not cands:
        return []
    _, name, (ver, line) = max(cands)
    fam = _family(ver)
    past = _eol(table, fam) if fam else None
    if past is None:
        return []
    d, extra = past
    return [Finding(
        check_id="GO-SCA-002", severity="low", title=f"Go {fam[0]}.{fam[1]} is past end of support",
        description=(f"The `{name}` directive says {ver}. Go {fam[0]}.{fam[1]} stopped getting security fixes"
                     + (f" on {d.isoformat()}" if not extra else "") + (extra or "") + ". It is REVIEW because the `go` and `toolchain` "
                     "directives are minimums: a newer toolchain may build this module. Move to a supported release."),
        file=m.rel, line=line, route=None, confidence=REVIEW)]


_FROM_SKIP = {"vendor", "node_modules", "testdata", ".git"}
_NOT_DOCKERFILE = (".dockerignore", ".md", ".txt")
_VAR = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")


def _dockerfiles(root: Path):
    for dirpath, dirnames, filenames in walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _FROM_SKIP)
        for fn in sorted(filenames):
            low = fn.lower()
            if low.endswith(_NOT_DOCKERFILE):
                continue
            if (low in ("dockerfile", "containerfile") or low.startswith(("dockerfile.", "containerfile."))
                    or low.endswith((".dockerfile", ".containerfile"))):
                yield Path(dirpath) / fn


def _logical(text: str):
    """(first line number, text) per Dockerfile instruction; comments dropped, continuations joined."""
    buf, start = [], 0
    for no, raw in enumerate(text.split("\n"), 1):
        s = raw.strip()
        if s.startswith("#"):
            continue
        if not buf:
            if not s:
                continue
            start = no
        if s.endswith("\\"):
            buf.append(s[:-1])
            continue
        buf.append(s)
        yield start, " ".join(buf)
        buf = []
    if buf:
        yield start, " ".join(buf)


def _golang_tag(image: str):
    """The tag of a golang image reference, or None when it is not the official golang image or has no tag."""
    ref = image.split("@", 1)[0]
    parts = ref.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        parts = parts[1:]
    last, _, tag = parts[-1].partition(":")
    if last != "golang" or not tag or parts[:-1] not in ([], ["library"]):
        return None
    return tag


def _sca002_dockerfile(rel: str, text: str, table: dict) -> list[Finding]:
    args: dict[str, str] = {}
    seen_from = False
    out = []
    for no, ins in _logical(text):
        word, _, rest = ins.partition(" ")
        word = word.upper()
        if word == "ARG" and not seen_from:
            for tok in rest.split():
                name, eq, val = tok.partition("=")
                if eq:
                    args[name] = val.strip("\"'")
        elif word == "FROM":
            seen_from = True
            toks = [t for t in rest.split() if not t.startswith("--")]
            if not toks:
                continue
            image = _VAR.sub(lambda m: args.get(m.group(1) or m.group(2), m.group(0)), toks[0])
            if "$" in image:
                continue
            tag = _golang_tag(image)
            sp = _go_split(tag) if tag else None
            if sp is None or (sp[1] and not sp[1].startswith("-")) or sp[0].group(2) is None:
                continue
            fam = (int(sp[0].group(1)), int(sp[0].group(2)))
            past = _eol(table, fam)
            if past is None:
                continue
            d, extra = past
            out.append(Finding(
                check_id="GO-SCA-002", severity="medium", title=f"Docker image uses Go {fam[0]}.{fam[1]}, past end of support",
                description=(f"`FROM {toks[0]}` builds with Go {fam[0]}.{fam[1]}, which stopped getting security fixes"
                             + (f" on {d.isoformat()}" if not extra else "") + (extra or "")
                             + ". Fixes for the standard library and the compiler no longer reach this image. Move to a supported release."),
                file=rel, line=no, route=None, confidence=None))
    return out


def _sca002_dockerfiles(root: Path, table: dict, notes: list[str]) -> list[Finding]:
    out = []
    for p in _dockerfiles(root):
        rel = p.relative_to(root).as_posix()
        try:
            if not gomod._inside(root.resolve(), p):
                notes.append(f"{rel}: is a link to a place outside the scan root; not read for GO-SCA-002")
                continue
            if p.stat().st_size > MAX_BYTES:
                notes.append(f"{rel}: not read for GO-SCA-002, larger than 1 MB")
                continue
            text = p.read_bytes().decode("utf-8-sig", errors="replace")
        except OSError as ex:
            notes.append(f"{rel}: not read for GO-SCA-002 ({type(ex).__name__})")
            continue
        out += _sca002_dockerfile(rel, text, table)
    return out


# -- GO-SCA-003 / 004 --------------------------------------------------------------------------------------------------
def _sca003(m: gomod.GoModule) -> list[Finding]:
    live = []     # (require, key into go.sum)
    for q in m.requires:
        rep = _matching_replace(m, q)
        if rep is not None and rep.is_local:
            continue
        key = (rep.new, rep.new_version) if rep is not None and rep.new_version else (q.path, q.version)
        live.append((q, key))
    if not live:
        return []
    out = []
    if not m.has_sum_file:
        why = []
        if m.vendored is not None:
            why.append("a vendor/modules.txt is present, so the build may not need go.sum")
        if m.in_workspace:
            why.append("the module is part of a go.work workspace, which may carry the sums in go.work.sum")
        out.append(Finding(
            check_id="GO-SCA-003", severity="medium", title="go.sum is missing",
            description=(f"{m.rel} lists {len(live)} required module(s) but there is no go.sum next to it, so nothing pins the "
                         "content of the dependencies and the checksum database cannot check them. Commit go.sum."
                         + (f" It is REVIEW because {'; '.join(why)}." if why else "")),
            file=m.rel, line=live[0][0].line, route=None, confidence=REVIEW if why else None))
        return out
    if m.sums is None:
        return out        # go.sum exists but could not be read: a note says so
    missing = [(q, key) for q, key in live if key not in m.sums]
    if missing:
        names = ", ".join(f"{k[0]} {k[1]}" for _, k in missing[:_MISSING_SUMS_LISTED])
        more = f" and {len(missing) - _MISSING_SUMS_LISTED} more" if len(missing) > _MISSING_SUMS_LISTED else ""
        out.append(Finding(
            check_id="GO-SCA-003", severity="low", title="Required modules have no line in go.sum",
            description=(f"{len(missing)} of {len(live)} required module(s) in {m.rel} have no line in go.sum: {names}{more}. "
                         "Run `go mod tidy` and commit go.sum. It is REVIEW because the file may be incomplete on purpose "
                         "(a workspace, a vendored build) and the scanner does not run Go."),
            file=m.rel, line=missing[0][0].line, route=None, confidence=REVIEW))
    return out


def _sca004(m: gomod.GoModule, table: dict | None, seen: set) -> list[Finding]:
    out = []
    for r in m.replaces:
        key = (r.file or m.rel, r.line, r.old, r.old_version)
        if key in seen:
            continue
        seen.add(key)
        file = r.file or m.rel
        target = r.new + (f" {r.new_version}" if r.new_version else "")
        old = r.old + (f" {r.old_version}" if r.old_version else "")
        if r.is_local:
            n = r.new.replace("\\", "/")
            if n.startswith("/") or re.match(r"[A-Za-z]:", n):
                why, sev = "an absolute path, which exists on one machine only", "low"
            else:
                joined = posixpath.normpath(posixpath.join(posixpath.dirname(file), n))
                if joined == ".." or joined.startswith("../"):
                    why, sev = "a path outside the scan root, so the code that is built is not in this project", "low"
                else:
                    continue
            out.append(Finding(
                check_id="GO-SCA-004", severity=sev, title=f"replace of {r.old} points to {r.new}",
                description=(f"`replace {old} => {target}` sends the module to {why}. Whoever builds this checkout gets code "
                             "that was not reviewed here and may not exist for them. It is REVIEW because the scanner "
                             "cannot see the target."),
                file=file, line=r.line, route=None, confidence=REVIEW))
        elif r.new != r.old:
            known = table is not None and (r.old in table["modules"] or r.old in table["unmaintained"])
            sens = known or r.old.startswith(_SENSITIVE_PREFIXES)
            out.append(Finding(
                check_id="GO-SCA-004", severity="medium" if sens else "low",
                title=f"{r.old} is replaced by another module",
                description=(f"`replace {old} => {target}` builds {r.old} from a different module path. Check that the "
                             "replacement is a trusted fork that tracks the fixes of the original."
                             + (" The original is a well-known module or has advisories." if sens else "")
                             + " It is REVIEW because the scanner cannot see what the replacement contains."),
                file=file, line=r.line, route=None, confidence=REVIEW))
    return out


# -- entry points ------------------------------------------------------------------------------------------------------
def _run(model: GoModel) -> dict:
    got = model.cache.get("go_sca")
    if got is not None:
        return got
    findings: list[Finding] = []
    notes: list[str] = []
    mods: list[gomod.GoModule] = []
    table = None
    try:
        mods, mnotes = modules(model)
        notes += mnotes
    except Exception as ex:                     # untrusted input: never an exception out of the rule
        notes.append(f"Go module inventory failed ({type(ex).__name__}); GO-SCA-001..004 were not checked")
    try:
        table, tnotes = load_table()
        notes += tnotes
    except Exception as ex:
        notes.append(f"Go advisory table failed ({type(ex).__name__}); GO-SCA-001 and 002 were not checked")
    if mods and table is not None:
        distinct = {q.path for m in mods for q in m.requires}
        known = set(table["modules"]) | set(table["unmaintained"])
        n_adv = sum(len(v) for v in table["modules"].values())
        dated = f"dated {table['as_of']}" if table["as_of"] else "undated"
        notes.insert(0, (
            f"Go supply chain table ({dated}, not updated at scan time) is partial: {n_adv} advisories for "
            f"{len(table['modules'])} modules, and {len(table['unmaintained'])} abandoned modules. "
            f"{len(distinct - known)} of {len(distinct)} required modules have no row in it. A module without a finding was not "
            "proven safe; run with --sca (osv-scanner) or run govulncheck for the full check"))
    elif mods:
        notes.insert(0, "Go advisory table could not be loaded: no module was checked for known vulnerabilities (GO-SCA-001) "
                        "or end of support (GO-SCA-002); run with --sca (osv-scanner) or run govulncheck")
    where = _Where(Path(model.root))
    hits: dict = {}
    unmaintained: dict = {}
    indirect_unm: set = set()
    seen004: set = set()
    for m in mods:
        for step in (
                lambda: _sca001_module(m, table, hits, unmaintained, indirect_unm, where) if table else None,
                lambda: _sca002_directive(m, table) if table else [],
                lambda: _sca003(m),
                lambda: _sca004(m, table, seen004)):
            try:
                findings += step() or []
            except Exception as ex:
                notes.append(f"{m.rel}: a supply chain rule failed ({type(ex).__name__}); that part was not checked")
    try:
        findings += _sca001_findings(hits) + _sca001_unmaintained(unmaintained)
    except Exception as ex:
        notes.append(f"GO-SCA-001 failed ({type(ex).__name__}); it was not reported")
    if indirect_unm:
        notes.append("Unmaintained modules required only indirectly, or known only from go.sum or vendor/modules.txt (no finding): " + ", ".join(sorted(indirect_unm)))
    if mods and table is not None:
        try:
            findings += _sca002_dockerfiles(Path(model.root), table, notes)
        except Exception as ex:
            notes.append(f"GO-SCA-002 Dockerfile check failed ({type(ex).__name__}); it was not reported")
    try:
        f5, n5 = buildfiles.check(Path(model.root))
        findings += f5
        notes += n5
    except Exception as ex:
        notes.append(f"GO-SCA-005 failed ({type(ex).__name__}); it was not reported")
    got = {"findings": findings, "notes": notes}
    model.cache["go_sca"] = got
    return got


def check_project(model: GoModel) -> list[Finding]:
    try:
        return list(_run(model)["findings"])
    except Exception:
        return []


def notes(model: GoModel) -> list[str]:
    try:
        return list(_run(model)["notes"])
    except Exception as ex:
        return [f"Go supply chain checks failed ({type(ex).__name__})"]
