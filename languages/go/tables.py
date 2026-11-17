"""Go framework and middleware catalog, loaded from ``data/go_tables.json``.

The JSON is shared with the go-ir helper and the tree-sitter front end; this
module is the Python reader.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

TABLES_PATH = Path(__file__).parent / "data" / "go_tables.json"


_TOKEN_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")


def _tokens(name: str) -> list[str]:
    return [t.lower() for t in _TOKEN_RE.findall(name)]


def _matches(import_path: str, prefix: str) -> bool:
    """True if import_path is prefix or a deeper/versioned path under it."""
    return import_path == prefix or import_path.startswith(prefix + "/")


@dataclass(frozen=True)
class Tables:
    frameworks: dict[str, dict]
    middleware_catalog: list[dict]
    benign_middleware: list[dict]
    auth_names: frozenset[str]
    auth_stems: frozenset[str]
    weak_stems: frozenset[str]
    weak_context: frozenset[str]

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
    )
