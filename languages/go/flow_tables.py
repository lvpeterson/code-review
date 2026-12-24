"""Readers of the ``watch.flows`` rows that name libraries: ``limiters`` (GO-RES-005, GO-DES-001), ``csrf`` (GO-CSRF-001) and
the package part of ``captcha`` (GO-DES-001).

An entry is an import path (it matches every major version and every subpackage of that path) or an import path, ``#`` and
one symbol of that package. Both rules and GO-RES-005 share this one matcher.
"""
from __future__ import annotations

import re

from languages.go.facts import MiddlewareRef
from languages.go.model import GoModel
from languages.go.rules_config import _go_text, _imports
from languages.go.tables import load_tables, pkg_candidates


def entries(key: str) -> list[tuple[str, str]]:
    """(import path, symbol or "") of every entry of ``watch.flows[key]``."""
    return [tuple(e.partition("#")[::2]) for e in load_tables().watch.get("flows", {}).get(key, [])]


def path_match(key: str, path: str | None, symbol: str | None = None) -> bool:
    """True when ``path`` (and ``symbol``) is an entry of the table ``key``."""
    if not path:
        return False
    for entry, sym in entries(key):
        for cand in pkg_candidates(path):
            if sym:
                if cand == entry and symbol == sym:
                    return True
            elif cand == entry or cand.startswith(entry + "/"):
                return True
    return False


def all_refs(model: GoModel) -> list[MiddlewareRef]:
    facts = model.facts
    refs = [m for r in facts.routers.values() for m in r.middleware]
    refs += [u.middleware for u in facts.middleware_uses]
    refs += [m for w in facts.root_wrappers for m in w.middleware]
    refs += [m for rf in facts.routes for m in rf.middleware]
    return refs


def used_in_module(model: GoModel, key: str) -> bool:
    """True when a library of the table is used anywhere: a middleware reference, a call fact, an import of its path, or
    (for an entry with a symbol) a ``pkg.Symbol`` use in a file that imports the package."""
    for ref in all_refs(model):
        if path_match(key, ref.import_path, ref.symbol):
            return True
    if any(path_match(key, c.pkg) for c in model.facts.calls):
        return True
    symbols = [(e, s) for e, s in entries(key) if s]
    for file, line, alias, path in _imports(model):
        if path_match(key, path):
            return True
        for entry, sym in symbols:
            if entry in pkg_candidates(path):
                name = alias or [p for p in path.split("/") if not re.fullmatch(r"v\d+", p)][-1]
                if re.search(r"\b" + re.escape(name) + r"\s*\.\s*" + re.escape(sym) + r"\b", _go_text(model, file)):
                    return True
    return False
