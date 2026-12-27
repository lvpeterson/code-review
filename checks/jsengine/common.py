"""Plumbing the framework modules share: rendering an expression, source lines, first-party call
sites and which files are tests."""
from __future__ import annotations

import posixpath
import re

from checks.jsengine.exprs import hidden_writes, nodes
from checks.jsengine.ir import iter_calls

_LINE_SPLIT = re.compile(r"\r\n|\r|\n")
_TEST_DIRS = {"__tests__", "__mocks__"}


def text_of(expr) -> str:
    """The short rendering of a middleware or handler expression that reports show."""
    if not isinstance(expr, dict):
        return "?"
    k = expr.get("k")
    if k == "name":
        return expr.get("id", "?")
    if k == "member":
        if expr.get("prop") is not None:
            return f"{text_of(expr['obj'])}.{expr['prop']}"
        return f"{text_of(expr['obj'])}[...]"
    if k == "call":
        return f"{text_of(expr['callee'])}(...)"
    if k == "func":
        return "<inline handler>"
    if k == "str":
        return repr(expr.get("v", ""))
    if k == "unknown":
        return expr.get("text", "?")
    return str(k)


def read_lines(model, rel: str) -> list[str]:
    """The source lines of `rel` (empty when it cannot be read), cached on the model."""
    cache = model.cache.setdefault("js_lines", {})
    if rel not in cache:
        try:
            raw = (model.root / rel).read_bytes()
        except OSError:
            raw = b""
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = raw.decode("cp1252", errors="replace")
        cache[rel] = _LINE_SPLIT.split(text)
    return cache[rel]


def call_sites(model, rel: str, fid: str) -> list:
    """[(file, function, call expr)] for the calls of the first-party function `fid` of `rel`."""
    from checks.jsengine.bindings import resolve_function

    # what resolves while proving is less than what resolves while reading routes
    key = "js_call_sites_proving" if hidden_writes(model) else "js_call_sites"
    idx = model.cache.get(key)
    if idx is None:
        idx = {}
        for r in sorted(model.ir):
            for fn in model.ir[r].functions:
                for c in iter_calls(fn):
                    callee = c.get("callee") or {}
                    if c["k"] != "call" or callee.get("k") not in ("name", "member"):
                        continue
                    hit = resolve_function(model, r, callee, fn)
                    if hit:
                        idx.setdefault((hit[0], hit[1].id), []).append((r, fn, c))
        model.cache[key] = idx
    return idx.get((rel, fid), [])


def is_test_file(rel: str) -> bool:
    """Is `rel` named as a test: `.test.` or `.spec.` in its name, or a `__tests__` / `__mocks__`
    directory? Narrower than `exprs.is_test_file`: routes are left out on this one."""
    parts = rel.split("/")
    return ".test." in parts[-1] or ".spec." in parts[-1] or any(p in _TEST_DIRS for p in parts[:-1])


def is_loaded(model, rel: str) -> bool:
    """Does another scanned file load `rel`: an import, require, re-export or dynamic import, or any
    call that names it by a relative path (`module.require`)?"""
    loaded = model.cache.get("js_loaded")
    if loaded is None:
        loaded = model.cache["js_loaded"] = set()
        named: set[str] = set()
        for r, f in model.ir.items():
            loaded.update(i.resolved for i in f.imports if i.resolved and i.resolved != r)
            for fn in f.functions:
                for n in nodes(fn.body):
                    if n.get("k") != "call":
                        continue
                    for a in n.get("args") or []:
                        v = a.get("v") if a.get("k") == "str" else None
                        if isinstance(v, str) and v.startswith(("./", "../")):
                            named.add(posixpath.normpath(posixpath.join(posixpath.dirname(r), v)))
        for r in model.ir:
            stem = posixpath.splitext(r)[0]
            if {r, stem, posixpath.dirname(r) if posixpath.basename(stem) == "index" else r} & named:
                loaded.add(r)
    return rel in loaded
