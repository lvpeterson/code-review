"""Aspects that rewrite the arguments of the methods they wrap.

A flow through such a method is real in the code but may be cleaned (or changed) by the advice,
which no call site shows. Only annotation pointcuts are read, and only an aspect that visibly
writes to an argument or hands `proceed` new ones counts: one that just logs them does not."""
from __future__ import annotations

import re

from checks.javaengine.ir import Method, TypeDecl

_ANNOTATION = re.compile(r"(?<!!)@annotation\(\s*([\w.$]+)\s*\)")
_NAMED = re.compile(r"\b(\w+)\s*\(\s*\)")
_WRITES = re.compile(r"(?:set|put|add|remove|clear)(?:[A-Z]\w*)?$")
_BEFORE_THE_CALL = frozenset({"Before", "Around"})


def _short(name: str | None) -> str:
    return (name or "").partition("<")[0].rsplit(".", 1)[-1].strip()


def _nodes(body):
    stack = [body]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if "k" in node:
                yield node
            stack.extend(node.values())
        elif isinstance(node, (list, tuple)):
            stack.extend(node)


def _from_arguments(e, names: set[str]) -> bool:
    """Whether `e` is, or hangs off, an argument of the wrapped call."""
    while isinstance(e, dict):
        kind = e.get("k")
        if kind == "name":
            return e.get("id") in names
        if kind == "call" and e.get("name") == "getArgs" and not e.get("args"):
            return True
        e = e.get("e") if kind == "cast" else e.get("obj")
    return False


def _rewrites(m: Method) -> bool:
    nodes, names = list(_nodes(m.body)), set()
    while True:
        known = len(names)
        for n in nodes:
            kind = n["k"]
            if kind == "local" and _from_arguments(n.get("init"), names):
                names.add(n.get("name"))
            elif kind == "foreach" and _from_arguments(n.get("iter"), names):
                names.add(n.get("name"))
            elif kind == "instanceof" and _from_arguments(n.get("e"), names):
                names.update(b[1] for b in n.get("binds") or [])
            elif (kind == "assign" and (n.get("target") or {}).get("k") == "name"
                  and _from_arguments(n.get("value"), names)):
                names.add(n["target"].get("id"))
        if len(names) == known:
            break
    for n in nodes:
        if n["k"] == "call":
            # `proceed(jp.getArgs())` hands the same values on; writes into them are seen below.
            if n.get("name") == "proceed" and any(not _from_arguments(a, names) for a in n.get("args") or []):
                return True
            if _WRITES.match(n.get("name") or "") and _from_arguments(n.get("obj"), names):
                return True
        elif n["k"] == "assign":
            target = n.get("target") or {}
            if target.get("k") != "name" and _from_arguments(target.get("obj"), names):
                return True
    return False


def _pointcut(annotation) -> str:
    return " ".join(str(n.get("v")) for n in _nodes(annotation.args) if n["k"] == "lit" and n.get("t") == "str")


def _advised_by(t: TypeDecl) -> set[str]:
    named = {m.name: _pointcut(a) for m in t.methods for a in m.annotations if _short(a.name) == "Pointcut"}
    out: set[str] = set()
    for m in t.methods:
        params = {p.name: _short(p.type) for p in m.params}
        for a in m.annotations:
            if _short(a.name) not in _BEFORE_THE_CALL:
                continue
            text = _pointcut(a)
            text += " " + " ".join(named.get(x, "") for x in _NAMED.findall(text))
            out.update(params.get(x) or _short(x) for x in _ANNOTATION.findall(text))
    return out


def rewriting_annotations(index) -> frozenset[str]:
    """Simple names of the annotations whose aspect may change the arguments, cached on the index."""
    found = getattr(index, "_rewriting_annotations", None)
    if found is None:
        out: set[str] = set()
        for t in index._qualified.values():
            if any(_short(a.name) == "Aspect" for a in t.annotations) and any(_rewrites(m) for m in t.methods):
                out |= _advised_by(t)
        found = index._rewriting_annotations = frozenset(out)
    return found


def advised(index, m: Method) -> bool:
    """Whether an aspect may change the arguments of `m` before it runs."""
    names = rewriting_annotations(index)
    return bool(names) and any(_short(a.name) in names for a in m.annotations)


def rewritten(index, call: dict, m: Method) -> bool:
    """Whether an aspect may change what `call` hands to `m`. A call on `this` skips the proxy."""
    obj = call.get("obj")
    if call.get("k") == "new" or obj is None or obj.get("k") in ("this", "super"):
        return False
    return advised(index, m)
