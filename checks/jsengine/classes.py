"""First-party classes: which function or field a member of a class or an instance is.

A member is followed only when nothing can put something else there. Everything that leaves an
object member unknown does so here too, for the class and every class it extends:

* the class is aliased, handed to other code, or written (`C.x =`, `C.prototype.x =`, `Object.assign`),
* an instance made anywhere in the project is changed or handed to other code,
* the class assigns the name through `this` or `super`, or hands `this` on,
* a getter or setter, a decorator, a computed member name, a constructor that returns a value or has
  a parameter of the name (a TypeScript parameter property sets it),
* a base class that is not a first-party class, or more than MAX_BASES of them.
"""
from __future__ import annotations

import re
from typing import Iterator

from checks.jsengine import objuse
from checks.jsengine.common import read_lines
from checks.jsengine.exprs import (binds_own, chain, hidden_writes, is_name, is_test_file, nodes,
                                   prop_of)
from checks.jsengine.ir import ClassIR, FunctionIR

MAX_BASES = 5
_PROTOTYPE = {"prototype", "__proto__", "constructor"}
_EVERY = None  # any name may be assigned


def classes_of(model) -> Iterator[tuple[str, ClassIR]]:
    for rel in sorted(model.ir):
        for c in model.ir[rel].classes:
            yield rel, c


def _keys(rel: str, c: ClassIR) -> set:
    return {c.sym, f"{rel}#{c.name}", f"{rel}#<anon>@{c.line}"} - {None}


def find_class(model, origin) -> tuple[str, ClassIR] | None:
    """The class of a `class` origin, or of a `new` of a first-party class."""
    if origin.kind not in ("class", "new") or origin.key.startswith("npm:"):
        return None
    rel = origin.key.partition("#")[0]
    f = model.ir.get(rel)
    for c in f.classes if f else []:
        if origin.key in _keys(rel, c):
            return rel, c
    return None


def base_origins(model, rel: str, cls: ClassIR) -> list:
    from checks.jsengine.bindings import origins  # bindings imports this module

    if cls.extends is None:
        return []
    return origins(model, rel, cls.extends, model.ir[rel].function(model.ir[rel].top))


def _lineage(model, rel: str, cls: ClassIR) -> list | None:
    """[(file, class)] from `cls` up to its last base; None when a base is not a first-party class,
    there are too many, or they form a cycle."""
    busy = model.cache.setdefault("jscls_busy", set())  # `class A extends B.x`, `class B extends A.x`
    key = (rel, cls.line, cls.name)
    if key in busy:
        return None
    busy.add(key)
    try:
        return _walk_bases(model, rel, cls)
    finally:
        busy.discard(key)


def _walk_bases(model, rel: str, cls: ClassIR) -> list | None:
    out, seen = [(rel, cls)], {(rel, cls.line, cls.name)}
    while cls.extends is not None:
        found = base_origins(model, rel, cls)
        hit = find_class(model, found[0]) if len(found) == 1 and found[0].kind == "class" else None
        if hit is None or (hit[0], hit[1].line, hit[1].name) in seen or len(out) > MAX_BASES:
            return None
        rel, cls = hit
        seen.add((rel, cls.line, cls.name))
        out.append(hit)
    return out


def method(model, rel: str, cls: ClassIR, name: str) -> tuple[str, FunctionIR] | None:
    """The method `name` of `cls`, its own or the inherited one."""
    found = member(model, rel, cls, name)
    return (found[1], found[2]) if found[0] == "method" else None


def member(model, rel: str, cls: ClassIR, name: str) -> tuple:
    """("method", file, function) | ("field", file, initialiser) | ("unknown", reason)."""
    lineage = _lineage(model, rel, cls)
    if lineage is None:
        return "unknown", f"a base class of {cls.name or 'the class'} cannot be followed"
    defs: list = []  # (level, kind, file, value)
    static = False
    for level, (r, c) in enumerate(lineage):
        why = _refusal(model, r, c, name)
        if why:
            return "unknown", why
        f = model.ir[r]
        here = [(level, "method", r, f.function(m)) for m in c.methods
                if f.function(m) is not None and f.function(m).name == name]
        here += [(level, "field", r, x.get("init")) for x in c.fields if x.get("name") == name]
        if len(here) > 1:
            return "unknown", f"{name} is defined more than once"
        static = static or bool(here) and _written(model, r, c, rf"\bstatic\b[^;{{}}()=]*?(?<![\w$]){re.escape(name)}")
        defs += here
    if not defs:
        return "unknown", f"member {name} not found"
    _, kind, r, value = defs[0]
    if len(defs) > 1 and (static or kind == "method" and any(d[1] == "field" for d in defs[1:])):
        return "unknown", f"{name} is defined by the class and a base in a way that is not followed"
    if value is None:
        return "unknown", f"{name} has no value where it is declared"
    return kind, r, value


def this_member(model, rel: str, cls: ClassIR, name: str) -> tuple:
    """`member` for `this.<name>` inside a method of `cls`: the object may be of a subclass, which
    must not define or assign the name."""
    found = member(model, rel, cls, name)
    if found[0] == "unknown":
        return found
    for r, c in _subclasses(model, rel, cls):
        written = _self_writes(model, r, c)
        names = [model.ir[r].function(x).name for x in c.methods if model.ir[r].function(x) is not None]
        if name in names or any(x.get("name") == name for x in c.fields) or name in written or _EVERY in written:
            return "unknown", f"{name} may be replaced by the subclass {c.name}"
        if _refusal(model, r, c, name):
            return "unknown", f"{name} may be replaced by the subclass {c.name}"
    if _mixed_in(model, rel, cls):
        return "unknown", f"the class {cls.name} is used in a base class expression that is not followed"
    return found


def _subclasses(model, rel: str, cls: ClassIR) -> list:
    cache = model.cache.setdefault("jscls_sub", {})
    key = (rel, cls.line, cls.name)
    if key not in cache:
        cache[key] = []  # a cycle of `extends` has no lineage
        cache[key] = [(r, c) for r, c in classes_of(model)
                      if c is not cls and c.extends is not None and not is_test_file(r)
                      and any(x is cls for _, x in (_lineage(model, r, c) or []))]
    return cache[key]


def _mixed_in(model, rel: str, cls: ClassIR) -> bool:
    """Is `cls` named inside a base class expression that is not just a class (`extends mix(C)`)?"""
    from checks.jsengine.bindings import origins

    keys = _keys(rel, cls)
    for r, c in classes_of(model):
        if c.extends is None or c.extends.get("k") != "call":
            continue
        top = model.ir[r].function(model.ir[r].top)
        if any(n.get("k") == "name" and any(o.key in keys for o in origins(model, r, n, top))
               for n in nodes(c.extends)):
            return True
    return False


def _written(model, rel: str, c: ClassIR, pattern: str) -> bool:
    text = "\n".join(read_lines(model, rel)[max(c.line - 1, 0):c.end_line or c.line])
    return re.search(pattern, text) is not None


def _refusal(model, rel: str, c: ClassIR, name: str) -> str | None:
    f = model.ir[rel]
    if c.decorators:
        return f"the class {c.name} has a decorator"
    methods = [m for m in (f.function(x) for x in c.methods) if m is not None]
    names = [m.name for m in methods] + [x.get("name") for x in c.fields]
    if any(n and n.startswith(("[", "<computed>", "<error>")) for n in names):
        return f"the class {c.name} has a member whose name cannot be read"
    if any(m.name == name and m.decorators for m in methods) or any(
            x.get("name") == name and x.get("decorators") for x in c.fields):
        return f"{name} has a decorator"
    for m in methods:
        if m.name is None:  # the constructor
            if any(p.name == name for p in m.params):
                return f"{name} is also a constructor parameter, which may set it"
            if any(n.get("k") == "return" and n.get("e") for n in nodes(m.body)):
                return "the constructor returns a value"
    quoted = re.escape(name)
    if _written(model, rel, c, rf"(?<![\w$.])(get|set)(\s|/\*.*?\*/)+['\"]?{quoted}['\"]?\s*\("):
        return f"{name} is a getter or a setter"
    assigned = _self_writes(model, rel, c)
    if _EVERY in assigned or name in assigned:
        return f"{name} is reassigned"
    if not _intact(model, rel, c):
        return (f"the class {c.name} or an instance of it is changed after it is created or handed to "
                f"other code")
    return None


def _self_writes(model, rel: str, c: ClassIR) -> set:
    """The names the code of the class assigns through `this` or `super`; holds None when any name
    may be set (a computed key, or `this` handed on)."""
    cache = model.cache.setdefault("jscls_self", {})
    key = (rel, c.line, c.name)
    if key in cache:
        return cache[key]
    out: set = set()
    end = c.end_line or c.line
    bodies = [fn.body for fn in model.ir[rel].functions
              if fn.id != model.ir[rel].top and c.line <= fn.line <= end]
    bodies.append([{"k": "field", "init": x.get("init")} for x in c.fields])
    for body in bodies:
        stack = [(body, ())]
        while stack:
            node, anc = stack.pop()
            if isinstance(node, list):
                stack.extend((v, anc) for v in node)
                continue
            if not isinstance(node, dict):
                continue
            if node.get("k") == "name" and node.get("id") in ("this", "super"):
                _self_use(node, anc, out)
            sub = anc + (node,)
            stack.extend((v, sub) for v in node.values() if isinstance(v, (dict, list)))
    cache[key] = out
    return out


def _self_use(n, anc, out: set) -> None:
    parent = anc[-1] if anc else {}
    k = parent.get("k")
    if k == "member" and parent.get("obj") is n:
        cur, i = parent, len(anc) - 2
        written = _is_target(anc[:i + 1], cur)
        prop = prop_of(parent)
        if written:
            out.add(prop)  # None for a key that cannot be read
        if prop in _PROTOTYPE:
            above = anc[i] if i >= 0 else {}
            if not (above.get("k") == "member" and prop_of(above) == "name"):
                out.add(_EVERY)
        return
    if k == "call" and n.get("id") == "super" and parent.get("callee") is n:
        return
    if k == "call" and binds_own(parent, n):
        return
    if k == "var" and parent.get("init") is n and (parent.get("pattern") or {}).get("k") == "obj" \
            and not any(p.get("spread") for p in parent["pattern"].get("props") or []):
        return  # `const { a } = this` reads members
    out.add(_EVERY)


def _is_target(anc, node) -> bool:
    """Is `node` (or the member chain it ends) assigned, deleted or incremented?"""
    cur = node
    for a in reversed(anc):
        k = a.get("k")
        if k in ("assign", "assignx"):
            return a.get("target") is cur
        if k == "unary":
            return a.get("op") in ("delete", "++", "--")
        if k not in (None, "obj", "arr", "member", "spread"):
            return False
        if k == "member" and a.get("obj") is not cur:
            return False
        cur = a
    return False


def _intact(model, rel: str, c: ClassIR) -> bool:
    """Is the class itself, and every instance the project makes of it, left as written?"""
    cache = model.cache.setdefault("jscls_intact", {})
    key = (rel, c.line, c.name, hidden_writes(model))
    if key not in cache:
        cache[key] = False  # a cycle proves nothing
        cache[key] = (_class_kept(model, rel, c) and all(_class_kept(model, r, x) for r, x in _subclasses(model, rel, c))
                      and _instances_kept(model, rel, c))
    return cache[key]


def _class_kept(model, rel: str, c: ClassIR) -> bool:
    """Only a declared class can be followed: its name is what every use of it goes through."""
    head, _, line = (c.sym or "").rpartition("@")
    if head != f"{rel}#{c.name}" or not line.isdigit():
        return False
    declared = any(n.get("k") == "var" and n.get("sym") == c.sym and (n.get("init") or {}).get("k") == "class"
                   for fn in model.ir[rel].functions for n in nodes(fn.body))
    return declared and not objuse.changed(model, ("var", rel, c.name, int(line)))


def _new_sites(model) -> list:
    """[(file, function, `new` expr, parent, grandparent)] of the product files."""
    sites = model.cache.get("jscls_new")
    if sites is None:
        from checks.jsengine.options import walk_parents  # options imports bindings

        sites = model.cache["jscls_new"] = []
        for rel in sorted(model.ir):
            if is_test_file(rel):
                continue
            f = model.ir[rel]
            top = f.function(f.top)
            roots = [(fn, fn.body) for fn in f.functions]
            roots += [(top, [{"k": "field", "init": x.get("init")}]) for c in f.classes for x in c.fields]
            for fn, body in roots:
                sites += [(rel, fn, n, p, g) for n, p, g in walk_parents(body) if n.get("k") == "new"]
    return sites


def _instances_kept(model, rel: str, c: ClassIR) -> bool:
    from checks.jsengine.bindings import origins

    keys = _keys(rel, c)
    for r, x in _subclasses(model, rel, c):
        keys |= _keys(r, x)
    for r, fn, n, parent, grand in _new_sites(model):
        found = origins(model, r, n.get("callee") or {}, fn)
        if not any(o.kind == "class" and o.key in keys for o in found):
            continue
        if not _instance_kept(model, r, fn, n, parent, grand):
            return False
    return True


def _instance_kept(model, rel, fn, n, parent, grand) -> bool:
    """Is the instance made by `n` held where its uses can be checked, and left as made?"""
    if not isinstance(parent, dict):
        return False
    k = parent.get("k")
    if k == "member" and parent.get("obj") is n:  # `new C().m`: not written, not a way to the prototype
        above = grand if isinstance(grand, dict) else {}
        return prop_of(parent) not in _PROTOTYPE and above.get("k") != "unary" \
            and not (above.get("k") in ("assign", "assignx") and above.get("target") is parent)
    if k == "var" and parent.get("init") is n and parent.get("sym"):
        line = parent["sym"].rpartition("@")[2]
        return not objuse.changed(model, ("var", rel, parent.get("name"), int(line)))
    if k in ("assign",) and parent.get("value") is n:
        base, props = chain(parent.get("target"))
        if is_name(base, "module") and props[:1] == ("exports",):
            return not objuse.changed(model, ("export", rel, props[1] if len(props) > 1 else "default"))
        if is_name(base, "exports") and len(props) == 1:
            return not objuse.changed(model, ("export", rel, props[0]))
        return False
    if k == "expr" and any(x.name == "default" and x.value is not None for x in model.ir[rel].exports):
        return not objuse.changed(model, ("export", rel, "default"))
    return objuse.plain(model, rel, fn, n, (parent,))  # handed to a library call
