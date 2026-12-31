"""First-party classes: which function or field a member of a class or an instance is.

Two questions are asked. Which code does this member name (to find routers, routes and handlers), and
may it prove something (while authentication is proven, `exprs.proving`). The first refuses what can
put something else there:

* the class is aliased, handed to other code, or written (`C.x =`, `C.prototype.x =`, `Object.assign`),
* an instance made anywhere in the project is changed or handed to other code,
* the class assigns the name through `this` or `super`, or hands `this` on (but see `_built`: a
  value the caller accepts, given once by a constructor, is read like a field),
* a getter or setter, a decorator, a computed member name, a constructor that returns a value or has
  a parameter of the name (a TypeScript parameter property sets it),
* a base class that is not a first-party class, or more than MAX_BASES of them.

To prove something, the class must also be plain and used only in ways that can be followed:

* every base is a plain name of another such class; no getter, setter or static block at all;
* the class itself is only used by `new C()`, a member read, `extends C`, export and import;
* an instance is only used by a member read or call, export and import; `this` only as `this.name` or
  `this.name.bind(this)`; no subclass overrides the member;
* a method that reads `this` is only called on its own object or bound to it.
"""
from __future__ import annotations

import re
from typing import Iterator

from checks.jsengine import objuse
from checks.jsengine.common import is_generator, unrun
from checks.jsengine.exprs import (binds_own, chain, default_values, hidden_writes, is_name, nodes, prop_of)
from checks.jsengine.ir import ClassIR, FunctionIR

MAX_BASES = 5
_PROTOTYPE = {"prototype", "__proto__", "constructor"}
_EVERY = None  # any name may be assigned
_DESTRUCTURED = "<destructured>"  # `const { a } = this`


def classes_of(model) -> Iterator[tuple[str, ClassIR]]:
    for rel in sorted(model.ir):
        for c in model.ir[rel].classes:
            yield rel, c


def _keys(rel: str, c: ClassIR) -> set:
    return {c.sym, f"{rel}#{c.name}", f"{rel}#<anon>@{c.line}"} - {None}


def find_class(model, origin) -> tuple[str, ClassIR] | None:
    """The class of a `class` origin, or of a `new` of a first-party class. None when two
    declarations answer to the origin."""
    if origin.kind not in ("class", "new") or origin.key.startswith("npm:"):
        return None
    rel = origin.key.partition("#")[0]
    f = model.ir.get(rel)
    hits = [c for c in f.classes if origin.key in _keys(rel, c)] if f else []
    return (rel, hits[0]) if len(hits) == 1 else None


def find_class_named(model, rel: str, name: str) -> tuple[str, ClassIR] | None:
    """The first-party class that the type `name` means in the file `rel`."""
    from checks.jsengine.bindings import origins  # bindings imports this module

    local = next((c for c in model.ir[rel].classes if c.name == name), None)
    if local is not None:
        return rel, local
    top = model.ir[rel].function(model.ir[rel].top)
    for o in origins(model, rel, {"k": "name", "id": name, "sym": None, "line": 0}, top):
        found = find_class(model, o) if o.kind == "class" else None
        if found:
            return found
    return None


def base_origins(model, rel: str, cls: ClassIR) -> list:
    from checks.jsengine.bindings import origins  # bindings imports this module

    if cls.extends is None:
        return []
    return origins(model, rel, cls.extends, model.ir[rel].function(model.ir[rel].top))


def _direct_base(model, rel: str, cls: ClassIR) -> tuple | None:
    """(file, class) of the one first-party class `cls` extends, worked out once."""
    cache = model.cache.setdefault("jscls_base", {})
    key = (id(cls), hidden_writes(model))
    if key not in cache:
        cache[key] = None  # `class A extends B.x`, `class B extends A.x`
        found = base_origins(model, rel, cls)
        cache[key] = find_class(model, found[0]) if len(found) == 1 and found[0].kind == "class" else None
    return cache[key]


def class_lineage(model, rel: str, cls: ClassIR) -> list | None:
    """[(file, class)] from `cls` up to its last base; None when a base is not a first-party class,
    there are too many, or they form a cycle."""
    out, seen = [(rel, cls)], {id(cls)}
    while cls.extends is not None:
        hit = _direct_base(model, rel, cls)
        if hit is None or id(hit[1]) in seen or len(out) > MAX_BASES:
            return None
        rel, cls = hit
        seen.add(id(cls))
        out.append(hit)
    return out


def method(model, rel: str, cls: ClassIR, name: str) -> tuple[str, FunctionIR] | None:
    """The method `name` of `cls`, its own or the inherited one."""
    found = member(model, rel, cls, name)
    return (found[1], found[2]) if found[0] == "method" else None


def member(model, rel: str, cls: ClassIR, name: str, static: bool | None = None, made=None) -> tuple:
    """("method", file, function) | ("field", file, initialiser) | ("unknown", reason). With `static`,
    only static members (True: read from the class) or instance members (False) are found.
    `made(file, constructor, value)` says which values a constructor may give a name (`_built`); such a
    value is returned as ("made", file, value)."""
    lineage = class_lineage(model, rel, cls)
    if lineage is None:
        return "unknown", f"a base class of {cls.name or 'the class'} cannot be followed"
    proof = model.cache.get("js_proving")
    built = _built(model, lineage, cls, name, made) if made else None
    defs: list = []  # (level, kind, file, value)
    has_static = False
    for level, (r, c) in enumerate(lineage):
        why = _refusal(model, r, c, name, built is not None) or (proof and _proof_refusal(model, r, c))
        if why:
            return "unknown", why
        f = model.ir[r]
        here = [(level, "method", r, f.function(m)) for m in c.methods
                if f.function(m) is not None and f.function(m).name == name]
        here += [(level, "field", r, x.get("init")) for x in c.fields if x.get("name") == name]
        if built and level >= built[0]:  # a field without a value, before the constructor gives one
            here = [(level, "field", r, built[1])] if level == built[0] else []
        if len(here) > 1:
            return "unknown", f"{name} is defined more than once"
        if here:
            is_static = _is_static(model, r, c, name)
            if static is not None and is_static != static:
                continue
            has_static = has_static or is_static
            defs += here
    if not defs:
        return "unknown", f"member {name} not found"
    _, kind, r, value = defs[0]
    if len(defs) > 1 and (has_static or kind == "method" and any(d[1] == "field" for d in defs[1:])):
        return "unknown", f"{name} is defined by the class and a base in a way that is not followed"
    if value is None:
        return "unknown", f"{name} has no value where it is declared"
    if proof:
        why = _overridden(model, rel, cls, name)
        if why:
            return "unknown", why
        if _needs_this(model, r, kind, value) and not _refs_ok(model, rel, cls, name):
            return "unknown", f"{name} reads `this` and is not only called on its own object or bound to it"
    return "made" if built and value is built[1] else kind, r, value


def this_member(model, rel: str, cls: ClassIR, name: str, fn: FunctionIR, made=None) -> tuple:
    """`member` for `this.<name>` inside the method `fn` of `cls`: the object may be of a subclass,
    which must not define or assign the name."""
    static = bool(fn.name) and _is_static(model, rel, cls, fn.name)
    found = member(model, rel, cls, name, static, made)
    if found[0] == "unknown":
        return found
    why = _overridden(model, rel, cls, name)
    if why:
        return "unknown", why
    if model.cache.get("js_proving") and fn.name and not _refs_ok(model, rel, cls, fn.name):
        return "unknown", f"{fn.name} may run with another object as `this`"
    return found


# -- a value given by a constructor -----------------------------------------------------------------

def _built(model, lineage: list, cls: ClassIR, name: str, made) -> tuple | None:
    """(level in `lineage`, value) when `this.<name> = value` in the constructor of that class is the
    one write of the name in the class, its bases and its subclasses, runs on every construction,
    before anything that may use the name, and `made` accepts the value. Writes from outside are
    refused by `_refusal`."""
    family = {id(c): (r, c) for r, c in [*lineage, *_subclasses(model, *lineage[0])]}
    writes = [(r, c, n) for r, c in list(family.values()) for n in _writes(model, r, c, name)]
    if len(writes) != 1:
        return None
    level = next((i for i, (_, c) in enumerate(lineage) if c is writes[0][1]), None)
    if level is None:
        return None
    rel, definer, target = writes[0]
    ctor = _constructor(model, rel, definer)
    at = _ctor_assigns(model, ctor).get(id(target)) if ctor else None
    if at is None:
        return None
    family.update((id(c), (r, c)) for r, c in _subclasses(model, rel, definer))
    above = {id(c) for _, c in lineage[level:]}
    for r, c in family.values():
        if any(n == name for n, *_ in _members(model, r, c)):
            fields = [x for x in c.fields if x.get("name") == name]
            methods = [m for m in (model.ir[r].function(x) for x in c.methods) if m is not None and m.name == name]
            # only a field without a value, declared by the class or a base of it
            if methods or id(c) not in above or any(x.get("init") is not None or x.get("static") is not False
                                                    for x in fields):
                return None
    value = ctor.body[at].get("value") or {}
    if value.get("k") not in ("call", "new") \
            or _may_miss(model, lineage[level:], list(family.values()), ctor, at, name):
        return None
    return (level, value) if made(rel, ctor, value) else None


def _ctor_assigns(model, ctor: FunctionIR) -> dict:
    """{id(target): position} of the plain assignments at the top level of the constructor."""
    cache = model.cache.setdefault("jscls_assigns", {})
    if id(ctor) not in cache:
        cache[id(ctor)] = {id(st.get("target")): i for i, st in enumerate(ctor.body)
                           if st.get("k") == "assign" and st.get("op") == "="}
    return cache[id(ctor)]


def _may_miss(model, up: list, family: list, ctor: FunctionIR, at: int, name: str) -> bool:
    """May the constructor leave before statement `at`, which assigns `name`, or the name be read
    before it (`_used_before`)? Worked out once: it depends on the code of these classes only."""
    cache = model.cache.setdefault("jscls_early", {})
    key = (id(ctor), name, tuple(id(c) for _, c in up), frozenset(id(c) for _, c in family))
    if key not in cache:
        early = ctor.body[:at]
        cache[key] = (any(n.get("k") in ("return", "throw") for n in nodes(early))
                      or _used_before(model, up, family, ctor, early + [ctor.body[at].get("value")], name))
    return cache[key]


def _constructor(model, rel: str, c: ClassIR) -> FunctionIR | None:
    found = (model.ir[rel].function(x) for x in c.methods)
    return next((m for m in found if m is not None and m.name is None), None)


def _writes(model, rel: str, c: ClassIR, name: str) -> list:
    """The `this.<name>` and `super.<name>` expressions that the code of the class assigns."""
    cache = model.cache.setdefault("jscls_writes", {})
    if id(c) not in cache:
        found: dict = {}
        for n, anc in _this_uses(model, rel, c):
            parent = anc[-1] if anc else {}
            if parent.get("k") == "member" and parent.get("obj") is n and _is_target(anc[:-1], parent):
                found.setdefault(prop_of(parent), []).append(parent)
        cache[id(c)] = found
    return cache[id(c)].get(name, [])


def _used_before(model, up: list, family: list, ctor: FunctionIR, early: list, name: str) -> bool:
    """May `this.<name>` be read before the constructor `ctor` of the class `up[0]` assigns it? Looks
    at `early` (what the constructor runs before), its parameter defaults, the field initialisers of
    the class and its bases, the constructors of the bases, and every method or getter of the family
    that any of that reads from `this`."""
    methods: dict = {}
    for r, c in family:
        for m in (model.ir[r].function(x) for x in c.methods):
            if m is not None and m.name is not None:
                methods.setdefault(m.name, []).append((r, m))

    def code(r, fn):
        return r, [fn.body, *(v for p in fn.params for v in default_values(p.pattern))]

    rel = up[0][0]
    todo = [(rel, [early, *(v for p in ctor.params for v in default_values(p.pattern))])]
    todo += [(r, [x.get("init") for x in c.fields]) for r, c in up]
    todo += [code(r, fn) for r, c in up[1:] for fn in [_constructor(model, r, c)] if fn]
    seen: set = set()
    while todo:
        r, root = todo.pop()
        for n in nodes(root):
            k = n.get("k")
            if k == "class":
                return True
            if k == "func":
                fn = model.ir[r].function(n.get("ref"))
                if fn is None:
                    return True
                todo.append(code(r, fn))
            elif k == "member" and (n.get("obj") or {}).get("k") == "name" and n["obj"].get("id") in ("this", "super"):
                prop = prop_of(n)
                if prop is None or prop == name:
                    return True
                if prop in methods and prop not in seen:
                    seen.add(prop)
                    todo += [code(mr, m) for mr, m in methods[prop]]
    return False


def _overridden(model, rel: str, cls: ClassIR, name: str) -> str | None:
    """Why a subclass may hold something else under `name`."""
    for r, c in _subclasses(model, rel, cls):
        written = _self_writes(model, r, c)
        names = [model.ir[r].function(x).name for x in c.methods if model.ir[r].function(x) is not None]
        if (name in names or any(x.get("name") == name for x in c.fields) or name in written or _EVERY in written
                or _refusal(model, r, c, name) or model.cache.get("js_proving") and _proof_refusal(model, r, c)):
            return f"{name} may be replaced by the subclass {c.name}"
    return None


def _subclasses(model, rel: str, cls: ClassIR) -> list:
    """Every class of the product that extends `cls`, directly or not."""
    key = ("jscls_sub", hidden_writes(model))
    direct = model.cache.get(key)
    if direct is None:
        direct = model.cache[key] = {}
        for r, c in classes_of(model):
            if c.extends is not None and not unrun(model, r):
                hit = _direct_base(model, r, c)
                if hit:
                    direct.setdefault(id(hit[1]), []).append((r, c))
    out, seen, todo = [], {id(cls)}, [cls]
    while todo:
        for r, c in direct.get(id(todo.pop()), []):
            if id(c) not in seen:
                seen.add(id(c))
                out.append((r, c))
                todo.append(c)
    return out


def _members(model, rel: str, c: ClassIR) -> list:
    """[(name, static, accessor, computed, decorators)] of the methods and fields of `c`, as the
    frontend describes them; None where it does not."""
    f = model.ir[rel]
    out = [(m.name, m.static, m.accessor, m.computed, m.decorators)
           for m in (f.function(x) for x in c.methods) if m is not None]
    return out + [(x.get("name"), x.get("static"), x.get("accessor"), x.get("computed"), x.get("decorators"))
                  for x in c.fields]


def _is_static(model, rel: str, c: ClassIR, name: str) -> bool:
    return any(n == name and static for n, static, *_ in _members(model, rel, c))


def _code(model, rel: str, c: ClassIR):
    """Every node of the code written in the class `c`, what is nested in it included."""
    f = model.ir[rel]
    fns, roots, done = [f.function(x) for x in c.methods], [x.get("init") for x in c.fields], set()
    while fns or roots:
        if fns:
            fn = fns.pop()
            if fn is None or fn.id in done:
                continue
            done.add(fn.id)
            roots += [fn.body, *(v for p in fn.params for v in default_values(p.pattern))]
            continue
        for n in nodes(roots.pop()):
            yield n
            if n.get("k") == "func":
                fns.append(f.function(n.get("ref")))
            elif n.get("k") == "class":
                for inner in f.classes:
                    if inner is not c and n.get("ref") in (inner.name, f"<anon>@{inner.line}") and id(inner) not in done:
                        done.add(id(inner))
                        fns += [f.function(x) for x in inner.methods]
                        roots += [x.get("init") for x in inner.fields]


def _new_target(model, rel: str, c: ClassIR) -> bool:
    """Does the class use `new.target`, which is the class, or a subclass, by another way?"""
    cache = model.cache.setdefault("jscls_target", {})
    if id(c) not in cache:
        cache[id(c)] = any(n.get("k") == "meta" and n.get("name") == "new.target" for n in _code(model, rel, c))
    return cache[id(c)]


def _refusal(model, rel: str, c: ClassIR, name: str, built: bool = False) -> str | None:
    """`built`: the one write of the name is the one `_built` accepted."""
    f = model.ir[rel]
    if c.decorators:
        return f"the class {c.name} has a decorator"
    methods = [m for m in (f.function(x) for x in c.methods) if m is not None]
    members = _members(model, rel, c)
    if any(computed or n and n.startswith(("[", "<computed>", "<error>")) for n, _, _, computed, _ in members):
        return f"the class {c.name} has a member whose name cannot be read"
    if any(n == name and decorators for n, *_, decorators in members):
        return f"{name} has a decorator"
    for m in methods:
        if m.name is None:  # the constructor
            if any(p.name == name for p in m.params):
                return f"{name} is also a constructor parameter, which may set it"
            if _returns_value(model, m):
                return "the constructor returns a value"
    if any(n == name and accessor for n, _, accessor, _, _ in members):
        return f"{name} is a getter or a setter"
    assigned = _self_writes(model, rel, c)
    if _EVERY in assigned or name in assigned and not built:
        return f"{name} is reassigned"
    if not _intact(model, rel, c, strict=False):
        return (f"the class {c.name} or an instance of it is changed after it is created or handed to "
                f"other code")
    return None


def _returns_value(model, fn: FunctionIR) -> bool:
    cache = model.cache.setdefault("jscls_returns", {})
    if id(fn) not in cache:
        cache[id(fn)] = any(n.get("k") == "return" and n.get("e") for n in nodes(fn.body))
    return cache[id(fn)]


def _proof_refusal(model, rel: str, c: ClassIR) -> str | None:
    """What else keeps a member of `c` from proving anything."""
    if c.extends is not None and c.extends.get("k") != "name":
        return f"the base class of {c.name} is not a plain name"
    members = _members(model, rel, c)
    if any(None in (static, accessor, computed) for _, static, accessor, computed, _ in members):
        return f"the class {c.name} has a member the frontend does not describe"
    if c.static_block is not False:
        return f"the class {c.name} has a static block"
    if any(accessor for _, _, accessor, _, _ in members):
        return f"the class {c.name} has a getter or a setter"
    if _new_target(model, rel, c):
        return f"the class {c.name} uses new.target"
    if _DESTRUCTURED in _self_writes(model, rel, c):
        return f"the class {c.name} takes `this` apart"
    if not _intact(model, rel, c, strict=True):
        return f"the class {c.name} or an instance of it is used in a way that is not followed"
    return None


def _self_writes(model, rel: str, c: ClassIR) -> set:
    """The names the code of the class assigns through `this` or `super`; holds None when any name
    may be set (a computed key, or `this` handed on)."""
    cache = model.cache.setdefault("jscls_self", {})
    key = id(c)
    if key in cache:
        return cache[key]
    out: set = set()
    for node, anc in _this_uses(model, rel, c):
        _self_use(node, anc, out)
    cache[key] = out
    return out


def _this_uses(model, rel: str, c: ClassIR) -> Iterator[tuple[dict, tuple]]:
    """(`this` or `super` name, its ancestors) in the code written in the lines of the class."""
    end = c.end_line or c.line
    bodies = []
    for fn in model.ir[rel].functions:
        if fn.id != model.ir[rel].top and c.line <= fn.line <= end:
            bodies.append(fn.body)
            bodies.append([{"k": "field", "init": v} for p in fn.params for v in default_values(p.pattern)])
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
                yield node, anc
            sub = anc + (node,)
            stack.extend((v, sub) for v in node.values() if isinstance(v, (dict, list)))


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
        out.add(_DESTRUCTURED)
        return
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


def _intact(model, rel: str, c: ClassIR, *, strict: bool) -> bool:
    """Is the class itself, and every instance the project makes of it, left as written? `strict`:
    is nothing else done with them than what can be followed?"""
    cache = model.cache.setdefault("jscls_intact", {})
    key = (id(c), hidden_writes(model), strict)
    if key not in cache:
        cache[key] = False  # a cycle proves nothing
        family = [(rel, c), *_subclasses(model, rel, c)]
        cache[key] = (all(_class_kept(model, r, x, strict=strict) for r, x in family)
                      and (not strict or all(class_lineage(model, r, x) is not None for r, x in family))
                      and _instances_kept(model, family, strict))
    return cache[key]


def _class_kept(model, rel: str, c: ClassIR, *, strict: bool) -> bool:
    """Only a declared class can be followed: its name is what every use of it goes through."""
    head, _, line = (c.sym or "").rpartition("@")
    if head != f"{rel}#{c.name}" or not line.isdigit():
        return False
    declared = any(n.get("k") == "var" and n.get("sym") == c.sym and (n.get("init") or {}).get("k") == "class"
                   for fn in model.ir[rel].functions for n in nodes(fn.body))
    return declared and not objuse.changed(model, ("var", rel, c.name, int(line)),
                                           strict="class" if strict else "code")


def _in_loops(body) -> set:
    """The ids of the nodes of `body` that sit in a loop."""
    return {id(n) for loop in nodes(body) if loop.get("k") == "loop" for n in nodes(loop)}


def _new_sites(model) -> dict:
    """{class key: [(file, function, `new` expr, parent, grandparent, in a loop)]} of the product."""
    key = ("jscls_new", hidden_writes(model))
    sites = model.cache.get(key)
    if sites is None:
        from checks.jsengine.bindings import origins  # bindings imports this module
        from checks.jsengine.options import walk_parents  # options imports bindings

        sites = model.cache[key] = {}
        for rel in sorted(model.ir):
            if unrun(model, rel):
                continue
            f = model.ir[rel]
            top = f.function(f.top)
            roots = [(fn, fn.body) for fn in f.functions]
            roots += [(None, [{"k": "field", "init": x.get("init")}]) for c in f.classes for x in c.fields]
            # an instance made in a default value, a base class expression or a decorator is held there
            roots += [(fn, [{"k": "field", "init": v} for p in fn.params for v in default_values(p.pattern)])
                      for fn in f.functions]
            roots += [(None, [e]) for e in objuse.class_expressions(model, rel)]
            for fn, body in roots:
                looped = _in_loops(body)
                for n, p, g in walk_parents(body):
                    if n.get("k") != "new":
                        continue
                    for o in origins(model, rel, n.get("callee") or {}, fn or top):
                        if o.kind == "class":
                            sites.setdefault(o.key, []).append((rel, fn, n, p, g, id(n) in looped))
    return sites


def _sites_of(model, family: list) -> list:
    index, out = _new_sites(model), {}
    for r, x in family:
        for key in _keys(r, x):
            out.update((id(s[2]), s) for s in index.get(key, []))
    return list(out.values())


def _instances_kept(model, family: list, strict: bool) -> bool:
    top = {rel: model.ir[rel].function(model.ir[rel].top) for rel in model.ir}
    return all(_instance_kept(model, r, fn or top[r], n, parent, grand, strict)
               for r, fn, n, parent, grand, _ in _sites_of(model, family))


def made_once(model, rel: str, cls: ClassIR) -> bool:
    """Is there provably one instance of `cls`, its subclasses included: one `new` in the project, at
    module level and not in a loop?"""
    cache = model.cache.setdefault("jscls_once", {})
    if id(cls) not in cache:
        family = [(rel, cls), *_subclasses(model, rel, cls)]
        sites = _sites_of(model, family)
        cache[id(cls)] = (len(sites) == 1 and sites[0][1] is not None
                          and sites[0][1].id == model.ir[sites[0][0]].top and not sites[0][5]
                          and all(_class_kept(model, r, x, strict=True) and not _new_target(model, r, x)
                                  for r, x in family))
    return cache[id(cls)]


def made_at_one_site(model, rel: str, cls: ClassIR) -> bool:
    """Is `cls`, its subclasses included, made by exactly one `new` in the project?"""
    return len(_sites_of(model, [(rel, cls), *_subclasses(model, rel, cls)])) == 1


def _instance_kept(model, rel, fn, n, parent, grand, strict) -> bool:
    """Is the instance made by `n` held where its uses can be checked, and left as made?"""
    mode = "instance" if strict else None
    if not isinstance(parent, dict):
        return False
    k = parent.get("k")
    if k == "member" and parent.get("obj") is n:  # `new C().m`: not written, not a way to the prototype
        above = grand if isinstance(grand, dict) else {}
        return prop_of(parent) not in _PROTOTYPE and above.get("k") != "unary" \
            and not (above.get("k") in ("assign", "assignx") and above.get("target") is parent)
    if k == "var" and parent.get("init") is n and parent.get("sym"):
        line = parent["sym"].rpartition("@")[2]
        return not objuse.changed(model, ("var", rel, parent.get("name"), int(line)), strict=mode)
    if k in ("assign",) and parent.get("value") is n:
        base, props = chain(parent.get("target"))
        if is_name(base, "module") and props[:1] == ("exports",):
            return not objuse.changed(model, ("export", rel, props[1] if len(props) > 1 else "default"), strict=mode)
        if is_name(base, "exports") and len(props) == 1:
            return not objuse.changed(model, ("export", rel, props[0]), strict=mode)
        return False
    if k == "expr" and any(x.name == "default" and x.value is not None for x in model.ir[rel].exports):
        return not objuse.changed(model, ("export", rel, "default"), strict=mode)
    return objuse.plain(model, rel, fn, n, (parent,), mode)


# -- methods: who calls them, and with what `this` ----------------------------------------------------

def _enclosing(model, rel: str, fn: FunctionIR) -> ClassIR | None:
    """The innermost class whose code holds `fn`."""
    held = [c for c in model.ir[rel].classes if c.line <= fn.line <= (c.end_line or c.line)]
    return max(held, key=lambda c: c.line) if held and fn.id != model.ir[rel].top else None


def _member_refs(model) -> tuple[dict, list]:
    """({property: [(file, function, class, member expr, parent, grandparent, in a loop)]}, the same
    for the accesses by a computed key) over the product."""
    found = model.cache.get("jscls_refs")
    if found is None:
        from checks.jsengine.options import walk_parents  # options imports bindings

        by_name: dict = {}
        computed: list = []
        for rel in sorted(model.ir):
            if unrun(model, rel):
                continue
            f = model.ir[rel]
            top = f.function(f.top)
            roots = [(fn, _enclosing(model, rel, fn), fn.body) for fn in f.functions]
            roots += [(fn, _enclosing(model, rel, fn), [{"k": "field", "init": v} for p in fn.params
                                                        for v in default_values(p.pattern)]) for fn in f.functions]
            roots += [(top, c, [{"k": "field", "init": x.get("init")}]) for c in f.classes for x in c.fields]
            for fn, cls, body in roots:
                looped = _in_loops(body)
                for n, p, g in walk_parents(body):
                    if n.get("k") != "member":
                        continue
                    ref = (rel, fn, cls, n, p, g, id(n) in looped)
                    name = prop_of(n)
                    (computed if name is None else by_name.setdefault(name, [])).append(ref)
        found = model.cache["jscls_refs"] = (by_name, computed)
    return found


def _owner_keys(model, ref) -> frozenset:
    """The classes the object a member is read from may be, or be an instance of; worked out once."""
    from checks.jsengine.bindings import origins  # bindings imports this module

    cache = model.cache.setdefault("jscls_owner", {})
    key = (id(ref[3]), bool(model.cache.get("js_proving")), hidden_writes(model))
    if key not in cache:
        rel, fn, _, node = ref[:4]
        cache[key] = frozenset(o.key for o in origins(model, rel, node.get("obj") or {}, fn)
                               if o.kind in ("new", "class"))
    return cache[key]


def _on_family(model, refs: list, family: list) -> list:
    """Those of `refs` whose object may be a class of the family or an instance of one."""
    keys = frozenset().union(*(_keys(r, c) for r, c in family))
    classes_ = {id(c) for _, c in family}
    out = []
    for ref in refs:
        owner = ref[3].get("obj") or {}
        if owner.get("k") == "name" and owner.get("id") in ("this", "super"):
            if id(ref[2]) in classes_:
                out.append(ref)
        elif not keys.isdisjoint(_owner_keys(model, ref)):
            out.append(ref)
    return out


def _family(model, rel: str, cls: ClassIR) -> list:
    return [*(class_lineage(model, rel, cls) or [(rel, cls)]), *_subclasses(model, rel, cls)]


def method_calls(model, rel: str, cls: ClassIR, name: str) -> list:
    """The direct calls `x.name()` on the class or its instances: (file, function, class, member,
    parent, grandparent, in a loop)."""
    family = _family(model, rel, cls)
    return _on_family(model, [ref for ref in _member_refs(model)[0].get(name, [])
                              if (ref[4] or {}).get("k") == "call" and ref[4].get("callee") is ref[3]], family)


def only_called(model, rel: str, cls: ClassIR, fn: FunctionIR) -> bool:
    """Is every call of the method `fn` known: every reference to it a direct call?"""
    family = _family(model, rel, cls)
    return calls_complete(model, rel, fn) and all(
        (ref[4] or {}).get("k") == "call" and ref[4].get("callee") is ref[3]
        for ref in _on_family(model, _member_refs(model)[0].get(fn.name, []), family))


def _bound_to_owner(ref) -> bool:
    """`x.name.bind(x)`."""
    node, parent, grand = ref[3], ref[4] or {}, ref[5] or {}
    args = grand.get("args") or []
    if not (parent.get("k") == "member" and parent.get("obj") is node and prop_of(parent) == "bind"
            and grand.get("k") == "call" and grand.get("callee") is parent and len(args) == 1):
        return False
    base, props = chain(args[0])
    of, of_props = chain(node.get("obj") or {})
    return (is_name(base) and is_name(of) and base.get("id") == of.get("id") and base.get("sym") == of.get("sym")
            and props == of_props)


def _refs_ok(model, rel: str, cls: ClassIR, name: str) -> bool:
    """Is every reference to the method a direct call on its own object, or bound to that object?"""
    cache = model.cache.setdefault("jscls_refs_ok", {})
    key = (id(cls), name)
    if key not in cache:
        cache[key] = False  # asked again while it is worked out: nothing is proven
        family = _family(model, rel, cls)
        cache[key] = all(
            (ref[4] or {}).get("k") == "call" and ref[4].get("callee") is ref[3] or _bound_to_owner(ref)
            for ref in _on_family(model, _member_refs(model)[0].get(name, []), family))
    return cache[key]


def _needs_this(model, rel: str, kind: str, value) -> bool:
    """Does the member run code that reads the `this` it is called with? An arrow function keeps the
    `this` it was made with."""
    f = model.ir[rel]
    if kind != "method":
        if value.get("k") != "func":
            return False
        value = f.function(value.get("ref"))
        if value is None or value.arrow:
            return False
    fns, done = [value], set()
    while fns:
        fn = fns.pop()
        if fn is None or fn.id in done:
            continue
        done.add(fn.id)
        for n in nodes([fn.body, *(v for p in fn.params for v in default_values(p.pattern))]):
            if n.get("k") == "name" and n.get("id") in ("this", "super") or n.get("k") == "unknown":
                return True
            if n.get("k") == "func":
                fns.append(f.function(n.get("ref")))
    return False


def calls_complete(model, rel: str, fn: FunctionIR) -> bool:
    """Can every call of the method `fn` be counted? True for what is not a method."""
    cls = next((c for c in model.ir[rel].classes if fn.id in c.methods), None)
    if cls is None or fn.name is None:
        return True
    lineage = class_lineage(model, rel, cls)
    if lineage is None or is_generator(fn) or any(_proof_refusal(model, r, c) for r, c in lineage):
        return False
    family = _family(model, rel, cls)
    by_name, computed = _member_refs(model)
    if any((ref[3].get("obj") or {}).get("id") == "super"
           for ref in _on_family(model, by_name.get(fn.name, []), family)):
        return False
    return _refs_ok(model, rel, cls, fn.name) and not _on_family(model, computed, family)


# -- the method that a call written in a class names ----------------------------------

_ABSENT = object()


def called_member(model, rel: str, callee: dict, this: tuple | None = None) -> list | None:
    """[(file, function, object)] that `this.m`, `super.m`, `this.x.m` or `Name.m`, written in the file
    `rel`, calls, for what the call may give (nothing is proven by it). An empty list when the class is
    the project's and the method cannot be told. None when the callee has another form or the method
    belongs to a package: it is read as any other call.

    `this` is the object, not the class the text stands in. `this` and the object returned with each
    function are (file, class, exact): the class of the object where it is known, or (not `exact`) the
    least it is. None: only the text tells."""
    obj, prop = callee.get("obj") or {}, callee.get("prop")
    if callee.get("k") != "member" or not isinstance(prop, str):
        return None
    if obj.get("k") == "name" and obj.get("id") not in ("this", "super"):
        return _of_type(model, rel, obj["id"], prop, declared=False)
    field = obj.get("prop") if obj.get("k") == "member" and is_name(obj.get("obj"), "this") else None
    if not (is_name(obj, "this") or is_name(obj, "super") or isinstance(field, str)):
        return None
    line = callee.get("line", 0)
    held = [c for c in model.ir[rel].classes if c.line <= line <= c.end_line]
    if not held:
        return None
    cls = max(held, key=lambda c: c.line)
    if sum(c.line == cls.line for c in held) > 1:
        return []
    if this is None or not _is_a(model, this[0], this[1], cls):
        this = (rel, cls, False)
    orel, ocls, exact = this
    if is_name(obj, "super"):  # the base of the class the text stands in
        return _on(_along(model, rel, cls, prop, own=False), this)
    if not exact and _redeclared(model, orel, ocls, field if field is not None else prop):
        return []
    if field is None:
        return _on(_along(model, orel, ocls, prop), this)
    kinds = _field_types(model, orel, ocls, field)
    if len(kinds) != 1:
        return [] if kinds else None
    ((where, kind),) = kinds
    return _of_type(model, where, kind, prop, declared=True)


def _on(found: list | None, this: tuple | None) -> list | None:
    return None if found is None else [(r, g, this) for r, g in found]


def _is_a(model, rel: str, cls: ClassIR, base: ClassIR) -> bool:
    for _ in range(MAX_BASES + 1):
        if cls is base:
            return True
        hit = _direct_base(model, rel, cls) if cls.extends is not None else None
        if hit is None:
            return False
        rel, cls = hit
    return False


def _redeclared(model, rel: str, cls: ClassIR, name: str) -> bool:
    """Does a class of the project that extends `cls` hold something of its own under `name`?"""
    from checks.jsengine.auth_nestjs import _constructor  # auth_nestjs imports this module

    for r, c in _subclasses(model, rel, cls):
        if _declared_here(model, r, c, name) is not _ABSENT:
            return True
        ctor = _constructor(model, r, c)
        if ctor is not None and any(p.name == name for p in ctor.params):
            return True
    return False


def _along(model, rel: str, cls: ClassIR, prop: str, own: bool = True) -> list | None:
    """The function `prop` of `cls` or of the nearest base that declares it; without `own`, of a base."""
    for _ in range(MAX_BASES + 1):
        if own:
            found = _declared_here(model, rel, cls, prop)
            if found is not _ABSENT:
                return found
        own = True
        if cls.extends is None:
            return []
        hit = _direct_base(model, rel, cls)
        if hit is None:
            base = cls.extends
            if base.get("k") == "call":
                base = base.get("callee") or {}
            found = _top_origins(model, rel, base)
            return None if found and all(o.kind == "npm" for o in found) else []
        rel, cls = hit
    return []


def _top_origins(model, rel: str, e: dict) -> list:
    from checks.jsengine.bindings import origins  # bindings imports this module

    return origins(model, rel, e, model.ir[rel].function(model.ir[rel].top))


def _declared_here(model, rel: str, cls: ClassIR, prop: str):
    """`prop` as this one class declares it: its functions, [] when it cannot be told, None for a value
    of a package, `_ABSENT` when the class does not name it."""
    f = model.ir[rel]
    for fid in cls.methods:
        g = f.function(fid)
        if g is not None and any(n.get("k") in ("assign", "assignx") and prop_of(n.get("target") or {}) == prop
                                 and is_name(n["target"].get("obj"), "this") for n in nodes(g.body)):
            return []
    methods = [g for fid in cls.methods if (g := f.function(fid)) is not None and g.name == prop]
    if methods:
        return [(rel, methods[-1])]
    fields = [x for x in cls.fields if x.get("name") == prop]
    if not fields:
        return _ABSENT
    init = fields[-1].get("init") or {}
    if init.get("k") == "func":
        g = f.function(init.get("ref"))
        return [(rel, g)] if g is not None else []
    if init.get("k") == "call":
        init = init.get("callee") or {}
    found = _top_origins(model, rel, init) if init else []
    if found and all(o.kind == "npm" for o in found):
        return None
    out = [(o.file, g) for o in found if o.kind == "func" and (g := model.ir[o.file].function(o.key)) is not None]
    return out if len(out) == len(found) else []


def _field_types(model, rel: str, cls: ClassIR, name: str) -> set:
    """{(file, type name)} that `this.<name>` of `cls` is declared as, or made with `new`."""
    from checks.jsengine.auth_nestjs import _constructor, read_lines  # auth_nestjs imports this module

    typed = r"(?<![.\w$])%s\s*[?!]?\s*:\s*([A-Za-z_$][\w$]*)(?=\s*(?:[<,)=|&;]|$))" % re.escape(name)
    out: set = set()
    for r, c in class_lineage(model, rel, cls) or [(rel, cls)]:
        f = model.ir[r]
        lines = read_lines(model, r)
        ctor = _constructor(model, r, c)
        scopes = [(ctor.line, ctor.end_line or ctor.line)] \
            if ctor is not None and any(p.name == name for p in ctor.params) else []
        fields = [x for x in c.fields if x.get("name") == name]
        if fields:
            scopes.append((c.line, c.end_line))
        for first, last in scopes:
            hit = re.search(typed, "\n".join(lines[first - 1:last]), re.M)
            if hit:
                out.add((r, hit.group(1)))
        made = [x.get("init") for x in fields]
        made += [n.get("value") for fid in c.methods if (g := f.function(fid)) is not None for n in nodes(g.body)
                 if n.get("k") in ("assign", "assignx") and prop_of(n.get("target") or {}) == name
                 and is_name(n["target"].get("obj"), "this")]
        out |= {(r, e["callee"]["id"]) for e in made
                if (e or {}).get("k") == "new" and is_name(e.get("callee"))}
    return out


def _of_type(model, rel: str, name: str, prop: str, declared: bool) -> list | None:
    """The function `prop` of the class `name` means in `rel`. `declared`: `name` is a type, so one that
    the project declares and that is no class (an interface) cannot be followed."""
    if sum(c.name == name for c in model.ir[rel].classes) > 1:
        return []
    found = find_class_named(model, rel, name)
    if found is not None:  # a declared type is the least the object is; a class named in the call is it
        return _on(_along(model, found[0], found[1], prop), (found[0], found[1], not declared))
    if not declared:
        return None
    for i in model.ir[rel].imports:
        if any(n.get("local") == name for n in i.names):
            return [] if i.spec.startswith(".") else None
    from checks.jsengine.auth_nestjs import read_lines

    # declared in the file, or a type parameter of a class of it
    own = re.search(r"\b(?:interface|type|class)\s+%s\b|\bclass\s+[\w$]+\s*<[^{]*?\b%s\b"
                    % (re.escape(name), re.escape(name)), "\n".join(read_lines(model, rel)))
    return [] if own else None
