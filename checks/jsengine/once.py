"""Is a router or an app one object? Its identity is the expression that creates it, so when that may
run more than once, what one object is given (`use`, routes, mounts) would be read as given to all.

A router made in a class (a field, the constructor or a method) is one only when there is provably one
instance: one `new`, subclasses included, at module level and not in a loop. One made by a function is
not one when the function may run more than once: two calls, a call in a loop or a class field, or any
use of the function other than a direct call, an import or an export.

One exception keeps the paths of an ordinary factory: a router made in a plain function, given
everything it is given there, and handed on only by returning it, is a copy of its own for each call,
and each copy is given the same (`own_copies`).
"""
from __future__ import annotations

from checks.jsengine import classes, objuse
from checks.jsengine.common import unrun
from checks.jsengine.exprs import chain, default_values, is_name, nodes, prop_of
from checks.jsengine.ir import FunctionIR
from checks.jsengine.options import walk_parents

_ITERATORS = {"forEach", "map", "flatMap", "reduce", "filter"}
_REBINDS = {"call", "apply", "bind"}


def shared(model, origin) -> bool:
    """May more than one object stand behind the router `origin`?"""
    if origin.kind == "method" and origin.base is not None:
        return shared(model, origin.base)
    if origin.site is None:
        return False
    place = _creation_sites(model).get(id(origin.site))
    if place is None:
        return False
    rel, fn, cls, static = place
    if cls is None:
        return _repeats(model, rel, fn, set())
    if static is None:  # the frontend does not say what the field belongs to
        return True
    if static:
        holder = _holder(model, rel, cls)
        return holder is not None and _repeats(model, rel, holder, set())
    return not classes.made_once(model, rel, cls)


def _roots(model, rel: str):
    """(function it is evaluated in, node, in a class field) for all the code of a file."""
    f = model.ir[rel]
    top = f.function(f.top)
    for fn in f.functions:
        yield fn, fn.body, False
        defaults = [{"k": "field", "init": v} for p in fn.params for v in default_values(p.pattern)]
        if defaults:  # a default is evaluated anew on each call
            yield fn, defaults, False
    for c in f.classes:
        for x in c.fields:
            yield top, [{"k": "field", "init": x.get("init")}], True
    for e in objuse.class_expressions(model, rel):
        yield top, [e], False


def _creation_sites(model) -> dict:
    """{id(call or `new` expr): (file, function, class of the field it initialises, static field)}."""
    found = model.cache.get("js_creation_sites")
    if found is None:
        found = model.cache["js_creation_sites"] = {}
        for rel, f in model.ir.items():
            for fn, body, in_field in _roots(model, rel):
                if not in_field:
                    for c in _calls(body):
                        found[id(c)] = (rel, fn, None, False)
            for cls in f.classes:
                for x in cls.fields:
                    for c in _calls(x.get("init")):
                        found[id(c)] = (rel, None, cls, x.get("static"))
    return found


def _calls(node):
    return (n for n in nodes(node) if n.get("k") in ("call", "new"))


def _parents(model, rel: str) -> dict:
    """{fid: (the function it is written in, how its value is held, the call it is an argument of)}.
    Held: "declared" (a variable, an export, called on the spot), "arg", or "held" (anything else:
    what calls it cannot be counted)."""
    cache = model.cache.setdefault("js_fn_parents", {})
    if rel not in cache:
        out = cache[rel] = {}
        for fn in model.ir[rel].functions:
            exported = _exported_values(fn)
            for n, p, _ in walk_parents(fn.body):
                if n.get("k") != "func":
                    continue
                k = p.get("k") if isinstance(p, dict) else None
                if k == "call" and p.get("callee") is not n:
                    held = "arg"
                elif (k == "call" or k == "var" and p.get("init") is n or k == "expr" and p.get("e") is n
                      or k == "assign" and (is_name(p.get("target")) or _is_export(p.get("target")))
                      or id(n) in exported):
                    held = "declared"
                else:
                    held = "held"
                out[n.get("ref")] = (fn, held, p if held == "arg" else None)
    return cache[rel]


def _is_export(target) -> bool:
    base, props = chain(target)
    return is_name(base, "exports") and len(props) == 1 or is_name(base, "module") and props[:1] == ("exports",)


def _exported_values(fn: FunctionIR) -> set:
    """The ids of the values of an object literal that is what the module exports."""
    return {id(pr.get("value")) for st in nodes(fn.body)
            if st.get("k") == "assign" and _is_export(st.get("target")) and (st.get("value") or {}).get("k") == "obj"
            for pr in st["value"].get("props") or []}


def _holder(model, rel: str, cls) -> FunctionIR | None:
    """The function a class is declared in, when it is not the module body."""
    top = model.ir[rel].top
    for fn in model.ir[rel].functions:
        if fn.id != top and fn.id not in cls.methods and fn.line <= cls.line <= (fn.end_line or fn.line):
            return fn
    return None


def _method_of(model, rel: str, fn: FunctionIR):
    """(class, method) when `fn` is a method, or is written inside one."""
    seen = set()
    while fn is not None and fn.id not in seen:
        seen.add(fn.id)
        cls = next((c for c in model.ir[rel].classes if fn.id in c.methods), None)
        if cls is not None:
            return cls, fn
        fn = _parents(model, rel).get(fn.id, (None,))[0]
    return None


def _is_require(n) -> bool:
    return n.get("k") == "call" and is_name(n.get("callee"), "require")


def _is_import(n, p) -> bool:
    """`const x = require('./m')` and `.y` of it: the name is followed from where it is used."""
    cur = n
    while cur.get("k") == "member":
        cur = cur.get("obj") or {}
    return _is_require(cur) and p.get("k") == "var"


def _uses(model) -> tuple[dict, set]:
    """({(file, fid): [(file, function, call, in a loop, in a class field)]}, the functions whose
    value is used in another way, so that what calls them cannot be counted) over the product."""
    found = model.cache.get("js_fn_uses")
    if found is None:
        from checks.jsengine.bindings import resolve_function  # bindings imports classes

        calls: dict = {}
        escaped: set = set()
        for rel in sorted(model.ir):
            if unrun(model, rel):
                continue
            exported = set().union(*(_exported_values(fn) for fn in model.ir[rel].functions), set())
            for fn, body, in_field in _roots(model, rel):
                looped = classes._in_loops(body)
                for n, p, _ in walk_parents(body):
                    k = n.get("k")
                    if not isinstance(p, dict):
                        continue
                    if k in ("call", "new"):
                        callee = n.get("callee") or {}
                        if callee.get("k") in ("name", "member", "call"):
                            hit = resolve_function(model, rel, callee, fn)
                            if hit:
                                calls.setdefault((hit[0], hit[1].id), []).append(
                                    (rel, fn, n, id(n) in looped, in_field))
                    if not (k == "name" and n.get("id") not in ("this", "super", "require", "module", "exports")
                            and not str(n.get("sym") or "").startswith("npm:")
                            or k == "member" and prop_of(n) is not None or _is_require(n)):
                        continue
                    pk = p.get("k")
                    if (pk in ("call", "new") and p.get("callee") is n  # a direct call
                            or pk == "expr" and p.get("e") is n  # thrown away, or `export default x`
                            or pk in ("assign", "assignx") and (p.get("target") is n or _is_export(p.get("target")))
                            or id(n) in exported or _is_import(n, p) or _is_require(n) and pk == "member"):
                        continue
                    hit = resolve_function(model, rel, n, fn)
                    if hit:
                        escaped.add((hit[0], hit[1].id))
        found = model.cache["js_fn_uses"] = (calls, escaped)
    return found


def _returns(fn: FunctionIR) -> bool:
    return any(n.get("k") == "return" and n.get("e") for n in nodes(fn.body))


def _in_constructor(model, rel: str, fn: FunctionIR) -> bool:
    owner = _method_of(model, rel, fn)
    return owner is not None and owner[1].name is None


def _repeats(model, rel: str, fn: FunctionIR | None, seen: set) -> bool:
    """May `fn` run more than once?"""
    if fn is None or fn.id == model.ir[rel].top:
        return False
    if (rel, fn.id) in seen:
        return True
    seen = seen | {(rel, fn.id)}
    cls = next((c for c in model.ir[rel].classes if fn.id in c.methods), None)
    if cls is not None:
        if fn.name is None:  # the constructor
            return not classes.made_once(model, rel, cls)
        if fn.static is not True and not classes.made_once(model, rel, cls):
            return True
        if not classes.only_called(model, rel, cls, fn):
            return True
        refs = classes.method_calls(model, rel, cls, fn.name)
        if len(refs) > 1:
            return True
        for r, g, holder, _, _, _, looped in refs:
            in_field = g.id == model.ir[r].top and holder is not None
            if looped or in_field or _returns(fn) and _in_constructor(model, r, g) or _repeats(model, r, g, seen):
                return True
        return False
    calls, escaped = _uses(model)
    here = calls.get((rel, fn.id), [])
    parent, held, passed_to = _parents(model, rel).get(fn.id, (None, "held", None))
    if (rel, fn.id) in escaped or held == "held" or len(here) > 1:
        return True
    if here:
        r, caller, _, looped, in_field = here[0]
        if looped or in_field or _returns(fn) and _in_constructor(model, r, caller):
            return True
        return _repeats(model, r, caller, seen)
    if passed_to is not None and (passed_to.get("callee") or {}).get("prop") in _ITERATORS:
        return True
    return _repeats(model, rel, parent, seen)


# -- copies that are given the same -----------------------------------------------------------------

def _local_router(model, rel: str, fn: FunctionIR, site) -> str | None:
    """The sym of the variable of `fn` that is declared with the router `site` makes."""
    return next((n.get("sym") for n in nodes(fn.body) if n.get("k") == "var" and n.get("init") is site), None)


def _handed_on(model, rel: str, fn: FunctionIR, sym: str) -> set | None:
    """The syms of the variables of `fn` that the router in `sym` is mounted on; None when it is used
    in any way but: a method called on it, returned, or mounted with `use` / `route`."""
    for g, body, _ in _roots(model, rel):
        if g is not fn and any(n.get("k") == "name" and n.get("sym") == sym for n in nodes(body)):
            return None
    parents = {id(n): p for n, p, _ in walk_parents(fn.body)}
    mounted: set = set()
    for n in nodes(fn.body):
        if n.get("k") != "name" or n.get("sym") != sym:
            continue
        p = parents.get(id(n)) or {}
        if p.get("k") == "return" and p.get("e") is n:
            continue
        if p.get("k") == "call" and any(a is n for a in p.get("args") or []):
            callee = p.get("callee") or {}
            base = callee.get("obj") or {}
            while base.get("k") == "call":
                base = (base.get("callee") or {}).get("obj") or {}
            if callee.get("prop") not in ("use", "route") or not is_name(base) or not base.get("sym"):
                return None
            mounted.add(base["sym"])
            continue
        cur, called = n, False
        while p.get("k") == "member" and p.get("obj") is cur:
            above = parents.get(id(p)) or {}
            if prop_of(p) == "locals" and cur is n:  # `app.locals.x`: data, not routing
                called = None
                break
            if above.get("k") != "call" or above.get("callee") is not p or prop_of(p) in _REBINDS:
                return None
            cur, called = above, True
            p = parents.get(id(cur)) or {}
        if called is None:
            continue
        if not called or not (p.get("k") in ("expr", "return") and p.get("e") is cur):
            return None
    return mounted


def own_copies(model, origins: dict, events: dict, events_fit) -> set:
    """Those of the router identities `origins` ({identity: origin}) where every call of the factory
    makes a copy of its own that is given the same: the router is a variable of a plain function,
    every event on it is written in that function (`events_fit` says whether what they are given is
    the same for every call), and the function hands it on only by returning it or mounting it on
    another such router."""
    found: dict = {}  # identity -> ((file, fid, sym), the syms it is mounted on)
    for key, origin in origins.items():
        if origin.kind == "method" or origin.site is None:
            continue
        place = _creation_sites(model).get(id(origin.site))
        if place is None:
            continue
        rel, fn, cls, _ = place
        if cls is not None or fn is None or fn.id == model.ir[rel].top or _method_of(model, rel, fn) is not None:
            continue
        sym = _local_router(model, rel, fn, origin.site)
        mounted = _handed_on(model, rel, fn, sym) if sym else None
        if mounted is None:
            continue
        here = events.get(key, [])
        if all((e.fn_file, e.fn.id) == (rel, fn.id) for e in here) and events_fit(here):
            found[key] = ((rel, fn.id, sym), mounted)
    while True:  # mounted only on routers that are copies of their own too
        good = {where for where, _ in found.values()}
        bad = [key for key, ((rel, fid, _), mounted) in found.items()
               if any((rel, fid, s) not in good for s in mounted)]
        if not bad:
            return set(found)
        for key in bad:
            del found[key]
