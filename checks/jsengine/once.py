"""Is a router or an app one object? Its identity is the expression that creates it, so when that may
run more than once, what one object is given (`use`, routes, mounts) would be read as given to all.

A router made in a class (a field, the constructor or a method) is one only when there is provably one
instance: one `new`, subclasses included, at module level and not in a loop. One made by a function is
not one when the function is called more than once, or in a loop or an iteration callback.
"""
from __future__ import annotations

from checks.jsengine import classes
from checks.jsengine.common import call_sites, unrun
from checks.jsengine.exprs import default_values
from checks.jsengine.ir import FunctionIR, iter_calls

_ITERATORS = {"forEach", "map", "flatMap", "reduce", "filter"}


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
    if static:
        holder = _holder(model, rel, cls)
        return holder is not None and _repeats(model, rel, holder, set())
    return not classes.made_once(model, rel, cls)


def _creation_sites(model) -> dict:
    """{id(call or `new` expr): (file, function, class of the field it initialises, static field)}."""
    found = model.cache.get("js_creation_sites")
    if found is None:
        found = model.cache["js_creation_sites"] = {}
        for rel, f in model.ir.items():
            for fn in f.functions:
                defaults = [v for x in fn.params for v in default_values(x.pattern)]
                for c in [*iter_calls(fn), *_calls(defaults)]:  # a default is made anew on each call
                    found[id(c)] = (rel, fn, None, False)
            for cls in f.classes:
                for x in cls.fields:
                    for c in _calls(x.get("init")):
                        found[id(c)] = (rel, None, cls, classes._is_static(model, rel, cls, x.get("name") or ""))
    return found


def _calls(node):
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            if n.get("k") in ("call", "new"):
                yield n
            stack.extend(n.values())
        elif isinstance(n, list):
            stack.extend(n)


def _parents(model, rel: str) -> dict:
    """{fid: (the function it is written in, the call it is an argument of or None)}."""
    cache = model.cache.setdefault("js_fn_parents", {})
    if rel not in cache:
        from checks.jsengine.options import walk_parents  # options imports bindings

        out = cache[rel] = {}
        for fn in model.ir[rel].functions:
            for n, parent, _ in walk_parents(fn.body):
                if n.get("k") == "func":
                    passed = isinstance(parent, dict) and parent.get("k") == "call" and parent.get("callee") is not n
                    out[n.get("ref")] = (fn, parent if passed else None)
    return cache[rel]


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
        fn = _parents(model, rel).get(fn.id, (None, None))[0]
    return None


def _calls_of(model, rel: str, fn: FunctionIR) -> list:
    """[(file, function, call, in a loop)] for the calls of `fn` in the product, `require('x')()`
    included."""
    from checks.jsengine.bindings import resolve_function  # bindings imports classes

    index = model.cache.get("js_required_calls")
    if index is None:
        index = model.cache["js_required_calls"] = {}
        for r, f in model.ir.items():
            for g in f.functions:
                for c in iter_calls(g):
                    callee = c.get("callee") or {}
                    if c["k"] == "call" and callee.get("k") == "call" \
                            and (callee.get("callee") or {}).get("id") == "require":
                        hit = resolve_function(model, r, callee, g)
                        if hit:
                            index.setdefault((hit[0], hit[1].id), []).append((r, g, c))
    found = [*call_sites(model, rel, fn.id), *index.get((rel, fn.id), [])]
    return [(r, g, c, id(c) in classes._in_loops(g.body)) for r, g, c in found if not unrun(model, r)]


def _repeats(model, rel: str, fn: FunctionIR | None, seen: set) -> bool:
    """May `fn` run more than once?"""
    if fn is None or fn.id == model.ir[rel].top:
        return False
    if (rel, fn.id) in seen:
        return True
    seen = seen | {(rel, fn.id)}
    owner = _method_of(model, rel, fn)
    if owner is not None:
        cls, method = owner
        if method.name is None:
            return not classes.made_once(model, rel, cls)
        if not classes._is_static(model, rel, cls, method.name) and not classes.made_once(model, rel, cls):
            return True
        calls = classes.method_calls(model, rel, cls, method.name)
        return len(calls) > 1 or any(ref[6] or _repeats(model, ref[0], ref[1], seen) for ref in calls)
    calls = _calls_of(model, rel, fn)
    if len(calls) > 1:
        return True
    if calls:
        r, caller, _, looped = calls[0]
        return looped or _repeats(model, r, caller, seen)
    parent, passed_to = _parents(model, rel).get(fn.id, (None, None))
    if passed_to is not None and (passed_to.get("callee") or {}).get("prop") in _ITERATORS:
        return True
    return _repeats(model, rel, parent, seen)
