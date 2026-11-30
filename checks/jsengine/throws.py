"""Does the project ever throw or reject with nothing?

`catch (e) { next(e) }` is an error pass to the error handler only when `e` is a value. A project
that contains `throw undefined`, `throw null`, `reject()`, `Promise.reject(undefined)` and the like
may hand `next` an empty error, which Express treats as no error: the request goes on to the route.
The scan covers the non-test files and runs once per model. A thrown variable that happens to be
empty cannot be seen: a documented limit.
"""
from __future__ import annotations

from checks.jsengine.exprs import is_name, is_null, is_undefined, is_test_file, nodes, prop_of


def _empty(e) -> bool:
    return is_null(e) or is_undefined(e) or (isinstance(e, dict) and e.get("k") == "unary" and e.get("op") == "void")


def _empty_reject(n) -> bool:
    callee = n.get("callee") or {}
    bare = is_name(callee, "reject")
    member = callee.get("k") == "member" and prop_of(callee) == "reject" and is_name(callee.get("obj"), "Promise")
    args = n.get("args") or []
    return (bare or member) and (not args or _empty(args[0]))


def may_throw_nothing(model) -> bool:
    got = model.cache.get("jsflow_empty_throws")
    if got is None:
        got = False
        for rel, f in model.ir.items():
            if is_test_file(rel):
                continue
            for fn in f.functions:
                for n in nodes(fn.body):
                    k = n.get("k")
                    if (k == "throw" and _empty(n.get("e"))) or (k == "call" and _empty_reject(n)):
                        got = True
                        break
                if got:
                    break
            if got:
                break
        model.cache["jsflow_empty_throws"] = got
    return got
