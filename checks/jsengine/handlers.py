"""The function behind a route handler argument, and the calls wrapped around it.

`asyncHandler(fn)` and `withA(withB(fn))` are unwrapped to the innermost first-party function. This
says which code handles a route; it says nothing about authentication: a wrapper around an Express,
Hono or Koa handler adds no protection.
"""
from __future__ import annotations

from dataclasses import dataclass

from checks.jsengine.bindings import Origin, origins, resolve_function, resolve_value
from checks.jsengine.exprs import is_name, prop_of
from checks.jsengine.ir import FunctionIR, iter_calls

MAX_WRAPPERS = 5


@dataclass
class Wrapper:
    file: str
    call: dict  # the wrapper call expression
    fn: FunctionIR  # function the call is written in
    origins: list[Origin]  # of the callee
    closure: tuple[str, FunctionIR] | None  # function a first-party wrapper returns
    param: str | None  # wrapper parameter that receives the inner handler


@dataclass
class Handler:
    file: str
    fn: FunctionIR  # innermost first-party handler
    wrappers: list[Wrapper]  # outermost first


def resolve_handler(model, file: str, expr: dict, fn: FunctionIR) -> Handler | None:
    """The handler `expr` (written in `fn` of `file`) stands for; None when it cannot be told."""
    return _resolve(model, file, expr, fn, 0)


def _resolve(model, file, expr, fn, depth) -> Handler | None:
    if depth > MAX_WRAPPERS:
        return None
    r = resolve_value(model, file, expr, fn, deep=True)
    if r is not None:
        e, efile, efn = r
        if e.get("k") == "func":
            f = model.ir[efile].function(e.get("ref"))
            return Handler(efile, f, []) if f else None
        if e.get("k") == "call":
            return _unwrap(model, efile, e, efn, depth)
    found = resolve_function(model, file, expr, fn)
    return Handler(found[0], found[1], []) if found else None


def _unwrap(model, file, call, fn, depth) -> Handler | None:
    callee, args = call.get("callee") or {}, call.get("args") or []
    if callee.get("k") == "member" and prop_of(callee) == "bind":
        # the receiver rules for `.bind` are those of the origins
        found = resolve_function(model, file, call, fn)
        return Handler(found[0], found[1], []) if found else None
    inner = [(i, h) for i, a in enumerate(args) if (h := _resolve(model, file, a, fn, depth + 1)) is not None]
    if not inner:
        found = resolve_function(model, file, call, fn)
        return Handler(found[0], found[1], []) if found else None
    if len(inner) != 1:
        return None
    index, handler = inner[0]
    closure, param = None, None
    target = resolve_function(model, file, callee, fn)
    if target is not None:
        rel, f = target
        if index < len(f.params):
            param = f.params[index].name
        closure = _returned(model, rel, f)
    wrapper = Wrapper(file, call, fn, origins(model, file, callee, fn), closure, param)
    if len(handler.wrappers) >= MAX_WRAPPERS:
        return None
    return Handler(handler.file, handler.fn, [wrapper, *handler.wrappers])


def _returned(model, rel, f: FunctionIR) -> tuple[str, FunctionIR] | None:
    """The one function `f` returns."""
    top = f.body
    returns = [s for s in top if s.get("k") == "return" and s.get("e")]
    if len(returns) != 1:
        return None
    e = returns[0]["e"]
    if is_name(e):  # `function inner() {..}; return inner`
        found = resolve_function(model, rel, e, f)
        return found
    if e.get("k") != "func":
        return None
    g = model.ir[rel].function(e.get("ref"))
    return (rel, g) if g else None
