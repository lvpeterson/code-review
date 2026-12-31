"""A project method that only builds route addresses: `def title_path(x) = x.a? ? a_path(x) : b_path(x)`. It is as good
as a route helper, but only where that is proven from its body for every value it can return."""
from __future__ import annotations

from languages.ruby.engine.ir import Expr, MethodIR, Stmt
from languages.ruby.engine.route_names import in_table, is_direct, is_route
from languages.ruby.engine.solver import _stmts
from languages.ruby.engine.solver_resolve import Resolver
from languages.ruby.engine.taint import mentioned

MAX_DEPTH = 4
_HELPERS = ("url_helpers", "main_app")


def _body(resolver: Resolver, cls: str) -> list:
    """The class-level statements of a class or module and of its ancestors."""
    return [s for a in resolver.project.ancestors(cls) if a in resolver.project.classes
            for d in resolver.project.classes[a].defs for s in [*d.body, *d.concern_included]]


def url_module(resolver: Resolver, cls: str) -> bool:
    """The module has the url helpers itself."""
    return any(x.kind == "call" and x.name == "url_helpers" for x in mentioned(_body(resolver, cls)))


def module_helper(resolver: Resolver, cls: str, name: str) -> list:
    """The definitions `Cls.name` runs."""
    hit = resolver.lookup(cls, name, True, 0)
    if hit is None and resolver.is_module(cls):
        itself = resolver.members(cls).module_function \
            or any(x.kind == "call" and x.name == "extend" and any(a.kind == "self" for a in x.args)
                   for x in mentioned(_body(resolver, cls)))
        hit = resolver.lookup(cls, name, False, 0) if itself else None
    return [(m, cls) for m in hit[1]] if hit is not None else []


def _results(stmts: list) -> list | None:
    """What the last statement of `stmts` gives, None when that is not a plain expression (None: `nil`)."""
    if not stmts:
        return []
    s: Stmt = stmts[-1]
    if s.kind == "return":
        return []           # every `return` is read on its own
    if s.kind == "expr":
        return [s.expr]
    arms = [s.then, s.orelse] if s.kind == "if" else [c.then for c in s.then] + [s.orelse] if s.kind == "case" else None
    if arms is None:
        return None
    out: list = []
    for arm in arms:
        found = _results(arm)
        if found is None:
            return None
        out += found
    return out


def wraps_translation(resolver: Resolver, name: str, cls: str | None) -> bool:
    """Every method of the project that a bare `t` may run gives back what `t` gave it."""
    hit = resolver.lookup(cls, name, False, 1) if cls else None
    defs = hit[1] if hit else [m for m, _, _ in resolver.bare(name, cls)]
    for method in defs:
        given = {str(s.target.value) for s in _stmts(method.body)
                 if s.kind == "assign" and s.target.kind == "lvar" and _translated(s.expr, set())}
        found = _results(method.body)
        if found is None or method.partial:
            return False
        found += [s.expr for s in _stmts(method.body) if s.kind == "return"]
        if not all(e is None or _translated(e, given) for e in found):
            return False
    return True


def _translated(e: Expr | None, given: set) -> bool:
    while e is not None and e.kind == "call" and e.name in ("html_safe", "freeze", "to_s") and e.receiver is not None:
        e = e.receiver
    if e is None:
        return False
    return e.kind == "lvar" and str(e.value) in given or e.kind == "call" and e.name in ("t", "translate", "super") \
        or e.kind == "other" and e.value == "super"


def only_routes(resolver: Resolver, method: MethodIR, cls: str | None, safe_url, depth: int = 0) -> bool:
    """Every value `method` returns is what a route helper gives. `safe_url(call)`: its host is not chosen by data."""
    if depth > MAX_DEPTH or method.partial:
        return False
    found = _results(method.body)
    if found is None:
        return False
    found += [s.expr for s in _stmts(method.body) if s.kind == "return"]
    if any(x.kind == "other" and x.value == "return" for x in mentioned(method.body)):
        return False
    return all(_route(resolver, e, method, cls, safe_url, depth) for e in found)


def _route(resolver: Resolver, e: Expr | None, method: MethodIR, cls: str | None, safe_url, depth: int) -> bool:
    if e is None or e.kind == "nil":
        return True
    if e.kind == "other" and e.value in ("conditional", "if", "unless") and len(e.args) > 1:
        return all(_route(resolver, a, method, cls, safe_url, depth) for a in e.args[1:])
    if e.kind == "other" and e.value == "super":
        name, r = "super", None
    elif e.kind == "call":
        name, r = e.name, e.receiver
    else:
        return False
    above = name == "super"
    if above:
        name = method.name
    if not name.endswith(("_path", "_url")):
        return False
    if r is not None and r.kind != "self" and not (r.kind == "call" and r.name in _HELPERS):
        return False
    if name.endswith("_url") and (e.kind != "call" or not safe_url(e)     # an argument may bring the host
                                  or any(a.kind not in ("str", "sym", "int", "const", "hash") for a in e.args)):
        return False
    if above:
        anc = resolver.project.ancestors(cls) if cls else []
        after = anc[anc.index(method.owner) + 1:] if method.owner in anc else []
        defs = [(m, cls) for a in after for m in resolver.members(a).inst.get(name, [])]
    elif r is not None and r.kind == "call":
        return not is_direct(resolver.project, name)
    else:
        hit = resolver.lookup(cls, name, False, len(e.args)) if cls else None
        defs = [(m, cls) for m in hit[1]] if hit else [(m, c) for m, c, _ in resolver.bare(name, cls)]
        if not defs and cls and resolver.defines(cls, name):
            return False
    if not defs:
        return is_route(resolver, name)
    if not above and (in_table(resolver.project, name) or is_direct(resolver.project, name)):
        return False
    return all(only_routes(resolver, m, c, safe_url, depth + 1) for m, c in defs)
