"""The few forms of a `Rack::Attack.throttle` block that are read as a limit. Nothing is evaluated beyond them.

    req.ip                                               the client address, on every request
    req.ip if <path / method comparisons with literals>  joined by `&&` (also written `if ... end`)
    req.ip if helper(req, LIST)                          a list of `{ controller:, action: }` pairs, and a project
                                                         helper that recognises the path and looks the pair up in it

`read` answers 'covered', 'other' (read completely, not for this request), 'skip' (not for this request, the rest
is not read) or 'doubt' with the reason. Anything not written above is 'doubt'.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from languages.ruby.engine.ir import Expr

_VERBS = {"get?", "post?", "put?", "patch?", "delete?", "head?", "options?"}
_READS_ONLY = {"include?", "member?", "any?", "all?", "each", "map", "flat_map", "+", "freeze", "dup", "to_set", "==",
               "size", "length", "count", "empty?", "first", "last"}
_CLIENT_CHOSEN = {"params", "POST", "GET", "env", "get_header", "user_agent", "cookies", "headers", "session"}


@dataclass
class Request:
    path: str                     # a sample path of the route
    verb: str
    prefix: str | None            # the fixed start of a path with a parameter, None for a fixed path
    pair: tuple[str, str] | None  # (controller, action) of a Rails route


def _name(e: Expr) -> str:
    """The constant, local variable or bare call that `e` names, else ''."""
    if e.kind == "const":
        return str(e.value).split("::")[-1]
    if e.kind == "lvar":
        return str(e.value)
    return e.name if e.kind == "call" and e.receiver is None and not e.args and e.block is None else ""


def changed_names(stmts_exprs) -> tuple[dict[str, int], set[str]]:
    """(how often each name is assigned, names some call may change) over (statement, its expressions) of one file."""
    assigned: dict[str, int] = {}
    changed: set[str] = set()
    for s, exprs in stmts_exprs:
        t = s.target
        if s.kind in ("assign", "opassign") and t is not None:
            if t.kind in ("const", "lvar"):
                assigned[_name(t)] = assigned.get(_name(t), 0) + (2 if s.kind == "opassign" else 1)
            elif t.kind == "call" and t.receiver is not None:
                changed.add(_name(t.receiver))           # `LIST[0] = x`
        for e in exprs:
            if e.kind == "call" and e.receiver is not None and e.name not in _READS_ONLY:
                changed.add(_name(e.receiver))
    changed.discard("")
    return assigned, changed


class _Block:
    def __init__(self, limits, reg, req: Request):
        self.limits, self.reg, self.req = limits, reg, req
        self.var = reg.block.params[0] if reg.block.params else ""

    # -- the request ---------------------------------------------------------------------------------------------------
    def is_req(self, e: Expr | None) -> bool:
        return e is not None and _name(e) == self.var != "" and e.kind != "const"

    def of_req(self, e: Expr | None, names) -> bool:
        return e is not None and e.kind == "call" and e.name in names and self.is_req(e.receiver) and not e.args

    # -- literals ------------------------------------------------------------------------------------------------------
    def definition(self, e: Expr) -> Expr | None:
        """What a constant or local variable holds, when it is set once and never changed."""
        name = _name(e)
        local = e.kind != "const" and name in self.reg.local
        assigned, changed = self.limits.changes(self.reg.file if local else None)
        if not name or name in changed or assigned.get(name) != 1:
            return None
        return self.reg.local.get(name) if local else self.limits.consts.get(name) if e.kind == "const" else None

    def literal(self, e: Expr, depth: int = 0):
        if e.kind in ("str", "sym"):
            return str(e.value) if e.value is not None else None
        if _name(e) in self.reg.env and e.kind != "const":   # the variable of an `each` over a literal list
            return self.reg.env[_name(e)]
        if e.kind == "regex":
            return _regex(e.value)
        got = self.definition(e) if depth < 3 and _name(e) else None
        return self.literal(got, depth + 1) if got is not None else None

    def strings(self, e: Expr, depth: int = 0) -> list | None:
        if e.kind == "call" and e.name in ("freeze", "to_set") and e.receiver is not None:
            return self.strings(e.receiver, depth + 1)
        if e.kind == "array":
            out = [self.literal(a) for a in e.args]
            return out if all(isinstance(x, str) for x in out) else None
        got = self.definition(e) if depth < 3 and _name(e) else None
        return self.strings(got, depth + 1) if got is not None else None

    def pairs(self, e: Expr, depth: int = 0) -> list | None:
        """A literal list of `{ controller:, action: }`, a name holding one, or `+` of such."""
        if depth > 4:
            return None
        if e.kind == "call" and e.name in ("freeze", "to_set") and e.receiver is not None:
            return self.pairs(e.receiver, depth + 1)
        if e.kind == "call" and e.name == "+" and e.receiver is not None and len(e.args) == 1:
            a, b = self.pairs(e.receiver, depth + 1), self.pairs(e.args[0], depth + 1)
            return None if a is None or b is None else a + b
        if e.kind == "array":
            out = [self.pair(a) for a in e.args]
            return None if None in out else out
        got = self.definition(e) if _name(e) else None
        return self.pairs(got, depth + 1) if got is not None else None

    def pair(self, e: Expr, depth: int = 0) -> tuple[str, str] | None:
        if e.kind == "hash":
            if set(e.kwargs) != {"controller", "action"}:
                return None
            c, a = self.literal(e.kwargs["controller"]), self.literal(e.kwargs["action"])
            return (c.strip("/"), a) if isinstance(c, str) and isinstance(a, str) else None
        got = self.definition(e) if depth < 2 and _name(e) else None
        return self.pair(got, depth + 1) if got is not None else None

    # -- the condition -------------------------------------------------------------------------------------------------
    def atom(self, e: Expr) -> bool | None:
        """One path / method comparison: whether it holds for the request, None when it is not one."""
        if self.of_req(e, _VERBS):
            return self.req.verb == e.name[:-1].upper()
        if e.kind != "call" or e.receiver is None or len(e.args) < 1:
            return None
        name, left, right = e.name, e.receiver, e.args[0]
        paths = ("path", "path_info")
        if name == "==" and self.of_req(right, paths + ("request_method", "method")):
            left, right = right, left
        if name == "==" and self.of_req(left, ("request_method", "method")):
            v = self.literal(right)
            return v == self.req.verb if isinstance(v, str) else None
        if "{" in self.req.path:
            return None
        if name == "==" and self.of_req(left, paths):
            return self.equals([self.literal(right)])
        if name in ("include?", "member?") and self.of_req(right, paths):
            return self.equals(self.strings(left) or [None])
        if name in ("match?", "match", "=~") and len(e.args) == 1:
            if self.of_req(right, paths):
                left, right = right, left
            pat = self.literal(right)
            if self.req.prefix is not None or not self.of_req(left, paths) or not isinstance(pat, re.Pattern):
                return None
            return bool(pat.search(self.req.path))
        args = [self.literal(a) for a in e.args]
        if not self.of_req(left, paths) or not all(isinstance(a, str) for a in args):
            return None
        fixed = self.req.prefix
        if name in ("start_with?", "starts_with?"):
            if fixed is None:
                return self.req.path.startswith(tuple(args))
            if fixed.startswith(tuple(args)):
                return True
            return None if any(a.startswith(fixed) for a in args) else False
        if name in ("end_with?", "ends_with?"):
            return self.req.path.endswith(tuple(args)) if fixed is None else None
        if name == "include?" and len(args) == 1:
            if fixed is None:
                return args[0] in self.req.path
            return True if args[0] in fixed else None
        return None

    def equals(self, values: list) -> bool | None:
        if not all(isinstance(v, str) for v in values):
            return None
        if self.req.prefix is None:
            return self.req.path in values
        return None if any(v.startswith(self.req.prefix) for v in values) else False

    # -- the helper with a list of routes ------------------------------------------------------------------------------
    def helper(self, e: Expr):
        """('covered' | 'other' | 'doubt', reason) for `helper(req, LIST)`."""
        m = self.method(e)
        if m is None:
            return "doubt", f"its condition calls `{e.name}`, which was not found"
        roles, lists = [], []
        for a in e.args:
            if self.is_req(a):
                roles.append("req")
            elif self.of_req(a, ("path", "path_info")):
                roles.append("path")
            elif self.of_req(a, ("request_method", "method")):
                roles.append("method")
            else:
                roles.append("list")
                lists.append(self.pairs(a))
        if len(lists) != 1 or lists[0] is None or e.kwargs or e.block is not None or self.req.pair is None:
            return "doubt", (f"`{e.name}` does not get the request and one list of routes that is written out and "
                             "never changed")
        if len(m.params) != len(roles) or not self.plain_shape(m.body, dict(zip(m.params, roles))):
            return "doubt", (f"`{e.name}` is not of the plain form: recognise the path with the request's method, "
                             "then look the controller and action up in the list")
        return ("covered" if self.req.pair in lists[0] else "other"), ""

    def method(self, e: Expr):
        project = self.limits.project
        if e.receiver is not None:
            cls = project.resolve_const(str(e.receiver.value), [])
            if cls is None:
                return None
            return project.find_method(cls, e.name, singleton=True) or project.classes[cls].methods.get(e.name)
        if self.reg.owner == "Rack::Attack" and "Rack::Attack" in project.classes:
            own = project.find_method("Rack::Attack", e.name, singleton=True)
            if own is not None:
                return own
        found = [m for f in project.files.values() for m in f.top_methods if m.name == e.name]
        return found[0] if len(found) == 1 else None

    def plain_shape(self, body: list, roles: dict) -> bool:
        if len(body) == 1 and body[0].kind == "begin" and not body[0].ensure and not body[0].orelse:
            for r in body[0].rescues:        # an unrecognised path is not in the list
                if any(s.kind != "expr" or s.expr is None or s.expr.kind not in ("false", "nil") for s in r.body):
                    return False
            body = body[0].then
        if len(body) != 2 or body[0].kind != "assign" or body[0].target.kind != "lvar" or body[1].expr is None \
                or body[1].kind not in ("expr", "return"):
            return False
        found, call, last = str(body[0].target.value), body[0].expr, body[1].expr

        def of(e, role: str, names) -> bool:
            """`e` is the parameter of that role, or that reader of the request parameter."""
            if e is None:
                return False
            if roles.get(_name(e)) == role:
                return True
            return e.kind == "call" and e.name in names and e.receiver is not None \
                and roles.get(_name(e.receiver)) == "req"

        if call is None or call.kind != "call" or call.name != "recognize_path" or len(call.args) != 1 \
                or not _is_routes(call.receiver) or not of(call.args[0], "path", ("path", "path_info")):
            return False
        verb = call.kwargs.get("method")
        if verb is not None and verb.kind == "call" and verb.name in ("to_sym", "downcase"):
            verb = verb.receiver
        if set(call.kwargs) - {"method"} or (verb is None and self.req.verb != "GET") \
                or (verb is not None and not of(verb, "method", ("request_method", "method"))):
            return False

        def key(e, var: str) -> str:
            """'controller' for `var[:controller]`."""
            if e is None or e.kind != "call" or e.name != "[]" or len(e.args) != 1 or _name(e.receiver) != var:
                return ""
            return str(e.args[0].value) if e.args[0].kind in ("sym", "str") else ""

        if last.kind != "call" or last.receiver is None or roles.get(_name(last.receiver)) != "list":
            return False
        if last.name in ("include?", "member?") and len(last.args) == 1:
            a = last.args[0]
            if a.kind == "hash":
                return set(a.kwargs) == {"controller", "action"} and all(key(v, found) == k for k, v in a.kwargs.items())
            return a.kind == "call" and a.name == "slice" and a.receiver is not None and _name(a.receiver) == found \
                and sorted(str(x.value) for x in a.args) == ["action", "controller"]
        b = last.block
        if last.name != "any?" or b is None or len(b.params) != 1 or len(b.body) != 1 or b.body[0].expr is None:
            return False
        both = _conjuncts(b.body[0].expr)
        keys = set()
        for c in both:
            if c.kind == "call" and c.name == "==" and len(c.args) == 1:
                for x, y in ((c.receiver, c.args[0]), (c.args[0], c.receiver)):
                    if key(x, b.params[0]) and key(x, b.params[0]) == key(y, found):
                        keys.add(key(x, b.params[0]))
        return len(both) == 2 and keys == {"controller", "action"}

    # -- the whole block -----------------------------------------------------------------------------------------------
    def read(self) -> tuple[str, str]:
        body, cond = self.reg.block.body, None
        s = body[0] if len(body) == 1 else None
        if s is not None and s.kind == "if":
            if s.negated:
                return "doubt", "it counts only when a condition is false"
            if s.orelse or len(s.then) != 1:
                return "doubt", "its condition has a second branch or more than the client address"
            cond, s = s.cond, s.then[0]
        if s is None or s.kind != "expr" or s.expr is None:
            return "doubt", "its block is more than one condition around the client address"
        key, why = s.expr, ""
        if not (self.of_req(key, ("ip", "remote_ip"))
                or (key.kind == "call" and key.receiver is None and key.name == "remote_ip" and not key.args)):
            chosen = any(x.kind == "call" and x.name in _CLIENT_CHOSEN for x in _tree(key))
            why = ("it counts a value the client chooses or may leave out" if chosen
                   else "what it counts is not the client address written alone")
        if cond is None:
            return ("doubt", why) if why else ("covered", "")
        atoms = _conjuncts(cond)
        calls = [a for a in atoms if a.kind == "call" and a.name not in _VERBS and not self.is_req(a.receiver)
                 and (a.receiver is None or (a.receiver.kind == "const" and a.name not in ("include?", "member?")))]
        got = [self.atom(a) for a in atoms if a not in calls]
        if False in got:
            return ("skip" if why or calls or None in got else "other"), ""
        if why:
            return "doubt", why
        if None in got:
            return "doubt", "its condition is not only path and method comparisons with literals"
        if not calls:
            return "covered", ""
        if len(atoms) != 1:
            return "doubt", "it has a second condition beside the call"
        return self.helper(calls[0])


def _tree(e: Expr | None):
    if e is None:
        return
    yield e
    for x in [e.receiver, *e.args, *e.kwargs.values(), *e.parts]:
        yield from _tree(x)


def _conjuncts(e: Expr) -> list[Expr]:
    if e.kind == "call" and e.name in ("&&", "and") and e.receiver is not None and e.args:
        return _conjuncts(e.receiver) + _conjuncts(e.args[0])
    return [e]


def _is_routes(e: Expr | None) -> bool:
    """`Rails.application.routes`."""
    return e is not None and e.name == "routes" and e.receiver is not None and e.receiver.name == "application" \
        and e.receiver.receiver is not None and str(e.receiver.receiver.value).lstrip(":") == "Rails"


def _regex(source):
    if not isinstance(source, str):
        return None
    try:
        return re.compile(source.replace(r"\z", r"\Z").replace("(?<", "(?P<").replace("(?P<=", "(?<=")
                          .replace("(?P<!", "(?<!"))
    except re.error:
        return None


def read(limits, reg, req: Request) -> tuple[str, str]:
    return _Block(limits, reg, req).read()
