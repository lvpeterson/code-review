"""The statements one run executes, with what follows each of them, for `idor_scope`."""
from __future__ import annotations

from dataclasses import dataclass

from languages.ruby.engine.entry_ir import after_yield, until_yield
from languages.ruby.engine.idor_owner import MAX_DEPTH
from languages.ruby.engine.ir import Expr, Stmt, default_stmts, kw_exprs

# steps after a lookup that give the same record
SAME_RECORD = frozenset("includes preload eager_load lock first take first! take! decorate".split())


def walk(e: Expr | None):
    """`e` and every expression under it, block bodies excluded."""
    stack = [e] if e is not None else []
    while stack:
        x = stack.pop()
        yield x
        stack += [y for y in (x.receiver, x.block_pass, *x.args, *x.parts, *kw_exprs(x)) if y is not None]


def inner(stmts: list):
    """Every expression under `stmts`, nested statements and blocks included."""
    stack: list = list(stmts)
    while stack:
        x = stack.pop()
        if isinstance(x, Stmt):
            stack += [y for y in (x.target, x.expr, x.cond) if y is not None]
            stack += [*x.then, *x.orelse, *x.ensure, *(s for r in x.rescues for s in r.body)]
        else:
            yield x
            stack += [y for y in (x.receiver, x.block_pass, *x.args, *x.parts, *kw_exprs(x)) if y is not None]
            stack += x.block.body if x.block is not None else []


def leaves(s: Stmt) -> bool:
    """A `return` anywhere in the statement: what follows it may not run."""
    stack = [s]
    while stack:
        x = stack.pop()
        if x.kind == "return":
            return True
        stack += [*x.then, *x.orelse, *x.ensure, *(y for r in x.rescues for y in r.body)]
    return False


def is_var(e: Expr | None) -> bool:
    return e is not None and e.kind in ("lvar", "ivar")


def own_call(e: Expr | None) -> bool:
    return e is not None and e.kind == "call" and (e.receiver is None or e.receiver.kind == "self")


def reaches(top: Expr | None, found: Expr) -> bool:
    """`top` is the record `found` gives, not something made of it."""
    while top is not None and top is not found:
        if top.name not in SAME_RECORD:
            return False
        top = top.receiver
    return top is not None


def params_read(x: Expr) -> Expr | None:
    """The `params[:k]` node a key expression is, also under a conversion."""
    while x.kind == "call" and x.name in ("to_i", "to_s", "to_param", "presence") and x.receiver is not None:
        x = x.receiver
    if x.kind == "call" and x.name in ("[]", "fetch", "require") and own_call(x.receiver) \
            and x.receiver.name == "params" and x.args and x.args[0].kind in ("sym", "str"):
        return x
    return None


# -- the code of one run ---------------------------------------------------------------------------------------------------

@dataclass
class Segment:
    stmts: list
    start: int
    role: str
    maybe: bool
    caught: bool = False        # inside a `begin` that rescues: a refusal may not end anything
    alias: str = ""             # the method these statements call: its result is a name of the record


@dataclass
class Site:
    expr: Expr
    stmt: Stmt
    after: tuple                # the segments that run after `stmt`
    method: object = None
    reader: str = ""            # the method, called by name, that holds the expression


class Code:
    """The statements one run executes, with what follows each of them."""

    def __init__(self, project, run, cls: str | None, bodies: list):
        self.project, self.run, self.cls = project, run, cls
        self.sites: dict = {}       # (file, line) -> [Site]
        self.assigns: dict = {}     # variable -> [(Stmt, at the top of its body, Site)]
        self.readers: dict = {}     # own method name -> MethodIR
        self.files: dict = {}       # id(Stmt) -> its file
        self.calls: dict = {}       # own method name -> how often it is called
        self.first_call: dict = {}  # own method name -> the first call is on the straight line
        self.odd: set = set()       # names also given a value another way: a parameter, `a, b = ..`, `(a = ..)`
        segments: list = []
        late: list = []
        for b in bodies:
            if b.role == "after" or b.unresolved:
                continue
            if b.role == "around":
                segments.append((Segment(until_yield(b.stmts), 0, "callback", b.maybe), b))
                late.append((Segment(after_yield(b.stmts), 0, "callback", b.maybe), b))
            else:
                segments.append((Segment(b.stmts, 0, "action" if b.role == "action" else "callback", b.maybe), b))
        segments += reversed(late)
        seen: set = set()
        for b in bodies:
            self.odd.update(p.lstrip("*&").rstrip(":") for p in getattr(b.method, "params", ()))
        for i, (seg, b) in enumerate(segments):
            rest = tuple(s for s, _ in segments[i + 1:])
            self._visit(seg.stmts, rest, seg, b.file, b.method, seen, 0, True)
        for b in bodies:
            if b.role == "after" and not b.unresolved:
                self._visit(b.stmts, (), Segment(b.stmts, 0, "callback", True), b.file, b.method, seen, 0, True)

    def method_of(self, name: str):
        m = self.run.helpers.get(name) if self.run is not None else None
        if m is None and self.cls:
            m = self.project.find_method(self.cls, name)
        return m

    def _visit(self, stmts, rest, seg, file, method, seen, depth, top, reader="") -> None:
        for i, s in enumerate(stmts):
            self.files[id(s)] = file
            after = (Segment(stmts, i + 1, seg.role, seg.maybe, seg.caught, seg.alias), *rest)
            site = Site(s.expr, s, after, method, reader)
            if s.kind in ("assign", "opassign") and is_var(s.target):
                self.assigns.setdefault(str(s.target.value), []).append((s, top, site))
            if s.target is not None and s.target.kind == "array":
                self.odd.update(str(t.value) for t in s.target.args if t.kind in ("lvar", "ivar"))
            for head in (s.target, s.expr, s.cond):
                for x in walk(head):
                    if x.kind == "other" and x.value in ("assignment", "operator_assignment") and x.args:
                        self.odd.update(str(y.value) for y in walk(x.args[0]) if y.kind in ("lvar", "ivar"))
                    self.sites.setdefault((file, x.line), []).append(Site(x, s, after, method, reader))
                    if x.block is not None:
                        self.odd.update(p.lstrip("*&").rstrip(":") for p in x.block.params)
                        self._visit(x.block.body, after, seg, file, method, seen, depth, False, reader)
                    if own_call(x) and depth < MAX_DEPTH:
                        m = self.method_of(x.name)
                        if m is not None:
                            self.calls[x.name] = self.calls.get(x.name, 0) + 1
                            self.first_call.setdefault(x.name, top)
                        if m is not None and id(m) not in seen:
                            seen.add(id(m))
                            self.readers[x.name] = m
                            self.odd.update(p.lstrip("*&").rstrip(":") for p in m.params)
                            call = Segment([s], 0, seg.role, seg.maybe, seg.caught, seg.alias)
                            body = default_stmts(m) + m.body
                            self._visit(body, (call, *after), Segment(body, 0, seg.role, seg.maybe, seg.caught, x.name),
                                        m.file, m, seen, depth + 1, top, x.name)
            caught = Segment(stmts, 0, seg.role, seg.maybe, seg.caught or bool(s.rescues or s.ensure), seg.alias)
            for inside in (s.then, s.orelse, s.ensure, *(r.body for r in s.rescues)):
                if inside:
                    self._visit(inside, after, caught, file, method, seen, depth, False, reader)

    def mentions(self, stmts: list, names: set, seen: set) -> bool:
        for x in inner(stmts):
            if is_var(x) and str(x.value) in names:
                return True
            if own_call(x):
                if x.name in names and not x.args:
                    return True
                m = self.method_of(x.name)
                if m is not None and x.name not in seen:
                    seen.add(x.name)
                    if self.mentions(m.body, names, seen):
                        return True
        return False


__all__ = ["Code", "Segment", "Site", "inner", "is_var", "leaves", "own_call", "params_read", "reaches", "walk"]
