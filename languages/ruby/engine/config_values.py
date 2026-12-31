"""Reads the value of a setting as it is in production. Only literals (and
constants assigned once to one) are `known`; a value from ENV or a method is
unknown and carries the literals it can fall back to (`maybe`)."""
from __future__ import annotations

from dataclasses import dataclass

from languages.ruby.engine.ir import Expr
from languages.ruby.engine.project import RubyProject


class Sym(str):
    """A Ruby symbol, so `:debug` and `"debug"` can be told apart."""


@dataclass(frozen=True)
class Regex:
    pattern: str


@dataclass
class Val:
    known: bool
    value: object = None
    maybe: tuple = ()

    def options(self) -> tuple:
        return (self.value,) if self.known else self.maybe

    def can_be(self, test) -> bool:
        return any(test(x) for x in self.options())


def _known(v) -> Val:
    return Val(True, v)


def _unknown(*maybe) -> Val:
    return Val(False, None, tuple(maybe))


def truthy(v) -> bool:
    return v is not None and v is not False


_UNITS = {"second": 1, "minute": 60, "hour": 3600, "day": 86400, "week": 604800, "month": 2629746, "year": 31556952}


def const_table(project: RubyProject) -> dict[str, list[Expr]]:
    """Every assignment to a constant in the project, by last segment."""
    hit = project.cache.get("rb_consts")
    if hit is None:
        hit = project.cache["rb_consts"] = {}

        def visit(stmts) -> None:
            for s in stmts:
                if s.kind in ("assign", "opassign") and s.target is not None and s.target.kind == "const":
                    name = str(s.target.value).split("::")[-1]
                    hit.setdefault(name, []).append(s.expr if s.kind == "assign" else Expr("other", s.line))
                visit(s.then)
                visit(s.orelse)

        for f in project.files.values():
            visit(f.top)
            for c in f.classes:
                visit(c.body)
    return hit


def is_rails_env(e: Expr | None) -> bool:
    return (e is not None and e.kind == "call" and e.name == "env" and e.receiver is not None
            and e.receiver.kind == "const" and str(e.receiver.value) == "Rails")


def _is_env_hash(e: Expr | None) -> bool:
    return e is not None and e.kind == "const" and str(e.value) == "ENV"


def evaluate(project: RubyProject, e: Expr | None, depth: int = 0) -> Val:
    if e is None or depth > 20:
        return _unknown()

    def ev(x):
        return evaluate(project, x, depth + 1)

    k = e.kind
    if k in ("str", "int", "float"):
        return _known(e.value)
    if k == "sym":
        return _known(Sym(e.value))
    if k in ("true", "false"):
        return _known(k == "true")
    if k == "nil":
        return _known(None)
    if k == "regex":
        return _known(Regex(e.value)) if isinstance(e.value, str) else _unknown()
    if k == "array":
        items = []
        for a in e.args:
            got = ev(a)
            splat = a.kind == "other" and a.value == "splat"
            items += got.value if splat and got.known and isinstance(got.value, list) else [got]
        return _known(items)
    if k == "other" and e.value == "splat" and len(e.args) == 1:
        return ev(e.args[0])
    if k == "hash":
        return _known({key: ev(v) for key, v in e.kwargs.items()})
    if k == "range" and e.args:
        lo = ev(e.args[0])
        return _known(range(lo.value, lo.value + 1)) if lo.known and isinstance(lo.value, int) else _unknown()
    if k == "const":
        got = const_table(project).get(str(e.value).split("::")[-1], [])
        return ev(got[0]) if len(got) == 1 else _unknown()
    if k == "other" and e.value == "conditional" and len(e.args) == 3:
        c = ev(e.args[0])
        if c.known:
            return ev(e.args[1] if truthy(c.value) else e.args[2])
        return _unknown(*ev(e.args[1]).options(), *ev(e.args[2]).options())
    if k == "call":
        return _call(e, ev)
    return _unknown()


def _call(e: Expr, ev) -> Val:
    name, recv = e.name, e.receiver
    if recv is None:
        if name in ("production?", "development?", "test?", "staging?") and not e.args:
            return _known(name == "production?")      # Sinatra's environment helpers
        if name == "Array" and len(e.args) == 1:
            return ev(e.args[0])
        return _unknown()
    if is_rails_env(recv) and name.endswith("?") and not e.args:
        return _known(name == "production?")
    if is_rails_env(e):
        return _known("production")
    if _is_env_hash(recv):
        if name == "[]":
            return _unknown(None)
        if name == "fetch":
            if len(e.args) > 1:
                return _unknown(*ev(e.args[1]).options())
            if e.block is not None and e.block.body and e.block.body[-1].kind == "expr":
                return _unknown(*ev(e.block.body[-1].expr).options())
        return _unknown()
    a = ev(recv)
    if name in ("!", "not"):
        return _known(not truthy(a.value)) if a.known else _unknown(*(not truthy(x) for x in a.maybe))
    if name in ("&&", "and", "||", "or") and e.args:
        b, is_or = ev(e.args[0]), name in ("||", "or")
        if a.known:
            return a if truthy(a.value) == is_or else b
        if is_or:
            return _unknown(*(x for x in a.maybe if truthy(x)), *b.options())
        return _unknown(*(x for x in a.maybe if not truthy(x)), *b.options())
    if name in ("==", "!=") and e.args:
        b = ev(e.args[0])
        eq = name == "=="
        if a.known and b.known:
            return _known((a.value == b.value) == eq)
        if b.known:
            return _unknown(*((x == b.value) == eq for x in a.maybe))
        return _unknown()
    if name in ("present?", "blank?"):
        def present(x):
            return truthy(x) and x != "" and x != []
        want = name == "present?"
        return _known(present(a.value) == want) if a.known else _unknown(*(present(x) == want for x in a.maybe))
    if name in ("include?", "in?", "member?") and e.args:
        lst, item = (a, ev(e.args[0])) if name != "in?" else (ev(e.args[0]), a)
        if lst.known and item.known and isinstance(lst.value, list) and all(x.known for x in lst.value):
            return _known(item.value in [x.value for x in lst.value])
        return _unknown()
    if name == "to_sym" and not e.args:
        if a.known and isinstance(a.value, str):
            return _known(Sym(a.value))
        return _unknown(*(Sym(x) for x in a.maybe if isinstance(x, str)))
    if name in ("to_s", "to_i", "freeze", "downcase", "inquiry", "strip", "chomp", "presence", "dup", "to_a",
                "compact", "uniq", "flatten", "sort") and not e.args:
        return a
    if name == "split":
        if a.known and isinstance(a.value, str):
            sep = ev(e.args[0]) if e.args else _known(" ")
            if sep.known and isinstance(sep.value, str) and sep.value:
                return _known([_known(x) for x in a.value.split(sep.value)])
        return _unknown(*(x for s in a.options() if isinstance(s, str) for x in s.split(",")))
    if name in ("map", "collect", "select", "filter", "reject"):
        keeps = e.block is None and e.block_pass is not None and e.block_pass.value in ("strip", "to_s", "downcase")
        if keeps:
            return a
        if a.known and isinstance(a.value, list):
            return _unknown(*(x for item in a.value for x in item.options()))
        return _unknown(*a.options())
    if name == "+" and len(e.args) == 1:
        b = ev(e.args[0])
        if a.known and b.known and type(a.value) is type(b.value) and isinstance(a.value, (str, list)):
            return _known(a.value + b.value)
        if any(x.known and isinstance(x.value, list) for x in (a, b)):
            return _unknown(*_leaves(a), *_leaves(b))       # a list added to one that is read at run time
        return _unknown()
    unit = name.rstrip("s")
    if unit in _UNITS and a.known and isinstance(a.value, int) and not e.args:
        return _known(a.value * _UNITS[unit])
    return _unknown()


def _leaves(v: Val):
    for x in v.options():
        if isinstance(x, list):
            for item in x:
                yield from _leaves(item)
        else:
            yield x


def truth(project: RubyProject, e: Expr | None) -> bool | None:
    """True / False when a condition is decided by the environment alone."""
    v = evaluate(project, e)
    return truthy(v.value) if v.known else None
