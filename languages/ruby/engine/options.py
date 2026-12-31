"""Settings written through a variable or a constant: a literal that is assigned once and not changed afterwards is
read; anything else is left unread, and the caller records a gap."""
from __future__ import annotations

from languages.ruby.engine.ir import Expr, FileIR, Stmt

_MUTATORS = {"[]=", "store", "merge!", "update", "delete", "<<", "push", "concat", "unshift", "replace", "clear"}


def _walk(stmts: list[Stmt]):
    for s in stmts:
        yield s
        for e in (s.expr, s.cond):
            yield from _blocks(e)
        yield from _walk(s.then + s.orelse + s.ensure)
        for r in s.rescues:
            yield from _walk(r.body)


def _blocks(e: Expr | None):
    if e is None:
        return
    if e.block is not None:
        yield from _walk(e.block.body)
    for x in [e.receiver, *e.args, *e.kwargs.values()]:
        yield from _blocks(x)


def _named(e: Expr | None, name: str) -> bool:
    return e is not None and (e.kind in ("lvar", "const") and str(e.value) == name
                              or e.kind == "call" and e.name == name and e.receiver is None and not e.args)


def literal_of(fir: FileIR | None, e: Expr | None) -> Expr | None:
    """`e` itself, or the value of the variable or constant it names when `fir` assigns that once."""
    if e is None or fir is None or e.kind not in ("lvar", "const"):
        return e
    name, values = str(e.value), []
    stmts = list(fir.top) + [s for c in fir.classes for s in c.body]
    for s in _walk(stmts):
        t = s.target
        if s.kind in ("assign", "opassign") and t is not None:
            if _named(t, name):
                values.append(s.expr if s.kind == "assign" else None)
            elif t.kind == "call" and _named(t.receiver, name):
                return e
        call = s.expr
        if call is not None and call.kind == "call" and call.name in _MUTATORS and _named(call.receiver, name):
            return e
    if len(values) != 1 or values[0] is None:
        return e
    got = values[0]
    if got.kind == "call" and got.name == "freeze" and got.receiver is not None:
        got = got.receiver
    return got


def cookie_options(fir: FileIR | None, args: list[Expr], kwargs: dict) -> tuple[dict, bool]:
    """(options, all read) of one cookie store: the hashes in `args` and `kwargs`, `**splat`s included."""
    out: dict = {}
    complete = True

    def merge(e: Expr) -> None:
        nonlocal complete
        e = literal_of(fir, e)
        if e.kind == "hash":
            add(e.kwargs)
        elif not (e.kind == "call" and e.name == "session_options"):     # what `session_store` set, read there
            complete = False

    def add(pairs: dict) -> None:
        for key, value in pairs.items():
            if value.kind == "other" and value.value == "hash_splat" and value.args:
                merge(value.args[0])
            else:
                out[key.strip("\"'").rstrip(":")] = value

    for a in args:
        merge(a)
    add(kwargs)
    return out, complete
