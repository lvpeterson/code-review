"""IR rewrites the entry runs need: where a callback ends the request, where an around callback yields, and which
blocks of a class body have been run already. Every function returns copies; the project's IR is not changed."""
from __future__ import annotations

from dataclasses import replace

from languages.ruby.engine.ir import Block, Expr, Stmt
from languages.ruby.engine.taint import mentioned
from languages.ruby.engine.taint_expr import never_runs

_RENDERS = frozenset("render redirect_to redirect_back redirect_back_or_to head".split())


def map_exprs(stmts: list, fn) -> list:
    """`stmts` with `fn` applied to every expression, children first; block bodies included."""
    def expr(e):
        if e is None:
            return None
        block = e.block
        if block is not None:
            block = replace(block, body=map_exprs(block.body, fn))
        return fn(replace(e, receiver=expr(e.receiver), args=[expr(a) for a in e.args],
                          kwargs={k: expr(v) for k, v in e.kwargs.items()}, parts=[expr(p) for p in e.parts],
                          dyn_keys=[expr(k) for k in e.dyn_keys], block_pass=expr(e.block_pass), block=block), e)

    return [replace(s, target=expr(s.target), expr=expr(s.expr), cond=expr(s.cond), then=map_exprs(s.then, fn),
                    orelse=map_exprs(s.orelse, fn), ensure=map_exprs(s.ensure, fn),
                    rescues=[replace(r, body=map_exprs(r.body, fn)) for r in s.rescues]) for s in stmts]


# -- halting ------------------------------------------------------------------------------------------------------------

def _renders(e: Expr | None) -> bool:
    return e is not None and e.kind == "call" and e.receiver is None and e.name in _RENDERS


def _renders_and_returns(e: Expr | None) -> bool:
    return (e is not None and e.kind == "call" and e.name in ("&&", "and") and _renders(e.receiver)
            and len(e.args) == 1 and e.args[0].kind == "other" and e.args[0].value == "return")


def _leave(line: int) -> Stmt:
    return Stmt("expr", line, expr=Expr("call", line, name="raise"))


def halting(stmts: list, tail: bool = True) -> list:
    """A callback's body with an exit where Rails ends the request: a `render` / `redirect_to` / `head` that is
    returned from, or after which nothing else in the callback runs. Anywhere else the path goes on."""
    out: list = []
    for i, s in enumerate(stmts):
        last = i == len(stmts) - 1
        after = None if last else stmts[i + 1]
        if s.kind == "return" and _renders(s.expr):
            return [*out, Stmt("expr", s.line, expr=s.expr), _leave(s.line)]
        if s.kind == "expr" and _renders_and_returns(s.expr):
            return [*out, Stmt("expr", s.line, expr=s.expr.receiver), _leave(s.line)]
        if s.kind == "expr" and _renders(s.expr):
            if after is not None and after.kind == "return" and after.expr is None or after is None and tail:
                return [*out, s, _leave(s.line)]
        elif s.kind == "if":
            s = replace(s, then=halting(s.then, tail and last), orelse=halting(s.orelse, tail and last))
        elif s.kind == "case":
            s = replace(s, then=[replace(c, then=halting(c.then, tail and last)) for c in s.then],
                        orelse=halting(s.orelse, tail and last))
        out.append(s)
    return out


def always_halts(stmts: list, framework: str) -> bool:
    """Every run of this callback or filter ends the request."""
    stops = {"raise", "fail", "halt", "error!", "throw", "abort"}
    if framework == "rails":
        stops |= _RENDERS
    elif framework == "sinatra":
        stops.add("redirect")
    for s in stmts:
        e = s.expr
        if _halts_in_production(s, framework):
            return True
        if s.kind == "return":
            return framework == "rails" and _renders(e)
        if s.kind == "expr" and e is not None and e.kind == "call" and e.receiver is None and e.name in stops:
            return True
        if s.kind == "if" and s.orelse and always_halts(s.then, framework) and always_halts(s.orelse, framework):
            return True
        if any(x.kind == "other" and x.value == "return" for x in mentioned([s])) or _returns(s):
            return False
    return False


def _halts_in_production(s: Stmt, framework: str) -> bool:
    """`head 404 unless Rails.env.development?`: outside development and test, every run ends the request here."""
    if s.kind == "if":
        dead = never_runs(s.cond)[::-1 if s.negated else 1]
        return bool(dead[0]) and always_halts(s.orelse, framework) or bool(dead[1]) and always_halts(s.then, framework)
    e = s.expr
    if s.kind != "expr" or e is None or e.kind != "call" or e.name not in ("||", "or", "&&", "and") \
            or e.receiver is None or len(e.args) != 1 or not never_runs(e.receiver)[0 if e.name in ("||", "or") else 1]:
        return False
    x = e.args[0]
    leaves = x.kind == "other" and x.value == "return" and bool(x.args) and _renders(x.args[0])
    return leaves or always_halts([Stmt("expr", x.line, expr=x)], framework)


def _returns(s: Stmt) -> bool:
    return s.kind == "return" or any(_returns(x) for x in (*s.then, *s.orelse, *s.ensure,
                                                          *(y for r in s.rescues for y in r.body)))


# -- around callbacks ----------------------------------------------------------------------------------------------------

def _is_yield(e: Expr) -> bool:
    return e.kind == "other" and e.value == "yield" or e.kind == "call" and e.receiver is None and e.name == "yield"


def yields(node) -> bool:
    return any(_is_yield(x) for x in mentioned([node]))


def calls_as_yield(stmts: list, names: list) -> list:
    """`blk.call` / `action.call` on a block parameter is the `yield` of a block-form around callback."""
    def swap(e: Expr, old: Expr) -> Expr:
        r = e.receiver
        if e.kind == "call" and e.name == "call" and r is not None and r.kind == "lvar" and str(r.value) in names:
            return Expr("call", e.line, name="yield")
        return e

    return map_exprs(stmts, swap)


def receiver_self(stmts: list, names: list) -> list:
    """A callback block's parameter is the controller: `c.params` is `params`."""
    def swap(e: Expr, old: Expr) -> Expr:
        r = e.receiver
        if e.kind == "call" and r is not None and r.kind == "lvar" and str(r.value) in names and e.name != "call":
            return replace(e, receiver=None)
        return e

    return map_exprs(stmts, swap)


def _first_yield(stmts: list) -> int | None:
    return next((i for i, s in enumerate(stmts) if yields(s)), None)


def _yield_block(e: Expr | None) -> Block | None:
    for x in mentioned([e] if e is not None else []):
        if x.block is not None and any(yields(s) for s in x.block.body):
            return x.block
    return None


def until_yield(stmts: list) -> list:
    """What has run when the chain goes on."""
    i = _first_yield(stmts)
    if i is None:
        return stmts
    s = stmts[i]
    if s.kind in ("if", "loop", "case"):
        s = replace(s, then=until_yield(s.then), orelse=until_yield(s.orelse))
    elif s.kind == "begin":
        s = replace(s, then=until_yield(s.then), orelse=[], rescues=[], ensure=[])
    else:
        block = _yield_block(s.expr)
        if block is not None:
            s = replace(s, expr=map_exprs([Stmt("expr", s.line, expr=s.expr)], lambda e, old: replace(
                e, block=replace(e.block, body=until_yield(e.block.body))) if old.block is block else e)[0].expr)
    return [*stmts[:i], s]


def after_yield(stmts: list) -> list:
    """What runs once the rest of the chain has returned."""
    i = _first_yield(stmts)
    if i is None:
        return []
    s = stmts[i]
    if s.kind in ("if", "loop", "case"):
        inner = after_yield(s.then) + after_yield(s.orelse)
    elif s.kind == "begin":
        inner = [replace(s, then=after_yield(s.then) + s.orelse, orelse=[])]
    else:
        block = _yield_block(s.expr)
        inner = after_yield(block.body) if block is not None else []
    return inner + stmts[i + 1:]


# -- Sinatra response bodies --------------------------------------------------------------------------------------------

_NOT_HTML_CALLS = frozenset("to_json to_yaml to_xml to_csv json erb haml slim liquid markdown builder nokogiri sass "
                            "scss redirect send_file send_data status halt stream template content_type".split())
_SERIALIZERS = frozenset("JSON Oj MultiJson YAML".split())


def content_type(stmt: Stmt) -> str:
    """What one statement says of the content type: "" nothing, "other" surely not HTML, "unsure"."""
    e = stmt.expr
    if stmt.kind == "expr" and e is not None and e.kind == "call" and e.receiver is None and e.name == "content_type" \
            and e.args:
        kind = e.args[0]
        if kind.kind in ("sym", "str") and isinstance(kind.value, str):
            return "" if "htm" in kind.value.lower() else "other"
        return "unsure"
    for x in mentioned([stmt]):
        if x.kind == "call" and x.name in ("content_type", "content_type=", "headers") and (x.args or x.kwargs):
            return "unsure"
        if x.kind == "str" and str(x.value).lower() == "content-type":
            return "unsure"
    return ""


# a first call on a constant that looks records up or writes them: what it gives back is no page text
_RECORD_CALLS = frozenset("all count create create! delete destroy exists? find find_by find_by! find_by_id "
                          "find_or_create_by first first_or_create get last pluck update update! where".split())


def _a_record(e: Expr) -> bool:
    while e.kind == "call" and e.receiver is not None:
        if e.receiver.kind == "const":
            return e.name in _RECORD_CALLS
        e = e.receiver
    return False


def _body_of(e: Expr | None, name: str) -> Expr | None:
    """`e` marked as a response body, or None when it cannot be HTML built from input."""
    if e is None or e.kind not in ("call", "lvar", "ivar", "interp", "other", "array"):
        return None
    if e.kind == "call" and (e.name in _NOT_HTML_CALLS or _a_record(e)
                             or e.receiver is not None and e.receiver.kind == "const"
                             and str(e.receiver.value) in _SERIALIZERS):
        return None
    if e.kind == "array":       # [status, headers, body]: what the headers say is not read
        if not e.args:
            return None
        e, name = e.args[-1], "__rb_body_unsure"
    return Expr("call", e.line, name=name, args=[e])


def responses(stmts: list, name: str, tail: bool = True) -> list:
    """`stmts` with every value that becomes the response body passed through the marker `name`: the last one, a
    `return`, `halt` and `body`. After a `content_type` that is not HTML nothing is marked."""
    out: list = []
    for i, s in enumerate(stmts):
        kind = content_type(s)
        if kind == "other":
            return [*out, *stmts[i:]]
        if kind == "unsure":
            name = "__rb_body_unsure"
        last = tail and i == len(stmts) - 1
        e = s.expr
        if s.kind == "return":
            s = replace(s, expr=_body_of(e, name) or e)
        elif s.kind == "expr" and e is not None and e.kind == "call" and e.receiver is None \
                and e.name in ("halt", "body") and e.args:
            marked = _body_of(e.args[-1], name)
            if marked is not None:
                out.append(Stmt("expr", s.line, expr=marked))
        elif s.kind == "expr" and last:
            s = replace(s, expr=_body_of(e, name) or e)
        elif s.kind in ("if", "loop"):
            s = replace(s, then=responses(s.then, name, last), orelse=responses(s.orelse, name, last))
        elif s.kind == "case":
            s = replace(s, then=[replace(c, then=responses(c.then, name, last)) for c in s.then],
                        orelse=responses(s.orelse, name, last))
        elif s.kind == "begin":
            s = replace(s, then=responses(s.then, name, last), orelse=responses(s.orelse, name, last),
                        rescues=[replace(r, body=responses(r.body, name, last)) for r in s.rescues])
        out.append(s)
    return out


# -- class and top-level bodies -----------------------------------------------------------------------------------------

def without_run(stmts: list, run: set) -> list:
    """`stmts` with the blocks in `run` (ids) emptied, and the `def`s of `helpers do` blocks, which are methods."""
    def swap(e: Expr, old: Expr) -> Expr:
        if old.block is not None and id(old.block) in run:
            return replace(e, block=replace(e.block, body=[]))
        if e.kind == "call" and e.name == "helpers" and e.block is not None:
            body = [s for s in e.block.body
                    if not (s.expr is not None and s.expr.kind == "lambda" and s.expr.value == "def")]
            return replace(e, block=replace(e.block, body=body))
        return e

    return map_exprs(stmts, swap)
