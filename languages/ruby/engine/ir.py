"""Ruby-shaped IR produced by `frontend` and consumed by every later engine
stage. Nothing here knows about tree-sitter.

Conventions the frontend guarantees:
  * `Expr.value` for `ivar` / `cvar` / `gvar` keeps the sigil (`"@a"`).
  * Parameter names (`MethodIR.params`, `Block.params`) are plain for
    positional and optional parameters, and carry a marker otherwise:
    `"*rest"`, `"**opts"`, `"&blk"`, `"key:"` (keyword, required or
    optional). Destructured block parameters are flattened.
  * `case` is `Stmt(kind="case", expr=subject, then=[when-clauses],
    orelse=else-body)`; each when/in clause is a `Stmt(kind="if")` whose
    `cond` is an `Expr(kind="array", value="when" | "in")` holding the
    patterns and whose `then` is the clause body.
  * `loop`: `cond` is the condition (or the iterated value for `for`),
    `negated` is True for `until`, `target` is the `for` variable.
  * `Stmt.op` carries the operator of `opassign` (`"||="`, `"+="`).
  * A nested `def` or block-like construct that is not a class member is an
    `Expr(kind="lambda", value="def", name=<method name>, block=Block)`.
  * Syntax errors: `FileIR.partial_regions` holds (start_line, end_line) of
    every ERROR/MISSING node. `ClassIR.partial` is True when a region
    overlaps its line range or it was recovered from an ERROR token stream.
    Consumers MUST treat a partial ClassIR as possibly missing methods and
    class-level statements (a "not found in a partial class" result is
    unknown plus a gap, never a negative). Recovered headers are best-effort
    and balanced by `end` tokens; a MethodIR is partial when its line range
    overlaps any region, its own subtree has an error, or it was recovered
    from tokens (empty body, name only).
  * Unknown constructs become `Expr(kind="other", value=<node type>)` with
    their lowered sub-expressions in `args`, so nothing is silently dropped.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Expr:
    kind: str
    line: int
    value: object = None
    receiver: "Expr | None" = None
    name: str = ""
    args: list["Expr"] = field(default_factory=list)
    kwargs: dict[str, "Expr"] = field(default_factory=dict)
    block: "Block | None" = None
    block_pass: "Expr | None" = None
    parts: list["Expr"] = field(default_factory=list)
    safe_nav: bool = False
    # hash / keyword-argument keys that are expressions (not a symbol, plain string or constant), in source order;
    # `kwargs` still holds their values under `<expr:line>` names
    dyn_keys: list["Expr"] = field(default_factory=list)


def kw_exprs(e: Expr) -> list[Expr]:
    """Every expression a hash or a call's keywords evaluate: the dynamic keys and all the values."""
    return [*e.dyn_keys, *e.kwargs.values()]


@dataclass
class Block:
    params: list[str]
    body: list["Stmt"]
    line: int
    end_line: int
    # optional / keyword parameter -> default value expression (plain names, no `:` marker)
    defaults: dict[str, "Expr"] = field(default_factory=dict)


@dataclass
class Rescue:
    classes: list[str]
    var: str | None
    body: list["Stmt"]
    line: int


@dataclass
class Stmt:
    kind: str
    line: int
    target: Expr | None = None
    expr: Expr | None = None
    cond: Expr | None = None
    then: list["Stmt"] = field(default_factory=list)
    orelse: list["Stmt"] = field(default_factory=list)
    negated: bool = False
    rescues: list[Rescue] = field(default_factory=list)
    ensure: list["Stmt"] = field(default_factory=list)
    op: str = ""


@dataclass
class MethodIR:
    owner: str
    name: str
    singleton: bool
    params: list[str]
    body: list[Stmt]
    file: str
    line: int
    end_line: int
    visibility: str
    partial: bool
    defaults: dict[str, "Expr"] = field(default_factory=dict)   # see Block.defaults


@dataclass
class ClassIR:
    name: str
    kind: str
    superclass: str | None
    file: str
    line: int
    end_line: int
    body: list[Stmt] = field(default_factory=list)
    methods: list[MethodIR] = field(default_factory=list)
    includes: list[str] = field(default_factory=list)
    extends: list[str] = field(default_factory=list)
    prepends: list[str] = field(default_factory=list)
    concern_included: list[Stmt] = field(default_factory=list)
    concern_class_methods: list[MethodIR] = field(default_factory=list)
    partial: bool = False
    # Full names of the lexically enclosing module/class blocks, outermost
    # first. Compact names add nothing: `class A::B` has nesting [].
    nesting: list[str] = field(default_factory=list)


@dataclass
class FileIR:
    path: str
    classes: list[ClassIR] = field(default_factory=list)
    top: list[Stmt] = field(default_factory=list)
    top_methods: list[MethodIR] = field(default_factory=list)
    errors: list[int] = field(default_factory=list)
    partial_regions: list[tuple[int, int]] = field(default_factory=list)


def default_stmts(owner) -> list[Stmt]:
    """The default values of a method's or block's parameters as `name = default` statements (a default counts as
    assigned to its parameter). They are fresh objects; the default expressions are the IR's own."""
    return [Stmt("assign", e.line, target=Expr("lvar", e.line, value=name), expr=e)
            for name, e in getattr(owner, "defaults", {}).items()]
