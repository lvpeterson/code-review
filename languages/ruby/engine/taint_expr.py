"""What `taint.py` reads off values and expressions without running anything."""
from __future__ import annotations

from dataclasses import dataclass, replace

from languages.ruby.engine.ir import Expr, Stmt, kw_exprs
from languages.ruby.engine.taint_values import CLEAN, KEYS, SERVER_PREFIX, Origin, Value, cleanse, join

MAX_ORIGINS = 40        # origins one value keeps: the least cleansed ones
MAX_FIELDS = 64         # array elements / hash keys kept apart
_VARS = ("lvar", "ivar", "cvar", "gvar")
_EXITS = frozenset("raise fail halt error! throw abort exit exit!".split())
_PRESENCE = frozenset("present? blank? nil? empty? respond_to? presence".split())
_TYPE_TESTS = frozenset("is_a? kind_of? instance_of?".split())
_ANY_TYPE = frozenset("String Array Hash".split())      # the types request input has anyway
# calls that answer truthy and leave nothing to decide in `redirect_to x and return`
_ANSWERS = frozenset("redirect_to head render redirect".split())


# -- values -------------------------------------------------------------------------------------------------------------

def matches_checked(origin: Origin, checked) -> bool:
    """A condition asked about `origin`, a value it is a key of, or one of its keys."""
    return any(kind == origin.kind and (origin.detail == detail or origin.detail.startswith(detail + "[")
                                        or detail.startswith(origin.detail + "["))
               for kind, detail in checked)


def _asked(x: Expr, v: Value) -> set:
    """What a condition asked through a value made from input: `ok = x =~ re; if ok`, `if ok_q?`."""
    if x.kind == "call" and (x.name in _PRESENCE or x.name == "[]" or _type_test(x)):
        return set()
    return {(o.kind, o.detail) for o, f in v.flows.items() if f.weak or "*" in f.cleansed}


def live(v: Value) -> bool:
    """Carries taint that some sink could still report."""
    return any("*" not in f.cleansed for f in v.flows.values())


def capped(v: Value) -> Value:
    if len(v.flows) > MAX_ORIGINS:
        keep = sorted(v.flows, key=lambda o: ("*" in v.flows[o].cleansed, len(v.flows[o].cleansed),
                                              v.flows[o].weak, o))[:MAX_ORIGINS]
        v = replace(v, flows={o: v.flows[o] for o in keep})
    if len(v.fields) > MAX_FIELDS:
        v = replace(v, fields={k: x for k, x in v.fields.items() if k == KEYS})
    return v


def merge(*values: Value) -> Value:
    """`join`, bounded. Two different literal starts leave only "not input"."""
    values = [v for v in values if v is not None]
    if not values:
        return CLEAN
    out = join(*values)
    # `find_by(..) || raise`: what may carry anything is a record, so the result still is one
    if not out.tag and out.flows and all(v.tag == "record" for v in values if v.flows):
        out = replace(out, tag="record")
    literals = {v.literal for v in values}
    if out.literal is None and len(literals) > 1 and all(literals):
        out = replace(out, literal=SERVER_PREFIX)
    return capped(out)


def plain(*values: Value) -> Value:
    """The taint of `values` and nothing else: no tag, class, fields or literal."""
    v = merge(*values)
    if not (v.tag or v.cls or v.fields or v.literal is not None or v.rows is not None):
        return v
    extra = [x for x in v.fields.values()]
    if extra:
        v = merge(Value(v.flows), *(Value(x.flows) for x in extra))
    return Value(v.flows)


def tested(v: Value) -> Value:
    """A test's result: safe everywhere, but a condition that reads it still sees what was tested."""
    return Value(cleanse(plain(v), "*").flows)


def literal_after(values: list, exprs: list) -> str | None:
    """The literal text a concatenation starts with; `SERVER_PREFIX` when it starts with something that is no input."""
    prefix = ""
    for e, v in zip(exprs, values):
        if e is not None and e.kind == "str":
            prefix += str(e.value)
            continue
        lit = v.literal
        if lit is not None and lit != SERVER_PREFIX:
            return prefix + lit
        if prefix:
            return prefix
        if lit == SERVER_PREFIX or not live(v):
            return SERVER_PREFIX
        return lit
    return prefix


# -- reading expressions -------------------------------------------------------------------------------------------------

def text(e: Expr | None, depth: int = 0) -> str:
    """The names of an expression as written; literal values are left out, a secret may be one."""
    if e is None:
        return ""
    if depth > 8:
        return "..."
    if e.kind in _VARS or e.kind == "const":
        return str(e.value)
    if e.kind == "sym" and isinstance(e.value, str):
        return ":" + e.value
    if e.kind in ("self", "nil", "true", "false"):
        return e.kind
    if e.kind != "call":
        return '"..."' if e.kind in ("str", "interp") else "..."
    recv = text(e.receiver, depth + 1) if e.receiver is not None else ""
    if e.name == "[]" and e.receiver is not None:
        keys = [f'"{a.value}"' if a.kind == "str" else text(a, depth + 1) for a in e.args]
        return f"{recv}[{', '.join(keys)}]"
    name = f"{recv}.{e.name}" if recv else e.name
    if not e.args:
        return name
    return f"{name}({', '.join(text(a, depth + 1) for a in e.args[:3])})"


def root_var(e: Expr | None) -> str | None:
    """The variable a change through `e` (`a`, `a[:x]`, `a.b`) reaches."""
    while e is not None:
        if e.kind in _VARS:
            return str(e.value)
        if e.kind != "call":
            return None
        if e.receiver is not None and e.receiver.kind == "self" and e.name != "[]":
            return "@" + e.name
        e = e.receiver
    return None


def mentioned(exprs: list) -> list:
    """Every expression under `exprs`, block bodies included, without recursion."""
    stack, out = [x for x in exprs if x is not None], []
    while stack:
        x = stack.pop()
        if isinstance(x, Stmt):
            stack.extend(y for y in (x.target, x.expr, x.cond) if y is not None)
            stack.extend([*x.then, *x.orelse, *x.ensure, *(s for r in x.rescues for s in r.body)])
            continue
        out.append(x)
        stack.extend(y for y in (x.receiver, x.block_pass, *x.args, *x.parts, *kw_exprs(x)) if y is not None)
        if x.block is not None:
            stack.extend(x.block.body)
    out.reverse()
    return out


def exits_expr(e: Expr | None, framework: str) -> bool:
    """Evaluating `e` certainly leaves the body."""
    if e is None:
        return False
    if e.kind == "other":
        return e.value in ("return", "next", "break")
    if e.kind == "call" and e.name in ("&&", "and") and e.receiver is not None and len(e.args) == 1:
        return _answers(e.receiver) and exits_expr(e.args[0], framework)
    if e.kind != "call" or e.receiver is not None:
        return False
    return e.name in _EXITS or e.name == "redirect" and framework == "sinatra"


def _answers(e: Expr) -> bool:
    return e.kind == "call" and e.receiver is None and e.name in _ANSWERS


def covered(effects: list) -> frozenset:
    """The ids of the tests whose value is now safe for every sink."""
    return frozenset(leaf for g in effects if "*" in g.kinds for leaf in getattr(g, "leaves", ()))


def unguarded(tests: list, effects: list) -> set:
    """What a condition tested that no complete check accounts for."""
    done = covered(effects)
    return set().union(*[keys for leaf, keys in tests if leaf not in done]) if tests else set()


def _type_test(e: Expr) -> bool:
    return e.name in _TYPE_TESTS and len(e.args) == 1 and e.args[0].kind == "const" \
        and str(e.args[0].value) in _ANY_TYPE


def _leaves_loop(stmts: list) -> bool:
    for x in mentioned(stmts):
        if x.kind == "other" and x.value in ("break", "return") or x.kind == "call" and x.receiver is None \
                and x.name in _EXITS:
            return True
    stack = list(stmts)
    while stack:
        s = stack.pop()
        if s.kind in ("break", "return"):
            return True
        stack += [*s.then, *s.orelse, *s.ensure, *(y for r in s.rescues for y in r.body)]
    return False


@dataclass(frozen=True)
class _Absent:
    target: str
    kinds: frozenset = frozenset({"*"})


def absent(cond: Expr | None) -> tuple[list, list]:
    """(effects when true, when false) of a presence test of a variable: on the absent side it holds nothing."""
    true_side = False
    if cond is not None and cond.kind == "call" and cond.name in ("present?", "blank?", "nil?") and not cond.args:
        true_side = cond.name != "present?"
        cond = cond.receiver
    if cond is None or cond.kind not in ("lvar", "ivar"):
        return [], []
    effect = [_Absent(str(cond.value))]
    return (effect, []) if true_side else ([], effect)


_DEV_TESTS = frozenset("development? test? local?".split())
_DEV_NAMES = frozenset({"development", "test"})
_DEV = "this code runs only in development or test"


def operands(e: Expr, names: tuple) -> list:
    """The operands of a left-deep chain of one operator, left to right: no recursion however long it is."""
    out: list = []
    while e.kind == "call" and e.name in names and e.receiver is not None and len(e.args) == 1 and e.block is None:
        out.append(e.args[0])
        e = e.receiver
    out.append(e)
    out.reverse()
    return out


def never_runs(cond: Expr | None) -> tuple[str, str]:
    """(why the true side, why the false side) of a condition is not what runs in production, or ""."""
    if cond is None:
        return "", ""
    flip = False
    while cond.kind == "call" and cond.receiver is not None and cond.name in ("!", "not") and not cond.args:
        cond, flip = cond.receiver, not flip
    for names in (("||", "or"), ("&&", "and")):
        parts = operands(cond, names)
        if len(parts) > 1:
            true, false = zip(*[_one_side(x) for x in parts])
            every, some = all if names[0] == "||" else any, any if names[0] == "||" else all
            out = (_DEV if every(true) else "", _DEV if some(false) else "")
            return out[::-1] if flip else out
    out = _one_side(cond)
    return out[::-1] if flip else out


def _one_side(cond: Expr) -> tuple[str, str]:
    """`never_runs` of one test."""
    flip = False
    while cond.kind == "call" and cond.receiver is not None and cond.name in ("!", "not") and not cond.args:
        cond, flip = cond.receiver, not flip
    out = ("", "")
    if cond.kind == "false":
        out = ("this code is under `if false`", "")
    elif cond.kind == "call":
        r = cond.receiver
        rails = r is not None and r.kind == "call" and r.name == "env" and text(r) == "Rails.env"
        sinatra = cond.name in ("development?", "test?") and (r is None or text(r) == "settings")
        named = [str(a.value) for a in (cond.args[0].args if cond.args and cond.args[0].kind == "array"
                                        else cond.args) if a.kind in ("str", "sym")]
        if rails and cond.name in _DEV_TESTS or sinatra:
            out = (_DEV, "")
        elif rails and cond.name == "production?":
            out = ("", _DEV)
        elif rails and cond.name in ("==", "===", "!=", "in?") and named:
            if set(named) <= _DEV_NAMES:
                out = (_DEV, "")
            elif named == ["production"]:
                out = ("", _DEV)
            out = out[::-1] if cond.name == "!=" else out
    return out[::-1] if flip else out
