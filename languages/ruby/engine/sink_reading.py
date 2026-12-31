"""Reading IR expressions and taint values for `sinks.py`: what a call, a string or an array is."""
from __future__ import annotations

from languages.ruby.engine.ir import Expr
from languages.ruby.engine.taint_values import SERVER_PREFIX, Value

_REQUEST_ROOTS = ("params", "request", "cookies", "headers", "env")


# -- reading expressions -----------------------------------------------------

def _const(e: Expr | None) -> str:
    return str(e.value).lstrip(":") if e is not None and e.kind == "const" else ""


def _bare(e: Expr) -> bool:
    return e.receiver is None or e.receiver.kind == "self" or _const(e.receiver) == "Kernel"


def _root(e: Expr) -> Expr:
    while e.kind == "call" and e.receiver is not None:
        e = e.receiver
    return e


def _from_request(e: Expr | None) -> bool:
    """`params[:x]`, `request.referer`, `cookies.signed[:a]` and the like, also with a fallback (`a || b`)."""
    stack = [e]
    while stack:
        x = stack.pop()
        if x is None:
            continue
        if x.kind == "call" and x.name in ("||", "&&"):
            stack += [x.receiver, *x.args]
            continue
        r = _root(x)
        if r.kind == "call" and r.receiver is None and r.name in _REQUEST_ROOTS:
            return True
    return False


def _is_call(e: Expr | None, name: str, const: str | None = None) -> bool:
    return e is not None and e.kind == "call" and e.name == name and (const is None or _const(e.receiver) == const)


def _lit_str(e: Expr | None) -> str | None:
    return str(e.value) if e is not None and e.kind in ("str", "sym") and e.value is not None else None


def _rails_root(e: Expr) -> bool:
    return e.kind == "call" and e.name == "root" and _const(e.receiver) == "Rails"


def _pieces(e: Expr):
    """The parts of a string built by interpolation or `+`, left to right; `format` / `%` give the format text. No
    recursion: a chain may be thousands of parts long."""
    stack = [e]
    while stack:
        e = stack.pop()
        if e.kind == "interp":
            stack += reversed(e.parts)
        elif e.kind == "call" and e.name == "+" and e.receiver is not None and len(e.args) == 1:
            stack += [e.args[0], e.receiver]
        elif e.kind == "call" and (e.name == "%" and _lit_str(e.receiver) is not None
                                   or e.name in ("format", "sprintf") and _bare(e) and e.args and _lit_str(e.args[0])):
            text = _lit_str(e.receiver) if e.name == "%" else _lit_str(e.args[0])
            head = text.split("%", 1)[0]
            yield Expr("str", e.line, value=head)
            if head != text:
                yield Expr("other", e.line, value="format")
        else:
            yield e


def _prefix(e: Expr | None, v: Value) -> str | None:
    """The literal text a string starts with; `SERVER_PREFIX` when it starts with something of unknown content that
    is no request value; None when it may start with input."""
    if e is None or e.kind not in ("str", "interp", "call"):
        return v.literal
    if e.kind == "call" and e.name not in ("+", "%", "format", "sprintf"):
        return v.literal
    out, first = "", None
    for p in _pieces(e):
        if p.kind == "str":
            out += str(p.value)
            continue
        first = p
        break
    if first is None or out:
        return out
    if _rails_root(_root_call(first)):
        return "/"
    if first is e:
        return v.literal
    return None if _from_request(first) else SERVER_PREFIX


def _root_call(e: Expr) -> Expr:
    """`Rails.root` under `Rails.root.join(..).to_s`."""
    while e.kind == "call" and e.receiver is not None and not _rails_root(e):
        e = e.receiver
    return e


def _suffixed(e: Expr) -> bool:
    """A built name with literal text before or after the input: only some names can be reached."""
    return e.kind in ("interp", "call") and any(p.kind == "str" and str(p.value) for p in _pieces(e))


# -- what a value holds ------------------------------------------------------

def _is_array(e: Expr | None, v: Value) -> bool:
    return (e is not None and e.kind == "array") or v.tag == "array" or "0" in v.fields


def _elements(e: Expr | None, v: Value) -> list[tuple[Expr | None, Value]] | None:
    """The elements of an array, or None when they are not all known (it was built up by mutation)."""
    keys = sorted((k for k in v.fields if k.isdigit()), key=int)
    known = set()
    for k in keys:
        known.update(v.fields[k].flows)
    if not set(v.flows) <= known:
        return None
    exprs = e.args if e is not None and e.kind == "array" else []
    return [(exprs[i] if i < len(exprs) else None, v.fields[k]) for i, k in enumerate(keys)]


def _is_splat(e: Expr | None, kind: str = "splat") -> bool:
    return e is not None and e.kind == "other" and e.value == kind


def _is_hash(e: Expr | None, v: Value) -> bool:
    return (e is not None and e.kind == "hash") or v.tag == "hash"
