"""Lower a tree-sitter-java tree into the IR declarations, statements and expressions."""
from __future__ import annotations

from . import ts
from .ir import Annotation, Field, FileIR, Method, Param, TypeDecl, iter_types, overlaps

_TYPE_KINDS = {
    "class_declaration": "class",
    "interface_declaration": "interface",
    "enum_declaration": "enum",
    "record_declaration": "record",
    "annotation_type_declaration": "annotation",
}
_COMMENTS = ("line_comment", "block_comment")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "\n": "",
            '"': '"', "'": "'", "\\": "\\", "s": " "}


# ---------------------------------------------------------------- expressions

class _Ctx:
    """Per-type lowering state: the enclosing type (receives synthetic lambdas and anonymous
    classes) and the counters that name them. `owner=None` means a detached context, where nothing
    synthetic is materialised."""

    def __init__(self, owner: TypeDecl | None = None, path: str = "", package: str = ""):
        self.owner = owner
        self.path = path
        self.package = package
        self.lambdas = 0
        self.anons = 0
        self.type_vars: tuple[str, ...] = owner.type_vars if owner is not None else ()


_OCTAL = "01234567"
_TYPE_NODES = ("type_identifier", "scoped_type_identifier", "generic_type", "array_type",
               "integral_type", "floating_point_type", "boolean_type", "void_type")


def _unescape(s: str) -> str:
    out, i = [], 0
    while i < len(s):
        if s[i] != "\\" or i + 1 >= len(s):
            out.append(s[i])
            i += 1
            continue
        c = s[i + 1]
        if c in _OCTAL:
            j = i + 2
            limit = i + (4 if c in "0123" else 3)
            while j < limit and j < len(s) and s[j] in _OCTAL:
                j += 1
            out.append(chr(int(s[i + 1:j], 8)))
            i = j
        elif c == "u":
            j = i + 1
            while j < len(s) and s[j] == "u":
                j += 1
            hexd = s[j:j + 4]
            try:
                out.append(chr(int(hexd, 16)) if len(hexd) == 4 else s[i:j + len(hexd)])
            except ValueError:
                out.append(s[i:j + len(hexd)])
            i = j + len(hexd)
        else:
            out.append(_ESCAPES.get(c, s[i:i + 2]))
            i += 2
    return "".join(out)


def _text_block(raw: str) -> str:
    """Java text-block value: drop the opening line, strip common indentation (the closing
    delimiter line counts), strip trailing spaces, then interpret escapes."""
    body = raw[3:-3] if raw.endswith('"""') else raw[3:]
    body = body.replace("\r\n", "\n").replace("\r", "\n")
    body = body.split("\n", 1)[1] if "\n" in body else ""
    lines = body.split("\n")
    sig = [ln for ln in lines[:-1] if ln.strip()] + [lines[-1]]
    indent = min(len(ln) - len(ln.lstrip(" \t")) if ln.strip() else len(ln) for ln in sig)
    return _unescape("\n".join(ln[indent:].rstrip(" \t") for ln in lines))


def _num(raw: str, as_float: bool):
    s = raw.replace("_", "")
    try:
        if as_float:
            return float(s.rstrip("fFdD"))
        return int(s.rstrip("lL"), 0)
    except ValueError:
        return raw


def _strip_generics(s: str) -> str:
    out, depth = [], 0
    for ch in s:
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth = max(0, depth - 1)
        elif depth == 0:
            out.append(ch)
    return "".join(out).strip()


def _kids(node) -> list:
    return [c for c in node.named_children if c.type not in _COMMENTS]


def _unknown(node, src: bytes) -> dict:
    return {"k": "unknown", "line": ts.line(node) if node is not None else 0,
            "text": ts.text(node, src) if node is not None else ""}


def _args(node, src: bytes, ctx) -> list[dict]:
    return [lower_expr(c, src, ctx) for c in _kids(node)] if node is not None else []


def _binds(node, src: bytes) -> list[list[str]]:
    """[type, name] for every variable a pattern binds, flattened over nested record patterns."""
    kids = [c for c in _kids(node) if c.type != "modifiers"]
    if node.type == "record_pattern":
        out: list[list[str]] = []
        for body in kids[1:]:
            for comp in _kids(body):
                out += _binds(comp, src)
        return out
    if node.type in ("type_pattern", "record_pattern_component") and len(kids) > 1:
        if kids[0].type == "record_pattern":
            return _binds(kids[0], src)
        return [[ts.text(kids[0], src), ts.text(kids[-1], src)]]
    return []


def _pattern(node, src: bytes) -> dict:
    """A type or record pattern as an `instanceof` with no subject (switch labels)."""
    kids = [c for c in _kids(node) if c.type != "modifiers"]
    bind = None
    if node.type != "record_pattern" and len(kids) > 1:
        bind = ts.text(kids[-1], src)
    return {"k": "instanceof", "e": None, "type": ts.text(kids[0], src), "bind": bind,
            "binds": _binds(node, src), "line": ts.line(node)}


def _lambda(node, src: bytes, ctx, ln: int) -> dict:
    pn = node.child_by_field_name("parameters")
    params: list[Param] = []
    if pn is not None:
        if pn.type == "identifier":
            params = [Param(ts.text(pn, src), "", [], ts.line(pn))]
        elif pn.type == "inferred_parameters":
            params = [Param(ts.text(c, src), "", [], ts.line(c)) for c in _kids(pn)]
        else:
            params = _params(pn, src, ctx)
    bn = node.child_by_field_name("body")
    if bn is not None and bn.type == "block":
        body: list | dict = lower_block(bn, src, ctx)
        stmts = body
    else:
        body = lower_expr(bn, src, ctx)
        stmts = [{"k": "return", "e": body, "line": body["line"]}]
    ctx.lambdas += 1
    name = f"lambda${ln}${ctx.lambdas}"
    if ctx.owner is not None:
        ctx.owner.methods.append(Method(
            name=name, params=params, return_type=None, annotations=[], modifiers=set(),
            body=stmts, line=ln, start_line=ln, end_line=ts.end_line(node), synthetic="lambda",
            type_vars=ctx.type_vars))
    return {"k": "lambda", "params": [p.name for p in params], "body": body, "method": name,
            "line": ln}


def _anon_class(cb, src: bytes, ctx, tname: str) -> str | None:
    owner = ctx.owner
    if owner is None:
        return None
    ctx.anons += 1
    name = f"${ctx.anons}"
    sub = TypeDecl(name=name, kind="class", package=ctx.package, qualified=f"{owner.qualified}.{name}",
                   annotations=[], modifiers=set(), extends=[tname], implements=[], fields=[],
                   methods=[], inner=[], file=ctx.path, line=ts.line(cb), end_line=ts.end_line(cb),
                   outer=owner.qualified, type_vars=ctx.type_vars)
    owner.inner.append(sub)
    _lower_members(sub, _kids(cb), src, ctx.path, ctx.package)
    return sub.qualified


def _new(node, src: bytes, ctx, ln: int) -> dict:
    tn = node.child_by_field_name("type")
    ttext = _strip_generics(ts.text(tn, src)) if tn is not None else ""
    cb = next((c for c in node.children if c.type == "class_body"), None)
    anon = None
    if cb is not None:
        anon = _anon_class(cb, src, ctx, _super_name(tn, src) if tn is not None else "")
    first = node.children[0]
    outer = lower_expr(first, src, ctx) if first.type != "new" else None
    return {"k": "new", "type": ttext, "args": _args(node.child_by_field_name("arguments"), src, ctx),
            "anon": anon, "outer": outer, "line": ln}


def _newarray(node, src: bytes, ctx, ln: int) -> dict:
    dims = [lower_expr(_kids(d)[0], src, ctx) for d in node.children_by_field_name("dimensions")
            if d.type == "dimensions_expr" and _kids(d)]
    v = node.child_by_field_name("value")
    items = lower_expr(v, src, ctx).get("items") if v is not None else None
    return {"k": "newarray", "type": ts.text(node.child_by_field_name("type"), src), "dims": dims,
            "items": items, "line": ln}


def _mref(node, src: bytes, ctx, ln: int) -> dict:
    first = _kids(node)[0]
    name = ts.text(node.children[-1], src)
    # An identifier or field chain may be a variable or a type: keep it as an expression and
    # let name resolution decide. Syntactic type forms go to `type`.
    if first.type in _TYPE_NODES:
        return {"k": "mref", "obj": None, "type": ts.text(first, src), "name": name, "line": ln}
    return {"k": "mref", "obj": lower_expr(first, src, ctx), "type": None, "name": name,
            "line": ln}


def _instanceof(node, src: bytes, ctx, ln: int) -> dict:
    e = lower_expr(node.child_by_field_name("left"), src, ctx)
    pat = node.child_by_field_name("pattern")
    if pat is not None:
        p = _pattern(pat, src)
        return {"k": "instanceof", "e": e, "type": p["type"], "bind": p["bind"],
                "binds": p["binds"], "line": ln}
    nm = node.child_by_field_name("name")
    ttype = ts.text(node.child_by_field_name("right"), src)
    bind = ts.text(nm, src) if nm is not None else None
    return {"k": "instanceof", "e": e, "type": ttype, "bind": bind,
            "binds": [[ttype, bind]] if bind else [], "line": ln}


def _switch(node, src: bytes, ctx, ln: int) -> dict:
    cases = []
    body = node.child_by_field_name("body")
    for g in _kids(body) if body is not None else []:
        labels: list[dict] = []
        guard = None
        rest = []
        for c in _kids(g):
            if c.type != "switch_label":
                rest.append(c)
                continue
            if any(x.type == "default" for x in c.children):
                labels.append({"k": "name", "id": "default", "line": ts.line(c)})
            for x in _kids(c):
                if x.type == "guard":
                    gk = _kids(x)
                    guard = lower_expr(gk[0], src, ctx) if gk else None
                elif x.type == "pattern":
                    pk = _kids(x)
                    labels.append(_pattern(pk[0], src) if pk else _unknown(x, src))
                elif x.type in ("type_pattern", "record_pattern"):
                    labels.append(_pattern(x, src))
                else:
                    labels.append(lower_expr(x, src, ctx))
        if g.type == "switch_rule" and len(rest) == 1 and rest[0].type == "expression_statement":
            ek = _kids(rest[0])
            cbody: list | dict = lower_expr(ek[0], src, ctx) if ek else _unknown(rest[0], src)
        elif g.type == "switch_rule" and len(rest) == 1:
            cbody = lower_block(rest[0], src, ctx)
        else:
            cbody = [s for c in rest for s in _lower_stmt(c, src, ctx)]
        cases.append({"labels": labels, "guard": guard, "body": cbody})
    return {"k": "switch", "e": lower_expr(node.child_by_field_name("condition"), src, ctx),
            "cases": cases, "line": ln}


def _drive(steps) -> None:
    """Run a lowering that yields the nested lowering it needs next, so that long `else if` and
    ternary chains and deeply nested `if`s do not use one stack frame per level."""
    stack = [steps]
    while stack:
        nested = next(stack[-1], None)
        if nested is None:
            stack.pop()
        else:
            stack.append(nested)


def _ternary_steps(node, src: bytes, ctx, into: list):
    """Append the lowered ternary to `into`; arms that are ternaries are yielded, not recursed into."""
    try:
        parts = [lower_expr(node.child_by_field_name("condition"), src, ctx)]
        for name in ("consequence", "alternative"):
            arm = node.child_by_field_name(name)
            if arm is not None and arm.type == "ternary_expression":
                yield _ternary_steps(arm, src, ctx, parts)
            else:
                parts.append(lower_expr(arm, src, ctx))
        into.append({"k": "cond", "c": parts[0], "a": parts[1], "b": parts[2], "line": ts.line(node)})
    except Exception:  # noqa: BLE001 -- lowering must never fail a scan
        into.append(_unknown(node, src))


def lower_expr(node, src: bytes, ctx) -> dict:
    """Lower an expression node. Never raises: anything unmapped (or any failure) is `unknown`."""
    if node is None:
        return _unknown(None, src)
    try:
        return _lower_expr(node, src, ctx)
    except Exception:  # noqa: BLE001 -- lowering must never fail a scan
        return _unknown(node, src)


def _lower_expr(node, src: bytes, ctx) -> dict:
    ln = ts.line(node)
    t = node.type
    if t in ("string_literal", "text_block"):
        raw = ts.text(node, src)
        # This grammar version parses text blocks as string_literal; both spellings are handled.
        if t == "text_block" or raw.startswith('"""'):
            return {"k": "lit", "t": "str", "v": _text_block(raw), "line": ln}
        return {"k": "lit", "t": "str", "v": _unescape(raw[1:-1]), "line": ln}
    if t == "character_literal":
        return {"k": "lit", "t": "char", "v": _unescape(ts.text(node, src)[1:-1]), "line": ln}
    if t in ("decimal_integer_literal", "hex_integer_literal", "octal_integer_literal",
             "binary_integer_literal"):
        raw = ts.text(node, src)
        return {"k": "lit", "t": "int", "v": _num(raw, False), "text": raw, "line": ln}
    if t in ("decimal_floating_point_literal", "hex_floating_point_literal"):
        return {"k": "lit", "t": "float", "v": _num(ts.text(node, src), True), "line": ln}
    if t in ("true", "false"):
        return {"k": "lit", "t": "bool", "v": t == "true", "line": ln}
    if t == "null_literal":
        return {"k": "lit", "t": "null", "v": None, "line": ln}
    if t in ("element_value_array_initializer", "array_initializer"):
        return {"k": "array", "items": [lower_expr(c, src, ctx) for c in _kids(node)], "line": ln}
    if t == "identifier":
        return {"k": "name", "id": ts.text(node, src), "line": ln}
    if t in ("this", "super"):
        return {"k": t, "line": ln}
    if t == "field_access":
        return {"k": "field", "obj": lower_expr(node.child_by_field_name("object"), src, ctx),
                "name": ts.text(node.child_by_field_name("field"), src), "line": ln}
    if t == "parenthesized_expression" and node.named_child_count == 1:
        return lower_expr(_kids(node)[0], src, ctx)
    if t == "method_invocation":
        o = node.child_by_field_name("object")
        return {"k": "call", "obj": lower_expr(o, src, ctx) if o is not None else None,
                "name": ts.text(node.child_by_field_name("name"), src),
                "args": _args(node.child_by_field_name("arguments"), src, ctx), "line": ln}
    if t == "object_creation_expression":
        return _new(node, src, ctx, ln)
    if t == "array_creation_expression":
        return _newarray(node, src, ctx, ln)
    if t == "binary_expression":
        # Walk the left spine iteratively: long concatenations would exhaust the stack.
        chain = [node]
        while chain[-1].child_by_field_name("left") is not None                 and chain[-1].child_by_field_name("left").type == "binary_expression":
            chain.append(chain[-1].child_by_field_name("left"))
        acc = lower_expr(chain[-1].child_by_field_name("left"), src, ctx)
        for n in reversed(chain):
            acc = {"k": "bin", "op": ts.text(n.child_by_field_name("operator"), src), "l": acc,
                   "r": lower_expr(n.child_by_field_name("right"), src, ctx), "line": ts.line(n)}
        return acc
    if t == "unary_expression":
        return {"k": "unary", "op": ts.text(node.child_by_field_name("operator"), src),
                "e": lower_expr(node.child_by_field_name("operand"), src, ctx), "line": ln}
    if t == "update_expression":
        op = next(ts.text(c, src) for c in node.children if c.type in ("++", "--"))
        post = node.children[0].type not in ("++", "--")
        return {"k": "unary", "op": "post" + op if post else op,
                "e": lower_expr(_kids(node)[0], src, ctx), "line": ln}
    if t == "ternary_expression":
        out: list = []
        _drive(_ternary_steps(node, src, ctx, out))
        return out[0]
    if t == "cast_expression":
        types = " & ".join(ts.text(x, src) for x in node.children_by_field_name("type"))
        return {"k": "cast", "type": types,
                "e": lower_expr(node.child_by_field_name("value"), src, ctx), "line": ln}
    if t == "instanceof_expression":
        return _instanceof(node, src, ctx, ln)
    if t == "lambda_expression":
        return _lambda(node, src, ctx, ln)
    if t == "method_reference":
        return _mref(node, src, ctx, ln)
    if t == "array_access":
        return {"k": "index", "obj": lower_expr(node.child_by_field_name("array"), src, ctx),
                "idx": lower_expr(node.child_by_field_name("index"), src, ctx), "line": ln}
    if t == "assignment_expression":
        return {"k": "assign", "target": lower_expr(node.child_by_field_name("left"), src, ctx),
                "op": ts.text(node.child_by_field_name("operator"), src),
                "value": lower_expr(node.child_by_field_name("right"), src, ctx), "line": ln}
    if t == "switch_expression":
        return _switch(node, src, ctx, ln)
    if t == "class_literal":
        return {"k": "class_lit", "type": ts.text(_kids(node)[0], src), "line": ln}
    return _unknown(node, src)


# ----------------------------------------------------------------- statements

def _local(node, src: bytes, ctx) -> list[dict]:
    ttext = ts.text(node.child_by_field_name("type"), src)
    out = []
    for d in node.children_by_field_name("declarator"):
        v = d.child_by_field_name("value")
        out.append({"k": "local", "type": ttext + _dims(d, src),
                    "name": ts.text(d.child_by_field_name("name"), src),
                    "init": lower_expr(v, src, ctx) if v is not None else None,
                    "line": ts.line(d)})
    return out


def _dims(node, src: bytes) -> str:
    """C-style array dimensions written after a name (`String a[]`), as part of the type."""
    dims = node.child_by_field_name("dimensions")
    return "".join(ts.text(dims, src).split()) if dims is not None else ""


def _resource(node, src: bytes, ctx) -> list[dict]:
    tn = node.child_by_field_name("type")
    nm = node.child_by_field_name("name")
    if tn is not None and nm is not None:
        v = node.child_by_field_name("value")
        return [{"k": "local", "type": ts.text(tn, src) + _dims(node, src), "name": ts.text(nm, src),
                 "init": lower_expr(v, src, ctx) if v is not None else None, "line": ts.line(node)}]
    ek = _kids(node)
    return [{"k": "expr", "e": lower_expr(ek[0], src, ctx), "line": ts.line(node)}] if ek else []


def _try(node, src: bytes, ctx, ln: int) -> dict:
    res = node.child_by_field_name("resources")
    resources = [s for r in _kids(res) for s in _resource(r, src, ctx)] if res is not None else []
    catches, fin = [], None
    for c in _kids(node):
        if c.type == "catch_clause":
            p = next((x for x in _kids(c) if x.type == "catch_formal_parameter"), None)
            ct = next((x for x in _kids(p) if x.type == "catch_type"), None) if p is not None else None
            pname = p.child_by_field_name("name") if p is not None else None
            catches.append({"types": [_simple_type(x, src) for x in _kids(ct)] if ct is not None else [],
                            "name": ts.text(pname, src) if pname is not None else "",
                            "body": lower_block(c.child_by_field_name("body"), src, ctx)})
        elif c.type == "finally_clause":
            fin = lower_block(next((x for x in _kids(c) if x.type == "block"), None), src, ctx)
    return {"k": "try", "resources": resources,
            "body": lower_block(node.child_by_field_name("body"), src, ctx),
            "catches": catches, "fin": fin, "line": ln}


def _for(node, src: bytes, ctx, ln: int) -> dict:
    init = []
    for i in node.children_by_field_name("init"):
        if i.type == "local_variable_declaration":
            init += _local(i, src, ctx)
        else:
            init.append({"k": "expr", "e": lower_expr(i, src, ctx), "line": ts.line(i)})
    c = node.child_by_field_name("condition")
    return {"k": "for", "init": init, "c": lower_expr(c, src, ctx) if c is not None else None,
            "update": [lower_expr(u, src, ctx) for u in node.children_by_field_name("update")],
            "body": lower_block(node.child_by_field_name("body"), src, ctx), "line": ln}


def _first_expr(node, src: bytes, ctx) -> dict | None:
    ek = _kids(node)
    return lower_expr(ek[0], src, ctx) if ek else None


def _lower_stmt(node, src: bytes, ctx) -> list[dict]:
    try:
        return _stmt(node, src, ctx)
    except Exception:  # noqa: BLE001 -- lowering must never fail a scan
        return [_unknown(node, src)]


def _stmt(node, src: bytes, ctx) -> list[dict]:
    ln = ts.line(node)
    t = node.type
    if t in _COMMENTS or t in (";", "empty_statement"):
        return []
    if t == "local_variable_declaration":
        return _local(node, src, ctx)
    if t == "expression_statement":
        return [{"k": "expr", "e": _first_expr(node, src, ctx) or _unknown(node, src), "line": ln}]
    if t == "assert_statement":
        ek = _kids(node)
        return [{"k": "assert", "c": lower_expr(ek[0], src, ctx) if ek else _unknown(node, src),
                 "msg": lower_expr(ek[1], src, ctx) if len(ek) > 1 else None, "line": ln}]
    if t == "explicit_constructor_invocation":
        name = ts.text(node.child_by_field_name("constructor"), src)
        o = node.child_by_field_name("object")
        call = {"k": "call", "obj": lower_expr(o, src, ctx) if o is not None else None, "name": name,
                "args": _args(node.child_by_field_name("arguments"), src, ctx), "line": ln}
        return [{"k": "expr", "e": call, "line": ln}]
    if t == "return_statement":
        return [{"k": "return", "e": _first_expr(node, src, ctx), "line": ln}]
    if t == "throw_statement":
        return [{"k": "throw", "e": _first_expr(node, src, ctx) or _unknown(node, src), "line": ln}]
    if t == "yield_statement":
        return [{"k": "yield", "e": _first_expr(node, src, ctx) or _unknown(node, src), "line": ln}]
    if t == "if_statement":
        out: list[dict] = []
        _drive(_if_steps(node, src, ctx, out))
        return out
    if t in ("while_statement", "do_statement"):
        return [{"k": "while" if t == "while_statement" else "do",
                 "c": lower_expr(node.child_by_field_name("condition"), src, ctx),
                 "body": lower_block(node.child_by_field_name("body"), src, ctx), "line": ln}]
    if t == "for_statement":
        return [_for(node, src, ctx, ln)]
    if t == "enhanced_for_statement":
        return [{"k": "foreach", "type": ts.text(node.child_by_field_name("type"), src) + _dims(node, src),
                 "name": ts.text(node.child_by_field_name("name"), src),
                 "iter": lower_expr(node.child_by_field_name("value"), src, ctx),
                 "body": lower_block(node.child_by_field_name("body"), src, ctx), "line": ln}]
    if t in ("try_statement", "try_with_resources_statement"):
        return [_try(node, src, ctx, ln)]
    if t == "switch_expression":
        return [_switch(node, src, ctx, ln)]
    if t in ("block", "constructor_body"):
        return [{"k": "block", "body": lower_block(node, src, ctx), "line": ln}]
    if t == "synchronized_statement":
        lock = next((c for c in _kids(node) if c.type == "parenthesized_expression"), None)
        return [{"k": "sync", "lock": lower_expr(lock, src, ctx),
                 "body": lower_block(node.child_by_field_name("body"), src, ctx), "line": ln}]
    if t in ("break_statement", "continue_statement"):
        return [{"k": t.split("_")[0], "line": ln}]
    if t == "labeled_statement":
        kids = _kids(node)
        return [{"k": "labeled", "label": ts.text(kids[0], src),
                 "body": [s for c in kids[1:] for s in _lower_stmt(c, src, ctx)], "line": ln}]
    if t in _TYPE_KINDS:
        if ctx.owner is None:
            return [_unknown(node, src)]
        sub = _lower_type(node, src, ctx.path, ctx.package, ctx.owner, ctx.type_vars)
        ctx.owner.inner.append(sub)
        return [{"k": "local_class", "type": sub.name, "line": ln}]
    return [_unknown(node, src)]


def _if_steps(node, src: bytes, ctx, into: list):
    """Append the lowered `if` to `into`; an `if` directly in one of its arms is yielded."""
    try:
        out = {"k": "if", "c": lower_expr(node.child_by_field_name("condition"), src, ctx),
               "then": [], "else": None, "line": ts.line(node)}
        for key, name in (("then", "consequence"), ("else", "alternative")):
            arm = node.child_by_field_name(name)
            if arm is None:
                continue
            out[key] = body = []
            for child in arm.named_children if arm.type == "block" else [arm]:
                if child.type == "if_statement":
                    yield _if_steps(child, src, ctx, body)
                else:
                    body.extend(_lower_stmt(child, src, ctx))
        into.append(out)
    except Exception:  # noqa: BLE001 -- lowering must never fail a scan
        into.append(_unknown(node, src))


def lower_block(node, src: bytes, ctx=None) -> list[dict]:
    """Lower a block (its statements) or a single statement to a list of statements."""
    if node is None:
        return []
    ctx = ctx if ctx is not None else _Ctx()
    if node.type in ("block", "constructor_body"):
        return [s for c in node.named_children for s in _lower_stmt(c, src, ctx)]
    return _lower_stmt(node, src, ctx)


# --------------------------------------------------------------- declarations

def _simple_type(node, src: bytes) -> str:
    """Simple name with generics and qualification stripped."""
    s = ts.text(node, src).split("<", 1)[0].strip()
    return s.rsplit(".", 1)[-1]


def _super_name(node, src: bytes) -> str:
    """A supertype as written, qualifier included, without generics and type annotations."""
    if node.type == "generic_type":
        return _super_name(node.named_children[0], src)
    if node.type in ("scoped_type_identifier", "annotated_type"):
        return ".".join(_super_name(c, src) for c in node.named_children
                        if c.type not in ("annotation", "marker_annotation", *_COMMENTS))
    return ts.text(node, src).split("<", 1)[0].strip()


def _annotation(node, src: bytes, ctx: _Ctx) -> Annotation:
    name = ts.text(node.child_by_field_name("name"), src).rsplit(".", 1)[-1]
    args: dict[str, dict] = {}
    al = node.child_by_field_name("arguments")
    if al is not None:
        for c in al.named_children:
            if c.type == "element_value_pair":
                args[ts.text(c.child_by_field_name("key"), src)] = lower_expr(
                    c.child_by_field_name("value"), src, ctx)
            elif c.type not in _COMMENTS:
                args["value"] = lower_expr(c, src, ctx)
    return Annotation(name, args, ts.line(node))


def _modifiers(node, src: bytes, ctx: _Ctx) -> tuple[set[str], list[Annotation]]:
    mods: set[str] = set()
    anns: list[Annotation] = []
    for c in node.children:
        if c.type == "modifiers":
            for m in c.children:
                if m.type in ("annotation", "marker_annotation"):
                    anns.append(_annotation(m, src, ctx))
                elif m.type not in _COMMENTS:
                    mods.add(ts.text(m, src))
    return mods, anns


def _param(node, src: bytes, ctx: _Ctx) -> Param:
    _, anns = _modifiers(node, src, ctx)
    if node.type == "spread_parameter":
        tnode = next(c for c in node.named_children
                     if c.type not in ("modifiers", "variable_declarator") and c.type not in _COMMENTS)
        decl = next(c for c in node.named_children if c.type == "variable_declarator")
        name = ts.text(decl.child_by_field_name("name"), src)
        return Param(name, ts.text(tnode, src), anns, ts.line(node), True)
    tnode = node.child_by_field_name("type")
    return Param(ts.text(node.child_by_field_name("name"), src), ts.text(tnode, src) + _dims(node, src),
                 anns, ts.line(node))


def _params(node, src: bytes, ctx: _Ctx) -> list[Param]:
    if node is None:
        return []
    return [_param(c, src, ctx) for c in node.named_children
            if c.type in ("formal_parameter", "spread_parameter")]


def _type_vars(node, src: bytes) -> tuple[str, ...]:
    """The names a declaration's `<...>` introduces."""
    params = node.child_by_field_name("type_parameters")
    if params is None:
        params = next((c for c in node.named_children if c.type == "type_parameters"), None)
    out = []
    for p in _kids(params) if params is not None else []:
        nm = next((c for c in p.named_children if c.type in ("type_identifier", "identifier")), None)
        if nm is not None:
            out.append(ts.text(nm, src))
    return tuple(out)


def _method(node, src: bytes, ctx: _Ctx) -> Method:
    mods, anns = _modifiers(node, src, ctx)
    ctor = node.type in ("constructor_declaration", "compact_constructor_declaration")
    rt = node.child_by_field_name("type")
    body = node.child_by_field_name("body")
    nm = node.child_by_field_name("name")
    outer_vars = ctx.type_vars
    ctx.type_vars = type_vars = outer_vars + _type_vars(node, src)
    try:
        lowered = lower_block(body, src, ctx) if body is not None else None
    finally:
        ctx.type_vars = outer_vars
    return Method(
        name=ts.text(nm, src),
        params=_params(node.child_by_field_name("parameters"), src, ctx),
        return_type=None if ctor or rt is None else ts.text(rt, src) + _dims(node, src),
        annotations=anns, modifiers=mods,
        body=lowered,
        line=ts.line(nm), start_line=ts.line(node), end_line=ts.end_line(node),
        is_constructor=ctor, type_vars=type_vars)


def _element(node, src: bytes, ctx: _Ctx) -> Method:
    """An annotation element (`String[] path() default {};`)."""
    mods, anns = _modifiers(node, src, ctx)
    nm = node.child_by_field_name("name")
    dv = node.child_by_field_name("value")
    default = None
    if dv is not None:
        default = lower_expr(dv, src, ctx)
    return Method(name=ts.text(nm, src), params=[],
                  return_type=ts.text(node.child_by_field_name("type"), src) + _dims(node, src),
                  annotations=anns, modifiers=mods, body=None, line=ts.line(nm),
                  start_line=ts.line(node), end_line=ts.end_line(node), synthetic="element", default=default)


def _fields(node, src: bytes, ctx: _Ctx) -> list[Field]:
    mods, anns = _modifiers(node, src, ctx)
    ttext = ts.text(node.child_by_field_name("type"), src)
    out = []
    for d in node.children_by_field_name("declarator"):
        v = d.child_by_field_name("value")
        out.append(Field(ts.text(d.child_by_field_name("name"), src), ttext + _dims(d, src), set(mods),
                         list(anns), lower_expr(v, src, ctx) if v is not None else None,
                         ts.line(d), end_line=ts.end_line(node)))
    return out


def _type_names(node) -> list:
    """Type nodes inside a superclass / super_interfaces / extends_interfaces node."""
    out = []
    for c in node.named_children:
        if c.type == "type_list":
            out.extend(x for x in c.named_children if x.type not in _COMMENTS)
        elif c.type not in _COMMENTS:
            out.append(c)
    return out


def _lower_members(t: TypeDecl, members: list, src: bytes, path: str, package: str,
                   ctx: _Ctx | None = None) -> None:
    implicit = {"public", "static", "final"} if t.kind in ("interface", "annotation") else set()
    ctx = ctx if ctx is not None else _Ctx(t, path, package)
    for c in members:
        if c.type in _TYPE_KINDS:
            t.inner.append(_lower_type(c, src, path, package, t))
        elif c.type in ("field_declaration", "constant_declaration"):
            for f in _fields(c, src, ctx):
                f.modifiers |= implicit
                t.fields.append(f)
        elif c.type in ("static_initializer", "block"):
            static = c.type == "static_initializer"
            blk = next((x for x in c.named_children if x.type == "block"), None) if static else c
            t.methods.append(Method(
                name="<clinit>" if static else "<init>", params=[], return_type=None,
                annotations=[], modifiers={"static"} if static else set(),
                body=lower_block(blk, src, ctx) if blk is not None else [],
                line=ts.line(c), start_line=ts.line(c), end_line=ts.end_line(c),
                synthetic="init"))
        elif c.type == "enum_constant":
            nm = c.child_by_field_name("name")
            cargs = c.child_by_field_name("arguments")
            cinit = None
            if cargs is not None:
                cinit = {"k": "new", "type": t.name, "args": _args(cargs, src, ctx), "anon": None,
                         "line": ts.line(c)}
            t.fields.append(Field(ts.text(nm, src), t.name, {"public", "static", "final"},
                                  _modifiers(c, src, ctx)[1], cinit, ts.line(c), end_line=ts.end_line(c)))
            cb = c.child_by_field_name("body")
            if cb is not None:
                sub = TypeDecl(name=ts.text(nm, src), kind="class", package=package,
                               qualified=f"{t.qualified}.{ts.text(nm, src)}",
                               annotations=[], modifiers=set(), extends=[t.name],
                               implements=[], fields=[], methods=[], inner=[], file=path,
                               line=ts.line(c), end_line=ts.end_line(c), outer=t.qualified)
                _lower_members(sub, list(cb.named_children), src, path, package)
                t.inner.append(sub)
        elif c.type == "annotation_type_element_declaration":
            nm = c.child_by_field_name("name")
            if nm is not None and ts.text(nm, src).strip():
                t.methods.append(_element(c, src, ctx))
        elif c.type in ("method_declaration", "constructor_declaration",
                        "compact_constructor_declaration"):
            nm = c.child_by_field_name("name")
            if nm is None or not ts.text(nm, src).strip():
                continue  # damaged member; covered by the file's error_regions
            t.methods.append(_method(c, src, ctx))


def _lower_type(node, src: bytes, path: str, package: str, outer: TypeDecl | None,
                type_vars: tuple[str, ...] | None = None) -> TypeDecl:
    kind = _TYPE_KINDS[node.type]
    name = ts.text(node.child_by_field_name("name"), src)
    prefix = outer.qualified if outer else package
    extends: list[str] = []
    implements: list[str] = []
    for c in node.children:
        if c.type in ("superclass", "extends_interfaces"):
            extends += [_super_name(x, src) for x in _type_names(c)]
        elif c.type == "super_interfaces":
            implements += [_super_name(x, src) for x in _type_names(c)]
    t = TypeDecl(name=name, kind=kind, package=package,
                 qualified=f"{prefix}.{name}" if prefix else name,
                 annotations=[], modifiers=set(), extends=extends, implements=implements,
                 fields=[], methods=[], inner=[], file=path, line=ts.line(node),
                 end_line=ts.end_line(node), outer=outer.qualified if outer else None)
    if type_vars is None:
        type_vars = outer.type_vars if outer else ()
    t.type_vars = type_vars + _type_vars(node, src)
    ctx = _Ctx(t, path, package)     # one per type: anonymous classes and lambdas are numbered once
    t.modifiers, t.annotations = _modifiers(node, src, ctx)
    if kind == "record":
        t.record_components = _params(node.child_by_field_name("parameters"), src, ctx)
    body = node.child_by_field_name("body")
    if body is not None:
        members = []
        for c in body.named_children:
            if c.type == "enum_body_declarations":
                members.extend(c.named_children)
            else:
                members.append(c)
        _lower_members(t, members, src, path, package, ctx)
    if kind == "record":
        declared = {m.name for m in t.methods if not m.is_constructor}
        for p in t.record_components:
            t.fields.append(Field(p.name, p.type, {"private", "final"}, list(p.annotations),
                                  None, p.line, end_line=p.line))
            if p.name not in declared:
                t.methods.append(Method(p.name, [], p.type, [], {"public"}, [], p.line,
                                        p.line, p.line, synthetic="accessor"))
    return t


def _error_regions(root) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    if not root.has_error:
        return out
    stack = [root]
    while stack:
        n = stack.pop()
        if n.type == "ERROR" or n.is_missing:
            out.append((ts.line(n), ts.end_line(n)))
        elif n.has_error:
            stack.extend(n.children)
    merged: list[tuple[int, int]] = []
    for a, b in sorted(out):
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    return merged


def _name_node(c):
    return next((x for x in c.named_children if x.type in ("scoped_identifier", "identifier")), None)


def lower_file(path_rel: str, text: str) -> FileIR:
    ir = FileIR(path=path_rel, package="", imports=[], static_imports=[], types=[],
                error_regions=[], parsed=False)
    try:
        _lower_into(ir, text)
    except Exception:
        return FileIR(path=path_rel, package="", imports=[], static_imports=[], types=[],
                      error_regions=[], parsed=False)
    return ir


def _lower_into(ir: FileIR, text: str) -> None:
    path_rel = ir.path
    if text.startswith("\ufeff"):
        text = text[1:]
    src = text.encode("utf-8")
    if ts.unavailable_reason():
        return
    root = ts.parse(src).root_node
    ir.error_regions = _error_regions(root)
    for c in root.named_children:
        if c.type == "package_declaration":
            nm = _name_node(c)
            if nm is not None:
                ir.package = ts.text(nm, src)
        elif c.type == "import_declaration":
            nm = _name_node(c)
            if nm is None:
                continue
            name = ts.text(nm, src)
            if any(x.type == "asterisk" for x in c.named_children):
                name += ".*"
            static = any(x.type == "static" for x in c.children)
            (ir.static_imports if static else ir.imports).append(name)
        elif c.type in _TYPE_KINDS:
            ir.types.append(_lower_type(c, src, path_rel, ir.package, None))
    if not ir.types and ir.error_regions:
        ir.parsed = False
        return
    ir.parsed = True
    if ir.error_regions:
        for t in iter_types(ir):
            for m in t.methods:
                m.partial = overlaps(ir.error_regions, m.start_line, m.end_line)
            for fl in t.fields:
                fl.partial = overlaps(ir.error_regions, fl.line, max(fl.line, fl.end_line))
