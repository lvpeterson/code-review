"""Lower a tree-sitter-java tree into the IR (declarations; expressions grow in later tasks)."""
from __future__ import annotations

from . import ts
from .ir import Annotation, Field, FileIR, Method, Param, TypeDecl

_TYPE_KINDS = {
    "class_declaration": "class",
    "interface_declaration": "interface",
    "enum_declaration": "enum",
    "record_declaration": "record",
    "annotation_type_declaration": "annotation",
}
_COMMENTS = ("line_comment", "block_comment")
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "0": "\0",
            '"': '"', "'": "'", "\\": "\\", "s": " "}


# ---------------------------------------------------------------- expressions

def _unescape(s: str) -> str:
    out, i = [], 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            out.append(_ESCAPES.get(s[i + 1], s[i:i + 2]))
            i += 2
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def _num(raw: str, as_float: bool):
    s = raw.replace("_", "")
    try:
        if as_float:
            return float(s.rstrip("fFdD"))
        return int(s.rstrip("lL"), 0)
    except ValueError:
        return raw


def lower_expr(node, src: bytes) -> dict:
    """Lower an expression node. Task 5 extends the dispatch below."""
    ln = ts.line(node)
    t = node.type
    if t == "string_literal":
        raw = ts.text(node, src)
        return {"k": "lit", "t": "str", "v": _unescape(raw[1:-1]), "line": ln}
    if t == "text_block":
        raw = ts.text(node, src)[3:-3]
        raw = raw.split("\n", 1)[1] if "\n" in raw else raw
        return {"k": "lit", "t": "str", "v": _unescape(raw), "line": ln}
    if t == "character_literal":
        return {"k": "lit", "t": "char", "v": _unescape(ts.text(node, src)[1:-1]), "line": ln}
    if t in ("decimal_integer_literal", "hex_integer_literal", "octal_integer_literal",
             "binary_integer_literal"):
        return {"k": "lit", "t": "int", "v": _num(ts.text(node, src), False), "line": ln}
    if t in ("decimal_floating_point_literal", "hex_floating_point_literal"):
        return {"k": "lit", "t": "float", "v": _num(ts.text(node, src), True), "line": ln}
    if t in ("true", "false"):
        return {"k": "lit", "t": "bool", "v": t == "true", "line": ln}
    if t == "null_literal":
        return {"k": "lit", "t": "null", "v": None, "line": ln}
    if t in ("element_value_array_initializer", "array_initializer"):
        return {"k": "array",
                "elts": [lower_expr(c, src) for c in node.named_children if c.type not in _COMMENTS],
                "line": ln}
    if t == "identifier":
        return {"k": "name", "id": ts.text(node, src), "line": ln}
    if t == "field_access":
        return {"k": "field", "obj": lower_expr(node.child_by_field_name("object"), src),
                "name": ts.text(node.child_by_field_name("field"), src), "line": ln}
    if t == "parenthesized_expression" and node.named_child_count == 1:
        return lower_expr(node.named_children[0], src)
    return {"k": "unknown", "line": ln}


# --------------------------------------------------------------- declarations

def _simple_type(node, src: bytes) -> str:
    """Simple name with generics and qualification stripped."""
    s = ts.text(node, src).split("<", 1)[0].strip()
    return s.rsplit(".", 1)[-1]


def _annotation(node, src: bytes) -> Annotation:
    name = ts.text(node.child_by_field_name("name"), src).rsplit(".", 1)[-1]
    args: dict[str, dict] = {}
    al = node.child_by_field_name("arguments")
    if al is not None:
        for c in al.named_children:
            if c.type == "element_value_pair":
                args[ts.text(c.child_by_field_name("key"), src)] = lower_expr(
                    c.child_by_field_name("value"), src)
            elif c.type not in _COMMENTS:
                args["value"] = lower_expr(c, src)
    return Annotation(name, args, ts.line(node))


def _modifiers(node, src: bytes) -> tuple[set[str], list[Annotation]]:
    mods: set[str] = set()
    anns: list[Annotation] = []
    for c in node.children:
        if c.type == "modifiers":
            for m in c.children:
                if m.type in ("annotation", "marker_annotation"):
                    anns.append(_annotation(m, src))
                elif m.type not in _COMMENTS:
                    mods.add(ts.text(m, src))
    return mods, anns


def _param(node, src: bytes) -> Param:
    _, anns = _modifiers(node, src)
    if node.type == "spread_parameter":
        tnode = next(c for c in node.named_children
                     if c.type not in ("modifiers", "variable_declarator") and c.type not in _COMMENTS)
        decl = next(c for c in node.named_children if c.type == "variable_declarator")
        name = ts.text(decl.child_by_field_name("name"), src)
        return Param(name, ts.text(tnode, src), anns, ts.line(node), True)
    tnode = node.child_by_field_name("type")
    return Param(ts.text(node.child_by_field_name("name"), src), ts.text(tnode, src),
                 anns, ts.line(node))


def _params(node, src: bytes) -> list[Param]:
    if node is None:
        return []
    return [_param(c, src) for c in node.named_children
            if c.type in ("formal_parameter", "spread_parameter")]


def _method(node, src: bytes) -> Method:
    mods, anns = _modifiers(node, src)
    ctor = node.type in ("constructor_declaration", "compact_constructor_declaration")
    rt = node.child_by_field_name("type")
    body = node.child_by_field_name("body")
    nm = node.child_by_field_name("name")
    return Method(
        name=ts.text(nm, src),
        params=_params(node.child_by_field_name("parameters"), src),
        return_type=None if ctor or rt is None else ts.text(rt, src),
        annotations=anns, modifiers=mods,
        body=[] if body is not None else None,  # statements are lowered from Task 5 on
        line=ts.line(nm), start_line=ts.line(node), end_line=ts.end_line(node),
        is_constructor=ctor)


def _fields(node, src: bytes) -> list[Field]:
    mods, anns = _modifiers(node, src)
    ttext = ts.text(node.child_by_field_name("type"), src)
    out = []
    for d in node.children_by_field_name("declarator"):
        v = d.child_by_field_name("value")
        out.append(Field(ts.text(d.child_by_field_name("name"), src), ttext, set(mods),
                         list(anns), lower_expr(v, src) if v is not None else None,
                         ts.line(d)))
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


def _lower_members(t: TypeDecl, members: list, src: bytes, path: str, package: str) -> None:
    implicit = {"public", "static", "final"} if t.kind in ("interface", "annotation") else set()
    for c in members:
        if c.type in _TYPE_KINDS:
            t.inner.append(_lower_type(c, src, path, package, t))
        elif c.type in ("field_declaration", "constant_declaration"):
            for f in _fields(c, src):
                f.modifiers |= implicit
                t.fields.append(f)
        elif c.type == "enum_constant":
            nm = c.child_by_field_name("name")
            t.fields.append(Field(ts.text(nm, src), t.name, {"public", "static", "final"},
                                  _modifiers(c, src)[1], None, ts.line(c)))
            cb = c.child_by_field_name("body")
            if cb is not None:
                sub = TypeDecl(name=ts.text(nm, src), kind="class", package=package,
                               qualified=f"{t.qualified}.{ts.text(nm, src)}",
                               annotations=[], modifiers=set(), extends=[t.name],
                               implements=[], fields=[], methods=[], inner=[], file=path,
                               line=ts.line(c), end_line=ts.end_line(c), outer=t.qualified)
                _lower_members(sub, list(cb.named_children), src, path, package)
                t.inner.append(sub)
        elif c.type in ("method_declaration", "constructor_declaration",
                        "compact_constructor_declaration"):
            nm = c.child_by_field_name("name")
            if nm is None or not ts.text(nm, src).strip():
                continue  # damaged member; covered by the file's error_regions
            t.methods.append(_method(c, src))


def _lower_type(node, src: bytes, path: str, package: str, outer: TypeDecl | None) -> TypeDecl:
    kind = _TYPE_KINDS[node.type]
    name = ts.text(node.child_by_field_name("name"), src)
    prefix = outer.qualified if outer else package
    mods, anns = _modifiers(node, src)
    extends: list[str] = []
    implements: list[str] = []
    for c in node.children:
        if c.type in ("superclass", "extends_interfaces"):
            extends += [_simple_type(x, src) for x in _type_names(c)]
        elif c.type == "super_interfaces":
            implements += [_simple_type(x, src) for x in _type_names(c)]
    t = TypeDecl(name=name, kind=kind, package=package,
                 qualified=f"{prefix}.{name}" if prefix else name,
                 annotations=anns, modifiers=mods, extends=extends, implements=implements,
                 fields=[], methods=[], inner=[], file=path, line=ts.line(node),
                 end_line=ts.end_line(node), outer=outer.qualified if outer else None)
    if kind == "record":
        t.record_components = _params(node.child_by_field_name("parameters"), src)
    body = node.child_by_field_name("body")
    if body is not None:
        members = []
        for c in body.named_children:
            if c.type == "enum_body_declarations":
                members.extend(c.named_children)
            else:
                members.append(c)
        _lower_members(t, members, src, path, package)
    if kind == "record":
        declared = {m.name for m in t.methods if not m.is_constructor}
        for p in t.record_components:
            t.fields.append(Field(p.name, p.type, {"private", "final"}, list(p.annotations),
                                  None, p.line))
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
    return sorted(out)


def _name_node(c):
    return next((x for x in c.named_children if x.type in ("scoped_identifier", "identifier")), None)


def lower_file(path_rel: str, text: str) -> FileIR:
    if text.startswith("﻿"):
        text = text[1:]
    src = text.encode("utf-8")
    ir = FileIR(path=path_rel, package="", imports=[], static_imports=[], types=[],
                error_regions=[], parsed=False)
    if ts.unavailable_reason():
        return ir
    root = ts.parse(src).root_node
    ir.parsed = True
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
    return ir
