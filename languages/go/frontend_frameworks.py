"""Framework knowledge for the degraded Go front end: router origins by type
and constructor, per catalog framework."""
from __future__ import annotations

from tree_sitter import Node

from languages.go.frontend_common import _assign_pairs, _root, _t, _walk
from languages.go.tables import load_tables

_SUPPORTED = ("net_http", "gin")
_TYPE_KIND = {"Engine": "engine", "RouterGroup": "group", "IRouter": "group",
              "IRoutes": "group", "ServeMux": "mux"}


def _type_origin(type_text: str, imports: dict[str, str]) -> tuple[str, str] | None:
    t = type_text.strip().lstrip("*")
    alias, _, name = t.partition(".")
    path = imports.get(alias)
    if not name or not path:
        return None
    tables = load_tables()
    fw = tables.framework_for_import(path)
    if fw not in _SUPPORTED or name not in tables.frameworks[fw]["router_types"]:
        return None
    kind = _TYPE_KIND.get(name)
    return (fw, kind) if kind else None



def _value_origin(value: Node, scope: Node, imports: dict[str, str], depth: int,
                  ) -> tuple[str, str] | None:
    if depth > 4:
        return None
    tables = load_tables()
    if value.type == "call_expression":
        func = value.child_by_field_name("function")
        if func is not None and func.type == "selector_expression":
            op, fld = func.child_by_field_name("operand"), _t(func.child_by_field_name("field"))
            if op is not None and op.type == "identifier" and _t(op) in imports:
                fw = tables.framework_for_import(imports[_t(op)])
                if fw in _SUPPORTED and fld in tables.frameworks[fw]["constructors"]:
                    return fw, tables.frameworks[fw]["constructors"][fld]
                return None
            base = _router_origin(_t(op), scope, imports, depth=depth + 1)
            if base and tables.frameworks[base[0]]["group_methods"].get(fld, {}).get("kind") == "group":
                return base[0], "group"
    elif value.type == "identifier":
        return _router_origin(_t(value), scope, imports, depth=depth + 1)
    return None


def _router_origin(ident: str, fn_node: Node, imports: dict[str, str],
                   fields: dict | None = None, recv: tuple[str, str] | None = None,
                   depth: int = 0) -> tuple[str, str] | None:
    """(framework, kind) of ``ident`` by following ``:=`` / ``=`` / ``var`` in the
    same function (or file-level vars) to a catalog constructor or Group-like
    call, or a parameter / field typed with a catalog router type."""
    if depth > 4:
        return None
    scopes = [fn_node, _root(fn_node)]
    for scope in scopes:
        for n in _walk(scope):
            if n.type == "parameter_declaration":
                if ident in [_t(c) for c in n.children_by_field_name("name")]:
                    o = _type_origin(_t(n.child_by_field_name("type")), imports)
                    if o:
                        return o
            elif n.type == "var_spec":
                if ident in [_t(c) for c in n.children_by_field_name("name")]:
                    ty = n.child_by_field_name("type")
                    o = _type_origin(_t(ty), imports) if ty is not None else None
                    if o:
                        return o
            for name, value in _assign_pairs(n):
                if name == ident:
                    o = _value_origin(value, scope, imports, depth)
                    if o:
                        return o
    if fields and recv and ident.startswith(recv[0] + "."):
        ty = fields.get((recv[1], ident.split(".", 1)[1]))
        if ty:
            return _type_origin(ty, imports)
    return None
