"""Per-route API surface for the Python engine: classify what a handler
returns so a route can be tagged as an API (json) or a page (html).

Unknown stays unknown (None) -- never guessed.
"""
from __future__ import annotations

import ast
from typing import Optional

from checks.py.project import PyProject, Symbol

_HTML_CALLS = {"render_template", "render", "TemplateResponse", "render_to_response", "HTMLResponse"}
_JSON_CALLS = {"jsonify", "JsonResponse", "JSONResponse"}
_MIME_KWARGS = ("mimetype", "content_type", "media_type")
HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
_NESTED = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def _last(expr: ast.AST) -> str:
    if isinstance(expr, ast.Attribute):
        return expr.attr
    if isinstance(expr, ast.Name):
        return expr.id
    return ""


def _classify(value: Optional[ast.AST], depth: int = 0) -> Optional[str]:
    if value is None or depth > 3:
        return None
    if isinstance(value, ast.Tuple) and value.elts:
        return _classify(value.elts[0], depth + 1)
    if isinstance(value, (ast.Dict, ast.List, ast.DictComp, ast.ListComp)):
        return "json"
    if not isinstance(value, ast.Call):
        return None
    name = _last(value.func)
    if name in _HTML_CALLS:
        return "html"
    if name in _JSON_CALLS:
        return "json"
    if name == "Response":
        for kw in value.keywords:
            if (kw.arg in _MIME_KWARGS and isinstance(kw.value, ast.Constant)
                    and isinstance(kw.value.value, str) and "json" in kw.value.value.lower()):
                return "json"
        return None
    if name == "make_response" and value.args:
        return _classify(value.args[0], depth + 1)
    return None


def _own_returns(fn: ast.AST):
    stack = list(getattr(fn, "body", []))
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Return):
            yield node
        if isinstance(node, _NESTED):
            continue
        stack.extend(ast.iter_child_nodes(node))


def _combine(kinds) -> Optional[str]:
    if "html" in kinds:
        return "html"
    if "json" in kinds:
        return "json"
    return None


def return_kind(project: PyProject, sym: Symbol) -> Optional[str]:
    """"html" | "json" | None. For a class, the kinds of its HTTP-verb methods
    (own or inherited) and `dispatch_request` are combined; html wins."""
    if sym.kind != "class":
        return _combine({_classify(r.value) for r in _own_returns(sym.node)})
    from checks.py.callgraph import find_method
    kinds = set()
    for name in (*HTTP_METHODS, "dispatch_request"):
        m = find_method(project, sym, name)
        if m is not None:
            kinds.add(return_kind(project, m))
    return _combine(kinds)
