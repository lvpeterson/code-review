"""Tree-sitter helpers shared by the degraded Go front-end modules."""
from __future__ import annotations

import re

from tree_sitter import Node

_VERSION_RE = re.compile(r"^v\d+$")


def _t(node: Node | None) -> str:
    return node.text.decode("utf-8", errors="ignore") if node is not None else ""


def _line(node: Node) -> int:
    return node.start_point[0] + 1


def _walk(node: Node, skip_literals: bool = False):
    """Iterative pre-order walk (source order); optionally not entering func literals."""
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        if skip_literals and n.type == "func_literal" and n is not node:
            continue
        stack.extend(reversed(n.children))


def _str(node: Node | None) -> str | None:
    if node is None:
        return None
    if node.type == "interpreted_string_literal":
        return _t(node)[1:-1]
    if node.type == "raw_string_literal":
        return _t(node)[1:-1]
    return None


def _bare(node: Node) -> str:
    if node.type == "selector_expression":
        return _t(node.child_by_field_name("field"))
    return _t(node)


def _stmts(node: Node | None) -> list[Node]:
    if node is None:
        return []
    out: list[Node] = []
    for c in node.named_children:
        if c.type == "statement_list":
            out.extend(c.named_children)
        elif c.type not in ("comment",):
            out.append(c)
    return out


def _root(node: Node) -> Node:
    while node.parent is not None:
        node = node.parent
    return node


def _default_name(path: str) -> str:
    parts = path.split("/")
    name = parts[-1]
    if _VERSION_RE.match(name) and len(parts) > 1:
        name = parts[-2]
    return re.sub(r"\.v\d+$", "", name)


def _imports(tree, src: bytes | None = None) -> dict[str, str]:
    """local name -> import path (default name: last element, no major suffix)."""
    root = getattr(tree, "root_node", tree)
    out: dict[str, str] = {}
    for n in _walk(root):
        if n.type != "import_spec":
            continue
        path = _str(n.child_by_field_name("path"))
        if not path:
            continue
        name = n.child_by_field_name("name")
        local = _t(name) if name is not None else _default_name(path)
        if local not in ("_", "."):
            out[local] = path
    return out


def _params(node: Node) -> list[tuple[str, str]]:
    out = []
    for n in _walk(node):
        if n.type == "parameter_declaration":
            ty = _t(n.child_by_field_name("type"))
            for nm in n.children_by_field_name("name"):
                out.append((_t(nm), ty))
    return out


def _assign_pairs(n: Node):
    """(identifier text, value node) pairs of one declaration/assignment node."""
    if n.type in ("short_var_declaration", "assignment_statement"):
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        if left is not None and right is not None:
            return list(zip([_t(c) for c in left.named_children], right.named_children))
    elif n.type == "var_spec":
        names = [_t(c) for c in n.children_by_field_name("name")]
        value = n.child_by_field_name("value")
        if value is not None:
            return list(zip(names, value.named_children))
    return []
