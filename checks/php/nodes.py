"""Small questions about a piece of PHP code that more than one part of the login check asks."""
from __future__ import annotations

from tree_sitter import Node

from checks.php.parse import node_text
from checks.php.project import _NAMES, _bare

_EXITS = frozenset({"exit", "die"})


def _operator(tree, node: Node) -> str:
    found = node.child_by_field_name("operator")
    return node_text(tree, found).lower() if found is not None else ""


def _children(node: Node) -> list:
    return [c for c in node.named_children if c.type != "comment"]


def _named_call(tree, node: Node | None) -> str:
    """The lower case name of a call of a function by its name, else ""."""
    if node is None or node.type != "function_call_expression":
        return ""
    function = node.child_by_field_name("function")
    if function is None or function.type not in _NAMES:
        return ""
    return node_text(tree, function).rpartition("\\")[2].lower()


def _exits(tree, node: Node) -> bool:
    """A statement that ends the request."""
    if node.type == "exit_statement":
        return True
    if node.type != "expression_statement" or not _children(node):
        return False
    inner = _bare(_children(node)[0])
    if inner is None:
        return False
    return inner.type == "name" and node_text(tree, inner).lower() in _EXITS or _named_call(tree, inner) in _EXITS
