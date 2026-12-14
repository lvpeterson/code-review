"""Control-flow helpers for the degraded Go front end.

Mirrors the go-ir walk: a statement that can leave the enclosing block makes
everything after it in that block conditional. Panics and exits do not count.
"""
from __future__ import annotations

from tree_sitter import Node

_BLOCKS = ("statement_list", "block", "expression_case", "default_case", "type_case",
           "communication_case")
_SWITCHES = ("expression_switch_statement", "type_switch_statement", "select_statement")


def _label_of(n: Node) -> str | None:
    for ch in n.children:
        if ch.type == "label_name":
            return ch.text.decode("utf-8", "replace")
    return None


def declared_labels(n: Node) -> frozenset[str]:
    """Labels declared at or below ``n``, function literals excluded. A break or
    continue to one of them cannot leave ``n``."""
    out: set[str] = set()
    stack = [n]
    while stack:
        c = stack.pop()
        if c.type == "func_literal":
            continue
        if c.type == "labeled_statement":
            name = _label_of(c)
            if name is not None:
                out.add(name)
        stack.extend(c.children)
    return frozenset(out)


def leaves(n: Node, in_loop: bool, in_brk: bool, own: frozenset[str] = frozenset()) -> bool:
    """True if ``n`` contains a way out of the block around it. A return or goto
    always counts, and so does a break or continue to a label not in ``own`` (the
    labels declared inside the statement being looked at). An unlabelled break only
    leaves its own loop, switch or select and a continue its own loop, so those count
    only when no such construct encloses them below ``n``."""
    stack = list(reversed(n.children))
    while stack:
        c = stack.pop()
        t = c.type
        if t == "func_literal":
            continue
        if t in ("return_statement", "goto_statement"):
            return True
        if t in ("break_statement", "continue_statement"):
            label = _label_of(c)
            if label is not None:
                if label not in own:
                    return True
                continue
            if t == "break_statement" and not in_brk:
                return True
            if t == "continue_statement" and not in_loop:
                return True
            continue
        if t == "for_statement":
            if leaves(c, True, True, own):
                return True
            continue
        if t in _SWITCHES:
            if leaves(c, in_loop, True, own):
                return True
            continue
        stack.extend(reversed(c.children))
    return False


def exits_early(stmt: Node) -> bool:
    """Whether a branching statement, labelled statement or bare block can leave the
    block that holds it."""
    own = declared_labels(stmt)
    while stmt.type == "labeled_statement":
        # comments are named children of a labelled statement, before or after the
        # colon; skip them (and the label) rather than take a child by position
        inner = [ch for ch in stmt.named_children if ch.type not in ("label_name", "comment")]
        if not inner:
            return False
        stmt = inner[0]
    if stmt.type in ("if_statement", "block"):
        return leaves(stmt, False, False, own)
    if stmt.type in _SWITCHES:
        return leaves(stmt, False, True, own)
    if stmt.type == "for_statement":
        return leaves(stmt, True, True, own)
    return False


def after_early_exit(n: Node, stop_id: int) -> bool:
    """True when, between ``n`` and the node ``stop_id`` above it, ``n`` sits in a
    block after a statement that can leave that block."""
    child = n
    p = n.parent
    while p is not None and child.id != stop_id:
        if p.type in _BLOCKS:
            for sib in p.named_children:
                if sib.id == child.id:
                    break
                if exits_early(sib):
                    return True
        if p.id == stop_id:
            break
        child, p = p, p.parent
    return False
