"""Control-flow helpers for the degraded Go front end.

Mirrors the go-ir walk: a statement that can leave the enclosing block makes
everything after it in that block conditional. Panics and exits do not count.
"""
from __future__ import annotations

from tree_sitter import Node

_BLOCKS = ("statement_list", "block", "expression_case", "default_case", "type_case",
           "communication_case")
_SWITCHES = ("expression_switch_statement", "type_switch_statement", "select_statement")


def leaves(n: Node, in_loop: bool, in_brk: bool) -> bool:
    """True if ``n`` contains a way out of the block around it. A return or goto
    (or a labelled break/continue) always counts. An unlabelled break only leaves
    its own loop, switch or select and a continue its own loop, so those count only
    when no such construct encloses them below ``n``."""
    stack = list(reversed(n.children))
    while stack:
        c = stack.pop()
        t = c.type
        if t == "func_literal":
            continue
        if t in ("return_statement", "goto_statement"):
            return True
        if t in ("break_statement", "continue_statement"):
            if any(ch.type == "label_name" for ch in c.children):
                return True
            if t == "break_statement" and not in_brk:
                return True
            if t == "continue_statement" and not in_loop:
                return True
            continue
        if t == "for_statement":
            if leaves(c, True, True):
                return True
            continue
        if t in _SWITCHES:
            if leaves(c, in_loop, True):
                return True
            continue
        stack.extend(reversed(c.children))
    return False


def exits_early(stmt: Node) -> bool:
    """Whether a branching statement can leave the block that holds it."""
    if stmt.type == "if_statement":
        return leaves(stmt, False, False)
    if stmt.type in _SWITCHES:
        return leaves(stmt, False, True)
    if stmt.type == "for_statement":
        return leaves(stmt, True, True)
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
