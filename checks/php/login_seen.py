"""Which login check stands on the way to a page whose login is unknown, and where. This is only a hint for who checks
the page by hand: nothing here decides whether a page is protected, and what is found is never called proven.

A check counts when the page really runs into it (what it includes and what it calls, as far as that is one file or one
function of the project) and when it stops someone: one that is never called, or that goes on, is not named.
"""
from __future__ import annotations

import re

from tree_sitter import Node

from checks.php.nodes import _EXITS, _children, _exits, _named_call, _operator
from checks.php.parse import _preorder, node_text
from checks.php.project import _CALLS, _CLASSES, _INCLUDES, Func, PhpFile, _arguments, _bare, _literal, _value

_FUNCTIONS = frozenset({"function_definition", "anonymous_function", "arrow_function", *_CLASSES})
# keys of the session that say something other than who is logged in
_OTHER_KEY = re.compile(r"csrf|xsrf|captcha|nonce|otp|2fa|mfa|two_?factor|pending|(?:^|_)state(?:$|_)|cart|basket|lang|locale|theme"
                        r"|flash|error|message|msg|success|step|attempt|install|expir|activity|last_", re.I)
_WHO = r"(?:log(?:ged)?_?in|sign(?:ed)?_?in|auth(?!or(?!i))|session|access(?!ib)|admin|permission)"
# a function that is called a login check: `checkAuthorised`, `require_login`, `auth_check`, `Auth::check`
_CALLED_A_CHECK = re.compile(rf"(?:^|::)_*(?:check|require|verify|ensure|assert|must|need|enforce|force|restrict|deny"
                             rf"|guard|validate)\w*{_WHO}|(?:^|::)is_?{_WHO}|{_WHO}(?:_|::)?(?:check|required|guard)$"
                             r"|(?:^|::)authenticate$", re.I)
_NOTHING = frozenset({"null", "false", "0", "''", '""'})
_LITERALS = frozenset({"null", "boolean", "integer", "string", "encapsed_string"})
_MEASURES = frozenset({"strlen", "count", "trim", "intval", "sizeof"})
# what holds statements that run one after the other
_LISTS = frozenset({"program", "compound_statement", "colon_block", "case_statement", "default_statement"})
_KEYS = 3000            # files and functions looked at for one page
_DEPTH = 4              # how many calls a function may be away from the one that stops


def _session_key(tree, node: Node | None) -> str | None:
    """'uid' of `$_SESSION['uid']`, `$_SESSION['uid']['name']`, `$_SESSION['uid'] ?? null`, `(int) $_SESSION['uid']`."""
    node = _bare(node)
    while node is not None:
        if node.type == "binary_expression" and _operator(tree, node) == "??":
            node = _bare(node.child_by_field_name("left"))
        elif node.type == "cast_expression":
            node = _bare(node.named_children[-1])
        elif _named_call(tree, node) in _MEASURES:
            arguments = _arguments(node)
            node = _bare(_value(arguments[0])) if arguments and arguments[0].type == "argument" else None
        elif node.type == "subscript_expression" and len(_children(node)) == 2:
            array, key = _children(node)
            if node_text(tree, array) == "$_SESSION":
                text = _literal(tree, key)
                return text if text and not _OTHER_KEY.search(text) else None
            node = array
        else:
            return None
    return None


def _asks(tree, node: Node | None, absent: bool) -> str | None:
    """The key when the condition holds for who has no such key in the session (`absent`), or for who has it."""
    node = _bare(node)
    if node is None:
        return None
    if node.type == "unary_op_expression" and node.children[0].type == "!":
        return _asks(tree, node.named_children[-1], not absent)
    if node.type == "function_call_expression":
        if _named_call(tree, node) not in (("empty", "is_null") if absent else ("isset",)):
            return None
        return next((key for a in _arguments(node) if a.type == "argument"
                     for key in [_session_key(tree, _value(a))] if key), None)
    if node.type != "binary_expression" or _operator(tree, node) == "??":
        return None if absent else _session_key(tree, node)
    operator = _operator(tree, node)
    sides = [_bare(node.child_by_field_name(s)) for s in ("left", "right")]
    if None in sides:
        return None
    if operator in ("&&", "||", "and", "or"):
        return _asks(tree, sides[0], absent) or _asks(tree, sides[1], absent)
    if operator not in ("==", "===", "!=", "!==", "<>"):
        return None
    for side, other in (sides, sides[::-1]):
        if other.type in _LITERALS:
            nothing = node_text(tree, other).lower() in _NOTHING
            if (operator in ("==", "===")) == (nothing == absent):
                return _session_key(tree, side)
    return None


def _throws(node: Node) -> bool:
    return node.type == "expression_statement" and bool(_children(node)) \
        and _children(node)[0].type == "throw_expression"


class _Part:
    """What one file outside its functions, or one function, holds."""

    def __init__(self):
        self.checks: list = []      # (key, line, whether it stops only as a page itself: by `return`)
        self.next: list = []        # the files and functions it certainly names
        self.stops = False


class LoginSeen:
    def __init__(self, walk):
        self.walk = walk            # it says what a call is
        self.project = walk.project
        self.parts: dict = {}

    def find(self, page: str) -> dict | None:
        keys, seen, named = [page], {page}, None
        for key in keys:
            part = self.part(key)
            for name, line, returns in part.checks:
                if not returns or key == page:
                    if isinstance(key, Func):
                        return self.found(f"session check of '{name}' in {key.qualname}()", key.file, line)
                    return self.found(f"session check of '{name}'", key, line)
            if named is None and isinstance(key, Func) and _CALLED_A_CHECK.search(key.qualname.replace("\\", "::")) \
                    and self.stops(key):
                named = key
            if len(keys) < _KEYS:
                new = [k for k in dict.fromkeys(part.next) if k not in seen]
                seen.update(new)
                keys += new
        if named is None:
            return None
        return self.found(f"{named.qualname}()", named.file, named.node.start_point[0] + 1)

    @staticmethod
    def found(name: str, file: str, line: int) -> dict:
        return {"name": name, "file": file, "line": line}

    def stops(self, func: Func) -> bool:
        """Whether a function, or one that it calls, can end the request."""
        level, seen = [func], {func}
        for _ in range(_DEPTH):
            if any(self.part(f).stops for f in level):
                return True
            level = [k for f in level for k in dict.fromkeys(self.part(f).next) if isinstance(k, Func) and k not in seen]
            seen.update(level)
        return False

    def part(self, key) -> _Part:
        if key not in self.parts:
            self.parts[key] = self.look(key)
        return self.parts[key]

    def look(self, key) -> _Part:
        out = _Part()
        if isinstance(key, str):
            file = self.project.files[key]
            scope, root = file.top, file.tree.root
        else:
            file, scope = self.project.files[key.file], key
            root = key.node.child_by_field_name("body")
        if root is None:
            return out
        for node in self.nodes(file.tree, root):
            if node.type in _INCLUDES:
                target = self.project.include_target(node, file)
                if target in self.project.files:
                    out.next.append(target)
            elif node.type in _CALLS:
                what, func = self.walk.call(node, file, scope)
                if what == "project":
                    out.next.append(func)
                out.stops |= what == "exit"
            elif node.type in ("if_statement", "else_if_clause"):
                check = self.check(node, file, scope)
                if check:
                    out.checks.append(check)
            out.stops |= self.ends(node, file)
        return out

    def nodes(self, tree, root: Node):
        """What runs of a piece of code: not its functions, not what follows an exit, not a branch that is never
        taken."""
        skip, dead = 0, (0, 0)
        for node, _ in _preorder(root):
            start = node.start_byte
            if start < skip or dead[0] <= start < dead[1] or not node.is_named:
                continue
            if node.type in _FUNCTIONS and node != root:
                skip = node.end_byte
                continue
            if (node.type == "return_statement" or _exits(tree, node) or _throws(node)) \
                    and node.parent is not None and node.parent.type in _LISTS:
                dead = node.end_byte, node.parent.end_byte
            elif node.type == "if_statement":
                condition = _bare(node.child_by_field_name("condition"))
                if condition is not None and condition.type in ("boolean", "integer", "null"):
                    if node_text(tree, condition).lower() in _NOTHING:
                        never = [node.child_by_field_name("body")]
                    else:
                        never = node.children_by_field_name("alternative")
                    if never and never[0] is not None:
                        dead = never[0].start_byte, never[-1].end_byte
            yield node

    def ends(self, node: Node, file: PhpFile) -> bool:
        return node.type in ("exit_statement", "throw_expression") \
            or node.type == "name" and node_text(file.tree, node).lower() in _EXITS \
            and node.parent is not None and node.parent.type in ("expression_statement", "binary_expression")

    def check(self, node: Node, file: PhpFile, scope: Func) -> tuple | None:
        condition = node.child_by_field_name("condition")
        if condition is None or condition.end_byte - condition.start_byte > 1000:
            return None
        key, branch = _asks(file.tree, condition, True), node.child_by_field_name("body")
        if key is None:
            key = _asks(file.tree, condition, False)
            branch = next((a for a in node.children_by_field_name("alternative") if a.type == "else_clause"), None)
        if key is None or branch is None:
            return None
        line = node.start_point[0] + 1
        returns = False
        for part in self.nodes(file.tree, branch):
            if self.ends(part, file):
                return key, line, False
            if part.type in _CALLS:
                what, func = self.walk.call(part, file, scope)
                if what == "exit" or what == "project" and self.walk.always_exits(func, throws=True):
                    return key, line, False
            returns |= part.type == "return_statement"
        return (key, line, True) if returns and scope is file.top else None
