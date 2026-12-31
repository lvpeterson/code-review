"""Which login check stands on the way to a page whose login is unknown, and where. This is only a hint for who checks
the page by hand: nothing here decides whether a page is protected, and what is found is never called proven.

A check counts when the page really runs into it (what it includes and what it calls, as far as that is one file or one
function of the project) and when it stops someone: one that is never called, or that goes on, is not named. A test of
the session that stops someone but is not understood is remembered, so that the page does not say there is none.
"""
from __future__ import annotations

import heapq
import re

from tree_sitter import Node

from checks.php.nodes import _EXITS, _children, _exits, _named_call, _operator
from checks.php.parse import _preorder, node_text
from checks.php.project import _CALLS, _CLASSES, _INCLUDES, Func, PhpFile, _arguments, _bare, _literal, _value
from checks.php.says import Here

_FUNCTIONS = frozenset({"function_definition", "anonymous_function", "arrow_function", *_CLASSES})
# keys of the session that say something other than who is logged in
_OTHER_KEY = re.compile(r"csrf|xsrf|captcha|nonce|otp|2fa|mfa|two_?factor|pending|(?:^|_)state(?:$|_)|cart|basket|lang|locale|theme"
                        r"|flash|error|message|msg|success|step|attempt|install|expir|activity|last_", re.I)
# a key whose value may well say who this is, so that comparing it with something may be a check
_WHO_KEY = re.compile(r"log|sign|auth|user|usr|uid|admin|role|level|rank|perm|priv|right|group|access|type|status"
                      r"|member|staff|account|acl|sess|(?:^|_)id$", re.I)
_WHO = r"(?:log(?:ged)?_?in|sign(?:ed)?_?in|auth(?!or(?!i))|session|access(?!ib)|admin|permission)"
# a function that is called a login check: `checkAuthorised`, `require_login`, `auth_check`, `Auth::check`
_CALLED_A_CHECK = re.compile(rf"(?:^|::)_*(?:check|require|verify|ensure|assert|must|need|enforce|force|restrict|deny"
                             rf"|guard|validate)\w*{_WHO}|(?:^|::)is_?{_WHO}|{_WHO}(?:_|::)?(?:check|required|guard)$"
                             r"|(?:^|::)authenticate$", re.I)
_NOTHING = frozenset({"null", "false", "0", "''", '""', "[]", "array()"})
_FLAGS = frozenset({"true", "1", "'1'", '"1"', "'yes'", '"yes"', "'true'", '"true"'})
_LITERALS = frozenset({"null", "boolean", "integer", "string", "encapsed_string", "array_creation_expression"})
_MEASURES = frozenset({"strlen", "count", "trim", "intval", "sizeof"})
_TESTS = frozenset({"isset", "empty", "is_null", "array_key_exists", "key_exists", "in_array"})
_LOGICAL = frozenset({"&&", "||", "and", "or"})
_ORDER = {"<": lambda a, b: a < b, "<=": lambda a, b: a <= b, ">": lambda a, b: a > b, ">=": lambda a, b: a >= b}
# calls that fail only when the database does: a stop on such a failure is no check
_DATABASE = re.compile(r"(?:mysqli?|pg|sqlite|sqlsrv|odbc|oci)_(?:p?connect|real_connect|select_db|query|prepare"
                       r"|execute|real_query)$", re.I)
_DATABASE_METHODS = frozenset({"connect", "real_connect", "select_db", "query", "prepare", "execute", "exec"})
_WHOLE = "$_SESSION"    # the key when the whole session is asked for
# what holds statements that run one after the other
_LISTS = frozenset({"program", "compound_statement", "colon_block", "case_statement", "default_statement"})
_KEYS = 3000            # files and functions looked at for one page
_DEPTH = 4              # how many calls a function may be away from the one that stops


def _plain(node: Node | None) -> Node | None:
    """The expression inside any parentheses and `@`."""
    node = _bare(node)
    while node is not None and node.type == "error_suppression_expression" and node.named_children:
        node = _bare(node.named_children[-1])
    return node


def _nothing(tree, node: Node) -> bool:
    return node.type in _LITERALS and node_text(tree, node).lower() in _NOTHING


def _session_key(tree, node: Node | None, names: dict) -> str | None:
    """'uid' of `$_SESSION['uid']`, `$_SESSION['uid']['name']`, `$_SESSION['uid'] ?? null`, `(int) $_SESSION['uid']`,
    and of a variable that holds one of these (`names`)."""
    node = _plain(node)
    while node is not None:
        if node.type == "binary_expression" and _operator(tree, node) == "??":
            node = _plain(node.child_by_field_name("left"))
        elif node.type == "cast_expression":
            node = _plain(node.named_children[-1])
        elif _named_call(tree, node) in _MEASURES:
            arguments = _arguments(node)
            node = _plain(_value(arguments[0])) if arguments and arguments[0].type == "argument" else None
        elif node.type == "subscript_expression" and len(_children(node)) == 2:
            array, key = _children(node)
            if node_text(tree, array) == "$_SESSION":
                text = _literal(tree, key)
                return text if text and not _OTHER_KEY.search(text) else None
            node = array
        elif node.type == "variable_name":
            name = node_text(tree, node)
            return _WHOLE if name == "$_SESSION" else names.get(name)
        else:
            return None
    return None


def _held(tree, node: Node | None, names: dict) -> str | None:
    """The key when a variable that is given this holds nothing for who has no such key in the session."""
    node = _plain(node)
    if node is None:
        return None
    if node.type == "binary_expression" and _operator(tree, node) == "??":
        other = _plain(node.child_by_field_name("right"))
        if other is None or not _nothing(tree, other):
            return None
    elif node.type == "conditional_expression":
        other = _plain(node.child_by_field_name("alternative"))
        if other is None or not _nothing(tree, other):
            return None
        node = node.child_by_field_name("body")
    return _session_key(tree, node, names)


def _never(tree, node: Node | None) -> bool:
    """A condition that is never true: `false`, `false && ...`."""
    node = _bare(node)
    if node is None or node.end_byte - node.start_byte > 1000:
        return False
    if node.type in ("boolean", "integer", "null"):
        return node_text(tree, node).lower() in _NOTHING
    if node.type != "binary_expression" or _operator(tree, node) not in _LOGICAL:
        return False
    found = [_never(tree, node.child_by_field_name(s)) for s in ("left", "right")]
    return any(found) if _operator(tree, node) in ("&&", "and") else all(found)


def _asks(tree, node: Node | None, absent: bool, names: dict) -> str | None:
    """The key when the condition holds for who has no such key in the session (`absent`), or for who has it."""
    node = _plain(node)
    if node is None or _never(tree, node):
        return None
    if node.type == "unary_op_expression" and node.children[0].type == "!":
        return _asks(tree, node.named_children[-1], not absent, names)
    if node.type == "assignment_expression":
        return _asks(tree, node.child_by_field_name("right"), absent, names)
    if node.type == "function_call_expression" and _named_call(tree, node) in _TESTS:
        return _asked(tree, node, absent, names)
    if node.type != "binary_expression" or _operator(tree, node) == "??":
        return None if absent else _session_key(tree, node, names)
    operator = _operator(tree, node)
    sides = [_plain(node.child_by_field_name(s)) for s in ("left", "right")]
    if None in sides:
        return None
    if operator in _LOGICAL:
        return _asks(tree, sides[0], absent, names) or _asks(tree, sides[1], absent, names)
    if operator in _ORDER:
        for i, (side, other) in enumerate((sides, sides[::-1])):
            key = _session_key(tree, side, names) if other.type == "integer" else None
            if key and (key == _WHOLE or _WHO_KEY.search(key)):
                try:
                    limit = int(node_text(tree, other), 0)
                except ValueError:
                    return None
                # who has no such key is compared as 0
                if _ORDER[operator](*((limit, 0) if i else (0, limit))) == absent:
                    return key
        return None
    if operator not in ("==", "===", "!=", "!==", "<>"):
        return None
    equal = operator in ("==", "===")
    for side, other in (sides, sides[::-1]):
        if other.type not in _LITERALS:
            continue
        value = node_text(tree, other).lower()
        if other.type == "boolean" and (side.type == "unary_op_expression" or _named_call(tree, side) in _TESTS):
            return _asks(tree, side, absent if equal == (value == "true") else not absent, names)
        if equal != ((value in _NOTHING) == absent):
            continue
        key = _session_key(tree, side, names)
        if key and (value in _NOTHING or value in _FLAGS or key == _WHOLE or _WHO_KEY.search(key)):
            return key
    return None


def _asked(tree, node: Node, absent: bool, names: dict) -> str | None:
    """`_asks` for a call that tests: `isset`, `empty`, `is_null`, `array_key_exists`, `in_array`."""
    name = _named_call(tree, node)
    values = [_plain(_value(a)) for a in _arguments(node) if a.type == "argument"]
    if name in ("array_key_exists", "key_exists"):
        if absent or len(values) != 2 or None in values or node_text(tree, values[1]) != "$_SESSION":
            return None
        key = _literal(tree, values[0])
        return key if key and not _OTHER_KEY.search(key) else None
    if name == "in_array":
        key = _session_key(tree, values[0], names) if values and not absent else None
        return key if key and _WHO_KEY.search(key) else None
    if (name != "isset") != absent:
        return None
    for value in values:
        # `isset($_SESSION)` only asks whether a session was started
        if value is not None and not (name == "isset" and node_text(tree, value) == "$_SESSION"):
            key = _session_key(tree, value, names)
            if key:
                return key
    return None


def _throws(node: Node) -> bool:
    return node.type == "expression_statement" and bool(_children(node)) \
        and _children(node)[0].type == "throw_expression"


class _Ranges:
    """Parts of a file, asked for in the order of the walk: whether a place is in one of them."""

    def __init__(self):
        self.ahead: list = []
        self.end = 0

    def add(self, node: Node | None):
        if node is not None:
            heapq.heappush(self.ahead, (node.start_byte, node.end_byte))

    def __contains__(self, position: int) -> bool:
        while self.ahead and self.ahead[0][0] <= position:
            self.end = max(self.end, heapq.heappop(self.ahead)[1])
        return position < self.end


class _Part:
    """What one file outside its functions, or one function, holds."""

    def __init__(self):
        self.checks: list = []      # (key, line, whether it stops only as a page itself: by `return`)
        self.next: list = []        # the files and functions it certainly names
        self.stops = False          # whether it can end the request, other than on a database error
        self.doubts: list = []      # lines where a test of the session that was not understood stops
        self.made: dict = {}        # variable -> the class of the object it is given, None when not one
        self.on: list = []          # (variable, method) of calls whose object is made elsewhere


class LoginSeen:
    def __init__(self, walk):
        self.walk = walk            # it says what a call is
        self.project = walk.project
        self.parts: dict = {}
        self.doubted: tuple | None = None       # (file, line) of the last page's test that was not understood

    def find(self, page: str) -> dict | None:
        keys, seen, named = [page], {page}, None
        self.doubted = None
        made: dict = {}
        on: list = []
        at = 0
        while at < len(keys):
            key = keys[at]
            at += 1
            part = self.part(key)
            file = key.file if isinstance(key, Func) else key
            for name, line, returns in part.checks:
                if not returns or key == page:
                    what = name if name == _WHOLE else f"'{name}'"
                    if isinstance(key, Func):
                        return self.found(f"session check of {what} in {key.qualname}()", file, line)
                    return self.found(f"session check of {what}", file, line)
            if part.doubts and self.doubted is None:
                self.doubted = file, part.doubts[0]
            if named is None and isinstance(key, Func) and _CALLED_A_CHECK.search(key.qualname.replace("\\", "::")) \
                    and self.stops(key):
                named = key
            if not isinstance(key, Func):
                for name, cls in part.made.items():
                    made[name] = cls if made.get(name, cls) == cls else None
            on += part.on
            self.add(keys, seen, part.next)
            if at == len(keys):     # all that is certain was looked at: now the objects of other files
                self.add(keys, seen, [f for name, method in on for f in [self.method(made.get(name), method)] if f])
                on = []
        if named is None:
            return None
        return self.found(f"{named.qualname}()", named.file, named.node.start_point[0] + 1)

    @staticmethod
    def add(keys: list, seen: set, found: list) -> None:
        if len(keys) < _KEYS:
            new = [k for k in dict.fromkeys(found) if k not in seen]
            seen.update(new)
            keys += new

    def method(self, cls: str | None, name: str) -> Func | None:
        found = self.project.cls(cls) if cls else None
        for _ in range(20):
            if found is None or name in found.methods:
                break
            found = self.project.cls(found.parent) if found.parent else None
        return found.methods.get(name) if found is not None else None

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
        tree = file.tree
        names: dict = {}        # variable -> the key of the session it holds
        holds: set = set()      # variables given anything of the session that says who
        database: set = set()   # variables given what a database call returns
        caught = _Ranges()      # a `throw` here does not leave: it is caught on the spot
        failure = _Ranges()     # what runs only when the database failed
        for node in self.nodes(tree, root):
            kind = node.type
            here = node.start_byte
            if kind in _INCLUDES:
                target = self.project.include_target(node, file)
                if target in self.project.files:
                    out.next.append(target)
            elif kind in _CALLS:
                what, func = self.walk.call(node, file, scope)
                if what == "project":
                    out.next.append(func)
                elif kind == "member_call_expression":
                    self.called_on(tree, node, out)
                if what == "exit" and here not in failure \
                        and not self.walk.says.database_error(Here(file, scope, file.rel), node):
                    out.stops = True
            elif kind in ("assignment_expression", "augmented_assignment_expression",
                          "reference_assignment_expression"):
                self.assigned(file, scope, node, names, holds, database, out)
            elif kind == "try_statement":
                if not all(self.leaving(tree, c) for c in node.named_children if c.type == "catch_clause"):
                    caught.add(node.child_by_field_name("body"))
            elif kind == "catch_clause":
                failure.add(node)
            elif kind in ("if_statement", "else_if_clause"):
                condition = node.child_by_field_name("condition")
                if self.on_failure(tree, condition, database):
                    failure.add(node.child_by_field_name("body"))
                self.check(node, file, scope, names, holds, here in caught, out)
            elif kind == "binary_expression":
                operator = _operator(tree, node)
                if operator in ("||", "or") and self.queries(tree, node.child_by_field_name("left"), database):
                    failure.add(node.child_by_field_name("right"))
                if operator in _LOGICAL or operator == "??":
                    self.short(node, file, scope, names, holds, here in caught, out)
            elif kind == "conditional_expression":
                self.short(node, file, scope, names, holds, here in caught, out)
            if self.ends(node, file) and here not in failure \
                    and not (kind == "throw_expression" and here in caught) \
                    and not (kind == "exit_statement"
                             and self.walk.says.database_error(Here(file, scope, file.rel), node)):
                out.stops = True
        return out

    def called_on(self, tree, node: Node, out: _Part) -> None:
        holder, name = node.child_by_field_name("object"), node.child_by_field_name("name")
        if holder is None or name is None or holder.type != "variable_name" or name.type != "name":
            return
        variable, method = node_text(tree, holder), node_text(tree, name).lower()
        if variable not in out.made:
            out.on.append((variable, method))
        elif self.method(out.made[variable], method) is not None:
            out.next.append(self.method(out.made[variable], method))

    def assigned(self, file: PhpFile, scope: Func, node: Node, names: dict, holds: set, database: set,
                 out: _Part) -> None:
        tree = file.tree
        left, right = node.child_by_field_name("left"), _plain(node.child_by_field_name("right"))
        if left is None or right is None or left.type != "variable_name":
            return
        name = node_text(tree, left)
        plain = node.type == "assignment_expression"
        key = _held(tree, right, names) if plain else None
        cls = None
        if plain and right.type == "object_creation_expression" and _children(right):
            cls = self.project.resolve_name(node_text(tree, _children(right)[0]), scope, "class")
        if cls is not None or name in out.made:
            out.made[name] = cls if out.made.get(name, cls) == cls else None
        if right.end_byte - right.start_byte <= 1000 and self.of_session(tree, right, holds):
            holds.add(name)
        if key:
            names[name] = key
        else:
            names.pop(name, None)
        if self.queries(tree, right, ()):
            database.add(name)
        else:
            database.discard(name)

    @staticmethod
    def of_session(tree, node: Node, holds) -> bool:
        """Whether an expression reads the session, other than for keys that say nothing about who this is."""
        skip = 0
        for part, _ in _preorder(node):
            if part.start_byte < skip:
                continue
            if part.type == "variable_name":
                if node_text(tree, part) in holds or node_text(tree, part) == "$_SESSION":
                    return True
            elif part.type == "subscript_expression" and len(_children(part)) == 2:
                array, key = _children(part)
                if node_text(tree, array) == "$_SESSION":
                    text = _literal(tree, key)
                    if text is None or not _OTHER_KEY.search(text):
                        return True
                    skip = part.end_byte
        return False

    @staticmethod
    def queries(tree, node: Node | None, database) -> bool:
        """Whether this is what a database call that can only fail returns, or a variable that holds it."""
        node = _plain(node)
        while node is not None and node.type == "assignment_expression":
            node = _plain(node.child_by_field_name("right"))
        if node is None:
            return False
        if node.type == "variable_name":
            return node_text(tree, node) in database
        if node.type == "function_call_expression":
            return bool(_DATABASE.match(_named_call(tree, node)))
        name = node.child_by_field_name("name")
        return node.type == "member_call_expression" and name is not None \
            and node_text(tree, name).lower() in _DATABASE_METHODS

    def on_failure(self, tree, node: Node | None, database) -> bool:
        """Whether a condition holds only when the database failed."""
        node = _plain(node)
        if node is None or node.end_byte - node.start_byte > 1000:
            return False
        if node.type == "unary_op_expression" and node.children[0].type == "!":
            return self.queries(tree, node.named_children[-1], database)
        if _named_call(tree, node) in ("mysqli_connect_errno", "mysqli_connect_error"):
            return True
        if node.type == "member_access_expression":
            name = node.child_by_field_name("name")
            return name is not None and node_text(tree, name) in ("connect_error", "connect_errno")
        if node.type != "binary_expression" or _operator(tree, node) not in ("==", "===", "!=", "!=="):
            return False
        sides = [_plain(node.child_by_field_name(s)) for s in ("left", "right")]
        if None in sides:
            return False
        equal = _operator(tree, node) in ("==", "===")
        return any(equal and node_text(tree, other).lower() == "false" and self.queries(tree, side, database)
                   or not equal and _nothing(tree, other) and self.on_failure(tree, side, database)
                   for side, other in (sides, sides[::-1]))

    def leaving(self, tree, clause: Node) -> bool:
        """Whether a `catch` ends what it caught."""
        body = clause.child_by_field_name("body")
        inside = _children(body) if body is not None else []
        return bool(inside) and (_exits(tree, inside[-1]) or _throws(inside[-1])
                                 or inside[-1].type == "return_statement")

    def nodes(self, tree, root: Node):
        """What runs of a piece of code: not its functions, not what follows an exit, not a branch that is never
        taken."""
        skip, dead = 0, _Ranges()
        for node, _ in _preorder(root):
            start = node.start_byte
            if start < skip or start in dead or not node.is_named:
                continue
            if node.type in _FUNCTIONS and node != root:
                skip = node.end_byte
                continue
            if (node.type == "return_statement" or _exits(tree, node) or _throws(node)) \
                    and node.parent is not None and node.parent.type in _LISTS:
                heapq.heappush(dead.ahead, (node.end_byte, node.parent.end_byte))
            elif node.type == "if_statement":
                condition = _bare(node.child_by_field_name("condition"))
                if _never(tree, condition):
                    dead.add(node.child_by_field_name("body"))
                elif condition is not None and condition.type in ("boolean", "integer"):
                    for never in node.children_by_field_name("alternative"):
                        dead.add(never)
            yield node

    def ends(self, node: Node, file: PhpFile) -> bool:
        return node.type in ("exit_statement", "throw_expression") \
            or node.type == "name" and node_text(file.tree, node).lower() in _EXITS \
            and node.parent is not None \
            and node.parent.type in ("expression_statement", "binary_expression", "conditional_expression")

    def leaves(self, branch: Node, file: PhpFile, scope: Func, caught: bool) -> tuple[bool, bool]:
        """(whether a branch ends the request, whether it returns). `caught`: a throw there goes on."""
        returns = False
        thrown = _Ranges()
        for part in self.nodes(file.tree, branch):
            if part.type == "try_statement":
                if not all(self.leaving(file.tree, c) for c in part.named_children if c.type == "catch_clause"):
                    thrown.add(part.child_by_field_name("body"))
            if self.ends(part, file) \
                    and not (part.type == "throw_expression" and (caught or part.start_byte in thrown)):
                return True, returns
            if part.type in _CALLS:
                what, func = self.walk.call(part, file, scope)
                if what == "exit" or what == "project" \
                        and self.walk.always_exits(func, throws=not (caught or part.start_byte in thrown)):
                    return True, returns
            returns |= part.type == "return_statement"
        return False, returns

    def check(self, node: Node, file: PhpFile, scope: Func, names: dict, holds: set, caught: bool,
              out: _Part) -> None:
        """An `if` on the session whose branch stops."""
        tree = file.tree
        condition = node.child_by_field_name("condition")
        body = node.child_by_field_name("body")
        if condition is None or body is None or _never(tree, condition):
            return
        other = next((a for a in node.children_by_field_name("alternative") if a.type == "else_clause"), None)
        line = node.start_point[0] + 1
        small = condition.end_byte - condition.start_byte <= 1000
        key, branch = _asks(tree, condition, True, names) if small else None, body
        if key is None:
            key, branch = _asks(tree, condition, False, names) if small else None, other
        if key is None:
            if not out.doubts and self.of_session(tree, condition, holds) \
                    and any(b is not None and self.leaves(b, file, scope, caught)[0] for b in (body, other)):
                out.doubts.append(line)
            return
        if branch is None:
            return
        stops, returns = self.leaves(branch, file, scope, caught)
        if stops:
            out.checks.append((key, line, False))
        elif returns and scope is file.top:
            out.checks.append((key, line, True))

    def short(self, node: Node, file: PhpFile, scope: Func, names: dict, holds: set, caught: bool,
              out: _Part) -> None:
        """`isset(...) or die()`, `... ?? die()`, `... ? ... : die()`: a test that is no `if`."""
        tree = file.tree
        if node.type == "conditional_expression":
            condition = node.child_by_field_name("condition")
            # (the side that runs, whether it runs when the condition holds)
            sides = [(node.child_by_field_name("body"), True), (node.child_by_field_name("alternative"), False)]
        else:
            operator = _operator(tree, node)
            condition = node.child_by_field_name("left")
            sides = [(node.child_by_field_name("right"), operator in ("&&", "and"))]
        if condition is None or condition.end_byte - condition.start_byte > 1000 or _never(tree, condition):
            return
        for side, when in sides:
            # a longer one is not read, so that a long chain is not walked again for each of its links
            if side is None or side.end_byte - side.start_byte > 1000 or not self.leaves(side, file, scope, caught)[0]:
                continue
            if node.type == "binary_expression" and _operator(tree, node) == "??":
                key = _session_key(tree, condition, names)
            else:
                key = _asks(tree, condition, when, names)
            if key:
                out.checks.append((key, node.start_point[0] + 1, False))
            elif self.of_session(tree, condition, holds) and _asks(tree, condition, not when, names) is None:
                out.doubts.append(node.start_point[0] + 1)
