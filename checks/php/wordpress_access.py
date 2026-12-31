"""What the calls of a WordPress project stand for, and what a handler changes or may
check.

Nothing here proves a permission: no entry point is ever called protected.
"""
from __future__ import annotations

from tree_sitter import Node

from checks.php import wordpress_tables as tables
from checks.php.nodes import _EXITS, _children, _operator
from checks.php.parse import _preorder, node_text
from checks.php.plain_login import _picks
from checks.php.project import (_CALLERS, _CALLS, _NAMES, Func, _arguments, _bare, _literal, _value, _variable)

_DEPTH = 6              # calls inside each other
_NODES = 30_000         # of all that one handler is followed through
_ALL_NODES = 1_500_000  # of all that all handlers of a project are followed through
_FUNCTIONS = 200        # that are followed to see whether a handler reads the request
_PROPERTIES = frozenset({"member_access_expression", "nullsafe_member_access_expression",
                         "scoped_property_access_expression"})
_REQUEST = frozenset({"_GET", "_POST", "_REQUEST", "_COOKIE", "_FILES", "_SERVER"})
_AND, _OR = ("&&", "and"), ("||", "or")
_SAME, _DIFFERENT = ("==", "==="), ("!=", "!==", "<>")
_COMPARES = (*_SAME, *_DIFFERENT, "<", ">", "<=", ">=")
_CHOICES = frozenset({"conditional_expression", "match_expression", "switch_statement", "while_statement",
                      "do_statement", "for_statement", "foreach_statement"})
_TERMS = 12             # parts of one value inside each other
_PERMISSIONS = frozenset({"current_user_can", "current_user_can_for_blog", "user_can", "is_super_admin"})
# PHPUnit's and WordPress's test cases, which no site has
_TEST_CASES = frozenset("""
    phpunit\\framework\\testcase phpunit_framework_testcase wp_unittestcase wp_unittestcase_base wp_ajax_unittestcase
    wp_test_rest_testcase wp_test_rest_controller_testcase wp_canonical_unittestcase wp_xmlrpc_unittestcase""".split())


class Code:
    """What the calls of a project stand for, to the WordPress checks. `core`: the files of WordPress itself."""

    def __init__(self, project, core: frozenset = frozenset()):
        self.project, self.core = project, core
        self.exiting: dict = {}     # function -> whether a call never comes back
        self.permission_walks: dict = {}
        self.odds: dict = {}        # function -> "a generator", "a goto" or ""
        self.saved: dict = {}       # function -> the variables that hold what a call or a comparison said
        self.begins: dict = {}      # (function, deeper) -> whether a check is the first thing it does
        self.left, self.left_to_read = _ALL_NODES, 2 * _ALL_NODES
        # what the project changes about WordPress's own rules, each with its place
        self.die_filter = ""
        # (hook, callback or None when it was not found) of the callbacks that functions of WordPress can run
        self.applied: list = []

    def place(self, func: Func, node: Node) -> str:
        return f"{func.file}:{node.start_point[0] + 1}"

    def call(self, node: Node, func: Func) -> tuple:
        """("wp", name) for a function that is not the project's own, ("wpdb", method), ("project", Func),
        ("method", class or "", name, the object) or ("unknown", what is written)."""
        tree = self.project.files[func.file].tree
        if node.type in ("member_call_expression", "nullsafe_member_call_expression"):
            holder, name = _bare(node.child_by_field_name("object")), node.child_by_field_name("name")
            method = node_text(tree, name).lower() if name is not None and name.type == "name" else ""
            if holder is not None and node_text(tree, holder) in ("$wpdb", "$GLOBALS['wpdb']", '$GLOBALS["wpdb"]'):
                return "wpdb", method
        target = self.project.resolve_call(node, func)
        if target.kind == "project" and target.func is not None and target.func.file not in self.core:
            return "project", target.func
        if node.type == "function_call_expression":
            written = node.child_by_field_name("function")
            if written is not None and written.type in _NAMES:
                short = node_text(tree, written).lstrip("\\").lower()
                own = [f for f in target.candidates if f.file not in self.core]
                if target.kind == "builtin" or target.kind == "project" \
                        or target.kind == "unresolved" and target.candidates and not own:
                    return "wp", short.rpartition("\\")[2]
            return "unknown", self._written(node, tree)
        cls = (target.cls or "").lower().lstrip("\\")
        holder = node.child_by_field_name("object")
        if cls:
            return "method", cls, target.name, holder
        written = node.child_by_field_name("name")
        return "method", "", node_text(tree, written).lower() if written is not None else "", holder

    def _written(self, node: Node, tree) -> str:
        found = node.child_by_field_name("name") or node.child_by_field_name("function")
        return node_text(tree, found)[:60] if found is not None else "new"

    def only_in_tests(self, func: Func) -> bool:
        """Whether the code is a method of a test case of PHPUnit or WordPress: no site has the parent, so the class
        cannot be loaded there."""
        cls = func.cls
        if cls is None and func.outer is not None:
            cls = func.outer.cls
        for _ in range(10):
            if cls is None or cls.parent is None:
                return False
            parent = self.project.cls(cls.parent)
            if parent is None:
                return cls.parent.lower().lstrip("\\") in _TEST_CASES
            cls = parent
        return False

    def wp_call(self, node: Node | None, func: Func) -> str:
        """The name of the function of WordPress or PHP that a node calls, or ""."""
        if node is None or node.type != "function_call_expression":
            return ""
        found = self.call(node, func)
        return found[1] if found[0] == "wp" else ""

    def constant(self, node: Node | None, func: Func, depth: int = 0) -> bool:
        """Text that is written here, also through a translation or escaping function."""
        node = _bare(node)
        if node is None or depth > _TERMS:
            return False
        kind = node.type
        if kind in ("integer", "float", "boolean", "null", "string"):
            return True
        if kind == "encapsed_string":
            return all(c.type in ("string_content", "escape_sequence") for c in node.named_children)
        if kind == "unary_op_expression":
            return node.children[0].type in ("-", "+") and self.constant(node.named_children[-1], func, depth + 1)
        if kind == "binary_expression":
            return _operator(self.project.files[func.file].tree, node) == "." and all(
                self.constant(node.child_by_field_name(s), func, depth + 1) for s in ("left", "right"))
        if kind == "array_creation_expression":
            return all(self.constant(p, func, depth + 1) for e in _children(node) for p in _children(e))
        if self.wp_call(node, func) not in tables.TEXT:
            return False
        return all(a.type == "argument" and self.constant(_value(a), func, depth + 1) for a in _arguments(node))

    # ------------------------------------------------------------ is a check the first thing

    def checked_first(self, func: Func, deeper: bool = True) -> bool:
        """Whether the first thing a function does is a permission check that stops who fails it. It lowers the
        severity of a finding and says nothing more."""
        if (func, deeper) not in self.begins:
            self.begins[func, deeper] = self._checked_first(func, deeper)
        return self.begins[func, deeper]

    def _checked_first(self, func: Func, deeper: bool) -> bool:
        tree = self.project.files[func.file].tree
        body = func.node.child_by_field_name("body")
        if func.unread or body is None or tree.is_unread(body):
            return False
        if body.type != "compound_statement":
            return self._permission(body, func)
        statements = [n for n in _children(body)
                      if n.type not in ("comment", "empty_statement", "global_declaration")]
        for at, node in enumerate(statements):
            inner = _bare(_children(node)[0]) if node.type == "expression_statement" and _children(node) else None
            if self.wp_call(inner, func) in ("check_ajax_referer", "check_admin_referer"):
                continue
            if node.type == "return_statement":
                value = _bare(_children(node)[0]) if _children(node) else None
                if value is not None and value.type == "conditional_expression":
                    value = value.child_by_field_name("condition")
                return self._permission(value, func)
            if node.type == "if_statement":
                condition = _bare(node.child_by_field_name("condition"))
                if condition is not None and condition.type == "unary_op_expression" \
                        and condition.children[0].type == "!":
                    return self._permission(condition.named_children[-1], func) \
                        and self._refuses(node.child_by_field_name("body"), func)
                rest = statements[at + 1:]
                return self._permission(condition, func) and (
                    not rest or len(rest) == 1 and self._refuses(rest[0], func))
            if inner is None:
                return False
            if inner.type == "binary_expression" and _operator(tree, inner) in _OR:
                right = _bare(inner.child_by_field_name("right"))
                return self._permission(inner.child_by_field_name("left"), func) and right is not None and (
                    right.type == "exit_statement" or self.wp_call(right, func) in tables.LEAVES | _EXITS
                    or right.type == "name" and node_text(tree, right).lower() in _EXITS)
            if deeper and inner.type in _CALLS:
                found = self.call(inner, func)
                return found[0] == "project" and self.checked_first(found[1], deeper=False)
            return False
        return False

    def _permission(self, node: Node | None, func: Func) -> bool:
        node = _bare(node)
        name = self.wp_call(node, func)
        if name not in _PERMISSIONS:
            return False
        arguments = _arguments(node)
        if any(n.type in _CALLS for a in arguments for n, _ in _preorder(a)):
            return False
        if name != "current_user_can":
            return True
        first = _value(arguments[0]) if arguments and arguments[0].type == "argument" else None
        capability = _literal(self.project.files[func.file].tree, first) if first is not None else None
        return capability is not None and capability not in tables.WEAK_CAPABILITIES | {"exist"}

    def _refuses(self, body: Node | None, func: Func) -> bool:
        """Whether a block only prints and then returns or ends the request."""
        if body is None:
            return False
        nodes = _children(body) if body.type in ("compound_statement", "colon_block") else [body]
        nodes = [n for n in nodes if n.type not in ("comment", "empty_statement")]
        return bool(nodes) and all(n.type == "echo_statement" for n in nodes[:-1]) \
            and (nodes[-1].type == "return_statement" or self.ends(nodes[-1], func))

    # ------------------------------------------------------------ small questions

    def leaves(self, name: str, node: Node, func: Func) -> bool:
        """Whether a call of `wp_die` or of a `wp_send_json` function certainly ends the request."""
        if self.die_filter:
            return False
        if name != "wp_die":
            return True
        arguments = _arguments(node)
        if any(a.type != "argument" or a.child_by_field_name("name") is not None
               or _value(a) is None or _value(a).type == "variadic_unpacking" for a in arguments):
            return False
        if len(arguments) < 3:
            return True
        options = _bare(_value(arguments[2]))
        if options is None:
            return False
        if options.type in ("integer", "null"):
            return True
        if options.type != "array_creation_expression":
            return False
        tree = self.project.files[func.file].tree
        for element in _children(options):
            parts = _children(element)
            key = _literal(tree, parts[0]) if len(parts) == 2 else None
            if key is None or key == "exit":
                return False
        return True

    def odd(self, func: Func) -> str:
        """Why the statements of a function do not run from the first to the last."""
        if func not in self.odds:
            kinds = {n.type for n, _ in _preorder(func.node)} if func.node.type != "program" else set()
            self.odds[func] = "a generator" if "yield_expression" in kinds else \
                "a goto" if "goto_statement" in kinds else ""
        return self.odds[func]

    def stored(self, func: Func) -> set:
        """The variables of a function that hold what a call or a comparison said."""
        if func not in self.saved:
            tree = self.project.files[func.file].tree
            out: set = set()
            for node, _ in _preorder(func.node):
                if node.type not in ("assignment_expression", "reference_assignment_expression",
                                     "augmented_assignment_expression"):
                    continue
                left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
                if left is None or right is None or self._reshaped(right, func, out):
                    continue
                if left.type == "list_literal" or left.type == "array_creation_expression":
                    out.update(node_text(tree, n)[1:] for n, _ in _preorder(left) if n.type == "variable_name")
                    continue
                for _ in range(20):     # `$a['ok'] = ...` is a value of `$a`
                    if left is None or left.type == "variable_name":
                        break
                    left = left.named_children[0] if left.named_children else None
                if left is not None and left.type == "variable_name":
                    out.add(node_text(tree, left)[1:])
            self.saved[func] = out
        return self.saved[func]

    def _reshaped(self, value: Node, func: Func, stored: set) -> bool:
        """Whether a value is only what the client sent or what is written, in another shape."""
        if value.end_byte - value.start_byte > 300:
            return False
        tree = self.project.files[func.file].tree
        for node, _ in _preorder(value):
            if node.type in _CALLS:
                name = self.wp_call(node, func)
                if not (name in tables.SHAPES or name.startswith("sanitize_")
                        or name in tables.CHANGES | tables.ADDS):
                    return False
            elif node.type == "binary_expression" and _operator(tree, node) not in (".", "??", "+", "-", "*"):
                return False
            elif node.type == "variable_name" and node_text(tree, node)[1:] in stored:
                return False
        return True

    def ends(self, node: Node, func: Func, seen: tuple = ()) -> bool:
        """A statement that ends the request: exit, die, wp_die, wp_send_json, or a function that always does."""
        tree = self.project.files[func.file].tree
        if node.type == "exit_statement":
            return True
        if node.type != "expression_statement" or not _children(node):
            return False
        inner = _bare(_children(node)[0])
        if inner is None:
            return False
        if inner.type == "name":
            return node_text(tree, inner).lower() in _EXITS
        if inner.type not in _CALLS:
            return False
        found = self.call(inner, func)
        if found[0] == "wp":
            return found[1] in _EXITS or found[1] in tables.LEAVES and self.leaves(found[1], inner, func)
        return found[0] == "project" and self.never_returns(found[1], seen)

    def never_returns(self, func: Func, seen: tuple = ()) -> bool:
        if func in seen or len(seen) > _DEPTH:
            return False
        if func not in self.exiting:
            self.exiting[func] = self._never_returns(func, (*seen, func))
        return self.exiting[func]

    def _never_returns(self, func: Func, seen: tuple) -> bool:
        inside = func.node.child_by_field_name("body")
        if inside is None or func.unread or inside.type != "compound_statement" or not _children(inside):
            return False
        if any(n.type in ("return_statement", "goto_statement", "try_statement", "yield_expression")
               for n, _ in _preorder(inside)):
            return False
        return self.ends(_children(inside)[-1], func, seen)

    def asks(self, node: Node | None, func: Func, handler: Func | None = None) -> bool:
        """Whether a condition only asks what the request looks like or whether something exists."""
        node = _bare(node)
        if node is None or node.end_byte - node.start_byte > 300:     # a longer one is taken to be a check
            return False
        tree = self.project.files[func.file].tree
        kind = node.type
        if kind in ("integer", "float", "boolean", "null", "string"):
            return True
        if kind == "variable_name":
            name = node_text(tree, node)[1:]
            # what a helper is given may be what a check said
            given = handler is not None and func is not handler and name in {p.name for p in func.params}
            return not given and name not in ("_SERVER", "_COOKIE", "_SESSION", "this", "GLOBALS") \
                and name not in self.stored(func)
        if kind == "name":
            return node_text(tree, node) in ("PHP_VERSION", "PHP_VERSION_ID")
        if kind == "subscript_expression":
            text = node_text(tree, node)
            if text.startswith("$_SERVER"):
                return "REQUEST_METHOD" in text
            return self.asks(node.named_children[0], func, handler)
        if kind == "unary_op_expression":
            return self.asks(node.named_children[-1], func, handler)
        if kind == "assignment_expression":
            return self.asks(node.child_by_field_name("right"), func, handler)
        if kind == "binary_expression":
            operator = _operator(tree, node)
            sides = [_bare(node.child_by_field_name(s)) for s in ("left", "right")]
            if None in sides:
                return False
            if operator in (*_AND, *_OR, "??"):
                return all(self.asks(s, func, handler) for s in sides)
            if operator not in _COMPARES:
                return False
            for side, other in (sides, sides[::-1]):
                if other.type in ("integer", "float", "boolean", "null") \
                        or other.type in ("string", "encapsed_string") and _picks(tree, other, side):
                    return self.asks(side, func, handler)
            return False
        if kind not in _CALLS:
            return False
        found = self.call(node, func)
        arguments = [_value(a) for a in _arguments(node) if a.type == "argument"]
        if found[0] == "method":
            return found[2] in tables.REQUEST_METHODS and self.parameter(found[3], func, handler)
        if found[0] != "wp":
            return False
        name = found[1]
        if name == "in_array":
            return len(arguments) > 1 and arguments[1].type == "array_creation_expression" \
                and _picks(tree, arguments[1], arguments[0])
        if name in tables.NONCES:
            return True
        if name == "defined":
            return len(arguments) == 1 and _literal(tree, arguments[0]) in tables.WEB_CONSTANTS
        if name in tables.LOOKUPS and not all(self.constant(a, func) for a in arguments):
            return False
        if name not in tables.ASKS and not name.startswith("sanitize_"):
            return False
        return all(self.asks(a, func, handler) or a.type in ("encapsed_string", "class_constant_access_expression")
                   for a in arguments)

    def parameter(self, holder: Node | None, func: Func, handler: Func | None) -> bool:
        tree = self.project.files[func.file].tree
        names = {p.name for p in func.params} | ({p.name for p in handler.params} if handler else set())
        return _variable(tree, holder) in names

def core_include(code: Code, node: Node, func: Func) -> bool:
    """`require ABSPATH . 'wp-admin/includes/file.php'`: a file of WordPress that is not in the folder."""
    tree = code.project.files[func.file].tree
    texts = []
    for part, _ in _preorder(node):
        if part.type in _CALLS or part.type in ("variable_name", "subscript_expression"):
            return False
        if part.type == "name" and node_text(tree, part) not in ("ABSPATH", "WPINC"):
            return False
        if part.type == "string_content":
            texts.append(node_text(tree, part).lstrip("/"))
    return bool(texts) and ".." not in "".join(texts) and (
        texts[0].startswith(("wp-admin/includes/", "wp-includes/"))
        or b"WPINC" in tree.text[node.start_byte:node.end_byte])


class Walk:
    """One handler, read for what it changes and for what may be a check."""

    def __init__(self, code: Code, handler: Func):
        self.code, self.project, self.handler = code, code.project, handler
        self.checks: list[str] = []     # the permission and login checks that are seen, with their places
        self.doubts: list[str] = []
        self.nonce = False
        self.identity = False       # it asked who the user is
        self.maybe = False          # a condition that may be a check was already named
        self.change: str | None = None      # what certainly updates or deletes, with its place
        self.adds: str | None = None        # what adds, sends or writes
        self.stops = False          # it holds something that ends the request
        self.nodes = 0
        self.stack: list[Func] = []
        self.done = False
        self._function(handler)

    def doubt(self, why: str) -> None:
        if why not in self.doubts and len(self.doubts) < 20:
            self.doubts.append(why)

    def _function(self, func: Func) -> None:
        file = self.project.files[func.file]
        body = func.node.child_by_field_name("body")
        if func.unread or body is None or file.tree.is_unread(body):
            self.doubt(f"{func.qualname}() was not read ({func.file}:{func.node.start_point[0] + 1})")
            return
        if func in self.stack or len(self.stack) >= _DEPTH:
            self.doubt(f"calls that are too deep or call each other ({func.qualname}())")
            return
        self.stack.append(func)
        odd = self.code.odd(func)
        if odd:
            self.doubt(f"{func.qualname}() holds {odd}, so what runs of it is not known "
                       f"({self.code.place(func, func.node)})")
        if body.type != "compound_statement":       # an arrow function: one expression
            self._scan(body, func)
        else:
            for node in _children(body):
                if self.done:
                    break
                self._scan(node, func)
                if not odd and (node.type == "return_statement" or self.code.ends(node, func)):
                    break
        self.stack.pop()

    def _scan(self, root: Node, func: Func) -> None:
        """What the code changes and what in it may be a check."""
        tree = self.project.files[func.file].tree
        path: list = []
        for node, depth in _preorder(root):
            del path[depth:]
            path.append(node)
            if self.done:
                return
            self.nodes += 1
            self.code.left -= 1
            if self.nodes > _NODES or self.code.left < 0:
                self.doubt(f"more code than is followed ({func.file})")
                self.done = True
                return
            if not node.is_named:
                continue
            kind = node.type
            if tree.is_unread(node):
                self.doubt(f"code that was not read ({self.code.place(func, node)})")
                return
            if kind == "exit_statement" or kind == "name" and node_text(tree, node).lower() in _EXITS:
                self.stops = True
            elif kind in ("global_declaration", "subscript_expression"):
                self._user_global(node, func)
            if kind == "if_statement":
                self._gate(node, func)
            elif kind in _CHOICES or kind == "binary_expression" and _operator(tree, node) in (*_AND, *_OR, "??"):
                self._choice(node, func)
            if kind in _CALLS:
                self._call(node, func, depth > 0 and path[-2].type == "expression_statement")
            elif kind in ("include_expression", "include_once_expression", "require_expression",
                          "require_once_expression"):
                target = self.project.include_target(node, self.project.files[func.file])
                if target is None and not core_include(self.code, node, func):
                    self.doubt(f"an include that is not one file of the project ({self.code.place(func, node)})")
                elif target is not None and target not in self.code.core:
                    top = self.project.files[target].top
                    if top not in self.stack and len(self.stack) < _DEPTH:
                        self.stack.append(top)
                        self._scan(self.project.files[target].tree.root, top)
                        self.stack.pop()
            if kind == "shell_command_expression":
                self.adds = self.adds or f"a shell command at {self.code.place(func, node)}"
            elif kind == "binary_expression" and _operator(tree, node) in (*_SAME, *_DIFFERENT):
                self._secret(node, func)

    def _user_global(self, node: Node, func: Func) -> None:
        """`global $user_ID;` or `$GLOBALS['current_user']`: what follows may ask who the user is."""
        tree = self.project.files[func.file].tree
        if node.type == "global_declaration":
            names = [node_text(tree, n) for n in _children(node)]
            found = [name for name in names if name[1:] in tables.USER_GLOBALS]
        else:
            parts = _children(node)
            key = _literal(tree, parts[1]) if len(parts) == 2 and node_text(tree, parts[0]) == "$GLOBALS" else None
            found = [f"$GLOBALS['{key}']"] if key in tables.USER_GLOBALS else []
        for name in found:
            self.identity = True
            self.doubt(f"`{name}` of WordPress is used, which may be a check ({self.code.place(func, node)})")

    def _secret(self, node: Node, func: Func) -> None:
        """`$ok = $_GET['key'] === $key`: a comparison of what the client sends with what is not written here."""
        tree = self.project.files[func.file].tree
        if node.end_byte - node.start_byte > 300:
            return self.doubt(f"a long comparison ({self.code.place(func, node)})")
        sides = [_bare(node.child_by_field_name(s)) for s in ("left", "right")]
        if None in sides or any(s.type in ("string", "encapsed_string", "integer", "float", "boolean", "null",
                                           "unary_op_expression")
                                for s in sides):
            return
        if any(n.type == "variable_name" and node_text(tree, n)[1:] in _REQUEST
               for side in sides for n, _ in _preorder(side)):
            self.doubt(f"a password or a key may decide what runs ({self.code.place(func, node)})")

    def _gate(self, node: Node, func: Func) -> None:
        """An `if` may be a check when it stops the code or guards a change."""
        parts = [node, *(c for c in node.children_by_field_name("alternative") if c.type == "else_if_clause")]
        conditions = [c.child_by_field_name("condition") for c in parts]
        # after `$id = get_current_user_id()`, `if (!$id)` asks for a login
        if self.maybe or not self.identity and all(self.asks(c, func) for c in conditions):
            return
        self._may_be_check(node, func, changes=True)

    def _choice(self, node: Node, func: Func) -> None:
        """`may() || die()`, `ok() ? 1 : wp_die()`, a loop or a switch that can end the request."""
        if self.maybe:
            return
        field = "left" if node.type == "binary_expression" else "condition"
        subject = node.child_by_field_name(field)
        if subject is None or not self.asks(subject, func):
            self._may_be_check(node, func, changes=False)

    def _may_be_check(self, node: Node, func: Func, changes: bool) -> None:
        tree = self.project.files[func.file].tree
        for part, _ in _preorder(node):
            self.nodes += 1
            if self.nodes > _NODES:
                break       # `_scan` says that not all was followed
            if part.type in ("exit_statement", "throw_expression") \
                    or changes and part.type == "return_statement" \
                    or part.type == "name" and node_text(tree, part).lower() in _EXITS \
                    or part.type in _CALLS and (self._changes(part, func) if changes else self._stops(part, func)):
                why = f"a condition that may be a check decides what runs ({self.code.place(func, node)})"
                if self.code.die_filter:
                    why += f"; a filter of the project replaces what wp_die does ({self.code.die_filter})"
                self.doubt(why)
                self.maybe = True
                return

    def _stops(self, node: Node, func: Func) -> bool:
        found = self.code.call(node, func)
        if found[0] == "wp":
            return found[1] in tables.LEAVES or found[1] in _EXITS
        return found[0] == "project" and self.code.never_returns(found[1])

    def _changes(self, node: Node, func: Func) -> bool:
        found = self.code.call(node, func)
        if found[0] == "wp":
            return found[1] in tables.CHANGES | tables.ADDS | tables.PHP_ADDS | tables.LEAVES
        return found[0] in ("project", "unknown", "wpdb") or found[0] == "method" and found[1] not in tables.CLASSES

    def asks(self, node: Node | None, func: Func) -> bool:
        return self.code.asks(node, func, self.handler)

    def _call(self, node: Node, func: Func, statement: bool) -> None:
        tree = self.project.files[func.file].tree
        found = self.code.call(node, func)
        where = self.code.place(func, node)
        unknown = f"what {self.code._written(node, tree)}() does is not known ({where})"
        if found[0] == "project":
            self._function(found[1])
        elif found[0] == "wp":
            self._wp(node, func, found[1], statement, unknown)
        elif found[0] == "wpdb":
            self._wpdb(node, func, found[1])
        elif found[0] == "method":
            cls, method = found[1], found[2]
            if cls in tables.CLASSES or method in tables.REQUEST_METHODS and self.code.parameter(
                    found[3], func, self.handler) or method == "__construct" and self.project.cls(cls) is not None:
                return
            self.doubt(unknown)
        else:
            self.doubt(unknown)

    def _wp(self, node: Node, func: Func, name: str, statement: bool, unknown: str) -> None:
        where = self.code.place(func, node)
        if name in tables.LEAVES or name in _EXITS:
            self.stops = True
        if name in tables.IDENTITY:
            self.identity = True
        if name in tables.NONCES:
            self.nonce = True
        elif name in tables.CHECKS:
            if not statement:       # a result that is not looked at protects nothing
                written = " ".join(node_text(self.project.files[func.file].tree, node).split())
                said = f"`{written[:80]}` is checked ({where})"
                if said not in self.checks and len(self.checks) < 20:
                    self.checks.append(said)
        elif name in tables.CHANGES:
            self.change = self.change or f"{name}() at {where}"
        elif name in tables.ADDS or name in tables.PHP_ADDS:
            if not (name == "fopen" and self._opens_to_read(node, func)):
                self.adds = self.adds or f"{name}() at {where}"
        elif name in tables.LEAVES or name in _EXITS or name in tables.REGISTERS:
            return
        elif name in tables.PHP_UNKNOWN or name in ("password_verify", "hash_equals", "openssl_verify"):
            self.doubt(f"{name}() decides or runs what is not followed ({where})")
        elif name in _CALLERS:
            self._callback(node, func, _CALLERS[name], unknown)
        elif self.project.is_php_function(name) or name in ("isset", "empty"):
            return
        elif name in tables.PRINTS or name in tables.OUTPUT or name.startswith(tables.PRINT_PREFIXES):
            return
        elif not statement and (name in tables.READS or name.startswith(tables.READ_PREFIXES)):
            return
        else:
            self.doubt(unknown)

    def _opens_to_read(self, node: Node, func: Func) -> bool:
        arguments = _arguments(node)
        if len(arguments) < 2 or arguments[1].type != "argument":
            return False
        mode = _literal(self.project.files[func.file].tree, _value(arguments[1]))
        return mode is not None and mode.startswith("r") and "+" not in mode

    def _callback(self, node: Node, func: Func, at: int, unknown: str) -> None:
        """`array_map('wp_delete_post', $ids)`: a closure is read with the code, a name is looked up."""
        arguments = _arguments(node)
        value = _bare(_value(arguments[at])) if len(arguments) > at and arguments[at].type == "argument" else None
        if value is None or value.type in ("anonymous_function", "arrow_function"):
            return
        name = _literal(self.project.files[func.file].tree, value)
        name = name.lstrip("\\").lower() if name else ""
        own = self.project.function(name) if name else None
        if own is not None and own.file not in self.code.core:
            self._function(own)
        elif name in tables.CHANGES:
            self.change = self.change or f"{name}() at {self.code.place(func, node)}"
        elif name in tables.ADDS | tables.PHP_ADDS:
            self.adds = self.adds or f"{name}() at {self.code.place(func, node)}"
        elif not (name and (name in tables.READS or name.startswith(tables.READ_PREFIXES)
                            or self.project.is_php_function(name) and name not in tables.PHP_UNKNOWN)):
            self.doubt(unknown)

    def _wpdb(self, node: Node, func: Func, method: str) -> None:
        tree = self.project.files[func.file].tree
        where = f"$wpdb->{method}() at {self.code.place(func, node)}"
        arguments = _arguments(node)
        sql = next((node_text(tree, n) for n, _ in _preorder(arguments[0]) if n.type == "string_content"), "") \
            if arguments else ""
        if method in ("update", "delete") or tables.SQL_CHANGE.match(sql):
            self.change = self.change or where
        elif method in ("insert", "replace") or tables.SQL_ADD.match(sql) \
                or method == "query" and not tables.SQL_READ.match(sql):
            self.adds = self.adds or where
        elif method in ("prepare", "esc_like", "get_results", "get_var", "get_row", "get_col", "query",
                        "get_charset_collate", "print_error", "hide_errors", "suppress_errors"):
            return
        else:
            self.doubt(f"what {where} does is not known")
            return


def reads_request(code: Code, handler: Func) -> str:
    """Whether a handler, with what it calls and includes, looks at what the client sent: "yes", "" when all of it
    was read and it surely does not, or else the first place that keeps this from being told."""
    todo, seen, maybe = [(handler, handler.node)], {handler}, ""
    ran: set = set()    # whether the hooks' callbacks were taken up already, without and with `rest_api_init`
    for func, inside in todo:
        file = code.project.files[func.file]
        tree = file.tree
        given = {p.name for p in func.params} if func is handler else set()
        for node, _ in _preorder(inside):
            code.left_to_read -= 1
            if code.left_to_read < 0:
                return maybe or code.place(func, node)
            if not node.is_named:
                continue
            kind = node.type
            nexts: list = []
            unsure = tree.is_unread(node)
            if kind == "variable_name":
                name = node_text(tree, node)[1:]
                if name in _REQUEST:
                    return "yes"
                if name == "GLOBALS":
                    holder = node.parent
                    key = holder.named_children[-1] if holder is not None and holder.type == "subscript_expression" \
                        else None
                    if key is not None and _literal(tree, key) in _REQUEST:
                        return "yes"
                    unsure = True
                elif name in given and node.parent.type != "simple_parameter":
                    unsure = True
            elif kind == "string_content" and node_text(tree, node).startswith("php://input"):
                return "yes"
            elif kind in ("dynamic_variable_name", "global_declaration", "function_static_declaration",
                          "anonymous_function_use_clause"):
                unsure = True
            elif kind in _PROPERTIES:
                holder = node.parent      # `$this->a = 1` writes and takes nothing
                unsure = not (holder.type == "assignment_expression"
                              and holder.child_by_field_name("left").id == node.id)
            elif kind in ("include_expression", "include_once_expression", "require_expression",
                          "require_once_expression"):
                target = code.project.include_target(node, file)
                if target is None:
                    unsure = not core_include(code, node, func)
                elif target not in code.core:
                    top = code.project.files[target].top
                    if top not in seen:
                        seen.add(top)
                        todo.append((top, code.project.files[target].tree.root))
            elif kind == "object_creation_expression":
                found = code.call(node, func)
                nexts = [found[1]] if found[0] == "project" else code.project.resolve_call(node, func).candidates
                unsure = found[0] == "method" and _unread_method(code, found, nexts) \
                    or not any(c.type in _NAMES or c.type == "anonymous_class" for c in _children(node))
            elif kind in _CALLS:
                found = code.call(node, func)
                written = node.child_by_field_name("function" if kind == "function_call_expression" else "name")
                unsure = written is None or written.type not in _NAMES or found[0] == "unknown"
                if found[0] == "wp":
                    name = found[1]
                    if name in tables.REQUEST_READERS:
                        return "yes"
                    at = tables.RUNNERS.get(name, _CALLERS.get(name))
                    if at is not None:
                        nexts, lost = _run_by(code, node, func, at)
                        unsure = unsure or lost
                    elif name in tables.REGISTERS:
                        rest = name == "register_rest_route"
                        if name not in tables.APPLY_NOTHING and rest not in ran:
                            ran.add(rest)
                            run = [f for hook, f in code.applied if rest or hook != "rest_api_init"]
                            nexts = [f for f in run if f is not None]
                            unsure = unsure or None in run
                    elif not (name in ("isset", "empty")
                              or code.project.is_php_function(name) and name not in tables.FROM_ANYWHERE):
                        unsure = True
                elif found[0] == "project":
                    nexts = [found[1]]
                elif found[0] == "method":
                    nexts = code.project.resolve_call(node, func).candidates
                    unsure = unsure or _unread_method(code, found, nexts)
            for other in nexts:
                if other in seen or other.file in code.core:
                    continue
                if len(seen) >= _FUNCTIONS:
                    unsure = True
                    continue
                seen.add(other)
                todo.append((other, other.node))
            if unsure and not maybe:
                maybe = code.place(func, node)
    return maybe


def _run_by(code: Code, node: Node, func: Func, at: int) -> tuple:
    """(the functions of the project that a call is given to run, whether what it runs is not known)."""
    arguments = _arguments(node)
    if len(arguments) <= at:
        return [], False
    value = _bare(_value(arguments[at])) if arguments[at].type == "argument" else None
    if value is None or value.type in ("anonymous_function", "arrow_function", "null", "integer"):
        return [], False        # a closure is read with the code; `f(...)` runs nothing
    name = _literal(code.project.files[func.file].tree, value)
    name = name.lstrip("\\").lower() if name else ""
    own = code.project.function(name) if name else None
    if own is not None:
        return [own], False
    return [], not (name in tables.REGISTERS or code.project.is_php_function(name) and name not in tables.FROM_ANYWHERE)


def _unread_method(code: Code, found: tuple, candidates) -> bool:
    """A method of a class that was not read, or of an object whose class is not known."""
    cls, method = found[1], found[2]
    if cls in tables.CLASSES:
        return False
    return not cls or not candidates and not (method == "__construct" and code.project.cls(cls) is not None)
