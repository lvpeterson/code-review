"""What a piece of code before a login check may send: whether an output holds only constants, whether a header holds
only what the client may see, and whether a value is the program's own (design: "Login", plain pages: the check comes
before anything is printed). A variable counts only when every place that sets it is seen and holds such a value.
"""
from __future__ import annotations

from typing import NamedTuple

from tree_sitter import Node

from checks.php.harmless import CLIENT, SERVER_SHOWN, Settled
from checks.php.parse import _preorder, node_text
from checks.php.project import _CALLS, Func, PhpFile, _arguments, _literal

# why the database failed, which every page says
_ERRORS = frozenset({"mysqli_error", "mysqli_connect_error", "mysqli_errno", "mysqli_connect_errno", "mysql_error",
                     "mysql_errno", "pg_last_error", "sqlite_last_error", "sqlite_error_string",
                     "json_last_error_msg"})
# the same as members, of a database object or of a caught exception
_ERROR_MEMBERS = frozenset({"connect_error", "connect_errno", "error", "errno", "getmessage", "getcode"})
_DATABASES = frozenset({"pdo", "mysqli", "sqlite3"})
_MESSAGES = frozenset({"message", "code", "error", "errno"})
_CONNECTS = frozenset({"mysqli_connect", "mysqli_init"})
# these give back only what they are given, or the time
_WORDS = frozenset({"json_encode", "htmlspecialchars", "htmlentities", "sprintf", "implode", "nl2br", "strip_tags",
                    "str_repeat", "strtoupper", "ucfirst", "date", "gmdate", "time", "intval"})
_ADDRESS = _WORDS | frozenset({"urlencode", "rawurlencode", "http_build_query", "rtrim", "trim", "ltrim", "dirname",
                               "basename", "str_replace", "strtolower", "substr", "strtok", "md5", "bin2hex",
                               "random_bytes", "uniqid", "session_name", "session_id", "parse_url", "in_array"})
_PLAIN = frozenset({
    "string", "encapsed_string", "string_content", "escape_sequence", "heredoc", "heredoc_body", "nowdoc",
    "nowdoc_body", "nowdoc_string", "heredoc_start", "heredoc_end", "integer", "float", "boolean", "null",
    "binary_expression", "unary_op_expression", "parenthesized_expression", "array_creation_expression",
    "array_element_initializer", "argument", "arguments", "echo_statement", "print_intrinsic", "exit_statement",
    "sequence_expression", "conditional_expression", "cast_expression", "cast_type", "comment", "text",
    "text_interpolation", "php_tag"})
_NAMES = frozenset({"name", "qualified_name", "relative_name"})
_NODES = 3000           # a longer expression is not looked through


class Here(NamedTuple):
    """Where a value stands, and what is known of the parameters there."""
    file: PhpFile
    scope: Func
    page: str
    literal: frozenset = frozenset()    # parameters that hold a constant
    public: frozenset = frozenset()     # and those that hold nothing a client must not see
    own: frozenset = frozenset()        # and those that hold nothing the client sent


def _function(tree, node: Node) -> str:
    function = node.child_by_field_name("function")
    if function is None or function.type not in _NAMES:
        return ""
    return node_text(tree, function).rpartition("\\")[2].lower()


class Says:
    def __init__(self, settled: Settled):
        self.settled = settled
        self.project = settled.project
        self._messages: bool | None = None

    def database_error(self, here: Here, node: Node) -> bool:
        """Whether what an exit says is why the database failed."""
        return any(self._error(here, part) for part, _ in _preorder(node))

    def _error(self, here: Here, node: Node) -> bool:
        """`mysqli_error($c)`, `$e->getMessage()` of a caught exception, `$db->connect_error`."""
        tree = here.file.tree
        if node.type == "function_call_expression":
            return _function(tree, node) in _ERRORS
        if not node.type.startswith(("member_", "nullsafe_member_")):
            return False
        name = node.child_by_field_name("name")
        holder = node.child_by_field_name("object")
        return name is not None and node_text(tree, name).lower() in _ERROR_MEMBERS and self.holds_error(here, holder)

    def holds_error(self, here: Here, holder: Node | None) -> bool:
        """Whether a variable is a database object or a caught exception."""
        tree = here.file.tree
        if holder is None or holder.type != "variable_name":
            return False
        values, known, caught = self.settled.lookup(here.file, here.scope, here.page, node_text(tree, holder)[1:])
        if not known or not (values or caught):
            return False
        if caught and self._own_messages():
            return False
        for value, file in values:
            if value.type == "object_creation_expression" and value.named_children:
                if node_text(file.tree, value.named_children[0]).lstrip("\\").lower() not in _DATABASES:
                    return False
            elif value.type != "function_call_expression" or _function(file.tree, value) not in _CONNECTS:
                return False
        return True

    def _own_messages(self) -> bool:
        """Whether a class or trait of the project may put something of its own into the message, code or error of an
        exception."""
        if self._messages is None:
            self._messages = any(self._sets_message(file) for file in self.project.files.values()
                                 if b"class" in file.tree.text.lower() or b"trait" in file.tree.text.lower())
        return self._messages

    def _sets_message(self, file: PhpFile) -> bool:
        tree = file.tree
        for node, _ in _preorder(tree.root):
            if node.type not in ("class_declaration", "trait_declaration", "anonymous_class"):
                continue
            extends = node.type == "trait_declaration" or any(c.type == "base_clause" for c in node.named_children)
            for part, _ in _preorder(node):
                if part.type in ("assignment_expression", "augmented_assignment_expression",
                                 "reference_assignment_expression"):
                    left = part.child_by_field_name("left")
                    if left is not None and left.type == "member_access_expression" \
                            and node_text(tree, left.child_by_field_name("object")) == "$this":
                        written = left.child_by_field_name("name")
                        if written.type != "name" or node_text(tree, written) in _MESSAGES:
                            return True
                elif part.type == "property_promotion_parameter":
                    if node_text(tree, part.child_by_field_name("name")).lstrip("&$") in _MESSAGES:
                        return True
                elif extends and part.type == "scoped_call_expression" \
                        and node_text(tree, part).lower().startswith("parent::__construct"):
                    given = [a.named_children[-1] for a in _arguments(part) if a.named_children]
                    if any(_literal(tree, g) is None and g.type not in ("integer", "null") for g in given):
                        return True
        return False

    def only(self, here: Here, node: Node | None) -> bool:
        """Whether an output, or an argument of one, is of nothing but constants and why the database failed."""
        return node is not None and self._walk(here, node, here.literal.__contains__, _WORDS, None)

    def public(self, here: Here, node: Node | None) -> bool:
        """Whether a value holds only constants and what the client sent: nothing that a header must not carry before
        the login check."""
        asked: set = set()

        def constant(where: Here, name: str) -> bool:
            found = self.settled.constant(name)
            if found is None:
                return False
            key = ("constant", name)
            if key in asked:
                return True
            asked.add(key)
            return len(asked) <= 40 and all(
                value is not None and self._walk(Here(file, file.top, where.page), value,
                                                 CLIENT.__contains__, _ADDRESS,
                                                 constant) for value, file in found)

        def variable_of(where: Here):
            def variable(name: str) -> bool:
                if name in CLIENT:
                    return name not in self.settled.superglobals_written()
                if name in where.public:
                    return True
                if where.scope is not where.file.top and any(p.name == name for p in where.scope.params):
                    return False
                key = (where.file.rel, where.scope.node.start_byte, name)
                if key in asked:
                    return True     # `$a = $a . 'x'`: the other assignments decide
                asked.add(key)
                if len(asked) > 40:
                    return False
                values, known, _ = self.settled.lookup(where.file, where.scope, where.page, name)
                if not known or not values:
                    return False
                for value, file in values:
                    scope = None if value is None else self.project.scope_at(file, value)
                    at = where if scope is where.scope else Here(file, scope or file.top, where.page)
                    if value is None or not self._walk(at, value, variable_of(at), _ADDRESS, constant):
                        return False
                return True
            return variable

        return node is not None and self._walk(here, node, variable_of(here), _ADDRESS, constant)

    def own(self, here: Here, node: Node | None, sent) -> bool:
        """Whether nothing in a value can be what the client sent: every variable in it is one whose settings are all
        seen. `sent`: the ClientValues of the project."""
        if node is None or sent.by_client(here.file, here.scope, node):
            return False
        tree = here.file.tree
        for part, _ in _preorder(node):
            if part.type != "variable_name":
                continue
            name = node_text(tree, part)[1:]
            if name in ("_SESSION", "_ENV", "_SERVER", "this") or name in here.own:
                continue
            if here.scope is not here.file.top and any(p.name == name for p in here.scope.params):
                return False
            if not self.settled.lookup(here.file, here.scope, here.page, name)[1]:
                return False
        return True

    def _walk(self, here: Here, node: Node, variable, calls, constant) -> bool:
        """`constant`: None where only the constants of PHP's words are allowed, else whether a named one is."""
        tree = here.file.tree
        todo, seen = [node], 0
        while todo:
            part = todo.pop()
            seen += 1
            if seen > _NODES:
                return False
            if not part.is_named or self._error(here, part):
                continue
            kind = part.type
            if kind == "variable_name":
                if not variable(node_text(tree, part)[1:]):
                    return False
            elif kind == "subscript_expression" and constant is not None and part.named_children:
                base = part.named_children[0]
                if node_text(tree, base) == "$_SERVER":
                    key = _literal(tree, part.named_children[-1])
                    if key is None or not (key in SERVER_SHOWN or key.startswith("HTTP_")) \
                            or "_SERVER" in self.settled.superglobals_written():
                        return False
                elif node_text(tree, base)[1:] in CLIENT:
                    todo += part.named_children
                else:
                    return False    # one element of the program's own: which one may be a secret is not followed
            elif kind == "function_call_expression":
                name = _function(tree, part)
                if name in ("exit", "die") or name in calls:
                    todo += part.child_by_field_name("arguments").named_children
                else:
                    return False
            elif kind in _NAMES:
                text = node_text(tree, part)
                if text.lower() in ("true", "false", "null", "php_eol", "exit", "die"):
                    continue
                if constant is None or not constant(here, text):
                    return False
            elif kind == "class_constant_access_expression" and constant is not None:
                if not constant(here, node_text(tree, part)):
                    return False
            elif kind in _PLAIN:
                todo += part.named_children
            else:
                return False
        return True
