"""What a piece of code before a login check may send: whether an output holds only constants, and whether a header
holds only what the client may see (design: "Login", plain pages: the check comes before anything is printed)."""
from __future__ import annotations

from tree_sitter import Node

from checks.php.parse import _preorder, node_text
from checks.php.project import Func, PhpFile, Project

# why the database failed, which every page says
_ERRORS = frozenset({"mysqli_error", "mysqli_connect_error", "mysqli_errno", "mysqli_connect_errno", "mysql_error",
                     "mysql_errno", "pg_last_error", "sqlite_last_error", "sqlite_error_string",
                     "json_last_error_msg"})
_ERROR_MEMBERS = frozenset({"connect_error", "connect_errno", "error", "errno", "getmessage", "getcode"})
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
_SHOWN = frozenset({"_SERVER", "_GET", "_POST", "_REQUEST", "_COOKIE"})     # what the client sent
_NODES = 3000           # a longer expression is not looked through


def _function(tree, node: Node) -> str:
    function = node.child_by_field_name("function")
    if function is None or function.type not in _NAMES:
        return ""
    return node_text(tree, function).rpartition("\\")[2].lower()


def _error(tree, node: Node) -> bool:
    """`mysqli_error($c)`, `$e->getMessage()`, `$db->connect_error`."""
    if node.type == "function_call_expression":
        return _function(tree, node) in _ERRORS
    if not node.type.startswith(("member_", "nullsafe_member_")):
        return False
    name = node.child_by_field_name("name")
    holder = node.child_by_field_name("object")
    while holder is not None and holder.type == "member_access_expression":
        holder = holder.child_by_field_name("object")
    return name is not None and node_text(tree, name).lower() in _ERROR_MEMBERS \
        and holder is not None and holder.type == "variable_name"


def database_error(tree, node: Node) -> bool:
    """Whether what an exit says is why the database failed."""
    return any(_error(tree, part) for part, _ in _preorder(node))


def _only(tree, node: Node, variable, calls, constants: bool) -> bool:
    todo, seen = [node], 0
    while todo:
        part = todo.pop()
        seen += 1
        if seen > _NODES:
            return False
        if not part.is_named or _error(tree, part):
            continue
        kind = part.type
        if kind == "variable_name":
            if not variable(node_text(tree, part)[1:]):
                return False
        elif kind == "function_call_expression":
            name = _function(tree, part)
            if name in ("exit", "die") or name in calls:
                todo += part.child_by_field_name("arguments").named_children
            else:
                return False
        elif kind in _NAMES:
            if not constants and node_text(tree, part).lower() not in ("true", "false", "null", "php_eol", "exit",
                                                                      "die"):
                return False
        elif kind == "class_constant_access_expression" and constants:
            continue
        elif kind == "subscript_expression" and constants:
            todo += part.named_children
        elif kind in _PLAIN:
            todo += part.named_children
        else:
            return False
    return True


def says_only(tree, node: Node, literal: frozenset) -> bool:
    """Whether an output, or an argument of one, is of nothing but constants and why the database failed. `literal`:
    the variables that hold a constant."""
    return node is not None and _only(tree, node, literal.__contains__, _WORDS, False)


def public(project: Project, file: PhpFile, scope: Func, node: Node, shown: frozenset) -> bool:
    """Whether a value holds only constants and what the client sent: nothing that a header must not carry before the
    login check. `shown`: the parameters that are known to be so."""
    tree = file.tree
    body = tree.root if scope is file.top else scope.node.child_by_field_name("body")
    assigned: dict | None = None
    asked: set = set()

    def variable(name: str) -> bool:
        nonlocal assigned
        if name in _SHOWN or name in shown:
            return True
        if assigned is None:
            assigned = {}
            for part, _ in _preorder(body):
                if part.type in ("assignment_expression", "augmented_assignment_expression"):
                    left = part.child_by_field_name("left")
                    if left is not None and left.type == "variable_name":
                        assigned.setdefault(node_text(tree, left)[1:], []).append(part.child_by_field_name("right"))
        if name in asked:
            return True     # `$a = $a . 'x'`: the other assignments decide
        values = assigned.get(name)
        if not values or len(asked) > 20:
            return False
        asked.add(name)
        return all(v is not None and _only(tree, v, variable, _ADDRESS, True) for v in values)

    return node is not None and _only(tree, node, variable, _ADDRESS, True)
