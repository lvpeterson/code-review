"""The login of plain PHP pages (design: "Login", plain pages; "When an open route becomes a finding"), their routes,
AUTH-001 and PHP-AUTHZ-004.

Two questions for each page. `_Proof` walks what runs, in order, until the first thing that is no preparation: it
alone can find a proof. `_Reach` looks at everything the page can run, in any branch, for something that may be a
check: without a proof, a page is "unprotected" only when there is none.
"""
from __future__ import annotations

import os
import re
from collections import Counter

from tree_sitter import Node

from checks.php.files import read
from checks.php.login import EFFECT, PROOF, UNKNOWN, Login, Step, judge
from checks.php.pages import Page, framework_files, pages
from checks.php.parse import _preorder, node_text
from checks.php.project import (_CALLS, _CLASSES, _INCLUDES, Budget, Func, PhpFile, Project, _arguments, _bare,
                                _literal, _value)
from checks.php.says import database_error, public, says_only
from checks.php.session_writes import SessionWrites
from core.models import Finding, Route

SCAN_SECONDS = 120.0
_STEPS = 20_000         # statements and calls of one page
_NODES = 400_000        # of all that one page can run
_DEPTH = 12             # includes and calls inside each other
_PLACES = 20
_AROUND = 60            # how far out from a node is looked; further is taken to be a check
_CHECKS = 50            # PHP-AUTHZ-004 of one file
_EXTENSION = re.compile(r"\.([A-Za-z0-9_]{1,12})$")
_PHP_EXTENSIONS = frozenset({"php", "php3", "php4", "php5", "php6", "php7", "php8", "phtml", "inc", "module",
                             "install", "theme", "profile", "engine"})
_NAMES = frozenset({"name", "qualified_name", "relative_name"})
_SKIPPED = frozenset({"function_definition", "namespace_use_declaration", "const_declaration", "comment", "php_tag",
                      "empty_statement", "anonymous_function", "arrow_function", *_CLASSES} - {"anonymous_class"})
_BLOCKS = frozenset({"compound_statement", "colon_block"})
_EXITS = frozenset({"exit", "die"})
_BLANK = "﻿ \t\r\n"

# PHP's own functions that print nothing, keep nothing and read nothing a client must not: preparation before a check
_HARMLESS = frozenset("""
    abs addslashes array_combine array_flip array_key_exists array_keys array_merge array_slice array_values
    base64_decode base64_encode basename boolval call_user_func_exists ceil checkdate class_alias class_exists
    constant count ctype_alnum ctype_alpha ctype_digit date date_default_timezone_set define defined dirname
    error_reporting explode extension_loaded file_exists floatval floor function_exists get_include_path getcwd
    getenv gettype header header_remove headers_sent hash hash_equals hash_hmac headers_list htmlentities
    htmlspecialchars http_build_query http_response_code implode in_array ini_get ini_set intval is_array is_bool
    is_callable is_dir is_file is_int is_null is_numeric is_object is_readable is_string is_writable json_decode
    json_encode lcfirst ltrim max mb_internal_encoding mb_regex_encoding mb_strlen mb_strtolower mb_strtoupper
    mb_substr md5 method_exists microtime min mktime mysql_connect mysql_error mysql_pconnect mysql_select_db
    mysql_set_charset mysqli_connect mysqli_connect_errno mysqli_connect_error mysqli_error mysqli_init
    mysqli_report mysqli_select_db mysqli_set_charset number_format ob_start parse_ini_file parse_url
    password_verify password_hash pathinfo pg_connect php_sapi_name phpversion property_exists putenv rawurlencode
    realpath round rtrim session_cache_limiter session_destroy session_id session_name session_regenerate_id
    session_set_cookie_params session_start session_status session_unset session_write_close set_error_handler
    set_include_path set_time_limit setcookie setlocale sha1 spl_autoload_register sprintf str_pad str_repeat
    str_replace str_split strcasecmp strcmp strip_tags stripos stripslashes strlen strpos strrchr strrpos strstr
    strtolower strtotime strtoupper strval substr time trim ucfirst ucwords uniqid urlencode version_compare
    func_get_args gettimeofday bin2hex random_bytes random_int openssl_random_pseudo_bytes""".split())
# classes of PHP whose construction only prepares, and methods that only prepare
_HARMLESS_CLASSES = frozenset({"pdo", "mysqli", "sqlite3", "datetime", "datetimeimmutable", "datetimezone",
                               "stdclass", "arrayobject", "exception", "runtimeexception", "errorexception",
                              "invalidargumentexception", "logicexception"})
_HARMLESS_METHODS = frozenset({"set_charset", "setattribute", "getmessage", "getcode", "setfetchmode", "options",
                               "real_escape_string", "format", "settimezone", "set_opt", "ssl_set"})
# methods that read or change data: on an object that is not known they are taken to be a database's, when the
# project has no method of the name
_DATA_METHODS = frozenset({"query", "prepare", "execute", "exec", "fetch", "fetch_assoc", "fetch_array", "fetch_row",
                           "fetch_object", "fetchall", "fetchcolumn", "fetchobject", "bind_param", "bindparam",
                           "bindvalue", "get_result", "store_result", "bind_result", "num_rows", "rowcount", "close",
                           "multi_query", "real_query", "querysingle", "lastinsertid", "begintransaction",
                           "commit", "rollback"})
_SQL_CHANGE = re.compile(r"\b(?:insert\s+(?:ignore\s+)?into|update\s+[`\w.]+\s+set|delete\s+from|replace\s+into"
                         r"|truncate\s+|drop\s+table|alter\s+table)", re.I)
_SQL_RECORD = re.compile(r"\bselect\b.+\bwhere\b", re.I | re.S)
_FILE_CHANGE = frozenset({"file_put_contents", "fopen", "fwrite", "fputs", "unlink", "rmdir", "mkdir", "rename",
                          "copy", "move_uploaded_file", "touch", "chmod", "ftruncate", "fputcsv", "mail",
                          "mb_send_mail"})
_FILE_READ = frozenset({"file_get_contents", "readfile", "file", "fpassthru", "opendir", "scandir", "glob"})
_CHANGE_METHODS = frozenset({"save", "delete", "destroy", "insert", "update", "create", "remove"})
_CLIENT = re.compile(r"\$(?:_GET|_POST|_REQUEST|_COOKIE|_FILES|HTTP_(?:GET|POST)_VARS)\b")
_AUTH_SERVER = re.compile(r"PHP_AUTH|REMOTE_USER|AUTHORIZATION|AUTH_TYPE")
_DENIED = re.compile(r"WWW-Authenticate|\b40[13]\b", re.I)
_JSON_TYPE = re.compile(r"content-type\s*:\s*application/json", re.I)
_SERVER_LOGIN = re.compile(r"^\s*(?:AuthType|Require\s+(?:valid-user|user|group))", re.I | re.M)
# a line that is no comment and sets it; the value may be empty
_PREPEND = re.compile(r"^(?![ \t]*[;#])[^\n]*?\bauto_prepend_file\b[ \t]*=?[ \t]*[\"']?([^\"'\s;]*)", re.I | re.M)
# PHP runs what is given to these later, or at once: it is read as if it were called here
_TAKERS = frozenset({"ob_start", "set_error_handler", "register_shutdown_function", "spl_autoload_register"})
_HEADERS = frozenset({"header", "setcookie", "setrawcookie"})
_TESTS = frozenset({"&&", "||", "and", "or", "xor", "==", "===", "!=", "!==", "<>", "<", ">", "<=", ">=", "<=>",
                    "??"})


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


def _last(node: Node | None) -> Node | None:
    """The statement a branch ends with."""
    while node is not None and node.type in _BLOCKS:
        inside = _children(node)
        node = inside[-1] if inside else None
    return node


def _session_keys(tree, condition: Node | None) -> list | None:
    """The keys of `!isset($_SESSION[key], ...)` or `empty($_SESSION[key])`, the only two tests that prove a login."""
    condition = _bare(condition)
    if condition is None:
        return None
    negated = condition.type == "unary_op_expression" and condition.children[0].type == "!"
    if negated:
        condition = _bare(condition.named_children[-1])
    if _named_call(tree, condition) != ("isset" if negated else "empty"):
        return None
    keys = []
    for argument in _arguments(condition):
        value = _bare(_value(argument)) if argument.type == "argument" else None
        if value is None or value.type != "subscript_expression" or len(_children(value)) != 2:
            return None
        array, key = _children(value)
        text = _literal(tree, key)
        if array.type != "variable_name" or node_text(tree, array) != "$_SESSION" or text is None:
            return None
        keys.append(text)
    return keys or None


def _compares_secret(tree, node: Node) -> bool:
    """`password_verify`, `hash_equals`, or a comparison with a value of the environment."""
    for part, _ in _preorder(node):
        if _named_call(tree, part) in ("password_verify", "hash_equals"):
            return True
        if part.type == "binary_expression" and _operator(tree, part) in ("==", "===", "!=", "!=="):
            sides = [_bare(part.child_by_field_name(s)) for s in ("left", "right")]
            if any(s is not None and (_named_call(tree, s) == "getenv" or node_text(tree, s).startswith("$_ENV["))
                   for s in sides) and not any(s is not None and s.type in ("string", "encapsed_string")
                                               for s in sides):
                return True
    return False


class _Walk:
    """What the two walks share."""

    def callback(self, node: Node, file: PhpFile, scope: Func) -> tuple:
        """What is given to a function that runs it: ("project", Func), ("harmless", None) or ("unknown", why)."""
        tree = file.tree
        arguments = _arguments(node)
        value = _bare(_value(arguments[0])) if arguments and arguments[0].type == "argument" else None
        unknown = "unknown", f"what {_named_call(tree, node)}() is given to run is not known " \
                             f"({file.rel}:{node.start_point[0] + 1})"
        if not arguments or value is not None and value.type == "null":
            return "harmless", None
        if value is None:
            return unknown
        if value.type in ("anonymous_function", "arrow_function"):
            body = value.child_by_field_name("body")
            return ("project", self.project.scope_at(file, body)) if body is not None else unknown
        func = None
        if value.type == "array_creation_expression":
            parts = [_children(e)[-1] for e in _children(value) if _children(e)]
            if len(parts) != 2:
                return unknown
            holder, method = _bare(parts[0]), _literal(tree, parts[1])
            text = node_text(tree, holder)
            if text in ("$this", "__CLASS__", "self::class", "static::class"):
                cls = scope.cls
            elif holder.type == "class_constant_access_expression" and text.lower().endswith("::class"):
                cls = self.project.cls(self.project.resolve_name(text[:-7], scope, "class"))
            elif holder.type == "object_creation_expression" and _children(holder):
                cls = self.project.cls(self.project.resolve_name(node_text(tree, _children(holder)[0]), scope, "class"))
            else:
                name = _literal(tree, holder)
                cls = self.project.cls(name.lstrip("\\")) if name else None
            func = cls.methods.get(method.lower()) if cls is not None and method else None
        else:
            name = _literal(tree, value)
            if name is None:
                return unknown
            name = name.lstrip("\\").lower()
            if "::" in name:
                cls = self.project.cls(name.partition("::")[0])
                func = cls.methods.get(name.partition("::")[2]) if cls is not None else None
            else:
                func = self.project.function(name)
                if func is None and self.project.is_php_function(name) \
                        and (name in _HARMLESS or name == "ob_gzhandler"):
                    return "harmless", None
        return ("project", func) if func is not None else unknown

    def __init__(self, project: Project):
        self.project = project
        self.helpers: dict = {}

    def call(self, node: Node, file: PhpFile, scope: Func) -> tuple:
        """("project", Func), ("harmless", None), ("effect", why), ("unknown", why) or ("exit", None)."""
        tree = file.tree
        name = _named_call(tree, node)
        if name in _EXITS:
            return "exit", None
        if name in ("isset", "empty"):
            return "harmless", None
        target = self.project.resolve_call(node, scope)
        if target.kind == "project" and target.func is not None:
            return "project", target.func
        written = node.child_by_field_name("name") or node.child_by_field_name("function")
        shown = node_text(tree, written)[:60] if written is not None else "new"
        line = node.start_point[0] + 1
        unknown = "unknown", f"what {shown}() runs is not known ({file.rel}:{line})"
        effect = "effect", f"{shown}() at {file.rel}:{line}"
        if node.type == "function_call_expression":
            if target.kind != "builtin":
                return unknown
            short = target.name.rpartition("\\")[2]
            if not self.project.is_php_function(short) and short != "eval":
                return unknown      # of code that was not read
            return ("harmless", None) if short in _HARMLESS else effect
        cls = (target.cls or "").lower().lstrip("\\")
        if target.kind == "builtin":
            if node.type == "object_creation_expression":
                if cls in _HARMLESS_CLASSES or self.project.cls(cls) is not None:
                    return "harmless", None
                return unknown
            if cls in _HARMLESS_CLASSES:
                return ("harmless", None) if target.name in _HARMLESS_METHODS else effect
            return unknown
        if target.kind == "unresolved" and not target.candidates and node.type != "object_creation_expression":
            if target.name in _HARMLESS_METHODS:
                return "harmless", None
            if target.name in _DATA_METHODS:
                return effect
        return unknown

    def always_exits(self, func: Func, throws: bool = False, seen: tuple = ()) -> bool:
        """Whether a call of it never comes back; `throws`: a throw counts too."""
        body = func.node.child_by_field_name("body")
        file = self.project.files[func.file]
        if func.unread or body is None or file.tree.is_unread(body):
            return False
        if any(n.type in ("return_statement", "goto_statement", "yield_expression", "try_statement")
               for n, _ in _preorder(body)):
            return False
        last = _last(body)
        if last is None:
            return False
        if _exits(file.tree, last):
            return True
        if last.type != "expression_statement" or not _children(last):
            return False
        inner = _bare(_children(last)[0])
        if inner is None:
            return False
        if inner.type == "throw_expression":
            return throws
        if inner.type not in _CALLS or len(seen) >= _DEPTH or func in seen:
            return False
        what, value = self.call(inner, file, func)
        return what == "project" and self.always_exits(value, throws, (*seen, func))


class _At:
    """Where the proof walk is."""

    def __init__(self, file: PhpFile, scope: Func, kind: str, stack: tuple, calls: int, literal=frozenset(),
                 public=frozenset(), mode=frozenset()):
        self.file, self.scope, self.kind, self.stack, self.calls = file, scope, kind, stack, calls
        self.literal = literal      # parameters that hold a constant at this call
        self.public = public        # and those that hold nothing a client must not see
        self.mode = mode            # "denial": below a login check; "loader", "callback": given to PHP to run
        self.returned = 0           # the line of a `return` that may have ended this file or function


class _Proof(_Walk):
    """Each method returns None (it only prepares, the walk goes on) or (what, why): "proof", "effect", "unknown",
    "exit" (the request ends) or "return" (the file or function ends)."""

    def __init__(self, project: Project, writes: SessionWrites):
        super().__init__(project)
        self.writes = writes
        self.done: dict = {}        # an include or a function, walked once for all pages
        self.throws_count = not any(b"set_exception_handler" in f.tree.text.lower() for f in project.files.values())
        self.steps = 0
        self.cut = 0                # a limit was met: what was found depends on the way here

    def prepended(self, name: str, value: str) -> str | None:
        """Why the file that runs before each page may matter: None when it is read and only prepares."""
        value = value.replace("\\", "/")
        why = f"{name} runs {value[:80]} before each page"
        parts = [p for p in value.split("/") if p != "."]
        if not parts or value.startswith("/") or ":" in value or ".." in parts:
            return why
        tail = "/".join(parts)
        found = [rel for rel in self.project.files if rel == tail or rel.endswith("/" + tail)]
        if len(found) != 1:
            return why
        self.steps = 0
        file = self.project.files[found[0]]
        at = _At(file, file.top, "include", (file.rel,), 0)
        result = self.statements(_children(file.tree.root), at)
        return None if result is None or result[0] == "return" else why

    def page(self, file: PhpFile) -> tuple | None:
        self.steps = 0
        at = _At(file, file.top, "page", (file.rel,), 0)
        return self.statements(_children(file.tree.root), at)

    def statements(self, nodes: list, at: _At, leaving: bool = False):
        for node in nodes:
            found = self.statement(node, at, leaving)
            if found is not None:
                if found[0] == "proof" and at.returned:
                    return "unknown", f"{at.file.rel} may return before its login check (line {at.returned})"
                return found
        return None

    def spent(self):
        self.steps += 1
        if self.steps > _STEPS:
            self.cut += 1
            return "unknown", "more code than is followed for one page"
        return None

    def statement(self, node: Node, at: _At, leaving: bool):
        """`leaving`: the statement is in a block that ends the request."""
        kind = node.type
        tree = at.file.tree
        if kind == "php_tag" and node_text(tree, node) == "<?=":
            return "effect", f"the output at {at.file.rel}:{node.start_point[0] + 1}"
        if kind in _SKIPPED:
            return None
        found = self.spent()
        if found:
            return found
        if kind in ("text", "text_interpolation"):
            parts = [node] if kind == "text" else node.named_children
            if any(p.type == "text" and node_text(tree, p).strip(_BLANK)
                   or p.type == "php_tag" and node_text(tree, p) == "<?=" for p in parts):
                return "effect", f"the output at {at.file.rel}:{node.start_point[0] + 1}"
            return None
        if tree.is_unread(node):
            return "unknown", f"code that was not read ({at.file.rel}:{node.start_point[0] + 1})"
        if kind == "namespace_definition":
            body = node.child_by_field_name("body")
            return self.statements(_children(body), at) if body is not None else None
        if kind == "if_statement":
            return self.check(node, at)
        if kind == "return_statement":
            for part in _children(node):
                found = self.inside(part, at)
                if found:
                    return found
            return "return", ""
        if _exits(tree, node):
            return self.inside(node, at) or ("exit", "")
        if kind == "expression_statement" and _children(node):
            return self.expression(_children(node)[0], at)
        return self.inside(node, at, leaving=leaving)

    def expression(self, node: Node, at: _At):
        """A statement of its own: a call or an include here runs for certain."""
        inner = _bare(node)
        if inner is None:
            return None
        if inner.type == "assignment_expression":
            left, right = inner.child_by_field_name("left"), _bare(inner.child_by_field_name("right"))
            if left is not None and right is not None and (right.type in _INCLUDES or right.type in _CALLS):
                return self.inside(left, at) or self.expression(right, at)
        if inner.type in _INCLUDES:
            return self.inside(_children(inner)[0], at) or self.include(inner, at, True)
        if inner.type in _CALLS:
            arguments = inner.child_by_field_name("arguments") or inner
            for part in _children(inner):
                found = self.inside(part, at) if part != arguments else None
                if found:
                    return found
            found = self.inside(arguments, at) if arguments != inner else None
            if found:
                return found
            return self.invoked(inner, at, True, "denial" in at.mode)
        if inner.type == "throw_expression":
            return self.inside(inner, at) or ("exit", "")
        return self.inside(node, at)

    def check(self, node: Node, at: _At):
        tree = at.file.tree
        keys = _session_keys(tree, node.child_by_field_name("condition"))
        body = node.child_by_field_name("body")
        if keys is None or body is None or not self.leaves(body, at):
            return self.inside(node, at)
        found = self.inside(body, at, denial=True)      # what runs for someone who is not logged in
        if found:
            return "unknown", f"the login check at {at.file.rel}:{node.start_point[0] + 1} first does more: {found[1]}"
        for key in keys:
            doubt = self.writes.doubt(key)
            if doubt:
                return "unknown", doubt
        return "proof", f"session check of '{keys[0]}' at {at.file.rel}:{node.start_point[0] + 1}"

    def leaves(self, body: Node, at: _At) -> bool:
        """Whether the branch ends the request: exit, die, throw, and in the page itself return."""
        tree = at.file.tree
        for part, _ in _preorder(body):
            if part.type in ("goto_statement", "try_statement", "named_label_statement"):
                return False
            if part.type == "return_statement" and at.kind != "page":
                return False
        last = _last(body)
        if last is None:
            return False
        if _exits(tree, last):
            return True
        if last.type == "return_statement":
            return at.kind == "page"
        if last.type != "expression_statement" or not _children(last):
            return False
        inner = _bare(_children(last)[0])
        if inner is None:
            return False
        if inner.type == "throw_expression":
            return self.throws_count
        if inner.type in _CALLS:
            what, value = self.call(inner, at.file, at.scope)
            return what == "project" and self.always_exits(value)
        return False

    def inside(self, node: Node, at: _At, denial: bool = False, leaving: bool = False):
        """Anything that is not a statement of its own: None when all of it only prepares."""
        tree = at.file.tree
        denial = denial or "denial" in at.mode
        skip = caught = 0       # `caught`: where the `try` around the node ends
        ends = [leaving]        # by depth: whether the innermost block around the node ends the request
        for part, depth in _preorder(node):
            del ends[depth + 1:]
            here = ends[-1]
            if part.type in _BLOCKS:
                inner = _children(part)
                here = bool(inner) and (_exits(tree, inner[-1])
                                        or inner[-1].type == "return_statement" and at.kind == "page")
            ends.append(here)
            if part.start_byte < skip or not part.is_named:
                continue
            kind = part.type
            if kind in _SKIPPED:
                skip = part.end_byte
                continue
            found = self.spent()
            if found:
                return found
            line = part.start_point[0] + 1
            if tree.is_unread(part):
                return "unknown", f"code that was not read ({at.file.rel}:{line})"
            if kind in _INCLUDES:
                found = self.include(part, at, False, denial)
            elif kind in _CALLS:
                found = self.invoked(part, at, False, denial)
            elif kind == "return_statement" and at.kind != "page":
                at.returned = at.returned or line       # no proof after this counts; see `statements`
                found = None
            elif kind == "try_statement":
                body = part.child_by_field_name("body")
                caught = max(caught, body.end_byte) if body is not None else caught
                found = None
            elif kind == "throw_expression" and not denial and "callback" not in at.mode and part.start_byte >= caught:
                # an exception that nothing catches prints its message
                made = _children(part)[0] if _children(part) else None
                found = None
                if made is not None and made.type == "object_creation_expression" \
                        and not all(says_only(tree, a, at.literal) for a in _arguments(made)):
                    return "effect", f"the message of the exception at {at.file.rel}:{line}"
            elif kind in ("goto_statement", "named_label_statement", "yield_expression"):
                return "unknown", f"a jump or yield at {at.file.rel}:{line}"
            elif kind == "shell_command_expression":
                return "effect", f"a shell command at {at.file.rel}:{line}"
            elif kind == "php_tag" and node_text(tree, part) == "<?=" and not denial:
                return "effect", f"the output at {at.file.rel}:{line}"
            elif kind in ("echo_statement", "print_intrinsic", "exit_statement"):
                if not denial and not ((kind == "exit_statement" or here) and says_only(tree, part, at.literal)):
                    return "effect", f"the output at {at.file.rel}:{line}"
                found = None
            elif kind == "text" and not denial:
                if node_text(tree, part).strip(_BLANK):
                    return "effect", f"the output at {at.file.rel}:{line}"
                found = None
            else:
                found = None
            if found is not None and found[0] in ("effect", "unknown", "proof"):
                if found[0] == "proof":
                    return "unknown", f"a login check that does not always run ({at.file.rel}:{line})"
                return found
        return None

    def invoked(self, node: Node, at: _At, direct: bool, denial: bool):
        """What a call does, its arguments apart."""
        tree = at.file.tree
        name = _named_call(tree, node)
        line = node.start_point[0] + 1
        if name in _TAKERS:
            what, value = self.callback(node, at.file, at.scope)
            if what == "harmless":
                return None
            if what == "unknown":
                return what, value
            mode = "loader" if name == "spl_autoload_register" else "callback"
            found = self.function(value, at, False, None, mode)
            # what it throws or returns does not end the page here
            return None if found is None or found[0] == "exit" else found
        what, value = self.call(node, at.file, at.scope)
        if what == "exit":
            if not denial and not all(says_only(tree, a, at.literal) for a in _arguments(node)):
                return "effect", f"the output at {at.file.rel}:{line}"
            return "exit", ""
        if what == "project":
            return self.function(value, at, direct, node, "denial" if denial else None)
        if name in _HEADERS and not denial and what == "harmless" \
                and not all(public(self.project, at.file, at.scope, a, at.public) for a in _arguments(node)):
            return "effect", f"a header that sends a value at {at.file.rel}:{line}"
        return (what, value) if what in ("effect", "unknown") else None

    def include(self, node: Node, at: _At, direct: bool, denial: bool = False):
        line = node.start_point[0] + 1
        target = None if at.file.tree.is_unread(node) else self.project.include_target(node, at.file)
        file = self.project.files.get(target) if target is not None else None
        if file is None:
            if "loader" in at.mode and not at.file.tree.is_unread(node):
                return None     # a class loader reads the file of the class
            return "unknown", f"an include that is not one file of the project ({at.file.rel}:{line})"
        if target in at.stack or len(at.stack) >= _DEPTH:
            self.cut += 1
            if target in at.stack and "_once" in node.type:
                return None
            return "unknown", f"files that include each other, or too deep ({at.file.rel}:{line})"
        mode = at.mode | {"denial"} if denial else at.mode
        inner = _At(file, file.top, "include", (*at.stack, target), at.calls, mode=mode)
        found = self.walked((target, at.calls > 0, mode), file.tree.root, inner)
        if found is None or found[0] == "return":
            return None
        if found[0] == "proof" and (not direct or not node.type.startswith("require")):
            how = "with include, which goes on when the file cannot be read" if direct else "not for certain"
            return "unknown", f"the file with the login check is read {how} ({at.file.rel}:{line})"
        return found

    def bound(self, func: Func, call: Node | None, at: _At) -> tuple:
        """(the parameters that hold a constant, those that hold nothing secret) at this call."""
        arguments = _arguments(call) if call is not None else None
        if arguments is None or any(a.type != "argument" or a.child_by_field_name("name") is not None
                                    for a in arguments):
            return frozenset(), frozenset()
        body = func.node.child_by_field_name("body")
        file = self.project.files[func.file]
        written = {node_text(file.tree, left)[1:] for n, _ in _preorder(body)
                   if n.type in ("assignment_expression", "augmented_assignment_expression")
                   for left in [n.child_by_field_name("left")] if left is not None and left.type == "variable_name"}
        constant, shown = set(), set()
        for i, param in enumerate(func.params):
            if param.name in written or param.by_ref or param.variadic:
                continue
            if i < len(arguments):
                value = _value(arguments[i])
                if says_only(at.file.tree, value, at.literal):
                    constant.add(param.name)
                if public(self.project, at.file, at.scope, value, at.public):
                    shown.add(param.name)
            elif param.default is None or says_only(file.tree, param.default, frozenset()):
                constant.add(param.name)
                shown.add(param.name)
        return frozenset(constant), frozenset(shown)

    def function(self, func: Func, at: _At, direct: bool, call: Node | None = None, mode: str | None = None):
        file = self.project.files[func.file]
        body = func.node.child_by_field_name("body")
        if func.unread or body is None or file.tree.is_unread(body):
            return "unknown", f"{func.qualname}() was not read"
        mark = func.qualname + "()"
        if any(n.type == "yield_expression" and self.project.scope_at(file, n) is func for n, _ in _preorder(body)):
            return "unknown", f"{mark} is a generator, which a call does not run"
        if mark in at.stack or len(at.stack) >= _DEPTH:
            self.cut += 1
            return "unknown", f"calls that are too deep or call each other ({mark})"
        literal, shown = self.bound(func, call, at)
        modes = at.mode | {mode} if mode else at.mode
        inner = _At(file, func, "function", (*at.stack, mark), at.calls + 1, literal, shown, modes)
        if body.type not in _BLOCKS:        # an arrow function: one expression
            found = self.inside(body, inner)
        else:
            found = self.walked((func, at.calls > 0, literal, shown, modes), body, inner)
        if found is None or found[0] == "return":
            return None
        if found[0] == "proof" and (not direct or at.calls):
            return "unknown", f"a login check in {mark}, which is not itself called at the top"
        return found

    def walked(self, key: tuple, node: Node, at: _At):
        if key in self.done:
            return self.done[key]
        cut = self.cut
        nodes = _children(node)
        found = self.statements(nodes, at, node.type in _BLOCKS and bool(nodes) and _exits(at.file.tree, nodes[-1]))
        if cut == self.cut:
            self.done[key] = found
        return found


class _Unit:
    """What the code of one file outside its functions, or of one function, holds."""

    def __init__(self):
        self.doubts: list[str] = []
        self.next: list = []        # files and functions it runs
        self.changes = self.by_id = self.json = self.html = self.unread = False
        self.nodes = 0


class _Reach(_Walk):
    def __init__(self, project: Project):
        super().__init__(project)
        self.units: dict = {}
        self.conditions: dict = {}      # an `if` -> whether what it asks may be a check

    def unit(self, key) -> _Unit:
        """`key`: the name of a file, or a Func."""
        if key not in self.units:
            self.units[key] = self.look(key)
        return self.units[key]

    def reach(self, rel: str) -> tuple[list[_Unit], list, bool]:
        """(the units a page can run, their keys, whether that is all of them)."""
        keys, seen, units, nodes = [rel], {rel}, [], 0
        for key in keys:
            unit = self.unit(key)
            units.append(unit)
            nodes += unit.nodes
            if nodes > _NODES:
                return units, keys, False
            for found in unit.next:
                if found not in seen:
                    seen.add(found)
                    keys.append(found)
        return units, keys, True

    def look(self, key) -> _Unit:
        out = _Unit()
        if isinstance(key, str):
            file, scope, root = self.project.files[key], self.project.files[key].top, None
            root = file.tree.root
            out.unread = any(span.owner is None for span in file.tree.unread)
        else:
            file, scope, root = self.project.files[key.file], key, key.node.child_by_field_name("body")
            out.unread = key.unread
        if root is None:
            return out
        tree = file.tree
        text = tree.text[root.start_byte:root.end_byte].decode("utf-8", errors="replace")
        client = _CLIENT.search(text) is not None
        redirect_only = self.redirects_without_exit(file, root)
        skip = 0
        path: list = []     # the node and all around it; asking the tree for a parent is slow in wide code
        for node, depth in _preorder(root):
            del path[depth:]
            path.append(node)
            if node.start_byte < skip or not node.is_named:
                continue
            kind = node.type
            if kind in _SKIPPED and kind not in ("anonymous_function", "arrow_function"):
                skip = node.end_byte
                continue
            out.nodes += 1
            line = node.start_point[0] + 1
            where = f"{file.rel}:{line}"
            if tree.is_unread(node):
                out.doubts.append(f"code that was not read ({where})")
                out.unread = True
                skip = node.end_byte
                continue
            if kind in _INCLUDES:
                target = self.project.include_target(node, file)
                if target in self.project.files:
                    out.next.append(target)
                else:
                    out.doubts.append(f"an include that is not one file of the project ({where})")
            elif kind in _CALLS:
                self.called(node, file, scope, client, out)
            elif kind == "if_statement" and self.asks_secret(file, scope, node):
                out.doubts.append(f"a password or a secret decides what runs ({where})")
            elif kind == "variable_name":
                name = node_text(tree, node)[1:]
                if name in ("_SESSION", "_COOKIE", "_SERVER", "HTTP_SESSION_VARS", "HTTP_COOKIE_VARS"):
                    why = self.tested(tree, path, name, redirect_only)
                    if why:
                        out.doubts.append(f"{why} ({where})")
            if kind in _CALLS and self.stops(node, file, scope) and self.gated(file, path):
                out.doubts.append(f"the code stops on a condition that may be a check ({where})")
            elif kind == "exit_statement" or kind == "throw_expression" \
                    or kind == "name" and node_text(tree, node).lower() in _EXITS \
                    and depth and path[-2].type == "expression_statement" \
                    or kind == "return_statement" and isinstance(key, str):
                if self.gated(file, path):
                    out.doubts.append(f"the code stops on a condition that may be a check ({where})")
            elif kind in ("string_content", "text"):
                value = node_text(tree, node)
                if _SQL_CHANGE.search(value):
                    out.changes = True
                if client and _SQL_RECORD.search(value):
                    out.by_id = True
                if kind == "text" and value.strip(_BLANK):
                    out.html = True
                elif "<" in value:
                    out.html = True
                if _JSON_TYPE.search(value):
                    out.json = True
        return out

    def asks_secret(self, file: PhpFile, scope: Func, statement: Node) -> bool:
        """Whether an `if` lets its branch run for who knows a password or a secret, which may be a check. A branch
        that writes the session is a login itself, not a page behind one."""
        body = statement.child_by_field_name("body")
        if body is None or any(n.type == "assignment_expression" and n.child_by_field_name("left") is not None
                               and node_text(file.tree, n.child_by_field_name("left")).startswith("$_SESSION")
                               for n, _ in _preorder(body)):
            return False
        condition = statement.child_by_field_name("condition")
        if condition is None or condition.end_byte - condition.start_byte > 2000:
            return False
        if _compares_secret(file.tree, condition):
            return True
        for node, _ in _preorder(condition):
            if node.type not in _CALLS:
                continue
            what, func = self.call(node, file, scope)
            if what != "project":
                continue
            inner = self.project.files[func.file]
            found = func.node.child_by_field_name("body")
            if found is not None and any(n.type == "return_statement" and _compares_secret(inner.tree, n)
                                         for n, _ in _preorder(found)):
                return True
        return False

    def stops(self, node: Node, file: PhpFile, scope: Func) -> bool:
        """Whether a call ends the request: exit or die with a text that does not only tell why the database failed, or
        a function of the project that never comes back."""
        what, value = self.call(node, file, scope)
        if what == "exit":
            return not database_error(file.tree, node)
        return what == "project" and self.always_exits(value, throws=True)

    def called(self, node: Node, file: PhpFile, scope: Func, client: bool, out: _Unit) -> None:
        tree = file.tree
        name = _named_call(tree, node)
        written = node.child_by_field_name("name")
        method = node_text(tree, written).lower() if written is not None else ""
        if name in _FILE_CHANGE or name in _FILE_READ and client or method in _CHANGE_METHODS:
            out.changes = True
        if name in ("header", "http_response_code"):
            arguments = _arguments(node)
            if arguments and _DENIED.search(node_text(tree, arguments[0])[:200]):
                out.doubts.append(f"an answer that refuses access ({file.rel}:{node.start_point[0] + 1})")
        if name in _TAKERS:
            what, value = self.callback(node, file, scope)
        else:
            what, value = self.call(node, file, scope)
        if what == "project":
            out.next.append(value)
        elif what == "unknown":
            out.doubts.append(value)
            out.next += self.project.resolve_call(node, scope).candidates

    def tested(self, tree, path: list, name: str, redirect_only: list) -> str | None:
        """Why this read of the session, a cookie or the server may be part of a check."""
        node, at = path[-1], len(path) - 1
        current = node
        while at and path[at - 1].type == "subscript_expression" and path[at - 1].named_children[0] == current:
            current, at = path[at - 1], at - 1
        if name == "_SERVER":
            index = _children(current)[-1] if current != node else None
            key = node_text(tree, index) if index is not None else ""
            if _AUTH_SERVER.search(key):
                return "the login of the web server is read"
            if "REMOTE_ADDR" not in key:
                return None
        if any(start <= node.start_byte < end for start, end in redirect_only):
            return None
        for out in range(at, 0, -1):
            parent = path[out - 1]
            kind = parent.type
            if at - out > _AROUND:
                return f"${name} is read deep inside an expression"
            if kind in ("echo_statement", "expression_statement", "encapsed_string", "heredoc_body"):
                return None
            found = kind in ("return_statement", "conditional_expression", "match_expression",
                             "match_conditional_expression", "switch_statement", "case_statement") \
                or kind in ("if_statement", "else_if_clause", "while_statement") \
                and parent.child_by_field_name("condition") == current \
                or kind == "unary_op_expression" and parent.children[0].type == "!" \
                or kind == "binary_expression" and _operator(tree, parent) in _TESTS \
                or kind == "assignment_expression" and parent.child_by_field_name("right") == current \
                or _named_call(tree, parent) in ("isset", "empty", "array_key_exists", "in_array", "hash_equals")
            if found:
                return f"${name} is tested or kept, and that is none of the proofs"
            current = parent
        return None

    def gated(self, file: PhpFile, path: list) -> bool:
        """Whether this stops the code only on some condition that is more than what the request looks like."""
        current = path[-1]
        for at in range(len(path) - 1, 0, -1):
            parent = path[at - 1]
            if len(path) - at > _AROUND:
                return True
            kind = parent.type
            if kind == "catch_clause":
                return False
            if kind in ("if_statement", "else_if_clause", "else_clause"):
                if kind == "if_statement":
                    if current != parent.child_by_field_name("condition") and self.picky(file, parent):
                        return True
                elif self.picky(file, path[at - 2]):
                    return True
            elif kind == "binary_expression" and _operator(file.tree, parent) in ("&&", "||", "and", "or", "??"):
                left = parent.child_by_field_name("left")
                if current != left and not self.built_in(file, left):
                    return True
            elif kind in ("conditional_expression", "switch_statement", "match_expression", "while_statement",
                          "for_statement", "foreach_statement"):
                return True
            current = parent
        return False

    def picky(self, file: PhpFile, statement: Node) -> bool:
        """Whether a condition of an `if` or one of its `elseif` is more than what the request looks like."""
        key = (file.rel, statement.start_byte, statement.end_byte)
        if key not in self.conditions:
            alternatives = statement.children_by_field_name("alternative")
            found = [statement, *(c for c in alternatives if c.type == "else_if_clause")]
            self.conditions[key] = any(not self.shape(file, c.child_by_field_name("condition"), not alternatives)
                                       for c in found)
        return self.conditions[key]

    def built_in(self, file: PhpFile, node: Node) -> bool:
        """`mysqli_query(...) or die()`: what decides is only what PHP itself returns."""
        node = _bare(node)
        while node is not None and node.type == "assignment_expression":
            node = _bare(node.child_by_field_name("right"))
        name = _named_call(file.tree, node)
        return bool(name) and self.project.is_php_function(name)

    def shape(self, file: PhpFile, node: Node, only_if: bool) -> bool:
        """Whether a condition only asks what kind of request this is, or whether the database answered."""
        tree = file.tree
        node = _bare(node)
        if node is None or node.end_byte - node.start_byte > 1000:     # a longer one is taken to be a check
            return False
        if node.type == "unary_op_expression" and node.children[0].type == "!":
            return self.shape(file, node.named_children[-1], only_if)
        name = _named_call(tree, node)
        if name in ("isset", "empty"):
            roots = [node_text(tree, a).split("[")[0].strip() for a in _arguments(node)]
            return all(r in ("$_GET", "$_POST", "$_REQUEST", "$_FILES") for r in roots)
        if name in ("mysqli_connect_errno", "mysqli_connect_error", "headers_sent"):
            return True
        if node.type == "member_access_expression":
            found = node.child_by_field_name("name")
            return found is not None and node_text(tree, found) in ("connect_error", "connect_errno")
        if node.type != "binary_expression":
            return False
        operator = _operator(tree, node)
        sides = [_bare(node.child_by_field_name(s)) for s in ("left", "right")]
        if None in sides:
            return False
        if operator in ("&&", "||", "and", "or"):
            return all(self.shape(file, s, only_if) for s in sides)
        for side, other in (sides, sides[::-1]):
            text = node_text(tree, side)
            if "REQUEST_METHOD" in text and text.startswith("$_SERVER") or text == "PHP_SAPI" \
                    or _named_call(tree, side) == "php_sapi_name":
                return _literal(tree, other) is not None
            # `if ($_GET['action'] == 'delete')` picks what to do; `!=` turns people away
            if only_if and operator in ("==", "===") and text.startswith(("$_GET", "$_POST", "$_REQUEST")):
                return _literal(tree, other) is not None
        return False

    def redirects_without_exit(self, file: PhpFile, root: Node) -> list:
        """The conditions of checks that send a `Location` header and go on: they stop no one (PHP-AUTHZ-004)."""
        out = []
        for node, _ in _preorder(root):
            if node.type == "if_statement" and _ignored_redirect(self.project, file, node):
                condition = node.child_by_field_name("condition")
                out.append((condition.start_byte, condition.end_byte))
        return out


def _asks_for_login(tree, condition: Node | None) -> bool:
    """Whether a condition is true for someone without a session: `!isset`, `empty`, `!` or `!=` of `$_SESSION`."""
    node = _bare(condition)
    if node is None or node.end_byte - node.start_byte > 2000:
        return False
    session = "$_SESSION" in node_text(tree, node)
    if node.type == "unary_op_expression" and node.children[0].type == "!":
        return session
    if _named_call(tree, node) == "empty":
        return session
    if node.type != "binary_expression":
        return False
    operator = _operator(tree, node)
    sides = [node.child_by_field_name(s) for s in ("left", "right")]
    if operator in ("||", "or", "&&", "and"):
        return any(_asks_for_login(tree, s) for s in sides)
    return operator in ("!=", "!==", "<>") and session


def _ignored_redirect(project: Project, file: PhpFile, node: Node) -> bool:
    tree = file.tree
    body = node.child_by_field_name("body")
    if body is None or node.children_by_field_name("alternative") \
            or not _asks_for_login(tree, node.child_by_field_name("condition")):
        return False
    sends = False
    for part, _ in _preorder(body):
        if part.type in ("exit_statement", "throw_expression", "continue_statement", "break_statement",
                         "goto_statement") or part.type in _INCLUDES \
                or part.type == "name" and node_text(tree, part).lower() in _EXITS:
            return False
        if part.type in _CALLS:
            name = _named_call(tree, part)
            if name not in _HARMLESS:
                return False        # it may never return
            if name == "header":
                arguments = _arguments(part)
                text = node_text(tree, arguments[0])[:40].lstrip("\"' ").lower() if arguments else ""
                sends = sends or text.startswith("location")
    return sends


def _session_reads(tree, node: Node) -> set[str]:
    """The keys of `$_SESSION` that stand in a node."""
    out = set()
    for part, _ in _preorder(node):
        if part.type == "subscript_expression" and len(_children(part)) == 2:
            array, key = _children(part)
            text = _literal(tree, key)
            if text is not None and node_text(tree, array) == "$_SESSION":
                out.add(text)
    return out


def _quiet(tree, node: Node) -> bool:
    """A statement that prints nothing and does nothing."""
    if node.type in ("comment", "empty_statement", "function_definition", *_CLASSES):
        return True
    if node.type != "expression_statement":
        return False
    return all(part.type not in _INCLUDES and part.type not in ("print_intrinsic", "throw_expression")
               and (part.type not in _CALLS or _named_call(tree, part) in _HARMLESS)
               for part, _ in _preorder(node))


class _Follows:
    """Whether anything is printed or done after a statement, in its file or function and then in what runs it."""

    def __init__(self, project: Project):
        self.project = project
        self.included: dict = {}        # file -> [(file, include)]
        self.calls: dict = {}           # function name -> [(file, call)]
        for file in project.files.values():
            for node, _ in _preorder(file.tree.root):
                if node.type in _INCLUDES:
                    target = project.include_target(node, file)
                    self.included.setdefault(target, []).append((file, node))
                elif node.type == "function_call_expression" and _named_call(file.tree, node):
                    self.calls.setdefault(_named_call(file.tree, node), []).append((file, node))

    def after(self, file: PhpFile, node: Node, depth: int = 0) -> str:
        """"effect", "exit" (the request ends first) or "nothing"."""
        tree = file.tree
        current = node
        while current is not None and current.type != "program":
            sibling = current.next_named_sibling
            while sibling is not None:
                if _exits(tree, sibling):
                    return "exit"
                if not _quiet(tree, sibling):
                    return "effect"
                sibling = sibling.next_named_sibling
            current = current.parent
            if current is None or current.type in ("function_definition", "method_declaration"):
                break
        if current is not None and current.type != "program":
            name = current.child_by_field_name("name")
            sites = self.calls.get(node_text(tree, name).lower(), []) if name is not None else []
            if current.type == "method_declaration" or not sites:
                return "effect"     # who calls it is not followed
        else:
            sites = self.included.get(file.rel, [])
            if not sites:
                return "nothing"
        if depth >= 3:
            return "effect"
        found = [self.after(other, site, depth + 1) for other, site in sites[:20]]
        return "effect" if "effect" in found else "exit" if "exit" in found else "nothing"


def _ignored_checks(project: Project) -> list[Finding]:
    found = []
    for rel, file in sorted(project.files.items()):
        if b"_SESSION" in file.tree.text and b"location" in file.tree.text.lower():
            found += [(rel, file, n) for n, _ in _preorder(file.tree.root) if n.type == "if_statement"
                      and not file.tree.is_unread(n) and _ignored_redirect(project, file, n)]
    if not found:
        return []
    follows, writes = _Follows(project), SessionWrites(project)
    verified = {w.key for w in writes.writes if w.verified}
    out = []
    per_file: Counter = Counter()
    for rel, file, node in found:
        per_file[rel] += 1
        if per_file[rel] > _CHECKS:
            continue
        tree = file.tree
        keys = _session_reads(tree, node.child_by_field_name("condition"))
        body = node.child_by_field_name("body")
        written, assigned, returns = set(), set(), False
        for part, _ in _preorder(body):
            if part.type in ("assignment_expression", "augmented_assignment_expression"):
                left = part.child_by_field_name("left")
                written |= _session_reads(tree, left)
                if left is not None and left.type == "variable_name":
                    assigned.add(node_text(tree, left))
            returns = returns or part.type == "return_statement"
        if keys & written:
            continue        # it sets what it asks for, such as a default language
        then = follows.after(file, node)
        if then == "exit" or then == "nothing" and not returns:
            continue
        guarded = False     # what comes after asks for the session, or for a mark the branch left
        sibling = node.next_named_sibling
        while sibling is not None:
            guarded = guarded or any(p.type == "variable_name" and node_text(tree, p) in assigned | {"$_SESSION"}
                                     for p, _ in _preorder(sibling))
            sibling = sibling.next_named_sibling
        certain = not returns and not guarded and bool(keys & verified)
        rest = "." if certain else (". Whether this is a login check, and whether something after it stops the "
                                    "request, is not certain. Check it by hand.")
        out.append(Finding(
            check_id="PHP-AUTHZ-004", severity="high" if certain else "medium",
            title="A login check that stops no one",
            description="A redirect is sent when there is no login, but the code goes on: there is no exit or die "
                        f"after header(\"Location: ...\"), so the rest still runs for anyone{rest}",
            file=rel, line=node.start_point[0] + 1, confidence=None if certain else "REVIEW"))
    return out


def _other_includes(project: Project) -> list[str]:
    """Includes of a file whose extension is not one that is read for PHP."""
    out = []
    for rel, file in sorted(project.files.items()):
        lower = file.tree.text.lower()
        if b"include" not in lower and b"require" not in lower:
            continue
        for node, _ in _preorder(file.tree.root):
            if node.type not in _INCLUDES or project.include_target(node, file) in project.files:
                continue
            texts = [node_text(file.tree, p) for p, _ in _preorder(node) if p.type == "string_content"]
            found = _EXTENSION.search(texts[-1]) if texts else None
            if found and found.group(1).lower() not in _PHP_EXTENSIONS:
                out.append(f"{rel}:{node.start_point[0] + 1}")
    return out


def _server_files(project: Project, rel: str, cache: dict) -> tuple[str | None, list]:
    """(a login that the web server's own files ask for, [(such a file, the file they run before each page)])."""
    parts = rel.split("/")[:-1]
    login, prepended = None, []
    for depth in range(len(parts), -1, -1):
        folder = "/".join(parts[:depth])
        if folder not in cache:
            found, runs = None, []
            for name in (".htaccess", ".user.ini", "php.ini"):
                path = project.root / folder / name
                if os.path.isfile(path):
                    text = read(path)[0]
                    where = f"{folder + '/' if folder else ''}{name}"
                    if _SERVER_LOGIN.search(text):
                        found = found or f"{where} asks for a login"
                    runs += [(where, value) for value in _PREPEND.findall(text) if value.lower() not in ("", "none")]
            cache[folder] = found, runs
        login = login or cache[folder][0]
        prepended += cache[folder][1]
    return login, prepended


class _Judged:
    def __init__(self, page: Page, login: Login, units: list, keys: list):
        self.page, self.login = page, login
        self.included = [k for k in keys if isinstance(k, str) and k != page.file]
        self.changes = any(u.changes for u in units)
        self.by_id = any(u.by_id for u in units)
        self.json = any(u.json for u in units)
        self.html = any(u.html for u in units)
        self.functions = [k for k in keys if not isinstance(k, str)]


def judged(project: Project) -> list[_Judged]:
    found = pages(project)
    if not found:
        return []
    proof, reach = _Proof(project, SessionWrites(project)), _Reach(project)
    budget, guards, out = Budget(SCAN_SECONDS), {}, []
    for page in found:
        if budget.spent():
            out.append(_Judged(page, Login("unknown", "the time for the scan was spent"), [], []))
            continue
        file = project.files[page.file]
        result = proof.page(file)
        units, keys, complete = reach.reach(page.file)
        complete = complete and not any(u.unread for u in units)
        steps = []
        login, prepended = _server_files(project, page.file, guards)
        if result is not None and result[0] == "proof":
            before = [why for why in (proof.prepended(*p) for p in prepended[:3]) if why]
            steps = [Step(UNKNOWN, why) for why in before] + [Step(PROOF, result[1])]
            complete = not units[0].unread
        else:
            if result is not None and result[0] == "unknown":
                steps.append(Step(UNKNOWN, result[1]))
            elif result is not None and result[0] == "effect":
                steps.append(Step(EFFECT, result[1]))
            steps += [Step(UNKNOWN, why) for u in units for why in u.doubts][:3]
            if login:
                steps.append(Step(UNKNOWN, login))
            steps += [Step(UNKNOWN, f"{where} runs code before each page") for where, _ in prepended[:1]]
        out.append(_Judged(page, judge(steps, complete), units, keys))
    return out


def routes(found: list[_Judged]) -> list[Route]:
    out = []
    for item in found:
        page, login = item.page, item.login
        meta = {"auth": {"state": login.state, "source": login.why if login.state == "protected" else "none",
                         "reasons": [login.why], "notes": []},
                "auth_state": login.state}
        if login.state == "protected":
            meta["auth_source"] = login.why
        elif login.state == "unknown":
            meta["auth_unresolved"] = login.why
        if item.json or item.html:
            meta["api_surface"] = item.json
        out.append(Route(path=page.path, methods=list(page.methods), handler_name=page.file.rpartition("/")[2],
                         file=page.file, line=1,
                         auth_decorators=["session check"] if login.state == "protected" else [], meta=meta))
    return out


def findings(project: Project, found: list[_Judged], made: list[Route], others: list[Finding]) -> tuple[list, list]:
    """(AUTH-001 and PHP-AUTHZ-004, notes). `others` are the findings of the other rules."""
    out = []
    lines: dict[str, list] = {}
    for f in others:
        lines.setdefault(f.file, []).append(f.line)
    states, quiet, why = Counter(), 0, Counter()
    outside: dict[str, bool] = {}       # a file -> whether a finding of it is outside its functions

    def at_top(rel: str) -> bool:
        if rel not in outside:
            spans = [(f.node.start_point[0] + 1, f.node.end_point[0] + 1) for f in project.files[rel].funcs[1:]]
            outside[rel] = any(not any(a <= line <= b for a, b in spans) for line in lines.get(rel, ()))
        return outside[rel]

    for item, route in zip(found, made):
        state = item.login.state
        states[state] += 1
        reached = item.page.file in lines or any(at_top(rel) for rel in item.included if rel in lines) or any(
            func.node.start_point[0] < line <= func.node.end_point[0] + 1
            for func in item.functions for line in lines.get(func.file, ()))
        if state == "unknown":
            why[re.sub(r" ?\([^()]*:\d+\)| at \S+:\d+", "", item.login.why.split("; ")[0])] += 1
            title = "Whether this page needs a login could not be determined"
            text = f"{route.path}: whether a login is required is not known: {item.login.why}. Check it by hand."
        elif state == "unprotected" and (item.changes or item.by_id or reached):
            does = "changes data or touches files" if item.changes else \
                "loads a record that the client chooses" if item.by_id else "has another finding"
            title = "Page without a login check"
            text = (f"{route.path} {does}, and no login check was found on the way to it. Confirm that anyone may "
                    "do this.")
        else:
            quiet += state == "unprotected"
            continue
        out.append(Finding(check_id="AUTH-001", severity="medium" if item.changes else "low", title=title,
                           description=text, file=route.file, line=route.line, route=route, confidence="REVIEW"))
    notes = []
    skipped = framework_files(project)
    # also with no page at all, so that none is missing without a word; a file of an open tag says nothing
    if any(c.type != "php_tag" for f in project.files.values() for c in _children(f.tree.root)):
        reasons = "; ".join(f"{text} ({n})" for text, n in why.most_common(_PLACES))
        notes.append(f"Login of plain PHP pages ({len(found)}): {states['protected']} protected, "
                     f"{states['unprotected']} unprotected ({quiet} of them open with no finding), "
                     f"{states['unknown']} unknown{' -- ' + reasons if reasons else ''}. Protected means a login is "
                     "required, not that it is the right one. Files that only define things or are only included "
                     "are not counted as pages.")
        if found:
            notes[-1] += (" Not seen: a session key written by vendor or outside code. A session key written by an "
                          "unknown method that takes one element of the session by reference. A session key written "
                          "by PHP in an included file with another extension. What __toString, __get, __set, ArrayAccess "
                          "and iterators run.")
        if skipped:
            notes[-1] += (f" Files that boot Laravel or Symfony are not judged ({len(skipped)}): "
                          f"{', '.join(skipped[:5])}.")
        other = _other_includes(project)
        if other:
            notes[-1] += (f" Includes of files with another extension, whose PHP is not read, writes of the session "
                          f"included ({len(other)}): {', '.join(other[:5])}.")
    return out + _ignored_checks(project), notes
