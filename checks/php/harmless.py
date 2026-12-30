"""What may stand before a login check, and every place that sets a variable (design: "Login", plain pages).

The one table is below. Code before a check is harmless only when it is in it: a kind of code that is not, a call
that is not, or a value that is not known gives "unknown".
"""
from __future__ import annotations

from tree_sitter import Node

from checks.php.parse import _preorder, node_text
from checks.php.project import _INCLUDES, PhpFile, Project, _arguments, _literal

# ------------------------------------------------------------ the table

# kinds of code that do nothing by themselves; what is inside them is looked at
INERT = frozenset("""
    abstract_modifier anonymous_class anonymous_function_use_clause argument argument_placeholder arguments
    array_creation_expression array_element_initializer assignment_expression attribute attribute_group
    attribute_list augmented_assignment_expression base_clause binary_expression boolean bottom_type break_statement
    by_ref case_statement cast_expression cast_type catch_clause class_constant_access_expression
    class_interface_clause colon_block compound_statement conditional_expression const_element continue_statement
    declaration_list declare_directive declare_statement default_statement disjunctive_normal_form_type do_statement
    dynamic_variable_name else_clause else_if_clause encapsed_string enum_case enum_declaration_list
    error_suppression_expression escape_sequence expression_statement final_modifier finally_clause float
    for_statement foreach_statement formal_parameters function_static_declaration global_declaration heredoc
    heredoc_body heredoc_end heredoc_start if_statement integer intersection_type list_literal match_block
    match_condition_list match_conditional_expression match_default_expression match_expression
    member_access_expression method_declaration name named_type namespace_definition namespace_name
    namespace_use_clause namespace_use_group nowdoc nowdoc_body nowdoc_string null
    nullsafe_member_access_expression operation optional_type pair parenthesized_expression php_end_tag
    primitive_type program property_declaration property_element property_hook property_hook_list
    property_promotion_parameter qualified_name readonly_modifier reference_assignment_expression
    reference_modifier relative_name relative_scope scoped_property_access_expression sequence_expression
    simple_parameter static_modifier static_variable_declaration string string_content subscript_expression
    switch_block switch_statement type_list unary_op_expression union_type unset_statement update_expression
    use_as_clause use_declaration use_instead_of_clause use_list var_modifier variable_name variadic_parameter
    variadic_placeholder variadic_unpacking visibility_modifier while_statement""".split())
# kinds that are each decided by name: calls, includes, what prints or leaves, and definitions, which run nothing
LOOKED_AT = frozenset("""
    function_call_expression member_call_expression nullsafe_member_call_expression scoped_call_expression
    object_creation_expression include_expression include_once_expression require_expression
    require_once_expression echo_statement print_intrinsic exit_statement text text_interpolation php_tag
    return_statement try_statement throw_expression goto_statement named_label_statement yield_expression
    shell_command_expression clone_expression function_definition namespace_use_declaration const_declaration
    comment empty_statement anonymous_function arrow_function class_declaration trait_declaration enum_declaration
    interface_declaration""".split())
# PHP's functions that only compute: they may be given what the client sends. `session_id` with a client's value
# fixes the session, and a login is still required
PURE_CALLS = frozenset("""
    abs addslashes array_combine array_flip array_key_exists array_keys array_merge array_slice array_values
    base64_decode base64_encode basename bin2hex boolval ceil checkdate count ctype_alnum ctype_alpha ctype_digit
    date define defined dirname explode floatval floor func_get_args gettimeofday gettype hash hash_equals hash_hmac headers_list
    headers_sent htmlentities htmlspecialchars http_build_query http_response_code implode in_array intval is_array
    is_bool is_int is_null is_numeric is_object is_string json_decode json_encode lcfirst ltrim max mb_strlen
    mb_strtolower mb_strtoupper mb_substr md5 microtime min mktime number_format parse_url password_hash
    password_verify pathinfo php_sapi_name phpversion random_bytes random_int openssl_random_pseudo_bytes
    rawurlencode round rtrim session_id sha1 sprintf str_pad str_repeat str_replace str_split strcasecmp strcmp
    strip_tags stripos stripslashes strlen strpos strrchr strrpos strstr strtolower strtotime strtoupper strval
    substr time trim ucfirst ucwords uniqid urlencode version_compare""".split())
# functions that set something up or look something up: only with values that are not the client's
SETUP_CALLS = frozenset("""
    call_user_func_exists class_alias class_exists constant date_default_timezone_set error_reporting
    extension_loaded file_exists function_exists get_include_path getcwd getenv header header_remove ini_get ini_set
    is_callable is_dir is_file is_readable is_writable mb_internal_encoding mb_regex_encoding method_exists
    mysql_connect mysql_error mysql_pconnect mysql_select_db mysql_set_charset mysqli_connect mysqli_connect_errno
    mysqli_connect_error mysqli_error mysqli_init mysqli_report mysqli_select_db mysqli_set_charset ob_start
    parse_ini_file pg_connect property_exists putenv realpath session_cache_limiter session_destroy session_name
    session_regenerate_id session_set_cookie_params session_start session_status session_unset session_write_close
    set_error_handler set_include_path set_time_limit setcookie setlocale spl_autoload_register""".split())
HARMLESS_CALLS = PURE_CALLS | SETUP_CALLS
# classes of PHP whose construction only prepares; those that open something are given no client value
HARMLESS_CLASSES = frozenset({"pdo", "mysqli", "sqlite3", "datetime", "datetimeimmutable", "datetimezone",
                              "stdclass", "arrayobject", "exception", "runtimeexception", "errorexception",
                              "invalidargumentexception", "logicexception"})
VALUE_CLASSES = HARMLESS_CLASSES - {"pdo", "mysqli", "sqlite3"}
# methods that only prepare
HARMLESS_METHODS = frozenset({"set_charset", "setattribute", "getmessage", "getcode", "setfetchmode", "options",
                              "real_escape_string", "format", "settimezone", "set_opt", "ssl_set"})
PURE_METHODS = frozenset({"getmessage", "getcode", "real_escape_string", "format"})

# ------------------------------------------------------------ every place that sets a variable

CLIENT = frozenset({"_GET", "_POST", "_REQUEST", "_COOKIE", "_FILES", "HTTP_GET_VARS", "HTTP_POST_VARS",
                    "HTTP_COOKIE_VARS"})
SUPERGLOBALS = CLIENT | {"_SERVER", "_ENV", "_SESSION", "GLOBALS"}
# keys of $_SERVER that hold what the client sent or the address, and no setting of the server
SERVER_SHOWN = frozenset({"REQUEST_METHOD", "REQUEST_URI", "QUERY_STRING", "PHP_SELF", "SCRIPT_NAME", "PATH_INFO",
                          "SERVER_NAME", "SERVER_PORT", "SERVER_PROTOCOL", "HTTPS", "REMOTE_ADDR", "REQUEST_TIME"})
_BUILTIN_CONSTANTS = ("PHP_", "E_", "ENT_", "JSON_", "DIRECTORY_SEPARATOR", "PATH_SEPARATOR", "__")
_SKIPPED = frozenset({"function_definition", "method_declaration", "arrow_function", "class_declaration",
                      "trait_declaration", "enum_declaration", "interface_declaration", "anonymous_class"})
# a variable directly in one of these is only read
_READS = frozenset("""
    binary_expression unary_op_expression echo_statement print_intrinsic encapsed_string heredoc_body
    conditional_expression cast_expression expression_statement sequence_expression clone_expression
    throw_expression if_statement else_if_clause while_statement do_statement for_statement switch_statement
    case_statement match_expression match_condition_list match_conditional_expression match_default_expression
    exit_statement object_creation_expression include_expression include_once_expression require_expression
    require_once_expression member_call_expression nullsafe_member_call_expression function_call_expression
    scoped_call_expression scoped_property_access_expression class_constant_access_expression update_expression
    unset_statement anonymous_function_use_clause""".split())
_ANYTHING = frozenset({"extract", "eval", "import_request_variables", "mb_parse_str", "parse_str"})


class Facts:
    """What one file outside its functions, or one function, does to its variables."""

    def __init__(self):
        self.values: dict = {}      # name -> [(value, file)]
        self.bad: set = set()       # set in a way that is not followed
        self.globals: set = set()
        self.caught: set = set()
        self.built: set = set()     # also set piece by piece: no one value is what it holds
        self.includes: list = []
        self.anything = False       # any variable may be set


class Settled:
    def __init__(self, project: Project, writes):
        self.project, self.writes = project, writes
        self.facts: dict = {}
        self.shared: dict = {}          # a page -> the files that run in its scope
        self._constants: dict | None = None
        self._written: dict | None = None
        self._including: dict | None = None     # file -> [(file, the function or top that includes it)]
        self._functions: dict = {}      # file -> [(file, function)] that include it, itself or through files
        self.asked_top = 0              # answers that depend on the page

    def of(self, file: PhpFile, root: Node) -> Facts:
        key = (file.rel, root.start_byte, root.end_byte)
        if key not in self.facts:
            self.facts[key] = self._collect(file, root)
        return self.facts[key]

    def _collect(self, file: PhpFile, root: Node) -> Facts:
        out, tree = Facts(), file.tree
        path: list = []
        skip = 0
        for node, depth in _preorder(root):
            del path[depth:]
            path.append(node)
            if node.start_byte < skip or not node.is_named:
                continue
            kind = node.type
            if kind in _SKIPPED and depth:
                skip = node.end_byte
            elif kind == "anonymous_function" and depth:
                # its body is a scope of its own; what it takes by reference it may set
                for part, _ in _preorder(node):
                    if part.type == "anonymous_function_use_clause":
                        for name, _ in _preorder(part):
                            if name.type == "by_ref":
                                out.bad |= {node_text(tree, v)[1:] for v, _ in _preorder(name)
                                            if v.type == "variable_name"}
                skip = node.end_byte
            elif kind == "dynamic_variable_name":
                out.anything = True
            elif kind in _INCLUDES:
                target = self.project.include_target(node, file)
                if target in self.project.files:
                    out.includes.append(target)
                else:
                    out.anything = True
            elif kind == "function_call_expression":
                function = node.child_by_field_name("function")
                name = node_text(tree, function).lstrip("\\").lower() if function is not None else ""
                if name in _ANYTHING and (name != "parse_str" or len(_arguments(node)) < 2):
                    out.anything = True
            elif kind == "variable_name":
                self._use(file, path, out)
        return out

    def _use(self, file: PhpFile, path: list, out: Facts) -> None:
        tree = file.tree
        node, at = path[-1], len(path) - 1
        name = node_text(tree, node)[1:]
        current, inside, member, packed = node, False, False, False
        while at:
            parent = path[at - 1]
            kind = parent.type
            if kind == "subscript_expression" and parent.named_children[0] == current:
                inside = True
            elif kind in ("member_access_expression", "nullsafe_member_access_expression") \
                    and parent.named_children[0] == current:
                member = True
            elif kind in ("array_element_initializer", "array_creation_expression", "list_literal", "pair"):
                packed = True
            elif kind == "by_ref":
                out.bad.add(name)
                return
            elif kind != "parenthesized_expression":
                break
            current, at = parent, at - 1
            if at < len(path) - 60:
                out.bad.add(name)
                return
        if not at:
            return
        parent = path[at - 1]
        kind = parent.type
        if kind in ("assignment_expression", "augmented_assignment_expression"):
            if parent.child_by_field_name("left") != current:
                return
            if member or packed:
                out.bad.add(name)
            else:
                out.values.setdefault(name, []).append((parent.child_by_field_name("right"), file))
                if kind == "augmented_assignment_expression" or inside:
                    out.built.add(name)
        elif kind == "reference_assignment_expression":
            out.bad.add(name)
        elif kind == "foreach_statement":
            parts = [c for c in parent.named_children if c.type != "comment"]
            body = parent.child_by_field_name("body")
            if parts and current == parts[0]:
                if any(n.type == "by_ref" for c in parts[1:] if c != body for n, _ in _preorder(c)):
                    out.bad.add(name)
            elif current != body:
                out.bad.add(name)
        elif kind == "argument":
            call = path[at - 3] if at > 2 else None
            if call is not None and call.type == "function_call_expression" \
                    and node_text(tree, call.child_by_field_name("function")).lower() in ("isset", "empty"):
                return
            if self.writes._by_ref(file, path[:at], False):
                out.bad.add(name)
        elif kind == "global_declaration":
            out.globals.add(name)
        elif kind == "catch_clause":
            out.caught.add(name)
        elif kind == "return_statement":
            func = self.project.scope_at(file, node)
            if any(c.type == "reference_modifier" for c in func.node.children):
                out.bad.add(name)
        elif kind not in _READS:
            out.bad.add(name)

    def _files(self, page: str) -> list:
        """The files that run in the scope of a page's own code."""
        if page not in self.shared:
            found, seen = [page], {page}
            for rel in found:
                file = self.project.files[rel]
                for target in self.of(file, file.tree.root).includes:
                    if target not in seen and len(seen) < 200:
                        seen.add(target)
                        found.append(target)
            self.shared[page] = found
        return self.shared[page]

    def built(self, file: PhpFile, scope, page: str, name: str) -> bool:
        """Whether some place adds to the variable, so that its values are only pieces."""
        roots = [(file, file.tree.root if scope is file.top else scope.node.child_by_field_name("body"))]
        if scope is file.top:
            roots += [(self.project.files[r], self.project.files[r].tree.root) for r in self._files(page)]
        return any(root is not None and name in self.of(f, root).built for f, root in roots)

    def local(self, file: PhpFile, root: Node, name: str) -> tuple:
        """(what a function puts into its variable, itself or in a file it includes; whether that is all)."""
        facts = [self.of(file, root)]
        for target in facts[0].includes:
            other = self.project.files[target]
            facts.append(self.of(other, other.tree.root))
        values, known, _ = self._merged(facts, name)
        return values, known and name not in facts[0].globals

    def lookup(self, file: PhpFile, scope, page: str, name: str) -> tuple:
        """(what is put into the variable, whether that is all that sets it, whether a `catch` sets it)."""
        if scope is not file.top:
            body = scope.node.child_by_field_name("body")
            if body is None:
                return [], False, False
            facts = [self.of(file, body)]
            for target in facts[0].includes:
                other = self.project.files[target]
                facts.append(self.of(other, other.tree.root))
            if name not in facts[0].globals:
                return self._merged(facts, name)
        self.asked_top += 1
        if self.project._globals_dynamic or name in self.project._global_writes:
            return [], False, False
        files = [self.project.files[rel] for rel in self._files(page)]
        if file.rel not in self._files(page):
            files += [self.project.files[rel] for rel in self._files(file.rel)]
        facts = [self.of(f, f.tree.root) for f in files]
        # a file that a function includes has the variables of that function
        for other, where in self._including_functions(file.rel):
            body = where.node.child_by_field_name("body")
            if body is None or any(p.name == name for p in where.params) or len(facts) > 200:
                return [], False, False
            facts.append(self.of(other, body))
            facts += [self.of(self.project.files[t], self.project.files[t].tree.root) for t in facts[-1].includes]
        return self._merged(facts, name)

    def _including_functions(self, rel: str) -> list:
        if rel not in self._functions:
            found: dict = {}
            todo, seen = [rel], {rel}
            for target in todo:
                for other, where in self.included_by(target):
                    if where is not other.top:
                        found[other.rel, where.node.start_byte] = other, where
                    elif other.rel not in seen:
                        seen.add(other.rel)
                        todo.append(other.rel)
            self._functions[rel] = list(found.values())[:201]
        return self._functions[rel]

    def included_by(self, rel: str) -> list:
        """[(file, function or top)] of every include that reads this file."""
        if self._including is None:
            self._including, entries = {}, set()
            for file in self.project.files.values():
                lower = file.tree.text.lower()
                if b"include" not in lower and b"require" not in lower:
                    continue
                for node, _ in _preorder(file.tree.root):
                    if node.type in _INCLUDES:
                        target = self.project.include_target(node, file)
                        scope = self.project.scope_at(file, node)
                        if (target, file.rel, scope.node.start_byte) not in entries:
                            entries.add((target, file.rel, scope.node.start_byte))
                            self._including.setdefault(target, []).append((file, scope))
        return self._including.get(rel, [])

    def _merged(self, facts: list, name: str) -> tuple:
        values: list = []
        for found in facts:
            if found.anything or name in found.bad:
                return [], False, False
            values += found.values.get(name, ())
            if len(values) > 200:
                return [], False, False
        return values, True, any(name in f.caught for f in facts)

    def superglobals_written(self) -> set:
        """The superglobals that the program itself puts something into: they hold more than the client sent."""
        return set(self.written())

    def written(self) -> dict:
        """Superglobal -> the keys that the program may set in it; None among them: any key. Every form of target
        counts: what is not clearly a read."""
        if self._written is None:
            self._written = {}
            for file in self.project.files.values():
                if b"_" not in file.tree.text and b"GLOBALS" not in file.tree.text \
                        and b"HTTP_" not in file.tree.text:
                    continue
                tree = file.tree
                path: list = []
                for node, depth in _preorder(tree.root):
                    del path[depth:]
                    path.append(node)
                    if node.type not in ("variable_name", "dynamic_variable_name"):
                        continue
                    name = node_text(tree, node).strip("${}'\" ")      # `${'_POST'}` too
                    if name not in SUPERGLOBALS:
                        continue
                    if self._to_unread(file, path) or self._only_trimmed(file, path):
                        continue
                    facts = Facts()
                    self._use(file, path, facts)
                    if not (facts.values or facts.bad or facts.built):
                        continue
                    key, around = None, path[-2]
                    if around.type == "subscript_expression" and around.named_children[0] == node:
                        key = _literal(tree, around.named_children[-1]) if around.named_child_count > 1 else None
                    if name != "GLOBALS":
                        self._written.setdefault(name, set()).add(key)
                        continue
                    for found in SUPERGLOBALS if key is None else {key} & SUPERGLOBALS:
                        self._written.setdefault(found, set()).add(None)
        return self._written

    def _only_trimmed(self, file: PhpFile, path: list) -> bool:
        """`$_POST = array_map('trim', $_POST);` and `$_POST['p'] = trim($_POST['p']);`: what was sent, trimmed."""
        at = len(path) - 1
        while at and path[at - 1].type == "subscript_expression" and path[at - 1].named_children[0] == path[at]:
            at -= 1
        current, parent, tree = path[at], path[at - 1], file.tree
        if parent.type != "assignment_expression" or parent.child_by_field_name("left") != current:
            return False
        right = parent.child_by_field_name("right")
        if right is None or right.type != "function_call_expression":
            return False
        function = right.child_by_field_name("function")
        name = node_text(tree, function).lstrip("\\").lower()
        given = [node_text(tree, a) for a in _arguments(right)]
        if self.project.function(name) is not None:
            return False
        same = node_text(tree, current)
        return name == "trim" and given == [same] \
            or name == "array_map" and given in (["'trim'", same], ['"trim"', same])

    def _to_unread(self, file: PhpFile, path: list) -> bool:
        """Whether the variable is given to a function of code that was not read: taken to be given by value."""
        for at in range(len(path) - 1, max(0, len(path) - 8), -1):
            if path[at].type == "argument" and at > 1 and path[at - 2].type == "function_call_expression":
                function = path[at - 2].child_by_field_name("function")
                if function.type not in ("name", "qualified_name"):
                    return False
                short = node_text(file.tree, function).rpartition("\\")[2].lower()
                return self.project.function(short) is None and not self.project.is_php_function(short)
        return False

    def constant(self, name: str) -> list | None:
        """[(value, file)] of every definition of a constant of this name; [] for one of PHP's own, None when it is
        not known what it holds."""
        name = name.rpartition("\\")[2].rpartition("::")[2]
        if name.lower() in ("true", "false", "null", "class") or name.startswith(_BUILTIN_CONSTANTS):
            return []
        self._definitions()
        if None in self._constants:
            return None
        return self._constants.get(name)

    def defined(self, name: str) -> list:
        """[(value, file)] of every definition that may be of this constant, those by a computed name included."""
        self._definitions()
        return self._constants.get(name.rpartition("\\")[2], []) + self._constants.get(None, [])

    def _definitions(self) -> None:
        if self._constants is None:
            self._constants = {}
            for file in self.project.files.values():
                lower = file.tree.text.lower()
                if b"define" not in lower and b"const" not in lower:
                    continue
                for node, _ in _preorder(file.tree.root):
                    if node.type == "const_element":
                        parts = [c for c in node.named_children if c.type != "comment"]
                        if len(parts) == 2:
                            self._constants.setdefault(node_text(file.tree, parts[0]), []).append((parts[1], file))
                    elif node.type == "function_call_expression" \
                            and node_text(file.tree, node.child_by_field_name("function")).lstrip("\\").lower() \
                            == "define":
                        given = [a.named_children[-1] for a in _arguments(node) if a.named_children]
                        defined = _literal(file.tree, given[0]) if len(given) > 1 else None
                        key = defined.rpartition("\\")[2] if defined is not None else None
                        self._constants.setdefault(key, []).append((given[1] if len(given) > 1 else None, file))
