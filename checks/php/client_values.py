"""What comes from the client (design: "Login", plain pages). Two questions, with two answers when not sure:

- `by_client`: may this value come from the client? When unsure, yes. For the hash that `password_verify` compares
  with, and for what a call that sets up or looks up is given.
- `surely_sent`: does this value surely come from the client? When unsure, no. For the password.

`by_client` follows assignments in a function or file, the files it includes and those that include it, parameters
back to the calls, constants, properties and the functions of the project. What a database returns is not the
client's.
"""
from __future__ import annotations

from tree_sitter import Node

from checks.php import tables
from checks.php.parse import _preorder, node_text
from checks.php.project import (_CALLS, _INCLUDES, Budget, Func, PhpFile, Project, _arguments, _bare, _literal,
                                _value)

# the session holds what some page put in it, which may be the client's
_REQUEST = frozenset({"_GET", "_POST", "_REQUEST", "_COOKIE", "_FILES", "HTTP_GET_VARS", "HTTP_POST_VARS",
                      "HTTP_COOKIE_VARS", "HTTP_RAW_POST_DATA", "GLOBALS", "_SESSION", "HTTP_SESSION_VARS", "_SERVER"})
_READS = frozenset({"getallheaders", "apache_request_headers", "filter_input", "filter_input_array", "func_get_args",
                    "func_get_arg", "get_defined_vars"})
# keys of $_SERVER that the client has no say in
_SERVERS_OWN = frozenset({"DOCUMENT_ROOT", "SCRIPT_FILENAME", "SERVER_ADDR", "SERVER_SOFTWARE", "REMOTE_ADDR",
                          "REQUEST_TIME", "REQUEST_TIME_FLOAT", "HTTPS", "REQUEST_METHOD", "GATEWAY_INTERFACE"})
_SENT_HEADER = ("HTTP_", "PHP_AUTH", "QUERY", "REQUEST_URI", "PATH_INFO", "CONTENT_")
# what these of PHP give back is the database's, not what they are given. Every other function of PHP may give back
# what it is given
_DATABASE = frozenset("""
    mysql_connect mysql_pconnect mysql_query mysql_fetch_assoc mysql_fetch_array mysql_fetch_row mysql_fetch_object
    mysql_result mysqli_connect mysqli_init mysqli_query mysqli_execute_query mysqli_prepare mysqli_stmt_get_result
    mysqli_store_result mysqli_use_result mysqli_fetch_assoc mysqli_fetch_array mysqli_fetch_row mysqli_fetch_object
    mysqli_fetch_all mysqli_fetch_column pg_connect pg_query pg_query_params pg_prepare pg_execute pg_fetch_assoc
    pg_fetch_array pg_fetch_row pg_fetch_object pg_fetch_result pg_fetch_all sqlite_query sqlite_fetch_array
    sqlite_fetch_single odbc_exec odbc_fetch_array odbc_result oci_parse oci_fetch_assoc oci_fetch_array sqlsrv_query
    sqlsrv_fetch_array""".split())
_DATABASE_CLASSES = frozenset({"pdo", "mysqli", "sqlite3"})
# what a password may pass through and still surely be what the client sent
_FILTERS = frozenset({"FILTER_DEFAULT", "FILTER_UNSAFE_RAW", "FILTER_SANITIZE_STRING",
                      "FILTER_SANITIZE_SPECIAL_CHARS", "FILTER_SANITIZE_FULL_SPECIAL_CHARS"})
_PASSWORD_ARRAYS = frozenset({"_GET", "_POST", "_REQUEST"})
_LOOPS = frozenset({"for_statement", "foreach_statement", "while_statement", "do_statement"})
_BLOCKS = frozenset({"program", "compound_statement", "colon_block", "case_statement", "default_statement"})
_NAMES = frozenset({"name", "qualified_name", "relative_name"})
_PROPERTIES = frozenset({"member_access_expression", "nullsafe_member_access_expression",
                         "scoped_property_access_expression"})
# calls that make or rename a class without a `new` that names it
_MAKERS = ("unserialize", "newinstance", "newinstanceargs", "newlazyghost", "newlazyproxy", "class_alias")
_DEPTH = 6
_NODES = 20_000         # of one question
_SITES = 50             # calls of one function that are looked at
_INCLUDED = 50          # files that one file includes, itself or through others
_LINKS = 60             # questions that lead to one another: each takes several levels of Python's own stack
_STEPS = 100            # the same for `surely_sent`


class ClientValues:
    def __init__(self, project: Project, budget: Budget | None = None):
        self.project, self.budget = project, budget
        self.left = 0           # nodes that the question at hand may still look at
        self.asking = 0         # how deep in it
        self._named: set | None = None
        self._returns: dict = {}        # Func -> its return values
        self._globals: dict = {}        # Func -> the text of its `global` statements
        self._set: dict = {}            # file -> the text on the left -> [(assignment)]
        self._scopes: dict = {}         # (file, start byte) -> (name -> values, whether anything may be set)
        self._sites: dict | None = None     # function or method name -> [(file, call)]
        self.settled = None                 # the Settled of the project, set by who makes both
        self.before: set = set()            # the files that run before each page
        self._around: dict = {}             # file -> [(file, scope)] of what includes it
        self._memo: dict = {}               # (scope, name) -> the answer, when no limit or cycle shaped it
        self._rough = 0                     # answers that a limit or a cycle shaped
        self._props: dict | None = None     # property name -> [(file, value)]; None: a name that is not written
        self._spoken: set | None = None     # names that a string or an import could call
        self._made: dict | None = None      # class name -> [(file, `new` of it)]; "": of a class that is not written
        self._mentioned: set = set()        # class names that code hands on as text
        self._computed = 0                  # the most arguments of a call of a method whose name is not written
        self._steps = 0

    def by_client(self, file: PhpFile, scope: Func, node: Node, seen: frozenset = frozenset()) -> bool:
        """True too when the question is too long to answer: one counter is for all of it."""
        if not self.asking:
            self.left = _NODES
            if self.budget is not None and self.budget.spent():
                return True
        if self.asking > _LINKS:
            self._rough += 1
            return True
        self.asking += 1
        try:
            return self._by_client(file, scope, node, seen)
        finally:
            self.asking -= 1

    def _by_client(self, file: PhpFile, scope: Func, node: Node, seen: frozenset) -> bool:
        tree = file.tree
        todo = [node]
        while todo:
            part = todo.pop()
            self.left -= 1
            if self.left < 0:
                self._rough += 1
                return True
            kind = part.type
            if kind == "variable_name":
                if self._variable(file, scope, node_text(tree, part)[1:], seen):
                    return True
            elif kind == "subscript_expression" and part.named_children:
                base = part.named_children[0]
                name = node_text(tree, base)
                if name in ("$_SERVER", "$_ENV"):
                    key = _literal(tree, part.named_children[-1])
                    if key is None or key.startswith(_SENT_HEADER) or name == "$_SERVER" and key not in _SERVERS_OWN:
                        return True
                else:
                    todo.append(base)       # `$hashes[$_POST['name']]`: the client only chooses among them
            elif kind == "scoped_property_access_expression":
                written = part.child_by_field_name("name")
                if self._outside("::" + node_text(tree, written).lstrip("$"), seen):
                    return True
            elif kind in ("member_access_expression", "nullsafe_member_access_expression"):
                holder = part.child_by_field_name("object")
                written = part.child_by_field_name("name")
                if node_text(tree, holder) == "$this":
                    if self._property(file, scope, node_text(tree, part), seen):
                        return True
                else:
                    todo.append(holder)
                if self._outside(node_text(tree, written) if written.type == "name" else "", seen):
                    return True
            elif kind in _CALLS:
                if self._call(file, scope, part, seen):
                    return True
            elif kind == "assignment_expression":
                todo.append(part.child_by_field_name("right"))
            elif kind == "conditional_expression":
                todo += [c for c in (part.child_by_field_name("body"), part.child_by_field_name("alternative")) if c]
            elif kind == "string_content":
                if node_text(tree, part).startswith(("php://input", "php://stdin")):
                    return True
            elif kind in _NAMES:
                if self._constant(node_text(tree, part), seen):
                    return True
            elif kind != "class_constant_access_expression":
                todo += part.named_children
        return False

    def _constant(self, name: str, seen: frozenset) -> bool:
        key = ("constant", name)
        if self.settled is None or key in seen:
            return False
        for value, file in self.settled.defined(name):
            if value is None or self.by_client(file, self.project.scope_at(file, value), value, seen | {key}):
                return True
        return False

    def _outside(self, name: str, seen: frozenset) -> bool:
        """Whether some place puts a value of the client into a property of this name, of any object, or into a
        static one."""
        if self._props is None:
            self._props = {}
            for file in self.project.files.values():
                if not any(mark in file.tree.text.lower() for mark in (b"->", b"::", b"__construct")):
                    continue
                for node, _ in _preorder(file.tree.root):
                    if node.type in ("assignment_expression", "augmented_assignment_expression",
                                     "reference_assignment_expression"):
                        targets, value = [node.child_by_field_name("left")], node.child_by_field_name("right")
                    elif node.type == "foreach_statement":
                        parts = [c for c in node.named_children if c.type != "comment"]
                        targets, value = parts[1:-1], parts[0] if parts else None
                    elif node.type == "property_promotion_parameter":
                        value = node.child_by_field_name("name")
                        self._props.setdefault(node_text(file.tree, value).lstrip("&$"), []).append((file, value))
                        continue
                    else:
                        continue
                    for target in targets:
                        for part, _ in _preorder(target) if target is not None else ():
                            if part.type not in _PROPERTIES:
                                continue
                            written = part.child_by_field_name("name")
                            holder = part.child_by_field_name("object")
                            if part.type == "scoped_property_access_expression":
                                key = "::" + node_text(file.tree, written).lstrip("$")
                            elif holder is None:
                                continue
                            else:
                                key = node_text(file.tree, written) if written.type == "name" else ""
                            self._props.setdefault(key, []).append((file, value))
        found = self._props.get(name, []) + (self._props.get("", []) if name and name[0] != ":" else [])
        if ("property", name) in seen:
            self._rough += 1
            return False
        return any(value is not None
                   and self.by_client(f, self.project.scope_at(f, value), value, seen | {("property", name)})
                   for f, value in found[:_SITES]) or len(found) > _SITES

    def _call(self, file: PhpFile, scope: Func, call: Node, seen: frozenset) -> bool:
        tree = file.tree
        values = [a.named_children[-1] for a in _arguments(call) if a.type == "argument" and a.named_children]
        target = self.project.resolve_call(call, scope)

        def given_on() -> bool:
            return any(self.by_client(file, scope, v, seen) for v in values)

        if call.type == "object_creation_expression":
            # an object may hold what it is made from
            return (target.cls or "").lower().lstrip("\\") not in _DATABASE_CLASSES and given_on()
        if target.kind == "project" and target.func is not None:
            func = target.func
            body = func.node.child_by_field_name("body")
            if body is None or func in seen or len(seen) >= _DEPTH:
                self._rough += 1
                return bool(values)
            inner = self.project.files[func.file]
            given = frozenset(p.name for i, p in enumerate(func.params)
                              if i < len(values) and self.by_client(file, scope, values[i], seen))
            marked = seen | {func} | {(func, name) for name in given}
            if func not in self._returns:
                self._returns[func] = [n for n, _ in _preorder(body) if n.type in ("return_statement", "yield_expression")
                                       and n.named_children and self.project.scope_at(inner, n) is func]
            return any(self.by_client(inner, func, value, marked) for value in self._returns[func])
        function = call.child_by_field_name("function")
        if call.type != "function_call_expression" or function is None:
            # a method of an object of PHP's own, but a database's, may give back what the object holds
            holder = call.child_by_field_name("object")
            return target.kind == "builtin" and (target.cls or "").lower().lstrip("\\") not in _DATABASE_CLASSES \
                and holder is not None and (self.by_client(file, scope, holder, seen) or given_on())
        if function.type not in _NAMES:
            return given_on()
        name = target.name if target.kind == "builtin" else node_text(tree, function)
        name = name.rpartition("\\")[2].lower()
        if name == "compact":
            return any(self._variable(file, scope, _literal(tree, v) or "_GET", seen) for v in values)
        if name in _READS:
            return True
        first = _literal(tree, values[0]) if values else None
        if name in ("getenv", "apache_getenv") and first is not None and first.startswith(_SENT_HEADER):
            return True
        if name == "constant":
            return first is None or self._constant(first, seen)
        if name in _DATABASE or not self.project.is_php_function(name):
            return False
        return given_on()

    def _property(self, file: PhpFile, scope: Func, written: str, seen: frozenset) -> bool:
        """Whether some method of this file puts a value of the client into the property."""
        if (file.rel, written) in seen:
            return False
        if file.rel not in self._set:
            found = self._set[file.rel] = {}
            for node, _ in _preorder(file.tree.root):
                if node.type == "assignment_expression" and node.child_by_field_name("left") is not None:
                    found.setdefault(node_text(file.tree, node.child_by_field_name("left")), []).append(node)
        return any(self.by_client(file, self.project.scope_at(file, node), node.child_by_field_name("right"),
                                  seen | {(file.rel, written)}) for node in self._set[file.rel].get(written, ()))

    def _variable(self, file: PhpFile, scope: Func, name: str, seen: frozenset) -> bool:
        if name in _REQUEST:
            return True
        if name in ("_ENV", "this"):
            return False
        key = (scope, name)
        if key in seen:
            self._rough += 1
            return scope is not file.top      # a parameter that a call gave a value of the client
        if key in self._memo:
            return self._memo[key]
        if len(seen) > 40:
            self._rough += 1
            return True
        rough = self._rough
        found = self._of_variable(file, scope, name, seen | {key})
        if rough == self._rough:
            self._memo[key] = found
        return found

    def _of_variable(self, file: PhpFile, scope: Func, name: str, seen: frozenset) -> bool:
        assigned, anything = self._assigned(file, scope)
        if anything:
            return True
        if any(v is None or self.by_client(f, s, v, seen) for f, s, v in assigned.get(name, ())):
            return True
        if scope is file.top:
            # the variables of a file are also those of what includes it, and of what runs before it
            for other, where in self._around_file(file.rel):
                if where is not other.top:
                    if self._variable(other, where, name, seen):
                        return True
                    continue
                assigned, anything = self._assigned(other, where)
                if anything or any(v is None or self.by_client(f, s, v, seen) for f, s, v in assigned.get(name, ())):
                    return True
            return False
        if scope not in self._globals:
            self._globals[scope] = " ".join(node_text(file.tree, n) for n, _ in _preorder(scope.node)
                                            if n.type == "global_declaration")
        if "$" + name in self._globals[scope]:
            return self._variable(file, file.top, name, seen)
        position = next((i for i, p in enumerate(scope.params) if p.name == name), None)
        if position is None:
            return False
        if scope.closure:
            return True
        if scope.name.lower() == "__construct":
            sites = self._made_of(scope) if not scope.params[position].variadic else []
            if not sites or len(sites) > _SITES:
                return True
        else:
            sites = self._calls(scope.name.lower())
            if not sites or scope.name.lower() in self._callables():
                return True     # who calls it, and with what, is not seen
        return any(any(a.type != "argument" or a.child_by_field_name("name") is not None for a in _arguments(call))
                   or any(c.type == "variadic_unpacking" for a in _arguments(call) for c in a.named_children)
                   or position < len(values)
                   and self.by_client(f, self.project.scope_at(f, call), values[position], seen)
                   for f, call in sites
                   for values in [[a.named_children[-1] for a in _arguments(call) if a.named_children]])

    def _made_of(self, constructor: Func) -> list:
        """[(file, call)] of all that may run this constructor; empty when some of it cannot be seen."""
        if self._made is None:
            self._made = {"": []}
            for file in self.project.files.values():
                for node, _ in _preorder(file.tree.root):
                    if node.type == "object_creation_expression":
                        written = next((c for c in node.named_children if c.type != "comment"), None)
                        name = node_text(file.tree, written) if written is not None and written.type in _NAMES else ""
                        name = name.rpartition("\\")[2].lower()
                        self._made.setdefault("" if name in ("self", "static", "parent") else name, []).append(
                            (file, node))
                    elif node.type == "base_clause" and node.parent.type == "anonymous_class":
                        # its arguments go to the constructor of the class it extends
                        self._mentioned |= {node_text(file.tree, c).rpartition("\\")[2].lower()
                                            for c in node.named_children}
                    elif node.type == "class_constant_access_expression" and node.named_child_count == 2 \
                            and node_text(file.tree, node.named_children[1]).lower() == "class":
                        self._mentioned.add(node_text(file.tree, node.named_children[0]).rpartition("\\")[2].lower())
                    elif node.type == "string_content":
                        self._mentioned.add(node_text(file.tree, node).rpartition("\\")[2].lower())
                    elif node.type == "namespace_use_clause" and node.named_child_count > 1:
                        self._mentioned.add(node_text(file.tree, node.named_children[0]).rpartition("\\")[2].lower())
        if constructor.cls is None or not constructor.cls.name or constructor.cls.kind != "class":
            return []
        family = {constructor.cls.name.rpartition("\\")[2].lower()}
        parents = [(c.name.rpartition("\\")[2].lower(), c.parent.rpartition("\\")[2].lower())
                   for found in self.project.classes.values() for c in found if c.parent]
        while more := {name for name, parent in parents if parent in family} - family:
            family |= more
        if family & self._mentioned or "__construct" in self._mentioned \
                or any(self._calls(name) for name in _MAKERS):
            return []       # one may be made, or filled, in a place that does not say so
        return [site for name in sorted(family | {""}) for site in self._made.get(name, ())] \
            + self._calls("__construct")

    def _around_file(self, rel: str) -> list:
        """[(file, scope)] of what includes this file, itself or through other files, and of what runs before it."""
        if rel not in self._around:
            found: dict = {}
            todo, seen = [rel], {rel}
            todo += [r for r in sorted(self.before) if r != rel]
            for r in sorted(self.before):
                if r != rel:
                    found[r, 0] = self.project.files[r], self.project.files[r].top
            for target in todo:
                for other, where in (self.settled.included_by(target) if self.settled is not None else ()):
                    if other.rel == rel and where is other.top:
                        continue
                    found[other.rel, where.node.start_byte] = other, where
                    if where is other.top and other.rel not in seen:
                        seen.add(other.rel)
                        todo.append(other.rel)
            self._around[rel] = list(found.values())
        return self._around[rel]

    # ------------------------------------------------------------ surely the client's

    def surely_sent(self, file: PhpFile, scope: Func, node: Node) -> bool:
        """Whether a value is, on every way and at every call, what the client sent: a field of the request, at most
        passed through parameters, plain assignments, `trim`, `(string)` and `?? ''`."""
        self._steps = 0
        return self._surely(file, scope, node, set())

    def _surely(self, file: PhpFile, scope: Func, node: Node | None, seen: set) -> bool:
        node = _bare(node)
        self._steps += 1
        if node is None or self._steps > _STEPS or file.tree.is_unread(node):
            return False
        tree = file.tree
        kind = node.type
        if kind == "cast_expression":
            cast = node.child_by_field_name("type")
            return cast is not None and node_text(tree, cast).strip().lower() == "string" \
                and self._surely(file, scope, node.child_by_field_name("value"), seen)
        if kind == "binary_expression":
            operator = node.child_by_field_name("operator")
            return operator is not None and operator.type == "??" \
                and _literal(tree, node.child_by_field_name("right")) == "" \
                and self._surely(file, scope, node.child_by_field_name("left"), seen)
        if kind == "function_call_expression":
            return self._surely_call(file, scope, node, seen)
        if kind == "subscript_expression":
            base, key = node, None
            while base.type == "subscript_expression" and base.named_children:
                parts = [c for c in base.named_children if c.type != "comment"]
                key = _literal(tree, parts[-1]) if len(parts) > 1 else None
                base = parts[0]
            if base.type != "variable_name":
                return False
            name = node_text(tree, base)[1:]
            if not (name in _PASSWORD_ARRAYS or name == "_SERVER" and key == "PHP_AUTH_PW"):
                return False
            written = self.settled.written().get(name, ())
            return None not in written and key not in written and not (key is None and written)
        if kind == "variable_name":
            return self._surely_variable(file, scope, node, seen)
        return False

    def _surely_call(self, file: PhpFile, scope: Func, node: Node, seen: set) -> bool:
        target = self.project.resolve_call(node, scope)
        if target.kind != "builtin":
            return False
        name = target.name.rpartition("\\")[2].lower()
        arguments = _arguments(node)
        if any(a.type != "argument" or a.child_by_field_name("name") is not None for a in arguments):
            return False
        values = [_value(a) for a in arguments]
        if name == "trim":
            return len(values) == 1 and self._surely(file, scope, values[0], seen)
        if name != "filter_input" or len(values) not in (2, 3):
            return False
        source = node_text(file.tree, values[0]).lstrip("\\")
        if len(values) == 3 and node_text(file.tree, values[2]).lstrip("\\") not in _FILTERS:
            return False        # a filter may give a value of the program's own
        return source in ("INPUT_GET", "INPUT_POST") \
            or source == "INPUT_SERVER" and _literal(file.tree, values[1]) == "PHP_AUTH_PW"

    def _surely_variable(self, file: PhpFile, scope: Func, use: Node, seen: set) -> bool:
        tree = file.tree
        name = node_text(tree, use)[1:]
        if name in _REQUEST or name in ("_ENV", "this"):
            return False
        sure = self._set_just_before(file, scope, use, name)
        if sure is not None:
            return all(self._surely(file, scope, value, seen) for value in sure)
        key = (file.rel, scope.node.start_byte, name)
        if key in seen:
            return True         # `$p = trim($p)`: the other places decide
        seen.add(key)
        top = scope is file.top
        position = None if top else next((i for i, p in enumerate(scope.params) if p.name == name), None)
        if position is not None and (scope.params[position].by_ref or scope.params[position].variadic):
            return False
        if not top and any(n.type == "global_declaration" and "$" + name in node_text(tree, n).replace(",", " ").split()
                           for n, _ in _preorder(scope.node)):
            return False
        places = [(file, scope)]
        if top:
            for other, where in places:     # what includes it, and what runs before it
                if where is not other.top:
                    return False            # included by a function: its variables are not followed
                more = list(self.settled.included_by(other.rel))
                more += [(self.project.files[r], self.project.files[r].top) for r in sorted(self.before)]
                places += [m for m in more if m not in places]
                if len(places) > _SITES:
                    return False
        values = []
        for other, where in places:
            found, known, caught = self.settled.lookup(other, where, other.rel, name)
            if not known or caught or self.settled.built(other, where, other.rel, name):
                return False
            values += found
        if not all(value is not None and self._surely(f, self.project.scope_at(f, value), value, seen)
                   for value, f in values):
            return False
        if position is None:
            return bool(values)
        return self._surely_sites(scope, position, seen)

    def _set_just_before(self, file: PhpFile, scope: Func, use: Node, name: str) -> list | None:
        """The values the variable can hold at a use that a plain `$name = ...;` comes before on every way, in the
        same function or file: that one and those between it and the use. None when there is no such statement."""
        tree = file.tree
        current, inner_loops = use, []
        while current is not None and current != scope.node and current.type != "program":
            parent = current.parent
            if parent is None:
                return None
            if parent.type in _BLOCKS:
                earlier = current.prev_named_sibling
                for _ in range(200):
                    if earlier is None:
                        break
                    inner = earlier.named_children[0] if earlier.type == "expression_statement" \
                        and earlier.named_children else None
                    if inner is not None and inner.type == "assignment_expression" \
                            and node_text(tree, inner.child_by_field_name("left")) == "$" + name:
                        return self._between(file, scope, inner, use, name, inner_loops)
                    earlier = earlier.prev_named_sibling
            if parent.type in _LOOPS:
                inner_loops.append(parent)
            current = parent
        return None

    def _between(self, file: PhpFile, scope: Func, first: Node, use: Node, name: str, loops: list) -> list | None:
        """`loops`: those around the use and not around `first`, which may bring in what comes after the use."""
        tree = file.tree
        start, end = first.end_byte, max([use.start_byte, *(loop.end_byte for loop in loops)])
        root = tree.root if scope is file.top else scope.node
        if b"goto" in tree.text.lower():
            return None
        values = [first.child_by_field_name("right")]
        for node, _ in _preorder(root):
            if node.start_byte < start or node.start_byte >= end:
                continue
            if node.type in _INCLUDES or node.type == "dynamic_variable_name":
                return None
            if node.type == "function_call_expression" \
                    and node_text(tree, node.child_by_field_name("function")).lower() in ("extract", "parse_str",
                                                                                          "eval", "mb_parse_str"):
                return None
            if node.type == "variable_name" and node_text(tree, node) == "$" + name:
                parent = node.parent
                if parent.type == "assignment_expression" and parent.child_by_field_name("left") == node:
                    if not loops and parent.start_byte <= use.start_byte < parent.end_byte:
                        continue        # `$p = trim($p)`: the use comes before this one sets it
                    values.append(parent.child_by_field_name("right"))
                elif parent.type != "argument" or self.settled.writes._by_ref(file, _path(node), False):
                    if parent.type not in ("binary_expression", "encapsed_string", "echo_statement",
                                           "unary_op_expression"):
                        return None     # it may be set in a way that is not followed
        if name in self.project._global_writes and scope is file.top or self.project._globals_dynamic:
            return None
        return values

    def _surely_sites(self, func: Func, position: int, seen: set) -> bool:
        """Whether every call of the function, all of them seen, passes what the client sent at this place."""
        name = func.name.lower()
        if func.closure or name.startswith("__") or name in self._called_by_text():
            return False
        if func.cls is not None and self._computed > position:
            return False
        self._calls(name)
        sites = [(f, c) for f, c in self._sites.get(name, ())
                 if (c.type == "function_call_expression") == (func.cls is None)]
        if not sites or len(sites) > _SITES:
            return False
        for file, call in sites:
            arguments = _arguments(call)
            if len(arguments) <= position or any(
                    a.type != "argument" or a.child_by_field_name("name") is not None
                    or any(c.type == "variadic_unpacking" for c in a.named_children) for a in arguments):
                return False
            if not self._surely(file, self.project.scope_at(file, call), _value(arguments[position]), seen):
                return False
        return True

    def _called_by_text(self) -> set:
        """The names that a call could reach without being written as one: in a string that stands where it may be
        kept and called, or imported under another name. Also notes calls of methods by a computed name."""
        from checks.php.session_writes import _fold      # which imports this module
        if self._spoken is None:
            self._spoken = set()
            for file in self.project.files.values():
                tree = file.tree
                path: list = []
                for node, depth in _preorder(tree.root):
                    del path[depth:]
                    path.append(node)
                    kind = node.type
                    if kind in ("string", "encapsed_string", "binary_expression"):
                        text = _fold(tree, node)
                        if text is not None and len(text) < 100 and self.settled.writes._may_be_called(path):
                            text = text.lstrip("\\").lower()
                            self._spoken |= {text, text.rpartition("::")[2]}
                    elif kind == "namespace_use_declaration":
                        self._spoken |= set(node_text(tree, node).lower().replace("\\", " ").replace(";", " ")
                                            .replace(",", " ").split())
                    elif kind in ("member_call_expression", "nullsafe_member_call_expression",
                                  "scoped_call_expression"):
                        written = node.child_by_field_name("name")
                        if written is None or written.type != "name":
                            arguments = _arguments(node)
                            unpacked = any(c.type == "variadic_unpacking" for a in arguments for c in a.named_children)
                            self._computed = max(self._computed, 99 if unpacked else len(arguments))
                    elif kind == "function_call_expression" \
                            and node_text(tree, node.child_by_field_name("function")).lower().startswith("call_user_"):
                        arguments = _arguments(node)
                        first = _bare(_value(arguments[0])) if arguments else None
                        if first is not None and first.type == "array_creation_expression" \
                                and first.named_child_count == 2 \
                                and _literal(tree, first.named_children[1].named_children[-1]) is None:
                            self._computed = 99
        return self._spoken

    def _callables(self) -> set:
        """The names that are written as the function `call_user_func` and its like are to run."""
        if self._named is None:
            self._named = set()
            for file, call in self._calls("call_user_func") + self._calls("call_user_func_array"):
                arguments = _arguments(call)
                if arguments:
                    self._named |= {node_text(file.tree, p).lower() for p, _ in _preorder(arguments[0])
                                    if p.type == "string_content"}
        return self._named

    def _calls(self, name: str) -> list:
        if self._sites is None:
            self._sites = {}
            for file in self.project.files.values():
                for node, _ in _preorder(file.tree.root):
                    if node.type in _CALLS:
                        written = node.child_by_field_name("function") or node.child_by_field_name("name")
                        if written is not None:
                            short = node_text(file.tree, written).rpartition("\\")[2].lower()
                            self._sites.setdefault(short, []).append((file, node))
        return self._sites.get(name, [])[:50]

    def _assigned(self, file: PhpFile, scope: Func) -> tuple[dict, bool]:
        """(name -> what is put in it, whether a call such as `extract` may put the client's values anywhere)."""
        key = (file.rel, scope.node.start_byte)
        if key not in self._scopes:
            self._scopes[key] = {}, False      # for files that include each other
            assigned: dict = {}
            anything = self._collect(file, scope, assigned, {file.rel})
            self._scopes[key] = assigned, anything
        return self._scopes[key]

    def _collect(self, file: PhpFile, scope: Func, assigned: dict, read: set) -> bool:
        tree = file.tree
        root = tree.root if scope is file.top else scope.node.child_by_field_name("body")
        anything = False
        for node, _ in _preorder(root) if root is not None else ():
            kind = node.type
            targets, value = [], None
            if kind in ("assignment_expression", "augmented_assignment_expression",
                        "reference_assignment_expression"):
                targets, value = [node.child_by_field_name("left")], node.child_by_field_name("right")
                if kind == "reference_assignment_expression" and value is not None and value.type == "variable_name":
                    # `$r = &$h`: what is put in `$r` later is in `$h` too
                    assigned.setdefault(node_text(tree, value)[1:], []).append((file, scope, targets[0]))
            elif kind == "foreach_statement":
                parts = [c for c in node.named_children if c.type != "comment"]
                if len(parts) > 2:
                    value, targets = parts[0], parts[1:-1]
            elif kind == "by_ref" and node.parent.type == "anonymous_function_use_clause":
                if self.project.scope_at(file, node.parent.parent.parent) is not scope:
                    continue        # it shares the variable of the function around it, which is asked itself
                name = node_text(tree, node).lstrip("& $")
                body = node.parent.parent.child_by_field_name("body")
                inner = self.project.scope_at(file, body) if body is not None else scope
                if inner is scope or not inner.closure:
                    assigned.setdefault(name, []).append((file, scope, None))
                else:       # what the closure puts in it, seen from inside
                    within, sent = self._assigned(file, inner)
                    assigned.setdefault(name, []).extend(within.get(name, ()))
                    anything = anything or sent
            elif kind in ("member_call_expression", "scoped_call_expression"):
                self._by_reference(file, scope, node, assigned)
            elif kind == "function_call_expression":
                self._by_reference(file, scope, node, assigned)
                function = node.child_by_field_name("function")
                name = node_text(tree, function).rpartition("\\")[2].lower() if function is not None else ""
                given = [a.named_children[-1] for a in _arguments(node) if a.type == "argument" and a.named_children]
                sent = name in ("extract", "parse_str", "mb_parse_str", "import_request_variables") \
                    and (name == "import_request_variables" or len(given) < 2 or name == "extract") \
                    and self._request_text(tree, given)
                anything = anything or sent
                if name in ("parse_str", "mb_parse_str") and len(given) > 1 \
                        and (self._request_text(tree, given[:1]) or "php://input" in node_text(tree, given[0])
                             or given[0].type == "variable_name"):
                    assigned.setdefault(node_text(tree, given[1])[1:], []).append((file, scope, None))
                for at in tables.BY_REF.get(name, ()):
                    others = [g for i, g in enumerate(given) if i != at]
                    if at < len(given) and others:
                        assigned.setdefault(node_text(tree, given[at])[1:], []).extend(
                            (file, scope, g) for g in others)
            elif kind == "dynamic_variable_name" and b"$_" in tree.text:
                # `$$k = $v` with a name that is not written, in this scope
                holder = node.parent
                if holder is not None and holder.type == "assignment_expression" \
                        and holder.child_by_field_name("left") == node and self.project.scope_at(file, node) is scope \
                        and not any(c.type == "string" for c in node.named_children):
                    anything = True
            elif kind in _INCLUDES and scope is file.top:
                target = self.project.include_target(node, file)
                if target in self.project.files and target not in read:
                    if len(read) > _INCLUDED:
                        return True
                    read.add(target)
                    other = self.project.files[target]
                    anything = self._collect(other, other.top, assigned, read) or anything
            for target in targets:
                if target is None or value is None:
                    continue
                for part, _ in _preorder(target):
                    if part.type == "variable_name":
                        assigned.setdefault(node_text(tree, part)[1:], []).append((file, scope, value))
                        if part == target or target.type != "subscript_expression":
                            continue
                        break
        return anything

    def _by_reference(self, file: PhpFile, scope: Func, call: Node, assigned: dict) -> None:
        """A variable that a function of the project takes by reference may be given anything there."""
        arguments = [a for a in _arguments(call) if a.type == "argument" and a.named_children]
        if not any(a.named_children[-1].type == "variable_name" for a in arguments):
            return
        target = self.project.resolve_call(call, scope)
        if target.kind == "project" and target.func is not None:
            for param, argument in zip(target.func.params, arguments):
                if param.by_ref and argument.named_children[-1].type == "variable_name":
                    assigned.setdefault(node_text(file.tree, argument.named_children[-1])[1:], []).append(
                        (file, scope, None))

    def _request_text(self, tree, nodes: list) -> bool:
        return any(part.type == "variable_name" and node_text(tree, part)[1:] in _REQUEST
                   for node in nodes for part, _ in _preorder(node))


def _path(node: Node) -> list:
    """The node and what is around it, outermost first: three levels, which `_by_ref` looks at."""
    out = [node]
    while out[0].parent is not None and len(out) < 4:
        out.insert(0, out[0].parent)
    return out
