"""Whether the client hands in a value: asked about the hash that `password_verify` compares with, which proves
nothing when the client chose it (design: "Login", plain pages).

It follows assignments in one function or file (and the files it includes by name), the parameters back to the calls,
and the functions of the project that give back what they are given. What a database returns is not the client's.
"""
from __future__ import annotations

from tree_sitter import Node

from checks.php import tables
from checks.php.parse import _preorder, node_text
from checks.php.project import _CALLS, _INCLUDES, Budget, Func, PhpFile, Project, _arguments, _literal

_REQUEST = frozenset({"_GET", "_POST", "_REQUEST", "_COOKIE", "_FILES", "HTTP_GET_VARS", "HTTP_POST_VARS",
                      "HTTP_COOKIE_VARS", "HTTP_RAW_POST_DATA", "GLOBALS"})
_READS = frozenset({"getallheaders", "apache_request_headers", "filter_input", "filter_input_array"})
# these give back what they are given, changed or not
_KEEPS = frozenset("""
    trim ltrim rtrim strval stripslashes addslashes base64_decode base64_encode json_decode urldecode rawurldecode
    substr mb_substr str_replace str_ireplace preg_replace strtolower strtoupper htmlspecialchars htmlentities
    html_entity_decode htmlspecialchars_decode explode implode password_hash crypt md5 sha1 hash hash_hmac sprintf
    array_values array_shift array_pop current reset end next array_merge array_slice array_column unserialize
    hex2bin pack str_pad strrev strtr nl2br strip_tags utf8_decode utf8_encode iconv mb_convert_encoding
    str_split strstr strrchr filter_var array_map array_filter constant""".split())
_DEPTH = 6
_NODES = 20_000         # of one question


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

    def by_client(self, file: PhpFile, scope: Func, node: Node, seen: frozenset = frozenset()) -> bool:
        """True too when the question is too long to answer: one counter is for all of it."""
        if not self.asking:
            self.left = _NODES
            if self.budget is not None and self.budget.spent():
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
                return True
            kind = part.type
            if kind == "variable_name":
                if self._variable(file, scope, node_text(tree, part)[1:], seen):
                    return True
            elif kind == "subscript_expression" and part.named_children:
                base = part.named_children[0]
                if node_text(tree, base) == "$_SERVER":
                    key = _literal(tree, part.named_children[-1])
                    if key is None or key.startswith(("HTTP_", "PHP_AUTH", "QUERY", "REQUEST", "PATH_")):
                        return True
                else:
                    todo.append(base)       # `$hashes[$_POST['name']]`: the client only chooses among them
            elif kind in ("member_access_expression", "nullsafe_member_access_expression"):
                holder = part.child_by_field_name("object")
                if node_text(tree, holder) == "$this":
                    if self._property(file, scope, node_text(tree, part), seen):
                        return True
                else:
                    todo.append(holder)
            elif kind in _CALLS:
                if self._call(file, scope, part, seen):
                    return True
            elif kind == "assignment_expression":
                todo.append(part.child_by_field_name("right"))
            elif kind == "conditional_expression":
                todo += [c for c in (part.child_by_field_name("body"), part.child_by_field_name("alternative")) if c]
            else:
                todo += part.named_children
        return False

    def _call(self, file: PhpFile, scope: Func, call: Node, seen: frozenset) -> bool:
        tree = file.tree
        values = [a.named_children[-1] for a in _arguments(call) if a.type == "argument" and a.named_children]
        target = self.project.resolve_call(call, scope)
        if target.kind == "project" and target.func is not None:
            func = target.func
            body = func.node.child_by_field_name("body")
            if body is None or func in seen or len(seen) >= _DEPTH:
                return bool(values)
            inner = self.project.files[func.file]
            given = frozenset(p.name for i, p in enumerate(func.params)
                              if i < len(values) and self.by_client(file, scope, values[i], seen))
            marked = seen | {func} | {(func, name) for name in given}
            if func not in self._returns:
                self._returns[func] = [n.named_children[0] for n, _ in _preorder(body) if n.type == "return_statement"
                                       and n.named_children and self.project.scope_at(inner, n) is func]
            return any(self.by_client(inner, func, value, marked) for value in self._returns[func])
        function = call.child_by_field_name("function")
        if call.type != "function_call_expression" or function is None:
            return False
        name = node_text(tree, function).rpartition("\\")[2].lower()
        if name == "compact":
            return any(self._variable(file, scope, _literal(tree, v) or "_GET", seen) for v in values)
        if name in _READS or name == "file_get_contents" and values \
                and (_literal(tree, values[0]) or "").startswith("php://"):
            return True
        return name in _KEEPS and any(self.by_client(file, scope, v, seen) for v in values)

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
        if name in ("_SESSION", "_ENV", "_SERVER", "this"):
            return False
        key = (scope, name)
        if key in seen:
            return scope is not file.top      # a parameter that a call gave a value of the client
        if len(seen) > 40:
            return True
        seen = seen | {key}
        assigned, anything = self._assigned(file, scope)
        if anything:
            return True
        if any(v is None or self.by_client(f, s, v, seen) for f, s, v in assigned.get(name, ())):
            return True
        if scope is not file.top and scope not in self._globals:
            self._globals[scope] = " ".join(node_text(file.tree, n) for n, _ in _preorder(scope.node)
                                            if n.type == "global_declaration")
        if scope is not file.top and "$" + name in self._globals[scope]:
            return self._variable(file, file.top, name, seen)
        position = next((i for i, p in enumerate(scope.params) if p.name == name), None)
        if position is None or scope is file.top:
            return False
        if scope.closure:
            return True
        sites = self._calls(scope.name.lower())
        if not sites or scope.name.lower() in self._callables():
            return True     # who calls it, and with what, is not seen
        return any(any(a.type != "argument" for a in _arguments(call))
                   or any(c.type == "variadic_unpacking" for a in _arguments(call) for c in a.named_children)
                   or position < len(values)
                   and self.by_client(f, self.project.scope_at(f, call), values[position], seen)
                   for f, call in sites
                   for values in [[a.named_children[-1] for a in _arguments(call) if a.named_children]])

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
            elif kind == "foreach_statement":
                parts = [c for c in node.named_children if c.type != "comment"]
                if len(parts) > 2:
                    value, targets = parts[0], parts[1:-1]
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
                    if at < len(given) and others and self._request_text(tree, others):
                        assigned.setdefault(node_text(tree, given[at])[1:], []).extend(
                            (file, scope, g) for g in others if "_" in node_text(tree, g))
            elif kind == "dynamic_variable_name" and b"$_" in tree.text:
                # `$$k = $v` with a name that is not written, in this scope
                holder = node.parent
                if holder is not None and holder.type == "assignment_expression" \
                        and holder.child_by_field_name("left") == node and self.project.scope_at(file, node) is scope \
                        and not any(c.type == "string" for c in node.named_children):
                    anything = True
            elif kind in _INCLUDES and scope is file.top and len(read) < 20:
                target = self.project.include_target(node, file)
                if target in self.project.files and target not in read:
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
        return any(part.type == "variable_name" and node_text(tree, part)[1:] in _REQUEST | {"_SERVER"}
                   for node in nodes for part, _ in _preorder(node))
