"""Every place where a project writes `$_SESSION`, and whether a passed `password_verify` comes before it in the
same function or file (design: "Login", plain pages).

What is not clearly a read is a write: a wrong "read" here makes an open page look protected.
"""
from __future__ import annotations

import re
from typing import NamedTuple

from tree_sitter import Node

from checks.php import tables
from checks.php.client_values import ClientValues
from checks.php.files import read
from checks.php.harmless import Settled
from checks.php.parse import _preorder, node_text
from checks.php.project import _CALLS, _FUNCTIONS, Budget, Func, PhpFile, Project, _arguments, _literal

# what a file must hold for any write below to be in it
_MARKS = re.compile(rb"_SESSION|GLOBALS|session_decode|session_register|\bextract\b|parse_str|\beval\b|\$\$|\$\{"
                    rb"|import_request_variables|create_function|\bassert\b|preg_replace|preg_filter|ereg_replace"
                    rb"|[\"']\s*\.\s*[\"']|session_set_save_handler|session_module_name|session\.save_handler"
                    # what may call a function by a name that is not written
                    rb"|\$\w+\s*\(|[\])}]\s*\(|call_user_func|forward_static|array_map|array_filter|array_reduce"
                    rb"|array_walk|usort|uasort|uksort|preg_replace_callback|iterator_apply", re.I)
_ALL_CALLS = frozenset({"extract", "eval", "session_decode", "session_register", "import_request_variables"})
# a string that names one of these can be called: `$f = 'extract'; $f($_POST);`
_CALLABLE = _ALL_CALLS | {"parse_str", "mb_parse_str", "create_function", "session_set_save_handler",
                           "session_module_name"}
# a handler of the project's own decides what a session holds
_HANDLERS = frozenset({"session_set_save_handler", "session_module_name"})
_REPLACERS = frozenset({"preg_replace", "preg_filter", "mb_ereg_replace", "mb_eregi_replace"})
_WRITES = re.compile(r"_SESSION|GLOBALS|session_decode|session_register|extract|parse_str|import_request", re.I)
_ALIASED = re.compile(rb"\buse\s+(?:function\b|[\\\w]*\{[^}]*\bfunction\b)", re.I)
_MODIFIERS = re.compile(r"[^a-zA-Z0-9\s\\]([a-zA-Z]*)$")
_SUPER = frozenset({"_SESSION", "HTTP_SESSION_VARS", "GLOBALS"})
_BY_REF_METHODS = frozenset({"bindparam", "bindcolumn", "bind_result", "bindresult"})
# a value under one of these is only read
_READERS = frozenset({
    "binary_expression", "unary_op_expression", "echo_statement", "print_intrinsic", "encapsed_string",
    "heredoc_body", "conditional_expression", "cast_expression", "expression_statement", "sequence_expression",
    "clone_expression", "throw_expression", "if_statement", "else_if_clause", "while_statement", "do_statement",
    "for_statement", "switch_statement", "case_statement", "match_expression", "match_condition_list",
    "match_conditional_expression", "match_default_expression", "exit_statement", "object_creation_expression",
    "include_expression", "include_once_expression", "require_expression", "require_once_expression"})
_BRACKETS = 60      # deeper than this around a variable, it is taken to be written
_LISTS = frozenset({"program", "compound_statement", "colon_block", "case_statement",
                    "default_statement"})


def _fold(tree, node: Node) -> str | None:
    """The text of a string, or of strings that are joined, or None."""
    out, todo = [], [node]
    while todo:
        part = todo.pop()
        while part is not None and part.type == "parenthesized_expression" and part.named_children:
            part = part.named_children[0]
        if part is None or len(out) > 40:
            return None
        if part.type == "binary_expression":
            operator = part.child_by_field_name("operator")
            if operator is None or operator.type != ".":
                return None
            todo += [part.child_by_field_name("right"), part.child_by_field_name("left")]
        elif part.type in ("string", "encapsed_string"):
            for child in part.named_children:
                text = node_text(tree, child)
                if child.type == "string_content":
                    out.append(text)
                elif child.type == "escape_sequence" and len(text) == 2 and text[1] in "\\'\"$":
                    out.append(text[1])
                else:
                    return None
        else:
            return None
    return "".join(out)


class Write(NamedTuple):
    key: str | None     # None: any key
    file: str
    line: int
    verified: bool      # after a passed password_verify


class SessionWrites:
    def __init__(self, project: Project, budget: Budget | None = None):
        self.project = project
        self.sent = ClientValues(project, budget)
        self.settled = Settled(project, self)
        self._assigned: dict = {}           # (file, start of the scope) -> name -> what is put into it
        self.writes: list[Write] = []
        self._guards: dict = {}             # block -> where its first password guard starts
        self.unsure: list[str] = []         # why code that was not read may write it
        for rel, file in sorted(project.files.items()):
            if _MARKS.search(file.tree.text):
                self._file(rel, file)
        for rel, span in project.unread:
            file = project.files.get(rel)
            lines = file.tree.text.split(b"\n")[span.start_line - 1:span.end_line] if file else []
            if _MARKS.search(b"\n".join(lines)):
                self.unsure.append(f"code that was not read may write the session ({rel}:{span.start_line})")
        if project.not_read:
            self.unsure.append(f"{len(project.not_read)} files were not read in full and may write the session")
        for path in project.found.skipped:
            if _MARKS.search(read(path)[0].encode("utf-8", errors="replace")):
                self.unsure.append(f"a file in a folder that is not checked may write the session ({path.name})")
                break
        if project.found.unlisted:
            self.unsure.append("folders that could not be opened may write the session")
        self._by_key: dict = {}

    def doubt(self, key: str) -> str | None:
        """Why a test of this key proves no login, or None when every write of it follows a passed password_verify."""
        if key not in self._by_key:
            self._by_key[key] = self._doubt(key)
        return self._by_key[key]

    def _doubt(self, key: str) -> str | None:
        if self.unsure:
            return self.unsure[0]
        found = [w for w in self.writes if w.key in (key, None)]
        if not found:
            return f"no write of the session key '{key}' was found"
        bad = next((w for w in found if not w.verified), None)
        if bad is None:
            return None
        what = f"the session key '{key}'" if bad.key == key else "the whole session, or a computed key,"
        return f"{what} is written without a password_verify before it ({bad.file}:{bad.line})"

    # ------------------------------------------------------------ finding writes

    def _file(self, rel: str, file: PhpFile) -> None:
        tree = file.tree
        jumps = b"goto" in tree.text.lower()
        aliased = _ALIASED.search(tree.text) is not None
        path: list = []     # the node and all around it; asking the tree for a parent is slow in wide code
        for node, depth in _preorder(tree.root):
            del path[depth:]
            path.append(node)
            kind = node.type
            if kind in ("variable_name", "dynamic_variable_name"):
                name = node_text(tree, node)[1:] if kind == "variable_name" else None
                if name is None and node.named_children:
                    name = _fold(tree, node.named_children[-1])
                if name in _SUPER:
                    found = self._access(file, path, name == "GLOBALS")
                    if found is not None:
                        self._add(file, path[:found[1] + 1], found[0], jumps)
                # `$$name` cannot reach a superglobal inside a function
                elif kind == "dynamic_variable_name" and name is None \
                        and (path[-2].type == "global_declaration"      # `global $$k;` brings in any global
                             or self.project.scope_at(file, node) is file.top
                             and self._access(file, path, False, True)):
                    self._add(file, path, None, jumps)
            elif kind == "function_call_expression":
                called = self._called_name(file, node, aliased)
                if called in _HANDLERS or called == "ini_set" and self._sets_handler(file, node):
                    self.unsure.append(f"a session handler of the project's own decides what the session holds "
                                       f"({file.rel}:{node.start_point[0] + 1})")
                if self._runs_anything(file, node, aliased) or self._unknown_call(file, node):
                    self._add(file, path, None, jumps)
            elif kind in ("string", "encapsed_string", "binary_expression"):
                text = _fold(tree, node)
                if text is not None and text.lstrip("\\").lower() in _CALLABLE and self._may_be_called(path):
                    self._add(file, path, None, jumps)

    def _called_name(self, file: PhpFile, node: Node, aliased: bool) -> str:
        function = node.child_by_field_name("function")
        if function is None or function.type not in ("name", "qualified_name", "relative_name"):
            return ""
        if aliased:
            target = self.project.resolve_call(node, self.project.scope_at(file, node))
            if target.kind == "builtin":
                return target.name.lstrip("\\").lower()
        return node_text(file.tree, function).lstrip("\\").lower()

    def _sets_handler(self, file: PhpFile, node: Node) -> bool:
        given = [a.named_children[-1] for a in _arguments(node) if a.named_children]
        return bool(given) and (_literal(file.tree, given[0]) or "session.save_handler") == "session.save_handler"

    # ------------------------------------------------------------ calls by a name that is not written

    def _unknown_call(self, file: PhpFile, node: Node) -> bool:
        """Whether a call runs a function whose name is not known from constants: it may be `session_decode`."""
        function = node.child_by_field_name("function")
        if function is None:
            return False
        arguments = _arguments(node)
        values = [a.named_children[-1] for a in arguments if a.named_children]
        if function.type in ("name", "qualified_name", "relative_name"):
            name = node_text(file.tree, function).rpartition("\\")[2].lower()
            at = tables.CALLBACKS.get(name)
            if at is None or name in _REPLACERS or len(values) < 2 and name.startswith(("call_", "forward_")):
                return False
            if not isinstance(at, int) or at >= len(values):
                return False
            function = values[at]
            if function.type == "null":
                return False
        elif not values:
            return False        # nothing to read a session from, and nothing to extract
        scope = self.project.scope_at(file, node)
        self._left = 200
        return not self._named(file, scope, function, set())

    def _named(self, file: PhpFile, scope: Func, node: Node | None, seen: set) -> bool:
        """Whether what is called is known not to be one of the functions that write any variable."""
        self._left -= 1
        if node is None or self._left < 0:
            return False
        tree = file.tree
        kind = node.type
        if kind == "parenthesized_expression":
            return self._named(file, scope, node.named_children[0] if node.named_children else None, seen)
        if kind in ("anonymous_function", "arrow_function", "object_creation_expression", "null", "integer",
                    "boolean"):
            return True
        if kind == "array_creation_expression":
            return len(node.named_children) == 2        # a method
        if kind == "function_call_expression":          # `strlen(...)`, a callable of a written function
            written = node.child_by_field_name("function")
            arguments = node.child_by_field_name("arguments")
            return written is not None and written.type in ("name", "qualified_name") and arguments is not None \
                and any(c.type == "variadic_placeholder" for c in arguments.named_children) \
                and node_text(tree, written).lstrip("\\").lower() not in _CALLABLE
        if kind in ("member_call_expression", "scoped_call_expression"):
            return False
        text = _fold(tree, node)
        if text is not None:
            return text.lstrip("\\").lower() not in _CALLABLE
        if kind in ("encapsed_string", "binary_expression"):
            start, end = self._edges(tree, node)
            start = start.lstrip("\\").lower()
            return bool(start) and not any(c.startswith(start) or start.startswith(c) for c in _CALLABLE) \
                or bool(end) and not any(c.endswith(end.lower()) or end.lower().endswith(c) for c in _CALLABLE)
        if kind == "conditional_expression":
            return all(self._named(file, scope, node.child_by_field_name(f) or node.child_by_field_name("condition"),
                                   seen) for f in ("body", "alternative"))
        if kind == "match_expression":
            block = node.child_by_field_name("body")
            arms = [a.child_by_field_name("return_expression") for a in (block.named_children if block else ())
                    if a.type != "comment"]
            return bool(arms) and all(self._named(file, scope, a, seen) for a in arms)
        if kind == "subscript_expression" and node.named_children:
            return self._elements(file, scope, node.named_children[0], seen)
        if kind == "variable_name":
            return self._variable(file, scope, node_text(tree, node)[1:], seen, self._named)
        return False

    def _edges(self, tree, node: Node) -> tuple[str, str]:
        """(the written start, the written end) of a built string."""
        parts, todo = [], [node]
        while todo and len(parts) < 40:
            part = todo.pop()
            if part.type == "binary_expression" and node_text(tree, part.child_by_field_name("operator")) == ".":
                todo += [part.child_by_field_name("right"), part.child_by_field_name("left")]
            elif part.type in ("string", "encapsed_string"):
                parts += [node_text(tree, c) if c.type == "string_content" else None for c in part.named_children]
            else:
                parts.append(None)
        if todo:
            return "", ""
        return (parts[0] if parts else None) or "", (parts[-1] if parts else None) or ""

    def _elements(self, file: PhpFile, scope: Func, base: Node, seen: set) -> bool:
        """Whether every element of an array is known not to be one of them."""
        def element(file, scope, value, seen) -> bool:
            if value.type == "array_creation_expression":
                return all(e.named_children and element(file, scope, e.named_children[-1], seen)
                           for e in value.named_children if e.type != "comment")
            return self._named(file, scope, value, seen)
        if base.type != "variable_name":
            return False
        return self._variable(file, scope, node_text(file.tree, base)[1:], seen, element)

    def _variable(self, file: PhpFile, scope: Func, name: str, seen: set, holds) -> bool:
        key = (file.rel, scope.node.start_byte, name)
        if key in seen:
            return True
        seen.add(key)
        if len(seen) > 20 or name in ("_GET", "_POST", "_REQUEST", "_COOKIE", "_SERVER", "_SESSION", "GLOBALS"):
            return False
        position = next((i for i, p in enumerate(scope.params) if p.name == name), None) \
            if scope is not file.top else None
        values, known, _ = self.settled.lookup(file, scope, file.rel, name)
        if not known or not values and position is None \
                or holds == self._named and self.settled.built(file, scope, file.rel, name):
            return False
        if not all(value is not None and holds(where, self.project.scope_at(where, value), value, seen)
                   for value, where in values):
            return False
        if position is None:
            return True
        sites = [] if scope.closure else self.sent._calls(scope.name.lower())
        if not sites or len(sites) >= 50:
            return False
        for other, call in sites:
            given = [a.named_children[-1] for a in _arguments(call) if a.named_children]
            if position >= len(given) or not holds(other, self.project.scope_at(other, call), given[position], seen):
                return False
        return True

    def _runs_anything(self, file: PhpFile, node: Node, aliased: bool) -> bool:
        """Whether a call by name may write any variable: `extract`, `eval`, or code in a string."""
        tree = file.tree
        function = node.child_by_field_name("function")
        if function is None or function.type not in ("name", "qualified_name", "relative_name"):
            return False
        name = node_text(tree, function).lstrip("\\").lower()
        if aliased:
            target = self.project.resolve_call(node, self.project.scope_at(file, node))
            if target.kind == "builtin":
                name = target.name.lstrip("\\")
        arguments = _arguments(node)
        if name in _ALL_CALLS or name in ("parse_str", "mb_parse_str") and len(arguments) < 2:
            return True
        values = [a.named_children[-1] for a in arguments if a.type == "argument" and a.named_children]
        if not values:
            return False
        texts = [_fold(tree, v) for v in values]
        if name == "create_function":
            return any(t is None or _WRITES.search(t) is not None for t in texts)
        if name == "assert":        # a string is code, up to PHP 7
            first = values[0]
            if texts[0] is not None:
                return _WRITES.search(texts[0]) is not None
            return first.type in ("variable_name", "encapsed_string", "subscript_expression") \
                or first.type == "binary_expression" and node_text(tree, first.child_by_field_name("operator")) == "."
        if name in _REPLACERS:
            if name.startswith("mb_"):
                return len(texts) > 3 and (texts[3] is None or "e" in texts[3])
            found = _MODIFIERS.search(texts[0]) if texts[0] else None
            return found is not None and "e" in found.group(1)
        return False

    def _may_be_called(self, path: list) -> bool:
        """Whether a string stands where it can be kept and called: not where it is only compared or is a key."""
        for at in range(len(path) - 1, max(0, len(path) - 6), -1):
            node, parent = path[at], path[at - 1]
            kind = parent.type
            if kind == "array_element_initializer" and len(parent.named_children) > 1 \
                    and parent.named_children[0] == node:
                return False        # a key
            if kind in ("parenthesized_expression", "array_element_initializer", "array_creation_expression",
                        "conditional_expression"):
                continue
            if kind == "binary_expression":
                operator = parent.child_by_field_name("operator")
                if operator is not None and operator.type == "??":
                    continue
                return False
            return kind in ("argument", "assignment_expression", "return_statement", "property_element",
                            "const_element", "static_variable_declaration", "arrow_function")
        return True

    def _add(self, file: PhpFile, path: list, key: str | None, jumps: bool) -> None:
        node = path[-1]
        verified = not jumps and not file.tree.is_unread(node) and self._verified(file, path)
        self.writes.append(Write(key, file.rel, node.start_point[0] + 1, verified))

    def _access(self, file: PhpFile, path: list, global_array: bool, dynamic: bool = False):
        """(key, place in `path` of what is written) when this use of `$_SESSION` or `$GLOBALS` may write the session,
        else None."""
        tree = file.tree
        keys: list = []
        node, at = path[-1], len(path) - 1
        current = node
        while at:
            parent = path[at - 1]
            kind = parent.type
            first = kind in ("subscript_expression", "member_access_expression",
                             "nullsafe_member_access_expression") and parent.named_children[0] == current
            if kind == "subscript_expression" and first:
                index = parent.named_children[1] if len(parent.named_children) > 1 else None
                keys.append(None if index is None else _literal(tree, index))
            elif first:
                keys.append(".")        # a property of what the key holds, which can create it
            else:
                break
            current, at = parent, at - 1
        if global_array:
            if keys and keys[0] is not None and keys[0] not in ("_SESSION", "HTTP_SESSION_VARS"):
                return None
            keys = keys[1:]
        key = None if dynamic or not keys or keys[0] == "." else keys[0]
        written = key, at
        # climb out of brackets and of lists, which may be what is assigned to
        climbed = 0
        while at and path[at - 1].type in ("array_element_initializer", "pair", "array_creation_expression",
                                          "list_literal", "parenthesized_expression"):
            climbed += 1
            if path[at - 1].type == "list_literal" or climbed > _BRACKETS:
                return written
            current, at = path[at - 1], at - 1
        if not at:
            return written
        parent = path[at - 1]
        kind = parent.type
        if kind == "unset_statement":
            return None
        if kind == "assignment_expression":
            if parent.child_by_field_name("left") != current:
                return None
            right = parent.child_by_field_name("right")
            # `null` sets nothing that isset or empty would see, and an empty array holds no key
            text = node_text(tree, right).lower().replace(" ", "") if right is not None and \
                right.end_byte - right.start_byte < 12 else ""
            if text == "null" or not keys and text in ("[]", "array()"):
                return None
            return written
        if kind == "augmented_assignment_expression":
            return written if parent.child_by_field_name("left") == current else None
        if kind == "foreach_statement":
            source = next((c for c in parent.named_children if c.type != "comment"), None)
            body = parent.child_by_field_name("body")
            if current == source:
                by_ref = any(n.type == "by_ref" for c in parent.named_children if c != body and c != source
                             for n, _ in _preorder(c))
                return written if by_ref else None
            return None if current == body else written
        if kind == "return_statement":
            func = self.project.scope_at(file, node)
            return written if any(c.type == "reference_modifier" for c in func.node.children) else None
        if kind == "argument":
            return written if self._by_ref(file, path[:at], not keys) else None
        if kind == "subscript_expression":
            return None     # used as a key
        if kind in ("member_call_expression", "nullsafe_member_call_expression"):
            return None     # a method of what the key holds
        return None if kind in _READERS else written

    def _by_ref(self, file: PhpFile, path: list, whole: bool) -> bool:
        """Whether the call may write what it is given here. `whole`: it is given the whole session."""
        argument = path[-1]
        if any(c.type in ("reference_modifier", "variadic_unpacking") for c in argument.children):
            return True
        call = path[-3] if len(path) > 2 else None
        if call is None or call.type not in _CALLS:
            return True
        tree = file.tree
        given = _arguments(call) if path[-2].named_child_count <= _BRACKETS else []
        if not given:
            return True
        at = given.index(argument) if argument in given else 0
        written = call.child_by_field_name("function") or call.child_by_field_name("name")
        if call.type == "object_creation_expression":
            written = call.named_children[0] if call.named_children else None
            named = written is not None and written.type in ("name", "qualified_name", "anonymous_class",
                                                            "relative_name")
        else:
            named = written is not None and written.type in ("name", "qualified_name", "relative_name")
        if call.type == "scoped_call_expression":
            holder = call.child_by_field_name("scope")
            named = named and holder is not None and holder.type in ("name", "qualified_name", "relative_name",
                                                                    "relative_scope")
        name = node_text(tree, written).rpartition("\\")[2].lower() if written is not None else ""
        if call.type == "function_call_expression" and name in ("isset", "empty", "unset"):
            return False
        target = self.project.resolve_call(call, self.project.scope_at(file, call))
        if target.func is not None and target.kind in ("project", "closure"):
            params = target.func.params
            by_name = argument.child_by_field_name("name") is not None
            return any(p.by_ref for i, p in enumerate(params) if by_name or i == at or p.variadic and i <= at)
        if not named:
            return True     # what is called cannot be named, so nothing says it takes a copy
        if call.type == "function_call_expression" and target.kind == "builtin":
            name = target.name.rpartition("\\")[2]      # `use function array_push as add`
            if name in tables.REORDERS or name in ("array_push", "array_unshift", "array_shift", "array_pop",
                                                   "array_splice", "shuffle", "reset", "end", "next", "prev",
                                                   "each", "current", "key", "array_walk", "array_walk_recursive",
                                                   "array_multisort"):
                return name not in ("current", "key") and at == 0 or name == "array_multisort"
            if name in tables.BY_REF_REST:
                return True
            if name in tables.BY_REF:
                return at in tables.BY_REF[name]
            return not self.project.is_php_function(name)       # a function of code that was not read
        # a method or constructor that is not certain: the whole session, or a name that takes by reference
        return whole or name in _BY_REF_METHODS or name in self.project._byref

    # ------------------------------------------------------------ password_verify before it

    def _verified(self, file: PhpFile, path: list) -> bool:
        for at in range(len(path) - 1, 0, -1):
            current, parent = path[at], path[at - 1]
            if current.type in _FUNCTIONS or len(path) - at > _BRACKETS:
                return False
            if parent.type == "if_statement" and current == parent.child_by_field_name("body"):
                if self._passes(file, parent.child_by_field_name("condition"), True):
                    return True
            elif parent.type in ("else_if_clause", "else_clause") and at > 1 \
                    and current == parent.child_by_field_name("body"):
                statement = path[at - 2]
                if parent.type == "else_if_clause" and self._passes(file, parent.child_by_field_name("condition"),
                                                                    True):
                    return True
                for clause in [statement, *statement.children_by_field_name("alternative")][:_BRACKETS]:
                    if clause == parent:
                        break
                    if self._passes(file, clause.child_by_field_name("condition"), False):
                        return True
            if parent.type in _LISTS and self._guard(file, parent) < current.start_byte:
                return True
        return False

    def _guard(self, file: PhpFile, block: Node) -> int:
        """The end of the first `if (!password_verify(...)) { leave }` of a block; past everything when none."""
        key = (file.rel, block.start_byte, block.end_byte, block.type)
        if key not in self._guards:
            self._guards[key] = next(
                (s.end_byte - 1 for s in block.named_children if s.type == "if_statement"
                 and self._passes(file, s.child_by_field_name("condition"), False)
                 and self._goes(file, s.child_by_field_name("body"))), 1 << 62)
        return self._guards[key]

    def _passes(self, file: PhpFile, condition: Node | None, when: bool) -> bool:
        """Whether the condition being `when` means that password_verify returned true."""
        if condition is None or condition.end_byte - condition.start_byte > 2000:
            return False
        tree = file.tree
        kind = condition.type
        if kind == "parenthesized_expression":
            return self._passes(file, condition.named_children[0], when)
        if kind == "unary_op_expression":
            return condition.children[0].type == "!" and self._passes(file, condition.named_children[-1], not when)
        if kind == "binary_expression":
            operator = node_text(tree, condition.child_by_field_name("operator")).lower()
            sides = [condition.child_by_field_name("left"), condition.child_by_field_name("right")]
            if operator in ("&&", "and", "||", "or"):
                either = (operator in ("&&", "and")) == when    # one side being `when` is enough to know both ways
                found = [self._passes(file, side, when) for side in sides]
                return any(found) if either else all(found)
            if operator in ("===", "==", "!==", "!="):
                texts = [node_text(tree, side).lower() for side in sides]
                for side, other in ((sides[0], texts[1]), (sides[1], texts[0])):
                    if other in ("true", "false"):
                        equal = (operator in ("===", "==")) == when
                        # "is not false" is not "true": `password_verify() !== false` is, as it gives a bool
                        return self._passes(file, side, (other == "true") == equal)
            return False
        if kind != "function_call_expression" or not when:
            return False
        function = condition.child_by_field_name("function")
        if function is None or node_text(tree, function).lstrip("\\").lower() != "password_verify":
            return False
        scope = self.project.scope_at(file, condition)
        if self.project.resolve_call(condition, scope).kind != "builtin":
            return False
        values = [a.named_children[-1] for a in _arguments(condition) if a.type == "argument" and a.named_children]
        # a password written in the code is anyone's, and so is a hash that the client hands in
        return len(values) == 2 and _fold(tree, values[0]) is None \
            and not self._written_out(file, scope, values[0]) \
            and not self.sent.by_client(file, scope, values[1])

    def _written_out(self, file: PhpFile, scope: Func, password: Node) -> bool:
        """Whether a variable holds nothing but a text of the code."""
        if password.type != "variable_name":
            return False
        values, known, _ = self.settled.lookup(file, scope, file.rel, node_text(file.tree, password)[1:])
        return known and bool(values) and all(v is not None and _fold(f.tree, v) is not None for v, f in values)

    def _goes(self, file: PhpFile, body: Node | None) -> bool:
        """Whether a branch never goes on to the statement after its `if`."""
        while body is not None and body.type in ("compound_statement", "colon_block"):
            inside = [c for c in body.named_children if c.type != "comment"]
            if any(n.type == "try_statement" for n, _ in _preorder(body)):
                return False
            body = inside[-1] if inside else None
        if body is None:
            return False
        if body.type in ("exit_statement", "return_statement", "continue_statement", "break_statement"):
            return True
        if body.type != "expression_statement" or not body.named_children:
            return False
        inner = body.named_children[0]
        if inner.type == "throw_expression":
            return True
        written = inner.child_by_field_name("function") if inner.type == "function_call_expression" else inner
        return written is not None and node_text(file.tree, written).lstrip("\\").lower() in ("die", "exit")
