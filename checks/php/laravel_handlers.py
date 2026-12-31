"""What a handler itself does: whether it may refuse the request, checks whose result is thrown away, and whether it
is seen to change something."""
from __future__ import annotations

import re
from typing import NamedTuple

from tree_sitter import Node

from checks.php.laravel_syntax import CALLS, Source, body_of, expression, lineage, nodes, params_of, statements
from checks.php.parse import _preorder
from checks.php.project import Func, Project, _arguments, _bare, _value

_THROWS = frozenset({"authorize", "authorizeforuser", "authorizeresource", "authenticate"})
_MAY_STOP = re.compile(rb"\b(?:abort|abort_if|abort_unless|throw|throw_if|throw_unless|exit|die|authorize|redirect)\b|"
                       rb"\bAuth::|\bauth\s*\(|\bGate::|::\s*\w*(?:UNAUTHORIZED|FORBIDDEN)\b")
_LEAVING = frozenset({"if_statement", "conditional_expression", "match_expression", "throw_expression",
                      "switch_statement"})
_GUARDING = frozenset({"abort", "abort_if", "abort_unless", "throw_if", "throw_unless"})
_EXISTING = frozenset({"delete", "destroy", "forcedelete", "truncate", "update", "increment", "decrement",
                       "deletequietly", "updatequietly"})
_COUNTING = frozenset({"increment", "decrement"})
_WRITES = _EXISTING | frozenset({
    "save", "savequietly", "create", "forcecreate", "insert", "insertgetid", "upsert", "updateorcreate",
    "updateorinsert", "firstorcreate", "restore", "attach", "detach", "sync", "put", "forget", "flush", "statement",
    "unprepared", "store", "storeas", "move", "send", "notify", "dispatch", "queue"})
_WRITE_FUNCTIONS = frozenset({"unlink", "file_put_contents", "rmdir", "rename", "copy", "fwrite", "mail", "dispatch"})
_SECRET_STEPS = frozenset({"password_verify", "password_hash", "hash_hmac", "hash_equals", "hash", "bcrypt",
                           "openssl_verify", "attempt", "login", "constructevent"})
_LOADS = frozenset({"find", "findorfail", "first", "firstorfail", "findmany", "sole"})
_MODELS = frozenset({"illuminate\\database\\eloquent\\model", "illuminate\\foundation\\auth\\user",
                     "illuminate\\database\\eloquent\\relations\\pivot"})
_REQUESTS = "illuminate\\foundation\\http\\formrequest"
_REQUEST = frozenset({_REQUESTS, "illuminate\\http\\request", "illuminate\\support\\facades\\request", "request"})
# names of calls that may ask who the visitor is, or stop them, on an object that was not read
_CHECKS = re.compile(r"(?:check|authenticate|authorize|validate|verify|ensure|require|assert|deny|allow)\w*|"
                     r"guest|user(?:orfail)?|can|cannot|cant")
_DEPTH = 3
_NOT_FOUND = frozenset({"illuminate\\database\\eloquent\\modelnotfoundexception",
                        "symfony\\component\\httpkernel\\exception\\notfoundhttpexception"})
# what of a model can change which records it finds: global scopes, its own queries, what runs when one is read
_QUERIES = frozenset({"query", "on", "all", "find", "newquery", "newmodelquery", "newquerywithoutscopes",
                      "newqueryforrestoration", "neweloquentbuilder", "newbasequerybuilder", "newfrombuilder",
                      "newinstance", "registerglobalscopes", "__call", "__callstatic"})
_SCOPE_FROM_OUTSIDE = re.compile(rb"(?<!static::)(?<!self::)(?<!\$this->)\baddGlobalScopes?\s*\(", re.I)
# a stop may be a check: under what it counts as "under a condition"
_CONDITIONS = frozenset({"if_statement", "conditional_expression", "match_expression", "switch_statement",
                         "catch_clause", "for_statement", "foreach_statement", "while_statement", "do_statement"})
_SHORT = frozenset({"??", "||", "&&", "or", "and"})
_REDIRECTS = frozenset({"redirect", "to_route", "back"})
_ANSWERS = re.compile(r"response|json|status|error|deny|fail|abort|view|make|nocontent|header")
_REFUSING = re.compile(r"4\d\d")
_STATUS_LINE = re.compile(r"(?<![\d.])4\d\d(?!\d)")
# where `die` or `exit` alone is a value that is worked out, not the name of something
_VALUES = frozenset({"expression_statement", "binary_expression", "conditional_expression", "return_statement",
                     "match_conditional_expression", "match_default_expression", "parenthesized_expression",
                     "assignment_expression", "argument", "unary_op_expression"})
_FINE_STATUS = frozenset({"HTTP_OK", "HTTP_CREATED", "HTTP_ACCEPTED", "HTTP_NO_CONTENT", "HTTP_MOVED_PERMANENTLY",
                          "HTTP_FOUND", "HTTP_SEE_OTHER", "HTTP_INTERNAL_SERVER_ERROR"})
# what takes rules, and what only passes them on
_RULE_CALLS = frozenset({"validate", "validatewithbag", "validatewith", "validator", "rules", "sometimes", "addrules",
                         "setrules"})
_RULE_PARTS = frozenset({"array_merge", "array_values", "when", "unless"})
_CURRENT_PASSWORD = re.compile(r"(?:^|\|)current_password(?::|\||$)")
_DIES = frozenset({"die", "exit"})        # written like this they are not `exit` statements to the parser
_ASSIGNS = ("assignment_expression", "augmented_assignment_expression", "reference_assignment_expression")


class Does(NamedTuple):
    writes: bool        # it is seen to write or delete something
    existing: bool      # ... among it an existing record that is changed or deleted
    replaces: bool      # ... by more than counting, as a page does that counts its visitors
    secret: bool        # a password or a signature is looked at, or a password is hashed
    by_id: bool         # a record is loaded by what the client sends


def _name(source: Source, node: Node) -> str:
    name = node.child_by_field_name("function" if node.type == "function_call_expression" else "name")
    return source.text(name).lstrip("\\").lower() if name is not None and name.type in ("name", "qualified_name") \
        else ""


def _helper(source: Source, name: str) -> bool:
    """Whether a Laravel helper of this name is meant: the project defines none."""
    return name not in source.project.functions and name not in source.project._doubtful_functions


def _negated(node: Node) -> Node | None:
    if node.type != "unary_op_expression" or not node.children or node.children[0].type != "!":
        return None
    return node.named_children[-1]


def ignored(source: Source, func: Func) -> list[Node]:
    """Statements that ask `Auth::check()` or `Gate::allows()` and throw the answer away."""
    out = []
    for statement in nodes(func.node, "expression_statement"):
        node = expression(statement)
        if node is not None and _negated(node) is not None:
            node = _negated(node)
        if node is not None and node.type == "scoped_call_expression":
            scope, name = node.child_by_field_name("scope"), _name(source, node)
            if name == "check" and source.facade(scope, "auth") or name == "allows" and source.facade(scope, "gate"):
                out.append(statement)
    return out


class _Harmless:
    """What surely does not ask who the visitor is: a plain "not found" for the record of the path that was not
    found."""

    def __init__(self, source: Source, func: Func, is_model):
        self.source, self.is_model = source, is_model
        self.plain = {p.name for p in func.params if (p.type or "").lower() in ("", "int", "string")}
        self.given: dict = {}
        for node in nodes(func.node, *_ASSIGNS):
            self.given.setdefault(source.variable(node.child_by_field_name("left")), []).append(node)
        self._kinds: dict = {}

    def _kind(self, name: str | None) -> str | None:
        """"record" for `Model::find($id)` of a parameter, written once."""
        if name not in self._kinds:
            self._kinds[name] = None
            given = self.given.get(name, ())
            if len(given) == 1 and given[0].type == "assignment_expression":
                base, calls = self.source.chain(given[0].child_by_field_name("right"))
                if base is not None and len(calls) == 1 and base.type in ("name", "qualified_name"):
                    call = calls[0]
                    if call.name == "find" and len(call.args) == 1 and self.is_model(self.source.class_name(base)):
                        key = self.source.variable(call.args[0])
                        if key in self.plain and key not in self.given:
                            self._kinds[name] = "record"
        return self._kinds[name]

    def record(self, node: Node | None) -> bool:
        return self._kind(self.source.variable(node)) == "record"

    def missing(self, node: Node | None) -> bool:
        """`!$x`, `$x === null`, `is_null($x)` or `empty($x)` of a record."""
        node = _bare(node)
        if node is None:
            return False
        if _negated(node) is not None:
            return self.record(_negated(node))
        if node.type == "binary_expression":
            return self._null(node, ("===", "=="))
        if node.type == "function_call_expression":
            _, calls = self.source.chain(node)
            return len(calls) == 1 and calls[0].name in ("is_null", "empty") and len(calls[0].args) == 1 \
                and self.record(calls[0].args[0])
        return False

    def _null(self, node: Node, operators: tuple) -> bool:
        operator = node.child_by_field_name("operator")
        sides = [_bare(node.child_by_field_name(f)) for f in ("left", "right")]
        if operator is None or operator.type not in operators or None in sides:
            return False
        return any(a.type == "null" and self.record(b) for a, b in (sides, sides[::-1]))

    def found(self, node: Node | None) -> bool:
        node = _bare(node)
        if node is not None and node.type == "binary_expression":
            return self._null(node, ("!==", "!="))
        return self.record(node)

    def excused(self, node: Node) -> list[Node]:
        """The plain "not found" answers to such a record: written directly in its `if`, or as `abort_if`. Anything
        else written there is judged like the rest."""
        if node.type == "if_statement":
            condition, body = node.child_by_field_name("condition"), node.child_by_field_name("body")
            if body is None or not self.missing(condition):
                return []
            inner = statements(body) if body.type in ("compound_statement", "colon_block") else [body]
            return [s for s in inner if self._not_found(s)]
        name = _name(self.source, node)
        if name not in ("abort_if", "abort_unless") or not _helper(self.source, name):
            return []
        args = self.source.arguments(node)
        harmless = len(args) > 1 and (self.missing if name == "abort_if" else self.found)(args[0])
        return [node] if harmless and self._is_404(args[1]) and all(map(self._fixed, args[2:])) else []

    def _is_404(self, node: Node | None) -> bool:
        return node is not None and node.type == "integer" and self.source.text(node) == "404"

    def _fixed(self, node: Node | None) -> bool:
        """A value written out: nothing runs to make it."""
        todo = [node]
        for _ in range(100):
            if not todo:
                return True
            part = todo.pop()
            if part is None:
                return False
            if part.type == "array_creation_expression":
                for element in part.named_children:
                    if element.type != "comment":
                        todo += [c for c in element.named_children if c.type != "comment"]
            elif part.type not in ("integer", "boolean", "null") and self.source.literal(part) is None:
                return False
        return False

    def _not_found(self, statement: Node) -> bool:
        """`abort(404)`, `throw` of the framework's "not found", or `return response(..., 404)`."""
        if statement.type == "return_statement":
            return self._answers_404(next((c for c in statement.named_children if c.type != "comment"), None))
        node = expression(statement)
        if node is None:
            return False
        if node.type == "throw_expression":
            made = _bare(next((c for c in node.named_children if c.type != "comment"), None))
            if made is None or made.type != "object_creation_expression":
                return False
            named = next((c for c in made.named_children if c.type in ("name", "qualified_name")), None)
            full = (self.source.class_name(named) or "").lower() if named is not None else ""
            return full in _NOT_FOUND and full not in self.source.project.classes \
                and all(map(self._fixed, self.source.arguments(made)))
        if node.type != "function_call_expression" or _name(self.source, node) != "abort" \
                or not _helper(self.source, "abort"):
            return False
        args = self.source.arguments(node)
        return bool(args) and self._is_404(args[0]) and all(map(self._fixed, args[1:]))

    def _answers_404(self, node: Node | None) -> bool:
        """`response(..., 404)` or `response()->json(..., 404)`, with nothing that runs in it."""
        _, calls = self.source.chain(node)
        if not calls or calls[0].name != "response" or calls[0].node.type != "function_call_expression" \
                or not _helper(self.source, "response"):
            return False
        if len(calls) > 2 or len(calls) == 2 and (calls[0].args or calls[1].name not in ("json", "make")):
            return False
        refused = False
        for place, argument in enumerate(_arguments(calls[-1].node)):
            label, value = argument.child_by_field_name("name"), _value(argument)
            if (self.source.text(label) == "status") if label is not None else place == 1:
                refused = self._is_404(value)
            elif not self._fixed(value):
                return False
        return refused


class Handlers:
    def __init__(self, project: Project):
        self.project = project
        self._doubts: dict = {}
        self._does: dict = {}
        self._stops: dict = {}
        self._plain: dict = {}
        self._outside: bool | None = None

    def source(self, func: Func) -> Source:
        return Source(self.project, self.project.files[func.file])

    def is_model(self, name: str | None) -> bool:
        if name is None:
            return False
        _, outer, _ = lineage(self.project, name)
        return (outer or "").lower() in _MODELS

    def plain_model(self, name: str | None) -> bool:
        """Whether `find` of this model surely finds by the key alone: no global scope, apart from the framework's
        soft deletes, and nothing of the project that changes its queries."""
        if not self.is_model(name):
            return False
        if self._outside is None:
            self._outside = any(_SCOPE_FROM_OUTSIDE.search(file.tree.text) for rel, file in self.project.files.items()
                                if not {"tests", "vendor"} & set(rel.split("/")[:-1]))
        key = name.lower()
        if key not in self._plain:
            lines, _, _ = lineage(self.project, name)
            self._plain[key] = all(
                not (c.unread or c.incomplete or c.conditional)
                and not any(n.type == "attribute_list" for n in c.node.children)
                and all(t.lower() == "laravel\\sanctum\\hasapitokens"
                        or t.lower().startswith("illuminate\\") and t.lower() not in self.project.classes
                        for t in c.traits)
                and not any(m in _QUERIES or m.startswith(("boot", "initialize")) for m in c.methods)
                and not {"builder", "dispatchesEvents"} & set(c.props)
                and b"globalscope" not in self.project.files[c.file].tree.text.lower()
                for c in lines)
        return self._plain[key] and not self._outside

    def _called(self, source: Source, node: Node, func: Func) -> Func | None:
        target = self.project.resolve_call(node, func)
        return target.func if target.kind == "project" else None

    def _of_request(self, source: Source, holder: Node | None, func: Func) -> bool:
        """Whether the holder of a call is the request: its type says so, or it is `request()`."""
        if holder is None:
            return False
        if holder.type == "function_call_expression":
            return _name(source, holder) == "request" and _helper(source, "request")
        if holder.type == "variable_name" and source.text(holder) == "$this":
            name = func.cls.name if func.cls else None
        elif holder.type == "variable_name":
            param = params_of(func).get(source.variable(holder))
            name = param.type if param else None
        elif holder.type in ("name", "qualified_name"):
            name = source.class_name(holder)
        else:
            return False
        if name is None:
            return False
        _, outer, _ = lineage(self.project, name)
        return (outer or "").lower() in _REQUEST

    def _asks(self, source: Source, node: Node, func: Func) -> bool:
        """Whether a call that was not read may ask who the visitor is, or stop them."""
        name = _name(source, node)
        if not _CHECKS.fullmatch(name) or self._called(source, node, func) is not None:
            return False
        if node.type == "function_call_expression":
            return not self.project.is_php_function(name)
        holder = node.child_by_field_name("object") or node.child_by_field_name("scope")
        base = holder
        for _ in range(30):
            if base is None or base.type not in ("member_call_expression", "nullsafe_member_call_expression",
                                                 "scoped_call_expression"):
                break
            base = base.child_by_field_name("object") or base.child_by_field_name("scope")
        if base is None:
            return True
        # who is logged in is asked through the framework: that counts where the handler also has a way to leave
        login = base.type == "function_call_expression" and _name(source, base) == "auth" \
            or base.type in ("name", "qualified_name") \
            and any(source.facade(base, f) for f in ("auth", "gate", "session"))
        if login:
            return name in ("userorfail", "authenticate")
        if name.startswith("validate"):
            own = source.text(holder) == "$this" or base.type == "function_call_expression" \
                and _name(source, base) == "validator" \
                or base.type in ("name", "qualified_name") and source.facade(base, "validator")
            return not own and not self._of_request(source, base, func)
        return not (name == "user" and self._of_request(source, holder, func))

    def may_stop(self, func: Func, depth: int = 0) -> bool:
        """Whether the function, or one that it calls, has a way to stop the request."""
        key = (func.node, depth)
        if key not in self._stops:
            self._stops[key] = True      # a circle is a doubt until it is read through
            text = self.project.files[func.file].tree.text[func.node.start_byte:func.node.end_byte]
            found = bool(_MAY_STOP.search(text))
            if not found:
                source = self.source(func)
                found = self._stop(source, func) is not None
                for node, _ in _preorder(func.node):
                    if node.type in CALLS and self._asks(source, node, func):
                        found = True
                        break
                    called = self._called(source, node, func) if node.type in CALLS else None
                    if called is not None and called.node != func.node \
                            and (depth >= _DEPTH or self.may_stop(called, depth + 1)):
                        found = True
                        break
            self._stops[key] = found
        return self._stops[key]

    def _stop(self, source: Source, func: Func) -> tuple[str, Node] | None:
        """(why, where) for the first thing written in the function that may stop or turn away the request: `exit`,
        `throw`, `abort`, the current password as a rule; and under a condition a redirect or a 4xx answer."""
        harmless = _Harmless(source, func, self.plain_model)
        condition = excused = None              # the depth of the outermost node of each kind that we are in
        excuses: set = set()
        left = False                            # a condition has returned: the rest runs only if it did not
        for node, depth in _preorder(func.node):
            if condition is not None and depth <= condition:
                condition = None
            if excused is not None and (depth <= excused or node.type in _CONDITIONS
                                        or node.type == "binary_expression" and self._short(node)):
                excused = None              # a condition of its own inside: that one is not excused
            if node.type == "if_statement" or node.type in CALLS:
                excuses.update(harmless.excused(node))
            if excused is None and node in excuses and node.type not in _CONDITIONS:
                excused = depth
            under = condition is not None or left
            if condition is None and (node.type in _CONDITIONS or node.type == "binary_expression"
                                      and self._short(node)):
                condition = depth
            if node.type in ("string", "encapsed_string") and self._current_password(source, node):
                return "the handler asks for the current password", node
            if excused is not None:
                continue
            left = left or node.type == "return_statement" and condition is not None
            if node.type in ("exit_statement", "throw_expression") or self.dies(source, node):
                return "the handler may stop the request", node
            if node.type in CALLS or node.type == "object_creation_expression":
                if node.type in CALLS and _name(source, node) in _GUARDING | {"currentpassword"}:
                    return "the handler may stop the request", node
                if under and (self._redirects(source, node) or self._refuses(source, node)):
                    return "the handler may turn the request away", node
            if under and node.type == "class_constant_access_expression" and node.named_children:
                constant = source.text(node.named_children[-1])
                if constant.startswith("HTTP_") and constant not in _FINE_STATUS:
                    return "the handler may turn the request away", node
        return None

    @staticmethod
    def dies(source: Source, node: Node) -> bool:
        """`die(...)`, or `die` alone."""
        if node.type == "function_call_expression":
            return _name(source, node) in _DIES
        return node.type == "name" and source.text(node).lower() in _DIES and node.parent.type in _VALUES

    @staticmethod
    def _short(node: Node) -> bool:
        operator = node.child_by_field_name("operator")
        return operator is not None and operator.type in _SHORT

    @staticmethod
    def _current_password(source: Source, node: Node) -> bool:
        """Whether `current_password` stands here as a rule: given to what validates, or held or returned on the way
        there. As the name of a field, or given to any other call, it is none."""
        text = source.literal(node)
        if text is None or not _CURRENT_PASSWORD.search(text):
            return False
        part, keyed = node, False
        for _ in range(40):
            parent = part.parent
            if parent is None:
                break
            if parent.type == "array_element_initializer" and len(parent.named_children) == 2:
                if parent.named_children[0] == part:
                    return False
                keyed = True
            elif parent.type == "subscript_expression":
                return False
            elif parent.type == "binary_expression":
                operator = parent.child_by_field_name("operator")
                if operator is None or operator.type not in (".", "??"):
                    return False
            elif parent.type == "argument":
                call = parent.parent.parent
                name = _name(source, call) if call.type in CALLS else ""
                holder = call.child_by_field_name("object") or call.child_by_field_name("scope")
                if name in _RULE_CALLS or name == "make" and Handlers._validator(source, holder):
                    return True
                # a method of the project's own may validate what it is given
                if keyed and holder is not None and source.text(holder) == "$this":
                    return True
                if name not in _RULE_PARTS:
                    return False
                parent = call
            elif parent.type in ("expression_statement", "return_statement"):
                break
            part = parent
        return True

    @staticmethod
    def _validator(source: Source, holder: Node | None) -> bool:
        if holder is not None and holder.type == "function_call_expression":
            return _name(source, holder) == "validator"
        return source.facade(holder, "validator")

    def _redirects(self, source: Source, node: Node) -> bool:
        if node.type == "function_call_expression":
            name = _name(source, node)
            if name == "header":
                raw = source.text(node).lower()
                return "location:" in raw
            return name in _REDIRECTS and _helper(source, name)
        return node.type == "scoped_call_expression" \
            and source.facade(node.child_by_field_name("scope"), "redirect")

    def _refuses(self, source: Source, node: Node) -> bool:
        """Whether a call that makes an answer is given a 4xx status."""
        if node.type == "object_creation_expression":
            named = next((c for c in node.named_children if c.type in ("name", "qualified_name")), None)
            if named is None or "response" not in source.text(named).lower():
                return False
        if node.type == "function_call_expression" and _name(source, node) == "header":
            return self._refusing_header(source, node)
        status = [_value(a) for a in _arguments(node) if a.child_by_field_name("name") is not None
                  and source.text(a.child_by_field_name("name")) == "status"]
        if not any(self._is_refusal(source, a) for a in (*source.arguments(node), *status)):
            return False
        # by its name, or because what it answers is returned
        return node.type == "object_creation_expression" or bool(_ANSWERS.search(_name(source, node))) \
            or node.parent.type == "return_statement"

    @staticmethod
    def _is_refusal(source: Source, node: Node | None) -> bool:
        return node is not None and node.type == "integer" and bool(_REFUSING.fullmatch(source.text(node)))

    def _refusing_header(self, source: Source, node: Node) -> bool:
        """`header('HTTP/1.1 401 ...')`, or a 4xx as the status that `header` is told to send."""
        given = _arguments(node)
        line = _value(given[0]) if given else None
        if line is not None:
            text = source.text(line).lstrip("'\"").upper()
            if text.startswith("HTTP/") and _STATUS_LINE.search(text):
                return True
        return len(given) > 2 and self._is_refusal(source, _value(given[2]))

    def doubt(self, func: Func) -> tuple[str, bool] | None:
        """(why something in the handler may be a check, whether it asks who is logged in), or None."""
        if func.node not in self._doubts:
            self._doubts[func.node] = self._doubt(func)
        return self._doubts[func.node]

    def _doubt(self, func: Func) -> tuple[str, bool] | None:
        source = self.source(func)
        for param in func.params:
            lines, outer, _ = lineage(self.project, param.type) if param.type else ([], None, True)
            if (outer or "").lower() != _REQUESTS:
                continue
            for cls in lines:
                if any(self.may_stop(m) for n, m in cls.methods.items() if n != "authorize"):
                    return f"{cls.name} may refuse the request", False
            for cls in lines:
                authorize = cls.methods.get("authorize")
                if authorize is None:
                    continue
                body = statements(body_of(authorize.node))
                if not (len(body) == 1 and body[0].type == "return_statement"
                        and self.source(authorize).text(body[0]).lower().replace(" ", "") == "returntrue;"):
                    return f"the authorize() of {cls.name} may refuse the request", False
                break
        identity = refuses = None
        leaving = False
        ignored_nodes = {expression(s) for s in ignored(source, func)}
        for node, _ in _preorder(func.node):
            if node.type == "integer" and node.parent.type == "argument" and source.text(node) in ("401", "403"):
                refuses = refuses or node
            if node.type == "class_constant_access_expression" and node.named_children:
                constant = source.text(node.named_children[-1])
                if "UNAUTHORIZED" in constant or "FORBIDDEN" in constant:
                    refuses = refuses or node
            if node.type in _LEAVING:
                leaving = True
            if node.type not in CALLS or node in ignored_nodes:
                continue
            name = _name(source, node)
            if name in _THROWS:
                return f"{name}() may refuse the request ({source.at(node)})", False
            if self._asks(source, node, func):
                return f"{name}() was not read and may be a check ({source.at(node)})", False
            if node.type == "function_call_expression":
                leaving = leaving or name in _GUARDING
                identity = identity or (node if name in ("auth", "session") else None)
            elif node.type == "scoped_call_expression":
                scope = node.child_by_field_name("scope")
                if any(source.facade(scope, f) for f in ("auth", "gate", "session")):
                    identity = identity or node
            else:
                identity = identity or (node if name in ("user", "can", "cannot", "cant", "session") else None)
            called = self._called(source, node, func)
            holder = node.child_by_field_name("object") or node.child_by_field_name("scope")
            own = holder is not None and source.text(holder).lower() in ("$this", "self", "static", "parent")
            if called is not None and called.node != func.node:
                if self.may_stop(called, 1):
                    return f"{called.name}() may stop the request ({source.at(node)})", False
            elif called is None and own and node.parent is not None and node.parent.type == "expression_statement" \
                    and name not in ("validate", "validatewith", "middleware"):
                return f"{name or 'a method'}() was not read and may stop the request ({source.at(node)})", False
        if identity is not None and leaving:
            return (f"the handler asks who is logged in ({source.at(identity)}), but that it holds was not proven",
                    True)
        if refuses is not None:
            return f"the handler may refuse the request ({source.at(refuses)})", False
        stop = self._stop(source, func)
        if stop is not None:
            return f"{stop[0]} ({source.at(stop[1])})", False
        return None

    def does(self, func: Func) -> Does:
        if func.node not in self._does:
            self._does[func.node] = self._read_does(func)
        return self._does[func.node]

    def _read_does(self, func: Func) -> Does:
        writes = secret = by_id = False
        source = self.source(func)
        bound = {p.name for p in func.params if self.is_model(p.type)}
        by_id = bool(bound)
        todo, seen = [(func, 0)], {func}
        while todo:
            current, depth = todo.pop()
            here = self.source(current)
            for node, _ in _preorder(current.node):
                if node.type not in CALLS:
                    continue
                name = _name(here, node)
                function = node.type == "function_call_expression"
                writes = writes or (name in _WRITE_FUNCTIONS if function else name in _WRITES)
                secret = secret or name in _SECRET_STEPS or "signature" in name or "verify" in name \
                    or node.type == "scoped_call_expression" \
                    and here.text(node.child_by_field_name("scope")).lower().endswith("hash")
                if not function and name in _LOADS:
                    args = here.arguments(node)
                    base = node
                    for _ in range(60):
                        if base is None or base.type not in ("member_call_expression", "scoped_call_expression"):
                            break
                        scoped = base.type == "scoped_call_expression"
                        base = base.child_by_field_name("scope" if scoped else "object")
                    if args and base is not None and base.type in ("name", "qualified_name") \
                            and self.is_model(here.class_name(base)):
                        by_id = by_id or any(a is None or a.type not in ("string", "integer") for a in args)
                called = self._called(here, node, current)
                if called is not None and called not in seen and depth < 2:
                    seen.add(called)
                    todo.append((called, depth + 1))
        existing = self._existing(source, func, bound)
        return Does(writes, bool(existing), bool(existing - _COUNTING), secret, by_id)

    def _existing_write(self, source: Source, node: Node | None, loaded: set) -> set:
        """The names in the chain that change or delete an existing record."""
        base, calls = source.chain(node)
        if base is None or not calls:
            return set()
        names = {c.name for c in calls}
        writes = names & _EXISTING
        if base.type == "variable_name":
            return writes | names & {"save", "savequietly"} if source.variable(base) in loaded else set()
        if base.type not in ("name", "qualified_name"):
            return set()
        if source.facade(base, "db"):
            return writes if calls[0].name in ("delete", "update", "table") else set()
        return writes if self.is_model(source.class_name(base)) else set()

    def _loads(self, source: Source, node: Node | None) -> bool:
        base, calls = source.chain(node)
        return base is not None and base.type in ("name", "qualified_name") and bool(calls) \
            and calls[-1].name in _LOADS and self.is_model(source.class_name(base))

    def _existing(self, source: Source, func: Func, bound: set) -> set:
        """The names of the handler's calls that change or delete an existing record."""
        loaded, found = set(bound), set()
        for node, _ in _preorder(func.node):
            if node.type == "assignment_expression":
                name = source.variable(node.child_by_field_name("left"))
                if name is not None and self._loads(source, node.child_by_field_name("right")):
                    loaded.add(name)
            # each chain is looked at once, from its outer end
            elif node.type in CALLS and node.parent.type not in ("member_call_expression",
                                                                "nullsafe_member_call_expression"):
                found |= self._existing_write(source, node, loaded)
        return found
