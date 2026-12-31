"""What the code of a project's own surely does: a middleware that only hands the request on, and a constructor that
only keeps what it is given."""
from __future__ import annotations

from tree_sitter import Node

from checks.php.laravel_handlers import _MAY_STOP, _helper, _name
from checks.php.laravel_syntax import CALLS, Source, body_of, expression, lineage, nodes, statements
from checks.php.parse import _preorder
from checks.php.project import Func, Project

_STOPS = ("throw_expression", "exit_statement", "include_expression", "include_once_expression",
          "require_expression", "require_once_expression", "yield_expression", "goto_statement",
          "dynamic_variable_name")
_FUNCTIONS = frozenset({"config", "app", "request", "url", "route", "now", "collect", "data_get", "str_replace",
                        "str_contains", "str_starts_with", "str_ends_with", "in_array", "explode", "implode",
                        "array_merge", "array_key_exists", "sprintf", "strtolower", "strtoupper", "trim", "substr",
                        "strlen", "count", "is_string", "is_array", "preg_match", "preg_replace", "md5", "uniqid"})
# what reads the request or sets something of the response, on an object that the framework made
_METHODS = frozenset({"is", "ajax", "expectsjson", "wantsjson", "header", "has", "get", "set", "remove", "add",
                      "input", "query", "cookie", "ip", "path", "url", "fullurl", "method", "ismethod", "secure",
                      "issecure", "getmethod", "getpathinfo", "gethost", "getschemeandhttphost", "user",
                      "setlocale", "forcescheme", "forcerooturl", "setcookie", "withcookie", "push", "share",
                      "info", "debug", "warning", "isnotempty", "isempty"})
# `App::abort()` stops too, so of a facade only the methods above count; the string and date helpers all do
_FACADES = frozenset(f"illuminate\\support\\facades\\{f}" for f in ("log", "context", "config", "view", "app", "url"))
_HELPERS = frozenset({"illuminate\\support\\str", "illuminate\\support\\arr", "illuminate\\support\\carbon",
                      "carbon\\carbon"})
_DEPTH = 3


class _Quiet:
    def __init__(self, project: Project):
        self.project = project
        self.seen: set = set()
        self._given: dict = {}
        self._answers: dict = {}

    def func(self, func: Func, depth: int, handed: str | None) -> bool:
        """Whether nothing in the function can stop the request. `handed`: the name of `$next`, in `handle`."""
        if func.unread or func.abstract or body_of(func.node) is None or depth > _DEPTH:
            return False
        if func.node in self.seen:
            return True
        self.seen.add(func.node)
        source = Source(self.project, self.project.files[func.file])
        params = {p.name: p.type for p in func.params}
        for node, _ in _preorder(body_of(func.node)):
            if node.type in _STOPS:
                return False
            if node.type == "variable_name" and handed and source.variable(node) == handed \
                    and not self._runs_next(source, node):
                return False
            if node.type == "object_creation_expression":
                return False
            if node.type in CALLS and not self._call(source, node, func, params, depth, handed):
                return False
        return True

    def _runs_next(self, source: Source, node: Node) -> bool:
        parent = node.parent
        if parent.type == "function_call_expression" and parent.child_by_field_name("function") == node:
            return True
        if parent.type == "anonymous_function_use_clause":
            return True
        call = parent.parent.parent if parent.type == "argument" else None
        return call is not None and call.type == "scoped_call_expression" and _name(source, call) == "handle" \
            and source.text(call.child_by_field_name("scope")).lower() == "parent"

    def _call(self, source: Source, node: Node, func: Func, params: dict, depth: int, handed: str | None) -> bool:
        name = _name(source, node)
        if node.type == "function_call_expression":
            function = node.child_by_field_name("function")
            if handed and source.variable(function) == handed:
                return True
            return name in _FUNCTIONS and _helper(source, name)
        if not name:
            return False
        if node.type == "scoped_call_expression":
            scope = node.child_by_field_name("scope")
            if source.text(scope).lower() == "parent":
                return name == "handle" and handed is not None
            cls = source.class_name(scope)
            if cls is None:
                return False
            key = cls.lower()
            if self.project.cls(cls) is None:
                return key in _HELPERS or key in _FACADES and name in _METHODS
            return self._method(cls, name, depth)
        holder = node.child_by_field_name("object")
        if source.text(holder) == "$this":
            return func.cls is not None and self._method(func.cls.name, name, depth)
        # through a property of the object: by the type that the property is declared with
        if holder.type == "member_access_expression" and source.text(holder.child_by_field_name("object")) == "$this":
            kind = self._typed(func, source.text(holder.child_by_field_name("name")))
            if kind is None:
                return False
            if self.project.cls(kind) is not None:
                return self._method(kind, name, depth)
            return kind.lower().startswith("illuminate\\") and name in _METHODS
        # what the request, the response or a helper of the framework hands out
        base = holder
        for _ in range(30):
            if base is None or base.type not in ("member_call_expression", "member_access_expression",
                                                 "nullsafe_member_call_expression",
                                                 "nullsafe_member_access_expression"):
                break
            base = base.child_by_field_name("object")
        if base is None or name not in _METHODS:
            return False
        if base.type == "function_call_expression":
            function = base.child_by_field_name("function")
            return handed and source.variable(function) == handed \
                or _name(source, base) in ("app", "request", "config", "url", "collect")
        if base.type == "variable_name":
            variable = source.variable(base)
            if variable in params:
                kind = (params[variable] or "").lower()
                return not kind or self.project.cls(kind) is None and kind.startswith(("illuminate\\", "symfony\\"))
            return self._from_next(source, func, variable, handed)
        return base.type in ("name", "qualified_name") \
            and (source.class_name(base) or "").lower() in _FACADES | _HELPERS

    def _from_next(self, source: Source, func: Func, name: str, handed: str | None) -> bool:
        """Whether every value the variable is given is the answer of `$next(...)`."""
        if func.node not in self._given:        # read once, however many calls ask
            held = self._given[func.node] = {}
            for n in nodes(func.node, "assignment_expression", "augmented_assignment_expression"):
                held.setdefault(source.variable(n.child_by_field_name("left")), []).append(n)
        given = self._given[func.node].get(name, [])
        key = (func.node, name)
        if key not in self._answers:
            self._answers[key] = bool(given) and all(
                handed and _answer(source, n.child_by_field_name("right"), handed) for n in given)
        return self._answers[key]

    def _method(self, cls: str, name: str, depth: int) -> bool:
        found = self.project.cls(cls)
        if found is None:
            return False
        what, value = self.project._find(found, name)
        return what == "found" and self.func(value[0], depth + 1, None)

    def _typed(self, func: Func, name: str) -> str | None:
        cls = func.cls
        if cls is None:
            return None
        if name in cls.props:
            return cls.props[name].type
        constructor = cls.methods.get("__construct")
        return next((p.type for p in constructor.params if p.name == name and p.promoted), None) \
            if constructor else None


def _answer(source: Source, node: Node | None, handed: str) -> bool:
    """Whether the expression is what `$next(...)` or `parent::handle(...)` answers, perhaps with headers added."""
    base, calls = source.chain(node)
    if not calls:
        return False
    first = calls[0].node
    if first.type == "scoped_call_expression":
        return source.text(base).lower() == "parent" and calls[0].name == "handle"
    return first.type == "function_call_expression" \
        and source.variable(first.child_by_field_name("function")) == handed


def passes(project: Project, func: Func) -> bool:
    """Whether a `handle` method certainly does nothing that could stop the request: every way through it ends by
    handing the request on and returning that answer."""
    if func.node is None or len(func.params) < 2 or body_of(func.node) is None:
        return False
    source = Source(project, project.files[func.file])
    handed = func.params[1].name
    body = statements(body_of(func.node))
    if not body or body[-1].type != "return_statement":
        return False
    quiet = _Quiet(project)
    for statement in nodes(body_of(func.node), "return_statement"):
        if source.scope(statement).node != func.node:
            continue
        value = next((c for c in statement.named_children if c.type != "comment"), None)
        if value is None or not (_answer(source, value, handed) or value.type == "variable_name"
                                 and quiet._from_next(source, func, source.variable(value), handed)):
            return False
    return quiet.func(func, 0, handed)


def private_only(cls, but: frozenset) -> list:
    """The methods of a class that the framework could call or that change what it does: not private ones."""
    return [m for m, f in cls.methods.items() if f.visibility != "private" and m not in but]


# ------------------------------------------------------------------ constructors

_PLAIN = ("variable_name", "string", "encapsed_string", "integer", "float", "boolean", "null",
          "class_constant_access_expression")


def _keeps(source: Source, statement: Node) -> bool:
    """`parent::__construct(...)`, or `$this->x = ` a variable or a constant."""
    node = expression(statement)
    if node is None:
        return False
    if node.type == "scoped_call_expression":
        return source.text(node.child_by_field_name("scope")).lower() == "parent" \
            and _name(source, node) == "__construct" \
            and all(a is not None and a.type in _PLAIN for a in source.arguments(node))
    if node.type != "assignment_expression":
        return False
    left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
    return left.type == "member_access_expression" and source.text(left.child_by_field_name("object")) == "$this" \
        and source.text(left.child_by_field_name("name")) != "middleware" and right.type in _PLAIN


def busy_constructor(project: Project, lines: list, listing: bool = False) -> str | None:
    """The place of a constructor of these classes that does more than keep what it is given, or of a class that they
    ask for whose constructor has a way to stop. `listing`: `$this->middleware(...)` statements are read elsewhere."""
    for cls in lines:
        func = cls.methods.get("__construct")
        if func is None:
            continue
        place = f"{func.file}:{func.node.start_point[0] + 1}"
        if func.unread:
            return place
        source = Source(project, project.files[func.file])
        for statement in statements(body_of(func.node)):
            base, calls = source.chain(expression(statement))
            if listing and base is not None and calls and source.text(base) == "$this" \
                    and calls[0].name == "middleware":
                continue
            if not _keeps(source, statement):
                return place
        for param in func.params:
            inner = _stopping(project, param.type, 0) if param.type else None
            if inner:
                return inner
    return None


def _stopping(project: Project, name: str, depth: int) -> str | None:
    """The place of a constructor that is run to make an object of this class and has a way to stop the request."""
    for cls in lineage(project, name)[0]:
        func = cls.methods.get("__construct")
        if func is None:
            continue
        text = project.files[func.file].tree.text[func.node.start_byte:func.node.end_byte]
        if func.unread or _MAY_STOP.search(text):
            return f"{func.file}:{func.node.start_point[0] + 1}"
        for param in func.params:
            inner = _stopping(project, param.type, depth + 1) if param.type and depth < 2 else None
            if inner:
                return inner
    return None
