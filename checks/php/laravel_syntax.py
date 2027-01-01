"""Reading the few kinds of PHP that Laravel is set up with: call chains, array literals, names of classes. Whatever is
not one of these exact forms comes back as None."""
from __future__ import annotations

from typing import NamedTuple

from tree_sitter import Node

from checks.php.laravel_values import class_constant, constant_variable
from checks.php.parse import _preorder, node_text
from checks.php.project import Func, PhpFile, Project, _arguments, _bare, _literal, _NAMES, _value, _written

CALLS = frozenset({"function_call_expression", "member_call_expression", "nullsafe_member_call_expression",
                   "scoped_call_expression"})
CLOSURES = frozenset({"anonymous_function", "arrow_function"})


class Call(NamedTuple):
    name: str               # lower case; "" when computed
    args: list              # the value of each argument; None when an argument is named or spread
    node: Node


class Source:
    """One file of the project, with what is needed to read an expression in it."""

    def __init__(self, project: Project, file: PhpFile, bound: dict | None = None):
        """`bound`: variables whose text is known here, by name."""
        self.project, self.file, self.tree, self.rel = project, file, file.tree, file.rel
        self.bound = bound or {}

    def text(self, node: Node) -> str:
        return node_text(self.tree, node)

    def line(self, node: Node) -> int:
        return node.start_point[0] + 1

    def at(self, node: Node) -> str:
        return f"{self.rel}:{self.line(node)}"

    def scope(self, node: Node) -> Func:
        return self.project.scope_at(self.file, node)

    def class_name(self, node: Node | None) -> str | None:
        """The class a name, `X::class` or a string stands for."""
        node = _bare(node)
        if node is None:
            return None
        scope = self.scope(node)
        context = self.project._context(scope, node)
        if node.type in _NAMES or node.type == "relative_scope":
            written = _written(self.tree, node)
            if written.lower() in ("self", "static"):
                return scope.cls.name if scope.cls else None
            return self.project._class_name(written, context)
        return self.project._class_constant(self.tree, node, context)

    def literal(self, node: Node | None) -> str | None:
        return _literal(self.tree, node)

    def string(self, node: Node | None) -> str | None:
        """A constant text: a literal, `X::class`, a class constant, a bound variable, or these put together."""
        todo, out, looked = [node], [], 0
        while todo:
            if len(todo) + len(out) > 200:
                return None
            part = _bare(todo.pop())
            if part is None:
                return None
            if part.type == "binary_expression":
                operator = part.child_by_field_name("operator")
                if operator is None or operator.type != ".":
                    return None
                todo += [part.child_by_field_name("right"), part.child_by_field_name("left")]
                continue
            if part.type == "encapsed_string" and any(c.type == "variable_name" for c in part.named_children):
                if any(c.type not in ("string_content", "variable_name") for c in part.named_children):
                    return None
                todo += reversed(part.named_children)
                continue
            if part.type == "string_content":
                text = self.text(part)
            elif part.type == "variable_name":
                text = self.bound.get(self.variable(part))
            elif part.type == "class_constant_access_expression":
                text = self.class_name(part)
                if text is None and looked < 5:
                    looked += 1
                    value = class_constant(self, part)
                    if value is not None:
                        todo.append(value)
                        continue
            else:
                text = self.literal(part)
            if text is None:
                return None
            out.append(text)
        return "".join(out)

    def variable(self, node: Node | None) -> str | None:
        node = _bare(node)
        return self.text(node).lstrip("$") if node is not None and node.type == "variable_name" else None

    def items(self, node: Node | None) -> list | None:
        """(key or None, value) of each element of an array literal, written here or held by a variable or a class
        constant that cannot hold anything else; None for anything else, spreads included."""
        node = _bare(node)
        if node is not None and node.type == "variable_name":
            node = _bare(constant_variable(self, node))
        elif node is not None and node.type == "class_constant_access_expression":
            node = _bare(class_constant(self, node))
        if node is None or node.type != "array_creation_expression":
            return None
        out = []
        for element in node.named_children:
            if element.type == "comment":
                continue
            parts = [c for c in element.named_children if c.type != "comment"]
            if element.type != "array_element_initializer" or not 1 <= len(parts) <= 2 \
                    or any(p.type in ("variadic_unpacking", "by_ref") for p in parts):
                return None
            out.append((None, parts[0]) if len(parts) == 1 else (parts[0], parts[1]))
        return out

    def values(self, node: Node | None) -> list | None:
        """The values of a list: an array without keys."""
        items = self.items(node)
        if items is None or any(key is not None for key, _ in items):
            return None
        return [value for _, value in items]

    def arguments(self, node: Node) -> list:
        """The values of a call's arguments, with None for each that is named, spread or a placeholder."""
        out = []
        for argument in _arguments(node):
            plain = argument.type == "argument" and argument.child_by_field_name("name") is None
            value = _value(argument) if plain else None
            out.append(None if value is None or value.type == "variadic_unpacking" else value)
        return out

    def chain(self, node: Node | None) -> tuple[Node | None, list[Call]]:
        """(what the chain starts from, its calls in order). `A::b()->c()` gives (A, [b, c]); `$x->a()` gives
        ($x, [a]); `f()->a()` gives (None, [f, a])."""
        calls: list[Call] = []
        node = _bare(node)
        base = node
        while node is not None and node.type in CALLS:
            if node.type == "function_call_expression":
                function = node.child_by_field_name("function")
                name = _written(self.tree, function).lstrip("\\").lower() if function.type in _NAMES else ""
                calls.append(Call(name, self.arguments(node), node))
                base = None
                break
            written = node.child_by_field_name("name")
            name = self.text(written).lower() if written is not None and written.type == "name" else ""
            calls.append(Call(name, self.arguments(node), node))
            if node.type == "scoped_call_expression":
                base = node.child_by_field_name("scope")
                break
            node = base = _bare(node.child_by_field_name("object"))
        calls.reverse()
        return base, calls

    def facade(self, node: Node | None, name: str) -> bool:
        """Whether a written class is this Laravel facade."""
        if node is None or node.type not in _NAMES:
            return False
        full = (self.class_name(node) or "").lower()
        return full in (f"illuminate\\support\\facades\\{name}", name) and full not in self.project.classes


def statements(body: Node | None) -> list[Node]:
    """The statements of a block."""
    return [c for c in body.named_children if c.type not in ("comment", "php_tag", "text_interpolation", "text")] \
        if body is not None else []


def expression(statement: Node) -> Node | None:
    if statement.type != "expression_statement":
        return None
    return _bare(next((c for c in statement.named_children if c.type != "comment"), None))


def body_of(node: Node) -> Node | None:
    return node.child_by_field_name("body")


def nodes(node: Node, *kinds: str):
    for child, _ in _preorder(node):
        if child.type in kinds:
            yield child


def params_of(func: Func) -> dict:
    """The parameters of a function by name, listed once however many calls ask."""
    held = func.__dict__.get("by_name")
    if held is None:
        held = func.__dict__["by_name"] = {p.name: p for p in func.params}
    return held


def lineage(project: Project, name: str) -> tuple[list, str | None, bool]:
    """(the class and its parents in the project, the first parent that is not, whether all of them are certain)."""
    out, seen = [], set()
    while name is not None and name.lower() not in seen:
        seen.add(name.lower())
        cls = project.cls(name)
        if cls is None:
            return out, name, project._external(name)
        out.append(cls)
        name = cls.parent
    return out, None, name is None
