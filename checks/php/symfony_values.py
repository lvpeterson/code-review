"""What the Symfony checks read out of PHP: attributes, doc-comment annotations, constant values and class chains.

Whatever is not a plain constant is `UNREAD`, never a guess.
"""
from __future__ import annotations

import re
from typing import NamedTuple

from checks.php.parse import node_text
from checks.php.project import Cls, Project, _arguments, _child, _literal, _NAMES, _value, _written
from checks.php.yaml_min import UNREAD

_DEPTH = 6
_ITEMS = 500
_ANNOTATION = re.compile(r"(?<![\w\\.@-])@([A-Za-z_\\][\w\\]*)")
_TOKEN = re.compile(r'\s*(?:("(?:[^"]|"")*")|([A-Za-z_\\][\w\\]*(?:::\w+)?|-?\d+)|([(){},=:])|(.))', re.S)


class Attr(NamedTuple):
    name: str           # the full class name, without a leading backslash
    args: list | None   # (name or None, value); None when the arguments were not read
    line: int

    def arg(self, name: str, position: int = -1):
        """The value of a named or positional argument; None when it is not given."""
        at = 0
        for key, value in self.args or ():
            if key == name or key is None and at == position:
                return value
            at += key is None
        return None


def constant(project: Project, cls: Cls, name: str, depth: int = 0):
    """The value of `Cls::NAME`, looked for in the class, its parents and its interfaces."""
    todo, seen = [cls], set()
    while todo and len(seen) < 30:
        here = todo.pop(0)
        if here in seen:
            continue
        seen.add(here)
        body = here.node.child_by_field_name("body")
        for child in body.named_children if body is not None else ():
            if child.type != "const_declaration":
                continue
            for element in child.named_children:
                parts = [c for c in element.named_children if c.type != "comment"]
                if element.type == "const_element" and len(parts) == 2 \
                        and node_text(project.files[here.file].tree, parts[0]) == name:
                    return value(project, here, parts[1], depth + 1)
        for other in [here.parent, *here.interfaces, *here.traits]:
            found = project.cls(other) if other else None
            if found is not None:
                todo.append(found)
    return UNREAD


def value(project: Project, cls: Cls, node, depth: int = 0):
    """A constant expression written in the class `cls`: text, number, bool, None, list, dict or UNREAD."""
    if node is None or depth > _DEPTH:
        return UNREAD
    tree = project.files[cls.file].tree
    kind = node.type
    if kind == "parenthesized_expression":
        return value(project, cls, next((c for c in node.named_children if c.type != "comment"), None), depth + 1)
    if kind == "string":
        text = node_text(tree, node).lstrip("bB")
        if len(text) < 2 or text[0] != "'":
            return UNREAD
        return re.sub(r"\\([\\'])", r"\1", text[1:-1])
    if kind == "encapsed_string":
        found = _literal(tree, node)
        return UNREAD if found is None else found
    if kind == "integer":
        text = node_text(tree, node)
        return int(text) if text.isdigit() and len(text) < 19 else UNREAD
    if kind == "boolean":
        return node_text(tree, node).lower() == "true"
    if kind == "null":
        return None
    if kind == "binary_expression":
        parts = []      # `a . b . c` without recursion on the left
        while node.type == "binary_expression":
            operator = node.child_by_field_name("operator")
            if operator is None or operator.type != "." or len(parts) > 50:
                return UNREAD
            parts.append(node.child_by_field_name("right"))
            node = node.child_by_field_name("left")
        parts.append(node)
        texts = [value(project, cls, p, depth + 1) for p in reversed(parts)]
        return "".join(texts) if all(isinstance(t, str) and len(t) < 2000 for t in texts) else UNREAD
    if kind == "array_creation_expression":
        items = [c for c in node.named_children if c.type != "comment"]
        if len(items) > _ITEMS:
            return UNREAD
        keyed, plain = {}, []
        for item in items:
            parts = [c for c in item.named_children if c.type != "comment"]
            if item.type != "array_element_initializer" or not 1 <= len(parts) <= 2 \
                    or any(c.type == "..." for c in item.children):
                return UNREAD
            if len(parts) == 2:
                key = value(project, cls, parts[0], depth + 1)
                if not isinstance(key, (str, int)):
                    return UNREAD
                keyed[key] = value(project, cls, parts[1], depth + 1)
            else:
                plain.append(value(project, cls, parts[0], depth + 1))
        if keyed and plain:
            return UNREAD
        return keyed or plain
    if kind == "class_constant_access_expression":
        parts = [c for c in node.named_children if c.type != "comment"]
        if len(parts) != 2 or parts[1].type != "name" or parts[0].type not in (*_NAMES, "relative_scope"):
            return UNREAD
        written, name = _written(tree, parts[0]), node_text(tree, parts[1])
        if written.lower() in ("self", "static"):
            full = cls.name
        elif written.lower() == "parent":
            full = cls.parent or ""
        else:
            full = class_name(project, cls, written)
        if name.lower() == "class":
            return full
        other = cls if full == cls.name else project.cls(full)
        return constant(project, other, name, depth + 1) if other is not None else UNREAD
    return UNREAD


def class_name(project: Project, cls: Cls, written: str) -> str:
    """The full name that `written` stands for in the file of `cls`."""
    ctx = project._contexts.get(cls)
    return project._class_name(written, ctx) if ctx is not None else written.lstrip("\\")


def attributes(project: Project, cls: Cls, node) -> list[Attr]:
    """The `#[...]` of a class, method or parameter written in `cls`."""
    tree = project.files[cls.file].tree
    out = []
    for listed in node.named_children:
        if listed.type != "attribute_list":
            continue
        for group in listed.named_children:
            for one in group.named_children if group.type == "attribute_group" else ():
                name = _child(one, *_NAMES)
                if one.type != "attribute" or name is None:
                    continue
                args = []
                for argument in _arguments(one):
                    if argument.type != "argument":
                        args = None
                        break
                    key = argument.child_by_field_name("name")
                    args.append((node_text(tree, key) if key is not None else None,
                                 value(project, cls, _value(argument))))
                out.append(Attr(class_name(project, cls, _written(tree, name)), args, one.start_point[0] + 1))
    return out


def doc_comment(project: Project, cls: Cls, node) -> str:
    """The `/** */` before a class or method, without its stars."""
    before = node.prev_named_sibling
    for _ in range(20):
        if before is None or before.type != "comment":
            return ""
        text = node_text(project.files[cls.file].tree, before)
        if text.startswith("/**"):
            lines = text[3:].removesuffix("*/").split("\n")
            return "\n".join(line.strip().removeprefix("*") for line in lines)
        before = before.prev_named_sibling
    return ""


def _annotation_args(text: str, at: int):
    """The arguments of an annotation, whose "(" is at `at`: (list or None, where it ends)."""
    tokens: list = []
    depth, pos = 0, at
    while pos < len(text) and len(tokens) < 2000:
        found = _TOKEN.match(text, pos)
        if found is None:
            break
        pos = found.end()
        if found[4] is not None:
            if found[4] == "@":
                tokens.append(("bad", "@"))
                continue
            return None, pos
        kind = "string" if found[1] else "word" if found[2] else "mark"
        tokens.append((kind, found[found.lastindex]))
        depth += found[3] in ("(", "{") if found[3] else 0
        depth -= found[3] in (")", "}") if found[3] else 0
        if not depth:
            break
    if depth or len(tokens) < 2:
        return None, pos
    i = 1

    def item(level: int):
        nonlocal i
        kind, text_ = tokens[i]
        i += 1
        if kind == "string":
            return text_[1:-1].replace('""', '"')
        if kind == "word":
            return {"true": True, "false": False, "null": None}.get(text_.lower(), UNREAD)
        if text_ != "{" or level > 5:
            raise ValueError
        keyed, plain = {}, []
        while tokens[i][1] != "}":
            first = item(level + 1)
            if tokens[i][1] in ("=", ":"):
                i += 1
                keyed[first] = item(level + 1)
            else:
                plain.append(first)
            if tokens[i][1] == ",":
                i += 1
            elif tokens[i][1] != "}":
                raise ValueError
        i += 1
        return keyed or plain

    out: list = []
    try:
        while tokens[i][1] != ")":
            key = None
            if tokens[i][0] == "word" and tokens[i + 1][1] == "=":
                key = tokens[i][1]
                i += 2
            out.append((key, item(0)))
            if tokens[i][1] == ",":
                i += 1
            elif tokens[i][1] != ")":
                return None, pos
    except (ValueError, IndexError, TypeError):
        return None, pos
    return out, pos


def annotations(project: Project, cls: Cls, node) -> list[Attr]:
    """The annotations of the doc comment. Names are resolved by the `use` lines of the file."""
    text = doc_comment(project, cls, node)
    out, pos = [], 0
    line = node.start_point[0] + 1
    while len(out) < 100:
        found = _ANNOTATION.search(text, pos)
        if found is None:
            return out
        pos, args = found.end(), []
        if text[pos:pos + 1] == "(":
            args, pos = _annotation_args(text, pos)
        out.append(Attr(class_name(project, cls, found[1]), args, line))
    return out


def ancestors(project: Project, cls: Cls) -> tuple[list[Cls], set[str]]:
    """(the class and the project classes above it, the lower case names of all parents, traits and interfaces).
    Traits of the classes are in the first list too."""
    chain, names = [], set()
    todo, seen = [cls], set()
    while todo and len(seen) < 50:
        here = todo.pop(0)
        if here in seen:
            continue
        seen.add(here)
        chain.append(here)
        for other in [*here.traits, here.parent, *here.interfaces]:
            if other:
                names.add(other.lower())
                found = project.cls(other)
                if found is not None:
                    todo.append(found)
    return chain, names


def method(project: Project, cls: Cls, name: str) -> tuple:
    """(the class that writes the method, the method) as PHP picks it, or (None, None)."""
    for here in ancestors(project, cls)[0]:
        found = here.methods.get(name)
        if found is not None:
            return here, found
    return None, None
