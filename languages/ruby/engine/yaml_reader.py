"""A small YAML reader for the secret rule: keys, plain, quoted and block
scalars, values on the next line, lists, flow mappings and sequences, anchors,
aliases and `<<:`. What it cannot follow is marked `unread`."""
from __future__ import annotations

import re


class Node:
    def __init__(self, value: str | None, line: int):
        self.value, self.line = value, line
        self.children: dict[str, Node] = {}
        self.items: list[Node] = []
        self.unread = False
        self.alias: str | None = None


_KEY = re.compile(r"""^(<<|"[^"]*"|'[^']*'|[^\s:#'"<\[{-][^:#]*?)\s*:(?:\s+(.*))?$""")
_QUOTED = re.compile(r""""(?:\\.|[^"\\])*"|'(?:''|[^'])*'""")
_ERB_CONTROL = re.compile(r"<%(?!=).*%>")
_TOKEN = re.compile(r"""\s*([\[\]{},]|:(?=[\s,\[\]{}]|$)|(?<=["']):|"(?:\\.|[^"\\])*"|'(?:''|[^'])*'|"""
                    r"""(?:<%.*?%>|[^\s,\[\]{}:"'#]|:(?![\s,\[\]{}]|$))(?:<%.*?%>|[^,\[\]{}:]|:(?![\s,\[\]{}]|$))*)""")
_NULLS = ("~", "null", "Null", "NULL")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _flow(text: str) -> Node | None:
    """A `{...}` or `[...]` value; None when it is not complete or not understood."""
    tokens, at = [], 0
    while True:
        m = _TOKEN.match(text, at)
        if not m:
            break
        tokens.append(m.group(1).strip())
        at = m.end()
    rest = text[at:].strip()
    if rest and not rest.startswith("#"):
        return None

    def take() -> str:
        return tokens.pop(0)

    def value() -> Node:
        t = take()
        node = Node(None, 0)
        if t in ("{", "["):
            end = "}" if t == "{" else "]"
            while tokens[0] != end:
                entry = value()
                if tokens[0] == ":":
                    take()
                    key = entry.value or ""
                    child = Node(None, 0) if tokens[0] in (",", end) else value()
                    if t == "{":
                        node.children[key] = child
                    else:
                        pair = Node(None, 0)
                        pair.children[key] = child
                        node.items.append(pair)
                elif t == "[":
                    node.items.append(entry)
                if tokens[0] == ",":
                    take()
                elif tokens[0] != end:
                    raise ValueError(t)
            take()
        elif t in ("}", "]", ",", ":"):
            raise ValueError(t)
        elif t.startswith("*"):
            node.alias = t[1:]
        else:
            node.value = t[1:-1] if t[0] in "\"'" else None if t in _NULLS else t
        return node

    try:
        got = value()
    except (IndexError, ValueError):
        return None
    return None if tokens else got


class _Reader:
    def __init__(self, text: str):
        self.lines, self.at = text.splitlines(), 0
        self.anchors: dict[str, Node] = {}

    def below(self, indent: int, blank: bool = False) -> str | None:
        """The next line when it belongs to a key at `indent`."""
        if self.at >= len(self.lines):
            return None
        line = self.lines[self.at]
        if not line.strip():
            return line if blank else None
        return line if _indent(line) > indent else None

    def fill(self, node: Node, raw: str, indent: int) -> None:
        """Reads into `node` the value that starts with `raw`, written for a key at `indent`."""
        if raw.startswith("!!str "):
            raw = raw[6:].strip()
        if raw.startswith("&"):
            anchor, _, raw = raw[1:].partition(" ")
            self.anchors[anchor], raw = node, raw.strip()
        if not raw or raw.startswith("#"):
            return
        first = raw[0]
        if first in "|>":
            body = []
            while (line := self.below(indent, blank=True)) is not None:
                body.append(line.strip())
                self.at += 1
            node.value = ("\n" if first == "|" else " ").join(body).strip() or None
        elif first in "{[":
            got = _flow(raw)
            while got is None and (line := self.below(indent)) is not None:
                raw += " " + line.strip()
                self.at += 1
                got = _flow(raw)
            if got is None:
                node.unread = True
            else:
                node.children, node.items = got.children, got.items
                self.number(node, node.line)
        elif first == "*":
            node.alias = raw[1:].split()[0] if raw[1:].split() else ""
        elif first == "!":
            node.unread = True
        elif "<%" in raw:
            node.value = raw                        # its Ruby is read, quotes and all
        elif first in "\"'":
            m = _QUOTED.match(raw)
            while m is None and (line := self.below(indent)) is not None:
                raw = (raw[:-1] if raw.endswith("\\") else raw + " ") + line.strip()
                self.at += 1
                m = _QUOTED.match(raw)
            if m is None:
                node.unread = True
            else:
                node.value = m.group(0)[1:-1]
        else:
            value = re.split(r"\s+#", raw)[0].strip()
            node.value = None if value in _NULLS else value or None

    def number(self, node: Node, line: int) -> None:
        for child in [*node.children.values(), *node.items]:
            child.line = line
            self.number(child, line)

    def read(self) -> dict[str, Node]:
        top = Node(None, 0)
        stack: list[tuple[int, Node, bool]] = [(-1, top, False)]     # (indent, node, is a list entry)
        merges: list[tuple[Node, str]] = []
        every: list[Node] = [top]
        while self.at < len(self.lines):
            line = self.lines[self.at]
            self.at += 1
            number, body = self.at, line.strip()
            if not body or body.startswith("#") or _ERB_CONTROL.fullmatch(body):
                continue
            indent = _indent(line)
            if body == "-" or body.startswith("- "):
                while stack[-1][0] > indent or (stack[-1][0] == indent and stack[-1][2]):
                    stack.pop()
                item = Node(None, number)
                stack[-1][1].items.append(item)
                stack.append((indent, item, True))
                every.append(item)
                body = body[1:].strip()
                if not _KEY.match(body):
                    self.fill(item, body, indent)
                    continue
                indent += 2
            m = _KEY.match(body)
            if not m:                               # a value, or more of one, written below its key
                at, node, _ = stack[-1]
                if indent > at and node is not top:
                    if node.value is not None:
                        node.value += " " + body
                    elif not (node.children or node.items or node.unread or node.alias):
                        self.fill(node, body, at)
                continue
            key, raw = m.group(1).strip("\"'"), (m.group(2) or "").strip()
            while stack[-1][0] >= indent:
                stack.pop()
            parent = stack[-1][1]
            if key == "<<":
                merges.append((parent, raw.lstrip("*").split()[0] if raw else ""))
                continue
            node = parent.children[key] = Node(None, number)
            stack.append((indent, node, False))
            every.append(node)
            self.fill(node, raw, indent)
        self.resolve(every)
        for node, name in merges:                   # in file order, so chains of defaults resolve
            for k, child in (self.anchors[name].children.items() if name in self.anchors else ()):
                node.children.setdefault(k, child)
        return top.children

    def resolve(self, nodes: list[Node]) -> None:
        """Puts the anchored value in every alias, also in those of flow values."""
        seen: set[int] = set()
        todo = list(nodes)
        while todo:
            node = todo.pop(0)
            if id(node) in seen:
                continue
            seen.add(id(node))
            todo += [*node.items, *node.children.values()]
            if node.alias is None:
                continue
            got = self.anchors.get(node.alias)
            if got is None:
                node.unread = True
            else:
                node.value, node.items = got.value, got.items
                node.children.update(got.children)


def yaml_tree(text: str) -> dict[str, Node]:
    return _Reader(text).read()
