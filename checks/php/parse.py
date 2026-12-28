"""The PHP grammar, and the parts of a file that it could not read or reads differently from PHP.

Everything built on a tree trusts `Tree.unread`: reading too little is fine when it is marked, reading wrongly in
silence is not. Where the grammar errs, the smallest function around the error (or the top level) is unread. Where it
is known to misread without an error, a check of its own marks the place.
"""
from __future__ import annotations

import re
import threading
import time
from bisect import bisect_right
from dataclasses import dataclass, field

import tree_sitter_php
from tree_sitter import Language, Node, Parser

_LANGUAGE = Language(tree_sitter_php.language_php())    # the grammar for PHP mixed with HTML
PARSE_SECONDS = 5.0             # some broken input takes the parser quadratic time
_SMALL = 32 * 1024              # deeply nested broken strings overflow a normal stack in a larger file
_STACK = 64 * 1024 * 1024
_FUNCTIONS = frozenset({"function_definition", "method_declaration", "anonymous_function", "property_hook"})
_CLASSES = frozenset({"class_declaration", "trait_declaration", "enum_declaration", "interface_declaration"})
_SPACE = b" \t\r\n"
_HALT = re.compile(rb"__halt_compiler\s*\(\s*\)\s*(?:;|\?>)", re.I)
_SCRIPT_PHP = re.compile(rb"<script\b[^<>]{0,500}?\blanguage\s*=\s*[\"']?php\b", re.I)
_HEREDOC_OPEN = re.compile(rb"<<<[ \t]*[\"']?([A-Za-z_\x80-\xff][\w\x80-\xff]*)")
_BARE_LINE = re.compile(rb"^([A-Za-z_\x80-\xff][\w\x80-\xff]*);?\r?$", re.M)    # an end marker before PHP 7.3


@dataclass(frozen=True)
class Span:
    start_line: int
    end_line: int
    why: str
    owner: str | None       # the function, or None for the top level


@dataclass
class Tree:
    root: Node
    text: bytes
    unread: list[Span] = field(default_factory=list)
    _bad: tuple = ((), ())      # byte ranges of unread functions, as (starts, ends)
    _good: tuple = ((), ())     # byte ranges of the other functions
    _top: bool = False          # the top level is unread
    _from: int | None = None    # nothing from this byte on can be trusted

    def is_unread(self, node: Node) -> bool:
        if self._from is not None and node.end_byte > self._from:
            return True
        return _inside(self._bad, node) or self._top and not _inside(self._good, node)


def node_text(tree: Tree, node: Node) -> str:
    return tree.text[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def walk(node: Node):
    """The node and everything below it, in source order, without recursion."""
    for child, _ in _preorder(node):
        yield child


def _preorder(node: Node):
    cursor, depth = node.walk(), 0
    while True:
        yield cursor.node, depth
        if cursor.goto_first_child():
            depth += 1
            continue
        while depth and not cursor.goto_next_sibling():
            cursor.goto_parent()
            depth -= 1
        if not depth:
            return


def _inside(ranges: tuple, node: Node) -> bool:
    starts, ends = ranges
    i = bisect_right(starts, node.start_byte) - 1
    return i >= 0 and node.end_byte <= ends[i]


def _outermost(ranges) -> tuple:
    starts, ends = [], []
    for start, end in sorted(ranges, key=lambda r: (r[0], -r[1])):
        if not ends or start >= ends[-1]:
            starts.append(start)
            ends.append(end)
    return starts, ends


def _run(source: bytes):
    """The grammar's tree, or None when it took longer than PARSE_SECONDS."""
    stop = time.monotonic() + PARSE_SECONDS
    done: list = []

    def work():
        try:
            done.append(Parser(_LANGUAGE).parse(lambda at, point: source[at:at + 4096],
                                                progress_callback=lambda *a: time.monotonic() > stop))
        except ValueError:          # how a stopped parse ends
            done.append(None)
        except BaseException as ex:     # handed to the caller's thread
            done.append(ex)

    if len(source) <= _SMALL:
        work()
    else:
        before = threading.stack_size(_STACK)
        try:
            thread = threading.Thread(target=work)
            thread.start()
        finally:
            threading.stack_size(before)
        thread.join()
    if isinstance(done[0], BaseException):
        raise done[0]
    return done[0]


def _xml_declarations(root: Node, source: bytes) -> list[int]:
    """Where `<?xml` was taken for a short open tag: it is HTML."""
    if b"<?xml" not in source.lower():
        return []
    return [n.start_byte for n in walk(root)
            if n.type == "php_tag" and n.end_byte - n.start_byte == 2
            and source[n.end_byte:n.end_byte + 3].lower() == b"xml"]


def _halt_end(root: Node, source: bytes) -> int | None:
    """Where the code ends because of `__halt_compiler();`. What follows is data."""
    for count, match in enumerate(_HALT.finditer(source)):
        if count == 50:
            break
        name = root.descendant_for_byte_range(match.start(), match.start() + len("__halt_compiler"))
        if name is not None and name.type == "name" and name.start_byte == match.start():
            if name.parent is not None and name.parent.type == "function_call_expression" and match.end() < len(source):
                return match.end()
    return None


class _Heredocs:
    """Whether a heredoc ends where the grammar says. It follows PHP 7.3: indented, or followed by any non-word."""

    def __init__(self, source: bytes):
        self.source = source
        self.opens: dict[bytes, list[int]] = {}
        self.bare: dict[bytes, list[int]] = {}
        for m in _HEREDOC_OPEN.finditer(source):
            self.opens.setdefault(m[1], []).append(m.start())
        for m in _BARE_LINE.finditer(source):
            self.bare.setdefault(m[1], []).append(m.start())

    def doubt(self, node: Node) -> str | None:
        start = next((c for c in node.children if c.type == "heredoc_start"), None)
        end = next((c for c in node.children if c.type == "heredoc_end"), None)
        if start is None or end is None:
            return None             # an error node says so
        source = self.source
        word = source[start.start_byte:start.end_byte].strip()
        line = source.rfind(b"\n", 0, end.start_byte) + 1
        body = source.find(b"\n", start.end_byte) + 1
        early = re.compile(rb"(?<![^\r\n])[ \t]*" + re.escape(word) + rb"(?![\w\x80-\xff])")
        if early.search(source, body, max(body, line - 1)):
            return "a heredoc may end before the line the grammar took"
        if line == end.start_byte and re.compile(rb";?\r?(?:\n|\Z)").match(source, end.end_byte):
            return None             # every PHP version ends it here
        later, opens = self.bare.get(word, []), self.opens.get(word, [])
        i, j = bisect_right(later, end.start_byte), bisect_right(opens, end.start_byte)
        if i < len(later) and (j == len(opens) or later[i] < opens[j]):
            return "a heredoc ends later for PHP older than 7.3"
        return None


def _comment_doubt(source: bytes, node: Node) -> str | None:
    text = source[node.start_byte:node.end_byte]
    if not text.startswith(b"/*") and b"?>" in text:
        return "'?>' inside a line comment leaves PHP, the grammar read on"
    return None


def _tag_doubt(source: bytes, node: Node) -> str | None:
    if source[node.start_byte:node.end_byte].lower() == b"<?php" and source[node.end_byte:node.end_byte + 1] not in (
            b"", b" ", b"\t", b"\r", b"\n"):
        return "'<?php' with no space after it is not an open tag"
    return None


def _html_doubt(source: bytes, node: Node) -> str | None:
    text = source[node.start_byte:node.end_byte]
    if b"<?" in text:
        return "an open tag was read as HTML"
    if _SCRIPT_PHP.search(text):
        return '<script language="php"> is PHP before PHP 7'
    return None


def _name(source: bytes, node: Node) -> str:
    name = node.child_by_field_name("name")
    return source[name.start_byte:name.end_byte].decode("utf-8", errors="replace") if name is not None else "{closure}"


def _check(tree, source: bytes) -> Tree:
    """Mark what the grammar did not read, or reads differently from PHP."""
    heredocs = _Heredocs(source)
    functions: list[tuple[int, int, int, int, str]] = []    # start, end, first line, last line, name
    bad: dict[int, str] = {}                                # index into functions -> why
    # What the current node is inside of, each as (depth, index into functions / class name / line).
    in_function: list[tuple[int, int]] = []
    in_class: list[tuple[int, str]] = []
    in_error: list[tuple[int, int]] = []
    top: str | None = None
    tail: tuple[int, int, str] | None = None                # byte, line, why
    covered = 0

    def mark(line: int, why: str) -> None:
        nonlocal top
        why = f"{why} (line {line})"
        if in_function:
            bad.setdefault(in_function[-1][1], why)
        else:
            top = top or why

    def cut(at: int, line: int, why: str) -> None:
        nonlocal tail
        if tail is None or at < tail[0]:
            tail = (at, line, f"{why} (line {line})")

    for node, depth in _preorder(tree.root_node):
        for stack in (in_function, in_class, in_error):
            while stack and stack[-1][0] >= depth:
                stack.pop()
        kind, line = node.type, node.start_point[0] + 1
        if kind in _CLASSES:
            in_class.append((depth, _name(source, node)))
        elif kind in _FUNCTIONS and node.is_named:
            name = _name(source, node)
            if kind == "method_declaration":
                name = f"{in_class[-1][1] if in_class else 'class'}::{name}"
            elif kind == "property_hook":
                name = "{hook}"
            functions.append((node.start_byte, node.end_byte, line, node.end_point[0] + 1, name))
            in_function.append((depth, len(functions) - 1))
            if in_error:        # swallowed by an error
                bad.setdefault(len(functions) - 1, f"syntax error (line {in_error[0][1]})")
        if kind == "ERROR" or node.is_missing:
            mark(line, "syntax error")
            in_error.append((depth, line))
        elif kind == "comment" and (why := _comment_doubt(source, node)):
            cut(node.start_byte, line, why)
        elif kind == "php_tag" and (why := _tag_doubt(source, node)):
            cut(node.start_byte, line, why)
        elif kind == "text" and (why := _html_doubt(source, node)):
            cut(node.start_byte, line, why)
        elif kind == "heredoc" or kind == "nowdoc":
            if why := heredocs.doubt(node):
                cut(node.start_byte, line, why)
        elif kind == "print_intrinsic":
            # PHP reads `print a and b` as `(print a) and b`
            operator = node.named_children[0].child_by_field_name("operator") if node.named_children else None
            if operator is not None and operator.type.lower() in ("and", "or", "xor"):
                mark(line, "'print' with 'and'/'or' is grouped differently by PHP")
        if not node.child_count:        # every byte that is not white space belongs to some leaf
            if node.start_byte > covered and source[covered:node.start_byte].strip(_SPACE):
                mark(line, "characters that the grammar skipped")
            covered = max(covered, node.end_byte)

    if source[covered:].strip(_SPACE):
        mark(source.count(b"\n", 0, covered) + 1, "characters that the grammar skipped")
    if tree.root_node.has_error and top is None and not bad:
        top = "syntax error"

    last = max(1, source.count(b"\n") + (not source.endswith(b"\n")))
    spans = [Span(functions[i][2], functions[i][3], why, functions[i][4]) for i, why in bad.items()]
    if top is not None:
        spans.append(Span(1, last, top, None))
    if tail is not None:
        spans.append(Span(tail[1], last, tail[2], None))
    spans.sort(key=lambda s: (s.start_line, s.owner or ""))
    return Tree(tree.root_node, source, spans,
                _outermost((f[0], f[1]) for i, f in enumerate(functions) if i in bad),
                _outermost((f[0], f[1]) for i, f in enumerate(functions) if i not in bad),
                top is not None, tail and tail[0])


def _not_parsed(text: bytes) -> Tree:
    last = max(1, text.count(b"\n") + (not text.endswith(b"\n")))
    empty = Parser(_LANGUAGE).parse(b"").root_node
    return Tree(empty, text, [Span(1, last, "parsing took too long", None)], _top=True, _from=-1)


def parse(text: str) -> Tree:
    """The tree of a PHP file. `Tree.text` is what the node positions refer to; its lines are the file's."""
    original = text.removeprefix("\ufeff").encode("utf-8", errors="replace")
    source = original               # what the grammar gets; never longer, and no line moves
    for attempt in range(4):
        tree = _run(source)
        if tree is None:
            return _not_parsed(original)
        marks = _xml_declarations(tree.root_node, source)
        end = _halt_end(tree.root_node, source)
        if attempt == 3 or not marks and end is None:
            break               # what is still left after three rewrites is a syntax error
        changed = bytearray(source[:end])
        for at in marks:
            if at + 1 < len(changed):
                changed[at + 1] = ord("!")
        source = bytes(changed)
    result = _check(tree, source)
    result.text = original[:len(source)]
    return result
