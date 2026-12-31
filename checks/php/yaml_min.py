"""A small YAML reader for the parts of YAML that Symfony's config uses. No dependency.

It reads block maps and lists, inline maps and lists, quoted and plain scalars, tags, documents and simple anchors.
Nothing is guessed. A value that it cannot read is `UNREAD` and is listed in `Loaded.problems`; a file whose shape it
cannot follow gives no documents at all and says why in `Loaded.error`.
"""
from __future__ import annotations

import re
from typing import NamedTuple

MAX_LINE = 20_000
MAX_LINES = 50_000
MAX_DEPTH = 40
_MAX_MERGED = 20_000        # keys copied by `<<`, over a whole file


class _Unread:
    def __repr__(self) -> str:
        return "UNREAD"


UNREAD = _Unread()


class Tag(NamedTuple):
    name: str           # "php/const", "tagged_iterator", "service", ...
    value: object


class Map(dict):
    """A mapping that knows the line of each key."""
    def __init__(self):
        super().__init__()
        self.lines: dict = {}
        self.merged = False     # a `<<` brought keys into it


class Seq(list):
    """A list that knows the line of each item."""
    def __init__(self):
        super().__init__()
        self.lines: list = []


class Loaded(NamedTuple):
    documents: list
    problems: list      # (line, why) of each value that was not read
    error: str | None   # why the whole file was not read


class _Bad(Exception):
    def __init__(self, line: int, why: str):
        super().__init__(why)
        self.line, self.why = line, why


_KEY_END = re.compile(r":(?=[ \t]|$)")
_DOUBLE = re.compile(r'"(?:[^"\\]|\\.)*"')
_SINGLE = re.compile(r"'(?:[^']|'')*'")
_NUMBER = re.compile(r"[-+]?(?:0|[1-9][0-9]{0,17})")
_ESCAPES = {"\\": "\\", '"': '"', "/": "/", "n": "\n", "t": "\t", "r": "\r", "0": "\0", " ": " "}
_PLAIN_WORDS = {"true": True, "True": True, "TRUE": True, "false": False, "False": False, "FALSE": False,
                "null": None, "Null": None, "NULL": None, "~": None}
_NAME = re.compile(r"[^\s\[\]{},]+")


def _uncommented(line: str) -> str:
    quote, i, size = "", 0, len(line)
    while i < size:
        c = line[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 1
            elif c == quote:
                if quote == "'" and line[i + 1:i + 2] == "'":
                    i += 1
                else:
                    quote = ""
        elif c in "\"'" and (i == 0 or line[i - 1] in " \t[{,:"):
            quote = c
        elif c == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _unquote(text: str, line: int) -> str:
    body = text[1:-1]
    if text[0] == "'":
        return body.replace("''", "'")
    out, i = [], 0
    while i < len(body):
        c = body[i]
        if c == "\\":
            escaped = _ESCAPES.get(body[i + 1:i + 2])
            if escaped is None:
                raise _Bad(line, "an escape in a string that is not read")
            out.append(escaped)
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _plain(text: str):
    if text in _PLAIN_WORDS:
        return _PLAIN_WORDS[text]
    return int(text) if _NUMBER.fullmatch(text) else text


class _Reader:
    def __init__(self):
        self.problems: list = []
        self.anchors: dict = {}
        self.merged = 0
        self.lines: list = []       # (indent, content, line number)
        self.i = 0

    def unread(self, line: int, why: str):
        self.problems.append((line, why))
        return UNREAD

    # ------------------------------------------------------------ block

    def dash(self) -> bool:
        content = self.lines[self.i][1]
        return content == "-" or content.startswith("- ")

    def deeper(self, indent: int) -> bool:
        return self.i < len(self.lines) and self.lines[self.i][0] > indent

    def skip(self, indent: int) -> None:
        while self.deeper(indent):
            self.i += 1

    def block(self, depth: int):
        indent, content, line = self.lines[self.i]
        if depth > MAX_DEPTH:
            raise _Bad(line, "nested too deeply")
        if self.dash():
            return self.sequence(indent, depth)
        if content == "?" or content.startswith("? "):
            raise _Bad(line, "a key that is not read")
        if content[0] in "{[" or not self.key_of(content):
            return self.value(content, indent - 1, depth, line)
        return self.mapping(indent, depth)

    def sequence(self, indent: int, depth: int):
        out = Seq()
        while self.i < len(self.lines) and self.lines[self.i][0] == indent and self.dash():
            content, line = self.lines[self.i][1], self.lines[self.i][2]
            rest = content[1:].lstrip()
            out.lines.append(line)
            if not rest:
                self.i += 1
                out.append(self.block(depth + 1) if self.deeper(indent) else None)
            elif rest[0] not in "{[!&*" and (rest == "-" or rest.startswith("- ") or self.key_of(rest)):
                inner = indent + len(content) - len(rest)
                self.lines[self.i] = (inner, rest, line)
                out.append(self.block(depth + 1))
            else:
                out.append(self.value(rest, indent, depth, line))
        return out

    def key_of(self, content: str):
        """(the key as written, what follows the colon), or None when the line has no key."""
        quoted = _DOUBLE.match(content) or _SINGLE.match(content)
        if content[0] in "{[\"'" and not quoted:
            return None
        end = _KEY_END.search(content, quoted.end() if quoted else 0)
        if end is None:
            return None
        key = content[:end.start()].rstrip()
        if quoted and len(key) != quoted.end():
            return None
        return key, content[end.end():].strip()

    def mapping(self, indent: int, depth: int):
        out, merges = Map(), []
        while self.i < len(self.lines) and self.lines[self.i][0] == indent and not self.dash():
            content, line = self.lines[self.i][1], self.lines[self.i][2]
            found = self.key_of(content)
            if not found:
                raise _Bad(line, "a line that is not a key and a value")
            written, rest = found
            if not written or written[0] in "?&*!|>%@`":
                raise _Bad(line, "a key that is not read")
            key = _unquote(written, line) if written[0] in "\"'" else written
            anchor = None
            if rest.startswith("&"):
                name, _, after = rest[1:].partition(" ")
                if not _NAME.fullmatch(name):
                    raise _Bad(line, "an anchor that is not read")
                anchor, rest = name, after.strip()
            if rest:
                got = self.value(rest, indent, depth, line)
            else:
                self.i += 1
                below = self.deeper(indent) or self.i < len(self.lines) and self.lines[self.i][0] == indent \
                    and self.dash()
                got = self.block(depth + 1) if below else None
            if anchor:
                self.anchors[anchor] = got
            if key == "<<":
                merges.append((got, line))
                continue
            if key in out:
                raise _Bad(line, "a key that is written twice")
            out[key] = got
            out.lines[key] = line
        if self.deeper(indent):
            raise _Bad(self.lines[self.i][2], "an indentation that does not fit")
        return self.merge(out, merges)

    def merge(self, out: Map, merges: list):
        out.merged = bool(merges)
        for source, line in merges:
            sources = source if isinstance(source, list) else [source]
            if not all(isinstance(s, Map) for s in sources):
                return self.unread(line, "a merge key that is not read")
            for one in sources:
                self.merged += len(one)
                if self.merged > _MAX_MERGED:
                    return self.unread(line, "too much is merged")
                for key, value in one.items():
                    if key not in out:
                        out[key] = value
                        out.lines[key] = line
        return out

    # ------------------------------------------------------------ one value

    def value(self, text: str, indent: int, depth: int, line: int):
        """What follows `key:` or `- `, and the lines below that belong to it."""
        self.i += 1
        if depth > MAX_DEPTH:
            raise _Bad(line, "nested too deeply")
        if text[0] in "|>":
            self.skip(indent)
            return self.unread(line, "a block of text")
        if text[0] in "{[":
            parts, quote, open_ = [], "", 0
            while True:
                open_, quote = _brackets(text, open_, quote)
                parts.append(text)
                if open_ <= 0 and not quote or self.i >= len(self.lines):
                    break
                text = self.lines[self.i][1]
                self.i += 1
            return self.flow(" ".join(parts), line)
        if text.startswith("!"):
            tag, _, rest = text.partition(" ")
            rest = rest.strip()
            if rest:
                self.i -= 1
                got = self.value(rest, indent, depth + 1, line)
            else:
                got = self.block(depth + 1) if self.deeper(indent) else None
            return Tag(tag.lstrip("!"), got)
        if self.deeper(indent):     # a value that goes on over several lines
            self.skip(indent)
            return self.unread(line, "a value over several lines")
        if text[0] == "&":
            name, _, rest = text[1:].partition(" ")
            if not rest.strip() or not _NAME.fullmatch(name):
                return self.unread(line, "an anchor that is not read")
            self.i -= 1
            got = self.value(rest.strip(), indent, depth + 1, line)
            self.anchors[name] = got
            return got
        if text[0] == "*":
            if text[1:] not in self.anchors:
                return self.unread(line, "an alias that is not known")
            return self.anchors[text[1:]]
        if text[0] in "\"'":
            if not (_DOUBLE if text[0] == '"' else _SINGLE).fullmatch(text):
                return self.unread(line, "a string that is not closed on its line")
            return _unquote(text, line)
        if text[0] in "]}%@`," or _KEY_END.search(text):
            return self.unread(line, "a value that is not read")
        return _plain(text)

    def flow(self, text: str, line: int):
        """An inline map or list. Read with one pass over the characters."""
        size = len(text)
        pos = 0

        def space():
            nonlocal pos
            while pos < size and text[pos] in " \t":
                pos += 1

        def item(depth: int):
            nonlocal pos
            space()
            if depth > MAX_DEPTH or pos >= size:
                raise _Bad(line, "an inline value that is not read")
            c = text[pos]
            if c in "{[":
                pos += 1
                end = "}" if c == "{" else "]"
                out = Map() if c == "{" else Seq()
                while True:
                    space()
                    if pos >= size:
                        raise _Bad(line, "an inline value that is not closed")
                    if text[pos] == end:
                        pos += 1
                        return out
                    first = item(depth + 1)
                    space()
                    if pos < size and text[pos] == ":":
                        pos += 1
                        space()
                        second = None if pos < size and text[pos] in ",}]" else item(depth + 1)
                        if not isinstance(first, (str, int)):
                            raise _Bad(line, "a key that is not read")
                        if first == "<<":
                            raise _Bad(line, "a merge key in an inline value, which is not read")
                        if c == "{":
                            if str(first) in out:
                                raise _Bad(line, "a key that is written twice")
                            out[str(first)] = second
                            out.lines[str(first)] = line
                        else:
                            single = Map()
                            single[str(first)], single.lines[str(first)] = second, line
                            out.append(single)
                            out.lines.append(line)
                    elif c == "{":
                        if not isinstance(first, str):
                            raise _Bad(line, "a key that is not read")
                        out[first], out.lines[first] = None, line
                    else:
                        out.append(first)
                        out.lines.append(line)
                    space()
                    if pos < size and text[pos] == ",":
                        pos += 1
                    elif pos >= size or text[pos] != end:
                        raise _Bad(line, "an inline value that is not read")
            if c in "\"'":
                found = (_DOUBLE if c == '"' else _SINGLE).match(text, pos)
                if not found:
                    raise _Bad(line, "a string that is not closed")
                pos = found.end()
                return _unquote(found.group(), line)
            start = pos
            while pos < size and text[pos] not in ",[]{}" and not (
                    text[pos] == ":" and (pos + 1 >= size or text[pos + 1] in " \t,[]{}")):
                pos += 1
            word = text[start:pos].strip()
            if not word or word[0] in "|>%@`":
                raise _Bad(line, "an inline value that is not read")
            if word.startswith("!"):
                tag, _, rest = word.partition(" ")
                if not rest.strip():
                    space()
                    if pos < size and text[pos] not in ",]}:":
                        return Tag(tag[1:], item(depth + 1))
                    return Tag(tag[1:], None)
                return Tag(tag[1:], _plain(rest.strip()))
            if word.startswith("*"):
                if word[1:] not in self.anchors:
                    return self.unread(line, "an alias that is not known")
                return self.anchors[word[1:]]
            if word.startswith("&"):
                return self.unread(line, "an anchor inside an inline value")
            return _plain(word)

        try:
            out = item(0)
            space()
        except _Bad as bad:
            return self.unread(bad.line, bad.why)
        return out if pos >= size else self.unread(line, "something after an inline value")


def _brackets(text: str, open_: int, quote: str) -> tuple:
    i, size = 0, len(text)
    while i < size:
        c = text[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 1
            elif c == quote:
                quote = ""
        elif c in "\"'" and (i == 0 or text[i - 1] in " \t[{,:"):
            quote = c
        elif c in "[{":
            open_ += 1
        elif c in "]}":
            open_ -= 1
        i += 1
    return open_, quote


def load(text: str) -> Loaded:
    """The documents of a YAML text."""
    reader = _Reader()
    documents: list = [[]]
    raw = text.removeprefix("\ufeff").split("\n")
    if len(raw) > MAX_LINES:
        return Loaded([], [], "too many lines")
    try:
        for number, line in enumerate(raw, start=1):
            if len(line) > MAX_LINE:
                raise _Bad(number, "a line that is too long")
            line = _uncommented(line.rstrip("\r"))
            content = line.lstrip(" ")
            if not content:
                continue
            if content[0] == "\t":
                raise _Bad(number, "a tab in the indentation")
            if line == "---" or line.startswith("--- "):
                if line != "---":
                    raise _Bad(number, "content on a document line")
                documents.append([])
            elif line != "...":
                documents[-1].append((len(line) - len(content), content, number))
        out = []
        for lines in documents:
            if not lines:
                continue
            reader.lines, reader.i = lines, 0
            out.append(reader.block(0))
            if reader.i < len(reader.lines):
                raise _Bad(reader.lines[reader.i][2], "a line that does not fit")
    except _Bad as bad:
        return Loaded([], reader.problems, f"{bad.why} (line {bad.line})")
    except RecursionError:
        return Loaded([], reader.problems, "nested too deeply")
    return Loaded(out, reader.problems, None)
