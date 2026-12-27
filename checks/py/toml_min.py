"""TOML loading: ``tomllib``, or a minimal parser where it is missing (Python 3.10).

``load(text)`` returns what ``tomllib.loads(text)`` returns, or raises ``TomlError``. The fallback follows the table
rules of ``tomllib`` and reads strings, integers, booleans, arrays, inline tables, tables and arrays of tables. Floats,
dates, times and anything it is not sure of raise. A document nested deeper than a real manifest raises on both paths,
which also keeps both parsers linear. Error texts never quote the document.
"""
from __future__ import annotations

import re

try:
    import tomllib as _tomllib
except ImportError:         # Python 3.10
    _tomllib = None

MAX_DEPTH = 64              # nested arrays and inline tables
MAX_DOTS = 100              # on one line outside strings and comments; a key, and so a table path, is on one line

# Strings and comments, so that what is inside them is not counted. A multi-line string may end in three to five
# quotes. A closing quote is optional, so a match never fails part way and is never scanned twice; each string
# captures its own, and a string without it stops the check, which could not tell what follows.
_SHAPE = re.compile(r'''"""(?:[^"\\]+|\\[\s\S]|"(?!""))*("{3,5})?|\'\'\'(?:[^']+|'(?!''))*('{3,5})?'''
                    r'''|"(?:[^"\\\n]+|\\.)*(")?|'[^'\n]*(')?|\#[^\n]*|[.\n\[\]{}]''')


class TomlError(ValueError):
    def __init__(self, why: str, line: int = 1):
        super().__init__(why)
        self.lineno = line


def _check_shape(src: str) -> None:
    depth = dots = 0
    line = 1
    for m in _SHAPE.finditer(src):
        token = m[0]
        if token == "\n":
            dots = 0
            line += 1
        elif token == ".":
            dots += 1
            if dots > MAX_DOTS:
                raise TomlError("a key with too many parts", line)
        elif token in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                raise TomlError("nested too deeply", line)
        elif token in "]}":
            depth -= 1
        elif token[0] in "\"'":
            if m.lastindex is None:
                raise TomlError("an unterminated string", line)
            line += token.count("\n")


def load(text: str) -> dict:
    src = text.replace("\r\n", "\n")
    _check_shape(src)
    try:
        if _tomllib is not None:
            return _tomllib.loads(src)
        return _Parser(src).document()
    except TomlError:
        raise
    except (ValueError, RecursionError) as ex:
        raise TomlError("not valid TOML", getattr(ex, "lineno", 1)) from None


# -- the fallback --------------------------------------------------------------------------------------------------
_WS = re.compile(r"[ \t]*")
_WS_NEWLINE = re.compile(r"[ \t\n]*")
_COMMENT = re.compile(r"#[^\x00-\x08\x0a-\x1f\x7f]*")
_BARE = re.compile(r"[A-Za-z0-9_-]+")
_BASIC = re.compile(r'[^"\\\x00-\x08\x0a-\x1f\x7f]*')
_MULTI_BASIC = re.compile(r'[^"\\\x00-\x08\x0b-\x1f\x7f]*')
_LITERAL = re.compile(r"[^'\x00-\x08\x0a-\x1f\x7f]*")
_ILLEGAL_MULTI = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_HEX = re.compile(r"[0-9A-Fa-f]+")
_INTEGER = re.compile(r"0x[0-9A-Fa-f]+(?:_[0-9A-Fa-f]+)*|0o[0-7]+(?:_[0-7]+)*|0b[01]+(?:_[01]+)*"
                      r"|[+-]?(?:0|[1-9][0-9]*(?:_[0-9]+)*)")
_ENDS_VALUE = " \t\n,]}#"
_ESCAPES = {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}
_FROZEN, _EXPLICIT = 0, 1       # as in tomllib: immutable, and may not be declared again by a [table] header


class _Flags:
    def __init__(self):
        self.root: dict = {}
        self.pending: set = set()

    def finalize(self) -> None:
        for key in self.pending:
            self.set(key, _EXPLICIT)
        self.pending.clear()

    def unset_all(self, key: tuple) -> None:
        cont = self.root
        for k in key[:-1]:
            if k not in cont:
                return
            cont = cont[k][2]
        cont.pop(key[-1], None)

    def set(self, key: tuple, flag: int, recursive: bool = False) -> None:
        cont = self.root
        for k in key[:-1]:
            cont = cont.setdefault(k, (set(), set(), {}))[2]
        cont.setdefault(key[-1], (set(), set(), {}))[1 if recursive else 0].add(flag)

    def has(self, key: tuple, flag: int) -> bool:
        if not key:
            return False
        cont = self.root
        for k in key[:-1]:
            if k not in cont:
                return False
            if flag in cont[k][1]:
                return True
            cont = cont[k][2]
        got = cont.get(key[-1])
        return got is not None and (flag in got[0] or flag in got[1])


class _Parser:
    def __init__(self, src: str):
        self.src = src
        self.pos = 0
        self.flags = _Flags()
        self.data: dict = {}

    def fail(self):
        raise TomlError("not valid TOML, or uses a form that is not read", self.src.count("\n", 0, self.pos) + 1)

    def peek(self) -> str:
        return self.src[self.pos:self.pos + 1]

    def eat(self, text: str) -> bool:
        if not self.src.startswith(text, self.pos):
            return False
        self.pos += len(text)
        return True

    def take(self, pattern: re.Pattern) -> str:
        m = pattern.match(self.src, self.pos)
        if not m:
            return ""
        self.pos = m.end()
        return m[0]

    def document(self) -> dict:
        header: tuple = ()
        while True:
            self.take(_WS)
            char = self.peek()
            if not char:
                return self.data
            if char == "\n":
                self.pos += 1
                continue
            if char == "[":
                self.flags.finalize()
                header = self.header()
                self.take(_WS)
            elif char != "#":
                self.key_value(header)
                self.take(_WS)
            self.take(_COMMENT)
            if self.peek() and not self.eat("\n"):
                self.fail()

    def nest(self, root: dict, key: tuple, lists: bool = True) -> dict:
        cont = root
        for k in key:
            cont = cont.setdefault(k, {})
            if lists and isinstance(cont, list):
                cont = cont[-1]
            if not isinstance(cont, dict):
                self.fail()
        return cont

    def header(self) -> tuple:
        array = self.eat("[[")
        if not array:
            self.pos += 1
        self.take(_WS)
        key = self.key()
        if self.flags.has(key, _FROZEN):
            self.fail()
        if array:
            self.flags.unset_all(key)
            self.flags.set(key, _EXPLICIT)
            parent = self.nest(self.data, key[:-1])
            tables = parent.setdefault(key[-1], [])
            if not isinstance(tables, list):
                self.fail()
            tables.append({})
        else:
            if self.flags.has(key, _EXPLICIT):
                self.fail()
            self.flags.set(key, _EXPLICIT)
            self.nest(self.data, key)
        if not self.eat("]]" if array else "]"):
            self.fail()
        return key

    def key_value(self, header: tuple) -> None:
        key, value = self.pair(0)
        for i in range(1, len(key)):
            part = header + key[:i]
            if self.flags.has(part, _EXPLICIT):
                self.fail()
            self.flags.pending.add(part)
        parent = header + key[:-1]
        if self.flags.has(parent, _FROZEN):
            self.fail()
        nest = self.nest(self.data, parent)
        if key[-1] in nest:
            self.fail()
        if isinstance(value, (dict, list)):
            self.flags.set(header + key, _FROZEN, recursive=True)
        nest[key[-1]] = value

    def pair(self, depth: int) -> tuple:
        key = self.key()
        if not self.eat("="):
            self.fail()
        self.take(_WS)
        return key, self.value(depth)

    def key(self) -> tuple:
        parts = []
        while True:
            char = self.peek()
            if char == '"':
                self.pos += 1
                parts.append(self.basic(False))
            elif char == "'":
                self.pos += 1
                parts.append(self.literal())
            else:
                parts.append(self.take(_BARE) or self.fail())
            self.take(_WS)
            if len(parts) > MAX_DOTS + 1:
                self.fail()
            if not self.eat("."):
                return tuple(parts)
            self.take(_WS)

    def value(self, depth: int):
        if depth > MAX_DEPTH:
            self.fail()
        if self.eat('"""'):
            return self.multiline('"')
        if self.eat("'''"):
            return self.multiline("'")
        if self.eat('"'):
            return self.basic(False)
        if self.eat("'"):
            return self.literal()
        if self.eat("["):
            return self.array(depth + 1)
        if self.eat("{"):
            return self.inline(depth + 1)
        if self.eat("true"):
            return True
        if self.eat("false"):
            return False
        number = self.take(_INTEGER)
        if not number or (self.peek() and self.peek() not in _ENDS_VALUE):
            self.fail()                                     # a float, a date, a time, or not a value
        return int(number, 0)

    def literal(self) -> str:
        text = self.take(_LITERAL)
        if not self.eat("'"):
            self.fail()
        return text

    def multiline(self, quote: str) -> str:
        self.eat("\n")
        if quote == "'":
            end = self.src.find("'''", self.pos)
            if end < 0 or _ILLEGAL_MULTI.search(self.src, self.pos, end):
                self.fail()
            text, self.pos = self.src[self.pos:end], end + 3
        else:
            text = self.basic(True)
        for _ in range(2):                                  # one or two quotes may end the content
            if self.eat(quote):
                text += quote
        return text

    def basic(self, multiline: bool) -> str:
        out: list[str] = []
        plain = _MULTI_BASIC if multiline else _BASIC
        while True:
            out.append(self.take(plain))
            if multiline and self.eat('"""'):
                break
            if self.eat('"'):
                if not multiline:
                    break
                out.append('"')
            elif self.eat("\\"):
                out.append(self.escape(multiline))
            else:
                self.fail()
        return "".join(out)

    def escape(self, multiline: bool) -> str:
        char = self.peek()
        self.pos += 1
        if multiline and char in (" ", "\t", "\n"):
            if char != "\n":
                self.take(_WS)
                if not self.peek():
                    return ""
                if not self.eat("\n"):
                    self.fail()
            self.take(_WS_NEWLINE)
            return ""
        if char in ("u", "U"):
            size = 4 if char == "u" else 8
            digits = self.src[self.pos:self.pos + size]
            if len(digits) != size or not _HEX.fullmatch(digits):
                self.fail()
            self.pos += size
            code = int(digits, 16)
            if not (code <= 0xD7FF or 0xE000 <= code <= 0x10FFFF):
                self.fail()
            return chr(code)
        got = _ESCAPES.get(char)
        return self.fail() if got is None else got

    def blank(self) -> None:
        """White space, newlines and comments inside an array."""
        while True:
            start = self.pos
            self.take(_WS_NEWLINE)
            self.take(_COMMENT)
            if self.pos == start:
                return

    def array(self, depth: int) -> list:
        out: list = []
        while True:
            self.blank()
            if self.eat("]"):
                return out
            out.append(self.value(depth))
            self.blank()
            if self.eat("]"):
                return out
            if not self.eat(","):
                self.fail()

    def inline(self, depth: int) -> dict:
        out: dict = {}
        flags = _Flags()
        self.take(_WS)
        if self.eat("}"):
            return out
        while True:
            key, value = self.pair(depth)
            if flags.has(key, _FROZEN):
                self.fail()
            nest = self.nest(out, key[:-1], lists=False)
            if key[-1] in nest:
                self.fail()
            nest[key[-1]] = value
            self.take(_WS)
            if self.eat("}"):
                return out
            if not self.eat(","):
                self.fail()
            if isinstance(value, (dict, list)):
                flags.set(key, _FROZEN, recursive=True)
            self.take(_WS)
