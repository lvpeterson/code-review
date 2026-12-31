"""Just enough of an HTML and JavaScript reader to say where an output of a template lands.

The contexts: `html`, `attr` (inside a quoted value), `url` (it can begin an address), `urlmaybe` (it may),
`url_unquoted`, `unquoted` (markup), `srcdoc`, `datapage` (a `data:` page), `script` (inside a string of a script)
and `jsbare` (script code, where escaping for a string does not protect)."""
from __future__ import annotations

import re
from html import unescape

_URL_ATTRS = frozenset("href src action formaction data xlink:href".split())
# tags whose `src` is loaded and never run as script
_LOADED = frozenset("img video audio source input track".split())
# tags that show what a `data:` address holds as a page
_FRAMES = frozenset("iframe a area object embed frame".split())
_DATA_PAGE = re.compile(r"data:(?:text/html|text/xml|application/xhtml|application/xml|image/svg)")
_REFRESH = re.compile(r"\d\s*[;,]\s*url\s*=\s*['\"]?$", re.I)
_DATA_SCRIPT = re.compile(r"json|template|html|x-handlebars", re.I)
_SPACE = " \t\r\n\f"
# the markup that leaves the reader where a partial lands
_OPENED = {"attr": '<a title="', "url": '<a href="', "urlmaybe": '<a href="', "url_unquoted": "<a href=",
           "unquoted": "<a ", "srcdoc": '<a srcdoc="', "datapage": '<iframe src="data:text/html,'}
# what may come before a `/` that opens a regular expression
_BEFORE_REGEX = frozenset(["", *"(,=:[!&|?{};+-*%<>~^}"])


class Js:
    """Whether a place in a script is inside a string (or a line comment), where `j` protects."""

    def __init__(self):
        self.quote, self.prev, self.escape, self.slash, self.star = "", "", False, False, False

    def feed(self, c: str) -> None:
        q = self.quote
        if q == "//":
            if c == "\n":
                self.quote = ""
        elif q == "/*":
            if self.star and c == "/":
                self.quote = ""
            self.star = c == "*"
        elif q:
            if self.escape:
                self.escape = False
            elif c == "\\":
                self.escape = True
            elif q in ("re", "re["):
                if c == "\n" or c == "/" and q == "re":
                    self.quote, self.prev = "", "x"
                elif c in "[]":
                    self.quote = "re[" if c == "[" else "re"
            elif c == q:
                self.quote, self.prev = "", "x"
            elif c == "\n" and q != "`":
                self.quote = ""
        else:
            if self.slash:
                self.slash = False
                if c in "/*":
                    self.quote = "//" if c == "/" else "/*"
                    return
                if self.prev in _BEFORE_REGEX:
                    self.quote = "re"
                    self.feed(c)
                    return
                self.prev = "/"
            if c == "/":
                self.slash = True
            elif c in "\"'`":
                self.quote = c
            elif c not in _SPACE:
                self.prev = c

    def context(self) -> str:
        return "script" if self.quote in ('"', "'", "`", "//") else "jsbare"

    @staticmethod
    def of(text: str) -> str:
        js = Js()
        for c in text:
            js.feed(c)
        return js.context()


class Html:
    """Just enough of an HTML reader to say where an output lands."""

    def __init__(self, start: str = ""):
        """`start`: the context of the place a partial or a block lands in, "js" for a script file."""
        self.state, self.tag, self.name, self.value = "data", "", "", ""
        self.closing, self.raw, self.kind, self.tail = False, "", "", ""
        self.outputs, self.control, self.js = 0, False, Js()
        if start in ("script", "jsbare", "js"):
            self.state, self.raw = "rawtext", "\0" if start == "js" else "script"
            self.js.quote = '"' if start == "script" else ""
        elif start in _OPENED:
            self.feed(_OPENED[start])
            self.outputs = int(start == "urlmaybe")

    def feed(self, text: str) -> None:
        for c in text:
            getattr(self, "_" + self.state)(c)

    def _data(self, c: str) -> None:
        if c == "<":
            self.state, self.tag, self.closing, self.kind = "lt", "", False, ""

    def _lt(self, c: str) -> None:
        if c == "/" and not self.closing:
            self.closing = True
        elif c.isalpha() or c == "!":
            self.state, self.tag = "tag", c.lower()
        else:
            self.state = "data"

    def _tag(self, c: str) -> None:
        if c in _SPACE or c == "/":
            self.state = "gap"
        elif c == ">":
            self._close()
        else:
            self.tag += c.lower()
            if self.tag == "!--":
                self.state, self.tail = "comment", ""

    def _comment(self, c: str) -> None:
        self.tail = (self.tail + c)[-3:]
        if self.tail == "-->":
            self.state = "data"

    def _close(self) -> None:
        self.state = "data"
        if not self.closing and (self.tag == "style" or self.tag == "script" and not _DATA_SCRIPT.search(self.kind)):
            self.state, self.raw, self.tail = "rawtext", self.tag, ""
            self.js = Js()

    def _rawtext(self, c: str) -> None:
        self.js.feed(c)
        end = "</" + self.raw
        self.tail = (self.tail + c.lower())[-(len(end) + 1):]
        if self.tail[:-1] == end and c in _SPACE + "/>":
            self.tag, self.closing = self.raw, True
            if c == ">":
                self.state = "data"
            else:
                self.state = "gap"

    def _gap(self, c: str) -> None:
        if c == ">":
            self._close()
        elif c not in _SPACE and c != "/":
            self.state, self.name = "name", c.lower()

    def _name(self, c: str) -> None:
        if c == "=":
            self._before()
        elif c in _SPACE:
            self.state = "after_name"
        elif c == ">":
            self._close()
        else:
            self.name += c.lower()

    def _after_name(self, c: str) -> None:
        if c == "=":
            self._before()
        elif c not in _SPACE:
            self.state = "gap"
            self._gap(c)

    def _before(self) -> None:
        self.state, self.value, self.outputs, self.control = "before_value", "", 0, False

    def _before_value(self, c: str) -> None:
        if c in "\"'":
            self.state = "dq" if c == '"' else "sq"
        elif c == ">":
            self._close()
        elif c not in _SPACE:
            self.state, self.value = "unq", c

    def _quoted(self, c: str, quote: str) -> None:
        if c == quote:
            self._ended()
            self.state = "gap"
        else:
            self.value += c

    def _dq(self, c: str) -> None:
        self._quoted(c, '"')

    def _sq(self, c: str) -> None:
        self._quoted(c, "'")

    def _unq(self, c: str) -> None:
        if c in _SPACE:
            self._ended()
            self.state = "gap"
        elif c == ">":
            self._ended()
            self._close()
        else:
            self.value += c

    def _ended(self) -> None:
        if self.name == "type":
            self.kind = self.value

    def context(self) -> str:
        if self.state == "rawtext":
            return "html" if self.raw == "style" else self.js.context()
        if self.state in ("data", "comment"):
            return "html"
        if self.state not in ("before_value", "dq", "sq", "unq"):
            return "unquoted"
        bare = self.state in ("before_value", "unq")
        if self.name.startswith("on"):
            return Js.of(unescape(self.value))
        if self.name == "srcdoc":
            return "srcdoc"
        if self.tag == "meta" and self.name == "content" and _REFRESH.search(self.value):
            return "url"
        if self.name not in _URL_ATTRS:
            return "unquoted" if bare else "attr"
        if self.name == "src" and self.tag in _LOADED and not bare:
            return "attr"
        before = "".join(self.value.split()).lower()
        if before.startswith("javascript:"):
            return Js.of(unescape(self.value).partition(":")[2])
        if self.tag in _FRAMES and _DATA_PAGE.match(before):
            return "datapage"
        if bare:
            return "url_unquoted" if not before and not self.outputs else "unquoted"
        if not before:
            return "urlmaybe" if self.outputs else "url"
        if self.control or "javascript:".startswith(before):
            return "urlmaybe"
        return "attr"

    def output(self) -> None:
        if self.state == "rawtext":
            self.js.prev = "x"
        if self.state == "before_value":
            self.state = "unq"
        if self.state in ("dq", "sq", "unq"):
            self.outputs += 1
