"""Where in a page a value is printed, from the HTML written before it.

`feed(state, text)` reads constant HTML on from a `State`, however the text is cut into pieces; `after_value` moves past
something printed that is not constant; `merge` joins the states of two branches; `use_of` gives the use for which
`values.safe_for` has to call the value harmless there. All of it is linear in the length of the text.
"""
from __future__ import annotations

import re
from enum import Enum
from typing import NamedTuple

from checks.php.tables import Use

Place = Enum("Place", "TEXT ATTR_QUOTED ATTR_SINGLE ATTR_UNQUOTED ATTR_URL ATTR_OTHER SCRIPT STYLE COMMENT UNKNOWN")

PLAIN_ATTRS = frozenset({"title", "alt", "value", "class", "id", "name", "placeholder", "content", "label"})
URL_ATTRS = frozenset({"href", "src", "action", "formaction", "data", "poster", "xlink:href", "srcset"})
_RAW_TEXT = frozenset({"textarea", "title"})        # tags are not read inside them
_KEPT = 100             # characters of an attribute value that are kept: its start says what a URL is
_NAME_LIMIT = 64


class State(NamedTuple):
    mode: str = "text"      # text raw script style comment bogus attrs name after before dq sq uq unknown
    tag: str = ""
    closing: bool = False
    attr: str = ""
    value: str = ""         # the constant start of the attribute value
    base: bool = False      # the attribute value starts with something that is not constant
    equiv: bool = False     # the tag has `http-equiv`
    kind: str = ""          # of a script: "" runs, "data" does not
    js: str = ""            # in a script: the string or comment that is open
    prev: str = ""          # in a script: the last sign, which says whether "/" starts a pattern
    rest: str = ""          # the end of the text read so far, when what it is depends on what follows


START = State()
UNKNOWN = State("unknown")

_TAG_NAME = re.compile(r"[^\s/>]*")
_ATTR_NAME = re.compile(r"[^\s/>=]*")
_SPACE = re.compile(r"[\s/]*")
# complete attributes that say nothing about what follows, passed over in one step: all but `type` and `http-equiv`
_SKIPPED = re.compile(r"""(?:[\s/]+(?!(?i:type|http-equiv)(?![^\s/>=]))[^\s/>=]+"""     # a name, then
                      r"""(?:\s*=\s*(?:(?:"[^"]*"|'[^']*')(?=[\s/>])"""                  # a quoted value
                      r"""|[^\s>"'][^\s>]*(?![^\s>])(?=[\s>]))"""                        # or an unquoted one
                      r"""|(?=\s*[^\s=])(?=[\s/>])))+""")                                 # or none
_BLANK = re.compile(r"\s*")
_UNQUOTED_END = re.compile(r"[\s>]")
_END_COMMENT = re.compile(r"--!?>")
_END_SCRIPT = re.compile(r"</script(?=[\s/>])", re.I)
_END_STYLE = re.compile(r"</style(?=[\s/>])", re.I)
_END_RAW = {name: re.compile(f"</{name}(?=[\\s/>])", re.I) for name in _RAW_TEXT}
# after branches that left different places open, the end of a block says where the text is again
_RESYNC = re.compile(r"</(?:div|p|body|html|head|table|tr|td|ul|ol|li|form)\s*>", re.I)
_JS_SIGN = re.compile(r"""["'`/\\\n]""")


def feed(state: State, text: str) -> State:
    """The state after this constant text."""
    if not text:
        return state
    s = state.rest + text
    i, size = 0, len(s)
    state = state._replace(rest="")
    while i < size:
        mode = state.mode
        if mode == "text":
            at = s.find("<", i)
            if at < 0:
                break
            state, i = _open(state, s, at)
        elif mode in ("attrs", "name", "after", "before"):
            state, i = _in_tag(state, s, i)
        elif mode in ("dq", "sq"):
            at = s.find('"' if mode == "dq" else "'", i)
            end = size if at < 0 else at
            if len(state.value) < _KEPT:
                state = state._replace(value=(state.value + s[i:min(end, i + _KEPT)])[:_KEPT])
            if at < 0:
                break
            state, i = _closed(state), at + 1
        elif mode == "uq":
            found = _UNQUOTED_END.search(s, i)
            end = found.start() if found else size
            if len(state.value) < _KEPT:
                state = state._replace(value=(state.value + s[i:min(end, i + _KEPT)])[:_KEPT])
            if not found:
                break
            state, i = _closed(state), end
        elif mode == "comment":
            found = _END_COMMENT.search(s, i)
            if not found:
                state = state._replace(rest=s[max(i, size - 3):])
                break
            state, i = START, found.end()
        elif mode == "bogus":
            at = s.find(">", i)
            if at < 0:
                break
            state, i = START, at + 1
        elif mode in ("script", "style", "raw"):
            end = _END_SCRIPT if mode == "script" else _END_STYLE if mode == "style" else _END_RAW[state.tag]
            found = end.search(s, i)
            if found:
                state, i = State("attrs", state.tag, True), found.end()
                continue
            at = s.rfind("<", max(i, size - 12))        # it may be the start of the end tag
            stop = size if at < 0 else at
            if mode == "script" and not state.kind:
                state = _script(state, s, i, stop)
            state = state._replace(rest=s[stop:])
            break
        else:       # unknown
            found = _RESYNC.search(s, i)
            if not found:
                at = s.rfind("<", max(i, size - 8))
                state = state._replace(rest=s[at:] if at >= 0 else "")
                break
            state, i = START, found.end()
    return state


def _open(state: State, s: str, at: int) -> tuple:
    """What a `<` in text starts."""
    head = s[at:at + 4]
    if head == "<!--":
        return State("comment"), at + 2      # its own dashes may belong to the end: <!-->, <!--->
    if "<!--".startswith(head):        # "<", "<!", "<!-" at the end
        return state._replace(rest=head), len(s)
    if head[1] in "!?":
        return State("bogus"), at + 2
    closing = head[1] == "/"
    start = at + 2 if closing else at + 1
    if start >= len(s):
        return state._replace(rest=s[at:]), len(s)
    if not (s[start].isascii() and s[start].isalpha()):
        return state, at + 1
    end = _TAG_NAME.match(s, start).end()
    if end == len(s) and end - start < _NAME_LIMIT:
        return state._replace(rest=s[at:]), end
    return State("attrs", s[start:min(end, start + _NAME_LIMIT)].lower(), closing), end


def _in_tag(state: State, s: str, i: int) -> tuple:
    mode = state.mode
    if mode == "name":
        end = _ATTR_NAME.match(s, i).end()
        if len(state.attr) < _NAME_LIMIT:
            state = state._replace(attr=(state.attr + s[i:min(end, i + _NAME_LIMIT)].lower())[:_NAME_LIMIT])
        if end == len(s):
            return state, end
        return _named(state), end
    if mode == "after":
        i = _BLANK.match(s, i).end()
        if i == len(s):
            return state, i
        if s[i] == "=":
            return state._replace(mode="before"), i + 1
        return state._replace(mode="attrs", attr=""), i
    if mode == "before":
        i = _BLANK.match(s, i).end()
        if i == len(s):
            return state, i
        if s[i] in "\"'":
            return state._replace(mode="dq" if s[i] == '"' else "sq", value="", base=False), i + 1
        if s[i] == ">":
            return _tag_end(state), i + 1
        return state._replace(mode="uq", value="", base=False), i
    skipped = _SKIPPED.match(s, i)
    if skipped:
        i = skipped.end()
    i = _SPACE.match(s, i).end()
    if i == len(s):
        return state, i
    if s[i] == ">":
        return _tag_end(state), i + 1
    return state._replace(mode="name", attr=s[i].lower(), value="", base=False), i + 1


def _named(state: State) -> State:
    """An attribute's name is complete."""
    return state._replace(mode="after", equiv=state.equiv or state.attr == "http-equiv")


def _closed(state: State) -> State:
    """An attribute's value is complete."""
    kind = state.kind
    if state.tag == "script" and state.attr == "type" and not state.closing:
        written = state.value.strip().lower()
        runs = written in ("", "module") or "javascript" in written or "ecmascript" in written
        kind = "" if runs and not state.base else "data"
    return state._replace(mode="attrs", attr="", value="", base=False, kind=kind)


def _tag_end(state: State) -> State:
    if not state.closing:
        if state.tag == "script":
            return State("script", "script", kind=state.kind)
        if state.tag == "style":
            return State("style", "style")
        if state.tag in _RAW_TEXT:
            return State("raw", state.tag)
    return START


def _script(state: State, s: str, i: int, stop: int) -> State:
    """Which string or comment of a script is open at `stop`."""
    js, prev = state.js, state.prev
    while i < stop:
        found = _JS_SIGN.search(s, i, stop)
        end = found.start() if found else stop
        if not js:
            plain = s[max(i, end - 40):end].rstrip()
            prev = plain[-1] if plain else prev
        if not found:
            break
        sign, i = s[end], end + 1
        if sign == "\\":
            i += 1 if js in ("'", '"', "`", "r") else 0
        elif sign == "\n":
            if js in ("'", '"', "//", "r"):
                js = ""
        elif not js:
            if sign != "/":
                js = sign
            elif s.startswith("/", i):
                js, i = "//", i + 1
            elif s.startswith("*", i):
                js, i = "/*", i + 1
            elif prev in "(,=:[!&|?{};":       # "" is in every string: a pattern at the start
                js = "r"
            else:
                prev = sign
        elif js == "/*":
            if sign == "/" and end and s[end - 1] == "*":
                js = ""
        elif sign == js or js == "r" and sign == "/":
            js, prev = "", "x"
    return state._replace(js=js, prev=prev)


def after_value(state: State) -> State:
    """Past a printed value that is not constant."""
    if state.rest.startswith("<") and state.mode in ("text", "unknown"):
        name = state.rest[1:].lstrip("/")
        return State("attrs", name.lower(), state.rest.startswith("</")) if state.mode == "text" else UNKNOWN
    if state.rest:
        state = state._replace(rest="")
    mode = state.mode
    if mode == "before":
        return state._replace(mode="uq", value="", base=True)
    if mode in ("dq", "sq", "uq"):
        return state if state.value or state.base else state._replace(base=True)
    if mode in ("name", "after"):
        return state._replace(mode="attrs", attr="")
    if mode == "script" and not state.js:
        return state._replace(prev="x")
    return state


_IN_TAG = frozenset({"attrs", "name", "after", "before", "uq"})
_URL_ORDER = ("fixed", "doubt", "start", "script")


def url_kind(start: str, base: bool = False) -> str:
    """What the constant start of an address leaves to what follows it: "fixed" (the scheme and the host are set, or
    it is a path), "start" (the value chooses the scheme), "script" (what follows is run) or "doubt"."""
    text = start.lstrip(" \t\r\n\f\0").lower()[:_KEPT]
    if not text:
        return "doubt" if base else "start"
    if re.match(r"(?:javascript|vbscript|data):", text):
        return "script"
    if re.match(r"(?:mailto|tel|sms|ftp):", text) or re.match(r"(?:https?:)?//[^/?#]+[/?#]", text):
        return "fixed"
    if re.match(r"(?:https?:|//)", text):
        return "doubt"          # the host is still open
    if base and text[0] in "/?#&=":
        return "fixed"
    if re.match(r"[^:]*[/?#]", text):
        return "fixed"
    if "javascript".startswith(text) or "vbscript".startswith(text) or "data".startswith(text):
        return "script"
    return "doubt" if ":" in text else "fixed"


def _is_url(state: State) -> bool:
    return state.attr in URL_ATTRS or state.tag == "meta" and state.attr == "content" and state.equiv


def use_of(state: State) -> Use:
    """The use for which a value printed here has to be safe."""
    mode = state.mode
    if state.rest.startswith("<") and mode == "text":
        return Use.MARKUP
    if mode == "unknown":
        return Use.UNPLACED
    if mode in _IN_TAG or mode == "style":
        return Use.MARKUP
    if mode == "script":
        if state.kind:
            return Use.JS_DATA
        return {"'": Use.JS_SQ, '"': Use.JS_DQ, "`": Use.JS_TPL}.get(state.js, Use.JS)
    if mode not in ("dq", "sq"):
        return Use.HTML
    attr, single = state.attr, mode == "sq"
    if attr.startswith("on"):
        return Use.EVENT
    if attr in ("style", "srcdoc"):
        return Use.MARKUP
    other = Use.DATA_ATTR_SINGLE if single else Use.DATA_ATTR
    if _is_url(state):
        if state.tag == "meta":
            return Use.URL_START
        kind = url_kind(state.value, state.base)
        if kind == "fixed":
            return Use.URL_AFTER_SINGLE if single else Use.URL_AFTER
        return Use.URL_START if kind == "start" else Use.EVENT if kind == "script" else other
    if attr in PLAIN_ATTRS or attr.startswith("aria-"):
        return Use.HTML_ATTR if single else Use.HTML
    return other


def place_of(state: State) -> Place:
    mode = state.mode
    if mode == "unknown":
        return Place.UNKNOWN
    if state.rest.startswith("<") and mode == "text" or mode in _IN_TAG:
        return Place.ATTR_UNQUOTED
    if mode in ("dq", "sq"):
        if _is_url(state):
            return Place.ATTR_URL
        if state.attr not in PLAIN_ATTRS and not state.attr.startswith("aria-"):
            return Place.ATTR_OTHER
        return Place.ATTR_QUOTED if mode == "dq" else Place.ATTR_SINGLE
    return {"script": Place.SCRIPT, "style": Place.STYLE, "comment": Place.COMMENT}.get(mode, Place.TEXT)


def place(html_before: str) -> Place:
    """The place of a value that follows this HTML."""
    return place_of(feed(START, html_before))


def merge(a: State, b: State) -> State:
    """The state after one of two ways. UNKNOWN when they leave different places open."""
    if a == b:
        return a
    if a.mode in _IN_TAG and b.mode in _IN_TAG:
        same = a.tag == b.tag
        return State("attrs", a.tag if same else "", a.closing and b.closing, equiv=a.equiv or b.equiv,
                     kind=a.kind if a.kind == b.kind else "data")
    if a.mode != b.mode:
        return UNKNOWN
    if a.mode in ("text", "raw", "comment", "style", "bogus"):
        if a.tag != b.tag:
            return UNKNOWN
        return a._replace(rest=a.rest if a.rest == b.rest else "")
    if a.mode == "script":
        if a.js != b.js or a.kind != b.kind:
            return UNKNOWN
        return a._replace(prev=a.prev if a.prev == b.prev else "x", rest=a.rest if a.rest == b.rest else "")
    if a.mode in ("dq", "sq") and use_of(a._replace(value="", base=False)) is use_of(b._replace(value="", base=False)):
        worst = max(a, b, key=lambda s: (_URL_ORDER.index(url_kind(s.value, s.base)), s.value))
        return worst._replace(rest="")
    return UNKNOWN
