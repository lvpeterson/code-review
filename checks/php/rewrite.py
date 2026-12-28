"""What the grammar is given in place of the file: the same length, so every position and line holds.

- `<?xml ...` is HTML; the grammar takes `<?` for a short open tag.
- `$s{0}`, an offset before PHP 8, is a syntax error for the grammar: it gets `$s[0]`.
- `__construct(readonly A $a)`, promotion since PHP 8.1, is one too: that `readonly` gets `public  `.

It also finds where `__halt_compiler();` ends the code. Braces are changed only where a small scanner is sure that it
is in code and that the brace cannot open a block. Where it leaves one, the grammar reports the error.
"""
from __future__ import annotations

import re

XML_DECLARATION = rb"xml(?:\s|-stylesheet)"      # what follows `<?` when it is not PHP
_XML = re.compile(rb"<\?(?=" + XML_DECLARATION + rb")", re.I)
_CANDIDATE = re.compile(rb"[\w\x80-\xff\]\}]\{|__halt_compiler|readonly", re.I)   # without one, nothing needs scanning
_OPEN = re.compile(rb"<\?(?:php(?![\w\x80-\xff])|=)?", re.I)
_CODE = re.compile(rb"""
      (?P<close>\?>)
    | (?P<line>(?://|\#(?!\[))[^\r\n?]*(?:\?(?!>)[^\r\n?]*)*)
    | (?P<block>/\*.*?(?:\*/|\Z))
    | (?P<quote>["'`])
    | (?P<doc><<<[ \t]*(?P<q>["']?)(?P<word>[A-Za-z_\x80-\xff][\w\x80-\xff]*)(?P=q)\r?\n)
    | (?P<var>\$[A-Za-z_\x80-\xff][\w\x80-\xff]*)
    | (?P<arrow>\??->|::)
    | (?P<name>[\w\x80-\xff]+)
    | (?P<space>\s+)
    | (?P<other>.)
""", re.S | re.X)
_HALT_REST = re.compile(rb"\s*\(\s*\)\s*(?:;|\?>)")
_INSIDE = rb"\\.|\{\$|\$\{"      # an escape, or where code starts inside a string
_LABEL = rb"^[ \t]*(?P<label>[A-Za-z_\x80-\xff][\w\x80-\xff]*)"      # may be the end of a heredoc
# What matters inside a string, by its opening mark; `<` is a heredoc and `>` a nowdoc.
_STRINGS = {
    b'"': re.compile(_INSIDE + rb'|(?P<end>")', re.S),
    b"`": re.compile(_INSIDE + rb"|(?P<end>`)", re.S),
    b"'": re.compile(rb"\\.|(?P<end>')", re.S),
    b"<": re.compile(_INSIDE + rb"|" + _LABEL, re.S | re.M),
    b">": re.compile(_LABEL, re.M),
}
_DEPTH = 10_000     # brackets; code nested deeper is left as it is
_VISIBILITY = frozenset({b"public", b"protected", b"private"})


def prepare(source: bytes) -> tuple[bytes, int | None]:
    """(what the grammar gets, where the code seems to end because of `__halt_compiler();`)."""
    source = _XML.sub(b"<!", source)
    if not _CANDIDATE.search(source):
        return source, None
    braces, readonly, halt = _scan(source)
    if braces or readonly:
        changed = bytearray(source)
        for start, end in braces:
            changed[start], changed[end] = ord("["), ord("]")
        for start in readonly:
            changed[start:start + 8] = b"public  "
        source = bytes(changed)
    return source, halt


def _scan(source: bytes) -> tuple[list[tuple[int, int]], list[int], int | None]:
    """(the braces of offsets, where `readonly` alone promotes a parameter, the end by `__halt_compiler`)."""
    braces: list[tuple[int, int]] = []
    readonly: list[int] = []
    declaring = ""          # "function" after that word, "__construct" after its name
    params = 0              # the height of the brackets inside a constructor's parameter list
    alone: int | None = None    # the `readonly` of the parameter the scan is in
    visible = False             # that parameter has a visibility

    # Each open bracket: (character, position, extra). '{' of an offset is 'o'; 'i' is code inside a string.
    stack: list[tuple[str, int, object]] = []
    spoiled = 0             # the brackets below this height cannot be offsets
    inside = 0              # how many strings the code is inside of
    string: bytes | None = None     # the opening mark of the string the scan is in
    word = b""                      # the label that ends it, for a heredoc or nowdoc
    offsettable = False     # the token just before ends something that an offset can follow
    member = False          # after `->` or `::`
    base = False            # what is before that `->` can take an offset
    pos = 0
    html = True
    while len(stack) <= _DEPTH:
        if html:
            found = _OPEN.search(source, pos)
            if not found:
                break
            pos, html, offsettable = found.end(), False, False
            continue
        if string is not None:
            found = _STRINGS[string].search(source, pos)
            if not found:
                break
            pos = found.end()
            if found.lastgroup == "end" or found.lastgroup == "label" and found["label"] == word:
                string, offsettable = None, False
            elif found[0] in (b"{$", b"${"):
                stack.append(("i", found.start(), (string, word)))
                pos = found.start() + (1 if found[0] == b"{$" else 2)
                string, offsettable = None, False
                inside += 1
            continue
        found = _CODE.match(source, pos)
        if not found:
            break
        kind, start, pos = found.lastgroup, found.start(), found.end()
        if kind in ("space", "line", "block"):
            offsettable = False
            continue
        was, offsettable = offsettable, False
        after_member, member = member, False
        before, declaring = declaring, ""
        if params and len(stack) == params and found[0] in (b",", b")"):
            if alone is not None and not visible:
                readonly.append(alone)
            alone, visible = None, False
            if found[0] == b")":
                params = 0
        if kind == "close":
            html, spoiled = True, len(stack)
        elif kind == "quote":
            string = found[0]
        elif kind == "doc":
            string, word = b">" if found["q"] == b"'" else b"<", found["word"]
        elif kind == "var":
            offsettable = True
        elif kind == "arrow":
            member, base = True, was or found[0] == b"::"
        elif kind == "name":
            lower = found[0].lower()
            if lower == b"function":
                declaring = "function"
            elif before == "function" and lower == b"__construct":
                declaring = "__construct"
            elif params and len(stack) == params:
                if lower == b"readonly":
                    alone = start
                visible |= lower in _VISIBILITY
            if after_member:
                offsettable = base
            elif found[0].lower() == b"__halt_compiler" and not inside:
                rest = _HALT_REST.match(source, pos)
                if rest:
                    return braces, readonly, rest.end()
        elif kind == "other":
            char = found[0]
            if char == b"&":
                declaring = before
            if char == b"(" and before == "__construct":
                params, alone, visible = len(stack) + 1, None, False
            if char == b"$":
                member, base = after_member, base       # `->$name`
            elif char == b";":
                spoiled = len(stack)
            elif char in (b"(", b"["):
                stack.append((char.decode(), start, was))
            elif char == b"{":
                if was:
                    stack.append(("o", start, None))
                else:
                    spoiled = len(stack)
                    stack.append(("{", start, None))
            elif char in (b")", b"]", b"}"):
                wanted = {b")": ("(",), b"]": ("[",), b"}": ("{", "o", "i")}[char]
                if not stack or stack[-1][0] not in wanted:
                    spoiled = len(stack)
                    continue
                opened, at, extra = stack.pop()
                usable = len(stack) >= spoiled
                spoiled = min(spoiled, len(stack))
                if opened == "[":
                    offsettable = bool(extra)
                elif opened == "i":
                    string, word = extra
                    inside -= 1
                elif opened == "o" and usable and not inside and source[at + 1:start].strip():
                    braces.append((at, start))
                    offsettable = True
    return braces, readonly, None
