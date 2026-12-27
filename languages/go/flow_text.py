"""Text readers shared by the GO-CSRF-001 and GO-DES-001 evidence code (``rules_flows``): the end of a call, the receiver expression
of a method call, and a source text with its comments blanked. None of them looks at facts or at what a call's result is used for
(that is never proof: see ``rules_flows``).
"""
from __future__ import annotations

import re

from languages.go.rules_errors import _match



def blank_comments(src: str) -> str:
    """The source with comments replaced by spaces (strings and runes kept, line breaks and offsets kept)."""
    out: list[str] = []
    i, n = 0, len(src)
    while i < n:
        c, two = src[i], src[i:i + 2]
        if two == "//":
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif two == "/*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", src[i:j]))
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            out.append(src[i:j + 1])
            i = j + 1
        elif c == "`":
            j = src.find("`", i + 1)
            j = n if j < 0 else j + 1
            out.append(src[i:j])
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def call_end(text: str, open_paren: int) -> int:
    e = _match(text, open_paren, "(", ")")
    return e + 1 if e >= 0 else len(text)


def recv_chain(text: str, dot: int) -> tuple[list[str], int]:
    """(names, start) of the receiver expression that ends at the ``.`` at ``dot``: ``g.lim`` is ``["g", "lim"]``, ``limiters[ip]``
    is ``["limiters"]``, ``limiterFor(c)`` is ``["limiterFor()"]``, ``db.Where("a")`` is ``["db", "Where()"]``; ``start`` is the
    offset where the expression begins."""
    out: list[str] = []
    start = dot
    i = dot
    while True:
        while i > 0 and text[i - 1].isspace():
            i -= 1
        call = False
        while i > 0 and text[i - 1] in ")]":
            op, cl = ("(", ")") if text[i - 1] == ")" else ("[", "]")
            depth, j = 0, i - 1
            while j >= 0:
                if text[j] == cl:
                    depth += 1
                elif text[j] == op:
                    depth -= 1
                    if depth == 0:
                        break
                j -= 1
            if j < 0:
                return out[::-1], start
            call = call or op == "("
            i = j
            while i > 0 and text[i - 1].isspace():
                i -= 1
        j = i
        while j > 0 and (text[j - 1].isalnum() or text[j - 1] == "_"):
            j -= 1
        if j == i:
            return out[::-1], start
        out.append(text[j:i] + ("()" if call else ""))
        start = j
        k = j
        while k > 0 and text[k - 1].isspace():
            k -= 1
        if k > 0 and text[k - 1] == ".":
            i = k - 1
            continue
        return out[::-1], start
