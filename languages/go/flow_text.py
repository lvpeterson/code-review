"""Text readers shared by the GO-CSRF-001 and GO-DES-001 evidence code (``rules_flows``): what happens to the result of a call, what a
receiver expression is tied to, and a source text with its comments blanked.

None of them looks at facts. They work on the stripped text of a region (comments, strings and runes blanked, offsets kept), so a
bracket or a name in a string or a comment never counts.
"""
from __future__ import annotations

import re

from languages.go.rules_errors import _match

_IDENT = r"[A-Za-z_]\w*"
# what a block does when it denies: it returns, aborts, panics or answers with an error status
_DENY = re.compile(
    r"\breturn\b|\bpanic\s*\(|\bAbort\w*\s*\(|\bhttp\s*\.\s*Error\s*\(|\.\s*(?:WriteHeader|SendStatus|Status|AbortWithStatus\w*)\s*\(|"
    r"\blog\s*\.\s*Fatal\w*\s*\(|\bos\s*\.\s*Exit\s*\(")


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


def block_after(text: str, pos: int) -> str:
    """The text of the ``{...}`` block that follows ``pos`` in the same statement (and an ``else`` block after it), or ""."""
    depth = 0
    i = pos
    while i < len(text):
        ch = text[i]
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "{" and depth <= 0:
            end = _match(text, i, "{", "}")
            if end < 0:
                return text[i:]
            body = text[i:end + 1]
            m = re.match(r"\s*else\b", text[end + 1:])
            if m:
                nxt = text.find("{", end + 1)
                nend = _match(text, nxt, "{", "}") if nxt >= 0 else -1
                if nend > 0 and not re.match(r"\s*else\s+if\b", text[end + 1:]):
                    body += text[nxt:nend + 1]
            return body
        i += 1
    return ""


def denies(block: str) -> bool:
    return bool(_DENY.search(block))


def _header_of(text: str, start: int) -> str:
    """The text from ``start`` to the ``{`` that opens the statement's block."""
    depth = 0
    for i in range(start, len(text)):
        ch = text[i]
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "{" and depth <= 0:
            return text[start:i]
    return text[start:]


def names_decide(text: str, names: list[str], frm: int, allow_return: bool) -> bool:
    """True when one of ``names`` is read in the header of an ``if`` or ``switch`` after ``frm`` whose block denies (or, with
    ``allow_return``, in a ``return`` statement)."""
    for name in names:
        w = rf"\b{re.escape(name)}\b"
        for m in re.finditer(r"\b(?:if|switch)\b", text[frm:]):
            at = frm + m.end()
            header = _header_of(text, at)
            if re.search(w, header) and denies(block_after(text, at)):
                return True
        if allow_return and re.search(rf"\breturn\b[^\n;]*{w}", text[frm:]):
            return True
    return False


def result_use(text: str, pos: int, end: int, allow_return: bool = False) -> str:
    """What the code does with the result of the call written at ``text[pos:end]``:

    ``decided``   it is read in the header of an ``if`` or ``switch`` whose block denies (directly, or through the names it was
                  assigned to), or returned (when ``allow_return``)
    ``ignored``   a bare statement, a ``go`` or ``defer`` statement, or assigned only to ``_``
    ``unused``    anything else (assigned and never decided on, an argument of another call, a log line)
    """
    b = pos
    while b > 0 and text[b - 1] not in ";{}\n":
        b -= 1
    ps = text[b:pos].strip()
    if ps == "" or ps in ("go", "defer"):
        return "ignored"
    if re.fullmatch(r"return", ps):
        return "decided" if allow_return else "unused"
    m = re.fullmatch(rf"(?:(?:else\s+)?(?:if|switch)\s+)?(?:var\s+)?({_IDENT}(?:\s*,\s*{_IDENT})*)\s*(?::=|=)", ps)
    if m:
        names = [n.strip() for n in m.group(1).split(",") if n.strip() != "_"]
        if not names:
            return "ignored"
        if re.match(r"(?:else\s+)?(?:if|switch)\b", ps):          # ``if err := f(); err != nil {``: the header is this statement
            header = _header_of(text, end)
            if any(re.search(rf"\b{re.escape(n)}\b", header) for n in names) and denies(block_after(text, end)):
                return "decided"
        return "decided" if names_decide(text, names, end, allow_return) else "unused"
    if re.match(r"(?:else\s+)?(?:if|switch)\b", ps):
        return "decided" if denies(block_after(text, end)) else "unused"
    return "unused"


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
