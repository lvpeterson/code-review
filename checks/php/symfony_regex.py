"""A small, safe part of PCRE, to decide whether a path pattern of a rule or firewall can match a route's path.

Read: plain and escaped characters, ".", ".*", groups with "|", "^", "$" and simple classes. Nothing else may repeat,
so matching walks a set of states over the path and never backtracks.
"""
from __future__ import annotations

from functools import lru_cache

_LONG = 200         # of a pattern
_PATH = 300
_WORDS = 50
_DEEP = 6
ANY = frozenset(map(chr, range(128)))
NO_SLASH = ANY - {"/"}
DIGITS = frozenset("0123456789")
_DOT = ANY - {"\n"}
SEPARATORS = "/,;.:-_~+*=@|"      # Symfony drops one of these before a placeholder that is left out


class _Not(Exception):
    pass


class _Nfa:
    def __init__(self, pattern: str):
        self.empty: list = []       # state -> [(condition or "", target)]
        self.chars: list = []       # state -> [(set of characters, target)]
        self.pattern, self.at = pattern, 0
        self.start, self.end = self.choice(0)
        if self.at < len(pattern):
            raise _Not

    def state(self) -> int:
        self.empty.append([])
        self.chars.append([])
        return len(self.empty) - 1

    def choice(self, depth: int) -> tuple:
        start, end = self.state(), self.state()
        while True:
            first, last = self.sequence(depth)
            self.empty[start].append(("", first))
            self.empty[last].append(("", end))
            if self.pattern[self.at:self.at + 1] != "|":
                return start, end
            self.at += 1

    def sequence(self, depth: int) -> tuple:
        start = here = self.state()
        pattern = self.pattern
        while self.at < len(pattern) and pattern[self.at] not in "|)":
            c = pattern[self.at]
            self.at += 1
            then = self.state()
            if c == "(":
                if pattern.startswith("?:", self.at):
                    self.at += 2
                if depth >= _DEEP or pattern[self.at:self.at + 1] == "?":
                    raise _Not
                first, last = self.choice(depth + 1)
                if pattern[self.at:self.at + 1] != ")":
                    raise _Not
                self.at += 1
                self.empty[here].append(("", first))
                self.empty[last].append(("", then))
            elif c in "^$":
                self.empty[here].append((c, then))
            elif c == "." and pattern[self.at:self.at + 1] == "*":
                self.at += 1
                self.empty[here].append(("", then))
                self.chars[then].append((_DOT, then))
            elif c == ".":
                self.chars[here].append((_DOT, then))
            elif c == "[":
                self.chars[here].append((self.cls(), then))
            elif c == "\\":
                self.chars[here].append((frozenset(self.escaped()), then))
            elif c in "*+?{}]%" or c > "\x7f":
                raise _Not
            else:
                self.chars[here].append((frozenset(c), then))
            here = then
        return start, here

    def escaped(self) -> str:
        c = self.pattern[self.at:self.at + 1]
        if not c or c.isalnum() or c > "\x7f":
            raise _Not
        self.at += 1
        return c

    def cls(self) -> frozenset:
        pattern, out = self.pattern, set()
        negated = pattern[self.at:self.at + 1] == "^"
        self.at += negated
        first = self.at
        while self.at < len(pattern) and pattern[self.at] != "]":
            c = pattern[self.at]
            self.at += 1
            if c == "\\":
                c = self.escaped()
            elif c in "[%" or c > "\x7f":
                raise _Not
            if pattern[self.at:self.at + 1] == "-" and pattern[self.at + 1:self.at + 2] not in ("", "]"):
                high = pattern[self.at + 1]
                if high in "\\[" or high > "\x7f" or high < c:
                    raise _Not
                out.update(map(chr, range(ord(c), ord(high) + 1)))
                self.at += 2
            else:
                out.add(c)
        if self.at >= len(pattern) or self.at == first:
            raise _Not
        self.at += 1
        return ANY - out if negated else frozenset(out)

    def closure(self, states, at_start: bool, at_end: bool = False) -> set:
        out, todo = set(states), list(states)
        while todo:
            for condition, target in self.empty[todo.pop()]:
                if target not in out and (not condition or condition == "^" and at_start
                                          or condition == "$" and at_end):
                    out.add(target)
                    todo.append(target)
        return out

    def step(self, states: set, given: frozenset) -> set:
        """The states after one of the characters; a match may also begin here, as it is not anchored."""
        reached = {target for s in states for chars, target in self.chars[s] if not chars.isdisjoint(given)}
        reached.add(self.start)
        return self.closure(reached, False)

    def walk(self, states: set, text: str) -> tuple:
        """(the states after the text, whether a match ended on the way)."""
        found = self.end in states
        for c in text:
            states = self.step(states, frozenset(c))
            found = found or self.end in states
        return states, found


@lru_cache(maxsize=500)
def _compiled(pattern: str) -> _Nfa | None:
    if len(pattern) > _LONG:
        return None
    try:
        return _Nfa(pattern)
    except _Not:
        return None


@lru_cache(maxsize=20000)
def may_match(pattern: str, pieces: tuple) -> bool | None:
    """Whether the pattern can match one of the paths that `pieces` stands for; None when that is not read.

    A piece is a text, or `(alphabet or tuple of words, optional)` for a placeholder. With texts only, True and False
    are exact. With placeholders, only False is: no filling of them matches."""
    nfa = _compiled(pattern)
    texts = [p for p in pieces if isinstance(p, str)]
    if nfa is None or sum(map(len, texts)) > _PATH or any(not t.isascii() or "\n" in t for t in texts):
        return None
    states, fresh, before = nfa.closure({nfa.start}, True), True, set()
    for piece in pieces:
        if nfa.end in states:
            return True
        if isinstance(piece, str):
            head, found = nfa.walk(states, piece[:-1])
            states, last = nfa.walk(head, piece[-1:])
            before = head if piece[-1:] and piece[-1] in SEPARATORS else set()  # goes with an empty one
            fresh = fresh and not piece
            if found or last:
                return True
            continue
        allowed, optional = piece
        skipped = states | before if optional else set()
        if isinstance(allowed, frozenset):
            while True:
                more = states | nfa.step(states, allowed)
                if more == states:
                    break
                states = more
        else:
            if len(allowed) > _WORDS:
                return None
            out: set = set()
            for word in allowed:
                after, found = nfa.walk(states, word[:_PATH])
                if found:
                    return True
                out |= after
            states = out
        states, fresh, before = states | skipped, False, set()
    return nfa.end in nfa.closure(states, fresh, True)
