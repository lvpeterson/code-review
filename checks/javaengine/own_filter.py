"""The app's own filters: helpers that look at the text of what they are given and can refuse it.

`if (!FileUtils.isAllowed(name)) return;` and `Text.cleanName(name)` may stop an attack or may not:
the scan does not judge them. A flow through one is still reported, but for review and with the
helper named. Only helpers written in the repo count, only for a text parameter, and only when every
way through the helper that lets the text go on has checked or stripped it. Whatever is not proven
here leaves the finding certain."""
from __future__ import annotations

import re
from typing import NamedTuple

from checks.javaengine.ir import Method

_TEXT = frozenset({"String", "java.lang.String", "CharSequence", "java.lang.CharSequence"})
# Calls that look at what a text holds. `equals` is left out: it mostly picks a mode or a default.
_LOOKS = re.compile(r"(?:contains\w*|indexOf\w*|lastIndexOf\w*|match(?:es|er)?|lookingAt|startsWith\w*|endsWith\w*"
                    r"|isInRange|is(?:SiteLocal|Loopback|AnyLocal|LinkLocal)Address)$")
_HAS = re.compile(r"contains\w*$")
_SCHEME = re.compile(r"(?i)https?(?::/{0,2})?$")
# What a stripping helper takes out: everything but a list of characters, `..`, or a character attacks need.
_ATTACK_TEXT = re.compile(r"\[\^[^\]]+\][+*]?$|.*(?:\.\.|\\\.\\\.|['`;&<])")
_NOTHING = re.compile(r"(?i)(?:is|has)?(?:not|non|no)?(?:null|empty|blank|length|text)(?:or(?:null|empty|blank))?$")
_LOG_CALL = re.compile(r"(?:log|debug|info|warn|warning|error|trace|severe|print|println|printf|sendError)$")
_LOOPS = ("for", "foreach", "while", "do")
_MAX_DEPTH = 6
_MAX_PARTS = 40          # `&&` and `||` in one condition; a longer one is not taken apart
_NEITHER: frozenset = frozenset()


def _nodes(body):
    stack = [body]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            if "k" in node:
                yield node
            stack.extend(node.values())
        elif isinstance(node, (list, tuple)):
            stack.extend(node)


def _mentions(e, names) -> bool:
    return any(n["k"] == "name" and n.get("id") in names for n in _nodes(e))


def _uncast(e):
    while isinstance(e, dict) and e.get("k") == "cast":
        e = e.get("e")
    return e


def _bare(e) -> str | None:
    e = _uncast(e)
    return e.get("id") if isinstance(e, dict) and e.get("k") == "name" else None


def _is(e, kind: str) -> bool:
    return isinstance(e, dict) and e.get("k") == "lit" and e.get("t") == kind


def _lit(e) -> str | None:
    return e.get("v") if _is(e, "str") or _is(e, "char") else None


def _derived(nodes: list, param: str) -> set[str]:
    """The parameter and every local built from it."""
    names = {param}
    while True:
        known = len(names)
        for n in nodes:
            k = n["k"]
            if k == "local" and _mentions(n.get("init"), names):
                names.add(n.get("name"))
            elif k == "foreach" and _mentions(n.get("iter"), names):
                names.add(n.get("name"))
            elif k == "assign" and _bare(n.get("target")) and _mentions(n.get("value"), names):
                names.add(_bare(n["target"]))
            elif k == "call" and _bare(n.get("obj")) and _mentions(n.get("args"), names) and (
                    re.match(r"(?:append|insert|add|put|set)", n.get("name") or "")):
                names.add(_bare(n["obj"]))
        if len(names) == known:
            return names


def _strips(call: dict, names) -> bool:
    """`p.replaceAll("[^a-z]", "")`, `p.replace("../", "")`, or a quote replaced by an escaped one."""
    args = call.get("args") or []
    if call.get("name") not in ("replace", "replaceAll", "replaceFirst") or len(args) != 2:
        return False
    old, new = _lit(args[0]), _lit(args[1])
    if old is None or new is None or not _mentions(call.get("obj"), names):
        return False
    return "'" in old if new else bool(_ATTACK_TEXT.match(old))


def _null_test(c: dict) -> tuple[str, bool] | None:
    """The variable a condition tests for null or empty, and the outcome that says it is."""
    if c.get("k") == "call" and _NOTHING.match(c.get("name") or ""):
        args = c.get("args") or []
        name = _bare(args[0]) if len(args) == 1 else _bare(c.get("obj")) if not args else None
        return (name, not re.match(r"(?i)(?:is)?no[tn]|has", c["name"])) if name else None
    if c.get("k") == "bin" and c.get("op") in ("==", "!="):
        for a, b in ((c.get("l"), c.get("r")), (c.get("r"), c.get("l"))):
            if _is(b, "null") and _bare(a):
                return _bare(a), c["op"] == "=="
    return None


def _short(c) -> bool:
    """Few enough parts to take apart."""
    parts, stack = 0, [c]
    while stack:
        n = stack.pop()
        if isinstance(n, dict) and n.get("k") in ("bin", "unary", "cast"):
            parts += 1
            if parts > _MAX_PARTS:
                return False
            stack += [n.get("l"), n.get("r"), n.get("e")]
    return True


def _split(c, value: bool, leaf, both, either):
    """`c` coming out as `value`, taken apart at `!`, `== true`, `&&` and `||`. `both` joins two sides that
    each ran and came out one way; `either` joins the ways a condition can come out when one side may not run."""
    c = _uncast(c)
    while isinstance(c, dict) and c.get("k") == "unary" and c.get("op") == "!":
        c, value = _uncast(c.get("e")), not value
    if not isinstance(c, dict):
        return leaf({}, value)
    if c.get("k") == "bin" and c.get("op") in ("==", "!="):
        for a, b in ((c.get("l"), c.get("r")), (c.get("r"), c.get("l"))):
            if _is(b, "bool"):
                return _split(a, value == (bool(b.get("v")) == (c["op"] == "==")), leaf, both, either)
    if c.get("k") == "bin" and c.get("op") in ("&&", "||"):
        left, right = c.get("l"), c.get("r")
        first, second = (_split(x, value, leaf, both, either) for x in (left, right))
        if value == (c["op"] == "&&"):
            return both(first, second)
        return either(first, both(_split(left, not value, leaf, both, either), second))
    return leaf(c, value)


class _After(NamedTuple):
    """What runs after a point: statements from `i` on, then `then`."""
    stmts: list
    i: int
    then: "_After | None"
    jump: "_After | None" = None      # where `break` and `continue` go
    caught: tuple = ()                # the bodies of the catches around, or () outside a `try`
    over: "_After | None" = None      # what runs after that `try`


class _State(NamedTuple):
    passed: bool = False
    clean: frozenset = frozenset()    # variables holding a stripped text


def _join(*states):
    found = [s for s in states if s is not None]
    if not found:
        return None
    return _State(all(s.passed for s in found), frozenset.intersection(*(s.clean for s in found)))


class _Reading:
    """One helper and one of its parameters. `refusing`: a check counts only where one side of it refuses."""

    def __init__(self, own: "OwnFilters", owner, m: Method, i: int, depth: int, refusing: bool) -> None:
        self.own, self.owner, self.m, self.depth, self.refusing = own, owner, m, depth, refusing
        self.file = own.index.file_of(owner)
        nodes = list(_nodes(m.body))
        self.names = _derived(nodes, m.params[i].name)
        self.any = self.names | {p.name for p in m.params}
        assigned = {_bare(n.get("target")) for n in nodes if n["k"] == "assign"}
        self.flags = {n.get("name"): n.get("init") for n in nodes
                      if n["k"] == "local" and n.get("type") in ("boolean", "Boolean") and n.get("name") not in assigned}
        self.returns: list[tuple[dict, _State]] = []
        self.known: dict = {}

    # -- checks ---------------------------------------------------------

    def leaf(self, c: dict, value: bool) -> bool:
        found = _null_test(c)
        if found is not None:
            return found[0] in self.names and value == found[1]
        if _bare(c) in self.flags:
            return self.tested(self.flags[_bare(c)], value)
        for n in _nodes(c):
            if n["k"] != "call":
                continue
            args = n.get("args") or []
            if _LOOKS.match(n.get("name") or "") and _mentions([n.get("obj"), args], self.names):
                word = _lit(args[-1]) if args else None
                if n["name"].startswith("startsWith") and _SCHEME.match(word or "-"):
                    continue
                if n is c and value and word is not None and _HAS.match(n["name"]):
                    continue               # holding a certain text proves nothing about the rest
                return True
            if self.depth < _MAX_DEPTH and any(_mentions(a, self.names) for a in args):
                wanted = {value} if n is c else {True, False}
                targets = [x for x in self.own.index.resolve_call(self.file, self.owner, self.m, n)
                           if x[1].body is not None]
                if targets and all(any(_mentions(a, self.names) and wanted <= self.own.checks(o, x, i, self.depth + 1)
                                       for i, a in enumerate(args)) for o, x in targets):
                    return True
        return False

    def tested(self, c, value: bool) -> bool:
        """Whether `c` coming out as `value` means the text was looked at (or is null)."""
        return _short(c) and _split(c, value, self.leaf, lambda a, b: a or b, lambda a, b: a and b)

    def is_clean(self, e, state: _State) -> bool:
        """Every part of `e` built from the text was stripped, or checked in a ternary."""
        stack = [e]
        while stack:
            n = stack.pop()
            if isinstance(n, (list, tuple)):
                stack.extend(n)
            elif isinstance(n, dict):
                k = n.get("k")
                if k == "name" and n.get("id") in self.names and n["id"] not in state.clean:
                    return False
                if k == "call" and _strips(n, self.names):
                    continue
                if k == "cond":
                    arms = [(n.get("a"), True, n.get("b")), (n.get("b"), False, n.get("a"))]
                    stack += [arm for arm, value, other in arms
                              if not (self.refusal(other) and self.tested(n.get("c"), value))]
                    continue
                stack.extend(v for v in n.values() if isinstance(v, (dict, list)))
        return True

    # -- the ways out ---------------------------------------------------

    def refusal(self, e) -> bool:
        """`null`, an empty text or an empty Optional: another text would be a second value to pick."""
        e = _uncast(e)
        return (_is(e, "null") or _lit(e) == "" or (isinstance(e, dict) and e.get("k") == "call"
                                                   and e.get("name") == "empty" and not e.get("args")))

    def goes_on(self, at: _After | None) -> bool:
        """Whether anything but a refusal can follow from `at`."""
        while at is not None and at.i >= len(at.stmts):
            at = at.then
        if at is None:
            return True
        key = (id(at.stmts), at.i, tuple(id(body) for body in at.caught))
        if key not in self.known:
            self.known[key] = True         # met again while being worked out: say it goes on
            self.known[key] = self.follow(at)
        return self.known[key]

    def follow(self, at: _After) -> bool:
        for i in range(at.i, len(at.stmts)):
            s, k = at.stmts[i], at.stmts[i].get("k")
            rest = at._replace(i=i + 1)
            if k == "return":
                return not self.refusal(s.get("e"))
            if k == "throw":
                return any(self.goes_on(_After(body, 0, at.over)) for body in at.caught)
            if k in ("break", "continue", "yield"):
                return self.goes_on(at.jump)
            if k == "if":
                return any(self.goes_on(at._replace(stmts=s.get(x) or [], i=0, then=rest)) for x in ("then", "else"))
            if k in _LOOPS:
                if self.goes_on(at._replace(stmts=s.get("body") or [], i=0, then=rest, jump=rest)):
                    return True
            elif k in ("block", "labeled", "sync"):
                return self.goes_on(at._replace(stmts=s.get("body") or [], i=0, then=rest))
            elif k == "try":
                return self.goes_on(self.trying(s, at, rest))
            elif k in ("switch", "unknown"):
                return True
        return self.goes_on(at.then)

    @staticmethod
    def trying(s: dict, at: _After, rest: _After) -> _After:
        after = at._replace(stmts=s.get("fin") or [], i=0, then=rest)
        catches = tuple(c.get("body") or [] for c in s.get("catches") or [])
        if not catches:
            return at._replace(stmts=s.get("body") or [], i=0, then=after)
        return at._replace(stmts=s.get("body") or [], i=0, then=after, caught=catches, over=after)

    # -- the walk --------------------------------------------------------

    def walk(self, at: _After, state: _State, jumps: list) -> _State | None:
        """The state behind the statements, None when nothing gets there."""
        for i, s in enumerate(at.stmts):
            k, rest = s.get("k"), at._replace(i=i + 1)
            if k == "return":
                if isinstance(s.get("e"), dict):
                    self.returns.append((s["e"], state))
                return None
            if k == "throw":
                return None
            if k in ("break", "continue", "yield"):
                jumps.append(state)
                return None
            if k == "if":
                then, other = (at._replace(stmts=s.get(x) or [], i=0, then=rest) for x in ("then", "else"))
                yes = self.tested(s.get("c"), True) and not (self.refusing and self.goes_on(other))
                no = self.tested(s.get("c"), False) and not (self.refusing and self.goes_on(then))
                state = _join(self.walk(then, state._replace(passed=state.passed or yes), jumps),
                              self.walk(other, state._replace(passed=state.passed or no), jumps))
            elif k in _LOOPS:
                inner: list = []
                out = self.walk(at._replace(stmts=s.get("body") or [], i=0, then=rest, jump=rest), state, inner)
                # The list a loop goes through is taken to hold something.
                state = _join(out, *inner) or state
            elif k in ("block", "labeled", "sync"):
                state = self.walk(at._replace(stmts=s.get("body") or [], i=0, then=rest), state, jumps)
            elif k == "try":
                inside = self.trying(s, at, rest)
                ways = [self.walk(inside, state, jumps)]
                ways += [self.walk(inside.then._replace(stmts=c.get("body") or [], i=0, then=inside.then), state, jumps)
                         for c in s.get("catches") or []]
                state = _join(*ways)
                if state is not None and s.get("fin"):
                    state = self.walk(inside.then, state, jumps)
            elif k == "switch":
                inner = []
                for case in s.get("cases") or []:
                    if isinstance(case.get("body"), list):
                        self.walk(at._replace(stmts=case["body"], i=0, then=rest, jump=rest), state, inner)
            elif k == "unknown":
                state = _State()
            else:
                state = self.simple(s, state)
            if state is None:
                return None
        return state

    def simple(self, s: dict, state: _State) -> _State:
        e = s.get("e") if s.get("k") == "expr" else None
        if s.get("k") == "local":
            name, value = s.get("name"), s.get("init")
        elif isinstance(e, dict) and e.get("k") == "assign":
            name, value = _bare(e.get("target")), e.get("value")
            if e.get("op") not in (None, "="):
                return state._replace(clean=state.clean - {name})
        else:
            return state
        if name in self.names and value is not None:
            keep = state.clean | {name} if self.is_clean(value, state) else state.clean - {name}
            return state._replace(clean=keep)
        return state

    def read(self) -> None:
        self.walk(_After(self.m.body, 0, None), _State(), [])


class OwnFilters:
    def __init__(self, index) -> None:
        self.index = index
        self.known: dict[tuple, object] = {}

    @classmethod
    def of(cls, index) -> "OwnFilters":
        found = getattr(index, "_own_filters", None)
        if found is None:
            found = index._own_filters = cls(index)
        return found

    def reads(self, m: Method, i: int) -> bool:
        """A text parameter only: a check of one part of an object says nothing about the others."""
        return m.body is not None and i < len(m.params) and not m.params[i].varargs and m.params[i].type in _TEXT

    def checks(self, owner, m: Method, i: int, depth: int = 0) -> frozenset:
        """The answers of a yes-or-no helper that it gives only after looking at its parameter `i`."""
        if not self.reads(m, i) or m.return_type not in ("boolean", "Boolean"):
            return _NEITHER
        key = ("checks", id(m), i)
        if key not in self.known:
            self.known[key] = _NEITHER        # a helper that calls itself adds nothing
            try:
                self.known[key] = self.answers(_Reading(self, owner, m, i, depth, False))
            except RecursionError:
                pass
        return self.known[key]

    @staticmethod
    def answers(r: _Reading) -> frozenset:
        r.read()
        sure, given = {True, False}, set()
        for e, state in r.returns:
            if _is(e, "bool"):
                given.add(bool(e.get("v")))
                if not state.passed:
                    sure.discard(bool(e.get("v")))
            else:
                given |= {True, False}
                if not state.passed:
                    sure -= {v for v in (True, False) if not r.tested(e, v)}
        return frozenset(sure) if len(given) == 2 else _NEITHER

    def filters(self, owner, m: Method, i: int) -> bool:
        """A helper that hands its parameter `i` back only stripped, or only after a check that refuses
        other texts with a `throw`, null or an empty text."""
        if not self.reads(m, i) or m.is_constructor or m.return_type in (None, "void", "boolean", "Boolean"):
            return False
        key = ("filters", id(m), i)
        if key not in self.known:
            self.known[key] = False
            try:
                r = _Reading(self, owner, m, i, 0, True)
                r.read()
                given = [(e, state) for e, state in r.returns if _mentions(e, r.names)]
                self.known[key] = bool(given) and all(s.passed or r.is_clean(e, s) for e, s in given)
            except RecursionError:
                pass
        return self.known[key]

    # -- a condition at the call site ----------------------------------

    def called(self, f, t, m: Method, call: dict, value: bool) -> dict[str, frozenset[str]]:
        """The variables a call has checked when it answers `value` -> the helper's name."""
        found = _null_test(call)
        targets = [x for x in self.index.resolve_call(f, t, m, call) if x[1].body is not None] if (
            call.get("k") == "call") else []
        out = {}
        for i, a in enumerate(call.get("args") or []):
            name = _bare(a)
            if name and targets and all(value in self.checks(o, x, i) for o, x in targets):
                out[name] = frozenset({f"{targets[0][0].name}.{targets[0][1].name}"})
        if not out and found is not None and found[1] == value:
            return {found[0]: frozenset()}
        return out

    def decided(self, f, t, m: Method, c, value: bool) -> dict[str, frozenset[str]]:
        """The variables sure to have been checked (or to be null) when `c` comes out as `value`."""
        if not _short(c):
            return {}

        def both(a, b):
            return {k: a.get(k, _NEITHER) | b.get(k, _NEITHER) for k in {*a, *b}}
        return _split(c, value, lambda x, v: self.called(f, t, m, x, v), both,
                      lambda a, b: {k: a[k] | b[k] for k in a.keys() & b.keys()})


def hands_on(stmts, name: str) -> bool:
    """Whether `stmts` use `name` for anything but a log line, an exception or an answer. Where both
    sides of a check use the value, the check picks between them and refuses nothing."""
    stack = [stmts]
    while stack:
        n = stack.pop()
        if isinstance(n, (list, tuple)):
            stack.extend(n)
        elif isinstance(n, dict):
            k = n.get("k")
            if k == "call" and _LOG_CALL.match(n.get("name") or ""):
                continue
            if k == "new" and (n.get("type") or "").partition("<")[0].endswith(("Exception", "Error")):
                continue
            if (k in ("call", "new") and _mentions(n.get("args"), {name})) or (
                    k == "local" and _mentions(n.get("init"), {name})) or (
                    k == "assign" and _mentions(n.get("value"), {name})):
                return True
            stack.extend(v for v in n.values() if isinstance(v, (dict, list)))
    return False
