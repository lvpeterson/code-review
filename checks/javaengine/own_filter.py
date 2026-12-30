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
_ALL_BUT = re.compile(r"\[\^[^\]]+\][+*]?$")
_ATTACK_TEXT = re.compile(r".*(?:\.\.|\\\.\\\.|['`;&<])")
_PART = re.compile(r"(?:substring\w*|subSequence|split\w*|charAt|toCharArray|chars|codePointAt)$")
DECODES = re.compile(r"(?i).*(?:decode|unescape|unquote)")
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


def _sure(e):
    """The nodes evaluated whenever `e` is: no arm of a ternary, right side of `&&` or `||`, or lambda."""
    stack = [e]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, dict):
            k = node.get("k")
            if k:
                yield node
            if k == "cond":
                stack.append(node.get("c"))
            elif k == "bin" and node.get("op") in ("&&", "||"):
                stack.append(node.get("l"))
            elif k not in ("lambda", "switch"):
                stack.extend(node.values())


def _whole(e, names) -> bool:
    """Whether `e` holds one of `names` other than through a part of it (`v.substring(1)`)."""
    stack = [e]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, dict):
            if node.get("k") == "name" and node.get("id") in names:
                return True
            if not (node.get("k") == "call" and _PART.match(node.get("name") or "")):
                stack.extend(node.values())
    return False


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


def _derived(nodes: list, param: str, _mentions=_mentions) -> set[str]:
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


def _odd(body) -> bool:
    """Code whose order this module does not follow: a label, a switch, unread code, an assignment inside
    an expression, a `finally` that ends the method."""
    plain = {id(n["e"]) for n in _nodes(body) if n["k"] == "expr" and isinstance(n.get("e"), dict)}
    return any(n["k"] in ("labeled", "switch", "unknown", "local_class") or (n["k"] == "assign" and id(n) not in plain)
               or (n["k"] == "try" and any(x["k"] in ("return", "throw") for x in _nodes(n.get("fin"))))
               for n in _nodes(body))


def _strips(call: dict, names) -> bool:
    """`p.replaceAll("[^a-z]", "")`, `p.replace("../", "")`, or a quote replaced by an escaped one."""
    args = call.get("args") or []
    if call.get("name") not in ("replace", "replaceAll") or len(args) != 2:
        return False
    old, new = _lit(args[0]), _lit(args[1])
    if old is None or new is None or not _mentions(call.get("obj"), names):
        return False
    if new:
        return "'" in old
    return bool(_ATTACK_TEXT.match(old) or (call["name"] == "replaceAll" and _ALL_BUT.match(old)))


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
    caught: tuple = ()                # (body, what runs after its `try`) of every catch around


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
        self.whole = _derived(nodes, m.params[i].name, _whole)
        assigned = {_bare(n.get("target")) for n in nodes if n["k"] == "assign"}
        self.flags = {n.get("name"): n.get("init") for n in nodes if n["k"] == "local"
                      and n.get("type") in ("boolean", "Boolean") and n.get("name") not in assigned}
        self.returns: list[tuple[dict, _State]] = []
        self.known: dict = {}

    # -- checks ---------------------------------------------------------

    def leaf(self, c: dict, value: bool) -> bool:
        found = _null_test(c)
        if found is not None:
            return found[0] in self.whole and value == found[1]
        if _bare(c) in self.flags:
            return self.tested(self.flags[_bare(c)], value)
        for n in _sure(c):
            if n["k"] != "call":
                continue
            args = n.get("args") or []
            if _LOOKS.match(n.get("name") or "") and _whole([n.get("obj"), args], self.whole):
                word = _lit(args[-1]) if args else None
                if n["name"].startswith("startsWith") and _SCHEME.match(word or "-"):
                    continue
                if n is c and value and word is not None and _HAS.match(n["name"]):
                    continue               # holding a certain text proves nothing about the rest
                return True
            if self.depth < _MAX_DEPTH and any(_whole(a, self.whole) for a in args):
                wanted = {value} if n is c else {True, False}
                targets = [x for x in self.own.index.resolve_call(self.file, self.owner, self.m, n)
                           if x[1].body is not None]
                if targets and all(any(_whole(a, self.whole) and wanted <= self.own.checks(o, x, i, self.depth + 1)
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
        key = (id(at.stmts), at.i, tuple(id(body) for body, _ in at.caught))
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
                return any(self.goes_on(after._replace(stmts=body, i=0, then=after)) for body, after in at.caught)
            if k in ("break", "continue"):
                return self.goes_on(at.jump)
            if k == "if":
                return any(self.goes_on(at._replace(stmts=s.get(x) or [], i=0, then=rest)) for x in ("then", "else"))
            if k in _LOOPS:
                if self.goes_on(at._replace(stmts=s.get("body") or [], i=0, then=rest, jump=rest)):
                    return True
            elif k in ("block", "sync"):
                return self.goes_on(at._replace(stmts=s.get("body") or [], i=0, then=rest))
            elif k == "try":
                return self.goes_on(self.trying(s, at, rest))
        return self.goes_on(at.then)

    @staticmethod
    def trying(s: dict, at: _After, rest: _After) -> _After:
        after = at._replace(stmts=s.get("fin") or [], i=0, then=rest)
        catches = tuple((c.get("body") or [], after) for c in s.get("catches") or [])
        return at._replace(stmts=s.get("body") or [], i=0, then=after, caught=catches + at.caught)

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
            if k in ("break", "continue"):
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
                # Only the list a `for (x : list)` goes through is taken to hold something.
                ran = _join(out, *inner)
                state = ran or state if k == "foreach" else ran if k == "do" else _join(state, ran)
            elif k in ("block", "sync"):
                state = self.walk(at._replace(stmts=s.get("body") or [], i=0, then=rest), state, jumps)
            elif k == "try":
                inside = self.trying(s, at, rest)
                ways = [self.walk(inside, state, jumps)]
                stopped = self.stopped(s.get("body"), state)       # anywhere in the body
                for c in s.get("catches") or []:
                    caught = inside.then._replace(stmts=c.get("body") or [], i=0, then=inside.then)
                    ways.append(self.walk(caught, stopped, jumps))
                state = _join(*ways)
                if state is not None and s.get("fin"):
                    state = self.walk(inside.then, state, jumps)
            else:
                state = self.simple(s, state)
            if state is None:
                return None
        return state

    def stopped(self, body, state: _State) -> _State:
        """`state` after any part of `body` ran."""
        changed = {_bare(n.get("target") if n["k"] == "assign" else n.get("obj")) for n in _nodes(body)
                   if n["k"] in ("assign", "call")} & self.names
        return _State(False, state.clean - changed) if changed else state

    def simple(self, s: dict, state: _State) -> _State:
        k, e = s.get("k"), s.get("e")
        kind = e.get("k") if k == "expr" and isinstance(e, dict) else None
        if k == "local":
            name, value = s.get("name"), s.get("init")
        elif kind == "assign":
            name, value = _bare(e.get("target")), e.get("value")
        elif kind == "call":               # `b.append(v)`
            name, value = _bare(e.get("obj")), e.get("args")
        else:
            return state
        if name not in self.names or value is None:
            return state
        clean = self.is_clean(value, state) and (k == "local" or name in state.clean or (
            kind == "assign" and e.get("op") in (None, "=")))
        # Another value in a variable that was checked, or a decoded one, was not checked itself.
        passed = state.passed and kind != "assign" and not self.decodes(value)
        return _State(passed, state.clean | {name} if clean else state.clean - {name})

    def decodes(self, e) -> bool:
        return any(n["k"] == "call" and DECODES.match(n.get("name") or "") and _mentions(n, self.names)
                   for n in _nodes(e))

    def read(self) -> None:
        self.walk(_After(self.m.body, 0, None), _State(), [])


class OwnFilters:
    def __init__(self, index) -> None:
        self.index = index
        self.known: dict[tuple, object] = {}
        self.odd: dict[int, bool] = {}

    @classmethod
    def of(cls, index) -> "OwnFilters":
        found = getattr(index, "_own_filters", None)
        if found is None:
            found = index._own_filters = cls(index)
        return found

    def reads(self, m: Method, i: int) -> bool:
        """A text parameter only: a check of one part of an object says nothing about the others."""
        if m.body is None or i >= len(m.params) or m.params[i].varargs or m.params[i].type not in _TEXT:
            return False
        if id(m) not in self.odd:
            self.odd[id(m)] = m.partial or _odd(m.body)
        return not self.odd[id(m)]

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
                self.known[key] = bool(given) and all(
                    (s.passed and not r.decodes(e)) or r.is_clean(e, s) for e, s in given)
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
