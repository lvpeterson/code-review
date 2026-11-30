"""Own-body scan of one middleware function, for `auth.py`.

The question it answers: which denies in the function are proof that a request without
credentials never reaches the next handler, and does anything let a request through
without them? Only understood shapes are trusted:

* `next` is understood as the callee of a call that is a whole statement (plain, awaited
  or returned), or as the deny form `next(<error construction | catch parameter>)`. Any
  other reference to a `next` name is an escape and mutes the denies around and after it.
* A condition is understood when it tests an auth term (see `_term`): a pass-through is
  allowed only under a POSITIVE test, a deny counts as proof only under a NEGATIVE one
  (or unconditionally on its path). Everything else makes the function unknown.
* A verification in a `try` counts only as an unconditional top-level statement.
"""
from __future__ import annotations

import re

from checks.jsengine.bindings import origins, resolve_value
from checks.jsengine.ir import FunctionIR

_DENY_STATUS = {401, 403}
_DENY_NAMES = {"UNAUTHORIZED", "FORBIDDEN"}
_THROW_NAME = re.compile(r"(?i)unauthori[sz]ed|forbidden|httpexception|auth")
_THROW_MSG = re.compile(r"(?i)unauthori[sz]ed|forbidden")
_LOGIN = re.compile(r"(?i)login|signin")
_STATUS_CALLS = {"status", "sendStatus", "writeHead"}
_BODY_CALLS = {"json", "text", "body", "html", "newResponse"}
GLOBALS = {"console", "JSON", "Math", "Object", "Array", "String", "Number", "Promise", "Date",
           "Buffer", "process", "Boolean", "Error", "Symbol", "Reflect"}
MAX_DEPTH = 3
MAX_NESTED = 40

_VERIFY_NAME = re.compile(r"(?i)verify|authenticate|authorize|getSession$|getUser$|introspect|"
                          r"check(auth|token|session)|validate(token|session)")
_JWT_VERIFY = {"npm:jsonwebtoken#verify", "npm:jsonwebtoken#default.verify"}
_SWALLOWERS = {"catch", "then", "finally"}
_AUTH_ID = re.compile(r"(?i)user|auth|session|token|jwt|bearer|credential|api_?key|secret|password|valid|"
                      r"verif|decoded|payload|claims|logged|login|admin|role|permission|scope|allowed|"
                      r"account|identity")
_NOT_ID = {"path", "url", "originalurl", "baseurl", "method", "hostname", "ip", "env"}
_NOT_ID_RE = re.compile(r"(?i)skip|public|optional|bypass|ignore|disable|anon|guest|exempt|except|whitelist")


# -- expression helpers ------------------------------------------------------------------

def root(e) -> str | None:
    while isinstance(e, dict):
        k = e.get("k")
        if k == "member":
            e = e.get("obj")
        elif k == "call":
            e = e.get("callee")
        elif k in ("await", "unary"):
            e = e.get("e")
        elif k == "name":
            return e.get("id")
        else:
            return None
    return None


def _is_deny_status(e) -> bool:
    if not isinstance(e, dict):
        return False
    k = e.get("k")
    if k == "num":
        return e.get("v") in _DENY_STATUS
    if k == "member":
        return str(e.get("prop", "")).upper() in _DENY_NAMES
    if k == "name":
        return str(e.get("id", "")).upper() in _DENY_NAMES
    return False


def nodes(node):
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            yield n
            stack.extend(v for v in n.values() if isinstance(v, (dict, list)))
        elif isinstance(n, list):
            stack.extend(n)


def callee_name(e) -> str:
    c = e.get("callee") or {}
    if c.get("k") == "name":
        return c.get("id", "")
    if c.get("k") == "member":
        return str(c.get("prop") or "")
    return ""


def _strings(e):
    for n in nodes(e):
        if n.get("k") == "str":
            yield n.get("v", "")
        elif n.get("k") == "tpl":
            yield from (p for p in n.get("parts") or [] if isinstance(p, str))


def literal_bool(e) -> bool | None:
    if isinstance(e, dict) and e.get("k") == "bool":
        return bool(e.get("v"))
    return None


def _deny_hit(n: dict) -> str | None:
    """A description when node `n` is a way to deny the request, else None."""
    k = n.get("k")
    args = n.get("args") or []
    if k == "call":
        callee = n.get("callee") or {}
        prop = callee.get("prop") if callee.get("k") == "member" else None
        if prop in _STATUS_CALLS and args and _is_deny_status(args[0]):
            return f"{prop}(401/403)"
        if prop in _BODY_CALLS and len(args) >= 2 and _is_deny_status(args[1]):
            return f"{prop}(..., 401/403)"
        if prop == "redirect" and any(_LOGIN.search(s) for a in args for s in _strings(a)):
            return "redirect to a login page"
    elif k == "new":
        if callee_name(n) == "Response":
            for a in args:
                for pr in (a.get("props") or []) if a.get("k") == "obj" else []:
                    if pr.get("key") == "status" and _is_deny_status(pr.get("value")):
                        return "Response with status 401/403"
    elif k == "throw":
        e = n.get("e") or {}
        if e.get("k") in ("new", "call"):
            eargs = e.get("args") or []
            if (_THROW_NAME.search(callee_name(e)) or any(_is_deny_status(a) for a in eargs)
                    or any(_THROW_MSG.search(s) for a in eargs for s in _strings(a))):
                return f"throw {callee_name(e)}"
    elif k == "assign":
        t = n.get("target") or {}
        if t.get("k") == "member" and t.get("prop") == "statusCode" and _is_deny_status(n.get("value")):
            return "statusCode = 401/403"
    return None


# -- verification calls ------------------------------------------------------------------

def _optional_chain(e) -> bool:
    while isinstance(e, dict):
        if e.get("optional"):
            return True
        e = e.get("obj") if e.get("k") == "member" else e.get("callee") if e.get("k") == "call" else None
    return False


def top_verification(model, rel, fn, s, depth: int, seen: tuple, returns_awaited=False) -> bool:
    """Is statement `s` an unconditional verification: an expression statement, a variable
    initialiser, an assignment value or a return, optionally awaited, whose call has no
    `.catch`/`.then`/`.finally` chained on it and no optional chaining? Anything under an
    if, `&&`, `?:`, an inner try or a nested function never counts."""
    k = s.get("k")
    e = (s.get("e") if k in ("expr", "return") else s.get("init") if k == "var"
         else s.get("value") if k == "assign" else None)
    awaited = k == "return" and returns_awaited
    while isinstance(e, dict) and e.get("k") == "await":
        awaited, e = True, e.get("e")
    if not isinstance(e, dict) or e.get("k") != "call" or _optional_chain(e):
        return False
    callee = e.get("callee") or {}
    if callee.get("k") == "member" and callee.get("prop") in _SWALLOWERS:
        return False
    return _is_verification(model, rel, fn, e, awaited, depth, seen)


def _is_verification(model, rel, fn, c, awaited: bool, depth: int, seen: tuple) -> bool:
    """A verification-named call that fails by throwing: an awaited library call, a
    callback-less jsonwebtoken verify, or a first-party function whose own body can throw
    (async ones only when awaited). `decode` never matches the name."""
    if not _VERIFY_NAME.search(callee_name(c)):
        return False
    first_party = False
    for o in origins(model, rel, c.get("callee") or {}, fn):
        if o.kind == "func":
            first_party = True
            t = model.ir.get(o.file)
            h = t.function(o.key) if t else None
            if h is not None and (awaited or not h.is_async) and _can_throw(model, o.file, h, depth, seen):
                return True
        elif o.key in _JWT_VERIFY and not any(
                a.get("k") == "func" or (a.get("k") == "name" and any(
                    x.kind == "func" for x in origins(model, rel, a, fn)))
                for a in c.get("args") or []):
            return True
    return awaited and not first_party


def _throws(stmts) -> bool:
    """Can these statements throw out of the function: a throw not inside a try body whose
    catch would swallow it."""
    for s in stmts or []:
        k = s.get("k")
        if k == "throw":
            return True
        if k == "if" and (_throws(s.get("then")) or _throws(s.get("else"))):
            return True
        if k in ("loop", "block") and _throws(s.get("body")):
            return True
        if k == "switch" and any(_throws(c.get("body")) for c in s.get("cases") or []):
            return True
        if k == "try" and ((s.get("catch") is None and _throws(s.get("body")))
                           or _throws(s.get("catch")) or _throws(s.get("finally"))):
            return True
    return False


def _can_throw(model, rel, h: FunctionIR, depth: int, seen: tuple) -> bool:
    """Does first-party function `h` throw, or unconditionally run a verification?"""
    key = (rel, h.id)
    if depth >= MAX_DEPTH or key in seen:
        return False
    return _throws(h.body) or any(
        top_verification(model, rel, h, s, depth + 1, seen + (key,), h.is_async) for s in h.body)


# -- conditions --------------------------------------------------------------------------

def _idents(e, out: list[str]) -> None:
    """Identifiers, properties and string keys or arguments of an expression (not entered
    into function literals)."""
    for n in nodes(e):
        k = n.get("k")
        if k == "name":
            out.append(n.get("id", ""))
        elif k == "member" and n.get("prop"):
            out.append(n["prop"])
        elif k == "str":
            out.append(n.get("v", ""))


class _Conds:
    """Classifies conditions as tests of an auth term. POSITIVE: when it holds the requester
    is known to have credentials. NEGATIVE: when it holds the requester lacks them, so
    its else path has them."""

    def __init__(self, ctx):
        self.ctx = ctx

    def _bad(self, i: str) -> bool:
        return i.lower() in _NOT_ID or bool(_NOT_ID_RE.search(i))

    def term(self, e) -> bool:
        if not isinstance(e, dict) or e.get("k") not in ("name", "member", "call"):
            return False
        ids: list[str] = []
        _idents(e, ids)
        if self.ctx is not None:
            model, rel, fn = self.ctx
            for n in nodes(e):
                if n.get("k") == "name":  # a variable with one definition: its initialiser counts too
                    r = resolve_value(model, rel, n, fn)
                    if r is not None:
                        _idents(r[0], ids)
        return not any(self._bad(i) for i in ids) and any(_AUTH_ID.search(i) for i in ids)

    @staticmethod
    def _is_null(e, allow_false=False) -> bool:
        if not isinstance(e, dict):
            return False
        k = e.get("k")
        return (k == "null" or (k == "name" and e.get("id") == "undefined")
                or (allow_false and k == "bool" and e.get("v") is False))

    def _value(self, e) -> bool:
        """A string, number, true or auth term: never null, undefined or false."""
        return isinstance(e, dict) and (e.get("k") in ("str", "num") or (e.get("k") == "bool" and e.get("v"))
                                        or self.term(e))

    @staticmethod
    def _env(e) -> bool:
        return (isinstance(e, dict) and e.get("k") == "member" and isinstance(e.get("obj"), dict)
                and e["obj"].get("k") == "member" and root(e) == "process" and e["obj"].get("prop") == "env")

    def positive(self, e) -> bool:
        if not isinstance(e, dict):
            return False
        k = e.get("k")
        if k == "await":
            return self.term(e.get("e"))
        if self.term(e):
            return True
        if k == "unary" and e.get("op") == "!":
            inner = e.get("e") or {}
            if inner.get("k") == "unary" and inner.get("op") == "!":
                return self.term(inner.get("e"))
            return self.negative(inner)
        if k == "bin":
            op, left, right = e.get("op"), e.get("l"), e.get("r")
            if op in ("==", "==="):
                return any(self.term(a) and self._value(b) for a, b in ((left, right), (right, left)))
            if op in ("!==", "!="):
                return any(self.term(a) and self._is_null(b) for a, b in ((left, right), (right, left)))
            if op == "&&":
                return self.positive(left)
            if op == "||":
                return self.positive(left) and self.positive(right)
        return False

    def negative(self, e) -> bool:
        if not isinstance(e, dict):
            return False
        k = e.get("k")
        if k == "unary" and e.get("op") == "!":
            return self.positive(e.get("e"))
        if k == "bin":
            op, left, right = e.get("op"), e.get("l"), e.get("r")
            if op in ("==", "==="):
                if any(self.term(a) and self._is_null(b, allow_false=True)
                       for a, b in ((left, right), (right, left))):
                    return True
                return (op == "===" and self._typeof_term(left) and isinstance(right, dict)
                        and right.get("k") == "str" and right.get("v") == "undefined")
            if op in ("!==", "!="):
                if any(self.term(a) and (self._value(b) or self._env(b))
                       for a, b in ((left, right), (right, left))):
                    return True
                return self._typeof_term(left) and isinstance(right, dict) and right.get("k") == "str"
            if op == "||":
                return self.negative(left)
            if op == "&&":
                return self.negative(left) and self.negative(right)
        return False

    def _typeof_term(self, e) -> bool:
        return (isinstance(e, dict) and e.get("k") == "unary" and e.get("op") == "typeof"
                and self.term(e.get("e")))


# -- own-body scan -----------------------------------------------------------------------

class Scan:
    """Scan of one middleware function.

    `hits` are denies that count as proof; `weak_hits` are denies under a condition that is
    not understood; `muted_hits` are denies at or after passing the request on. `leaks`
    are pass-throughs under a condition that is not a POSITIVE test; `denies` and `leaks`
    hold event numbers so a leak that comes before a deny can be told from one after it.
    `body_calls` are the calls that are whole statements, with whether each is an
    unconditional body-level statement.

    Nested function literals are never entered for denies; code after an unconditional
    return or throw and the dead branch of a literal if are skipped. A `catch` around a
    `next` call only reports what the rest of the chain threw, unless an unconditional
    verification ran first; a deny in a `finally` never counts."""

    def __init__(self, passes=frozenset(), ctx=None, deny_next=False):
        self.passes = set(passes)  # names of the `next` parameter
        self.ctx = ctx  # (model, rel, fn) to resolve calls, or None
        self.deny_next = deny_next  # next(<error>) is a deny (auth-hinted functions only)
        self.conds = _Conds(ctx)
        self.hits: list[tuple[int, str]] = []
        self.weak_hits: list[tuple[int, str]] = []
        self.muted_hits: list[tuple[int, str]] = []
        self.denies: list[int] = []
        self.leaks: list[tuple[int, int]] = []  # (event number, line)
        self.body_calls: list[tuple[dict, bool, int]] = []  # (call, unconditional, event number)
        self._n = 0
        self._catch = 0  # inside a catch whose denies only report an error from next()
        self._nofinal = 0  # inside a finally
        self._late = 0  # denies are muted: at or after passing the request on
        self._after = 0  # body calls are not unconditional: after passing the request on
        self._leak = False  # a branch ended after calling next without leaving the function
        self._eleak = False  # a branch contained an escape
        self._pcount = 0  # passes and escapes seen
        self._pass_ok = True  # a pass-through here is under POSITIVE tests only
        self._proof = True  # a deny here is unconditional or under NEGATIVE tests only
        self._depth = 0
        self._cont: tuple[bool, bool] | None = None
        self._catch_params: list[str] = []
        self.seen_calls: set[int] = set()  # calls in code the scan reached
        self.deny_ids: set[int] = set()  # callee nodes of the deny form next(<error>)

    # -- references to `next`

    def _refs(self, node, depth=0):
        """(name node, nested) for each reference to a `next` name under `node`; those in
        nested function literals have nested=True."""
        for n in nodes(node):
            if n.get("k") == "name" and n.get("id") in self.passes:
                yield n, depth > 0
            elif n.get("k") == "func" and self.ctx and depth < MAX_NESTED:
                g = self.ctx[0].ir[self.ctx[1]].function(n.get("ref"))
                if g is not None:
                    yield from self._refs(g.body, depth + 1)

    def all_refs(self, f: FunctionIR):
        return list(self._refs(f.body))

    def is_deny_arg(self, a) -> bool:
        """An error construction or the enclosing catch's parameter."""
        if not isinstance(a, dict):
            return False
        k = a.get("k")
        if k == "new":
            return True
        if k == "call":
            name = callee_name(a)
            return name.endswith("Error") or name in ("createError", "createHttpError") \
                or root(a.get("callee")) == "httpErrors"
        if k == "member":
            return root(a) == "httpErrors"
        return k == "name" and a.get("id") in self._catch_params

    def is_deny_form(self, n) -> bool:
        """next(<error construction | catch parameter>)."""
        c = n.get("callee") or {}
        args = n.get("args") or []
        return (n.get("k") == "call" and c.get("k") == "name" and c.get("id") in self.passes
                and len(args) == 1 and self.is_deny_arg(args[0]))

    def _is_pass_call(self, e) -> bool:
        """next() or next('route'|'router')."""
        callee = e.get("callee") or {}
        if e.get("k") != "call" or callee.get("k") != "name" or callee.get("id") not in self.passes:
            return False
        args = e.get("args") or []
        return not args or (args[0].get("k") == "str" and args[0].get("v") in ("route", "router"))

    @staticmethod
    def _header(s) -> list:
        """The expressions a statement evaluates itself, not counting statements inside it."""
        k = s.get("k")
        if k in ("expr", "return", "throw"):
            return [s["e"]] if s.get("e") else []
        if k == "var":
            return [s["init"]] if s.get("init") else []
        if k == "assign":
            return [s.get("target"), s.get("value")]
        if k == "if":
            return [s.get("cond")]
        if k == "loop":
            return list(s.get("head") or [])
        if k == "switch":
            return [s.get("e")] + [c["test"] for c in s.get("cases") or [] if c.get("test")]
        if k in ("try", "block"):
            return []
        return [s]

    def _escapes(self, s) -> bool:
        if not self.passes:
            return False
        if s.get("k") == "try" and s.get("finally") and any(True for _ in self._refs(s["finally"])):
            return True  # a finally that touches next covers the whole try statement
        understood: set[int] = set()
        top = s.get("e") if s.get("k") in ("expr", "return") else None
        while isinstance(top, dict) and top.get("k") == "await":
            top = top.get("e")
        if isinstance(top, dict) and top.get("k") == "call":
            c = top.get("callee") or {}
            if self._is_pass_call(top):
                understood.add(id(c))
            elif self.is_deny_form(top):
                understood.add(id(c))
                self.deny_ids.add(id(c))
        header = self._header(s)
        for e in header:
            for n in nodes(e):
                if self.is_deny_form(n):
                    understood.add(id(n["callee"]))
                    self.deny_ids.add(id(n["callee"]))
        return any(nested or id(n) not in understood for e in header for n, nested in self._refs(e))

    def _passes_through(self, s) -> bool:
        if s.get("k") not in ("expr", "return") or not s.get("e"):
            return False
        e = s["e"]
        while isinstance(e, dict) and e.get("k") == "await":
            e = e.get("e")
        return isinstance(e, dict) and self._is_pass_call(e)

    # -- events

    def _deny(self, n, what: str, proof: bool):
        if self._nofinal:
            return  # a deny in a finally never counts
        self._n += 1
        self.denies.append(self._n)
        line = n.get("line", 0)
        if self._catch:
            return
        if self._late:
            self.muted_hits.append((line, what))
        elif proof and self._proof:
            self.hits.append((line, what))
        else:
            self.weak_hits.append((line, what))

    def _node_hit(self, n, proof: bool):
        if n.get("k") == "call":
            self.seen_calls.add(id(n))
        d = _deny_hit(n)
        if d is None and self.deny_next and self.is_deny_form(n):
            d = "next(error)"
        if d:
            self._deny(n, d, proof)

    def _expr_hits(self, e, proof: bool):
        """Denies in an expression, with the proof flag narrowed under `&&`, `||` and `?:`."""
        if isinstance(e, list):
            for x in e:
                self._expr_hits(x, proof)
            return
        if not isinstance(e, dict):
            return
        k = e.get("k")
        if k == "func":
            return
        self._node_hit(e, proof)
        if k == "bin" and e.get("op") in ("&&", "||", "??"):
            op, left = e["op"], e.get("l")
            self._expr_hits(left, proof)
            ok = (self.conds.negative(left) if op == "&&" else self.conds.positive(left) if op == "||"
                  else False)
            self._expr_hits(e.get("r"), proof and ok)
        elif k == "cond":
            test = e.get("test")
            self._expr_hits(test, proof)
            self._expr_hits(e.get("then"), proof and self.conds.negative(test))
            self._expr_hits(e.get("else"), proof and self.conds.positive(test))
        else:
            for v in e.values():
                if isinstance(v, (dict, list)):
                    self._expr_hits(v, proof)

    def expr(self, e, top=False):
        self._expr_hits(e, True)
        if top:
            while isinstance(e, dict) and e.get("k") == "await":
                e = e.get("e")
            if isinstance(e, dict) and e.get("k") == "call":
                self._n += 1
                self.body_calls.append((e, self._depth == 1 and not self._after, self._n))

    # -- statements

    def block(self, stmts) -> bool:
        """Scan reachable statements; True when the block always leaves (return/throw)."""
        late = after = 0
        left = passed = escaped = False
        outer_leak, outer_eleak = self._leak, self._eleak
        saved = (self._pass_ok, self._proof)
        self._depth += 1
        for s in stmts or []:
            self._leak = self._eleak = False
            self._cont = None
            esc = self._escapes(s)
            if esc:
                self._late += 1  # denies in the same statement do not count
                late += 1
            leaked = self._passes_through(s) and not esc
            if leaked and not self._pass_ok:
                self._n += 1
                self.leaks.append((self._n, s.get("line", 0)))
            left = self.stmt(s)
            cont = self._cont
            if esc or self._eleak:
                if not esc:
                    self._late += 1
                    late += 1
                self._after += 1
                after += 1
                escaped = True
                self._pcount += 1
            elif leaked or self._leak:
                self._late += 1
                self._after += 1
                late += 1
                after += 1
                passed = True
                self._pcount += 1
            if left:
                break  # the rest of the block is dead code
            if cont is not None:
                self._pass_ok, self._proof = cont
        self._depth -= 1
        self._late -= late
        self._after -= after
        self._pass_ok, self._proof = saved
        self._leak = outer_leak or (passed and not left)
        self._eleak = outer_eleak or escaped
        self._cont = None
        return left

    def _branch(self, stmts, pass_ok: bool, proof: bool):
        """Scan `stmts` as a branch under the given conditions; (leaves, passes on)."""
        saved = (self._pass_ok, self._proof)
        self._pass_ok, self._proof = pass_ok, proof
        before = self._pcount
        left = self.block(stmts)
        self._pass_ok, self._proof = saved
        return left, self._pcount > before

    def _if(self, s) -> bool:
        cond = s.get("cond")
        self.expr(cond)
        lit = literal_bool(cond)
        pos, neg = (True, True) if lit is not None else (self.conds.positive(cond), self.conds.negative(cond))
        ok, proof = self._pass_ok, self._proof
        then_t, then_p = (self._branch(s.get("then"), ok and pos, proof and neg) if lit is not False
                          else (True, False))
        else_t, else_p = (self._branch(s.get("else"), ok and neg, proof and pos) if lit is not True
                          else (True, False))
        if then_t and not else_t and then_p:
            self._cont = (ok and neg, proof and pos)  # the rest runs only when the test failed
        elif else_t and not then_t and else_p:
            self._cont = (ok and pos, proof and neg)
        return then_t and else_t and bool(s.get("else") or lit is not None)

    def _loop(self, s):
        for h in s.get("head") or []:
            self.expr(h)
        self._branch(s.get("body"), False, False)

    def _switch(self, s):
        self.expr(s.get("e"))
        prev_leak, prev_eleak = self._leak, self._eleak
        any_leak = any_e = False
        carried = 0
        for c in s.get("cases") or []:
            self._leak = self._eleak = False
            left, _ = self._branch(c.get("body"), False, False)
            any_leak |= self._leak
            any_e |= self._eleak
            if (self._leak or self._eleak) and not left:
                self._late += 1  # the passed or escaped state falls through into the next case
                self._after += 1
                carried += 1
        self._late -= carried
        self._after -= carried
        self._leak, self._eleak = prev_leak or any_leak, prev_eleak or any_e

    def _verified_before_next(self, body, earlier_leaks: bool) -> bool | None:
        """None when `body` never mentions next; else whether an unconditional verification
        statement precedes the first statement that does, with no earlier leak."""
        verified = False
        for s in body or []:
            if any(True for _ in self._refs(s)):
                return verified and not earlier_leaks
            if self.ctx and top_verification(*self.ctx, s, 0, ()):
                verified = True
        return None

    def _try(self, s):
        earlier_leaks = bool(self.leaks)
        self.block(s.get("body"))
        skip = self._verified_before_next(s.get("body"), earlier_leaks) is False
        self._catch += skip
        self._catch_params.append(s.get("param") or "")
        self.block(s.get("catch"))
        self._catch_params.pop()
        self._catch -= skip
        self._nofinal += 1
        self.block(s.get("finally"))
        self._nofinal -= 1

    def stmt(self, s) -> bool:
        k = s.get("k")
        if k == "expr":
            self.expr(s.get("e"), top=True)
        elif k == "return":
            if s.get("e"):
                self.expr(s["e"], top=True)
            return True
        elif k == "throw":
            self._node_hit(s, True)
            return True
        elif k == "var":
            if s.get("init"):
                self.expr(s["init"])
        elif k == "assign":
            self._node_hit(s, True)
            self.expr(s.get("value"))
        elif k == "if":
            return self._if(s)
        elif k == "loop":
            self._loop(s)
        elif k == "switch":
            self._switch(s)
        elif k == "try":
            self._try(s)
        elif k == "block":
            return self.block(s.get("body"))
        return False
