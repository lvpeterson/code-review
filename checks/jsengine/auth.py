"""Three-state auth for discovered routes: protected | unprotected | unknown.

The invariant: a route is `protected` only when the engine can prove a
protective middleware runs before its handler. Anything it cannot resolve
(an unknown package, a middleware reached through a parameter, a router that is
not provably mounted, registration order across files, a path it cannot match)
is `unknown`, which the rules report as REVIEW -- never silence, never
"protected".

`classify` sorts one middleware expression into protective | not_auth |
never_denies | unknown; `resolve` walks the mount chain from the root app down
to the route and combines the middleware that provably precedes it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

from checks.jsengine.auth_tables import AUTH_NAME_HINT, table_class
from checks.jsengine.bindings import origins, resolve_objects, resolve_value
from checks.jsengine.ir import FunctionIR, iter_calls
from checks.jsengine.routes_express import RouterEvent, _text
from core.models import Route
from core.paths import join_path_segments

MwClass = Literal["protective", "not_auth", "never_denies", "unknown"]

_DENY_STATUS = {401, 403}
_DENY_NAMES = {"UNAUTHORIZED", "FORBIDDEN"}
_THROW_NAME = re.compile(r"(?i)unauthori[sz]ed|forbidden|httpexception|auth")
_THROW_MSG = re.compile(r"(?i)unauthori[sz]ed|forbidden")
_LOGIN = re.compile(r"(?i)login|signin")
_STATUS_CALLS = {"status", "sendStatus", "writeHead"}
_BODY_CALLS = {"json", "text", "body", "html", "newResponse"}
_GLOBALS = {"console", "JSON", "Math", "Object", "Array", "String", "Number", "Promise", "Date",
            "Buffer", "process", "Boolean", "Error", "Symbol", "Reflect"}
_MAX_DEPTH = 3
_MAX_NESTED = 40


@dataclass
class _Cls:
    cls: MwClass
    reason: str
    never: list = field(default_factory=list)  # [(file, line, name, fid)] never_denies functions
    files: list = field(default_factory=list)  # files whose code decided the class


def _combine(items: list[_Cls]) -> _Cls:
    if not items:
        return _Cls("not_auth", "no middleware")
    never = [n for i in items for n in i.never]
    files = list(dict.fromkeys(f for i in items for f in i.files))
    classes = {i.cls for i in items}
    reason = "; ".join(dict.fromkeys(i.reason for i in items))
    if len(items) == 1:
        return items[0]
    if classes == {"protective"}:
        return _Cls("protective", reason, never, files)
    if classes == {"not_auth"}:
        return _Cls("not_auth", reason, never, files)
    if "unknown" in classes or "protective" in classes:
        return _Cls("unknown", reason, never, files)  # alternatives disagree: nothing is proven
    return _Cls("never_denies", reason, never, files)


def _sequence(items: list[_Cls]) -> _Cls:
    """Middleware that run one after another: a protective one stops every request that
    fails it, whatever follows; otherwise anything unproven keeps the result unproven."""
    if not items:
        return _Cls("not_auth", "no middleware")
    if len(items) == 1:
        return items[0]
    never = [n for i in items for n in i.never]
    files = list(dict.fromkeys(f for i in items for f in i.files))
    reason = "; ".join(dict.fromkeys(i.reason for i in items))
    classes = {i.cls for i in items}
    for cls in ("protective", "unknown", "never_denies"):
        if cls in classes:
            return _Cls(cls, reason, never, files)
    return _Cls("not_auth", reason, never, files)


# -- expression helpers ---------------------------------------------------------

def _root(e) -> str | None:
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


def _nodes(node):
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            yield n
            stack.extend(v for v in n.values() if isinstance(v, (dict, list)))
        elif isinstance(n, list):
            stack.extend(n)


def _callee_name(e) -> str:
    c = e.get("callee") or {}
    if c.get("k") == "name":
        return c.get("id", "")
    if c.get("k") == "member":
        return str(c.get("prop") or "")
    return ""


def _strings(e):
    for n in _nodes(e):
        if n.get("k") == "str":
            yield n.get("v", "")
        elif n.get("k") == "tpl":
            yield from (p for p in n.get("parts") or [] if isinstance(p, str))


def _deny_hit(n: dict, nexts: set[str]) -> str | None:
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
        if callee.get("k") == "name" and callee.get("id") in nexts and args:
            a = args[0]
            if not (a.get("k") == "str" and a.get("v") in ("route", "router")):
                return "next(error)"
    elif k == "new":
        if _callee_name(n) == "Response":
            for a in args:
                for pr in (a.get("props") or []) if a.get("k") == "obj" else []:
                    if pr.get("key") == "status" and _is_deny_status(pr.get("value")):
                        return "Response with status 401/403"
    elif k == "throw":
        e = n.get("e") or {}
        if e.get("k") in ("new", "call"):
            eargs = e.get("args") or []
            if (_THROW_NAME.search(_callee_name(e)) or any(_is_deny_status(a) for a in eargs)
                    or any(_THROW_MSG.search(s) for a in eargs for s in _strings(a))):
                return f"throw {_callee_name(e)}"
    elif k == "assign":
        t = n.get("target") or {}
        if t.get("k") == "member" and t.get("prop") == "statusCode" and _is_deny_status(n.get("value")):
            return "statusCode = 401/403"
    return None


# -- classification -------------------------------------------------------------

def _memo(model, name: str) -> dict:
    return model.cache.setdefault(name, {})


def _pkg(key: str) -> str:
    return key[4:].rpartition("#")[0]


def _literal_bool(e) -> bool | None:
    if isinstance(e, dict) and e.get("k") == "bool":
        return bool(e.get("v"))
    return None


_STRICT_OPTION_PKGS = {"express-jwt", "koa-jwt"}
_WEAK_KEYS = {"credentialsRequired": False, "passthrough": True}
_PASSPORT_PKGS = {"passport", "koa-passport"}
_VERIFY_NAME = re.compile(r"(?i)verify|authenticate|authorize|getSession$|getUser$|introspect|"
                          r"check(auth|token|session)|validate(token|session)")
_JWT_VERIFY = {"npm:jsonwebtoken#verify", "npm:jsonwebtoken#default.verify"}
_SWALLOWERS = {"catch", "then", "finally"}
_UNREADABLE = "__unreadable__"


def _top_fn(model, file: str):
    f = model.ir.get(file)
    return f.function(f.top) if f else None


def _walk_parents(node, parent=None, grand=None):
    """(node, parent, grandparent) for every dict under `node`; lists are transparent."""
    if isinstance(node, dict):
        yield node, parent, grand
        for v in node.values():
            if isinstance(v, (dict, list)):
                yield from _walk_parents(v, node, parent)
    elif isinstance(node, list):
        for v in node:
            yield from _walk_parents(v, parent, grand)


def _plain_use(model, file, g: FunctionIR, n, parent, grand) -> bool:
    """Is this reference to a variable only a member read, a spread source, or a direct
    argument of a library call?"""
    if not isinstance(parent, dict):
        return False
    if parent.get("k") == "member" and parent.get("obj") is n:
        g_k = grand.get("k") if isinstance(grand, dict) else None
        if g_k == "call" and grand.get("callee") is parent:
            return False  # a method call on it may change it
        if g_k in ("assign", "assignx") and grand.get("target") is parent:
            return False
        return not (g_k == "unary" and grand.get("op") in ("++", "--", "delete"))
    if "k" not in parent and parent.get("spread") and parent.get("value") is n:
        return True
    if parent.get("k") == "spread" and isinstance(grand, dict) and grand.get("k") == "arr":
        return True
    if parent.get("k") == "call" and any(a is n for a in parent.get("args") or []):
        found = origins(model, file, parent.get("callee") or {}, g)
        return bool(found) and all(o.kind in ("npm", "call", "new") and o.key.startswith("npm:")
                                   for o in found)
    return False


def _plain_value(model, file: str, name: dict) -> bool:
    """A first-party variable is readable only when every reference to it in its file is a
    plain use (see `_plain_use`); with its single definition (checked where the value is
    resolved) that means nothing can have changed it. Anything else is unreadable, which
    callers treat as weak. Changes made to an exported object from another file are not
    seen: a documented limit."""
    sym = name.get("sym")
    f = model.ir.get(file)
    if not sym or sym.startswith("npm:") or f is None:
        return True
    for g in f.functions:
        for n, parent, grand in _walk_parents(g.body):
            if n.get("k") == "name" and n.get("sym") == sym:
                if not _plain_use(model, file, g, n, parent, grand):
                    return False
    return True


def _option_sets(model, file, expr, fn, depth=0):
    """Possible key -> value-expr maps of an options expression, spreads followed and the
    last definition of a key winning; None for a map that could not be read in full. A
    variable that is not plainly used yields the marker key `__unreadable__`."""
    if expr.get("k") == "name" and not _plain_value(model, file, expr):
        return [{_UNREADABLE: expr}]
    out = []
    for _, lit in resolve_objects(model, file, expr, fn):
        if lit is None or lit.get("k") != "obj":
            out.append(None)
            continue
        cur: list = [{}]
        for pr in lit.get("props") or []:
            if pr.get("spread"):
                subs = _option_sets(model, file, pr.get("value") or {}, fn, depth + 1) \
                    if depth < _MAX_DEPTH else [None]
                cur = [None if c is None or sub is None else {**c, **sub} for c in cur for sub in subs]
            elif pr.get("key") is None:
                cur = [None for _ in cur]  # computed key: anything may be set
            else:
                cur = [None if c is None else {**c, pr["key"]: pr.get("value")} for c in cur]
        out += cur
    return out


def _strategies(model, file, expr, fn, depth=0) -> list[str] | None:
    """The strategy names of a passport.authenticate argument; None when not all literal."""
    if depth > 3 or (expr.get("k") == "name" and not _plain_value(model, file, expr)):
        return None
    r = resolve_value(model, file, expr, fn)
    if r is None:
        return None
    e, f2, fn2 = r
    if e.get("k") == "str":
        return [e.get("v", "")]
    if e.get("k") == "arr":
        names: list[str] = []
        for it in e.get("items") or []:
            sub = _strategies(model, f2, it, fn2, depth + 1)
            if sub is None:
                return None
            names += sub
        return names
    return None


def _weak_auth(model, origin) -> str | None:
    """Why a call of a table-listed auth middleware does not always deny, else None."""
    site = origin.site
    if not site or site.get("k") != "call":
        return None
    pkg = _pkg(origin.key) if origin.key.startswith("npm:") else ""
    strict = pkg in _STRICT_OPTION_PKGS
    fn = _top_fn(model, origin.file)
    args = site.get("args") or []
    if fn is None:
        if strict and args:
            return "options could not be read"
    else:
        for a in args:
            if a.get("k") == "func":
                continue
            for opts in _option_sets(model, origin.file, a.get("e") if a.get("k") == "spread" else a, fn):
                if opts is None:
                    if strict:
                        return "options could not be read"
                    continue
                if _UNREADABLE in opts:
                    return "an options variable is changed after it is defined or handed to other code"
                for key, bad in _WEAK_KEYS.items():
                    if key not in opts:
                        continue
                    v = _literal_bool(opts[key])
                    if v is bad:
                        return f"{key} is {str(bad).lower()}, so requests without credentials pass"
                    if v is None and strict:
                        return "options could not be read"
    callee = site.get("callee") or {}
    if callee.get("k") == "member" and callee.get("prop") == "authenticate":
        if any(a.get("k") == "func" for a in args):
            return "passport.authenticate with a callback: the callback decides whether to deny"
        if pkg in _PASSPORT_PKGS and fn is not None:
            strategies = _strategies(model, origin.file, args[0], fn) if args else None
            if strategies is None:
                return "the passport strategy could not be read"
            if "anonymous" in strategies:
                return "the anonymous strategy lets requests without credentials pass"
    return None


# -- verification calls -----------------------------------------------------------------

def _optional_chain(e) -> bool:
    while isinstance(e, dict):
        if e.get("optional"):
            return True
        e = e.get("obj") if e.get("k") == "member" else e.get("callee") if e.get("k") == "call" else None
    return False


def _top_verification(model, rel, fn, s, depth: int, seen: tuple, returns_awaited=False) -> bool:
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
    if not _VERIFY_NAME.search(_callee_name(c)):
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
    if depth >= _MAX_DEPTH or key in seen:
        return False
    return _throws(h.body) or any(
        _top_verification(model, rel, h, s, depth + 1, seen + (key,), h.is_async) for s in h.body)


# -- own-body scan -----------------------------------------------------------------------

class _Scan:
    """Own-body scan of one middleware function: the ways it can deny and the calls it
    makes at body level (an expression statement or a return). Nested function literals
    are never entered for denies; code after an unconditional return or throw, and the dead
    branch of a literal if, is skipped.

    Only understood uses of `next` are trusted: a call that is a whole statement (plain,
    awaited or returned), and the deny form `next(err)`. Any other reference to a `next`
    name, in the body or a nested function, is an escape. Denies in the same statement as
    an escape or an understood call, and every later reachable deny (later in its block
    and in the blocks around it), do not count; they are kept in `muted_hits`. Denies fully
    before still count. A `catch` around a `next` call only reports what the rest of the
    chain threw, unless a verification ran first (`try { verify(t); next() } catch { 401 }`)."""

    def __init__(self, nexts: set[str], passes: set[str] | None = None, ctx=None):
        self.nexts = nexts  # next(<error>) is a deny for these (auth-hinted functions only)
        self.passes = passes or set()  # names of the `next` parameter
        self.ctx = ctx  # (model, rel, fn) to resolve calls, or None
        self.hits: list[tuple[int, str]] = []
        self.muted_hits: list[tuple[int, str]] = []
        self.body_calls: list[dict] = []
        self._catch = 0  # inside a catch whose denies only report an error from next()
        self._late = 0  # denies are muted: at or after passing the request on
        self._after = 0  # body calls are ignored: after passing the request on
        self._leak = False  # a branch ended after calling next without leaving the function
        self._eleak = False  # a branch contained an escape

    # -- references to `next`

    def _refs(self, node, depth=0):
        """(name node, nested) for each reference to a `next` name under `node`; those in
        nested function literals have nested=True."""
        for n in _nodes(node):
            if n.get("k") == "name" and n.get("id") in self.passes:
                yield n, depth > 0
            elif n.get("k") == "func" and self.ctx and depth < _MAX_NESTED:
                g = self.ctx[0].ir[self.ctx[1]].function(n.get("ref"))
                if g is not None:
                    yield from self._refs(g.body, depth + 1)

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
        understood: set[int] = set()
        top = s.get("e") if s.get("k") in ("expr", "return") else None
        while isinstance(top, dict) and top.get("k") == "await":
            top = top.get("e")
        if isinstance(top, dict) and top.get("k") == "call":
            understood.add(id(top.get("callee")))
        header = self._header(s)
        for e in header:
            for n in _nodes(e):
                c = n.get("callee") or {}
                if (n.get("k") == "call" and n.get("args") and c.get("k") == "name"
                        and c.get("id") in self.passes and not self._is_pass_call(n)):
                    understood.add(id(c))  # next(err), the deny form
        return any(nested or id(n) not in understood for e in header for n, nested in self._refs(e))

    def _is_pass_call(self, e) -> bool:
        """next() or next('route'|'router'); next(err) is not a pass-through."""
        callee = e.get("callee") or {}
        if e.get("k") != "call" or callee.get("k") != "name" or callee.get("id") not in self.passes:
            return False
        args = e.get("args") or []
        return not args or (args[0].get("k") == "str" and args[0].get("v") in ("route", "router"))

    def _passes_through(self, s) -> bool:
        if s.get("k") not in ("expr", "return") or not s.get("e"):
            return False
        e = s["e"]
        while isinstance(e, dict) and e.get("k") == "await":
            e = e.get("e")
        return isinstance(e, dict) and self._is_pass_call(e)

    # -- scanning

    def block(self, stmts) -> bool:
        """Scan reachable statements; True when the block always leaves (return/throw)."""
        late = after = 0
        left = passed = escaped = False
        outer_leak, outer_eleak = self._leak, self._eleak
        for s in stmts or []:
            self._leak = self._eleak = False
            esc = self._escapes(s)
            if esc:
                self._late += 1  # denies in the same statement do not count
                late += 1
            left = self.stmt(s)
            if esc or self._eleak:
                if not esc:
                    self._late += 1
                    late += 1
                self._after += 1
                after += 1
                escaped = True
            elif self._passes_through(s) or self._leak:
                self._late += 1
                self._after += 1
                late += 1
                after += 1
                passed = True
            if left:
                break  # the rest of the block is dead code
        self._late -= late
        self._after -= after
        self._leak = outer_leak or (passed and not left)
        self._eleak = outer_eleak or escaped
        return left

    def hit(self, n):
        if self._catch:
            return
        d = _deny_hit(n, self.nexts)
        if d:
            (self.muted_hits if self._late else self.hits).append((n.get("line", 0), d))

    def expr(self, e, top=False):
        for n in _nodes(e):
            self.hit(n)
        if top and not self._after:
            while isinstance(e, dict) and e.get("k") == "await":
                e = e.get("e")
            if isinstance(e, dict) and e.get("k") == "call":
                self.body_calls.append(e)

    def _verified_before_next(self, body) -> bool | None:
        """None when `body` never mentions next; else whether an unconditional verification
        statement precedes the first statement that does."""
        verified = False
        for s in body or []:
            if any(True for _ in self._refs(s)):
                return verified
            if self.ctx and _top_verification(*self.ctx, s, 0, ()):
                verified = True
        return None

    def stmt(self, s) -> bool:
        k = s.get("k")
        if k == "expr":
            self.expr(s.get("e"), top=True)
        elif k == "return":
            if s.get("e"):
                self.expr(s["e"], top=True)
            return True
        elif k == "throw":
            self.hit(s)
            return True
        elif k == "var":
            if s.get("init"):
                self.expr(s["init"])
        elif k == "assign":
            self.hit(s)
            self.expr(s.get("value"))
        elif k == "if":
            self.expr(s.get("cond"))
            lit = _literal_bool(s.get("cond"))
            then_t = self.block(s.get("then")) if lit is not False else True
            else_t = self.block(s.get("else")) if lit is not True else True
            return then_t and else_t and bool(s.get("else") or lit is not None)
        elif k == "loop":
            for h in s.get("head") or []:
                self.expr(h)
            self.block(s.get("body"))
        elif k == "switch":
            self.expr(s.get("e"))
            for c in s.get("cases") or []:
                self.block(c.get("body"))
        elif k == "try":
            self.block(s.get("body"))
            skip = self._verified_before_next(s.get("body")) is False
            self._catch += skip
            self.block(s.get("catch"))
            self._catch -= skip
            self.block(s.get("finally"))
        elif k == "block":
            return self.block(s.get("body"))
        return False


def _analyze_fn(model, rel: str, f: FunctionIR, depth: int) -> _Cls:
    memo = _memo(model, "jsauth_fn")
    key = (rel, f.id)
    if key in memo:
        return memo[key]
    memo[key] = _Cls("unknown", "recursive middleware", files=[rel])  # cycle guard
    memo[key] = res = _analyze_fn_body(model, rel, f, depth)
    return res


def _first_party(model, o, f, rel):
    t = model.ir.get(o.file)
    h = t.function(o.key) if t else None
    if h is None or (h.id == f.id and o.file == rel):
        return None
    return h


def _analyze_fn_body(model, rel: str, f: FunctionIR, depth: int) -> _Cls:
    name = f.name or "<anonymous>"
    where = f"{name} ({rel}:{f.line})"
    base = rel.rsplit("/", 1)[-1]
    hinted = bool((f.name and AUTH_NAME_HINT.search(f.name)) or AUTH_NAME_HINT.search(base))
    names = [p.name for p in f.params if p.name]
    nexts = {p.name for p in f.params if p.name == "next"}
    if len(f.params) == 3 and f.params[2].name:
        nexts.add(f.params[2].name)
    if len(f.params) == 2 and f.params[1].name and any(
            n.get("k") == "call" and (n.get("callee") or {}).get("k") == "name"
            and n["callee"].get("id") == f.params[1].name and not n.get("args") for n in _nodes(f.body)):
        nexts.add(f.params[1].name)  # (c, next) of Hono and (ctx, next) of Koa under another name
    if len(f.params) == 4:
        return _Cls("not_auth", f"{where} is an error-handling middleware (4 parameters); "
                                f"it only runs after an error, so it cannot protect a route",
                    files=[rel])
    reqs = set(names) - nexts
    files = [rel]

    # next(<arg>) is only a deny for functions that look like auth middleware.
    scan = _Scan(nexts if hinted else set(), nexts, (model, rel, f))
    scan.block(f.body)
    hits = list(scan.hits)

    delegated = weak = None
    for c in scan.body_calls:
        callee = c.get("callee") or {}
        for o in origins(model, rel, callee, f):
            if o.kind in ("npm", "call", "new") and o.key.startswith("npm:"):
                if table_class(o.key) != "protective":
                    continue
                w = _weak_auth(model, o)
                if w is None:
                    delegated = delegated or f"delegates to {_text(callee)} ({o.key})"
                    continue
                weak = weak or f"calls {_text(callee)}: {w}"
                for a in (o.site or {}).get("args") or []:  # a callback of the auth call may deny
                    g = model.ir[rel].function(a.get("ref")) if a.get("k") == "func" else None
                    if g is not None:
                        cb = _Scan(set())
                        cb.block(g.body)
                        hits += cb.hits
            elif o.kind == "func" and depth < _MAX_DEPTH:
                h = _first_party(model, o, f, rel)
                if h is None:
                    continue
                sub = _analyze_fn(model, o.file, h, depth + 1)
                files += sub.files
                if sub.cls == "protective":
                    delegated = delegated or f"delegates to {_text(callee)}: {sub.reason}"

    unknown_call = None
    nested = [model.ir[rel].function(n.get("ref")) for n in _nodes(f.body) if n.get("k") == "func"]
    for g in [f] + [x for x in nested if x is not None]:
        for c in iter_calls(g):
            if c["k"] != "call" or unknown_call:
                continue
            callee = c.get("callee") or {}
            root = _root(callee)
            if root in reqs or root in nexts or root in _GLOBALS:
                continue
            if not any(_root(a) in reqs for a in c.get("args") or []):
                continue
            for o in origins(model, rel, callee, g):
                if o.kind in ("npm", "call", "new") and o.key.startswith("npm:"):
                    if table_class(o.key) is None:
                        unknown_call = (f"calls {_text(callee)} with the request "
                                        f"(package {_pkg(o.key)} is not in the auth tables)")
                elif o.kind == "func" and depth < _MAX_DEPTH:
                    h = _first_party(model, o, f, rel)
                    if h is None:
                        continue
                    sub = _analyze_fn(model, o.file, h, depth + 1)
                    files += sub.files
                    if sub.cls == "unknown":
                        unknown_call = f"calls {_text(callee)}: {sub.reason}"
                elif o.kind in ("unknown", "method", "param"):
                    unknown_call = f"calls {_text(callee)} with the request ({o.kind}: {o.key})"
    files = list(dict.fromkeys(files))
    if delegated and not weak:
        return _Cls("protective", f"{where} {delegated}", files=files)
    if hits:
        line, what = min(hits)
        if not hinted:
            return _Cls("unknown", f"{where} denies with {what} (line {line}) but is not named like "
                                   f"auth; verify it enforces authentication", files=files)
        return _Cls("protective", f"{where} denies requests ({what}, line {line})", files=files)
    if scan.muted_hits:
        line, what = min(scan.muted_hits)
        return _Cls("unknown", f"{where} only denies after or alongside passing the request on "
                               f"({what}, line {line})", files=files)
    if weak:
        return _Cls("unknown", f"{where} {weak}", files=files)
    if unknown_call:
        return _Cls("unknown", f"{where} has no deny path and {unknown_call}", files=files)
    if hinted:
        return _Cls("never_denies", f"{where} looks like auth middleware but has no deny path",
                    [(rel, f.line, name, f.id)], files)
    return _Cls("not_auth", f"{where} has no deny path and no auth-like name", files=files)


def _classify_origin(model, o, depth: int) -> _Cls:
    if o.kind in ("npm", "call", "new") and o.key.startswith("npm:"):
        tc = table_class(o.key)
        if tc == "protective":
            w = _weak_auth(model, o)
            if w:
                return _Cls("unknown", f"{o.key}: {w}")
            return _Cls("protective", f"{o.key} is a known auth middleware")
        if tc == "not_auth":
            return _Cls("not_auth", f"{o.key} is known not to authenticate")
        return _Cls("unknown", f"middleware from package {_pkg(o.key)} ({o.key}) is not in the auth tables")
    if o.kind == "func":
        t = model.ir.get(o.file)
        f = t.function(o.key) if t else None
        if f is None:
            return _Cls("unknown", f"function {o.key} not found in {o.file}")
        return _analyze_fn(model, o.file, f, depth)
    if o.kind == "method":
        return _Cls("unknown", f"middleware is the result of calling .{o.key}() on a library "
                               f"instance or parameter; its origin cannot be proven")
    if o.kind == "param":
        return _Cls("unknown", f"middleware is the parameter {o.key.rpartition(':')[2]}; "
                               f"its value depends on the caller")
    if o.kind == "unknown":
        return _Cls("unknown", f"middleware origin unresolved ({o.key})")
    return _Cls("unknown", f"a {o.kind} value is used as middleware")


def _classify(model, file: str, expr: dict, fn: FunctionIR) -> _Cls:
    memo = _memo(model, "jsauth_expr")
    key = (file, id(expr))
    if key in memo:
        return memo[key]
    k = expr.get("k")
    if k == "arr":
        res = _sequence([_classify(model, file, i, fn) for i in expr.get("items") or []])
    elif k == "spread":
        res = _Cls("unknown", "spread middleware list")
    else:
        res = _combine([_classify_origin(model, o, 0) for o in origins(model, file, expr, fn)]
                       or [_Cls("unknown", "middleware has no resolvable origin")])
    memo[key] = res
    return res


def classify(model, file: str, expr: dict, fn: FunctionIR) -> tuple[MwClass, str]:
    """(class, reason) of the middleware expression `expr` written in `fn` of `file`."""
    r = _classify(model, file, expr, fn)
    return r.cls, r.reason


def classify_full(model, file: str, expr: dict, fn: FunctionIR) -> _Cls:
    """`classify` plus the never_denies functions involved (for JS-AUTHZ-002)."""
    return _classify(model, file, expr, fn)


# -- path matching --------------------------------------------------------------

def _segs(p: str | None) -> list[str]:
    return [s for s in (p or "").split("/") if s]


_SPECIAL = re.compile(r"[*?+()\[\]{}]")


def _match_express(P: list[str], S: list[str]) -> str:
    if len(S) < len(P):
        return "no"
    out = "yes"
    for p, s in zip(P, S):
        if p.startswith(":"):
            continue
        if _SPECIAL.search(p):
            out = "maybe"
        elif p.lower() != s.lower():
            return "no"
    return out


def _match_hono(P: list[str], S: list[str]) -> str:
    out = "yes"
    for i, p in enumerate(P):
        if p == "*" and i == len(P) - 1:
            if len(S) > i:
                return out
            return "maybe" if len(S) == i else "no"  # `/a/*` may also match `/a`
        if i >= len(S):
            return "no"
        if p == "*":
            continue
        if p.startswith(":"):
            if "{" in p:
                out = "maybe"
            continue
        if p != S[i]:
            return "no"
    return out if len(S) == len(P) else "no"


def _match(framework: str, ev: RouterEvent, path: str, dynamic: bool) -> str:
    """Does `use` event `ev` cover `path`? "yes" | "no" | "maybe"."""
    if ev.path is None:
        return "yes"
    P = _segs(ev.path)
    if not P or P == ["*"]:
        return "yes"
    if ev.meta.get("path_dynamic") or ev.meta.get("path_regex") or dynamic:
        return "maybe"
    S = _segs(path)
    return _match_hono(P, S) if framework == "hono" else _match_express(P, S)


# -- resolution -----------------------------------------------------------------

@dataclass
class AuthState:
    state: Literal["protected", "unprotected", "unknown"]
    source: str
    reasons: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)  # every file whose code was considered


def _mw_exprs(args: list[dict]) -> list[dict]:
    out = []
    for a in args:
        out += a.get("items") or [] if a.get("k") == "arr" else [a]
    return out


def _find_route_event(route: Route, events: dict[str, list[RouterEvent]]) -> RouterEvent | None:
    for ev in events.get(route.meta.get("router", ""), []):
        if (ev.kind == "route" and ev.file == route.file and ev.line == route.line
                and ev.args and _text(ev.args[-1]) == route.handler_name
                and f"{ev.verb if ev.verb else 'route'}({ev.path!r}, ...)"[:120] == route.raw_snippet):
            return ev
    return None


def _parents(events: dict[str, list[RouterEvent]]) -> dict:
    cached = _CHAINS.get(id(events))
    if cached is not None and cached[0] is events:
        return cached[1]
    parents: dict[str, list] = {}
    for evs in events.values():
        for ev in evs:
            if ev.kind == "mount":
                for child in ev.children:
                    parents.setdefault(child, []).append((ev.router, ev))
    _CHAINS.clear()
    _CHAINS[id(events)] = (events, parents)
    return parents


_CHAINS: dict = {}


def _chains(router: str, parents: dict, seen=()) -> list[list[RouterEvent]]:
    """Mount events from the root down to `router`, one list per way of reaching it."""
    ups = parents.get(router)
    if not ups or router in seen:
        return [[]]
    return [pre + [ev] for parent, ev in ups for pre in _chains(parent, parents, seen + (router,))]


class _Walk:
    """Findings of one chain walk."""

    def __init__(self):
        self.protective: list[tuple[str, str]] = []  # (middleware text, description)
        self.unknown: list[str] = []
        self.reasons: list[str] = []
        self.route_level: list[str] = []  # route's own protective middleware
        self.files: list[str] = []


def _consider(model, w: _Walk, ev: RouterEvent, exprs, label: str, *, route_level=False):
    for e in exprs:
        c = _classify(model, ev.file, e, ev.fn)
        text = _text(e)
        w.files += [ev.file, *c.files]
        w.reasons.append(f"{label}: {text} is {c.cls} ({c.reason})")
        if c.cls == "protective":
            w.protective.append((text, f"{text} ({label})"))
            if route_level:
                w.route_level.append(text)
        elif c.cls == "unknown":
            w.unknown.append(f"{label}: {text}: {c.reason}")


def _unconditional(fn: FunctionIR, c: dict) -> bool:
    """Is call `c` a top-level expression statement of `fn` (reached through its
    receiver chain only), i.e. not inside an if/loop/try/callback or an operand?"""
    for st in fn.body:
        if st.get("k") != "expr":
            continue
        e = st.get("e")
        while isinstance(e, dict):
            if e is c:
                return True
            k = e.get("k")
            if k == "await":
                e = e.get("e")
            elif k == "call":
                cal = e.get("callee") or {}
                e = cal.get("obj") if cal.get("k") == "member" else None
            elif k == "member":
                e = e.get("obj")
            else:
                break
    return False


def _abs_pos(model, ev: RouterEvent):
    """Where `ev` takes effect in source order: its own position when it sits in the module
    body, else the position of the single unconditional top-level call of its function;
    None when that cannot be established."""
    from checks.jsengine.routes_express import _Ctx

    if ev.fn.id == model.ir[ev.fn_file].top:
        return ev.order
    ctx = model.cache.get("jsauth_ctx")
    if ctx is None:
        ctx = model.cache["jsauth_ctx"] = _Ctx(model, None)
    sites = ctx.call_sites(ev.fn_file, ev.fn.id)
    if len(sites) != 1:
        return None
    rel, sfn, c = sites[0]
    if sfn.id != model.ir[rel].top or not _unconditional(sfn, c):
        return None
    return (rel, c.get("line", 0), 0)


def _order(model, u: RouterEvent, anchor: RouterEvent) -> str:
    """Does `use` event `u` run before `anchor`? "before" | "after" | "cross_file" | "unprovable"."""
    if u.fn_file == anchor.fn_file and u.fn.id == anchor.fn.id:
        if u.order > anchor.order:
            return "after"
    else:
        pu, pa = _abs_pos(model, u), _abs_pos(model, anchor)
        if pu is not None and pa is not None and pu[0] == pa[0] and pu > pa:
            return "after"
    if u.site is None or not _unconditional(u.fn, u.site):
        return "unprovable"  # conditional, in a callback or loop: it may not run
    if u.fn_file == anchor.fn_file and u.fn.id == anchor.fn.id:
        return "before"
    pu, pa = _abs_pos(model, u), _abs_pos(model, anchor)
    if pu is None or pa is None:
        return "unprovable"
    if pu[0] != pa[0]:
        return "cross_file"
    return "before"


def _walk_chain(model, route: Route, ev: RouterEvent, chain: list[RouterEvent],
                events: dict[str, list[RouterEvent]]) -> _Walk:
    framework = route.meta.get("framework", "express")
    dynamic = bool(route.meta.get("path_dynamic") or route.meta.get("path_regex"))
    w = _Walk()
    levels = [(m.router, m, join_path_segments(*[(x.path or "/") for x in chain[i:]], ev.path or "/"))
              for i, m in enumerate(chain)]
    levels.append((ev.router, ev, ev.path or "/"))
    for router, anchor, remaining in levels:
        for u in events.get(router, []):
            if u.kind != "use":
                continue
            m = _match(framework, u, remaining, dynamic)
            where = f"use({u.path!r}) at {u.file}:{u.line}" if u.path is not None else f"use at {u.file}:{u.line}"
            if m == "no":
                for e in _mw_exprs(u.args):
                    w.reasons.append(f"{where}: {_text(e)} does not cover {remaining}")
                continue
            order = _order(model, u, anchor)
            w.files.append(u.file)
            for e in _mw_exprs(u.args):
                c = _classify(model, u.file, e, u.fn)
                text = _text(e)
                w.files += c.files
                if order == "after":
                    w.reasons.append(f"{where}: {text} is {c.cls} but registered after the "
                                     f"route/mount at line {anchor.line}, so it does not apply")
                    continue
                w.reasons.append(f"{where}: {text} is {c.cls} ({c.reason})")
                if c.cls == "protective":
                    if order == "cross_file":
                        w.unknown.append(f"auth registered in {u.file} but call order versus "
                                         f"{anchor.file} is unknown")
                    elif order == "unprovable":
                        w.unknown.append(f"auth {text} registered at {u.file}:{u.line} but whether it "
                                         f"runs before {anchor.file}:{anchor.line} cannot be proven "
                                         f"(conditional, callback or unresolved call site)")
                    elif m == "maybe":
                        w.unknown.append(f"{text} at {u.file}:{u.line}: the engine cannot tell whether "
                                         f"{u.path!r} covers {remaining}")
                    else:
                        w.protective.append((text, f"{text} via {where}"))
                elif c.cls == "unknown":
                    w.unknown.append(f"{where}: {text}: {c.reason}")
        if anchor.kind == "mount":
            _consider(model, w, anchor, _mw_exprs(anchor.args[:-1]),
                      f"mount middleware at {anchor.file}:{anchor.line}")
        else:
            _consider(model, w, anchor, _mw_exprs(anchor.args[:-1]),
                      f"route middleware at {anchor.file}:{anchor.line}", route_level=True)
    return w


def _caps(route: Route) -> list[str]:
    m = route.meta
    out = []
    if m.get("unmounted"):
        out.append("router is not mounted anywhere the engine can see")
    if m.get("router_unresolved"):
        out.append("the router the route is registered on could not be resolved")
    if m.get("prefix_unverified"):
        out.append("the mount prefix could not be verified (the root app is unresolved)")
    if m.get("router_ambiguous"):
        out.append("the receiver may be a router or something else")
    return out


def resolve(model, route: Route, events: dict[str, list[RouterEvent]]) -> AuthState:
    """Resolve `route`'s auth state; stores `route.meta["auth"]` and `route.auth_decorators`."""
    state = _resolve(model, route, events)
    route.meta["auth"] = {"state": state.state, "source": state.source, "reasons": state.reasons}
    return state


def _resolve(model, route: Route, events) -> AuthState:
    ev = _find_route_event(route, events)
    if ev is None:
        route.auth_decorators = []
        return AuthState("unknown", "route registration not found",
                         ["the route's registration event could not be located"])
    chains = _chains(ev.router, _parents(events))
    exact = [c for c in chains
             if join_path_segments(*[(x.path or "/") for x in c], ev.path or "/") == route.path]
    walks = [_walk_chain(model, route, ev, c, events) for c in exact or chains]
    reasons = list(dict.fromkeys(r for w in walks for r in w.reasons))
    unknown = list(dict.fromkeys(u for w in walks for u in w.unknown))
    caps = _caps(route)
    reasons += [c for c in caps if c not in reasons]
    texts = list(dict.fromkeys(t for w in walks for t, _ in w.protective))
    files = list(dict.fromkeys([route.file] + [f for w in walks for f in w.files]))

    if caps:
        # Not provably reached through the mounts the engine saw: protected only by
        # the route's own middleware, otherwise at best unknown.
        if all(w.route_level for w in walks):
            route.auth_decorators = texts
            return AuthState("protected", walks[0].route_level[0], reasons, files)
        route.auth_decorators = []
        return AuthState("unknown", caps[0], reasons + [u for u in unknown if u not in reasons], files)
    if all(w.protective for w in walks):
        route.auth_decorators = texts
        return AuthState("protected", walks[0].protective[0][1], reasons, files)
    route.auth_decorators = []
    if unknown or any(w.protective for w in walks):
        why = unknown[0] if unknown else "protected on some mount paths but not all"
        return AuthState("unknown", why, reasons + [u for u in unknown if u not in reasons], files)
    return AuthState("unprotected", "no authentication middleware found", reasons, files)
