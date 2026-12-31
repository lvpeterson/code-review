"""JS-AUTHZ-004 ownership of a record named by the request, JS-AUTHZ-005 mass assignment and
JS-AUTHZ-006 a whole record with a secret field sent in a response.

For 004 and 005 the data flows of `taint.py` are followed into the data-layer calls; here the call is
read: which argument is the key, which is the data that is written, and whether something ties the
record to the signed-in user. 006 follows no request data: it reads what a handler sends.

Code cannot show that a record is not meant to be shared, or that no layer elsewhere scopes it, so
every 004 finding is REVIEW and says what was looked for. It is high for a write or delete by the id
alone of a record whose schema names who it belongs to. The login state is read from the route, never
decided here, and the middleware in front of a route is what the login engine says it went through.
"""
from __future__ import annotations

import json
import re
from typing import NamedTuple, Optional

from checks.jsengine.bindings import resolve_function, resolve_value
from checks.jsengine.common import is_test_file, read_lines
from checks.jsengine.exprs import pattern_names, text as render
from checks.jsengine.findings import js_finding
from checks.jsengine.handlers import resolve_handler
from checks.jsengine.ir import _walk, iter_calls
from checks.jsengine.taint_scope import Program
from checks.jsengine.taint_tables_records import (BY_ID, CHAINS, CHANGES, CREATES, DELETES, EXPOSURE_RULE,
                                                  MASS_RULE, MODELS, OWNERSHIP_RULE, RAW, READS, SETS, SINKS)
from core.fsutil import iter_files

_REACH = 5  # calls followed from a handler
_REQUEST_ROOTS = {"req", "request", "ctx", "c"}
_CLIENT_PARTS = {"body", "query", "params", "headers", "header", "cookies", "url", "originalUrl", "json",
                 "parseBody", "formData", "param", "queries", "files", "file"}
_IDENTITY = re.compile(r"^(user\w*|auth\w*|session\w*|tenant\w*|account\w*|org\w*|principal|member\w*|jwt\w*|"
                       r"token\w*|claims|payload|me|identity|profile|current\w*|locals|state|uid|oidc|kauth|decoded\w*)$", re.I)
# calls that answer who is signed in
_SESSION_CALL = re.compile(r"^(getServerSession|auth|getSession|currentUser|getCurrentUser|getUser|getAuth|"
                           r"requireUser|requireAuth|requireSession|getToken|verifyToken|verifyJwt|verify|"
                           r"verifyIdToken|getAuthUser|getAuthSession|validateRequest|getLoggedInUser|getUserId|"
                           r"requireUserId|getSessionUser|getViewer|getServerAuthSession|whoami|getStore)$")
_VERIFIES = ("verify", "verifyToken", "verifyJwt", "verifyIdToken")  # given a token from the request
_USER_PARAM = re.compile(r"^(user|currentUser|authUser|session|me|actor|requester|viewer|principal|userId|"
                         r"currentUserId|tenantId|orgId)$")
_USER_DECORATOR = re.compile(r"user|current|auth|session|principal|identity|account|tenant", re.I)
_GUARD_WORDS = re.compile(r"[Aa]dmin|[Rr]ole|[Ss]uperuser|[Ss]taff|rbac|RBAC|[Pp]ermission|[Pp]olic|[Aa]bilit|"
                          r"\bacl\b|[Oo]wner|\bcan[A-Z_]|[Aa]uthori[sz]|[Aa]ccess(?![Tt]oken|_token)")
_PERMISSION_CALL = re.compile(r"^(can|cannot)([A-Z_]\w*)?$|[Pp]ermi|[Aa]uthori[sz]|[Aa]bilit|[Oo]wner|"
                              r"[Aa]ccess(?!Token)|[Pp]olic|[Aa]llowed|throwUnless|[Ee]nforce|[Aa]ssert|[Gg]uard|"
                              r"[Bb]elongs|[Mm]ember")
_ID_KEY = re.compile(r"^(id|_id|ids|uuid|guid|pk|ID)$|[a-z0-9](Id|ID|Ids|Uuid)$|_(id|uuid)$")
_DB_PACKAGES = re.compile(r"^(mongoose|@typegoose/typegoose|mongodb|sequelize|sequelize-typescript|"
                          r"@sequelize/core|typeorm|@prisma/client|knex|drizzle-orm(/.*)?|pg|mysql|mysql2(/.*)?|"
                          r"mariadb|@neondatabase/serverless|@vercel/postgres|@nestjs/mongoose|@nestjs/typeorm)$")
_MODEL_NAME = re.compile(r"^[A-Z]\w*$|[Mm]odel|[Rr]epo|[Cc]ollection|prisma|\bdb\b|knex|pool|[Cc]lient|conn")
_SENSITIVE_WORDS = {"password", "passwd", "pwd", "secret", "salt", "ssn", "mfa", "totp"}
_PRIVILEGE = re.compile(r"^(role|roles|isAdmin|is_admin|admin|permissions?|isSuperuser|isStaff|verified|"
                        r"isVerified|balance|credits)$")
_LISTED = 6
_ROLE_FIELD = re.compile(r"(?i)role|admin|type|permission|superuser|staff|level|group")


def _sensitive(name: str) -> bool:
    words = [w.lower() for w in re.split(r"(?<=[a-z0-9])(?=[A-Z])|_|-", name or "") if w]
    if not words or words[-1] in ("at", "expires", "expiry", "count", "length", "enabled", "required", "id", "type"):
        return False
    low = "".join(words)
    return bool(_SENSITIVE_WORDS & set(words)) or "password" in low or "apikey" in low or "privatekey" in low \
        or words[-1] in ("token", "hash") and (len(words) == 1 or words[0] in (
            "password", "refresh", "reset", "access", "verification", "api", "auth", "session", "invite"))


def _method(call: dict) -> str:
    callee = call.get("callee") or {}
    return callee.get("prop") or callee.get("id") or ""


def _links(call) -> list:
    """The calls of one chain, the outermost first."""
    out, cur = [], call
    while isinstance(cur, dict) and cur.get("k") in ("call", "new", "member", "await"):
        if cur.get("k") in ("call", "new"):
            out.append(cur)
            cur = cur.get("callee")
        else:
            cur = cur.get("obj") or cur.get("e")
    return out


# a string is kept, so that the `//` of an address in it starts no comment
_COMMENT = re.compile(r"""("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)|//[^\n]*|/\*[\s\S]*?\*/""")


# -- the code ---------------------------------------------------------------------

class Code:
    """Lookups over one project."""

    def __init__(self, model):
        self.model = model
        self.program = Program(model)
        self.calls_by_line: dict = {}  # (rel, line) -> [(fn, call)]
        for rel, f in model.ir.items():
            for fn in f.functions:
                for c in iter_calls(fn):
                    self.calls_by_line.setdefault((rel, c.get("line")), []).append((fn, c))
        self._defs: dict = {}
        self._fields: dict = {}
        self._targets: dict = {}
        self._text = None
        self._settings = None

    def rel(self, fn) -> str:
        return self.program.functions[fn.id][0]

    def function(self, fid):
        return self.program.functions.get(fid, (None, None))[1]

    def text(self, rel=None) -> str:
        if rel is not None:
            return "\n".join(read_lines(self.model, rel))
        if self._text is None:
            self._text = "\n".join(self.text(r) for r in sorted(self.model.ir))
        return self._text

    def settings(self) -> str:
        """The code of the app without its comments and its tests."""
        if self._settings is None:
            self._settings = "\n".join(_COMMENT.sub(lambda m: m.group(1) or "", self.text(r))
                                       for r in sorted(self.model.ir) if not is_test_file(r))
        return self._settings

    def source_of(self, fn) -> str:
        return "\n".join(read_lines(self.model, self.rel(fn))[fn.line - 1:fn.end_line or fn.line])

    def around(self, rel: str, line: int):
        """The innermost function that holds the line."""
        if rel not in self.model.ir:
            return None
        f = self.model.ir[rel]
        found = [fn for fn in f.functions if fn.id != f.top and fn.line <= line <= (fn.end_line or fn.line)]
        if found:
            return min(found, key=lambda fn: ((fn.end_line or fn.line) - fn.line, -fn.line))
        return self.function(f.top)

    def chain(self, fn) -> list:
        """`fn`, the functions it is written in and the module body."""
        out, cur = [], fn.id
        while cur is not None and len(out) < 30:
            got = self.function(cur)
            if got is None:
                break
            out.append(got)
            cur = self.program.parents.get(cur)
        return out

    def definitions(self, fn) -> dict:
        """{name: [(value expr, key path)]} of the declarations and assignments in `fn`."""
        out = self._defs.get(fn.id)
        if out is None:
            out = self._defs[fn.id] = {}
            for d in _walk(fn.body):
                k = d.get("k")
                if k == "var":
                    if d.get("name"):
                        out.setdefault(d["name"], []).append((d.get("init"), ()))
                    for n, path, _ in pattern_names(d.get("pattern")):
                        out.setdefault(n.get("id"), []).append((d.get("init"), tuple(path)))
                elif k in ("assign", "assignx"):
                    target = d.get("target") or {}
                    if target.get("k") == "name":
                        out.setdefault(target.get("id"), []).append((d.get("value"), ()))
        return out

    def fields(self, fn, name: str) -> list:
        """[(key, value)] of the fields `fn` writes on `name`: `where.userId = x` adds to what `where` holds.
        A table of its own, so that `ctx.body = x` does not make `ctx` a local name."""
        out = self._fields.get(fn.id)
        if out is None:
            out = self._fields[fn.id] = {}
            for d in _walk(fn.body):
                if d.get("k") in ("assign", "assignx"):
                    target = d.get("target") or {}
                    if target.get("k") == "member" and (target.get("obj") or {}).get("k") == "name":
                        out.setdefault(target["obj"].get("id"), []).append((target.get("prop"), d.get("value")))
        return out.get(name, [])

    def lookup(self, fn, name: str):
        """("var", function, [(value, path)]) or ("param", function, (index, path))."""
        for f in self.chain(fn):
            found = self.definitions(f).get(name)
            if found:
                return "var", f, found
            for i, p in enumerate(f.params):
                if p.name == name:
                    return "param", f, (i, ())
                for n, path, _ in pattern_names(p.pattern):
                    if n.get("id") == name:
                        return "param", f, (i, tuple(path))
        return None

    def targets(self, fn, call: dict) -> list:
        """The first-party functions the call may run, the functions given to it among them."""
        key = (fn.id, id(call))
        if key not in self._targets:
            given = [self.function(a.get("ref")) for a in call.get("args") or [] if a.get("k") == "func"]
            self._targets[key] = self.called(fn, call) + [f for f in given if f]
        return self._targets[key]

    def called(self, fn, call: dict) -> list:
        """The first-party functions that are what is called."""
        rel = self.rel(fn)
        callee = call.get("callee") or {}
        found = resolve_function(self.model, rel, callee, fn)
        if found:
            return [found[1]]
        if callee.get("k") != "member" or not callee.get("prop"):
            return []
        holder = callee.get("obj") or {}
        cls = self.program.class_of(fn.id)
        made = None
        if holder.get("k") == "name" and holder.get("id") == "this":
            made = cls
        elif cls and holder.get("k") == "member" and (holder.get("obj") or {}).get("id") == "this":
            made = self.program.constructor_type(cls, holder.get("prop"))
        elif holder.get("k") == "name":
            made = self.program.class_named(rel, holder.get("id"))
            got = self.lookup(fn, holder.get("id"))
            if made is None and got and got[0] == "var":
                for value, _ in got[2]:
                    if (value or {}).get("k") == "new":
                        made = self.program.class_named(self.rel(got[1]), render(value.get("callee") or {}))
        if not made:
            return []
        return [f for f in (self.function(m) for m in self.program.methods(made, callee["prop"])) if f]

    def reach(self, roots: list) -> list:
        """The roots and the first-party functions they call."""
        out = {fn.id: fn for fn in roots}
        front = list(roots)
        for _ in range(_REACH):
            found = []
            for fn in front:
                for c in iter_calls(fn):
                    for t in self.targets(fn, c):
                        if t.id not in out and len(out) < 60:
                            out[t.id] = t
                            found.append(t)
            front = found
        return list(out.values())


# -- who is signed in -------------------------------------------------------------

class Where:
    """The functions a route runs, and what their names hold."""

    def __init__(self, code: Code, handler, fns: list):
        self.code, self.handler, self.fns = code, handler, fns
        self.seen: dict = {}  # (what, function, name) -> answer, so a name that feeds itself is read once
        self.callers: dict = {}  # fid -> [(function, call)]
        for fn in fns:
            for c in iter_calls(fn):
                for t in code.called(fn, c):
                    if t.id != fn.id:
                        self.callers.setdefault(t.id, []).append((fn, c))

    def arguments(self, fn, index: int) -> list:
        """[(function, expr)] given for parameter `index` of `fn` on this route."""
        return [(caller, call["args"][index]) for caller, call in self.callers.get(fn.id, ())
                if index < len(call.get("args") or [])]

    def once(self, what: str, fn, name: str, default, answer):
        """`answer()` for one name of one function; `default` while it is being worked out."""
        key = (what, fn.id, name)
        if key not in self.seen:
            self.seen[key] = default
            self.seen[key] = answer()
        return self.seen[key]

    def request_path(self, fn, e, depth=0) -> Optional[tuple]:
        """The part of the request `e` reads, as names (`("body", "id")`); () is the request itself."""
        if not isinstance(e, dict) or depth > 8:
            return None
        k = e.get("k")
        if k in ("await", "spread"):
            return self.request_path(fn, e.get("e"), depth + 1)
        if k == "member":
            prop = e.get("prop")
            if prop is None:
                computed = e.get("computed") or {}
                prop = str(computed.get("v")) if computed.get("k") in ("str", "num") else "*"
            base = self.request_path(fn, e.get("obj"), depth + 1)
            return None if base is None else base + (prop,)
        if k == "call":
            callee = e.get("callee") or {}
            if callee.get("k") == "member" and callee.get("prop") in _CLIENT_PARTS:
                base = self.request_path(fn, callee.get("obj"), depth + 1)
                if base is not None:
                    args = e.get("args") or []
                    named = (args[0].get("v"),) if args and args[0].get("k") == "str" else ()
                    return base + (callee["prop"],) + named
            return None
        if k != "name":
            return None
        return self.once("path", fn, e.get("id"), None, lambda: self._named_path(fn, e, depth))

    def _named_path(self, fn, e, depth) -> Optional[tuple]:
        found = self.code.lookup(fn, e.get("id"))
        if found is None:
            return () if e.get("id") in _REQUEST_ROOTS else None
        kind, owner, got = found
        if kind == "var":
            for value, path in got:
                base = self.request_path(owner, value, depth + 1)
                if base is not None:
                    return base + tuple(x for x in path if x is not None)
            return None
        index, path = got
        path = tuple(x for x in path if x is not None)
        param = owner.params[index]
        if param.decorators:
            given = {"Body": ("body",), "Query": ("query",), "Param": ("params",), "Req": (), "Request": (),
                     "Headers": ("headers",)}
            for d in param.decorators:
                name = (d.get("callee") or {}).get("id")
                if name in given:
                    args = d.get("args") or []
                    extra = (args[0].get("v"),) if args and args[0].get("k") == "str" else ()
                    return given[name] + extra + path
            return None
        for caller, arg in self.arguments(owner, index):
            base = self.request_path(caller, arg, depth + 1)
            if base is not None:
                return base + path
        if owner.id == self.handler.id or not self.callers.get(owner.id):
            if e.get("id") in _REQUEST_ROOTS and not path:
                return ()
            if param.pattern and index <= 1 and path and path[0] in ("params", "body", "query", "user", "session",
                                                                     "auth", "locals", "state", "headers"):
                return path  # `({ params }, res) => ..`
            if index == 0 and not param.pattern and owner.id == self.handler.id:
                return ()
        return None

    def client_read(self, fn, e) -> Optional[str]:
        """`req.params.id` when `e` is a part of the request that the client writes."""
        path = self.request_path(fn, e)
        if path is None:
            return None
        if path[:1] in (("request",), ("req",)):
            path = path[1:]
        return "req." + ".".join(map(str, path)) if path and path[0] in _CLIENT_PARTS else None

    def is_user(self, fn, e, depth=0) -> bool:
        """Is `e` who is signed in, or something of theirs?"""
        if not isinstance(e, dict) or depth > 8:
            return False
        k = e.get("k")
        if k in ("await", "spread"):
            return self.is_user(fn, e.get("e"), depth + 1)
        if k == "bin":
            if e.get("op") in ("||", "??"):  # every side that is not written out must be
                sides = [s for s in (e.get("l"), e.get("r")) if (s or {}).get("k") not in ("str", "num", "null")]
                return bool(sides) and all(self.is_user(fn, s, depth + 1) for s in sides)
            return self.is_user(fn, e.get("l"), depth + 1) or self.is_user(fn, e.get("r"), depth + 1)
        if k == "cond":
            return self.is_user(fn, e.get("then"), depth + 1) and self.is_user(fn, e.get("else"), depth + 1)
        if k == "tpl":
            return any(self.is_user(fn, p, depth + 1) for p in e.get("parts") or [] if isinstance(p, dict))
        if k == "member":
            local = re.match(r"(?:res|response|reply)\.locals\.(\w+)", render(e))
            if local:
                return bool(_IDENTITY.match(local.group(1)))
        if k in ("member", "name"):
            # a name given more than one value is judged by all of them, not by the first that reads the request
            many = k == "name" and (found := self.code.lookup(fn, e.get("id"))) and found[0] == "var" \
                and len(found[2]) > 1
            path = None if many else self.request_path(fn, e)
            if path is not None:
                if path[:1] in (("request",), ("req",)):
                    path = path[1:]
                if path[:1] == ("var",):  # Hono `c.var.jwtPayload`
                    path = path[1:]
                return bool(path) and path[0] not in _CLIENT_PARTS and bool(_IDENTITY.match(str(path[0])))
        if k == "member":
            return self.is_user(fn, e.get("obj"), depth + 1)
        if k in ("call", "new"):
            callee = e.get("callee") or {}
            name = _method(e)
            args = e.get("args") or []
            if _SESSION_CALL.match(name) and (name in _VERIFIES
                                              or not any(self.client_read(fn, a) for a in args)):
                return True
            holder = callee.get("obj")
            if any(self._answers_user(t, depth) for t in self.code.called(fn, e)):
                return True
            if name == "get" and args and self.request_path(fn, holder) is not None \
                    and _IDENTITY.match(str(args[0].get("v", ""))):
                return self.client_read(fn, e) is None
            if holder and self.is_user(fn, holder, depth + 1):
                return True
            # `new ObjectId(req.user.id)`, `Number(session.user.id)`, `User.findById(req.user.id)`
            return bool(args) and self.is_user(fn, args[0], depth + 1)
        if k != "name":
            return False
        return self.once("user", fn, e.get("id"), False, lambda: self._named_user(fn, e, depth))

    def _answers_user(self, fn, depth) -> bool:
        """Does the function give back who is signed in, whatever it is called?"""
        def answer():
            given = [d["e"] for d in _walk(fn.body) if d.get("k") == "return" and d.get("e")
                     and d["e"].get("k") not in ("str", "num", "null", "bool")]
            return bool(given) and all(self.is_user(fn, g, depth + 1) for g in given)
        return self.once("answers", fn, "", False, answer)

    def _named_user(self, fn, e, depth) -> bool:
        found = self.code.lookup(fn, e.get("id"))
        if found is None:
            return False
        kind, owner, got = found
        if kind == "var":
            # every value it is given must be the user: `if (req.body.userId) userId = req.body.userId`
            given = [v for v, _ in got if v and v.get("k") not in ("str", "num", "null")]
            return bool(given) and all(self.is_user(owner, v, depth + 1) for v in given)
        index, path = got
        param = owner.params[index]
        if any(_USER_DECORATOR.search(render(d.get("callee") or {})) for d in param.decorators):
            return True
        given = self.arguments(owner, index)
        if given:
            return any(self.is_user(caller, arg, depth + 1) for caller, arg in given)
        names = [x for x in path if x is not None]
        if names and _IDENTITY.match(str(names[0])) and names[0] not in _CLIENT_PARTS:
            return True
        return owner.id != self.handler.id and bool(_USER_PARAM.match(e.get("id")))


# -- reading a call ---------------------------------------------------------------

def _value_of(code: Code, fn, e, depth=0):
    """(function, expr): `e`, followed through a name that is declared once."""
    while isinstance(e, dict) and e.get("k") == "await":
        e = e.get("e")
    if depth < 5 and isinstance(e, dict) and e.get("k") == "name":
        found = code.lookup(fn, e.get("id"))
        if found and found[0] == "var" and found[2][0][1] == () and found[2][0][0] is not None:
            return _value_of(code, found[1], found[2][0][0], depth + 1)
    return fn, e


def _props(code: Code, fn, e) -> Optional[list]:
    """[(key, value, function)] of an object written here, a name and what is later added to it followed."""
    out = []
    if isinstance(e, dict) and e.get("k") == "name":
        found = code.lookup(fn, e.get("id"))
        if found:
            owner = found[1]
            if found[0] == "var":
                for value, _ in found[2][1:]:
                    if (value or {}).get("k") == "obj":
                        out += [(p.get("key"), p.get("value"), owner) for p in value.get("props") or []]
            out += [(k, v, owner) for k, v in code.fields(owner, e.get("id"))]
    fn, e = _value_of(code, fn, e)
    if not isinstance(e, dict) or e.get("k") != "obj":
        return None
    return [(p.get("key"), p.get("value"), fn) for p in e.get("props") or []] + out


def _prop(code: Code, fn, e, key: str):
    for k, value, f in _props(code, fn, e) or ():
        if k == key:
            return f, value
    return None


class Access(NamedTuple):
    op: str  # read | write | delete | create
    keys: list  # [(column name or "", value expr, function)] that pick the record
    data: list  # [(value expr, function)] that is written
    alternative: bool = False  # the key sits under an OR
    table: str = ""  # the table named in SQL text


_OR = {"OR", "$or", "or", "NOT", "$not", "$nor"}


def _filter_keys(code, fn, e, column="", depth=0) -> tuple:
    """[(column, value, function)] of a filter, and whether part of it is an alternative."""
    got = _props(code, fn, e)
    many = None
    if got is None:
        f, v = _value_of(code, fn, e)
        if isinstance(v, dict) and v.get("k") == "call" and _method(v) in ("eq", "and", "or", "inArray"):
            args = v.get("args") or []
            if _method(v) in ("eq", "inArray") and len(args) == 2:
                return [((args[0] or {}).get("prop") or "", args[1], f)], False
            many, alternative = args, _method(v) == "or"
        elif isinstance(v, dict) and v.get("k") == "arr":
            many, alternative = v.get("items") or [], False
        else:
            return ([(column, e, fn)] if e else []), False
        out = []
        for a in many if depth < 4 else ():
            more, other = _filter_keys(code, f, a, column, depth + 1)
            out, alternative = out + more, alternative or other
        return out, alternative
    out, alternative = [], False
    for key, value, f in got:
        operator = key is None or key.startswith("$") or key in ("equals", "in")
        if depth < 4 and (_value_of(code, f, value)[1] or {}).get("k") in ("obj", "arr"):
            more, other = _filter_keys(code, f, value, column if operator else key, depth + 1)
            out, alternative = out + more, alternative or other or key in _OR
        else:
            out.append((column if operator else key, value, f))
    return out, alternative


def _sql_access(code, fn, call) -> Optional[Access]:
    args = call.get("args") or []
    if not args:
        return None
    f, first = _value_of(code, fn, args[0])
    values = args[1] if len(args) > 1 else None
    if (first or {}).get("k") == "obj":
        found = _prop(code, f, first, "values")
        values = found[1] if found else values
        found = _prop(code, f, first, "text") or _prop(code, f, first, "sql")
        first = _value_of(code, *found)[1] if found else None
    if not isinstance(first, dict) or first.get("k") not in ("str", "tpl"):
        return None
    sql = first.get("v") if first.get("k") == "str" else " ".join(
        p for p in first.get("parts") or [] if isinstance(p, str))
    words = (sql or "").split(None, 1)
    op = {"select": "read", "update": "write", "delete": "delete", "insert": "create"}.get(
        words[0].lower() if words else "")
    where = re.search(r"(?i)\bwhere\b", sql or "")
    if op is None or values is None or op == "create" or not where:
        return None
    clause = sql[where.end():]
    f, v = _value_of(code, fn, values)
    items = v.get("items") if (v or {}).get("k") == "arr" else None
    keys = []
    for m in re.finditer(r"(?i)\b([a-z_]\w*)[\"`]?\s*(?:=|\bin\b)\s*\(?\s*(\$\d+|\?)", clause):
        mark = m.group(2)
        # a value written by `SET` picks no record: only the placeholders after `WHERE` are keys
        at = int(mark[1:]) - 1 if mark[0] == "$" else sql[:where.end() + m.start(2)].count("?")
        if items is None:
            keys.append((m.group(1), values, f))
        elif at < len(items):
            keys.append((m.group(1), items[at], f))
    ids = [k for k in keys if _ID_KEY.search(k[0])]
    if items is None:
        keys = (ids or keys or [("", values, f)])[:1]
    table = re.search(r"(?i)\b(?:from|update)\s+[\"`]?([\w.]+)", sql)
    return Access(op, keys, [], bool(re.search(r"(?i)\bor\b", clause)), table.group(1) if table else "")


def _through_wrapper(code, where, fn, call) -> list:
    """[(function, call, Access)] of SQL whose text is a parameter: `query: (text, params) => ..`."""
    args = call.get("args") or []
    first = args[0] if args else None
    found = first and first.get("k") == "name" and code.lookup(fn, first.get("id"))
    if not found or found[0] != "param" or found[2][1]:
        return []
    owner, index = found[1], found[2][0]
    second = None
    if len(args) > 1 and args[1].get("k") == "name":
        other = code.lookup(fn, args[1].get("id"))
        if other and other[0] == "param" and other[1].id == owner.id:
            second = other[2][0]
    out = []
    for caller, at in where.callers.get(owner.id, ()):
        given = at.get("args") or []
        if index < len(given):
            values = [given[second]] if second is not None and second < len(given) else args[1:]
            access = _sql_access(code, caller, {"args": [given[index], *values]})
            if access:
                out.append((caller, at, access))
    return out


def _chain_of(code, fn, call) -> list:
    """The calls of the longest chain (`knex('t').where(..).del()`) that holds `call`."""
    best = [call]
    for c in iter_calls(fn):
        links = _links(c)
        if len(links) > len(best) and any(x is call for x in links):
            best = links
    return best


def _on_a_table(links) -> bool:
    """`knex('users')..` or `..where(..).update(data)`: what `update` is given is the data."""
    inner = (links[-1].get("callee") or {}) if links else {}
    return len(links) > 1 and (inner.get("k") == "name" or any(_method(c) in CHAINS | {"orWhere"} for c in links))


def _access(code: Code, fn, call: dict) -> Optional[Access]:
    """What the data-layer call does; None when it is none."""
    name, args = _method(call), call.get("args") or []
    callee = call.get("callee") or {}
    if call.get("k") == "new":
        return Access("create", [], [(args[0], fn)]) if args else None
    if name == "assign" and (callee.get("obj") or {}).get("id") == "Object":
        if len(args) < 2 or not _is_record(code, fn, args[0]):
            return None
        return Access("write", [], [(a, fn) for a in args[1:]])
    if name in RAW:
        return _sql_access(code, fn, call)
    if name in CHAINS or name in ("update", "insert") and _on_a_table(_chain_of(code, fn, call)):
        links = _chain_of(code, fn, call)
        names = {_method(c) for c in links}
        keys, data, alternative = [], [], bool(names & {"orWhere", "orWhereIn"})
        for c in links:
            given = c.get("args") or []
            if _method(c) in CHAINS | {"orWhere"}:
                if len(given) >= 2 and given[0].get("k") == "str":
                    keys.append((given[0]["v"].rpartition(".")[2], given[-1], fn))
                elif given:
                    more, other = _filter_keys(code, fn, given[0])
                    keys, alternative = keys + more, alternative or other
            elif _method(c) in ("update", "set", "insert") and given:
                data.append((given[0], fn))
        op = "delete" if names & {"del", "delete"} else "write" if names & {"update", "set", "increment"} \
            else "create" if "insert" in names else "read"
        return Access(op, keys, data, alternative)
    if name in SETS:
        if not args:
            return None
        if name == "values":
            return Access("create", [], [(args[0], fn)])
        if name == "set":
            updates = any(_method(c) == "update" for c in _chain_of(code, fn, call))
            if len(args) == 1 and (updates or _is_record(code, fn, callee.get("obj"))):
                return Access("write", [], [(args[0], fn)])
            return None
        if name == "merge" and len(args) > 1 and _is_record(code, fn, args[0]):
            return Access("write", [], [(a, fn) for a in args[1:]])
        return None
    if not args:
        if name in DELETES and _is_record(code, fn, callee.get("obj")):
            return Access("delete", [], [])
        return None
    op = "delete" if name in DELETES else "write" if name in CHANGES else "create" if name in CREATES else "read"
    keys, data, alternative = [], [], False
    first = args[0]
    if name in ("save", "upsert", "preload"):  # with an id in it, the row that has it is written
        given = next((got for key in ("id", "_id") if (got := _prop(code, fn, first, key))), None)
        if given:
            return Access("write", [("id", given[1], given[0])], [(first, fn)])
    if op != "read" and name not in BY_ID and _is_record(code, fn, first):
        return Access(op, [], [(first, fn)] if op == "create" else [])  # the record itself: its load is judged
    where = _prop(code, fn, first, "where")
    if name in BY_ID:
        keys = [("id", first, fn)]
        if name == "findByIdAndUpdate" and len(args) > 1:
            data = [(args[1], fn)]
    elif op == "create":
        found = _prop(code, fn, first, "data")
        data = [(found[1], found[0])] if found else [(first, fn)]
    elif where is not None:
        keys, alternative = _filter_keys(code, *where)
        for key in ("data", "update", "create"):
            found = _prop(code, fn, first, key)
            if found:
                data.append((found[1], found[0]))
    elif name == "update" and len(args) > 1 and _prop(code, fn, args[1], "where"):
        keys, alternative = _filter_keys(code, *_prop(code, fn, args[1], "where"))
        data = [(first, fn)]
    elif name == "update" and _is_record(code, fn, callee.get("obj")):
        data = [(first, fn)]
    else:
        if (_value_of(code, fn, first)[1] or {}).get("k") in ("obj", "arr"):
            keys, alternative = _filter_keys(code, fn, first)
        else:  # a value alone is the id, or a whole filter that was handed in
            keys = [("" if name in ("find", "findAll", "findMany") else "id", first, fn)]
        if op == "write" and len(args) > 1:
            data = [(args[1], fn)]
    return Access(op, keys, data, alternative)


def _is_record(code: Code, fn, e) -> bool:
    """Was `e` loaded or made by a data-layer call?"""
    if isinstance(e, dict) and e.get("k") == "member":  # `req.user.update(..)`, `await req.user.save()`
        return any(_method(c) in ("save", "update") and render((c.get("callee") or {}).get("obj") or {}) == render(e)
                   for c in iter_calls(fn))
    if not isinstance(e, dict) or e.get("k") != "name":
        return False
    found = code.lookup(fn, e.get("id"))
    if not found or found[0] != "var":
        return False
    for value, _ in found[2]:
        links = _links(value)
        if any(c.get("k") == "new" or _method(c) in READS or re.match(r"(find|get|load|fetch|create)", _method(c))
               for c in links):
            return True
    return False


# -- the models -------------------------------------------------------------------

class Model(NamedTuple):
    name: str
    library: str
    fields: frozenset  # the names in its schema
    hidden: frozenset  # fields that are not loaded or not serialised by default
    refs: tuple  # (field, model name) of the relations
    excluded: frozenset  # hidden fields that are left out only as the record is sent (`@Exclude`)


class Change(NamedTuple):
    """What the JSON form of a model leaves out of its record."""
    removed: frozenset = frozenset()
    kept: Optional[frozenset] = None  # only these are left, when it is written out whole
    unread: bool = False

    def plus(self, other: "Change") -> "Change":
        kept = self.kept if other.kept is None else other.kept if self.kept is None else self.kept & other.kept
        return Change(self.removed | other.removed, kept, self.unread or other.unread)


def _key_of(e) -> Optional[str]:
    """The field a member names, None when it is picked at run time."""
    return e.get("prop") or (e.get("computed") or {}).get("v")


def _removes(code: Code, fn) -> Change:
    removed, kept, unread = set(), None, False
    for d in _walk(fn.body):
        target = d.get("e") if d.get("k") == "unary" and d.get("op") == "delete" else \
            d.get("target") if d.get("k") == "assign" else None
        if target and target.get("k") == "member":
            key = _key_of(target)
            unread = unread or key is None
            removed.add(key)
    for d in _walk(fn.body):
        if d.get("k") == "var" and d.get("pattern") and d["pattern"].get("k") == "obj":
            names = list(pattern_names(d["pattern"]))
            if any(p.get("spread") for p in d["pattern"].get("props") or []):
                removed |= {path[0] for _, path, _ in names if path and path[0]}
        if d.get("k") != "return" or not d.get("e"):
            continue
        e = d["e"]
        if e.get("k") == "name":
            continue
        if e.get("k") == "obj" and not any(p.get("spread") for p in e.get("props") or []):
            kept = {x.get("prop") for x in _walk(e) if x.get("k") == "member"}
        elif e.get("k") == "obj":
            removed |= {p.get("key") for p in e.get("props") or [] if not p.get("spread")}
        elif e.get("k") == "call" and _method(e) in ("pick", "omit"):
            given = {t for a in (e.get("args") or [])[1:] for t in _strings_of(code, fn, a)}
            kept, removed = (given, removed) if _method(e) == "pick" else (kept, removed | given)
        elif not (e.get("k") == "call" and _method(e) in ("toObject", "toJSON", "get")):
            unread = True
    return Change(frozenset(removed - {None}), None if kept is None else frozenset(kept), unread)


class Schemas:
    def __init__(self, code: Code):
        self.code = code
        self.by_name: dict = {}  # model name, lower case -> Model
        self.variables: dict = {}  # (file, variable) -> model name
        self.omitted: set = set()  # (model, field) the Prisma client leaves out
        self.transforms: dict = {}  # model name -> what its `toJSON` leaves out
        self._collect()
        self._prisma()

    def add(self, name, library, fields, hidden=(), refs=(), excluded=()):
        old = self.by_name.get(name.lower())
        if old:
            # two models of one name: a field is hidden only if every one that has it hides it
            new, gone = set(fields), set(hidden)
            hidden = (old.hidden & gone) | (old.hidden - new) | (gone - old.fields)
            fields = old.fields | new
            refs = old.refs + tuple(refs)
            excluded = old.excluded | set(excluded)
        self.by_name[name.lower()] = Model(name, library, frozenset(fields), frozenset(hidden), tuple(refs),
                                           frozenset(excluded))

    def transform(self, name, got):
        """Add what one way of changing the JSON form of the model leaves out."""
        old = self.transforms.get(name.lower())
        self.transforms[name.lower()] = got if old is None else old.plus(got)

    def get(self, name) -> Optional[Model]:
        return self.by_name.get((name or "").lower())

    def _collect(self):
        code = self.code
        schema_vars: dict = {}  # (rel, variable) -> (fields, hidden, refs, transformed)
        models = []
        for rel, f in code.model.ir.items():
            for fn in f.functions:
                for d in _walk(fn.body):
                    if d.get("k") == "var" and d.get("name"):
                        self._variable(rel, fn, d, schema_vars)
                    if d.get("k") == "call":
                        args = d.get("args") or []
                        made = _method(d)
                        if made == "model" and len(args) > 1 and args[0].get("k") == "str":
                            models.append((rel, fn, args[0]["v"], args[1]))
                        elif made in ("define", "init") and len(args) > 1:
                            self._sequelize(fn, d, made, args)
            for c in f.classes:
                self._class(rel, c)
        for rel, fn, name, schema in models:
            got = None
            if schema.get("k") == "new":
                got = self._mongoose(fn, schema.get("args") or [])
            elif schema.get("k") == "name":
                found = resolve_value(code.model, rel, schema, fn, deep=True)
                if found and found[0].get("k") == "new":
                    got = self._mongoose(found[2], found[0].get("args") or [])
                elif found and _method(found[0]) == "createForClass":
                    self.variables.setdefault((rel, name), render((found[0].get("args") or [{}])[0]))
                got = got or schema_vars.get((rel, schema.get("id")))
            if got:
                self.add(name, "mongoose", got[0], got[1], got[2])
                self.transform(name, got[3].plus(self._changed(rel, schema.get("id"))))

    def _variable(self, rel, fn, d, schema_vars):
        inner = d.get("init") or {}
        if inner.get("k") == "bin":  # `models.User || model('User', schema)`
            inner = inner.get("r") or {}
        if inner.get("k") not in ("new", "call"):
            return
        made = _method(inner)
        args = inner.get("args") or []
        if made == "Schema" and args:
            schema_vars[(rel, d["name"])] = self._mongoose(fn, args)
        elif made == "createForClass" and args:
            self.variables[(rel, d["name"])] = render(args[0])
        elif made in ("model", "define") and args and args[0].get("k") == "str" and (made == "define" or len(args) > 1):
            self.variables[(rel, d["name"])] = args[0]["v"]
        elif made in ("pgTable", "mysqlTable", "sqliteTable") and len(args) > 1:
            self.variables[(rel, d["name"])] = d["name"]
            self.add(d["name"], "drizzle", [p.get("key") for p in args[1].get("props") or [] if p.get("key")])

    def _sequelize(self, fn, call, made, args):
        holder = (call.get("callee") or {}).get("obj") or {}
        name = args[0].get("v") if made == "define" else holder.get("id")
        attrs = args[1] if made == "define" else args[0]
        options = (args[2] if len(args) > 2 else None) if made == "define" else args[1]
        keys = [p.get("key") for p in (attrs or {}).get("props") or [] if p.get("key")]
        if not name or not keys:
            return
        hidden = set()
        for x in _walk(options or {}):
            if x.get("k") == "obj":
                for p in x.get("props") or []:
                    if p.get("key") == "exclude":
                        hidden |= set(_strings_of(self.code, fn, p.get("value")))
        self.add(name, "sequelize", keys, hidden)

    def _mongoose(self, fn, args) -> tuple:
        fields, hidden, refs = [], [], []
        for key, value, f in (_props(self.code, fn, args[0]) or ()) if args else ():
            if not key:
                continue
            fields.append(key)
            inner = value
            if (inner or {}).get("k") == "arr" and inner.get("items"):
                inner = inner["items"][0]
            for k, v, _ in _props(self.code, f, inner) or ():
                if k == "select" and (v or {}).get("v") is False:
                    hidden.append(key)
                if k == "ref" and (v or {}).get("k") == "str":
                    refs.append((key, v["v"]))
        options = args[1] if len(args) > 1 else {}
        given = _prop(self.code, fn, options, "toJSON")
        return tuple(fields), tuple(hidden), tuple(refs), self._json_option(*given) if given else Change()

    def _json_option(self, fn, value) -> "Change":
        """`toJSON: { transform, virtuals }`: only the transform can take a field away."""
        fn, value = _value_of(self.code, fn, value)
        if (value or {}).get("k") != "obj":
            return Change(unread=True)
        given = _prop(self.code, fn, value, "transform")
        return self._function_change(*given) if given else Change()

    def _function_change(self, fn, value) -> "Change":
        """What a `transform` or `toJSON` function leaves out."""
        found = None
        if (value or {}).get("k") == "func":
            found = self.code.function(value.get("ref"))
        elif value:
            got = resolve_function(self.code.model, self.code.rel(fn), value, fn)
            found = got and got[1]
        return _removes(self.code, found) if found else Change(unread=True)

    def _changed(self, rel, variable) -> "Change":
        """`schema.methods.toJSON = ..`, `schema.set('toJSON', ..)`, `schema.plugin(..)`."""
        out = Change()
        if not variable:
            return out
        for fn in self.code.model.ir[rel].functions:
            for d in _walk(fn.body):
                if d.get("k") == "assign":
                    target = render(d.get("target") or {})
                    if target in (f"{variable}.methods.toJSON", f"{variable}.options.toJSON"):
                        out = out.plus(self._function_change(fn, d.get("value")) if ".methods." in target
                                       else self._json_option(fn, d.get("value")))
                if d.get("k") != "call" or render((d.get("callee") or {}).get("obj") or {}) != variable:
                    continue
                args = d.get("args") or []
                if _method(d) == "plugin":
                    out = out.plus(Change(unread=True))  # it is not taken to hide anything
                elif len(args) > 1 and args[0].get("v") == "toJSON":
                    if _method(d) == "set":
                        out = out.plus(self._json_option(fn, args[1]))
                    elif _method(d) == "method":
                        out = out.plus(self._function_change(fn, args[1]))
        return out

    def _class(self, rel, c):
        names = {render(d.get("callee") or {}) for d in c.decorators}
        kind = "typeorm" if "Entity" in names else "mongoose" if "Schema" in names else \
            "sequelize" if "Table" in names or (c.extends or {}).get("id") == "Model" else None
        if kind is None or not c.name:
            return
        fields, hidden, refs, excluded = [], [], [], []
        excluding = "ClassSerializerInterceptor" in self.code.text()
        for f in c.fields:
            fields.append(f.get("name"))
            for d in f.get("decorators") or []:
                label = render(d.get("callee") or {})
                for arg in d.get("args") or []:
                    for p in arg.get("props") or [] if arg.get("k") == "obj" else []:
                        if p.get("key") == "select" and (p.get("value") or {}).get("v") is False:
                            hidden.append(f.get("name"))
                if label == "Exclude" and excluding:
                    hidden.append(f.get("name"))
                    excluded.append(f.get("name"))
                if label in ("ManyToOne", "OneToOne", "OneToMany", "ManyToMany", "BelongsTo"):
                    target = re.search(r'"id": "([A-Z]\w*)"', json.dumps([self._body(rel, a) for a in d["args"]]))
                    if target:
                        refs.append((f.get("name"), target.group(1)))
        if not fields:
            return
        self.add(c.name, kind, fields, hidden, refs, excluded)
        for m in c.methods:
            if self.code.function(m) and self.code.function(m).name == "toJSON":
                self.transform(c.name, _removes(self.code, self.code.function(m)))

    def _body(self, rel, e):
        """What an arrow such as `() => User` returns."""
        if (e or {}).get("k") == "func":
            fn = self.code.function(e.get("ref"))
            return [s.get("e") for s in fn.body] if fn else e
        return e

    def _prisma(self):
        root = self.code.model.root
        texts = [p.read_text(encoding="utf-8", errors="replace") for p in iter_files(root, (".prisma",))
                 if not p.is_symlink() and p.stat().st_size < 2_000_000]
        bodies = [m for t in texts for m in re.finditer(r"(?m)^\s*model\s+(\w+)\s*\{([^}]*)\}", t)]
        names = {m.group(1) for m in bodies}
        for m in bodies:
            fields, refs = [], []
            for line in m.group(2).splitlines():
                got = re.match(r"\s*(\w+)\s+(\w+)", line)
                if got:
                    if got.group(2) in names:
                        refs.append((got.group(1), got.group(2)))
                    else:
                        fields.append(got.group(1))
            self.add(m.group(1), "prisma", fields, (), refs)
        if bodies and "PrismaClient" in self.code.text():
            for found in re.finditer(r"\bomit\s*:\s*\{\s*(\w+)\s*:\s*\{([^}]*)\}", self.code.text()):
                for field in re.findall(r"(\w+)\s*:\s*true", found.group(2)):
                    self.omitted.add((found.group(1).lower(), field))

    def of(self, fn, receiver) -> tuple:
        """(model name, whether the receiver is traced to a data layer) of what a data call is on."""
        code = self.code
        if not isinstance(receiver, dict):
            return None, False
        rel = code.rel(fn)
        k = receiver.get("k")
        if k == "member":
            holder = receiver.get("obj") or {}
            prop = receiver.get("prop") or ""
            if holder.get("k") == "name" and holder.get("id") == "this":
                cls = code.program.class_of(fn.id)
                return (cls and self._injected(cls, prop)) or (None, False)
            v = _value_of(code, fn, holder)[1]
            if (v or {}).get("k") == "new" and _method(v) == "PrismaClient" or render(holder).split(".")[-1] == "prisma":
                return prop, True
            if holder.get("k") == "member" and holder.get("prop") == "query" and self.get(prop):
                return prop, True  # drizzle `db.query.users.findMany()`
            return None, False
        if k == "call":
            args = receiver.get("args") or []
            if _method(receiver) in ("getRepository", "getMongoRepository", "collection") and args:
                return (args[0].get("v") or render(args[0])), True
            return None, False
        if k != "name":
            return None, False
        name = receiver.get("id")
        found = resolve_value(code.model, rel, receiver, fn, deep=True)
        if found:
            e = found[0]
            if e.get("k") == "bin":
                e = e.get("r") or {}
            args = e.get("args") or []
            if _method(e) in ("model", "define") and args and args[0].get("k") == "str":
                return args[0]["v"], True
            if _method(e) in ("getRepository", "getMongoRepository", "collection") and args:
                return (args[0].get("v") or render(args[0])), True
        key = code.program.class_named(rel, name)
        if key:
            cls = code.program.classes[key]
            decorated = {render(d.get("callee") or {}) for d in cls.decorators}
            if decorated & {"Entity", "Table"} or (cls.extends or {}).get("id") in ("Model", "BaseEntity"):
                return cls.name, True
        for imp in code.model.ir[rel].imports:
            for n in imp.names:
                if n.get("local") == name and (imp.resolved, name) in self.variables:
                    return self.variables[(imp.resolved, name)], True
        if (rel, name) in self.variables:
            return self.variables[(rel, name)], True
        got = code.lookup(fn, name)
        if got and got[0] == "var":
            value = got[2][0][0] or {}
            if _method(value) in ("getRepository", "getMongoRepository", "collection") and value.get("args"):
                return (value["args"][0].get("v") or render(value["args"][0])), True
        return None, False

    def _injected(self, cls, prop):
        """`@InjectModel(User.name) m: Model<User>`, `@InjectRepository(User) r: Repository<User>`."""
        code = self.code
        for m in code.program.constructors(cls):
            for p in code.function(m).params:
                if p.name != prop:
                    continue
                for d in p.decorators:
                    if render(d.get("callee") or {}) in ("InjectModel", "InjectRepository") and d.get("args"):
                        arg = d["args"][0]
                        name = arg.get("v") if arg.get("k") == "str" else render(arg).replace(".name", "")
                        return name, True
                typed = re.match(r"(?:Repository|Model)<(\w+)", p.type or "")
                if typed:
                    return re.sub(r"Document$", "", typed.group(1)), True
        return None


def _strings_of(code, fn, e) -> list:
    fn, e = _value_of(code, fn, e)
    if (e or {}).get("k") == "str":
        return e.get("v", "").split()
    if (e or {}).get("k") == "arr":
        return [s for i in e.get("items") or [] for s in _strings_of(code, fn, i)]
    return []


# -- the route --------------------------------------------------------------------

def _state(route) -> str:
    return (route.meta.get("auth") or {}).get("state", "unknown")


def _name(route) -> str:
    return f"{'/'.join(route.methods)} {route.path}"


_REGISTERS = ("get", "post", "put", "patch", "delete", "del", "all", "route", "use", "on", "addHook")
# what the login engine says of a middleware that does not run before the route
_NOT_IN_FRONT = re.compile(r"does not cover|registered after|runs too late")
_PLACE = re.compile(r"([^\s()'\"]+\.[cm]?[jt]sx?):(\d+)\)?(?:: (.*?) is )?")
_ADMIN_WORDS = re.compile(r"(?i)admin|role|permission|superuser|staff|rbac|polic|abilit")


def _in_front(code: Code, route, fid) -> tuple:
    """(functions, names) of the middleware that the login engine found in front of the route, on the
    app, a router or a mount."""
    model = code.model
    fns, names = [], []
    for reason in (route.meta.get("auth") or {}).get("reasons") or ():
        found = _PLACE.search(reason)
        if not found or _NOT_IN_FRONT.search(reason):
            continue
        rel, line = found.group(1), int(found.group(2))
        if rel not in model.ir:
            continue
        if found.group(3) and _ADMIN_WORDS.search(found.group(3)):
            names.append(found.group(3))
        fns += [f for f in model.ir[rel].functions if f.line == line and f.id not in (fid, model.ir[rel].top)]
        for fn, call in code.calls_by_line.get((rel, line), ()):
            if _method(call) in _REGISTERS:
                fns += [f for f in _given(model, rel, fn, call.get("args") or []) if f.id != fid]
    return fns, names


def _given(model, rel, fn, args) -> list:
    """The functions among the arguments of a registration, in a list or in options."""
    out = []
    for a in args:
        if a.get("k") == "arr":
            out += _given(model, rel, fn, a.get("items") or [])
        elif a.get("k") == "obj":
            out += _given(model, rel, fn, [p.get("value") or {} for p in a.get("props") or []])
        elif a.get("k") in ("func", "name", "member", "call"):
            found = resolve_handler(model, rel, a, fn)
            out += [found.fn] if found else []
    return out


def _unread(code: Code, rel, item) -> bool:
    """Is this middleware code of the project that could not be read? A package's is not."""
    if item.get("k") not in ("name", "member", "call"):
        return False
    root = re.split(r"[.(]", render(item.get("callee") or item))[0]
    return not any(n.get("local") == root and not i.spec.startswith((".", "/", "@/", "~"))
                   for i in code.model.ir[rel].imports for n in i.names)


class Entry:
    """A route with the code it runs."""

    def __init__(self, code: Code, route):
        self.route = route
        self.unread = None  # a middleware on the route whose code could not be read
        model = code.model
        self.guard_texts = [*(route.auth_decorators or [])]
        fid = route.meta.get("handler_fid")
        self.handler = code.function(fid) if fid else None
        roots = [self.handler] if self.handler else []
        extra = []
        rel = route.source_file
        if rel in model.ir:
            for fn, call in code.calls_by_line.get((rel, route.line), ()):
                if _method(call) not in ("get", "post", "put", "patch", "delete", "all", "route", "use"):
                    continue
                for a in (call.get("args") or [])[1:]:
                    for item in (a.get("items") or []) if a.get("k") == "arr" else [a]:
                        found = resolve_handler(model, rel, item, fn)
                        if not found or found.fn.id != fid:
                            self.guard_texts.append(render(item.get("callee") or item))
                            self.guard_texts += [x.get("v", "") for x in item.get("args") or [] if x.get("k") == "str"]
                        if found and found.fn.id != fid:
                            extra.append(found.fn)
                        elif not found and item is not (call.get("args") or [])[-1] and _unread(code, rel, item):
                            self.unread = self.unread or render(item.get("callee") or item)
                    if a.get("k") == "obj":
                        self.guard_texts += [x.get("id", "") for x in _walk(a) if x.get("k") == "name"]
                        extra += [f for f in _given(model, rel, fn, [a]) if f.id != fid]
        if self.handler:
            hrel = code.rel(self.handler)
            cls = code.program.class_of(self.handler.id)
            decorators = list(self.handler.decorators) + (code.program.classes[cls].decorators if cls else [])
            for d in decorators:
                label = render(d.get("callee") or {})
                if label != "UseGuards":
                    self.guard_texts.append(label)
                for a in d.get("args") or []:
                    if label not in ("UseGuards", "Roles", "Auth", "Permissions", "CheckPolicies"):
                        continue
                    guard = render((a.get("callee") if a.get("k") in ("new", "call") else a) or {})
                    self.guard_texts.append(a.get("v", "") if a.get("k") == "str" else guard)
                    key = code.program.class_named(hrel, guard)
                    if key:
                        extra += [code.function(m) for m in code.program.methods(key, "canActivate")]
        front, names = _in_front(code, route, fid)
        extra += front
        self.guard_texts += names
        self.guard_fns = {fn.id for fn in code.reach(extra)} if extra else set()
        self.fns = code.reach(roots + extra)

    def role_guard(self) -> Optional[str]:
        return next((t for t in self.guard_texts if _GUARD_WORDS.search(t or "")), None)


# -- ownership --------------------------------------------------------------------

_COMPARE = {"==", "===", "!=", "!=="}


def _leaves(body) -> bool:
    """Does this block end the request or refuse it?"""
    for s in _walk(body or []):
        k = s.get("k")
        if k in ("return", "throw"):
            return True
        if k == "call":
            name = _method(s)
            if name in ("sendStatus", "status", "abort", "redirect", "notFound", "forbidden", "unauthorized",
                        "throw") or name == "next" and s.get("args"):
                return True
    return False


def _minus_one(e) -> bool:
    return (e or {}).get("k") == "unary" and e.get("op") == "-"


def _is_index(e) -> bool:
    return (e or {}).get("k") == "call" and _method(e) == "indexOf"


_FINDS = ("equals", "includes", "has", "some", "isEqual", "indexOf")


def _comparisons(e, negated=False) -> list:
    """(left, right, matches) of each comparison in a condition: `matches` when the condition holds as
    the two are the same, not as they differ."""
    out = []
    if isinstance(e, list):
        return [x for i in e for x in _comparisons(i, negated)]
    if not isinstance(e, dict):
        return out
    k, op = e.get("k"), e.get("op")
    if k == "unary" and op == "!":
        return _comparisons(e.get("e"), not negated)
    if k == "bin" and op in _COMPARE | {"<", ">", "<=", ">="}:
        left, right = e.get("l"), e.get("r")
        for found, other in ((left, right), (right, left)):
            if _is_index(found) and ((other or {}).get("k") == "num" or _minus_one(other)):
                matches = op in ("!=", "!==", ">", ">=") if _minus_one(other) else op in (">", ">=", "!=", "!==")
                args = found.get("args") or []
                holder = (found.get("callee") or {}).get("obj") or {}
                return [(holder, args[0], matches != negated)] if args else []
        if op in _COMPARE:
            matches = op in ("==", "===")
            for value, other in ((left, right), (right, left)):
                if (other or {}).get("k") == "bool":  # `a.equals(b) === false`
                    return _comparisons(value, negated != (matches != bool(other.get("v"))))
            out.append((left, right, matches != negated))
    elif k == "call" and _method(e) in _FINDS:
        holder = (e.get("callee") or {}).get("obj") or {}
        args = e.get("args") or []
        if args:
            out.append((holder, e if args[0].get("k") == "func" else args[0], not negated))
    for value in e.values():
        if isinstance(value, (dict, list)):
            out += _comparisons(value, negated)
    return out


def _uses(e, call, names, negated=False) -> list:
    """Each way the condition reads what the call answered: True when it holds as there is an answer."""
    if isinstance(e, list):
        return [x for i in e for x in _uses(i, call, names, negated)]
    if not isinstance(e, dict):
        return []
    k, op = e.get("k"), e.get("op")
    if e is call or k == "name" and e.get("id") in names:
        return [not negated]
    if k == "unary" and op == "!":
        return _uses(e.get("e"), call, names, not negated)
    if k == "bin" and op in _COMPARE:
        for value, other in ((e.get("l"), e.get("r")), (e.get("r"), e.get("l"))):
            kind = (other or {}).get("k")
            if kind in ("null", "bool") or kind == "num" and other.get("v") == 0 or (other or {}).get("id") == "undefined":
                empty = not (kind == "bool" and other.get("v"))
                return _uses(value, call, names, negated != (empty == (op in ("==", "==="))))
    return [x for v in e.values() if isinstance(v, (dict, list)) for x in _uses(v, call, names, negated)]


def _exits(body) -> Optional[str]:
    """"throw" or "return" when the block goes no further. Sending a response alone does not stop it."""
    for s in _walk(body or []):
        k = s.get("k")
        if k == "throw":
            return "throw"
        if k == "call":
            name, callee = _method(s), s.get("callee") or {}
            if name in ("throw", "abort") or name == "next" and s.get("args") \
                    or callee.get("k") == "name" and name in ("redirect", "notFound", "forbidden", "unauthorized"):
                return "throw"
    return "return" if any(s.get("k") == "return" for s in _walk(body or [])) else None


_ANY_LINE = 10 ** 9


class Way:
    """What stands between a route and one write: which conditions decide whether it is reached."""

    def __init__(self, where: Where, entry, at, limit: int):
        self.where, self.entry = where, entry
        self.lines = {at.id: {limit}}  # function -> the lines of the write, or of the calls that reach it
        front = [at]
        while front:
            fn = front.pop()
            for caller, call in where.callers.get(fn.id, ()):
                if caller.id not in self.lines:
                    self.lines[caller.id] = set()
                    front.append(caller)
                if caller.id != at.id:
                    # a record that is only read may be refused after it was loaded, at any place
                    self.lines[caller.id].add(limit if limit == _ANY_LINE else call.get("line", 0))

    def in_front(self, fn) -> bool:
        return fn.id in self.entry.guard_fns

    def before(self, fn, line: int, depth=0) -> bool:
        """Does this place in `fn` run before the write?"""
        if self.in_front(fn):
            return True
        if fn.id in self.lines:
            return line <= max(self.lines[fn.id], default=10 ** 9)
        callers = self.where.callers.get(fn.id, ())
        if not callers:
            return True
        return depth < 4 and any(self.before(c, call.get("line", 0), depth + 1) for c, call in callers)

    def _has(self, body, fn) -> bool:
        calls = [d for d in _walk(body or []) if d.get("k") == "call"]
        if any(d.get("line") in self.lines.get(fn.id, ()) for d in calls):
            return True
        return self.in_front(fn) and any(_method(d) == "next" and not d.get("args") for d in calls)

    def needs(self, fn, s) -> Optional[bool]:
        """What the test of `s` must be for the write to be reached: True or False, None when the write
        is reached either way or that cannot be told."""
        then, other = s.get("then"), s.get("else")
        inside, outside = self._has(then, fn), self._has(other, fn)
        if inside != outside:
            return inside
        if s.get("k") != "if" or inside:
            return None
        left, right = bool(_exits(then)), bool(_exits(other))
        return right if left != right else None

    def holds(self, fn, s, matches: bool) -> bool:
        """Is the write reached only by one the test `matches`?"""
        return self.needs(fn, s) == matches

    def controls(self, fn, call, matches=True, depth=0) -> bool:
        """Is what `call` answers in `fn` tested before the write, so that no answer stops it?"""
        if depth > 3:
            return False
        names = set(_names_of(fn, call))
        if re.search(r"(OrFail|OrThrow)$", _method(call)) or any(
                _method(c) == "orFail" for c in _chain_of(self.where.code, fn, call)):
            return self.before(fn, call.get("line", 0))
        for s in _walk(fn.body):
            k = s.get("k")
            if k in ("if", "cond"):
                test = s.get("cond") if k == "if" else s.get("test")
                if self.before(fn, s.get("line", call.get("line", 0))) and any(
                        self.needs(fn, s) == (read == matches) for read in _uses(test, call, names)):
                    return True
            elif k == "call" and s.get("line") in self.lines.get(fn.id, ()) and s is not call:
                on = ((s.get("callee") or {}).get("obj") or {}).get("id")
                if on in names or names & {a.get("id") for a in s.get("args") or []}:
                    return True  # the write is made to the record that was found
            elif k == "return" and s.get("e") and _uses(s["e"], call, names):
                if self.in_front(fn) or any(self.controls(c, at, matches, depth + 1)
                                            for c, at in self.where.callers.get(fn.id, ())):
                    return True
        return False


class Ties(NamedTuple):
    tied: list  # (function, line) of each check that compares a record or the key with the user
    role: Optional[str]  # an admin or role check
    unread: Optional[str]  # a permission call whose body cannot be read
    user_seen: bool  # anything about the user is looked at
    hidden: Optional[str]  # something on the way that may check, which was not read


def _root_of(e) -> Optional[str]:
    """The name a value is read from: `o.owner.toString()` and `String(o.owner)` are read from `o`."""
    for _ in range(10):
        if not isinstance(e, dict):
            return None
        k = e.get("k")
        if k == "name":
            return e.get("id")
        if k == "member":
            e = e.get("obj")
        elif k == "await":
            e = e.get("e")
        elif k == "call" and (e.get("callee") or {}).get("k") == "member":
            e = e["callee"].get("obj")
        elif k == "call" and e.get("args"):
            e = e["args"][0]
        else:
            return None
    return None


def _about(code: Code, where: Where, fn, other, keys: set) -> bool:
    """Is `other` about the record the request names: the key itself, or a field of a record that was
    not loaded by another id from the request?"""
    read = where.client_read(fn, other)
    if read is not None:
        return read in keys
    root = _root_of(other)
    if root in (None, "undefined", "process", "config"):
        return False
    found = code.lookup(fn, root)
    if not found or found[0] != "var":
        return True
    loaded = {got for value, _ in found[2] for d in _walk(value or {}) if d.get("k") in ("name", "member", "call")
              and (got := where.client_read(found[1], d))}
    return not loaded or bool(loaded & keys)


def _about_any(code, where, fn, e, keys) -> bool:
    """`_about` for a key that may be converted: `+id`, `Number(req.params.id)`."""
    if (e or {}).get("k") == "unary":
        e = e.get("e")
    elif (e or {}).get("k") == "call" and e.get("args") and where.client_read(fn, e) is None:
        e = e["args"][0]
    return _about(code, where, fn, e, keys)


def _decides(way: Way, fn, s, matches: bool) -> bool:
    """Does the comparison in `s` keep the write to the records that are the user's?"""
    if s.get("k") == "return":
        if fn.id in way.entry.guard_fns:
            return matches
        return any(way.controls(c, at, matches) for c, at in way.where.callers.get(fn.id, ()))
    if fn.id in way.lines or way.in_front(fn):
        return way.holds(fn, s, matches) and way.before(fn, s.get("line", 0))
    # a helper: what throws stops the caller too, what only returns must be looked at
    then, other = _exits(s.get("then")), _exits(s.get("else"))
    refuses = then if not matches else other
    if refuses == "throw":
        return way.before(fn, s.get("line", 0))
    return bool(refuses) and any(way.controls(c, at, True) or way.controls(c, at, False)
                                 for c, at in way.where.callers.get(fn.id, ()))


def _ties(code: Code, where: Where, entry: Entry, keys: set, way: Way) -> Ties:
    tied, role, unread, hidden, user_seen = [], None, None, None, False
    # a login check reads the user too; only what the handler runs counts as looking at them
    own = {fn.id for fn in code.reach([where.handler])}
    for fn in where.fns:
        for s in _walk(fn.body):
            k = s.get("k")
            if k in ("name", "member", "call") and not user_seen and fn.id in own and where.is_user(fn, s):
                user_seen = True
            cond = None
            if k == "if":
                cond = s.get("cond")
            elif k == "return" and (way.in_front(fn) or fn.id != where.handler.id and fn.id not in way.lines):
                cond = s.get("e")
            elif k == "cond":
                cond = s.get("test")
            if k == "if" and cond and (_leaves(s.get("then")) or _leaves(s.get("else"))):
                # `if (!req.user.isAdmin) return ..`: a role check, with no comparison in it
                if any(d.get("k") == "member" and _ROLE_FIELD.search(d.get("prop") or "")
                       and where.is_user(fn, d.get("obj")) for d in _walk(cond)):
                    role = role or f"a check of the user at line {s.get('line')}"
            for left, right, matches in _comparisons(cond) if cond else ():
                pairs = [(fn, left, fn, right, matches)]
                for a in (right or {}).get("args") or []:
                    f = code.function(a.get("ref")) if a.get("k") == "func" else None
                    if f:  # `members.some(m => m.id === user.id)`
                        pairs = [(f, x, f, y, matches == inner) for d in _walk(f.body) if d.get("k") == "return"
                                 for x, y, inner in _comparisons(d.get("e"))]
                for lf, x, rf, y, same in pairs:
                    lu, ru = where.is_user(lf, x), where.is_user(rf, y)
                    if lu == ru:
                        continue
                    other, of = (y, rf) if lu else (x, lf)
                    kind = (other or {}).get("k")
                    if kind in ("str", "num", "bool") or kind == "member" and re.match(r"[A-Z]", render(other)):
                        if _ROLE_FIELD.search(render(x if lu else y)):
                            role = role or f"a check of the user at line {s.get('line')}"
                    elif kind in ("name", "member", "call") and _about(code, where, of, other, keys) \
                            and _decides(way, fn, s, same):
                        tied.append((fn, s.get("line", 0)))
        for c in iter_calls(fn):
            name = _method(c)
            args = c.get("args") or []
            label = render(c.get("callee") or {})
            called = code.called(fn, c)
            if not called and args and (_PERMISSION_CALL.search(name) or _PERMISSION_CALL.search(label.split(".")[0])):
                unread = unread or label
            elif not called and args and _GUARD_WORDS.search(name):
                role = role or label
            if not called and (c.get("callee") or {}).get("k") == "name" and name != "next" \
                    and any(where.request_path(fn, a) == () for a in args):
                hidden = hidden or label
            if not called and any(where.is_user(fn, a) for a in args) and any(where.client_read(fn, a) for a in args):
                unread = unread or label
            # a second query that holds both who asks and what is asked for
            if args and (name in READS or name in ("count", "countDocuments", "exists")):
                access = _access(code, fn, c)
                if access and not access.alternative and any(where.is_user(f, v) for _, v, f in access.keys) \
                        and any(not where.is_user(f, v) and (v or {}).get("k") in ("member", "name", "unary", "call")
                                and _about_any(code, where, f, v, keys) for _, v, f in access.keys) \
                        and way.controls(fn, c):
                    tied.append((fn, c.get("line", 0)))
    return Ties(tied, role, unread, user_seen, hidden)


_SCOPING = (
    (r"\$extends\s*\(|prisma\.\$use\s*\(", "the Prisma client is extended"),
    (r"\.pre\(\s*(/\^?\(?(find|count|delete|update|remove)|\[?\s*['\"](find|count|delete|update|remove))",
     "a query hook may change which records are reached"),
    (r"\bmongoose\s*\.\s*plugin\(", "a plugin is added to every schema"),
    (r"@EventSubscriber|EntitySubscriberInterface", "an entity subscriber is registered"),
    (r"\.param\(\s*['\"][\w-]+['\"]\s*,\s*(async\b|function\b|\(|[A-Za-z_$][\w$.]*\s*\))",
     "a `param` callback loads or checks ids"),
    (r"defaultScope|addScope\(|addHook\(\s*['\"]before(Find|Count|Destroy|Update|BulkDestroy|BulkUpdate)",
     "a default scope or a data hook is set"),
    (r"(?i)row level security|set_config\(|\bSET\s+app\.|\bSET\s+(LOCAL|SESSION)\s+\w+\.",
     "row level security may be set up"),
)


def _project_scoping(code: Code, handlers: set) -> Optional[str]:
    """Something set up for the whole app that may tie records to the user without the handler saying so."""
    text = code.text()
    for pattern, why in _SCOPING:
        if re.search(pattern, text):
            return why
    for rel, f in code.model.ir.items():
        for fn in f.functions:
            if fn.id in handlers or len(fn.params) < 2 or fn.params[-1].name != "next":
                continue
            source = code.source_of(fn)
            if re.search(r"\.params\b", source) and re.search(r"\.(user|session|auth)\b", source):
                return f"the middleware at {rel}:{fn.line} reads both the user and the path"
    return None


class Item(NamedTuple):
    severity: str
    op: str
    model: str
    note: str
    key: str
    file: str
    line: int
    route: object
    group: Optional[tuple]  # findings with one group are reported together


def _handed_in(code: Code, fn, value) -> bool:
    """Can the request have put a value here that is not read in sight: a parameter, what a call returns,
    a name set up elsewhere? A field of a loaded record is not the request's."""
    kind = (value or {}).get("k")
    if kind in ("call", "new", "tpl", "bin", "await"):
        return True
    if kind not in ("name", "member"):
        return False
    root = _root_of(value)
    found = root and code.lookup(fn, root)
    if not found:
        return True
    return not _is_record(code, found[1], {"k": "name", "id": root})


def _key_reads(where: Where, access: Access, flow) -> list:
    """The key columns that hold something the client writes: [(column, request read)]."""
    out = []
    source = flow.source[2] if flow.source else ""
    for column, value, fn in access.keys:
        if where.is_user(fn, value):
            continue
        read = where.client_read(fn, value)
        if read is None:
            read = next((got for d in _walk(value or {}) if d.get("k") in ("name", "member", "call")
                         and (got := where.client_read(fn, d))), None)
        if read is None and _handed_in(where.code, fn, value):
            read = source  # handed in through calls the solver followed
        if read is None:
            continue
        leaf = read.split("(")[0].rpartition(".")[2]
        if _ID_KEY.search(column or "") or _ID_KEY.search(leaf):
            out.append((column, read))
    return out


def _names_of(fn, call) -> list:
    """The names that are given what the call answers."""
    out = []
    for d in _walk(fn.body):
        k = d.get("k")
        value = d.get("init") if k == "var" else d.get("value") if k in ("assign", "assignx") else None
        if value and any(x is call for x in _walk(value)):
            if k == "var":
                out += [d["name"]] if d.get("name") else [n.get("id") for n, _, _ in pattern_names(d.get("pattern"))]
            elif (d.get("target") or {}).get("k") == "name":
                out.append(d["target"].get("id"))
    return out


def _written_later(fn, call) -> Optional[tuple]:
    """(write|delete, line) when the loaded record is then saved or removed."""
    loaded = next(iter(_names_of(fn, call)), None)
    if loaded is None:
        return None
    for c in iter_calls(fn):
        name = _method(c)
        on = ((c.get("callee") or {}).get("obj") or {}).get("id") == loaded
        given = loaded in [a.get("id") for a in c.get("args") or []]
        if on and name in ("save", "update", "set") or given and name in ("save", "merge"):
            return "write", c.get("line", 0)
        if on and name in ("remove", "destroy", "deleteOne", "delete", "softRemove") \
                or given and name in ("remove", "softRemove"):
            return "delete", c.get("line", 0)
    return None


def _table_of(call) -> str:
    """The table of a query chain: `knex('orders')`, `db.delete(orders)`, `.from(orders)`."""
    for c in _links(call):
        args = c.get("args") or []
        if args and (_method(c) in ("from", "delete", "update", "insert", "knex", "into", "table")):
            return args[0].get("v") or args[0].get("id") or ""
    return ""


_OWNER_FIELD = re.compile(r"(?i)user|owner|tenant|account|organi[sz]ation|^org|author|creator|created_?by|member|"
                          r"customer|workspace|team|seller|buyer|^uid$")
_PERSON_MODEL = re.compile(r"(?i)^(user|account|profile)s?$")


def _owned(schemas: Schemas, name) -> Optional[bool]:
    """Does the record say who it belongs to? None when its schema was not read."""
    if _PERSON_MODEL.match(name or ""):
        return True
    model = schemas.get(name)
    if not model or not model.fields:
        return None
    names = [*model.fields, *(f for f, _ in model.refs), *(t for _, t in model.refs)]
    return any(_OWNER_FIELD.search(n or "") for n in names)


def _ownership(code, schemas, flow, fn, call, access, routes_of, scoping, via=None) -> list:
    if access.op == "create" or not access.keys:
        return []
    out = []
    receiver = (call.get("callee") or {}).get("obj")
    name, traced = schemas.of(fn, receiver)
    label = name or access.table or _table_of(call) or render(receiver or {}) or "a table"
    for entry, where in routes_of(flow, fn):
        reads = _key_reads(where, access, flow)
        if not reads:
            continue
        # the user's own records, or a filter that names them
        if where.is_user(fn, receiver) or not access.alternative and any(
                where.is_user(f, v) for _, v, f in access.keys):
            continue
        op = access.op
        later = _written_later(fn, call) if op == "read" else None
        if later:
            op = later[0]
        limit = later[1] if later else call.get("line", 0) if op != "read" else _ANY_LINE
        ties = _ties(code, where, entry, {read for _, read in reads}, Way(where, entry, fn, limit))
        if ties.tied:
            continue
        route = entry.route
        state = _state(route)
        notes, group = [], None
        role = entry.role_guard() or ties.role
        if role:
            notes.append(f"An admin or role check appears on the route ({role}); if it lets through only people "
                         "who may use every record, this is as intended")
            group = ("role", route.file)
        if ties.unread:
            notes.append(f"`{ties.unread}` may check permission, but its code could not be read")
        if access.alternative:
            notes.append("The filter has an OR, so the user's value in it may not limit anything")
        if state == "unprotected":
            notes.append("The route has no login (JS-AUTHZ-001), so anyone can send any id")
        elif state != "protected":
            notes.append("Whether the route needs a login could not be resolved (JS-AUTHZ-001)")
        only_id = len(access.keys) == 1 and not access.alternative
        owned = _owned(schemas, name or label)
        cookie = reads[0][1].startswith("req.cookies")
        if cookie:
            notes.append("The id comes from a cookie, which may be a secret only its owner has")
        # the sinks name a method on anything of the package, so a chain of calls is how they are all reached
        doubts = [d for d in flow.doubts if "chain of calls" not in d
                  and not (traced and ("is not traced" in d or "may be more than one function" in d))]
        if not role:
            if ties.user_seen:
                notes.append("The user is read on the way, but nothing was seen to tie the record to them")
            if scoping:
                notes.append(scoping[0].upper() + scoping[1:] + ", which may limit the records")
            if ties.hidden:
                notes.append(f"The request is given to `{ties.hidden}`, whose code could not be read")
            if doubts:
                notes.append("In doubt: " + "; ".join(doubts))
        shared = owned is False and not role
        if shared:
            notes.append(f"The schema of {label} was read and has no field that names a user, owner, tenant or "
                         "account; if these records are shared by everyone who gets here, this is as intended")
        if op == "read" and group is None:
            group = ("read", label.lower(), state == "protected")
        elif shared:
            group = ("shared", flow.file, label.lower())
        bare = (owned is True and only_id and not role and not cookie and not scoping and not ties.unread
                and not ties.hidden)
        severity = "low" if op == "read" else "high" if bare else "medium"
        file, line = via or (flow.file, flow.line)
        out.append(Item(severity, op, label, ". ".join(notes), reads[0][1], file, line, route, group))
    return out


_VERB = {"read": ("loaded", "read"), "write": ("changed", "change"), "delete": ("deleted", "delete")}
_RANK = {"delete": 2, "write": 1, "read": 0}
_HIGH = {"high": 2, "medium": 1, "low": 0}


def _route_key(route) -> tuple:
    return route.file, route.line, route.path, tuple(route.methods)


def _ownership_findings(model, items: list) -> list:
    best: dict = {}  # one for each route: the strongest
    for i in items:
        old = best.get(_route_key(i.route))
        if old is None or (_HIGH[i.severity], _RANK[i.op]) > (_HIGH[old.severity], _RANK[old.op]):
            best[_route_key(i.route)] = i
    groups: dict = {}
    for i in sorted(best.values(), key=lambda x: (x.file, x.line, _name(x.route))):
        groups.setdefault(i.group or ("one", _route_key(i.route)), []).append(i)
    out = []
    for key, found in groups.items():
        i = max(found, key=lambda x: (_HIGH[x.severity], _RANK[x.op]))
        done, verb = _VERB[i.op]
        text = (f"A record of {i.model} is {done} by `{i.key}`. No filter on the signed-in user, and no comparison "
                "with them that stops the request, was found that ties the record to them, in the handler, the "
                f"middleware in front of it or what they call. Check that one user cannot {verb} another's record "
                "by changing the id.")
        if len(found) > 1:
            names = list(dict.fromkeys(f"{_name(x.route)} ({x.file}:{x.line})" for x in found))
            more = f" and {len(names) - _LISTED} more" if len(names) > _LISTED else ""
            text += f" The same on {len(found)} routes: {', '.join(names[:_LISTED])}{more}."
        else:
            text += f" Route: {_name(i.route)}."
        if i.note:
            text += f" {i.note}."
        out.append(js_finding(
            OWNERSHIP_RULE, "low" if key[0] == "role" else i.severity,
            f"No ownership check found for a record {done} by a request id", text, i.file, i.line, model=model,
            route=i.route, api_surface=bool(i.route.meta.get("api_surface")), confidence="REVIEW"))
    return out


# -- mass assignment --------------------------------------------------------------

_WHOLE, _FILTERED = "whole", "filtered"
_OPEN = "the schema lets unknown keys through"
_PICKERS = {"pick", "pickBy", "matchedData", "only"}
_DENIERS = {"omit", "omitBy", "without"}
_KEEPERS = {"assign", "merge", "defaults", "cloneDeep", "clone", "freeze", "structuredClone", "create",
            "fromEntries", "entries"}
_PARSES = {"parse", "parseAsync", "safeParse", "validate", "validateAsync", "validateSync", "cast"}


def _worst(found: list) -> Optional[tuple]:
    kept = [f for f in found if f]
    return next((f for f in kept if f[0] == _WHOLE), kept[0] if kept else None)


def _closed_body(code: Code, route) -> bool:
    """Does the body schema of this route, at its top level, refuse other fields?"""
    for fn, call in code.calls_by_line.get((route.file, route.line), ()):
        for a in call.get("args") or []:
            got = (fn, a)
            for key in ("schema", "body", "additionalProperties"):
                got = _prop(code, got[0], got[1], key)
                if not got:
                    break
            if got and (got[1] or {}).get("v") is False:
                return True
    return False


class Mass:
    def __init__(self, code: Code, where: Where, entry: Entry):
        self.code, self.where, self.entry = code, where, entry
        self.seen: dict = {}  # (function, name) -> kind

    def kind(self, fn, e, depth=0) -> Optional[tuple]:
        """("whole"|"filtered", why) of a value that is written; None when its keys are chosen by the code."""
        code, where = self.code, self.where
        if not isinstance(e, dict) or depth > 8:
            return None
        k = e.get("k")
        if k in ("await", "spread"):
            return self.kind(fn, e.get("e"), depth + 1)
        if k == "name" and (found := code.lookup(fn, e.get("id"))) and found[0] == "var":
            for value, keys in found[2]:  # `const {password, ...rest} = req.body` names what is left out
                if keys and keys[-1] is None and f"...{e.get('id')}" in code.source_of(found[1]):
                    inner = self.kind(found[1], value, depth + 1)
                    return inner and (_FILTERED, "only the named fields are left out")
        path = where.request_path(fn, e)
        if path is not None:
            if path[:1] in (("request",), ("req",)):
                path = path[1:]
            if not path:
                return (_WHOLE, "") if k == "name" and e.get("id") in ("body", "dto") else None
            if path[0] in ("body", "query", "json", "parseBody", "formData"):
                if len(path) == 1:
                    return self._validated(fn, e, path[0])
                # `req.body.user`, `const { user } = req.body`, `const { data } = await req.json()`
                if len(path) == 2 and path[0] in ("body", "json") and self._object_name(path[1]):
                    return _FILTERED, "an object inside the request body is written whole"
            return None
        if k == "member" and e.get("prop") in ("data", "value"):
            f, made = _value_of(code, fn, e.get("obj"))  # `schema.safeParse(req.body).data`
            if (made or {}).get("k") == "call" and _method(made) in _PARSES:
                return self.kind(f, made, depth + 1)
        if k == "obj":
            return _worst([self.kind(fn, p.get("value"), depth + 1) for p in e.get("props") or []
                           if p.get("spread") or str(p.get("key", "")).startswith("$")
                           or p.get("key") in ("data", "values", "attributes")])
        if k == "arr":
            return _worst([self.kind(fn, i, depth + 1) for i in e.get("items") or []])
        if k == "cond":
            return _worst([self.kind(fn, e.get("then"), depth + 1), self.kind(fn, e.get("else"), depth + 1)])
        if k == "bin":
            return _worst([self.kind(fn, e.get("l"), depth + 1), self.kind(fn, e.get("r"), depth + 1)])
        if k in ("call", "new"):
            return self._call(fn, e, depth)
        if k != "name":
            return None
        key = (fn.id, e.get("id"))
        if key not in self.seen:
            self.seen[key] = None  # while it is being worked out
            self.seen[key] = self._named(fn, e, depth)
        return self.seen[key]

    def _named(self, fn, e, depth) -> Optional[tuple]:
        code, where = self.code, self.where
        found = code.lookup(fn, e.get("id"))
        if found is None:
            return None
        what, owner, got = found
        if what == "var":
            for value, keys in got:
                if keys:  # a field taken out by name, except what a parse call answers with
                    made = value or {}
                    while made.get("k") == "await":
                        made = made.get("e") or {}
                    if not (keys[-1] in ("data", "value") and made.get("k") == "call" and _method(made) in _PARSES):
                        continue
                inner = self.kind(owner, value, depth + 1)
                if inner:
                    if any(d.get("k") == "unary" and d.get("op") == "delete"
                           and render((d.get("e") or {}).get("obj") or {}) == e.get("id") for d in _walk(owner.body)):
                        return _FILTERED, "some fields are removed first"
                    return inner
            added = [{"key": k, "value": v} for k, v in code.fields(owner, e.get("id"))]
            return self.kind(owner, {"k": "obj", "props": added}, depth + 1) if added else None
        index, keys = got
        if keys:
            return None
        return _worst([self.kind(caller, arg, depth + 1) for caller, arg in where.arguments(owner, index)])

    @staticmethod
    def _object_name(name) -> bool:
        return str(name) in ("data", "user", "profile", "update", "updates", "payload", "attributes", "fields",
                             "users", "items", "records", "rows", "entries")

    def _call(self, fn, e, depth) -> Optional[tuple]:
        code = self.code
        name, args = _method(e), e.get("args") or []
        holder = (e.get("callee") or {}).get("obj") or {}
        if name == "valid" and render(holder).endswith(".req"):
            return self._checked_by_route(e)
        targets = code.called(fn, e)
        if targets:
            return _worst([self.kind(t, d["e"], depth + 1) for t in targets for d in _walk(t.body)
                           if d.get("k") == "return" and d.get("e")])
        inner = _worst([self.kind(fn, a, depth + 1) for a in args])
        if name in _PARSES:
            if render(holder) == "JSON":
                return inner
            strips = self._strips(fn, holder, args)
            if strips is True or not inner:
                return None
            if strips is False:
                return _WHOLE, _OPEN
            return _FILTERED, f"it goes through `{render(e.get('callee') or {})}`, whose schema could not be read"
        if inner is None or name in _PICKERS:
            return None
        if name in _DENIERS:
            return _FILTERED, "only the named fields are left out"
        if name in _KEEPERS:
            return inner
        return _FILTERED, f"it goes through `{render(e.get('callee') or {})}`, whose effect could not be read"

    def _strips(self, fn, holder, args) -> Optional[bool]:
        """Does the schema keep only its own keys? None: not known."""
        code = self.code
        chain, cur, f, rel = [], holder, fn, code.rel(fn)
        for _ in range(12):
            if not isinstance(cur, dict):
                break
            if cur.get("k") == "call":
                chain.append(_method(cur))
                if _method(cur) in ("object", "strictObject", "looseObject"):
                    break
                cur = (cur.get("callee") or {}).get("obj")
            elif cur.get("k") == "member":
                cur = cur.get("obj")
            elif cur.get("k") == "name":
                found = resolve_value(code.model, rel, cur, f, deep=True)
                if not found:
                    break
                cur, rel, f = found
            else:
                break
        if not {"object", "strictObject", "looseObject"} & set(chain):
            return None
        if {"passthrough", "loose", "catchall", "looseObject", "unknown"} & set(chain):
            return False
        root = render((cur or {}).get("callee") or {}).split(".")[0]
        specs = [i.spec for i in code.model.ir[rel].imports for n in i.names if n.get("local") == root]
        given = json.dumps(args[1:]) + json.dumps((cur or {}).get("args") or [])
        if any(s == "zod" or s.startswith("zod/") for s in specs):
            return True
        if any(s in ("joi", "@hapi/joi") for s in specs):
            return True if "stripUnknown" in given else None
        if "yup" in specs:
            return "stripUnknown" in given
        return None

    def powers(self, fn, e) -> list:
        """The fields that give a right, taken from the request one by one."""
        code, where = self.code, self.where
        out = []
        for key, value, f in _props(code, fn, e) or ():
            if key and _PRIVILEGE.match(key) and (where.client_read(f, value) or "").startswith(
                    ("req.body", "req.json", "req.query")):
                out.append(key)
        f, made = _value_of(code, fn, e)
        if (made or {}).get("k") != "call":
            return out
        args = made.get("args") or []
        if _method(made) in _PICKERS and args and _body_of(where, f, args[0]):
            out += [k for a in args[1:] for k in _strings_of(code, f, a) if _PRIVILEGE.match(k)]
        elif _method(made) in _PARSES and any(_body_of(where, f, a) for a in args):
            cur, rel = (made.get("callee") or {}).get("obj"), code.rel(f)
            for _ in range(12):
                if not isinstance(cur, dict):
                    break
                if cur.get("k") == "call" and _method(cur) in ("object", "strictObject", "looseObject"):
                    given = (cur.get("args") or [{}])[0]
                    out += [p.get("key") for p in given.get("props") or [] if _PRIVILEGE.match(p.get("key") or "")]
                    break
                if cur.get("k") == "name":
                    found = resolve_value(code.model, rel, cur, f, deep=True)
                    if not found:
                        break
                    cur, rel, f = found
                    continue
                cur = (cur.get("callee") or {}).get("obj") if cur.get("k") == "call" else cur.get("obj")
        return out

    def _checked_by_route(self, call) -> Optional[tuple]:
        """Hono `c.req.valid('json')`: what the validator on the route lets through."""
        code, route = self.code, self.entry.route
        if (call.get("args") or [{}])[0].get("v") not in ("json", "form", "query"):
            return None
        for fn, made in code.calls_by_line.get((route.file, route.line), ()):
            for a in made.get("args") or []:
                given = a.get("args") or []
                if a.get("k") == "call" and _method(a).endswith("alidator") and len(given) > 1:
                    strips = self._strips(fn, given[1], [])
                    if strips is True:
                        return None
                    if strips is False:
                        return _WHOLE, _OPEN
        return _FILTERED, "it goes through a validator whose schema could not be read"

    def _validated(self, fn, e, part) -> Optional[tuple]:
        """The whole body, after what may have filtered it on the way in."""
        code, where = self.code, self.where
        route = self.entry.route
        # Nest: the DTO, when a validation pipe strips what it does not declare
        cur, f = e, fn
        for _ in range(6):
            if (cur or {}).get("k") != "name":
                break
            found = code.lookup(f, cur.get("id"))
            if not found:
                break
            what, owner, got = found
            if what == "var":
                cur, f = got[0][0], owner
                continue
            param = owner.params[got[0]]
            if param.decorators:
                return self._pipe(owner, param)
            given = where.arguments(owner, got[0])
            if not given:
                break
            f, cur = given[0]
        schema = route.meta.get("schema")
        if schema and "body" in schema:
            if _closed_body(code, route):
                return None
            return _FILTERED, "the route has a body schema, which may remove fields"
        if self.entry.unread:
            return _FILTERED, f"`{self.entry.unread}` runs first and its code could not be read"
        guard = next((t for t in self.entry.guard_texts
                      if re.search(r"valid|schema|celebrate|sanitiz|pick|filter|allow", t or "", re.I)), None)
        if guard:
            return _FILTERED, f"`{guard}` runs first and may remove fields"
        for g in where.fns:
            source = code.source_of(g)
            if re.search(r"Object\.(keys|entries)\([^)]*\)[\s\S]{0,40}?\.(every|some|filter)\(", source) \
                    or re.search(r"\.(includes|has)\(\s*(key|k|field|prop)\b", source):
                return _FILTERED, "the keys may be checked against a list first"
            for d in _walk(g.body):
                if d.get("k") == "unary" and d.get("op") == "delete" \
                        and where.client_read(g, (d.get("e") or {}).get("obj")):
                    return _FILTERED, "some fields are removed first"
                # `ctx.body` is what a Koa handler answers with, not what it was sent
                if d.get("k") == "assign" and where.client_read(g, d.get("target")) == f"req.{part}" \
                        and not re.match(r"ctx\.(body|response)\b", render(d.get("target") or {})):
                    return _FILTERED, "the request body is replaced first"
        return _WHOLE, ""

    def _pipe(self, fn, param) -> Optional[tuple]:
        code = self.code
        text = code.settings()
        rel = code.rel(fn)
        type_name = (param.type or "").partition("<")[0].strip()
        if not type_name and param.name:
            found = re.search(rf"\b{re.escape(param.name)}\??\s*:\s*([A-Za-z_]\w*)", code.source_of(fn))
            type_name = found.group(1) if found else ""
        if "ValidationPipe" not in text:
            return _WHOLE, ""
        cls = code.program.class_named(rel, type_name) if type_name else None
        if re.search(r"whitelist\s*:\s*true", text):
            if not cls:
                return _WHOLE, "the parameter has no DTO class, so the validation pipe checks nothing"
            everywhere = re.search(r"(useGlobalPipes|APP_PIPE)[\s\S]{0,200}?whitelist\s*:\s*true", text)
            if everywhere and code.program.checked_class(rel, type_name):
                return None
            return _FILTERED, "a validation pipe with `whitelist` may remove fields the DTO does not declare"
        if re.search(r"new ValidationPipe\(\s*[A-Za-z_.]", text):
            return _FILTERED, "the options of the validation pipe could not be read"
        return _WHOLE, "the validation pipe has no `whitelist`, so extra fields stay"


def _mass(code, schemas, flow, fn, call, access, routes_of) -> list:
    if not access.data:
        return []
    out = []
    receiver = (call.get("callee") or {}).get("obj")
    if _method(call) == "assign":
        receiver = (call.get("args") or [None])[0]
    elif call.get("k") == "new":
        receiver = call.get("callee")
    name, traced = schemas.of(fn, receiver)
    if not name and _is_record(code, fn, receiver) and receiver.get("k") == "name":
        found = code.lookup(fn, receiver.get("id"))
        for value, _ in found[2]:
            for d in _links(value):
                if not name:
                    name, traced = schemas.of(found[1], (d.get("callee") or {}).get("obj"))
    if "params" in flow.source[2]:  # the id that picks the record is not what is written
        return out
    fixed = _fixed_keys(code, access.data)
    schema = schemas.get(name)
    if not schema and receiver and receiver.get("k") == "member" and receiver.get("prop") == "user":
        schema, name = schemas.get("user"), "User"
    for entry, where in routes_of(flow, fn):
        judge = Mass(code, where, entry)
        got = _worst([judge.kind(f, e) for e, f in access.data])
        route = entry.route
        if not got:
            picked = sorted({k for e, f in access.data for k in judge.powers(f, e)} - fixed)
            if picked and not entry.role_guard() and not _role_checked(where):
                label = name or render(receiver or {}) or "a record"
                text = (f"{', '.join(picked)} of {label} is taken from the request body, and no role check was "
                        f"found on the way, so the client may choose it. Route: {_name(route)}.")
                out.append((False, "medium", flow.file, flow.line, route, text))
            continue
        kind, why = got
        doubts = [d for d in flow.doubts if "chain of calls" not in d
                  and not (traced and ("is not traced" in d or "may be the same object" in d
                                       or "may be more than one function" in d))
                  and not (why == _OPEN and "passes through" in d)
                  and not ("has a schema" in d and not route.meta.get("schema"))
                  # the solver takes `ctx.body = ..`, the response, for a new request body
                  and not ("replaces `ctx.request.body`" in d
                           and not re.search(r"\brequest\.body\s*=(?!=)", code.text()))]
        certain = kind == _WHOLE and not doubts
        notes = [why[0].upper() + why[1:]] if why else []
        severity = "medium"
        if schema:
            powers = sorted(f for f in schema.fields if _PRIVILEGE.match(f) and f not in fixed)
            owners = [f for f in schema.fields if _OWNER_FIELD.search(f) and f not in fixed]
            if powers:
                severity = "high"
                notes.append(f"The model declares {', '.join(powers)}, which the client can then set")
            elif schema.fields and not owners:
                certain = False
                notes.append("No field that gives a right or names an owner was found in the schema")
            if schema.library == "mongoose":
                notes.append("Mongoose strict mode drops only fields the schema does not declare")
        if receiver and receiver.get("k") == "member" and receiver.get("prop") == "user":
            certain = False  # it is saved, so it is taken for a record; what made it was not read
            notes.append(f"What `{render(receiver)}` is could not be read")
        if _state(route) == "unprotected":
            notes.append("The route has no login (JS-AUTHZ-001)")
        if not certain and doubts and kind == _WHOLE:
            notes.append("Not certain: " + "; ".join(doubts))
        label = name or render(receiver or {}) or "a record"
        what = "request query" if "query" in flow.source[2] else "request body"
        text = (f"The {what} is written to {label} without choosing the fields, so the client decides which "
                f"fields are set. Source: {flow.source[2]} ({flow.source[0]}:{flow.source[1]}). "
                f"Route: {_name(route)}.")
        if notes:
            text += " " + ". ".join(notes) + "."
        out.append((certain, severity, flow.file, flow.line, route, text))
    return out


def _fixed_keys(code, data) -> set:
    """The fields the code writes itself after the request: `{ ...req.body, role: 'user' }`."""
    out = set()
    for index, (e, f) in enumerate(data):
        props = _props(code, f, e)
        if props is None:
            continue
        given = _value_of(code, f, e)[1].get("props") or []
        spreads = [i for i, p in enumerate(given) if p.get("spread")]
        if spreads:
            out |= {p.get("key") for p in given[spreads[-1] + 1:]}
        elif index:  # `Object.assign(user, req.body, { role })`
            out |= {k for k, _, _ in props}
    return out


def _role_checked(where: Where) -> bool:
    """Does anything on the way test a role or a flag of the user?"""
    return any(d.get("k") == "member" and _ROLE_FIELD.search(d.get("prop") or "") and where.is_user(fn, d.get("obj"))
               for fn in where.fns for s in _walk(fn.body) if s.get("k") in ("if", "cond")
               for d in _walk(s.get("cond") or s.get("test")))


def _body_of(where: Where, fn, e) -> Optional[str]:
    """"body" or "query" when `e` is the whole of it, or the list of its keys."""
    if (e or {}).get("k") == "call" and _method(e) in ("keys", "entries") \
            and render((e.get("callee") or {}).get("obj") or {}) == "Object" and e.get("args"):
        e = e["args"][0]
    path = where.request_path(fn, e)
    if path and path[:1] in (("request",), ("req",)):
        path = path[1:]
    return path[0] if path and len(path) == 1 and path[0] in ("body", "query", "json") else None


def _copies(code: Code, where: Where, fn) -> list:
    """(function, the loop's statements, the loop's names, line) of each walk over the whole body."""
    out = []
    for s in _walk(fn.body):
        if s.get("k") == "loop" and s.get("head") and _body_of(where, fn, s["head"][0]):
            body = s.get("body") or []
            first = body[0] if body and body[0].get("k") == "var" else {}
            names = {first.get("name")} | {n.get("id") for n, _, _ in pattern_names(first.get("pattern"))}
            out.append((fn, body[1:], names - {None}, s.get("line", 0)))
        elif s.get("k") == "call" and _method(s) == "forEach" and s.get("args") \
                and _body_of(where, fn, (s.get("callee") or {}).get("obj")):
            given = code.function(s["args"][0].get("ref")) if s["args"][0].get("k") == "func" else None
            if given and given.params:
                names = {p.name for p in given.params}
                names |= {n.get("id") for p in given.params for n, _, _ in pattern_names(p.pattern)}
                out.append((given, given.body, names - {None}, s.get("line", 0)))
    return out


def _copied(code: Code, entry: Entry, where: Where) -> list:
    """`for (const k in req.body) user[k] = req.body[k]`: the whole body, written field by field."""
    out = []
    route = entry.route
    for outer in where.fns:
        for fn, body, names, line in _copies(code, where, outer):
            for s in _walk(body):
                target = s.get("target") or {} if s.get("k") == "assign" else {}
                key = (target.get("computed") or {}).get("id")
                record = target.get("obj")
                if key not in names or not (_is_record(code, fn, record) or _is_record(code, outer, record)
                                            or where.is_user(fn, record)):
                    continue
                value = s.get("value") or {}
                if not (value.get("id") in names or value.get("k") == "member"
                        and (value.get("computed") or {}).get("id") == key):
                    continue
                # certain only when every key is copied, with nothing that leaves one out
                sure = not where.code.model.degraded and any(x is s or x.get("e") is s for x in body) \
                    and not any(x.get("k") in ("if", "cond", "jump") for x in _walk(body))
                text = (f"The request body is copied field by field to {render(record)}, so the client decides which "
                        f"fields are set. Route: {_name(route)}.")
                if not sure:
                    text += " Some keys may be left out by the code around it."
                out.append((sure, "medium", code.rel(fn), s.get("line", line), route, text))
    return out


def _mass_findings(model, found: list) -> list:
    best: dict = {}
    for item in found:
        key = _route_key(item[4])
        if key not in best or (item[0], item[1] == "high") > (best[key][0], best[key][1] == "high"):
            best[key] = item
    sites: dict = {}
    for item in best.values():
        sites.setdefault((item[2], item[3]), []).append(item)
    out = []
    for (file, line), items in sorted(sites.items()):
        certain, severity, _, _, route, text = max(items, key=lambda x: (x[0], x[1] == "high"))
        if len(items) > 1:
            text += f" {len(items) - 1} other routes write here too."
        out.append(js_finding(
            MASS_RULE, severity, "Mass assignment: the request object is written to a record", text, file, line,
            model=model, route=route, api_surface=bool(route.meta.get("api_surface")),
            confidence=None if certain else "REVIEW"))
    return out


# -- exposure ---------------------------------------------------------------------

_SENDS = {"json", "send", "jsonp"}
_RECORD_READS = READS | {"create", "findByIdAndUpdate", "findOneAndUpdate", "findByIdAndDelete",
                         "findOneAndDelete", "save", "upsert", "update", "findAndCountAll"}
_SAME_RECORD = {"lean", "exec", "populate", "sort", "limit", "skip", "where", "toJSON", "toObject", "get", "map",
                "filter", "then", "catch", "orFail", "session", "slice", "reload", "select"}
_THROUGH = ("map", "flatMap", "then")
_PLAIN = ("lean", "toObject", "toJSON", "get")


class Rec(NamedTuple):
    model: str
    fields: set  # the sensitive ones it still holds
    sure: bool
    line: int
    live: bool  # a document: `delete` and a rest copy do not take a field out of it


class Exposure:
    def __init__(self, code: Code, schemas: Schemas, where: Where):
        self.code, self.schemas, self.where = code, schemas, where
        self.env: dict = {}  # (function, name) -> the records a callback is given under that name

    def leaked(self, fn, e, depth=0) -> list:
        """[Rec] of the whole records inside what is sent."""
        code = self.code
        if not isinstance(e, dict) or depth > 8:
            return []
        k = e.get("k")
        if k in ("await", "spread"):
            return self.leaked(fn, e.get("e"), depth + 1)
        if k == "obj":
            return self._object(fn, e, depth)
        if k == "arr":
            return [x for i in e.get("items") or [] for x in self.leaked(fn, i, depth + 1)]
        if k == "cond":
            return self.leaked(fn, e.get("then"), depth + 1) + self.leaked(fn, e.get("else"), depth + 1)
        if k == "bin" and e.get("op") in ("||", "??", "&&"):
            return self.leaked(fn, e.get("l"), depth + 1) + self.leaked(fn, e.get("r"), depth + 1)
        if k in ("call", "new"):
            return self._query(fn, e, depth)
        if k == "member":
            key = _key_of(e)
            index = key is None and (e.get("computed") or {}).get("k") == "num" or str(key).isdigit()
            if key == "_doc":
                return self.leaked(fn, e.get("obj"), depth + 1)
            if index or key == "rows" or (e.get("computed") or {}).get("k") == "num":
                return self.leaked(fn, e.get("obj"), depth + 1)
            return []
        if k != "name":
            return []
        if (fn.id, e.get("id")) in self.env:
            return self.env[fn.id, e.get("id")]
        found = code.lookup(fn, e.get("id"))
        if found is None:
            return []
        what, owner, got = found
        if (owner.id, e.get("id")) in self.env:
            return self.env[owner.id, e.get("id")]
        if what == "param":
            index, keys = got
            if keys:
                return []
            bound = self._bound(owner, index, depth)
            if bound is None:
                bound = [x for c, a in self.where.arguments(owner, index) for x in self.leaked(c, a, depth + 1)]
            return self._without(owner, e.get("id"), bound)
        out = []
        for value, keys in got:
            if not keys:
                out += self.leaked(owner, value, depth + 1)
            elif keys[-1] is None and f"...{e.get('id')}" in code.source_of(owner):
                removed = self._removed(owner, e.get("id"))  # `const {password, ...safe} = user`
                if removed or keys == (None,) and not self._position(owner, e.get("id")):
                    out += [r if r.live else r._replace(fields=r.fields - removed)
                            for r in self.leaked(owner, value, depth + 1)]
            else:
                out += self._taken(owner, value, keys, e.get("id"), depth)
        return self._without(owner, e.get("id"), out)

    def _position(self, fn, name) -> Optional[int]:
        """Where `name` stands in an array pattern: `const [n, users] = ..`."""
        for d in _walk(fn.body):
            pattern = d.get("pattern") if d.get("k") == "var" else None
            if pattern and pattern.get("k") == "arr":
                for i, item in enumerate(pattern.get("items") or []):
                    if (item or {}).get("k") == "name" and item.get("id") == name:
                        return i
        return None

    def _taken(self, fn, value, keys, name, depth) -> list:
        """A record taken out of a pair or a result: `[a, users]`, `{ rows }`, `const [user] = ..`."""
        if len(keys) != 1:
            return []
        inner = value
        while (inner or {}).get("k") == "await":
            inner = inner.get("e")
        if keys[0] == "rows":
            return self.leaked(fn, inner, depth + 1)
        index = self._position(fn, name) if keys[0] is None else None
        if index is None:
            return []
        if (inner or {}).get("k") == "call" and render(inner.get("callee") or {}) in ("Promise.all",
                                                                                     "Promise.allSettled"):
            given = (inner.get("args") or [{}])[0].get("items") or []
            return self.leaked(fn, given[index], depth + 1) if index < len(given) else []
        if any(_method(c) == "findAndCount" for c in _links(inner)) and index:
            return []
        return self.leaked(fn, inner, depth + 1)

    def _without(self, fn, name, found) -> list:
        """What is left of the records held by `name` after what `fn` does to them."""
        gone, deleted, doubt = set(), set(), False
        aliases = {name}
        for d in _walk(fn.body):
            if d.get("k") == "call" and _method(d) in ("forEach", "map") and d.get("args") \
                    and ((d.get("callee") or {}).get("obj") or {}).get("id") == name:
                each = self.code.function(d["args"][0].get("ref")) if d["args"][0].get("k") == "func" else None
                if each and each.params and _method(d) == "forEach":
                    more, more_deleted = self._takes(each, each.params[0].name)
                    gone, deleted = gone | more, deleted | more_deleted
            elif d.get("k") == "loop" and d.get("of") and d.get("body") \
                    and ((d.get("head") or [{}])[0] or {}).get("id") == name:
                aliases.add(d["body"][0].get("name"))
        for alias in aliases - {None}:
            more, more_deleted = self._takes(fn, alias)
            gone, deleted = gone | more, deleted | more_deleted
        for c in iter_calls(fn):
            at = [i for i, a in enumerate(c.get("args") or []) if a.get("id") == name]
            if not at:
                continue
            targets = self.code.called(fn, c)
            for t in targets:
                if at[0] < len(t.params):
                    more, more_deleted = self._takes(t, t.params[at[0]].name)
                    gone, deleted = gone | more, deleted | more_deleted
                    doubt = doubt or self._picks_keys(t)
            if not targets and self._first_party(fn, c):
                doubt = True  # it is handed to code that was not read, which may take fields out
        out = []
        for r in found:
            fields = r.fields - gone - (set() if r.live else deleted)
            if fields:
                out.append(r._replace(fields=fields, sure=r.sure and not doubt))
        return out

    @staticmethod
    def _takes(fn, name) -> tuple:
        """(fields written over, fields deleted) of `name` in `fn`."""
        written, deleted = set(), set()
        for d in _walk(fn.body):
            if d.get("k") == "unary" and d.get("op") == "delete":
                target, into = d.get("e") or {}, deleted
            elif d.get("k") == "assign":
                target, into = d.get("target") or {}, written
                if render(d.get("value") or {}) == render(target):
                    continue
            else:
                continue
            if target.get("k") == "member" and render(target.get("obj") or {}).split(".")[0] == name:
                into.add(_key_of(target))
        return written, deleted

    def _picks_keys(self, fn) -> bool:
        """Does the helper take keys out that are only known as it runs?"""
        for d in _walk(fn.body):
            if d.get("k") == "unary" and d.get("op") == "delete" and _key_of(d.get("e") or {}) is None:
                return True
            if d.get("k") == "call" and _method(d) in ("fromEntries", "keys", "entries"):
                return True
        return False

    def _first_party(self, fn, call) -> bool:
        """Is what is called code of the project: a relative import, or a member of one?"""
        root = re.split(r"[.(]", render(call.get("callee") or {}))[0]
        return any(n.get("local") == root and i.spec.startswith((".", "/", "@/", "~"))
                   for i in self.code.model.ir[self.code.rel(fn)].imports for n in i.names)

    def _object(self, fn, e, depth) -> list:
        spread, rest = [], []
        for p in e.get("props") or []:
            value = p.get("value")
            if p.get("spread"):
                spread += self.leaked(fn, value, depth + 1)
                continue
            key = p.get("key")
            if key and not render(value or {}).endswith("." + key):
                # a key after the spread takes its place; a copy of a document still carries `_doc`
                spread = [r if r.live else r._replace(fields=r.fields - {key}) for r in spread]
            rest += self.leaked(fn, value, depth + 1)
        return [r for r in spread if r.fields] + rest

    def _bound(self, fn, index, depth) -> Optional[list]:
        """The records a callback of a query is given: `.then(users => ..)`, `find({}, (err, users) => ..)`."""
        code = self.code
        for outer in code.chain(fn)[1:2]:
            for c in iter_calls(outer):
                args = c.get("args") or []
                at = next((i for i, a in enumerate(args) if a.get("k") == "func" and a.get("ref") == fn.id), None)
                if at is None:
                    continue
                holder = (c.get("callee") or {}).get("obj")
                if _method(c) in _THROUGH + ("forEach", "filter"):
                    return self.leaked(outer, holder, depth + 1) if index == 0 else []
                if _method(c) in _RECORD_READS and at == len(args) - 1 and at > 0 or \
                        _method(c) in _RECORD_READS and at == len(args) - 1 and _method(c) in ("find", "findAll"):
                    plain = {**c, "args": args[:-1]}
                    return self.leaked(outer, plain, depth + 1) if index == 1 else []
        return None

    def _mapped(self, fn, call, depth) -> Optional[list]:
        """`.map(cb)` and `.then(cb)`: what is sent is what the callback answers with."""
        code = self.code
        args = call.get("args") or []
        if not args:
            return None
        if args[0].get("k") == "func":
            f = code.function(args[0].get("ref"))
        else:
            got = resolve_function(code.model, code.rel(fn), args[0], fn)
            f = got and got[1]
        base = self.leaked(fn, (call.get("callee") or {}).get("obj"), depth + 1)
        if not f:
            return [r._replace(sure=False) for r in base]
        if f.params:
            p = f.params[0]
            if p.name:
                self.env[f.id, p.name] = self._without(f, p.name, base)
            else:
                names = list(pattern_names(p.pattern))
                removed = {path[0] for _, path, _ in names if path and path[0]}
                for node, path, _ in names:
                    if path == (None,):  # the rest of `({ password, ...u }) => u`
                        self.env[f.id, node.get("id")] = [
                            r if r.live else r._replace(fields=r.fields - removed) for r in base
                            if r.live or r.fields - removed]
                    else:
                        self.env[f.id, node.get("id")] = []
        return [x for d in _walk(f.body) if d.get("k") == "return" and d.get("e")
                for x in self.leaked(f, d["e"], depth + 1)]

    def _removed(self, fn, rest) -> set:
        for d in _walk(fn.body):
            if d.get("k") == "var" and d.get("pattern"):
                names = list(pattern_names(d["pattern"]))
                if rest in [n.get("id") for n, _, _ in names]:
                    return {path[0] for n, path, _ in names if n.get("id") != rest and path and path[0]}
        return set()

    def _made(self, fn, call) -> list:
        """`new User({ .. })`: a record that was not loaded, so nothing is kept back from it."""
        name, _ = self.schemas.of(fn, call.get("callee"))
        model = self.schemas.get(name)
        if not model:
            return []
        rec = self._record(model, _all_sensitive(self.schemas, model.name, made=True), True, call.get("line", 0))
        rec = rec._replace(live=model.library in ("mongoose", "sequelize"))
        return [rec] if rec.fields else []

    def _record(self, model, fields, sure, line, lean=False) -> Rec:
        """The record as its JSON form sends it: a lean one has no `toJSON`."""
        change = self.schemas.transforms.get(model.name.lower())
        if change and not lean:
            fields = fields - change.removed
            if change.kept is not None:
                fields = fields & change.kept
            sure = sure and not change.unread
        return Rec(model.name, fields, sure, line, False)

    def _table(self, fn, links) -> Optional[list]:
        """A query that starts at a table: Drizzle `.returning()`, Knex `knex('users')`."""
        names = [_method(c) for c in links]
        inner = links[-1] if links else {}
        args = inner.get("args") or []
        if "returning" in names and not links[names.index("returning")].get("args"):
            for c in links:
                if _method(c) in ("insert", "update", "delete") and c.get("args"):
                    table = self.schemas.get(c["args"][0].get("id") or c["args"][0].get("prop"))
                    if table and table.library == "drizzle":
                        fields = _all_sensitive(self.schemas, table.name)
                        return [Rec(table.name, fields, True, c.get("line", 0), False)] if fields else []
        if (inner.get("callee") or {}).get("k") == "name" and args and args[0].get("k") == "str" \
                and re.match(r"(?i)^(user|account)s?$", args[0].get("v", "")) and self._imports_database(self.code.rel(fn)) \
                and set(names[:-1]) <= {"select", "where", "andWhere", "first", "orderBy", "limit", "offset", "whereIn",
                                        "then"} \
                and not any(a.get("v") != "*" for c in links[:-1] if _method(c) == "select" for a in c.get("args") or []):
            return [Rec(args[0]["v"], {"password"}, False, inner.get("line", 0), False)]
        return None

    def _query(self, fn, call, depth) -> list:
        code, schemas = self.code, self.schemas
        if call.get("k") == "new":
            return self._made(fn, call)
        links = _links(call)
        for c in links:
            if _method(c) in _THROUGH and (c.get("args") or [{}])[0].get("k") in ("func", "name"):
                got = self._mapped(fn, c, depth)
                if got is not None:
                    return got
        selected = self._selected(fn, links)
        if selected is None:
            selected = self._table(fn, links)
        if selected is not None:
            return selected
        reads = [i for i, c in enumerate(links) if _method(c) in _RECORD_READS]
        at = next((i for i in reads if schemas.of(fn, (links[i].get("callee") or {}).get("obj"))[0]), None)
        if at is None:
            at = next((i for i in reads
                       if re.match(r"^(User|Account)s?$", render((links[i].get("callee") or {}).get("obj") or {}))
                       and self._imports_database(code.rel(fn))), None)
        if at is None:
            return self._other(fn, call, depth)
        query, after = links[at], links[:at]
        if any(_method(c) not in _SAME_RECORD for c in after):
            return []
        receiver = (query.get("callee") or {}).get("obj")
        name, traced = schemas.of(fn, receiver)
        model = schemas.get(name)
        line = query.get("line", 0)
        selects = [s for c in after if _method(c) == "select" for a in c.get("args") or []
                   for s in _strings_of(code, fn, a)]
        chosen_objects = [a for c in after if _method(c) == "select" for a in c.get("args") or []
                          if a.get("k") == "obj"]
        args = query.get("args") or []
        options = next((a for a in args if (_value_of(code, fn, a)[1] or {}).get("k") == "obj"), None)
        if model is None:
            plain = name or render(receiver or {})
            narrowed = any(k in ("select", "omit", "attributes", "projection")
                           for a in args for k, _, _ in _props(code, fn, a) or ())
            if re.match(r"^(user|account)s?$", plain or "", re.I) and not selects and not chosen_objects \
                    and not narrowed:
                return [Rec(plain, {"password"}, False, line, False)]
            return []
        # what is only just made or saved was not loaded, so `select: false` kept nothing back
        made = _method(query) in ("create", "save")
        fields = _all_sensitive(schemas, model.name, made) | {f for f in model.hidden if f"+{f}" in selects}
        if selects:
            if all(s.startswith(("-", "+")) for s in selects):
                fields -= {s[1:] for s in selects if s.startswith("-")}
            else:
                fields &= set(selects) | {s[1:] for s in selects if s.startswith("+")}
        for obj in chosen_objects:
            picked = {p.get("key") for p in obj.get("props") or [] if (p.get("value") or {}).get("v") not in (0, False)}
            dropped = {p.get("key") for p in obj.get("props") or []} - picked
            fields = fields & picked if picked else fields - dropped
        if model.library == "mongoose" and len(args) > 1 and _method(query) in ("find", "findOne", "findById"):
            projection = _strings_of(code, fn, args[1])
            got = _props(code, fn, args[1])
            if projection:
                fields = fields - {s[1:] for s in projection} if all(s.startswith("-") for s in projection) \
                    else fields & set(projection)
            elif got is not None:
                fields -= {k for k, _, _ in got}
        fields = self._options(fn, options, fields)
        methods = {_method(c) for c in after}
        lean = "lean" in methods or any(
            k in ("raw", "lean") and (v or {}).get("v") is True for k, v, _ in _props(code, fn, options) or ())
        live = model.library in ("mongoose", "sequelize") and not lean and not methods & set(_PLAIN)
        rec = self._record(model, fields, traced, line, lean)._replace(live=live)
        out = [rec] if rec.fields else []
        return out + self._related(fn, model, after, options, traced, line, live)

    def _other(self, fn, call, depth) -> list:
        """A call that is no query: a helper, or a way of copying what it is given."""
        code = self.code
        name, args = _method(call), call.get("args") or []
        holder = (call.get("callee") or {}).get("obj")
        targets = code.called(fn, call)
        if targets:
            out = [x for t in targets for d in _walk(t.body) if d.get("k") == "return" and d.get("e")
                   for x in self.leaked(t, d["e"], depth + 1)]
            return [r._replace(sure=False) for r in out] if any(self._picks_keys(t) for t in targets) else out
        if name in _PLAIN:
            return [r._replace(live=False) for r in self.leaked(fn, holder, depth + 1)]
        if name in ("filter", "slice", "sort", "reverse", "at", "find") and holder:
            return self.leaked(fn, holder, depth + 1)
        if name == "save" and not args:  # `await user.save()` answers with the record
            return self.leaked(fn, holder, depth + 1)
        label = render(call.get("callee") or {})
        if label in ("JSON.stringify", "Object.assign", "Promise.all", "Promise.resolve", "structuredClone"):
            return [x for a in args for x in self.leaked(fn, a, depth + 1)]
        if name == "omit" and args:
            left = {t for a in args[1:] for t in _strings_of(code, fn, a)}
            return [r._replace(fields=r.fields - left) for r in self.leaked(fn, args[0], depth + 1) if r.fields - left]
        if self._first_party(fn, call):
            return [r._replace(sure=False) for a in args for r in self.leaked(fn, a, depth + 1)]
        return []

    def _selected(self, fn, links) -> Optional[list]:
        """drizzle `db.select().from(users)`: every column of the table. None when it is no such chain."""
        names = [_method(c) for c in links]
        if "from" not in names or "select" not in names:
            return None
        source = links[names.index("from")].get("args") or []
        if links[names.index("select")].get("args") or not source:
            return []  # the columns are named
        table = self.schemas.get(source[0].get("id") or source[0].get("prop"))
        if not table or table.library != "drizzle":
            return []
        fields = _all_sensitive(self.schemas, table.name)
        return [Rec(table.name, fields, True, links[0].get("line", 0), False)] if fields else []

    def _imports_database(self, rel) -> bool:
        return any(_DB_PACKAGES.match(i.spec) or i.resolved for i in self.code.model.ir[rel].imports)

    def _options(self, fn, options, fields) -> set:
        code = self.code
        for key, value, f in (_props(code, fn, options) or ()) if options is not None else ():
            got = _props(code, f, value)
            if key in ("select", "projection", "attributes", "columns") and got is None:
                chosen = set(_strings_of(code, f, value))
                fields = fields & chosen
            elif key in ("select", "projection", "columns"):
                on = {k for k, v, _ in got if (v or {}).get("v") not in (False, 0)}
                fields = fields & on if on else fields - {k for k, _, _ in got}
            elif key == "omit":
                fields = fields - {k for k, _, _ in got or ()}
            elif key == "attributes":
                for k, v, g in got:
                    if k == "exclude":
                        fields = fields - set(_strings_of(code, g, v))
        return fields

    def _related(self, fn, model, after, options, traced, line, live) -> list:
        """Records pulled in with the one asked for: `populate`, `include`, `relations`."""
        code, schemas = self.code, self.schemas
        refs = dict(model.refs)
        wanted = []  # (model name, the sensitive fields that come with it)
        for c in after:
            args = c.get("args") or []
            if _method(c) != "populate" or not args:
                continue
            if args[0].get("k") == "str":
                chosen = _strings_of(code, fn, args[1]) if len(args) > 1 else []
                wanted += [(refs.get(part), self._chosen(refs.get(part), chosen)) for part in args[0]["v"].split()]
            else:
                path = _prop(code, fn, args[0], "path")
                select = _prop(code, fn, args[0], "select")
                if path:
                    name = refs.get((path[1] or {}).get("v"))
                    wanted.append((name, self._chosen(name, _strings_of(code, *select) if select else [])))
        keys = ("include", "relations", "populate") + (("select",) if model.library == "prisma" else ())
        for key, value, f in (_props(code, fn, options) or ()) if options is not None else ():
            if key in keys:
                wanted += self._included(f, model, value, 0)
        out = []
        for name, fields in wanted:
            other = schemas.get(name)
            if other and fields:
                rec = self._record(other, fields, traced, line)._replace(live=live)
                if rec.fields:
                    out.append(rec)
        return out

    def _chosen(self, name, chosen) -> set:
        fields = _all_sensitive(self.schemas, name)
        if chosen:
            fields = fields - {s[1:] for s in chosen} if all(s.startswith("-") for s in chosen) \
                else fields & set(chosen)
        return fields

    def _included(self, fn, model, value, depth) -> list:
        """[(model name, sensitive fields)] of what `include` or `relations` names, however deep."""
        code, schemas = self.code, self.schemas
        if depth > 4 or not value:
            return []
        refs = dict(model.refs) if model else {}
        fn, v = _value_of(code, fn, value)
        out = []

        def add(name, options):
            other = schemas.get(name)
            if not other:
                return
            fields = _all_sensitive(schemas, other.name)
            if options is not None:
                fields = self._options(fn, options, fields)
                for key, nested, g in _props(code, fn, options) or ():
                    if key in ("include", "relations", "select", "populate"):
                        out.extend(self._included(g, other, nested, depth + 1))
            out.append((other.name, fields))

        if (v or {}).get("k") == "str":
            current = model
            for part in v.get("v", "").split("."):
                name = dict(current.refs).get(part) if current else None
                add(name, None)
                current = schemas.get(name)
        elif (v or {}).get("k") == "arr":
            for item in v.get("items") or []:
                _, inner = _value_of(code, fn, item)
                if (inner or {}).get("k") == "obj":
                    given = _prop(code, fn, item, "model")
                    if given:
                        add(schemas.of(*given)[0] or render(given[1]), item)
                elif (inner or {}).get("k") == "str":
                    out += self._included(fn, model, inner, depth + 1)
                else:
                    add(schemas.of(fn, item)[0] or render(item or {}), None)
        elif (v or {}).get("k") == "obj":
            for key, nested, g in _props(code, fn, v) or ():
                if key in refs and (nested or {}).get("v") is not False:
                    other = schemas.get(refs[key])
                    if model.library != "prisma" and (nested or {}).get("k") == "obj" and other:
                        add(other.name, None)  # TypeORM: the keys are relations of the relation
                        out += self._included(g, other, nested, depth + 1)
                    else:
                        add(refs[key], nested if (nested or {}).get("k") == "obj" else None)
        return out


def _all_sensitive(schemas, name, made=False) -> set:
    model = schemas.get(name)
    if not model:
        return set()
    hidden = model.excluded if made else model.hidden
    return {f for f in model.fields if _sensitive(f)} - set(hidden) \
        - {f for m, f in schemas.omitted if m == model.name.lower()}


def _sent(code: Code, entry: Entry) -> list:
    """[(function, expr, line)] of what the route answers with."""
    out = []
    handler = entry.handler
    framework = entry.route.meta.get("framework") or "express"
    inner = [handler]
    for fn in inner:  # the callbacks, and theirs
        inner += [f for d in _walk(fn.body) if d.get("k") == "func" and (f := code.function(d.get("ref")))
                  and len(inner) < 40]
    for fn in inner:
        for d in _walk(fn.body):
            k = d.get("k")
            if k == "call" and _method(d) in _SENDS and d.get("args"):
                holder = (d.get("callee") or {}).get("obj") or {}
                root = re.split(r"[.(]", render(holder))[0]
                if root in ("res", "response", "reply", "ctx", "c", "NextResponse", "Response") \
                        or holder.get("k") == "call":
                    out.append((fn, d["args"][0], d.get("line", 0)))
            elif k == "assign" and render(d.get("target") or {}) in ("ctx.body", "ctx.response.body"):
                out.append((fn, d.get("value"), d.get("line", 0)))
    if framework in ("nestjs", "fastify", "hono") or entry.route.handler_name == "getServerSideProps":
        out += [(handler, d["e"], d.get("line", 0)) for d in _walk(handler.body)
                if d.get("k") == "return" and d.get("e")]
    return out


def _exposure_findings(code: Code, schemas: Schemas, entries: list, wheres: dict) -> list:
    sites: dict = {}
    for entry in entries:
        if entry.handler is None:
            continue
        judge = Exposure(code, schemas, wheres[id(entry)])
        found = [(x, fn, line) for fn, e, line in _sent(code, entry) for x in judge.leaked(fn, e) if x.fields]
        if not found:
            continue
        best, fn, line = max(found, key=lambda x: (x[0].sure, -x[2]))
        others = sorted({x.model for x, _, _ in found} - {best.model})
        sites.setdefault((code.rel(fn), line, best.model), (best.fields, best.sure, entry.route, others))
    out = []
    for (rel, line, name), (fields, sure, route, others) in sorted(sites.items(), key=lambda x: x[0]):
        many = len(fields) > 1
        text = (f"A whole {name} record is sent in the response, with the field{'s' if many else ''} "
                f"{', '.join(sorted(fields))}. No select, exclude, toJSON transform or serializer was found that "
                f"removes {'them' if many else 'it'}. Route: {_name(route)}.")
        if others:
            text += f" The same route also sends records with secret fields of {', '.join(others)}."
        if not sure:
            text += " The schema, the model or what changes the record on the way could not be fully read."
        if _state(route) == "unprotected":
            text += " The route has no login (JS-AUTHZ-001)."
        out.append(js_finding(
            EXPOSURE_RULE, "medium", "A record with a secret field is sent whole", text, rel, line,
            model=code.model, route=route, api_surface=bool(route.meta.get("api_surface")),
            confidence=None if sure else "REVIEW"))
    return out


# -- all of it --------------------------------------------------------------------

def check(model, routes: list) -> list:
    from checks.jsengine import taint

    code = Code(model)
    entries = [Entry(code, r) for r in routes]
    wheres = {id(e): Where(code, e.handler, e.fns) for e in entries if e.handler}
    schemas = Schemas(code)
    flows = taint.flows(model, routes, SINKS, sanitizers=(), models=MODELS, keep_converted=True)
    scoping = _project_scoping(code, {e.handler.id for e in entries if e.handler})
    by_fn: dict = {}
    for e in entries:
        for f in e.fns if e.handler else ():
            by_fn.setdefault(f.id, []).append(e)

    def routes_of(flow, fn) -> list:
        """The routes that run `fn` with the request read of the flow."""
        found = by_fn.get(fn.id, [])
        source = code.around(*flow.source[:2])
        own = [e for e in found if source and any(f.id == source.id for f in e.fns)]
        return [(e, wheres[id(e)]) for e in own or found]

    owned, mass, seen = [], [], set()
    for flow in flows:
        if flow.source is None:
            continue
        for fn, call in code.calls_by_line.get((flow.file, flow.line), ()):
            made = call.get("k") == "new" and flow.sink.symbol.endswith("#model")
            if not (made or flow.sink.symbol.endswith(f".{_method(call)}")):
                continue
            mark = (id(call), flow.source)
            if mark in seen:
                continue
            seen.add(mark)
            receiver = (call.get("callee") or {}).get("obj")
            if any("is not traced" in d for d in flow.doubts) and not (
                    _MODEL_NAME.search(render(receiver or {})) or schemas.of(fn, receiver)[1]
                    or _is_record(code, fn, receiver)):
                continue
            access = _access(code, fn, call)
            if access is None:
                if _method(call) in RAW:
                    for entry, where in routes_of(flow, fn):
                        for caller, at, inner in _through_wrapper(code, where, fn, call):
                            owned += _ownership(code, schemas, flow, caller, at, inner,
                                                lambda _f, _c, pair=(entry, where): [pair], scoping,
                                                via=(code.rel(caller), at.get("line", 0)))
                continue
            owned += _ownership(code, schemas, flow, fn, call, access, routes_of, scoping)
            mass += _mass(code, schemas, flow, fn, call, access, routes_of)
    for e in entries:
        if e.handler:
            mass += _copied(code, e, wheres[id(e)])
    return (_ownership_findings(model, owned) + _mass_findings(model, mass)
            + _exposure_findings(code, schemas, entries, wheres))
