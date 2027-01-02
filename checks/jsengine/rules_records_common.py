"""What the rules about database records share: names followed through the code, who is signed in, what a
data-layer call does, the models and the code a route runs.
"""
from __future__ import annotations

import json
import re
from typing import NamedTuple, Optional

from checks.jsengine.bindings import resolve_function, resolve_value
from checks.jsengine.common import is_test_file, read_lines
from checks.jsengine.exprs import pattern_names, text as render
from checks.jsengine.handlers import resolve_handler
from checks.jsengine.ir import _walk, body_nodes, iter_calls
from checks.jsengine.taint_scope import program_of
from checks.jsengine.taint_tables_records import BY_ID, CHAINS, CHANGES, CREATES, DELETES, RAW, READS, SETS
from core.fsutil import iter_files

_REACH = 5  # calls followed from a handler
_REQUEST_ROOTS = {"req", "request", "ctx", "c"}
_CLIENT_PARTS = {"body", "query", "params", "headers", "header", "cookies", "url", "originalUrl", "json",
                 "parseBody", "formData", "param", "queries", "files", "file"}
_IDENTITY = re.compile(r"^(user\w*|auth\w*|session\w*|tenant\w*|account\w*|org\w*|principal|member\w*|jwt\w*|"
                       r"token\w*|claims|payload|me|identity|profile|current\w*|locals|state|uid|oidc|kauth|"
                       r"decoded\w*)$", re.I)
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


_OWNER_FIELD = re.compile(r"(?i)user|owner|tenant|account|organi[sz]ation|^org|author|creator|created_?by|member|"
                          r"customer|workspace|team|seller|buyer|^uid$")


# -- the code ---------------------------------------------------------------------

class Code:
    """Lookups over one project."""

    def __init__(self, model):
        self.model = model
        self.program = program_of(model)
        self.calls_by_line: dict = {}  # (rel, line) -> [(fn, call)]
        for rel, f in model.ir.items():
            for fn in f.functions:
                for c in iter_calls(fn):
                    self.calls_by_line.setdefault((rel, c.get("line")), []).append((fn, c))
        self._defs: dict = {}
        self._fields: dict = {}
        self._targets: dict = {}
        self._called: dict = {}
        self._reached: dict = {}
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
            for d in body_nodes(fn):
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
            for d in body_nodes(fn):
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
        key = (fn.id, id(call))
        if key not in self._called:
            # the call is kept too, so that its id is never that of another one
            self._called[key] = call, self._find_called(fn, call)
        return self._called[key][1]

    def _find_called(self, fn, call: dict) -> list:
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
        key = tuple(fn.id for fn in roots)
        if key not in self._reached:
            self._reached[key] = self._find_reached(roots)
        return list(self._reached[key])

    def _find_reached(self, roots: list) -> list:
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
            given = [d["e"] for d in body_nodes(fn) if d.get("k") == "return" and d.get("e")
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
    # `req.user.update(..)`, `await req.user.save()`: what the request holds, not `this.repo`
    if isinstance(e, dict) and e.get("k") == "member" and _root_of(e) in ("req", "request", "ctx", "res", "c"):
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
    for d in body_nodes(fn):
        target = d.get("e") if d.get("k") == "unary" and d.get("op") == "delete" else \
            d.get("target") if d.get("k") == "assign" else None
        if target and target.get("k") == "member":
            key = _key_of(target)
            unread = unread or key is None
            removed.add(key)
    for d in body_nodes(fn):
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
                for d in body_nodes(fn):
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
            for d in body_nodes(fn):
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
        self.guard_shown = {}  # label -> the label with what it is given: `requireRole('seller')`
        self.guard_given = {}  # a string a check is given -> its label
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
                            self._show(item.get("callee") or item, item.get("args"))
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
                    self._show(d.get("callee") or {}, d.get("args"))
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

    def _show(self, callee, args):
        given = [repr(a.get("v")) if a.get("k") == "str" else render(a) for a in args or []
                 if a.get("k") in ("str", "name", "member")]
        self.guard_given.update({a.get("v"): render(callee) for a in args or [] if a.get("k") == "str"})
        if given:
            self.guard_shown[render(callee)] = f"{render(callee)}({', '.join(given)})"

    def role_guards(self) -> str:
        """Every role check by name in front of the route, each with what it is given."""
        found: dict = {}  # the login engine names `requireRole(...)`, the route `requireRole`: one check
        for t in self.guard_texts:
            if _GUARD_WORDS.search(t or ""):
                name = t.split("(")[0]
                name = self.guard_given.get(name, name)
                found[name] = self.guard_shown.get(name) or (name if name != t.split("(")[0] else t)
        return " and ".join(f"`{shown}`" for shown in found.values())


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
