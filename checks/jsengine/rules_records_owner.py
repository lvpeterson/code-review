"""JS-AUTHZ-004, ownership of a record named by the request. Code cannot show that a record is not meant to be
shared, or that no layer elsewhere scopes it, so every finding is REVIEW and says what was looked for. It is
high for a write or delete by the id alone of a record whose schema names who it belongs to.
"""
from __future__ import annotations

import re
from typing import NamedTuple, Optional

from checks.jsengine.exprs import pattern_names, text as render
from checks.jsengine.findings import js_finding
from checks.jsengine.ir import _walk, body_nodes, iter_calls
from checks.jsengine.taint_tables_records import OWNERSHIP_RULE, READS
from checks.jsengine.rules_records_checks import (_passes, _ensures, _exempt, _waited, _user_side, _same_record,
                                                  _traced, _anchors, _on_every_path,
                                                  _is_statement, _shown, _SENDS)
from checks.jsengine.rules_records_common import (_GUARD_WORDS, _PERMISSION_CALL, _ID_KEY, _LISTED, _ROLE_FIELD,
                                                  _method, _links, _OWNER_FIELD, Code, Where, Access, _chain_of,
                                                  _access, _is_record, Schemas, _state, _name, Entry, _root_of)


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
    """(left, right, matches, node) of each comparison in a condition: `matches` when the condition holds as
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
                return [(holder, args[0], matches != negated, e)] if args else []
        if op in _COMPARE:
            matches = op in ("==", "===")
            for value, other in ((left, right), (right, left)):
                if (other or {}).get("k") == "bool":  # `a.equals(b) === false`
                    return _comparisons(value, negated != (matches != bool(other.get("v"))))
            out.append((left, right, matches != negated, e))
    elif k == "call" and _method(e) in _FINDS:
        holder = (e.get("callee") or {}).get("obj") or {}
        args = e.get("args") or []
        if args:
            out.append((holder, e if args[0].get("k") == "func" else args[0], not negated, e))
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


def _exits(body, front=False) -> Optional[str]:
    """"throw" or "return" when the block goes no further. Sending a response alone does not stop it, and
    `next(err)` stops only a middleware `front` of the route from handing the request on."""
    for s in _walk(body or []):
        k = s.get("k")
        if k == "throw":
            return "throw"
        if k == "call":
            name, callee = _method(s), s.get("callee") or {}
            if name in ("throw", "abort") or front and name == "next" and s.get("args") \
                    or callee.get("k") == "name" and name in ("redirect", "notFound", "forbidden", "unauthorized"):
                return "throw"
    return "return" if any(s.get("k") == "return" for s in _walk(body or [])) else None


_ANY_LINE = 10 ** 9
_ANSWERS = _SENDS | {"render", "end", "write", "sendFile", "format"}
_REPLIES = {"res", "reply", "response"}


def _answers(call) -> bool:
    """Can the call put something into the response?"""
    root = re.split(r"[.(]", render(call.get("callee") or {}))[0]
    return _method(call) in _ANSWERS or root in _REPLIES or any(a.get("id") in _REPLIES for a in call.get("args") or [])


def _mentions(e, names: set) -> bool:
    return any(x.get("k") == "name" and x.get("id") in names for x in _walk(e or {}))


def _built_from(fn, names: set) -> set:
    """The names, and every name that is given something of them: copies, parts, objects that hold them."""
    out = set(names)
    for _ in range(6):
        before = len(out)
        for d in body_nodes(fn):
            k = d.get("k")
            if k == "var" and _mentions(d.get("init"), out):
                out |= {d.get("name")} | {n.get("id") for n, _, _ in pattern_names(d.get("pattern"))}
            elif k in ("assign", "assignx") and _mentions(d.get("value"), out):
                out.add(_root_of(d.get("target")))
            elif k == "call" and _method(d) in ("push", "unshift", "set", "add", "assign") \
                    and any(_mentions(a, out) for a in d.get("args") or []):
                out.add(_root_of((d.get("callee") or {}).get("obj")))
                out |= {a.get("id") for a in (d.get("args") or [])[:1]}
        out -= {None, *_REPLIES}
        if len(out) == before:
            break
    return out


class Way:
    """What stands between a route and one write: which conditions decide whether it is reached."""

    def __init__(self, where: Where, entry, at, write: Optional[dict], records=()):
        self.where, self.entry = where, entry
        # a record that is only read reaches the client where it is sent
        self.records = set() if write else set(records)
        first = {_at(write)} if write else {(_ANY_LINE, None)}
        self.lines = {at.id: first}  # function -> (line, column) of the write, or of the calls that reach it
        front = [at]
        while front:
            fn = front.pop()
            for caller, call in where.callers.get(fn.id, ()):
                if caller.id not in self.lines:
                    self.lines[caller.id] = set()
                    front.append(caller)
                if caller.id != at.id:
                    # a record that is only read may be refused after it was loaded, at any place
                    self.lines[caller.id].add(_at(call) if write else (_ANY_LINE, None))

    def last(self, fn) -> int:
        return max((line for line, _ in self.lines[fn.id]), default=_ANY_LINE)

    def in_front(self, fn) -> bool:
        return fn.id in self.entry.guard_fns

    def before(self, fn, line: int, depth=0) -> bool:
        """Does this place in `fn` run before the write?"""
        if self.in_front(fn):
            return True
        if fn.id in self.lines:
            return line <= self.last(fn)
        callers = self.where.callers.get(fn.id, ())
        if not callers:
            return True
        return depth < 4 and any(self.before(c, call.get("line", 0), depth + 1) for c, call in callers)

    def _has(self, body, fn) -> bool:
        calls = [d for d in _walk(body or []) if d.get("k") == "call"]
        if any(_at(d) in self.lines.get(fn.id, ()) for d in calls):
            return True
        return self.in_front(fn) and any(_method(d) == "next" and not d.get("args") for d in calls)

    def _sends(self, body, built: set) -> set:
        """The places in `body` that send or return something built from the record that was read."""
        out = set()
        for d in _walk(body or []):
            k = d.get("k")
            if k == "call" and _answers(d):
                given = d.get("args") or []
            elif k == "return":
                given = [d.get("e")]
            elif k == "assign" and render(d.get("target") or {}) in ("ctx.body", "ctx.response.body"):
                given = [d.get("value")]
            else:
                continue
            if any(_mentions(a, built) for a in given):
                out.add(id(d))
        return out

    def needs(self, fn, s) -> Optional[bool]:
        """What the test of `s` must be for the write to be reached: True or False, None when the write
        is reached either way or that cannot be told."""
        then, other = s.get("then"), s.get("else")
        if self.records:
            built = _built_from(fn, self.records)
            yes, no = self._sends(then, built), self._sends(other, built)
            if bool(yes) != bool(no) and not self._sends(fn.body, built) - yes - no:
                return bool(yes)
        inside, outside = self._has(then, fn), self._has(other, fn)
        if inside != outside:
            return inside
        if s.get("k") != "if" or inside:
            return None
        front = self.in_front(fn)
        left, right = bool(_exits(then, front)), bool(_exits(other, front))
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
        for s in body_nodes(fn):
            k = s.get("k")
            if k in ("if", "cond"):
                test = s.get("cond") if k == "if" else s.get("test")
                if self.before(fn, s.get("line", call.get("line", 0))) and any(
                        self.needs(fn, s) == (read == matches) for read in _uses(test, call, names)):
                    return True
            elif k == "call" and _at(s) in self.lines.get(fn.id, ()) and s is not call:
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
    unclear: Optional[int]  # the line of a comparison with the user that may or may not be about the record


def _decides(way: Way, fn, s, matches: bool) -> bool:
    """Does the comparison in `s` keep the write to the records that are the user's?"""
    if s.get("k") == "return":
        if fn.id in way.entry.guard_fns:
            return matches
        return any(_waited(fn, c, at) and way.controls(c, at, matches)
                   for c, at in way.where.callers.get(fn.id, ()))
    if fn.id in way.lines or way.in_front(fn):
        return way.holds(fn, s, matches) and way.before(fn, s.get("line", 0))
    # a helper: what throws stops the caller too, what only returns must be looked at
    if not all(_waited(fn, c, at) for c, at in way.where.callers.get(fn.id, ())):
        return False  # an `async` helper that is not awaited stops nothing
    then, other = _exits(s.get("then")), _exits(s.get("else"))
    refuses = then if not matches else other
    if refuses == "throw":
        return way.before(fn, s.get("line", 0))
    return bool(refuses) and any(way.controls(c, at, True) or way.controls(c, at, False)
                                 for c, at in way.where.callers.get(fn.id, ()))


_TESTS = ("if", "return", "cond")


def _looked_at(fn, only_tests):
    """The nodes of `fn` in order; those that hold no test are left out once `only_tests` says so."""
    nodes = body_nodes(fn)
    for at, s in enumerate(nodes):
        if only_tests():
            tests = fn.__dict__.get("_tests")
            if tests is None:
                tests = fn.__dict__["_tests"] = [(i, x) for i, x in enumerate(nodes) if x.get("k") in _TESTS]
            yield from (x for i, x in tests if i >= at)
            return
        yield s


def _ties(code: Code, where: Where, entry: Entry, keys: set, way: Way, anchors: set, target) -> Ties:
    tied, role, unread, hidden, user_seen, unclear = [], None, None, None, False, None
    # a login check reads the user too; only what the handler runs counts as looking at them
    own = {fn.id for fn in code.reach([where.handler])}
    for fn in where.fns:
        for s in _looked_at(fn, lambda f=fn: f.id not in own or user_seen):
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
            # a role check counts only when it decides whether the write is reached, on every path
            def refusing():
                return (_decides(way, fn, s, True) or _decides(way, fn, s, False)) \
                    and _on_every_path(code, where, way, fn, s, keys, target)
            if k == "if" and cond:
                # `if (!req.user.isAdmin) return ..`: a role check, with no comparison in it
                if any(d.get("k") == "member" and _ROLE_FIELD.search(d.get("prop") or "")
                       and where.is_user(fn, d.get("obj")) for d in _walk(cond)) and refusing():
                    role = role or f"`{_shown(cond)}`"
                # `if (!isAdmin(req.user)) return ..`
                for c in _walk(cond):
                    if c.get("k") == "call" and c.get("args") and not code.called(fn, c) \
                            and _GUARD_WORDS.search(_method(c)) and not _PERMISSION_CALL.search(_method(c)) \
                            and refusing():
                        role = role or f"`{_shown(c)}`"
            found, ties = [], {}  # the comparisons that may tie; node -> what it is when the two are the same
            for left, right, matches, node in _comparisons(cond) if cond else ():
                pairs = [(fn, left, fn, right, matches)]
                for a in (right or {}).get("args") or []:
                    f = code.function(a.get("ref")) if a.get("k") == "func" else None
                    if f:  # `members.some(m => m.id === user.id)`
                        pairs = [(f, x, f, y, matches == inner) for d in body_nodes(f) if d.get("k") == "return"
                                 for x, y, inner, _ in _comparisons(d.get("e"))]
                for lf, x, rf, y, same in pairs:
                    lu, ru = where.is_user(lf, x), where.is_user(rf, y)
                    if lu == ru:
                        continue
                    mine, me, other, of = (x, lf, y, rf) if lu else (y, rf, x, lf)
                    kind = (other or {}).get("k")
                    side = _user_side(code, me, mine)
                    if side == "role":
                        if refusing():
                            role = role or f"`{_shown(cond)}`"
                    elif kind in ("name", "member", "call", "unary"):
                        verdict = _same_record(code, where, of, other, keys, side, anchors)
                        if verdict == "tie":
                            found.append(same)
                            ties[id(node)] = _comparisons(node)[0][2]
                        elif verdict == "unclear":
                            unclear = unclear or s.get("line", 0)
            if found:
                need = _passes(way, fn, s)
                if need is None or _ensures(cond, need, lambda leaf, value: ties.get(id(leaf)) == value
                                            or _exempt(code, where, way, fn, leaf, value, keys)):
                    if any(_decides(way, fn, s, same) for same in found):
                        if _on_every_path(code, where, way, fn, s, keys, target):
                            tied.append((fn, s.get("line", 0)))
                        else:
                            unclear = unclear or s.get("line", 0)
                else:
                    unclear = unclear or s.get("line", 0)
        for c in iter_calls(fn):
            name = _method(c)
            args = c.get("args") or []
            label = render(c.get("callee") or {})
            called = code.called(fn, c)
            if not called and args and (_PERMISSION_CALL.search(name) or _PERMISSION_CALL.search(label.split(".")[0])):
                unread = unread or label
            elif not called and args and _GUARD_WORDS.search(name) and _is_statement(fn, c) \
                    and way.before(fn, c.get("line", 0)) \
                    and _on_every_path(code, where, way, fn, c, keys, target):
                role = role or f"`{_shown(c)}`"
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
                                and _traced(code, where, f, v, keys) for _, v, f in access.keys) \
                        and way.controls(fn, c) and _on_every_path(code, where, way, fn, c, keys, target):
                    tied.append((fn, c.get("line", 0)))
    return Ties(tied, role, unread, user_seen, hidden, unclear)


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
    check: str = ""  # the role check in front of the route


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
    for d in body_nodes(fn):
        k = d.get("k")
        value = d.get("init") if k == "var" else d.get("value") if k in ("assign", "assignx") else None
        if value and any(x is call for x in _walk(value)):
            if k == "var":
                out += [d["name"]] if d.get("name") else [n.get("id") for n, _, _ in pattern_names(d.get("pattern"))]
            elif (d.get("target") or {}).get("k") == "name":
                out.append(d["target"].get("id"))
    return out


def _at(call) -> tuple:
    return call.get("line", 0), call.get("col")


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
            return "write", c
        if on and name in ("remove", "destroy", "deleteOne", "delete", "softRemove") \
                or given and name in ("remove", "softRemove"):
            return "delete", c
    return None


def _table_of(call) -> str:
    """The table of a query chain: `knex('orders')`, `db.delete(orders)`, `.from(orders)`."""
    for c in _links(call):
        args = c.get("args") or []
        if args and (_method(c) in ("from", "delete", "update", "insert", "knex", "into", "table")):
            return args[0].get("v") or args[0].get("id") or ""
    return ""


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
        write = later[1] if later else call if op != "read" else None  # None: it is only read
        way = Way(where, entry, fn, write, _names_of(fn, call))
        ties = _ties(code, where, entry, {read for _, read in reads}, way, _anchors(code, where, access),
                     write or call)
        if ties.tied:
            continue
        route = entry.route
        state = _state(route)
        notes, group = [], None
        role = entry.role_guards() or ties.role
        if role:
            group = ("role",)
        if ties.unclear and not role:
            notes.append(f"A comparison with the user at line {ties.unclear} may be meant as the check, but it was "
                         "not shown to keep this record to its owner")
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
        out.append(Item(severity, op, label, ". ".join(notes), reads[0][1], file, line, route, group, role or ""))
    return out


_ONE_NOTE = 12  # routes that one note for the whole app names and stays readable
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
    behind = groups.get(("role",), [])
    if len(behind) > _ONE_NOTE:  # too long to read: one note for each file of routes
        del groups[("role",)]
        for i in behind:
            groups.setdefault(("role", i.route.file), []).append(i)
    out = []
    for key, found in groups.items():
        i = max(found, key=lambda x: (_HIGH[x.severity], _RANK[x.op]))
        done, verb = _VERB[i.op]
        text = (f"A record of {i.model} is {done} by `{i.key}`. No filter on the signed-in user, and no comparison "
                "with them that stops the request, was found that ties the record to them, in the handler, the "
                f"middleware in front of it or what they call. Check that one user cannot {verb} another's record "
                "by changing the id.")
        if key[0] == "role":
            checks: dict = {}
            for x in found:
                checks.setdefault(x.check, []).append(f"{_name(x.route)} ({x.file}:{x.line})")
            listed = "; ".join(f"behind {check or 'no check in particular'}: {', '.join(dict.fromkeys(names))}"
                               for check, names in checks.items())
            many = f"The same on {len(found)} routes" if len(found) > 1 else "The route is"
            text += (f" {many} behind an admin or role check, each with its own: {listed}. If a check lets through only people who may use every record, this is as intended.")
        elif len(found) > 1:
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
