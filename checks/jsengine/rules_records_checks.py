"""What a condition has to say before it counts as an ownership check: that the user it reads is who they
are and not what they may do, that the other side is the record that is used, that nothing joined to it lets
others through, and that a helper which refuses is waited for.
"""
from __future__ import annotations

import copy
import re
from typing import Optional

from checks.jsengine.exprs import text as render
from checks.jsengine.ir import _walk, body_nodes, iter_calls
from checks.jsengine.taint_tables_records import READS
from checks.jsengine.rules_records_common import (_GUARD_WORDS, _PERMISSION_CALL, _ROLE_FIELD, _OWNER_FIELD, _ID_KEY,
                                                  _method, _access, _root_of, _state, Code, Where)

_SENDS = {"json", "send", "jsonp"}
# what a user belongs to, or is, beside the names the schemas of owners go by
_PARTY = re.compile(r"(?i)company|shop|store|merchant|vendor|client|business|clinic|school|household|family|"
                    r"patient|student|doctor|driver")
# fields that say who someone is, and fields of a record that name a person or point at a record
_WHO = re.compile(r"^(?i:_?id|sub|uid|email|username|name|login|phone|handle|wallet|me|decoded|principal|claims|"
                  r"payload)$|[a-z0-9](Id|ID|Ids)$|_ids?$")
_WHOSE = re.compile(r"^(?i:_?id|sub|uid|email|username|by|sender|recipient|receiver|assignee|assigned_?to|reviewer|"
                    r"patient|student|doctor|teacher|vendor|host|guest|participants?|driver|rider|client|manager|"
                    r"employee|reporter)s?$|[a-z0-9](Id|ID|Ids|By)$|_(ids?|by)$")
# a field of a record that says, as a whole word, that someone owns it: not `membersOnly`
_OWNER_WHOLE = re.compile(r"(?i)^(user|owner|tenant|account|organi[sz]ation|org|author|creator|created_?by|member|"
                          r"customer|workspace|team|seller|buyer|uid)s?(_?ids?)?$")
_CONVERSIONS = {"toString", "valueOf", "toHexString", "str"}
_WRAPPERS = {"String", "Number", "parseInt", "ObjectId"}


def _plain(e):
    """The value without the conversions around it: `String(o.owner)`, `o.owner.toString()`, `+id`."""
    for _ in range(8):
        if not isinstance(e, dict):
            break
        k = e.get("k")
        callee = e.get("callee") or {}
        if k in ("await", "unary"):
            e = e.get("e")
        elif k == "call" and _method(e) in _CONVERSIONS and callee.get("k") == "member":
            e = callee.get("obj")
        elif k in ("call", "new") and _method(e) in _WRAPPERS and e.get("args"):
            e = e["args"][0]
        else:
            break
    return e


def _field(code: Code, fn, e, depth=0) -> Optional[str]:
    """The last field a value is read from, None when it is a whole object."""
    e = _plain(e)
    if not isinstance(e, dict) or depth > 5:
        return None
    k = e.get("k")
    if k == "member":
        key = e.get("prop") or (e.get("computed") or {}).get("v")
        return key if isinstance(key, str) else _field(code, fn, e.get("obj"), depth + 1)
    if k == "call":
        args = e.get("args") or []
        if _method(e) == "get" and args and args[0].get("k") == "str":
            return args[0]["v"]
        return _field(code, fn, (e.get("callee") or {}).get("obj"), depth + 1)
    if k != "name":
        return None
    found = code.lookup(fn, e.get("id"))
    if not found:
        return None
    what, owner, got = found
    if what == "param":
        path = [x for x in got[1] if isinstance(x, str)]
        return path[-1] if path else None
    value, keys = got[0]
    if keys:
        names = [x for x in keys if isinstance(x, str)]
        return names[-1] if names else None
    if (_plain(value) or {}).get("k") in ("member", "name"):
        return _field(code, owner, value, depth + 1)
    return None


def _user_side(code: Code, fn, e) -> str:
    """"who" when the side of the user says who they are, "role" when it says what they may do, else "other"
    (their status, an address, a token)."""
    field = _field(code, fn, e)
    if field is None:
        return "who"
    if _ROLE_FIELD.search(field) and not re.search(r"(Id|_id)s?$", field):
        return "role"
    return "who" if _WHO.search(field) or _OWNER_FIELD.search(field) or _PARTY.search(field) else "other"


def _called_by(where: Where, helper, caller, call) -> Where:
    """The route as seen from one call: the helper's parameters are what this call gives it, and no other."""
    out = copy.copy(where)
    out.seen, out.callers = {}, {**where.callers, helper.id: [(caller, call)]}
    return out


def _traced(code: Code, where: Where, fn, e, keys: set, depth=0, seen=None, via=0) -> bool:
    """Is `e` the key the request names, or read from a record loaded by it, or by a field of such a record?"""
    seen = set() if seen is None else seen
    if not isinstance(e, dict) or depth > 8:
        return False
    for d in _walk(e):
        k = d.get("k")
        if k not in ("name", "member", "call"):
            continue
        if where.client_read(fn, d) in keys:
            return True
        if k == "member" and _root_of(d) in ("req", "request", "ctx", "res", "c"):
            # `req.order`, put there by a middleware
            path = render(d)
            for g in where.fns:
                for x in body_nodes(g):
                    if x.get("k") in ("assign", "assignx") and render(x.get("target") or {}) == path \
                            and (g.id, path) not in seen:
                        seen.add((g.id, path))
                        if _traced(code, where, g, x.get("value"), keys, depth + 1, seen, via):
                            return True
        elif k == "call":
            for t in code.called(fn, d):
                if (t.id, "return", id(d)) not in seen:
                    seen.add((t.id, "return", id(d)))
                    inside = _called_by(where, t, fn, d)
                    if any(_traced(code, inside, t, r.get("e"), keys, depth + 1, seen, id(d))
                           for r in body_nodes(t) if r.get("k") == "return"):
                        return True
        elif k == "name" and d.get("id") not in ("req", "request", "res", "next", "ctx"):
            found = code.lookup(fn, d.get("id"))
            if not found or (found[1].id, d.get("id"), via) in seen:
                continue
            seen.add((found[1].id, d.get("id"), via))
            what, owner, got = found
            if what == "var":
                if any(_traced(code, where, owner, value, keys, depth + 1, seen, via) for value, _ in got):
                    return True
                continue
            given = where.arguments(owner, got[0])
            if any(_traced(code, where, c, a, keys, depth + 1, seen, via) for c, a in given):
                return True
            if not given:  # a callback is given what the call it is written in answers
                for outer in code.chain(owner)[1:2]:
                    for c in iter_calls(outer):
                        if any(a.get("k") == "func" and a.get("ref") == owner.id for a in c.get("args") or []) \
                                and _traced(code, where, outer, c, keys, depth + 1, seen, via):
                            return True
    return False


def _walked(code: Code, where: Where, fn, e) -> tuple:
    """(function, list) that a callback's own name is an element of: `members.some((m) => ..)`."""
    found = (e or {}).get("k") == "name" and code.lookup(fn, e.get("id"))
    if not found or found[0] != "param" or found[2][1] or where.arguments(found[1], found[2][0]):
        return fn, e
    for outer in code.chain(found[1])[1:2]:
        for call in iter_calls(outer):
            if any(a.get("k") == "func" and a.get("ref") == found[1].id for a in call.get("args") or []):
                return outer, (call.get("callee") or {}).get("obj") or e
    return fn, e


def _anchors(code: Code, where: Where, access) -> set:
    """The records the filter of what is used leads to or from: by their `id`, or by a field of theirs that is
    the id picked. A check of one of them is a check of the record used; a shared field such as a category
    is no link."""
    out = set()
    for column, value, f in () if access.alternative else access.keys:
        value = _plain(value) or {}
        if where.client_read(f, value) is None:
            if value.get("k") == "member":
                prop = value.get("prop") or ""
                if prop in ("id", "_id") or column in ("", "id", "_id", "pk") and _ID_KEY.search(prop):
                    out.add(render(value.get("obj") or {}))
            elif value.get("k") == "name":
                out.add(value.get("id"))
    for g in where.fns:
        for d in body_nodes(g):
            if d.get("k") in ("assign", "assignx") and render(d.get("target") or {}) in out:
                out.add(render(d.get("value") or {}))
    return out


def _same_record(code: Code, where: Where, fn, other, keys: set, side: str, anchors=frozenset()) -> str:
    """What comparing the user with `other` says about the record: "tie", "unclear" or "no"."""
    read = where.client_read(fn, other)
    if read is not None:  # `req.user.orders.includes(req.params.id)`
        return "tie" if read in keys else "no"
    other = _plain(other)
    # of anything else of theirs, only a list of the records that are theirs says something: `..includes(o._id)`
    if side == "other" and _field(code, fn, other) not in ("id", "_id"):
        return "no"
    root = _root_of(other)
    if root in (None, "undefined", "process", "config") or not code.lookup(fn, root) \
            and root not in ("req", "request", "ctx", "res"):
        return "no"  # a constant, `Date`, a name that is not found
    fn, other = _walked(code, where, fn, other)
    other = _plain(other) or {}
    holder = render(other.get("obj") or {}) if other.get("k") == "member" else ""
    if holder not in anchors and not _traced(code, where, fn, other, keys):
        return "unclear"
    field = _field(code, fn, other)
    if field is None:
        return "unclear"
    return "tie" if _WHOSE.search(field) or _OWNER_FIELD.search(field) or _PARTY.search(field) else "unclear"


def _passes(way, fn, s) -> Optional[bool]:
    """What the condition of `s` is for those who get through, None when that cannot be told."""
    if s.get("k") == "return":
        return True
    if s.get("k") == "cond" or fn.id in way.lines or way.in_front(fn):
        return way.needs(fn, s)
    then = any(x.get("k") in ("throw", "return") for x in _walk(s.get("then") or []))
    other = any(x.get("k") in ("throw", "return") for x in _walk(s.get("else") or []))
    return None if then == other else other


def _ensures(e, value: bool, ties) -> bool:
    """Is one of the leaves that `ties` accepts certainly there when the condition `e` is `value`?"""
    if not isinstance(e, dict):
        return False
    k, op = e.get("k"), e.get("op")
    if k == "unary" and op == "!":
        return _ensures(e.get("e"), not value, ties)
    if k == "bin" and op in ("&&", "||"):
        sides = [_ensures(e.get("l"), value, ties), _ensures(e.get("r"), value, ties)]
        # `a && b` that holds gives both, one that does not only says that one of them fails
        return any(sides) if value == (op == "&&") else all(sides)
    if k == "bin" and op in ("==", "===", "!=", "!=="):
        for inner, other in ((e.get("l"), e.get("r")), (e.get("r"), e.get("l"))):
            if (other or {}).get("k") == "bool":
                same = bool(other.get("v")) == (op in ("==", "==="))
                return _ensures(inner, value == same, ties)
    return ties(e, value)


def _exempt(code: Code, where: Where, way, fn, leaf, value: bool, keys: set) -> bool:
    """May what is joined to an ownership check let someone through without harm: a role or a permission, a
    membership that was looked up, or there being no record (or no user) at all?"""
    for d in _walk(leaf):
        if d.get("k") == "member" and _ROLE_FIELD.search(d.get("prop") or "") and where.is_user(fn, d.get("obj")):
            return True
        if d.get("k") == "call" and (_GUARD_WORDS.search(_method(d)) or _PERMISSION_CALL.search(_method(d))):
            return True
    if value:
        found = leaf.get("k") == "name" and code.lookup(fn, leaf.get("id"))
        if found and found[0] == "var":
            for made, _ in found[2]:
                for c in _walk(made or {}):
                    if c.get("k") == "call" and _method(c) in READS:
                        access = _access(code, found[1], c)
                        # a membership counts for the record it was looked up with, not one the client picks
                        if access and any(where.is_user(f, v) for _, v, f in access.keys) and any(
                                not where.is_user(f, v) and _traced(code, where, f, v, keys)
                                for _, v, f in access.keys):
                            return True
        return False
    if leaf.get("k") not in ("name", "member"):
        return False
    if where.is_user(fn, leaf):
        return _state(way.entry.route) == "protected" and _field(code, fn, leaf) in (None, "user")
    if leaf.get("k") == "member" and not _OWNER_WHOLE.search(leaf.get("prop") or ""):
        return False
    return _traced(code, where, fn, leaf, keys)


def _is_statement(fn, call) -> bool:
    """Is the call a statement of its own, so that what it answers is thrown away?"""
    for s in body_nodes(fn):
        if s.get("k") == "expr":
            e = s.get("e")
            while (e or {}).get("k") == "await":
                e = e.get("e")
            if e is call:
                return True
    return False


def _shown(e) -> str:
    """A condition about as it is written."""
    if not isinstance(e, dict):
        return "?"
    k = e.get("k")
    if k == "bin":
        return f"{_shown(e.get('l'))} {e.get('op')} {_shown(e.get('r'))}"
    if k == "unary":
        return f"{e.get('op')}{_shown(e.get('e'))}"
    if k == "call":
        return f"{render(e.get('callee') or {})}({', '.join(_shown(a) for a in e.get('args') or [])})"
    if k == "num":
        return str(e.get("v"))
    if k == "member" and e.get("prop") is not None:
        return f"{_shown(e.get('obj'))}.{e['prop']}"
    return render(e)


def _around(body, node, path=()) -> Optional[tuple]:
    """(`if` statement, its branch) of every `if` that the statement holding `node` is written in."""
    for s in body or []:
        if not isinstance(s, dict) or not any(x is node for x in _walk(s)):
            continue
        inner = [(k, s.get(k)) for k in ("then", "else", "body", "catch", "finally")]
        inner += [("case", c.get("body")) for c in s.get("cases") or []]
        for key, block in inner:
            if isinstance(block, list):
                got = _around(block, node, path + (((s, key),) if s.get("k") == "if" else ()))
                if got is not None:
                    return got
        return path
    return None


def _on_every_path(code: Code, where: Where, way, fn, node, keys: set, target, depth=0) -> bool:
    """Is the check at `node` run on every path that reaches `target`? An `if` around it, or around the call of
    the helper that holds it, lets a path past: that is well only when the write is skipped with it, or when
    those who pass it by are let through anyway."""
    for s, branch in _around(fn.body, node) or ():
        other = s.get("else" if branch == "then" else "then")

        def has(body):
            return way._has(body, fn) or any(x is target for x in _walk(body or []))
        if has(s.get(branch)):
            if has(other):
                return False
            continue
        if not _ensures(s.get("cond"), branch != "then",
                        lambda leaf, value: _exempt(code, where, way, fn, leaf, value, keys)):
            return False
    if fn.id in way.lines or way.in_front(fn):
        return True
    callers = where.callers.get(fn.id, ())
    return not callers or depth < 3 and any(
        _on_every_path(code, where, way, c, at, keys, target, depth + 1) for c, at in callers)


def _waited(helper, caller, call) -> bool:
    """Does the caller wait for what an `async` helper answers, or hand it on?"""
    if not helper.is_async:
        return True
    for d in body_nodes(caller):
        k = d.get("k")
        inner = d.get("e") if k in ("await", "return") else \
            (d.get("callee") or {}).get("obj") if k == "call" and _method(d) == "then" else None
        if inner and any(x is call for x in _walk(inner)):
            return True
    return False
