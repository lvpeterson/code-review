"""What a condition says about the values it reads.

`narrow(cond, lookup)` gives, for the branch where the condition is true and for the one where it is
false, what is then known: ("fixed", path) the value is one of a fixed set, ("text", path) it is a
string, ("checked", path) something was tested about it that the engine cannot prove to limit it.
A test of presence, type or length is none of these.

A path is (name expression, property names); `lookup(path)` gives the value there now.
"""
from __future__ import annotations

from checks.jsengine import taint_values as V
from checks.jsengine.exprs import prop_of
from checks.jsengine.ir import iter_exprs

_EMPTY = ("null", "undefined")


def path_of(e) -> tuple | None:
    """(name expr, ('a', 'b')) for `name.a.b`, through `await` and string-literal keys."""
    props = []
    while isinstance(e, dict):
        k = e.get("k")
        if k == "await":
            e = e.get("e")
        elif k == "member" and prop_of(e) is not None:
            props.append(prop_of(e))
            e = e.get("obj")
        elif k == "name":
            return e, tuple(reversed(props))
        else:
            return None
    return None


def _literal(e) -> bool:
    return e.get("k") in ("str", "num")


def _is_empty(e) -> bool:
    return e.get("k") == "null" or e.get("k") == "name" and e.get("id") == "undefined"


def constant_collection(v: V.Val) -> bool:
    """An object, array or set whose members are all written in the code."""
    if not v.closed:
        return False
    traces, unk = V.flatten(v)
    return not traces and unk is None


def narrow(cond: dict, lookup, value_of) -> tuple[list, list]:
    """(facts when `cond` is true, facts when it is false). `value_of(expr)` evaluates a list or table."""
    negated = False
    while cond.get("k") == "unary" and cond.get("op") == "!":
        cond, negated = cond.get("e") or {}, not negated
    k, op = cond.get("k"), cond.get("op")
    if k == "bin" and op in ("&&", "||"):
        lt, lf = narrow(cond["l"], lookup, value_of)
        rt, rf = narrow(cond["r"], lookup, value_of)
        if op == "&&":
            true, false = lt + rt, _either(lf, rf)
        else:
            true, false = _either(lt, rt), lf + rf
    else:
        true, false = _atom(cond, lookup, value_of)
    return (false, true) if negated else (true, false)


def _either(a: list, b: list) -> list:
    """What is known when one of two conditions holds: only what both say; what was only tested stays
    a test."""
    keys = {_key(f) for f in b}
    out = [f for f in a if f[0] != "checked" and _key(f) in keys]
    have = {_key(f) for f in out}
    out += [("checked", f[1]) for f in a + b if _key(f) not in have]
    return out


def _key(fact) -> tuple:
    kind, (name, props) = fact
    return kind, name.get("sym") or name.get("id"), props


def _checked(cond: dict) -> list:
    """Every value the condition reads."""
    out, skip = [], set()
    for e in iter_exprs([cond]):
        if id(e) in skip:
            continue
        if e["k"] == "call" and (e.get("callee") or {}).get("k") == "member":
            skip.add(id(e["callee"]))
            target = path_of(e["callee"].get("obj"))
            if target:
                out.append(("checked", target))
                skip.update(id(x) for x in iter_exprs([e["callee"]]))
            continue
        if e["k"] in ("name", "member"):
            p = path_of(e)
            if p:
                out.append(("checked", p))
                skip.update(id(x) for x in iter_exprs([e]))
    return out


def _atom(cond: dict, lookup, value_of) -> tuple[list, list]:
    k, op = cond.get("k"), cond.get("op")
    if k in ("name", "member"):
        p = path_of(cond)
        if p is None:
            return _both(_checked(cond))
        v = lookup(p)
        # a test of the answer some call gave about the request is a test of the request
        if any(t.doubts for t in V.flatten(v)[0].values()):
            return _both([("checked", p)])
        return [], []
    if k == "bin" and op in ("===", "==", "!==", "!="):
        true, false = _compare(cond["l"], cond["r"])
        if true is None:
            return _both(_checked(cond))
        return (false, true) if op.startswith("!") else (true, false)
    if k == "bin" and op in ("<", ">", "<=", ">="):
        for side, other in ((cond["l"], cond["r"]), (cond["r"], cond["l"])):
            if side.get("k") == "call" and prop_of(side.get("callee") or {}) == "indexOf" and other.get("k") in ("num", "unary"):
                found = _in_list(side["callee"].get("obj"), (side.get("args") or [{}])[0], value_of)
                if found:
                    return (found, []) if op in (">", ">=") else ([], found)
        if any(prop_of(s) == "length" for s in (cond["l"], cond["r"])):
            return [], []
        return _both(_checked(cond))
    if k == "call":
        return _call(cond, value_of)
    if k in ("bool", "str", "num", "null"):
        return [], []
    if k == "await":
        return narrow(cond.get("e") or {}, lookup, value_of)
    return _both(_checked(cond))


def _both(facts):
    return list(facts), list(facts)


def _compare(left: dict, right: dict):
    """(facts when equal, facts when not), or (None, None)."""
    for side, other in ((left, right), (right, left)):
        if side.get("k") == "unary" and side.get("op") == "typeof" and other.get("k") == "str":
            p = path_of(side.get("e"))
            if p is None:
                return None, None
            kind = other.get("v")
            if kind in ("number", "boolean", "undefined", "bigint"):
                return [("fixed", p)], []
            return ([("text", p)] if kind == "string" else []), []
        if _is_empty(other):
            return [], []
        if prop_of(side) == "length":
            return [], []
        if side.get("k") == "call" and prop_of(side.get("callee") or {}) == "indexOf":
            return None, None
        if _literal(other):
            p = path_of(side)
            if p is not None:
                return [("fixed", p)], []
        if other.get("k") == "bool":
            p = path_of(side)
            return ([], []) if p is not None else (None, None)
    return None, None


def _in_list(holder, item, value_of) -> list:
    p = path_of(item)
    if p is None or holder is None:
        return []
    keys = holder.get("callee") or {}
    if holder.get("k") == "call" and prop_of(keys) in ("keys", "values") and (keys.get("obj") or {}).get("id") == "Object":
        holder = (holder.get("args") or [{}])[0]
    return [("fixed", p)] if constant_collection(value_of(holder)) else []


def _call(cond: dict, value_of) -> tuple[list, list]:
    callee, args = cond.get("callee") or {}, cond.get("args") or []
    name = prop_of(callee)
    obj = callee.get("obj") or {}
    if name in ("includes", "has") and len(args) == 1:
        found = _in_list(obj, args[0], value_of)
        if found:
            return found, []
    if name == "hasOwnProperty" and len(args) == 1:
        found = _in_list(obj, args[0], value_of)
        if found:
            return found, []
    if name == "hasOwn" and obj.get("id") == "Object" and len(args) == 2:
        found = _in_list(args[0], args[1], value_of)
        if found:
            return found, []
    if name == "call" and prop_of(obj) == "hasOwnProperty" and len(args) == 2:
        found = _in_list(args[0], args[1], value_of)
        if found:
            return found, []
    if name == "isArray" and obj.get("id") == "Array":
        return [], []
    return _both(_checked(cond))
