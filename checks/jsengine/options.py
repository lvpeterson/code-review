"""Reading option objects and option variables of library calls (auth tables, verifiers).

An options value is readable only when it resolves to object literals (spreads followed, the
last definition of a key winning) and every first-party variable on the way is a plain value:
nothing in its file changes it or hands it to other code. Cross-file mutation of an exported
object stays a documented limit.
"""
from __future__ import annotations

from checks.jsengine import objuse
from checks.jsengine.bindings import origins, resolve_objects
from checks.jsengine.exprs import hidden_writes
from checks.jsengine.ir import FunctionIR

MAX_DEPTH = 3
UNREADABLE = "__unreadable__"


def walk_parents(node, parent=None, grand=None):
    """(node, parent, grandparent) for every dict under `node`, in source order; lists are
    transparent. A stack, not recursion: source can nest deeper than the recursion limit."""
    stack = [(node, parent, grand)]
    while stack:
        node, parent, grand = stack.pop()
        if isinstance(node, dict):
            yield node, parent, grand
            stack.extend((v, node, parent) for v in reversed(list(node.values())) if isinstance(v, (dict, list)))
        elif isinstance(node, list):
            stack.extend((v, parent, grand) for v in reversed(node))


def plain_use(model, file, g: FunctionIR, n, parent, grand) -> bool:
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


def plain_value(model, file: str, name: dict) -> bool:
    """A first-party variable is readable only when every reference to it in its file is a
    plain use (see `plain_use`); with its single definition (checked where the value is
    resolved) that means nothing can have changed it. Anything else is unreadable, which
    callers treat as weak. Changes made to an exported object from another file are not
    seen: a documented limit."""
    sym = name.get("sym")
    f = model.ir.get(file)
    if not sym or sym.startswith("npm:") or f is None:
        return True
    for g in f.functions:
        for n, parent, grand in walk_parents(g.body):
            if n.get("k") == "name" and n.get("sym") == sym:
                if not plain_use(model, file, g, n, parent, grand):
                    return False
    return True


def option_sets(model, file, expr, fn, depth=0):
    """Possible key -> value-expr maps of an options expression, spreads followed and the
    last definition of a key winning; None for a map that could not be read in full. A
    variable that is not plainly used yields the marker key `__unreadable__`."""
    # options held anywhere but in a literal written in place may be changed where the engine did not look
    if (expr.get("k") != "obj" and hidden_writes(model)) or (
            expr.get("k") == "name" and not plain_value(model, file, expr)):
        return [{UNREADABLE: expr}]
    out = []
    for origin, lit in resolve_objects(model, file, expr, fn):
        if lit is None or lit.get("k") != "obj":
            out.append(None)
            continue
        if origin.holder is not None and objuse.changed(model, origin.holder):
            out.append({UNREADABLE: expr})  # changed after it is created, here or in a file that imports it
            continue
        cur: list = [{}]
        for pr in lit.get("props") or []:
            if pr.get("spread"):
                subs = option_sets(model, file, pr.get("value") or {}, fn, depth + 1) \
                    if depth < MAX_DEPTH else [None]
                cur = [None if c is None or sub is None else {**c, **sub} for c in cur for sub in subs]
            elif pr.get("key") is None:
                cur = [None for _ in cur]  # computed key: anything may be set
            else:
                cur = [None if c is None else {**c, pr["key"]: pr.get("value")} for c in cur]
        out += cur
    return out
