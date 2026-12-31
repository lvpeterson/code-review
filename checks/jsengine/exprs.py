"""Small helpers over IR expressions, shared by flow.py and the proofs it uses."""
from __future__ import annotations

from contextlib import contextmanager

_FALSY_NAMES = {"undefined"}
_TEST_DIRS = {"__tests__", "__mocks__", "test", "tests", "spec", "specs", "e2e", "cypress"}


def is_test_file(rel: str) -> bool:
    """Test code is not part of the product: what it does proves nothing about the running app."""
    parts = rel.split("/")
    name = parts[-1]
    return any(p in _TEST_DIRS for p in parts[:-1]) or ".test." in name or ".spec." in name


@contextmanager
def proving(model):
    """While authentication is being proven, what a write the engine did not see could change is unknown.
    Route discovery is not proof and reads the code as written, so that no route or mount is lost."""
    before = model.cache.get("js_proving", False)
    model.cache["js_proving"] = True
    try:
        yield
    finally:
        model.cache["js_proving"] = before


def hidden_writes(model, rel: str | None = None) -> bool:
    """While proving: is some product file (or the file `rel`) nested too deeply to be read in full?"""
    if not model.cache.get("js_proving"):
        return False
    if rel is not None:
        f = model.ir.get(rel)
        return bool(f and f.too_deep)
    if "js_hidden_writes" not in model.cache:
        from checks.jsengine.common import unrun  # common imports this module

        model.cache["js_hidden_writes"] = any(f.too_deep and not unrun(model, rel) for rel, f in model.ir.items())
    return model.cache["js_hidden_writes"]


def default_values(pattern):
    """The expressions a parameter pattern evaluates: its default values and computed keys."""
    stack = [pattern]
    while stack:
        p = stack.pop()
        if not isinstance(p, dict):
            continue
        k = p.get("k")
        if k == "assignx":
            yield p.get("value")
            stack.append(p.get("target"))
        elif k == "obj":
            for pr in p.get("props") or []:
                yield pr.get("computed")
                stack.append(pr.get("value"))
        elif k == "arr":
            stack.extend(p.get("items") or [])
        elif k == "spread":
            stack.append(p.get("e"))


def shadowed(props, prop: str) -> bool:
    """May a computed key or a spread that follows the last member `prop` of an object literal replace
    it? A literal computed key is just that key."""
    after = False
    for pr in props or []:
        computed = pr.get("computed")
        literal = computed.get("v") if isinstance(computed, dict) and computed.get("k") == "str" else None
        if literal == prop or computed is None and not pr.get("spread") and pr.get("key") == prop:
            after = False
        elif pr.get("spread") or computed is not None and literal is None:
            after = True
    return after


def binds_own(call, n) -> bool:
    """`n.m.bind(n)`: the object `n` is only made the receiver of its own member."""
    args = call.get("args") or []
    callee = call.get("callee") or {}
    if len(args) != 1 or args[0] is not n or prop_of(callee) != "bind":
        return False
    base, props = chain(callee.get("obj"))
    return len(props) == 1 and is_name(base, n.get("id")) and base.get("sym") == n.get("sym")


def nodes(node):
    """Every dict under `node` (statements and expressions); nested function literals are
    references (`func`), so their bodies are not entered."""
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            yield n
            stack.extend(v for v in n.values() if isinstance(v, (dict, list)))
        elif isinstance(n, list):
            stack.extend(n)


def text(e) -> str:
    """A short source-like rendering of an expression, for reasons shown to the user."""
    if not isinstance(e, dict):
        return "?"
    k = e.get("k")
    if k == "name":
        return e.get("id", "?")
    if k == "member":
        if e.get("prop") is not None:
            return f"{text(e['obj'])}.{e['prop']}"
        c = e.get("computed")
        if isinstance(c, dict) and c.get("k") == "str":
            return f"{text(e['obj'])}[{c.get('v')!r}]"
        return f"{text(e['obj'])}[...]"
    if k == "call":
        args = e.get("args") or []
        if len(args) == 1 and args[0].get("k") == "str":
            return f"{text(e['callee'])}({args[0]['v']!r})"
        return f"{text(e['callee'])}(...)"
    if k == "await":
        return text(e.get("e"))
    if k == "unary":
        return f"{e.get('op')}{text(e.get('e'))}"
    if k == "str":
        return repr(e.get("v", ""))
    if k == "func":
        return "<function>"
    return str(k)


def prop_of(e) -> str | None:
    """The property name of a member expression: `.x`, or a string-literal `['x']`."""
    if not isinstance(e, dict) or e.get("k") != "member":
        return None
    if e.get("prop") is not None:
        return e["prop"]
    c = e.get("computed")
    if isinstance(c, dict) and c.get("k") == "str":
        return c.get("v")
    return None


def chain(e):
    """(base expression, property names) of a chain of member accesses; a property that is
    not a literal name is None. `req.session['id']` -> (req, ('session', 'id'))."""
    props = []
    while isinstance(e, dict) and e.get("k") == "member":
        props.append(prop_of(e))
        e = e.get("obj")
    props.reverse()
    return e, tuple(props)


def unwrap_await(e):
    """(expression without `await` wrappers, whether any were removed)."""
    awaited = False
    while isinstance(e, dict) and e.get("k") == "await":
        awaited, e = True, e.get("e")
    return e, awaited


def is_name(e, ident: str | None = None) -> bool:
    return isinstance(e, dict) and e.get("k") == "name" and (ident is None or e.get("id") == ident)


def literal_bool(e) -> bool | None:
    if isinstance(e, dict) and e.get("k") == "bool":
        return bool(e.get("v"))
    return None


def is_null(e) -> bool:
    return isinstance(e, dict) and e.get("k") == "null"


def is_undefined(e) -> bool:
    return isinstance(e, dict) and e.get("k") == "name" and e.get("id") in _FALSY_NAMES


def falsy_literal(e) -> bool:
    """No value, `null`, `false` or `undefined`: the literals a helper may return on failure."""
    return e is None or is_null(e) or is_undefined(e) or literal_bool(e) is False


def callee_name(e) -> str:
    c = e.get("callee") or {}
    if c.get("k") == "name":
        return c.get("id", "")
    if c.get("k") == "member":
        return str(prop_of(c) or "")
    return ""


def callee_root(e) -> str | None:
    """The leftmost identifier of a call's callee (`a` in `a.b.c()`)."""
    c = e.get("callee") if isinstance(e, dict) else None
    base, _ = chain(c)
    return base.get("id") if is_name(base) else None


def optional_chain(e) -> bool:
    while isinstance(e, dict):
        if e.get("optional"):
            return True
        e = e.get("obj") if e.get("k") == "member" else e.get("callee") if e.get("k") == "call" else None
    return False


def member(obj: dict, prop: str) -> dict:
    """A synthetic `obj.prop` expression (used to follow destructuring)."""
    return {"k": "member", "line": obj.get("line", 0), "obj": obj, "prop": prop, "computed": None,
            "type": None, "optional": False}


def declared_names(body) -> set[str]:
    """Names declared by statements in `body`, not entering nested function literals: variables,
    destructured names, function declarations and catch parameters."""
    out: set[str] = set()
    for n in nodes(body):
        k = n.get("k")
        if k == "var":
            if n.get("name"):
                out.add(n["name"])
            for p in pattern_names(n.get("pattern")):
                out.add(p[0].get("id", ""))
        elif k == "try" and n.get("param"):
            out.add(n["param"])
    return out


def assigned_names(found) -> set[str]:
    """Names that are assigned (`x = v`, `x += v`, `[x] = v`, `x++`) among the nodes `found`."""
    out: set[str] = set()
    for n in found:
        k = n.get("k")
        if k in ("assign", "assignx"):
            out.update(nm.get("id") for nm, _, _ in pattern_names(n.get("target")))
        elif k == "unary" and n.get("op") in ("++", "--") and is_name(n.get("e")):
            out.add(n["e"].get("id"))
    return out


def pattern_names(p, path=(), default=False):
    """(name node, key path, has default) for each binding of a destructuring pattern; a None in
    the path means the position cannot be named (array item, rest, computed key)."""
    stack = [(p, path, default)]
    while stack:
        p, path, default = stack.pop()
        if not isinstance(p, dict):
            continue
        k = p.get("k")
        if k == "name":
            yield p, path, default
            continue
        if k == "assignx":
            inner = [(p.get("target"), path, True)]
        elif k == "obj":
            inner = [(pr.get("value"), path + (None if pr.get("spread") or pr.get("key") is None else pr["key"],),
                      default) for pr in p.get("props") or []]
        elif k == "arr":
            inner = [(it, path + (None,), default) for it in p.get("items") or []]
        elif k == "spread":
            inner = [(p.get("e"), path + (None,), default)]
        else:
            continue
        stack.extend(reversed(inner))
