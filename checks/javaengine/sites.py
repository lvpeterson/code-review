"""Every call and `new` in the project's own code, with the types the source proves.

The rule modules that look at single calls (configuration, sessions, secrets, resources, errors) share this
one walk. `bodies(model)` gives a `Body` per method, constructor, initialiser and field initialiser;
`sites(model, "name")` the calls of that name and `news(model, "Type")` the `new Type(...)` expressions.

A lambda body is visited once, inside the method that holds it, so it sees that method's variables. Test
sources are not in the model. A type is a qualified name when the source proves it, a simple name when it
does not, and None when it is unknown: a rule that needs a certain type must compare the qualified name."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from checks.javaengine.ir import Annotation, FileIR, Method, TypeDecl, iter_types
from checks.javaengine.jtypes import TypeEnv

_SCOPED = {"block", "for", "foreach", "while", "do", "try", "lambda", "switch", "if", "sync"}


@dataclass(eq=False, repr=False)
class Body:
    """One method (or field initialiser: `m.name` is then "<field NAME>") and its calls in source order."""
    f: FileIR
    t: TypeDecl
    m: Method
    calls: list["Site"] = field(default_factory=list)
    types: dict[int, str | None] = field(default_factory=dict, repr=False)

    def type_of(self, expr: dict | None) -> str | None:
        """The type of an expression node of this body, as seen where it stands."""
        return self.types.get(id(expr)) if isinstance(expr, dict) else None


@dataclass(eq=False, repr=False)
class Site:
    body: Body
    node: dict                  # the "call" or "new" node
    name: str                   # method name, or the simple type name of a `new`
    owner: str | None           # type of the receiver (the class itself for a static call), or the `new` type
    inside: tuple[dict, ...]    # the calls and lambdas around this one, innermost first

    @property
    def args(self) -> list[dict]:
        return self.node.get("args") or []

    @property
    def file(self) -> str:
        return self.body.f.path

    @property
    def line(self) -> int:
        return self.node.get("line") or self.body.m.line


    def on(self, *qualified: str) -> bool:
        """The receiver (or the `new` type) is one of the qualified types."""
        return is_type(self.body, self.owner, *qualified)


def simple(type_q: str | None) -> str:
    return (type_q or "").rsplit(".", 1)[-1]


def _norm(q: str) -> str:
    return "jakarta." + q[6:] if q.startswith("javax.") else q


def is_type(body: Body, type_q: str | None, *qualified: str) -> bool:
    """`type_q` is one of the qualified names; `javax.` and `jakarta.` count as the same. A simple name
    (behind a wildcard import of a library) counts when the file imports that package with a wildcard."""
    if type_q is None:
        return False
    wanted = {_norm(q) for q in qualified}
    if "." in type_q:
        return _norm(type_q) in wanted
    return any(imp.endswith(".*") and _norm(imp[:-1] + type_q) in wanted for imp in body.f.imports)


def annotation(annotations: list[Annotation], *names: str) -> Annotation | None:
    """The first annotation with one of the simple names."""
    return next((a for a in annotations if a.name.rsplit(".", 1)[-1] in names), None)


def walk(node):
    """Every dict below `node` in source order, lambda bodies included; no recursion."""
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            yield n
            stack.extend(reversed([v for v in n.values() if isinstance(v, (dict, list))]))
        elif isinstance(n, list):
            stack.extend(reversed(n))


def _read(index, body: Body) -> None:
    env = TypeEnv(index, body.f, body.t, body.m)
    around: list[dict] = []
    stack: list = [("in", s) for s in reversed(body.m.body or [])]
    while stack:
        step, n = stack.pop()
        if step == "pop":
            env.pop()
        elif step == "leave":
            around.pop()
        elif step == "param":
            env.declare(n, "")
        elif step == "loop":
            env.declare(n["name"], "" if n["type"] == "var" else n["type"])
        elif step == "out":
            _finish(env, body, n, around)
        elif isinstance(n, list):
            stack.extend(("in", x) for x in reversed(n))
        elif isinstance(n, dict):
            k = n.get("k")
            catch = k is None and "types" in n and "name" in n
            children = [("in", v) for key, v in n.items() if key != "anon" and isinstance(v, (dict, list))]
            if k == "foreach":      # the variable exists once the collection was read
                children = [("in", n["iter"]), ("loop", n), ("in", n["body"])]
            elif k == "lambda":
                children = [("param", p) for p in n.get("params") or []] + children
            if k in ("call", "lambda", "new"):
                around.append(n)
                children.append(("leave", None))
            if k in _SCOPED or catch:
                env.push()
                children.append(("pop", None))
            if catch:
                env.declare(n["name"], n["types"][0] if len(n["types"]) == 1 else "")
            stack.append(("out", n))
            stack.extend(reversed(children))


def _finish(env: TypeEnv, body: Body, n: dict, around: list[dict]) -> None:
    k = n.get("k")
    if k == "local" and "name" in n:
        text = n.get("type") or ""
        env.declare(n["name"], text, n.get("init"))
    elif k == "instanceof":
        for pair in n.get("binds") or []:
            if len(pair) == 2:
                env.declare(pair[1], pair[0])
    if k is None:
        return
    body.types[id(n)] = env._type(n, body.types)
    if k == "call":
        obj = n.get("obj")
        body.calls.append(Site(body, n, n["name"], body.type_of(obj), tuple(reversed(around))))
    elif k == "new":
        owner = body.type_of(n)
        body.calls.append(Site(body, n, simple(env._own(n.get("type"))) or simple(owner), owner,
                               tuple(reversed(around))))


def bodies(model) -> list[Body]:
    """Every body of the project, in file order. Cached on the model."""
    cached = model.cache.get("sites_bodies")
    if cached is None:
        cached = model.cache["sites_bodies"] = []
        for f in model.files:
            for t in iter_types(f):
                for m in t.methods:
                    if m.body is not None and not m.name.startswith("lambda$"):
                        cached.append(Body(f, t, m))
                for x in t.fields:
                    if x.init is not None:
                        cached.append(Body(f, t, Method(
                            f"<field {x.name}>", [], None, [], set(x.modifiers), [
                                {"k": "expr", "e": x.init, "line": x.line}],
                            x.line, x.line, x.end_line or x.line)))
        for body in cached:
            _read(model.index, body)
    return cached


def _by_name(model) -> tuple[dict, dict]:
    cached = model.cache.get("sites_by_name")
    if cached is None:
        calls, created = defaultdict(list), defaultdict(list)
        for body in bodies(model):
            for site in body.calls:
                (calls if site.node["k"] == "call" else created)[site.name].append(site)
        cached = model.cache["sites_by_name"] = (dict(calls), dict(created))
    return cached


def sites(model, *names: str) -> list[Site]:
    """The calls of any of these method names, name by name, each in file order."""
    return [s for n in names for s in _by_name(model)[0].get(n, ())]


def news(model, *types: str) -> list[Site]:
    """The `new T(...)` expressions of any of these simple type names."""
    return [s for n in types for s in _by_name(model)[1].get(n, ())]


def strings(site_or_body, expr: dict | None, model) -> list[str] | None:
    """The possible string values of an expression (literals, constants, both arms of `?:`), or None
    when a part is unknown."""
    body = site_or_body.body if isinstance(site_or_body, Site) else site_or_body
    if not isinstance(expr, dict):
        return None
    return model.index.string_values(expr, body.f, body.t, body.m)


def literal(expr: dict | None):
    """The value of a plain literal (True, 5, "x"), else None."""
    return expr.get("v") if isinstance(expr, dict) and expr.get("k") == "lit" else None
