"""Go fact model: dataclasses, loader and merge for fact schema v1.

Both producers (the go-ir helper and the tree-sitter front end) emit the same
JSON document. Unknown is always explicit (null or "unknown"), never an absent
field, so ``load_facts`` treats a missing key as an error. The loader checks
required keys by hand; jsonschema is a dev-only dependency.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
SCHEMA_PATH = Path(__file__).parent / "data" / "facts.schema.json"


class FactsError(Exception):
    """A fact document is malformed or two documents cannot be merged."""


@dataclass
class Module:
    dir: str
    path: str
    go: str
    toolchain: str | None
    requires: list[tuple[str, str]]
    producer: str


@dataclass
class Function:
    id: str
    name: str
    receiver: str | None
    file: str
    start_line: int
    end_line: int
    body: str


@dataclass
class MiddlewareRef:
    name: str
    function: str | None
    import_path: str | None
    symbol: str | None
    resolution: str
    behaviour: str | None
    reads_credentials: bool
    reason: str | None
    file: str
    line: int


@dataclass
class Router:
    id: str
    framework: str
    kind: str
    parent: str | None
    prefix: str
    middleware: list[MiddlewareRef]
    complete: bool
    seq: int | None
    file: str
    line: int
    resolution: str


@dataclass
class RouteFact:
    router: str | None
    framework: str
    methods: list[str] | None
    path: str
    handler: str | None
    handler_name: str
    middleware: list[MiddlewareRef]
    seq: int | None
    file: str
    line: int
    resolution: str
    snippet: str
    handler_auth: str
    response_kind: str | None
    extra_params: list[str]


@dataclass
class MiddlewareUse:
    router: str
    kind: str
    prefix: str
    middleware: MiddlewareRef
    seq: int | None
    conditional: bool
    file: str
    line: int


@dataclass
class RootWrapper:
    router: str
    middleware: list[MiddlewareRef]
    conditional: bool
    file: str
    line: int


@dataclass
class Facts:
    producer: str
    go_version: str | None
    modules: list[Module] = field(default_factory=list)
    unresolved_modules: list[str] = field(default_factory=list)
    diagnostics: list[str] = field(default_factory=list)
    functions: dict[str, Function] = field(default_factory=dict)
    routers: dict[str, Router] = field(default_factory=dict)
    routes: list[RouteFact] = field(default_factory=list)
    middleware_uses: list[MiddlewareUse] = field(default_factory=list)
    root_wrappers: list[RootWrapper] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    schema_version: int = SCHEMA_VERSION


def _need(d: Any, keys: tuple[str, ...], what: str) -> None:
    if not isinstance(d, dict):
        raise FactsError(f"{what}: expected an object")
    for k in keys:
        if k not in d:
            raise FactsError(f"{what}: missing required key {k!r}")


_REF_KEYS = (
    "name", "function", "import_path", "symbol", "resolution", "behaviour",
    "reads_credentials", "reason", "file", "line",
)
_MODULE_KEYS = ("dir", "path", "go", "toolchain", "requires", "producer")
_FUNCTION_KEYS = ("id", "name", "receiver", "file", "start_line", "end_line", "body")
_ROUTER_KEYS = (
    "id", "framework", "kind", "parent", "prefix", "middleware", "complete", "seq",
    "file", "line", "resolution",
)
_ROUTE_KEYS = (
    "router", "framework", "methods", "path", "handler", "handler_name",
    "middleware", "seq", "file", "line", "resolution", "snippet",
    "handler_auth", "response_kind", "extra_params",
)
_USE_KEYS = ("router", "kind", "prefix", "middleware", "seq", "conditional", "file", "line")
_WRAPPER_KEYS = ("router", "middleware", "conditional", "file", "line")
_TOP_KEYS = (
    "producer", "go_version", "modules", "unresolved_modules", "diagnostics",
    "functions", "routers", "routes", "middleware_uses", "root_wrappers", "notes",
)


def _ref(d: dict, what: str) -> MiddlewareRef:
    _need(d, _REF_KEYS, what)
    return MiddlewareRef(**{k: d[k] for k in _REF_KEYS})


def _list(d: dict, key: str, what: str) -> list:
    if not isinstance(d[key], list):
        raise FactsError(f"{what}: {key!r} must be a list")
    return d[key]


def _refs(d: dict, what: str) -> list[MiddlewareRef]:
    return [_ref(r, f"{what}.middleware[{i}]")
            for i, r in enumerate(_list(d, "middleware", what))]


def load_facts(doc: dict) -> Facts:
    """Build ``Facts`` from a decoded fact document, or raise ``FactsError``."""
    if not isinstance(doc, dict):
        raise FactsError("fact document must be an object")
    if doc.get("schema_version") != SCHEMA_VERSION:
        raise FactsError(
            f"unsupported schema_version {doc.get('schema_version')!r}, "
            f"expected {SCHEMA_VERSION}"
        )
    _need(doc, _TOP_KEYS, "facts")

    modules = []
    for i, m in enumerate(_list(doc, "modules", "facts")):
        _need(m, _MODULE_KEYS, f"modules[{i}]")
        modules.append(Module(
            dir=m["dir"], path=m["path"], go=m["go"], toolchain=m["toolchain"],
            requires=[tuple(r) for r in m["requires"]], producer=m["producer"],
        ))

    functions: dict[str, Function] = {}
    for i, f in enumerate(_list(doc, "functions", "facts")):
        _need(f, _FUNCTION_KEYS, f"functions[{i}]")
        fn = Function(**{k: f[k] for k in _FUNCTION_KEYS})
        if fn.id in functions:
            raise FactsError(f"duplicate function id {fn.id!r}")
        functions[fn.id] = fn

    routers: dict[str, Router] = {}
    for i, r in enumerate(_list(doc, "routers", "facts")):
        w = f"routers[{i}]"
        _need(r, _ROUTER_KEYS, w)
        kw = {k: r[k] for k in _ROUTER_KEYS}
        kw["middleware"] = _refs(r, w)
        rt = Router(**kw)
        if rt.id in routers:
            raise FactsError(f"duplicate router id {rt.id!r}")
        routers[rt.id] = rt

    routes = []
    for i, r in enumerate(_list(doc, "routes", "facts")):
        w = f"routes[{i}]"
        _need(r, _ROUTE_KEYS, w)
        kw = {k: r[k] for k in _ROUTE_KEYS}
        kw["middleware"] = _refs(r, w)
        routes.append(RouteFact(**kw))

    uses = []
    for i, u in enumerate(_list(doc, "middleware_uses", "facts")):
        w = f"middleware_uses[{i}]"
        _need(u, _USE_KEYS, w)
        kw = {k: u[k] for k in _USE_KEYS}
        kw["middleware"] = _ref(u["middleware"], f"{w}.middleware")
        uses.append(MiddlewareUse(**kw))

    wrappers = []
    for i, x in enumerate(_list(doc, "root_wrappers", "facts")):
        w = f"root_wrappers[{i}]"
        _need(x, _WRAPPER_KEYS, w)
        kw = {k: x[k] for k in _WRAPPER_KEYS}
        kw["middleware"] = _refs(x, w)
        wrappers.append(RootWrapper(**kw))

    return Facts(
        producer=doc["producer"],
        go_version=doc["go_version"],
        modules=modules,
        unresolved_modules=list(_list(doc, "unresolved_modules", "facts")),
        diagnostics=list(_list(doc, "diagnostics", "facts")),
        functions=functions,
        routers=routers,
        routes=routes,
        middleware_uses=uses,
        root_wrappers=wrappers,
        notes=list(_list(doc, "notes", "facts")),
    )


def merge_facts(a: Facts, b: Facts) -> Facts:
    """Combine two fact sets: lists concatenated, dicts unioned.

    A router or function id present in both raises ``FactsError``. The merged
    producer is ``"mixed"`` when the inputs differ.
    """
    for kind, da, db in (("function", a.functions, b.functions),
                         ("router", a.routers, b.routers)):
        dup = sorted(set(da) & set(db))
        if dup:
            raise FactsError(f"duplicate {kind} id {dup[0]!r}")
    return replace(
        a,
        producer=a.producer if a.producer == b.producer else "mixed",
        go_version=a.go_version if a.go_version is not None else b.go_version,
        modules=a.modules + b.modules,
        unresolved_modules=a.unresolved_modules
        + [m for m in b.unresolved_modules if m not in a.unresolved_modules],
        diagnostics=a.diagnostics + b.diagnostics,
        functions={**a.functions, **b.functions},
        routers={**a.routers, **b.routers},
        routes=a.routes + b.routes,
        middleware_uses=a.middleware_uses + b.middleware_uses,
        root_wrappers=a.root_wrappers + b.root_wrappers,
        notes=a.notes + b.notes,
    )
