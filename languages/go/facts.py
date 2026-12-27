"""Go fact model: dataclasses, loader and merge for fact schema v4.

Both producers (the go-ir helper and the tree-sitter front end) emit the same
JSON document. Unknown is always explicit (null or "unknown"), never an absent
field, so ``load_facts`` treats a missing key as an error. The loader checks
required keys by hand; jsonschema is a dev-only dependency.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 4
# MiddlewareRef.reason of a fail_open verdict where one specific error is denied and any other goes on. The Go helper
# (tools/go-ir) writes the same text.
ONE_ERROR_REASON = "only one kind of error is denied"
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
    fail_open: bool | None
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
class Hop:
    file: str
    line: int
    note: str


@dataclass
class FlowSource:
    kind: str
    name: str | None
    api: str
    file: str
    line: int
    function: str | None
    closure_line: int | None


@dataclass
class FlowSink:
    arg: int | None
    api: str
    file: str
    line: int
    function: str | None
    closure_line: int | None


@dataclass
class FlowEntry:
    function: str
    called: bool


@dataclass
class Flow:
    cls: str  # JSON key "class"
    source: FlowSource
    sink: FlowSink
    hops: list[Hop]
    resolution: str
    via_unknown: bool
    detail: str | None
    identity: str | None
    type: str | None
    # object_id flows with identity "none": the functions that can start the flow (None: not known)
    entries: list[FlowEntry] | None = None


@dataclass
class StructField:
    name: str
    json: str | None
    json_hidden: bool
    binding_hidden: bool
    type_ref: str | None
    embedded: bool


@dataclass
class StructFact:
    id: str
    name: str
    file: str
    line: int
    persisted: bool
    resolution: str
    fields: list[StructField]


@dataclass
class ResponseFact:
    api: str
    file: str
    line: int
    function: str | None
    closure_line: int | None
    type: str | None
    resolution: str


@dataclass
class LimitedFunction:
    function: str
    file: str
    start_line: int
    end_line: int
    reason: str


@dataclass(frozen=True)
class Value:
    """An expression: a constant, a composite literal, a function literal, nil or anything else."""
    kind: str  # const | composite | func | nil | other
    text: str
    const: str | int | float | bool | None
    items: list["Value"]
    names: list[str]
    type: str | None
    error_text: bool
    returns: list[str] | None
    span: list[int] | None


@dataclass(frozen=True)
class CallFact:
    pkg: str | None
    recv: str | None
    name: str
    args: list[Value]
    assigned_to: list[str]
    error_ignored: bool
    in_go: bool
    deferred: bool
    file: str
    line: int
    function: str | None
    closure_line: int | None
    resolution: str


@dataclass(frozen=True)
class CompositeFact:
    pkg: str | None
    type_name: str
    origin: str  # literal | assign
    var: str | None
    fields: dict[str, Value]
    file: str
    line: int
    function: str | None
    closure_line: int | None
    resolution: str


@dataclass(frozen=True)
class CompareFact:
    op: str
    left: Value
    right: Value
    file: str
    line: int
    function: str | None
    closure_line: int | None
    resolution: str


@dataclass(frozen=True)
class AssignFact:
    target: str
    scope: str  # package | local | field
    value: Value
    file: str
    line: int
    function: str | None
    closure_line: int | None
    resolution: str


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
    flows: list[Flow] = field(default_factory=list)
    structs: dict[str, StructFact] = field(default_factory=dict)
    responses: list[ResponseFact] = field(default_factory=list)
    limited_functions: list[LimitedFunction] = field(default_factory=list)
    calls: list[CallFact] = field(default_factory=list)
    composites: list[CompositeFact] = field(default_factory=list)
    compares: list[CompareFact] = field(default_factory=list)
    assigns: list[AssignFact] = field(default_factory=list)
    schema_version: int = SCHEMA_VERSION


def _need(d: Any, keys: tuple[str, ...], what: str) -> None:
    if not isinstance(d, dict):
        raise FactsError(f"{what}: expected an object")
    for k in keys:
        if k not in d:
            raise FactsError(f"{what}: missing required key {k!r}")


_REF_KEYS = (
    "name", "function", "import_path", "symbol", "resolution", "behaviour",
    "reads_credentials", "fail_open", "reason", "file", "line",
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
    "flows", "structs", "responses", "limited_functions",
    "calls", "composites", "compares", "assigns",
)
_HOP_KEYS = ("file", "line", "note")
_SOURCE_KEYS = ("kind", "name", "api", "file", "line", "function", "closure_line")
_SINK_KEYS = ("arg", "api", "file", "line", "function", "closure_line")
_FLOW_KEYS = (
    "class", "source", "sink", "hops", "resolution", "via_unknown", "detail",
    "identity", "type",
)
_STRUCT_FIELD_KEYS = ("name", "json", "json_hidden", "binding_hidden", "type_ref", "embedded")
_STRUCT_KEYS = ("id", "name", "file", "line", "persisted", "resolution", "fields")
_RESPONSE_KEYS = ("api", "file", "line", "function", "closure_line", "type", "resolution")
_LIMITED_KEYS = ("function", "file", "start_line", "end_line", "reason")
_VALUE_KEYS = ("kind", "text", "const", "items", "names", "type", "error_text", "returns", "span")
_POINT_KEYS = ("file", "line", "function", "closure_line")
_CALL_KEYS = ("pkg", "recv", "name", "args", "assigned_to", "error_ignored", "in_go", "deferred",
              *_POINT_KEYS, "resolution")
_COMPOSITE_KEYS = ("pkg", "type_name", "origin", "var", "fields", *_POINT_KEYS, "resolution")
_COMPARE_KEYS = ("op", "left", "right", *_POINT_KEYS, "resolution")
_ASSIGN_KEYS = ("target", "scope", "value", *_POINT_KEYS, "resolution")


def _entries(x: dict, what: str) -> list[FlowEntry] | None:
    e = x.get("entries")
    if e is None:
        return None
    if not isinstance(e, list):
        raise FactsError(f"{what}: 'entries' must be a list or null")
    out = []
    for i, d in enumerate(e):
        w = f"{what}.entries[{i}]"
        if not isinstance(d, dict):
            raise FactsError(f"{w}: must be an object")
        _need(d, ("function", "called"), w)
        if not isinstance(d["function"], str) or not isinstance(d["called"], bool):
            raise FactsError(f"{w}: 'function' must be a string and 'called' a boolean")
        out.append(FlowEntry(function=d["function"], called=d["called"]))
    return out


def _value(d: Any, what: str) -> Value:
    _need(d, _VALUE_KEYS, what)
    items = [_value(x, f"{what}.items[{i}]") for i, x in enumerate(_list(d, "items", what))]
    _list(d, "names", what)
    return Value(**{**{k: d[k] for k in _VALUE_KEYS}, "items": items})


def _ref(d: dict, what: str) -> MiddlewareRef:
    _need(d, _REF_KEYS, what)
    fo, beh = d["fail_open"], d["behaviour"]
    if fo is not None and not isinstance(fo, bool):
        raise FactsError(f"{what}: fail_open must be true, false or null")
    if (fo is True and beh != "fail_open") or (fo is False and beh not in ("denies", "never_denies")):
        raise FactsError(f"{what}: fail_open {fo} does not fit behaviour {beh!r}")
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

    flows = []
    for i, x in enumerate(_list(doc, "flows", "facts")):
        w = f"flows[{i}]"
        _need(x, _FLOW_KEYS, w)
        _need(x["source"], _SOURCE_KEYS, f"{w}.source")
        _need(x["sink"], _SINK_KEYS, f"{w}.sink")
        hops = []
        for j, h in enumerate(_list(x, "hops", w)):
            _need(h, _HOP_KEYS, f"{w}.hops[{j}]")
            hops.append(Hop(**{k: h[k] for k in _HOP_KEYS}))
        flows.append(Flow(
            cls=x["class"],
            source=FlowSource(**{k: x["source"][k] for k in _SOURCE_KEYS}),
            sink=FlowSink(**{k: x["sink"][k] for k in _SINK_KEYS}),
            hops=hops,
            entries=_entries(x, w),
            **{k: x[k] for k in _FLOW_KEYS[4:]},
        ))

    structs: dict[str, StructFact] = {}
    for i, s in enumerate(_list(doc, "structs", "facts")):
        w = f"structs[{i}]"
        _need(s, _STRUCT_KEYS, w)
        fields = []
        for j, sf in enumerate(_list(s, "fields", w)):
            _need(sf, _STRUCT_FIELD_KEYS, f"{w}.fields[{j}]")
            fields.append(StructField(**{k: sf[k] for k in _STRUCT_FIELD_KEYS}))
        st = StructFact(**{k: s[k] for k in _STRUCT_KEYS if k != "fields"}, fields=fields)
        if st.id in structs:
            raise FactsError(f"duplicate struct id {st.id!r}")
        structs[st.id] = st

    responses = []
    for i, r in enumerate(_list(doc, "responses", "facts")):
        _need(r, _RESPONSE_KEYS, f"responses[{i}]")
        responses.append(ResponseFact(**{k: r[k] for k in _RESPONSE_KEYS}))

    limited = []
    for i, lf in enumerate(_list(doc, "limited_functions", "facts")):
        _need(lf, _LIMITED_KEYS, f"limited_functions[{i}]")
        limited.append(LimitedFunction(**{k: lf[k] for k in _LIMITED_KEYS}))

    calls = []
    for i, x in enumerate(_list(doc, "calls", "facts")):
        w = f"calls[{i}]"
        _need(x, _CALL_KEYS, w)
        kw = {k: x[k] for k in _CALL_KEYS}
        kw["args"] = [_value(a, f"{w}.args[{j}]") for j, a in enumerate(_list(x, "args", w))]
        _list(x, "assigned_to", w)
        calls.append(CallFact(**kw))

    composites = []
    for i, x in enumerate(_list(doc, "composites", "facts")):
        w = f"composites[{i}]"
        _need(x, _COMPOSITE_KEYS, w)
        if not isinstance(x["fields"], dict):
            raise FactsError(f"{w}: 'fields' must be an object")
        kw = {k: x[k] for k in _COMPOSITE_KEYS}
        kw["fields"] = {n: _value(v, f"{w}.fields[{n!r}]") for n, v in x["fields"].items()}
        composites.append(CompositeFact(**kw))

    compares = []
    for i, x in enumerate(_list(doc, "compares", "facts")):
        w = f"compares[{i}]"
        _need(x, _COMPARE_KEYS, w)
        kw = {k: x[k] for k in _COMPARE_KEYS}
        kw["left"], kw["right"] = _value(x["left"], f"{w}.left"), _value(x["right"], f"{w}.right")
        compares.append(CompareFact(**kw))

    assigns = []
    for i, x in enumerate(_list(doc, "assigns", "facts")):
        w = f"assigns[{i}]"
        _need(x, _ASSIGN_KEYS, w)
        kw = {k: x[k] for k in _ASSIGN_KEYS}
        kw["value"] = _value(x["value"], f"{w}.value")
        assigns.append(AssignFact(**kw))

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
        flows=flows,
        structs=structs,
        responses=responses,
        limited_functions=limited,
        calls=calls,
        composites=composites,
        compares=compares,
        assigns=assigns,
    )


def merge_facts(a: Facts, b: Facts) -> Facts:
    """Combine two fact sets: lists concatenated, dicts unioned.

    A router, function or struct id present in both raises ``FactsError``. The merged
    producer is ``"mixed"`` when the inputs differ.
    """
    for kind, da, db in (("function", a.functions, b.functions),
                         ("router", a.routers, b.routers),
                         ("struct", a.structs, b.structs)):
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
        flows=a.flows + b.flows,
        structs={**a.structs, **b.structs},
        responses=a.responses + b.responses,
        limited_functions=a.limited_functions + b.limited_functions,
        calls=a.calls + b.calls,
        composites=a.composites + b.composites,
        compares=a.compares + b.compares,
        assigns=a.assigns + b.assigns,
    )
