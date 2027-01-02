"""Python mirror of the TS-IR schema 1 (see tools/ts-ir/SCHEMA.md).

Files, functions, classes, imports, exports and params are dataclasses;
statements and expressions stay plain dicts (`{"k": kind, "line": n, ...}`)
because they are deeply nested and rules only pattern-match on a few keys.
Field names follow the schema keys, except where noted in comments.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterator

SCHEMA_VERSION = 1

# Statement kinds; every other dict carrying "k" is an expression.
STMT_KINDS = frozenset({"var", "assign", "expr", "return", "throw", "if", "loop", "switch", "try", "block", "jump"})


@dataclass
class ParamIR:
    name: str | None = None
    pattern: dict | None = None
    type: str | None = None
    decorators: list[dict] = field(default_factory=list)
    rest: bool = False


@dataclass
class FunctionIR:
    id: str
    name: str | None = None
    line: int = 0
    end_line: int = 0
    # Schema key is "async" (a Python keyword), so the field is is_async.
    is_async: bool = False
    params: list[ParamIR] = field(default_factory=list)
    decorators: list[dict] = field(default_factory=list)
    body: list[dict] = field(default_factory=list)
    # Schema key "class" (also a keyword): name of the owning class, or None.
    class_: str | None = None
    # None: the frontend did not say
    generator: bool | None = None
    arrow: bool | None = None
    static: bool | None = None  # these three: class members only
    accessor: bool | None = None
    computed: bool | None = None


@dataclass
class ClassIR:
    name: str | None = None
    sym: str | None = None
    line: int = 0
    end_line: int = 0
    extends: dict | None = None
    decorators: list[dict] = field(default_factory=list)
    methods: list[str] = field(default_factory=list)
    fields: list[dict] = field(default_factory=list)  # each with `static`, `accessor`, `computed`
    static_block: bool | None = None


@dataclass
class ImportIR:
    spec: str
    resolved: str | None = None
    line: int = 0
    names: list[dict] = field(default_factory=list)


@dataclass
class ExportIR:
    name: str
    sym: str | None = None
    line: int = 0
    value: dict | None = None  # a default export that is not a plain identifier
    local: str | None = None  # `export { a as b }` without a source: `a`
    via: str | None = None  # the local name of an import that is handed on


@dataclass
class FileIR:
    path: str
    lang: str = "js"
    approx: bool = False
    imports: list[ImportIR] = field(default_factory=list)
    exports: list[ExportIR] = field(default_factory=list)
    functions: list[FunctionIR] = field(default_factory=list)
    classes: list[ClassIR] = field(default_factory=list)
    top: str = ""
    too_deep: bool = False  # something was nested too deeply to lower, and is `unknown` here
    broken: int = 0  # line of the first code that could not be read; what is around it may be missing
    _by_id: dict = field(default_factory=dict, repr=False, compare=False)

    def function(self, fid: str) -> FunctionIR | None:
        return self._by_id.get(fid)


# -- loading --------------------------------------------------------------

def _param(d: dict) -> ParamIR:
    return ParamIR(d.get("name"), d.get("pattern"), d.get("type"), d.get("decorators") or [],
                   bool(d.get("rest")))


def _function(d: dict) -> FunctionIR:
    return FunctionIR(
        id=d.get("id", ""), name=d.get("name"), line=d.get("line", 0), end_line=d.get("end_line", 0),
        is_async=bool(d.get("async")), params=[_param(p) for p in d.get("params") or []],
        decorators=d.get("decorators") or [], body=d.get("body") or [], class_=d.get("class"),
        generator=d.get("generator"), arrow=d.get("arrow"), static=d.get("static"), accessor=d.get("accessor"),
        computed=d.get("computed"),
    )


def _class(d: dict) -> ClassIR:
    return ClassIR(
        name=d.get("name"), sym=d.get("sym"), line=d.get("line", 0), end_line=d.get("end_line", 0),
        extends=d.get("extends"), decorators=d.get("decorators") or [],
        methods=list(d.get("methods") or []), fields=d.get("fields") or [], static_block=d.get("static_block"),
    )


def load_file(d: dict) -> FileIR:
    funcs = [_function(f) for f in d.get("functions") or []]
    return FileIR(
        path=d.get("path", ""), lang=d.get("lang", "js"), approx=bool(d.get("approx")),
        imports=[ImportIR(i.get("spec", ""), i.get("resolved"), i.get("line", 0), i.get("names") or [])
                 for i in d.get("imports") or []],
        exports=[ExportIR(e.get("name", ""), e.get("sym"), e.get("line", 0), e.get("value"), e.get("local"), e.get("via"))
                 for e in d.get("exports") or []],
        functions=funcs, classes=[_class(c) for c in d.get("classes") or []], top=d.get("top", ""),
        too_deep=bool(d.get("too_deep")), broken=int(d.get("broken") or 0),
        _by_id={f.id: f for f in funcs},
    )


def load_response(d: dict) -> tuple[dict[str, FileIR], list[dict], list[str]]:
    """Decode a helper response into (files by path, failed records, not_done paths)."""
    files = {}
    for fd in d.get("files") or []:
        f = load_file(fd)
        files[f.path] = f
    return files, list(d.get("failed") or []), list(d.get("not_done") or [])


# -- walking --------------------------------------------------------------

def _walk(node: Any) -> Iterator[dict]:
    """Depth-first over every dict nested in node (dicts and lists), node first. A stack, not
    recursion: source can nest deeper than the recursion limit."""
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            yield n
            stack.extend(v for v in reversed(list(n.values())) if isinstance(v, (dict, list)))
        elif isinstance(n, list):
            stack.extend(v for v in reversed(n) if isinstance(v, (dict, list)))


def iter_exprs(node: dict | list) -> Iterator[dict]:
    """Every expr dict under node, depth-first, including inside statements.
    A `func`/`class` expr is a reference (`ref`), so nested bodies are not followed."""
    for d in _walk(node):
        k = d.get("k")
        if k is not None and k not in STMT_KINDS:
            yield d


def body_nodes(fn: FunctionIR) -> list:
    """Every dict in fn's own body, in the order of `_walk`. Kept on the function: many rules read the
    same bodies, and the IR is never changed once it is loaded."""
    found = fn.__dict__.get("_nodes")
    if found is None:
        found = fn.__dict__["_nodes"] = list(_walk(fn.body))
    return found


def iter_calls(fn: FunctionIR) -> Iterator[dict]:
    """`call` and `new` exprs in fn's own body; nested function literals are
    separate FunctionIRs and are not entered."""
    found = fn.__dict__.get("_calls")
    if found is None:
        found = fn.__dict__["_calls"] = [e for e in _walk(fn.body) if e.get("k") in ("call", "new")]
    return iter(found)
