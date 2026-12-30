"""Where request taint starts: the parameters of request handlers, and every method that calls a
source API (the walk itself turns those calls into taint).

A handler parameter is seeded unless it is one the framework fills itself. Values whose text form
cannot carry an injection (numbers, booleans, UUID, enums) are not seeded either."""
from __future__ import annotations

from checks.javaengine import auth, taint_tables
from checks.javaengine.ir import Method, TypeDecl, iter_types
from checks.javaengine.taint import Hop, Origin, Taint
from checks.javaengine.taint_solver import _PRIMITIVE_PARAMS, Seed

_EXCLUDED = frozenset({
    "Principal", "Authentication", "Model", "ModelMap", "HttpServletResponse", "Locale", "BindingResult",
    "Pageable", "Sort", "HttpSession", "Errors", "RedirectAttributes", "UriComponentsBuilder",
    # their getters are sources
    "HttpServletRequest", "ServletRequest", "ServerWebExchange", "ServerRequest", "UriInfo", "HttpHeaders"})
_EXCLUDED_ANNOTATIONS = frozenset({"AuthenticationPrincipal", "Context", "Suspended"})
_JAXRS_PARAMS = frozenset({"QueryParam", "PathParam", "FormParam", "HeaderParam", "CookieParam", "MatrixParam",
                           "BeanParam"})
_INERT = _PRIMITIVE_PARAMS | {t for n in ("java.util.UUID", "java.math.BigDecimal", "java.math.BigInteger")
                              for t in (n, n.rsplit(".", 1)[-1])}
_SOURCE_NAMES = frozenset(s.method for s in taint_tables.SOURCES)


def _simple(name: str) -> str:
    return name.partition("<")[0].strip().rsplit(".", 1)[-1]


def _annotations(p) -> set[str]:
    return {a.name.rsplit(".", 1)[-1] for a in p.annotations}


def _bound(index, f, p) -> bool:
    """Whether the request fills this handler parameter."""
    names = _annotations(p)
    if names & _EXCLUDED_ANNOTATIONS:
        return False
    text = p.type.partition("<")[0].strip()
    repo = index.resolve_type(text, f)
    if repo is not None:          # a project class may share the name of a framework type
        return repo.kind != "enum"
    if text in _INERT:
        return False
    # Spring's HttpHeaders bound with @RequestHeader has no source getters: the value is seeded.
    return _simple(text) not in _EXCLUDED or "RequestHeader" in names


def _seed(t: TypeDecl, m: Method, indexes: list[int], route) -> Seed:
    params = {i: Taint(frozenset({Origin("request", m.params[i].name, t.file, m.line)}),
                       hops=(Hop(t.file, m.line, f"request parameter {m.params[i].name}"),))
              for i in indexes}
    return Seed(t.file, t.qualified, m, params, route)


def _handler_methods(model, route) -> list[tuple[TypeDecl, Method]]:
    found = auth._locate(model, route)
    if found is None:
        return []
    t, _, own = found
    if own is not None:
        return [(t, own)]
    name = (route.meta.get("handler") or (None, route.handler_name))[1]   # unpinned: every candidate
    return [(t, m) for m in t.methods if m.name == name]


def _calls_source(m: Method) -> bool:
    stack: list = [m.body]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, dict):
            if node.get("k") in ("call", "mref") and node.get("name") in _SOURCE_NAMES:
                return True
            stack.extend(v for v in node.values() if isinstance(v, (dict, list)))
        # opaque text is not searched: a source that cannot be lowered cannot be walked either
    return False


def field_taints(model) -> dict[str, Taint]:
    """The fields JAX-RS fills from the request ("Type#name"), tainted before any method runs."""
    index, out = model.index, {}
    for f in model.files:
        for t in iter_types(f):
            for fld in t.fields:
                if _annotations(fld) & _JAXRS_PARAMS and _bound(index, f, fld):
                    hop = Hop(t.file, fld.line, f"request field {fld.name}")
                    out[f"{t.qualified}#{fld.name}"] = Taint(
                        frozenset({Origin("request", fld.name, t.file, fld.line)}), hops=(hop,))
    return out


def _initialiser_lambdas(t: TypeDecl) -> list[Method]:
    """The synthetic methods of the lambdas written in the field initialisers of `t`."""
    names, stack = set(), [fld.init for fld in t.fields]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, dict):
            if node.get("k") == "lambda":
                names.add(node.get("method"))
            else:       # a lambda inside a lambda is walked with the outer one
                stack.extend(v for v in node.values() if isinstance(v, (dict, list)))
    return [m for m in t.methods if m.synthetic == "lambda" and m.name in names]


def seeds(model, routes: list) -> list[Seed]:
    """One seed per method: handlers (with their request-bound parameters), JAX-RS methods with
    annotated parameters no route names (sub-resource locators) or annotated themselves (setters),
    and methods and field-initialiser lambdas calling a source."""
    index = model.index
    found: dict[tuple, Seed] = {}

    def add(t: TypeDecl, m: Method, indexes: list[int], route) -> None:
        if m.body is None:
            return
        key = (t.file, t.qualified, m.line, m.name, tuple(p.type for p in m.params))
        old = found.get(key)
        if old is None:
            found[key] = _seed(t, m, indexes, route)
        elif indexes and not old.params:
            found[key] = _seed(t, m, indexes, route)

    for route in routes:
        if route.meta.get("kind") == "servlet":      # doGet and friends: only their getters are sources
            continue
        for t, m in _handler_methods(model, route):
            f = index.file_of(t)
            add(t, m, [i for i, p in enumerate(m.params) if _bound(index, f, p)], route)
    for f in model.files:
        for t in iter_types(f):
            for m in t.methods:
                if m.synthetic is not None or m.body is None:
                    continue
                annotated = [i for i, p in enumerate(m.params)
                             if (_annotations(p) | (_annotations(m) if len(m.params) == 1 else set()))
                             & _JAXRS_PARAMS and _bound(index, f, p)]
                if annotated:
                    add(t, m, annotated, None)
                elif _calls_source(m):
                    add(t, m, [], None)
            for m in _initialiser_lambdas(t):
                if m.body is not None and _calls_source(m):
                    add(t, m, [], None)
    return sorted(found.values(), key=lambda s: (s.file, s.method.line, s.type_q, s.method.name))
