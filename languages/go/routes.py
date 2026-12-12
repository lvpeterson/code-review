"""Route paths, display methods and ``core.models.Route`` objects from Go facts."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from core.models import Route
from languages.go.facts import Facts, RouteFact, Router

if TYPE_CHECKING:  # pragma: no cover
    from languages.go.auth import AuthVerdict

ANY_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]
_ALWAYS_API = {"gin", "echo", "fiber", "grpc"}
_JSON_API = {"net_http", "chi", "gorilla_mux"}


def router_chain(router_id: str | None, facts: Facts) -> tuple[list[Router], bool]:
    """Routers from the root down to ``router_id``, and whether the chain is
    fully known (no missing parent, no cycle)."""
    chain: list[Router] = []
    seen: set[str] = set()
    cur = router_id
    complete = True
    while cur is not None:
        rt = facts.routers.get(cur)
        if rt is None or cur in seen:
            complete = False
            break
        seen.add(cur)
        chain.append(rt)
        cur = rt.parent
    chain.reverse()
    return chain, complete


def _join(parts: list[str]) -> str:
    joined = "/".join(p for p in parts if p)
    joined = re.sub(r"/{2,}", "/", "/" + joined)
    if len(joined) > 1:
        joined = joined.rstrip("/") or "/"
    return joined


def router_prefix(router_id: str | None, facts: Facts) -> str:
    chain, _ = router_chain(router_id, facts)
    return _join([r.prefix for r in chain])


def full_path(route: RouteFact, facts: Facts) -> str:
    """Prefixes up the parent chain joined with the route path; single
    slashes, framework parameter syntax kept."""
    chain, _ = router_chain(route.router, facts)
    return _join([r.prefix for r in chain] + [route.path])


def display_methods(route: RouteFact) -> list[str]:
    if route.methods is None:
        return list(ANY_METHODS)
    return [m.upper() for m in route.methods]


def _api_surface(rf: RouteFact) -> bool | None:
    if rf.framework in _ALWAYS_API:
        return True
    if rf.framework in _JSON_API:
        if rf.response_kind == "json":
            return True
        if rf.response_kind == "template":
            return False
    return None


def to_route(rf: RouteFact, facts: Facts, verdict: "AuthVerdict", degraded: bool = False) -> Route:
    fn = facts.functions.get(rf.handler) if rf.handler else None
    meta: dict = {}
    surface = _api_surface(rf)
    if surface is not None:
        meta["api_surface"] = surface
    meta["auth_state"] = verdict.state
    meta["auth_source"] = verdict.source
    meta["auth_reasons"] = list(verdict.reasons)
    meta["resolution"] = rf.resolution
    if degraded:
        meta["degraded"] = True
    return Route(
        path=full_path(rf, facts),
        methods=display_methods(rf),
        handler_name=rf.handler_name,
        file=rf.file,
        line=rf.line,
        auth_decorators=[m.name for m in verdict.middleware],
        raw_snippet=rf.snippet,
        extra_param_names=list(rf.extra_params),
        source_file=fn.file if fn else None,
        source_start_line=fn.start_line if fn else None,
        source_end_line=fn.end_line if fn else None,
        meta=meta,
    )


_PARAM_NAME = re.compile(r"[A-Za-z_][\w-]*")
_COLON_NAME = re.compile(r"[A-Za-z_]\w*")


def path_param_names(path: str) -> list[str]:
    """Parameter names of a Go route path, in order. Handles ``{name}``, ``{name...}``, ``{name:regex}``
    (balanced braces, so a regex with ``{3}`` is one parameter), ``{$}`` (no parameter), ``:name`` with
    echo and fiber suffixes (``:id?``, ``:id<int>``) and gin's ``*name`` catch-all. An unnamed ``*`` or
    ``+`` is not a parameter. Unlike ``core.paths``, which other languages share."""
    names: list[str] = []
    i, n = 0, len(path)
    while i < n:
        c = path[i]
        if c == "{":
            depth, j = 1, i + 1
            while j < n and depth:
                depth += (path[j] == "{") - (path[j] == "}")
                j += 1
            inner = path[i + 1:j - 1] if depth == 0 else path[i + 1:]
            m = _PARAM_NAME.match(inner.lstrip("*"))
            if m:
                names.append(m.group(0))
            i = j
        elif c == ":" and i + 1 < n:
            m = _COLON_NAME.match(path, i + 1)
            if m:
                names.append(m.group(0))
                i = m.end()
                if i < n and path[i] == "<":          # fiber constraint: skip to the closing '>'
                    depth = 0
                    while i < n:
                        depth += (path[i] == "<") - (path[i] == ">")
                        i += 1
                        if depth == 0:
                            break
            else:
                i += 1
        elif c == "*" and i + 1 < n:
            m = _COLON_NAME.match(path, i + 1)
            if m:
                names.append(m.group(0))
                i = m.end()
            else:
                i += 1
        else:
            i += 1
    return names
