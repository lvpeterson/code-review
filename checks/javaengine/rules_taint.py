"""Injection findings from the taint solver, one per sink line and rule: SQL, command, path traversal,
SSRF, redirect, sort, expression, template and view name, LDAP, XPath, JNDI, header and reflected XSS.
A finding is certain only when the whole flow was followed; otherwise it is REVIEW.

`solved` runs the solver once per model: `rules_parsers` reads the tainted parser and deserializer
lines from it."""
from __future__ import annotations

from dataclasses import replace

from checks.javaengine import sites, taint_solver, taint_sources, taint_web
from checks.javaengine.findings import java_finding
from checks.javaengine.ir import iter_types
from checks.javaengine.taint import OLD_CLASSES

_TITLES = {
    "JAVA-INJ-001": "SQL injection",
    "JAVA-INJ-003": "Command injection",
    "JAVA-PATH-001": "Path traversal",
    "JAVA-SSRF-001": "Server-side request forgery",
    "JAVA-REDIR-001": "Open redirect",
    "JAVA-INJ-002": "Sort column from the request",
    "JAVA-INJ-004": "Expression or code injection",
    "JAVA-INJ-005": "Server-side template injection",
    "JAVA-INJ-006": "LDAP or XPath injection",
    "JAVA-INJ-007": "JNDI injection",
    "JAVA-INJ-008": "Header injection",
    "JAVA-XSS-001": "Cross-site scripting",
}
# Reported by `rules_parsers`, which knows whether the library is unsafe; a Sort object only matters
# where it meets a native query.
_ELSEWHERE = frozenset({"xml", "deser", "sortobj"})
# The address of the current request: a redirect to it is not an open redirect.
_OWN_ADDRESS = ("ServletUriComponentsBuilder.", ".getServerName", ".getRequestURL")
_UNRESOLVED = (" (unresolved)", " (reflection)")

# Added to every scan the taint rules run on: what they can get wrong or miss. The README says the same at length.
LIMITS_NOTE = (
    "A certain injection finding may still be blocked by the app's own filter or check: the scanner "
    "recognises only some of those (they give REVIEW), so look for one on the path. "
    "Injection rules (SQL, command, path, SSRF, redirect, expression, template, LDAP, XPath, JNDI, header, "
    "XSS) can miss a flow through: second-order (stored) data; a Feign client with a URI parameter; sort columns "
    "(ORDER BY) handed to a query another way than JpaSort, PageHelper or a native @Query; a Lombok @Builder object handed to a thread; exception messages (from "
    "library calls or helpers) are not followed into sinks; a statically imported container "
    "(LIST.add(q)); a bound request getter used as a Supplier (request::getQueryString); a builder alias (c = b; c.host(q)); "
    "list.toArray(arr); a helper called inside code nested over 100 levels deep; Files existence and metadata reads (not sinks); and reflection, which gives "
    "REVIEW only when its result is used.")


def _method(key: str) -> str:
    """"com.example.Type#name:line" -> "Type.name"."""
    owner, _, name = key.partition("#")
    return f"{owner.rsplit('.', 1)[-1]}.{name.partition(':')[0]}"


def solved(model, routes: list):
    """(seeds, solver result) for the model, computed once."""
    cached = model.cache.get("taint_solved")
    if cached is None:
        seeds = taint_sources.seeds(model, routes)
        cached = model.cache["taint_solved"] = (
            seeds, taint_solver.solve(model, seeds, taint_sources.field_taints(model)))
    return cached


def certain(hit, cut: dict) -> bool:
    return (taint_solver.certain(hit, cut) and not hit.sink.review
            and not (hit.sink.cls == "redirect" and hit.taint.built_url)
            and (hit.sink.cls in OLD_CLASSES or hit.taint.unchecked))


_DOUBTED = ("on the way the value is tested by a condition, handed to another method or changed by a call; "
            "read whether that limits it")


def _cause(hit, cut: dict) -> str:
    value = hit.taint
    if hit.sink.review:
        return hit.sink.review
    if value.all_filtered:
        helpers = sorted({h for _, h in value.filtered})
        named = ", ".join(f"{h}(...)" for h in helpers[:3]) + (" and others" if len(helpers) > 3 else "")
        return (f"the app's own {named} {'checks or cleans' if len(helpers) == 1 else 'check or clean'} this value "
                "first; the scan does not judge whether that stops an attack, so read it")
    for h in value.hops:
        if h.text.endswith(" (unknown receiver)"):
            call = h.text.removeprefix("source: ").removesuffix(" (unknown receiver)")
            what = "an archive entry name" if any(o.kind == "archive" for o in value.origins) else "request input"
            return f"the receiver type of {call} could not be told, so it may not be {what}"
        for mark in _UNRESOLVED:
            if h.text.endswith(mark):
                call = h.text[:-len(mark)].removeprefix("passes through ")
                return f"the flow passes through {call}, which the scan could not resolve"
    if cut.get(hit.method_key) == "time budget":
        return "analysis stopped at the time budget"
    for key, reason in cut.items():
        name = _method(key)
        if key == hit.method_key or any(f"passes through {name}(" in h.text for h in value.hops):
            return f"analysis was cut short in {name}: {reason}"
    if value.truncated:
        return "too many inputs reach this point to track them all"
    if hit.sink.cls == "ssrf" and value.fixed_host and not value.via_unknown:
        where = ("comes from configuration" if value.configured else "is fixed" if value.host_from is None
                 else "is not taken from the request, as far as the scan can tell")
        return f"the host {where}; the request controls the path or query"
    if hit.sink.cls not in OLD_CLASSES and not value.unchecked:
        return _DOUBTED
    if hit.sink.cls == "redirect" and value.built_url:
        return taint_web.MADE_BY_BUILDER
    return ("part of the flow could not be followed (an unresolved call, unreadable code, an aspect that "
            "rewrites the arguments, or an unknown receiver type)")


def _what(origin) -> str:
    if origin.kind == "archive":
        return f"an archive entry name ({origin.label.rsplit('.', 2)[-2]}.getName)"
    if "." in origin.label:
        return f"request input ({'.'.join(origin.label.rsplit('.', 2)[-2:])})"
    return f"request parameter {origin.label}"


def _description(hit, cut: dict, certain: bool) -> str:
    value, sink = hit.taint, hit.sink
    origins = sorted(value.origins, key=lambda o: (o.file, o.line, o.label))
    what = list(dict.fromkeys(_what(o) for o in origins))
    source = ", ".join(what[:3]) + (" and others" if len(what) > 3 else "") if what else "request input"
    owner = sink.type.rsplit(".", 1)[-1]
    call = f"new {owner}(...)" if sink.ctor else f"{owner}.{sink.method}(...)"
    if sink.where:
        call = f"{owner}.{sink.method}(...)"
    if sink.method == "return":
        call = f"the value {owner} returns"
    path = [f"{h.file}:{h.line} {h.text}" for h in value.hops]
    path.append(f"{hit.file}:{hit.line} reaches {call}")
    text = f"{source[0].upper()}{source[1:]} reaches {call}. Path: " + "; ".join(path) + "."
    if sink.where:
        text += f" {sink.where}."
    if not certain:
        text += f" Review: {_cause(hit, cut)}."
    elif sink.cls == "ssrf" and value.bare_base:
        text += " Note: if the configured base has no trailing slash, the input can change the host."
    return text


def _title(sink, origins) -> str:
    if sink.cls != "sql" and sink.title:
        return sink.title
    title = _TITLES[sink.rule]
    if sink.rule == "JAVA-PATH-001" and any(o.kind == "archive" for o in origins):
        return f"{title} (zip slip)"
    owner = sink.type.rsplit(".", 1)[-1]
    call = sink.title or (f"new {owner}" if sink.ctor else f"{owner}.{sink.method}")
    return f"{title} via {call}"


def _routes_of(seeds: list, origins: list, handlers: dict):
    """The route of a request parameter, else of the handler the source call sits in."""
    keys = [(o.file, o.line, o.label) for o in origins]
    found = next((handlers[k] for k in keys if k in handlers), None)
    if found is not None:
        return found
    for file, line, _ in keys:
        around = [(s.method.end_line - s.method.start_line, i) for i, s in enumerate(seeds)
                  if s.route is not None and s.file == file and s.method.start_line <= line <= s.method.end_line]
        if around:
            return seeds[min(around)[1]].route
    return None


def _file_imports(model, file: str) -> list[str]:
    f = model.file(file)
    return f.imports if f is not None else []


_CONTEXTS = ("SimpleEvaluationContext", "StandardEvaluationContext")


def _contexts(model, file: str, line: int) -> set[str]:
    """The evaluation context types the method holding `line` names."""
    found = model.cache.get("spel_contexts")
    if found is None:
        found = model.cache["spel_contexts"] = {}
        for body in sites.bodies(model):
            words = {w for n in sites.walk(body.m.body) for v in n.values() if isinstance(v, str)
                     for w in _CONTEXTS if v.endswith(w)}
            found.setdefault(body.f.path, []).append((body.m.line, body.m.end_line, words))
    return set().union(*(w for first, last, w in found.get(file, ()) if first <= line <= last))


def _uses_thymeleaf(model, file: str) -> bool:
    return any("thymeleaf" in artifact for _, artifact, _ in model.module_of(file).effective_dependencies)


def _adjust(model, hit):
    """What only the whole project can tell about a hit."""
    sink = hit.sink
    if sink.rule == "JAVA-INJ-004":
        used = _contexts(model, hit.file, hit.line) \
            or {i.rsplit(".", 1)[-1] for i in _file_imports(model, hit.file) if i.endswith(_CONTEXTS)}
        if used == {"SimpleEvaluationContext"}:
            return replace(hit, sink=replace(sink, severity="medium", review=(
                "SimpleEvaluationContext is used here, which stops most code execution; check that this "
                "expression is only evaluated with it")))
    if sink.rule == "JAVA-INJ-005" and sink.cls == "view" and not sink.review \
            and sink.title != taint_web.FORWARD and not _uses_thymeleaf(model, hit.file):
        return replace(hit, sink=replace(sink, review=(
            "no Thymeleaf dependency was found for this module; check which view technology reads the name")))
    return hit


def _own_address(hit) -> bool:
    return hit.sink.cls == "redirect" and (hit.taint.host_done or all(
        any(x in o.label for x in _OWN_ADDRESS) for o in hit.taint.origins))


_SORT_TYPES = frozenset({"Pageable", "Sort", "PageRequest"})
_SORT_REVIEW = "the client may choose the column the native query is ordered by; check for an allow list"


def _native_sorted(model) -> dict[tuple[str, int], list[tuple[str, int]]]:
    """(method, arity) -> [(repository type, position of its Sort or Pageable)] for native queries."""
    out: dict = {}
    for f in model.files:
        for t in iter_types(f):
            for m in t.methods:
                query = sites.annotation(m.annotations, "Query")
                if query is None or sites.literal(query.args.get("nativeQuery")) is not True:
                    continue
                for i, p in enumerate(m.params):
                    if p.type.partition("<")[0].rsplit(".", 1)[-1] in _SORT_TYPES:
                        out.setdefault((m.name, len(m.params)), []).append((t.qualified, i))
    return out


def _sort_argument(model, site, arg, built: set) -> str | None:
    """"handler": a Pageable or Sort the handler itself was bound with; "review": one that may carry the
    request's column; None: nothing to report."""
    body = site.body
    if arg.get("k") == "name":
        param = next((p for p in body.m.params if p.name == arg.get("id")), None)
        if param is not None:
            handler = any(a.name.rsplit(".", 1)[-1].endswith("Mapping") for a in body.m.annotations)
            read = any(c.name == "getSort" for c in body.calls)
            # named once: nothing else in the handler tests, changes or hands on the sort order
            once = sum(1 for n in sites.walk(body.m.body)
                       if n.get("k") == "name" and n.get("id") == arg.get("id")) == 1
            return "handler" if handler and once and not read else "review"
        arg = next((n.get("init") for n in sites.walk(body.m.body)
                    if n.get("name") == arg.get("id") and n.get("init")), arg)
    for n in sites.walk(arg):
        if n.get("k") == "call" and n.get("name") in ("by", "asc", "desc") and n.get("args"):
            if (body.f.path, n.get("line")) in built:
                return "handler"
            if any(sites.strings(site, a, model) is None for a in n["args"]):
                return "review"
    return None


def sort_findings(model, routes: list) -> list:
    """A Sort or Pageable that reaches a native query."""
    methods = _native_sorted(model)
    if not methods:
        return []
    seeds, result = solved(model, routes)
    built = {(h.file, h.line) for h in result.hits
             if h.sink.cls == "sortobj" and certain(h, result.cut_methods)}
    out = []
    for (name, arity), owners in sorted(methods.items()):
        for site in sites.sites(model, name):
            if len(site.args) != arity:
                continue
            for owner, i in owners:
                if site.owner != owner:
                    continue
                how = _sort_argument(model, site, site.args[i], built)
                if how is None:
                    continue
                route = next((r for r in routes if r.file == site.file
                              and r.handler_name == site.body.m.name), None)
                sure = how == "handler"
                text = (f"A sort order from the caller reaches the native query {owner.rsplit('.', 1)[-1]}."
                        f"{name}, which appends it to the SQL text.")
                if not sure:
                    text += f" Review: {_SORT_REVIEW}."
                out.append(java_finding("JAVA-INJ-002", "medium", f"Sort column into native SQL via {name}", text,
                                        site.file, site.line, route=route, confidence=None if sure else "REVIEW"))
    return out


def check(model, routes: list) -> list:
    if LIMITS_NOTE not in model.notes:
        model.notes.append(LIMITS_NOTE)
    seeds, result = solved(model, routes)
    handlers = {(o.file, o.line, o.label): s.route
                for s in seeds if s.route is not None for v in s.params.values() for o in v.origins}
    for note in result.notes:
        if note not in model.notes:
            model.notes.append(note)
    out = []
    for hit in result.hits:          # one per file, line and rule
        if hit.sink.cls in _ELSEWHERE or hit.sink.detail == "model" or _own_address(hit):
            continue
        hit = _adjust(model, hit)
        sure = certain(hit, result.cut_methods)
        origins = sorted((o for o in hit.taint.origins if o.kind == "request"),
                         key=lambda o: (o.file, o.line, o.label))
        route = _routes_of(seeds, origins, handlers)
        out.append(java_finding(
            hit.sink.rule, hit.sink.severity, _title(hit.sink, hit.taint.origins),
            _description(hit, result.cut_methods, sure), hit.file, hit.line,
            route=route, confidence=None if sure else "REVIEW"))
    return _one_per_line(out + sort_findings(model, routes))


def _one_per_line(findings: list) -> list:
    """One finding per place and rule: the certain one."""
    kept: dict = {}
    for f in findings:
        key = (f.file, f.line, f.check_id)
        if key not in kept or (kept[key].confidence and not f.confidence):
            kept[key] = f
    return list(kept.values())
