"""GO object-level rules over the object facts of the Go model.

GO-AUTHZ-003  an object id from the request reaches a data access with no proven ownership check
GO-AUTHZ-005  a request body is bound to a struct (or map) with a field a client must not set
GO-AUTHZ-006  a response serializes a stored struct with a secret field

Same ownership as ``rules_taint``: a finding belongs to the analyzer of its route (or one of its
orphans); the owner also reports whatever has no route or whose route framework no analyzer runs.

A false "safe" is the worst outcome. Every route with an id-like parameter is accounted for: it has an
``object_id`` flow, or it gets one REVIEW finding saying why none was seen. An unknown struct, in a model
write or a response, is REVIEW.
"""

from __future__ import annotations

from checks.idor import _is_id_like
from core.models import Finding, Route
from languages.go import flows as fl
from languages.go.auth import AuthVerdict, admin_gate, resolve
from languages.go.facts import Facts, Flow, RouteFact, StructFact
from languages.go.model import GoModel
from languages.go.routes import display_methods, full_path, path_param_names, to_route
from languages.go.tables import load_tables

_MAX_ROUTES = 10
_RESPONSE_LEVELS = 3
_REVIEW = "REVIEW, verify by hand: "

# Go field name (or json tag name) with ``_`` and ``-`` removed and lower-cased
_WRITE_EXACT = {"isadmin", "admin", "permissions", "balance", "ownerid", "userid", "verified"}
_WRITE_PREFIX = ("role", "password")
_LEAK_EXACT = {"apikey"}
_LEAK_PREFIX = ("password",)
_LEAK_SUFFIX = ("hash", "token", "secret")


def _norm(name: str) -> str:
    return name.replace("_", "").replace("-", "").lower()


def _names(f) -> list[str]:
    return [_norm(f.name)] + ([_norm(f.json)] if f.json else [])


def sensitive_for_write(f) -> bool:
    return any(n in _WRITE_EXACT or n.startswith(_WRITE_PREFIX) for n in _names(f))


def sensitive_for_response(f) -> bool:
    return any(n in _LEAK_EXACT or n.startswith(_LEAK_PREFIX) or n.endswith(_LEAK_SUFFIX)
               for n in _names(f))


def _label(f) -> str:
    return f"{f.name} (json \"{f.json}\")" if f.json and _norm(f.json) != _norm(f.name) else f.name


# --------------------------------------------------------------------------
# ownership and routes

class _Owner:
    def __init__(self, model: GoModel, routes, framework: str, orphans: list[str], owner: bool):
        self.model, self.owner = model, owner
        self.mine = {framework, *orphans}
        self.ran = set(model.cache.get("enumerated") or [framework])
        self.by_route = {id(rf): route for rf, route, _ in routes}
        self.tables = None

    def owns(self, rf: RouteFact | None) -> bool:
        if rf is None:
            return self.owner
        return rf.framework in self.mine or (self.owner and rf.framework not in self.ran)

    def route(self, rf: RouteFact | None) -> Route | None:
        if rf is None:
            return None
        route = self.by_route.get(id(rf))
        if route is None:
            self.tables = self.tables or load_tables()
            route = to_route(rf, self.model.facts, resolve(rf, self.model.facts, self.tables),
                             degraded=bool(self.model.degraded))
        return route


def _route_label(rf: RouteFact, facts: Facts) -> str:
    methods = "ANY" if rf.methods is None else ",".join(display_methods(rf))
    return f"{methods} {full_path(rf, facts)}"


def _listed(items: list[str]) -> str:
    text = ", ".join(items[:_MAX_ROUTES])
    rest = len(items) - _MAX_ROUTES
    return f"{text} and {rest} more" if rest > 0 else text


def _handler_routes(rf: RouteFact, facts: Facts) -> list[RouteFact]:
    """Every route served by the handler of ``rf`` (``rf`` first). ``flows.route_for`` returns only the first
    one, so a handler on several routes would leave the others looking unaccounted for."""
    if rf.handler is None:
        return [rf]
    return [rf] + [r for r in facts.routes if r is not rf and r.handler == rf.handler]


def _also_text(rf: RouteFact | None, facts: Facts) -> str:
    if rf is None:
        return ""
    others = _handler_routes(rf, facts)[1:]
    if not others:
        return ""
    return " The same handler also serves: " + _listed([_route_label(r, facts) for r in others]) + "."


def _object_flows_by_route(model: GoModel) -> dict[int, list[Flow]]:
    """ALL request-side ``object_id`` flows of each route (not only the selected ones). A flow of a handler
    that serves several routes counts for each of them."""
    cached = model.cache.get("object_flows_by_route")
    if cached is not None:
        return cached
    out: dict[int, list[Flow]] = {}
    for f in model.facts.flows:
        if f.cls != "object_id" or f.source.kind == "outbound":
            continue
        rf = fl.flow_route(f, model.facts)
        if rf is not None:
            for r in _handler_routes(rf, model.facts):
                out.setdefault(id(r), []).append(f)
    model.cache["object_flows_by_route"] = out
    return out


# --------------------------------------------------------------------------
# GO-AUTHZ-003

def _judge(f: Flow) -> str | None:
    """What the rule does with an object-id flow: ``finding``, ``review`` or None (let through)."""
    if f.identity == "none":
        return "review" if fl.review_causes(f) else "finding"
    if f.identity in ("compare", "query"):
        return "review" if fl.review_causes(f) else None
    return "review"          # unknown, or anything a newer helper may say


def _id_params(rf: RouteFact, facts: Facts) -> list[str]:
    path = [n for n in path_param_names(full_path(rf, facts)) if _is_id_like(n)]
    extra = [n for n in rf.extra_params if _is_id_like(n) and n not in path]
    return list(dict.fromkeys(path + extra))


def _key(name: str) -> str:
    """A parameter or source name for comparison: the last part of a dotted name, case, ``_`` and ``-``
    ignored (producers emit the literal key, a bound field or ``req.OrgID``)."""
    return _norm(name.rsplit(".", 1)[-1])


def _uncovered(params: list[str], flows: list[Flow]) -> list[str]:
    """The id parameters no flow of the route is known to carry. A flow whose source name is unknown covers
    a parameter only when the route has a single id-like parameter."""
    named = {_key(f.source.name) for f in flows if f.source.name}
    if len(params) == 1 and any(not f.source.name for f in flows):
        return []
    return [p for p in params if _key(p) not in named]


def _why_no_flow(rf: RouteFact, model: GoModel) -> str:
    if rf.handler is None:
        if rf.handler_name.startswith("<inline"):
            return ("the handler is an inline function and no data-access call that receives the id "
                    "was seen in it")
        return f"the handler ({rf.handler_name}) could not be resolved to a function"
    fn = model.facts.functions.get(rf.handler)
    for lf in model.facts.limited_functions:
        if lf.function == rf.handler or (fn is not None and lf.file == fn.file
                                         and lf.start_line == fn.start_line):
            return (f"the handler ({rf.handler_name}) was limited ({lf.reason}) and its object ids "
                    "could not be followed")
    return ("no data-access call that receives the id was seen in the handler; a data layer the "
            "scanner does not model (an ORM, a service or a gRPC client) looks the same")


def _route_review(model: GoModel, rf: RouteFact, route: Route | None, params: list[str],
                  seen: bool) -> Finding:
    if seen:
        why = ("the handler's other object ids were followed to a data access, but this one was never "
               "seen reaching one; a data layer the scanner does not model (an ORM, a service or a gRPC "
               "client) looks the same")
    else:
        why = _why_no_flow(rf, model)
    desc = (f"The route takes an object id ({', '.join(params)}) but no object access with an ownership "
            f"check could be judged for it: {why}. Verify by hand that the handler checks "
            "that the caller may access the referenced object.")
    if model.degraded:
        desc += f" The analysis is degraded ({model.degraded})."
    return Finding(
        check_id="GO-AUTHZ-003", severity="medium",
        title="Route takes an object id and no ownership check was judged",
        description=desc, file=rf.file, line=rf.line, route=route, confidence="REVIEW")


def _bare(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _admin_only(model: GoModel, sel: fl.Selected, rf: RouteFact | None) -> list[str] | None:
    """The names of the administrator middleware when EVERY route that can start the flow has one, else
    None. For the flow and for every flow folded into it: the routes of its handler (where its route is
    known) and the routes of every function in its ``entries`` (the functions that can start it). A flow
    without a list of entries, an entry nobody calls that is no route's handler, or no route at all leaves
    the finding as it is. A route whose handler was not resolved is never taken as the administrator route of a
    function with the same name; it may still be a public one, so it needs the middleware too. A ``ServeHTTP``
    method can be registered through a value of its type, which names no function, so its routes are not known."""
    facts = model.facts
    routes: list[RouteFact] = []
    tables = load_tables()

    def add(rs: list[RouteFact]) -> None:
        routes.extend(r for r in rs if not any(r is x for x in routes))

    for g in [sel.flow, *sel.folded]:
        grf = rf if g is sel.flow else fl.flow_route(g, facts)
        if grf is not None:
            add(_handler_routes(grf, facts))
        entries = g.entries
        if not entries:
            return None
        for e in entries:
            bare = _bare(e.function)
            served = [r for r in facts.routes if r.handler == e.function]
            if bare == "ServeHTTP" or not e.called and not served:
                return None
            if any(r.handler is None and _bare(r.handler_name) == bare and admin_gate(r, facts, tables) is None
                   for r in facts.routes):
                return None
            add(served)
    if not routes:
        return None
    names: list[str] = []
    for r in routes:
        name = admin_gate(r, facts, tables)
        if name is None:
            return None
        if name not in names:
            names.append(name)
    return names


def _object_finding(model: GoModel, sel: fl.Selected, route: Route | None, rf: RouteFact | None) -> Finding | None:
    f = sel.flow
    verdict = _judge(f)
    if verdict is None:
        return None
    parts = ["An object id from the request reaches a data access and no check that the object belongs "
             "to the caller was found.", fl.path_text(f)]
    if sel.merged:
        parts.append(f"+{sel.merged} more source(s) reach this sink.")
    other_rfs: list[RouteFact] = []
    if rf is not None:
        other_rfs += _handler_routes(rf, model.facts)[1:]
    for g in sel.folded:
        if g.cls != "object_id" or g.source.kind == "outbound" or _judge(g) is None:
            continue
        grf = fl.flow_route(g, model.facts)
        if grf is None or grf is rf:
            continue
        if not any(grf is x for x in other_rfs):
            other_rfs.append(grf)
    if other_rfs:
        order = {id(r): i for i, r in enumerate(model.facts.routes)}
        other_rfs.sort(key=lambda r: order.get(id(r), 0))
        labels = list(dict.fromkeys(_route_label(r, model.facts) for r in other_rfs))
        parts.append("The same data access is also reached from: " + _listed(labels) + ".")
    why = []
    if f.identity not in ("none", "compare", "query"):
        why.append("an ownership check may exist but could not be proven (a gorm filter such as Where or "
                   "Scopes is never taken as proof of ownership; a check in a helper function, a user row read "
                   "from the database or an administrator check in code is not proven either)")
    if model.degraded:
        why.append(f"the analysis is degraded ({model.degraded})")
    why += [fl._CAUSE_TEXT[c] for c in fl.review_causes(f) if c in fl._CAUSE_TEXT]
    if not why and verdict == "finding":
        names = _admin_only(model, sel, rf)
        if names:
            plural = len(names) > 1
            why.append(f"the route appears to be limited to administrators by {', '.join(names)}, which "
                       f"{'were' if plural else 'was'} matched by name; verify that it rejects everyone else")
    if why:
        parts.append(_REVIEW + "; ".join(why) + ".")
    review = bool(why)
    return Finding(
        check_id="GO-AUTHZ-003", severity="medium",
        title="Object accessed by a request-supplied id without an ownership check",
        description=" ".join(parts), file=f.sink.file, line=f.sink.line, route=route,
        confidence="REVIEW" if review else None)


# --------------------------------------------------------------------------
# GO-AUTHZ-005

def _write_fields(facts: Facts, sid: str) -> tuple[list[str], list[str]]:
    """(sensitive fields not hidden from binding, struct ids missing from the facts), following embedded
    structs. Cycles end."""
    found: list[str] = []
    missing: list[str] = []
    seen: set[str] = set()
    stack = [sid]
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        st = facts.structs.get(cur)
        if st is None:
            missing.append(cur)
            continue
        for f in st.fields:
            if sensitive_for_write(f) and not f.binding_hidden:
                found.append(_label(f) if cur == sid else f"{st.name}.{_label(f)}")
            if f.embedded and f.type_ref:
                stack.append(f.type_ref)
    return found, missing


def _write_finding(model: GoModel, sel: fl.Selected, route: Route | None) -> Finding | None:
    f = sel.flow
    facts = model.facts
    parts: list[str] = []
    unknown_only = False
    if f.type == "map":
        what = "A request body is bound to a map, so a client can set any key."
        found: list[str] = []
        missing: list[str] = []
    elif f.type is None:
        found, missing = [], ["(no type)"]
        what = ""
    else:
        found, missing = _write_fields(facts, f.type)
        what = ""
    if f.type == "map":
        parts.append(what)
    elif found:
        parts.append(f"A request body is bound to {f.type}, which has field(s) a client must not set: "
                     + ", ".join(found) + ".")
    elif f.type is None:
        unknown_only = True
        parts.append("A request body is bound to a value whose struct type could not be determined, so "
                     "its fields could not be checked.")
    elif missing:
        unknown_only = True
        parts.append(f"A request body is bound to {f.type}, whose definition (or an embedded struct, "
                     f"{', '.join(missing)}) is not in the facts, so its fields could not be checked.")
    else:
        return None
    if found and missing:
        parts.append(f"The embedded struct(s) {', '.join(missing)} are not in the facts and were not checked.")
    parts.append(fl.path_text(f))
    if sel.merged:
        parts.append(f"+{sel.merged} more source(s) reach this sink.")
    also = _also_text(fl.flow_route(f, facts), facts).strip()
    if also:
        parts.append(also)
    review = fl.review_text(model, f)
    struct = facts.structs.get(f.type) if f.type else None
    if struct is not None and struct.resolution == "name" and not review:
        review = _REVIEW + "the struct was matched by name only."
    if unknown_only and not review:
        review = _REVIEW + "the struct is not in the facts."
    if review:
        parts.append(review)
    return Finding(
        check_id="GO-AUTHZ-005", severity="medium",
        title="Request body bound to a model with fields a client must not set",
        description=" ".join(parts), file=f.sink.file, line=f.sink.line, route=route,
        confidence="REVIEW" if (review or fl.is_review(model, f)) else None)


# --------------------------------------------------------------------------
# GO-AUTHZ-006

def _response_structs(facts: Facts, root: str, xml: bool = False
                      ) -> tuple[list[tuple[StructFact, list[str]]], list[str]]:
    """The structs a response reaches within three levels that are persisted and have a secret field
    that is not json-hidden, and the ids that are missing from the facts. A json-hidden field is not
    followed. In an XML response a ``json:"-"`` tag hides nothing."""
    leaks: list[tuple[StructFact, list[str]]] = []
    missing: list[str] = []
    seen = {root}
    level = [root]
    for depth in range(_RESPONSE_LEVELS + 1):
        nxt: list[str] = []
        for sid in level:
            st = facts.structs.get(sid)
            if st is None:
                missing.append(sid)
                continue
            if st.persisted:
                names = [_label(f) for f in st.fields
                         if sensitive_for_response(f) and (xml or not f.json_hidden)]
                if names:
                    leaks.append((st, names))
            if depth == _RESPONSE_LEVELS:
                continue
            for f in st.fields:
                if f.type_ref and (xml or not f.json_hidden) and f.type_ref not in seen:
                    seen.add(f.type_ref)
                    nxt.append(f.type_ref)
        level = nxt
    return leaks, missing


def _response_findings(model: GoModel, own: _Owner) -> list[Finding]:
    out: list[Finding] = []
    seen: set = set()
    facts = model.facts
    for r in facts.responses:
        rf = fl.route_for(r, facts)
        if not own.owns(rf):
            continue
        route = None
        if r.type is None:
            key = (r.file, r.line, r.closure_line, None)
            if key in seen:
                continue
            seen.add(key)
            why = ["the type of the value could not be determined"]
            if model.degraded:
                why.append(f"the analysis is degraded ({model.degraded})")
            out.append(Finding(
                check_id="GO-AUTHZ-006", severity="medium",
                title="Response exposes secret fields of a stored model",
                description=(f"{fl.where(r)} serializes a value whose struct type could not be determined "
                             "(an interface parameter, an any field or a type parameter), so whether it "
                             "holds a stored struct with secret fields could not be checked. " + _REVIEW
                             + "; ".join(why) + "." + _also_text(rf, facts)),
                file=r.file, line=r.line, route=own.route(rf), confidence="REVIEW"))
            continue
        xml = "xml" in r.api.lower()
        leaks, missing = _response_structs(facts, r.type, xml)
        base = (r.file, r.line, r.closure_line, r.api, r.type)
        items = [(st.id, st, names) for st, names in leaks] + [(sid, None, None) for sid in missing]
        for sid, st, names in items:
            key = (*base, sid)
            if key in seen:
                continue
            seen.add(key)
            if route is None:
                route = own.route(rf)
            where = fl.where(r)
            if st is not None:
                text = (f"{where} serializes {r.type}, which holds the stored struct {st.id} with "
                        f"field(s) that are not hidden from JSON: {', '.join(names)}."
                        if st.id != r.type else
                        f"{where} serializes the stored struct {r.type} with field(s) that are not "
                        f"hidden from JSON: {', '.join(names)}.")
                why = []
                if model.degraded:
                    why.append(f"the analysis is degraded ({model.degraded})")
                if r.resolution == "name" or st.resolution == "name":
                    why.append("the response or struct was matched by name only")
                if xml:
                    names_note = " (an XML response: a json:\"-\" tag does not hide a field)"
                    text += names_note
            else:
                text = (f"{where} serializes {r.type}; the struct {sid} is not in the facts, so its "
                        "fields could not be checked.")
                why = ["a struct the response reaches is not in the facts"]
                if model.degraded:
                    why.append(f"the analysis is degraded ({model.degraded})")
            if why:
                text += " " + _REVIEW + "; ".join(why) + "."
            text += _also_text(rf, facts)
            out.append(Finding(
                check_id="GO-AUTHZ-006", severity="medium",
                title="Response exposes secret fields of a stored model",
                description=text, file=r.file, line=r.line, route=route,
                confidence="REVIEW" if why else None))
    return out


# --------------------------------------------------------------------------

def check(model: GoModel, routes: list[tuple[RouteFact, Route, AuthVerdict]], framework: str,
          orphans: list[str], owner: bool) -> list[Finding]:
    """Object-level findings of this analyzer: see the module text for what belongs to it."""
    own = _Owner(model, routes, framework, orphans, owner)
    facts = model.facts
    out: list[Finding] = []
    for sel in fl.selection(model):
        f = sel.flow
        if f.source.kind == "outbound" or f.cls not in ("object_id", "model_write"):
            continue
        rf = fl.flow_route(f, facts)
        if not own.owns(rf):
            continue
        if f.cls == "object_id":
            finding = _object_finding(model, sel, own.route(rf), rf)
        else:
            finding = _write_finding(model, sel, own.route(rf))
        if finding is not None:
            out.append(finding)
    by_route = _object_flows_by_route(model)
    for rf in facts.routes:
        if not own.owns(rf):
            continue
        params = _id_params(rf, facts)
        if not params:
            continue
        flows = by_route.get(id(rf)) or []
        missing = _uncovered(params, flows) if flows else params
        if missing:
            out.append(_route_review(model, rf, own.route(rf), missing, bool(flows)))
    out += _response_findings(model, own)
    return out
