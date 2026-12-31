"""JS-AUTHZ-004 ownership of a record named by the request, JS-AUTHZ-005 mass assignment and
JS-AUTHZ-006 a whole record with a secret field sent in a response.

For 004 and 005 the data flows of `taint.py` are followed into the data-layer calls; here the call is
read: which argument is the key, which is the data that is written. 006 follows no request data. Each rule has
a module of its own, `rules_records_owner`, `_assign` and `_exposure`, on what `rules_records_common` holds.
"""
from __future__ import annotations

from checks.jsengine.exprs import text as render
from checks.jsengine.taint_tables_records import MODELS, RAW, SINKS
from checks.jsengine.rules_records_common import (_MODEL_NAME, _method, Code, Where, _through_wrapper, _access,
                                                  _is_record, Schemas, Entry)
from checks.jsengine.rules_records_owner import _project_scoping, _ownership, _ownership_findings
from checks.jsengine.rules_records_assign import _mass, _copied, _written, _mass_findings
from checks.jsengine.rules_records_exposure import _exposure_findings


# -- all of it --------------------------------------------------------------------

def check(model, routes: list) -> list:
    from checks.jsengine import taint

    code = Code(model)
    entries = [Entry(code, r) for r in routes]
    wheres = {id(e): Where(code, e.handler, e.fns) for e in entries if e.handler}
    schemas = Schemas(code)
    flows = taint.flows(model, routes, SINKS, sanitizers=(), models=MODELS, keep_converted=True)
    scoping = _project_scoping(code, {e.handler.id for e in entries if e.handler})
    by_fn: dict = {}
    for e in entries:
        for f in e.fns if e.handler else ():
            by_fn.setdefault(f.id, []).append(e)

    def routes_of(flow, fn) -> list:
        """The routes that run `fn` with the request read of the flow."""
        found = by_fn.get(fn.id, [])
        source = code.around(*flow.source[:2])
        own = [e for e in found if source and any(f.id == source.id for f in e.fns)]
        return [(e, wheres[id(e)]) for e in own or found]

    owned, mass, seen = [], [], set()
    for flow in flows:
        if flow.source is None:
            continue
        for fn, call in code.calls_by_line.get((flow.file, flow.line), ()):
            made = call.get("k") == "new" and flow.sink.symbol.endswith("#model")
            if not (made or flow.sink.symbol.endswith(f".{_method(call)}")):
                continue
            mark = (id(call), flow.source)
            if mark in seen:
                continue
            seen.add(mark)
            receiver = (call.get("callee") or {}).get("obj")
            if any("is not traced" in d for d in flow.doubts) and not (
                    _MODEL_NAME.search(render(receiver or {})) or schemas.of(fn, receiver)[1]
                    or _is_record(code, fn, receiver)):
                continue
            access = _access(code, fn, call)
            if access is None:
                if _method(call) in RAW:
                    for entry, where in routes_of(flow, fn):
                        for caller, at, inner in _through_wrapper(code, where, fn, call):
                            owned += _ownership(code, schemas, flow, caller, at, inner,
                                                lambda _f, _c, pair=(entry, where): [pair], scoping,
                                                via=(code.rel(caller), at.get("line", 0)))
                continue
            owned += _ownership(code, schemas, flow, fn, call, access, routes_of, scoping)
            mass += _mass(code, schemas, flow, fn, call, access, routes_of)
    for e in entries:
        if e.handler:
            mass += _copied(code, e, wheres[id(e)])
            mass += _written(code, e, wheres[id(e)])
    return (_ownership_findings(model, owned) + _mass_findings(model, mass)
            + _exposure_findings(code, schemas, entries, wheres))
