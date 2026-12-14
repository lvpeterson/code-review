"""GO-AUTHZ-003 (object id), GO-AUTHZ-005 (model write), GO-AUTHZ-006 (response exposure)."""
import pytest

from core.owasp_web import owasp_for
from core.registry import get_analyzer
from languages.go import analyzers as _an  # noqa: F401
from languages.go import model
from languages.go.facts import (Flow, FlowEntry, FlowSink, FlowSource, Hop, LimitedFunction, ResponseFact,
                                StructFact, StructField)
from languages.go.model import GoModel
from tests.test_go_auth import facts as mkfacts, ref as mwref, route, router, use


@pytest.fixture(autouse=True)
def _clean_cache():
    model.clear_cache()
    yield
    model.clear_cache()


def flow(cls="object_id", kind="request", fn="h", sink_line=20, sink_api="(*gorm.DB).First", src_line=10,
         resolution="type", via_unknown=False, detail=None, identity="none", typ=None, closure=None,
         src_file="main.go", entries=None):
    return Flow(
        cls=cls,
        source=FlowSource(kind=kind, name="id", api="(*gin.Context).Param", file=src_file, line=src_line,
                          function=fn, closure_line=closure),
        sink=FlowSink(arg=1, api=sink_api, file="main.go", line=sink_line, function=fn,
                      closure_line=closure),
        hops=[], resolution=resolution, via_unknown=via_unknown, detail=detail, identity=identity, type=typ,
        entries=entries)


def ent(*spec):
    """Entries of a flow: ``"h"`` is an entry nobody calls, ``"h+"`` one that is called."""
    return [FlowEntry(function=x.rstrip("+"), called=x.endswith("+")) for x in spec]


def fld(name, json=None, jh=False, bh=False, ref=None, emb=False):
    return StructField(name=name, json=json, json_hidden=jh, binding_hidden=bh, type_ref=ref, embedded=emb)


def struct(sid, fields, persisted=False, resolution="type"):
    return StructFact(id=sid, name=sid.rsplit(".", 1)[-1], file="m.go", line=1, persisted=persisted,
                      resolution=resolution, fields=fields)


def resp(typ, line=30, fn="h", resolution="type", closure=None):
    return ResponseFact(api="(*gin.Context).JSON", file="main.go", line=line, function=fn,
                        closure_line=closure, type=typ, resolution=resolution)


def id_route(path="/x/:id", rtr="g", fw="gin", handler="h", **kw):
    r = route(rtr=rtr, fw=fw, path=path, **kw)
    r["handler"] = handler
    return r


def install(tmp_path, flows=(), structs=(), responses=(), limited=(), enumerated=("gin",), routes=None,
            routers=None, degraded=None, functions=None):
    f = mkfacts(routers or [router("g")], routes or [id_route()])
    f.flows = list(flows)
    f.structs = {s.id: s for s in structs}
    f.responses = list(responses)
    f.limited_functions = list(limited)
    root = tmp_path.resolve()
    m = GoModel(root=root, facts=f, degraded=degraded, notes=[])
    m.cache["enumerated"] = list(enumerated)
    model._CACHE[root] = m
    return m


def run(tmp_path, fw="gin"):
    return get_analyzer("go", fw)(tmp_path).analyze()


def obj(res, rid=None):
    ids = (rid,) if rid else ("GO-AUTHZ-003", "GO-AUTHZ-005", "GO-AUTHZ-006")
    return [f for f in res.findings if f.check_id in ids]


# -- OWASP --------------------------------------------------------------------------

@pytest.mark.parametrize("rid,c25,c21,api", [
    ("GO-AUTHZ-003", "A01", "A01", "API1"), ("GO-AUTHZ-005", "A06", "A04", "API3"),
    ("GO-AUTHZ-006", "A06", "A04", "API3")])
def test_owasp_rows(rid, c25, c21, api):
    plain, surf = owasp_for(rid, False), owasp_for(rid, True)
    assert plain["2025"].startswith(c25 + ":2025") and plain["2021"].startswith(c21 + ":2021")
    assert "api2023" not in plain and surf["api2023"].startswith(api + ":2023")


# -- 003 -----------------------------------------------------------------------------

def test_identity_none_is_a_finding(tmp_path):
    install(tmp_path, [flow(identity="none")])
    [x] = obj(run(tmp_path))
    assert (x.check_id, x.severity, x.confidence) == ("GO-AUTHZ-003", "medium", None)
    assert (x.file, x.line) == ("main.go", 20) and x.route.path == "/x/:id"


def test_unknown_is_review_and_says_gorm_is_no_proof(tmp_path):
    install(tmp_path, [flow(identity="unknown")])
    [x] = obj(run(tmp_path))
    assert x.confidence == "REVIEW"
    assert "ownership check may exist but could not be proven" in x.description
    assert "gorm" in x.description and "never taken as proof" in x.description


@pytest.mark.parametrize("ident", ["compare", "query"])
def test_resolved_compare_and_query_are_not_reported(tmp_path, ident):
    install(tmp_path, [flow(identity=ident)])
    assert obj(run(tmp_path)) == []


@pytest.mark.parametrize("ident", ["compare", "query"])
@pytest.mark.parametrize("kw,text", [({"resolution": "name"}, "name only"),
                                     ({"via_unknown": True}, "could not be analysed"),
                                     ({"kind": "unproven"}, "not proven")])
def test_compare_and_query_with_a_review_cause_are_review(tmp_path, ident, kw, text):
    install(tmp_path, [flow(identity=ident, **kw)])
    [x] = obj(run(tmp_path))
    assert x.confidence == "REVIEW" and text in x.description


def test_none_with_review_cause_is_a_review_finding(tmp_path):
    install(tmp_path, [flow(identity="none", resolution="name")])
    [x] = obj(run(tmp_path))
    assert x.confidence == "REVIEW" and x.check_id == "GO-AUTHZ-003"


def test_degraded_model_marks_findings_review(tmp_path):
    install(tmp_path, [flow(identity="none")], degraded="front end only")
    [x] = obj(run(tmp_path))
    assert x.confidence == "REVIEW" and "front end only" in x.description


def test_outbound_object_flow_is_not_reported_and_does_not_account_for_the_route(tmp_path):
    install(tmp_path, [flow(kind="outbound", identity="none")])
    [x] = obj(run(tmp_path))
    assert x.confidence == "REVIEW" and "no data-access" in x.description    # the route REVIEW, not a flow finding


# every id route is accounted for

def test_id_route_without_flow_is_review_naming_the_cause(tmp_path):
    install(tmp_path)
    [x] = obj(run(tmp_path))
    assert (x.check_id, x.confidence, x.severity) == ("GO-AUTHZ-003", "REVIEW", "medium")
    assert x.route.path == "/x/:id" and "id" in x.description
    assert "no data-access" in x.description or "never seen" in x.description


def test_id_route_with_unresolved_handler_says_so(tmp_path):
    r = id_route()
    r["handler"] = None
    r["handler_name"] = "svc.Get"
    install(tmp_path, routes=[r])
    [x] = obj(run(tmp_path))
    assert x.confidence == "REVIEW" and "could not be resolved" in x.description


def test_id_route_with_limited_handler_says_so(tmp_path):
    lim = LimitedFunction(function="h", file="main.go", start_line=5, end_line=9, reason="types unresolved")
    install(tmp_path, limited=[lim])
    [x] = obj(run(tmp_path))
    assert x.confidence == "REVIEW" and "limited" in x.description


def test_id_route_in_degraded_scan_without_flow_is_review(tmp_path):
    install(tmp_path, degraded="front end only")
    [x] = obj(run(tmp_path))
    assert x.confidence == "REVIEW" and x.check_id == "GO-AUTHZ-003"


def test_query_parameter_id_counts(tmp_path):
    r = id_route(path="/x")
    r["extra_params"] = ["user_id", "q"]
    install(tmp_path, routes=[r])
    [x] = obj(run(tmp_path))
    assert x.confidence == "REVIEW" and "user_id" in x.description


def test_route_without_id_param_is_quiet(tmp_path):
    r = id_route(path="/health")
    r["extra_params"] = ["q", "valid"]
    install(tmp_path, routes=[r])
    assert obj(run(tmp_path)) == []


def test_one_review_per_route_for_several_params(tmp_path):
    r = id_route(path="/u/:user_id/o/:order_id")
    r["extra_params"] = ["item_id"]
    install(tmp_path, routes=[r])
    [x] = obj(run(tmp_path))
    assert "user_id" in x.description and "order_id" in x.description and "item_id" in x.description


def test_id_route_with_a_flow_adds_nothing_besides_the_flow_finding(tmp_path):
    install(tmp_path, [flow(identity="compare")])
    assert obj(run(tmp_path)) == []                       # safe flow: the route is accounted for
    model.clear_cache()
    install(tmp_path, [flow(identity="none")])
    assert len(obj(run(tmp_path))) == 1


def test_flow_of_another_route_does_not_account_for_this_one(tmp_path):
    r2 = id_route(path="/y/:id")
    r2["handler"] = "h2"
    r1 = id_route()
    install(tmp_path, [flow(identity="compare", fn="h")], routes=[r1, r2])
    [x] = obj(run(tmp_path))
    assert x.route.path == "/y/:id" and x.confidence == "REVIEW"


# merged routes

def _two_routes():
    r2 = id_route(path="/y/:id", methods=("POST",))
    r2["handler"] = "h2"
    r2["line"] = 7
    return [id_route(), r2]


def test_merged_flow_names_the_other_reportable_route(tmp_path):
    f1 = flow(identity="none", fn="h", src_line=10)
    f2 = flow(identity="unknown", fn="h2", src_line=11)
    install(tmp_path, [f1, f2], routes=_two_routes())
    found = obj(run(tmp_path))
    assert len(found) == 1 and found[0].route.path == "/x/:id"
    assert "POST /y/:id" in found[0].description


def test_merged_route_with_safe_flow_is_not_listed(tmp_path):
    f1 = flow(identity="none", fn="h", src_line=10)
    f2 = flow(identity="compare", fn="h2", src_line=11)
    install(tmp_path, [f1, f2], routes=_two_routes())
    [x] = obj(run(tmp_path))
    assert "/y/:id" not in x.description


def test_merged_route_with_safe_flow_and_review_cause_is_listed(tmp_path):
    f1 = flow(identity="none", fn="h", src_line=10)
    f2 = flow(identity="compare", fn="h2", src_line=11, resolution="name")
    install(tmp_path, [f1, f2], routes=_two_routes())
    [x] = obj(run(tmp_path))
    assert "POST /y/:id" in x.description


def test_merged_route_list_is_cut_at_ten(tmp_path):
    routes = [id_route()]
    flows = [flow(identity="none", fn="h", src_line=10)]
    for i in range(13):
        r = id_route(path=f"/r{i}/:id")
        r["handler"] = f"h{i}"
        routes.append(r)
        flows.append(flow(identity="unknown", fn=f"h{i}", src_line=20 + i))
    install(tmp_path, flows, routes=routes)
    [x] = obj(run(tmp_path))
    assert "GET /r9/:id" in x.description and "/r10/" not in x.description and "and 3 more" in x.description


def test_merged_flow_of_a_route_without_selected_route_is_listed(tmp_path):
    f1 = flow(identity="none", fn="repo", src_line=10)          # selected: no route
    f2 = flow(identity="unknown", fn="h", src_line=11)
    install(tmp_path, [f1, f2])
    found = obj(run(tmp_path))
    assert len(found) == 1 and "GET /x/:id" in found[0].description


# administrator-only routes (W4)

ADMIN_TEXT = "appears to be limited to administrators by"


def _gated(name="AdminOnly", **kw):
    """A route whose middleware list holds one name-only middleware (resolution name, no behaviour)."""
    r = id_route(mw=[mwref(name, resolution="name", **kw)])
    return r


def _plain_or_review(tmp_path, flows, **kw):
    install(tmp_path, flows, **kw)
    found = [x for x in obj(run(tmp_path), "GO-AUTHZ-003") if x.title.startswith("Object accessed")]
    assert len(found) == 1
    return found[0]


def test_admin_middleware_by_name_makes_the_finding_a_review(tmp_path):
    x = _plain_or_review(tmp_path, [flow(identity="none", entries=ent("h"))], routes=[_gated()])
    assert x.confidence == "REVIEW"
    assert ADMIN_TEXT in x.description and "AdminOnly" in x.description
    assert "matched by name" in x.description and "rejects everyone else" in x.description


@pytest.mark.parametrize("name", ["AdminOnly", "RequireAdmin", "admin_required", "superuser", "sysadmin", "SuperAdmin",
                                  "AdministratorOnly", "pkg.AdminGuard", "ADMIN"])
def test_admin_words_are_matched(tmp_path, name):
    x = _plain_or_review(tmp_path, [flow(identity="none", entries=ent("h"))], routes=[_gated(name)])
    assert x.confidence == "REVIEW" and ADMIN_TEXT in x.description


@pytest.mark.parametrize("name", ["Auth", "Administration", "Adminlike", "RequireLogin", "OptionalAdmin", "MaybeAdmin",
                                  "NotAdmin", "NonAdmin", "NoAdmin", "TryAdmin", "SetAdmin", "LogAdmin", "IsAdmin", "AdminLogger",
                                  "AdminLogging", "AdminSession", "AdminContext", "LoadAdmin", "AdminCORS", "AdminHeader",
                                  "AdminAudit"])
def test_other_names_keep_the_plain_finding(tmp_path, name):
    x = _plain_or_review(tmp_path, [flow(identity="none", entries=ent("h"))], routes=[_gated(name)])
    assert x.confidence is None and ADMIN_TEXT not in x.description


@pytest.mark.parametrize("beh", ["never_denies", "fail_open"])
def test_admin_middleware_that_never_denies_keeps_the_plain_finding(tmp_path, beh):
    r = id_route(mw=[mwref("AdminOnly", behaviour=beh)])
    x = _plain_or_review(tmp_path, [flow(identity="none", entries=ent("h"))], routes=[r])
    assert x.confidence is None


def test_admin_middleware_symbol_or_function_counts(tmp_path):
    r = id_route(mw=[mwref("m1", resolution="name", symbol="RequireAdmin", function="x.m1")])
    x = _plain_or_review(tmp_path, [flow(identity="none", entries=ent("h"))], routes=[r])
    assert x.confidence == "REVIEW" and ADMIN_TEXT in x.description
    r = id_route(mw=[mwref("m1", function="app.AdminOnly")])
    x = _plain_or_review(tmp_path, [flow(identity="none", entries=ent("h"))], routes=[r])
    assert x.confidence == "REVIEW"


def test_admin_middleware_on_the_group_counts(tmp_path):
    x = _plain_or_review(tmp_path, [flow(identity="none", entries=ent("h"))], routes=[id_route()],
                         routers=[router("g", mw=[mwref("AdminOnly", resolution="name")])])
    assert x.confidence == "REVIEW" and ADMIN_TEXT in x.description


def _install_with_use(tmp_path, u):
    r = id_route(seq=5)
    f = mkfacts([router("g")], [r], [u])
    f.flows = [flow(identity="none", entries=ent("h"))]
    root = tmp_path.resolve()
    m = GoModel(root=root, facts=f, degraded=None, notes=[])
    m.cache["enumerated"] = ["gin"]
    model._CACHE[root] = m
    [x] = obj(run(tmp_path), "GO-AUTHZ-003")
    return x


def test_admin_middleware_from_a_use_before_the_route_counts(tmp_path):
    x = _install_with_use(tmp_path, use(rtr="g", mw=mwref("AdminOnly", resolution="name"), seq=1))
    assert x.confidence == "REVIEW" and ADMIN_TEXT in x.description


def test_conditional_admin_middleware_keeps_the_plain_finding(tmp_path):
    x = _install_with_use(tmp_path, use(rtr="g", mw=mwref("AdminOnly", resolution="name"), seq=1, conditional=True))
    assert x.confidence is None


def test_every_route_of_the_handler_must_be_gated(tmp_path):
    r2 = id_route(path="/y/:id")
    r2["line"] = 9
    x = _plain_or_review(tmp_path, [flow(identity="none", entries=ent("h"))], routes=[_gated(), r2])
    assert x.confidence is None
    r2 = _gated("AdminOnly")
    r2["path"], r2["line"] = "/y/:id", 9
    x = _plain_or_review(tmp_path, [flow(identity="none", entries=ent("h"))], routes=[_gated(), r2])
    assert x.confidence == "REVIEW" and ADMIN_TEXT in x.description


def test_every_folded_flow_route_must_be_gated(tmp_path):
    r2 = id_route(path="/y/:id", handler="h2")
    r2["line"] = 9
    f1 = flow(identity="none", fn="h", src_line=10, entries=ent("h"))
    f2 = flow(identity="none", fn="h2", src_line=11, entries=ent("h2"))
    x = _plain_or_review(tmp_path, [f1, f2], routes=[_gated(), r2])
    assert x.confidence is None
    r2 = _gated()
    r2["path"], r2["handler"], r2["line"] = "/y/:id", "h2", 9
    x = _plain_or_review(tmp_path, [f1, f2], routes=[_gated(), r2])
    assert x.confidence == "REVIEW" and ADMIN_TEXT in x.description


def test_folded_flow_without_a_route_keeps_the_plain_finding(tmp_path):
    f1 = flow(identity="none", fn="h", src_line=10, entries=ent("h"))
    f2 = flow(identity="none", fn="repo", src_line=11, entries=ent("repo"))
    x = _plain_or_review(tmp_path, [f1, f2], routes=[_gated()])
    assert x.confidence is None


def test_flow_without_a_route_keeps_the_plain_finding(tmp_path):
    x = _plain_or_review(tmp_path, [flow(identity="none", fn="repo", entries=ent("repo"))], routes=[_gated()])
    assert x.confidence is None


def test_incomplete_router_chain_keeps_the_plain_finding(tmp_path):
    x = _plain_or_review(tmp_path, [flow(identity="none", entries=ent("h"))], routes=[_gated()],
                         routers=[router("g", complete=False)])
    assert x.confidence is None


def test_admin_gate_does_not_touch_other_identities(tmp_path):
    install(tmp_path, [flow(identity="unknown")], routes=[_gated()])
    [x] = obj(run(tmp_path), "GO-AUTHZ-003")
    assert x.confidence == "REVIEW" and ADMIN_TEXT not in x.description
    for ident in ("compare", "query"):
        install(tmp_path, [flow(identity=ident)], routes=[_gated()])
        assert obj(run(tmp_path), "GO-AUTHZ-003") == []


def test_admin_gate_in_a_degraded_scan_does_not_hide_the_degraded_text(tmp_path):
    x = _plain_or_review(tmp_path, [flow(identity="none", entries=ent("h"))], routes=[_gated()], degraded="front end only")
    assert x.confidence == "REVIEW" and "front end only" in x.description and ADMIN_TEXT not in x.description


def test_unknown_review_text_covers_helpers_rows_and_administrators(tmp_path):
    install(tmp_path, [flow(identity="unknown")])
    [x] = obj(run(tmp_path))
    assert "ownership check may exist but could not be proven" in x.description
    assert "helper function" in x.description and "administrator check" in x.description


# review fix F3: a root wrapper counts only when every server of the router is wrapped by an administrator gate

def _wrap(*names, conditional=False, line=3):
    return {"router": "m", "middleware": [mwref(n, resolution="name") for n in names],
            "conditional": conditional, "file": "main.go", "line": line}


def _install_served(tmp_path, wrappers):
    r = id_route(rtr="m", fw="net_http")
    f = mkfacts([router("m", "net_http", "mux")], [r], wrappers=wrappers)
    f.flows = [flow(identity="none", entries=ent("h"))]
    root = tmp_path.resolve()
    m = GoModel(root=root, facts=f, degraded=None, notes=[])
    m.cache["enumerated"] = ["net_http"]
    model._CACHE[root] = m
    found = [x for x in obj(run(tmp_path, "net_http"), "GO-AUTHZ-003") if x.title.startswith("Object accessed")]
    assert len(found) == 1
    return found[0]


def test_admin_wrapper_on_every_server_counts(tmp_path):
    x = _install_served(tmp_path, [_wrap("RequireAdmin"), _wrap("RequireAdmin", line=4)])
    assert x.confidence == "REVIEW" and ADMIN_TEXT in x.description


def test_admin_wrapper_next_to_a_bare_server_keeps_the_plain_finding(tmp_path):
    x = _install_served(tmp_path, [_wrap("RequireAdmin"), _wrap(line=4)])
    assert x.confidence is None and ADMIN_TEXT not in x.description


def test_admin_wrapper_next_to_a_login_only_wrapper_keeps_the_plain_finding(tmp_path):
    x = _install_served(tmp_path, [_wrap("RequireAdmin"), _wrap("RequireLogin", line=4)])
    assert x.confidence is None


def test_admin_wrapper_next_to_a_conditional_wrapper_keeps_the_plain_finding(tmp_path):
    x = _install_served(tmp_path, [_wrap("RequireAdmin"), _wrap("RequireAdmin", conditional=True, line=4)])
    assert x.confidence is None


# review fix F4: the functions that can start the flow decide, not the route of the source line

def _pub(handler="pub", path="/p/:id"):
    r = id_route(path=path, handler=handler)
    r["line"] = 9
    return r


def test_flow_without_a_route_is_judged_by_its_entries(tmp_path):
    x = _plain_or_review(tmp_path, [flow(identity="none", fn="withid", entries=ent("h"))], routes=[_gated()])
    assert x.confidence == "REVIEW" and ADMIN_TEXT in x.description


def test_a_public_route_that_calls_the_admin_handler_keeps_the_plain_finding(tmp_path):
    f = flow(identity="none", entries=ent("h+", "pub"))
    x = _plain_or_review(tmp_path, [f], routes=[_gated(), _pub()])
    assert x.confidence is None and ADMIN_TEXT not in x.description


def test_a_gated_caller_route_does_not_change_the_result(tmp_path):
    g = _gated()
    g["handler"], g["line"] = "pub", 9
    f = flow(identity="none", entries=ent("h+", "pub"))
    x = _plain_or_review(tmp_path, [f], routes=[_gated(), g])
    assert x.confidence == "REVIEW" and ADMIN_TEXT in x.description


def test_an_uncalled_entry_that_is_no_handler_keeps_the_plain_finding(tmp_path):
    f = flow(identity="none", entries=ent("h+", "setup"))
    x = _plain_or_review(tmp_path, [f], routes=[_gated()])
    assert x.confidence is None


def test_a_called_entry_that_is_no_handler_is_not_a_route(tmp_path):
    f = flow(identity="none", entries=ent("h", "helper+"))
    x = _plain_or_review(tmp_path, [f], routes=[_gated()])
    assert x.confidence == "REVIEW" and ADMIN_TEXT in x.description


@pytest.mark.parametrize("entries", [None, []])
def test_missing_or_empty_entries_keep_the_plain_finding(tmp_path, entries):
    x = _plain_or_review(tmp_path, [flow(identity="none", entries=entries)], routes=[_gated()])
    assert x.confidence is None


def test_entries_only_called_and_without_a_route_keep_the_plain_finding(tmp_path):
    x = _plain_or_review(tmp_path, [flow(identity="none", fn="repo", entries=ent("helper+"))], routes=[_gated()])
    assert x.confidence is None


def test_a_folded_flow_without_entries_keeps_the_plain_finding(tmp_path):
    f1 = flow(identity="none", fn="h", src_line=10, entries=ent("h"))
    f2 = flow(identity="none", fn="h", src_line=11, entries=None)
    x = _plain_or_review(tmp_path, [f1, f2], routes=[_gated()])
    assert x.confidence is None


def test_a_folded_flow_with_a_public_entry_keeps_the_plain_finding(tmp_path):
    f1 = flow(identity="none", fn="h", src_line=10, entries=ent("h"))
    f2 = flow(identity="none", fn="h", src_line=11, entries=ent("pub"))
    x = _plain_or_review(tmp_path, [f1, f2], routes=[_gated(), _pub()])
    assert x.confidence is None


# ownership

def _two_fw(tmp_path, flows, enumerated=("gin", "echo")):
    r_e = id_route(path="/e/:id", rtr="e", fw="echo")
    r_e["handler"] = "he"
    return install(tmp_path, flows, enumerated=enumerated,
                   routers=[router("g"), router("e", "echo", "app")], routes=[id_route(path="/g/:id"), r_e])


def test_each_finding_comes_from_exactly_one_analyzer(tmp_path):
    _two_fw(tmp_path, [flow(fn="h", sink_line=20), flow(fn="he", sink_line=30), flow(fn=None, sink_line=40)])
    gin, echo = obj(run(tmp_path, "gin")), obj(run(tmp_path, "echo"))
    assert sorted(x.line for x in gin) == [20, 40] and [x.line for x in echo] == [30]


def test_review_for_no_flow_route_comes_from_its_own_analyzer(tmp_path):
    _two_fw(tmp_path, [])
    gin, echo = obj(run(tmp_path, "gin")), obj(run(tmp_path, "echo"))
    assert [x.route.path for x in gin] == ["/g/:id"] and [x.route.path for x in echo] == ["/e/:id"]


def test_orphan_framework_route_review_is_reported_by_the_owner(tmp_path):
    _two_fw(tmp_path, [], enumerated=("gin",))
    assert sorted(x.route.path for x in obj(run(tmp_path, "gin"))) == ["/e/:id", "/g/:id"]


# -- 005 -----------------------------------------------------------------------------

def mw(typ="example.test/app.In"):
    return flow("model_write", identity=None, typ=typ, sink_api="(*gin.Context).ShouldBindJSON")


SENSITIVE = ["Role", "RoleID", "Roles", "IsAdmin", "Admin", "Permissions", "Balance", "OwnerID", "UserID",
             "Verified", "Password", "PasswordHash", "role", "ISADMIN"]


@pytest.mark.parametrize("name", SENSITIVE)
def test_005_each_sensitive_name(tmp_path, name):
    install(tmp_path, [mw()], [struct("example.test/app.In", [fld("Name"), fld(name)])],
            routes=[id_route(path="/x")])
    [x] = obj(run(tmp_path), "GO-AUTHZ-005")
    assert (x.severity, x.confidence) == ("medium", None) and name in x.description
    assert x.route.path == "/x"


@pytest.mark.parametrize("name", ["Passport", "Hashtag", "Tokenizer", "Rol", "Administrator", "Owner",
                                  "UserName", "Balances", "Verify", "Name", "Email"])
def test_005_near_misses_are_not_sensitive(tmp_path, name):
    install(tmp_path, [mw()], [struct("example.test/app.In", [fld(name)])], routes=[id_route(path="/x")])
    assert obj(run(tmp_path), "GO-AUTHZ-005") == []


@pytest.mark.parametrize("tag", ["is_admin", "owner-id", "Password", "user_id", "role_name"])
def test_005_json_tag_name_matches_with_separators_removed(tmp_path, tag):
    install(tmp_path, [mw()], [struct("example.test/app.In", [fld("X", json=tag)])],
            routes=[id_route(path="/x")])
    assert len(obj(run(tmp_path), "GO-AUTHZ-005")) == 1


def test_005_binding_hidden_field_is_exempt_but_json_hidden_alone_is_not(tmp_path):
    install(tmp_path, [mw()], [struct("example.test/app.In", [fld("Role", bh=True), fld("Name")])],
            routes=[id_route(path="/x")])
    assert obj(run(tmp_path), "GO-AUTHZ-005") == []
    model.clear_cache()
    install(tmp_path, [mw()], [struct("example.test/app.In", [fld("Role", jh=True, bh=False)])],
            routes=[id_route(path="/x")])
    assert len(obj(run(tmp_path), "GO-AUTHZ-005")) == 1


def test_005_hidden_sensitive_json_name_does_not_hide_a_second_field(tmp_path):
    install(tmp_path, [mw()], [struct("example.test/app.In", [fld("Role", bh=True), fld("Admin")])],
            routes=[id_route(path="/x")])
    [x] = obj(run(tmp_path), "GO-AUTHZ-005")
    assert "Admin" in x.description and "Role" not in x.description


def test_005_embedded_struct_fields_count(tmp_path):
    structs = [struct("example.test/app.In", [fld("Base", ref="example.test/app.Base", emb=True)]),
               struct("example.test/app.Base", [fld("Role")])]
    install(tmp_path, [mw()], structs, routes=[id_route(path="/x")])
    [x] = obj(run(tmp_path), "GO-AUTHZ-005")
    assert "Role" in x.description and x.confidence is None


def test_005_embedded_struct_missing_from_facts_is_review(tmp_path):
    structs = [struct("example.test/app.In", [fld("Base", ref="example.test/app.Gone", emb=True)])]
    install(tmp_path, [mw()], structs, routes=[id_route(path="/x")])
    [x] = obj(run(tmp_path), "GO-AUTHZ-005")
    assert x.confidence == "REVIEW" and "example.test/app.Gone" in x.description


def test_005_embedded_cycle_terminates(tmp_path):
    structs = [struct("example.test/app.In", [fld("A", ref="example.test/app.A", emb=True)]),
               struct("example.test/app.A", [fld("In", ref="example.test/app.In", emb=True), fld("Role")])]
    install(tmp_path, [mw()], structs, routes=[id_route(path="/x")])
    assert len(obj(run(tmp_path), "GO-AUTHZ-005")) == 1


def test_005_map_is_always_reported(tmp_path):
    install(tmp_path, [mw("map")], routes=[id_route(path="/x")])
    [x] = obj(run(tmp_path), "GO-AUTHZ-005")
    assert x.confidence is None and "map" in x.description


def test_005_unknown_struct_is_review(tmp_path):
    install(tmp_path, [mw("example.test/app.Gone")], routes=[id_route(path="/x")])
    [x] = obj(run(tmp_path), "GO-AUTHZ-005")
    assert x.confidence == "REVIEW" and "example.test/app.Gone" in x.description


def test_005_harmless_struct_does_not_hide_a_map_write_at_the_same_sink(tmp_path):
    install(tmp_path, [mw("example.test/app.In"), mw("map")], [struct("example.test/app.In", [fld("Name")])],
            routes=[id_route(path="/x")])
    assert len(obj(run(tmp_path), "GO-AUTHZ-005")) == 1


def test_005_review_causes_and_degraded(tmp_path):
    f = mw()
    f.resolution = "name"
    install(tmp_path, [f], [struct("example.test/app.In", [fld("Role")])], routes=[id_route(path="/x")])
    assert obj(run(tmp_path), "GO-AUTHZ-005")[0].confidence == "REVIEW"
    model.clear_cache()
    install(tmp_path, [mw()], [struct("example.test/app.In", [fld("Role")])], routes=[id_route(path="/x")],
            degraded="front end only")
    assert obj(run(tmp_path), "GO-AUTHZ-005")[0].confidence == "REVIEW"


def test_005_outbound_source_is_not_a_model_write_finding(tmp_path):
    f = mw()
    f.source.kind = "outbound"
    install(tmp_path, [f], [struct("example.test/app.In", [fld("Role")])], routes=[id_route(path="/x")])
    assert obj(run(tmp_path), "GO-AUTHZ-005") == []


# -- 006 -----------------------------------------------------------------------------

LEAKY = ["Password", "PasswordHash", "ApiToken", "Token", "ClientSecret", "Secret", "APIKey", "pwd_Hash",
         "password"]


@pytest.mark.parametrize("name", LEAKY)
def test_006_each_sensitive_name_on_a_persisted_response(tmp_path, name):
    install(tmp_path, responses=[resp("example.test/app.User")],
            structs=[struct("example.test/app.User", [fld("Name"), fld(name)], persisted=True)],
            routes=[id_route(path="/x")])
    [x] = obj(run(tmp_path), "GO-AUTHZ-006")
    assert (x.check_id, x.severity, x.confidence) == ("GO-AUTHZ-006", "medium", None)
    assert name in x.description and (x.file, x.line) == ("main.go", 30) and x.route.path == "/x"


@pytest.mark.parametrize("name", ["Passport", "Hashtag", "Tokenizer", "Secretary", "Keys", "Name",
                                  "APIKeys", "Hashes"])
def test_006_near_misses_are_not_sensitive(tmp_path, name):
    install(tmp_path, responses=[resp("example.test/app.User")],
            structs=[struct("example.test/app.User", [fld(name)], persisted=True)],
            routes=[id_route(path="/x")])
    assert obj(run(tmp_path), "GO-AUTHZ-006") == []


@pytest.mark.parametrize("tag", ["password_hash", "api-key", "access_token", "client_secret"])
def test_006_json_tag_name_matches(tmp_path, tag):
    install(tmp_path, responses=[resp("example.test/app.User")],
            structs=[struct("example.test/app.User", [fld("X", json=tag)], persisted=True)],
            routes=[id_route(path="/x")])
    assert len(obj(run(tmp_path), "GO-AUTHZ-006")) == 1


def test_006_json_hidden_field_is_exempt(tmp_path):
    install(tmp_path, responses=[resp("example.test/app.User")],
            structs=[struct("example.test/app.User", [fld("Password", jh=True)], persisted=True)],
            routes=[id_route(path="/x")])
    assert obj(run(tmp_path), "GO-AUTHZ-006") == []


def test_006_binding_hidden_does_not_hide_a_response_field(tmp_path):
    install(tmp_path, responses=[resp("example.test/app.User")],
            structs=[struct("example.test/app.User", [fld("Password", bh=True)], persisted=True)],
            routes=[id_route(path="/x")])
    assert len(obj(run(tmp_path), "GO-AUTHZ-006")) == 1


def test_006_dto_that_is_not_persisted_is_not_reported(tmp_path):
    install(tmp_path, responses=[resp("example.test/app.Login")],
            structs=[struct("example.test/app.Login", [fld("Token")], persisted=False)],
            routes=[id_route(path="/x")])
    assert obj(run(tmp_path), "GO-AUTHZ-006") == []


def _chain(depth, persisted_at):
    """S0 -> S1 -> ... each through a plain field; the struct at ``persisted_at`` is persisted and leaks."""
    out = []
    for i in range(depth + 1):
        fields = [fld("Next", ref=f"example.test/app.S{i + 1}")] if i < depth else [fld("Name")]
        if i == persisted_at:
            fields.append(fld("Password"))
        out.append(struct(f"example.test/app.S{i}", fields, persisted=(i == persisted_at)))
    return out


def test_006_nested_persisted_struct_within_three_levels_is_reported(tmp_path):
    install(tmp_path, responses=[resp("example.test/app.S0")], structs=_chain(4, 3),
            routes=[id_route(path="/x")])
    [x] = obj(run(tmp_path), "GO-AUTHZ-006")
    assert "S3" in x.description


def test_006_nesting_deeper_than_three_levels_is_not_followed(tmp_path):
    install(tmp_path, responses=[resp("example.test/app.S0")], structs=_chain(5, 4),
            routes=[id_route(path="/x")])
    assert obj(run(tmp_path), "GO-AUTHZ-006") == []


def test_006_path_through_a_json_hidden_field_is_not_followed(tmp_path):
    structs = [struct("example.test/app.Out", [fld("Inner", ref="example.test/app.User", jh=True)]),
               struct("example.test/app.User", [fld("Password")], persisted=True)]
    install(tmp_path, responses=[resp("example.test/app.Out")], structs=structs, routes=[id_route(path="/x")])
    assert obj(run(tmp_path), "GO-AUTHZ-006") == []


def test_006_one_finding_per_response_and_struct_naming_the_fields(tmp_path):
    structs = [struct("example.test/app.Out", [fld("A", ref="example.test/app.U1"),
                                               fld("B", ref="example.test/app.U2")]),
               struct("example.test/app.U1", [fld("Password"), fld("APIKey"), fld("Name")], persisted=True),
               struct("example.test/app.U2", [fld("SessionToken")], persisted=True)]
    install(tmp_path, responses=[resp("example.test/app.Out")], structs=structs, routes=[id_route(path="/x")])
    found = obj(run(tmp_path), "GO-AUTHZ-006")
    assert len(found) == 2
    first = next(x for x in found if "U1" in x.description)
    assert "Password" in first.description and "APIKey" in first.description and "Name" not in first.description


def test_006_duplicate_response_fact_gives_one_finding(tmp_path):
    install(tmp_path, responses=[resp("example.test/app.User"), resp("example.test/app.User")],
            structs=[struct("example.test/app.User", [fld("Password")], persisted=True)],
            routes=[id_route(path="/x")])
    assert len(obj(run(tmp_path), "GO-AUTHZ-006")) == 1


def test_006_cycle_terminates(tmp_path):
    structs = [struct("example.test/app.A", [fld("B", ref="example.test/app.B")], persisted=True),
               struct("example.test/app.B", [fld("A", ref="example.test/app.A"), fld("Token")], persisted=True)]
    install(tmp_path, responses=[resp("example.test/app.A")], structs=structs, routes=[id_route(path="/x")])
    assert len(obj(run(tmp_path), "GO-AUTHZ-006")) == 1


def test_006_unknown_response_struct_is_review(tmp_path):
    install(tmp_path, responses=[resp("example.test/app.Gone")], routes=[id_route(path="/x")])
    [x] = obj(run(tmp_path), "GO-AUTHZ-006")
    assert x.confidence == "REVIEW" and "example.test/app.Gone" in x.description


def test_006_unknown_nested_struct_is_review(tmp_path):
    structs = [struct("example.test/app.Out", [fld("Inner", ref="example.test/app.Gone")])]
    install(tmp_path, responses=[resp("example.test/app.Out")], structs=structs, routes=[id_route(path="/x")])
    [x] = obj(run(tmp_path), "GO-AUTHZ-006")
    assert x.confidence == "REVIEW" and "example.test/app.Gone" in x.description


def test_006_name_resolution_and_degraded_make_it_review(tmp_path):
    install(tmp_path, responses=[resp("example.test/app.User", resolution="name")],
            structs=[struct("example.test/app.User", [fld("Password")], persisted=True)],
            routes=[id_route(path="/x")])
    assert obj(run(tmp_path), "GO-AUTHZ-006")[0].confidence == "REVIEW"
    model.clear_cache()
    install(tmp_path, responses=[resp("example.test/app.User")],
            structs=[struct("example.test/app.User", [fld("Password")], persisted=True)],
            routes=[id_route(path="/x")], degraded="front end only")
    assert obj(run(tmp_path), "GO-AUTHZ-006")[0].confidence == "REVIEW"


def test_006_response_ownership_follows_its_route(tmp_path):
    r_e = id_route(path="/e", rtr="e", fw="echo")
    r_e["handler"] = "he"
    install(tmp_path, responses=[resp("example.test/app.User", fn="he", line=31),
                                 resp("example.test/app.User", fn=None, line=32)],
            structs=[struct("example.test/app.User", [fld("Password")], persisted=True)],
            enumerated=("gin", "echo"), routers=[router("g"), router("e", "echo", "app")],
            routes=[id_route(path="/g"), r_e])
    gin, echo = obj(run(tmp_path, "gin"), "GO-AUTHZ-006"), obj(run(tmp_path, "echo"), "GO-AUTHZ-006")
    assert [x.line for x in gin] == [32] and [x.line for x in echo] == [31]


# -- retired ids -----------------------------------------------------------------------

RETIRED = ("CMD-001", "PATH-001", "SSRF-001", "REDIRECT-001", "IDOR-001")

APP = ('package main\n\nimport (\n\t"net/http"\n\t"os/exec"\n\n\t"github.com/gin-gonic/gin"\n)\n\n'
       'func run(c *gin.Context) {\n\texec.Command("sh", "-c", c.Query("x"))\n'
       '\thttp.Get(c.Query("u"))\n\tc.Redirect(302, c.Query("n"))\n}\n\n'
       'func main() { r := gin.Default(); r.GET("/r/:id", run) }\n')


def test_no_retired_id_in_a_degraded_go_scan(tmp_path, monkeypatch):
    from enumerator import enumerate_target
    from languages.go import helper
    monkeypatch.setattr(helper, "find_go", lambda: None)
    (tmp_path / "go.mod").write_text("module example.test/app\n\ngo 1.26\n\n"
                                     "require github.com/gin-gonic/gin v1.10.0\n", encoding="utf-8")
    (tmp_path / "main.go").write_text(APP, encoding="utf-8")
    res = enumerate_target(tmp_path, allow_degraded=True)
    ids = {f.check_id for r in res if r.language == "go" for f in r.findings}
    assert not ids & set(RETIRED), ids
    assert {"GO-INJ-002", "GO-SSRF-001", "GO-REDIR-001", "GO-AUTHZ-003"} <= ids, ids


def test_no_retired_id_in_a_hand_built_helper_result(tmp_path):
    install(tmp_path, [flow(identity="none")])
    assert not {x.check_id for x in run(tmp_path).findings} & set(RETIRED)


# -- fix round 1, part B: every id parameter, every response type ---------------------

def named(f, name):
    f.source.name = name
    return f


def _two_id_route():
    return id_route(path="/two/:org_id/:doc_id")


def test_b1_two_ids_one_seen_is_review_naming_the_other(tmp_path):
    install(tmp_path, [named(flow(identity="compare"), "org_id")], routes=[_two_id_route()])
    [x] = obj(run(tmp_path))
    assert (x.check_id, x.confidence) == ("GO-AUTHZ-003", "REVIEW")
    assert "doc_id" in x.description and "org_id" not in x.description


def test_b1_two_ids_both_seen_is_quiet(tmp_path):
    install(tmp_path, [named(flow(identity="compare", src_line=10), "org_id"),
                       named(flow(identity="compare", src_line=11, sink_line=21), "doc_id")],
            routes=[_two_id_route()])
    assert obj(run(tmp_path)) == []


@pytest.mark.parametrize("name", ["OrgID", "orgId", "ORG_ID", "org-id", "req.OrgID", "in.Org_Id"])
def test_b1_name_forms_of_the_producers_cover_the_parameter(tmp_path, name):
    r = id_route(path="/o/:org_id")
    install(tmp_path, [named(flow(identity="compare"), name)], routes=[r])
    assert obj(run(tmp_path)) == []


def test_b1_unnamed_flow_covers_a_single_id_parameter(tmp_path):
    install(tmp_path, [named(flow(identity="compare"), None)])
    assert obj(run(tmp_path)) == []


def test_b1_unnamed_flow_does_not_cover_several_id_parameters(tmp_path):
    install(tmp_path, [named(flow(identity="compare"), None)], routes=[_two_id_route()])
    [x] = obj(run(tmp_path))
    assert x.confidence == "REVIEW" and "org_id" in x.description and "doc_id" in x.description


def test_b1_unnamed_flow_does_not_cover_the_one_a_named_flow_missed(tmp_path):
    install(tmp_path, [named(flow(identity="compare", src_line=10), "org_id"),
                       named(flow(identity="compare", src_line=11, sink_line=21), None)],
            routes=[_two_id_route()])
    [x] = obj(run(tmp_path))
    assert "doc_id" in x.description and "org_id" not in x.description


def test_b1_query_id_is_accounted_for_separately_from_the_path_id(tmp_path):
    r = id_route(path="/x/:id")
    r["extra_params"] = ["user_id"]
    install(tmp_path, [named(flow(identity="compare"), "id")], routes=[r])
    [x] = obj(run(tmp_path))
    assert "user_id" in x.description


@pytest.mark.parametrize("path,name", [
    ("/tail/{orderId...}", "orderId"), ("/star/*file_id", "file_id"),
    ("/req/{id:[0-9]{3}}", "id"), ("/c/{id:[a-f0-9]{8}}", "id"),
    ("/e/:id?", "id"), ("/e/:order_id<int>", "order_id"), ("/e/:tenant_id/x", "tenant_id")])
def test_b2_id_parameters_in_every_go_style_are_accounted_for(tmp_path, path, name):
    install(tmp_path, routes=[id_route(path=path)])
    [x] = obj(run(tmp_path))
    assert x.confidence == "REVIEW" and name in x.description


def test_b3_response_of_null_type_is_review_per_call_site(tmp_path):
    install(tmp_path, responses=[resp(None, line=30), resp(None, line=31)], routes=[id_route(path="/x")])
    found = obj(run(tmp_path), "GO-AUTHZ-006")
    assert [(x.line, x.confidence) for x in found] == [(30, "REVIEW"), (31, "REVIEW")]
    assert "could not be determined" in found[0].description and found[0].route.path == "/x"


def test_b3_null_type_response_without_route_is_reported_by_the_owner(tmp_path):
    install(tmp_path, responses=[resp(None, fn="writeJSON")], routes=[id_route(path="/x")])
    [x] = obj(run(tmp_path), "GO-AUTHZ-006")
    assert x.confidence == "REVIEW" and x.route is None


def test_b3_duplicate_null_type_response_gives_one_finding(tmp_path):
    install(tmp_path, responses=[resp(None), resp(None)], routes=[id_route(path="/x")])
    assert len(obj(run(tmp_path), "GO-AUTHZ-006")) == 1


def _shared_handler_routes():
    r2 = id_route(path="/b/:id", methods=("POST",))
    r2["line"] = 7
    return [id_route(path="/a/:id"), r2]


def test_b5_handler_on_two_routes_accounts_for_both(tmp_path):
    install(tmp_path, [flow(identity="none")], routes=_shared_handler_routes())
    found = obj(run(tmp_path))
    assert len(found) == 1 and "no data-access" not in found[0].description
    assert "POST /b/:id" in found[0].description


def test_b5_handler_on_two_routes_safe_flow_accounts_for_both(tmp_path):
    install(tmp_path, [flow(identity="compare")], routes=_shared_handler_routes())
    assert obj(run(tmp_path)) == []


def test_b5_response_finding_lists_the_other_route(tmp_path):
    install(tmp_path, responses=[resp("example.test/app.User")],
            structs=[struct("example.test/app.User", [fld("Password")], persisted=True)],
            routes=_shared_handler_routes())
    [x] = obj(run(tmp_path), "GO-AUTHZ-006")
    assert "POST /b/:id" in x.description


def test_b5_unknown_write_type_text_does_not_say_none(tmp_path):
    f = flow(cls="model_write", identity=None, typ=None)
    install(tmp_path, [f], routes=[id_route(path="/x")])
    [x] = obj(run(tmp_path), "GO-AUTHZ-005")
    assert "None" not in x.description and x.confidence == "REVIEW"


def test_b5_json_dash_does_not_hide_a_field_from_an_xml_response(tmp_path):
    structs = [struct("example.test/app.User", [fld("Password", jh=True)], persisted=True)]
    r = resp("example.test/app.User")
    install(tmp_path, responses=[r], structs=structs, routes=[id_route(path="/x")])
    assert obj(run(tmp_path), "GO-AUTHZ-006") == []
    model.clear_cache()
    r = resp("example.test/app.User")
    r.api = "(*gin.Context).XML"
    install(tmp_path, responses=[r], structs=structs, routes=[id_route(path="/x")])
    [x] = obj(run(tmp_path), "GO-AUTHZ-006")
    assert "Password" in x.description


def test_003_unnamed_unmarked_source_is_review_and_a_named_one_stays_firm(tmp_path):
    body = flow(identity="none")
    body.source.name = None
    body.source.api = "(*http.Request).Body"
    firm = flow(identity="none", sink_line=21)
    install(tmp_path, [body, firm])
    got = {f.line: f for f in obj(run(tmp_path), "GO-AUTHZ-003")}
    assert got[20].confidence == "REVIEW" and "may not be an object id" in got[20].description
    assert got[21].confidence is None


def _unresolved(r, name="DeleteDoc"):
    r["handler"], r["handler_name"] = None, name
    return r


DELETE_DOC = "(example.test/app/api.API).DeleteDoc"


def _resolved(r, function=DELETE_DOC):
    r["handler"], r["handler_name"] = function, function.rsplit(".", 1)[-1]
    return r


def test_an_unresolved_admin_handler_is_never_matched_by_its_name(tmp_path):
    """An administrator route to some other function with the same name says nothing about this one."""
    f = flow(identity="none", fn="withid", entries=ent(DELETE_DOC))
    x = _plain_or_review(tmp_path, [f], routes=[_unresolved(_gated())])
    assert x.confidence is None
    x = _plain_or_review(tmp_path, [f], routes=[_resolved(_gated())])
    assert x.confidence == "REVIEW" and ADMIN_TEXT in x.description


def test_a_serve_http_method_keeps_the_plain_finding(tmp_path):
    """Its type can be registered as a value, which names no function."""
    fn = "(example.test/app/api.Docs).ServeHTTP"
    f = flow(identity="none", fn="withid", entries=ent(fn))
    x = _plain_or_review(tmp_path, [f], routes=[_resolved(_gated(), fn), _unresolved(_pub(), "docs")])
    assert x.confidence is None


def test_an_unresolved_public_handler_with_the_same_name_keeps_the_plain_finding(tmp_path):
    f = flow(identity="none", fn="withid", entries=ent(DELETE_DOC))
    x = _plain_or_review(tmp_path, [f], routes=[_unresolved(_gated()), _unresolved(_pub())])
    assert x.confidence is None
    resolved = _gated()
    resolved["handler"] = DELETE_DOC
    x = _plain_or_review(tmp_path, [f], routes=[resolved, _unresolved(_pub())])
    assert x.confidence is None


def test_an_unresolved_admin_handler_with_another_name_keeps_the_plain_finding(tmp_path):
    f = flow(identity="none", fn="withid", entries=ent(DELETE_DOC))
    x = _plain_or_review(tmp_path, [f], routes=[_unresolved(_gated(), "GetDoc")])
    assert x.confidence is None
