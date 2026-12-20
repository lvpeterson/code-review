"""GO taint rules (GO-INJ, GO-XSS, GO-PATH, GO-REDIR, GO-SSRF, GO-LOG, GO-DESER, GO-CONSUME, GO-RES-004)."""
import pytest

from core.models import Route
from core.owasp_web import owasp_for
from core.registry import get_analyzer
from languages.go import analyzers as _an  # noqa: F401
from languages.go import flows as flows_mod
from languages.go import model
from languages.go.facts import Flow, FlowSink, FlowSource, Hop
from languages.go.model import GoModel
from tests.test_go_auth import facts as mkfacts, route, router


@pytest.fixture(autouse=True)
def _clean_cache():
    model.clear_cache()
    yield
    model.clear_cache()


def flow(cls="sql", kind="request", fn="h", sink_line=20, sink_api="(*sql.DB).Query", src_line=10,
         hops=(), resolution="type", via_unknown=False, detail=None, identity=None, typ=None,
         src_api="(*gin.Context).Query", closure=None, arg=0):
    return Flow(
        cls=cls,
        source=FlowSource(kind=kind, name="q", api=src_api, file="main.go", line=src_line,
                          function=fn, closure_line=closure),
        sink=FlowSink(arg=arg, api=sink_api, file="main.go", line=sink_line, function=fn,
                      closure_line=closure),
        hops=[Hop(file=f, line=l, note=n) for f, l, n in hops], resolution=resolution,
        via_unknown=via_unknown, detail=detail, identity=identity, type=typ)


def install(tmp_path, flows, enumerated=("gin",), routes=None, routers=None, degraded=None):
    f = mkfacts(routers or [router("g")], routes or [route(rtr="g")])
    f.flows = list(flows)
    root = tmp_path.resolve()
    m = GoModel(root=root, facts=f, degraded=degraded, notes=[])
    m.cache["enumerated"] = list(enumerated)
    model._CACHE[root] = m
    return m


def run(tmp_path, fw="gin"):
    return get_analyzer("go", fw)(tmp_path).analyze()


def taint(res, prefix=None):
    p = ("GO-INJ", "GO-XSS", "GO-PATH", "GO-REDIR", "GO-SSRF", "GO-LOG", "GO-DESER", "GO-CONSUME", "GO-RES-004")
    return [f for f in res.findings if f.check_id.startswith(prefix or p)]


TABLE = [
    ("sql", "GO-INJ-001", "high"), ("command", "GO-INJ-002", "high"), ("nosql", "GO-INJ-003", "high"),
    ("ldap", "GO-INJ-004", "high"), ("template", "GO-INJ-005", "high"),
    ("xss_html", "GO-XSS-001", "high"), ("xss_context", "GO-XSS-001", "high"),
    ("xss_text_template", "GO-XSS-002", "high"), ("xss_write", "GO-XSS-003", "medium"),
    ("path", "GO-PATH-001", "high"), ("redirect", "GO-REDIR-001", "medium"),
    ("ssrf", "GO-SSRF-001", "high"), ("log", "GO-LOG-001", "low"), ("deser", "GO-DESER-001", "medium"),
    ("alloc", "GO-RES-004", "medium"),
]


@pytest.mark.parametrize("cls,rule,sev", TABLE)
def test_every_table_row(tmp_path, cls, rule, sev):
    install(tmp_path, [flow(cls)])
    [x] = taint(run(tmp_path))
    assert (x.check_id, x.severity, x.confidence) == (rule, sev, None)
    assert (x.file, x.line) == ("main.go", 20)
    assert x.route is not None and x.route.path == "/x"


OWASP = {
    "GO-INJ": ("A05", "A03", "API8", "api_surface"), "GO-XSS": ("A05", "A03", None, None),
    "GO-PATH": ("A01", "A01", None, None), "GO-REDIR": ("A01", "A01", None, None),
    "GO-SSRF": ("A01", "A10", "API7", "always"), "GO-DESER": ("A08", "A08", None, None),
    "GO-CONSUME": ("A08", "A08", "API10", "always"), "GO-LOG": ("A09", "A09", None, None),
    "GO-RES": ("A06", "A04", "API4", "api_surface"),
}


@pytest.mark.parametrize("rid", [r for _, r, _ in TABLE] + ["GO-CONSUME-001"])
def test_owasp_rows(rid):
    c25, c21, api, mode = OWASP[rid.rsplit("-", 1)[0]]
    plain, surf = owasp_for(rid, False), owasp_for(rid, True)
    assert plain["2025"].startswith(c25 + ":2025") and plain["2021"].startswith(c21 + ":2021")
    assert surf["2025"] == plain["2025"] and surf["2021"] == plain["2021"]
    if api is None:
        assert "api2023" not in plain and "api2023" not in surf
    else:
        assert surf["api2023"].startswith(api + ":2023")
        assert ("api2023" in plain) is (mode == "always")


def test_resolved_flow_text_and_no_confidence(tmp_path):
    install(tmp_path, [flow("sql", hops=[("main.go", 12, "assigned to q"), ("util.go", 7, "passed to run")])])
    [x] = taint(run(tmp_path))
    assert x.confidence is None
    assert "(*gin.Context).Query at main.go:10" in x.description
    assert "main.go:12 (assigned to q) -> util.go:7 (passed to run)" in x.description
    assert "(*sql.DB).Query at main.go:20" in x.description
    assert "more source" not in x.description and "REVIEW" not in x.description


def test_flow_without_hops_says_direct(tmp_path):
    install(tmp_path, [flow("sql")])
    [x] = taint(run(tmp_path))
    assert "directly" in x.description


REVIEW = [
    ({"resolution": "name"}, "name"), ({"via_unknown": True}, "could not be analysed"),
    ({"kind": "unproven"}, "not proven"), ({"cls": "xss_write", "detail": "content_type_unknown"},
                                           "content type"),
]


@pytest.mark.parametrize("kw,text", REVIEW)
def test_each_review_cause(tmp_path, kw, text):
    install(tmp_path, [flow(**kw)])
    [x] = taint(run(tmp_path))
    assert x.confidence == "REVIEW" and text in x.description
    assert x.severity == dict((c, s) for c, _, s in TABLE)[kw.get("cls", "sql")]


def test_unproven_text_says_input_not_proven(tmp_path):
    install(tmp_path, [flow(kind="unproven")])
    [x] = taint(run(tmp_path))
    assert "untrusted input was not proven to reach the sink" in x.description


def test_degraded_model_is_review_with_reason(tmp_path):
    install(tmp_path, [flow()], degraded="front end only")
    [x] = taint(run(tmp_path))
    assert x.confidence == "REVIEW" and "degraded" in x.description and "front end only" in x.description


def test_merged_sources_are_counted(tmp_path):
    install(tmp_path, [flow(src_line=10), flow(src_line=11), flow(src_line=12)])
    [x] = taint(run(tmp_path))
    assert "+2 more source(s)" in x.description


def test_shell_detail_is_said(tmp_path):
    install(tmp_path, [flow("command", detail="shell", sink_api="os/exec.Command")])
    [x] = taint(run(tmp_path))
    assert x.check_id == "GO-INJ-002" and "reaches a shell" in x.description


def test_plain_command_does_not_claim_shell(tmp_path):
    install(tmp_path, [flow("command", sink_api="os/exec.Command")])
    [x] = taint(run(tmp_path))
    assert "shell" not in x.description


def test_merged_shell_flow_still_says_shell(tmp_path):
    # the selected flow is the shorter, non-shell one; a merged one reaches a shell
    plain = flow("command", sink_api="os/exec.Command", src_line=10)
    shell = flow("command", sink_api="os/exec.Command", src_line=11, detail="shell",
                 hops=[("main.go", 12, "a"), ("main.go", 13, "b")])
    install(tmp_path, [plain, shell])
    [x] = taint(run(tmp_path))
    assert "+1 more source(s)" in x.description and "reaches a shell" in x.description


# -- outbound ------------------------------------------------------------------

@pytest.mark.parametrize("cls", ["sql", "command", "path", "redirect", "template"])
def test_outbound_mapped_classes_give_consume(tmp_path, cls):
    install(tmp_path, [flow(cls, kind="outbound")])
    [x] = taint(run(tmp_path))
    assert (x.check_id, x.severity) == ("GO-CONSUME-001", "medium")


@pytest.mark.parametrize("cls", ["xss_html", "xss_write", "ssrf", "log", "deser", "nosql", "ldap",
                                 "xss_text_template", "object_id", "model_write", "alloc"])
def test_outbound_other_classes_give_nothing(tmp_path, cls):
    m = install(tmp_path, [flow(cls, kind="outbound")])
    assert taint(run(tmp_path)) == []
    assert not any("unknown" in n.lower() for n in m.notes)


def test_outbound_never_hides_a_request_flow_at_the_same_sink(tmp_path):
    install(tmp_path, [flow("sql", kind="outbound", src_line=5), flow("sql", src_line=10)])
    ids = sorted(x.check_id for x in taint(run(tmp_path)))
    assert ids == ["GO-CONSUME-001", "GO-INJ-001"]


def test_outbound_other_class_never_hides_request_flow(tmp_path):
    install(tmp_path, [flow("log", kind="outbound", src_line=5), flow("log", src_line=10)])
    assert [x.check_id for x in taint(run(tmp_path))] == ["GO-LOG-001"]


# -- alloc (GO-RES-004) ---------------------------------------------------------------

def test_alloc_flow_text_names_the_number_and_the_missing_bound(tmp_path):
    install(tmp_path, [flow("alloc", sink_api="make", sink_line=21)])
    [x] = taint(run(tmp_path))
    assert (x.check_id, x.severity, x.confidence) == ("GO-RES-004", "medium", None)
    assert "request value" in x.description and "allocation size or a query limit" in x.description
    assert "no upper bound" in x.description and "make at main.go:21" in x.description
    assert (x.file, x.line) == ("main.go", 21)


@pytest.mark.parametrize("kw", [{"resolution": "name"}, {"via_unknown": True}])
def test_alloc_flow_is_review_when_the_sink_or_the_bound_is_not_proven(tmp_path, kw):
    install(tmp_path, [flow("alloc", sink_api="make", **kw)])
    [x] = taint(run(tmp_path))
    assert x.check_id == "GO-RES-004" and x.confidence == "REVIEW" and "REVIEW" in x.description


@pytest.mark.parametrize("detail, words", [
    ("alloc_bound_seen", "a limit check was seen for this value but it was not proven"),
    ("alloc_bound_large:2147483647", "larger than the accepted maximum (2147483647)"),
    ("alloc_negative_limit", "only the lower bound is missing"),
])
def test_alloc_flow_with_a_seen_check_is_low_review_and_does_not_say_no_upper_bound(tmp_path, detail, words):
    install(tmp_path, [flow("alloc", sink_api="make", detail=detail, via_unknown=True)])
    [x] = taint(run(tmp_path))
    assert (x.check_id, x.severity, x.confidence) == ("GO-RES-004", "low", "REVIEW")
    assert "no upper bound" not in x.description and words in x.description, x.description


def test_every_flow_of_the_degraded_front_end_is_review_for_alloc(tmp_path):
    install(tmp_path, [flow("alloc", sink_api="make", resolution="name")], degraded="front end only")
    [x] = taint(run(tmp_path))
    assert x.confidence == "REVIEW"


def test_a_number_read_from_an_outbound_call_is_not_an_unbounded_request_value(tmp_path):
    install(tmp_path, [flow("alloc", kind="outbound", sink_api="make")])
    assert taint(run(tmp_path)) == []


def test_alloc_is_a_known_class_and_adds_no_note(tmp_path):
    m = install(tmp_path, [flow("alloc", sink_api="make")])
    res = run(tmp_path)
    assert not any("unknown flow class" in n for n in res.notes + m.notes)


# -- Task 12 classes and unknown classes -----------------------------------------

def test_object_id_and_model_write_give_no_finding_here(tmp_path):
    install(tmp_path, [flow("object_id", identity="none"), flow("model_write", typ="map", sink_line=30)])
    res = run(tmp_path)
    assert taint(res) == [] and not any("unknown flow class" in n for n in res.notes)


def test_unknown_class_becomes_a_note_from_the_owner_only(tmp_path):
    install(tmp_path, [flow("brand_new")], enumerated=("gin", "echo"),
            routers=[router("g"), router("e", "echo", "app")],
            routes=[route(rtr="g"), route(rtr="e", fw="echo")])
    gin, echo = run(tmp_path, "gin"), run(tmp_path, "echo")
    assert taint(gin) == [] and taint(echo) == []
    assert sum("unknown flow class brand_new" in n for n in gin.notes) == 1
    assert not any("brand_new" in n for n in echo.notes)


# -- ownership ---------------------------------------------------------------------

def _two_fw(tmp_path, flows, enumerated=("gin", "echo")):
    r_e = route(rtr="e", fw="echo", path="/e")
    r_e["handler"] = "he"
    return install(tmp_path, flows, enumerated=enumerated,
                   routers=[router("g"), router("e", "echo", "app")],
                   routes=[route(rtr="g", path="/g"), r_e])


def test_two_frameworks_each_flow_exactly_once(tmp_path):
    _two_fw(tmp_path, [flow("sql", fn="h", sink_line=20), flow("path", fn="he", sink_line=30),
                       flow("log", fn="util", sink_line=40)])
    gin, echo = taint(run(tmp_path, "gin")), taint(run(tmp_path, "echo"))
    assert sorted(x.check_id for x in gin) == ["GO-INJ-001", "GO-LOG-001"]    # route-less -> owner
    assert [x.check_id for x in echo] == ["GO-PATH-001"]
    assert [x.route.path for x in echo] == ["/e"]


def test_flow_with_no_route_belongs_to_the_owner(tmp_path):
    _two_fw(tmp_path, [flow("log", fn=None, sink_line=40)])
    assert len(taint(run(tmp_path, "gin"))) == 1 and taint(run(tmp_path, "echo")) == []


def test_route_is_taken_from_the_source_first_then_the_sink(tmp_path):
    f = flow("sql", sink_line=40)
    f.source.function = "he"
    f.sink.function = "util"
    _two_fw(tmp_path, [f])
    assert taint(run(tmp_path, "gin")) == [] and len(taint(run(tmp_path, "echo"))) == 1
    g = flow("sql", sink_line=41)
    g.source.function = "util"
    g.sink.function = "he"
    model.clear_cache()
    _two_fw(tmp_path, [g])
    assert len(taint(run(tmp_path, "echo"))) == 1 and taint(run(tmp_path, "gin")) == []


def test_orphan_framework_flow_is_reported_by_the_owner(tmp_path):
    _two_fw(tmp_path, [flow("path", fn="he", sink_line=30)], enumerated=("gin",))
    [x] = taint(run(tmp_path, "gin"))
    assert x.route.path == "/e"


def test_route_of_a_framework_neither_running_nor_orphan_is_still_reported_once(tmp_path):
    # the route's framework is "echo" but another framework is the owner and the route is not
    # among this analyzer's triples: build the case by calling check directly.
    from languages.go import rules_taint
    m = _two_fw(tmp_path, [flow("path", fn="he", sink_line=30)], enumerated=("gin", "echo"))
    owner = rules_taint.check(m, [], "gin", [], True)
    other = rules_taint.check(m, [], "echo", [], False)
    # 'echo' runs, so its own analyzer owns the flow even with no triple for it
    assert owner == [] and len(other) == 1 and other[0].route.path == "/e"
    m2 = _two_fw(tmp_path, [flow("path", fn="he", sink_line=30)], enumerated=("gin",))
    owner2 = rules_taint.check(m2, [], "gin", [], True)       # echo neither runs nor is an orphan here
    assert len(owner2) == 1 and owner2[0].route.path == "/e"


def test_selection_runs_once_over_all_flows_and_is_cached(tmp_path, monkeypatch):
    m = _two_fw(tmp_path, [flow("sql", fn="h"), flow("sql", fn="he", src_line=11)])
    calls = []
    real = flows_mod.select_groups
    monkeypatch.setattr(flows_mod, "select_groups", lambda fl: calls.append(len(fl)) or real(fl))
    run(tmp_path, "gin")
    run(tmp_path, "echo")
    assert calls == [2]
    assert m.cache.get("flow_selection") is not None


def test_same_sink_two_routes_is_one_finding(tmp_path):
    # one flow per (rule, sink, api): the sink is shared, so it is reported once overall
    _two_fw(tmp_path, [flow("sql", fn="h", src_line=10), flow("sql", fn="he", src_line=11)])
    total = len(taint(run(tmp_path, "gin"))) + len(taint(run(tmp_path, "echo")))
    assert total == 1


def test_finding_carries_route_object(tmp_path):
    install(tmp_path, [flow("sql")])
    [x] = taint(run(tmp_path))
    assert isinstance(x.route, Route)
