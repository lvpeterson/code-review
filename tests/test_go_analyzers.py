"""Go analyzers, GO-AUTHZ rules, allowlist, HTML route line and preflight."""
import pytest

from checks.dnl.helper import PreflightError
from core.allowlist import apply_allowlist
from core.html_report import render_html
from enumerator import enumerate_target
from languages.go import helper, model


@pytest.fixture(autouse=True)
def _clean_cache():
    model.clear_cache()
    yield
    model.clear_cache()


GIN_MOD = ("module example.test/app\n\ngo 1.26\n\n"
           "require github.com/gin-gonic/gin v1.10.0\n")
GRPC_MOD = ("module example.test/app\n\ngo 1.26\n\n"
            "require google.golang.org/grpc v1.70.0\n")
HDR = 'package main\n\nimport "github.com/gin-gonic/gin"\n\n'

GIN_OPEN = HDR + (
    "func main() {\n"
    "\tr := gin.Default()\n"
    '\tr.POST("/open", openHandler)\n'
    "\tr.Run()\n"
    "}\n\n"
    "func openHandler(c *gin.Context) { c.JSON(200, gin.H{}) }\n")

GIN_GROUP = HDR + (
    "func main() {\n"
    "\tr := gin.Default()\n"
    '\tapi := r.Group("/api", requireAuth)\n'
    '\tapi.GET("/orders", orders)\n'
    '\tr.GET("/health", health)\n'
    "\tr.Run()\n"
    "}\n\n"
    "func orders(c *gin.Context) { c.JSON(200, gin.H{}) }\n"
    "func health(c *gin.Context) { c.JSON(200, gin.H{}) }\n"
    "func requireAuth(c *gin.Context) {\n"
    '\tif c.GetHeader("Authorization") == "" {\n'
    "\t\tc.AbortWithStatus(401)\n"
    "\t\treturn\n"
    "\t}\n"
    "\tc.Next()\n"
    "}\n")

GIN_NEVER = HDR + (
    "func main() {\n"
    "\tr := gin.Default()\n"
    "\tr.Use(checkToken)\n"
    '\tr.GET("/a", a)\n'
    '\tr.GET("/b", b)\n'
    "\tr.Run()\n"
    "}\n\n"
    "func a(c *gin.Context) { c.JSON(200, gin.H{}) }\n"
    "func b(c *gin.Context) { c.JSON(200, gin.H{}) }\n"
    "func checkToken(c *gin.Context) {\n"
    '\ttoken := c.GetHeader("Authorization")\n'
    "\tc.Set(\"token\", token)\n"
    "\tc.Next()\n"
    "}\n")

GRPC_OPEN = ('package main\n\nimport (\n\t"context"\n\n\t"google.golang.org/grpc"\n\n'
             '\tpb "example.test/app/pb"\n)\n\n'
             "func main() {\n"
             "\ts := grpc.NewServer()\n"
             "\tpb.RegisterOrdersServer(s, &srv{})\n"
             "}\n\n"
             "type srv struct{}\n\n"
             "func (s *srv) Get(ctx context.Context, r *pb.Req) (*pb.Resp, error) { return nil, nil }\n")


def _w(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _scan(tmp_path, files, monkeypatch):
    monkeypatch.setattr(helper, "find_go", lambda: None)  # degraded path; runs everywhere
    for rel, text in files.items():
        _w(tmp_path, rel, text)
    return enumerate_target(tmp_path, allow_degraded=True)


def _ids(res, cid):
    return [f for r in res for f in r.findings if f.check_id == cid]


def test_unprotected_gin_route_is_go_authz_001_review_in_degraded(tmp_path, monkeypatch):
    res = _scan(tmp_path, {"go.mod": GIN_MOD, "main.go": GIN_OPEN}, monkeypatch)
    f = next(f for r in res for f in r.findings if f.check_id == "GO-AUTHZ-001")
    assert f.confidence == "REVIEW" and f.owasp["2025"].startswith("A01") and "api2023" in f.owasp
    assert f.severity == "medium"  # POST
    assert f.route.path == "/open"


def test_group_auth_protects_routes(tmp_path, monkeypatch):
    res = _scan(tmp_path, {"go.mod": GIN_MOD, "main.go": GIN_GROUP}, monkeypatch)
    paths = [f.route.path for f in _ids(res, "GO-AUTHZ-001")]
    assert "/api/orders" not in paths
    assert "/health" in paths
    assert next(f for f in _ids(res, "GO-AUTHZ-001")).severity == "low"  # GET


def test_never_denying_auth_middleware_is_go_authz_004(tmp_path, monkeypatch):
    res = _scan(tmp_path, {"go.mod": GIN_MOD, "main.go": GIN_NEVER}, monkeypatch)
    found = _ids(res, "GO-AUTHZ-004")
    assert len(found) == 1  # one per function, not per route
    f = found[0]
    assert f.severity == "medium" and f.file == "main.go" and "checkToken" in f.title
    assert f.line == GIN_NEVER.splitlines().index("func checkToken(c *gin.Context) {") + 1
    assert f.confidence == "REVIEW"  # degraded


def test_grpc_server_without_interceptor_is_go_authz_007(tmp_path, monkeypatch):
    res = _scan(tmp_path, {"go.mod": GRPC_MOD, "main.go": GRPC_OPEN}, monkeypatch)
    found = _ids(res, "GO-AUTHZ-007")
    assert len(found) == 1 and found[0].severity == "high"
    assert found[0].confidence == "REVIEW"  # degraded model


def test_allow_path_suppresses_go_authz_001(tmp_path, monkeypatch):
    res = _scan(tmp_path, {"go.mod": GIN_MOD, "main.go": GIN_GROUP}, monkeypatch)
    assert any(f.route.path == "/health" for f in _ids(res, "GO-AUTHZ-001"))
    apply_allowlist(res, ["/health"])
    assert not any(f.route.path == "/health" for f in _ids(res, "GO-AUTHZ-001"))


def test_every_go_result_carries_degraded_reason(tmp_path, monkeypatch):
    res = _scan(tmp_path, {"go.mod": GIN_MOD, "main.go": GIN_OPEN}, monkeypatch)
    go = [r for r in res if r.language == "go"]
    assert go and all(r.degraded for r in go)


def test_route_auth_line_uses_go_authz_001(tmp_path, monkeypatch):
    res = _scan(tmp_path, {"go.mod": GIN_MOD, "main.go": GIN_OPEN}, monkeypatch)
    plain = render_html(res, tmp_path)
    for r in res:
        r.findings = [f for f in r.findings if f.check_id != "GO-AUTHZ-001"]
    cleared = render_html(res, tmp_path)
    assert plain != cleared and "GO-AUTHZ-001" in plain


def test_no_old_shared_auth_id_from_go(tmp_path, monkeypatch):
    res = _scan(tmp_path, {"go.mod": GIN_MOD, "main.go": GIN_OPEN}, monkeypatch)
    assert not _ids(res, "AUTH-001")


def test_retired_interim_ids_are_never_emitted_and_the_sink_is_reported_once(tmp_path, monkeypatch):
    gin_src = (
        'package main\n\nimport (\n\t"os/exec"\n\n\t"github.com/gin-gonic/gin"\n)\n\n'
        "func run(c *gin.Context) {\n"
        '\texec.Command("sh", "-c", c.Query("x"))\n}\n\n'
        'func main() { r := gin.Default(); r.GET("/r", run) }\n')
    nethttp = ('package main\n\nimport "net/http"\n\n'
               'func init() { http.HandleFunc("/h/{id}", hh) }\n\n'
               "func hh(w http.ResponseWriter, r *http.Request) {}\n")
    res = _scan(tmp_path, {"go.mod": GIN_MOD, "main.go": gin_src, "h.go": nethttp}, monkeypatch)
    assert {r.framework for r in res if r.language == "go"} >= {"gin", "net_http"}
    for rid in ("CMD-001", "PATH-001", "SSRF-001", "REDIRECT-001", "IDOR-001"):
        assert not _ids(res, rid), rid
    assert len(_ids(res, "GO-INJ-002")) == 1
    assert [f.route.path for f in _ids(res, "GO-AUTHZ-003")] == ["/h/{id}"]    # the id route is accounted for


def test_preflight_error_without_flag(tmp_path, monkeypatch):
    monkeypatch.setattr(helper, "find_go", lambda: None)
    _w(tmp_path, "go.mod", GIN_MOD)
    _w(tmp_path, "main.go", GIN_OPEN)
    with pytest.raises(PreflightError):
        enumerate_target(tmp_path, allow_degraded=False)


@pytest.mark.needs_go
def test_helper_scan_of_gin_app_is_not_review(apps, go_helper):
    res = enumerate_target(apps / "gin", allow_degraded=False)
    found = _ids(res, "GO-AUTHZ-001")
    assert [f.route.path for f in found] == ["/health"]
    assert found[0].confidence is None


# -- fix round 1: unit tests over hand-built facts -----------------------------

from pathlib import Path  # noqa: E402

from core.registry import get_analyzer  # noqa: E402
from languages.go import analyzers as _an  # noqa: E402,F401
from languages.go.model import GoModel  # noqa: E402
from tests.test_go_auth import facts as mkfacts, ref, route, router, use  # noqa: E402


def _install(tmp_path, f, enumerated, degraded=None):
    root = tmp_path.resolve()
    m = GoModel(root=root, facts=f, degraded=degraded, notes=[])
    m.cache["enumerated"] = list(enumerated)
    model._CACHE[root] = m
    return m


def _run(tmp_path, fw):
    return get_analyzer("go", fw)(tmp_path).analyze()


def _wrapper(rtr, mws, conditional=False):
    return {"router": rtr, "middleware": mws, "conditional": conditional,
            "file": "main.go", "line": 3}


def test_dangling_router_never_denying_middleware_is_one_go_authz_004(tmp_path):
    mw = ref("authMiddleware", "never_denies", function="am")
    f = mkfacts([router("r1")], [route(seq=1)], [use(rtr="ghost", mw=mw, seq=1)])
    _install(tmp_path, f, ["gin"])
    res = _run(tmp_path, "gin")
    assert len([x for x in res.findings if x.check_id == "GO-AUTHZ-004"]) == 1


def test_unknown_verdict_is_review_with_reasons_in_description(tmp_path):
    mw = ref("mystery", None, function="m")
    f = mkfacts([router("r1")], [route(seq=2, mw=[mw])])
    _install(tmp_path, f, ["gin"])
    res = _run(tmp_path, "gin")
    [x] = [x for x in res.findings if x.check_id == "GO-AUTHZ-001"]
    assert x.confidence == "REVIEW" and "middleware not analysed: mystery" in x.description


def _grpc_facts(wrappers):
    return mkfacts([router("s", "grpc", "grpc_server")], [route(rtr="s", fw="grpc", path="/p.S/M")],
                   wrappers=wrappers)


def test_grpc_conditional_interceptor_is_review(tmp_path):
    f = _grpc_facts([_wrapper("s", [ref("authUnary", "denies")], conditional=True)])
    _install(tmp_path, f, ["grpc"])
    [x] = [x for x in _run(tmp_path, "grpc").findings if x.check_id == "GO-AUTHZ-007"]
    assert x.confidence == "REVIEW" and x.severity == "high"


def test_grpc_unconditional_denier_has_no_go_authz_007(tmp_path):
    f = _grpc_facts([_wrapper("s", [ref("authUnary", "denies")])])
    _install(tmp_path, f, ["grpc"])
    assert not [x for x in _run(tmp_path, "grpc").findings if x.check_id == "GO-AUTHZ-007"]


def test_known_chain_without_denier_is_high_not_review(tmp_path):
    f = _grpc_facts([_wrapper("s", [ref("logUnary", "never_denies")])])
    _install(tmp_path, f, ["grpc"])
    [x] = [x for x in _run(tmp_path, "grpc").findings if x.check_id == "GO-AUTHZ-007"]
    assert x.confidence is None and x.severity == "high"


def _two_framework_facts():
    return mkfacts([router("g"), router("e", "echo", "app")],
                   [route(rtr="g", path="/g", seq=1), route(rtr="e", fw="echo", path="/e", seq=1)])


def test_routes_of_undetected_framework_are_reported_under_first_analyzer(tmp_path):
    _install(tmp_path, _two_framework_facts(), ["gin"])
    res = _run(tmp_path, "gin")
    assert sorted(r.path for r in res.routes) == ["/e", "/g"]
    assert {x.route.path for x in res.findings if x.check_id == "GO-AUTHZ-001"} == {"/e", "/g"}
    assert "Go echo routes reported under gin (framework not detected)" in res.notes


def test_no_duplicates_when_both_frameworks_are_enumerated(tmp_path):
    _install(tmp_path, _two_framework_facts(), ["gin", "echo"])
    gin, echo = _run(tmp_path, "gin"), _run(tmp_path, "echo")
    assert [r.path for r in gin.routes] == ["/g"] and [r.path for r in echo.routes] == ["/e"]
    assert not any("not detected" in n for n in gin.notes + echo.notes)
    paths = [x.route.path for r in (gin, echo) for x in r.findings if x.check_id == "GO-AUTHZ-001"]
    assert sorted(paths) == ["/e", "/g"]


def test_gin_still_owns_the_notes_when_config_is_detected_beside_it(tmp_path):
    f = _two_framework_facts()
    m = _install(tmp_path, f, ["gin"])          # enumerator keeps route frameworks only
    m.notes.append("some route note")
    gin, cfg = _run(tmp_path, "gin"), _run(tmp_path, "config")
    assert "Go echo routes reported under gin (framework not detected)" in gin.notes
    assert "some route note" in gin.notes
    # the fake routes have no handler function: GO-ERR-003 (unresolved handler REVIEW) is a project rule, not a route one
    assert cfg.routes == [] and [x for x in cfg.findings if x.check_id != "GO-ERR-003"] == []
    assert cfg.notes == [] and not any("not detected" in n for n in cfg.notes)


def test_enumerator_keeps_config_out_of_the_enumerated_route_frameworks(tmp_path, monkeypatch):
    _scan(tmp_path, {"go.mod": GIN_MOD, "main.go": GIN_OPEN}, monkeypatch)
    m = model.get_model(tmp_path)
    assert m.cache["enumerated"] == ["gin"]


def test_config_alone_carries_the_model_notes(tmp_path):
    m = _install(tmp_path, mkfacts([], []), [])
    m.notes.append("a note")
    assert _run(tmp_path, "config").notes == ["a note"]


def test_watch_facts_failed_note_marks_the_run_degraded(tmp_path, monkeypatch):
    from languages.go import facts as gf
    real = gf.load_facts

    def loader(d):
        f = real(d)
        f.notes.append("watch facts failed: boom")
        return f
    monkeypatch.setattr(model, "load_facts", loader)
    _w(tmp_path, "go.mod", "module x\n\ngo 1.26\n")
    _w(tmp_path, "main.go", "package main\n\nfunc main() {}\n")
    monkeypatch.setattr(helper, "find_go", lambda: None)
    m = model.prepare(tmp_path, True)
    assert "Go config rules incomplete: watch facts failed" in m.degraded
    assert any(n.startswith("watch facts failed") for n in m.notes)
