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


def test_dangerous_sinks_run_once_per_scan(tmp_path, monkeypatch):
    gin_src = (
        'package main\n\nimport (\n\t"os/exec"\n\n\t"github.com/gin-gonic/gin"\n)\n\n'
        "func run(c *gin.Context) {\n"
        '\texec.Command("sh", "-c", c.Query("x"))\n}\n\n'
        'func main() { r := gin.Default(); r.GET("/r", run) }\n')
    nethttp = ('package main\n\nimport "net/http"\n\n'
               'func init() { http.HandleFunc("/h", hh) }\n\n'
               "func hh(w http.ResponseWriter, r *http.Request) {}\n")
    res = _scan(tmp_path, {"go.mod": GIN_MOD, "main.go": gin_src, "h.go": nethttp}, monkeypatch)
    assert {r.framework for r in res if r.language == "go"} >= {"gin", "net_http"}
    assert len(_ids(res, "CMD-001")) == 1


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
