"""GO-INV-001..004, GO-RES-002 and GO-RES-005 over the facts of the helper (watch_inventory.json) and the fixture app
config_inventory.

The facts file is the helper's output for the app, and the rules read the app's source for the handler bodies. Each test
reads the findings at one place of that app, or edits the facts first (a name-matched call, an incomplete router, a route
with no auth) and checks the findings that follow.
"""
import json
import re
import shutil
import time
from dataclasses import replace
from pathlib import Path

import pytest

from languages.go import frontend_ts, model as go_model, rules_inventory
from languages.go.analyzers import PROJECT_CHECKS
from languages.go.facts import Function, load_facts
from languages.go.model import GoModel
from languages.go.tables import load_tables

FIXTURES = Path(__file__).parent / "fixtures" / "go"
FACTS = FIXTURES / "facts" / "watch_inventory.json"
SRC = FIXTURES / "apps" / "config_inventory"
APP = "config_inventory"
RULES = {"GO-INV-001", "GO-INV-002", "GO-INV-003", "GO-INV-004", "GO-RES-002", "GO-RES-005"}


def _facts():
    return load_facts(json.loads(FACTS.read_text(encoding="utf-8")))


def _run(model):
    return [f for f in rules_inventory.check_project(model) if f.check_id in RULES]


def _with(edit=None, degraded=None, root=SRC):
    facts = _facts()
    if edit:
        edit(facts)
    return _run(GoModel(root=root, facts=facts, degraded=degraded))


def _name_matched(facts):
    facts.calls = [replace(c, resolution="name") for c in facts.calls]
    facts.composites = [replace(c, resolution="name") for c in facts.composites]
    facts.routers = {k: replace(r, resolution="name") for k, r in facts.routers.items()}
    facts.routes = [replace(r, resolution="name") for r in facts.routes]


@pytest.fixture(scope="module")
def findings():
    return _with()


@pytest.fixture(scope="module")
def degraded_findings():
    return _with(_name_matched, degraded="no helper")


def at(fs, file, line, rule=None):
    return [f for f in fs if f.line == line and f.file == file and (rule is None or f.check_id == rule)]


def one(fs, file, line, rule, conf, severity=None):
    got = at(fs, file, line, rule)
    assert len(got) == 1, [(f.check_id, f.file, f.line, f.confidence) for f in fs if f.file == file and f.line == line]
    assert got[0].confidence == conf, got[0].description
    if severity:
        assert got[0].severity == severity, got[0].description
    return got[0]


def none_at(fs, file, line, rule=None):
    assert not at(fs, file, line, rule), [(f.check_id, f.severity, f.confidence, f.description)
                                          for f in at(fs, file, line, rule)]


def _copy(tmp_path):
    dst = tmp_path / "app"
    shutil.copytree(SRC, dst)
    return dst


# -- registration and table rows ---------------------------------------------------------------------------------
def test_rules_inventory_is_registered_with_the_config_analyzer():
    assert rules_inventory.check_project in PROJECT_CHECKS


def test_the_watch_table_has_the_rows_these_rules_read():
    t = load_tables()
    for pkg, recv, name in (("github.com/swaggo/gin-swagger", None, "WrapHandler"),
                            ("github.com/swaggo/echo-swagger", None, "WrapHandler"),
                            ("github.com/swaggo/fiber-swagger", None, "HandlerDefault"),
                            ("github.com/swaggo/http-swagger/v2", None, "Handler"),
                            ("github.com/gin-gonic/gin", "RouterGroup", "StaticFile"),
                            ("github.com/gin-gonic/gin", "Engine", "Static"),
                            ("github.com/labstack/echo/v4", "Echo", "File"), ("github.com/gofiber/fiber/v2", "App", "Static"),
                            ("net/http", None, "ServeFile"), ("net/http", None, "FileServer")):
        assert "GO-INV-002" in t.watch_call(pkg, recv, name)["rules"], (pkg, recv, name)
    assert "GO-INV-004" in t.watch_call("google.golang.org/grpc/reflection", None, "Register")["rules"]
    for pkg, recv, name in (("io", None, "ReadAll"), ("io/ioutil", None, "ReadAll"), ("encoding/json", None, "NewDecoder"),
                            ("net/http", None, "MaxBytesReader"), ("net/http", None, "MaxBytesHandler"),
                            ("net/http", "Request", "ParseMultipartForm")):
        assert "GO-RES-002" in t.watch_call(pkg, recv, name)["rules"], (pkg, recv, name)
    assert "GO-RES-002" in t.watch_type("github.com/gin-gonic/gin", "Engine")["rules"]
    assert t.watch_type("github.com/gofiber/fiber/v2", "Config")["rules"] == ["GO-RES-001", "GO-RES-002"]


def test_the_limiter_libraries_are_in_the_watch_table():
    lim = load_tables().watch["flows"]["limiters"]
    for lib in ("golang.org/x/time/rate", "github.com/ulule/limiter", "github.com/didip/tollbooth",
                "github.com/go-chi/httprate", "github.com/gofiber/fiber/middleware/limiter",
                "github.com/labstack/echo/middleware#RateLimiter", "github.com/throttled/throttled",
                "github.com/sethvargo/go-limiter"):
        assert lib in lim, lib
    assert rules_inventory._limiter_path("github.com/ulule/limiter/v3")
    assert rules_inventory._limiter_path("github.com/ulule/limiter/v3/drivers/store/memory")
    assert rules_inventory._limiter_path("github.com/gofiber/fiber/v2/middleware/limiter")
    assert rules_inventory._limiter_path("github.com/labstack/echo/v4/middleware", "RateLimiter")
    assert not rules_inventory._limiter_path("github.com/labstack/echo/v4/middleware", "Recover")
    assert not rules_inventory._limiter_path("github.com/ulule/limiterx")


# -- GO-INV-001 debug endpoints ----------------------------------------------------------------------------------
@pytest.mark.parametrize("line", [5, 8])
def test_inv001_a_pprof_or_expvar_mount_is_low(findings, line):
    one(findings, "main.go", line, "GO-INV-001", None, "low")


def test_inv001_a_route_path_under_debug_is_low(findings):
    one(findings, "main.go", 55, "GO-INV-001", None, "low")


@pytest.mark.parametrize("line", [56, 57, 60])
def test_inv001_an_ordinary_route_is_not_reported(findings, line):
    none_at(findings, "main.go", line, "GO-INV-001")


def test_inv001_a_path_that_only_starts_with_the_word_is_not_a_debug_endpoint():
    def edit(facts):
        facts.routes = [replace(r, path="/debugger") if r.line == 57 else r for r in facts.routes]
    none_at(_with(edit), "main.go", 57, "GO-INV-001")


def test_inv001_gin_pprof_is_reported_once_per_mount():
    def edit(facts):
        base = next(c for c in facts.calls if c.name == "NewServer")
        facts.calls.append(replace(base, pkg="github.com/gin-contrib/pprof", name="Register", file="gin.go", line=28))
    fs = _with(edit)
    one(fs, "gin.go", 28, "GO-INV-001", None, "low")


def test_inv001_a_mount_on_a_debug_route_line_is_one_finding():
    def edit(facts):
        base = next(c for c in facts.calls if c.name == "NewServer")
        facts.calls.append(replace(base, pkg="net/http/pprof", name="Index", file="main.go", line=55))
    one(_with(edit), "main.go", 55, "GO-INV-001", None, "low")


def test_inv001_every_finding_of_a_degraded_run_is_review(degraded_findings):
    for line in (5, 8, 55):
        one(degraded_findings, "main.go", line, "GO-INV-001", "REVIEW", "low")


# -- GO-INV-002 API documentation --------------------------------------------------------------------------------
@pytest.mark.parametrize("file,line", [("gin.go", 30), ("main.go", 56)])
def test_inv002_a_docs_route_with_no_auth_is_medium(findings, file, line):
    one(findings, file, line, "GO-INV-002", None, "medium")


def test_inv002_a_docs_route_behind_auth_is_not_reported(findings):
    none_at(findings, "gin.go", 34, "GO-INV-002")


def test_inv002_a_docs_route_with_unknown_auth_is_low_review():
    def edit(facts):
        facts.routers["r3"] = replace(facts.routers["r3"], complete=False)
    one(_with(edit), "gin.go", 30, "GO-INV-002", "REVIEW", "low")


def test_inv002_a_docs_route_with_an_unread_middleware_is_low_review():
    def edit(facts):
        ref = replace(facts.middleware_uses[0].middleware, name="audit", function=None, import_path=None, symbol=None)
        facts.middleware_uses.append(replace(facts.middleware_uses[0], router="r3", seq=0, middleware=ref))
    one(_with(edit), "gin.go", 30, "GO-INV-002", "REVIEW", "low")


def test_inv002_a_static_file_named_like_a_spec_is_low_review(findings):
    one(findings, "gin.go", 31, "GO-INV-002", "REVIEW", "low")


def test_inv002_a_static_mount_of_a_directory_with_a_spec_is_reported(findings):
    one(findings, "main.go", 69, "GO-INV-002", None, "medium")


def test_inv002_a_static_mount_of_a_directory_with_no_spec_is_not_reported(tmp_path):
    app = _copy(tmp_path)
    (app / "assets").mkdir()
    (app / "assets" / "logo.svg").write_text("<svg/>", encoding="utf-8")
    src = (app / "main.go").read_text(encoding="utf-8").replace('http.Dir("docs")', 'http.Dir("assets")')
    (app / "main.go").write_text(src, encoding="utf-8")

    def edit(facts):
        facts.calls = [replace(c, args=[replace(c.args[0], text='http.Dir("assets")')]) if c.name == "FileServer" else c
                       for c in facts.calls]
    none_at(_with(edit, root=app), "main.go", 69, "GO-INV-002")


def test_inv002_a_static_mount_of_a_missing_documentation_directory_is_low_review(tmp_path):
    def edit(facts):
        facts.calls = [replace(c, args=[replace(c.args[0], text='http.Dir("/srv/api-docs")')]) if c.name == "FileServer" else c
                       for c in facts.calls]
    one(_with(edit), "main.go", 69, "GO-INV-002", "REVIEW", "low")


def test_inv002_a_static_mount_of_another_missing_directory_is_low_review():
    def edit(facts):
        facts.calls = [replace(c, args=[replace(c.args[0], text='http.Dir("/srv/images")')]) if c.name == "FileServer" else c
                       for c in facts.calls]
    got = one(_with(edit), "main.go", 69, "GO-INV-002", "REVIEW", "low")
    assert "not in the repo" in got.description


def test_inv002_a_static_mount_of_a_directory_from_a_variable_is_low_review():
    def edit(facts):
        facts.calls = [replace(c, args=[replace(c.args[0], text="http.Dir(staticRoot)")]) if c.name == "FileServer" else c
                       for c in facts.calls]
    one(_with(edit), "main.go", 69, "GO-INV-002", "REVIEW", "low")


@pytest.mark.parametrize("pkg,name", [("github.com/swaggo/echo-swagger", "WrapHandler"),
                                      ("github.com/swaggo/fiber-swagger/v2", "HandlerDefault"),
                                      ("github.com/swaggo/http-swagger/v2", "Handler")])
def test_inv002_the_other_swagger_handlers_are_reported(pkg, name):
    def edit(facts):
        facts.calls = [replace(c, pkg=pkg, name=name) if c.name == "WrapHandler" and c.line == 30 else c for c in facts.calls]
    one(_with(edit), "gin.go", 30, "GO-INV-002", None, "medium")


def test_inv002_a_name_matched_docs_call_is_review(degraded_findings):
    one(degraded_findings, "gin.go", 30, "GO-INV-002", "REVIEW")
    one(degraded_findings, "main.go", 56, "GO-INV-002", "REVIEW")


def test_inv002_a_docs_call_that_no_route_covers_is_low_review():
    def edit(facts):
        facts.routes = [r for r in facts.routes if r.line != 56]
    one(_with(edit), "main.go", 56, "GO-INV-002", "REVIEW", "low")


# -- GO-INV-003 API versions -------------------------------------------------------------------------------------
def test_inv003_the_older_version_with_a_shared_path_is_low_review_and_named(findings):
    f = one(findings, "main.go", 57, "GO-INV-003", "REVIEW", "low")
    assert "v1" in f.title and "v2" in f.description


def test_inv003_a_path_only_one_version_serves_is_not_reported(findings):
    none_at(findings, "main.go", 59, "GO-INV-003")


def test_inv003_the_newest_version_is_not_reported(findings):
    none_at(findings, "main.go", 58, "GO-INV-003")


def test_inv003_one_version_alone_is_not_reported():
    def edit(facts):
        facts.routes = [r for r in facts.routes if not r.path.startswith("/v2")]
    assert not [f for f in _with(edit) if f.check_id == "GO-INV-003"]


def test_inv003_parameter_names_do_not_make_two_paths_differ():
    def edit(facts):
        facts.routes = [replace(r, path="/v1/items/{id}") if r.line == 57 else replace(r, path="/v2/items/:item")
                        if r.line == 58 else r for r in facts.routes]
    one(_with(edit), "main.go", 57, "GO-INV-003", "REVIEW", "low")


def test_inv003_three_versions_name_every_older_one():
    def edit(facts):
        base = next(r for r in facts.routes if r.line == 58)
        facts.routes.append(replace(base, path="/v3/users", line=70))
    fs = _with(edit)
    one(fs, "main.go", 57, "GO-INV-003", "REVIEW")
    one(fs, "main.go", 58, "GO-INV-003", "REVIEW")
    none_at(fs, "main.go", 70, "GO-INV-003")


def test_inv003_versions_under_different_prefixes_are_not_compared():
    def edit(facts):
        facts.routes = [replace(r, path="/api/v2/users") if r.line == 58 else r for r in facts.routes]
    assert not [f for f in _with(edit) if f.check_id == "GO-INV-003"]


# -- GO-INV-004 gRPC reflection ----------------------------------------------------------------------------------
def test_inv004_a_reflection_register_call_is_low(findings):
    one(findings, "echo.go", 33, "GO-INV-004", None, "low")


def test_inv004_a_name_matched_register_call_is_review(degraded_findings):
    one(degraded_findings, "echo.go", 33, "GO-INV-004", "REVIEW", "low")


def test_inv004_no_call_gives_no_finding():
    def edit(facts):
        facts.calls = [c for c in facts.calls if c.name != "Register"]
    assert not [f for f in _with(edit) if f.check_id == "GO-INV-004"]


# -- GO-RES-002 request body size --------------------------------------------------------------------------------
@pytest.mark.parametrize("line", [60, 62, 63, 65])
def test_res002_a_body_read_with_no_limit_is_medium(findings, line):
    one(findings, "main.go", line, "GO-RES-002", None, "medium")


def test_res002_a_read_in_a_function_the_handler_calls_counts(findings):
    f = one(findings, "main.go", 65, "GO-RES-002", None, "medium")
    assert "main.go:46" in f.description


@pytest.mark.parametrize("line", [61, 64, 66, 67])
def test_res002_a_limited_small_or_bodyless_handler_is_not_reported(findings, line):
    none_at(findings, "main.go", line, "GO-RES-002")


def test_res002_one_handler_on_a_limited_and_an_unlimited_route_is_reported_for_the_unlimited_one(findings):
    one(findings, "main.go", 60, "GO-RES-002", None)
    none_at(findings, "main.go", 67, "GO-RES-002")


def test_res002_an_unresolved_handler_cannot_be_judged_and_is_review(findings):
    one(findings, "main.go", 68, "GO-RES-002", "REVIEW", "medium")


def test_res002_an_unresolved_handler_on_a_get_only_route_is_not_reported():
    def edit(facts):
        facts.routes = [replace(r, methods=["GET"]) if r.line == 68 else r for r in facts.routes]
    none_at(_with(edit), "main.go", 68, "GO-RES-002")


def test_res002_an_unresolved_handler_with_a_limit_in_the_route_is_not_reported():
    def edit(facts):
        base = next(c for c in facts.calls if c.name == "MaxBytesHandler")
        facts.calls.append(replace(base, line=68))
    none_at(_with(edit), "main.go", 68, "GO-RES-002")


def test_res002_a_limit_on_the_root_wrapper_covers_every_route():
    def edit(facts):
        ref = next(r for r in facts.routes if r.line == 67).middleware[0]
        facts.root_wrappers = [replace(w, router="r5", middleware=[ref]) for w in facts.root_wrappers]
    fs = _with(edit)
    for line in (60, 62, 63, 65):
        none_at(fs, "main.go", line, "GO-RES-002")


def test_res002_a_body_read_with_ioutil_is_reported():
    def edit(facts):
        facts.calls = [replace(c, pkg="io/ioutil") if c.name == "ReadAll" and c.line == 22 else c for c in facts.calls]
    one(_with(edit), "main.go", 60, "GO-RES-002", None, "medium")


def test_res002_a_read_of_something_other_than_the_body_is_not_reported():
    def edit(facts):
        facts.calls = [replace(c, args=[replace(c.args[0], text="io.LimitReader(r.Body, 1<<20)")])
                       if c.name == "ReadAll" and c.line == 22 else c for c in facts.calls]
    none_at(_with(edit), "main.go", 60, "GO-RES-002")


def test_res002_a_multipart_size_that_is_not_a_constant_is_review():
    def edit(facts):
        facts.calls = [replace(c, args=[replace(c.args[0], const=None, kind="other", text="limit")])
                       if c.name == "ParseMultipartForm" and c.line == 38 else c for c in facts.calls]
    one(_with(edit), "main.go", 63, "GO-RES-002", "REVIEW", "medium")


def test_res002_exactly_32_mib_is_not_reported():
    def edit(facts):
        facts.calls = [replace(c, args=[replace(c.args[0], const=str(32 << 20), text="32 << 20")])
                       if c.name == "ParseMultipartForm" and c.line == 38 else c for c in facts.calls]
    none_at(_with(edit), "main.go", 63, "GO-RES-002")


def test_res002_an_echo_route_with_no_body_limit_is_low(findings):
    one(findings, "echo.go", 20, "GO-RES-002", None, "low")


def test_res002_an_echo_route_in_a_group_with_a_body_limit_is_not_reported(findings):
    none_at(findings, "echo.go", 23, "GO-RES-002")


def _on_route(facts, line, **kw):
    ref = replace(facts.middleware_uses[0].middleware, **kw)
    facts.routes = [replace(r, middleware=[ref]) if r.line == line else r for r in facts.routes]


def test_res002_a_middleware_that_may_limit_the_body_makes_the_finding_review():
    one(_with(lambda f: _on_route(f, 60, name="guard", function=None, import_path=None, symbol=None)),
        "main.go", 60, "GO-RES-002", "REVIEW", "medium")


def test_res002_a_project_middleware_that_calls_max_bytes_reader_limits_the_body():
    def edit(facts):
        fn = next(f for f in facts.functions.values() if f.name == "uploadLimited")
        _on_route(facts, 60, name="cap", function=fn.id, import_path=None, symbol=None)
    none_at(_with(edit), "main.go", 60, "GO-RES-002")


def test_res002_a_project_middleware_that_does_not_limit_is_still_reported():
    def edit(facts):
        fn = next(f for f in facts.functions.values() if f.name == "lookup")
        _on_route(facts, 60, name="trace", function=fn.id, import_path=None, symbol=None)
    one(_with(edit), "main.go", 60, "GO-RES-002", None, "medium")


def test_res002_a_body_limit_library_middleware_limits_the_body():
    none_at(_with(lambda f: _on_route(f, 60, name="BodyLimit", function=None, symbol="BodyLimit",
                                     import_path="github.com/labstack/echo/v4/middleware")), "main.go", 60, "GO-RES-002")


def test_res002_gin_max_multipart_memory_over_32_mib_is_medium(findings):
    one(findings, "gin.go", 28, "GO-RES-002", None, "medium")


def test_res002_gin_max_multipart_memory_at_32_mib_or_less_is_not_reported():
    def edit(facts):
        facts.composites = [replace(c, fields={"MaxMultipartMemory": replace(c.fields["MaxMultipartMemory"], const="33554432",
                                                                           text="32 << 20")})
                            if c.type_name == "Engine" else c for c in facts.composites]
    none_at(_with(edit), "gin.go", 28, "GO-RES-002")


def test_res002_gin_max_multipart_memory_from_a_variable_is_review():
    def edit(facts):
        facts.composites = [replace(c, fields={"MaxMultipartMemory": replace(c.fields["MaxMultipartMemory"], const=None,
                                                                           kind="other", text="cfg.Max")})
                            if c.type_name == "Engine" else c for c in facts.composites]
    one(_with(edit), "gin.go", 28, "GO-RES-002", "REVIEW", "medium")


def test_res002_fiber_body_limit_over_32_mib_is_medium(findings):
    one(findings, "echo.go", 28, "GO-RES-002", None, "medium")


def test_res002_fiber_body_limit_at_4_mib_is_not_reported():
    def edit(facts):
        facts.composites = [replace(c, fields={"BodyLimit": replace(c.fields["BodyLimit"], const="4194304", text="4 * 1024 * 1024")})
                            if c.type_name == "Config" else c for c in facts.composites]
    none_at(_with(edit), "echo.go", 28, "GO-RES-002")


def test_res002_every_finding_of_a_degraded_run_is_review(degraded_findings):
    for line in (60, 62, 63, 65):
        one(degraded_findings, "main.go", line, "GO-RES-002", "REVIEW")
    one(degraded_findings, "main.go", 68, "GO-RES-002", "REVIEW")


def test_res002_the_gin_assignment_is_read_from_source_when_the_front_end_has_no_fact(tmp_path):
    app = _copy(tmp_path)
    got = _with(lambda f: setattr(f, "composites", []), degraded="front end", root=app)
    one(got, "gin.go", 28, "GO-RES-002", "REVIEW", "medium")
    src = (app / "gin.go").read_text(encoding="utf-8").replace("64 << 20", "16 << 20")
    (app / "gin.go").write_text(src, encoding="utf-8")
    none_at(_with(lambda f: setattr(f, "composites", []), degraded="front end", root=app), "gin.go", 28, "GO-RES-002")


# -- GO-RES-005 rate limiting ------------------------------------------------------------------------------------
def test_res005_a_protected_route_and_no_limiter_gives_one_low_finding(findings):
    got = [f for f in findings if f.check_id == "GO-RES-005"]
    assert len(got) == 1 and got[0].severity == "low" and got[0].confidence is None
    assert (got[0].file, got[0].line) == ("gin.go", 34)


def test_res005_no_protected_route_gives_nothing():
    def edit(facts):
        facts.middleware_uses = [u for u in facts.middleware_uses if u.middleware.name != "requireAuth"]
    assert not [f for f in _with(edit) if f.check_id == "GO-RES-005"]


def test_res005_no_route_gives_nothing():
    def edit(facts):
        facts.routes = []
    assert not [f for f in _with(edit) if f.check_id == "GO-RES-005"]


def test_res005_a_limiter_middleware_in_a_chain_gives_nothing():
    def edit(facts):
        ref = replace(facts.middleware_uses[0].middleware, name="RateLimiter", import_path="github.com/go-chi/httprate",
                      symbol="LimitByIP", function=None)
        facts.middleware_uses.append(replace(facts.middleware_uses[0], router="r5", middleware=ref))
    assert not [f for f in _with(edit) if f.check_id == "GO-RES-005"]


def test_res005_a_limiter_import_gives_nothing(tmp_path):
    app = _copy(tmp_path)
    src = (app / "main.go").read_text(encoding="utf-8").replace(
        'httpSwagger "github.com/swaggo/http-swagger"', 'httpSwagger "github.com/swaggo/http-swagger"\n\t"golang.org/x/time/rate"')
    (app / "main.go").write_text(src, encoding="utf-8")
    assert not [f for f in _with(root=app) if f.check_id == "GO-RES-005"]


def test_res005_a_versioned_limiter_import_gives_nothing(tmp_path):
    app = _copy(tmp_path)
    src = (app / "main.go").read_text(encoding="utf-8").replace(
        'httpSwagger "github.com/swaggo/http-swagger"', 'httpSwagger "github.com/swaggo/http-swagger"\n\t"github.com/ulule/limiter/v3"')
    (app / "main.go").write_text(src, encoding="utf-8")
    assert not [f for f in _with(root=app) if f.check_id == "GO-RES-005"]


def test_res005_the_echo_rate_limiter_symbol_gives_nothing(tmp_path):
    app = _copy(tmp_path)
    src = (app / "echo.go").read_text(encoding="utf-8").replace(
        'g.Use(middleware.BodyLimit("2M"))', 'g.Use(middleware.BodyLimit("2M"))\n\tg.Use(middleware.RateLimiter(nil))')
    (app / "echo.go").write_text(src, encoding="utf-8")
    assert not [f for f in _with(root=app) if f.check_id == "GO-RES-005"]


def test_res005_an_unused_project_function_named_like_a_limiter_suppresses_nothing():
    def edit(facts):
        fn = next(iter(facts.functions.values()))
        facts.functions["x.rateLimitHeader"] = replace(fn, id="x.rateLimitHeader", name="rateLimitHeader")
    got = [f for f in _with(edit) if f.check_id == "GO-RES-005"]
    assert len(got) == 1 and got[0].confidence is None and got[0].severity == "low"


def test_res005_a_project_middleware_named_like_a_limiter_in_a_chain_is_review():
    def edit(facts):
        ref = replace(facts.middleware_uses[0].middleware, name="throttle", import_path=None, symbol=None)
        facts.middleware_uses.append(replace(facts.middleware_uses[0], router="r5", middleware=ref))
    got = [f for f in _with(edit) if f.check_id == "GO-RES-005"]
    assert len(got) == 1 and got[0].confidence == "REVIEW" and got[0].severity == "low"


def test_res005_a_middleware_that_cannot_be_read_makes_the_finding_review():
    def edit(facts):
        ref = replace(facts.middleware_uses[0].middleware, name="guard", function=None, import_path=None, symbol=None)
        facts.middleware_uses.append(replace(facts.middleware_uses[0], router="r5", middleware=ref))
    got = [f for f in _with(edit) if f.check_id == "GO-RES-005"]
    assert len(got) == 1 and got[0].confidence == "REVIEW"


def test_res005_a_degraded_run_is_review(degraded_findings):
    got = [f for f in degraded_findings if f.check_id == "GO-RES-005"]
    assert len(got) == 1 and got[0].confidence == "REVIEW"


# -- fixture app -------------------------------------------------------------------------------------------------
def _expected(name):
    path = SRC / name
    return sorted((e["rule"], e["file"], e["line"], e["confidence"]) for e in json.loads(path.read_text("utf-8")))


def _got(fs):
    return sorted((f.check_id, f.file, f.line, f.confidence) for f in fs)


def test_front_end_gives_the_degraded_expected_findings_on_the_app(apps):
    target = apps / APP
    go_model.clear_cache()
    facts = load_facts(frontend_ts.extract_facts(target))
    m = GoModel(root=target, facts=facts, degraded="front end")
    assert _got(_run(m)) == _expected("expected_findings_degraded.json")


@pytest.mark.needs_go
def test_helper_gives_the_expected_findings_on_the_app(apps, go_helper):
    target = apps / APP
    go_model.clear_cache()
    m = go_model.prepare(target, True)
    go_model.clear_cache()
    assert m.facts.producer == "go-ir" and m.degraded is None
    assert _got(_run(m)) == _expected("expected_findings.json")


def test_res002_a_wrapped_handler_with_no_limit_is_resolved_and_reported(tmp_path):
    root = _copy(tmp_path)
    src = (root / "main.go").read_text(encoding="utf-8")
    (root / "main.go").write_text(src.replace("http.MaxBytesHandler(http.HandlerFunc(upload), 1<<20)",
                                              "http.HandlerFunc(upload)"), encoding="utf-8")

    def edit(facts):
        facts.calls = [c for c in facts.calls if not (c.name == "MaxBytesHandler" and c.line == 67)]
        facts.routes = [replace(r, middleware=[]) if r.line == 67 else r for r in facts.routes]
    one(_with(edit, root=root), "main.go", 67, "GO-RES-002", None, "medium")


# -- fix round 1: bounded callee search, request-only body reads -----------------------------------------------
HEAD = 'package main\n\nimport (\n\t"io"\n\t"net/http"\n)\n\n'


def _synthetic(tmp_path, handlers, extra="", edit=None):
    """A model whose handlers are the given (name, source) pairs of one file; every handler is a POST route."""
    (tmp_path / "go.mod").write_text("module x\n", encoding="utf-8")
    text = HEAD + extra
    facts = _facts()
    base = next(r for r in facts.routes if r.line == 60)
    ioread = next(c for c in facts.calls if c.name == "ReadAll")
    facts.routes, facts.functions, facts.calls = [], {}, []
    for name, src in handlers:
        start = text.count("\n") + 1
        text += src + "\n"
        end = text.count("\n")
        fid = f"x.{name}"
        name = name.partition("#")[0]
        facts.functions[fid] = Function(id=fid, name=name, receiver=None, file="big.go",
                                                start_line=start, end_line=end, body=src)
        for i, ln in enumerate(src.split("\n")):
            m = re.search(r"((?:io|ioutil)\.ReadAll|json\.NewDecoder)\(([^()]*(?:\([^()]*\))?[^()]*)\)", ln)
            if m:
                pkg = {"io": "io", "ioutil": "io/ioutil", "json": "encoding/json"}[m.group(1).split(".")[0]]
                facts.calls.append(replace(ioread, pkg=pkg, name=m.group(1).split(".")[1], file="big.go",
                                           line=start + i, args=[replace(ioread.args[0], text=m.group(2))]))
        if name.startswith("h"):
            facts.routes.append(replace(base, handler=fid, handler_name=name, file="big.go", line=start,
                                        methods=["POST"], resolution="type"))
    (tmp_path / "big.go").write_text(text, encoding="utf-8")
    if edit:
        edit(facts)
    return GoModel(root=tmp_path, facts=facts, degraded=None)


def _res002(model):
    return [f for f in rules_inventory.check_project(model) if f.check_id == "GO-RES-002" and f.file == "big.go"]


def _handler(name, body, sig="w http.ResponseWriter, r *http.Request"):
    return (name, f"func {name}({sig}) {{\n" + "".join(f"\t{ln}\n" for ln in body) + "}")


def test_res002_a_callee_name_with_hundreds_of_candidates_is_bounded_and_review(tmp_path, monkeypatch):
    calls = []
    real = rules_inventory._function_region
    monkeypatch.setattr(rules_inventory, "_function_region", lambda m, f: calls.append(f.id) or real(m, f))
    handlers = [(f"Get#{i}", "func Get() {}") for i in range(500)]
    handlers += [_handler(f"h{i}", ["Get()", "io.ReadAll(r.Body)"]) for i in range(200)]
    model = _synthetic(tmp_path, handlers)
    t = time.perf_counter()
    got = _res002(model)
    took = time.perf_counter() - t
    assert took < 2, took
    assert len(calls) <= 700, len(calls)       # each function is read once for the scan, not once per route
    assert len(got) == 200 and all(f.confidence == "REVIEW" for f in got)


def test_res002_a_body_read_below_the_depth_cap_is_review(tmp_path):
    handlers = [("d4", "func d4(r *http.Request) { io.ReadAll(r.Body) }"), ("d3", "func d3(r *http.Request) { d4(r) }"),
                ("d2", "func d2(r *http.Request) { d3(r) }"), ("d1", "func d1(r *http.Request) { d2(r) }"),
                _handler("h1", ["d1(r)"])]
    got = _res002(_synthetic(tmp_path, handlers))
    assert len(got) == 1 and got[0].confidence == "REVIEW"


def test_res002_a_limit_below_the_depth_cap_with_a_read_above_it_is_review_not_limited(tmp_path):
    handlers = [("d4", "func d4(w http.ResponseWriter, r *http.Request) { r.Body = http.MaxBytesReader(w, r.Body, 1) }"),
                ("d3", "func d3(w http.ResponseWriter, r *http.Request) { d4(w, r) }"),
                ("d2", "func d2(w http.ResponseWriter, r *http.Request) { d3(w, r) }"),
                ("d1", "func d1(w http.ResponseWriter, r *http.Request) { d2(w, r) }"),
                _handler("h1", ["io.ReadAll(r.Body)", "d1(w, r)"])]

    def edit(facts):
        base = next(c for c in facts.calls if c.name == "ReadAll")
        d4 = facts.functions["x.d4"]
        facts.calls.append(replace(base, pkg="net/http", name="MaxBytesReader", file="big.go", line=d4.start_line))
    got = _res002(_synthetic(tmp_path, handlers, edit=edit))
    assert len(got) == 1 and got[0].confidence == "REVIEW"


def test_res002_a_read_of_an_outbound_response_body_is_not_reported(tmp_path):
    h = _handler("h1", ["resp, _ := http.Get(u)", "io.ReadAll(resp.Body)"])
    assert not _res002(_synthetic(tmp_path, [h]))


def test_res002_a_read_of_a_body_with_an_unknown_receiver_is_low_review(tmp_path):
    h = _handler("h1", ["io.ReadAll(thing.Body)"])
    got = _res002(_synthetic(tmp_path, [h]))
    assert len(got) == 1 and got[0].confidence == "REVIEW" and got[0].severity == "low"


def test_res002_a_read_of_the_renamed_request_parameter_is_reported(tmp_path):
    h = _handler("h1", ["io.ReadAll(req.Body)"], sig="w http.ResponseWriter, req *http.Request")
    got = _res002(_synthetic(tmp_path, [h]))
    assert len(got) == 1 and got[0].confidence is None and got[0].severity == "medium"


def test_res002_a_truncated_search_on_a_get_route_is_low_review(tmp_path):
    handlers = [("d4", "func d4(r *http.Request) { io.ReadAll(r.Body) }"), ("d3", "func d3(r *http.Request) { d4(r) }"),
                ("d2", "func d2(r *http.Request) { d3(r) }"), ("d1", "func d1(r *http.Request) { d2(r) }"),
                _handler("h1", ["d1(r)"])]

    def edit(facts):
        facts.routes = [replace(r, methods=["GET"]) for r in facts.routes]
    got = _res002(_synthetic(tmp_path, handlers, edit=edit))
    assert len(got) == 1 and got[0].confidence == "REVIEW" and got[0].severity == "low"


def _deep_chain(last):
    return [("d4", last), ("d3", "func d3(r *http.Request) { d4(r) }"),
            ("d2", "func d2(r *http.Request) { d3(r) }"), ("d1", "func d1(r *http.Request) { d2(r) }")]


def test_res002_a_deep_chain_with_no_body_read_below_is_not_reported(tmp_path):
    handlers = _deep_chain("func d4(r *http.Request) { _ = r.URL }") + [_handler("h1", ["d1(r)"])]
    assert not _res002(_synthetic(tmp_path, handlers))


def test_res002_a_deep_chain_reaching_a_read_through_a_name_shared_with_a_reader_is_review(tmp_path):
    handlers = _deep_chain("func d4(r *http.Request) { Load(r) }") + [
        ("Load#0", "func Load(r *http.Request) { _ = r.URL }"),
        ("Load#1", "func Load(r *http.Request) { io.ReadAll(r.Body) }"), _handler("h1", ["d1(r)"])]
    got = _res002(_synthetic(tmp_path, handlers))
    assert len(got) == 1 and got[0].confidence == "REVIEW"


def test_res002_hundreds_of_candidates_none_reading_a_body_are_not_a_cut_off(tmp_path):
    handlers = [(f"Get#{i}", "func Get() {}") for i in range(500)]
    handlers += [_handler(f"h{i}", ["Get()"]) for i in range(200)]
    model = _synthetic(tmp_path, handlers)
    t = time.perf_counter()
    got = _res002(model)
    took = time.perf_counter() - t
    assert took < 2, took
    assert not got, [f.title for f in got][:3]


def test_res002_hundreds_of_candidates_one_reading_a_body_is_review_on_every_route(tmp_path):
    handlers = [(f"Get#{i}", "func Get() {}") for i in range(499)]
    handlers.append(("Get#499", "func Get(r *http.Request) { io.ReadAll(r.Body) }"))
    handlers += [_handler(f"h{i}", ["Get()"]) for i in range(200)]
    model = _synthetic(tmp_path, handlers)
    t = time.perf_counter()
    got = _res002(model)
    took = time.perf_counter() - t
    assert took < 2, took
    assert len(got) == 200 and all(f.confidence == "REVIEW" for f in got)


def _unresolved_call(facts, line_of, arg):
    base = _facts().calls[0]
    fn = facts.functions[line_of]
    facts.calls.append(replace(base, pkg=None, recv="svc", name="Handle", file="big.go", line=fn.start_line,
                               function=None, closure_line=None, args=[replace(base.args[0], text=arg)]))


def test_res002_a_cut_off_function_passing_the_request_to_an_interface_method_stays_review(tmp_path):
    handlers = _deep_chain("func d4(r *http.Request) { h.svc.Handle(r) }") + [_handler("h1", ["d1(r)"])]
    got = _res002(_synthetic(tmp_path, handlers, edit=lambda f: _unresolved_call(f, "x.d4", "r")))
    assert len(got) == 1 and got[0].confidence == "REVIEW"


def test_res002_a_cut_off_function_calling_an_interface_method_with_a_key_is_not_reported(tmp_path):
    handlers = _deep_chain("func d4(r *http.Request) { cache.Get(key) }") + [_handler("h1", ["d1(r)"])]
    assert not _res002(_synthetic(tmp_path, handlers, edit=lambda f: _unresolved_call(f, "x.d4", "key")))


def test_res002_a_cut_off_handler_that_stores_the_request_stays_review(tmp_path):
    handlers = _deep_chain("func d4(r *http.Request) { _ = r.URL }") + [_handler("h1", ["s.pending = r", "d1(r)"])]
    got = _res002(_synthetic(tmp_path, handlers))
    assert len(got) == 1 and got[0].confidence == "REVIEW"


def test_res002_a_cut_off_handler_that_keeps_the_request_in_a_closure_or_channel_stays_review(tmp_path):
    for line in ("go func() { use(r) }()", "ch <- r", "later = r"):
        handlers = _deep_chain("func d4(r *http.Request) { _ = r.URL }") + [_handler("h1", [line, "d1(r)"])]
        got = _res002(_synthetic(tmp_path, handlers))
        assert len(got) == 1 and got[0].confidence == "REVIEW", line


def test_res002_a_store_in_a_cut_off_function_with_no_read_stays_review(tmp_path):
    handlers = _deep_chain("func d4(r *http.Request) { s.pending = r }") + [_handler("h1", ["d1(r)"])]
    got = _res002(_synthetic(tmp_path, handlers))
    assert len(got) == 1 and got[0].confidence == "REVIEW"


def test_res002_a_store_shape_in_a_cut_off_function_with_no_read_stays_review(tmp_path):
    shapes = ("body := r.Body\n\ts.pending = body", "s.pending = &P{req: r}", "ch <- Job{Req: r}",
              "var b = r.Body\n\tpending = b", "x := r\n\ty := x\n\ts.q = y")
    for line in shapes:
        handlers = _deep_chain(f"func d4(r *http.Request) {{\n\t{line}\n}}") + [_handler("h1", ["d1(r)"])]
        got = _res002(_synthetic(tmp_path, handlers))
        assert len(got) == 1 and got[0].confidence == "REVIEW", line


def test_res002_a_wrapped_body_passed_to_an_unresolved_call_in_a_cut_off_function_stays_review(tmp_path):
    handlers = _deep_chain("func d4(r *http.Request) { svc.Process(io.LimitReader(r.Body, 1)) }") + [
        _handler("h1", ["d1(r)"])]
    got = _res002(_synthetic(tmp_path, handlers, edit=lambda f: _unresolved_call(
        f, "x.d4", "io.LimitReader(r.Body, 1)")))
    assert len(got) == 1 and got[0].confidence == "REVIEW"


def test_res002_a_cut_off_function_storing_only_a_string_is_not_reported(tmp_path):
    handlers = _deep_chain("func d4(r *http.Request) { s.name = key }") + [_handler("h1", ["d1(r)"])]
    assert not _res002(_synthetic(tmp_path, handlers))


def test_res002_a_cut_off_chain_passing_only_a_context_and_a_string_is_not_reported(tmp_path):
    handlers = [("d4", "func d4(ctx context.Context, key string) { svc.Load(ctx, key) }"),
                ("d3", "func d3(ctx context.Context) { d4(ctx, \"k\") }"),
                ("d2", "func d2(ctx context.Context) { d3(ctx) }"),
                ("d1", "func d1(ctx context.Context) { d2(ctx) }"),
                _handler("h1", ["d1(r.Context())"])]

    def edit(facts):
        _unresolved_call(facts, "x.d4", "ctx")
        _unresolved_call(facts, "x.d4", "key")
        _unresolved_call(facts, "x.d4", "r.Context()")
    assert not _res002(_synthetic(tmp_path, handlers, edit=edit))


def test_res002_a_cut_off_function_passing_a_gin_context_to_an_unresolved_call_stays_review(tmp_path):
    handlers = _deep_chain("func d4(c *gin.Context) { svc.Handle(c) }") + [_handler("h1", ["d1(r)"])]
    got = _res002(_synthetic(tmp_path, handlers, edit=lambda f: _unresolved_call(f, "x.d4", "c")))
    assert len(got) == 1 and got[0].confidence == "REVIEW"


def test_res002_a_context_derived_local_is_not_request_derived(tmp_path):
    handlers = _deep_chain("func d4(r *http.Request) {\n\tctx := r.Context()\n\ts.ctx = ctx\n}") + [
        _handler("h1", ["d1(r)"])]
    assert not _res002(_synthetic(tmp_path, handlers))


# -- noise fix A: stores of the request itself only, router-wide limits, grouped parameters -------------------------
def test_res002_a_store_of_a_value_read_from_the_request_in_a_cut_off_function_is_not_reported(tmp_path):
    shapes = ('x.Name = r.FormValue("n")', "u.Path = r.URL.Path", 's.ua = r.Header.Get("UA")',
              'name := r.FormValue("n")\n\ts.name = name', "later = r.URL.Query()", "ch <- r.URL.Path",
              's.ua = strings.ToLower(r.Header.Get("UA"))')
    for line in shapes:
        handlers = _deep_chain(f"func d4(r *http.Request) {{\n\t{line}\n}}") + [_handler("h1", ["d1(r)"])]
        assert not _res002(_synthetic(tmp_path, handlers)), line


def test_res002_a_store_of_the_request_wrapped_in_a_call_or_literal_in_a_cut_off_function_stays_review(tmp_path):
    shapes = ("s.b = io.NopCloser(r.Body)", "s.pending = &P{req: r}", "s.pending = P{r}", "s.req = r.WithContext(ctx)",
              "s.req = r.Clone(ctx)", "ch <- r", "s.pending = r.Body", "s.b = *r")
    for line in shapes:
        handlers = _deep_chain(f"func d4(r *http.Request) {{\n\t{line}\n}}") + [_handler("h1", ["d1(r)"])]
        got = _res002(_synthetic(tmp_path, handlers))
        assert len(got) == 1 and got[0].confidence == "REVIEW", line


def test_res002_a_mux_wrapped_by_max_bytes_handler_is_review_low_on_its_routes(tmp_path):
    h = _handler("h1", ["io.ReadAll(r.Body)"])

    def edit(facts):
        base = next(c for c in _facts().calls if c.name == "MaxBytesHandler")
        facts.calls.append(replace(base, file="big.go", line=3,
                                   args=[replace(base.args[0], text="mux"), base.args[1]]))
    assert _is_review_low(_res002(_synthetic(tmp_path, [h], edit=edit)))


def test_res002_a_max_bytes_handler_on_another_variable_limits_nothing_here(tmp_path):
    h = _handler("h1", ["io.ReadAll(r.Body)"])

    def edit(facts):
        base = next(c for c in _facts().calls if c.name == "MaxBytesHandler")
        facts.calls.append(replace(base, file="big.go", line=3,
                                   args=[replace(base.args[0], text="other"), base.args[1]]))
    got = _res002(_synthetic(tmp_path, [h], edit=edit))
    assert len(got) == 1 and got[0].confidence is None


def _unresolved_route(facts, name="h"):
    facts.routes = [replace(r, handler=None, handler_name=name, snippet=f'g.Any("/*", {name})', router="r5")
                    for r in facts.routes]


def test_res002_a_handler_variable_wrapped_by_max_bytes_handler_then_registered_is_review_low(tmp_path):
    extra = ("func setup() {\n\th := echo.WrapHandler(http.MaxBytesHandler(gw, 1<<20))\n\tg.Any(\"/*\", h)\n}\n")
    handlers = [_handler("h1", ["io.ReadAll(r.Body)"])]

    def edit(facts):
        base = next(c for c in _facts().calls if c.name == "MaxBytesHandler")
        facts.calls.append(replace(base, file="big.go", line=9))
        _unresolved_route(facts)
    assert _is_review_low(_res002(_synthetic(tmp_path, handlers, extra=extra, edit=edit)))


def test_res002_a_handler_variable_not_wrapped_is_still_unresolved_review(tmp_path):
    extra = "func setup() {\n\th := echo.WrapHandler(gw)\n\tg.Any(\"/*\", h)\n}\n"
    handlers = [_handler("h1", ["io.ReadAll(r.Body)"])]
    got = _res002(_synthetic(tmp_path, handlers, extra=extra, edit=_unresolved_route))
    assert len(got) == 1 and got[0].confidence == "REVIEW"


def _global_middleware(tmp_path, mw_body):
    off = next(i for i, ln in enumerate(mw_body.split("\n")) if "MaxBytesReader" in ln)
    handlers = [("capmw", mw_body), _handler("h1", ["io.ReadAll(r.Body)"])]

    def edit(facts):
        mw = facts.functions["x.capmw"]
        base = next(c for c in _facts().calls if c.name == "MaxBytesHandler")
        facts.calls.append(replace(base, name="MaxBytesReader", file="big.go", line=mw.start_line + off))
        ref = replace(facts.middleware_uses[0].middleware, name="capmw", function=mw.id, import_path=None, symbol=None)
        facts.middleware_uses = [replace(facts.middleware_uses[0], router="r3", kind="use", seq=1, middleware=ref)]
        facts.routes = [replace(r, framework="gin", router="r3", seq=5, middleware=[]) for r in facts.routes]
    return _res002(_synthetic(tmp_path, handlers, edit=edit))


def test_res002_a_global_middleware_that_calls_max_bytes_reader_limits_the_routes(tmp_path):
    body = "func capmw(w http.ResponseWriter, r *http.Request) {\n\tcfg := 1\n\tr.Body = http.MaxBytesReader(w, r.Body, 1)\n}"
    assert not _global_middleware(tmp_path, body)


def test_res002_a_global_middleware_that_limits_only_inside_an_if_is_low_review(tmp_path):
    body = ("func capmw(w http.ResponseWriter, r *http.Request) {\n\tif cfg.Max > 0 {\n"
            "\t\tr.Body = http.MaxBytesReader(w, r.Body, 1)\n\t}\n}")
    got = _global_middleware(tmp_path, body)
    assert len(got) == 1 and got[0].confidence == "REVIEW" and got[0].severity == "low"


def test_res002_a_grouped_parameter_list_types_every_name_of_the_group(tmp_path):
    handlers = _deep_chain("func d4(ctx, r *http.Request) { dep.Handle(ctx) }") + [_handler("h1", ["d1(r)"])]
    got = _res002(_synthetic(tmp_path, handlers, edit=lambda f: _unresolved_call(f, "x.d4", "ctx")))
    assert len(got) == 1 and got[0].confidence == "REVIEW"
    h = _handler("h1", ["s.pending = ctx", "d1(r)"], sig="w http.ResponseWriter, ctx, r *http.Request")
    got = _res002(_synthetic(tmp_path, _deep_chain("func d4(r *http.Request) { _ = r.URL }") + [h]))
    assert len(got) == 1 and got[0].confidence == "REVIEW"


def test_res002_a_reader_parameter_that_receives_the_request_body_and_is_read_is_a_finding(tmp_path):
    handlers = [("parse", "func parse(rc io.ReadCloser) {\n\tio.ReadAll(rc)\n}"), _handler("h1", ["parse(r.Body)"])]
    got = _res002(_synthetic(tmp_path, handlers))
    assert len(got) == 1 and got[0].confidence is None and got[0].severity == "medium"
    handlers = [("parse", "func parse(rc io.Reader) {\n\tjson.NewDecoder(rc).Decode(&v)\n}"),
                _handler("h1", ["body := r.Body", "parse(body)"])]
    got = _res002(_synthetic(tmp_path, handlers))
    assert len(got) == 1 and got[0].confidence is None


def test_res002_a_reader_parameter_called_by_a_shared_name_is_review_and_a_limited_body_is_not_reported(tmp_path):
    handlers = [("parse#0", "func parse(rc io.ReadCloser) {\n\tio.ReadAll(rc)\n}"),
                ("parse#1", "func parse(s string) {}"), _handler("h1", ["parse(r.Body)"])]
    got = _res002(_synthetic(tmp_path, handlers))
    assert len(got) == 1 and got[0].confidence == "REVIEW"
    handlers = [("parse", "func parse(rc io.ReadCloser) {\n\tio.ReadAll(rc)\n}"), _handler("h1", ["parse(name)"])]
    assert not _res002(_synthetic(tmp_path, handlers))


def test_res002_a_reader_parameter_that_is_kept_by_the_callee_is_low_review(tmp_path):
    handlers = [("keep", "func keep(rc io.ReadCloser) {\n\ts.rc = rc\n}"), _handler("h1", ["keep(r.Body)"])]
    got = _res002(_synthetic(tmp_path, handlers))
    assert len(got) == 1 and got[0].confidence == "REVIEW" and got[0].severity == "low"


# -- noise fix A, round 2: a limit above the routes counts only when it provably covers them -------------------------
def _wrap(facts, line, fn=None, var="mux"):
    base = next(c for c in _facts().calls if c.name == "MaxBytesHandler")
    facts.calls.append(replace(base, file="big.go", line=line, function=fn,
                               args=[replace(base.args[0], text=var), base.args[1]]))


def _is_review_low(got):
    return len(got) == 1 and got[0].confidence == "REVIEW" and got[0].severity == "low"


def test_res002_a_router_also_served_with_no_wrap_is_not_limited(tmp_path):
    for serve in ('http.ListenAndServe(":9090", mux)', 'srv2 := &http.Server{Addr: ":9090", Handler: mux}',
                  'srv2.Handler = mux', 'http.ListenAndServeTLS(":9090", "c", "k", mux)'):
        extra = f"func serve() {{\n\t{serve}\n}}\n"
        got = _res002(_synthetic(tmp_path, [_handler("h1", ["io.ReadAll(r.Body)"])], extra=extra,
                                 edit=lambda f: _wrap(f, 3)))
        assert _is_review_low(got), serve
    extra = "func serve() {\n\thttp.ListenAndServe(\":80\", http.MaxBytesHandler(mux, 1<<20))\n}\n"
    assert _is_review_low(_res002(_synthetic(tmp_path, [_handler("h1", ["io.ReadAll(r.Body)"])], extra=extra,
                                             edit=lambda f: _wrap(f, 3))))


def test_res002_a_wrap_inside_a_conditional_is_low_review(tmp_path):
    def build(body, off):
        def edit(facts):
            setup = facts.functions["x.setup"]
            _wrap(facts, setup.start_line + off, "x.setup")
            facts.routes = [replace(r, line=setup.start_line + 1) for r in facts.routes]    # registered in setup
        return _res002(_synthetic(tmp_path, [("setup", "func setup() {\n" + body + "\n}"),
                                             _handler("h1", ["io.ReadAll(r.Body)"])], edit=edit))
    assert _is_review_low(build("\tmux.HandleFunc(\"/u\", h1)\n\tif cfg.Max > 0 {\n\t\tsrv.Handler = http.MaxBytesHandler(mux, 1<<20)\n\t}", 3))
    assert _is_review_low(build("\tmux.HandleFunc(\"/u\", h1)\n\tsrv.Handler = http.MaxBytesHandler(mux, 1<<20)", 2))


def test_res002_a_wrap_of_a_same_named_variable_in_another_function_is_not_proven(tmp_path):
    limit = ("limit", "func limit(mux http.Handler) http.Handler {\n\treturn http.MaxBytesHandler(mux, 1<<20)\n}")
    h = _handler("h1", ["mux := http.NewServeMux()", "io.ReadAll(r.Body)"])
    got = _res002(_synthetic(tmp_path, [limit, h], edit=lambda f: _wrap(f, f.functions["x.limit"].start_line + 1, "x.limit")))
    assert _is_review_low(got)


def test_res002_a_handler_variable_wrapped_in_another_function_is_not_proven(tmp_path):
    a = ("a", "func a() {\n\th := echo.WrapHandler(http.MaxBytesHandler(gw, 1<<20))\n\t_ = h\n}")
    h = _handler("h1", ["h := echo.WrapHandler(gw)", 'g.Any("/*", h)'])

    def edit(facts):
        _wrap(facts, facts.functions["x.a"].start_line + 1, "x.a", "gw")
        _unresolved_route(facts)
    got = _res002(_synthetic(tmp_path, [a, h], edit=edit))
    assert len(got) == 1 and got[0].confidence == "REVIEW"
    h = _handler("h1", ["h := echo.WrapHandler(http.MaxBytesHandler(gw, 1<<20))", 'g.Any("/*", h)'])

    def edit_same(facts):
        _wrap(facts, facts.functions["x.h1"].start_line + 1, "x.h1", "gw")
        _unresolved_route(facts)
    assert _is_review_low(_res002(_synthetic(tmp_path, [h], edit=edit_same)))


def test_res002_a_middleware_that_calls_next_before_the_limit_is_low_review(tmp_path):
    for early in ("next.ServeHTTP(w, r)", "c.Next()", "return next(c)"):
        body = ("func capmw(w http.ResponseWriter, r *http.Request) {\n\tif r.Method == http.MethodGet {\n"
                f"\t\t{early}\n\t\treturn\n\t}}\n\tr.Body = http.MaxBytesReader(w, r.Body, 1)\n}}")
        assert _is_review_low(_global_middleware(tmp_path, body)), early


def test_res002_a_body_wrapped_at_the_call_site_is_the_body_of_the_reader_parameter(tmp_path):
    for arg in ("io.NopCloser(r.Body)", "bufio.NewReader(r.Body)", "io.TeeReader(r.Body, buf)"):
        handlers = [("parse", "func parse(rc io.ReadCloser) {\n\tio.ReadAll(rc)\n}"), _handler("h1", [f"parse({arg})"])]
        got = _res002(_synthetic(tmp_path, handlers))
        assert len(got) == 1 and got[0].confidence is None, arg
    handlers = [("parse", "func parse(rc io.ReadCloser) {\n\tio.ReadAll(rc)\n}"),
                _handler("h1", ["parse(http.MaxBytesReader(w, r.Body, 1<<20))"])]
    assert not _res002(_synthetic(tmp_path, handlers))


# -- noise fix A, round 3: positive proof for the router, the middleware and the body argument -----------------------
def _router_wrap_case(tmp_path, extra):
    def edit(facts):
        _wrap(facts, 3)
    return _res002(_synthetic(tmp_path, [_handler("h1", ["io.ReadAll(r.Body)"])], extra=extra, edit=edit))


def test_res002_a_router_passed_to_a_helper_or_aliased_is_not_proven_limited(tmp_path):
    wrapped = "var mux = http.NewServeMux()\nvar srv = &http.Server{Handler: http.MaxBytesHandler(mux, 1<<20)}\n"
    for use in ('func serve(h http.Handler) { http.ListenAndServe(":9090", h) }\nfunc boot() { serve(mux) }\n',
                'func boot() {\n\tsrv2 := mux\n\thttp.ListenAndServe(":9090", srv2)\n}\n',
                'func boot() { register(mux) }\n', 'func boot() http.Handler { return mux }\n',
                'var h = holder{R: mux}\n'):
        assert _is_review_low(_router_wrap_case(tmp_path, wrapped + use)), use
    ok = wrapped + 'func boot() {\n\tmux.Handle("/a", nil)\n\tg := mux.Group("/x")\n\tg.Use(nil)\n}\n'
    assert _is_review_low(_router_wrap_case(tmp_path, ok))


def test_res002_a_discarded_router_wrap_is_not_a_limit(tmp_path):
    extra = "var mux = http.NewServeMux()\nfunc serve() {\n\t_ = http.MaxBytesHandler(mux, 1<<20)\n}\n"
    got = _res002(_synthetic(tmp_path, [_handler("h1", ["io.ReadAll(r.Body)"])], extra=extra,
                             edit=lambda f: _wrap(f, 10)))
    assert len(got) == 1 and got[0].confidence is None


def test_res002_a_middleware_that_reaches_the_handler_through_any_receiver_before_the_limit_is_low_review(tmp_path):
    for early in ("inner.ServeHTTP(w, r)", "h.ServeHTTP(w, r)", "ctx.Next()", "cb(w, r)", "return fn(c)"):
        body = ("func capmw(w http.ResponseWriter, r *http.Request, cb func(http.ResponseWriter, *http.Request), "
                "fn echo.HandlerFunc) {\n\tif r.Method == http.MethodGet {\n"
                f"\t\t{early}\n\t\treturn\n\t}}\n\tr.Body = http.MaxBytesReader(w, r.Body, 1)\n}}")
        assert _is_review_low(_global_middleware(tmp_path, body)), early
    body = "func capmw(w http.ResponseWriter, r *http.Request) {\n\tr.Body = http.MaxBytesReader(w, r.Body, 1)\n\tinner.ServeHTTP(w, r)\n}"
    assert not _global_middleware(tmp_path, body)


def test_res002_a_body_outside_the_limit_in_the_same_argument_is_a_read(tmp_path):
    handlers = [("parse", "func parse(rc io.ReadCloser) {\n\tio.ReadAll(rc)\n}"),
                _handler("h1", ["parse(io.MultiReader(http.MaxBytesReader(w, r.Body, 1), r.Body))"])]
    got = _res002(_synthetic(tmp_path, handlers))
    assert len(got) == 1 and got[0].confidence is None
    handlers[1] = _handler("h1", ["parse(io.NopCloser(http.MaxBytesReader(w, r.Body, 1)))"])
    assert not _res002(_synthetic(tmp_path, handlers))
