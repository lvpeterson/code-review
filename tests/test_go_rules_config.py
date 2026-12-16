"""GO-CFG-001..006, GO-RES-001 and GO-RES-003 over hand-written facts (watch_config.json), then over config_server.

Each fact sits at its own file and line (see watch_config_src/ for the files the rules read: package clauses,
imports, and the echo fallback). Each test reads the findings at that spot.
"""
import json
import shutil
from dataclasses import replace
from pathlib import Path

import pytest

from languages.go import frontend_ts, model as go_model, rules_config
from languages.go.analyzers import PROJECT_CHECKS
from languages.go.facts import load_facts
from languages.go.model import GoModel
from languages.go.tables import load_tables

FIXTURES = Path(__file__).parent / "fixtures" / "go" / "facts"
FACTS = FIXTURES / "watch_config.json"
SRC = FIXTURES / "watch_config_src"
APP = "config_server"
RULES = {"GO-CFG-001", "GO-CFG-002", "GO-CFG-003", "GO-CFG-004", "GO-CFG-005", "GO-CFG-006", "GO-RES-001",
         "GO-RES-003"}


def _facts():
    return load_facts(json.loads(FACTS.read_text(encoding="utf-8")))


def _run(model):
    return [f for f in rules_config.check_project(model) if f.check_id in RULES]


@pytest.fixture(scope="module")
def findings():
    return _run(GoModel(root=SRC, facts=_facts(), degraded=None))


@pytest.fixture(scope="module")
def degraded_findings():
    facts = _facts()
    facts.calls = [replace(c, resolution="name") for c in facts.calls]
    facts.composites = [replace(c, resolution="name") for c in facts.composites]
    return _run(GoModel(root=SRC, facts=facts, degraded="no helper"))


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


def in_tmp(tmp_path, extra=None, facts=None, degraded=None):
    """The fixture source tree copied to tmp_path with extra repo files (name -> text)."""
    root = tmp_path / "repo"
    shutil.copytree(SRC, root)
    for name, text in (extra or {}).items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return GoModel(root=root, facts=facts or _facts(), degraded=degraded)


# -- registration and table rows ----------------------------------------------------------------------------------
def test_rules_config_is_registered_with_the_config_analyzer():
    assert rules_config.check_project in PROJECT_CHECKS


def test_the_watch_table_has_the_rows_these_rules_read():
    t = load_tables()
    assert "GO-CFG-001" in t.watch_call("github.com/gin-gonic/gin", None, "SetMode")["rules"]
    assert t.watch_type("github.com/labstack/echo/v4", "Echo")
    for pkg, name in (("github.com/rs/cors", "Options"), ("github.com/gin-contrib/cors", "Config"),
                      ("github.com/labstack/echo/v4/middleware", "CORSConfig"),
                      ("github.com/gofiber/fiber/v2/middleware/cors", "Config"), ("github.com/go-chi/cors/v5", "Options")):
        assert t.watch_type(pkg, name)["rules"] == ["GO-CFG-002"]
    assert t.watch_call("github.com/gin-contrib/pprof", None, "Register")
    assert t.watch_call("net/http", None, "ListenAndServe")
    assert t.watch_call("net/http", "Server", "ListenAndServe")
    assert t.watch_call("html/template", "Template", "Execute")["rules"] == ["GO-CFG-005"]
    assert t.watch_call("net/http", "Header", "Set")
    assert t.watch_call("google.golang.org/grpc", None, "NewServer")
    assert t.watch_call("net", None, "Listen")
    assert t.watch_type("net/http", "Server")["rules"] == ["GO-RES-001"]
    assert t.watch_type("github.com/gofiber/fiber/v2", "Config")
    assert t.watch_type("net/http", "Client")["rules"] == ["GO-RES-003"]
    assert t.watch_call("net/http", None, "Get")["rules"] == ["GO-RES-003"]


# -- GO-CFG-002 CORS ----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("line", [10, 12, 13, 14, 15, 16, 31])
def test_cfg002_a_wildcard_origin_with_credentials_is_high(findings, line):
    one(findings, "cors.go", line, "GO-CFG-002", None, "high")


@pytest.mark.parametrize("line", [11, 27, 28, 29, 30])
def test_cfg002_a_wildcard_origin_without_credentials_is_low(findings, line):
    one(findings, "cors.go", line, "GO-CFG-002", None, "low")


@pytest.mark.parametrize("line", [17, 23, 32, 33])
def test_cfg002_a_named_origin_or_a_computed_origin_check_is_not_reported(findings, line):
    none_at(findings, "cors.go", line)


def test_cfg002_origins_from_a_variable_are_review(findings):
    one(findings, "cors.go", 18, "GO-CFG-002", "REVIEW", "high")
    one(findings, "cors.go", 34, "GO-CFG-002", "REVIEW", "high")
    one(findings, "cors.go", 24, "GO-CFG-002", "REVIEW", "low")        # a named AllowOriginFunc


def test_cfg002_credentials_from_a_variable_are_review_high(findings):
    one(findings, "cors.go", 19, "GO-CFG-002", "REVIEW", "high")


def test_cfg002_a_later_assignment_is_merged_and_reported_at_the_setting(findings):
    one(findings, "cors.go", 21, "GO-CFG-002", None, "high")
    none_at(findings, "cors.go", 20)
    none_at(findings, "cors.go", 22)


def test_cfg002_a_fiber_string_list_with_a_star_is_a_wildcard(findings):
    one(findings, "cors.go", 35, "GO-CFG-002", None, "high")


def test_cfg002_an_unset_origin_list_means_all_origins_for_the_libraries_that_default_to_it(findings):
    one(findings, "cors.go", 26, "GO-CFG-002", "REVIEW", "low")        # rs/cors
    one(findings, "cors.go", 36, "GO-CFG-002", "REVIEW", "high")       # fiber, credentials true


def test_cfg002_a_name_matched_literal_is_definite_only_in_a_clean_run(findings, degraded_findings):
    one(findings, "cors.go", 25, "GO-CFG-002", None, "high")
    one(degraded_findings, "cors.go", 25, "GO-CFG-002", "REVIEW", "high")


# -- GO-CFG-001 debug mode ------------------------------------------------------------------------------------------
def test_cfg001_two_main_packages_the_one_with_setmode_does_not_hide_the_other(findings):
    one(findings, "g1/cmd/b/main.go", 5, "GO-CFG-001", "REVIEW", "low")
    none_at(findings, "g1/cmd/a/main.go", 6)
    none_at(findings, "g1/cmd/a/main.go", 5)


def test_cfg001_setmode_with_a_debug_constant_or_a_variable_is_still_reported(findings):
    one(findings, "g2/main.go", 6, "GO-CFG-001", "REVIEW", "low")
    one(findings, "g3/main.go", 6, "GO-CFG-001", "REVIEW", "low")


def test_cfg001_an_engine_in_a_library_is_covered_by_a_release_setmode_in_main_but_not_by_none(findings):
    none_at(findings, "g4/lib/r.go", 4)
    one(findings, "g5/lib/r.go", 4, "GO-CFG-001", "REVIEW", "low")


def test_cfg001_a_main_with_no_setmode_is_reported_even_when_another_module_sets_it(findings):
    one(findings, "g6/main.go", 6, "GO-CFG-001", "REVIEW", "low")


@pytest.mark.parametrize("name,text", [
    ("Dockerfile", "FROM golang\nENV GIN_MODE=release\n"),
    ("Dockerfile.prod", "ENV GIN_MODE release\n"),
    ("app.env", "GIN_MODE=release\n"),
    ("Makefile", "run:\n\tGIN_MODE=release ./app\n"),
    ("deploy/app.yaml", "env:\n  - name: GIN_MODE\n    value: \"release\"\n"),
    ("docker-compose.yml", "environment:\n  GIN_MODE: release\n"),
])
def test_cfg001_gin_mode_release_in_a_deployment_file_hides_the_finding(tmp_path, name, text):
    m = in_tmp(tmp_path, {name: text})
    none_at(_run(m), "g1/cmd/b/main.go", 5)


def test_cfg001_a_debug_gin_mode_or_a_large_file_does_not_hide_it(tmp_path):
    m = in_tmp(tmp_path, {"Dockerfile": "ENV GIN_MODE=debug\n", "big.env": "x" * (1024 * 1024 + 1) + "\nGIN_MODE=release\n"})
    one(_run(m), "g1/cmd/b/main.go", 5, "GO-CFG-001", "REVIEW", "low")


def test_cfg001_echo_debug_true_is_medium(findings):
    one(findings, "echo.go", 5, "GO-CFG-001", None, "medium")
    none_at(findings, "echo.go", 6)
    none_at(findings, "echo.go", 8)
    none_at(findings, "echo.go", 9)


def test_cfg001_echo_debug_from_a_variable_is_review_and_a_literal_matched_by_name_is_definite(findings):
    one(findings, "echo.go", 7, "GO-CFG-001", "REVIEW", "medium")
    one(findings, "echo.go", 10, "GO-CFG-001", None, "medium")       # a literal at that spot is definite in a clean run


def test_cfg001_echo_debug_that_only_the_source_shows_is_review(findings):
    one(findings, "echofb/e.go", 5, "GO-CFG-001", "REVIEW", "medium")
    assert len(at(findings, "echofb2/e.go", 5, "GO-CFG-001")) == 1
    assert at(findings, "echofb2/e.go", 5, "GO-CFG-001")[0].confidence is None


def test_cfg001_fiber_print_routes_gives_no_finding(findings):
    assert not [f for f in findings if "EnablePrintRoutes" in f.description]


# -- GO-CFG-003 pprof and expvar -------------------------------------------------------------------------------------
def test_cfg003_a_blank_pprof_import_with_the_default_mux_served_is_medium(findings):
    one(findings, "p1/main.go", 4, "GO-CFG-003", None, "medium")
    one(findings, "p7/main.go", 4, "GO-CFG-003", None, "medium")
    one(findings, "p8/main.go", 4, "GO-CFG-003", None, "medium")


def test_cfg003_a_custom_mux_means_pprof_is_not_exposed(findings):
    none_at(findings, "p2/main.go", 4)
    none_at(findings, "p12/main.go", 3)


def test_cfg003_a_server_value_without_a_handler_serves_the_default_mux(findings):
    one(findings, "p11/main.go", 3, "GO-CFG-003", None, "medium")


def test_cfg003_pprof_imported_elsewhere_in_the_module_or_with_no_listener_is_review(findings):
    one(findings, "p3/dbg/dbg.go", 3, "GO-CFG-003", "REVIEW", "medium")
    one(findings, "p4/main.go", 4, "GO-CFG-003", "REVIEW", "medium")


def test_cfg003_expvar_is_low_and_each_import_is_judged(findings):
    one(findings, "p5/main.go", 4, "GO-CFG-003", None, "low")
    one(findings, "p9/main.go", 4, "GO-CFG-003", None, "medium")
    one(findings, "p9/main.go", 5, "GO-CFG-003", None, "low")


def test_cfg003_explicit_pprof_handlers_and_middleware_are_medium(findings):
    one(findings, "p6/main.go", 7, "GO-CFG-003", None, "medium")
    one(findings, "p10/main.go", 7, "GO-CFG-003", "REVIEW", "medium")


# -- GO-CFG-004 plaintext listener -----------------------------------------------------------------------------------
@pytest.mark.parametrize("m", ["t1", "t6"])
def test_cfg004_a_plain_listener_on_all_interfaces_in_a_cookie_module_is_review_medium(findings, m):
    one(findings, f"{m}/main.go", 10, "GO-CFG-004", "REVIEW", "medium")


@pytest.mark.parametrize("m", ["t2", "t5", "t8", "t4", "t7"])
def test_cfg004_loopback_tls_or_no_cookies_or_auth_is_not_reported(findings, m):
    none_at(findings, f"{m}/main.go", 10, "GO-CFG-004")


def test_cfg004_a_listener_address_from_a_variable_is_review(findings):
    one(findings, "t3/main.go", 10, "GO-CFG-004", "REVIEW", "medium")


def test_cfg004_a_protected_route_or_a_set_cookie_call_counts_as_the_trigger(findings):
    one(findings, "t9/main.go", 10, "GO-CFG-004", "REVIEW", "medium")
    one(findings, "t10/main.go", 10, "GO-CFG-004", "REVIEW", "medium")


def test_cfg004_a_server_value_with_an_address_is_the_listener(findings):
    one(findings, "t11/main.go", 8, "GO-CFG-004", "REVIEW", "medium")


def test_cfg004_a_name_matched_listener_is_still_review(findings):
    one(findings, "t12/main.go", 10, "GO-CFG-004", "REVIEW", "medium")


@pytest.mark.parametrize("name,text", [
    ("Dockerfile", "FROM nginx\n"),
    ("deploy/ingress.yaml", "kind: Ingress\n"),
    ("k8s.yml", "spec:\n  tls:\n    - hosts: [a]\n"),
    ("Dockerfile.proxy", "COPY certificate.pem /etc\n"),
    ("Makefile", "run:\n\ttraefik --configFile=t.toml\n"),
])
def test_cfg004_a_tls_terminating_proxy_in_a_deployment_file_hides_the_finding(tmp_path, name, text):
    m = in_tmp(tmp_path, {name: text})
    none_at(_run(m), "t1/main.go", 10, "GO-CFG-004")


# -- GO-CFG-005 security headers -------------------------------------------------------------------------------------
@pytest.mark.parametrize("m", ["h1", "h5"])
def test_cfg005_html_templates_with_no_security_headers_are_low(findings, m):
    one(findings, f"{m}/main.go", 5, "GO-CFG-005", None, "low")


def test_cfg005_gin_html_counts_as_rendering_a_template(findings):
    one(findings, "h7/main.go", 5, "GO-CFG-005", None, "low")


@pytest.mark.parametrize("m", ["h2", "h3", "h4", "h8", "h9", "h11"])
def test_cfg005_a_security_middleware_or_a_csp_or_frame_header_hides_it(findings, m):
    none_at(findings, f"{m}/main.go", 5, "GO-CFG-005")


def test_cfg005_a_header_whose_name_is_not_a_constant_makes_it_review(findings):
    one(findings, "h6/main.go", 5, "GO-CFG-005", "REVIEW", "low")


def test_cfg005_a_name_matched_execute_is_review_and_no_html_gives_nothing(findings):
    one(findings, "h10/main.go", 5, "GO-CFG-005", "REVIEW", "low")
    none_at(findings, "h12/main.go", 5)


# -- GO-CFG-006 gRPC transport ---------------------------------------------------------------------------------------
def test_cfg006_a_server_without_creds_on_a_public_address_is_medium(findings):
    one(findings, "r1/main.go", 6, "GO-CFG-006", None, "medium")
    one(findings, "r7/main.go", 6, "GO-CFG-006", None, "medium")


@pytest.mark.parametrize("m", ["r2", "r3", "r8"])
def test_cfg006_creds_or_a_loopback_listener_is_not_reported(findings, m):
    none_at(findings, f"{m}/main.go", 6)


@pytest.mark.parametrize("m", ["r4", "r5", "r6"])
def test_cfg006_a_listener_options_or_creds_the_scanner_cannot_see_are_review(findings, m):
    one(findings, f"{m}/main.go", 6, "GO-CFG-006", "REVIEW", "medium")


def test_cfg006_an_insecure_client_to_a_public_target_is_medium(findings):
    one(findings, "grpc.go", 10, "GO-CFG-006", None, "medium")
    one(findings, "grpc.go", 13, "GO-CFG-006", None, "medium")


def test_cfg006_loopback_targets_and_credentialed_clients_are_not_reported(findings):
    none_at(findings, "grpc.go", 11)
    none_at(findings, "grpc.go", 14)
    none_at(findings, "grpc.go", 16)


def test_cfg006_an_insecure_client_to_a_variable_target_is_review_and_name_matched_is_review(findings):
    one(findings, "grpc.go", 12, "GO-CFG-006", "REVIEW", "medium")
    one(findings, "grpc.go", 15, "GO-CFG-006", "REVIEW", "medium")


# -- GO-RES-001 server timeouts --------------------------------------------------------------------------------------
def test_res001_a_server_with_no_timeout_or_a_zero_timeout_is_medium(findings):
    one(findings, "server.go", 10, "GO-RES-001", None, "medium")
    one(findings, "server.go", 13, "GO-RES-001", None, "medium")


@pytest.mark.parametrize("line", [11, 12, 17, 36])
def test_res001_a_server_with_a_read_timeout_is_not_reported(findings, line):
    none_at(findings, "server.go", line, "GO-RES-001")


def test_res001_a_later_assignment_of_zero_is_reported_at_the_assignment(findings):
    one(findings, "server.go", 15, "GO-RES-001", None, "medium")
    none_at(findings, "server.go", 14)


def test_res001_a_later_assignment_of_a_timeout_hides_the_missing_one(findings):
    none_at(findings, "server.go", 35, "GO-RES-001")


def test_res001_two_servers_only_the_unsafe_one_is_reported(findings):
    none_at(findings, "server.go", 17, "GO-RES-001")
    one(findings, "server.go", 18, "GO-RES-001", None, "medium")


def test_res001_a_timeout_from_a_variable_is_review_and_name_matched_is_review(findings):
    one(findings, "server.go", 16, "GO-RES-001", "REVIEW", "medium")
    one(findings, "server.go", 19, "GO-RES-001", "REVIEW", "medium")


def test_res001_a_read_header_timeout_of_zero_with_a_read_timeout_of_zero_is_reported(findings):
    one(findings, "server.go", 37, "GO-RES-001", None, "medium")


def test_res001_package_level_listen_and_serve_is_medium(findings):
    one(findings, "server.go", 20, "GO-RES-001", None, "medium")
    one(findings, "server.go", 21, "GO-RES-001", None, "medium")
    one(findings, "server.go", 22, "GO-RES-001", "REVIEW", "medium")


def test_res001_a_fiber_config_without_a_read_timeout_is_review_low(findings):
    one(findings, "server.go", 30, "GO-RES-001", "REVIEW", "low")
    one(findings, "server.go", 31, "GO-RES-001", "REVIEW", "low")
    one(findings, "server.go", 33, "GO-RES-001", "REVIEW", "low")
    none_at(findings, "server.go", 32)
    none_at(findings, "server.go", 34)


# -- GO-RES-003 outbound HTTP timeouts ---------------------------------------------------------------------------------
@pytest.mark.parametrize("line", [5, 6, 7, 8])
def test_res003_the_package_level_helpers_are_low(findings, line):
    one(findings, "client.go", line, "GO-RES-003", None, "low")


def test_res003_a_client_without_a_timeout_is_low_and_one_with_a_timeout_is_not_reported(findings):
    one(findings, "client.go", 10, "GO-RES-003", None, "low")
    one(findings, "client.go", 12, "GO-RES-003", None, "low")
    none_at(findings, "client.go", 11)
    none_at(findings, "client.go", 13)
    none_at(findings, "client.go", 14)


def test_res003_a_timeout_from_a_variable_or_a_name_matched_helper_is_review(findings):
    one(findings, "client.go", 15, "GO-RES-003", "REVIEW", "low")
    one(findings, "client.go", 9, "GO-RES-003", "REVIEW", "low")


def test_res003_a_client_method_call_is_review_unless_the_module_makes_a_client_with_a_timeout(findings):
    one(findings, "c1/main.go", 5, "GO-RES-003", "REVIEW", "low")
    none_at(findings, "c2/main.go", 5)


# -- degraded run ----------------------------------------------------------------------------------------------------
def test_a_degraded_run_gives_the_same_findings_all_review(findings, degraded_findings):
    key = lambda fs: sorted((f.check_id, f.file, f.line) for f in fs)
    assert key(degraded_findings) == key(findings)
    assert {f.confidence for f in degraded_findings} == {"REVIEW"}


def test_a_degraded_cors_wildcard_is_review_not_dropped(degraded_findings):
    one(degraded_findings, "cors.go", 10, "GO-CFG-002", "REVIEW", "high")


# -- fixture app -------------------------------------------------------------------------------------------------------
def _expected(name):
    path = Path(__file__).parent / "fixtures" / "go" / "apps" / APP / name
    return sorted((e["rule"], e["file"], e["line"], e["confidence"]) for e in json.loads(path.read_text("utf-8")))


def _got(fs):
    return sorted((f.check_id, f.file, f.line, f.confidence) for f in fs)


def test_front_end_gives_the_degraded_expected_findings_on_the_app(apps):
    target = apps / APP
    go_model.clear_cache()
    facts = load_facts(frontend_ts.extract_facts(target))
    m = GoModel(root=target, facts=facts, degraded="front end")
    assert _got(_run(m)) == _expected("expected_findings_degraded.json")


def test_two_main_packages_one_with_setmode_the_other_is_reported_in_the_app(apps):
    target = apps / APP
    go_model.clear_cache()
    facts = load_facts(frontend_ts.extract_facts(target))
    fs = _run(GoModel(root=target, facts=facts, degraded="front end"))
    cfg1 = sorted(f.file for f in fs if f.check_id == "GO-CFG-001" and f.severity == "low")   # the gin ones
    assert cfg1 == ["cmd/api/main.go"]


@pytest.mark.needs_go
def test_helper_gives_the_expected_findings_on_the_app(apps, go_helper):
    target = apps / APP
    go_model.clear_cache()
    m = go_model.prepare(target, True)
    go_model.clear_cache()
    assert m.facts.producer == "go-ir" and m.degraded is None
    assert _got(_run(m)) == _expected("expected_findings.json")
