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
    one(findings, "server.go", 16, "GO-RES-001", "REVIEW", "low")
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


# -- fix round 1 (F1..F7): facts built in the test, source files written next to them ----------------------------------
def _v(text, const=None, kind=None, names=None, type_=None):
    return {"kind": kind or ("const" if const is not None else "other"), "text": text, "const": const, "items": [],
            "names": names if names is not None else ([] if const is not None else [text]), "type": type_,
            "error_text": False, "returns": None, "span": None}


def _call(file, line, pkg, recv, name, args=(), resolution="type"):
    return {"pkg": pkg, "recv": recv, "name": name, "args": list(args), "assigned_to": [], "error_ignored": False,
            "in_go": False, "deferred": False, "file": file, "line": line, "function": "main.f", "closure_line": None,
            "resolution": resolution}


def _comp(file, line, pkg, tname, fields, var=None, origin="literal", resolution="type"):
    return {"pkg": pkg, "type_name": tname, "origin": origin, "var": var, "fields": fields, "file": file,
            "line": line, "function": "main.f", "closure_line": None, "resolution": resolution}


def _scene(tmp_path, files, calls=(), comps=(), degraded=None, funcs=()):
    doc = json.loads(FACTS.read_text(encoding="utf-8"))
    doc.update(calls=list(calls), composites=list(comps), routes=[], functions=list(funcs))
    doc["modules"] = [m for m in doc["modules"] if m["dir"] == "."]
    root = tmp_path / "scene"
    for name, text in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return GoModel(root=root, facts=load_facts(doc), degraded=degraded)


_HTTP = "package main\n\nimport \"net/http\"\n\n"
_GRPC = "google.golang.org/grpc"
_SECURE = _v("5 * time.Second", names=["time", "Second"])


# F1
def _f1_scene(tmp_path, degraded):
    files = {"a.go": _HTTP + "var c = &http.Client{Timeout: 5 * time.Second}\n",
             "b.go": _HTTP + "func f(r *http.Request) {\n\thttp.DefaultClient.Do(r)\n}\n"}
    comps = [_comp("a.go", 5, "net/http", "Client", {"Timeout": _SECURE}, resolution="name" if degraded else "type")]
    calls = [] if degraded else [_call("b.go", 6, "net/http", "Client", "Do", [_v("r")])]
    return _scene(tmp_path, files, calls, comps, degraded="no helper" if degraded else None)


@pytest.mark.parametrize("degraded", [False, True])
def test_res003_default_client_is_reported_even_when_the_module_builds_a_client_with_a_timeout(tmp_path, degraded):
    fs = _run(_f1_scene(tmp_path, degraded))
    one(fs, "b.go", 6, "GO-RES-003", "REVIEW", "low")
    none_at(fs, "a.go", 5)
    assert len([f for f in fs if f.check_id == "GO-RES-003"]) == 1


# F2
def test_cfg006_a_server_with_insecure_credentials_is_reported_like_no_creds(tmp_path):
    files = {"main.go": "package main\n\nfunc main() {\n\tl, _ := net.Listen(\"tcp\", \":50051\")\n\n"
                        "\ts := grpc.NewServer(grpc.Creds(insecure.NewCredentials()))\n}\n"}
    calls = [_call("main.go", 4, "net", None, "Listen", [_v('"tcp"', "tcp"), _v('":50051"', ":50051")]),
             _call("main.go", 6, _GRPC, None, "NewServer",
                   [_v("grpc.Creds(insecure.NewCredentials())", names=["insecure", "NewCredentials", "grpc", "Creds"])])]
    one(_run(_scene(tmp_path, files, calls)), "main.go", 6, "GO-CFG-006", None, "medium")


# F3
@pytest.mark.parametrize("name,idx", [("Dial", 0), ("NewClient", 0), ("DialContext", 1)])
@pytest.mark.parametrize("target", [_v('"10.0.0.5:50051"', "10.0.0.5:50051"), _v("addr")])
def test_cfg006_a_client_with_an_opts_spread_and_no_credential_option_is_review(tmp_path, name, idx, target):
    args = [_v("ctx")] if idx else []
    args += [target, _v("opts...", names=["opts"])]
    files = {"main.go": "package main\n" * 7}
    fs = _run(_scene(tmp_path, files, [_call("main.go", 6, _GRPC, None, name, args)]))
    one(fs, "main.go", 6, "GO-CFG-006", "REVIEW", "medium")


def test_cfg006_an_opts_spread_next_to_a_credential_option_or_a_loopback_target_is_not_reported(tmp_path):
    creds = _v("grpc.WithTransportCredentials(creds)", names=["grpc", "WithTransportCredentials", "creds"])
    spread = _v("opts...", names=["opts"])
    calls = [_call("main.go", 6, _GRPC, None, "Dial", [_v('"10.0.0.5:1"', "10.0.0.5:1"), creds, spread]),
             _call("main.go", 7, _GRPC, None, "Dial", [_v('"localhost:1"', "localhost:1"), spread])]
    fs = _run(_scene(tmp_path, {"main.go": "package main\n" * 8}, calls))
    none_at(fs, "main.go", 6)
    none_at(fs, "main.go", 7)


# F4
_COOKIE = _call("main.go", 5, "net/http", None, "SetCookie", [_v("w"), _v("c")])


@pytest.mark.parametrize("fields", [{}, {"Addr": _v('""', "")}])
def test_cfg004_a_server_without_an_address_listens_on_all_interfaces(tmp_path, fields):
    files = {"main.go": _HTTP + "func f() {\n\tsrv := &http.Server{}\n\tsrv.ListenAndServe()\n}\n"}
    calls = [_COOKIE, _call("main.go", 9, "net/http", "Server", "ListenAndServe")]
    fs = _run(_scene(tmp_path, files, calls, [_comp("main.go", 8, "net/http", "Server", fields, var="srv")]))
    one(fs, "main.go", 8, "GO-CFG-004", "REVIEW", "medium")


# F5
_PPROF = "package main\n\nimport (\n\t_ \"net/http/pprof\"\n)\n"


def test_cfg003_a_server_literal_built_in_one_file_and_started_in_another_is_review(tmp_path):
    files = {"main.go": _PPROF + "func main() { start() }\n", "srv.go": _HTTP + "var srv = &http.Server{Addr: \":80\"}\n",
             "run.go": _HTTP + "func start() { srv.ListenAndServe() }\n"}
    calls = [_call("run.go", 5, "net/http", "Server", "ListenAndServe")]
    comps = [_comp("srv.go", 5, "net/http", "Server", {"Addr": _v('":80"', ":80")}, var="srv")]
    one(_run(_scene(tmp_path, files, calls, comps)), "main.go", 4, "GO-CFG-003", "REVIEW", "medium")


def test_cfg003_a_handler_that_is_an_unresolved_variable_is_review_and_a_typed_one_is_not_reported(tmp_path):
    files = {"main.go": _PPROF + "func main() { http.ListenAndServe(\":8080\", h) }\n"}
    args = [_v('":8080"', ":8080"), _v("h")]
    unresolved = _run(_scene(tmp_path, files, [_call("main.go", 6, "net/http", None, "ListenAndServe", args)]))
    one(unresolved, "main.go", 4, "GO-CFG-003", "REVIEW", "medium")
    args = [_v('":8080"', ":8080"), _v("h", type_="*net/http.ServeMux")]
    typed = _run(_scene(tmp_path / "t", files, [_call("main.go", 6, "net/http", None, "ListenAndServe", args)]))
    none_at(typed, "main.go", 4)


# F6
@pytest.mark.parametrize("name,text", [
    ("Dockerfile", "# ENV GIN_MODE=release\n"),
    ("Makefile", "run:\n\t# GIN_MODE=release ./app\n"),
    ("deploy/app.yaml", "env:\n  # - name: GIN_MODE\n  #   value: release\n"),
    ("app.env", "  # GIN_MODE=release\n"),
])
def test_cfg001_a_commented_gin_mode_release_does_not_hide_the_finding(tmp_path, name, text):
    none_hidden = _run(in_tmp(tmp_path, {name: text}))
    one(none_hidden, "g1/cmd/b/main.go", 5, "GO-CFG-001", "REVIEW", "low")


def test_cfg001_a_real_gin_mode_line_after_a_comment_still_hides_it(tmp_path):
    m = in_tmp(tmp_path, {"Dockerfile": "# note\nENV GIN_MODE=release\n"})
    none_at(_run(m), "g1/cmd/b/main.go", 5)


# F7: a started server with no http.Server composite in its file gives no timeout facts, so it is REVIEW.
@pytest.mark.parametrize("degraded", [False, True])
@pytest.mark.parametrize("decl", ["var srv http.Server", "srv := new(http.Server)"])
@pytest.mark.parametrize("name", ["ListenAndServe", "ListenAndServeTLS", "Serve", "ServeTLS"])
def test_res001_a_server_started_without_a_visible_literal_is_review(tmp_path, decl, name, degraded):
    files = {"main.go": _HTTP + f"func f() {{\n\t{decl}\n\tsrv.{name}()\n}}\n"}
    call = _call("main.go", 7, "net/http", "Server", name, resolution="name" if degraded else "type")
    fs = _run(_scene(tmp_path, files, [call], degraded="no helper" if degraded else None))
    one(fs, "main.go", 7, "GO-RES-001", "REVIEW", "medium")


def test_res001_a_started_server_whose_literal_has_a_read_header_timeout_is_not_reported(tmp_path):
    files = {"main.go": _HTTP + "func f() {\n\tsrv := &http.Server{ReadHeaderTimeout: 5 * time.Second}\n\tsrv.ListenAndServe()\n}\n"}
    call = _call("main.go", 7, "net/http", "Server", "ListenAndServe")
    comp = _comp("main.go", 6, "net/http", "Server", {"ReadHeaderTimeout": _SECURE}, var="srv")
    fs = _run(_scene(tmp_path, files, [call], [comp]))
    none_at(fs, "main.go", 6)
    none_at(fs, "main.go", 7)


# fix round 2 (R1..R3)
# R1: a `//` inside a string literal is not a comment, so a use after a URL string is still seen.
def test_res003_default_client_after_a_url_string_on_the_same_line_is_reported(tmp_path):
    files = {"main.go": _HTTP + "func f() {\n\tdoGet(\"https://x\", http.DefaultClient)\n}\n"}
    one(_run(_scene(tmp_path, files)), "main.go", 6, "GO-RES-003", "REVIEW", "low")


# R2: grpc.WithPerRPCCredentials is a per-RPC credential, not transport security, so it does not hide an opts spread.
def test_cfg006_a_per_rpc_credential_next_to_an_opts_spread_is_review(tmp_path):
    per_rpc = _v("grpc.WithPerRPCCredentials(t)", names=["grpc", "WithPerRPCCredentials", "t"])
    args = [_v('"10.0.0.5:50051"', "10.0.0.5:50051"), per_rpc, _v("opts...", names=["opts"])]
    fs = _run(_scene(tmp_path, {"main.go": "package main\n" * 7}, [_call("main.go", 6, _GRPC, None, "Dial", args)]))
    one(fs, "main.go", 6, "GO-CFG-006", "REVIEW", "medium")


# R3: a started server is matched to the composite it is called on, by receiver name, not by file.
def test_res001_a_zero_value_server_next_to_a_safe_literal_in_one_file_is_review(tmp_path):
    src = _HTTP + ("func f() {\n\tsrv := &http.Server{ReadHeaderTimeout: 5 * time.Second}\n\tsrv.ListenAndServe()\n"
                   "\tvar s2 http.Server\n\ts2.ListenAndServe()\n}\n")
    calls = [_call("main.go", 7, "net/http", "Server", "ListenAndServe"),
             _call("main.go", 9, "net/http", "Server", "ListenAndServe")]
    comps = [_comp("main.go", 6, "net/http", "Server", {"ReadHeaderTimeout": _SECURE}, var="srv")]
    fs = _run(_scene(tmp_path, {"main.go": src}, calls, comps))
    one(fs, "main.go", 9, "GO-RES-001", "REVIEW", "medium")
    none_at(fs, "main.go", 6)
    none_at(fs, "main.go", 7)


# -- noise fix B1..B3 (server and client timeouts, parameter servers) -------------------------------------------------
def _fn(file, name, start, end, body, receiver=None):
    return {"id": f"main.{name}", "name": name, "receiver": receiver, "file": file, "start_line": start,
            "end_line": end, "body": body}


def _fcomp(file, line, fields, var, origin, function):
    c = _comp(file, line, "net/http", "Server", fields, var=var, origin=origin)
    c["function"] = function
    return c


_PARAM_SRC = _HTTP + ("func harden(srv *http.Server) {\n\tsrv.TLSConfig = cfg\n}\n\n"
                      "func newServer() *http.Server {\n\treturn &http.Server{%s}\n}\n%s")
_PARAM_FUNCS = [_fn("main.go", "harden", 5, 7, "func harden(srv *http.Server) {\n\tsrv.TLSConfig = cfg\n}"),
                _fn("main.go", "newServer", 9, 11, "func newServer() *http.Server {\n\treturn &http.Server{}\n}")]
_TLS_FIELD = {"TLSConfig": _v("cfg")}


def _param_scene(tmp_path, literal_fields=None, literal_src="ReadHeaderTimeout: 5 * time.Second", caller=""):
    comps = [_fcomp("main.go", 6, _TLS_FIELD, "srv", "assign", "main.harden")]
    if literal_fields is not None:
        comps.append(_fcomp("main.go", 10, literal_fields, None, "literal", "main.newServer"))
    return _scene(tmp_path, {"main.go": _PARAM_SRC % (literal_src, caller)}, [], comps, funcs=_PARAM_FUNCS)


def test_b1_a_tls_config_assigned_on_a_server_parameter_built_by_a_safe_constructor_is_not_reported(tmp_path):
    fs = _run(_param_scene(tmp_path, {"ReadHeaderTimeout": _SECURE}, caller="\nfunc a() {\n\tharden(newServer())\n}\n"))
    one(fs, "main.go", 6, "GO-RES-001", "REVIEW", "low")
    none_at(fs, "main.go", 10)


def test_b1_a_parameter_server_whose_construction_is_not_found_is_review_low(tmp_path):
    fs = _run(_param_scene(tmp_path))
    one(fs, "main.go", 6, "GO-RES-001", "REVIEW", "low")


def test_b1_a_method_receiver_server_assignment_is_not_a_construction_either(tmp_path):
    src = _HTTP + "type S struct{}\n\nfunc (s *S) harden(srv *http.Server) {\n\ts.srv.TLSConfig = cfg\n}\n"
    funcs = [_fn("main.go", "harden", 7, 9, "func (s *S) harden(srv *http.Server) {\n\ts.srv.TLSConfig = cfg\n}", "S")]
    comps = [_fcomp("main.go", 8, _TLS_FIELD, "s.srv", "assign", "main.harden")]
    one(_run(_scene(tmp_path, {"main.go": src}, [], comps, funcs=funcs)), "main.go", 8, "GO-RES-001", "REVIEW", "low")


def test_b1_a_local_zero_value_server_with_an_assignment_is_still_reported(tmp_path):
    src = _HTTP + "func f() {\n\tvar srv http.Server\n\tsrv.Addr = \":80\"\n}\n"
    funcs = [_fn("main.go", "f", 5, 8, "func f() {\n\tvar srv http.Server\n\tsrv.Addr = \":80\"\n}")]
    comps = [_fcomp("main.go", 7, {"Addr": _v('":80"', ":80")}, "srv", "assign", "main.f")]
    one(_run(_scene(tmp_path, {"main.go": src}, [], comps, funcs=funcs)), "main.go", 7, "GO-RES-001", None, "medium")


def test_b1_a_tls_start_is_never_a_plain_listener(tmp_path):
    files = {"main.go": _HTTP + "func f(){\n\tplain := &http.Server{Addr: \":80\"}\n\tplain.ListenAndServe()\n"
                                "\tsec := &http.Server{Addr: \":443\"}\n\tsec.ListenAndServeTLS(\"\", \"\")\n}\n"}
    calls = [_COOKIE, _call("main.go", 7, "net/http", "Server", "ListenAndServe"),
             _call("main.go", 9, "net/http", "Server", "ListenAndServeTLS")]
    comps = [_fcomp("main.go", 6, {"Addr": _v('":80"', ":80")}, "plain", "literal", "main.f"),
             _fcomp("main.go", 8, {"Addr": _v('":443"', ":443")}, "sec", "literal", "main.f")]
    fs = _run(_scene(tmp_path, files, calls, comps))
    one(fs, "main.go", 6, "GO-CFG-004", "REVIEW", "medium")
    none_at(fs, "main.go", 8, "GO-CFG-004")


def test_b1_a_parameter_server_assignment_is_not_a_plain_listener_when_built_elsewhere(tmp_path):
    src = _HTTP + ("func run(srv *http.Server) {\n\tsrv.TLSConfig = cfg\n\tsrv.ListenAndServe()\n}\n\n"
                   "func newServer() *http.Server {\n\treturn &http.Server{Addr: \"127.0.0.1:80\"}\n}\n\n"
                   "func a() {\n\trun(newServer())\n}\n")
    funcs = [_fn("main.go", "run", 5, 8, "func run(srv *http.Server) {\n}"), _fn("main.go", "newServer", 10, 12, "")]
    comps = [_fcomp("main.go", 6, _TLS_FIELD, "srv", "assign", "main.run"),
             _fcomp("main.go", 11, {"Addr": _v('"127.0.0.1:80"', "127.0.0.1:80")}, None, "literal", "main.newServer")]
    calls = [_COOKIE, _call("main.go", 7, "net/http", "Server", "ListenAndServe")]
    none_at(_run(_scene(tmp_path, {"main.go": src}, calls, comps, funcs=funcs)), "main.go", 6, "GO-CFG-004")


def test_b2_a_literal_without_timeouts_and_a_parameter_assignment_elsewhere_give_one_finding(tmp_path):
    fs = _run(_param_scene(tmp_path, {"Addr": _v('":80"', ":80")}, literal_src='Addr: ":80"',
                                 caller="\nfunc a() {\n\tharden(newServer())\n}\n"))
    assert [(f.file, f.line) for f in fs if f.check_id == "GO-RES-001"] == [("main.go", 10)]
    one(fs, "main.go", 10, "GO-RES-001", None, "medium")


@pytest.mark.parametrize("value,expect", [
    (_v("cfg.ReadTimeout", names=["cfg", "ReadTimeout"]), ("REVIEW", "low")),
    (_v("0", 0), (None, "medium")),
    (_v("30 * time.Second", names=["time", "Second"]), "none"),
])
def test_b3_a_server_read_timeout_from_configuration_is_review_low_zero_is_a_finding(tmp_path, value, expect):
    src = _HTTP + "func f() {\n\t_ = &http.Server{ReadTimeout: x}\n}\n"
    comps = [_fcomp("main.go", 6, {"ReadTimeout": value}, None, "literal", "main.f")]
    fs = _run(_scene(tmp_path, {"main.go": src}, [], comps))
    if expect == "none":
        none_at(fs, "main.go", 6, "GO-RES-001")
    else:
        one(fs, "main.go", 6, "GO-RES-001", *expect)


def _client(fields):
    c = _comp("main.go", 6, "net/http", "Client", fields)
    return c


@pytest.mark.parametrize("value,expect", [
    (_v("opts.Timeout", names=["opts", "Timeout"]), ("REVIEW", "low")),
    (_v("r.clientTimeout", names=["r", "clientTimeout"]), ("REVIEW", "low")),
    (_v("0", 0), (None, "low")),
    (_v("5 * time.Second", names=["time", "Second"]), "none"),
])
def test_b3_a_client_timeout_from_configuration_is_review_low_zero_is_a_finding(tmp_path, value, expect):
    src = _HTTP + "func f() {\n\t_ = &http.Client{Timeout: x}\n}\n"
    fs = _run(_scene(tmp_path, {"main.go": src}, [], [_client({"Timeout": value})]))
    if expect == "none":
        none_at(fs, "main.go", 6, "GO-RES-003")
    else:
        one(fs, "main.go", 6, "GO-RES-003", *expect)


def test_b3_a_client_call_next_to_a_client_with_a_configured_timeout_is_not_reported_again(tmp_path):
    src = _HTTP + "func f() {\n\t_ = &http.Client{Timeout: x}\n}\nfunc g(c *http.Client) {\n\tc.Do(nil)\n}\n"
    calls = [_call("main.go", 9, "net/http", "Client", "Do", [_v("nil")])]
    comps = [_client({"Timeout": _v("opts.Timeout", names=["opts", "Timeout"])})]
    fs = _run(_scene(tmp_path, {"main.go": src}, calls, comps))
    none_at(fs, "main.go", 9, "GO-RES-003")
    one(fs, "main.go", 6, "GO-RES-003", "REVIEW", "low")


# -- noise fix B round 2 (C1, C2): a parameter server is judged at its own construction ---------------------------------
_C1_SRC = _HTTP + ("func harden(srv *http.Server) {\n\tsrv.TLSConfig = cfg\n}\n\n"
                   "func a() {\n%s\n}\n")                  # the caller's body is line 10
_C1_FUNCS = [_fn("main.go", "harden", 5, 7, "func harden(srv *http.Server) {\n\tsrv.TLSConfig = cfg\n}"),
             _fn("main.go", "a", 9, 12, "func a() {\n}")]
_OTHER_LITERAL = _fcomp("other.go", 5, {"ReadHeaderTimeout": _SECURE}, None, "literal", "main.b")


def _c1_scene(tmp_path, body, comps=()):
    files = {"main.go": _C1_SRC % body, "other.go": _HTTP + "func b() {\n\t_ = &http.Server{ReadHeaderTimeout: 5 * time.Second}\n}\n"}
    all_comps = [_fcomp("main.go", 6, _TLS_FIELD, "srv", "assign", "main.harden"), _OTHER_LITERAL, *comps]
    return _run(_scene(tmp_path, files, [], all_comps, funcs=_C1_FUNCS))


@pytest.mark.parametrize("body", ["\ts := new(http.Server)\n\tharden(s)", "\tvar s http.Server\n\tharden(&s)"])
def test_c1_a_parameter_server_built_as_a_zero_value_is_reported_whatever_else_the_module_builds(tmp_path, body):
    one(_c1_scene(tmp_path, body), "main.go", 6, "GO-RES-001", None, "medium")


def test_c1_a_parameter_server_built_by_a_literal_with_a_timeout_in_the_caller_is_review_low(tmp_path):
    comp = _fcomp("main.go", 10, {"ReadHeaderTimeout": _SECURE}, "s", "literal", "main.a")
    fs = _c1_scene(tmp_path, "\ts := &http.Server{ReadHeaderTimeout: 5 * time.Second}\n\tharden(s)", [comp])
    one(fs, "main.go", 6, "GO-RES-001", "REVIEW", "low")
    none_at(fs, "main.go", 10, "GO-RES-001")


def test_c1_a_parameter_server_built_by_a_literal_without_timeouts_is_reported_once_at_the_literal(tmp_path):
    comp = _fcomp("main.go", 10, {"Addr": _v('":80"', ":80")}, "s", "literal", "main.a")
    fs = _c1_scene(tmp_path, "\ts := &http.Server{Addr: \":80\"}\n\tharden(s)", [comp])
    assert [(f.file, f.line) for f in fs if f.check_id == "GO-RES-001"] == [("main.go", 10)]


@pytest.mark.parametrize("body", ["\tharden(x.srv)", "\tprintln()"])
def test_c1_a_parameter_server_whose_construction_is_not_found_is_review_low_even_with_a_literal_elsewhere(tmp_path, body):
    one(_c1_scene(tmp_path, body), "main.go", 6, "GO-RES-001", "REVIEW", "low")


def test_c1_one_unsafe_caller_among_safe_ones_is_reported(tmp_path):
    comp = _fcomp("main.go", 10, {"ReadHeaderTimeout": _SECURE}, "s", "literal", "main.a")
    body = "\ts := &http.Server{ReadHeaderTimeout: 5 * time.Second}\n\tharden(s)\n\tz := new(http.Server)\n\tharden(z)"
    one(_c1_scene(tmp_path, body, [comp]), "main.go", 6, "GO-RES-001", None, "medium")


# C2: a plain listener started on a parameter is the server the caller passes in
_C2_SRC = _HTTP + ("func serve(s *http.Server) error {\n\treturn s.ListenAndServe()\n}\n\n"
                   "func main() {\n%s\n}\n")                   # main's body is line 11
_C2_FUNCS = [_fn("main.go", "serve", 5, 7, "func serve(s *http.Server) error {"), _fn("main.go", "main", 9, 12, "func main() {")]


def _c2_scene(tmp_path, body, comps):
    calls = [_COOKIE, _call("main.go", 6, "net/http", "Server", "ListenAndServe")]
    calls[1]["function"] = "main.serve"
    return _run(_scene(tmp_path, {"main.go": _C2_SRC % body}, calls, comps, funcs=_C2_FUNCS))


def test_c2_a_plain_listener_started_through_a_parameter_is_reported_at_the_passed_server(tmp_path):
    comps = [_fcomp("main.go", 10, {"Addr": _v('":80"', ":80")}, "httpServer", "literal", "main.main")]
    fs = _c2_scene(tmp_path, "\thttpServer := &http.Server{Addr: \":80\"}\n\tserve(httpServer)", comps)
    one(fs, "main.go", 10, "GO-CFG-004", "REVIEW", "medium")


def test_c2_a_literal_that_is_not_the_one_passed_in_is_not_a_plain_listener(tmp_path):
    comps = [_fcomp("main.go", 10, {"Addr": _v('":80"', ":80")}, "plain", "literal", "main.main"),
             _fcomp("main.go", 11, {"Addr": _v('":443"', ":443")}, "sec", "literal", "main.main")]
    body = "\tplain := &http.Server{Addr: \":80\"}\n\tsec := &http.Server{Addr: \":443\"}\n\tserve(sec)"
    fs = _c2_scene(tmp_path, body, comps)
    one(fs, "main.go", 10, "GO-CFG-004", "REVIEW", "low")
    one(fs, "main.go", 11, "GO-CFG-004", "REVIEW", "medium")


def test_c2_a_parameter_that_cannot_be_mapped_leaves_the_literal_reported(tmp_path):
    comps = [_fcomp("main.go", 10, {"Addr": _v('":80"', ":80")}, "httpServer", "literal", "main.main")]
    fs = _c2_scene(tmp_path, "\thttpServer := &http.Server{Addr: \":80\"}\n\tserve(x.srv)", comps)
    one(fs, "main.go", 10, "GO-CFG-004", "REVIEW", "medium")


# -- revert pass: a filter may lower a finding to REVIEW low, never make a shape silent ----------------------------------
def _c1_nested(tmp_path, body, comps):
    funcs = [_C1_FUNCS[0], _fn("main.go", "a", 9, 30, "func a() {\n}")]
    files = {"main.go": _C1_SRC % body}
    return _run(_scene(tmp_path, files, [], [_fcomp("main.go", 6, _TLS_FIELD, "srv", "assign", "main.harden"), *comps],
                       funcs=funcs))


def test_rv_c_a_zero_value_server_in_a_nested_block_after_a_literal_with_timeouts_is_reported(tmp_path):
    comp = _fcomp("main.go", 10, {"ReadHeaderTimeout": _SECURE}, "s", "literal", "main.a")
    body = ("\ts := &http.Server{ReadHeaderTimeout: 5 * time.Second}\n\t_ = s\n\tif cond {\n"
            "\t\ts := new(http.Server)\n\t\tharden(s)\n\t}")
    one(_c1_nested(tmp_path, body, [comp]), "main.go", 6, "GO-RES-001", None, "medium")


def test_rv_c_a_server_reassigned_to_a_zero_value_after_a_literal_is_reported(tmp_path):
    comp = _fcomp("main.go", 10, {"ReadHeaderTimeout": _SECURE}, "s", "literal", "main.a")
    body = "\ts := &http.Server{ReadHeaderTimeout: 5 * time.Second}\n\ts = new(http.Server)\n\tharden(s)"
    one(_c1_nested(tmp_path, body, [comp]), "main.go", 6, "GO-RES-001", None, "medium")


def test_rv_i_a_zero_value_server_after_a_literal_without_timeouts_is_reported_too(tmp_path):
    comp = _fcomp("main.go", 10, {"Addr": _v('":80"', ":80")}, "s", "literal", "main.a")
    body = ("\ts := &http.Server{Addr: \":80\"}\n\t_ = s\n\tif cond {\n"
            "\t\ts := new(http.Server)\n\t\tharden(s)\n\t}")
    fs = _c1_nested(tmp_path, body, [comp])
    one(fs, "main.go", 10, "GO-RES-001", None, "medium")
    one(fs, "main.go", 6, "GO-RES-001", None, "medium")


def test_rv_c_b_plain_listener_started_through_a_parameter_in_a_closure_is_reported_at_the_literal(tmp_path):
    src = _HTTP + ("func serve(s *http.Server) {\n\tgo func() { _ = s.ListenAndServe() }()\n}\n\n"
                   "func main() {\n\thttpServer := &http.Server{Addr: \":80\"}\n\tserve(httpServer)\n}\n")
    calls = [_COOKIE, _call("main.go", 6, "net/http", "Server", "ListenAndServe")]
    calls[1].update(function="main.serve", closure_line=6)
    comps = [_fcomp("main.go", 10, {"Addr": _v('":80"', ":80")}, "httpServer", "literal", "main.main")]
    funcs = [_fn("main.go", "serve", 5, 7, "func serve(s *http.Server) {"), _fn("main.go", "main", 9, 12, "func main() {")]
    one(_run(_scene(tmp_path, {"main.go": src}, calls, comps, funcs=funcs)), "main.go", 10, "GO-CFG-004", "REVIEW", "medium")


def test_rv_c_c_plain_listener_started_through_an_alias_of_the_literal_is_reported(tmp_path):
    src = _HTTP + "func main() {\n\tsrv := &http.Server{Addr: \":80\"}\n\ts2 := srv\n\ts2.ListenAndServe()\n}\n"
    calls = [_COOKIE, _call("main.go", 8, "net/http", "Server", "ListenAndServe")]
    calls[1]["function"] = "main.main"
    comps = [_fcomp("main.go", 6, {"Addr": _v('":80"', ":80")}, "srv", "literal", "main.main")]
    funcs = [_fn("main.go", "main", 5, 9, "func main() {")]
    one(_run(_scene(tmp_path, {"main.go": src}, calls, comps, funcs=funcs)), "main.go", 6, "GO-CFG-004", "REVIEW", "medium")


# rv2: the two unproven shapes of noiseC-B3-check.md, lowered to REVIEW low instead of silent
def test_rv2_a_safe_caller_whose_server_is_reassigned_to_a_zero_alias_is_review_low_at_the_field_assignment(tmp_path):
    comp = _fcomp("main.go", 10, {"ReadHeaderTimeout": _SECURE}, "s", "literal", "main.a")
    body = "\ts := &http.Server{ReadHeaderTimeout: 5 * time.Second}\n\tz := new(http.Server)\n\ts = z\n\tharden(s)"
    fs = _c1_nested(tmp_path, body, [comp])
    one(fs, "main.go", 6, "GO-RES-001", "REVIEW", "low")
    none_at(fs, "main.go", 10, "GO-RES-001")


def test_rv2_b_plain_start_on_another_literal_name_leaves_this_literal_review_low(tmp_path):
    src = _HTTP + ("func main() {\n\tsrv := &http.Server{Addr: \":80\"}\n\tother := &http.Server{Addr: \":8080\"}\n"
                   "\tother = srv\n\tother.ListenAndServe()\n}\n")
    calls = [_COOKIE, _call("main.go", 9, "net/http", "Server", "ListenAndServe")]
    calls[1]["function"] = "main.main"
    comps = [_fcomp("main.go", 6, {"Addr": _v('":80"', ":80")}, "srv", "literal", "main.main"),
             _fcomp("main.go", 7, {"Addr": _v('":8080"', ":8080")}, "other", "literal", "main.main")]
    fs = _run(_scene(tmp_path, {"main.go": src}, calls, comps, funcs=[_fn("main.go", "main", 5, 10, "func main() {")]))
    one(fs, "main.go", 6, "GO-CFG-004", "REVIEW", "low")
    one(fs, "main.go", 7, "GO-CFG-004", "REVIEW", "medium")


def test_rv2_b_a_literal_started_only_by_tls_on_another_name_is_review_low(tmp_path):
    src = _HTTP + ("func main() {\n\tsec := &http.Server{Addr: \":443\"}\n\tplain := &http.Server{Addr: \":80\"}\n"
                   "\tx := sec\n\tx.ListenAndServeTLS(\"\", \"\")\n\tplain.ListenAndServe()\n}\n")
    calls = [_COOKIE, _call("main.go", 9, "net/http", "Server", "ListenAndServeTLS"),
             _call("main.go", 10, "net/http", "Server", "ListenAndServe")]
    for c in calls[1:]:
        c["function"] = "main.main"
    comps = [_fcomp("main.go", 6, {"Addr": _v('":443"', ":443")}, "sec", "literal", "main.main"),
             _fcomp("main.go", 7, {"Addr": _v('":80"', ":80")}, "plain", "literal", "main.main")]
    fs = _run(_scene(tmp_path, {"main.go": src}, calls, comps, funcs=[_fn("main.go", "main", 5, 11, "func main() {")]))
    one(fs, "main.go", 6, "GO-CFG-004", "REVIEW", "low")
    one(fs, "main.go", 7, "GO-CFG-004", "REVIEW", "medium")


# -- GO-CFG-002 CORS headers written by hand ----------------------------------------------------------------------
HAND_PRELUDE = '''package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
	"github.com/labstack/echo/v4"
)

var _ = gin.New
var _ = fiber.New
var _ = echo.New
'''


def _hand(tmp_path, body, typed=True, degraded=None, extra_files=None):
    """GO-CFG-002 findings of a Go file read by the front end (calls type-resolved when ``typed``, as the helper gives)."""
    (tmp_path / "go.mod").write_text("module example.test/cors\n\ngo 1.26\n", encoding="utf-8")
    (tmp_path / "main.go").write_text(HAND_PRELUDE + "\n" + body.strip("\n") + "\n", encoding="utf-8")
    for name, text in (extra_files or {}).items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    go_model.clear_cache()
    facts = load_facts(frontend_ts.extract_facts(tmp_path))
    if typed:
        facts.calls = [replace(c, resolution="type") for c in facts.calls]
    got = [f for f in rules_config.check_project(GoModel(root=tmp_path, facts=facts, degraded=degraded))
           if f.check_id == "GO-CFG-002"]
    go_model.clear_cache()
    return got


def _line_of(tmp_path, needle):
    for i, ln in enumerate((tmp_path / "main.go").read_text(encoding="utf-8").splitlines(), 1):
        if needle in ln:
            return i
    raise AssertionError(needle)


def _one(got, tmp_path, needle, conf, sev):
    line = _line_of(tmp_path, needle)
    mine = [f for f in got if f.line == line]
    assert len(mine) == 1, [(f.line, f.severity, f.confidence) for f in got]
    assert (mine[0].confidence, mine[0].severity) == (conf, sev), mine[0].description
    return mine[0]


@pytest.fixture(autouse=True)
def _clean_model_cache():
    go_model.clear_cache()
    yield
    go_model.clear_cache()


@pytest.mark.parametrize("write", [
    'w.Header().Set("Access-Control-Allow-Origin", "*")',
    'w.Header().Add("Access-Control-Allow-Origin", "*")',
    'w.Header().Set("access-control-allow-origin", "*")',
    'w.Header().Set(http.CanonicalHeaderKey("access-control-allow-origin"), "*")',
])
def test_cfg002_hand_net_http_wildcard_is_low(tmp_path, write):
    got = _hand(tmp_path, f"func h(w http.ResponseWriter, r *http.Request) {{\n\t{write}\n}}")
    f = _one(got, tmp_path, "access-control-allow-origin", None, "low") if "access-control-allow-origin" in write else \
        _one(got, tmp_path, "Access-Control-Allow-Origin", None, "low")
    assert f.title == "CORS allows any origin"


@pytest.mark.parametrize("fn", [
    'func h(c *gin.Context) {\n\tc.Header("Access-Control-Allow-Origin", "*")\n}',
    'func h(c *fiber.Ctx) error {\n\tc.Set("Access-Control-Allow-Origin", "*")\n\treturn nil\n}',
    'func h(c echo.Context) error {\n\tc.Response().Header().Set("Access-Control-Allow-Origin", "*")\n\treturn nil\n}',
    'func h(c *gin.Context) {\n\tc.Writer.Header().Set("Access-Control-Allow-Origin", "*")\n}',
])
def test_cfg002_hand_every_framework_form_with_a_star_is_low(tmp_path, fn):
    got = _hand(tmp_path, fn)
    _one(got, tmp_path, "Access-Control-Allow-Origin", None, "low")


def test_cfg002_hand_a_header_map_write_is_read_from_the_source_and_is_review(tmp_path):
    got = _hand(tmp_path, 'func h(w http.ResponseWriter, r *http.Request) {\n\tw.Header()["Access-Control-Allow-Origin"] = []string{"*"}\n}')
    _one(got, tmp_path, "Access-Control-Allow-Origin", "REVIEW", "low")


def test_cfg002_hand_the_front_end_run_is_review(tmp_path):
    got = _hand(tmp_path, 'func h(w http.ResponseWriter, r *http.Request) {\n\tw.Header().Set("Access-Control-Allow-Origin", "*")\n}',
                typed=False, degraded="front end")
    _one(got, tmp_path, "Access-Control-Allow-Origin", "REVIEW", "low")


REFLECT = '''func h(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	w.Header().Set("Access-Control-Allow-Origin", origin)
%s}'''


def test_cfg002_hand_a_reflected_origin_with_credentials_is_high(tmp_path):
    got = _hand(tmp_path, REFLECT % '\tw.Header().Set("Access-Control-Allow-Credentials", "true")\n')
    f = _one(got, tmp_path, '"Access-Control-Allow-Origin"', None, "high")
    assert "credentials" in f.title


def test_cfg002_hand_a_reflected_origin_without_credentials_is_low(tmp_path):
    got = _hand(tmp_path, REFLECT % '')
    _one(got, tmp_path, '"Access-Control-Allow-Origin"', None, "low")


def test_cfg002_hand_a_reflected_origin_with_credentials_in_another_function_is_low(tmp_path):
    got = _hand(tmp_path, REFLECT % '' + '\n\nfunc other(w http.ResponseWriter) {\n\tw.Header().Set("Access-Control-Allow-Credentials", "true")\n}')
    _one(got, tmp_path, '"Access-Control-Allow-Origin", origin', None, "low")


def test_cfg002_hand_an_inline_origin_and_credentials_in_gin_is_high(tmp_path):
    got = _hand(tmp_path, 'func h(c *gin.Context) {\n\tc.Header("Access-Control-Allow-Origin", c.GetHeader("Origin"))\n'
                          '\tc.Header("Access-Control-Allow-Credentials", "true")\n}')
    _one(got, tmp_path, '"Access-Control-Allow-Origin"', None, "high")


def test_cfg002_hand_a_vary_header_is_not_an_origin_check(tmp_path):
    got = _hand(tmp_path, REFLECT % '\tw.Header().Add("Vary", "Origin")\n')
    _one(got, tmp_path, '"Access-Control-Allow-Origin"', None, "low")


@pytest.mark.parametrize("check", [
    '\tif !allowed[origin] {\n\t\treturn\n\t}\n',
    '\tif origin != "https://app.example.test" {\n\t\treturn\n\t}\n',
    '\tif !isAllowed(origin) {\n\t\treturn\n\t}\n',
    '\tswitch origin {\n\tcase "https://app.example.test":\n\t}\n',
])
def test_cfg002_hand_a_reflected_origin_after_a_check_is_review(tmp_path, check):
    body = ('func h(w http.ResponseWriter, r *http.Request) {\n\torigin := r.Header.Get("Origin")\n' + check +
            '\tw.Header().Set("Access-Control-Allow-Origin", origin)\n\tw.Header().Set("Access-Control-Allow-Credentials", "true")\n}')
    got = _hand(tmp_path, body)
    _one(got, tmp_path, '"Access-Control-Allow-Origin"', "REVIEW", "high")


def test_cfg002_hand_a_fixed_origin_gives_nothing(tmp_path):
    got = _hand(tmp_path, 'func h(w http.ResponseWriter, r *http.Request) {\n\tw.Header().Set("Access-Control-Allow-Origin", "https://app.example.test")\n'
                          '\tw.Header().Set("Access-Control-Allow-Credentials", "true")\n}')
    assert got == []


def test_cfg002_hand_a_value_that_cannot_be_read_is_low_review(tmp_path):
    got = _hand(tmp_path, 'func h(w http.ResponseWriter, r *http.Request) {\n\tw.Header().Set("Access-Control-Allow-Origin", cfg.Origin)\n}')
    _one(got, tmp_path, "Access-Control-Allow-Origin", "REVIEW", "low")


def test_cfg002_hand_other_headers_give_nothing(tmp_path):
    got = _hand(tmp_path, 'func h(w http.ResponseWriter, r *http.Request) {\n\tw.Header().Set("Access-Control-Allow-Methods", "*")\n'
                          '\tw.Header().Set("X-Origin", "*")\n}')
    assert got == []


def test_cfg002_hand_a_closure_is_judged_on_its_own_text(tmp_path):
    body = '''func routes(r *gin.Engine) {
	r.GET("/a", func(c *gin.Context) {
		c.Header("Access-Control-Allow-Credentials", "true")
	})
	r.GET("/b", func(c *gin.Context) {
		c.Header("Access-Control-Allow-Origin", c.GetHeader("Origin"))
	})
}'''
    got = _hand(tmp_path, body)
    _one(got, tmp_path, '"Access-Control-Allow-Origin"', None, "low")


def test_cfg002_hand_one_finding_per_line_when_two_receivers_match_the_same_call(tmp_path):
    body = '''func h(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
}'''
    got = _hand(tmp_path, body)
    assert len(got) == 1


@pytest.mark.needs_go
def test_cfg002_hand_the_helper_and_the_front_end_find_the_same_lines(go_helper, tmp_path):
    src = '''package main

import "net/http"

func star(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
}

func reflect(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Credentials", "true")
}

func checked(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin != "https://a.example.test" {
		return
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
}

func fixed(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "https://a.example.test")
}

func mapWrite(w http.ResponseWriter, r *http.Request) {
	w.Header()["Access-Control-Allow-Origin"] = []string{"*"}
}
'''
    (tmp_path / "go.mod").write_text("module example.test/cors\n\ngo 1.26\n", encoding="utf-8")
    (tmp_path / "main.go").write_text(src, encoding="utf-8")
    go_model.clear_cache()
    m = go_model.prepare(tmp_path, True)
    go_model.clear_cache()
    assert m.facts.producer == "go-ir" and m.degraded is None
    h = sorted((f.line, f.severity, f.confidence) for f in rules_config.check_project(m) if f.check_id == "GO-CFG-002")
    assert h == [(6, "low", None), (11, "high", None), (20, "low", "REVIEW"), (28, "low", "REVIEW")]
    go_model.clear_cache()
    fe = load_facts(frontend_ts.extract_facts(tmp_path))
    f = sorted((x.line, x.severity) for x in rules_config.check_project(GoModel(root=tmp_path, facts=fe, degraded="front end"))
               if x.check_id == "GO-CFG-002")
    assert f == [(l, s) for l, s, _ in h]


CRED_TRUE = '\tw.Header().Set("Access-Control-Allow-Credentials", "true")\n'


@pytest.mark.parametrize("body", [
    # a lookup in an allow list is not the bare Origin
    'func h(w http.ResponseWriter, r *http.Request) {\n\tw.Header().Set("Access-Control-Allow-Origin", allowed[r.Header.Get("Origin")])\n' + CRED_TRUE + '}',
    'func h(w http.ResponseWriter, r *http.Request) {\n\to := r.Header.Get("Origin")\n\tw.Header().Set("Access-Control-Allow-Origin", allowed[o])\n' + CRED_TRUE + '}',
    # a helper handed the request or the context
    'func h(w http.ResponseWriter, r *http.Request) {\n\to := r.Header.Get("Origin")\n\tif !originOK(r) {\n\t\treturn\n\t}\n\tw.Header().Set("Access-Control-Allow-Origin", o)\n' + CRED_TRUE + '}',
    # the check on the same line as the write
    'func h(w http.ResponseWriter, r *http.Request) {\n\to := r.Header.Get("Origin")\n\tif allowed[o] { w.Header().Set("Access-Control-Allow-Origin", o) }\n' + CRED_TRUE + '}',
])
def test_cfg002_hand_a_lookup_or_a_check_that_does_not_name_the_origin_is_review(tmp_path, body):
    got = _hand(tmp_path, body)
    assert [(f.severity, f.confidence) for f in got] == [("high", "REVIEW")]


def test_cfg002_hand_the_text_of_a_comment_is_not_code(tmp_path):
    body = 'func h(w http.ResponseWriter, r *http.Request) {\n\to := r.Header.Get("Origin")\n\tw.Header().Set("Access-Control-Allow-Origin", o)\n\t/*\n' + CRED_TRUE + '\t*/\n}'
    got = _hand(tmp_path, body)
    assert [(f.severity, f.confidence) for f in got] == [("low", None)]


@pytest.mark.parametrize("body", [
    'func h(w http.ResponseWriter) {\n\t/*\n\tw.Header()["Access-Control-Allow-Origin"] = []string{"*"}\n\t*/\n}',
    'var doc = `\nw.Header()["Access-Control-Allow-Origin"] = []string{"*"}\n`',
])
def test_cfg002_hand_a_map_write_in_a_comment_or_a_raw_string_is_not_read(tmp_path, body):
    assert _hand(tmp_path, body) == []


def test_cfg002_hand_a_line_separator_in_a_comment_does_not_move_the_lines(tmp_path):
    body = '// note \u2028 here\nfunc h(w http.ResponseWriter, r *http.Request) {\n\to := r.Header.Get("Origin")\n\tw.Header().Set("Access-Control-Allow-Origin", o)\n' + CRED_TRUE + '}'
    got = _hand(tmp_path, body)
    assert [(f.severity, f.confidence) for f in got] == [("high", None)]


@pytest.mark.parametrize("quoted", ['"`"', "'`'", '"\\"`"'])
def test_cfg002_hand_a_backtick_in_a_quoted_string_does_not_hide_code(tmp_path, quoted):
    body = ('func h(w http.ResponseWriter) {\n\tq := ' + quoted
            + '\n\tw.Header()["Access-Control-Allow-Origin"] = []string{"*"}\n\tuse(q, ' + quoted + ')\n}')
    assert [(f.severity, f.confidence) for f in _hand(tmp_path, body)] == [("low", "REVIEW")]


# -- GO-CFG-002 constructors that need no config -----------------------------------------------------------------------
_RS, _CHI = "github.com/rs/cors", "github.com/go-chi/cors"
_ECHO4, _ECHO5 = "github.com/labstack/echo/v4/middleware", "github.com/labstack/echo/v5/middleware"
_FIBER = "github.com/gofiber/fiber/v2/middleware/cors"
_STAR, _SITE, _VAR = _v('"*"', const="*"), _v('"https://a.example"', const="https://a.example"), _v("origins")


@pytest.mark.parametrize("pkg, name, args, conf", [
    (_RS, "Default", [], None), (_RS, "AllowAll", [], None), (_CHI, "AllowAll", [], None), (_ECHO4, "CORS", [], None),
    (_FIBER, "New", [], None), ("github.com/gofiber/fiber/v3/middleware/cors", "New", [], None),
    (_FIBER, "New", [_v("// defaults")], None), (_FIBER, "New", [_v("/* defaults */")], None),
    (_FIBER, "New", [_v("cors.ConfigDefault")], None),
    (_ECHO5, "CORS", [_STAR], None), (_ECHO5, "CORS", [_SITE, _STAR], None), (_ECHO5, "CORS", [_VAR], "REVIEW")])
def test_cfg002_a_constructor_that_allows_every_origin_by_default_is_low(tmp_path, pkg, name, args, conf):
    m = _scene(tmp_path, {"a.go": _HTTP}, [_call("a.go", 5, pkg, None, name, args)])
    one(_run(m), "a.go", 5, "GO-CFG-002", conf, "low")


@pytest.mark.parametrize("pkg, name, args", [
    (_ECHO5, "CORS", [_SITE]), (_ECHO5, "CORS", [_SITE, _v("// prod")]), (_ECHO5, "CORS", []),                     # v5 refuses an empty list at startup
    (_FIBER, "New", [_v("cors.Config{AllowOrigins: x}", kind="composite")]), (_FIBER, "New", [_v("cfg")])])
def test_cfg002_a_constructor_that_gets_its_origins_is_judged_by_them(tmp_path, pkg, name, args):
    none_at(_run(_scene(tmp_path, {"a.go": _HTTP}, [_call("a.go", 5, pkg, None, name, args)])), "a.go", 5)


def test_cfg002_a_default_constructor_matched_by_name_only_is_review(tmp_path):
    m = _scene(tmp_path, {"a.go": _HTTP}, [_call("a.go", 5, _RS, None, "Default", resolution="name")])
    one(_run(m), "a.go", 5, "GO-CFG-002", "REVIEW", "low")
