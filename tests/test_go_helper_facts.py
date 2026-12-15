"""go-ir `facts`: hermetic package loading, functions and unresolved modules."""
import json
import shutil
from pathlib import Path

import jsonschema
import pytest

from languages.go import helper
from languages.go.frontend_ts import extract_facts

pytestmark = pytest.mark.needs_go

SCHEMA = json.loads(
    (Path(__file__).resolve().parent.parent / "languages" / "go" / "data" / "facts.schema.json")
    .read_text(encoding="utf-8")
)


def _outcome(go_helper, degraded_dirs=None):
    return helper.PreflightOutcome(binary=Path(go_helper), go=shutil.which("go"),
                                   degraded_dirs=degraded_dirs or [], reason=None)


def _facts(go_helper, target, degraded_dirs=None):
    return helper.run_facts(_outcome(go_helper, degraded_dirs), target)


def test_facts_doc_validates_and_lists_functions(go_helper, apps):
    doc = _facts(go_helper, apps / "gin")
    jsonschema.validate(doc, SCHEMA)
    assert doc["producer"] == "go-ir" and any(f["name"] == "getOrder" for f in doc["functions"])


def test_unresolved_modules_reported(go_helper, apps):
    assert _facts(go_helper, apps / "nodeps")["unresolved_modules"] == ["github.com/gin-gonic/gin"]


def test_broken_file_is_a_diagnostic_not_a_crash(go_helper, apps):
    doc = _facts(go_helper, apps / "broken")
    jsonschema.validate(doc, SCHEMA)
    assert any("bad.go" in d for d in doc["diagnostics"])
    assert any(f["name"] == "main" for f in doc["functions"])


def test_helper_never_touches_network(go_helper, apps, tmp_path, monkeypatch):
    # An empty module cache and no proxy: nothing can be fetched, and nodeps
    # must still complete with the import reported as unresolved.
    modcache = tmp_path / "modcache"
    modcache.mkdir()
    real = helper.hermetic_env

    def fake_env(base, gocache, host, use_workspace, vendored):
        env = real(base, gocache, host, use_workspace, vendored)
        env["GOMODCACHE"] = str(modcache)
        return env

    monkeypatch.setattr(helper, "hermetic_env", fake_env)
    doc = _facts(go_helper, apps / "nodeps")
    assert doc["unresolved_modules"] == ["github.com/gin-gonic/gin"]
    assert list(modcache.iterdir()) == []


def test_function_file_paths_are_relative_with_forward_slashes(go_helper, apps):
    doc = _facts(go_helper, apps / "grpcsvc")
    files = {f["file"] for f in doc["functions"]}
    assert "orders/orders.go" in files and "main.go" in files
    assert all(not Path(f).is_absolute() and "\\" not in f for f in files)


def test_skip_dirs_are_left_out(go_helper, apps):
    doc = _facts(go_helper, apps / "grpcsvc", degraded_dirs=["orders"])
    assert all(not f["file"].startswith("orders/") for f in doc["functions"])


def test_vendor_functions_are_not_listed(go_helper, apps):
    doc = _facts(go_helper, apps / "gin")
    assert all(not f["file"].startswith("vendor/") for f in doc["functions"])
    assert all("gin-gonic" not in f["id"] for f in doc["functions"])
    assert doc["unresolved_modules"] == []


def test_non_dotted_import_is_unresolved(go_helper, apps):
    assert _facts(go_helper, apps / "nodots")["unresolved_modules"] == ["corp/lib"]


def test_failed_load_is_noted_and_requires_are_unresolved(go_helper, apps):
    doc = _facts(go_helper, apps / "newergo")
    jsonschema.validate(doc, SCHEMA)
    assert doc["notes"] == ["load-failed ."]
    assert doc["unresolved_modules"] == ["github.com/acme/lib"]
    assert any(d.startswith("load failed: .: ") for d in doc["diagnostics"])


def test_workspace_load_failure_is_per_module(go_helper, apps):
    doc = _facts(go_helper, apps / "wsfail")
    assert doc["notes"] == ["load-failed new"]
    assert any(f["name"] == "Fine" for f in doc["functions"])


def test_root_without_go_mod_is_noted(go_helper, apps, tmp_path):
    doc = _facts(go_helper, apps / "nogomod")
    assert doc["notes"] == ["load-failed ."]
    assert "load failed: .: no go.mod under root" in doc["diagnostics"]
    empty = _facts(go_helper, tmp_path)
    assert empty["notes"] == [] and empty["diagnostics"] == []


PARITY_APPS = ["nethttp", "gin", "echo", "chi", "gorillamux", "fiber"]


def _route_key(r):
    methods = tuple(r["methods"]) if r["methods"] is not None else None
    return (r["framework"], methods, r["path"], r["handler_name"], r["file"], r["line"])


def _main_routes(doc):
    main = next(f for f in doc["functions"] if f["name"] == "main")
    return {_route_key(r) for r in doc["routes"]
            if r["file"] == main["file"] and main["start_line"] <= r["line"] <= main["end_line"]}


@pytest.mark.parametrize("app", PARITY_APPS)
def test_helper_and_front_end_agree_on_routes_registered_in_main(go_helper, apps, app):
    helper_doc = _facts(go_helper, apps / app)
    jsonschema.validate(helper_doc, SCHEMA)
    front_doc = extract_facts(apps / app)
    assert _main_routes(helper_doc) == _main_routes(front_doc)
    # whatever else the front end sees, the helper sees too
    assert {_route_key(r) for r in front_doc["routes"]} <= {_route_key(r) for r in helper_doc["routes"]}


def test_helper_resolves_main_routes_of_the_apps_that_register_there(go_helper, apps):
    for app in ("nethttp", "echo", "chi", "gorillamux", "fiber"):
        assert _main_routes(_facts(go_helper, apps / app)), app


def test_helper_follows_setup_routes_where_the_front_end_cannot(go_helper, apps):
    helper_doc = _facts(go_helper, apps / "gin")
    front_doc = extract_facts(apps / "gin")

    def router_of(doc, path):
        route = next(r for r in doc["routes"] if r["path"] == path)
        return next(x for x in doc["routers"] if x["id"] == route["router"])

    assert router_of(front_doc, "/health")["complete"] is False
    helper_router = router_of(helper_doc, "/health")
    assert helper_router["complete"] is True and helper_router["parent"] is not None
    assert all(r["resolution"] == "type" for r in helper_doc["routes"])
    uses = helper_doc["middleware_uses"]
    seqs = {r["path"]: r["seq"] for r in helper_doc["routes"]}
    assert len(uses) == 1 and uses[0]["conditional"] is False
    assert seqs["/health"] < uses[0]["seq"] < seqs["/orders/:id"]


def test_helper_routes_of_unresolved_modules_are_name_resolved(go_helper, apps):
    doc = _facts(go_helper, apps / "nodeps")
    jsonschema.validate(doc, SCHEMA)
    assert [r["path"] for r in doc["routes"]] == ["/health"]
    assert all(x["resolution"] == "name" for x in doc["routers"] + doc["routes"])


def test_helper_grpc_paths_use_the_service_desc(go_helper, apps):
    doc = _facts(go_helper, apps / "grpcsvc")
    jsonschema.validate(doc, SCHEMA)
    assert [r["path"] for r in doc["routes"]] == ["/example.orders.Orders/GetOrder"]
    [w] = doc["root_wrappers"]
    assert w["conditional"] is False and [m["name"] for m in w["middleware"]] == ["authInterceptor"]


def _behaviours(doc):
    return {m["name"]: (m["behaviour"], m["reads_credentials"])
            for r in doc["routes"] for m in r["middleware"]}


def test_helper_and_front_end_agree_on_nethttp_middleware_behaviour(go_helper, apps):
    helper_doc = _facts(go_helper, apps / "nethttp")
    jsonschema.validate(helper_doc, SCHEMA)
    front_doc = extract_facts(apps / "nethttp")
    expected = {"denyingMW": ("denies", True), "passMW": ("never_denies", False),
                "failOpenMW": ("fail_open", True)}
    assert _behaviours(helper_doc) == expected
    assert _behaviours(front_doc) == expected
    # the same code gets the same handler verdict from both producers
    helper_auth = {r["path"]: r["handler_auth"] for r in helper_doc["routes"]}
    front_auth = {r["path"]: r["handler_auth"] for r in front_doc["routes"]}
    assert helper_auth == front_auth
    assert set(helper_auth.values()) == {"none"}


def test_helper_leaves_library_middleware_unanalysed(go_helper, apps):
    # a middleware is analysed exactly when its body is in the program (here the one
    # local Use); a library middleware keeps behaviour null for the catalog
    doc = _facts(go_helper, apps / "gin")
    refs = [u["middleware"] for u in doc["middleware_uses"]]
    assert refs and all((m["behaviour"] is None) == (m["function"] is None) for m in refs)
    assert [m["behaviour"] for m in refs] == ["denies"]


@pytest.mark.parametrize("app", ["nethttp_shapes", "gin_shapes", "fiber_shapes"])
def test_helper_and_front_end_agree_on_classification_shapes(go_helper, apps, app):
    expected = {k: tuple(v) for k, v in json.loads((apps / app / "expected.json").read_text()).items()}
    helper_doc = _facts(go_helper, apps / app)
    jsonschema.validate(helper_doc, SCHEMA)
    front_doc = extract_facts(apps / app)

    def got(doc):
        refs = [m for r in doc["routes"] for m in r["middleware"]] + [u["middleware"] for u in doc["middleware_uses"]]
        return {m["name"]: (m["behaviour"], m["reason"]) for m in refs}

    assert got(helper_doc) == expected
    assert got(front_doc) == expected


def test_helper_router_creation_seq_is_on_the_same_counter(go_helper, apps):
    doc = _facts(go_helper, apps / "gin")
    jsonschema.validate(doc, SCHEMA)
    routers = {r["id"]: r for r in doc["routers"]}
    routes = {r["path"]: r for r in doc["routes"]}
    group = routers[routes["/orders/:id"]["router"]]
    root = group
    while root["parent"] is not None:
        root = routers[root["parent"]]
    use = doc["middleware_uses"][0]
    assert root["seq"] is not None and group["seq"] is not None
    assert root["seq"] < routes["/health"]["seq"] < group["seq"] < use["seq"] < routes["/orders/:id"]["seq"]


def _taint_sinks_flows(doc):
    keep = lambda f: {  # noqa: E731 - the part of a flow that expected_flows.json pins (hops are not)
        "class": f["class"],
        "source": {k: f["source"][k] for k in ("kind", "api", "file", "line")},
        "sink": {k: f["sink"][k] for k in ("api", "file", "line", "arg", "function")},
        "via_unknown": f["via_unknown"], "detail": f["detail"], "resolution": f["resolution"],
    }
    return [keep(f) for f in doc["flows"]]


def test_taint_sinks_flows_match_expected_and_validate(go_helper, apps):
    doc = _facts(go_helper, apps / "taint_sinks")
    jsonschema.validate(doc, SCHEMA)
    expected = json.loads((apps / "taint_sinks" / "expected_flows.json").read_text(encoding="utf-8"))
    assert _taint_sinks_flows(doc) == expected
    assert doc["limited_functions"] == []
    assert not any(".Safe" in (f["sink"]["function"] or "") for f in doc["flows"])
    assert doc["routes"], "route facts are still emitted"
    assert _taint_sinks_flows(_facts(go_helper, apps / "taint_sinks")) == expected  # same output twice


def test_taint_budget_keeps_routes_and_exits_zero(go_helper, apps):
    import subprocess
    root = apps / "taint_sinks"
    cmd = [str(go_helper), "facts", "--root", str(root), "--tables", str(helper.TABLES_PATH)]
    full = json.loads(subprocess.run(cmd, capture_output=True, text=True, check=True).stdout)
    proc = subprocess.run(cmd + ["--taint-steps", "1"], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    doc = json.loads(proc.stdout)
    jsonschema.validate(doc, SCHEMA)
    for key in ("routes", "routers", "middleware_uses", "root_wrappers"):
        assert doc[key] == full[key]
    assert doc["limited_functions"]
    assert {f["reason"] for f in doc["limited_functions"]} == {"taint budget reached"}
    assert len([n for n in doc["notes"] if n.startswith("taint budget reached in: ")]) == 1


def test_taint_nodeps_flows_are_all_by_name(go_helper, apps):
    doc = _facts(go_helper, apps / "taint_nodeps")
    jsonschema.validate(doc, SCHEMA)
    assert doc["flows"]
    assert {f["resolution"] for f in doc["flows"]} == {"name"}


_GENERICS_SRC = (
    'package main\n\nimport (\n\t"database/sql"\n\t"net/http"\n)\n\nvar db *sql.DB\n\ntype S struct{}\n\n'
    'func (s *S) m(r *http.Request) { db.Query("S" + r.FormValue("a")) }\n\n'
    'func g[T any](r *http.Request, v T) { db.Query("S" + r.FormValue("a")) }\n\n'
    'func init() { db.Query("S") }\n\n'
    'var (\n\tx = 1\n\th = func(r *http.Request) { db.Query("S" + r.FormValue("a")) }\n)\n\n'
    'func main() {}\n')


def test_function_start_lines_agree_with_the_front_end(go_helper, tmp_path):
    (tmp_path / "go.mod").write_text("module example.test/app\n\ngo 1.26\n", encoding="utf-8")
    (tmp_path / "main.go").write_text(_GENERICS_SRC, encoding="utf-8")
    real = {(f["file"], f["start_line"]) for f in _facts(go_helper, tmp_path)["functions"]}
    fe = {(f["file"], f["start_line"]) for f in extract_facts(tmp_path)["functions"]}
    assert real and real == fe


def test_limited_function_found_by_the_real_helper_is_rerun(go_helper, tmp_path, monkeypatch):
    from languages.go import model
    (tmp_path / "go.mod").write_text("module example.test/app\n\ngo 1.26\n", encoding="utf-8")
    (tmp_path / "main.go").write_text(
        'package main\n\nimport (\n\t"database/sql"\n\t"net/http"\n\t"example.test/missing"\n)\n\n'
        'var db *sql.DB\n\nfunc h(r *http.Request) {\n\tmissing.F()\n'
        '\tdb.Query("S" + r.FormValue("a"))\n}\n\nfunc main() {}\n', encoding="utf-8")
    monkeypatch.setattr(model, "preflight", lambda t, a: _outcome(go_helper))
    model.clear_cache()
    m = model.prepare(tmp_path, allow_degraded=False)
    limited = {(x.function, x.start_line) for x in m.facts.limited_functions}
    assert limited, m.notes
    assert [(f.sink.line, f.resolution) for f in m.facts.flows if f.cls == "sql" and f.resolution == "name"] \
        == [(13, "name")], (m.notes, m.facts.flows)
    assert m.degraded is None, m.notes
    model.clear_cache()


def test_package_variables_in_a_second_file_are_listed_and_rerun(go_helper, tmp_path, monkeypatch):
    import subprocess
    from languages.go import model
    (tmp_path / "go.mod").write_text("module example.test/app\n\ngo 1.26\n", encoding="utf-8")
    (tmp_path / "a.go").write_text(
        'package main\n\nvar a1 = 1\n\nfunc main() {}\n', encoding="utf-8")
    (tmp_path / "b.go").write_text(
        'package main\n\nimport (\n\t"database/sql"\n\t"net/http"\n)\n\nvar db *sql.DB\n\n'
        'var h = func(r *http.Request) {\n\tdb.Query("S" + r.FormValue("a"))\n}\n', encoding="utf-8")
    cmd = [str(go_helper), "facts", "--root", str(tmp_path), "--tables", str(helper.TABLES_PATH),
           "--taint-steps", "1"]
    doc = json.loads(subprocess.run(cmd, capture_output=True, text=True, check=True).stdout)
    inits = {x["file"] for x in doc["limited_functions"] if x["function"].endswith(".init")}
    assert inits == {"a.go", "b.go"}, doc["limited_functions"]
    monkeypatch.setattr(model, "preflight", lambda t, a: _outcome(go_helper))
    monkeypatch.setattr(model, "run_facts", lambda o, t: doc)
    model.clear_cache()
    m = model.prepare(tmp_path, allow_degraded=False)
    assert [(f.sink.file, f.sink.line) for f in m.facts.flows if f.cls == "sql"] == [("b.go", 11)], m.notes
    model.clear_cache()


def test_watch_shapes_facts_match_expected_and_validate(go_helper, apps):
    doc = _facts(go_helper, apps / "watch_shapes")
    jsonschema.validate(doc, SCHEMA)
    expected = json.loads((apps / "watch_shapes" / "expected_watch.json").read_text(encoding="utf-8"))
    assert {k: doc[k] for k in expected} == expected
    assert not any("watch facts" in n for n in doc["notes"])
    # the test file, the testdata directory and the generated file emit nothing
    files = {f["file"] for k in expected for f in doc[k]}
    assert files == {"main.go"}
    # the unresolved third-party call is still emitted, matched by import path and name
    unresolved = [c for c in doc["calls"] if c["pkg"] == "github.com/dgrijalva/jwt-go"]
    assert [c["resolution"] for c in unresolved] == ["name"]
    assert _facts(go_helper, apps / "watch_shapes")["calls"] == doc["calls"]  # same output twice
