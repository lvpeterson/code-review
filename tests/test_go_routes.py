"""Route paths, Route objects and the Go model."""
import pytest

from languages.go import frontend_ts, helper, model
from languages.go.auth import AuthVerdict, resolve
from languages.go.facts import load_facts
from languages.go.routes import display_methods, full_path, to_route
from languages.go.tables import load_tables
from tests.test_go_auth import facts, ref, route, router


@pytest.fixture(autouse=True)
def _clean_cache():
    model.clear_cache()
    yield
    model.clear_cache()


def test_full_path_composes_nested_prefixes():
    f = facts([router("e"), router("a", kind="group", parent="e", prefix="/api"),
               router("v", kind="group", parent="a", prefix="/v1")],
              [route(rtr="v", path="/orders/:id")])
    assert full_path(f.routes[0], f) == "/api/v1/orders/:id"


def test_trailing_slashes_collapse():
    f = facts([router("e"), router("a", kind="group", parent="e", prefix="/api/")],
              [route(rtr="a", path="//items/"), route(rtr="e", path="/")])
    assert full_path(f.routes[0], f) == "/api/items"
    assert full_path(f.routes[1], f) == "/"


def test_any_method_displays_common_verbs():
    f = facts([router("e")], [route(methods=None), route(methods=("get",))])
    assert display_methods(f.routes[0]) == ["GET", "POST", "PUT", "PATCH", "DELETE"]
    assert display_methods(f.routes[1]) == ["GET"]


def _rf(fw, kind):
    f = facts([router("e", fw)], [route(rtr="e", fw=fw)])
    rf = f.routes[0]
    rf.response_kind = kind
    return f, rf


def _meta(fw, kind):
    f, rf = _rf(fw, kind)
    return to_route(rf, f, resolve(rf, f, load_tables())).meta


def test_api_surface_rules():
    assert _meta("gin", "template")["api_surface"] is True
    assert _meta("grpc", None)["api_surface"] is True
    assert _meta("net_http", "json")["api_surface"] is True
    assert _meta("chi", "template")["api_surface"] is False
    assert "api_surface" not in _meta("net_http", None)
    assert "api_surface" not in _meta("gorilla_mux", "mixed")


def test_to_route_fields():
    mw = ref("Auth", "denies")
    f = facts([router("e"), router("g", kind="group", parent="e", prefix="/api", mw=[mw])],
              [route(rtr="g", path="/x")])
    rf = f.routes[0]
    rf.extra_params = ["id"]
    v = resolve(rf, f, load_tables())
    r = to_route(rf, f, v, degraded=True)
    assert (r.path, r.methods, r.auth_decorators) == ("/api/x", ["GET"], ["Auth"])
    assert (r.source_file, r.source_start_line, r.source_end_line) == ("main.go", 5, 9)
    assert r.extra_param_names == ["id"]
    assert r.meta["auth_state"] == "protected" and r.meta["degraded"] is True
    assert r.meta["resolution"] == "type" and "Auth" in r.meta["auth_source"]
    assert "degraded" not in to_route(rf, f, v).meta


def test_to_route_unknown_handler_has_no_source_range():
    f = facts([router("e")], [route()])
    rf = f.routes[0]
    rf.handler = None
    r = to_route(rf, f, AuthVerdict("unknown", None, [], ["why"]))
    assert r.source_file is None and r.meta["auth_reasons"] == ["why"]


GIN_APP = ('package main\n\nimport "github.com/gin-gonic/gin"\n\n'
           'func main() {\n\tr := gin.Default()\n\tsetupRoutes(r)\n}\n')
ROUTES_GO = ('package main\n\nimport "github.com/gin-gonic/gin"\n\n'
             'func setupRoutes(r *gin.Engine) {\n\tr.GET("/a", h)\n}\n\n'
             'func h(c *gin.Context) {}\n')


def _write(root, name, text):
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def test_model_degraded_without_go(tmp_path, monkeypatch):
    monkeypatch.setattr(helper, "find_go", lambda: None)
    _write(tmp_path, "main.go", GIN_APP)
    _write(tmp_path, "routes.go", ROUTES_GO)
    with pytest.raises(helper.PreflightError):
        model.prepare(tmp_path, allow_degraded=False)
    m = model.prepare(tmp_path, allow_degraded=True)
    assert m.degraded == helper.DEGRADED_REASON
    assert m.facts.producer == "frontend_ts" and m.facts.routes
    # Focus 1: routes registered in another function are never "unprotected".
    for rf in m.facts.routes:
        assert resolve(rf, m.facts, load_tables()).state == "unknown"
    assert model.get_model(tmp_path) is m


def test_get_model_is_strict_when_not_prepared(tmp_path, monkeypatch):
    monkeypatch.setattr(helper, "find_go", lambda: None)
    _write(tmp_path, "main.go", GIN_APP)
    with pytest.raises(helper.PreflightError):
        model.get_model(tmp_path)


def _helper_doc(notes=(), unresolved=(), diagnostics=(), routes=True, rid="helper-r"):
    doc = {"schema_version": 2, "producer": "go-ir", "go_version": "go1.26",
           "modules": [{"dir": ".", "path": "example.test/app", "go": "1.26", "toolchain": None,
                        "requires": [], "producer": "go-ir"}],
           "unresolved_modules": list(unresolved), "diagnostics": list(diagnostics),
           "functions": [], "routers": [], "routes": [], "middleware_uses": [],
           "root_wrappers": [], "notes": list(notes), "flows": [], "structs": [],
           "responses": [], "limited_functions": []}
    return doc


def _fake_helper(monkeypatch, doc, degraded_dirs=(), reason=None):
    from pathlib import Path
    outcome = helper.PreflightOutcome(Path("go-ir"), "go", list(degraded_dirs), reason)
    monkeypatch.setattr(model, "preflight", lambda target, allow: outcome)
    monkeypatch.setattr(model, "run_facts", lambda out, target: doc)


def test_model_notes_unresolved_and_unrecognised(tmp_path, monkeypatch):
    _write(tmp_path, "main.go",
           'package main\n\nimport (\n\t"github.com/acme/fastrouter"\n)\n\n'
           'func main() {\n\tr := fastrouter.New()\n\tr.GET("/x", nil)\n}\n')
    _fake_helper(monkeypatch, _helper_doc(unresolved=["example.com/a", "example.com/b"],
                                          diagnostics=["bad.go: syntax error"]))
    m = model.prepare(tmp_path, allow_degraded=False)
    assert m.degraded is None
    assert "unresolved Go modules (name matching, REVIEW): example.com/a, example.com/b" in m.notes
    assert "bad.go: syntax error" in m.notes
    assert "unrecognised Go router github.com/acme/fastrouter: its routes are not listed" in m.notes


def test_model_load_failed_dirs_fall_back_to_front_end(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", GIN_APP)
    _write(tmp_path, "routes.go", ROUTES_GO)
    doc = _helper_doc(notes=["load-failed ."])
    doc["functions"] = [{"id": "dup", "name": "h", "receiver": None, "file": "routes.go",
                         "start_line": 1, "end_line": 2, "body": ""}]
    _fake_helper(monkeypatch, doc)
    m = model.prepare(tmp_path, allow_degraded=False)
    assert m.degraded == ("Go modules analysed without the helper (load failed): .; "
                          "their findings are marked REVIEW.")
    assert m.facts.routes and "dup" not in m.facts.functions
    assert not any(n.startswith("load-failed") for n in m.notes)


def test_model_load_failed_keeps_other_modules_helper_facts(tmp_path, monkeypatch):
    _write(tmp_path, "ok/main.go", GIN_APP)
    _write(tmp_path, "bad/main.go", GIN_APP)
    _write(tmp_path, "bad/routes.go", ROUTES_GO)
    doc = _helper_doc(notes=["load-failed bad"], unresolved=[])
    doc["modules"] = [{"dir": "ok", "path": "ok", "go": "1.26", "toolchain": None,
                       "requires": [], "producer": "go-ir"}]
    doc["functions"] = [{"id": "ok.f", "name": "f", "receiver": None, "file": "ok/main.go",
                         "start_line": 1, "end_line": 2, "body": ""}]
    _fake_helper(monkeypatch, doc, degraded_dirs=["new"],
                 reason="Go modules analysed without the helper (need a newer Go): new; "
                        "their findings are marked REVIEW.")
    m = model.prepare(tmp_path, allow_degraded=True)
    assert "ok.f" in m.facts.functions
    assert "need a newer Go" in m.degraded and "(load failed): bad;" in m.degraded
    assert all(r.file.startswith("bad/") or r.file.startswith("new/") for r in m.facts.routes)


def test_model_merge_conflict_degrades_instead_of_crashing(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", GIN_APP)
    _write(tmp_path, "routes.go", ROUTES_GO)
    _fake_helper(monkeypatch, _helper_doc(notes=["load-failed ."]))

    def boom(a, b):
        raise model.FactsError("duplicate router id 'r1'")
    monkeypatch.setattr(model, "merge_facts", boom)
    m = model.prepare(tmp_path, allow_degraded=False)
    assert m.degraded and "Go modules not analysed (fact merge failed): ." in m.degraded
    assert "their routes are missing" in m.degraded
    assert any("could not be merged" in n for n in m.notes)


def _flow(src_file, sink_file, hop_file="elsewhere/h.go"):
    pt = {"api": "x", "function": None, "closure_line": None}
    return {"class": "sql", "source": {**pt, "kind": "request", "name": None,
                                       "file": src_file, "line": 1},
            "sink": {**pt, "arg": 0, "file": sink_file, "line": 2},
            "hops": [{"file": hop_file, "line": 3, "note": "n"}], "resolution": "type",
            "via_unknown": False, "detail": None, "identity": None, "type": None}


def test_drop_dirs_removes_flows_touching_a_failed_module():
    doc = _helper_doc()
    doc["flows"] = [
        _flow("ok/a.go", "ok/b.go"),                      # kept; hop in bad/ does not drop it
        _flow("bad/a.go", "ok/b.go"),                     # source in a failed dir
        _flow("ok/a.go", "bad/sub/b.go"),                 # sink in a failed dir
        _flow("bad/nested/a.go", "bad/nested/b.go"),      # nested module owns it, not bad
    ]
    doc["flows"][0]["hops"][0]["file"] = "bad/h.go"
    st = {"name": "T", "line": 1, "persisted": False, "resolution": "type", "fields": []}
    doc["structs"] = [{"id": "ok.T", "file": "ok/t.go", **st}, {"id": "bad.T", "file": "bad/t.go", **st},
                      {"id": "n.T", "file": "bad/nested/t.go", **st}]
    resp = {"api": "x", "line": 1, "function": None, "closure_line": None, "type": "ok.T",
            "resolution": "type"}
    doc["responses"] = [{**resp, "file": "ok/r.go"}, {**resp, "file": "bad/r.go"}]
    lim = {"function": "f", "start_line": 1, "end_line": 2, "reason": "analysis failed"}
    doc["limited_functions"] = [{**lim, "file": "ok/l.go"}, {**lim, "file": "bad/l.go"}]
    f = load_facts(doc)
    out = model._drop_dirs(f, ["bad"], ["ok", "bad", "bad/nested"])
    assert [(x.source.file, x.sink.file) for x in out.flows] == [
        ("ok/a.go", "ok/b.go"), ("bad/nested/a.go", "bad/nested/b.go")]
    assert set(out.structs) == {"ok.T", "n.T"}
    assert [r.file for r in out.responses] == ["ok/r.go"]
    assert [x.file for x in out.limited_functions] == ["ok/l.go"]
