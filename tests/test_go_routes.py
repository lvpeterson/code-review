"""Route paths, Route objects and the Go model."""
import pytest

from languages.go import frontend_ts, helper, model
from languages.go.auth import AuthVerdict, resolve
from languages.go.facts import load_facts
from languages.go.routes import display_methods, full_path, to_route
from languages.go.tables import load_tables
from tests import go_fake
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
    doc = {"schema_version": 3, "producer": "go-ir", "go_version": "go1.26",
           "modules": [{"dir": ".", "path": "example.test/app", "go": "1.26", "toolchain": None,
                        "requires": [], "producer": "go-ir"}],
           "unresolved_modules": list(unresolved), "diagnostics": list(diagnostics),
           "functions": [], "routers": [], "routes": [], "middleware_uses": [],
           "root_wrappers": [], "notes": list(notes), "flows": [], "structs": [],
           "responses": [], "limited_functions": [],
           "calls": [], "composites": [], "compares": [], "assigns": []}
    return doc


def _fake_helper(monkeypatch, doc, degraded_dirs=(), reason=None):
    from pathlib import Path
    outcome = helper.PreflightOutcome(Path("go-ir"), "go", list(degraded_dirs), reason)
    monkeypatch.setattr(model, "preflight", lambda target, allow: outcome)
    monkeypatch.setattr(model, "run_facts", lambda out, target: go_fake.with_functions(doc, target))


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


# --------------------------------------------------------------------------
# single-function checks for the helper's limited functions

_INCOMPLETE = "Go taint analysis is incomplete: single-function checks failed."
_VULN = ('package main\n\nimport (\n\t"database/sql"\n\t"net/http"\n)\n\nvar db *sql.DB\n\n'
         'func limited(w http.ResponseWriter, r *http.Request) {\n'          # line 10
         '\tdb.Query("SELECT " + r.FormValue("a"))\n}\n\n'                   # sink line 11
         'func fine(w http.ResponseWriter, r *http.Request) {\n'             # line 14
         '\tdb.Query("SELECT " + r.FormValue("b"))\n}\n')                    # sink line 15


def _lim(function, file, start, end, reason="types unresolved"):
    return {"function": function, "file": file, "start_line": start, "end_line": end,
            "reason": reason}


def _helper_with(monkeypatch, limited, flows=(), notes=(), degraded_dirs=(), reason=None):
    doc = _helper_doc(notes=list(notes))
    doc["limited_functions"] = list(limited)
    doc["flows"] = list(flows)
    _fake_helper(monkeypatch, doc, degraded_dirs=degraded_dirs, reason=reason)


def test_limited_function_gets_front_end_flow_with_helper_id(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", _VULN)
    _helper_with(monkeypatch, [_lim("example.test/app.limited", "main.go", 10, 12)])
    m = model.prepare(tmp_path, allow_degraded=False)
    assert [(f.cls, f.source.kind, f.sink.line, f.resolution) for f in m.facts.flows] == \
        [("sql", "request", 11, "name")]
    f = m.facts.flows[0]
    assert f.sink.function == "example.test/app.limited"
    assert f.source.function == "example.test/app.limited"
    assert m.degraded is None
    assert any(n.startswith("taint limited to single functions for 1 function(s) in: .;") for n in m.notes)


def test_function_that_is_not_limited_gets_no_front_end_flow(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", _VULN)
    _helper_with(monkeypatch, [])
    m = model.prepare(tmp_path, allow_degraded=False)
    assert m.facts.flows == []
    assert not any(n.startswith("taint limited") for n in m.notes)


def test_flow_function_id_without_helper_match_becomes_null(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", _VULN)
    # the limited function sits at a package-level var spec: flows there have no function
    src = ('package main\n\nimport (\n\t"database/sql"\n\t"net/http"\n)\n\nvar db *sql.DB\n\n'
           'var h = func(w http.ResponseWriter, r *http.Request) {\n'
           '\tdb.Query("S" + r.FormValue("a"))\n}\n')
    _write(tmp_path, "main.go", src)
    _helper_with(monkeypatch, [_lim("example.test/app.h", "main.go", 10, 12)])
    m = model.prepare(tmp_path, allow_degraded=False)
    assert [(f.sink.line, f.sink.function, f.sink.closure_line) for f in m.facts.flows] == [(11, None, 10)]
    assert m.degraded is None


def test_front_end_flow_ids_are_never_left_in_facts(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", _VULN)
    _helper_with(monkeypatch, [_lim("example.test/app.limited", "main.go", 10, 12)])
    m = model.prepare(tmp_path, allow_degraded=False)
    for f in m.facts.flows:
        assert f.sink.function in (None, "example.test/app.limited")
        assert f.source.function in (None, "example.test/app.limited")


def test_rerun_failure_notes_and_degrades(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", _VULN)
    _helper_with(monkeypatch, [_lim("example.test/app.limited", "main.go", 10, 12)])

    def boom(*a, **k):
        raise RuntimeError("kaput")
    monkeypatch.setattr(model.frontend_taint, "analyze_scan", boom)
    m = model.prepare(tmp_path, allow_degraded=False)
    assert any(n.startswith("single-function flow checks failed for limited functions: kaput")
               and "example.test/app.limited (main.go:10)" in n for n in m.notes)
    assert m.degraded == _INCOMPLETE


def test_rerun_failure_combines_with_existing_degraded_reason(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", _VULN)
    _helper_with(monkeypatch, [_lim("example.test/app.limited", "main.go", 10, 12)],
                 notes=["load-failed other"], degraded_dirs=["new"], reason="earlier reason.")
    monkeypatch.setattr(model.frontend_taint, "analyze_scan",
                        lambda *a, **k: (_ for _ in ()).throw(ValueError("x")))
    m = model.prepare(tmp_path, allow_degraded=True)
    assert m.degraded.startswith("earlier reason.") and m.degraded.endswith(_INCOMPLETE)


def test_note_truncates_directories_after_ten(tmp_path, monkeypatch):
    lims = []
    for i in range(13):
        _write(tmp_path, f"d{i:02d}/main.go", _VULN)
        lims.append(_lim(f"example.test/app.limited{i}", f"d{i:02d}/main.go", 10, 12))
    _helper_with(monkeypatch, lims)
    m = model.prepare(tmp_path, allow_degraded=False)
    note = next(n for n in m.notes if n.startswith("taint limited"))
    assert note.startswith("taint limited to single functions for 13 function(s) in: d00, d01")
    assert "d09 and 3 more;" in note and "d10" not in note.split(";")[0]
    assert m.degraded is None


def test_limited_function_the_front_end_cannot_find_degrades(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", _VULN)
    lims = [_lim("example.test/app.gone", "main.go", 40, 42),
            _lim("example.test/app.nofile", "missing.go", 1, 3),
            _lim("example.test/app.limited", "main.go", 10, 12)]
    _helper_with(monkeypatch, lims)
    m = model.prepare(tmp_path, allow_degraded=False)
    assert m.degraded == _INCOMPLETE
    note = next(n for n in m.notes if "not analysed" in n)
    assert "example.test/app.gone" in note and "example.test/app.nofile" in note
    assert "example.test/app.limited" not in note
    assert [f.sink.line for f in m.facts.flows] == [11]      # the found one is still analysed


def test_incomplete_list_truncates_after_ten(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", _VULN)
    lims = [_lim(f"example.test/app.g{i:02d}", "main.go", 40 + i, 41 + i) for i in range(12)]
    _helper_with(monkeypatch, lims)
    m = model.prepare(tmp_path, allow_degraded=False)
    note = next(n for n in m.notes if "not analysed" in n)
    assert "g09" in note and "g10" not in note and note.endswith("and 2 more")


def test_limited_function_in_unparsable_file_degrades(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", _VULN + "\nfunc broken( {\n")
    _helper_with(monkeypatch, [_lim("example.test/app.limited", "main.go", 10, 12)])
    m = model.prepare(tmp_path, allow_degraded=False)
    assert m.degraded == _INCOMPLETE
    assert any("main.go" in n and "not analysed" in n for n in m.notes)


def test_front_end_analysis_failed_degrades_but_budget_does_not(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", _VULN)
    _helper_with(monkeypatch, [_lim("example.test/app.limited", "main.go", 10, 12)])
    real = model.frontend_taint.analyze_scan

    def with_reason(reason):
        def run(*a, **k):
            flows, _lim_, diags = real(*a, **k)
            return flows, [{"function": "main.limited", "file": "main.go", "start_line": 10,
                            "end_line": 12, "reason": reason}], diags
        return run

    monkeypatch.setattr(model.frontend_taint, "analyze_scan", with_reason("taint budget reached"))
    m = model.prepare(tmp_path, allow_degraded=False)
    assert m.degraded is None and {f.sink.line for f in m.facts.flows} == {11}
    model.clear_cache()
    monkeypatch.setattr(model.frontend_taint, "analyze_scan", with_reason("analysis failed"))
    m = model.prepare(tmp_path, allow_degraded=False)
    assert m.degraded == _INCOMPLETE and any("example.test/app.limited" in n for n in m.notes)


def test_pure_front_end_scan_reruns_nothing(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", _VULN)
    monkeypatch.setattr(helper, "find_go", lambda: None)
    calls = []
    real = model.frontend_taint.analyze_scan
    monkeypatch.setattr(model.frontend_taint, "analyze_scan",
                        lambda *a, **k: calls.append(1) or real(*a, **k))
    m = model.prepare(tmp_path, allow_degraded=True)
    assert calls == []
    assert [f.sink.line for f in m.facts.flows] == [11, 15]       # the front end's own full scan


def test_degraded_dir_never_has_both_producers_flows(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", _VULN)
    helper_flow = _flow("main.go", "main.go")
    helper_flow["sink"]["line"] = 11
    _helper_with(monkeypatch, [_lim("example.test/app.limited", "main.go", 10, 12)],
                 flows=[helper_flow], notes=["load-failed ."])
    m = model.prepare(tmp_path, allow_degraded=False)
    # the helper's facts for "." are dropped (flow and limited function); the front end covers it all
    assert all(f.resolution == "name" for f in m.facts.flows)
    assert [f.sink.line for f in m.facts.flows] == [11, 15]
    assert not any(n.startswith("taint limited") for n in m.notes)


@pytest.mark.parametrize("src,start,end,fid,sink", [
    # method with a receiver
    ('package main\n\nimport (\n\t"database/sql"\n\t"net/http"\n)\n\nvar db *sql.DB\n\ntype S struct{}\n\n'
     'func (s *S) h(w http.ResponseWriter, r *http.Request) {\n\tdb.Query("S" + r.FormValue("a"))\n}\n',
     12, 14, "example.test/app.(*S).h", 13),
    # generic function
    ('package main\n\nimport (\n\t"database/sql"\n\t"net/http"\n)\n\nvar db *sql.DB\n\n'
     'func h[T any](w http.ResponseWriter, r *http.Request, v T) {\n\tdb.Query("S" + r.FormValue("a"))\n}\n',
     10, 12, "example.test/app.h", 11),
    # package-level var, one line
    ('package main\n\nimport (\n\t"database/sql"\n\t"net/http"\n)\n\nvar db *sql.DB\n\n'
     'var h = func(r *http.Request) { db.Query("S" + r.FormValue("a")) }\n',
     10, 10, "example.test/app.h", 10),
    # spec inside a var group: the helper's line is the spec, the front end's is the group
    ('package main\n\nimport (\n\t"database/sql"\n\t"net/http"\n)\n\nvar db *sql.DB\n\n'
     'var (\n\tother = 1\n\th = func(r *http.Request) {\n\t\tdb.Query("S" + r.FormValue("a"))\n\t}\n)\n',
     12, 14, "example.test/app.h", 13),
    # user init function
    ('package main\n\nimport (\n\t"database/sql"\n\t"net/http"\n)\n\nvar db *sql.DB\n\n'
     'func init() {\n\tvar r *http.Request\n\tdb.Query("S" + r.FormValue("a"))\n}\n',
     10, 13, "example.test/app.init", 12),
])
def test_start_line_mapping_matches_what_the_helper_emits(tmp_path, monkeypatch, src, start, end, fid, sink):
    _write(tmp_path, "main.go", src)
    _helper_with(monkeypatch, [_lim(fid, "main.go", start, end)])
    m = model.prepare(tmp_path, allow_degraded=False)
    assert m.degraded is None, m.notes
    assert [f.sink.line for f in m.facts.flows] == [sink]


def test_package_initializer_without_code_is_not_a_miss(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", "package main\n\nfunc main() {}\n")
    _helper_with(monkeypatch, [_lim("example.test/app.init", "main.go", 1, 1)])
    m = model.prepare(tmp_path, allow_degraded=False)
    assert m.degraded is None


def test_limited_function_in_test_file_is_not_a_miss(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", _VULN)
    _write(tmp_path, "main_test.go", "package main\n\nfunc TestX() {}\n")
    _helper_with(monkeypatch, [_lim("example.test/app.TestX", "main_test.go", 3, 3)])
    m = model.prepare(tmp_path, allow_degraded=False)
    assert m.degraded is None and m.facts.flows == []


def test_missing_struct_for_a_flow_never_crashes(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", _VULN)
    fl = _flow("main.go", "main.go")
    fl["class"], fl["type"] = "model_write", "example.test/app.Gone"
    _helper_with(monkeypatch, [], flows=[fl])
    m = model.prepare(tmp_path, allow_degraded=False)
    assert m.facts.flows[0].type == "example.test/app.Gone" and m.facts.structs == {}


def test_front_end_node_budget_with_no_flows_is_a_miss(tmp_path, monkeypatch):
    from languages.go import frontend_taint as ft
    _write(tmp_path, "main.go", _VULN)
    _helper_with(monkeypatch, [_lim("example.test/app.limited", "main.go", 10, 12)])
    monkeypatch.setattr(ft, "_MAX_NODES", 5)
    m = model.prepare(tmp_path, allow_degraded=False)
    assert m.degraded == _INCOMPLETE
    assert any("example.test/app.limited" in n and "not analysed" in n for n in m.notes)


def test_front_end_work_cap_keeps_flows_and_does_not_degrade(tmp_path, monkeypatch):
    from languages.go import frontend_taint as ft
    _write(tmp_path, "main.go", _VULN)
    _helper_with(monkeypatch, [_lim("example.test/app.limited", "main.go", 10, 12)])
    real = ft.DeclAnalyzer.solve

    def capped(self):
        raise ft._WorkCap()
    monkeypatch.setattr(ft.DeclAnalyzer, "solve", capped)
    m = model.prepare(tmp_path, allow_degraded=False)
    monkeypatch.setattr(ft.DeclAnalyzer, "solve", real)
    assert m.degraded is None
    # the capped limited function keeps its request flow; the helper-analysed one, which the cap also hit,
    # gets an unproven flow because the helper has none there
    assert {(f.sink.line, f.source.kind) for f in m.facts.flows} == {(11, "request"), (11, "unproven"), (15, "unproven")}


def test_limited_init_in_a_second_file_is_rerun(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", "package main\n\nfunc main() {}\n")
    src = ('package main\n\nimport (\n\t"database/sql"\n\t"net/http"\n)\n\nvar db *sql.DB\n\n'
           'var h = func(w http.ResponseWriter, r *http.Request) {\n'
           '\tdb.Query("S" + r.FormValue("a"))\n}\n')
    _write(tmp_path, "other.go", src)
    _helper_with(monkeypatch, [_lim("example.test/app.init", "other.go", 10, 12)])
    m = model.prepare(tmp_path, allow_degraded=False)
    assert [(f.sink.file, f.sink.line) for f in m.facts.flows] == [("other.go", 11)]
    assert m.degraded is None


@pytest.mark.parametrize("path,names", [
    ("/tail/{orderId...}", ["orderId"]), ("/star/*file_id", ["file_id"]),
    ("/req/{id:[0-9]{3}}", ["id"]), ("/c/{id:[a-f0-9]{8}}", ["id"]),
    ("/a/{x}/b/{y...}", ["x", "y"]), ("/f/{$}", []), ("/s/{$}/{id}", ["id"]),
    ("/e/:id?", ["id"]), ("/e/:order_id<int>/:slug", ["order_id", "slug"]),
    ("/f/:file.:ext", ["file", "ext"]), ("/w/*", []), ("/w/+", []), ("/g/:a/*rest", ["a", "rest"]),
    ("/h/{id:[0-9]+}/x/{n}", ["id", "n"]), ("/open/{id", ["id"]), ("/plain/path", []),
    ("/u/:id<regex(\\d+)>", ["id"])])
def test_go_path_param_names(path, names):
    from languages.go.routes import path_param_names
    assert path_param_names(path) == names
