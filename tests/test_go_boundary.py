"""Task 12 fix 1, part A: values that cross unanalysed functions and excluded files are REVIEW, never silent.

Constructed helper facts over small sources. A1: the front end runs over every declaration and keeps only the
`unproven` flows the helper has no flow for. A2: files outside the build are handled like limited functions.
A3: persist targets over the whole index, null response type. A4: flows and objects fail separately.
A5: limited functions are listed by name."""
from pathlib import Path

import pytest

from languages.go import frontend_objects, frontend_taint, frontend_ts, helper, model
from languages.go.facts import SCHEMA_PATH, load_facts
from tests import go_fake
from tests.test_go_routes import _INCOMPLETE, _helper_doc, _lim, _write


@pytest.fixture(autouse=True)
def _clean_cache():
    model.clear_cache()
    yield
    model.clear_cache()


def _fake(monkeypatch, doc, root, exclude=(), degraded_dirs=(), reason=None):
    """A helper that loaded every function under root except the ``exclude`` files."""
    doc["functions"] = go_fake.functions_for(root, exclude=exclude) or doc["functions"]
    outcome = helper.PreflightOutcome(Path("go-ir"), "go", list(degraded_dirs), reason)
    monkeypatch.setattr(model, "preflight", lambda target, allow: outcome)
    monkeypatch.setattr(model, "run_facts", lambda out, target: doc)


def _hflow(cls, file, line, kind="request", ftype=None):
    pt = {"api": "x", "function": None, "closure_line": None}
    return {"class": cls, "source": {**pt, "kind": kind, "name": None, "file": file, "line": 1},
            "sink": {**pt, "arg": 0, "file": file, "line": line}, "hops": [], "resolution": "type",
            "via_unknown": False, "detail": None, "identity": None, "type": ftype}


def _scan(tmp_path, monkeypatch, files, limited=(), flows=(), structs=(), exclude=(), notes=()):
    for name, text in files.items():
        _write(tmp_path, name, text)
    doc = _helper_doc(notes=list(notes))
    doc["limited_functions"] = list(limited)
    doc["flows"] = list(flows)
    doc["structs"] = list(structs)
    _fake(monkeypatch, doc, tmp_path, exclude=exclude)
    return model.prepare(tmp_path, allow_degraded=False)


def _sig(m, kind=None):
    return sorted((f.cls, f.source.kind, f.sink.file, f.sink.line) for f in m.facts.flows
                  if kind is None or f.source.kind == kind)


REPO = ('package repo\n\nimport (\n\t"database/sql"\n\t"os/exec"\n)\n\nvar DB *sql.DB\n\n'
        'func SQLDirect(q string) { DB.Query("SELECT * FROM t WHERE n = \'" + q + "\'") }\n\n'      # 10
        'func CmdDirect(q string) { exec.Command("sh", "-c", q).Run() }\n')                       # 12
WEB = ('package web\n\nimport (\n\t"net/http"\n\n\t"example.test/app/repo"\n\t"example.test/private/bus"\n)\n\n'
       'func Direct(w http.ResponseWriter, r *http.Request) {\n'                                  # 10
       '\tbus.Publish("x")\n\trepo.SQLDirect(r.FormValue("q"))\n}\n')
WEB_LIM = _lim("example.test/app/web.Direct", "web/web.go", 10, 13)


# -- A1 ------------------------------------------------------------------------------

def test_p1_function_called_from_a_limited_one_keeps_its_unproven_sinks(tmp_path, monkeypatch):
    m = _scan(tmp_path, monkeypatch, {"repo/repo.go": REPO, "web/web.go": WEB}, limited=[WEB_LIM])
    assert _sig(m, "unproven") == [("command", "unproven", "repo/repo.go", 12),
                                   ("sql", "unproven", "repo/repo.go", 10)]
    fid = {f.start_line: i for i, f in m.facts.functions.items() if f.file == "repo/repo.go"}
    got = {f.sink.line: f.sink.function for f in m.facts.flows if f.sink.file == "repo/repo.go"}
    assert got == {10: fid[10], 12: fid[12]}        # the helper's own function ids, so routes attach
    assert m.degraded is None


def test_unproven_flow_is_dropped_where_the_helper_has_a_flow_of_that_class(tmp_path, monkeypatch):
    m = _scan(tmp_path, monkeypatch, {"repo/repo.go": REPO, "web/web.go": WEB}, limited=[WEB_LIM],
              flows=[_hflow("sql", "repo/repo.go", 10)])
    assert _sig(m) == [("command", "unproven", "repo/repo.go", 12), ("sql", "request", "repo/repo.go", 10)]


def test_helper_flow_of_another_class_does_not_hide_the_unproven_one(tmp_path, monkeypatch):
    m = _scan(tmp_path, monkeypatch, {"repo/repo.go": REPO, "web/web.go": WEB}, limited=[WEB_LIM],
              flows=[_hflow("path", "repo/repo.go", 10)])
    assert ("sql", "unproven", "repo/repo.go", 10) in _sig(m)


def test_p2_exported_function_nobody_calls_is_still_reviewed_with_nothing_limited(tmp_path, monkeypatch):
    m = _scan(tmp_path, monkeypatch, {"repo/repo.go": REPO})
    assert _sig(m, "unproven") == [("command", "unproven", "repo/repo.go", 12),
                                   ("sql", "unproven", "repo/repo.go", 10)]
    assert not any(n.startswith("taint limited") for n in m.notes)
    assert m.degraded is None


def test_ordinary_function_request_flow_is_not_added(tmp_path, monkeypatch):
    src = ('package main\n\nimport (\n\t"database/sql"\n\t"net/http"\n)\n\nvar db *sql.DB\n\n'
           'func fine(w http.ResponseWriter, r *http.Request) {\n\tdb.Query("S" + r.FormValue("b"))\n}\n')
    m = _scan(tmp_path, monkeypatch, {"main.go": src})
    assert m.facts.flows == []


def test_p4_analysed_caller_of_a_limited_function_keeps_its_unproven_sink(tmp_path, monkeypatch):
    web = ('package web\n\nimport (\n\t"net/http"\n\t"os/exec"\n\n\t"example.test/app/lim"\n)\n\n'
           'func Cur(w http.ResponseWriter, r *http.Request) {\n'                                  # 10
           '\texec.Command("sh", "-c", lim.Current()).Run()\n}\n')
    lim = ('package lim\n\nimport "example.test/private/bus"\n\nvar last string\n\n'
           'func Current() string { bus.Publish("x"); return last }\n')                           # 7
    m = _scan(tmp_path, monkeypatch, {"web/web.go": web, "lim/lim.go": lim},
              limited=[_lim("example.test/app/lim.Current", "lim/lim.go", 7, 7)])
    assert ("command", "unproven", "web/web.go", 11) in _sig(m)


MODELS = 'package models\n\ntype User struct {\n\tID   uint\n\tRole string\n}\n'
WRITE = ('package repo\n\nimport (\n\t"example.test/app/models"\n\t"gorm.io/gorm"\n)\n\nvar DB *gorm.DB\n\n'
         'func Create(u *models.User) { DB.Create(u) }\n\n'                                       # 10
         'func FromCall() { DB.Create(models.Make()) }\n\n'                                       # 12
         'func Each(rows []models.User) {\n\tfor _, u := range rows {\n\t\tDB.Create(&u)\n\t}\n}\n\n'   # 16
         'func WithCb() {\n\tmodels.Each(func(u models.User) {\n\t\tDB.Create(&u)\n\t})\n}\n\n'      # 22
         'type Local struct{ Role string }\n\n'                                                 # 26
         'func CreateLocal(l *Local) { DB.Create(l) }\n')                                       # 28
LOCAL_STRUCT = {"id": "example.test/app/repo.Local", "name": "Local", "file": "repo/repo.go", "line": 26,
                "persisted": True, "resolution": "type", "fields": []}
USER_STRUCT = {"id": "example.test/app/models.User", "name": "User", "file": "models/models.go", "line": 3,
               "persisted": True, "resolution": "type",
               "fields": [{"name": "Role", "json": None, "json_hidden": False, "binding_hidden": False,
                           "type_ref": None, "embedded": False}]}


def test_p5_persist_call_fed_by_a_parameter_or_untraced_value_is_an_unproven_model_write(tmp_path, monkeypatch):
    m = _scan(tmp_path, monkeypatch, {"repo/repo.go": WRITE, "models/models.go": MODELS},
              structs=[USER_STRUCT, LOCAL_STRUCT])
    got = sorted((f.sink.line, f.source.kind, f.via_unknown) for f in m.facts.flows if f.cls == "model_write")
    assert got == [(10, "unproven", True), (12, "unproven", True), (16, "unproven", True),
                   (22, "unproven", True), (28, "unproven", True)]
    w = next(f for f in m.facts.flows if f.sink.line == 28)
    assert w.type == LOCAL_STRUCT["id"]     # the helper's struct id, so the rule finds its fields


def test_unproven_model_write_is_kept_where_the_helper_has_a_write_flow(tmp_path, monkeypatch):
    m = _scan(tmp_path, monkeypatch, {"repo/repo.go": WRITE, "models/models.go": MODELS},
              structs=[USER_STRUCT], flows=[_hflow("model_write", "repo/repo.go", 10, ftype=USER_STRUCT["id"])])
    # a helper model_write flow never suppresses the unproven one (fix 2, R1)
    assert sorted((f.sink.line, f.source.kind) for f in m.facts.flows if f.cls == "model_write") == \
        [(10, "request"), (10, "unproven"), (12, "unproven"), (16, "unproven"), (22, "unproven"), (28, "unproven")]


def test_front_end_model_write_of_a_parameter_alone(tmp_path):
    _write(tmp_path, "repo.go", 'package repo\n\nimport "gorm.io/gorm"\n\nvar DB *gorm.DB\n\n'
                                'type U struct{ Role string }\n\nfunc Create(u *U) { DB.Create(u) }\n')
    flows = frontend_taint.extract_flows(tmp_path)
    assert [(f["class"], f["source"]["kind"], f["sink"]["line"], f["type"]) for f in flows] == \
        [("model_write", "unproven", 9, "..U")]


# -- A2 ------------------------------------------------------------------------------

ENT = ('package main\n\nimport (\n\t"net/http"\n\t"os/exec"\n)\n\n'
       'func register() { http.HandleFunc("POST /admin/run/{id}", run) }\n\n'
       'func run(w http.ResponseWriter, r *http.Request) { exec.Command("sh", "-c", r.FormValue("q")).Run() }\n')
STD = 'package main\n\nfunc main() {}\n'


def test_tag_file_outside_the_build_is_analysed_named_and_does_not_degrade(tmp_path, monkeypatch):
    _write(tmp_path, "gen.go", "// Code generated by x. DO NOT EDIT.\n\npackage main\n\nfunc g() {}\n")
    _write(tmp_path, "main_test.go", "package main\n\nfunc TestX() {}\n")
    m = _scan(tmp_path, monkeypatch, {"main.go": STD, "reg_ent.go": ENT}, exclude=("reg_ent.go",))
    assert ("command", "request", "reg_ent.go", 10) in _sig(m)
    note = next(n for n in m.notes if "excluded from the build" in n)
    assert "reg_ent.go" in note and "routes are not listed" in note
    assert "gen.go" not in note and "main_test.go" not in note and "main.go," not in note
    assert m.degraded is None


def test_no_excluded_note_when_every_file_was_loaded(tmp_path, monkeypatch):
    m = _scan(tmp_path, monkeypatch, {"main.go": STD, "reg_ent.go": ENT})
    assert not any("excluded from the build" in n for n in m.notes)


# -- A3 ------------------------------------------------------------------------------

P5_WEB = ('package web\n\nimport (\n\t"example.test/app/models"\n\t"example.test/private/bus"\n'
          '\t"github.com/gin-gonic/gin"\n)\n\n'
          'func Get(c *gin.Context) {\n'                                                           # 9
          '\tbus.Publish("x")\n\tvar u models.User\n\tc.JSON(200, u)\n}\n')                       # 12
P5_MODELS = 'package models\n\ntype User struct {\n\tID uint\n\tPasswordHash string\n}\n'


def test_p5_response_of_a_struct_persisted_by_the_helper_side_is_not_lost(tmp_path, monkeypatch):
    st = dict(USER_STRUCT, fields=[{"name": "PasswordHash", "json": None, "json_hidden": False,
                                    "binding_hidden": False, "type_ref": None, "embedded": False}])
    m = _scan(tmp_path, monkeypatch, {"web/web.go": P5_WEB, "models/models.go": P5_MODELS,
                                              "go.mod": "module example.test/app\n\ngo 1.24\n"},
              limited=[_lim("example.test/app/web.Get", "web/web.go", 9, 13)], structs=[st])
    assert [(r.line, r.type) for r in m.facts.responses] == [(12, st["id"])]
    assert m.facts.structs[st["id"]].persisted is True


def test_struct_persisted_by_an_analysed_function_is_persisted_in_the_merged_facts(tmp_path, monkeypatch):
    web = ('package web\n\nimport (\n\t"example.test/private/bus"\n\t"github.com/gin-gonic/gin"\n'
           '\t"gorm.io/gorm"\n)\n\ntype Local struct {\n\tID uint\n\tPasswordHash string\n}\n\n'
           'func preload(db *gorm.DB) { var l Local; db.First(&l) }\n\n'                          # 15
           'func GetLocal(c *gin.Context) {\n\tbus.Publish("x")\n\tvar u Local\n\tc.JSON(200, u)\n}\n')   # 17
    m = _scan(tmp_path, monkeypatch, {"web/web.go": web},
              limited=[_lim("example.test/app/web.GetLocal", "web/web.go", 16, 20)])
    assert [r.line for r in m.facts.responses] == [19]
    assert all(s.persisted for s in m.facts.structs.values()) and m.facts.structs


def test_response_of_unresolved_type_with_nothing_persisted_has_a_null_type(tmp_path, monkeypatch):
    web = ('package web\n\nimport (\n\t"example.test/private/bus"\n\t"github.com/gin-gonic/gin"\n)\n\n'
           'func H(c *gin.Context, v any) {\n\tbus.Publish("x")\n\tc.JSON(200, v)\n}\n')
    m = _scan(tmp_path, monkeypatch, {"web/web.go": web},
              limited=[_lim("example.test/app/web.H", "web/web.go", 8, 11)])
    assert [(r.line, r.type) for r in m.facts.responses] == [(10, None)]


def test_pure_front_end_response_of_unresolved_type_has_a_null_type(tmp_path, monkeypatch):
    import json
    import jsonschema
    _write(tmp_path, "web.go", 'package web\n\nimport "github.com/gin-gonic/gin"\n\n'
                               'func H(c *gin.Context, v any) {\n\tc.JSON(200, v)\n}\n')
    doc = frontend_ts.extract_facts(tmp_path)
    assert [(r["line"], r["type"]) for r in doc["responses"]] == [(6, None)]
    jsonschema.validate(doc, json.loads(SCHEMA_PATH.read_text()))
    load_facts(doc)


# -- A4 ------------------------------------------------------------------------------

LIMITED_SRC = ('package main\n\nimport (\n\t"database/sql"\n\t"net/http"\n)\n\nvar db *sql.DB\n\n'
               'func limited(w http.ResponseWriter, r *http.Request) {\n'                           # 10
               '\tdb.Query("SELECT " + r.FormValue("a"))\n}\n')
LIM = _lim("example.test/app.limited", "main.go", 10, 12)


def test_object_extraction_failure_keeps_the_flows_and_names_the_functions(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise RecursionError("injected")
    monkeypatch.setattr(model.frontend_objects, "extract_objects", boom)
    m = _scan(tmp_path, monkeypatch, {"main.go": LIMITED_SRC}, limited=[LIM])
    assert ("sql", "request", "main.go", 11) in _sig(m)
    assert m.degraded == _INCOMPLETE
    assert any("object" in n and "failed" in n and "example.test/app.limited (main.go:10)" in n for n in m.notes)


def test_flow_failure_keeps_the_objects_and_names_the_functions(tmp_path, monkeypatch):
    from tests.test_go_model_objects import LIM as OLIM, SRC
    def boom(*a, **k):
        raise RuntimeError("kaput")
    monkeypatch.setattr(model.frontend_taint, "analyze_scan", boom)
    m = _scan(tmp_path, monkeypatch, {"main.go": SRC}, limited=[_lim(OLIM, "main.go", 16, 20)])
    assert [r.line for r in m.facts.responses] == [19]
    assert m.degraded == _INCOMPLETE
    assert any("flow" in n and "failed" in n and f"{OLIM} (main.go:16)" in n for n in m.notes)


def test_pure_front_end_names_a_declaration_whose_objects_cannot_be_read(tmp_path, monkeypatch):
    from tests.test_go_model_objects import SRC
    def boom(*a, **k):
        raise ValueError("injected")
    monkeypatch.setattr(frontend_objects, "_visit_call", boom)
    _write(tmp_path, "main.go", SRC)
    doc = frontend_ts.extract_facts(tmp_path)
    got = {(x["file"], x["start_line"], x["reason"]) for x in doc["limited_functions"]}
    assert ("main.go", 16, "analysis failed") in got and ("main.go", 22, "analysis failed") in got


def test_pure_front_end_object_failure_as_a_whole_keeps_the_flows(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise RecursionError("injected")
    monkeypatch.setattr(frontend_ts, "extract_objects", boom)
    _write(tmp_path, "main.go", LIMITED_SRC)
    doc = frontend_ts.extract_facts(tmp_path)
    assert [f["sink"]["line"] for f in doc["flows"]] == [11]
    assert [x["start_line"] for x in doc["limited_functions"]] == [10]


# -- A5 ------------------------------------------------------------------------------

def test_limited_note_names_ten_functions_then_counts_the_rest(tmp_path, monkeypatch):
    src = 'package main\n\n' + "".join(f"func g{i:02d}() {{\n\tprintln({i})\n}}\n\n" for i in range(12))
    lims = [_lim(f"example.test/app.g{i:02d}", "main.go", 3 + 4 * i, 5 + 4 * i) for i in range(12)]
    m = _scan(tmp_path, monkeypatch, {"main.go": src}, limited=lims)
    note = next(n for n in m.notes if n.startswith("taint limited"))
    assert note.startswith("taint limited to single functions for 12 function(s) in: .")
    assert "example.test/app.g00 (main.go:3)" in note and "example.test/app.g09 (main.go:39)" in note
    assert "g10" not in note and "and 2 more" in note
    assert "not followed" in note


def test_limited_note_names_a_single_function_with_file_and_line(tmp_path, monkeypatch):
    m = _scan(tmp_path, monkeypatch, {"main.go": LIMITED_SRC}, limited=[LIM])
    note = next(n for n in m.notes if n.startswith("taint limited"))
    assert "example.test/app.limited (main.go:10)" in note and "for 1 function(s) in: ." in note


# ======================================================================================
# Fix round 2, part A: only a reported helper flow may replace an unproven one
# ======================================================================================

# -- R1, R2: the predicate ------------------------------------------------------------

def _flow(cls, kind):
    doc = _helper_doc()
    doc["flows"] = [_hflow(cls, "a.go", 1, kind=kind)]
    return load_facts(doc).flows[0]


@pytest.mark.parametrize("cls,kind,expect", [
    ("sql", "request", True), ("command", "request", True), ("xss_html", "request", True),
    ("log", "request", True), ("ssrf", "request", True),
    ("model_write", "request", False),      # no rule reports a model_write flow on its own
    ("object_id", "request", False),        # the object rules decide, and the class is in the key
    ("sql", "outbound", False),             # an outbound value into a class the rules do not report
    ("ssrf", "outbound", False),
    ("sql", "unproven", False), ("sql", "identity", False),
])
def test_r1_r2_only_a_request_flow_of_a_reported_class_replaces_an_unproven_one(cls, kind, expect):
    assert model._replaces_unproven(_flow(cls, kind)) is expect


def test_r1_r2_reported_classes_are_the_ones_the_taint_rules_report():
    from languages.go import rules_taint
    assert model._REPORTED_REQUEST_CLASSES == frozenset(rules_taint._RULES)


R1_SRC = ('package repo\n\nimport (\n\t"net/http"\n\n\t"gorm.io/gorm"\n)\n\nvar DB *gorm.DB\n\n'
          'func Save[T any](v *T) { DB.Create(v) }\n\n'                                           # 11
          'func Fetch(u string) { http.Get(u) }\n')                                              # 13


def test_r1_generic_write_with_a_helper_model_write_flow_stays_unproven(tmp_path, monkeypatch):
    m = _scan(tmp_path, monkeypatch, {"repo/repo.go": R1_SRC},
              flows=[_hflow("model_write", "repo/repo.go", 11, ftype="example.test/app/models.Safe")])
    assert ("model_write", "unproven", "repo/repo.go", 11) in _sig(m)


def test_r2_outbound_helper_flow_does_not_hide_an_unproven_ssrf(tmp_path, monkeypatch):
    m = _scan(tmp_path, monkeypatch, {"repo/repo.go": R1_SRC},
              flows=[_hflow("ssrf", "repo/repo.go", 13, kind="outbound")])
    assert ("ssrf", "unproven", "repo/repo.go", 13) in _sig(m)


def test_r1_object_id_helper_flow_is_not_in_the_filter_key():
    # an unproven flow is never an object_id flow, so nothing of that class can be hidden by the filter
    assert model._replaces_unproven(_flow("object_id", "request")) is False


# -- R3: the unproven candidate next to request taint ------------------------------------

R3_SRC = ('package main\n\nimport (\n\t"net/http"\n\t"os/exec"\n\n\t"example.test/app/lim"\n)\n\n'
          'func pick(s string) string { return lim.Current() }\n\n'                                # 10
          'func A(w http.ResponseWriter, r *http.Request) {\n'                                    # 12
          '\texec.Command("sh", "-c", pick(r.FormValue("k"))).Run()\n}\n\n'                       # 13
          'func B(w http.ResponseWriter, r *http.Request) {\n'                                    # 16
          '\tcmd := r.FormValue("k")\n\tcmd = lim.Current()\n'
          '\texec.Command("sh", "-c", cmd).Run()\n}\n')                                           # 19
R3_LIM = 'package lim\n\nimport "example.test/private/bus"\n\nvar last string\n\nfunc Current() string { bus.Publish("x"); return last }\n'


def test_r3_unproven_candidate_is_kept_next_to_request_taint_in_a_non_limited_function(tmp_path, monkeypatch):
    m = _scan(tmp_path, monkeypatch, {"main.go": R3_SRC, "lim/lim.go": R3_LIM},
              limited=[_lim("example.test/app/lim.Current", "lim/lim.go", 7, 7)])
    got = _sig(m, "unproven")
    assert ("command", "unproven", "main.go", 19) in got
    assert ("command", "unproven", "main.go", 13) in got


def test_r3_pure_front_end_scan_gains_no_unproven_duplicate(tmp_path):
    _write(tmp_path, "main.go", R3_SRC)
    _write(tmp_path, "lim/lim.go", R3_LIM)
    flows = frontend_taint.extract_flows(tmp_path)
    assert [f["source"]["kind"] for f in flows if f["sink"]["line"] == 19] == ["request"]


R3_WRITE = ('package repo\n\nimport (\n\t"encoding/json"\n\t"net/http"\n\n\t"gorm.io/gorm"\n)\n\nvar DB *gorm.DB\n\n'
            'type U struct{ Role string }\n\n'
            'func Save(w http.ResponseWriter, r *http.Request, p *U) {\n'                          # 14
            '\tvar u U\n\tjson.NewDecoder(r.Body).Decode(&u)\n\tu = *p\n\tDB.Create(&u)\n}\n')       # 18


def test_r3_model_write_of_a_bound_value_also_gets_the_unproven_candidate(tmp_path, monkeypatch):
    m = _scan(tmp_path, monkeypatch, {"repo/repo.go": R3_WRITE})
    assert ("model_write", "unproven", "repo/repo.go", 18) in _sig(m)


# -- R4: receivers and fields ---------------------------------------------------------

R4_SRC = ('package repo\n\nimport "gorm.io/gorm"\n\nvar DB *gorm.DB\n\n'
          'type Inner struct{ Role string }\n\n'
          'type Rec struct {\n\tInner Inner\n\tRole  string\n}\n\n'                                # 9
          'func (u *Rec) Ptr() { DB.Create(u) }\n\n'                                              # 15
          'func (u Rec) Val() { DB.Create(&u) }\n\n'                                              # 17
          'func (u *Rec) Star() { DB.Create(*u) }\n\n'                                            # 19
          'func (u *Rec) Field() { DB.Create(u.Inner) }\n\n'                                      # 21
          'func Param(u *Rec) { DB.Create(u.Inner) }\n\n'                                         # 23
          'type Repo[T any] struct{ x int }\n\n'
          'func (r *Repo[T]) Gen(v *T) { DB.Create(v) }\n\n'                                      # 27
          'func (r Repo[T]) GenRecv() { DB.Create(&r) }\n\n'                                      # 29
          'var Shared Rec\n\n'
          'func Pkg() { DB.Create(&Shared) }\n')                                                 # 33


def test_r4_receiver_parameter_and_field_writes_are_unproven_model_writes(tmp_path):
    _write(tmp_path, "repo.go", R4_SRC)
    got = sorted((f["sink"]["line"], f["source"]["kind"]) for f in frontend_taint.extract_flows(tmp_path)
                 if f["class"] == "model_write")
    assert got == [(n, "unproven") for n in (14, 16, 18, 20, 22, 26, 28, 32)]


def test_r4_qualified_package_variable_is_an_unproven_model_write(tmp_path):
    _write(tmp_path, "lim/lim.go", 'package lim\n\ntype Rec struct{ Role string }\n\nvar Last Rec\n')
    _write(tmp_path, "repo/repo.go", 'package repo\n\nimport (\n\t"gorm.io/gorm"\n\n\t"example.test/app/lim"\n)\n\n'
                                     'var DB *gorm.DB\n\nfunc Save() { DB.Create(&lim.Last) }\n')
    got = [(f["sink"]["file"], f["sink"]["line"], f["source"]["kind"]) for f in frontend_taint.extract_flows(tmp_path)
           if f["class"] == "model_write"]
    assert got == [("repo/repo.go", 11, "unproven")]


# -- R5: excluded files, per file -------------------------------------------------------

R5_VAR = ('package tagged\n\nimport (\n\t"net/http"\n\t"os/exec"\n)\n\n'
          'var Run = func(w http.ResponseWriter, r *http.Request) {\n'                             # 8
          '\texec.Command("sh", "-c", r.FormValue("q")).Run()\n}\n')                                # 9


def test_r5_file_with_only_a_package_variable_is_excluded_named_and_kept(tmp_path, monkeypatch):
    m = _scan(tmp_path, monkeypatch, {"main.go": STD, "tagged/a_windows.go": R5_VAR})
    assert ("command", "request", "tagged/a_windows.go", 9) in _sig(m)
    note = next(n for n in m.notes if "excluded from the build" in n)
    assert "tagged/a_windows.go" in note and "main.go" not in note


def test_r5_file_with_a_known_function_is_not_excluded(tmp_path, monkeypatch):
    src = R5_VAR + '\nfunc Other() {}\n'
    m = _scan(tmp_path, monkeypatch, {"main.go": STD, "tagged/b.go": src})
    assert not any("excluded from the build" in n for n in m.notes)
    assert ("command", "request", "tagged/b.go", 9) not in _sig(m)


def test_r5_file_known_only_by_a_limited_init_entry_is_not_excluded(tmp_path, monkeypatch):
    m = _scan(tmp_path, monkeypatch, {"main.go": STD, "tagged/b.go": R5_VAR},
              limited=[_lim("example.test/app/tagged.init", "tagged/b.go", 8, 10)])
    assert not any("excluded from the build" in n for n in m.notes)


# -- R6: a failure in the other functions ------------------------------------------------

def test_r6_failed_declaration_among_the_other_functions_is_named_and_degrades(tmp_path, monkeypatch):
    real = frontend_taint.DeclAnalyzer.solve

    def boom(self):
        if self.fn_id and self.fn_id.endswith("SQLDirect"):
            raise RecursionError("injected")
        return real(self)
    monkeypatch.setattr(frontend_taint.DeclAnalyzer, "solve", boom)
    m = _scan(tmp_path, monkeypatch, {"repo/repo.go": REPO, "web/web.go": WEB}, limited=[WEB_LIM])
    assert m.degraded == _INCOMPLETE
    note = next(n for n in m.notes if "could not analyse" in n)
    assert "SQLDirect@10 (repo/repo.go:10)" in note


def test_r6_work_cap_declaration_keeps_its_conservative_flows_and_does_not_degrade(tmp_path, monkeypatch):
    real = frontend_taint.DeclAnalyzer.solve

    def cap(self):
        if self.fn_id and self.fn_id.endswith("SQLDirect"):
            raise frontend_taint._WorkCap()
        return real(self)
    monkeypatch.setattr(frontend_taint.DeclAnalyzer, "solve", cap)
    m = _scan(tmp_path, monkeypatch, {"repo/repo.go": REPO, "web/web.go": WEB}, limited=[WEB_LIM])
    assert ("sql", "unproven", "repo/repo.go", 10) in _sig(m)
    assert m.degraded is None


# -- R7: a response struct with a hidden field ---------------------------------------

R7_ENV = ('package web\n\nimport "github.com/gin-gonic/gin"\n\n'
          'type Env struct {\n\tCode int\n\tData any\n}\n\n'                                       # 5
          'func load() any { return nil }\n\n'
          'func H(c *gin.Context) {\n\tc.JSON(200, Env{Code: 1, Data: load()})\n}\n')               # 12,13


def _resp(doc):
    return sorted(((r["line"], r["type"]) for r in doc["responses"]), key=lambda x: (x[0], x[1] or ""))


def test_r7_pure_front_end_struct_with_an_any_field_also_gives_a_null_type_response(tmp_path):
    _write(tmp_path, "web.go", R7_ENV)
    got = _resp(frontend_ts.extract_facts(tmp_path))
    assert (13, None) in got and any(l == 13 and t and t.endswith("Env") for l, t in got)


@pytest.mark.parametrize("fields,hidden", [
    ("V any", True), ("V interface{ M() }", True), ("V error", False), ("V string", False),
    ("V []any", True), ("V map[string]any", True), ("V *any", True), ("V func()", False),
    ("V T", True),                                  # a type parameter of the struct
    ("V Named", True),                              # a named interface
    ("V Plain", False),
])
def test_r7_field_types_that_hide_a_value(tmp_path, fields, hidden):
    tp = "[T any]" if fields == "V T" else ""
    ty = "[int]" if fields == "V T" else ""
    src = ('package web\n\nimport "github.com/gin-gonic/gin"\n\n'
           'type Named interface{ M() }\n\ntype Plain struct{ N int }\n\n'
           f'type Env{tp} struct {{\n\t{fields}\n}}\n\n'
           f'func H(c *gin.Context) {{\n\tc.JSON(200, Env{ty}{{}})\n}}\n')
    _write(tmp_path, "web.go", src)
    got = _resp(frontend_ts.extract_facts(tmp_path))
    line = next(i for i, t in enumerate(src.split("\n"), 1) if "c.JSON" in t)
    assert ((line, None) in got) is hidden


def _chain(depth_of_any):
    names = ["Root", "L1", "L2", "L3", "L4"]
    out = ""
    for i, n in enumerate(names):
        body = "V any" if i == depth_of_any else (f"Next {names[i + 1]}" if i + 1 < len(names) else "N int")
        out += f"type {n} struct {{\n\t{body}\n}}\n\n"
    return ('package web\n\nimport "github.com/gin-gonic/gin"\n\n' + out
            + 'func H(c *gin.Context) {\n\tvar r Root\n\tc.JSON(200, r)\n}\n')


@pytest.mark.parametrize("depth,hidden", [(0, True), (2, True), (3, True), (4, False)])
def test_r7_hidden_field_is_followed_three_levels_down(tmp_path, depth, hidden):
    _write(tmp_path, "web.go", _chain(depth))
    got = _resp(frontend_ts.extract_facts(tmp_path))
    assert any(t is None for _l, t in got) is hidden


def test_r7_limited_function_gets_the_null_type_response_too(tmp_path, monkeypatch):
    m = _scan(tmp_path, monkeypatch, {"web/web.go": R7_ENV.replace("package web", "package web")},
              limited=[_lim("example.test/app/web.H", "web/web.go", 12, 14)])
    assert any(r.line == 13 and r.type is None for r in m.facts.responses)


# -- Fix 1, B3: functions of generated files are named in a note of their own and do not degrade the scan

GEN_SRC = ('// Code generated by a tool. DO NOT EDIT.\n\npackage main\n\n'
           'type Msg struct{}\n\nfunc (m *Msg) Reset() { *m = Msg{} }\n\nfunc (m *Msg) String() string { return "" }\n')


def test_generated_file_functions_get_their_own_note_and_do_not_degrade(tmp_path, monkeypatch):
    m = _scan(tmp_path, monkeypatch, {"main.go": LIMITED_SRC, "msg.pb.go": GEN_SRC}, limited=[
        LIM, _lim("example.test/app.Msg.Reset", "msg.pb.go", 7, 7), _lim("example.test/app.Msg.String", "msg.pb.go", 9, 9)])
    assert m.degraded is None
    assert any(n.startswith("generated, not analysed: 2 function(s) in ") and "msg.pb.go" in n for n in m.notes)
    assert not any("could not analyse" in n or "msg.pb.go" in n and "limited_functions" in n for n in m.notes)
    assert ("sql", "request", "main.go", 11) in _sig(m)
    assert not any("msg.pb.go" in n for n in m.notes if n.startswith("taint limited"))


def test_a_failed_function_in_a_normal_file_still_degrades_next_to_a_generated_one(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise RecursionError("injected")
    monkeypatch.setattr(model.frontend_objects, "extract_objects", boom)
    m = _scan(tmp_path, monkeypatch, {"main.go": LIMITED_SRC, "msg.pb.go": GEN_SRC},
              limited=[LIM, _lim("example.test/app.Msg.Reset", "msg.pb.go", 7, 7)])
    assert m.degraded == _INCOMPLETE
    assert any(n.startswith("generated, not analysed: 1 function(s)") for n in m.notes)


def test_an_unreadable_or_marker_free_file_is_not_called_generated(tmp_path, monkeypatch):
    m = _scan(tmp_path, monkeypatch, {"main.go": LIMITED_SRC}, limited=[LIM, _lim("example.test/app.gone", "gone.go", 3, 4)])
    assert m.degraded == _INCOMPLETE and not any(n.startswith("generated") for n in m.notes)
