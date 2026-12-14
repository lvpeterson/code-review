"""Task 12 fix 3, part A: the degraded object facts judge imported types and end on recursive ones.

B1: a field whose type comes from another package is judged (module package: followed; other non-standard package or
unresolvable: hidden; standard library: hidden only for the types that can hold anything). B3: an unproven framework
origin is skipped at a sink only when the value was read through a catalog request source. B5: every named type is
tracked and a failure in judging one type means hidden. A-noise: a function-less file is named as excluded only with a
build constraint or when it gave a flow or a response."""
from pathlib import Path

import pytest

from languages.go import frontend_objects, frontend_taint, model
from languages.go.frontend_objects import extract_objects
from languages.go.frontend_taint import analyze_scan
from tests.test_go_boundary import STD, _scan
from tests.test_go_routes import _write

DOM = ('package dom\n\nimport "time"\n\n'
       'type Entity struct {\n\tID   int\n\tData any\n}\n\n'                                            # 5
       'type Payload struct {\n\tData any\n}\n\n'
       'type Plain struct {\n\tN  int\n\tAt time.Time\n}\n\n'
       'type Any = any\n\ntype Alias = Plain\n\n'
       'type Box[T any] struct {\n\tV T\n}\n\n'
       'type Names []string\n\n'
       'type Rows []Entity\n\n'
       'type Tree map[string]Tree\n\n'
       'type Wrap struct {\n\tKids Tree\n}\n\n'
       'type Fine struct {\n\tPlain Plain\n\tNames Names\n}\n')

HEAD = ('package web\n\nimport (\n\t"container/list"\n\t"database/sql"\n\t"encoding/json"\n\t"sync"\n'
        '\t"sync/atomic"\n\t"time"\n\n\t"example.test/app/dom"\n\t"github.com/gin-gonic/gin"\n'
        '\t"github.com/google/uuid"\n\t"gorm.io/gorm"\n\t"corp/kit"\n)\n\n'
        'var _ = []any{time.Now, list.New, sql.Open, json.Marshal, sync.NewCond, atomic.AddInt32, dom.Entity{}, '
        'gin.New, uuid.New, gorm.Open, kit.X}\n\n')


def _hidden(tmp_path, field, extra="", dom=DOM):
    src = HEAD + extra + f'type Env struct {{\n\t{field}\n}}\n\nfunc H(c *gin.Context) {{\n\tc.JSON(200, Env{{}})\n}}\n'
    _write(tmp_path, "web/web.go", src)
    _write(tmp_path, "dom/dom.go", dom)
    _write(tmp_path, "go.mod", "module example.test/app\n\ngo 1.24\n")
    _structs, responses = extract_objects(tmp_path)
    return any(r["type"] is None for r in responses if r["function"].endswith("H"))


@pytest.mark.parametrize("field", [
    "V dom.Entity", "V dom.Payload", "V *dom.Payload", "V []dom.Entity", "V map[string]dom.Entity", "dom.Payload",
    "dom.Entity", "V dom.Any", "V dom.Rows", "V dom.Box[int]", "V gin.H",
    "V kit.Env", "V zz.Thing", "V []*dom.Entity", "V [2]dom.Entity", "V dom.Missing",
    "V json.RawMessage", "V sql.Null[any]", "V sync.Map", "V atomic.Value", "V list.List", "V []sync.Map",
])
def test_b1_field_types_from_other_packages_that_hide_a_value(tmp_path, field):
    assert _hidden(tmp_path, field) is True


@pytest.mark.parametrize("field", [
    "V dom.Plain", "V *dom.Plain", "V []dom.Plain", "V map[string]dom.Plain", "dom.Plain", "V dom.Alias",
    "V dom.Names", "V dom.Fine", "V dom.Wrap", "V time.Time", "V uuid.UUID", "V gorm.Model", "gorm.Model", "V sql.NullString", "V sql.Null[string]", "V []time.Duration",
    "V sync.Mutex", "V map[string][]string", "V *time.Time", "V json.Number",
])
def test_b1_ordinary_dto_fields_stay_quiet(tmp_path, field):
    assert _hidden(tmp_path, field) is False


def test_b1_an_unhandled_type_node_kind_is_hidden():
    class Stub:
        type = "some_future_type_node"
        named_children = ()

        def child_by_field_name(self, _n):
            return None
    ob = frontend_objects._Objects(frontend_taint.Index([]))
    assert ob._type_hidden(Stub(), None, frontend_taint.PkgInfo("."), set(), 0, set()) is True


# -- B5 ------------------------------------------------------------------------------

REC = ('package main\n\nimport "github.com/gin-gonic/gin"\n\n'
       'type Tree map[string]Tree\n\ntype List []List\n\ntype Ptr *Ptr\n\ntype Fn func() Fn\n\n'
       'type A struct{ B *B }\n\ntype B struct{ A []A }\n\n'
       'type Menu struct {\n\tName string\n\tKids Tree\n\tL    List\n\tP    Ptr\n\tF    Fn\n\tA    A\n}\n\n'
       'type Plain struct{ N int }\n\n'
       'func H(c *gin.Context) {\n\tc.JSON(200, Menu{})\n}\n\n'
       'func Q(c *gin.Context) {\n\tc.JSON(200, Plain{})\n}\n')


def test_b5_recursive_named_types_of_any_kind_do_not_crash_and_keep_the_other_responses(tmp_path):
    _write(tmp_path, "main.go", REC)
    failed: list = []
    _s, responses = extract_objects(tmp_path, failed=failed)
    assert failed == []
    assert sorted((r["function"][2:], r["type"]) for r in responses) == \
        [("H", "..Menu"), ("Q", "..Plain")]                         # recursion alone hides nothing


def test_b5_a_failure_while_judging_one_type_means_hidden_and_the_rest_survive(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", REC)
    real = frontend_objects._Objects._struct_hidden

    def boom(self, sid, depth, seen):
        if sid[1] == "Menu":
            raise RecursionError("deep")
        return real(self, sid, depth, seen)
    monkeypatch.setattr(frontend_objects._Objects, "_struct_hidden", boom)
    failed: list = []
    structs, responses = extract_objects(tmp_path, failed=failed)
    got = sorted(((r["function"][2:], r["type"]) for r in responses), key=lambda x: (x[0], x[1] or ""))
    assert got == [("H", None), ("H", "..Menu"), ("Q", "..Plain")]
    assert any(s["name"] == "Plain" for s in structs)


# -- B3 ------------------------------------------------------------------------------

B3 = ('package main\n\nimport (\n\t"context"\n\t"fmt"\n\t"net/http"\n\n\t"github.com/gin-gonic/gin"\n\t"gorm.io/gorm"\n)\n\n'
      'var DB *gorm.DB\n\n'
      'func Store(c *gin.Context) {\n\tt := c.Query("tenant")\n\tif t != "" {\n\t\treturn\n\t}\n'     # 14..18
      '\tt = c.GetString("dir")\n\tDB.Raw("SELECT " + t)\n}\n\n'                                       # 19,20
      'func CtxVal(r *http.Request) {\n\tt := r.FormValue("a")\n\tif t != "" {\n\t\treturn\n\t}\n'     # 23..
      '\tt, _ = r.Context().Value("k").(string)\n\tDB.Raw("SELECT " + t)\n}\n\n'                       # 27,28
      'func Hdr(h http.Header, r *http.Request) {\n\tt := r.FormValue("a")\n\tif t != "" {\n\t\treturn\n\t}\n'
      '\tt = h.Get("X")\n\tDB.Raw("SELECT " + t)\n}\n\n'                                               # 36,37
      'func Resp(p *http.Response, r *http.Request) {\n\tt := r.FormValue("a")\n\tif t != "" {\n\t\treturn\n\t}\n'
      '\tt = p.Status\n\tDB.Raw("SELECT " + t)\n}\n\n'                                                  # 44,45
      'func Handle(g *gorm.DB, r *http.Request) {\n\tt := r.FormValue("a")\n\tif t != "" {\n\t\treturn\n\t}\n'
      '\tvar s string\n\tg.Raw("x").Scan(&s)\n\tt = s\n\tDB.Raw("SELECT " + t)\n}\n\n'                   # 53..
      'func Plain(c *gin.Context) {\n\tq := c.Query("q")\n\tDB.Raw("SELECT " + q)\n}\n\n'
      'func Both(c *gin.Context, r *http.Request) {\n\tDB.Raw("SELECT " + c.Query("a") + r.FormValue("b"))\n}\n\n'
      'func Field(r *http.Request) {\n\tp := r.Method\n\tDB.Raw("SELECT " + p)\n}\n\n'
      'func Passed(c *gin.Context, r *http.Request) {\n\tDB.Raw(c.Query(fmt.Sprint(r)))\n}\n\n'
      'var _ = context.Background\n')


def _unproven(tmp_path, src):
    _write(tmp_path, "main.go", src)
    flows = analyze_scan(tmp_path, None, None, None, True)[0]
    return sorted((f["sink"]["line"], f["source"]["kind"]) for f in flows)


def _line(src, text):
    return next(i for i, t in enumerate(src.split("\n"), 1) if text in t)


@pytest.mark.parametrize("anchor", ['t = c.GetString("dir")', 't, _ = r.Context().Value', 't = h.Get("X")',
                                    't = p.Status', 't = s'])
def test_b3_a_value_not_read_through_a_request_source_keeps_its_unproven_candidate(tmp_path, anchor):
    got = _unproven(tmp_path, B3)
    sink = _line(B3, anchor) + 1
    assert (sink, "unproven") in got
    assert (sink, "request") in got


def test_b3_plain_handlers_that_read_the_request_stay_with_the_request_flow_only(tmp_path):
    got = _unproven(tmp_path, B3)
    for text in ('q := c.Query("q")', 'c.Query("a")', 'p := r.Method'):
        ln = _line(B3, text)
        assert {k for (l, k) in got if l in (ln, ln + 1)} == {"request"}, text


def test_b3_an_unproven_parameter_only_passed_into_a_source_read_is_kept(tmp_path):
    got = _unproven(tmp_path, B3)
    ln = _line(B3, "c.Query(fmt.Sprint(r))")
    assert (ln, "unproven") in got and (ln, "request") in got


# -- A-noise -------------------------------------------------------------------------

def _excluded(m):
    return next((n for n in m.notes if "excluded from the build" in n), "")


def test_a_noise_a_plain_file_with_only_package_variables_is_not_named(tmp_path, monkeypatch):
    m = _scan(tmp_path, monkeypatch, {"main.go": STD, "errors.go": 'package main\n\nimport "errors"\n\n'
                                      'var ErrX = errors.New("x")\n'})
    assert "errors.go" not in _excluded(m)


@pytest.mark.parametrize("name,src", [
    ("c.go", '//go:build ignore\n\npackage main\n\nvar X = 1\n'),
    ("d.go", '// +build linux\n\npackage main\n\nvar X = 1\n'),
    ("e_windows.go", 'package main\n\nvar X = 1\n'),
    ("f_linux_arm64.go", 'package main\n\nvar X = 1\n'),
    ("g.go", 'package main\n\n/*\n#include <stdio.h>\n*/\nimport "C"\n\nvar X = 1\n'),
])
def test_a_noise_a_file_with_a_build_constraint_is_named(tmp_path, monkeypatch, name, src):
    m = _scan(tmp_path, monkeypatch, {"main.go": STD, name: src})
    assert name in _excluded(m)


def test_a_noise_a_function_less_file_that_gave_a_response_is_named(tmp_path, monkeypatch):
    src = ('package main\n\nimport "github.com/gin-gonic/gin"\n\n'
           'var H = func(c *gin.Context) {\n\tc.JSON(200, T{})\n}\n\ntype T struct{ V any }\n')
    m = _scan(tmp_path, monkeypatch, {"main.go": STD, "vars.go": src})
    assert "vars.go" in _excluded(m)


# -- fix 4: context values and dotless module paths ----------------------------------

CTX = ('package main\n\nimport (\n\t"context"\n\t"database/sql"\n\t"net/http"\n)\n\n'
       'var DB *sql.DB\n\n'
       'func List(ctx context.Context) {\n'                                                       # 11
       '\tschema, _ := ctx.Value("schema").(string)\n\tDB.Query("SELECT * FROM " + schema + ".t")\n}\n\n'   # 12,13
       'func Derived(ctx context.Context) {\n\tc2 := context.WithValue(ctx, "k", "v")\n'
       '\ts, _ := c2.Value("schema").(string)\n\tDB.Query("SELECT * FROM " + s)\n}\n\n'              # 18,19
       'func Quiet(ctx context.Context) {\n\tDB.QueryContext(ctx, "SELECT 1")\n}\n\n'
       'func Quiet2(ctx context.Context) {\n\tc2, cancel := context.WithCancel(ctx)\n\tdefer cancel()\n'
       '\tDB.QueryContext(c2, "SELECT 1")\n}\n\n'
       'func main() {}\n')


def test_fix4_a_context_value_is_an_unproven_origin_and_the_context_itself_stays_clean(tmp_path):
    got = _unproven(tmp_path, CTX)
    assert (_line(CTX, 'DB.Query("SELECT * FROM " + schema'), "unproven") in got
    assert (_line(CTX, 'DB.Query("SELECT * FROM " + s)'), "unproven") in got
    for text in ('DB.QueryContext(ctx,', 'DB.QueryContext(c2,'):
        ln = _line(CTX, text)
        assert not [k for (l, k) in got if l == ln], text


MOD = {"go.mod": "module myapp\n\ngo 1.22\n",
       "resp/r.go": 'package resp\n\ntype Envelope struct {\n\tData any\n}\n\n'
                    'func OK(v any) Envelope { return Envelope{Data: v} }\n',
       "dom/d.go": 'package dom\n\ntype User struct {\n\tID int\n\tPasswordHash string\n}\n',
       "main.go": 'package main\n\nimport (\n\t"fmt"\n\t"strings"\n\n\t"example.test/private/bus"\n'
                  '\t"github.com/gin-gonic/gin"\n\t"myapp/dom"\n\t"myapp/resp"\n)\n\n'
                  'func load() *dom.User { return &dom.User{} }\n\n'
                  'func A1(c *gin.Context) { bus.P(1); c.JSON(200, resp.OK(load())) }\n'
                  'func S1(c *gin.Context) { bus.P(1); c.JSON(200, strings.Split("a", "b")) }\n'
                  'func S2(c *gin.Context) { bus.P(1); c.JSON(200, fmt.Sprint(1)) }\n'
                  'func main() { g := gin.New(); g.GET("/a", A1); g.GET("/s", S1); g.GET("/t", S2); g.GET("/u", S3) }\n'}


@pytest.mark.parametrize("module", ["myapp", "net"])
def test_fix4_a_result_of_a_dotless_module_package_is_not_a_standard_library_result(tmp_path, module):
    for name, src in MOD.items():
        _write(tmp_path, name, src.replace("myapp", module))
    _structs, responses = extract_objects(tmp_path)
    by = {r["function"].split(".")[-1]: r for r in responses}
    assert by["A1"]["type"] is None                 # resp.OK(load()) hides the user behind an envelope
    assert not {"S1", "S2"} & set(by)         # standard-library results only: no response fact, stays quiet


STATE = {"go.mod": "module myapp\n\ngo 1.22\n",
         "state/s.go": 'package state\n\nvar Cmd string\n',
         "lim/l.go": 'package lim\n\nimport (\n\t"net/http"\n\n\t"example.test/private/bus"\n\t"myapp/state"\n)\n\n'
                     'func Set(w http.ResponseWriter, r *http.Request) { bus.P(1); state.Cmd = r.FormValue("c") }\n',
         "main.go": 'package main\n\nimport (\n\t"net/http"\n\t"os"\n\t"os/exec"\n\n\t"myapp/lim"\n\t"myapp/state"\n)\n\n'
                    'func Run(w http.ResponseWriter, r *http.Request) {\n\texec.Command("sh", "-c", state.Cmd).Run()\n'
                    '\texec.Command("sh", "-c", os.Args[0]).Run()\n}\n\n'
                    'func main() {\n\thttp.HandleFunc("/s", lim.Set)\n\thttp.HandleFunc("/r", Run)\n}\n'}


@pytest.mark.parametrize("module", ["myapp", "net"])      # a module named like a standard-library root
def test_fix4_a_package_variable_of_a_dotless_module_package_is_followed(tmp_path, module):
    for name, src in STATE.items():
        _write(tmp_path, name, src.replace("myapp", module))
    flows = analyze_scan(tmp_path, None, None, None, True)[0]
    assert any(f["sink"]["line"] == 13 for f in flows)
    assert not any(f["sink"]["line"] == 14 for f in flows)      # os.Args stays a standard-library variable


def test_fix4_is_std_and_an_import_that_resolves_to_a_scanned_package(tmp_path):
    from languages.go import frontend_common
    assert frontend_common._is_std("net/http") and frontend_common._is_std("os")
    assert not frontend_common._is_std("myapp/resp") and not frontend_common._is_std("corp/kit")


# -- Fix 1, B2: an unresolved response value is ONE type-less response per call, not one per stored struct

B2_SRC = '''package web

import (
	"encoding/json"
	"net/http"

	"gorm.io/gorm"
)

type User struct {
	ID       uint
	Password string `gorm:"column:password"`
}

type Note struct {
	ID    uint
	Token string `gorm:"column:token"`
}

var db *gorm.DB

func get() []User { return nil }

func Param(w http.ResponseWriter, r *http.Request, v interface{}) {
	json.NewEncoder(w).Encode(v)
}

func Appended(w http.ResponseWriter, r *http.Request) {
	us := append([]User{}, User{})
	json.NewEncoder(w).Encode(us)
}

func Sliced(w http.ResponseWriter, r *http.Request) {
	us := get()
	json.NewEncoder(w).Encode(us[1:])
}

func Made(w http.ResponseWriter, r *http.Request) {
	us := make([]Note, 0)
	db.Find(&us)
	json.NewEncoder(w).Encode(us)
}

func News(w http.ResponseWriter, r *http.Request) {
	n := new(Note)
	json.NewEncoder(w).Encode(n)
}

func Ranged(w http.ResponseWriter, r *http.Request) {
	for _, u := range get() {
		json.NewEncoder(w).Encode(u)
	}
}

func Mixed(w http.ResponseWriter, r *http.Request, v interface{}) {
	json.NewEncoder(w).Encode([]interface{}{v, User{}})
}
'''


def _b2(tmp_path):
    _write(tmp_path, "web/web.go", B2_SRC)
    _structs, responses = extract_objects(tmp_path)
    out: dict = {}
    for r in responses:
        out.setdefault(r["function"].rsplit(".", 1)[-1], []).append(r["type"])
    return out


def test_unresolved_response_value_is_one_typeless_response(tmp_path):
    got = _b2(tmp_path)
    assert got["Param"] == [None]


def test_easy_shapes_resolve_to_their_struct(tmp_path):
    got = _b2(tmp_path)
    assert got["Appended"] == ["web.User"] and got["Sliced"] == ["web.User"]
    assert got["Made"] == ["web.Note"] and got["News"] == ["web.Note"] and got["Ranged"] == ["web.User"]


def test_a_partly_resolved_value_keeps_its_struct_and_one_review(tmp_path):
    assert sorted(_b2(tmp_path)["Mixed"], key=str) == [None, "web.User"]


def test_a_struct_of_another_scanned_package_resolves(tmp_path):
    _write(tmp_path, "go.mod", "module example.test/app\n\ngo 1.24\n")
    _write(tmp_path, "models/models.go", 'package models\n\ntype User struct {\n\tID uint\n\tPass string `gorm:"column:p"`\n}\n\n'
           'type Note struct {\n\tID uint\n\tTok string `gorm:"column:t"`\n}\n')
    _write(tmp_path, "web/web.go", 'package web\n\nimport (\n\t"encoding/json"\n\t"net/http"\n\n\t"example.test/app/models"\n)\n\n'
           'func Get(w http.ResponseWriter, r *http.Request) {\n\tvar u []*models.User\n\tjson.NewEncoder(w).Encode(u)\n}\n')
    _structs, responses = extract_objects(tmp_path)
    assert [r["type"] for r in responses] == ["models.User"]
