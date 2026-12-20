"""Degraded Go front end: single-function taint flows and object facts (no types).

Every test asserts the exact flow set (class, source kind, sink line, argument, detail, via_unknown) so that a
dropped or invented flow fails it. A missing flow is the dangerous direction for a scanner, so most cases check
that a flow that cannot be disproved is kept, and a few check that proven-safe shapes give no flow.
"""
import json
from pathlib import Path

import jsonschema
import pytest

from languages.go.facts import SCHEMA_PATH, load_facts
from languages.go.frontend_objects import extract_objects
from languages.go.frontend_taint import analyze_scan, extract_flows
from languages.go.frontend_ts import extract_facts

FIXTURES = Path(__file__).parent / "fixtures" / "go" / "apps"


def _write(root, files):
    for name, content in files.items():
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


def _flows(tmp_path, files, **kw):
    _write(tmp_path, files)
    return extract_flows(tmp_path, **kw)


def _sig(flows, with_arg=False, with_unk=False):
    """Sorted (class, source kind, sink line[, arg][, via_unknown]) of every flow."""
    out = []
    for f in flows:
        row = (f["class"], f["source"]["kind"], f["sink"]["line"])
        if with_arg:
            row += (f["sink"]["arg"],)
        if with_unk:
            row += (f["via_unknown"],)
        out.append(row)
    return sorted(out)


def _go(imports, body):
    return "package main\n\nimport (\n" + imports + "\n)\n\n" + body + "\n"


# --------------------------------------------------------------------------
# one request flow per class and framework, with an aliased import

HTTP = '"net/http"'
CASES = {
    "sql": (HTTP + '\nstdsql "database/sql"', 'var db *stdsql.DB\nfunc h(w http.ResponseWriter, r *http.Request) {\n'
            '\tdb.Query("SELECT " + r.FormValue("a"))\n}', 10, 0, None, False),
    "command": (HTTP + '\nosx "os/exec"', 'func h(w http.ResponseWriter, r *http.Request) {\n'
                '\tosx.Command("sh", "-c", r.FormValue("a"))\n}', 9, 2, "shell", False),
    "nosql": (HTTP + '\n"context"\nmg "go.mongodb.org/mongo-driver/mongo"\n"go.mongodb.org/mongo-driver/bson"',
              'var coll *mg.Collection\nfunc h(w http.ResponseWriter, r *http.Request) {\n'
              '\tcoll.Find(context.Background(), bson.M{"$where": r.FormValue("a")})\n}', 12, 1, None, True),
    "ldap": (HTTP + '\nldapx "github.com/go-ldap/ldap/v3"', 'func h(w http.ResponseWriter, r *http.Request) {\n'
             '\tldapx.NewSearchRequest("dc=x", 2, 0, 0, 0, false, "(uid="+r.FormValue("a")+")", nil, nil)\n}',
             9, 6, None, False),
    "template": (HTTP + '\ntpl "html/template"', 'func h(w http.ResponseWriter, r *http.Request) {\n'
                 '\ttpl.New("x").Parse(r.FormValue("a"))\n}', 9, 0, None, True),
    "xss_html": (HTTP + '\ntpl "html/template"', 'func h(w http.ResponseWriter, r *http.Request) {\n'
                 '\t_ = tpl.HTML(r.FormValue("a"))\n}', 9, 0, None, False),
    "xss_context": (HTTP + '\ntpl "html/template"', 'func h(w http.ResponseWriter, r *http.Request) {\n'
                    '\t_ = tpl.JS(r.FormValue("a"))\n}', 9, 0, None, False),
    "xss_text_template": (HTTP + '\ntt "text/template"', 'var t *tt.Template\nfunc h(w http.ResponseWriter, '
                          'r *http.Request) {\n\tt.Execute(w, r.FormValue("a"))\n}', 10, 1, None, False),
    "xss_write": (HTTP + '\nf "fmt"', 'func h(w http.ResponseWriter, r *http.Request) {\n'
                  '\tf.Fprint(w, r.FormValue("a"))\n}', 9, 1, "content_type_unknown", False),
    "path": (HTTP + '\nosx "os"', 'func h(w http.ResponseWriter, r *http.Request) {\n\tosx.Open(r.FormValue("a"))\n}',
             9, 0, None, False),
    "redirect": (HTTP, 'func h(w http.ResponseWriter, r *http.Request) {\n'
                 '\thttp.Redirect(w, r, r.FormValue("a"), 302)\n}', 8, 2, None, False),
    "ssrf": ('hc "net/http"', 'func h(w hc.ResponseWriter, r *hc.Request) {\n\thc.Get(r.FormValue("a"))\n}',
             8, 0, None, False),
    "log": (HTTP + '\nlg "log"', 'func h(w http.ResponseWriter, r *http.Request) {\n'
            '\tlg.Printf("%s", r.FormValue("a"))\n}', 9, 1, None, False),
    "deser": (HTTP + '\nyml "gopkg.in/yaml.v2"', 'func h(w http.ResponseWriter, r *http.Request) {\n'
              '\tvar m map[string]interface{}\n\tyml.Unmarshal([]byte(r.FormValue("a")), &m)\n}', 10, 0, None, True),
}


@pytest.mark.parametrize("cls", sorted(CASES))
def test_request_flow_per_class_with_aliased_imports(tmp_path, cls):
    imports, body, line, arg, detail, unk = CASES[cls]
    flows = _flows(tmp_path, {"main.go": _go(imports, body)})
    assert [(f["class"], f["source"]["kind"], f["source"]["name"], f["sink"]["line"], f["sink"]["arg"],
             f["detail"], f["via_unknown"], f["resolution"]) for f in flows] == \
        [(cls, "request", "a", line, arg, detail, unk, "name")]


FRAMEWORKS = {
    "gin": ('g "github.com/gin-gonic/gin"', "func h(c *g.Context) {\n\tdb.Query(\"S\" + c.Query(\"a\"))\n}", "a"),
    "echo": ('"github.com/labstack/echo/v4"',
             "func h(c echo.Context) error {\n\tdb.Query(\"S\" + c.QueryParam(\"a\"))\n\treturn nil\n}", "a"),
    "fiber": ('fb "github.com/gofiber/fiber/v2"',
              "func h(c *fb.Ctx) error {\n\tdb.Query(\"S\" + c.Query(\"a\"))\n\treturn nil\n}", "a"),
}


@pytest.mark.parametrize("fw", sorted(FRAMEWORKS))
def test_request_flow_per_framework_with_aliased_imports(tmp_path, fw):
    imp, body, key = FRAMEWORKS[fw]
    flows = _flows(tmp_path, {"main.go": _go(imp + '\nstdsql "database/sql"', "var db *stdsql.DB\n" + body)})
    assert _sig(flows, True, True) == [("sql", "request", 10, 0, False)]
    assert flows[0]["source"]["name"] == key and flows[0]["source"]["kind"] == "request"


def test_chi_and_gorilla_path_params_are_request_and_object_id(tmp_path):
    chi = _go('"net/http"\n"github.com/go-chi/chi/v5"\nstdsql "database/sql"',
              'var db *stdsql.DB\nfunc h(w http.ResponseWriter, r *http.Request) {\n'
              '\tdb.Query("S" + chi.URLParam(r, "name"))\n}')
    mux = _go('"net/http"\ngm "github.com/gorilla/mux"\nstdsql "database/sql"',
              'var db *stdsql.DB\nfunc h(w http.ResponseWriter, r *http.Request) {\n'
              '\tdb.Query("S" + gm.Vars(r)["name"])\n}')
    for i, src in enumerate((chi, mux)):
        root = tmp_path / str(i)
        flows = _flows(root, {"main.go": src})
        # the path parameter is an object id: it also reaches a data-access call (identity unknown)
        assert _sig(flows) == [("object_id", "request", 11), ("sql", "request", 11)]
        assert {f["identity"] for f in flows if f["class"] == "object_id"} == {"unknown"}


def test_every_fact_is_resolved_by_name_and_has_a_source_and_hops_within_limit(tmp_path):
    flows = extract_flows(FIXTURES / "taint_sinks")
    assert flows
    for f in flows:
        assert f["resolution"] == "name"
        assert len(f["hops"]) <= 20
        assert f["source"]["file"] and f["sink"]["file"]
        assert f["class"] in ("object_id", "model_write") or f["identity"] is None


# --------------------------------------------------------------------------
# the Go fixture is the oracle: every flow the helper expects is also found here

def test_fixture_flows_are_a_superset_of_the_helper_expectation():
    root = FIXTURES / "taint_sinks"
    expected = json.loads((root / "expected_flows.json").read_text(encoding="utf-8"))
    got = {(f["class"], f["sink"]["file"], f["sink"]["line"]) for f in extract_flows(root)}
    want = {(f["class"], f["sink"]["file"], f["sink"]["line"]) for f in expected}
    assert want <= got
    assert len(want) == len(expected) == 26
    # and each expected flow keeps its class-specific detail where the syntax shows it
    by = {(f["class"], f["sink"]["file"], f["sink"]["line"]): f for f in extract_flows(root)}
    for e in expected:
        f = by[(e["class"], e["sink"]["file"], e["sink"]["line"])]
        if e["detail"] == "shell":
            assert f["detail"] == "shell"
        if e["detail"] == "content_type_unknown":
            assert f["detail"] == "content_type_unknown"


def test_fixture_safe_handlers_that_are_provable_give_no_flow():
    flows = extract_flows(FIXTURES / "taint_sinks")
    by_line = {(f["sink"]["file"], f["sink"]["line"], f["class"]) for f in flows}
    # SafeSQL binds a placeholder, SafeCommand and SafeSSRF use constants, SafeLDAP/SafeXSSHTML/SafePath sanitize,
    # SafeTextTemplate writes to os.Stdout, SafeLog parses an int, SafeOutbound binds a placeholder
    src = (FIXTURES / "taint_sinks" / "nethttp" / "handlers.go").read_text(encoding="utf-8").splitlines()
    safe_sinks = {"db.Query(\"SELECT id FROM users WHERE name = ?\", q)", "exec.Command(\"ping\", \"-c\", \"1\", \"localhost\")",
                  "http.Get(\"https://example.test/health\")", "tpl.Execute(os.Stdout, q)",
                  "log.Printf(\"login by %d\", q)", "db.Exec(\"DELETE FROM users WHERE name = ?\", string(b))"}
    checked = 0
    for i, text in enumerate(src, 1):
        if text.strip() in safe_sinks:
            checked += 1
            assert not [x for x in by_line if x[0] == "nethttp/handlers.go" and x[1] == i and x[2] != "object_id"], text
    assert checked == len(safe_sinks)


# --------------------------------------------------------------------------
# unproven flows

UNPROVEN = {
    "sql": ('stdsql "database/sql"', "var db *stdsql.DB\nfunc f(p string) {\n\tdb.Query(p)\n}", "db.Query(p)"),
    "command": ('osx "os/exec"', "func f(p string) {\n\tosx.Command(p)\n}", "osx.Command(p)"),
    "nosql": ('mg "go.mongodb.org/mongo-driver/mongo"\n"go.mongodb.org/mongo-driver/bson"\n"context"',
              "var coll *mg.Collection\nfunc f(p string) {\n\tcoll.Find(context.Background(), bson.M{\"a\": p})\n}",
              "coll.Find("),
    "ldap": ('ldapx "github.com/go-ldap/ldap/v3"',
             'func f(p string) {\n\tldapx.NewSearchRequest("d", 2, 0, 0, 0, false, p, nil, nil)\n}', "ldapx.NewSearchRequest"),
    "template": ('tpl "html/template"', "func f(p string) {\n\ttpl.New(\"x\").Parse(p)\n}", "Parse(p)"),
    "path": ('osx "os"', "func f(p string) {\n\tosx.Open(p)\n}", "osx.Open(p)"),
    "redirect": ('"net/http"', "func f(w http.ResponseWriter, r *http.Request, p string) {\n"
                 "\thttp.Redirect(w, r, p, 302)\n}", "http.Redirect("),
    "ssrf": ('"net/http"', "func f(p string) {\n\thttp.Get(p)\n}", "http.Get(p)"),
}


def _line_of(src, text):
    return next(i for i, t in enumerate(src.splitlines(), 1) if text in t)


@pytest.mark.parametrize("cls", sorted(UNPROVEN))
def test_unproven_flow_for_a_parameter_in_each_class(tmp_path, cls):
    imports, body, marker = UNPROVEN[cls]
    src = _go(imports, body)
    flows = _flows(tmp_path, {"main.go": src})
    assert _sig(flows, with_unk=True) == [(cls, "unproven", _line_of(src, marker), True)]
    assert flows[0]["source"]["name"] is None and flows[0]["resolution"] == "name"


NO_UNPROVEN = {
    "log": ('lg "log"', "func f(p string) {\n\tlg.Print(p)\n}"),
    "xss_write": ('f "fmt"\n"net/http"', "func g(w http.ResponseWriter, p string) {\n\tf.Fprint(w, p)\n}"),
    "xss_text_template": ('tt "text/template"\n"net/http"',
                          "var t *tt.Template\nfunc f(w http.ResponseWriter, p string) {\n\tt.Execute(w, p)\n}"),
    "deser": ('yml "gopkg.in/yaml.v2"', "func f(p string) {\n\tvar m map[string]interface{}\n"
              "\tyml.Unmarshal([]byte(p), &m)\n}"),
}


@pytest.mark.parametrize("cls", sorted(NO_UNPROVEN))
def test_classes_that_need_a_request_source_have_no_unproven_flow(tmp_path, cls):
    imports, body = NO_UNPROVEN[cls]
    assert _flows(tmp_path, {"main.go": _go(imports, body)}) == []


HTML_CONVERSIONS = """package main

import "html/template"

type V struct{}

func Named(s string) template.HTML { return template.HTML(s) }

func (v *V) Meth(s string) template.JS { return template.JS(s) }

var fm = template.FuncMap{
	"raw": func(s string) template.HTML { return template.HTML(s) },
}

const k = "<i>"

func Lit() template.HTML { return template.HTML("<b>x</b>") }

func Const() template.HTML { return template.HTML(k) }

func Esc(s string) template.HTML { return template.HTML(template.HTMLEscapeString(s)) }
"""


def test_html_conversions_of_a_parameter_are_unproven_flows(tmp_path):
    flows = _flows(tmp_path, {"main.go": HTML_CONVERSIONS})
    assert _sig(flows, with_unk=True) == [
        ("xss_context", "unproven", _line_of(HTML_CONVERSIONS, "Meth"), True),
        ("xss_html", "unproven", _line_of(HTML_CONVERSIONS, "Named"), True),
        ("xss_html", "unproven", _line_of(HTML_CONVERSIONS, '"raw"'), True)]


UNPROVEN_ORIGINS = """package main

import (
	"database/sql"
	"flag"
	"os"
	"time"
)

type Store struct {
	db    *sql.DB
	table string
}

var gdb *sql.DB
var glob = "t"

func (s *Store) Param(name string) {
	s.db.Query("S" + name)
}

func (s *Store) Field() {
	s.db.Query("S" + s.table)
}

func PkgVar() {
	gdb.Query("S" + glob)
}

func CallResult() {
	gdb.Query("S" + compute())
}

func compute() string { return "" }

func Excluded(n int) {
	gdb.Query("S" + os.Getenv("X"))
	gdb.Query("S" + time.Now().String())
	gdb.Query("S" + flag.Arg(0))
	gdb.Query("SELECT 1")
	const k = "t"
	gdb.Query("S" + k)
	gdb.Query("S" + string(rune(n)))
}

func Local() {
	t := "x"
	t2 := t + "y"
	gdb.Query(t2)
}
"""


def test_unproven_origins_and_the_excluded_ones(tmp_path):
    flows = _flows(tmp_path, {"main.go": UNPROVEN_ORIGINS})
    got = sorted((f["sink"]["line"], f["source"]["kind"], f["source"]["api"].split(" ")[0]) for f in flows)
    assert got == [
        (_line_of(UNPROVEN_ORIGINS, '"S" + name'), "unproven", "parameter"),
        (_line_of(UNPROVEN_ORIGINS, '"S" + s.table'), "unproven", "receiver"),     # a receiver field
        (_line_of(UNPROVEN_ORIGINS, '"S" + glob'), "unproven", "package"),         # a package variable
        (_line_of(UNPROVEN_ORIGINS, '"S" + compute()'), "unproven", "result"),     # a call outside the catalog
    ]
    assert all(f["via_unknown"] for f in flows)


def test_unproven_receiver_field_and_package_variable_names(tmp_path):
    flows = _flows(tmp_path, {"main.go": UNPROVEN_ORIGINS})
    apis = {f["sink"]["line"]: f["source"]["api"] for f in flows}
    assert apis[_line_of(UNPROVEN_ORIGINS, '"S" + name')] == "parameter name"
    assert apis[_line_of(UNPROVEN_ORIGINS, '"S" + glob')] == "package variable glob"
    assert apis[_line_of(UNPROVEN_ORIGINS, '"S" + compute()')].startswith("result of compute(")


# --------------------------------------------------------------------------
# sanitizers apply to the wrapped expression and to the right classes only

SANITIZERS = """package main

import (
	"database/sql"
	"html"
	"html/template"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"

	"github.com/google/uuid"
)

var db *sql.DB

func EscapeThenJS(r *http.Request) {
	_ = template.JS(html.EscapeString(r.FormValue("a")))
}

func EscapeThenHTML(r *http.Request) {
	_ = template.HTML(html.EscapeString(r.FormValue("a")))
}

func CleanThenOpen(r *http.Request) {
	os.Open(filepath.Clean(r.FormValue("a")))
}

func BaseThenOpen(r *http.Request) {
	os.Open(filepath.Base(r.FormValue("a")))
}

func QueryEscapeThenSQL(r *http.Request) {
	db.Query(url.QueryEscape(r.FormValue("a")))
}

func QueryEscapeThenGet(r *http.Request) {
	http.Get(url.QueryEscape(r.FormValue("a")))
}

func AtoiThenSQL(r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("a"))
	db.Query("S" + strconv.Itoa(n))
}

func UUIDThenSQL(r *http.Request) {
	u, _ := uuid.Parse(r.FormValue("a"))
	db.Query("S" + u.String())
}

func OtherCopyStillFlows(r *http.Request) {
	a := r.FormValue("a")
	_ = html.EscapeString(a)
	_ = template.HTML(a)
}

func ReassignedStillFlows(r *http.Request) {
	a := r.FormValue("a")
	a = html.EscapeString(a)
	_ = template.HTML(a)
}
"""


def test_wrong_sink_sanitizers_keep_the_flow_and_right_ones_remove_it(tmp_path):
    flows = _flows(tmp_path, {"main.go": SANITIZERS})
    lines = SANITIZERS.splitlines()

    def line_of(func):
        return next(i for i, t in enumerate(lines, 1) if t.startswith(f"func {func}(")) + 1

    assert _sig(flows) == sorted([
        ("xss_context", "request", line_of("EscapeThenJS")),
        ("path", "request", line_of("CleanThenOpen")),
        ("sql", "request", line_of("QueryEscapeThenSQL")),
        ("xss_html", "request", line_of("OtherCopyStillFlows") + 2),
        ("xss_html", "request", line_of("ReassignedStillFlows") + 2),
    ])


def test_an_integer_parse_cleans_every_class_but_a_clean_assignment_does_not_remove_taint(tmp_path):
    src = _go('"database/sql"\n"net/http"\n"strconv"', """var db *sql.DB

func Clean(r *http.Request) {
	q := r.FormValue("a")
	q = "constant"
	db.Query(q)
}

func Atoi(r *http.Request) {
	id, err := strconv.Atoi(r.FormValue("a"))
	_ = err
	db.Query("S" + strconv.Itoa(id))
}
""")
    flows = _flows(tmp_path, {"main.go": src})
    assert _sig(flows) == [("sql", "request", _line_of(src, "db.Query(q)"))]


def test_a_local_function_or_type_with_a_sanitizer_name_never_sanitizes(tmp_path):
    src = _go('"database/sql"\n"net/http"', """var db *sql.DB

type san struct{}

func (san) EscapeString(s string) string { return s }

func f(r *http.Request, h func(string) string) {
	db.Query(h(r.FormValue("a")))
	var s san
	db.Query(s.EscapeString(r.FormValue("b")))
}
""")
    flows = _flows(tmp_path, {"main.go": src})
    assert sorted((f["class"], f["sink"]["line"]) for f in flows if f["class"] == "sql") == \
        [("sql", _line_of(src, 'h(r.FormValue("a"))')), ("sql", _line_of(src, 's.EscapeString'))]


# --------------------------------------------------------------------------
# unknown receivers

def test_unknown_receiver_matches_by_name_when_a_sibling_file_imports_the_package(tmp_path):
    a = _go('"net/http"', """type Runner interface{ Query(q string) }

func store() Runner { return nil }

func h(w http.ResponseWriter, r *http.Request) {
	s := store()
	s.Query(r.FormValue("a"))
}""")
    b = _go('"database/sql"', "var _ *sql.DB")
    flows = _flows(tmp_path, {"a.go": a, "b.go": b})
    assert _sig(flows, True, True) == [("sql", "request", _line_of(a, "s.Query("), 0, True)]
    assert flows[0]["sink"]["api"] == "(sql.DB).Query"


def test_unknown_receiver_without_the_import_in_the_package_gives_no_flow(tmp_path):
    a = _go('"net/http"', """type Runner interface{ Query(q string) }

func store() Runner { return nil }

func h(w http.ResponseWriter, r *http.Request) {
	s := store()
	s.Query(r.FormValue("a"))
}""")
    assert _flows(tmp_path, {"a.go": a}) == []


def test_an_import_in_another_directory_does_not_count(tmp_path):
    a = _go('"net/http"', """type Runner interface{ Query(q string) }

func store() Runner { return nil }

func h(w http.ResponseWriter, r *http.Request) {
	s := store()
	s.Query(r.FormValue("a"))
}""")
    flows = _flows(tmp_path, {"a.go": a, "other/b.go": _go('"database/sql"', "var _ *sql.DB")})
    assert flows == []


def test_declared_field_and_constructor_result_types_resolve_receivers(tmp_path):
    src = _go('"database/sql"\n"net/http"', """type Repo struct{ db *sql.DB }

func NewRepo() *Repo { return &Repo{} }

func open() *sql.DB { return nil }

func viaField(r *http.Request) {
	repo := NewRepo()
	repo.db.Query("S" + r.FormValue("a"))
}

func viaCtor(r *http.Request) {
	d := open()
	d.Query("S" + r.FormValue("a"))
}

func viaLiteral(r *http.Request) {
	repo := &Repo{}
	repo.db.Exec("S" + r.FormValue("a"))
}
""")
    flows = _flows(tmp_path, {"main.go": src})
    assert _sig(flows, True, True) == [
        ("sql", "request", _line_of(src, "repo.db.Query"), 0, False),
        ("sql", "request", _line_of(src, "d.Query"), 0, False),
        ("sql", "request", _line_of(src, "repo.db.Exec"), 0, False)]


def test_a_variable_declared_with_two_types_falls_back_to_the_name_for_both_uses(tmp_path):
    src = _go('"database/sql"\n"net/http"', """type other struct{}

func (other) Query(s string) {}

func f(r *http.Request, d *sql.DB) {
	{
		x := other{}
		x.Query("S" + r.FormValue("a"))
	}
	{
		x := d
		x.Query("S" + r.FormValue("b"))
	}
}
""")
    flows = _flows(tmp_path, {"main.go": src})
    lines = [i for i, t in enumerate(src.splitlines(), 1) if "x.Query(" in t]
    assert _sig(flows, True, True) == [("sql", "request", lines[0], 0, True), ("sql", "request", lines[1], 0, True)]


def test_a_receiver_of_a_declared_local_type_with_the_method_is_a_local_call_not_a_sink(tmp_path):
    src = _go('"database/sql"\n"net/http"', """type other struct{}

func (other) Query(s string) {}

func f(r *http.Request) {
	x := other{}
	x.Query("S" + r.FormValue("a"))
}
""")
    assert _flows(tmp_path, {"main.go": src}) == []


def test_a_typed_receiver_with_promoted_methods_still_matches_the_sink_by_type_name(tmp_path):
    # sqlx.DB embeds *sql.DB: Exec and Query are promoted, so the catalog lists them under database/sql only,
    # and database/sql is not imported here
    src = _go('"net/http"\n"github.com/jmoiron/sqlx"', """var db *sqlx.DB

func h(w http.ResponseWriter, r *http.Request) {
	db.Exec("S" + r.FormValue("a"))
}""")
    flows = _flows(tmp_path, {"main.go": src})
    assert [(f["class"], f["via_unknown"], f["sink"]["api"]) for f in flows if f["class"] == "sql"] == \
        [("sql", True, "(sql.DB).Exec")]


# --------------------------------------------------------------------------
# sink conditions: removed only on proof

COND = """package main

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"database/sql"

	"github.com/gin-gonic/gin"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"gorm.io/gorm"
	"github.com/Masterminds/squirrel"
)

var coll *mongo.Collection
var gdb *gorm.DB
var sdb *sql.DB

type Filter struct{ Name string }

func Writers(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("a")
	fmt.Fprint(os.Stdout, q)
	fmt.Fprint(w, q)
}

func Gorm(c *gin.Context) {
	q := c.Query("a")
	gdb.Where(&Filter{Name: q})
	gdb.Where("name = ?", q)
	gdb.Where("name = " + q)
	gdb.Select("a, b", q)
	gdb.Select("a, ?", q)
}

func GormVar(c *gin.Context) {
	cond := "name = " + c.Query("a")
	gdb.Where(cond)
	arg := c.Query("b")
	gdb.Where(arg)
}

func Shell(c *gin.Context) {
	q := c.Query("a")
	exec.Command("bash", "-c", q)
	exec.Command("echo", q)
	exec.Command(q)
}

func Mongo(c *gin.Context) {
	q := c.Query("a")
	coll.Find(nil, bson.M{"name": q})
}

func Map(c *gin.Context) {
	q := c.Query("a")
	squirrel.Insert("t").SetMap(map[string]interface{}{"a": q})
	squirrel.Insert("t").SetMap(map[string]interface{}{q: 1})
}
"""


HDR = """package main

import "net/http"

func Header(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("a")
	w.Header().Set("X-Next", q)
	w.Header().Set("Location", q)
	k := r.FormValue("k")
	w.Header().Set(k, q)
}
"""


def _cond(tmp_path):
    _write(tmp_path, {"main.go": COND, "hdr/main.go": HDR})
    flows = extract_flows(tmp_path)
    out = {}
    for f in flows:
        if f["class"] == "object_id":
            continue
        out.setdefault((f["sink"]["file"], f["sink"]["line"]), []).append((f["class"], f["detail"], f["via_unknown"]))
    return out


def _c(text):
    return ("main.go", _line_of(COND, text))


def _h(text):
    return ("hdr/main.go", _line_of(HDR, text))


def test_location_header_only_a_constant_other_name_is_dropped(tmp_path):
    out = _cond(tmp_path)
    assert _h('Set("X-Next", q)') not in out                                    # constant other name: proven
    assert out[_h('Set("Location", q)')] == [("redirect", None, True)]          # kept; the receiver is by name
    assert out[_h("Set(k, q)")] == [("redirect", None, True)]                   # unknown name keeps


def test_response_writer_only_a_known_harmless_writer_is_dropped(tmp_path):
    out = _cond(tmp_path)
    assert _c("fmt.Fprint(os.Stdout, q)") not in out
    assert out[_c("fmt.Fprint(w, q)")] == [("xss_write", "content_type_unknown", False)]


def test_gorm_conditions_keep_the_flow_unless_the_syntax_proves_it_away(tmp_path):
    out = _cond(tmp_path)
    assert _c("Where(&Filter{Name: q})") not in out                              # a struct literal is bound
    assert _c('Where("name = ?", q)') not in out                                 # q is not the condition argument
    assert out[_c('Where("name = " + q)')] == [("sql", None, False)]
    assert out[_c("gdb.Where(cond)")] == [("sql", None, True)]                   # a variable: not provably a string
    assert out[_c("gdb.Where(arg)")] == [("sql", None, True)]
    assert out[_c('Select("a, b", q)')] == [("sql", None, True)]                 # no placeholder: kept
    assert _c('Select("a, ?", q)') not in out                                    # one ? for one value: bound


def test_shell_detail_and_unknown_program(tmp_path):
    out = _cond(tmp_path)
    assert out[_c('Command("bash", "-c", q)')] == [("command", "shell", False)]
    assert out[_c('Command("echo", q)')] == [("command", None, False)]
    assert out[_c("Command(q)")] == [("command", None, True)]


def test_nosql_filter_is_never_proven_scalar_without_types(tmp_path):
    out = _cond(tmp_path)
    assert out[_c('bson.M{"name": q}')] == [("nosql", None, True)]


def test_map_keys_only_constant_keys_are_dropped(tmp_path):
    out = _cond(tmp_path)
    assert _c('{"a": q})') not in out
    assert out[_c("{q: 1})")] == [("sql", None, True)]


# --------------------------------------------------------------------------
# whole-function behaviour

def test_clean_reassignment_does_not_remove_taint(tmp_path):
    src = _go('"database/sql"\n"net/http"', """var db *sql.DB

func f(r *http.Request) {
	q := r.FormValue("a")
	q = "safe"
	db.Query(q)
}""")
    assert _sig(_flows(tmp_path, {"main.go": src}), True, True) == \
        [("sql", "request", _line_of(src, "db.Query(q)"), 0, False)]


def test_taint_through_struct_field_range_append_closure_and_hops(tmp_path):
    src = _go('"database/sql"\n"net/http"', """var db *sql.DB

type T struct{ A string }

func f(r *http.Request) {
	var t T
	t.A = r.FormValue("a")
	parts := []string{}
	parts = append(parts, t.A)
	for _, p := range parts {
		func() {
			db.Query("S" + p)
		}()
	}
}""")
    flows = _flows(tmp_path, {"main.go": src})
    sql = [f for f in flows if f["class"] == "sql"]
    assert len(sql) == 1
    f = sql[0]
    assert (f["sink"]["line"], f["sink"]["closure_line"], f["source"]["line"]) == \
        (_line_of(src, "db.Query"), _line_of(src, "func() {"), _line_of(src, "t.A = r.FormValue"))
    # the source line itself is not a hop; each later assignment is, in order
    assert [(h["line"], h["note"]) for h in f["hops"]] == [
        (_line_of(src, "parts = append"), "assigned to parts"),
        (_line_of(src, "range parts"), "assigned to p")]
    assert f["sink"]["function"] == "..f"


def test_flow_inside_a_func_literal_has_the_closure_line_and_function(tmp_path):
    src = _go('"database/sql"\n"net/http"', """var db *sql.DB

func main() {
	http.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {
		db.Query("S" + r.FormValue("a"))
	})
}""")
    flows = _flows(tmp_path, {"main.go": src})
    lit = _line_of(src, "http.HandleFunc")
    assert [(f["class"], f["sink"]["line"], f["sink"]["closure_line"], f["source"]["closure_line"],
             f["sink"]["function"], f["source"]["function"]) for f in flows if f["class"] == "sql"] == \
        [("sql", lit + 1, lit, lit, "..main", "..main")]


def test_method_function_id_matches_the_functions_list(tmp_path):
    src = _go('"database/sql"\n"net/http"', """var db *sql.DB

type S struct{}

func (s *S) H(w http.ResponseWriter, r *http.Request) {
	db.Query("S" + r.FormValue("a"))
}""")
    _write(tmp_path, {"main.go": src})
    doc = extract_facts(tmp_path)
    ids = {f["id"] for f in doc["functions"]}
    assert {f["sink"]["function"] for f in doc["flows"] if f["class"] == "sql"} == {"..(S).H"}
    assert "..(S).H" in ids


def test_package_level_var_func_literal_is_a_declaration_with_null_function(tmp_path):
    src = _go('"database/sql"\n"net/http"', """var db *sql.DB

var h = func(w http.ResponseWriter, r *http.Request) {
	db.Query("S" + r.FormValue("a"))
}""")
    flows = _flows(tmp_path, {"main.go": src})
    assert [(f["class"], f["sink"]["function"], f["sink"]["closure_line"]) for f in flows
            if f["class"] == "sql"] == [("sql", None, _line_of(src, "var h = func"))]


def test_multiple_assignment_and_type_switch_carry_taint(tmp_path):
    src = _go('"database/sql"\n"net/http"', """var db *sql.DB

func f(r *http.Request) {
	a, b := r.FormValue("a"), "const"
	db.Query(b)
	var x interface{} = a
	switch v := x.(type) {
	case string:
		db.Exec(v)
	}
}""")
    assert _sig(_flows(tmp_path, {"main.go": src})) == [("sql", "request", _line_of(src, "db.Exec(v)"))]


# --------------------------------------------------------------------------
# `only`

TWO = _go('"database/sql"\n"net/http"', """var db *sql.DB

func first(r *http.Request) {
	db.Query("S" + r.FormValue("a"))
}

func second(r *http.Request) {
	db.Query("S" + r.FormValue("b"))
}

var third = func(r *http.Request) {
	db.Query("S" + r.FormValue("c"))
}""")


def _two():
    return {"first": _line_of(TWO, "func first"), "second": _line_of(TWO, "func second"),
            "third": _line_of(TWO, "var third"), "q1": _line_of(TWO, '"a")'), "q2": _line_of(TWO, '"b")'),
            "q3": _line_of(TWO, '"c")')}


def test_only_limits_to_the_given_declarations(tmp_path):
    _write(tmp_path, {"main.go": TWO})
    t = _two()
    assert _sig(extract_flows(tmp_path)) == [("sql", "request", t["q1"]), ("sql", "request", t["q2"]),
                                             ("sql", "request", t["q3"])]
    assert _sig(extract_flows(tmp_path, only={("main.go", t["first"])})) == [("sql", "request", t["q1"])]
    assert _sig(extract_flows(tmp_path, only={("main.go", t["second"])})) == [("sql", "request", t["q2"])]
    assert _sig(extract_flows(tmp_path, only={("main.go", t["third"])})) == [("sql", "request", t["q3"])]
    assert _sig(extract_flows(tmp_path, only={("main.go", t["first"]), ("main.go", t["third"])})) == \
        [("sql", "request", t["q1"]), ("sql", "request", t["q3"])]
    assert extract_flows(tmp_path, only=set()) == []
    assert extract_flows(tmp_path, only={("other.go", t["first"])}) == []
    assert extract_flows(tmp_path, only={("main.go", t["q1"])}) == []     # not a declaration start


def test_only_equals_the_filtered_full_result(tmp_path):
    _write(tmp_path, {"main.go": TWO})
    t = _two()
    full = extract_flows(tmp_path)
    part = extract_flows(tmp_path, only={("main.go", t["second"])})
    assert part == [f for f in full if f["sink"]["line"] == t["q2"]]


# --------------------------------------------------------------------------
# files that must not crash or leak

def test_test_vendored_generated_and_syntax_error_files(tmp_path):
    vuln = _go('"database/sql"\n"net/http"', 'var db *sql.DB\n\nfunc f(r *http.Request) {\n'
               '\tdb.Query("S" + r.FormValue("a"))\n}')
    gen = "// Code generated by tool. DO NOT EDIT.\n\n" + vuln
    broken = _go('"database/sql"\n"net/http"', 'var db *sql.DB\n\nfunc g(r *http.Request) {\n'
                 '\tdb.Query("S" + r.FormValue("a"))\n\tif {{{\n}')
    files = {"a_test.go": vuln, "vendor/x/x.go": vuln, "gen.go": gen, "main.go": vuln, "broken.go": broken,
             "empty.go": "", "garbage.go": "\x00\x01 not go"}
    flows = _flows(tmp_path, files)
    got = {(f["sink"]["file"], f["class"]) for f in flows}
    assert ("main.go", "sql") in got
    assert not {f for f, _ in got} & {"a_test.go", "vendor/x/x.go", "gen.go"}
    # the broken file is analysed as far as it parses (here the sink before the error) and never raised on
    assert ("broken.go", "sql") in got
    structs, responses = extract_objects(tmp_path)
    assert (structs, responses) == ([], [])
    _write(tmp_path, {})
    assert "broken.go: syntax error" in extract_facts(tmp_path)["diagnostics"]


def test_dirs_limits_the_scan(tmp_path):
    vuln = _go('"database/sql"\n"net/http"', 'var db *sql.DB\n\nfunc f(r *http.Request) {\n'
               '\tdb.Query("S" + r.FormValue("a"))\n}')
    _write(tmp_path, {"a/main.go": vuln, "b/main.go": vuln})
    assert {f["sink"]["file"] for f in extract_flows(tmp_path, dirs=["a"])} == {"a/main.go"}
    assert {f["sink"]["file"] for f in extract_flows(tmp_path)} == {"a/main.go", "b/main.go"}


# --------------------------------------------------------------------------
# the vulnerable shapes of the old dangerous-sinks heuristics: each must give a flow

SHAPES = {
    "exec": ('"os/exec"', 'func run(userInput string) {\n\texec.Command("sh", "-c", userInput)\n}', "command"),
    "readfile": ('"os"', "func read(userPath string) {\n\tos.ReadFile(userPath)\n}", "path"),
    "get": ('"net/http"', "func proxy(targetUrl string) {\n\thttp.Get(targetUrl)\n}", "ssrf"),
    "newrequest": ('"net/http"', 'func proxy(targetUrl string) {\n\thttp.NewRequest("GET", targetUrl, nil)\n}',
                   "ssrf"),
    "redirect": ('"net/http"', "func handler(w http.ResponseWriter, r *http.Request, next string) {\n"
                 "\thttp.Redirect(w, r, next, http.StatusFound)\n}", "redirect"),
    # the gin package is not imported here: the qualifier of the receiver type is matched by its name
    "ginredirect": ('"net/http"', "func handler(c *gin.Context, next string) {\n\tc.Redirect(http.StatusFound, next)\n}",
                    "redirect"),
}


@pytest.mark.parametrize("name", sorted(SHAPES))
def test_old_dangerous_sink_shapes_give_a_flow(tmp_path, name):
    imports, body, cls = SHAPES[name]
    flows = _flows(tmp_path, {"main.go": _go(imports, body)})
    assert [(f["class"], f["source"]["kind"]) for f in flows] == [(cls, "unproven")]


SAFE_SHAPES = {
    "exec": ('"os/exec"', 'func run() {\n\texec.Command("ls", "-la")\n}'),
    "readfile": ('"os"', 'func read() {\n\tos.ReadFile("config.json")\n}'),
    "get": ('"net/http"', 'func get() {\n\thttp.Get("https://api.example.com/data")\n}'),
    "redirect": ('"net/http"', 'func handler(w http.ResponseWriter, r *http.Request) {\n'
                 '\thttp.Redirect(w, r, "/login", http.StatusFound)\n}'),
}


@pytest.mark.parametrize("name", sorted(SAFE_SHAPES))
def test_old_dangerous_sink_literal_shapes_give_no_flow(tmp_path, name):
    imports, body = SAFE_SHAPES[name]
    assert _flows(tmp_path, {"main.go": _go(imports, body)}) == []


# --------------------------------------------------------------------------
# calls are found wherever they sit, and values move through the usual Go shapes

SHAPES_SRC = """package main

import (
	"database/sql"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
)

var db *sql.DB

type MyCtx struct{ *gin.Context }
type User struct{ Name string }

func A(r *http.Request) {
	f := db.Query
	f("S" + r.FormValue("a"))
	g := func() string { return r.FormValue("b") }
	db.Query(g())
	ch := make(chan string, 1)
	ch <- r.FormValue("c")
	db.Query(<-ch)
	defer db.Exec(r.FormValue("d"))
	go db.Exec(r.FormValue("e"))
	m := map[string]string{}
	m[r.FormValue("k")] = "v"
	for k := range m {
		db.Query(k)
	}
	_ = fmt.Sprint(User{Name: "x"})
	db.Query(fmt.Sprint(User{Name: "x"}))
	db.Query(
		"x" +
			r.FormValue("multi"))
	var sb []byte
	sb = append(sb, r.FormValue("sb")...)
	db.Query(string(sb))
}

func B(c *MyCtx) {
	db.Query(c.Query("a"))
	db.Query(c.Context.Query("b"))
}

func C(r *http.Request) string {
	if ok := db.Ping(r.FormValue("cond")); ok {
		return "x"
	}
	switch db.Exec(r.FormValue("sw")) {
	}
	return fmt.Sprint(db.Query(r.FormValue("ret")))
}
"""


def test_sinks_are_found_in_every_statement_context_and_values_follow_the_usual_shapes(tmp_path):
    flows = _flows(tmp_path, {"main.go": SHAPES_SRC})
    lines = SHAPES_SRC.splitlines()

    def at(text):
        return next(i for i, t in enumerate(lines, 1) if text in t)

    sql = sorted((f["sink"]["line"], f["via_unknown"]) for f in flows if f["class"] == "sql")
    assert sql == sorted([
        (at('f("S" + r.FormValue("a"))'), False),     # a method value called through a variable
        (at("db.Query(g())"), True),                  # a func literal's returned value (non-catalog call)
        (at("db.Query(<-ch)"), False),                # a channel
        (at("defer db.Exec"), False),
        (at("go db.Exec"), False),
        (at("db.Query(k)"), False),                   # a map key
        (at('"x" +') - 1, False),                     # a call over several lines is at its opening line
        (at("db.Query(string(sb))"), False),
        (at("db.Query(c.Query"), False),              # a promoted method through an embedded *gin.Context
        (at("db.Query(c.Context.Query"), True),       # the same through a selector chain: by name
        (at("db.Exec(r.FormValue(\"sw\"))"), False),
        (at("db.Query(r.FormValue(\"ret\"))"), False),
    ])
    # the value of a struct literal's field NAME is not a variable: no unproven flow for the constant one
    assert not [f for f in flows if f["source"]["kind"] == "unproven"]
    # the function-literal case reports the request source it carries
    g_flow = next(f for f in flows if f["sink"]["line"] == at("db.Query(g())") and f["class"] == "sql")
    assert g_flow["source"]["kind"] == "request"


ID_READS = """package main

import (
	"database/sql"
	"net/http"

	"github.com/gin-gonic/gin"
)

var db *sql.DB

func A(r *http.Request) {
	db.Query(r.URL.Query().Get("user_id"))
	db.Query(r.URL.Query().Get("name"))
}

func B(c *gin.Context) {
	uid := c.Query("uid")
	other := c.Query("width")
	db.Query("x", uid)
	db.Query("x", other)
}
"""


def test_object_id_sources_are_id_named_keys_on_request_data(tmp_path):
    flows = _flows(tmp_path, {"main.go": ID_READS})
    lines = ID_READS.splitlines()

    def at(text):
        return next(i for i, t in enumerate(lines, 1) if text in t)

    oid = sorted((f["sink"]["line"], f["source"]["name"]) for f in flows if f["class"] == "object_id")
    assert oid == [(at('Get("user_id")'), "user_id"), (at('db.Query("x", uid)'), "uid")]


IDENT = """package main

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

type store struct{}

func (store) Get(k string) string { return "" }

func A(r *http.Request, s store) {
	owner := s.Get("owner")
	db.Query("select", r.URL.Query().Get("order_id"), owner)
}
"""


def test_identity_from_a_name_only_match_never_makes_a_query(tmp_path):
    # s.Get is a local method; it is not a framework identity getter, so nothing here is an owner check
    flows = _flows(tmp_path, {"main.go": IDENT})
    assert sorted((f["class"], f["identity"]) for f in flows if f["class"] == "object_id") == [("object_id", "unknown")]


def test_closures_that_read_later_assigned_variables_and_recursive_closures(tmp_path):
    src = _go('"database/sql"\n"net/http"', """var db *sql.DB

func f(r *http.Request) {
	var q string
	g := func() string { return q }
	var visit func(n int) string
	visit = func(n int) string {
		if n > 0 {
			return visit(n - 1)
		}
		return q
	}
	q = r.FormValue("a")
	db.Query(g())
	db.Exec(visit(3))
}""")
    flows = _flows(tmp_path, {"main.go": src})
    assert [(f["class"], f["source"]["kind"], f["sink"]["line"]) for f in flows if f["class"] == "sql"] == [
        ("sql", "request", _line_of(src, "db.Query(g())")), ("sql", "request", _line_of(src, "db.Exec(visit(3))"))]


# --------------------------------------------------------------------------
# object_id and model_write flows

OBJ = """package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type User struct {
	gorm.Model
	Name string
}

type Dto struct{ Name string }

func Get(c *gin.Context, db *gorm.DB) {
	id := c.Param("id")
	var u User
	db.First(&u, id)
}

func Mine(c *gin.Context, db *gorm.DB) {
	uid := c.GetString("userID")
	id := c.Query("order_id")
	var o User
	db.Where("id = ? AND owner = ?", id, uid).First(&o)
}

func NotId(c *gin.Context, db *gorm.DB) {
	w := c.Query("width")
	v := c.Query("valid")
	var o User
	db.Where("w = ?", w).First(&o, v)
}

func Local(c *gin.Context) {
	id := c.Param("id")
	loadUser(id)
}

func loadUser(id string) {}

func Save(c *gin.Context, db *gorm.DB) {
	var u User
	c.ShouldBindJSON(&u)
	db.Save(&u)
}

func Copy(c *gin.Context, db *gorm.DB) {
	var d Dto
	c.ShouldBindJSON(&d)
	u := User{Name: d.Name}
	db.Save(&u)
}

func MapWrite(c *gin.Context, db *gorm.DB) {
	var u User
	var m map[string]interface{}
	c.ShouldBindJSON(&m)
	db.Model(&u).Updates(m)
}

func Std(w http.ResponseWriter, r *http.Request, db *gorm.DB) {
	var u User
	json.NewDecoder(r.Body).Decode(&u)
	db.Create(&u)
}
""".replace('"net/http"', '"encoding/json"\n\t"net/http"')


def _object_flows(tmp_path):
    flows = _flows(tmp_path, {"main.go": OBJ})
    lines = OBJ.splitlines()

    def line_of(text):
        return next(i for i, t in enumerate(lines, 1) if text in t)

    return flows, line_of


def test_object_id_identity_unknown_query_and_non_catalog_call(tmp_path):
    flows, at = _object_flows(tmp_path)
    oid = sorted((f["sink"]["line"], f["sink"]["arg"], f["identity"], f["via_unknown"])
                 for f in flows if f["class"] == "object_id")
    assert oid == sorted([
        (at("db.First(&u, id)"), 1, "unknown", False),                       # a path parameter reaches data access
        (at('db.Where("id = ? AND owner = ?", id, uid)'), 1, "unknown", False),  # gorm never proves a filter
        (at("loadUser(id)"), 0, "unknown", True),                            # any non-catalog call
    ])
    assert {f["source"]["kind"] for f in flows if f["class"] == "object_id"} == {"request"}


def test_model_write_needs_the_bind_and_the_write_in_the_function(tmp_path):
    flows, at = _object_flows(tmp_path)
    mw = sorted((f["sink"]["line"], f["type"], f["via_unknown"], f["source"]["api"].split(".")[-1])
                for f in flows if f["class"] == "model_write")
    assert mw == sorted([
        (at("db.Save(&u)"), "..User", False, "ShouldBindJSON"),
        (at("Updates(m)"), "map", True, "ShouldBindJSON"),                   # a receiver chain: by name
        (at("db.Create(&u)"), "..User", False, "Body"),                      # json decoder over the request body
    ])


def test_model_write_copied_fields_are_not_a_flow(tmp_path):
    flows, at = _object_flows(tmp_path)
    # Copy() binds a Dto and saves a different User built from one of its fields
    copy_line = at("u := User{Name: d.Name}") + 1
    assert not [f for f in flows if f["class"] == "model_write" and f["sink"]["line"] == copy_line]


def test_object_ids_that_are_not_ids_are_not_flagged(tmp_path):
    flows, at = _object_flows(tmp_path)
    assert not [f for f in flows if f["class"] == "object_id" and f["source"]["name"] in ("width", "valid")]


# --------------------------------------------------------------------------
# structs and responses

OBJECTS = """package main

import (
	"encoding/json"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type Profile struct{ Bio string }

type User struct {
	gorm.Model
	Name     string   `json:"name" binding:"required"`
	Password string   `json:"-"`
	Token    string   `json:"token,omitempty"`
	Profile  *Profile `json:"profile"`
	Friends  []Profile
}

type Dto struct {
	Name string
	ID   int `binding:"-"`
}

type Tagged struct {
	A string `db:"a"`
}

type Unused struct{ X int }

func Get(c *gin.Context, db *gorm.DB) {
	var u User
	db.First(&u, 1)
	c.JSON(200, u)
}

func List(c *gin.Context, db *gorm.DB) {
	var users []User
	db.Find(&users)
	c.JSON(200, gin.H{"users": users, "n": 1})
}

func Bind(c *gin.Context) {
	var d Dto
	c.ShouldBindJSON(&d)
}

func Save(c *gin.Context, db *gorm.DB) {
	t := Tagged{}
	db.Create(&t)
}

func Plain(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode(map[string]string{"a": "b"})
	json.NewEncoder(w).Encode(Profile{})
}
"""


def test_structs_and_responses(tmp_path):
    _write(tmp_path, {"main.go": OBJECTS})
    structs, responses = extract_objects(tmp_path)
    by = {s["id"]: s for s in structs}
    assert sorted(by) == ["..Dto", "..Profile", "..Tagged", "..User"]        # Unused is not used by any call
    assert by["..User"]["persisted"] and by["..Tagged"]["persisted"]
    assert not by["..Dto"]["persisted"] and not by["..Profile"]["persisted"]
    user = {f["name"]: f for f in by["..User"]["fields"]}
    assert user["Model"]["embedded"] is True
    assert (user["Name"]["json"], user["Name"]["json_hidden"], user["Name"]["binding_hidden"]) == ("name", False, False)
    assert (user["Password"]["json"], user["Password"]["json_hidden"], user["Password"]["binding_hidden"]) == \
        (None, True, True)
    assert (user["Token"]["json"], user["Token"]["json_hidden"]) == ("token", False)
    assert user["Profile"]["type_ref"] == "..Profile" and user["Friends"]["type_ref"] == "..Profile"
    assert user["Name"]["type_ref"] is None
    dto = {f["name"]: f for f in by["..Dto"]["fields"]}
    assert dto["ID"]["binding_hidden"] is True and dto["Name"]["binding_hidden"] is False
    assert all(s["resolution"] == "name" for s in structs)
    assert [(r["type"], r["api"], r["function"]) for r in responses] == [
        ("..User", "(gin.Context).JSON", "..Get"),
        ("..User", "(gin.Context).JSON", "..List"),
        ("..Profile", "(json.Encoder).Encode", "..Plain"),
    ]
    assert all(r["resolution"] == "name" and r["closure_line"] is None for r in responses)


def test_a_response_of_unknown_type_is_one_typeless_response_for_the_call(tmp_path):
    src = OBJECTS + """
func Mystery(c *gin.Context) {
	c.JSON(200, loadAnything())
}

func loadAnything() interface{} { return nil }

func Msg(c *gin.Context) {
	c.JSON(200, "ok")
	c.JSON(200, gin.H{"error": "x", "n": 3})
}
"""
    _write(tmp_path, {"main.go": src})
    _, responses = extract_objects(tmp_path)
    mystery = sorted(str(r["type"]) for r in responses if r["function"] == "..Mystery")
    assert mystery == ["None"]                 # one REVIEW for the call, not one per persisted struct
    assert not [r for r in responses if r["function"] == "..Msg"]


# --------------------------------------------------------------------------
# document level

def _doc(root):
    doc = extract_facts(root)
    jsonschema.validate(doc, json.loads(SCHEMA_PATH.read_text()))
    return doc


@pytest.mark.parametrize("app", ["taint_sinks", "taint_layers", "taint_nodeps"])
def test_fixture_documents_validate_against_the_schema(app):
    doc = _doc(FIXTURES / app)
    facts = load_facts(doc)
    assert facts.producer == "frontend_ts" and facts.limited_functions == []
    assert doc["flows"], app
    assert {f["resolution"] for f in doc["flows"]} == {"name"}
    assert {s["resolution"] for s in doc["structs"]} <= {"name"}


def test_document_with_objects_validates_and_flows_reference_listed_structs(tmp_path):
    _write(tmp_path, {"main.go": OBJ})
    doc = _doc(tmp_path)
    struct_ids = {s["id"] for s in doc["structs"]}
    for f in doc["flows"]:
        if f["class"] == "model_write" and f["type"] != "map":
            assert f["type"] in struct_ids
    assert doc["limited_functions"] == []


def test_plan_one_facts_are_unchanged_by_the_taint_fields(monkeypatch):
    import languages.go.frontend_ts as fts

    plan_one = ("schema_version", "producer", "go_version", "modules", "unresolved_modules", "diagnostics",
                "functions", "routers", "routes", "middleware_uses", "root_wrappers", "notes")
    apps = ("gin", "nethttp", "echo", "chi", "fiber", "gorillamux", "grpcsvc", "nethttp_shapes", "gin_shapes")
    with_taint = {a: extract_facts(FIXTURES / a) for a in apps}
    monkeypatch.setattr(fts._Scan, "_taint", lambda self, files: ([], [], [], []))
    for a in apps:
        without = extract_facts(FIXTURES / a)
        assert {k: with_taint[a][k] for k in plan_one} == {k: without[k] for k in plan_one}, a
        assert without["flows"] == [] and without["structs"] == [] and without["limited_functions"] == []


def test_output_is_deterministic_across_runs_and_file_creation_order(tmp_path):
    a = tmp_path / "one"
    b = tmp_path / "two"
    files = {"x/a.go": CASES["sql"][1] and _go(CASES["sql"][0], CASES["sql"][1]),
             "y/b.go": _go(CASES["path"][0], CASES["path"][1]),
             "main.go": OBJ}
    _write(a, files)
    _write(b, dict(reversed(list(files.items()))))
    first = json.dumps([extract_flows(a), extract_objects(a)], sort_keys=True)
    assert first == json.dumps([extract_flows(a), extract_objects(a)], sort_keys=True)
    assert first == json.dumps([extract_flows(b), extract_objects(b)], sort_keys=True)


def test_analysis_failure_in_one_declaration_is_listed_not_dropped(tmp_path, monkeypatch):
    import languages.go.frontend_taint as ft

    real = ft.DeclAnalyzer.check

    def boom(self):
        if self.decl.name == "second":
            raise ValueError("boom")
        return real(self)

    monkeypatch.setattr(ft.DeclAnalyzer, "check", boom)
    _write(tmp_path, {"main.go": TWO})
    doc = _doc(tmp_path)
    t = _two()
    assert [(f["class"], f["sink"]["line"]) for f in doc["flows"]] == [("sql", t["q1"]), ("sql", t["q3"])]
    assert [(x["function"], x["start_line"], x["reason"]) for x in doc["limited_functions"]] == \
        [("..second", t["second"], "analysis failed")]
    assert any("taint analysis error" in d for d in doc["diagnostics"])


def test_huge_declaration_is_limited_not_skipped(tmp_path, monkeypatch):
    import languages.go.frontend_taint as ft

    monkeypatch.setattr(ft, "_MAX_NODES", 20)
    _write(tmp_path, {"main.go": TWO})
    doc = _doc(tmp_path)
    t = _two()
    assert doc["flows"] == []
    assert sorted((x["start_line"], x["reason"]) for x in doc["limited_functions"]) == [
        (t["first"], "taint budget reached"), (t["second"], "taint budget reached"),
        (t["third"], "taint budget reached")]


def test_a_sanitizer_name_on_an_unknown_receiver_never_sanitizes(tmp_path, monkeypatch):
    # The shipped catalog has no method-form sanitizer, so add one: a name match alone (unknown receiver, the
    # package imported) must not remove taint. Only an import alias or a declared type proves a sanitizer.
    from languages.go.tables import load_tables
    tb = load_tables()
    row = {"pkg": "example.test/esc", "recv": "Esc", "name": "Clean", "result": 0, "cleans": ["xss_html"]}
    monkeypatch.setitem(tb.taint, "sanitizers", list(tb.taint["sanitizers"]) + [row])
    src = _go('"html/template"\n"net/http"\n"example.test/esc"', """var _ esc.Esc

type Helper interface{ Clean(s string) string }

func hs() Helper { return nil }

func unknown(r *http.Request) {
	h := hs()
	_ = template.HTML(h.Clean(r.FormValue("a")))
}
""")
    flows = _flows(tmp_path, {"main.go": src})
    assert [(f["class"], f["sink"]["line"]) for f in flows] == [("xss_html", _line_of(src, "h.Clean"))]


def test_generic_type_arguments_are_stripped_before_matching(tmp_path):
    src = _go('"database/sql"\n"net/http"', """type Box[T any] struct{ db *sql.DB }

type Pair[K comparable, V any] struct{ inner Box[V] }

func (b *Box[T]) Find(r *http.Request) {
	b.db.Query("S" + r.FormValue("a"))
}

func (p Pair[K, V]) Find(r *http.Request) {
	p.inner.db.Query("S" + r.FormValue("b"))
}

func free[T any](r *http.Request, b *Box[T]) {
	b.db.Query("S" + r.FormValue("c"))
}
""")
    flows = _flows(tmp_path, {"main.go": src})
    assert sorted((f["class"], f["sink"]["line"], f["source"]["kind"], f["via_unknown"]) for f in flows) == [
        ("sql", _line_of(src, 'r.FormValue("a")'), "request", False),
        ("sql", _line_of(src, 'r.FormValue("b")'), "request", False),
        ("sql", _line_of(src, 'r.FormValue("c")'), "request", False)]


# --------------------------------------------------------------------------
# fix round 1: object ids to non-catalog calls, hop cap, wide integer types, dot imports, work cap

def test_object_id_for_a_non_catalog_package_function_and_method(tmp_path):
    src = _go('"github.com/gin-gonic/gin"\n"example.test/svc"',
              'var s *svc.Service\nfunc h(c *gin.Context) {\n\tsvc.Get(c.Param("id"))\n'
              '\ts.Find(c.Param("id"))\n}')
    flows = _flows(tmp_path, {"main.go": src})
    oid = sorted((f["sink"]["line"], f["sink"]["arg"], f["identity"], f["via_unknown"])
                 for f in flows if f["class"] == "object_id")
    assert oid == [(_line_of(src, "svc.Get("), 0, "unknown", True), (_line_of(src, "s.Find("), 0, "unknown", True)]


def test_hops_are_capped_at_twenty_and_the_document_validates(tmp_path):
    lines = ['\ta1 :=\n\t\tr.FormValue("x")'] + [f"\ta{i} := a{i - 1}" for i in range(2, 36)]
    src = _go('"net/http"\nstdsql "database/sql"',
              "var db *stdsql.DB\nfunc h(w http.ResponseWriter, r *http.Request) {\n" + "\n".join(lines)
              + "\n\tdb.Query(a35)\n}")
    flows = _flows(tmp_path, {"main.go": src})
    sql = [f for f in flows if f["class"] == "sql"]
    assert len(sql) == 1 and len(sql[0]["hops"]) == 20
    _doc(tmp_path)


@pytest.mark.parametrize("ty", ["byte", "rune", "uint8", "int32"])
def test_byte_like_parameters_are_not_clean(tmp_path, ty):
    src = _go('stdsql "database/sql"', f'func f(db *stdsql.DB, b {ty}) {{\n\tdb.Query("S" + string(b))\n}}')
    assert _sig(_flows(tmp_path, {"main.go": src}), with_unk=True) == [("sql", "unproven", 8, True)]


def test_an_int_parameter_is_clean(tmp_path):
    src = _go('stdsql "database/sql"', 'func f(db *stdsql.DB, n int) {\n\tdb.Query("S" + string(n))\n}')
    assert _flows(tmp_path, {"main.go": src}) == []


def test_dot_imports_resolve_package_members(tmp_path):
    src = _go('"net/http"\n. "os/exec"\n. "database/sql"',
              'var db *DB\nfunc h(w http.ResponseWriter, r *http.Request) {\n'
              '\tCommand("sh", "-c", r.FormValue("a"))\n\tdb.Query("S" + r.FormValue("b"))\n}\n'
              'func p(name string) {\n\tCommand(name)\n}')
    flows = _flows(tmp_path, {"main.go": src})
    assert _sig(flows) == sorted([("command", "request", _line_of(src, 'Command("sh"')),
                                  ("sql", "request", _line_of(src, "db.Query(")),
                                  ("command", "unproven", _line_of(src, "Command(name)"))])


def _big_decl(n):
    """n tainted values all folded into one accumulator that is copied n times: quadratic in n."""
    lines = ['\tacc := ""'] + [f'\tx{i} := r.FormValue("k{i}")\n\tacc = acc + x{i}\n\tm{i} := acc' for i in range(n)]
    return _go('"net/http"\nstdsql "database/sql"',
               "var db *stdsql.DB\nfunc h(w http.ResponseWriter, r *http.Request, p string) {\n" + "\n".join(lines)
               + '\n\tdb.Query("S" + p)\n\tdb.Query(acc)\n}')


def test_work_cap_keeps_a_flow_at_the_sink_and_is_fast(tmp_path):
    import time
    src = _big_decl(1800)
    t0 = time.time()
    _write(tmp_path, {"main.go": src})
    flows, limited, _d = analyze_scan(tmp_path)
    assert time.time() - t0 < 10
    assert [x["reason"] for x in limited] == ["taint budget reached"]
    sinks = {f["sink"]["line"] for f in flows if f["class"] == "sql"}
    assert sinks == {_line_of(src, 'db.Query("S" + p)'), _line_of(src, "db.Query(acc)")}
    assert all(f["resolution"] == "name" and f["via_unknown"] for f in flows if f["source"]["kind"] == "unproven")
    assert [f for f in flows if f["source"]["api"] == "work cap reached"]
    # the request-source flow found before the cap is kept, not only the unproven fallback
    assert [f for f in flows if f["class"] == "sql" and f["source"]["kind"] == "request"
            and f["sink"]["line"] == _line_of(src, "db.Query(acc)")]
    _doc(tmp_path)


def test_pass_limit_is_a_budget_like_the_work_cap(tmp_path):
    rev = [f"\ta{i} := a{i + 1}" for i in range(1, 60)]
    src = _go('"net/http"\nstdsql "database/sql"',
              'var db *stdsql.DB\nfunc h(w http.ResponseWriter, r *http.Request, p string) {\n\ta60 := r.FormValue("x")\n'
              + "\n".join(rev) + '\n\tdb.Query("S" + p)\n\tdb.Query(a1)\n}')
    _write(tmp_path, {"main.go": src})
    flows, limited, _d = analyze_scan(tmp_path)
    assert [x["reason"] for x in limited] == ["taint budget reached"]
    assert {f["sink"]["line"] for f in flows if f["class"] == "sql"} == {
        _line_of(src, 'db.Query("S" + p)'), _line_of(src, "db.Query(a1)")}
    assert all(f["via_unknown"] for f in flows if f["source"]["kind"] == "unproven")
    _doc(tmp_path)


IDENT2 = """package main

import (
	"context"
	stdsql "database/sql"

	sq "github.com/Masterminds/squirrel"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gopkg.in/mgo.v2"
)

var sdb *stdsql.DB
var col *mgo.Collection

func GormWhere(c *gin.Context, db *gorm.DB) {
	uid := c.GetString("userID")
	id := c.Query("order_id")
	var o Doc
	db.Where("id = ? AND owner = ?", id, uid).First(&o)
}

func GormUpdateValue(c *gin.Context, db *gorm.DB) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	db.Where("id = ?", id).Update("owner_id", uid)
}

func GormUpdatesValue(c *gin.Context, db *gorm.DB) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	db.Where("id = ?", id).Updates(map[string]any{"owner_id": uid})
}

func GormModelValue(c *gin.Context, db *gorm.DB) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	db.Model(&Doc{ID: id, Owner: uid}).Update("note", "x")
}

func LocalCall(c *gin.Context) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	loadDoc(id, uid)
}

func Squirrel(c *gin.Context) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	sq.Select("*").From("docs").Where("id = ? AND owner = ?", id, uid)
}

func Mgo(c *gin.Context) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	col.Find(map[string]string{"id": id, "owner": uid})
}

func RawWhere(c *gin.Context) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	sdb.Exec("UPDATE docs SET note = note WHERE id = ? AND owner = ?", id, uid)
}

func RawWhereDollar(c *gin.Context) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	sdb.Query("SELECT * FROM docs WHERE owner = $2 AND id = $1", id, uid)
}

func RawSetValue(c *gin.Context) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	sdb.Exec("UPDATE docs SET editor = ? WHERE id = ?", uid, id)
}

func RawContextValue(c *gin.Context) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	ctx := context.WithValue(context.Background(), "u", uid)
	sdb.QueryRowContext(ctx, "SELECT * FROM docs WHERE id = ?", id)
}

func RawNoLiteral(c *gin.Context, q string) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	sdb.Exec(q, id, uid)
}

type Doc struct{ ID, Owner string }

func loadDoc(id, owner string) {}
"""


def test_identity_query_only_when_the_identity_is_provably_a_filter(tmp_path):
    flows = _flows(tmp_path, {"main.go": IDENT2})
    got = {}
    for f in flows:
        if f["class"] == "object_id":
            fn = next(t for t in reversed(IDENT2[:sum(len(x) + 1 for x in IDENT2.splitlines()[:f["sink"]["line"]])].split("func "))
                      if t).split("(")[0]
            got[fn] = f["identity"]
    assert got == {"GormWhere": "unknown", "GormUpdateValue": "unknown", "GormUpdatesValue": "unknown", "GormModelValue": "unknown", "LocalCall": "unknown", "Squirrel": "unknown", "Mgo": "unknown",
                   "RawWhere": "query", "RawWhereDollar": "query", "RawSetValue": "unknown",
                   "RawContextValue": "unknown", "RawNoLiteral": "unknown"}


IDENT3 = """package main

import (
	stdsql "database/sql"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

var sdb *stdsql.DB

func RawOr(c *gin.Context) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	sdb.Query("SELECT * FROM docs WHERE id = ? OR owner = ?", id, uid)
}

func RawOrParen(c *gin.Context) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	sdb.Query("SELECT * FROM docs WHERE id = ? AND (owner = ? or public = 1)", id, uid)
}

func RawOrDollar(c *gin.Context) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	sdb.Query("SELECT * FROM docs WHERE id = $1 OR owner = $2", id, uid)
}

func RawNe(c *gin.Context) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	sdb.Query("SELECT * FROM docs WHERE id = ? AND owner <> ?", id, uid)
}

func RawBang(c *gin.Context) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	sdb.Query("SELECT * FROM docs WHERE id = ? AND owner != ?", id, uid)
}

func RawNot(c *gin.Context) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	sdb.Query("SELECT * FROM docs WHERE id = ? AND NOT owner = ?", id, uid)
}

func RawOwnerOnly(c *gin.Context) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	sdb.Query("SELECT * FROM docs WHERE id = ? AND author = ?", id, uid)
}

func GormWhereOr(c *gin.Context, db *gorm.DB) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	var d Doc
	db.Where("id = ? OR owner = ?", id, uid).First(&d)
}

func GormFindOr(c *gin.Context, db *gorm.DB) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	var d Doc
	db.Find(&d, "id = ? OR owner = ?", id, uid)
}

func GormNot(c *gin.Context, db *gorm.DB) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	var d Doc
	db.Not("id = ? AND owner = ?", id, uid).Find(&d)
}

func GormOrCall(c *gin.Context, db *gorm.DB) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	var d Doc
	db.Where("id = ?", id).Or("owner = ?", uid).First(&d)
}

func GormNotCall(c *gin.Context, db *gorm.DB) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	var d Doc
	db.Where("id = ?", id).Not("owner = ?", uid).First(&d)
}

func GormNe(c *gin.Context, db *gorm.DB) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	var d Doc
	db.Where("id = ? AND owner <> ?", id, uid).First(&d)
}

func GormAnd(c *gin.Context, db *gorm.DB) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	var d Doc
	db.Where("id = ? AND owner = ?", id, uid).First(&d)
}

func GormFindAnd(c *gin.Context, db *gorm.DB) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	var d Doc
	db.Find(&d, "id = ? AND owner = ?", id, uid)
}

type Doc struct{ ID, Owner string }
"""


def test_identity_in_or_not_or_negative_context_is_not_a_filter(tmp_path):
    flows = _flows(tmp_path, {"main.go": IDENT3})
    lines = IDENT3.splitlines()
    got = {}
    for f in flows:
        if f["class"] == "object_id":
            ln = f["sink"]["line"]
            fn = next(lines[i].split("(")[0][5:] for i in range(ln - 1, -1, -1) if lines[i].startswith("func "))
            got[fn] = f["identity"]
    unknown = ("RawOr", "RawOrParen", "RawOrDollar", "RawNe", "RawBang", "RawNot", "GormWhereOr", "GormFindOr",
               "GormNot", "GormOrCall", "GormNotCall", "GormNe")
    want = {k: "unknown" for k in unknown}
    want.update({"RawOwnerOnly": "query", "GormAnd": "unknown", "GormFindAnd": "unknown"})
    assert got == want


_ALLOW_HDR = '''package main

import (
	stdsql "database/sql"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

var sdb *stdsql.DB

type Doc struct{ ID, Owner string }

const condOr = "id = ? OR owner = ?"

func H(c *gin.Context, db *gorm.DB) {
	uid := c.GetString("userID")
	id := c.Query("doc_id")
	%s
}
'''

_ALLOW_CASES = {
    # (statement, expected identity)
    "xor": ('sdb.Query("SELECT * FROM docs WHERE id = ? XOR owner = ?", id, uid)', "unknown"),
    "pipes": ('sdb.Query("SELECT * FROM docs WHERE id = ? || owner = ?", id, uid)', "unknown"),
    "distinct_from": ('sdb.Query("SELECT * FROM docs WHERE id = $1 AND owner IS DISTINCT FROM $2", id, uid)', "unknown"),
    "gt": ('sdb.Query("SELECT * FROM docs WHERE id = ? AND owner > ?", id, uid)', "unknown"),
    "le": ('sdb.Query("SELECT * FROM docs WHERE id = ? AND owner <= ?", id, uid)', "unknown"),
    "like": ('sdb.Query("SELECT * FROM docs WHERE id = ? AND owner LIKE ?", id, uid)', "unknown"),
    "in": ('sdb.Query("SELECT * FROM docs WHERE id = ? AND owner IN (?)", id, uid)', "unknown"),
    "between": ('sdb.Query("SELECT * FROM docs WHERE id = ? AND owner BETWEEN ? AND ?", id, uid, uid)', "unknown"),
    "is_null": ('sdb.Query("SELECT * FROM docs WHERE id = ? AND owner IS NULL AND x = ?", id, uid)', "unknown"),
    "func": ('sdb.Query("SELECT * FROM docs WHERE id = ? AND lower(owner) = ?", id, uid)', "unknown"),
    "subquery": ('sdb.Query("SELECT * FROM docs WHERE id = ? AND owner = (SELECT ?)", id, uid)', "unknown"),
    "comment": ('sdb.Query("SELECT * FROM docs WHERE id = ? /* x */ AND owner = ?", id, uid)', "unknown"),
    "escaped_or": ('sdb.Query("SELECT * FROM docs WHERE id = ?\\n\\tOr\\towner = ?", id, uid)', "unknown"),
    "escaped_hex_or": ('sdb.Query("SELECT * FROM docs WHERE id = ?\\x20\\x4fR owner = ?", id, uid)', "unknown"),
    "raw_multiline_or": ('sdb.Query(`SELECT * FROM docs\nWHERE id = ?\n  oR owner = ?`, id, uid)', "unknown"),
    "concat_or": ('sdb.Query("SELECT * FROM docs WHERE id = ? " + "OR owner = ?", id, uid)', "unknown"),
    "union_tail": ('sdb.Query("SELECT * FROM docs WHERE id = ? AND owner = ? UNION SELECT * FROM docs", id, uid)', "unknown"),
    "gorm_split_or": ('var d Doc\n\tq := db.Where("id = ? AND owner = ?", id, uid)\n\tq.Or("public = ?", true).First(&d)', "unknown"),
    "gorm_split_plain": ('var d Doc\n\tq := db.Where("id = ? AND owner = ?", id, uid)\n\tq.First(&d)', "unknown"),
    "gorm_chained_where_or": ('var d Doc\n\tdb.Where("id = ?", id).Where("owner = ? or public", uid).First(&d)', "unknown"),
    "gorm_map": ('var d Doc\n\tdb.Where(map[string]interface{}{"id": id, "owner": uid}).First(&d)', "unknown"),
    "gorm_struct": ('var d Doc\n\tdb.Where(&Doc{ID: id, Owner: uid}).First(&d)', "unknown"),
    "gorm_in": ('var d Doc\n\tdb.Where("id = ? AND owner IN ?", id, []string{uid, c.Query("o")}).First(&d)', "unknown"),
    "gorm_scopes": ('var d Doc\n\tdb.Scopes(pub).Where("id = ? AND owner = ?", id, uid).First(&d)', "unknown"),
    "gorm_or_before": ('var d Doc\n\tdb.Or("public = 1").Where("id = ? AND owner = ?", id, uid).First(&d)', "unknown"),
    "gorm_const_or": ('var d Doc\n\tdb.Where(condOr, id, uid).First(&d)', "unknown"),
    "gorm_not_in": ('var d Doc\n\tdb.Find(&d, "id = ? and owner not in (?)", id, uid)', "unknown"),
    "gorm_gt": ('var d Doc\n\tdb.Where("id = ? AND owner > ?", id, uid).First(&d)', "unknown"),
    # positive controls
    # R5-1: the whole statement is allowlisted, not only the text after WHERE
    "raw_subselect_head": ('sdb.Query("SELECT * FROM (SELECT * FROM docs) d WHERE d.id = ? AND d.owner = ?", id, uid)', "unknown"),
    "raw_union_head": ('sdb.Query("SELECT d.* FROM docs d JOIN (SELECT ? AS i) p ON d.id = p.i UNION SELECT * FROM docs WHERE id = ? AND owner = ?", id, id, uid)', "unknown"),
    "raw_union_plain_head": ('sdb.Query("SELECT * FROM docs UNION SELECT * FROM docs WHERE id = ? AND owner = ?", id, uid)', "unknown"),
    "raw_semicolon_head": ('sdb.Query("SELECT * FROM docs; DELETE FROM x WHERE id = ? AND owner = ?", id, uid)', "unknown"),
    "raw_head_paren": ('sdb.Query("SELECT lower(a) FROM docs WHERE id = ? AND owner = ?", id, uid)', "unknown"),
    "raw_head_join": ('sdb.Query("SELECT * FROM docs d JOIN o ON o.x = d.x WHERE d.id = ? AND d.owner = ?", id, uid)', "unknown"),
    "raw_update_ok": ('sdb.Exec("UPDATE docs SET name = ? WHERE id = ? AND owner = ?", "n", id, uid)', "query"),
    "raw_delete_ok": ('sdb.Exec("DELETE FROM docs WHERE id = ? AND owner = ?", id, uid)', "query"),
    "raw_select_alias_ok": ('sdb.Query("SELECT d.a, d.b FROM docs AS d WHERE d.id = ? AND d.owner = ?", id, uid)', "query"),
    # a gorm chain never proves an owner filter, whatever the root
    "gorm_range_root": ('var d Doc\n\tfor _, q := range []*gorm.DB{db.Or("x")} {\n\t\tq.Where("id = ? AND owner = ?", id, uid).First(&d)\n\t}', "unknown"),
    "gorm_typeswitch_root": ('var d Doc\n\tvar v interface{} = db.Or("x")\n\tswitch q := v.(type) {\n\tcase *gorm.DB:\n\t\tq.Where("id = ? AND owner = ?", id, uid).First(&d)\n\t}', "unknown"),
    "gorm_var_root": ('var d Doc\n\tvar q *gorm.DB = db\n\tq.Where("id = ? AND owner = ?", id, uid).First(&d)', "unknown"),
    "gorm_reassigned_param": ('var d Doc\n\tdb = db.Or("x")\n\tdb.Where("id = ? AND owner = ?", id, uid).First(&d)', "unknown"),
    "gorm_closure_param": ('var d Doc\n\tf := func(tx *gorm.DB) { tx.Where("id = ? AND owner = ?", id, uid).First(&d) }\n\tf(db)', "unknown"),
    "raw_and": ('sdb.Query("SELECT * FROM docs WHERE id = ? AND owner_id = ?", id, uid)', "query"),
    "raw_and_newline": ('sdb.Query("SELECT * FROM docs WHERE id = ?\\n AND owner = ?", id, uid)', "query"),
    "raw_order_by": ('sdb.Query("SELECT * FROM docs WHERE id = ? AND owner = ? ORDER BY x LIMIT 5", id, uid)', "query"),
    "raw_quoted_dollar": ('sdb.Query("SELECT * FROM docs WHERE id = $1 and owner = $2", id, uid)', "query"),
    "gorm_and": ('var d Doc\n\tdb.Where("id = ? AND owner_id = ?", id, uid).First(&d)', "unknown"),
    "gorm_first_cond": ('var d Doc\n\tdb.First(&d, "id = ? AND owner_id = ?", id, uid)', "unknown"),
    "gorm_find_and": ('var d Doc\n\tdb.Find(&d, "id = ? AND `owner` = ?", id, uid)', "unknown"),
    "gorm_paren": ('var d Doc\n\tdb.Where("(id = ? AND owner = ?)", id, uid).First(&d)', "unknown"),
    # review shapes: a gorm chain is unknown in every case (the tool no longer proves a gorm owner filter)
    "gorm_live_side_call": ('var d Doc\n\tf := func(tx *gorm.DB) { tx.Or("public = 1"); tx.Where("id = ? AND owner = ?", id, uid).First(&d) }\n\tf(db.Where("t = ?", "t"))', "unknown"),
    "gorm_session_newdb": ('var d Doc\n\tdb.Where("owner = ?", uid).Session(&gorm.Session{NewDB: true}).First(&d, "id = ?", id)', "unknown"),
    "gorm_table_join": ('var d Doc\n\tdb.Table("docs JOIN shares ON 1 = 1").Where("id = ? AND owner = ?", id, uid).First(&d)', "unknown"),
    "gorm_select_comment": ('var d Doc\n\tdb.Select("* FROM users --").Where("id = ? AND owner = ?", id, uid).First(&d)', "unknown"),
    "gorm_where_newline_or": ('var d Doc\n\tdb.Where("t = 1\\nOR public = 1").Where("id = ? AND owner = ?", id, uid).First(&d)', "unknown"),
    "gorm_callback": ('var d Doc\n\tdb.Callback().Query().Register("w", func(x *gorm.DB) { x.Or("public = 1") })\n\tdb.Where("id = ? AND owner = ?", id, uid).First(&d)', "unknown"),
    # Task 9 items 2 and 3: a pointer rebinding and a closure given a widened builder
    "gorm_ptr_rebind": ('var d Doc\n\tp := &db\n\t*p = db.Or("x")\n\tdb.Where("id = ? AND owner = ?", id, uid).First(&d)', "unknown"),
    "gorm_closure_widened": ('var d Doc\n\tf := func(tx *gorm.DB) { tx.Where("id = ? AND owner = ?", id, uid).First(&d) }\n\tf(db.Or("x"))', "unknown"),
}


def _allow_identity(tmp_path, stmt):
    flows = _flows(tmp_path, {"main.go": _ALLOW_HDR % stmt})
    return sorted({f["identity"] for f in flows if f["class"] == "object_id"})


@pytest.mark.parametrize("key", list(_ALLOW_CASES))
def test_identity_query_only_for_and_joined_equality_filters(tmp_path, key):
    stmt, want = _ALLOW_CASES[key]
    assert _allow_identity(tmp_path, stmt) == [want], key


def test_go_unquote_decodes_escapes():
    from languages.go.frontend_taint import _go_unquote
    assert _go_unquote("a\\n\\tOr\\x20b\\u0041\\101") == "a\n\tOr bAA"
    assert _go_unquote("\\q") is None and _go_unquote("\\'") is None and _go_unquote("\\xZZ") is None
    assert _go_unquote("\\xff") is None


def test_fact_document_never_emits_the_no_flows_key(tmp_path, monkeypatch):
    import languages.go.frontend_taint as ft

    monkeypatch.setattr(ft, "_MAX_NODES", 20)
    _write(tmp_path, {"main.go": TWO})
    _flows, limited, _d = analyze_scan(tmp_path)
    assert limited and all(x.get(ft._DROPPED) for x in limited)       # the model sees it
    doc = _doc(tmp_path)
    assert all(set(x) == {"function", "file", "start_line", "end_line", "reason"}
               for x in doc["limited_functions"])

# --------------------------------------------------------------------------
# an outgoing request: only its URL and Host decide where it goes (same source as request_test.go of the helper)

REQUEST_SRC = '''package outreq

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"database/sql"
)

const fixed = "https://api.example.test/v1"

type payload struct{ Name string }
type api struct {
	client *http.Client
	base   string
}
type l3 struct{ req *http.Request }
type l2 struct{ in *l3 }
type l1 struct{ in *l2 }
type l0 struct{ in *l1 }

var db *sql.DB

func BodyOnly(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	http.DefaultClient.Do(req)
}

func BodyJSON(w http.ResponseWriter, r *http.Request) {
	buf, _ := json.Marshal(payload{Name: r.FormValue("b")})
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, fixed, bytes.NewBuffer(buf))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	(&http.Client{}).Do(req)
}

func BodyProxied(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest(r.Method, fixed, r.Body)
	http.DefaultClient.Do(req)
}

func BodyTransport(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	(&http.Transport{}).RoundTrip(req)
}

func BodyWithContext(w http.ResponseWriter, r *http.Request) {
	ctx := context.WithValue(r.Context(), "k", r.FormValue("k"))
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	req = req.WithContext(ctx)
	http.DefaultClient.Do(req.Clone(ctx))
}

func BodyField(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, nil)
	req.Body = io.NopCloser(strings.NewReader(r.FormValue("b")))
	http.DefaultClient.Do(req)
}

func BodyLiteral(w http.ResponseWriter, r *http.Request) {
	u, _ := url.Parse(fixed)
	http.DefaultClient.Do(&http.Request{Method: r.FormValue("m"), URL: u, Body: io.NopCloser(strings.NewReader(r.FormValue("b")))}) // @lit
}

func (a *api) send(method, path string, body io.Reader) {
	req, err := http.NewRequest(method, a.base+path, body) // @execnew
	if err != nil {
		return
	}
	req.Header.Set("X", "1")
	a.exec(req)
}

func (a *api) exec(req *http.Request) { a.client.Do(req) } // @exec

func BodyWrapped(w http.ResponseWriter, r *http.Request) {
	a := &api{client: http.DefaultClient, base: fixed}
	a.send("POST", "/x", strings.NewReader(r.FormValue("b")))
}

func addHeader(req *http.Request, v string) { req.Header["X-User"] = []string{v} }

func HeaderOnly(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("GET", fixed, nil)
	addHeader(req, r.FormValue("h"))
	http.DefaultClient.Do(req)
}

func URLWrapped(w http.ResponseWriter, r *http.Request) {
	a := &api{client: http.DefaultClient, base: fixed}
	a.send2(r.FormValue("u")) // @uw
}

func (a *api) send2(u string) {
	req, _ := http.NewRequest("GET", u, nil) // @uwnew
	a.exec2(req)
}

func (a *api) exec2(req *http.Request) { a.client.Do(req) } // @uwdo

func URLBoth(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("u") // @both
	req, _ := http.NewRequest("POST", v, strings.NewReader(v)) // @bothnew
	http.DefaultClient.Do(req.WithContext(r.Context())) // @bothdo
}

func HostField(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("GET", fixed, nil)
	req.Host = r.FormValue("h") // @host
	http.DefaultClient.Do(req) // @hostdo
}

func URLField(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("GET", fixed, strings.NewReader(r.FormValue("b")))
	req.URL, _ = url.Parse(r.FormValue("u")) // @ufield
	http.DefaultClient.Do(req) // @ufielddo
}

func HostCallee(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("GET", fixed, strings.NewReader(r.FormValue("b")))
	setHost(req, r.FormValue("h")) // @hc
	http.DefaultClient.Do(req) // @hcdo
}

func setHost(req *http.Request, h string) { req.Host = h }

// the host is written through the URL pointer; the body carries request data too
func URLHost(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	req.URL.Host = r.FormValue("h") // @uh
	http.DefaultClient.Do(req) // @uhdo
}

func URLAlias(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	u := req.URL
	u.Host = r.FormValue("h") // @ua
	http.DefaultClient.Do(req) // @uado
}

func URLShared(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	other := req.WithContext(r.Context())
	req.URL.Host = r.FormValue("h") // @us
	http.DefaultClient.Do(other) // @usdo
}

func RequestAlias(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	other := req
	other.URL.Host = r.FormValue("h") // @ra
	http.DefaultClient.Do(req) // @rado
}

func VarAlias(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	var other *http.Request = req
	other.Host = r.FormValue("h") // @va
	http.DefaultClient.Do(req) // @vado
}

func HostPointer(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	p := &req.Host
	*p = r.FormValue("h") // @hp
	http.DefaultClient.Do(req) // @hpdo
}

func CopyShared(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	other := req.WithContext(r.Context())
	other.URL.Host = r.FormValue("h") // @cs
	http.DefaultClient.Do(req) // @csdo
}

func BodyCopies(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	req = req.WithContext(r.Context())
	http.DefaultClient.Do(req)
	http.DefaultClient.Do(req.WithContext(r.Context()))
}

func RequestKept(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	k := &l3{req: req}
	k.req.URL.Host = r.FormValue("h") // @rk
	http.DefaultClient.Do(req) // @rkdo
}

func QueryEncoded(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	q := req.URL.Query()
	q.Set("q", r.FormValue("q"))
	req.URL.RawQuery = q.Encode()
	http.DefaultClient.Do(req) // @qe
}

// requests that come back from a function
func build(body io.Reader) *http.Request {
	req, _ := http.NewRequest("POST", fixed, body)
	return req
}

func buildErr(ctx context.Context, body io.Reader) (*http.Request, error) {
	return http.NewRequestWithContext(ctx, "POST", fixed, body)
}

func withAuth(req *http.Request) *http.Request {
	req.Header.Set("Authorization", "x")
	return req
}

func withCtx(req *http.Request) *http.Request { return withAuth(req).WithContext(context.Background()) }

type maker interface{ make(body io.Reader) *http.Request }
type made struct{}

func (made) make(body io.Reader) *http.Request { return build(body) }

func RetHost(w http.ResponseWriter, r *http.Request) {
	req := build(strings.NewReader(r.FormValue("b")))
	req.URL.Host = r.FormValue("h") // @rh
	http.DefaultClient.Do(req) // @rhdo
}

func RetClean(w http.ResponseWriter, r *http.Request) {
	req := build(nil)
	req.URL.Host = r.FormValue("h") // @rc
	http.DefaultClient.Do(req) // @rcdo
}

func RetScheme(w http.ResponseWriter, r *http.Request) {
	req, err := buildErr(r.Context(), strings.NewReader(r.FormValue("b")))
	if err != nil {
		return
	}
	req.URL.Scheme = r.FormValue("h") // @rs
	http.DefaultClient.Do(req) // @rsdo
}

func RetWhole(w http.ResponseWriter, r *http.Request) {
	req := build(strings.NewReader(r.FormValue("b")))
	u, _ := url.Parse(r.FormValue("h")) // @rw
	*req.URL = *u
	http.DefaultClient.Do(req) // @rwdo
}

func RetURLAlias(w http.ResponseWriter, r *http.Request) {
	req := build(strings.NewReader(r.FormValue("b")))
	u := req.URL
	u.Host = r.FormValue("h") // @ru
	http.DefaultClient.Do(req) // @rudo
}

func RetIface(w http.ResponseWriter, r *http.Request) {
	var m maker = made{}
	req := m.make(strings.NewReader(r.FormValue("b")))
	req.URL.Host = r.FormValue("h") // @ri
	http.DefaultClient.Do(req) // @rido
}

func RetPassed(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	req = withAuth(req)
	req.URL.Host = r.FormValue("h") // @rp
	http.DefaultClient.Do(req) // @rpdo
}

func RetPassedOther(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	other := withAuth(req)
	other.URL.Host = r.FormValue("h") // @ro
	http.DefaultClient.Do(req) // @rodo
}

func RetPassedCopy(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	other := withCtx(req)
	other.URL.Host = r.FormValue("h") // @ry
	http.DefaultClient.Do(req) // @rydo
}

func RetPassedBack(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	other := withAuth(req)
	req.URL.Host = r.FormValue("h") // @rz
	http.DefaultClient.Do(other) // @rzdo
}

func RetBody(w http.ResponseWriter, r *http.Request) {
	req := build(strings.NewReader(r.FormValue("b")))
	http.DefaultClient.Do(req) // @rbdo
}

func RetBodyPath(w http.ResponseWriter, r *http.Request) {
	req := build(strings.NewReader(r.FormValue("b")))
	req.URL.Path = "/v2"
	http.DefaultClient.Do(req) // @rqdo
}

func RetQuery(w http.ResponseWriter, r *http.Request) {
	req := build(strings.NewReader(r.FormValue("b")))
	q := req.URL.Query()
	q.Set("q", r.FormValue("q"))
	req.URL.RawQuery = q.Encode()
	http.DefaultClient.Do(req) // @rtdo
}

func RetBodyPassed(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b")))
	req = withAuth(req)
	resp, _ := http.DefaultClient.Do(req) // @rndo
	_ = resp
}

// the body is read back and used as the URL of a second request
func BodyBack(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b"))) // @back
	raw, _ := io.ReadAll(req.Body)
	http.Get(string(raw)) // @backget
	db.Query(string(raw)) // @backsql
	next, _ := http.NewRequest("GET", string(raw), nil) // @backnew
	http.DefaultClient.Do(next) // @backdo
}

// the request is four steps below the parameter: the part is cut off the path
func Deep(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b"))) // @deep
	deepSend(&l0{in: &l1{in: &l2{in: &l3{req: req}}}})
}

func deepSend(x *l0) { http.DefaultClient.Do(x.in.in.in.req) } // @deepdo

// a function without a body may do anything with the request
func Dumped(w http.ResponseWriter, r *http.Request) {
	req, _ := http.NewRequest("POST", fixed, strings.NewReader(r.FormValue("b"))) // @dump
	httputil.DumpRequestOut(req, true)
	http.DefaultClient.Do(req) // @dumpdo
}
'''

# marker of the sink line -> every ssrf flow of the front end there comes from one of these source markers
REQUEST_SSRF = {"uwnew": None, "uwdo": None, "bothnew": "both", "bothdo": "both", "hostdo": "host", "ufielddo": "ufield",
                "hcdo": None, "backget": "back", "backnew": "back", "backdo": "back", "exec": None, "execnew": None,
                "dumpdo": "dump", "deepdo": None, "lit": "lit",
                "uhdo": "uh", "uado": None, "usdo": None, "rado": None, "rkdo": None, "qe": None,
                "vado": None, "hpdo": None, "csdo": None,
                "rhdo": "rh", "rcdo": "rc", "rsdo": "rs", "rwdo": "rw", "rudo": None, "rido": "ri", "rpdo": "rp", "rodo": None,
                "rydo": None, "rzdo": "rz", "rbdo": None, "rqdo": None, "rtdo": None, "rndo": None}


def test_request_data_outside_the_url_and_host_of_a_request_is_no_ssrf(tmp_path):
    flows = [f for f in _flows(tmp_path, {"main.go": REQUEST_SRC}) if f["class"] == "ssrf"]
    marks = {line.split("// @")[1].strip(): i for i, line in enumerate(REQUEST_SRC.splitlines(), 1) if "// @" in line}
    by_sink = {}
    for f in flows:
        by_sink.setdefault(f["sink"]["line"], []).append(f)
    allowed = {marks[m] for m in REQUEST_SSRF if m in marks}
    lines = REQUEST_SRC.splitlines()
    assert [(n, lines[n - 1].strip()) for n in sorted(by_sink) if n not in allowed] == []
    for m, src in REQUEST_SSRF.items():
        assert m not in marks or by_sink.get(marks[m]), m
        if src is not None and m in marks:
            assert marks[src] in {f["source"]["line"] for f in by_sink[marks[m]]}, m
