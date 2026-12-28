"""Task 3: the degraded front end emits the four watch fact kinds (calls, composites, compares, assigns),
every one at resolution "name", mirroring the go-ir helper (tools/go-ir/internal/watch)."""
import dataclasses
import json

import jsonschema
import pytest

from languages.go import frontend_ts, model
from languages.go.facts import SCHEMA_PATH, load_facts
from languages.go.frontend_ts import extract_facts
from languages.go.tables import load_tables

HEAD = 'package main\n\n'


def _write(root, name, text):
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _doc(tmp_path, src=None, files=None, rows=()):
    """The front end's fact document for one source (main.go) or several files."""
    for name, text in (files or {"main.go": src}).items():
        _write(tmp_path, name, text)
    if rows:
        t = load_tables()
        extra = dataclasses.replace(t, watch={**t.watch, "calls": list(rows)})     # only the test's rows: the shipped table grows
        frontend_ts.load_tables = lambda: extra
    try:
        doc = extract_facts(tmp_path)
    finally:
        frontend_ts.load_tables = load_tables
    jsonschema.validate(doc, json.loads(SCHEMA_PATH.read_text()))
    load_facts(doc)
    return doc


def _calls(doc, name=None):
    return [c for c in doc["calls"] if name is None or c["name"] == name]


def _const(v):
    return v["const"]


def _comp(doc, name):
    return [c for c in doc["composites"] if c["type_name"] == name]


def test_every_fact_is_by_name(tmp_path):
    d = _doc(tmp_path, HEAD + 'import (\n\t"crypto/aes"\n\t"crypto/tls"\n)\n\nconst apiKey = "abc"\n\n'
             'func main() {\n\t_ = tls.Config{InsecureSkipVerify: true}\n\taes.NewCipher(nil)\n\tif apiKey == "x" {\n\t}\n}\n')
    kinds = d["calls"] + d["composites"] + d["compares"] + d["assigns"]
    assert len(d["calls"]) == len(d["composites"]) == len(d["compares"]) == len(d["assigns"]) == 1
    assert {f["resolution"] for f in kinds} == {"name"}


@pytest.mark.parametrize("name,src,field,want", [
    ("literal", 'func main() { _ = &tls.Config{InsecureSkipVerify: true} }', "InsecureSkipVerify", "true"),
    ("named const", 'const skip = true\nfunc main() { _ = &tls.Config{InsecureSkipVerify: skip} }',
     "InsecureSkipVerify", "true"),
    ("version const", 'func main() { _ = tls.Config{MinVersion: tls.VersionTLS10} }', "MinVersion", "769"),
    ("package var", 'var skip = true\nfunc main() { _ = tls.Config{InsecureSkipVerify: skip} }',
     "InsecureSkipVerify", "true"),
    ("package var assigned elsewhere", 'var skip = true\nfunc init() { skip = false }\n'
     'func main() { _ = tls.Config{InsecureSkipVerify: skip} }', "InsecureSkipVerify", None),
    ("parameter", 'func mk(skip bool) *tls.Config { return &tls.Config{InsecureSkipVerify: skip} }',
     "InsecureSkipVerify", None),
    ("parameter shadows a constant", 'const skip = true\nfunc mk(skip bool) *tls.Config { return &tls.Config{InsecureSkipVerify: skip} }',
     "InsecureSkipVerify", None),
    ("other package", 'func main() { _ = tls.Config{MinVersion: conf.Min} }', "MinVersion", None),
    ("expression", 'const a = 3\nfunc main() { _ = tls.Config{MinVersion: a + 766} }', "MinVersion", "769"),
])
def test_tls_config_shapes(tmp_path, name, src, field, want):
    d = _doc(tmp_path, HEAD + 'import (\n\t"crypto/tls"\n\t"example.test/conf"\n)\n\nvar _ = conf.Min\n' + src + "\n")
    cs = _comp(d, "Config")
    assert len(cs) == 1 and cs[0]["origin"] == "literal" and cs[0]["pkg"] == "crypto/tls"
    assert _const(cs[0]["fields"][field]) == want


def test_field_assignment_after_construction(tmp_path):
    d = _doc(tmp_path, HEAD + 'import "crypto/tls"\n\nfunc main() {\n\tcfg := &tls.Config{}\n\tcfg.InsecureSkipVerify = true\n}\n')
    lit, asg = _comp(d, "Config")
    assert (lit["origin"], lit["var"], lit["line"]) == ("literal", "cfg", 6)
    assert (asg["origin"], asg["var"], asg["line"], asg["resolution"]) == ("assign", "cfg", 7, "name")
    assert list(asg["fields"]) == ["InsecureSkipVerify"] and _const(asg["fields"]["InsecureSkipVerify"]) == "true"
    assert asg["function"].endswith(".main")


def test_field_assignment_on_unresolved_literal_and_declared_type(tmp_path):
    d = _doc(tmp_path, HEAD + 'import tls "crypto/tls/v2"\nimport t2 "crypto/tls"\n\n'
             'func a() {\n\tcfg := &tls.Config{}\n\tcfg.InsecureSkipVerify = true\n\tother := 1\n\t_ = other\n}\n'
             'func b(c *t2.Config) {\n\tc.InsecureSkipVerify = true\n}\n'
             'func c() {\n\tvar x t2.Config\n\tx.MinVersion = 1\n}\n')
    assert [(c["origin"], c["pkg"], c["var"]) for c in _comp(d, "Config")] == [
        ("literal", "crypto/tls/v2", "cfg"), ("assign", "crypto/tls/v2", "cfg"),
        ("assign", "crypto/tls", "c"), ("assign", "crypto/tls", "x")]


def test_nested_composites_each_get_a_fact(tmp_path):
    d = _doc(tmp_path, HEAD + 'import (\n\t"crypto/tls"\n\t"net/http"\n)\n\nfunc main() {\n'
             '\t_ = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}\n}\n')
    tr, cfg = _comp(d, "Transport")[0], _comp(d, "Config")[0]
    assert tr["fields"]["TLSClientConfig"]["kind"] == "composite" and tr["var"] is None
    assert cfg["var"] == "TLSClientConfig" and cfg["pkg"] == "crypto/tls"


def _key(tmp_path, body):
    d = _doc(tmp_path, HEAD + 'import (\n\t"crypto/aes"\n\t"crypto/rand"\n)\n\nvar key = []byte("k1")\nvar _ = rand.Reader\n'
             + body + "\nfunc main() { aes.NewCipher(key) }\n")
    (c,) = _calls(d, "NewCipher")
    return _const(c["args"][0])


@pytest.mark.parametrize("name,body,want", [
    ("rand.Read", 'func init() { rand.Read(key) }', None),
    ("copy", 'func init() { copy(key, []byte("zz")) }', None),
    ("index assign", 'func init() { key[0] = 1 }', None),
    ("reassigned", 'func init() { key = []byte("k2") }', None),
    ("address taken", 'func init() { p := &key; _ = p }', None),
    ("append first arg", 'func init() { _ = append(key[:0], 1) }', None),
    ("other call", 'func fill(b []byte) {}\nfunc init() { fill(key) }', None),
    ("slice passed", 'func fill(b []byte) {}\nfunc init() { fill(key[:2]) }', None),
    ("method receiver", 'func init() { key.Reset() }', None),
    ("only the watched call", '', "k1"),
    ("len and conversion are reads", 'func init() { _ = len(key); _ = string(key) }', "k1"),
])
def test_package_slice_const_only_if_never_written(tmp_path, name, body, want):
    assert _key(tmp_path, body) == want


def test_package_string_variable_is_a_value(tmp_path):
    d = _doc(tmp_path, HEAD + 'import "crypto/aes"\n\nvar pw = "p"\n\nfunc use(string) {}\n'
             'func main() { use(pw); aes.NewCipher([]byte(pw)); aes.NewCipher([]byte("lit")) }\n')
    assert [_const(c["args"][0]) for c in _calls(d)] == ["p", "lit"]


@pytest.mark.parametrize("recv", ["case k = <-ch:", "case k, ok = <-ch:"])
def test_package_variable_written_by_select_receive_is_not_a_const(tmp_path, recv):
    d = _doc(tmp_path, HEAD + 'import "crypto/aes"\n\nvar k = "a"\nvar ok bool\n\n'
             'func f(ch chan string) {\n\tselect { ' + recv + ' }\n\taes.NewCipher([]byte(k))\n}\n')
    (c,) = _calls(d, "NewCipher")
    assert _const(c["args"][0]) is None


def test_package_variable_across_files_of_one_package(tmp_path):
    files = {"main.go": HEAD + 'import "crypto/aes"\n\nfunc main() { aes.NewCipher(key); aes.NewCipher(other) }\n',
             "a.go": HEAD + 'var key = []byte("shared")\nvar other = []byte("o")\n',
             "b.go": HEAD + 'func init() { other = nil }\n'}
    d = _doc(tmp_path, files=files)
    assert [_const(c["args"][0]) for c in _calls(d)] == ["shared", None]


def test_package_variable_from_another_package_is_null(tmp_path):
    d = _doc(tmp_path, files={
        "main.go": HEAD + 'import (\n\t"crypto/aes"\n\t"example.test/app/conf"\n)\n\nfunc main() { aes.NewCipher(conf.Key) }\n',
        "conf/conf.go": 'package conf\n\nvar Key = []byte("shared")\n'})
    assert [_const(c["args"][0]) for c in _calls(d)] == [None]


def test_bcrypt_cost(tmp_path):
    d = _doc(tmp_path, HEAD + 'import "golang.org/x/crypto/bcrypt"\n\nfunc main() { bcrypt.GenerateFromPassword([]byte("p"), 8) }\n')
    (c,) = _calls(d)
    assert c["pkg"] == "golang.org/x/crypto/bcrypt" and _const(c["args"][1]) == "8" and c["resolution"] == "name"


def test_error_ignored_in_go_and_defer_and_assigned_to(tmp_path):
    d = _doc(tmp_path, HEAD + 'import "crypto/rand"\n\nfunc main() {\n\tb := make([]byte, 4)\n\t_, _ = rand.Read(b)\n'
             '\trand.Read(b)\n\tif _, err := rand.Read(b); err != nil {\n\t\treturn\n\t}\n\tn, err := rand.Read(b)\n'
             '\t_, _ = n, err\n\tgo rand.Read(b)\n\tdefer rand.Read(b)\n\t_, e2 := rand.Read(b)\n\t_ = e2\n'
             '\tn2, _ := rand.Read(b)\n\t_ = n2\n}\n')
    cs = _calls(d)
    assert [c["error_ignored"] for c in cs] == [True, True, False, False, True, True, False, True]
    assert (cs[4]["in_go"], cs[5]["deferred"], cs[0]["in_go"]) == (True, True, False)
    assert cs[2]["assigned_to"] == ["_", "err"]


def test_http_error_is_not_an_ignored_error(tmp_path):
    d = _doc(tmp_path, HEAD + 'import "net/http"\n\nfunc h(w http.ResponseWriter) { http.Error(w, "x", 500) }\n')
    assert _calls(d)[0]["error_ignored"] is False


@pytest.mark.parametrize("expr,want", [
    ("err.Error()", True), ('fmt.Sprintf("%v", err)', True), ('"failed: " + err.Error()', True),
    ('fmt.Sprintf("n=%d", 3)', False), ('"plain"', False), ('fmt.Sprintf("%d", err)', False),
    ("strings.TrimSpace(err.Error())", True), ("string([]byte(err.Error()))", True),
    ("strings.ToLower(err.Error())", True), ('fmt.Sprintf("%[1]v", err)', True),
    ('fmt.Sprintf("%[2]s %[1]d", 1, err)', True), ('fmt.Sprintf("%q", err)', True),
    ("fmt.Sprintf(format, err)", True), ("fmt.Sprintf(err.Error())", True),
    ("strconv.Itoa(len(err.Error()))", True), ("err.Error()[:3]", True),
    ('fmt.Sprintf("100%%v", err)', False), ("strings.TrimSpace(\"plain\")", False),
    ("strings.ToLower(name)", False), ('fmt.Sprintf("%s", name)', False),
])
def test_error_text(tmp_path, expr, want):
    d = _doc(tmp_path, HEAD + 'import (\n\t"fmt"\n\t"net/http"\n\t"strconv"\n\t"strings"\n)\n\nvar format = os()\nvar name = "n"\n'
             'var _, _, _ = strconv.Itoa, fmt.Sprint, strings.ToLower\nfunc os() string { return "" }\n'
             'func h(w http.ResponseWriter, err error) {\n\thttp.Error(w, ' + expr + ', 500)\n}\n')
    (c,) = [c for c in _calls(d, "Error") if c["pkg"] == "net/http"]    # a name match also finds the logger rows
    assert c["args"][1]["error_text"] is want
    assert not c["args"][0]["error_text"] and not c["args"][2]["error_text"]


def test_compares(tmp_path):
    d = _doc(tmp_path, HEAD + 'func main() {\n\ttoken, expected, count := "a", "b", 1\n\tif token == expected {\n\t}\n'
             '\tif count == 3 {\n\t}\n\tif token != "x" {\n\t}\n\tif count != len(expected) {\n\t}\n}\n')
    a, b = d["compares"]
    assert (a["op"], a["line"], a["left"]["names"], a["right"]["names"]) == ("==", 5, ["token"], ["expected"])
    assert (b["op"], b["right"]["const"]) == ("!=", "x")


def test_assigns(tmp_path):
    d = _doc(tmp_path, HEAD + 'const apiKey = "abc123"\nvar dbPassword = "pw"\nvar jwtSecret = []byte("changeme")\nvar empty = ""\n'
             'const (\n\tauthToken = "t1"\n\tsessionToken\n)\n\ntype cfg struct{ Password string }\n\n'
             'func main() {\n\tsecret := "s3"\n\tvar token = "t3"\n\tc := cfg{Password: "p4"}\n\tc.Password = "p5"\n'
             '\tsecret = os() + "x"\n\t_, _, _ = token, secret, c\n\tcount := "n"\n\t_ = count\n}\n\nfunc os() string { return "" }\n')
    got = [(a["target"], a["scope"], a["value"]["const"]) for a in d["assigns"]]
    assert got == [("apiKey", "package", "abc123"), ("dbPassword", "package", "pw"), ("jwtSecret", "package", "changeme"),
                   ("authToken", "package", "t1"), ("sessionToken", "package", "t1"), ("secret", "local", "s3"),
                   ("token", "local", "t3"), ("Password", "field", "p4"), ("Password", "field", "p5")]
    assert d["assigns"][0]["function"] is None and d["assigns"][5]["function"].endswith(".main")


def test_map_with_secret_keys(tmp_path):
    d = _doc(tmp_path, HEAD + 'func main() {\n\t_ = map[string]string{"password": "x", "user": "u"}\n'
             '\t_ = map[string]string{"user": "u"}\n}\n')
    (c,) = _comp(d, "map")
    assert c["pkg"] is None and c["fields"]["password"]["const"] == "x" and len(c["fields"]) == 2


def test_func_literal_argument(tmp_path):
    d = _doc(tmp_path, HEAD + 'import jwt "github.com/golang-jwt/jwt/v5"\n\nfunc load() []byte { return nil }\n\nfunc main() {\n'
             '\tkey := load()\n\tjwt.Parse("t", func(t *jwt.Token) (any, error) { return key, nil })\n'
             '\tjwt.Parse("t", func(t *jwt.Token) (any, error) {\n\t\treturn []byte("k"), nil\n\t})\n'
             '\tf := func() bool { return true }\n\t_ = f\n}\n')
    a, b = [c["args"][1] for c in _calls(d)]
    assert (a["kind"], a["span"], a["returns"], a["names"]) == ("func", [9, 9], None, ["key"])
    assert (b["span"], b["returns"]) == ([10, 12], ["k", "nil"])


def test_returns_of_func_values(tmp_path):
    d = _doc(tmp_path, HEAD + 'import "crypto/tls"\n\nfunc main() {\n'
             '\t_ = tls.Config{VerifyConnection: func(tls.ConnectionState) error { return nil }}\n}\n')
    f = _comp(d, "Config")[0]["fields"]["VerifyConnection"]
    assert f["returns"] == ["nil"] and f["span"] == [6, 6]


def test_unresolved_third_party_is_emitted_by_import_path_and_name(tmp_path):
    d = _doc(tmp_path, HEAD + 'import old "github.com/dgrijalva/jwt-go"\n\nfunc main() { old.Parse("t", nil); old.Other("x") }\n')
    (c,) = _calls(d)
    assert (c["pkg"], c["name"], c["recv"], c["resolution"]) == ("github.com/dgrijalva/jwt-go", "Parse", None, "name")
    d = _doc(tmp_path, HEAD + 'import "github.com/golang-jwt/jwt/v4"\n\nfunc main() { jwt.Parse("t", nil) }\n')
    assert [c["pkg"] for c in _calls(d)] == ["github.com/golang-jwt/jwt/v4"]


def test_dot_import_and_alias(tmp_path):
    d = _doc(tmp_path, HEAD + 'import . "crypto/tls"\nimport j "github.com/golang-jwt/jwt/v5"\nimport . "github.com/dgrijalva/jwt-go"\n\n'
             'func main() {\n\t_ = Config{InsecureSkipVerify: true}\n\tj.Parse("t", nil)\n\tParse("t", nil)\n}\n')
    assert len(_comp(d, "Config")) == 1
    assert sorted(c["pkg"] for c in _calls(d)) == ["github.com/dgrijalva/jwt-go", "github.com/golang-jwt/jwt/v5"]


def test_a_file_that_does_not_type_check_still_emits(tmp_path):
    d = _doc(tmp_path, HEAD + 'import (\n\t"crypto/tls"\n\t"net/http"\n)\n\nfunc main() {\n'
             '\t_ = tls.Config{InsecureSkipVerify: true, RootCAs: missing}\n\thttp.Error(w, undefinedFn(), 500)\n}\n')
    assert len(d["composites"]) == 1 and len(d["calls"]) == 1


def test_tests_testdata_and_generated_files_are_skipped(tmp_path):
    body = lambda p: f'package {p}\n\nimport "crypto/tls"\n\nvar _ = tls.Config{{InsecureSkipVerify: true}}\nconst apiKey = "abc123"\n'
    d = _doc(tmp_path, files={"main.go": HEAD + "func main() {}\n", "main_test.go": body("main"),
                              "testdata/a/a.go": body("a"), "gen.go": "// Code generated by tool. DO NOT EDIT.\n\n" + body("main"),
                              "other/ok.go": body("other")})
    assert [c["file"] for c in d["composites"]] == ["other/ok.go"] and len(d["assigns"]) == 1


def test_closure_line_and_function_ids(tmp_path):
    d = _doc(tmp_path, HEAD + 'import "crypto/aes"\n\ntype T struct{}\n\nfunc (t *T) m() { aes.NewCipher(nil) }\n'
             'func main() {\n\tf := func() {\n\t\taes.NewCipher(nil)\n\t}\n\tf()\n}\n\nvar g = func() { aes.NewCipher(nil) }\n')
    m, inner, pkg = _calls(d)
    assert (m["function"], m["closure_line"]) == ("..(T).m", None)
    assert (inner["function"], inner["closure_line"]) == ("..main", 9)
    assert (pkg["function"], pkg["closure_line"]) == (None, 15)


def test_output_is_deterministic(tmp_path):
    src = HEAD + 'import "crypto/aes"\n\nfunc a(k []byte) { aes.NewCipher(k); aes.NewCipher(k) }\nfunc main() {}\n'
    assert _doc(tmp_path, src) == _doc(tmp_path, src)


def test_watched_function_used_as_a_value(tmp_path):
    d = _doc(tmp_path, HEAD + 'import (\n\t"crypto/rand"\n\t"github.com/golang-jwt/jwt/v5"\n)\n\nfunc main() {\n'
             '\tparse := jwt.Parse\n\tparse("t", nil)\n\tvar f = rand.Read\n\tf(nil)\n\tg := (rand.Read)\n\t_ = g\n\trand.Read(nil)\n}\n')
    by = {c["line"]: c for c in _calls(d)}
    assert sorted(by) == [9, 11, 13, 15]
    for line, as_ in {9: "parse", 11: "f", 13: "g"}.items():
        c = by[line]
        assert c["args"] == [] and c["error_ignored"] is False and c["assigned_to"] == [as_] and c["resolution"] == "name"
    assert by[9]["pkg"] == "github.com/golang-jwt/jwt/v5" and len(by[15]["args"]) == 1


SESS = [{"pkg": "github.com/x/sessions", "recv": "Session", "name": "Save", "rules": ["go-test"]},
        {"pkg": "github.com/x/sessions", "recv": "Store", "name": "Save", "rules": ["go-test"]}]


def test_method_row_on_unresolved_receiver_matches_by_declared_type_or_name(tmp_path):
    d = _doc(tmp_path, HEAD + 'import "github.com/x/sessions"\n\nfunc param(s *sessions.Session) { s.Save() }\n'
             'func lit() { s := &sessions.Session{}; s.Save() }\n'
             'func other(s *sessions.Other) { s.Save() }\nfunc unknown() { x := mystery(); x.Save() }\nfunc main() {}\n',
             rows=SESS)
    got = [(c["line"], c["recv"]) for c in _calls(d, "Save")]
    assert got == [(5, "Session"), (6, "Session"), (8, "Session"), (8, "Store")]
    assert {c["resolution"] for c in _calls(d, "Save")} == {"name"}
    assert {c["pkg"] for c in _calls(d, "Save")} == {"github.com/x/sessions"}


def test_method_row_aliased_promoted_and_local_receivers(tmp_path):
    d = _doc(tmp_path, HEAD + 'import "github.com/x/sessions"\n\ntype Sess = sessions.Session\ntype Local struct{}\n'
             'type S struct{ *sessions.Session }\ntype Store struct{}\n\nfunc (Store) Save() error { return nil }\n\n'
             'type Plain struct{ n int }\n\nfunc alias(s *Sess) { s.Save() }\nfunc local(s *Local) { s.Save() }\n'
             'func promoted(s S) { s.Save() }\nfunc promotedPtr(s *S) { s.Save() }\nfunc store(s Store) { s.Save() }\n'
             'func plain(s Plain) { s.Save() }\nfunc main() {}\n',
             rows=SESS[:1])
    # alias and both promoted receivers emit; a local type with no embedded watched type does not
    assert [c["line"] for c in _calls(d, "Save")] == [14, 16, 17]


def test_method_value_without_call(tmp_path):
    d = _doc(tmp_path, HEAD + 'import "github.com/x/sessions"\n\nfunc f(s *sessions.Session) {\n\tsave := s.Save\n\tsave()\n}\n',
             rows=SESS[:1])
    (c,) = _calls(d, "Save")
    assert c["args"] == [] and c["assigned_to"] == ["save"] and c["line"] == 6


def test_assign_function_ids_match_front_end_functions(tmp_path):
    d = _doc(tmp_path, HEAD + 'import "crypto/aes"\n\nfunc main() { aes.NewCipher(nil) }\n')
    assert _calls(d)[0]["function"] in {f["id"] for f in d["functions"]}


# -- the model: helper facts are never replaced for limited functions -------------------------------------------

LIM_SRC = (HEAD + 'import "crypto/aes"\n\nfunc limited(k []byte) {\n\taes.NewCipher(k)\n}\n\nfunc fine(k []byte) {\n\taes.NewCipher(k)\n}\n')


def _helper_call(line, function, res="type"):
    return {"pkg": "crypto/aes", "recv": None, "name": "NewCipher", "args": [], "assigned_to": [],
            "error_ignored": True, "in_go": False, "deferred": False, "file": "main.go", "line": line,
            "function": function, "closure_line": None, "resolution": res}


def test_limited_function_keeps_the_helpers_watch_facts_and_adds_none(tmp_path, monkeypatch):
    from tests.test_go_routes import _fake_helper, _helper_doc, _lim
    _write(tmp_path, "main.go", LIM_SRC)
    doc = _helper_doc()
    doc["limited_functions"] = [_lim("example.test/app.limited", "main.go", 5, 7)]
    doc["calls"] = [_helper_call(6, "example.test/app.limited"), _helper_call(10, "example.test/app.fine")]
    _fake_helper(monkeypatch, doc)
    model.clear_cache()
    m = model.prepare(tmp_path, allow_degraded=False)
    assert [(c.line, c.resolution) for c in m.facts.calls] == [(6, "type"), (10, "type")]
    model.clear_cache()


def test_degraded_run_has_the_front_ends_watch_facts(tmp_path, monkeypatch):
    from languages.go import helper
    monkeypatch.setattr(helper, "find_go", lambda: None)
    _write(tmp_path, "main.go", LIM_SRC)
    model.clear_cache()
    m = model.prepare(tmp_path, allow_degraded=True)
    assert m.degraded and [(c.line, c.resolution) for c in m.facts.calls] == [(6, "name"), (10, "name")]
    model.clear_cache()


def test_load_failed_dir_drops_the_helpers_watch_facts_before_the_front_end_adds_its_own(tmp_path, monkeypatch):
    from tests.test_go_routes import _fake_helper, _helper_doc
    _write(tmp_path, "main.go", LIM_SRC)
    doc = _helper_doc(notes=["load-failed ."])
    doc["calls"] = [_helper_call(6, "example.test/app.limited")]
    _fake_helper(monkeypatch, doc)
    model.clear_cache()
    m = model.prepare(tmp_path, allow_degraded=False)
    assert [(c.line, c.resolution) for c in m.facts.calls] == [(6, "name"), (10, "name")]
    model.clear_cache()


def _pkgs(doc, name):
    return {c["pkg"] for c in _calls(doc, name)}


def test_untyped_receiver_keeps_only_candidates_from_imported_packages(tmp_path):
    d = _doc(tmp_path, HEAD + 'import "log/slog"\n\nfunc f() { x := mystery(); x.Info("a") }\nfunc main() {}\n')
    assert _pkgs(d, "Info") == {"log/slog"}


def test_untyped_receiver_keeps_all_candidates_when_none_is_imported(tmp_path):
    d = _doc(tmp_path, HEAD + 'func f() { x := mystery(); x.Info("a") }\nfunc main() {}\n')
    assert _pkgs(d, "Info") == {"log/slog", "github.com/sirupsen/logrus"}


def test_untyped_session_receiver_gives_the_imported_sessions_row_only(tmp_path):
    d = _doc(tmp_path, HEAD + 'import "github.com/gorilla/sessions"\n\nfunc f(r, w any) { s := get(); s.Save(r, w) }\n'
             'func main() {}\n')
    assert _pkgs(d, "Save") == {"github.com/gorilla/sessions"}


def test_untyped_receiver_filter_counts_the_imports_of_the_whole_package(tmp_path):
    d = _doc(tmp_path, files={
        "a.go": HEAD + 'import "go.uber.org/zap"\n\nvar logger = build()\n\nfunc build() *zap.SugaredLogger { return nil }\n',
        "b.go": HEAD + 'import "github.com/sirupsen/logrus"\n\nfunc f() { logger.Infof("x") }\nfunc main() { _ = logrus.New }\n'})
    assert "go.uber.org/zap" in _pkgs(d, "Infof")
