"""GO-ERR-004: an auth middleware that lets a request through when its token parse or session lookup fails.

Three layers: the finding over hand-built facts, the degraded front end's ``fail_open`` fact for every shape, and a
scan of a small app end to end. The helper-side facts and their parity with the front end are in test_go_failopen_parity.
"""
import json

import jsonschema
import pytest

from core.owasp_web import owasp_for
from languages.go import model
from languages.go.facts import SCHEMA_PATH, FactsError, load_facts
from languages.go.frontend_ts import extract_facts
from tests.test_go_analyzers import _ids, _install, _run, _scan
from tests.test_go_auth import facts as mkfacts, ref, route, router


@pytest.fixture(autouse=True)
def _clean_cache():
    model.clear_cache()
    yield
    model.clear_cache()


def _err4(tmp_path, mw, degraded=None, fw="gin"):
    f = mkfacts([router("r1")], [route(seq=2, mw=[mw])])
    _install(tmp_path, f, ["gin"], degraded=degraded)
    return [x for x in _run(tmp_path, fw).findings if x.check_id == "GO-ERR-004"]


# -- the finding over facts ----------------------------------------------------------------------------------------------

def test_proven_by_type_is_high_and_definite(tmp_path):
    [x] = _err4(tmp_path, ref("checkToken", "fail_open", fail_open=True))
    assert (x.severity, x.confidence, x.file, x.line) == ("high", None, "main.go", 1)
    assert "checkToken" in x.title and "next" in x.description
    assert "parses or verifies a token" in x.description and " verifies a token or" not in x.description
    o = owasp_for("GO-ERR-004", True)
    assert o["2025"].startswith("A10") and o["2021"].startswith("A07") and o["api2023"].startswith("API2")


def test_proven_by_name_resolution_is_review(tmp_path):
    [x] = _err4(tmp_path, ref("checkToken", "fail_open", resolution="name", fail_open=True))
    assert (x.severity, x.confidence) == ("high", "REVIEW")


def test_proven_on_a_degraded_model_is_review(tmp_path):
    [x] = _err4(tmp_path, ref("checkToken", "fail_open", fail_open=True), degraded="go missing")
    assert (x.severity, x.confidence) == ("high", "REVIEW")


def test_unproven_fail_open_is_medium_review_and_says_what_to_check(tmp_path):
    [x] = _err4(tmp_path, ref("checkToken", "fail_open", fail_open=None))
    assert (x.severity, x.confidence) == ("medium", "REVIEW")
    assert "not proven" in x.description and "optional" in x.description and "helper" in x.description


@pytest.mark.parametrize("behaviour,fail_open", [("denies", False), ("never_denies", False), ("unknown", None), (None, None)])
def test_no_finding_unless_fail_open(tmp_path, behaviour, fail_open):
    assert _err4(tmp_path, ref("checkToken", behaviour, fail_open=fail_open)) == []


def test_unknown_behaviour_keeps_the_route_reported_and_not_protected(tmp_path):
    mw = ref("checkToken", "unknown", reason="deny falls through to next")
    f = mkfacts([router("r1")], [route(seq=2, mw=[mw])])
    _install(tmp_path, f, ["gin"])
    res = _run(tmp_path, "gin")
    assert [x for x in res.findings if x.check_id == "GO-ERR-004"] == []
    [x] = [x for x in res.findings if x.check_id == "GO-AUTHZ-001"]
    assert x.confidence == "REVIEW" and "checkToken" in x.description


def test_fail_open_route_is_not_shown_as_protected(tmp_path):
    mw = ref("checkToken", "fail_open", fail_open=True)
    f = mkfacts([router("r1")], [route(seq=2, mw=[mw])])
    _install(tmp_path, f, ["gin"])
    res = _run(tmp_path, "gin")
    assert [x.confidence for x in res.findings if x.check_id == "GO-AUTHZ-001"] == ["REVIEW"]


def test_one_finding_per_definition_for_many_routes(tmp_path):
    mw = ref("checkToken", "fail_open", fail_open=True)
    f = mkfacts([router("r1")], [route(seq=2, mw=[mw]), route(seq=3, path="/y", mw=[mw])])
    _install(tmp_path, f, ["gin"])
    assert len([x for x in _run(tmp_path, "gin").findings if x.check_id == "GO-ERR-004"]) == 1


def test_catalog_middleware_has_no_definition_of_ours(tmp_path):
    mw = ref("JWT", "fail_open", function=None, import_path="github.com/labstack/echo-jwt/v4", symbol="JWT", fail_open=True)
    assert _err4(tmp_path, mw) == []


def test_other_rules_are_unchanged_by_the_new_fact(tmp_path):
    mw = ref("checkToken", "fail_open", fail_open=True)
    f = mkfacts([router("r1")], [route(seq=2, mw=[mw])])
    _install(tmp_path, f, ["gin"])
    ids = sorted({x.check_id for x in _run(tmp_path, "gin").findings})
    assert ids == ["GO-AUTHZ-001", "GO-ERR-004"]


def test_facts_reject_a_fail_open_that_does_not_fit_the_behaviour():
    for beh, fo in (("denies", True), ("unknown", False), ("fail_open", False)):
        with pytest.raises(FactsError):
            mkfacts([router("r1")], [route(seq=2, mw=[ref("m", beh, fail_open=fo)])])
    with pytest.raises(FactsError):
        mkfacts([router("r1")], [route(seq=2, mw=[ref("m", "fail_open", fail_open="yes")])])


def test_schema_requires_fail_open():
    text = SCHEMA_PATH.read_text()
    schema = json.loads(text)
    node = schema.get("definitions", schema.get("$defs", {}))["middleware_ref"]
    assert "fail_open" in node["required"] and node["properties"]["fail_open"]["type"] == ["boolean", "null"]


# -- the front end -------------------------------------------------------------------------------------------------------

def _w(root, name, content):
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")


def _front(root):
    doc = extract_facts(root)
    jsonschema.validate(doc, json.loads(SCHEMA_PATH.read_text()))
    f = load_facts(doc)
    out = {}
    for r in f.routes:
        for m in r.middleware:
            out[m.name] = m
    for u in f.middleware_uses:
        out[u.middleware.name] = u.middleware
    for rt in f.routers.values():
        for m in rt.middleware:
            out[m.name] = m
    for w in f.root_wrappers:
        for m in w.middleware:
            out[m.name] = m
    return out


HTTP_HEAD = '''package main

import (
	"net/http"

	"github.com/golang-jwt/jwt/v5"
)

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func audit(r *http.Request) error { return nil }

func parseToken(raw string) (*jwt.Token, error) { return jwt.Parse(raw, kf) }
'''


def _mw(name, errblock, pre="", imp_id="jwt"):
    return f'''
func {name}(next http.Handler) http.Handler {{
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {{
		raw := r.Header.Get("Authorization")
		if raw == "" {{
			http.Error(w, "no", 401)
			return
		}}
{pre}		{errblock}
		next.ServeHTTP(w, r)
	}})
}}
'''


def _http_app(root, mws, head=HTTP_HEAD, extra=""):
    src = head + "".join(mws) + "\nfunc h(w http.ResponseWriter, r *http.Request) {}\n\nfunc main() {\n\tmux := http.NewServeMux()\n"
    for n in NAMES_IN(mws):
        src += f'\tmux.Handle("/{n}", {n}(http.HandlerFunc(h)))\n'
    _w(root, "main.go", src + extra + "}\n")


def NAMES_IN(mws):
    import re
    return [re.search(r"func (\w+)\(", m).group(1) for m in mws]


PROVEN = {
    "parseThenNext": _mw("parseThenNext", "_, err := jwt.Parse(raw, kf)\n\t\tif err != nil {\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}"),
    "parseNoReturn": _mw("parseNoReturn", '_, err := jwt.Parse(raw, kf)\n\t\tif err != nil {\n\t\t\thttp.Error(w, "bad", 401)\n\t\t}'),
    "errNilSetsUser": _mw("errNilSetsUser", '_, err := jwt.Parse(raw, kf)\n\t\tif err == nil {\n\t\t\tr.Header.Set("X-User", "u")\n\t\t}'),
    "namedParseErr": _mw("namedParseErr", "token, parseErr := jwt.Parse(raw, kf)\n\t\tif parseErr != nil || token == nil {\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}"),
}


@pytest.mark.parametrize("name", sorted(PROVEN))
def test_front_end_proves_a_package_level_parse(tmp_path, name):
    _http_app(tmp_path, [PROVEN[name]])
    m = _front(tmp_path)[name]
    assert (m.behaviour, m.fail_open) == ("fail_open", True)


def test_front_end_aliased_and_versioned_imports(tmp_path):
    for imp, ident in (('jw "github.com/golang-jwt/jwt/v5"', "jw"), ('"github.com/golang-jwt/jwt/v4"', "jwt"),
                       ('jw "github.com/dgrijalva/jwt-go"', "jw")):
        head = HTTP_HEAD.replace('"github.com/golang-jwt/jwt/v5"', imp).replace("jwt.", ident + ".")
        _http_app(tmp_path, [_mw("aliased", f"_, err := {ident}.Parse(raw, kf)\n\t\tif err != nil {{\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}}")], head)
        m = _front(tmp_path)["aliased"]
        assert (m.behaviour, m.fail_open) == ("fail_open", True), imp


NOT_PROVEN = {
    "helperParse": _mw("helperParse", "_, err := parseToken(raw)\n\t\tif err != nil {\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}"),
    "optionalCookie": _mw("optionalCookie", '_, err := r.Cookie("session")\n\t\tif err != nil {\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}'),
    "shadowedErr": _mw("shadowedErr", "_, err := jwt.Parse(raw, kf)\n\t\tif err != nil {\n\t\t\tif err := audit(r); err != nil {\n\t\t\t\treturn\n\t\t\t}\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}"),
}


@pytest.mark.parametrize("name", sorted(NOT_PROVEN))
def test_front_end_does_not_prove_a_helper_a_presence_read_or_a_shadowed_name(tmp_path, name):
    _http_app(tmp_path, [NOT_PROVEN[name]])
    m = _front(tmp_path)[name]
    assert (m.behaviour, m.fail_open) == ("fail_open", None)


def test_front_end_false_and_null(tmp_path):
    mws = [
        _mw("errDenies", '_, err := jwt.Parse(raw, kf)\n\t\tif err != nil {\n\t\t\thttp.Error(w, "bad", 401)\n\t\t\treturn\n\t\t}'),
        _mw("errRedirects", '_, err := jwt.Parse(raw, kf)\n\t\tif err != nil {\n\t\t\thttp.Redirect(w, r, "/login", 302)\n\t\t\treturn\n\t\t}'),
        _mw("loggerErrThenNext", "if err := audit(r); err != nil {\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}"),
        '''
func noDenyPath(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := jwt.Parse(r.Header.Get("Authorization"), kf)
		if err != nil {
			next.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}
''',
        '''
func noNext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	})
}
''',
    ]
    _http_app(tmp_path, mws)
    got = {n: (m.behaviour, m.fail_open) for n, m in _front(tmp_path).items()}
    assert got["errDenies"] == ("denies", False)
    assert got["errRedirects"] == ("denies", False)
    assert got["noDenyPath"] == ("never_denies", False)
    assert got["noNext"] == ("unknown", None)
    assert got["loggerErrThenNext"][1] is not True and got["loggerErrThenNext"][0] != "fail_open"


def test_front_end_default_name_that_differs_from_the_path_is_not_resolved(tmp_path):
    # `jwt-go` declares package jwt; the front end names the import by its path element, so the call is not
    # matched to a row (the helper resolves it by type). Unproven stays reported.
    head = HTTP_HEAD.replace('"github.com/golang-jwt/jwt/v5"', '"github.com/dgrijalva/jwt-go"')
    _http_app(tmp_path, [_mw("dflt", "_, err := jwt.Parse(raw, kf)\n\t\tif err != nil {\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}")], head)
    m = _front(tmp_path)["dflt"]
    assert m.fail_open is not True and m.behaviour != "denies"


def test_front_end_method_on_a_variable_is_not_proven(tmp_path):
    # the front end has no types: `store.Get` could be any type, so the lookup is not a proven row
    head = 'package main\n\nimport (\n\t"net/http"\n\n\t"github.com/gorilla/sessions"\n)\n\nvar store = sessions.NewCookieStore([]byte("k"))\n'
    mw = _mw("lookupThenNext", "_, err := store.Get(r, raw)\n\t\tif err != nil {\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}")
    _http_app(tmp_path, [mw], head)
    m = _front(tmp_path)["lookupThenNext"]
    assert m.fail_open is None


GIN_HEAD = '''package main

import (
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func nextInErr(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		c.Next()
		return
	}
	c.Next()
}

func fallsOff(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		c.String(401, "bad")
	}
}

func aborts(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func h(c *gin.Context) {}

func main() {
	r := gin.Default()
	r.GET("/a", nextInErr, h)
	r.GET("/b", fallsOff, h)
	r.GET("/c", aborts, h)
}
'''


def test_front_end_gin(tmp_path):
    _w(tmp_path, "main.go", GIN_HEAD)
    got = {n: (m.behaviour, m.fail_open) for n, m in _front(tmp_path).items()}
    assert got == {"nextInErr": ("fail_open", True), "fallsOff": ("fail_open", True), "aborts": ("denies", False)}


ECHO_FIBER = '''package main

import (
	"github.com/gofiber/fiber/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
)

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func echoMW(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		raw := c.Request().Header.Get("Authorization")
		if raw == "" {
			return echo.NewHTTPError(401)
		}
		_, err := jwt.Parse(raw, kf)
		if err != nil {
			return next(c)
		}
		return next(c)
	}
}

func fiberMW(c *fiber.Ctx) error {
	raw := c.Get("Authorization")
	if raw == "" {
		return c.SendStatus(401)
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		return c.Next()
	}
	return c.Next()
}

func eh(c echo.Context) error { return nil }

func fh(c *fiber.Ctx) error { return nil }

func main() {
	e := echo.New()
	e.GET("/e", eh, echoMW)
	app := fiber.New()
	app.Get("/f", fiberMW, fh)
}
'''


def test_front_end_echo_and_fiber(tmp_path):
    _w(tmp_path, "main.go", ECHO_FIBER)
    got = {n: (m.behaviour, m.fail_open) for n, m in _front(tmp_path).items()}
    assert got == {"echoMW": ("fail_open", True), "fiberMW": ("fail_open", True)}


GRPC = '''package main

import (
	"context"

	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func unary(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	vals := md.Get("authorization")
	if len(vals) == 0 {
		return nil, status.Error(codes.Unauthenticated, "missing credentials")
	}
	_, err := jwt.Parse(vals[0], kf)
	if err != nil {
		return handler(ctx, req)
	}
	return handler(ctx, req)
}

func main() {
	_ = grpc.NewServer(grpc.UnaryInterceptor(unary))
}
'''


def test_front_end_grpc_interceptor(tmp_path):
    _w(tmp_path, "main.go", GRPC)
    got = {n: (m.behaviour, m.fail_open) for n, m in _front(tmp_path).items()}
    assert got.get("unary") == ("fail_open", True)


# -- end to end (degraded front end) --------------------------------------------------------------------------------------

GIN_MOD = "module example.test/app\n\ngo 1.26\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n\tgithub.com/golang-jwt/jwt/v5 v5.2.1\n)\n"


def test_scan_reports_the_middleware_once_at_review(tmp_path, monkeypatch):
    res = _scan(tmp_path, {"go.mod": GIN_MOD, "main.go": GIN_HEAD}, monkeypatch)
    found = _ids(res, "GO-ERR-004")
    assert sorted(n for n in ("nextInErr", "fallsOff") for x in found if n in x.title) == ["fallsOff", "nextInErr"]
    assert all(x.confidence == "REVIEW" and x.severity == "high" for x in found)
    assert not any("aborts" in x.title for x in found)
    assert {x.line for x in found} == {n for n, ln in enumerate(GIN_HEAD.splitlines(), 1) if ln.startswith(("func nextInErr", "func fallsOff"))}


def test_auth_lookup_rows():
    from languages.go.tables import load_tables
    t = load_tables()
    for pkg, recv, name, want in [
        ("github.com/golang-jwt/jwt/v5", None, "Parse", True),
        ("github.com/golang-jwt/jwt/v4", "Parser", "ParseWithClaims", True),
        ("github.com/golang-jwt/jwt/v5", "Parser", "ParseUnverified", True),
        ("github.com/golang-jwt/jwt/v5", None, "ParseUnverified", False),   # only a method of *Parser
        ("github.com/dgrijalva/jwt-go", None, "ParseUnverified", False),
        ("github.com/coreos/go-oidc/v3/oidc", "IDTokenVerifier", "Verify", True),
        ("github.com/gorilla/sessions", "CookieStore", "Get", True),
        ("github.com/gorilla/sessions", "Store", "Get", True),
        ("github.com/golang-jwt/jwt/v5", None, "NewParser", False),
        ("github.com/gin-gonic/gin", "Context", "Get", False),   # an identity row without verified_by
        ("example.test/app", None, "Parse", False),
        ("", None, "Parse", False),
    ]:
        assert t.auth_lookup(pkg, recv, name) is want, (pkg, recv, name)
