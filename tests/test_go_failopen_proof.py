"""GO-ERR-004: the proof (``fail_open: true``) holds only on the branch that tests the lookup error, or directly after it.

A later check that denies, an if/switch/loop between the lookup and its error test, a field named like the error
variable, or a taken address all lower the verdict to null (a medium REVIEW finding). The plain fail-open shapes stay
true. Both producers: the degraded front end here, the go-ir helper too in the parity test (needs go).
"""
import shutil

import pytest

from languages.go import helper, model
from tests.test_go_failopen import HTTP_HEAD, _front, _http_app, _mw, _w, NAMES_IN
from tests.test_go_failopen_parity import _refs

HEAD = HTTP_HEAD.replace('import (\n\t"net/http"', 'import (\n\t"log"\n\t"net/http"') + '''
func loadPrefs(e *error) {}

func denied(w http.ResponseWriter, t *jwt.Token) bool {
	if t == nil {
		http.Error(w, "no", 401)
		return true
	}
	return false
}
'''

P = "tok, err := jwt.Parse(raw, kf)\n\t\t"
DENY = '{\n\t\t\thttp.Error(w, "no", 401)\n\t\t\treturn\n\t\t}'
LOG = "{\n\t\t\tlog.Println(err)\n\t\t}"
NEXT = "{\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}"

# name -> (statements after the credential check, fail_open the proof gives)
CASES = {
    # the proof is lost: something after the error branch can still reject the failed token
    "logThenTokenDeny": (P + "if err != nil " + LOG + "\n\t\tif tok == nil || !tok.Valid " + DENY, None),
    "logThenErrDeny": (P + "if err != nil " + LOG + "\n\t\tif err != nil " + DENY, None),
    "logThenNilNext": (P + "if err != nil " + LOG + "\n\t\tif err == nil " + NEXT + "\n\t\thttp.Error(w, \"no\", 401)\n\t\treturn", None),
    "errBranchKeyCheck": (P + 'if err != nil {\n\t\t\tif r.Header.Get("X-API-Key") == "" {\n\t\t\t\thttp.Error(w, "no", 401)\n\t\t\t\treturn\n\t\t\t}\n\t\t}', None),
    "errBranchSecondParse": (P + 'if err != nil {\n\t\t\t_, err = jwt.Parse(r.Header.Get("X-Token"), kf)\n\t\t\tif err != nil {\n\t\t\t\thttp.Error(w, "no", 401)\n\t\t\t\treturn\n\t\t\t}\n\t\t}', None),
    "eitherTokenEnough": (P + '_, err2 := jwt.Parse(r.Header.Get("X-Token"), kf)\n\t\tif err != nil && err2 != nil ' + DENY, None),
    "pathException": (P + 'if err != nil && r.URL.Path != "/health" ' + DENY, None),
    "flagThenDeny": ('ok := true\n\t\t_, err := jwt.Parse(raw, kf)\n\t\tif err != nil {\n\t\t\tok = false\n\t\t}\n\t\tif !ok ' + DENY, None),
    "logThenSwitchDeny": (P + "if err != nil " + LOG + "\n\t\tswitch {\n\t\tcase tok == nil:\n\t\t\thttp.Error(w, \"no\", 401)\n\t\t\treturn\n\t\t}", None),
    "logThenHelperDeny": (P + "if err != nil " + LOG + "\n\t\tif denied(w, tok) {\n\t\t\treturn\n\t\t}", None),
    # an if, switch or loop between the lookup and the error test
    "validDeniesFirst": (P + "if !tok.Valid " + DENY + "\n\t\tif err != nil " + LOG, None),
    "ifBetween": (P + 'if r.Method == "OPTIONS" {\n\t\t\tlog.Println("preflight")\n\t\t}\n\t\tif err != nil ' + NEXT, None),
    "switchBetween": (P + 'switch r.Method {\n\t\tcase "OPTIONS":\n\t\t\tlog.Println("preflight")\n\t\t}\n\t\tif err != nil ' + NEXT, None),
    "loopBetween": (P + 'for i := 0; i < 1; i++ {\n\t\t\tlog.Println(i)\n\t\t}\n\t\tif err != nil ' + NEXT, None),
    # a field of that name is not the lookup error
    "fieldNamedErr": ('_, err := jwt.Parse(raw, kf)\n\t\t_ = err\n\t\tst := struct{ err error }{}\n\t\tif st.err != nil ' + NEXT, None),
    # a taken address: another function can write the error
    "addressTaken": ('_, err := jwt.Parse(raw, kf)\n\t\tloadPrefs(&err)\n\t\tif err != nil ' + NEXT, None),
    # a jump, an initializer, a path exception or a negated test
    "continueInLoop": ("for _, k := range []string{raw, raw + \"x\"} {\n\t\t\t_, err := jwt.Parse(k, kf)\n\t\t\tif err != nil {\n\t\t\t\tcontinue\n\t\t\t}\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}\n\t\thttp.Error(w, \"no\", 401)\n\t\treturn",
        None),
    "initElseIf": ("if tok, err := jwt.Parse(raw, kf); tok == nil || !tok.Valid {\n\t\t\thttp.Error(w, \"no\", 401)\n\t\t\treturn\n\t\t} else if err != nil {\n\t\t\tlog.Println(err)\n\t\t}",
        None),
    "initSwitch": ("switch tok, err := jwt.Parse(raw, kf); {\n\t\tcase tok == nil:\n\t\t\thttp.Error(w, \"no\", 401)\n\t\t\treturn\n\t\tdefault:\n\t\t\tif err != nil {\n\t\t\t\tlog.Println(err)\n\t\t\t}\n\t\t}",
        None),
    "publicPathParse": ("if r.URL.Path == \"/public\" {\n\t\t\t_, err := jwt.Parse(raw, kf)\n\t\t\tif err != nil {\n\t\t\t\tnext.ServeHTTP(w, r)\n\t\t\t\treturn\n\t\t\t}\n\t\t}\n\t\t_, err := jwt.Parse(raw, kf)\n\t\tif err != nil {\n\t\t\thttp.Error(w, \"no\", 401)\n\t\t\treturn\n\t\t}",
        None),
    "negatedTest": ("_, err := jwt.Parse(raw, kf)\n\t\tif !(err == nil) {\n\t\t\thttp.Error(w, \"no\", 401)\n\t\t\treturn\n\t\t}",
        None),
    "initThenNext": ("if _, err := jwt.Parse(raw, kf); err != nil {\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}",
        True),
    # controls: still a proven fail-open
    "nextInErrBranch": (P + "if err != nil " + NEXT, True),
    "logOnlyThenNext": (P + "if err != nil " + LOG, True),
    "denyNoReturn": (P + 'if err != nil {\n\t\t\thttp.Error(w, "bad", 401)\n\t\t}', True),
    "errNilAndValid": (P + 'if err == nil && tok.Valid {\n\t\t\tr.Header.Set("X-User", "u")\n\t\t}', True),
    "laterRoleCheck": (P + 'if err != nil ' + NEXT + '\n\t\tif r.Header.Get("X-Role") != "admin" ' + DENY, True),
}


def _mws():
    return [_mw(n, body) for n, (body, _) in CASES.items()]


def test_front_end_proof_holds_only_on_the_error_branch(tmp_path):
    _http_app(tmp_path, _mws(), HEAD)
    got = _front(tmp_path)
    assert set(got) == set(CASES)
    for n, (_, want) in CASES.items():
        assert (got[n].behaviour, got[n].fail_open) == ("fail_open", want), n


@pytest.mark.needs_go
def test_helper_and_front_end_agree_on_the_proof(tmp_path, apps, go_helper, monkeypatch):
    from tests.conftest import REPO_ROOT
    shutil.copytree(REPO_ROOT / "tests" / "fixtures" / "go" / "failopen_base", tmp_path, dirs_exist_ok=True)
    mws = _mws()
    _http_app(tmp_path, mws, HEAD)
    assert set(NAMES_IN(mws)) == set(CASES)
    model.clear_cache()
    producer, helper_refs = _refs(tmp_path)
    assert producer == "go-ir"
    model.clear_cache()
    with monkeypatch.context() as mp:
        mp.setattr(helper, "find_go", lambda: None)
        producer, front_refs = _refs(tmp_path)
    model.clear_cache()
    assert producer == "frontend_ts"
    for n, (_, want) in CASES.items():
        assert helper_refs.get(n) == ("fail_open", want), ("helper", n, helper_refs.get(n))
        assert front_refs.get(n) == ("fail_open", want), ("front end", n, front_refs.get(n))


# one later-check shape and one control per framework (front end; the helper twins are in failopen_test.go)

GIN = '''package main

import (
	"log"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func logThenDeny(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	if err != nil {
		log.Println(err)
	}
	if tok == nil || !tok.Valid {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func abortNoReturn(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		c.AbortWithStatus(401)
	}
	c.Next()
}

func textNoReturn(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		c.String(401, "bad")
	}
	c.Next()
}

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

func h(c *gin.Context) {}

func main() {
	r := gin.Default()
	r.GET("/a", logThenDeny, h)
	r.GET("/b", nextInErr, h)
	r.GET("/c", abortNoReturn, h)
	r.GET("/d", textNoReturn, h)
}
'''

ECHO_FIBER = '''package main

import (
	"log"

	"github.com/gofiber/fiber/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v4"
)

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func echoLater(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		raw := c.Request().Header.Get("Authorization")
		if raw == "" {
			return echo.NewHTTPError(401)
		}
		tok, err := jwt.Parse(raw, kf)
		if err != nil {
			log.Println(err)
		}
		if tok == nil || !tok.Valid {
			return echo.NewHTTPError(401)
		}
		return next(c)
	}
}

func echoCtl(next echo.HandlerFunc) echo.HandlerFunc {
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

func fiberLater(c *fiber.Ctx) error {
	raw := c.Get("Authorization")
	if raw == "" {
		return c.SendStatus(401)
	}
	tok, err := jwt.Parse(raw, kf)
	if err != nil {
		log.Println(err)
	}
	if tok == nil || !tok.Valid {
		return c.SendStatus(401)
	}
	return c.Next()
}

func fiberCtl(c *fiber.Ctx) error {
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
	e.GET("/e", eh, echoLater)
	e.GET("/e2", eh, echoCtl)
	app := fiber.New()
	app.Get("/f", fiberLater, fh)
	app.Get("/f2", fiberCtl, fh)
}
'''

GRPC = '''package main

import (
	"context"
	"log"

	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func later(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	vals := md.Get("authorization")
	if len(vals) == 0 {
		return nil, status.Error(codes.Unauthenticated, "missing credentials")
	}
	tok, err := jwt.Parse(vals[0], kf)
	if err != nil {
		log.Println(err)
	}
	if tok == nil || !tok.Valid {
		return nil, status.Error(codes.Unauthenticated, "bad token")
	}
	return handler(ctx, req)
}

func control(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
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
	_ = grpc.NewServer(grpc.ChainUnaryInterceptor(later, control))
}
'''


@pytest.mark.parametrize("src,want", [
    (GIN, {"logThenDeny": None, "nextInErr": True, "abortNoReturn": None, "textNoReturn": True}),
    (ECHO_FIBER, {"echoLater": None, "echoCtl": True, "fiberLater": None, "fiberCtl": True}),
    (GRPC, {"later": None, "control": True}),
], ids=["gin", "echo_fiber", "grpc"])
def test_front_end_frameworks(tmp_path, src, want):
    _w(tmp_path, "main.go", src)
    got = {n: m.fail_open for n, m in _front(tmp_path).items() if n in want}
    assert got == want


# -- gin: a return does not stop the chain (front end; the helper twins are in failopen_test.go) ---------------------

def _gin_mw(name, errblock, pre="", head=""):
    return f'''
func {name}(c *gin.Context) {{
{head}	raw := c.GetHeader("Authorization")
	if raw == "" {{
		c.AbortWithStatus(401)
		return
	}}
{pre}	_, err := jwt.Parse(raw, kf)
	if err != nil {{
		{errblock}
	}}
	c.Next()
}}
'''


GIN_RETURN = '''package main

import (
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

type failer interface{ Fail(c *gin.Context) }

var fl failer

func denyHelper(c *gin.Context) { c.AbortWithStatus(401) }

func gate(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.AbortWithStatus(401)
		return
	}
}

func h(c *gin.Context) {}
''' + "".join([
    _gin_mw("errReturn", "return"),
    _gin_mw("errJSONReturn", 'c.JSON(401, gin.H{"e": "bad"})\n\t\treturn'),
    _gin_mw("abortReturn", 'c.AbortWithStatusJSON(401, gin.H{"e": "bad"})\n\t\treturn'),
    _gin_mw("abortPlain", 'c.Abort()\n\t\tc.JSON(401, gin.H{})\n\t\treturn'),
    _gin_mw("abortError", "c.AbortWithError(401, err)\n\t\treturn"),
    _gin_mw("helperAbort", "denyHelper(c)\n\t\treturn"),
    _gin_mw("unresolvedHelper", "fl.Fail(c)\n\t\treturn"),
    _gin_mw("panics", "panic(err)"),
    _gin_mw("abortedEarlier", "c.AbortWithStatus(401)\n\t\tif true {\n\t\t\treturn\n\t\t}\n\t\treturn"),
    _gin_mw("checksAborted", "c.AbortWithStatus(401)\n\t\treturn", pre="\tif c.IsAborted() {\n\t\treturn\n\t}\n"),
]) + '''
func neverAborts(c *gin.Context) {
	_, err := jwt.Parse(c.GetHeader("Authorization"), kf)
	if err != nil {
		return
	}
	c.Next()
}

func limitHelper(c *gin.Context) { c.AbortWithStatus(429) }

func abort429(c *gin.Context) {
	if c.GetHeader("X-Limit") != "" {
		c.AbortWithStatus(429)
		return
	}
	c.Next()
}

func abort429Helper(c *gin.Context) {
	if c.GetHeader("X-Limit") != "" {
		limitHelper(c)
		return
	}
	c.Next()
}

func skipOptions(c *gin.Context) {
	if c.Request.Method == "OPTIONS" {
		return
	}
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func main() {
	r := gin.Default()
''' + "".join(f'\tr.GET("/{n}", {n}, h)\n' for n in (
    "errReturn", "errJSONReturn", "abortReturn", "abortPlain", "abortError", "helperAbort", "unresolvedHelper",
    "panics", "abortedEarlier", "checksAborted", "neverAborts", "skipOptions", "abort429", "abort429Helper")) + "}\n"

GIN_RETURN_WANT = {
    "errReturn": ("fail_open", True), "errJSONReturn": ("fail_open", True),
    "abortReturn": ("denies", False), "abortPlain": ("denies", False), "abortError": ("denies", False),
    "helperAbort": ("denies", False), "unresolvedHelper": ("unknown", None), "panics": ("denies", False),
    "abortedEarlier": ("denies", False), "checksAborted": ("denies", False),
    "neverAborts": ("never_denies", False),
    "abort429": ("unknown", None), "abort429Helper": ("unknown", None),
}


def test_front_end_gin_return_without_abort(tmp_path):
    _w(tmp_path, "main.go", GIN_RETURN)
    got = _front(tmp_path)
    for n, want in GIN_RETURN_WANT.items():
        assert (got[n].behaviour, got[n].fail_open) == want, n
    # a skip that is not an error or an auth failure is no definite finding
    assert got["skipOptions"].fail_open is not True


def test_front_end_return_without_next_elsewhere_stays_a_deny(tmp_path):
    # net/http: return without next stops the request
    http_mw = _mw("httpReturn", "_, err := jwt.Parse(raw, kf)\n\t\tif err != nil {\n\t\t\treturn\n\t\t}")
    _http_app(tmp_path, [http_mw])
    m = _front(tmp_path)["httpReturn"]
    assert (m.behaviour, m.fail_open) == ("denies", False)
