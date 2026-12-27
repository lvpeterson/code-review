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


# -- gin: a middleware whose abort cannot be read is unknown, never fail-open (front end; the helper twins are in failopen_test.go) --

GIN_G1_FIX = r'''package main

import (
	"context"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func audit(c *gin.Context) error { return nil }

func validTok(raw string) bool { return raw != "" }

func h(c *gin.Context) {}

var errBad error

type lib interface {
	NewAuth() gin.HandlerFunc
	Check(c *gin.Context) bool
	Fail(c *gin.Context)
}

var L lib

type respFail interface{ Fail(code int) }

type libGin struct {
	respFail
	C *gin.Context
}

func logVia(ctx context.Context) { _ = ctx }

func failVia(c *gin.Context) { L.Fail(c) }

func checkAuth(c *gin.Context) bool {
	if c.GetHeader("X-Key") == "" {
		c.AbortWithStatus(401)
		return false
	}
	return true
}

func gate(c *gin.Context) {
	if c.GetHeader("Authorization") == "" {
		c.AbortWithStatus(401)
		return
	}
}

func errReturn(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		return
	}
	c.Next()
}

func errJSONReturn(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		c.JSON(401, gin.H{"e": "bad"})
		return
	}
	c.Next()
}

func factoryErrReturn() gin.HandlerFunc {
	return func(c *gin.Context) {
		raw := c.GetHeader("Authorization")
		if raw == "" {
				c.AbortWithStatus(401)
				return
		}
		_, err := jwt.Parse(raw, kf)
		if err != nil {
			return
		}
		c.Next()
	}
}

func factoryNoNext() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetHeader("Authorization") == "" {
			c.AbortWithStatus(401)
			return
		}
	}
}

func factoryDelegates() gin.HandlerFunc {
	return L.NewAuth()
}

func factoryHeld() gin.HandlerFunc {
	f := func(c *gin.Context) {
		if c.GetHeader("Authorization") == "" {
			c.AbortWithStatus(401)
			return
		}
	}
	return f
}

func factoryNamed() gin.HandlerFunc {
	return gate
}

func closureDeny(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	deny := func(m string) { c.AbortWithStatusJSON(401, gin.H{"e": m}) }
	if err != nil {
		deny("x")
		return
	}
	c.Next()
}

func closureDenyOnly(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	_, err := jwt.Parse(raw, kf)
	deny := func(m string) { c.AbortWithStatusJSON(401, gin.H{"e": m}) }
	if err != nil {
		deny("x")
		return
	}
	c.Next()
}

func deferAbort(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	defer func() {
		if err != nil {
			c.AbortWithStatus(401)
		}
	}()
	if err != nil {
		return
	}
	c.Next()
}

func closureLogs(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	logf := func(m string) { println(m) }
	if err != nil {
		logf("x")
		return
	}
	c.Next()
}

func condHelper(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	if !L.Check(c) {
		return
	}
	c.Next()
}

func switchHelper(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	switch {
	case !L.Check(c):
		return
	}
	c.Next()
}

func condHelperHeader(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	if !L.Check(c) && c.GetHeader("X-Key") == "" {
		return
	}
	c.Next()
}

func condResolved(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	if !checkAuth(c) {
		return
	}
	c.Next()
}

func condHelperOnly(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	_ = raw
	if !L.Check(c) {
		return
	}
	c.Next()
}

func failViaHelper(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		failVia(c)
		return
	}
	c.Next()
}

func wrapperFail(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		g := libGin{C: c}
		g.Fail(401)
		return
	}
	c.Next()
}

func ctxOnly(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		logVia(c.Request.Context())
		return
	}
	c.Next()
}

func nestedAbort(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		if err == errBad {
			c.AbortWithStatusJSON(419, gin.H{})
		} else {
			c.AbortWithStatusJSON(400, gin.H{})
		}
		return
	}
	c.Next()
}

func nestedAbortOnly(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	_, err := jwt.Parse(raw, kf)
	if err != nil {
		if err == errBad {
			c.AbortWithStatusJSON(419, gin.H{})
		} else {
			c.AbortWithStatusJSON(400, gin.H{})
		}
		return
	}
	c.Next()
}

func orAborted(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	_, err := jwt.Parse(raw, kf)
	if err != nil || c.IsAborted() {
		return
	}
	c.Next()
}

func tokInvalid(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	if !tok.Valid {
		return
	}
	c.Next()
}

func validFn(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	if !validTok(raw) {
		return
	}
	c.Next()
}

func auditErr(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	err := audit(c)
	if err != nil {
		return
	}
	c.Next()
}

func validReturn(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	if tok.Valid {
		return
	}
	c.Next()
}

func optionsReturn(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	if c.Request.Method == "OPTIONS" {
		return
	}
	c.Next()
}

func main() {
	r := gin.Default()
	r.GET("/errReturn", errReturn, h)
	r.GET("/errJSONReturn", errJSONReturn, h)
	r.GET("/factoryErrReturn", factoryErrReturn(), h)
	r.GET("/factoryNoNext", factoryNoNext(), h)
	r.GET("/factoryDelegates", factoryDelegates(), h)
	r.GET("/factoryHeld", factoryHeld(), h)
	r.GET("/factoryNamed", factoryNamed(), h)
	r.GET("/closureDeny", closureDeny, h)
	r.GET("/closureDenyOnly", closureDenyOnly, h)
	r.GET("/deferAbort", deferAbort, h)
	r.GET("/closureLogs", closureLogs, h)
	r.GET("/condHelper", condHelper, h)
	r.GET("/switchHelper", switchHelper, h)
	r.GET("/condHelperHeader", condHelperHeader, h)
	r.GET("/condResolved", condResolved, h)
	r.GET("/condHelperOnly", condHelperOnly, h)
	r.GET("/failViaHelper", failViaHelper, h)
	r.GET("/wrapperFail", wrapperFail, h)
	r.GET("/ctxOnly", ctxOnly, h)
	r.GET("/nestedAbort", nestedAbort, h)
	r.GET("/nestedAbortOnly", nestedAbortOnly, h)
	r.GET("/orAborted", orAborted, h)
	r.GET("/tokInvalid", tokInvalid, h)
	r.GET("/validFn", validFn, h)
	r.GET("/auditErr", auditErr, h)
	r.GET("/validReturn", validReturn, h)
	r.GET("/optionsReturn", optionsReturn, h)
}
'''

GIN_G1_FIX_WANT = {
    "errReturn": ("fail_open", True),
    "errJSONReturn": ("fail_open", True),
    "factoryErrReturn": ("fail_open", True),
    "factoryNoNext": ("unknown", None),
    "factoryDelegates": ("unknown", None),
    "factoryHeld": ("unknown", None),
    "factoryNamed": ("unknown", None),
    "closureDeny": ("unknown", None),
    "closureDenyOnly": ("unknown", None),
    "deferAbort": ("unknown", None),
    "closureLogs": ("fail_open", True),
    "condHelper": ("unknown", None),
    "switchHelper": ("unknown", None),
    "condHelperHeader": ("unknown", None),
    "condResolved": ("unknown", None),
    "condHelperOnly": ("unknown", None),
    "failViaHelper": ("unknown", None),
    "wrapperFail": ("unknown", None),
    "ctxOnly": ("fail_open", True),
    "nestedAbort": ("denies", False),
    "nestedAbortOnly": ("unknown", None),
    "orAborted": ("fail_open", True),
    "tokInvalid": ("fail_open", None),
    "validFn": ("fail_open", None),
    "auditErr": ("fail_open", None),
    "validReturn": ("denies", False),
    "optionsReturn": ("denies", False),
}


def test_front_end_gin_unreadable_abort_is_unknown(tmp_path):
    _w(tmp_path, "main.go", GIN_G1_FIX)
    got = _front(tmp_path)
    for n, want in GIN_G1_FIX_WANT.items():
        assert (got[n].behaviour, got[n].fail_open) == want, n


GIN_G1_FIX2 = r'''package main

import (
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

var errBad error

type lib interface {
	Check(c *gin.Context) error
	Checks(c *gin.Context) []bool
	Fail(c *gin.Context)
}

var L lib

func kf(*jwt.Token) (interface{}, error) { return nil, nil }

func run(f func()) { f() }

func expired(t *jwt.Token) bool { return t == nil }

func h(c *gin.Context) {}

func checkAuth(c *gin.Context) bool {
	if c.GetHeader("X-Key") == "" {
		c.AbortWithStatus(401)
		return false
	}
	return true
}

func methodValue(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	deny := c.AbortWithStatusJSON
	if err != nil {
		deny(401, gin.H{})
		return
	}
	c.Next()
}

func methodValueArg(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		run(c.Abort)
		return
	}
	c.Next()
}

func callback(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		run(func() { c.AbortWithStatus(401) })
		return
	}
	c.Next()
}

func typeSwitchHead(c *gin.Context) {
	switch L.Check(c).(type) {
	case nil:
	default:
		return
	}
	c.Next()
}

func rangeHead(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	for _, ok := range L.Checks(c) {
		if !ok {
			return
		}
	}
	c.Next()
}

func handedThenOpen(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	if raw == "x" {
		L.Fail(c)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.Next()
		return
	}
	c.Next()
}

func checkThenOpen(c *gin.Context) {
	if !checkAuth(c) {
		return
	}
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.Next()
		return
	}
	c.Next()
}

func handedThenDeny(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	if raw == "x" {
		L.Fail(c)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func switchErr(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	switch {
	case err != nil:
		return
	}
	c.Next()
}

func switchErrTag(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	switch err {
	case nil:
		c.Set("u", tok)
	case errBad:
		return
	}
	c.Next()
}

func switchInvalid(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	switch {
	case !tok.Valid:
		return
	}
	c.Next()
}

func switchDenies(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	switch {
	case err != nil:
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func expiredReturn(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	if expired(tok) {
		return
	}
	c.Next()
}

func main() {
	r := gin.New()
	r.GET("/methodValue", methodValue, h)
	r.GET("/methodValueArg", methodValueArg, h)
	r.GET("/callback", callback, h)
	r.GET("/typeSwitchHead", typeSwitchHead, h)
	r.GET("/rangeHead", rangeHead, h)
	r.GET("/handedThenOpen", handedThenOpen, h)
	r.GET("/checkThenOpen", checkThenOpen, h)
	r.GET("/handedThenDeny", handedThenDeny, h)
	r.GET("/switchErr", switchErr, h)
	r.GET("/switchErrTag", switchErrTag, h)
	r.GET("/switchInvalid", switchInvalid, h)
	r.GET("/switchDenies", switchDenies, h)
	r.GET("/expiredReturn", expiredReturn, h)
}
'''

GIN_G1_FIX2_WANT = {
    "methodValue": ("unknown", None),
    "methodValueArg": ("unknown", None),
    "callback": ("unknown", None),
    "typeSwitchHead": ("unknown", None),
    "rangeHead": ("unknown", None),
    "handedThenOpen": ("fail_open", True),
    "checkThenOpen": ("fail_open", True),
    "handedThenDeny": ("unknown", None),
    "switchErr": ("fail_open", None),
    "switchErrTag": ("fail_open", None),
    "switchInvalid": ("fail_open", None),
    "switchDenies": ("denies", False),
    "expiredReturn": ("fail_open", None),
}


def test_front_end_gin_g1_round_two(tmp_path):
    _w(tmp_path, "main.go", GIN_G1_FIX2)
    got = _front(tmp_path)
    assert {n: (got[n].behaviour, got[n].fail_open) for n in GIN_G1_FIX2_WANT} == GIN_G1_FIX2_WANT


GIN_G1_FIX3 = '''package main

import (
	"log"

	L "example.com/closed/lib"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

var keys []string

type denier struct{ fail func() }
type job struct{}

func (job) IsAborted() bool { return true }

var theJob job
var errc chan error

func h(c *gin.Context)                           {}
func kf(*jwt.Token) (interface{}, error)         { return nil, nil }
func unauthorized(err error)                     { panic(err) }
func same(c *gin.Context) *gin.Context           { return c }

func okFieldVal(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	d := denier{fail: c.Abort}
	if err != nil {
		d.fail()
		return
	}
	c.Next()
}

func okFieldOnly(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	d := denier{fail: c.Abort}
	if raw == "" {
		d.fail()
		return
	}
	c.Next()
}

func okMapVal(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	m := map[string]func(){"x": c.Abort}
	if err != nil {
		m["x"]()
		return
	}
	c.Next()
}

func okNestedValue(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	mk := func() func() { return c.Abort }
	if err != nil {
		mk()()
		return
	}
	c.Next()
}

func okClosureInner(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	deny := func() {
		d := c.Abort
		d()
	}
	if err != nil {
		deny()
		return
	}
	c.Next()
}

func okVarCtx(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	var ctx = c
	if err != nil {
		L.Fail(ctx)
		return
	}
	c.Next()
}

func okReturnCtx(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		L.Fail(same(c))
		return
	}
	c.Next()
}

func okRangeChecks(c *gin.Context) {
	for _, f := range []func() bool{func() bool { c.AbortWithStatus(401); return false }} {
		if !f() {
			return
		}
	}
	c.Next()
}

func okSelectHead(c *gin.Context) {
	select {
	case ok := <-L.Results(c):
		if !ok {
			return
		}
	}
	c.Next()
}

func okSelectPre(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	select {
	case err := <-L.Errs(c):
		if err != nil {
			return
		}
	}
	c.Next()
}

func okGoto(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if raw == "" || err != nil {
		goto deny
	}
	c.Next()
	return
deny:
	c.AbortWithStatus(401)
}

func okFieldNoRet(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	d := denier{fail: c.Abort}
	if raw == "" {
		d.fail()
	} else {
		c.Next()
	}
}

func okPanicHelper(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		unauthorized(err)
		return
	}
	c.Next()
}

func okLogPanic(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		log.Panicln(err)
		return
	}
	c.Next()
}

func okDenyNoRet(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	deny := func() { c.AbortWithStatus(401) }
	if raw == "" {
		deny()
	} else {
		c.Next()
	}
}

func okDenyNoRetErr(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	deny := func() { c.AbortWithStatus(401) }
	if err != nil {
		deny()
	} else {
		c.Next()
	}
}

func okElse400(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.AbortWithStatus(400)
	} else {
		c.Next()
	}
}

func badNextThenAbort(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if c.Param("pub") != "" {
		c.Next()
		c.AbortWithStatus(500)
		return
	}
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func badJobAborted(c *gin.Context) {
	if theJob.IsAborted() {
		return
	}
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func badCopyAbort(c *gin.Context) {
	if c.Param("pub") != "" {
		c.Copy().AbortWithStatus(500)
		return
	}
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func badGoAbort500(c *gin.Context) {
	if c.Param("pub") != "" {
		go c.AbortWithStatus(500)
		return
	}
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func badNextIsAborted(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if c.Param("pub") != "" {
		c.Next()
		if c.IsAborted() {
			return
		}
		return
	}
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	c.Next()
}

func badFieldPlusLog(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	d := denier{fail: c.Abort}
	if raw == "x" {
		d.fail()
		return
	}
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		log.Println(err)
	}
	c.Next()
}

func badRecoverLogEnd(c *gin.Context) {
	defer func() {
		if r := recover(); r != nil {
			c.AbortWithStatus(500)
		}
	}()
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		log.Println(err)
	}
}

func badClosureLogEnd(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	deny := func() { c.AbortWithStatus(401) }
	if raw == "x" {
		deny()
		return
	}
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	tok, err := jwt.Parse(raw, kf)
	_ = tok
	if err != nil {
		log.Println(err)
	}
}

func badNeverRecover(c *gin.Context) {
	defer func() {
		if r := recover(); r != nil {
			c.AbortWithStatus(401)
		}
	}()
	raw := c.GetHeader("Authorization")
	c.Set("u", raw)
	c.Next()
}

func badNever(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		log.Println("no token")
	}
	c.Next()
}

func badSelectErr(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
	select {
	case err := <-errc:
		if err != nil {
			return
		}
	default:
	}
	c.Next()
}

func main() {
	r := gin.New()
	r.GET("/okFieldVal", okFieldVal, h)
	r.GET("/okFieldOnly", okFieldOnly, h)
	r.GET("/okMapVal", okMapVal, h)
	r.GET("/okNestedValue", okNestedValue, h)
	r.GET("/okClosureInner", okClosureInner, h)
	r.GET("/okVarCtx", okVarCtx, h)
	r.GET("/okReturnCtx", okReturnCtx, h)
	r.GET("/okRangeChecks", okRangeChecks, h)
	r.GET("/okSelectHead", okSelectHead, h)
	r.GET("/okSelectPre", okSelectPre, h)
	r.GET("/okGoto", okGoto, h)
	r.GET("/okFieldNoRet", okFieldNoRet, h)
	r.GET("/okPanicHelper", okPanicHelper, h)
	r.GET("/okLogPanic", okLogPanic, h)
	r.GET("/okDenyNoRet", okDenyNoRet, h)
	r.GET("/okDenyNoRetErr", okDenyNoRetErr, h)
	r.GET("/okElse400", okElse400, h)
	r.GET("/badNextThenAbort", badNextThenAbort, h)
	r.GET("/badJobAborted", badJobAborted, h)
	r.GET("/badCopyAbort", badCopyAbort, h)
	r.GET("/badGoAbort500", badGoAbort500, h)
	r.GET("/badNextIsAborted", badNextIsAborted, h)
	r.GET("/badFieldPlusLog", badFieldPlusLog, h)
	r.GET("/badRecoverLogEnd", badRecoverLogEnd, h)
	r.GET("/badClosureLogEnd", badClosureLogEnd, h)
	r.GET("/badNeverRecover", badNeverRecover, h)
	r.GET("/badNever", badNever, h)
	r.GET("/badSelectErr", badSelectErr, h)
}
'''

GIN_G1_FIX3_WANT = {
    "okFieldVal": ("unknown", None),
    "okFieldOnly": ("unknown", None),
    "okMapVal": ("unknown", None),
    "okNestedValue": ("unknown", None),
    "okClosureInner": ("unknown", None),
    "okVarCtx": ("unknown", None),
    "okReturnCtx": ("unknown", None),
    "okRangeChecks": ("unknown", None),
    "okSelectHead": ("unknown", None),
    "okSelectPre": ("unknown", None),
    "okGoto": ("unknown", None),
    "okFieldNoRet": ("unknown", None),
    "okPanicHelper": ("unknown", None),
    "okLogPanic": ("unknown", None),
    "okDenyNoRet": ("unknown", None),
    "okDenyNoRetErr": ("unknown", None),
    "okElse400": ("denies", False),
    "badNextThenAbort": ("unknown", None),
    "badJobAborted": ("unknown", None),
    "badCopyAbort": ("unknown", None),
    "badGoAbort500": ("unknown", None),
    "badNextIsAborted": ("unknown", None),
    "badFieldPlusLog": ("fail_open", True),
    "badRecoverLogEnd": ("fail_open", True),
    "badClosureLogEnd": ("fail_open", True),
    "badNeverRecover": ("never_denies", False),
    "badNever": ("never_denies", False),
    "badSelectErr": ("fail_open", None),
}


def test_front_end_gin_g1_round_three(tmp_path):
    _w(tmp_path, "main.go", GIN_G1_FIX3)
    got = _front(tmp_path)
    assert {n: (got[n].behaviour, got[n].fail_open) for n in GIN_G1_FIX3_WANT} == GIN_G1_FIX3_WANT


# the error branch of a gin middleware that has no return is proven only when nothing in it may stop the chain
# (same shapes as TestFailOpenGinBranchMayStopChain in failopen_stop_test.go)

GIN_STOP_HEAD = '''package main

import (
	"errors"
	"log"
	"log/slog"
	"net/http"
	"sync"

	"example.com/closed/lib"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

type failFunc func()

type deps struct {
	fail   func()
	named  failFunc
	onErr  map[string]func()
	note   string
	logger *log.Logger
}

func (d deps) deny()           { d.fail() }
func (d deps) record(err error) { d.logger.Println(d.note, err) }

var d deps
var hook func()
var logf = log.Printf
var once sync.Once

func main() {}

func kf(*jwt.Token) (interface{}, error) { return nil, nil }
func logCtx(c *gin.Context, err error)    { slog.ErrorContext(c, "auth", "err", err) }
func logIt(err error)                     { log.Println("auth", err) }
func logRaw()                             { log.Println("auth") }
func die()                                { log.Fatal("auth") }

'''

# name -> (statements before the parse, statements that test err, fail_open the proof gives)
GIN_STOP = {
    "okLibFail": ("", "if err != nil {\n\t\tlib.Fail(c)\n\t}", None),
    "okLibFailNext": ("", "if err != nil {\n\t\tlib.Fail(c)\n\t}\n\tc.Next()", None),
    "okLibFailLog": ("", "if err != nil {\n\t\tlib.Fail(c)\n\t\tlog.Println(err)\n\t}", None),
    "okLogLibFail": ("", "if err != nil {\n\t\tlog.Println(err)\n\t\tlib.Fail(c)\n\t}", None),
    "okDeferLib": ("", "if err != nil {\n\t\tdefer lib.Fail(c)\n\t}", None),
    "okField": ("", "if err != nil {\n\t\td.fail()\n\t}", None),
    "okFieldNamed": ("", "if err != nil {\n\t\td.named()\n\t}", None),
    "okFieldMap": ("", "if err != nil {\n\t\td.onErr[\"x\"]()\n\t}", None),
    "okFieldBelow": ("", "if err != nil {\n\t\td.deny()\n\t}", None),
    "okPkgFunc": ("", "if err != nil {\n\t\thook()\n\t}", None),
    "okLocalFunc": ("stop := lib.Stopper(c)", "if err != nil {\n\t\tstop()\n\t}", None),
    "okWrapped": ("g := lib.Wrap(c)", "if err != nil {\n\t\tg.Fail()\n\t}", None),
    "okWrappedArg": ("g := lib.Wrap(c)", "if err != nil {\n\t\tlib.Stop(g)\n\t}", None),
    "okFatal": ("", "if err != nil {\n\t\tlog.Fatal(err)\n\t}", None),
    "okFatalf": ("", "if err != nil {\n\t\tlog.Fatalf(\"%v\", err)\n\t}\n\tc.Next()", None),
    "okPanicln": ("", "if err != nil {\n\t\tlog.Panicln(err)\n\t}", None),
    "okWriteThenLib": ("", "if err != nil {\n\t\tc.String(401, \"bad\")\n\t\tlib.Fail(c)\n\t}", None),
    "okLibThenWrite": ("", "if err != nil {\n\t\tlib.Fail(c)\n\t\tc.String(401, \"bad\")\n\t}", None),
    "okWriteThenIfs": ("", "if err != nil {\n\t\tc.String(401, \"bad\")\n\t\tif errors.Is(err, http.ErrNoCookie) {\n\t\t\tlib.Fail(c)\n\t\t} else {\n\t\t\td.fail()\n\t\t}\n\t}", None),
    "okWriteThenSwitch": ("", "if err != nil {\n\t\tc.String(401, \"bad\")\n\t\tswitch {\n\t\tcase raw == \"x\":\n\t\t\tlib.Fail(c)\n\t\tdefault:\n\t\t\tlib.Stop(c)\n\t\t}\n\t}", None),
    "okWriteThenIfHead": ("", "if err != nil {\n\t\tc.String(401, \"bad\")\n\t\tif lib.Check(c) {\n\t\t\tlog.Println(err)\n\t\t}\n\t}", None),
    "okElse": ("", "if err == nil {\n\t\tc.Set(\"u\", raw)\n\t} else {\n\t\tlib.Fail(c)\n\t}", None),
    "okAfterNext": ("", "if err == nil {\n\t\tc.Next()\n\t\treturn\n\t}\n\tlib.Fail(c)", None),
    "okCondition": ("", "if err != nil && lib.Check(c) {\n\t\tlog.Println(err)\n\t}", None),
    "okFieldReturn": ("", "if err != nil {\n\t\td.fail()\n\t\treturn\n\t}", None),
    "okLibLog": ("", "if err != nil {\n\t\tlib.Log(c, err)\n\t}", None),
    "okWriteThenLoop": ("", "if err != nil {\n\t\tc.String(401, \"bad\")\n\t\tfor {\n\t\t\tlib.Fail(c)\n\t\t\tbreak\n\t\t}\n\t}", None),
    "okWriteThenRange": ("", "if err != nil {\n\t\tc.String(401, \"bad\")\n\t\tfor _, f := range d.onErr {\n\t\t\tf()\n\t\t}\n\t}", None),
    "badStdCtx": ("", "if err != nil {\n\t\tslog.ErrorContext(c, \"auth\", \"err\", err)\n\t}\n\tc.Next()", True),
    "badStdCtxBelow": ("", "if err != nil {\n\t\tlogCtx(c, err)\n\t}\n\tc.Next()", True),
    "badWriteThenLoop": ("", "if err != nil {\n\t\tc.String(401, \"bad\")\n\t\tfor _, p := range []string{\"a\"} {\n\t\t\tlog.Println(p)\n\t\t}\n\t}", True),
    "badLog": ("", "if err != nil {\n\t\tlog.Println(err)\n\t}", True),
    "badLogNext": ("", "if err != nil {\n\t\tlog.Println(err)\n\t}\n\tc.Next()", True),
    "badLibNoCtx": ("", "if err != nil {\n\t\tlib.Count(err)\n\t}", True),
    "badMethod": ("", "if err != nil {\n\t\td.logger.Println(err)\n\t}", True),
    "badOwnMethod": ("", "if err != nil {\n\t\td.record(err)\n\t}", True),
    "badHelper": ("", "if err != nil {\n\t\tlogIt(err)\n\t}", True),
    "badClosure": ("note := func() { log.Println(raw) }", "if err != nil {\n\t\tnote()\n\t}", True),
    "badSet": ("", "if err != nil {\n\t\tc.Set(\"err\", err)\n\t\tc.Next()\n\t\treturn\n\t}", True),
    "badWrite": ("", "if err != nil {\n\t\tc.String(401, \"bad\")\n\t}", True),
    "badConv": ("", "if err != nil {\n\t\t_ = string(raw) + http.StatusText(len(raw))\n\t}", True),
    "badLibBefore": ("lib.Trace(c)", "if err != nil {\n\t\tlog.Println(err)\n\t}", True),
    "badNextThenLib": ("", "if err != nil {\n\t\tc.Next()\n\t\tlib.Log(c, err)\n\t\treturn\n\t}", True),
    "badOtherBranch": ("", "if err != nil {\n\t\tlog.Println(err)\n\t} else {\n\t\tlib.Trace(c)\n\t}", True),
    "badWriteMaybeLib": ("", "if err != nil {\n\t\tc.String(401, \"bad\")\n\t\tif raw == \"x\" {\n\t\t\tlib.Fail(c)\n\t\t}\n\t}", True),
    "okStdRunsField": ("", "if err != nil {\n\t\tonce.Do(d.fail)\n\t}", None),
    "okStdRunsOwn": ("", "if err != nil {\n\t\tonce.Do(die)\n\t}", None),
    "okLibRunsField": ("", "if err != nil {\n\t\tlib.Run(d.fail)\n\t}", None),
    "okLibRunsOwn": ("", "if err != nil {\n\t\tlib.Run(die)\n\t}", None),
    "okLibRunsFatal": ("", "if err != nil {\n\t\tlib.Run(log.Fatal)\n\t}", None),
    "okLibRunsMethod": ("", "if err != nil {\n\t\tlib.Run(d.deny)\n\t}", None),
    "okLibRunsLocal": ("f := d.fail", "if err != nil {\n\t\tlib.Run(f)\n\t}", None),
    "okLibRunsPkg": ("", "if err != nil {\n\t\tlib.Run(hook)\n\t}", None),
    "okLibRunsLit": ("f := func() { d.fail() }", "if err != nil {\n\t\tlib.Run(f)\n\t}", None),
    "okParenCtx": ("", "if err != nil {\n\t\tlib.Fail((c))\n\t}", None),
    "okAddrCtx": ("", "if err != nil {\n\t\tlib.Fail(&c)\n\t}", None),
    "badLibRunsOwn": ("", "if err != nil {\n\t\tlib.Run(logRaw)\n\t}", True),
    "badLibRunsMethod": ("", "if err != nil {\n\t\tlib.Run(d.record)\n\t}", True),
    "badLibRunsLit": ("f := func() { log.Println(raw) }", "if err != nil {\n\t\tlib.Run(f)\n\t}", True),
    "badStdParenCtx": ("", "if err != nil {\n\t\tslog.ErrorContext((c), \"auth\")\n\t}", True),
    "badLibValues": ("", "if err != nil {\n\t\tlib.Count(raw, d.note, err)\n\t}", True),
    "badClosureRecursive": ("var f func(n int)\n\tf = func(n int) {\n\t\tif n > 0 {\n\t\t\tf(n - 1)\n\t\t}\n\t}", "if err != nil {\n\t\tf(3)\n\t}", True),
    "okClosureTwice": ("f := func() { d.fail() }\n\tg := func() { f(); f() }", "if err != nil {\n\t\tg()\n\t}", None),
}


def _gin_stop_app(root, shapes=None):
    shapes = shapes or GIN_STOP
    src = GIN_STOP_HEAD.replace("func main() {}\n\n", "")
    for n, (pre, body, _) in shapes.items():
        src += (f"func {n}(c *gin.Context) {{\n\traw := c.GetHeader(\"Authorization\")\n\tif raw == \"\" {{\n"
                f"\t\tc.AbortWithStatus(401)\n\t\treturn\n\t}}\n\t{pre}\n\t_, err := jwt.Parse(raw, kf)\n\t{body}\n}}\n\n")
    src += "func h(c *gin.Context) {}\n\nfunc main() {\n\tr := gin.New()\n"
    src += "".join(f'\tr.GET("/{n}", {n}, h)\n' for n in shapes) + "}\n"
    _w(root, "main.go", src)


def test_front_end_gin_branch_that_may_stop_the_chain(tmp_path):
    _gin_stop_app(tmp_path)
    got = _front(tmp_path)
    assert {n: (got[n].behaviour, got[n].fail_open) for n in GIN_STOP} == {
        n: ("fail_open", want) for n, (_, _, want) in GIN_STOP.items()}


def test_front_end_reads_a_closure_once(tmp_path, monkeypatch):
    """Closures that call each other many times are not read again for every call."""
    import languages.go.frontend_classify as fc
    pre = "f0 := func() { log.Println(raw) }\n" + "".join(
        f"\tf{i} := func() {{\n" + f"\t\tf{i - 1}()\n" * 12 + "\t}\n" for i in range(1, 4))
    monkeypatch.setitem(GIN_STOP, "badChain", (pre, "if err != nil {\n\t\tf3()\n\t}", True))
    for n in list(GIN_STOP):
        if n != "badChain":
            monkeypatch.delitem(GIN_STOP, n)
    _gin_stop_app(tmp_path)
    walks, real = [0], fc._walk

    def counted(*args, **kw):
        walks[0] += 1
        return real(*args, **kw)
    monkeypatch.setattr(fc, "_walk", counted)
    assert _front(tmp_path)["badChain"].fail_open is True
    assert walks[0] < 1500


def test_scan_of_a_branch_that_may_stop_the_chain_is_never_silent_or_high(tmp_path, monkeypatch):
    from languages.go import rules_auth
    _gin_stop_app(tmp_path)
    monkeypatch.setattr(helper, "find_go", lambda: None)
    model.clear_cache()
    found = {f.title: f for f in rules_auth._fail_open_findings(model.prepare(tmp_path, True), {"gin"}, False)}
    model.clear_cache()
    for n, (_, _, want) in GIN_STOP.items():
        hit = [f for title, f in found.items() if n in title.split()]
        assert len(hit) == 1, n
        assert (hit[0].severity, hit[0].confidence) == ("high" if want else "medium", "REVIEW"), n


@pytest.mark.needs_go
def test_helper_and_front_end_agree_on_a_branch_that_may_stop_the_chain(tmp_path, apps, go_helper, monkeypatch):
    shutil.copytree(apps / "gin", tmp_path, dirs_exist_ok=True)
    stub = tmp_path / "vendor" / "github.com" / "golang-jwt" / "jwt" / "v5"
    from tests.conftest import REPO_ROOT
    shutil.copytree(REPO_ROOT / "tests/fixtures/go/failopen_base/vendor/github.com/golang-jwt/jwt/v5", stub)
    dep = "github.com/golang-jwt/jwt/v5 v5.2.1"
    with (tmp_path / "go.mod").open("a", encoding="utf-8") as fh:
        fh.write(f"\nrequire {dep}\n")
    with (tmp_path / "vendor" / "modules.txt").open("a", encoding="utf-8") as fh:
        fh.write(f"# {dep}\n## explicit; go 1.26\ngithub.com/golang-jwt/jwt/v5\n")
    _gin_stop_app(tmp_path)
    model.clear_cache()
    producer, helper_refs = _refs(tmp_path)
    assert producer == "go-ir"
    model.clear_cache()
    with monkeypatch.context() as mp:
        mp.setattr(helper, "find_go", lambda: None)
        producer, front_refs = _refs(tmp_path)
    model.clear_cache()
    assert producer == "frontend_ts"
    for n, (_, _, want) in GIN_STOP.items():
        assert helper_refs.get(n) == ("fail_open", want), ("helper", n, helper_refs.get(n))
        assert front_refs.get(n) == ("fail_open", want), ("front end", n, front_refs.get(n))
