package mw_test

import "testing"

// The error branch of a gin middleware that has no return is a proven fail-open only when nothing in it may stop
// the chain. Same shapes as GIN_STOP in tests/test_go_failopen_proof.py.

const ginStopHead = `package main

import (
	"errors"
	"log"
	"log/slog"
	"net/http"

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

func main() {}

func kf(*jwt.Token) (interface{}, error) { return nil, nil }
func logCtx(c *gin.Context, err error)    { slog.ErrorContext(c, "auth", "err", err) }
func logIt(err error)                     { log.Println("auth", err) }

`

// ginStopMW: a header check that aborts, a token parse, then body (which tests err).
func ginStopMW(name, pre, body string) string {
	return "func " + name + `(c *gin.Context) {
	raw := c.GetHeader("Authorization")
	if raw == "" {
		c.AbortWithStatus(401)
		return
	}
` + pre + `
	_, err := jwt.Parse(raw, kf)
` + body + "\n}\n\n"
}

func TestFailOpenGinBranchMayStopChain(t *testing.T) {
	cases := []struct{ name, pre, body, failOpen string }{
		{"okLibFail", "", "if err != nil {\n\t\tlib.Fail(c)\n\t}", "null"},
		{"okLibFailNext", "", "if err != nil {\n\t\tlib.Fail(c)\n\t}\n\tc.Next()", "null"},
		{"okLibFailLog", "", "if err != nil {\n\t\tlib.Fail(c)\n\t\tlog.Println(err)\n\t}", "null"},
		{"okLogLibFail", "", "if err != nil {\n\t\tlog.Println(err)\n\t\tlib.Fail(c)\n\t}", "null"},
		{"okDeferLib", "", "if err != nil {\n\t\tdefer lib.Fail(c)\n\t}", "null"},
		{"okField", "", "if err != nil {\n\t\td.fail()\n\t}", "null"},
		{"okFieldNamed", "", "if err != nil {\n\t\td.named()\n\t}", "null"},
		{"okFieldMap", "", "if err != nil {\n\t\td.onErr[\"x\"]()\n\t}", "null"},
		{"okFieldBelow", "", "if err != nil {\n\t\td.deny()\n\t}", "null"},
		{"okPkgFunc", "", "if err != nil {\n\t\thook()\n\t}", "null"},
		{"okLocalFunc", "stop := lib.Stopper(c)", "if err != nil {\n\t\tstop()\n\t}", "null"},
		{"okWrapped", "g := lib.Wrap(c)", "if err != nil {\n\t\tg.Fail()\n\t}", "null"},
		{"okWrappedArg", "g := lib.Wrap(c)", "if err != nil {\n\t\tlib.Stop(g)\n\t}", "null"},
		{"okFatal", "", "if err != nil {\n\t\tlog.Fatal(err)\n\t}", "null"},
		{"okFatalf", "", "if err != nil {\n\t\tlog.Fatalf(\"%v\", err)\n\t}\n\tc.Next()", "null"},
		{"okPanicln", "", "if err != nil {\n\t\tlog.Panicln(err)\n\t}", "null"},
		{"okWriteThenLib", "", "if err != nil {\n\t\tc.String(401, \"bad\")\n\t\tlib.Fail(c)\n\t}", "null"},
		{"okLibThenWrite", "", "if err != nil {\n\t\tlib.Fail(c)\n\t\tc.String(401, \"bad\")\n\t}", "null"},
		{"okWriteThenIfs", "", "if err != nil {\n\t\tc.String(401, \"bad\")\n\t\tif errors.Is(err, http.ErrNoCookie) {\n\t\t\tlib.Fail(c)\n\t\t} else {\n\t\t\td.fail()\n\t\t}\n\t}", "null"},
		{"okWriteThenSwitch", "", "if err != nil {\n\t\tc.String(401, \"bad\")\n\t\tswitch {\n\t\tcase raw == \"x\":\n\t\t\tlib.Fail(c)\n\t\tdefault:\n\t\t\tlib.Stop(c)\n\t\t}\n\t}", "null"},
		{"okWriteThenIfHead", "", "if err != nil {\n\t\tc.String(401, \"bad\")\n\t\tif lib.Check(c) {\n\t\t\tlog.Println(err)\n\t\t}\n\t}", "null"},
		{"okElse", "", "if err == nil {\n\t\tc.Set(\"u\", raw)\n\t} else {\n\t\tlib.Fail(c)\n\t}", "null"},
		{"okAfterNext", "", "if err == nil {\n\t\tc.Next()\n\t\treturn\n\t}\n\tlib.Fail(c)", "null"},
		{"okCondition", "", "if err != nil && lib.Check(c) {\n\t\tlog.Println(err)\n\t}", "null"},
		{"okFieldReturn", "", "if err != nil {\n\t\td.fail()\n\t\treturn\n\t}", "null"},
		{"okLibLog", "", "if err != nil {\n\t\tlib.Log(c, err)\n\t}", "null"},

		{"okWriteThenLoop", "", "if err != nil {\n\t\tc.String(401, \"bad\")\n\t\tfor {\n\t\t\tlib.Fail(c)\n\t\t\tbreak\n\t\t}\n\t}", "null"},
		{"okWriteThenRange", "", "if err != nil {\n\t\tc.String(401, \"bad\")\n\t\tfor _, f := range d.onErr {\n\t\t\tf()\n\t\t}\n\t}", "null"},
		{"badStdCtx", "", "if err != nil {\n\t\tslog.ErrorContext(c, \"auth\", \"err\", err)\n\t}\n\tc.Next()", "true"},
		{"badStdCtxBelow", "", "if err != nil {\n\t\tlogCtx(c, err)\n\t}\n\tc.Next()", "true"},
		{"badWriteThenLoop", "", "if err != nil {\n\t\tc.String(401, \"bad\")\n\t\tfor _, p := range []string{\"a\"} {\n\t\t\tlog.Println(p)\n\t\t}\n\t}", "true"},
		{"badLog", "", "if err != nil {\n\t\tlog.Println(err)\n\t}", "true"},
		{"badLogNext", "", "if err != nil {\n\t\tlog.Println(err)\n\t}\n\tc.Next()", "true"},
		{"badLibNoCtx", "", "if err != nil {\n\t\tlib.Count(err)\n\t}", "true"},
		{"badMethod", "", "if err != nil {\n\t\td.logger.Println(err)\n\t}", "true"},
		{"badOwnMethod", "", "if err != nil {\n\t\td.record(err)\n\t}", "true"},
		{"badHelper", "", "if err != nil {\n\t\tlogIt(err)\n\t}", "true"},
		{"badClosure", "note := func() { log.Println(raw) }", "if err != nil {\n\t\tnote()\n\t}", "true"},
		{"badSet", "", "if err != nil {\n\t\tc.Set(\"err\", err)\n\t\tc.Next()\n\t\treturn\n\t}", "true"},
		{"badWrite", "", "if err != nil {\n\t\tc.String(401, \"bad\")\n\t}", "true"},
		{"badConv", "", "if err != nil {\n\t\t_ = string(raw) + http.StatusText(len(raw))\n\t}", "true"},
		{"badLibBefore", "lib.Trace(c)", "if err != nil {\n\t\tlog.Println(err)\n\t}", "true"},
		{"badNextThenLib", "", "if err != nil {\n\t\tc.Next()\n\t\tlib.Log(c, err)\n\t\treturn\n\t}", "true"},
		{"badOtherBranch", "", "if err != nil {\n\t\tlog.Println(err)\n\t} else {\n\t\tlib.Trace(c)\n\t}", "true"},
		{"badWriteMaybeLib", "", "if err != nil {\n\t\tc.String(401, \"bad\")\n\t\tif raw == \"x\" {\n\t\t\tlib.Fail(c)\n\t\t}\n\t}", "true"},
	}
	src := ginStopHead
	for _, c := range cases {
		src += ginStopMW(c.name, c.pre, c.body)
	}
	w := modApp(t, "gin", []modDef{jwtMod("v5")}, map[string]string{"main.go": src})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { wantFO(t, w, c.name, "gin", "fail_open", c.failOpen) })
	}
}

// A factory that returns the handler: the func value and the context of the literal are read the same way.
func TestFailOpenGinFactoryBranchMayStopChain(t *testing.T) {
	mk := func(name, body string) string {
		return "func " + name + `(onFail func(), d deps) gin.HandlerFunc {
	return func(c *gin.Context) {
		raw := c.GetHeader("Authorization")
		if raw == "" {
			c.AbortWithStatus(401)
			return
		}
		_, err := jwt.Parse(raw, kf)
		if err != nil {
			` + body + `
		}
		c.Next()
	}
}

`
	}
	w := modApp(t, "gin", []modDef{jwtMod("v5")}, map[string]string{"main.go": ginStopHead +
		mk("okParam", "onFail()") + mk("okDeps", "d.fail()") + mk("okLib", "lib.Fail(c)") + mk("badLog", "log.Println(err)") +
		mk("okSelect", "c.String(401, \"bad\")\n\t\t\tselect {\n\t\t\tdefault:\n\t\t\t\tlib.Fail(c)\n\t\t\t}") +
		mk("badLoop", "for i := 0; i < 3; i++ {\n\t\t\t\tlog.Println(err)\n\t\t\t}\n\t\t\tc.Next()\n\t\t\treturn")})
	for name, want := range map[string]string{"okParam": "null", "okDeps": "null", "okLib": "null", "badLog": "true",
		"okSelect": "null", "badLoop": "null"} {
		wantFO(t, w, name, "gin", "fail_open", want)
	}
}
