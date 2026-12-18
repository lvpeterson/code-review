"""GO-CSRF-001 (cookie-authenticated form routes with no CSRF protection) and GO-DES-001 (sensitive business flows
with no rate limit or CAPTCHA).

Most tests write a small gin app, read its facts through the tree-sitter front end and then mark the route and
middleware facts as type-resolved (what the helper does), so a definite finding can be told from a REVIEW one. The fixture
apps are run through both producers at the end.
"""
import json
import shutil
import textwrap
from dataclasses import replace
from pathlib import Path

import pytest

from core.owasp_web import RULES
from languages.go import frontend_ts, model as go_model, rules_flows
from languages.go.auth import resolve
from languages.go.facts import load_facts
from languages.go.model import GoModel
from languages.go.routes import full_path, to_route
from languages.go.tables import load_tables

APPS = Path(__file__).parent / "fixtures" / "go" / "apps"
FLOW_RULES = {"GO-CSRF-001", "GO-DES-001"}

PRELUDE = '''package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
%s)

type profileForm struct {
	Name string `form:"name"`
}

type profileJSON struct {
	Name string `json:"name"`
}

func sessionAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if _, err := c.Cookie("sid"); err != nil {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}

func tokenAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetHeader("Authorization") == "" {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}

func bothAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetHeader("Authorization") == "" {
			if _, err := c.Cookie("sid"); err != nil {
				c.AbortWithStatus(401)
				return
			}
		}
		c.Next()
	}
}

func opaqueAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !guard.Valid(c) {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}

func viaHelperAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !readSession(c) {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}

func readSession(c *gin.Context) bool {
	_, err := c.Cookie("sid")
	return err == nil
}

func csrfGuard() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()
	}
}

func saveForm(c *gin.Context) {
	c.JSON(200, gin.H{"name": c.PostForm("name")})
}

func saveStd(w http.ResponseWriter, r *http.Request) {
	_ = r.FormValue("name")
}

func saveParsed(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	_ = r.PostForm.Get("name")
}

func saveBound(c *gin.Context) {
	var f profileForm
	if err := c.ShouldBind(&f); err != nil {
		c.AbortWithStatus(400)
		return
	}
	c.JSON(200, f)
}

func saveBoundJSONTags(c *gin.Context) {
	var p profileJSON
	if err := c.ShouldBind(&p); err != nil {
		c.AbortWithStatus(400)
		return
	}
	c.JSON(200, p)
}

func saveJSON(c *gin.Context) {
	var p profileJSON
	if err := c.ShouldBindJSON(&p); err != nil {
		c.AbortWithStatus(400)
		return
	}
	c.JSON(200, p)
}

func delegating(c *gin.Context) {
	handleForm(c)
}

func handleForm(c *gin.Context) {
	_ = c.PostForm("name")
}

func viewer(c *gin.Context) {
	c.JSON(200, gin.H{"ok": true})
}

func login(c *gin.Context) {
	c.JSON(200, gin.H{"user": "x"})
}

func resetPassword(c *gin.Context) {
	c.JSON(200, gin.H{"ok": true})
}

func rateLimit() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()
	}
}

func main() {
	r := gin.New()
%s
	r.Run(":8080")
}
'''

CSRF_IMPORT = '\tcsrf "github.com/utrack/gin-csrf"\n'
RATE_IMPORT = '\t"golang.org/x/time/rate"\n'
CAPTCHA_IMPORT = '\t"github.com/dpapathanasiou/go-recaptcha"\n'
LIMITER = '''
func realLimit() gin.HandlerFunc {
	lim := rate.NewLimiter(1, 5)
	return func(c *gin.Context) {
		if !lim.Allow() {
			c.AbortWithStatus(429)
			return
		}
		c.Next()
	}
}
'''


def _typed(facts):
    """What the helper gives: every route, router and middleware reference resolved by the type checker."""
    def ref(m):
        return replace(m, resolution="type")
    facts.routes = [replace(r, resolution="type", middleware=[ref(m) for m in r.middleware]) for r in facts.routes]
    facts.routers = {k: replace(r, resolution="type", middleware=[ref(m) for m in r.middleware])
                     for k, r in facts.routers.items()}
    facts.middleware_uses = [replace(u, middleware=ref(u.middleware)) for u in facts.middleware_uses]
    facts.root_wrappers = [replace(w, middleware=[ref(m) for m in w.middleware]) for w in facts.root_wrappers]


def _build(tmp_path, body, imports="", extra="", typed=True, degraded=None, edit=None, prelude=PRELUDE):
    (tmp_path / "go.mod").write_text("module example.test/flows\n\ngo 1.26\n", encoding="utf-8")
    src = prelude % (imports, textwrap.indent(textwrap.dedent(body).strip("\n"), "\t")) + extra
    (tmp_path / "main.go").write_text(src, encoding="utf-8")
    go_model.clear_cache()
    facts = load_facts(frontend_ts.extract_facts(tmp_path))
    if typed:
        _typed(facts)
    if edit:
        edit(facts)
    return GoModel(root=tmp_path, facts=facts, degraded=degraded)


def _triples(model, framework="gin"):
    tables = load_tables()
    out = []
    for rf in model.facts.routes:
        verdict = resolve(rf, model.facts, tables)
        out.append((rf, to_route(rf, model.facts, verdict, degraded=bool(model.degraded)), verdict))
    return out


def run(tmp_path, body, **kw):
    """Findings of both flow rules, keyed by (rule, route path)."""
    model = _build(tmp_path, body, **kw)
    got = rules_flows.check(model, _triples(model), "gin", [], True)
    out = {}
    for f in got:
        key = (f.check_id, f.route.path)
        assert key not in out, f"two findings for {key}"
        out[key] = f
    return out


def conf(got, rule, path):
    assert (rule, path) in got, sorted(got)
    return got[(rule, path)].confidence


def absent(got, rule, path):
    assert (rule, path) not in got, got[(rule, path)].description


@pytest.fixture(autouse=True)
def _clean():
    go_model.clear_cache()
    yield
    go_model.clear_cache()


# -- registration and tables -----------------------------------------------------------------------------------------
def test_the_analyzer_runs_the_flow_rules(tmp_path, monkeypatch):
    from enumerator import enumerate_target
    from languages.go import helper
    monkeypatch.setattr(helper, "find_go", lambda: None)  # degraded path; runs everywhere
    (tmp_path / "go.mod").write_text("module example.test/flows\n\ngo 1.26\n\nrequire github.com/gin-gonic/gin v1.10.0\n",
                                     encoding="utf-8")
    (tmp_path / "main.go").write_text(PRELUDE % ("", '\tr.POST("/login", login)\n'), encoding="utf-8")
    res = enumerate_target(tmp_path, allow_degraded=True)
    got = [f for r in res for f in r.findings if f.check_id == "GO-DES-001"]
    assert len(got) == 1 and got[0].confidence == "REVIEW" and got[0].owasp["api2023"].startswith("API6")


def test_the_watch_table_has_the_flow_vocabulary_and_csrf_rows():
    flows = load_tables().watch["flows"]
    for word in ("login", "signin", "signup", "register", "password", "reset", "otp", "mfa", "verify", "checkout",
                 "payment", "coupon", "redeem", "invite"):
        assert word in flows["flow_words"], word
    for row in ("github.com/gorilla/csrf", "github.com/utrack/gin-csrf", "github.com/labstack/echo/middleware#CSRF",
                "github.com/gofiber/fiber/middleware/csrf", "github.com/justinas/nosurf"):
        assert row in flows["csrf"], row
    assert flows["captcha"], "the CAPTCHA verify packages and endpoints are a table"


def test_owasp_rows_of_the_two_rules():
    assert RULES["GO-CSRF-001"][:3] == ("A01", "A01", None)
    assert RULES["GO-DES-001"][:3] == ("A06", "A04", "API6")
    assert RULES["GO-DES-001"][3] == "always"


# -- GO-CSRF-001 positive ----------------------------------------------------------------------------------------------
def test_csrf_a_cookie_form_post_with_no_csrf_is_medium_and_definite(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/profile", saveForm)
    ''')
    assert conf(got, "GO-CSRF-001", "/web/profile") is None
    assert got[("GO-CSRF-001", "/web/profile")].severity == "medium"


@pytest.mark.parametrize("handler", ["saveForm", "saveStd", "saveParsed", "saveBound", "delegating"])
def test_csrf_every_form_read_form_counts(tmp_path, handler):
    got = run(tmp_path, f'''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/profile", {handler})
    ''')
    assert conf(got, "GO-CSRF-001", "/web/profile") is None


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_csrf_every_state_changing_method_counts(tmp_path, method):
    got = run(tmp_path, f'''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.{method}("/profile", saveForm)
    ''')
    assert conf(got, "GO-CSRF-001", "/web/profile") is None


def test_csrf_a_cookie_and_header_chain_counts_as_cookie(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(bothAuth())
        web.POST("/profile", saveForm)
    ''')
    assert conf(got, "GO-CSRF-001", "/web/profile") is None


def test_csrf_a_cookie_read_one_callee_down_counts(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(viaHelperAuth())
        web.POST("/profile", saveForm)
    ''')
    assert conf(got, "GO-CSRF-001", "/web/profile") is None


# -- GO-CSRF-001 negative ----------------------------------------------------------------------------------------------
def test_csrf_a_get_route_is_not_reported(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.GET("/profile", saveForm)
    ''')
    absent(got, "GO-CSRF-001", "/web/profile")


def test_csrf_a_header_auth_chain_is_not_reported(tmp_path):
    got = run(tmp_path, '''
        api := r.Group("/api")
        api.Use(tokenAuth())
        api.POST("/profile", saveForm)
    ''')
    absent(got, "GO-CSRF-001", "/api/profile")


def test_csrf_a_route_with_no_auth_is_not_reported(tmp_path):
    got = run(tmp_path, 'r.POST("/open/profile", saveForm)')
    absent(got, "GO-CSRF-001", "/open/profile")


def test_csrf_a_json_only_handler_is_not_reported(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/json", saveJSON)
    ''')
    absent(got, "GO-CSRF-001", "/web/json")


def test_csrf_a_bind_to_a_struct_with_only_json_tags_is_not_reported(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/json", saveBoundJSONTags)
    ''')
    absent(got, "GO-CSRF-001", "/web/json")


def test_csrf_a_csrf_middleware_on_the_chain_suppresses(tmp_path):
    got = run(tmp_path, '''
        safe := r.Group("/safe")
        safe.Use(sessionAuth(), csrf.Middleware(csrf.Options{Secret: "x"}))
        safe.POST("/profile", saveForm)
    ''', imports=CSRF_IMPORT)
    absent(got, "GO-CSRF-001", "/safe/profile")


def test_csrf_a_csrf_middleware_on_another_group_does_not_hide_this_route(tmp_path):
    got = run(tmp_path, '''
        safe := r.Group("/safe")
        safe.Use(sessionAuth(), csrf.Middleware(csrf.Options{Secret: "x"}))
        safe.POST("/profile", saveForm)
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/profile", saveForm)
    ''', imports=CSRF_IMPORT)
    absent(got, "GO-CSRF-001", "/safe/profile")
    assert conf(got, "GO-CSRF-001", "/web/profile") is None


def test_csrf_a_csrf_middleware_on_the_route_itself_suppresses(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/profile", csrf.Middleware(csrf.Options{Secret: "x"}), saveForm)
    ''', imports=CSRF_IMPORT)
    absent(got, "GO-CSRF-001", "/web/profile")


# -- GO-CSRF-001 REVIEW ------------------------------------------------------------------------------------------------
def test_csrf_an_unknown_auth_chain_with_a_form_read_is_review(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(opaqueAuth())
        web.POST("/profile", saveForm)
    ''')
    assert conf(got, "GO-CSRF-001", "/web/profile") == "REVIEW"


def test_csrf_an_unknown_auth_chain_with_a_json_only_handler_is_not_reported(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(opaqueAuth())
        web.POST("/json", saveJSON)
    ''')
    absent(got, "GO-CSRF-001", "/web/json")


def test_csrf_a_cookie_chain_with_an_unresolved_handler_is_review(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/profile", missingHandler)
    ''')
    assert conf(got, "GO-CSRF-001", "/web/profile") == "REVIEW"


def test_csrf_a_route_for_any_method_is_review(tmp_path):
    def any_method(facts):
        facts.routes = [replace(r, methods=None) for r in facts.routes]
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/profile", saveForm)
    ''', edit=any_method)
    assert conf(got, "GO-CSRF-001", "/web/profile") == "REVIEW"


def test_csrf_an_auth_chain_whose_credential_cannot_be_told_is_review(tmp_path):
    def protected(facts):
        facts.middleware_uses = [replace(u, middleware=replace(u.middleware, behaviour="denies"))
                                 for u in facts.middleware_uses]
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(opaqueAuth())
        web.POST("/profile", saveForm)
    ''', edit=protected)
    assert conf(got, "GO-CSRF-001", "/web/profile") == "REVIEW"


def test_csrf_a_middleware_named_like_csrf_but_not_in_the_table_is_review(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth(), csrfGuard())
        web.POST("/profile", saveForm)
    ''')
    assert conf(got, "GO-CSRF-001", "/web/profile") == "REVIEW"


def test_csrf_a_csrf_middleware_applied_conditionally_is_review(tmp_path):
    def conditional(facts):
        facts.middleware_uses = [replace(u, conditional=True) if u.middleware.name == "Middleware" else u
                                 for u in facts.middleware_uses]
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth(), csrf.Middleware(csrf.Options{Secret: "x"}))
        web.POST("/profile", saveForm)
    ''', imports=CSRF_IMPORT, edit=conditional)
    assert conf(got, "GO-CSRF-001", "/web/profile") == "REVIEW"


def test_csrf_a_csrf_library_used_where_the_scanner_cannot_place_it_is_review(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/profile", saveForm)
        _ = csrf.Middleware(csrf.Options{Secret: "x"})
    ''', imports=CSRF_IMPORT, edit=lambda facts: setattr(facts, "middleware_uses", [
        u for u in facts.middleware_uses if u.middleware.name != "Middleware"]))
    assert conf(got, "GO-CSRF-001", "/web/profile") == "REVIEW"


def test_csrf_a_degraded_run_is_review(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/profile", saveForm)
    ''', degraded="no helper")
    assert conf(got, "GO-CSRF-001", "/web/profile") == "REVIEW"


def test_csrf_name_resolved_facts_are_review(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/profile", saveForm)
    ''', typed=False)
    assert conf(got, "GO-CSRF-001", "/web/profile") == "REVIEW"


def test_csrf_a_catalog_header_auth_is_not_reported(tmp_path):
    def catalog(facts):
        facts.middleware_uses = [
            replace(u, middleware=replace(u.middleware, name="BasicAuth", function=None, behaviour=None,
                                          import_path="github.com/labstack/echo/v4/middleware", symbol="BasicAuth"))
            if u.middleware.name == "sessionAuth" else u for u in facts.middleware_uses]
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/profile", saveForm)
    ''', edit=catalog)
    absent(got, "GO-CSRF-001", "/web/profile")


# -- GO-DES-001 ----------------------------------------------------------------------------------------------------------
def test_des_a_login_post_with_no_limiter_anywhere_is_medium_and_definite(tmp_path):
    got = run(tmp_path, 'r.POST("/login", login)')
    assert conf(got, "GO-DES-001", "/login") is None
    assert got[("GO-DES-001", "/login")].severity == "medium"


@pytest.mark.parametrize("path", ["/signin", "/sign-in", "/sign_up", "/signup", "/register", "/password/reset",
                                  "/forgotPassword", "/otp", "/mfa/verify", "/checkout", "/payment", "/coupon/redeem",
                                  "/invite", "/api/v1/login"])
def test_des_every_flow_word_in_a_path_counts(tmp_path, path):
    got = run(tmp_path, f'r.POST("{path}", viewer)')
    assert conf(got, "GO-DES-001", path) is None


def test_des_a_handler_name_with_a_flow_word_counts(tmp_path):
    got = run(tmp_path, 'r.POST("/do", resetPassword)')
    assert conf(got, "GO-DES-001", "/do") is None


@pytest.mark.parametrize("path", ["/profile", "/footprint", "/notepad", "/otphone", "/loginfo", "/orders"])
def test_des_a_path_with_a_flow_word_only_as_a_fragment_is_not_reported(tmp_path, path):
    got = run(tmp_path, f'r.POST("{path}", viewer)')
    absent(got, "GO-DES-001", path)


def test_des_a_get_route_is_not_reported(tmp_path):
    got = run(tmp_path, 'r.GET("/invite", viewer)')
    absent(got, "GO-DES-001", "/invite")


def test_des_a_handler_named_after_a_flow_word_on_a_get_route_is_not_reported(tmp_path):
    got = run(tmp_path, 'r.GET("/settings", resetPassword)')
    absent(got, "GO-DES-001", "/settings")


def test_des_a_limiter_in_the_chain_suppresses(tmp_path):
    got = run(tmp_path, '''
        lim := r.Group("/lim")
        lim.Use(realLimit())
        lim.POST("/login", login)
    ''', imports=RATE_IMPORT, extra=LIMITER)
    absent(got, "GO-DES-001", "/lim/login")


def test_des_a_limiter_on_the_route_itself_suppresses(tmp_path):
    got = run(tmp_path, 'r.POST("/login", realLimit(), login)', imports=RATE_IMPORT, extra=LIMITER)
    absent(got, "GO-DES-001", "/login")


def test_des_a_limiter_elsewhere_in_the_module_but_not_in_the_chain_is_review(tmp_path):
    got = run(tmp_path, '''
        lim := r.Group("/lim")
        lim.Use(realLimit())
        lim.POST("/login", login)
        r.POST("/register", login)
    ''', imports=RATE_IMPORT, extra=LIMITER)
    absent(got, "GO-DES-001", "/lim/login")
    assert conf(got, "GO-DES-001", "/register") == "REVIEW"


def test_des_a_limiter_applied_conditionally_is_review(tmp_path):
    def conditional(facts):
        facts.middleware_uses = [replace(u, conditional=True) for u in facts.middleware_uses]
    got = run(tmp_path, '''
        lim := r.Group("/lim")
        lim.Use(realLimit())
        lim.POST("/login", login)
    ''', imports=RATE_IMPORT, extra=LIMITER, edit=conditional)
    assert conf(got, "GO-DES-001", "/lim/login") == "REVIEW"


def test_des_a_middleware_named_like_a_limiter_that_does_not_limit_is_review(tmp_path):
    got = run(tmp_path, '''
        lim := r.Group("/lim")
        lim.Use(rateLimit())
        lim.POST("/login", login)
    ''')
    assert conf(got, "GO-DES-001", "/lim/login") == "REVIEW"


def test_des_an_unreadable_middleware_in_the_chain_is_review(tmp_path):
    got = run(tmp_path, '''
        g := r.Group("/g")
        g.Use(mystery.Handler())
        g.POST("/login", login)
    ''')
    assert conf(got, "GO-DES-001", "/g/login") == "REVIEW"


def test_des_a_captcha_package_verify_in_the_handler_suppresses(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', imports=CAPTCHA_IMPORT, extra='''
func checkout(c *gin.Context) {
	ok, _ := recaptcha.Confirm("ip", "token")
	if !ok {
		c.AbortWithStatus(400)
		return
	}
}
''')
    absent(got, "GO-DES-001", "/checkout")


def test_des_a_captcha_verify_endpoint_in_the_handler_suppresses(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', extra='''
func checkout(c *gin.Context) {
	resp, err := http.PostForm("https://www.google.com/recaptcha/api/siteverify", nil)
	if err != nil || resp.StatusCode != 200 {
		c.AbortWithStatus(400)
		return
	}
}
''')
    absent(got, "GO-DES-001", "/checkout")


def test_des_a_captcha_verify_one_callee_down_suppresses(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', imports=CAPTCHA_IMPORT, extra='''
func checkout(c *gin.Context) {
	if !human(c) {
		c.AbortWithStatus(400)
	}
}

func human(c *gin.Context) bool {
	ok, _ := recaptcha.Confirm("ip", "token")
	return ok
}
''')
    absent(got, "GO-DES-001", "/checkout")


def test_des_a_captcha_function_whose_body_does_not_verify_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', extra='''
func checkout(c *gin.Context) {
	if !verifyCaptcha("t") {
		c.AbortWithStatus(400)
	}
}

func verifyCaptcha(t string) bool { return t != "" }
''')
    assert conf(got, "GO-DES-001", "/checkout") == "REVIEW"


def test_des_a_captcha_call_to_a_function_not_in_the_project_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', extra='''
func checkout(c *gin.Context) {
	if !verifyCaptcha("t") {
		c.AbortWithStatus(400)
	}
}
''')
    assert conf(got, "GO-DES-001", "/checkout") == "REVIEW"


def test_des_a_captcha_verify_in_a_conditional_block_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', imports=CAPTCHA_IMPORT, extra='''
func checkout(c *gin.Context) {
	if c.Query("strict") == "1" {
		recaptcha.Confirm("ip", "token")
	}
}
''')
    assert conf(got, "GO-DES-001", "/checkout") == "REVIEW"


def test_des_a_route_for_any_method_is_review(tmp_path):
    def any_method(facts):
        facts.routes = [replace(r, methods=None) for r in facts.routes]
    got = run(tmp_path, 'r.POST("/login", login)', edit=any_method)
    assert conf(got, "GO-DES-001", "/login") == "REVIEW"


def test_des_an_unresolved_handler_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/login", missingHandler)')
    assert conf(got, "GO-DES-001", "/login") == "REVIEW"


def test_des_an_unresolved_chain_is_review(tmp_path):
    def incomplete(facts):
        facts.routers = {k: replace(r, complete=False) for k, r in facts.routers.items()}
    got = run(tmp_path, 'r.POST("/login", login)', edit=incomplete)
    assert conf(got, "GO-DES-001", "/login") == "REVIEW"


def test_des_a_degraded_run_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/login", login)', degraded="no helper")
    assert conf(got, "GO-DES-001", "/login") == "REVIEW"


def test_des_name_resolved_facts_are_review(tmp_path):
    got = run(tmp_path, 'r.POST("/login", login)', typed=False)
    assert conf(got, "GO-DES-001", "/login") == "REVIEW"


def test_des_one_finding_per_route_and_a_flow_route_behind_auth_still_counts(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/password/reset", resetPassword)
    ''')
    assert conf(got, "GO-DES-001", "/web/password/reset") is None
    absent(got, "GO-CSRF-001", "/web/password/reset")


# -- fixture apps ----------------------------------------------------------------------------------------------------------
def _expected(app, name):
    path = APPS / app / name
    return sorted((e["rule"], e["file"], e["line"], e["confidence"]) for e in json.loads(path.read_text("utf-8")))


def _got(model):
    return sorted((f.check_id, f.file, f.line, f.confidence)
                  for f in rules_flows.check(model, _triples(model), "gin", [], True))


@pytest.mark.parametrize("app", ["config_flows", "config_flows_bare"])
def test_front_end_gives_the_degraded_expected_findings_on_the_app(app):
    go_model.clear_cache()
    facts = load_facts(frontend_ts.extract_facts(APPS / app))
    m = GoModel(root=APPS / app, facts=facts, degraded="front end")
    assert _got(m) == _expected(app, "expected_findings_degraded.json")


@pytest.mark.needs_go
@pytest.mark.parametrize("app", ["config_flows", "config_flows_bare"])
def test_helper_gives_the_expected_findings_on_the_app(go_helper, app):
    go_model.clear_cache()
    m = go_model.prepare(APPS / app, True)
    go_model.clear_cache()
    assert m.facts.producer == "go-ir" and m.degraded is None
    assert _got(m) == _expected(app, "expected_findings.json")


def test_csrf_a_catalog_middleware_in_a_file_that_mentions_a_cookie_is_review(tmp_path):
    def catalog(facts):
        facts.middleware_uses = [
            replace(u, middleware=replace(u.middleware, name="BasicAuth", function=None, behaviour=None,
                                          import_path="github.com/gin-gonic/gin", symbol="BasicAuth"))
            if u.middleware.name == "sessionAuth" else u for u in facts.middleware_uses]
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/profile", saveForm)
    ''', edit=catalog)
    assert conf(got, "GO-CSRF-001", "/web/profile") == "REVIEW"


def test_csrf_a_chain_whose_only_unknown_middleware_is_a_rate_limiter_has_no_credential(tmp_path):
    def limiter_unknown(facts):
        facts.middleware_uses = [replace(u, middleware=replace(u.middleware, behaviour="unknown", reason="early return"))
                                 for u in facts.middleware_uses]
    got = run(tmp_path, '''
        lim := r.Group("/lim")
        lim.Use(realLimit())
        lim.POST("/login", login)
    ''', imports=RATE_IMPORT, extra=LIMITER, edit=limiter_unknown)
    absent(got, "GO-CSRF-001", "/lim/login")
