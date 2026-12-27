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
NOTE = "a limiter or CAPTCHA check appears to be used; check that it blocks the request"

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
HTTPRATE_IMPORT = '\t"github.com/go-chi/httprate"\n\t"time"\n'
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


def _build(tmp_path, body, imports="", extra="", typed=True, degraded=None, edit=None, prelude=PRELUDE, module="example.test/flows"):
    (tmp_path / "go.mod").write_text(f"module {module}\n\ngo 1.26\n", encoding="utf-8")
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


def no_form_finding(got, path):
    """No finding about a form read: the route may carry the low REVIEW for a cookie POST that reads no form."""
    f = got.get(("GO-CSRF-001", path))
    assert f is None or f.title.startswith("Cookie-authenticated POST route reads no form"), f.description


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


# a cookie check whose abort cannot be read is unknown, not never_denies: the route is not "unprotected", so the rule applies
UNREADABLE_ABORT = '''
type authLib interface {
	NewAuth() gin.HandlerFunc
	Check(c *gin.Context) bool
}

var L authLib

func cookieNoNext() gin.HandlerFunc {
	return func(c *gin.Context) {
		if _, err := c.Cookie("sid"); err != nil {
			c.AbortWithStatus(401)
			return
		}
	}
}

func cookieDelegated() gin.HandlerFunc {
	return L.NewAuth()
}

func cookieClosureDeny() gin.HandlerFunc {
	return func(c *gin.Context) {
		deny := func() { c.AbortWithStatus(401) }
		if _, err := c.Cookie("sid"); err != nil {
			deny()
			return
		}
		c.Next()
	}
}

func cookieCondHelper() gin.HandlerFunc {
	return func(c *gin.Context) {
		_, err := c.Cookie("sid")
		if err != nil || !L.Check(c) {
			return
		}
		c.Next()
	}
}
'''


@pytest.mark.parametrize("mw", ["cookieNoNext", "cookieDelegated", "cookieClosureDeny", "cookieCondHelper"])
def test_csrf_a_chain_whose_abort_cannot_be_read_still_gets_the_finding(tmp_path, mw):
    got = run(tmp_path, f'''
        web := r.Group("/web")
        web.Use({mw}())
        web.POST("/profile", saveForm)
    ''', extra=UNREADABLE_ABORT)
    assert conf(got, "GO-CSRF-001", "/web/profile") == "REVIEW"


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


def test_csrf_a_json_only_handler_behind_a_cookie_login_is_a_low_review_not_the_form_finding(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/json", saveJSON)
    ''')
    f = got[("GO-CSRF-001", "/web/json")]
    assert (f.severity, f.confidence) == ("low", "REVIEW")
    assert "reads form values" not in f.description


def test_csrf_a_bodyless_cookie_post_is_a_low_review(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/logout", viewer)
    ''')
    f = got[("GO-CSRF-001", "/web/logout")]
    assert (f.severity, f.confidence) == ("low", "REVIEW")
    for word in ("text/plain", "Content-Type", "Origin", "SameSite"):
        assert word in f.description, word


def test_csrf_a_bearer_json_post_stays_silent(tmp_path):
    got = run(tmp_path, '''
        api := r.Group("/api")
        api.Use(tokenAuth())
        api.POST("/json", saveJSON)
        api.POST("/none", viewer)
    ''')
    absent(got, "GO-CSRF-001", "/api/json")
    absent(got, "GO-CSRF-001", "/api/none")


def test_csrf_a_formless_cookie_post_with_csrf_middleware_stays_silent(tmp_path):
    got = run(tmp_path, '''
        safe := r.Group("/safe")
        safe.Use(sessionAuth(), csrf.Middleware(csrf.Options{Secret: "x"}))
        safe.POST("/json", saveJSON)
        safe.POST("/none", viewer)
    ''', imports=CSRF_IMPORT)
    absent(got, "GO-CSRF-001", "/safe/json")
    absent(got, "GO-CSRF-001", "/safe/none")


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_csrf_a_formless_cookie_put_patch_delete_stays_silent(tmp_path, method):
    got = run(tmp_path, f'''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.{method}("/json", saveJSON)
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


# -- GO-CSRF-001 wording ------------------------------------------------------------------------------------------------
def test_csrf_text_says_reads_only_when_the_form_read_is_known(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/profile", saveForm)
    ''')
    f = got[("GO-CSRF-001", "/web/profile")]
    assert " and reads form values," in f.description
    assert "may read" not in f.description
    assert "permissive CORS" not in f.description
    assert (f.severity, f.confidence) == ("medium", None)


def test_csrf_text_says_may_read_when_the_form_read_is_not_known(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/profile", missingHandler)
    ''')
    f = got[("GO-CSRF-001", "/web/profile")]
    assert " and may read form values," in f.description
    assert " and reads form values" not in f.description
    assert (f.severity, f.confidence) == ("medium", "REVIEW")


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE"])
def test_csrf_text_for_a_method_a_form_cannot_send_names_cors_or_an_override(tmp_path, method):
    got = run(tmp_path, f'''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.{method}("/profile", saveForm)
    ''')
    f = got[("GO-CSRF-001", "/web/profile")]
    assert "permissive CORS policy" in f.description and "method override" in f.description
    assert (f.severity, f.confidence) == ("medium", None)


def test_csrf_text_for_post_has_no_cors_sentence(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/profile", saveForm)
    ''')
    assert "CORS" not in got[("GO-CSRF-001", "/web/profile")].description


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


def test_csrf_a_catalog_basic_auth_is_review(tmp_path):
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
    assert conf(got, "GO-CSRF-001", "/web/profile") == "REVIEW"
    assert "Basic" in got[("GO-CSRF-001", "/web/profile")].description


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
        lim.Use(httprate.LimitByIP(5, time.Minute))
        lim.POST("/login", login)
    ''', imports=HTTPRATE_IMPORT)
    absent(got, "GO-DES-001", "/lim/login")


def test_des_a_limiter_on_the_route_itself_suppresses(tmp_path):
    got = run(tmp_path, 'r.POST("/login", httprate.LimitByIP(5, time.Minute), login)', imports=HTTPRATE_IMPORT)
    absent(got, "GO-DES-001", "/login")


def test_des_a_project_middleware_that_checks_a_limiter_is_review_not_silent(tmp_path):
    got = run(tmp_path, 'r.POST("/login", realLimit(), login)', imports=RATE_IMPORT, extra=LIMITER)
    assert conf(got, "GO-DES-001", "/login") == "REVIEW"
    assert NOTE in got[("GO-DES-001", "/login")].description


def test_des_a_limiter_elsewhere_in_the_module_but_not_in_the_chain_is_review(tmp_path):
    got = run(tmp_path, '''
        lim := r.Group("/lim")
        lim.Use(httprate.LimitByIP(5, time.Minute))
        lim.POST("/login", login)
        r.POST("/register", login)
    ''', imports=HTTPRATE_IMPORT)
    absent(got, "GO-DES-001", "/lim/login")
    assert conf(got, "GO-DES-001", "/register") == "REVIEW"


def test_des_a_limiter_applied_conditionally_is_review(tmp_path):
    def conditional(facts):
        facts.middleware_uses = [replace(u, conditional=True) for u in facts.middleware_uses]
    got = run(tmp_path, '''
        lim := r.Group("/lim")
        lim.Use(httprate.LimitByIP(5, time.Minute))
        lim.POST("/login", login)
    ''', imports=HTTPRATE_IMPORT, edit=conditional)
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


def test_des_a_captcha_package_verify_in_the_handler_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', imports=CAPTCHA_IMPORT, extra='''
func checkout(c *gin.Context) {
	ok, _ := recaptcha.Confirm("ip", "token")
	if !ok {
		c.AbortWithStatus(400)
		return
	}
}
''')
    assert conf(got, "GO-DES-001", "/checkout") == "REVIEW"
    assert NOTE in got[("GO-DES-001", "/checkout")].description


def test_des_a_captcha_verify_endpoint_in_the_handler_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', extra='''
func checkout(c *gin.Context) {
	resp, err := http.PostForm("https://www.google.com/recaptcha/api/siteverify", nil)
	if err != nil || resp.StatusCode != 200 {
		c.AbortWithStatus(400)
		return
	}
}
''')
    assert conf(got, "GO-DES-001", "/checkout") == "REVIEW"
    assert NOTE in got[("GO-DES-001", "/checkout")].description


def test_des_a_captcha_verify_one_callee_down_is_review(tmp_path):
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
    assert conf(got, "GO-DES-001", "/checkout") == "REVIEW"
    assert NOTE in got[("GO-DES-001", "/checkout")].description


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
    no_form_finding(got, "/web/password/reset")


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


def test_csrf_a_chain_whose_only_unknown_middleware_is_a_rate_limiter_has_no_credential(tmp_path):
    def limiter_unknown(facts):
        facts.middleware_uses = [replace(u, middleware=replace(u.middleware, behaviour="unknown", reason="early return"))
                                 for u in facts.middleware_uses]
    got = run(tmp_path, '''
        lim := r.Group("/lim")
        lim.Use(httprate.LimitByIP(5, time.Minute))
        lim.POST("/login", login)
    ''', imports=HTTPRATE_IMPORT, edit=limiter_unknown)
    absent(got, "GO-CSRF-001", "/lim/login")


# =====================================================================================================================
# Fix round 1: a route is left out only on proof (findings I1-I10, M1, M2)
# =====================================================================================================================
SYNC_IMPORT = '\t"sync"\n'
DCHEST_IMPORT = '\t"github.com/dchest/captcha"\n'
EZZ_IMPORT = '\t"github.com/ezzarghili/recaptcha-go"\n'
CHI_IMPORT = '\t"github.com/go-chi/jwtauth/v5"\n'
ECHOJWT_IMPORT = '\techojwt "github.com/labstack/echo-jwt/v4"\n'
WEB_FORM = '''
    web := r.Group("/web")
    web.Use(sessionAuth())
    web.POST("/profile", saveForm)
'''


def _gorm_limit(src_marker, pkg, recv):
    """An edit that adds a type-resolved call fact for the first line that holds ``src_marker``."""
    from languages.go.facts import CallFact

    def edit(facts, root):
        lines = (root / "main.go").read_text(encoding="utf-8").split("\n")
        n = next(i for i, ln in enumerate(lines, 1) if src_marker in ln)
        fn = next(f for f in facts.functions.values() if f.start_line <= n <= f.end_line)
        facts.calls = list(facts.calls) + [CallFact(pkg=pkg, recv=recv, name=src_marker.split("(")[0].split(".")[-1], args=[],
                                                   assigned_to=[], error_ignored=False, in_go=False, deferred=False,
                                                   file="main.go", line=n, function=fn.id, closure_line=None, resolution="type")]
    return edit


# -- I1: a method with a limiter-like name is not a limit ------------------------------------------------------------------
def test_des_a_db_limit_call_in_a_file_that_imports_rate_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/register", reg)', imports=RATE_IMPORT, extra='''
func reg(c *gin.Context) {
	db.Where("a").Limit(1).Find(nil)
}
''')
    assert conf(got, "GO-DES-001", "/register") == "REVIEW"


def test_des_a_resolved_non_limiter_limit_call_is_not_a_limit(tmp_path):
    src = '''
func reg(c *gin.Context) {
	db.Where("a").Limit(1).Find(nil)
}
'''
    model = _build(tmp_path, 'r.POST("/register", reg)', imports=RATE_IMPORT, extra=src)
    _gorm_limit("Limit(1)", "gorm.io/gorm", "DB")(model.facts, tmp_path)
    got = {(f.check_id, f.route.path): f for f in rules_flows.check(model, _triples(model), "gin", [], True)}
    assert "limiter-like" not in got[("GO-DES-001", "/register")].description


def test_des_a_waitgroup_wait_is_not_a_limit(tmp_path):
    got = run(tmp_path, 'r.POST("/register", reg)', imports=RATE_IMPORT + SYNC_IMPORT, extra='''
func reg(c *gin.Context) {
	var wg sync.WaitGroup
	wg.Wait()
}
''')
    assert "limiter-like" not in got[("GO-DES-001", "/register")].description


def test_des_a_check_call_that_only_feeds_a_value_is_review(tmp_path):
    got = run(tmp_path, '''
        g := r.Group("/g")
        g.Use(tag())
        g.POST("/login", login)
    ''', imports=RATE_IMPORT, extra='''
func tag() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Set("x", checker.Check(c))
		c.Next()
	}
}
''')
    assert conf(got, "GO-DES-001", "/g/login") == "REVIEW"


def test_des_a_package_limiter_whose_denial_is_checked_in_the_handler_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/login", loginLim)', imports=RATE_IMPORT, extra='''
var lim = rate.NewLimiter(1, 5)

func loginLim(c *gin.Context) {
	if !lim.Allow() {
		c.AbortWithStatus(429)
		return
	}
}
''')
    assert conf(got, "GO-DES-001", "/login") == "REVIEW"
    assert NOTE in got[("GO-DES-001", "/login")].description


def test_des_a_limiter_wait_with_a_checked_error_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/login", loginLim)', imports=RATE_IMPORT, extra='''
var lim = rate.NewLimiter(1, 5)

func loginLim(c *gin.Context) {
	if err := lim.Wait(c); err != nil {
		c.AbortWithStatus(429)
		return
	}
}
''')
    assert conf(got, "GO-DES-001", "/login") == "REVIEW"
    assert NOTE in got[("GO-DES-001", "/login")].description


def test_des_a_limiter_from_a_function_that_returns_one_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/login", loginLim)', imports=RATE_IMPORT, extra='''
func limiterFor(c *gin.Context) *rate.Limiter { return nil }

func loginLim(c *gin.Context) {
	l := limiterFor(c)
	if !l.Allow() {
		c.AbortWithStatus(429)
		return
	}
}
''')
    assert conf(got, "GO-DES-001", "/login") == "REVIEW"
    assert NOTE in got[("GO-DES-001", "/login")].description


def test_des_a_limiter_parameter_whose_denial_is_checked_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/login", loginLim)', imports=RATE_IMPORT, extra='''
func loginLim(c *gin.Context) {
	guard(rate.NewLimiter(1, 5), c)
}

func guard(l *rate.Limiter, c *gin.Context) {
	if !l.Allow() {
		c.AbortWithStatus(429)
		return
	}
}
''')
    assert conf(got, "GO-DES-001", "/login") == "REVIEW"


# -- I2: a limiter match never removes a credential --------------------------------------------------------------------------
def test_csrf_a_cookie_checking_middleware_with_a_check_call_is_still_a_cookie_credential(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(storeAuth())
        web.POST("/profile", saveForm)
    ''', imports=RATE_IMPORT, extra='''
func storeAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		sid, _ := c.Cookie("sid")
		if !store.Check(sid) {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}
''')
    assert conf(got, "GO-CSRF-001", "/web/profile") is None


def test_csrf_a_real_limiter_that_also_reads_a_cookie_stays_a_cookie_credential(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(limitedAuth())
        web.POST("/profile", saveForm)
    ''', imports=RATE_IMPORT, extra='''
var lim = rate.NewLimiter(1, 5)

func limitedAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !lim.Allow() {
			c.AbortWithStatus(429)
			return
		}
		if _, err := c.Cookie("sid"); err != nil {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}
''')
    assert "GO-CSRF-001" in {k[0] for k in got if k[1] == "/web/profile"}


# -- I3: a limiter whose answer is ignored ---------------------------------------------------------------------------------
@pytest.mark.parametrize("stmt", ["lim.Allow()", "_ = lim.Allow()", "go lim.Allow()", "defer lim.Allow()"])
def test_des_a_limiter_call_whose_result_is_ignored_is_review(tmp_path, stmt):
    got = run(tmp_path, '''
        g := r.Group("/g")
        g.Use(soft())
        g.POST("/login", login)
    ''', imports=RATE_IMPORT, extra=f'''
var lim = rate.NewLimiter(1, 5)

func soft() gin.HandlerFunc {{
	return func(c *gin.Context) {{
		{stmt}
		c.Next()
	}}
}}
''')
    assert conf(got, "GO-DES-001", "/g/login") == "REVIEW"


def test_des_a_limiter_called_in_the_handler_with_an_ignored_result_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/login", loginLim)', imports=RATE_IMPORT, extra='''
var lim = rate.NewLimiter(1, 5)

func loginLim(c *gin.Context) {
	lim.Allow()
}
''')
    assert conf(got, "GO-DES-001", "/login") == "REVIEW"


def test_des_a_limiter_result_that_is_assigned_and_never_used_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/login", loginLim)', imports=RATE_IMPORT, extra='''
var lim = rate.NewLimiter(1, 5)

func loginLim(c *gin.Context) {
	ok := lim.Allow()
	c.JSON(200, ok)
}
''')
    assert conf(got, "GO-DES-001", "/login") == "REVIEW"


def test_des_a_denial_that_only_logs_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/login", loginLim)', imports=RATE_IMPORT, extra='''
var lim = rate.NewLimiter(1, 5)

func loginLim(c *gin.Context) {
	if !lim.Allow() {
		log.Println("slow down")
	}
}
''')
    assert conf(got, "GO-DES-001", "/login") == "REVIEW"


# -- I4: CAPTCHA verify symbols ----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("imp,call", [(CAPTCHA_IMPORT, 'recaptcha.Init("key")'), (DCHEST_IMPORT, "id := captcha.New()")])
def test_des_a_captcha_call_that_verifies_nothing_is_a_definite_finding(tmp_path, imp, call):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', imports=imp, extra=f'''
func checkout(c *gin.Context) {{
	{call}
	c.JSON(200, nil)
}}
''')
    assert conf(got, "GO-DES-001", "/checkout") is None


@pytest.mark.parametrize("stmt", ['recaptcha.Confirm("ip", "t")', '_, _ = recaptcha.Confirm("ip", "t")',
                                  'go recaptcha.Confirm("ip", "t")', 'defer recaptcha.Confirm("ip", "t")'])
def test_des_a_captcha_verify_whose_result_is_ignored_is_review(tmp_path, stmt):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', imports=CAPTCHA_IMPORT, extra=f'''
func checkout(c *gin.Context) {{
	{stmt}
	c.JSON(200, nil)
}}
''')
    assert conf(got, "GO-DES-001", "/checkout") == "REVIEW"


def test_des_a_captcha_verify_with_an_unchecked_result_variable_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', imports=CAPTCHA_IMPORT, extra='''
func checkout(c *gin.Context) {
	ok, err := recaptcha.Confirm("ip", "t")
	c.JSON(200, nil)
}
''')
    assert conf(got, "GO-DES-001", "/checkout") == "REVIEW"


def test_des_a_captcha_package_symbol_not_known_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', imports=CAPTCHA_IMPORT, extra='''
func checkout(c *gin.Context) {
	if !recaptcha.Mystery("ip", "t") {
		c.AbortWithStatus(400)
	}
}
''')
    assert conf(got, "GO-DES-001", "/checkout") == "REVIEW"


def test_des_a_dchest_verify_string_with_a_checked_result_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', imports=DCHEST_IMPORT, extra='''
func checkout(c *gin.Context) {
	if !captcha.VerifyString("id", "digits") {
		c.AbortWithStatus(400)
		return
	}
}
''')
    assert conf(got, "GO-DES-001", "/checkout") == "REVIEW"
    assert NOTE in got[("GO-DES-001", "/checkout")].description


def test_des_a_verify_method_on_a_value_built_from_the_captcha_package_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', imports=EZZ_IMPORT, extra='''
func checkout(c *gin.Context) {
	cp, _ := recaptcha.NewReCAPTCHA("secret", recaptcha.V3, 10)
	ok, err := cp.Verify("t")
	if err != nil || !ok {
		c.AbortWithStatus(400)
		return
	}
}
''')
    assert conf(got, "GO-DES-001", "/checkout") == "REVIEW"
    assert NOTE in got[("GO-DES-001", "/checkout")].description


# -- I5: a verify URL counts only as the argument of an outbound call --------------------------------------------------------
def test_des_a_verify_url_in_a_comment_is_a_definite_finding(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', extra='''
func checkout(c *gin.Context) {
	// TODO verify with https://www.google.com/recaptcha/api/siteverify
	c.JSON(200, nil)
}
''')
    assert conf(got, "GO-DES-001", "/checkout") is None


def test_des_a_verify_url_in_a_log_call_is_a_definite_finding(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', extra='''
func checkout(c *gin.Context) {
	log.Println("https://www.google.com/recaptcha/api/siteverify")
	c.JSON(200, nil)
}
''')
    assert conf(got, "GO-DES-001", "/checkout") is None


def test_des_a_verify_url_held_in_a_constant_used_as_a_request_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', extra='''
const verifyURL = "https://www.google.com/recaptcha/api/siteverify"

func checkout(c *gin.Context) {
	resp, err := http.PostForm(verifyURL, nil)
	if err != nil || resp.StatusCode != 200 {
		c.AbortWithStatus(400)
		return
	}
}
''')
    assert conf(got, "GO-DES-001", "/checkout") == "REVIEW"
    assert NOTE in got[("GO-DES-001", "/checkout")].description


def test_des_a_verify_request_whose_result_is_ignored_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', extra='''
func checkout(c *gin.Context) {
	http.PostForm("https://www.google.com/recaptcha/api/siteverify", nil)
	c.JSON(200, nil)
}
''')
    assert conf(got, "GO-DES-001", "/checkout") == "REVIEW"


def test_des_a_verify_url_stored_where_the_scanner_cannot_follow_it_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', extra='''
func checkout(c *gin.Context) {
	cfg := Config{URL: "https://www.google.com/recaptcha/api/siteverify"}
	c.JSON(200, cfg)
}
''')
    assert conf(got, "GO-DES-001", "/checkout") == "REVIEW"


# -- I6: a same-named project function --------------------------------------------------------------------------------------
CAP_TYPE = '''
type Cap struct{}

func (k *Cap) Verify(t string) bool {
	ok, _ := recaptcha.Confirm("ip", t)
	return ok
}
'''


def test_des_a_same_named_method_on_another_receiver_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', imports=CAPTCHA_IMPORT, extra=CAP_TYPE + '''
func checkout(c *gin.Context) {
	if !hasher.Verify("a", "b") {
		c.AbortWithStatus(400)
	}
}
''')
    assert conf(got, "GO-DES-001", "/checkout") == "REVIEW"


def test_des_a_method_called_on_a_value_of_the_type_that_verifies_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', imports=CAPTCHA_IMPORT, extra=CAP_TYPE + '''
func checkout(c *gin.Context) {
	var cp Cap
	if !cp.Verify("t") {
		c.AbortWithStatus(400)
	}
}
''')
    assert conf(got, "GO-DES-001", "/checkout") == "REVIEW"
    assert NOTE in got[("GO-DES-001", "/checkout")].description


def test_des_a_method_called_on_a_value_of_another_known_type_is_review_the_name_is_all_the_scanner_ties(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', imports=CAPTCHA_IMPORT, extra=CAP_TYPE + '''
type Hasher struct{}

func checkout(c *gin.Context) {
	var h Hasher
	if !h.Verify("t") {
		c.AbortWithStatus(400)
	}
}
''')
    assert conf(got, "GO-DES-001", "/checkout") == "REVIEW"


def test_des_a_verified_callee_whose_result_is_dropped_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', imports=CAPTCHA_IMPORT, extra='''
func checkout(c *gin.Context) {
	human(c)
}

func human(c *gin.Context) bool {
	ok, _ := recaptcha.Confirm("ip", "token")
	return ok
}
''')
    assert conf(got, "GO-DES-001", "/checkout") == "REVIEW"


# -- I7, I8: form reads ------------------------------------------------------------------------------------------------------
PLAIN = '''
type plainForm struct {
	Name string
}

func savePlain(c *gin.Context) {
	var f plainForm
	if err := c.ShouldBind(&f); err != nil {
		c.AbortWithStatus(400)
		return
	}
}

func saveJSONTags(c *gin.Context) {
	var p profileJSON
	if err := c.ShouldBind(&p); err != nil {
		c.AbortWithStatus(400)
		return
	}
}

func saveExplicitJSON(c *gin.Context) {
	var p plainForm
	if err := c.ShouldBindWith(&p, binding.JSON); err != nil {
		c.AbortWithStatus(400)
		return
	}
}

func saveMultipart(c *gin.Context) {
	mr, _ := c.Request.MultipartReader()
	_, _ = mr.NextPart()
}
'''


@pytest.mark.parametrize("handler", ["savePlain", "saveJSONTags", "saveMultipart"])
def test_csrf_a_form_read_without_form_tags_still_counts(tmp_path, handler):
    got = run(tmp_path, f'''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/p", {handler})
    ''', extra=PLAIN)
    assert conf(got, "GO-CSRF-001", "/web/p") is None


def test_csrf_an_explicit_json_binding_is_not_a_form_read(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/p", saveExplicitJSON)
    ''', extra=PLAIN)
    no_form_finding(got, "/web/p")


@pytest.mark.parametrize("framework", ["echo", "fiber"])
def test_csrf_a_bind_without_form_tags_on_echo_and_fiber_is_review(tmp_path, framework):
    def fw(facts):
        facts.routes = [replace(r, framework=framework) for r in facts.routes]
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/p", savePlain)
    ''', extra=PLAIN, edit=fw)
    assert conf(got, "GO-CSRF-001", "/web/p") == "REVIEW"


# -- I9: header only needs proof ---------------------------------------------------------------------------------------------
def _jwt_route(tmp_path, use, imports, extra="", edit=None):
    return run(tmp_path, f'''
        web := r.Group("/web")
        web.Use({use})
        web.POST("/p", saveForm)
    ''', imports=imports, extra=extra, edit=edit)


def test_csrf_chi_verifier_reads_a_cookie_by_default(tmp_path):
    got = _jwt_route(tmp_path, "jwtauth.Verifier(ja), jwtauth.Authenticator(ja)", CHI_IMPORT)
    assert conf(got, "GO-CSRF-001", "/web/p") is None


def test_csrf_chi_verify_with_the_header_extractor_only_is_not_reported(tmp_path):
    got = _jwt_route(tmp_path, "jwtauth.Verify(ja, jwtauth.TokenFromHeader), jwtauth.Authenticator(ja)", CHI_IMPORT)
    absent(got, "GO-CSRF-001", "/web/p")


def test_csrf_chi_verify_with_a_cookie_extractor_is_a_cookie(tmp_path):
    got = _jwt_route(tmp_path, "jwtauth.Verify(ja, jwtauth.TokenFromHeader, jwtauth.TokenFromCookie), jwtauth.Authenticator(ja)",
                     CHI_IMPORT)
    assert conf(got, "GO-CSRF-001", "/web/p") is None


def test_csrf_chi_verify_with_a_custom_extractor_is_review(tmp_path):
    got = _jwt_route(tmp_path, "jwtauth.Verify(ja, fromWhere), jwtauth.Authenticator(ja)", CHI_IMPORT)
    assert conf(got, "GO-CSRF-001", "/web/p") == "REVIEW"


def test_csrf_chi_authenticator_with_no_verifier_on_the_chain_is_review(tmp_path):
    got = _jwt_route(tmp_path, "jwtauth.Authenticator(ja)", CHI_IMPORT)
    assert conf(got, "GO-CSRF-001", "/web/p") == "REVIEW"


def test_csrf_echo_jwt_with_a_header_only_token_lookup_is_not_reported(tmp_path):
    got = _jwt_route(tmp_path, 'echojwt.WithConfig(echojwt.Config{TokenLookup: "header:Authorization:Bearer "})', ECHOJWT_IMPORT)
    absent(got, "GO-CSRF-001", "/web/p")


def test_csrf_echo_jwt_with_no_token_source_uses_the_header_default(tmp_path):
    got = _jwt_route(tmp_path, "echojwt.WithConfig(echojwt.Config{SigningKey: key})", ECHOJWT_IMPORT)
    absent(got, "GO-CSRF-001", "/web/p")


def test_csrf_echo_jwt_default_constructor_is_review_its_default_is_not_documented(tmp_path):
    got = _jwt_route(tmp_path, "echojwt.JWT(key)", ECHOJWT_IMPORT)
    assert conf(got, "GO-CSRF-001", "/web/p") == "REVIEW"


@pytest.mark.parametrize("lookup", ["cookie:jwt", "header:Authorization,cookie:jwt", "cookie:jwt,header:Authorization"])
def test_csrf_echo_jwt_with_a_cookie_token_lookup_is_a_cookie(tmp_path, lookup):
    got = _jwt_route(tmp_path, f'echojwt.WithConfig(echojwt.Config{{TokenLookup: "{lookup}"}})', ECHOJWT_IMPORT)
    assert conf(got, "GO-CSRF-001", "/web/p") is None


@pytest.mark.parametrize("use", ["echojwt.WithConfig(cfg)", "echojwt.WithConfig(makeConfig())",
                                 "echojwt.WithConfig(echojwt.Config{TokenLookup: lookup})",
                                 'echojwt.WithConfig(echojwt.Config{TokenLookup: "query:token"})',
                                 'echojwt.WithConfig(echojwt.Config{TokenLookupFuncs: fns})'])
def test_csrf_echo_jwt_with_a_config_the_scanner_cannot_read_is_review(tmp_path, use):
    got = _jwt_route(tmp_path, use, ECHOJWT_IMPORT)
    assert conf(got, "GO-CSRF-001", "/web/p") == "REVIEW"


def test_csrf_gin_basic_auth_is_review(tmp_path):
    def catalog(facts):
        facts.middleware_uses = [
            replace(u, middleware=replace(u.middleware, name="BasicAuth", function=None, behaviour=None,
                                          import_path="github.com/gin-gonic/gin", symbol="BasicAuth"))
            if u.middleware.name == "sessionAuth" else u for u in facts.middleware_uses]
    got = run(tmp_path, WEB_FORM, edit=catalog)
    assert conf(got, "GO-CSRF-001", "/web/profile") == "REVIEW"


def test_csrf_a_catalog_row_with_no_known_default_is_review(tmp_path):
    def catalog(facts):
        facts.middleware_uses = [
            replace(u, middleware=replace(u.middleware, name="Mystery", function=None, behaviour="denies",
                                          import_path="github.com/labstack/echo/v4/middleware", symbol="Mystery"))
            if u.middleware.name == "sessionAuth" else u for u in facts.middleware_uses]
    got = run(tmp_path, WEB_FORM, edit=catalog)
    assert conf(got, "GO-CSRF-001", "/web/profile") == "REVIEW"


def test_csrf_gin_jwt_with_a_cookie_token_lookup_is_a_cookie(tmp_path):
    def gj(facts):
        facts.middleware_uses = [
            replace(u, middleware=replace(u.middleware, name="MiddlewareFunc", function=None, behaviour="denies",
                                          import_path="github.com/appleboy/gin-jwt/v2", symbol="MiddlewareFunc"))
            if u.middleware.name == "sessionAuth" else u for u in facts.middleware_uses]
    got = run(tmp_path, WEB_FORM, edit=gj,
              extra='\nvar mw = &jwt.GinJWTMiddleware{TokenLookup: "header: Authorization, cookie: jwt"}\n')
    assert conf(got, "GO-CSRF-001", "/web/profile") is None


def test_csrf_gin_jwt_with_no_token_lookup_is_the_header_default(tmp_path):
    def gj(facts):
        facts.middleware_uses = [
            replace(u, middleware=replace(u.middleware, name="MiddlewareFunc", function=None, behaviour="denies",
                                          import_path="github.com/appleboy/gin-jwt/v2", symbol="MiddlewareFunc"))
            if u.middleware.name == "sessionAuth" else u for u in facts.middleware_uses]
    got = run(tmp_path, WEB_FORM, edit=gj, extra='\nvar mw = &jwt.GinJWTMiddleware{Realm: "x"}\n')
    absent(got, "GO-CSRF-001", "/web/profile")


def test_csrf_gin_jwt_whose_config_is_not_in_the_file_is_review(tmp_path):
    def gj(facts):
        facts.middleware_uses = [
            replace(u, middleware=replace(u.middleware, name="MiddlewareFunc", function=None, behaviour="denies",
                                          import_path="github.com/appleboy/gin-jwt/v2", symbol="MiddlewareFunc"))
            if u.middleware.name == "sessionAuth" else u for u in facts.middleware_uses]
    got = run(tmp_path, WEB_FORM, edit=gj)
    assert conf(got, "GO-CSRF-001", "/web/profile") == "REVIEW"


def test_csrf_a_middleware_that_hands_the_request_to_an_unread_call_after_a_header_check_is_review(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(headerThenLib())
        web.POST("/p", saveForm)
    ''', extra='''
func headerThenLib() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetHeader("Authorization") == "" {
			c.AbortWithStatus(401)
			return
		}
		extlib.Refresh(c.Request)
		c.Next()
	}
}
''')
    assert conf(got, "GO-CSRF-001", "/web/p") == "REVIEW"


def test_csrf_a_middleware_that_reads_only_a_header_and_calls_nothing_unread_is_not_reported(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(tokenAuth())
        web.POST("/p", saveForm)
    ''')
    absent(got, "GO-CSRF-001", "/web/p")


def test_csrf_a_middleware_that_passes_the_request_to_a_project_function_that_reads_a_cookie_is_a_cookie(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(headerThenOwn())
        web.POST("/p", saveForm)
    ''', extra='''
func headerThenOwn() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetHeader("Authorization") == "" {
			c.AbortWithStatus(401)
			return
		}
		fromCookie(c.Request)
		c.Next()
	}
}

func fromCookie(r *http.Request) error {
	_, err := r.Cookie("sid")
	return err
}
''')
    assert conf(got, "GO-CSRF-001", "/web/p") is None


# -- I10: flow words ----------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("path", ["/auth/otp", "/auth/verify"])
def test_des_a_path_with_a_strong_flow_word_under_auth_is_definite(tmp_path, path):
    got = run(tmp_path, f'r.POST("{path}", viewer)')
    assert conf(got, "GO-DES-001", path) is None


@pytest.mark.parametrize("path,url", [("/auth/:provider", "/auth/:provider"), ("/token/refresh", "/token/refresh"),
                                      ("/session/new", "/session/new"), ("/auth/start", "/auth/start"), ("/auth", "/auth")])
def test_des_a_path_with_only_a_weak_flow_word_is_review(tmp_path, path, url):
    got = run(tmp_path, f'r.POST("{path}", viewer)')
    assert conf(got, "GO-DES-001", url) == "REVIEW"


@pytest.mark.parametrize("path", ["/auth/logout", "/auth/profile", "/session/logout", "/token/signout", "/auth/me"])
def test_des_a_harmless_last_segment_under_a_weak_word_is_not_reported(tmp_path, path):
    got = run(tmp_path, f'r.POST("{path}", viewer)')
    absent(got, "GO-DES-001", path)


def test_des_a_harmless_last_segment_with_a_flow_handler_is_reported(tmp_path):
    got = run(tmp_path, 'r.POST("/auth/logout", login)')
    assert conf(got, "GO-DES-001", "/auth/logout") is None


def test_des_a_weak_word_in_the_handler_name_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/do", authHandler)', extra='func authHandler(c *gin.Context) {}\n')
    assert conf(got, "GO-DES-001", "/do") == "REVIEW"


def test_des_a_group_prefix_with_a_weak_word_and_a_harmless_route_is_not_reported(tmp_path):
    got = run(tmp_path, '''
        a := r.Group("/auth")
        a.POST("/logout", viewer)
        a.POST("/profile", viewer)
    ''')
    absent(got, "GO-DES-001", "/auth/logout")
    absent(got, "GO-DES-001", "/auth/profile")


@pytest.mark.parametrize("path", ["/payments", "/coupons", "/invites", "/invitations", "/resetpassword", "/forgotpassword",
                                  "/passwordreset", "/signups", "/registration"])
def test_des_plural_and_joined_flow_words_count(tmp_path, path):
    got = run(tmp_path, f'r.POST("{path}", viewer)')
    assert conf(got, "GO-DES-001", path) is None


# -- M2: a path the producer could not resolve --------------------------------------------------------------------------------
def test_des_an_unresolved_path_with_a_flow_word_is_review(tmp_path):
    got = run(tmp_path, 'r.POST(cfg.Base+"/login", viewer)')
    keys = [k for k in got if k[0] == "GO-DES-001"]
    assert len(keys) == 1 and got[keys[0]].confidence == "REVIEW"


def test_des_an_unresolved_path_with_no_flow_word_is_not_reported(tmp_path):
    got = run(tmp_path, 'r.POST(prefix+"/x", viewer)')
    assert not [k for k in got if k[0] == "GO-DES-001"]


# =====================================================================================================================
# Fix round 2: evidence that cannot be proven lowers a finding to REVIEW (D1, D2, D3, N1, N6, N7, N8)
# =====================================================================================================================
def _lib(import_path, symbol, name=None):
    """An edit that makes the session auth middleware the library middleware ``import_path#symbol``."""
    def edit(facts):
        facts.middleware_uses = [
            replace(u, middleware=replace(u.middleware, name=name or symbol, function=None, behaviour="denies",
                                          import_path=import_path, symbol=symbol))
            if u.middleware.name == "sessionAuth" else u for u in facts.middleware_uses]
    return edit


def _credential_rows():
    return load_tables().watch["flows"]["credentials"]


# -- D1: a documented default needs a recorded source and version ------------------------------------------------------------
def test_every_credential_row_with_a_header_default_records_its_source_and_version():
    rows = [r for r in _credential_rows() if r["default"] == "header"]
    assert rows
    for r in rows:
        assert r.get("source") and r.get("verified"), r
        assert all(v.startswith("v") for v in r["verified"]), r


GINJWT = '\nvar mw = &jwt.GinJWTMiddleware{Realm: "x"}\n'


@pytest.mark.parametrize("path,silent", [("github.com/appleboy/gin-jwt/v2", True), ("github.com/appleboy/gin-jwt/v3", False),
                                         ("github.com/appleboy/gin-jwt/v4", False), ("github.com/appleboy/gin-jwt", False)])
def test_csrf_gin_jwt_default_is_proven_for_the_checked_major_only(tmp_path, path, silent):
    got = run(tmp_path, WEB_FORM, edit=_lib(path, "MiddlewareFunc"), extra=GINJWT)
    if silent:
        absent(got, "GO-CSRF-001", "/web/profile")
    else:
        assert conf(got, "GO-CSRF-001", "/web/profile") == "REVIEW"


@pytest.mark.parametrize("imp,use,silent", [
    ('echojwt "github.com/labstack/echo-jwt/v4"', "echojwt.WithConfig(echojwt.Config{SigningKey: k})", True),
    ('echojwt "github.com/labstack/echo-jwt/v5"', "echojwt.WithConfig(echojwt.Config{SigningKey: k})", False),
    ('echojwt "github.com/labstack/echo-jwt"', "echojwt.WithConfig(echojwt.Config{SigningKey: k})", False),
    ('"github.com/labstack/echo/v4/middleware"', "middleware.KeyAuth(fn)", True),
    ('"github.com/labstack/echo/v4/middleware"', "middleware.KeyAuthWithConfig(middleware.KeyAuthConfig{Validator: fn})", True),
    ('"github.com/labstack/echo/v5/middleware"', "middleware.KeyAuth(fn)", False),
    ('"github.com/labstack/echo/v4/middleware"', "middleware.JWT(k)", False),
    ('"github.com/labstack/echo/v4/middleware"', "middleware.JWTWithConfig(middleware.JWTConfig{SigningKey: k})", False),
    ('jwtware "github.com/gofiber/contrib/jwt"', "jwtware.New(jwtware.Config{SigningKey: k})", True),
    ('jwtware "github.com/gofiber/contrib/jwt/v2"', "jwtware.New(jwtware.Config{SigningKey: k})", False),
    ('"github.com/gofiber/fiber/v2/middleware/keyauth"', "keyauth.New(keyauth.Config{Validator: fn})", True),
    ('"github.com/gofiber/fiber/v3/middleware/keyauth"', "keyauth.New(keyauth.Config{Validator: fn})", False),
])
def test_csrf_a_documented_header_default_is_proof_only_for_a_checked_major_of_a_row_with_a_source(tmp_path, imp, use, silent):
    got = _jwt_route(tmp_path, use, "\t" + imp + "\n")
    if silent:
        absent(got, "GO-CSRF-001", "/web/p")
    else:
        assert conf(got, "GO-CSRF-001", "/web/p") == "REVIEW"


def test_csrf_an_unverified_row_with_a_header_source_written_at_the_call_site_is_still_proven(tmp_path):
    got = _jwt_route(tmp_path, 'middleware.JWTWithConfig(middleware.JWTConfig{TokenLookup: "header:Authorization"})',
                     '\t"github.com/labstack/echo/v4/middleware"\n')
    absent(got, "GO-CSRF-001", "/web/p")


# -- D2: HTTP Basic is not a header-only proof ------------------------------------------------------------------------------
@pytest.mark.parametrize("path,symbol", [
    ("github.com/gin-gonic/gin", "BasicAuth"), ("github.com/gin-gonic/gin", "BasicAuthForRealm"),
    ("github.com/labstack/echo/v4/middleware", "BasicAuth"), ("github.com/labstack/echo/v4/middleware", "BasicAuthWithConfig"),
    ("github.com/go-chi/chi/v5/middleware", "BasicAuth"), ("github.com/gofiber/fiber/v2/middleware/basicauth", "New")])
def test_csrf_basic_auth_rows_are_review_with_that_reason(tmp_path, path, symbol):
    got = run(tmp_path, WEB_FORM, edit=_lib(path, symbol))
    assert conf(got, "GO-CSRF-001", "/web/profile") == "REVIEW"
    assert "Basic" in got[("GO-CSRF-001", "/web/profile")].description


def test_csrf_a_project_middleware_that_calls_basic_auth_is_review(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(basicGate())
        web.POST("/p", saveForm)
    ''', extra='''
func basicGate() gin.HandlerFunc {
	return func(c *gin.Context) {
		u, p, ok := c.Request.BasicAuth()
		if !ok || !check(u, p) {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}
''')
    assert conf(got, "GO-CSRF-001", "/web/p") == "REVIEW"
    assert "Basic" in got[("GO-CSRF-001", "/web/p")].description


# -- D3: only a limiter middleware of the table on the chain suppresses; other evidence is REVIEW -----------------------------
def test_des_a_checked_x_time_rate_call_is_review_low(tmp_path):
    got = run(tmp_path, 'r.POST("/login", loginLim)', imports=RATE_IMPORT, extra='''
var lim = rate.NewLimiter(1, 5)

func loginLim(c *gin.Context) {
	if !lim.Allow() {
		c.AbortWithStatus(429)
		return
	}
}
''')
    assert conf(got, "GO-DES-001", "/login") == "REVIEW"
    assert NOTE in got[("GO-DES-001", "/login")].description


@pytest.mark.parametrize("path,symbol", [
    ("github.com/didip/tollbooth/v7", "LimitHandler"), ("github.com/go-chi/httprate", "LimitByIP"),
    ("github.com/gofiber/fiber/v2/middleware/limiter", "New"), ("github.com/labstack/echo/v4/middleware", "RateLimiter"),
    ("github.com/labstack/echo/v4/middleware", "RateLimiterWithConfig"),
    ("github.com/ulule/limiter/v3/drivers/middleware/gin", "NewMiddleware"),
    ("github.com/throttled/throttled/v2", "RateLimit"), ("github.com/sethvargo/go-limiter/httplimit", "NewMiddleware")])
def test_des_a_table_limiter_middleware_on_the_chain_is_silent(tmp_path, path, symbol):
    args = {"New": "lim.Config{Max: 5}", "RateLimiterWithConfig": "lim.RateLimiterConfig{}"}.get(symbol, "5, time.Minute")
    got = run(tmp_path, f'''
        g := r.Group("/g")
        g.Use(lim.{symbol}({args}))
        g.POST("/login", login)
    ''', imports=f'\tlim "{path}"\n\t"time"\n')
    absent(got, "GO-DES-001", "/g/login")


def test_des_a_store_lookup_next_to_a_limiter_import_is_review_not_a_proven_limit(tmp_path):
    got = run(tmp_path, 'r.POST("/login", loginLookup)', imports=RATE_IMPORT, extra='''
var store = newStore()

func loginLookup(c *gin.Context) {
	u, err := store.Get(c, c.PostForm("email"))
	if err != nil {
		c.AbortWithStatus(401)
		return
	}
	_ = u
}
''')
    assert conf(got, "GO-DES-001", "/login") == "REVIEW"


@pytest.mark.parametrize("cond", ["cfg.RateLimit && !lim.Allow()", "!lim.Allow() || skip"])
def test_des_a_limiter_in_a_compound_condition_is_review(tmp_path, cond):
    got = run(tmp_path, 'r.POST("/login", loginLim)', imports=RATE_IMPORT, extra=f'''
var lim = rate.NewLimiter(1, 5)

func loginLim(c *gin.Context) {{
	if {cond} {{
		c.AbortWithStatus(429)
		return
	}}
}}
''')
    assert conf(got, "GO-DES-001", "/login") == "REVIEW"


def test_des_a_gin_middleware_that_returns_without_abort_is_review(tmp_path):
    got = run(tmp_path, '''
        g := r.Group("/g")
        g.Use(softLimit())
        g.POST("/login", login)
    ''', imports=RATE_IMPORT, extra='''
var lim = rate.NewLimiter(1, 5)

func softLimit() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !lim.Allow() {
			c.JSON(429, nil)
			return
		}
		c.Next()
	}
}
''')
    assert conf(got, "GO-DES-001", "/g/login") == "REVIEW"


def test_des_a_captcha_whose_error_only_is_checked_is_review(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', imports=CAPTCHA_IMPORT, extra='''
func checkout(c *gin.Context) {
	_, err := recaptcha.Confirm("ip", "t")
	if err != nil {
		return
	}
}
''')
    assert conf(got, "GO-DES-001", "/checkout") == "REVIEW"


def test_des_a_captcha_init_and_a_gorm_limit_stay_definite(tmp_path):
    got = run(tmp_path, 'r.POST("/checkout", checkout)', imports=CAPTCHA_IMPORT + SYNC_IMPORT, extra='''
func checkout(c *gin.Context) {
	recaptcha.Init("key")
	var wg sync.WaitGroup
	wg.Wait()
}
''')
    assert conf(got, "GO-DES-001", "/checkout") is None


# -- N1: the config of this middleware, not of the first call of the same name --------------------------------------------------
FIBER_JWT = '\tjwtware "github.com/gofiber/contrib/jwt"\n\t"github.com/gofiber/fiber/v2/middleware/logger"\n'
FIBER_COOKIE = 'jwtware.New(jwtware.Config{TokenLookup: "cookie:jwt"})'
FIBER_HEADER = 'jwtware.New(jwtware.Config{TokenLookup: "header:Authorization"})'


@pytest.mark.parametrize("use,cookie", [
    (f"logger.New(), {FIBER_COOKIE}", True), (f"{FIBER_COOKIE}, logger.New()", True),
    (f"logger.New(logger.Config{{Format: \"x\"}}), {FIBER_COOKIE}", True),
    (f"logger.New(), {FIBER_HEADER}", False), (f"{FIBER_HEADER}, logger.New()", False)])
def test_csrf_the_config_read_is_the_one_of_this_middleware(tmp_path, use, cookie):
    got = _jwt_route(tmp_path, use, FIBER_JWT)
    if cookie:
        assert conf(got, "GO-CSRF-001", "/web/p") is None
    else:
        absent(got, "GO-CSRF-001", "/web/p")


@pytest.mark.parametrize("use", [f"{FIBER_HEADER}, {FIBER_COOKIE}", f"{FIBER_HEADER}, {FIBER_HEADER}"])
def test_csrf_two_jwt_instances_on_one_line_cannot_be_told_apart_and_are_review(tmp_path, use):
    got = _jwt_route(tmp_path, use, FIBER_JWT)
    assert conf(got, "GO-CSRF-001", "/web/p") == "REVIEW"


# -- N6: a path that is source text -----------------------------------------------------------------------------------------
@pytest.mark.parametrize("path", ["loginPath", "cfg.LoginPath"])
def test_des_a_path_that_is_a_variable_or_a_selector_is_review(tmp_path, path):
    got = run(tmp_path, f"r.POST({path}, viewer)")
    keys = [k for k in got if k[0] == "GO-DES-001"]
    assert len(keys) == 1 and got[keys[0]].confidence == "REVIEW"


def test_des_a_variable_path_with_a_flow_handler_is_review(tmp_path):
    got = run(tmp_path, "r.POST(somePath, login)")
    keys = [k for k in got if k[0] == "GO-DES-001"]
    assert len(keys) == 1 and got[keys[0]].confidence == "REVIEW"


# -- N7: a form read through a call the scanner has not read -----------------------------------------------------------------
UNREAD_FORM = '''
func saveDecoded(c *gin.Context) {
	var f struct{ Name string }
	%s
	c.JSON(200, f)
}
'''


@pytest.mark.parametrize("call", ["render.Decode(c.Request, &f)", "httpx.Parse(c.Request, &f)",
                                  "render.DecodeForm(c.Request.Body, &f)"])
def test_csrf_a_form_read_through_an_unread_library_call_is_review(tmp_path, call):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/p", saveDecoded)
    ''', extra=UNREAD_FORM % call)
    assert conf(got, "GO-CSRF-001", "/web/p") == "REVIEW"


@pytest.mark.parametrize("call", ['render.JSON(c.Writer, c.Request, f)', 'db.Query(c.Request.Context(), "q")',
                                  'log.Printf("%v", c.Request.URL)'])
def test_csrf_a_call_known_not_to_read_a_form_keeps_a_json_handler_silent(tmp_path, call):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/p", saveDecoded)
    ''', extra=UNREAD_FORM % call)
    no_form_finding(got, "/web/p")


# -- N8: a cookie by name only ----------------------------------------------------------------------------------------------
def test_csrf_a_store_lookup_of_a_header_token_is_not_a_cookie_read(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(storeToken())
        web.POST("/p", saveForm)
    ''', extra='''
func storeToken() gin.HandlerFunc {
	return func(c *gin.Context) {
		tok := c.GetHeader("Authorization")
		u, err := tokenStore.Get(tok)
		if err != nil || u == nil {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}
''')
    absent(got, "GO-CSRF-001", "/web/p")


def test_csrf_a_store_lookup_of_a_header_token_with_the_context_is_review_never_definite(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(storeToken())
        web.POST("/p", saveForm)
    ''', extra='''
func storeToken() gin.HandlerFunc {
	return func(c *gin.Context) {
		tok := c.GetHeader("Authorization")
		u, err := a.userStore.Get(c, tok)
		if err != nil || u == nil {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}
''')
    assert conf(got, "GO-CSRF-001", "/web/p") == "REVIEW"


def test_csrf_a_session_store_of_a_known_session_package_is_a_cookie(tmp_path):
    model = _build(tmp_path, '''
        web := r.Group("/web")
        web.Use(gorillaAuth())
        web.POST("/p", saveForm)
    ''', imports='\t"github.com/gorilla/sessions"\n', extra='''
var store = sessions.NewCookieStore([]byte("k"))

func gorillaAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		s, err := store.Get(c.Request, "sid")
		if err != nil || s == nil {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}
''')
    ref = next(u.middleware for u in model.facts.middleware_uses if u.middleware.name == "gorillaAuth")
    assert rules_flows._ref_kind(model, ref) == "cookie"


def test_csrf_a_store_lookup_with_no_session_package_is_not_a_cookie_by_name(tmp_path):
    model = _build(tmp_path, '''
        web := r.Group("/web")
        web.Use(userAuth())
        web.POST("/p", saveForm)
    ''', extra='''
func userAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		tok := c.GetHeader("Authorization")
		u, err := userStore.Get(tok)
		if err != nil || u == nil {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}
''')
    ref = next(u.middleware for u in model.facts.middleware_uses if u.middleware.name == "userAuth")
    assert rules_flows._ref_kind(model, ref) == "header"


# -- fix round 3 ------------------------------------------------------------------------------------------------------------
# I1: a call is the project's only when the qualifier says so
MIXED_AUTH = '''
type Repo struct{}

func (r Repo) Get(id string) string { return id }

func mixedAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		tok := c.GetHeader("Authorization")
		sess, _ := config.Store.Get(c.Request, "sid")
		tok = tok + sess.ID
		if tok == "" {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}
'''


@pytest.mark.parametrize("imports", ['\t"example.test/flows/config"\n', ""])
def test_csrf_a_store_read_beside_a_project_method_of_the_same_name_is_review(tmp_path, imports):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(mixedAuth())
        web.POST("/p", saveForm)
    ''', imports=imports, extra=MIXED_AUTH)
    assert conf(got, "GO-CSRF-001", "/web/p") == "REVIEW"


@pytest.mark.parametrize("pkg,call,own", [
    ("github.com/go-chi/render", "render.Decode(c.Request, &f)", "type dec struct{}\n\nfunc (d dec) Decode(x any) error { return nil }\n"),
    ("example.test/ext/httpx", "httpx.Parse(c.Request, &f)", "func Parse(s string) int { return len(s) }\n")])
def test_csrf_an_external_library_call_beside_a_project_function_of_the_same_name_is_review(tmp_path, pkg, call, own):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/p", saveDecoded)
    ''', imports=f'\t"{pkg}"\n', extra=UNREAD_FORM % call + "\n" + own)
    assert conf(got, "GO-CSRF-001", "/web/p") == "REVIEW"


def test_csrf_a_project_function_called_unqualified_stays_read_by_the_caller(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/p", saveDecoded)
    ''', extra=UNREAD_FORM % "decodeBody(c.Request, &f)" + '''
func decodeBody(r *http.Request, v any) error { return nil }
''')
    no_form_finding(got, "/web/p")


# I2: a CSRF middleware whose config can skip routes, or cannot be read
CSRF_COND = ['csrf.Middleware(withDefaults(csrf.Options{Secret: "x"}))', 'csrf.Middleware(csrf.Options{Secret: "x", Next: skipAPI})', 'csrf.Middleware(csrf.Options{Secret: "x", Skipper: skipAPI})',
             'csrf.Middleware(csrf.Options{Secret: "x", Skip: skipAPI})', "csrf.Middleware(cfg)", "csrf.Middleware(buildConfig())",
             "csrf.Middleware(app.Cfg.Csrf)"]


@pytest.mark.parametrize("use", CSRF_COND)
def test_csrf_a_csrf_middleware_that_can_skip_routes_or_has_an_unreadable_config_is_review(tmp_path, use):
    got = run(tmp_path, f'''
        safe := r.Group("/safe")
        safe.Use(sessionAuth(), {use})
        safe.POST("/profile", saveForm)
    ''', imports=CSRF_IMPORT)
    assert conf(got, "GO-CSRF-001", "/safe/profile") == "REVIEW"


@pytest.mark.parametrize("use", ['csrf.Middleware(csrf.Options{Secret: "x"})', "csrf.Middleware()",
                                 'csrf.Middleware(csrf.Options{Secret: "x", ErrorFunc: onErr})'])
def test_csrf_a_csrf_middleware_with_no_config_or_a_literal_without_skip_keys_stays_covered(tmp_path, use):
    got = run(tmp_path, f'''
        safe := r.Group("/safe")
        safe.Use(sessionAuth(), {use})
        safe.POST("/profile", saveForm)
    ''', imports=CSRF_IMPORT)
    absent(got, "GO-CSRF-001", "/safe/profile")


# I3: the same for a limiter
LIM_IMPORT = '\t"github.com/gofiber/fiber/v2/middleware/limiter"\n'


@pytest.mark.parametrize("use", ["limiter.New(limiter.Config{Max: 5, Next: skipAuth})", "limiter.New(limiter.Config{Max: 5, Skipper: skipAuth})",
                                 "limiter.New(cfg)", "limiter.New(limiterConfig())"])
def test_des_a_limiter_that_can_skip_routes_or_has_an_unreadable_config_is_review_and_low(tmp_path, use):
    got = run(tmp_path, f'''
        g := r.Group("/g")
        g.Use({use})
        g.POST("/login", login)
    ''', imports=LIM_IMPORT)
    assert conf(got, "GO-DES-001", "/g/login") == "REVIEW"
    assert got[("GO-DES-001", "/g/login")].severity == "low"


@pytest.mark.parametrize("use", ["limiter.New(limiter.Config{Max: 5})", "limiter.New()"])
def test_des_a_limiter_with_no_config_or_a_literal_without_skip_keys_stays_silent(tmp_path, use):
    got = run(tmp_path, f'''
        g := r.Group("/g")
        g.Use({use})
        g.POST("/login", login)
    ''', imports=LIM_IMPORT)
    absent(got, "GO-DES-001", "/g/login")


# I4: a context.Context does not carry the form
CTX_HANDLERS = '''
func saveCtx(c *gin.Context) {
	var p profileJSON
	_ = c.ShouldBindJSON(&p)
	ctx := c.Request.Context()
	_ = db.ExecContext(ctx, "q")
	c.JSON(200, p)
}

type Svc struct{ db *sql.DB }

func (s *Svc) Create(ctx context.Context, p profileJSON) error {
	_, err := s.db.ExecContext(ctx, "q", p.Name)
	return err
}

func saveViaSvc(c *gin.Context) {
	var p profileJSON
	_ = c.ShouldBindJSON(&p)
	_ = svc.Create(c.Request.Context(), p)
	c.JSON(200, p)
}

func saveTimeout(c *gin.Context) {
	var p profileJSON
	_ = c.ShouldBindJSON(&p)
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5)
	defer cancel()
	_ = db.ExecContext(ctx, "q")
	c.JSON(200, p)
}

func saveTyped(c *gin.Context) {
	var p profileJSON
	_ = c.ShouldBindJSON(&p)
	_ = work(c.Request.Context(), p)
	c.JSON(200, p)
}

func work(ctx context.Context, p profileJSON) error {
	return store.Save(ctx, p)
}
'''


@pytest.mark.parametrize("handler", ["saveCtx", "saveViaSvc", "saveTimeout", "saveTyped"])
def test_csrf_a_json_handler_that_passes_a_context_on_stays_silent_behind_a_cookie_session(tmp_path, handler):
    got = run(tmp_path, f'''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/p", {handler})
    ''', imports='\t"context"\n\t"database/sql"\n', extra=CTX_HANDLERS)
    no_form_finding(got, "/web/p")


@pytest.mark.parametrize("sig,call", [("ctx *gin.Context", "render.Decode(ctx, &f)"), ("ctx echo.Context", "render.Decode(ctx, &f)"),
                                      ("c *fiber.Ctx", "render.Decode(c.Context(), &f)")])
def test_csrf_a_framework_context_still_carries_the_form(tmp_path, sig, call):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/p", saveFw)
    ''', imports='\t"github.com/go-chi/render"\n', extra=f'''
func saveFw({sig}) error {{
	var f struct{{ Name string }}
	{call}
	return nil
}}
''')
    assert conf(got, "GO-CSRF-001", "/web/p") == "REVIEW"


# S1: severity of a REVIEW that only says "something may limit this"
def test_des_a_review_for_a_limiter_that_appears_to_be_used_is_low(tmp_path):
    got = run(tmp_path, 'r.POST("/login", realLimit(), login)', imports=RATE_IMPORT, extra=LIMITER)
    assert got[("GO-DES-001", "/login")].confidence == "REVIEW"
    assert got[("GO-DES-001", "/login")].severity == "low"


def test_des_a_review_for_only_a_weak_word_is_low(tmp_path):
    got = run(tmp_path, 'r.POST("/session/new", viewer)')
    assert conf(got, "GO-DES-001", "/session/new") == "REVIEW"
    assert got[("GO-DES-001", "/session/new")].severity == "low"


def test_des_other_review_reasons_keep_the_severity(tmp_path):
    got = run(tmp_path, 'r.POST(loginPath, login)')
    keys = [k for k in got if k[0] == "GO-DES-001"]
    assert got[keys[0]].severity == "medium"
    got = run(tmp_path, '''
        lim := r.Group("/lim")
        lim.Use(rateLimit())
        lim.POST("/login", login)
    ''')
    assert got[("GO-DES-001", "/lim/login")].severity == "medium"


# fix round 4: filters that hid an unsafe route become REVIEW
DEC_EXTRA = """
type dec struct{}

func (d dec) Decode(x any) error { return nil }

func (d dec) Get(id string) string { return id }
"""


@pytest.mark.parametrize("call", ["decoder.Decode(c.Request, &f)", "web.Decoder.Decode(c.Request, &f)"])
def test_csrf_a_method_of_a_value_beside_a_project_method_that_takes_no_request_is_review(tmp_path, call):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/p", saveDecoded)
    ''', extra=UNREAD_FORM % call + DEC_EXTRA)
    assert conf(got, "GO-CSRF-001", "/web/p") == "REVIEW"


def test_csrf_a_store_method_of_a_package_variable_in_a_header_middleware_is_review(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(hdrAuth())
        web.POST("/p", saveForm)
    ''', extra='''
func hdrAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		tok := c.GetHeader("Authorization")
		sess, _ := auth.Manager.Load(c.Request)
		_ = sess
		if tok == "" {
			c.AbortWithStatus(401)
			return
		}
		c.Next()
	}
}

type mgr struct{}

func (m mgr) Load(id string) string { return id }
''')
    assert conf(got, "GO-CSRF-001", "/web/p") == "REVIEW"


@pytest.mark.parametrize("call", ["config.Store.Get(c.Request, \"sid\")", "web.Decoder.Decode(c.Request, &f)"])
def test_csrf_a_project_package_with_a_dotless_module_path_is_not_the_standard_library(tmp_path, call):
    pkg = call.split(".")[0]
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/p", saveDecoded)
    ''', imports=f'\t"myapp/{pkg}"\n', extra=UNREAD_FORM % call, module="myapp")
    assert conf(got, "GO-CSRF-001", "/web/p") == "REVIEW"


@pytest.mark.parametrize("use", ["csrf.New(security.CSRF)", "csrf.New(csrfDefaults)", "csrf.New(app.CSRF())"])
def test_csrf_a_fiber_config_held_in_any_variable_is_review(tmp_path, use):
    got = run(tmp_path, f'''
        safe := r.Group("/safe")
        safe.Use(sessionAuth(), {use})
        safe.POST("/profile", saveForm)
    ''', imports='\t"github.com/gofiber/fiber/v2/middleware/csrf"\n')
    assert conf(got, "GO-CSRF-001", "/safe/profile") == "REVIEW"


def test_csrf_an_echo_with_config_argument_in_any_variable_is_review(tmp_path):
    got = run(tmp_path, '''
        safe := r.Group("/safe")
        safe.Use(sessionAuth(), middleware.CSRFWithConfig(csrfRules))
        safe.POST("/profile", saveForm)
    ''', imports='\t"github.com/labstack/echo/v4/middleware"\n')
    assert conf(got, "GO-CSRF-001", "/safe/profile") == "REVIEW"


@pytest.mark.parametrize("use,imp", [("limiter.New(authLimits)", LIM_IMPORT), ("limiter.New(limits.Login)", LIM_IMPORT),
                                     ("limiter.New(loginLimiter())", LIM_IMPORT),
                                     ("middleware.RateLimiterWithConfig(authLimits)", '\t"github.com/labstack/echo/v4/middleware"\n')])
def test_des_a_limiter_config_held_in_any_variable_is_review(tmp_path, use, imp):
    got = run(tmp_path, f'''
        g := r.Group("/g")
        g.Use({use})
        g.POST("/login", login)
    ''', imports=imp)
    assert conf(got, "GO-DES-001", "/g/login") == "REVIEW"


CTL_EXTRA = """
type Ctl struct{ dec *ext.Decoder }

func (c *Ctl) Save(w http.ResponseWriter, r *http.Request) {
	var f struct{ Name string }
	c.dec.Decode(r, &f)
}
"""


def test_csrf_a_controller_receiver_named_c_does_not_hide_its_calls(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth())
        web.POST("/p", gin.WrapF((&Ctl{}).Save))
    ''', extra=CTL_EXTRA)
    assert conf(got, "GO-CSRF-001", "/web/p") == "REVIEW"


def test_csrf_a_cookie_login_that_also_needs_a_bearer_header_stays_silent(tmp_path):
    got = run(tmp_path, '''
        web := r.Group("/web")
        web.Use(sessionAuth(), tokenAuth())
        web.POST("/both", viewer)
    ''')
    absent(got, "GO-CSRF-001", "/web/both")
