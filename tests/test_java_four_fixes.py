"""@PostAuthorize after the action, custom anonymous authorities, launch detection."""
import pytest

from javaengine_util import write_tree, fresh_model
from checks.javaengine import auth, routes_spring, rules_auth

J = "src/main/java/com/example/"
APP = ("package com.example; @SpringBootApplication "
       "@EnableMethodSecurity(securedEnabled = true, jsr250Enabled = true) class App {}")
POST_REASON = "@PostAuthorize runs after the action"


def _run(tmp_path, files):
    write_tree(tmp_path, files)
    m = fresh_model(tmp_path)
    routes = routes_spring.discover(m)
    rules_auth.check(m, routes)
    return {r.handler_name: r.meta["auth"] for r in routes}


def _states(got):
    return {k: v["state"] for k, v in got.items()}


def _ctl(body, cls=""):
    return f"package com.example; {cls} @RestController class C {{ {body} }}"


def _cfg(http):
    return ("package com.example; @Configuration class Sec { @Bean SecurityFilterChain c(HttpSecurity http) "
            f"throws Exception {{ {http} return http.build(); }} }}")


# -- @PostAuthorize ------------------------------------------------------------

POST_ONLY = '@PostAuthorize("hasRole(\'A\')")'


def test_post_authorize_alone_on_a_mutating_route(tmp_path):
    body = (POST_ONLY + ' @PostMapping("/a") public void post() {} '
            + POST_ONLY + ' @DeleteMapping("/a") public void delete() {} '
            + POST_ONLY + ' @RequestMapping("/b") public void any() {} '
            + POST_ONLY + ' @RequestMapping(value = "/c", method = {RequestMethod.GET, RequestMethod.PUT}) '
              'public void mixed() {} '
            + '@PostAuthorize("denyAll()") @PostMapping("/d") public void deny() {}')
    got = _run(tmp_path, {J + "App.java": APP, J + "C.java": _ctl(body)})
    for name in ("post", "delete", "any", "mixed", "deny"):
        assert got[name]["state"] == "unknown", name
        assert POST_REASON in got[name]["reason"], name


def test_post_authorize_on_a_get_keeps_its_verdict(tmp_path):
    body = (POST_ONLY + ' @GetMapping("/a") public String get() { return ""; } '
            + POST_ONLY + ' @RequestMapping(value = "/b", method = {RequestMethod.GET, RequestMethod.HEAD, '
              'RequestMethod.OPTIONS}) public void safe() {}')
    got = _run(tmp_path, {J + "App.java": APP, J + "C.java": _ctl(body)})
    assert _states(got) == {"get": "protected", "safe": "protected"}


def test_post_authorize_beside_a_check_that_runs_first(tmp_path):
    body = (POST_ONLY + " @PreAuthorize(\"hasRole('B')\") @PostMapping(\"/a\") public void pre() {} "
            + POST_ONLY + ' @Secured("ROLE_B") @PostMapping("/b") public void secured() {} '
            + POST_ONLY + ' @RolesAllowed("B") @PostMapping("/c") public void jsr() {} '
            + POST_ONLY + ' @PreAuthorize("permitAll()") @PostMapping("/d") public void open() {}')
    got = _run(tmp_path, {J + "App.java": APP, J + "C.java": _ctl(body)})
    for name in ("pre", "secured", "jsr"):
        assert got[name]["state"] == "protected", name
    assert got["open"]["state"] == "unknown" and POST_REASON in got["open"]["reason"]


def test_class_level_post_authorize(tmp_path):
    body = '@PostMapping("/a") public void post() {} @GetMapping("/a") public String get() { return ""; }'
    got = _run(tmp_path, {J + "App.java": APP, J + "C.java": _ctl(body, POST_ONLY)})
    assert _states(got) == {"post": "unknown", "get": "protected"}


def test_url_layer_still_protects_behind_post_authorize(tmp_path):
    body = POST_ONLY + ' @PostMapping("/a") public void post() {}'
    got = _run(tmp_path, {J + "App.java": APP, J + "C.java": _ctl(body), J + "Sec.java": _cfg(
        "http.authorizeHttpRequests(a -> a.anyRequest().authenticated());")})
    assert got["post"]["state"] == "protected"


def test_post_authorize_bean_check(tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "TRUST_AUTHZ_MAY_DENY", True)
    bean = ('package com.example; @Component("g") class G { public boolean ok() '
            '{ return SecurityContextHolder.getContext().getAuthentication().getAuthorities().stream()'
            '.anyMatch(a -> a.getAuthority().equals("ROLE_A")); } }')
    body = ('@PostAuthorize("@g.ok()") @PostMapping("/a") public void post() {} '
            '@PreAuthorize("@g.ok()") @PostMapping("/b") public void pre() {}')
    got = _run(tmp_path, {J + "App.java": APP, J + "C.java": _ctl(body), J + "G.java": bean})
    assert got["pre"]["state"] == "protected"
    assert got["post"]["state"] == "unknown" and POST_REASON in got["post"]["reason"]
