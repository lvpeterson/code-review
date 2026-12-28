import time

import pytest
from javaengine_util import write_tree, fresh_model
from checks.javaengine import guards
from checks.javaengine.ir import iter_types

def guard(root, body, *, head="class AuthFilter extends OncePerRequestFilter",
          sig="protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)", extra=""):
    write_tree(root, {"src/main/java/x/G.java": f"package x;\n{head} {{\n {sig} {{ {body} }}\n {extra} }}"})
    return guards.discover(fresh_model(root))[0]

@pytest.mark.parametrize("body,want", [
    ("chain.doFilter(req, res);", "never_denies"),
    ('if (req.getHeader("Authorization") == null) { log.warn("none"); } chain.doFilter(req, res);', "never_denies"),
    ('if (req.getHeader("Authorization") == null) { res.sendError(401); return; } chain.doFilter(req, res);', "may_deny"),
    ('if (req.getHeader("X") == null) return; chain.doFilter(req, res);', "may_deny"),
    ('if (bad) throw new IllegalStateException(); chain.doFilter(req, res);', "may_deny"),
    ("jwt.verify(req); chain.doFilter(req, res);", "unknown"),
    ("helper(); chain.doFilter(req, res);", "never_denies"),
    ("strict(); chain.doFilter(req, res);", "unknown"),
    ("loop(); chain.doFilter(req, res);", "unknown"),
])
def test_filter_paths(tmp_path, body, want):
    g = guard(tmp_path, body, extra="boolean bad; void helper() { int x = 1; } void strict() { if (x) throw new RuntimeException(); } void loop() { loop(); }")
    assert g.verdict == want, g.reason

def test_catch_that_continues_is_never_denies(tmp_path):
    g = guard(tmp_path, "try { jwt.verify(req); } catch (Exception e) { log.warn(e); } chain.doFilter(req, res);")
    assert g.verdict == "never_denies" and g.auth_related and not g.populates_context

def test_narrow_or_rethrowing_catch_is_not_proof(tmp_path):
    assert guard(tmp_path / "a", "try { jwt.verify(req); } catch (IOException e) { } chain.doFilter(req, res);").verdict == "unknown"
    assert guard(tmp_path / "b", "try { jwt.verify(req); } catch (Exception e) { throw e; } chain.doFilter(req, res);").verdict == "may_deny"

def test_context_population_is_recorded(tmp_path):
    g = guard(tmp_path, "SecurityContextHolder.getContext().setAuthentication(a); chain.doFilter(req, res);")
    assert g.populates_context

@pytest.mark.parametrize("head,sig,body,want", [
    ("class I implements HandlerInterceptor", "public boolean preHandle(HttpServletRequest a, HttpServletResponse b, Object h)", "return true;", "never_denies"),
    ("class I implements HandlerInterceptor", "public boolean preHandle(HttpServletRequest a, HttpServletResponse b, Object h)", "return user != null;", "may_deny"),
    ("class J implements ContainerRequestFilter", "public void filter(ContainerRequestContext c)", 'log.info("x");', "never_denies"),
    ("class J implements ContainerRequestFilter", "public void filter(ContainerRequestContext c)", "if (u == null) c.abortWith(r);", "may_deny"),
    ("class W implements WebFilter", "public Mono<Void> filter(ServerWebExchange e, WebFilterChain chain)", "return chain.filter(e).then();", "never_denies"),
    ("class W implements WebFilter", "public Mono<Void> filter(ServerWebExchange e, WebFilterChain chain)", "if (x) return Mono.error(y); return chain.filter(e);", "may_deny"),
    ("class A implements AuthorizationManager<Ctx>", "public AuthorizationDecision check(Supplier<Authentication> a, Ctx c)", "return new AuthorizationDecision(true);", "never_denies"),
    ("class A implements AuthorizationManager<Ctx>", "public AuthorizationDecision check(Supplier<Authentication> a, Ctx c)", "return new AuthorizationDecision(ok);", "unknown"),
    ("class A implements AuthorizationManager<Ctx>", "public AuthorizationDecision check(Supplier<Authentication> a, Ctx c)", "return new AuthorizationDecision(a.get().isAuthenticated());", "unknown"),
    ("class V implements AccessDecisionVoter<Object>", "public int vote(Authentication a, Object o, Collection<X> c)", "return ACCESS_GRANTED;", "never_denies"),
    ("class P implements PermissionEvaluator", "public boolean hasPermission(Authentication a, Object o, Object p)", "return false;", "may_deny"),
])
def test_other_kinds(tmp_path, head, sig, body, want):
    extra = {"return user != null;": "Object user;", "return new AuthorizationDecision(ok);": "boolean ok;",
             "if (u == null) c.abortWith(r);": "Object u, r;",
             "if (x) return Mono.error(y); return chain.filter(e);": "boolean x; Throwable y;"}.get(body, "")
    assert guard(tmp_path, body, head=head, sig=sig, extra=extra).verdict == want

def test_partial_method_is_unknown_and_abstract_base_is_found(tmp_path):
    assert guard(tmp_path / "a", "int q = ((( ;\n chain.doFilter(req, res);").verdict == "unknown"
    write_tree(tmp_path / "b", {"src/main/java/x/G.java":
        "package x; abstract class Base extends OncePerRequestFilter { protected void doFilterInternal(HttpServletRequest a, "
        "HttpServletResponse b, FilterChain chain) { chain.doFilter(a, b); } } class LoginFilter extends Base { }"})
    got = {g.name: g.verdict for g in guards.discover(fresh_model(tmp_path / "b"))}
    assert got["LoginFilter"] == "never_denies"


# -- shapes that must not be read as a denial, or as never denying ----------------------------

@pytest.mark.parametrize("body,want", [
    ("res.setStatus(401); chain.doFilter(req, res);", "unknown"),
    ("if (x) res.sendError(401); chain.doFilter(req, res);", "unknown"),
    ("try { gate.reject(res); } catch (Exception e) { } chain.doFilter(req, res);", "unknown"),
    ("chain.doFilter(req, res); if (x) throw new IllegalStateException();", "never_denies"),
    ("if (x) chain.doFilter(req, res);", "may_deny"),
    ("if (x) chain.doFilter(req, res); if (!x) chain.doFilter(req, res);", "unknown"),
    ("FilterChain c = chain; c.doFilter(req, res);", "unknown"),
    ("run(() -> chain.doFilter(req, res));", "unknown"),
    ("pass(req, res, chain);", "unknown"),
    ('req.getRequestDispatcher("/a").forward(req, res);', "unknown"),
    ("try { metrics.count(); chain.doFilter(req, res); } catch (Exception e) { log.warn(e); }", "unknown"),
    ("try { chain.doFilter(req, res); } catch (Exception e) { res.sendError(500); }", "never_denies"),
    ("try { jwt.verify(req); } catch (JwtException e) { res.sendError(401); return; } chain.doFilter(req, res);",
     "may_deny"),
    ("try { throw new AuthException(); } catch (BaseException e) { } chain.doFilter(req, res);", "unknown"),
    ("while (true) { }", "unknown"),
    ("boolean off = false; if (off) return; chain.doFilter(req, res);", "never_denies"),
])
def test_filter_shapes(tmp_path, body, want):
    g = guard(tmp_path, body, extra="boolean x; void pass(Object a, Object b, FilterChain c) { c.doFilter(a, b); }")
    assert g.verdict == want, g.reason


@pytest.mark.parametrize("head,sig,body,want", [
    ("class W implements WebFilter", "public Mono<Void> filter(ServerWebExchange e, WebFilterChain chain)",
     "e.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED); return e.getResponse().setComplete();", "may_deny"),
    ("class W implements WebFilter", "public Mono<Void> filter(ServerWebExchange e, WebFilterChain chain)",
     "chain.filter(e); return Mono.empty();", "unknown"),
    ("class W implements WebFilter", "public Mono<Void> filter(ServerWebExchange e, WebFilterChain chain)",
     "return svc.find(e).flatMap(u -> chain.filter(e));", "unknown"),
    ("class J implements ContainerRequestFilter", "public void filter(ContainerRequestContext c)",
     "gate.apply(c);", "unknown"),
    ("class I extends Base implements HandlerInterceptor",
     "public boolean preHandle(HttpServletRequest a, HttpServletResponse b, Object h)",
     "return permitAll;", "unknown"),
    ("class A implements AuthorizationManager<Ctx>",
     "public AuthorizationDecision check(Supplier<Authentication> a, Ctx c)",
     "Authentication u = a.get(); return new AuthorizationDecision(u != null && u.isAuthenticated());",
     "unknown"),
])
def test_other_shapes(tmp_path, head, sig, body, want):
    g = guard(tmp_path, body, head=head, sig=sig)
    assert g.verdict == want, g.reason


def test_permission_evaluator_takes_the_least_strict_overload(tmp_path):
    g = guard(tmp_path, "return false;", head="class P implements PermissionEvaluator",
              sig="public boolean hasPermission(Authentication a, Object o, Object p)",
              extra="public boolean hasPermission(Authentication a, Serializable i, String t, Object p) { return true; }")
    assert g.verdict == "never_denies", g.reason


def test_lambdas_for_later_tasks(tmp_path):
    write_tree(tmp_path, {"src/main/java/x/G.java":
        "package x; class C { void f() { boolean yes = true; a(() -> false); b(() -> yes); "
        "c((q, r, ch) -> { if (q == null) { r.sendError(401); return; } ch.doFilter(q, r); }); } }"})
    model = fresh_model(tmp_path)
    f = model.files[0]
    t = f.types[0]
    m = next(x for x in t.methods if x.name == "f")
    lams = [st["e"]["args"][0] for st in m.body if st["k"] == "expr"]
    got = [guards.check_lambda(model, f, t, m, lam, kind)[0]
           for lam, kind in zip(lams, ("boolean", "boolean", "servlet_filter"))]
    assert got == ["may_deny", "unknown", "may_deny"]


def test_broken_type_without_the_method_is_an_unknown_guard(tmp_path):
    write_tree(tmp_path, {"src/main/java/x/G.java":
        "package x; class I implements HandlerInterceptor { public boolean preHandle(((( }"})
    [g] = guards.discover(fresh_model(tmp_path))
    assert (g.verdict, g.kind, g.line) == ("unknown", "interceptor", 1)


# -- fix round 1: scope of locals and undeclared names ---------------------------------------

def files_guard(root, files, name="G"):
    write_tree(root, {f"src/main/java/x/{k}.java": f"package x;\n{v}" for k, v in files.items()})
    return next(g for g in guards.discover(fresh_model(root)) if g.name == name)

_F = ("class G extends OncePerRequestFilter",
      "protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)")
_I = ("class G implements HandlerInterceptor",
      "public boolean preHandle(HttpServletRequest req, HttpServletResponse res, Object h)")
_A = ("class G implements AuthorizationManager<Ctx>",
      "public AuthorizationDecision check(Supplier<Authentication> a, Ctx c)")
_PASS_ON = "chain.doFilter(req, res);"


@pytest.mark.parametrize("kind,field,body", [
    (_I, "boolean allowed = true;", "if (x) { boolean allowed = false; log.info(allowed); } return allowed;"),
    (_I, "boolean allowed = false;", "if (x) { boolean allowed = true; log.info(allowed); } return allowed;"),
    (_F, "private static final boolean STRICT = false;",
     "for (boolean STRICT : xs) { log.info(STRICT); } if (STRICT) return; " + _PASS_ON),
    (_F, "private static final boolean STRICT = false;",
     "if (x) { boolean STRICT = true; log.info(STRICT); } if (STRICT) { res.sendError(401); return; } " + _PASS_ON),
    (_F, "boolean off = true;",
     "if (x) { boolean off = false; log.info(off); } if (off) { res.sendError(401); return; } " + _PASS_ON),
    (_F, "private static final boolean STRICT = false;",
     "try { log.info(1); } catch (Exception STRICT) { } if (STRICT) return; " + _PASS_ON),
    (_I, "", "if (x) { boolean v = false; } if (x) { boolean v = true; return v; } return true;"),
])
def test_a_name_with_two_meanings_is_unknown(tmp_path, kind, field, body):
    g = guard(tmp_path, body, head=kind[0], sig=kind[1], extra=field)
    assert g.verdict == "unknown", g.reason


def test_a_field_assigned_in_one_branch_is_not_a_constant(tmp_path):
    g = guard(tmp_path, "if (x) off = false; if (off) return; " + _PASS_ON, extra="boolean x; boolean off = true;")
    assert g.verdict == "may_deny", g.reason


@pytest.mark.parametrize("head,body", [
    (_A[0], "return new AuthorizationDecision(ok);"),
    (_A[0] + ", LibConstants", "return new AuthorizationDecision(allowAll);"),
])
def test_an_undeclared_name_is_unknown(tmp_path, head, body):
    g = guard(tmp_path, body, head=head, sig=_A[1])
    assert g.verdict == "unknown", g.reason


# -- fix round 1: try/catch/finally ----------------------------------------------------------

@pytest.mark.parametrize("body,want", [
    # a catch that only may take the exception is still reached
    ("try { jwt.verify(req); } catch (JwtException e) { res.sendError(401); return; } "
     "catch (Exception e) { log.warn(e); } " + _PASS_ON, "may_deny"),
    ("try { if (x) throw err; } catch (RuntimeException e) { res.sendError(401); return; } "
     "catch (Exception e) { } " + _PASS_ON, "unknown"),
    ("try { if (x) throw new AuthException(); " + _PASS_ON + " } catch (LibException e) { " + _PASS_ON +
     " } catch (Exception e) { res.sendError(401); }", "unknown"),
    # neither type is known: the exception may also get past every catch
    ("try { if (x) throw new AuthException(); } catch (LibException e) { } " + _PASS_ON, "unknown"),
    # known JDK types: only the catch that really takes it counts
    ("try { if (x) throw new NumberFormatException(); " + _PASS_ON + " } catch (IllegalArgumentException e) "
     "{ " + _PASS_ON + " } catch (IllegalStateException e) { res.sendError(401); }", "unknown"),
    ("try { if (x) throw new FileNotFoundException(); } catch (IOException e) { res.sendError(401); return; } "
     + _PASS_ON, "may_deny"),
    ("try { if (x) throw new IOException(); } catch (RuntimeException e) { " + _PASS_ON + " return; } "
     + _PASS_ON, "may_deny"),
    # `break` and `continue` through a `finally`
    ("for (;;) { try { break; } finally { " + _PASS_ON + " return; } }", "unknown"),
    ("for (String s : xs) { try { continue; } finally { " + _PASS_ON + " return; } } " + _PASS_ON,
     "unknown"),
    ("for (;;) { try { res.sendError(401); return; } finally { break; } } " + _PASS_ON, "unknown"),
])
def test_try_shapes(tmp_path, body, want):
    g = guard(tmp_path, body, extra="boolean x;")
    assert g.verdict == want, g.reason


def test_an_in_repo_exception_hierarchy_is_followed(tmp_path):
    g = files_guard(tmp_path, {
        "G": f"{_F[0]} {{ boolean x; {_F[1]} {{ try {{ if (x) throw new Child(); }} catch (Base e) {{ res.sendError(401); "
             f"return; }} {_PASS_ON} }} }}",
        "Base": "class Base extends RuntimeException { }",
        "Child": "class Child extends Base { }"})
    assert g.verdict == "may_deny", g.reason


# -- fix round 1: overrides that can make a guard always pass --------------------------------

_DENIES = 'if (req.getHeader("A") == null) { res.sendError(401); return; } ' + _PASS_ON


@pytest.mark.parametrize("skip,body,want", [
    ("return true;", "res.sendError(401);", "unknown"),
    ('return !r.getRequestURI().startsWith("/admin");', _DENIES, "unknown"),
    ("return false;", _DENIES, "may_deny"),
    ("return true;", _PASS_ON, "never_denies"),
])
def test_should_not_filter_limits_the_verdict(tmp_path, skip, body, want):
    g = guard(tmp_path, body, extra=f"protected boolean shouldNotFilter(HttpServletRequest r) {{ {skip} }}")
    assert g.verdict == want, g.reason


def test_should_not_filter_of_a_base_class_counts(tmp_path):
    g = files_guard(tmp_path, {
        "G": f"class G extends Base {{ {_F[1]} {{ {_DENIES} }} }}",
        "Base": "abstract class Base extends OncePerRequestFilter { "
                "protected boolean shouldNotFilter(HttpServletRequest r) { return true; } }"})
    assert g.verdict == "unknown", g.reason


@pytest.mark.parametrize("base", [
    "abstract class Base extends OncePerRequestFilter { protected void doFilterInternal(HttpServletRequest req, "
    "HttpServletResponse res, FilterChain chain) { if (!allowed()) { res.sendError(401); return; } " + _PASS_ON +
    " } protected abstract boolean allowed(); }",
    "abstract class Base implements HandlerInterceptor { public boolean preHandle(HttpServletRequest a, "
    "HttpServletResponse b, Object h) { return allowed(); } boolean allowed() { return false; } }",
    "abstract class Base implements HandlerInterceptor { public boolean preHandle(HttpServletRequest a, "
    "HttpServletResponse b, Object h) { boolean ok = allowed(); if (!ok) { return false; } return true; } "
    "protected abstract boolean allowed(); }",
])
def test_an_overridden_hook_that_returns_a_literal_is_unknown(tmp_path, base):
    g = files_guard(tmp_path, {"G": "class G extends Base { protected boolean allowed() { return true; } }",
                               "Base": base})
    assert g.verdict == "unknown", g.reason


def test_a_condition_with_several_targets_is_unknown(tmp_path):
    g = files_guard(tmp_path, {
        "G": f"{_F[0]} {{ Rule rule; {_F[1]} {{ if (!rule.ok(req)) {{ res.sendError(401); return; }} {_PASS_ON} }} }}",
        "Rule": "interface Rule { boolean ok(Object o); boolean other(); }",
        "A": "class A implements Rule { public boolean ok(Object o) { return x; } public boolean other() { return x; } }",
        "B": "class B implements Rule { public boolean ok(Object o) { return y; } public boolean other() { return y; } }"})
    assert g.verdict == "unknown", g.reason


# -- fix round 1: never_denies with a thrower that is not walked -----------------------------

_CHECKER = {"Checker": "interface Checker { void go(); }",
            "Noop": "class Noop implements Checker { public void go() { } }"}


@pytest.mark.parametrize("cfg", [
    "class Cfg { Checker strict() { return () -> { throw new RuntimeException(); }; } }",
    "class Cfg { Checker strict(Other o) { return o::fail; } }",
    "class Cfg { @Bean Checker strict() { return Factory.make(); } }",
])
def test_an_interface_with_an_unwalked_implementation_is_unknown(tmp_path, cfg):
    files = {"G": f"{_F[0]} {{ Checker checker; {_F[1]} {{ checker.go(); {_PASS_ON} }} }}", "Cfg": cfg, **_CHECKER}
    g = files_guard(tmp_path, files)
    assert g.verdict == "unknown", g.reason


def test_an_interface_with_only_walked_implementations_is_decided(tmp_path):
    g = files_guard(tmp_path, {
        "G": f"{_F[0]} {{ Checker checker; {_F[1]} {{ checker.go(); {_PASS_ON} }} }}", **_CHECKER})
    assert g.verdict == "never_denies", g.reason


@pytest.mark.parametrize("head,strict,want", [
    ("Strict s = new Strict()", "class Strict implements AutoCloseable { public void close() "
     "{ throw new RuntimeException(); } }", "unknown"),
    ("Strict s = new Strict()", "class Strict extends Base { }", "unknown"),
    ("AutoCloseable s = new Strict()", "class Strict implements AutoCloseable { public void close() "
     "{ throw new RuntimeException(); } }", "unknown"),
    ("Strict s = Factory.open()", "class Strict implements AutoCloseable { public void close() { } }", "unknown"),
    ("Strict s = new Strict()", "class Strict implements AutoCloseable { public void close() { } }",
     "never_denies"),
])
def test_closing_a_resource_is_a_call(tmp_path, head, strict, want):
    g = files_guard(tmp_path, {
        "G": f"{_F[0]} {{ {_F[1]} {{ try ({head}) {{ log.info(1); }} {_PASS_ON} }} }}",
        "Strict": strict,
        "Base": "class Base implements AutoCloseable { public void close() { throw new RuntimeException(); } }"})
    assert g.verdict == want, g.reason


# -- fix round 1: very large methods ---------------------------------------------------------

_HUGE = {
    "and": (_I, "return " + " && ".join(["x"] * 1500) + ";"),
    "calls": (_F, "sb" + ".append(1)" * 400 + "; " + _PASS_ON),
    "concat": (_F, "String s = " + " + ".join(['"a"'] * 1500) + "; " + _PASS_ON),
    "elseif": (_F, "if (x) { } " + "else if (x) { } " * 400 + _PASS_ON),
}


@pytest.mark.parametrize("shape", sorted(_HUGE))
def test_a_very_deep_method_is_unknown_and_stops_nothing_else(tmp_path, shape):
    kind, body = _HUGE[shape]
    write_tree(tmp_path, {
        "src/main/java/x/G.java": f"package x; {kind[0]} {{ StringBuilder sb; {kind[1]} {{ {body} }} }}",
        "src/main/java/x/H.java": "package x; class H implements HandlerInterceptor { public boolean "
                                  "preHandle(HttpServletRequest a, HttpServletResponse b, Object h) "
                                  "{ return false; } }"})
    got = {g.name: (g.verdict, g.reason) for g in guards.discover(fresh_model(tmp_path))}
    assert got["G"][0] == "unknown", got
    assert got["H"][0] == "may_deny", got


def _nested_finally(depth):
    body = "x++;"
    for _ in range(depth):
        body = f"try {{ if (a) return; {body} }} finally {{ if (b) return; }}"
    return body


def _nested_loops(depth):
    body = "x++; "
    for i in range(depth):
        body = f"for (int i{i} = 0; i{i} < 3; i{i}++) {{ {body} if (q) res.setStatus(401); }}"
    return body


@pytest.mark.parametrize("kind,body", [
    (_I, "return " + " && ".join(["x"] * 400) + ";"),
    (_F, _nested_finally(18) + _PASS_ON),
    (_F, _nested_loops(18) + _PASS_ON),
], ids=["and", "finally", "loops"])
def test_analysis_time_is_bounded(tmp_path, kind, body):
    write_tree(tmp_path, {"src/main/java/x/G.java": f"package x; {kind[0]} {{ {kind[1]} {{ {body} }} }}"})
    model = fresh_model(tmp_path)
    start = time.monotonic()
    [g] = guards.discover(model)
    assert time.monotonic() - start < 5, g.reason


def test_a_return_after_a_conditional_pass_is_not_a_denial(tmp_path):
    g = guard(tmp_path / "a", "if (a) " + _PASS_ON + " if (a) return; " + _PASS_ON)
    assert g.verdict == "unknown", g.reason
    g = guard(tmp_path / "b", "if (a) " + _PASS_ON + " if (!a) return;")
    assert g.verdict == "unknown", g.reason


@pytest.mark.parametrize("extra", [
    "boolean ok; G() { ok = true; }",
    "boolean ok = false; void setOk(boolean v) { this.ok = v; }",
    '@Value("true") boolean ok;',
])
def test_a_field_written_elsewhere_is_unknown(tmp_path, extra):
    g = guard(tmp_path, "return ok;", head=_I[0], sig=_I[1], extra=extra)
    assert g.verdict == "unknown", g.reason


# -- fix round 2: every name in a value must be one the walk can place -------------------------

_LIB_A = _A[0] + ", LibConstants"


@pytest.mark.parametrize("expr,field", [
    ("!(user == null)", "Object user;"),
    ("!(USER == null)", "Object USER;"),
    ("Objects.nonNull(USER)", "Object USER;"),
    ('"admin".equals(ADMIN)', "String ADMIN;"),
    ("((Object) USER) != null", "Object USER;"),
    ("LibConfig.USER != null", ""),
])
def test_a_name_from_outside_the_repo_is_unknown(tmp_path, expr, field):
    body = f"return new AuthorizationDecision({expr});"
    g = guard(tmp_path / "a", body, head=_LIB_A, sig=_A[1])
    assert g.verdict == "unknown", g.reason
    files = {"G": f"{_LIB_A} {{ {field} {_A[1]} {{ {body} }} }}"}
    if "LibConfig" in expr:
        files["LibConfig"] = "class LibConfig { static Object USER; }"
    g = files_guard(tmp_path / "b", files)
    assert g.verdict == "unknown", g.reason      # a field alone says nothing about the request


@pytest.mark.parametrize("body", [
    "return user != null;",
    "if (LibConfig.OFF) { return false; } return true;",
    "Object u = USER; return u != null;",
])
def test_an_undeclared_name_anywhere_is_unknown(tmp_path, body):
    g = guard(tmp_path, body, head=_I[0], sig=_I[1])
    assert g.verdict == "unknown", g.reason


def test_a_private_field_of_a_base_class_is_not_visible(tmp_path):
    g = files_guard(tmp_path, {
        "G": f"class G extends Base implements HandlerInterceptor, LibConstants {{ {_I[1]} {{ return user != null; }} }}",
        "Base": "class Base { private Object user; }"})
    assert g.verdict == "unknown", g.reason


@pytest.mark.parametrize("expr,want", [
    ("!(1 == 2)", "never_denies"),
    ("!(null != null)", "never_denies"),
    ("!(1 == 1)", "may_deny"),
])
def test_a_negated_constant_comparison_folds(tmp_path, expr, want):
    g = guard(tmp_path, f"return {expr};", head=_I[0], sig=_I[1])
    assert g.verdict == want, g.reason


# -- fix round 2: an interface that extends a library type -----------------------------------

def test_a_method_inherited_from_a_library_interface_is_unknown(tmp_path):
    g = files_guard(tmp_path, {
        "G": f"{_F[0]} {{ Checker checker; {_F[1]} {{ checker.run(); {_PASS_ON} }} }}",
        "Checker": "interface Checker extends Runnable {}",
        "Noop": "class Noop implements Checker { public void run() { } }",
        "Cfg": "class Cfg { Checker strict() { return () -> { throw new RuntimeException(); }; } }"})
    assert g.verdict == "unknown", g.reason


def test_an_in_repo_interface_with_a_named_implementation_is_decided(tmp_path):
    g = files_guard(tmp_path, {
        "G": f"{_F[0]} {{ Checker checker; {_F[1]} {{ checker.run(); {_PASS_ON} }} }}",
        "Checker": "interface Checker { void run(); }",
        "Noop": "class Noop implements Checker { public void run() { } }"})
    assert g.verdict == "never_denies", g.reason


# -- fix round 2: time, and writes from inner classes ----------------------------------------

@pytest.mark.parametrize("head,body,field", [
    (_I[0], " ".join(f'if (req.getHeader("{i}") != null) return open;' for i in range(1000)) + " return true;",
     "boolean open;"),
    (_I[0] + ", LibConstants", " ".join("return u != null;" for _ in range(2000)), ""),
], ids=["field-returns", "comparisons"])
def test_many_returns_are_analysed_quickly(tmp_path, head, body, field):
    write_tree(tmp_path, {"src/main/java/x/G.java": f"package x; {head} {{ {field} {_I[1]} {{ {body} }} }}"})
    model = fresh_model(tmp_path)
    start = time.monotonic()
    [g] = guards.discover(model)
    assert time.monotonic() - start < 5, g.reason


@pytest.mark.parametrize("extra", [
    "boolean ok; class Opener { void open() { ok = true; } }",
    "boolean ok; static class Opener { void open(G g) { g.ok = true; } }",
])
def test_a_field_written_from_an_inner_class_is_unknown(tmp_path, extra):
    g = guard(tmp_path, "return ok;", head=_I[0], sig=_I[1], extra=extra)
    assert g.verdict == "unknown", g.reason


# -- fix round 2: two compile-time constants compared are not a denial -------------------------

@pytest.mark.parametrize("expr", [
    "N == 2", '"a".equals(A)', "A.equals(B)", "Objects.equals(A, B)", "G.N != M",
])
def test_comparing_two_constants_is_not_a_denial(tmp_path, expr):
    fields = ('static final int N = 1 + 1; static final int M = N; static final String A = "a"; '
              'static final String B = "a" + "";')
    g = guard(tmp_path, f"return {expr};", head=_I[0], sig=_I[1], extra=fields)
    assert g.verdict == "unknown", g.reason


# -- fix round 3: a called name must be one the walk can place --------------------------------

_V = ("class G implements AccessDecisionVoter<Object>",
      "public int vote(Authentication a, Object o, Collection<X> c)")
_DECIDE = {
    "manager": (_A, "return new AuthorizationDecision({});"),
    "voter": (_V, "return ({}) ? ACCESS_GRANTED : ACCESS_DENIED;"),
    "boolean": (_I, "return {};"),
}
_STATIC_ONE = "import static org.lib.Sec.currentUser;\n"
_STATIC_ALL = "import static org.lib.Sec.*;\n"
# (imports, what follows `class G`, value, other files)
_CALLS = {
    "library-superclass": ("", "extends LibBase", "getUser() != null", {}),
    "library-default": ("", ", LibDefaults", "getUser() != null", {}),
    "library-above-base": ("", "extends Base", "getUser() != null", {"Base": "class Base extends LibBase {}"}),
    "this": ("", "extends LibBase", "this.getPrincipal() != null", {}),
    "super": ("", "extends LibBase", "super.check(a, o) != null", {}),
    "negated": ("", "extends LibBase", "!(getUser() == null)", {}),
    "instanceof": ("", "extends LibBase", "getUser() instanceof User", {}),
    "static-single": (_STATIC_ONE, "", "currentUser() != null", {}),
    "static-wildcard": (_STATIC_ALL, "", "currentUser() != null", {}),
    "argument": ("", "extends LibBase", "Objects.nonNull(getUser())", {}),
    "string-argument": ("", "extends LibBase", '"admin".equals(getName())', {}),
}


def _calls_guard(root, kind, imports, parent, body, others, extra=""):
    (head, sig), _ = _DECIDE[kind]
    if parent.startswith(","):
        head += parent
    elif parent:
        head = head.replace("class G", f"class G {parent}")
    return files_guard(root, {"G": f"{imports}{head} {{ {sig} {{ {body} }} {extra} }}", **others})


@pytest.mark.parametrize("kind", sorted(_DECIDE))
@pytest.mark.parametrize("shape", sorted(_CALLS))
def test_a_call_from_outside_the_repo_is_unknown(tmp_path, kind, shape):
    imports, parent, value, others = _CALLS[shape]
    g = _calls_guard(tmp_path, kind, imports, parent, _DECIDE[kind][1].format(value), others)
    assert g.verdict == "unknown", g.reason


@pytest.mark.parametrize("kind", sorted(_DECIDE))
def test_a_local_taken_from_an_unplaced_call_is_unknown(tmp_path, kind):
    body = "Object u = getUser(); " + _DECIDE[kind][1].format("u != null")
    g = _calls_guard(tmp_path, kind, "", "extends LibBase", body, {})
    assert g.verdict == "unknown", g.reason


@pytest.mark.parametrize("kind", sorted(_DECIDE))
@pytest.mark.parametrize("value", [
    "getUser() != null", "this.getUser() != null", "!(getUser() == null)", "getUser() instanceof User",
    "Objects.nonNull(getUser())", '"admin".equals(getUser())',
])
def test_a_call_to_a_method_of_the_class_is_decided(tmp_path, kind, value):
    body = _DECIDE[kind][1].format(value)
    g = _calls_guard(tmp_path / "a", kind, "", "extends LibBase", body, {},
                     extra="String getUser() { return SecurityContextHolder.getContext()"
                           ".getAuthentication().getName(); }")
    # fix round 5: a null or type test of the caller is not evidence; the interceptor is unchanged
    assert g.verdict == ("may_deny" if kind == "boolean" else "unknown"), g.reason
    g = _calls_guard(tmp_path / "b", kind, "", "extends LibBase", body, {},
                     extra="String name; String getUser() { return name; }")
    # the interceptor keeps the looser rule; elsewhere a field is not evidence
    assert g.verdict == ("may_deny" if kind == "boolean" else "unknown"), g.reason


@pytest.mark.parametrize("files", [
    {"G": f"class G extends Base implements HandlerInterceptor {{ {_I[1]} {{ return getUser() != null; }} }}",
     "Base": "class Base { String name; String getUser() { return name; } }"},
    {"G": f"import static x.Sec.getUser;\n{_I[0]} {{ {_I[1]} {{ return getUser() != null; }} }}",
     "Sec": "class Sec { static String name; static String getUser() { return name; } }"},
], ids=["base", "static-import"])
def test_a_call_to_a_method_of_the_repo_is_decided(tmp_path, files):
    g = files_guard(tmp_path, files)
    assert g.verdict == "may_deny", g.reason


def test_a_library_superclass_wins_over_an_in_repo_default(tmp_path):
    g = files_guard(tmp_path, {
        "G": f"class G extends LibBase implements HandlerInterceptor, Named {{ {_I[1]} {{ return getUser() != null; }} }}",
        "Named": 'interface Named { default String getUser() { return name(); } String name(); }'})
    assert g.verdict == "unknown", g.reason


# -- fix round 3: only exact integers and booleans are folded ---------------------------------

@pytest.mark.parametrize("expr,field,want", [
    ("010 == 8", "", "never_denies"),
    ("010 != 8", "", "may_deny"),
    ("1_0 == 10", "", "never_denies"),
    ("0x10 == 16", "", "never_denies"),
    ("0b11 < 0b10", "", "may_deny"),
    ("037777777777 < 0", "", "never_denies"),
    ("10000000000L > 1L", "", "never_denies"),
    ("M < 10", "static final int M = 010;", "never_denies"),
    ("0xFFFFFFFF > 0", "", "may_deny"),
    ("M > 0", "static final int M = 0xFFFFFFFF;", "may_deny"),
    ("'a' == 'b'", "", "unknown"),
    ("'a' < 'b'", "", "unknown"),
    ("1.5 > 1.0", "", "unknown"),
    ('"a" == "b"', "", "unknown"),
    ("C > 70000", "static final char C = (char) 70000;", "unknown"),
])
def test_constant_comparisons_of_literals(tmp_path, expr, field, want):
    g = guard(tmp_path, f"return {expr};", head=_I[0], sig=_I[1], extra=field)
    assert g.verdict == want, g.reason


@pytest.mark.parametrize("cond,want", [
    ("010 > 9", "never_denies"),
    ("010 < 9", "may_deny"),
    ("0xFFFFFFFF > 0", "never_denies"),
    ("'a' == 'b'", "unknown"),
    ('!"a".equals("a")', "unknown"),
])
def test_a_constant_condition_in_a_filter(tmp_path, cond, want):
    g = guard(tmp_path, f"if ({cond}) return; {_PASS_ON}")
    assert g.verdict == want, g.reason


# -- fix round 3: one guard's failure does not stop the others --------------------------------

def test_an_error_in_one_guard_leaves_the_others(tmp_path, monkeypatch):
    write_tree(tmp_path, {"src/main/java/x/G.java":
        f"package x; {_I[0]} {{ {_I[1]} {{ return false; }} }} "
        f"class H implements HandlerInterceptor {{ {_I[1]} {{ return false; }} }}"})
    real = guards._Method.run

    def run(self):
        if self.t.name == "G":
            raise KeyError("boom")
        return real(self)

    monkeypatch.setattr(guards._Method, "run", run)
    model = fresh_model(tmp_path)
    got = {g.name: (g.verdict, g.reason) for g in guards.discover(model)}
    assert got["G"] == ("unknown", "analysis error: KeyError") and got["H"][0] == "may_deny"
    f = model.files[0]
    t = f.types[0]
    m = t.methods[0]
    assert guards.check_method(model, f, t, m, "interceptor") == ("unknown", "analysis error: KeyError")


def test_an_error_outside_the_walk_leaves_the_others(tmp_path, monkeypatch):
    write_tree(tmp_path, {"src/main/java/x/G.java":
        f"package x; {_I[0]} {{ {_I[1]} {{ return false; }} }} "
        f"class H implements HandlerInterceptor {{ {_I[1]} {{ return false; }} }}"})
    real = guards._find

    def find(model, t, kind):
        if t.name == "G":
            raise TypeError("boom")
        return real(model, t, kind)

    monkeypatch.setattr(guards, "_find", find)
    got = {g.name: (g.verdict, g.reason) for g in guards.discover(fresh_model(tmp_path))}
    assert got["G"] == ("unknown", "analysis error: TypeError") and got["H"][0] == "may_deny"


def test_an_error_in_a_lambda_check_is_unknown(tmp_path, monkeypatch):
    write_tree(tmp_path, {"src/main/java/x/G.java": "package x; class C { void f() { a(() -> false); } }"})
    model = fresh_model(tmp_path)
    f = model.files[0]
    t = f.types[0]
    m = next(x for x in t.methods if x.name == "f")
    lam = m.body[0]["e"]["args"][0]

    def run(self):
        raise ValueError("boom")

    monkeypatch.setattr(guards._Method, "run", run)
    assert guards.check_lambda(model, f, t, m, lam, "boolean") == ("unknown", "analysis error: ValueError")


# -- fix round 3: a local class in a very large method ----------------------------------------

def test_a_local_class_in_a_large_method_is_analysed_quickly(tmp_path):
    fill = " ".join(f"int v{i} = {i};" for i in range(6000))
    reads = " ".join(f"if (x == {i}) return open;" for i in range(2000))
    write_tree(tmp_path, {"src/main/java/x/C.java":
        f"package x; class C {{ boolean open; boolean m() {{ {fill} class L {{ boolean can(int x) "
        f"{{ {reads} return open; }} }} return true; }} }}"})
    model = fresh_model(tmp_path)
    [(f, t, m)] = [(f, t, m) for f in model.files for t in iter_types(f) for m in t.methods if m.name == "can"]
    start = time.monotonic()
    verdict, reason = guards.check_method(model, f, t, m, "boolean")
    assert time.monotonic() - start < 5, reason


# -- fix round 4: may_deny needs a value that depends on the request or the caller -------------

_B = ("class G", "boolean can(Authentication auth, RequestAuthorizationContext ctx)")
_ADMIN = 'g -> g.getAuthority().equals("ROLE_ADMIN")'


def _bean(root, body, extra="", others=None, head=_B[0]):
    write_tree(root, {f"src/main/java/x/{k}.java": f"package x;\n{v}" for k, v in {
        "G": f"{head} {{ {_B[1]} {{ {body} }} {extra} }}", **(others or {})}.items()})
    model = fresh_model(root)
    [(f, t, m)] = [(f, t, m) for f in model.files for t in iter_types(f) for m in t.methods
                   if t.name == "G" and m.name == "can"]
    return guards.check_method(model, f, t, m, "boolean")


@pytest.mark.parametrize("body,extra", [
    (f"return auth.getAuthorities().stream().anyMatch({_ADMIN});", ""),
    ("return isAdmin(auth);",
     f"boolean isAdmin(Authentication a) {{ return a.getAuthorities().stream().anyMatch({_ADMIN}); }}"),
    ("return false;", ""),
])
def test_a_request_dependent_value_may_deny(tmp_path, body, extra):
    verdict, reason = _bean(tmp_path, body, extra)
    assert verdict == "may_deny", reason


# fix round 5: depending on the request or caller is no longer enough
@pytest.mark.parametrize("body,extra", [
    ('return auth.getName().equals("admin");', ""),
    ('return ctx.getRequest().getHeader("X") != null;', ""),
    ("return SecurityContextHolder.getContext().getAuthentication() != null;", ""),
    ('String n = auth.getName(); return n.startsWith("svc-");', ""),
    ("return isAdmin(auth);", 'boolean isAdmin(Authentication a) { for (GrantedAuthority g : a.getAuthorities()) '
                              '{ if (g.getAuthority().equals("ROLE_ADMIN")) return true; } return false; }'),
    ("return who(auth) != null;", "Object who(Authentication a) { return a.getPrincipal(); }"),
    ('if (ctx.getRequest().getHeader("X") == null) { return false; } return true;', ""),
    ('return Set.of("admin", "root").contains(auth.getName());', ""),
    ('return "admin".equals(auth.getName()) && LIMIT > 0;', "static final int LIMIT = 3;"),
])
def test_a_request_value_without_identity_evidence_is_unknown(tmp_path, body, extra):
    verdict, reason = _bean(tmp_path, body, extra)
    assert verdict == "unknown", reason


@pytest.mark.parametrize("body,extra", [
    ("return X != null;", "static final Object X = new Object();"),
    ("int v = 5; return v > 0;", ""),
    ("return Sec.current() != null;", ""),
    ("return flags.enabled();", "Flags flags;"),
    ('return Boolean.getBoolean("x");', ""),
    ("return new Random().nextBoolean();", ""),
    ("return ok;", "boolean ok;"),
    ("return user != null;", "Object user;"),
    ("Object o = new Object(); return o != null;", ""),
    ("return current() != null;", "Object current() { return new Object(); }"),
    ("return isOn(auth);", "boolean on; boolean isOn(Authentication a) { return on; }"),
    ("return isOn(flag);", "boolean flag; boolean isOn(boolean f) { return f; }"),
    ("if (flags.enabled()) { return true; } return false;", "Flags flags;"),
    ("if (flags.enabled()) { return false; } return true;", "Flags flags;"),
    ("return on() ? false : true;", "boolean on() { if (flags.enabled()) return true; return false; } Flags flags;"),
    ("return auth.getName() != null && flags.enabled();", "Flags flags;"),
    ("return auth.getAuthorities().contains(required);", "Object required;"),
    ('return auth.getAuthorities().stream().allMatch(g -> true);', ""),
    ('return SecurityContextHolder.getContext() != null;', ""),
    ('return ("u:" + auth.getName()) != null;', ""),
    ("return auth.toString() != null;", ""),
    ("return auth.getAuthorities().size() >= 0;", ""),
    ("auth = new Object(); return auth != null;", ""),
    ("boolean ok = false; if (flags.enabled()) ok = true; return ok;", "Flags flags;"),
    ("for (Object o : items) { return true; } return false;", "List<Object> items;"),
    ("return pick(auth) != null;",
     'String pick(Authentication a) { if (a.isAuthenticated()) return "a"; return "b"; }'),
    ("return auth.get().isAuthenticated();", ""),
    ("return auth.equals(auth);", ""),
    ("return Objects.equals(auth, auth);", ""),
    ("return auth.getName().equals(auth.getName());", ""),
    ('return auth.getName().startsWith("");', ""),
    ('return auth.getName().contains("");', ""),
    ('return Optional.ofNullable(auth.getName()).orElse("a") != null;', ""),
    ("return auth.getName().length() > -1;", ""),
])
def test_a_value_without_request_evidence_is_unknown(tmp_path, body, extra):
    others = {"Sec": "class Sec extends LibBase { }"} if "Sec." in body else None
    verdict, reason = _bean(tmp_path, body, extra, others)
    assert verdict == "unknown", reason


def test_a_voter_comparing_authorities_with_attributes_is_unknown(tmp_path):
    g = guard(tmp_path, "for (ConfigAttribute c : attrs) { if (!a.getAuthorities().stream()"
                        ".anyMatch(x -> x.getAuthority().equals(c.getAttribute()))) return ACCESS_DENIED; } "
                        "return ACCESS_GRANTED;", head=_V[0],
              sig="public int vote(Authentication a, Object o, Collection<ConfigAttribute> attrs)")
    assert g.verdict == "unknown", g.reason


@pytest.mark.parametrize("value", ["ok", "flags.enabled()", "Sec.current() != null"])
def test_a_field_only_decision_is_unknown_in_managers_and_voters(tmp_path, value):
    for kind in ("manager", "voter"):
        head, body = _DECIDE[kind]
        g = guard(tmp_path / kind, body.format(value), head=head[0], sig=head[1],
                  extra="boolean ok; Flags flags;")
        assert g.verdict == "unknown", (kind, g.reason)
    verdict, reason = _bean(tmp_path / "bean", f"return {value};", "boolean ok; Flags flags;")
    assert verdict == "unknown", reason


@pytest.mark.parametrize("value,want", [
    ('a.get().getName().equals("admin")', "unknown"),
    ("c.getRequest().getHeader(name) != null", "unknown"),
])
def test_a_manager_needs_request_evidence(tmp_path, value, want):
    g = guard(tmp_path, f"return new AuthorizationDecision({value});", head=_A[0], sig=_A[1],
              extra="String name;")
    assert g.verdict == want, g.reason


# -- fix round 4: the width of an integer literal ---------------------------------------------

@pytest.mark.parametrize("expr,want", [
    ("0xFFFFFFFF > 0", "may_deny"),
    ("0xFFFFFFFFL > 0", "never_denies"),
    ("4294967295L > 0", "never_denies"),
    ("037777777777 < 0", "never_denies"),
    ("2147483648 > 0", "unknown"),
])
def test_the_width_of_a_literal_is_known(tmp_path, expr, want):
    g = guard(tmp_path, f"return {expr};", head=_I[0], sig=_I[1])
    assert g.verdict == want, g.reason


# -- fix round 5: may_deny needs a test of identity or rights ---------------------------------

_RA = "a.get().getAuthorities().stream()"
_ADMIN_A = f"{_RA}.anyMatch({_ADMIN})"
_RESOLVER = "private final AuthenticationTrustResolver resolver = new AuthenticationTrustResolverImpl();"
_NAME = "a.get().getName()"
_PATH = 'c.getVariables().get("user")'
# (value of a manager's decision, members)
_EVIDENCE = [
    ('c.getRoot().hasRole("ADMIN")', ""),
    ('c.getRoot().hasAnyRole("A", "B")', ""),
    ("c.getRoot().hasAuthority(ADMIN)", 'static final String ADMIN = "ROLE_ADMIN";'),
    ('c.getRoot().hasAnyAuthority("x", G.ADMIN)', 'static final String ADMIN = "ROLE_ADMIN";'),
    ('c.getRequest().isUserInRole("ADMIN")', ""),
    (_ADMIN_A, ""),
    (f"{_RA}.allMatch({_ADMIN})", ""),
    (f"!{_RA}.noneMatch({_ADMIN})", ""),
    (f'{_RA}.anyMatch(g -> "a".equals(g.getAuthority()) || "b".equals(g.getAuthority()))', ""),
    (f'{_RA}.map(GrantedAuthority::getAuthority).anyMatch("ROLE_ADMIN"::equals)', ""),
    (f'{_RA}.map(GrantedAuthority::getAuthority).anyMatch(r -> r.equals("ROLE_ADMIN"))', ""),
    ('a.get().getAuthorities().contains(new SimpleGrantedAuthority("ROLE_ADMIN"))', ""),
    ("!(a.get() instanceof AnonymousAuthenticationToken)", ""),
    ("a.get().isAuthenticated() && !(a.get() instanceof AnonymousAuthenticationToken)", ""),
    ("!resolver.isAnonymous(a.get())", _RESOLVER),
    ("resolver.isAuthenticated(a.get())", _RESOLVER),
    ("!new AuthenticationTrustResolverImpl().isAnonymous(a.get())", ""),
    ("c.getRequest().getUserPrincipal() != null", ""),
    ("null != c.getRequest().getRemoteUser()", ""),
    ("!(c.getRequest().getRemoteUser() == null)", ""),
    (f"{_NAME}.equals({_PATH})", ""),
    (f"{_PATH}.equals({_NAME})", ""),
    (f"Objects.equals(a.get().getPrincipal(), {_PATH})", ""),
    (f'((User) a.get().getPrincipal()).getId().equals({_PATH})', ""),
    ('c.getRequest().getUserPrincipal().getName().equals(c.getRequest().getParameter("u"))', ""),
    (f'repo.find({_PATH}).getOwner().equals({_NAME})', "Repo repo;"),
    (f"a.get() != null && {_ADMIN_A}", ""),
    (f"a.get() != null && ({_ADMIN_A} || {_NAME}.equals({_PATH}))", ""),
    (f"c.getRequest().getHeader(\"X\") == null ? false : {_ADMIN_A}", ""),
    (f"false || {_ADMIN_A}", ""),
    ("isAdmin(a.get())",
     f"boolean isAdmin(Authentication u) {{ return u.getAuthorities().stream().anyMatch({_ADMIN}); }}"),
    (f"owns(a.get(), {_PATH})", "boolean owns(Authentication u, Object id) { return u.getName().equals(id); }"),
]


@pytest.mark.parametrize("value,extra", _EVIDENCE)
def test_identity_evidence_may_deny_in_a_manager(tmp_path, value, extra):
    sig = _A[1].replace("Ctx c", "RequestAuthorizationContext c")
    g = guard(tmp_path, f"return new AuthorizationDecision({value});", head=_A[0], sig=sig, extra=extra)
    assert g.verdict == "may_deny", g.reason


@pytest.mark.parametrize("body,extra", [
    (f"if (a.get() == null) {{ return new AuthorizationDecision(false); }} "
     f"return new AuthorizationDecision({_ADMIN_A});", ""),
    (f"if (!{_ADMIN_A}) {{ throw new AccessDeniedException(\"no\"); }} return new AuthorizationDecision(true);", ""),
    ("if (a.get() instanceof AnonymousAuthenticationToken) return new AuthorizationDecision(false); "
     "return new AuthorizationDecision(true);", ""),
    ("if (resolver.isAnonymous(a.get())) return new AuthorizationDecision(false); "
     "return new AuthorizationDecision(true);", _RESOLVER),
    (f"Authentication u = a.get(); boolean ok = u.getName().equals({_PATH}); return new AuthorizationDecision(ok);", ""),
    (f"try {{ return new AuthorizationDecision({_ADMIN_A}); }} "
     "catch (RuntimeException e) { return new AuthorizationDecision(false); }", ""),
])
def test_identity_evidence_on_the_way_may_deny(tmp_path, body, extra):
    g = guard(tmp_path, body, head=_A[0], sig=_A[1], extra=extra)
    assert g.verdict == "may_deny", g.reason


_PLAIN = [
    f"a.getAuthorities().stream().anyMatch({_ADMIN})",
    "!(a instanceof AnonymousAuthenticationToken)",
    "request.getUserPrincipal() != null",
    'a.getName().equals(request.getParameter("u"))',
    f"a != null && a.getAuthorities().stream().anyMatch({_ADMIN})",
]


@pytest.mark.parametrize("value", _PLAIN)
def test_identity_evidence_may_deny_in_voters_bean_checks_and_lambdas(tmp_path, value):
    voter = guard(tmp_path / "v", f"return ({value}) ? ACCESS_GRANTED : ACCESS_DENIED;", head=_V[0],
                  sig="public int vote(Authentication a, HttpServletRequest request, Object o)")
    assert voter.verdict == "may_deny", voter.reason
    files = {"G": "class G { boolean can(Authentication a, HttpServletRequest request, Object o) "
                  f"{{ return {value}; }} }}"}
    write_tree(tmp_path / "b", {f"src/main/java/x/{k}.java": f"package x;\n{v}" for k, v in files.items()})
    model = fresh_model(tmp_path / "b")
    f, t = model.files[0], model.files[0].types[0]
    m = next(x for x in t.methods if x.name == "can")
    verdict, reason = guards.check_method(model, f, t, m, "boolean")
    assert verdict == "may_deny", reason


def _lambda_verdict(root, value):
    write_tree(root, {"src/main/java/x/G.java": "package x; class G { Object m() { return "
                      f"use((a, c) -> new AuthorizationDecision({value})); }} }}"})
    model = fresh_model(root)
    f, t = model.files[0], model.files[0].types[0]
    m = next(x for x in t.methods if x.name == "m")
    return guards.check_lambda(model, f, t, m, m.body[0]["e"]["args"][0], "authorization_manager")


@pytest.mark.parametrize("value,want", [
    (_ADMIN_A, "may_deny"),
    ('c.getRoot().hasRole("ADMIN")', "may_deny"),
    (f"{_NAME}.equals({_PATH})", "may_deny"),
    ("!(a.get() instanceof AnonymousAuthenticationToken)", "may_deny"),
    ("c.getRequest().getRemoteUser() != null", "may_deny"),
    ("a.get() != null", "unknown"),
    (f"{_NAME} != null", "unknown"),
])
def test_a_lambda_manager_needs_identity_evidence(tmp_path, value, want):
    verdict, reason = _lambda_verdict(tmp_path, value)
    assert verdict == want, reason


_HOLDER = "SecurityContextHolder.getContext().getAuthentication()"
_NOT_EVIDENCE = [
    ("a.get() != null", ""), ("!(a.get() == null)", ""), (f"{_HOLDER} != null", ""),
    ("Objects.nonNull(a.get())", ""), ("!Objects.isNull(a.get())", ""),
    ("Optional.ofNullable(a.get()).isPresent()", ""),
    ("a.get() instanceof Authentication", ""), ("a.get() instanceof AnonymousAuthenticationToken", ""),
    ("ok(a.get())", "boolean ok(Authentication u) { return u != null; }"),
    ("a.get().getPrincipal() != null", ""), (f"{_NAME} != null", ""), ("a.get().getCredentials() != null", ""),
    ("!a.get().getAuthorities().isEmpty()", ""), ("a.get().getAuthorities().size() > 0", ""),
    (f"{_RA}.anyMatch(g -> g != null)", ""), (f"{_RA}.findAny().isPresent()", ""),
    (f'{_RA}.anyMatch(g -> g.getAuthority().startsWith("ROLE_"))', ""),
    (f"{_RA}.anyMatch(g -> true)", ""), (f"{_RA}.noneMatch(g -> g == null)", ""),
    (f'{_RA}.anyMatch(g -> g.getAuthority().equals("ROLE_ANONYMOUS"))', ""),
    ('c.getRoot().hasRole("ANONYMOUS")', ""), ('c.getRoot().hasAnyRole("A", "ROLE_ANONYMOUS")', ""),
    ('c.getRoot().hasRole(c.getRequest().getParameter("r"))', ""),
    ('this.hasRole("A")', "boolean hasRole(String r) { return r != null; }"),
    ("a.get().isAuthenticated()", ""),
    ("c != null", ""), ("Objects.nonNull(c)", ""), ("!List.of(c).isEmpty()", ""),
    ("Optional.of(c).isPresent()", ""), ("c.getRequest().getRequestURI() != null", ""),
    ('c.getRequest().getRequestURI().startsWith("/")', ""), ("c.getRequest().getMethod() != null", ""),
    ("c.flag() | true", ""), ("c.flag() ? true : true", ""), ("c.flag() || !c.flag()", ""),
    (f"{_NAME}.length() * 0 == 0", ""),
    ('c.getRequest().getHeader("X") != null', ""), ('c.getRequest().getParameter("admin") != null', ""),
    ('"true".equals(c.getRequest().getHeader("X-Admin"))', ""),
    (f'{_NAME}.equals("bob")', ""), (f'!{_NAME}.equals("anonymousUser")', ""),
    (f"{_NAME}.equals({_NAME})", ""), (f"{_NAME}.equals(ADMIN)", 'static final String ADMIN = "a";'),
    (f"allowed.contains({_NAME})", "Set<String> allowed;"),
    ("a.get().isAuthenticated() && c.flag()", ""),
    (f"{_ADMIN_A} || c.flag()", ""),
    (f"{_ADMIN_A} || !{_ADMIN_A}", ""),
    (f"!(a.get() == null && {_ADMIN_A})", ""),
    (f"c.flag() ? true : {_ADMIN_A}", ""),
    (f"{_ADMIN_A} ? true : c.flag()", ""),
    ("resolver.isAnonymous(a.get())", _RESOLVER),
    ("!(c instanceof AnonymousAuthenticationToken)", ""),
    ("c.getRequest().getUserPrincipal() == null", ""),
    ("c.getExchange().getPrincipal() != null", ""),
    ("check(a.get())", "boolean check(Authentication u) { if (u != null) return true; "
     f"return u.getAuthorities().stream().anyMatch({_ADMIN}); }}"),
    ('owns(a.get(), "bob")', "boolean owns(Authentication u, Object id) { return u.getName().equals(id); }"),
]


@pytest.mark.parametrize("value,extra", _NOT_EVIDENCE)
def test_without_identity_evidence_a_manager_is_unknown(tmp_path, value, extra):
    g = guard(tmp_path, f"return new AuthorizationDecision({value});", head=_A[0], sig=_A[1], extra=extra)
    assert g.verdict == "unknown", g.reason


@pytest.mark.parametrize("body", [
    "if (a.get() == null) return new AuthorizationDecision(false); return new AuthorizationDecision(true);",
    "if (a.get() != null) return new AuthorizationDecision(true); return new AuthorizationDecision(false);",
    f"if (c.flag()) return new AuthorizationDecision(true); return new AuthorizationDecision({_ADMIN_A});",
    f"if ({_ADMIN_A}) return new AuthorizationDecision(true); return new AuthorizationDecision(c.flag());",
    f"if ({_ADMIN_A}) {{ return new AuthorizationDecision(true); }} else {{ return new AuthorizationDecision(c.flag()); }}",
    f"if (!{_ADMIN_A}) return new AuthorizationDecision(c.flag()); return new AuthorizationDecision(true);",
    "return null;",
    f"boolean ok = {_ADMIN_A}; ok |= true; return new AuthorizationDecision(ok);",
    f"for (Object o : c.items()) {{ return new AuthorizationDecision(true); }} return new AuthorizationDecision({_ADMIN_A});",
    f"try {{ return new AuthorizationDecision({_ADMIN_A}); }} finally {{ if (c.flag()) return new AuthorizationDecision(true); }}",
])
def test_a_way_to_grant_without_evidence_is_unknown(tmp_path, body):
    g = guard(tmp_path, body, head=_A[0], sig=_A[1])
    assert g.verdict == "unknown", g.reason


@pytest.mark.parametrize("body", [
    "if (a == null) return ACCESS_DENIED; return ACCESS_GRANTED;",
    "if (a == null) return ACCESS_ABSTAIN; return ACCESS_DENIED;",
    "return a.getName() != null ? ACCESS_GRANTED : ACCESS_DENIED;",
])
def test_a_voter_that_only_checks_presence_is_unknown(tmp_path, body):
    g = guard(tmp_path, body, head=_V[0], sig=_V[1])
    assert g.verdict == "unknown", g.reason


def test_a_permission_evaluator_delegating_to_a_helper(tmp_path):
    head, sig = "class P implements PermissionEvaluator", \
        "public boolean hasPermission(Authentication a, Object o, Object p)"
    g = guard(tmp_path / "a", "return owns(a, o);", head=head, sig=sig,
              extra="boolean owns(Authentication u, Object id) { return u.getName().equals(id); }")
    assert g.verdict == "may_deny", g.reason
    g = guard(tmp_path / "b", "return there(a);", head=head, sig=sig,
              extra="boolean there(Authentication u) { return u != null; }")
    assert g.verdict == "unknown", g.reason


def test_a_chain_of_constants_is_analysed_quickly(tmp_path):
    chain = " ".join(f"static final int K{i} = K{i - 1} + K{i - 1};" for i in range(1, 23))
    start = time.monotonic()
    g = guard(tmp_path, f"return new AuthorizationDecision({_NAME}.length() > K22);", head=_A[0], sig=_A[1],
              extra="static final int K0 = 1; " + chain)
    assert time.monotonic() - start < 2 and g.verdict == "unknown", g.reason


_DENY_D = "return new AuthorizationDecision(false);"
_GRANT_D = "return new AuthorizationDecision(true);"


@pytest.mark.parametrize("body,extra", [
    # a role test and its negation let everyone through between them
    (f"if ({_ADMIN_A}) {_GRANT_D} if (!{_ADMIN_A}) {_GRANT_D} {_DENY_D}", ""),
    # a method of the repo may answer with the caller's own name
    (f"return new AuthorizationDecision({_NAME}.equals(me(c)));", f"String me(Ctx x) {{ return {_HOLDER}.getName(); }}"),
    (f"return new AuthorizationDecision({_NAME}.equals({_HOLDER}.getName()));", ""),
])
def test_grants_that_only_look_tested_are_unknown(tmp_path, body, extra):
    g = guard(tmp_path, body, head=_A[0], sig=_A[1], extra=extra)
    assert g.verdict == "unknown", g.reason


def test_a_chain_of_ternary_locals_is_analysed_quickly(tmp_path):
    locs = " ".join(f"boolean b{i} = c.flag() ? b{i - 1} : b{i - 1};" for i in range(1, 60))
    start = time.monotonic()
    g = guard(tmp_path, f"boolean b0 = {_ADMIN_A}; {locs} return new AuthorizationDecision(b59);",
              head=_A[0], sig=_A[1])
    assert time.monotonic() - start < 2 and g.verdict == "may_deny", g.reason


@pytest.mark.parametrize("ty", ["Principal", "JwtAuthenticationToken", "UserDetails"])
def test_a_parameter_that_may_be_the_caller_is_not_a_request_value(tmp_path, ty):
    write_tree(tmp_path / "v", {"src/main/java/x/G.java":
        f"package x; class G {{ boolean can({ty} who) {{ return {_HOLDER}.getName().equals(who.getName()); }} }}"})
    model = fresh_model(tmp_path / "v")
    f, t = model.files[0], model.files[0].types[0]
    verdict, reason = guards.check_method(model, f, t, t.methods[0], "boolean")
    assert verdict == "unknown", reason


@pytest.mark.parametrize("body,want", [
    ("chain.doFilter(req, res);", "never_denies"),
    ('if (req.getHeader("X") == null) return; chain.doFilter(req, res);', "may_deny"),
])
def test_framework_supertype_written_qualified(tmp_path, body, want):
    g = guard(tmp_path, body, head="class AuthFilter extends org.springframework.web.filter.OncePerRequestFilter")
    assert (g.kind, g.verdict) == ("servlet_filter", want), g.reason



# -- task 5b: known false "protected" shapes -------------------------------------------------

_UTIL = {"MyUtil": "class MyUtil { boolean hasRole(String r) { return true; } "
                   "boolean isUserInRole(String r) { return true; } static MyUtil get() { return new MyUtil(); } }"}


def _manager(root, body, extra="", others=None):
    return files_guard(root, {"G": f"{_A[0]} {{ {_A[1]} {{ {body} }} {extra} }}", **(others or {})})


@pytest.mark.parametrize("value,extra,others", [
    ('my.hasRole("A")', "MyUtil my;", {}),
    ('my.isUserInRole("A")', "MyUtil my;", {}),
    ('MyUtil.get().hasRole("A")', "", {}),
    ('util().hasRole("A")', "MyUtil my; MyUtil util() { return my; }", {}),
    ('new MyUtil().hasRole("A")', "", {}),
    ('(c != null ? my : my).hasRole("A")', "MyUtil my;", {}),
    ('map.get("k").hasRole("A")', "Map<String, MyUtil> map;", {}),
    ('list.get(0).hasRole("A")', "List<MyUtil> list;", {}),
    ('arr[0].hasRole("A")', "MyUtil[] arr;", {}),
    ('h.util().hasRole("A")', "Holder h;", {"Holder": "record Holder(MyUtil util) {}"}),
    ('h.getUtil().hasRole("A")', "Holder h;", {"Holder": "@Getter class Holder { private MyUtil util; }"}),
    ('box.value.hasRole("A")', "Box<MyUtil> box;", {"Box": "class Box<T> { T value; }"}),
    ('lib.hasRole("A")', "SomeLib lib;", {}),
])
def test_a_role_call_that_may_be_a_method_of_the_repo_is_unknown(tmp_path, value, extra, others):
    g = _manager(tmp_path, f"return new AuthorizationDecision({value});", extra, {**_UTIL, **others})
    # a call that resolves to the method is walked, and may then be seen to never deny
    assert g.verdict in ("unknown", "never_denies"), g.reason


def test_a_role_call_on_a_var_local_is_unknown(tmp_path):
    g = _manager(tmp_path, 'var x = my; return new AuthorizationDecision(x.hasRole("A"));', "MyUtil my;", _UTIL)
    assert g.verdict == "unknown", g.reason


@pytest.mark.parametrize("value", [
    _ADMIN_A,
    'c.getRequest().isUserInRole("A")',
])
def test_a_framework_role_test_counts_beside_a_look_alike(tmp_path, value):
    sig = _A[1].replace("Ctx c", "RequestAuthorizationContext c")
    g = files_guard(tmp_path, {"G": f"{_A[0]} {{ {sig} {{ return new AuthorizationDecision({value}); }} }}", **_UTIL})
    assert g.verdict == "may_deny", g.reason


_BANNED = f'{_RA}.anyMatch(g -> g.getAuthority().equals("ROLE_BANNED"))'
_BANNED_HELPER = ("boolean banned(Authentication u) { return u.getAuthorities().stream()"
                  '.anyMatch(g -> g.getAuthority().equals("ROLE_BANNED")); }')


@pytest.mark.parametrize("value,extra", [
    ('!c.getRoot().hasRole("BANNED")', ""),
    ('!c.getRequest().isUserInRole("BANNED")', ""),
    (f"!{_BANNED}", ""),
    (_BANNED.replace("anyMatch", "noneMatch"), ""),
    ('!a.get().getAuthorities().contains(new SimpleGrantedAuthority("ROLE_BANNED"))', ""),
    ("!banned(a.get())", _BANNED_HELPER),
    (f"!{_NAME}.equals({_PATH})", ""),
    ('c.getRoot().hasRole("BANNED") ? false : true', ""),
])
def test_a_grant_on_a_negated_test_is_unknown(tmp_path, value, extra):
    g = _manager(tmp_path, f"return new AuthorizationDecision({value});", extra)
    assert g.verdict == "unknown", g.reason


@pytest.mark.parametrize("body", [
    f"if ({_BANNED}) {_DENY_D} {_GRANT_D}",
    f'if (c.getRoot().hasRole("BANNED")) {_DENY_D} {_GRANT_D}',
    f"if ({_NAME}.equals({_PATH})) {_DENY_D} {_GRANT_D}",
])
def test_a_deny_on_a_positive_test_alone_is_unknown(tmp_path, body):
    g = _manager(tmp_path, body)
    assert g.verdict == "unknown", g.reason


@pytest.mark.parametrize("body", [
    f'if (!c.getRoot().hasRole("A")) {_DENY_D} {_GRANT_D}',
    f"return new AuthorizationDecision(!{_ADMIN_A.replace('anyMatch', 'noneMatch')});",
    f"if (!{_NAME}.equals({_PATH})) {_DENY_D} {_GRANT_D}",
])
def test_a_deny_on_a_negated_test_is_evidence(tmp_path, body):
    g = _manager(tmp_path, body)
    assert g.verdict == "may_deny", g.reason


def _can(root, params, expr):
    write_tree(root, {"src/main/java/x/G.java": f"package x; class G {{ boolean can({params}) {{ {expr} }} }}"})
    model = fresh_model(root)
    f, t = model.files[0], model.files[0].types[0]
    return guards.check_method(model, f, t, t.methods[0], "boolean")


_WHO = f"{_HOLDER}.getName()"


@pytest.mark.parametrize("params,expr", [
    ("Jwt jwt", f"return {_WHO}.equals(jwt.getSubject());"),
    ("Authentication a, Jwt jwt", "return a.getName().equals(jwt.getSubject());"),
    ("OidcUser user", f"return {_WHO}.equals(user.getName());"),
    ("OAuth2User user", f"return {_WHO}.equals(user.getName());"),
    ("BearerToken t", f"return {_WHO}.equals(t.value());"),
    ("@AuthenticationPrincipal User user", f"return {_WHO}.equals(user.getUsername());"),
    ("@CurrentUser User user", f"return {_WHO}.equals(user.getUsername());"),
    ('@CurrentSecurityContext(expression = "authentication.name") String who', f"return {_WHO}.equals(who);"),
    ("Jwt jwt", f'return {_WHO}.equals(jwt.getClaims().get("sub"));'),
    ("Jwt jwt, String k", f"return {_WHO}.equals(jwt.getClaims().get(k));"),
    ("Jwt jwt", f"String s = jwt.getSubject(); return {_WHO}.equals(s);"),
    ("Object o", f"return {_WHO}.equals(((Jwt) o).getSubject());"),
    ("Jwt jwt", f"return {_WHO}.equals(subject(jwt));  }} String subject(Jwt j) {{ return j.getSubject();"),
])
def test_a_caller_object_is_not_a_request_value(tmp_path, params, expr):
    verdict, reason = _can(tmp_path, params, expr)
    assert verdict == "unknown", reason


@pytest.mark.parametrize("params,expr", [
    ('@PathVariable("id") String id', f"return {_WHO}.equals(id);"),
    ("Authentication a, MethodInvocation inv", "return a.getName().equals(inv.getArguments()[0]);"),
    ("Authentication a, Long id", "return ((JwtAuthenticationToken) a).getName().equals(id);"),
])
def test_a_path_value_or_argument_is_still_a_request_value(tmp_path, params, expr):
    verdict, reason = _can(tmp_path, params, expr)
    assert verdict == "may_deny", reason


@pytest.mark.parametrize("params,expr", [
    ("HttpServletRequest r", f'return {_WHO}.equals(r.getHeader("X-User"));'),
    ("HttpServletRequest r", f'return {_WHO}.equals(r.getHeaders("X-User").nextElement());'),
    ("ServerWebExchange x", f'return {_WHO}.equals(x.getRequest().getHeaders().getFirst("X-User"));'),
    ('@RequestHeader("X-User") String u', f"return {_WHO}.equals(u);"),
    ("@RequestHeader Map<String, String> h", f'return {_WHO}.equals(h.get("x-user"));'),
    ("HttpHeaders h", f'return {_WHO}.equals(h.getFirst("x-user"));'),
    ("HttpServletRequest r", f'return {_WHO}.equals(r.getSession().getAttribute("user"));'),
    ("HttpServletRequest r", f'return {_WHO}.equals((String) r.getSession(false).getAttribute("user"));'),
    ("HttpSession s", f'return {_WHO}.equals(s.getAttribute("user"));'),
    ('@SessionAttribute("user") String u', f"return {_WHO}.equals(u);"),
    ("HttpServletRequest r", f'return {_WHO}.equals(r.getAttribute("user"));'),
    ("HttpServletRequest r", f"return {_WHO}.equals(r.getCookies()[0].getValue());"),
    ('@CookieValue("u") String u', f"return {_WHO}.equals(u);"),
    ("HttpServletRequest r", f'return {_WHO}.equals(WebUtils.getSessionAttribute(r, "user"));'),
    ("HttpServletRequest r", f'return {_WHO}.equals(WebUtils.getCookie(r, "u").getValue());'),
    ("HttpServletRequest r", f'return {_WHO}.equals(String.valueOf(r.getHeader("X-User")));'),
    ("HttpServletRequest r", f'return {_WHO}.equals(Optional.ofNullable(r.getHeader("X-User")).orElse(""));'),
    ("HttpServletRequest r", f'String u = r.getHeader("X-User"); return {_WHO}.equals(u);'),
    ("HttpServletRequest r", f'return owns(r.getHeader("X-User"));  }} boolean owns(String u) {{ return {_WHO}.equals(u);'),
    ("Authentication a, HttpServletRequest r", f'return Objects.equals(a.getName(), r.getHeader("X-User"));'),
])
def test_a_header_or_session_value_is_not_ownership_evidence(tmp_path, params, expr):
    verdict, reason = _can(tmp_path, params, expr)
    assert verdict == "unknown", reason


@pytest.mark.parametrize("params,expr", [
    ("HttpServletRequest r", f'return {_WHO}.equals(r.getParameter("user"));'),
    ("HttpServletRequest r", f'return {_WHO}.equals(r.getPathInfo().substring(1));'),
    ('@RequestParam("user") String u', f"return {_WHO}.equals(u);"),
])
def test_a_parameter_or_path_value_still_counts(tmp_path, params, expr):
    verdict, reason = _can(tmp_path, params, expr)
    assert verdict == "may_deny", reason


@pytest.mark.parametrize("params,expr,others", [
    ("Optional<Jwt> j", f"return {_WHO}.equals(j.get().getSubject());", {}),
    ("DecodedJWT j", f"return {_WHO}.equals(j.getSubject());", {}),
    ("Claims j", f"return {_WHO}.equals(j.getSubject());", {}),
    ("AppUser u", f"return {_WHO}.equals(u.getUsername());",
     {"AppUser": "class AppUser implements UserDetails { String n; }"}),
    ("Admin u", f"return {_WHO}.equals(u.getUsername());",
     {"AppUser": "class AppUser implements UserDetails { }", "Admin": "class Admin extends AppUser { }"}),
])
def test_a_parameter_that_is_a_caller_by_its_supertype_is_not_a_request_value(tmp_path, params, expr, others):
    files = {"G": f"class G {{ boolean can({params}) {{ {expr} }} }}", **others}
    write_tree(tmp_path, {f"src/main/java/x/{k}.java": f"package x;\n{v}" for k, v in files.items()})
    model = fresh_model(tmp_path)
    f, t = next((f, t) for f in model.files for t in f.types if t.name == "G")
    verdict, reason = guards.check_method(model, f, t, t.methods[0], "boolean")
    assert verdict == "unknown", reason
