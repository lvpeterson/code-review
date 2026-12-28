import pytest
from javaengine_util import write_tree, fresh_model
from checks.javaengine import guards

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
    g = guard(tmp_path, body, extra="void helper() { int x = 1; } void strict() { if (x) throw new RuntimeException(); } void loop() { loop(); }")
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
    ("class A implements AuthorizationManager<Ctx>", "public AuthorizationDecision check(Supplier<Authentication> a, Ctx c)", "return new AuthorizationDecision(ok);", "may_deny"),
    ("class A implements AuthorizationManager<Ctx>", "public AuthorizationDecision check(Supplier<Authentication> a, Ctx c)", "return new AuthorizationDecision(a.get().isAuthenticated());", "unknown"),
    ("class V implements AccessDecisionVoter<Object>", "public int vote(Authentication a, Object o, Collection<X> c)", "return ACCESS_GRANTED;", "never_denies"),
    ("class P implements PermissionEvaluator", "public boolean hasPermission(Authentication a, Object o, Object p)", "return false;", "may_deny"),
])
def test_other_kinds(tmp_path, head, sig, body, want):
    assert guard(tmp_path, body, head=head, sig=sig).verdict == want

def test_partial_method_is_unknown_and_abstract_base_is_found(tmp_path):
    assert guard(tmp_path / "a", "int q = ((( ;\n chain.doFilter(req, res);").verdict == "unknown"
    write_tree(tmp_path / "b", {"src/main/java/x/G.java":
        "package x; abstract class Base extends OncePerRequestFilter { protected void doFilterInternal(HttpServletRequest a, "
        "HttpServletResponse b, FilterChain chain) { chain.doFilter(a, b); } } class LoginFilter extends Base { }"})
    got = {g.name: g.verdict for g in guards.discover(fresh_model(tmp_path / "b"))}
    assert got["LoginFilter"] == "never_denies"
