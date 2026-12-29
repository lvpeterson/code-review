import pytest
from javaengine_util import write_tree, fresh_model
from checks.auth import check_missing_auth_indicator
from checks.javaengine import auth_jaxrs, routes_jaxrs, rules_auth
from core.models import Route


def pom(*arts):
    return "<project><dependencies>" + "".join(
        "<dependency><groupId>{}</groupId><artifactId>{}</artifactId></dependency>".format(*a.split(":")) for a in arts) + "</dependencies></project>"


Q = pom("io.quarkus:quarkus-rest", "io.quarkus:quarkus-oidc")
Q_NOSEC = pom("io.quarkus:quarkus-rest")
Q_CLIENT = pom("io.quarkus:quarkus-rest", "io.quarkus:quarkus-oidc-client")
JERSEY = pom("org.glassfish.jersey.containers:jersey-container-servlet")
RESTEASY = pom("org.jboss.resteasy:resteasy-core")
# a web.xml is only certainly deployed from a war
JERSEY_WAR = JERSEY.replace("<project>", "<project><packaging>war</packaging>")
RESTEASY_WAR = RESTEASY.replace("<project>", "<project><packaging>war</packaging>")
IMP = "package x; import jakarta.ws.rs.*; import jakarta.annotation.security.*;\n"
RES = '@Path("/r") class R { @RolesAllowed("admin") @POST public void a() {} @GET public void open() {} @PermitAll @GET @Path("/p") public void p() {} }\n'
APP = "src/main/resources/application.properties"
PERM = "quarkus.http.auth.permission.a.paths=%s\nquarkus.http.auth.permission.a.policy=%s\n"
WEB = "src/main/webapp/WEB-INF/web.xml"
ROLE_XML = ("<web-app><context-param><param-name>resteasy.role.based.security</param-name>"
            "<param-value>%s</param-value></context-param></web-app>")


def run(root, src=RES, build=Q, extra=None):
    write_tree(root, {"pom.xml": build, "src/main/java/x/R.java": IMP + src, **(extra or {})})
    m = fresh_model(root)
    rs = routes_jaxrs.discover(m)
    fs = rules_auth.check(m, rs)
    return {r.handler_name: r.meta["auth"] for r in rs}, fs


def states(auth):
    return {k: v["state"] for k, v in auth.items()}


def ids(fs, check_id):
    return [f for f in fs if f.check_id == check_id]


def test_enforced_annotations(tmp_path):
    auth, fs = run(tmp_path)
    assert states(auth) == {"a": "protected", "open": "unprotected", "p": "public"}
    assert not ids(fs, "JAVA-AUTHZ-003")


def test_unenforced_and_undecided_runtimes(tmp_path):
    off = {WEB: ROLE_XML % "false"}
    auth, fs = run(tmp_path / "a", build=RESTEASY_WAR, extra=off)
    assert auth["a"]["state"] == "unprotected" and len(ids(fs, "JAVA-AUTHZ-003")) == 1
    auth, fs = run(tmp_path / "q", build=Q_NOSEC)
    assert auth["a"]["state"] == "unknown" and not ids(fs, "JAVA-AUTHZ-003")
    auth, fs = run(tmp_path / "b", build=JERSEY)
    assert auth["a"]["state"] == "unknown" and "RolesAllowedDynamicFeature" in auth["a"]["reason"]
    # register(R.class) added to the brief's App: a ResourceConfig that registers only a feature does
    # not serve R, so route discovery (Task 9) leaves the path unresolved and the route unknown
    reg = "class App extends ResourceConfig { App() { register(R.class); register(RolesAllowedDynamicFeature.class); } }"
    assert run(tmp_path / "c", RES + reg, JERSEY)[0]["a"]["state"] == "protected"
    cond = reg.replace("register(Roles", "if (x) register(Roles")
    assert run(tmp_path / "d", RES + cond, JERSEY)[0]["a"]["state"] == "unknown"


def test_enforcement_forms(tmp_path):
    def state(name, src, build=JERSEY, extra=None):
        write_tree(tmp_path / name, {"pom.xml": build, "src/main/java/x/R.java": IMP + src, **(extra or {})})
        return auth_jaxrs.enforcement(fresh_model(tmp_path / name), "")[0]

    assert state("on", RES, RESTEASY_WAR, {WEB: ROLE_XML % "true"}) == "on"
    assert state("jersey_true", RES, JERSEY_WAR, {WEB: ROLE_XML % "true"}) == "unknown"
    assert state("dw", "import io.dropwizard.core.Application; class A extends Application<C> {"
                 " public void run(C c, Environment env) { env.jersey().register(RolesAllowedDynamicFeature.class); } }",
                 pom("io.dropwizard:dropwizard-core")) == "on"
    one = "class A extends ResourceConfig { A() { register(new RolesAllowedDynamicFeature()); } }"
    assert state("inst", one) == "on"
    assert state("two", one + " class B extends ResourceConfig { B() { packages(\"x\"); } }") == "unknown"
    assert state("early", "class A extends ResourceConfig { A(boolean x) { if (x) return;"
                 " register(RolesAllowedDynamicFeature.class); } }") == "unknown"
    assert state("profile", '@Profile("p") ' + one) == "unknown"
    assert state("built", one + " class M { void m() { serve(new ResourceConfig()); } }") == "unknown"


def test_interface_security_annotations_do_not_protect(tmp_path):
    src = '@Path("/i") interface Api { @RolesAllowed("admin") @GET void x(); }\nclass Impl implements Api { public void x() {} }'
    auth, _ = run(tmp_path, src)
    assert auth["x"]["state"] == "unknown" and "interface" in auth["x"]["reason"]


def test_class_annotation_override_superclass_and_conflict(tmp_path):
    src = ('@Path("/c") @DenyAll class C { @GET public void deny() {} @PermitAll @POST public void open() {} '
           '@PermitAll @DenyAll @PUT public void both() {} }\n'
           'abstract class Base { @RolesAllowed("x") public void inherited() {} }\n'
           '@Path("/d") class D extends Base { @GET public void inherited() {} }')
    # class-level @DenyAll alone is unknown: a Task 9 ruling that overrides the brief's "protected"
    assert states(run(tmp_path, src)[0]) == {"deny": "unknown", "open": "public", "both": "unknown", "inherited": "unknown"}


def test_annotation_values_and_lookalikes(tmp_path):
    src = ('@Path("/v") class V { @RolesAllowed("**") @GET public void any() {} @RolesAllowed({}) @POST public void none() {} '
           '@RolesAllowed(Other.ROLE) @PUT public void other() {} @DenyAll @DELETE public void deny() {} }')
    assert set(states(run(tmp_path / "a", src)[0]).values()) == {"protected"}
    fake = "package x; import jakarta.ws.rs.*; import com.example.sec.RolesAllowed;\n"
    write_tree(tmp_path / "b", {"pom.xml": Q, "src/main/java/x/R.java": fake + '@Path("/f") class F { @RolesAllowed("a") @GET public void x() {} }'})
    m = fresh_model(tmp_path / "b")
    rs = routes_jaxrs.discover(m)
    rules_auth.check(m, rs)
    assert rs[0].meta["auth"]["state"] == "unknown"


def test_sub_resource_annotations_never_prove_protection(tmp_path):
    src = ('@Path("/s") @RolesAllowed("x") class S { @Path("a") public Sub a() { return new Sub(); } }\n'
           '@Path("/t") class T { @Path("b") public Sub2 b() { return new Sub2(); } }\n'
           'class Sub { @GET public void one() {} }\nclass Sub2 { @GET public void two() {} @RolesAllowed("x") @POST public void three() {} }')
    assert states(run(tmp_path, src)[0]) == {"one": "unknown", "two": "unprotected", "three": "unknown"}


def test_quarkus_config_layers(tmp_path):
    app = APP
    assert states(run(tmp_path / "a", extra={app: PERM % ("/*", "authenticated")})[0]) == {"a": "protected", "open": "protected", "p": "protected"}
    assert run(tmp_path / "b", extra={app: PERM % ("/*", "permit")})[0]["a"]["state"] == "protected"
    deny = "quarkus.security.jaxrs.deny-unannotated-endpoints=true\n"
    assert run(tmp_path / "c", extra={app: deny})[0]["open"]["state"] == "protected"
    assert run(tmp_path / "d", extra={app: "quarkus.security.jaxrs.deny-unannotated-endpoints=${X}\n"})[0]["open"]["state"] == "unknown"


def test_quarkus_default_roles_and_bare_classes(tmp_path):
    roles = "quarkus.security.jaxrs.default-roles-allowed=user\n"
    assert run(tmp_path / "a", PLAIN, extra={APP: roles})[0]["open"]["state"] == "protected"
    assert run(tmp_path / "b", PLAIN, extra={APP: "%prod-eu." + roles})[0]["open"]["state"] != "protected"
    other = "quarkus.security.default-roles-allowed=user\n"
    assert run(tmp_path / "c", PLAIN, extra={APP: other})[0]["open"]["state"] == "unknown"
    deny = "quarkus.security.jaxrs.deny-unannotated-endpoints=true\n"
    assert run(tmp_path / "d", PLAIN, extra={APP: deny})[0]["open"]["state"] == "unknown"


def test_quarkus_full_path(tmp_path):
    perm = PERM % ("/base/r", "authenticated")
    root = "quarkus.http.root-path=/base\n"
    assert run(tmp_path / "a", PLAIN, extra={APP: root + perm})[0]["open"]["state"] == "protected"
    assert run(tmp_path / "b", PLAIN, extra={APP: perm})[0]["open"]["state"] == "unprotected"
    assert run(tmp_path / "c", PLAIN, extra={APP: "%prod.quarkus.http.root-path=/other\n" + perm})[0]["open"]["state"] != "protected"
    both = "quarkus.rest.path=/base\n" + perm
    app = '@ApplicationPath("/base") class A extends Application {}\n'
    assert run(tmp_path / "d", app + PLAIN, extra={APP: both})[0]["open"]["state"] == "unknown"
    yml = {"src/main/resources/application.yaml": "quarkus:\n  rest:\n    path: /base\n", APP: perm}
    assert run(tmp_path / "e", PLAIN, extra=yml)[0]["open"]["state"] != "protected"
    env = {"Dockerfile": "ENV QUARKUS_REST_PATH=/x\n", APP: PERM % ("/r", "authenticated")}
    assert run(tmp_path / "f", PLAIN, extra=env)[0]["open"]["state"] == "unknown"
    dotenv = {".env": "quarkus.rest.path=/x\n", APP: PERM % ("/r", "authenticated")}
    assert run(tmp_path / "g", PLAIN, extra=dotenv)[0]["open"]["state"] == "unknown"
    cut = {APP: "quarkus.arc.exclude-types=x.AuthFilter\n"}
    assert run(tmp_path / "h", PLAIN + FILTER % ("@Provider", CHECK), extra=cut)[0]["open"]["state"] == "unknown"


def test_quarkus_head_and_client_extension(tmp_path):
    get_only = PERM % ("/r", "authenticated") + "quarkus.http.auth.permission.a.methods=GET\n"
    assert run(tmp_path / "a", PLAIN, extra={APP: get_only})[0]["open"]["state"] == "protected"
    auth, _ = run(tmp_path / "b", build=Q_CLIENT, extra={APP: PERM % ("/*", "authenticated")})
    assert set(states(auth).values()) == {"unknown"}


FILTER = "%s class AuthFilter implements ContainerRequestFilter { public void filter(ContainerRequestContext c) { %s } }\n"
PLAIN = '@Path("/r") class R { @GET public void open() {} }\n'
CHECK = "if (c.getSecurityContext().getUserPrincipal() == null) { c.abortWith(r); return; }"


@pytest.mark.parametrize("ann,body,want,f2", [
    ("@Provider", 'if (c.getHeaderString("Authorization") == null) c.abortWith(r);', "unknown", 0),
    ("@Provider", "if (c.getSecurityContext().getUserPrincipal() == null) { c.abortWith(r); return; }", "protected", 0),
    ("@Provider", "if (c.getSecurityContext().getUserPrincipal() == null && strict) { c.abortWith(r); }", "unknown", 0),
    ("@Provider", 'log.info(c.getHeaderString("Authorization"));', "unprotected", 1),
    ("", "c.abortWith(r);", "unprotected", 0),
])
def test_request_filters(tmp_path, ann, body, want, f2):
    auth, fs = run(tmp_path, PLAIN + FILTER % (ann, body))
    assert auth["open"]["state"] == want, auth["open"]
    assert len([f for f in fs if f.check_id == "JAVA-AUTHZ-002"]) == f2


@pytest.mark.parametrize("body,want", [
    ("var sc = c.getSecurityContext(); if (sc == null || sc.getUserPrincipal() == null) c.abortWith(r);", "protected"),
    ("if (open(c)) return; " + CHECK, "unknown"),
    ("if (c.getSecurityContext().getUserPrincipal() == null) { if (x) return; c.abortWith(r); }", "unknown"),
    ("c.setSecurityContext(fake); " + CHECK, "unknown"),
    ("if (c.getSecurityContext().getUserPrincipal() != null) return; if (x) c.abortWith(r);", "unknown"),
    ('if (c.getCookies().get("session") == null) c.abortWith(r);', "unknown"),
])
def test_filter_principal_form(tmp_path, body, want):
    assert run(tmp_path, PLAIN + FILTER % ("@Provider", body))[0]["open"]["state"] == want


def test_filter_registration_certainty(tmp_path):
    f = FILTER % ("", CHECK)
    app = "class App extends ResourceConfig { App() { register(R.class); register(AuthFilter.class); } }\n"
    assert run(tmp_path / "a", PLAIN + f + app, JERSEY)[0]["open"]["state"] == "protected"
    cond = app.replace("register(Auth", "if (x) register(Auth")
    assert run(tmp_path / "b", PLAIN + f + cond, JERSEY)[0]["open"]["state"] == "unknown"
    dyn = ("class D implements DynamicFeature { public void configure(ResourceInfo i, FeatureContext c) "
           "{ c.register(AuthFilter.class); } }\n")
    assert run(tmp_path / "c", PLAIN + f + dyn)[0]["open"]["state"] == "unknown"
    assert run(tmp_path / "d", PLAIN + FILTER % ("@Provider", CHECK), JERSEY)[0]["open"]["state"] == "unknown"
    plain_app = "class App extends Application {}\n"
    got = run(tmp_path / "e", PLAIN + FILTER % ("@Provider", CHECK) + plain_app, JERSEY)[0]
    assert got["open"]["state"] == "protected"
    gated = FILTER % ('@Provider @IfBuildProfile("prod")', CHECK)
    assert run(tmp_path / "f", PLAIN + gated)[0]["open"]["state"] == "unknown"
    ext = "class App extends ResourceConfig { App() { register(R.class); register(OauthTokenFilter.class); } }\n"
    assert run(tmp_path / "g", PLAIN + ext, JERSEY)[0]["open"]["state"] == "unknown"


def test_name_binding_needs_every_binding(tmp_path):
    body = "if (c.getSecurityContext().getUserPrincipal() == null) { c.abortWith(r); return; }"
    src = ('@NameBinding @interface Secured {}\n@NameBinding @interface Audit {}\n' + FILTER % ("@Provider @Secured @Audit", body)
           + '@Path("/r") class R { @Secured @Audit @GET public void both() {} @Secured @POST public void one() {} @PUT public void none() {} }')
    got = states(run(tmp_path, src)[0])
    # `Secured` is also the name of a Spring annotation, which the annotation layer cannot evaluate
    assert got["both"] == "protected" and got["none"] == "unprotected" and got["one"] != "protected"


@pytest.mark.parametrize("ret,body,want", [
    ("Uni<Response>", "return check(c);", "unknown"),
    ("Optional<Response>", "if (c.getSecurityContext().getUserPrincipal() == null) return Optional.of(r); return Optional.empty();", "unknown"),
    ("Response", "return null;", "unprotected"),
    ("void", 'log.info("token");', "unprotected"),
])
def test_server_request_filter(tmp_path, ret, body, want):
    src = PLAIN + "class Auth { @ServerRequestFilter public %s check(ContainerRequestContext c) { %s } }\n" % (ret, body)
    auth, _ = run(tmp_path, src)
    assert auth["open"]["state"] == want, auth["open"]


def test_jaxrs_roles_allowed_is_not_a_spring_finding(tmp_path):
    _, fs = run(tmp_path, build=Q)
    assert all("EnableMethodSecurity" not in f.description for f in fs)


def test_auth001_does_not_skip_an_unresolved_route():
    kept = Route(path="/a", methods=["GET"], handler_name="a", file="A.java", line=1,
                 auth_decorators=["RolesAllowed"], explicit_access="PermitAll")
    skipped = Route(path="/b", methods=["GET"], handler_name="b", file="A.java", line=2,
                    auth_decorators=["RolesAllowed"])
    kept.meta["auth_unresolved"] = "differs"
    got = check_missing_auth_indicator([kept, skipped], {"RolesAllowed"})
    assert [f.route.handler_name for f in got] == ["a"]


EJB_RES = '%s@Path("/r") class R { @RolesAllowed("a") @GET public void a() {} }\n'
OFF = {WEB: ROLE_XML % "false"}


@pytest.mark.parametrize("head", [
    "import jakarta.ejb.Stateless;\n@Stateless ",
    "import javax.ejb.Singleton;\n@Singleton ",
    "import jakarta.ejb.*;\n@Stateful ",
    "@jakarta.ejb.Stateless ",
])
def test_ejb_resource_enforcement_is_never_off(tmp_path, head):
    auth, fs = run(tmp_path, EJB_RES % head, RESTEASY_WAR, OFF)
    assert auth["a"]["state"] == "unknown" and "EJB" in auth["a"]["reason"]
    assert not ids(fs, "JAVA-AUTHZ-003")


def test_ejb_on_the_resource_subclass_and_beside_a_plain_resource(tmp_path):
    src = ('import jakarta.ejb.Stateless;\nclass Base { @RolesAllowed("a") @GET public void a() {} }\n'
           '@Stateless @Path("/r") class R extends Base {}\n')
    auth, fs = run(tmp_path / "a", src, RESTEASY_WAR, OFF)
    assert auth["a"]["state"] == "unknown" and not ids(fs, "JAVA-AUTHZ-003")
    src = EJB_RES % "import jakarta.ejb.Stateless;\n@Stateless " \
        + '@Path("/s") class S { @RolesAllowed("a") @GET public void b() {} }\n'
    auth, fs = run(tmp_path / "b", src, RESTEASY_WAR, OFF)
    assert auth["b"]["state"] == "unprotected" and len(ids(fs, "JAVA-AUTHZ-003")) == 1
    assert "on b " in ids(fs, "JAVA-AUTHZ-003")[0].description


def test_cdi_singleton_is_not_an_ejb(tmp_path):
    auth, fs = run(tmp_path, EJB_RES % "import jakarta.inject.Singleton;\n@Singleton ", RESTEASY_WAR, OFF)
    assert auth["a"]["state"] == "unprotected" and len(ids(fs, "JAVA-AUTHZ-003")) == 1


BOOT = pom("org.springframework.boot:spring-boot-starter-web", "org.jboss.resteasy:resteasy-spring-boot-starter")
BOOT_WAR = BOOT.replace("<project>", "<project><packaging>war</packaging>")


@pytest.mark.parametrize("build,value", [(BOOT, "true"), (BOOT, "false"), (BOOT_WAR, "true"), (BOOT_WAR, "false")])
def test_web_xml_enforcement_needs_a_war_deployment(tmp_path, build, value):
    write_tree(tmp_path, {"pom.xml": build, "src/main/java/x/R.java": IMP + EJB_RES % "",
                          WEB: ROLE_XML % value})
    m = fresh_model(tmp_path)
    rs = routes_jaxrs.discover(m)
    fs = rules_auth.check(m, rs)
    assert rs[0].meta["auth"]["state"] == "unknown" and not ids(fs, "JAVA-AUTHZ-003")
    assert any("web.xml is ignored" in n for n in m.notes) == (build == BOOT)


def test_web_xml_of_a_war_counts(tmp_path):
    war = RESTEASY.replace("<project>", "<project><packaging>war</packaging>")
    assert run(tmp_path, EJB_RES % "", war, {WEB: ROLE_XML % "true"})[0]["a"]["state"] == "protected"


def test_authz003_needs_a_restricting_annotation(tmp_path):
    src = '@Path("/r") class R { @PermitAll @GET public void p() {} }\n'
    assert not ids(run(tmp_path / "a", src, RESTEASY_WAR, OFF)[1], "JAVA-AUTHZ-003")
    fs = run(tmp_path / "b", src.replace("@PermitAll", "@DenyAll"), RESTEASY_WAR, OFF)[1]
    assert len(ids(fs, "JAVA-AUTHZ-003")) == 1
