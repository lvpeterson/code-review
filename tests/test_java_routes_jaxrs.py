from javaengine_util import write_tree, fresh_model
from checks.javaengine import routes_jaxrs

IMP = "package x; import jakarta.ws.rs.*;\n"


def routes(root, src, extra=None):
    write_tree(root, {"src/main/java/x/R.java": IMP + src, **(extra or {})})
    return routes_jaxrs.discover(fresh_model(root))


def shape(rs):
    return sorted((r.path, tuple(r.methods), r.handler_name) for r in rs)


def test_paths_verbs_templates_and_params(tmp_path):
    rs = routes(tmp_path, '@ApplicationPath("/api") class App extends Application {}\n@HttpMethod("PURGE") @interface PURGE {}\n'
                '@Path("items") class R { @GET @Path("{id: [0-9]+}") Object one(@PathParam("id") long id, @QueryParam("q") String q) { return 1; }\n'
                ' @PURGE void purge() {} @POST @Produces("text/html") void page(Item body) {} }')
    assert shape(rs) == [("/api/items", ("POST",), "page"), ("/api/items", ("PURGE",), "purge"), ("/api/items/{id}", ("GET",), "one")]
    by = {r.handler_name: r for r in rs}
    assert by["one"].path_variable_binding_names == ["id"] and by["one"].extra_param_names == ["q"]
    assert by["one"].meta["api_surface"] and not by["page"].meta["api_surface"] and by["page"].extra_param_names == ["body"]
    assert by["one"].meta["path_template"] == "/api/items/{id: [0-9]+}"


def test_annotation_inheritance_is_all_or_nothing(tmp_path):
    rs = routes(tmp_path, '@Path("/a") interface Api { @GET @Path("/x") void x(); @POST @Path("/y") void y(); }\n'
                          'class Impl implements Api { public void x() {} @Produces("text/plain") public void y() {} }')
    assert shape(rs) == [("/a/x", ("GET",), "x")]


def test_sub_resource_locators_cycles_and_unresolved(tmp_path):
    rs = routes(tmp_path, '@Path("/o") class R { @Path("{id}/lines") Lines lines() { return new Lines(); } @Path("ext") ext.Other other() { return null; } }\n'
                          'class Lines { @GET void list() {} @Path("self") Lines self() { return this; } }')
    got = shape(rs)
    assert ("/o/{id}/lines", ("GET",), "list") in got and len([g for g in got if g[0] == "<unresolved>"]) == 1


def test_clients_and_foreign_path_annotations_are_not_resources(tmp_path):
    assert routes(tmp_path / "a", '@RegisterRestClient @Path("/c") interface Client { @GET void g(); } class Impl implements Client { public void g() {} }') == []
    write_tree(tmp_path / "b", {"src/main/java/x/R.java": 'package x; import retrofit2.http.Path; @Path("/z") class R { @GET void g() {} }'})
    assert routes_jaxrs.discover(fresh_model(tmp_path / "b")) == []


def test_prefixes(tmp_path):
    src = '@Path("/r") class R { @GET void g() {} }'
    rs = routes(tmp_path / "a", src, {"src/main/resources/application.properties": "quarkus.http.root-path=/root\nquarkus.rest.path=/v1\n"})
    assert (rs[0].path, rs[0].meta["security_path"]) == ("/root/v1/r", "/v1/r")
    rs = routes(tmp_path / "b", src + '\n@ApplicationPath("/one") class A extends Application {}\n@ApplicationPath("/two") class B extends Application {}')
    assert sorted(r.path for r in rs) == ["/one/r", "/two/r"]
    assert all(r.meta["path_unresolved"] for r in rs)
    rs = routes(tmp_path / "c", src + '\n@ApplicationPath(Ext.P) class A extends Application {}')
    assert rs[0].meta["path_unresolved"] is True
    rs = routes(tmp_path / "d", src, {"src/main/webapp/WEB-INF/web.xml":
        "<web-app><servlet><servlet-name>j</servlet-name><servlet-class>org.glassfish.jersey.servlet.ServletContainer</servlet-class></servlet>"
        "<servlet-mapping><servlet-name>j</servlet-name><url-pattern>/rest/*</url-pattern></servlet-mapping></web-app>"})
    assert rs[0].path == "/rest/r" and "path_unresolved" not in rs[0].meta


def test_partial_supplier_marks_the_route_partial(tmp_path):
    rs = routes(tmp_path, 'class Impl extends Base {}', {"src/main/java/x/Base.java":
        IMP + '@Path("/b")\nabstract class Base {\n  @GET public void ok() {}\n  @POST public void bad() { int q = ((( ; }\n}\n'})
    assert {r.handler_name: r.meta["partial"] for r in rs if r.handler_name in ("ok", "bad")}.get("bad", True) is True


def test_security_annotations_follow_method_over_class(tmp_path):
    rs = routes(tmp_path, '@RolesAllowed("a") @Path("/s") class R { @GET @Path("c") void c() {} @PermitAll @GET @Path("m") void m() {} }')
    by = {r.handler_name: r for r in rs}
    assert by["c"].auth_decorators == ["RolesAllowed"] and by["c"].explicit_access is None
    assert by["m"].auth_decorators == ["PermitAll"] and by["m"].explicit_access == "PermitAll"


def test_get_classes_decides_the_application(tmp_path):
    rs = routes(tmp_path, '@Path("/r") class R { @GET void g() {} } @Path("/s") class S { @GET void s() {} }\n'
                          '@ApplicationPath("/one") class A extends Application { public Set<Class<?>> getClasses() { return Set.of(R.class); } }\n'
                          '@ApplicationPath("/two") class B extends Application { public Set<Class<?>> getClasses() { return Set.of(S.class); } }')
    assert shape(rs) == [("/one/r", ("GET",), "g"), ("/two/s", ("GET",), "s")]
    assert not any(r.meta.get("path_unresolved") for r in rs)


def test_unseen_implementations_and_verbs_are_listed(tmp_path):
    rs = routes(tmp_path / "a", '@Path("/a") abstract class Base { @GET void g() {} }\n'
                                '@Path("/v") class R { @PROPFIND void p() {} @PATCH void q() {} }')
    by = {r.handler_name: r for r in rs}
    assert by["g"].meta["path_unresolved"] and by["p"].meta["methods_unresolved"] and by["q"].methods == ["PATCH"]
    rs = routes(tmp_path / "b", 'class Impl implements ext.Api { @GET public void g() {} }')
    assert [(r.path, r.meta["path_unresolved"]) for r in rs] == [("<unresolved>", True)]
    rs = routes(tmp_path / "c", '@Path("/k") interface Api { @GET void g(); }', {"src/main/kotlin/x/I.kt": "class I"})
    assert shape(rs) == [("/k", ("GET",), "g")] and rs[0].meta["path_unresolved"]


def test_deployment_built_in_code_leaves_the_prefix_unknown(tmp_path):
    rs = routes(tmp_path, '@Path("/r") class R { @GET void g() {} }\n'
                          'class Main { void main() { GrizzlyHttpServerFactory.createHttpServer(uri, config); } }')
    assert rs[0].meta["path_unresolved"] is True


def test_overloads_are_not_overrides(tmp_path):
    rs = routes(tmp_path, 'class Base { @GET @Path("s") public void get(String id) {} }\n'
                          '@Path("/o") class R extends Base { @RolesAllowed("a") public void get(UUID id) {} }')
    assert [(r.path, r.auth_decorators) for r in rs] == [("/o/s", [])]


def test_an_override_does_not_lose_the_inherited_route(tmp_path):
    rs = routes(tmp_path, '@Path("/a") interface Api { @GET @Path("/x/{i}") void x(@PathParam("i") int i); '
                          '@GET @Path("/y") void y(); }\n'
                          'class Impl implements Api { public void x(@PathParam("i") int i) {} @SQL public void y() {} }')
    by = {r.handler_name: r for r in rs}
    assert (by["x"].path, by["x"].meta["path_unresolved"]) == ("/a/x/{i}", True)
    assert (by["y"].path, by["y"].methods) == ("/a/y", ["GET"])
