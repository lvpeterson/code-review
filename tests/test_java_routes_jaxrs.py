import pytest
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


OUT = "endpoint declared in a type outside the scan"
DIFF = "security annotations differ across an override"
RS = "package x; import jakarta.ws.rs.*; import jakarta.ws.rs.core.*; import jakarta.annotation.security.*;\n"


def java(root, src, extra=None):
    write_tree(root, {"src/main/java/x/R.java": RS + src, **(extra or {})})
    return routes_jaxrs.discover(fresh_model(root))


def outside(rs):
    return sorted((r.handler_name, r.path, r.meta["path_unresolved"], r.meta["auth_unresolved"]) for r in rs)


def test_locator_chains_to_one_handler_stay_apart(tmp_path):
    rs = java(tmp_path, '@ApplicationPath(Ext.P) class App extends Application {}\n'
                        '@Path("/r") class R { @RolesAllowed("admin") @Path("admin") Sub admin() { return new Sub(); } '
                        '@Path("public") Sub open() { return new Sub(); } }\nclass Sub { @GET public void list() {} }')
    assert sorted(r.meta["locators"] for r in rs) == [[("x.R", "admin")], [("x.R", "open")]]


def test_overloaded_locators_and_handlers_on_one_line_stay_apart(tmp_path):
    rs = java(tmp_path / "a", '@Path("/r") class R { @Path(Ext.A) Sub s() { return new Sub(); } @Path(Ext.B) Sub s(@QueryParam("q") String q) { return new Sub(); } }\n'
                              'class Sub { @GET public void list() {} }')
    assert len(rs) == 2
    rs = java(tmp_path / "b", '@Path("/r") class R { @GET public void a(@QueryParam("q") String q) {} @GET public void a(@QueryParam("q") int q) {} }')
    assert len(rs) == 2


def test_generated_interface_impl_without_path_is_listed(tmp_path):
    rs = java(tmp_path, 'class PetsImpl implements gen.PetsApi { @Override public Object list() { return 1; } '
                        'public String toString() { return ""; } private void helper() {} }')
    assert outside(rs) == [("list", "<unresolved>", True, OUT)]


def test_external_superclass_of_a_path_class_is_listed(tmp_path):
    rs = java(tmp_path / "a", '@Path("/users") class Users extends com.lib.CrudResource<String> {}')
    assert outside(rs) == [("<inherited>", "<unresolved>", True, OUT)]
    assert rs[0].methods == ["GET", "POST", "PUT", "DELETE", "PATCH"] and rs[0].meta["methods_unresolved"]
    rs = java(tmp_path / "b", '@Path("/pets") class PetsImpl implements gen.PetsApi { @Override public Object list() { return 1; } }')
    assert outside(rs) == [("<inherited>", "<unresolved>", True, OUT), ("list", "<unresolved>", True, OUT)]


def test_external_abstract_base_and_mixed_methods_are_listed(tmp_path):
    rs = java(tmp_path / "a", 'class Users extends com.lib.CrudResource { @Override public Object list() { return 1; } }')
    assert outside(rs) == [("list", "<unresolved>", True, OUT)]
    rs = java(tmp_path / "b", 'class PetsImpl implements gen.PetsApi { @Override public Object list() { return 1; }\n'
                              ' @GET @Path("z") public Object z() { return 1; } }')
    assert sorted(r.handler_name for r in rs) == ["list", "z"]


def test_an_override_with_only_a_media_type_is_still_listed(tmp_path):
    rs = java(tmp_path, 'class PetsImpl implements gen.PetsApi { @Override @Produces("text/plain") public Object list() { return 1; } }')
    assert outside(rs) == [("list", "<unresolved>", True, OUT)]


def test_jdk_and_provider_supertypes_are_not_endpoints(tmp_path):
    rs = java(tmp_path, 'class A implements java.io.Serializable, Cloneable, Comparable<A>, AutoCloseable { public void close() {} public int compareTo(A a) { return 0; } }\n'
                        'class M implements jakarta.ws.rs.ext.ExceptionMapper<Exception> { public Object toResponse(Exception e) { return 1; } }\n'
                        'class App extends Application { @Override public java.util.Set<Class<?>> getClasses() { return null; } }')
    assert rs == []


def test_context_path_keys(tmp_path):
    src = '@Path("/r") class R { @GET public void g() {} }'
    pom = lambda *deps: "<project><dependencies>" + "".join(
        "<dependency><groupId>%s</groupId><artifactId>%s</artifactId></dependency>" % tuple(d.split(":")) for d in deps) + "</dependencies></project>"
    props = "src/main/resources/application.properties"
    rs = java(tmp_path / "a", src, {props: "quarkus.servlet.context-path=/ctx\n",
                                     "pom.xml": pom("io.quarkus:quarkus-resteasy", "io.quarkus:quarkus-undertow")})
    assert (rs[0].path, rs[0].meta.get("path_unresolved")) == ("/ctx/r", None)
    rs = java(tmp_path / "b", src, {props: "server.context-path=/ctx\n",
                                     "pom.xml": pom("org.springframework.boot:spring-boot-starter-jersey")})
    assert (rs[0].path, rs[0].meta.get("path_unresolved")) == ("/ctx/r", None)


def test_profile_dependent_prefixes_are_unresolved(tmp_path):
    src = '@Path("/r") class R { @GET public void g() {} }'
    props = "src/main/resources/application.properties"
    for i, text in enumerate(["%prod.quarkus.http.root-path=/p\n", "%dev.quarkus.http.root-path=/d\n",
                              "quarkus.rest.path=/a\n%dev.quarkus.rest.path=/b\n"]):
        rs = java(tmp_path / str(i), src, {props: text})
        assert rs[0].meta["path_unresolved"], text
    rs = java(tmp_path / "f", src, {"src/main/resources/application-dev.properties": "quarkus.http.root-path=/d\n",
                                     "src/main/resources/application-prod.properties": "quarkus.http.root-path=/p\n"})
    assert rs[0].meta["path_unresolved"]


def test_security_differing_across_an_override_is_unknown(tmp_path):
    rs = java(tmp_path / "a", 'abstract class Base { @GET @Path("x") @RolesAllowed("a") public String x() { return ""; } }\n'
                              '@Path("/s") class R extends Base { @Override public String x() { return "y"; } }')
    assert [(r.auth_decorators, r.explicit_access, r.meta["auth_unresolved"]) for r in rs] == [([], None, DIFF)]
    rs = java(tmp_path / "b", 'abstract class Base<T> { @POST @PermitAll public void create(T x) {} }\n'
                              '@Path("/s") class R extends Base<Item> { @RolesAllowed("a") public void create(Item x) {} }\nclass Item {}')
    assert rs and all((r.auth_decorators, r.explicit_access, r.meta["auth_unresolved"]) == ([], None, DIFF) for r in rs)


def test_a_located_base_with_a_subclass_of_other_security_is_unknown(tmp_path):
    rs = java(tmp_path, '@Path("/r") class R { @Path("s") Base s() { return pick(); } }\n'
                        'class Base { @GET @RolesAllowed("a") public void g() {} }\n'
                        'class Sub extends Base { @Override @PermitAll public void g() {} }')
    assert rs and all((r.auth_decorators, r.meta["auth_unresolved"]) == ([], DIFF) for r in rs)


def test_equal_security_across_an_override_is_kept(tmp_path):
    rs = java(tmp_path, 'abstract class Base { @GET @RolesAllowed("a") public String x() { return ""; } }\n'
                        '@Path("/s") class R extends Base { @Override @RolesAllowed("a") public String x() { return "y"; } }')
    assert [(r.auth_decorators, r.meta.get("auth_unresolved")) for r in rs] == [(["RolesAllowed"], None)]


def test_in_repo_types_named_like_framework_types_are_entities(tmp_path):
    rs = java(tmp_path, '@Path("/r") class R { @POST public void a(Request body) {} @PUT public void b(Configuration c) {} '
                        '@GET public void g(UriInfo u, jakarta.ws.rs.core.Request q) {} }\nclass Request {} class Configuration {}')
    assert {r.handler_name: r.extra_param_names for r in rs} == {"a": ["body"], "b": ["c"], "g": []}


def test_no_path_note_is_not_emitted_for_a_listed_base(tmp_path):
    write_tree(tmp_path, {"src/main/java/x/R.java": RS + 'class Base { @GET public void g() {} }\n@Path("/s") class R extends Base {}'})
    model = fresh_model(tmp_path)
    assert [r.path for r in routes_jaxrs.discover(model)] == ["/s"]
    assert not [n for n in model.notes if "no @Path" in n]


CLASS_DIFF = "class-level security differs between the resource class and the declaring class"


def auth(rs):
    return [(r.auth_decorators, r.explicit_access, r.meta.get("auth_unresolved")) for r in rs]


def test_n2_an_unannotated_interface_keeps_the_running_methods_security(tmp_path):
    rs = java(tmp_path, '@Path("/pets") interface Api { @GET String get(); }\n'
                        'class Impl implements Api { @RolesAllowed("a") public String get() { return ""; } }')
    assert auth(rs) == [(["RolesAllowed"], None, None)]


def test_n7_an_override_that_adds_security_to_an_unannotated_base_keeps_it(tmp_path):
    rs = java(tmp_path, 'abstract class Base { @GET public void g() {} }\n'
                        '@Path("/s") class R extends Base { @Override @DenyAll public void g() {} }')
    assert auth(rs) == [(["DenyAll"], "DenyAll", None)]


def test_n7b_an_override_of_other_security_stays_unknown(tmp_path):
    rs = java(tmp_path / "m", 'abstract class Base { @GET @PermitAll public void g() {} }\n'
                              '@Path("/s") class R extends Base { @Override @DenyAll public void g() {} }')
    assert auth(rs) == [([], None, DIFF)]
    rs = java(tmp_path / "c", '@PermitAll abstract class Base { @GET public void g() {} }\n'
                              '@Path("/s") class R extends Base { @Override @DenyAll public void g() {} }')
    assert auth(rs) == [([], None, DIFF)]


def test_n9_an_unannotated_interface_keeps_the_class_security(tmp_path):
    rs = java(tmp_path, 'interface I { @GET String g(); }\n'
                        '@Path("/s") @RolesAllowed("a") class R implements I { public String g() { return ""; } }')
    assert auth(rs) == [(["RolesAllowed"], None, None)]


def test_a_located_subclass_that_differs_either_way_is_unknown(tmp_path):
    src = '@Path("/r") class R { @Path("s") Base s() { return pick(); } }\n'
    rs = java(tmp_path / "a", src + 'class Base { @GET public void g() {} }\n'
                                    'class Sub extends Base { @Override @RolesAllowed("a") public void g() {} }')
    assert rs and all(a == ([], None, DIFF) for a in auth(rs))
    rs = java(tmp_path / "b", src + 'class Base { @GET @RolesAllowed("a") public void g() {} }\n'
                                    'class Sub extends Base { @Override public void g() {} }')
    assert rs and all(a == ([], None, DIFF) for a in auth(rs))
    rs = java(tmp_path / "c", src + 'class Base { @GET public void g() {} }\n@RolesAllowed("a") class Sub extends Base {}')
    assert rs and all(a == ([], None, CLASS_DIFF) for a in auth(rs))


def test_a_locator_with_siblings_of_other_security_is_unknown(tmp_path):
    rs = java(tmp_path, '@Path("/r") class R { @Path("s") Base s() { return pick(); } }\n'
                        'abstract class Base { @GET public void g() {} }\n'
                        'class One extends Base { @Override @RolesAllowed("a") public void g() {} }\n'
                        'class Two extends Base {}')
    assert len(rs) == 2 and all(a == ([], None, DIFF) for a in auth(rs))


def test_a_locator_of_one_known_class_keeps_its_security(tmp_path):
    rs = java(tmp_path, '@Path("/r") class R { @Path("s") Sub s() { return new Sub(); } }\n'
                        'interface Api { @GET void g(); }\n'
                        'class Sub implements Api { @RolesAllowed("a") public void g() {} }')
    assert auth(rs) == [(["RolesAllowed"], None, None)]


PETS = "package x;\npublic class PetsImpl implements gen.PetsApi { @Override public String list() { return \"\"; } }\n"
IMPL = "src/main/java/x/PetsImpl.java"


def pets(root, extra=None):
    write_tree(root, {IMPL: PETS, **(extra or {})})
    model = fresh_model(root)
    return routes_jaxrs.discover(model), [n for n in model.notes if "PetsImpl" in n]


def test_n2b_an_implementation_without_a_jaxrs_import_in_a_jaxrs_module_is_listed(tmp_path):
    pom = ("<project><dependencies><dependency><groupId>io.quarkus</groupId>"
           "<artifactId>quarkus-rest</artifactId></dependency></dependencies></project>")
    rs, _ = pets(tmp_path / "a", {"pom.xml": pom})
    assert outside(rs) == [("list", "<unresolved>", True, OUT)]
    rs, _ = pets(tmp_path / "b", {"src/main/java/x/App.java": RS + "class App extends Application {}"})
    assert outside(rs) == [("list", "<unresolved>", True, OUT)]


def test_n2b_without_any_jaxrs_in_the_module_is_only_noted(tmp_path):
    rs, notes = pets(tmp_path)
    assert rs == [] and len(notes) == 1


@pytest.mark.parametrize("base,sub", [("", '@RolesAllowed("a") '), ('@PermitAll ', '@RolesAllowed("a") '),
                                      ('@RolesAllowed("a") ', "@PermitAll ")], ids=["n3b", "n3c", "n3d"])
def test_n3_class_security_of_the_resource_class_differs_from_the_declaring_class(tmp_path, base, sub):
    rs = java(tmp_path, base + 'abstract class Base { @GET public void g() {} }\n' + sub + '@Path("/s") class R extends Base {}')
    assert auth(rs) == [([], None, CLASS_DIFF)]


def test_n3_equal_class_security_or_the_methods_own_is_kept(tmp_path):
    rs = java(tmp_path / "a", '@RolesAllowed("a") abstract class Base { @GET public void g() {} }\n'
                              '@RolesAllowed("a") @Path("/s") class R extends Base {}')
    assert auth(rs) == [(["RolesAllowed"], None, None)]
    rs = java(tmp_path / "b", 'abstract class Base { @GET @DenyAll public void g() {} }\n'
                              '@RolesAllowed("a") @Path("/s") class R extends Base {}')
    assert auth(rs) == [(["DenyAll"], "DenyAll", None)]


@pytest.mark.parametrize("src", [
    '@RolesAllowed("a") abstract class Base { @GET public void g() {} }\n@Path("/s") class R extends Base {}',
    '@RolesAllowed("a") abstract class Base { @GET @Path("x") public String x() { return ""; } }\n'
    '@Path("/s") class R extends Base {}',
    '@RolesAllowed("a") class Base { @GET public void g() {} }\nclass Mid extends Base {}\n@Path("/s") class R extends Mid {}',
    '@Path("/r") class L { @Path("s") R s() { return new R(); } }\n'
    '@RolesAllowed("a") abstract class Base { @GET public void g() {} }\nclass R extends Base {}',
], ids=["b1", "rv25", "through-middle", "located"])
def test_class_security_of_a_base_over_a_bare_resource_class_is_unknown(tmp_path, src):
    write_tree(tmp_path, {"src/main/java/x/A.java": RS + src})
    model = fresh_model(tmp_path)
    assert auth(routes_jaxrs.discover(model)) == [([], None, CLASS_DIFF)]
    notes = [n for n in model.notes if CLASS_DIFF in n]
    assert len(notes) == 1 and "x.R" in notes[0] and "x.Base" in notes[0]


def test_a_located_interface_type_is_not_a_resource_class(tmp_path):
    rs = java(tmp_path, '@Path("/r") class R { @Path("s") Api s() { return new Impl(); } }\n'
                        'interface Api { @GET void g(); }\n'
                        '@RolesAllowed("a") class Impl implements Api { public void g() {} }')
    assert auth(rs) == [(["RolesAllowed"], None, None)]


ITEM = {"src/main/java/x/Item.java": "package x; public class Item {}"}


@pytest.mark.parametrize("src", [
    'abstract class Base<T> { @POST @RolesAllowed("a") public void c(T x) {} }\n'
    '@Path("/s") class R extends Base<Item> { public void c(Item x) {} }',
    'interface Api<T> { @POST @RolesAllowed("a") void c(T x); }\n'
    '@Path("/s") class R implements Api<Item> { public void c(Item x) {} }',
    'abstract class Base<T> { @POST @DenyAll public void c(T x) {} }\n'
    '@Path("/s") class R extends Base<Item> { public void c(Item x) {} }',
    '@DenyAll abstract class Base<T> { @POST public void c(T x) {} }\n'
    '@Path("/s") class R extends Base<Item> { public void c(Item x) {} }',
    'abstract class Base<T extends Number> { @POST @RolesAllowed("a") public void c(T x) {} }\n'
    '@Path("/s") class R extends Base<Integer> { public void c(Integer x) {} }',
    # accepted: a real overload cannot be told from an override here
    'abstract class Base<T> { @POST @RolesAllowed("a") public void c(T x) {} }\n'
    '@Path("/s") class R extends Base<Item> { public void c(String x) {} }',
], ids=["class", "interface", "deny-method", "deny-class", "bounded", "overload"])
def test_an_unannotated_generic_override_without_override_is_unknown(tmp_path, src):
    assert auth(java(tmp_path, src, ITEM)) == [([], None, DIFF)]


CLASS_DENY = "class-level @DenyAll is not applied by every runtime"


@pytest.mark.parametrize("src", [
    '@DenyAll @Path("/s") class R { @GET public void g() {} }',
    '@DenyAll abstract class Base { @GET public void g() {} }\n@DenyAll @Path("/s") class R extends Base {}',
    '@DenyAll @RolesAllowed("a") @Path("/s") class R { @GET public void g() {} }',
    '@Path("/r") class R { @Path("s") Sub s() { return new Sub(); } }\n@DenyAll class Sub { @GET public void g() {} }',
], ids=["own", "inherited", "with-roles", "located"])
def test_a_class_level_deny_all_is_unknown(tmp_path, src):
    assert auth(java(tmp_path, src)) == [([], None, CLASS_DENY)]


def test_a_method_level_deny_all_or_method_security_under_class_deny_all_is_kept(tmp_path):
    rs = java(tmp_path / "a", '@Path("/s") class R { @GET @DenyAll public void g() {} }')
    assert auth(rs) == [(["DenyAll"], "DenyAll", None)]
    rs = java(tmp_path / "b", '@DenyAll @Path("/s") class R { @GET @RolesAllowed("a") public void g() {} }')
    assert auth(rs) == [(["RolesAllowed"], None, None)]


@pytest.mark.parametrize("base", ["abstract class Base { @GET public void g() {} }", "abstract class Base {}",
                                  "interface Base {}"], ids=["methods", "empty", "interface"])
def test_a_locator_of_a_type_with_no_concrete_class_is_unknown(tmp_path, base):
    rs = java(tmp_path, '@Path("/r") class R { @RolesAllowed("a") @Path("s") Base s() { return pick(); } }\n' + base)
    lost = [r for r in rs if r.path == "<unresolved>"]
    assert auth(lost) == [([], None, "no concrete implementation in the scan")]


UNREAD = "sub-resource type the scan cannot read"
NO_CONCRETE = "no concrete implementation in the scan"
BARE = "class Sub { @GET public void g() {} }"


def located(ret, body="return pick();", ann='@RolesAllowed("a") ', cls="", generics=""):
    return '%s@Path("/r") class L%s { %s@Path("s") %s s() { %s } }\n' % (cls, generics, ann, ret, body)


@pytest.mark.parametrize("src", [
    "import com.lib.Ext;\n" + located("Ext"),
    located("Object"),
    located("Object", "return rc.getResource(type());"),
    located("Class<?>", "return type();"),
    located("T", generics="<T>"),
    located("<T> T"),
    "import com.lib.Ext;\n" + located("Ext", ann="", cls='@RolesAllowed("a") '),
    located("Sub") + "class Sub {}",
    "import com.lib.Ext;\n" + located("Ext", ann="@PermitAll "),
    "import com.lib.Ext;\n" + located("Ext", ann="@DenyAll "),
    'import com.lib.Ext;\n@Path("/r") class L { @Path("m") Mid m() { return new Mid(); } }\n'
    '@RolesAllowed("a") class Mid { @Path("s") Ext s() { return pick(); } }',
], ids=["outside", "object", "get-resource", "class-wildcard", "class-generic", "method-generic",
        "class-secured", "no-methods", "permit-all", "deny-all", "two-levels"])
def test_a_locator_the_scan_cannot_follow_is_unknown(tmp_path, src):
    rs = java(tmp_path, src)
    assert [r.path for r in rs] == ["<unresolved>"]
    assert auth(rs) == [([], None, UNREAD)]


def test_the_opaque_half_of_a_partly_known_locator_is_unknown(tmp_path):
    rs = java(tmp_path, located("Object", "return f ? new Sub() : pick();") + BARE)
    by = {r.path: r for r in rs}
    assert auth([by["<unresolved>"]]) == [([], None, UNREAD)]
    assert auth([by["/r/s"]]) == [([], None, None)]


@pytest.mark.parametrize("src", [
    located("Base", ann="") + '@RolesAllowed("a") abstract class Base { @GET public void g() {} }',
    located("Base", ann="") + 'abstract class Base { @GET @RolesAllowed("a") public void g() {} }',
    located("Base", ann="") + '@RolesAllowed("a") interface Base { @GET void g(); }',
    located("Base", "return new Base() { public void g() {} };", ann="")
    + '@RolesAllowed("a") abstract class Base { @GET public void g() {} }',
    located("Base", "return () -> {};", ann="") + '@RolesAllowed("a") interface Base { @GET void g(); }',
    located("Object", "return f ? new Sub() : rc.getResource(Base.class);", ann="") + BARE.replace("g()", "h()")
    + '\n@RolesAllowed("a") abstract class Base { @GET @Path("x") public void g() {} }',
], ids=["w1", "w2", "w3", "w4", "w5", "beside-a-concrete"])
def test_routes_of_a_located_type_with_no_concrete_class_are_not_certain(tmp_path, src):
    rs = java(tmp_path, src)
    mine = [r for r in rs if r.handler_name == "g"]
    assert mine and all(a[:2] == ([], None) and a[2] for a in auth(mine))
