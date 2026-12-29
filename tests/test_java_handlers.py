"""Handler verbs through composed annotations, inherited handlers and overloads."""
import pytest

from javaengine_util import write_tree, fresh_model
from checks.javaengine import routes_spring, rules_auth

ALL_VERBS = ["GET", "POST", "PUT", "DELETE", "PATCH"]


def _routes(tmp_path, src, chain=None):
    files = {"src/main/java/x/C.java": "package x; " + src}
    if chain is not None:
        files["pom.xml"] = ("<project><dependencies><dependency><groupId>org.springframework.boot</groupId>"
                            "<artifactId>spring-boot-starter-security</artifactId></dependency>"
                            "</dependencies></project>")
        files["src/main/java/x/S.java"] = (
            "package x; @Configuration @EnableWebSecurity @SpringBootApplication @EnableMethodSecurity class S {\n"
            " @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {\n"
            f"  http.authorizeHttpRequests(a -> a.{chain}); return http.build(); }} }}")
    write_tree(tmp_path, files)
    model = fresh_model(tmp_path)
    routes = routes_spring.discover(model)
    rules_auth.check(model, routes)
    return routes


# -- composed annotations that alias `method` ---------------------------------

_M = ('@RequestMapping(method = RequestMethod.GET) @interface M { '
      '@AliasFor(annotation = RequestMapping.class, attribute = "method") RequestMethod[] verb() default %s; } ')


def _verbs(tmp_path, decls, use):
    (r,) = _routes(tmp_path, decls + "@RestController class C { " + use + " void a() {} }")
    return r.methods, bool(r.meta.get("methods_unresolved"))


def test_composed_method_alias_at_the_use_site(tmp_path):
    assert _verbs(tmp_path, _M % "{}", "@M(verb = RequestMethod.POST)") == (["POST"], False)


def test_composed_method_alias_element_default(tmp_path):
    assert _verbs(tmp_path, _M % "{RequestMethod.POST}", "@M") == (["POST"], False)


def test_composed_method_alias_nested(tmp_path):
    decls = (_M % "{}") + ('@M @interface N { @AliasFor(annotation = M.class, attribute = "verb") '
                           'RequestMethod[] how() default {RequestMethod.DELETE}; } ')
    assert _verbs(tmp_path / "a", decls, "@N(how = RequestMethod.PUT)") == (["PUT"], False)
    assert _verbs(tmp_path / "b", decls, "@N") == (["DELETE"], False)


def test_composed_method_alias_non_literal_is_unresolved(tmp_path):
    assert _verbs(tmp_path / "a", _M % "{}", "@M(verb = K.VERB)") == (ALL_VERBS, True)
    assert _verbs(tmp_path / "b", _M % "K.VERB", "@M") == (ALL_VERBS, True)


def test_composed_without_a_method_alias_keeps_the_meta_verb(tmp_path):
    decls = ('@RequestMapping(method = RequestMethod.GET) @interface M { '
             '@AliasFor(annotation = RequestMapping.class, attribute = "path") String[] value() default {}; } ')
    assert _verbs(tmp_path, decls, '@M("/p")') == (["GET"], False)


# -- inherited handlers --------------------------------------------------------

PERMIT = "anyRequest().permitAll()"


def _got(routes):
    return sorted((r.path, "/".join(r.methods), r.handler_name) for r in routes)


def _plain(tmp_path, src):
    return _got(_routes(tmp_path, src))


def test_unoverridden_interface_default(tmp_path):
    assert _plain(tmp_path, 'interface I { @GetMapping("/d") default void a() {} } '
                  '@RestController class C implements I {}') == [("/d", "GET", "a")]


def test_default_through_a_generic_super_interface(tmp_path):
    src = ('interface J<T> { @PostMapping("/d") default void a(T t) {} } interface I extends J<String> {} '
           '@RestController class C implements I {}')
    assert _plain(tmp_path, src) == [("/d", "POST", "a")]


def test_default_through_a_superclass(tmp_path):
    src = ('interface I { @PostMapping("/d") default void a() {} } class B implements I {} '
           '@RestController class C extends B {}')
    assert _plain(tmp_path, src) == [("/d", "POST", "a")]


def test_superclass_override_of_a_mapped_default(tmp_path):
    src = ('interface I { @PostMapping("/d") default void a() {} } class B implements I { public void a() {} } '
           '@RestController class C extends B {}')
    (r,) = _routes(tmp_path, src)
    assert (r.path, r.methods, r.meta["handler"][0]) == ("/d", ["POST"], "x.B")


def test_interface_mapping_implemented_in_a_superclass(tmp_path):
    src = ('interface I { @PostMapping("/d") void a(); } class B implements I { public void a() {} } '
           '@RestController class C extends B {}')
    (r,) = _routes(tmp_path, src)
    assert (r.path, r.methods, r.meta["handler"][0], r.meta["controller"]) == ("/d", ["POST"], "x.B", "x.C")


def test_interface_class_mapping_with_a_default_method(tmp_path):
    src = ('@RequestMapping("/base") interface I { @PostMapping("/d") default void a() {} } '
           '@RestController class C implements I {}')
    assert _plain(tmp_path, src) == [("/base/d", "POST", "a")]


def test_static_interface_method_is_no_route(tmp_path):
    assert _plain(tmp_path, 'interface I { @PostMapping("/d") static void a() {} } '
                  '@RestController class C implements I {}') == []


def test_controller_override_with_its_own_mapping(tmp_path):
    src = ('interface I { @PostMapping("/d") default void a() {} } '
           '@RestController class C implements I { @PostMapping("/own") public void a() {} }')
    assert _plain(tmp_path, src) == [("/own", "POST", "a")]


_B = 'class B { @PostMapping("/d") public void a() {} } '
_AUTHED = '@PreAuthorize("isAuthenticated()") '
_OPEN = '@PreAuthorize("permitAll()") '


def test_controller_annotation_on_an_inherited_method_is_not_public(tmp_path):
    (r,) = _routes(tmp_path, _B + "@RestController " + _AUTHED + "class C extends B {}", PERMIT)
    assert r.meta["auth"]["state"] == "unknown"
    assert "C" in r.meta["auth"]["reason"] and "B" in r.meta["auth"]["reason"]


def test_disagreeing_class_annotations_are_unknown(tmp_path):
    src = _AUTHED + _B + "@RestController " + _OPEN + "class C extends B {}"
    (r,) = _routes(tmp_path, src, "anyRequest().authenticated()")
    assert r.meta["auth"]["state"] in ("unknown", "protected")  # the URL rule protects it
    (r,) = _routes(tmp_path / "p", src, PERMIT)
    assert r.meta["auth"]["state"] == "unknown"


def test_declaring_class_annotation_applies(tmp_path):
    (r,) = _routes(tmp_path, _AUTHED + _B + "@RestController class C extends B {}", PERMIT)
    assert r.meta["auth"]["state"] == "protected"


def test_nearest_method_annotation_wins(tmp_path):
    src = ('interface I { @PreAuthorize("isAuthenticated()") @PostMapping("/d") void a(); } '
           '@RestController class C implements I { @PreAuthorize("permitAll()") public void a() {} }')
    (r,) = _routes(tmp_path, src, PERMIT)
    assert r.meta["auth"]["state"] == "public"


# -- overloads -----------------------------------------------------------------

def test_base_class_overloads_are_separate_handlers(tmp_path):
    src = ('class B { @PostMapping("/s") public void a(String s) {} @PostMapping("/l") public void a(Long l) {} } '
           '@RestController class C extends B {}')
    assert _plain(tmp_path, src) == [("/l", "POST", "a"), ("/s", "POST", "a")]


def test_overridden_interface_overloads_keep_their_own_paths(tmp_path):
    src = ('interface I { @PostMapping("/s") void a(String s); @PostMapping("/l") void a(Long l); } '
           '@RestController class C implements I { public void a(String s) {} public void a(Long l) {} }')
    assert _plain(tmp_path, src) == [("/l", "POST", "a"), ("/s", "POST", "a")]


def test_generic_override_takes_the_interface_mapping(tmp_path):
    src = ('interface I<T> { @PostMapping("/d") void a(T t); } '
           '@RestController class C implements I<String> { public void a(String t) {} }')
    (r,) = _routes(tmp_path, src)
    assert (r.path, r.meta.get("path_unresolved")) == ("/d", None)


def test_ambiguous_type_variable_match_keeps_both_candidates(tmp_path):
    src = ('class B<T> { @PostMapping("/d") public void a(T t) {} } '
           '@RestController class C extends B<String> { @PostMapping("/own") public void a(Long l) {} }')
    routes = _routes(tmp_path, src)
    assert [r.path for r in routes] == ["/own", "/d"]
    assert all(r.meta.get("path_unresolved") for r in routes)


def test_overload_of_a_generic_base_method_does_not_replace_it(tmp_path):
    src = ('class B<T> { @PostMapping("/d") public void a(T t) {} } '
           '@RestController class C extends B<String> { @PreAuthorize("denyAll()") public void a(Long l) {} }')
    routes = _routes(tmp_path, src, PERMIT)
    base = [r for r in routes if r.meta["handler"][0] == "x.B"]
    assert base and base[0].meta["auth"]["state"] != "protected"


# -- class-level and method-level verbs are united ----------------------------

_GETOPEN = 'requestMatchers(HttpMethod.GET, "/**").permitAll().anyRequest().authenticated()'
_POSTOPEN = 'requestMatchers(HttpMethod.POST, "/**").permitAll().anyRequest().authenticated()'


@pytest.mark.parametrize("src, chain", [
    ('@RestController @RequestMapping(method = RequestMethod.GET) class C { @PostMapping("/d") void a() {} }',
     _GETOPEN),
    ('@RestController @RequestMapping(method = RequestMethod.GET) class C { '
     '@RequestMapping(value = "/d", method = RequestMethod.POST) void a() {} }', _GETOPEN),
    ('@RestController @RequestMapping(method = RequestMethod.POST) class C { @GetMapping("/d") void a() {} }',
     _POSTOPEN),
    ('@RequestMapping(method = RequestMethod.GET) @interface R {} '
     '@R interface I { @PostMapping("/d") default void a() {} } @RestController class C implements I {}', _GETOPEN),
])
def test_class_and_method_verbs_are_united(tmp_path, src, chain):
    (r,) = _routes(tmp_path, src, chain)
    assert (sorted(r.methods), r.meta.get("methods_unresolved")) == (["GET", "POST"], None)
    assert r.meta["auth"]["state"] == "public"


def test_unresolved_class_verb_is_unresolved(tmp_path):
    (r,) = _routes(tmp_path, '@RestController @RequestMapping(method = K.VERB) class C { @PostMapping("/d") void a() {} }')
    assert (r.methods, r.meta.get("methods_unresolved")) == (ALL_VERBS, True)


def test_class_mapping_without_a_method_adds_no_verb(tmp_path):
    (r,) = _routes(tmp_path, '@RestController @RequestMapping("/x") class C { @PostMapping("/d") void a() {} }',
                   _GETOPEN)
    assert (r.methods, r.meta["auth"]["state"]) == (["POST"], "protected")


# -- generic API interfaces and bases ------------------------------------------

_CRUD = '@PreAuthorize("isAuthenticated()") @PostMapping("/d") '


@pytest.mark.parametrize("src", [
    'interface I<T> { %s void a(T t); } '
    '@RestController class C implements I<String> { @Override public void a(String t) {} }',
    'class Dto {} class U extends Dto {} interface I<T extends Dto> { %s void a(T t); } '
    '@RestController class C implements I<U> { @Override public void a(U u) {} }',
    'class Dto {} abstract class B<T extends Dto> { %s public void a(T t) {} } '
    '@RestController class C extends B<Dto> { @Override public void a(Dto u) {} }',
    'interface I<T> { %s void a(T t); } abstract class B<T> implements I<T> { public void a(T t) {} } '
    '@RestController class C extends B<String> { @Override public void a(String t) {} }',
])
def test_certain_generic_override_reads_the_declaration(tmp_path, src):
    (r,) = _routes(tmp_path, src % _CRUD, PERMIT)
    assert (r.path, r.meta.get("path_unresolved"), r.meta["auth"]["state"]) == ("/d", None, "protected")


def test_two_competing_generic_overloads_stay_unknown(tmp_path):
    src = ('interface I<T> { ' + _OPEN + '@PostMapping("/t") void a(T t); ' + _AUTHED
           + '@PostMapping("/s") void a(String s); } '
           '@RestController class C implements I<String> { public void a(String s) {} }')
    routes = _routes(tmp_path, src, PERMIT)
    assert sorted(r.path for r in routes) == ["/s", "/t"]
    assert all(r.meta.get("path_unresolved") and r.meta["auth"]["state"] == "unknown" for r in routes)


@pytest.mark.parametrize("src", [
    # an overload beside a concrete generic base method, not an override of it
    'class B<T> { @PreAuthorize("denyAll()") @PostMapping("/d") public void a(T t) {} } '
    '@RestController class C extends B<String> { ' + _OPEN + 'public void a(Long l) {} }',
    # the generic implementation in between is what runs for the interface's `a(T)`
    'interface I<T> { @PostMapping("/d") void a(T t); } '
    'class B<T> implements I<T> { @PreAuthorize("denyAll()") public void a(T t) {} } '
    '@RestController class C extends B<String> { ' + _OPEN + 'public void a(Long l) {} }',
    # `@Override` may belong to an interface outside the repository
    'class B<T> { @PreAuthorize("denyAll()") @PostMapping("/d") public void a(T t) {} } '
    '@RestController class C extends B<String> implements ext.Thing { @Override ' + _OPEN
    + 'public void a(Long l) {} }',
])
def test_uncertain_generic_match_is_never_public(tmp_path, src):
    routes = _routes(tmp_path, src, PERMIT)
    states = {r.meta["handler"][0]: r.meta["auth"]["state"] for r in routes}
    assert states["x.C"] == "unknown" and "public" not in states.values()


# -- class-level security elsewhere in the hierarchy ---------------------------

@pytest.mark.parametrize("src", [
    _AUTHED + 'interface I {} ' + _B + '@RestController class C extends B implements I {}',
    _AUTHED + 'interface I {} ' + _OPEN + _B + '@RestController class C extends B implements I {}',
])
def test_class_annotation_elsewhere_in_the_hierarchy_is_not_public(tmp_path, src):
    (r,) = _routes(tmp_path, src, PERMIT)
    assert r.meta["auth"]["state"] == "unknown"


def test_no_class_annotation_anywhere_is_public(tmp_path):
    (r,) = _routes(tmp_path, 'interface I {} ' + _B + '@RestController class C extends B implements I {}', PERMIT)
    assert r.meta["auth"]["state"] == "public"


@pytest.mark.parametrize("override", ["", "@Override "])
def test_generic_base_method_that_may_be_overridden_is_not_protected(tmp_path, override):
    src = ('class B<T> { @PreAuthorize("denyAll()") @PostMapping("/d") public void a(T t) {} } '
           '@RestController class C extends B<String> { ' + override + _OPEN + 'public void a(String t) {} '
           'public void a(Long l) {} }')
    routes = _routes(tmp_path, src, PERMIT)
    assert routes and "protected" not in [r.meta["auth"]["state"] for r in routes]


# -- abstract base controllers -------------------------------------------------

_BASE = '@RestController abstract class B { @PostMapping("/d") public void a() {} } '


def _rules(permit, secure):
    return f'requestMatchers("{permit}").permitAll().requestMatchers("{secure}").authenticated()'


def _auth_of(routes):
    return sorted((r.path, r.meta["auth"]["state"]) for r in routes)


def test_abstract_base_routes_belong_to_the_subclass(tmp_path):
    src = _BASE + '@RestController @RequestMapping("/admin") class C extends B {}'
    assert _auth_of(_routes(tmp_path / "a", src, _rules("/d", "/admin/**"))) == [("/admin/d", "protected")]
    assert _auth_of(_routes(tmp_path / "b", src, _rules("/admin/**", "/d"))) == [("/admin/d", "public")]


def test_abstract_base_mapping_is_inherited(tmp_path):
    src = ('@RequestMapping("/base") abstract class B { @PostMapping("/d") public void a() {} } '
           '@RestController class C extends B {}')
    assert _plain(tmp_path, src) == [("/base/d", "POST", "a")]


def test_two_subclasses_each_get_their_own_routes(tmp_path):
    src = (_BASE + '@RestController @RequestMapping("/admin") class C extends B {} '
           '@RestController @RequestMapping("/public") class D extends B {}')
    assert _auth_of(_routes(tmp_path, src, _rules("/public/**", "/admin/**"))) == \
        [("/admin/d", "protected"), ("/public/d", "public")]


def test_subclass_without_registration_reads_unknown(tmp_path):
    (r,) = _routes(tmp_path, _BASE + '@RequestMapping("/admin") class C extends B {}', PERMIT)
    assert (r.path, r.meta["auth"]["state"]) == ("/admin/d", "unknown")
    assert "controller registration not found" in r.meta["auth"]["reason"]


def test_subclass_registered_as_a_bean(tmp_path):
    src = (_BASE + '@RequestMapping("/admin") class C extends B {} '
           '@Configuration class K { @Bean C c() { return new C(); } }')
    assert _auth_of(_routes(tmp_path, src, PERMIT)) == [("/admin/d", "public")]


@pytest.mark.parametrize("stereotype", ["@Component", "@Service", "@Mine"])
def test_subclass_stereotype_makes_it_a_bean(tmp_path, stereotype):
    src = ('@Component @interface Mine {} ' + _BASE + stereotype + ' @RequestMapping("/admin") class C extends B {}')
    assert _auth_of(_routes(tmp_path, src, PERMIT)) == [("/admin/d", "public")]


def test_abstract_base_without_a_subclass_is_undecided(tmp_path):
    src = '@RestController abstract class B { @PreAuthorize("isAuthenticated()") @PostMapping("/d") public void a() {} }'
    (r,) = _routes(tmp_path, src, PERMIT)
    assert (r.path, r.meta["auth"]["state"], r.meta.get("path_unresolved")) == ("/d", "unknown", True)
    assert r.meta["auth"]["reason"] == "abstract controller; served under subclasses outside the scan"


def test_two_level_abstract_chain(tmp_path):
    src = (_BASE + '@RequestMapping("/mid") abstract class M extends B {} '
           '@RestController class C extends M {}')
    assert _plain(tmp_path, src) == [("/mid/d", "POST", "a")]


def test_abstract_chain_without_a_concrete_class_keeps_the_routes(tmp_path):
    routes = _routes(tmp_path, _BASE + 'abstract class M extends B {}', PERMIT)
    assert [(r.path, r.meta["auth"]["state"]) for r in routes] == [("/d", "unknown")]


def test_anonymous_subclass_keeps_the_route(tmp_path):
    src = _BASE + '@Configuration class K { @Bean B b() { return new B() {}; } }'
    assert _auth_of(_routes(tmp_path, src, PERMIT)) == [("/d", "unknown")]


def test_conflicting_inherited_class_mappings_are_unresolved(tmp_path):
    src = ('@RequestMapping("/i") interface I {} '
           '@RequestMapping("/b") abstract class B { @PostMapping("/d") public void a() {} } '
           '@RestController class C extends B implements I {}')
    (r,) = _routes(tmp_path, src, PERMIT)
    assert (r.meta.get("path_unresolved"), r.meta["auth"]["state"]) == (True, "unknown")


def test_concrete_base_and_subclass_both_serve(tmp_path):
    src = ('@RestController class B { @PostMapping("/d") public void a() {} } '
           '@RestController @RequestMapping("/admin") class C extends B {}')
    assert _auth_of(_routes(tmp_path, src, PERMIT)) == [("/admin/d", "public"), ("/d", "public")]


def test_subclass_in_another_module_is_judged_there(tmp_path):
    pom = ("<project><groupId>com.example</groupId><artifactId>%s</artifactId>"
           "<dependencies>%s</dependencies></project>")
    dep = "<dependency><groupId>%s</groupId><artifactId>%s</artifactId></dependency>"
    write_tree(tmp_path, {
        "pom.xml": "<project><groupId>com.example</groupId><artifactId>root</artifactId>"
                   "<packaging>pom</packaging><modules><module>lib</module><module>app</module></modules></project>",
        "lib/pom.xml": pom % ("lib", ""),
        "app/pom.xml": pom % ("app", dep % ("com.example", "lib") + dep % (
            "org.springframework.boot", "spring-boot-starter-security")),
        "lib/src/main/java/x/B.java": "package x; " + _BASE.replace("abstract", "public abstract"),
        "app/src/main/java/y/C.java": 'package y; import x.B; @RestController @RequestMapping("/admin") '
                                      'class C extends B {}',
        "app/src/main/java/y/S.java":
            "package y; @SpringBootApplication @EnableWebSecurity class S {\n"
            " @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {\n"
            '  http.authorizeHttpRequests(a -> a.requestMatchers("/admin/**").authenticated()'
            ".anyRequest().permitAll()); return http.build(); } }",
    })
    model = fresh_model(tmp_path)
    routes = routes_spring.discover(model)
    rules_auth.check(model, routes)
    assert _auth_of(routes) == [("/admin/d", "protected")]


def test_a_subclass_the_engine_cannot_link_keeps_the_base_routes(tmp_path):
    write_tree(tmp_path, {"src/main/java/x/O.java": "package x; public class O { @RestController "
                          'public abstract static class B { @PostMapping("/d") public void a() {} } }',
                          "src/main/java/x/C.java": 'package x; @RestController @RequestMapping("/one") '
                                                    "class C extends Missing.B {}",
                          "src/main/java/x/D.java": 'package x; import x.O.B; @RestController '
                                                    '@RequestMapping("/two") class D extends B {}'})
    model = fresh_model(tmp_path)
    routes = routes_spring.discover(model)
    rules_auth.check(model, routes)
    assert ("/d", "unknown") in _auth_of(routes)
    assert "/two/d" in [r.path for r in routes]


# -- a superclass written with its qualifier ------------------------------------

_PUBLIC_B = 'package x; @RestController public abstract class B { @PostMapping("/d") public void a() {} }'
_ADMIN_C = '@RestController @RequestMapping("/admin") class C extends %s {}'
_SECURED = 'requestMatchers("/admin/**").authenticated().anyRequest().permitAll()'


def _project(tmp_path, files, chain=_SECURED, pom=""):
    write_tree(tmp_path, {
        "pom.xml": "<project>%s<dependencies><dependency><groupId>org.springframework.boot</groupId>"
                   "<artifactId>spring-boot-starter-security</artifactId></dependency>"
                   "</dependencies></project>" % pom,
        "src/main/java/x/S.java":
            "package x; @Configuration @EnableWebSecurity @SpringBootApplication @EnableMethodSecurity class S {\n"
            " @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {\n"
            f"  http.authorizeHttpRequests(a -> a.{chain}); return http.build(); }} }}", **files})
    model = fresh_model(tmp_path)
    routes = routes_spring.discover(model)
    rules_auth.check(model, routes)
    return routes


def test_fully_qualified_superclass_is_linked(tmp_path):
    routes = _project(tmp_path, {"src/main/java/x/B.java": _PUBLIC_B,
                                 "src/main/java/y/C.java": "package y; " + _ADMIN_C % "x.B"})
    assert _auth_of(routes) == [("/admin/d", "protected")]


def test_outer_qualified_superclass_is_linked(tmp_path):
    routes = _project(tmp_path, {
        "src/main/java/x/O.java": "package x; public class O { "
                                  + _BASE.replace("abstract", "public abstract static") + "}",
        "src/main/java/x/C.java": "package x; " + _ADMIN_C % "O.B"})
    assert _auth_of(routes) == [("/admin/d", "protected")]


def test_qualified_superclass_wins_over_a_same_named_neighbour(tmp_path):
    routes = _project(tmp_path, {
        "src/main/java/x/B.java": _PUBLIC_B,
        "src/main/java/y/B.java": "package y; " + _PUBLIC_B[len("package x; "):].replace("/d", "/other"),
        "src/main/java/y/C.java": "package y; " + _ADMIN_C % "x.B"})
    paths = [r.path for r in routes]
    assert ("/admin/d", "protected") in _auth_of(routes) and "/admin/other" not in paths


# -- a type-level @RequestMapping without @Controller (a handler on Spring 5) ----

_BOOT2 = ("<parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent"
          "</artifactId><version>2.7.18</version></parent>")
_OLD = "a handler only before Spring 6 (type-level @RequestMapping without @Controller)"


@pytest.mark.parametrize("src", [
    '@Component @RequestMapping("/admin") class C { @GetMapping("/x") public void x() {} }',
    '@RequestMapping("/admin") abstract class B { @GetMapping("/x") public void x() {} } '
    "@Component class C extends B {}",
    '@RequestMapping("/admin") class C { @GetMapping("/x") public void x() {} } '
    "@Configuration class K { @Bean C c() { return new C(); } }",
    '@RequestMapping("/admin") @interface Api {} @Service @Api class C { @GetMapping("/x") public void x() {} }',
    '@RequestMapping("/admin") interface I {} @Component class C implements I { @GetMapping("/x") public void x() {} }',
])
def test_type_level_mapping_without_controller_is_unknown(tmp_path, src):
    routes = _project(tmp_path, {"src/main/java/x/C.java": "package x; " + src}, pom=_BOOT2)
    assert [(r.path, r.meta["auth"]["state"]) for r in routes] == [("/admin/x", "unknown")]
    assert _OLD in routes[0].meta["auth"]["reason"]


def test_type_level_mapping_with_controller_is_decided(tmp_path):
    src = '@Component @Controller @RequestMapping("/admin") class C { @GetMapping("/x") public void x() {} }'
    routes = _project(tmp_path, {"src/main/java/x/C.java": "package x; " + src}, pom=_BOOT2)
    assert _auth_of(routes) == [("/admin/x", "protected")]


@pytest.mark.parametrize("src", [
    '@FeignClient("s") @RequestMapping("/admin") interface C { @GetMapping("/x") void x(); }',
    '@Component @RequestMapping("/admin") interface C { @GetMapping("/x") void x(); }',
    '@RequestMapping("/admin") class C { @GetMapping("/x") public void x() {} }',
    '@Component class C { @GetMapping("/x") public void x() {} }',
])
def test_type_level_mapping_near_misses_have_no_routes(tmp_path, src):
    assert _project(tmp_path, {"src/main/java/x/C.java": "package x; " + src}, pom=_BOOT2) == []
