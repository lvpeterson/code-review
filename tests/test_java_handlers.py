"""Handler verbs through composed annotations, inherited handlers and overloads."""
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
            "package x; @Configuration @EnableWebSecurity @EnableMethodSecurity class S {\n"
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
