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
