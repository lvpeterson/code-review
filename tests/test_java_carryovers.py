from javaengine_util import write_tree, fresh_model
from checks.javaengine import routes_spring
from checks.javaengine.frontend import lower_file


def test_dimensions_elements_and_field_partial():
    f = lower_file("A.java", 'class A { String a[]; void f(int b[]) { char c[] = null; } }')
    t = f.types[0]
    m = next(x for x in t.methods if x.name == "f")
    assert (t.fields[0].type, m.params[0].type, m.body[0]["type"]) == ("String[]", "int[]", "char[]")
    el = lower_file("B.java", '@interface B { @AliasFor(annotation = GetMapping.class) String[] path() default {"/d"}; }').types[0].methods[0]
    assert el.synthetic == "element" and el.annotations[0].name == "AliasFor" and el.default["k"] == "array"
    broken = lower_file("C.java", 'class C {\n  static final String OK = "/ok";\n  static final String BAD = "/b" + ((;\n}\n')
    assert {x.name: x.partial for x in broken.types[0].fields}["OK"] is False
    assert all(x.partial for x in broken.types[0].fields if x.name == "BAD")


def test_method_dimensions_after_the_parameter_list():
    t = lower_file("A.java", "class A { int f()[] { return null; } }").types[0]
    assert t.methods[0].return_type == "int[]"


def test_partial_field_is_unresolved(tmp_path):
    write_tree(tmp_path, {"src/main/java/x/C.java":
        'package x; @RestController class C {\n  static final String P = "/b" "/c";\n'
        '  @GetMapping(P) void a() {} }'})
    (r,) = routes_spring.discover(fresh_model(tmp_path))
    assert r.meta.get("path_unresolved") is True


def test_annotation_anonymous_class_is_kept():
    f = lower_file("A.java", "class A { Runnable r = new Runnable() { public void run() {} }; }")
    assert f.types[0].inner and f.types[0].fields[0].init["anon"] == f.types[0].inner[0].qualified


def test_unqualified_call_prefers_the_nearest_body(tmp_path):
    write_tree(tmp_path, {"src/main/java/x/A.java":
        "package x; interface I { void go(); } class Base implements I { public void go() {} } "
        "class Sub extends Base implements I { void h() { go(); super.go(); } }"})
    m = fresh_model(tmp_path)
    f = m.files[0]
    sub = next(t for t in f.types if t.name == "Sub")
    h = sub.methods[0]
    for s in h.body:
        assert [(t.name, x.name) for t, x in m.index.resolve_call(f, sub, h, s["e"])] == [("Base", "go")]


def test_self_invocation_keeps_the_interface_annotation(tmp_path):
    from checks.javaengine import rules_auth

    write_tree(tmp_path, {"src/main/java/x/A.java":
        "package x; interface I { @Transactional void go(); } class Base { public void go() {} } "
        "class Sub extends Base implements I { void h() { go(); } }"})
    got = rules_auth.check_self_invocation(fresh_model(tmp_path))
    assert len(got) == 1


def test_get_list_of_mappings(tmp_path):
    write_tree(tmp_path, {"src/main/java/A.java": "class A {}",
                          "src/main/resources/application.yml": "rules:\n  - name: a\n    x: 1\n  - name: b\n"})
    c = fresh_model(tmp_path).config_for("src/main/java/A.java")
    assert [v.value for v in c.get_list("rules")] == ["a", "b"] and c.get_list("none") is None


def test_composed_mapping_follows_alias_for(tmp_path):
    src = ('package x; @GetMapping("/meta") @interface Plain { String value() default ""; }\n'
           '@GetMapping @interface Aliased { @AliasFor(annotation = GetMapping.class, attribute = "path") String[] value() default {}; }\n'
           '@RestController class C { @Plain("/use") void a() {} @Aliased("/use") void b() {} }')
    write_tree(tmp_path, {"src/main/java/x/C.java": src})
    got = {r.handler_name: r.path for r in routes_spring.discover(fresh_model(tmp_path))}
    assert got == {"a": "/meta", "b": "/use"}


def _routes(tmp_path, body, decls):
    write_tree(tmp_path, {"src/main/java/x/C.java": f"package x; {decls}\n@RestController class C {{ {body} }}"})
    return {r.handler_name: (r.path, bool(r.meta.get("path_unresolved")))
            for r in routes_spring.discover(fresh_model(tmp_path))}


def test_composed_path_without_alias_is_unresolved(tmp_path):
    got = _routes(tmp_path, '@P(path = "/use") void a() {} @P("/x") void b() {}',
                  '@GetMapping("/meta") @interface P { String path() default ""; String value() default ""; }')
    assert got["a"][1] is True


def test_composed_missing_element_is_unresolved(tmp_path):
    got = _routes(tmp_path, '@P("/use") void a() {}', '@GetMapping("/meta") @interface P { }')
    assert got["a"][1] is True


def test_composed_default_alias_and_custom_element_name(tmp_path):
    got = _routes(
        tmp_path, '@D void a() {} @N(route = "/n") void b() {} @Outer("/o") void c() {}',
        '@GetMapping("/meta") @interface D { @AliasFor(annotation = GetMapping.class, attribute = "path") String[] value() default {"/d"}; }\n'
        '@GetMapping @interface N { @AliasFor(annotation = GetMapping.class, attribute = "value") String route() default ""; }\n'
        '@N(route = "/inner") @interface Outer { @AliasFor(annotation = N.class, attribute = "route") String value(); }')
    assert got == {"a": ("/d", False), "b": ("/n", False), "c": ("/o", False)}


def test_composed_mirrored_value_and_path(tmp_path):
    got = _routes(
        tmp_path, '@M(path = "/p") void a() {} @M("/v") void b() {} @S("/s") void c() {}',
        '@RequestMapping @interface M {\n'
        ' @AliasFor(annotation = RequestMapping.class) String[] value() default {};\n'
        ' @AliasFor(annotation = RequestMapping.class) String[] path() default {}; }\n'
        '@GetMapping("/meta") @interface S {\n'
        ' @AliasFor("path") String value() default "";\n'
        ' @AliasFor(annotation = GetMapping.class, attribute = "path") String path() default ""; }')
    assert got == {"a": ("/p", False), "b": ("/v", False), "c": ("/s", False)}


# -- version catalogs ----------------------------------------------------------------------------

_CTL = 'package x; @RestController class C { @PostMapping("/admin") public void a() {} }'
_TOML = """[versions]
boot = "3.2.0"
[libraries]
spring-boot-starter-security = { module = "org.springframework.boot:spring-boot-starter-security", version.ref = "boot" }
spring_boot_starter_web = { group = "org.springframework.boot", name = "spring-boot-starter-web" }
short-form = "org.springframework.boot:spring-boot-starter-security:3.2.0"
[bundles]
web = ["spring-boot-starter-web", "spring.boot.starter.security"]
plain = ["spring-boot-starter-web"]
"""


def _state(root, build, toml=_TOML, settings="", extra=None):
    from checks.javaengine import rules_auth

    files = {"build.gradle": build, "settings.gradle": settings, "src/main/java/x/C.java": _CTL,
             "src/main/java/x/App.java": "package x; @SpringBootApplication class App {}"}
    if toml is not None:
        files["gradle/libs.versions.toml"] = toml
    files.update(extra or {})
    write_tree(root, files)
    m = fresh_model(root)
    rs = routes_spring.discover(m)
    rules_auth.check(m, rs)
    return rs[0].meta["auth"]["state"], m


def _deps(*lines):
    return "plugins { id 'org.springframework.boot' }\ndependencies {\n" + "\n".join(lines) + "\n}\n"


WEB_DEP = "  implementation 'org.springframework.boot:spring-boot-starter-web'"


def test_catalog_alias_counts_like_the_coordinate(tmp_path):
    for n, line in enumerate(["implementation libs.spring.boot.starter.security",
                              "implementation(libs.spring.boot.starter.security)",
                              "implementation libs.short.form.get()",
                              "implementation libs.bundles.web"]):
        state, m = _state(tmp_path / str(n), _deps(WEB_DEP, line))
        assert state == "protected", line
        assert "spring-boot-starter-security" in [d[1] for d in m.modules[0].dependencies], line
        assert not any("version-catalog" in x for x in m.notes), line


def test_catalog_alias_near_misses(tmp_path):
    state, _ = _state(tmp_path / "test", _deps(WEB_DEP, "testImplementation libs.spring.boot.starter.security"))
    assert state == "unprotected"
    state, _ = _state(tmp_path / "bundle", _deps("implementation libs.bundles.plain"))
    assert state == "unprotected"
    state, m = _state(tmp_path / "web", _deps("implementation libs.spring.boot.starter.web"))
    assert state == "unprotected" and not m.modules[0].uncertain_dependencies


def test_unknown_alias_or_no_toml_is_unknown(tmp_path):
    for n, (line, toml) in enumerate([("implementation libs.sec", _TOML),
                                      ("implementation libs.bundles.nope", _TOML),
                                      ("implementation libs.spring.boot.starter.security", None),
                                      ("implementation libs.spring.boot.starter.security", "[libraries\n"),
                                      ("implementation libs.findLibrary('x').get()", _TOML),
                                      ("def s = libs.sec\n implementation s", _TOML)]):
        state, m = _state(tmp_path / str(n), _deps(WEB_DEP, line), toml=toml)
        assert state == "unknown", line
        assert any("version-catalog" in x for x in m.notes), line
    state, _ = _state(tmp_path / "test", _deps(WEB_DEP, "testImplementation libs.sec"))
    assert state == "unprotected"


def test_catalog_declared_in_settings(tmp_path):
    other = {"gradle/deps.toml": _TOML}
    for n, settings in enumerate([
            "dependencyResolutionManagement { versionCatalogs { create('deps') { from(files('gradle/deps.toml')) } } }",
            "dependencyResolutionManagement { versionCatalogs { deps { from files('gradle/deps.toml') } } }",
            "dependencyResolutionManagement { versionCatalogs { libs { from(files('gradle/deps.toml')) } } }"]):
        name = "libs" if "{ libs {" in settings else "deps"
        state, _ = _state(tmp_path / str(n), _deps(WEB_DEP, f"implementation {name}.short.form"),
                          toml=None, settings=settings, extra=other)
        assert state == "protected", settings
    for n, settings in enumerate([
            "dependencyResolutionManagement { versionCatalogs { create('deps') { from(files(path)) } } }",
            "dependencyResolutionManagement { versionCatalogs { create('deps') { from('g:catalog:1') } } }",
            "dependencyResolutionManagement { versionCatalogs { libs { library('short-form', 'g', 'a').version('1') } } }",
            'dependencyResolutionManagement { versionCatalogs.create("libs") { from(files("gradle/deps.toml")) } }']):
        name = "deps" if "'deps'" in settings else "libs"
        state, _ = _state(tmp_path / f"u{n}", _deps(WEB_DEP, f"implementation {name}.short.form"),
                          settings=settings, extra=other)
        assert state == "unknown", settings


def test_catalog_alias_keeps_its_exclusions(tmp_path):
    state, m = _state(tmp_path, _deps("implementation(libs.spring.boot.starter.web) { exclude group: 'g', module: 'm' }"))
    (edge,) = m.modules[0].edge_exclusions.values()
    assert [(e.group, e.artifact, e.certain) for e in edge] == [("g", "m", True)]
    assert m.modules[0].global_exclusions == []


def test_self_invocation_keeps_the_interface_annotation_on_an_own_override(tmp_path):
    from checks.javaengine import rules_auth

    write_tree(tmp_path, {"src/main/java/x/A.java":
        "package x; interface I { @Transactional void go(); } "
        "class C implements I { public void go() {} void h() { go(); } }"})
    assert len(rules_auth.check_self_invocation(fresh_model(tmp_path))) == 1


def test_self_invocation_own_override_without_interface_annotation(tmp_path):
    from checks.javaengine import rules_auth

    write_tree(tmp_path, {"src/main/java/x/A.java":
        "package x; interface I { void go(); } class B { @Transactional public void go(int i) {} } "
        "class C extends B implements I { public void go() {} void h() { go(); } }"})
    assert rules_auth.check_self_invocation(fresh_model(tmp_path)) == []


def test_get_list_keeps_an_empty_mapping_item(tmp_path):
    write_tree(tmp_path, {"src/main/java/A.java": "class A {}",
                          "src/main/resources/application.yml": "rules:\n  - {}\n  - name: b\nother: {}\n"})
    c = fresh_model(tmp_path).config_for("src/main/java/A.java")
    assert [v.value for v in c.get_list("rules")] == ["", "b"] and c.get_list("other") is None
