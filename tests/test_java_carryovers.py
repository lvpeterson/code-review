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
