from javaengine_util import write_tree, fresh_model

FILES = {
    "src/main/java/com/x/Paths.java": 'package com.x; public final class Paths { public static final String BASE = "/api"; public static final String PUBLIC = BASE + "/public/**"; }',
    "src/main/java/com/x/web/Cfg.java": ('package com.x.web; import com.x.Paths; import static com.x.Paths.BASE;\n'
                                          'class Cfg { static final String LOCAL = BASE + "/v1"; void f() { a(Paths.PUBLIC); a(LOCAL); a(make()); } String make(){return "";} void a(String s){} }'),
    "src/main/java/com/x/web/Api.java": "package com.x.web; @RestController @interface Api {}",
    "src/main/java/com/x/web/Svc.java": "package com.x.web; interface Svc { void run(int a); }",
    "src/main/java/com/x/web/SvcImpl.java": "package com.x.web; class SvcImpl implements Svc { public void run(int a) {} }",
    "src/main/java/com/x/web/Ctl.java": "package com.x.web; @Api class Ctl { private final Svc svc; void h() { svc.run(1); helper(); } void helper() {} }",
}


def _setup(tmp_path):
    write_tree(tmp_path, FILES)
    m = fresh_model(tmp_path)
    return m, {t.name: (f, t) for f in m.files for t in f.types}


def test_constants_across_classes_and_static_imports(tmp_path):
    m, by = _setup(tmp_path)
    f, cfg = by["Cfg"]
    calls = [s["e"] for s in next(x for x in cfg.methods if x.name == "f").body]
    assert m.index.string_values(calls[0]["args"][0], f, cfg) == ["/api/public/**"]
    assert m.index.string_values(calls[1]["args"][0], f, cfg) == ["/api/v1"]
    assert m.index.string_values(calls[2]["args"][0], f, cfg) is None


def test_meta_annotations(tmp_path):
    m, by = _setup(tmp_path)
    f, ctl = by["Ctl"]
    assert "RestController" in m.index.annotation_names(ctl.annotations[0], f)


def test_interface_call_expands_to_implementations_and_same_class_calls(tmp_path):
    m, by = _setup(tmp_path)
    f, ctl = by["Ctl"]
    h = next(x for x in ctl.methods if x.name == "h")
    svc_call, helper_call = (s["e"] for s in h.body)
    assert [(t.name, mm.name) for t, mm in m.index.resolve_call(f, ctl, h, svc_call)] == [("SvcImpl", "run")]
    assert [(t.name, mm.name) for t, mm in m.index.resolve_call(f, ctl, h, helper_call)] == [("Ctl", "helper")]


def test_supertypes_and_implementations(tmp_path):
    m, by = _setup(tmp_path)
    assert [t.name for t in m.index.supertypes(by["SvcImpl"][1])] == ["Svc"]
    assert [t.name for t in m.index.implementations(by["Svc"][1])] == ["SvcImpl"]


def test_qualified_and_generic_types_and_unresolved(tmp_path):
    m, by = _setup(tmp_path)
    f, _ = by["Ctl"]
    assert m.index.resolve_type("com.x.Paths", f).name == "Paths"
    assert m.index.resolve_type("Svc<String>[]", f).name == "Svc"
    assert m.index.resolve_type("String", f) is None
    pf, _ = by["Paths"]
    assert m.index.resolve_type("Svc", pf) is None


def test_qualified_constant_arrays_and_partial(tmp_path):
    write_tree(tmp_path, {
        "src/main/java/com/x/K.java": 'package com.x; class K { static final String A = "a"; static final String[] ARR = {A, "b"};'
        ' static final String U = A + unknown(); void f() { g(com.x.K.A); g(ARR); g(U); g(this.A + "z"); } String unknown(){return "";} void g(Object o){} }'})
    m = fresh_model(tmp_path)
    f = m.files[0]
    k = f.types[0]
    args = [s["e"]["args"][0] for s in next(x for x in k.methods if x.name == "f").body]
    assert [m.index.string_values(a, f, k) for a in args] == [["a"], ["a", "b"], None, ["az"]]


def test_lambda_method_resolves_against_enclosing_type(tmp_path):
    write_tree(tmp_path, {
        "src/main/java/com/x/L.java": "package com.x; class L { void run() { Runnable r = () -> helper(); } void helper() {} }"})
    m = fresh_model(tmp_path)
    f = m.files[0]
    t = f.types[0]
    lam = next(x for x in t.methods if x.name.startswith("lambda$"))
    call = lam.body[0]["e"]
    assert [(a.name, b.name) for a, b in m.index.resolve_call(f, t, lam, call)] == [("L", "helper")]
