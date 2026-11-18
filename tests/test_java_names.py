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


def _model(tmp_path, files):
    write_tree(tmp_path, files)
    m = fresh_model(tmp_path)
    return m, {t.name: (f, t) for f in m.files for t in f.types}


def _call_targets(m, by, cls, meth, idx=0):
    f, t = by[cls]
    mm = next(x for x in t.methods if x.name == meth)
    calls = []

    def walk(n):
        if isinstance(n, dict):
            if n.get("k") == "call" and n.get("name") == "run":
                calls.append(n)
            for v in n.values():
                walk(v)
        elif isinstance(n, list):
            for v in n:
                walk(v)
    walk(mm.body)
    return [(a.qualified, b.name) for a, b in m.index.resolve_call(f, t, mm, calls[idx])]


RUN = "{ public void run() {} }"


def test_external_single_import_does_not_fall_to_same_package(tmp_path):
    m, by = _model(tmp_path, {
        "src/main/java/com/x/Service.java": "package com.x; class Service" + RUN,
        "src/main/java/com/x/U.java": "package com.x; import org.ext.Service; class U { Service s; void f() { s.run(); } }"})
    f, _ = by["U"]
    assert m.index.resolve_type("Service", f) is None
    assert _call_targets(m, by, "U", "f") == []


def test_local_scopes_and_redeclaration_are_unknown(tmp_path):
    m, by = _model(tmp_path, {
        "src/main/java/com/x/A.java": "package com.x; class A" + RUN,
        "src/main/java/com/x/B.java": "package com.x; class B" + RUN,
        "src/main/java/com/x/U.java": ("package com.x; class U { B x; void two() { { A x = null; x.run(); } { B x = null; x.run(); } }"
                                       " void lam() { Runnable r = () -> { A x = null; x.run(); }; x.run(); }"
                                       " void catcher() { try { } catch (A x) { x.run(); } }"
                                       " void each(java.util.List<A> l) { for (A x : l) { x.run(); } }"
                                       " void inst(Object o) { if (o instanceof A x) { x.run(); } } }")})
    assert _call_targets(m, by, "U", "two", 0) == []
    assert _call_targets(m, by, "U", "two", 1) == []
    # outside the lambda, x is the field of type B
    assert _call_targets(m, by, "U", "lam", 1) == [("com.x.B", "run")]
    assert _call_targets(m, by, "U", "catcher") == [("com.x.A", "run")]
    assert _call_targets(m, by, "U", "each") == [("com.x.A", "run")]
    assert _call_targets(m, by, "U", "inst") == [("com.x.A", "run")]


def test_inherited_field_type_resolves_in_declaring_file(tmp_path):
    m, by = _model(tmp_path, {
        "src/main/java/com/svc/Svc.java": "package com.svc; public class Svc" + RUN,
        "src/main/java/com/x/Svc.java": "package com.x; class Svc" + RUN,
        "src/main/java/com/base/Base.java": "package com.base; import com.svc.Svc; public class Base { protected Svc svc; }",
        "src/main/java/com/x/Sub.java": "package com.x; import com.base.Base; class Sub extends Base { void f() { svc.run(); this.svc.run(); } }"})
    assert _call_targets(m, by, "Sub", "f", 0) == [("com.svc.Svc", "run")]
    assert _call_targets(m, by, "Sub", "f", 1) == [("com.svc.Svc", "run")]


def test_string_values_param_shadow_and_arrays_in_concat(tmp_path):
    m, by = _model(tmp_path, {
        "src/main/java/com/x/K.java": ('package com.x; class K { static final String A = "a"; static final String[] R = {"x", "y"};'
                                       ' void f(String A) { g(A); } void h() { g(A); g("p" + R); g(R); } void g(Object o) {} }')})
    f, k = by["K"]
    fm = next(x for x in k.methods if x.name == "f")
    hm = next(x for x in k.methods if x.name == "h")
    assert m.index.string_values(fm.body[0]["e"]["args"][0], f, k) == ["a"]  # no method given
    assert m.index.string_values(fm.body[0]["e"]["args"][0], f, k, fm) is None
    assert m.index.string_values(hm.body[0]["e"]["args"][0], f, k, hm) == ["a"]
    assert m.index.string_values(hm.body[1]["e"]["args"][0], f, k, hm) is None
    assert m.index.string_values(hm.body[2]["e"]["args"][0], f, k, hm) == ["x", "y"]


def test_cap_cycles_and_supertype_cycle(tmp_path):
    items = ", ".join(f'"v{i}"' for i in range(17))
    m, by = _model(tmp_path, {
        "src/main/java/com/x/K.java": ('package com.x; class K { static final String[] BIG = {' + items + '}; static final String[] OK = {' + items[:items.rindex(",")] + '};'
                                       ' static final String A = B; static final String B = A; void f() { g(BIG); g(OK); g(A); } void g(Object o) {} }'),
        "src/main/java/com/x/P.java": "package com.x; class P extends Q" + RUN,
        "src/main/java/com/x/Q.java": "package com.x; class Q extends P { void f() { run(); } }"})
    f, k = by["K"]
    body = next(x for x in k.methods if x.name == "f").body
    vals = [m.index.string_values(s["e"]["args"][0], f, k) for s in body]
    assert vals[0] is None and len(vals[1]) == 16 and vals[2] is None
    assert [t.name for t in m.index.supertypes(by["P"][1])] == ["Q"]
    assert [t.name for t in m.index.supertypes(by["Q"][1])] == ["P"]
    assert _call_targets(m, by, "Q", "f") == [("com.x.P", "run")]


def test_resolve_call_dedupes(tmp_path):
    m, by = _model(tmp_path, {
        "src/main/java/com/x/I.java": "package com.x; interface I { void run(); }",
        "src/main/java/com/x/J.java": "package com.x; interface J extends I {}",
        "src/main/java/com/x/C.java": "package com.x; class C implements I, J" + RUN,
        "src/main/java/com/x/U.java": "package com.x; class U { I i; void f() { i.run(); } }"})
    assert _call_targets(m, by, "U", "f") == [("com.x.C", "run")]
