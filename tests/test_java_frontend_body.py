from checks.javaengine import ts
from checks.javaengine.frontend import _Ctx, lower_expr, lower_file


def body_of(src, name="f"):
    f = lower_file("A.java", "class A { " + src + " }")
    return next(m for m in f.types[0].methods if m.name == name), f


def test_call_chain_and_lambda():
    m, f = body_of('void f(HttpSecurity http) { http.authorizeHttpRequests(a -> a.requestMatchers("/x").permitAll()); }')
    call = m.body[0]["e"]
    assert call["k"] == "call" and call["name"] == "authorizeHttpRequests"
    lam = call["args"][0]
    assert lam["k"] == "lambda" and lam["params"] == ["a"]
    inner = lam["body"]
    assert inner["name"] == "permitAll" and inner["obj"]["name"] == "requestMatchers"
    assert any(mm.synthetic == "lambda" and mm.name == lam["method"] for mm in f.types[0].methods)


def test_text_block_switch_expression_and_pattern():
    m, _ = body_of('String f(Object o, int x) { var s = """\n    select *\n    from t\n    """; '
                   'int y = switch (x) { case 1 -> 2; default -> { yield 3; } }; '
                   'if (o instanceof String str) { return str; } return s; }')
    assert m.body[0] == {"k": "local", "type": "var", "name": "s",
                         "init": {"k": "lit", "t": "str", "v": "select *\nfrom t\n", "line": 1}, "line": 1}
    sw = m.body[1]["init"]
    assert sw["k"] == "switch" and len(sw["cases"]) == 2
    # The text block spans lines 1-4, so the switch and the pattern sit on line 4.
    assert sw["line"] == 4
    assert m.body[2]["c"] == {"k": "instanceof", "e": {"k": "name", "id": "o", "line": 4},
                              "type": "String", "bind": "str", "binds": [["String", "str"]],
                              "line": 4}


def test_concat_try_catch_and_anonymous_class():
    m, f = body_of('void f(String a) { try (var c = open()) { run("x" + a); } '
                   'catch (IOException | RuntimeException e) { } '
                   'new Thread(new Runnable() { public void run() { } }); }')
    t = m.body[0]
    assert t["k"] == "try" and t["catches"][0]["types"] == ["IOException", "RuntimeException"]
    arg = t["body"][0]["e"]["args"][0]
    assert arg["k"] == "bin" and arg["op"] == "+"
    anon = m.body[1]["e"]["args"][0]
    assert anon["k"] == "new" and anon["anon"] is not None
    assert any(inner.qualified == anon["anon"] for inner in f.types[0].inner)


def test_method_reference_and_unknown_fallback():
    m, _ = body_of("void f() { list.forEach(this::handle); }")
    mref = m.body[0]["e"]["args"][0]
    assert mref == {"k": "mref", "obj": {"k": "this", "line": 1}, "type": None, "name": "handle", "line": 1}
    src = b"class A { void f() { int[] a; } }"
    blk = ts.parse(src).root_node.named_children[0]
    ctx = _Ctx()  # plan 2 task 4: lower_expr requires a context
    assert lower_expr(blk, src, ctx) == {"k": "unknown", "line": 1, "text": src.decode()}
    assert lower_expr(None, src, ctx)["k"] == "unknown"


def test_switch_cases_guards_and_old_style_groups():
    m, _ = body_of('void f(Object o, int x) { '
                   'switch (o) { case String s when s.length() > 1 -> a(); case null, default -> b(); } '
                   'switch (x) { case 1: case 2: c(); break; default: d(); } }')
    new, old = m.body
    assert new["k"] == "switch"
    c0, c1 = new["cases"]
    assert c0["labels"][0]["k"] == "instanceof" and c0["labels"][0]["bind"] == "s"
    assert c0["guard"]["k"] == "bin" and c0["body"]["k"] == "call"
    assert [lab["k"] for lab in c1["labels"]] == ["lit", "name"] and c1["labels"][1]["id"] == "default"
    assert old["cases"][0]["labels"][0]["v"] == 1 and old["cases"][0]["body"] == []
    assert old["cases"][1]["labels"][0]["v"] == 2
    assert [s["k"] for s in old["cases"][1]["body"]] == ["expr", "break"]
    assert old["cases"][2]["labels"][0]["id"] == "default"


def test_control_flow_statements():
    m, _ = body_of('void f(java.util.List<String> l) { '
                   'int a = 1, b[] = {2}; '
                   'for (int i = 0, j = 1; i < 3; i++, j++) { continue; } '
                   'for (String s : l) { } '
                   'while (a > 0) a--; do { a++; } while (a < 2); '
                   'if (a == 1) x(); else if (a == 2) y(); else { z(); } '
                   'synchronized (this) { w(); } '
                   'lbl: for (;;) { break; } '
                   'throw new IllegalStateException(); }')
    kinds = [s["k"] for s in m.body]
    assert kinds == ["local", "local", "for", "foreach", "while", "do", "if", "sync", "labeled", "throw"]
    assert m.body[1]["type"] == "int[]" and m.body[1]["init"]["items"][0]["v"] == 2
    f_ = m.body[2]
    assert [i["name"] for i in f_["init"]] == ["i", "j"] and len(f_["update"]) == 2
    assert f_["update"][0] == {"k": "unary", "op": "post++", "e": {"k": "name", "id": "i", "line": 1}, "line": 1}
    assert m.body[3]["type"] == "String" and m.body[4]["body"][0]["k"] == "expr"
    assert m.body[6]["else"][0]["k"] == "if"
    assert m.body[8]["body"][0]["k"] == "for"


def test_expression_kinds():
    m, _ = body_of('void f(int[] a, Object o) { '
                   'x = (String) o; y = c ? 1 : 2; a[0] += 1; z = -a[1]; '
                   'int[][] n = new int[3][]; int[] q = new int[]{1, 2}; '
                   'Class<?> k = String.class; Object p = new java.io.File<>("x"); '
                   'java.util.function.Supplier<Object> s = Object::new; '
                   'Object u = (a, b) -> a; super.close(); }')
    e = [s["e"] for s in m.body if s["k"] == "expr"]
    assert e[0]["k"] == "assign" and e[0]["value"]["k"] == "cast" and e[0]["value"]["type"] == "String"
    assert e[1]["value"]["k"] == "cond"
    assert e[2]["op"] == "+=" and e[2]["target"]["k"] == "index"
    assert e[3]["value"] == {"k": "unary", "op": "-", "e": e[3]["value"]["e"], "line": 1}
    loc = {s["name"]: s["init"] for s in m.body if s["k"] == "local"}
    assert loc["n"]["k"] == "newarray" and len(loc["n"]["dims"]) == 1 and loc["n"]["items"] is None
    assert [i["v"] for i in loc["q"]["items"]] == [1, 2]
    assert loc["k"] == {"k": "class_lit", "type": "String", "line": 1}
    assert loc["p"]["type"] == "java.io.File"
    assert loc["s"]["obj"]["id"] == "Object" and loc["s"]["name"] == "new"
    assert loc["u"]["params"] == ["a", "b"]
    assert e[-1]["obj"] == {"k": "super", "line": 1}


def test_lambda_block_body_and_synthetic_method():
    m, f = body_of('void f() { Runnable r = () -> { go(); }; g(x -> x + 1); }')
    r = m.body[0]["init"]
    assert r["k"] == "lambda" and isinstance(r["body"], list) and r["body"][0]["k"] == "expr"
    syn = {mm.name: mm for mm in f.types[0].methods if mm.synthetic == "lambda"}
    assert len(syn) == 2 and all(n.startswith("lambda$1$") for n in syn)
    second = m.body[1]["e"]["args"][0]
    assert syn[second["method"]].params[0].name == "x"
    assert syn[second["method"]].body[0]["k"] == "return"


def test_local_class_and_field_lambda_and_constructor_body():
    f = lower_file("A.java", "class A { Runnable r = () -> {}; A() { this(1); } A(int x) { class L {} new L(); } }")
    t = f.types[0]
    assert any(m.synthetic == "lambda" for m in t.methods)
    ctor = next(m for m in t.methods if m.is_constructor and not m.params)
    assert ctor.body[0]["e"]["name"] == "this"
    ctor2 = next(m for m in t.methods if m.is_constructor and m.params)
    assert ctor2.body[0] == {"k": "local_class", "type": "L", "line": 1}
    assert any(i.name == "L" for i in t.inner)


def test_text_block_escapes_and_indent():
    m, _ = body_of('String f() { return """\n      a\\tb\n        c \\\n      d"""; }')
    assert m.body[0]["e"]["v"] == "a\tb\n  c d"


def test_damaged_body_never_raises():
    f = lower_file("A.java", "class A { void f() { int x = ; foo(( ; } }")
    assert f.types[0].methods[0].body is not None


def test_initializer_blocks_become_synthetic_methods():
    f = lower_file("A.java", "class A { static { run(x -> 1); } static { b(); } { init(); } "
                             "Object o = new Object() { { in(); } }; }")
    t = f.types[0]
    syn = [m for m in t.methods if m.synthetic == "init"]
    assert [m.name for m in syn] == ["<clinit>", "<clinit>", "<init>"]
    assert syn[0].modifiers == {"static"} and syn[2].modifiers == set()
    assert syn[2].body[0]["e"]["name"] == "init"
    assert any(m.synthetic == "lambda" for m in t.methods)
    assert [m.name for m in t.inner[0].methods] == ["<init>"]


def test_enum_constant_arguments_are_lowered():
    f = lower_file("A.java", "enum E { X(foo(a -> 1)), Y; E(Object o) {} }")
    t = f.types[0]
    x = next(fl for fl in t.fields if fl.name == "X")
    y = next(fl for fl in t.fields if fl.name == "Y")
    assert x.init["k"] == "new" and x.init["type"] == "E" and x.init["args"][0]["name"] == "foo"
    assert y.init is None
    assert any(m.synthetic == "lambda" for m in t.methods)


def test_record_pattern_bindings():
    m, _ = body_of("void f(Object o) { if (o instanceof Point(int x, Line(var a, String b)) && x > 0) { } "
                   "if (o instanceof String) { } "
                   "switch (o) { case Point(int p, int q) -> g(); default -> h(); } }")
    pat = m.body[0]["c"]["l"]
    assert pat["binds"] == [["int", "x"], ["var", "a"], ["String", "b"]] and pat["bind"] is None
    assert m.body[1]["c"]["binds"] == []
    assert m.body[2]["cases"][0]["labels"][0]["binds"] == [["int", "p"], ["int", "q"]]


def test_long_concatenation_lowers_fully():
    n = 1000
    expr = " + ".join(f"t{i}" for i in range(n))
    m, _ = body_of(f"String f() {{ return {expr}; }}")
    node, depth = m.body[0]["e"], 0
    right = node["r"]["id"]
    while node["k"] == "bin":
        assert node["r"]["k"] == "name"
        node, depth = node["l"], depth + 1
    assert depth == n - 1 and node == {"k": "name", "id": "t0", "line": 1} and right == f"t{n - 1}"


def test_assert_outer_new_and_constructor_invocations():
    f = lower_file("A.java", "class A { A(Outer outer) { outer.super(2); } "
                             "void f() { assert x > 0 : \"m\"; assert y; o.new Inner(1); new Foo(x)::bar; } }")
    t = f.types[0]
    ctor = next(m for m in t.methods if m.is_constructor)
    call = ctor.body[0]["e"]
    assert call["name"] == "super" and call["obj"]["id"] == "outer" and call["args"][0]["v"] == 2
    body = next(m for m in t.methods if m.name == "f").body
    assert body[0]["k"] == "assert" and body[0]["c"]["k"] == "bin" and body[0]["msg"]["v"] == "m"
    assert body[1]["msg"] is None
    assert body[2]["e"]["outer"]["id"] == "o" and body[2]["e"]["type"] == "Inner"
    assert body[3]["e"]["obj"]["k"] == "new" and body[3]["e"]["type"] is None
    m, _ = body_of("void f() { new Foo(); }")
    assert m.body[0]["e"]["outer"] is None
