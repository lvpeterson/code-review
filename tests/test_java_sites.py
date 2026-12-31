import pytest
from checks.javaengine import sites
from javaengine_util import fresh_model, write_tree


def model(root, body, imports="", head=""):
    write_tree(root, {"src/main/java/app/A.java":
                      f"package app;\n{imports}\nclass A {{\n{head}\nvoid run(String p) {{\n{body}\n}}\n}}\n"})
    return fresh_model(root)


def owners(m, name):
    return [s.owner for s in sites.sites(m, name)]


def test_receiver_types_follow_scopes(tmp_path):
    m = model(tmp_path, """
        { com.x.One a = null; a.go(); }
        com.x.Two a = null; a.go();
        for (com.x.Three b : list) { b.go(); }
        try { p.go(); } catch (IOException e) { e.go(); }
        run(() -> { a.go(); });
        a.go();""", "import java.io.IOException;")
    assert owners(m, "go") == ["com.x.One", "com.x.Two", "com.x.Three", "java.lang.String",
                               "java.io.IOException", "com.x.Two", "com.x.Two"]


def test_a_lambda_parameter_hides_the_outer_name(tmp_path):
    m = model(tmp_path, "com.x.One a = null; use(a -> a.go()); a.go();")
    assert owners(m, "go") == [None, "com.x.One"]


def test_a_lambda_body_is_seen_once_with_what_is_around_it(tmp_path):
    m = model(tmp_path, "http.csrf(c -> c.disable());")
    (s,) = sites.sites(m, "disable")
    assert [n.get("name") or n["k"] for n in s.inside] == ["lambda", "csrf"]


def test_static_calls_fields_and_initialisers(tmp_path):
    m = model(tmp_path, "JWT.decode(p);", "import com.auth0.jwt.JWT;",
              "static final Object X = JWT.create();\nstatic { JWT.verify(); }")
    assert owners(m, "decode") == owners(m, "create") == owners(m, "verify") == ["com.auth0.jwt.JWT"]
    assert sites.sites(m, "create")[0].body.m.name == "<field X>"


@pytest.mark.parametrize("imports,want", [
    ("import com.auth0.jwt.JWT;", True), ("import com.auth0.jwt.*;", True), ("import other.*;", False),
    ("import other.JWT;", False), ("", False)])
def test_on_needs_the_import(tmp_path, imports, want):
    m = model(tmp_path, "JWT.decode(p);", imports)
    assert sites.sites(m, "decode")[0].on("com.auth0.jwt.JWT") is want


def test_a_project_class_of_the_same_name_is_not_the_library(tmp_path):
    write_tree(tmp_path, {"src/main/java/app/JWT.java": "package app;\nclass JWT { static void decode(String s) {} }"})
    m = model(tmp_path, "JWT.decode(p);", "import com.auth0.jwt.*;")
    assert not sites.sites(m, "decode")[0].on("com.auth0.jwt.JWT")


def test_new_and_javax(tmp_path):
    m = model(tmp_path, 'Cookie c = new Cookie("a", p); c.setSecure(true);', "import javax.servlet.http.Cookie;")
    (n,) = sites.news(m, "Cookie")
    assert n.on("jakarta.servlet.http.Cookie") and n.body.type_of(n.args[1]) == "java.lang.String"
    assert sites.sites(m, "setSecure")[0].on("jakarta.servlet.http.Cookie")
    assert sites.literal(sites.sites(m, "setSecure")[0].args[0]) is True
    assert sites.strings(n, n.args[0], m) == ["a"] and sites.strings(n, n.args[1], m) is None


def test_test_sources_are_left_out(tmp_path):
    write_tree(tmp_path, {"src/test/java/app/T.java": "package app; class T { void t(A a) { a.go(); } }"})
    assert owners(model(tmp_path, ""), "go") == []


def test_long_chains_are_read(tmp_path):
    m = model(tmp_path, "b" + ".add(1)" * 400 + ".go();")
    assert (len(sites.sites(m, "add")), len(sites.sites(m, "go"))) == (400, 1)
