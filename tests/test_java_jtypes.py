"""Expression typer for the Java taint engine."""
from __future__ import annotations

import pytest

from checks.javaengine import names, taint_tables
from checks.javaengine.ir import iter_types
from checks.javaengine.jtypes import LIB_RETURNS, LIB_SUPERS, TypeEnv
from tests.javaengine_util import fresh_model, write_tree

SRC = "src/main/java/com/example/"


def env_for(tmp_path, files, cls="App", method="run"):
    write_tree(tmp_path, {SRC + name: text for name, text in files.items()})
    model = fresh_model(tmp_path)
    for f in model.files:
        for t in iter_types(f):
            if t.name == cls:
                m = next(x for x in t.methods if x.name == method)
                return TypeEnv(model.index, f, t, m), m
    raise AssertionError("class not found")


def walk(env, m):
    """Declare the top-level locals in order; return the other expression statements' types."""
    out = []
    for st in m.body:
        if st["k"] == "local":
            env.declare(st["name"], st["type"], init=st["init"])
        elif st["k"] in ("expr", "return"):
            out.append(env.type_of(st["e"]))
    return out


def app(body, imports="", params="", members=""):
    return (f"package com.example;\n{imports}\npublic class App {{\n{members}\n"
            f"  void run({params}) throws Exception {{\n{body}\n  }}\n}}\n")


def types_of(tmp_path, body, imports="", params="", members="", extra=None):
    env, m = env_for(tmp_path, {"App.java": app(body, imports, params, members), **(extra or {})})
    return walk(env, m)


def name(ident):
    return {"k": "name", "id": ident, "line": 1}


def test_local_param_and_field_types(tmp_path):
    env, m = env_for(tmp_path, {"App.java": app(
        "var s = new StringBuilder();",
        "import javax.servlet.http.HttpServletRequest;\nimport org.springframework.jdbc.core.JdbcTemplate;",
        "HttpServletRequest req", "private JdbcTemplate jdbc;")})
    walk(env, m)
    assert env.type_of(name("req")) == "javax.servlet.http.HttpServletRequest"
    assert env.type_of(name("jdbc")) == "org.springframework.jdbc.core.JdbcTemplate"
    assert env.type_of(name("s")) == "java.lang.StringBuilder"
    assert env.type_of({"k": "field", "obj": {"k": "this"}, "name": "jdbc"}) \
        == "org.springframework.jdbc.core.JdbcTemplate"


def test_chain_return_types(tmp_path):
    assert types_of(tmp_path, "Runtime.getRuntime(); Paths.get(a).resolve(b);",
                    "import java.nio.file.Paths;", "String a, String b") \
        == ["java.lang.Runtime", "java.nio.file.Path"]


def test_in_repo_call_return_type(tmp_path):
    db = ("package com.example;\nimport java.sql.Connection;\n"
          "public class Db { public static Connection open() { return null; }\n"
          "  public Connection get() { return null; } }\n")
    assert types_of(tmp_path, "Db.open(); db.get().createStatement(); mine(); this.mine();",
                    params="Db db", members="String mine() { return null; }",
                    extra={"Db.java": db}) \
        == ["java.sql.Connection", "java.sql.Statement", "java.lang.String", "java.lang.String"]


def test_unknown_is_none(tmp_path):
    env, m = env_for(tmp_path, {"App.java": app("var x = mystery(); x.foo(); other.thing(); return y;")})
    assert walk(env, m) == [None, None, None]
    assert env.type_of(name("x")) is None
    assert env.type_of({"k": "lit", "t": "null", "v": None}) is None
    assert env.type_of({"k": "unknown"}) is None
    assert env.type_of(None) is None


def test_java_lang_names_are_qualified(tmp_path):
    assert types_of(tmp_path, "Integer i = 1; return i; Integer.valueOf(a); Long.parseLong(a); new ProcessBuilder(a);",
                    params="String a") \
        == ["java.lang.Integer", "java.lang.Integer", "long", "java.lang.ProcessBuilder"]


def test_in_repo_type_shadows_java_lang(tmp_path):
    mine = "package com.example;\npublic class Integer { static String parseInt(String s) { return s; } }\n"
    assert types_of(tmp_path, "Integer i = null; return i; Integer.parseInt(a);", params="String a",
                    extra={"Integer.java": mine}) \
        == ["com.example.Integer", "java.lang.String"]


def test_import_shadows_java_lang_and_tables(tmp_path):
    assert types_of(tmp_path, "return i; return u;", "import com.vendor.Integer;\nimport com.vendor.UUID;",
                    "Integer i, UUID u") == ["com.vendor.Integer", "com.vendor.UUID"]


def test_wildcard_import_resolves_only_known_types(tmp_path):
    other = "package com.example.util;\npublic class Helper {}\n"
    assert types_of(tmp_path, "return a; return b; return c; return d; Files.readString(p);",
                    "import java.nio.file.*;\nimport com.example.util.*;\nimport com.vendor.*;",
                    "Path a, Helper b, Widget c, UUID d, Path p",
                    extra={"util/Helper.java": other}) \
        == ["java.nio.file.Path", "com.example.util.Helper", "Widget", "UUID", "java.lang.String"]


def test_inputstream_argument_type(tmp_path):
    assert types_of(tmp_path, "file.getInputStream(); file.getOriginalFilename();",
                    "import org.springframework.web.multipart.MultipartFile;", "MultipartFile file") \
        == ["java.io.InputStream", "java.lang.String"]


def test_string_literal_and_concat_are_string(tmp_path):
    assert types_of(tmp_path, 'return "a"; return "a" + n; return n + x + "b"; return n + 1; return a + b;',
                    params="int n, Object x, String a, Object b") \
        == ["java.lang.String", "java.lang.String", "java.lang.String", None, "java.lang.String"]


def test_arrays_keep_their_suffix(tmp_path):
    assert types_of(tmp_path, "return cmd; return cmd[0]; return rest; return new String[]{a}; req.getCookies()[0].getValue();",
                    "import jakarta.servlet.http.HttpServletRequest;",
                    "String[] cmd, HttpServletRequest req, String a, String... rest") \
        == ["java.lang.String[]", "java.lang.String", "java.lang.String[]", "java.lang.String[]",
            "java.lang.String"]


def test_class_argument_and_client_specs(tmp_path):
    assert types_of(tmp_path, "em.unwrap(Session.class).createQuery(a); em.unwrap(Session.class); "
                              "web.post().uri(a); ctx.getBean(JdbcTemplate.class);",
                    "import jakarta.persistence.EntityManager;\nimport org.hibernate.Session;\n"
                    "import org.springframework.context.ApplicationContext;\n"
                    "import org.springframework.jdbc.core.JdbcTemplate;\n"
                    "import org.springframework.web.reactive.function.client.WebClient;",
                    "EntityManager em, WebClient web, ApplicationContext ctx, String a") \
        == [None, "org.hibernate.Session",
            "org.springframework.web.reactive.function.client.WebClient.RequestBodySpec",
            "org.springframework.jdbc.core.JdbcTemplate"]


def test_unproven_receiver_gives_simple_name(tmp_path):
    # No import: `Paths` cannot be proven to be java.nio.file.Paths.
    assert types_of(tmp_path, "Paths.get(a);", params="String a") == ["Path"]


def test_cast_cond_assign_and_enclosing_fields(tmp_path):
    assert types_of(tmp_path, "return (String) o; return f ? a : null; x = a; return new Request.Builder().url(a).build();",
                    "import okhttp3.Request;", "Object o, boolean f, String a, String x") \
        == ["java.lang.String", "java.lang.String", "java.lang.String", "okhttp3.Request"]


def test_block_scopes(tmp_path):
    env, _ = env_for(tmp_path, {"App.java": app("", members="private String v;")})
    env.push()
    env.declare("v", "int")
    env.push()
    env.declare("v", "")          # untyped lambda parameter: unknown, not the field
    assert env.type_of(name("v")) is None
    env.pop()
    assert env.type_of(name("v")) == "int"
    env.pop()
    assert env.type_of(name("v")) == "java.lang.String"


def test_supers(tmp_path):
    repo = ("package com.example;\nimport org.springframework.jdbc.core.JdbcTemplate;\n"
            "public class Repo extends JdbcTemplate implements AutoCloseable {}\n")
    env, _ = env_for(tmp_path, {"App.java": app(""), "Repo.java": repo})
    assert env.supers("com.example.Repo") == [
        "org.springframework.jdbc.core.JdbcTemplate", "java.lang.AutoCloseable",
        "org.springframework.jdbc.core.JdbcOperations"]
    assert env.supers("java.sql.PreparedStatement") == ["java.sql.Statement"]
    assert env.supers("javax.servlet.http.HttpServletRequest") == ["jakarta.servlet.ServletRequest"]
    assert env.supers("com.example.Nothing") == []


def test_deep_chain_does_not_recurse(tmp_path):
    env, _ = env_for(tmp_path, {"App.java": app("")})
    expr = {"k": "new", "type": "StringBuilder", "args": [], "anon": None}
    for _ in range(5000):
        expr = {"k": "call", "obj": expr, "name": "append", "args": []}
    assert env.type_of(expr) == "java.lang.StringBuilder"
    expr = name("a")
    for _ in range(5000):
        expr = {"k": "bin", "op": "+", "l": expr, "r": {"k": "lit", "t": "str", "v": "x"}}
    assert env.type_of(expr) == "java.lang.String"


# The frontend lowers call chains recursively and gives up near 490 calls: the longer chain is unknown.
@pytest.mark.parametrize("calls,expected", [(300, "java.lang.StringBuilder"), (600, None)])
def test_deep_chain_from_source(tmp_path, calls, expected):
    chain = "new StringBuilder()" + ".append(a)" * calls
    assert types_of(tmp_path, chain + ";", params="String a") == [expected]


@pytest.mark.parametrize("type_q,method", [
    ("java.sql.Connection", "createStatement"), ("javax.sql.DataSource", "getConnection"),
    ("java.lang.Runtime", "getRuntime"), ("java.net.URI", "create"),
    ("java.net.http.HttpRequest", "newBuilder"),
    ("org.springframework.web.reactive.function.client.WebClient", "get"),
    ("org.springframework.web.client.RestClient", "post"),
    ("jakarta.ws.rs.client.ClientBuilder", "newClient"),
])
def test_table_chains_have_a_return_path(type_q, method):
    assert (type_q, method) in LIB_RETURNS


def test_lib_supers_point_at_lists():
    assert all(isinstance(v, list) for v in LIB_SUPERS.values())
    assert LIB_SUPERS["java.sql.PreparedStatement"] == ["java.sql.Statement"]
    assert taint_tables.lookup_sinks("java.sql.PreparedStatement", "execute",
                                     LIB_SUPERS["java.sql.PreparedStatement"])


def test_long_concatenation_elsewhere_keeps_static_receivers(tmp_path):
    big = ("package com.example;\npublic class Big { void f() { String s = "
           + " + ".join(['"x"'] * 3000) + "; } }\n")
    env, m = env_for(tmp_path, {"App.java": app("Runtime.getRuntime().exec(q);", params="String q"),
                                "Big.java": big})
    receiver = m.body[0]["e"]["obj"]
    assert env.type_of(receiver) == "java.lang.Runtime"
    assert env.type_of(receiver) == "java.lang.Runtime"


def test_failed_maps_are_cached_and_nested_classes_stay_unknown(tmp_path, monkeypatch):
    env, _ = env_for(tmp_path, {"App.java": app("Runnable r = new Runnable() { public void run() {} };",
                                                members="private String v;")})
    calls = []

    def boom(*args):
        calls.append(1)
        raise RecursionError

    monkeypatch.setattr(names, "_find_anon_and_lambdas", boom)
    assert env.type_of(name("Runtime")) == "java.lang.Runtime"
    assert env.type_of(name("Files")) == "Files"
    assert len(calls) == 1
    anon = env.t.inner[0]
    assert env.index._lookup_var("v2", env.f, anon, None)[:2] == ("local", None)


def test_type_variables_are_unknown(tmp_path):
    box = ("package com.example;\npublic class Box<V> { V value; V get() { return value; }\n"
           "  V[] all() { return null; } }\n")
    env, m = env_for(tmp_path, {"App.java": (
        "package com.example;\nimport java.sql.Statement;\npublic class App<E> {\n  E item;\n"
        "  <T> T id(T t) { return t; }\n"
        "  <T, S extends Statement> void run(T q, S st, T[] many, Box<String> box) {\n"
        "    return q; return st; return many; return many[0]; return item; return id(q);\n"
        "    return box.value; return box.get(); return box.all(); return (T) q;\n  }\n}\n"),
        "Box.java": box})
    assert walk(env, m) == [None] * 10


def test_type_variables_reach_local_anonymous_and_lambda_scopes(tmp_path):
    env, _ = env_for(tmp_path, {"App.java": (
        "package com.example;\npublic class App {\n  <T> void run(T q) {\n"
        "    class Local { T f; void in(T a) {} }\n"
        "    Runnable r = new Runnable() { public void run() { String s = null; } };\n"
        "    Runnable l = () -> {};\n  }\n}\n")})
    local, anon = env.t.inner
    assert local.type_vars == anon.type_vars == ("T",)
    assert [x.type_vars for x in env.t.methods if x.name.startswith("lambda$")] == [("T",)]
    assert [x.type_vars for x in local.methods] == [("T",)]


def test_qualified_this(tmp_path):
    assert types_of(tmp_path, "return App.this; App.this.jdbc.execute(a); return App.this.jdbc; return Other.this;",
                    "import org.springframework.jdbc.core.JdbcTemplate;", "String a",
                    "private JdbcTemplate jdbc;") \
        == ["com.example.App", None, "org.springframework.jdbc.core.JdbcTemplate", None]


@pytest.mark.parametrize("inner_extends,expected", [
    ("", "org.springframework.jdbc.core.JdbcTemplate"),
    (" implements Runnable", "org.springframework.jdbc.core.JdbcTemplate"),
    (" extends com.vendor.Base", None),
])
def test_unqualified_call_is_looked_up_outward(tmp_path, inner_extends, expected):
    text = ("package com.example;\nimport org.springframework.jdbc.core.support.JdbcDaoSupport;\n"
            "public class App extends JdbcDaoSupport {\n"
            f"  class Inner{inner_extends} {{ void run() {{ return getJdbcTemplate(); }} }}\n}}\n")
    env, m = env_for(tmp_path, {"App.java": text}, cls="Inner")
    assert walk(env, m) == [expected]


def test_library_table_gaps(tmp_path):
    assert types_of(tmp_path, "return dir.listFiles(); return conn.getInputStream(); return http.getInputStream();",
                    "import java.io.File;\nimport java.net.URLConnection;\nimport java.net.HttpURLConnection;",
                    "File dir, URLConnection conn, HttpURLConnection http") \
        == ["java.io.File[]", "java.io.InputStream", "java.io.InputStream"]


@pytest.mark.parametrize("base", ["HttpServlet", "GenericServlet"])
def test_servlet_context_in_servlet_subclass(tmp_path, base):
    package = "jakarta.servlet.http" if base == "HttpServlet" else "jakarta.servlet"
    text = (f"package com.example;\nimport {package}.{base};\n"
            f"public class App extends {base} {{ void run() {{ return getServletContext(); }} }}\n")
    env, m = env_for(tmp_path, {"App.java": text})
    assert walk(env, m) == ["jakarta.servlet.ServletContext"]


def test_element_type(tmp_path):
    env, _ = env_for(tmp_path, {"App.java": app("", "import java.util.*;\nimport java.io.File;")})
    assert env.element_type("java.io.File[]") == "java.io.File"
    assert env.element_type("java.lang.String[][]") == "java.lang.String[]"
    assert env.element_type("List<String>") == "java.lang.String"
    assert env.element_type("java.util.Set<? extends File>") == "java.io.File"
    assert env.element_type("Collection<Map<String, File>>") == "java.util.Map"
    assert env.element_type("Iterable<String[]>") == "java.lang.String[]"
    for unknown in (None, "", "java.util.List", "List<?>", "List<? super File>", "Map<String, File>",
                    "Optional<String>", "java.lang.String"):
        assert env.element_type(unknown) is None
