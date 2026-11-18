from javaengine_util import write_tree, fresh_model
from checks.javaengine import routes_spring

SRC = '''package com.x;
import static org.springframework.web.reactive.function.server.RequestPredicates.*;
import static org.springframework.web.reactive.function.server.RouterFunctions.*;
class Router {
  @Bean RouterFunction<ServerResponse> api(UserHandler h) {
    return route(GET("/users/{id}"), h::get)
        .andRoute(POST("/users"), h::create)
        .and(route().path("/admin", b -> b.DELETE("/users/{id}", h::delete)).build());
  }
}
class UserHandler {
  Mono<ServerResponse> get(ServerRequest r) { return null; }
  Mono<ServerResponse> create(ServerRequest r) { return null; }
  Mono<ServerResponse> delete(ServerRequest r) { return null; }
}
'''


def _routes(tmp_path, files):
    write_tree(tmp_path, files)
    return routes_spring.discover_functional(fresh_model(tmp_path))


def test_functional_routes_and_handlers(tmp_path):
    write_tree(tmp_path, {"src/main/java/com/x/Router.java": SRC})
    rs = routes_spring.discover_functional(fresh_model(tmp_path))
    assert sorted((r.path, tuple(r.methods), r.handler_name) for r in rs) == [
        ("/admin/users/{id}", ("DELETE",), "delete"),
        ("/users", ("POST",), "create"),
        ("/users/{id}", ("GET",), "get"),
    ]
    assert all(r.meta["kind"] == "webflux" and r.meta["api_surface"] for r in rs)
    assert next(r for r in rs if r.handler_name == "get").source_start_line == 12


def test_builder_nest_lambda_and_unresolved(tmp_path):
    src = '''package com.x;
import static org.springframework.web.reactive.function.server.RequestPredicates.*;
import static org.springframework.web.reactive.function.server.RouterFunctions.*;
class R {
  static final String BASE = "/v1";
  @Bean RouterFunction<ServerResponse> api(UserHandler h, String dyn, RequestPredicate p) {
    return route()
        .GET(BASE + "/a", h::get)
        .POST("/b", req -> ServerResponse.ok().build())
        .nest(path("/n"), b -> b.PUT("/c", h::get))
        .GET(dyn, h::get)
        .GET("/d", unknown())
        .build()
        .and(nest(path("/m").and(accept(MediaType.APPLICATION_JSON)), route(GET("/e"), h::get)))
        .andRoute(p, h::get);
  }
}
class UserHandler { Mono<ServerResponse> get(ServerRequest r) { return null; } }
'''
    rs = _routes(tmp_path, {"src/main/java/com/x/R.java": src})
    got = {(r.path, tuple(r.methods)) for r in rs}
    assert ("/v1/a", ("GET",)) in got and ("/n/c", ("PUT",)) in got and ("/m/e", ("GET",)) in got
    lam = next(r for r in rs if r.path == "/b")
    assert lam.methods == ["POST"] and lam.meta["handler"][1].startswith("lambda$")
    assert lam.source_start_line == 9
    assert sum(r.path == "<unresolved>" and r.meta["path_unresolved"] for r in rs) == 2
    d = next(r for r in rs if r.path == "/d")
    assert d.source_start_line == d.source_end_line == 12 and d.meta["partial"] is False
    assert all("path_unresolved" not in r.meta for r in rs if r.path != "<unresolved>")


def test_base_path_and_non_router_methods(tmp_path):
    files = {
        "src/main/java/com/x/R.java": '''package com.x;
class R {
  RouterFunction<ServerResponse> api(H h) { return route(GET("/x"), h::go); }
  Object other(H h) { return route(GET("/ignored"), h::go); }
}
class H { Mono<ServerResponse> go(ServerRequest r) { return null; } }
''',
        "src/main/resources/application.properties": "spring.webflux.base-path=/api\n",
    }
    rs = _routes(tmp_path, files)
    assert [(r.path, r.meta["kind"]) for r in rs] == [("/api/x", "webflux")]
    model = fresh_model(tmp_path)
    first = routes_spring.discover_functional(model)
    assert first is model.cache["routes_functional"]
    assert routes_spring.discover_functional(model) is first


HEAD = '''package com.x;
import static org.springframework.web.reactive.function.server.RequestPredicates.*;
import static org.springframework.web.reactive.function.server.RouterFunctions.*;
'''
HANDLER = "class H { Mono<ServerResponse> go(ServerRequest r) { return null; } }\n"


def _src(body):
    return HEAD + body + HANDLER


def _pairs(rs):
    return sorted((r.path, tuple(r.methods)) for r in rs)


def test_helper_in_same_class_inherits_prefix_and_is_not_standalone(tmp_path):
    rs = _routes(tmp_path, {"src/main/java/com/x/R.java": _src('''
class R {
  @Bean RouterFunction<ServerResponse> api(H h) {
    return nest(path("/api"), users(h)).andNest(path("/b"), users(h))
        .and(route().path("/p", users(h)).build());
  }
  RouterFunction<ServerResponse> users(H h) { return route(GET("/users"), h::go); }
}
''')})
    assert _pairs(rs) == [("/api/users", ("GET",)), ("/b/users", ("GET",)), ("/p/users", ("GET",))]


def test_helper_in_other_class_and_top_level_helper_standalone(tmp_path):
    rs = _routes(tmp_path, {"src/main/java/com/x/R.java": _src('''
class R {
  @Bean RouterFunction<ServerResponse> api(Other o, H h) {
    return nest(path("/api"), o.users(h));
  }
  @Bean RouterFunction<ServerResponse> top(H h) { return route(GET("/top"), h::go); }
}
class Other {
  RouterFunction<ServerResponse> users(H h) { return route(GET("/users"), h::go); }
}
''')})
    assert _pairs(rs) == [("/api/users", ("GET",)), ("/top", ("GET",))]


def test_uninlinable_nested_argument_gets_placeholder(tmp_path):
    rs = _routes(tmp_path, {"src/main/java/com/x/R.java": _src('''
class R {
  RouterFunction<ServerResponse> field;
  @Bean RouterFunction<ServerResponse> api(H h, Ext ext) {
    return nest(path("/a"), ext.routes())
        .andNest(path("/b"), field)
        .and(route().path("/c", this::sub).build());
  }
  void sub(RouterFunctions.Builder b) { b.GET("/inner", null); }
}
''')})
    assert len(rs) == 3
    for r in rs:
        assert r.path == "<unresolved>" and r.methods == ["GET", "POST", "PUT", "DELETE", "PATCH"]
        assert r.meta["path_unresolved"] and r.meta["methods_unresolved"]
        assert r.meta["handler"][0] is None and r.meta["handler"][2] is None
    assert sorted(r.line for r in rs) == [8, 9, 10]


def test_recursive_helper_is_placeholder_not_dropped(tmp_path):
    rs = _routes(tmp_path, {"src/main/java/com/x/R.java": _src('''
class R {
  @Bean RouterFunction<ServerResponse> api(H h) {
    return route(GET("/x"), h::go).and(nest(path("/r"), api(h)));
  }
}
''')})
    assert sorted(r.path for r in rs) == ["/x", "<unresolved>"]


def test_predicate_and_with_unresolved_or_negated_side_is_unresolved(tmp_path):
    rs = _routes(tmp_path, {"src/main/java/com/x/R.java": _src('''
class R {
  @Bean RouterFunction<ServerResponse> api(H h, RequestPredicate custom) {
    return route(path("/a").and(custom), h::go)
        .andRoute(path("/b").and(accept(MediaType.TEXT_PLAIN)), h::go)
        .andRoute(GET("/n").negate(), h::go)
        .andRoute(RequestPredicates.accept(MediaType.TEXT_PLAIN), h::go)
        .andRoute(RequestPredicates.all(), h::go);
  }
}
''')})
    assert [(r.path, bool(r.meta.get("path_unresolved"))) for r in rs] == [
        ("<unresolved>", True), ("/b", False), ("<unresolved>", True), ("/", False), ("/", False)]
    assert all(r.meta["handler"] == ("com.x.H", "go", 1) for r in rs)


def test_unresolved_handler_keeps_tuple_shape(tmp_path):
    rs = _routes(tmp_path, {"src/main/java/com/x/R.java": _src('''
class R {
  @Bean RouterFunction<ServerResponse> api(H h) { return route(GET("/x"), unknownHandler()); }
}
''')})
    assert rs[0].meta["handler"] == (None, "unknownHandler", None)


def test_bean_helper_is_served_standalone_and_nested(tmp_path):
    rs = _routes(tmp_path, {"src/main/java/com/x/R.java": _src('''
class R {
  @Bean RouterFunction<ServerResponse> api(H h) { return nest(path("/api"), users(h)); }
  @Bean RouterFunction<ServerResponse> users(H h) { return route(GET("/users"), h::go); }
}
''')})
    assert _pairs(rs) == [("/api/users", ("GET",)), ("/users", ("GET",))]


def test_and_with_unresolved_router_argument_gets_placeholder(tmp_path):
    rs = _routes(tmp_path, {"src/main/java/com/x/R.java": _src('''
class R {
  @Bean RouterFunction<ServerResponse> api(H h, Ext ext) {
    return route(GET("/x"), h::go).and(ext.routes()).andOther(ext.more());
  }
}
''')})
    assert sorted(r.path for r in rs) == ["/x", "<unresolved>", "<unresolved>"]
    ph = [r for r in rs if r.path == "<unresolved>"]
    assert all(r.meta["path_unresolved"] and r.meta["methods_unresolved"] for r in ph)
    assert sorted(r.handler_name for r in ph) == ["more", "routes"]


def test_unresolved_build_receiver_is_not_structural(tmp_path):
    rs = _routes(tmp_path, {"src/main/java/com/x/R.java": _src('''
class R {
  @Bean RouterFunction<ServerResponse> api(H h, Ext ext) {
    return nest(path("/a"), ext.builder().build())
        .and(route().GET("/ok", h::go).build());
  }
}
''')})
    assert _pairs(rs) == [("/ok", ("GET",)),
                          ("<unresolved>", ("GET", "POST", "PUT", "DELETE", "PATCH"))]


def test_root_returning_unresolved_call_gets_placeholder(tmp_path):
    rs = _routes(tmp_path, {"src/main/java/com/x/R.java": _src('''
class R {
  @Bean RouterFunction<ServerResponse> api(Ext ext) {
    return ext.routes();
  }
}
''')})
    assert len(rs) == 1 and rs[0].path == "<unresolved>" and rs[0].meta["path_unresolved"]
    assert rs[0].meta["handler"] == (None, "routes", None)


def test_handler_tuple_names_callee_and_recursion_names_helper(tmp_path):
    rs = _routes(tmp_path, {"src/main/java/com/x/R.java": _src('''
class R {
  @Bean RouterFunction<ServerResponse> api(H h) {
    return route(GET("/x"), make()).and(nest(path("/r"), api(h)));
  }
}
''')})
    assert sorted((r.path, r.meta["handler"][1]) for r in rs) == [("/x", "make"), ("<unresolved>", "api")]


def test_builder_not_rooted_at_the_dsl_is_placeholder(tmp_path):
    rs = _routes(tmp_path, {"src/main/java/com/x/R.java": _src('''
class R {
  @Bean RouterFunction<ServerResponse> api(H h, Ext ext) {
    return nest(path("/a"), ext.route().build())
        .andNest(path("/b"), ext.builder().GET("/x", h::go).build())
        .andNest(path("/c"), RouterFunctions.route().GET("/ok", h::go).build());
  }
}
''')})
    got = _pairs(rs)
    assert ("/c/ok", ("GET",)) in got
    assert sum(r.path == "<unresolved>" and r.meta["methods_unresolved"] for r in rs) == 2


def test_non_call_returns_get_placeholder(tmp_path):
    rs = _routes(tmp_path, {"src/main/java/com/x/R.java": _src('''
class R {
  RouterFunction<ServerResponse> routes;
  @Bean RouterFunction<ServerResponse> a() { return this.routes; }
  @Bean RouterFunction<ServerResponse> b(H h, boolean f) {
    return f ? route(GET("/t"), h::go) : routes;
  }
  @Bean RouterFunction<ServerResponse> c(H h) {
    RouterFunction<ServerResponse> r = route(GET("/local"), h::go);
    return r;
  }
  @Bean RouterFunction<ServerResponse> d(Ext ext) {
    RouterFunction<ServerResponse> r = ext.routes();
    return r;
  }
}
''')})
    assert sorted(r.path for r in rs) == ["/local", "/t", "<unresolved>", "<unresolved>", "<unresolved>"]


def test_predicate_and_chain_is_not_a_router_argument(tmp_path):
    rs = _routes(tmp_path, {"src/main/java/com/x/R.java": _src('''
class R {
  @Bean RouterFunction<ServerResponse> api(H h) {
    RequestPredicate p = GET("/a").and(accept(MediaType.APPLICATION_JSON));
    RequestPredicate q = RequestPredicates.path("/q").and(RequestPredicates.accept(MediaType.TEXT_PLAIN));
    return route(GET("/x"), h::go);
  }
}
''')})
    assert _pairs(rs) == [("/x", ("GET",))]


def test_router_local_with_non_call_initializer_and_null_return(tmp_path):
    rs = _routes(tmp_path, {"src/main/java/com/x/R.java": _src('''
class R {
  RouterFunction<ServerResponse> routes;
  @Bean RouterFunction<ServerResponse> a() {
    RouterFunction<ServerResponse> r = routes;
    return r;
  }
  @Bean RouterFunction<ServerResponse> b() { return null; }
}
''')})
    assert [r.path for r in rs] == ["<unresolved>"]
    assert rs[0].meta["handler"] == (None, "routes", None)


def test_functional_routes_record_security_path_without_base_path(tmp_path):
    rs = _routes(tmp_path, {
        "src/main/resources/application.properties": "spring.webflux.base-path=/svc\n",
        "src/main/java/com/x/Router.java": SRC})
    got = {(r.path, r.meta["security_path"]) for r in rs}
    assert ("/svc/users/{id}", "/users/{id}") in got


def test_router_local_placeholders_follow_source_order(tmp_path):
    rs = _routes(tmp_path, {"src/main/java/com/x/R.java": _src('''
class R {
  @Bean RouterFunction<ServerResponse> api(H h, Ext ext) {
    RouterFunction<ServerResponse> zeta = ext.one();
    RouterFunction<ServerResponse> alpha = ext.two();
    RouterFunction<ServerResponse> mid = ext.three();
    RouterFunction<ServerResponse> beta = ext.four();
    return route(GET("/x"), h::go);
  }
}
''')})
    assert [r.handler_name for r in rs if r.path == "<unresolved>"] == ["one", "two", "three", "four"]
