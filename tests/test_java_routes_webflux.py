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
    assert routes_spring.discover_functional(fresh_model(tmp_path)) is not None
