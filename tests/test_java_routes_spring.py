from javaengine_util import write_tree, fresh_model
from checks.javaengine import routes_spring

CTL = '''package com.x;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping({"/api", "/v2"})
public class OrderController {
    @GetMapping(path = {"/orders/{order-id}", "/o/{order-id}"}, produces = MediaType.APPLICATION_XML_VALUE)
    public OrderDto get(@PathVariable("order-id") Long orderId, @RequestParam String q) { return null; }
    @RequestMapping("/any")
    public void any() {}
    @PreAuthorize("hasRole('A')") @PostMapping("/orders")
    public void create(@RequestBody @Valid OrderDto dto) {}
    public record OrderDto(String name) {}
}
'''


def _routes(tmp_path, files):
    write_tree(tmp_path, files)
    return routes_spring.discover(fresh_model(tmp_path))


def test_arrays_aliases_verbs_and_params(tmp_path):
    rs = _routes(tmp_path, {"src/main/java/com/x/OrderController.java": CTL})
    paths = sorted((r.path, tuple(r.methods)) for r in rs)
    assert ("/api/orders/{order-id}", ("GET",)) in paths and ("/v2/o/{order-id}", ("GET",)) in paths
    assert ("/api/any", ("GET", "POST", "PUT", "DELETE", "PATCH")) in paths
    get = next(r for r in rs if r.path == "/api/orders/{order-id}")
    assert get.path_variable_binding_names == ["orderId"] and get.extra_param_names == ["q"]
    assert get.xml_media_types == ["MediaType.APPLICATION_XML_VALUE"]
    assert get.meta["api_surface"] is True and get.meta["kind"] == "spring"
    create = next(r for r in rs if r.methods == ["POST"] and r.path == "/api/orders")
    assert create.auth_decorators == ["PreAuthorize"] and create.request_body_validations == {"dto": True}
    assert len(rs) == 2 * 2 + 2 + 2


def test_modern_syntax_controller_keeps_routes(tmp_path):
    src = CTL.replace("public void any() {}",
                      'public String any() { var s = """\n  x\n  """; return switch (s.length()) { case 0 -> "a"; default -> s; }; }')
    rs = _routes(tmp_path, {"src/main/java/com/x/OrderController.java": src})
    assert any(r.path == "/api/any" for r in rs)


def test_interface_declared_mapping_and_meta_annotation(tmp_path):
    rs = _routes(tmp_path, {
        "src/main/java/com/x/Api.java": 'package com.x; public interface Api { @GetMapping("/items/{id}") Item get(@PathVariable("id") Long id); }',
        "src/main/java/com/x/MyRest.java": "package com.x; @RestController public @interface MyRest {}",
        "src/main/java/com/x/Impl.java": "package com.x; @MyRest class Impl implements Api { public Item get(Long id) { return null; } }",
    })
    assert [(r.path, r.handler_name, r.file) for r in rs] == [("/items/{id}", "get", "src/main/java/com/x/Impl.java")]
    assert rs[0].path_variable_binding_names == ["id"]


def test_context_path_and_unresolved_path(tmp_path):
    rs = _routes(tmp_path, {
        "src/main/resources/application.properties": "server.servlet.context-path=/app\n",
        "src/main/java/com/x/C.java": 'package com.x; @Controller class C { @GetMapping(Routes.dyn()) String v() { return "v"; } @GetMapping("/p") String p() { return "p"; } }',
    })
    by = {r.handler_name: r for r in rs}
    assert by["p"].path == "/app/p" and by["p"].meta["api_surface"] is False
    assert by["v"].path == "<unresolved>" and by["v"].meta["path_unresolved"] is True


def test_webflux_kind_and_spring_data_rest(tmp_path):
    rs = _routes(tmp_path, {
        "pom.xml": ("<project><dependencies>"
                    "<dependency><artifactId>spring-boot-starter-webflux</artifactId></dependency>"
                    "<dependency><artifactId>spring-boot-starter-data-rest</artifactId></dependency>"
                    "</dependencies></project>"),
        "src/main/java/com/x/R.java": 'package com.x; @RestController class R { @GetMapping("/r") Mono<String> r() { return null; } }',
        "src/main/java/com/x/UserRepo.java": "package com.x; interface UserRepo extends JpaRepository<User, Long> {}",
        "src/main/java/com/x/HiddenRepo.java": "package com.x; @RepositoryRestResource(exported = false) interface HiddenRepo extends CrudRepository<Secret, Long> {}",
    })
    assert next(r for r in rs if r.path == "/r").meta["kind"] == "webflux"
    sd = sorted((r.path, tuple(r.methods)) for r in rs if r.meta["kind"] == "springdata")
    assert sd == [("/users", ("GET", "POST")), ("/users/{id}", ("GET", "PUT", "PATCH", "DELETE"))]


def test_class_annotation_syntax_error_marks_route_partial(tmp_path):
    src = ('package com.x;\n'
           '@RestController\n'
           '@RequestMapping({"/a" "/b"})\n'
           'public class C {\n'
           '    @GetMapping("/g") public String g() { return "g"; }\n'
           '}\n')
    ok = src.replace('"/a" "/b"', '"/a", "/b"')
    rs = _routes(tmp_path, {"src/main/java/com/x/C.java": src})
    assert rs and all(r.meta["partial"] is True for r in rs)
    rs = _routes(tmp_path / "ok", {"src/main/java/com/x/C.java": ok})
    assert rs and all(r.meta["partial"] is False for r in rs)


def test_method_syntax_error_marks_only_that_route_partial(tmp_path):
    src = ('package com.x;\n'
           '@RestController\n'
           'public class C {\n'
           '    @GetMapping("/g") public String g() { return "g"; }\n'
           '    @GetMapping("/h") public String h() { int x = ; return "h"; }\n'
           '}\n')
    rs = _routes(tmp_path, {"src/main/java/com/x/C.java": src})
    by = {r.handler_name: r for r in rs}
    assert by["h"].meta["partial"] is True and by["g"].meta["partial"] is False


def test_validations_pageable_and_access(tmp_path):
    rs = _routes(tmp_path, {"src/main/java/com/x/C.java": '''package com.x;
@RestController @Validated @RolesAllowed("A") @PermitAll
public class C {
    @DenyAll @GetMapping(value = "/u/{id}", consumes = "application/xml")
    public ResponseEntity<String> u(@PathVariable @Positive Long id, @RequestParam @NotBlank String n, Pageable p) { return null; }
    @PostMapping("/b") public void b(@RequestBody @NotNull List<String> items) {}
}'''})
    u = next(r for r in rs if r.handler_name == "u")
    assert u.param_validations == {"id": ["Positive"], "n": ["NotBlank"]}
    assert u.class_validated is True and u.accepts_pageable_or_sort is True
    assert u.explicit_access == "DenyAll" and u.auth_decorators == ["RolesAllowed"]
    assert u.xml_media_types == ["application/xml"] and u.meta["consumes"] == ["application/xml"]
    b = next(r for r in rs if r.handler_name == "b")
    assert b.param_validations == {"items": ["NotNull"]} and b.request_body_param_types == {"items": "List"}
    assert b.explicit_access == "PermitAll"


def test_spring_data_rest_path_override_base_path_and_generic_parent(tmp_path):
    rs = _routes(tmp_path, {
        "pom.xml": ("<project><dependencies><dependency>"
                    "<artifactId>spring-data-rest-webmvc</artifactId></dependency></dependencies></project>"),
        "src/main/resources/application.properties": "spring.data.rest.base-path=/data\n",
        "src/main/java/com/x/Base.java": "package com.x; @NoRepositoryBean interface Base<T> extends CrudRepository<T, Long> {}",
        "src/main/java/com/x/PersonRepo.java": 'package com.x; @RepositoryRestResource(path = "people") interface PersonRepo extends Base<Person> {}',
        "src/main/java/com/x/ItemRepo.java": "package com.x; interface ItemRepo extends Base<Item> {}",
    })
    assert sorted(r.path for r in rs) == ["/data/items", "/data/items/{id}", "/data/people", "/data/people/{id}"]
    assert {r.handler_name for r in rs} == {"PersonRepo", "ItemRepo"}


_DR_POM = ("<project><dependencies><dependency>"
           "<artifactId>spring-boot-starter-data-rest</artifactId></dependency></dependencies></project>")


def test_bounded_generic_parent_repository_is_exported(tmp_path):
    rs = _routes(tmp_path, {
        "pom.xml": _DR_POM,
        "src/main/java/com/x/Base.java": "package com.x; @NoRepositoryBean interface Base<T extends Object, ID> extends JpaRepository<T, ID> {}",
        "src/main/java/com/x/UserRepo.java": "package com.x; interface UserRepo extends Base<User, Long> {}",
        "src/main/java/com/x/Raw.java": "package com.x; interface Raw extends Base {}",
    })
    assert sorted(r.path for r in rs if r.handler_name == "UserRepo") == ["/users", "/users/{id}"]
    raw = [r for r in rs if r.handler_name == "Raw"]
    assert len(raw) == 2 and all(r.path == "<unresolved>" and r.meta["path_unresolved"] for r in raw)


def test_placeholder_prefix_flags_unresolved(tmp_path):
    rs = _routes(tmp_path, {
        "pom.xml": _DR_POM,
        "src/main/resources/application.properties": "server.servlet.context-path=${CTX:/app}\n",
        "src/main/java/com/x/C.java": 'package com.x; @Controller class C { @GetMapping("/p") String p() { return "p"; } }',
        "src/main/java/com/x/URepo.java": "package com.x; interface URepo extends CrudRepository<User, Long> {}",
    })
    assert rs and all(r.meta.get("path_unresolved") is True for r in rs)


def test_partial_from_supertype_mapping_header(tmp_path):
    rs = _routes(tmp_path, {
        "src/main/java/com/x/Base.java": 'package com.x;\n@RequestMapping({"/a" "/b"})\npublic interface Base { @GetMapping("/g") String g(); }\n',
        "src/main/java/com/x/Impl.java": "package com.x; @RestController class Impl implements Base { public String g() { return null; } }",
    })
    assert rs and all(r.meta["partial"] is True for r in rs)


def test_composed_mapping_annotation(tmp_path):
    rs = _routes(tmp_path, {
        # plan 2 task 4: a use-site value counts only through @AliasFor
        "src/main/java/com/x/AG.java": "package com.x; @GetMapping @interface AG { @AliasFor(annotation = GetMapping.class, attribute = \"path\") String value() default \"\"; }",
        "src/main/java/com/x/AR.java": "package com.x; @RequestMapping(method = Consts.V) @interface AR { @AliasFor(annotation = RequestMapping.class, attribute = \"path\") String value() default \"\"; }",
        "src/main/java/com/x/AP.java": "package com.x; @RequestMapping(method = RequestMethod.POST) @interface AP { @AliasFor(annotation = RequestMapping.class, attribute = \"path\") String value() default \"\"; }",
        "src/main/java/com/x/C.java": 'package com.x; @RestController class C { @AG("/z") String z() { return null; } @AR("/y") String y() { return null; } @AP("/p") String p() { return null; } }',
    })
    by = {r.handler_name: r for r in rs}
    assert by["z"].path == "/z" and by["z"].methods == ["GET"] and "methods_unresolved" not in by["z"].meta
    assert by["y"].path == "/y" and by["y"].meta["methods_unresolved"] is True
    assert by["p"].methods == ["POST"] and "methods_unresolved" not in by["p"].meta


def test_composed_mapping_path_from_meta_annotation(tmp_path):
    rs = _routes(tmp_path, {
        "src/main/java/com/x/AG.java": 'package com.x; @GetMapping("/fixed") @interface AG {}',
        "src/main/java/com/x/AN.java": "package com.x; @GetMapping @interface AN {}",
        "src/main/java/com/x/AU.java": "package com.x; @GetMapping(Consts.dyn()) @interface AU {}",
        "src/main/java/com/x/C.java": 'package com.x; @RestController @RequestMapping("/api") class C { @AG String z() { return null; } @AN String n() { return null; } @AU String u() { return null; } }',
    })
    by = {r.handler_name: r for r in rs}
    assert by["z"].path == "/api/fixed" and "path_unresolved" not in by["z"].meta
    assert by["n"].path == "/api" and "path_unresolved" not in by["n"].meta
    assert by["u"].path == "<unresolved>" and by["u"].meta["path_unresolved"] is True


def test_head_options_and_unresolvable_method(tmp_path):
    rs = _routes(tmp_path, {"src/main/java/com/x/C.java": '''package com.x;
@RestController class C {
    @RequestMapping(value = "/h", method = {RequestMethod.HEAD, RequestMethod.OPTIONS}) void h() {}
    @RequestMapping(value = "/k", method = Consts.VERBS) void k() {}
    @RequestMapping("/n") void n() {}
}'''})
    by = {r.handler_name: r for r in rs}
    assert by["h"].methods == ["HEAD", "OPTIONS"] and "methods_unresolved" not in by["h"].meta
    assert by["k"].methods == ["GET", "POST", "PUT", "DELETE", "PATCH"] and by["k"].meta["methods_unresolved"] is True
    assert "methods_unresolved" not in by["n"].meta


def test_repository_rest_resource_root_path(tmp_path):
    rs = _routes(tmp_path, {
        "pom.xml": _DR_POM,
        "src/main/java/com/x/R.java": 'package com.x; @RepositoryRestResource(path = "/") interface R extends CrudRepository<User, Long> {}',
    })
    assert sorted(r.path for r in rs) == ["/", "/{id}"] and not any("path_unresolved" in r.meta for r in rs)


def test_unbound_type_variable_entity_is_unresolved(tmp_path):
    rs = _routes(tmp_path, {
        "pom.xml": _DR_POM,
        "src/main/java/com/x/Base.java": "package com.x; interface Base<T> extends JpaRepository<T, Long> {}",
        "src/main/java/com/x/Mid.java": "package com.x; interface Mid<U> extends Base<U> {}",
    })
    assert len(rs) == 4
    assert all(r.path == "<unresolved>" and r.meta["path_unresolved"] is True for r in rs)


def test_unreadable_header_is_unresolved_not_dropped(tmp_path, monkeypatch):
    write_tree(tmp_path, {
        "pom.xml": _DR_POM,
        "src/main/java/com/x/Base.java": "package com.x; @NoRepositoryBean interface Base<T> extends JpaRepository<T, Long> {}",
        "src/main/java/com/x/UserRepo.java": "package com.x; interface UserRepo extends Base<User> {}",
    })
    model = fresh_model(tmp_path)

    def boom(path):
        raise OSError("unreadable")
    monkeypatch.setattr(routes_spring, "read_text_safe", boom)
    rs = routes_spring.discover(model)
    assert len(rs) == 2 and all(r.path == "<unresolved>" and r.meta["path_unresolved"] for r in rs)
