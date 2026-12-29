"""Today's Spring route, auth and entry-point tests, re-expressed on the new engine
(`SpringEngineAnalyzer`). The old analyzer stays registered until plan 4; these run in
parallel with `test_spring_analyzer.py` / `test_entry_points.py` / `test_spring_vuln_checks.py`.

Changed expectations (old test -> new behaviour, and why):
- Array mapping (`test_spring_analyzer.py:89`): every path is a route (`/a` and `/b`), not only
  the first -- dropping the alternative paths hid reachable endpoints.
- Class-level @PreAuthorize (`:483`): ids are JAVA-AUTHZ-*; no JAVA-AUTHZ-001 only when
  @SpringBootApplication @EnableMethodSecurity is present (an unenforced annotation must not read as protected).
- Method security (`:508`, `:527`): AUTH-002 is JAVA-AUTHZ-003.
- Matcher permitAll (`:635`): `auth_matcher_verdict` names the chain and permitAll; the fixture
  method is now a `@Bean` returning SecurityFilterChain in a `@Configuration` class (the model only
  recognises chains declared as beans) and keeps the `HttpSecurity http` parameter.
- Role, first match wins (`:669`): the route is `protected` and emits no JAVA-AUTHZ-001 (the old
  analyzer emitted a `low` finding for a route that is in fact protected); the port also checks
  ordering (broad permitAll before narrow hasRole -> public; narrow first -> protected).
- @DenyAll (`:982`): counts as protection only when JSR-250 method security is enabled
  (`@SpringBootApplication @EnableMethodSecurity(jsr250Enabled = true)`); without it JAVA-AUTHZ-001 is present, because an
  unenforced annotation must not read as protected.
- @PermitAll (`:960`, `:1004`): an explicit public declaration, no JAVA-AUTHZ-001 (unchanged).
- Route-less trees: the self-invocation and entry-point cases add a Spring web dependency, because
  findings and entry points without a route belong to the first framework detected in the scan.
- Entry point position (`test_entry_points.py:33`): `line` is the method-name line and
  `source_start_line` is the first annotation line.
- Self-invocation (`test_spring_vuln_checks.py:60/79/98`): PROXY-001 is JAVA-AUTHZ-005, run through
  `analyze()`.
- Bare @RequestMapping severity (`:900`): asserted on JAVA-AUTHZ-001 (`medium`, mutating verbs).

Not ported here (owned by the plan that adds the replacement rule): CORS (plan 3), validation
findings (plan 3), framework version (plan 4), CSRF and actuator rules (plan 3), XML and
deserialization (plan 5), dangerous sinks, SQL, cookies, redirect and mass assignment (plan 5),
pageable (plan 3), and sink correlation in entry points (plan 5).
"""
from pathlib import Path

from checks.javaengine import project
from languages.java.engine_analyzers import SpringEngineAnalyzer

IMPORTS = "package com.example;\nimport org.springframework.web.bind.annotation.*;\n\n"


def _write(tmp_path: Path, name: str, content: str) -> None:
    (tmp_path / name).write_text(content, encoding="utf-8")


def _analyzer(tmp_path: Path) -> SpringEngineAnalyzer:
    project.clear_cache()
    return SpringEngineAnalyzer(tmp_path)


def _spring_app(tmp_path: Path) -> None:
    """Identify a tree without routes as a Spring app, so this analyzer owns its findings and
    entry points."""
    _write(tmp_path, "pom.xml", "<project><dependencies><dependency><groupId>org.springframework.boot</groupId>"
                                "<artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>")


def _controller(body: str, header: str = "", extra_imports: str = "") -> str:
    return (IMPORTS + extra_imports + "@RestController\n" + header
            + '@RequestMapping("/api/orders")\npublic class OrderController {\n' + body + "}\n")


def _ids(result) -> list[str]:
    return [f.check_id for f in result.findings]


def _enable(flags: str = "") -> str:
    return ("package com.example;\n"
            "import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;\n\n"
            f"@SpringBootApplication @EnableMethodSecurity{flags}\npublic class MethodSec {{}}\n")


# -- routes ------------------------------------------------------------------

def test_class_level_request_mapping_is_not_a_separate_route(tmp_path):
    _write(tmp_path, "UserController.java",
           IMPORTS + '@RestController\n@RequestMapping("/api/users")\npublic class UserController {\n'
           '    @GetMapping("/{id}")\n    public User getUser(@PathVariable Long id) { return null; }\n}\n')
    routes = _analyzer(tmp_path).find_routes()
    assert len(routes) == 1
    assert routes[0].path == "/api/users/{id}"


def test_path_variable_binding_name_captured_even_when_it_diverges_from_url_name(tmp_path):
    _write(tmp_path, "OrderController.java", _controller(
        '    @GetMapping("/{order-id}")\n'
        '    public Order getOrder(@PathVariable("order-id") Long orderId) { return null; }\n'))
    routes = _analyzer(tmp_path).find_routes()
    assert routes[0].path == "/api/orders/{order-id}"
    assert routes[0].path_variable_binding_names == ["orderId"]


def test_path_attribute_alias_is_recognized_at_method_level(tmp_path):
    _write(tmp_path, "UserController.java",
           IMPORTS + '@RestController\n@RequestMapping("/api/users")\npublic class UserController {\n'
           '    @GetMapping(path = "/{id}", produces = "application/json")\n'
           '    public User getUser(@PathVariable Long id) { return null; }\n}\n')
    assert _analyzer(tmp_path).find_routes()[0].path == "/api/users/{id}"


def test_path_attribute_alias_is_recognized_at_class_level(tmp_path):
    _write(tmp_path, "UserController.java",
           IMPORTS + '@RestController\n@RequestMapping(path = "/api/users")\npublic class UserController {\n'
           '    @GetMapping("/{id}")\n    public User getUser(@PathVariable Long id) { return null; }\n}\n')
    assert _analyzer(tmp_path).find_routes()[0].path == "/api/users/{id}"


def test_array_valued_mapping_yields_every_path(tmp_path):
    _write(tmp_path, "OrderController.java", _controller(
        '    @GetMapping({"/{orderId}", "/legacy/{orderId}"})\n'
        "    public Order getOrder(@PathVariable Long orderId) { return null; }\n"))
    paths = sorted(r.path for r in _analyzer(tmp_path).find_routes())
    assert paths == ["/api/orders/legacy/{orderId}", "/api/orders/{orderId}"]


def test_preauthorize_found_regardless_of_order_above_mapping(tmp_path):
    _write(tmp_path, "UserController.java",
           IMPORTS + '@RestController\n@RequestMapping("/api/users")\npublic class UserController {\n'
           "    @PreAuthorize(\"hasRole('ADMIN')\")\n"
           '    @DeleteMapping("/{id}")\n    public void deleteUser(@PathVariable Long id) {}\n}\n')
    assert _analyzer(tmp_path).find_routes()[0].auth_decorators == ["PreAuthorize"]


def test_request_param_captured_as_extra_param(tmp_path):
    _write(tmp_path, "OrderController.java", _controller(
        '    @GetMapping("/search")\n    public Order search(@RequestParam Long userId) { return null; }\n'))
    assert _analyzer(tmp_path).find_routes()[0].extra_param_names == ["userId"]


def test_path_variable_constraint_captured_and_class_validated_detected(tmp_path):
    _write(tmp_path, "OrderController.java", _controller(
        '    @GetMapping("/{orderId}")\n'
        "    public Order getOrder(@PathVariable @Positive Long orderId) { return null; }\n",
        header="@Validated\n",
        extra_imports="import org.springframework.validation.annotation.Validated;\n"
                      "import jakarta.validation.constraints.Positive;\n\n"))
    routes = _analyzer(tmp_path).find_routes()
    assert routes[0].class_validated is True
    assert routes[0].param_validations == {"orderId": ["Positive"]}


def test_bare_request_mapping_matches_every_method(tmp_path):
    _write(tmp_path, "OrderController.java", _controller(
        '    @RequestMapping("/unrestricted")\n    public String unrestricted() { return ""; }\n'))
    result = _analyzer(tmp_path).analyze()
    assert set(result.routes[0].methods) == {"GET", "POST", "PUT", "DELETE", "PATCH"}
    finding = next(f for f in result.findings if f.check_id == "JAVA-AUTHZ-001")
    assert finding.severity == "medium"


def test_request_mapping_multi_method_array_keeps_every_entry(tmp_path):
    _write(tmp_path, "OrderController.java", _controller(
        '    @RequestMapping(value = "/multi", method = {RequestMethod.GET, RequestMethod.POST})\n'
        '    public String multi() { return ""; }\n'))
    assert _analyzer(tmp_path).find_routes()[0].methods == ["GET", "POST"]


def test_verb_specific_mapping_annotation_unaffected(tmp_path):
    _write(tmp_path, "OrderController.java", _controller(
        '    @PostMapping("/")\n    public String create() { return ""; }\n'))
    assert _analyzer(tmp_path).find_routes()[0].methods == ["POST"]


# -- auth --------------------------------------------------------------------

def test_class_level_preauthorize_covers_every_method(tmp_path):
    _write(tmp_path, "OrderController.java", _controller(
        '    @GetMapping("/{id}")\n    public Order get(@PathVariable Long id) { return null; }\n'
        '    @DeleteMapping("/{id}")\n    public void del(@PathVariable Long id) {}\n',
        header="@PreAuthorize(\"hasRole('ADMIN')\")\n"))
    _write(tmp_path, "MethodSec.java", _enable())
    result = _analyzer(tmp_path).analyze()
    assert len(result.routes) == 2
    assert all(r.auth_decorators == ["PreAuthorize"] for r in result.routes)
    assert "JAVA-AUTHZ-001" not in _ids(result)


_PRE = ("    @PreAuthorize(\"hasRole('ADMIN')\")\n"
        '    @GetMapping("/{id}")\n    public Order get(@PathVariable Long id) { return null; }\n')


def test_method_security_not_enabled_is_flagged(tmp_path):
    _write(tmp_path, "OrderController.java", _controller(_PRE))
    assert "JAVA-AUTHZ-003" in _ids(_analyzer(tmp_path).analyze())


def test_method_security_enabled_suppresses_the_finding(tmp_path):
    _write(tmp_path, "OrderController.java", _controller(_PRE))
    _write(tmp_path, "SecurityConfig.java",
           "package com.example;\n"
           "import org.springframework.context.annotation.Configuration;\n"
           "import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;\n\n"
           "@Configuration\n@SpringBootApplication @EnableMethodSecurity\npublic class SecurityConfig {}\n")
    assert "JAVA-AUTHZ-003" not in _ids(_analyzer(tmp_path).analyze())


_SEC = ("package com.example;\n"
        "import org.springframework.context.annotation.*;\n\n"
        "@Configuration\npublic class SecurityConfig {\n"
        "    @Bean\n"
        "    public SecurityFilterChain filterChain(HttpSecurity http) {\n"
        "        http.authorizeHttpRequests(auth -> auth\n"
        "            .requestMatchers(\"%s\").%s\n"
        "            .anyRequest().authenticated()\n"
        "        );\n"
        "        return http.build();\n"
        "    }\n}\n")


def test_matcher_verdict_resolves_permitall_and_downgrades_severity(tmp_path):
    _write(tmp_path, "OrderController.java", _controller(
        '    @GetMapping("/public/status")\n    public String status() { return ""; }\n'))
    _write(tmp_path, "SecurityConfig.java", _SEC % ("/api/orders/public/**", "permitAll()"))
    result = _analyzer(tmp_path).analyze()
    route = result.routes[0]
    assert route.auth_matcher_verdict.startswith("SecurityFilterChain filterChain")
    assert "permitAll" in route.auth_matcher_verdict
    finding = next(f for f in result.findings if f.check_id == "JAVA-AUTHZ-001")
    assert finding.severity == "info"


def _ordered_sec(first: tuple[str, str], second: tuple[str, str]) -> str:
    return (_SEC % (first[0], first[1])).replace(
        "            .anyRequest()",
        f'            .requestMatchers("{second[0]}").{second[1]}\n            .anyRequest()')


def test_matcher_verdict_role_requirement_first_match_wins(tmp_path):
    # Spring evaluates matchers in order: a broad permitAll listed before a narrower role matcher
    # wins; reversed, the narrow hasRole rule wins for its own path.
    _write(tmp_path, "OrderController.java", _controller(
        '    @GetMapping("/1")\n    public Order one() { return null; }\n'))
    _write(tmp_path, "SecurityConfig.java",
           _ordered_sec(("/api/orders/**", "permitAll()"), ("/api/orders/1", 'hasRole("ADMIN")')))
    assert _analyzer(tmp_path).analyze().routes[0].meta["auth"]["state"] == "public"
    _write(tmp_path, "SecurityConfig.java",
           _ordered_sec(("/api/orders/1", 'hasRole("ADMIN")'), ("/api/orders/**", "permitAll()")))
    result = _analyzer(tmp_path).analyze()
    assert result.routes[0].meta["auth"]["state"] == "protected"
    assert "JAVA-AUTHZ-001" not in _ids(result)


def _access_controller(annotation: str, imp: str, path: str) -> str:
    return _controller(f'    {annotation}\n    @GetMapping("{path}")\n    public String h() {{ return ""; }}\n',
                       extra_imports=f"import javax.annotation.security.{imp};\n\n")


def test_permit_all_suppresses_authz_001(tmp_path):
    _write(tmp_path, "OrderController.java", _access_controller("@PermitAll", "PermitAll", "/health"))
    result = _analyzer(tmp_path).analyze()
    assert result.routes[0].explicit_access == "PermitAll"
    assert "JAVA-AUTHZ-001" not in _ids(result)


def test_deny_all_suppresses_authz_001_when_jsr250_is_enabled(tmp_path):
    _write(tmp_path, "OrderController.java", _access_controller("@DenyAll", "DenyAll", "/disabled"))
    _write(tmp_path, "MethodSec.java", _enable("(jsr250Enabled = true)"))
    result = _analyzer(tmp_path).analyze()
    assert result.routes[0].explicit_access == "DenyAll"
    assert "JAVA-AUTHZ-001" not in _ids(result)


def test_deny_all_without_jsr250_is_not_protection(tmp_path):
    _write(tmp_path, "OrderController.java", _access_controller("@DenyAll", "DenyAll", "/disabled"))
    result = _analyzer(tmp_path).analyze()
    assert result.routes[0].explicit_access == "DenyAll"
    assert "JAVA-AUTHZ-001" in _ids(result)


def test_class_level_permit_all_covers_every_method(tmp_path):
    _write(tmp_path, "OrderController.java", _controller(
        '    @GetMapping("/health")\n    public String health() { return "ok"; }\n',
        header="@PermitAll\n", extra_imports="import javax.annotation.security.PermitAll;\n\n"))
    result = _analyzer(tmp_path).analyze()
    assert result.routes[0].explicit_access == "PermitAll"
    assert "JAVA-AUTHZ-001" not in _ids(result)


# -- self-invocation ---------------------------------------------------------

def test_bare_self_invocation_bypasses_transactional(tmp_path):
    _spring_app(tmp_path)
    _write(tmp_path, "OrderService.java",
           "package com.example;\nimport org.springframework.transaction.annotation.Transactional;\n\n"
           "public class OrderService {\n    @Transactional\n    void chargeCard() {}\n"
           "    void refund() {\n        chargeCard();\n    }\n}\n")
    finding = next(f for f in _analyzer(tmp_path).analyze().findings if f.check_id == "JAVA-AUTHZ-005")
    assert finding.severity == "medium"


def test_this_qualified_self_invocation_bypasses_preauthorize(tmp_path):
    _spring_app(tmp_path)
    _write(tmp_path, "OrderService.java",
           "package com.example;\nimport org.springframework.security.access.prepost.PreAuthorize;\n\n"
           "public class OrderService {\n    @PreAuthorize(\"hasRole('ADMIN')\")\n    void deleteAll() {}\n"
           "    void cleanup() {\n        this.deleteAll();\n    }\n}\n")
    finding = next(f for f in _analyzer(tmp_path).analyze().findings if f.check_id == "JAVA-AUTHZ-005")
    assert finding.severity == "high"


def test_call_from_a_different_class_is_not_flagged(tmp_path):
    _spring_app(tmp_path)
    _write(tmp_path, "OrderService.java",
           "package com.example;\nimport org.springframework.transaction.annotation.Transactional;\n\n"
           "public class OrderService {\n    @Transactional\n    void chargeCard() {}\n}\n")
    _write(tmp_path, "OrderController.java",
           "package com.example;\npublic class OrderController {\n"
           "    void handle(OrderService service) {\n        service.chargeCard();\n    }\n}\n")
    assert "JAVA-AUTHZ-005" not in _ids(_analyzer(tmp_path).analyze())


# -- entry points ------------------------------------------------------------

def _entry(tmp_path, name: str, source: str, kind: str):
    _spring_app(tmp_path)
    _write(tmp_path, name, source)
    result = _analyzer(tmp_path).analyze()
    return next(ep for ep in result.entry_points if ep.kind == kind)


def test_scheduled_method_is_detected_with_cron_detail(tmp_path):
    ep = _entry(tmp_path, "Jobs.java",
                "package com.example;\nimport org.springframework.scheduling.annotation.Scheduled;\n\n"
                'public class Jobs {\n    @Scheduled(cron = "0 0 * * * *")\n'
                "    public void cleanupOldFiles() {\n        doWork();\n    }\n}\n", "Scheduled")
    assert ep.handler_name == "cleanupOldFiles"
    assert ep.detail == "cron=0 0 * * * *"
    # New engine: `line` is the method-name line, `source_start_line` the first annotation line.
    assert ep.line == 6 and ep.source_start_line == 5
    assert ep.source_end_line == 8


def test_kafka_listener_is_detected_with_topic_detail(tmp_path):
    ep = _entry(tmp_path, "Jobs.java",
                "package com.example;\nimport org.springframework.kafka.annotation.KafkaListener;\n\n"
                'public class Jobs {\n    @KafkaListener(topics = "orders")\n'
                "    public void onOrderMessage(String payload) {\n        process(payload);\n    }\n}\n",
                "KafkaListener")
    assert ep.handler_name == "onOrderMessage"
    assert ep.detail == "topics=orders"


def test_graphql_query_mapping_is_detected_with_name_detail(tmp_path):
    ep = _entry(tmp_path, "OrderResolver.java",
                "package com.example;\nimport org.springframework.graphql.data.method.annotation.QueryMapping;\n\n"
                'public class OrderResolver {\n    @QueryMapping(name = "order")\n'
                "    public Order order(String id) {\n        return lookup(id);\n    }\n}\n", "QueryMapping")
    assert ep.handler_name == "order"
    assert ep.detail == "name=order"


def test_graphql_schema_mapping_is_detected_with_field_detail(tmp_path):
    ep = _entry(tmp_path, "OrderResolver.java",
                "package com.example;\nimport org.springframework.graphql.data.method.annotation.SchemaMapping;\n\n"
                'public class OrderResolver {\n    @SchemaMapping(field = "items")\n'
                "    public java.util.List<Item> items(Order order) {\n        return lookupItems(order);\n    }\n}\n",
                "SchemaMapping")
    assert ep.detail == "field=items"


def test_spring_integration_service_activator_is_detected_with_channel_detail(tmp_path):
    ep = _entry(tmp_path, "OrderActivator.java",
                "package com.example;\nimport org.springframework.integration.annotation.ServiceActivator;\n\n"
                'public class OrderActivator {\n    @ServiceActivator(inputChannel = "orderChannel")\n'
                "    public void handle(String payload) {\n        process(payload);\n    }\n}\n",
                "ServiceActivator")
    assert ep.detail == "inputChannel=orderChannel"


def test_custom_actuator_read_operation_is_detected_with_no_detail(tmp_path):
    ep = _entry(tmp_path, "CustomEndpoint.java",
                "package com.example;\n"
                "import org.springframework.boot.actuate.endpoint.annotation.Endpoint;\n"
                "import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;\n\n"
                '@Endpoint(id = "custom")\npublic class CustomEndpoint {\n    @ReadOperation\n'
                "    public String data() {\n        return loadData();\n    }\n}\n", "ReadOperation")
    assert ep.handler_name == "data"
    assert ep.detail == ""


def test_plain_method_is_not_an_entry_point(tmp_path):
    _spring_app(tmp_path)
    _write(tmp_path, "Jobs.java",
           "package com.example;\npublic class Jobs {\n    public void notAnEntryPoint() {}\n}\n")
    assert _analyzer(tmp_path).analyze().entry_points == []
