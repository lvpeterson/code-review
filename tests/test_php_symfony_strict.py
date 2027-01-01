"""Symfony: "unprotected" is an accept-list, a low severity needs a rule that is sure, and nothing vanishes. Each case
has, where it can, a plain correct twin.

Framework facts, each read in Symfony's source (https://github.com/symfony/symfony/blob/7.4/src/Symfony/):
- which config production loads: Bundle/FrameworkBundle/Kernel/MicroKernelTrait.php
- firewall keys, `security: false`: Bundle/SecurityBundle/DependencyInjection/ (MainConfiguration, SecurityExtension)
- `-` is read as `_`: Component/Config/Definition/ArrayNode.php (preNormalize)
- optional placeholders, separators, `{name:param}`: Component/Routing/RouteCompiler.php and Route.php
- `role:` is read as `roles:` (5.4 and 6.4 `fixXmlConfig('role')`, 7.4 `arrayNode('roles', 'role')`):
  https://github.com/symfony/symfony/blob/5.4/src/Symfony/Bundle/SecurityBundle/DependencyInjection/MainConfiguration.php
  https://github.com/symfony/symfony/blob/5.4/src/Symfony/Component/Config/Definition/ArrayNode.php
  https://github.com/symfony/symfony/blob/5.4/src/Symfony/Component/Config/Definition/Processor.php
  https://github.com/symfony/symfony/blob/7.4/src/Symfony/Component/Config/Definition/Builder/NodeBuilder.php
"""
import pytest

from tests.test_php_symfony import (ADMIN, HEAD, PLAIN, action, app, asked, auth, controller, page, route, secured,
                                    state, unsure, why)

USER = "{ path: ^/, roles: ROLE_USER }"
PAGE = "src/Controller/PageController.php"


def at(path, attrs="", params="", body=""):
    return controller(action(f"#[Route('{path}', methods: ['POST']{attrs})]", body, params))


def fw(first="", main="            lazy: true\n"):
    return "security:\n    firewalls:\n" + first + "        main:\n" + main


def ac(*rules):
    return "    access_control:\n" + "".join(f"        - {r}\n" for r in rules)


def states(result):
    return sorted((r.path, r.meta["auth"]["state"]) for r in result.routes)


def not_sure(result, path="/admin/x"):
    """Unknown, and no rule is said to surely apply."""
    assert state(result, path) == "unknown", why(result, path)
    assert [f.severity for f in auth(result, path)] == ["medium"], why(result, path)


def incomplete(result):
    return [f for f in result.findings if f.check_id == "AUTH-001" and f.route is None]


# ---------------------------------------------------------------- which config is in force, and code

@pytest.mark.parametrize("folder", ["staging", "old", "prod/deeper"])
def test_rules_in_a_folder_that_production_does_not_load_are_not_named(tmp_path, folder):
    result = app(tmp_path, {PAGE: PLAIN, f"config/packages/{folder}/security.yaml": secured(ADMIN),
                            "config/packages/security.yaml": fw()}, security=fw())
    assert state(result) == "unknown" and "asks for" not in why(result), why(result)


@pytest.mark.parametrize("rel,text", [
    ("config/packages/staging/security.yaml", "security:\n    firewalls:\n        x: { security: false }\n"),
    ("config/packages/extra.yaml", "when@staging:\n    security:\n        firewalls: {}\n"),
    ("config/packages/security.yml", secured(ADMIN)),
    ("config/packages/zz.php", "<?php\n$c->loadFromExtension('security', "
                               "['access_decision_manager' => ['service' => 'x']]);\n"),
    ("src/Kernel.php", "<?php\nnamespace App;\nuse Symfony\\Component\\HttpKernel\\Kernel as Base;\n"
                       "class Kernel extends Base {\n    protected function configureContainer($container): void {\n"
                       "        $container->import('../config/{packages}/*.yaml');\n"
                       "        $container->extension('security', "
                       "['firewalls' => ['main' => ['security' => false]]]);\n"
                       "    }\n}\n"),
    ("src/Kernel.php", "<?php\nnamespace App;\nuse Symfony\\Component\\HttpKernel\\Kernel as Base;\n"
                       "class Kernel extends Base {\n    protected function build($c): void {\n"
                       "        $c->prependExtensionConfig('security', []);\n    }\n}\n"),
    ("src/DependencyInjection/Pass.php", "<?php\nnamespace App;\nclass Pass {\n    public function process(\n"
                                         "        ContainerBuilder $c): void {\n"
                                         "        $c->getDefinition($this->id)->setClass(X::class);\n    }\n}\n"),
    ("src/DependencyInjection/Pass.php", "<?php\nnamespace App;\nclass Pass {\n    public function process(\n"
                                         "        ContainerBuilder $c): void {\n        \\Acme\\Tool::run($c);\n"
                                         "    }\n}\n"),
    ("src/Decides.php", "<?php\nnamespace App;\nuse Symfony\\Component\\DependencyInjection\\Attribute\\AsDecorator;\n"
                        "#[AsDecorator('security.access.decision_manager')]\nclass Decides {}\n"),
    ("config/services.yaml", "services:\n    App\\Yes:\n        decorates: security.access.decision_manager\n"),
    ("config/services.yaml", "services:\n    security.access.decision_manager:\n        class: App\\Yes\n"),
    ("config/services.yaml", "services:\n    Symfony\\Component\\Security\\Core\\Authorization\\"
                             "AccessDecisionManagerInterface: '@App\\Yes'\n"),
    ("config/services.yaml", "imports:\n    - { resource: ../ops/*.yaml }\n"),
    ("config/services.yaml", "imports:\n    - { resource: gone.yaml, ignore_errors: true }\n"),
    ("config/services.php", "<?php\n$c->import('../ops/more.php');\n"),
])
def test_anything_that_may_set_security_is_a_doubt(tmp_path, rel, text):
    ops = "security:\n    firewalls:\n        main:\n            security: false\n"
    result = app(tmp_path, {PAGE: PLAIN, "ops/off.yaml": ops, rel: text}, security=secured())
    assert state(result) == "unknown", why(result)


@pytest.mark.parametrize("rel,text", [
    ("config/packages/test/security.yaml", "security:\n    firewalls:\n        main: { security: false }\n"),
    ("config/packages/dev/security.yaml", "security:\n    firewalls:\n        main: { security: false }\n"),
    ("config/packages/extra.yaml", "when@test:\n    security:\n        password_hashers: {}\n"),
    ("config/services.yaml", "imports:\n    - { resource: more/a.yaml }\nservices:\n    App\\Security\\Thing:\n"
                             "        decorates: http_client\n    App\\Other:\n        alias: security.token_storage\n"
                             "    Symfony\\Component\\Security\\Core\\Authorization\\AuthorizationCheckerInterface:\n"
                             "        alias: security.authorization_checker\n"),
    ("src/DependencyInjection/Pass.php", "<?php\nnamespace App;\nclass Pass {\n    public function process(\n"
                                         "        ContainerBuilder $c): void {\n"
                                         "        $c->getDefinition(Chain::class)->setArgument('$a', 1);\n"
                                         "    }\n}\n"),
])
def test_config_and_code_that_cannot_touch_security(tmp_path, rel, text):
    result = app(tmp_path, {PAGE: PLAIN, "config/more/a.yaml": "parameters: { a: 1 }\n", rel: text},
                 security=secured())
    assert state(result) == "unprotected", why(result)


def test_rules_in_an_imported_file_count_as_config_not_as_open(tmp_path):
    result = app(tmp_path, {PAGE: PLAIN, "config/services.yaml": "imports:\n    - { resource: ../app/rules.yaml }\n",
                            "app/rules.yaml": "security:\n" + ac(ADMIN)}, security=fw())
    assert state(result) == "unknown", why(result)


def test_a_key_spelled_with_a_dash_is_not_missing_rules(tmp_path):
    result = page(tmp_path, PLAIN, security=secured(ADMIN).replace("access_control", "access-control"))
    assert state(result) == "unknown", why(result)


# ---------------------------------------------------------------- the URLs a route may have

@pytest.mark.parametrize("sep", list(",;.:-_~+*=@|/"))
def test_an_optional_placeholder_takes_its_separator_with_it(tmp_path, sep):
    text = at(f"/admin{sep}{{page}}", params="int $page = 1")
    result = page(tmp_path, text, security=secured(f"{{ path: '^/admin\\{sep}', roles: ROLE_ADMIN }}"
                                                   if sep in ".*+|" else f"{{ path: '^/admin{sep}', roles: ROLE_A }}"))
    not_sure(result, f"/admin{sep}{{page}}")
    public = "{ path: '^/blog$', roles: PUBLIC_ACCESS }\n" + USER
    result = page(tmp_path / "p", at(f"/blog{sep}{{page}}", params="int $page = 1"), security=secured(public))
    assert state(result, f"/blog{sep}{{page}}") == "unknown", why(result, f"/blog{sep}{{page}}")


def test_a_mapped_placeholder_is_optional_with_its_parameter(tmp_path):
    result = page(tmp_path, at("/admin/{id:post}", params="?Post $post = null"),
                  security=secured("{ path: ^/admin/, roles: ROLE_A }"))
    not_sure(result, "/admin/{id}")
    asked(page(tmp_path / "t", at("/admin/{id:post}", params="Post $post"),
                   security=secured("{ path: ^/admin/, roles: ROLE_A }")), "/admin/{id}")


FILES = "{ path: ^/files/pub/, roles: PUBLIC_ACCESS }\n" + USER


@pytest.mark.parametrize("attrs", ["", ", requirements: \\Acme\\Req::PATHS", ", requirements: ['p' => '.+'] + []",
                                   ", requirements: ['p' => \\Acme\\Req::P]", ", defaults: \\Acme\\D::ALL"])
def test_a_requirement_that_is_missing_or_unread_allows_anything(tmp_path, attrs):
    not_sure(page(tmp_path, at("/files/{p}", attrs), security=secured(FILES)), "/files/{p}")


def test_an_inline_requirement_that_is_read_narrows(tmp_path):
    asked(page(tmp_path, at("/files/{p<\\d+>}"), security=secured(FILES)), "/files/{p}")


def test_a_requirement_that_is_read_narrows(tmp_path):
    asked(page(tmp_path, at("/files/{p}", ", requirements: ['p' => '\\d+']"), security=secured(FILES)),
          "/files/{p}")


@pytest.mark.parametrize("routes", [
    "c:\n    resource: ../src/Controller/\n    type: attribute\n    requirements: *gone\n",
    "c:\n    resource: ../src/Controller/\n    type: attribute\n    requirements: self::X\n",
])
def test_an_import_with_requirements_that_are_not_read(tmp_path, routes):
    result = page(tmp_path, at("/files/{p}", ", requirements: ['p' => '\\d+']"), security=secured(FILES),
                  routes=routes)
    not_sure(result, "/files/{p}")


@pytest.mark.parametrize("chain", ["->requirements(\\Acme\\Req::PATHS)", "->requirements(['p' => '\\d+'] + [])",
                                   "->requirement('p', '.+')", "->somethingNew()"])
def test_a_php_route_with_calls_that_are_not_read(tmp_path, chain):
    routes = ("<?php\nreturn function ($routes) {\n    $routes->add('a', '/files/{p}')->controller("
              f"'App\\\\Controller\\\\PageController::run'){chain};\n}};\n")
    result = app(tmp_path, {PAGE: controller("    public function run() {}"), "config/routes.php": routes},
                 security=secured(FILES), routes=None)
    assert state(result, "/files/{p}") == "unknown", why(result, "/files/{p}")


def test_an_import_with_defaults_that_are_not_read(tmp_path):
    routes = "c:\n    resource: ../src/Controller/\n    type: attribute\n    defaults: *gone\n"
    result = page(tmp_path, at("/admin/{p}"), security=secured("{ path: ^/admin/, roles: ROLE_A }"), routes=routes)
    not_sure(result, "/admin/{p}")


def test_unread_requirements_of_the_method_undo_those_of_the_class(tmp_path):
    text = controller(action("#[Route('/{p}', methods: ['POST'], requirements: self::gone())]"),
                      "#[Route('/files', requirements: ['p' => '\\d+'])]\n")
    not_sure(page(tmp_path, text, security=secured(FILES)), "/files/{p}")


# ---------------------------------------------------------------- A8: two routes stay two

def test_routes_that_differ_only_in_requirements_stay_two(tmp_path):
    methods = action("#[Route('/x/{a}', methods: ['POST'], requirements: ['a' => '\\d+'])]\n"
                     "    #[Route('/x/{a}', methods: ['POST'])]")
    result = page(tmp_path, controller(methods), security=secured("{ path: ^/x/open, roles: PUBLIC_ACCESS }\n" + USER))
    assert sorted(f.severity for f in auth(result, "/x/{a}")) == ["low", "medium"] and len(result.routes) == 2


# ---------------------------------------------------------------- two kernels

def test_two_kernels(tmp_path):
    kernel = ("<?php\nnamespace App;\nuse Symfony\\Component\\HttpKernel\\Kernel as Base;\n"
              "class NAME extends Base {}\n")
    result = app(tmp_path, {PAGE: PLAIN, "src/Kernel.php": kernel.replace("NAME", "Kernel"),
                            "src/ApiKernel.php": kernel.replace("NAME", "ApiKernel")}, security=secured())
    assert state(result) == "unknown", why(result)
    assert "kernel" in why(result) and incomplete(result)


# ---------------------------------------------------------------- nothing vanishes

def php_routes(tmp_path, body):
    routes = f"<?php\nreturn function ($routes) {{\n{body}\n}};\n"
    return app(tmp_path, {PAGE: controller("    public function run() {}"), "config/routes.php": routes},
               routes=None)


def listed(result):
    """The routes of the route file; the file itself is also listed as a plain page."""
    return [r for r in result.routes if not r.path.startswith("/config/")]


ADD = "$routes->add('a', '/a')->controller('App\\\\Controller\\\\PageController::run')->methods(['POST']);"


@pytest.mark.parametrize("condition", ["$routes->env() === 'test'", "'dev' === $routes->env()",
                                       "'dev' === $routes->env() || 'prod' === $routes->env()",
                                       "$routes->env() !== 'dev'"])
def test_the_else_branch_is_listed_and_shipped(tmp_path, condition):
    body = (f"if ({condition}) {{ }} else {{ {ADD} }}" if "!==" not in condition and "||" not in condition
            else f"if ({condition}) {{ {ADD} }}")
    result = php_routes(tmp_path, body)
    assert [(r.path, r.meta.get("dev_only")) for r in listed(result)] == [("/a", None)], result.notes


def test_a_dev_branch_stays_dev_only(tmp_path):
    result = php_routes(tmp_path, f"if ($routes->env() === 'dev') {{ {ADD} }}")
    assert [r.meta.get("dev_only") for r in listed(result)] == [True]


@pytest.mark.parametrize("env,listed", [("['dev', 'test']", True), ("['dev', 'prod']", None), ("'dev'", True)])
def test_the_env_of_a_route(tmp_path, env, listed):
    result = page(tmp_path, at("/admin/x", f", env: {env}"))
    assert route(result).meta.get("dev_only") is listed


@pytest.mark.parametrize("routes", [
    "".join(f"c{i}:\n    resource: ../src/Controller/\n    type: attribute\n    prefix: /p{i}\n" for i in range(12)),
    "c:\n    resource: ../src/Controller/\n    type: attribute\n    prefix:\n"
    + "".join(f"        l{i}: /p{i}\n" for i in range(40)),
])
def test_a_limit_that_cuts_is_said(tmp_path, routes):
    assert incomplete(page(tmp_path, PLAIN, routes=routes))


def test_a_complete_list_is_not_called_incomplete(tmp_path):
    assert not incomplete(page(tmp_path, PLAIN))


@pytest.mark.parametrize("body", [
    "$r = $routes; $r->add('b', '/b');", "$this->api = new Api($routes);", "$x = wrap($routes);",
    "$this->more($routes);", "foreach ([1] as $i) { $routes->add('b', '/b'); }", "$routes->collection('c');",
])
def test_a_configurator_that_is_handed_on(tmp_path, body):
    found = incomplete(php_routes(tmp_path, body))
    assert found and "config/routes.php:3" in found[0].description


@pytest.mark.parametrize("uses,attr", [
    ("use FOS\\RestBundle\\Controller\\Annotations\\Get;", "#[Get('/fos')]"),
    ("use FOS\\RestBundle\\Controller\\Annotations as Rest;", "/**\n     * @Rest\\Post(\"/fos\")\n     */"),
    ("use Sensio\\Bundle\\FrameworkExtraBundle\\Configuration\\Route;", "#[Route('/sensio')]"),
    ("use Acme\\Endpoint;", "#[Endpoint('/acme')]"), ("use Acme\\Endpoint;", "#[Endpoint(path: '/acme')]"),
])
def test_an_attribute_that_may_register_a_route(tmp_path, uses, attr):
    head = HEAD.replace("use Symfony\\Component\\Routing\\Attribute\\Route;\n", "")
    text = controller(action(attr), uses=uses, head=head)
    composer = '{"require": {"symfony/framework-bundle": "^6.4 || ^5.4"}}'
    found = incomplete(page(tmp_path, text, composer=composer))
    assert found and "may register a route (src/Controller/PageController.php:" in found[0].description


def test_a_resource_of_another_library_on_a_class(tmp_path):
    entity = ("<?php\nnamespace App\\Entity;\nuse ApiPlatform\\Metadata\\ApiResource;\n#[ApiResource]\n"
              "class Book {}\n")
    found = incomplete(app(tmp_path, {PAGE: PLAIN, "src/Entity/Book.php": entity}))
    assert found and "src/Entity/Book.php:4" in found[0].description


@pytest.mark.parametrize("uses,attr", [
    ("use OpenApi\\Attributes as OA;", "#[OA\\Get(path: '/doc')]"), ("", "/**\n     * @link /help\n     */"),
    ("use Acme\\Cached;", "#[Cached('an hour')]"),
])
def test_what_registers_no_route(tmp_path, uses, attr):
    text = controller(action(attr + "\n    #[Route('/admin/x')]"), uses=uses)
    assert not incomplete(page(tmp_path, text))


def test_a_controller_file_that_was_not_wholly_read(tmp_path):
    broken = HEAD + "class Broken {\n    #[Route('/b')]\n    public function b() { }\n}\n}} $a = ;\n"
    found = incomplete(app(tmp_path, {PAGE: PLAIN, "src/Controller/Broken.php": broken}))
    assert found and "src/Controller/Broken.php" in found[0].description


# ---------------------------------------------------------------- high only when nothing may be a check

HEAD_C = HEAD + "use Symfony\\Component\\HttpFoundation\\Request;\nuse Symfony\\Component\\HttpFoundation\\Response;\n"
CHANGE = "$post = $em->find(Post::class, 1); $em->remove($post); $em->flush();"


def deleting(tmp_path, before="", extra="", attrs="", verb="POST", change=CHANGE):
    text = controller(action(f"#[Route('/admin/x', methods: ['{verb}']{attrs})]", before + change,
                             "Request $request, EntityManagerInterface $em") + extra, head=HEAD_C)
    return auth(page(tmp_path, text))[0]


def test_a_change_with_no_check_at_all_is_high(tmp_path):
    made = deleting(tmp_path)
    assert (made.confidence, made.severity) == ("REVIEW", "high")


@pytest.mark.parametrize("change,severity", [
    (CHANGE, "high"),
    ("$post = $em->find(Post::class, 1); $post->setTitle('x'); $em->flush();", "high"),
    ("$em->persist(new Post()); $em->flush();", "medium")])
def test_a_get_is_rated_by_what_it_does(tmp_path, change, severity):
    made = deleting(tmp_path, verb="GET", change=change)
    assert (made.confidence, made.severity) == ("REVIEW", severity), made.description
    assert ("link" in made.description) == (severity == "high")


def test_what_may_be_a_check_takes_the_high_away_from_a_get_too(tmp_path):
    made = deleting(tmp_path, "$this->checker->verify($request);", verb="GET")
    assert (made.confidence, made.severity) == ("REVIEW", "medium") and "link" not in made.description


@pytest.mark.parametrize("before,extra,attrs", [
    ("if ($request->headers->get('k') !== $this->k) { throw new \\Exception(401); }", "", ""),
    ("if (!$this->ok) { return new Response('', 403); }", "", ""),
    ("$this->guard($request);", "\n    private function guard($r) { if (!$r) { exit; } }", ""),
    ("", "\n    public function __construct($t) { if (null === $t->getToken()) { throw new \\Exception(); } }", ""),
    ("$this->checker->verify($request);", "", ""),
    ("", "", ", condition: \"service('auth').ok(request)\""),
])
def test_what_may_be_a_check_takes_the_high_away(tmp_path, before, extra, attrs):
    made = deleting(tmp_path, before, extra, attrs)
    assert (made.confidence, made.severity) == ("REVIEW", "medium")


# ---------------------------------------------------------------- the handler of a route

def test_the_route_points_at_its_handler(tmp_path):
    made = route(page(tmp_path, PLAIN))
    assert made.source_file == PAGE and made.source_start_line < made.source_end_line


# ---------------------------------------------------------------- rules that had no test

@pytest.mark.parametrize("path,public", [
    ("/adm{p<.+>}", "^/admin/x"), ("/admin/{p?1}", "^/admin$"), ("/b/x", "^/a|/b"), ("/a1", "^/a\\d"),
    ("/a/{p<" + "|".join(f"w{i}" for i in range(51)) + ">}", "^/a/w50$"),
])
def test_a_public_rule_that_may_apply(tmp_path, path, public):
    result = page(tmp_path, at(path), security=secured(f"{{ path: '{public}', roles: PUBLIC_ACCESS }}\n" + USER))
    made = [f.severity for f in result.findings if f.check_id == "AUTH-001" and f.route]
    assert made == ["medium"], states(result)


@pytest.mark.parametrize("files", [
    {"config/packages/security.yaml": "security:\n    firewalls: nothing\n"},
    {"config/packages/security.yaml": fw(),
     "config/packages/prod/security.yaml": "security:\n    firewalls: nothing\n"},
    {"config/packages/security.yaml": fw() + "    access_control:\n        - nothing\n"},
    {"config/packages/b.yaml": "security:\n\tfirewalls: {}\n"},
    {"config/packages/security.yaml": secured() + "when@prod: *gone\n"},
    {"config/packages/b.yaml": "security: nothing\n"},
    {"config/packages/prod/other.yaml": "security: [\n"},
])
def test_security_config_that_is_not_read_is_not_open(tmp_path, files):
    result = app(tmp_path, {PAGE: PLAIN, **files}, security=secured())
    assert state(result) == "unknown", why(result)


@pytest.mark.parametrize("attrs,routes", [
    (", requirements: self::gone()", None),
    ("", "c:\n    resource: ../src/Controller/\n    type: attribute\n    prefix: *gone\n"),
])
def test_a_path_that_is_not_read(tmp_path, attrs, routes):
    more = {"routes": routes} if routes else {}
    result = page(tmp_path, at("/admin/{p}", attrs), security=secured("{ path: ^/admin/\\d, roles: ROLE_A }"
                  if attrs else ADMIN), **more)
    assert [f.severity for f in result.findings if f.check_id == "AUTH-001" and f.route] == ["medium"], states(result)
