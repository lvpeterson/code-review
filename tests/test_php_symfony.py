"""Symfony's routes: no route ever reads "protected". A login rule or attribute is named, and the route is unknown;
a route reads "unprotected" only when nothing on the way may be a check."""
import time
from pathlib import Path

import pytest

from checks.php import symfony
from checks.php.login import Login
from checks.php.project import build
from languages.php.analyzers import PhpCodeAnalyzer

FIXTURES = Path(__file__).parent / "fixtures" / "php"
COMPOSER = '{"require": {"symfony/framework-bundle": "^6.4", "symfony/security-bundle": "^6.4"}}'
ROUTES = "controllers:\n    resource: ../src/Controller/\n    type: attribute\n"
FIREWALLS = """security:
    firewalls:
        dev:
            pattern: ^/(_(profiler|wdt)|css|images|js)/
            security: false
        main:
            lazy: true
"""
HEAD = """<?php
namespace App\\Controller;

use Symfony\\Bundle\\FrameworkBundle\\Controller\\AbstractController;
use Symfony\\Component\\Routing\\Attribute\\Route;
use Symfony\\Component\\Security\\Http\\Attribute\\IsGranted;
use Doctrine\\ORM\\EntityManagerInterface;
"""


def secured(rules="", top=""):
    return FIREWALLS + top + ("    access_control:\n" + "".join(f"        - {r}\n" for r in rules.split("\n") if r)
                              if rules else "")


def controller(methods, attrs="", uses="", name="PageController", head=HEAD):
    return f"{head}{uses}\n{attrs}class {name} extends AbstractController\n{{\n{methods}\n}}\n"


def action(attrs="#[Route('/admin/x', methods: ['POST'])]", body="", params="", name="run"):
    return f"    {attrs}\n    public function {name}({params})\n    {{\n        {body}\n    }}"


def app(root, files=None, security=None, routes=ROUTES, composer=COMPOSER):
    all_files = {"composer.json": composer, "config/routes.yaml": routes,
                 "config/packages/security.yaml": secured() if security is None else security, **(files or {})}
    for rel, text in all_files.items():
        if text is None:
            continue
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return PhpCodeAnalyzer(root).analyze()


def page(root, text, **more):
    return app(root, {"src/Controller/PageController.php": text}, **more)


def route(result, path="/admin/x"):
    found = [r for r in result.routes if r.path == path]
    assert found, [r.path for r in result.routes] + result.notes
    return found[0]


def state(result, path="/admin/x"):
    return route(result, path).meta["auth"]["state"]


def why(result, path="/admin/x"):
    return route(result, path).meta["auth"]["reasons"][0]


def auth(result, path="/admin/x"):
    return [f for f in result.findings if f.check_id == "AUTH-001" and f.route and f.route.path == path]


def asked(result, path="/admin/x"):
    """A login is surely asked for on the way: unknown, named first with its place, and a low REVIEW."""
    made = route(result, path)
    first = why(result, path).split("; ")[0]
    assert made.meta["auth"]["state"] == "unknown" and not made.auth_decorators, first
    assert first.endswith("but that it holds was not proven"), why(result, path)
    assert [(f.confidence, f.severity) for f in auth(result, path)] == [("REVIEW", "low")], why(result, path)
    return first


def unsure(result, path="/admin/x"):
    """Unknown, and no login is surely asked for: a REVIEW that is not low for a route that changes data."""
    made = route(result, path)
    assert made.meta["auth"]["state"] == "unknown", why(result, path)
    assert [(f.confidence, f.severity) for f in auth(result, path)] == [("REVIEW", "medium")], why(result, path)


ADMIN = "{ path: ^/admin, roles: ROLE_ADMIN }"
PLAIN = controller(action())
GRANTED = controller(action("#[Route('/admin/x', methods: ['POST'])]\n    #[IsGranted('ROLE_ADMIN')]"))


def test_an_open_route_is_unprotected(tmp_path):
    result = page(tmp_path, PLAIN)
    assert state(result) == "unprotected"
    assert auth(result)[0].confidence == "REVIEW"


# ---------------------------------------------------------------- no form that asks for a login reads as protected

def one(attrs="", body="", head=HEAD):
    return controller(action("#[Route('/admin/x', methods: ['POST'])]" + attrs, body), head=head)


SENSIO = HEAD.replace("Symfony\\Component\\Security\\Http\\Attribute\\IsGranted",
                      "Sensio\\Bundle\\FrameworkExtraBundle\\Configuration\\IsGranted")
ANNOTATED = controller('    /**\n     * @Route("/admin/x", methods={"POST"})\n     * @IsGranted("ROLE_A")\n     */\n'
                       "    public function run() {}", head=SENSIO)
IN_PHP = """<?php
use Symfony\\Component\\DependencyInjection\\Loader\\Configurator\\ContainerConfigurator;
return static function (ContainerConfigurator $c): void {
    $c->extension('security', ['firewalls' => ['main' => ['lazy' => true]],
        'access_control' => [['path' => '^/admin', 'roles' => 'ROLE_ADMIN']]]);
};
"""


@pytest.mark.parametrize("text,rules,named", [
    (PLAIN, ADMIN, "an access_control rule asks for ROLE_ADMIN (config/packages/security.yaml:9)"),
    (PLAIN, "{ path: ^/admin, roles: [ROLE_ADMIN, ROLE_OPS] }", "asks for ROLE_ADMIN, ROLE_OPS ("),
    (PLAIN, "{ path: '^/admin/x$', roles: IS_AUTHENTICATED_FULLY }", "asks for IS_AUTHENTICATED_FULLY ("),
    (PLAIN, "{ path: ^/other, roles: PUBLIC_ACCESS }\n" + ADMIN, "security.yaml:10)"),
    (PLAIN, "{ roles: ROLE_USER }", "asks for ROLE_USER ("),
    (PLAIN, "{ path: '^/(admin|ops)', roles: ROLE_ADMIN }", "asks for ROLE_ADMIN ("),
    (PLAIN, "{ path: ^/admin, role: ROLE_ADMIN }", "asks for ROLE_ADMIN ("),
    (one("\n    #[IsGranted('ROLE_ADMIN')]"), "",
     "IsGranted asks for ROLE_ADMIN (src/Controller/PageController.php:12)"),
    (one("\n    #[IsGranted(attribute: 'IS_AUTHENTICATED')]"), "", "IsGranted asks for IS_AUTHENTICATED ("),
    (controller("    const R = 'ROLE_X';\n" + action("#[Route('/admin/x', methods: ['POST'])]\n    "
                                                      "#[IsGranted(self::R)]")), "", "IsGranted asks for ROLE_X ("),
    (one("\n    #[IsGranted('ROLE_A')]", head=SENSIO), "", "IsGranted asks for ROLE_A ("),
    (ANNOTATED, "", "IsGranted asks for ROLE_A ("),
    (one(body="$this->denyAccessUnlessGranted('ROLE_ADMIN');"), "",
     "denyAccessUnlessGranted asks for ROLE_ADMIN (src/Controller/PageController.php:"),
    (GRANTED, ADMIN, "an access_control rule asks for ROLE_ADMIN"),
])
def test_what_asks_for_a_login_is_named_and_not_proven(tmp_path, text, rules, named):
    composer = COMPOSER.replace("^6.4", "^6.4 || ^5.4") if "@Route" in text else COMPOSER
    if "FrameworkExtraBundle" in text:      # Sensio's `IsGranted` does something only with its bundle
        composer = composer.replace('{"require": {', '{"require": {"sensio/framework-extra-bundle": "^6.2", ')
    result = page(tmp_path, text, security=secured(rules), composer=composer)
    assert named in asked(result)


def test_a_rule_in_a_php_file_is_named_and_not_proven(tmp_path):
    result = app(tmp_path, {"src/Controller/PageController.php": PLAIN, "config/packages/security.php": IN_PHP,
                            "config/packages/security.yaml": None}, security="")
    assert "asks for ROLE_ADMIN (config/packages/security.php" in asked(result)


def test_no_route_is_ever_made_protected(tmp_path, monkeypatch):
    monkeypatch.setattr(symfony._Judge, "login",
                        lambda self, *args: (Login("protected", "a proof (x.php:1)"), False))
    result = page(tmp_path, PLAIN)
    made = route(result)
    assert made.meta["auth"]["state"] == made.meta["auth_state"] == "unknown"
    assert made.meta["auth"]["source"] == "none" and not made.auth_decorators
    assert auth(result)[0].confidence == "REVIEW"


@pytest.mark.parametrize("rules", [
    "{ path: ^/admin, roles: PUBLIC_ACCESS }", "{ path: ^/admin, roles: IS_AUTHENTICATED_ANONYMOUSLY }",
    "{ path: ^/admin, roles: [ROLE_ADMIN, PUBLIC_ACCESS] }", "{ path: ^/other, roles: ROLE_ADMIN }",
    "{ path: '^/admin$', roles: ROLE_ADMIN }", "{ path: ^/admin, roles: PUBLIC_ACCESS }\n" + ADMIN,
    "{ path: '^/(x|admin)', roles: PUBLIC_ACCESS }\n" + ADMIN,
    "{ path: '^/a|/x', roles: PUBLIC_ACCESS }\n" + ADMIN,
])
def test_access_control_that_asks_no_login(tmp_path, rules):
    result = page(tmp_path, PLAIN, security=secured(rules))
    assert state(result) == "unprotected", why(result)
    assert auth(result)[0].confidence == "REVIEW"


@pytest.mark.parametrize("rules", [
    "{ path: ^/admin, roles: ROLE_ADMIN, methods: [GET] }", "{ path: ^/admin, roles: ROLE_ADMIN, methods: [POST] }",
    "{ path: ^/admin, roles: ROLE_ADMIN, ips: [127.0.0.1] }", "{ path: ^/admin, roles: ROLE_ADMIN, host: a.test }",
    "{ path: ^/admin, allow_if: \"is_granted('ROLE_ADMIN')\" }", "{ ips: [127.0.0.1], roles: PUBLIC_ACCESS }\n" + ADMIN,
    "{ path: ^/a, roles: ROLE_ADMIN, requires_channel: https }", "{ path: '^/(?!x)', roles: ROLE_ADMIN }",
    "{ path: '%admin_path%', roles: ROLE_ADMIN }",
    "{ path: ^/admin, roles: VIEW_ADMIN }", "{ path: ^/admin, roles: [] }",
    "{ path: ^/admin, roles: !php/const App\\Role::ADMIN }",
])
def test_access_control_that_is_not_sure(tmp_path, rules):
    unsure(page(tmp_path, PLAIN, security=secured(rules)))


@pytest.mark.parametrize("path,shown", [("/{slug}", "/{slug}"), ("/{_locale}/x", "/{_locale}/x"),
                                        ("/adm{rest<.*>}", "/adm{rest}")])
def test_a_parameter_may_reach_an_earlier_rule(tmp_path, path, shown):
    text = controller(action(f"#[Route('{path}', methods: ['POST'])]"))
    result = page(tmp_path, text, security=secured("{ path: ^/admin, roles: PUBLIC_ACCESS }\n{ roles: ROLE_USER }"))
    unsure(result, shown)
    assert "an access_control rule that may apply asks for ROLE_USER" in why(result, shown)


@pytest.mark.parametrize("path", ["/admin/{id}", "/admin/{page?}", "/admin"])
def test_a_rule_that_surely_covers_a_path_with_parameters(tmp_path, path):
    result = page(tmp_path, controller(action(f"#[Route('{path}')]")), security=secured(ADMIN))
    asked(result, path.replace("?", ""))


# ---------------------------------------------------------------- what may check before the handler

@pytest.mark.parametrize("main", [
    "            custom_authenticators: [App\\Login]\n", "            custom_authenticator: App\\Login\n",
    "            guard: { authenticators: [App\\Login] }\n", "            anything_new: true\n",
    "            request_matcher: app.m\n", "            request-matcher: app.m\n", "            <<: *b\n",
    "            security: '%env(bool:SECURED)%'\n", "            lazy: *gone\n",
])
def test_a_firewall_that_may_turn_a_request_away(tmp_path, main):
    security = "x: &b\n    lazy: true\nsecurity:\n    firewalls:\n        main:\n" + main
    result = page(tmp_path, PLAIN, security=security)
    unsure(result)
    assert "firewall main" in why(result)


def test_a_firewall_with_the_usual_keys_checks_nothing_by_itself(tmp_path):
    main = ("            lazy: true\n            provider: users\n            form_login: { login_path: a }\n"
            "            logout: ~\n            remember_me: { secret: x }\n            anonymous: true\n"
            "            stateless: false\n            entry_point: App\\Entry\n")
    security = "security:\n    firewalls:\n        main:\n" + main
    assert state(page(tmp_path, PLAIN, security=security)) == "unprotected"


def test_an_authenticator_of_a_firewall_for_other_paths(tmp_path):
    api = "        api:\n            pattern: ^/api\n            custom_authenticators: [App\\Token]\n"
    security = "security:\n    firewalls:\n" + api + "        main: ~\n"
    assert state(page(tmp_path / "a", PLAIN, security=security)) == "unprotected"
    security = security.replace("^/api", "^/admin")
    assert state(page(tmp_path / "b", PLAIN, security=security)) == "unknown"


@pytest.mark.parametrize("key", ["host: a.test", "methods: [GET]"])
def test_a_firewall_that_only_may_take_the_path_does_not_end_the_search(tmp_path, key):
    api = f"        api:\n            {key}\n            lazy: true\n"
    main = "        main:\n            custom_authenticators: [App\\Token]\n"
    result = page(tmp_path, PLAIN, security="security:\n    firewalls:\n" + api + main)
    unsure(result)
    assert "firewall main" in why(result)


PUBLIC = "{ path: ^/admin, roles: PUBLIC_ACCESS }"


@pytest.mark.parametrize("extra", [
    "    access_decision_manager:\n        strategy: unanimous\n",
    "    access_decision_manager:\n        allow_if_all_abstain: true\n",
])
def test_a_public_rule_and_another_decision_manager(tmp_path, extra):
    assert state(page(tmp_path / "a", PLAIN, security=secured(PUBLIC, extra))) == "unknown"
    assert state(page(tmp_path / "b", PLAIN, security=secured("", extra))) == "unprotected"


@pytest.mark.parametrize("security", [
    "security:\n\tfirewalls: {}\n", "security: |\n    text\n", "imports:\n    - { resource: other.yaml }\n" + secured(),
    secured(ADMIN) + "when@prod:\n    security:\n        access_control:\n            - { roles: PUBLIC_ACCESS }\n",
])
def test_security_config_that_is_not_read(tmp_path, security):
    unsure(page(tmp_path, PLAIN, security=security))


def test_when_dev_and_test_are_ignored(tmp_path):
    security = secured(ADMIN) + ("when@dev:\n    security:\n        firewalls:\n            main:\n"
                                 "                security: false\n")
    asked(page(tmp_path, PLAIN, security=security))


def test_security_in_php_that_is_not_read(tmp_path):
    public = IN_PHP.replace("ROLE_ADMIN", "PUBLIC_ACCESS")
    files = {"src/Controller/PageController.php": PLAIN, "config/packages/security.yaml": None}
    result = app(tmp_path / "a", {**files, "config/packages/security.php": public}, security="")
    assert state(result) == "unprotected", why(result)
    text = public.replace("$c->extension", "if (X) $c->extension")
    result = app(tmp_path / "b", {**files, "config/packages/security.php": text}, security="")
    unsure(result)


VOTER = """<?php
namespace App\\Security;
use Symfony\\Component\\Security\\Core\\Authorization\\Voter\\Voter;
class PostVoter extends Voter
{
    protected function supports(string $attribute, mixed $subject): bool
    {
        return $attribute === 'view';
    }
    protected function voteOnAttribute(string $attribute, mixed $subject, $token): bool
    {
        return $subject->owner === $token->getUser();
    }
}
"""


def test_a_voter_that_always_grants_is_reported(tmp_path):
    text = VOTER.replace("return $subject->owner === $token->getUser();", "return true;")
    result = app(tmp_path, {"src/Security/PostVoter.php": text})
    assert [f.file for f in result.findings if f.check_id == "PHP-AUTHZ-004"] == ["src/Security/PostVoter.php"]


def test_a_voter_that_looks_is_not_reported(tmp_path):
    result = app(tmp_path, {"src/Security/PostVoter.php": VOTER})
    assert not [f for f in result.findings if f.check_id == "PHP-AUTHZ-004"]


@pytest.mark.parametrize("attrs", [
    "#[IsGranted('ROLE_ADMIN', methods: ['GET'])]", "#[IsGranted('ROLE_A', null, null, null, null, ['GET'])]",
    "#[IsGranted('EDIT')]", "#[IsGranted('PUBLIC_ACCESS')]", "#[IsGranted(new Expression('true'))]",
    "#[IsGranted(self::NEEDED . $x)]", "#[IsGranted(Role::ADMIN)]",
])
def test_is_granted_that_is_not_a_login_role(tmp_path, attrs):
    unsure(page(tmp_path, one("\n    " + attrs)))


def test_a_project_attribute_named_is_granted(tmp_path):
    for head in (HEAD.replace("Symfony\\Component\\Security\\Http\\Attribute\\IsGranted", "App\\Security\\IsGranted"),
                 HEAD.replace("use Symfony\\Component\\Security\\Http\\Attribute\\IsGranted;\n", "")):
        result = page(tmp_path / str(len(head)), one("\n    #[IsGranted('ROLE_ADMIN')]", head=head))
        unsure(result)
        assert "may be a check" in why(result)


def test_is_granted_of_a_parent_class(tmp_path):
    base = HEAD + "\n#[IsGranted('ROLE_ADMIN')]\nabstract class BaseController extends AbstractController {}\n"
    text = HEAD + "class PageController extends BaseController\n{\n" + action("#[Route('/admin/x')]") + "\n}\n"
    result = app(tmp_path, {"src/Controller/PageController.php": text, "src/Controller/BaseController.php": base})
    assert state(result) == "unknown"


@pytest.mark.parametrize("body", [
    "log_it(); $this->denyAccessUnlessGranted('ROLE_ADMIN');", "if ($x) { $this->denyAccessUnlessGranted('ROLE_A'); }",
    "$this->denyAccessUnlessGranted($role);", "$this->denyAccessUnlessGranted('EDIT', $post);",
    "$this->denyAccessUnlessGranted(subject: 'ROLE_ADMIN', attribute: 'VIEW');",
    "$this->denyAccessUnlessGranted(...$args);",
    "$other->denyAccessUnlessGranted('ROLE_ADMIN');", "if (!$this->getUser()) { return null; }",
    "$this->isGranted('ROLE_ADMIN');", "throw new AccessDeniedHttpException();",
])
def test_a_check_in_the_handler_that_is_not_the_first_statement(tmp_path, body):
    unsure(page(tmp_path, one(body=body)))


@pytest.mark.parametrize("body,sure", [("$this->isGranted('ROLE_ADMIN');", True),
                                       ("if (!$this->isGranted('ROLE_A')) { return null; }", False),
                                       ("$ok = $this->isGranted('ROLE_A');", False)])
def test_an_ignored_is_granted(tmp_path, body, sure):
    result = page(tmp_path, controller(action(body=body)))
    assert [f.check_id for f in result.findings if f.check_id == "PHP-AUTHZ-004"] == ["PHP-AUTHZ-004"] * sure


def test_a_listener_may_check(tmp_path):
    listener = """<?php
namespace App\\EventListener;
use Symfony\\Component\\HttpKernel\\Event\\RequestEvent;
class Gate
{
    public function onKernelRequest(RequestEvent $event): void { $this->guard->check($event); }
}
"""
    result = app(tmp_path, {"src/Controller/PageController.php": PLAIN, "src/EventListener/Gate.php": listener})
    unsure(result)


@pytest.mark.parametrize("attr,params", [
    ("#[AsEventListener(event: KernelEvents::REQUEST, priority: 100)]", "$event"),
    ("#[AsEventListener(event: 'kernel.request')]", ""),
])
def test_a_listener_on_a_method_may_check(tmp_path, attr, params):
    listener = f"""<?php
namespace App;
use Symfony\\Component\\EventDispatcher\\Attribute\\AsEventListener;
use Symfony\\Component\\HttpKernel\\KernelEvents;
class Gate
{{
    {attr}
    public function on({params}) {{ throw new \\RuntimeException(); }}
}}
"""
    unsure(app(tmp_path, {"src/Controller/PageController.php": PLAIN, "src/Gate.php": listener}))


def test_a_route_condition_may_be_a_check(tmp_path):
    text = controller(action("#[Route('/admin/x', methods: ['POST'], condition: \"service('auth').ok(request)\")]"))
    result = page(tmp_path, text)
    unsure(result)
    assert "condition" in why(result)


# ---------------------------------------------------------------- routes

def paths(result):
    """Without the files that the plain-page reader lists."""
    return sorted((r.path, "|".join(r.methods)) for r in result.routes if not r.path.endswith(".php"))


def test_prefixes_methods_and_invokable(tmp_path):
    text = controller(action("#[Route('/x', methods: ['GET'])]\n    #[Route('/y')]"),
                      attrs="#[Route('/p', methods: ['HEAD'])]\n")
    one = HEAD + "#[Route('/i', methods: 'PUT')]\nclass I\n{\n    public function __invoke() {}\n}\n"
    result = app(tmp_path, {"src/Controller/PageController.php": text, "src/Controller/I.php": one})
    assert paths(result) == [("/i", "PUT"), ("/p/x", "HEAD|GET"), ("/p/y", "HEAD")]
    assert route(result, "/i").file == "src/Controller/I.php"


def test_no_methods_is_every_verb(tmp_path):
    assert route(page(tmp_path, controller(action("#[Route('/a')]"))), "/a").methods == ["ANY"]


def test_a_second_prefix_is_judged_on_its_own(tmp_path):
    routes = ROUTES.replace("controllers", "a") + "    prefix: /admin\n" + ROUTES.replace("controllers", "b")
    result = page(tmp_path, controller(action("#[Route('/x')]")), routes=routes, security=secured(ADMIN))
    asked(result, "/admin/x")
    assert state(result, "/x") == "unprotected"


def test_annotations_up_to_6_4(tmp_path):
    text = controller('    /**\n     * @Route(\n     *   "/old/{id}", name="o", methods={"GET","POST"})\n     */\n'
                      "    public function run($id) {}")
    assert paths(page(tmp_path / "a", text)) == [("/old/{id}", "GET|POST")]
    assert paths(page(tmp_path / "b", text, composer=COMPOSER.replace("^6.4", "^7.2"))) == []


def test_localized_paths_and_dev(tmp_path):
    text = controller(action("#[Route(path: ['en' => '/about', 'nl' => '/over'])]")
                      + "\n" + action("#[Route('/dbg', env: 'dev')]", name="debug"))
    routes = ROUTES + "when@dev:\n    d:\n        path: /dev-only\n        controller: App\\Controller\\Nope\n"
    result = page(tmp_path, text, routes=routes)
    assert [p for p, _ in paths(result)] == ["/about", "/dbg", "/dev-only", "/over"]
    assert route(result, "/dbg").meta["dev_only"] and route(result, "/dev-only").meta["dev_only"]
    assert not route(result, "/about").meta.get("dev_only")
    assert not auth(result, "/dbg")


def test_a_project_route_class(tmp_path):
    plain = "<?php\nnamespace App;\nclass Api extends \\Symfony\\Component\\Routing\\Attribute\\Route {}\n"
    own = plain.replace("{}", "{ public function __construct($p) { parent::__construct('/api'.$p); } }")
    text = controller(action("#[Api('/admin/x')]"), uses="use App\\Api;\n")
    files = {"src/Controller/PageController.php": text}
    result = app(tmp_path / "a", {**files, "src/Api.php": plain}, security=secured(ADMIN))
    asked(result)
    result = app(tmp_path / "b", {**files, "src/Api.php": own}, security=secured(ADMIN))
    unsure(result)


def test_yaml_xml_and_php_route_files(tmp_path):
    routes = """one:
    path: /y
    controller: App\\Controller\\PageController::run
    methods: GET|POST
legacy:
    resource: ../legacy/routes.xml
    prefix: /l
more:
    resource: ../legacy/more.php
    prefix: { en: /en, nl: /nl }
"""
    xml = """<?xml version="1.0" encoding="UTF-8" ?>
<routes xmlns="http://symfony.com/schema/routing">
    <route id="x" path="/x" controller="App\\Controller\\PageController::run" methods="DELETE"/>
    <when env="dev"><route id="d" path="/d" controller="App\\Controller\\PageController::run"/></when>
</routes>
"""
    php = """<?php
use Symfony\\Component\\Routing\\Loader\\Configurator\\RoutingConfigurator;
use App\\Controller\\PageController;
return static function (RoutingConfigurator $routes): void {
    $routes->add('p', '/p')->controller([PageController::class, 'run'])->methods(['PUT']);
};
"""
    text = controller("    public function run() {}")
    result = app(tmp_path, {"src/Controller/PageController.php": text, "legacy/routes.xml": xml,
                            "legacy/more.php": php}, routes=routes)
    assert paths(result) == [("/en/p", "PUT"), ("/l/d", "ANY"), ("/l/x", "DELETE"), ("/nl/p", "PUT"),
                             ("/y", "GET|POST")]
    assert route(result, "/y").file == "src/Controller/PageController.php"


def test_a_kernel_that_says_what_is_loaded(tmp_path):
    kernel = """<?php
namespace App;
use Symfony\\Bundle\\FrameworkBundle\\Kernel\\MicroKernelTrait;
use Symfony\\Component\\HttpKernel\\Kernel as BaseKernel;
use Symfony\\Component\\Routing\\Loader\\Configurator\\RoutingConfigurator;
class Kernel extends BaseKernel
{
    use MicroKernelTrait;
    const EXTS = '.{php,yaml}';
    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        $dir = $this->getProjectDir().'/config';
        $routes->import('../config/{routes}/'.$this->environment.'/*.yaml');
        $routes->import($dir.'/{web}'.self::EXTS);
    }
}
"""
    files = {"src/Controller/PageController.php": controller("    public function run() {}"), "src/Kernel.php": kernel,
             "config/web.yaml": "a:\n    path: /web\n    controller: App\\Controller\\PageController::run\n",
             "config/routes.yaml": "b:\n    path: /never\n    controller: App\\Controller\\PageController::run\n"}
    result = app(tmp_path, files, routes=None)
    assert [p for p, _ in paths(result)] == ["/web"]
    assert any("nothing was seen to load" in n and "config/routes.yaml" in n for n in result.notes)


@pytest.mark.parametrize("routes", [
    "a:\n\tpath: /x\n", "a:\n    resource: '@AcmeBundle/routes.xml'\n", "a:\n    resource: .\n    type: api_platform\n",
    "a:\n    resource: '%x%/src'\n", "a:\n    path: !php/const A::B\n    controller: X\n",
])
def test_what_is_not_read_is_counted(tmp_path, routes):
    result = page(tmp_path, controller(action("#[Route('/x')]")), routes=routes)
    assert any("were not read" in n for n in result.notes)
    # the controller that nothing was seen to load is still listed, and not as open
    assert state(result, "/x") == "unknown"


def test_an_xml_file_with_a_doctype_is_not_read(tmp_path):
    xml = '<!DOCTYPE r [<!ENTITY a "aaaa">]>\n<routes><route id="x" path="/&a;"/></routes>\n'
    result = app(tmp_path, {"config/x.xml": xml}, routes="a:\n    resource: x.xml\n")
    assert not result.routes and any("DOCTYPE" in n for n in result.notes)


@pytest.mark.parametrize("composer,kernel,used", [
    ('{"require": {"symfony/symfony": "^5.4"}}', False, True),
    ('{"require": {"laravel/framework": "^11", "symfony/routing": "^7"}}', False, False),
    ('{"require": {}}', True, True), ('{"require": {}}', False, False),
])
def test_who_uses_symfony(tmp_path, composer, kernel, used):
    (tmp_path / "composer.json").write_text(composer, encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Kernel.php").write_text(
        "<?php\nnamespace App;\nclass Kernel extends \\Symfony\\Component\\HttpKernel\\Kernel {}\n" if kernel
        else "<?php\necho 1;\n", encoding="utf-8")
    assert (symfony.found(build(tmp_path)) is not None) == used


# ---------------------------------------------------------------- the sample apps

def _sample(name):
    result = PhpCodeAnalyzer(FIXTURES / name).analyze()
    states = {(r.path, "|".join(r.methods)): r.meta["auth"]["state"] for r in result.routes if r.path != "(none)"}
    found = {(f.route.path, "|".join(f.route.methods)): f.confidence or "certain"
             for f in result.findings if f.check_id == "AUTH-001"}
    other = [(f.check_id, f.file) for f in result.findings if f.check_id == "PHP-AUTHZ-004"]
    return result, states, found, other


def test_the_sample_app():
    result, states, found, other = _sample("symfony_app")
    assert states == {
        ("/admin/users/{id}/delete", "POST"): "unknown", ("/account/{section}", "GET"): "unknown",
        ("/notes", "GET"): "unprotected", ("/notes", "POST"): "unprotected", ("/notes/{id}", "GET"): "unprotected",
        ("/notes/{id}/delete", "POST"): "unprotected", ("/notes/{id}/export", "GET"): "unknown",
        ("/health", "GET"): "unprotected"}
    assert found == {("/notes/{id}/delete", "POST"): "REVIEW", ("/notes", "POST"): "REVIEW",
                     ("/notes/{id}", "GET"): "REVIEW", ("/notes/{id}/export", "GET"): "REVIEW",
                     ("/admin/users/{id}/delete", "POST"): "REVIEW", ("/account/{section}", "GET"): "REVIEW"}
    severity = {f.route.path: f.severity for f in result.findings if f.check_id == "AUTH-001"}
    assert severity["/notes/{id}/delete"] == "high" and severity["/admin/users/{id}/delete"] == "low"
    assert other == [("PHP-AUTHZ-004", "src/Controller/NoteController.php")]
    coverage = next(f.description for f in result.findings if f.check_id == "LANG-COV-001")
    assert "The routes of Symfony were listed" in coverage


def test_the_fixed_sample_app():
    result, states, found, other = _sample("symfony_app_fixed")
    assert set(states.values()) == {"unknown", "unprotected"}
    assert [path for path, state_ in states.items() if state_ == "unprotected"] == [("/health", "GET")]
    assert set(found.values()) == {"REVIEW"} and other == []
    assert {f.severity for f in result.findings if f.check_id == "AUTH-001"} == {"low"}


@pytest.mark.parametrize("files", [
    {"config/routes.yaml": "a:\n    resource: '" + "../" * 2000 + "'\n"},
    {"config/routes.yaml": "a:\n    resource: '**/*a*a*a*a*.php'\n"},
    {"config/routes.yaml": "a:\n    resource: routes.yaml\nb:\n    resource: routes.yaml\n"},
    {"config/packages/security.yaml": secured("{ path: '^/" + "(a|b)" * 60 + "', roles: ROLE_A }")},
    {"config/packages/security.yaml": secured().replace("^/(_(profiler|wdt)|css|images|js)/", "^" + "(" * 400)},
    {"src/Controller/PageController.php": controller(action("#[Route('/" + "{a<.*>}" * 100 + "')]"))},
    {"src/Controller/PageController.php": controller(action("/**\n * @Route(" + "{" * 50_000 + "\n */"))},
], ids=["dots", "glob", "loop", "branches", "parens", "parameters", "annotation"])
def test_hostile_input(tmp_path, files):
    start = time.monotonic()
    app(tmp_path, {"src/Controller/PageController.php": controller(action()), **files}, security=None,
        routes=files.get("config/routes.yaml", ROUTES))
    assert time.monotonic() - start < 60


# ---------------------------------------------------------------- ways a rule may not cover what it seems to

def test_a_default_of_the_handler_makes_the_parameter_optional(tmp_path):
    text = controller(action("#[Route('/admin/{page}', methods: ['POST'])]", params="int $page = 1"))
    security = secured("{ path: ^/admin/, roles: ROLE_ADMIN }")
    unsure(page(tmp_path, text, security=security), "/admin/{page}")


def test_a_container_parameter_in_a_path(tmp_path):
    text = controller(action("#[Route('/%area%/x', methods: ['POST'])]"))
    security = secured("{ path: ^/admin, roles: PUBLIC_ACCESS }\n{ path: ^/, roles: ROLE_ADMIN }")
    unsure(page(tmp_path, text, security=security), "/%area%/x")


def test_a_handler_that_was_not_read(tmp_path):
    result = page(tmp_path, one("\n    #[IsGranted('ROLE_A')]", body="$a = ;"))
    assert all(r.meta["auth"]["state"] == "unknown" for r in result.routes if r.path == "/admin/x")


# ---------------------------------------------------------------- when an open route becomes a finding

def found(tmp_path, body, params="EntityManagerInterface $em", attrs="#[Route('/x/{id}', methods: ['POST'])]", **more):
    result = page(tmp_path, controller(action(attrs, body=body, params=params)), **more)
    return [f.confidence or "certain" for f in auth(result, "/x/{id}")]


@pytest.mark.parametrize("body", [
    "$em->remove($thing); $em->flush();", "$em->getConnection()->executeStatement('DELETE FROM a WHERE id = 1');",
    "$a = $em->getRepository(A::class)->find(1); $a->setName('x'); $em->flush();",
])
def test_an_open_route_that_changes_a_record_is_high_for_review(tmp_path, body):
    result = page(tmp_path, controller(action("#[Route('/x/{id}', methods: ['POST'])]", body=body,
                                              params="EntityManagerInterface $em")))
    made = auth(result, "/x/{id}")
    assert [(f.confidence, f.severity) for f in made] == [("REVIEW", "high")]
    assert "no login check was found on the way to it; confirm that anyone may do this" in made[0].description


@pytest.mark.parametrize("body", [
    "$em->persist(new \\stdClass()); $em->flush();", "$this->mailer->send($message);",
    "if ($hasher->isPasswordValid($u, $p)) { $em->remove($u); }", "hash_hmac('sha256', $a, $b); $em->remove($u);",
])
def test_an_add_a_mail_or_a_password_check_is_for_review(tmp_path, body):
    assert found(tmp_path, body) == ["REVIEW"]


def test_get_routes(tmp_path):
    get = "#[Route('/x/{id}', methods: ['GET'])]"
    assert found(tmp_path / "a", "return null;", attrs=get) == []
    assert found(tmp_path / "b", "$em->remove($a);", attrs=get) == ["REVIEW"]
    assert found(tmp_path / "c", "$repo->find($id);", attrs=get, params="$id, $repo") == ["REVIEW"]
    entity = "<?php\nnamespace App\\Entity;\nuse Doctrine\\ORM\\Mapping as ORM;\n#[ORM\\Entity]\nclass A {}\n"
    result = app(tmp_path / "d", {"src/Controller/PageController.php":
                                  controller(action(get, params="\\App\\Entity\\A $a")), "src/Entity/A.php": entity})
    assert [f.confidence for f in auth(result, "/x/{id}")] == ["REVIEW"]



def test_the_generated_reference_file_is_not_a_security_config(tmp_path):
    reference = "<?php\n/**\n * @psalm-type SecurityConfig = array{firewalls?: array}\n */\nfinal class App {}\n"
    result = app(tmp_path, {"src/Controller/PageController.php": PLAIN, "config/reference.php": reference})
    assert state(result) == "unprotected", why(result)


def test_a_php_file_that_sets_security_is_not_missed(tmp_path):
    text = "<?php\nreturn static function (SecurityConfig $security) {\n    $security->firewall('main');\n};\n"
    result = app(tmp_path, {"src/Controller/PageController.php": PLAIN, "config/packages/other.php": text})
    unsure(result)


def test_a_default_that_an_import_sets(tmp_path):
    text = controller(action("#[Route('/admin/{page}', methods: ['POST'])]"))
    security = secured("{ path: ^/admin/, roles: ROLE_ADMIN }")
    asked(page(tmp_path / "a", text, security=security), "/admin/{page}")
    routes = ROUTES + "    defaults: { page: 1 }\n"
    unsure(page(tmp_path / "b", text, security=security, routes=routes), "/admin/{page}")


def test_a_requirement_that_an_import_sets(tmp_path):
    text = controller(action("#[Route('/{area}/x', methods: ['POST'], requirements: ['area' => 'c|d'])]"))
    security = ("security:\n    firewalls:\n        main: ~\n    access_control:\n"
                "        - { path: ^/a/b/, roles: PUBLIC_ACCESS }\n        - { roles: ROLE_ADMIN }\n")
    asked(page(tmp_path / "a", text, security=security), "/{area}/x")
    routes = ROUTES + "    requirements: { area: '.*' }\n"
    unsure(page(tmp_path / "b", text, security=security, routes=routes), "/{area}/x")
