"""Symfony: a route that something on the way may stop never reads "unprotected"; a severity is low only when the named
login can have an effect; a voter is certain only when all it calls was read; no route file vanishes quietly.

Framework facts:
- a `security: false` firewall runs no security listener, so rules under it do nothing:
  https://github.com/symfony/symfony/blob/7.4/src/Symfony/Bundle/SecurityBundle/DependencyInjection/SecurityExtension.php
- `Symfony\\Component\\Security\\Http\\Attribute\\IsGranted` is new in 6.2:
  https://github.com/symfony/symfony/blob/6.2/src/Symfony/Component/Security/Http/CHANGELOG.md
- `directory` and `glob` imports load every file they match, YAML and XML too:
  https://github.com/symfony/symfony/blob/7.4/src/Symfony/Component/Config/Loader/FileLoader.php
  https://github.com/symfony/symfony/blob/7.4/src/Symfony/Component/Routing/Loader/DirectoryLoader.php
"""
import json

import pytest

from checks.php import symfony_routes

from tests.test_php_symfony import (ADMIN, GRANTED, PLAIN, ROUTES, action, app, asked, auth, controller, page,
                                    secured, state, unsure, why)

PAGE = "src/Controller/PageController.php"
USES = ("use Symfony\\Component\\HttpFoundation\\Request;\nuse Symfony\\Component\\HttpFoundation\\Response;\n"
        "use Symfony\\Component\\HttpKernel\\Exception\\HttpException;\nuse App\\Security\\Guard;\n"
        "use App\\Security\\GuardInterface;\nuse App\\Repository\\PostRepository;\nuse App\\Entity\\Post;\n")
REPOSITORY = """<?php
namespace App\\Repository;
use Doctrine\\Bundle\\DoctrineBundle\\Repository\\ServiceEntityRepository;
class PostRepository extends ServiceEntityRepository {}
"""
ENTITY = """<?php
namespace App\\Entity;
use Doctrine\\ORM\\Mapping as ORM;
#[ORM\\Entity]
class Post {}
"""
GUARD = """<?php
namespace App\\Security;
class Guard {
    public function check($r = null): void { if ($r !== 's') { throw new \\RuntimeException(); } }
    public function note($r = null): void { $x = 1; }
}
"""


ONE = "/admin/x/{id}/{slug}"      # the path of the record lookups


def run(root, body="", params="", more="", attrs="", files=None, path="/admin/x", **kw):
    text = controller(action(f"#[Route('{path}', methods: ['POST'])]" + attrs, body, params) + more, uses=USES)
    given = {PAGE: text, "src/Repository/PostRepository.php": REPOSITORY, "src/Entity/Post.php": ENTITY,
             "src/Security/Guard.php": GUARD, **(files or {})}
    return app(root, given, **kw)


def stopped(result, path="/admin/x"):
    assert state(result, path) == "unknown", why(result, path)
    assert "stopped" in why(result, path), why(result, path)
    assert [(f.confidence, f.severity) for f in auth(result, path)] == [("REVIEW", "medium")], why(result, path)


def not_stopped(result, path="/admin/x"):
    assert state(result, path) == "unprotected", why(result, path)


# ---------------------------------------------------------------- C1: a stop in the handler

KEY = "if ($r->headers->get('X-Key') !== $_ENV['KEY'])"


@pytest.mark.parametrize("body", [
    KEY + " { throw new HttpException(401); }",
    KEY + " { http_response_code(403); exit; }",
    KEY + " die('no');",
    "$r->headers->get('X-Key') === $_ENV['KEY'] || exit;",
    "$r->headers->get('k') === 's' or die();",
    "$u = $r->getUser() ?? throw new \\RuntimeException();",
    KEY + " { return new Response('', 401); }",
    KEY + " { return new Response(status: 403, content: ''); }",
    KEY + " { return new Response('', Response::HTTP_FORBIDDEN); }",
    KEY + " { return $this->json([], 403); }",
    KEY + " { return $this->json([], $this->code); }",
    KEY + " { $a = new Response(); $a->setStatusCode(403); return $a; }",
    "if (!$r->getSession()->get('admin')) { return $this->redirectToRoute('login'); }",
    KEY + " { return new \\Symfony\\Component\\HttpFoundation\\RedirectResponse('/login'); }",
    KEY + " { header('Location: /login'); return new Response(); }",
    "if ($r->headers->get('k') === 's') { return new Response('ok'); }\n return $this->redirectToRoute('login');",
    "if ($r->query->get('a')) { throw $this->createNotFoundException(); }",
])
def test_a_stop_in_the_handler(tmp_path, body):
    stopped(run(tmp_path, body, "Request $r"))


@pytest.mark.parametrize("body", [
    "$this->repo->remove(1);",
    "return $this->redirectToRoute('list');",
    "return new Response('', 201);",
    KEY + " { return $this->json(['a' => 1], Response::HTTP_CREATED); }",
    KEY + " { return $this->render('a.html.twig'); }",
    "if ($r->query->get('a')) { $this->repo->log(1); }",
])
def test_no_stop_in_the_handler(tmp_path, body):
    not_stopped(run(tmp_path, body, "Request $r"))


# ---------------------------------------------------------------- only whether a record was found

NOT_FOUND = "\n if (!$p) { throw $this->createNotFoundException(); }"
NO_POST = "if (!$post) { throw $this->createNotFoundException(); }"
FIND = "$p = $posts->find($id);"


@pytest.mark.parametrize("body,params", [
    (FIND + NOT_FOUND, "PostRepository $posts, $id"),
    (FIND + "\n if (null === $p) throw $this->createNotFoundException('no post');", "PostRepository $posts, int $id"),
    (FIND + "\n if ($p === null) { return new Response('', 404); }", "PostRepository $posts, string $id"),
    (FIND + "\n if (!$p) { return $this->json([], Response::HTTP_NOT_FOUND); }", "PostRepository $posts, int $id"),
    (FIND + "\n if (!$p) { throw new \\Symfony\\Component\\HttpKernel\\Exception\\NotFoundHttpException(); }",
     "PostRepository $posts, int $id"),
    ("$p = $posts->find($id) ?? throw $this->createNotFoundException();", "PostRepository $posts, int $id"),
    (NO_POST, "?Post $post = null"),
])
def test_a_stop_that_only_asks_whether_a_record_was_found(tmp_path, body, params):
    not_stopped(run(tmp_path, body, params, path=ONE), ONE)


@pytest.mark.parametrize("body,params", [
    ("$p = $posts->findOneBy(['token' => $r->headers->get('t')]);" + NOT_FOUND, "PostRepository $posts, Request $r"),
    ("$p = $posts->find($r->getSession()->get('u'));" + NOT_FOUND, "PostRepository $posts, Request $r"),
    ("$id = $r->headers->get('t');\n " + FIND + NOT_FOUND, "PostRepository $posts, Request $r, $id"),
    ("$p = $posts->findOneBy(['id' => $id]);" + NOT_FOUND, "PostRepository $posts, int $id"),
    ("$p = $posts->findOneBy(['slug' => $slug]);" + NOT_FOUND, "PostRepository $posts, string $slug"),
    ("$p = $posts->findBy(['id' => $id]);" + NOT_FOUND, "PostRepository $posts, int $id"),
    ("$p = $posts->find($key);" + NOT_FOUND, "PostRepository $posts, string $key"),
    ("$p = $posts->find(1);" + NOT_FOUND, "PostRepository $posts"),
    (FIND + NOT_FOUND, "PostRepository $posts, #[MapQueryParameter] int $id"),
    (FIND + NOT_FOUND, "PostRepository $posts, #[MapRequestHeader] string $id"),
    (FIND + NOT_FOUND, "PostRepository $posts, AccountId $id"),
    (NO_POST, "#[CurrentUser] ?Post $post"),
    ("$p = $posts->findForViewer($id);" + NOT_FOUND, "PostRepository $posts, int $id"),
    (FIND + "\n $p = $this->mine($p);" + NOT_FOUND, "PostRepository $posts, int $id"),
    (FIND + "\n if (!$p || !$p->open) { throw $this->createNotFoundException(); }", "PostRepository $posts, int $id"),
    ("$p = $other->find($id);" + NOT_FOUND, "Other $other, int $id"),
    (FIND + "\n if ($p) { throw $this->createNotFoundException(); }", "PostRepository $posts, int $id"),
    (FIND + "\n if (!$p) {} else { throw $this->createNotFoundException(); }", "PostRepository $posts, int $id"),
    (FIND + "\n if (!$p) { throw new AccessDeniedHttpException(); }", "PostRepository $posts, int $id"),
    (FIND + "\n if (!$p) { throw new \\RuntimeException(); }", "PostRepository $posts, int $id"),
    (FIND + "\n if (!$p) { return $this->redirectToRoute('login'); }", "PostRepository $posts, int $id"),
    (FIND + "\n if (!$p) { return new Response('', 403); }", "PostRepository $posts, int $id"),
    (FIND + "\n if (!$p) { exit; }", "PostRepository $posts, int $id"),
    ("$p = $posts->find($id) ?? throw new \\RuntimeException();", "PostRepository $posts, int $id"),
    ("if (!$thing) { throw $this->createNotFoundException(); }", "?Thing $thing = null"),
    ("array_map(function ($post) { " + NO_POST + " }, []);", "?Post $post = null"),
])
def test_a_stop_that_may_ask_for_more_than_a_record(tmp_path, body, params):
    stopped(run(tmp_path, body, params, path=ONE), ONE)


@pytest.mark.parametrize("call,helper", [
    ("$this->load($posts, $id);", "private function load(PostRepository $posts, $id) { " + FIND + NOT_FOUND + " }"),
    ("$this->ensure($r->getSession()->get('a'));", "private function ensure(?Post $post) { " + NO_POST + " }"),
    ("$this->load($posts, 3);", "private function load(PostRepository $posts, int $id) { " + FIND + NOT_FOUND + " }"),
])
def test_a_helper_is_not_excused(tmp_path, call, helper):
    stopped(run(tmp_path, call, "PostRepository $posts, Request $r, int $id", more="\n    " + helper, path=ONE), ONE)


def test_a_repository_with_a_find_of_its_own(tmp_path):
    own = REPOSITORY.replace("{}", "{ public function find($id) { return $this->mine($id); } }")
    stopped(run(tmp_path, FIND + NOT_FOUND, "PostRepository $posts, int $id", path=ONE,
                files={"src/Repository/PostRepository.php": own}), ONE)


def test_a_not_found_exception_of_the_controllers_own(tmp_path):
    own = "\n    protected function createNotFoundException(): \\Throwable { return new \\RuntimeException(); }"
    stopped(run(tmp_path, FIND + NOT_FOUND, "PostRepository $posts, int $id", more=own, path=ONE), ONE)


# ---------------------------------------------------------------- C2: in what the handler or constructor calls

BASE = """<?php
namespace App\\Controller;
use Symfony\\Bundle\\FrameworkBundle\\Controller\\AbstractController;
abstract class Base extends AbstractController {
    protected function requireAdmin(): void { if (!$this->u) { throw new \\RuntimeException(); } }
}
"""


def test_a_stop_in_a_parent_controllers_helper(tmp_path):
    text = controller(action(body="$this->requireAdmin();")).replace("extends AbstractController", "extends Base")
    stopped(app(tmp_path, {PAGE: text, "src/Controller/Base.php": BASE}))


@pytest.mark.parametrize("body,params", [
    ("$g->check();", "Guard $g"),
    ("(new Guard())->check();", ""),
    ("Guard::check();", ""),
    ("$g->check();", "GuardInterface $g"),
    ("$this->get('guard')->check();", ""),
    ("$this->deny();", ""),
    ("if (!$this->ok) { return $this->away(); }", ""),
])
def test_a_stop_in_what_is_called(tmp_path, body, params):
    helpers = ("\n    private function deny() { $this->again(); }"
               "\n    private function again() { throw new \\RuntimeException(); }"
               "\n    private function away() { return $this->redirectToRoute('login'); }")
    files = {"src/Security/GuardInterface.php": "<?php\nnamespace App\\Security;\n"
                                                "interface GuardInterface { public function check(): void; }\n",
             "src/Security/Guard.php": GUARD.replace("class Guard {", "class Guard implements GuardInterface {")}
    stopped(run(tmp_path, body, params, more=helpers, files=files))


def test_no_stop_in_what_is_called(tmp_path):
    not_stopped(run(tmp_path, "$g->note();", "Guard $g"))


@pytest.mark.parametrize("ctor", [
    "if ($s->get('k') !== 's') { throw new \\RuntimeException(); }",
    "(new Guard())->check($s);",
])
def test_a_stop_in_the_constructor(tmp_path, ctor):
    stopped(run(tmp_path, more=f"\n    public function __construct($s) {{ {ctor} }}"))


def test_a_long_chain_of_calls_is_not_followed_to_no_stop(tmp_path):
    chain = "".join(f"\n    private function a{i}() {{ $this->a{i + 1}(); }}" for i in range(12))
    result = run(tmp_path, "$this->a0();", more=chain + "\n    private function a12() {}")
    assert state(result) == "unknown", why(result)


# ---------------------------------------------------------------- C3: in what a listener calls

def listener(body, head=""):
    return ("<?php\nnamespace App\\EventListener;\nuse Symfony\\Component\\HttpKernel\\Event\\RequestEvent;\n"
            f"use App\\Security\\Guard;\nclass L {{\n{head}    public function onKernelRequest(RequestEvent $e) "
            f"{{ {body} }}\n}}\n")


@pytest.mark.parametrize("body", [
    "Guard::check($e->getRequest());",
    "(new Guard)->check($e->getRequest());",
    "$g = new Guard(); $g->check();",
    "\\Acme\\Verify::request($e->getRequest());",
    "verify_it($e);",
])
def test_a_stop_in_what_a_listener_calls(tmp_path, body):
    result = run(tmp_path, files={"src/EventListener/L.php": listener(body)})
    assert state(result) == "unknown" and "listener" in why(result), why(result)


def test_a_listener_that_stops_nothing(tmp_path):
    body = "(new Guard)->note($e->getRequest()); $p = strtolower($e->getRequest()->getPathInfo());"
    not_stopped(run(tmp_path, files={"src/EventListener/L.php": listener(body)}))


def test_a_subscriber_that_names_the_event_class(tmp_path):
    text = ("<?php\nnamespace App\\EventListener;\nuse Symfony\\Component\\HttpKernel\\Event\\RequestEvent;\n"
            "class S {\n    public static function getSubscribedEvents() { return [RequestEvent::class => 'go']; }\n"
            "    public function go($e) { throw new \\RuntimeException(); }\n}\n")
    result = run(tmp_path, files={"src/EventListener/S.php": text})
    assert state(result) == "unknown", why(result)


# ---------------------------------------------------------------- D1: a firewall that does nothing

def walls(first, main="        main:\n            lazy: true\n"):
    return "security:\n    firewalls:\n" + first + main + "    access_control:\n        - { path: ^/, roles: ROLE_A }\n"


@pytest.mark.parametrize("security", [
    walls("        hooks: { pattern: ^/admin, security: false }\n"),
    walls("        hooks: { pattern: '^/admin/(x|y)$', security: false }\n"),
    walls("        hooks: { pattern: ^/admin, host: a.b, security: false }\n"),
    walls("        api: { pattern: ^/api }\n", ""),
    walls("        api: { pattern: ^/admin, methods: [GET] }\n", ""),
])
def test_a_rule_that_no_firewall_carries_out_is_not_low(tmp_path, security):
    result = page(tmp_path, PLAIN, security=security)
    unsure(result)
    assert "asks for ROLE_A" in why(result) and "firewall" in why(result), why(result)


def test_an_attribute_under_a_firewall_that_is_off_is_not_low(tmp_path):
    result = page(tmp_path, GRANTED, security="security:\n    firewalls:\n        main: { security: false }\n")
    unsure(result)


def test_a_rule_with_a_firewall_that_is_on_is_low(tmp_path):
    asked(page(tmp_path, PLAIN, security=walls("        hooks: { pattern: ^/hooks, security: false }\n")))


# ---------------------------------------------------------------- D2: an attribute that does nothing

def composer(**require):
    given = {"symfony/framework-bundle": "^6.4", "symfony/security-bundle": "^6.4"}
    given.update({k.replace("__", "/").replace("_", "-"): v for k, v in require.items()})
    return json.dumps({"require": {k: v for k, v in given.items() if v}})


def lock(**packages):
    listed = [{"name": "symfony/" + k.replace("_", "-"), "version": v} for k, v in packages.items()]
    return json.dumps({"packages": listed, "packages-dev": []})


@pytest.mark.parametrize("given,locked", [
    (composer(symfony__security_bundle="5.4.*"), None),
    (composer(symfony__security_bundle="^6.0"), None),
    (composer(symfony__security_bundle="*"), None),
    (composer(symfony__security_bundle=""), None),
    (composer(), lock(security_bundle="v6.1.3", security_http="v6.1.3")),
    (composer(), lock(security_bundle="v6.4.0", security_http="v5.4.1")),
])
def test_is_granted_without_a_symfony_that_has_it(tmp_path, given, locked):
    result = app(tmp_path, {PAGE: GRANTED, "composer.lock": locked}, composer=given)
    unsure(result)
    assert "IsGranted asks for ROLE_ADMIN" in why(result) and "6.2" in why(result), why(result)


@pytest.mark.parametrize("given,locked", [
    (composer(symfony__security_bundle="^6.2"), None),
    (composer(symfony__security_bundle="7.1.*"), None),
    (composer(symfony__security_bundle="^5.4"), lock(security_bundle="v6.4.2", security_http="v6.4.2")),
])
def test_is_granted_with_a_symfony_that_has_it(tmp_path, given, locked):
    asked(app(tmp_path, {PAGE: GRANTED, "composer.lock": locked}, composer=given))


SENSIO = GRANTED.replace("Symfony\\Component\\Security\\Http\\Attribute\\IsGranted",
                         "Sensio\\Bundle\\FrameworkExtraBundle\\Configuration\\IsGranted")


def test_sensios_is_granted_needs_its_bundle(tmp_path):
    result = page(tmp_path, SENSIO)
    unsure(result)
    assert "sensio/framework-extra-bundle" in why(result), why(result)
    asked(page(tmp_path / "with", SENSIO, composer=composer(sensio__framework_extra_bundle="^6.2")))


# ---------------------------------------------------------------- D3: a voter that calls what may deny

def voter(body, more=""):
    return ("<?php\nnamespace App\\Security;\nuse Symfony\\Component\\Security\\Core\\Authorization\\Voter\\Voter;\n"
            "class V extends Voter {\n    protected function supports($a, $s): bool { return true; }\n"
            f"    protected function voteOnAttribute($a, $s, $t): bool {{ {body} return true; }}\n{more}}}\n")


def granting(tmp_path, body, more=""):
    result = app(tmp_path, {"src/Security/V.php": voter(body, more), "src/Security/Guard.php": GUARD})
    return [f.confidence for f in result.findings if f.check_id == "PHP-AUTHZ-004"]


@pytest.mark.parametrize("body,more", [
    ("", ""),
    ("$x = strlen($s);", ""),
    ("$this->log($s);", "    private function log($s) { return strtolower($s); }\n"),
])
def test_a_voter_that_surely_grants_is_certain(tmp_path, body, more):
    assert granting(tmp_path, body, more) == [None]


@pytest.mark.parametrize("body,more", [
    ("$this->own($s);", "    private function own($s) { throw new \\RuntimeException(); }\n"),
    ("$this->own($s);", "    private function own($s) { $this->deeper(); }\n"
                        "    private function deeper() { exit; }\n"),
    ("(new \\App\\Security\\Guard)->check($t);", ""),
    ("$s->assertOwner($t);", ""),
    ("$this->checker->check($t);", ""),
    ("\\Acme\\Assert::owner($s);", ""),
    ("$x = new \\Acme\\Owner($s);", ""),
    ("assert($s === $t);", ""),
    ("array_map($s, []);", ""),
])
def test_a_voter_that_calls_what_may_deny_is_for_review(tmp_path, body, more):
    assert granting(tmp_path, body, more) == ["REVIEW"]


# ---------------------------------------------------------------- A1: route files outside config/

PURGE = "purge:\n    path: /purge\n    controller: App\\Legacy\\Old::purge\n    methods: POST\n"
XML = ('<routes xmlns="http://symfony.com/schema/routing">\n'
       '    <route id="p" path="/purge" controller="App\\Legacy\\Old::purge" methods="POST"/>\n</routes>\n')
PHP = ("<?php\nuse Symfony\\Component\\Routing\\Loader\\Configurator\\RoutingConfigurator;\n"
       "return function (RoutingConfigurator $r) {\n    $r->add('p', '/purge')->controller('App\\\\X::y');\n};\n")


def imports(resource, kind=None):
    return ROUTES + f"legacy:\n    resource: {resource}\n" + (f"    type: {kind}\n" if kind else "")


def unlisted(result):
    return [f.description for f in result.findings if f.check_id == "AUTH-001" and f.route is None]


@pytest.mark.parametrize("resource,kind,rel,text", [
    ("../routing/*.yaml", "glob", "routing/a.yaml", PURGE),
    ("../routing/*.yaml", None, "routing/a.yaml", PURGE),
    ("../app/routing/", "directory", "app/routing/a.yaml", PURGE),
    ("../routing/", "directory", "routing/a.xml", XML),
    ("../routing/", "directory", "routing/a.php", PHP),
    ("../routing/*", "glob", "routing/deep/a.yml", PURGE),
])
def test_route_files_outside_config_are_read(tmp_path, resource, kind, rel, text):
    result = app(tmp_path, {PAGE: PLAIN, rel: text}, routes=imports(resource, kind))
    assert "/purge" in [r.path for r in result.routes], result.notes


@pytest.mark.parametrize("resource,kind,files", [
    ("../routing/", "directory", {"routing/a.yaml": "purge: [\n"}),
    ("../routing/", "directory", {"routing/a.php": "<?php\nfunction helper() {}\n"}),
    ("../routing/*.yaml", "glob", {}),
    ("../../shared/*.yaml", "glob", {}),
    ("../routing/", "directory", {}),
])
def test_what_cannot_be_read_there_is_a_place_in_the_incomplete_list(tmp_path, resource, kind, files):
    result = app(tmp_path, {PAGE: PLAIN, **files}, routes=imports(resource, kind))
    assert unlisted(result), result.notes


def test_a_glob_below_config_with_no_match_is_no_gap(tmp_path):
    result = page(tmp_path, PLAIN, routes=imports("routes/nothing/*.yaml", "glob"))
    assert not unlisted(result), unlisted(result)


# ---------------------------------------------------------------- F: two rules that had no test

def test_is_granted_on_a_parent_class_is_only_a_doubt(tmp_path):
    base = ("<?php\nnamespace App\\Controller;\nuse Symfony\\Bundle\\FrameworkBundle\\Controller\\AbstractController;\n"
            "use Symfony\\Component\\Security\\Http\\Attribute\\IsGranted;\n#[IsGranted('ROLE_ADMIN')]\n"
            "abstract class Base extends AbstractController {}\n")
    text = PLAIN.replace("extends AbstractController", "extends Base")
    result = app(tmp_path, {PAGE: text, "src/Controller/Base.php": base})
    unsure(result)
    assert "IsGranted on a parent class" in why(result), why(result)


def test_a_security_configuration_that_is_not_found(tmp_path):
    result = app(tmp_path, {PAGE: PLAIN, "config/packages/security.yaml": None})
    assert state(result) == "unknown" and "security configuration was not found" in why(result), why(result)


def test_a_route_to_a_method_with_no_body_is_not_unprotected(tmp_path):
    base = "<?php\nnamespace App;\nabstract class Pages { abstract public function run(); }\n"
    routes = "a:\n    path: /admin/x\n    controller: App\\Pages::run\n    methods: POST\n"
    result = app(tmp_path, {"src/Pages.php": base}, routes=routes)
    assert state(result) == "unknown" and "not all that runs was read" in why(result), why(result)


def test_a_route_to_symfonys_own_controller_keeps_its_finding_when_unknown(tmp_path):
    routes = ("a:\n    path: /admin/x\n    methods: POST\n"
              "    controller: Symfony\\Bundle\\FrameworkBundle\\Controller\\TemplateController\n")
    result = app(tmp_path, routes=routes, security=secured(ADMIN))
    assert state(result) == "unknown" and [f.severity for f in auth(result)] == ["low"], why(result)


def test_two_routes_that_differ_only_in_their_condition_stay_two(tmp_path):
    entry = "    path: /admin/x\n    methods: POST\n    controller: App\\Controller\\Pages::run\n"
    pages = controller("    public function run() {}", name="Pages")
    result = app(tmp_path, {"src/Controller/Pages.php": pages},
                 routes=f"a:\n{entry}    condition: \"request.headers.get('k') == 's'\"\nb:\n{entry}")
    assert sorted(r.meta["auth"]["state"] for r in result.routes) == ["unknown", "unprotected"], result.notes


def test_a_firewall_that_production_adds_to_keeps_what_it_had(tmp_path):
    base = walls("", "        main: { security: false }\n")
    prod = "security:\n    firewalls:\n        main: { pattern: ^/ }\n"
    result = page(tmp_path, PLAIN, security=base)
    unsure(result)
    result = app(tmp_path / "p", {PAGE: PLAIN, "config/packages/prod/security.yaml": prod}, security=base)
    unsure(result)
    assert "`security: false`" in why(result), why(result)


# ---------------------------------------------------------------- what keeps a route, or a gap, in the lists

def test_more_routes_than_are_listed_is_a_gap(tmp_path, monkeypatch):
    monkeypatch.setattr(symfony_routes, "_ROUTES", 1)
    result = page(tmp_path, PLAIN, routes=ROUTES + "b:\n    path: /b\n    controller: App\\X::y\n")
    assert any("too many routes" in text for text in unlisted(result)), unlisted(result)


@pytest.mark.parametrize("rel,text,resource", [
    ("config/more.xml", '<routes xmlns="http://symfony.com/schema/routing"><new-kind/></routes>\n', "more.xml"),
    ("config/more.yaml", "x:\n    controller: App\\X::y\n", "more.yaml"),
])
def test_an_entry_of_a_route_file_that_is_not_understood_is_a_gap(tmp_path, rel, text, resource):
    result = app(tmp_path, {PAGE: PLAIN, rel: text}, routes=imports(resource))
    assert unlisted(result), result.notes


def php_routes(condition):
    return ("<?php\nuse Symfony\\Component\\Routing\\Loader\\Configurator\\RoutingConfigurator;\n"
            "return function (RoutingConfigurator $r) {\n"
            f"    if ({condition}) {{ $r->add('p', '/purge')->controller('App\\\\X::y'); }}\n}};\n")


def test_a_route_of_production_under_an_environment_test_is_listed(tmp_path):
    result = app(tmp_path, {PAGE: PLAIN, "config/more.php": php_routes("'prod' === $r->env()")},
                 routes=imports("more.php"))
    assert "/purge" in [r.path for r in result.routes], result.notes


def test_a_condition_that_is_not_read_is_said(tmp_path):
    result = app(tmp_path, {PAGE: PLAIN, "config/more.php": php_routes("enabled()")}, routes=imports("more.php"))
    assert any("under a condition that was not read" in note for note in result.notes), result.notes


def test_a_login_looked_at_in_another_method_of_the_controller(tmp_path):
    result = run(tmp_path, "$this->who();", more="\n    private function who() { return $this->getUser(); }")
    assert state(result) == "unknown" and "check the login itself" in why(result), why(result)


def test_a_listener_that_calls_a_service_it_holds(tmp_path):
    text = listener("$this->guard->check();", head="    private \\Acme\\Guard $guard;\n")
    result = run(tmp_path, files={"src/EventListener/L.php": text})
    assert state(result) == "unknown" and "listener" in why(result), why(result)


# ---------------------------------------------------------------- B1: a call whose target is not known

DENY = "if ($r !== 's') { throw new \\RuntimeException(); }"


def gate(body=DENY, head="class Gate"):
    return f"<?php\nnamespace App\\Security;\n{head} {{ public function __invoke($r = null) {{ {body} }} }}\n"


@pytest.mark.parametrize("body,params,more", [
    ("$g(1);", "$g", ""),
    ("$g(1);", "GuardInterface $g", ""),
    ("($this->g)(1);", "", ""),
    ("($this->guards['a'])(1);", "", ""),
    ("$f = $this->get('gate'); $f(1);", "", ""),
    ("call_user_func($this->g, 1);", "", ""),
    ("array_map([$this->g, 'check'], [1]);", "", ""),
    ("call_user_func($g);", "$g", ""),
    ("$this->{$m}();", "$m", ""),
    ("new $c();", "$c", ""),
    ("$this->go(null);", "", "\n    private function go($g) { $g(); }"),
])
def test_a_call_of_something_not_known_may_stop(tmp_path, body, params, more):
    stopped(run(tmp_path, body, params, more=more))


@pytest.mark.parametrize("body,params", [
    ("$g(1);", "Guard $g"),
    ("call_user_func($g, 1);", "Guard $g"),
    ("array_map([$this, 'deny'], [1]);", ""),
])
def test_an_invokable_of_the_project_is_followed(tmp_path, body, params):
    files = {"src/Security/Guard.php": gate(head="class Guard")}
    deny = "\n    public function deny($r) { throw new \\RuntimeException(); }"
    stopped(run(tmp_path, body, params, files=files, more=deny))


@pytest.mark.parametrize("body,params", [
    ("$g(1);", "Guard $g"),
    ("$f = fn($x) => $x; $f(1);", ""),
    ("array_map(fn($x) => $x, [1]);", ""),
    ("array_map('trim', ['a']); array_filter([1]);", ""),
    ("array_map([$this, 'keep'], [1]);", ""),
])
def test_a_call_that_is_surely_followed_is_no_stop(tmp_path, body, params):
    files = {"src/Security/Guard.php": gate("$x = 1;", head="class Guard")}
    keep = "\n    public function keep($x) { return $x; }"
    not_stopped(run(tmp_path, body, params, files=files, more=keep))


def test_more_methods_of_a_name_than_are_followed(tmp_path):
    many = "<?php\nnamespace App\\Many;\n" + "".join(f"class C{i} {{ public function go() {{}} }}\n" for i in range(51))
    result = run(tmp_path, "$x->go();", "$x", files={"src/Many/All.php": many})
    assert state(result) == "unknown" and "not followed to the end" in why(result), why(result)


# ---------------------------------------------------------------- B3: Sensio's annotations switched off

def sensio(root, config=None, rel="config/packages/sensio.yaml", **kw):
    given = composer(sensio__framework_extra_bundle="^6.2")
    return app(root, {PAGE: SENSIO, rel: config}, composer=given, **kw)


@pytest.mark.parametrize("rel,config", [
    ("config/packages/sensio.yaml", "sensio_framework_extra:\n    security: { annotations: false }\n"),
    ("config/packages/sensio.yaml", "sensio_framework_extra:\n    security:\n        annotations: '%env(X)%'\n"),
    ("config/packages/prod/s.yaml", "sensio_framework_extra: { security: { annotations: false } }\n"),
    ("config/packages/s.yaml", "when@prod:\n    sensio_framework_extra: { security: { annotations: false } }\n"),
    ("config/packages/sensio.yaml", "sensio_framework_extra: [\n"),
    ("config/packages/sensio.yaml", "sensio_framework_extra:\n\tsecurity: 1\n"),
    ("config/packages/sensio.yaml", "a: 'sensio_framework_extra\n"),
    ("config/packages/sensio.php", "<?php\nreturn function ($c) { $c->extension('sensio_framework_extra', []); };\n"),
])
def test_sensios_annotations_that_may_be_off_are_not_low(tmp_path, rel, config):
    result = sensio(tmp_path, config, rel)
    unsure(result)
    assert "annotations" in why(result), why(result)


@pytest.mark.parametrize("rel,config", [
    ("config/packages/sensio.yaml", "sensio_framework_extra:\n    router: { annotations: false }\n"),
    ("config/packages/sensio.yaml", "sensio_framework_extra:\n    security: { annotations: true }\n"),
    ("config/packages/dev/s.yaml", "sensio_framework_extra: { security: { annotations: false } }\n"),
])
def test_sensios_annotations_that_are_on_are_low(tmp_path, rel, config):
    asked(sensio(tmp_path, config, rel))


# ---------------------------------------------------------------- B4: what a voter for review says

def test_a_voter_for_review_does_not_say_that_every_way_grants(tmp_path):
    sure = app(tmp_path / "a", {"src/Security/V.php": voter("")})
    unread = app(tmp_path / "b", {"src/Security/V.php": voter("$s->assertOwner($t);")})
    texts = [[f.description for f in r.findings if f.check_id == "PHP-AUTHZ-004"][0] for r in (sure, unread)]
    assert "Every way" in texts[0]
    assert "Every way" not in texts[1] and "lets everyone" not in texts[1] and "not all read" in texts[1], texts[1]


@pytest.mark.parametrize("body", ["array_map(...$this->args);", "array_map(callback: 'trim', array: []);",
                                  "array_map('trigger_error', ['a']);", "array_map([$other, 'keep'], []);",
                                  "array_map('assert', ['a']);"])
def test_a_builtin_given_what_is_not_read_may_stop(tmp_path, body):
    keep = "\n    public function keep($x) { return $x; }"
    stopped(run(tmp_path, body, "Other $other", more=keep))


def test_more_classes_of_a_type_than_are_followed(tmp_path):
    many = "<?php\nnamespace App\\Many;\ninterface I { public function go(); }\n" \
        + "".join(f"class C{i} implements I {{ public function go() {{}} }}\n" for i in range(51))
    result = run(tmp_path, "$x->go();", "\\App\\Many\\I $x", files={"src/Many/All.php": many})
    assert state(result) == "unknown" and "not followed to the end" in why(result), why(result)


def test_sensios_annotations_switched_off_in_the_kernel(tmp_path):
    kernel = ("<?php\nnamespace App;\nuse Symfony\\Bundle\\FrameworkBundle\\Kernel\\MicroKernelTrait;\n"
              "use Symfony\\Component\\HttpKernel\\Kernel as Base;\nclass Kernel extends Base { use MicroKernelTrait;\n"
              "    protected function configureContainer($c) { $c->extension('sensio_framework_extra', []); } }\n")
    result = sensio(tmp_path, kernel, "src/Kernel.php")
    assert state(result) == "unknown" and "annotations" in why(result), why(result)
