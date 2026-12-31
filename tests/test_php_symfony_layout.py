"""Symfony's older layout, where the kernel says what is loaded, and how a rule's pattern is matched. Every case that
makes a route quieter has a dangerous twin beside it."""
import time

import pytest

from checks.php import symfony
from checks.php.symfony_regex import ANY, DIGITS, NO_SLASH, may_match
from tests.test_php_symfony import (ADMIN, PLAIN, action, app, asked, controller, page, secured, state, unsure, why)

COMPOSER = '{"require": {"symfony/framework-bundle": "^5.4", "symfony/security-bundle": "^5.4"}}'
KERNEL = """<?php
use Symfony\\Component\\Config\\Loader\\LoaderInterface;
use Symfony\\Component\\DependencyInjection\\ContainerBuilder;
use Symfony\\Component\\HttpKernel\\Kernel;

class AppKernel extends Kernel
{
    public function registerContainerConfiguration(LoaderInterface $loader): void
    {
        $loader->load(function (ContainerBuilder $container): void {
            $container->addObjectResource($this);
        });
        if ($this->isDebug()) {
            error_log('debug');
        }
        $loader->load($this->getProjectDir() . '/app/config/config_' . $this->getEnvironment() . '.yml');
        if ('dev' === $this->getEnvironment()) {
            $loader->load($this->getProjectDir() . '/app/config/services_dev.yml');
        }
    }
}
"""
CONFIG = """imports:
    - { resource: security.yml }
    - { resource: parameters.yml }
framework:
    router:
        resource: "%kernel.project_dir%/app/config/routing.yml"
"""
ROUTING = "app:\n    resource: ../../src/Controller/\n    type: annotation\n"
ROLE_ALL = "{ path: ^/, roles: ROLE_USER }"
PUBLIC_ALL = "{ path: ^/, roles: PUBLIC_ACCESS }"


def old(root, controller_text=PLAIN, rules=ROLE_ALL, files=None):
    given = {"app/AppKernel.php": KERNEL, "app/config/config_prod.yml": "imports:\n    - { resource: config.yml }\n",
             "app/config/config.yml": CONFIG, "app/config/routing.yml": ROUTING,
             "app/config/parameters.yml.dist": "parameters:\n    a: 1\n",
             "app/config/security.yml": secured(rules), "src/Controller/PageController.php": controller_text,
             **(files or {})}
    return app(root, {"config/packages/security.yaml": None, **given}, routes=None, composer=COMPOSER)


def test_the_older_layout_is_read(tmp_path):
    result = old(tmp_path)
    assert "asks for ROLE_USER (app/config/security.yml:" in asked(result)


def test_the_older_layout_with_an_open_path(tmp_path):
    result = old(tmp_path, rules="{ path: ^/admin, roles: PUBLIC_ACCESS }\n" + ROLE_ALL)
    assert state(result) == "unprotected", why(result)


def test_config_that_only_dev_loads_is_not_read(tmp_path):
    result = old(tmp_path, rules="", files={"app/config/services_dev.yml": secured(ROLE_ALL),
                                            "app/config/config_dev.yml": secured(ROLE_ALL)})
    assert state(result) == "unprotected", why(result)


def test_a_usual_looking_file_that_nothing_loads_does_not_count(tmp_path):
    config = CONFIG.replace("    - { resource: security.yml }\n", "")
    result = old(tmp_path, files={"app/config/config.yml": config,
                                  "config/packages/security.yaml": secured(ROLE_ALL)})
    assert state(result) == "unknown", why(result)
    assert "asks for" not in why(result)


@pytest.mark.parametrize("line", [
    "    - { resource: more.yml }\n", "    - { resource: '@OtherBundle/x.yml' }\n", "    - { resource: more.php }\n",
    "    - { resource: '%x%/more.yml' }\n",
])
def test_something_loaded_that_is_not_read(tmp_path, line):
    result = old(tmp_path, rules="", files={"app/config/config.yml": CONFIG.replace("framework:", line + "framework:")})
    assert state(result) == "unknown", why(result)
    assert any("not" in n and "read" in n for n in result.notes)


def test_parameters_that_are_not_committed_need_a_dist_of_parameters_only(tmp_path):
    result = old(tmp_path, rules="", files={"app/config/parameters.yml.dist": "security:\n    firewalls: {}\n"})
    assert state(result) == "unknown", why(result)


@pytest.mark.parametrize("statement", [
    "$loader->load($this->more());", "$this->addMore($loader);",
    "$loader->load(function ($c) { $c->loadFromExtension('security', []); });",
    "foreach (glob('x') as $f) { $loader->load($f); }",
])
def test_loading_in_the_kernel_that_is_not_read(tmp_path, statement):
    kernel = KERNEL.replace("        if ($this->isDebug())", f"        {statement}\n        if ($this->isDebug())")
    result = old(tmp_path, rules="", files={"app/AppKernel.php": kernel})
    assert state(result) == "unknown", why(result)


@pytest.mark.parametrize("condition,found", [
    ("'prod' === $this->getEnvironment()", "asked"), ("'dev' !== $this->environment", "asked"),
    ("in_array($this->getEnvironment(), ['prod'], true)", "asked"),
    ("'test' === $this->getEnvironment()", "open"), ("$this->isDebug()", "unsure"),
])
def test_a_condition_on_the_environment(tmp_path, condition, found):
    kernel = KERNEL.replace("        if ($this->isDebug())", f"        if ({condition}) {{\n"
                            "            $loader->load(__DIR__ . '/config/security.yml');\n        }\n"
                            "        if ($this->isDebug())")
    config = CONFIG.replace("    - { resource: security.yml }\n", "")
    result = old(tmp_path, files={"app/AppKernel.php": kernel, "app/config/config.yml": config})
    if found == "asked":
        asked(result)
    elif found == "unsure":
        assert state(result) == "unknown" and "condition" in why(result), why(result)
    else:       # not loaded in production: no rule, and a file that nothing loads is a doubt
        assert state(result) == "unknown" and "asks for" not in why(result), why(result)


def test_without_a_router_resource_the_routes_are_not_sure(tmp_path):
    result = old(tmp_path, files={"app/config/config.yml": CONFIG.split("framework:")[0]})
    assert any("framework.router" in n for n in result.notes)
    assert state(result) == "unknown", why(result)


@pytest.mark.parametrize("router,what", [
    ("    router:\n        resource: '%routes%'\n", "the routing resource of framework.router was not read"),
    ("    router: *gone\n", "the router setting was not read")])
def test_a_router_setting_that_is_not_read_leaves_the_list_incomplete(tmp_path, router, what):
    config = CONFIG.split("    router:")[0] + router
    result = old(tmp_path, files={"app/config/config.yml": config})
    assert any(f.route is None and what in f.description for f in result.findings), result.notes


# ---------------------------------------------------------------- regular expressions in access_control and firewalls

@pytest.mark.parametrize("path", [
    "/(feed|digest|full).rss$", "^/pub/(a|b)", "/labels/(.*).rss$", "^/a[0-9]", "^/adm[^i]n",
    "^/admin/x\\.json",
])
def test_an_earlier_rule_that_surely_cannot_match(tmp_path, path):
    asked(page(tmp_path, PLAIN, security=secured(f"{{ path: '{path}', roles: PUBLIC_ACCESS }}\n" + ADMIN)))


@pytest.mark.parametrize("path", ["/x$", "^/(ops|admin)/", "n/x", "^/adm[a-z]n", "^/admin/.$"])
def test_an_earlier_rule_that_matches(tmp_path, path):
    result = page(tmp_path, PLAIN, security=secured(f"{{ path: '{path}', roles: PUBLIC_ACCESS }}\n" + ADMIN))
    assert state(result) == "unprotected", why(result)


@pytest.mark.parametrize("path", ["^/adm(in)+", "^/(?!x)", "^/\\w+", "^/a{2}", "%prefix%/x"])
def test_an_earlier_rule_outside_the_subset(tmp_path, path):
    result = page(tmp_path, PLAIN, security=secured(f"{{ path: '{path}', roles: PUBLIC_ACCESS }}\n" + ADMIN))
    unsure(result)


@pytest.mark.parametrize("route,requirement,found", [
    ("/show/{id}", "", "unsure"),                              # id="full.rss"
    ("/show/{id}", "requirements: ['id' => '\\d+'], ", "asked"),
    ("/show/{id}", "requirements: ['id' => 'a|b'], ", "asked"),
    ("/show/{id}", "requirements: ['id' => 'a|full.rss'], ", "unsure"),
    ("/show/{id}/edit", "", "asked"),
    ("/y.{_format}", "requirements: ['_format' => 'rss|json'], ", "asked"),
    ("/full.{_format}", "requirements: ['_format' => 'rss|json'], ", "unsure"),
])
def test_an_earlier_rule_and_a_path_with_placeholders(tmp_path, route, requirement, found):
    rules = "{ path: '/(feed|full).rss$', roles: PUBLIC_ACCESS }\n{ roles: ROLE_USER }"
    text = controller(action(f"#[Route('{route}', {requirement}methods: ['POST'])]"))
    {"asked": asked, "unsure": unsure}[found](page(tmp_path, text, security=secured(rules)), route)


@pytest.mark.parametrize("rule,found", [
    ("{ path: ^/admin, role: IS_AUTHENTICATED_ANONYMOUSLY }", "unprotected"),
    ("{ path: ^/admin, role: 'ROLE_A, PUBLIC_ACCESS' }", "unsure"),     # one role of that whole name
    ("{ path: ^/admin, role: ROLE_A, roles: PUBLIC_ACCESS }", "unsure"),
    ("{ path: ^/admin, role: PUBLIC_ACCESS, roles: ROLE_A }", "unsure"),
    ("{ path: ^/admin, roles: IS_AUTHENTICATED_2FA_IN_PROGRESS }", "unsure"),
    ("{ path: ^/admin, roles: 'ROLE_A, ROLE_B' }", "asked"),
])
def test_role_and_roles(tmp_path, rule, found):
    result = page(tmp_path, PLAIN, security=secured(rule))
    if found == "unprotected":
        assert state(result) == found, why(result)
    else:
        {"asked": asked, "unsure": unsure}[found](result)


@pytest.mark.parametrize("pieces,pattern,found", [
    (("/a/b",), "^/a/b$", True), (("/a/b",), "b", True), (("/a/b",), "^b", False), (("/a/b",), "a$", False),
    (("/a/", (NO_SLASH, False)), "^/a/.*/x", False), (("/a/", (ANY, False)), "^/a/.*/x", True),
    (("/a/", (DIGITS, False)), "^/a/[a-z]", False), (("/a/", (NO_SLASH, True)), "^/a$", True),
    (("/a/", (NO_SLASH, False)), "^/a$", False), (((NO_SLASH, False),), "x", True), (("/a",), "(", None),
])
def test_the_matcher(pieces, pattern, found):
    assert may_match(pattern, pieces) is found


def test_the_matcher_is_fast():
    start = time.monotonic()
    for i in range(40):
        may_match("(a|.*)" * 30 + str(i), ("/" + "a" * 290, (ANY, False), "b"))
        may_match(".*" * 90 + str(i), ("/" + "a" * 290,))
    assert time.monotonic() - start < 30


# ---------------------------------------------------------------- the list of routes

def incomplete(result):
    return [f for f in result.findings if f.check_id == "AUTH-001" and f.route is None]


def test_routes_that_cannot_be_listed_are_one_finding(tmp_path):
    routes = "".join(f"r{i}:\n    resource: '@Some{i}Bundle/routes.xml'\n" for i in range(23))
    result = page(tmp_path, PLAIN, routes=routes)
    found = incomplete(result)
    assert len(found) == 1 and found[0].confidence == "REVIEW" and found[0].file == "config/routes.yaml"
    assert "@Some19Bundle" in found[0].description and "@Some20Bundle" not in found[0].description
    assert "and 3 more" in found[0].description


def test_a_complete_list_has_no_such_finding(tmp_path):
    assert not incomplete(page(tmp_path, PLAIN))
