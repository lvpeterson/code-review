"""The older AUTH-003 and AUTH-004 are REVIEW, never dropped, where the engine read the same chain or
setting and sees no problem."""
import pytest

from checks.javaengine import project
from javaengine_util import write_tree
from languages.java.spring_combined import SpringCombinedAnalyzer

_POM = ("<project><dependencies>"
        "<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>"
        "<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency>"
        "<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-actuator</artifactId></dependency>"
        "</dependencies></project>")
_APP = ("package com.example;\nimport org.springframework.boot.autoconfigure.SpringBootApplication;\n"
        "@SpringBootApplication\npublic class App { public static void main(String[] a) { "
        "org.springframework.boot.SpringApplication.run(App.class, a); } }\n")


def _chain(body, annotation=""):
    return ("package com.example;\nimport org.springframework.context.annotation.*;\n"
            "import org.springframework.security.config.annotation.web.builders.HttpSecurity;\n"
            "import org.springframework.security.config.http.SessionCreationPolicy;\n"
            "import org.springframework.security.web.SecurityFilterChain;\n"
            f"@Configuration\n{annotation}public class Sec {{\n"
            f"  @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {{\n    {body}\n"
            "    return http.build();\n  }\n}\n")


def _scan(root, files):
    write_tree(root, {"pom.xml": _POM, "src/main/java/com/example/App.java": _APP, **files})
    project.clear_cache()
    return SpringCombinedAnalyzer(root).analyze()


def _older(result, check_id):
    (found,) = [f for f in result.findings if f.check_id == check_id]
    return found


_STATELESS = "http.csrf().disable();\n    http.sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS));"
_BEARER = "\n    http.oauth2ResourceServer(o -> o.jwt(j -> {}));"
_ALL_LOGIN = "\n    http.authorizeHttpRequests(a -> a.anyRequest().authenticated());\n    http.httpBasic(b -> {});"


def test_csrf_not_used_in_production_is_review(tmp_path):
    chain = _chain("http.csrf().disable();\n    http.formLogin(f -> {});", '@Profile("dev")\n')
    result = _scan(tmp_path, {"src/main/java/com/example/Sec.java": chain})
    assert not [f for f in result.findings if f.check_id == "JAVA-CSRF-001"]
    old = _older(result, "AUTH-003")
    assert old.confidence == "REVIEW" and "not used in production" in old.description


@pytest.mark.parametrize("body", [_STATELESS, _STATELESS + _BEARER])
def test_csrf_off_on_a_stateless_chain_stays_certain(tmp_path, body):
    result = _scan(tmp_path, {"src/main/java/com/example/Sec.java": _chain(body)})
    old = _older(result, "AUTH-003")
    assert old.confidence is None and "no login a browser sends by itself" not in old.description


def _java(name, text):
    return {f"src/main/java/com/example/{name}.java":
            "package com.example;\nimport jakarta.servlet.http.*;\nimport org.springframework.web.util.WebUtils;\n"
            "import org.springframework.web.filter.OncePerRequestFilter;\n" + text + "\n"}


_FILTER_BODY = ("protected void doFilterInternal(HttpServletRequest q, HttpServletResponse r, "
                "jakarta.servlet.FilterChain c) throws java.io.IOException, jakarta.servlet.ServletException "
                "{ %s c.doFilter(q, r); }")
_COOKIE = 'WebUtils.getCookie(q, "token");'
_ADD = "\n    http.addFilterBefore(new TokenFilter(), Object.class);"


@pytest.mark.parametrize("body, classes", [
    (_STATELESS + _ADD, [
        ("Tokens", "public class Tokens { static Object read(HttpServletRequest q) { return " + _COOKIE[:-1] + "; } }"),
        ("TokenFilter", "public class TokenFilter extends OncePerRequestFilter { "
         + _FILTER_BODY % "Tokens.read(q);" + " }")]),
    (_STATELESS + _ADD, [
        ("BaseFilter", "public abstract class BaseFilter extends OncePerRequestFilter { "
         "Object token(HttpServletRequest q) { return " + _COOKIE[:-1] + "; } }"),
        ("TokenFilter", "public class TokenFilter extends BaseFilter { " + _FILTER_BODY % "token(q);" + " }")]),
    (_STATELESS + _BEARER, [
        ("Resolver", "@org.springframework.context.annotation.Configuration public class Resolver { "
         "@org.springframework.context.annotation.Bean "
         "org.springframework.security.oauth2.server.resource.web.BearerTokenResolver resolver() { "
         'return q -> WebUtils.getCookie(q, "token").getValue(); } }')]),
], ids=["helper", "superclass", "resolver bean"])
def test_csrf_with_a_token_read_from_a_cookie_stays_certain(tmp_path, body, classes):
    files = {"src/main/java/com/example/Sec.java": _chain(body)}
    for name, text in classes:
        files.update(_java(name, text))
    old = _older(_scan(tmp_path, files), "AUTH-003")
    assert old.confidence is None and "no login a browser sends by itself" not in old.description


@pytest.mark.parametrize("body", [
    "http.csrf().disable();\n    Helper.configure(http);\n    "
    "http.sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS));",
    _STATELESS + "\n    http.addFilterBefore(new org.thirdparty.TokenFilter(), Object.class);",
])
def test_csrf_in_a_chain_not_read_in_full_stays_certain(tmp_path, body):
    result = _scan(tmp_path, {"src/main/java/com/example/Sec.java": _chain(body)})
    assert _older(result, "AUTH-003").confidence is None


@pytest.mark.parametrize("config, body, words", [
    ("management.endpoints.web.exposure.include=env,beans\n", _ALL_LOGIN, "requires a login"),
    ("management.endpoints.web.exposure.include=env\nmanagement.endpoint.env.enabled=false\n", "",
     "switched off"),
])
def test_actuator_the_engine_read_and_accepts_is_review(tmp_path, config, body, words):
    result = _scan(tmp_path, {"src/main/java/com/example/Sec.java": _chain(body or _ALL_LOGIN),
                              "src/main/resources/application.properties": config})
    assert not [f for f in result.findings if f.check_id == "JAVA-CFG-003"]
    old = _older(result, "AUTH-004")
    assert old.confidence == "REVIEW" and words in old.description


@pytest.mark.parametrize("config", [
    "management.endpoints.web.exposure.include=env\nmanagement.endpoint.env.enabled=${ENV_ON:false}\n",
    "management.endpoints.web.exposure.include=env\nmanagement.server.port=${MPORT:-1}\n",
    "management.endpoints.web.exposure.include=env\nmanagement.endpoints.web.path-mapping.env=public/env\n",
    "management.endpoints.web.exposure.include=env\nmanagement.endpoints.web.pathMapping.env=public/env\n",
], ids=["endpoint placeholder", "port placeholder", "path mapping", "path mapping camel"])
def test_actuator_not_settled_by_the_settings_is_not_downgraded(tmp_path, config):
    result = _scan(tmp_path, {"src/main/java/com/example/Sec.java": _chain(_ALL_LOGIN),
                              "src/main/resources/application.properties": config})
    assert _older(result, "AUTH-004").confidence is None


def test_actuator_in_nested_yaml_behind_a_login_is_review(tmp_path):
    yml = "management:\n  endpoints:\n    web:\n      exposure:\n        include: env\n"
    result = _scan(tmp_path, {"src/main/java/com/example/Sec.java": _chain(_ALL_LOGIN),
                              "src/main/resources/application.yml": yml})
    assert _older(result, "AUTH-004").confidence == "REVIEW"


def test_actuator_with_an_unread_chain_is_not_downgraded(tmp_path):
    chain = _chain("http.authorizeHttpRequests(a -> a.requestMatchers(Paths.ALL).authenticated());")
    result = _scan(tmp_path, {"src/main/java/com/example/Sec.java": chain,
                              "src/main/resources/application.properties":
                                  "management.endpoints.web.exposure.include=env\n"})
    covered = [f for f in result.findings if f.check_id == "JAVA-CFG-003"]
    assert covered or _older(result, "AUTH-004").confidence is None


def test_actuator_on_its_own_port_is_not_downgraded(tmp_path):
    config = "management.endpoints.web.exposure.include=env\nmanagement.server.port=9001\n"
    result = _scan(tmp_path, {"src/main/java/com/example/Sec.java": _chain(_ALL_LOGIN),
                              "src/main/resources/application.properties": config})
    covered = [f for f in result.findings if f.check_id == "JAVA-CFG-003"]
    assert covered or _older(result, "AUTH-004").confidence is None
