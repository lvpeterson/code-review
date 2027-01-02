"""The older AUTH-003 and AUTH-004 stay certain: that the newer checks report nothing there proves no safety."""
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


def test_csrf_off_under_a_development_profile_stays_certain(tmp_path):
    body = "http.csrf().disable();\n    http.formLogin(f -> {});"
    result = _scan(tmp_path, {"src/main/java/com/example/Sec.java": _chain(body, '@Profile("dev")\n')})
    assert _older(result, "AUTH-003").confidence is None


_ENV = "management.endpoints.web.exposure.include=env\n"
_SHUTDOWN = "management.endpoints.web.exposure.include=shutdown\n"
_OPEN = "http.authorizeHttpRequests(a -> a.anyRequest().permitAll());"
_EXACT = ('http.authorizeHttpRequests(a -> a.requestMatchers("/actuator/env").hasRole("ADMIN")'
          ".anyRequest().permitAll());")


@pytest.mark.parametrize("config, body", [
    (_ENV, _ALL_LOGIN), (_ENV, _EXACT),
    (_ENV + "management.endpoint.env.enabled=false\n", _ALL_LOGIN),
    (_ENV + "management.endpoint.env.enabled=${ENV_ON:false}\n", _ALL_LOGIN),
    (_ENV + "management.server.port=${MPORT:-1}\n", _ALL_LOGIN),
    (_ENV + "management.endpoints.web.path-mapping.env=public/env\n", _ALL_LOGIN),
    (_SHUTDOWN + "management.endpoints.enabled-by-default=true\n", _OPEN),
    (_SHUTDOWN + "management.endpoints.access.default=unrestricted\n", _OPEN),
], ids=["login", "only the exact path", "switched off", "placeholder", "port placeholder", "path mapping",
        "shutdown by default", "shutdown by access"])
def test_actuator_exposure_stays_certain(tmp_path, config, body):
    result = _scan(tmp_path, {"src/main/java/com/example/Sec.java": _chain(body),
                              "src/main/resources/application.properties": config})
    assert _older(result, "AUTH-004").confidence is None
