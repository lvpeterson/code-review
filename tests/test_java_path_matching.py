"""Trailing-slash matching turned back on, and suffix pattern matching, under exact URL rules."""
import pytest

from tests.test_java_plan2_final import BOOT_GROUP, J, MAIN, _parent, pom, routes, scan

SLASH = "Spring MVC 5 also serves"
SUFFIX = "suffix pattern matching also serves"


def rules(rule):
    return rule + '.anyRequest().permitAll()'


def both(matcher="antMatchers"):
    # covers the trailing slash, so only the suffix can lower the verdict
    return rules(f'authorizeRequests().{matcher}("/admin", "/admin/").hasRole("ADMIN")')


def run(tmp_path, rule, *, boot=None, spring=None, path="/admin", extra=None, ignoring="", top=""):
    sec = ("package com.example;\nimport org.springframework.context.annotation.*;\n"
           "import org.springframework.security.config.annotation.web.builders.*;\n"
           "import org.springframework.security.config.annotation.web.configuration.*;\n"
           "import org.springframework.security.web.SecurityFilterChain;\n"
           "import org.springframework.security.web.util.matcher.AntPathRequestMatcher;\n"
           f"@Configuration @EnableWebSecurity {top}\npublic class Sec {{\n{ignoring}"
           "  @Bean SecurityFilterChain c(HttpSecurity http) throws Exception {\n"
           f"    http.{rule};\n    return http.build();\n  }}\n}}\n")
    ctl = ("package com.example;\nimport org.springframework.web.bind.annotation.*;\n@RestController\n"
           f"public class C {{\n  @GetMapping(\"{path}\") public String a() {{ return \"\"; }}\n}}\n")
    files = {J + "Sec.java": sec, J + "C.java": ctl}
    if boot is None:
        version = f"<version>{spring}</version>" if spring else ""
        deps = "".join(f"<dependency><groupId>{g}</groupId><artifactId>{a}</artifactId>{v}</dependency>"
                       for g, a, v in (("org.springframework", "spring-webmvc", version),
                                       ("org.springframework.security", "spring-security-config",
                                        "<version>5.8.9</version>")))
        files["pom.xml"] = ("<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId>"
                            "<artifactId>x</artifactId><version>1</version><packaging>war</packaging>"
                            f"<dependencies>{deps}</dependencies></project>")
        files[J + "Init.java"] = (
            "package com.example;\nimport org.springframework.security.web.context.*;\n"
            "public class Init extends AbstractSecurityWebApplicationInitializer {}\n")
    else:
        deps = ((BOOT_GROUP, "spring-boot-starter-web"), (BOOT_GROUP, "spring-boot-starter-security"))
        files["pom.xml"] = pom(*deps, extra=_parent(boot) if boot else "")
        files[J + "App.java"] = MAIN
    files.update(extra or {})
    return routes(scan(tmp_path, files))[path]


def web(call):
    return {J + "Web.java": (
        "package com.example;\nimport org.springframework.context.annotation.Configuration;\n"
        "import org.springframework.web.servlet.config.annotation.*;\n@Configuration\n"
        "public class Web implements WebMvcConfigurer {\n  boolean on;\n"
        "  @Override public void configurePathMatch(PathMatchConfigurer c) {\n"
        f"    {call};\n  }}\n}}\n")}


def props(text):
    return {"src/main/resources/application.properties": text + "\n"}


EXACT = rules('authorizeHttpRequests().requestMatchers(new AntPathRequestMatcher("/admin")).hasRole("ADMIN")')


# -- gap 1: Boot 3 turning trailing-slash matching back on --------------------------

@pytest.mark.parametrize("call", ["c.setUseTrailingSlashMatch(true)", "c.setUseTrailingSlashMatch(on)",
                                  "c.setUseTrailingSlashMatch(Boolean.TRUE)"])
def test_boot_3_with_trailing_slash_matching_turned_on(tmp_path, call):
    got = run(tmp_path, EXACT, boot="3.2.1", extra=web(call))
    assert got["state"] != "protected" and SLASH in got["reason"]


@pytest.mark.parametrize("call", ["c.setUseTrailingSlashMatch(false)", "// c.setUseTrailingSlashMatch(true)\n c.toString()"])
def test_boot_3_with_trailing_slash_matching_off(tmp_path, call):
    assert run(tmp_path, EXACT, boot="3.2.1", extra=web(call))["state"] == "protected"


def test_boot_3_mvc_matcher_follows_the_setting(tmp_path):
    rule = rules('authorizeHttpRequests().requestMatchers("/admin").hasRole("ADMIN")')
    assert run(tmp_path, rule, boot="3.2.1", extra=web("c.setUseTrailingSlashMatch(true)"))["state"] == "protected"


# -- gap 2: suffix pattern matching -------------------------------------------------

@pytest.mark.parametrize("kw", [
    {"spring": "5.2.25.RELEASE"}, {}, {"spring": "${unknown}"}, {"boot": "1.5.22.RELEASE"}, {"boot": ""},
    {"boot": "2.7.18", "extra": props("spring.mvc.pathmatch.use-suffix-pattern=true")},
    {"boot": "2.7.18", "extra": props("spring.mvc.pathmatch.use-registered-suffix-pattern=true")},
    {"boot": "3.2.1", "extra": web("c.setUseSuffixPatternMatch(true)")},
    {"spring": "5.3.30", "extra": web("c.setUseRegisteredSuffixPatternMatch(on)")},
    {"boot": "2.2.13.RELEASE", "top": "@org.springframework.web.servlet.config.annotation.EnableWebMvc"},
])
def test_suffix_pattern_matching_leaves_the_exact_rule_open(tmp_path, kw):
    got = run(tmp_path, both(), **kw)
    assert got["state"] != "protected" and SUFFIX in got["reason"]


@pytest.mark.parametrize("kw", [
    {"boot": "2.7.18"}, {"boot": "2.2.13.RELEASE"}, {"spring": "5.3.30"}, {"spring": "6.1.2"},
    {"boot": "2.7.18", "extra": props("spring.mvc.pathmatch.use-suffix-pattern=false")},
    {"spring": "5.3.30", "extra": web("c.setUseSuffixPatternMatch(false)")},
])
def test_no_suffix_pattern_matching_stays_protected(tmp_path, kw):
    assert run(tmp_path, both(), **kw)["state"] == "protected"


@pytest.mark.parametrize("rule", [
    'authorizeRequests().antMatchers("/admin").hasRole("ADMIN").anyRequest().permitAll()',
    # AntPathMatcher: /admin/** takes /admin and /admin/x, not /admin.json
    'authorizeRequests().antMatchers("/admin/**").hasRole("ADMIN").anyRequest().permitAll()',
    'authorizeRequests().regexMatchers("/admin/?").hasRole("ADMIN").anyRequest().permitAll()',
    'antMatcher("/admin/**").authorizeRequests().anyRequest().hasRole("ADMIN")',
    # a static-resource opening also opens the suffixed form of every mapping
    'authorizeRequests().antMatchers("/**/*.css").permitAll().anyRequest().authenticated()',
    'authorizeRequests().regexMatchers(".*[.](js|png)").permitAll().anyRequest().authenticated()',
    'authorizeRequests().mvcMatchers("/*.css").permitAll().anyRequest().authenticated()',
])
def test_rules_the_suffixed_form_falls_past(tmp_path, rule):
    assert run(tmp_path, rule, spring="5.2.25.RELEASE")["state"] != "protected"


def test_an_ignored_static_suffix(tmp_path):
    ignoring = ("  @Bean WebSecurityCustomizer w() { return web -> web.ignoring().antMatchers(\"/**/*.js\"); }\n")
    got = run(tmp_path, "authorizeRequests().anyRequest().authenticated()", spring="5.2.25.RELEASE",
              ignoring=ignoring)
    assert got["state"] != "protected"


@pytest.mark.parametrize("rule", [
    rules('authorizeRequests().mvcMatchers("/admin").hasRole("ADMIN")'),
    'authorizeRequests().antMatchers("/admin*", "/admin/**").hasRole("ADMIN").anyRequest().permitAll()',
    'authorizeRequests().antMatchers("/admin").hasRole("ADMIN").anyRequest().authenticated()',
])
def test_rules_that_take_the_suffixed_form(tmp_path, rule):
    assert run(tmp_path, rule, spring="5.2.25.RELEASE")["state"] == "protected"


@pytest.mark.parametrize("path, matchers", [
    ("/file.txt", '"/file.txt", "/file.txt/"'), ("/files/{name:.+}", '"/files/*", "/files/*/"')])
def test_a_mapping_with_a_dot_gets_no_suffix_variant(tmp_path, path, matchers):
    rule = rules(f'authorizeRequests().antMatchers({matchers}).hasRole("ADMIN")')
    assert run(tmp_path, rule, spring="5.2.25.RELEASE", path=path)["state"] == "protected"


def test_a_spring_version_behind_its_property_is_read(tmp_path):
    files = {"pom.xml": (
        "<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId><artifactId>x</artifactId>"
        "<version>1</version><properties><spring.version>5.3.30</spring.version></properties><dependencies>"
        "<dependency><groupId>org.springframework</groupId><artifactId>spring-webmvc</artifactId>"
        "<version>${spring.version}</version></dependency></dependencies></project>")}
    assert run(tmp_path, both(), spring="5.3.30", extra=files)["state"] == "protected"


# -- review of the suffix rule ------------------------------------------------------

OLD = "5.2.25.RELEASE"


@pytest.mark.parametrize("rule", [
    rules('authorizeRequests().mvcMatchers("/admin/**").hasRole("ADMIN")'),
    'mvcMatcher("/admin/**").authorizeRequests().anyRequest().hasRole("ADMIN")',
])
def test_an_open_ended_mvc_pattern_does_not_take_the_suffixed_form(tmp_path, rule):
    # `/admin/**` matches `/admin`, but neither it nor `/admin/**.*` matches `/admin.json`
    got = run(tmp_path, rule, spring=OLD)
    assert got["state"] != "protected"


def test_a_multi_dot_extension_named_in_a_rule_is_tried(tmp_path):
    ignoring = '  @Bean WebSecurityCustomizer w() { return web -> web.ignoring().antMatchers("/**/*.min.js"); }\n'
    got = run(tmp_path, "authorizeRequests().anyRequest().authenticated()", spring=OLD, ignoring=ignoring)
    assert got["state"] != "protected"


def test_a_dot_in_an_earlier_segment_gets_no_suffix_variant(tmp_path):
    rule = rules('authorizeRequests().antMatchers("/v1.0/admin", "/v1.0/admin/").hasRole("ADMIN")')
    assert run(tmp_path, rule, spring=OLD, path="/v1.0/admin")["state"] == "protected"


def test_mvc_pattern_under_a_prefix_still_takes_the_suffixed_path(tmp_path):
    # `/api/**` matches `/api/admin.json`
    got = run(tmp_path, rules('authorizeRequests().mvcMatchers("/api/**").hasRole("ADMIN")'), spring=OLD,
              path="/api/admin")
    assert got["state"] == "protected"
