import time

import pytest
from javaengine_util import write_tree, fresh_model
from checks.javaengine import routes_spring, rules_auth

CTL = 'package x; @RestController class C { @PostMapping("/admin") public void a() {} }'
BOOT, CFG = "org.springframework.boot:spring-boot-starter-security", "org.springframework.security:spring-security-config"
WEB, FLUX = "org.springframework.boot:spring-boot-starter-web", "org.springframework.boot:spring-boot-starter-webflux"
APP = "src/main/java/x/App.java"
CHAIN = ("package x; class S { @Bean SecurityFilterChain c(HttpSecurity http) { "
         "http.authorizeHttpRequests(a -> a.anyRequest().authenticated()); return http.build(); } }")
NS = "http://www.springframework.org/schema/security"


def pom(*deps):
    body = "".join("<dependency><groupId>{}</groupId><artifactId>{}</artifactId></dependency>".format(*d.split(":"))
                   for d in deps)
    return f"<project><dependencies>{body}</dependencies></project>"


def auth(root, dep, files):
    deps = [dep] if isinstance(dep, str) else dep
    write_tree(root, {"pom.xml": pom(*deps), "src/main/java/x/C.java": CTL, **files})
    m = fresh_model(root)
    rs = routes_spring.discover(m)
    rules_auth.check(m, rs)
    return rs[0].meta["auth"]


def app(annotation, extra=""):
    return {APP: f"package x; {extra}{annotation} class App {{}}"}


def test_starter_gives_the_default_and_bare_config_does_not(tmp_path):
    assert auth(tmp_path / "a", BOOT, {})["state"] == "protected"
    assert auth(tmp_path / "b", CFG, {})["state"] == "unknown"
    assert auth(tmp_path / "c", CFG, {"src/main/java/x/S.java": "package x; @EnableWebSecurity class S {}"})["state"] == "protected"


@pytest.mark.parametrize("files", [
    {"src/main/java/x/App.java": "package x; @SpringBootApplication(exclude = SecurityAutoConfiguration.class) class App {}"},
    {"src/main/java/x/App.java": 'package x; @EnableAutoConfiguration(excludeName = {"o.s.SecurityAutoConfiguration"}) class App {}'},
    {"src/main/resources/application.yml": "spring:\n  autoconfigure:\n    exclude:\n      - o.s.SecurityAutoConfiguration\n"},
])
def test_excluded_auto_configuration_is_unprotected(tmp_path, files):
    got = auth(tmp_path, [BOOT, WEB], files)
    assert got["state"] == "unprotected" and "SecurityAutoConfiguration" in got["reason"]


def test_unresolvable_exclude_is_unknown(tmp_path):
    got = auth(tmp_path, BOOT, {"src/main/java/x/App.java":
                                "package x; @SpringBootApplication(excludeName = ext.Names.ALL) class App {}"})
    assert got["state"] == "unknown"


def test_dev_profile_exclude_does_not_count(tmp_path):
    got = auth(tmp_path, BOOT, {"src/main/resources/application-dev.properties":
                                "spring.autoconfigure.exclude=o.s.SecurityAutoConfiguration\n"})
    assert got["state"] == "protected"


@pytest.mark.parametrize("xml", [
    '<beans xmlns:s="http://www.springframework.org/schema/security"><s:http security="none" pattern="/**"/></beans>',
    '<beans xmlns:s="http://www.springframework.org/schema/security"><broken',
])
def test_xml_security_is_unknown_even_beside_a_java_chain(tmp_path, xml):
    got = auth(tmp_path, BOOT, {
        "src/main/resources/security.xml": xml,
        "src/main/java/x/S.java": "package x; class S { @Bean SecurityFilterChain c(HttpSecurity http) { "
                                  "http.authorizeHttpRequests(a -> a.anyRequest().authenticated()); return http.build(); } }"})
    assert got["state"] == "unknown" and "security.xml" in got["reason"]


def test_excluded_reactive_auto_configuration_is_unprotected_on_webflux(tmp_path):
    got = auth(tmp_path, [BOOT, FLUX], app("@SpringBootApplication(exclude = ReactiveSecurityAutoConfiguration.class)"))
    assert got["state"] == "unprotected" and "ReactiveSecurityAutoConfiguration" in got["reason"]


@pytest.mark.parametrize("web,name", [(FLUX, "SecurityAutoConfiguration"), (WEB, "ReactiveSecurityAutoConfiguration")])
def test_the_other_stacks_exclusion_changes_nothing(tmp_path, web, name):
    got = auth(tmp_path, [BOOT, web], app(f"@SpringBootApplication(exclude = {name}.class)"))
    assert got["state"] == "protected"


@pytest.mark.parametrize("path,text", [
    ("src/main/resources/application.properties",
     "spring.autoconfigure.exclude=a.b.Other,o.s.SecurityAutoConfiguration\n"),
    ("src/main/resources/application.properties", "spring.autoconfigure.exclude[0]=o.s.SecurityAutoConfiguration\n"),
    (APP, 'package x; @SpringBootApplication(excludeName = {Names.OFF}) class App {} '
          'class Names { static final String OFF = "o.s." + "SecurityAutoConfiguration"; }'),
    (APP, "package x; @SpringBootApplication(exclude = {Other.class, o.s.SecurityAutoConfiguration.class}) class App {}"),
    (APP, "package x; @MyApp class App {} @SpringBootApplication(exclude = SecurityAutoConfiguration.class) "
          "@interface MyApp {}"),
    (APP, "package x; @MyApp(exclude = SecurityAutoConfiguration.class) class App {} @SpringBootApplication "
          "@interface MyApp {}"),
])
def test_other_exclusion_spellings_are_unprotected(tmp_path, path, text):
    assert auth(tmp_path, [BOOT, WEB], {path: text})["state"] == "unprotected"


@pytest.mark.parametrize("files", [
    {"src/main/resources/application.properties": "spring.autoconfigure.exclude=${OFF:}\n"},
    {"src/main/resources/application.yml": "a: &x 1\nspring.autoconfigure.exclude: o.s.SecurityAutoConfiguration\n"},
    {"src/main/resources/off.properties": "spring.autoconfigure.exclude=o.s.SecurityAutoConfiguration\n",
     "src/main/resources/application.properties": "spring.config.import=classpath:off.properties\n"},
    {"src/main/resources/application.properties": "security.basic.enabled=false\n"},
    app("@MyApp(skip = SecurityAutoConfiguration.class)", "@SpringBootApplication @interface MyApp {} "),
    app("@Vendor(exclude = SecurityAutoConfiguration.class)"),
    app('@Profile("x") @SpringBootApplication(exclude = SecurityAutoConfiguration.class)'),
    app("@SpringBootApplication(exclude = SecurityAutoConfiguration.class) @EnableWebSecurity"),
    {APP: 'package x; class App { static void main(String[] a) { '
          'System.setProperty("spring.autoconfigure.exclude", a[0]); } }'},
    {"src/main/kotlin/x/App.kt": "@SpringBootApplication(exclude = [SecurityAutoConfiguration::class]) class App"},
    {"src/main/kotlin/x/App.kt":
     "@SpringBootApplication(exclude = arrayOf(SecurityAutoConfiguration::class)) class App"},
    {"src/main/kotlin/x/S.kt": "class S { @Bean fun c(http: HttpSecurity): SecurityFilterChain = http.build() }"},
])
def test_what_cannot_be_decided_is_unknown(tmp_path, files):
    assert auth(tmp_path, BOOT, files)["state"] == "unknown"


@pytest.mark.parametrize("annotation,web,state", [
    ("@EnableWebSecurity", FLUX, "unknown"), ("@EnableWebFluxSecurity", FLUX, "protected"),
    ("@EnableWebFluxSecurity", WEB, "unknown"), ('@Profile("x") @EnableWebSecurity', WEB, "unknown"),
    ("@Secured2", WEB, "protected"),
])
def test_bare_config_needs_the_annotation_of_its_stack(tmp_path, annotation, web, state):
    got = auth(tmp_path, [CFG, web], app(annotation, "@EnableWebSecurity @interface Secured2 {} "))
    assert got["state"] == state


@pytest.mark.parametrize("path,xml", [
    ("src/main/webapp/WEB-INF/sec.xml", f'<http xmlns="{NS}" pattern="/**" security="none"/>'),
    ("context.xml", f'<b:beans xmlns:b="urn:b" xmlns:zz="{NS}">\n<zz:http/></b:beans>'),
])
def test_xml_with_other_prefixes_is_unknown(tmp_path, path, xml):
    got = auth(tmp_path, BOOT, {path: xml})
    assert got["state"] == "unknown" and path in got["reason"]


def test_utf16_xml_is_read(tmp_path):
    write_tree(tmp_path, {"pom.xml": pom(BOOT), "src/main/java/x/C.java": CTL})
    (tmp_path / "s.xml").write_text(f'<http xmlns="{NS}"/>', encoding="utf-16")
    assert auth(tmp_path, BOOT, {})["state"] == "unknown"


def test_xml_that_only_mentions_the_namespace_or_is_test_or_build_output_is_ignored(tmp_path):
    used = f'<http xmlns="{NS}"/>'
    got = auth(tmp_path, BOOT, {"src/main/resources/a.xml": f"<beans><!-- {NS} --></beans>",
                                "src/test/resources/b.xml": used, "target/classes/c.xml": used})
    assert got["state"] == "protected"


@pytest.mark.parametrize("certain,state", [(True, "unprotected"), (False, "unknown")])
def test_an_exclusion_applies_through_the_units_closure(tmp_path, certain, state):
    dep = "<dependency><groupId>com.example</groupId><artifactId>lib</artifactId></dependency>"
    if not certain:
        dep = f"<profiles><profile><id>p</id><dependencies>{dep}</dependencies></profile></profiles>"
    else:
        dep = f"<dependencies>{dep}</dependencies>"
    boot = pom(BOOT, WEB).replace("<project>", "").replace("</project>", "")
    gav = "<groupId>com.example</groupId><artifactId>{}</artifactId>"
    write_tree(tmp_path, {
        "pom.xml": "<project>" + gav.format("root") + "<modules><module>app</module><module>lib</module></modules></project>",
        "app/pom.xml": "<project>" + gav.format("app") + boot.replace("</dependencies>", "") +
                       (dep[len("<dependencies>"):] if certain else "</dependencies>" + dep) + "</project>",
        "lib/pom.xml": "<project>" + gav.format("lib") + "</project>",
        "lib/src/main/java/y/Off.java":
            "package y; @EnableAutoConfiguration(exclude = SecurityAutoConfiguration.class) class Off {}",
        "app/src/main/java/x/C.java": CTL,
        "app/src/main/java/x/App.java": "package x; @SpringBootApplication class App {}",
    })
    m = fresh_model(tmp_path)
    rs = routes_spring.discover(m)
    rules_auth.check(m, rs)
    assert rs[0].meta["auth"]["state"] == state


# -- size and minor cases -------------------------------------------------------

def test_many_static_resources_are_not_quadratic(tmp_path):
    write_tree(tmp_path, {"pom.xml": pom(BOOT, WEB), "src/main/java/x/C.java": CTL})
    static = tmp_path / "src/main/resources/static"
    static.mkdir(parents=True)
    for i in range(20000):
        (static / f"f{i}.js").touch()
    m = fresh_model(tmp_path)
    rs = routes_spring.discover(m)
    start = time.perf_counter()
    rules_auth.check(m, rs)
    assert time.perf_counter() - start < 5
    assert rs[0].meta["auth"]["state"] == "protected"




# -- the stack of a unit -------------------------------------------------------

SERVLET_OFF = app("@SpringBootApplication(exclude = SecurityAutoConfiguration.class)")
REACTIVE_OFF = app("@SpringBootApplication(exclude = ReactiveSecurityAutoConfiguration.class)")
REST = "org.springframework.boot:spring-boot-starter-data-rest"
SERVICES = "org.springframework.boot:spring-boot-starter-web-services"


def dep(coords, extra=""):
    group, artifact = coords.split(":")
    return f"<dependency><groupId>{group}</groupId><artifactId>{artifact}</artifactId>{extra}</dependency>"


def mixed(root, files):
    write_tree(root, files)
    m = fresh_model(root)
    rs = routes_spring.discover(m)
    rules_auth.check(m, rs)
    return rs[0].meta["auth"]


@pytest.mark.parametrize("deps,files", [
    ([BOOT, REST, FLUX], SERVLET_OFF),
    ([BOOT, SERVICES, FLUX], SERVLET_OFF),
    ([BOOT, WEB, FLUX], {**REACTIVE_OFF,
                         "src/main/resources/application.properties": "spring.main.web-application-type=reactive\n"}),
    ([BOOT, WEB], {**SERVLET_OFF,
                   "src/main/resources/application.properties": "spring.main.web-application-type=reactive\n"}),
    ([BOOT, WEB], {**SERVLET_OFF,
                   "src/main/resources/application.yml": "spring:\n  main:\n    web-application-type: ${T}\n"}),
    ([BOOT, WEB], {**SERVLET_OFF, "deploy/application.properties": "spring.main.web-application-type=none\n"}),
    ([BOOT], SERVLET_OFF),
])
def test_an_untold_stack_with_one_exclusion_is_unknown(tmp_path, deps, files):
    got = auth(tmp_path, deps, files)
    assert got["state"] == "unknown" and "stack" in got["reason"] and "AutoConfiguration" in got["reason"]


def test_both_exclusions_are_unprotected_whatever_the_stack(tmp_path):
    got = auth(tmp_path, BOOT, app("@SpringBootApplication(exclude = {SecurityAutoConfiguration.class, "
                                   "ReactiveSecurityAutoConfiguration.class})"))
    assert got["state"] == "unprotected"


@pytest.mark.parametrize("extra", ["<optional>true</optional>", "<scope>test</scope>"])
def test_dependencies_that_do_not_reach_the_unit_do_not_set_its_stack(tmp_path, extra):
    web = "org.springframework:spring-webmvc"
    got = mixed(tmp_path, {
        "pom.xml": "<project><groupId>com.example</groupId><artifactId>top</artifactId>"
                   "<modules><module>app</module><module>lib</module></modules></project>",
        "app/pom.xml": "<project><groupId>com.example</groupId><artifactId>app</artifactId><dependencies>"
                       f"{dep(BOOT)}{dep(FLUX)}{dep('com.example:lib')}</dependencies></project>",
        "lib/pom.xml": "<project><groupId>com.example</groupId><artifactId>lib</artifactId>"
                       f"<dependencies>{dep(web, extra)}</dependencies></project>",
        "app/src/main/java/x/C.java": CTL,
        "app/src/main/java/x/App.java": "package x; @SpringBootApplication(exclude = "
                                        "ReactiveSecurityAutoConfiguration.class) class App {}"})
    assert got["state"] == "unprotected"


def test_a_web_type_that_agrees_keeps_the_stack(tmp_path):
    got = auth(tmp_path, [BOOT, WEB], {
        **SERVLET_OFF, "src/main/resources/application.properties": "spring.main.web-application-type=SERVLET\n"})
    assert got["state"] == "unprotected"


# -- profiles and placeholders -------------------------------------------------

OFF = "org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration"
ROFF = "org.springframework.boot.autoconfigure.security.reactive.ReactiveSecurityAutoConfiguration"
PLAIN = "src/main/resources/application.properties"
OPEN = {"src/main/resources/application-open.properties": f"spring.autoconfigure.exclude={OFF}\n"}
DEFAULT = {"src/main/resources/application-default.properties": f"spring.autoconfigure.exclude={OFF}\n"}


@pytest.mark.parametrize("web,files", [
    (WEB, DEFAULT),
    (WEB, {"src/main/resources/application.yml":
           "spring:\n  application:\n    name: a\n---\nspring:\n  config:\n    activate:\n"
           f"      on-profile: default\n  autoconfigure:\n    exclude: {OFF}\n"}),
    (FLUX, {"src/main/resources/application-default.yml": f"spring:\n  autoconfigure:\n    exclude: {ROFF}\n"}),
    (WEB, {PLAIN: "spring.profiles.active=open\n", **OPEN}),
    (WEB, {PLAIN: "spring.profiles.include[0]=open\n", **OPEN}),
    (WEB, {PLAIN: "spring.profiles.group.all=open,x\n", **OPEN}),
])
def test_exclusion_in_an_applied_profile_is_unprotected(tmp_path, web, files):
    assert auth(tmp_path, [BOOT, web], files)["state"] == "unprotected"


@pytest.mark.parametrize("files", [
    OPEN,
    {APP: 'package x; class App { static void main(String[] a){ new SpringApplication(App.class)'
          '.setAdditionalProfiles("open"); } }', **OPEN},
    {APP: 'package x; class App { static void main(String[] a){ System.setProperty("spring.profiles.active",'
          '"open"); } }', **OPEN},
    {PLAIN: "spring.profiles.active=@env@\n", **OPEN},
    {"config/application-prod.yml": f"spring.autoconfigure.exclude: {OFF}\n"},
    {PLAIN: "spring.profiles.active=prod\n", **DEFAULT},
    {PLAIN: "spring.profiles.active=@env@\n",
     "src/main/resources/application-dev.properties": f"spring.autoconfigure.exclude={OFF}\n"},
    {PLAIN: "spring.autoconfigure.exclude=@security.exclude@\n"},
    {"src/main/resources/application-open.properties": "spring.autoconfigure.exclude=@security.exclude@\n"},
])
def test_other_profiles_and_filtered_values_are_unknown(tmp_path, files):
    assert auth(tmp_path, [BOOT, WEB], files)["state"] == "unknown"


def test_the_reason_names_the_profile_and_the_file(tmp_path):
    got = auth(tmp_path, [BOOT, WEB], OPEN)
    assert "open" in got["reason"] and "application-open.properties:1" in got["reason"]


# -- XML that names Spring Security classes -------------------------------------

def test_xml_bean_of_a_security_class_is_unknown_beside_a_chain(tmp_path):
    bean = ('<beans><bean id="c" class="org.springframework.security.web.DefaultSecurityFilterChain"/></beans>')
    got = auth(tmp_path, [BOOT, WEB], {"src/main/resources/s.xml": bean, "src/main/java/x/S.java": CHAIN})
    assert got["state"] == "unknown" and "s.xml:1" in got["reason"]


@pytest.mark.parametrize("xml", [
    '<beans xmlns="http://www.springframework.org/schema/beans"><bean id="a" class="org.springframework.beans.A"/></beans>',
    '<configuration><logger name="org.springframework.security.web" level="DEBUG"/></configuration>',
])
def test_xml_without_a_security_class_changes_nothing(tmp_path, xml):
    assert auth(tmp_path, [BOOT, WEB], {"src/main/resources/a.xml": xml})["state"] == "protected"


# -- config files the loader does not read --------------------------------------

@pytest.mark.parametrize("path,text", [
    ("conf/application.properties", "spring.autoconfigure.exclude=a.b.Vendor\n"),
    ("conf/application-x.yml", "spring:\n  autoconfigure:\n    exclude: a.b.Vendor\n"),
])
def test_config_outside_the_default_folder_is_unknown(tmp_path, path, text):
    got = auth(tmp_path, [BOOT, WEB], {path: text})
    assert got["state"] == "unknown" and "outside the default resources folder" in got["reason"] and path in got["reason"]


def test_custom_gradle_resources_root_is_unknown(tmp_path):
    got = mixed(tmp_path, {
        "build.gradle": "sourceSets { main { java { srcDirs = ['src'] }; resources { srcDirs = ['conf'] } } }\n"
                        f"dependencies {{ implementation '{BOOT}:3'\n implementation '{WEB}:3' }}",
        "src/x/C.java": CTL,
        "conf/application.properties": "spring.autoconfigure.exclude=o.s.SecurityAutoConfiguration\n"})
    assert got["state"] != "protected"


def test_a_normal_app_stays_protected(tmp_path):
    got = auth(tmp_path, [BOOT, WEB], {
        **app("@SpringBootApplication(exclude = DataSourceAutoConfiguration.class)"),
        "src/main/java/x/S.java": CHAIN, "src/main/resources/logback.xml": "<configuration/>",
        "src/test/resources/application.properties": "spring.autoconfigure.exclude=x\n",
        "src/main/resources/application.properties": "spring.profiles.active=@activated@\nserver.port=1\n"})
    assert got["state"] == "protected"


def test_annotations_that_annotate_each_other_do_not_recurse(tmp_path):
    got = auth(tmp_path, [BOOT, WEB], app("@A", "@B @interface A {} @A @interface B {} "))
    assert got["state"] == "protected"


def test_a_comment_that_names_the_property_changes_nothing(tmp_path):
    got = auth(tmp_path, [BOOT, WEB], {APP: 'package x; /* see spring.autoconfigure.exclude */ class App { '
                                           'String a = "//"; // spring.autoconfigure.exclude\n }'})
    assert got["state"] == "protected"


# -- the reactive stack is certain only on a whitelist --------------------------

def boot(artifact):
    return f"org.springframework.boot:spring-boot-starter-{artifact}"


@pytest.mark.parametrize("extra", [
    boot("hateoas"),
    boot("oauth2-authorization-server"),
    "org.springframework.cloud:spring-cloud-starter-netflix-eureka-server",
    boot("thymeleaf"),
    "org.springdoc:springdoc-openapi-starter-webmvc-api",
    "com.example:foo",
])
def test_webflux_with_a_dependency_that_may_bring_mvc_is_unknown(tmp_path, extra):
    got = auth(tmp_path, [BOOT, FLUX, extra], SERVLET_OFF)
    assert got["state"] == "unknown" and "stack" in got["reason"]


@pytest.mark.parametrize("name,text", [
    ("pom.xml", f"<project><dependencies>{dep(BOOT)}{dep(FLUX)}</dependencies><profiles><profile><id>x</id>"
                f"<dependencies>{dep('com.example:foo')}</dependencies></profile></profiles></project>"),
    ("build.gradle", f"dependencies {{ implementation '{BOOT}:3'\n implementation '{FLUX}:3'\n"
                     " implementation libs.mystery }"),
    ("build.gradle", f"dependencies {{ implementation '{BOOT}:3'\n implementation '{FLUX}:3'\n"
                     " implementation files('lib/x.jar') }"),
])
def test_webflux_with_a_dependency_that_cannot_be_read_is_unknown(tmp_path, name, text):
    got = mixed(tmp_path, {name: text, "src/main/java/x/C.java": CTL, **SERVLET_OFF})
    assert got["state"] == "unknown"


def test_a_plain_webflux_app_keeps_its_stack(tmp_path):
    got = auth(tmp_path, [
        BOOT, FLUX, boot("data-r2dbc"), boot("actuator"), boot("validation"), "org.projectlombok:lombok",
        "org.postgresql:r2dbc-postgresql", "io.r2dbc:r2dbc-h2", "io.projectreactor.addons:reactor-extra",
        "org.springframework.security:spring-security-oauth2-jose", "com.fasterxml.jackson.module:jackson-module-kotlin",
        "org.springdoc:springdoc-openapi-starter-webflux-ui", "org.jetbrains.kotlin:kotlin-reflect",
        "org.springframework.boot:spring-boot-devtools", "io.micrometer:micrometer-registry-prometheus",
    ], SERVLET_OFF)
    assert got["state"] == "protected"


# -- exclude items that are not class names --------------------------------------

@pytest.mark.parametrize("value", ["$securityExclude", "<%= securityExclude %>", "#{securityExclude}",
                                   "a.b.Vendor,$more"])
@pytest.mark.parametrize("name", [PLAIN, "src/main/resources/application-open.properties"])
def test_an_exclude_item_that_is_no_class_name_is_unknown(tmp_path, name, value):
    got = auth(tmp_path, [BOOT, WEB], {name: f"spring.autoconfigure.exclude={value}\n"})
    assert got["state"] == "unknown"


def test_an_exclude_name_in_an_annotation_that_is_no_class_name_is_unknown(tmp_path):
    got = auth(tmp_path, [BOOT, WEB], app('@SpringBootApplication(excludeName = "$securityExclude")'))
    assert got["state"] == "unknown"


def test_a_nested_class_name_is_a_class_name(tmp_path):
    got = auth(tmp_path, [BOOT, WEB], {PLAIN: "spring.autoconfigure.exclude=a.b.Outer$Inner, c.Vendor_2\n"})
    assert got["state"] == "protected"


# -- config at the repository root ------------------------------------------------

def submodule(root, extra):
    return mixed(root, {"pom.xml": "<project><groupId>com.example</groupId><artifactId>top</artifactId>"
                                   "<modules><module>app</module></modules></project>",
                        "app/pom.xml": pom(BOOT, WEB), "app/src/main/java/x/C.java": CTL, **extra})


@pytest.mark.parametrize("path", ["config/application.properties", "config/application-x.yml",
                                  "config/eu/application.yaml", "application.properties"])
def test_config_at_the_repository_root_that_may_exclude_is_unknown(tmp_path, path):
    text = (f"spring.autoconfigure.exclude={OFF}\n" if path.endswith("properties")
            else f"spring:\n  autoconfigure:\n    exclude: {OFF}\n")
    got = submodule(tmp_path, {path: text})
    assert got["state"] == "unknown" and path in got["reason"]


def test_config_at_the_repository_root_without_an_exclusion_changes_nothing(tmp_path):
    assert submodule(tmp_path, {"config/application.properties": "server.port=1\n"})["state"] == "protected"


# -- imported config files --------------------------------------------------------

EXCL = f"spring.autoconfigure.exclude={OFF}\n"


@pytest.mark.parametrize("setting,path", [
    ("spring.config.import=file:./etc/sec.properties", "etc/sec.properties"),
    ("spring.config.import=optional:file:etc/sec.conf[.properties]", "etc/sec.conf"),
    ("spring.config.import=classpath:custom/sec.properties", "src/main/resources/custom/sec.properties"),
    ("spring.config.import[0]=classpath:/custom/sec.properties", "src/main/resources/custom/sec.properties"),
    ("spring.config.location=file:./etc/sec.properties", "etc/sec.properties"),
    ("spring.config.additional-location=optional:file:./etc/", "etc/application.properties"),
    ("spring.config.additional-location=classpath:/x.properties,file:./etc/sec.properties", "etc/sec.properties"),
])
def test_an_imported_file_that_may_exclude_is_unknown(tmp_path, setting, path):
    got = auth(tmp_path, [BOOT, WEB], {PLAIN: setting + "\n", path: EXCL})
    assert got["state"] == "unknown" and path in got["reason"]


@pytest.mark.parametrize("setting", [
    "spring.config.import=file:./etc/sec.properties",
    "spring.config.import=configserver:http://localhost:8888",
    "spring.config.import=optional:file:./absent.properties",
])
def test_an_import_that_excludes_nothing_changes_nothing(tmp_path, setting):
    got = auth(tmp_path, [BOOT, WEB], {PLAIN: setting + "\n", "etc/sec.properties": "server.port=1\n"})
    assert got["state"] == "protected"


@pytest.mark.parametrize("setting,path,key", [
    ("spring.config.import=file:./etc/sec.properties", "etc/sec.properties", "spring.main.web-application-type"),
    ("spring.config.import=classpath:sec.properties", "src/main/resources/sec.properties",
     "spring.main.webApplicationType"),
])
def test_a_web_type_in_an_imported_file_leaves_the_stack_untold(tmp_path, setting, path, key):
    got = auth(tmp_path, [BOOT, FLUX], {**SERVLET_OFF, PLAIN: setting + "\n", path: f"{key}=servlet\n"})
    assert got["state"] == "unknown" and "stack" in got["reason"]


def test_a_web_type_at_the_repository_root_leaves_the_stack_untold(tmp_path):
    got = submodule(tmp_path, {"config/application.properties": "spring.main.web-application-type=reactive\n",
                               "app/src/main/java/x/App.java": SERVLET_OFF[APP]})
    assert got["state"] == "unknown" and "stack" in got["reason"]


# -- packaging-task mentions the build reader did not read --------------------------------

_HEAD = ("plugins { id 'java'\n id 'org.springframework.boot' version '3.3.0' }\n"
         "dependencies { implementation 'org.springframework.boot:spring-boot-starter-web'\n"
         " implementation 'org.springframework.boot:spring-boot-starter-security' }\n")
_KHEAD = ('plugins { java\n id("org.springframework.boot") version "3.3.0" }\n'
          'dependencies { implementation("org.springframework.boot:spring-boot-starter-web")\n'
          ' implementation("org.springframework.boot:spring-boot-starter-security") }\n')


def gradle_app(root, body, kotlin=False, extra=None):
    name = "build.gradle.kts" if kotlin else "build.gradle"
    write_tree(root, {name: (_KHEAD if kotlin else _HEAD) + body + "\n", "src/main/java/x/C.java": CTL,
                      **app("@SpringBootApplication"), **(extra or {})})
    m = fresh_model(root)
    rs = routes_spring.discover(m)
    rules_auth.check(m, rs)
    return rs[0].meta["auth"]["state"], [n for n in m.notes if "packaging task" in n]


_UNREAD = {
    "n1-include": ("val bootJar: BootJar by tasks\nbootJar.include(\"x\")", True),
    "n1-classpath": ("val bootJar: BootJar by tasks\nbootJar.classpath = files()", True),
    "n1-alias-only": ("val main: BootJar by tasks\nmain.include(\"x\")", True),
    "o1-closure": ("def deps = configurations.runtimeClasspath.filter { !it.name.contains('security') }\n"
                   "jar { from { deps.collect { zipTree(it) } } }", False),
    "o1-no-packing-word": ("def deps = configurations.runtimeClasspath.filter { !it.name.contains('security') }\n"
                           "jar { from deps }", False),
    "o1-custom-jar": ("def deps = slim()\ntask fatJar(type: Jar) { from deps }", False),
    "o1-root-property": ("jar { from rootProject.ext.packed }", False),
    "o1-helper-in-jar": ("def fill(t) { t.from(configurations.runtimeClasspath) }\njar { fill(it) }", False),
    "o1-jar-with": ("jar { with slimSpec }", False),
    "o2-for": ("for (t in tasks.withType(BootJar)) { t.include 'x' }", False),
    "o2-for-tasks": ("for (t in tasks) { if (t.name.startsWith('boot')) t.include 'x' }", False),
    "o2-spread": ("[bootJar, war]*.classpath = files()", False),
    "o2-spread-call": ("[bootJar, bootWar]*.exclude('**/*.jar')", False),
    "o2-list-variable": ("def both = [bootJar, war]\nslim(both)", False),
    "o3-closure-arg": ("def cfg = { exclude '**/*.jar' }\nbootJar(cfg)", False),
    "o3-command-arg": ("def cfg = { exclude '**/*.jar' }\nbootJar cfg", False),
    "o3-named-arg": ("def cfg = { exclude '**/*.jar' }\ntasks.named('bootJar', cfg)", False),
    "o3-configure": ("def cfg = { exclude '**/*.jar' }\ntasks.named('bootJar').configure(cfg)", False),
    "o3-with-type": ("def cfg = { exclude '**/*.jar' }\ntasks.withType(BootJar).configureEach(cfg)", False),
    "o3-all-tasks": ("def cfg = { exclude '**/*.jar' }\ntasks.configureEach(cfg)", False),
    "o3-helper": ("def slim(t) { t.exclude '**/*.jar' }\nslim(bootJar)", False),
    "o3-helper-lookup": ("def slim(t) { t.exclude '**/*.jar' }\nslim(tasks.getByName('bootJar'))", False),
    "o3-helper-body": ("def slim(c) { bootJar(c) }\nslim(x)", False),
    "o3-alias": ("def t = tasks.bootJar\nhelper(t)", False),
    "o3-alias-string": ("def n = 'bootJar'\ntasks.named(n) { exclude '**/*.jar' }", False),
    "o3-kotlin": ('val cfg = Action<BootJar> { exclude("**/*.jar") }\ntasks.named("bootJar", cfg)', True),
    "o1-shadowed-name": ("def main = slim()\njar { from main }", False),
    "o1-helper-value": ("def fill(t) { }\njar { def x = fill(it) }", False),
    "o1-helper-assigned": ("def fill(t) { }\njar { enabled = fill(it) }", False),
    "o3-zip-type": ("tasks.withType(Zip).configureEach(slim)", False),
    "o3-with-type-arg": ("tasks.withType(Zip, slim)", False),
    "o3-matching-arg": ("tasks.matching { true }.configureEach(slim)", False),
    "o3-each-command": ("project.tasks.all slim", False),
    "matching": ("tasks.matching { it.name == 'jar' }.configureEach { from deps }", False),
}


@pytest.mark.parametrize("key", _UNREAD)
def test_a_packaging_task_in_an_unread_form_is_unknown(tmp_path, key):
    body, kotlin = _UNREAD[key]
    state, notes = gradle_app(tmp_path, body, kotlin)
    assert state == "unknown", key
    assert notes and "configured in a form the scanner does not read" in notes[0], notes


def test_the_packaging_note_names_the_task_the_file_and_the_line(tmp_path):
    _, notes = gradle_app(tmp_path, "def cfg = { }\nbootJar(cfg)")
    assert notes == ["packaging task bootJar configured in a form the scanner does not read (build.gradle:6)"]


def test_a_mention_in_an_applied_script_is_noted_there(tmp_path):
    state, notes = gradle_app(tmp_path, "apply from: 'pack.gradle'", extra={"pack.gradle": "bootJar(cfg)\n"})
    assert state == "unknown"
    assert notes == ["packaging task bootJar configured in a form the scanner does not read (pack.gradle:1)"]


_FAT = "jar { from { configurations.runtimeClasspath.collect { it.isDirectory() ? it : zipTree(it) } } }"
_READ = {
    "none": ("", False),
    "boot-settings": ("bootJar { archiveFileName = 'app.jar'\n mainClass = 'x.App'\n enabled = false }\njar { enabled = false }",
                      False),
    "kotlin-settings": ('tasks.bootJar { archiveFileName.set("app.jar")\n mainClass.set("x.App") }\n'
                        'tasks.jar { enabled = false }\ntasks.named<Jar>("jar") { archiveClassifier.set("") }', True),
    "war": ("apply plugin: 'war'\nwar { archiveFileName = 'a.war' }\nbootWar { enabled = true }", False),
    "war-plugins": ("plugins.withId('war') { println 'war' }\ndependencies { providedRuntime 'a:b' }", False),
    "ordering": ("tasks.build { dependsOn(tasks.bootJar, 'shadowJar') }\nassemble.dependsOn bootJar\n"
                 "jar.finalizedBy(bootJar)\nbootJar.dependsOn(test)\ntasks.named('build') { dependsOn tasks.named('bootJar') }",
                 False),
    "reads": ("def f = bootJar.archiveFile.get().asFile\n"
              "tasks.register('run2', Exec) { commandLine 'java', '-jar', jar.archiveFile.get()\n"
              " args \"${tasks.bootJar.archiveFileName.get()}\" }", False),
    "publishing": ("publishing { publications { m(MavenPublication) { artifact(bootJar) { classifier = 'boot' }\n"
                   " artifact tasks.named('sourcesJar')\n from components.java } } }\n"
                   "artifacts { archives bootJar\n add('archives', tasks.jar) }", False),
    "copy": ("task dist(type: Copy, dependsOn: bootJar) { from bootJar\n into 'x' }", False),
    "extra-jars": ("task sourcesJar(type: Jar) { from sourceSets.main.allSource\n archiveClassifier = 'sources' }\n"
                   "tasks.register('javadocJar', Jar) { dependsOn javadoc\n from javadoc.destinationDir }\n"
                   "tasks.register('testJar', Jar) { from(sourceSets.test.output) }\n"
                   "tasks.withType(Jar).configureEach { duplicatesStrategy = DuplicatesStrategy.EXCLUDE\n"
                   " manifest { attributes('a': project.version) } }\n"
                   "tasks.withType(AbstractArchiveTask) { preserveFileTimestamps = false }", False),
    "kotlin-extra-jars": ('val sourcesJar by tasks.registering(Jar::class) { from(sourceSets["main"].allSource) }\n'
                          'tasks.register<Jar>("docs") { from(tasks.javadoc) }\n'
                          'tasks { withType<Jar> { enabled = true }\n named("build") { dependsOn(sourcesJar) } }', True),
    "notations": ("dependencies { implementation 'a:b:1@jar'\n implementation group: 'a', name: 'c', ext: 'jar'\n"
                  " implementation fileTree(dir: 'libs', include: ['*.jar']) }", False),
    "n3-groovy": (_FAT, False),
    "n3-groovy-braces": ("jar { from {\n configurations.runtimeClasspath.collect { f -> f.isDirectory() ? f : zipTree(f) }\n } }",
                         False),
    "task-collections": ("tasks.withType(Test).configureEach { useJUnitPlatform() }\n"
                         "tasks.withType(JavaCompile).configureEach { options.encoding = 'UTF-8' }\n"
                         "def t = tasks.withType(Test)", False),
    "kotlin-own-name": ("val bootJar: BootJar by tasks\nbootJar.enabled = false", True),
    "version-helper": ("def v() { '1' }\njar { archiveVersion = v() }\nbootJar { archiveVersion = v() }", False),
    "other-verbs": ("shadowJar { archiveClassifier.set('') }\nartifacts { shadow(shadowJar) }\nsigning { sign jar }", False),
    "n3-kotlin-from": ('tasks.jar { from(configurations.runtimeClasspath.get().map { zipTree(it) }) }', True),
}


@pytest.mark.parametrize("key", _READ)
def test_an_ordinary_packaging_build_keeps_the_default(tmp_path, key):
    body, kotlin = _READ[key]
    assert gradle_app(tmp_path, body, kotlin) == ("protected", []), key


def test_the_kotlin_fat_jar_idiom_with_if_keeps_its_verdict(tmp_path):
    body = 'tasks.jar { from(configurations.runtimeClasspath.get().map { if (it.isDirectory) it else zipTree(it) }) }'
    state, notes = gradle_app(tmp_path, body, True)
    assert (state, notes) == ("unknown", [])    # the reader's wildcard for the `else` branch, as before this change


@pytest.mark.parametrize("pattern,state", [
    ("**/spring-sec*-6.4.1.jar", "unknown"), ("**/spring-security-web-6.*.jar", "unknown"),
    ("**/spring-sec*-6.4.*.jar", "unknown"), ("**/spring-security-web-docs*.jar", "protected"),
])
def test_a_version_in_an_exclude_pattern_removes_the_jar(tmp_path, pattern, state):
    assert gradle_app(tmp_path / "g", "bootJar { exclude '%s' }" % pattern)[0] == state
    assert gradle_app(tmp_path / "k", 'tasks.bootJar { exclude("%s") }' % pattern, True)[0] == state
