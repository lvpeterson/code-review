import pytest
from javaengine_util import write_tree, fresh_model
from checks.javaengine import quarkus

def dep(artifact, extra="", group="io.quarkus"):
    return f"<dependency><groupId>{group}</groupId><artifactId>{artifact}</artifactId>{extra}</dependency>"


def pom_of(*deps, rest=""):
    return f"<project><dependencies>{''.join(deps)}</dependencies>{rest}</project>"


BARE_POM = pom_of(dep("quarkus-rest"))
POM = pom_of(dep("quarkus-rest"), dep("quarkus-security"))
YAML_POM = pom_of(dep("quarkus-rest"), dep("quarkus-security"), dep("quarkus-config-yaml"))
P = "quarkus.http.auth.permission."
RES = "src/main/resources/"
DENY = f"{P}a.paths=/a\n{P}a.policy=deny\n"
ALL = f"{P}all.paths=/*\n{P}all.policy=authenticated\n"


def load(root, props, name="application.properties", files=None, pom=POM):
    write_tree(root, {"pom.xml": pom, "src/main/java/A.java": "class A {}", f"{RES}{name}": props, **(files or {})})
    return quarkus.load(fresh_model(root), "")


def state(q, path, verb="GET"):
    v = quarkus.permission_verdict(q, path, verb)
    return v and v.state


def test_longest_path_exact_and_methods(tmp_path):
    q = load(tmp_path, f"{P}all.paths=/*\n{P}all.policy=authenticated\n{P}pub.paths=/public/*,/health\n{P}pub.policy=permit\n"
                       f"{P}w.paths=/orders\n{P}w.policy=permit\n{P}w.methods=GET,HEAD\n")
    assert [state(q, p) for p in ("/x", "/public/a", "/health", "/orders")] == ["protected", "public", "public", "public"]
    assert state(q, "/orders", "POST") == "protected"          # only listed methods are allowed on that path
    assert quarkus.permission_verdict(load(tmp_path / "n", ""), "/x", "GET") is None


@pytest.mark.parametrize("policy,extra,want", [
    ("deny", "", "protected"), ("adm", "quarkus.http.auth.policy.adm.roles-allowed=admin\n", "protected"),
    ("custom", "", "unknown"), ("${POLICY}", "", "unknown"),
])
def test_policies(tmp_path, policy, extra, want):
    assert state(load(tmp_path, f"{P}a.paths=/a\n{P}a.policy={policy}\n{extra}"), "/a") == want


def test_shared_disabled_and_profiles(tmp_path):
    q = load(tmp_path / "a", f"{P}s.paths=/*\n{P}s.policy=authenticated\n{P}s.shared=true\n{P}p.paths=/p\n{P}p.policy=permit\n")
    assert state(q, "/p") == "protected"
    assert state(load(tmp_path / "b", f"{P}a.paths=/a\n{P}a.policy=deny\n{P}a.enabled=false\n"), "/a") is None
    assert state(load(tmp_path / "c", f"%dev.{P}a.paths=/a\n%dev.{P}a.policy=deny\n"), "/a") is None
    assert state(load(tmp_path / "d", f"%prod,staging.{P}a.paths=/a\n%prod,staging.{P}a.policy=deny\n"), "/a") == "protected"


def test_template_against_literal_is_unknown_when_candidates_disagree(tmp_path):
    q = load(tmp_path, f"{P}a.paths=/items/*\n{P}a.policy=authenticated\n{P}b.paths=/items/open\n{P}b.policy=permit\n")
    assert state(q, "/items/{id}") == "unknown"
    assert state(q, "/items/{id}/x") == "protected"


def test_microprofile_file_quoted_names_and_flags(tmp_path):
    q = load(tmp_path, f'{P}"my.name".paths=/q\n{P}"my.name".policy=deny\nquarkus.security.jaxrs.deny-unannotated-endpoints=true\n',
             "META-INF/microprofile-config.properties")
    assert state(q, "/q") == "protected" and q.deny_unannotated is True and q.present
    assert q.permissions[0].name == "my.name"
    assert load(tmp_path / "b", "quarkus.security.jaxrs.deny-unannotated-endpoints=${X}\n").deny_unannotated is None


def test_defaults_and_root_path(tmp_path):
    q = load(tmp_path / "a", "quarkus.http.root-path=/app\n" f"{P}a.paths=rel\n{P}a.policy=deny\n"
             "quarkus.security.jaxrs.default-roles-allowed=a, b\n")
    assert state(q, "/app/rel") == "protected" and state(q, "/rel") is None
    assert (q.deny_unannotated, q.proactive, q.default_roles, q.reason) == (False, True, ["a", "b"], "")


def test_yaml_forms(tmp_path):
    text = ('quarkus:\n  http:\n    auth:\n      permission:\n        a:\n          paths:\n            - /a\n            - /b/*\n'
            '          policy: deny\n"%dev":\n  quarkus:\n    http:\n      auth:\n        permission:\n          a:\n            policy: permit\n')
    q = load(tmp_path / "y", text, "application.yaml", pom=YAML_POM)
    assert [state(q, "/a"), state(q, "/b/c")] == ["protected", "protected"]
    # without the YAML extension Quarkus does not read the file
    assert state(load(tmp_path / "n", text, "application.yaml"), "/a") == "unknown"
    bad = load(tmp_path / "s", "x: &y 1\n", "application.yaml", files={RES + "application.properties": DENY}, pom=YAML_POM)
    assert state(bad, "/a") == "unknown" and bad.reason


@pytest.mark.parametrize("extra", [
    f"%prod.{P}a.policy=permit\n%prod,x.{P}a.policy=deny\n",   # two profiled definitions
    f"%staging.{P}a.policy=permit\n",                           # a profile that may be production
    f"%production.{P}a.enabled=false\n",
    f"{P}a.enabled=${{ON:false}}\n",
    f"{P}a.enabled=yes\n",
    f"{P}a.methods=get\n",
    f"{P}a.applies-to=jaxrs\n",
    f"{P}a.Policy=permit\n",
    f"{P}a.methods[0]=GET\n{P}a.methods[0]=POST\n",
])
def test_uncertain_permission_is_unknown(tmp_path, extra):
    q = load(tmp_path, DENY + extra)
    assert state(q, "/a") == "unknown", extra
    assert not q.permissions[0].resolved and q.permissions[0].reason


@pytest.mark.parametrize("files", [
    {"docker-compose.yml": "environment:\n  QUARKUS_HTTP_AUTH_PERMISSION_A_POLICY: permit\n"},
    {".env": "QUARKUS_HTTP_AUTH_PERMISSION_A_ENABLED=false\n"},
    {"src/main/docker/Dockerfile.jvm": "ENV JAVA_OPTS=-Dquarkus.http.auth.permission.a.policy=permit\n"},
    {"Dockerfile": "ENV QUARKUS_PROFILE=live\n"},
    {"src/main/java/S.java": "class S implements org.eclipse.microprofile.config.spi.ConfigSource {}"},
    {"src/main/java/S.java": "import io.quarkus.vertx.http.security.HttpSecurity;\nclass S { void c(HttpSecurity h) {} }"},
    {RES + "META-INF/services/io.smallrye.config.ConfigSourceFactory": "com.example.F\n"},
    {RES + "application-prod.properties": "quarkus.config.locations=/etc/app.properties\n"},
])
def test_outside_sources_make_the_unit_unknown(tmp_path, files):
    q = load(tmp_path, DENY, files=files)
    assert state(q, "/a") == "unknown" and q.reason and q.deny_unannotated is None, files


def test_a_file_outside_the_whitelist_unsettles_what_it_sets(tmp_path):
    q = load(tmp_path, DENY, files={"config/application.properties": f"{P}a.policy=permit\n"})
    assert state(q, "/a") == "unknown" and not q.permissions[0].resolved


def test_dev_only_sources_and_comments_change_nothing(tmp_path):
    q = load(tmp_path, DENY, files={RES + "application-dev.properties": f"{P}a.policy=permit\n",
                                    "src/main/java/S.java": "class S {} // ConfigSource\n",
                                    "src/test/java/T.java": "class T implements ConfigSource {}"})
    assert state(q, "/a") == "protected" and q.reason == ""


@pytest.mark.parametrize("paths", ["/p*", "/p/*/x", "/p/", "//p", "${P}", "/p/{id}"])
def test_unreadable_paths_match_as_far_as_they_can(tmp_path, paths):
    q = load(tmp_path, ALL + f"{P}u.paths={paths}\n{P}u.policy=permit\n")
    assert state(q, "/p/1/x") == "unknown", paths


def test_method_edges(tmp_path):
    q = load(tmp_path / "a", f"{P}g.paths=/a\n{P}g.policy=deny\n{P}g.methods=GET\n{P}o.paths=/a\n{P}o.policy=permit\n")
    assert state(q, "/a", "GET") == "unknown"   # HEAD reaches the same handler and is permitted
    assert state(q, "/a", "POST") == "public"
    q = load(tmp_path / "b", f"{P}s.paths=/a\n{P}s.policy=permit\n{P}s.shared=true\n{P}s.methods=GET\n")
    assert state(q, "/a", "POST") == "unknown"


def test_route_patterns_and_not_quarkus(tmp_path):
    q = load(tmp_path / "a", f"{P}a.paths=/f/*\n{P}a.policy=deny\n{P}b.paths=/f/x/y\n{P}b.policy=permit\n")
    for path in ("/f/*", "/f/{p:.+}", "<unresolved>"):
        assert state(q, path) == "unknown", path
    write_tree(tmp_path / "s", {"pom.xml": "<project/>", RES + "application.properties": DENY})
    q = quarkus.load(fresh_model(tmp_path / "s"), "")
    assert not q.present and state(q, "/a") is None


NOT_ENFORCED = "no security extension is shown to be present; Quarkus does not enforce HTTP permissions without one"


@pytest.mark.parametrize("artifact", [
    "quarkus-security", "quarkus-oidc", "quarkus-smallrye-jwt", "quarkus-elytron-security-properties-file",
    "quarkus-elytron-security-jdbc", "quarkus-elytron-security-ldap", "quarkus-elytron-security-oauth2",
    "quarkus-security-jpa", "quarkus-security-jpa-reactive", "quarkus-security-webauthn",
    "quarkus-keycloak-authorization",
])
def test_each_security_extension_enforces(tmp_path, artifact):
    q = load(tmp_path, DENY, pom=pom_of(dep("quarkus-rest"), dep(artifact, "<scope>runtime</scope>")))
    assert state(q, "/a") == "protected"


@pytest.mark.parametrize("pom", [
    BARE_POM,
    pom_of(dep("quarkus-rest"), dep("quarkus-oidc-client")),
    pom_of(dep("quarkus-rest"), dep("quarkus-smallrye-jwt-build")),
    pom_of(dep("quarkus-rest"), dep("quarkus-test-security", "<scope>test</scope>")),
    pom_of(dep("quarkus-rest"), dep("quarkus-test-security")),
    pom_of(dep("quarkus-rest"), dep("quarkus-oidc", "<scope>test</scope>")),
    pom_of(dep("quarkus-rest"), dep("quarkus-oidc", "<scope>provided</scope>")),
    pom_of(dep("quarkus-rest"), dep("quarkus-oidc", "<optional>true</optional>")),
    pom_of(dep("quarkus-rest"), dep("quarkus-oidc"), dep("quarkus-oidc", "<scope>provided</scope>")),
    pom_of(dep("quarkus-rest"), dep("quarkus-oidc", group="com.example")),
    pom_of(dep("quarkus-rest"),
           rest=f"<profiles><profile><id>s</id><dependencies>{dep('quarkus-oidc')}</dependencies></profile></profiles>"),
    pom_of(dep("quarkus-rest"), dep("quarkus-oidc", "<exclusions><exclusion><groupId>io.quarkus</groupId>"
                                    "<artifactId>quarkus-security</artifactId></exclusion></exclusions>")),
    pom_of(dep("quarkus-rest"), dep("quarkus-oidc", "<exclusions><exclusion><groupId>*</groupId>"
                                    "<artifactId>*</artifactId></exclusion></exclusions>")),
])
def test_without_a_certain_security_extension_nothing_reads_protected(tmp_path, pom):
    props = (DENY + "quarkus.security.jaxrs.deny-unannotated-endpoints=true\n"
             "quarkus.security.jaxrs.default-roles-allowed=admin\n"
             f"{P}o.paths=/o\n{P}o.policy=permit\n")
    q = load(tmp_path, props, pom=pom)
    v = quarkus.permission_verdict(q, "/a", "GET")
    assert (v.state, v.reason) == ("unknown", NOT_ENFORCED), pom
    assert (q.deny_unannotated, q.default_roles, q.proactive) == (None, [], None)
    assert state(q, "/o") == "public" and state(q, "/nothing") is None


@pytest.mark.parametrize("script,want", [
    ("implementation 'io.quarkus:quarkus-oidc'", "protected"),
    ("compileOnly 'io.quarkus:quarkus-oidc'", "unknown"),
    ("testImplementation 'io.quarkus:quarkus-oidc'", "unknown"),
    ("implementation 'io.quarkus:quarkus-oidc'\n}\nconfigurations.all { exclude group: 'io.quarkus', module: 'quarkus-security'", "unknown"),
])
def test_gradle_security_configurations(tmp_path, script, want):
    build = f"plugins {{ id 'java' }}\ndependencies {{\n implementation 'io.quarkus:quarkus-rest'\n {script}\n}}\n"
    write_tree(tmp_path, {"build.gradle": build, "src/main/java/A.java": "class A {}", f"{RES}application.properties": DENY})
    assert state(quarkus.load(fresh_model(tmp_path), ""), "/a") == want


@pytest.mark.parametrize("source", [
    'import org.eclipse.microprofile.config.inject.ConfigProperties;\n@ConfigProperties(prefix="server")\nclass S {}',
    "class S { @Inject @ConfigProperties S2 cfg; }",
    '@ConfigMapping(prefix="server") interface S { String host(); }',
])
def test_config_binding_annotations_add_no_source(tmp_path, source):
    q = load(tmp_path, DENY, files={"src/main/java/S.java": source})
    assert state(q, "/a") == "protected" and q.reason == ""


@pytest.mark.parametrize("name,text", [
    (".env", f"{P}a.enabled=false\n"),
    (".env", "export %prod.quarkus.http.auth.permission.a.policy=permit\n"),
    (".env", "quarkus_http_auth_permission_a_enabled=false\n"),
    (".env", "quarkus.http.auth.proactive=false\n"),
    ("local.env", "_PROD_QUARKUS_HTTP_AUTH_PERMISSION_A_POLICY=permit\n"),
])
def test_env_file_overrides(tmp_path, name, text):
    q = load(tmp_path, DENY, files={name: text})
    assert state(q, "/a") == "unknown" and q.reason, text


@pytest.mark.parametrize("files", [
    {RES + "application.properties": DENY + "mp.config.profile=staging\n"},
    {RES + "META-INF/microprofile-config.properties": "mp.config.profile=staging\n"},
    {".env": "mp.config.profile=staging\n"},
    {".env": "MP_CONFIG_PROFILE=staging\n"},
    {".env": "quarkus.profile=staging\n"},
    {"Dockerfile": "ENV MP_CONFIG_PROFILE=live\n"},
    {"Dockerfile": "ENV QUARKUS_PROFILE=live\n"},
    {"run.sh": "java -Dmp.config.profile=qa -jar app.jar\n"},
    {"src/main/java/S.java": 'class S { void m() { System.setProperty("mp.config.profile", "qa"); } }'},
])
def test_another_active_profile_is_unknown(tmp_path, files):
    write_tree(tmp_path, {"pom.xml": POM, "src/main/java/A.java": "class A {}", RES + "application.properties": DENY, **files})
    assert state(quarkus.load(fresh_model(tmp_path), ""), "/a") == "unknown", files


@pytest.mark.parametrize("files", [
    {RES + "application.properties": DENY + "mp.config.profile=prod\n"},
    {".env": "MP_CONFIG_PROFILE=prod\nquarkus.profile=prod\n"},
    {"Dockerfile": "ENV QUARKUS_PROFILE=prod\n"},
])
def test_the_prod_profile_changes_nothing(tmp_path, files):
    write_tree(tmp_path, {"pom.xml": POM, "src/main/java/A.java": "class A {}", RES + "application.properties": DENY, **files})
    assert state(quarkus.load(fresh_model(tmp_path), ""), "/a") == "protected", files


def test_a_child_that_narrows_the_extension_to_test_scope(tmp_path):
    parent = ("<project><groupId>com.example</groupId><artifactId>p</artifactId><packaging>pom</packaging>"
              f"<modules><module>app</module></modules><dependencies>{dep('quarkus-oidc')}</dependencies></project>")
    head = "<parent><groupId>com.example</groupId><artifactId>p</artifactId></parent><artifactId>app</artifactId>"
    child = f"<project>{head}<dependencies>{dep('quarkus-rest')}{dep('quarkus-oidc', '<scope>test</scope>')}</dependencies></project>"
    write_tree(tmp_path, {"pom.xml": parent, "app/pom.xml": child, "app/src/main/java/A.java": "class A {}",
                          f"app/{RES}application.properties": DENY})
    assert state(quarkus.load(fresh_model(tmp_path), "app"), "/a") == "unknown"
