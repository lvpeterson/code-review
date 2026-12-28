import pytest
from javaengine_util import write_tree, fresh_model
from checks.javaengine import quarkus

POM = "<project><dependencies><dependency><groupId>io.quarkus</groupId><artifactId>quarkus-rest</artifactId></dependency></dependencies></project>"
YAML_POM = POM.replace("</dependencies>", "<dependency><groupId>io.quarkus</groupId><artifactId>quarkus-config-yaml</artifactId></dependency></dependencies>")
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
