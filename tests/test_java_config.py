from javaengine_util import write_tree, fresh_model

A = "src/main/java/A.java"
RES = "src/main/resources/"


def _cfg(tmp_path, files):
    write_tree(tmp_path, {A: "class A {}", **files})
    return fresh_model(tmp_path).config_for(A)


def test_properties_yaml_profiles_and_relaxed_binding(tmp_path):
    write_tree(tmp_path, {
        "src/main/java/A.java": "class A {}",
        "src/main/resources/application.properties": "server.servlet.context-path=/app\n",
        "src/main/resources/application-prod.yml": "server:\n  servlet:\n    context-path: /prod\n",
        "src/main/resources/application-dev.yml": "debug: true\n",
        "src/main/resources/application.yml": ("management:\n  endpoints:\n    web:\n      exposure:\n"
                                              "        include:\n          - health\n          - env\n"
                                              "---\nspring:\n  config:\n    activate:\n      on-profile: dev\n"
                                              "spring.h2.console.enabled: true\n"),
    })
    c = fresh_model(tmp_path).config_for("src/main/java/A.java")
    v = c.get("SERVER_SERVLET_CONTEXTPATH".replace("_", "."))
    assert v.value == "/prod" and v.profile == "prod" and v.file.endswith("application-prod.yml")
    assert c.get("debug") is None and c.all_values("debug")[0].profile == "dev"
    assert c.get("management.endpoints.web.exposure.include[1]").value == "env"
    assert c.get("spring.h2.console.enabled") is None
    assert c.all_values("spring.h2.console.enabled")[0].profile == "dev"


def test_quarkus_profile_prefixes(tmp_path):
    write_tree(tmp_path, {"src/main/java/A.java": "class A {}",
                          "src/main/resources/application.properties":
                              "quarkus.http.cors=false\n%prod.quarkus.http.cors=true\n%dev.quarkus.http.cors=false\n"})
    c = fresh_model(tmp_path).config_for("src/main/java/A.java")
    assert c.get("quarkus.http.cors").value == "true"
    assert len(c.all_values("quarkus.http.cors")) == 3


def test_unsupported_yaml_is_noted_not_silently_dropped(tmp_path):
    write_tree(tmp_path, {"src/main/java/A.java": "class A {}",
                          "src/main/resources/application.yml": "base: &b\n  x: 1\nother: *b\n"})
    model = fresh_model(tmp_path)
    c = model.config_for("src/main/java/A.java")
    assert any("application.yml" in n for n in c.notes)
    model.config_for("src/main/java/A.java")
    assert sum("application.yml" in n for n in model.notes) == 1


def test_line_numbers_point_at_the_value(tmp_path):
    write_tree(tmp_path, {"src/main/java/A.java": "class A {}",
                          "src/main/resources/application.yml": "a:\n  b: 1\n  c: 2\n"})
    assert fresh_model(tmp_path).config_for("src/main/java/A.java").get("a.c").line == 3


def test_properties_syntax(tmp_path):
    c = _cfg(tmp_path, {RES + "application.properties": (
        "# comment\n! other\na.b : 1\nc.d 2\ne=long\\\n   value\nf.g=\"q\"\nh_i-j=x\n")})
    assert c.get("a.b").value == "1" and c.get("a.b").line == 3
    assert c.get("c.d").value == "2"
    assert c.get("e").value == "longvalue"
    assert c.get("f.g").value == '"q"'
    assert c.get("hij").value == "x"


def test_yaml_lists_of_mappings_quotes_blocks_and_flow(tmp_path):
    c = _cfg(tmp_path, {RES + "application.yaml": (
        "items:\n  - name: a   # trailing\n    port: 1\n  - name: 'it''s'\n    port: \"2\"\n"
        "text: |\n  line1\n  line2\nfold: >\n  x\n  y\nflow: [a, 'b']\nm: {k: v, n: 2}\n"
        "pw: \"p#1\"\nempty:\nurl: jdbc:h2:mem:db\n")})
    assert c.get("items[0].name").value == "a"
    assert c.get("items[1].name").value == "it's" and c.get("items[1].port").value == "2"
    assert c.get("text").value == "line1\nline2" and c.get("fold").value == "x y"
    assert c.get("flow[1]").value == "b" and c.get("m.n").value == "2"
    assert c.get("pw").value == "p#1" and c.get("empty").value == ""
    assert c.get("url").value == "jdbc:h2:mem:db"
    assert c.get("items[1].port").line == 5


def test_multi_line_flow_skips_document_but_keeps_others(tmp_path):
    c = _cfg(tmp_path, {RES + "application.yml": "ok: 1\n---\nbad: [a,\n  b]\n"})
    assert c.get("ok").value == "1" and c.get("bad") is None
    assert any("application.yml:3" in n for n in c.notes)


def test_properties_beats_yml_and_locations(tmp_path):
    c = _cfg(tmp_path, {RES + "application.yml": "k: yml\nonly: y\n",
                        RES + "application.properties": "k=props\n",
                        RES + "config/application.properties": "z=cfg\n",
                        "config/application.properties": "z=outer\n",
                        RES + "application-production.properties": "p=prod\n",
                        RES + "application-local.properties": "p=local\n"})
    assert c.get("k").value == "props" and c.get("only").value == "y"
    assert c.get("z").value == "outer"
    assert c.get("p").value == "prod" and len(c.all_values("p")) == 2


def test_profile_document_and_keys(tmp_path):
    c = _cfg(tmp_path, {RES + "application.yml": (
        "a: base\n---\nspring.profiles: prod\na: prod\n---\nspring.profiles: dev\na: dev\n")})
    assert c.get("a").value == "prod"
    assert [v.profile for v in c.all_values("a")] == [None, "dev", "prod"]
    assert c.keys("a") == ["a"] and "spring.profiles" in c.keys("spring")


def test_config_is_per_module(tmp_path):
    write_tree(tmp_path, {
        "pom.xml": "<project><modules><module>m</module></modules></project>",
        "m/pom.xml": "<project/>", "m/src/main/java/B.java": "class B {}",
        "m/src/main/resources/application.properties": "x=1\n",
        "application.properties": "x=root\n"})
    model = fresh_model(tmp_path)
    assert model.config_for("m/src/main/java/B.java").get("x").value == "1"
    assert model.config_for("m/src/main/java/B.java") is model.config_for("m/src/main/java/B.java")
    assert model.config_for("Other.java").get("x").value == "root"


def test_profile_expressions_evaluated_against_production(tmp_path):
    cases = {"on-profile: '!dev'": "doc", "on-profile: '!prod'": "base",
             "on-profile: dev | prod": "doc", "on-profile: prod & eu": "base",
             "on-profile: dev, prod": "doc", "on-profile: (dev | prod) & !test": "doc"}
    for i, (line, want) in enumerate(cases.items()):
        d = tmp_path / str(i)
        d.mkdir()
        text = "a: base\n---\nspring.config.activate." + line + "\na: doc\n"
        c = _cfg(d, {RES + "application.yml": text})
        assert c.get("a").value == want, line
    c = fresh_model(tmp_path / "0").config_for(A)
    assert c.all_values("a")[1].profile == "!dev"


def test_list_valued_activation_key(tmp_path):
    c = _cfg(tmp_path, {RES + "application.yml": (
        "a: base\n---\nspring:\n  config:\n    activate:\n      on-profile:\n        - dev\n        - test\n"
        "a: doc\n---\nspring.profiles: [dev]\nb: x\n")})
    assert c.get("a").value == "base" and c.get("b") is None


def test_bom_is_stripped(tmp_path):
    write_tree(tmp_path, {A: "class A {}"})
    (tmp_path / "src/main/resources").mkdir(parents=True, exist_ok=True)
    (tmp_path / RES / "application.properties").write_bytes(b"\xef\xbb\xbfserver.port=1\n")
    (tmp_path / RES / "application.yml").write_bytes(b"\xef\xbb\xbfy:\n  z: 2\n")
    c = fresh_model(tmp_path).config_for(A)
    assert c.get("server.port").value == "1" and c.get("y.z").value == "2"


def test_multi_document_properties(tmp_path):
    c = _cfg(tmp_path, {RES + "application.properties": (
        "a=base\n#---\nspring.config.activate.on-profile=dev\na=dev\n"
        "!---\nspring.config.activate.on-profile=!dev\nb=1\n")})
    assert c.get("a").value == "base" and c.get("b").value == "1" and c.get("b").line == 7
    assert [v.value for v in c.all_values("a")] == ["base", "dev"]


def test_get_list_block_flow_and_scalar_agree(tmp_path):
    forms = {"application.yml": "m:\n  inc:\n    - health\n    - env\n",
             "application.yaml": "m:\n  inc: [health, env]\n",
             "application.properties": "m.inc=health, env\n",
             "config/application.properties": "m.inc[0]=health\nm.inc[1]=env\n"}
    for i, (name, text) in enumerate(forms.items()):
        d = tmp_path / str(i)
        d.mkdir()
        c = _cfg(d, {RES + name: text})
        items = c.get_list("m.inc")
        assert [v.value for v in items] == ["health", "env"], name
        assert all(v.file.endswith(name) and v.line >= 1 for v in items)
    assert c.get_list("absent") is None


def test_get_list_prod_replaces_and_ignores_dev(tmp_path):
    c = _cfg(tmp_path, {RES + "application.yml": "m:\n  inc: [a, b, c]\n",
                        RES + "application-prod.properties": "m.inc=x\n",
                        RES + "application-dev.properties": "m.inc=y\n"})
    assert [v.value for v in c.get_list("m.inc")] == ["x"]
    assert c.get_list("m.inc")[0].profile == "prod"
