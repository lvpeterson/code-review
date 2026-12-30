"""JAVA-SSRF-001 with a base URL that comes from configuration: request input in the path or query
only is review, never certain."""
from __future__ import annotations

import pytest

from checks.javaengine import rules_taint
from languages.java import engine_analyzers as E
from tests.javaengine_util import fresh_model, write_tree

SRC = "src/main/java/com/example/"
IMPORTS = ("package com.example;\nimport java.net.*;\nimport java.net.http.*;\nimport java.util.*;\n"
           "import org.apache.hc.client5.http.classic.methods.*;\n"
           "import okhttp3.Request;\nimport okhttp3.HttpUrl;\n"
           "import org.springframework.beans.factory.annotation.Value;\n"
           "import org.springframework.core.env.Environment;\n"
           "import org.springframework.http.HttpMethod;\n"
           "import org.springframework.web.client.RestTemplate;\n"
           "import org.springframework.web.client.RestClient;\n"
           "import org.springframework.web.reactive.function.client.WebClient;\n"
           "import org.springframework.web.util.UriComponentsBuilder;\n"
           "import org.springframework.web.bind.annotation.*;\n")
FIELDS = ('  @Value("${api.url}") private String base;\n'
          '  private final String host;\n'
          '  private final RestTemplate rest = new RestTemplate();\n'
          '  private WebClient web; private RestClient rc; private HttpClient http;\n'
          '  private Environment env; private ApiProperties props;\n'
          '  C(@Value("${api.host}") String host) { this.host = host; }\n')
PROPS = ("package com.example;\n"
         "import org.springframework.boot.context.properties.ConfigurationProperties;\n"
         '@ConfigurationProperties("api")\npublic class ApiProperties {\n'
         "  private String url;\n  public String getUrl() { return url; }\n"
         "  public void setUrl(String url) { this.url = url; }\n}\n")
OTHER = ('package com.example;\npublic final class Urls {\n'
         '  public static final String API = System.getenv("API");\n'
         '  public static final String PUBLIC = "https://api.example.com";\n}\n')
FEIGN = ("package com.example;\nimport org.springframework.cloud.openfeign.FeignClient;\n"
         "import org.springframework.web.bind.annotation.*;\n"
         '@FeignClient(name = "users", url = "${api.url}")\npublic interface Users {\n'
         '  @GetMapping("/users/{id}") String get(@PathVariable("id") String id);\n'
         '  @GetMapping("/users") String find(@RequestParam("q") String q);\n}\n')


def check(tmp_path, body, members="", extra=None):
    text = (IMPORTS + "@RestController\npublic class C {\n" + FIELDS +
            '  @GetMapping("/a") void a(@RequestParam String q, @RequestParam String id) throws Exception {\n    '
            + body + "\n  }\n" + members + "}\n")
    files = {SRC + "C.java": text, SRC + "ApiProperties.java": PROPS, SRC + "Urls.java": OTHER}
    files.update(extra or {})
    write_tree(tmp_path, files)
    model = fresh_model(tmp_path)
    return [f for f in rules_taint.check(model, E._discover(model)) if f.check_id == "JAVA-SSRF-001"]


@pytest.mark.parametrize("body", [
    'rest.getForObject(base + "/users/" + id, String.class);',
    'rest.exchange(base + "/users?q=" + q, HttpMethod.GET, null, String.class);',
    'rest.getForObject(host + "/users/" + id, String.class);',
    'rest.getForObject("https://" + host + "/users/" + id, String.class);',
    'rest.getForObject(base + "?q=" + q, String.class);',
    "rest.getForObject(base + '/' + id, String.class);",
    'String url = base + "/users/" + id; rest.getForObject(url, String.class);',
    'String url = base; url += "/users/" + id; rest.getForObject(url, String.class);',
    'rest.getForObject(String.format("%s/users/%s", base, id), String.class);',
    'rest.getForObject(base.concat("/users/").concat(id), String.class);',
    'rest.getForObject(env.getProperty("api.url") + "/users/" + id, String.class);',
    'rest.getForObject(env.getRequiredProperty("api.url") + "/users/" + id, String.class);',
    'rest.getForObject(props.getUrl() + "/users/" + id, String.class);',
    'rest.getForObject(Urls.API + "/users/" + id, String.class);',
    'rest.getForObject(Urls.PUBLIC + "/users/" + id, String.class);',
    'String b = base; if (b == null) b = "https://api.example.com"; rest.getForObject(b + "/x/" + id, String.class);',
    'WebClient.builder().baseUrl(base).build().get().uri("/x/{id}", id).retrieve();',
    'WebClient.create(base).get().uri("/x/" + id).retrieve();',
    'web.post().uri("/search?q=" + q).retrieve();',
    'String path = "/x/" + id; web.get().uri(path).retrieve();',
    'RestClient.builder().baseUrl(base).build().get().uri("/x/{id}", id).retrieve();',
    'rc.get().uri("/x/" + id).retrieve();',
    'rc.get().uri(base + "/x/" + id).retrieve();',
    'http.send(HttpRequest.newBuilder().uri(URI.create(base + "/x/" + id)).build(), null);',
    'HttpRequest.newBuilder(URI.create(base + "/x?q=" + q)).build();',
    'new HttpGet(base + "/x?id=" + id);',
    'new Request.Builder().url(base + "/x/" + id).build();',
    'new Request.Builder().url(HttpUrl.parse(base + "/x").newBuilder().addQueryParameter("q", q).build()).build();',
    'rest.getForObject(UriComponentsBuilder.fromUriString(base).path("/x").queryParam("q", q).toUriString(), '
    "String.class);",
    'rest.getForObject(UriComponentsBuilder.fromHttpUrl(base).path(id).build().toUri(), String.class);',
    'UriComponentsBuilder b = UriComponentsBuilder.fromUriString(base); b.path("/x"); b.queryParam("q", q); '
    "rest.getForObject(b.toUriString(), String.class);",
    'rest.getForObject(base + "/x/{id}", String.class, id);',
])
def test_configured_base_is_not_certain(tmp_path, body):
    found = check(tmp_path, body)
    assert [f.confidence for f in found if f.confidence != "REVIEW"] == [], [f.description for f in found]


@pytest.mark.parametrize("body", [
    "users.get(id);",
    "users.find(q);",
])
def test_feign_client_with_configured_url_is_not_certain(tmp_path, body):
    found = check(tmp_path, body, members="  private Users users;\n", extra={SRC + "Users.java": FEIGN})
    assert [f.confidence for f in found if f.confidence != "REVIEW"] == [], [f.description for f in found]


@pytest.mark.parametrize("body", [
    'rest.getForObject(base + "/users/" + id, String.class);',
    'rest.getForObject("https://" + host + "/users/" + id, String.class);',
    'rest.getForObject(env.getProperty("api.url") + "/users/" + id, String.class);',
    'rest.getForObject(props.getUrl() + "/users/" + id, String.class);',
    'rest.getForObject(Urls.API + "?q=" + q, String.class);',
    'rest.getForObject(url(id), String.class);',
])
def test_configured_base_is_review_with_the_reason(tmp_path, body):
    found = check(tmp_path, body, members='  String url(String x) { return base + "/u/" + x; }\n')
    assert [(f.severity, f.confidence) for f in found] == [("high", "REVIEW")], [f.description for f in found]
    assert "the host comes from configuration; the request controls the path or query" in found[0].description


@pytest.mark.parametrize("body", [
    "rest.getForObject(base + q, String.class);",
    "rest.getForObject(host + id, String.class);",
    'rest.getForObject("https://" + host + q, String.class);',
    "rest.getForObject(base.concat(q), String.class);",
    'rest.getForObject(String.format("%s%s", base, q), String.class);',
    'rest.getForObject(env.getProperty("api.url") + q, String.class);',
    "rest.getForObject(props.getUrl() + q, String.class);",
    "rest.getForObject(Urls.API + q, String.class);",
    "new HttpGet(base + q);",
    'String url = base; url += q; rest.getForObject(url, String.class);',
])
def test_input_directly_after_a_configured_base_is_certain(tmp_path, body):
    found = check(tmp_path, body)
    assert [(f.severity, f.confidence) for f in found] == [("high", None)], [f.description for f in found]
    assert "if the configured base has no trailing slash, the input can change the host" in found[0].description


@pytest.mark.parametrize("body", [
    'rest.getForObject(q + "/users", String.class);',
    'rest.getForObject(q + base, String.class);',
    'rest.getForObject(base + ".example.net/" + q, String.class);',
    'rest.getForObject(base + "users/" + q, String.class);',
    'rest.getForObject("https://api." + q + "/x", String.class);',
    'rest.getForObject(env.getProperty("api.url", q) + "/x", String.class);',
    "web.get().uri(q).retrieve();",
    'web.get().uri("/" + q).retrieve();',
    'web.get().uri("//" + q).retrieve();',
    "WebClient.create(base).get().uri(q).retrieve();",
    'String b = base; if (id.isEmpty()) b = q; rest.getForObject(b + "/x", String.class);',
    'String b = q; if (id.isEmpty()) b = base; rest.getForObject(b + "/x", String.class);',
    'get(q, id);',
])
def test_request_first_is_certain(tmp_path, body):
    found = check(tmp_path, body,
                  members='  void get(String b, String i) { rest.getForObject(b + "/x/" + i, String.class); }\n')
    assert [(f.severity, f.confidence) for f in found] == [("high", None)], [f.description for f in found]


@pytest.mark.parametrize("members", [
    '  @PostMapping("/b") void b(@RequestParam String v) { this.base = v; }\n',
    '  @PostMapping("/b") void b(@RequestParam String v) { store(v); }\n  void store(String s) { base = s; }\n',
])
def test_request_written_base_is_certain(tmp_path, members):
    found = check(tmp_path, 'rest.getForObject(base + "/users/" + id, String.class);', members=members)
    assert [(f.severity, f.confidence) for f in found] == [("high", None)], [f.description for f in found]


def test_request_written_property_is_certain(tmp_path):
    found = check(tmp_path, 'props.setUrl(q); rest.getForObject(props.getUrl() + "/users/" + id, String.class);')
    assert [(f.severity, f.confidence) for f in found] == [("high", None)], [f.description for f in found]


def test_field_of_a_request_object_is_not_a_configured_base(tmp_path):
    dto = ("package com.example;\npublic class Target {\n  private String url;\n"
           '  public String endpoint(String s) { return url + "/x/" + s; }\n}\n')
    members = ('  @PostMapping("/t") void t(@RequestBody Target target) {\n'
               '    rest.getForObject(target.endpoint("a"), String.class);\n  }\n')
    found = check(tmp_path, "", members=members, extra={SRC + "Target.java": dto})
    assert [(f.severity, f.confidence) for f in found] == [("high", None)], [f.description for f in found]
