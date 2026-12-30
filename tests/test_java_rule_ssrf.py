"""JAVA-SSRF-001: URL sinks, the fixed-host review rule and the host allowlist guard."""
from __future__ import annotations

import pytest

from checks.javaengine import rules_taint
from languages.java import engine_analyzers as E
from tests.javaengine_util import fresh_model, write_tree

SRC = "src/main/java/com/example/"
HEAD = ("package com.example;\nimport java.net.*;\nimport java.net.http.*;\nimport java.util.*;\n"
        "import org.apache.hc.client5.http.classic.methods.*;\n"
        "import org.apache.hc.core5.http.io.support.ClassicRequestBuilder;\n"
        "import okhttp3.Request;\n"
        "import jakarta.ws.rs.client.*;\n"
        "import org.springframework.web.client.RestTemplate;\n"
        "import org.springframework.web.reactive.function.client.WebClient;\n"
        "import org.springframework.web.util.UriComponentsBuilder;\n"
        "import org.springframework.web.bind.annotation.*;\n")
FIELDS = ('  private static final Set<String> ALLOWED = Set.of("api.example.com", "files.example.com");\n'
          '  private static final String BASE = "https://api.example.com/";\n'
          '  private final RestTemplate rest = new RestTemplate();\n'
          '  private WebClient web; private Client jax;\n')


def check(tmp_path, body, members="", fields=FIELDS):
    text = (HEAD + "@RestController\npublic class C {\n" + fields +
            '  @GetMapping("/a") void a(@RequestParam String q, @RequestParam String other) throws Exception {\n    '
            + body + "\n  }\n" + members + "}\n")
    write_tree(tmp_path, {SRC + "C.java": text})
    model = fresh_model(tmp_path)
    return [f for f in rules_taint.check(model, E._discover(model)) if f.check_id == "JAVA-SSRF-001"]


def reported(tmp_path, body, **kw):
    found = check(tmp_path, body, **kw)
    assert [(f.severity, f.confidence) for f in found] == [("high", None)], [f.description for f in found]
    return found[0]


def review(tmp_path, body, **kw):
    found = check(tmp_path, body, **kw)
    assert [(f.severity, f.confidence) for f in found] == [("high", "REVIEW")], [f.description for f in found]
    return found[0]


def silent(tmp_path, body, **kw):
    assert [f.description for f in check(tmp_path, body, **kw)] == []


@pytest.mark.parametrize("body,call", [
    ("rest.getForObject(q, String.class);", "RestTemplate.getForObject"),
    ('rest.getForEntity("http://" + q + "/health", String.class);', "RestTemplate.getForEntity"),
    ('rest.postForObject("http://" + q, "body", String.class);', "RestTemplate.postForObject"),
])
def test_resttemplate_concat_url(tmp_path, body, call):
    assert reported(tmp_path, body).title == "Server-side request forgery via " + call


@pytest.mark.parametrize("body", [
    "web.get().uri(q).retrieve();",
    "WebClient.create(q);",
    "WebClient.builder().baseUrl(q).build();",
])
def test_webclient_uri(tmp_path, body):
    reported(tmp_path, body)


@pytest.mark.parametrize("body", [
    "new URL(q).openConnection();",
    "URL u = new URL(q); u.openStream();",
    "URI.create(q).toURL().openStream();",
    'new URL("http://" + q).getContent();',
])
def test_url_open_connection(tmp_path, body):
    reported(tmp_path, body)


def test_url_alone_is_not_a_sink(tmp_path):
    silent(tmp_path, "URL u = new URL(q); URI v = URI.create(q); URI w = new URI(q);")


@pytest.mark.parametrize("body", [
    "HttpRequest.newBuilder(URI.create(q)).build();",
    "HttpRequest.newBuilder().uri(new URI(q)).build();",
    "new HttpGet(q);",
    "new HttpPost(URI.create(q));",
    "ClassicRequestBuilder.get(q).build();",
    "new Request.Builder().url(q).build();",
    "jax.target(q).request();",
    "rest.getForObject(UriComponentsBuilder.fromHttpUrl(q).build().toUri(), String.class);",
])
def test_other_clients(tmp_path, body):
    reported(tmp_path, body)


GUARD = "URI u = URI.create(q); if (!ALLOWED.contains(u.getHost())) { throw new IllegalStateException(); } "


@pytest.mark.parametrize("body", [
    GUARD + "rest.getForObject(u, String.class);",
    GUARD + "rest.getForObject(u.toString(), String.class);",
    GUARD + "u.toURL().openStream();",
    GUARD + "rest.getForObject(URI.create(u.toString()), String.class);",
    "URI u = URI.create(q); if (!ALLOWED.contains(u.getHost())) return; rest.getForObject(u, String.class);",
    "URI u = URI.create(q); if (ALLOWED.contains(u.getHost())) { rest.getForObject(u, String.class); }",
    'URI u = URI.create(q); if (!"a.example.com".equals(u.getHost())) return; rest.getForObject(u, String.class);',
    'URI u = URI.create(q); if (u.getHost().equalsIgnoreCase("a.example.com")) { rest.getForObject(u, String.class); }',
    'URL u = new URL(q); if (!u.getHost().equals("a.example.com")) return; u.openStream();',
    'List<String> ok = List.of("a.example.com"); URI u = URI.create(q); if (!ok.contains(u.getHost())) return; '
    "rest.getForObject(u, String.class);",
])
def test_host_allowlist_cleans(tmp_path, body):
    silent(tmp_path, body)


def test_host_allowlist_in_map_field(tmp_path):
    silent(tmp_path, "URI u = URI.create(q); if (!HOSTS.containsKey(u.getHost())) return; "
                     "rest.getForObject(u, String.class);",
           fields=FIELDS + '  private static final Map<String, String> HOSTS = Map.of("a.example.com", "x");\n')


@pytest.mark.parametrize("body", [
    'URI u = URI.create(q); if (!"https".equals(u.getScheme())) return; rest.getForObject(u, String.class);',
    "URI u = URI.create(q); if (u.getPort() != 443) return; rest.getForObject(u, String.class);",
    'if (!q.startsWith("https://")) return; rest.getForObject(q, String.class);',
    'URI u = URI.create(q); if (!u.getHost().endsWith("example.com")) return; rest.getForObject(u, String.class);',
    "URI u = URI.create(q); if (!ALLOWED.contains(u.getHost())) { log(); } rest.getForObject(u, String.class);",
    "URI u = URI.create(q); if (u.getHost() == null || !ALLOWED.contains(u.getHost())) return; "
    "rest.getForObject(u, String.class);",
    # another value than the checked one
    "URI u = URI.create(other); if (!ALLOWED.contains(u.getHost())) return; rest.getForObject(q, String.class);",
    GUARD + "rest.getForObject(q, String.class);",
    GUARD + "u = URI.create(q); rest.getForObject(u, String.class);",
    GUARD + "rest.getForObject(u.resolve(other), String.class);",
    GUARD + 'rest.getForObject("http://" + u.getPath(), String.class);',
    GUARD + "rest.getForObject(u.getQuery(), String.class);",
    GUARD + "rest.getForObject(u.toString() + other, String.class);",
    GUARD + 'rest.getForObject(u.toString().replace("a", "b"), String.class);',
    GUARD + 'String s = u.toString(); s += other; rest.getForObject(s, String.class);',
    GUARD + 'rest.getForObject(String.format("%s%s", u, other), String.class);',
    GUARD + "rest.getForObject(rewrite(u), String.class);",
    # an allowlist that is not constant
    "Set<String> ok = new HashSet<>(); ok.add(other); URI u = URI.create(q); if (!ok.contains(u.getHost())) return; "
    "rest.getForObject(u, String.class);",
    "URI u = URI.create(q); if (!u.getHost().equals(other)) return; rest.getForObject(u, String.class);",
    "URI u = URI.create(q); if (!u.getHost().equals(URI.create(other).getHost())) return; "
    "rest.getForObject(u, String.class);",
])
def test_scheme_check_does_not_clean(tmp_path, body):
    found = check(tmp_path, body, members="  void log() {}\n"
                  "  static String rewrite(URI x) { return x.getPath(); }\n")
    assert found and [(f.severity, f.confidence) for f in found] == [("high", None)] * len(found), \
        [f.description for f in found]


@pytest.mark.parametrize("field", [
    '  private static Set<String> HOSTS = Set.of("a.example.com");\n',
    "  private final Set<String> HOSTS = new HashSet<>();\n",
    '  private final Set<String> HOSTS = Set.of(System.getenv("H"));\n',
])
def test_mutable_or_unread_allowlist_does_not_clean(tmp_path, field):
    reported(tmp_path, "URI u = URI.create(q); if (!HOSTS.contains(u.getHost())) return; "
                       "rest.getForObject(u, String.class);", fields=FIELDS + field)


@pytest.mark.parametrize("body", [
    'rest.getForObject("https://api.example.com/" + q, String.class);',
    'rest.getForObject("https://api.example.com/users/" + q + "/x", String.class);',
    'rest.getForObject("https://api.example.com?q=" + q, String.class);',
    "rest.getForObject(BASE + q, String.class);",
    'String u = BASE + "users/"; rest.getForObject(u + q, String.class);',
    'String u = "https://api.example.com/x?q="; u += q; rest.getForObject(u, String.class);',
    'String u = BASE + q; u += "&a=1"; rest.getForObject(u, String.class);',
    'rest.getForObject(String.format("https://api.example.com/%s", q), String.class);',
    'rest.getForObject("https://api.example.com/%s".formatted(q), String.class);',
    'rest.getForObject(BASE.concat(q), String.class);',
    'rest.getForObject(URI.create(BASE + q), String.class);',
    "new URL(BASE + q).openStream();",
    'rest.getForObject(UriComponentsBuilder.fromHttpUrl(BASE).queryParam("q", q).toUriString(), String.class);',
    'rest.getForObject(UriComponentsBuilder.fromUriString("https://api.example.com").path(q).build().toUri(), '
    "String.class);",
    'UriComponentsBuilder b = UriComponentsBuilder.fromHttpUrl(BASE); b.queryParam("q", q); '
    "rest.getForObject(b.toUriString(), String.class);",
    "rest.getForObject(url(q), String.class);",
    "get(BASE + q);",
])
def test_fixed_base_with_tainted_path_is_review(tmp_path, body):
    members = ('  String url(String id) { return "https://api.example.com/u/" + id; }\n'
               "  void get(String target) { rest.getForObject(target, String.class); }\n")
    found = review(tmp_path, body, members=members)
    assert "the host is fixed; the request controls the path or query" in found.description


@pytest.mark.parametrize("body", [
    'rest.getForObject("http://" + q, String.class);',
    'rest.getForObject("https://api." + q, String.class);',
    'rest.getForObject("http://example.com" + q, String.class);',
    'rest.getForObject("https://api.example.com@" + q, String.class);',
    'rest.getForObject(q + "https://api.example.com/", String.class);',
    'rest.getForObject(String.format("https://%s/x", q), String.class);',
    'rest.getForObject(String.format("https://api.example.com%s", q), String.class);',
    'rest.getForObject((BASE + q).substring(24), String.class);',
    'rest.getForObject(URI.create(BASE).resolve(q), String.class);',
    'String u = BASE; u = "http://"; rest.getForObject(u + q, String.class);',
    'rest.getForObject(UriComponentsBuilder.fromHttpUrl(BASE).host(q).toUriString(), String.class);',
    'UriComponentsBuilder b = UriComponentsBuilder.fromHttpUrl(BASE); b.host(q); '
    "rest.getForObject(b.toUriString(), String.class);",
    'boolean f = q.isEmpty(); rest.getForObject(f ? BASE + q : other, String.class);',
    "rest.getForObject(prefixed(BASE + q), String.class);",
    "open(q);",
    'rest.getForObject("https://{host}/x", String.class, q);',
])
def test_prefix_inside_the_authority_is_certain(tmp_path, body):
    members = ('  String prefixed(String s) { return "http://" + s; }\n'
               '  void open(String h) { rest.getForObject("http://" + h + "/p", String.class); }\n')
    reported(tmp_path, body, members=members)


@pytest.mark.parametrize("body", [
    'rest.getForObject("https://api.example.com/{id}", String.class, q);',
    'rest.getForObject(BASE + "{id}", String.class, q);',
    'web.get().uri("https://api.example.com/{id}", q).retrieve();',
    'rest.getForObject(UriComponentsBuilder.fromHttpUrl("https://api.example.com/{id}").buildAndExpand(q).toUri(), '
    "String.class);",
    'rest.getForObject(BASE + Integer.parseInt(q), String.class);',
])
def test_uri_template_variable_is_silent(tmp_path, body):
    silent(tmp_path, body)


# -- a default base on one branch only ----------------------------------------


@pytest.mark.parametrize("body", [
    'String url = q; if (url.isEmpty()) url = BASE; rest.getForObject(url + "status", String.class);',
    'String url = q; if (other.isEmpty()) url = BASE; rest.getForObject(url.concat("/x"), String.class);',
    'String url = q; if (other.isEmpty()) { url = BASE; } rest.getForObject(String.format("%s/x", url), String.class);',
    'String url = q; if (other.isEmpty()) url = BASE; url += "/x"; rest.getForObject(url, String.class);',
    'String url; if (other.isEmpty()) url = q; else url = BASE; rest.getForObject(url + "x", String.class);',
    'String url = other.isEmpty() ? q : BASE; rest.getForObject(url + "x", String.class);',
    "get(q);",
])
def test_default_base_on_one_branch_is_certain(tmp_path, body):
    members = ('  void get(String base) { if (base == null) base = BASE; '
               'rest.getForObject(base + "/x", String.class); }\n')
    reported(tmp_path, body, members=members)


# -- a builder whose host changes ---------------------------------------------

B = "UriComponentsBuilder b = UriComponentsBuilder.fromHttpUrl(BASE); "
S = "rest.getForObject(b.toUriString(), String.class);"


@pytest.mark.parametrize("body", [
    B + 'b.path("x").host(q); ' + S,
    B + 'b.scheme("https").host(q); ' + S,
    B + 'b.queryParam("a", 1).host(q); ' + S,
    B + 'b.path("x").uri(URI.create(q)); ' + S,
    B + "setHost(b, q); " + S,
    B + 'b.path("x").host("{h}"); rest.getForObject(b.buildAndExpand(q).toUri(), String.class);',
    B + 'setTemplate(b); rest.getForObject(b.buildAndExpand(q).toUri(), String.class);',
])
def test_builder_host_change_is_certain(tmp_path, body):
    members = ("  void setHost(UriComponentsBuilder b, String h) { b.host(h); }\n"
               '  void setTemplate(UriComponentsBuilder b) { b.host("{h}"); }\n')
    reported(tmp_path, body, members=members)


# -- more clients -------------------------------------------------------------


@pytest.mark.parametrize("body", [
    "HttpGet g = new HttpGet(); g.setURI(URI.create(q));",
    "HttpPost g = new HttpPost(); g.setUri(URI.create(q));",
    "org.apache.http.client.methods.HttpGet g = new org.apache.http.client.methods.HttpGet(); "
    "g.setURI(URI.create(q));",
    "new org.apache.hc.core5.http.HttpHost(q);",
    "new org.apache.http.HttpHost(q);",
    'new org.apache.hc.core5.http.HttpHost("https", q, 443);',
    "new org.apache.hc.core5.http.HttpHost(URI.create(q).getHost());",
    "org.apache.hc.core5.http.HttpHost.create(q);",
    "new Request.Builder().url(okhttp3.HttpUrl.parse(q)).build();",
    "new Request.Builder().url(okhttp3.HttpUrl.get(q)).build();",
])
def test_setter_host_and_httpurl_sinks(tmp_path, body):
    reported(tmp_path, body)
