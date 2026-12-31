"""Outbound requests: certificate checks switched off for Guzzle and Laravel (PHP-012), and a proxy or a target that
the request picks (SSRF-001).

Guzzle turns checking off for `false` only (`=== false` in its cURL and stream handlers):
https://github.com/guzzle/guzzle/blob/7.9/src/Handler/CurlFactory.php
https://github.com/guzzle/guzzle/blob/7.9/src/Handler/StreamHandler.php
Laravel: `withoutVerifying()` sets 'verify' to false, `withOptions()` gives its array to Guzzle:
https://github.com/laravel/framework/blob/12.x/src/Illuminate/Http/Client/PendingRequest.php
"""
from __future__ import annotations

from pathlib import Path

import pytest

from checks.php import project as php, rules_taint, rules_uses
from core.models import Finding, ScanResult
from enumerator import _drop_repeated_php

GET = "$_" + "GET"
USE = "use GuzzleHttp\\Client;\nuse GuzzleHttp\\RequestOptions;\nuse Illuminate\\Support\\Facades\\Http;\n"


def scan(tmp_path, code):
    (tmp_path / "a.php").write_text("<?php\n" + code, encoding="utf-8", newline="\n")
    project = php.build(Path(str(tmp_path)))
    followed, _ = rules_taint.scan(project)
    return rules_uses.merged(followed, rules_uses.scan(project))


def levels(tmp_path, code, rule):
    """The confidence of the findings of one rule: "C" certain, "R" for review."""
    return "".join(sorted("C" if f.confidence is None else "R" for f in scan(tmp_path, code) if f.check_id == rule))


VERIFY = {
    "constructor": ("$c = new Client(['verify' => false]);", "C"),
    "a comparison": ("$c = new Client(['verify' => $env === 'live']);", "R"),
    "constructor on": ("$c = new Client(['verify' => true]);", ""),
    "a certificate": ("$c = new Client(['verify' => '/etc/ssl/ca.pem']);", ""),
    "a certificate path": ("$c = new Client(['verify' => __DIR__ . '/ca.pem']);", ""),
    "a certificate helper": ("$c = new Client(['verify' => storage_path('ca.pem')]);", ""),
    "null keeps the default": ("$c = new Client(['verify' => null]);", ""),
    "zero": ("$c = new Client(['verify' => 0]);", "R"),
    "unknown": ("$c = new Client(['verify' => config('a.verify')]);", "R"),
    "negated": ("$c = new Client(['verify' => !$insecure]);", "R"),
    "all options under a condition": ("$c = new Client($dev ? ['verify' => false] : []);", "R"),
    "all options from a helper under a condition": (
        "function o($dev) { if ($dev) { return ['verify' => false]; } return []; }\n$c = new Client(o($dev));", "R"),
    "either way": ("$c = new Client(['verify' => $local ? false : true]);", "R"),
    "constant key": ("$c = new Client([RequestOptions::VERIFY => false]);", "C"),
    "constant key on": ("$c = new Client([RequestOptions::VERIFY => true]);", ""),
    "verb": ("$c = new Client();\n$c->get('https://a.example', ['verify' => false]);", "C"),
    "verb on": ("$c = new Client();\n$c->get('https://a.example', ['verify' => true]);", ""),
    "request": ("$c = new Client();\n$c->request('GET', 'https://a.example', ['verify' => false]);", "C"),
    "send": ("$c = new Client();\n$c->send($r, ['verify' => false]);", "C"),
    "without": ("Http::withoutVerifying()->get('https://a.example');", "C"),
    "without, chained": ("Http::withToken('t')\n    ->withoutVerifying()\n    ->get('https://a.example');", "C"),
    "without, a client of its own": ("$this->client->withoutVerifying();", "R"),
    "facade options": ("Http::withOptions(['verify' => false])->get('https://a.example');", "C"),
    "facade options on": ("Http::withOptions(['verify' => true])->get('https://a.example');", ""),
    "facade query": ("Http::get('https://a.example', ['verify' => false]);", "R"),
    "facade send": ("Http::send('GET', 'https://a.example', ['verify' => false]);", "C"),
    "a variable": ("$o = ['verify' => false];\n$c = new Client($o);", "C"),
    "a variable added to": ("$o = [];\n$o['verify'] = false;\n$c = new Client($o);", "C"),
    "a variable for false": ("$v = false;\n$c = new Client(['verify' => $v]);", "C"),
    "set under a condition": ("$o = ['a' => 1];\nif (app()->isLocal()) {\n    $o['verify'] = false;\n}\n"
                              "$c = new Client($o);", "R"),
    "null or false": ("$v = null;\nif ($local) {\n    $v = false;\n}\n$c = new Client(['verify' => $v]);", "R"),
    "spread before": ("$c = new Client([...$defaults, 'verify' => false]);", "R"),
    "spread before, on": ("$c = new Client([...$defaults, 'verify' => true]);", ""),
    "a property": ("class A {\n  private $client;\n  public function __construct() {\n"
                   "    $this->client = new Client(['verify' => false]);\n  }\n}", "C"),
    "options in the constructor": ("class A {\n  private $o;\n  public function __construct() {\n"
                                   "    $this->o = ['verify' => false];\n  }\n"
                                   "  public function f() {\n    return new Client($this->o);\n  }\n}", "C"),
    "options of a method": ("class A {\n  private function options() {\n    return ['verify' => false];\n  }\n}", "R"),
    "validation": ("$rules = ['verify' => 'required|boolean'];", ""),
}


@pytest.mark.parametrize("name", VERIFY)
def test_certificate_checks(tmp_path, name):
    code, expected = VERIFY[name]
    assert levels(tmp_path, USE + code, "PHP-012") == expected


@pytest.mark.parametrize("code", ["$c = ['verify' => false];", "$c = ['verify' => $x];",
                                  "$thing->withoutVerifying();", "$c = new Other(['verify' => false]);"])
def test_a_verify_key_of_something_else(tmp_path, code):
    assert levels(tmp_path, code, "PHP-012") == ""


def test_one_finding_for_a_place(tmp_path):
    found = [f for f in scan(tmp_path, USE + "$c = new Client([\n    'verify' => false,\n]);\n$c->get('/', ['a' => 1]);")
             if f.check_id == "PHP-012"]
    assert [(f.line, f.severity, f.confidence) for f in found] == [(6, "high", None)]


P = f"{GET}['p']"
CURL = "$c = curl_init('https://a.example');\n"
PROXY = {
    "setopt": (CURL + f"curl_setopt($c, CURLOPT_PROXY, {P});", "C"),
    "setopt fixed": (CURL + "curl_setopt($c, CURLOPT_PROXY, 'proxy.local:3128');", ""),
    "pre proxy": (CURL + f"curl_setopt($c, CURLOPT_PRE_PROXY, {P});", "C"),
    "a port": (CURL + f"curl_setopt($c, CURLOPT_PROXY, 'http://proxy.local:' . (int) {P});", ""),
    "a path": (CURL + f"curl_setopt($c, CURLOPT_PROXY, 'http://proxy.local:3128/' . {P});", ""),
    "a fixed list": (CURL + f"$l = ['a' => 'x:1', 'b' => 'y:2'];\ncurl_setopt($c, CURLOPT_PROXY, $l[{P}]);", ""),
    "setopt array": (CURL + f"curl_setopt_array($c, [CURLOPT_PROXY => {P}]);", "C"),
    "setopt array variable": (CURL + f"$o = [CURLOPT_PROXY => {P}];\ncurl_setopt_array($c, $o);", "C"),
    "setopt array added later": (CURL + f"$o = [CURLOPT_TIMEOUT => 1];\nif ($x) {{ $o[CURLOPT_PROXY] = {P}; }}\n"
                                 "curl_setopt_array($c, $o);", "R"),
    "resolve": (CURL + f"curl_setopt($c, CURLOPT_RESOLVE, ['a.example:443:' . {P}]);", "C"),
    "resolve, all": (CURL + f"curl_setopt($c, CURLOPT_RESOLVE, [{P}]);", "C"),
    "resolve, name only": (CURL + f"curl_setopt($c, CURLOPT_RESOLVE, [{P} . ':443:10.0.0.1']);", "R"),
    "resolve, filled in": (CURL + f'curl_setopt($c, CURLOPT_RESOLVE, ["a.example:443:{{{P}}}"]);', "C"),
    "resolve, a variable": (CURL + f"$e = {P};\ncurl_setopt($c, CURLOPT_RESOLVE, [$e]);", "R"),
    "resolve, options array": (CURL + f"curl_setopt_array($c, [CURLOPT_RESOLVE => [{P}]]);", "R"),
    "resolve, fixed": (CURL + "curl_setopt($c, CURLOPT_RESOLVE, ['a.example:443:10.0.0.1']);", ""),
    "resolve, unknown list": (CURL + f"curl_setopt($c, CURLOPT_RESOLVE, explode(',', {P}));", "R"),
    "connect to": (CURL + f"curl_setopt($c, CURLOPT_CONNECT_TO, ['a.example:443:' . {P} . ':443']);", "C"),
    "connect to, port": (CURL + f"curl_setopt($c, CURLOPT_CONNECT_TO, ['a.example:443:b.example:' . {P}]);", ""),
    "guzzle": (f"$c = new Client(['proxy' => {P}]);", "C"),
    "guzzle fixed": ("$c = new Client(['proxy' => 'tcp://proxy.local:8080']);", ""),
    "guzzle by scheme": (f"$c = new Client();\n$c->get('https://a.example', ['proxy' => ['https' => {P}]]);", "C"),
    "guzzle no list": (f"$c = new Client(['proxy' => ['http' => 'p:1', 'no' => [{P}]]]);", ""),
    "constant key": (f"$c = new Client([RequestOptions::PROXY => {P}]);", "C"),
    "facade": (f"Http::withOptions(['proxy' => {P}])->get('https://a.example');", "C"),
    "symfony create": (f"$c = HttpClient::create(['proxy' => {P}]);", "C"),
    "symfony request": (f"$c = HttpClient::create();\n$c->request('GET', 'https://a.example', ['proxy' => {P}]);", "C"),
    "a spread": (f"$c = new Client([...$defaults, 'proxy' => {P}]);", "R"),
    "added later": (f"$o = ['timeout' => 1];\nif ($x) {{ $o['proxy'] = {P}; }}\n$c = new Client($o);", "R"),
    "options all written": ("$p = ['proxy' => 'p:1'];\n$c = new Client(['query' => $_GET['q']]);", ""),
    "other options": (f"$c = new Client(['timeout' => {P}]);", ""),
    "stream": (f"stream_context_create(['http' => ['proxy' => {P}]]);", "C"),
    "stream fixed": ("stream_context_create(['http' => ['proxy' => 'tcp://p.local:1']]);", ""),
    "stream of a scheme": (f"stream_context_create(['http' => ['proxy' => 'tcp://' . {P}]]);", "C"),
    "stream other": (f"stream_context_create(['http' => ['header' => {P}]]);", ""),
}


@pytest.mark.parametrize("name", PROXY)
def test_a_proxy_of_the_request(tmp_path, name):
    code, expected = PROXY[name]
    assert levels(tmp_path, USE + code, "SSRF-001") == expected


def test_the_text_names_the_proxy(tmp_path):
    [found] = [f for f in scan(tmp_path, CURL + f"curl_setopt($c, CURLOPT_PROXY, {P});") if f.check_id == "SSRF-001"]
    assert "the proxy" in found.description and found.line == 3


def test_options_that_nobody_knows_are_not_noted(tmp_path):
    (tmp_path / "a.php").write_text("<?php\nfunction f($o) { $p = 'proxy'; return new \\GuzzleHttp\\Client($o); }\n",
                                    encoding="utf-8")
    found, notes = rules_taint.scan(php.build(Path(str(tmp_path))))
    assert not found and not [n for n in notes if "SSRF-001" in n]


def test_a_full_scan_reports_a_line_once():
    """php / code and crypto / php both report PHP-012: it stays in php / code only."""
    finding = Finding(check_id="PHP-012", severity="high", title="t", description="d", file="a.php", line=2)
    results = [ScanResult(language="php", framework="code", findings=[finding]),
               ScanResult(language="crypto", framework="php", findings=[finding])]
    _drop_repeated_php(results)
    assert [len(r.findings) for r in results] == [1, 0]


def test_one_finding_for_a_variable_that_is_put_in(tmp_path):
    code = USE + "$v = false;\n$o = [];\n$o['verify'] = $v;\n$c = new Client($o);"
    assert [(f.line, f.confidence) for f in scan(tmp_path, code) if f.check_id == "PHP-012"] == [(7, None)]


def test_the_proxy_and_the_address_keep_their_own_text(tmp_path):
    code = CURL + f"curl_setopt_array($c, [CURLOPT_URL => {GET}['u'], CURLOPT_PROXY => {GET}['p']]);"
    [found] = [f for f in scan(tmp_path, code) if f.check_id == "SSRF-001"]
    assert "other source" not in found.description


def test_a_project_where_nothing_is_walked(tmp_path):
    assert rules_taint.scan(php.build(Path(str(tmp_path))))[0] == []


@pytest.mark.parametrize("first,second,left", [
    (None, None, 0), (None, "REVIEW", 0), ("REVIEW", "REVIEW", 0),
    ("REVIEW", None, 1)])       # cURL's switched-off check beside a Guzzle option that is not known
def test_a_certain_finding_is_not_dropped_for_one_that_is_for_review(first, second, left):
    def made(confidence):
        return Finding(check_id="PHP-012", severity="high", title="t", description="d", file="a.php", line=2,
                       confidence=confidence)
    code = ScanResult(language="php", framework="code", findings=[made(first)])
    crypto = ScanResult(language="crypto", framework="php", findings=[made(second)])
    _drop_repeated_php([code, crypto])
    assert len(code.findings) == 1 and len(crypto.findings) == left


def test_a_client_that_only_its_type_names(tmp_path):
    code = ("use Illuminate\\Http\\Client\\PendingRequest;\n"
            "function f(PendingRequest $r) { return $r->withoutVerifying()->get('https://a.example'); }\n")
    assert levels(tmp_path, code, "PHP-012") == "R"
