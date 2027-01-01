"""Passwords in web addresses that a rule's text quotes, and secrets in the source text of a route in the JSON."""
from __future__ import annotations

import json

import pytest

from checks import gitlab_ci
from checks.dnl import rules_sca
from core.models import Route, ScanResult
from core.report import write_json
from core.secret_masking import hide_login

PASSWORD = "Zq7" + "vKm2Lx9Rt4Wb"
DIGEST = "sha256:" + "0123456789abcdef" * 4


@pytest.mark.parametrize("address, shown", [
    (f"https://ci:{PASSWORD}@ci.example.com/a.yml", "https://****@ci.example.com/a.yml"),
    (f"https://{PASSWORD}@ci.example.com:8443/a.yml?x=1", "https://****@ci.example.com:8443/a.yml?x=1"),
    (f"https://ci:{PASSWORD}/x@ci.example.com/a.yml", "https://****@ci.example.com/a.yml"),
    (f"https://ci:{PASSWORD}@x@ci.example.com/a.yml", "https://****@ci.example.com/a.yml"),
    (f"registry:{PASSWORD}@r.example.com:5000/x:1", "****@r.example.com:5000/x:1"),
    (f"https://u:{PASSWORD}@r.example.com/x@{DIGEST}", f"https://****@r.example.com/x@{DIGEST}"),
    (f"u:{PASSWORD}@localhost/x", "****@localhost/x"),
    (f"https://bob:p@ss/{PASSWORD}@h.example.com/x.yml", "https://****@h.example.com/x.yml"),
    (f"//bob:{PASSWORD}@h/x", "//****@h/x"),
    (f"https://h.example.com/x.yml?private_token={PASSWORD}", "https://h.example.com/x.yml?private_token=****"),
    (f"https://h/x?a=1&access_token={PASSWORD}&b=2", "https://h/x?a=1&access_token=****&b=2"),
])
def test_the_login_of_an_address_is_hidden(address, shown):
    assert hide_login(address) == shown


@pytest.mark.parametrize("address", [
    "python", "python:3.12", f"python:3.12@{DIGEST}", f"python@{DIGEST}", "host:5000/x", f"host:5000/x@{DIGEST}",
    f"registry.example.com:5000/team/x:1.2@{DIGEST}", "https://ci.example.com/a.yml", "https://ci.example.com:8443/a@v1/b.yml",
    "http://n.example.com/v3?a=b@c", "$CI_REGISTRY_IMAGE:latest", "x@sha512:" + "ab" * 64, "",
    "https://$HOST:$PORT/x.yml", "https://[::1]/x", "https://h.example.com/x.yml?ref=main&file=a@b",
])
def test_an_address_without_a_login_is_unchanged(address):
    assert hide_login(address) == address


def _gitlab(tmp_path, text):
    path = tmp_path / ".gitlab-ci.yml"
    path.write_text(text, encoding="utf-8")
    return gitlab_ci.scan_file(path, tmp_path)


def _key(f):
    return f.check_id, f.severity, f.confidence, f.file, f.line


@pytest.mark.parametrize("rule, text", [
    ("GL-INC-001", "include:\n  - remote: 'https://{}ci.example.com/a.yml'\njob:\n  script: [make]\n"),
    ("GL-INC-001", "include:\n  - 'https://{}ci.example.com/a.yml'\njob:\n  script: [make]\n"),
    ("GL-IMG-001", "job:\n  image: https://{}r.example.com/x\n  script: [make]\n"),
    ("GL-IMG-001", "job:\n  image: {}r.example.com/x:latest\n  script: [make]\n"),
])
def test_gitlab_rules_do_not_print_the_password(tmp_path, rule, text):
    with_login = _gitlab(tmp_path, text.format(f"ci:{PASSWORD}@"))
    without = _gitlab(tmp_path, text.format(""))
    assert rule in [f.check_id for f in with_login]
    assert [_key(f) for f in with_login if f.check_id.startswith("GL-")] == \
        [_key(f) for f in without if f.check_id.startswith("GL-")]
    assert not any(PASSWORD in f.title + f.description for f in with_login)
    assert any("****@" in f.title for f in with_login) and any("example.com/" in f.title for f in with_login)


def test_nuget_rule_does_not_print_the_password(tmp_path):
    class Model:
        def iter_files(self, _suffixes):
            return [tmp_path / "nuget.config"]

        def rel(self, path):
            return path.name

    (tmp_path / "nuget.config").write_text(
        '<configuration><packageSources><add key="a" value="http://u:%s@n.example.com/v3"/></packageSources>'
        '</configuration>' % PASSWORD, encoding="utf-8")
    found = rules_sca._check_nuget_config(Model(), [])
    assert [(f.check_id, f.line) for f in found] == [("DNL-SCA-005", 1)]
    assert PASSWORD not in found[0].description and "http://****@n.example.com/v3" in found[0].description


@pytest.mark.parametrize("name, snippet", [
    ("main.go", 'func(w http.ResponseWriter, r *http.Request) { r.SetBasicAuth("u", "%s") }'),
    ("route.js", "export async function GET() { return fetch('https://u:%s@h.example.com/x') }"),
    ("y.js", "export default (req, res) => { const password = '%s'; res.json({}); }"),
    ("cut.js", "export default (req, res) => { const password = '%s"),
    ("a.sql", "ORDS.DEFINE_HANDLER(p_source=>'begin login(''app'', password => ''%s''); end;');"),
])
def test_json_hides_secrets_in_the_source_text_of_a_route(tmp_path, name, snippet):
    route = Route("/x", ["GET"], "h", name, 3, raw_snippet=snippet % PASSWORD, meta={"k": "v"})
    write_json([ScanResult(language="x", framework="x", routes=[route])], tmp_path / "o.json")
    text = (tmp_path / "o.json").read_text(encoding="utf-8")
    assert PASSWORD not in text and "****" in text
    assert route.raw_snippet == snippet % PASSWORD                         # rules read the full text
    assert json.loads(text)[0]["routes"][0]["path"] == "/x"


@pytest.mark.parametrize("snippet", ["", "@app.route('/reset/<token>', methods=['POST'])", "get('/a/:id', ...)",
                                     "GET /users/:id -> users#show", "password = os.environ['DB_PASSWORD']"])
def test_json_keeps_ordinary_source_text(tmp_path, snippet):
    route = Route("/x", ["GET"], "h", "a.py", 3, raw_snippet=snippet)
    write_json([ScanResult(language="x", framework="x", routes=[route])], tmp_path / "o.json")
    assert json.loads((tmp_path / "o.json").read_text(encoding="utf-8"))[0]["routes"][0]["raw_snippet"] == snippet
