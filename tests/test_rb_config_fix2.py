"""Review round 2 of the Ruby settings and secret rules."""
import json
import re
from pathlib import Path

import pytest

import core.html_report as html_report
from core.html_report import _render_finding_snippet, render_html
from core.models import Finding
from core.report import print_console, write_json
from core.sarif_report import build_sarif
from enumerator import enumerate_target
from languages.ruby.engine import rules_config
from languages.ruby.engine.project import reset_cache
from languages.ruby.engine.rules_config import config_findings
from languages.ruby.engine.rules_secrets import secret_findings
from tests.rb_config_util import CLEAN, build, ini, prod, write


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


MARK = "Zq9-MARKER-7f3k"
BODY = "MIIEowIBAAKCAQEA7b2kQpXz9fLm3nVtR8sYc1Jd"
SSH = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB"
X = "config/initializers/x.rb"
PROD = "config/environments/production.rb"
STORE = "config/initializers/session_store.rb"
CORS = "config/initializers/cors.rb"
YML = "config/secrets.yml"
DB = "config/database.yml"
CTL = "app/controllers/a_controller.rb"


def level(f):
    return "review" if f.confidence == "REVIEW" else "certain"


def run(root, files, base=CLEAN):
    return config_findings(build(root, {**base, **files}))


def secrets(root, files, base=CLEAN):
    return [level(f) for f in secret_findings(build(root, {**base, **files}))]


def hits(findings, rule):
    return [level(f) for f in findings if f.check_id == rule]


# -- A: no snippet for any finding of the config result -----------------------------
def emitted_ids():
    folder = Path(rules_config.__file__).parent
    return {i for name in ("rules_config.py", "rules_rack.py", "rules_secrets.py")
            for i in re.findall(r"\"(RB-[A-Z]+-\d+)\"", (folder / name).read_text(encoding="utf-8"))}


def test_every_config_id_is_without_a_snippet(tmp_path):
    ids = emitted_ids()
    assert len(ids) >= 13
    assert ids == set(html_report._RB_CONFIG_IDS)
    write(tmp_path, {X: "a = 'quoted-line'\n"})
    for check_id in ids:
        assert _render_finding_snippet(Finding(check_id, "low", "t", "d", X, 1), tmp_path, "ruby") == ""
    assert "quoted-line" in _render_finding_snippet(Finding("RB-XSS-001", "low", "t", "d", X, 1), tmp_path, "ruby")


LEAKS = {
    "one line": {X: ini(f"Mailer.smtp_password = '{MARK}'")},
    "neighbour": {PROD: prod(f"  config.x.api_key = '{MARK}'\n  config.force_ssl = false")},
    "hash": {X: ini(f"Rails.application.config.x.smtp = {{\n  user: 'ops',\n  password: '{MARK}'\n}}")},
    "escaped pem": {X: ini(f'Rails.application.config.x.key = "-----BEGIN RSA PRIVATE KEY-----\\n{MARK.replace("-", "")}{BODY}'
                           '\\n-----END RSA PRIVATE KEY-----"')},
    "block scalar": {YML: f"production:\n  api_token: |\n    {MARK}\n"},
}


@pytest.mark.parametrize("files", LEAKS.values(), ids=LEAKS.keys())
def test_no_report_quotes_a_secret(tmp_path, capsys, files):
    src = tmp_path / "src"
    write(src, {**CLEAN, **files})
    results = enumerate_target(src, force_language="ruby")
    assert any(f.check_id == "RB-SEC-001" for r in results for f in r.findings)
    html = render_html(results, src)
    write_json(results, tmp_path / "out.json")
    print_console(results)
    console = capsys.readouterr().out
    for text in (html, (tmp_path / "out.json").read_text(encoding="utf-8"), json.dumps(build_sarif(results)), console):
        assert "MARKER" not in text


# -- B: the redirect switched off also drops the Secure flag ------------------------
COOKIE = {STORE: "Rails.application.config.session_store :cookie_store, key: '_s'\n"}
SECURE_COOKIE = {STORE: "Rails.application.config.session_store :cookie_store, key: '_s', secure: true\n"}


def tls(options, extra=""):
    return {PROD: prod(f"{extra}  config.force_ssl = true\n  config.ssl_options = {options}")}


@pytest.mark.parametrize("options", [
    "{ redirect: false }", "{ redirect: nil }", "{ redirect: ENV['R'] == '1' }",
    "{ redirect: { exclude: ->(r) { true } } }", "{ redirect: { exclude: proc { true } } }",
])
@pytest.mark.parametrize("cookie", [{}, COOKIE, SECURE_COOKIE])
def test_redirect_switched_off(tmp_path, options, cookie):
    assert hits(run(tmp_path, {**cookie, **tls(options)}), "RB-SESS-001") == ["review"]


def test_redirect_switched_off_other_forms(tmp_path):
    files = {PROD: prod("  config.force_ssl = true\n  config.ssl_options[:redirect] = false")}
    assert hits(run(tmp_path, files), "RB-SESS-001") == ["review"]
    reset_cache()
    files = {PROD: prod("  config.middleware.use ActionDispatch::SSL, redirect: false")}
    assert hits(run(tmp_path, files), "RB-SESS-001") == ["review"]


@pytest.mark.parametrize("options", [
    "{ redirect: { exclude: ->(r) { r.path == '/up' } } }", "{ redirect: { status: 308 } }", "{ redirect: {} }",
    "{ redirect: { exclude: ->(r) { next false unless r.path == '/up'; true } } }",
])
def test_redirect_with_a_real_condition(tmp_path, options):
    project = build(tmp_path, {**CLEAN, **COOKIE, **tls(options)})
    assert config_findings(project) == []
    assert not project.gaps


def test_unreadable_exclude_is_a_gap(tmp_path):
    project = build(tmp_path, {**CLEAN, **tls("{ redirect: { exclude: HealthCheck } }")})
    config_findings(project)
    assert any("exclude" in g.reason for g in project.gaps)


# -- C: keys and YAML forms ---------------------------------------------------------
def pem(kind, body=BODY, sep="\n"):
    return sep.join([f"-----BEGIN {kind}-----", body, f"-----END {kind}-----"])


@pytest.mark.parametrize("kind", ["PRIVATE KEY", "RSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY"])
def test_escaped_private_key(tmp_path, kind):
    value = pem(kind, sep="\\n")
    assert secrets(tmp_path, {X: ini(f'Ops.signer = "{value}"')}) == ["certain"]
    reset_cache()
    assert secrets(tmp_path, {X: "", YML: f'production:\n  signer: "{value}"\n'}) == ["certain"]
    reset_cache()
    assert secrets(tmp_path, {YML: "", X: ini(f"Ops.signer = ENV.fetch('K', \"{value}\")")}) == ["certain"]


def test_openssh_key_with_a_run_of_letters(tmp_path):
    text = f"KEY = <<~K\n{pem('OPENSSH PRIVATE KEY', SSH)}\nK\n"
    assert secrets(tmp_path, {X: text}) == ["certain"]


def test_old_style_encrypted_key(tmp_path):
    body = f"Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B\n\n{BODY}"
    assert secrets(tmp_path, {X: f"KEY = <<~K\n{pem('RSA PRIVATE KEY', body)}\nK\n"}) == ["certain"]


@pytest.mark.parametrize("body", ["x" * 40, "#{key_body}", "..."])
def test_private_key_stand_ins(tmp_path, body):
    assert secrets(tmp_path, {X: ini(f'Ops.signer = "{pem("PRIVATE KEY", body, chr(92) + "n")}"')}) == []


@pytest.mark.parametrize("text,expected", [
    ("production:\n  signer: |\n    " + pem("RSA PRIVATE KEY", sep="\n    ") + "\n  other: 1\n", ["certain"]),
    ("production:\n  signer: >-\n    " + pem("PRIVATE KEY", sep="\n    ") + "\n", ["certain"]),
    ("production:\n  password: |\n    winter-garden-42\n", ["review"]),
    ("production:\n  password: >\n    winter-garden-42\n", ["review"]),
    ("production:\n  password:\n    winter-garden-42\n", ["review"]),
    ('production:\n  password:\n    "winter-garden-42"\n', ["review"]),
    ('production:\n  password: "winter-garden\\\n    -42"\n', ["review"]),
    ("production:\n  smtp: { user: ops, password: winter-garden-42 }\n", ["review"]),
    ("production:\n  smtp: {user: ops, password: 'winter,garden-42'}\n", ["review"]),
    ("production:\n  api_tokens: [winter-garden-42]\n", ["review"]),
    ("production:\n  api_tokens:\n    - winter-garden-42\n", ["review"]),
    ("production:\n  api_tokens:\n  - winter-garden-42\n  other: x\n", ["review"]),
    ("production:\n  accounts:\n    - name: a\n      password: winter-garden-42\n    - name: b\n", ["review"]),
    ("production:\n  accounts:\n    - password: winter-garden-42\n", ["review"]),
    ("production:\n  password: !!str winter-garden-42\n", ["review"]),
])
def test_yaml_forms(tmp_path, text, expected):
    assert secrets(tmp_path, {YML: text}) == expected


@pytest.mark.parametrize("text", [
    "production:\n  password:\n    <%= ENV['P'] %>\n",
    "production:\n  password: |\n    <%= ENV['P'] %>\n  note: |\n    password: winter-garden-42\n",
    "production:\n  hosts:\n    - db-1.internal\n  options: { sslmode: require }\n",
    "production:\n  password:\n  username: shop\n",
    "production:\n  password: ~\n  api_tokens: []\n",
])
def test_yaml_look_alikes(tmp_path, text):
    project = build(tmp_path, {**CLEAN, YML: text})
    assert secret_findings(project) == []
    assert not project.gaps


@pytest.mark.parametrize("text", [
    "production:\n  password: !vault abc\n", "production:\n  password: *missing\n",
    'production:\n  password: "never closed\n', "production:\n  password: { a: [ never closed\n",
])
def test_unreadable_yaml_secret_is_a_gap(tmp_path, text):
    project = build(tmp_path, {**CLEAN, YML: text})
    secret_findings(project)
    assert any("YAML" in g.reason and g.file == YML for g in project.gaps)


# -- D: plain-word passwords --------------------------------------------------------
def controller(body):
    return {CTL: f"class AController < ApplicationController\n{body}\nend\n"}


def basic(block, call="authenticate_or_request_with_http_basic"):
    return controller(f"  before_action :a\n  def a\n    {call} do |name, pw|\n      {block}\n    end\n  end")


@pytest.mark.parametrize("files,expected", [
    (controller("  http_basic_authenticate_with name: 'ops', password: 'sunshine'"), ["certain"]),
    (controller("  http_basic_authenticate_with name: 'ops', password: 'secret', except: :index"), ["certain"]),
    (controller("  http_basic_authenticate_with name: 'ops', password: 'sunshine', if: :x?"), ["review"]),
    (controller("  http_basic_authenticate_with name: 'ops', password: ENV.fetch('P', 'sunshine')"), ["review"]),
    (controller("  http_basic_authenticate_with name: 'ops', password: 'sunshine' if ENV['A']"), ["review"]),
    (basic("name == 'ops' && pw == 'sunshine'"), ["certain"]),
    (basic("'sunshine' == pw", "authenticate_with_http_basic"), ["certain"]),
    (basic("ActiveSupport::SecurityUtils.secure_compare(pw, 'sunshine')"), ["certain"]),
    (basic("pw.eql?('sunshine')"), ["certain"]),
    (basic("pw == ENV.fetch('P', 'sunshine')"), ["review"]),
    (basic("pw == (ENV['P'] || 'sunshine')"), ["review"]),
    (basic("Digest::SHA256.hexdigest(pw) == 'a1b2c3'"), ["review"]),
    (basic("return false if pw == 'sunshine'\n      User.check(name, pw)"), ["review"]),
    (basic("pw != 'sunshine' && User.check(name, pw)"), ["review"]),
    ({"config/routes.rb": "Sidekiq::Web.use Rack::Auth::Basic do |u, p|\n  u == 'ops' && p == 'sunshine'\nend\n"},
     ["certain"]),
    ({"config.ru": "use Rack::Auth::Basic, 'x' do |u, p|\n  Rack::Utils.secure_compare('sunshine', p)\nend\nrun App\n"},
     ["certain"]),
    ({"app.rb": "require 'sinatra'\nuse Rack::Auth::Basic do |u, p|\n  [u, p] == ['ops', 'sunshine']\nend\n"},
     ["review"]),
    ({X: ini("ADMIN_PASSWORD = 'sunshine'")}, ["review"]),
    ({"app/models/a.rb": "class A\n  SMTP_PASSWD = 'sunshine'\nend\n"}, ["review"]),
    ({"app/models/a.rb": "class A\n  def a\n    client.passphrase = 'sunshine'\n  end\nend\n"}, ["review"]),
    ({"app/models/a.rb": "class A\n  def a\n    connect(db_pwd: 'sunshine')\n  end\nend\n"}, ["review"]),
    ({X: ini("Rails.application.config.x.admin_secret = 'sunshine'")}, ["review"]),
])
def test_plain_word_password(tmp_path, files, expected):
    assert secrets(tmp_path, files) == expected


@pytest.mark.parametrize("files", [
    controller("  http_basic_authenticate_with name: 'ops', password: ENV['P']"),
    controller("  http_basic_authenticate_with name: 'ops', password: ''"),
    controller("  http_basic_authenticate_with name: 'ops', password: 'sunshine' if Rails.env.development?"),
    basic("name == 'admin' && pw == ENV['P']"),
    basic("pw == ''"),
    basic("User.find_by(name: name)&.authenticate(pw)"),
    {"app/models/a.rb": "class A\n  PASSWORD_LABEL = 'Sunshine'\n  PASSWORD_REASON = 'expired'\n"
                        "  PASSWORD = 'password'\n  SECRET = ''\n  PASSWD = nil\nend\n"},
    {"app/models/a.rb": "class A\n  def a\n    field(password: 'password', type: 'password')\n"
                        "    t(password: 'Your password is too short')\n    map(password: 'pwd')\n"
                        "    x(password: nil, secret: '')\n    y(password: 'errors.messages.blank')\n"
                        "    z(password: 'current-password', secret: '[FILTERED]', pwd: '/srv/app')\n  end\nend\n"},
    {"db/seeds.rb": "User.create(password: 'sunshine')\n"},
    {"spec/support/a.rb": "PASSWORD = 'sunshine'\n"},
])
def test_plain_word_look_alikes(tmp_path, files):
    assert secrets(tmp_path, files) == []


# -- E: which middleware lines put ActionDispatch::SSL into the stack ---------------
@pytest.mark.parametrize("line", [
    "config.middleware.insert_after ActionDispatch::SSL, Other",
    "config.middleware.insert_before ActionDispatch::SSL, Other",
    "config.middleware.swap ActionDispatch::SSL, Other",
    "config.middleware.delete ActionDispatch::SSL",
    "config.middleware.use Other",
    "config.middleware.use ActionDispatch::SSL if ENV['A']",
])
def test_line_that_does_not_add_ssl(tmp_path, line):
    out = run(tmp_path, {PROD: prod(f"  config.force_ssl = ENV['X']\n  {line}")})
    assert [(f.check_id, level(f)) for f in out] == [("RB-CRY-004", "review")]


@pytest.mark.parametrize("line", [
    "config.middleware.use ActionDispatch::SSL",
    "config.middleware.unshift ActionDispatch::SSL",
    "config.middleware.insert_before 0, ActionDispatch::SSL",
    "config.middleware.insert_after Rack::Sendfile, ActionDispatch::SSL",
    "config.middleware.swap Other, ActionDispatch::SSL",
])
def test_line_that_adds_ssl(tmp_path, line):
    assert run(tmp_path, {PROD: prod(f"  config.force_ssl = false\n  {line}")}) == []


@pytest.mark.parametrize("line", [
    "config.middleware.delete ActionDispatch::SSL", "config.middleware.swap ActionDispatch::SSL, Other",
])
def test_removed_ssl_middleware_with_force_ssl(tmp_path, line):
    out = run(tmp_path, {PROD: prod(f"  config.force_ssl = true\n  {line}")})
    assert [(f.check_id, level(f)) for f in out] == [("RB-CRY-004", "review")]


# -- F: minors ------------------------------------------------------------------------
@pytest.mark.parametrize("value,expected", [
    ("'winter-' + 'garden-42'", ["review"]), ("ENV.to_h.fetch('K', 'winter-garden-42')", ["review"]),
    ("ENV.to_h.fetch('K')", []), ("'winter-' + suffix", []),
])
def test_other_literal_forms(tmp_path, value, expected):
    assert secrets(tmp_path, {X: ini(f"Mailer.smtp_password = {value}")}) == expected


def test_cors_star_added_to_a_split_list(tmp_path):
    files = {CORS: "Rails.application.config.middleware.insert_before 0, Rack::Cors do\n  allow do\n"
                   "    origins ENV.fetch('A', '').split(',') + ['*']\n"
                   "    resource '*', headers: :any, methods: [:get], credentials: true\n  end\nend\n"}
    assert hits(run(tmp_path, files), "RB-CFG-004") == ["review"]

CSP_MW = "class PolicyHeader\n  def call(env)\n    s, h, b = @app.call(env)\n    h['Content-Security-Policy'] = build\n    [s, h, b]\n  end\nend\n"


@pytest.mark.parametrize("rel,body,titles", [
    ("lib/policy_header.rb", CSP_MW, ["Content Security Policy set by own code"]),
    ("app/controllers/concerns/policy.rb", "module Policy\n  def add\n    response.headers['Content-Security-Policy'] = x\n  end\nend\n",
     ["Content Security Policy set by own code"]),
    ("lib/policy_header.rb", "# Content-Security-Policy is missing\nclass X\nend\n", ["No Content Security Policy"]),
    ("lib/policy_header.rb", CSP_MW.replace("Policy'", "Policy-Report-Only'"), ["No Content Security Policy"]),
    ("test/policy_header.rb", CSP_MW, ["No Content Security Policy"]),
])
def test_csp_written_by_own_code(tmp_path, rel, body, titles):
    base = {k: v for k, v in CLEAN.items() if "content_security_policy" not in v}
    out = [f for f in run(tmp_path, {rel: body}, base) if f.check_id == "RB-CFG-003"]
    assert [f.title for f in out] == titles and all(f.confidence == "REVIEW" for f in out)


@pytest.mark.parametrize("origins,title,conf", [
    ("origins { |source, _env| Partners.allowed?(source) }", "CORS with credentials: allowed origins not read", "REVIEW"),
    ("origins { |source, _env| true }", "CORS allows any origin with credentials", None),
])
def test_cors_title_says_what_was_read(tmp_path, origins, title, conf):
    body = ("Rails.application.config.middleware.insert_before 0, Rack::Cors do\n  allow do\n    " + origins +
            "\n    resource '/api/*', headers: :any, credentials: true\n  end\nend\n")
    out = [f for f in run(tmp_path, {"config/initializers/cors.rb": body}) if f.check_id == "RB-CFG-004"]
    assert [(f.title, f.confidence) for f in out] == [(title, conf)]
