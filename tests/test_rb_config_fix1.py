"""Review round 1 of the Ruby settings and secret rules."""
import pytest

from languages.ruby.engine.project import reset_cache
from languages.ruby.engine.rules_config import config_findings
from languages.ruby.engine.rules_secrets import secret_findings
from tests.rb_config_util import CLEAN, build, ini, prod, write


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


HEX = "4f1c2a9d8e7b6a5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c"
X = "config/initializers/x.rb"
PROD = "config/environments/production.rb"
CORS = "config/initializers/cors.rb"
CSP = "config/initializers/content_security_policy.rb"
YML = "config/secrets.yml"
DB = "config/database.yml"
STORE = "config/initializers/session_store.rb"


def run(root, files=None, base=CLEAN):
    return config_findings(build(root, {**base, **(files or {})}))


def secrets(root, files, base=CLEAN):
    return secret_findings(build(root, {**base, **files}))


def level(f):
    return "review" if f.confidence == "REVIEW" else "certain"


def hits(findings, rule):
    return [level(f) for f in findings if f.check_id == rule]


SINATRA = {"Gemfile": "gem 'sinatra'\n"}


# -- I2: config.ru -------------------------------------------------------------
@pytest.mark.parametrize("ru", [
    f"require './app'\nuse Rack::Session::Cookie, secret: '{HEX}', httponly: false\nrun App\n",
    f"map '/a' do\n  use Rack::Session::Cookie, secret: '{HEX}', httponly: false\n  run App\nend\n",
])
def test_config_ru_session_cookie_and_secret(tmp_path, ru):
    files = {**SINATRA, "config.ru": ru}
    assert hits(run(tmp_path, files, {}), "RB-SESS-001") == ["certain"]
    reset_cache()
    assert [f.file for f in secrets(tmp_path, files, {})] == ["config.ru"]


def test_config_ru_settings_on_the_app(tmp_path):
    out = run(tmp_path, {**SINATRA, "config.ru": "require './app'\nApp.set :show_exceptions, true\nrun App\n"}, {})
    assert hits(out, "RB-CFG-001") == ["certain"]


def test_rails_config_ru_is_quiet(tmp_path):
    ru = 'require_relative "config/environment"\n\nrun Rails.application\nRails.application.load_server\n'
    assert run(tmp_path, {"config.ru": ru}) == []
    assert secrets(tmp_path, {"config.ru": ru}) == []


# -- I3: literal fallbacks of ENV ----------------------------------------------
@pytest.mark.parametrize("value", [
    f"ENV['K'] || '{HEX}'", f"ENV.fetch('K', '{HEX}')", f"ENV.fetch('K') {{ '{HEX}' }}",
    f"ENV.fetch('K') do\n  '{HEX}'\nend", f"ENV['K'].presence || '{HEX}'", f"ENV.fetch('K', '{HEX}').to_s",
    f"(ENV['K'] || '{HEX}').to_s", f"ENV['K'] || ENV.fetch('J') {{ '{HEX}' }}",
    f"ENV['K'].present? ? ENV['K'] : '{HEX}'",
])
def test_env_fallback_is_review(tmp_path, value):
    out = secrets(tmp_path, {X: ini(f"Rails.application.config.secret_key_base = {value}")})
    assert [level(f) for f in out] == ["review"]


@pytest.mark.parametrize("files", [
    {YML: f'production:\n  secret_key_base: <%= ENV["K"] || "{HEX}" %>\n'},
    {YML: f'production:\n  secret_key_base: "<%= ENV.fetch(\'K\', \'{HEX}\') %>"\n'},
    {DB: 'production:\n  password: <%= ENV.fetch("P") { "Sup3rS3cretPw!" } %>\n'},
    {DB: 'production:\n  url: <%= ENV["U"] || "postgres://shop:winter42@db.internal/shop" %>\n'},
    {X: ini("Mailer.password = ENV.fetch('P') { 'winter-garden-42' }")},
])
def test_env_fallback_in_other_places(tmp_path, files):
    assert [level(f) for f in secrets(tmp_path, files)] == ["review"]


@pytest.mark.parametrize("files", [
    {YML: 'production:\n  secret_key_base: <%= ENV["K"] || Rails.application.credentials.k %>\n'},
    {DB: 'production:\n  password: <%= ENV.fetch("P") { "" } %>\n  username: <%= ENV["U"] || "shop" %>\n'},
    {X: ini("Mailer.password = ENV.fetch('P') { raise 'P is not set' }")},
    {X: ini("Mailer.password = ENV.fetch('P') { nil }")},
])
def test_env_fallback_look_alikes(tmp_path, files):
    assert secrets(tmp_path, files) == []


# -- I4: CORS origins from ENV -------------------------------------------------
CRED = "resource '*', headers: :any, methods: [:get], credentials: true"


def cors(origins, resource=CRED, head=""):
    return {CORS: head + "Rails.application.config.middleware.insert_before 0, Rack::Cors do\n  allow do\n"
            f"    {origins}\n    {resource}\n  end\nend\n"}


@pytest.mark.parametrize("files", [
    cors('origins ENV.fetch("O", "*").split(",")'),
    cors('origins *ENV.fetch("O", "*").split(",")'),
    cors('origins ENV.fetch("O") { "*" }.split(",").map(&:strip)'),
    cors('origins (ENV["O"] || "*").split(",").map { |o| o.strip }'),
    cors('origins ENV.fetch("O", "*").to_s.split(",").reject(&:blank?)'),
    cors('origins [ENV["O"] || "*"]'),
    cors("origins ALLOWED", head="ALLOWED = ENV.fetch('O', '*').split(',')\n"),
    cors("origins allowed", head="allowed = ENV.fetch('O', '*').split(',')\n"),
])
def test_cors_origins_from_env_with_star_fallback(tmp_path, files):
    assert hits(run(tmp_path, files), "RB-CFG-004") == ["review"]


@pytest.mark.parametrize("files", [
    cors('origins ENV.fetch("O", "https://a.example").split(",")'),
    cors('origins *ENV["O"].to_s.split(",")'),
])
def test_cors_origins_look_alikes(tmp_path, files):
    assert hits(run(tmp_path, files), "RB-CFG-004") == []


# -- I6: origins blocks ----------------------------------------------------------
@pytest.mark.parametrize("origins,expected", [
    ("origins { |s, _| true }", ["certain"]),
    ("origins do |s, _|\n      true\n    end", ["certain"]),
    ("origins do |s, _|\n      log(s)\n      true\n    end", ["certain"]),
    ("origins ->(s, _) { true }", ["certain"]),
    ("origins do |s, _|\n      next false unless ALLOWED.include?(s)\n      true\n    end", ["review"]),
    ("origins { |s, _| return false if s.nil?; true }", ["review"]),
    ("origins { |s, _| raise 'no' unless ok(s); true }", ["review"]),
    ("origins { |s, _| true if allowed?(s) }", ["review"]),
    ("origins { |s, _| allowed?(s) }", ["review"]),
    ("origins { |s, _| s.present? }", ["review"]),
    ("origins { |s, _| s =~ /.*/ }", ["review"]),
    ("origins { |s, _| s.start_with?('http') }", ["review"]),
    ("origins { |s, _| s == 'https://app.example' }", []),
    ("origins { |s, _| ['https://app.example'].include?(s) }", []),
    ("origins { |s, _| ALLOWED.include?(s) || s.end_with?('.shop.example') }", []),
    ("origins { |s, _| s.match?(/\\Ahttps:\\/\\/shop\\.example\\z/) }", []),
    ("origins { |s, _| false }", []),
])
def test_cors_origins_block(tmp_path, origins, expected):
    assert hits(run(tmp_path, cors(origins)), "RB-CFG-004") == expected


# -- I5: report-only CSP and secure_headers ---------------------------------------
def policy(extra):
    return {CSP: "Rails.application.configure do\n  config.content_security_policy do |p|\n"
                 f"    p.default_src :self\n    p.script_src :self\n  end\n{extra}\nend\n"}


@pytest.mark.parametrize("line", ["true", "ENV['R'] == 'true'"])
def test_report_only_csp(tmp_path, line):
    out = run(tmp_path, policy(f"  config.content_security_policy_report_only = {line}"))
    assert hits(out, "RB-CFG-003") == ["review"]
    assert "only reports" in out[0].title


@pytest.mark.parametrize("line", ["false", "!Rails.env.production?"])
def test_report_only_look_alikes(tmp_path, line):
    assert run(tmp_path, policy(f"  config.content_security_policy_report_only = {line}")) == []


def shield(body):
    return {"Gemfile": "gem 'rails'\ngem 'secure_headers'\n",
            CSP: f"SecureHeaders::Configuration.default do |config|\n{body}\nend\n"}


@pytest.mark.parametrize("body,titles", [
    ("  config.csp = { default_src: %w['self'], script_src: %w['unsafe-inline'] }", ["CSP allows inline scripts"]),
    ("  config.csp = { default_src: %w['self' 'unsafe-inline'] }", ["CSP allows inline scripts"]),
    ("  config.x_frame_options = 'ALLOWALL'", ["Frame protection header removed"]),
    ("  config.x_frame_options = SecureHeaders::OPT_OUT", ["Frame protection header removed"]),
    ("  config.csp = SecureHeaders::OPT_OUT", ["No Content Security Policy"]),
    ("  config.csp = SecureHeaders::OPT_OUT\n  config.csp_report_only = { default_src: %w['self'] }",
     ["CSP policy only reports"]),
])
def test_secure_headers_literal_settings(tmp_path, body, titles):
    out = run(tmp_path, shield(body))
    assert [f.title for f in out] == titles
    assert all(f.confidence == "REVIEW" for f in out)


@pytest.mark.parametrize("body", [
    "  config.csp = { default_src: %w['self'], script_src: %w['self'] }\n  config.x_frame_options = 'DENY'",
    "",
])
def test_secure_headers_look_alikes(tmp_path, body):
    project = build(tmp_path, {**CLEAN, **shield(body)})
    assert config_findings(project) == []
    assert not project.gaps


@pytest.mark.parametrize("body", [
    "  config.csp = build_policy", "  config.csp = { script_src: SCRIPTS }",
    "  config.x_frame_options = ENV['F']",
])
def test_secure_headers_unreadable_is_a_gap(tmp_path, body):
    project = build(tmp_path, {**CLEAN, **shield(body)})
    config_findings(project)
    assert any("secure_headers" in g.reason for g in project.gaps)


# -- minors ------------------------------------------------------------------------
@pytest.mark.parametrize("value", ["Contest2024!x", "Ch4nge-is-h3re!", "fakeR9$lqz", "s4mple-Kv81mQ"])
def test_secret_that_contains_a_dummy_word_is_review(tmp_path, value):
    out = secrets(tmp_path, {X: ini(f"Mailer.smtp_password = '{value}'")})
    assert [level(f) for f in out] == ["review"]


@pytest.mark.parametrize("value", ["changeme", "change-me-123", "your-secret-key-here", "test_password",
                                   "replace_with_real_token", "dummy", "password123", "xxxxxxxx"])
def test_obvious_placeholder_is_dropped(tmp_path, value):
    assert secrets(tmp_path, {X: ini(f"Mailer.smtp_password = '{value}'")}) == []


@pytest.mark.parametrize("files", [
    {STORE: "OPTS = { key: '_s', httponly: false }\nRails.application.config.session_store :cookie_store, **OPTS\n"},
    {STORE: "opts = { key: '_s', httponly: false }\nRails.application.config.session_store :cookie_store, opts\n"},
    {STORE: "Rails.application.config.middleware.use ActionDispatch::Session::CookieStore, httponly: false\n"},
])
def test_session_options_through_other_forms(tmp_path, files):
    assert hits(run(tmp_path, files), "RB-SESS-001") == ["certain"]


@pytest.mark.parametrize("files", [
    {"app.rb": "require 'sinatra'\nOPTS = { httponly: false }\nset :sessions, OPTS\n"},
    {"config.ru": "OPTS = { httponly: false }\nuse Rack::Session::Cookie, OPTS\nrun App\n"},
    {"config.ru": "OPTS = { httponly: false }\nuse Rack::Session::Cookie, **OPTS\nrun App\n"},
])
def test_sinatra_session_options_through_a_variable(tmp_path, files):
    assert hits(run(tmp_path, {**SINATRA, **files}, {}), "RB-SESS-001") == ["certain"]


@pytest.mark.parametrize("line", [
    "Rails.application.config.session_store :cookie_store, **cookie_options",
    "Rails.application.config.middleware.use ActionDispatch::Session::CookieStore, OPTS",
])
def test_unreadable_session_options_are_a_gap(tmp_path, line):
    project = build(tmp_path, {**CLEAN, STORE: line + "\n"})
    config_findings(project)
    assert any("cookie options" in g.reason for g in project.gaps)


def test_the_apps_own_session_options_are_no_gap(tmp_path):
    project = build(tmp_path, {**CLEAN, STORE:
                    "Rails.application.config.session_store :cookie_store, key: '_s'\n"
                    "Rails.application.config.middleware.use ActionDispatch::Session::CookieStore, "
                    "Rails.application.config.session_options\n"})
    assert config_findings(project) == []
    assert not project.gaps


@pytest.mark.parametrize("files", [
    {DB: "x: &pw winter-garden-42\nproduction:\n  password: *pw\n"},
    {DB: "development:\n  password: &pw winter-garden-42\nproduction:\n  password: *pw\n"},
])
def test_yaml_scalar_alias(tmp_path, files):
    assert [level(f) for f in secrets(tmp_path, files)] == ["review"]


# -- ssl_options and force_ssl from the environment ----------------------------------
COOKIE = {STORE: "Rails.application.config.session_store :cookie_store, key: '_s'\n"}


def tls(options, force="true"):
    return {**COOKIE, PROD: prod(f"  config.force_ssl = {force}\n  config.ssl_options = {options}")}


@pytest.mark.parametrize("options", [
    "{ hsts: { subdomains: true } }", "{ hsts: false }", "{ redirect: { exclude: ->(r) { r.path == '/up' } } }",
    "{ secure_cookies: true }",
])
def test_ssl_options_that_keep_cookies_secure(tmp_path, options):
    assert hits(run(tmp_path, tls(options)), "RB-SESS-001") == []


@pytest.mark.parametrize("options", [
    "{ secure_cookies: false }", "{ secure_cookies: ENV['S'] == '1' }", "tls_options",
])
def test_ssl_options_that_may_not_keep_cookies_secure(tmp_path, options):
    assert hits(run(tmp_path, tls(options)), "RB-SESS-001") == ["review"]


def test_secure_cookies_false_without_a_session_store(tmp_path):
    files = {PROD: prod("  config.force_ssl = true\n  config.ssl_options = { secure_cookies: false }")}
    assert hits(run(tmp_path, files), "RB-SESS-001") == ["review"]


@pytest.mark.parametrize("force", ['ENV["F"]', 'ENV.fetch("F") == "false"', 'ENV["F"].present?'])
@pytest.mark.parametrize("cookie", [{}, COOKIE])
def test_force_ssl_from_the_environment_gives_one_review(tmp_path, force, cookie):
    out = run(tmp_path, {**cookie, PROD: prod(f"  config.force_ssl = {force}")})
    assert [level(f) for f in out] == ["review"]
    assert out[0].check_id in ("RB-CRY-004", "RB-SESS-001")


# -- secret-sounding names and values ---------------------------------------------------
@pytest.mark.parametrize("name", [
    "password_reset_reason", "protected_passwords_action", "password_actions", "token_message", "secret_label",
    "password_text", "password_title", "secret_name", "token_path", "token_url", "password_type", "token_id",
    "password_count", "password_length", "token_expiry", "password_format",
])
def test_names_that_describe_a_secret(tmp_path, name):
    body = f"class A\n  def a\n    {name} = 'Reset1-flow!'\n  end\nend\n"
    assert secrets(tmp_path, {"app/controllers/a_controller.rb": body}) == []
    reset_cache()
    assert secrets(tmp_path, {X: ini(f"Rails.application.config.x.{name} = 'Reset1-flow!'")}) == []


@pytest.mark.parametrize("files", [
    {X: ini("PERMISSIONS = { 'id-token': 'write', token: 'read' }")},
    {X: ini("Rails.application.config.x.password = 'required'\nOps.token = 'enabled'\nOps.secret = 'none'")},
])
def test_permission_words_are_not_secrets(tmp_path, files):
    assert secrets(tmp_path, files) == []


def test_a_key_shape_counts_under_any_secret_name(tmp_path):
    out = secrets(tmp_path, {X: ini(f"Ops.token_id = '{'sk_' + 'live_a1B2c3D4e5F6g7H8i9J0k1L2'}'")})
    assert [level(f) for f in out] == ["certain"]


@pytest.mark.parametrize("value", ["password_reset", "Please sign in again", "forgot-password", "PasswordsMailer"])
def test_words_in_app_code_are_not_secrets(tmp_path, value):
    body = f"class A\n  def a\n    reset_token = '{value}'\n  end\nend\n"
    assert secrets(tmp_path, {"app/models/a.rb": body}) == []


@pytest.mark.parametrize("value", ["winter42", "Sup3rS3cretPw!", "correct$horse", "a8Xk29LmQz"])
def test_password_shapes_in_app_code(tmp_path, value):
    body = f"class A\n  def a\n    api_token = '{value}'\n  end\nend\n"
    assert [level(f) for f in secrets(tmp_path, {"app/models/a.rb": body})] == ["review"]
