import pytest

from languages.ruby.engine.project import reset_cache
from languages.ruby.engine.rules_config import config_findings
from tests.rb_config_util import CLEAN, CSP_COMMENTED, DEVISE_3, DEVISE_5, NEW_42, NEW_71, USER, app, build, ini, prod


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


def run(root, files=None, base=CLEAN):
    return config_findings(build(root, {**base, **(files or {})}))


def hits(findings, rule):
    """"certain" / "review" per finding of the rule."""
    return ["review" if f.confidence == "REVIEW" else "certain" for f in findings if f.check_id == rule]


PROD = "config/environments/production.rb"
APP = "config/application.rb"
X = "config/initializers/x.rb"


def prod_with(line):
    return {PROD: prod("  config.force_ssl = true\n  " + line)}


def check(tmp_path, rule, files, expected, base=CLEAN):
    assert hits(run(tmp_path, files, base), rule) == expected


def test_the_clean_app_has_no_finding(tmp_path):
    assert run(tmp_path) == []


def test_new_rails_71_app_has_one_review_for_the_missing_csp(tmp_path):
    out = run(tmp_path, base=NEW_71)
    assert [(f.check_id, f.confidence) for f in out] == [("RB-CFG-003", "REVIEW")]


def test_new_rails_42_app_has_only_review_findings(tmp_path):
    out = run(tmp_path, base=NEW_42)
    assert sorted((f.check_id, f.confidence) for f in out) == [
        ("RB-CFG-003", "REVIEW"), ("RB-CRY-004", "REVIEW"), ("RB-LOG-005", "REVIEW"), ("RB-SESS-001", "REVIEW")]


@pytest.mark.parametrize("devise", [DEVISE_5, DEVISE_3])
def test_generated_devise_initializer_has_no_certain_finding(tmp_path, devise):
    out = run(tmp_path, {"config/initializers/devise.rb": devise, "app/models/user.rb": USER,
                         "Gemfile.lock": "GEM\n  specs:\n    devise (4.9.3)\n    rails (7.1.0)\n"})
    assert all(f.confidence == "REVIEW" for f in out)
    assert [f.check_id for f in out] == (["RB-AUTH-001"] if "6..128" in devise else [])


# -- CFG-001 ------------------------------------------------------------------
@pytest.mark.parametrize("files,expected", [
    (prod_with("config.consider_all_requests_local = true"), ["certain"]),
    ({APP: app("    config.consider_all_requests_local = true"), PROD: prod("  config.force_ssl = true")}, ["certain"]),
    (prod_with('config.consider_all_requests_local = ENV.fetch("DEBUG_PAGES", "true") == "true"'), ["review"]),
    (prod_with("config.consider_all_requests_local = true if ENV['DEBUG']"), ["review"]),
])
def test_cfg001_detailed_errors(tmp_path, files, expected):
    check(tmp_path, "RB-CFG-001", files, expected)


@pytest.mark.parametrize("files", [
    {APP: app("    config.consider_all_requests_local = true")},                # production.rb sets false again
    {APP: app("    config.consider_all_requests_local = true if Rails.env.development?")},
    {"config/environments/development.rb": prod("  config.consider_all_requests_local = true")},
    prod_with('config.consider_all_requests_local = ENV["DEBUG_PAGES"].present?'),
])
def test_cfg001_look_alikes(tmp_path, files):
    check(tmp_path, "RB-CFG-001", files, [])


# -- CFG-002 ------------------------------------------------------------------
@pytest.mark.parametrize("files,expected", [
    ({APP: app('    config.hosts << "shop.example"'), PROD: prod("  config.force_ssl = true\n  config.hosts.clear")},
     ["certain"]),
    (prod_with('config.hosts = ["shop.example"]\n  config.hosts = nil'), ["certain"]),
    (prod_with('config.hosts << "shop.example"\n  config.hosts << /.*/'), ["certain"]),
    (prod_with('config.hosts << "shop.example"\n  config.hosts.clear if ENV["ANY_HOST"]'), ["review"]),
])
def test_cfg002_host_authorization(tmp_path, files, expected):
    check(tmp_path, "RB-CFG-002", files, expected)


@pytest.mark.parametrize("files", [
    prod_with("config.hosts.clear"),                                            # nothing was set
    prod_with('config.hosts = ["shop.example"]'),
    prod_with('config.hosts.clear\n  config.hosts << "shop.example"'),
    {APP: app('    config.hosts << "a.example"\n    config.hosts.clear if Rails.env.development?')},
    {X: ini('Rails.application.config.hosts << ".shop.example"')},
])
def test_cfg002_look_alikes(tmp_path, files):
    check(tmp_path, "RB-CFG-002", files, [])


SIN = {"Gemfile": "gem 'sinatra'\n"}


def sinatra(body):
    return {"app.rb": f"require 'sinatra/base'\nclass Web < Sinatra::Base\n{body}\nend\n"}


@pytest.mark.parametrize("rule,body,expected", [
    ("RB-CFG-002", "  disable :protection", ["certain"]),
    ("RB-CFG-002", "  set :protection, false", ["certain"]),
    ("RB-CFG-002", "  disable :protection if ENV['X']", ["review"]),
    ("RB-CFG-002", "  configure :development do\n    disable :protection\n  end", []),
    ("RB-CFG-002", "  set :protection, except: :json_csrf", []),
    ("RB-CFG-003", "  set :protection, except: :frame_options", ["review"]),
    ("RB-CFG-001", "  set :show_exceptions, true", ["certain"]),
    ("RB-CFG-001", "  configure :production do\n    enable :show_exceptions\n  end", ["certain"]),
    ("RB-CFG-001", "  set :environment, :development", ["review"]),
    ("RB-CFG-001", "  set :show_exceptions, false\n  enable :dump_errors", []),
    ("RB-CFG-001", "  set :show_exceptions, development?", []),
    ("RB-CFG-001", "  configure :development do\n    set :show_exceptions, true\n  end", []),
])
def test_sinatra_switches(tmp_path, rule, body, expected):
    check(tmp_path, rule, sinatra(body), expected, base=SIN)


# -- CFG-003 ------------------------------------------------------------------
HEADERS = "Rails.application.config.action_dispatch.default_headers"
CSP = "config/initializers/content_security_policy.rb"


def csp(body, extra=""):
    return {CSP: f"Rails.application.configure do\n  config.content_security_policy do |p|\n{body}\n  end\n{extra}\nend\n"}


@pytest.mark.parametrize("files,expected", [
    ({X: ini(f"{HEADERS}.delete('X-Frame-Options')")}, ["certain"]),
    ({X: ini(f"{HEADERS}.clear")}, ["certain"]),
    ({X: ini(f"{HEADERS} = {{}}")}, ["review"]),                                 # may come too late
    ({APP: app("    config.action_dispatch.default_headers = {}")}, ["certain"]),
    ({X: ini(f"{HEADERS}['X-Frame-Options'] = 'ALLOWALL'")}, ["certain"]),
    ({X: ini(f"{HEADERS}.delete('X-Frame-Options') if ENV['EMBED']")}, ["review"]),
    (csp("    p.script_src :self, :unsafe_inline"), ["certain"]),
    (csp("    p.default_src :self, :unsafe_inline"), ["certain"]),
    (csp("    p.script_src :self, :unsafe_inline", "  config.content_security_policy_report_only = true"), ["review"]),
    ({CSP: CSP_COMMENTED}, ["review"]),
])
def test_cfg003_headers_and_csp(tmp_path, files, expected):
    check(tmp_path, "RB-CFG-003", files, expected)


@pytest.mark.parametrize("files", [
    {X: ini(f"{HEADERS}.delete('X-Frame-Options')"),
     **csp("    p.script_src :self\n    p.frame_ancestors :none")},
    {X: ini(f"{HEADERS}['X-Frame-Options'] = 'DENY'")},
    {X: ini(f"{HEADERS}.delete('X-XSS-Protection')")},
    csp("    p.script_src :self\n    p.style_src :self, :unsafe_inline"),
    csp("    p.default_src :self, :unsafe_inline\n    p.script_src :self"),
    csp("    p.script_src :self, :unsafe_inline if Rails.env.development?"),
    csp("    p.script_src :self, :unsafe_inline",
        "  config.content_security_policy_nonce_generator = ->(r) { SecureRandom.base64(16) }"),
    {CSP: CSP_COMMENTED, APP: app("    config.api_only = true")},
    {CSP: CSP_COMMENTED, "Gemfile": "gem 'rails'\ngem 'secure_headers'\n"},
])
def test_cfg003_look_alikes(tmp_path, files):
    check(tmp_path, "RB-CFG-003", files, [])


# -- CFG-004 ------------------------------------------------------------------
CORS = "config/initializers/cors.rb"


def cors(origins, resource="resource '*', headers: :any, methods: [:get, :post]"):
    return {CORS: "Rails.application.config.middleware.insert_before 0, Rack::Cors do\n  allow do\n"
                  f"    {origins}\n    {resource}\n  end\nend\n"}


CRED = "resource '*', headers: :any, credentials: true"


@pytest.mark.parametrize("files,expected", [
    (cors("origins /.*/", CRED), ["certain"]),
    (cors("origins { |source, env| true }", CRED), ["certain"]),
    (cors("origins '*'", CRED), ["review"]),
    (cors("origins '*'"), ["review"]),
    (cors('origins ENV.fetch("CORS_ORIGINS", "*")', CRED), ["review"]),
])
def test_cfg004_cors(tmp_path, files, expected):
    check(tmp_path, "RB-CFG-004", files, expected)


@pytest.mark.parametrize("files", [
    cors("origins 'https://app.example'", CRED),
    cors("origins /\\Ahttps:\\/\\/.*\\.shop\\.example\\z/", CRED),
    cors("origins '*'", "resource '/assets/*', headers: :any, methods: [:get]"),
    {CORS: "# Rails.application.config.middleware.insert_before 0, Rack::Cors do\n#   allow do\n"
           "#     origins 'example.com'\n#   end\n# end\n"},
    cors('origins ENV["CORS_ORIGINS"]', CRED),
])
def test_cfg004_look_alikes(tmp_path, files):
    check(tmp_path, "RB-CFG-004", files, [])


# -- CFG-005 ------------------------------------------------------------------
@pytest.mark.parametrize("files,expected", [
    ({X: ini("ActionController::Parameters.permit_all_parameters = true")}, ["certain"]),
    ({APP: app("    config.action_controller.permit_all_parameters = true")}, ["certain"]),
    ({APP: app("    config.action_controller.permit_all_parameters = false")}, []),
    ({"config/environments/development.rb": prod("  config.action_controller.permit_all_parameters = true")}, []),
    (prod_with('config.action_controller.action_on_unpermitted_parameters = :log'), []),
])
def test_cfg005_permit_all(tmp_path, files, expected):
    check(tmp_path, "RB-CFG-005", files, expected)


# -- CRY-004 ------------------------------------------------------------------
@pytest.mark.parametrize("files,expected", [
    ({PROD: prod("  config.force_ssl = false")}, ["certain"]),
    ({PROD: prod("  # config.force_ssl = true")}, ["review"]),
    ({PROD: prod("  config.assume_ssl = true\n  config.force_ssl = false")}, ["review"]),
    ({PROD: prod('  config.force_ssl = false\n  config.ssl_options = { hsts: false }')}, ["review"]),
    ({PROD: prod('  config.force_ssl = ENV.fetch("FORCE_SSL", "false") == "true"')}, ["review"]),
    ({PROD: prod('  config.force_ssl = false if ENV["PLAIN"]')}, ["review"]),
    ({PROD: prod('  config.force_ssl = true if ENV["TLS"]')}, ["review"]),        # off without it
])
def test_cry004_tls(tmp_path, files, expected):
    check(tmp_path, "RB-CRY-004", files, expected)


@pytest.mark.parametrize("files", [
    {APP: app("    config.force_ssl = false")},                                 # production.rb turns it on
    {PROD: prod('  config.force_ssl = ENV["FORCE_SSL"].present?\n  config.force_ssl = true')},
    {PROD: prod('  config.force_ssl = ENV.fetch("FORCE_SSL", "true") == "true"')},
    {PROD: prod("  config.middleware.use ActionDispatch::SSL")},
    {"config/environments/development.rb": prod("  config.force_ssl = false")},
])
def test_cry004_look_alikes(tmp_path, files):
    check(tmp_path, "RB-CRY-004", files, [])


# -- LOG-001 / LOG-005 --------------------------------------------------------
FILTER = "config/initializers/filter_parameter_logging.rb"


def filters(body):
    return {FILTER: f"Rails.application.config.filter_parameters {body}\n"}


@pytest.mark.parametrize("files,expected", [
    (filters("+= [:token, :secret]"), ["certain"]),
    (filters("= []"), ["certain"]),
    (filters("+= [:token, SENSITIVE_PARAMS]"), ["review"]),
    (filters("+= [->(k, v) { v.replace('x') if k == 'password' }]"), ["review"]),
    ({FILTER: "# nothing here\n"}, ["review"]),
])
def test_log001_filter_list(tmp_path, files, expected):
    check(tmp_path, "RB-LOG-001", files, expected)


@pytest.mark.parametrize("files", [
    filters("+= [:password]"),
    filters("+= [:passw]"),
    filters("+= %w[password token]"),
    filters("<< /passw/i"),
    {**filters("+= [:token]"), X: ini("Rails.application.config.filter_parameters << 'password'")},
])
def test_log001_look_alikes(tmp_path, files):
    check(tmp_path, "RB-LOG-001", files, [])


@pytest.mark.parametrize("line,expected", [
    ("config.log_level = :debug", ["review"]),
    ('config.log_level = ENV.fetch("LOG_LEVEL", "debug")', ["review"]),
    ('config.log_level = ENV.fetch("LOG_LEVEL", "info")', []),
    ("config.log_level = :info", []),
    ("config.log_level = :debug if Rails.env.development?", []),
])
def test_log005_debug_level(tmp_path, line, expected):
    check(tmp_path, "RB-LOG-005", prod_with(line), expected)


# -- SESS-001 -----------------------------------------------------------------
STORE = "config/initializers/session_store.rb"


def store(options):
    return {STORE: f"Rails.application.config.session_store :cookie_store, key: '_shop', {options}\n"}


NO_SSL = {PROD: prod("  # config.force_ssl = true")}


@pytest.mark.parametrize("files,expected", [
    (store("httponly: false"), ["certain"]),
    ({**store("same_site: :none, secure: false"), **NO_SSL}, ["certain"]),
    (store("same_site: :none, secure: false"), []),                             # force_ssl marks the cookie secure
    (store("httponly: false, secure: true"), ["certain"]),
    ({**store("same_site: :lax"), **NO_SSL}, ["review"]),
    (store("same_site: :none"), []),                                            # force_ssl marks the cookie secure
    ({**store("same_site: :none"), **NO_SSL}, ["review"]),
])
def test_sess001_cookie_flags(tmp_path, files, expected):
    check(tmp_path, "RB-SESS-001", files, expected)


@pytest.mark.parametrize("files", [
    store("same_site: :lax"),
    {**store("secure: Rails.env.production?"), **NO_SSL},
    {**store("secure: true, httponly: true"), **NO_SSL},
    {STORE: "Rails.application.config.session_store :cookie_store, key: '_a', httponly: false\n"
            "Rails.application.config.session_store :cookie_store, key: '_a'\n"},
])
def test_sess001_look_alikes(tmp_path, files):
    check(tmp_path, "RB-SESS-001", files, [])


@pytest.mark.parametrize("body,expected", [
    ("  set :sessions, httponly: false", ["certain"]),
    ("  use Rack::Session::Cookie, secret: ENV['S'], same_site: :none, secure: false", ["certain"]),
    ("  enable :sessions", []),
    ("  use Rack::Session::Cookie, secret: ENV['S']", []),
])
def test_sess001_sinatra(tmp_path, body, expected):
    check(tmp_path, "RB-SESS-001", sinatra(body), expected, base=SIN)


# -- AUTH-001 -----------------------------------------------------------------
DEV = "config/initializers/devise.rb"
LOCK = {"Gemfile.lock": "GEM\n  specs:\n    devise (4.9.3)\n    rails (7.1.0)\n", "app/models/user.rb": USER}


def devise(line):
    if "password_length" not in line:
        line = "config.password_length = 8..128\n  " + line
    return {**LOCK, DEV: f"Devise.setup do |config|\n  {line}\nend\n"}


@pytest.mark.parametrize("files,expected", [
    (devise("config.password_length = 4..128"), ["certain"]),
    (devise("config.password_length = 6..128"), ["review"]),
    (devise("config.stretches = Rails.env.test? ? 1 : 4"), ["certain"]),
    (devise("config.stretches = 1"), ["certain"]),
    (devise("config.paranoid = false"), ["review"]),
    (devise("config.lock_strategy = :none"), ["review"]),
    (devise("config.reset_password_within = 3.days"), ["review"]),
    ({**devise("config.password_length = 4..128"), "app/models/user.rb": "class User\nend\n"}, ["review"]),
    ({**devise("config.password_length = 8..128"),
      "app/models/user.rb": "class User\n  devise :validatable, password_length: 4..20\nend\n"}, ["review"]),
])
def test_auth001_devise(tmp_path, files, expected):
    check(tmp_path, "RB-AUTH-001", files, expected)


@pytest.mark.parametrize("files", [
    devise("config.password_length = 8..128"),
    devise("config.password_length = 12..128"),
    devise("config.stretches = Rails.env.test? ? 1 : 12"),
    devise("config.stretches = 1 if Rails.env.test?"),
    devise("config.paranoid = true\n  config.reset_password_within = 2.hours"),
    devise("config.lock_strategy = :failed_attempts"),
])
def test_auth001_look_alikes(tmp_path, files):
    check(tmp_path, "RB-AUTH-001", files, [])


def test_auth001_unset_password_length_is_devise_default_of_six(tmp_path):
    check(tmp_path, "RB-AUTH-001", {**LOCK, DEV: "Devise.setup do |config|\n  config.stretches = 12\nend\n"}, ["review"])


# -- XSS-004 / DESER-001 ------------------------------------------------------
@pytest.mark.parametrize("files,expected", [
    ({APP: app("    config.active_support.escape_html_entities_in_json = false")}, ["certain"]),
    ({X: ini("ActiveSupport.escape_html_entities_in_json = false")}, ["certain"]),
    ({APP: app("    config.active_support.escape_html_entities_in_json = true")}, []),
    ({"config/environments/test.rb": prod("  config.active_support.escape_html_entities_in_json = false")}, []),
])
def test_xss004_json_escaping(tmp_path, files, expected):
    check(tmp_path, "RB-XSS-004", files, expected)


SER = "Rails.application.config.action_dispatch.cookies_serializer"
OLD = {APP: app(defaults=None), "Gemfile": "gem 'rails', '5.2.8'\n"}


@pytest.mark.parametrize("files,expected", [
    ({X: ini(f"{SER} = :marshal")}, ["certain"]),
    ({X: ini(f"{SER} = :hybrid")}, ["review"]),
    (OLD, ["review"]),                                                          # unset: Marshal before 7.0
    ({**OLD, X: ini(f"{SER} = :json if ENV['JSON']")}, ["review"]),
    (prod_with("config.active_record.use_yaml_unsafe_load = true"), ["review"]),
])
def test_deser001(tmp_path, files, expected):
    check(tmp_path, "RB-DESER-001", files, expected)


@pytest.mark.parametrize("files", [
    {X: ini(f"{SER} = :json")},
    {**OLD, X: ini(f"{SER} = :json")},
    {APP: app(defaults="7.0")},
    {APP: app("    config.api_only = true", defaults=None), "Gemfile": "gem 'rails', '6.1.0'\n"},
    {APP: app(f"    config.action_dispatch.cookies_serializer = :marshal"), X: ini(f"{SER} = :json")},
    prod_with("config.active_record.use_yaml_unsafe_load = false"),
])
def test_deser001_look_alikes(tmp_path, files):
    check(tmp_path, "RB-DESER-001", files, [])


def test_rules_stay_quiet_without_a_web_app(tmp_path):
    assert config_findings(build(tmp_path, {"Gemfile": "gem 'rake'\n", "lib/tool.rb": "module Tool\nend\n"})) == []
