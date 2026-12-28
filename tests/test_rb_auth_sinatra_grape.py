import pytest

from languages.ruby.engine import auth as auth_mod
from languages.ruby.engine.auth import PROTECTED, UNKNOWN, UNPROTECTED, AuthInfo
from languages.ruby.engine.auth_rack import (pattern_applies, resolve_grape, resolve_grape_safe, resolve_sinatra,
                                             resolve_sinatra_safe)
from languages.ruby.engine.grape_routes import grape_routes
from languages.ruby.engine.project import get_project, reset_cache
from languages.ruby.engine.sinatra_routes import sinatra_apps


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


def w(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def sin(root, files):
    files = {"Gemfile": "gem 'sinatra'\n", **files}
    for rel, t in files.items():
        w(root, rel, t)
    reset_cache()
    p = get_project(root)
    apps, routes = sinatra_apps(p)
    amap = {a.name: a for a in apps}
    return p, {r.path: resolve_sinatra(p, amap[r.app], r) for r in routes}


def grp(root, files, mounts=None):
    for rel, t in files.items():
        w(root, rel, t)
    reset_cache()
    p = get_project(root)
    return p, {r.path: resolve_grape(p, r) for r in grape_routes(p, mounts)}


BASE = "require 'sinatra/base'\n"
APP_GET = "class App < Sinatra::Base\n  get '/a' do\n    'a'\n  end\nend\n"


# ---- Sinatra ----
def test_reexports():
    assert auth_mod.resolve_sinatra is resolve_sinatra and auth_mod.resolve_grape_safe is resolve_grape_safe
    assert auth_mod.resolve_sinatra_safe is resolve_sinatra_safe and auth_mod.resolve_grape is resolve_grape


def test_before_all_protects_every_route(tmp_path):
    src = ("require 'sinatra'\nbefore do\n  halt 401 unless session[:uid]\nend\nget '/a' do\n  'a'\nend\n"
           "get '/b' do\n  'b'\nend\n")
    _, r = sin(tmp_path, {"app.rb": src})
    assert r["/a"].state == r["/b"].state == PROTECTED
    assert r["/a"].source == "before filter (app.rb:2)"


def test_pattern_filter_protects_only_matching(tmp_path):
    src = ("require 'sinatra'\nbefore '/admin/*' do\n  halt 401 unless session[:uid]\nend\n"
           "get '/admin/x' do\n  'a'\nend\nget '/public' do\n  'b'\nend\n")
    _, r = sin(tmp_path, {"app.rb": src})
    assert r["/admin/x"].state == PROTECTED
    assert r["/public"].state == UNPROTECTED


def test_pattern_matching_rules():
    assert pattern_applies("/admin/*", "/admin/a/b") is True
    assert pattern_applies("/u/:id", "/u/5") is True
    assert pattern_applies("/u/:id", "/u/5/x") is False
    assert pattern_applies("/admin/*", "/public") is False
    assert pattern_applies("/admin/*", "/admin/:id") is True
    assert pattern_applies("/a/:x", "/a/*") is None
    assert pattern_applies("/admin/*", "/:s/panel") is None
    assert pattern_applies("regex:/x", "/x") is None
    assert pattern_applies(None, "/x") is True


def test_conditioned_and_regex_filters_unknown(tmp_path):
    src = ("require 'sinatra'\nbefore '/x', provides: :json do\n  halt 401 unless session[:uid]\nend\n"
           "get '/x' do\n  'a'\nend\n")
    _, r = sin(tmp_path, {"app.rb": src})
    assert r["/x"].state == UNKNOWN
    reset_cache()
    src = "require 'sinatra'\nbefore %r{/x} do\n  halt 401 unless session[:uid]\nend\nget '/x' do\n  'a'\nend\n"
    _, r = sin(tmp_path, {"app.rb": src})
    assert r["/x"].state == UNKNOWN


def test_config_ru_known_middleware_protects(tmp_path):
    files = {"app.rb": BASE + APP_GET,
             "config.ru": "require './app'\nuse Rack::Auth::Basic, 'r' do |u, p|\n  u == 'x' && p == ENV['P']\nend\nrun App\n"}
    _, r = sin(tmp_path, files)
    assert r["/a"].state == PROTECTED
    assert r["/a"].source == "use Rack::Auth::Basic (config.ru:2)"


def test_always_true_basic_block_is_unknown(tmp_path):
    files = {"app.rb": BASE + APP_GET, "config.ru": "use Rack::Auth::Basic do |u, p|\n  true\nend\nrun App\n"}
    _, r = sin(tmp_path, files)
    assert r["/a"].state == UNKNOWN


def test_conditional_middleware_unknown(tmp_path):
    files = {"app.rb": BASE + APP_GET, "config.ru": "use Rack::Auth::Basic if ENV['AUTH']\nrun App\n"}
    _, r = sin(tmp_path, files)
    assert r["/a"].state == UNKNOWN


def test_project_middleware_denying_is_unknown(tmp_path):
    files = {"app.rb": BASE + "class App < Sinatra::Base\n  use Gate\n  get '/a' do\n    'a'\n  end\nend\n",
             "gate.rb": "class Gate\n  def call(env)\n    [401, {}, []]\n  end\nend\n"}
    _, r = sin(tmp_path, files)
    assert r["/a"].state == UNKNOWN


def test_other_middleware_ignored(tmp_path):
    files = {"app.rb": BASE + "class App < Sinatra::Base\n  use Rack::Deflater\n  get '/a' do\n    'a'\n  end\nend\n"}
    _, r = sin(tmp_path, files)
    assert r["/a"].state == UNPROTECTED


def test_unresolved_middleware_unknown(tmp_path):
    files = {"app.rb": BASE + "class App < Sinatra::Base\n  use make_mw\n  get '/a' do\n    'a'\n  end\nend\n"}
    _, r = sin(tmp_path, files)
    assert r["/a"].state == UNKNOWN


def test_helper_resolved_from_app_helpers(tmp_path):
    src = ("class App < Sinatra::Base\n  helpers do\n    def current_user\n      session[:uid]\n    end\n"
           "    def authenticate!\n      halt 401 unless current_user\n    end\n  end\n"
           "  before { authenticate! }\n  get '/a' do\n    'a'\n  end\nend\n")
    _, r = sin(tmp_path, {"app.rb": BASE + src})
    assert r["/a"].state == UNKNOWN


def test_noop_helper_not_trusted(tmp_path):
    src = ("class App < Sinatra::Base\n  helpers do\n    def authenticate!\n      true\n    end\n  end\n"
           "  before { authenticate! }\n  get '/a' do\n    'a'\n  end\nend\n")
    _, r = sin(tmp_path, {"app.rb": BASE + src})
    assert r["/a"].state != PROTECTED


def test_inline_route_guard(tmp_path):
    src = "require 'sinatra'\nget '/a' do\n  halt 401 unless session[:uid]\n  'a'\nend\nget '/b' do\n  'b'\nend\n"
    _, r = sin(tmp_path, {"app.rb": src})
    assert r["/a"].state == UNKNOWN and r["/b"].state == UNPROTECTED


def test_namespace_filter_scope(tmp_path):
    src = ("require 'sinatra'\nrequire 'sinatra/namespace'\nnamespace '/api' do\n  before do\n"
           "    halt 401 unless session[:uid]\n  end\n  get '/x' do\n    'a'\n  end\nend\nget '/home' do\n  'h'\nend\n")
    _, r = sin(tmp_path, {"app.rb": src})
    assert r["/api/x"].state == PROTECTED
    assert r["/home"].state == UNPROTECTED


def test_partial_app_unknown(tmp_path):
    src = "class App < Sinatra::Base\n  get '/a' do\n    'a'\n  end\n  def broken(\nend\n"
    _, r = sin(tmp_path, {"app.rb": BASE + src})
    assert r["/a"].state == UNKNOWN


def test_custom_route_condition_unknown(tmp_path):
    src = "require 'sinatra'\nget '/a', auth: :user do\n  'a'\nend\n"
    _, r = sin(tmp_path, {"app.rb": src})
    assert r["/a"].state == UNKNOWN


def test_sinatra_safe_wraps_exceptions(tmp_path):
    p, _ = sin(tmp_path, {"app.rb": "require 'sinatra'\nget '/a' do\n  'a'\nend\n"})
    apps, routes = sinatra_apps(p)
    info = resolve_sinatra_safe(p, None, routes[0])
    assert info.state == UNKNOWN and info.reasons and isinstance(info, AuthInfo)


# ---- Grape ----
HELP = ("  helpers do\n    def current_user\n      @current_user ||= User.find_by(token: headers['X-Token'])\n    end\n"
        "    def authenticate!\n      error!('401 Unauthorized', 401) unless current_user\n    end\n  end\n")


def test_grape_filter_with_project_helper_protected(tmp_path):
    src = f"class API < Grape::API\n{HELP}  before {{ authenticate! }}\n  get :ping do\n    {{ ok: 1 }}\n  end\nend\n"
    _, r = grp(tmp_path, {"app/api.rb": src})
    assert r["/ping"].state == UNKNOWN


def test_grape_no_filter_unprotected(tmp_path):
    _, r = grp(tmp_path, {"app/api.rb": "class API < Grape::API\n  get :ping do\n    1\n  end\nend\n"})
    assert r["/ping"].state == UNPROTECTED


def test_grape_filter_unresolved_and_noop_helper(tmp_path):
    src = "class API < Grape::API\n  before(&:check!)\n  get :ping do\n    1\n  end\nend\n"
    _, r = grp(tmp_path, {"app/api.rb": src})
    assert r["/ping"].state == UNKNOWN
    reset_cache()
    src = ("class API < Grape::API\n  helpers do\n    def authenticate!\n      true\n    end\n  end\n"
           "  before { authenticate! }\n  get :ping do\n    1\n  end\nend\n")
    _, r = grp(tmp_path, {"app/api.rb": src})
    assert r["/ping"].state != PROTECTED


def test_grape_last_helper_definition_wins(tmp_path):
    src = ("class API < Grape::API\n  helpers do\n    def authenticate!\n      error!('x', 401)\n    end\n  end\n"
           "  helpers do\n    def authenticate!\n      true\n    end\n  end\n"
           "  before { authenticate! }\n  get :ping do\n    1\n  end\nend\n")
    _, r = grp(tmp_path, {"app/api.rb": src})
    assert r["/ping"].state != PROTECTED


def test_grape_http_basic_and_scope(tmp_path):
    src = ("class API < Grape::API\n  namespace :a do\n    http_basic do |u, p|\n      u == 'x' && p == ENV['P']\n    end\n"
           "    get :in do\n      1\n    end\n  end\n  get :out do\n    2\n  end\nend\n")
    _, r = grp(tmp_path, {"app/api.rb": src})
    assert r["/a/in"].state == UNKNOWN
    assert r["/out"].state == UNPROTECTED


def test_grape_http_basic_after_route_does_not_apply(tmp_path):
    src = ("class API < Grape::API\n  get :early do\n    1\n  end\n  http_basic do |u, p|\n    u == 'x'\n  end\n"
           "  get :late do\n    2\n  end\nend\n")
    _, r = grp(tmp_path, {"app/api.rb": src})
    assert r["/early"].state == UNPROTECTED and r["/late"].state == UNKNOWN


def test_grape_doorkeeper_filter(tmp_path):
    src = "class API < Grape::API\n  before { doorkeeper_authorize! }\n  get :ping do\n    1\n  end\nend\n"
    _, r = grp(tmp_path, {"app/api.rb": src})
    assert r["/ping"].state == UNKNOWN


def test_grape_oauth2_needs_wine_bouncer_and_attaches_to_next_route(tmp_path):
    body = "  oauth2 'public'\n  get :a do\n    1\n  end\n  get :b do\n    2\n  end\nend\n"
    _, r = grp(tmp_path, {"app/api.rb": "class API < Grape::API\n" + body})
    assert r["/a"].state == UNKNOWN          # no wine_bouncer middleware evidence
    reset_cache()
    files = {"app/api.rb": "class API < Grape::API\n  use ::WineBouncer::OAuth2\n" + body,
             "Gemfile": "gem 'wine_bouncer'\n"}
    _, r = grp(tmp_path, files)
    assert r["/a"].state == UNKNOWN and r["/b"].state == UNPROTECTED


def test_grape_mount_ctx_inherited(tmp_path):
    p, _ = grp(tmp_path, {"Gemfile": "gem 'devise'\n", "app/api.rb": "class API < Grape::API\n  get :ping do\n    1\n  end\nend\n"})
    route = grape_routes(p)[0]
    ctx = {"auth": [{"mode": "authenticate", "scope": "user", "file": "config/routes.rb", "line": 3}],
           "constraints": [], "defaults": {}, "mount": None}
    assert resolve_grape(p, route, mount_ctx=ctx).state == UNKNOWN
    assert resolve_grape(p, route, mount_ctx=None).state == UNPROTECTED


def test_grape_partial_api_unknown(tmp_path):
    src = "class API < Grape::API\n  get :ping do\n    1\n  end\n  def broken(\nend\n"
    _, r = grp(tmp_path, {"app/api.rb": src})
    assert r["/ping"].state == UNKNOWN


def test_grape_safe_wraps_exceptions(tmp_path):
    p, _ = grp(tmp_path, {"app/api.rb": "class API < Grape::API\n  get :ping do\n    1\n  end\nend\n"})
    route = grape_routes(p)[0]
    route.block = None   # forces an AttributeError inside the resolver
    info = resolve_grape_safe(p, route)
    assert info.state == UNKNOWN and "AttributeError" in info.reasons[0]


# ---- fix round 1 ----
def test_pattern_edge_cases():
    for path in ("/administrator", "/adminx", "/admin"):
        assert pattern_applies("/admin*", path) is True
    assert pattern_applies("/admin/*", "/admin") is False
    assert pattern_applies("/admin/*", "/administrator") is False


def _helper_app(order):
    deny = "  helpers do\n    def authenticate!\n      halt 401 unless session[:uid]\n    end\n  end\n"
    cdef = "  def authenticate!\n    true\n  end\n"
    use = "  before { authenticate! }\n  get '/a' do\n    'a'\n  end\n"
    body = (deny + cdef + use) if order == 0 else (cdef + deny + use)
    return BASE + "class App < Sinatra::Base\n" + body + "end\n"


def test_sinatra_helper_and_class_def_same_name_unknown(tmp_path):
    for order in (0, 1):
        sub = tmp_path / f"o{order}"
        sub.mkdir()
        _, r = sin(sub, {"app.rb": _helper_app(order)})
        assert r["/a"].state == UNKNOWN, order


def test_grape_helper_and_class_def_same_name_unknown(tmp_path):
    deny = "  helpers do\n    def authenticate!\n      error!('x', 401)\n    end\n  end\n"
    cdef = "  def authenticate!\n    true\n  end\n"
    use = "  before { authenticate! }\n  get :ping do\n    1\n  end\n"
    for order, body in enumerate((deny + cdef + use, cdef + deny + use)):
        sub = tmp_path / f"o{order}"
        sub.mkdir()
        _, r = grp(sub, {"app/api.rb": "class API < Grape::API\n" + body + "end\n"})
        assert r["/ping"].state == UNKNOWN, order


MAPPED = {"app.rb": BASE + "class App < Sinatra::Base\n  before '/admin/*' do\n    halt 401 unless session[:uid]\n  end\n"
          "  get '/admin/x' do\n    'a'\n  end\nend\n",
          "config.ru": "map '/v1' do\n  run App\nend\n"}


def test_mounted_prefix_filter_is_app_relative(tmp_path):
    _, r = sin(tmp_path, MAPPED)
    assert r["/v1/admin/x"].state == PROTECTED
    sub = tmp_path / "other"
    sub.mkdir()
    files = dict(MAPPED)
    files["app.rb"] = files["app.rb"].replace("'/admin/*'", "'/v1/admin/*'")
    _, r = sin(sub, files)
    assert r["/v1/admin/x"].state == UNPROTECTED


def test_conditional_middleware_forms_all_unknown(tmp_path):
    use_b = "use Rack::Auth::Basic do |u, p|\n  u == 'a' && p == ENV['P']\nend\n"
    forms = [
        "use Rack::Auth::Basic if ENV['A']\n",
        "use Rack::Auth::Basic unless ENV['A']\n",
        "if ENV['A']\n  " + use_b + "else\n  use Rack::Deflater\nend\n",
        "configure :production do\n  " + use_b + "end\n",
        "[1].each do\n  " + use_b + "end\n",
        "ENV['A'] && use(Rack::Auth::Basic) { |u, p| u == 'a' }\n",
    ]
    for i, ru in enumerate(forms):
        sub = tmp_path / f"f{i}"
        sub.mkdir()
        _, r = sin(sub, {"app.rb": BASE + APP_GET, "config.ru": ru + "run App\n"})
        assert r["/a"].state == UNKNOWN, (i, r["/a"].reasons)
    sub = tmp_path / "plain"
    sub.mkdir()
    _, r = sin(sub, {"app.rb": BASE + APP_GET, "config.ru": "configure do\n  " + use_b + "end\nrun App\n"})
    assert r["/a"].state == PROTECTED


# -- Grape APIs mounted outside a Grape class body -----------------------------------------------------------------
def _api(name, body=""):
    return (f"module API\n  class {name} < Grape::API\n{body}"
            f"    get '/{name.lower()}' do\n      'x'\n    end\n  end\nend\n")


EXT = {"app/api/root.rb": _api("Root"), "app/api/things.rb": _api("Things", "    mount API::Nested\n"),
       "app/api/nested.rb": _api("Nested")}
OUTSIDE = "is also mounted outside a Grape class"


@pytest.mark.parametrize("wrap", [
    "initializer 'x' do\n  add_api_endpoint 'API::Root' do\n    mount ::API::Things\n  end\nend\n",
    "API::Root.class_eval do\n  mount API::Things\nend\n",
    "Rails.application.config.to_prepare { API::Root.mount API::Things }\n",
    "API::Root.mount(API::Things => '/t')\n",
    "API::Root.send(:mount, API::Things)\n",
    "module API\n  class Root\n    def self.wire!\n      mount Things\n    end\n  end\nend\n",
    "module API\n  Root.class_eval do\n    mount Things\n  end\nend\n",
])
def test_grape_api_mounted_outside_a_class_body_is_unknown(tmp_path, wrap):
    p, r = grp(tmp_path, {**EXT, "config/initializers/api.rb": wrap})
    for path in ("/things", "/nested"):
        hit = [v for k, v in r.items() if k.endswith(path)]
        assert hit and all(v.state == UNKNOWN for v in hit), (path, r)
        assert all(any("API API::Things " + OUTSIDE + " (config/initializers/api.rb:" in x for x in v.reasons)
                   for v in hit), hit[0].reasons
    assert [v.state for k, v in r.items() if k.endswith("/root")] == [UNPROTECTED]
    assert any(OUTSIDE in g.reason and g.file == "config/initializers/api.rb" for g in p.gaps)


def test_grape_api_mounted_only_in_classes_or_rails_routes_is_unchanged(tmp_path):
    files = {**EXT, "app/api/root.rb": _api("Root", "    mount API::Things\n    mount API::Concerned\n"),
             "app/api/concerned.rb": _api("Concerned"),
             "app/api/mounts.rb": ("module API\n  module Mounts\n    extend ActiveSupport::Concern\n"
                                   "    included do\n      mount API::Other\n    end\n  end\nend\n"),
             "app/api/other.rb": _api("Other"),
             "app/api/shell.rb": _api("Shell", "    include API::Mounts\n"),
             "config/routes.rb": "Rails.application.routes.draw do\n  mount API::Root => '/api'\nend\n"}
    p, r = grp(tmp_path, files, mounts={"API::Root": "/api"})
    assert len(r) >= 6 and all(v.state == UNPROTECTED for v in r.values()), r
    assert not any(OUTSIDE in g.reason for g in p.gaps)


DEVISE = {"Gemfile": "gem 'grape'\ngem 'devise'\n"}
AUTH = "    before { warden.authenticate! }\n"
WIRE = "API::Open.class_eval do\n  mount API::Things\nend\n"


def _at(r, path):
    hit = [v for k, v in r.items() if k.endswith(path)]
    assert hit, (path, r)
    return hit


def test_own_authenticator_still_protects_an_externally_mounted_api(tmp_path):
    files = {**DEVISE, "app/api/root.rb": _api("Root"), "app/api/things.rb": _api("Things", AUTH),
             "config/initializers/api.rb": "API::Root.class_eval do\n  mount API::Things\nend\n"}
    p, r = grp(tmp_path, files)
    v = _at(r, "/things")[0]
    assert v.state == PROTECTED and any("API API::Things " + OUTSIDE in n for n in v.notes), (v.reasons, v.notes)
    assert [x.state for x in _at(r, "/root")] == [UNPROTECTED]


@pytest.mark.parametrize("things", [AUTH, ""])
def test_outside_mount_inherited_filter_does_not_protect(tmp_path, things):
    files = {**DEVISE, "app/api/root.rb": _api("Root", AUTH + "    mount API::Things\n"),
             "app/api/open.rb": _api("Open"), "app/api/things.rb": _api("Things", things),
             "config/initializers/api.rb": WIRE}
    p, r = grp(tmp_path, files)
    v = _at(r, "/things")[0]
    assert v.state == (PROTECTED if things else UNKNOWN), (v.reasons, v.notes)
    assert [x.state for x in _at(r, "/root")] == [PROTECTED]
    if not things:
        assert any("API API::Things " + OUTSIDE in x for x in v.reasons)
        assert any("auth state unknown" in g.reason for g in p.gaps)


def test_outside_mount_rails_route_auth_does_not_protect(tmp_path):
    files = {**DEVISE, "app/api/root.rb": _api("Root"), "app/api/open.rb": _api("Open"),
             "app/api/things.rb": _api("Things"), "config/initializers/api.rb": WIRE}
    for rel, t in files.items():
        w(tmp_path, rel, t)
    p = get_project(tmp_path)
    route = [x for x in grape_routes(p) if x.api == "API::Things"][0]
    ctx = {"auth": [{"mode": "authenticate", "scope": "user", "file": "config/routes.rb", "line": 3}],
           "constraints": []}
    assert resolve_grape(p, route, ctx).state == UNKNOWN


@pytest.mark.parametrize("inner", [
    "    API::Open.class_eval do\n      mount API::Things\n    end\n",
    "    API::Open.instance_eval { mount API::Things }\n",
    "    API::Open.class_exec { mount API::Things }\n",
    "    API::Open.instance_exec { mount API::Things }\n",
    "    API::Open.send(:class_eval) { mount API::Things }\n",
    "    x = API::Open.class_eval do\n      mount API::Things\n    end\n",
    "    [1].each { API::Open.class_eval { mount API::Things } }\n",
])
def test_foreign_eval_in_a_class_body_is_an_outside_mount(tmp_path, inner):
    files = {**DEVISE, "app/api/root.rb": _api("Root", AUTH + inner), "app/api/open.rb": _api("Open"),
             "app/api/things.rb": _api("Things")}
    p, r = grp(tmp_path, files)
    for v in _at(r, "/things"):
        assert v.state == UNKNOWN and any("API API::Things " + OUTSIDE in x for x in v.reasons), v.reasons
    assert any(OUTSIDE in g.reason and g.file == "app/api/root.rb" for g in p.gaps)


UNRESOLVABLE = "Grape API mounted through a target the scanner cannot resolve"


@pytest.mark.parametrize("wire", [
    "[API::Things].each { |a| API::Root.mount a }\n",
    "T = API::Things\nAPI::Root.mount T\n",
    "T = API\nAPI::Root.mount T::Things\n",
    "a = API::Things\nAPI::Root.mount(a => '/t')\n",
    "API::Root.send(:mount, target)\n",
    "API::Root.send(verb, API::Things)\n",
    "API::Root.mount(*apps)\n",
    "API::Root.mount(**apps)\n",
    "Rails.application.routes.draw do\n  [API::Things].each { |a| mount a => '/x' }\nend\n",
])
def test_unresolvable_mount_target_makes_every_grape_route_unknown(tmp_path, wire):
    files = {**DEVISE, "app/api/root.rb": _api("Root", AUTH), "app/api/things.rb": _api("Things"),
             "config/initializers/api.rb": wire}
    p, r = grp(tmp_path, files)
    for path in ("/root", "/things"):
        for v in _at(r, path):
            assert v.state == UNKNOWN and any(UNRESOLVABLE in x for x in v.reasons), (path, v.state, v.reasons)
    assert any(UNRESOLVABLE in g.reason and g.file == "config/initializers/api.rb" for g in p.gaps)


@pytest.mark.parametrize("wire", [
    "mount Sidekiq::Web => '/sidekiq'\n", "mount Vendor::Engine, at: '/v'\n", "disk.mount\n"])
def test_external_constant_mount_is_not_unresolvable(tmp_path, wire):
    files = {**DEVISE, "app/api/root.rb": _api("Root"), "config/initializers/api.rb": wire}
    _, r = grp(tmp_path, files)
    assert [v.state for v in _at(r, "/root")] == [UNPROTECTED]


@pytest.mark.parametrize("wire", [
    "API::Open.class_eval('mount API::Things')\n",
    "API::Open.instance_eval('mount API::Things')\n",
    "API::Open.module_eval(\"mount #{name}\")\n",
    "API::Open.class_eval <<~RUBY\n  mount API::Things\nRUBY\n",
    "API::Open.class_eval(code)\n",
    "API::Open.class_eval(CODE, __FILE__, 1)\n",
    "API::Open.class_exec('x')\n",
    "API::Open.instance_exec(code)\n",
    "API::Open.send(:class_eval, 'mount API::Things')\n",
    "API::Open.public_send('instance_eval', code)\n",
    "target.class_eval(code)\n",
    "class Foo\n  class_eval 'def x; end'\nend\n",
    "def wire!\n  instance_eval(@src)\nend\n",
])
def test_string_eval_is_an_unresolvable_mount(tmp_path, wire):
    files = {**DEVISE, "app/api/root.rb": _api("Root", AUTH), "app/api/open.rb": _api("Open"),
             "app/api/things.rb": _api("Things"), "config/initializers/api.rb": wire}
    p, r = grp(tmp_path, files)
    for path in ("/root", "/things"):
        for v in _at(r, path):
            assert v.state == UNKNOWN and any(UNRESOLVABLE in x for x in v.reasons), (path, v.state, v.reasons)
    assert any(UNRESOLVABLE in g.reason and g.file == "config/initializers/api.rb" for g in p.gaps)


@pytest.mark.parametrize("inner", [
    "    API::Open.class_eval('mount API::Things')\n", "    instance_eval(code)\n"])
def test_string_eval_in_a_grape_body_is_an_unresolvable_mount(tmp_path, inner):
    files = {**DEVISE, "app/api/root.rb": _api("Root", AUTH + inner), "app/api/things.rb": _api("Things")}
    _, r = grp(tmp_path, files)
    for v in _at(r, "/root"):
        assert v.state == UNKNOWN and any(UNRESOLVABLE in x for x in v.reasons), v.reasons


def test_block_eval_without_a_string_is_not_unresolvable(tmp_path):
    files = {**DEVISE, "app/api/root.rb": _api("Root"),
             "config/initializers/api.rb": "Foo.class_eval do\n  x\nend\nFoo.instance_eval(&blk)\n"}
    _, r = grp(tmp_path, files)
    assert [v.state for v in _at(r, "/root")] == [UNPROTECTED]


INSIDE = "Grape route defined inside another API's eval block"
SECRET = "get '/secret' do\n      'x'\n    end"


@pytest.mark.parametrize("inner,path", [
    (f"    API::Open.class_eval do\n    {SECRET}\n    end\n", "/secret"),
    (f"    API::Open.instance_eval do\n    {SECRET}\n    end\n", "/secret"),
    (f"    API::Open.send(:class_eval) do\n    {SECRET}\n    end\n", "/secret"),
    (f"    API::Open.class_eval do\n      namespace :n do\n    {SECRET}\n      end\n    end\n", "/n/secret"),
    (f"    API::Open.class_exec do\n      route_param :id do\n    {SECRET}\n      end\n    end\n", "/:id/secret"),
    (f"    [1].each {{ API::Open.class_eval do\n    {SECRET}\n    end }}\n", "/secret"),
    (f"    API::Open.class_eval do\n      before {{ warden.authenticate! }}\n    {SECRET}\n    end\n", "/secret"),
    ("    API::Open.class_eval do\n      get '/secret' do\n        warden.authenticate!\n      end\n    end\n",
     "/secret"),
])
def test_route_inside_a_foreign_eval_block_is_unknown(tmp_path, inner, path):
    files = {**DEVISE, "app/api/root.rb": _api("Root", AUTH + inner), "app/api/open.rb": _api("Open")}
    p, r = grp(tmp_path, files)
    v = r[path]
    assert v.state == UNKNOWN and any(INSIDE in x for x in v.reasons), (v.state, v.reasons)
    assert any(INSIDE in g.reason and g.file == "app/api/root.rb" for g in p.gaps)
    assert [x.state for x in _at(r, "/root")] == [PROTECTED]


def test_filter_inside_a_foreign_eval_block_is_a_gap_and_protects_nothing(tmp_path):
    inner = "    API::Open.class_eval do\n      before { warden.authenticate! }\n    end\n"
    files = {**DEVISE, "app/api/root.rb": _api("Root", inner), "app/api/open.rb": _api("Open")}
    p, r = grp(tmp_path, files)
    assert [x.state for x in _at(r, "/root")] == [UNPROTECTED]
    assert any("before filter inside another API's eval block" in g.reason for g in p.gaps)
