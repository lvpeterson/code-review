"""Final whole-branch review fixes: false-protected shapes (credential blocks, Rack::JWT, include order,
external skips, identity callbacks) and the typed weak-deny helper."""
import pytest
from test_rb_auth_rails import IDX, resolve  # noqa: F401
from test_rb_auth_sinatra_grape import APP_GET, BASE, grp, sin

from languages.ruby.engine.auth import ANONYMOUS, PROTECTED, UNKNOWN, UNPROTECTED
from languages.ruby.engine.deny import Reasons, is_weak
from languages.ruby.engine.project import reset_cache
from languages.ruby.engine.tables import KNOWN_AUTH_MIDDLEWARE


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


# -- M1 ------------------------------------------------------------------------
def test_is_weak_defaults_to_weak():
    assert is_weak([]) is True and is_weak(["x"]) is True
    assert is_weak(Reasons()) is False
    r = Reasons()
    r.weak = 2
    assert is_weak(r) is True


# -- C2 ------------------------------------------------------------------------
def test_warden_manager_not_trusted():
    assert "Warden::Manager" not in KNOWN_AUTH_MIDDLEWARE


def sin_ru(tmp_path, use):
    return sin(tmp_path, {"app.rb": BASE + APP_GET, "config.ru": use + "run App\n"})[1]["/a"]


def test_warden_manager_use_is_not_protected(tmp_path):
    a = sin_ru(tmp_path, "use Warden::Manager do |m|\n  m.default_strategies :password\nend\n")
    assert a.state != PROTECTED


@pytest.mark.parametrize("opts", [
    "secret: 'k', exclude: ['/a']",
    "secret: 'k', optional_routes: ['/a']",
    "secret: 'k', verify: false",
    "secret: nil",
    "verify: true",
    "secret: ENV['S']",
    "secret: key_from_somewhere",
    "secret: 'k', options: { algorithm: algo }",
])
def test_rack_jwt_unsafe_options_unknown(tmp_path, opts):
    assert sin_ru(tmp_path, f"use Rack::JWT::Auth, {opts}\n").state == UNKNOWN


@pytest.mark.parametrize("opts", ["secret: 'k'", "secret: ENV.fetch('S'), verify: true, options: { algorithm: 'HS256' }"])
def test_rack_jwt_plain_options_trusted(tmp_path, opts):
    assert sin_ru(tmp_path, f"use Rack::JWT::Auth, {opts}\n").state == UNKNOWN


# -- I1 ------------------------------------------------------------------------
@pytest.mark.parametrize("blk", [
    "{ |u, p| true }", "{ |u, p| u.present? }", "{ |u, p| !u.nil? }", "{ |u, p| p.present? }", "{ }",
    "{ |u, p| u == nil }", "{ |u, p| u == 'a' || true }", "",
])
def test_rack_basic_non_checking_block_unknown(tmp_path, blk):
    assert sin_ru(tmp_path, f"use Rack::Auth::Basic, 'r' {blk}\n").state == UNKNOWN


@pytest.mark.parametrize("blk", [
    "do |u, p|\n  !u.nil?\nend", "do |u, p|\n  p.present?\nend", "do |u, p|\nend",
])
def test_rack_basic_do_blocks_unknown(tmp_path, blk):
    assert sin_ru(tmp_path, f"use Rack::Auth::Basic, 'r' {blk}\n").state == UNKNOWN


@pytest.mark.parametrize("body", [
    "u == 'a' && p == ENV['P']",
    "ActiveSupport::SecurityUtils.secure_compare(p, ENV['P'])",
    "User.find_by(name: u)&.authenticate(p)",
])
def test_rack_basic_checking_block_protected(tmp_path, body):
    want = PROTECTED if body.startswith("u ==") else UNKNOWN    # one comparison naming both parameters
    assert sin_ru(tmp_path, f"use Rack::Auth::Basic, 'r' do |u, p|\n  {body}\nend\n").state == want


@pytest.mark.parametrize("blk,state", [
    ("do |u, p|\n    true\n  end", UNKNOWN),
    ("do |u, p|\n    u.present?\n  end", UNKNOWN),
    ("", UNKNOWN),
    ("do |u, p|\n    u == 'a' && p == 'b'\n  end", UNKNOWN),      # the Grape DSL is not a proven form
])
def test_grape_http_basic_credential_blocks(tmp_path, blk, state):
    src = f"class API < Grape::API\n  http_basic {blk}\n  get :a do\n    1\n  end\nend\n"
    _, r = grp(tmp_path, {"app/api.rb": src})
    assert r["/a"].state == state


@pytest.mark.parametrize("blk,state", [
    ("{ |u, p| true }", UNKNOWN),
    ("{ |u, p| u.present? }", UNKNOWN),
    ("{ |u, p| u == 'a' }", UNKNOWN),                          # `p` is never compared
    ("{ |u, p| u == 'a' && p == 'b' }", PROTECTED),
])
def test_sinatra_class_use_basic_credential_blocks(tmp_path, blk, state):
    src = (f"require 'sinatra/base'\nclass App < Sinatra::Base\n  use Rack::Auth::Basic, 'r' {blk}\n"
           "  get '/a' do\n    'a'\n  end\nend\n")
    _, r = sin(tmp_path, {"app.rb": src})
    assert r["/a"].state == state


@pytest.mark.parametrize("call,state", [
    ("authenticate_or_request_with_http_basic { |u, p| true }", UNKNOWN),
    ("authenticate_or_request_with_http_basic { |u, p| u.present? }", UNKNOWN),
    ("authenticate_or_request_with_http_basic", UNKNOWN),
    ("authenticate_or_request_with_http_token { |t, o| true }", UNKNOWN),
    ("authenticate_or_request_with_http_basic { |u, p| u == 'a' && p == ENV['P'] }", PROTECTED),
    ("authenticate_or_request_with_http_token { |t| ActiveSupport::SecurityUtils.secure_compare(t, ENV['T']) }", UNKNOWN),    # one parameter
    ("authenticate_or_request_with_http_token { |t, o| ActiveSupport::SecurityUtils.secure_compare(t, ENV['T']) }", UNKNOWN),
    ("authenticate_or_request_with_http_token { |t, o| User.find_by(token: t) }", UNKNOWN),
])
def test_rails_credential_blocks(tmp_path, call, state):
    app = f"  before_action :gate\n  def gate\n    {call}\n  end"
    assert resolve(tmp_path, app=app, ctrl=IDX).state == state


# -- I2: multi-arg include order ----------------------------------------------
GATE = ("module Gate\n  extend ActiveSupport::Concern\n  included do\n    before_action :authenticate_user!\n"
        "  end\nend\n")
OPEN = ("module Open\n  extend ActiveSupport::Concern\n  included do\n"
        "    skip_before_action :authenticate_user!, raise: false\n  end\nend\n")
MODS = {"app/controllers/concerns/gate.rb": GATE, "app/controllers/concerns/open.rb": OPEN}


def test_multi_arg_include_skip_listed_first_is_anonymous(tmp_path):
    # `include Open, Gate` runs Gate's hook first, then Open's skip.
    a = resolve(tmp_path, app="", ctrl="  include Open, Gate\n" + IDX, extra_files=MODS)
    assert a.state == ANONYMOUS


def test_multi_arg_include_gate_listed_first_is_protected(tmp_path):
    # `include Gate, Open` runs Open's skip first (nothing to skip yet), then Gate adds the authenticator.
    a = resolve(tmp_path, app="", ctrl="  include Gate, Open\n" + IDX, extra_files=MODS)
    assert a.state == PROTECTED


def test_separate_includes_keep_textual_order(tmp_path):
    a = resolve(tmp_path, app="", ctrl="  include Open\n  include Gate\n" + IDX, extra_files=MODS)
    assert a.state == PROTECTED


def test_multi_arg_include_with_non_constant_arg_unknown(tmp_path):
    a = resolve(tmp_path, app="", ctrl="  include Gate, mod_for_tenant\n" + IDX, extra_files=MODS)
    assert a.state == UNKNOWN


# -- I3: skips applied from outside the class body ----------------------------
AUTH_APP = "  before_action :authenticate_user!"


EXPL = "skip_before_action called with an explicit receiver outside the class body"
EVAL_BLOCK = "{} block declares or skips callbacks outside the class body"


@pytest.mark.parametrize("rel,text,line,what", [
    ("config/initializers/x.rb", "ApplicationController.skip_before_action :authenticate_user!\n", 1, EXPL),
    ("lib/ext.rb", "ApplicationController.class_eval do\n  skip_before_action :authenticate_user!\nend\n", 1,
     EVAL_BLOCK.format("class_eval")),
    ("config/initializers/x.rb",
     "ActionController::Base.class_eval do\n  skip_before_action :authenticate_user!, raise: false\nend\n", 1,
     EVAL_BLOCK.format("class_eval")),
    ("config/initializers/x.rb",
     "Rails.application.config.to_prepare do\n  ApplicationController.send(:skip_before_action, :authenticate_user!)\nend\n",
     2, "send called with an explicit receiver outside the class body"),
    ("config/initializers/x.rb", "ApplicationController.include(Foo)\n", 1,
     "include of a module that may declare or skip callbacks, outside the class body"),
    ("config/initializers/x.rb", "klass.skip_before_action :authenticate_user!\n", 1, EXPL),
    ("config/initializers/x.rb",
     "ActiveSupport.on_load(:action_controller) do\n  skip_before_action :authenticate_user!\nend\n", 1,
     EVAL_BLOCK.format("on_load")),
])
def test_external_skip_makes_route_unknown(tmp_path, rel, text, line, what):
    foo = "module Foo\n  def self.included(b)\n    b.skip_before_action :authenticate_user!\n  end\nend\n"
    a = resolve(tmp_path, app=AUTH_APP, ctrl=IDX, extra_files={rel: text, "lib/foo.rb": foo})
    assert a.state == UNKNOWN
    assert f"{rel}:{line} {what}" in a.reasons


def test_external_skip_on_other_controller_does_not_hide_this_one(tmp_path):
    other = "class AdminController < ApplicationController\nend\n"
    text = "AdminController.skip_before_action :authenticate_user!\n"
    a = resolve(tmp_path, app=AUTH_APP, ctrl=IDX,
                extra_files={"config/initializers/x.rb": text, "app/controllers/admin_controller.rb": other})
    assert a.state == PROTECTED


def test_external_unrelated_calls_stay_protected(tmp_path):
    text = "Rails.application.config.to_prepare do\n  Foo.setup\nend\nApplicationController.helper_method :x\n"
    a = resolve(tmp_path, app=AUTH_APP, ctrl=IDX, extra_files={"config/initializers/x.rb": text})
    assert a.state == PROTECTED


# -- I4: an earlier callback that establishes identity from client input ------
@pytest.mark.parametrize("body", [
    "sign_in(User.find(params[:as])) if params[:as]",
    "session[:user_id] = params[:as]",
    "@user = User.find(params[:as])",
    "self.current_user = User.find(params[:as])",
])
def test_identity_setting_callback_before_authenticator_unknown(tmp_path, body):
    app = f"  before_action :impersonate\n  before_action :authenticate_user!\n  def impersonate\n    {body}\n  end"
    assert resolve(tmp_path, app=app, ctrl=IDX).state == UNKNOWN


def test_unresolved_identity_family_callback_before_authenticator_unknown(tmp_path):
    app = "  before_action :login_from_token\n  before_action :authenticate_user!"
    assert resolve(tmp_path, app=app, ctrl=IDX).state == UNKNOWN


def test_benign_earlier_callback_stays_protected(tmp_path):
    app = ("  before_action :set_locale\n  before_action :authenticate_user!\n"
           "  def set_locale\n    I18n.locale = params[:l] || :en\n  end")
    assert resolve(tmp_path, app=app, ctrl=IDX).state == PROTECTED


def test_identity_callback_after_authenticator_is_fine(tmp_path):
    app = ("  before_action :authenticate_user!\n  before_action :impersonate\n"
           "  def impersonate\n    session[:user_id] = params[:as]\n  end")
    assert resolve(tmp_path, app=app, ctrl=IDX).state == PROTECTED


# -- I6: http_basic_authenticate_with class macro ------------------------------
def test_http_basic_authenticate_with_protects(tmp_path):
    ctrl = '  http_basic_authenticate_with name: "a", password: "b"\n' + IDX
    assert resolve(tmp_path, app="", ctrl=ctrl).state == PROTECTED


def test_http_basic_authenticate_with_only_except(tmp_path):
    ctrl = '  http_basic_authenticate_with name: "a", password: "b", except: :index\n' + IDX
    assert resolve(tmp_path, "index", app="", ctrl=ctrl).state == UNPROTECTED
    reset_cache()
    assert resolve(tmp_path, "show", app="", ctrl=ctrl).state == PROTECTED
    reset_cache()
    ctrl = '  http_basic_authenticate_with name: "a", password: "b", only: [:show]\n' + IDX
    assert resolve(tmp_path, "index", app="", ctrl=ctrl).state == UNPROTECTED


@pytest.mark.parametrize("line", [
    '  http_basic_authenticate_with name: "a", password: "b", if: :prod?',
    '  http_basic_authenticate_with name: "a", password: "b", unless: :prod?',
    '  http_basic_authenticate_with name: "a"',
    '  http_basic_authenticate_with(**opts)',
    '  if prod?\n    http_basic_authenticate_with name: "a", password: "b"\n  end',
])
def test_http_basic_authenticate_with_uncertain_is_unknown(tmp_path, line):
    assert resolve(tmp_path, app="", ctrl=line + "\n" + IDX).state == UNKNOWN


def test_http_basic_authenticate_with_no_false_authn001(tmp_path):
    from languages.ruby.rails_analyzer import RailsAnalyzer
    ctrl = ('class ThingsController < ApplicationController\n'
            '  http_basic_authenticate_with name: "a", password: "b"\n' + IDX + "end\n")
    files = {"Gemfile": "gem 'rails'\n",
             "config/routes.rb": "Rails.application.routes.draw do\n  resources :things\nend\n",
             "app/controllers/application_controller.rb": "class ApplicationController < ActionController::Base\nend\n",
             "app/controllers/things_controller.rb": ctrl}
    for rel, t in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(t, encoding="utf-8")
    reset_cache()
    res = RailsAnalyzer(tmp_path).analyze()
    assert [r.meta["auth"]["state"] for r in res.routes if r.handler_name.endswith("#index")] == ["protected"]
    assert [f for f in res.findings if f.check_id == "RB-AUTHN-001"] == []


# -- M4: reason text ----------------------------------------------------------
def test_missing_action_reason_says_route_target_not_found(tmp_path):
    a = resolve(tmp_path, app="", ctrl="  def other\n  end\n")
    assert a.state == UNKNOWN
    assert any("route target posts#index not found" in r for r in a.reasons)
    assert not any("controller class could not be resolved" in r for r in a.reasons)


def test_routes_file_finding_reuses_cached_routes(tmp_path):
    from languages.ruby.engine import rules_auth
    from languages.ruby.engine.project import get_project
    from languages.ruby.engine.rails_routes import rails_routes
    resolve(tmp_path, app="", ctrl=IDX)
    p = get_project(tmp_path)
    p.cache["rb_rails_routes"] = rails_routes(p)
    calls = []
    import languages.ruby.engine.rails_routes as rr
    real = rr.rails_routes
    rr.rails_routes = lambda proj: calls.append(1) or real(proj)
    try:
        assert rules_auth._routes_file_finding(p) is None
    finally:
        rr.rails_routes = real
    assert calls == []


# -- P1: a credential block comparing only its own parameters -----------------
@pytest.mark.parametrize("body", [
    "u == p", "u.eql?(p)", "ActiveSupport::SecurityUtils.secure_compare(u, p)", "secure_compare(u, p)",
    "u.downcase == p.downcase", "x = p\n  u == x",
])
def test_rack_basic_param_vs_param_unknown(tmp_path, body):
    assert sin_ru(tmp_path, f"use Rack::Auth::Basic, 'r' do |u, p|\n  {body}\nend\n").state == UNKNOWN


@pytest.mark.parametrize("body", [
    "u == 'a'", "u == 'a' && p == 'b'", "u == ENV['U'] && p == ENV['P']", "u == @user", "u == ADMIN", "u == Rails.application.credentials.u",
    "User.find_by(name: u)&.authenticate(p)", "authenticate(u, p)", "u == p && p == 'x'",
])
def test_rack_basic_param_vs_external_protected(tmp_path, body):
    # only equalities of both parameters with literals, constants or ENV are proven
    want = PROTECTED if "p == 'b'" in body or "ENV" in body else UNKNOWN
    assert sin_ru(tmp_path, f"use Rack::Auth::Basic, 'r' do |u, p|\n  {body}\nend\n").state == want


def test_grape_sinatra_rails_param_vs_param_unknown(tmp_path):
    src = "class API < Grape::API\n  http_basic { |u, p| u == p }\n  get :a do\n    1\n  end\nend\n"
    _, r = grp(tmp_path, {"app/api.rb": src})
    assert r["/a"].state == UNKNOWN
    src = ("require 'sinatra/base'\nclass App < Sinatra::Base\n  use Rack::Auth::Basic, 'r' { |u, p| u == p }\n"
           "  get '/a' do\n    'a'\n  end\nend\n")
    reset_cache()
    _, r = sin(tmp_path / "s", {"app.rb": src})
    assert r["/a"].state == UNKNOWN
    reset_cache()
    app = "  before_action :gate\n  def gate\n    authenticate_or_request_with_http_basic { |u, p| u == p }\n  end"
    assert resolve(tmp_path / "r", app=app, ctrl=IDX).state == UNKNOWN


# -- P2: bare include inside an external eval / on_load block ------------------
SKIPPER = ("module Open\n  extend ActiveSupport::Concern\n  included do\n"
           "    skip_before_action :authenticate_user!, raise: false\n  end\nend\n")
HOOK_SKIPPER = "module Open\n  def self.included(b)\n    b.skip_before_action :authenticate_user!\n  end\nend\n"
HARMLESS = "module Open\n  def helper_thing\n    1\n  end\nend\n"


@pytest.mark.parametrize("init", [
    "ApplicationController.class_eval do\n  include Open\nend\n",
    "ApplicationController.class_exec do\n  prepend Open\nend\n",
    "ApplicationController.class_eval do\n  extend Open\nend\n",
    "ApplicationController.class_eval do\n  send(:include, Open)\nend\n",
    "ActionController::Base.class_eval do\n  include Open\nend\n",
    "ActiveSupport.on_load(:action_controller) do\n  include Open\nend\n",
    "Rails.application.config.to_prepare do\n  include Open\nend\n",
    "Rails.application.config.to_prepare do\n  ApplicationController.class_eval do\n    include Open\n  end\nend\n",
    "to_prepare do\n  include Open\nend\n",
    "klass.class_eval do\n  include Open\nend\n",
])
@pytest.mark.parametrize("mod", [SKIPPER, HOOK_SKIPPER])
def test_bare_include_of_skipping_module_in_block_unknown(tmp_path, init, mod):
    a = resolve(tmp_path, app=AUTH_APP, ctrl=IDX,
                extra_files={"config/initializers/x.rb": init, "app/controllers/concerns/open.rb": mod})
    assert a.state == UNKNOWN
    assert any(r.startswith("config/initializers/x.rb:") and "outside the class body" in r for r in a.reasons)


def test_bare_include_of_unknown_module_in_block_unknown(tmp_path):
    init = "ActiveSupport.on_load(:action_controller) do\n  include Somegem::Thing\nend\n"
    a = resolve(tmp_path, app=AUTH_APP, ctrl=IDX, extra_files={"config/initializers/x.rb": init})
    assert a.state == UNKNOWN


def test_bare_include_of_harmless_module_into_the_framework_is_unknown(tmp_path):
    init = "ActiveSupport.on_load(:action_controller) do\n  include Open\nend\n"
    a = resolve(tmp_path, app=AUTH_APP, ctrl=IDX,
                extra_files={"config/initializers/x.rb": init, "app/controllers/concerns/open.rb": HARMLESS})
    assert a.state == UNKNOWN


def test_bare_include_in_block_targets_only_named_class(tmp_path):
    init = "AdminController.class_eval do\n  include Open\nend\n"
    other = "class AdminController < ApplicationController\nend\n"
    a = resolve(tmp_path, app=AUTH_APP, ctrl=IDX,
                extra_files={"config/initializers/x.rb": init, "app/controllers/concerns/open.rb": SKIPPER,
                             "app/controllers/admin_controller.rb": other})
    assert a.state == PROTECTED
