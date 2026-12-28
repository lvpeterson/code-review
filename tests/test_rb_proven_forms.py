"""A route is PROTECTED only when its authenticator is one of the short list of plain, proven forms (F1-F6 in the
README). Every other authenticator the resolvers accept is UNKNOWN, with a gap. Each form has a PROTECTED case, a
case with a harmless earlier callback, and near misses."""
import textwrap

import pytest
from test_rb_auth_rails import IDX, resolve, setup
from test_rb_auth_sinatra_grape import BASE, grp, sin

from languages.ruby.engine.auth import PROTECTED, UNKNOWN, rails_auth_note, resolve_rails
from languages.ruby.engine.project import reset_cache
from languages.ruby.engine.rails_routes import rails_routes, resolve_action
from languages.ruby.grape_analyzer import GrapeAnalyzer
from languages.ruby.rails_analyzer import RailsAnalyzer
from languages.ruby.sinatra_analyzer import SinatraAnalyzer

NOT_PROVEN = "authenticator form not on the proven list"


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


HARMLESS = "  before_action :set_locale\n"
HARMLESS_DEF = "  def set_locale\n    I18n.locale = params[:l]\n  end\n"


def defm(name, body):
    return f"  def {name}\n" + textwrap.indent(textwrap.dedent(body), "    ") + "\n  end\n"


def reader(body="@current_user ||= User.find_by(id: session[:user_id])", name="current_user"):
    return defm(name, body)


def chain(body, extra="", first=""):
    """A before_action `cb` with `body`."""
    return first + "  before_action :cb\n" + defm("cb", body) + extra


def state(tmp_path, app, **kw):
    reset_cache()
    return resolve(tmp_path, app=app, ctrl=IDX, **kw).state


# -- Rails ----------------------------------------------------------------------
RAILS_OK = {
    "f1-devise": "  before_action :authenticate_user!\n",
    "f1-scope": "  before_action :authenticate_admin_user!\n",
    "f2-warden": chain("warden.authenticate!"),
    "f2-warden-args": chain("warden.authenticate!(scope: :user)"),
    "f3-session": chain("redirect_to root_path unless session[:user_id]"),
    "f3-session-string": chain("head :unauthorized unless session['user_id']"),
    "f3-return": chain("return head(401) unless session[:user_id]"),
    "f3-if-not": chain("head 403 if !session[:user_id]"),
    "f3-nil": chain("redirect_to '/' if session[:user_id].nil?"),
    "f3-blank": chain("redirect_to '/' if session[:user_id].blank?"),
    "f3-block-form": chain("unless session[:user_id]\n  redirect_to root_path\nend"),
    "f3-block-if": chain("if !session[:user_id]\n  redirect_to root_path\nend"),
    "f3-render": chain("render plain: 'no', status: :forbidden unless session[:user_id]"),
    "f3-raise": chain("raise NotAllowed unless session[:user_id]"),
    "f3-raise-msg": chain("raise NotAllowed, 'no' unless session[:user_id]"),
    "f3-throw": chain("throw :warden unless warden.user"),
    "f3-warden-authenticated": chain("redirect_to '/' unless warden.authenticated?(:user)"),
    "f3-devise-current": chain("redirect_to '/' unless current_user"),
    "f3-devise-signed-in": chain("redirect_to '/' unless user_signed_in?"),
    "f3-signed-in": chain("redirect_to '/' unless signed_in?"),
    "f3-ivar-reader-earlier": "  before_action :current_user\n" + reader()
                              + chain("redirect_to '/' unless @current_user"),
    "f3-ivar-assignment-earlier": "  before_action :load_user\n"
                                  + defm("load_user", "@current_user = User.find_by(id: session[:user_id])")
                                  + chain("redirect_to '/' unless @current_user"),
    "f4-find-by": chain("redirect_to '/' unless current_user", reader()),
    "f4-find": chain("redirect_to '/' unless current_user",
                     reader("@current_user ||= User.find(session[:user_id])")),
    "f4-find-by-id": chain("redirect_to '/' unless current_user",
                           reader("@current_user ||= User.find_by_id(session[:user_id])")),
    "f4-if": chain("redirect_to '/' unless current_user",
                   reader("@current_user ||= User.find_by(id: session[:user_id]) if session[:user_id]")),
    "f4-signed-cookie": chain("redirect_to '/' unless current_user",
                              reader("@current_user ||= User.find_by(id: cookies.signed[:uid])")),
    "f4-encrypted-cookie": chain("redirect_to '/' unless current_user",
                                 reader("@current_user ||= User.find_by(id: cookies.encrypted[:uid])")),
    "f5-macro-literal": "  http_basic_authenticate_with name: 'a', password: 'b'\n",
    "f5-macro-const": "  http_basic_authenticate_with name: USER_NAME, password: Settings::PASSWORD\n",
    "f5-block": chain("authenticate_or_request_with_http_basic do |u, p|\n  u == 'a' && p == 'b'\nend"),
    "f5-block-secure": chain("authenticate_or_request_with_http_basic('x') do |u, p|\n"
                             "  ActiveSupport::SecurityUtils.secure_compare(u, NAME) &&\n"
                             "    ActiveSupport::SecurityUtils.secure_compare(p, PASS)\nend"),
    "f5-token": chain("authenticate_or_request_with_http_token do |t|\n  t == TOKEN\nend"),
    "f6-devise": chain("authenticate_user!"),
    "f6-guard": chain("need_login", defm("need_login", "redirect_to '/' unless session[:user_id]")),
    "f6-return": chain("return need_login", defm("need_login", "redirect_to '/' unless session[:user_id]")),
}


@pytest.mark.parametrize("app", RAILS_OK.values(), ids=RAILS_OK.keys())
def test_rails_proven_form(tmp_path, app):
    assert state(tmp_path, app) == PROTECTED


@pytest.mark.parametrize("app", RAILS_OK.values(), ids=RAILS_OK.keys())
def test_rails_proven_form_after_a_harmless_callback(tmp_path, app):
    assert state(tmp_path, HARMLESS + app + HARMLESS_DEF) == PROTECTED


GUARD_CB = "redirect_to '/' unless current_user"
RAILS_MISS = {
    "f1-redefined-two-statements": "  before_action :authenticate_user!\n"
                                   + defm("authenticate_user!", "@a = 1\nredirect_to '/' unless session[:user_id]"),
    "f1-token-style": "  before_action :authenticate_user_from_token!\n",
    "f1-plain-authenticate": "  before_action :authenticate!\n",
    "f2-extra-statement": chain("@a = 1\nwarden.authenticate!"),
    "f3-extra-statement": chain("@a = 1\nredirect_to '/' unless session[:user_id]"),
    "f3-statement-after": chain("redirect_to '/' unless session[:user_id]\n@a = 1"),
    "f3-else-branch": chain("unless session[:user_id]\n  redirect_to '/'\nelse\n  @a = 1\nend"),
    "f3-two-in-branch": chain("unless session[:user_id]\n  @a = 1\n  redirect_to '/'\nend"),
    "f3-or-condition": chain("redirect_to '/' unless session[:user_id] || session[:other_id]"),
    "f3-present": chain("redirect_to '/' unless session[:user_id].present?"),
    "f3-logged-in-method": chain("redirect_to '/' unless logged_in?",
                                 reader() + defm("logged_in?", "current_user.present?")),
    "f3-ivar-not-set": chain("redirect_to '/' unless @current_user"),
    "f3-ivar-set-later": chain("redirect_to '/' unless @current_user", "  before_action :current_user\n" + reader()),
    "f3-deny-redefined": chain("redirect_to '/' unless session[:user_id]", defm("redirect_to(*a)", "nil")),
    "f3-raise-new": chain("raise NotAllowed.new unless session[:user_id]"),
    "f4-fallback": chain(GUARD_CB, reader("@current_user ||= User.find_by(id: session[:user_id]) || Guest.first")),
    "f4-extra-statement": chain(GUARD_CB, reader("@a = 1\n@current_user ||= User.find_by(id: session[:user_id])")),
    "f4-defined-return": chain(GUARD_CB, reader("return @current_user if defined?(@current_user)\n"
                                                "@current_user = User.find_by(id: session[:user_id])")),
    "f4-not-memoised": chain(GUARD_CB, reader("User.find_by(id: session[:user_id])")),
    "f4-token-key": chain(GUARD_CB, reader("@current_user ||= User.find_by(api_token: request.headers['X'])")),
    "f4-where-first": chain(GUARD_CB, reader("@current_user ||= User.where(id: session[:user_id]).first")),
    "f4-model-override": chain(GUARD_CB, reader()),
    "f5-env-password": "  http_basic_authenticate_with name: 'a', password: ENV['PW']\n",
    "f5-lookup-block": chain("authenticate_or_request_with_http_token do |t, _o|\n  Key.find_by(token: t)\nend"),
    "f5-next-true": chain("authenticate_or_request_with_http_basic do |u, p|\n  next true if Rails.env.test?\n"
                          "  u == 'a' && p == 'b'\nend"),
    "f5-or": chain("authenticate_or_request_with_http_basic do |u, p|\n  (u == 'a' && p == 'b') || u == 'c'\nend"),
    "f6-two-steps": chain("one", defm("one", "two") + defm("two", "redirect_to '/' unless session[:user_id]")),
    "f6-extra-statement": chain("@a = 1\nneed_login",
                                defm("need_login", "redirect_to '/' unless session[:user_id]")),
    "f6-send": chain("send(:need_login)", defm("need_login", "redirect_to '/' unless session[:user_id]")),
    "f7-require-login-gem": "  before_action :require_login\n",
    "f7-doorkeeper": "  before_action :doorkeeper_authorize!\n",
}
_MODEL = {"f4-model-override": {"app/models/user.rb": "class User < ApplicationRecord\n"
                                "  def self.find_by(*)\n    first\n  end\nend\n"}}


@pytest.mark.parametrize("key", RAILS_MISS.keys())
def test_rails_near_miss_is_unknown(tmp_path, key):
    assert state(tmp_path, RAILS_MISS[key], extra_files=_MODEL.get(key)) == UNKNOWN


def test_demoted_route_says_why_and_has_a_gap(tmp_path):
    reset_cache()
    p = setup(tmp_path, app=chain("logger.info('x')\nredirect_to '/' unless session[:user_id]"), ctrl=IDX)
    r = [x for x in rails_routes(p) if x.action == "index"][0]
    a = resolve_rails(p, r, resolve_action(p, r))
    assert a.state == UNKNOWN and a.source == "none"
    assert a.reasons[0].startswith(f"{NOT_PROVEN}: before_action cb (")
    assert any(NOT_PROVEN in g.reason for g in p.gaps)


@pytest.mark.parametrize("name", ["f1-devise", "f3-devise-current", "f3-devise-signed-in"])
def test_devise_forms_need_the_devise_gem(tmp_path, name):
    assert state(tmp_path, RAILS_OK[name], gem=False) == UNKNOWN


@pytest.mark.parametrize("defn", ["  alias_method :authenticate_user!, :other\n",
                                  "  alias_method :current_user, :other\n",
                                  "  define_method(:current_user) { User.first }\n"])
def test_devise_names_the_project_aliases_are_not_proven(tmp_path, defn):
    app = defn + "  before_action :authenticate_user!\n" if "authenticate" in defn else defn + chain(GUARD_CB)
    assert state(tmp_path, app) == UNKNOWN


def test_one_proven_authenticator_is_enough(tmp_path):
    app = "  before_action :authenticate_user!\n" + chain("@a = 1\nredirect_to '/' unless session[:user_id]")
    assert state(tmp_path, app) == PROTECTED


def test_an_unproven_authenticator_is_walked_like_any_earlier_code(tmp_path):
    app = chain("session[:user_id] = params[:u]\nhead 401 unless session[:user_id]",
                "  before_action :need\n" + defm("need", "head 401 unless session[:user_id]"))
    assert state(tmp_path, app) == UNKNOWN


def test_inline_guard_is_not_proven(tmp_path):
    reset_cache()
    ctrl = "  def index\n    return head(401) unless session[:user_id]\n    @posts = 1\n  end\n"
    assert resolve(tmp_path, ctrl=ctrl).state == UNKNOWN


@pytest.mark.parametrize("macro", ["authenticate :user do", "authenticated :user do"])
def test_route_devise_block(tmp_path, macro):
    routes = f"{macro}\n  resources :posts\nend"
    assert state(tmp_path / "a", "", routes=routes) == PROTECTED
    assert state(tmp_path / "b", HARMLESS + HARMLESS_DEF, routes=routes) == PROTECTED
    assert state(tmp_path / "c", "", routes=routes, gem=False) == UNKNOWN
    own = defm("authenticate_user!", "true")
    assert state(tmp_path / "d", own, routes=routes) == UNKNOWN


def test_route_constraint_lambda_is_not_proven(tmp_path):
    routes = "constraints ->(req) { req.session[:user_id].present? } do\n  resources :posts\nend"
    assert state(tmp_path, "", routes=routes) == UNKNOWN


def test_response_set_cookie_of_an_identity_key_taints(tmp_path):
    check = chain("head 401 unless session[:uid]")
    for i, (key, want) in enumerate([("'uid'", UNKNOWN), ("name", UNKNOWN), ("'theme'", PROTECTED)]):
        app = f"  before_action :c0\n  def c0\n    response.set_cookie({key}, 1)\n  end\n" + check
        assert state(tmp_path / str(i), app) == want, key


# -- Sinatra --------------------------------------------------------------------
GEMS = "gem 'sinatra'\ngem 'devise'\n"
S_READER = "  helpers do\n    def current_user\n      @current_user ||= User.find_by(id: session[:user_id])\n" \
           "    end\n  end\n"


def sinatra(tmp_path, body, helpers="", harmless=False, top=""):
    early = "  before do\n    @locale = params[:l]\n  end\n" if harmless else ""
    src = (BASE + "class App < Sinatra::Base\n" + top + helpers + early + "  before do\n"
           + textwrap.indent(body, "    ") + "\n  end\n  get '/a' do\n    'a'\n  end\nend\n")
    reset_cache()
    _, r = sin(tmp_path, {"Gemfile": GEMS, "app.rb": src})
    return r["/a"].state


def helper(name, body):
    return f"  helpers do\n    def {name}\n      {body}\n    end\n  end\n"


SIN_OK = {
    "f2-warden": ("warden.authenticate!", ""),
    "f3-session": ("halt 401 unless session[:uid]", ""),
    "f3-reader": ("halt 403, 'no' unless current_user", S_READER),
    "f6-helper": ("require_login", helper("require_login", "halt 401 unless session[:uid]")),
}
SIN_MISS = {
    "f2-extra": ("@a = 1\nwarden.authenticate!", ""),
    "f3-redirect": ("redirect '/login' unless session[:uid]", ""),
    "f3-extra": ("@a = 1\nhalt 401 unless session[:uid]", ""),
    "f3-or": ("halt 401 unless session[:uid] || session[:other]", ""),
    "f3-head-is-a-route-verb": ("head 401 unless session[:uid]", ""),
    "f6-two-steps": ("one", helper("one", "two") + helper("two", "halt 401 unless session[:uid]")),
    "f6-extra": ("require_login", helper("require_login", "@a = 1\n      halt 401 unless session[:uid]")),
    "f7-undefined": ("authenticate!", ""),
    "f3-devise-is-rails-only": ("halt 401 unless user_signed_in?", ""),
}


@pytest.mark.parametrize("harmless", [False, True])
@pytest.mark.parametrize("key", SIN_OK.keys())
def test_sinatra_proven_form(tmp_path, key, harmless):
    body, helpers = SIN_OK[key]
    assert sinatra(tmp_path, body, helpers, harmless) == PROTECTED


@pytest.mark.parametrize("key", SIN_MISS.keys())
def test_sinatra_near_miss_is_unknown(tmp_path, key):
    body, helpers = SIN_MISS[key]
    assert sinatra(tmp_path, body, helpers) == UNKNOWN


def rack_basic(tmp_path, block, before=""):
    src = (BASE + "class App < Sinatra::Base\n  use Rack::Auth::Basic do |u, p|\n    " + block + "\n  end\n"
           + before + "  get '/a' do\n    'a'\n  end\nend\n")
    reset_cache()
    _, r = sin(tmp_path, {"app.rb": src})
    return r["/a"].state


def test_sinatra_rack_basic(tmp_path):
    ok = "u == 'a' && p == 'b'"
    assert rack_basic(tmp_path / "a", ok) == PROTECTED
    assert rack_basic(tmp_path / "b", ok, "  before do\n    @locale = params[:l]\n  end\n") == PROTECTED
    assert rack_basic(tmp_path / "c", "User.authenticate(u, p)") == UNKNOWN
    assert rack_basic(tmp_path / "d", "next true if ENV['OPEN']\n    u == 'a' && p == 'b'") == UNKNOWN


def test_sinatra_inline_guard_is_not_proven(tmp_path):
    src = BASE + "class App < Sinatra::Base\n  get '/a' do\n    halt 401 unless session[:uid]\n    'a'\n  end\nend\n"
    _, r = sin(tmp_path, {"app.rb": src})
    assert r["/a"].state == UNKNOWN


# -- Grape ----------------------------------------------------------------------
G_READER = ("  helpers do\n    def current_user\n      @current_user ||= User.find_by(id: cookies.signed[:uid])\n"
            "    end\n  end\n")


def grape(tmp_path, body, helpers="", harmless=False, top=""):
    early = "  before do\n    @locale = params[:l]\n  end\n" if harmless else ""
    src = ("class API < Grape::API\n" + top + helpers + early + "  before do\n" + textwrap.indent(body, "    ")
           + "\n  end\n  get :a do\n    1\n  end\nend\n")
    reset_cache()
    _, r = grp(tmp_path, {"Gemfile": "gem 'grape'\ngem 'devise'\n", "app/api.rb": src})
    return r["/a"].state


GRAPE_OK = {
    "f2-warden": ("warden.authenticate!", ""),
    "f3-error": ("error!('no', 401) unless current_user", G_READER),
    "f6-helper": ("authenticate!", helper("authenticate!", "error!('no', 401) unless current_user") + G_READER),
}
GRAPE_MISS = {
    "f2-extra": ("@a = 1\nwarden.authenticate!", ""),
    "f3-extra": ("@a = 1\nerror!('no', 401) unless current_user", G_READER),
    "f3-fallback-reader": ("error!('no', 401) unless current_user",
                           helper("current_user", "@current_user ||= User.find_by(id: params[:id])")),
    "f6-two-steps": ("one", helper("one", "two") + helper("two", "error!('no', 401) unless current_user")),
    "f7-undefined-authenticate": ("authenticate!", ""),
    "f3-devise-is-rails-only": ("error!({ message: 'no' }, 403) unless current_user", ""),
}


@pytest.mark.parametrize("harmless", [False, True])
@pytest.mark.parametrize("key", GRAPE_OK.keys())
def test_grape_proven_form(tmp_path, key, harmless):
    body, helpers = GRAPE_OK[key]
    assert grape(tmp_path, body, helpers, harmless) == PROTECTED


@pytest.mark.parametrize("key", GRAPE_MISS.keys())
def test_grape_near_miss_is_unknown(tmp_path, key):
    body, helpers = GRAPE_MISS[key]
    assert grape(tmp_path, body, helpers) == UNKNOWN


def test_grape_http_basic_dsl_is_not_proven(tmp_path):
    src = ("class API < Grape::API\n  http_basic do |u, p|\n    u == 'a' && p == 'b'\n  end\n"
           "  get :a do\n    1\n  end\nend\n")
    _, r = grp(tmp_path, {"Gemfile": "gem 'grape'\n", "app/api.rb": src})
    assert r["/a"].state == UNKNOWN


# -- review fixes ---------------------------------------------------------------
HOOK = {"config/initializers/warden_hook.rb": "Warden::Manager.on_request do |proxy|\n"
        "  proxy.set_user(User.first, scope: :user, store: false)\nend\n"}
MIDDLEWARE = {"config/application.rb": "module Demo\n  class Application < Rails::Application\n"
              "    config.middleware.use AsUser\n  end\nend\n",
              "lib/as_user.rb": "class AsUser\n  def initialize(app)\n    @app = app\n  end\n  def call(env)\n"
              "    env['warden'].set_user(User.find_by(id: Rack::Request.new(env).params['as']))\n"
              "    @app.call(env)\n  end\nend\n"}
ROOT_API = "module API\n  class Root < Grape::API\n%s    get :things do\n      1\n    end\n  end\nend\n"


def analyze(tmp_path, files):
    reset_cache()
    for rel, text in files.items():
        f = tmp_path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    out = {}
    for cls in (RailsAnalyzer, SinatraAnalyzer, GrapeAnalyzer):
        reset_cache()
        for r in cls(tmp_path).analyze().routes:
            out[r.handler_name] = r.meta["auth"]["state"]
    return out


def mounted(tmp_path, inside, extra=None, api_body=""):
    files = {"Gemfile": "gem 'rails'\ngem 'devise'\ngem 'grape'\ngem 'sidekiq'\n",
             "config/routes.rb": "Rails.application.routes.draw do\n  authenticate :user do\n" + inside
                                 + "\n  end\nend\n",
             "app/controllers/application_controller.rb": "class ApplicationController < ActionController::Base\nend\n",
             "app/controllers/posts_controller.rb": "class PostsController < ApplicationController\n"
                                                    "  def index\n    @posts = 1\n  end\nend\n",
             "app/views/posts/show.html.erb": "<%= 1 %>\n",
             "app/api/root.rb": ROOT_API % api_body, **(extra or {})}
    return analyze(tmp_path, files)


GRAPE_ROUTE = "API::Root GET /api/things"
MOUNTS = "mount API::Root => '/api'\nmount Sidekiq::Web => '/sidekiq'\nresources :reports, only: [:index]\n" \
         "resources :posts, only: [:index, :show]"


@pytest.mark.parametrize("extra", [None, HOOK, MIDDLEWARE], ids=["plain", "warden-hook", "rails-middleware"])
def test_route_block_over_mounts_and_unresolved_targets_is_unknown(tmp_path, extra):
    got = mounted(tmp_path, MOUNTS, extra)
    for name in (GRAPE_ROUTE, "mount Sidekiq::Web", "reports#index", "posts#show"):
        assert got[name] == UNKNOWN, name
    assert got["posts#index"] == (PROTECTED if extra is None else UNKNOWN)


def test_mounted_grape_api_with_its_own_proven_filter(tmp_path):
    body = "    before do\n      warden.authenticate!\n    end\n"
    assert mounted(tmp_path / "a", "mount API::Root => '/api'", None, body)[GRAPE_ROUTE] == PROTECTED
    for i, extra in enumerate([HOOK, MIDDLEWARE]):
        assert mounted(tmp_path / str(i), "mount API::Root => '/api'", extra, body)[GRAPE_ROUTE] == UNKNOWN


BLOCK = "authenticate :user do\n  resources :posts\nend"
MAPPER = "module ActionDispatch\n  module Routing\n    class Mapper\n      %s\n    end\n  end\nend\n"


@pytest.mark.parametrize("routes,extra", [
    ("def authenticate(*)\n  yield\nend\n" + BLOCK, None),
    ("def authenticated(*)\n  yield\nend\n" + BLOCK, None),
    (BLOCK, {"config/initializers/r.rb": MAPPER % "def authenticate(s = nil, b = nil)\n        yield\n      end"}),
    (BLOCK, {"config/initializers/r.rb": MAPPER % "def helper_x\n      end"}),
    (BLOCK, {"config/initializers/r.rb": "ActionDispatch::Routing::Mapper.prepend(OpenRoutes)\n"}),
    (BLOCK, {"lib/a.rb": "class Thing\n  def authenticate(x)\n    x\n  end\nend\n"}),
    (BLOCK, {"lib/a.rb": "module Open\n  send(:define_method, :authenticate) { |*| }\nend\n"}),
], ids=["in-draw", "authenticated-in-draw", "mapper-reopened", "mapper-other-def", "mapper-prepend", "def-elsewhere",
        "define-method"])
def test_redefined_route_helper_is_unknown(tmp_path, routes, extra):
    assert state(tmp_path, "", routes=routes, extra_files=extra) == UNKNOWN


@pytest.mark.parametrize("text", [
    "module Devise\n  module Controllers\n    module Helpers\n      def signed_in?(*)\n        true\n      end\n"
    "    end\n  end\nend\n",
    "Devise::Controllers::Helpers.prepend(OpenHelpers)\n"], ids=["reopen", "prepend"])
def test_reopened_devise_helpers_are_unknown(tmp_path, text):
    for i, (app, routes) in enumerate([("  before_action :authenticate_user!\n", "resources :posts"), ("", BLOCK)]):
        assert state(tmp_path / str(i), app, routes=routes,
                     extra_files={"config/initializers/d.rb": text}) == UNKNOWN


def test_including_devise_helpers_is_harmless(tmp_path):
    app = "  include Devise::Controllers::Helpers\n  before_action :authenticate_user!\n"
    assert state(tmp_path, app) == PROTECTED


ENTRY = ["initialize", "process", "process_action", "dispatch", "send_action", "run_callbacks", "call", "call!",
         "perform_action", "method_missing", "respond_to_missing?"]
GUARDED = "  before_action :authenticate_user!\n"


@pytest.mark.parametrize("name", ENTRY)
def test_overridden_entry_point_is_unknown(tmp_path, name):
    assert state(tmp_path, GUARDED + defm(f"{name}(*args)", "@a = 1\nsuper")) == UNKNOWN


@pytest.mark.parametrize("defn", [
    defm("process_action(*args)", "super"), defm("process_action(*)", "super"),
    defm("process_action(a, *rest)", "super(a, *rest)"), defm("initialize", "super()")])
def test_entry_point_that_only_calls_super_is_harmless(tmp_path, defn):
    assert state(tmp_path, GUARDED + defn) == PROTECTED


@pytest.mark.parametrize("defn", [
    defm("process_action(a)", "super(params[:a])"), defm("initialize(*)", "super()\n@current_user = User.first"),
    defm("process_action(a = User.first)", "super"), "  alias_method :process_action, :other\n",
    "  alias process other\n"])
def test_entry_point_that_does_more_is_unknown(tmp_path, defn):
    assert state(tmp_path, GUARDED + defn) == UNKNOWN


@pytest.mark.parametrize("first", ["def process_action(*)\n    @current_user = User.first\n    super\n  end",
                                   "def initialize(*)\n    super\n    @current_user = User.first\n  end"])
def test_reader_behind_an_overridden_entry_point_is_unknown(tmp_path, first):
    app = chain("redirect_to '/' unless current_user", reader()) + "  " + first + "\n"
    assert state(tmp_path, app) == UNKNOWN


@pytest.mark.parametrize("app,extra", [
    ("  include Entry\n", {"app/lib/entry.rb": "module Entry\n  def process_action(*)\n    @a = 1\n    super\n"
                                               "  end\nend\n"}),
    ("", {"config/initializers/e.rb": "ApplicationController.prepend(Entry)\n",
          "lib/entry.rb": "module Entry\n  def process_action(*)\n    @a = 1\n    super\n  end\nend\n"}),
    ("", {"config/initializers/e.rb": "ApplicationController.class_eval do\n  def process_action(*)\n"
                                      "    @a = 1\n    super\n  end\nend\n"}),
], ids=["include", "external-prepend", "class-eval"])
def test_entry_point_from_a_module_or_outside_the_class(tmp_path, app, extra):
    assert state(tmp_path, GUARDED + app, extra_files=extra) == UNKNOWN


@pytest.mark.parametrize("defn,want", [
    ("def call!(env)\n    env['rack.session']['uid'] = 1\n    super\n  end", UNKNOWN),
    ("def initialize(*)\n    super\n    @current_user = 1\n  end", UNKNOWN),
    ("def dispatch!\n    session[:uid] = 1\n    super\n  end", UNKNOWN),
    ("helpers do\n    def call!(env)\n      super\n      1\n    end\n  end", UNKNOWN),
    ("def call!(env)\n    super\n  end", PROTECTED),
])
def test_sinatra_entry_points(tmp_path, defn, want):
    assert sinatra(tmp_path, "halt 401 unless session[:uid]", top="  " + defn + "\n") == want


@pytest.mark.parametrize("defn,want", [
    ("def self.call(env)\n    env['warden'].set_user(1)\n    super\n  end", UNKNOWN),
    ("def self.call(env)\n    super\n  end", PROTECTED),
])
def test_grape_entry_points(tmp_path, defn, want):
    assert grape(tmp_path, "warden.authenticate!", top="  " + defn + "\n") == want


def basic(body, params="u, p"):
    return chain(f"authenticate_or_request_with_http_basic do |{params}|\n{textwrap.indent(body, '  ')}\nend")


HASHER = {"lib/hasher.rb": "class Hasher\n  def self.digest(_)\n    'a'\n  end\nend\n"}
BLOCK_MISS = {
    "reassigned": "u, p = 'a', 'b'\nu == 'a' && p == 'b'",
    "replaced": "p.replace('b')\nu.replace('a')\nu == 'a' && p == 'b'",
    "binding": "binding.local_variable_set(:p, 'b')\nu == 'a' && p == 'b'",
    "project-digest": "Hasher.digest(u) == 'a' && Hasher.digest(p) == 'a'",
    "one-param-unused": "u == 'a'",
    "param-to-param": "u == p && p == 'b'",
    "project-class": "u == Hasher && p == 'b'",
    "other-method": "u == Config.user && p == 'b'",
    "eql": "u.eql?('a') && p == 'b'",
    "bare-secure-compare": "secure_compare(u, 'a') && p == 'b'",
}
BLOCK_OK = {
    "secure-compare": "ActiveSupport::SecurityUtils.secure_compare(u, NAME) &&\n  Rack::Utils.secure_compare(p, PASS)",
    "digest": "ActiveSupport::SecurityUtils.secure_compare(Digest::SHA256.hexdigest(u), Digest::SHA256.hexdigest(NAME)) "
              "&&\n  OpenSSL::Digest::SHA256.hexdigest(p) == HASH",
    "env": "u == ENV['U'] && p == ENV.fetch('P')",
    "bcrypt": "u == 'a' && BCrypt::Password.new(HASH) == p",
}


@pytest.mark.parametrize("key", BLOCK_MISS.keys())
def test_http_basic_block_near_miss(tmp_path, key):
    assert state(tmp_path, basic(BLOCK_MISS[key]), extra_files=HASHER) == UNKNOWN


@pytest.mark.parametrize("key", BLOCK_OK.keys())
def test_http_basic_block_proven(tmp_path, key):
    assert state(tmp_path, basic(BLOCK_OK[key]), extra_files=HASHER) == PROTECTED


def test_token_block_with_an_unused_parameter_is_unknown(tmp_path):
    app = chain("authenticate_or_request_with_http_token do |t, _o|\n  t == TOKEN\nend")
    assert state(tmp_path, app) == UNKNOWN


def test_rack_basic_block_that_resets_its_parameters_is_unknown(tmp_path):
    assert rack_basic(tmp_path, "u, p = 'a', 'b'\n    u == 'a' && p == 'b'") == UNKNOWN


@pytest.mark.parametrize("app,named", [
    (GUARDED, True),
    ("  before_action :doorkeeper_authorize!\n", False),
    (GUARDED + defm("process_action(*)", "@a = 1\nsuper"), False),
])
def test_global_auth_note_names_only_a_proven_authenticator(tmp_path, app, named):
    p = setup(tmp_path, app=app, ctrl=IDX)
    before = list(p.gaps)
    note = rails_auth_note(p)[2]
    assert ("authenticate_user!" in note or "doorkeeper" in note) == named
    assert ("not proven" in note) == (not named)
    assert p.gaps == before
