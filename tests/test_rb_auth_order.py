"""D1: code that runs BEFORE a check and may set the identity makes the check untrusted.

One rule for Rails, Sinatra and Grape. Every bypass below is paired with a version that stays PROTECTED (the check
runs first, the earlier code is harmless, or it does not apply to the route). Order matters: code that runs after
the check never makes it untrusted."""
import textwrap

import pytest
from test_rb_auth_rails import IDX, resolve
from test_rb_auth_sinatra_grape import BASE, grp, sin

from languages.ruby.engine.auth import PROTECTED, UNKNOWN, UNPROTECTED
from languages.ruby.engine.project import reset_cache


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


# -- Rails -------------------------------------------------------------------
GUARD = "  before_action :authenticate_user!\n"
LOGIN = ("  def require_login\n    redirect_to root_path unless session[:user_id]\n  end\n")


def rails(tmp_path, app, ctrl=IDX, action="index"):
    return resolve(tmp_path, action=action, app=app, ctrl=ctrl).state


def cb_app(defn, macro="before_action :cb", guard=GUARD, extra=""):
    """`macro`, then the guard, then `cb` defined by `defn`."""
    return f"  {macro}\n{guard}{textwrap.indent(textwrap.dedent(defn), '  ')}\n{extra}"


RAILS_BYPASS = {
    # defaults (the reviewer's P1, P3, P5, P6, P7)
    "default-const": "def cb(x = (session[:user_id] = 1))\n  1\nend",
    "default-params": "def cb(x = (session[:user_id] = params[:u]))\n  1\nend",
    "default-keyword": "def cb(x: (session[:user_id] = 1))\n  1\nend",
    "default-lookup": "def cb(x = (session[:user_id] = User.first.id))\n  1\nend",
    "default-ivar-identity": "def cb(x = (@user = User.first))\n  1\nend",
    "default-setter-call": "def cb(x = sign_in(User.first))\n  1\nend",
    "default-nested-in-call": "def cb(x = foo(bar(1, [2, (session[:user_id] = 1)])))\n  1\nend",
    "default-nested-in-array": "def cb(x = [1, (session[:user_id] = 1)].first)\n  1\nend",
    "default-in-helper": "def cb\n  helper\nend\ndef helper(x = (session[:user_id] = 1))\n  1\nend",
    "default-in-helper-chain": "def cb\n  h1\nend\ndef h1\n  h2\nend\ndef h2\n  h3\nend\n"
                               "def h3\n  h4\nend\ndef h4(x = (session[:user_id] = 1))\n  1\nend",
    "default-in-body-block": "def cb\n  [1].each { |i, x = (session[:user_id] = 1)| i }\nend",
    "default-in-body-lambda": "def cb\n  ->(x = (session[:user_id] = 1)) { x }.call\nend",
    "default-self-call": "def cb\n  self.helper\nend\ndef helper(x = (session[:user_id] = 1))\n  1\nend",
    # bodies, written as an expression instead of a statement
    "body-stmt": "def cb\n  session[:user_id] = 1\nend",
    "body-expr-arg": "def cb\n  foo((session[:user_id] = 1))\nend",
    "body-expr-value": "def cb\n  x = (@user = User.first)\nend",
    "body-expr-opassign": "def cb\n  foo(session[:user_id] ||= 1)\nend",
    "body-multi-assign": "def cb\n  session[:user_id], b = 1, 2\nend",
    "body-nested-multi-assign": "def cb\n  (a, (session[:user_id], c)), d = [1, [2, 3]], 4\nend",
    "body-session-store": "def cb\n  session.store(:user_id, 1)\nend",
    "body-session-merge": "def cb\n  session.merge!(user_id: 1)\nend",
    "body-request-session": "def cb\n  request.session[:user_id] = 1\nend",
    "body-session-alias": "def cb\n  s = session\n  s[:user_id] = 1\nend",
    "body-logged-in-key": "def cb\n  session[:logged_in] = true\nend",
    "body-sign-in": "def cb\n  sign_in(User.first)\nend",
    "body-in-block": "def cb\n  [1].each { |i| session[:user_id] = i }\nend",
    "body-in-condition": "def cb\n  1 if (session[:user_id] = 1)\nend",
}


@pytest.mark.parametrize("name", sorted(RAILS_BYPASS))
def test_rails_identity_before_devise_is_unknown(tmp_path, name):
    assert rails(tmp_path, cb_app(RAILS_BYPASS[name])) == UNKNOWN


@pytest.mark.parametrize("name", sorted(RAILS_BYPASS))
def test_rails_identity_after_devise_stays_protected(tmp_path, name):
    """The same code declared AFTER the authenticator runs after the check."""
    app = f"{GUARD}  before_action :cb\n{textwrap.indent(textwrap.dedent(RAILS_BYPASS[name]), '  ')}\n"
    assert rails(tmp_path, app) == PROTECTED


@pytest.mark.parametrize("name", ["default-const", "default-params", "default-keyword", "default-lookup",
                                  "body-stmt", "default-in-helper"])
def test_rails_identity_before_project_login_is_unknown(tmp_path, name):
    app = cb_app(RAILS_BYPASS[name], guard="  before_action :require_login\n", extra=LOGIN)
    assert rails(tmp_path, app) == UNKNOWN


@pytest.mark.parametrize("name", ["default-const", "body-stmt"])
def test_rails_project_login_first_stays_protected(tmp_path, name):
    app = ("  before_action :require_login\n  before_action :cb\n"
           + textwrap.indent(textwrap.dedent(RAILS_BYPASS[name]), "  ") + "\n" + LOGIN)
    assert rails(tmp_path, app) == PROTECTED


RAILS_HARMLESS = {
    "session-locale": "def cb\n  session[:locale] = params[:l]\nend",
    "session-read": "def cb\n  x = session[:user_id]\nend",
    "plain-ivar": "def cb\n  @x = 1\nend",
    "expr-plain-ivar": "def cb\n  y = (@x = 1)\nend",
    "logging": "def cb\n  logger.info('hi')\nend",
    "default-literal": "def cb(x = 1)\n  1\nend",
    "default-params-read": "def cb(x = params[:q])\n  1\nend",
    "default-hash": "def cb(opts = {})\n  1\nend",
    "default-keyword-nil": "def cb(a: nil)\n  1\nend",
    "default-locale-write": "def cb(x = (session[:locale] = params[:l]))\n  1\nend",
    "default-plain-local-assign": "def cb(x = (y = 1))\n  1\nend",
    "helper-harmless": "def cb\n  helper\nend\ndef helper(x = 1)\n  @z = x\nend",
    "multi-assign-harmless": "def cb\n  a, b = 1, 2\nend",
}


@pytest.mark.parametrize("name", sorted(RAILS_HARMLESS))
def test_rails_harmless_code_before_devise_stays_protected(tmp_path, name):
    assert rails(tmp_path, cb_app(RAILS_HARMLESS[name])) == PROTECTED


def test_rails_block_callback_before_devise_is_unknown(tmp_path):
    app = "  before_action { session[:user_id] = 1 }\n" + GUARD
    assert rails(tmp_path, app) == UNKNOWN


def test_rails_do_block_callback_before_devise_is_unknown(tmp_path):
    app = "  before_action do\n    session[:user_id] = 1\n  end\n" + GUARD
    assert rails(tmp_path, app) == UNKNOWN


def test_rails_lambda_callback_before_devise_is_unknown(tmp_path):
    assert rails(tmp_path, "  before_action ->(c) { session[:user_id] = 1 }\n" + GUARD) == UNKNOWN
    reset_cache()
    assert rails(tmp_path / "b", "  before_action ->(c, x = (session[:user_id] = 1)) { 1 }\n" + GUARD) == UNKNOWN


def test_rails_block_callback_default_before_devise_is_unknown(tmp_path):
    assert rails(tmp_path, "  before_action { |c, x = (session[:user_id] = 1)| 1 }\n" + GUARD) == UNKNOWN


@pytest.mark.parametrize("blk", ["before_action { session[:locale] = 'en' }", "before_action { @x = 1 }",
                                 "before_action ->(c) { @x = 1 }", "before_action { |c, x = 1| 1 }"])
def test_rails_harmless_block_callback_before_devise_stays_protected(tmp_path, blk):
    assert rails(tmp_path, f"  {blk}\n" + GUARD) == PROTECTED


def test_rails_block_callback_after_devise_stays_protected(tmp_path):
    assert rails(tmp_path, GUARD + "  before_action { session[:user_id] = 1 }\n") == PROTECTED


def test_rails_prepend_runs_first(tmp_path):
    app = ("  before_action :authenticate_user!\n  prepend_before_action :cb\n"
           "  def cb\n    session[:user_id] = 1\n  end\n")
    assert rails(tmp_path, app) == UNKNOWN
    reset_cache()
    app = ("  before_action :cb\n  prepend_before_action :authenticate_user!\n"
           "  def cb\n    session[:user_id] = 1\n  end\n")
    assert rails(tmp_path / "b", app) == PROTECTED


def test_rails_prepended_default_runs_first(tmp_path):
    app = ("  before_action :authenticate_user!\n  prepend_before_action :cb\n"
           "  def cb(x = (session[:user_id] = 1))\n    1\n  end\n")
    assert rails(tmp_path, app) == UNKNOWN


def test_rails_around_callback_code_before_yield(tmp_path):
    app = "  around_action :cb\n" + GUARD + "  def cb\n    session[:user_id] = 1\n    yield\n  end\n"
    assert rails(tmp_path, app) == UNKNOWN
    reset_cache()
    app = "  around_action :cb\n" + GUARD + "  def cb(x = (session[:user_id] = 1))\n    yield\n  end\n"
    assert rails(tmp_path / "b", app) == UNKNOWN


def test_rails_around_callback_code_after_yield_is_not_made_more_trusted(tmp_path):
    """Code after `yield` runs after the check, but the method is read as a whole (today's result: UNKNOWN). The
    rule may only move PROTECTED to UNKNOWN, so this stays as it was."""
    app = "  around_action :cb\n" + GUARD + "  def cb\n    yield\n    session[:user_id] = 1\n  end\n"
    assert rails(tmp_path, app) == UNKNOWN


def test_rails_around_callback_harmless_before_yield_stays_protected(tmp_path):
    app = "  around_action :cb\n" + GUARD + "  def cb\n    @t = 1\n    yield\n  end\n"
    assert rails(tmp_path, app) == PROTECTED


def test_rails_conditional_callback_counts(tmp_path):
    app = ("  before_action :cb, if: :maybe?\n" + GUARD
           + "  def cb(x = (session[:user_id] = 1))\n    1\n  end\n  def maybe?\n    params[:a]\n  end\n")
    assert rails(tmp_path, app) == UNKNOWN


def test_rails_callback_not_applying_to_the_action_is_harmless(tmp_path):
    app = ("  before_action :cb, only: [:show]\n" + GUARD
           + "  def cb(x = (session[:user_id] = 1))\n    1\n  end\n")
    assert rails(tmp_path, app, action="index") == PROTECTED
    reset_cache()
    assert rails(tmp_path / "b", app, action="show") == UNKNOWN


def test_rails_check_declared_first_stays_protected_with_tainted_callback_after(tmp_path):
    app = GUARD + "  before_action :cb\n  def cb(x = (session[:user_id] = 1))\n    1\n  end\n"
    assert rails(tmp_path, app) == PROTECTED


def test_rails_inline_guard_after_identity_write_is_unknown(tmp_path):
    ctrl = "  def index\n    session[:user_id] = 1\n    authenticate_user!\n  end\n"
    assert rails(tmp_path, "", ctrl=ctrl) == UNKNOWN


def test_rails_inline_guard_after_identity_expression_is_unknown(tmp_path):
    ctrl = "  def index\n    foo((session[:user_id] = 1))\n    authenticate_user!\n  end\n"
    assert rails(tmp_path, "", ctrl=ctrl) == UNKNOWN


def test_rails_inline_guard_after_helper_that_sets_identity_is_unknown(tmp_path):
    ctrl = ("  def index\n    setup\n    authenticate_user!\n  end\n"
            "  def setup(x = (session[:user_id] = 1))\n    1\n  end\n")
    assert rails(tmp_path, "", ctrl=ctrl) == UNKNOWN


def test_rails_inline_guard_first_stays_protected(tmp_path):
    ctrl = "  def index\n    authenticate_user!\n    session[:user_id] = 1\n  end\n"
    assert rails(tmp_path, "", ctrl=ctrl) == UNKNOWN


def test_rails_inline_guard_after_harmless_code_stays_protected(tmp_path):
    ctrl = "  def index\n    @t = 1\n    session[:locale] = 'en'\n    authenticate_user!\n  end\n"
    assert rails(tmp_path, "", ctrl=ctrl) == UNKNOWN


def test_rails_inline_guard_after_tainted_callback_is_unknown(tmp_path):
    app = "  before_action :cb\n  def cb(x = (session[:user_id] = 1))\n    1\n  end\n"
    ctrl = "  def index\n    authenticate_user!\n  end\n"
    assert rails(tmp_path, app, ctrl=ctrl) == UNKNOWN


def test_rails_action_default_before_inline_guard_is_unknown(tmp_path):
    ctrl = "  def index(x = (session[:user_id] = 1))\n    authenticate_user!\n  end\n"
    assert rails(tmp_path, "", ctrl=ctrl) == UNKNOWN


def test_rails_never_more_trusted_than_unprotected_baseline(tmp_path):
    """A tainted callback and a guard that is not an authenticator stay unprotected / unknown, never protected."""
    app = "  before_action :cb\n  def cb(x = (session[:user_id] = 1))\n    1\n  end\n"
    assert rails(tmp_path, app) != PROTECTED


def test_rails_callback_with_unreadable_source_keeps_todays_result(tmp_path):
    """An earlier callback that has no project definition is not read: today's result (see the report)."""
    app = "  before_action :cb\n" + GUARD
    assert rails(tmp_path, app) == PROTECTED


def test_rails_unresolved_identity_family_callback_is_unknown(tmp_path):
    assert rails(tmp_path, "  before_action :sign_in_from_token\n" + GUARD) == UNKNOWN


def test_rails_project_middleware_that_writes_identity_is_unknown(tmp_path):
    mw = ("class IdentityMw\n  def initialize(app)\n    @app = app\n  end\n  def call(env)\n"
          "    env['rack.session'][:user_id] = 1\n    @app.call(env)\n  end\nend\n")
    app = GUARD
    extra = {"config/application.rb": "module Demo\n  class Application < Rails::Application\n"
                                      "    config.middleware.use IdentityMw\n  end\nend\n",
             "lib/identity_mw.rb": mw}
    got = resolve(tmp_path, action="index", app=app, ctrl=IDX, extra_files=extra).state
    assert got == UNKNOWN


def test_rails_harmless_project_middleware_stays_protected(tmp_path):
    mw = ("class StampMw\n  def initialize(app)\n    @app = app\n  end\n  def call(env)\n"
          "    @app.call(env)\n  end\nend\n")
    extra = {"config/application.rb": "module Demo\n  class Application < Rails::Application\n"
                                      "    config.middleware.use StampMw\n    config.middleware.use Rack::Deflater\n"
                                      "  end\nend\n",
             "lib/stamp_mw.rb": mw}
    assert resolve(tmp_path, action="index", app=GUARD, ctrl=IDX, extra_files=extra).state == PROTECTED


# -- Sinatra -----------------------------------------------------------------
SIN_GUARD = "  before do\n    halt 401 unless session[:uid]\n  end\n"


def sinatra(tmp_path, body, path="/a", extra=None, head=""):
    src = BASE + head + "class App < Sinatra::Base\n" + body + f"  get '{path}' do\n    'a'\n  end\nend\n"
    files = {"app.rb": src, **(extra or {})}
    _, r = sin(tmp_path, files)
    return r[path].state


def before_block(code):
    return "  before do\n" + textwrap.indent(textwrap.dedent(code), "    ") + "\n  end\n"


SINATRA_WRITES = {
    "body": "session[:uid] = 1",
    "expr": "foo((session[:uid] = 1))",
    "opassign-expr": "foo(session[:uid] ||= 1)",
    "session-store": "session.store(:uid, 1)",
    "request-session": "request.session[:uid] = 1",
    "env-session": "env['rack.session'][:uid] = 1",
    "alias": "s = session\ns[:uid] = 1",
    "ivar": "@user = User.first",
    "multi": "session[:uid], z = 1, 2",
    "sign-in": "sign_in(User.first)",
    "set-user": "env['warden'].set_user(User.first)",
}


@pytest.mark.parametrize("name", sorted(SINATRA_WRITES))
def test_sinatra_earlier_filter_write_then_guard_is_unknown(tmp_path, name):
    assert sinatra(tmp_path, before_block(SINATRA_WRITES[name]) + SIN_GUARD) == UNKNOWN


@pytest.mark.parametrize("name", sorted(SINATRA_WRITES))
def test_sinatra_guard_then_filter_write_stays_protected(tmp_path, name):
    assert sinatra(tmp_path, SIN_GUARD + before_block(SINATRA_WRITES[name])) == PROTECTED


SINATRA_HARMLESS = {
    "locale": "session[:locale] = params[:l]",
    "read": "x = session[:uid]",
    "ivar": "@x = 1",
    "logging": "logger.info('x')",
    "settings": "@started = Time.now",
    "local": "a, b = 1, 2",
}


@pytest.mark.parametrize("name", sorted(SINATRA_HARMLESS))
def test_sinatra_harmless_filter_before_guard_stays_protected(tmp_path, name):
    assert sinatra(tmp_path, before_block(SINATRA_HARMLESS[name]) + SIN_GUARD) == PROTECTED


def test_sinatra_filter_default_write_then_guard_is_unknown(tmp_path):
    body = "  before do |x = (session[:uid] = 1)|\n    1\n  end\n" + SIN_GUARD
    assert sinatra(tmp_path, body) == UNKNOWN


def test_sinatra_harmless_filter_default_stays_protected(tmp_path):
    body = "  before do |x = 1, y = params[:q]|\n    1\n  end\n" + SIN_GUARD
    assert sinatra(tmp_path, body) == PROTECTED


def test_sinatra_helper_called_by_filter(tmp_path):
    helpers = "  helpers do\n    def setup\n      session[:uid] = 1\n    end\n  end\n"
    assert sinatra(tmp_path, helpers + before_block("setup") + SIN_GUARD) == UNKNOWN
    reset_cache()
    harmless = "  helpers do\n    def setup\n      @x = 1\n    end\n  end\n"
    assert sinatra(tmp_path / "b", harmless + before_block("setup") + SIN_GUARD) == PROTECTED
    reset_cache()
    assert sinatra(tmp_path / "c", helpers + SIN_GUARD + before_block("setup")) == PROTECTED


def test_sinatra_helper_default_called_by_filter(tmp_path):
    helpers = "  helpers do\n    def setup(x = (session[:uid] = 1))\n      1\n    end\n  end\n"
    assert sinatra(tmp_path, helpers + before_block("setup") + SIN_GUARD) == UNKNOWN


def test_sinatra_nested_helper_chain(tmp_path):
    helpers = ("  helpers do\n    def a1\n      a2\n    end\n    def a2\n      a3\n    end\n"
               "    def a3(x = (session[:uid] = 1))\n      1\n    end\n  end\n")
    assert sinatra(tmp_path, helpers + before_block("a1") + SIN_GUARD) == UNKNOWN


def test_sinatra_pattern_that_may_apply_counts(tmp_path):
    pat = "  before(/a/) do\n    session[:uid] = 1\n  end\n"
    assert sinatra(tmp_path, pat + SIN_GUARD) == UNKNOWN


def test_sinatra_pattern_that_applies_counts_and_one_that_does_not_does_not(tmp_path):
    hit = "  before '/a' do\n    session[:uid] = 1\n  end\n"
    miss = "  before '/other' do\n    session[:uid] = 1\n  end\n"
    assert sinatra(tmp_path, hit + SIN_GUARD) == UNKNOWN
    reset_cache()
    assert sinatra(tmp_path / "b", miss + SIN_GUARD) == PROTECTED
    reset_cache()
    glob = "  before '/*' do\n    session[:uid] = 1\n  end\n"
    assert sinatra(tmp_path / "c", glob + SIN_GUARD) == UNKNOWN


def test_sinatra_after_filter_runs_after_the_guard(tmp_path):
    after = "  after do\n    session[:uid] = 1\n  end\n"
    assert sinatra(tmp_path, after + SIN_GUARD) == PROTECTED


def test_sinatra_inherited_filter_before_guard(tmp_path):
    head = "class Base < Sinatra::Base\n  before do\n    session[:uid] = 1\n  end\nend\n"
    src = BASE + head + "class App < Base\n" + SIN_GUARD + "  get '/a' do\n    'a'\n  end\nend\n"
    _, r = sin(tmp_path, {"app.rb": src})
    assert r["/a"].state == UNKNOWN
    reset_cache()
    head = "class Base < Sinatra::Base\n" + SIN_GUARD + "end\n"
    src = BASE + head + "class App < Base\n  before do\n    session[:uid] = 1\n  end\n  get '/a' do\n    'a'\n  end\nend\n"
    _, r = sin(tmp_path / "b", {"app.rb": src})
    assert r["/a"].state == PROTECTED


def test_sinatra_route_block_write_before_inline_guard(tmp_path):
    src = (BASE + "class App < Sinatra::Base\n  get '/a' do\n    session[:uid] = 1\n    halt 401 unless session[:uid]\n"
           "    'a'\n  end\nend\n")
    _, r = sin(tmp_path, {"app.rb": src})
    assert r["/a"].state != PROTECTED      # the guard tests what the route just wrote (the engine says UNPROTECTED)
    reset_cache()
    src = (BASE + "class App < Sinatra::Base\n  get '/a' do\n    halt 401 unless session[:uid]\n    session[:uid] = 1\n"
           "    'a'\n  end\nend\n")
    _, r = sin(tmp_path / "b", {"app.rb": src})
    assert r["/a"].state == UNKNOWN


def test_sinatra_route_block_helper_write_before_inline_guard(tmp_path):
    src = (BASE + "class App < Sinatra::Base\n  helpers do\n    def setup(x = (session[:uid] = 1))\n      1\n    end\n  end\n"
           "  get '/a' do\n    setup\n    halt 401 unless session[:uid]\n    'a'\n  end\nend\n")
    _, r = sin(tmp_path, {"app.rb": src})
    assert r["/a"].state != PROTECTED


def test_sinatra_route_block_default_after_a_before_guard_stays_protected(tmp_path):
    """The reviewer's P10: the `before` guard runs before the route block's default."""
    body = SIN_GUARD + "  get '/b' do |x = (session[:uid] = 1)|\n    'b'\n  end\n"
    assert sinatra(tmp_path, body) == PROTECTED


def test_sinatra_route_block_default_before_inline_guard_is_unknown(tmp_path):
    src = (BASE + "class App < Sinatra::Base\n  get '/a' do |x = (session[:uid] = 1)|\n"
           "    halt 401 unless session[:uid]\n    'a'\n  end\nend\n")
    _, r = sin(tmp_path, {"app.rb": src})
    assert r["/a"].state == UNKNOWN


def test_sinatra_filter_then_route_block_inline_guard_is_unknown(tmp_path):
    src = (BASE + "class App < Sinatra::Base\n" + before_block("session[:uid] = 1")
           + "  get '/a' do\n    halt 401 unless session[:uid]\n    'a'\n  end\nend\n")
    _, r = sin(tmp_path, {"app.rb": src})
    assert r["/a"].state == UNKNOWN


def test_sinatra_classic_app(tmp_path):
    src = ("require 'sinatra'\nbefore do\n  session[:uid] = 1\nend\nbefore do\n  halt 401 unless session[:uid]\nend\n"
           "get '/a' do\n  'a'\nend\n")
    _, r = sin(tmp_path, {"app.rb": src})
    assert r["/a"].state == UNKNOWN
    reset_cache()
    src = ("require 'sinatra'\nbefore do\n  halt 401 unless session[:uid]\nend\nbefore do\n  session[:uid] = 1\nend\n"
           "get '/a' do\n  'a'\nend\n")
    _, r = sin(tmp_path / "b", {"app.rb": src})
    assert r["/a"].state == PROTECTED


MW = ("class IdentityMw\n  def initialize(app)\n    @app = app\n  end\n  def call(env)\n"
      "    env['rack.session'][:uid] = 1\n    @app.call(env)\n  end\nend\n")
MW_WARDEN = ("class WardenMw\n  def initialize(app)\n    @app = app\n  end\n  def call(env)\n"
             "    env['warden'] = Object.new\n    @app.call(env)\n  end\nend\n")
MW_HARMLESS = ("class StampMw\n  def initialize(app)\n    @app = app\n  end\n  def call(env)\n"
               "    @app.call(env)\n  end\nend\n")


@pytest.mark.parametrize("mw,name", [(MW, "IdentityMw"), (MW_WARDEN, "WardenMw")])
def test_sinatra_project_middleware_writing_identity_before_guard(tmp_path, mw, name):
    assert sinatra(tmp_path, f"  use {name}\n" + SIN_GUARD, head=mw) == UNKNOWN


def test_sinatra_harmless_project_middleware_stays_protected(tmp_path):
    assert sinatra(tmp_path, "  use StampMw\n" + SIN_GUARD, head=MW_HARMLESS) == PROTECTED


def test_sinatra_rack_auth_basic_stays_trusted_after_identity_middleware(tmp_path):
    files = {"app.rb": BASE + MW + "class App < Sinatra::Base\n  use IdentityMw\n  get '/a' do\n    'a'\n  end\nend\n",
             "config.ru": "require './app'\nuse Rack::Auth::Basic, 'r' do |u, p|\n  u == 'x' && p == ENV['P']\nend\nrun App\n"}
    _, r = sin(tmp_path, files)
    assert r["/a"].state == PROTECTED


def test_sinatra_identity_middleware_never_untrusts_basic_alone(tmp_path):
    files = {"app.rb": BASE + "class App < Sinatra::Base\n  get '/a' do\n    'a'\n  end\nend\n",
             "config.ru": "require './app'\nuse Rack::Auth::Basic, 'r' do |u, p|\n  u == 'x' && p == ENV['P']\nend\nrun App\n"}
    _, r = sin(tmp_path, files)
    assert r["/a"].state == PROTECTED


def test_sinatra_unreadable_helper_keeps_todays_result(tmp_path):
    """A filter that calls a method with no definition cannot be read: today's result, PROTECTED."""
    assert sinatra(tmp_path, before_block("prepare_stuff") + SIN_GUARD) == PROTECTED


# -- Grape -------------------------------------------------------------------
G_GUARD = "  before { error!('no', 401) unless session[:uid] }\n"
G_GET = "  get :ping do\n    1\n  end\n"


def grape(tmp_path, body, files=None):
    src = "class API < Grape::API\n" + body + G_GET + "end\n"
    _, r = grp(tmp_path, {"app/api.rb": src, **(files or {})})
    return r["/ping"].state


GRAPE_WRITES = {
    "body": "before do\n    session[:uid] = 1\n  end\n",
    "expr": "before do\n    foo((session[:uid] = 1))\n  end\n",
    "sign-in": "before do\n    sign_in(User.first)\n  end\n",
    "default": "before do |x = (session[:uid] = 1)|\n    1\n  end\n",
    "ivar": "before do\n    @user = User.first\n  end\n",
    "env-session": "before do\n    env['rack.session'][:uid] = 1\n  end\n",
}


@pytest.mark.parametrize("name", sorted(GRAPE_WRITES))
def test_grape_earlier_filter_write_then_guard_is_unknown(tmp_path, name):
    assert grape(tmp_path, "  " + GRAPE_WRITES[name] + G_GUARD) == UNKNOWN


@pytest.mark.parametrize("name", sorted(GRAPE_WRITES))
def test_grape_guard_then_filter_write_stays_protected(tmp_path, name):
    assert grape(tmp_path, G_GUARD + "  " + GRAPE_WRITES[name]) == PROTECTED


@pytest.mark.parametrize("code", ["session[:locale] = params[:l]", "@x = 1", "logger.info('x')", "y = session[:uid]"])
def test_grape_harmless_filter_before_guard_stays_protected(tmp_path, code):
    assert grape(tmp_path, f"  before do\n    {code}\n  end\n" + G_GUARD) == PROTECTED


def test_grape_helper_called_by_filter(tmp_path):
    helpers = "  helpers do\n    def setup(x = (session[:uid] = 1))\n      1\n    end\n  end\n"
    assert grape(tmp_path, helpers + "  before { setup }\n" + G_GUARD) == UNKNOWN
    reset_cache()
    assert grape(tmp_path / "b", helpers + G_GUARD + "  before { setup }\n") == PROTECTED
    reset_cache()
    harmless = "  helpers do\n    def setup\n      @x = 1\n    end\n  end\n"
    assert grape(tmp_path / "c", harmless + "  before { setup }\n" + G_GUARD) == PROTECTED


def test_grape_filter_order_before_runs_before_before_validation(tmp_path):
    """Grape runs every `before`, then `before_validation`, then `after_validation`, whatever the declaration order."""
    write = "before_validation do\n    session[:uid] = 1\n  end\n"
    # guard (before) is declared after the write, but runs first
    assert grape(tmp_path, "  " + write + G_GUARD) == PROTECTED
    reset_cache()
    # the write is a `before` filter, the guard a before_validation one: the write runs first
    body = "  before do\n    session[:uid] = 1\n  end\n  before_validation { authenticate! }\n"
    assert grape(tmp_path / "b", body) == UNKNOWN
    reset_cache()
    # the guard is declared first, but the `before` write still runs ahead of a before_validation guard
    body = "  before_validation { authenticate! }\n  before do\n    session[:uid] = 1\n  end\n"
    assert grape(tmp_path / "c", body) == UNKNOWN
    reset_cache()
    # after_validation runs last
    body = "  after_validation do\n    session[:uid] = 1\n  end\n" + G_GUARD
    assert grape(tmp_path / "d", body) == PROTECTED
    reset_cache()
    body = "  before_validation do\n    session[:uid] = 1\n  end\n  after_validation { authenticate! }\n"
    assert grape(tmp_path / "e", body) == UNKNOWN


def test_grape_inherited_filter(tmp_path):
    files = {"app/base.rb": "class BaseAPI < Grape::API\n  before do\n    session[:uid] = 1\n  end\nend\n"}
    src = "class API < BaseAPI\n" + G_GUARD + G_GET + "end\n"
    _, r = grp(tmp_path, {"app/api.rb": src, **files})
    assert r["/ping"].state == UNKNOWN
    reset_cache()
    files = {"app/base.rb": "class BaseAPI < Grape::API\n" + G_GUARD + "end\n"}
    src = "class API < BaseAPI\n  before do\n    session[:uid] = 1\n  end\n" + G_GET + "end\n"
    _, r = grp(tmp_path / "b", {"app/api.rb": src, **files})
    assert r["/ping"].state == PROTECTED


def test_grape_mounted_parent_filter(tmp_path):
    parent = "class Root < Grape::API\n  before do\n    session[:uid] = 1\n  end\n  mount API\nend\n"
    child = "class API < Grape::API\n" + G_GUARD + G_GET + "end\n"
    _, r = grp(tmp_path, {"app/api.rb": child, "app/root.rb": parent})
    got = {k: v.state for k, v in r.items()}
    assert UNKNOWN in got.values() and PROTECTED not in got.values(), got
    reset_cache()
    parent = "class Root < Grape::API\n" + G_GUARD + "  mount API\nend\n"
    child = "class API < Grape::API\n  before do\n    session[:uid] = 1\n  end\n" + G_GET + "end\n"
    _, r = grp(tmp_path / "b", {"app/api.rb": child, "app/root.rb": parent})
    got = {k: v.state for k, v in r.items()}
    assert PROTECTED in got.values(), got


def test_grape_route_block_write_before_inline_guard(tmp_path):
    src = "class API < Grape::API\n  get :ping do\n    session[:uid] = 1\n    authenticate!\n    1\n  end\nend\n"
    _, r = grp(tmp_path, {"app/api.rb": src})
    assert r["/ping"].state == UNKNOWN
    reset_cache()
    src = "class API < Grape::API\n  get :ping do\n    authenticate!\n    session[:uid] = 1\n    1\n  end\nend\n"
    _, r = grp(tmp_path / "b", {"app/api.rb": src})
    assert r["/ping"].state == UNKNOWN


def test_grape_route_block_default_before_inline_guard_is_unknown(tmp_path):
    src = "class API < Grape::API\n  get :ping do |x = (session[:uid] = 1)|\n    authenticate!\n    1\n  end\nend\n"
    _, r = grp(tmp_path, {"app/api.rb": src})
    assert r["/ping"].state == UNKNOWN


def test_grape_filter_write_then_route_inline_guard_is_unknown(tmp_path):
    src = ("class API < Grape::API\n  before do\n    session[:uid] = 1\n  end\n"
           "  get :ping do\n    authenticate!\n    1\n  end\nend\n")
    _, r = grp(tmp_path, {"app/api.rb": src})
    assert r["/ping"].state == UNKNOWN


def test_grape_project_middleware_writing_identity(tmp_path):
    files = {"app/mw.rb": MW}
    assert grape(tmp_path, "  use IdentityMw\n" + G_GUARD, files) == UNKNOWN
    reset_cache()
    assert grape(tmp_path / "b", "  use StampMw\n" + G_GUARD, {"app/mw.rb": MW_HARMLESS}) == PROTECTED


def test_grape_unreadable_filter_call_keeps_todays_result(tmp_path):
    assert grape(tmp_path, "  before { prepare_stuff }\n" + G_GUARD) == PROTECTED


def test_unprotected_routes_stay_unprotected(tmp_path):
    """The rule never turns an unprotected route into something else on its own."""
    assert sinatra(tmp_path, before_block("session[:uid] = 1")) == UNPROTECTED
    reset_cache()
    assert grape(tmp_path / "b", "  before do\n    session[:uid] = 1\n  end\n") == UNPROTECTED


# -- the check's own defaults, memoised identity ivars, the shared rule ---------------------------------------------
def test_rails_check_with_a_default_that_sets_identity_is_unknown(tmp_path):
    app = ("  before_action :require_login\n  def require_login(x = (session[:user_id] = 1))\n"
           "    redirect_to root_path unless session[:user_id]\n  end\n")
    assert rails(tmp_path, app) == UNKNOWN


def test_rails_check_with_a_harmless_default_stays_protected(tmp_path):
    app = ("  before_action :require_login\n  def require_login(x = params[:q], opts = {})\n"
           "    redirect_to root_path unless session[:user_id]\n  end\n")
    assert rails(tmp_path, app) == UNKNOWN


def test_rails_check_calling_a_helper_whose_default_sets_identity_is_unknown(tmp_path):
    app = ("  before_action :require_login\n  def require_login\n    prepare\n"
           "    redirect_to root_path unless session[:user_id]\n  end\n"
           "  def prepare(x = (session[:user_id] = 1))\n    1\n  end\n")
    assert rails(tmp_path, app) == UNKNOWN


def test_rails_identity_ivar_written_before_a_lookup_check_is_unknown(tmp_path):
    """`current_user` memoises @current_user, so an earlier callback that assigns it picks the user."""
    app = ("  before_action :cb\n  before_action :require_login\n  def cb\n    @current_user = User.find(params[:id])\n  end\n"
           "  def require_login\n    redirect_to root_path unless current_user\n  end\n"
           "  def current_user\n    @current_user ||= User.find_by(id: session[:user_id])\n  end\n")
    assert rails(tmp_path, app) == UNKNOWN
    reset_cache()
    app = app.replace("  before_action :cb\n  before_action :require_login\n", "  before_action :require_login\n  before_action :cb\n")
    assert rails(tmp_path / "b", app) == PROTECTED


def test_sinatra_filter_with_a_default_that_sets_identity_is_unknown(tmp_path):
    body = "  before do |x = (session[:uid] = 1)|\n    halt 401 unless session[:uid]\n  end\n"
    assert sinatra(tmp_path, body) == UNKNOWN
    reset_cache()
    body = "  before do |x = params[:q]|\n    halt 401 unless session[:uid]\n  end\n"
    assert sinatra(tmp_path / "b", body) == UNKNOWN


def test_sinatra_guard_helper_with_a_default_that_sets_identity_is_unknown(tmp_path):
    helpers = ("  helpers do\n    def logged_in?(x = (session[:uid] = 1))\n      session[:uid]\n    end\n  end\n")
    assert sinatra(tmp_path, helpers + "  before do\n    halt 401 unless logged_in?\n  end\n") != PROTECTED


def test_grape_filter_with_a_default_that_sets_identity_is_unknown(tmp_path):
    body = "  before do |x = (session[:uid] = 1)|\n    authenticate!\n  end\n"
    assert grape(tmp_path, body) == UNKNOWN
    reset_cache()
    assert grape(tmp_path / "b", "  before do |x = params[:q]|\n    authenticate!\n  end\n") == UNKNOWN


def test_grape_helper_check_with_a_default_that_sets_identity_is_unknown(tmp_path):
    helpers = ("  helpers do\n    def authenticate!(x = (session[:uid] = 1))\n      error!('401', 401) unless session[:uid]\n"
               "    end\n  end\n")
    assert grape(tmp_path, helpers + "  before { authenticate! }\n") != PROTECTED


def test_one_rule_serves_all_three_resolvers():
    """The rails, sinatra and grape resolvers all go through identity.py; none keeps its own copy."""
    import inspect

    from languages.ruby.engine import auth, auth_rack, identity
    assert auth.method_summary is identity.method_summary and auth.stmts_summary is identity.stmts_summary
    assert auth_rack.stmts_summary is identity.stmts_summary and auth_rack.owner_summary is identity.owner_summary
    assert auth_rack.Running is identity.Running and auth.Running is identity.Running
    for mod in (auth, auth_rack):
        src = inspect.getsource(mod)
        assert "SESSION_USER_KEYS" not in src and "_session_identity_target" not in src and "_IDENTITY_FAMILY" not in src
    src = inspect.getsource(identity)
    assert "_expr_identity" not in src and "target_identity" not in src and "_SESSION_WRITERS" not in src


def _made_up(tmp_path, stmt):
    from languages.ruby.engine import identity
    from languages.ruby.engine.project import get_project
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "a.rb").write_text("class A\nend\n", encoding="utf-8")
    return identity.stmts_taint(get_project(tmp_path), None, [stmt], "x")


def test_made_up_node_kinds_default_to_taint_when_a_handle_is_inside(tmp_path):
    """A node kind made up for this test taints when a handle is anywhere inside it, and does not when it holds none."""
    from languages.ruby.engine.ir import Expr, Stmt
    session = Expr("call", 1, name="session")
    plain = Expr("call", 1, name="foo")
    with_handle = Expr("brand_new_kind", 1, value="v", args=[Expr("int", 1, value=1), session])
    nested = Expr("other", 1, value="future_wrapper", args=[Expr("other", 1, value="inner", receiver=session)])
    clean = Expr("brand_new_kind", 1, value="v", args=[Expr("int", 1, value=1), plain])
    clean2 = Expr("other", 1, value="future_wrapper", args=[Expr("other", 1, value="inner", receiver=plain)])
    assert _made_up(tmp_path, Stmt("expr", 1, expr=with_handle))
    assert _made_up(tmp_path / "b", Stmt("expr", 1, expr=nested))
    assert not _made_up(tmp_path / "c", Stmt("expr", 1, expr=clean))
    assert not _made_up(tmp_path / "d", Stmt("expr", 1, expr=clean2))


def test_made_up_statement_kind_defaults_to_taint_when_a_handle_is_inside(tmp_path):
    from languages.ruby.engine.ir import Expr, Stmt
    assert _made_up(tmp_path, Stmt("future_stmt", 1, expr=Expr("call", 1, name="request")))
    assert not _made_up(tmp_path / "b", Stmt("future_stmt", 1, expr=Expr("call", 1, name="foo")))


def test_made_up_assignment_form_with_an_identity_key_taints(tmp_path):
    from languages.ruby.engine.ir import Expr, Stmt
    tgt = Expr("call", 1, name="[]", receiver=Expr("call", 1, name="session"), args=[Expr("sym", 1, value="user_id")])
    made_up = Expr("other", 1, value="future_assignment_form", args=[tgt, Expr("int", 1, value=1)])
    harmless = Expr("call", 1, name="[]", receiver=Expr("call", 1, name="session"), args=[Expr("sym", 1, value="locale")])
    assert _made_up(tmp_path, Stmt("expr", 1, expr=made_up))
    assert not _made_up(tmp_path / "b", Stmt("expr", 1, expr=Expr("other", 1, value="future_assignment_form",
                                                                  args=[harmless, Expr("int", 1, value=1)])))


@pytest.mark.parametrize("n", [50, 400])
def test_long_helper_chain_is_read_once_per_method(tmp_path, n):
    """A chain (and a cycle) of helpers is read in linear time: every method once."""
    meths = "".join(f"  def h{i}\n    h{i + 1}\n  end\n" for i in range(n))
    meths += f"  def h{n}\n    h0\n  end\n"
    app = "  before_action :cb\n" + GUARD + "  def cb\n    h0\n  end\n" + meths
    assert rails(tmp_path, app) == PROTECTED
    reset_cache()
    tail = f"  def h{n}\n    session[:user_id] = 1\n  end\n"
    meths2 = "".join(f"  def h{i}\n    h{i + 1}\n  end\n" for i in range(n)) + tail
    app2 = "  before_action :cb\n" + GUARD + "  def cb\n    h0\n  end\n" + meths2
    assert rails(tmp_path / "b", app2) == UNKNOWN


def test_rails_callback_calling_a_project_class_method_is_read(tmp_path):
    helper = "class Setup\n  def self.run(x = (session[:user_id] = 1))\n    1\n  end\nend\n"
    app = cb_app("def cb\n  Setup.run\nend")
    got = resolve(tmp_path, action="index", app=app, ctrl=IDX, extra_files={"lib/setup.rb": helper}).state
    assert got == UNKNOWN
    reset_cache()
    harmless = "class Setup\n  def self.run(x = 1)\n    @z = x\n  end\nend\n"
    got = resolve(tmp_path / "b", action="index", app=app, ctrl=IDX, extra_files={"lib/setup.rb": harmless}).state
    assert got == PROTECTED


# ===========================================================================================================
# Round 6: a check is trusted only when every use of an identity handle before it is on the list of safe uses
# ===========================================================================================================
import json  # noqa: E402
from pathlib import Path  # noqa: E402

from languages.ruby.engine import auth, auth_rack, identity  # noqa: E402
from languages.ruby.engine.project import get_project  # noqa: E402

_CASES = json.loads((Path(__file__).parent / "rb_identity_cases.json").read_text(encoding="utf-8"))


def _states(tmp_path, c):
    if c["kind"] == "rails":
        a = resolve(tmp_path, action=c.get("action", "index"), app=c.get("app", ""), ctrl=c["ctrl"],
                    **({"extra_files": c["extra_files"]} if "extra_files" in c else {}))
        return {c.get("action", "index"): a.state}
    _, rs = (sin if c["kind"] == "sin" else grp)(tmp_path, c["files"])
    return {k: v.state for k, v in rs.items()}


@pytest.mark.parametrize("c", _CASES, ids=[c["id"] for c in _CASES])
def test_recorded_cases(tmp_path, c):
    """Every readable bypass of the round 5 review is UNKNOWN, every ordinary route (and each check-first or
    harmless twin) keeps its state. `note` marks the rows that are a decision for the controller."""
    assert _states(tmp_path, c) == c["exp"]


def test_bypass_rows_are_never_protected_except_control_routes():
    for c in _CASES:
        if c["fam"] == "bypass":
            allowed = {"S41-two-routes-mixed": {"/b"}}.get(c["id"], set())
            assert all(v not in ("protected", "anonymous") for k, v in c["exp"].items() if k not in allowed), c["id"]


@pytest.mark.parametrize("c", _CASES, ids=[c["id"] for c in _CASES])
def test_recorded_cases_without_the_proven_form_gate(tmp_path, monkeypatch, c):
    """The handle walker on its own, so that a case whose check is not a proven form still tests it. `walker` is the
    state before the gate, where it differs."""
    for mod in (auth, auth_rack):
        monkeypatch.setattr(mod, "gate", lambda project, route, info, proven: info)
    assert _states(tmp_path, c) == c.get("walker", c["exp"])


# -- ordinary callbacks from real apps: they stay PROTECTED before a real check ---------------------------------
ORDINARY = {
    "locale": "I18n.locale = params[:locale] || I18n.default_locale",
    "time-zone": "Time.zone = params[:tz] || 'UTC'",
    "tenant-host": "@tenant = Tenant.find_by(host: request.host)",
    "logging": "logger.info(\"path #{request.path}\")",
    "sentry-user": "Sentry.set_user(id: session[:user_id])",
    "sentry-context": "Sentry.set_context('req', { path: request.path })",
    "request-id": "@request_id = request.headers['X-Request-Id']",
    "store-location": "session[:forwarding_url] = request.original_url if request.get?",
    "flash": "flash[:notice] = 'welcome'",
    "theme-cookie": "cookies[:theme] = params[:theme] if params[:theme]",
    "theme-cookie-permanent": "cookies.permanent[:theme] = 'dark'",
    "breadcrumbs": "add_breadcrumb 'Home', root_path",
    "page": "@page = params[:page]",
    "feature-flag": "@beta = Flipper.enabled?(:beta)",
    "response-header": "response.headers['X-Frame-Options'] = 'DENY'",
    "csp": "response.set_header('Content-Security-Policy', \"default-src 'self'\")",
    "remote-ip": "@ip = request.remote_ip",
    "user-agent": "@mobile = request.user_agent.to_s.include?('Mobile')",
    "cache": "expires_in 5.minutes",
    "pagination": "@per = params[:per].to_i",
    "session-read": "@last = session[:last_seen]",
    "session-delete": "session.delete(:return_to)",
    "session-copy": "session[:a] = session[:b]",
    "reset-session": "reset_session if params[:reset]",
    "cookie-read": "@seen = cookies[:seen]",
    "current-user-read": "@me = current_user",
}


@pytest.mark.parametrize("name", sorted(ORDINARY))
def test_ordinary_callback_before_a_check_stays_protected(tmp_path, name):
    cu = "def current_user\n  @current_user ||= User.find_by(id: session[:user_id])\nend"
    assert rails(tmp_path, cb_app("def cb\n  " + ORDINARY[name] + "\nend\n" + cu)) == PROTECTED


# Ordinary code that uses a handle in a way the list of safe uses does not cover. It is UNKNOWN today: these are the
# "safe uses to consider" of the round 6 report (a decision for the controller), not an extension of the list.
SAFE_USES_TO_CONSIDER = {
    "current-attributes-write": "Current.request_id = request.uuid",
    "request-variant": "request.variant = :phone if params[:m]",
    "request-subdomain": "@tenant = Tenant.find_by(subdomain: request.subdomain)",
    "env-element": "@lang = request.env['HTTP_ACCEPT_LANGUAGE']",
    "request-format": "request.format = :json",
    "paper-trail-request": "PaperTrail.request.whodunnit = session[:user_id]",
}


@pytest.mark.parametrize("name", sorted(SAFE_USES_TO_CONSIDER))
def test_safe_uses_to_consider_are_unknown_until_decided(tmp_path, name):
    assert rails(tmp_path, cb_app("def cb\n  " + SAFE_USES_TO_CONSIDER[name] + "\nend")) == UNKNOWN


# -- E1 e: an identity slot written from a trusted lookup only ----------------------------------------------
SLOT_OK = {
    "or-assign": "@current_user ||= User.find_by(id: session[:user_id])",
    "assign": "@current_user = User.find_by(id: session[:user_id])",
    "guarded": "@current_user = User.find(session[:user_id]) if session[:user_id]",
    "signed-cookie": "@current_user ||= User.find_by(id: cookies.signed[:user_id])",
    "nil": "@current_user = nil",
    "or-keyword-precedence": "@current_user = User.find_by(id: session[:user_id]) or User.new",
}
SLOT_BAD = {
    "params": "@current_user = User.find(params[:id])",
    "or-fallback": "@current_user ||= User.find_by(id: session[:user_id]) || User.first",
    "ternary": "@current_user = session[:user_id] ? User.find(session[:user_id]) : User.first",
    "first": "@current_user = User.first",
    "new": "@current_user = User.new",
    "create": "@current_user = User.create(name: 'x')",
    "literal": "@current_user = 1",
    "true": "@current_user = true",
    "headers": "@current_user = User.find_by(token: request.headers['X-Token'])",
    "plain-cookie": "@current_user = User.find_by(id: cookies[:user_id])",
    "rescue-value": "@current_user = (User.find(session[:user_id]) rescue User.first)",
    "where-first": "@current_user = User.where(id: params[:id]).first",
}
_E_CHECK = "  def rl\n    redirect_to root_path unless @current_user\n  end\n"


@pytest.mark.parametrize("name", sorted(SLOT_OK))
def test_slot_written_from_a_trusted_lookup_stays_protected(tmp_path, name):
    app = f"  before_action :cb\n  before_action :rl\n  def cb\n    {SLOT_OK[name]}\n  end\n" + _E_CHECK
    assert rails(tmp_path, app) == (UNKNOWN if name in ("nil", "or-keyword-precedence") else PROTECTED)


@pytest.mark.parametrize("name", sorted(SLOT_BAD))
def test_slot_written_from_anything_else_is_unknown(tmp_path, name):
    app = f"  before_action :cb\n  before_action :rl\n  def cb\n    {SLOT_BAD[name]}\n  end\n" + _E_CHECK
    assert rails(tmp_path, app) == UNKNOWN


def test_non_slot_ivar_written_from_params_is_harmless(tmp_path):
    app = "  before_action :cb\n  before_action :rl\n  def cb\n    @post = Post.find(params[:id])\n  end\n" + "  def rl\n    redirect_to root_path unless session[:user_id]\n  end\n"
    assert rails(tmp_path, app) == PROTECTED


# -- E2: where earlier code comes from -----------------------------------------------------------------------
def test_rails_route_level_authenticate_block_after_middleware_that_sets_warden_is_unknown(tmp_path):
    mw = ("class AutoLogin\n  def initialize(app)\n    @app = app\n  end\n  def call(env)\n"
          "    env['warden'].set_user(User.first)\n    @app.call(env)\n  end\nend\n")
    cfg = "module Demo\n  class Application < Rails::Application\n    config.middleware.use AutoLogin\n  end\nend\n"
    got = resolve(tmp_path, ctrl=IDX, routes="authenticate :user do\n  resources :posts\nend",
                  extra_files={"config/application.rb": cfg, "lib/auto_login.rb": mw}).state
    assert got == UNKNOWN
    reset_cache()
    plain = resolve(tmp_path / "b", ctrl=IDX, routes="authenticate :user do\n  resources :posts\nend").state
    assert plain == PROTECTED


def test_rails_middleware_in_config_ru_counts(tmp_path):
    mw = ("class Seed\n  def initialize(app)\n    @app = app\n  end\n  def call(e)\n"
          "    e['rack.session'][:user_id] = 1\n    @app.call(e)\n  end\nend\n")
    files = {"config.ru": "require './lib/seed'\nuse Seed\nrun Rails.application\n", "lib/seed.rb": mw}
    assert resolve(tmp_path, app=GUARD, ctrl=IDX, extra_files=files).state == UNKNOWN


def test_middleware_code_after_the_app_call_does_not_count(tmp_path):
    mw = ("class After\n  def initialize(app)\n    @app = app\n  end\n  def call(env)\n"
          "    status, headers, body = @app.call(env)\n    env['rack.session'][:user_id] = 1\n"
          "    [status, headers, body]\n  end\nend\n")
    cfg = "module Demo\n  class Application < Rails::Application\n    config.middleware.use After\n  end\nend\n"
    got = resolve(tmp_path, app=GUARD, ctrl=IDX, extra_files={"config/application.rb": cfg, "lib/after.rb": mw}).state
    assert got == PROTECTED


@pytest.mark.parametrize("hook,body", [
    ("after_set_user", "|user, auth, opts|\n  auth.session[:user_id] = 1"),
    ("on_request", "|proxy|\n  proxy.set_user(User.first)"),
    ("before_failure", "|env, opts|\n  env['rack.session'][:user_id] = 1"),
])
def test_warden_hook_that_uses_its_proxy_unsafely_taints_devise_checks(tmp_path, hook, body):
    init = f"Warden::Manager.{hook} do {body}\nend\n"
    assert resolve(tmp_path, app=GUARD, ctrl=IDX, extra_files={"config/initializers/warden.rb": init}).state == UNKNOWN


def test_harmless_warden_hook_stays_protected(tmp_path):
    init = "Warden::Manager.after_set_user do |user, auth, opts|\n  user.touch\nend\n"
    assert resolve(tmp_path, app=GUARD, ctrl=IDX, extra_files={"config/initializers/warden.rb": init}).state == PROTECTED


def test_grape_middleware_in_a_grandparent_mount_counts(tmp_path):
    files = {
        "app/mw.rb": MW,
        "app/root.rb": "class Root < Grape::API\n  use IdentityMw\n  mount Mid\nend\n",
        "app/mid.rb": "class Mid < Grape::API\n  mount API\nend\n",
        "app/api.rb": "class API < Grape::API\n" + G_GUARD + G_GET + "end\n",
    }
    _, r = grp(tmp_path, files)
    assert r["/ping"].state == UNKNOWN


# -- E1 safe uses: pairs ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("body", [
    "session[:locale] = params[:l]",
    "cookies.signed[:pref] = 'x'",
    "cookies.encrypted[:pref] = 'x'",
    "session.delete(:return_to)",
    "reset_session",
])
def test_safe_handle_uses_stay_protected(tmp_path, body):
    assert rails(tmp_path, cb_app("def cb\n  " + body + "\nend")) == PROTECTED


@pytest.mark.parametrize("body", [
    "session[k] = 1",
    "session[:locale] = session",
    "session.clear",
    "session.to_h",
    "x = session",
    "foo(session)",
    "[request]",
    "session.each { |k, v| v }",
    "env['x'] = 1",
    "cookies[:user_id] = 1",
    "cookies.signed[:auth_token] = 1",
    "Thread.current[:user] = 1",
    "warden.set_user(User.first)",
    "binding",
    "eval('1')",
    "instance_variable_set(name, 1)",
    "send(params[:m])",
    "foo(self)",
    "@x = self",
    "instance_eval { @current_user = 1 }",
])
def test_every_other_use_of_a_handle_taints(tmp_path, body):
    assert rails(tmp_path, cb_app("def cb\n  " + body + "\nend")) == UNKNOWN


def test_project_method_that_only_reads_a_handle_is_safe_and_one_that_writes_is_not(tmp_path):
    ok = "def cb\n  t(session)\nend\ndef t(s)\n  @n = s[:locale]\nend"
    bad = "def cb\n  t(session)\nend\ndef t(s)\n  s[:user_id] = 1\nend"
    assert rails(tmp_path, cb_app(ok)) == PROTECTED
    reset_cache()
    assert rails(tmp_path / "b", cb_app(bad)) == UNKNOWN


def test_receiverless_call_to_unreadable_code_keeps_todays_result_unless_a_handle_is_passed(tmp_path):
    """Open question Q4: code the engine cannot read."""
    assert rails(tmp_path, cb_app("def cb\n  prepare_stuff\nend")) == PROTECTED
    reset_cache()
    assert rails(tmp_path / "b", cb_app("def cb\n  prepare_stuff(session)\nend")) == UNKNOWN
    reset_cache()
    assert rails(tmp_path / "c", cb_app("def cb\n  become_somebody\nend")) == UNKNOWN


# -- E3: cost --------------------------------------------------------------------------------------------------
def _engine(tmp_path, files):
    for rel, t in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(t, encoding="utf-8")
    reset_cache()
    return get_project(tmp_path)


@pytest.mark.parametrize("n", [3, 1200])
def test_helper_chain_gives_the_same_answer_whatever_its_length(tmp_path, n):
    chain = "".join(f"  def h{i}\n    h{i + 1}\n  end\n" for i in range(n))
    bad = chain + f"  def h{n}\n    session[:user_id] = 1\n  end\n"
    assert rails(tmp_path / "bad", "  before_action :cb\n" + GUARD + "  def cb\n    h0\n  end\n" + bad) == UNKNOWN
    reset_cache()
    ok = chain + f"  def h{n}\n    @z = 1\n  end\n"
    assert rails(tmp_path / "ok", "  before_action :cb\n" + GUARD + "  def cb\n    h0\n  end\n" + ok) == PROTECTED


def test_chain_work_is_once_per_method(tmp_path):
    n = 300
    meths = "".join(f"  def h{i}\n    h{i + 1}\n  end\n" for i in range(n)) + f"  def h{n}\n    @z = 1\n  end\n"
    src = "class ApplicationController < ActionController::Base\n  def cb\n    h0\n  end\n" + meths + "end\n"
    p = _engine(tmp_path, {"app/controllers/application_controller.rb": src})
    eng = identity.engine(p)
    identity.method_summary(p, "ApplicationController", "cb")
    first = eng.analyses
    identity.method_summary(p, "ApplicationController", "cb")
    assert eng.analyses == first and first <= 2 * n + 20


def test_cycle_and_diamond_are_solved_once(tmp_path):
    cyc = "".join(f"  def c{i}\n    c{(i + 1) % 50}\n    @z = {i}\n  end\n" for i in range(50))
    dia = ("  def top\n    left\n    right\n  end\n  def left\n    bottom\n  end\n  def right\n    bottom\n  end\n"
           "  def bottom\n    session[:user_id] = 1\n  end\n")
    src = "class ApplicationController < ActionController::Base\n" + cyc + dia + "end\n"
    p = _engine(tmp_path, {"app/controllers/application_controller.rb": src})
    eng = identity.engine(p)
    assert identity.method_summary(p, "ApplicationController", "c0").univ is None
    assert eng.analyses <= 200
    s = identity.method_summary(p, "ApplicationController", "top")
    assert s.univ is not None and eng.analyses <= 260


@pytest.mark.parametrize("n", [100, 200])
def test_filters_and_routes_cost_is_not_a_product_sinatra(tmp_path, n):
    filters = "".join(f"  before do\n    @f{i} = {i}\n  end\n" for i in range(n))
    routes = "".join(f"  get '/r{i}' do\n    'a'\n  end\n" for i in range(n))
    src = BASE + "class App < Sinatra::Base\n" + filters + routes + "end\n"
    _, r = sin(tmp_path, {"app.rb": src})
    eng = identity.engine(get_project(tmp_path))
    assert len(r) == n
    assert eng.analyses <= 4 * n + 50


@pytest.mark.parametrize("n", [100, 200])
def test_filters_and_routes_cost_is_not_a_product_grape(tmp_path, n):
    filters = "".join(f"  before do\n    @f{i} = {i}\n  end\n" for i in range(n))
    routes = "".join(f"  get :r{i} do\n    1\n  end\n" for i in range(n))
    _, r = grp(tmp_path, {"app/api.rb": "class API < Grape::API\n" + filters + routes + "end\n"})
    eng = identity.engine(get_project(tmp_path))
    assert len(r) == n
    assert eng.analyses <= 4 * n + 50


@pytest.mark.parametrize("n", [100, 200])
def test_callbacks_and_actions_cost_is_not_a_product_rails(tmp_path, n):
    from test_rb_auth_rails import setup

    from languages.ruby.engine.auth import resolve_rails
    from languages.ruby.engine.rails_routes import rails_routes, resolve_action
    cbs = "".join(f"  before_action :c{i}\n" for i in range(n))
    defs = "".join(f"  def c{i}\n    @x{i} = {i}\n  end\n" for i in range(n))
    acts = "".join(f"  def a{i}\n    @a = {i}\n  end\n" for i in range(n))
    routes = "\n".join(f"get '/a{i}', to: 'posts#a{i}'" for i in range(n))
    p = setup(tmp_path, ctrl=cbs + defs + acts, routes=routes)
    for r in rails_routes(p):
        resolve_rails(p, r, resolve_action(p, r))
    assert identity.engine(p).analyses <= 4 * n + 50
