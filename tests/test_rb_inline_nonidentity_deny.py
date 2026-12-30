"""A redirect / raise that does not depend on who the caller is must never make a route protected."""
import pytest

from languages.ruby.engine.auth import PROTECTED, UNKNOWN
from tests.test_rb_auth_rails import resolve
from tests.test_rb_auth_sinatra_grape import grp, sin


def _state(tmp_path, ctrl, **kw):
    return resolve(tmp_path, action="index", ctrl=ctrl, **kw).state


@pytest.mark.parametrize("body", [
    "redirect_to root_path",
    "raise ActiveRecord::RecordNotFound",
    "if params[:a]\n      redirect_to root_path\n    else\n      redirect_to posts_path\n    end",
    "if current_user.blank?\n      redirect_to root_path\n    else\n      redirect_to posts_path\n    end",
    "if params[:a]\n      redirect_to root_path\n    else\n      redirect_to login_path unless current_user\n    end",
    "finish_up",
])
def test_rails_inline_nonidentity_deny_not_protected(tmp_path, body):
    ctrl = f"  def index\n    {body}\n  end\n  def finish_up\n    redirect_to root_path\n  end\n"
    assert _state(tmp_path, ctrl) != PROTECTED


def test_rails_inline_identity_redirect_still_protected(tmp_path):
    ctrl = "  def index\n    redirect_to login_path unless current_user\n    @x = 1\n  end\n"
    assert _state(tmp_path, ctrl) == UNKNOWN
    ctrl = "  def index\n    if current_user\n      @x = 1\n    else\n      redirect_to login_path\n    end\n  end\n"
    assert _state(tmp_path, ctrl) == UNKNOWN


def test_rails_project_authenticator_with_identity_test_still_protected(tmp_path):
    ctrl = "  def index\n    require_it\n    @x = 1\n  end\n  def require_it\n    redirect_to login_path unless current_user\n  end\n"
    assert _state(tmp_path, ctrl) == UNKNOWN


def test_rails_callback_unconditional_redirect_not_protected(tmp_path):
    app = "  before_action :go_away\n  def go_away\n    redirect_to root_path\n  end"
    ctrl = "  def index\n    @x = 1\n  end\n"
    assert resolve(tmp_path, app=app, ctrl=ctrl).state != PROTECTED


def test_sinatra_inline_unconditional_redirect_not_protected(tmp_path):
    src = "require 'sinatra'\nget '/a' do\n  redirect '/b'\nend\nget '/c' do\n  raise 'x'\nend\n"
    _, r = sin(tmp_path, {"app.rb": src})
    assert r["/a"].state != PROTECTED and r["/c"].state != PROTECTED


def test_sinatra_before_unconditional_redirect_not_protected(tmp_path):
    src = "require 'sinatra'\nbefore do\n  redirect '/x'\nend\nget '/a' do\n  'a'\nend\n"
    _, r = sin(tmp_path, {"app.rb": src})
    assert r["/a"].state != PROTECTED


def test_grape_inline_raise_not_protected(tmp_path):
    src = ("class Api < Grape::API\n  get :a do\n    raise 'nope'\n  end\n"
           "  get :b do\n    error!('x', 401)\n  end\nend\n")
    _, r = grp(tmp_path, {"api.rb": src})
    states = {p: a.state for p, a in r.items()}
    assert states["/a"] != PROTECTED
    assert states["/b"] == UNKNOWN


def test_grape_after_validation_filter_runs_before_endpoint(tmp_path):
    # after_validation runs before the endpoint body, so an authenticator there protects the route
    src = ("class Api < Grape::API\n  after_validation do\n    error!('x', 401) unless session[:uid]\n  end\n"
           "  get :a do\n    'a'\n  end\nend\n")
    _, r = grp(tmp_path, {"api.rb": src, "Gemfile": "gem 'devise'"+chr(10)})
    assert r["/a"].state == PROTECTED
    src = ("class Api < Grape::API\n  after_validation do\n    @x = 1\n  end\n"
           "  get :a do\n    'a'\n  end\nend\n")
    _, r = grp(tmp_path / "b", {"api.rb": src})
    assert r["/a"].state != PROTECTED


GRAPE_AUTH = ("class Api < Grape::API\n  helpers do\n    def authenticate\n      {call}\n    end\n  end\n"
              "  after_validation do\n    authenticate\n  end\n  get :a do\n    'a'\n  end\nend\n")


def test_warden_authenticate_with_computed_scope_not_protected(tmp_path):
    # the scope's strategy list is not visible: it may end in an always-succeeding anonymous fallback
    src = GRAPE_AUTH.format(call="warden.authenticate! scope: scope_name")
    _, r = grp(tmp_path, {"api.rb": src})
    assert r["/a"].state != PROTECTED


STRATEGY_CLASS = ("class DefaultUser < Warden::Strategies::Base\n  def valid?\n    true\n  end\n"
                  "  def authenticate!\n    success!(User.new)\n  end\nend\n")


@pytest.mark.parametrize("name,extra", [
    ("class", {"lib/s.rb": STRATEGY_CLASS}),
    ("add_const", {"config/w.rb": "Warden::Strategies.add(:default_user) { def valid?; true; end }\n"}),
    ("add_receiver", {"config/w.rb": "config.warden do |manager|\n  manager.strategies.add(:x) { }\nend\n"}),
    ("add_ivar", {"config/w.rb": "@strategies.add(:x) { }\n"}),
    ("add_lvar_from_config", {"config/w.rb": "s = config.warden.strategies\ns.add(:x) { }\n"}),
    ("add_in_warden_block", {"config/w.rb": "config.warden do |m|\n  m.add :x\nend\n"}),
    ("add_in_manager_block", {"config/m.rb": "use Warden::Manager do |m|\n  m.add :x\nend\n"}),
    ("default_strategies", {"config/w.rb": "config.warden do |manager|\n  manager.default_strategies :x, scope: :api\nend\n"}),
])
@pytest.mark.parametrize("call", ["warden.authenticate!(scope: :api)", "warden.authenticate!"])
def test_warden_authenticate_with_custom_strategy_not_protected(tmp_path, name, extra, call):
    src = GRAPE_AUTH.format(call=call)
    _, r = grp(tmp_path, {"api.rb": src, "Gemfile": "gem 'devise'\n", **extra})
    assert r["/a"].state != PROTECTED


def test_warden_authenticate_without_devise_not_protected(tmp_path):
    _, r = grp(tmp_path, {"api.rb": GRAPE_AUTH.format(call="warden.authenticate!(scope: :api)")})
    assert r["/a"].state != PROTECTED


def test_warden_authenticate_literal_scope_still_protected(tmp_path):
    src = GRAPE_AUTH.format(call="warden.authenticate!(scope: :api)")
    _, r = grp(tmp_path, {"api.rb": src, "Gemfile": "gem 'devise'\n"})
    assert r["/a"].state == PROTECTED
