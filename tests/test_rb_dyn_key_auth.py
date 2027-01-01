"""Code written inside a dynamic hash key never supports a check; code there that may set the user still counts."""
import pytest

from languages.ruby.engine import auth as auth_mod
from languages.ruby.engine import auth_rack
from languages.ruby.engine.auth import PROTECTED, UNKNOWN
from languages.ruby.engine.deny import credential_block_checks
from languages.ruby.engine.frontend import parse_source
from languages.ruby.engine.project import reset_cache
from languages.ruby.engine.proven import Forms
from languages.ruby.engine.rules_auth import _expr_words
from languages.ruby.engine.session_user import guarded_lookups

from test_rb_auth_rails import IDX, resolve, setup
from test_rb_auth_sinatra_grape import BASE, grp, sin


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


CMP = "u == ENV['U'] && p == ENV['P']"
KEYED = "{ (%s) => 1 }" % CMP


def _block(body):
    return parse_source("x do |u, p|\n  %s\nend\n" % body).top[0].expr.block


@pytest.mark.parametrize("body", [KEYED, "f({ (u == ENV['U']) => 1 })", "{ [1].each { u == ENV['U'] } => 1 }",
                                  "ok = { (u == ENV['U']) => 1 }\n  ok"])
def test_comparison_in_a_key_is_no_credential_check(body):
    assert credential_block_checks(_block(body)) is False


def test_the_same_comparison_outside_a_key_counts():
    assert credential_block_checks(_block(CMP)) is True
    assert credential_block_checks(_block("{ 1 => (%s) }" % CMP)) is True


def test_or_true_in_a_key_still_refuses():
    assert credential_block_checks(_block("{ (x || true) => 1 }\n  " + CMP)) is False


# -- Rails / Sinatra / Grape, both directions ----------------------------------
def _rails_basic(body):
    return ("  before_action :auth\n  def auth\n    authenticate_or_request_with_http_basic do |u, p|\n      "
            + body + "\n    end\n  end")


def test_rails_keyed_comparison_is_reported_as_no_check(tmp_path):
    a = resolve(tmp_path, app=_rails_basic(KEYED), ctrl=IDX)
    assert a.state == UNKNOWN and any("without a credential check" in r for r in a.reasons), a.reasons


def test_rails_plain_comparison_still_protects(tmp_path):
    assert resolve(tmp_path, app=_rails_basic(CMP), ctrl=IDX).state == PROTECTED


@pytest.mark.parametrize("setter", ["{ (session[:user_id] = params[:id]) => 1 }",
                                    "log({ (session[:user_id] = params[:id]) => 1 })"])
def test_rails_setter_in_a_key_is_still_seen(tmp_path, setter):
    app = ("  before_action :early\n  before_action :auth\n  def early\n    %s\n  end\n"
           "  def auth\n    head 401 unless session[:user_id]\n  end")
    assert resolve(tmp_path / "plain", app=app % "@x = 1", ctrl=IDX).state == PROTECTED
    reset_cache()
    assert resolve(tmp_path / "keyed", app=app % setter, ctrl=IDX).state == UNKNOWN


def _sin_use(body):
    return {"app.rb": BASE + "class App < Sinatra::Base\n  use Rack::Auth::Basic do |u, p|\n    " + body
            + "\n  end\n  get '/a' do\n    'a'\n  end\nend\n"}


def test_sinatra_keyed_comparison_is_reported_as_no_check(tmp_path):
    _, r = sin(tmp_path, _sin_use(KEYED))
    assert r["/a"].state == UNKNOWN and any("no credential check" in x for x in r["/a"].reasons), r["/a"].reasons


def test_sinatra_plain_comparison_still_protects(tmp_path):
    _, r = sin(tmp_path, _sin_use(CMP))
    assert r["/a"].state == PROTECTED


def test_sinatra_setter_in_a_key_is_still_seen(tmp_path):
    src = ("require 'sinatra'\nbefore do\n  %s\nend\nbefore do\n  halt 401 unless session[:uid]\nend\n"
           "get '/a' do\n  'a'\nend\n")
    _, r = sin(tmp_path / "plain", {"app.rb": src % "@x = 1"})
    assert r["/a"].state == PROTECTED
    _, r = sin(tmp_path / "keyed", {"app.rb": src % "{ (session[:uid] = params[:id]) => 1 }"})
    assert r["/a"].state == UNKNOWN


def _api(dsl):
    return {"app/api.rb": "class API < Grape::API\n" + dsl + "  get '/a' do\n  end\nend\n"}


def test_grape_keyed_comparison_is_reported_as_no_check(tmp_path):
    _, r = grp(tmp_path, _api("  http_basic do |u, p|\n    %s\n  end\n" % KEYED))
    assert r["/a"].state == UNKNOWN and any("without a credential check" in x for x in r["/a"].reasons)


def test_grape_setter_in_a_key_is_still_seen(tmp_path):
    dsl = ("  before do\n    %s\n  end\n  before do\n    error!('no', 401) unless session[:uid]\n  end\n")
    _, r = grp(tmp_path / "plain", _api(dsl % "@x = 1"))
    assert r["/a"].state == PROTECTED
    _, r = grp(tmp_path / "keyed", _api(dsl % "{ (session[:uid] = params[:id]) => 1 }"))
    assert r["/a"].state == UNKNOWN


# -- other places that can support a verdict -----------------------------------
def test_oauth2_and_wine_bouncer_written_in_a_key_do_not_count(tmp_path):
    blk = parse_source("x do\n  { oauth2('a') => 1 }\nend\n").top[0].expr.block
    assert auth_rack._in_block(blk.body, ("oauth2",)) == []
    p, _ = grp(tmp_path, {"Gemfile": "gem 'wine_bouncer'\n", "app/api.rb":
                          "class API < Grape::API\n  { use(::WineBouncer::OAuth2) => 1 }\nend\n"})
    assert auth_rack._wine_bouncer_active(p) is False


def test_delegate_written_in_a_key_does_not_name_a_method(tmp_path):
    p = setup(tmp_path, ctrl="  { delegate(:mystery, to: :x) => 1 }\n" + IDX)
    assert "mystery" not in Forms(p, "PostsController", "rails")._own_declared()


def test_authorizer_in_a_key_is_no_authorization_note(tmp_path):
    stmts = parse_source("if { current_user.admin? => 1 }\n  go\nelse\n  head 403\nend\n").top
    assert auth_mod._body_authz(None, None, stmts, "f.rb") == []


def test_words_in_a_key_switch_nothing_on():
    e = parse_source("{ pick(:authenticity_token) => 1 }\n").top[0].expr
    assert "authenticity_token" not in _expr_words(e)


def test_session_lookup_in_a_key_is_not_recorded_as_guarded():
    stmts = parse_source("{ (@current_user ||= User.find_by(id: session[:uid])) => 1 }\n").top
    assert guarded_lookups(stmts) == {}
