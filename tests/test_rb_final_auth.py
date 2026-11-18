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
    assert sin_ru(tmp_path, f"use Rack::JWT::Auth, {opts}\n").state == PROTECTED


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
    assert sin_ru(tmp_path, f"use Rack::Auth::Basic, 'r' do |u, p|\n  {body}\nend\n").state == PROTECTED


@pytest.mark.parametrize("blk,state", [
    ("do |u, p|\n    true\n  end", UNKNOWN),
    ("do |u, p|\n    u.present?\n  end", UNKNOWN),
    ("", UNKNOWN),
    ("do |u, p|\n    u == 'a' && p == 'b'\n  end", PROTECTED),
])
def test_grape_http_basic_credential_blocks(tmp_path, blk, state):
    src = f"class API < Grape::API\n  http_basic {blk}\n  get :a do\n    1\n  end\nend\n"
    _, r = grp(tmp_path, {"app/api.rb": src})
    assert r["/a"].state == state


@pytest.mark.parametrize("blk,state", [
    ("{ |u, p| true }", UNKNOWN),
    ("{ |u, p| u.present? }", UNKNOWN),
    ("{ |u, p| u == 'a' }", PROTECTED),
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
    ("authenticate_or_request_with_http_token { |t, o| ActiveSupport::SecurityUtils.secure_compare(t, ENV['T']) }", PROTECTED),
    ("authenticate_or_request_with_http_token { |t, o| User.find_by(token: t) }", PROTECTED),
])
def test_rails_credential_blocks(tmp_path, call, state):
    app = f"  before_action :gate\n  def gate\n    {call}\n  end"
    assert resolve(tmp_path, app=app, ctrl=IDX).state == state
