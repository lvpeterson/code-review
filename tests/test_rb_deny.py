import re

import pytest

from languages.ruby.engine.deny import DENIES, NEVER, UNKNOWN, classify_block, classify_method
from languages.ruby.engine.project import get_project, reset_cache
from languages.ruby.engine.tables import (
    AUTHENTICATE_SCOPE_RE,
    DENY_STATUSES,
    KNOWN_AUTH_MIDDLEWARE,
    KNOWN_AUTHENTICATORS,
    KNOWN_AUTHORIZERS,
    KNOWN_NON_DENYING,
)


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


HELPERS = """
  def helper_that_denies
    redirect_to login_path unless current_user
  end

  def helper_harmless
    @x = 1
  end

  def helper_unknown
    gem_thing
  end

  def a_calls_b
    b_calls_a
  end

  def b_calls_a
    a_calls_b
  end
"""


def build(tmp_path, body, extra=HELPERS, header="class C < ApplicationController", name="m"):
    ind = "\n".join("    " + ln for ln in body.split("\n"))
    src = f"{header}\n  def {name}\n{ind}\n  end\n{extra}\nend\n"
    (tmp_path / "c.rb").write_text(src, encoding="utf-8")
    p = get_project(tmp_path)
    return p, p.find_method("C", name)


def classify(tmp_path, body, **kw):
    p, m = build(tmp_path, body, **kw)
    return classify_method(p, "C", m)


@pytest.mark.parametrize("body,verdict", [
    ("redirect_to login_path unless current_user", "denies"),
    ("head :unauthorized unless user_signed_in?", "denies"),
    # decision (supersedes the brief): an early return guarded by the
    # user-PRESENT check leaves only absent paths, which all deny.
    ("return if current_user\nrender json: {}, status: 401", "denies"),
    ("@x = 1", "never"),
    ("raise NotAuthorized unless current_user.admin?", "unknown"),
    ("authenticate_user!", "denies"),
    ("helper_that_denies", "denies"),
    ("gem_helper_not_in_repo", "unknown"),
    ("send(params[:m])", "unknown"),
])
def test_classify(tmp_path, body, verdict):
    v, reasons = classify(tmp_path, body)
    assert v == verdict, reasons
    if v != NEVER:
        assert reasons and all(re.match(r"^[^:]+:\d+ \S", r) for r in reasons)


@pytest.mark.parametrize("body,verdict", [
    # absence tests
    ("head :forbidden if current_user.nil?", "denies"),
    ("head 403 if !current_user", "denies"),
    ("head 401 if current_user.blank?", "denies"),
    ("head 401 if !user_signed_in?", "denies"),
    ("head 401 if session[:user_id].nil?", "denies"),
    ("head 401 unless session[:user_id]", "denies"),
    ("head 401 if current_admin.nil?", "denies"),
    ("head 401 unless authenticated?", "denies"),
    ("head 401 unless warden.authenticated?", "denies"),
    ("head 401 unless logged_in?", "denies"),
    ("head 401 if current_user.nil? || session[:user_id].nil?", "denies"),
    ("head 401 if !current_user.nil?", "unknown"),            # present test: deny when signed in
    ("head 401 if current_user", "unknown"),
    ("head 401 unless current_user && current_user.active?", "unknown"),
    ("head 401 unless current_user && user_signed_in?", "unknown"),
    ("head 401 if current_user.nil? && foo", "unknown"),
    ("head 401 if current_user.nil? || foo", "unknown"),
    ("head 401 unless current_tenant", "unknown"),            # not an identity
    ("head 401 unless current_page?(root_path)", "unknown"),
    ("head 401 unless session[:locale]", "unknown"),
    ("head 401 unless @user", "unknown"),
    # unconditional / branch shapes
    ("head :unauthorized", "denies"),
    ("if foo\n  head 401\nelse\n  redirect_to root_path\nend", "denies"),
    ("if foo\n  head 401\nend", "unknown"),
    ("if foo\n  head 401\nelsif bar\n  head 403\nend", "unknown"),
    ("case foo\nwhen 1 then head 401\nelse head 403\nend", "denies"),
    ("case foo\nwhen 1 then head 401\nwhen 2 then head 403\nend", "unknown"),
    ("case foo\nwhen 1 then head 401\nelse @x = 1\nend", "unknown"),
    ("begin\n  raise Foo\nrescue => e\n  head 401\nend", "unknown"),
    ("begin\n  foo\nrescue => e\n  head 401\nend", "unknown"),
    ("begin\n  head 401\nend", "denies"),
    ("head 401 rescue nil", "unknown"),
    ("raise Foo", "denies"),
    ("throw :warden", "denies"),
    ("throw :halt", "denies"),
    ("throw :other", "unknown"),
    ("redirect_to login_path", "denies"),
    ("return head(:unauthorized)", "denies"),
    ("redirect_to login_path and return", "denies"),
    ("current_user or redirect_to login_path", "denies"),
    ("current_user or head(:unauthorized)", "denies"),
    ("foo or head(:unauthorized)", "unknown"),
    ("current_user.nil? and head(:unauthorized)", "denies"),
    ("warden.authenticate!", "denies"),
    ("warden.authenticate!(scope: :user)", "denies"),
    # early exits before the deny
    ("return if foo\nhead 401", "unknown"),
    ("return\nhead 401", "unknown"),
    ("return unless foo\nhead 401", "unknown"),
    ("next if foo\nhead 401", "unknown"),
    ("foo.each { |x| return if x }\nhead 401", "unknown"),
    ("return if current_user\nreturn if foo\nhead 401", "unknown"),
    ("return unless current_user.nil?\nhead 401", "denies"),
    ("redirect_to login_path unless current_user\nreturn", "denies"),
    ("head 401 unless current_user\nreturn if foo\nhead 200", "denies"),
    # deny statuses
    ("render json: {}, status: :ok", "never"),
    ("render json: {}, status: 200", "never"),
    ("render json: {}", "never"),
    ("render json: {}, status: :forbidden", "denies"),
    ("render json: {}, status: :unauthorized", "denies"),
    ("render json: {}, status: code", "unknown"),
    ("head :ok", "never"),
    ("head :not_found", "never"),
    ("head code", "unknown"),
    ("render json: {}, status: 403 unless current_user", "denies"),
    ("render json: {}, status: :ok unless current_user", "never"),
    # frameworks
    ("halt 401", "denies"),
    ("halt 403, 'no'", "denies"),
    ("halt 200", "unknown"),
    ("halt", "unknown"),
    ("halt 401 unless logged_in?", "denies"),
    ("error 401", "denies"),
    ("error 403, 'x'", "denies"),
    ("error 500", "unknown"),
    ("redirect '/login' unless logged_in?", "denies"),
    ("error!('nope', 401)", "denies"),
    ("error!({ error: 'x' }, 403)", "denies"),
    ("error!('x')", "unknown"),
    ("error!('x', 500)", "unknown"),
    # authenticators and authorizers
    ("authenticate_admin!", "denies"),
    ("authenticate_api_user!", "denies"),
    ("authenticate!", "denies"),
    ("doorkeeper_authorize!", "denies"),
    ("authenticate_or_request_with_http_basic { |u, p| u == 'a' }", "denies"),
    ("authorize @post", "unknown"),
    ("authorize! :read, @post", "unknown"),
    ("load_and_authorize_resource", "unknown"),
    ("@post.authorize!(x)", "unknown"),
    ("authenticate_user! if foo", "unknown"),
    # call handling
    ("helper_harmless", "never"),
    ("helper_unknown", "unknown"),
    ("helper_that_denies if foo", "unknown"),
    ("helper_that_denies\nhead 200", "denies"),
    ("Rails.logger.info('x')\n@x.save", "never"),
    ("puts 'x'\nlogger.info 'y'\nparams[:a]\nsession[:b] = 1\nflash[:c] = 'd'", "never"),
    ("@x = t('a.b')\nI18n.t('c')", "never"),
    ("x = foo_path(1)\n@y = current_user", "never"),
    ("self.helper_that_denies", "denies"),
    ("send(:helper_that_denies)", "denies"),
    ("send(:helper_unknown)", "unknown"),
    ("public_send(name)", "unknown"),
    ("foo.send(params[:m])", "unknown"),
    ("@foo.send(:bar)", "never"),
    ("instance_eval(params[:x])", "unknown"),
    ("super", "unknown"),
    ("super()", "unknown"),
    ("foo.each { |x| redirect_to x }", "unknown"),
    ("redirect_to login_path if params[:x]", "unknown"),
    ("x = params[:id] ? 1 : redirect_to(root_path)", "unknown"),
    ("if redirect_to(root_path)\n  1\nend", "unknown"),
    ("while foo\n  head 401\nend", "unknown"),
    ("yield", "never"),
])
def test_classify_matrix(tmp_path, body, verdict):
    v, reasons = classify(tmp_path, body)
    assert v == verdict, (body, reasons)


def test_project_override_of_known_authenticator_is_classified(tmp_path):
    # a no-op project definition must not be trusted as an authenticator
    p, m = build(tmp_path, "authenticate_user!", extra="  def authenticate_user!\n    nil\n  end\n")
    assert classify_method(p, "C", m)[0] == NEVER


def test_project_override_that_denies(tmp_path):
    reset_cache()
    p, m = build(tmp_path, "authenticate_user!",
                 extra="  def authenticate_user!\n    redirect_to root_path unless current_user\n  end\n")
    assert classify_method(p, "C", m)[0] == DENIES


def test_project_override_calling_super_is_unknown(tmp_path):
    p, m = build(tmp_path, "authenticate_user!",
                 extra="  def authenticate_user!\n    super\n  end\n")
    assert classify_method(p, "C", m)[0] == UNKNOWN


def test_require_login_known_unless_project_defines_it(tmp_path):
    p, m = build(tmp_path, "require_login", extra="")
    assert classify_method(p, "C", m)[0] == DENIES
    reset_cache()
    p, m = build(tmp_path, "require_login", extra="  def require_login\n    @a = 1\n  end\n")
    assert classify_method(p, "C", m)[0] == NEVER


def test_partial_method_is_unknown(tmp_path):
    src = "class C < ApplicationController\n  def m\n    head 401 unless current_user\n  end\n  def broken(\n    foo bar baz\n"
    (tmp_path / "c.rb").write_text(src, encoding="utf-8")
    p = get_project(tmp_path)
    ms = [m for m in p.classes["C"].methods.values() if m.partial]
    assert ms
    v, reasons = classify_method(p, "C", ms[0])
    assert v == UNKNOWN and re.match(r"^[^:]+:\d+ ", reasons[0])
    # the sound method in a partial class is unknown as well: another method
    # (an override) may be missing from the class
    v2, r2 = classify_method(p, "C", p.find_method("C", "m"))
    assert v2 == UNKNOWN and "partial" in r2[0]


def test_dynamic_class_is_unknown(tmp_path):
    p, m = build(tmp_path, "head 401 unless current_user",
                 extra="  def method_missing(n, *a)\n    super\n  end\n")
    v, reasons = classify_method(p, "C", m)
    assert v == UNKNOWN and "dynamic" in reasons[0]
    reset_cache()
    p, m = build(tmp_path, "head 401 unless current_user",
                 extra="  define_method(:x) { 1 }\n  def y\n    define_method(:z) { 2 }\n  end\n")
    assert classify_method(p, "C", m)[0] == UNKNOWN


def test_recursion_cap_is_unknown(tmp_path):
    p, m = build(tmp_path, "a_calls_b")
    v, reasons = classify_method(p, "C", m)
    assert v == UNKNOWN
    assert any("recursion cap" in r for r in reasons)


def test_deep_chain_within_cap_denies_and_beyond_is_unknown(tmp_path):
    chain = "".join(f"  def c{i}\n    c{i + 1}\n  end\n" for i in range(0, 6))
    chain += "  def c6\n    redirect_to root_path unless current_user\n  end\n"
    p, m = build(tmp_path, "c0", extra=chain)
    # c0 -> c1 ... -> c6 is 7 levels deep from m: beyond the cap
    assert classify_method(p, "C", m)[0] == UNKNOWN
    reset_cache()
    chain = "  def c0\n    c1\n  end\n  def c1\n    c2\n  end\n  def c2\n    redirect_to root_path unless current_user\n  end\n"
    p, m = build(tmp_path, "c0", extra=chain)
    assert classify_method(p, "C", m)[0] == DENIES


def test_sinatra_halt_401_denies(tmp_path):
    p, m = build(tmp_path, "halt 401, 'no' unless logged_in?", header="class App < Sinatra::Base")
    # build() looks the method up on "C"; use the right class for this case
    p = get_project(tmp_path)
    m = p.find_method("App", "m")
    assert classify_method(p, "App", m)[0] == DENIES


def test_grape_error_bang_403_denies(tmp_path):
    p, m = build(tmp_path, "error!('Forbidden', 403) unless current_user", header="class Api < Grape::API")
    p = get_project(tmp_path)
    m = p.find_method("Api", "m")
    assert classify_method(p, "Api", m)[0] == DENIES


def test_classify_block_list_and_block(tmp_path):
    p, m = build(tmp_path, "@x = 1")
    v, _ = classify_block(p, "C", [], depth=0)
    assert v == NEVER
    v, reasons = classify_block(p, "C", p.find_method("C", "helper_that_denies").body, file="c.rb")
    assert v == DENIES and reasons[0].startswith("c.rb:")
    v, reasons = classify_block(p, None, p.find_method("C", "helper_unknown").body, file="c.rb")
    assert v == UNKNOWN


def test_classify_block_accepts_ir_block(tmp_path):
    from languages.ruby.engine.ir import Block
    p, m = build(tmp_path, "@x = 1")
    body = p.find_method("C", "helper_that_denies").body
    assert classify_block(p, "C", Block([], body, 1, 3))[0] == DENIES


def test_cls_none_cannot_resolve_project_methods(tmp_path):
    p, m = build(tmp_path, "helper_that_denies")
    assert classify_method(p, None, m)[0] == UNKNOWN
    reset_cache()
    p, m = build(tmp_path, "redirect_to root_path unless current_user")
    assert classify_method(p, None, m)[0] == DENIES


def test_depth_beyond_cap_is_unknown(tmp_path):
    p, m = build(tmp_path, "head 401")
    assert classify_method(p, "C", m, depth=5)[0] == UNKNOWN
    assert classify_method(p, "C", m, depth=4)[0] == DENIES


def test_tables():
    assert "authenticate_user!" in KNOWN_AUTHENTICATORS
    assert AUTHENTICATE_SCOPE_RE.match("authenticate_admin!")
    assert not AUTHENTICATE_SCOPE_RE.match("authenticate_user")
    assert {"authorize", "policy_scope", "load_and_authorize_resource"} <= KNOWN_AUTHORIZERS
    assert "OmniAuth::Builder" not in KNOWN_AUTH_MIDDLEWARE
    assert {"Rack::Auth::Basic", "Warden::Manager"} <= KNOWN_AUTH_MIDDLEWARE
    assert DENY_STATUSES == {401, 403, "unauthorized", "forbidden"}
    assert {"puts", "logger", "params", "session"} <= KNOWN_NON_DENYING
