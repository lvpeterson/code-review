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


_DEFAULT_GEMFILE = "gem 'devise'\n"  # a bare `current_user` is Devise's helper (fix round 4, D3)


def build(tmp_path, body, extra=HELPERS, header="class C < ApplicationController", name="m",
          gemfile=_DEFAULT_GEMFILE):
    has_gemfile = (tmp_path / "Gemfile").exists() or (tmp_path / "Gemfile.lock").exists()
    if gemfile is None:
        for n in ("Gemfile", "Gemfile.lock"):
            (tmp_path / n).unlink(missing_ok=True)
    elif not has_gemfile:
        (tmp_path / "Gemfile").write_text(gemfile, encoding="utf-8")
    ind = "\n".join("    " + ln for ln in body.split("\n"))
    src = f"{header}\n  def {name}\n{ind}\n  end\n{extra}\nend\n"
    (tmp_path / "c.rb").write_text(src, encoding="utf-8")
    p = get_project(tmp_path)
    return p, p.find_method("C", name)


def classify(tmp_path, body, cls="C", **kw):
    p, m = build(tmp_path, body, **kw)
    return classify_method(p, cls, m)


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


def test_cls_none_classifies_every_project_definition(tmp_path):
    p, m = build(tmp_path, "helper_that_denies")
    assert classify_method(p, None, m)[0] == DENIES
    reset_cache()
    p, m = build(tmp_path, "helper_harmless")
    assert classify_method(p, None, m)[0] == NEVER
    reset_cache()
    p, m = build(tmp_path, "helper_that_denies", extra=HELPERS + "  def helper_that_denies\n    @a = 1\n  end\n")
    assert classify_method(p, None, m)[0] == UNKNOWN  # two definitions disagree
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
    assert {"Rack::Auth::Basic", "Rack::Auth::Digest::MD5", "Rack::JWT::Auth"} <= KNOWN_AUTH_MIDDLEWARE
    assert "Warden::Manager" not in KNOWN_AUTH_MIDDLEWARE
    assert DENY_STATUSES == {401, 403, "unauthorized", "forbidden"}
    assert {"puts", "logger", "params", "session"} <= KNOWN_NON_DENYING


# -- fix round 1: false-DENIES regressions (review findings C1-C4, I5-I7) ------
def not_denies(tmp_path, body, **kw):
    v, reasons = classify(tmp_path, body, **kw)
    assert v != DENIES, (body, reasons)
    return v, reasons


@pytest.mark.parametrize("key", [":user_locale", ":author", ":flash_login_msg", ":uid_x", "'auth_token'",
                                 ":username", ":user_pref"])
def test_c1_session_key_not_identity(tmp_path, key):
    not_denies(tmp_path, f"head 401 unless session[{key}]")


@pytest.mark.parametrize("key", [":user_id", "'user_id'", ":uid", ":userid", ":current_user_id", ":account_id",
                                 ":member_id", ":admin_id", ":user", "'warden.user.user.key'"])
def test_c1_session_identity_keys_still_deny(tmp_path, key):
    assert classify(tmp_path, f"head 401 unless session[{key}]")[0] == DENIES


@pytest.mark.parametrize("body", [
    "@current_user = User.guest\nhead 401 unless @current_user",
    "@current_user ||= User.guest\nhead 401 unless @current_user",
    "@current_user = params[:u]\nhead 401 unless @current_user",
    "session[:user_id] = params[:u]\nhead 401 unless session[:user_id]",
    "session[:user_id] ||= 1\nhead 401 unless session[:user_id]",
    "session[k] = 1\nhead 401 unless session[:user_id]",
    "login_as_guest\nhead 401 unless current_user",
    "sign_in(User.first)\nhead 401 unless user_signed_in?",
    "warden.set_user(User.first)\nhead 401 unless current_user",
    "self.current_user = User.first\nhead 401 unless current_user",
    "helper_sets_identity\nhead 401 unless current_user",
    "helper_calls_deeper\nhead 401 unless current_user",
    "if foo\n  @current_user = User.guest\nend\nhead 401 unless current_user",
])
def test_c2_identity_changed_before_guard(tmp_path, body):
    extra = HELPERS + (
        "  def helper_sets_identity\n    @current_user = User.guest\n  end\n"
        "  def helper_calls_deeper\n    helper_sets_identity\n  end\n")
    not_denies(tmp_path, body, extra=extra)


@pytest.mark.parametrize("body", [
    "yield\nhead 401 unless current_user",
    "x = yield\nhead 401 unless current_user",
    "block.call\nhead 401 unless current_user",
    "blk.call(1)\nhead 401 unless current_user",
    "instance_exec(&blk)\nhead 401 unless current_user",
    "yield if foo\nhead 401 unless current_user",
    "super\nhead 401 unless current_user",
])
def test_c3_i5_runs_action_or_unknown_before_guard(tmp_path, body):
    not_denies(tmp_path, body)


def test_unconditional_deny_after_unknown_code_still_denies(tmp_path):
    assert classify(tmp_path, "super\nhead 401")[0] == DENIES
    assert classify(tmp_path, "login_as_guest\nraise Foo")[0] == DENIES


def test_clean_prefix_keeps_guard_denying(tmp_path):
    assert classify(tmp_path, "a = 1\nputs 'x'\nhead 401 unless current_user")[0] == DENIES


@pytest.mark.parametrize("extra", [
    "  alias authenticate_user! noop\n  def noop\n  end\n",
    "  alias_method :authenticate_user!, :noop\n  def noop\n  end\n",
    "  define_method(:authenticate_user!) { }\n",
    "  define_method(name) { }\n",
    "  def noop\n  end\n  alias authenticate_user! noop\n",
])
def test_c4_authenticator_redefined(tmp_path, extra):
    not_denies(tmp_path, "authenticate_user!", extra=extra)


def test_c4_class_eval_override_in_other_file(tmp_path):
    (tmp_path / "patch.rb").write_text("C.class_eval do\n  def authenticate_user!\n  end\nend\n", encoding="utf-8")
    not_denies(tmp_path, "authenticate_user!", extra="")


def test_c4_alias_of_project_helper(tmp_path):
    not_denies(tmp_path, "helper_that_denies", extra=HELPERS + "  alias helper_that_denies helper_harmless\n")


def test_c4_cls_none_noop_project_authenticator(tmp_path):
    p, m = build(tmp_path, "authenticate_user!", extra="  def authenticate_user!\n    nil\n  end\n")
    assert classify_method(p, None, m)[0] != DENIES
    reset_cache()
    p, m = build(tmp_path, "authenticate_user!",
                 extra="  def authenticate_user!\n    redirect_to root_path unless current_user\n  end\n")
    assert classify_method(p, None, m)[0] == DENIES


def test_c4_authenticator_defined_in_unrelated_class_is_unknown(tmp_path):
    (tmp_path / "other.rb").write_text("class Other\n  def authenticate_user!\n    1\n  end\nend\n", encoding="utf-8")
    assert classify(tmp_path, "authenticate_user!")[0] == UNKNOWN


@pytest.mark.parametrize("ident", [
    "def current_user\n    @u ||= Guest.new\n  end",
    "def current_user\n    @u = User.find_by(id: session[:user_id]) || Guest.new\n  end",
    "def current_user\n    return Guest.new if foo\n    User.find(session[:user_id])\n  end",
    "def current_user\n    if foo\n      User.find(session[:user_id])\n    else\n      ANON\n    end\n  end",
    "def current_user\n    'anon'\n  end",
    "def current_user\n    u = User.find_by(id: session[:user_id])\n    u ||= Guest.new\n    u\n  end",
])
def test_i6_identity_method_with_default(tmp_path, ident):
    v, reasons = not_denies(tmp_path, "head 401 unless current_user", extra=HELPERS + "  " + ident + "\n")
    assert any("non-nil default" in r for r in reasons)


def test_i6_lookup_identity_method_keeps_verdict(tmp_path):
    ident = "  def current_user\n    @current_user ||= User.find_by(id: session[:user_id])\n  end\n"
    assert classify(tmp_path, "head 401 unless current_user", extra=HELPERS + ident)[0] == DENIES
    reset_cache()
    (tmp_path / "Gemfile").write_text("gem 'devise'\n", encoding="utf-8")  # current_user is Devise's helper
    ident = "  def logged_in?\n    !!current_user\n  end\n"
    assert classify(tmp_path, "head 401 unless logged_in?", extra=HELPERS + ident)[0] == DENIES
    reset_cache()
    ident = "  def logged_in?\n    true\n  end\n"
    not_denies(tmp_path, "head 401 unless logged_in?", extra=HELPERS + ident)


@pytest.mark.parametrize("name", ["current_page_owner", "current_blog_owner", "current_profile",
                                  "current_person", "current_owner", "current_api_user", "current_super_admin"])
def test_i7_identity_nouns_exact(tmp_path, name):
    not_denies(tmp_path, f"head 401 unless {name}")


@pytest.mark.parametrize("name", ["current_user", "current_admin", "current_account", "current_member",
                                  "current_customer", "current_employee", "current_staff", "current_operator",
                                  "current_identity"])
def test_i7_identity_nouns_accepted(tmp_path, name):
    assert classify(tmp_path, f"head 401 unless {name}")[0] == DENIES


# -- fix round 2: allowlist taint and allowlist identity methods ---------------
@pytest.mark.parametrize("body", [
    "request.session[:user_id] = params[:u]\nhead 401 unless session[:user_id]",
    "session.merge!(user_id: params[:u])\nhead 401 unless session[:user_id]",
    "session.store(:user_id, params[:u])\nhead 401 unless session[:user_id]",
    "session.update(user_id: 1)\nhead 401 unless session[:user_id]",
    "session.delete(:user_id)\nhead 401 unless session[:user_id]",
    "instance_variable_set(:@current_user, User.guest)\nhead 401 unless current_user",
    "send(:current_user=, User.guest)\nhead 401 unless current_user",
    "foo.send(:x=, 1)\nhead 401 unless current_user",
    "obj.user = 1\nhead 401 unless current_user",
    "self.user = 1\nhead 401 unless current_user",
    "foo.save!\nhead 401 unless current_user",
    "method(:x).call\nhead 401 unless current_user",
    "tap { |x| x }\nhead 401 unless current_user",
    "session.clear\nhead 401 unless session[:user_id]",
    "x = session.merge!(a: 1)\nhead 401 unless session[:user_id]",
])
def test_c2_r2_residual_spellings(tmp_path, body):
    not_denies(tmp_path, body)


def test_c2_r2_ivar_read_by_identity_method(tmp_path):
    ident = "  def current_user\n    @u ||= User.find_by(id: session[:user_id])\n  end\n"
    not_denies(tmp_path, "@u = Guest.first\nhead 401 unless current_user", extra=HELPERS + ident)


@pytest.mark.parametrize("body", [
    "x = params[:a]\nhead 401 unless current_user",
    "puts 'x'\nlogger.info('y')\nhead 401 unless current_user",
    "Rails.logger.info('x')\nhead 401 unless session[:user_id]",
    "x = session.fetch(:a, 1)\nhead 401 unless session[:user_id]",
    "x = session.key?(:a)\nhead 401 unless session[:user_id]",
])
def test_c2_r2_benign_prefix_keeps_guard(tmp_path, body):
    assert classify(tmp_path, body)[0] == DENIES


@pytest.mark.parametrize("ident", [
    "def current_user\n    User.guest\n  end",
    "def current_user\n    guest_user\n  end",
    "def current_user\n    @u ||= User.guest\n  end",
    "def current_user\n    @u ||= User.find_by(id: session[:user_id]) || guest_user\n  end",
    "def current_user\n    @u\n  end",
    "def current_user\n    super\n  end",
    "def current_user\n    User.find_by(id: session[:user_id]).presence || Anon\n  end",
])
def test_i6_r2_non_lookup_defaults(tmp_path, ident):
    v, reasons = not_denies(tmp_path, "head 401 unless current_user", extra=HELPERS + "  " + ident + "\n")
    assert any("non-nil default" in r for r in reasons)


@pytest.mark.parametrize("ident", [
    "def current_user\n    @current_user ||= User.find_by(id: session[:user_id])\n  end",
    "def current_user\n    return nil unless session[:user_id]\n    User.find(session[:user_id])\n  end",
    "def current_user\n    session[:user_id] && User.find_by_id(session[:user_id])\n  end",
    "def current_user\n    warden.user\n  end",
    "def current_user\n    cookies.signed[:uid]\n  end",
    "def current_user\n    User.where(token: params[:t]).first\n  end",
    "def current_user\n    @cu ||= User.authenticate(params[:u], params[:p])\n  end",
    "def current_user\n    u = User.find_by(id: session[:user_id])\n    u\n  end",
    "def current_user\n  end",
])
def test_i6_r2_lookup_identity_methods_keep_verdict(tmp_path, ident):
    assert classify(tmp_path, "head 401 unless current_user", extra=HELPERS + "  " + ident + "\n")[0] == DENIES


# -- fix round 3: true allowlist for the prefix before a guard -----------------
ID_COOKIES = "  def current_user\n    cookies[:user_id] && User.find_by(id: cookies[:user_id])\n  end\n"


@pytest.mark.parametrize("body,ident", [
    ("cookies[:user_id] = params[:u]\nhead 401 unless current_user", ID_COOKIES),
    ("Thread.current[:user_id] = params[:u]\nhead 401 unless current_user",
     "  def current_user\n    User.find_by(id: Thread.current[:user_id])\n  end\n"),
    ("establish_identity?(params[:u])\nhead 401 unless current_user", ""),
    ("Current.set_user_id(params[:u])\nhead 401 unless current_user",
     "  def current_user\n    User.find_by(id: Current.user_id)\n  end\n"),
    ("auth.set_user_id(params[:u])\nhead 401 unless current_user",
     "  def current_user\n    User.find_by(id: session[:user_id])\n  end\n"),
    ("flash[:x] = 1\nhead 401 unless current_user", ""),
    ("h = {}\nh[:a] = 1\nhead 401 unless current_user", ""),
    ("@a = 1\nhead 401 unless current_user", ""),
    ("@list.map { |y| y.to_s }\nhead 401 unless current_user", ""),
    ("$g = 1\nhead 401 unless current_user", ""),
    ("reset_session\nhead 401 unless session[:user_id]", ""),
    ("foo.bar(1)\nhead 401 unless current_user", ""),
])
def test_r3_prefix_allowlist_escapes(tmp_path, body, ident):
    not_denies(tmp_path, body, extra=HELPERS + ident)


@pytest.mark.parametrize("body", [
    "id = params[:id].to_i\nhead 401 unless current_user",
    "Rails.logger.info('x')\nhead 401 unless current_user",
    "logger.debug(\"a #{params[:x]}\")\nhead 401 unless current_user",
    "x ||= params[:a]\nhead 401 unless current_user",
    "name = request.headers['X-A'].to_s.strip.downcase\nhead 401 unless current_user",
    "x = cookies.signed[:a]\nhead 401 unless current_user",
    "head 401 unless params[:k]\nhead 401 unless current_user",
])
def test_r3_pure_prefix_keeps_guard(tmp_path, body):
    assert classify(tmp_path, body)[0] == DENIES


def test_i6_r3_identity_calls_unresolved(tmp_path):
    for ident in ["  def current_user\n    current_admin\n  end\n",
                  "  def current_user\n    @u ||= current_account\n  end\n",
                  "  def current_user\n    current_admin\n  end\n  def current_admin\n    User.guest\n  end\n"]:
        reset_cache()
        v, reasons = not_denies(tmp_path, "head 401 unless current_user", extra=HELPERS + ident, gemfile=None)
        assert any("non-nil default" in r or "no known auth gem" in r for r in reasons)


def test_i6_r3_devise_in_gemfile_makes_helper_acceptable(tmp_path):
    ident = "  def current_user\n    current_admin\n  end\n"
    (tmp_path / "Gemfile").write_text("gem 'rails'\ngem 'devise'\n", encoding="utf-8")
    assert classify(tmp_path, "head 401 unless current_user", extra=HELPERS + ident)[0] == DENIES
    reset_cache()
    (tmp_path / "Gemfile").write_text("gem 'rails'\n", encoding="utf-8")
    not_denies(tmp_path, "head 401 unless current_user", extra=HELPERS + ident)
    reset_cache()
    (tmp_path / "Gemfile").unlink()
    (tmp_path / "Gemfile.lock").write_text("GEM\n  specs:\n    devise (4.9.3)\n", encoding="utf-8")
    assert classify(tmp_path, "head 401 unless current_user", extra=HELPERS + ident)[0] == DENIES


# -- fix round 4: side-effect-free route helpers and identity methods -----------
GUARD_S = "head 401 unless session[:user_id]"
CG_S = "head 401 unless current_user"
ID_LOOKUP = "  def current_user\n    User.find_by(id: session[:user_id])\n  end\n"
ID_LOOKUP_IVAR = "  def current_user\n    @current_user ||= User.find_by(id: session[:user_id])\n  end\n"
ID_MUT = "  def current_user\n    session[:user_id] = params[:u]\n    User.find_by(id: session[:user_id])\n  end\n"
SETUP_PATH = "  def setup_user_path\n    session[:user_id] = params[:u]\n    \"/\"\n  end\n"


def _idm(stmt):
    return f"  def current_user\n    {stmt}\n    User.find_by(id: session[:user_id])\n  end\n"


@pytest.mark.parametrize("body,ident", [
    # a1-a3: project-defined *_path / *_url helper with side effects
    ("setup_user_path\n" + GUARD_S, SETUP_PATH),
    ("setup_user_path\n" + CG_S, SETUP_PATH + ID_LOOKUP),
    ("setup_url\n" + CG_S,
     "  def setup_url\n    cookies[:user_id] = params[:u]\n    \"/\"\n  end\n" + ID_LOOKUP),
    # helper delegating to a mutating helper
    ("outer_path\n" + GUARD_S,
     "  def outer_path\n    inner_path\n  end\n  def inner_path\n    session[:user_id] = 1\n    \"/\"\n  end\n"),
    # a4: identity method with a mutating body used as a bare prefix statement
    ("current_user\n" + CG_S, ID_MUT),
    # a5: the same method as the guard itself
    (CG_S, ID_MUT),
    # more side effects inside identity bodies
    (CG_S, _idm("Current.user_id = params[:u]")),
    (CG_S, _idm("cookies[:user_id] = params[:u]")),
    (CG_S, _idm("session.delete(:x)")),
    (CG_S, _idm("self.foo = 1")),
    (CG_S, _idm("helper_unknown")),
    (CG_S, _idm("yield")),
    (CG_S, _idm("super")),
    (CG_S, _idm("@current_user = params[:u]")),
    (CG_S, _idm("$g = 1")),
    (CG_S, "  def current_user\n    User.find_by(id: (session[:user_id] = params[:u]))\n  end\n"),
    (CG_S, _idm("[1].each { |x| session[:user_id] = x }")),
])
def test_r4_side_effects_are_not_denies(tmp_path, body, ident):
    v, reasons = not_denies(tmp_path, body, extra=HELPERS + ident)
    assert reasons


def test_r4_identity_side_effect_reason(tmp_path):
    v, reasons = not_denies(tmp_path, CG_S, extra=HELPERS + ID_MUT)
    assert any("identity method current_user has side effects" in r for r in reasons)


def test_r4_x1_no_definition_no_gem(tmp_path):
    v, reasons = not_denies(tmp_path, CG_S, gemfile=None)
    assert any("identity method current_user not defined in the project and no known auth gem" in r
               for r in reasons)
    reset_cache()
    not_denies(tmp_path, "current_user\n" + GUARD_S, gemfile=None)  # bare prefix atom
    reset_cache()
    not_denies(tmp_path, "head 401 unless logged_in?", gemfile=None)


@pytest.mark.parametrize("gem", ["devise", "clearance", "sorcery", "authlogic", "rodauth", "warden"])
def test_r4_known_auth_gems_accept_generated_identity(tmp_path, gem):
    assert classify(tmp_path, CG_S, gemfile=f"gem 'rails'\ngem '{gem}'\n")[0] == DENIES
    reset_cache()
    (tmp_path / "Gemfile").unlink()
    (tmp_path / "Gemfile.lock").write_text(f"GEM\n  specs:\n    {gem} (1.0)\n", encoding="utf-8")
    assert classify(tmp_path, CG_S)[0] == DENIES


@pytest.mark.parametrize("gemfile", ["gem 'rails'\ngem 'omniauth'\n", "gem 'rails'\n# gem 'devise'\n"])
def test_r4_other_gems_do_not_count(tmp_path, gemfile):
    not_denies(tmp_path, CG_S, gemfile=gemfile)


def test_r4_generated_route_helper_before_guard_keeps_denies(tmp_path):
    assert classify(tmp_path, "login_path\n" + CG_S)[0] == DENIES
    reset_cache()
    assert classify(tmp_path, "y = login_url(return_to: params[:r])\n" + GUARD_S, gemfile=None)[0] == DENIES


def test_r4_pure_project_helper_keeps_denies(tmp_path):
    ident = "  def home_path\n    root_path\n  end\n"
    assert classify(tmp_path, "home_path\n" + GUARD_S, extra=HELPERS + ident, gemfile=None)[0] == DENIES
    reset_cache()
    ident = "  def home_path\n    x = params[:a].to_s\n    \"/h/#{x}\"\n  end\n"
    assert classify(tmp_path, "home_path\n" + GUARD_S, extra=HELPERS + ident, gemfile=None)[0] == DENIES


@pytest.mark.parametrize("gemfile", [_DEFAULT_GEMFILE, None])
def test_r4_project_identity_lookup_keeps_denies(tmp_path, gemfile):
    for ident in (ID_LOOKUP, ID_LOOKUP_IVAR,
                  "  def current_user\n    return nil unless session[:user_id]\n"
                  "    @current_user = User.find_by(id: session[:user_id])\n  end\n"):
        reset_cache()
        assert classify(tmp_path, CG_S, extra=HELPERS + ident, gemfile=gemfile)[0] == DENIES
    reset_cache()
    assert classify(tmp_path, "current_user\n" + CG_S, extra=HELPERS + ID_LOOKUP_IVAR, gemfile=gemfile)[0] == DENIES


def test_r4_single_definitions():
    import pathlib
    src = (pathlib.Path(__file__).resolve().parent.parent / "languages/ruby/engine/deny.py").read_text(encoding="utf-8")
    assert src.count("def _guard_unsafe(") == 1
    assert src.count("def absent_branch(") == 1


# -- fix round 5: key provenance of identity lookups ----------------------------
def _idl(body):
    return "  def current_user\n" + "".join(f"    {ln}\n" for ln in body.split("\n")) + "  end\n"


@pytest.mark.parametrize("body,use", [
    ("@current_user ||= User.find_by(id: params[:u])", CG_S),                       # F2
    ("u = User.find_by(id: params[:u])\nu", CG_S),                                   # F2b
    ("@current_user ||= User.find_by(id: cookies[:u])", CG_S),                       # F4
    ("User.find(params[:id])", CG_S),
    ("User.find_by(email: request.headers['X-Email'])", CG_S),
    ("User.find_by(id: cookies[:user_id])", CG_S),
    ("cookies[:user_id]", CG_S),
    ("User.find_by(id: params[:id], api_token: session[:t]) if false\nUser.find_by(login: params[:l])", CG_S),
    ("User.where(id: params[:u]).first", CG_S),
    ("id = params[:u]\nUser.find_by(id: id)", CG_S),
])
def test_r5_client_keyed_lookup_is_not_a_guard(tmp_path, body, use):
    v, reasons = not_denies(tmp_path, use, extra=HELPERS + _idl(body))
    assert any("looks up the user by client-supplied" in r for r in reasons), reasons


@pytest.mark.parametrize("body", [
    "User.find_by(id: session[:user_id])",
    "@current_user ||= User.find_by(id: session.fetch(:user_id))",
    "User.find_by(id: cookies.signed[:user_id])",
    "User.find_by(id: cookies.encrypted[:user_id])",
    "User.find_by(api_token: request.headers['X-Api-Token'])",
    "User.find_by(auth_token: params[:token])",
    "User.find_by(api_key: params[:s])",
    "User.authenticate(params[:email], params[:password])",
    "User.authenticate_by(email: params[:email], password: params[:password])",
    "id = session[:user_id]\nUser.find_by(id: id)",
    "User.find(session[:user_id])",
    "User.find_by(id: session[:user_id].to_i)",
    "session[:user_id]",
])
def test_r5_trusted_keys_keep_denies(tmp_path, body):
    assert classify(tmp_path, CG_S, extra=HELPERS + _idl(body))[0] == DENIES


@pytest.mark.parametrize("gemfile", [
    "gem 'omniauth-devise'\n",
    "gem 'rails' # devise\n",
    "gem 'rails'\ngem 'devise-jwt-thing'\n",
])
def test_r5_gem_name_must_match_exactly(tmp_path, gemfile):
    not_denies(tmp_path, CG_S, gemfile=gemfile)


@pytest.mark.parametrize("gemfile", ["gem \"devise\", '~> 4.9'\n", "  gem 'devise' # auth\n"])
def test_r5_gem_line_forms_accepted(tmp_path, gemfile):
    assert classify(tmp_path, CG_S, gemfile=gemfile)[0] == DENIES


def test_r5_lockfile_spec_name_exact(tmp_path):
    reset_cache()
    not_denies(tmp_path, CG_S, gemfile=None)
    reset_cache()
    (tmp_path / "Gemfile.lock").write_text("GEM\n  specs:\n    omniauth-devise (1.0)\n", encoding="utf-8")
    not_denies(tmp_path, CG_S, gemfile="x")


def test_r5_f2c_client_keyed_lookup_as_prefix_atom(tmp_path):
    not_denies(tmp_path, "current_user\n" + GUARD_S, extra=HELPERS + _idl("User.find_by(id: params[:u])"))


# -- task 9 carry: literal-key store reads and exact token keys ---------------------
@pytest.mark.parametrize("body", [
    "User.find_by(id: session.fetch(:user_id, params[:u]))",                     # P3
    "User.find_by(id: cookies.signed.fetch(:u, params[:x]))",                    # P4
    "User.where(id: session.fetch(:u, params[:u])).first",                       # P15
    "User.find_by(params[:c] => session[:user_id])",                             # P8
    "User.find_by(id: session[params[:k]])",                                     # P5
    "User.find_by(user_digest_id: params[:u])",                                  # P16
    "User.find_by(id: session.fetch(:user_id) { params[:u] })",
    "User.find_by(id: session[:user_id, params[:u]])",
    "User.find_by(token_hint: params[:u])",
    "User.find_by(id: cookies.encrypted[params[:k]])",
    "User.find_by(password_digest: params[:u])",
    "User.find_by(secret: params[:s])",
    "@current_user ||= User.find_by(id: session.fetch(:user_id, nil))",
    "User.find_by(secret: params[:s])",                                          # not in the exact allowlist
    "@current_user ||= User.find_by(id: session.fetch(:user_id, nil))",          # any default: untrusted
])
def test_c9_untrusted_store_reads_and_keys_not_denies(tmp_path, body):
    not_denies(tmp_path, CG_S, extra=HELPERS + _idl(body))


@pytest.mark.parametrize("body", [
    "User.find_by(id: session[:user_id])",
    "User.find_by(id: session.fetch(:user_id))",
    "User.find_by(id: cookies.signed[:user_id])",
    "User.find_by(id: cookies.signed.fetch(:user_id))",
    "User.find_by(api_token: request.headers[\"X-Api-Token\"])",
    "User.find_by(remember_token: cookies[:r])",
    "User.find_by(reset_password_token: params[:t])",
])
def test_c9_positive_controls_still_deny(tmp_path, body):
    assert classify(tmp_path, CG_S, extra=HELPERS + _idl(body))[0] == DENIES


def test_c9_lockfile_devise_spec_line_positive(tmp_path):
    (tmp_path / "Gemfile.lock").write_text("GEM\n  specs:\n    devise (4.9.0)\n", encoding="utf-8")
    assert classify(tmp_path, CG_S, gemfile="x")[0] == DENIES


# ---- helpers= (Sinatra / Grape resolvers) ----
def _sinatra_filter(tmp_path, body):
    from languages.ruby.engine.sinatra_routes import sinatra_apps
    (tmp_path / "Gemfile").write_text("gem 'sinatra'\n", encoding="utf-8")
    (tmp_path / "app.rb").write_text("class App < Sinatra::Base\n" + body + "end\n", encoding="utf-8")
    reset_cache()
    p = get_project(tmp_path)
    apps, _ = sinatra_apps(p)
    app = apps[0]
    helpers = {m.name: m for m in app.helpers}
    return p, app.filters[0][2], helpers


HELP_DENY = ("  helpers do\n    def authenticate!\n      halt 401 unless session[:uid]\n    end\n  end\n")
USE_AUTH = "  before { authenticate! }\n"


def test_helpers_param_resolves_helper_block_def(tmp_path):
    p, blk, helpers = _sinatra_filter(tmp_path, HELP_DENY + USE_AUTH)
    assert classify_block(p, "App", blk, helpers=helpers)[0] == DENIES


def test_helper_block_def_stays_tricky_without_helpers_param(tmp_path):
    p, blk, helpers = _sinatra_filter(tmp_path, HELP_DENY + USE_AUTH)
    v, rs = classify_block(p, "App", blk)
    assert v == UNKNOWN and any("redefined by alias" in r for r in rs)


def test_helper_and_class_method_with_same_name_is_unknown(tmp_path):
    cdef = "  def authenticate!\n    true\n  end\n"
    for order, body in enumerate((cdef + HELP_DENY + USE_AUTH, HELP_DENY + cdef + USE_AUTH)):
        sub = tmp_path / f"o{order}"
        sub.mkdir()
        p, blk, helpers = _sinatra_filter(sub, body)
        v, rs = classify_block(p, "App", blk, helpers=helpers)
        assert v == UNKNOWN and any("helper authenticate! also defined as a method" in r for r in rs), (order, rs)


def test_helper_conflict_also_on_identity_path(tmp_path):
    body = ("  helpers do\n    def current_user\n      session[:uid]\n    end\n  end\n"
            "  def current_user\n    'x'\n  end\n  before { halt 401 unless current_user }\n")
    p, blk, helpers = _sinatra_filter(tmp_path, body)
    v, rs = classify_block(p, "App", blk, helpers=helpers)
    assert v == UNKNOWN
    assert any("helper current_user also defined as a method" in r for r in rs)


def test_rails_helpers_block_def_keeps_old_unknown_verdict(tmp_path):
    src = ("class PostsController < ApplicationController\n  helpers do\n    def authenticate_user!\n      true\n    end\n"
           "  end\n  before_action :authenticate_user!\n  def index\n    authenticate_user!\n  end\nend\n")
    (tmp_path / "Gemfile").write_text("gem 'devise'\n", encoding="utf-8")
    (tmp_path / "app.rb").write_text(src, encoding="utf-8")
    reset_cache()
    p = get_project(tmp_path)
    m = p.find_method("PostsController", "index")
    v, rs = classify_method(p, "PostsController", m)
    assert v == UNKNOWN and any("redefined by alias" in r for r in rs)
