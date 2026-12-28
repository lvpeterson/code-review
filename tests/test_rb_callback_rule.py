"""Callback rule: an unresolved callback with nothing auth-like about it no longer turns an otherwise
unprotected route into "unknown". The rule only moves UNKNOWN to UNPROTECTED; every invariant below
keeps the route unknown (or unchanged)."""
import textwrap
from pathlib import Path

import pytest
from test_rb_auth_rails import IDX, resolve
from test_rb_auth_sinatra_grape import BASE, grp, sin

from enumerator import enumerate_target
from languages.ruby.engine import deny, tables
from languages.ruby.engine.auth import ANONYMOUS, PROTECTED, UNKNOWN, UNPROTECTED
from languages.ruby.engine.project import reset_cache

ROOT = Path(__file__).resolve().parent.parent
PREFIX = "assumed not to authenticate (unresolved, nothing auth-like): "

# The approved list, written out independently of the implementation.
WORDS = ["auth", "authorization", "authentication", "login", "logon", "signin", "session", "user",
         "current_user", "policy", "permission", "role", "admin", "staff", "access", "acl", "token", "jwt",
         "oauth", "oidc", "identity", "claim", "security", "guard", "require", "verify", "check_"]


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


def cb_state(tmp_path, body, macro="before_action :cb", extra="", sub="a", **kw):
    """Rails: ApplicationController declares `macro` and defines `cb` with `body`."""
    body = textwrap.indent(textwrap.dedent(body), "    ")
    app = f"  {macro}\n  def cb\n{body}\n  end\n{extra}"
    return resolve(tmp_path / sub, app=app, ctrl=IDX, **kw)


def macro_state(tmp_path, app, **kw):
    return resolve(tmp_path / "m", app=app, ctrl=IDX, **kw)


# -- the word list --------------------------------------------------------------
def test_word_list_is_exactly_the_approved_one():
    assert list(tables.AUTH_LIKE_WORDS) == WORDS


@pytest.mark.parametrize("text", ["sign_in", "signed_in", "log_in", "logged_in", "ensure_logged_in", "logged_in?",
                                  "signed_in?", "SignIn", "LOGGED_IN", "xLoGgEdIn"])
def test_sign_in_family_is_auth_like(text):
    assert tables.auth_like(text)


@pytest.mark.parametrize("text", ["set_locale", "log_request", "track_visit", "", "load_post", "bounce"])
def test_plain_text_is_not_auth_like(text):
    assert not tables.auth_like(text)


@pytest.mark.parametrize("w", WORDS)
def test_every_word_matches_case_insensitively(w):
    assert tables.auth_like(f"xx{w.upper()}xx")


def test_rule_fires_for_a_plain_unresolved_callback(tmp_path):
    a = macro_state(tmp_path, "  before_action :set_locale")
    assert a.state == UNPROTECTED
    assert a.source == "none"
    assert [n for n in a.notes if n.startswith(PREFIX)], a.notes
    assert "set_locale" in "".join(n for n in a.notes if n.startswith(PREFIX))


@pytest.mark.parametrize("w", WORDS)
def test_word_in_callback_name_stays_unknown(tmp_path, w):
    assert macro_state(tmp_path, f"  before_action :zz_{w}_zz").state == UNKNOWN


@pytest.mark.parametrize("w", WORDS)
def test_word_in_unresolved_call_name_stays_unknown(tmp_path, w):
    assert cb_state(tmp_path, f"zz_{w}_zz").state == UNKNOWN


@pytest.mark.parametrize("w", WORDS)
def test_word_in_unresolved_call_string_argument_stays_unknown(tmp_path, w):
    assert cb_state(tmp_path, f"bounce 'zz {w} zz'").state == UNKNOWN


@pytest.mark.parametrize("w", WORDS)
def test_word_in_method_name_on_the_way_stays_unknown(tmp_path, w):
    a = cb_state(tmp_path, f"zz_{w}_zz_helper", extra=f"  def zz_{w}_zz_helper\n    bounce\n  end\n")
    assert a.state == UNKNOWN


@pytest.mark.parametrize("w", WORDS)
def test_word_in_macro_argument_stays_unknown(tmp_path, w):
    assert macro_state(tmp_path, f"  before_action :set_locale, only: [:index, :zz_{w}_zz]").state == UNKNOWN


@pytest.mark.parametrize("text", ["ensure_logged_in", "logged_in?", "signed_in?", "sign_in", "log_in",
                                  "ensure_signed_in", "ensure_logged_in!"])
def test_sign_in_family_callback_names_stay_unknown(tmp_path, text):
    assert macro_state(tmp_path, f"  before_action :{text}").state == UNKNOWN


@pytest.mark.parametrize("text", ["ensure_logged_in", "sign_in", "log_in", "ensure_signed_in"])
def test_sign_in_family_unresolved_calls_stay_unknown(tmp_path, text):
    assert cb_state(tmp_path, text).state == UNKNOWN


# -- what becomes soft ------------------------------------------------------------
def test_project_method_unknown_only_through_soft_calls(tmp_path):
    a = cb_state(tmp_path, "bounce")
    assert a.state == UNPROTECTED
    assert any(n.startswith(PREFIX) and "cb" in n for n in a.notes)


def test_two_hop_chain_is_soft(tmp_path):
    a = cb_state(tmp_path, "helper_one", extra="  def helper_one\n    helper_two\n  end\n  def helper_two\n    bounce\n  end\n")
    assert a.state == UNPROTECTED


def test_method_that_never_denies_is_unprotected_without_a_note(tmp_path):
    a = cb_state(tmp_path, "@x = 1")
    assert a.state == UNPROTECTED
    assert not [n for n in a.notes if n.startswith(PREFIX)]


def test_one_note_per_callback(tmp_path):
    a = macro_state(tmp_path, "  before_action :set_locale\n  before_action :track_visit")
    assert a.state == UNPROTECTED
    notes = [n for n in a.notes if n.startswith(PREFIX)]
    assert len(notes) == 2
    assert "set_locale" in notes[0] and "track_visit" in notes[1]


def test_block_callback_that_never_denies_is_soft(tmp_path):
    assert macro_state(tmp_path, "  before_action { @x = params[:a] }").state == UNPROTECTED


def test_block_callback_with_soft_unknown_is_soft(tmp_path):
    a = macro_state(tmp_path, "  before_action { bounce }")
    assert a.state == UNPROTECTED
    assert [n for n in a.notes if n.startswith(PREFIX)]


def test_lambda_callback_soft(tmp_path):
    assert macro_state(tmp_path, "  before_action -> { bounce }").state == UNPROTECTED
    assert macro_state(tmp_path, "  before_action lambda { bounce }").state == UNPROTECTED


@pytest.mark.parametrize("blk", [
    "{ head :forbidden }",
    "{ head :forbidden unless params[:a] }",
    "{ render status: 401 }",
    "{ redirect_to '/x' }",
    "{ head :forbidden if params[:a]; bounce }",
    "{ bounce_user }",
    "{ authorize! :x }",
    "{ send(params[:m]) }",
    "{ render status: params[:s] }",
])
def test_block_callback_denies_or_hard_stays_unknown(tmp_path, blk):
    assert macro_state(tmp_path, f"  before_action {blk}").state == UNKNOWN


@pytest.mark.parametrize("arg", ["method(:foo)", "Foo.new", "some_proc", "proc(&blk)", "Class.new"])
def test_non_literal_callback_stays_unknown(tmp_path, arg):
    assert macro_state(tmp_path, f"  before_action {arg}").state == UNKNOWN


def test_lambda_callback_with_auth_like_text_stays_unknown(tmp_path):
    assert macro_state(tmp_path, "  before_action -> { bounce_it(current_user) }").state == UNKNOWN


@pytest.mark.parametrize("opts, state", [
    ("if: :cond?", UNPROTECTED),
    ("unless: :cond?", UNPROTECTED),
    ("if: -> { params[:a] }", UNPROTECTED),
    ("only: ONLY_LIST", UNPROTECTED),
    ("except: EXCEPT_LIST", UNPROTECTED),
    ("only: [:index], if: :cond?", UNPROTECTED),
    ("if: :admin?", UNKNOWN),
    ("unless: :logged_in?", UNKNOWN),
    ("if: -> { current_user }", UNKNOWN),
    ("only: AUTH_ACTIONS", UNKNOWN),
    ("except: [:login]", UNKNOWN),
])
def test_conditional_callback(tmp_path, opts, state):
    a = macro_state(tmp_path, f"  before_action :set_locale, {opts}")
    assert a.state == state


def test_conditional_callback_with_project_method_never(tmp_path):
    a = cb_state(tmp_path, "@x = 1", macro="before_action :cb, if: :cond?")
    assert a.state == UNPROTECTED


def test_conditional_known_authenticator_stays_unknown(tmp_path):
    assert macro_state(tmp_path, "  before_action :authenticate_user!, if: :cond?").state == UNKNOWN


def test_conditional_callback_that_denies_stays_unknown(tmp_path):
    a = cb_state(tmp_path, "head :forbidden", macro="before_action :cb, if: :cond?")
    assert a.state == UNKNOWN


def test_conditional_callback_whose_method_is_an_authenticator_stays_unknown(tmp_path):
    a = cb_state(tmp_path, "head :unauthorized unless current_user", macro="before_action :cb, if: :cond?")
    assert a.state == UNKNOWN


# -- concern hooks ------------------------------------------------------------------
def test_included_module_outside_project_is_soft(tmp_path):
    a = macro_state(tmp_path, "  include Trackable")
    assert a.state == UNPROTECTED
    assert any(n.startswith(PREFIX) and "Trackable" in n for n in a.notes)


def test_prepended_module_outside_project_is_soft(tmp_path):
    assert macro_state(tmp_path, "  prepend Trackable").state == UNPROTECTED


@pytest.mark.parametrize("mod", ["Authenticatable", "Concerns::LoginHelper", "AdminTools", "SessionStuff",
                                 "RequireThing", "UserScoped", "TokenAuth", "Guarded", "LoggedIn", "SignedIn"])
def test_auth_like_module_name_stays_unknown(tmp_path, mod):
    assert macro_state(tmp_path, f"  include {mod}").state == UNKNOWN


def test_opaque_superclass_stays_unknown(tmp_path):
    files = {"app/controllers/posts_controller.rb": "class PostsController < OpaqueBase\n" + IDX + "end\n"}
    a = resolve(tmp_path, app="  before_action :set_locale", ctrl=IDX, extra_files=files)
    assert a.state == UNKNOWN


def test_soft_module_still_hides_trusted_authenticators(tmp_path):
    a = macro_state(tmp_path, "  include Trackable\n  before_action :authenticate_user!")
    assert a.state == UNKNOWN


def test_soft_module_does_not_allow_anonymous(tmp_path):
    ctrl = "  skip_before_action :authenticate_user!, only: [:index]\n" + IDX
    a = resolve(tmp_path, "index", app="  include Trackable\n  before_action :authenticate_user!", ctrl=ctrl)
    assert a.state == UNKNOWN


def test_soft_module_with_hard_unresolved_callback_is_unknown(tmp_path):
    assert macro_state(tmp_path, "  include Trackable\n  before_action :zz_admin_zz").state == UNKNOWN


# -- invariants ----------------------------------------------------------------------
def test_soft_callback_never_changes_a_protected_route(tmp_path):
    a = macro_state(tmp_path, "  before_action :set_locale\n  before_action :authenticate_user!")
    assert a.state == PROTECTED
    assert a.source.startswith("before_action authenticate_user!")
    assert not [n for n in a.notes if n.startswith(PREFIX)]


def test_soft_callback_never_changes_an_anonymous_route(tmp_path):
    ctrl = "  skip_before_action :authenticate_user!, only: [:index]\n" + IDX
    a = resolve(tmp_path, "index", app="  before_action :set_locale\n  before_action :authenticate_user!", ctrl=ctrl)
    assert a.state == ANONYMOUS
    assert not [n for n in a.notes if n.startswith(PREFIX)]


@pytest.mark.parametrize("app", [
    "  before_action :set_locale",
    "  before_action :set_locale\n  before_action :zz_admin_zz",
    "  include Trackable\n  before_action :set_locale",
    "  before_action { bounce }",
    "  before_action :set_locale, if: :cond?",
])
def test_soft_only_scenarios_are_never_protected_or_anonymous(tmp_path, app):
    assert macro_state(tmp_path, app).state in (UNPROTECTED, UNKNOWN)


def test_identity_taint_keeps_later_authenticator_untrusted(tmp_path):
    a = macro_state(tmp_path, "  before_action :become_visitor\n  before_action :authenticate_user!")
    assert a.state == UNKNOWN


def test_identity_family_callback_alone_is_hard(tmp_path):
    assert macro_state(tmp_path, "  before_action :become_visitor").state == UNKNOWN


def test_weak_deny_callback_stays_unknown(tmp_path):
    assert cb_state(tmp_path, "redirect_to root_path").state == UNKNOWN


def test_conditional_authenticator_stays_unknown(tmp_path):
    assert macro_state(tmp_path, "  before_action :authenticate_user!, unless: :cond?").state == UNKNOWN


def test_known_authenticator_override_that_is_a_noop_is_not_trusted(tmp_path):
    a = macro_state(tmp_path, "  before_action :authenticate_user!\n  def authenticate_user!\n    true\n  end")
    assert a.state in (UNPROTECTED, UNKNOWN) and a.source == "none"


def test_route_constraint_that_is_not_understood_stays_unknown(tmp_path):
    a = macro_state(tmp_path, "  before_action :set_locale",
                    routes="constraints(lambda { |r| r.foo_bar }) do\n  resources :posts\nend")
    assert a.state == UNKNOWN


def test_dynamic_class_stays_unknown(tmp_path):
    a = macro_state(tmp_path, "  before_action :set_locale\n  def method_missing(n, *a)\n    super\n  end")
    assert a.state == UNKNOWN


@pytest.mark.parametrize("body", [
    "head :forbidden if params[:a]",
    "raise 'x' if params[:a]",
    "bounce\nhead :unauthorized if params[:a]",
    "helper_deny",
    "helper_halt",
    "send(params[:m])",
    "public_send(params[:m], 1)",
    "eval(params[:c])",
    "super",
    "bounce\nsuper",
    "render status: params[:s]",
    "head params[:s]",
    "throw :x",
    "authorize! :x",
    "policy_scope(X)",
    "authenticate_or_request_with_http_basic { true }",
    "redirect_back fallback_location: root_path",
    "reject_request",
    "abort_it",
    "aliased_name",
    "halt",
])
def test_always_hard(tmp_path, body):
    extra = ("  def helper_deny\n    raise 'x' if params[:a]\n  end\n"
             "  def helper_halt\n    head :forbidden if params[:a]\n  end\n"
             "  alias_method :aliased_name, :cb_other\n  def cb_other\n    bounce\n  end\n")
    assert cb_state(tmp_path, body, extra=extra).state == UNKNOWN


def test_partial_method_stays_unknown(tmp_path):
    a = macro_state(tmp_path, "  before_action :cb\n  def cb\n    foo_bar(\n  end")
    assert a.state == UNKNOWN


def test_recursion_cap_stays_unknown(tmp_path):
    chain = "".join(f"  def h{i}\n    h{i + 1}\n  end\n" for i in range(1, 8)) + "  def h8\n    bounce\n  end\n"
    assert cb_state(tmp_path, "h1", extra=chain).state == UNKNOWN


def test_recursion_within_cap_is_soft(tmp_path):
    chain = "  def h1\n    h2\n  end\n  def h2\n    bounce\n  end\n"
    assert cb_state(tmp_path, "h1", extra=chain).state == UNPROTECTED


# -- enclosing conditions and early exits ----------------------------------------------
HARD_BODIES = [
    "bounce unless current_user",
    "bounce if current_user.nil?",
    "if current_user\n  nil\nelse\n  bounce\nend",
    "if params[:a]\n  nil\nelsif current_user\n  nil\nelse\n  bounce\nend",
    "case current_user\nwhen nil\n  bounce\nend",
    "case params[:a]\nwhen current_user\n  bounce\nend",
    "case params[:a]\nwhen 1\n  nil\nwhen current_user\n  nil\nelse\n  bounce\nend",
    "while current_user\n  bounce\nend",
    "until current_user\n  bounce\nend",
    "begin\n  bounce\nrescue AuthError\n  nil\nend",
    "begin\n  nil\nrescue AuthError\n  bounce\nend",
    "current_user && bounce",
    "current_user || bounce",
    "current_user and bounce",
    "current_user or bounce",
    "current_user ? bounce : nil",
    "current_user ? nil : bounce",
    "current_user.try { bounce }",
    "current_user.try { other { bounce } }",
    "current_user.try { other { third { bounce } } }",
    "return if current_user\nbounce",
    "return unless current_user\nbounce",
    "unless current_user\n  return\nend\nbounce",
    "[1].each do |i|\n  next if current_user\n  bounce\nend",
    "[1].each do |i|\n  break if current_user\n  bounce\nend",
    "if params[:a]\n  return if current_user\nend\nbounce",
    "if params[:a]\n  if params[:b]\n    return unless current_user\n  end\nend\nbounce",
    "current_user or return\nbounce",
    "ok = current_user\nbounce unless ok",
    "@ok = current_user\nbounce unless @ok",
    "bounce unless @ok",
    "a = current_user\nb = a\nbounce unless b",
    "ok ||= current_user\nbounce unless ok",
    "ok = current_user\nreturn unless ok\nbounce",
    "bounce unless ok?",
    "bounce(current_user)",
    "bounce(token: 1)",
    "bounce 'admin'",
    "bounce :role",
    "bounce Current::Session",
    "bounce(&:user)",
    "bounce { admin }",
    "bounce(current_thing.admin_x)",
    "bounce(x: session[:a])",
]

SOFT_BODIES = [
    "bounce",
    "bounce unless params[:a]",
    "x = params[:a]\nbounce unless x",
    "return if params[:a]\nbounce",
    "if params[:a]\n  bounce\nend",
    "[1].each { |i| bounce(i) }",
    "@x = params[:a]\nbounce unless @x",
    "case params[:a]\nwhen 1\n  bounce\nend",
    "params[:a] && bounce",
    "params[:a] ? bounce : nil",
    "if params[:a]\n  return if params[:b]\nend\nbounce",
    "while params[:a]\n  bounce\nend",
    "begin\n  bounce\nrescue StandardError\n  nil\nend",
]


@pytest.mark.parametrize("body", HARD_BODIES)
def test_auth_like_context_keeps_route_unknown(tmp_path, body):
    extra = "  def ok?\n    current_user\n  end\n"
    assert cb_state(tmp_path, body, extra=extra).state == UNKNOWN, body


@pytest.mark.parametrize("body", SOFT_BODIES)
def test_non_auth_context_is_soft(tmp_path, body):
    extra = "  def ok?\n    current_user\n  end\n"
    assert cb_state(tmp_path, body, extra=extra).state == UNPROTECTED, body


def test_the_documented_example_stays_unknown(tmp_path):
    assert cb_state(tmp_path, "bounce unless current_user", macro="before_action :cb").state == UNKNOWN


# -- typed softness -----------------------------------------------------------------------
def test_soft_reason_is_a_str_subclass_and_formatting_makes_it_hard():
    s = deny.SoftReason("x")
    assert isinstance(s, str) and isinstance(s, deny.SoftReason)
    for derived in (f"{s}", s + "", "".join([s]), "; ".join([s, s]), str(s), s.lower(), s[:1], "%s" % s,
                    "{}".format(s)):
        assert not isinstance(derived, deny.SoftReason), derived


def test_reasons_default_is_hard():
    r = deny.Reasons()
    assert r.soft is False and r.weak == 0
    assert deny.Reasons(["a"]).soft is False


def test_verdict_marks_only_all_soft_unknowns_soft(tmp_path):
    from languages.ruby.engine.project import get_project
    p = tmp_path
    (p / "app").mkdir()
    (p / "app" / "a.rb").write_text(
        "class A\n  def soft\n    bounce\n  end\n  def hard\n    bounce\n    authorize! :x\n  end\n"
        "  def denies\n    bounce\n    head :forbidden if @x\n  end\n  def never\n    @x = 1\n  end\nend\n",
        encoding="utf-8")
    reset_cache()
    proj = get_project(p)
    got = {}
    for n in ("soft", "hard", "denies", "never"):
        v, rs = deny.classify_method(proj, "A", proj.find_method("A", n))
        got[n] = (v, getattr(rs, "soft", False))
    assert got["soft"] == (deny.UNKNOWN, True)
    assert got["hard"] == (deny.UNKNOWN, False)
    assert got["denies"] == (deny.UNKNOWN, False)
    assert got["never"][0] == deny.NEVER
    v, rs = deny.classify_method(proj, "A", proj.find_method("A", "soft"))
    assert all(isinstance(x, deny.SoftReason) for x in rs)
    v, rs = deny.classify_method(proj, "A", proj.find_method("A", "hard"))
    assert not all(isinstance(x, deny.SoftReason) for x in rs)


# -- Sinatra / Grape -------------------------------------------------------------------------
def sinatra(tmp_path, before, extra=""):
    src = BASE + "class App < Sinatra::Base\n" + extra + before + "  get '/a' do\n    'a'\n  end\nend\n"
    return sin(tmp_path, {"app.rb": src})[1]["/a"]


def test_sinatra_soft_filter(tmp_path):
    a = sinatra(tmp_path, "  before do\n    log_request\n  end\n")
    assert a.state == UNPROTECTED
    assert [n for n in a.notes if n.startswith(PREFIX)]


def test_sinatra_two_filters_two_notes(tmp_path):
    a = sinatra(tmp_path, "  before do\n    log_request\n  end\n  before do\n    track_it\n  end\n")
    assert a.state == UNPROTECTED
    assert len([n for n in a.notes if n.startswith(PREFIX)]) == 2


@pytest.mark.parametrize("body", [
    "check_it",
    "log_request(current_user)",
    "log_request unless session[:a]",
    "halt 401 if params[:a]",
    "error 403 if params[:a]",
    "halt params[:s]",
    "halt",
    "throw :x",
    "send(params[:m])",
    "log_request\n    redirect '/x'",
    "super",
    "authorize! :x",
    "return if current_user\n    log_request",
])
def test_sinatra_hard_filters(tmp_path, body):
    assert sinatra(tmp_path, f"  before do\n    {body}\n  end\n").state == UNKNOWN


def test_sinatra_helper_chain_soft_and_conflict_hard(tmp_path):
    ok = sinatra(tmp_path, "  before do\n    helper_a\n  end\n",
                 extra="  helpers do\n    def helper_a\n      log_request\n    end\n  end\n")
    assert ok.state == UNPROTECTED
    reset_cache()
    bad = sinatra(tmp_path / "b", "  before do\n    helper_a\n  end\n",
                  extra="  helpers do\n    def helper_a\n      log_request\n    end\n  end\n  def helper_a\n    1\n  end\n")
    assert bad.state == UNKNOWN


def test_sinatra_auth_like_helper_name_hard(tmp_path):
    a = sinatra(tmp_path, "  before do\n    helper_admin\n  end\n",
                extra="  helpers do\n    def helper_admin\n      log_request\n    end\n  end\n")
    assert a.state == UNKNOWN


def test_sinatra_soft_filter_does_not_change_protected(tmp_path):
    a = sinatra(tmp_path, "  before do\n    log_request\n  end\n  before do\n    halt 401 unless session[:uid]\n  end\n")
    assert a.state == PROTECTED
    assert not [n for n in a.notes if n.startswith(PREFIX)]


def test_sinatra_unresolved_middleware_and_conditions_stay_unknown(tmp_path):
    src = BASE + "class App < Sinatra::Base\n  use mw_var\n  before do\n    log_request\n  end\n  get '/a' do\n    'a'\n  end\nend\n"
    assert sin(tmp_path, {"app.rb": src})[1]["/a"].state == UNKNOWN
    reset_cache()
    src = BASE + ("class App < Sinatra::Base\n  before do\n    log_request\n  end\n"
                  "  get '/a', foo: 'x' do\n    'a'\n  end\nend\n")
    assert sin(tmp_path / "c", {"app.rb": src})[1]["/a"].state == UNKNOWN


def test_sinatra_weak_deny_filter_stays_unknown(tmp_path):
    assert sinatra(tmp_path, "  before do\n    redirect '/x'\n  end\n").state == UNKNOWN


def grape(tmp_path, before, helpers=""):
    src = f"class API < Grape::API\n{helpers}{before}  get :ping do\n    1\n  end\nend\n"
    return grp(tmp_path, {"app/api.rb": src})[1]


def test_grape_soft_filters(tmp_path):
    for kind in ("before", "before_validation", "after_validation"):
        reset_cache()
        r = grape(tmp_path / kind, f"  {kind} do\n    log_request\n  end\n")
        (a,) = r.values()
        assert a.state == UNPROTECTED, kind
        assert [n for n in a.notes if n.startswith(PREFIX)]


@pytest.mark.parametrize("body", [
    "check_it",
    "log_request(current_user)",
    "error!('x', 401) if params[:a]",
    "error!('x', 403) if params[:a]",
    "error!('x', params[:s])",
    "error!('x', 400)",
    "throw :x",
    "send(params[:m])",
    "authorize! :x",
    "log_request unless headers['X']; return if current_user",
])
def test_grape_hard_filters(tmp_path, body):
    (a,) = grape(tmp_path, f"  before do\n    {body}\n  end\n").values()
    assert a.state == UNKNOWN


def test_grape_non_literal_filter_stays_unknown(tmp_path):
    (a,) = grape(tmp_path, "  before(&blk)\n").values()
    assert a.state == UNKNOWN
    reset_cache()
    (a,) = grape(tmp_path / "b", "  before(&:log_request)\n").values()
    assert a.state == UNKNOWN


def test_grape_soft_filter_does_not_change_protected(tmp_path):
    (a,) = grape(tmp_path, "  before { log_request }\n  before { error!('no', 401) unless session[:uid] }\n").values()
    assert a.state == PROTECTED


# -- reporting -----------------------------------------------------------------------------------
def _scan(root):
    reset_cache()
    results = enumerate_target(root, force_language="ruby")
    return [f for res in results for f in res.findings]


def _write(root, files):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def _rails_app(root, callbacks):
    _write(root, {
        "Gemfile": "gem 'rails'\n",
        "config/routes.rb": "Rails.application.routes.draw do\n  resources :posts, only: [:create]\nend\n",
        "app/controllers/application_controller.rb":
            "class ApplicationController < ActionController::Base\n  protect_from_forgery with: :exception\n"
            + "".join(f"  before_action :{c}\n" for c in callbacks) + "end\n",
        "app/controllers/posts_controller.rb":
            "class PostsController < ApplicationController\n  def create\n    @p = 1\n  end\nend\n",
    })


def test_finding_names_up_to_three_callbacks_and_asks_for_a_manual_check(tmp_path):
    _rails_app(tmp_path, ["set_locale", "track_visit", "log_hit", "count_it"])
    fs = [f for f in _scan(tmp_path) if f.check_id == "RB-AUTHN-001"]
    assert len(fs) == 1
    d = fs[0].description
    named = [c for c in ("set_locale", "track_visit", "log_hit", "count_it") if c in d]
    assert len(named) == 3, d
    assert "by hand" in d and "login" in d


def test_finding_without_soft_callbacks_is_unchanged(tmp_path):
    _rails_app(tmp_path, [])
    (f,) = [f for f in _scan(tmp_path) if f.check_id == "RB-AUTHN-001"]
    assert "by hand" not in f.description


def test_auth_like_callback_gives_unknown_finding_not_authn_001(tmp_path):
    _rails_app(tmp_path, ["set_locale", "ensure_logged_in"])
    ids = {f.check_id for f in _scan(tmp_path)}
    assert "RB-AUTHN-001" not in ids and "RB-AUTHN-002" in ids


def test_readme_documents_the_rule():
    text = (ROOT / "languages" / "ruby" / "README.md").read_text(encoding="utf-8")
    for w in WORDS + ["signedin", "loggedin"]:
        assert w in text, w
    assert "false alarm" in text and "never \"protected\"" in text


# -- more shapes -------------------------------------------------------------------------------------
@pytest.mark.parametrize("macro", ["around_action", "prepend_before_action", "append_before_action", "before_filter",
                                   "prepend_around_action"])
def test_callback_macro_forms_are_soft(tmp_path, macro):
    assert macro_state(tmp_path, f"  {macro} :set_locale").state == UNPROTECTED


def test_project_concern_hook_with_soft_callback(tmp_path):
    files = {"app/controllers/concerns/trackable.rb":
             "module Trackable\n  extend ActiveSupport::Concern\n  included do\n    before_action :track_it\n  end\nend\n"}
    a = macro_state(tmp_path, "  include Trackable", extra_files=files)
    assert a.state == UNPROTECTED
    assert any("track_it" in n for n in a.notes if n.startswith(PREFIX))


def test_warden_without_devise_stays_unknown(tmp_path):
    a = cb_state(tmp_path, "warden.authenticate!", gem=False)
    assert a.state == UNKNOWN


def test_sinatra_out_of_scope_helper_stays_unknown(tmp_path):
    src = (BASE + "class Other < Sinatra::Base\n  helpers do\n    def helper_z\n      log_request\n    end\n  end\nend\n"
           "class App < Sinatra::Base\n  before do\n    helper_z\n  end\n  get '/a' do\n    'a'\n  end\nend\n")
    assert sin(tmp_path, {"app.rb": src})[1]["/a"].state == UNKNOWN


def test_soft_notes_keep_their_typed_reasons_out_of_the_final_unknown_reasons(tmp_path):
    a = macro_state(tmp_path, "  before_action :set_locale\n  before_action :zz_admin_zz")
    assert a.state == UNKNOWN
    assert not [n for n in a.notes if n.startswith(PREFIX)]


# =====================================================================================================
# Fix round 1: hidden-condition gaps (F1 value-position conditions, F2 stored values, F3 predicates,
# F4 dynamic names, M1 memoisation, M3 structured descriptions)
# =====================================================================================================
OK_SESSION = "  def ok?\n    session[:a]\n  end\n  def self.ok?\n    session[:a]\n  end\n"
OK_PLAIN = "  def ok?\n    params[:a]\n  end\n  def self.ok?\n    params[:a]\n  end\n"

F1_HARD = [
    "x = if session[:a] then 1 else bounce end",
    "x = unless session[:a] then bounce end",
    "x = case session[:a] when nil then bounce else 1 end",
    "x = case session[:a]\nin nil then bounce\nelse 1\nend",
    "puts(if session[:a] then 1 else bounce end)",
    "x = (bounce if session[:a])",
    "(bounce unless session[:a])",
    "foo or (bounce unless session[:a])",
    "x = begin\n  bounce\nrescue AuthError\n  1\nend",
    "x = while !session[:a] do bounce end",
    "x = until session[:a] do bounce end",
    'x = "#{bounce unless session[:a]}"',
    "u = session[:a]\nx = if u then 1 else bounce end",
    "x = if ok? then 1 else bounce end",
    "x = (return if session[:a])\nbounce",
    "x = if params[:a] then (return if session[:b]) end\nbounce",
]
F1_SOFT = [
    "x = if params[:page] then 1 else bounce end",
    "x = (bounce if params[:a])",
    "x = case params[:a] when nil then bounce else 1 end",
    "puts(if params[:a] then 1 else bounce end)",
    'x = "#{bounce unless params[:a]}"',
    "x = begin\n  bounce\nrescue StandardError\n  1\nend",
    "x = while !params[:a] do bounce end",
    "foo or (bounce unless params[:a])",
]
F2_HARD = [
    "h = {}\nh[:a] ||= session[:b]\nbounce unless h[:a]",
    "h = {}\nh[:a] = session[:b]\nbounce unless h[:a]",
    "@h = {}\n@h[:a] ||= session[:b]\nbounce unless @h[:a]",
    "@h = {}\n@h[:a] = session[:b]\nbounce unless @h[:a]",
    "self.foo = session[:a]\nbounce unless foo",
    "self.foo = session[:a]\nbounce unless self.foo",
    "for u in session.keys\nend\nbounce unless u",
    "items = session[:items]\nitems.each { |it| bounce unless it }",
    "a = []\nb = a\nb << session[:x]\nbounce unless a.any?",
] + [f"a = {{}}\na.{m}(session[:x])\nbounce unless a.any?" for m in
     ("push", "append", "concat", "merge!", "update", "store", "replace", "insert", "unshift", "prepend", "add")] + [
    "a = []\na << session[:x]\nbounce unless a.any?",
    "Current.thing = session[:a]\nbounce unless Current.thing",
]
F2_SOFT = [
    "h = {}\nh[:a] ||= params[:b]\nbounce unless h[:a]",
    "@h = {}\n@h[:a] = params[:b]\nbounce unless @h[:a]",
    "self.foo = params[:a]\nbounce unless foo",
    "a = []\na << params[:x]\nbounce unless a.any?",
    "a = {}\na.merge!(params[:x])\nbounce unless a.any?",
    "for u in params.keys\nend\nbounce unless u",
    "items = params[:items]\nitems.each { |it| bounce unless it }",
]
F3_HARD = [
    "bounce unless self.ok?",
    "bounce unless self.class.ok?",
    "bounce unless send(:ok?)",
    "bounce unless public_send(:ok?)",
    "bounce unless __send__(:ok?)",
    "bounce unless try(:ok?)",
    "bounce unless method(:ok?).call",
    "bounce(ok?)",
    "bounce(ok?.to_s)",
    "ok?.then { bounce }",
    "bounce(x: ok?)",
    "bounce { ok? }",
    "bounce unless self.send(:ok?)",
]
F3_SOFT = [
    "bounce unless self.other?",
    "bounce unless send(:other?)",
    "bounce(other?)",
]
F4_HARD = [
    "bounce unless instance_variable_get(:@a)",
    "bounce(instance_variable_get(:@a))",
    "instance_variable_set(:@a, 1)\nbounce unless @a",
    "bounce unless binding.local_variable_get(:a)",
    "bounce unless eval('x')",
    "bounce unless instance_exec { 1 }",
    "bounce(:a.to_proc)",
    "bounce unless send(params[:m])",
    "bounce unless method(params[:m]).call",
    "bounce unless try(params[:m])",
    "bounce(send(params[:m]))",
    "bounce(method(params[:m]))",
    "x = instance_variable_get(:@a)\nbounce unless x",
]
F4_SOFT = [
    "bounce unless try(:foo)",
    "bounce unless send(:foo)",
    "x = params[:a].try { 1 }\nbounce unless x",
]


@pytest.mark.parametrize("body", F1_HARD + F2_HARD + F3_HARD + F4_HARD)
def test_fix1_hidden_condition_stays_unknown(tmp_path, body):
    assert cb_state(tmp_path, body, extra=OK_SESSION).state == UNKNOWN, body


@pytest.mark.parametrize("body", F1_SOFT + F2_SOFT + F3_SOFT + F4_SOFT)
def test_fix1_harmless_shape_stays_soft(tmp_path, body):
    assert cb_state(tmp_path, body, extra=OK_PLAIN).state == UNPROTECTED, body


@pytest.mark.parametrize("opt", [
    "if: :ok?", "unless: :ok?", "if: 'ok?'", "if: [:other?, :ok?]", "if: -> { ok? }", "if: proc { ok? }",
    "unless: lambda { ok? }", "if: -> { self.ok? }", "if: -> { send(:ok?) }",
    "if: -> { instance_variable_get(:@a) }", "if: -> { send(params[:m]) }", "if: -> { binding }",
    "if: -> { eval('x') }", "unless: -> { method(params[:m]).call }",
])
def test_fix1_option_predicates_are_followed(tmp_path, opt):
    assert macro_state(tmp_path, f"  before_action :set_locale, {opt}\n{OK_SESSION}").state == UNKNOWN, opt


@pytest.mark.parametrize("opt", ["if: :ok?", "unless: :ok?", "if: [:other?, :ok?]", "if: -> { ok? }",
                                 "if: :undefined_pred?", "if: -> { params[:a] }"])
def test_fix1_harmless_option_predicates_stay_soft(tmp_path, opt):
    assert macro_state(tmp_path, f"  before_action :set_locale, {opt}\n{OK_PLAIN}").state == UNPROTECTED, opt


def test_fix1_other_node_of_a_made_up_type_encloses_its_children(tmp_path):
    from languages.ruby.engine.ir import Expr, Stmt
    from languages.ruby.engine.project import get_project
    reset_cache()
    proj = get_project(tmp_path)

    def verdict(cond_text):
        cond = Expr("sym", 1, value=cond_text)      # carries text only: it is not an unresolved call itself
        bounce = Expr("call", 1, name="bounce")
        node = Expr("other", 1, value="made_up_node_type_xyz", args=[cond, bounce])
        return deny.classify_block(proj, None, [Stmt("expr", 1, expr=node)], file="x.rb")

    v, rs = verdict("page")
    assert v == deny.UNKNOWN and rs.soft is True
    v, rs = verdict("session_flag")
    assert v == deny.UNKNOWN and rs.soft is False
    node2 = Expr("other", 1, value="another_made_up_type", args=[Expr("call", 1, name="bounce")])
    v, rs = deny.classify_block(proj, None, [Stmt("expr", 1, expr=node2)], file="x.rb")
    assert rs.soft is True      # a single child has no siblings to be enclosed by


def test_fix1_condition_evaluations_are_memoised(tmp_path):
    chain = "\n".join(f"v{i} = v{i - 1} || foo{i}" if i else "v0 = foo" for i in range(600)) + "\nbounce unless v599"
    deny._Run.evals = 0
    a = cb_state(tmp_path, chain)
    assert a.state == UNPROTECTED
    assert 0 < deny._Run.evals < 6000, deny._Run.evals


def test_fix1_assumed_callbacks_are_structured(tmp_path):
    a = macro_state(tmp_path, "  include Trackable\n  before_action :set_locale")
    assert a.state == UNPROTECTED
    assert len(a.assumed) == 2
    assert any("set_locale" in x for x in a.assumed) and any("Trackable" in x for x in a.assumed)
    assert a.as_meta()["assumed"] == a.assumed
    notes = [n for n in a.notes if n.startswith(PREFIX)]
    assert sorted(n[len(PREFIX):] for n in notes) == sorted(a.assumed)
    assert not [n for n in a.notes if n.startswith("ancestor")]       # the raw hiding line is not repeated
    assert all(": callback" not in n for n in notes)                  # nor the long reason text


def test_fix1_finding_reads_the_structured_list_not_the_notes(tmp_path):
    from core.models import Route
    from languages.ruby.engine import rules_auth
    from languages.ruby.engine.project import get_project
    r = Route(path="/x", methods=["POST"], file="a.rb", line=1, handler_name="h")
    r.meta = {"auth": {"state": "unprotected", "source": "none", "reasons": [], "authorization": [],
                       "notes": [PREFIX + "bogus: one"], "assumed": ["before_action real_one (a.rb:1)"]}}
    reset_cache()
    fs = [f for f in rules_auth.auth_findings(get_project(tmp_path), [r]) if f.check_id == "RB-AUTHN-001"]
    assert fs and "real_one" in fs[0].description and "bogus" not in fs[0].description


# =====================================================================================================
# Fix round 2: cache identity (C1, C2), graph performance (C3), default parameters (I1), lenient ivars in
# options (I2), begin / rescue statements (I3)
# =====================================================================================================
def _expr(name, *args, **kw):
    from languages.ruby.engine.ir import Expr
    return Expr("call", 1, name=name, args=list(args), **kw)


def _run_for(tmp_path, source="class A\n  def ok?\n    @flag\n  end\nend\n", cls="A"):
    from languages.ruby.engine.project import get_project
    (tmp_path / "app").mkdir(parents=True, exist_ok=True)
    (tmp_path / "app" / "a.rb").write_text(source, encoding="utf-8")
    reset_cache()
    return deny._Run(get_project(tmp_path), cls, 0, "app/a.rb")


# -- C1: the filler case and forced id reuse ---------------------------------------------------------
@pytest.mark.parametrize("fillers", [0, 1, 2, 10, 200])
def test_r2_filler_statements_do_not_change_the_verdict(tmp_path, fillers):
    filler = "\n".join(f"[{i}].each {{ 1 }}" for i in range(fillers))
    body = (filler + "\n" if fillers else "") + "[session[:a]].each { bounce }"
    assert cb_state(tmp_path, body).state == UNKNOWN


@pytest.mark.parametrize("fillers", [0, 1, 2, 10, 200])
def test_r2_filler_statements_keep_a_harmless_body_soft(tmp_path, fillers):
    filler = "\n".join(f"[{i}].each {{ 1 }}" for i in range(fillers))
    body = (filler + "\n" if fillers else "") + "[params[:a]].each { bounce }"
    assert cb_state(tmp_path, body).state == UNPROTECTED


def test_r2_forced_id_reuse_cannot_change_a_condition_verdict(tmp_path, monkeypatch):
    monkeypatch.setattr(deny, "_obj_key", lambda o: 0)          # every object collides in every cache
    for fillers in (0, 3):
        filler = "\n".join(f"[{i}].each {{ 1 }}" for i in range(fillers))
        body = (filler + "\n" if fillers else "") + "[session[:a]].each { bounce }"
        assert cb_state(tmp_path, body, sub=f"h{fillers}").state == UNKNOWN
        soft = (filler + "\n" if fillers else "") + "[params[:a]].each { bounce }"
        assert cb_state(tmp_path, soft, sub=f"s{fillers}").state == UNPROTECTED


def test_r2_forced_id_reuse_cannot_change_an_effect_answer(tmp_path, monkeypatch):
    monkeypatch.setattr(deny, "_obj_key", lambda o: 0)
    run = _run_for(tmp_path)
    deny_call, other = _expr("redirect_to"), _expr("foo_bar")
    assert run.effect(deny_call)[0] == "deny"
    assert run.effect(other)[0] == "unknown"        # not the cached "deny" of the other expression
    assert run.effect(deny_call)[0] == "deny"
    fresh = _run_for(tmp_path / "x")
    assert fresh.effect(other)[0] == "unknown"
    assert fresh.effect(deny_call)[0] == "deny"


def test_r2_cache_entries_hold_their_objects(tmp_path):
    run = _run_for(tmp_path)
    e = _expr("foo_bar")
    run.effect(e)
    assert any(ent[0] is e for ent in run._eff.values())
    run._cond_hard([e])
    assert any(ent[0] is e for ent in run._memo.values())


# -- C2: every cached fact is keyed by everything it depends on ------------------------------------------
def test_r2_lenient_then_strict_equals_strict_alone(tmp_path):
    ok = _expr("ok?")
    first = _run_for(tmp_path / "a")
    lenient = first._cond_hard([ok], strict=False)
    strict_after = first._cond_hard([_expr("ok?")], strict=True)
    alone = _run_for(tmp_path / "b")._cond_hard([_expr("ok?")], strict=True)
    both = _run_for(tmp_path / "c")
    strict_first = both._cond_hard([_expr("ok?")], strict=True)
    lenient_after = both._cond_hard([_expr("ok?")], strict=False)
    assert lenient is False and lenient_after is False
    assert strict_after is True and alone is True and strict_first is True


# -- C3: graph hardness, linear work -------------------------------------------------------------------------
def _chain(n, source):
    return "\n".join(f"v{i} = v{i - 1} || foo{i}" if i else f"v0 = {source}" for i in range(n)) + f"\nbounce unless v{n - 1}"


def _evals(tmp_path, n, source):
    deny._Run.evals = 0
    state = cb_state(tmp_path / f"c{n}{source[:2]}", _chain(n, source)).state
    return deny._Run.evals, state


@pytest.mark.parametrize("source, state", [("session[:a]", UNKNOWN), ("params[:a]", UNPROTECTED)])
def test_r2_chain_work_is_linear(tmp_path, source, state):
    counts = {}
    for n in (300, 600, 1200):
        counts[n], got = _evals(tmp_path, n, source)
        assert got == state, n
    assert counts[1200] < 6 * counts[300], counts
    assert counts[600] < 3 * counts[300], counts
    assert counts[1200] < 30 * 1200, counts


def test_r2_graph_hardness_is_order_independent_with_cycles(tmp_path):
    body = "a = b\nb = a\nb = session[:x]\nbounce unless a"
    assert cb_state(tmp_path, body).state == UNKNOWN
    assert cb_state(tmp_path, "a = b\nb = a\nb = params[:x]\nbounce unless a", sub="s").state == UNPROTECTED
    assert cb_state(tmp_path, "bounce(b)\nb = session[:x]\nbounce unless a\na = b", sub="o").state == UNKNOWN


# -- I1: default parameter values ------------------------------------------------------------------------------
def test_r2_frontend_fills_defaults(tmp_path):
    from languages.ruby.engine.frontend import parse_source
    f = parse_source("class A\n  def m(a, b = foo, c: bar, d:, *e, &f)\n    [1].each { |x, y = baz| x }\n"
                     "    l = ->(p = qux, q: quux) { p }\n  end\nend\n", "a.rb")
    m = f.classes[0].methods[0]
    assert set(m.defaults) == {"b", "c"}
    assert m.defaults["b"].name == "foo" and m.defaults["c"].name == "bar"
    stmts = m.body
    blk = stmts[0].expr.block
    assert set(blk.defaults) == {"y"}
    lam = stmts[1].expr.block
    assert set(lam.defaults) == {"p", "q"}


def test_r2_walk_stmts_visits_block_defaults():
    from languages.ruby.engine.frontend import parse_source
    f = parse_source("def m\n  [1].each { |x, y = hidden_call| x }\nend\n", "a.rb")
    names = {e.name for s in deny.walk_stmts(f.top_methods[0].body) for e in deny.stmt_exprs(s) if e.kind == "call"}
    assert "hidden_call" in names


I1_HARD = [
    ("bounce unless ok?", "  def ok?(x = session[:a])\n    x\n  end\n"),
    ("bounce unless ok?", "  def ok?(x: session[:a])\n    x\n  end\n"),
    ("bounce unless ok?", "  def ok?(x = nil, y = session[:a])\n    x || y\n  end\n"),
    ("bounce unless ok?", "  def ok?(x = other_ok?)\n    x\n  end\n  def other_ok?\n    session[:a]\n  end\n"),
    ("[1].each { |i, x = session[:a]| bounce unless x }", ""),
    ("l = ->(x = session[:a]) { bounce unless x }\nl.call", ""),
    ("bounce unless ok?", "  def ok?(x = current_account_thing)\n    x\n  end\n  def current_account_thing\n    session[:a]\n  end\n"),
]
I1_SOFT = [
    ("bounce unless ok?", "  def ok?(x = params[:a])\n    x\n  end\n"),
    ("bounce unless ok?", "  def ok?(x: params[:a])\n    x\n  end\n"),
    ("[1].each { |i, x = params[:a]| bounce unless x }", ""),
]


@pytest.mark.parametrize("body, extra", I1_HARD)
def test_r2_default_values_count_as_assigned(tmp_path, body, extra):
    assert cb_state(tmp_path, body, extra=extra).state == UNKNOWN


@pytest.mark.parametrize("body, extra", I1_SOFT)
def test_r2_harmless_defaults_stay_soft(tmp_path, body, extra):
    assert cb_state(tmp_path, body, extra=extra).state == UNPROTECTED


@pytest.mark.parametrize("sig", ["x = authorize!(:y)", "x = redirect_to('/')", "x = head(:forbidden)",
                                 "x: authorize!(:y)"])
def test_r2_a_call_hidden_in_a_default_is_seen(tmp_path, sig):
    a = macro_state(tmp_path, f"  before_action :cb\n  def cb({sig})\n    1\n  end")
    assert a.state == UNKNOWN


def test_r2_a_harmless_call_in_a_default_stays_soft(tmp_path):
    a = macro_state(tmp_path, "  before_action :cb\n  def cb(x = params[:a])\n    1\n  end")
    assert a.state == UNPROTECTED


def test_r2_a_deny_in_a_default_never_makes_a_callback_an_authenticator(tmp_path):
    a = macro_state(tmp_path, "  before_action :cb\n  def cb(x = head(:unauthorized))\n    1\n  end")
    assert a.state != PROTECTED and a.source == "none"


# -- I2: unassigned ivars read by options are hard ----------------------------------------------------------------
I2_HARD = [
    ("if: :flagged?", "  def flagged?\n    @flag\n  end\n"),
    ("unless: :flagged?", "  def flagged?\n    @flag\n  end\n"),
    ("if: [:other?, :flagged?]", "  def flagged?\n    @flag\n  end\n"),
    ("if: -> { @flag }", ""),
    ("if: proc { @flag }", ""),
    ("unless: lambda { @@flag }", ""),
    ("if: -> { $flag }", ""),
    ("if: :flagged?", "  def flagged?\n    @@flag\n  end\n"),
    ("if: -> { flagged? }", "  def flagged?\n    @flag\n  end\n"),
]
I2_SOFT = [
    ("if: :flagged?", "  def flagged?\n    @flag = params[:a]\n    @flag\n  end\n"),
    ("if: -> { @flag = params[:a]; @flag }", ""),
    ("if: -> { x = params[:a]; x }", ""),
    ("if: ->(c) { c.foo }", ""),
    ("if: -> { [1].any? { |b| b } }", ""),
    ("if: :flagged?", "  def flagged?\n    x = params[:a]\n    x\n  end\n"),
]


@pytest.mark.parametrize("opt, extra", I2_HARD)
def test_r2_option_ivar_reads_are_hard(tmp_path, opt, extra):
    assert macro_state(tmp_path, f"  before_action :set_locale, {opt}\n{extra}").state == UNKNOWN, opt


@pytest.mark.parametrize("opt, extra", I2_SOFT)
def test_r2_option_reads_of_assigned_values_stay_soft(tmp_path, opt, extra):
    assert macro_state(tmp_path, f"  before_action :set_locale, {opt}\n{extra}").state == UNPROTECTED, opt


# -- I3: begin / rescue statements ----------------------------------------------------------------------------------
I3_HARD = [
    "begin\n  session[:a]\nrescue => e\n  bounce\nend",
    "begin\n  session[:a]\nrescue StandardError\n  nil\nelse\n  bounce\nend",
    "begin\n  session[:a]\nensure\n  bounce\nend",
    "begin\n  nil\nrescue => auth_err\n  bounce\nend",
    "begin\n  nil\nrescue AuthError\n  bounce\nend",
    "begin\n  x = session[:a]\nrescue => e\n  bounce\nend",
    "session[:a]\nrescue => e\n  bounce",
    "session[:a]\nrescue StandardError\n  nil\nelse\n  bounce",
    "[1].each do |i|\n  session[:a]\nrescue => e\n  bounce\nend",
    "begin\n  begin\n    session[:a]\n  rescue => e\n    bounce\n  end\nrescue => e2\n  nil\nend",
]
I3_SOFT = [
    "begin\n  params[:a]\nrescue => e\n  bounce\nend",
    "begin\n  params[:a]\nrescue StandardError\n  nil\nelse\n  bounce\nend",
    "begin\n  params[:a]\nensure\n  bounce\nend",
    "params[:a]\nrescue => e\n  bounce",
    "[1].each do |i|\n  params[:a]\nrescue => e\n  bounce\nend",
]


@pytest.mark.parametrize("body", I3_HARD)
def test_r2_begin_body_encloses_rescue_else_and_ensure(tmp_path, body):
    assert cb_state(tmp_path, body).state == UNKNOWN, body


@pytest.mark.parametrize("body", I3_SOFT)
def test_r2_harmless_begin_forms_stay_soft(tmp_path, body):
    assert cb_state(tmp_path, body).state == UNPROTECTED, body


# =====================================================================================================
# Fix round 3: variables are only real variables (A1), aliases are graph edges (A2), README (A3),
# no ids of temporaries (A4), walkers visit method defaults (A5)
# =====================================================================================================
def _pred(read):
    return f"  def other_ok?\n    {read}\n  end\n  def other\n    {read}\n  end\n"


A1_SHAPES = [
    "y = other_ok?\nbounce unless y",
    "a = other_ok?\nb = a\nbounce unless b",
    "[1].each { |i, x = other_ok?| bounce unless x }",
    "->(x = other_ok?) { bounce unless x }.call",
    "@y = other_ok?\nbounce unless @y",
    "y = self.other_ok?\nbounce unless y",
    "y = send(:other_ok?)\nbounce unless y",
    "h = {}\nh[:a] = other_ok?\nbounce unless h[:a]",
    "h[:a] = other_ok?\nbounce unless h[:a]",
    "y ||= other_ok?\nbounce unless y",
    "y = other\nbounce unless y",
    "a = other_ok?\nb = a\nc = b\nbounce unless c",
    "a = [other_ok?]\nb = a\nbounce unless b.first",
    "l = ->(x = other_ok?) { x }\nbounce unless l.call",
]


@pytest.mark.parametrize("body", A1_SHAPES)
def test_r3_a_call_stored_in_a_variable_is_still_followed(tmp_path, body):
    assert cb_state(tmp_path, body, extra=_pred("session[:a]")).state == UNKNOWN, body


@pytest.mark.parametrize("body", A1_SHAPES)
def test_r3_the_same_shapes_stay_soft_when_the_predicate_is_harmless(tmp_path, body):
    assert cb_state(tmp_path, body, extra=_pred("params[:page]")).state == UNPROTECTED, body


def test_r3_a_local_named_like_a_project_method(tmp_path):
    hard = "  def x\n    foo = other\n    foo\n  end\n  def other\n    session[:a]\n  end\n  def foo\n    params[:page]\n  end\n"
    soft = "  def x\n    foo = other\n    foo\n  end\n  def other\n    params[:page]\n  end\n  def foo\n    params[:page]\n  end\n"
    assert cb_state(tmp_path, "bounce unless x", extra=hard).state == UNKNOWN
    assert cb_state(tmp_path, "bounce unless x", extra=soft, sub="s").state == UNPROTECTED


def test_r3_a_name_that_is_both_a_variable_and_a_method_follows_both(tmp_path):
    hard_method = "  def foo\n    session[:a]\n  end\n"
    soft_method = "  def foo\n    params[:page]\n  end\n"
    body = "self.foo = params[:p]\nbounce unless foo"
    assert cb_state(tmp_path, body, extra=hard_method).state == UNKNOWN
    assert cb_state(tmp_path, body, extra=soft_method, sub="s").state == UNPROTECTED
    body2 = "self.foo = session[:p]\nbounce unless foo"
    assert cb_state(tmp_path, body2, extra=soft_method, sub="t").state == UNKNOWN
    body3 = "items.push(params[:p])\nbounce unless items.any?"
    assert cb_state(tmp_path, body3, extra="  def items\n    session[:a]\n  end\n", sub="u").state == UNKNOWN


def test_r3_a_call_that_is_not_a_variable_is_not_a_key(tmp_path):
    from languages.ruby.engine.frontend import parse_source
    f = parse_source("def m\n  y = other_ok?\n  [1].each { |i, x = pred2?| x }\n  b = y\nend\n", "a.rb")
    out, _, alias = deny._assignments(f.top_methods[0].body)
    assert set(out) == {"y", "i", "x", "b"}
    assert "other_ok?" not in out and "pred2?" not in out
    assert alias == {"y": ["b"]} or {k: set(v) for k, v in alias.items()} == {"y": {"b"}}


# -- A2: aliases are edges, linear work ----------------------------------------------------------------------
A2_ALIASES = [
    ("a = []\nb = a\nb << session[:x]\nbounce if a.any?", UNKNOWN),
    ("a = []\nb = a\na << session[:x]\nbounce if b.any?", UNKNOWN),
    ("a = []\nb = a\nb << params[:x]\nbounce if a.any?", UNPROTECTED),
    ("a = []\nb = a\na << params[:x]\nbounce if b.any?", UNPROTECTED),
    ("a = []\nb = a\nc = b\nc << session[:x]\nbounce if a.any?", UNKNOWN),
    ("a = b\nb = a\nb = session[:x]\nbounce unless a", UNKNOWN),
    ("a = b\nb = a\nb = params[:x]\nbounce unless a", UNPROTECTED),
]


@pytest.mark.parametrize("body, state", A2_ALIASES)
def test_r3_alias_edges_work_in_both_directions(tmp_path, body, state):
    assert cb_state(tmp_path, body).state == state, body


def _graph(tmp_path, body):
    from languages.ruby.engine.frontend import parse_source
    f = parse_source("def cb\n" + textwrap.indent(body, "  ") + "\nend\n", "a.rb")
    stmts = f.top_methods[0].body
    run = _run_for(tmp_path)
    deny._Run.evals = 0
    run.verdict(stmts)
    out, _, alias = deny._assignments(stmts)
    edges = sum(len(v) for v in run._g_edges.values())
    size = sum(len(v) for v in out.values()) + sum(len(v) for v in alias.values())
    return deny._Run.evals, edges, size


def _copy_chain(n, source):
    return "\n".join([f"v0 = {source}"] + [f"v{i} = v{i - 1}" for i in range(1, n)] + [f"bounce unless v{n - 1}"])


@pytest.mark.parametrize("source, state", [("session[:a]", UNKNOWN), ("params[:a]", UNPROTECTED)])
def test_r3_copy_chain_work_is_linear(tmp_path, source, state):
    got = {}
    for n in (300, 600, 1200):
        got[n] = _graph(tmp_path / f"n{n}", _copy_chain(n, source))
        assert cb_state(tmp_path / f"s{n}", _copy_chain(n, source)).state == state, n
    for i in range(3):
        assert got[1200][i] < 6 * got[300][i], got
        assert got[600][i] < 3 * got[300][i], got
    assert got[1200][0] < 10 * 1200 and got[1200][1] < 4 * 1200 and got[1200][2] < 6 * 1200, got


def _fan_in(n, hard):
    lines = [f"a{i} = " + ("session[:a]" if hard and i == n // 2 else "params[:a]") for i in range(n)]
    return "\n".join(lines + [f"b = a{i}" for i in range(n)] + ["bounce unless b"])


def _fan_out(n, hard):
    lines = ["a = " + ("session[:a]" if hard else "params[:a]")] + [f"b{i} = a" for i in range(n)]
    return "\n".join(lines + [f"bounce unless b{n - 1}"])


def _fan_out_store(n, hard):
    lines = ["a = []"] + [f"b{i} = a" for i in range(n)]
    return "\n".join(lines + [f"b{n - 1} << " + ("session[:x]" if hard else "params[:x]"), "bounce if a.any?"])


@pytest.mark.parametrize("make", [_fan_in, _fan_out, _fan_out_store])
@pytest.mark.parametrize("hard", [True, False])
def test_r3_fan_in_and_fan_out_are_linear(tmp_path, make, hard):
    got = {n: _graph(tmp_path / f"n{n}", make(n, hard)) for n in (150, 300, 600)}
    for i in range(3):
        assert got[600][i] < 3 * got[300][i] + 50, got
        assert got[300][i] < 3 * got[150][i] + 50, got
    assert got[600][0] < 10 * 600 and got[600][1] < 4 * 600 and got[600][2] < 6 * 600, got
    want = UNKNOWN if hard else UNPROTECTED
    assert cb_state(tmp_path / "s", make(600, hard)).state == want


def test_r3_alias_cycles_are_linear(tmp_path):
    n = 600
    body = "\n".join([f"v{i} = v{(i + 1) % n}" for i in range(n)] + ["v0 = session[:a]", f"bounce unless v{n // 2}"])
    evals, edges, size = _graph(tmp_path / "g", body)
    assert evals < 10 * n and edges < 8 * n and size < 6 * n, (evals, edges, size)
    assert cb_state(tmp_path / "s", body).state == UNKNOWN


# -- A4: no ids of temporary objects -------------------------------------------------------------------------------
def test_r3_bare_include_next_to_a_nested_eval_block_survives_colliding_ids(tmp_path, monkeypatch):
    from languages.ruby.engine import auth
    from test_rb_final_auth import AUTH_APP, SKIPPER
    init = ("ApplicationController.class_eval do\n  include Open\n  Other.class_eval do\n    helper_thing\n  end\nend\n")
    files = {"config/initializers/x.rb": init, "app/controllers/concerns/open.rb": SKIPPER}
    assert resolve(tmp_path / "a", app=AUTH_APP, ctrl=IDX, extra_files=files).state == UNKNOWN
    reset_cache()
    monkeypatch.setattr(auth, "id", lambda o: 0, raising=False)      # every object collides
    assert resolve(tmp_path / "b", app=AUTH_APP, ctrl=IDX, extra_files=files).state == UNKNOWN


def test_r3_helper_def_ids_keep_their_objects():
    from languages.ruby.engine.frontend import parse_source
    f = parse_source("helpers do\n  def h\n    1\n  end\nend\n", "a.rb")
    got = deny._helper_def_ids(list(f.top))
    assert got and all(isinstance(v, deny.Expr) and k == id(v) for k, v in got.items())


def test_r3_no_walker_holds_ids_of_temporaries():
    import re
    from languages.ruby.engine import auth
    src = Path(auth.__file__).read_text(encoding="utf-8")
    assert "inner_ids" not in src
    assert not re.search(r"id\(x\) in ", src)


# -- A5: walkers visit method defaults ---------------------------------------------------------------------------
SKIP_IN_DEFAULT = "x = ApplicationController.skip_before_action(:authenticate_user!)"


@pytest.mark.parametrize("init", [
    f"def patch({SKIP_IN_DEFAULT})\nend\n",
    f"def patch(x: ApplicationController.skip_before_action(:authenticate_user!))\nend\n",
    f"class Patcher\n  def go({SKIP_IN_DEFAULT})\n  end\nend\n",
    f"class Patcher\n  def self.go({SKIP_IN_DEFAULT})\n  end\nend\n",
    "def patch(x = ApplicationController.class_eval { skip_before_action :authenticate_user! })\nend\n",
])
def test_r3_a_skip_hidden_in_a_method_default_makes_the_route_unknown(tmp_path, init):
    from test_rb_final_auth import AUTH_APP
    a = resolve(tmp_path, app=AUTH_APP, ctrl=IDX, extra_files={"config/initializers/x.rb": init})
    assert a.state == UNKNOWN, init


@pytest.mark.parametrize("hook", ["included", "prepended", "extended", "inherited"])
def test_r3_a_skip_hidden_in_a_hook_default_makes_the_route_unknown(tmp_path, hook):
    from test_rb_final_auth import AUTH_APP
    mod = (f"module Open\n  extend ActiveSupport::Concern\n  def self.{hook}(b, x = b.skip_before_action(:authenticate_user!))\n"
           "  end\nend\n")
    a = resolve(tmp_path, app=AUTH_APP + "\n  include Open", ctrl=IDX, extra_files={"app/controllers/concerns/open.rb": mod})
    assert a.state == UNKNOWN


def test_r3_a_harmless_default_leaves_the_route_protected(tmp_path):
    from test_rb_final_auth import AUTH_APP
    init = "def patch(x = params[:a], y: 1)\nend\n"
    assert resolve(tmp_path, app=AUTH_APP, ctrl=IDX, extra_files={"config/initializers/x.rb": init}).state == PROTECTED


def test_r3_an_authenticator_only_in_a_default_never_protects(tmp_path):
    from test_rb_final_auth import AUTH_APP    # noqa: F401
    for i, sig in enumerate(("x = authenticate_user!", "x: authenticate_user!")):
        a = resolve(tmp_path / f"d{i}", app=f"  before_action :cb\n  def cb({sig})\n    1\n  end\n", ctrl=IDX)
        assert a.state not in (PROTECTED, ANONYMOUS)


def _file(src):
    from languages.ruby.engine.frontend import parse_source
    return parse_source(src, "a.rb")


def _names(stmts):
    return {e.name for s in deny.walk_stmts(stmts) for e in deny.stmt_exprs(s) if e.kind == "call"}


def test_r3_rack_and_route_walkers_see_method_defaults():
    from languages.ruby.engine import auth_rack, rails_routes
    f = _file("def a(x = hidden_one)\nend\nclass C\n  def b(y: hidden_two)\n  end\nend\n")
    assert {"hidden_one", "hidden_two"} <= _names(auth_rack._ir_stmts(f))
    seen = set()
    for body in rails_routes._all_bodies(f):
        rails_routes._visit_calls(body, lambda e: seen.add(e.name))
    assert {"hidden_one", "hidden_two"} <= seen


def test_r3_taint_and_constraint_walkers_see_method_defaults(tmp_path):
    from languages.ruby.engine import auth
    from languages.ruby.engine.project import get_project
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "a.rb").write_text(
        "class A\n  def establish(x = sign_in(User.first))\n    1\n  end\n"
        "  def pred(req = current_user)\n    true\n  end\nend\n", encoding="utf-8")
    reset_cache()
    project = get_project(tmp_path)
    assert auth._identity_taint(project, "A", "establish")
    assert auth._identity_reason(project, "A", project.find_method("A", "pred"), False, 0, frozenset())


def test_r3_a_define_method_in_a_default_makes_the_class_dynamic(tmp_path):
    from languages.ruby.engine.project import get_project
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "a.rb").write_text("class A\n  def m(x = define_method(:z) { 1 })\n  end\nend\n", encoding="utf-8")
    reset_cache()
    assert get_project(tmp_path).is_dynamic("A")


# =====================================================================================================
# Fix round 4: unrecognised assignments default to hard (B1), defaults that are not inert (B2)
# =====================================================================================================
B1_HARD = [
    ("(y, z), w = [other_ok?, 1], 2\nbounce unless y", ""),
    ("(y, z), w = [other_ok?, 1], 2\nbounce unless w", ""),
    ("*y, z = other_ok?, 1\nbounce unless y.first", ""),
    ("y, *z = 1, other_ok?\nbounce unless z.first", ""),
    ("y, (z, *w) = 1, [other_ok?]\nbounce unless w", ""),
    ("((y, z), w), v = [[other_ok?, 1], 2], 3\nbounce unless z", ""),
    ("a, b = 1, other_ok?\nbounce unless b", ""),
    ("self.foo, y = 1, other_ok?\nbounce unless y", ""),
    ("h = {}\nh[:a], y = 1, other_ok?\nbounce unless h[:a]", ""),
    ("for i, j in [other_ok?] do end\nbounce unless j", ""),
    ("bounce unless LIMIT_X", "  LIMIT_X = other_ok?\n"),
    ("bounce unless A::LIMIT", "  A::LIMIT = other_ok?\n"),
    ("bounce unless LIMIT_X.first", "  LIMIT_X, OTHER_X = [other_ok?], 2\n"),
    ("bounce unless Cfg::LIMIT_X", "  module Cfg\n    LIMIT_X = other_ok?\n  end\n"),
    ("bounce unless LIMIT_X", "  LIMIT_X ||= other_ok?\n"),
    ("bounce unless LIMIT_X", "  self.class.const_set(:LIMIT_X, other_ok?)\n"),
    ("bounce unless LIMIT_X", "  self.class.const_set(name_of_it, other_ok?)\n"),
]


@pytest.mark.parametrize("body, extra", B1_HARD)
def test_r4_unrecognised_or_distant_assignments_stay_unknown(tmp_path, body, extra):
    assert cb_state(tmp_path, body, extra=_pred("session[:a]") + extra).state == UNKNOWN, (body, extra)


B1_SOFT = [(b, e) for b, e in B1_HARD if "name_of_it" not in e]


@pytest.mark.parametrize("body, extra", B1_SOFT)
def test_r4_the_same_shapes_stay_soft_with_a_harmless_value(tmp_path, body, extra):
    assert cb_state(tmp_path, body, extra=_pred("params[:page]") + extra).state == UNPROTECTED, (body, extra)


@pytest.mark.parametrize("body, extra", [
    ("bounce if params[:n].to_i > MAX", "  MAX = 5\n"),
    ("MAX = 5\nbounce if params[:n].to_i > MAX", ""),
    ("bounce if params[:n].to_i > Limits::MAX", "  module Limits\n    MAX = 5\n  end\n"),
    ("bounce if params[:n].to_i > Rack::MAX", ""),
    ("bounce if params[:n].is_a?(Integer)", ""),
])
def test_r4_literal_and_external_constants_stay_soft(tmp_path, body, extra):
    assert cb_state(tmp_path, body, extra=extra).state == UNPROTECTED


def test_r4_a_constant_assigned_in_another_file_is_followed(tmp_path):
    files = {"config/initializers/limits.rb": "LIMIT_X = session[:a]\n"}
    assert cb_state(tmp_path, "bounce unless LIMIT_X", extra_files=files).state == UNKNOWN
    files = {"config/initializers/limits.rb": "LIMIT_X = params[:a]\n"}
    assert cb_state(tmp_path / "s", "bounce unless LIMIT_X", extra_files=files).state == UNPROTECTED


def _ir_stmts_with_target(target):
    from languages.ruby.engine.ir import Expr, Stmt
    x = Expr("lvar", 2, value="x")
    return [Stmt("assign", 1, target=target, expr=Expr("call", 1, name="other_thing")),
            Stmt("if", 2, cond=x, negated=True, then=[Stmt("expr", 2, expr=Expr("call", 2, name="bounce"))])]


def test_r4_an_unknown_ir_target_kind_makes_the_method_opaque(tmp_path):
    from languages.ruby.engine.ir import Expr
    made_up = Expr("never_seen_before", 1, value="x")
    stmts = _ir_stmts_with_target(made_up)
    assert deny._assignments(stmts)[1] is True
    known = _ir_stmts_with_target(Expr("lvar", 1, value="x"))
    assert deny._assignments(known)[1] is False
    run = _run_for(tmp_path)
    v, rs = deny.classify_block(run.project, None, stmts)
    assert v == deny.UNKNOWN and not rs.soft
    v2, rs2 = deny.classify_block(run.project, None, known)
    assert v2 == deny.UNKNOWN and rs2.soft           # the same program with a recognised target stays soft


def test_r4_an_unknown_kind_nested_in_a_target_makes_the_method_opaque():
    from languages.ruby.engine.ir import Expr
    nested = Expr("array", 1, args=[Expr("array", 1, args=[Expr("lvar", 1, value="a"), Expr("never_seen_before", 1)]),
                                    Expr("lvar", 1, value="b")])
    assert deny._assignments(_ir_stmts_with_target(nested))[1] is True


def test_r4_targets_are_handled_by_one_recursive_function():
    from languages.ruby.engine.frontend import parse_source
    f = parse_source("def m\n  (y, z), w = [o, 1], 2\n  *s, t = o, 1\n  A::L, @i, $g, @@c = 1, 2, 3, 4\n"
                     "  h[:k], self.q = 1, 2\nend\n", "a.rb")
    out, opaque, _ = deny._assignments(f.top_methods[0].body)
    assert not opaque
    assert {"y", "z", "w", "s", "t", "A::L", "@i", "$g", "@@c", "h", "q", "@q"} <= set(out)
    assert all(out[n] for n in ("y", "z", "w", "s", "t"))      # every name in a nested / splat target gets the whole value


# -- B2: default values that are not inert -------------------------------------------------------------------------
SHOW = "  def index\n    @posts = 1\n  end\n  def show{sig}\n{body}  end\n"


def _show(sig="", body="    @post = 2\n"):
    return SHOW.format(sig=sig, body=body)


def _rails_ctrl(tmp_path, ctrl, action, app="", sub="a"):
    return resolve(tmp_path / sub, action=action, app=app, ctrl=ctrl)


def test_r4_action_defaults_that_are_not_pure_make_the_route_unknown(tmp_path):
    r40 = _show("(x = (redirect_to root_path unless session[:user_id]))")
    r42 = _show("(x = authenticate_user!)")
    assert _rails_ctrl(tmp_path, r40, "show", sub="a").state == UNKNOWN
    assert _rails_ctrl(tmp_path, r42, "show", sub="b").state == UNKNOWN
    assert _rails_ctrl(tmp_path, r40, "index", sub="c").state == UNPROTECTED
    assert _rails_ctrl(tmp_path, _show("(x = authorize!(:read, @post))"), "show", sub="d").state == UNKNOWN
    a = _rails_ctrl(tmp_path, r42, "show", sub="e")
    assert any("default" in r for r in a.reasons), a.reasons


def test_r4_body_forms_are_unchanged(tmp_path):
    b40 = _show(body="    return redirect_to(root_path) unless session[:user_id]\n    @post = 2\n")
    b42 = _show(body="    authenticate_user!\n    @post = 2\n")
    assert _rails_ctrl(tmp_path, b40, "show", sub="a").state == UNKNOWN
    assert _rails_ctrl(tmp_path, b42, "show", sub="b").state == UNKNOWN


@pytest.mark.parametrize("sig", ["(page = 1)", "(q = params[:q])", "(opts = {})", "(a = nil, b: 2)", "(s = 'x', t = :y)",
                                 "(n = params[:n].to_i)", "(list = [1, 2])"])
def test_r4_ordinary_defaults_change_nothing(tmp_path, sig):
    assert _rails_ctrl(tmp_path, _show(sig), "show", sub="a").state == UNPROTECTED
    ctrl = _show(sig, body="    authenticate_user!\n    @post = 2\n")
    assert _rails_ctrl(tmp_path, ctrl, "show", sub="b").state == UNKNOWN
    assert _rails_ctrl(tmp_path, _show(sig), "show", app="  before_action :authenticate_user!", sub="c").state == PROTECTED


def test_r4_an_impure_default_never_adds_protection_and_does_not_unprotect_a_protected_route(tmp_path):
    ctrl = _show("(x = authenticate_user!)")
    a = _rails_ctrl(tmp_path, ctrl, "show", app="  before_action :authenticate_user!")
    assert a.state == PROTECTED          # the real callback protects it; the default adds nothing and removes nothing


def test_r4_an_inline_guard_behind_an_impure_default_is_not_trusted(tmp_path):
    ctrl = _show("(x = (session[:user_id] = params[:u]))", body="    authenticate_user!\n    @post = 2\n")
    assert _rails_ctrl(tmp_path, ctrl, "show").state == UNKNOWN


def test_r4_sinatra_use_in_a_method_default_is_conditional_with_a_gap(tmp_path):
    src = (BASE + "class App < Sinatra::Base\n  def helper(x = use(Rack::Auth::Basic, 'R') { |u, p| u == 'a' && p == 'b' })\n"
           "  end\n  get '/a' do\n    'a'\n  end\nend\n")
    p, res = sin(tmp_path / "d", {"app.rb": src})
    assert res["/a"].state == UNKNOWN
    assert any("inside method helper" in g.reason for g in p.gaps)
    body = (BASE + "class App < Sinatra::Base\n  def helper\n    use(Rack::Auth::Basic, 'R') { |u, p| u == 'a' && p == 'b' }\n"
            "  end\n  get '/a' do\n    'a'\n  end\nend\n")
    p2, res2 = sin(tmp_path / "b", {"app.rb": body})
    assert res2["/a"].state == UNKNOWN


def test_r4_sinatra_route_block_defaults_that_are_not_pure(tmp_path):
    guarded = BASE + ("class App < Sinatra::Base\n  get '/a' do |x = (halt 401)|\n    'a'\n  end\n"
                      "  get '/b' do |q = params[:q]|\n    'b'\n  end\nend\n")
    p, res = sin(tmp_path / "a", {"app.rb": guarded})
    assert res["/a"].state == UNKNOWN
    assert res["/b"].state == UNPROTECTED


def test_r4_grape_route_block_defaults_that_are_not_pure(tmp_path):
    src = ("class API < Grape::API\n  get :a do |x = authenticate!|\n    'a'\n  end\n"
           "  get :b do |q = params[:q]|\n    'b'\n  end\nend\n")
    p, res = grp(tmp_path / "g", {"Gemfile": "gem 'grape'\n", "app/api.rb": src})
    assert res["/a"].state == UNKNOWN
    assert res["/b"].state == UNPROTECTED


def test_r4_classic_and_draw_walkers_report_a_gap_for_a_default(tmp_path):
    from languages.ruby.engine.project import get_project
    from languages.ruby.engine.rails_routes import rails_routes
    from languages.ruby.engine.sinatra_routes import _classic_enabled
    root = tmp_path / "c"
    (root / "config").mkdir(parents=True)
    (root / "config" / "routes.rb").write_text(
        "def hidden(x = draw(:extra))\nend\nRails.application.routes.draw do\n  get 'a', to: 'x#y'\nend\n", encoding="utf-8")
    (root / "lib").mkdir()
    (root / "lib" / "boot.rb").write_text("def boot(x = require('sinatra'))\nend\n", encoding="utf-8")
    reset_cache()
    p = get_project(root)
    rails_routes(p)
    assert any("default" in g.reason for g in p.gaps), [g.reason for g in p.gaps]
    reset_cache()
    p2 = get_project(root)
    assert _classic_enabled(p2) is True
    assert any("require 'sinatra'" in g.reason for g in p2.gaps)


# identity methods and helpers with a default that is not inert are not trusted
def test_r4_an_identity_method_with_an_impure_default_is_not_a_guard(tmp_path):
    app = ("  before_action :must_be_in\n  def must_be_in\n    redirect_to('/login') unless current_user\n  end\n"
           "  def current_user(x = (session[:user_id] = params[:u]))\n    @current_user ||= User.find_by(id: session[:user_id])\n  end\n")
    a = resolve(tmp_path / "a", app=app, ctrl=IDX)
    assert a.state not in (PROTECTED, ANONYMOUS)
    plain = app.replace("(x = (session[:user_id] = params[:u]))", "(x = params[:u])")
    b = resolve(tmp_path / "b", app=plain, ctrl=IDX)
    assert b.state == UNKNOWN             # a reader with a parameter is not a proven form


def test_r4_a_path_helper_with_an_impure_default_is_not_pure(tmp_path):
    run = _run_for(tmp_path, "class A\n  def go_path(x = (session[:u] = 1))\n    '/x'\n  end\n  def ok_path(x = 1)\n    '/y'\n  end\nend\n")
    assert run._helper_pure("go_path") is False
    assert run._helper_pure("ok_path") is True


# =====================================================================================================
# Fix round 5 (D2): names Ruby binds without an assignment statement. Frontend: they are locals, so a later read
# is an `lvar`. Engine: an lvar a condition reads is hard unless the engine recorded where its value comes from.
# =====================================================================================================
D2_RECORDED = [
    "/(?<who>.+)/ =~ other_ok?.to_s\nbounce unless who",
    "case other_ok?\nin {name:}\nend\nbounce unless name",
    "case other_ok?\nin {name: n}\nend\nbounce unless n",
    "case other_ok?\nin [a, *b]\nend\nbounce unless a",
    "case other_ok?\nin [a, *b]\nend\nbounce unless b",
    "case other_ok?\nin x\nend\nbounce unless x",
    "other_ok? => x\nbounce unless x",
    "other_ok? => {name:}\nbounce unless name",
    "other_ok? in {name:}\nbounce unless name",
    "case other_ok?\nin Integer => n\nend\nbounce unless n",
    "case other_ok?\nin {name: String => nm}\nend\nbounce unless nm",
    "case other_ok?\nin {name: String => nm} if nm\nend\nbounce unless nm",
    "case other_ok?\nin [*, 5, *post]\nend\nbounce unless post",
    "case other_ok?\nin {a: 1, **rest}\nend\nbounce unless rest",
    "begin\n  other_ok?\nrescue => e\nend\nbounce unless e",
    "begin\n  other_ok?\nrescue ArgumentError => e\nend\nbounce unless e",
    "->(a) { bounce unless a }.call(other_ok?)",
    "l = ->(a) { bounce unless a }\nl.call(other_ok?)",
    "l = ->(a) { bounce unless a }\nl.(other_ok?)",
    "l = ->(a) { bounce unless a }\nl[other_ok?]",
    "pr = proc { |a| bounce unless a }\npr.call(other_ok?)",
    "lm = lambda { |a| bounce unless a }\nlm.call(other_ok?)",
    "pn = Proc.new { |a| bounce unless a }\npn.call(other_ok?)",
    "->((a, b)) { bounce unless a }.call([other_ok?, 1])",
    "l = ->((a, b)) { bounce unless b }\nl.call([1, other_ok?])",
    "->(a, b: 1) { bounce unless b }.call(1, b: other_ok?)",
]


@pytest.mark.parametrize("body", D2_RECORDED)
def test_r5_a_name_bound_by_ruby_follows_its_value(tmp_path, body):
    assert cb_state(tmp_path, body, extra=_pred("session[:a]")).state == UNKNOWN, body


@pytest.mark.parametrize("body", D2_RECORDED)
def test_r5_the_same_forms_stay_soft_when_the_value_is_harmless(tmp_path, body):
    assert cb_state(tmp_path, body, extra=_pred("params[:page]")).state == UNPROTECTED, body


D2_UNTIED = [
    "l = ->(a) { bounce unless a }\n[1].each(&l)",
    "l = ->(a) { bounce unless a }\nl.curry.call(1)",
    "l = ->(a) { bounce unless a }\nfoo(l)",
    "->(a) { bounce unless a }",
    "pr = proc { |a| bounce unless a }\nother_call(&pr)",
]


@pytest.mark.parametrize("body", D2_UNTIED)
def test_r5_a_lambda_that_is_passed_around_has_unknown_parameters(tmp_path, body):
    """The arguments of its calls cannot be tied to it, so reading a parameter is hard even with a harmless predicate."""
    assert cb_state(tmp_path, body, extra=_pred("params[:page]")).state == UNKNOWN, body


def test_r5_a_pinned_value_binds_nothing(tmp_path):
    body = "case other_ok?\nin {name: ^limit}\nend\nbounce unless limit"
    # `limit` is a method here, not a local: it is followed as one
    soft = _pred("params[:page]") + "  def limit\n    params[:page]\n  end\n"
    hard = _pred("params[:page]") + "  def limit\n    session[:a]\n  end\n"
    assert cb_state(tmp_path, body, extra=soft).state == UNPROTECTED
    assert cb_state(tmp_path, body, extra=hard, sub="h").state == UNKNOWN


def test_r5_a_regex_on_the_right_binds_nothing(tmp_path):
    body = "other_ok?.to_s =~ /(?<who>.+)/\nbounce unless who"
    assert cb_state(tmp_path, body, extra=_pred("params[:page]") + "  def who\n    params[:page]\n  end\n").state == UNPROTECTED
    assert cb_state(tmp_path, body, extra=_pred("params[:page]") + "  def who\n    session[:a]\n  end\n", sub="h").state == UNKNOWN


def test_r5_option_lambda_parameters_are_the_frameworks(tmp_path):
    """A plain parameter of an option lambda is recorded as supplied by the framework: harmless stays soft."""
    for opt in ("if: ->(c) { c.params[:a] }", "if: lambda { |c| c.params[:a] }", "unless: proc { |c| params[:a] }"):
        assert macro_state(tmp_path, f"  before_action :set_locale, {opt}\n").state == UNPROTECTED, opt


def _project_for(tmp_path):
    from languages.ruby.engine.project import get_project
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "a.rb").write_text("class A\nend\n", encoding="utf-8")
    reset_cache()
    return get_project(tmp_path)


def test_r5_unrecorded_local_is_hard_in_strict_and_in_lenient_mode(tmp_path):
    """Made-up IR: a name that something binds but nothing records. Whatever form binds it, reading it is hard."""
    from languages.ruby.engine.ir import Expr, Stmt
    p = _project_for(tmp_path)
    ghost = Expr("lvar", 2, value="ghost")

    def bounce(*args):
        return Expr("call", 3, name="bounce", args=list(args))

    def soft(stmts):
        v, rs = deny.classify_block(p, None, stmts)
        return v == deny.UNKNOWN and bool(getattr(rs, "soft", False))

    # strict: an enclosing condition reads the name
    assert not soft([Stmt("if", 2, cond=ghost, then=[Stmt("expr", 3, expr=bounce())])])
    # lenient: the unresolved call's own argument reads the name
    assert not soft([Stmt("expr", 3, expr=bounce(ghost))])
    # control: the same shapes with the name recorded (assigned from a harmless value) stay soft
    rec = Stmt("assign", 1, target=Expr("lvar", 1, value="ghost"), expr=Expr("int", 1, value=1))
    assert soft([rec, Stmt("if", 2, cond=ghost, then=[Stmt("expr", 3, expr=bounce())])])
    assert soft([rec, Stmt("expr", 3, expr=bounce(ghost))])


def test_r5_a_pattern_form_the_frontend_never_saw_still_records_its_names(tmp_path):
    """A made-up pattern node wrapping a binder: every lvar in a pattern (outside a pin or a guard) is recorded."""
    from languages.ruby.engine.ir import Expr, Stmt
    pat = Expr("other", 1, value="future_pattern", args=[Expr("lvar", 1, value="n")])
    pin = Expr("other", 1, value="variable_reference_pattern", args=[Expr("lvar", 1, value="pinned")])
    guard = Expr("other", 1, value="if_guard", args=[Expr("lvar", 1, value="g")])
    clause = Stmt("if", 1, cond=Expr("array", 1, value="in", args=[pat, pin, guard]))
    case = Stmt("case", 1, expr=Expr("call", 1, name="subject"), then=[clause])
    got, opaque, _ = deny._assignments([case])
    assert not opaque and set(got) == {"n"} and got["n"][0].name == "subject"


# =====================================================================================================
# Fix round 5 (D3): clock defaults, constants and writes that cannot assign one, the opaque check in `_scan`
# =====================================================================================================
CLOCKS = ["Time.now", "Time.current", "Time.zone.now", "Date.today", "Date.current", "DateTime.now", "::Time.now"]


@pytest.mark.parametrize("clock", CLOCKS)
def test_r6_a_clock_default_is_an_ordinary_call_again(tmp_path, clock):
    """Round 6 removed the round 5 clock exception (it could be bypassed by redefining Time): a call as a default is
    not a pure read, whatever it is, so the result is the round 4 one."""
    ctrl = IDX + f"  def edit(t = {clock})\n    authenticate_user!\n  end\n"
    assert resolve(tmp_path, action="edit", app="", ctrl=ctrl).state == UNKNOWN
    reset_cache()
    ctrl = IDX + f"  def edit(t = {clock})\n    @x = 1\n  end\n"
    assert resolve(tmp_path / "b", action="edit", app="", ctrl=ctrl).state == UNKNOWN


@pytest.mark.parametrize("cls", ["Time", "Date", "DateTime"])
def test_r6_a_project_that_reopens_the_clock_class_is_not_trusted(tmp_path, cls):
    clock = {"Time": "Time.now", "Date": "Date.today", "DateTime": "DateTime.now"}[cls]
    reopened = f"class {cls}\n  def self.now\n    session[:user_id] = 1\n  end\nend\n"
    ctrl = IDX + f"  def edit(t = {clock})\n    authenticate_user!\n  end\n"
    got = resolve(tmp_path, action="edit", app="", ctrl=ctrl, extra_files={"lib/ext.rb": reopened}).state
    assert got == UNKNOWN


def test_r6_clock_defaults_in_sinatra_and_grape_route_blocks_are_unknown(tmp_path):
    src = (BASE + "class App < Sinatra::Base\n  get '/a' do |t = Time.now|\n    halt 401 unless session[:uid]\n    'a'\n  end\nend\n")
    _, res = sin(tmp_path / "s", {"app.rb": src})
    assert res["/a"].state == UNKNOWN
    gsrc = "class API < Grape::API\n  get :a do |t = Date.today|\n    authenticate!\n    1\n  end\nend\n"
    _, gres = grp(tmp_path / "g", {"Gemfile": "gem 'grape'\n", "app/api.rb": gsrc})
    assert gres["/a"].state == UNKNOWN


CONST_BODY = "bounce if params[:n].to_i > MAX"


def _const_extra(more=""):
    return f"  MAX = 5\n{more}"


@pytest.mark.parametrize("write", ["self[:k] = 1", "h[:a] = 1", "foo.bar = 1", "@a = 1", "@@a = 1", "$a = 1",
                                   "x, y = 1, 2", "a[0], b = 1, 2", "self.class.foo = 1", "foo().bar = 1",
                                   "self[:k], z = 1, 2", "[1][0] = 2"])
def test_r5_a_write_that_cannot_assign_a_constant_leaves_constants_soft(tmp_path, write):
    extra = _const_extra(f"  def other_work\n    {write}\n  end\n")
    assert cb_state(tmp_path, CONST_BODY, extra=extra).state == UNPROTECTED, write


@pytest.mark.parametrize("write", ["OTHER = 1", "Foo::OTHER = 1", "OTHER ||= 1", "A, OTHER = 1, 2",
                                   "(A, (B, OTHER)), C = [1, [2, 3]], 4", "const_set(:OTHER, 1)", "const_set(name, 1)",
                                   "Object.const_set(:OTHER, 1)", "Object.send(:const_set, :OTHER, 1)"])
def test_r5_a_constant_write_the_engine_understands_does_not_touch_other_constants(tmp_path, write):
    extra = _const_extra(f"  def other_work\n    {write}\n  end\n")
    assert cb_state(tmp_path, CONST_BODY, extra=extra).state == UNPROTECTED, write


@pytest.mark.parametrize("write", ["eval('OTHER = 1')", "Object.class_eval('OTHER = 1')", "instance_eval(code)",
                                   "Module.new.module_eval(code)", "self.class::OTHER = 1", "Foo.bar::OTHER = 1"])
def test_r5_a_write_the_engine_cannot_read_keeps_every_constant_hard(tmp_path, write):
    """A string evaluated as code, or a constant reached through an expression, could assign any constant."""
    extra = _const_extra(f"  def other_work\n    {write}\n  end\n")
    assert cb_state(tmp_path, CONST_BODY, extra=extra).state == UNKNOWN, write


def test_r5_a_block_eval_is_not_a_string_eval(tmp_path):
    extra = _const_extra("  def other_work\n    instance_eval { @a = 1 }\n  end\n")
    assert cb_state(tmp_path, CONST_BODY, extra=extra).state == UNPROTECTED


@pytest.mark.parametrize("call", ["Object.send(:const_set, :MAX, other_ok?)", "Object.public_send(:const_set, :MAX, other_ok?)",
                                  "Object.__send__(:const_set, :MAX, other_ok?)", "const_set(:MAX, other_ok?)",
                                  "const_set(name, other_ok?)", "Object.send(:const_set, name, other_ok?)"])
def test_r5_const_set_is_followed_with_its_value(tmp_path, call):
    hard = _const_extra(f"  def other_work\n    {call}\n  end\n") + _pred("session[:a]")
    soft = _const_extra(f"  def other_work\n    {call}\n  end\n") + _pred("params[:page]")
    assert cb_state(tmp_path, CONST_BODY, extra=hard).state == UNKNOWN, call
    assert cb_state(tmp_path, CONST_BODY, extra=soft, sub="s").state == UNPROTECTED, call


def test_r5_an_unknown_assignment_target_keeps_every_constant_hard(tmp_path):
    """Made-up IR: a write through a target kind nobody knows could be anything, a constant included."""
    from languages.ruby.engine.ir import Expr, Stmt
    p = _project_for(tmp_path)
    p.files["a.rb"].top.append(Stmt("assign", 9, target=Expr("brand_new_target", 9), expr=Expr("int", 9, value=1)))
    p.files["a.rb"].top.append(Stmt("assign", 10, target=Expr("const", 10, value="MAX"), expr=Expr("int", 10, value=5)))
    p.cache.pop("deny_consts", None)
    assert deny._const_assignments(p)[1] is True
    p2 = _project_for(tmp_path / "b")
    p2.files["a.rb"].top.append(Stmt("assign", 9, target=Expr("call", 9, name="[]", receiver=Expr("self", 9),
                                                              args=[Expr("sym", 9, value="k")]), expr=Expr("int", 9, value=1)))
    p2.cache.pop("deny_consts", None)
    assert deny._const_assignments(p2)[1] is False


def test_r5_the_opaque_check_in_scan_is_reachable_and_tested(tmp_path):
    """A method with a write the engine does not understand, reading a name that is a plain call (a binding form the
    frontend never registered as a local). Without the check in `_scan` the read would be followed as a method that
    does not exist and the answer would be soft."""
    from languages.ruby.engine.ir import Expr, Stmt
    p = _project_for(tmp_path)
    opaque_write = Stmt("assign", 1, target=Expr("brand_new_target", 1), expr=Expr("int", 1, value=1))
    cond = Stmt("if", 2, cond=Expr("call", 2, name="ghost"), then=[Stmt("expr", 3, expr=Expr("call", 3, name="bounce"))])
    v, rs = deny.classify_block(p, None, [opaque_write, cond])
    assert v == deny.UNKNOWN and not getattr(rs, "soft", False)
    # the same method without the opaque write: `ghost` is an unknown method, nothing auth-like: soft
    v2, rs2 = deny.classify_block(p, None, [cond])
    assert v2 == deny.UNKNOWN and getattr(rs2, "soft", False)
    # the same, read as the unresolved call's own argument (lenient)
    arg = Stmt("expr", 3, expr=Expr("call", 3, name="bounce", args=[Expr("call", 3, name="ghost")]))
    v3, rs3 = deny.classify_block(p, None, [opaque_write, arg])
    assert v3 == deny.UNKNOWN and not getattr(rs3, "soft", False)


# =====================================================================================================
# Round 6 (E3): dispatch on a class or module, and the match globals
# =====================================================================================================
@pytest.mark.parametrize("write", ["m = :const_set\n    Object.send(m, :OTHER, 1)",
                                   "Object.method(:const_set).call(:OTHER, 1)",
                                   "method(:const_set).call(:OTHER, 1)",
                                   "Object.public_send(name, :OTHER, 1)",
                                   "self.class.send(name, :OTHER, 1)",
                                   "klass.__send__(meth, :OTHER, 1)"])
def test_r6_non_literal_dispatch_on_a_class_or_a_const_set_method_makes_every_constant_hard(tmp_path, write):
    extra = _const_extra(f"  def other_work\n    {write}\n  end\n")
    assert cb_state(tmp_path, CONST_BODY, extra=extra).state == UNKNOWN, write


@pytest.mark.parametrize("write", ["Object.send(:to_s)", "obj.send(:foo, 1)", "Object.method(:name).call"])
def test_r6_literal_dispatch_leaves_constants_soft(tmp_path, write):
    extra = _const_extra(f"  def other_work\n    {write}\n  end\n")
    assert cb_state(tmp_path, CONST_BODY, extra=extra).state == UNPROTECTED, write


@pytest.mark.parametrize("cond", ["$1", "$~", "$&", "Regexp.last_match", "Regexp.last_match(1)", "$~[:who]"])
def test_r6_match_globals_in_a_condition_are_hard_without_a_recorded_value(tmp_path, cond):
    assert cb_state(tmp_path, f"bounce if {cond}").state == UNKNOWN


def test_r6_a_harmless_condition_next_to_match_globals_stays_soft(tmp_path):
    assert cb_state(tmp_path, "bounce if params[:n].to_i > 3").state == UNPROTECTED
