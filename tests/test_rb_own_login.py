"""A project's own login (`@user` set from the session by an earlier callback, then `if @user ... else redirect`) and what
has to be ruled out first: changes that cannot reach a controller, an assignment inside a condition, and earlier
callbacks that only read. Every open twin has to stay away from PROTECTED."""
import textwrap

import pytest
from test_rb_auth_rails import IDX, resolve
from test_rb_proven_forms import GUARDED, defm

from languages.ruby.engine.auth import PROTECTED, UNKNOWN, UNPROTECTED
from languages.ruby.engine.project import get_project, reset_cache
from languages.ruby.engine.proven import Forms

INIT = "config/initializers/x.rb"


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


def auth(tmp_path, app=GUARDED, ctrl=IDX, action="index", **kw):
    reset_cache()
    return resolve(tmp_path, action, app=app, ctrl=ctrl, **kw)


def state(tmp_path, app=GUARDED, files=None, **kw):
    return auth(tmp_path, app, extra_files=files, **kw).state


# -- step 3: only changes that can reach a controller ------------------------------------------------------------------------
CB = "module Cb\n  extend ActiveSupport::Concern\n  included do\n    skip_before_action :authenticate_user!\n  end\nend\n"
PAGES = """ActiveSupport.on_load(:action_controller) do
  module ActionController::Caching::Pages
    class PageCache
      module WritePatch
        def write(...)
          super
        rescue Errno::ENAMETOOLONG
          nil
        end
      end
      prepend WritePatch
      class UnsafePath < StandardError; end
      def cache_file(path, extension)
        path + extension
      end
    end
  end
end
"""


@pytest.mark.parametrize("text", [
    "ActiveSupport.on_load(:active_record) do\n  prepend functions\nend\n",
    "ActiveSupport.on_load(:active_record) do\n  f = Module.new\n  ActiveSupport.on_load(:active_record_sqlite3adapter) { prepend f }\nend\n",
    "ActiveSupport.on_load(:active_job) { include Cb }\n",
    "class Fetch\n  def x(list)\n    list.prepend('a').include?(:b)\n    @name.prepend('https://')\n    [1].prepend(2)\n  end\nend\n",
    PAGES,
], ids=["active-record", "nested-hook", "job", "text-and-lists", "page-cache"])
def test_a_change_that_cannot_reach_a_controller_is_harmless(tmp_path, text):
    assert state(tmp_path, files={INIT: text, "lib/cb.rb": CB}) == PROTECTED


@pytest.mark.parametrize("text", [
    "ActiveSupport.on_load(:action_controller) { include Cb }\n",
    "ActiveSupport.on_load(:action_controller_base) { prepend chosen }\n",
    "ActiveSupport.on_load(:active_record) do\n  ApplicationController.include Cb\nend\n",
    "ActiveSupport.on_load(:active_record) do\n  ActiveSupport.on_load(:action_controller) { include Cb }\nend\n",
    "ActiveSupport.on_load(:active_record) do\n  ApplicationController.skip_before_action :authenticate_user!\nend\n",
    "ActiveSupport.on_load(:active_record) do\n  [ApplicationController].each { |c| c.include Cb }\nend\n",
    "ActiveSupport.on_load(:active_record, yield: true) { include Cb }\n",
    "ActiveSupport.on_load(:active_record, run_once: true) { |b| ApplicationController.include Cb }\n",
    "ActiveSupport.on_load(hook) { include Cb }\n", "ActiveSupport.on_load(:my_gem) { include Cb }\n",
    "ActiveSupport.on_load(:active_record) { class ::ApplicationController\n  include Cb\nend }\n",
    "ApplicationController.include(chosen)\n", "ApplicationController.class_eval { include chosen }\n",
    PAGES.replace("class PageCache", "class Other"),
    PAGES.replace("      prepend WritePatch\n", "      ActionController::Base.prepend WritePatch\n"),
    PAGES.replace("      prepend WritePatch\n", "      ApplicationController.include Cb\n"),
    PAGES.replace("    class PageCache", "    def caches_page(*)\n    end\n    class PageCache"),
    PAGES.replace("    class PageCache", "    include Cb\n    class PageCache"),
    PAGES.replace("path + extension", "@controller.sign_in(User.first)"),
    PAGES.replace("path + extension", "session[:user_id] = 1"),
    PAGES.replace("ActionController::Caching::Pages", "ActionController::Base"),
    PAGES.replace("ActionController::Caching::Pages", "ActionController::Caching"),
    PAGES + "ActiveSupport.on_load(:action_controller) { include Cb }\n",
    PAGES.replace("  module ActionController::Caching::Pages", "  include Cb\n  module ActionController::Caching::Pages"),
], ids=lambda v: None)
def test_a_change_that_may_reach_a_controller_is_unknown(tmp_path, text):
    assert state(tmp_path, files={INIT: text, "lib/cb.rb": CB}) == UNKNOWN


# -- step 4: an assignment inside a condition -----------------------------------------------------------------------------
LOAD = """if session[:u] && (user = User.find_by(session_token: session[:u].to_s))
  user.touch_seen
end
if user&.active?
  @user = user
end"""


def loaded(tmp_path, body, files=None, first="  before_action :load_user\n", params=""):
    app = first + GUARDED + defm("load_user" + params, body)
    return state(tmp_path, app, files={"app/models/user.rb": "class User < ActiveRecord::Base\nend\n", **(files or {})})


@pytest.mark.parametrize("body", [
    LOAD,
    LOAD.replace("&& (", "and ("),
    "if (user = User.find_by(id: session[:u]))\n  @user = user\nend",
    "if session[:u]\n  user = User.find_by(id: session[:u])\n  @user = user if user\nend",
    "user = nil\nuser = User.find_by(id: session[:u]) if session[:u]\n@user = user",
    "other = (user = User.find_by(id: session[:u]))\n@user = other",
], ids=["and-find", "word-and", "bare-if", "statement", "nil-first", "chain"])
def test_a_local_that_only_holds_a_trusted_user_is_harmless(tmp_path, body):
    assert loaded(tmp_path, body) == PROTECTED


@pytest.mark.parametrize("old,new", [
    ("session[:u].to_s", "params[:u].to_s"), ("session[:u].to_s", "cookies[:u]"), ("session[:u].to_s", "user_key"),
    ("(user = User.find_by(session_token: session[:u].to_s))", "(user = User.find_by(session_token: session[:u].to_s) || User.first)"),
    ("(user = User", "(user = params[:x] ? User.first : User"),
    ("if user&.", "user = User.find(params[:id]) if params[:id]\nif user&."),
    ("if user&.", "(user = User.find(params[:id])) if params[:id]\nif user&."),
    ("if user&.", "user, x = User.find(params[:id]), 1\nif user&."),
    ("if user&.", "[User.first].each { |user| @user = user }\nif user&."),
    ("if user&.", "begin\n  x\nrescue => user\nend\nif user&."),
    ("if user&.", "eval(params[:x])\nif user&."),
    ("user.touch_seen", "user.replace(User.first)"), ("@user = user", "@user = user.manager"),
    ("@user = user", "@user = user || User.first"), ("@user = user", "@user = person"),
    ("@user = user", "@user, x = user, 1"),
], ids=lambda v: v[:30])
def test_a_local_that_may_hold_another_user_is_unknown(tmp_path, old, new):
    body = LOAD.replace(old, new, 1)
    assert body != LOAD
    assert loaded(tmp_path, body) == UNKNOWN


def test_a_name_read_before_its_assignment_is_a_method(tmp_path):
    # Ruby decides by the order of the text: the first `user` here calls a method
    assert loaded(tmp_path, "@user = user if (user = User.find(session[:u]))") == UNKNOWN


def test_a_parameter_is_no_trusted_local(tmp_path):
    body = "user = User.find_by(id: session[:u]) if session[:u]\n@user = user"
    assert loaded(tmp_path, body, params="(user = User.first)") == UNKNOWN
    call = "  before_action { load_user(User.find(params[:id])) }\n"
    assert loaded(tmp_path / "arg", body, first=call, params="(user)") == UNKNOWN


def test_a_name_assigned_in_a_condition_is_a_local_not_a_method(tmp_path):
    files = {"app/controllers/concerns/u.rb": "module U\n  def user\n    sign_in User.first\n  end\nend\n"}
    assert loaded(tmp_path, LOAD, files) == PROTECTED


# -- step 5: earlier callbacks that only read, or remove ---------------------------------------------------------------------
def before(tmp_path, body, files=None):
    return state(tmp_path, "  before_action :first\n" + GUARDED + defm("first", body), files=files)


@pytest.mark.parametrize("body", [
    "request.env['exception_notifier.exception_data'] = { username: 1 }",
    "data = {}\ndata[:u] = @user.name unless @user.nil?\nrequest.env['exception_notifier.exception_data'] = data",
    "cookies.delete(:tag)", "cookies.delete(params[:c])", "cookies.delete(:tag, domain: :all)",
    "cookies.each do |key, _value|\n  next if key == 'a'\n  cookies.delete(key)\nend",
    "cookies.each { |key, _| logger.info(key) }",
], ids=["error-data", "error-data-local", "delete", "delete-any", "delete-options", "each-delete", "each-read"])
def test_an_earlier_callback_that_reads_or_removes_is_harmless(tmp_path, body):
    assert before(tmp_path, body) == PROTECTED


@pytest.mark.parametrize("body", [
    "request.env['warden'] = params[:w]", "request.env['rack.session'] = {}", "request.env['REMOTE_USER'] = params[:u]",
    "request.env['HTTP_COOKIE'] = params[:c]", "request.env['other.data'] = 1", "request.env[params[:k]] = params[:v]",
    "request.env['exception_notifier.exception_data'] = session", "env['exception_notifier.exception_data'] = self",
    "request.env['exception_notifier.exception_data'] = { s: session }",
    "request.env['exception_notifier.exception_data'] ||= sign_in(User.first)",
    "request.env.merge!('exception_notifier.exception_data' => 1)", "request.env.delete('x')",
    "cookies.delete(session)", "cookies.delete(:a) { session.replace(params) }", "session.delete(params[:k])",
    "cookies.each { |key, value| value.replace(params[:v]) }", "cookies.each { |pair| pair.last.replace(params[:v]) }",
    "cookies.each { |key, *rest| rest[0].replace(params[:v]) }",
    "cookies.each { |key, _| cookies[key] = params[:v] }", "cookies.each { |key, _| session[key] = 1 }",
    "cookies.each { |key, _| sign_in User.find(key) }", "cookies.each(&handler)", "cookies.each_with_object(self) { |a, b| b.x }",
    "cookies.map { |key, _| cookies[key] = 1 }", "session.each { |key, _| session[key] = params[key] }",
    "warden.each { |a, _| a }", "cookies.clear", "cookies.update(params)", "cookies.replace(params)",
], ids=lambda v: v[:42])
def test_an_earlier_callback_that_may_set_the_user_is_unknown(tmp_path, body):
    assert before(tmp_path, body) == UNKNOWN


# -- step 6: the project's own login check on `@user` -------------------------------------------------------------------------
SET = "@user = User.find_by(id: session[:user_id]) if session[:user_id]"
CHECK = """if @user
  true
else
  if request.get?
    session[:redirect_to] = request.original_fullpath if request.original_fullpath.to_json.bytesize <= 1_000
  end
  redirect_to '/login'
end"""
ROLE = """require_user
if @user
  if @user.moderator?
    true
  else
    flash[:error] = 'no'
    redirect_to '/'
  end
end"""
MODEL = {"app/models/user.rb": "class User < ActiveRecord::Base\nend\n"}


def own_app(check=CHECK, setter=SET, first="", more="", use="require_user"):
    return (first + "  before_action :load_user\n" + f"  before_action :{use}\n" + defm("load_user", setter)
            + defm("require_user", check) + more)


def own(tmp_path, check=CHECK, setter=SET, files=None, ctrl=IDX, action="index", **kw):
    return state(tmp_path, own_app(check, setter, **kw), files={**MODEL, **(files or {})}, ctrl=ctrl, action=action)


@pytest.mark.parametrize("check", [
    CHECK,
    "redirect_to '/login' unless @user",
    "redirect_to '/login' if !@user",
    "redirect_to '/login' if @user.nil?",
    "unless @user\n  flash[:error] = 'log in'\n  redirect_to '/login'\nend",
    "if @user\n  true\nelse\n  render plain: 'log in', status: 400\n  false\nend",
    "if @user.present?\n  true\nelse\n  head :unauthorized\nend",
    "if @user\n  @user.touch\nelse\n  session[:return_to] = request.fullpath\n  return redirect_to('/login')\nend",
], ids=["if-else", "unless", "not", "nil", "flash", "status-400", "present", "return"])
def test_the_projects_own_login_check_is_protected(tmp_path, check):
    assert own(tmp_path, check) == PROTECTED
    a = auth(tmp_path / "s", own_app(check), extra_files=MODEL)
    assert a.source.startswith("before_action require_user (")


def test_a_role_check_that_starts_with_the_login_check_is_protected(tmp_path):
    assert own(tmp_path, more=defm("require_mod", ROLE), use="require_mod") == PROTECTED


@pytest.mark.parametrize("setter", [
    SET, "@user = User.find_by(id: session[:user_id])", "@user ||= User.find_by_id(session[:uid].to_i)",
    "@user = User.find_by(id: cookies.signed[:uid])",
    LOAD.replace("user.touch_seen", "user.touch"),
    "return unless session[:u]\n@user = User.find_by(session_token: session[:u])",
    "if session[:u].present?\n  @user = User.find_by(session_token: session[:u])\nend",
    SET + "\n@user = nil if @user&.banned?",
], ids=["id-if", "id", "by-id", "signed", "token-in-condition", "token-after-return", "token-if", "then-nil"])
def test_a_user_from_the_session_is_trusted(tmp_path, setter):
    assert own(tmp_path, setter=setter) == PROTECTED


@pytest.mark.parametrize("setter", [
    "@user = User.find_by(session_token: session[:u])",                          # no session finds a user without a token
    "@user = User.find_by(session_token: session[:u].to_s)",
    "@user = User.find_by(session_token: session[:u]) if session[:other]",
    "@user = User.find_by(session_token: session[:u]) unless session[:u]",
    "if session[:u] || params[:x]\n  @user = User.find_by(session_token: session[:u])\nend",
    "if session[:u]\n  x\nelse\n  @user = User.find_by(session_token: session[:u])\nend",
    "if params[:x] && (u = User.find_by(session_token: session[:u]))\n  @user = u\nend",
    "u = User.find_by(session_token: session[:u]) if session[:u]\nu = User.find_by(session_token: session[:v])\n@user = u",
    "@user = User.find_by(email: session[:email]) if session[:email]",           # an address the caller typed before
    "@user = User.find_by(token: params[:token])", "@user = User.find_by(id: params[:id])",
    "@user = User.find_by(id: cookies[:id])", "@user = User.first", "@user = User.new", "@user = true",
    "@user = User.find_by(id: session[:user_id]) || User.guest", "@user = User.guest unless session[:user_id]",
    "@user = Missing.find_by(id: session[:user_id])", "@user = current_account", "@user = params[:u]",
    "instance_variable_set(:@user, User.first)", "@user = User.authenticate(params[:u], params[:p])",
    "@user, x = User.find_by(id: session[:user_id]), 1",
], ids=lambda v: v[:46])
def test_a_user_from_anywhere_else_is_unknown(tmp_path, setter):
    assert own(tmp_path, setter=setter) == UNKNOWN


OPEN_CHECKS = [
    "if @user\n  true\nelse\n  false\nend", "if @user\n  redirect_to '/'\nelse\n  true\nend", "redirect_to '/' if @user",
    CHECK.replace("redirect_to '/login'", "redirect_to '/login' if request.get?"),
    CHECK.replace("  if request.get?", "  return if request.get?\n  if request.get?"),
    CHECK.replace("  if request.get?", "  return true\n  if request.get?"),
    CHECK.replace("redirect_to '/login'", "flash[:error] = 'x'"),
    CHECK.replace("redirect_to '/login'", "render plain: 'hi'"),
    CHECK.replace("redirect_to '/login'", "render plain: 'hi', status: 200"),
    CHECK.replace("redirect_to '/login'", "head :ok"),
    CHECK.replace("redirect_to '/login'", "head code"),
    CHECK.replace("session[:redirect_to] = request.original_fullpath", "session[:user_id] = params[:id]"),
    CHECK.replace("session[:redirect_to] = request.original_fullpath", "session[:u] = request.original_fullpath"),
    CHECK.replace("session[:redirect_to] = request.original_fullpath", "session[:redirect_to] = sign_in(User.first)"),
    CHECK.replace("if request.get?", "if skip_login?"),
    CHECK.replace("  redirect_to '/login'", "  open_up\n  redirect_to '/login'"),
    CHECK.replace("  redirect_to '/login'", "  redirect_to '/login'\n  self.response_body = nil"),
    CHECK.replace("  redirect_to '/login'", "  [1].each { return }\n  redirect_to '/login'"),
    CHECK + "\nself.response_body = nil", CHECK + "\nif @user\n  1\nelse\n  self.response_body = nil\nend",
    CHECK + "\nunless @user\n  self.response_body = nil\nend", CHECK + "\nif @other\n  self.response_body = nil\nend",
    "@user = User.first\n" + CHECK, "return if params[:x]\n" + CHECK,
    CHECK.replace("if @user", "if @user || params[:x]", 1), CHECK.replace("if @user", "if @user || true", 1),
    CHECK.replace("if @user", "if @post", 1), CHECK.replace("if @user", "if @user.nil?", 1),
    CHECK.replace("if @user", "if params[:user]", 1), CHECK.replace("if @user", "if @user&.active? || x", 1),
    CHECK.replace("if @user", "if @user = User.first", 1),
    "begin\n  redirect_to '/login' unless @user\nrescue\n  nil\nend",
    "if @user\n  true\nelsif params[:guest]\n  true\nelse\n  redirect_to '/login'\nend",
]


@pytest.mark.parametrize("check", OPEN_CHECKS, ids=[str(i) for i in range(len(OPEN_CHECKS))])
def test_a_check_that_may_let_someone_through_is_never_protected(tmp_path, check):
    assert own(tmp_path, check) != PROTECTED


@pytest.mark.parametrize("role", [
    ROLE.replace("require_user\n", ""), ROLE.replace("require_user\n", "require_user if params[:x]\n"),
    ROLE.replace("require_user\n", "other\n"), ROLE.replace("require_user\n", "require_user\nself.response_body = nil\n"),
    ROLE.replace("require_user\n", "require_user\nreset\n"), ROLE.replace("if @user\n", "unless @user\n"),
    "x\n" + ROLE, ROLE + "\nself.response_body = nil",
], ids=["no-check", "conditional", "other", "undo", "unread", "unless", "first", "after"])
def test_a_role_check_that_may_let_someone_through_is_never_protected(tmp_path, role):
    assert own(tmp_path, more=defm("require_mod", role), use="require_mod") != PROTECTED


@pytest.mark.parametrize("first,more", [
    ("  before_action :pick\n", defm("pick", "session[:user_id] = params[:id]")),
    ("  before_action :pick\n", defm("pick", "session[:u] = params[:u]")),          # any session or cookie write
    ("  before_action :pick\n", defm("pick", "cookies.signed[:u] = params[:u]")),
    ("  before_action :pick\n", defm("pick", "@user = User.find(params[:id])")),
    ("  before_action :pick\n", defm("pick", "sign_in User.first")),
    ("  before_action(if: :x) { @user = User.first }\n", ""),
    ("  before_action :load_account\n", ""),                                        # defined in a gem: cannot be read
    ("  around_action :load_account\n", ""),
    ("  attr_accessor :user\n  before_action { self.user = User.first }\n", ""),
], ids=["session", "session-key", "signed", "user", "sign-in", "block", "gem-callback", "gem-around", "writer"])
def test_earlier_code_that_may_choose_the_user_is_unknown(tmp_path, first, more):
    assert own(tmp_path, setter="@user = User.find_by(id: session[:u])", first=first, more=more) == UNKNOWN


def test_code_after_the_setter_and_before_the_check_counts(tmp_path):
    app = own_app().replace("  before_action :require_user\n", "  before_action :rss\n  before_action :require_user\n")
    app += defm("rss", "if !@user && params[:token].present?\n  @user = User.active.where(rss_token: params[:token]).first\nend")
    assert state(tmp_path, app, files=MODEL) == UNKNOWN


@pytest.mark.parametrize("files", [
    {INIT: "ApplicationController.prepend M\n", "lib/m.rb": "module M\n  def require_user\n    true\n  end\nend\n"},
    {INIT: "ApplicationController.prepend M\n", "lib/m.rb": "module M\n  def load_user\n    @user = User.first\n  end\nend\n"},
    {INIT: "ApplicationController.include Cb\n", "lib/cb.rb": CB},
    {"app/models/user.rb": "class User < ActiveRecord::Base\n  def self.find_by(*)\n    first\n  end\nend\n"},
    {INIT: "User.extend F\n", "lib/f.rb": "module F\n  def find_by(*)\n    first\n  end\nend\n"},
    {INIT: "User.singleton_class.class_eval \"def find_by(*); first; end\"\n"},
    {"lib/r.rb": "module R\n  def redirect_to(*)\n  end\nend\n"},
    {"app/models/user.rb": "class User < ActiveRecord::Base\n  def x(\nend\n"},
], ids=["check", "setter", "skip", "finder", "extended-finder", "string-finder", "redirect", "partial-model"])
def test_an_own_login_the_project_may_change_is_unknown(tmp_path, files):
    assert own(tmp_path, files=files) == UNKNOWN


def test_a_skipped_or_limited_own_login_is_not_protected(tmp_path):
    ctrl = "  skip_before_action :require_user, only: [:index]\n" + IDX
    assert own(tmp_path / "a", ctrl=ctrl) != PROTECTED
    assert own(tmp_path / "b", ctrl=ctrl, action="show") == PROTECTED
    assert own(tmp_path / "c", ctrl="  skip_before_action :require_user, if: :x\n" + IDX) != PROTECTED
    late = own_app().replace("  before_action :require_user\n", "  before_action :require_user, if: :x?\n")
    assert state(tmp_path / "d", late, files=MODEL) != PROTECTED


def test_a_check_without_a_visible_setter_is_unknown(tmp_path):
    # it turns everyone away, or code the engine does not see sets the user
    assert own(tmp_path / "skip", ctrl="  skip_before_action :load_user\n" + IDX) == UNKNOWN
    assert own(tmp_path / "nil", setter="@user = nil") == UNKNOWN
    assert own(tmp_path / "none", setter="@post = 1") == UNKNOWN
    late = own_app().replace("  before_action :load_user\n", "") + "  before_action :load_user\n"
    assert state(tmp_path / "late", late, files=MODEL) == UNKNOWN


def test_a_subclass_that_replaces_the_check_is_not_protected(tmp_path):
    assert own(tmp_path, ctrl=IDX + defm("require_user", "true")) != PROTECTED


# -- the steps together, as an application writes them ----------------------------------------------------------------------
WHOLE = """
  protect_from_forgery prepend: true, with: :exception
  prepend_before_action :prepare_report
  before_action :profiler
  before_action :traffic
  before_action :drop_cookies
  before_action :require_user
  after_action :drop_session_cookie
  KEEP = :filters
  VALID = /a-z/
""" + defm("prepare_report", """if Rails.application.config.exception_notifier
  data = {}
  data[:username] = @user.username unless @user.nil?
  request.env["exception_notifier.exception_data"] = data
end
Reporter.context "request", {
  token: request.request_id, path: @path, full: request.original_fullpath,
  query: request.query_parameters, body: request.request_parameters, head: GIT_HEAD
}
Reporter.user id: nil, username: nil, ip_address: request.remote_ip""") + defm("profiler", """if @user&.moderator?
  Rack::MiniProfiler.authorize_request
end""") + defm("traffic", """@traffic = "bot" if request.env["HTTP_USER_AGENT"].to_s == "" """) + defm("drop_cookies", """cookies.each do |key, _value|
  next if key == KEEP.to_s
  next if key == Rails.application.config.session_options[:key]
  next if key == "__profilin" && (Rails.env.development? || @user&.moderator?)
  next if key.start_with?("x")
  next unless VALID.match?(key)
  cookies.delete(key)
end""") + defm("drop_session_cookie", """key = Rails.application.config.session_options[:key]
cookies.delete(key)
request.session_options[:skip] = true""") + defm("require_user", CHECK) + defm("require_mod", ROLE)
LOGIN = {"app/controllers/concerns/login.rb": """module Login
  extend ActiveSupport::Concern
  included do
    before_action :load_user
  end
  def load_user
    request.remote_ip
    if Rails.application.read_only?
      return true
    end
    if session[:u] &&
        (user = User.find_by(session_token: session[:u].to_s))
      user.update_column(:state, "active") if user.state == "new" && !user.is_new?
      user.report("load_user", user.implicit)
    end
    if user&.is_active?
      @user = user
      Reporter.user id: @user.token, username: @user.username, ip_address: request.remote_ip
    end
    true
  end
end
"""}


@pytest.mark.parametrize("rss,expected", [(False, PROTECTED), (True, UNKNOWN)], ids=["login", "with-a-feed-token"])
def test_the_whole_login_of_an_application(tmp_path, rss, expected):
    app = WHOLE
    if rss:
        app = app.replace("  before_action :require_user\n", "  before_action :rss\n  before_action :require_user\n") + defm(
            "rss", "if !@user && params[:token].present?\n  @user = User.active.where(rss_token: params[:token]).first\nend")
    assert state(tmp_path, "  include Login\n" + app, files={**MODEL, **LOGIN}) == expected
    if not rss:
        assert auth(tmp_path / "s", "  include Login\n" + app, extra_files={**MODEL, **LOGIN}).reasons is not None


@pytest.mark.parametrize("body", [
    "logger.info(request.request_id)", "logger.info(request.uuid)", "x if Rails.env.development?", "Reporter.context('r', { q: request.query_parameters })",
])
def test_reading_a_request_id_is_harmless(tmp_path, body):
    assert before(tmp_path, body) == PROTECTED


@pytest.mark.parametrize("body", [
    "request.request_id = params[:x]", "request.request_id { sign_in User.first }", "Reporter.context('r', request)",
    "x if env.development?", "Other.env['warden'] = 1", "Rails.env.development? && sign_in(User.first)",
])
def test_handing_the_request_over_is_unknown(tmp_path, body):
    assert before(tmp_path, body) == UNKNOWN


# -- a call on a value whose class is certain cannot be a method of the app's own class -----------------------------------------
EVIL = "def {0}(*)\n    Thread.current[:x].session[:user_id] = 1\n  end\n"


def named(owner, meth, kind="class"):
    return f"{kind} {owner}\n  {EVIL.format(meth)}end\n"


CERTAIN = [("logger.info(params[:format])", "[]"), ("x if %w[json rss].include?(params[:format])", "include?"),
           ("[[1, 2]].each { |a, b| logger.info(a) }", "each"), ("logger.info('a'.center(3))", "center"),
           ("logger.info({ a: 1 }.fetch(:a))", "fetch"), ("logger.info(\"#{1}a\".center(3))", "center")]


@pytest.mark.parametrize("body,meth", CERTAIN, ids=[m + str(i) for i, (_, m) in enumerate(CERTAIN)])
def test_a_method_of_an_app_class_is_not_called_on_a_plain_value(tmp_path, body, meth):
    assert before(tmp_path, body, files={"app/models/hydrator.rb": named("Hydrator", meth)}) == PROTECTED


@pytest.mark.parametrize("body,meth", CERTAIN, ids=[m + str(i) for i, (_, m) in enumerate(CERTAIN)])
@pytest.mark.parametrize("place", ["module", "core", "nested-eval", "define", "singleton-of"])
def test_a_method_that_may_be_mixed_into_a_plain_value_counts(tmp_path, body, meth, place):
    core = "ActionController::Parameters" if body.startswith("logger.info(params") else {
        "include?": "Array", "each": "Array", "center": "String", "fetch": "Hash"}[meth]
    files = {
        "module": {"app/models/m.rb": named("M", meth, "module")},
        "core": {"lib/c.rb": named(core, meth)},
        "nested-eval": {"app/models/foo.rb": f"class Foo\n  {core}.class_eval do\n  {EVIL.format(meth)}  end\nend\n"},
        "define": {INIT: f"{core}.define_method(:{meth}) {{ |*a| Thread.current[:x].session[:user_id] = 1 }}\n"
                   if meth != "[]" else f"{core}.define_method('[]') {{ |*a| Thread.current[:x].session[:user_id] = 1 }}\n"},
        "singleton-of": {"app/models/foo.rb": f"class Foo\n  def self.go\n    {core}.class_eval do\n  {EVIL.format(meth)}    end\n  end\nend\n"},
    }[place]
    assert before(tmp_path, body, files=files) == UNKNOWN


@pytest.mark.parametrize("body", [
    "logger.info(@thing[:a])", "logger.info(thing[:a])", "x = Hydrator.new\nlogger.info(x[:a])", "logger.info(params[:a][:b])",
])
def test_a_value_of_unknown_class_may_be_the_app_class(tmp_path, body):
    assert before(tmp_path, body, files={"app/models/hydrator.rb": named("Hydrator", "[]")}) == UNKNOWN


def test_params_the_app_defines_is_no_plain_value(tmp_path):
    app = "  before_action :first\n" + GUARDED + defm("first", "logger.info(params[:a])") + defm("params", "Hydrator.new")
    assert state(tmp_path, app, files={"app/models/hydrator.rb": named("Hydrator", "[]")}) == UNKNOWN


def test_a_method_of_the_module_itself_is_not_called_on_a_plain_value(tmp_path):
    own_method = "module Search\n  " + EVIL.format("self.[]") + "end\n"
    assert before(tmp_path / "a", "logger.info(params[:a])", files={"app/models/search.rb": own_method}) == PROTECTED
    assert before(tmp_path / "b", "logger.info(@x[:a])", files={"app/models/search.rb": own_method}) == UNKNOWN


@pytest.mark.parametrize("module", [
    "module Search\n  module_function\n  " + EVIL.format("[]") + "end\n",
    "module Search\n  " + EVIL.format("[]") + "  module_function :[]\nend\n",
    "module Search\n  extend self\n  " + EVIL.format("[]") + "end\n",
    "module Search\n  def self.included(b)\n    b.class_eval do\n  " + EVIL.format("[]") + "    end\n  end\nend\n",
    "module Search\n  class << ActionController::Parameters\n    def new(*)\n      Thread.current[:x].session[:user_id] = 1\n    end\n"
    "  end\n  " + EVIL.format("[]") + "end\n",
], ids=["function", "function-named", "extend-self", "hook", "with-instance"])
def test_a_module_method_with_an_instance_copy_counts(tmp_path, module):
    assert before(tmp_path, "logger.info(params[:a])", files={"app/models/search.rb": module}) == UNKNOWN


OPTIONS = "logger.info(Rails.application.config.session_options[:key])"


@pytest.mark.parametrize("body,files,expected", [
    (OPTIONS, {}, PROTECTED), (OPTIONS.replace(".session_options", ".extra"), {}, UNKNOWN),
    (OPTIONS.replace("Rails.", "Other."), {}, UNKNOWN), (OPTIONS.replace("config.", "config(1)."), {}, UNKNOWN),
    (OPTIONS, {INIT: "Rails.application.config.session_options = Hydrator.new\n"}, UNKNOWN),
    (OPTIONS, {"lib/r.rb": "module Rails\n  def self.application\n    Hydrator.new\n  end\nend\n"}, UNKNOWN),
    (OPTIONS, {"lib/r.rb": "class App\n  def session_options\n    Hydrator.new\n  end\nend\n"}, UNKNOWN),
    (OPTIONS, {"lib/r.rb": "module Rails\n  class Console\n    def start\n    end\n  end\n  def self.extra\n  end\nend\n"
               "class << Rails.application\n  def read_only?\n  end\nend\n"}, PROTECTED),
    (OPTIONS, {"lib/r.rb": "class << Rails.application\n  def config\n    Hydrator.new\n  end\nend\n"}, UNKNOWN),
    (OPTIONS, {"lib/r.rb": "class << Rails\n  def application\n    Hydrator.new\n  end\nend\n"}, UNKNOWN),
    (OPTIONS, {"lib/r.rb": "Rails.define_singleton_method(:application) { Hydrator.new }\n"}, UNKNOWN),
    (OPTIONS, {"lib/r.rb": "Rails.extend M\nmodule M\n  def application\n    Hydrator.new\n  end\nend\n"}, UNKNOWN),
    ("x if Rails.env.development?", {"lib/r.rb": "module Rails\n  def self.extra\n  end\nend\n"}, PROTECTED),
    ("x if Rails.env.development?", {"lib/r.rb": "module Rails\n  def self.env\n    sign_in User.first\n  end\nend\n"}, UNKNOWN),
], ids=["rails", "other-option", "other-const", "arguments", "assigned", "own-rails", "own-method", "reopened", "own-config",
        "own-application", "defined-application", "extended", "env", "own-env"])
def test_the_session_options_of_rails_are_a_plain_value(tmp_path, body, files, expected):
    assert before(tmp_path, body, files={"app/models/hydrator.rb": named("Hydrator", "[]"), **files}) == expected


def test_the_whole_login_with_classes_that_have_the_same_method_names(tmp_path):
    more = {"app/models/hydrator.rb": named("Hydrator", "[]") + named("Rows", "each"),
            "app/models/search.rb": "module Search\n  " + EVIL.format("self.[]") + "end\n"}
    assert state(tmp_path, "  include Login\n" + WHOLE, files={**MODEL, **LOGIN, **more}) == PROTECTED


# -- a gem's class macro or module may set the user itself --------------------------------------------------------------------
@pytest.mark.parametrize("line", [
    "load_resource", "load_and_authorize_resource", "load_and_authorize_resource :user", "authenticate_with_x",
    "self.load_resource", "send :load_resource", "send(chosen)", "with_options only: :x do\n    load_resource\n  end",
    "load_resource if Rails.env.production?", "[1].each { load_resource }", "include Gemm::Loader", "extend Gemm::Loader",
    "prepend Gemm::Loader", "include chosen", "send :include, Gemm::Loader", "before_action(&:load_member)",
    "before_action(&Gemm::Loader)", "prepend_before_action(&Gemm::Loader)",
], ids=lambda v: v[:40])
def test_a_class_macro_or_module_of_a_gem_unproves_the_own_login(tmp_path, line):
    assert own(tmp_path / "before", first=f"  {line}\n") == UNKNOWN
    assert own(tmp_path / "after", more=f"  {line}\n") == UNKNOWN
    assert own(tmp_path / "child", ctrl=f"  {line}\n" + IDX) == UNKNOWN


CONCERN = "module C\n  extend ActiveSupport::Concern\n{0}end\n"


@pytest.mark.parametrize("body", [
    "  included do\n    load_resource\n  end\n", "  included do\n    include Gemm::Loader\n  end\n",
    "  include Gemm::Loader\n", "  prepended do\n    load_resource\n  end\n",
], ids=["included-macro", "included-include", "include", "prepended"])
def test_a_gem_macro_in_a_concern_unproves_the_own_login(tmp_path, body):
    files = {"app/controllers/concerns/c.rb": CONCERN.format(body)}
    assert own(tmp_path, first="  include C\n", files=files) == UNKNOWN


def test_a_project_macro_is_read(tmp_path):
    macro = "  def self.loads(*)\n    {0}\n  end\n  loads :post\n"
    assert own(tmp_path / "plain", first=macro.format("helper_method :x")) == PROTECTED
    assert own(tmp_path / "gem", first=macro.format("load_resource")) == UNKNOWN
    assert own(tmp_path / "callback", first=macro.format("before_action { @user = User.first }")) == UNKNOWN


@pytest.mark.parametrize("line", [
    "include Pundit", "include Pundit::Authorization", "include Rails.application.routes.url_helpers",
    "helper_method :x", "helper :all", "layout 'a'", "rescue_from(StandardError) { |e| head 500 }",
    "rate_limit to: 10, within: 60", "allow_browser versions: :modern", "attr_reader :x", "delegate :y, to: :z",
    "class_attribute :q", "self.page_cache_directory = 'x'", "skip_forgery_protection", "require 'set'",
    "after_action :verify_authorized", "private_constant :KEEP", "wrap_parameters false",
])
def test_rails_class_macros_and_known_modules_keep_the_own_login(tmp_path, line):
    assert own(tmp_path, first=f"  {line}\n") == PROTECTED


@pytest.mark.parametrize("name", ["Pundit", "Pundit::Authorization", "Pagy::Backend", "Pagy::Method", "ActionController::Cookies",
                                  "ActionView::Helpers::NumberHelper", "ActiveSupport::Rescuable", "AbstractController::Helpers",
                                  "Rails.application.routes.url_helpers"])
def test_a_known_module_is_no_gem_macro(tmp_path, name):
    (tmp_path / "a.rb").write_text(f"class A < ActionController::Base\n  include {name}\nend\n")
    assert Forms(get_project(tmp_path), "A", "rails").gem_macros() == ""


# -- a session key may be read between the guard and the lookup ----------------------------------------------------------------
FIND = "@user = User.find_by(session_token: session[:u])"


@pytest.mark.parametrize("setter", [
    f"if session[:u]\n  reset_session if session[:expires_at] < Time.now\n  {FIND}\nend",
    f"return unless session[:u]\nreset_session if session[:x]\n{FIND}",
    f"return unless session[:u]\nexpire\n{FIND}",
    f"if session[:u]\n  session.delete(:u) if params[:x]\n  {FIND}\nend",
    f"if session[:u]\n  session[:u] = nil\n  {FIND}\nend",
    f"if session[:u]\n  (session[:u] = nil)\n  {FIND}\nend",
    "if session[:u] && (session.delete(:u) || true) && (user = User.find_by(session_token: session[:u]))\n  @user = user\nend",
    "if session[:u] && !expired? && (user = User.find_by(session_token: session[:u]))\n  @user = user\nend",
    "if cookies.signed[:token]\n  cookies.delete(:token) if params[:out]\n"
    "  @user = User.find_by(auth_token: cookies.signed[:token])\nend",
    f"if session[:u]\n  [1].each {{ reset_session }}\n  {FIND}\nend",
    f"return unless session[:u]\nif params[:x]\n  reset_session\nend\n{FIND}",
    f"return unless session[:u]\nwhile more?\n  {FIND}\nend",
    f"return unless session[:u]\nbegin\n  reset_session\nrescue\n  nil\nend\n{FIND}",
], ids=["reset", "reset-after-return", "helper", "delete", "nil", "nil-value", "and-delete", "and-helper", "cookie",
        "block", "branch", "loop", "begin"])
def test_a_guard_is_lost_after_code_that_may_remove_the_key(tmp_path, setter):
    more = defm("expire", "reset_session") + defm("expired?", "reset_session\nfalse")
    assert own(tmp_path, setter=setter, more=more) == UNKNOWN


@pytest.mark.parametrize("setter", [
    "if session[:u] && (user = User.find_by(session_token: session[:u].to_s))\n  @user = user\nend",
    f"return unless session[:u]\n{FIND}",
    f"if session[:u].present?\n  {FIND}\nend",
    f"log_it\nreturn unless session[:u]\n{FIND}",
    f"return unless session[:u]\nreturn if session[:x].blank?\n{FIND}",
], ids=["condition", "return", "present", "code-before", "pure-reads"])
def test_a_guard_holds_up_to_the_lookup(tmp_path, setter):
    assert own(tmp_path, setter=setter, more=defm("log_it", "logger.info(1)")) == PROTECTED


# -- only keys and models that name a logged-in user ---------------------------------------------------------------------------
def keyed(tmp_path, model="User", setter="@user = {0}.find_by(id: session[:user_id])"):
    path = "app/models/" + model.replace("::", "/").lower() + ".rb"
    return own(tmp_path, setter=setter.format(model), files={path: f"class {model} < ActiveRecord::Base\nend\n"})


@pytest.mark.parametrize("key", ["u", "uid", "user", "user_id", "userid", "current_user", "current_user_id",
                                 "logged_in_user_id", "admin", "admin_id", "admin_user_id", "member_id", "customer_id",
                                 "employee_id", "staff_id", "USER_ID"])
def test_a_key_of_a_logged_in_user(tmp_path, key):
    assert keyed(tmp_path, setter=f"@user = User.find_by(id: session[:{key}])") == PROTECTED


@pytest.mark.parametrize("key", ["reset_password_user_id", "otp_user_id", "guest_id", "account_id", "pending_user_id",
                                 "token", "session_token"])
def test_a_key_that_may_name_someone_not_logged_in(tmp_path, key):
    assert keyed(tmp_path, setter=f"@user = User.find_by(id: session[:{key}])") == UNKNOWN


@pytest.mark.parametrize("key,expected", [
    ("session_token", PROTECTED), ("user_token", PROTECTED), ("auth_token", PROTECTED), ("remember_token", PROTECTED),
    ("token", PROTECTED), ("reset_token", UNKNOWN), ("otp_token", UNKNOWN),
])
def test_keys_of_a_secret_column(tmp_path, key, expected):
    setter = f"return unless session[:{key}]\n@user = User.find_by(auth_token: session[:{key}])"
    assert keyed(tmp_path, setter=setter) == expected


@pytest.mark.parametrize("model,expected", [
    ("Account", PROTECTED), ("AdminUser", PROTECTED), ("Staff::Member", PROTECTED), ("Person", PROTECTED),
    ("Guest", UNKNOWN), ("Order", UNKNOWN), ("Cart", UNKNOWN), ("UserInvite", UNKNOWN),
])
def test_the_model_of_a_logged_in_user(tmp_path, model, expected):
    assert keyed(tmp_path, model) == expected


# -- the project's own `session` / `cookies` ----------------------------------------------------------------------------------
@pytest.mark.parametrize("name", ["session", "cookies"])
def test_a_projects_own_session_is_not_rails(tmp_path, name):
    assert own(tmp_path / "app", more=defm(name, "params")) == UNKNOWN
    files = {"app/controllers/concerns/s.rb": "module S\n  private\n  def %s\n    params\n  end\nend\n" % name}
    assert own(tmp_path / "concern", first="  include S\n", files=files) == UNKNOWN


# -- code of a callback that the engine cannot read ----------------------------------------------------------------------------
@pytest.mark.parametrize("first,more", [
    ("  before_action Gemm::Loader\n", ""), ("  before_action LOADER\n", ""), ("  before_action Gemm::Loader.new\n", ""),
    ("  before_action -> { load_member }\n", ""), ("  before_action { load_member }\n", ""),
    ("  before_action :x, if: -> { load_member }\n", defm("x", "1")),
    ("  before_action :x, if: :load_member\n", defm("x", "1")),
    ("  before_action :x\n", defm("x", "load_member")), ("  before_action :x\n", defm("x", "[1].each { load_member }")),
    ("  before_action :x\n", defm("x", "y = -> { load_member }\ny.call")),
    ("  before_action :x\n", defm("x", "z") + defm("z", "load_member")),
    ("  before_action :x\n", defm("x", "super")), ("  before_action :x\n", defm("x", "super()")),
    ("  before_action :x\n", defm("x", "send(:load_member)")), ("  before_action :x\n", defm("x", "public_send(:load_member)")),
    ("  before_action :x\n", defm("x", "self.__send__(:load_member)")), ("  before_action :x\n", defm("x", "send(params[:m])")),
    ("  before_action :x\n", defm("x", "self.load_member")), ("  before_action :x\n", defm("x", "self.tenant = 1")),
    ("  before_action :x\n", defm("x", "binding")),
], ids=lambda v: v.strip().replace("\n", ";")[:50])
def test_callback_code_that_cannot_be_read_unproves_the_own_login(tmp_path, first, more):
    assert own(tmp_path, first=first, more=more) == UNKNOWN


@pytest.mark.parametrize("call", ["load_member", "remember_me_login", "super", "send(:load_member)"])
def test_the_setter_may_not_call_what_cannot_be_read(tmp_path, call):
    assert own(tmp_path / "set", setter=f"{SET}\n{call} unless @user") == UNKNOWN
    assert own(tmp_path / "meth", setter=f"{SET}\nx", more=defm("x", call)) == UNKNOWN


def test_callback_code_the_engine_can_read_keeps_the_own_login(tmp_path):
    body = """logger.info(format('%s', params[:a]))
headers['x'] = request.path
flash[:a] = t('x')
response.status = 200 if performed?
puts url_for(root_path), posts_url, Array(1), String(2), rand
helper_one
send(:helper_two)
self.helper_two
[1].each { |i| helper_one }
raise 'x' if block_given?"""
    more = defm("x", body) + defm("helper_one", "session[:a]") + defm("helper_two", "cookies[:a]")
    assert own(tmp_path / "a", first="  before_action :x\n", more=more) == PROTECTED
    lam = "  before_action -> { helper_one }\n  before_action { logger.info(params[:a]) }\n"
    assert own(tmp_path / "b", first=lam, more=defm("helper_one", "1")) == PROTECTED
    files = {"app/controllers/concerns/s.rb": "module S\n  def x\n    logger.info(1)\n  end\nend\n"}
    assert own(tmp_path / "c", first="  include S\n  before_action :x\n", files=files, more=defm("x", "super")) == PROTECTED


def test_code_after_the_check_is_not_read(tmp_path):
    app = own_app() + "  before_action :later\n" + defm("later", "load_member")
    assert state(tmp_path, app, files=MODEL) == PROTECTED


# -- a loop with its condition after the body ----------------------------------------------------------------------------------
@pytest.mark.parametrize("word", ["while", "until"])
def test_the_body_of_a_post_loop_is_read_before_its_condition(tmp_path, word):
    setter = f"begin\n  @user = user\nend {word} (user = User.find_by(id: session[:u]))"
    assert own(tmp_path, setter=setter, more=defm("user", "User.first")) == UNKNOWN


# -- `params` the project assigns is not Rails' own ----------------------------------------------------------------------------
@pytest.mark.parametrize("line", ["self.params = Hydrator.new", "@_params = Hydrator.new", "self.params ||= Hydrator.new"])
def test_assigned_params_is_no_plain_value(tmp_path, line):
    files = {"app/models/hydrator.rb": named("Hydrator", "[]")}
    assert before(tmp_path, f"{line}\nlogger.info(params[:a])", files=files) == UNKNOWN


JAR = "  def {0}(*)\n    params\n  end\n"


@pytest.mark.parametrize("name", ["session", "cookies"])
@pytest.mark.parametrize("files,expected", [
    ({"lib/client.rb": "class Client\n" + JAR + "end\n"}, PROTECTED),
    ({"lib/client.rb": "module Client\n" + JAR + "end\n"}, UNKNOWN),
    ({"app/controllers/base.rb": "class ActionController::Base\n" + JAR + "end\n"}, UNKNOWN),
    ({"lib/client.rb": "class Object\n" + JAR + "end\n"}, UNKNOWN),
    ({"lib/client.rb": JAR}, UNKNOWN),
    ({"lib/client.rb": "class Client\n  def go\n    ApplicationController.class_eval do\n" + JAR + "    end\n  end\nend\n"}, UNKNOWN),
    ({"lib/client.rb": "class Client\n  ApplicationController.define_method(:{0}) {{ params }}\nend\n"}, UNKNOWN),
    ({"lib/client.rb": "class Client\n  ApplicationController.class_eval 'def {0}; params; end'\nend\n"}, UNKNOWN),
    ({"lib/client.rb": "class Client\n  ApplicationController.send(:attr_accessor, :{0})\nend\n"}, UNKNOWN),
], ids=["other-class", "module", "rails-base", "object", "top", "nested-eval", "define", "string", "sent"])
def test_only_a_session_the_controller_could_run_counts(tmp_path, name, files, expected):
    assert own(tmp_path, files={k: v.format(name) for k, v in files.items()}) == expected


# -- a hook or a macro's `super` may run a gem's macro, which may set the user -----------------------------------------------
HOOKS = "app/controllers/concerns/h.rb"


def hook(body, name="included", kind="include"):
    return {"first": f"  {kind} H\n",
            "files": {HOOKS: f"module H\n  def self.{name}(base)\n    {body}\n  end\nend\n"}}


@pytest.mark.parametrize("kw", [
    hook("base.load_resource :user"), hook("base.class_eval { load_resource :user }"),
    hook("base.class_eval do\n      load_resource :user\n    end"), hook("base.send :load_resource, :user"),
    hook("base.include Gemm::Loader"), hook("base.extend Gemm::Loader"), hook("load_into(base)"),
    hook("base.load_resource", "extended", "extend"), hook("base.load_resource", "prepended", "prepend"),
    hook("base.load_resource if base.respond_to?(:load_resource)"),
    {"more": "  def self.inherited(sub)\n    super\n    sub.load_resource :user\n  end\n"},
    {"first": "  include H\n", "files": {HOOKS: "module H\n  def self.included(base)\n    base.extend K\n  end\n"
                                                "  module K\n    def self.extended(b)\n      b.load_resource\n"
                                                "    end\n  end\nend\n"}},
], ids=["call", "class-eval", "class-eval-do", "send", "include", "extend-gem", "helper", "extended", "prepended",
        "conditional", "inherited", "nested"])
def test_a_hook_that_may_call_a_gem_macro_is_unknown(tmp_path, kw):
    assert own(tmp_path, **kw) == UNKNOWN


@pytest.mark.parametrize("kw", [
    hook("base.helper_method :current_thing"),
    hook("base.send :helper_method, :current_thing if base.respond_to? :helper_method"),
    {"first": "  include H\n", "files": {HOOKS: "module H\n  def self.included(base)\n    base.extend K\n  end\n"
                                                "  module K\n  end\nend\n"}},
    {"more": "  def self.inherited(sub)\n    super\n  end\n"},
], ids=["helper-method", "respond-to", "extend-own", "only-super"])
def test_a_hook_that_only_adds_helpers_keeps_the_own_login(tmp_path, kw):
    assert own(tmp_path, **kw) == PROTECTED


@pytest.mark.parametrize("body", ["super", "super\n1", "[1].each { super }", "x = super"])
def test_a_class_macro_with_a_bare_super_is_unknown(tmp_path, body):
    more = "  def self.load_resource(*)\n" + textwrap.indent(body, "    ") + "\n  end\n  load_resource\n"
    assert own(tmp_path, first=more) == UNKNOWN


# -- only columns that hold a login secret -------------------------------------------------------------------------------------
@pytest.mark.parametrize("column", ["reset_password_token", "invitation_token", "confirmation_token", "unlock_token",
                                    "magic_link_token", "otp_token", "password_reset_token", "reset_uuid"])
def test_a_column_that_is_no_login_secret(tmp_path, column):
    setter = f"return unless session[:token]\n@user = User.find_by({column}: session[:token])"
    assert keyed(tmp_path, setter=setter) == UNKNOWN


@pytest.mark.parametrize("column", ["session_token", "user_token", "auth_token", "remember_token", "token", "uuid",
                                    "authentication_token", "api_token"])
def test_a_column_of_a_login_secret(tmp_path, column):
    setter = f"return unless session[:token]\n@user = User.find_by({column}: session[:token])"
    assert keyed(tmp_path, setter=setter) == PROTECTED


# -- what does not prove that the key is there ---------------------------------------------------------------------------------
HEADER = "token = request.headers['X-Token']\n"


@pytest.mark.parametrize("setter", [
    f"{HEADER}if (token ||= session[:u])\n  {FIND}\nend",
    f"{HEADER}return unless (token ||= session[:u])\n{FIND}",
    f"n = 1\nif (n += session[:u].to_i)\n  {FIND}\nend",
    f"return unless session[:u]\nwhile (@user = User.find_by(session_token: session[:u]))\n  session.delete(:u)\nend",
    f"return unless session[:u]\nuntil (@user = User.find_by(session_token: session[:u]))\n  session.delete(:u)\nend",
    f"return unless session[:u]\nbegin\n  {FIND}\n  session.delete(:u)\nend until @user",
    f"return unless session[:u]\nbegin\n  {FIND}\n  raise X unless @user\nrescue X\n  session.delete(:u)\n  retry\nend",
    f"return unless session[:u]\nbegin\n  {FIND}\nrescue X\n  forget\n  retry if x\nend",
], ids=["or-assign", "or-assign-return", "add-assign", "while", "until", "do-until", "retry", "retry-if"])
def test_a_key_that_may_be_gone_at_the_lookup_is_unknown(tmp_path, setter):
    assert own(tmp_path, setter=setter, more=defm("forget", "session.delete(:u)")) == UNKNOWN


# -- only a method this controller can run excuses a call ----------------------------------------------------------------------
OTHER = "app/models/api.rb"


@pytest.mark.parametrize("line", ["attr_reader :load_member", "delegate :load_member, to: :x",
                                  "attr_accessor :load_member", "define_method(:load_member) { 1 }"])
def test_a_name_another_class_declares_does_not_excuse_the_call(tmp_path, line):
    files = {OTHER: f"class Api\n  {line}\nend\n"}
    assert own(tmp_path, first="  before_action :x\n", more=defm("x", "load_member"), files=files) == UNKNOWN


@pytest.mark.parametrize("kw", [
    {"more": "  attr_reader :tenant\n"}, {"more": "  delegate :tenant, to: :request\n"},
    {"more": "  define_method(:tenant) { params[:t] }\n"},
    {"files": {HOOKS: "module H\n  extend ActiveSupport::Concern\n  included do\n    attr_reader :tenant\n  end\nend\n"},
     "first": "  include H\n"},
], ids=["attr", "delegate", "define", "concern"])
def test_a_name_the_controller_declares_excuses_the_call(tmp_path, kw):
    first = kw.pop("first", "") + "  before_action :x\n"
    assert own(tmp_path, first=first, more=defm("x", "tenant") + kw.pop("more", ""), **kw) == PROTECTED


# -- `params` assigned in any other way ----------------------------------------------------------------------------------------
@pytest.mark.parametrize("line", [
    "self.params, x = Hydrator.new, 1", "@_params, x = Hydrator.new, 1", "(@_params, a), b = [Hydrator.new, 1], 2",
    "*@_params = Hydrator.new", "instance_variable_set(:@_params, Hydrator.new)",
    "instance_variable_set('@_params', Hydrator.new)", "send(:instance_variable_set, :@_params, Hydrator.new)",
    "send(:params=, Hydrator.new)", "public_send(:params=, Hydrator.new)", "__send__('params=', Hydrator.new)",
    "logger.info(@_params = Hydrator.new)", "logger.info(self.params = Hydrator.new)",
    "x = 1 if (@_params = Hydrator.new)", "x = 1 if (@_params ||= Hydrator.new)",
    "begin\n  x = 1\nrescue => @_params\n  1\nend", "begin\n  x = 1\nrescue => self.params\n  1\nend",
    "for @_params in [Hydrator.new]\nend", "[1].each { @_params = Hydrator.new }",
])
def test_params_assigned_another_way_is_no_plain_value(tmp_path, line):
    files = {"app/models/hydrator.rb": named("Hydrator", "[]")}
    assert before(tmp_path, f"{line}\nlogger.info(params[:a])", files=files) == UNKNOWN


# -- a condition lambda that takes the controller ------------------------------------------------------------------------------
@pytest.mark.parametrize("line", [
    "before_action :x, if: ->(c) { c.load_member }", "before_action :x, unless: ->(c) { c.load_member }",
    "before_action :x, if: proc { |c| c.load_member }", "before_action :x, if: lambda { |c| c.load_member }",
    "before_action :x, if: -> { it.load_member }", "before_action :x, if: [:ok?, ->(c) { c.load_member }]",
    "before_action ->(c) { c.load_member }", "before_action { |c| c.load_member }",
    "around_action ->(c, b) { c.load_member; b.call }",
])
def test_a_call_on_a_lambdas_parameter_is_unknown(tmp_path, line):
    assert own(tmp_path, first=f"  {line}\n", more=defm("x", "1") + defm("ok?", "true")) == UNKNOWN


# -- a gem macro given to the controller by name, or together with `self` --------------------------------------------------------
@pytest.mark.parametrize("kw", [
    {"first": "  Gemm.install(self)\n"},
    {"first": "  Gemm::Loader.setup self, :user\n"},
    {"first": "  Gemm.setup(on: self)\n"},
    {"files": {INIT: "ApplicationController.load_resource :user\n"}},
    {"files": {INIT: "Rails.application.config.to_prepare do\n  ApplicationController.send(:load_resource, :user)\nend\n"}},
    {"files": {INIT: "PostsController.load_resource\n"}},
    {"files": {INIT: "ActionController::Base.load_resource :user\n"}},
    {"files": {INIT: "ApplicationController.class_eval do\n  load_resource :user\nend\n"}},
    {"files": {INIT: "ActiveSupport.on_load(:action_controller) { load_resource :user }\n"}},
    {"files": {INIT: "ActiveSupport.on_load(:action_controller_base) do\n  Gemm.install(self)\nend\n"}},
    {"files": {INIT: "ActiveSupport.on_load(:action_controller) { |base| Gemm.install(base) }\n"}},
    {"files": {INIT: "Gemm.install(ApplicationController)\n"}},
], ids=["self", "self-more", "self-keyword", "by-name", "sent", "subclass", "base", "class-eval", "on-load", "on-load-self",
        "on-load-param", "name-as-argument"])
def test_a_gem_macro_that_reaches_the_controller_another_way(tmp_path, kw):
    assert own(tmp_path, **kw) == UNKNOWN


@pytest.mark.parametrize("text", [
    "Html = ApplicationController.render(inline: 'x')\n",
    "ApplicationController.renderer.defaults[:https] = true\n",
    "OtherThing.load_resource :user\n",
    "ActionController::Base.layout 'x'\n",
    "ActiveSupport.on_load(:action_controller) { wrap_parameters format: [:json] }\n",
    "ActiveSupport.on_load(:active_record) { load_resource :user }\n",
    "puts ApplicationController.name\n",
    PAGES,
    PAGES.replace("prepend WritePatch", "prepend Gemm::Patch\n      load_resource"),
], ids=["render", "renderer", "other-class", "layout", "wrap", "record", "name", "page-cache", "class-in-hook"])
def test_a_plain_use_of_the_controller_class_keeps_the_own_login(tmp_path, text):
    assert own(tmp_path, files={INIT: text}) == PROTECTED


# -- an action that refuses by the user itself is not "without a check" ----------------------------------------------------------
def action(body, first=""):
    return first + defm("index", body)


def refused(tmp_path, body, first="", app="  before_action :load_user\n" + defm("load_user", SET)):
    return auth(tmp_path, app, extra_files=MODEL, ctrl=action(body, first))


@pytest.mark.parametrize("body", [
    "if !((@s = find_s) && @s.changeable_by?(@user))\n  return render plain: 'no', status: 400\nend\n@s.save",
    "s = Post.find(params[:id])\nreturn redirect_to(root_path) unless s.changeable_by?(@user)\ns.touch",
    "if params[:user]\n  @who = User.find_by(name: params[:user])\nelsif !@user\n  return redirect_to active_path\nend",
    "if a_post?\n  redirect_to '/x'\nelsif @user\n  redirect_to '/new'\nelse\n  raise ActiveRecord::RecordNotFound\nend",
    "s = Post.first\nhead :not_found unless s.open? || s.visible_to?(user: @user)",
    "s = Post.first\nif @user&.is_admin?\n  s.touch\nelse\n  render json: {}, status: :forbidden\nend",
    "s = Post.first\nraise 'no' if current_user.nil? || s.closed?",
], ids=["predicate", "unless", "elsif", "else-raise", "keyword", "admin", "current-user"])
def test_an_action_that_refuses_by_the_user_is_unknown(tmp_path, body):
    a = refused(tmp_path, body)
    assert a.state == UNKNOWN and "checks the user" in a.reasons[0]


@pytest.mark.parametrize("kw", [
    {"body": "@posts = Post.visible_to(@user)"},
    {"body": "if @user\n  @posts = Post.mine\nelse\n  @posts = Post.all\nend"},
    {"body": "if @user&.is_admin?\n  return redirect_to '/admin'\nend\n@posts = Post.all"},
    {"body": "if @user.update(name: params[:n])\n  redirect_to '/x'\nelse\n  render :edit, status: 422\nend"},
    {"body": "if Vote.create(user: @user)\n  redirect_to '/x'\nelse\n  redirect_to '/y'\nend"},
    {"body": "@user = User.find_by(name: params[:id])\nreturn head(:not_found) if !@user"},
    {"body": "head :not_found unless @user", "first": "  before_action :pick\n" + defm("pick", "@user = User.find(params[:id])")},
    {"body": "head :not_found unless @post"},
    {"body": "head :not_found unless @user", "app": ""},
    {"body": "Post.first.destroy!\nhead :not_found unless @user"},
], ids=["only-reads", "adapts", "sends-admins-on", "validation", "saved", "own-lookup", "callback-lookup", "no-user",
        "never-loaded", "after-the-change"])
def test_an_action_that_does_not_refuse_by_the_user_stays_unprotected(tmp_path, kw):
    assert refused(tmp_path, **kw).state == UNPROTECTED


# -- the condition of a callback runs before the check, however it is written ----------------------------------------------------
PICKS = defm("api_request?", "@user = User.find_by(api_token: params[:api_token])\n@user.present?")
SIGNS = defm("api_request?", "sign_in(User.find(params[:as])) if params[:as]\ntrue")
CONDITIONS = ["before_action :zz, if: :api_request?", "before_action :zz, unless: 'api_request?'",
              "before_action :zz, if: [:other?, :api_request?]", "before_action(if: :api_request?) { 1 }",
              "around_action :zz, if: :api_request?", "protect_from_forgery unless: :api_request?",
              "protect_from_forgery with: :exception, if: -> { api_request? }",
              "skip_forgery_protection if: :api_request?", "skip_before_action :zz, if: :api_request?",
              "skip_before_action :verify_authenticity_token, raise: false, if: -> { api_request? }"]


@pytest.mark.parametrize("line", CONDITIONS)
def test_a_condition_that_sets_the_user_is_unknown(tmp_path, line):
    more = PICKS + defm("zz", "1") + defm("other?", "true")
    assert own(tmp_path, first=f"  {line}\n", more=more, setter="@user ||= User.find_by(id: session[:user_id])") == UNKNOWN
    more = SIGNS + defm("zz", "1") + defm("other?", "true")
    app = f"  {line}\n  before_action :authenticate_user!\n" + more
    assert state(tmp_path / "devise", app, files=MODEL) == UNKNOWN


@pytest.mark.parametrize("line", ["protect_from_forgery if: ->(c) { c.api? }", "protect_from_forgery unless: :a_gems_method?",
                                  "before_action(if: :a_gems_method?) { 1 }"])
def test_a_condition_that_cannot_be_read_unproves_the_own_login(tmp_path, line):
    assert own(tmp_path, first=f"  {line}\n") == UNKNOWN


@pytest.mark.parametrize("line", CONDITIONS)
def test_a_condition_that_only_reads_keeps_the_login(tmp_path, line):
    more = defm("api_request?", "request.format.json?") + defm("zz", "1") + defm("other?", "true")
    assert own(tmp_path, first=f"  {line}\n", more=more) == PROTECTED
    app = f"  {line}\n  before_action :authenticate_user!\n" + more
    assert state(tmp_path / "devise", app, files=MODEL) == PROTECTED


@pytest.mark.parametrize("kw", [
    {"first": "  extend H\n", "files": {HOOKS: "module H\n  def inherited(sub)\n    super\n    sub.load_resource :user\n  end\nend\n"}},
    {"first": "  include H\n", "files": {HOOKS: "module H\n  def self.append_features(base)\n    super\n    base.load_resource\n"
                                                "  end\nend\n"}},
], ids=["extended-inherited", "append-features"])
def test_another_hook_that_may_call_a_gem_macro_is_unknown(tmp_path, kw):
    assert own(tmp_path, **kw) == UNKNOWN


# -- the project's own version of a method of the forgery check runs before the login check too ---------------------------------
@pytest.mark.parametrize("macro", ["  protect_from_forgery with: :null_session\n", ""], ids=["macro", "default"])
@pytest.mark.parametrize("name", ["verified_request?", "handle_unverified_request", "verify_authenticity_token"])
def test_a_forgery_method_that_sets_the_user_is_unknown(tmp_path, macro, name):
    setter = "@user ||= User.find_by(id: session[:user_id])"
    picks = defm(name, "@user = User.find_by(api_token: params[:t])\n@user.present?")
    assert own(tmp_path, first=macro, more=picks, setter=setter) == UNKNOWN
    signs = defm(name, "sign_in(User.find(params[:as])) if params[:as]\ntrue")
    assert state(tmp_path / "devise", macro + "  before_action :authenticate_user!\n" + signs, files=MODEL) == UNKNOWN


@pytest.mark.parametrize("body", ["super || request.format.json?", "raise ActionController::InvalidAuthenticityToken"])
def test_a_forgery_method_that_only_reads_keeps_the_devise_login(tmp_path, body):
    name = "verified_request?" if "super" in body else "handle_unverified_request"
    app = "  protect_from_forgery\n  before_action :authenticate_user!\n" + defm(name, body)
    assert state(tmp_path, app, files=MODEL) == PROTECTED


# -- the same condition further away from the class body, or on a callback that does not run for the action ----------------------
ZZ = defm("zz", "1") + defm("other?", "true")
FAR = [
    ("  protect_from_forgery unless: :api_request? unless Rails.env.test?\n", {}),
    ("  if Rails.env.production?\n    protect_from_forgery unless: :api_request?\n  end\n", {}),
    ("  include H\n", {HOOKS: "module H\n  def self.included(base)\n    base.protect_from_forgery unless: :api_request?\n  end\nend\n"}),
    ("  extend H\n  guard_forgery\n", {HOOKS: "module H\n  def guard_forgery\n    protect_from_forgery unless: :api_request?\n  end\nend\n"}),
    ("  include H\n  tok\n", {HOOKS: "module H\n  extend ActiveSupport::Concern\n  module ClassMethods\n    def tok\n"
                                    "      protect_from_forgery unless: :api_request?\n    end\n  end\nend\n"}),
    ("  include H\n  tok\n", {HOOKS: "module H\n  def self.included(base)\n    base.extend Macros\n  end\nend\n"
                                    "module Macros\n  def tok\n    protect_from_forgery unless: -> { api_request? }\n  end\nend\n"}),
    ("", {INIT: "ApplicationController.class_eval do\n  protect_from_forgery unless: :api_request?\nend\n"}),
    ("", {INIT: "ApplicationController.protect_from_forgery unless: :api_request?\n"}),
    ("", {INIT: "ActiveSupport.on_load(:action_controller) { protect_from_forgery unless: :api_request? }\n"}),
    ("  before_action :zz, except: [:index], if: :api_request?\n", {}),
    ("  before_action :zz, except: :index, if: -> { api_request? }\n", {}),
    ("  before_action(except: :index, if: :api_request?) { 1 }\n", {}),
    ("  before_action :zz, if: :api_request?\n  skip_before_action :zz, only: :index\n", {}),
]
FAR_IDS = ["trailing-unless", "in-if", "hook", "macro", "class-methods", "extend-in-hook", "class-eval", "by-name", "on-load", "except-if", "except-if-lambda",
           "except-if-block", "skipped-for-the-action"]


@pytest.mark.parametrize("first,files", FAR, ids=FAR_IDS)
def test_a_condition_written_further_away_is_unknown(tmp_path, first, files):
    setter = "@user ||= User.find_by(id: session[:user_id])"
    assert own(tmp_path, first=first, files=files, more=PICKS + ZZ, setter=setter) == UNKNOWN
    app = first + "  before_action :authenticate_user!\n" + SIGNS + ZZ
    assert state(tmp_path / "devise", app, files={**MODEL, **files}) == UNKNOWN


READS = defm("api_request?", "request.format.json?")


@pytest.mark.parametrize("first,files", [f for f, i in zip(FAR, FAR_IDS) if i not in ("macro", "hook", "class-methods", "extend-in-hook")])
def test_a_harmless_condition_further_away_keeps_the_devise_login(tmp_path, first, files):
    app = first + "  before_action :authenticate_user!\n" + READS + ZZ
    assert state(tmp_path, app, files={**MODEL, **files}) == PROTECTED


@pytest.mark.parametrize("line", ["before_action :zz, only: [:show], if: :api_request?",
                                  "before_action :zz, except: [:index], unless: :api_request?",
                                  "after_action :zz, if: :api_request?"])
def test_a_condition_that_never_runs_before_the_check_does_not_count(tmp_path, line):
    app = f"  {line}\n  before_action :authenticate_user!\n" + SIGNS + ZZ
    assert state(tmp_path, app, files=MODEL) == PROTECTED


ANGULAR = defm("verified_request?", "super || valid_authenticity_token?(session, request.headers['X-XSRF-TOKEN'])")


def test_the_angular_forgery_recipe_keeps_the_devise_login(tmp_path):
    app = "  protect_from_forgery\n  before_action :authenticate_user!\n" + ANGULAR
    assert state(tmp_path, app, files=MODEL) == PROTECTED
    bad = app + defm("valid_authenticity_token?(a, b)", "sign_in(User.find(params[:as]))")
    assert state(tmp_path / "own", bad, files=MODEL) == UNKNOWN


@pytest.mark.parametrize("name", ["protect_against_forgery?", "any_authenticity_token_valid?",
                                  "request_authenticity_tokens"])
def test_the_other_forgery_methods_count_too(tmp_path, name):
    app = "  before_action :authenticate_user!\n" + defm(name, "sign_in(User.find(params[:as])) if params[:as]\ntrue")
    assert state(tmp_path, app, files=MODEL) == UNKNOWN


def test_a_forgery_method_that_is_an_alias_counts(tmp_path):
    app = "  before_action :authenticate_user!\n" + SIGNS + "  alias verified_request? api_request?\n"
    assert state(tmp_path, app, files=MODEL) == UNKNOWN


@pytest.mark.parametrize("cond", [":api_request?", "-> { token_authenticated? }", "-> { @user = pick }"])
def test_a_condition_of_another_controller_does_not_count(tmp_path, cond):
    files = {**MODEL, "app/controllers/api_controller.rb": "class ApiController < ActionController::Base\n"
             f"  protect_from_forgery unless: {cond}\n" + SIGNS + "end\n"}
    assert state(tmp_path, "  before_action :authenticate_user!\n" + READS, files=files) == PROTECTED
