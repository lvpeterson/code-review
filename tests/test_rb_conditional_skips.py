"""`skip_before_action :x` takes `x` out of the replay only when it is unconditional, certainly covers the action and stands
in the class body. Otherwise `x` may still run: if it logs somebody in, no check after it is trusted, and if it is the login
check itself, the route is not protected."""
import pytest
from test_rb_auth_rails import IDX, resolve
from test_rb_own_login import CHECK, HOOKS, INIT, MODEL
from test_rb_proven_forms import defm

from languages.ruby.engine.auth import ANONYMOUS, PROTECTED, UNKNOWN
from languages.ruby.engine.project import reset_cache

LOGIN = {"devise": ("authenticate_user!", "  before_action :tok\n  before_action :authenticate_user!\n",
                    "sign_in(User.find(params[:as])) if params[:as]"),
         "own": ("require_user", "  before_action :load_user\n  before_action :tok\n  before_action :require_user\n"
                 + defm("load_user", "@user = User.find_by(id: session[:user_id])") + defm("require_user", CHECK),
                 "@user = User.find_by(api_token: params[:t])")}
H = "module H\n  extend ActiveSupport::Concern\n"
# {0} is the callback that is skipped; (lines of the controller, other files)
MAYBE = {
    "if": "skip_before_action :{0}, if: -> {{ request.format.html? }}", "unless": "skip_before_action :{0}, unless: :json?",
    "constant": "skip_before_action :{0}, only: PAGES", "except-constant": "skip_before_action :{0}, except: PAGES",
    "only-and-if": "skip_before_action :{0}, only: :index, if: :json?",
    "only-other-and-if": "skip_before_action :{0}, only: :show, if: :json?",     # Rails skips when either is true
    "only-other-and-unless": "skip_before_action :{0}, only: :show, unless: :json?",
    "except-and-if": "skip_before_action :{0}, except: :index, if: :json?",
    "splat": "skip_before_action :{0}, **OPTS", "raise-false": "skip_before_action :{0}, raise: false, if: :json?",
    "filter": "skip_before_filter :{0}, if: :json?", "any-kind": "skip_action_callback :{0}, if: :json?",
    "trailing-if": "skip_before_action :{0} if Rails.env.test?", "in-if": "if ENV['X']\n    skip_before_action :{0}\n  end",
    "with-options": "with_options if: :json? do\n    skip_before_action :{0}\n  end",
    "self-macro": "def self.open_up\n    skip_before_action :{0}, if: :json?\n  end\n  open_up",
    "class-methods": ("include H\n  open_up", {HOOKS: H + "  class_methods do\n    def open_up\n      skip_before_action :{0}, if: :json?\n"
                                               "    end\n  end\nend\n"}),
    "hook": ("include H", {HOOKS: "module H\n  def self.included(base)\n    base.skip_before_action :{0}, if: :json?\n  end\nend\n"}),
    "included-do": ("include H", {HOOKS: H + "  included do\n    skip_before_action :{0}, if: :json?\n  end\nend\n"}),
    "initializer": ("", {INIT: "PostsController.skip_before_action :{0}, if: :json?\n"}),
    "twice": "skip_before_action :{0}, if: :json?\n  skip_before_action :{0}, unless: :json?",
}


def state(tmp_path, form, login, name):
    lines, files = form if isinstance(form, tuple) else (form, {})
    check, app, sets = LOGIN[login]
    name = {"tok": "tok", "check": check}[name]
    fill = lambda t: t.replace("{0}", name).replace("{{", "{").replace("}}", "}")  # noqa: E731
    app += defm("tok", sets) + defm("json?", "request.format.json?") + "  PAGES = %i[index]\n  OPTS = { if: :json? }\n"
    reset_cache()
    return resolve(tmp_path, "index", app=app, ctrl="  " + fill(lines) + "\n" + IDX,
                   extra_files={**MODEL, **{p: fill(t) for p, t in files.items()}}).state


@pytest.mark.parametrize("login", LOGIN)
@pytest.mark.parametrize("form", MAYBE)
def test_a_callback_that_may_still_run_counts(tmp_path, form, login):
    assert state(tmp_path, MAYBE[form], login, "tok") == UNKNOWN


@pytest.mark.parametrize("login", LOGIN)
@pytest.mark.parametrize("form", MAYBE)
def test_a_login_check_that_may_be_skipped_does_not_protect(tmp_path, form, login):
    lines, files = MAYBE[form] if isinstance(MAYBE[form], tuple) else (MAYBE[form], {})
    # without the callback that logs somebody in: only the skip of the check itself is left
    assert state(tmp_path, ("skip_before_action :tok\n  " + lines, files), login, "check") == UNKNOWN


@pytest.mark.parametrize("login", LOGIN)
@pytest.mark.parametrize("line", ["skip_before_action :tok", "skip_before_action :tok, only: :index", "skip_before_action :tok, except: :show",
                                  "skip_before_action :tok, raise: false"])
def test_a_certain_skip_still_removes_the_callback(tmp_path, line, login):
    assert state(tmp_path, line, login, "tok") == PROTECTED


@pytest.mark.parametrize("login", LOGIN)
def test_a_certain_skip_for_another_action_removes_nothing(tmp_path, login):
    assert state(tmp_path, "skip_before_action :tok, only: :show", login, "tok") == UNKNOWN
    assert state(tmp_path / "check", "skip_before_action :tok\n  skip_before_action :{0}, only: :show", login, "check") == PROTECTED


@pytest.mark.parametrize("login", LOGIN)
def test_a_certain_skip_of_the_check_is_anonymous(tmp_path, login):
    assert state(tmp_path, "skip_before_action :tok\n  skip_before_action :{0}", login, "check") == ANONYMOUS


def test_a_conditional_skip_of_a_harmless_callback_keeps_the_login(tmp_path):
    app = "  before_action :zz\n  before_action :authenticate_user!\n" + defm("zz", "I18n.locale = :en")
    ctrl = "  skip_before_action :zz, if: -> { request.format.json? }\n" + IDX
    assert resolve(tmp_path, "index", app=app, ctrl=ctrl, extra_files=MODEL).state == PROTECTED


# -- a class macro that skips or declares callbacks -------------------------------------------------------------------------------
SKIP = "skip_before_action :authenticate_user!"


def macro_state(tmp_path, body, call="open_up", where="self", first="", files=None):
    text = f"def open_up\n{body}\nend\n"
    line, more = "", dict(files or {})
    if where == "self":
        text = text.replace("def open_up", "def self.open_up")
        own = "  " + text
    else:
        own, line = "", {"class-methods": "  include H\n", "extend": "  extend H\n"}[where]
        inner = "class_methods do\n" + text + "end\n" if where == "class-methods" else text
        more[HOOKS] = "module H\n" + ("  extend ActiveSupport::Concern\n" if where == "class-methods" else "") + inner + "end\n"
    app = line + first + "  before_action :authenticate_user!\n" + own + defm("tok", LOGIN["devise"][2])
    reset_cache()
    return resolve(tmp_path, "index", app=app, ctrl=(f"  {call}\n" if call else "") + IDX, extra_files={**MODEL, **more}).state


@pytest.mark.parametrize("where", ["self", "class-methods", "extend"])
@pytest.mark.parametrize("body", [SKIP, SKIP + ", only: :index", SKIP + ", if: :x?", "send(:skip_before_action, :authenticate_user!)",
                                  "skip_callback :process_action, :before, :authenticate_user!", "class_eval { " + SKIP + " }"])
def test_a_class_macro_that_skips_the_check_does_not_protect(tmp_path, where, body):
    assert macro_state(tmp_path, body, where=where) == UNKNOWN


@pytest.mark.parametrize("kw", [
    {"body": "again", "first": "  def self.again\n    " + SKIP + "\n  end\n"},
    {"body": SKIP, "call": "", "files": {INIT: "PostsController.open_up\n"}},
    {"body": SKIP, "call": "open_up if Rails.env.test?"},
    {"body": SKIP, "call": "send(:open_up)"},
    {"body": SKIP, "call": "self.open_up"},
    {"body": "prepend_before_action :tok"},
], ids=["nested", "initializer", "in-if", "sent", "self", "declares"])
def test_a_class_macro_reached_another_way_does_not_protect(tmp_path, kw):
    assert macro_state(tmp_path, **kw) == UNKNOWN


@pytest.mark.parametrize("kw", [
    {"body": SKIP, "call": ""},
    {"body": "skip_before_action :verify_authenticity_token"},
    {"body": "skip_before_action :verify_authenticity_token, raise: false, only: :index"},
    {"body": "after_action :log"}, {"body": "layout 'x'"}, {"body": "open_up"},
], ids=["not-called", "forgery", "forgery-options", "after", "layout", "recursive"])
def test_a_class_macro_that_does_not_touch_the_login_keeps_it(tmp_path, kw):
    assert macro_state(tmp_path, **kw) == PROTECTED
