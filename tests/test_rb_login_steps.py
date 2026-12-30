"""Two login steps: a project method that only shares a framework method's name does not unprove a login check when it
cannot reach a controller, and Devise's token login before `authenticate_user!` is an ordinary login. Every case that
may leave a route open has to stay UNKNOWN."""
import pytest
from test_rb_auth_rails import IDX, resolve
from test_rb_proven_forms import ALL_FORMS, BLOCK, F3_APP, FRAMEWORK_NAMES, GUARDED, defm

from languages.ruby.engine.auth import ANONYMOUS, PROTECTED, UNKNOWN, UNPROTECTED
from languages.ruby.engine.project import reset_cache

HELPER = "app/helpers/application_helper.rb"


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


def auth(tmp_path, app=GUARDED, ctrl=IDX, action="index", **kw):
    reset_cache()
    return resolve(tmp_path, action, app=app, ctrl=ctrl, **kw)


def state(tmp_path, app=GUARDED, **kw):
    return auth(tmp_path, app, **kw).state


def helper(body="  def head(list)\n    list.first\n  end", name="ApplicationHelper"):
    return f"module {name}\n{body}\nend\n"


# -- step 1: only real changes to controllers or the framework -----------------------------------------------------------
@pytest.mark.parametrize("name", [n for n in FRAMEWORK_NAMES if n not in ("current_user", "render", "raise")])
def test_a_view_helper_with_a_framework_name_is_harmless(tmp_path, name):
    files = {HELPER: helper(f"  def {name}(*)\n    1\n  end"), "app/mailers/mailer.rb":
             "class Mailer < ActionMailer::Base\n  helper ApplicationHelper\nend\n"}
    assert state(tmp_path / "f1", extra_files=files) == PROTECTED
    assert state(tmp_path / "route", "", routes=BLOCK, extra_files=files) == PROTECTED


def test_every_helper_name_keeps_a_devise_login(tmp_path):
    for n in ("current_user", "render", "raise"):
        assert state(tmp_path / n, extra_files={HELPER: helper(f"  def {n}\n    1\n  end")}) == PROTECTED


def test_a_check_that_uses_the_name_itself_stays_unknown(tmp_path):
    files = {HELPER: helper("  def redirect_to(*)\n  end")}
    assert state(tmp_path, F3_APP, extra_files=files) == UNKNOWN


@pytest.mark.parametrize("path,text", [
    ("app/components/card_component.rb", "class CardComponent < ViewComponent::Base\n  def head(t)\n    t\n  end\nend\n"),
    ("app/models/admin/box.rb", "module Admin\n  class Box\n    def authenticate!\n      1\n    end\n  end\nend\n"),
], ids=["component", "nested-model"])
def test_an_app_class_that_is_no_controller_is_harmless(tmp_path, path, text):
    assert state(tmp_path, extra_files={path: text}) == PROTECTED


@pytest.mark.parametrize("files", [
    {"app/controllers/other_controller.rb": "class OtherController < ActionController::Base\n  include ApplicationHelper\nend\n"},
    {"config/initializers/x.rb": "ActiveSupport.on_load(:action_controller) do\n  helper_method :a\n  include ApplicationHelper\nend\n"},
    {"config/initializers/x.rb": "SomeGem::Base.include(ApplicationHelper)\n"},
    {"config/initializers/x.rb": "Object.include ::ApplicationHelper\n"},
    {"config/initializers/x.rb": "SomeGem.mixins << ApplicationHelper\n"},
    {"config/initializers/x.rb": "SomeGem.mixin = 'ApplicationHelper'\n"},
    {"config/initializers/x.rb": "SomeGem.mixin = :ApplicationHelper\n"},
    {"config/initializers/x.rb": "SomeGem.mixin = \"#{x}ApplicationHelper\"\n"},
    {"app/models/a.rb": "class A\n  include SomeGem.pick(:x)\nend\n"},
    {"app/models/a.rb": "class A\n  B.send(:include, chosen)\nend\n"},
    {"lib/more.rb": "module ApplicationHelper\n  def head\n  end\nend\n"},
    {"lib/more.rb": "ApplicationHelper.module_eval do\n  def tail\n  end\nend\n"},
], ids=["controller", "on-load", "gem", "object", "list", "string", "symbol", "interpolated", "unread-mixin",
        "unread-send", "second-file", "module-eval"])
def test_a_helper_that_may_reach_a_controller_is_unknown(tmp_path, files):
    assert state(tmp_path, extra_files={HELPER: helper(), **files}) == UNKNOWN


@pytest.mark.parametrize("path,text", [
    ("lib/application_helper.rb", helper()),                                      # not a view helper
    ("app/controllers/concerns/open.rb", helper(name="Open")),
    ("app/helpers/application_helper.rb", helper(name="SomeGem::Base")),          # the file reopens something else
    ("app/helpers/application_helper.rb", "class Object\n  def head\n  end\nend\n"),
    ("app/helpers/application_helper.rb", "def head\nend\n" + helper("")),
    ("app/helpers/application_helper.rb", helper("  SomeGem::Base.class_eval do\n    def head\n    end\n  end")),
    ("app/helpers/application_helper.rb", helper("  define_method(:head) { 1 }")),
    ("app/helpers/application_helper.rb", helper("  def head(\n")),               # not readable
    ("app/helpers/devise/base.rb", helper(name="Devise::Base")),
    ("app/models/object.rb", "class Object\n  def head\n  end\nend\n"),
    ("app/models/string.rb", "class String\n  def head\n  end\nend\n"),
    ("app/models/mix.rb", helper(name="Mix")),                                    # a module outside app/helpers
    ("app/lib/gate_controller.rb", "class GateController < SomeGem::Base\n  def head\n  end\nend\n"),
    ("app/lib/gate.rb", "class Gate < ActionController::Metal\n  def head\n  end\nend\n"),
    ("app/lib/gate.rb", "class Gate < Devise::FailureApp\n  def redirect_to(*)\n  end\nend\n"),
], ids=["lib", "concern", "other-name", "object-in-helper", "top-level", "class-eval", "define-method", "partial",
        "devise", "object", "string", "module", "controller-name", "metal", "failure-app"])
def test_a_definition_that_may_change_the_framework_is_unknown(tmp_path, path, text):
    assert state(tmp_path, extra_files={path: text}) == UNKNOWN


def test_an_app_class_that_others_inherit_is_unknown(tmp_path):
    files = {"app/lib/gate.rb": "class Gate < SomeGem::Base\n  def head\n  end\nend\n",
             "app/controllers/x_controller.rb": "class XController < Gate\nend\n"}
    assert state(tmp_path, extra_files=files) == UNKNOWN


def test_reading_the_helper_proxy_is_harmless(tmp_path):
    files = {"app/models/post.rb": "class Post\n  def t\n    ActionController::Base.helpers.strip_tags(x)\n  end\nend\n"}
    for i, app in enumerate(ALL_FORMS):
        assert state(tmp_path / str(i), app, extra_files=files) == PROTECTED


@pytest.mark.parametrize("text", [
    "ActionController::Base.helpers(Open)", "ActionController::Base.helpers do\n  def x\n  end\nend",
    "ActionController::Base.helpers(&blk)", "ActionController::Base.send(:helpers, Open)",
    "ActionController::Base.helpers(a: 1)", "ActionController::Base.helpers(*list)",
], ids=["module", "block", "block-pass", "send", "option", "splat"])
def test_the_helper_dsl_on_a_framework_class_is_unknown(tmp_path, text):
    assert state(tmp_path, extra_files={"lib/x.rb": text + "\n"}) == UNKNOWN


# -- step 2: Devise token login ------------------------------------------------------------------------------------------
TOKEN = ("user_token = params[:auth_token].presence\n"
         "user = user_token && User.find_by(authentication_token: user_token)\n"
         "sign_in user, store: false if user")
TO_S = TOKEN.replace("authentication_token: user_token", "authentication_token: user_token.to_s")
USER = ("class User\n  include Mongoid::Document\n  devise :database_authenticatable\n"
        "  field :authentication_token, type: String\n{}\nend\n")
RECORD = "class User < ActiveRecord::Base\n  devise :database_authenticatable\nend\n"
GEMS = "GEM\n  specs:\n    devise (4.9.4)\n    rails (7.1.0)\n"


def files(user="", lock=GEMS, **extra):
    return {"app/models/user.rb": USER.format(user), "Gemfile.lock": lock, **extra}


def token_app(body=TOKEN, after="  before_action :authenticate_user!\n", more=""):
    return "  before_action :authenticate_user_from_token!\n" + after + defm("authenticate_user_from_token!", body) + more


def tok(tmp_path, body=TOKEN, *, extra=None, **kw):
    return state(tmp_path, token_app(body, **kw), extra_files=files() if extra is None else extra)


KEYED = TOKEN.replace(":auth_token]", "User.token_authentication_key]")


@pytest.mark.parametrize("body", [
    TOKEN,
    TOKEN.replace("sign_in user, store: false if user", "if user\n  sign_in(user, store: false)\nend"),
    TOKEN.replace("find_by(authentication_token: user_token)", "find_by_authentication_token(user_token)"),
    TOKEN.replace("find_by(authentication_token: user_token)", "find_by_authentication_token(user_token.to_s)"),
    TOKEN.replace(":auth_token", "'auth_token'").replace("user_token", "t").replace("user ", "u ")
         .replace("if user", "if u").replace("sign_in user", "sign_in u"),
], ids=["plain", "if-block", "finder", "finder-to-s", "other-names"])
def test_devise_token_login_then_authenticate_is_protected(tmp_path, body):
    assert tok(tmp_path, body) == PROTECTED


def test_the_parameter_name_may_come_from_a_plain_method_of_the_model(tmp_path):
    key = "  def self.token_authentication_key\n    {}\n  end"
    assert tok(tmp_path / "a", KEYED, extra=files(key.format(":auth_token"))) == PROTECTED
    assert tok(tmp_path / "b", KEYED, extra=files(key.format("sign_in(User.first)"))) == UNKNOWN
    assert tok(tmp_path / "c", KEYED, extra=files()) == UNKNOWN


def test_token_login_alone_never_protects(tmp_path):
    assert tok(tmp_path / "none", after="") in (UNKNOWN, UNPROTECTED)
    skip = "  skip_before_action :authenticate_user!, only: [:index]\n" + IDX
    a = auth(tmp_path / "skip", token_app(), skip, extra_files=files())
    assert a.state in (UNKNOWN, ANONYMOUS)
    assert auth(tmp_path / "show", token_app(), skip, "show", extra_files=files()).state == PROTECTED


OLD = GEMS.replace("7.1.0", "4.2.11")


@pytest.mark.parametrize("body,user,lock,want", [
    (TOKEN, USER.format(""), GEMS, PROTECTED),
    (TOKEN, USER.format(""), OLD, UNKNOWN),                      # Rails 4 params are a Hash: ?auth_token[$ne]=x
    (TOKEN, USER.format("").replace(", type: String", ""), GEMS, UNKNOWN),
    (TOKEN, USER.format("").replace("type: String", "type: Object"), GEMS, UNKNOWN),
    (TOKEN, USER.format("").replace("field :authentication_token", "field :token"), GEMS, UNKNOWN),
    (TOKEN, RECORD, GEMS, UNKNOWN),                              # ?auth_token[]= matches every user with an empty token
    (TO_S, RECORD, GEMS, PROTECTED),
    (TO_S, RECORD, OLD, PROTECTED),
    (TO_S, USER.format(""), OLD, PROTECTED),
], ids=["mongoid", "mongoid-rails4", "untyped", "other-type", "other-field", "record", "record-to-s", "record-to-s-rails4",
        "mongoid-to-s-rails4"])
def test_a_token_that_may_not_be_text(tmp_path, body, user, lock, want):
    assert tok(tmp_path, body, extra={"app/models/user.rb": user, "Gemfile.lock": lock}) == want


@pytest.mark.parametrize("line", [
    "ApplicationController.prepend Tok", "Rails.application.config.to_prepare do\n  PostsController.include Tok\nend",
    "", "ApplicationController.class_eval do\n  def authenticate_user_from_token!\n    sign_in User.first\n  end\nend",
], ids=["prepend", "to-prepare", "unused", "class-eval"])
def test_a_second_definition_of_the_token_method_is_unknown(tmp_path, line):
    tokm = "module Tok\n" + defm("authenticate_user_from_token!", "sign_in User.find(params[:id])") + "end\n"
    extra = files(**{"app/controllers/concerns/tok.rb": tokm, "config/initializers/x.rb": line + "\n"})
    assert tok(tmp_path, extra=extra) == UNKNOWN


@pytest.mark.parametrize("old,new", [
    ("user_token && User.find_by", "User.find_by"),                              # no token finds a user without one
    (".presence", ""),                                                           # an empty token does too
    ("user_token && ", "user_token || "),
    ("user_token && ", "params[:x] && "),
    ("authentication_token: user_token", "id: user_token"),
    ("authentication_token: user_token", "email: user_token"),
    ("authentication_token: user_token", "authentication_token: params[:t]"),
    ("authentication_token: user_token", "authentication_token: nil"),
    ("authentication_token: user_token", "authentication_token: [user_token, nil]"),
    ("authentication_token: user_token", "authentication_token: user_token, admin: nil"),
    ("User.find_by(authentication_token: user_token)", "User.find(user_token)"),
    ("User.find_by(authentication_token: user_token)", "User.find_by(user_token)"),
    ("User.find_by(authentication_token: user_token)", "User.find_or_create_by(authentication_token: user_token)"),
    ("User.find_by(authentication_token: user_token)", "User.where(authentication_token: user_token).first"),
    ("User.find_by(authentication_token: user_token)", "(User.find_by(authentication_token: user_token) || User.first)"),
    ("User.find_by(authentication_token: user_token)", "User.find_by(authentication_token: user_token) { User.first }"),
    ("User.find_by", "users.find_by"),
    ("User.find_by", "Missing.find_by"),
    ("sign_in user,", "sign_in User.first,"),
    ("sign_in user,", "sign_in :user, user,"),
    ("store: false if user", "store: false"),
    ("store: false if user", "store: false unless user"),
    ("store: false if user", "store: false if user_token"),
    ("sign_in user, store: false if user", "sign_in user if user"),
    ("sign_in user, store: false if user", "sign_in user, store: false, bypass: true if user"),
    ("sign_in user, store: false if user", "sign_in user, store: true if user"),
    ("sign_in user, store: false if user", "if user\n  sign_in user, store: false\nelse\n  sign_in User.first\nend"),
    ("sign_in user, store: false if user", "user = User.first\nsign_in user, store: false if user"),
    ("sign_in user, store: false if user", "sign_in user, store: false if user\nsession[:user_id] = params[:id]"),
    ("params[:auth_token]", "cookies[:auth_token]"),
    ("params[:auth_token]", "params[sign_in(User.first)]"),
    ("user = user_token", "user_token = user_token"),
    ("user_token = params", "@user_token = params"),
], ids=lambda v: v if len(v) < 45 else v[:45])
def test_a_token_login_that_is_not_the_plain_form_is_unknown(tmp_path, old, new):
    body = TOKEN.replace(old, new)
    assert body != TOKEN
    assert tok(tmp_path, body) == UNKNOWN


@pytest.mark.parametrize("extra", [
    files("  def self.find_by(*)\n    first\n  end"),
    files("  extend Finder", **{"lib/finder.rb": "module Finder\n  def find_by(*)\n    first\n  end\nend\n"}),
    files("  class << self\n    alias_method :find_by, :any\n  end"),
    files(**{"lib/s.rb": "class String\n  def presence\n    'x'\n  end\nend\n"}),
    files(**{"lib/s.rb": "class String\n  def blank?\n    false\n  end\nend\n"}),
    files(**{"app/controllers/concerns/p.rb": "module P\n  def params\n    {}\n  end\nend\n"}),
    files(**{"lib/s.rb": "module Devise::Controllers::Helpers\n  def x\n  end\nend\n"}),
    files(**{"lib/s.rb": "Warden::Strategies.add(:t) do\nend\n"}),
    files(**{"config/initializers/w.rb": "Warden::Manager.after_set_user do |u, a, o|\n  a.set_user(User.first)\nend\n"}),
    files(lock=GEMS.replace("7.1.0", "4.1.16")),
    files(lock="GEM\n  specs:\n    devise (4.9.4)\n"),
], ids=["find-by", "extended-find-by", "aliased-find-by", "presence", "blank", "params", "devise-helpers", "strategy",
        "warden-hook", "old-rails", "unknown-rails"])
def test_a_token_login_that_the_project_may_change_is_unknown(tmp_path, extra):
    # The bare token needs a known Rails 5 or later.
    assert tok(tmp_path, extra=extra) == UNKNOWN


@pytest.mark.parametrize("text", [
    "class Notice < ActiveRecord::Base\n  def params\n    request['params']\n  end\nend\n",
    "module Api\n  class Parser\n    attr_reader :params, :error\n  end\nend\n",
    "class Form\n  delegate :params, to: :view\nend\n",
], ids=["def", "attr-reader", "delegate"])
def test_params_of_another_class_is_not_the_controllers(tmp_path, text):
    assert tok(tmp_path, extra=files(**{"app/models/other.rb": text})) == PROTECTED


@pytest.mark.parametrize("path,text", [
    ("app/controllers/application_controller2.rb", "class ApplicationController\n  def params\n    {}\n  end\nend\n"),
    ("app/controllers/application_controller2.rb", "class ApplicationController\n  attr_reader :params\nend\n"),
    ("app/controllers/posts2.rb", "class PostsController\n  delegate :params, to: :other\nend\n"),
    ("lib/x.rb", "class Object\n  def params\n    {}\n  end\nend\n"),
    ("lib/x.rb", "def params\n  {}\nend\n"),
    ("lib/x.rb", "module Paramy\n  attr_reader :params\nend\n"),
    ("lib/x.rb", "class A\n  B.class_eval do\n    def params\n    end\n  end\nend\n"),
    ("lib/x.rb", "class A\n  B.attr_reader :params\nend\n"),
    ("lib/x.rb", "class A\n  def x\n    define_method(:params) { 1 }\n  end\nend\n"),
    ("lib/x.rb", "class A\n  alias_method :params, :other\nend\n"),
], ids=["reopened", "reopened-reader", "subclass", "object", "top-level", "module", "class-eval", "other-receiver",
        "nested", "alias"])
def test_params_that_may_be_the_controllers_is_unknown(tmp_path, path, text):
    assert tok(tmp_path, extra=files(**{path: text})) == UNKNOWN


def test_the_token_method_that_the_controller_really_runs_counts(tmp_path):
    ctrl = IDX + defm("authenticate_user_from_token!", "sign_in User.find(params[:id])")
    assert auth(tmp_path, token_app(), ctrl, extra_files=files()).state == UNKNOWN


def test_other_code_before_the_check_still_counts(tmp_path):
    more = "  prepend_before_action :pick\n" + defm("pick", "sign_in User.find(params[:id])")
    assert tok(tmp_path, more=more) == UNKNOWN


def test_token_login_needs_devise(tmp_path):
    assert state(tmp_path, token_app(), gem=False,
                 extra_files=files(lock="GEM\n  specs:\n    rails (7.1.0)\n")) == UNKNOWN
