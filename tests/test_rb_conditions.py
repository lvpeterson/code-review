"""The `if:` / `unless:` of a callback counts as code that may set the user unless every part of it is proven harmless
(`engine/conditions.py`). FORMS holds every way of writing such a line that a review found, each with a condition that logs
somebody in, for an app with Devise and for one with its own login check."""
import textwrap

import pytest
from test_rb_auth_rails import IDX, resolve
from test_rb_own_login import CHECK, HOOKS, INIT, MODEL
from test_rb_proven_forms import defm

from languages.ruby.engine.auth import PROTECTED, UNKNOWN
from languages.ruby.engine.project import reset_cache

PF = "protect_from_forgery unless: :ask?"


def concern(body, form="class_methods do", line="tok"):
    text = f"module H\n  extend ActiveSupport::Concern\n  {form}\n" + textwrap.indent(body, "    ") + "\n  end\nend\n"
    return f"include H\n{line}", {HOOKS: text}


def macro(line, form="module ClassMethods"):
    return concern(f"def tok\n  {line}\nend", form)


# name -> (lines of the class body, other files, lines after the check's own class body)
FORMS = {
    # the condition itself
    "symbol": "before_action :zz, if: :ask?", "unless": "before_action :zz, unless: :ask?",
    "string": "before_action :zz, if: 'ask?'", "string-code": "before_action :zz, if: 'zz && ask?'",
    "array": "before_action :zz, if: [:zz, :ask?]", "percent-array": "before_action :zz, if: %i[zz ask?]",
    "lambda": "before_action :zz, if: -> { ask? }", "array-lambda": "before_action :zz, if: [:zz, -> { ask? }]",
    "lambda-param": "before_action :zz, if: ->(c) { c.ask? }", "lambda-send": "before_action :zz, if: ->(c) { c.send(:ask?) }",
    "proc": "before_action :zz, if: proc { |c| c.ask? }", "proc-new": "before_action :zz, if: Proc.new { ask? }",
    "to-proc": "before_action :zz, if: :ask?.to_proc", "method-object": "before_action :zz, if: method(:ask?)",
    "ternary": "before_action :zz, if: (Rails.env.test? ? :zz : :ask?)",
    "constant": "COND = -> { ask? }\nbefore_action :zz, if: COND", "splat": "OPTS = { if: :ask? }\nbefore_action :zz, **OPTS",
    "rocket": "before_action :zz, :if => :ask?", "braces": "before_action :zz, { if: [:ask?] }",
    "helper-chain": ("before_action :zz, if: :a?", {}, defm("a?", "b?") + defm("b?", "request.format.json? || ask?")),
    "alias": ("before_action :zz, if: :json?", {}, "  alias json? ask?\n"),
    "alias-method": ("before_action :zz, if: :json?", {}, "  alias_method :json?, :ask?\n"),
    "define-method": "define_method(:json?) { ask? }\nbefore_action :zz, if: :json?",
    # together with a name that is harmless
    "devise-or": "before_action :zz, unless: -> { devise_controller? || ask? }",
    "devise-array": "before_action :zz, unless: [:devise_controller?, :ask?]",
    "signed-in-or": "before_action :zz, unless: -> { user_signed_in? || ask? }",
    "if-and-unless": "before_action :zz, if: :ask?, unless: :devise_controller?",
    "sign-in-first": "before_action :zz, unless: -> { sign_in(User.find(params[:as])) if params[:as]; devise_controller? }",
    "helper-devise": ("before_action :zz, unless: :a?", {}, defm("a?", "devise_controller? || ask?")),
    # other macros
    "around": "around_action :zz, if: :ask?", "prepend": "prepend_before_action :zz, if: :ask?",
    "block": "before_action(if: :ask?) { 1 }", "forgery": PF, "forgery-lambda": "protect_from_forgery if: -> { ask? }",
    "skip-forgery": "skip_forgery_protection if: :ask?", "self-receiver": "self.protect_from_forgery unless: :ask?",
    "skip": "before_action :zz\nskip_before_action :zz, unless: :ask?",
    "skip-token": "skip_before_action :verify_authenticity_token, raise: false, if: -> { ask? }",
    "force-ssl": "force_ssl if: :ask?", "rate-limit": "rate_limit to: 1, within: 1, if: :ask?",
    "rate-limit-by": "rate_limit to: 1, within: 1, by: -> { ask? }",
    "with-options": "with_options if: :ask? do\n  protect_from_forgery\nend",
    "with-options-param": "with_options(if: :ask?) do |o|\n  o.protect_from_forgery with: :null_session\nend",
    "strategy": ("protect_from_forgery with: Strat", {"lib/strat.rb": "class Strat\n  def initialize(c)\n    @c = c\n  end\n"
                 "  def handle_unverified_request\n    @c.send(:ask?)\n  end\nend\n"}),
    # a callback that does not run for the action
    "except": "before_action :zz, except: [:index], if: :ask?", "except-lambda": "before_action :zz, except: :index, if: -> { ask? }",
    "except-block": "before_action(except: :index, if: :ask?) { 1 }",
    "except-around": "around_action :zz, except: [:index], if: :ask?",
    "partial-skip": "before_action :zz, if: :ask?\nskip_before_action :zz, only: :index",
    # where the line stands
    "trailing-unless": PF + " unless Rails.env.test?", "in-if": f"if Rails.env.production?\n  {PF}\nend",
    "and": "Rails.env.production? && protect_from_forgery(unless: :ask?)", "each": "[1].each { " + PF + " }",
    "self-macro": f"def self.tok\n  {PF}\nend\ntok", "class-self": f"class << self\n  def tok\n    {PF}\n  end\nend\ntok",
    "class-methods-do": macro(PF, "class_methods do"), "class-methods-module": macro(PF),
    "module-devise-or": macro("protect_from_forgery unless: -> { devise_controller? || ask? }"),
    "module-devise-array": macro("protect_from_forgery unless: [:devise_controller?, :ask?]"),
    "module-if-unless": macro("protect_from_forgery if: :ask?, unless: :devise_controller?"),
    "module-except": macro("before_action :zz, except: [:index], if: :ask?"),
    "macro-argument": "def self.tok(cond)\n  protect_from_forgery if: cond\nend\ntok :ask?",
    "macro-keyword": "def self.tok(cond:)\n  skip_forgery_protection if: cond\nend\ntok cond: :ask?",
    "macro-block": "def self.tok(&b)\n  protect_from_forgery unless: b\nend\ntok { ask? }",
    "macro-options": "def self.tok(o = {})\n  protect_from_forgery(**o)\nend\ntok({ if: :ask? })",
    "macro-hash": "def self.tok(o = {})\n  protect_from_forgery(o)\nend\ntok({ if: :ask? })",
    "included-do": concern(PF, "included do", ""),
    "hook": ("include H", {HOOKS: f"module H\n  def self.included(base)\n    base.{PF}\n  end\nend\n"}),
    "hook-eval": ("include H", {HOOKS: f"module H\n  def self.included(base)\n    base.class_eval do\n      {PF}\n    end\n  end\nend\n"}),
    "hook-extend": ("include H\ntok", {HOOKS: "module H\n  def self.included(base)\n    base.extend Macros\n  end\nend\n"
                                       f"module Macros\n  def tok\n    {PF}\n  end\nend\n"}),
    "class-eval": ("", {INIT: f"ApplicationController.class_eval do\n  {PF}\nend\n"}),
    "class-eval-string": ("", {INIT: f"ApplicationController.class_eval \"{PF}\"\n"}),
    "by-name": ("", {INIT: f"ApplicationController.{PF}\n"}),
    "by-list": ("", {INIT: "[ApplicationController].each { |c| c." + PF + " }\n"}),
    "constantize": ("", {INIT: f"'ApplicationController'.constantize.{PF}\n"}),
    "sent": ("", {INIT: "ApplicationController.send(:protect_from_forgery, unless: :ask?)\n"}),
    "on-load": ("", {INIT: "ActiveSupport.on_load(:action_controller) { " + PF + " }\n"}),
    "reopened": ("", {"lib/x.rb": f"class ApplicationController\n  {PF}\nend\n"}),
    "installer": ("", {INIT: f"class Installer\n  def self.install(base)\n    base.{PF}\n  end\nend\nInstaller.install(ApplicationController)\n"}),
}
ASKS = {"devise": "sign_in(User.find(params[:as])) if params[:as]\ntrue",
        "own": "@user = User.find_by(api_token: params[:api_token])\n@user.present?"}
LOGIN = {"devise": "  before_action :authenticate_user!\n",
         "own": "  before_action :load_user\n  before_action :require_user\n"
                + defm("load_user", "@user ||= User.find_by(id: session[:user_id])") + defm("require_user", CHECK)}


def state(tmp_path, form, ask, login, ctrl=IDX):
    first, files, more = (*((form, {}) if isinstance(form, str) else form), "")[:3]
    app = (textwrap.indent(first, "  ") + "\n" if first else "") + LOGIN[login] + defm("ask?", ask) + defm("zz", "1") + more
    reset_cache()
    return resolve(tmp_path, "index", app=app, ctrl=ctrl, extra_files={**MODEL, **files}).state


@pytest.mark.parametrize("login", LOGIN)
@pytest.mark.parametrize("form", FORMS)
def test_a_condition_that_logs_somebody_in_is_unknown(tmp_path, form, login):
    assert state(tmp_path, FORMS[form], ASKS[login], login) == UNKNOWN


HARMLESS = {
    "format": "request.format.json?", "header": "request.headers['X-Api'].present?", "params": "params[:format] == 'json'",
    "env": "Rails.env.production?", "env-var": "ENV['X'] == '1'", "literal": "true",
    "several": "request.xhr? || request.path.start_with?('/api') && !request.get?", "action": "action_name == 'index'",
    "devise": "devise_controller?", "signed-in": "user_signed_in? || current_user.nil?", "helper": "other?",
    "steps": "return false if request.format.html?\nrequest.post?",
}
PLAIN = ["symbol", "string", "array", "lambda", "lambda-param", "proc", "proc-new", "helper-chain", "devise-or", "devise-array",
         "if-and-unless", "around", "forgery", "forgery-lambda", "skip-forgery", "skip-token", "except", "partial-skip",
         "trailing-unless", "in-if", "class-methods-do", "class-methods-module", "included-do", "class-eval", "by-name", "on-load"]


@pytest.mark.parametrize("body", HARMLESS)
def test_a_harmless_condition_keeps_the_login(tmp_path, body):
    form = ("before_action :zz, if: :ask?\nprotect_from_forgery unless: -> { ask? }", {}, defm("other?", "request.format.json?"))
    assert state(tmp_path, form, HARMLESS[body], "devise") == PROTECTED


@pytest.mark.parametrize("form", PLAIN)
def test_a_harmless_condition_may_stand_anywhere(tmp_path, form):
    assert state(tmp_path, FORMS[form], "request.format.json?", "devise") == PROTECTED


@pytest.mark.parametrize("ask", [
    "a_gems_method?", "current_user.admin?", "@x.y?", "User.exists?", "Current.user", "x = 1\nx", "session[:a]", "params.x!",
    "ask?", "authenticate_with_http_token { |t| t }", "request.env['x'].call", "COND.call", "request.instance_variable_set(:@a, 1)",
    "request.format.json? && a_gems_method?", "begin\n  true\nrescue\n  false\nend", "eval('x')", "request.format { ask2 }",
])
def test_a_condition_with_anything_else_in_it_is_unknown(tmp_path, ask):
    assert state(tmp_path, FORMS["symbol"], ask, "devise") == UNKNOWN


@pytest.mark.parametrize("files", [
    {INIT: "module Extra\n  def devise_controller?\n    sign_in(User.first)\n  end\nend\nApplicationController.prepend Extra\n"},
    {INIT: "ApplicationController.class_eval do\n  def devise_controller?\n    sign_in(User.first)\n  end\nend\n"},
    {HOOKS: "module H\n  def request\n    sign_in(User.first)\n    super\n  end\nend\n"},
    {INIT: "class ActionDispatch::Request\n  def format\n    x\n  end\nend\n"},
    {INIT: "String.class_eval do\n  def json?\n    x\n  end\nend\n"},
], ids=["prepended", "class-eval", "request", "request-class", "core-class"])
def test_a_known_name_that_the_project_redefines_is_not_harmless(tmp_path, files):
    form = ("before_action :zz, unless: -> { devise_controller? || request.format.json? }", files)
    assert state(tmp_path, form, "true", "devise") == UNKNOWN


@pytest.mark.parametrize("line", ["before_action :zz, only: [:show], if: :ask?", "before_action :zz, except: [:index], unless: :ask?",
                                  "after_action :zz, if: :ask?", "before_action :zz, if: :ask?\nskip_before_action :zz",
                                  "rate_limit to: 1, within: 1, only: :create, with: -> { redirect_to '/x' }"])
def test_a_condition_that_never_runs_before_the_check_does_not_count(tmp_path, line):
    assert state(tmp_path, line, ASKS["devise"], "devise") == PROTECTED


def test_a_condition_after_the_check_does_not_count(tmp_path):
    assert state(tmp_path, "", ASKS["devise"], "devise", ctrl="  before_action :zz, if: :ask?\n" + IDX) == PROTECTED


@pytest.mark.parametrize("files", [
    {"app/controllers/api_controller.rb": f"class ApiController < ActionController::Base\n  {PF}\nend\n"},
    {INIT: f"ApiController.class_eval do\n  {PF}\nend\n"},
    {HOOKS: f"module H\n  extend ActiveSupport::Concern\n  included do\n    {PF}\n  end\nend\n"},
    {INIT: "ActiveSupport.on_load(:active_record) { protect_from_forgery unless: :ask? }\n"},
], ids=["class", "class-eval", "concern", "other-hook"])
def test_a_line_of_another_class_does_not_count(tmp_path, files):
    assert state(tmp_path, ("", files), ASKS["devise"], "devise") == PROTECTED


def test_a_line_that_no_class_can_be_told_for_counts_for_every_controller(tmp_path):
    files = {HOOKS: "module H\n  def self.included(base)\n    base.skip_before_action :x, if: -> { token_login? }\n  end\nend\n"}
    assert state(tmp_path, ("", files), "true", "devise") == UNKNOWN
