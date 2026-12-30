"""A method replaced from outside its class (a startup file that mixes a module into a controller, a `class_eval` block or
string) and a user model with its own session lookup: a route that relies on the replaced code is never PROTECTED."""
import pytest
from test_rb_auth_rails import IDX, resolve
from test_rb_login_steps import files, token_app
from test_rb_proven_forms import F3_APP, GUARDED, HARMLESS, HARMLESS_DEF, chain, defm

from languages.ruby.engine.auth import PROTECTED, UNKNOWN
from languages.ruby.engine.outside import outside_methods
from languages.ruby.engine.project import get_project, reset_cache

INIT = "config/initializers/x.rb"
SWAP = "sign_in User.find(params[:id])"
APP = HARMLESS + GUARDED + HARMLESS_DEF


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


def state(tmp_path, app=APP, ctrl=IDX, **extra):
    reset_cache()
    return resolve(tmp_path, "index", app=app, ctrl=ctrl, extra_files={k: v for k, v in extra.get("files", {}).items()}).state


def mod(name="M", method="set_locale", body=SWAP):
    return f"module {name}\n{defm(method, body)}end\n"


OUTSIDE = {
    "prepend": "ApplicationController.prepend M\n",
    "include": "ApplicationController.include(M)\n",
    "send": "ApplicationController.send(:prepend, M)\n",
    "to-prepare": "Rails.application.config.to_prepare do\n  PostsController.prepend ::M\nend\n",
    "singleton": "ApplicationController.singleton_class.prepend M\n",
    "eval-block": f"ApplicationController.class_eval do\n{defm('set_locale', SWAP)}end\n",
    "eval-block-mixin": "ApplicationController.class_eval do\n  prepend M\nend\n",
    "eval-string": f"ApplicationController.class_eval \"def set_locale; {SWAP}; end\"\n",
    "eval-heredoc": f"PostsController.class_eval <<~RUBY\n{defm('set_locale', SWAP)}RUBY\n",
    "eval-interpolated": f"PostsController.class_eval <<~RUBY, __FILE__, 1\n  # #{{x}}\n{defm('set_locale', SWAP)}RUBY\n",
    "eval-unread-name": f"ApplicationController.class_eval \"def #{{n}}; {SWAP}; end\"\n",
    "any-receiver": "[ApplicationController].each { |c| c.prepend M }\n",
    "hook": "module Hook\n  def self.included(base)\n    base.prepend M\n  end\nend\n",
    "new-module": f"ApplicationController.prepend(Module.new do\n{defm('set_locale', SWAP)}end)\n",
    "object": "Object.prepend M\n",
}


@pytest.mark.parametrize("text", OUTSIDE.values(), ids=OUTSIDE)
def test_a_harmless_callback_replaced_from_outside_is_unknown(tmp_path, text):
    assert state(tmp_path, files={"lib/m.rb": mod(), INIT: text}) == UNKNOWN


@pytest.mark.parametrize("text", OUTSIDE.values(), ids=OUTSIDE)
def test_a_method_the_harmless_callback_calls_replaced_from_outside_is_unknown(tmp_path, text):
    app = "  before_action :first\n" + GUARDED + defm("first", "set_locale") + HARMLESS_DEF
    assert state(tmp_path, app, files={"lib/m.rb": mod(), INIT: text}) == UNKNOWN


@pytest.mark.parametrize("app,name", [(F3_APP, "cb"), (GUARDED, "authenticate_user!")], ids=["own", "devise"])
@pytest.mark.parametrize("text", OUTSIDE.values(), ids=OUTSIDE)
def test_a_check_replaced_from_outside_is_unknown(tmp_path, text, app, name):
    text = text.replace("set_locale", name).replace(SWAP, "true")
    assert state(tmp_path, app, files={"lib/m.rb": mod(method=name, body="true"), INIT: text}) == UNKNOWN


@pytest.mark.parametrize("text", [
    f"  class_eval \"def authenticate_user_from_token!; {SWAP}; end\"\n",
    f"  class_eval <<~RUBY\n{defm('authenticate_user_from_token!', SWAP)}  RUBY\n",
    f"  eval(\"def authenticate_user_from_token!; {SWAP}; end\")\n",
], ids=["string", "heredoc", "eval"])
def test_a_second_token_method_in_a_string_is_unknown(tmp_path, text):
    assert state(tmp_path / "plain", token_app(), files=files()) == PROTECTED
    assert state(tmp_path / "text", token_app(more=text), files=files()) == UNKNOWN


@pytest.mark.parametrize("text", [
    "Notice.prepend M\n", "SomeGem::Thing.prepend M\n", f"Notice.class_eval \"def set_locale; {SWAP}; end\"\n",
    "ApplicationController.prepend N\n", "Notice.class_eval \"def #{n}; 1; end\"\n",
], ids=["model", "library", "model-string", "other-method", "model-unread"])
def test_a_change_that_leaves_the_controller_alone_is_harmless(tmp_path, text):
    more = {"lib/m.rb": mod(), "lib/n.rb": mod("N", "other", "1"), "app/models/notice.rb": "class Notice\nend\n", INIT: text}
    assert state(tmp_path, files=more) == PROTECTED


def test_a_replacement_that_is_harmless_too_keeps_the_login(tmp_path):
    more = {"lib/m.rb": mod(body="I18n.locale = :en"), INIT: "ApplicationController.prepend M\n"}
    assert state(tmp_path, files=more) == PROTECTED


# -- the user model decides who a session belongs to ---------------------------------------------------------------------
FROM = "def self.serialize_from_session(key, salt = nil)\n    first\n  end"


@pytest.mark.parametrize("path,text", [
    ("app/models/user.rb", f"class User\n  {FROM}\nend\n"),
    ("app/models/user.rb", "class User\n  class << self\n    def serialize_from_session(*)\n      first\n    end\n  end\nend\n"),
    ("app/models/user.rb", "class User\n  define_singleton_method(:serialize_from_session) { |*| first }\nend\n"),
    ("app/models/user.rb", "class User\n  class_eval \"def self.serialize_from_session(*); first; end\"\nend\n"),
    ("app/models/concerns/s.rb", "module S\n  extend ActiveSupport::Concern\n  class_methods do\n"
                                 "    def serialize_from_session(*)\n      first\n    end\n  end\nend\n"),
    ("lib/s.rb", "module S\n  def serialize_from_session(*)\n    first\n  end\nend\n"),
    ("app/models/user.rb", "class User\n  def self.serialize_into_session(r)\n    [1, 2]\n  end\nend\n"),
], ids=["self", "singleton", "define", "string", "concern", "lib", "into"])
def test_a_model_with_its_own_session_lookup_is_unknown(tmp_path, path, text):
    for i, app in enumerate((GUARDED, chain("redirect_to '/' unless current_user"), chain("warden.authenticate!"))):
        assert state(tmp_path / str(i), app, files={path: text}) == UNKNOWN


def test_the_session_lookup_does_not_matter_to_a_check_without_devise(tmp_path):
    assert state(tmp_path, F3_APP, files={"app/models/user.rb": f"class User\n  {FROM}\nend\n"}) == PROTECTED


@pytest.mark.parametrize("text", [
    "ApplicationController.class_eval \"def authenticate_user!; true; end\"\n",
    "ApplicationController.class_eval \"def process_action(*); send(params[:a]); end\"\n",
    "ApplicationController.class_eval \"def dispatch(*); index; end\"\n",
    "ApplicationController.class_eval \"def run_callbacks(*); yield; end\"\n",
    "ApplicationController.class_eval \"alias authenticate_user! index\"\n",
    "ApplicationController.class_eval \"define_method(:authenticate_user!) { 1 }\"\n",
    "ApplicationController.class_eval \"alias_method :run_callbacks, :index\"\n",
], ids=["check", "process-action", "dispatch", "run-callbacks", "alias", "define-method", "alias-method"])
def test_ruby_in_a_string_that_changes_the_controller_is_unknown(tmp_path, text):
    assert state(tmp_path, GUARDED, files={INIT: text}) == UNKNOWN


@pytest.mark.parametrize("macro,names", [
    ("attr_reader", ["x"]), ("attr_writer", ["x="]), ("attr_accessor", ["x", "x="]), ("delegate", ["x"]),
])
def test_an_accessor_given_from_outside_replaces_the_method(tmp_path, macro, names):
    rest = ", to: :y" if macro == "delegate" else ""
    path = tmp_path / "config" / "initializers" / "x.rb"
    path.parent.mkdir(parents=True)
    path.write_text(f"Box.send(:{macro}, :x{rest})\n")
    (tmp_path / "box.rb").write_text("class Box\nend\n")
    reset_cache()
    project = get_project(tmp_path)
    for name in ("x", "x="):
        found = outside_methods(project, "Box", name)
        assert bool(found) == (name in names) and all(m.partial for m in found)


# -- an accessor declared in a `class_eval` string or through `send` replaces a method ---------------------------------------
@pytest.mark.parametrize("text", [
    'ApplicationController.class_eval "attr_reader :NAME"\n', "ApplicationController.class_eval \"attr 'NAME'\"\n",
    'ApplicationController.class_eval "attr_accessor :NAME"\n', 'ApplicationController.class_eval "delegate :NAME, to: :x"\n',
    "ApplicationController.class_eval do\n  send :attr_reader, :'NAME'\nend\n",
    "ApplicationController.class_eval do\n  self.send(:attr_accessor, :'NAME')\nend\n",
    "ApplicationController.class_eval do\n  send :attr, :'NAME'\nend\n",
    "ApplicationController.class_eval do\n  attr :'NAME'\nend\n",
    "ApplicationController.class_eval \"send :attr_reader, :'NAME'\"\n",
    "ApplicationController.send(:attr, :'NAME')\n",
], ids=["string", "string-attr", "string-accessor", "string-delegate", "send", "self-send", "send-attr", "attr",
        "string-send", "sent-attr"])
@pytest.mark.parametrize("app,name", [(F3_APP, "cb"), (GUARDED, "authenticate_user!")], ids=["own", "devise"])
def test_an_accessor_that_replaces_a_check_is_unknown(tmp_path, text, app, name):
    assert state(tmp_path, app, files={INIT: text.replace("NAME", name)}) == UNKNOWN
