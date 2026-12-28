import pytest

from languages.ruby.engine import auth as auth_mod
from languages.ruby.engine.auth import (ANONYMOUS, PROTECTED, UNKNOWN, UNPROTECTED, AuthInfo, rails_auth_note,
                                        resolve_rails, resolve_rails_safe)
from languages.ruby.engine.project import get_project, reset_cache
from languages.ruby.engine.rails_routes import rails_routes, resolve_action


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


def w(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


APP = "class ApplicationController < ActionController::Base\n{app}\nend\n"


def setup(root, app="", ctrl="", routes="resources :posts", gem=True, extra_files=None):
    if gem:
        w(root, "Gemfile", "gem 'devise'\n")
    w(root, "app/controllers/application_controller.rb", APP.format(app=app))
    if ctrl is not None:
        w(root, "app/controllers/posts_controller.rb", f"class PostsController < ApplicationController\n{ctrl}\nend\n")
    for rel, text in (extra_files or {}).items():
        w(root, rel, text)
    w(root, "config/routes.rb", f"Rails.application.routes.draw do\n{routes}\nend\n")
    reset_cache()
    return get_project(root)


def resolve(root, action="index", **kw):
    p = setup(root, **kw)
    routes = [r for r in rails_routes(p) if r.action == action]
    assert routes, [(r.verb, r.path, r.action) for r in rails_routes(p)]
    r = routes[0]
    return resolve_rails(p, r, resolve_action(p, r))


IDX = "  def index\n    @posts = 1\n  end\n  def show\n    @post = 2\n  end\n"


def test_global_before_action_protected(tmp_path):
    a = resolve(tmp_path, app="  before_action :authenticate_user!", ctrl=IDX)
    assert a.state == PROTECTED
    assert a.source == "before_action authenticate_user! (app/controllers/application_controller.rb:2)"
    assert a.as_meta()["state"] == "protected"


def test_skip_only_index_anonymous_show_protected(tmp_path):
    app = "  before_action :authenticate_user!"
    ctrl = "  skip_before_action :authenticate_user!, only: [:index]\n" + IDX
    a = resolve(tmp_path, "index", app=app, ctrl=ctrl)
    assert a.state == ANONYMOUS and a.skipped and a.skipped[0].startswith("authenticate_user! at ")
    assert any(n.startswith("skipped: authenticate_user! at app/controllers/posts_controller.rb")
               for n in a.as_meta()["notes"])
    reset_cache()
    assert resolve(tmp_path, "show", app=app, ctrl=ctrl).state == PROTECTED


def test_skip_raise_false_and_filter_aliases(tmp_path):
    a = resolve(tmp_path, app="  before_filter :authenticate_user!",
                ctrl="  skip_filter :authenticate_user!, raise: false\n" + IDX)
    assert a.state == ANONYMOUS


def test_conditional_authenticator_unknown(tmp_path):
    a = resolve(tmp_path, app="  before_action :authenticate_user!, if: :api?", ctrl=IDX)
    assert a.state == UNKNOWN


def test_conditional_skip_never_anonymous_or_protected(tmp_path):
    a = resolve(tmp_path, app="  before_action :authenticate_user!",
                ctrl="  skip_before_action :authenticate_user!, if: :open?\n" + IDX)
    assert a.state == UNKNOWN


def test_lambda_callback_unknown(tmp_path):
    a = resolve(tmp_path, app="  before_action -> { head 401 unless current_user }", ctrl=IDX)
    assert a.state == UNKNOWN
    a = resolve(tmp_path / "b", app="  before_action do\n    head 401\n  end", ctrl=IDX)
    assert a.state == UNKNOWN


def test_include_missing_module_unknown(tmp_path):
    a = resolve(tmp_path, app="  include Authentication", ctrl=IDX)
    assert a.state == UNKNOWN


def test_project_require_login_denies_protected(tmp_path):
    app = "  before_action :require_login\n  def require_login\n    redirect_to login_path unless current_user\n  end"
    a = resolve(tmp_path, app=app, ctrl=IDX)
    assert a.state == PROTECTED and a.source.startswith("before_action require_login (")


def test_project_require_login_noop_unprotected(tmp_path):
    app = "  before_action :require_login\n  def require_login\n    @x = 1\n  end"
    a = resolve(tmp_path, app=app, ctrl=IDX)
    assert a.state == UNPROTECTED


def test_unprotected_plain(tmp_path):
    assert resolve(tmp_path, ctrl=IDX).state == UNPROTECTED


def test_inline_check_protected(tmp_path):
    ctrl = "  def index\n    redirect_to login_path unless current_user\n    @posts = 1\n  end\n"
    a = resolve(tmp_path, ctrl=ctrl)
    assert a.state == UNKNOWN and "not on the proven list: inline app/controllers/posts_controller.rb:" in a.reasons[0]


def test_inline_check_after_model_call_not_trusted(tmp_path):
    ctrl = "  def index\n    Post.destroy_all\n    redirect_to login_path unless current_user\n  end\n"
    assert resolve(tmp_path, ctrl=ctrl).state == UNPROTECTED


def test_define_method_unknown(tmp_path):
    ctrl = "  define_method(:index) { head 200 }\n"
    a = resolve(tmp_path, ctrl=ctrl)
    assert a.state == UNKNOWN


def test_route_authenticate_block_protected(tmp_path):
    a = resolve(tmp_path, ctrl=IDX, routes="authenticate :user do\n  resources :posts\nend")
    assert a.state == PROTECTED and "authenticate" in a.source


def test_route_authenticate_survives_hidden_skip_class(tmp_path):
    a = resolve(tmp_path, app="  include Opaque", ctrl=IDX, routes="authenticate :user do\n  resources :posts\nend")
    assert a.state == PROTECTED


def test_route_unauthenticated_no_effect(tmp_path):
    a = resolve(tmp_path, ctrl=IDX, routes="unauthenticated do\n  resources :posts\nend")
    assert a.state == UNPROTECTED


def test_route_lambda_constraint(tmp_path):
    a = resolve(tmp_path, ctrl=IDX,
                routes="constraints(lambda { |req| req.env['warden'].authenticated? }) do\n  resources :posts\nend")
    assert a.state == UNKNOWN
    reset_cache()
    a = resolve(tmp_path / "o", ctrl=IDX,
                routes="constraints(lambda { |req| req.host == 'x' }) do\n  resources :posts\nend")
    assert a.state == UNKNOWN


def test_partial_callback_method_unknown(tmp_path):
    app = "  before_action :require_login\n  def require_login\n    redirect_to login_path unless (current_user\n  end"
    a = resolve(tmp_path, app=app, ctrl=IDX)
    assert a.state == UNKNOWN


def test_partial_ancestor_blocks_protected(tmp_path):
    app = "  before_action :authenticate_user!\n  def broken(\n"
    a = resolve(tmp_path, app=app, ctrl=IDX)
    assert a.state == UNKNOWN


def test_hidden_skip_in_conditional_or_block(tmp_path):
    app = "  before_action :authenticate_user!"
    ctrl = "  [:index].each { |a| skip_before_action :authenticate_user!, only: a }\n" + IDX
    assert resolve(tmp_path, app=app, ctrl=ctrl).state == UNKNOWN
    reset_cache()
    ctrl = "  skip_before_action :authenticate_user! if Rails.env.test?\n" + IDX
    assert resolve(tmp_path / "b", app=app, ctrl=ctrl).state == UNKNOWN


def test_opaque_superclass_unknown(tmp_path):
    setup(tmp_path, app="  before_action :authenticate_user!", ctrl=None)
    w(tmp_path, "app/controllers/posts_controller.rb", "class PostsController < Missing::Base\n" + IDX + "end\n")
    reset_cache()
    p = get_project(tmp_path)
    r = [x for x in rails_routes(p) if x.action == "index"][0]
    assert resolve_rails(p, r, resolve_action(p, r)).state == UNKNOWN


def test_prepend_before_action_and_noop_callback(tmp_path):
    app = "  before_action :authenticate_user!\n  prepend_before_action :set_locale"
    a = resolve(tmp_path, app=app + "\n  def set_locale\n    @l = 1\n  end", ctrl=IDX)
    assert a.state == PROTECTED


def test_authorization_pundit(tmp_path):
    ctrl = "  def show\n    @order = Order.find(1)\n    authorize @order\n  end\n"
    a = resolve(tmp_path, "show", app="  before_action :authenticate_user!", ctrl=ctrl)
    assert a.authorization == ["authorizer authorize (app/controllers/posts_controller.rb:4)"]


def test_authorization_class_macros_and_role_check(tmp_path):
    app = "  after_action :verify_authorized\n  check_authorization\n"
    ctrl = "  def index\n    raise Forbidden unless current_user.admin?\n  end\n"
    a = resolve(tmp_path, app=app, ctrl=ctrl)
    kinds = [x.split()[0] for x in a.authorization]
    assert "after_action" in kinds and "check_authorization" in kinds and "role-check" in kinds


def test_devise_framework_controller(tmp_path):
    p = setup(tmp_path, routes="devise_for :users")
    r = [x for x in rails_routes(p) if x.controller == "devise/sessions" and x.action == "new"][0]
    a = resolve_rails(p, r, resolve_action(p, r))
    assert a.state == ANONYMOUS and a.source == "devise controller" and a.notes == ["framework controller: devise"]


def test_unresolved_controller_unknown(tmp_path):
    p = setup(tmp_path, ctrl=None)
    r = [x for x in rails_routes(p) if x.action == "index"][0]
    a = resolve_rails(p, r, resolve_action(p, r))
    assert a.state == UNKNOWN


def test_safe_wrapper(tmp_path, monkeypatch):
    p = setup(tmp_path, ctrl=IDX)
    r = [x for x in rails_routes(p) if x.action == "index"][0]
    act = resolve_action(p, r)

    def boom(*a, **k):
        raise RuntimeError("kaput")
    monkeypatch.setattr(auth_mod, "resolve_rails", boom)
    info = resolve_rails_safe(p, r, act)
    assert info.state == UNKNOWN and info.reasons == ["RuntimeError: kaput"]
    assert isinstance(info, AuthInfo)


def test_rails_auth_note(tmp_path):
    p = setup(tmp_path, app="  before_action :authenticate_user!")
    assert rails_auth_note(p) == ("app/controllers/application_controller.rb", 2, "before_action authenticate_user!")
    p = setup(tmp_path / "b", app="  before_action :authenticate_user!, only: [:index]")
    assert rails_auth_note(p) is None
    p = setup(tmp_path / "c", app="  before_action :authenticate_user!, unless: :x?")
    assert rails_auth_note(p) is None
    p = setup(tmp_path / "d", app="  before_action :set_x")
    assert rails_auth_note(p) is None


# -- fix round 1 ----------------------------------------------------------------
PARENT = "  before_action :authenticate_user!"


@pytest.mark.parametrize("redecl", [
    "before_action :authenticate_user!, only: [:show]",
    "before_action :authenticate_user!, except: [:index]",
    "before_action :authenticate_user!, if: :x?",
    "before_action :authenticate_user!, unless: :x?",
    "append_before_action :authenticate_user!, only: [:show]",
    "prepend_before_action :authenticate_user!, only: [:show]",
    "before_action 'authenticate_user!', only: [:show]",
    "before_filter :authenticate_user!, only: [:show]",
])
def test_c1_redeclaration_replaces_parent_callback(tmp_path, redecl):
    a = resolve(tmp_path, "index", app=PARENT, ctrl=f"  {redecl}\n" + IDX)
    assert a.state != PROTECTED, a


def test_c1_redeclaration_applies_to_its_own_actions(tmp_path):
    ctrl = "  before_action :authenticate_user!, only: [:show]\n" + IDX
    assert resolve(tmp_path, "show", app=PARENT, ctrl=ctrl).state == PROTECTED


@pytest.mark.parametrize("skip", [
    "skip_before_action(*NAMES)",
    "skip_before_action NAME",
    "skip_before_action :foo, NAME",
    "skip_before_action :foo, *NAMES",
    "skip_before_action names.first",
])
def test_c2_non_literal_skip_names_block_protected(tmp_path, skip):
    a = resolve(tmp_path, "index", app=PARENT, ctrl=f"  {skip}\n" + IDX)
    assert a.state == UNKNOWN, a


@pytest.mark.parametrize("lam", [
    "->(req) { req.session[:user_id].nil? }",
    "->(req) { !req.env[\"warden\"].user }",
    "lambda { |r| r.session[:user_id].blank? }",
    "->(req) { req.host == 'x' }",
])
def test_i1_absence_or_other_lambda_not_protected(tmp_path, lam):
    a = resolve(tmp_path, ctrl=IDX, routes=f"constraints({lam}) do\n  resources :posts\nend")
    assert a.state != PROTECTED, a


@pytest.mark.parametrize("lam", [
    "->(req) { req.session[:user_id].present? }",
    "->(req) { req.env[\"warden\"].authenticated? }",
    "->(req) { req.env[\"warden\"].user }",
    "->(req) { !req.session[:user_id].nil? }",
])
def test_i1_presence_lambda_protected(tmp_path, lam):
    a = resolve(tmp_path, ctrl=IDX, routes=f"constraints({lam}) do\n  resources :posts\nend")
    assert a.state == UNKNOWN, a


@pytest.mark.parametrize("hook", [
    "def self.included(base)\n    base.skip_before_action :authenticate_user!\n  end",
    "def self.prepended(b)\n    b.skip_before_action :authenticate_user!\n  end",
    "def self.extended(b)\n    b.skip_before_action :authenticate_user!\n  end",
])
def test_i2_module_hook_skips_block_protected(tmp_path, hook):
    mod = f"module Loose\n  {hook}\nend\n"
    a = resolve(tmp_path, app="  include Loose\n" + PARENT, ctrl=IDX,
                extra_files={"app/controllers/concerns/loose.rb": mod})
    assert a.state == UNKNOWN, a


def test_i2_inert_hook_stays_protected(tmp_path):
    mod = "module Loose\n  def self.included(base)\n    @n = 1\n  end\nend\n"
    a = resolve(tmp_path, app="  include Loose\n" + PARENT, ctrl=IDX,
                extra_files={"app/controllers/concerns/loose.rb": mod})
    assert a.state == PROTECTED, a


def test_deny_helpers_public():
    from languages.ruby.engine import deny
    for n in ("expr_tree", "stmt_exprs", "walk_stmts", "tri"):
        assert hasattr(deny, n)


# -- fix round 2: non-literal add names -----------------------------------------
@pytest.mark.parametrize("pre,redecl", [
    ("NAME = :authenticate_user!\n", "before_action NAME, only: [:show]"),
    ("", "before_action(*NAMES, only: [:show])"),
    ("", "before_action names.first, only: [:show]"),
])
def test_r2_non_literal_add_name_blocks_protected(tmp_path, pre, redecl):
    a = resolve(tmp_path, "index", app=PARENT, ctrl=f"  {pre}  {redecl}\n" + IDX)
    assert a.state == UNKNOWN, a
    assert any("non-literal name may replace before callbacks" in r for r in a.reasons), a.reasons


def test_r2_non_literal_add_name_note_none(tmp_path):
    p = setup(tmp_path, app="  NAME = :authenticate_user!\n  before_action :authenticate_user!\n  before_action NAME, only: [:x]")
    assert rails_auth_note(p) is None


def test_r2_lambda_callback_is_not_a_name(tmp_path):
    a = resolve(tmp_path, "index", app=PARENT, ctrl="  before_action -> { @x = 1 }\n" + IDX)
    assert a.state == PROTECTED, a


def _mount_info(root, routes):
    p = setup(root, routes=routes, ctrl=None)
    rr = [r for r in rails_routes(p) if r.kind == "mounted-app"]
    assert rr
    return p, resolve_rails(p, rr[0], resolve_action(p, rr[0]))


def test_mounted_app_does_not_resolve_a_controller(tmp_path):
    p, info = _mount_info(tmp_path, "mount Sidekiq::Web => '/sidekiq'")
    assert info.state == UNKNOWN
    assert not any("controller class" in r for r in info.reasons)
    rr = [r for r in rails_routes(p) if r.kind == "mounted-app"][0]
    resolve_rails_safe(p, rr, resolve_action(p, rr))
    assert not any("controller class" in g.reason for g in p.gaps)


def test_mounted_app_in_authenticate_block_is_protected(tmp_path):
    _, info = _mount_info(tmp_path, "authenticate :user do\n  mount Sidekiq::Web => '/sidekiq'\nend")
    assert info.state == PROTECTED


def test_skip_after_action_does_not_make_auth_unknown(tmp_path):
    app = "  before_action :authenticate_user!"
    for skip in ("skip_after_action :verify_authorized", "skip_after_filter :verify_authorized, only: [:index]",
                 "skip_after_action NAMES", "skip_callback :process_action, :after, :verify_authorized"):
        a = resolve(tmp_path / skip.split()[0], "index", app=app, ctrl=f"  {skip}\n" + IDX)
        assert a.state == PROTECTED, (skip, a.reasons)


def test_skip_after_action_does_not_remove_before_authenticator(tmp_path):
    app = "  before_action :authenticate_user!"
    a = resolve(tmp_path, "index", app=app, ctrl="  skip_after_action :authenticate_user!\n" + IDX)
    assert a.state == PROTECTED
