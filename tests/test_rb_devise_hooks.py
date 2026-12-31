"""Devise redirects to what a path hook returns: each such value is judged as a `redirect_to` target."""
import pytest

from test_rb_entries import routes
from test_rb_rules_taint import engine, taint_of, verdicts

APP = "app/controllers/application_controller.rb"
LOCK = "GEM\n  specs:\n    rails (6.1.0)\n    devise (4.9.0)\n"
NAMES = ["after_sign_in_path_for", "after_sign_out_path_for", "after_sign_up_path_for",
         "after_inactive_sign_up_path_for", "after_update_path_for", "after_resetting_password_path_for",
         "after_confirmation_path_for", "after_omniauth_failure_path_for", "after_accept_path_for",
         "after_invite_path_for"]


def hook(body, name="after_sign_in_path_for", extra=""):
    return ("class ApplicationController < ActionController::Base\n"
            f"  def {name}(resource)\n{body}\n  end\n{extra}\nend\n")


def app(tmp_path, source, lock=LOCK, files=None):
    return engine(tmp_path, {"Gemfile.lock": lock, APP: source,
                             "config/routes.rb": routes('  devise_for :users\n  root to: "home#index"'),
                             **(files or {})})


def found(tmp_path, body, **kw):
    return verdicts(taint_of(app(tmp_path, hook(body), **kw)))


@pytest.mark.parametrize("name", NAMES)
def test_each_hook_is_a_redirect_target(tmp_path, name):
    """In the application's own controller only sign in and sign out are certain: Devise's other controllers
    define the rest themselves."""
    got = taint_of(app(tmp_path, hook("    params[:next]", name)))
    assert verdicts(got) == [("RB-REDIR-001", None if name in NAMES[:2] else "REVIEW")]
    assert name in got[0].description


@pytest.mark.parametrize("body", [
    "    params[:next] || root_path",
    "    stored_location_for(resource) || params[:next] || super",
    "    return params[:next] if params[:next].present?\n    super",
    "    params[:next] ? params[:next] : root_path",
    "    if params[:next]\n      params[:next]\n    else\n      root_path\n    end",
    "    path = params[:next]\n    path",
    "    path = params[:next]",
    "    [1].each { return params[:next] }\n    root_path",
    "    case params[:k]\n    when 'a' then params[:next]\n    else root_path\n    end",
    "    back\n  end\n  def back\n    params[:next]",
])
def test_every_returned_value_counts(tmp_path, body):
    assert [v[0] for v in found(tmp_path, body)] == ["RB-REDIR-001"]


@pytest.mark.parametrize("body", [
    "    stored_location_for(resource) || root_path",
    "    stored_location_for(resource) || super",
    "    '/dashboard'",
    "    root_path",
    "    root_path(tab: params[:tab])",
    "    params[:tab] ? root_path : '/b'",
    "    \"/posts/#{params[:id]}\"",
    "    resource",
    "    x = params[:next]\n    root_path",
    "    return params[:next] if ['/a', '/b'].include?(params[:next])\n    root_path",
])
def test_harmless_returns_are_quiet(tmp_path, body):
    assert found(tmp_path, body) == []


def test_without_devise_the_name_means_nothing(tmp_path):
    assert found(tmp_path, "    params[:next]", lock="GEM\n  specs:\n    rails (6.1.0)\n") == []


def test_another_method_name_is_quiet(tmp_path):
    assert verdicts(taint_of(app(tmp_path, hook("    params[:next]", "after_save_path_for")))) == []


def test_rails_7_refuses_other_hosts_so_review(tmp_path):
    lock = LOCK.replace("6.1.0", "7.1.0")
    assert found(tmp_path, "    params[:next]", lock=lock) == [("RB-REDIR-001", "REVIEW")]


@pytest.mark.parametrize("files", [
    {"app/controllers/concerns/sends.rb": "module Sends\n  def after_sign_in_path_for(r)\n    params[:next]\n  end\nend\n",
     APP: "class ApplicationController < ActionController::Base\n  include Sends\nend\n"},
    {"app/controllers/users/sessions_controller.rb":
     "class Users::SessionsController < Devise::SessionsController\n  protected\n\n"
     "  def after_sign_in_path_for(r)\n    params[:next]\n  end\nend\n"},
], ids=["concern", "devise controller"])
def test_a_concern_and_a_devise_controller(tmp_path, files):
    source = files.pop(APP, "class ApplicationController < ActionController::Base\nend\n")
    assert verdicts(taint_of(app(tmp_path, source, files=files))) == [("RB-REDIR-001", None)]


def test_a_controller_devise_is_not_known_to_call_is_review(tmp_path):
    other = {"app/controllers/things_controller.rb":
             "class ThingsController < ApplicationController\n  def after_sign_in_path_for(r)\n"
             "    params[:next]\n  end\nend\n"}
    source = "class ApplicationController < ActionController::Base\nend\n"
    assert verdicts(taint_of(app(tmp_path, source, files=other))) == [("RB-REDIR-001", "REVIEW")]


def test_once_per_place_whatever_the_routes(tmp_path):
    source = hook("    params[:next]")
    files = {"app/controllers/posts_controller.rb":
             "class PostsController < ApplicationController\n  def a\n  end\n  def b\n  end\nend\n",
             "config/routes.rb": routes('  devise_for :users\n  get "a", to: "posts#a"\n  get "b", to: "posts#b"')}
    assert verdicts(taint_of(app(tmp_path, source, files=files))) == [("RB-REDIR-001", None)]


def test_a_value_from_a_variable_set_elsewhere_is_named(tmp_path):
    source = hook("    @back || root_path", extra="  before_action { @back = params[:back] }")
    eng = app(tmp_path, source)
    assert any("@back" in reason for _, _, reason in eng.gaps)


@pytest.mark.parametrize("name", NAMES)
def test_every_hook_of_a_devise_controller_is_certain(tmp_path, name):
    files = {"app/controllers/users/things_controller.rb":
             "class Users::ThingsController < Devise::RegistrationsController\n  protected\n\n"
             f"  def {name}(r)\n    params[:next]\n  end\nend\n"}
    source = "class ApplicationController < ActionController::Base\nend\n"
    assert verdicts(taint_of(app(tmp_path, source, files=files))) == [("RB-REDIR-001", None)]


@pytest.mark.parametrize("files", [
    {"app/controllers/concerns/sends.rb":
     "module Sends\n  def after_sign_up_path_for(r)\n    params[:next]\n  end\nend\n",
     APP: "class ApplicationController < ActionController::Base\n  include Sends\nend\n"},
    {"app/controllers/base_controller.rb":
     "class BaseController < ActionController::Base\n  def after_update_path_for(r)\n    params[:next]\n  end\nend\n",
     APP: "class ApplicationController < BaseController\nend\n"},
], ids=["concern", "parent"])
def test_another_hook_from_above_is_review(tmp_path, files):
    source = files.pop(APP)
    assert verdicts(taint_of(app(tmp_path, source, files=files))) == [("RB-REDIR-001", "REVIEW")]


USER = {"app/models/user.rb": "class User < ApplicationRecord\n  devise :database_authenticatable\nend\n"}
ADMIN = {"app/models/admin.rb": "class Admin < ApplicationRecord\n  devise :database_authenticatable\nend\n"}


@pytest.mark.parametrize("files", [USER, {**USER, **ADMIN}, {}], ids=["one model", "two models", "no model"])
@pytest.mark.parametrize("body", ["    resource.link || root_path", "    path = resource.link\n    path"])
def test_a_stored_column_is_review(tmp_path, files, body):
    assert found(tmp_path, body, files=files) == [("RB-REDIR-001", "REVIEW")]


def test_a_stored_column_of_another_record_is_review(tmp_path):
    post = {"app/models/post.rb": "class Post < ApplicationRecord\nend\n"}
    assert found(tmp_path, "    Post.first.link", files=post) == [("RB-REDIR-001", "REVIEW")]


@pytest.mark.parametrize("files", [USER, {}], ids=["model", "no model"])
@pytest.mark.parametrize("body", [
    "    resource",
    "    stored_location_for(resource) || resource",
    "    stored_location_for(resource) || super",
    "    user_path(resource)",
    "    edit_user_path(resource.id)",
    "    \"/users/#{resource.id}\"",
    "    resource.admin? ? admin_root_path : root_path",
    "    resource.sign_in_count > 1 ? root_path : '/welcome'",
])
def test_the_record_itself_and_routes_are_quiet(tmp_path, files, body):
    assert found(tmp_path, body, files=files) == []


@pytest.mark.parametrize("files", [USER, {}], ids=["model", "no model"])
@pytest.mark.parametrize("body", [
    "    user_path(resource.slug)",
    "    dashboard_path(slug: resource.slug)",
    "    path = user_path(resource.slug)\n    path",
    "    return edit_team_path(resource.team) if resource.team\n    root_path",
])
def test_a_route_helper_keeps_a_column_inside_the_app(tmp_path, files, body):
    assert found(tmp_path, body, files=files) == []


@pytest.mark.parametrize("body", [
    "    root_url(host: resource.slug)",
    "    resource.link || root_path",
    "    user_path(resource.slug) && resource.link",
    "    landing_path(1)\n  end\n  def landing_path(n)\n    User.first.link",
])
def test_a_column_that_names_the_target_is_still_review(tmp_path, body):
    assert found(tmp_path, body, files=USER) == [("RB-REDIR-001", "REVIEW")]


@pytest.mark.parametrize("extra", ["  define_method(:next_path) { |x| x }", "  delegate :next_path, to: :nav", ""],
                         ids=["define_method", "delegate", "a gem's"])
def test_a_path_method_that_is_no_route_does_not_hide_request_data(tmp_path, extra):
    source = hook("    next_path(params[:to])", extra=extra)
    assert verdicts(taint_of(app(tmp_path, source))) == [("RB-REDIR-001", "REVIEW")]


def test_a_value_assigned_inside_a_route_helper_call_is_kept(tmp_path):
    assert found(tmp_path, "    user_path(to = params[:to])\n    to") != []
