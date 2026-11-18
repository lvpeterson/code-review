import pytest

from languages.ruby.engine.frontend import parse_source
from languages.ruby.engine.project import get_project, reset_cache
from languages.ruby.engine.rails_routes import (RailsRoute, ResolvedAction, rails_routes, request_param_names,
                                                resolve_action)


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


def w(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def draw(root, body):
    w(root, "config/routes.rb", f"Rails.application.routes.draw do\n{body}\nend\n")
    reset_cache()
    return rails_routes(get_project(root))


def t4(routes):
    return {(r.verb, r.path, r.controller, r.action) for r in routes}


def reasons(root):
    return [g.reason for g in get_project(root).gaps]


# ---- Devise ----
def test_devise_for_expands_default_modules(tmp_path):
    routes = draw(tmp_path, "devise_for :users")
    got = t4(routes)
    assert ("POST", "/users/sign_in", "devise/sessions", "create") in got
    assert ("GET", "/users/sign_up", "devise/registrations", "new") in got
    assert ("POST", "/users/password", "devise/passwords", "create") in got
    assert ("POST", "/users", "devise/registrations", "create") in got
    assert not any(r[2] == "devise/confirmations" for r in got)
    assert all(r.ctx["devise"] is True for r in routes)


def test_devise_skip_only_controllers_path(tmp_path):
    got = t4(draw(tmp_path, "devise_for :users, skip: [:registrations]"))
    assert not any(c == "devise/registrations" for _, _, c, _ in got)
    assert ("GET", "/users/sign_in", "devise/sessions", "new") in got
    got = t4(draw(tmp_path, "devise_for :users, only: [:sessions]"))
    assert {c for _, _, c, _ in got} == {"devise/sessions"}
    got = t4(draw(tmp_path, "devise_for :users, skip: :all"))
    assert got == set()
    got = t4(draw(tmp_path, "devise_for :users, only: :sessions, path: 'auth', controllers: { sessions: 'users/sessions' }"))
    assert ("POST", "/auth/sign_in", "users/sessions", "create") in got
    got = t4(draw(tmp_path, "devise_for :users, only: :sessions, path_names: { sign_in: 'login' }"))
    assert ("POST", "/users/login", "devise/sessions", "create") in got


def test_devise_for_keeps_scope_prefix_and_module(tmp_path):
    got = t4(draw(tmp_path, "namespace :admin do\n devise_for :staff, only: :sessions\nend\n"
                            "scope '/x' do\n devise_for :users, only: :sessions, module: 'accounts'\nend"))
    assert ("POST", "/admin/staff/sign_in", "admin/sessions", "create") in got
    assert ("POST", "/x/users/sign_in", "accounts/sessions", "create") in got


def test_devise_sign_out_via_models_each_verb(tmp_path):
    got = t4(draw(tmp_path, "devise_for :users, only: :sessions, sign_out_via: [:get, :delete]"))
    assert {("GET", "/users/sign_out", "devise/sessions", "destroy"), ("DELETE", "/users/sign_out", "devise/sessions", "destroy")} <= got
    got = t4(draw(tmp_path, "devise_for :users, only: :sessions, sign_out_via: :post"))
    assert ("POST", "/users/sign_out", "devise/sessions", "destroy") in got
    assert not any(v == "DELETE" for v, *_ in got)
    got = t4(draw(tmp_path, "devise_for :users, only: :sessions"))
    assert ("DELETE", "/users/sign_out", "devise/sessions", "destroy") in got


def test_devise_for_gaps_unmodelled_options(tmp_path):
    draw(tmp_path, "devise_for :users, only: :sessions, singular: :person, format: false, failure_app: Foo")
    rs = reasons(tmp_path)
    for k in ("singular", "format", "failure_app"):
        assert f"routes: devise_for option '{k}' not evaluated" in rs
    draw(tmp_path, "devise_for :users, only: :sessions, path: 'a'")
    assert not any("devise_for option" in r for r in reasons(tmp_path))


def test_devise_model_with_non_literal_args_gaps_and_adds_defaults(tmp_path):
    w(tmp_path, "app/models/user.rb", "class User < ApplicationRecord\n  devise :confirmable, *EXTRA\nend\n")
    got = t4(draw(tmp_path, "devise_for :users"))
    assert ("GET", "/users/confirmation", "devise/confirmations", "show") in got
    assert ("GET", "/users/sign_up", "devise/registrations", "new") in got
    assert any("devise modules" in r and "non-literal" in r for r in reasons(tmp_path))


def test_devise_non_literal_omniauth_providers_gaps(tmp_path):
    w(tmp_path, "app/models/user.rb",
      "class User < ApplicationRecord\n  devise :omniauthable, omniauth_providers: PROVIDERS\nend\n")
    draw(tmp_path, "devise_for :users")
    assert any("omniauth_providers" in r for r in reasons(tmp_path))


def test_authenticate_with_call_scope_gaps(tmp_path):
    draw(tmp_path, "authenticate scope_name() do\n get 'x', to: 'c#x'\nend")
    assert any("authenticate scope" in r for r in reasons(tmp_path))


def test_devise_modules_come_from_the_model(tmp_path):
    w(tmp_path, "app/models/user.rb",
      "class User < ApplicationRecord\n  devise :database_authenticatable, :confirmable, :validatable\nend\n")
    got = t4(draw(tmp_path, "devise_for :users"))
    assert ("GET", "/users/confirmation", "devise/confirmations", "show") in got
    assert not any(c == "devise/registrations" for _, _, c, _ in got)
    assert not any("devise modules" in r for r in reasons(tmp_path))


def test_devise_without_model_assumes_defaults_with_gap(tmp_path):
    draw(tmp_path, "devise_for :users")
    assert any("devise modules" in r for r in reasons(tmp_path))


def test_authenticate_family_pushes_auth_context(tmp_path):
    routes = draw(tmp_path, "authenticate :user do\n resources :x, only: :index\nend\n"
                            "authenticated :admin do\n get 'a', to: 'c#a'\nend\n"
                            "unauthenticated do\n get 'u', to: 'c#u'\nend\n"
                            "devise_scope :user do\n get 's', to: 'c#s'\nend\nget 'p', to: 'c#p'")
    by = {r.path: r for r in routes}
    e = by["/x"].ctx["auth"][0]
    assert (e["kind"], e["scope"], e["mode"]) == ("devise", "user", "authenticate")
    assert e["file"] == "config/routes.rb" and e["line"] == 2
    assert by["/a"].ctx["auth"][0]["mode"] == "authenticated" and by["/a"].ctx["auth"][0]["scope"] == "admin"
    assert by["/u"].ctx["auth"][0]["mode"] == "unauthenticated" and by["/u"].ctx["auth"][0]["scope"] is None
    assert by["/s"].ctx["auth"] == [] and by["/s"].ctx["devise_scope"] == "user"
    assert by["/p"].ctx["auth"] == []
    assert not any("authenticate" in r for r in reasons(tmp_path))


def test_nested_authenticate_stacks(tmp_path):
    routes = draw(tmp_path, "authenticate :user do\n authenticate :admin do\n  get 'x', to: 'c#x'\n end\nend")
    assert [a["scope"] for a in routes[0].ctx["auth"]] == ["user", "admin"]


# ---- mounts ----
def test_mount_known_app_is_one_mounted_app_route(tmp_path):
    routes = draw(tmp_path, "mount Sidekiq::Web => '/sidekiq'\nmount PgHero::Engine, at: '/pghero'")
    assert [(r.verb, r.path, r.kind, r.ctx["mount"], r.controller) for r in routes] == [
        ("ANY", "/sidekiq", "mounted-app", "Sidekiq::Web", None),
        ("ANY", "/pghero", "mounted-app", "PgHero::Engine", None)]
    assert routes[0].ctx["mount_info"]["admin"] is True


def test_mount_unknown_and_dynamic_targets(tmp_path):
    routes = draw(tmp_path, "mount Whatever::App => '/w'\nmount ->(env) { [200, {}, []] }, at: '/l'")
    assert [(r.path, r.kind) for r in routes] == [("/w", "mounted-app"), ("/l", "mounted-app")]
    assert routes[0].ctx["mount"] == "Whatever::App"
    assert any("mount target" in r for r in reasons(tmp_path))


def test_mount_inherits_scope_path_and_auth(tmp_path):
    routes = draw(tmp_path, "authenticate :user do\n namespace :ops do\n  mount Sidekiq::Web => '/jobs'\n end\nend")
    assert routes[0].path == "/ops/jobs" and routes[0].ctx["auth"][0]["mode"] == "authenticate"


def test_mount_in_repo_engine_draws_under_prefix(tmp_path):
    w(tmp_path, "engines/blog/lib/blog/engine.rb",
      "module Blog\n  class Engine < ::Rails::Engine\n    isolate_namespace Blog\n  end\nend\n")
    w(tmp_path, "engines/blog/config/routes.rb", "Blog::Engine.routes.draw do\n resources :posts, only: :index\nend\n")
    routes = draw(tmp_path, "mount Blog::Engine => '/blog'")
    assert t4(routes) == {("GET", "/blog/posts", "blog/posts", "index")}
    assert routes[0].kind == "action"


def test_mount_engine_without_isolation_and_at_option(tmp_path):
    w(tmp_path, "engines/shop/lib/shop/engine.rb", "module Shop\n  class Engine < Rails::Engine\n  end\nend\n")
    w(tmp_path, "engines/shop/config/routes.rb", "Shop::Engine.routes.draw do\n get 'cart', to: 'carts#show'\nend\n")
    assert t4(draw(tmp_path, "mount Shop::Engine, at: '/shop'")) == {("GET", "/shop/cart", "carts", "show")}


def test_unmounted_engine_routes_are_still_walked(tmp_path):
    w(tmp_path, "engines/blog/lib/blog/engine.rb", "module Blog\n  class Engine < Rails::Engine; end\nend\n")
    w(tmp_path, "engines/blog/config/routes.rb", "Blog::Engine.routes.draw do\n resources :posts, only: :index\nend\n")
    assert t4(draw(tmp_path, "get 'x', to: 'c#x'")) == {("GET", "/x", "c", "x"), ("GET", "/posts", "posts", "index")}


def test_mount_grape_api_is_an_engine_placeholder(tmp_path):
    w(tmp_path, "app/api/base.rb", "module Api\n  class Base < Grape::API\n  end\nend\n")
    routes = draw(tmp_path, "mount Api::Base => '/api'")
    assert [(r.verb, r.path, r.kind, r.ctx["mount"]) for r in routes] == [("ANY", "/api", "engine", "Api::Base")]


def test_mount_engine_without_routes_file_is_visible(tmp_path):
    w(tmp_path, "lib/foo/engine.rb", "module Foo\n  class Engine < Rails::Engine; end\nend\n")
    routes = draw(tmp_path, "mount Foo::Engine => '/foo'")
    assert [(r.path, r.kind) for r in routes] == [("/foo", "mounted-app")]
    assert any("Foo::Engine" in r for r in reasons(tmp_path))


# ---- resolve_action ----
CTL = """class OrdersController < ApplicationController
  def index
    @orders = Order.all
  end

  def show
    @order = Order.find(params[:id])
  end

  private

  def hidden
  end
end
"""


def route(ctl, act, kind="action"):
    return RailsRoute("GET", "/x", ctl, act, "config/routes.rb", 3, kind)


def test_resolve_action_finds_public_method(tmp_path):
    w(tmp_path, "app/controllers/orders_controller.rb", CTL)
    p = get_project(tmp_path)
    r = resolve_action(p, route("orders", "show"))
    assert isinstance(r, ResolvedAction)
    assert (r.cls, r.method.name, r.template, r.file, r.start, r.end) == (
        "OrdersController", "show", None, "app/controllers/orders_controller.rb", 6, 8)
    assert not p.gaps


def test_resolve_action_template_fallback_and_private_method(tmp_path):
    w(tmp_path, "app/controllers/orders_controller.rb", CTL)
    w(tmp_path, "app/views/orders/about.html.erb", "<p>hi</p>\n<p>there</p>\n")
    w(tmp_path, "app/views/orders/hidden.html.erb", "x\n")
    p = get_project(tmp_path)
    r = resolve_action(p, route("orders", "about"))
    assert (r.cls, r.method, r.template, r.file, r.start, r.end) == (
        "OrdersController", None, "app/views/orders/about.html.erb", "app/views/orders/about.html.erb", 1, 2)
    r = resolve_action(p, route("orders", "hidden"))
    assert r.method is None and r.template == "app/views/orders/hidden.html.erb"
    assert not p.gaps


def test_resolve_action_missing_is_all_none_with_gap(tmp_path):
    w(tmp_path, "app/controllers/orders_controller.rb", CTL)
    p = get_project(tmp_path)
    for ctl, act in (("nope", "index"), ("orders", "missing"), ("orders", "hidden")):
        assert resolve_action(p, route(ctl, act)) == ResolvedAction(None, None, None, None, None, None)
    assert [g.reason for g in p.gaps] == ["route target nope#index not found", "route target orders#missing not found",
                                          "route target orders#hidden not found"]
    assert p.gaps[0].file == "config/routes.rb" and p.gaps[0].line == 3


def test_resolve_action_without_controller_target_has_no_extra_gap(tmp_path):
    p = get_project(tmp_path)
    assert resolve_action(p, route(None, None, "redirect")).cls is None
    assert resolve_action(p, route(None, None, "mounted-app")).cls is None
    assert not p.gaps


def test_resolve_action_partial_and_dynamic_classes_are_unknown(tmp_path):
    w(tmp_path, "app/controllers/broken_controller.rb",
      "class BrokenController < ApplicationController\n  def a\n    x = (\n  end\nend\n")
    w(tmp_path, "app/controllers/dyn_controller.rb",
      "class DynController < ApplicationController\n  def method_missing(n, *a)\n  end\nend\n")
    w(tmp_path, "app/views/dyn/page.html.erb", "x\n")
    p = get_project(tmp_path)
    assert p.classes["BrokenController"].partial
    r = resolve_action(p, route("broken", "zzz"))
    assert (r.cls, r.method, r.template) == ("BrokenController", None, None)
    r = resolve_action(p, route("dyn", "page"))
    assert (r.cls, r.method, r.template) == ("DynController", None, "app/views/dyn/page.html.erb")
    assert [g.reason for g in p.gaps if "in a partially analyzed" in g.reason] == [
        "route target broken#zzz in a partially analyzed class", "route target dyn#page in a partially analyzed class"]


def test_resolve_action_engine_view_root_and_inherited_method(tmp_path):
    w(tmp_path, "engines/blog/lib/blog/engine.rb", "module Blog\n  class Engine < Rails::Engine; end\nend\n")
    w(tmp_path, "engines/blog/app/controllers/blog/posts_controller.rb",
      "module Blog\n  class PostsController < BaseController\n  end\n  class BaseController < ApplicationController\n"
      "    def index; end\n  end\nend\n")
    w(tmp_path, "engines/blog/app/views/blog/posts/show.html.erb", "x\n")
    p = get_project(tmp_path)
    assert resolve_action(p, route("blog/posts", "index")).method.name == "index"
    assert resolve_action(p, route("blog/posts", "show")).template == "engines/blog/app/views/blog/posts/show.html.erb"


def test_resolve_action_rejects_path_like_action_names(tmp_path):
    w(tmp_path, "app/controllers/orders_controller.rb", CTL)
    w(tmp_path, "app/secret.html.erb", "x\n")
    p = get_project(tmp_path)
    assert resolve_action(p, route("orders", "../../secret")).cls is None


def test_resolve_action_stock_devise_controller_is_framework_code(tmp_path):
    p = get_project(tmp_path)
    r = route("devise/sessions", "create")
    r.ctx["devise"] = True
    res = resolve_action(p, r)
    assert (res.cls, res.method, res.framework) == (None, None, "devise")
    assert not p.gaps
    assert resolve_action(p, route("devise/sessions", "create")).framework is None   # not a devise route: gap
    assert p.gaps


def test_resolve_action_visibility_cases(tmp_path):
    w(tmp_path, "app/controllers/v_controller.rb",
      "class VController < ApplicationController\n  def a; end\n  def b; end\n  def c; end\n"
      "  protected\n  def prot; end\n  public\n  def pub; end\n  private :b\n  private *NAMES\n  def late; end\nend\n")
    p = get_project(tmp_path)
    assert resolve_action(p, route("v", "prot")).method is None            # protected is not an action
    r = resolve_action(p, route("v", "a"))                                # `private *NAMES` may cover it
    assert r.method.name == "a" and r.method.visibility == "unknown"
    assert "visibility of VController#a not determined" in [g.reason for g in p.gaps]


def test_resolve_action_private_symbol(tmp_path):
    w(tmp_path, "app/controllers/v_controller.rb",
      "class VController < ApplicationController\n  def a; end\n  def b; end\n  private :b\nend\n")
    p = get_project(tmp_path)
    assert resolve_action(p, route("v", "b")).method is None
    assert resolve_action(p, route("v", "a")).method.visibility == "public"
    assert not [g for g in p.gaps if "visibility" in g.reason]


def test_resolve_action_concern_and_namespace(tmp_path):
    w(tmp_path, "app/controllers/concerns/helpers.rb", "module Helpers\n  def shared; end\nend\n")
    w(tmp_path, "app/controllers/a_controller.rb", "class AController < ApplicationController\n  include Helpers\nend\n")
    w(tmp_path, "app/controllers/b_controller.rb", "class BController < ApplicationController\nend\n")
    w(tmp_path, "app/controllers/admin/a_controller.rb",
      "module Admin\n  class AController < ApplicationController\n    def x; end\n  end\nend\n")
    p = get_project(tmp_path)
    assert resolve_action(p, route("a", "shared")).method.name == "shared"       # included concern
    assert resolve_action(p, route("b", "shared")).cls is None                    # not included
    assert resolve_action(p, route("a", "x")).cls is None                         # wrong namespace
    assert resolve_action(p, route("admin/a", "x")).method.name == "x"


# ---- request_param_names ----
def method_of(src):
    return parse_source(f"class C\n def a\n{src}\n end\nend\n", "a.rb").classes[0].methods[0]


def test_request_param_names():
    m = method_of("x = params[:id]\ny = params.require(:order)")
    assert request_param_names(m) == ["id", "order"]
    m = method_of("a = params.fetch('f', 1)\nb = params.dig(:d, :e)\nputs \"#{params[:i]}\" if params[:c]\nparams[:u][:n]\n"
                  "params[k]\nparams[:id]\nitems.each { |i| params[:in_block] }\n"
                  "c = params.require(:order).permit(:skip)\nrequest.params[:rp]")
    assert request_param_names(m) == ["f", "d", "c", "i", "u", "id", "in_block", "order", "rp"]
    assert request_param_names(None) == []
    assert request_param_names(method_of("foo(other[:x])")) == []
