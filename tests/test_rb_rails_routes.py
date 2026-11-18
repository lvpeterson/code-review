import pytest

from languages.ruby.engine.project import get_project, reset_cache
from languages.ruby.engine.rails_routes import rails_routes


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


def test_resources_expansion(tmp_path):
    routes = draw(tmp_path, "resources :orders")
    got = t4(routes)
    assert ("PUT", "/orders/:id", "orders", "update") in got and ("PATCH", "/orders/:id", "orders", "update") in got
    assert got >= {("GET", "/orders", "orders", "index"), ("POST", "/orders", "orders", "create"),
                   ("GET", "/orders/new", "orders", "new"), ("GET", "/orders/:id/edit", "orders", "edit"),
                   ("GET", "/orders/:id", "orders", "show"), ("DELETE", "/orders/:id", "orders", "destroy")}
    assert len(routes) == 8


def test_singular_resource(tmp_path):
    routes = draw(tmp_path, "resource :profile")
    got = t4(routes)
    assert len(routes) == 7 and ("GET", "/profile", "profiles", "show") in got
    assert not any(r.action == "index" or ":id" in r.path for r in routes)


def test_only_except_path_controller_module_param(tmp_path):
    assert {r.action for r in draw(tmp_path, "resources :a, only: :index")} == {"index"}
    assert {r.action for r in draw(tmp_path, "resources :a, only: %i[show edit]")} == {"show", "edit"}
    assert "destroy" not in {r.action for r in draw(tmp_path, "resources :a, except: [:destroy, :new]")}
    got = t4(draw(tmp_path, "resources :a, only: :show, path: 'items', controller: 'things', module: 'x', param: :slug"))
    assert got == {("GET", "/items/:slug", "x/things", "show")}


def test_nested_resources(tmp_path):
    got = t4(draw(tmp_path, "resources :orders, only: :show do\n resources :items, only: %i[index show]\nend"))
    assert ("GET", "/orders/:order_id/items", "items", "index") in got
    assert ("GET", "/orders/:order_id/items/:id", "items", "show") in got


def test_nested_param_uses_singular_and_param(tmp_path):
    got = t4(draw(tmp_path, "resources :categories, param: :slug, only: :show do\n resources :posts, only: :index\nend"))
    assert ("GET", "/categories/:category_slug/posts", "posts", "index") in got


def test_shallow_nesting(tmp_path):
    got = {(r.verb, r.path, r.action) for r in draw(tmp_path, "resources :posts, shallow: true do\n resources :comments\nend")
           if r.controller == "comments"}
    assert ("GET", "/posts/:post_id/comments", "index") in got and ("GET", "/comments/:id", "show") in got
    assert ("POST", "/posts/:post_id/comments", "create") in got and ("GET", "/posts/:post_id/comments/new", "new") in got
    assert ("DELETE", "/comments/:id", "destroy") in got and ("GET", "/comments/:id/edit", "edit") in got


def test_shallow_block(tmp_path):
    got = {(r.path, r.action) for r in draw(tmp_path, "resources :posts do\n shallow do\n resources :comments, only: %i[index show]\n end\nend")
           if r.controller == "comments"}
    assert got == {("/posts/:post_id/comments", "index"), ("/comments/:id", "show")}


def test_member_and_collection(tmp_path):
    got = t4(draw(tmp_path, "resources :orders, only: [] do\n member do\n  get :preview\n end\n collection do\n  get :search\n  post 'bulk', action: :bulk\n end\n get :recent, on: :member\n get :stats, on: :collection\nend"))
    assert got == {("GET", "/orders/:id/preview", "orders", "preview"), ("GET", "/orders/search", "orders", "search"),
                   ("POST", "/orders/bulk", "orders", "bulk"), ("GET", "/orders/:id/recent", "orders", "recent"),
                   ("GET", "/orders/stats", "orders", "stats")}


def test_bare_verb_in_resources_is_nested_and_in_resource_is_member(tmp_path):
    got = t4(draw(tmp_path, "resources :orders, only: [] do\n get :recent\nend\nresource :cart, only: [] do\n get :total\nend"))
    assert ("GET", "/orders/:order_id/recent", "orders", "recent") in got
    assert ("GET", "/cart/total", "carts", "total") in got


def test_namespace_and_scope(tmp_path):
    got = t4(draw(tmp_path, "namespace :admin do\n resources :users, only: :index\n get 'x', to: 'dash#x'\nend\n"
                  "scope '/v1', module: 'api' do\n get 'p', to: 'pings#show'\nend\n"
                  "scope module: :x do\n get 'q', to: 'qs#show'\nend\n"
                  "scope ':locale' do\n get 'r', to: 'rs#show'\nend"))
    assert got == {("GET", "/admin/users", "admin/users", "index"), ("GET", "/admin/x", "admin/dash", "x"),
                   ("GET", "/v1/p", "api/pings", "show"), ("GET", "/q", "x/qs", "show"),
                   ("GET", "/:locale/r", "rs", "show")}


def test_namespace_path_and_module_options(tmp_path):
    got = t4(draw(tmp_path, "namespace :admin, path: 'a', module: 'm' do\n get 'x', to: 'c#x'\nend"))
    assert got == {("GET", "/a/x", "m/c", "x")}


def test_controller_block(tmp_path):
    got = t4(draw(tmp_path, "controller :pages do\n get 'about' => :about\n get :contact\nend"))
    assert got == {("GET", "/about", "pages", "about"), ("GET", "/contact", "pages", "contact")}


def test_verb_target_forms(tmp_path):
    got = t4(draw(tmp_path, "get 'a', to: 'c#a'\nget 'b' => 'c#b'\nget 'd', controller: 'c', action: 'd'\n"
                  "post 'e/:id', to: 'c#e'\nroot 'home#index'\n"))
    assert got == {("GET", "/a", "c", "a"), ("GET", "/b", "c", "b"), ("GET", "/d", "c", "d"),
                   ("POST", "/e/:id", "c", "e"), ("GET", "/", "home", "index")}
    assert t4(draw(tmp_path, "root to: 'home#index'")) == {("GET", "/", "home", "index")}


def test_match_via(tmp_path):
    got = t4(draw(tmp_path, "match 'x', to: 'c#a', via: [:get, :post]\nmatch 'y', to: 'c#b', via: :all\nmatch 'z' => 'c#c', via: :patch"))
    assert got == {("GET", "/x", "c", "a"), ("POST", "/x", "c", "a"), ("ANY", "/y", "c", "b"), ("PATCH", "/z", "c", "c")}


def test_redirect(tmp_path):
    routes = draw(tmp_path, "get 'old', to: redirect('/new')\nget 'older' => redirect { |p, r| '/new' }")
    assert [(r.path, r.kind, r.controller, r.action) for r in routes] == [("/old", "redirect", None, None), ("/older", "redirect", None, None)]


def test_concerns(tmp_path):
    got = t4(draw(tmp_path, "concern :commentable do\n resources :comments, only: :index\nend\n"
                  "resources :posts, only: :show, concerns: :commentable\n"
                  "resources :photos, only: [] do\n concerns :commentable\nend"))
    assert ("GET", "/posts/:post_id/comments", "comments", "index") in got
    assert ("GET", "/photos/:photo_id/comments", "comments", "index") in got


def test_constraints_and_defaults_in_ctx(tmp_path):
    routes = draw(tmp_path, "constraints(subdomain: 'api') do\n defaults(format: :json) do\n  get 'x', to: 'c#x'\n end\nend\n"
                  "constraints(->(req) { req.ok? }) do\n get 'y', to: 'c#y'\nend\n"
                  "get 'z', to: 'c#z', constraints: lambda { |r| true }\n"
                  "resources :as, only: :index, constraints: { id: /\\d+/ }\n"
                  "constraints AdminOnly do\n get 'w', to: 'c#w'\nend")
    by = {r.path: r.ctx for r in routes}
    assert by["/x"]["constraints"] == [{"kind": "hash", "values": {"subdomain": "api"}}] and by["/x"]["defaults"] == {"format": "json"}
    ly = by["/y"]["constraints"][0]
    assert ly["kind"] == "lambda" and ly["body"] is not None and ly["file"] == "config/routes.rb" and ly["line"] == 7
    assert by["/z"]["constraints"][0]["kind"] == "lambda" and by["/z"]["constraints"][0]["body"] is not None
    assert by["/as"]["constraints"][0]["values"]["id"] == "\\d+"
    assert by["/w"]["constraints"][0]["kind"] == "lambda" and by["/w"]["constraints"][0]["body"] is None
    assert by["/x"]["auth"] == [] and by["/x"]["mount"] is None


def test_ctx_is_not_shared_between_routes(tmp_path):
    routes = draw(tmp_path, "constraints(subdomain: 'api') do\n get 'x', to: 'c#x'\nend\nget 'y', to: 'c#y'")
    by = {r.path: r.ctx for r in routes}
    assert by["/x"]["constraints"] and by["/y"]["constraints"] == []
    by["/x"]["defaults"]["k"] = 1
    assert "k" not in by["/y"]["defaults"]


def test_optional_segments_dropped(tmp_path):
    got = t4(draw(tmp_path, "get 'a(.:format)', to: 'c#a'\nget 'b/(:id)(.:format)', to: 'c#b'\nget '(:locale)/c', to: 'c#c'"))
    assert got == {("GET", "/a", "c", "a"), ("GET", "/b", "c", "b"), ("GET", "/c", "c", "c")}


def test_draw_loads_split_file_in_scope(tmp_path):
    w(tmp_path, "config/routes/admin.rb", "get 'dash', to: 'dash#show'\n")
    got = t4(draw(tmp_path, "namespace :admin do\n draw(:admin)\nend\ndraw(:missing)"))
    assert got == {("GET", "/admin/dash", "admin/dash", "show")}
    assert any("missing" in g.reason for g in get_project(tmp_path).gaps)


def test_engine_routes_file(tmp_path):
    w(tmp_path, "engines/blog/lib/blog/engine.rb", "module Blog\n class Engine < Rails::Engine; end\nend\n")
    w(tmp_path, "engines/blog/config/routes.rb", "Blog::Engine.routes.draw do\n resources :posts, only: :index\n draw(:x)\nend\n")
    w(tmp_path, "engines/blog/config/routes/x.rb", "get 'x', to: 'p#x'\n")
    reset_cache()
    got = t4(rails_routes(get_project(tmp_path)))
    assert got == {("GET", "/posts", "posts", "index"), ("GET", "/x", "p", "x")}


def test_loop_over_literal_array_expands_and_records_gap(tmp_path):
    routes = draw(tmp_path, "%i[a b].each do |n|\n resources n, only: :index\nend\nget 'x', to: 'x#y'")
    assert {r.path for r in routes} == {"/a", "/b", "/x"}
    assert get_project(tmp_path).gaps


def test_loop_over_runtime_data_keeps_static_routes(tmp_path):
    routes = draw(tmp_path, "Thing.all.each do |t|\n resources t, only: :index\n get 'static', to: 's#s'\nend")
    assert [r.path for r in routes] == ["/static"]
    assert get_project(tmp_path).gaps


def test_unmodelled_call_keeps_following_routes(tmp_path):
    routes = draw(tmp_path, "extra_routes(self)\nget 'x', to: 'x#y'")
    assert [(r.path, r.action) for r in routes] == [("/x", "y")]
    assert any("not evaluated" in g.reason for g in get_project(tmp_path).gaps)


def test_unknown_block_call_still_walks_block(tmp_path):
    routes = draw(tmp_path, "authenticate :user do\n get 'x', to: 'x#y'\nend")
    assert [r.path for r in routes] == ["/x"]
    assert get_project(tmp_path).gaps


def test_string_built_path_is_a_gap_not_a_route(tmp_path):
    routes = draw(tmp_path, "get \"a/#{PREFIX}\", to: 'c#a'\nget 'ok', to: 'c#b'")
    assert [r.path for r in routes] == ["/ok"]
    assert any("route path" in g.reason for g in get_project(tmp_path).gaps)


def test_conditional_walks_both_branches_with_gap(tmp_path):
    routes = draw(tmp_path, "if Rails.env.development?\n get 'dev', to: 'd#d'\nelse\n get 'prod', to: 'd#p'\nend")
    assert {r.path for r in routes} == {"/dev", "/prod"}
    assert get_project(tmp_path).gaps


def test_route_without_target_is_gap(tmp_path):
    routes = draw(tmp_path, "get 'a/b'\nget 'ok', to: 'c#o'")
    assert {(r.path, r.controller) for r in routes} == {("/a/b", None), ("/ok", "c")}
    assert any("without a controller/action" in g.reason for g in get_project(tmp_path).gaps)


def test_partial_file_gap(tmp_path):
    w(tmp_path, "config/routes.rb", "Rails.application.routes.draw do\n get 'a', to: 'c#a'\n get 'b', to: (\nend\n")
    reset_cache()
    rails_routes(get_project(tmp_path))
    assert sum(1 for g in get_project(tmp_path).gaps if g.reason == "routes: file partially parsed") == 1


def test_no_draw_block_is_gap(tmp_path):
    w(tmp_path, "config/routes.rb", "# nothing\n")
    reset_cache()
    assert rails_routes(get_project(tmp_path)) == []
    assert any("no routes.draw" in g.reason for g in get_project(tmp_path).gaps)


def reasons(root):
    return [g.reason for g in get_project(root).gaps]


def test_namespace_unresolved_path_module_name_each_record_a_gap(tmp_path):
    for body, needle in (("namespace :admin, module: nil do\n get 'x', to: 'c#x'\nend", "namespace module"),
                         ("namespace :admin, path: nil do\n get 'x', to: 'c#x'\nend", "namespace path"),
                         ("namespace PREFIX, path: 'a' do\n get 'x', to: 'c#x'\nend", "namespace name"),
                         ("namespace :admin, module: PREFIX do\n get 'x', to: 'c#x'\nend", "namespace module")):
        routes = draw(tmp_path, body)
        assert routes, body
        assert any(needle in r for r in reasons(tmp_path)), (body, reasons(tmp_path))


def test_route_after_namespace_is_not_prefixed(tmp_path):
    got = t4(draw(tmp_path, "namespace :admin do\n get 'a', to: 'c#a'\nend\nget 'b', to: 'c#b'"))
    assert got == {("GET", "/admin/a", "admin/c", "a"), ("GET", "/b", "c", "b")}


def test_string_rocket_key_named_like_an_option_is_a_path(tmp_path):
    got = t4(draw(tmp_path, "get 'host' => 'c#a'\nget 'id' => 'c#b'\nget 'x', to: 'c#x', as: 'foo'"))
    assert got == {("GET", "/host", "c", "a"), ("GET", "/id", "c", "b"), ("GET", "/x", "c", "x")}


def test_standalone_draw_block_under_config_is_walked(tmp_path):
    w(tmp_path, "config/routes/api.rb", "Rails.application.routes.draw do\n get 'a', to: 'c#a'\nend\n")
    w(tmp_path, "config/routes.rb", "Rails.application.routes.draw do\n get 'r', to: 'c#r'\nend\n")
    w(tmp_path, "config/initializers/more.rb", "Rails.application.routes.draw do\n get 'm', to: 'c#m'\nend\n")
    reset_cache()
    assert {r.path for r in rails_routes(get_project(tmp_path))} == {"/a", "/r", "/m"}


def test_draw_loaded_file_is_walked_only_in_its_drawing_scope(tmp_path):
    w(tmp_path, "config/routes/api.rb", "Rails.application.routes.draw do\n get 'a', to: 'c#a'\nend\n")
    w(tmp_path, "config/routes.rb", "Rails.application.routes.draw do\n namespace :v1 do\n  draw(:api)\n end\nend\n")
    reset_cache()
    routes = rails_routes(get_project(tmp_path))
    assert [(r.path, r.controller) for r in routes] == [("/v1/a", "v1/c")]


def test_draw_block_outside_config_is_a_gap(tmp_path):
    w(tmp_path, "lib/extra_routes.rb", "Rails.application.routes.draw do\n get 'a', to: 'c#a'\nend\n")
    w(tmp_path, "app/x/y.rb", "class Y\n def self.go\n  Foo::Engine.routes.append do\n  end\n end\nend\n")
    reset_cache()
    assert rails_routes(get_project(tmp_path)) == []
    gaps = [g for g in get_project(tmp_path).gaps if g.reason == "routes: draw block outside config/ not evaluated"]
    assert {g.file for g in gaps} == {"lib/extra_routes.rb", "app/x/y.rb"}


def test_partial_gap_is_per_draw_block(tmp_path):
    w(tmp_path, "config/routes.rb", "Rails.application.routes.draw do\n get 'a', to: 'c#a'\nend\n"
      "Admin::Engine.routes.draw do\n get 'b', to: 'c#b' ]\nend\n")
    reset_cache()
    rails_routes(get_project(tmp_path))
    gaps = [g for g in get_project(tmp_path).gaps if g.reason == "routes: file partially parsed"]
    assert len(gaps) == 1 and gaps[0].line == 5


def test_string_rocket_with_option_named_key_records_ambiguity_gap(tmp_path):
    routes = draw(tmp_path, "get 'host' => 'c#a'\nget 'plain' => 'c#b'")
    assert {r.path for r in routes} == {"/host", "/plain"}      # nothing extra is emitted
    reasons = [g.reason for g in get_project(tmp_path).gaps]
    assert "routes: ambiguous option 'host'" in reasons
    assert not any("'plain'" in r for r in reasons)


def test_draw_file_wrapping_its_own_draw_block_has_no_spurious_gap(tmp_path):
    w(tmp_path, "config/routes/api.rb", "Rails.application.routes.draw do\n get 'a', to: 'c#a'\nend\n")
    w(tmp_path, "config/routes.rb", "Rails.application.routes.draw do\n namespace :v1 do\n  draw(:api)\n end\nend\n")
    reset_cache()
    p = get_project(tmp_path)
    assert {(r.path, r.controller) for r in rails_routes(p)} == {("/v1/a", "v1/c")}
    assert not any("not evaluated" in g.reason for g in p.gaps)
