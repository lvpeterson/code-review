import pytest

from languages.ruby.engine.grape_routes import grape_routes
from languages.ruby.engine.project import get_project, reset_cache


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


def run(root, files, mounts=None):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    reset_cache()
    p = get_project(root)
    return p, grape_routes(p, mounts)


def rset(routes):
    return {(r.verb, r.path) for r in routes}


def reasons(p):
    return [g.reason for g in p.gaps]


BASIC = """class API < Grape::API
  prefix :api
  version "v1", using: :path
  resource :orders do
    route_param :id do
      get do
      end
    end
  end
end
"""


def test_prefix_version_resource_route_param(tmp_path):
    p, routes = run(tmp_path, {"api.rb": BASIC})
    assert rset(routes) == {("GET", "/api/v1/orders/:id")}
    r = routes[0]
    assert r.api == "API" and r.file == "api.rb" and r.version == {"value": "v1", "using": "path"}
    assert r.params == [("id", None, True)]


def test_params_block_types_and_required(tmp_path):
    src = """class API < Grape::API
  params do
    requires :id, type: Integer
    optional :q, type: String
    requires :tags, type: Array[Integer]
    requires :addr, type: Hash do
      requires :city
    end
  end
  post "/x" do
  end
  get "/y" do
  end
end
"""
    p, routes = run(tmp_path, {"api.rb": src})
    byp = {r.path: r for r in routes}
    assert byp["/x"].params == [("id", "Integer", True), ("q", "String", False),
                                ("tags", "Array[Integer]", True), ("addr", "Hash", True),
                                ("addr[city]", None, True)]
    assert byp["/y"].params == []


def test_mount_inside_api_uses_prefix_and_version(tmp_path):
    files = {"api.rb": "class API < Grape::API\n  prefix :api\n  version 'v1', using: :path\n  mount V2::Orders\nend\n",
             "v2.rb": "module V2\n  class Orders < Grape::API\n    resource :orders do\n      get do\n      end\n    end\n  end\nend\n"}
    p, routes = run(tmp_path, files)
    assert rset(routes) == {("GET", "/api/v1/orders")}
    assert routes[0].api == "V2::Orders"


def test_mount_with_path_and_not_root(tmp_path):
    files = {"api.rb": "class API < Grape::API\n  mount Inner => '/inner'\nend\n",
             "i.rb": "class Inner < Grape::API\n  get '/a' do\n  end\nend\n"}
    p, routes = run(tmp_path, files)
    assert rset(routes) == {("GET", "/inner/a")}


def test_rails_mount_path(tmp_path):
    p, routes = run(tmp_path, {"api.rb": BASIC}, {"API": "/"})
    assert rset(routes) == {("GET", "/api/v1/orders/:id")}
    src = {"api.rb": "class API < Grape::API\n  get '/ping' do\n  end\nend\n"}
    p, routes = run(tmp_path, src, {"API": "/"})
    assert rset(routes) == {("GET", "/ping")}
    p, routes = run(tmp_path, {}, {"API": "/svc"})
    assert rset(routes) == {("GET", "/svc/ping")}


def test_rails_and_api_mount_both_kept(tmp_path):
    files = {"api.rb": "class API < Grape::API\n  mount Inner => '/in'\nend\n",
             "i.rb": "class Inner < Grape::API\n  get '/a' do\n  end\nend\n"}
    p, routes = run(tmp_path, files, {"Inner": "/rails"})
    assert rset(routes) == {("GET", "/in/a"), ("GET", "/rails/a")}
    assert not [r for r in reasons(p) if "grape" in r]


def test_missing_mount_gap(tmp_path):
    p, routes = run(tmp_path, {"api.rb": "class API < Grape::API\n  mount Missing::Thing\nend\n"})
    assert routes == []
    assert "grape: mount Missing::Thing not found" in reasons(p)


def test_mount_cycle(tmp_path):
    files = {"a.rb": "class A < Grape::API\n  mount B\n  get '/a' do\n  end\nend\n",
             "b.rb": "class B < Grape::API\n  mount A\n  get '/b' do\n  end\nend\n"}
    p, routes = run(tmp_path, files)
    assert {r.path for r in routes} == {"/a", "/b"}
    assert "grape: mount cycle B -> A" in reasons(p)


def test_verbs_and_route(tmp_path):
    src = """class API < Grape::API
  get do
  end
  post ':id/x' do
  end
  route :any, '/any' do
  end
  route [:get, :post], '/both' do
  end
  head '/h' do
  end
end
"""
    p, routes = run(tmp_path, {"api.rb": src})
    assert rset(routes) == {("GET", "/"), ("POST", "/:id/x"), ("ANY", "/any"), ("GET", "/both"),
                            ("POST", "/both"), ("HEAD", "/h")}


def test_header_version_and_multiple_path_versions(tmp_path):
    src = "class A < Grape::API\n  version 'v1', using: :header, vendor: 'x'\n  get '/a' do\n  end\nend\n"
    src2 = "class B < Grape::API\n  version 'v1', 'v2', using: :path\n  get '/b' do\n  end\nend\n"
    p, routes = run(tmp_path, {"a.rb": src, "b.rb": src2})
    got = {(r.api, r.path, r.version["value"], r.version["using"]) for r in routes}
    assert got == {("A", "/a", "v1", "header"), ("B", "/v1/b", "v1", "path"), ("B", "/v2/b", "v2", "path")}


def test_filters_helpers_scoped_and_outermost_first(tmp_path):
    src = """class API < Grape::API
  helpers do
    def current_user
      1
    end
  end
  before do
    a
  end
  get '/open' do
  end
  namespace :admin do
    before_validation do
      b
    end
    after do
      c
    end
    helpers AuthHelpers
    get '/x' do
    end
  end
  get '/later' do
  end
end
module AuthHelpers
  def admin!
    1
  end
end
"""
    p, routes = run(tmp_path, {"api.rb": src})
    by = {r.path: r for r in routes}
    assert [b.line for b in by["/open"].filters] == [7]
    assert [b.line for b in by["/admin/x"].filters] == [7, 13]
    assert [m.name for m in by["/admin/x"].helpers] == ["current_user", "admin!"]
    assert [b.line for b in by["/later"].filters] == [7]
    assert [m.name for m in by["/later"].helpers] == ["current_user"]


def test_filters_inherited_through_mount(tmp_path):
    files = {"api.rb": "class API < Grape::API\n  before do\n    auth!\n  end\n  mount Inner\nend\n",
             "i.rb": "class Inner < Grape::API\n  before do\n    more\n  end\n  get '/a' do\n  end\nend\n"}
    p, routes = run(tmp_path, files)
    inner = [r for r in routes if r.api == "Inner"]
    assert [(b.line, ) for b in inner[0].filters] == [(2,), (2,)]
    assert inner[0].file == "i.rb"


def test_helpers_module_missing_and_filter_without_block(tmp_path):
    src = "class API < Grape::API\n  helpers Nope\n  before(&:check!)\n  get '/a' do\n  end\nend\n"
    p, routes = run(tmp_path, {"api.rb": src})
    assert "grape: helpers Nope not found" in reasons(p)
    f = routes[0].filters[0]
    assert f.body[0].expr.kind == "other" and f.body[0].expr.value == "unresolved-filter"


def test_non_literal_segments_gap(tmp_path):
    src = "class API < Grape::API\n  namespace NAME do\n    get do\n    end\n  end\n  get VERB_PATH do\n  end\nend\n"
    p, routes = run(tmp_path, {"api.rb": src})
    assert [r.path for r in routes] == ["/{unresolved}", "/{unresolved}"]
    assert any("namespace path not a literal" in r for r in reasons(p))
    assert any("route path not a literal" in r for r in reasons(p))


def test_conditional_and_loop_kept_with_gap(tmp_path):
    src = """class API < Grape::API
  if Rails.env.test?
    get '/t' do
    end
  end
  %w[a b].each do |n|
    get "/#{n}" do
    end
  end
end
"""
    p, routes = run(tmp_path, {"api.rb": src})
    assert "/t" in {r.path for r in routes} and len(routes) == 2
    assert any("non-literal if" in r for r in reasons(p))
    assert any("each block" in r for r in reasons(p))


def test_partial_api_gap_keeps_routes(tmp_path):
    src = "class API < Grape::API\n  get '/a' do\n  end\n  def (\nend\n"
    p, routes = run(tmp_path, {"api.rb": src})
    assert ("GET", "/a") in rset(routes)
    assert "grape: api API partially parsed" in reasons(p)


def test_subclass_of_project_api_inherits(tmp_path):
    files = {"b.rb": "class Base < Grape::API\n  before do\n    auth!\n  end\nend\n",
             "c.rb": "class Child < Base\n  get '/c' do\n  end\nend\n"}
    p, routes = run(tmp_path, files)
    assert [(r.api, r.path, len(r.filters)) for r in routes] == [("Child", "/c", 1)]


def test_instance_base_and_auth_dsl_gap(tmp_path):
    src = "class API < Grape::API::Instance\n  http_basic do |u, p|\n    true\n  end\n  get '/a' do\n  end\nend\n"
    p, routes = run(tmp_path, {"api.rb": src})
    assert rset(routes) == {("GET", "/a")}
    assert "grape: http_basic authentication not modelled" in reasons(p)


def test_non_api_class_ignored_and_named_params(tmp_path):
    src = """class API < Grape::API
  helpers do
    params :paging do
      optional :page, type: Integer
    end
  end
  params do
    use :paging
    requires :id, type: Integer
  end
  get '/a' do
  end
end
class Plain
  def get; end
end
"""
    p, routes = run(tmp_path, {"api.rb": src})
    assert len(routes) == 1
    assert routes[0].params == [("page", "Integer", False), ("id", "Integer", True)]


def test_api_mounted_at_several_paths_emits_routes_per_path(tmp_path):
    src = "class API < Grape::API\n  get :ping do\n  end\nend\n"
    _, routes = run(tmp_path, {"api.rb": src}, {"API": ["/a", "/b"], "::API": "/a"})
    assert sorted(r.path for r in routes) == ["/a/ping", "/b/ping"]


# -- final review: silent drops become gaps ------------------------------------
@pytest.mark.parametrize("stmt", [
    "x = get :a do\n    1\n  end",
    "r = namespace :n do\n    get :b do\n      1\n    end\n  end",
    "return get(:c) { 1 }",
])
def test_grape_route_call_wrapped_in_assignment_is_a_gap(tmp_path, stmt):
    src = f"class API < Grape::API\n  {stmt}\nend\n"
    p, routes = run(tmp_path, {"app/api.rb": src, "Gemfile": "gem 'grape'\n"})
    assert any("not evaluated" in r for r in reasons(p)), reasons(p)
