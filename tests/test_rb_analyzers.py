import pytest

from languages.ruby.engine.project import get_project, reset_cache
from languages.ruby.grape_analyzer import GrapeAnalyzer
from languages.ruby.rails_analyzer import RailsAnalyzer
from languages.ruby.sinatra_analyzer import SinatraAnalyzer


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


def _w(root, files):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


ORDERS = {
    "config/routes.rb": "Rails.application.routes.draw do\n  resources :orders\nend\n",
    "app/controllers/application_controller.rb": "class ApplicationController < ActionController::Base\nend\n",
    "app/controllers/orders_controller.rb": (
        "class OrdersController < ApplicationController\n"
        "  def index\n  end\n\n"
        "  def show\n    @o = Order.find(params[:id])\n  end\n\n"
        "  def create\n  end\n"
        "end\n"
    ),
}


def _by(routes):
    return {r.handler_name: r for r in routes}


def test_rails_source_range_and_params(tmp_path):
    _w(tmp_path, ORDERS)
    res = RailsAnalyzer(tmp_path).analyze()
    show = _by(res.routes)["orders#show"]
    assert show.source_file == "app/controllers/orders_controller.rb"
    assert (show.source_start_line, show.source_end_line) == (5, 7)
    assert show.file == "config/routes.rb" and show.line == 2
    assert "id" in show.extra_param_names
    assert show.meta["framework"] == "rails" and show.meta["controller"] == "orders"
    assert show.meta["action"] == "show" and show.meta["kind"] == "action"
    assert show.meta["auth"]["state"] == "unprotected"


def test_authn_001_and_idor_fire_and_no_auth_001(tmp_path):
    _w(tmp_path, ORDERS)
    res = RailsAnalyzer(tmp_path).analyze()
    ids = {(f.check_id, f.route.handler_name if f.route else None) for f in res.findings}
    assert ("RB-AUTHN-001", "orders#create") in ids
    assert any(f.check_id == "IDOR-001" and f.route.path == "/orders/:id" for f in res.findings)
    for cls in (RailsAnalyzer, SinatraAnalyzer, GrapeAnalyzer):
        assert not any(f.check_id == "AUTH-001" for f in cls(tmp_path).analyze().findings)


def test_template_only_action_range(tmp_path):
    _w(tmp_path, {
        "config/routes.rb": "Rails.application.routes.draw do\n  get 'about', to: 'pages#about'\nend\n",
        "app/controllers/pages_controller.rb": "class PagesController < ActionController::Base\nend\n",
        "app/views/pages/about.html.erb": "<h1>a</h1>\n<p>b</p>\n<p>c</p>\n",
    })
    r = RailsAnalyzer(tmp_path).analyze().routes[0]
    assert r.source_file == "app/views/pages/about.html.erb"
    assert (r.source_start_line, r.source_end_line) == (1, 3)


def test_protected_route_sets_decorator(tmp_path):
    files = dict(ORDERS)
    files["app/controllers/application_controller.rb"] = (
        "class ApplicationController < ActionController::Base\n  before_action :authenticate_user!\nend\n")
    _w(tmp_path, files)
    res = RailsAnalyzer(tmp_path).analyze()
    r = _by(res.routes)["orders#show"]
    assert r.meta["auth"]["state"] == "protected"
    assert r.auth_decorators == [r.meta["auth"]["source"]]
    assert res.global_auth_source is not None
    assert not any(f.check_id == "RB-AUTHN-001" for f in res.findings)


def test_devise_flag_and_version(tmp_path):
    _w(tmp_path, {
        "config/routes.rb": "Rails.application.routes.draw do\n  devise_for :users\nend\n",
        "Gemfile.lock": "GEM\n  specs:\n    rails (7.1.2)\n",
    })
    res = RailsAnalyzer(tmp_path).analyze()
    assert res.routes and any(r.meta.get("devise") for r in res.routes)
    assert res.framework_version == "7.1.2" and res.framework_version_label == "Rails"


GRAPE_IN_RAILS = {
    "config/routes.rb": "Rails.application.routes.draw do\n  mount API::Root => '/api'\nend\n",
    "app/api/api/root.rb": (
        "module API\n  class Root < Grape::API\n"
        "    resource :things do\n      get do\n      end\n    end\n  end\nend\n"),
}


def test_grape_mounted_in_rails_only_in_grape_result(tmp_path):
    _w(tmp_path, GRAPE_IN_RAILS)
    rails = RailsAnalyzer(tmp_path).analyze()
    grape = GrapeAnalyzer(tmp_path).analyze()
    assert not any(r.meta["kind"] == "engine" for r in rails.routes)
    assert not any("/api" in r.path for r in rails.routes)
    gr = [r for r in grape.routes if r.path == "/api/things"]
    assert len(gr) == 1
    assert gr[0].meta["api_surface"] is True and gr[0].meta["framework"] == "grape"
    assert gr[0].handler_name == "API::Root GET /api/things"
    assert gr[0].meta["mount"] == "/api"


def test_grape_inherits_mount_auth(tmp_path):
    files = dict(GRAPE_IN_RAILS)
    files["config/routes.rb"] = (
        "Rails.application.routes.draw do\n  authenticate :user do\n    mount API::Root => '/api'\n  end\nend\n")
    _w(tmp_path, files)
    grape = GrapeAnalyzer(tmp_path).analyze()
    r = [r for r in grape.routes if r.path == "/api/things"][0]
    assert r.meta["auth"]["state"] == "protected"


def test_sinatra_routes_and_meta(tmp_path):
    _w(tmp_path, {"app.rb": "require 'sinatra'\nget '/users/:id' do\n  User.find(params[:uid])\nend\n"})
    res = SinatraAnalyzer(tmp_path).analyze()
    assert len(res.routes) == 1
    r = res.routes[0]
    assert r.handler_name == "get '/users/:id'" and r.methods == ["GET"]
    assert (r.source_file, r.source_start_line, r.source_end_line) == ("app.rb", 2, 4)
    assert "uid" in r.extra_param_names
    assert r.meta["framework"] == "sinatra" and "api_surface" not in r.meta
    assert r.meta["auth"]["state"] in ("unprotected", "unknown")
    assert any(f.check_id == "IDOR-001" for f in res.findings)


def test_each_gap_in_exactly_one_result(tmp_path):
    _w(tmp_path, {
        "config/routes.rb": "Rails.application.routes.draw do\n  get 'x', to: 'nope#index'\nend\n",
        "app.rb": "require 'sinatra'\nget '/' do\nend\n",
        "api.rb": "class API < Grape::API\n  get :a do\n  end\nend\n",
        "lib/broken.rb": "def x(\n",
    })
    results = [c(tmp_path).analyze() for c in (RailsAnalyzer, SinatraAnalyzer, GrapeAnalyzer)]
    seen = [g for r in results for g in r.analysis_gaps]
    assert len(seen) == len(set(seen))
    assert any("nope#index" in g[2] for g in results[0].analysis_gaps)
    # unclassified (lib/broken.rb) goes to the first analyzer that ran
    assert any(g[0] == "lib/broken.rb" for g in results[0].analysis_gaps)
    assert not any(g[0] == "lib/broken.rb" for g in results[1].analysis_gaps + results[2].analysis_gaps)
    assert all(g[0] != "config/routes.rb" for g in results[2].analysis_gaps)


def test_sinatra_csrf_finding_only_in_sinatra_result(tmp_path):
    _w(tmp_path, {
        "Gemfile": "gem 'sinatra'\ngem 'rails'\n",
        "config/routes.rb": "Rails.application.routes.draw do\n  resources :a\nend\n",
        "app.rb": "require 'sinatra'\nenable :sessions\npost '/x' do\nend\n",
    })
    rails = RailsAnalyzer(tmp_path).analyze()
    sin = SinatraAnalyzer(tmp_path).analyze()

    def n(res):
        return [f for f in res.findings if f.check_id == "RB-CSRF-001" and f.route is None and f.file == "app.rb"]

    assert n(sin) and not n(rails)
