import pytest

from languages.ruby.engine.project import get_project, reset_cache
from languages.ruby.grape_analyzer import GrapeAnalyzer
from languages.ruby.rails_analyzer import RailsAnalyzer  # noqa: F401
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
    found = [(f.check_id, f.severity, f.confidence) for f in res.findings
             if f.route and f.route.handler_name == "orders#show"]
    assert [x for x in found if "IDOR" in x[0]] == [("RB-IDOR-001", "medium", "REVIEW")]     # Order.find(params[:id])
    assert any(f.check_id == "RB-IDOR-001" and f.route.handler_name == "orders#update" for f in res.findings)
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
    files["Gemfile"] = "gem 'devise'\n"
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
    files["Gemfile"] = "gem 'devise'\n"
    _w(tmp_path, files)
    grape = GrapeAnalyzer(tmp_path).analyze()
    r = [r for r in grape.routes if r.path == "/api/things"][0]
    # route-level auth over a mounted API has no controller action to vouch for: not proven
    assert r.meta["auth"]["state"] == "unknown"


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
    assert [(f.check_id, f.line, f.confidence) for f in res.findings if "IDOR" in f.check_id] == [("RB-IDOR-001", 3, "REVIEW")]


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


def test_routeless_finding_reported_once_in_first_result(tmp_path):
    _w(tmp_path, {
        "Gemfile": "gem 'sinatra'\ngem 'rails'\n",
        "config/routes.rb": "Rails.application.routes.draw do\n  resources :a\nend\n",
        "app.rb": "require 'sinatra'\nenable :sessions\npost '/x' do\nend\n",
    })
    rails = RailsAnalyzer(tmp_path).analyze()
    sin = SinatraAnalyzer(tmp_path).analyze()

    def n(res):
        return [f for f in res.findings if f.check_id == "RB-CSRF-001" and f.route is None and f.file == "app.rb"]

    # project-level findings go to the first analyzer that runs, exactly once
    assert len(n(rails)) == 1 and not n(sin)


# ---- fix round 1: eager engine, forced frameworks, multi-mount ----
from enumerator import enumerate_target  # noqa: E402


def _scan(root, force=None):
    return enumerate_target(root, force_language="ruby", force_framework=force)


def _by_fw(results):
    return {r.framework: r for r in results}


BROKEN_SIN = {
    "config/routes.rb": "Rails.application.routes.draw do\n  resources :a\nend\n",
    "app/controllers/a_controller.rb": "class AController < ActionController::Base\nend\n",
    "sin.rb": "require 'sinatra'\nget '/' do\nend\nclass Z\n  def x(\n",
}


def test_forced_rails_keeps_sinatra_gaps_and_notes(tmp_path):
    _w(tmp_path, BROKEN_SIN)
    res = _scan(tmp_path, "rails")
    assert [r.framework for r in res] == ["rails"]
    assert any(g[0] == "sin.rb" for g in res[0].analysis_gaps)
    assert any("sinatra code found but not analyzed" in n for n in res[0].notes)
    assert not any(r.meta["framework"] == "sinatra" for r in res[0].routes)


def test_forced_sinatra_keeps_rails_gaps_and_routeless_findings(tmp_path):
    _w(tmp_path, {
        "config/routes.rb": "Rails.application.routes.draw do\n  foo(\nend\n",
        "sin.rb": "require 'sinatra'\nget '/' do\nend\n",
    })
    res = _scan(tmp_path, "sinatra")
    assert [r.framework for r in res] == ["sinatra"]
    assert any(g[0] == "config/routes.rb" for g in res[0].analysis_gaps)
    assert any(f.check_id == "RB-AUTHN-002" and f.route is None for f in res[0].findings)
    assert len(res[0].routes) == 1


def test_scans_do_not_share_first_analyzer(tmp_path):
    _w(tmp_path, BROKEN_SIN)
    a = _scan(tmp_path, "rails")
    b = _scan(tmp_path, "sinatra")
    assert any(g[0] == "sin.rb" for g in a[0].analysis_gaps)
    assert any(g[0] == "sin.rb" for g in b[0].analysis_gaps)


def test_gap_from_grape_resolution_on_rails_file_is_present(tmp_path):
    _w(tmp_path, {
        "config/routes.rb": "Rails.application.routes.draw do\n  mount API::Root => '/a'\n  mount API::Root => '/a'\nend\n",
        "app/api/root.rb": "module API\n  class Root < Grape::API\n    get :ping do\n    end\n  end\nend\n",
    })
    res = _scan(tmp_path)
    got = [g for r in res for g in r.analysis_gaps]
    assert len(got) == len(set(got))
    paths = [r.path for x in res if x.framework == "grape" for r in x.routes]
    assert paths == ["/a/ping"]


GR = {"app/api/root.rb": "module API\n  class Root < Grape::API\n    get :ping do\n    end\n  end\nend\n"}


def _routes_rb(*lines):
    return "Rails.application.routes.draw do\n" + "".join(f"  {x}\n" for x in lines) + "end\n"


def test_double_mount_emits_both_paths(tmp_path):
    _w(tmp_path, {**GR, "config/routes.rb": _routes_rb("mount API::Root => '/a'", "mount API::Root => '/b'")})
    g = _by_fw(_scan(tmp_path))["grape"]
    assert sorted(r.path for r in g.routes) == ["/a/ping", "/b/ping"]
    assert sorted(r.meta["mount"] for r in g.routes) == ["/a", "/b"]


def test_alias_spelling_is_not_a_silent_loss(tmp_path):
    _w(tmp_path, {**GR, "config/routes.rb": _routes_rb("mount API::Root => '/a'", "mount ::API::Root => '/b'")})
    g = _by_fw(_scan(tmp_path))["grape"]
    assert sorted(r.path for r in g.routes) == ["/a/ping", "/b/ping"]


def test_leading_colons_grape_base_detected_without_gem(tmp_path):
    _w(tmp_path, {
        "config/routes.rb": _routes_rb("mount API::Root => '/a'"),
        "app/api/root.rb": "module API\n  class Root < ::Grape::API\n    get :ping do\n    end\n  end\nend\n",
    })
    g = _by_fw(_scan(tmp_path))["grape"]
    assert [r.path for r in g.routes] == ["/a/ping"]


def test_forced_rails_with_grape_mount_keeps_mounted_app_unknown(tmp_path):
    _w(tmp_path, {**GR, "config/routes.rb": _routes_rb("mount API::Root => '/a'")})
    res = _scan(tmp_path, "rails")
    assert [r.framework for r in res] == ["rails"]
    mounted = [r for r in res[0].routes if r.path == "/a"]
    assert len(mounted) == 1 and mounted[0].meta["kind"] == "mounted-app"
    assert mounted[0].meta["auth"]["state"] == "unknown"
    assert any("grape api" in g[2] and "analyzer not run" in g[2] for g in res[0].analysis_gaps)


def test_three_framework_app_every_gap_exactly_once_and_present(tmp_path):
    _w(tmp_path, {
        **GR,
        "config/routes.rb": "Rails.application.routes.draw do\n  mount API::Root => '/a'\n  get 'x', to: 'nope#index'\nend\n",
        "sin.rb": "require 'sinatra'\nget '/' do\nend\n",
        "lib/broken.rb": "def x(\n",
    })
    res = _scan(tmp_path)
    got = [g for r in res for g in r.analysis_gaps]
    assert len(got) == len(set(got))
    project = get_project(tmp_path)
    assert set(got) == {(g.file, g.line, g.reason) for g in project.gaps}
    assert any("nope#index" in g[2] for g in got)
    assert any(g[0] == "lib/broken.rb" for g in got)
    assert sum(1 for r in res if r.analysis_gaps) == 1



def test_devise_controllers_option_project_controller_with_skip_is_reported(tmp_path):
    _w(tmp_path, {
        "config/routes.rb": ("Rails.application.routes.draw do\n"
                             "  devise_for :users, controllers: { registrations: 'users/registrations' }\nend\n"),
        "app/models/user.rb": "class User < ApplicationRecord\n  devise :registerable\nend\n",
        "app/controllers/application_controller.rb": (
            "class ApplicationController < ActionController::Base\n  before_action :authenticate_user!\nend\n"),
        "app/controllers/users/registrations_controller.rb": (
            "module Users\n  class RegistrationsController < ApplicationController\n"
            "    skip_before_action :authenticate_user!\n\n    def create\n    end\n  end\nend\n"),
    })
    res = RailsAnalyzer(tmp_path).analyze()
    post = [r for r in res.routes if r.methods == ["POST"] and r.path == "/users"]
    assert post and post[0].meta["auth"]["state"] == "anonymous" and not post[0].meta.get("devise_stock")
    assert any(f.check_id == "RB-AUTHZ-001" for f in res.findings)


@pytest.mark.parametrize("name,text,line", [
    ("Gemfile.lock", "GEM\n  specs:\n    actionpack (7.1.3)\n    rails (7.1.3)\n", 4),
    ("Gemfile", "source 'https://rubygems.org'\ngem 'rails', '~> 7.1.3'\n", 2),
])
def test_the_html_report_shows_the_rails_version_and_where_it_was_read(tmp_path, name, text, line):
    """A project that states its version once broke the HTML report."""
    from core.html_report import render_html
    from enumerator import enumerate_target
    (tmp_path / "config").mkdir()
    (tmp_path / "Gemfile").write_text("gem 'rails'\n", encoding="utf-8")
    (tmp_path / name).write_text(text, encoding="utf-8")
    (tmp_path / "config" / "routes.rb").write_text(
        "Rails.application.routes.draw do\n  get '/x', to: 'x#y'\nend\n", encoding="utf-8")
    (result,) = [r for r in enumerate_target(tmp_path, force_language="ruby") if r.framework == "rails"]
    assert result.framework_version == "7.1.3" and result.framework_version_source[:2] == (name, line)
    page = render_html([result], tmp_path)
    assert "Rails 7.1.3" in page and f"({name}:{line})" in page


@pytest.mark.parametrize("framework,gem,app", [
    ("sinatra", "sinatra", "require 'sinatra'\nget '/x' do\n  'x'\nend\n"),
    ("grape", "grape", "class A < Grape::API\n  get(:x) { 'x' }\nend\n"),
])
def test_the_html_report_shows_the_sinatra_and_grape_version(tmp_path, framework, gem, app):
    from core.html_report import render_html
    from enumerator import enumerate_target
    (tmp_path / "Gemfile").write_text(f"gem '{gem}'\n", encoding="utf-8")
    (tmp_path / "Gemfile.lock").write_text(f"GEM\n  specs:\n    {gem} (2.1.0)\n", encoding="utf-8")
    (tmp_path / "app.rb").write_text(app, encoding="utf-8")
    (result,) = [r for r in enumerate_target(tmp_path, force_language="ruby") if r.framework == framework]
    assert result.framework_version_source[:2] == ("Gemfile.lock", 3)
    assert "2.1.0" in render_html([result], tmp_path)
