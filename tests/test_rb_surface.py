import pytest

from core.owasp_web import api_surface_for
from core.models import Finding, ScanResult
from languages.ruby.engine.project import get_project, reset_cache
from languages.ruby.engine.rails_routes import rails_routes, resolve_action
from languages.ruby.engine.surface import rails_api_surface, sinatra_api_surface


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


def w(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def surface(root, ctrl, action="index", base="ActionController::Base", routes="resources :posts", files=None):
    w(root, "app/controllers/application_controller.rb", f"class ApplicationController < {base}\nend\n")
    w(root, "app/controllers/posts_controller.rb", f"class PostsController < ApplicationController\n{ctrl}\nend\n")
    w(root, "config/routes.rb", f"Rails.application.routes.draw do\n{routes}\nend\n")
    for rel, t in (files or {}).items():
        w(root, rel, t)
    reset_cache()
    p = get_project(root)
    r = [x for x in rails_routes(p) if x.action == action][0]
    return rails_api_surface(p, r, resolve_action(p, r))


def test_action_controller_api_true(tmp_path):
    assert surface(tmp_path, "  def index\n    render json: Post.all\n  end", base="ActionController::API") is True


def test_html_template_false(tmp_path):
    assert surface(tmp_path, "  def show\n    @p = 1\n  end", "show",
                   files={"app/views/posts/show.html.erb": "<p>x</p>"}) is False


def test_implicit_html_template_false(tmp_path):
    assert surface(tmp_path, "", "show", files={"app/views/posts/show.html.erb": "<p>x</p>"}) is False


def test_variable_render_without_template_none(tmp_path):
    assert surface(tmp_path, "  def index\n    render @thing\n  end") is None
    assert surface(tmp_path, "  def index\n    render some_view\n  end") is None


def test_literal_template_render_false(tmp_path):
    assert surface(tmp_path, "  def index\n    render :other\n  end") is False


def test_render_with_unparsed_options_is_none(tmp_path):
    assert surface(tmp_path, "  def index\n    render(**opts)\n  end") is None


def test_all_json_renders_true(tmp_path):
    src = "  def index\n    if x\n      render json: a\n    else\n      render xml: b, status: 404\n    end\n  end"
    assert surface(tmp_path, src) is True


def test_no_render_is_none(tmp_path):
    assert surface(tmp_path, "  def index\n    @p = Post.all\n  end") is None


def test_json_render_with_json_template_not_blindly_true(tmp_path):
    src = "  def index\n    render json: a\n  end"
    assert surface(tmp_path, src, files={"app/views/posts/index.json.jbuilder": "json.a 1"}) is None


def test_mixed_html_and_json_false(tmp_path):
    src = "  def index\n    render json: a if x\n    render html: 'x'\n  end"
    assert surface(tmp_path, src) is False


def test_respond_to_is_none(tmp_path):
    src = "  def index\n    respond_to do |f|\n      f.json { render json: a }\n    end\n  end"
    assert surface(tmp_path, src) is None


def test_defaults_format_json_true(tmp_path):
    src = "  def index\n    @p = 1\n  end"
    assert surface(tmp_path, src, routes="resources :posts, defaults: { format: 'json' }") is True


def test_format_constraint_json_true(tmp_path):
    src = "  def index\n    @p = 1\n  end"
    assert surface(tmp_path, src, routes="resources :posts, constraints: { format: :json }") is True


def test_sinatra_never_guessed():
    assert sinatra_api_surface(None, None, None) is None


def test_api_surface_for_grape_without_route():
    f = Finding("CONFIG-002", "low", "t", "d", "a", 1)
    assert api_surface_for(ScanResult(language="ruby", framework="grape"), f) is True
    assert api_surface_for(ScanResult(language="ruby", framework="sinatra"), f) is False
