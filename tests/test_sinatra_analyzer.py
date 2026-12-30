import pytest

from languages.ruby.engine.project import reset_cache
from languages.ruby.sinatra_analyzer import SinatraAnalyzer


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


def _write(tmp_path, name, content):
    (tmp_path / name).write_text(content, encoding="utf-8")


def test_get_route_with_path_param(tmp_path):
    _write(tmp_path, "app.rb", "require 'sinatra'\nget '/users/:id' do\n  \"hello\"\nend\n")
    routes = SinatraAnalyzer(tmp_path).find_routes()
    assert len(routes) == 1
    assert routes[0].path == "/users/:id"
    assert routes[0].methods == ["GET"]


def test_auth_call_in_block_body_is_detected(tmp_path):
    _write(
        tmp_path,
        "app.rb",
        "require 'sinatra'\n"
        "helpers do\n  def authenticate!\n    halt 401 unless session[:uid]\n  end\nend\n"
        "post '/orders' do\n  authenticate!\n  \"created\"\nend\n",
    )
    routes = SinatraAnalyzer(tmp_path).find_routes()
    # read as an authenticator, but an inline guard is not a proven form
    assert routes[0].meta["auth"]["state"] == "unknown"
    assert "not on the proven list: inline app.rb:" in routes[0].meta["auth"]["reasons"][0]
    assert routes[0].auth_decorators == []


def test_unauthenticated_route_is_not_protected(tmp_path):
    _write(tmp_path, "app.rb", "require 'sinatra'\npost '/orders' do\n  \"created\"\nend\n")
    routes = SinatraAnalyzer(tmp_path).find_routes()
    assert routes[0].meta["auth"]["state"] != "protected"
    assert routes[0].auth_decorators == []


def test_multiple_verbs_extracted_independently(tmp_path):
    _write(
        tmp_path,
        "app.rb",
        "require 'sinatra'\nget '/x' do\nend\n\npost '/x' do\nend\n\ndelete '/x/:id' do\nend\n",
    )
    routes = SinatraAnalyzer(tmp_path).find_routes()
    assert sorted(r.methods[0] for r in routes) == ["DELETE", "GET", "POST"]
