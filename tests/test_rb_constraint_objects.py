"""Route constraint objects that provably ignore identity do not make a route unknown."""
import pytest

from languages.ruby.engine.auth import PROTECTED, UNKNOWN, UNPROTECTED, resolve_rails
from languages.ruby.engine.project import reset_cache
from languages.ruby.engine.rails_routes import rails_routes, resolve_action
from tests.test_rb_auth_rails import IDX, setup


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


AUTHN = "  before_action :authenticate_user!"
ROUTES_NEW = "constraints SubdomainConstraint.new do\n  resources :posts\nend"


def klass(body, name="SubdomainConstraint", head="class"):
    return {"app/constraints/c.rb": f"{head} {name}\n{body}\nend\n"}


def run(root, files, routes=ROUTES_NEW, app=""):
    p = setup(root, app=app, ctrl=IDX, routes=routes, extra_files=files)
    r = [x for x in rails_routes(p) if x.action == "index"][0]
    return resolve_rails(p, r, resolve_action(p, r))


API = '  def matches?(request)\n    request.subdomain == "api"\n  end'


def test_identity_free_instance_follows_callbacks(tmp_path):
    a = run(tmp_path, klass(API), app=AUTHN)
    assert a.state == PROTECTED
    assert "constraint" not in a.source
    assert any("does not inspect identity" in n for n in a.as_meta()["notes"])
    reset_cache()
    assert run(tmp_path / "o", klass(API)).state == UNPROTECTED


def test_bare_constant_singleton(tmp_path):
    f = klass("  def self.matches?(req)\n    req.format == :json\n  end")
    routes = "constraints SubdomainConstraint do\n  resources :posts\nend"
    assert run(tmp_path, f, routes, app=AUTHN).state == PROTECTED
    reset_cache()
    assert run(tmp_path / "o", f, routes).state == UNPROTECTED


def test_instance_method_ignored_for_bare_constant(tmp_path):
    routes = "constraints SubdomainConstraint do\n  resources :posts\nend"
    assert run(tmp_path, klass(API), routes).state == UNKNOWN


@pytest.mark.parametrize("body", [
    '  def matches?(r)\n    r.session[:user_id].present?\n  end',
    '  def matches?(r)\n    r.env["warden"].authenticated?\n  end',
    '  def matches?(r)\n    r.headers["Authorization"].present?\n  end',
    '  def matches?(r)\n    allowed?(r)\n  end\n  def allowed?(r)\n    r.cookies[:a].present?\n  end',
    '  def matches?(r)\n    mystery_helper(r)\n  end',
    '  def matches?(r)\n    r.send(:foo)\n  end',
])
def test_identity_or_unresolved_stays_unknown(tmp_path, body):
    a = run(tmp_path, klass(body))
    assert a.state == UNKNOWN
    assert any("route constraint SubdomainConstraint" in r and "constraint" in r for r in a.reasons), a.reasons


def test_class_not_in_project(tmp_path):
    assert run(tmp_path, {}).state == UNKNOWN


def test_callbacks_unknown_stays_unknown(tmp_path):
    # an unresolved callback with something auth-like about it keeps the route unknown
    assert run(tmp_path, klass(API), app="  before_action :mystery_gem_authenticate").state == UNKNOWN


def test_unresolved_callback_with_nothing_auth_like_is_assumed_not_to_authenticate(tmp_path):
    # callback rule: the identity-free constraint object and a soft callback leave the route unprotected
    assert run(tmp_path, klass(API), app="  before_action :mystery_gem_method").state == UNPROTECTED


def test_partial_class_unknown(tmp_path):
    assert run(tmp_path, klass('  def matches?(request)\n    request.subdomain == (\n  end')).state == UNKNOWN
