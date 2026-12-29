"""The identity solver must reach its fixed point, and stops safely at a limit when it cannot."""
import threading
import time

import pytest
from test_rb_auth_rails import IDX, resolve, setup, w

from languages.ruby.engine import identity
from languages.ruby.engine.auth import PROTECTED, UNKNOWN, UNPROTECTED, resolve_rails
from languages.ruby.engine.project import get_project, reset_cache
from languages.ruby.engine.rails_routes import rails_routes, resolve_action

LIMIT = "identity analysis stopped at the solver limit"


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


CYCLE = """  before_action :require_login

  def require_login
    head :unauthorized unless current_user
  end

  def current_user
    ping
    @current_user ||= User.find_by(id: session[:uid])
  end

  def ping
    pong
    Audit.track(session)
  end

  def pong
    ping
  end"""


def test_call_cycle_with_unsafe_use_after_the_recursive_call_finishes(tmp_path):
    w(tmp_path, "Gemfile", "source 'https://rubygems.org'\ngem 'rails'\n")
    w(tmp_path, "app/controllers/application_controller.rb",
      f"class ApplicationController < ActionController::Base\n{CYCLE}\nend\n")
    w(tmp_path, "app/controllers/things_controller.rb",
      "class ThingsController < ApplicationController\n  def index\n    render plain: 'ok'\n  end\nend\n")
    w(tmp_path, "config/routes.rb", "Rails.application.routes.draw do\n  get '/a', to: 'things#index'\nend\n")
    out: dict = {}

    def scan():
        p = get_project(tmp_path)
        route = rails_routes(p)[0]
        out["info"] = resolve_rails(p, route, resolve_action(p, route))

    t = threading.Thread(target=scan, daemon=True)
    start = time.monotonic()
    t.start()
    t.join(10)
    if t.is_alive():
        identity.engine(get_project(tmp_path)).work.clear()      # let the runaway thread end
        pytest.fail("the identity solver did not finish in 10 s")
    assert time.monotonic() - start < 10
    assert out["info"].state == UNKNOWN
    assert LIMIT not in " ".join(out["info"].reasons)


@pytest.mark.parametrize("app, normal", [
    ("  before_action :authenticate_user!", PROTECTED),
    ("  before_action :cb\n  def cb\n    h\n  end\n  def h\n    @z = 1\n  end", UNPROTECTED),
    ("  before_action :require_login\n  def require_login\n    redirect_to root_path unless session[:user_id]\n"
     "  end", PROTECTED),
])
def test_route_at_the_solver_limit_is_unknown_with_a_gap(tmp_path, monkeypatch, app, normal):
    assert resolve(tmp_path / "a", app=app, ctrl=IDX).state == normal
    reset_cache()
    monkeypatch.setattr(identity, "MAX_ANALYSES", 0)
    p = setup(tmp_path / "b", app=app, ctrl=IDX)
    route = [r for r in rails_routes(p) if r.action == "index"][0]
    info = resolve_rails(p, route, resolve_action(p, route))
    assert info.state == UNKNOWN and info.source == "none"
    assert LIMIT in info.reasons[0]
    assert any(LIMIT in g.reason and (g.file, g.line) == (route.file, route.line) for g in p.gaps)


def test_limit_marks_queued_units_and_their_callers(tmp_path, monkeypatch):
    src = ("class ApplicationController < ActionController::Base\n  def a\n    b\n  end\n  def b\n    c\n  end\n"
           "  def c\n    1\n  end\nend\n")
    w(tmp_path, "app/controllers/application_controller.rb", src)
    monkeypatch.setattr(identity, "MAX_ANALYSES", 2)
    p = get_project(tmp_path)
    s = identity.method_summary(p, "ApplicationController", "a")
    eng = identity.engine(p)
    assert eng.analyses == 2 and not eng.work and eng.limited
    assert len(eng.sums) == 3 and all(x.univ == identity.LIMIT_REASON for x in eng.sums.values())
    assert s.univ == identity.LIMIT_REASON
