"""The identity solver must reach its fixed point, and stops safely at a limit when it cannot."""
import threading
import time
from types import SimpleNamespace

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


@pytest.mark.parametrize("limit", ["MAX_ANALYSES", "MAX_SOLVER_SECONDS"])
@pytest.mark.parametrize("app, normal", [
    ("  before_action :authenticate_user!", PROTECTED),
    ("  before_action :cb\n  def cb\n    h\n  end\n  def h\n    @z = 1\n  end", UNPROTECTED),
    ("  before_action :require_login\n  def require_login\n    redirect_to root_path unless session[:user_id]\n"
     "  end", PROTECTED),
])
def test_route_at_the_solver_limit_is_unknown_with_a_gap(tmp_path, monkeypatch, app, normal, limit):
    assert resolve(tmp_path / "a", app=app, ctrl=IDX).state == normal
    reset_cache()
    monkeypatch.setattr(identity, limit, 0)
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


def test_time_limit_reached_in_the_middle_ends_the_solve(tmp_path, monkeypatch):
    src = ("class ApplicationController < ActionController::Base\n  def a\n    b\n  end\n  def b\n    c\n  end\n"
           "  def c\n    1\n  end\nend\n")
    w(tmp_path, "app/controllers/application_controller.rb", src)
    ticks = iter(range(1000))        # a clock that advances one second each time it is read
    monkeypatch.setattr(identity, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    monkeypatch.setattr(identity, "MAX_SOLVER_SECONDS", 3)
    p = get_project(tmp_path)
    s = identity.method_summary(p, "ApplicationController", "a")
    eng = identity.engine(p)
    assert eng.analyses == 2 and eng.limited and not eng.work and not eng.queued
    assert s.univ == identity.LIMIT_REASON and all(x.univ == identity.LIMIT_REASON for x in eng.sums.values())


def test_reason_texts_do_not_grow_with_the_call_depth(tmp_path):
    body = "".join(f"  def m{i}\n    @w{i} = params[:x]\n    m{i + 1}\n  end\n" for i in range(300))
    w(tmp_path, "app/controllers/application_controller.rb",
      f"class ApplicationController < ActionController::Base\n{body}end\n")
    p = get_project(tmp_path)
    s = identity.method_summary(p, "ApplicationController", "m0")
    assert len(s.writes) == 300 and max(map(len, s.writes.values())) < 2 * identity.REASON_CHARS
    assert "@w299" in s.writes["@w299"]          # the write itself stays in the text


def _solve(tmp_path, app, name):
    """Summarise callback `name` in a daemon thread (a solver that does not finish must not hang the suite)."""
    w(tmp_path, "app/controllers/application_controller.rb",
      f"class ApplicationController < ActionController::Base\n{app}\nend\n")
    p = get_project(tmp_path)
    out: dict = {}
    t = threading.Thread(target=lambda: out.setdefault("s", identity.method_summary(p, "ApplicationController", name)),
                         daemon=True)
    t.start()
    t.join(10)
    eng = identity.engine(p)
    if t.is_alive():
        eng.work.clear()
        pytest.fail(f"the identity solver did not finish in 10 s ({eng.analyses} analyses)")
    assert not eng.limited and eng.analyses < 100, eng.analyses
    return out["s"]


# `marker.to_s` runs the project's `to_s` while `marker` returns nothing; once `marker` is known to return the session,
# the same call is a safe read of a handle. What `to_s` does is seen in one pass and gone in the next.
FLIP = "  def marker\n    marker.to_s\n  end\n  def to_s\n    {step}\n    session\n  end"


# FLIP calls itself, so the walker copies `marker`'s stored univ, writes and reads into every pass whatever the join
# does. Here the return that grows comes from other units: `marker` is analysed before `helper` is known to return the
# session, so only its first pass runs the project's `to_s`. Only the join keeps what that pass saw.
CHAIN = ("  def marker\n    helper.to_s\n  end\n  def helper\n    h2\n  end\n  def h2\n    session\n  end\n"
         "  def to_s\n    {step}\n    session\n  end")


@pytest.mark.parametrize("shape, step, field, seen", [
    (CHAIN, "Audit.track(session)", "univ", lambda s: s.univ is not None),
    (CHAIN, "@current_user = User.find_by(id: params[:id])", "writes", lambda s: "@current_user" in s.writes),
    (CHAIN, "@z", "reads", lambda s: "@z" in s.reads),
    (FLIP, "@y = 1", "ret", lambda s: s.ret == frozenset("S")),
])
def test_what_one_pass_of_a_cycle_saw_is_kept(tmp_path, shape, step, field, seen):
    s = _solve(tmp_path, shape.format(step=step), "marker")
    assert seen(s), (field, getattr(s, field))


GIVER = ("  def giver\n    yield giver.to_s\n    giver.to_s\n  end\n  def to_s\n    session\n  end\n"
         "  def taker\n    giver { |s| s.clear }\n  end")


def test_what_one_pass_of_a_cycle_yielded_is_kept(tmp_path):
    s = _solve(tmp_path, GIVER, "giver")
    assert s.yld == frozenset("S")


CHECK = "  def require_login\n    redirect_to root_path unless session[:user_id]\n  end\n"


@pytest.mark.parametrize("app", [
    "  before_action :marker\n  before_action :require_login\n" + CHECK + CHAIN.format(step=step)
    for step in ("Audit.track(session)", "session[:user_id] = params[:id]", "@current_user = params[:id]",
                 "session.clear", "cookies[:user_id] = params[:id]")
] + [
    "  before_action :setz\n  before_action :require_login\n  def setz\n    @z = params[:z]\n  end\n"
    "  def require_login\n    marker\n    redirect_to root_path unless session[:user_id]\n  end\n"
    + CHAIN.format(step="@z"),
    "  before_action :taker\n  before_action :require_login\n" + CHECK + GIVER,
], ids=["univ", "session-key", "writes", "univ-clear", "cookie-key", "reads", "yld"])
# The "reads" route stays UNKNOWN even with a join that drops reads: calling `marker` in the check is itself not
# inert. test_what_one_pass_of_a_cycle_saw_is_kept is what pins the reads join.
def test_route_behind_an_oscillating_cycle_is_never_protected(tmp_path, app):
    out: dict = {}
    t = threading.Thread(target=lambda: out.setdefault("a", resolve(tmp_path, app=app, ctrl=IDX)), daemon=True)
    t.start()
    t.join(20)
    eng = identity.engine(get_project(tmp_path))
    if t.is_alive():
        eng.work.clear()
        pytest.fail(f"the identity solver did not finish in 20 s ({eng.analyses} analyses)")
    assert out["a"].state != PROTECTED
    assert not eng.limited and eng.analyses < 200, eng.analyses
