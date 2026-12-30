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


@pytest.mark.parametrize("limit", ["MAX_ANALYSES", "MAX_SOLVER_SECONDS", "MAX_SOLVER_MB"])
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


def test_memory_reader_on_this_machine():
    mb = identity.process_memory_mb()
    assert isinstance(mb, int) and mb > 0


def test_memory_reader_linux_reads_statm(tmp_path, monkeypatch):
    w(tmp_path, "statm", "9999 25600 300 1 0 500 0\n")
    monkeypatch.setattr(identity, "STATM", str(tmp_path / "statm"))
    monkeypatch.setattr(identity, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(identity, "os", SimpleNamespace(sysconf=lambda name: {"SC_PAGE_SIZE": 4096}[name]))
    assert identity.process_memory_mb() == 100


@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_memory_reader_returns_none_when_it_cannot_read(tmp_path, monkeypatch, platform):
    monkeypatch.setattr(identity, "STATM", str(tmp_path / "missing"))
    monkeypatch.setattr(identity, "sys", SimpleNamespace(platform=platform))
    assert identity.process_memory_mb() is None


@pytest.mark.parametrize("text, limit", [
    (f"{4 * 1024 ** 3}\n", 2457.6), (f"{64 * 1024 ** 3}\n", 2500), ("max\n", 2500), (None, 2500)])
def test_memory_limit_leaves_room_under_a_cgroup_limit(tmp_path, monkeypatch, text, limit):
    if text is not None:
        w(tmp_path, "memory.max", text)
    monkeypatch.setattr(identity, "CGROUP_MEMORY_MAX", str(tmp_path / "memory.max"))
    assert identity.engine(get_project(tmp_path)).memory_limit_mb == pytest.approx(limit)


THREE = ("class ApplicationController < ActionController::Base\n  def a\n    b\n  end\n  def b\n    c\n  end\n"
         "  def c\n    1\n  end\nend\n")


def test_memory_limit_reached_in_the_middle_ends_the_solve(tmp_path, monkeypatch):
    w(tmp_path, "app/controllers/application_controller.rb", THREE)
    readings = iter([1, 1, 10 ** 6])        # one check before each analysis
    monkeypatch.setattr(identity, "process_memory_mb", lambda: next(readings, 1))
    monkeypatch.setattr(identity, "MEM_CHECK_EVERY", 1)
    p = get_project(tmp_path)
    s = identity.method_summary(p, "ApplicationController", "a")
    eng = identity.engine(p)
    assert eng.analyses == 2 and eng.limited and eng.limit_kind == "memory" and not eng.work and not eng.queued
    assert s.univ == identity.LIMIT_REASON and all(x.univ == identity.LIMIT_REASON for x in eng.sums.values())
    # The limit stays fired when a later reading is lower again.
    assert identity.method_summary(p, "ApplicationController", "c").univ == identity.LIMIT_REASON
    eng.work.clear()


def test_memory_is_read_at_the_start_of_a_solve_and_then_every_so_many_analyses(tmp_path, monkeypatch):
    w(tmp_path, "app/controllers/application_controller.rb", THREE)
    seen: list = []
    p = get_project(tmp_path)
    eng = identity.engine(p)
    monkeypatch.setattr(identity, "process_memory_mb", lambda: seen.append(eng.analyses) or 1)
    monkeypatch.setattr(identity, "MEM_CHECK_EVERY", 2)
    identity.method_summary(p, "ApplicationController", "a")
    assert eng.analyses >= 3 and not eng.limited and seen == list(range(0, eng.analyses, 2))


def test_routes_after_the_memory_limit_are_unknown(tmp_path, monkeypatch):
    readings = iter([10 ** 6])
    monkeypatch.setattr(identity, "process_memory_mb", lambda: next(readings, 1))
    p = setup(tmp_path, app="  before_action :authenticate_user!", ctrl=IDX)
    route = [r for r in rails_routes(p) if r.action == "index"][0]
    for _ in range(2):
        info = resolve_rails(p, route, resolve_action(p, route))
        assert info.state == UNKNOWN and LIMIT in " ".join(info.reasons)
    assert identity.engine(p).limit_kind == "memory"


def test_no_memory_limit_when_memory_cannot_be_read(tmp_path, monkeypatch):
    w(tmp_path, "app/controllers/application_controller.rb", THREE)
    monkeypatch.setattr(identity, "process_memory_mb", lambda: None)
    monkeypatch.setattr(identity, "MAX_SOLVER_MB", 0)
    p = get_project(tmp_path)
    identity.method_summary(p, "ApplicationController", "a")
    eng = identity.engine(p)
    assert eng.analyses >= 3 and not eng.limited and eng.limit_kind is None


@pytest.mark.parametrize("limit, kind", [("MAX_ANALYSES", "analyses"), ("MAX_SOLVER_SECONDS", "seconds")])
def test_the_limit_that_fired_is_recorded(tmp_path, monkeypatch, limit, kind):
    w(tmp_path, "app/controllers/application_controller.rb", THREE)
    monkeypatch.setattr(identity, limit, 0)
    p = get_project(tmp_path)
    identity.method_summary(p, "ApplicationController", "a")
    assert identity.engine(p).limit_kind == kind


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


def test_the_memory_of_earlier_tests_does_not_count(tmp_path):
    """The limit is on the whole process, and a test process keeps what earlier tests left (`conftest.py`)."""
    eng = identity.engine(setup(tmp_path, app="", ctrl=IDX))
    assert identity.process_memory_mb() > 20
    eng.memory_limit_mb = 20
    assert not eng._out_of_memory()
