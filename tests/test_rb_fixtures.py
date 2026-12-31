"""End-to-end proof on the synthetic Ruby fixture apps: findings, route auth
states and the never-a-false-safe invariant, through the real enumerator."""
import json
from pathlib import Path

import pytest

from enumerator import enumerate_target
from languages.ruby.engine.project import reset_cache

FIXTURES = Path(__file__).parent / "fixtures" / "ruby"
NAMES = ["rails42", "rails7", "sinatra_classic", "sinatra_modular", "taint_rails", "taint_rack"]


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


def _scan(name):
    results = enumerate_target(FIXTURES / name, force_language="ruby")
    assert results, name
    return results


def _expected(name):
    return json.loads((FIXTURES / name / "expected.json").read_text(encoding="utf-8"))


def _routes(results):
    return [r for res in results for r in res.routes]


def _involves_gap(route, gaps) -> bool:
    """A gap bears on a route when it sits in the route's resolved source range
    or on its registration line."""
    for gfile, gline, reason in gaps:
        if reason.startswith("ruby taint:"):
            continue    # a flow that is not followed says nothing about the login
        if gfile == route.source_file and route.source_start_line is not None \
                and route.source_start_line <= gline <= (route.source_end_line or route.source_start_line):
            return True
        if gfile == route.file and gline == route.line:
            return True
    return False


@pytest.mark.parametrize("name", NAMES)
def test_findings_match_expected(name):
    got = {(f.check_id, f.file, f.line, f.confidence) for res in _scan(name) for f in res.findings}
    want = {tuple(x) for x in _expected(name)["findings"]}
    assert got == want, {"unexpected": sorted(got - want, key=str), "missing": sorted(want - got, key=str)}


@pytest.mark.parametrize("name", NAMES)
def test_route_states_match_expected(name):
    results = _scan(name)
    states: dict[str, set[str]] = {}
    for r in _routes(results):
        for m in r.methods:
            states.setdefault(f"{m} {r.path}", set()).add(r.meta["auth"]["state"])
    want = _expected(name)["routes"]
    assert set(states) == set(want), {"extra": sorted(set(states) - set(want)), "missing": sorted(set(want) - set(states))}
    for key, state in want.items():
        assert states[key] == {state}, (key, states[key], state)


@pytest.mark.parametrize("name", NAMES)
def test_no_route_involving_a_gap_is_safe_or_unprotected(name):
    results = _scan(name)
    gaps = [g for res in results for g in res.analysis_gaps]
    for r in _routes(results):
        if _involves_gap(r, gaps):
            assert r.meta["auth"]["state"] == "unknown", (r.methods, r.path, r.meta["auth"])


def test_gaps_are_reported_once_in_the_first_result():
    results = _scan("rails7")
    assert results[0].analysis_gaps
    assert all(not res.analysis_gaps for res in results[1:])


def test_rails7_unknown_cases_carry_a_gap_each():
    results = _scan("rails7")
    gaps = results[0].analysis_gaps
    unknown = [r for r in _routes(results) if r.meta["auth"]["state"] == "unknown"]
    assert {r.path for r in unknown} >= {"/widgets", "/mobile/items", "/sidekiq", "/api/things"}
    for r in unknown:
        assert _involves_gap(r, gaps), (r.methods, r.path)


def test_mounted_sidekiq_has_no_controller_gap():
    gaps = _scan("rails7")[0].analysis_gaps
    assert not any("controller class could not be resolved" in g[2] for g in gaps)
