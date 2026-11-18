"""Parity of the go-ir helper and the degraded tree-sitter front end.

For every synthetic app the helper's route set must contain the degraded one,
and neither producer may call a route protected where the other disagrees
(a false "safe" in either direction fails). A degraded "unknown" with a helper
"protected" is allowed: the helper resolves more.
"""
import pytest

from languages.go import helper, model
from languages.go.auth import resolve
from languages.go.routes import full_path
from languages.go.tables import load_tables

pytestmark = pytest.mark.needs_go


def _apps():
    from tests.conftest import REPO_ROOT
    root = REPO_ROOT / "tests" / "fixtures" / "go" / "apps"
    return sorted(p.name for p in root.iterdir() if p.is_dir())


def _routes(path, allow_degraded):
    model.clear_cache()
    m = model.prepare(path, allow_degraded)
    tables = load_tables()
    out = {}
    for rf in m.facts.routes:
        key = (rf.framework, tuple(sorted(x.upper() for x in rf.methods)) if rf.methods is not None else None,
               full_path(rf, m.facts), rf.handler_name, rf.file, rf.line)
        out[key] = resolve(rf, m.facts, tables).state
    return out


@pytest.mark.parametrize("name", _apps())
def test_helper_and_degraded_agree(name, apps, go_helper, monkeypatch):
    target = apps / name
    helper_routes = _routes(target, True)  # newergo and wsfail need the flag; the rest run fully on the helper
    with monkeypatch.context() as mp:
        mp.setattr(helper, "find_go", lambda: None)
        degraded_routes = _routes(target, True)
    model.clear_cache()
    missing = set(degraded_routes) - set(helper_routes)
    assert not missing, f"{name}: degraded-only routes {sorted(missing)}"
    for key, d_state in degraded_routes.items():
        h_state = helper_routes[key]
        if d_state == "protected":
            assert h_state == "protected", f"{name} {key}: degraded protected, helper {h_state}"
        if h_state == "protected":
            assert d_state != "unprotected", f"{name} {key}: helper protected, degraded unprotected"
