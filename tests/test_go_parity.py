"""Parity of the go-ir helper and the degraded tree-sitter front end.

For every synthetic app the helper's route set must contain the degraded one,
and neither producer may call a route protected where the other disagrees
(a false "safe" in either direction fails). A degraded "unknown" with a helper
"protected" is allowed: the helper resolves more.

The helper side must really come from the helper: apps not listed in
EXPECTED_DEGRADED must produce go-ir facts with no degraded reason, and the
listed ones must degrade for the stated reason (so neither list can rot).
"""
import pytest

from languages.go import helper, model
from languages.go.auth import resolve
from languages.go.routes import full_path
from languages.go.tables import load_tables

pytestmark = pytest.mark.needs_go

# App -> substring of the degraded reason the helper-side scan must carry.
EXPECTED_DEGRADED = {
    "newergo": "need a newer Go",
    "wsfail": "need a newer Go",
    "nogomod": "load failed",
}
# Apps whose fixture declares no routes at all (verified against the helper facts).
EXPECTED_NO_ROUTES = {"broken", "config_crypto", "config_secrets", "newergo", "nodots", "nogomod", "watch_shapes", "workspace", "wsfail"}
# Apps whose route states are fixed by hand, by full path (both producers must give them).
EXPECTED_STATES = {
    # one mux (and a mounted sub-mux) served both wrapped and bare; a second mux only wrapped
    "nethttp_multiserve": {"/a": "unknown", "/b": "unknown", "/only": "protected"},
    # package-level routes: the default mux served bare (nil handler or a Handler-less server
    # literal) beside a wrapped serve is unknown; served only wrapped it is protected
    "nethttp_defaultmux": {"/a": "unknown", "/b": "unknown"},
    "nethttp_defaultmux_server": {"/a": "unknown"},
    "nethttp_defaultmux_cond": {"/a": "unknown"},
    "nethttp_defaultmux_single": {"/a": "protected"},
    # a return inside a labelled loop or bare block can skip the Use below it
    "gin_exits": {"/labelled": "unknown", "/bare": "unknown", "/plain": "protected"},
}


def _apps():
    from tests.conftest import REPO_ROOT
    root = REPO_ROOT / "tests" / "fixtures" / "go" / "apps"
    return sorted(p.name for p in root.iterdir() if p.is_dir())


def _scan(path):
    model.clear_cache()
    m = model.prepare(path, True)
    tables = load_tables()
    out = {}
    for rf in m.facts.routes:
        key = (rf.framework, tuple(sorted(x.upper() for x in rf.methods)) if rf.methods is not None else None,
               full_path(rf, m.facts), rf.handler_name, rf.file, rf.line)
        assert key not in out, f"two routes share the key {key}"
        out[key] = resolve(rf, m.facts, tables).state
    assert len(out) == len(m.facts.routes)
    return m, out


def test_every_app_is_classified():
    assert set(EXPECTED_DEGRADED) <= set(_apps()) and EXPECTED_NO_ROUTES <= set(_apps())
    assert set(EXPECTED_STATES) <= set(_apps())


@pytest.mark.parametrize("name", _apps())
def test_helper_and_degraded_agree(name, apps, go_helper, monkeypatch):
    target = apps / name
    h_model, helper_routes = _scan(target)
    if name in EXPECTED_DEGRADED:
        assert h_model.degraded and EXPECTED_DEGRADED[name] in h_model.degraded, h_model.degraded
    else:
        assert h_model.degraded is None, h_model.degraded
        assert h_model.facts.producer == "go-ir", h_model.facts.producer
    if name in EXPECTED_NO_ROUTES:
        assert not helper_routes, f"{name}: expected no routes, helper found {sorted(helper_routes)}"
    else:
        assert helper_routes, f"{name}: helper found no routes"
    with monkeypatch.context() as mp:
        mp.setattr(helper, "find_go", lambda: None)
        d_model, degraded_routes = _scan(target)
    assert d_model.facts.producer == "frontend_ts" and d_model.degraded
    model.clear_cache()
    if name in EXPECTED_NO_ROUTES:
        assert not degraded_routes, f"{name}: expected no routes, degraded found {sorted(degraded_routes)}"
    for path, state in EXPECTED_STATES.get(name, {}).items():
        for who, found in (("helper", helper_routes), ("degraded", degraded_routes)):
            assert {k[2]: v for k, v in found.items()}.get(path) == state, (name, who, path, found)
    missing = set(degraded_routes) - set(helper_routes)
    assert not missing, f"{name}: degraded-only routes {sorted(missing)}"
    for key, d_state in degraded_routes.items():
        h_state = helper_routes[key]
        if d_state == "protected":
            assert h_state == "protected", f"{name} {key}: degraded protected, helper {h_state}"
        if h_state == "protected":
            assert d_state != "unprotected", f"{name} {key}: helper protected, degraded unprotected"
