"""Parity of the go-ir helper's watch facts and the degraded front end's, on the watch_shapes fixture app.

Every helper fact has a front-end twin at the same (kind, file, line, pkg, name). The front end may add facts
the helper does not have (it has no types, so it matches by name); each is listed below with its reason. A
front-end const is never different from the helper's: it is equal or null.
"""
import pytest

from languages.go import model
from languages.go.facts import load_facts
from languages.go.frontend_ts import extract_facts

pytestmark = pytest.mark.needs_go

# (kind, file, line, pkg, name) of front-end facts without a helper twin -> why.
_ERR = "the front end has no types: `err.Error()` on an untyped receiver matches every `Error` log row (no log package is imported)"
EXTRA_ALLOWED: dict = {
    ("call", "main.go", 42, "github.com/sirupsen/logrus", "Error"): _ERR,
    ("call", "main.go", 42, "log/slog", "Error"): _ERR,
}


def _keys(facts):
    out = {}
    for c in facts.calls:
        out.setdefault(("call", c.file, c.line, c.pkg, c.name), []).append([a.const for a in c.args])
    for c in facts.composites:
        out.setdefault(("composite", c.file, c.line, c.pkg, c.type_name), []).append(
            [(k, v.const) for k, v in sorted(c.fields.items())])
    for c in facts.compares:
        out.setdefault(("compare", c.file, c.line, None, c.op), []).append([c.left.const, c.right.const])
    for c in facts.assigns:
        out.setdefault(("assign", c.file, c.line, None, c.target), []).append([c.value.const])
    return out


def _consts(x):
    """Flatten a nested list of consts and (name, const) pairs."""
    for v in x:
        if isinstance(v, list):
            yield from _consts(v)
        elif isinstance(v, tuple):
            yield v
        else:
            yield (None, v)


def test_front_end_watch_facts_cover_the_helpers_on_watch_shapes(go_helper, apps):
    target = apps / "watch_shapes"
    model.clear_cache()
    h = model.prepare(target, True)
    assert h.facts.producer == "go-ir" and h.degraded is None
    fe = load_facts(extract_facts(target))
    hk, fk = _keys(h.facts), _keys(fe)
    assert hk, "the helper emitted no watch facts"
    missing = sorted(set(hk) - set(fk), key=str)
    assert not missing, f"helper facts without a front-end twin: {missing}"
    extra = {k: "unexplained" for k in set(fk) - set(hk) if k not in EXTRA_ALLOWED}
    assert not extra, f"front-end extras not in EXTRA_ALLOWED: {sorted(extra, key=str)}"
    assert set(EXTRA_ALLOWED) <= set(fk), "a stale EXTRA_ALLOWED entry"
    twin = {}
    for fc in fe.calls:
        twin.setdefault((fc.file, fc.line, fc.pkg, fc.name), []).append(fc)
    for hc in h.facts.calls:
        fcs = twin.get((hc.file, hc.line, hc.pkg, hc.name), [])
        assert any(fc.error_ignored or not hc.error_ignored for fc in fcs), \
            f"front end says handled where the helper says ignored: {hc.line}"
    assert {f.resolution for f in fe.calls + fe.composites + fe.compares + fe.assigns} == {"name"}
    for k, hv in hk.items():
        assert len(fk[k]) == len(hv), (k, fk[k], hv)
        for fv, hvv in zip(fk[k], hv):
            for (fn, fc), (hn, hc) in zip(_consts(fv), _consts(hvv)):
                assert fc is None or fc == hc, f"{k}: front-end const {fc!r} differs from the helper's {hc!r}"
    model.clear_cache()
