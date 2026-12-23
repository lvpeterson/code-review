"""Task 13: parity of the go-ir helper and the degraded front end on every taint_* app, and the end-to-end
coverage of the Go taint and object rules through the real scan entry point and the real HTML report.

Every `tests/fixtures/go/apps/taint_*` app has two hand-kept files next to its source:

* `expected_flows.json`: the dangerous sinks, as `{class, source, sink, via?}` (the older files also carry
  api, arg, function and so on; only class, source and sink file/line are read here). `via: "scan"` marks a flow
  the helper cannot see because a caller or callee is a limited function; the scan reports it as REVIEW through
  the front end instead.
* `parity.json`: `safe` sinks (class, file, line) that must never be reported by the helper, `degraded_misses`
  (flows the front end does not find; only log, xss_*, deser and model_write flows that cross functions may be
  listed, and a listed flow the front end does find fails), and `at_call` (an object_id flow whose sink is in a
  helper function: the front end evaluates one function at a time and reports it at the call where the request
  id leaves the handler, so it is compared at those lines).

The helper facts (`run_facts`) and the scan findings are different things since Task 12: with the helper the
front end also adds `unproven` REVIEW flows at sinks the helper has none for. "No safe sink is reported by the
helper" is therefore checked on the helper facts, and the scan's findings at safe sinks are listed (and may only
be REVIEW from an unproven source).
"""
import html
import json
import re
from pathlib import Path

import pytest

from core.html_report import write_html
from core.owasp_web import owasp_for
from enumerator import enumerate_target
from languages.go import helper, model

APPS = Path(__file__).resolve().parent / "fixtures" / "go" / "apps"
TAINT_APPS = sorted(p.name for p in APPS.glob("taint_*") if p.is_dir())

# flow class -> the rule that reports it (an outbound source reports GO-CONSUME-001 instead)
CLASS_RULE = {
    "sql": "GO-INJ-001", "command": "GO-INJ-002", "nosql": "GO-INJ-003", "ldap": "GO-INJ-004",
    "template": "GO-INJ-005", "xss_html": "GO-XSS-001", "xss_context": "GO-XSS-001",
    "xss_text_template": "GO-XSS-002", "xss_write": "GO-XSS-003", "path": "GO-PATH-001",
    "redirect": "GO-REDIR-001", "ssrf": "GO-SSRF-001", "log": "GO-LOG-001", "deser": "GO-DESER-001",
    "object_id": "GO-AUTHZ-003", "model_write": "GO-AUTHZ-005", "alloc": "GO-RES-004",
}
CONSUME = "GO-CONSUME-001"
# every rule of Tasks 11 and 12 that the taint apps must exercise
RULES = sorted({*CLASS_RULE.values(), CONSUME, "GO-AUTHZ-006"})
# degraded_misses may hold only these (the brief of Task 13); everything else is a producer bug
MISS_OK = ("log", "xss_write", "xss_html", "xss_context", "xss_text_template", "deser", "model_write")
# Rules that no taint_* app proves (confidence None): every finding of the rule is REVIEW, for the stated reason.
REVIEW_ONLY = {
    "GO-INJ-003": "the vendored mongo stub has no types, so the sink is matched by name",
    "GO-INJ-004": "the vendored ldap stub has no types, so the sink is matched by name",
    "GO-XSS-003": "the content type of the response is not known where the value is written, or the sink is "
                  "matched by name (echo stub) or the value crosses an unanalysed call",
    "GO-DESER-001": "the yaml stub has no types, so the sink is matched by name and the value passes through "
                    "a call that cannot be analysed",
    "GO-AUTHZ-005": "the sinks are gorm calls of the vendored stub, matched by name",
    "GO-AUTHZ-006": "the response struct is matched by name or its field list is not fully visible",
}
# Scan findings at a safe sink, per app (T13-a). Each must be REVIEW from an unproven source.
SAFE_SINK_REVIEWS = {"taint_alloc": 0, "taint_boundary": 0, "taint_layers": 0, "taint_nodeps": 0,
                     "taint_objects": 0, "taint_sinks": 0}


def _read(app, name):
    return json.loads((APPS / app / name).read_text(encoding="utf-8"))


def _key(e):
    return (e["class"], e["sink"]["file"], e["sink"]["line"])


# -- the expectation files themselves (no Go needed) ------------------------------------------------------

def test_taint_apps_are_all_listed():
    assert set(TAINT_APPS) == {"taint_alloc", "taint_boundary", "taint_layers", "taint_nodeps", "taint_objects",
                               "taint_sinks"}


@pytest.mark.parametrize("app", TAINT_APPS)
def test_expectation_files_are_well_formed(app):
    flows, parity = _read(app, "expected_flows.json"), _read(app, "parity.json")
    assert flows, app
    assert set(parity) == {"safe", "degraded_misses", "at_call"}
    for e in flows:
        assert e["class"] in CLASS_RULE, e
        assert e["source"]["kind"] in ("request", "outbound", "unproven")
        assert e.get("via", "helper") in ("helper", "scan")
        assert (APPS / app / e["sink"]["file"]).is_file(), e
    for m in parity["degraded_misses"]:
        assert m["class"] in MISS_OK, f"{app}: a front-end miss of class {m['class']} is a bug, not a listed miss"
    for a in parity["at_call"]:
        assert a["class"] == "object_id" and a["reported_at"], a
    for s in parity["safe"]:
        assert s["class"] in CLASS_RULE and (APPS / app / s["file"]).is_file(), s
    dangerous = {_key(e) for e in flows}
    assert not [s for s in parity["safe"] if (s["class"], s["file"], s["line"]) in dangerous], \
        f"{app}: a sink is both safe and dangerous"


# -- the runs, one set per app, shared by every assertion --------------------------------------------------

class Run:
    pass


@pytest.fixture(scope="module")
def runs(go_helper):
    out = {}
    for app in TAINT_APPS:
        path = APPS / app
        r = Run()
        model.clear_cache()
        outcome = helper.preflight(path, False)
        r.doc = helper.run_facts(outcome, path)
        model.clear_cache()
        r.model = model.prepare(path, False)
        model.clear_cache()
        r.results = [x for x in enumerate_target(path, allow_degraded=False) if x.language == "go"]
        r.findings = [f for x in r.results for f in x.findings]
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(helper, "find_go", lambda: None)
            model.clear_cache()
            r.dmodel = model.prepare(path, True)
            model.clear_cache()
            r.dresults = [x for x in enumerate_target(path, allow_degraded=True) if x.language == "go"]
        model.clear_cache()
        r.dfindings = [f for x in r.dresults for f in x.findings]
        out[app] = r
    return out


def _helper_keys(r):
    return {(f["class"], f["sink"]["file"], f["sink"]["line"]) for f in r.doc["flows"]}


@pytest.mark.needs_go
@pytest.mark.parametrize("app", TAINT_APPS)
def test_helper_run_is_really_go_ir_and_not_degraded(app, runs):
    r = runs[app]
    assert r.doc["producer"] == "go-ir"
    assert r.model.facts.producer == "go-ir" and r.model.degraded is None, r.model.degraded
    assert r.results and all(x.degraded is None for x in r.results)
    assert r.dmodel.facts.producer == "frontend_ts" and r.dmodel.degraded


@pytest.mark.needs_go
@pytest.mark.parametrize("app", TAINT_APPS)
def test_helper_finds_exactly_the_expected_sinks(app, runs):
    want = {_key(e) for e in _read(app, "expected_flows.json") if e.get("via", "helper") == "helper"}
    got = _helper_keys(runs[app])
    assert want <= got, f"{app}: helper misses {sorted(want - got)}"
    assert got <= want, f"{app}: helper reports sinks nobody expected {sorted(got - want)}"


@pytest.mark.needs_go
@pytest.mark.parametrize("app", TAINT_APPS)
def test_helper_reports_no_safe_sink(app, runs):
    got = _helper_keys(runs[app])
    safe = {(s["class"], s["file"], s["line"]) for s in _read(app, "parity.json")["safe"]}
    assert not safe & got, f"{app}: helper reports safe sinks {sorted(safe & got)}"


@pytest.mark.needs_go
@pytest.mark.parametrize("app", TAINT_APPS)
def test_front_end_finds_every_expected_sink_or_lists_the_miss(app, runs):
    kinds = {}
    for f in runs[app].dmodel.facts.flows:
        kinds.setdefault((f.cls, f.sink.file, f.sink.line), set()).add(f.source.kind)
    parity = _read(app, "parity.json")
    misses = {(m["class"], m["sink"]["file"], m["sink"]["line"]) for m in parity["degraded_misses"]}
    at_call = {(a["class"], a["sink"]["file"], a["sink"]["line"]): a["reported_at"] for a in parity["at_call"]}
    for key in misses:
        assert key not in kinds, f"{app}: the front end finds {key}; remove it from degraded_misses"
    for key, lines in at_call.items():
        assert key not in kinds, f"{app}: the front end reports {key} itself; remove it from at_call"
        for at in lines:
            got = kinds.get((key[0], at["file"], at["line"]), set())
            assert "request" in got, f"{app}: no request {key[0]} flow at the call {at}"
    for key in sorted({_key(e) for e in _read(app, "expected_flows.json")}):
        if key in misses or key in at_call:
            continue
        assert kinds.get(key, set()) & {"request", "unproven"}, f"{app}: the front end misses {key}"


@pytest.mark.needs_go
@pytest.mark.parametrize("app", TAINT_APPS)
def test_every_degraded_finding_is_review_and_name_resolved(app, runs):
    r = runs[app]
    assert r.dfindings
    # GO-SCA rules read go.mod, go.sum and build files as text: nothing in them depends on the front end, so a degraded
    # run must give exactly what a full one gives (and may be definite)
    assert not [(f.check_id, f.file, f.line) for f in r.dfindings
                if f.confidence != "REVIEW" and not f.check_id.startswith("GO-SCA-")]
    sca = [sorted((f.check_id, f.file, f.line, f.severity, str(f.confidence)) for f in fs if f.check_id.startswith("GO-SCA-"))
           for fs in (r.findings, r.dfindings)]
    assert sca[0] == sca[1]
    assert all(f.resolution == "name" for f in r.dmodel.facts.flows), \
        "the front end has no types: a flow it emits is never type-resolved"


@pytest.mark.needs_go
@pytest.mark.parametrize("app", TAINT_APPS)
def test_scan_only_flows_are_review_findings_at_the_reported_line(app, runs):
    at_call = {(a["class"], a["sink"]["file"], a["sink"]["line"]): a["reported_at"]
               for a in _read(app, "parity.json")["at_call"]}
    for e in _read(app, "expected_flows.json"):
        if e.get("via", "helper") != "scan":
            continue
        rule = CLASS_RULE[e["class"]]
        places = [(a["file"], a["line"]) for a in at_call.get(_key(e), [])] or [(e["sink"]["file"], e["sink"]["line"])]
        for file, line in places:
            hit = [f for f in runs[app].findings if (f.check_id, f.file, f.line) == (rule, file, line)]
            assert hit and all(f.confidence == "REVIEW" for f in hit), f"{app}: {rule} at {file}:{line}: {hit}"


@pytest.mark.needs_go
def test_scan_findings_at_safe_sinks_are_review_from_an_unproven_source(runs):
    """T13-a: the scan may add an unproven REVIEW flow at a sink the helper has none for, never a proven one."""
    counts = {}
    for app in TAINT_APPS:
        safe = {(s["class"], s["file"], s["line"]) for s in _read(app, "parity.json")["safe"]}
        hits = []
        for f in runs[app].findings:
            for cls, file, line in safe:
                if (f.file, f.line) == (file, line) and f.check_id in (CLASS_RULE[cls], CONSUME):
                    hits.append(f)
        for f in hits:
            assert f.confidence == "REVIEW" and "could not be determined" in f.description, \
                f"{app}: a safe sink is reported as proven or with a known source: {f.check_id} {f.file}:{f.line}"
        counts[app] = len(hits)
    assert counts == SAFE_SINK_REVIEWS


# -- end to end: the rules, the tags and the report --------------------------------------------------------

@pytest.mark.needs_go
def test_every_rule_appears_and_every_go_finding_has_web_tags(runs):
    seen = {f.check_id for r in runs.values() for f in r.findings}
    assert set(RULES) <= seen, f"rules never reported: {sorted(set(RULES) - seen)}"
    for app, r in runs.items():
        for f in r.findings:
            assert f.owasp.get("2025") and f.owasp.get("2021"), f"{app}: {f.check_id} {f.file}:{f.line} {f.owasp}"


@pytest.mark.needs_go
def test_api_tags_appear(runs):
    tags = {f.owasp.get("api2023", "")[:5].rstrip(":") for r in runs.values() for f in r.findings}
    assert {"API1", "API3", "API7", "API10"} <= tags, tags
    by_rule = {}
    for r in runs.values():
        for f in r.findings:
            by_rule.setdefault(f.check_id, set()).add(f.owasp.get("api2023", "")[:5].rstrip(":"))
    # SSRF and API consumption carry the tag always; the object rules only on an API surface
    assert by_rule["GO-SSRF-001"] == {"API7"} and by_rule["GO-CONSUME-001"] == {"API10"}
    assert "API1" in by_rule["GO-AUTHZ-003"] <= {"", "API1"}
    assert "API3" in by_rule["GO-AUTHZ-006"] <= {"", "API3"} and "API3" in by_rule["GO-AUTHZ-005"] <= {"", "API3"}


@pytest.mark.needs_go
def test_a_rule_is_proven_where_types_resolve_and_review_only_for_the_stated_reason(runs):
    proven = {f.check_id for r in runs.values() for f in r.findings if f.confidence is None}
    review_only = {rule for rule in RULES if rule not in proven}
    assert review_only == set(REVIEW_ONLY), \
        f"proven now: {sorted(proven)}; review-only now: {sorted(review_only)}"
    for rule in review_only:
        hits = [f for r in runs.values() for f in r.findings if f.check_id == rule]
        assert hits and all(f.confidence == "REVIEW" and "REVIEW, verify by hand" in f.description
                            for f in hits), rule


@pytest.mark.needs_go
def test_taint_layers_report_shows_every_hop_of_the_handler_to_repository_flow(runs, tmp_path):
    expected = _read("taint_layers", "expected_flows.json")
    assert len(expected) == 1
    want = [(h["file"], h["line"]) for h in expected[0]["hops"]]
    out = tmp_path / "report.html"
    write_html(runs["taint_layers"].results, APPS / "taint_layers", out)
    text = html.unescape(out.read_text(encoding="utf-8"))
    m = re.search(r"Source: .*? at (\S+?):(\d+)\. Path: (.*?)\. Sink: .*? at (\S+?):(\d+)\.", text)
    assert m, "the SQL finding with its path is not in the report"
    src, sink = (m.group(1), int(m.group(2))), (m.group(4), int(m.group(5)))
    assert src == (expected[0]["source"]["file"], expected[0]["source"]["line"])
    assert sink == (expected[0]["sink"]["file"], expected[0]["sink"]["line"])
    got = [(f, int(n)) for f, n in re.findall(r"(\S+?):(\d+) \(", m.group(3))]
    assert got == want, (got, want)


# -- the OWASP map, offline ---------------------------------------------------------------------------------

def test_every_go_taint_and_object_rule_has_both_web_tags_and_the_api_ones():
    for rule in RULES:
        tags = owasp_for(rule, True)
        assert tags.get("2025") and tags.get("2021"), rule
    assert owasp_for("GO-RES-004", True)["api2023"].startswith("API4:")
    assert owasp_for("GO-AUTHZ-003", True)["api2023"].startswith("API1:")
    assert owasp_for("GO-AUTHZ-005", True)["api2023"].startswith("API3:")
    assert owasp_for("GO-AUTHZ-006", True)["api2023"].startswith("API3:")
    # SSRF and API consumption carry their API tag even off an API surface
    assert owasp_for("GO-SSRF-001", False)["api2023"].startswith("API7:")
    assert owasp_for("GO-CONSUME-001", False)["api2023"].startswith("API10:")
