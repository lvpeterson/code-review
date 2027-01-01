"""One Spring, one Quarkus and one servlet project with planted flaws, scanned the normal way: every
A01-A10 and API1-API10 tag is on a finding, the safe twin of the Spring app has no certain JAVA-
finding, and no planted secret reaches a title, a description, the JSON or the SARIF."""
import json
from pathlib import Path

import pytest

from checks.javaengine import project
from core.owasp_web import TITLES
from core.report import write_json
from core.sarif_report import write_sarif
from enumerator import enumerate_target

FIX = Path(__file__).parent / "fixtures" / "java"
APPS = ("e2e_shop", "e2e_quarkus", "e2e_servlet")
SECRETS = {"e2e_shop": ["Rv7-nq2Lm8Tz4Kp"], "e2e_servlet": ["Wm3-pd9Xc6Bn1Hs", "Jk5-tr8Qa2Mf7Ld"]}
# The older Spring checks only see that something is present, so they are certain on safe code too:
# an id in the path, and a note about the framework version.
OLDER_ON_SAFE_CODE = {"IDOR-001", "CONFIG-003"}


def scan(name):
    project.clear_cache()
    return enumerate_target(FIX / name)


@pytest.fixture(scope="module")
def scans():
    return {name: scan(name) for name in (*APPS, "e2e_shop_safe")}


def findings(results):
    return [f for r in results for f in r.findings]


def test_every_category_is_on_a_finding(scans):
    found = [f for app in APPS for f in findings(scans[app])]
    for key in ("2025", "api2023"):
        got = {f.owasp[key].split(":")[0] for f in found if f.owasp.get(key)}
        assert sorted(set(TITLES[key]) - got) == [], key


@pytest.mark.parametrize("app, ids", [
    ("e2e_shop", "AUTHZ-001 AUTHZ-004 AUTHZ-009 CONSUME-001 CRY-001 DES-001 DESER-001 ERR-002 INJ-001 "
                 "LOG-001 RES-002 SCA-001 SCA-002 SEC-001 SSRF-001"),
    ("e2e_quarkus", "AUTHZ-001 CFG-001 INV-001 PATH-001 RES-001"),
    ("e2e_servlet", "AUTHZ-001 AUTHZ-007 ERR-001 SEC-001 SESS-001 XSS-001 XXE-001"),
])
def test_planted_flaws_are_reported(scans, app, ids):
    got = {f.check_id for f in findings(scans[app])}
    assert sorted({f"JAVA-{i}" for i in ids.split()} - got) == []
    assert all(r.degraded is None for r in scans[app])


def test_safe_twin_has_nothing_certain(scans):
    certain = {f.check_id for f in findings(scans["e2e_shop_safe"]) if f.confidence is None}
    assert certain <= OLDER_ON_SAFE_CODE, certain


@pytest.mark.parametrize("app", sorted(SECRETS))
def test_planted_secrets_are_not_printed(scans, app, tmp_path):
    results = scans[app]
    write_json(results, tmp_path / "out.json")
    write_sarif(results, tmp_path / "out.sarif")
    texts = {"title": " ".join(f.title for f in findings(results)),
             "description": " ".join(f.description for f in findings(results))}
    for name in ("out.json", "out.sarif"):
        texts[name] = (tmp_path / name).read_text(encoding="utf-8")
        json.loads(texts[name])
    sources = " ".join(p.read_text(encoding="utf-8") for p in (FIX / app).rglob("*") if p.is_file())
    for secret in SECRETS[app]:
        assert secret in sources
        assert [n for n, t in texts.items() if secret in t] == []
