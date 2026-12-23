"""Every OWASP category (Web 2025, Web 2021, API 2023) has a GO- rule, and a scan of the synthetic Go fixtures
reaches every A01-A10 (2025) and API1-API10 tag. The scans run without Docker and without the helper (degraded)."""
from pathlib import Path

import pytest

import enumerator
from core import owasp_web
from core.owasp_web import RULES, TITLES
from languages.go import helper

FX = Path(__file__).parent / "fixtures" / "go"
APPS = FX / "apps"
SUPPLY = FX / "supply_chain"
EXTRA = [SUPPLY, SUPPLY / "api4"]
_LISTS = ("2025", "2021", "api2023")
WEB = set(TITLES["2025"])
API = set(TITLES["api2023"])


def rules_for(rules, key: str, code: str) -> list[str]:
    idx = {"2025": 0, "2021": 1, "api2023": 2}[key]
    return sorted(r for r, v in rules.items() if r.startswith("GO-") and v[idx] == code)


def uncovered(rules) -> list[str]:
    return [f"{key} {code} ({title}) has no GO- rule"
            for key in _LISTS for code, title in TITLES[key].items() if not rules_for(rules, key, code)]


def test_every_category_has_a_go_rule():
    assert not uncovered(RULES)


def test_coverage_check_names_a_dropped_category(monkeypatch):
    only = rules_for(RULES, "2025", "A03")
    assert only, "A03 should be covered by the GO-SCA rules"
    reduced = {r: v for r, v in RULES.items() if r not in only}
    monkeypatch.setattr(owasp_web, "RULES", reduced)
    missing = uncovered(owasp_web.RULES)
    # The same rules are also the only Go rules of 2021 A06, so that one is named too.
    assert any(m.startswith("2025 A03 ") for m in missing), missing
    assert not [m for m in missing if not m.startswith(("2025 A03 ", "2021 A06 "))], missing


def test_supply_chain_rows():
    assert RULES["GO-SCA-001"] == ("A03", "A06", None, "api_surface")
    assert RULES["GO-SCA-002"][:3] == ("A03", "A06", "API9") and RULES["GO-SCA-002"][3] == "always"
    for rid in ("GO-SCA-003", "GO-SCA-004", "GO-SCA-005"):
        assert RULES[rid][:3] == ("A03", "A08", None), rid


@pytest.fixture(scope="module")
def scans():
    """(web tags, api tags, supply chain rule ids): code -> {(rule, app)}, over every synthetic fixture, no helper."""
    mp = pytest.MonkeyPatch()
    mp.setattr(helper, "find_go", lambda: None)
    try:
        web: dict = {}
        api: dict = {}
        sca: set = set()
        for app in sorted(p for p in APPS.iterdir() if p.is_dir()) + EXTRA:
            for r in enumerator.enumerate_target(app, allow_degraded=True):
                if r.language != "go":
                    continue
                for f in r.findings:
                    o = f.owasp or {}
                    if o.get("2025"):
                        web.setdefault(o["2025"].split(":")[0], set()).add((f.check_id, app.name))
                    if o.get("api2023"):
                        api.setdefault(o["api2023"].split(":")[0], set()).add((f.check_id, app.name))
                    if app == SUPPLY and f.check_id.startswith("GO-SCA-"):
                        sca.add(f.check_id)
        return web, api, sca
    finally:
        mp.undo()


def test_end_to_end_every_category_degraded(scans):
    web, api, _ = scans
    missing = sorted((WEB - set(web)) | (API - set(api)))
    assert not missing, f"no finding carries: {missing}"


def test_supply_chain_fixture_gives_all_five_rules(scans):
    assert scans[2] == {f"GO-SCA-00{n}" for n in range(1, 6)}


def test_a03_comes_from_the_supply_chain_rules(scans):
    assert {r for r, _ in scans[0]["A03"]} <= {f"GO-SCA-00{n}" for n in range(1, 6)}
