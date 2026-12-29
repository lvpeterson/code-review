from core.owasp_web import RULES, TITLES, owasp_for
from checks.dnl.findings import dnl_finding


def test_every_rule_has_2025_and_2021_tags():
    for rid, (c25, c21, api, mode) in RULES.items():
        assert rid.isupper() and "-" in rid
        assert c25 in TITLES["2025"] and c21 in TITLES["2021"]
        assert api is None or api in TITLES["api2023"]
        assert mode in ("always", "api_surface")


def test_titles_have_ten_entries_per_list():
    assert [len(TITLES[k]) for k in ("2025", "2021", "api2023")] == [10, 10, 10]


def test_api_tag_only_on_api_surface():
    assert owasp_for("DNL-CFG-001") == {"2025": "A02:2025 Security Misconfiguration",
                                        "2021": "A05:2021 Security Misconfiguration"}
    assert owasp_for("DNL-CFG-001", api_surface=True)["api2023"] == "API8:2023 Security Misconfiguration"
    assert owasp_for("DNL-INV-001")["api2023"] == "API9:2023 Improper Inventory Management"


def test_unknown_id_has_no_tags():
    assert owasp_for("NOT-A-RULE-001") == {}


def test_dnl_finding_sets_owasp_and_leaves_isr_category_alone():
    f = dnl_finding("DNL-AUTHZ-001", "high", "t", "d", "a.cs", 3, api_surface=True)
    assert f.owasp["api2023"].startswith("API5:2023") and f.category is None


def test_rule_table_spot_checks():
    assert RULES["DNL-CFG-007"] == ("A02", "A05", "API8", "api_surface")
    assert RULES["DNL-XSS-002"][2] is None
    assert RULES["DNL-SESS-005"][:2] == ("A04", "A02")
    assert RULES["DNL-INV-001"][3] == "always"
    assert "DNL-AUTHZ-004" in RULES and "DNL-CSRF-001" in RULES


def test_taint_rule_ids_tagged():
    assert owasp_for("DNL-SSRF-001", api_surface=True) == {
        "2025": "A01:2025 Broken Access Control",
        "2021": "A10:2021 Server-Side Request Forgery",
        "api2023": "API7:2023 Server Side Request Forgery"}
    assert owasp_for("DNL-AUTHZ-005", api_surface=True)["api2023"].startswith("API1:2023")
    assert "api2023" not in owasp_for("DNL-INJ-001")
    assert "api2023" not in owasp_for("DNL-PATH-001", api_surface=True)


def test_js_authz_rules_are_tagged():
    assert owasp_for("JS-AUTHZ-001", api_surface=True)["api2023"] == "API5:2023 Broken Function Level Authorization"
    assert "api2023" not in owasp_for("JS-AUTHZ-002")
    assert owasp_for("JS-CFG-001", api_surface=True)["2021"] == "A05:2021 Security Misconfiguration"


from core.models import Finding, Route, ScanResult
from core.owasp_web import api_surface_for


def _f(route=None):
    return Finding("X", "low", "t", "d", "a.java", 1, route=route)


def test_result_level_api_surface_applies_to_routeless_findings():
    r = ScanResult(language="java", framework="spring", api_surface=True)
    assert api_surface_for(r, _f()) is True


def test_route_meta_still_wins_over_result_flag():
    route = Route("/x", ["GET"], "h", "a.java", 1, meta={"api_surface": False})
    r = ScanResult(language="java", framework="spring", api_surface=True)
    assert api_surface_for(r, _f(route)) is False


def test_default_none_keeps_old_behaviour():
    assert api_surface_for(ScanResult(language="python", framework="fastapi"), _f()) is True
    assert api_surface_for(ScanResult(language="python", framework="flask"), _f()) is False
