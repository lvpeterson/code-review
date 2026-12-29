"""The HTML Authentication tab must be driven by meta["auth"]["state"] when present."""
import re

from core.allowlist import MISSING_AUTH_IDS, apply_allowlist
from core.html_report import render_html
from core.models import Finding, Route, ScanResult
from core.report import print_console


def _route(state, path="/x", **kw):
    return Route(path=path, methods=["GET"], handler_name="x#show", file="config/routes.rb", line=2,
                 meta={"auth": {"state": state, "source": "s", "reasons": ["why"], "notes": [], "authorization": []}}, **kw)


def _rows(html):
    return re.findall(r'<tr class="auth-row.*?</tr>', html, re.S)


def _render(route, findings=()):
    r = ScanResult(language="ruby", framework="rails", routes=[route], findings=list(findings))
    return render_html([r], __import__("pathlib").Path("."))


def test_unknown_is_not_covered():
    row = _rows(_render(_route("unknown")))[0]
    assert "covered" not in row and "unknown (REVIEW)" in row


def test_unprotected_with_finding_shows_no_authentication():
    route = _route("unprotected")
    f = Finding("RB-AUTHN-001", "high", "Route without authentication", "d", "config/routes.rb", 2, route=route)
    row = _rows(_render(route, [f]))[0]
    assert "covered" not in row and "no authentication" in row and 'data-severity="high"' in row


def test_unprotected_without_finding_is_not_covered():
    row = _rows(_render(_route("unprotected")))[0]
    assert "covered" not in row and "no authentication" in row


def test_unknown_finding_severity_is_used_when_present():
    route = _route("unknown")
    f = Finding("RB-AUTHN-002", "medium", "t", "d", "config/routes.rb", 2, route=route, confidence="REVIEW")
    row = _rows(_render(route, [f]))[0]
    assert "covered" not in row and "unknown (REVIEW)" in row


def test_anonymous_and_protected():
    a = _rows(_render(_route("anonymous", explicit_access="PermitAll")))[0]
    assert "explicitly public" in a and "covered" not in a
    p = _rows(_render(_route("protected", auth_decorators=["authenticate_user!"])))[0]
    assert "authenticate_user!" in p or "covered" in p


def test_allowlist_covers_ruby_missing_auth():
    assert "RB-AUTHN-001" in MISSING_AUTH_IDS
    route = _route("unprotected", path="/health")
    f = Finding("RB-AUTHN-001", "high", "t", "d", "config/routes.rb", 2, route=route)
    r = ScanResult(language="ruby", framework="rails", routes=[route], findings=[f])
    apply_allowlist([r], ["/health"])
    assert r.findings == []


def test_a_language_with_its_own_auth_state_keeps_its_row_and_console(capsys):
    """Java fills meta["auth"] too, and the older keys that carry its reason."""
    route = Route(path="/x", methods=["GET"], handler_name="x", file="A.java", line=2,
                  meta={"auth": {"state": "unknown", "source": "", "reason": "why it is not known", "ignored": False},
                        "auth_state": "unknown", "auth_unresolved": "why it is not known"})
    assert "unresolved: why it is not known (REVIEW)" in _rows(_render(route))[0]
    print_console([ScanResult(language="java", framework="spring", routes=[route])])
    assert "auth states" not in capsys.readouterr().out


def test_another_language_keeps_the_title_of_its_own_finding():
    """.NET fills meta["auth"]: its findings say more than the general text, and a route without one is not covered."""
    for state, title in (("unprotected", "Unauthenticated action C.A"),
                         ("unknown", "Authentication of C.A could not be determined")):
        route = _route(state)
        f = Finding("DNL-AUTHZ-001", "high", title, "d", "config/routes.rb", 2, route=route)
        row = _rows(_render(route, [f]))[0]
        assert title in row and 'data-severity="high"' in row
        assert "covered" not in _rows(_render(_route(state)))[0]
