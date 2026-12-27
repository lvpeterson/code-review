from core.models import Route, Finding
from core.html_report import _render_auth_route_row


def test_protected_shows_source(tmp_path):
    r = Route("/a", ["GET"], "a", "app.py", 1, meta={"auth_state": "protected", "auth_source": "before_request 'gate' in app.py:4"})
    html = _render_auth_route_row(r, None, tmp_path)
    assert "before_request &#x27;gate&#x27; in app.py:4" in html or "before_request 'gate' in app.py:4" in html
    assert 'data-severity="clean"' in html


def test_unknown_shows_unresolved_and_review(tmp_path):
    r = Route("/b", ["GET"], "b", "app.py", 2, meta={"auth_state": "unknown", "auth_unresolved": "require_scope"})
    f = Finding("AUTH-001", "low", "t", "d", "app.py", 2, route=r, confidence="REVIEW")
    html = _render_auth_route_row(r, f, tmp_path)
    assert "unresolved: require_scope (REVIEW)" in html
    assert 'data-severity="low"' in html


def test_methods_unknown_and_unreached_badges(tmp_path):
    r = Route("x/", ["GET", "POST", "PUT", "PATCH", "DELETE"], "x", "urls.py", 3,
              meta={"auth_state": "unprotected", "methods_unknown": True, "unreached": True})
    html = _render_auth_route_row(r, None, tmp_path)
    assert "methods unknown" in html and "not reached from ROOT_URLCONF" in html
    assert 'data-severity="clean"' not in html


def test_other_languages_unchanged(tmp_path):
    r = Route("/j", ["GET"], "j", "A.java", 1, auth_decorators=["PreAuthorize"])
    assert "@PreAuthorize" in _render_auth_route_row(r, None, tmp_path)


def test_meta_text_is_escaped(tmp_path):
    r = Route("/c", ["GET"], "c", "app.py", 1, meta={"auth_state": "protected", "auth_source": "<script>x</script>"})
    html = _render_auth_route_row(r, None, tmp_path)
    assert "<script>x</script>" not in html


def test_unprotected_with_decorator_and_finding_not_clean(tmp_path):
    r = Route("/d", ["GET"], "d", "app.py", 1, auth_decorators=["cache_page"], meta={"auth_state": "unprotected"})
    f = Finding("AUTH-001", "high", "Missing auth on d", "d", "app.py", 1, route=r)
    html = _render_auth_route_row(r, f, tmp_path)
    assert 'data-severity="high"' in html and "Missing auth on d" in html
    assert "@cache_page" not in html


def test_unprotected_without_finding_not_clean_or_covered(tmp_path):
    r = Route("/e", ["GET"], "e", "app.py", 1, meta={"auth_state": "unprotected"})
    html = _render_auth_route_row(r, None, tmp_path)
    assert 'data-severity="clean"' not in html and "covered" not in html
    assert "no finding linked" in html


def test_unrecognised_state_not_clean(tmp_path):
    r = Route("/f", ["GET"], "f", "app.py", 1, auth_decorators=["x"], meta={"auth_state": "weird"})
    html = _render_auth_route_row(r, None, tmp_path)
    assert 'data-severity="clean"' not in html
