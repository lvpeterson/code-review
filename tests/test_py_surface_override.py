from core.models import Finding, ScanResult, Route
from core.owasp_web import api_surface_for

def _f(**kw):
    return Finding("SQLI-001", "high", "t", "d", "a.py", 1, **kw)

def test_finding_override_true_beats_framework():
    assert api_surface_for(ScanResult("python", "flask"), _f(api_surface=True)) is True

def test_finding_override_false_beats_api_framework():
    assert api_surface_for(ScanResult("python", "fastapi"), _f(api_surface=False)) is False

def test_no_override_keeps_route_then_framework():
    r = Route("/x", ["GET"], "h", "a.py", 1, meta={"api_surface": True})
    assert api_surface_for(ScanResult("python", "flask"), _f(route=r)) is True
    assert api_surface_for(ScanResult("python", "fastapi"), _f()) is True
    assert api_surface_for(ScanResult("python", "flask"), _f()) is False
