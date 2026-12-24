"""Regression: a small synthetic mixed Python project through the whole pipeline."""
from pathlib import Path

from enumerator import enumerate_target

FIXTURE = Path(__file__).parent / "fixtures" / "python_smoke"


def _results():
    return {r.framework: r for r in enumerate_target(FIXTURE)}


def test_flask_fastapi_django_results_with_auth_state():
    results = _results()
    assert {"flask", "fastapi", "django"} <= set(results)
    for name in ("flask", "fastapi", "django"):
        assert results[name].routes, name
        for route in results[name].routes:
            assert route.meta.get("auth_state") in ("protected", "unprotected", "unknown"), (name, route.path)
    states = {r.path: r.meta["auth_state"] for r in results["flask"].routes}
    assert states == {"/account": "protected", "/health": "unprotected", "/search": "unprotected",
                      "/items/<int:item_id>": "protected"}
    fastapi = {r.path: r.meta["auth_state"] for r in results["fastapi"].routes}
    assert fastapi == {"/api/profile": "protected"}
    assert any(r.path == "items/list/" for r in results["django"].routes)


def test_one_sqli_review_from_python2_file():
    sqli = [(f.file, f.confidence) for r in _results().values() for f in r.findings if f.check_id == "SQLI-001"]
    assert [x for x in sqli if x[0] == "legacy.py"] == [("legacy.py", "REVIEW")]


def test_tainted_sql_reaches_sink_from_flask_route():
    found = [f for r in _results().values() for f in r.findings
             if f.check_id == "SQLI-001" and f.file == "flask_app.py"]
    assert len(found) == 1
    assert found[0].severity == "high" and found[0].confidence != "REVIEW"
    assert found[0].route is not None and found[0].route.path == "/search"


def test_unowned_load_attached_to_its_flask_route():
    found = [f for r in _results().values() for f in r.findings if f.check_id == "PY-AUTHZ-001"]
    assert [(f.file, f.severity, f.confidence, f.route.path) for f in found] == [
        ("flask_app.py", "medium", None, "/items/<int:item_id>")]


def test_one_unparsed_note():
    notes = [n for r in _results().values() for n in r.notes if "could not be parsed" in n]
    assert len(notes) == 1 and "legacy.py" in notes[0]
