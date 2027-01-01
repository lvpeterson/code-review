"""How a framework's module plugs into the PHP analyzer."""
from checks.php import frameworks, laravel, symfony
from core import failures
from core.models import Finding, Route
from languages.php.analyzers import PhpCodeAnalyzer


def _scan(tmp_path):
    (tmp_path / "index.php").write_text("<?php\necho 'a';\n", encoding="utf-8")
    return PhpCodeAnalyzer(tmp_path).analyze()


def _coverage(result):
    return next(f.description for f in result.findings if f.check_id == "LANG-COV-001")


def test_without_a_framework_all_stay_unchecked(tmp_path):
    assert "permission checks of Laravel, Symfony and other frameworks" in _coverage(_scan(tmp_path))


def test_a_framework_adds_routes_and_notes_and_is_no_longer_unchecked(tmp_path, monkeypatch):
    route = Route(path="/x", methods=["GET"], handler_name="x", file="index.php", line=1)
    monkeypatch.setattr(laravel, "found", lambda project: frameworks.Framework("Laravel", [route], [], ["a note"]))
    result = _scan(tmp_path)
    assert [r.path for r in result.routes] == ["/index.php", "/x"]
    assert "a note" in result.notes
    assert "The routes of Laravel were listed" in _coverage(result)
    assert "permission checks of Symfony and other frameworks" in _coverage(result)


def test_a_fault_in_one_framework_leaves_the_others_and_is_reported(tmp_path, monkeypatch):
    route = Route(path="/x", methods=["GET"], handler_name="x", file="index.php", line=1)
    monkeypatch.setattr(failures, "RERAISE", False)
    monkeypatch.setattr(laravel, "found", lambda project: 1 / 0)
    monkeypatch.setattr(symfony, "found", lambda project: frameworks.Framework("Symfony", [route], [], []))
    result = _scan(tmp_path)
    assert "/x" in [r.path for r in result.routes]
    assert "permission checks of Laravel and other frameworks" in _coverage(result)
    assert "laravel" in str(vars(result.failed_parts))


_HANDLER = """<?php
function open() {
    echo $_GET['name'];
}
function quiet() {
    echo 'a';
}
"""


def _reaching(tmp_path, monkeypatch, state="unprotected", lines=(2, 4), findings=(), notes=(), **meta):
    (tmp_path / "handlers.php").write_text(_HANDLER, encoding="utf-8")
    route = Route(path="/x", methods=["GET"], handler_name="open", file="routes.php", line=9,
                  meta={"auth_state": state, **meta})
    if lines:
        route.source_file, route.source_start_line, route.source_end_line = "handlers.php", *lines
    given = [f(route) for f in findings]
    monkeypatch.setattr(laravel, "found",
                        lambda project: frameworks.Framework("Laravel", [route], given, list(notes)))
    result = _scan(tmp_path)
    return [f for f in result.findings if f.check_id == "AUTH-001"], route


def test_an_open_route_with_another_finding_in_its_handler_is_for_review(tmp_path, monkeypatch):
    (found,), route = _reaching(tmp_path, monkeypatch)
    assert found.confidence == "REVIEW" and found.route is route
    assert (found.file, found.line) == ("routes.php", 9)
    assert "XSS" in found.description and "handlers.php:3" in found.description


def test_a_handler_without_another_finding_is_not_reported(tmp_path, monkeypatch):
    assert _reaching(tmp_path, monkeypatch, lines=(5, 7))[0] == []


def test_only_open_routes_with_a_known_handler_are_linked(tmp_path, monkeypatch):
    for state in ("protected", "unknown"):
        assert _reaching(tmp_path, monkeypatch, state=state)[0] == []
    assert _reaching(tmp_path, monkeypatch, lines=None)[0] == []


def test_a_route_that_already_has_a_login_finding_gets_no_second(tmp_path, monkeypatch):
    def own(route):
        return Finding(check_id="AUTH-001", severity="high", title="t", description="d", file="routes.php", line=9,
                       route=route)
    (found,), _ = _reaching(tmp_path, monkeypatch, findings=[own])
    assert found.title == "t"


def test_a_route_that_is_open_as_far_as_its_handler_shows_is_linked(tmp_path, monkeypatch):
    def own(route):
        return Finding(check_id="AUTH-001", severity="low", title="t", description="d", file="routes.php", line=9,
                       route=route)
    found, _ = _reaching(tmp_path, monkeypatch, state="unknown", findings=[own], open_in_handler="a hook may refuse")
    linked, = [f for f in found if f.title == "Open route that leads to another finding"]
    assert (linked.severity, linked.confidence) == ("medium", "REVIEW")
    assert "a hook may refuse" in linked.description and "handlers.php:3" in linked.description
    assert [f.title for f in found if f is not linked] == ["t"]
    assert _reaching(tmp_path, monkeypatch, state="unknown", lines=(5, 7), open_in_handler="x")[0] == []
