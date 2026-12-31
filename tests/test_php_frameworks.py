"""How a framework's module plugs into the PHP analyzer."""
from checks.php import frameworks, laravel, symfony
from core import failures
from core.models import Route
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
