from pyfix import make_tree
from checks.py.owner import owner_framework, project_level
from checks.py.project import clear_project_cache
from languages.python.detector import detect_frameworks
from languages.python.generic_analyzer import GenericAnalyzer
from languages.python.flask_analyzer import FlaskAnalyzer
from languages.python.django_analyzer import DjangoAnalyzer
import enumerator

OLD = 'print "x"\ncursor.execute("q %s" % v)\n'

def test_owner_order_is_explicit_not_alphabetical():
    assert owner_framework(None, ["aws_lambda", "flask"]) == "flask"
    assert owner_framework(None, ["fastapi", "django"]) == "django"

def test_generic_detected_without_web_framework(tmp_path):
    make_tree(tmp_path, {"tool.py": "import tornado\n"})
    assert detect_frameworks(tmp_path) == ["generic"]

def test_generic_not_added_with_flask(tmp_path):
    make_tree(tmp_path, {"requirements.txt": "flask\n", "app.py": ""})
    assert "generic" not in detect_frameworks(tmp_path)

def test_generic_analyzer_emits_fallback_and_note(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"old.py": OLD, "ok.py": "x = 1\n"})
    res = GenericAnalyzer(tmp_path).analyze()
    assert [f.check_id for f in res.findings] == ["SQLI-001"]
    assert any("could not be parsed" in n for n in res.notes)

def test_only_owner_emits(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "flask\ndjango\n", "manage.py": "", "old.py": OLD})
    assert project_level(tmp_path, "flask", ["django", "flask"]) == ([], [])
    assert project_level(tmp_path, "django", ["django", "flask"])[0]

def test_unparsed_test_file_gets_only_secrets(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"tests/test_old.py": OLD})
    assert [f.check_id for f in GenericAnalyzer(tmp_path).analyze().findings] == []

def test_forced_non_owner_framework_still_emits(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "flask\ndjango\n", "manage.py": "", "old.py": OLD})
    results = enumerator.enumerate_target(tmp_path, force_language="python", force_framework="flask")
    assert sum(f.check_id == "SQLI-001" for r in results for f in r.findings) == 1

def test_full_scan_emits_project_findings_once(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "flask\ndjango\n", "manage.py": "", "old.py": OLD})
    results = [r for r in enumerator.enumerate_target(tmp_path) if r.language == "python"]
    assert sum(f.check_id == "SQLI-001" for r in results for f in r.findings) == 1
