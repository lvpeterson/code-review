"""PY-SCA-001 and the dated scan note, against a test advisory table (the bundled one is tested on its own)."""
import json

import pytest

from pyfix import make_tree
from pytaint import run, run_results
from checks.py import manifests, rules_sca
from checks.py.project import clear_project_cache, get_project
from enumerator import enumerate_target
from languages.python import detector

AS_OF = "2026-01-02"
DATED = (f"Python dependency check: bundled advisory set dated {AS_OF}, selected high-impact advisories only, not "
         'updated at scan time. A clean result is not "no vulnerable dependencies" -- run --sca for full coverage.')
NO_MANIFEST = ("No Python dependency manifest was found, so dependency versions could not be checked. Run --sca, "
               "or add a requirements or lock file.")
NOTHING = "No dependency was checked against any advisory."


def _row(package="demo-pkg", affected="<2.0", fixed=("2.0",), severity="high", n=1):
    return {"package": package, "ghsa": f"GHSA-test-{n:04d}", "cve": f"CVE-2000-{n:04d}",
            "url": f"https://github.com/advisories/GHSA-test-{n:04d}", "affected": affected,
            "fixed": list(fixed), "severity": severity, "summary": f"demo problem {n}"}


@pytest.fixture
def table(tmp_path_factory, monkeypatch):
    path = tmp_path_factory.mktemp("adv") / "py_advisories.json"

    def write(*rows):
        path.write_text(json.dumps({"as_of": AS_OF, "advisories": list(rows)}), encoding="utf-8")
        monkeypatch.setattr(rules_sca, "ADVISORY_PATH", path)

    write(_row())
    return write


def scan(tmp_path, files, framework="generic"):
    return [f for f in run(tmp_path, files, framework) if f.check_id == "PY-SCA-001"]


def notes(tmp_path, files, framework="generic"):
    return [n for r in run_results(tmp_path, files, [framework]) for n in r.notes]


def dated(tmp_path, files):
    (got,) = [n for n in notes(tmp_path, files) if n.startswith("Python dependency check")]
    return got


def poetry_lock(*pins, category=""):
    return "".join(f'[[package]]\nname = "{n}"\nversion = "{v}"\n{category}\n' for n, v in pins) + \
        '[metadata]\nlock-version = "2.0"\n'


def test_lock_first_and_exact_pin(tmp_path, table):
    lock = poetry_lock(("demo-pkg", "1.5"))
    (f,) = scan(tmp_path, {"poetry.lock": lock, "requirements.txt": "demo-pkg>=1.0\n"})
    assert (f.file, f.line, f.severity, f.confidence) == ("poetry.lock", 2, "high", None)
    for text in ("CVE-2000-0001", "https://github.com/advisories/GHSA-test-0001", "demo problem 1", "2.0"):
        assert text in f.description
    assert "demo-pkg" in f.title and "1.5" in f.title


def test_pin_beside_fixed_lock_is_still_reported(tmp_path, table):
    (f,) = scan(tmp_path, {"poetry.lock": poetry_lock(("demo-pkg", "2.0")), "requirements.txt": "demo-pkg==1.5\n"})
    assert (f.file, f.confidence) == ("requirements.txt", None)


def test_marker_split_pins(tmp_path, table):
    (f,) = scan(tmp_path, {"requirements.txt": 'demo-pkg==1.5; python_version<"3.9"\n'
                                               'demo-pkg==2.0; python_version>="3.9"\n'})
    assert (f.line, f.confidence) == (1, "REVIEW")
    assert "1.5" in f.title and "environment marker" in f.description


def test_range_checked_at_lowest(tmp_path, table):
    (f,) = scan(tmp_path / "a", {"requirements.txt": "demo-pkg>=1.0\n"})
    assert f.confidence == "REVIEW" and "checked at the lowest version the range allows" in f.description
    assert scan(tmp_path / "b", {"requirements.txt": "demo-pkg>=2.0\n"}) == []
    assert scan(tmp_path / "c", {"requirements.txt": "demo-pkg<3\n"}) == []
    note = dated(tmp_path / "d", {"requirements.txt": "demo-pkg<3\n"})
    assert "1 dependency has no lower version bound" in note and NOTHING in note


def test_exclusive_lower_bound_is_not_cleared_by_the_bound_itself(tmp_path, table):
    table(_row(affected=">1.0,<2.0"))
    (f,) = scan(tmp_path, {"requirements.txt": "demo-pkg>1.0\n"})
    assert f.confidence == "REVIEW"


@pytest.mark.parametrize("category, group_file", [('category = "dev"\n', None), ("", "requirements-dev.txt")])
def test_dev_group_one_lower(tmp_path, table, category, group_file):
    files = ({group_file: "demo-pkg==1.5\n"} if group_file
             else {"poetry.lock": poetry_lock(("demo-pkg", "1.5"), category=category)})
    (f,) = scan(tmp_path, files)
    assert (f.severity, f.confidence) == ("medium", None)
    assert "development or build" in f.description


def test_main_beside_dev_keeps_full_severity(tmp_path, table):
    (f,) = scan(tmp_path, {"pyproject.toml": '[project]\nname = "x"\ndependencies = ["demo-pkg==1.5"]\n'
                                             '[dependency-groups]\ndev = ["demo-pkg==1.5"]\n'})
    assert f.severity == "high" and "development or build" not in f.description


@pytest.mark.parametrize("severity, expected", [("critical", "high"), ("moderate", "medium"), ("low", "low")])
def test_severity_map(tmp_path, table, severity, expected):
    table(_row(severity=severity))
    (f,) = scan(tmp_path, {"requirements.txt": "demo-pkg==1.0\n"})
    assert f.severity == expected


@pytest.mark.parametrize("spec", ["==not.a.version", "==1.0,==2.0", "==2.0,==1.0", ">=3,<2.5", "==2.5,>=3",
                                  "~=1.4,>=2", "===weird", ">=abc"])
def test_unparsable_version_is_review(tmp_path, table, spec):
    table(_row(), _row(affected=">=5,<6", fixed=("6.0",), n=2))
    (f,) = scan(tmp_path, {"requirements.txt": f"demo-pkg{spec}\n"})
    assert f.confidence == "REVIEW"
    assert "CVE-2000-0001" in f.description and "CVE-2000-0002" in f.description


def test_unparsable_locked_version_does_not_echo_text(tmp_path, table):
    (f,) = scan(tmp_path, {"poetry.lock": poetry_lock(("demo-pkg", "https://u:hunter2@h/x"))})
    assert f.confidence == "REVIEW"
    assert "hunter2" not in f.title + f.description


def test_local_label_is_review(tmp_path, table):
    (f,) = scan(tmp_path, {"requirements.txt": "demo-pkg==1.5+patched\n"})
    assert f.confidence == "REVIEW" and "local version label" in f.description


def test_unreadable_manifest_is_review(tmp_path, table):
    found = scan(tmp_path, {"requirements.txt": "-r missing.txt\n./vendor.whl\n", "environment.yml": "dependencies:\n- x\n"})
    assert [(f.file, f.severity, f.confidence) for f in sorted(found, key=lambda f: f.file)] == [
        ("environment.yml", "low", "REVIEW"), ("requirements.txt", "low", "REVIEW")]
    assert all(f.description.startswith(f"Dependencies in {f.file} could not be fully read (") for f in found)
    assert all(f.description.endswith("); they were not checked against advisories") for f in found)


def test_runtime_files_are_not_dependency_files(tmp_path, table):
    assert scan(tmp_path, {"requirements.txt": "x==1\n", "runtime.txt": "latest\n", "app.py": ""}) == []


@pytest.mark.parametrize("folder", ["tests", "test", "examples", "fixtures", "a/Tests"])
def test_tests_directory_is_review_low(tmp_path, table, folder):
    (f,) = scan(tmp_path, {f"{folder}/requirements.txt": "demo-pkg==1.5\n"})
    assert (f.severity, f.confidence) == ("low", "REVIEW")


def test_alias(tmp_path, table):
    table(_row(package="psycopg2"))
    (f,) = scan(tmp_path, {"requirements.txt": "Psycopg2_Binary==1.0\n"})
    assert "psycopg2-binary" in f.title
    assert "0 of 1 dependencies" in dated(tmp_path, {"requirements.txt": "psycopg2-binary==1.0\n"})


def test_one_finding_per_version_with_the_highest_fix_of_its_line(tmp_path, table):
    table(_row(affected="<1.6 || >=2.0,<2.2", fixed=("1.6", "2.2")),
          _row(affected="<1.8 || >=2.0,<2.4", fixed=("1.8", "2.4"), severity="low", n=2))
    (f,) = scan(tmp_path, {"setup.py": "from setuptools import setup\nsetup(install_requires=['demo-pkg==1.5',"
                                       " 'Demo_Pkg==1.5.0'])\n"})
    assert f.severity == "high" and "Update to 1.8 " in f.description
    assert "Update to 2.4" not in f.description


def test_two_findings_on_one_line_are_both_kept(tmp_path, table):
    table(_row(), _row(package="other", n=2))
    found = scan(tmp_path, {"setup.py": "from setuptools import setup\n"
                                        "setup(install_requires=['demo-pkg==1.5', 'other==1.5', 'demo-pkg==1.4'])\n"})
    assert len(found) == 3


@pytest.mark.parametrize("files", [
    {"requirements.txt": "demo-pkg @ git+https://u:hunter2@host.example/demo.git@main\n"},
    {"requirements.txt": "git+https://u:hunter2@host.example/demo.git#egg=demo-pkg\n"},
    {"Pipfile.lock": json.dumps({"default": {"demo-pkg": {"git": "https://u:hunter2@host.example/d", "ref": "a"}}})},
])
def test_git_and_url_entries_are_not_checked(tmp_path, table, files):
    found = scan(tmp_path, files)
    (f,) = [f for f in found if "cannot be checked" in f.title]
    assert (f.severity, f.confidence) == ("low", "REVIEW") and "GHSA-test-0001" in f.description
    assert not any("hunter2" in f.title + f.description for f in found)
    note = dated(tmp_path, files)
    assert "could not be checked" in note and NOTHING in note


def test_git_entry_never_covers_a_range(tmp_path, table):
    lock = json.dumps({"default": {"demo-pkg": {"git": "https://host.example/d", "ref": "a"}}})
    found = scan(tmp_path, {"Pipfile.lock": lock, "requirements.txt": "demo-pkg>=1.0\n"})
    assert sorted(f.file for f in found) == ["Pipfile.lock", "requirements.txt"]


def test_nameless_url_does_not_crash_or_count(tmp_path, table):
    files = {"requirements.txt": "https://host.example/x.tar.gz\n"}
    (f,) = scan(tmp_path, files)
    assert "could not be fully read" in f.description
    assert "0 of 0 dependencies" in dated(tmp_path, files)


def test_stale_lock_does_not_cover_the_range(tmp_path, table):
    lock = poetry_lock(("demo-pkg", "2.5"))
    (f,) = scan(tmp_path, {"poetry.lock": lock, "requirements.txt": "demo-pkg>=1.0,<2.0\n"})
    assert (f.file, f.confidence) == ("requirements.txt", "REVIEW")


def test_nearest_lock_covers(tmp_path, table):
    found = scan(tmp_path, {"poetry.lock": poetry_lock(("demo-pkg", "2.5")),
                            "requirements.txt": "demo-pkg>=1.0\n",
                            "svc/uv.lock": 'version = 1\n',
                            "svc/requirements.txt": "demo-pkg>=1.0\n",
                            "lib/requirements/base.txt": "demo-pkg>=1.0\n"})
    assert [f.file for f in found] == ["svc/requirements.txt"]


def test_every_locked_version_is_checked(tmp_path, table):
    found = scan(tmp_path, {"poetry.lock": poetry_lock(("demo-pkg", "1.0"), ("demo-pkg", "1.5"),
                                                       ("demo-pkg", "2.0"))})
    assert sorted(f.title.split()[-1] for f in found) == ["1.0", "1.5"]


def test_poetry_settings_entry_beside_project(tmp_path, table):
    files = {"pyproject.toml": '[project]\nname = "x"\ndependencies = ["demo-pkg>=1.0"]\n'
                               '[tool.poetry.dependencies]\ndemo-pkg = {extras = ["a"]}\n'}
    (f,) = scan(tmp_path, files)
    assert f.confidence == "REVIEW"
    assert "lower version bound" not in dated(tmp_path, files)


def test_optional_group_is_checked_like_main(tmp_path, table):
    (f,) = scan(tmp_path, {"pyproject.toml": '[project]\nname = "x"\n[project.optional-dependencies]\n'
                                             'pdf = ["demo-pkg==1.0"]\n'})
    assert f.severity == "high"


def test_constraint_nothing_requires(tmp_path, table):
    (f,) = scan(tmp_path, {"constraints.txt": "demo-pkg==1.5\n"})
    assert f.confidence == "REVIEW" and "constraints file" in f.description


def test_linked_constraint_narrows_the_range(tmp_path, table):
    (f,) = scan(tmp_path / "a", {"requirements.txt": "-c constraints.txt\ndemo-pkg>=1.0\n",
                                 "constraints.txt": "demo-pkg==1.5\n"})
    assert (f.file, f.confidence) == ("constraints.txt", None)
    assert scan(tmp_path / "b", {"requirements.txt": "-c constraints.txt\ndemo-pkg>=1.0\n",
                                 "constraints.txt": "demo-pkg==2.0\n"}) == []


def test_unlinked_constraint_does_not_clear_the_range(tmp_path, table):
    (f,) = scan(tmp_path, {"requirements.txt": "demo-pkg>=1.0\n", "constraints.txt": "demo-pkg==2.0\n"})
    assert (f.file, f.confidence) == ("requirements.txt", "REVIEW")


def test_constraint_on_a_marked_requirement_is_review(tmp_path, table):
    (f,) = scan(tmp_path, {"requirements.txt": '-c constraints.txt\ndemo-pkg; sys_platform == "win32"\n',
                           "constraints.txt": "demo-pkg==1.5\n"})
    assert f.confidence == "REVIEW"


def test_empty_table_reads_honestly(tmp_path, table):
    table()
    files = {"requirements.txt": "demo-pkg==1.0\nother>=1\n"}
    assert scan(tmp_path, files) == []
    note = dated(tmp_path, files)
    assert note.startswith(DATED) and NOTHING in note and note.endswith(" 2 of 2 dependencies have no row in the bundled set.")


def test_only_unreadable_files_never_read_as_clean(tmp_path, table):
    note = dated(tmp_path, {"requirements.txt": "?!\n"})
    assert "could not be fully read" in note and NOTHING in note


def test_bad_rows_are_skipped_and_counted(tmp_path, table):
    bad = [_row(affected="nonsense"), _row(severity="severe"), _row(fixed=("x",)), {"package": "demo-pkg"}, 5,
           dict(_row(), url="http://example.com"), dict(_row(), fixed="2.0")]
    table(*bad, _row(n=9))
    (f,) = scan(tmp_path, {"requirements.txt": "demo-pkg==1.0\n"})
    assert "CVE-2000-0009" in f.description and "CVE-2000-0001" not in f.description
    assert "7 advisory rows" in dated(tmp_path, {"requirements.txt": "demo-pkg==1.0\n"})


@pytest.mark.parametrize("text", ["", "{", "[]", "null", "42", '"x"', '{"as_of": 5, "advisories": "no"}', None])
def test_broken_table_gives_note_not_exception(tmp_path, tmp_path_factory, monkeypatch, text):
    path = tmp_path_factory.mktemp("adv") / "t.json"
    if text is not None:
        path.write_text(text, encoding="utf-8")
    monkeypatch.setattr(rules_sca, "ADVISORY_PATH", path)
    got, problems = rules_sca.load_advisories()
    assert got is None and problems
    said = notes(tmp_path, {"requirements.txt": "demo-pkg==1.0\n-r missing.txt\n"})
    assert any("no dependency was checked" in n for n in said) and not any("rule(s) failed" in n for n in said)


def test_the_bundled_file_loads():
    got, problems = rules_sca.load_advisories()
    assert got is not None and problems == []


def test_one_note_per_scan(tmp_path, table):
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "flask==1\nfastapi==1\ndjango==1\ndemo-pkg==3\n", "manage.py": "",
                         "app.py": "x = 1\n"})
    results = enumerate_target(tmp_path)
    said = [(r.framework, n) for r in results for n in r.notes if n.startswith("Python dependency check")]
    assert said == [("django", DATED + " 3 of 4 dependencies have no row in the bundled set.")]


def test_no_manifest_note(tmp_path, table):
    said = notes(tmp_path, {"app.py": "x = 1\n"})
    assert said.count(NO_MANIFEST) == 1 and not any(n.startswith("Python dependency check") for n in said)


def test_manifest_only_project_is_scanned(tmp_path, table):
    make_tree(tmp_path, {"requirements.txt": "demo-pkg==1.0\n"})
    clear_project_cache()
    results = enumerate_target(tmp_path)
    assert [(r.language, r.framework) for r in results if r.language == "python"] == [("python", "generic")]
    ids = [f.check_id for r in results for f in r.findings]
    assert ids.count("PY-SCA-001") == 1 and "LANG-COV-001" not in ids
    assert all(f.owasp for r in results for f in r.findings)


@pytest.mark.parametrize("files", [
    {"docs/requirements.txt": "demo-pkg==1.0\n", "go.mod": "module x\n"},
    {"svc/poetry.lock": poetry_lock(("demo-pkg", "1.0"))},
])
def test_nested_manifest_is_a_python_signal(tmp_path, table, files):
    make_tree(tmp_path, files)
    clear_project_cache()
    assert detector.detect_language(tmp_path) and detector.detect_frameworks(tmp_path) == ["generic"]


@pytest.mark.parametrize("files", [
    {"docs/requirements.txt": "# nothing here\n", "go.mod": "module x\n"},
    {"web/setup.cfg": "[flake8]\nmax-line-length = 100\n"},
    {"tools/pyproject.toml": "[tool.black]\nline-length = 100\n"},
    {"node_modules/a/requirements.txt": "demo-pkg==1\n", "env/pyvenv.cfg": "", "env/requirements.txt": "x==1\n"},
])
def test_a_file_that_lists_nothing_is_not_python(tmp_path, files):
    make_tree(tmp_path, files)
    clear_project_cache()
    assert not detector.detect_language(tmp_path) and detector.detect_frameworks(tmp_path) == []


def test_has_manifest(tmp_path):
    assert not manifests.has_manifest(tmp_path / "missing")
    make_tree(tmp_path, {"a/main.go": "", "node_modules/x/setup.py": "", "x.egg-info/requires.txt": "",
                         "runtime.txt": "3.12", "Dockerfile": "FROM python:3"})
    assert not manifests.has_manifest(tmp_path)
    make_tree(tmp_path, {"a/b/requirements/base.in": ""})
    assert manifests.has_manifest(tmp_path)


def test_lambda_only_project_reports_once(tmp_path, table):
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "demo-pkg==1.0\n",
                         "handler.py": "def lambda_handler(event, context):\n    return event\n"})
    results = enumerate_target(tmp_path)
    assert "aws_lambda" in {r.framework for r in results}
    assert sum(f.check_id == "PY-SCA-001" for r in results for f in r.findings) == 1
    assert sum(n.startswith("Python dependency check") for r in results for n in r.notes) == 1


def test_many_locked_packages(tmp_path, table):
    table(*[_row(package=f"p{i}", n=i + 1) for i in range(100)])
    make_tree(tmp_path, {"poetry.lock": poetry_lock(*[(f"p{i}", "1.0") for i in range(5000)])})
    clear_project_cache()
    project = get_project(tmp_path)
    manifests.read_inventory(project)
    assert len(rules_sca.vulnerable_dependencies(project)) == 100


def test_git_lock_entry_with_a_version_never_covers(tmp_path, table):
    lock = ('[[package]]\nname = "demo-pkg"\nversion = "2.5"\n[package.source]\ntype = "git"\n'
            'url = "https://host.example/d"\n[metadata]\nlock-version = "2.0"\n')
    found = scan(tmp_path, {"poetry.lock": lock, "requirements.txt": "demo-pkg>=1.0\n"})
    assert sorted(f.file for f in found) == ["poetry.lock", "requirements.txt"]
