"""The Python rule catalog and the OWASP coverage of each framework, proved on the fixtures under
tests/fixtures/python/ (safe manifests) and on generated projects (tests/pycov_apps.py, tmp_path only)."""
import re
import shutil
from pathlib import Path

import pytest

import enumerator
import owasp_inventory as inv
import pycov_apps
from checks.py import catalog
from checks.py.project import clear_project_cache
from core.owasp_web import RULES, TITLES
from pyfix import make_tree
from test_py_sca_data import CASES

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures" / "python"
WEB = set(TITLES["2025"])
API = set(TITLES["api2023"])
APPS = [("flask", "flask_app"), ("fastapi", "fastapi_app"), ("django", "django_app"), ("aws_lambda", "lambda_apigw")]
PROJECT_RULES = {f"PY-SCA-00{n}" for n in range(1, 7)} | {"CONFIG-003"}

# (framework, id) pairs the catalog claims that no scan below shows, each with its reason.
NOT_OBSERVED: dict[tuple[str, str], str] = {}

# Ids the inventory counts for the Python family that no Python analyzer emits: checks/py/rules_flows.py
# imports the Terraform graph, and that imports the policy checker.
NEVER_FOR_PYTHON = {f"POL-{n:03d}" for n in range(1, 12)}


def _vulnerable(package: str) -> str:
    """A requirement line with a version the advisory table is tested to report."""
    return next(f"{p}=={v}" for _, p, v, _ in CASES if p == package)


PIN = {"flask": "flask", "fastapi": "starlette", "django": "django", "aws_lambda": "jinja2"}


def _scan(root: Path, framework: str | None = None) -> list:
    """The Python results of a scan of `root`; `framework` forces that one analyzer."""
    clear_project_cache()
    results = enumerator.enumerate_target(root, force_language="python" if framework else None,
                                          force_framework=framework)
    return [r for r in results if r.language == "python"]


def _vulnerable_copy(tmp_path: Path, framework: str, app: str) -> Path:
    """`app` with a vulnerable pin and an end-of-life interpreter added (never committed)."""
    root = tmp_path / app
    shutil.copytree(FIXTURES / app, root)
    with (root / "requirements.txt").open("a", encoding="utf-8") as f:
        f.write(_vulnerable(PIN[framework]) + "\n")
    (root / "runtime.txt").write_text("python-3.8\n", encoding="utf-8")
    return root


def _findings(results: list) -> list:
    return [f for r in results for f in r.findings]


def _tags(findings: list) -> dict:
    return {key: {f.owasp[key].split(":")[0] for f in findings if f.owasp.get(key)} for key in ("2025", "api2023")}


def _ids_in_python_family():
    return {r for r in inv.rule_ids() if "python" in inv.families_of(r)}


# -- the catalog against the source ------------------------------------------------


def test_catalog_matches_source():
    assert set(catalog.CATALOG) == _ids_in_python_family()


def test_every_id_under_py_and_languages_python_is_listed():
    literal = re.compile(r"""["']([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+)["']""")
    found = set()
    for base in (ROOT / "checks" / "py", ROOT / "languages" / "python"):
        for path in base.rglob("*.py"):
            if path != ROOT / "checks" / "py" / "catalog.py":
                found |= {i for i in literal.findall(path.read_text(encoding="utf-8")) if inv.ID_SHAPE.match(i)}
    assert found and not found - set(catalog.CATALOG)


def test_catalog_does_not_count_as_emitting():
    assert not [p for p in inv._sources() if p == ROOT / "checks" / "py" / "catalog.py"]


def test_only_the_policy_ids_have_no_framework():
    assert {r for r, fws in catalog.CATALOG.items() if not fws} == NEVER_FOR_PYTHON
    assert all(fws <= set(catalog.FRAMEWORKS) for fws in catalog.CATALOG.values())


# -- static coverage ---------------------------------------------------------------


def uncovered(rules: dict) -> list[str]:
    """One line per (framework, category) with no catalog rule in `rules`."""
    out = []
    for fw in catalog.FRAMEWORKS:
        rows = [rules[r] for r in catalog.rules_for(fw) if r in rules]
        have = {r[0] for r in rows} | {r[2] for r in rows if r[2]}
        out += [f"{fw} {code}" for code in (*TITLES["2025"], *TITLES["api2023"]) if code not in have]
    return out


@pytest.mark.parametrize("fw", catalog.FRAMEWORKS)
def test_static_every_category(fw):
    rows = [RULES[r] for r in catalog.rules_for(fw)]
    assert WEB <= {r[0] for r in rows}
    assert API <= {r[2] for r in rows if r[2]}


def test_static_check_names_a_dropped_category():
    a03 = {r for r in catalog.CATALOG if RULES[r][0] == "A03"}
    assert a03 == PROJECT_RULES
    missing = uncovered({r: v for r, v in RULES.items() if r not in a03})
    assert {f"{fw} A03" for fw in catalog.FRAMEWORKS} <= set(missing), missing
    # CONFIG-003 is also the only API9 rule a Lambda has, so that one is named too.
    assert set(missing) - {f"{fw} A03" for fw in catalog.FRAMEWORKS} == {"aws_lambda API9"}, missing


# -- fixtures ----------------------------------------------------------------------


@pytest.mark.parametrize("fw,app", APPS)
def test_fixture_reaches_every_category(tmp_path, fw, app):
    # A Lambda-only tree is scanned as aws_lambda plus generic, so the analyzer is forced here to see
    # what aws_lambda gives when it is the only one.
    results = _scan(_vulnerable_copy(tmp_path, fw, app), "aws_lambda" if fw == "aws_lambda" else None)
    assert [r.framework for r in results] == [fw]
    tags = _tags(_findings(results))
    assert WEB <= tags["2025"], sorted(WEB - tags["2025"])
    assert API <= tags["api2023"], sorted(API - tags["api2023"])


def test_detected_lambda_scan_covers_across_its_results(tmp_path):
    """As detected, the project-level and code findings of a Lambda project sit on a generic result."""
    results = _scan(_vulnerable_copy(tmp_path, "aws_lambda", "lambda_apigw"))
    assert sorted(r.framework for r in results) == ["aws_lambda", "generic"]
    tags = _tags(_findings(results))
    assert WEB <= tags["2025"], sorted(WEB - tags["2025"])
    assert API <= tags["api2023"], sorted(API - tags["api2023"])


@pytest.mark.parametrize("app", [p.name for p in FIXTURES.iterdir() if (p / "requirements.txt").is_file()
                                 and not p.name.startswith("deps_")])
def test_committed_fixtures_pin_nothing_reported(app):
    assert not [(f.check_id, f.title) for f in _findings(_scan(FIXTURES / app))
                if f.check_id in ("PY-SCA-001", "CONFIG-003")]


def test_sqs_findings_carry_no_api_tag():
    found = _findings(_scan(FIXTURES / "lambda_sqs"))
    tagged = {f.check_id for f in found if f.owasp.get("api2023")}
    assert tagged and all(RULES[i][3] == "always" for i in tagged), tagged
    assert any(RULES[f.check_id][2] and not f.owasp.get("api2023") for f in found)


def test_mixed_app_has_one_sca_note():
    results = _scan(FIXTURES / "mixed_flask_fastapi")
    assert sorted(r.framework for r in results) == ["fastapi", "flask"]
    assert len([n for r in results for n in r.notes if "Python dependency check" in n]) == 1


def test_unparseable_has_note_and_review_findings():
    results = _scan(FIXTURES / "unparseable")
    notes = [n for r in results for n in r.notes if "could not be parsed" in n]
    assert len(notes) == 1 and "broken.py" in notes[0] and "legacy_report.py" in notes[0]
    found = _findings(results)
    assert {f.file for f in found} == {"broken.py", "legacy_report.py"}
    assert all(f.confidence == "REVIEW" for f in found)


# -- what the catalog claims is what is seen ---------------------------------------


@pytest.fixture(scope="module")
def observed(tmp_path_factory):
    """{(framework, id)} over every fixture scan and every generated project."""
    seen: set = set()

    def note(results) -> None:
        seen.update((r.framework, f.check_id) for r in results for f in r.findings)

    for app in sorted(p for p in FIXTURES.iterdir() if p.is_dir()):
        note(_scan(app))
    for fw, app in APPS:
        root = _vulnerable_copy(tmp_path_factory.mktemp("fixture"), fw, app)
        note(_scan(root, "aws_lambda" if fw == "aws_lambda" else None))
    note(_scan(FIXTURES / "lambda_sqs", "aws_lambda"))
    for fw in catalog.FRAMEWORKS:
        root = make_tree(tmp_path_factory.mktemp(fw), pycov_apps.project(fw, _vulnerable(PIN[fw])))
        note(_scan(root, fw))
    return seen


def test_observed_ids_are_declared(observed):
    undeclared = sorted((fw, i) for fw, i in observed
                        if i not in catalog.CATALOG or (fw in catalog.FRAMEWORKS and fw not in catalog.CATALOG[i]))
    assert not undeclared


def test_every_claim_is_observed(observed):
    claimed = {(fw, i) for i, fws in catalog.CATALOG.items() for fw in fws}
    assert claimed - observed == set(NOT_OBSERVED)


@pytest.mark.parametrize("fw", catalog.FRAMEWORKS)
def test_project_rules_reach_each_framework_alone(tmp_path, fw):
    root = make_tree(tmp_path, pycov_apps.project(fw, _vulnerable(PIN[fw])))
    results = _scan(root, fw)
    assert [r.framework for r in results] == [fw]
    ids = {f.check_id for f in _findings(results)}
    assert PROJECT_RULES <= ids, sorted(PROJECT_RULES - ids)


# -- README ------------------------------------------------------------------------


def test_readme_table():
    text = (ROOT / "languages" / "python" / "README.md").read_text(encoding="utf-8")
    block = text.split("<!-- py-coverage:start -->")[1].split("<!-- py-coverage:end -->")[0]
    assert block.strip().splitlines() == catalog.coverage_table(RULES)
