"""CONFIG-003 for Python: end-of-life interpreter and framework lines, against a test table (and the bundled one's
shape and dates)."""
import json
import time
from datetime import date
from urllib.parse import urlsplit

import pytest

from pyfix import make_tree
from pytaint import run, run_results
from checks.py import rules_sca
from checks.py.manifests import Inventory, _read_template
from checks.py.project import clear_project_cache
from core import html_report
from core.owasp_web import owasp_for

TODAY = date(2026, 12, 24)
S = "https://www.python.org/x"


@pytest.fixture
def table(tmp_path_factory, monkeypatch):
    path = tmp_path_factory.mktemp("eol") / "py_eol.json"

    def write(as_of="2026-12-01", today=TODAY, **products):
        rows = {"python": [{"line": "2.7", "eol": "2020-01-01", "source": S},
                           {"line": "3.7", "eol": "2023-06-27", "source": S},
                           {"line": "3.8", "eol": "2024-10-07", "source": S},
                           {"line": "3.9", "eol": "2025-10-31", "source": S},
                           {"line": "3.11", "eol": "2027-10-31", "source": S},
                           {"line": "3.12", "eol": "2028-10-31", "source": S}],
                "django": [{"line": "3.2", "eol": "2024-04-01", "source": S},
                           {"line": "4.2", "eol": "2026-04-07", "source": S},
                           {"line": "5.2", "eol": "2028-04-30", "source": S}],
                "flask": [{"below": "3.1", "source": S}], **products}
        path.write_text(json.dumps({"as_of": as_of, "products": rows}), encoding="utf-8")
        monkeypatch.setattr(rules_sca, "EOL_PATH", path)
        monkeypatch.setattr(rules_sca, "_today", lambda: today)

    write()
    return write


def eol(tmp_path, files, framework="generic"):
    return [f for f in run(tmp_path, files, framework) if f.check_id == "CONFIG-003"]


def shape(found):
    return sorted((f.file, f.line, f.title, f.severity, f.confidence) for f in found)


SURE, LOOK = ("medium", None), ("low", "REVIEW")


@pytest.mark.parametrize("name,text,verdict", [
    ("Dockerfile", "FROM python:3.8-slim\n", SURE),
    ("runtime.txt", "python-3.8.18\n", SURE),
    (".python-version", "3.8.2\n", SURE),
    ("Pipfile", '[requires]\npython_version = "3.8"\n', SURE),
    ("pyproject.toml", '[project]\nrequires-python = ">=3.8"\n', LOOK),
])
def test_runtime_sources(tmp_path, table, name, text, verdict):
    (f,) = eol(tmp_path, {name: text, "a.py": ""})
    assert (f.file, f.title, f.severity, f.confidence) == (name, "Python 3.8 detected", *verdict)
    assert "2024-10-07" in f.description and "dated 2026-12-01" in f.description and S in f.description
    if verdict == LOOK:
        assert "lowest" in f.description


@pytest.mark.parametrize("text,want", [
    ("FROM python:3.12-slim-bookworm\n", None), ("FROM python:3.12.4\n", None), ("FROM python:3.14-rc\n", None),
    ("FROM python:3.13t\n", None), ("FROM public.ecr.aws/lambda/python:3.12\n", None),
    ("FROM node:20\n", None), ("FROM python:3.8.20-alpine3.20\n", ("Python 3.8", SURE)),
    ("FROM public.ecr.aws/lambda/python:3.8\n", ("Python 3.8", SURE)),
    ("FROM amazon/aws-lambda-python:3.8\n", ("Python 3.8", SURE)),
    ("FROM docker.io/library/python:3.9@sha256:" + "a" * 64 + "\n", ("Python 3.9", SURE)),
    ("ARG V=3.8\nFROM python:${V}-slim\n", ("Python 3.8", SURE)),
    ("FROM python:2\n", ("Python 2", SURE)), ("FROM python:2.7.18\n", ("Python 2.7", SURE)),
    ("FROM python:3\n", ("Python (line not determined)", LOOK)),
    ("FROM python:latest\n", ("Python (line not determined)", LOOK)),
    ("FROM python:slim\n", ("Python (line not determined)", LOOK)),
    ("FROM python\n", ("Python (line not determined)", LOOK)),
    ("FROM python@sha256:" + "a" * 64 + "\n", ("Python (line not determined)", LOOK)),
    ("FROM registry.example.com/python:3.8\n", ("Python (line not determined)", LOOK)),
    ("ARG V\nFROM python:${V}\n", ("Python (line not determined)", LOOK)),
])
def test_dockerfile_tags(tmp_path, table, text, want):
    found = eol(tmp_path, {"Dockerfile": text, "a.py": ""})
    if want is None:
        assert found == []
    else:
        assert [(f.title, f.severity, f.confidence) for f in found] == [(f"{want[0]} detected", *want[1])]
        assert "dated 2026-12-01" in found[0].description


def test_stages_and_one_finding_per_line(tmp_path, table):
    found = eol(tmp_path, {"Dockerfile": "FROM python:3.8 AS a\nFROM python:3.9\nFROM python:3.8.1\nFROM a\n"
                                         "FROM python:3.12\n", "a.py": ""})
    assert shape(found) == [("Dockerfile", 1, "Python 3.8 detected", *SURE),
                            ("Dockerfile", 2, "Python 3.9 detected", *SURE)]


@pytest.mark.parametrize("text,want", [
    ("3.12.1\n3.9\n", [(2, "Python 3.9", SURE)]),
    ("# c\n3.12\n", []),
    ("pypy3.9-7.3\n", [(1, "Python (line not determined)", LOOK)]),
    ("system\nmy-env\n", [(1, "Python (line not determined)", LOOK)]),
    ("3\n", [(1, "Python (line not determined)", LOOK)]),
    ("2\n", [(1, "Python 2", SURE)]),
    ("3.13t\n", []),
    ("2.5.1\n", [(1, "Python 2.5", SURE)]),
    ("3.14\n", []),
])
def test_python_version_file(tmp_path, table, text, want):
    found = eol(tmp_path, {".python-version": text, "a.py": ""})
    assert sorted((f.line, f.title, f.severity, f.confidence) for f in found) == [
        (line, f"{title} detected", *verdict) for line, title, verdict in want]


@pytest.mark.parametrize("spec,want", [
    (">=3.8,<3.9", ("3.8", SURE)), ("~=3.8.0", ("3.8", SURE)), ("==3.8.*", ("3.8", SURE)),
    ("==3.8.5", ("3.8", SURE)), (">=3.7,<3.10", ("3.7", SURE)), ("~=3.8", ("3.8", LOOK)),
    (">=3.8,!=3.9.*", ("3.8", LOOK)), (">=2.7", ("2.7", LOOK)), (">3.8", ("3.8", LOOK)),
    (">=3.8,!=3.8.*", ("3.9", LOOK)),
    (">=3.12", None), (">=3.11", None), ("~=3.12.0", None), ("<3.9", ("3.8", SURE)), ("!=3.9.*", None), ("", None),
    (">=3.9,!=3.9.*", None), (">=4", None),
    (">=0", ("0.0", LOOK)),
    ("banana", ("?", LOOK)), (">=3.9,<3.8", ("?", LOOK)), (">=3.8," * 200 + "<4", ("?", LOOK)),
])
def test_requires_python(tmp_path, table, spec, want):
    found = eol(tmp_path, {"pyproject.toml": f'[project]\nrequires-python = "{spec}"\n', "a.py": ""})
    if want is None:
        assert found == []
    else:
        title = "Python (line not determined)" if want[0] == "?" else f"Python {want[0]}"
        assert [(f.title, f.severity, f.confidence) for f in found] == [(f"{title} detected", *want[1])]


@pytest.mark.parametrize("files", [
    {"setup.py": "from setuptools import setup\nimport v\nsetup(python_requires=v.X)\n"},
    {"setup.cfg": "[options]\npython_requires = attr: a.b\n"},
    {"pyproject.toml": '[project]\ndynamic = ["requires-python"]\n'},
    {"pyproject.toml": "[project]\nrequires-python = 3\n"},
    {"pyproject.toml": '[tool.poetry.dependencies]\npython = "banana"\n'},
])
def test_runtime_that_a_manifest_hides_is_review(tmp_path, table, files):
    (f,) = eol(tmp_path, {**files, "a.py": ""})
    assert (f.title, f.severity, f.confidence) == ("Python (line not determined) detected", *LOOK)


@pytest.mark.parametrize("today,found", [(date(2024, 10, 7), False), (date(2024, 10, 8), True)])
def test_eol_date_boundary(tmp_path, table, today, found):
    table(today=today)
    assert bool(eol(tmp_path, {"runtime.txt": "python-3.8\n", "a.py": ""})) is found


@pytest.mark.parametrize("version,found", [("3.1", True), ("3.2.25", True), ("5.2", False), ("9.0", False),
                                           ("5.0", False)])
def test_older_than_table_and_newer_than_table(tmp_path, table, version, found):
    got = eol(tmp_path, {"requirements.txt": f"django=={version}\n"})
    assert bool(got) is found
    if version == "3.1":
        assert "oldest" in got[0].description


@pytest.mark.parametrize("files,want", [
    ({"requirements.txt": "django==4.2.1\n"}, [("requirements.txt", "Django 4.2", SURE)]),
    ({"poetry.lock": '[[package]]\nname = "django"\nversion = "4.2.1"\n',
      "requirements.txt": "django>=4.0\n"}, [("poetry.lock", "Django 4.2", SURE)]),
    ({"requirements.txt": "django>=4.2\n"}, [("requirements.txt", "Django 4.2", LOOK)]),
    ({"requirements.txt": "django>=5.2\n"}, []),
    ({"requirements.txt": "django\n"}, []),
    ({"requirements.txt": "django==4.2,==5.2\n"}, [("requirements.txt", "Django (line not determined)", LOOK)]),
    ({"requirements.txt": "django==4.2; python_version<'3'\n"}, [("requirements.txt", "Django 4.2", LOOK)]),
    ({"requirements.txt": "django @ git+https://u:hunter2@host.example/d@v4\n"},
     [("requirements.txt", "Django (line not determined)", LOOK)]),
    ({"requirements.txt": "flask==3.0.3\nwerkzeug==1.0\n"}, [("requirements.txt", "Flask 3.0", SURE)]),
    ({"requirements.txt": "flask==3.1.0\n"}, []),
    ({"requirements.txt": "fastapi==0.1\nstarlette==0.1\n"}, []),          # no rows in this table
    ({"a/poetry.lock": '[[package]]\nname = "django"\nversion = "5.2.1"\n', "a/requirements.txt": "django>=4\n",
      "b/requirements.txt": "django==3.2\n"}, [("b/requirements.txt", "Django 3.2", SURE)]),
])
def test_framework_lock_pin_range(tmp_path, table, files, want):
    found = eol(tmp_path, {**files, "a.py": ""})
    assert [(f.file, f.title, f.severity, f.confidence) for f in found] == [
        (file, f"{title} detected", *verdict) for file, title, verdict in want]
    assert not any("hunter2" in f.description for f in found)


def test_no_report_quotes_the_line(tmp_path, table):
    make_tree(tmp_path, {"requirements.txt": "-i https://u:s3cretpw@h.example.com/s\ndjango==3.2\n", "a.py": ""})
    clear_project_cache()
    results = run_results(tmp_path, {}, ["generic"])
    assert any(f.check_id == "CONFIG-003" for r in results for f in r.findings)
    assert "s3cretpw" not in html_report.render_html(results, tmp_path)


def test_two_products_on_one_line_and_certain_wins(tmp_path, table):
    found = eol(tmp_path, {"pyproject.toml": '[project]\ndependencies = ["django==3.2", "flask==1.0"]\n',
                           "requirements.txt": "django>=4.2\ndjango==4.2.3\n", "a.py": ""})
    assert shape(found) == [("pyproject.toml", 2, "Django 3.2 detected", *SURE),
                            ("pyproject.toml", 2, "Flask 1.0 detected", *SURE),
                            ("requirements.txt", 2, "Django 4.2 detected", *SURE)]


@pytest.mark.parametrize("folder", ["tests", "test", "examples", "fixtures", "a/Tests"])
def test_test_directories_are_review_low(tmp_path, table, folder):
    (f,) = eol(tmp_path, {f"{folder}/Dockerfile": "FROM python:3.8\n", "a.py": ""})
    assert (f.severity, f.confidence) == LOOK


def test_supported_project_has_nothing(tmp_path, table):
    assert eol(tmp_path, {"Dockerfile": "FROM python:3.12\n", ".python-version": "3.12\n",
                          "requirements.txt": "django==5.2.1\nflask==3.1.2\n",
                          "pyproject.toml": '[project]\nrequires-python = ">=3.11"\n',
                          "tox.ini": "[tox]\nenvlist = py38\n", "a.py": ""}) == []


def test_once_across_analyzers(tmp_path, table):
    results = run_results(tmp_path, {"requirements.txt": "django==3.2\nflask==1.0\n", "a.py": ""},
                          ["django", "flask"])
    assert sum(f.check_id == "CONFIG-003" for r in results for f in r.findings) == 2


def test_api9_is_tagged(tmp_path, table):
    found = eol(tmp_path, {"runtime.txt": "python-3.8\n",
                           "handler.py": "def lambda_handler(event, context):\n    return event\n"}, "lambda")
    assert len(found) == 1 and owasp_for(found[0].check_id)["api2023"].startswith("API9:")


def notes(tmp_path, files):
    results = run_results(tmp_path, files, ["generic"])
    return " ".join(n for r in results for n in r.notes)


def test_stale_and_unreadable_table_are_noted(tmp_path, table):
    table(as_of="2025-12-23")
    for n, files in enumerate(({"requirements.txt": "x==1\n", "a.py": ""}, {"a.py": ""})):
        assert notes(tmp_path / str(n), files).count("end-of-life table dated 2025-12-23 is out of date") == 1
    table(as_of="2025-12-24")
    assert "out of date" not in notes(tmp_path / "fresh", {"a.py": ""})
    rules_sca.EOL_PATH.write_text("[", encoding="utf-8")
    assert "end-of-life table could not be read" in notes(tmp_path / "bad", {"a.py": ""})


def test_judged_without_an_advisory_table(tmp_path, table, monkeypatch):
    monkeypatch.setattr(rules_sca, "ADVISORY_PATH", tmp_path / "missing.json")
    found = run(tmp_path / "p", {"requirements.txt": "django==3.2\n"}, "generic")
    assert [f.title for f in found if f.check_id == "CONFIG-003"] == ["Django 3.2 detected"]
    assert not any(f.check_id == "PY-SCA-001" for f in found)


@pytest.mark.parametrize("image", ["mirror.example.com/amazon/aws-lambda-python:3.8",
                                   "public.ecr.aws/other/python:3.8"])
def test_a_look_alike_lambda_image_is_not_judged_by_its_tag(tmp_path, table, image):
    (f,) = eol(tmp_path, {"Dockerfile": f"FROM {image}\n", "a.py": ""})
    assert (f.title, f.confidence) == ("Python (line not determined) detected", "REVIEW")


def test_bad_rows_are_skipped_and_noted(table):
    table(django=[{"line": "4.2", "eol": "soon", "source": S}, {"line": "x", "eol": "2020-01-01", "source": S},
                  {"below": "3.1", "source": "http://insecure"}, {"line": "3.2", "eol": "2024-04-01", "source": S}])
    data, got = rules_sca.load_eol()
    assert [r["line"] for r in data["products"]["django"]] == ["3.2"] and "3 end-of-life rows" in got[0]


# -- the bundled table ---------------------------------------------------------------------------------------------
HOSTS = {"devguide.python.org", "www.python.org", "www.djangoproject.com", "palletsprojects.com"}


def test_data_file():
    raw = json.loads((rules_sca.Path(rules_sca.__file__).parent / "data" / "py_eol.json").read_text("utf-8"))
    date.fromisoformat(raw["as_of"])
    assert raw["products"]["python"] and raw["products"]["django"]
    assert set(raw["products"]) <= {"python", "django", "flask", "werkzeug", "fastapi", "starlette"}
    for product, rows in raw["products"].items():
        for row in rows:
            url = urlsplit(row["source"])
            assert url.scheme == "https" and url.hostname in HOSTS, row
            if "below" not in row:
                date.fromisoformat(row["eol"])
        keys = [r.get("line") or r.get("below") for r in rows]
        assert len(keys) == len(set(keys)), product
    # no release line is missing: a gap would read as "not past end of life"
    python = {r["line"] for r in raw["products"]["python"]}
    assert python == {"2.6", "2.7", *(f"3.{n}" for n in range(16))}


@pytest.mark.parametrize("product,line,day", [
    ("python", "2.7", "2020-01-01"), ("python", "3.7", "2023-06-27"), ("python", "3.8", "2024-10-07"),
    ("python", "3.9", "2025-10-31"), ("python", "3.10", "2026-10-01"), ("python", "3.11", "2027-10-31"),
    ("python", "3.15", "2031-10-31"), ("django", "4.2", "2026-04-07"), ("django", "5.1", "2025-12-03"),
    ("django", "5.2", "2028-04-30"), ("django", "6.0", "2027-04-30"), ("django", "6.1", "2027-12-31"),
])
def test_bundled_dates(product, line, day):
    data, got = rules_sca.load_eol()
    assert got == [] and {r["line"]: r["eol"] for r in data["products"][product]}[line] == day


# -- the set of lines a specifier allows ---------------------------------------------------------------------------
@pytest.mark.parametrize("spec,want", [
    ("<3.9", ("3.8", SURE)), (">=2.7,<3", ("2.7", SURE)), ("~=2.7", ("2.7", SURE)), (">=2.7,<3.0", ("2.7", SURE)),
    (">=2.7,<3.11", ("2.7", SURE)), (">=2.6,<=3.9", ("2.6", SURE)), (">=2.7,!=3.*,<4", ("2.7", SURE)),
    ("<3", ("2.7", SURE)), ("<=3.7", ("3.7", SURE)), ("<2.6", ("2.5", SURE)), ("!=3.11.*,!=3.12.*,<3.13", ("3.9", SURE)),
    ("<4", None), ("!=3.9.*", None), ("<=3.11", None), (">=3.99", None), (">=3.99,<3.100", None),
    (">=3.8,<4", ("3.8", LOOK)), (">=3.8", ("3.8", LOOK)), ("==3.8.*", ("3.8", SURE)), ("~=3.8.0", ("3.8", SURE)),
    ("==2.8.*", ("?", LOOK)),
])
def test_allowed_lines(tmp_path, table, spec, want):
    test_requires_python(tmp_path, table, spec, want)


@pytest.mark.parametrize("files,want", [
    ({"setup.py": "from setuptools import setup\nsetup(python_requires='>=2.7,<3')\n"}, ("2.7", SURE)),
    ({"setup.cfg": "[options]\npython_requires = >=2.7,<3\n"}, ("2.7", SURE)),
    ({"pyproject.toml": '[tool.poetry.dependencies]\npython = "^2.7"\n'}, ("2.7", SURE)),
    ({"Pipfile": '[requires]\npython_version = "<3.9"\n'}, ("3.8", SURE)),
])
def test_allowed_lines_in_other_files(tmp_path, table, files, want):
    (f,) = eol(tmp_path, {**files, "a.py": ""})
    assert (f.title, f.severity, f.confidence) == (f"Python {want[0]} detected", *want[1])


@pytest.mark.parametrize("name,text", [(".python-version", "2.8\n"), ("runtime.txt", "python-2.9.1\n"),
                                       ("Pipfile", '[requires]\npython_version = "3.10"\n')])
def test_a_line_that_never_existed_is_reported(tmp_path, table, name, text):
    (f,) = eol(tmp_path, {name: text, "a.py": ""})         # the test table has no 3.10
    assert (f.severity, f.confidence) == LOOK and "not a known" in f.description


# -- image tags ----------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("image,want", [
    ("public.ecr.aws/lambda/python:3.8.2024.11.01.12", "3.8"),
    ("public.ecr.aws/lambda/python:3.8.2024.11.01.12-arm64", "3.8"),
    ("amazon/aws-lambda-python:3.8.2024.11.01.12-x86_64", "3.8"),
    ("public.ecr.aws/lambda/python:3.12.2024.07.10.11-arm64", None),
    ("public.ecr.aws/docker/library/python:3.8-slim-bookworm", "3.8"), ("mirror.gcr.io/library/python:3.8", "3.8"),
    ("docker.io/library/python:3.8", "3.8"), ("index.docker.io/library/python:3.8", "3.8"),
    ("registry-1.docker.io/library/python:3.8", "3.8"), ("public.ecr.aws/docker/library/python:3.12", None),
    ("mirror.gcr.io/library/python:3.12", None),
])
def test_dated_and_mirrored_images(tmp_path, table, image, want):
    found = eol(tmp_path, {"Dockerfile": f"FROM {image}\n", "a.py": ""})
    assert [(f.title, f.severity, f.confidence) for f in found] == (
        [] if want is None else [(f"Python {want} detected", *SURE)])


@pytest.mark.parametrize("rest,found", [
    ("", False), ("RUN apt-get update\n", False), ("COPY pipeline.sh /x\n", False),
    ("RUN pip install x\n", True), ("RUN pip3 install x\n", True), ('CMD ["python3", "a"]\n', True),
    ("RUN uv sync\n", True), ("RUN poetry install\n", True), ('CMD ["gunicorn", "a:app"]\n', True),
    ("FROM python:3.12\n", True), ('ENTRYPOINT ["/app/main.py"]\n', True),
])
def test_unresolved_base_needs_python_in_the_file(tmp_path, table, rest, found):
    got = eol(tmp_path, {"Dockerfile": "ARG BASE\nFROM ${BASE}\n" + rest, "a.py": ""})
    assert [(f.title, f.confidence, f.line) for f in got] == (
        [("Python (line not determined) detected", "REVIEW", 2)] if found else [])


# -- Lambda templates ----------------------------------------------------------------------------------------------
SAM = "Resources:\n  F:\n    Type: AWS::Serverless::Function\n    Properties:\n      "
HANDLER = "def lambda_handler(event, context):\n    return event\n"


@pytest.mark.parametrize("name,text,line", [
    ("template.yaml", SAM + "Runtime: python3.8\n", 5), ("template.yml", SAM + "Runtime: 'python3.8' # old\n", 5),
    ("a/template.yaml", 'Globals:\n  Function:\n    "Runtime": "python3.8"\n', 3),
    ("serverless.yml", "provider:\n  name: aws\n  runtime: python3.8\n", 3),
    ("serverless.yaml", "functions:\n  f:\n    handler: a.b\n    runtime: python3.8\n", 4),
    ("template.yaml", SAM + "Runtime:\n        python3.8\n", 5),
    ("template.yaml", "F: {Type: x, Properties: {Runtime: python3.8, Handler: a.b}}\n", 1),
    ("template.yaml", SAM + "Runtime: &rt python3.8\n", 5),
    ("template.yaml", SAM + "Runtime: >-\n        python3.8\n", 5),
    ("serverless.yml", "functions:\n  - runtime: python3.8\n", 2),
])
def test_template_runtime(tmp_path, table, name, text, line):
    (f,) = eol(tmp_path, {name: text, "h.py": HANDLER}, "lambda")
    assert (f.file, f.line, f.title, f.severity, f.confidence) == (name, line, "Python 3.8 detected", *SURE)


@pytest.mark.parametrize("text", [
    SAM + "Runtime: python3.12\n", SAM + "Runtime: nodejs16.x\n", SAM + "# Runtime: python3.8\n      Handler: a.b\n",
    SAM + "Runtime: !Ref Rt\n", SAM + "CompatibleRuntimes: [python3.8]\n",
    "# python\n" + SAM + "Runtime: !Ref Rt\n",
])
def test_template_with_nothing_to_report(tmp_path, table, text):
    assert eol(tmp_path, {"template.yaml": text, "h.py": HANDLER}, "lambda") == []


@pytest.mark.parametrize("text", [
    "Parameters:\n  Rt:\n    Default: python3.8\n" + SAM + "Runtime: !Ref Rt\n",
    "custom:\n  rt: python3.8\nprovider:\n  runtime: ${self:custom.rt}\n",
    "custom:\n  rt: python3.8\nprovider:\n  runtime: '{{ rt }}'\n",
    "A: python3.8\nB:\n  Runtime:\n    Ref: A\n", "a: &rt python3.8\nb:\n  Runtime: *rt\n",
    SAM + "Runtime: !Sub python${V}\n", SAM + "Runtime: python3\n",
])
def test_template_reference_is_review(tmp_path, table, text):
    (f,) = eol(tmp_path, {"template.yaml": text, "h.py": HANDLER}, "lambda")
    assert (f.title, f.severity, f.confidence) == ("Python (line not determined) detected", *LOOK)


def test_templates_are_not_manifests(tmp_path, table):
    files = {"template.yaml": SAM + "Runtime: python3.8\n", "h.py": HANDLER}
    assert "No Python dependency manifest was found" in notes(tmp_path, files)


PLACES = ("The end-of-support check reads the Python version only from Dockerfiles (official python and AWS Lambda "
          "images), runtime.txt, .python-version, Pipfile and Pipfile.lock, requires-python / python_requires / Poetry "
          "python, and template.yaml|yml and serverless.yml|yaml. A version set elsewhere (other or JSON templates, uv "
          "images, Terraform, CDK, CI files) was not checked by it; the Terraform rule TF-LMB-001 covers only Lambda "
          "runtimes python2.7 and python3.0 to 3.8.")


@pytest.mark.parametrize("files", [{"requirements.txt": "flask==3.1.3\n", "h.py": HANDLER}, {"h.py": HANDLER}])
def test_note_names_where_the_python_version_is_read_once(tmp_path, table, files):
    results = run_results(tmp_path, files, ["flask", "fastapi", "django", "generic", "lambda"])
    assert " ".join(n for r in results for n in r.notes).count(PLACES) == 1


@pytest.mark.parametrize("key", [",runtime: x", ",runtime: >", ",runtime: &a x", ",runtime:   "])
def test_many_runtime_keys_on_a_line_are_linear(key):
    text = "python: 1\n" + (key * (199_000 // len(key)) + "\n") * 10
    start = time.perf_counter()
    _read_template(text, "template.yaml", Inventory())
    assert time.perf_counter() - start < 5


@pytest.mark.parametrize("text", ["Runtime:" + " " * 900 + "python3.8\n", "Runtime: >-\n    python3.8\n",
                                  "F: {Runtime: python3.8, Description: " + "x" * 900 + "}\n"])
def test_template_value_beside_long_text(tmp_path, table, text):
    assert [f.severity for f in eol(tmp_path, {"template.yaml": text, "a.py": ""})] == ["medium"]
