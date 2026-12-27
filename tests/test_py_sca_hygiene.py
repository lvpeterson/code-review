"""PY-SCA-002..006: pinning, package index, reference and install-time hygiene. Every manifest is made at test time."""
import ast
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from pyfix import make_tree
from pytaint import run, run_results
from checks.py import manifests, rules_sca, rules_sca_hygiene as hygiene
from checks.py.project import clear_project_cache, get_project
from core import html_report, report, sarif_report
from core.models import Finding

IDS = ("PY-SCA-002", "PY-SCA-003", "PY-SCA-004", "PY-SCA-005", "PY-SCA-006")
H = " --hash=sha256:" + "a" * 64
SHA = "0123456789abcdef0123456789abcdef01234567"
BUILD = '[build-system]\nrequires = ["setuptools==70.0.0"]\nbuild-backend = "setuptools.build_meta"\n'
LIBRARY = '[project]\nname = "demo-lib"\nversion = "1.0"\ndependencies = ["requests>=2"]\n' + BUILD


def scan(tmp_path, files, rule=None):
    got = [f for f in run(tmp_path, files, "generic") if f.check_id in IDS]
    return [f for f in got if f.check_id == rule] if rule else got


def one(tmp_path, files, rule):
    (f,) = scan(tmp_path, files, rule)
    return f


def lock(*pins):
    return "".join(f'[[package]]\nname = "{n}"\nversion = "{v}"\n\n' for n, v in pins) + \
        '[metadata]\nlock-version = "2.0"\n'


def git_lock(name, ref):
    return (f'[[package]]\nname = "{name}"\nversion = "1.0"\n\n[package.source]\ntype = "git"\n'
            f'url = "https://github.com/o/r.git"\nreference = "main"\nresolved_reference = "{ref}"\n\n'
            '[metadata]\nlock-version = "2.0"\n')


def poetry(dependencies, extra=""):
    return f'[tool.poetry]\nname = "demo-app"\nversion = "1.0"\n[tool.poetry.dependencies]\n{dependencies}\n{extra}'


# -- PY-SCA-002 ----------------------------------------------------------------------------------------------------
def test_unpinned_aggregates_per_file_and_escalates(tmp_path):
    names = [f"demo{i}" for i in range(12)]
    f = one(tmp_path / "a", {"requirements.txt": "\n".join(names) + "\n"}, "PY-SCA-002")
    assert (f.file, f.line, f.severity, f.confidence) == ("requirements.txt", 1, "low", None)
    assert "demo9" in f.description and "demo10" not in f.description and "2 more" in f.description
    f = one(tmp_path / "b", {"requirements.txt": "demo>=1\nDjango>=4\n"}, "PY-SCA-002")
    assert f.severity == "medium"
    f = one(tmp_path / "c", {"requirements.txt": "psycopg2_binary\n"}, "PY-SCA-002")
    assert f.severity == "medium"
    got = scan(tmp_path / "d", {"requirements.txt": "demo\n", "svc/requirements.txt": "demo\n"}, "PY-SCA-002")
    assert sorted(f.file for f in got) == ["requirements.txt", "svc/requirements.txt"]


@pytest.mark.parametrize("line", ["demo==1.*", "demo~=1.0", "demo==1.0,==2.0", "demo>=1,<2", "demo"])
def test_not_a_pin(tmp_path, line):
    assert one(tmp_path, {"requirements.txt": line + "\n"}, "PY-SCA-002")


@pytest.mark.parametrize("files", [
    {"requirements.txt": "demo==1.0" + H + "\nDjango===4.2.1" + H + "\n"},
    {"pyproject.toml": poetry('python = "^3.11"\ndjango = "^4.2"\ndemo = "*"'),
     "poetry.lock": lock(("django", "4.2.1"), ("demo", "1.0"))},
    {"pyproject.toml": '[project]\nname = "a"\ndependencies = ["demo>=1"]\n',
     "uv.lock": 'version = 1\n[[package]]\nname = "a"\nversion = "1"\nsource = { editable = "." }\n'
                '[[package]]\nname = "demo"\nversion = "1.2"\nsource = { registry = "https://pypi.org/simple" }\n'},
    {"pyproject.toml": '[project]\nname = "a"\ndependencies = ["demo>=1"]\n',
     "pdm.lock": '[metadata]\nlock_version = "4.4"\n[[package]]\nname = "demo"\nversion = "1.2"\n'},
    {"Pipfile": '[[source]]\nurl = "https://pypi.org/simple"\nname = "pypi"\n[packages]\ndjango = "*"\n',
     "Pipfile.lock": '{"_meta": {"pipfile-spec": 6, "sources": [{"url": "https://pypi.org/simple"}]}, '
                     '"default": {"django": {"version": "==4.2.1", "hashes": ["sha256:aa"]}}}'},
    {"requirements.in": "django>=4\ndemo\n", "requirements.txt": "django==4.2.1\ndemo==1.0\nsqlparse==0.5\n"},
    {"requirements/base.in": "demo\n", "requirements/base.txt": "demo==1.0\n"},
], ids=["hashed", "poetry", "uv", "pdm", "pipenv", "pip-compile", "pip-compile-dir"])
def test_lock_or_exact_pins_are_clean(tmp_path, files):
    assert scan(tmp_path, files) == []


def test_uv_workspace_member_is_not_unpinned(tmp_path):
    files = {"pyproject.toml": '[project]\nname = "a"\ndependencies = ["member", "demo>=1"]\n'
                               '[tool.uv.workspace]\nmembers = ["member"]\n[tool.uv.sources]\n'
                               'member = { workspace = true }\n',
             "member/pyproject.toml": '[project]\nname = "member"\ndependencies = []\n',
             "uv.lock": 'version = 1\n[[package]]\nname = "demo"\nversion = "1.2"\n'}
    assert scan(tmp_path, files) == []


def test_stale_lock_does_not_cover(tmp_path):
    f = one(tmp_path, {"pyproject.toml": poetry('demo = "^2"'), "poetry.lock": lock(("demo", "1.0"))}, "PY-SCA-002")
    assert f.file == "pyproject.toml"


def test_constraint_pins_and_settings(tmp_path):
    files = {"requirements.txt": "-c constraints.txt\ndemo>=1\n", "constraints.txt": "demo==1.5\nother>=1\n"}
    assert scan(tmp_path / "a", files, "PY-SCA-002") == []
    files["constraints.txt"] = "demo==0.5\n"                       # does not satisfy the requirement
    assert one(tmp_path / "b", files, "PY-SCA-002").file == "requirements.txt"
    files = {"requirements.txt": "demo>=1\n", "constraints.txt": "demo==1.5\n"}      # not included
    assert one(tmp_path / "c", files, "PY-SCA-002").file == "requirements.txt"
    toml = ('[project]\nname = "a"\ndependencies = ["demo==1.0"]\n'
            '[tool.poetry.dependencies]\ndemo = { allow-prereleases = true }\n')
    assert scan(tmp_path / "d", {"pyproject.toml": toml}, "PY-SCA-002") == []
    toml = '[project]\nname = "a"\n[tool.poetry.dependencies]\ndemo = { allow-prereleases = true }\n'
    assert one(tmp_path / "e", {"pyproject.toml": toml}, "PY-SCA-002")


def test_dev_and_build_requirements_are_not_unpinned(tmp_path):
    files = {"requirements-dev.txt": "demo\n", "pyproject.toml": '[build-system]\nrequires = ["setuptools"]\n'}
    assert scan(tmp_path, files) == []


@pytest.mark.parametrize("files", [
    {"pyproject.toml": LIBRARY},
    {"setup.py": "from setuptools import setup\nsetup(name='demo', install_requires=['requests>=2'])\n"},
    {"setup.cfg": "[metadata]\nname = demo\n[options]\ninstall_requires =\n    requests>=2\n",
     "setup.py": "from setuptools import setup\nsetup()\n"},
])
def test_library_is_review_low(tmp_path, files):
    got = scan(tmp_path, files)
    assert sorted(f.check_id for f in got) == ["PY-SCA-002", "PY-SCA-005"]
    for f in got:
        assert (f.severity, f.confidence) == ("low", "REVIEW")
        assert "library" in f.description


@pytest.mark.parametrize("extra", [
    {"manage.py": "\n"}, {"Dockerfile": "FROM python:3.12\n"}, {"Procfile": "web: gunicorn a\n"},
    {"app.dockerfile": "FROM python:3.12\n"},
])
def test_application_files_beat_library(tmp_path, extra):
    f = one(tmp_path, {"pyproject.toml": LIBRARY, **extra}, "PY-SCA-002")
    assert (f.severity, f.confidence) == ("medium", None)


def test_is_library(tmp_path):
    files = {
        "lib/pyproject.toml": LIBRARY,
        "cli/pyproject.toml": LIBRARY + '[project.scripts]\ndemo = "demo:main"\n',
        "ep/setup.py": "from setuptools import setup\n"
                       "setup(name='d', entry_points={'console_scripts': ['d=d:main']})\n",
        "plug/setup.py": "from setuptools import setup\nsetup(name='d', entry_points={'pytest11': ['d=d']})\n",
        "noname/pyproject.toml": BUILD,
        "nobackend/pyproject.toml": '[project]\nname = "a"\n',
        "bad/setup.py": "def (\n",
    }
    clear_project_cache()
    make_tree(tmp_path, files)
    project = get_project(tmp_path)
    got = {d: hygiene.is_library(project, d) for d in ("lib", "cli", "ep", "plug", "noname", "nobackend", "bad", "")}
    assert got == {"lib": True, "cli": False, "ep": False, "plug": True, "noname": False, "nobackend": False,
                   "bad": False, "": False}


def test_findings_under_test_directories_are_review_low(tmp_path):
    got = scan(tmp_path, {"examples/demo/requirements.txt": "django\n--trusted-host h\n"})
    assert got and all((f.severity, f.confidence) == ("low", "REVIEW") for f in got)


# -- PY-SCA-003 ----------------------------------------------------------------------------------------------------
PIN = "demo==1.0" + H + "\n"


def poetry_source(body):
    return {"pyproject.toml": poetry("", f"[[tool.poetry.source]]\n{body}")}


@pytest.mark.parametrize("files, severity, confidence", [
    ({"requirements.txt": "--extra-index-url https://pypi.example.com/simple\n" + PIN}, "medium", None),
    ({"requirements.txt": "--index-url http://pypi.example.com/simple\n" + PIN}, "medium", None),
    ({"requirements.txt": "--find-links http://pkgs.example.com/\n" + PIN}, "medium", None),
    (poetry_source('name = "p"\nurl = "http://pkgs.example.com/simple"\n'), "medium", None),
    ({"requirements.txt": "--trusted-host pypi.example.com\n" + PIN}, "medium", None),
    ({"requirements.txt": "--trusted-host localhost\n" + PIN}, "medium", None),
    (poetry_source('name = "p"\nurl = "https://e.example.com/s"\npriority = "supplemental"\n'), "medium", None),
    (poetry_source('name = "p"\nurl = "https://e.example.com/s"\nsecondary = true\n'), "medium", None),
    (poetry_source('name = "pypi"\npriority = "primary"\n[[tool.poetry.source]]\nname = "p"\n'
                   'url = "https://e.example.com/s"\npriority = "primary"\n'), "medium", None),
    ({"Pipfile": '[[source]]\nurl = "https://pypi.org/simple"\n[[source]]\nurl = "https://e.example.com/s"\n'},
     "medium", None),
    ({"pyproject.toml": '[[tool.pdm.source]]\nname = "private"\nurl = "https://e.example.com/s"\n'
                        '[[tool.pdm.source]]\nname = "other"\nurl = "https://f.example.com/s"\n'}, "medium", None),
    ({"pyproject.toml": '[[tool.pdm.source]]\nname = "private"\nurl = "https://e.example.com/s"\n'}, "medium", None),
    ({"pyproject.toml": '[[tool.uv.index]]\nurl = "https://e.example.com/s"\n'}, "low", "REVIEW"),
    ({"requirements.txt": "--index-url http://127.0.0.1:8080/simple\n" + PIN}, "low", "REVIEW"),
    ({"requirements.txt": "--find-links http://localhost/pkgs\n" + PIN}, "low", "REVIEW"),
    ({"requirements.txt": "--index-url http://[::1]:80/simple\n" + PIN}, "low", "REVIEW"),
    ({"requirements.txt": "--index-url http://localhost:80@evil.example.com/s\n" + PIN}, "medium", None),
    ({"requirements.txt": "--index-url http://127.example.com/s\n" + PIN}, "medium", None),
], ids=["extra", "http-index", "http-find-links", "http-source", "trusted", "trusted-local", "supplemental",
        "secondary", "two-primary", "pipfile-second", "pdm-second", "pdm-beside-pypi",
        "uv-implicit", "loopback-ip", "localhost",
        "loopback-v6", "userinfo-localhost", "not-loopback"])
def test_index_table(tmp_path, files, severity, confidence):
    f = one(tmp_path, files, "PY-SCA-003")
    assert (f.severity, f.confidence) == (severity, confidence)


@pytest.mark.parametrize("files", [
    {"requirements.txt": "--index-url https://pypi.example.com/simple\n" + PIN},
    {"requirements.txt": "--find-links https://pkgs.example.com/\n" + PIN},
    poetry_source('name = "p"\nurl = "https://e.example.com/s"\n'),
    poetry_source('name = "p"\nurl = "https://e.example.com/s"\npriority = "explicit"\n'),
    {"pyproject.toml": '[[tool.uv.index]]\nurl = "https://e.example.com/s"\nexplicit = true\n'},
    {"pyproject.toml": '[[tool.uv.index]]\nurl = "https://e.example.com/s"\ndefault = true\n'},
    {"pyproject.toml": '[[tool.pdm.source]]\nname = "pypi"\nurl = "https://e.example.com/s"\n'},
    {"Pipfile": '[[source]]\nurl = "https://e.example.com/s"\n'},
], ids=["index-url", "find-links", "poetry-primary", "poetry-explicit", "uv-explicit", "uv-default",
        "pdm-replaces-pypi", "pipfile-one"])
def test_index_clean(tmp_path, files):
    assert scan(tmp_path, files, "PY-SCA-003") == []


def test_index_one_finding_per_manifest(tmp_path):
    text = "".join(f"--extra-index-url https://h{i}.example.com/s\n" for i in range(40))
    f = one(tmp_path, {"requirements.txt": text + "--trusted-host h\n"}, "PY-SCA-003")
    assert len(f.description) < 3000


SECRETS = ["s3cretpw", "tok3nAAA", "tok3nBBB", "p%40ssw0rd", "qs3cret", "sl4shpw", "h4shpw", "br0ken", "s1ngle"]
LEAKY = (
    "--extra-index-url https://bob:s3cretpw@pypi.example.com/simple\n"
    "--index-url http://tok3nAAA@pypi.example.com/simple\n"
    "--find-links https://pkgs.example.com/?token=qs3cret\n"
    "--extra-index-url http://bob:p%40ssw0rd@[half/simple\n"
    "--trusted-host bob:s1ngle@pkgs.example.com\n"
    "--extra-index-url http://bob:12/sl4shpw@pkgs.example.com/simple\n"
    "--extra-index-url http://bob:12#h4shpw@pkgs.example.com/simple\n"
    "--extra-index-url https://us er:br0ken@pkgs.example.com/simple\n"
    "git+https://tok3nBBB@github.com/o/r.git@main#egg=one\n"
    "git+ssh://git:s3cretpw@github.com/o/r.git#egg=two\n"
    "git+https://bob:sl4sh/sl4shpw@github.com/o/r.git#egg=three\n"
    "three @ http://bob:s3cretpw@pkgs.example.com/three.tar.gz?token=qs3cret\n"
    "https://pkgs.example.com/four.tar.gz?token=qs3cret\n"
    "django==1.0\n"
    "unpinned-demo\n"
)


def test_index_credentials_are_redacted(tmp_path, capsys):
    """Review Focus 5: no report format, note or finding field holds a secret from a URL."""
    files = {"requirements.txt": LEAKY,
             "pyproject.toml": poetry('one = { git = "https://tok3nAAA@github.com/o/r.git" }',
                                      '[[tool.poetry.source]]\nname = "p"\n'
                                      'url = "http://bob:s3cretpw@e.example.com/s?token=qs3cret"\n')}
    clear_project_cache()
    results = run_results(tmp_path, files, ["generic"])
    findings = [f for r in results for f in r.findings if f.check_id in IDS]
    assert {"PY-SCA-002", "PY-SCA-003", "PY-SCA-004", "PY-SCA-005"} <= {f.check_id for f in findings}
    described = next(f for f in findings if f.check_id == "PY-SCA-003" and f.file == "requirements.txt")
    assert "https://***@pypi.example.com" in described.description
    out = tmp_path.parent / f"{tmp_path.name}-out"
    out.mkdir()
    report.write_json(results, out / "r.json")
    sarif_report.write_sarif(results, out / "r.sarif")
    report.print_console(results)
    everything = [capsys.readouterr().out, (out / "r.json").read_text(encoding="utf-8"),
                  (out / "r.sarif").read_text(encoding="utf-8"), html_report.render_html(results, tmp_path),
                  *(f"{f.title} {f.description}" for r in results for f in r.findings),
                  *(n for r in results for n in r.notes)]
    for secret in SECRETS:
        for text in everything:
            assert secret not in text, secret


def test_no_report_quotes_setup_py_lines(tmp_path):
    """Another rule's snippet of a setup.py stays, without the lines that hold a URL with credentials."""
    files = {"setup.py": "from setuptools import setup\nimport urllib.request\n"
                         "urllib.request.urlopen('https://u:s3cretpw@h.example.com/x')\n"
                         "setup(name='x', install_requires=['a @ https://u:s3cretpw@h.example.com/a.tar.gz'])\n"}
    clear_project_cache()
    results = run_results(tmp_path, files, ["generic"])
    assert any(f.check_id == "PY-RES-001" for r in results for f in r.findings)
    assert "s3cretpw" not in html_report.render_html(results, tmp_path)
    page = html_report.render_html(results, tmp_path)
    assert "(line not shown: it holds a URL with credentials or a query string)" in page and "finding-snippet" in page


@pytest.mark.parametrize("path, shown", [("app/setup.py", True), ("setup.py", True), pytest.param(
    "app\\setup.py", True, marks=pytest.mark.skipif(os.sep != "\\", reason="a Windows path"))])
def test_setup_py_snippet(tmp_path, path, shown):
    make_tree(tmp_path, {path.replace("\\", "/"): "A = 1\nKEY = 'zz'\nU = 'https://u:s3cretpw@h/x'\n"})
    for rule, has in (("SECRET-005", True), ("PY-SCA-004", False)):
        got = html_report._render_finding_snippet(
            Finding(rule, "low", "t", "d", path, 2), tmp_path, "python")
        assert bool(got) is has and "s3cretpw" not in got and ("KEY" in got) is has


@pytest.mark.parametrize("url, ref, shown", [
    ("https://bob:pw@h.example.com:8/simple?token=x", "", "https://***@h.example.com:8"),
    ("git+https://tok@github.com/o/r.git@main", "main", "git+https://***@github.com"),
    ("git+https://github.com/o/r.git@release/1.0#egg=a", "release/1.0", "git+https://github.com"),
    ("https://${USER}:${PASS}@h.example.com/s", "", "https://***@h.example.com"),
    ("https://h.example.com/t0ken/simple", "", "https://h.example.com"),
    ("https://[::1]:9/x", "", "https://[::1]:9"),
    ("https://h.example.com?q=1", "", "https://h.example.com"),
    ("https://bob:12/pw@h.example.com/", "", ""),
    ("https://bob:pa/ss@h.example.com/", "", ""),
    ("https://tok.en/x@h.example.com/", "", ""),
    ("https://tok.en/x@pkgs.example.com", "", ""),
    ("https://user:p@ss@h.example.com/", "", ""),
    ("https://svc:P@zqmka/2024@nexus.example.com/s", "", ""),
    ("https://svc:P@zqmka#1@nexus.example.com/s", "", ""),
    ("https://svc:P@zqmka?1@nexus.example.com/s", "", ""),
    ("https://svc:P@zqmka\\1@nexus.example.com/s", "", ""),
    ("git+https://svc:P@zqmka/x@nexus.example.com/r.git", "nexus.example.com/r.git", ""),
    ("git+https://svc:P@zqmka/x@nexus:8081/r.git", "nexus:8081/r.git", ""),
    ("https://me@corp.com:77123/rest@host/s", "", ""),
    ("git+https://zqmka.x/zqmkb@pkgs.example.com", "pkgs.example.com", ""),
    ("git+https://zqmka.x/zqmkb@nexus", "nexus", ""),
    ("git+https://zqmka.x/a/b@10.0.0.1", "10.0.0.1", ""),
    ("git+https://github.com/o/r@v1.2", "v1.2", "git+https://github.com"),
    ("https://h.example.com:0/s", "", ""),
    ("https://zqmka zqmkb@h/s", "", ""),
    ("https://h_x.example.com/s", "", ""),
    ("zqmka://h/x", "", ""),
    ("http://[half", "", ""),
    ("git@github.com:o/r.git", "", ""),
    ("not a url", "", ""),
])
def test_safe_url(url, ref, shown):
    assert hygiene.safe_url(url, ref) == shown


@pytest.mark.parametrize("url", [
    "https://a.com/@" + "." * 200_000, "https://a.com/" + "@." * 100_000, "https://" + "a" * 200_000,
    "https://" + "a@" * 100_000, "https://" + "." * 200_000 + "@",
    "git+https://h/r" + "@a" * 100_000,
])
def test_safe_url_is_linear(url):
    started = time.time()
    hygiene.safe_url(url, "a")
    hygiene._loopback(url)
    assert time.time() - started < 1


# -- redaction, generated ------------------------------------------------------------------------------------------
MARKS = ("zqkvxj", "wyjqzk", "xvqjzw")
A, B, C = MARKS
NEXUS = "nexus.example.com"
CREDENTIALS = [
    *(f"https://svc:{A}@{B}{d}{C}@{NEXUS}/simple" for d in ("/", "#", "?", "\\", " ", ";", " #", " ;")),
    f"https://{A}.x/{B}@nexus:8081/s",
    f"https://{A}.x/{B}@pkgs.example.com",
    f"https://me@corp.com:77123/{B}@host/s",
    f"https://{A}:4431/{B}@host/s",
    f"https://{A} {B}@host/s",
    f"https://bob:{A};{B}@host/s",
    f"https://bob:{A};{B};{C}@host/s",
    f"git+https://bob:{A}@{B}/{C}@github.com/o/r.git",
    f"git+https://bob:{A}@{B}/{C}@github.com/o/r.git@main#egg=x",
    f"git+https://{A}@github.com/o/r.git@main",
    f"git+https://{A}.x/{B}@pkgs.example.com",
    f"git+https://{A}.x/{B}@nexus",
    f"http://{A}:{B}@h.example.com/a.tar.gz?token={C}",
    f"{A}://h.example.com/x",
    f"https://bob:p@{A}# -{B} -{C}@h.example.com/o/r.git",
    f"https://{A}\t -{B}@nexus:8081",
    f"https://{A}.x/ -{B}@nexus:8081/s",
    f"https://svc:p@{A}\t{B}://{C}@h.example.com/s",
    f"http://{A};://{B}/{C}@h.example.com/o/r.git",
]
SCHEMELESS = [f"{A}@github.com/o/r.git", f"{A}@github.com/o/r.git#egg=x", f"{A}:{B}@host/s",
              f"git+{A}@github.com:o/r.git"]
WRAPPED = [f"git+https://bob:\n{A}@host/r.git", f"https://{A}\n{B}@host/s", f"https://bob:{A}\n{B}!{C}@host/s"]


def _positions(url):
    # {file: text}, one file for each place a URL can be written
    one_line = "\n" not in url
    literal = "'''" + url + "'''"
    toml = '[project]\nname = "a"\n'
    files = {}
    for i, option in enumerate(("--extra-index-url ", "--index-url ", "--find-links ", "--trusted-host ",
                                "--proxy ", "-e ", "", "x @ ", "-r ")):
        files[f"r{i}/requirements.txt"] = option + url + "\n"
    files["ed/requirements.txt"] = "-e x @ " + url + "\n"
    files["cfg/setup.cfg"] = "[options]\ninstall_requires =\n    x @ " + url.replace("\n", "\n    ") + "\n"
    files["cfg1/setup.cfg"] = "[options]\nsetup_requires = x @ " + url + "\ndependency_links = " + url + "\n"
    files["pep/pyproject.toml"] = toml + f"dependencies = [{literal}]\n"
    files["pepx/pyproject.toml"] = toml + "dependencies = ['''x @ " + url + "''']\n"
    files["sp/setup.py"] = f"from setuptools import setup\nsetup(install_requires=[{'x @ ' + url!r}])\n"
    if one_line:
        files["ps/pyproject.toml"] = poetry("", f"[[tool.poetry.source]]\nname = 'p'\nurl = {literal}\n")
        files["pg/pyproject.toml"] = poetry(f"x = {{ git = {literal} }}")
        files["pu/pyproject.toml"] = poetry(f"django = {{ url = {literal}, rev = 'main' }}")
        files["uv/pyproject.toml"] = toml + f"[[tool.uv.index]]\nurl = {literal}\n"
        files["us/pyproject.toml"] = toml + f"dependencies = ['x']\n[tool.uv.sources]\nx = {{ git = {literal} }}\n"
        files["pdm/pyproject.toml"] = f"[[tool.pdm.source]]\nname = 'p'\nurl = {literal}\n"
        files["pf/Pipfile"] = f"[[source]]\nurl = {literal}\n[packages]\nx = {{ git = {literal} }}\n"
        files["pl/Pipfile.lock"] = json.dumps({"_meta": {"sources": [{"url": url, "verify_ssl": False}]},
                                              "default": {"django": {"git": url, "ref": url}}})
        files["pc/pip.conf"] = f"[global]\nindex-url = {url}\nextra-index-url = {url}\ntrusted-host = {url}\n"
        files["uvt/uv.toml"] = f"index-url = {literal}\n[[index]]\nurl = {literal}\n"
        files["pk/poetry.lock"] = git_lock("django", "main").replace('"https://github.com/o/r.git"', literal)
    return files


def _everything(results, tmp_path, capsys):
    out = tmp_path.parent / f"{tmp_path.name}-out"
    out.mkdir(exist_ok=True)
    report.write_json(results, out / "r.json")
    sarif_report.write_sarif(results, out / "r.sarif")
    report.print_console(results)
    return [capsys.readouterr().out, (out / "r.json").read_text(encoding="utf-8"),
            (out / "r.sarif").read_text(encoding="utf-8"), html_report.render_html(results, tmp_path)]


def test_no_piece_of_a_credential_reaches_any_output(tmp_path, capsys):
    files = {}
    for number, url in enumerate(CREDENTIALS + SCHEMELESS + WRAPPED):
        files.update({f"v{number}/{name}": text for name, text in _positions(url).items()})
    clear_project_cache()
    results = run_results(tmp_path / "p", files, ["generic"])
    assert sum(f.check_id in IDS for r in results for f in r.findings) > 100
    pieces = [(mark, mark[i:i + 4]) for mark in MARKS for i in range(len(mark) - 3)]
    for text in _everything(results, tmp_path, capsys):
        low = text.lower()
        leaked = sorted({piece for mark, piece in pieces if piece in low})
        where = [low[max(low.find(p) - 150, 0):low.find(p) + 40] for p in leaked[:2]]
        assert not leaked, where


@pytest.mark.parametrize("line", [f"{A}@github.com/o/r.git", f"-e {A}@github.com/o/r.git#egg=x"])
def test_url_without_a_scheme_is_still_reported(tmp_path, line):
    f = one(tmp_path, {"requirements.txt": line + "\n"}, "PY-SCA-004")
    assert "a dependency with no name" in f.description and "(URL not shown)" in f.description


def test_import_literal_is_not_printed(tmp_path):
    text = SETUP.format(f"__import__('https://{A}@h/x').urlopen('y')")
    f = one(tmp_path, {"setup.py": text}, "PY-SCA-006")
    assert A not in f.description and "urlopen" in f.description


@pytest.mark.parametrize("files, line", [
    ({"pyproject.toml": '[project]\nname = "a"\n\n[[tool.uv.index]]\n# x\nurl = "http://h.example.com/s"\n'}, 6),
    ({"Pipfile": '[[source]]\nname = "p"\n\nurl = \'http://h.example.com/s\'\n'}, 4),
    ({"pyproject.toml": poetry("", '[[tool.poetry.source]]\nname = "p"\nurl = "http://h.example.com/s"\n')}, 8),
], ids=["uv", "pipfile", "poetry"])
def test_index_line(tmp_path, files, line):
    assert one(tmp_path, files, "PY-SCA-003").line == line


# -- PY-SCA-004 ----------------------------------------------------------------------------------------------------
GIT = "git+https://github.com/o/r.git"


@pytest.mark.parametrize("line, severity, confidence", [
    (f"{GIT}@main", "medium", None),
    (f"{GIT}@v1.2", "medium", None),
    (GIT, "medium", None),
    (f"{GIT}@1234567", "medium", None),
    (f"{GIT}@abc1234", "low", "REVIEW"),
    (f"{GIT}@{SHA[:39]}", "low", "REVIEW"),
    (f"{GIT}@{SHA}0", "medium", None),
    (f"git+git@github.com:o/r.git@main", "medium", None),
    (f"hg+https://h.example.com/r@{SHA}", "low", "REVIEW"),
    ("hg+https://h.example.com/r@default", "medium", None),
    ("svn+https://h.example.com/r@1234", "low", "REVIEW"),
    ("bzr+https://h.example.com/r", "medium", None),
    ("http://h.example.com/a.tar.gz", "medium", None),
    ("http://h.example.com/a.tar.gz#sha256=" + "a" * 64, "medium", None),
    ("http://localhost/a.tar.gz", "low", "REVIEW"),
    ("ftp://h.example.com/a.tar.gz", "medium", None),
    ("https://h.example.com/a.tar.gz", "low", "REVIEW"),
    ("https://h.example.com/a.tar.gz#md5=" + "a" * 32, "low", "REVIEW"),
    ("https://h.example.com/a.tar.gz#sha1=" + "a" * 40, "low", "REVIEW"),
    ("https://h.example.com/a.tar.gz#sha256=abc", "low", "REVIEW"),
])
def test_vcs_refs(tmp_path, line, severity, confidence):
    f = one(tmp_path, {"requirements.txt": line + "\n"}, "PY-SCA-004")
    assert (f.severity, f.confidence, f.line) == (severity, confidence, 1)


@pytest.mark.parametrize("line", [
    f"{GIT}@{SHA}", f"{GIT}@{SHA.upper()}", f"{GIT}@{'a' * 64}", f"demo @ {GIT}@{SHA}#subdirectory=x",
    "https://h.example.com/a.tar.gz#sha256=" + "a" * 64, "https://h.example.com/a.tar.gz#sha512=" + "b" * 128,
    "https://h.example.com/a.whl" + H,
])
def test_immutable_references_are_clean(tmp_path, line):
    assert scan(tmp_path, {"requirements.txt": line + "\n"}, "PY-SCA-004") == []


def test_locked_branch(tmp_path):
    toml = poetry('demo = { git = "https://github.com/o/r.git", branch = "main" }')
    f = one(tmp_path / "a", {"pyproject.toml": toml, "poetry.lock": git_lock("demo", SHA)}, "PY-SCA-004")
    assert (f.severity, f.confidence) == ("low", "REVIEW") and "lockfile" in f.description
    assert one(tmp_path / "b", {"pyproject.toml": toml}, "PY-SCA-004").severity == "medium"
    f = one(tmp_path / "c", {"pyproject.toml": toml, "poetry.lock": git_lock("demo", "main")}, "PY-SCA-004")
    assert f.severity == "medium"
    files = {"requirements.txt": f"demo @ {GIT}@main\n", "poetry.lock": git_lock("demo", SHA)}
    assert one(tmp_path / "d", files, "PY-SCA-004").severity == "medium"      # pip does not use that lock


# -- PY-SCA-005 ----------------------------------------------------------------------------------------------------
def test_no_lock_no_hashes(tmp_path):
    f = one(tmp_path / "a", {"requirements.txt": "demo==1.0\n"}, "PY-SCA-005")
    assert (f.file, f.severity, f.confidence) == ("requirements.txt", "low", None)
    mixed = {"requirements.txt": "demo==1.0" + H + "\nother==1.0\n"}
    assert one(tmp_path / "b", mixed, "PY-SCA-005")
    files = {"requirements.txt": "demo==1.0\n", "requirements-prod.txt": "other==1.0\n"}
    assert len(scan(tmp_path / "c", files, "PY-SCA-005")) == 1                     # one per directory
    files = {"a/requirements.txt": "demo==1.0\n", "b/requirements.txt": "demo==1.0\n"}
    assert len(scan(tmp_path / "d", files, "PY-SCA-005")) == 2
    base = {"requirements.txt": "-r requirements/base.txt\nx==1" + H + "\n",
            "requirements/base.txt": "demo==1.0\n"}
    assert len(scan(tmp_path / "e", base, "PY-SCA-005")) == 1
    covered = {"pyproject.toml": '[project]\nname = "a"\ndependencies = ["demo==1.0"]\n',
               "requirements.txt": "demo==1.0" + H + "\n"}
    assert scan(tmp_path / "f", covered, "PY-SCA-005") == []
    assert scan(tmp_path / "g", {"requirements.txt": "\n"}, "PY-SCA-005") == []


def test_nested_projects_and_locks(tmp_path):
    files = {"pyproject.toml": poetry('demo = "^1"'), "poetry.lock": lock(("demo", "1.0")),
             "member/requirements.txt": "demo==1.0\n", "other/requirements.txt": "zzz==1.0\n"}
    assert [f.file for f in scan(tmp_path, files, "PY-SCA-005")] == ["other/requirements.txt"]


@pytest.mark.parametrize("files", [
    {"poetry.lock": "not [ toml", "pyproject.toml": poetry('demo = "==1.0"')},
    {"pylock.toml": 'lock-version = "1.0"\n', "requirements.txt": "demo==1.0\n"},
])
def test_unreadable_lock_is_not_a_lock(tmp_path, files):
    f = one(tmp_path, files, "PY-SCA-005")
    assert (f.severity, f.confidence) == ("low", "REVIEW") and "could not be read" in f.description


# -- PY-SCA-006 ----------------------------------------------------------------------------------------------------
SETUP = "from setuptools import setup\n{}\nsetup(name='demo')\n"


@pytest.mark.parametrize("body", [
    "import os\nos.system('curl x | sh')",
    "import os as o\no.popen('id')",
    "from os import system as s\ns('id')",
    "import subprocess as sp\nsp.check_call(['x'])",
    "from subprocess import *\ncheck_output(['x'])",
    "from urllib.request import urlopen\nurlopen('http://x')",
    "import urllib.request\nurllib.request.urlretrieve('http://x', 'y')",
    "import requests\nrequests.get('http://x')",
    "import httpx as h\nh.post('http://x')",
    "import os\ndef a():\n    b()\ndef b():\n    os.system('x')\na()",
    "import os\ndef a(n=0):\n    a()\n    os.system('x')\na()",
    "import os\nif X:\n    os.system('x')",
    "import os\ntry:\n    pass\nexcept Exception:\n    os.system('x')",
    "import os\nif __name__ == '__main__':\n    os.system('x')",
    "import os\nclass C:\n    os.system('x')",
    "import os\n@os.system('x')\ndef f():\n    pass",
    "import os\ndef f(v=os.system('x')):\n    pass",
    "import os\ndef f():\n    os.system('x')\natexit.register(f)",
    "import os\nclass H:\n    def go(self):\n        os.system('x')\nH().go()",
    "import subprocess\nrun = subprocess.check_call\nrun(['x'])",
    "__import__('os').system('x')",
    "import os\ndef f():\n    def g():\n        os.system('x')\n    g()\nf()",
])
def test_setup_py_install_time_code(tmp_path, body):
    f = one(tmp_path, {"setup.py": SETUP.format(body)}, "PY-SCA-006")
    assert (f.file, f.severity, f.confidence) == ("setup.py", "medium", None)


def test_setup_py_helper_in_another_module(tmp_path):
    files = {"setup.py": SETUP.format("from helpers import fetch\nfetch()"),
             "helpers.py": "import os\ndef fetch():\n    os.system('x')\n"}
    assert one(tmp_path, files, "PY-SCA-006").severity == "medium"


@pytest.mark.parametrize("body", [
    "import os\ndef unused():\n    os.system('x')",
    "import os\nimport subprocess\nHERE = os.path.dirname(__file__)\nE = subprocess.CalledProcessError",
    "import re\nV = re.compile('x')\nexec('V = 1')",
    "class C:\n    def run(self):\n        import os\n        os.system('x')",
])
def test_setup_py_clean(tmp_path, body):
    assert scan(tmp_path, {"setup.py": SETUP.format(body)}, "PY-SCA-006") == []


@pytest.mark.parametrize("text", [
    "from setuptools import setup\nsetup(name='d', cmdclass={'build': Build})\n",
    "from setuptools import setup\nfrom x import B\nkw = {'cmdclass': {'build': B}}\nsetup(**kw)\n",
    "from setuptools import setup\nexec(open('v.py').read())\nsetup(name='d')\n",
    "from setuptools import setup\neval(compile(SRC, 'f', 'exec'))\nsetup(name='d')\n",
    "print 'python 2'\n",
])
def test_setup_py_review(tmp_path, text):
    f = one(tmp_path, {"setup.py": text}, "PY-SCA-006")
    assert (f.severity, f.confidence) == ("low", "REVIEW")


def test_cmdclass_that_runs_a_command_is_medium(tmp_path):
    text = ("import subprocess\nfrom setuptools import setup\nfrom setuptools.command.build import build\n"
            "class B(build):\n    def run(self):\n        subprocess.check_call(['make'])\n"
            "setup(name='d', cmdclass={'build': B})\n")
    assert one(tmp_path, {"setup.py": text}, "PY-SCA-006").severity == "medium"


@pytest.mark.parametrize("files", [
    {"setup.py": SETUP.format("import helpers"), "helpers.py": "import os\nos.system('x')\n"},
    {"setup.py": SETUP.format("from pkg import __version__"),
     "pkg/__init__.py": "from .fetch import x\n__version__ = '1'\n",
     "pkg/fetch.py": "import os\nx = os.system('x')\n"},
])
def test_setup_py_imported_module_body_runs(tmp_path, files):
    assert one(tmp_path, files, "PY-SCA-006").severity == "medium"


def test_setup_module_inside_a_package_is_not_a_packaging_script(tmp_path):
    files = {"pkg/__init__.py": "", "pkg/setup.py": "import os\nos.system('x')\n"}
    assert scan(tmp_path, files, "PY-SCA-006") == []


def test_setup_py_long_call_chain(tmp_path):
    body = "import os\n" + "".join(f"def f{i}():\n    f{i + 1}()\n" for i in range(3000))
    body += "def f3000():\n    os.system('x')\nf0()"
    assert one(tmp_path, {"setup.py": SETUP.format(body)}, "PY-SCA-006")


# -- together ------------------------------------------------------------------------------------------------------
def test_each_id_fires_once_with_three_frameworks(tmp_path):
    files = {"requirements.txt": "--trusted-host h\nflask\ndjango\nfastapi\n" + GIT + "@main\n",
             "setup.py": "import os\nfrom setuptools import setup\nos.system('x')\nsetup()\n",
             "app.py": "from flask import Flask\nfrom fastapi import FastAPI\nimport django\n"}
    results = run_results(tmp_path, files, ["flask", "fastapi", "django"])
    got = [f.check_id for r in results for f in r.findings if f.check_id in IDS]
    assert sorted(got) == list(IDS)
    assert not any("failed and were skipped" in n for r in results for n in r.notes)


def test_rules_are_linear(tmp_path):
    files = {"requirements.txt": "-c c.txt\n" + "".join(f"demo{i}>=1\ndemo\n--extra-index-url http://h{i}/s\n"
                                                        f"git+https://h/r{i}@main\n" for i in range(3000)),
             "c.txt": "demo==0.1\n" * 20000}
    started = time.time()
    assert len(scan(tmp_path, files)) == 4
    assert time.time() - started < 30


# -- index settings in pip and uv configuration files --------------------------------------------------------------
@pytest.mark.parametrize("name, text, severity, line", [
    ("pip.conf", "[global]\nextra-index-url = https://e.example.com/s\n", "medium", 2),
    ("pip.ini", "[global]\ntrusted-host = e.example.com\n", "medium", 2),
    (".pip/pip.conf", "[install]\nindex_url = http://e.example.com/s\n", "medium", 2),
    ("pip.conf", "[global]\nfind-links =\n    https://a.example.com/s\n    http://b.example.com/s\n", "medium", 4),
    ("uv.toml", "[[index]]\nurl = 'https://e.example.com/s'\n", "low", 2),
    ("uv.toml", "extra-index-url = ['https://e.example.com/s']\n", "medium", 1),
    ("uv.toml", "index-url = 'http://e.example.com/s'\n", "medium", 1),
])
def test_index_config_files(tmp_path, name, text, severity, line):
    f = one(tmp_path, {name: text, "requirements.txt": PIN}, "PY-SCA-003")
    assert (f.file, f.severity, f.line) == (name, severity, line)


@pytest.mark.parametrize("name, text", [
    ("pip.conf", "[global]\nindex-url = https://e.example.com/s\ntimeout = 60\n"),
    ("uv.toml", "index-url = 'https://e.example.com/s'\n"),
])
def test_index_config_file_is_no_manifest(tmp_path, name, text):
    assert scan(tmp_path, {name: text}) == []
    assert not manifests.has_manifest(tmp_path)


@pytest.mark.parametrize("name, text", [("pip.conf", "nonsense\n"), ("uv.toml", "[x\n")])
def test_unreadable_config_file_is_reported(tmp_path, name, text):
    got = run(tmp_path, {name: text, "requirements.txt": PIN}, "generic")
    assert [f.file for f in got if f.check_id == "PY-SCA-001" and "not fully read" in f.title] == [name]


# -- uv sources ----------------------------------------------------------------------------------------------------
def uv(source, name="demo"):
    return (f'[project]\nname = "a"\nversion = "1"\ndependencies = ["{name}"]\n[tool.uv.sources]\n'
            f"{name} = {source}\n")


REPO = "https://github.com/o/r.git"


@pytest.mark.parametrize("source, severity, confidence", [
    (f'{{ git = "{REPO}", branch = "main" }}', "medium", None),
    (f'{{ git = "{REPO}", tag = "v1.0" }}', "medium", None),
    (f'{{ git = "{REPO}" }}', "medium", None),
    (f'{{ git = "{REPO}", tag = "{SHA}" }}', "medium", None),
    (f'{{ git = "{REPO}", branch = "{SHA}" }}', "medium", None),
    (f'{{ git = "{REPO}", rev = "abc1234" }}', "low", "REVIEW"),
    ('{ url = "http://h.example.com/demo.tar.gz" }', "medium", None),
    ('{ url = "https://h.example.com/demo.tar.gz" }', "low", "REVIEW"),
    (f'[{{ git = "{REPO}", rev = "{SHA}", marker = "sys_platform == \'linux\'" }}, '
     f'{{ git = "{REPO}", branch = "main", marker = "sys_platform != \'linux\'" }}]', "medium", None),
])
def test_uv_source_reference(tmp_path, source, severity, confidence):
    f = one(tmp_path, {"pyproject.toml": uv(source)}, "PY-SCA-004")
    assert (f.severity, f.confidence) == (severity, confidence)


@pytest.mark.parametrize("source", [
    f'{{ git = "{REPO}", rev = "{SHA}" }}', '{ path = "lib" }', '{ workspace = true }', '{ index = "internal" }',
])
def test_uv_source_that_needs_no_reference_finding(tmp_path, source):
    files = {"pyproject.toml": uv(source), "lib/pyproject.toml": '[project]\nname = "demo"\n'}
    assert scan(tmp_path, files, "PY-SCA-004") == []
    if "index" not in source:
        assert scan(tmp_path, files, "PY-SCA-002") == []


def test_uv_source_locked_branch(tmp_path):
    files = {"pyproject.toml": uv(f'{{ git = "{REPO}", branch = "main" }}'),
             "uv.lock": f'version = 1\n[[package]]\nname = "demo"\nversion = "1.0"\n'
                        f'source = {{ git = "{REPO}?branch=main#{SHA}" }}\n'}
    f = one(tmp_path, files, "PY-SCA-004")
    assert (f.severity, f.confidence) == ("low", "REVIEW")


@pytest.mark.parametrize("source", [f'{{ git = "{REPO}" }}', '{ url = "https://h.example.com/d.tar.gz" }'])
def test_uv_source_is_not_checked_against_advisories_as_clean(tmp_path, source):
    got = [f for f in run(tmp_path, {"pyproject.toml": uv(source, "django")}, "generic")
           if f.check_id == "PY-SCA-001"]
    assert sorted(f.title for f in got) == ["Dependencies not fully read: pyproject.toml",
                                            "Dependency cannot be checked: django"]


@pytest.mark.parametrize("source", ['{ registry = "x" }', '{ git = 1 }', '"x"', '{ git = "u", path = "p" }'])
def test_uv_source_of_unknown_shape_is_unread(tmp_path, source):
    got = run(tmp_path, {"pyproject.toml": uv(source)}, "generic")
    assert any(f.check_id == "PY-SCA-001" and "uv source" in f.description for f in got)


# -- local members -------------------------------------------------------------------------------------------------
def member(name):
    return f'[project]\nname = "{name}"\nversion = "1"\n'


@pytest.mark.parametrize("files", [
    {"services/redis/pyproject.toml": member("redis"), "services/api/requirements.txt": "redis\n",
     "poetry.lock": lock(("demo", "1.0"))},
    {"examples/x/pyproject.toml": member("requests"), "requirements.txt": "requests\n"},
    {"pyproject.toml": member("a") + '[tool.uv.workspace]\nmembers = ["packages/*"]\n',
     "other/requests/pyproject.toml": member("requests"), "requirements.txt": "requests\n"},
], ids=["sibling-service", "example", "not-a-member"])
def test_a_same_named_project_hides_nothing(tmp_path, files):
    assert "requirements.txt" in " ".join(f.file for f in scan(tmp_path, files, "PY-SCA-002"))


@pytest.mark.parametrize("files", [
    {"pyproject.toml": '[project]\nname = "a"\ndependencies = ["member"]\n'
                       '[tool.uv.workspace]\nmembers = ["packages/*"]\n',
     "packages/m/pyproject.toml": member("member")},
    {"pyproject.toml": '[project]\nname = "a"\ndependencies = ["member"]\n',
     "uv.lock": 'version = 1\n[[package]]\nname = "member"\nversion = "1"\nsource = { editable = "member" }\n'},
    {"pyproject.toml": poetry('member = { path = "member" }',
                              '[project]\nname = "demo-app"\ndependencies = ["member"]\n'),
     "member/pyproject.toml": member("member")},
    {"requirements.txt": "-e ./member\nmember\n", "member/pyproject.toml": member("member")},
], ids=["workspace-members", "lock-marks-local", "poetry-path", "requirements-path"])
def test_real_local_members_are_not_unpinned(tmp_path, files):
    assert scan(tmp_path, files, "PY-SCA-002") == []


# -- covered ranges ------------------------------------------------------------------------------------------------
RANGES = '[project]\nname = "a"\ndependencies = ["demo>=1", "other<3"]\n'
BOTH = "demo==1.5\nother==2.0\nsqlparse==0.5\n"


@pytest.mark.parametrize("files", [
    {"pyproject.toml": RANGES, "requirements.txt": BOTH},
    {"pyproject.toml": RANGES, "requirements-prod.txt": "-r pins.txt\n", "pins.txt": BOTH},
    {"setup.py": "from setuptools import setup\nsetup(install_requires=['demo>=1'])\n", "requirements.txt": BOTH},
    {"setup.cfg": "[options]\ninstall_requires =\n    demo>=1\n", "requirements.txt": BOTH},
], ids=["pyproject", "included", "setup-py", "setup-cfg"])
def test_ranges_beside_a_pinned_requirements_file_are_covered(tmp_path, files):
    assert scan(tmp_path, files, "PY-SCA-002") == []


@pytest.mark.parametrize("files", [
    {"pyproject.toml": RANGES, "requirements.txt": "demo==1.5\n"},
    {"pyproject.toml": RANGES, "requirements.txt": "demo==0.5\nother==2.0\n"},
    {"pyproject.toml": RANGES, "deploy/requirements.txt": BOTH},
    {"pyproject.toml": RANGES, "constraints.txt": BOTH},
    {"pyproject.toml": RANGES, "requirements-dev.txt": BOTH},
], ids=["one-missing", "does-not-satisfy", "other-directory", "constraints", "dev"])
def test_ranges_not_covered_by_a_requirements_file(tmp_path, files):
    assert "pyproject.toml" in [f.file for f in scan(tmp_path, files, "PY-SCA-002")]


def test_split_marker_lock_covers_both_ranges(tmp_path):
    files = {"pyproject.toml": '[project]\nname = "a"\ndependencies = ["demo<2; python_version<\'3.12\'", '
                               '"demo>=2; python_version>=\'3.12\'"]\n',
             "uv.lock": 'version = 1\n' + lock(("demo", "1.26.4"), ("demo", "2.1.0"))}
    assert scan(tmp_path / "a", files, "PY-SCA-002") == []
    files["uv.lock"] = 'version = 1\n' + lock(("demo", "3.0"))
    assert one(tmp_path / "b", files, "PY-SCA-002")


def test_layered_pip_compile(tmp_path):
    files = {"requirements.in": "-r base.in\nextra\n", "base.in": "-r deeper.in\ndjango>=4\n", "deeper.in": "demo\n",
             "requirements.txt": "django==4.2.1\nextra==1.0\ndemo==1.0\n"}
    assert scan(tmp_path / "a", files, "PY-SCA-002") == []
    files["requirements.txt"] = "django==4.2.1\nextra==1.0\n"          # deeper.in's name is not pinned
    assert {f.file for f in scan(tmp_path / "b", files, "PY-SCA-002")} >= {"deeper.in"}


# -- PY-SCA-006 names ----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("body", [
    "requests = {}\nrequests.get('b')",
    "def urlopen(x):\n    return x\nurlopen('a')",
    "httpx = ['a']\nhttpx.get(0)",
])
def test_a_local_of_that_name_is_not_the_library(tmp_path, body):
    assert scan(tmp_path, {"setup.py": SETUP.format(body)}, "PY-SCA-006") == []


@pytest.mark.parametrize("body", [
    "import requests\nif X:\n    requests = {}\nrequests.get('b')",
    "from urllib.request import urlopen\ndef urlopen(x):\n    return x\nurlopen('a')",
    "requests = __import__('requests')\nrequests.get('b')",
    "def f(requests):\n    requests.get('b')\nf(x)",
    "requests.get('b')",
])
def test_a_name_that_cannot_be_told_is_review(tmp_path, body):
    f = one(tmp_path, {"setup.py": SETUP.format(body)}, "PY-SCA-006")
    assert (f.severity, f.confidence) == ("low", "REVIEW")


def test_console_scripts_entry_point_is_an_application(tmp_path):
    f = one(tmp_path, {"pyproject.toml": LIBRARY + '[project.entry-points.console_scripts]\nd = "d:main"\n'},
            "PY-SCA-002")
    assert (f.severity, f.confidence) == ("medium", None)


def test_followed_names_are_linear(tmp_path):
    body = "def a():\n    pass\n" * 8000 + "a\n" * 8000
    started = time.time()
    assert scan(tmp_path, {"setup.py": SETUP.format(body)}, "PY-SCA-006") == []
    assert time.time() - started < 8



def test_uv_source_of_an_undeclared_name(tmp_path):
    source = '[tool.uv.sources]\ndemo = { git = "https://github.com/o/r.git" }\n'
    assert scan(tmp_path / "a", {"pyproject.toml": source}, "PY-SCA-004") == []
    files = {"pyproject.toml": '[tool.uv.workspace]\nmembers = ["m"]\n' + source}
    assert one(tmp_path / "b", files, "PY-SCA-004").severity == "medium"


# -- names that are not package names ------------------------------------------------------------------------------
MARKED_NAMES = (
    f"mylib @ git+https://bob:{A}@host.example.com/o/r.git",
    f"{A}@host.example.com/o/r.git",
    f"https://bob:{A}@host.example.com/s",
    f"{A}@github.com://o/r.git",
    f"https://bob:p#egg={A}@host.example.com/r.git",
    f"git+https://bob:p#egg={A}@host.example.com/r.git",
    f"https://bob:p w#egg={A}@host.example.com/r.git",
)


def _named(key):
    # {file: text}: the text in every place where a reader takes a name from, or takes a key
    k, items = json.dumps(key), f"[{json.dumps(key)}]"
    table = f"{k} = {{ git = 'https://h.example.com/o/r.git', branch = 'main' }}\n"
    plain = f"{k} = '1.0'\n"
    return {
        "req/requirements.txt": f"{key}\n{key}==1.0\n-e {key}\n",
        "sp/setup.py": f"from setuptools import setup\nsetup(install_requires={items}, extras_require={{{k}: {items}}})\n",
        "cfg/setup.cfg": f"[options]\ninstall_requires =\n    {key}\n[options.extras_require]\n{key} = {key}\n",
        "pep/pyproject.toml": f'[project]\nname = "a"\ndependencies = {items}\n'
                              f"[project.optional-dependencies]\n{k} = {items}\n[dependency-groups]\n{k} = {items}\n",
        "poe/pyproject.toml": poetry(table, f"[tool.poetry.group.{k}.dependencies]\n{plain}"),
        "pdm/pyproject.toml": f"[tool.pdm.dev-dependencies]\n{k} = {items}\n",
        "hat/pyproject.toml": f"[tool.hatch.envs.{k}]\ndependencies = {items}\n",
        "uv/pyproject.toml": f'[project]\nname = "a"\ndependencies = []\n[tool.uv.workspace]\nmembers = ["m/*"]\n'
                             f"[tool.uv.sources]\n{table}",
        "pf/Pipfile": f"[packages]\n{table}[dev-packages]\n{plain}[{k}]\n{plain}",
        "pfl/Pipfile.lock": json.dumps({"_meta": {}, "default": {key: {"version": "==1.0"}},
                                        "develop": {key: {"git": "https://h.example.com/r.git", "ref": "main"}}}),
        "pk/poetry.lock": git_lock(key, "main").replace(f'"{key}"', k),
        "ul/uv.lock": f"version = 1\n[[package]]\nname = {k}\nversion = '1.0'\n",
        "pl/pdm.lock": f"[metadata]\nlock_version = '4.4'\n[[package]]\nname = {k}\nversion = '1.0'\n",
        "pc/pip.conf": f"[global]\n{key} = x\n[{key}]\nindex-url = http://h.example.com/s\n",
        "ut/uv.toml": f"{k} = 'x'\n[[index]]\nname = {k}\nurl = 'http://h.example.com/s'\n",
    }


def test_no_reader_takes_a_url_for_a_name(tmp_path, capsys):
    files = {}
    for number, key in enumerate(MARKED_NAMES):
        files.update({f"v{number}/{name}": text for name, text in _named(key).items()})
    clear_project_cache()
    results = run_results(tmp_path / "p", files, ["generic"])
    got = manifests.read_inventory(get_project(tmp_path / "p"))
    assert all(not e.name or manifests.valid_package_name(e.name) for e in [*got.requirements, *got.locked])
    pieces = [A[i:i + 4] for i in range(len(A) - 3)]
    for text in _everything(results, tmp_path, capsys):
        low = text.lower()
        leaked = [p for p in pieces if p in low]
        assert not leaked, low[max(low.find(leaked[0]) - 150, 0):low.find(leaked[0]) + 40]


@pytest.mark.parametrize("kind", [manifests.Requirement, manifests.Locked])
def test_an_entry_cannot_be_built_with_an_invalid_name(kind):
    for bad in ("x@h/r", "a b", "https://h", "-x", "x-"):
        got = kind(bad, "", "f", 1)
        assert got.name == "" and got.unnamed
    assert kind("a-b", "", "f", 1).name == "a-b"


def test_pip_conf_with_many_items_is_linear(tmp_path):
    text = "[global]\nfind-links =\n" + "".join(f"  {i:x}g\n" for i in range(16 ** 4, 16 ** 4 + 180_000))
    make_tree(tmp_path, {"pip.conf": text})
    assert (tmp_path / "pip.conf").stat().st_size < manifests.MAX_BYTES
    started = time.time()
    got = manifests.read_inventory(get_project(tmp_path))
    assert time.time() - started < 30
    assert len(got.indexes) == 180_000 and got.indexes[-1].line == len(got.indexes) + 2


@pytest.mark.parametrize("files", [
    {"pip.conf": f"[global]\nextra-index-url = https://{A} @ host.example.com/s\n"},
    {"requirements.txt": f"--extra-index-url https://{A} @ host.example.com/s\n"},
    {"requirements.txt": f"{A}@host.com://o/r.git\n"},
    {"requirements.txt": f"https://bob:p#egg={A}@host.example.com/r.git\n"},
    {"requirements.txt": f"x @ https://{A}/\n{B}@host.example.com/r.git\n"},
    {"requirements.txt": f"x @ https://{A}\nmiddle\n{B}@host.example.com/r.git\n"},
    {"requirements.txt": f"x @ https://{A}/\x0bmiddle\u2028{B}@host.example.com/r.git\n"},
    {"requirements.txt": f"--index-url https://{A}/\n{B}@host.example.com/s\n"},
], ids=["conf-at", "req-at", "scheme", "egg", "slash", "three", "separators", "index"])
def test_reviewers_leftover_shapes(tmp_path, files):
    got = scan(tmp_path, files)
    assert got
    assert not [f.description for f in got if A in f.title + f.description]


# -- warnings quote source lines -----------------------------------------------------------------------------------
def test_python_warnings_do_not_print_source(tmp_path):
    body = (f"from setuptools import setup\nW = 'https://bob:{A}\\d{B}@host.example.com/s'\n"
            "x: 'int\\d' = 1\nsetup(name='a', install_requires=['django'])\n")
    make_tree(tmp_path, {"setup.py": body})
    tool = Path(__file__).resolve().parents[1] / "main.py"
    done = subprocess.run([sys.executable, "-B", str(tool), "."], cwd=tmp_path, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    assert "PY-SCA-002" in done.stdout
    for mark in (A, B):
        assert mark not in done.stdout.lower() and mark not in done.stderr.lower()


# -- setup.py lines in the HTML report -----------------------------------------------------------------------------
@pytest.mark.parametrize("line, hidden", [
    ("U = 'https://h.example.com/s?k=zqmka'", True),
    ("U = 'https://h.example.com/s?zqmka'", True),
    ("U = 'https://u:zqmka@h.example.com/x'", True),
    ("U = 'https://h.example.com/s'  # zqmka", True),          # a path can hold a token
    ("U = 'https://h.example.com'  # zqmka", False),
    ("U = 'zqmka?x@y'", False),
])
def test_setup_py_url_lines(tmp_path, line, hidden):
    make_tree(tmp_path, {"setup.py": f"A = 1\n{line}\n"})
    got = html_report._render_finding_snippet(Finding("SECRET-005", "low", "t", "d", "setup.py", 2), tmp_path,
                                              "python")
    assert got and ("zqmka" in got) is not hidden
    assert ("(line not shown: it holds a URL with credentials or a query string)" in got) is hidden


# -- long attribute chains -----------------------------------------------------------------------------------------
def _longest_chain(template):
    low, high = 1, 1_000_000
    while low < high:
        middle = (low + high + 1) // 2
        try:
            ast.parse(template.format("a." * middle + "a"))
            low = middle
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            high = middle - 1
    return low


@pytest.mark.parametrize("template", [
    "import os\nx = os.{}\n", "x = unbound.{}\n", "import os\nos.{}()\n", "import os\nos.{} = 1\n",
    "x = __import__('os').{}\n",
], ids=["os", "unbound", "call", "store", "import"])
def test_longest_attribute_chain_is_linear(tmp_path, template):
    n = _longest_chain(template) * 9 // 10       # the scan parses from a deeper stack than the probe
    assert n > 1000
    make_tree(tmp_path, {"setup.py": SETUP.format(template.format("a." * n + "a"))})
    clear_project_cache()
    project = get_project(tmp_path)
    assert not project.unparsed and list(project.iter_modules(include_tests=True))
    started = time.time()
    got = hygiene.install_time_code(project)
    assert time.time() - started < 5
    assert not [f for f in got if "could not be analyzed" in f.description]


@pytest.mark.parametrize("body", [
    "import os\nos.system.__call__('id')",
    "import os\nos.system" + ".a" * 40 + "('id')",
    "import helpers\nhelpers.fetch.__call__()",
    "from urllib import request\nrequest.urlopen('a')",
])
def test_a_call_inside_a_longer_chain_is_still_found(tmp_path, body):
    files = {"setup.py": SETUP.format(body), "helpers.py": "import os\ndef fetch():\n    os.system('id')\n"}
    assert one(tmp_path, files, "PY-SCA-006").severity == "medium"


# -- a compiled base.in --------------------------------------------------------------------------------------------
PAIR = {"a/requirements.in": "-r ../common/base.in\n", "a/requirements.txt": "django==4.2.1\n",
        "common/base.in": "django>=4\n"}


@pytest.mark.parametrize("extra", [
    {"b/requirements.txt": "-r ../common/base.in\n"},
    {"requirements.txt": "-r common/base.in\n"},
    {"a/requirements-prod.txt": "-r ../common/base.in\n"},
    {"common/requirements-prod.txt": "-r base.in\n"},
    {"b/requirements.in": "-r ../common/base.in\n"},
], ids=["sibling", "root", "prod", "beside", "uncompiled-in"])
def test_an_uncompiled_includer_uncovers_base_in(tmp_path, extra):
    got = scan(tmp_path, {**PAIR, **extra})
    assert [f.severity for f in got if f.check_id == "PY-SCA-002" and f.file == "common/base.in"] == ["medium"]
    assert [f for f in got if f.check_id == "PY-SCA-005" and f.file == "common/base.in"]


def test_base_in_uncovered_through_an_intermediate_and_in_one_directory(tmp_path):
    files = {"a/requirements.in": "-r ../common/mid.in\n", "a/requirements.txt": "django==4.2.1\ndemo==1.0\n",
             "common/mid.in": "-r base.in\ndemo\n", "common/base.in": "django>=4\n",
             "b/requirements.txt": "-r ../common/mid.in\ndemo==1.0\n"}
    assert "common/base.in" in {f.file for f in scan(tmp_path / "a", files, "PY-SCA-002")}
    files = {"requirements.in": "-r base.in\n", "requirements.txt": "django==4.2.1\n", "base.in": "django>=4\n",
             "requirements-prod.txt": "-r base.in\n"}
    got = scan(tmp_path / "b", files)
    assert [f.file for f in got if f.check_id == "PY-SCA-002"] == ["base.in"]
    assert [f for f in got if f.check_id == "PY-SCA-005"]


@pytest.mark.parametrize("extra", [
    {},
    {"b/requirements.in": "-r ../common/base.in\n", "b/requirements.txt": "django==4.2.1\n"},
    {"b/requirements.txt": "-r ../common/base.in\ndjango==4.2.1\n"},
], ids=["one", "two-compiled", "pinned-by-includer"])
def test_base_in_stays_covered(tmp_path, extra):
    assert [f for f in scan(tmp_path, {**PAIR, **extra}) if f.file == "common/base.in"] == []


def test_many_includers_are_linear(tmp_path):
    files = {"requirements.in": "-r base.in\n", "requirements.txt": "demo==1.0\n", "base.in": "demo\n" * 3000}
    files.update({f"d{i}/requirements.txt": "-r ../base.in\ndemo==1.0\n" for i in range(600)})
    clear_project_cache()
    make_tree(tmp_path, files)
    project = get_project(tmp_path)
    manifests.read_inventory(project)
    started = time.time()
    hygiene.unpinned(project)
    hygiene.no_lock_or_hashes(project)
    assert time.time() - started < 20


# -- uv source keys and lfs ----------------------------------------------------------------------------------------
def test_uv_keys_that_are_one_name_are_linear(tmp_path):
    def spelled(i):
        return "a" + "".join("-_."[i // 3 ** k % 3] + "a" for k in range(8))

    keys = "".join(f'"{spelled(i)}" = {{ git = "{REPO}" }}\n' for i in range(2000))
    text = (f'[project]\nname = "p"\ndependencies = [{", ".join([repr(spelled(0))] * 8000)}]\n'
            f"[tool.uv.sources]\n{keys}")
    make_tree(tmp_path, {"pyproject.toml": text})
    project = get_project(tmp_path)
    started = time.time()
    got = manifests.read_inventory(project)
    assert time.time() - started < 10
    assert sum("same package" in u.why for u in got.unread) == 1999
    assert sum(bool(r.url) for r in got.requirements) == 1


@pytest.mark.parametrize("extra", ["lfs = true", "lfs = false", 'subdirectory = "x"', "package = false"])
def test_uv_git_source_with_a_harmless_key_is_judged(tmp_path, extra):
    source = f'{{ git = "{REPO}", branch = "main", {extra} }}'
    assert one(tmp_path, {"pyproject.toml": uv(source)}, "PY-SCA-004").severity == "medium"


@pytest.mark.parametrize("files", [
    {"requirements.txt": f"x @ https://{A}/\n{B}/x@host.example.com/r.git\n"},
    {"setup.cfg": f"[options]\ninstall_requires =\n    x @ https://{A}/\n    {B}/x@host.example.com/r.git\n"},
    {"requirements.txt": f"--extra-index-url https://{A}\n  middle {B}@host.example.com/s\n"},
    {"requirements.txt": f"--trusted-host {A}\u2028{B}@host.example.com\n"},
], ids=["path-rest", "cfg-path-rest", "later-word", "trusted-host"])
def test_wrapped_url_shapes_from_the_probes(tmp_path, files):
    got = scan(tmp_path, files)
    assert got
    assert not [f.description for f in got if A in f.title + f.description]


# -- a pyproject.toml beside its compiled output ---------------------------------------------------------------------
def declare(*deps, extra=""):
    return ('[project]\nname = "demo-app"\nversion = "1"\ndependencies = ['
            + ", ".join(f"'{d}'" for d in deps) + "]\n" + extra)


RANGES = declare("django>=4", "requests")
PINS = "django==4.2.1\nrequests==2.32.3\nsqlparse==0.5.0\n"
HASHED = "django==4.2.1" + H + "\nrequests==2.32.3" + H + "\n"


def pinning(tmp_path, files):
    """rule id -> the files it is reported on, for the two pinning rules."""
    got: dict = {}
    for f in scan(tmp_path, files):
        if f.check_id in ("PY-SCA-002", "PY-SCA-005"):
            got.setdefault(f.check_id, []).append(f.file)
    return got


@pytest.mark.parametrize("files", [
    {"pyproject.toml": RANGES, "requirements.txt": PINS},
    {"pyproject.toml": RANGES, "requirements.txt": HASHED},
    {"pyproject.toml": RANGES, "requirements/main.txt": PINS},
    {"pyproject.toml": RANGES, "requirements/main.txt": HASHED},
    {"pyproject.toml": RANGES, "requirements.d/requirements-main.txt": PINS},
    {"svc/pyproject.toml": RANGES, "svc/requirements/main.txt": PINS},
    {"pyproject.toml": RANGES, "requirements.txt": "-e .\n" + PINS},
    {"pyproject.toml": RANGES, "requirements/main.txt": "-e .\n" + PINS},
    {"pyproject.toml": RANGES, "requirements.txt": PINS, "requirements-dev.txt": "pytest==8.3.0\n" + PINS},
    {"pyproject.toml": RANGES, "requirements/main.txt": PINS, "requirements/dev.txt": "-r main.txt\npytest==8.3.0\n"},
    {"pyproject.toml": RANGES, "requirements.txt": "--index-url https://pypi.org/simple\n# generated\n" + PINS},
    {"pyproject.toml": declare("Django_Demo.x>=1", "uvicorn[standard]>=0.1"),
     "requirements.txt": "django-demo-x==1.2\nuvicorn[standard]==0.30.0\n"},
    {"pyproject.toml": declare("django>=4", 'pywin32>=300; sys_platform == "win32"'),
     "requirements.txt": 'django==4.2.1\npywin32==306 ; sys_platform == "win32"\n'},
    {"pyproject.toml": declare("numpy>=1"),
     "requirements.txt": 'numpy==1.26.4 ; python_version < "3.12"\nnumpy==2.1.0 ; python_version >= "3.12"\n'},
    {"pyproject.toml": declare("django>=4", extra='[dependency-groups]\ndev = ["pytest>=8"]\n'),
     "requirements.txt": "django==4.2.1\n"},
    {"pyproject.toml": RANGES, "requirements.txt": PINS, "requirements/main.txt": "django==3.0.0\n"},
    {"setup.py": "from setuptools import setup\nsetup(name='a', install_requires=['django>=4'])\n",
     "requirements/main.txt": "django==4.2.1\n"},
    {"pyproject.toml": RANGES, "requirements.txt": "".join(
        f'{p} ; python_version >= "3.11" and python_version < "4.0"\n' for p in PINS.split())},
], ids=["beside", "beside-hashed", "dir", "dir-hashed", "dir-d", "subproject", "editable", "editable-dir",
        "dev-file", "dir-dev", "options", "spelling-extras", "marker", "forked-markers",
        "dependency-group", "both-places", "setup-py", "poetry-export"])
def test_a_compiled_output_covers_the_ranges(tmp_path, files):
    assert pinning(tmp_path, files) == {}


@pytest.mark.parametrize("files, named, unnamed", [
    ({"pyproject.toml": RANGES, "requirements/main.txt": "django==3.2.0\nrequests==2.32.3\n"}, "django", "requests"),
    ({"pyproject.toml": RANGES, "requirements.txt": "django==4.2.1\n"}, "requests", "django"),
    ({"pyproject.toml": RANGES, "requirements/main.txt": "django==4.2.1\n"}, "requests", "django"),
    ({"a/pyproject.toml": RANGES, "b/requirements.txt": PINS}, "django", None),
    ({"a/pyproject.toml": RANGES, "b/requirements/main.txt": PINS}, "django", None),
    ({"a/pyproject.toml": RANGES, "requirements/main.txt": PINS}, "django", None),
    ({"a/pyproject.toml": RANGES, "requirements.txt": PINS}, "django", None),
    ({"pyproject.toml": RANGES, "docs/requirements/main.txt": PINS}, "django", None),
    ({"pyproject.toml": RANGES, "requirements.txt": "django==4.2.1\nrequests>=2\n"}, "requests", None),
    ({"pyproject.toml": RANGES, "requirements.txt": PINS + "flask\n"}, "django", None),
    ({"pyproject.toml": RANGES, "requirements/main.txt": "-r more.txt\n" + PINS,
      "requirements/more.txt": "flask>=1\n"}, "django", None),
    ({"pyproject.toml": RANGES, "requirements.txt": PINS + "--no-such-option x\n"}, "django", None),
    ({"pyproject.toml": RANGES, "requirements.txt": PINS + "${EXTRA}\n"}, "django", None),
    ({"pyproject.toml": RANGES, "requirements/main.txt": "-r gone.txt\n" + PINS}, "django", None),
    ({"pyproject.toml": RANGES, "requirements/dev.txt": PINS}, "django", None),
    ({"pyproject.toml": RANGES, "constraints.txt": PINS}, "django", None),
    ({"pyproject.toml": declare("django>=4", extra='[project.optional-dependencies]\nci = ["pytest>=8"]\n'),
      "requirements/main.txt": "django==4.2.1\n", "requirements/dev.txt": "django==4.2.1\npytest==8.3.0\n"},
     "pytest", "django"),
    ({"pyproject.toml": declare("django>=4", "pywin32>=300"),
      "requirements.txt": 'django==4.2.1\npywin32==306 ; sys_platform == "win32"\n'}, "pywin32", "django"),
], ids=["stale", "missing", "missing-dir", "sibling", "sibling-dir", "parent-dir", "parent", "nested", "range",
        "unversioned", "included-range", "unreadable-line", "variable", "missing-include", "dev-only", "constraints",
        "optional-in-dev", "marked-pin"])
def test_what_the_compiled_output_does_not_pin_is_reported(tmp_path, files, named, unnamed):
    got = scan(tmp_path, files)
    (f,) = [f for f in got if f.check_id == "PY-SCA-002" and f.file.endswith("pyproject.toml")]
    listed = f.description.split("version the index serves then: ")[1].split(".")[0]
    assert named in listed and (unnamed is None or unnamed not in listed)
    assert [f for f in got if f.check_id == "PY-SCA-005"]


def test_each_pyproject_is_judged_by_its_own_output(tmp_path):
    files = {"a/pyproject.toml": RANGES, "a/requirements.txt": PINS, "b/pyproject.toml": RANGES,
             "b/requirements/main.txt": "django==4.2.1\n"}
    assert pinning(tmp_path, files) == {"PY-SCA-002": ["b/pyproject.toml"], "PY-SCA-005": ["b/pyproject.toml"]}


def test_a_second_manifest_keeps_its_own_005(tmp_path):
    files = {"pyproject.toml": declare("django>=4"), "requirements.txt": "django==4.2.1\n",
             "setup.py": "from setuptools import setup\nsetup(name='demo-app', install_requires=['django>=5'])\n"}
    got = pinning(tmp_path, files)
    assert got["PY-SCA-002"] == ["setup.py"] and got["PY-SCA-005"]


def test_the_pair_from_requirements_in_is_the_same(tmp_path):
    for n, text in enumerate((PINS, HASHED)):
        assert pinning(tmp_path / f"in{n}", {"requirements.in": "django>=4\nrequests\n", "requirements.txt": text}) \
            == pinning(tmp_path / f"toml{n}", {"pyproject.toml": RANGES, "requirements.txt": text}) == {}


@pytest.mark.parametrize("files", [
    {"pyproject.toml": RANGES, "requirements/main.txt": PINS},
    {"requirements.in": "django>=4\nrequests\n", "requirements.txt": PINS},
], ids=["pyproject", "requirements-in"])
def test_the_note_counts_no_matched_name_as_unbounded(tmp_path, files):
    clear_project_cache()
    make_tree(tmp_path, files)
    (note,) = rules_sca.sca_notes(get_project(tmp_path))
    assert "lower version bound" not in note


def test_the_note_still_counts_the_name_that_is_not_pinned(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"pyproject.toml": RANGES.replace("'django>=4'", "'django'"),
                         "requirements.txt": "requests==2.32.3\n"})
    (note,) = rules_sca.sca_notes(get_project(tmp_path))
    assert "1 dependency has no lower version bound" in note


def test_5000_names_are_linear(tmp_path):
    names = [f"pkg{i}" for i in range(5000)]
    files = {"pyproject.toml": declare(*names), "requirements/main.txt": "".join(f"{n}==1\n" for n in names[1:])}
    files.update({f"requirements/x{i}.txt": f"{names[0]}>=1\n" for i in range(30)})
    clear_project_cache()
    make_tree(tmp_path, files)
    project = get_project(tmp_path)
    manifests.read_inventory(project)
    started = time.time()
    (f,) = hygiene.unpinned(project)[:1]
    hygiene.no_lock_or_hashes(project)
    rules_sca.sca_notes(project)
    assert time.time() - started < 20


def test_a_workspace_member_with_an_at_in_a_url_is_clean_of_false_findings(tmp_path):
    url = f"https://h.example.com/dl/pkg@1.2.3.tar.gz#sha256={'a' * 64}"
    files = {"pyproject.toml": '[project]\nname = "demo-app"\nversion = "1"\n[tool.uv.workspace]\nmembers = ["m"]\n',
             "m/pyproject.toml": f'[project]\nname = "m"\nversion = "1"\ndependencies = ["pkg @ {url}"]\n',
             "uv.lock": 'version = 1\n[[package]]\nname = "pkg"\nversion = "1.2.3"\n'}
    got = run(tmp_path, files, "generic")
    assert [f for f in got if f.check_id in IDS or f.check_id == "PY-SCA-001"] == []


# -- a compiled file for another purpose does not cover what is installed ------------------------------------------
def extras(*names):
    return "[project.optional-dependencies]\n" + "".join(f"{n} = ['pytest>=8']\n" for n in names)


TOOL_PINS = PINS + "pytest==8.3.0\n"


@pytest.mark.parametrize("files", [
    {"pyproject.toml": RANGES, "Dockerfile": "FROM python:3.12\nRUN pip install .\n",
     "requirements/tests.txt": TOOL_PINS, "requirements/docs.txt": TOOL_PINS, "requirements/typing.txt": TOOL_PINS},
    {"pyproject.toml": RANGES, "requirements/tests.in": "pytest\n", "requirements/tests.txt": TOOL_PINS,
     "requirements/docs.in": "pytest\n", "requirements/docs.txt": TOOL_PINS},
    {"pyproject.toml": RANGES, "requirements/tests.txt": "".join(f"{p}{H}\n" for p in TOOL_PINS.split())},
    *[{"pyproject.toml": RANGES, f"requirements/{n}.txt": PINS} for n in (
        "test", "tests", "testing", "ci", "tox", "nox", "build", "typing", "types", "mypy", "lint", "docs", "doc",
        "dev", "windows", "win", "macos", "linux", "lambda", "aws", "bench", "release", "tools", "ci-base",
        "base_linux")],
    *[{"pyproject.toml": RANGES, f"requirements-{n}.txt": PINS} for n in ("tests", "ci", "windows", "lambda")],
    {"pyproject.toml": RANGES, "test-requirements.txt": PINS},
    {"pyproject.toml": RANGES, "requirements/web.txt": PINS, "requirements/worker.txt": PINS},
    {"pyproject.toml": RANGES.replace("demo-app", "docs"), "requirements/docs.txt": PINS},
], ids=lambda files: ",".join(n for n in files if n not in ("pyproject.toml", "Dockerfile"))[:60])
def test_a_file_for_another_purpose_does_not_cover_the_main_set(tmp_path, files):
    got = pinning(tmp_path, files)
    assert "pyproject.toml" in got.get("PY-SCA-002", []) and "PY-SCA-005" in got
    listed = [f.description for f in scan(tmp_path / "again", files, "PY-SCA-002") if f.file == "pyproject.toml"]
    assert "django" in listed[0] and "requests" in listed[0]


@pytest.mark.parametrize("files", [
    *[{"pyproject.toml": RANGES, f"requirements/{n}.txt": PINS, "requirements/dev.txt": TOOL_PINS} for n in (
        "main", "base", "prod", "production", "default", "common", "all", "app", "demo-app", "demo_app",
        "requirements")],
    {"pyproject.toml": RANGES, "requirements-prod.txt": PINS, "requirements-dev.txt": TOOL_PINS},
    {"pyproject.toml": RANGES, "requirements/base.txt": PINS, "requirements/dev.txt": "-r base.txt\npytest==8.3.0\n"},
    {"pyproject.toml": RANGES, "requirements/web.txt": PINS},
    {"pyproject.toml": RANGES.replace("demo-app", "tools"), "requirements.txt": PINS},
], ids=lambda files: ",".join(n for n in files if n != "pyproject.toml")[:60])
def test_the_main_file_is_known_by_its_name(tmp_path, files):
    assert pinning(tmp_path, files) == {}


@pytest.mark.parametrize("extra, compiled, covered", [
    ("aws", "requirements/aws.txt", True),
    ("tests", "requirements-tests.txt", True),
    ("Type_Check", "requirements/type-check.txt", True),
    ("aws", "requirements/lambda.txt", False),
    ("postgres", "requirements/ci.txt", False),
    ("postgres", "requirements/web.txt", True),
])
def test_a_purpose_file_covers_only_the_extra_of_its_name(tmp_path, extra, compiled, covered):
    files = {"pyproject.toml": declare("django>=4", extra=extras(extra)), "requirements.txt": "django==4.2.1\n",
             compiled: "django==4.2.1\npytest==8.3.0\n"}
    got = pinning(tmp_path, files)
    assert (got == {}) if covered else ("pytest" in str([f.description for f in scan(tmp_path / "a", files,
                                                                                      "PY-SCA-002")]))


@pytest.mark.parametrize("name", ["requirements.lock", "requirements.d/main.txt", "svc/requirements.d/base.txt"])
def test_a_lock_that_is_not_read_is_reported(tmp_path, name):
    got = [f for f in run(tmp_path, {"pyproject.toml": RANGES, name: "django==4.2.0\n"}, "generic")
           if f.check_id == "PY-SCA-001" and f.file == name]
    assert len(got) == 1 and "4.2.0" not in got[0].description


def test_an_included_requirements_d_file_is_read_and_not_reported(tmp_path):
    files = {"requirements.txt": "-r requirements.d/main.txt\n", "requirements.d/main.txt": "demo==1.0\n"}
    assert [f for f in run(tmp_path, files, "generic") if f.check_id == "PY-SCA-001"] == []


# -- a password with a raw "/" before a host that is not proven to be one --------------------------------------------
@pytest.mark.parametrize("url, ref, shown", [
    ("git+https://bob:1234/a/ss@host", "host", ""),
    ("git+https://zqmka/a/b@host", "host", ""),
    ("git+https://bob:1234/a/ss@host#egg=x", "host", ""),
    ("git+https://gitlab:8443/o/r@main", "main", ""),
    ("git+https://github.com/o/r@main", "main", "git+https://github.com"),
    ("git+https://gitlab:8443/o/r.git@main", "main", "git+https://gitlab:8443"),
    ("git+https://localhost/o/r@main", "main", "git+https://localhost"),
    ("git+https://10.0.0.1/o/r@main", "main", "git+https://10.0.0.1"),
    ("git+https://[::1]/o/r@main", "main", "git+https://[::1]"),
    ("git+ssh://git@github.com/o/r@v1.0", "v1.0", "git+ssh://***@github.com"),
])
def test_safe_url_before_a_later_at(url, ref, shown):
    assert hygiene.safe_url(url, ref) == shown


def test_a_password_with_a_slash_is_in_no_description(tmp_path):
    got = scan(tmp_path, {"requirements.txt": "x @ git+https://bob:1234/a/ss@host\n"}, "PY-SCA-004")
    assert got and "1234" not in got[0].description and "bob" not in got[0].description
