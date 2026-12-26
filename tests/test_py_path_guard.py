"""Paths written in scanned code never reach the filesystem when they lead to a network or a device, or out of the
scan root."""
from __future__ import annotations

import os
from pathlib import Path

import pytest
from fs_standin import Standin
from pyfix import make_tree
from pytaint import _ANALYZERS

from checks.py.project import clear_project_cache, get_project
from languages import python


@pytest.fixture
def standin(monkeypatch, tmp_path):
    return Standin(monkeypatch, tmp_path / "scan")


def test_standin_blocks_a_local_path_outside_the_allowed_folders(standin, tmp_path):
    outside = tmp_path / "outside-probe"                   # harmless: a local path that is simply not allowed
    for call in (lambda: os.stat(outside), outside.stat, outside.resolve, lambda: open(outside),
                 lambda: os.scandir(outside), lambda: os.path.realpath(outside), outside.read_text,
                 lambda: os.path.isfile(outside), lambda: os.path.isdir(outside), outside.is_file, outside.is_dir,
                 outside.exists, lambda: os.lstat(outside)):
        with pytest.raises(PermissionError):
            call()
    assert len(standin.calls) == 13
    assert all(path == str(outside) for _name, path in standin.calls)


# -- config files a Flask app reads --------------------------------------------------------------------------------
OUT = ["//h/s", "\\\\h\\s", "/\\h/s", "\\/h/s", "\\\\?\\C:\\x", "\\\\.\\pipe\\x", "//?/UNC/h/s", "\\??\\C:\\x",
       "C:x", "Q:/x", "file://h/s", "a:b", "NUL", "../../outside", "/", "C:/"]
APP = "import json\nfrom flask import Flask\napp = Flask(__name__)\n"
LOADS = {
    "from_pyfile": "app.config.from_pyfile({!r})\n",
    "from_file": "app.config.from_file({!r}, load=json.load)\n",
    "open": "with open({!r}) as fh:\n    app.config.update(json.load(fh))\n",
}


def scan(tmp_path, monkeypatch, files, framework="flask"):
    """Write the project, install the stand-in, run the analyzer: (findings, notes, filesystem calls refused)."""
    root = tmp_path / "scan"
    make_tree(root, files)
    standin = Standin(monkeypatch, root)
    clear_project_cache()
    analyzer = _ANALYZERS[framework](root)
    analyzer.peer_frameworks = [analyzer.framework]
    results = python.postprocess([analyzer.analyze()])
    return ([f for r in results for f in r.findings], [n for r in results for n in r.notes], standin.calls)


def noted(notes) -> str:
    return "".join(n for n in notes if n.startswith("Paths written in scanned code that were not opened"))


@pytest.mark.parametrize("how", sorted(LOADS))
def test_config_file_names(tmp_path, monkeypatch, how):
    body = "".join(LOADS[how].format(text) for text in OUT)
    _f, notes, calls = scan(tmp_path, monkeypatch, {"app.py": APP + body})
    assert calls == []
    assert f"not opened: {len(OUT)}." in noted(notes)
    assert noted(notes).count("app.py:") == 5 and f"and {len(OUT) - 5} more" in noted(notes)


def test_a_config_file_in_the_project_is_still_read(tmp_path, monkeypatch):
    root = tmp_path / "scan"
    src = APP + "app.config.from_pyfile('settings.cfg')\napp.config.from_pyfile({!r})\n"
    _f, notes, calls = scan(tmp_path, monkeypatch, {"app.py": src.format(str(root / "other.cfg")),
                                                    "settings.cfg": "DEBUG = True\n", "other.cfg": "B = 1\n"})
    assert calls == [] and not noted(notes)


# -- template folders and names ------------------------------------------------------------------------------------
FOLDERS = {
    "template_folder": "from flask import Flask\napp = Flask(__name__, template_folder={})\n",
    "Jinja2Templates": "from fastapi.templating import Jinja2Templates\nt = Jinja2Templates(directory={})\n",
    "FileSystemLoader": "from jinja2 import FileSystemLoader\nloader = FileSystemLoader({})\n",
    "DIRS": "TEMPLATES = [{{'DIRS': [{}]}}]\n",
}
JOINED = ['os.path.join(BASE_DIR, "/", "/h/s")', 'BASE_DIR / "/" / "h" / "s"', 'os.path.join(BASE_DIR, "a", "C:/x")',
          'os.path.join(BASE_DIR, "..", "..", "..", "outside")', 'BASE_DIR / "x/../../../y"']


@pytest.mark.parametrize("sink", sorted(FOLDERS))
def test_template_folders(tmp_path, monkeypatch, sink):
    values = [repr(text) for text in OUT] + JOINED
    files = {f"m{i:02}.py": "import os\n" + FOLDERS[sink].format(v) for i, v in enumerate(values)}
    _f, notes, calls = scan(tmp_path, monkeypatch, files)
    assert calls == []
    assert f"not opened: {len(values)}." in noted(notes)
    assert "m00.py:" in noted(notes)


def test_template_include_and_extends_names(tmp_path, monkeypatch):
    bad = [t for t in OUT if t not in ("../../outside", "/")]           # those two are ordinary misses
    page = "".join('{% include "' + t + '" %}\n{% extends "' + t + '" %}\n' for t in bad) + "{{ q|safe }}\n"
    renders = "".join(f"    render_template({t!r}, q=1)\n" for t in bad)
    app = ("from flask import Flask, request, render_template\napp = Flask(__name__)\n"
           "@app.route('/p', methods=['POST'])\ndef p():\n" + renders +
           "    return render_template('p.html', q=request.args['q'])\n")
    findings, notes, calls = scan(tmp_path, monkeypatch, {"app.py": app, "templates/p.html": page})
    assert calls == []
    assert "templates/p.html:1" in noted(notes) or "app.py:6" in noted(notes)
    assert any(f.check_id == "PY-XSS-001" and f.file == "templates/p.html" for f in findings)


def test_requirements_include(tmp_path, monkeypatch):
    text = "".join(f"-r {t}\n" for t in OUT if "\\" not in t)
    findings, _notes, calls = scan(tmp_path, monkeypatch, {"requirements.txt": text, "app.py": APP})
    assert calls == []
    assert any("not read" in f.description for f in findings if f.file == "requirements.txt")


def test_an_absolute_folder_inside_the_root_still_works(tmp_path, monkeypatch):
    root = tmp_path / "scan"
    app = ("from flask import Flask, request, render_template\n"
           f"app = Flask(__name__, template_folder={str(root / 'views')!r})\n"
           "@app.route('/p')\ndef p():\n    return render_template('p.html', q=request.args['q'])\n")
    findings, notes, calls = scan(tmp_path, monkeypatch, {"app.py": app, "views/p.html": "{{ q|safe }}\n"})
    assert calls == [] and not noted(notes)
    assert any(f.check_id == "PY-XSS-001" and f.file == "views/p.html" for f in findings)


# -- the whole scan ------------------------------------------------------------------------------------------------
def test_whole_scan(tmp_path, monkeypatch):
    from checks import tf_graph
    from enumerator import enumerate_target

    def no_terraform(*_a, **_k):
        raise AssertionError("no Terraform files here")          # tf_graph has the same flaw, fixed elsewhere

    monkeypatch.setattr(tf_graph, "load", no_terraform)
    bad = OUT + ["//h/s/x.py", "/h/../../../x", "x/../../../../y"]
    names = "".join(f"-r {t}\n-c {t}\n-e {t}\n{t}\n--find-links {t}\npkg @ file:{t}\n" for t in bad)
    code = ["import os, json, importlib", "from flask import Flask, render_template, send_file, request",
            "from jinja2 import FileSystemLoader", "app = Flask(__name__, template_folder='//h/s')",
            "TEMPLATES = [{'DIRS': ['//h/s', os.path.join('/', '/h/s')]}]", "@app.route('/p', methods=['POST'])",
            "def p():"]
    for t in bad:
        code += [f"    app.config.from_pyfile({t!r})", f"    open({t!r}).read()", f"    render_template({t!r})",
                 f"    FileSystemLoader({t!r})", f"    send_file({t!r})", f"    importlib.import_module({t!r})"]
    handler = "def handler(event, context):\n    return {'statusCode': 200, 'body': open('//h/s').read()}\n"
    toml = ('[project]\nname = "x"\ndependencies = ["y @ file://h/s"]\n[tool.uv.workspace]\nmembers = ["//h/s"]\n'
            '[tool.poetry.dependencies]\nz = {path = "//h/s"}\n')
    files = {"app.py": "\n".join(code) + "\n", "requirements.txt": "flask\n" + names, "fn/handler.py": handler,
             "pyproject.toml": toml, "setup.cfg": "[options]\ninstall_requires =\n    y @ file://h/s\n",
             "templates/p.html": "".join('{% include "' + t + '" %}\n' for t in bad),
             "serverless.yml": "functions:\n  f:\n    handler: //h/s.handler\n"}
    root = tmp_path / "scan"
    make_tree(root, files)
    standin = Standin(monkeypatch, root)
    clear_project_cache()
    results = enumerate_target(root)
    assert standin.calls == []
    assert any(noted(r.notes) for r in results)


def test_a_refused_folder_never_makes_a_form_check_clean(tmp_path, monkeypatch):
    from checks.py import rules_csrf, templates
    app = ("from flask import Flask, render_template\napp = Flask(__name__, template_folder='//h/s')\n"
           "def p():\n    return render_template('f.html')\n")
    root = tmp_path / "scan"
    make_tree(root, {"app.py": app, "templates/f.html": "<p>no form</p>\n"})
    standin = Standin(monkeypatch, root)
    clear_project_cache()
    project = get_project(root)
    fn = next(s for s in project.symbols("app").values() if s.qualname == "p")
    assert rules_csrf._template_form(project, fn) is None
    assert templates.has_refused_folders(project) and standin.calls == []


def test_code_files_named_by_terraform(tmp_path, monkeypatch):
    from types import SimpleNamespace as NS

    from checks import tf_graph
    from checks.py.rules_flows import _terraform_paths

    root = tmp_path / "scan"
    make_tree(root, {"main.tf": "", "h.py": ""})
    lam = NS(block=NS(labels=["aws_lambda_function", "f"]), code_files=[Path("//h/s/x.py"), root / "h.py"])
    monkeypatch.setattr(tf_graph, "iter_tf_files", lambda _root: [root / "main.tf"])
    monkeypatch.setattr(tf_graph, "load", lambda _root: NS(lambdas=[lam], by_type={}))
    standin = Standin(monkeypatch, root)
    clear_project_cache()
    assert list(_terraform_paths(get_project(root))) == ["h.py"]
    assert standin.calls == []
