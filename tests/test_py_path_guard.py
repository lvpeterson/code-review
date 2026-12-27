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


def test_standin_lets_only_lstat_through_above_the_root(standin, tmp_path):
    (tmp_path / "scan").mkdir()
    (tmp_path / "scan").resolve()                          # on POSIX this looks at every folder above
    assert standin.calls == []
    for call in (lambda: os.stat(tmp_path), lambda: os.scandir(tmp_path), lambda: os.lstat(tmp_path / "beside"),
                 lambda: os.lstat("/")):
        with pytest.raises(PermissionError):
            call()
    assert len(standin.calls) == 4


@pytest.mark.skipif(os.name != "nt", reason="the exact form of a path is a Windows one")
def test_standin_judges_the_exact_form_of_a_local_path_by_the_path(standin, tmp_path):
    """Text only."""
    inside = "\\\\?\\" + str(tmp_path / "scan" / "a")
    assert not standin.outside(inside)
    for text in ("\\\\?\\" + str(tmp_path / "beside"), inside + "\\..\\..\\beside", r"\\?\UNC\h\s",
                 r"\\?\C:\..\UNC\h\s", r"\\.\C:\x", r"\\h\s"):
        assert standin.outside(text), text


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


# -- findings lost without a note ----------------------------------------------------------------------------------
PAGE = ("from flask import Flask, request, render_template\napp = Flask(__name__{})\n"
        "@app.route('/p')\ndef p():\n    return render_template('p.html', q=request.args['q'])\n")
SETTINGS = "from pathlib import Path\nBASE_DIR = Path(__file__).resolve().parent.parent\nTEMPLATES = [{{'DIRS': [{}]}}]\n"
BESIDE = {
    "parent of BASE_DIR": ("backend", {"backend/cfg/settings.py": SETTINGS.format("BASE_DIR.parent / 'templates'"),
                                       "templates/p.html": "x\n"}),
    "DIRS beside the scanned folder": ("backend", {"backend/cfg/settings.py": SETTINGS.format("BASE_DIR / 'templates'"),
                                                   "templates/p.html": "x\n"}),
    "template_folder beside the scanned folder": ("src", {"src/app.py": PAGE.format(", template_folder='views'"),
                                                          "views/p.html": "{{ q|safe }}\n"}),
}


@pytest.mark.parametrize("case", sorted(BESIDE))
def test_a_folder_found_only_outside_the_scan_root_is_noted(tmp_path, monkeypatch, case):
    sub, files = BESIDE[case]
    make_tree(tmp_path / "scan", files)
    root = tmp_path / "scan" / sub
    standin = Standin(monkeypatch, root)
    clear_project_cache()
    analyzer = _ANALYZERS["flask"](root)
    analyzer.peer_frameworks = [analyzer.framework]
    results = python.postprocess([analyzer.analyze()])
    assert standin.calls == []
    assert "not opened: 1." in noted([n for r in results for n in r.notes])


@pytest.mark.parametrize("files", [
    {"app.py": PAGE.format(""), "templates/p.html": "{{ q|safe }}\n"},
    {"app.py": PAGE.format(", template_folder='views'"), "views/p.html": "{{ q|safe }}\n"},
    {"cfg/settings.py": SETTINGS.format("BASE_DIR / 'templates'"), "templates/p.html": "{{ q|safe }}\n"},
], ids=["default", "template_folder", "DIRS"])
def test_a_folder_that_is_found_gets_no_note(tmp_path, monkeypatch, files):
    _f, notes, calls = scan(tmp_path, monkeypatch, files)
    assert calls == [] and not noted(notes)


def test_a_refused_include_name_leaves_the_form_check_unknown(tmp_path, monkeypatch):
    from checks.py import rules_csrf
    app = "from flask import Flask, render_template\napp = Flask(__name__)\ndef p():\n    return render_template('f.html')\n"
    root = tmp_path / "scan"
    make_tree(root, {"app.py": app, "templates/f.html": "{% include 'a.html' %}\n",
                     "templates/a.html": "{% include 'theme:_f.html' %}\n"})
    standin = Standin(monkeypatch, root)
    clear_project_cache()
    project = get_project(root)
    fn = next(s for s in project.symbols("app").values() if s.qualname == "p")
    assert rules_csrf._template_form(project, fn) is None
    assert standin.calls == []


def test_the_scan_root_is_resolved_once_for_all_literals(tmp_path, monkeypatch):
    from checks.py import templates
    root = tmp_path / "scan"
    make_tree(root, {"a/b/app.py": "".join(f"FileSystemLoader('d{i}')\n" for i in range(40))})
    clear_project_cache()
    project = get_project(root)
    list(project.iter_modules(include_tests=True))
    real, seen = Path.resolve, []
    monkeypatch.setattr(Path, "resolve", lambda self, strict=False: (seen.append(str(self)), real(self, strict))[1])
    templates.template_roots(project)
    assert seen.count(str(project.root)) <= 3


def test_code_named_by_terraform_outside_the_root_is_noted(tmp_path, monkeypatch):
    from types import SimpleNamespace as NS

    from checks import tf_graph
    from checks.py.localpath import refused_note
    from checks.py.rules_flows import _terraform_paths

    root = tmp_path / "scan"
    make_tree(root, {"main.tf": ""})
    block = NS(labels=["aws_lambda_function", "f"], file=root / "main.tf", line=7)
    lam = NS(block=block, code_files=[tmp_path / "elsewhere" / "h.py"])
    monkeypatch.setattr(tf_graph, "iter_tf_files", lambda _root: [root / "main.tf"])
    monkeypatch.setattr(tf_graph, "load", lambda _root: NS(lambdas=[lam], by_type={}))
    standin = Standin(monkeypatch, root)
    clear_project_cache()
    project = get_project(root)
    assert _terraform_paths(project) == {} and standin.calls == []
    assert "main.tf:7" in refused_note(project)


# -- a scan root on a network share: text only ---------------------------------------------------------------------
# The share below is made up. Nothing here may reach the operating system with it: `resolve` is replaced by a
# function that returns its own text, and the stand-in under it refuses every other call on such a path.
SHARE = "\\\\made-up-host\\share\\proj"
windows = pytest.mark.skipif(os.name != "nt", reason="share roots are a Windows spelling")


@pytest.fixture
def share(monkeypatch, tmp_path):
    standin = Standin(monkeypatch, tmp_path)
    monkeypatch.setattr(Path, "resolve", lambda self, strict=False: self)
    return standin


@windows
@pytest.mark.parametrize("text, rest", [
    (SHARE + "\\views", "views"), (SHARE.replace("\\", "/") + "/a/b", "a\\b"), (SHARE, ""),
    (SHARE.upper() + "\\views", "views"), (SHARE + "\\a\\..\\views", "views"),
])
def test_an_absolute_path_inside_a_share_root_is_kept(share, text, rest):
    from checks.py.localpath import local_path
    got = local_path(Path(SHARE), Path(SHARE + "\\pkg"), text)
    assert str(got) == str(Path(SHARE, *([rest] if rest else [])))     # the root's own spelling, not the text's
    assert share.calls == []


@windows
@pytest.mark.parametrize("text", [
    "\\\\made-up-host\\share\\proj-2\\x", "\\\\made-up-host\\share\\pro", "\\\\made-up-host\\share\\other",
    "\\\\made-up-host\\share2\\proj", "\\\\made-up-host\\share", "\\\\other-host\\share\\proj",
    "\\\\other-host\\s\\..\\..\\made-up-host\\share\\proj", SHARE + "\\..\\x", SHARE + "\\..\\..\\..\\other-host\\s",
    SHARE + "\\x:stream", SHARE + "\\NUL", SHARE + "\\a.\\b", "\\" + SHARE, "\\\\?\\UNC\\made-up-host\\share\\proj",
    "\\\\?\\" + SHARE[2:], "\\\\.\\" + SHARE[2:], "\\??\\UNC\\made-up-host\\share\\proj",
    "file:" + SHARE, "file://made-up-host/share/proj",
])
def test_every_other_network_path_stays_refused(share, text):
    from checks.py.localpath import local_path
    assert local_path(Path(SHARE), Path(SHARE), text) is None and share.calls == []


@windows
def test_a_local_root_accepts_no_network_path(share, tmp_path):
    from checks.py.localpath import local_path
    assert local_path(tmp_path, tmp_path, SHARE + "\\views") is None and share.calls == []


@windows
def test_a_share_root_keeps_its_terraform_route_paths(share, monkeypatch):
    from types import SimpleNamespace as NS

    from checks import tf_graph
    from checks.py.rules_flows import _terraform_paths

    class Block:
        def __init__(self, labels, **attrs):
            self.labels, self.attrs, self.file, self.line = labels, attrs, Path(SHARE + "\\main.tf"), 1

        def attr(self, name):
            return NS(value=self.attrs[name]) if name in self.attrs else None

    lam = NS(block=Block(["aws_lambda_function", "f"]), code_files=[Path(SHARE + "\\h.py")])
    kinds = {"aws_apigatewayv2_integration": [Block(["x", "i"], integration_uri="aws_lambda_function.f.invoke_arn")],
             "aws_apigatewayv2_route": [Block(["x", "r"], route_key='"POST /login"',
                                              target="aws_apigatewayv2_integration.i.id")]}
    monkeypatch.setattr(tf_graph, "iter_tf_files", lambda _root: [Path(SHARE + "\\main.tf")])
    monkeypatch.setattr(tf_graph, "load", lambda _root: NS(lambdas=[lam], by_type=kinds))
    assert _terraform_paths(NS(root=Path(SHARE))) == {"h.py": ["/login"]}
    assert share.calls == []
