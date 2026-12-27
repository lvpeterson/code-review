"""The Python engine on packages linked to each other by junctions: every walk ends, each file comes once, and
nothing that was reported before goes silent. The walks that could run without end run in a child process with a
time limit. Junctions are removed by unlinking the junction itself, never by a recursive delete."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from checks.py import localpath, manifests, templates
from checks.py.project import PyProject
from core import fsutil
from core.fsutil import names_other_root
from pyfix import make_tree

REPO = Path(__file__).resolve().parent.parent
needs_junctions = pytest.mark.skipif(os.name != "nt", reason="walks never enter a symlink; junctions are Windows only")

APP = ("from flask import Flask, request, render_template_string\napp = Flask(__name__)\n\n"
       "@app.route('/{name}')\ndef {name}():\n    return render_template_string(request.args.get('q'))\n")


@pytest.fixture
def junction():
    """junction(target, link); each link is unlinked again afterwards."""
    made: list[Path] = []

    def make(target: Path, link: Path) -> None:
        import _winapi
        link.parent.mkdir(parents=True, exist_ok=True)
        _winapi.CreateJunction(str(target), str(link))
        made.append(link)
    yield make
    for link in reversed(made):
        os.rmdir(link)                                      # removes the junction, not what it leads to


@pytest.fixture
def linked(tmp_path, junction):
    """Two packages, each with the other one three times: two links make the walk without an end double each level."""
    root = tmp_path / "ws"
    for name in ("a", "b"):
        make_tree(root / name, {"app.py": APP.format(name=name), "requirements.txt": "django==1.0\n",
                                f"templates/{name}.html": "{{ x|safe }}\n"})
    for name, other in (("a", "b"), ("b", "a")):
        for folder in ("node_modules", "linked", "also"):
            junction(root / other, root / name / folder / other)
    return root


CHILD = """
import json, sys
from pathlib import Path
from checks.py import manifests, templates
from checks.py.project import PyProject

which, root = sys.argv[1], Path(sys.argv[2])
rel = lambda p: p.relative_to(root).as_posix()
if which != "project":
    PyProject._scan_skipped = lambda *a: None             # its own case
project = PyProject(root)
if which == "project":
    out = [sorted(m.pf.rel.replace("\\\\", "/") for m in project.modules.values()), project.skipped_dirs]
elif which == "manifests":
    out = sorted(r for _, r in manifests._discover(manifests._Scan(project)))
elif which == "template_roots":
    out = [rel(p) for p in templates.template_roots(project)]
else:
    out = sorted(rel(p) for p in templates.all_templates(project))
print(json.dumps(out))
"""

WANTED = {
    "project": [["a/app.py", "b/app.py"], {"a/node_modules": 1, "b/node_modules": 1}],
    "manifests": ["a/app.py", "a/requirements.txt", "a/templates/a.html",
                  "b/app.py", "b/requirements.txt", "b/templates/b.html"],
    "template_roots": ["a/templates", "b/templates"],
    "all_templates": ["a/templates/a.html", "b/templates/b.html"],
}


def _run(args: list, seconds: int) -> subprocess.CompletedProcess:
    try:
        return subprocess.run([sys.executable, *args], cwd=REPO, timeout=seconds, capture_output=True, text=True,
                              encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        pytest.fail(f"did not end within {seconds} s", pytrace=False)


@needs_junctions
@pytest.mark.parametrize("which", WANTED)
def test_each_walk_ends_and_gives_each_file_once(linked, which):
    proc = _run(["-c", CHILD, which, str(linked)], 30)
    assert proc.returncode == 0, proc.stderr[-800:]
    assert json.loads(proc.stdout) == WANTED[which]


@needs_junctions
def test_the_whole_scan_ends_and_reports_each_place_once(linked, tmp_path):
    out = tmp_path / "out.json"
    proc = _run(["main.py", str(linked), "--json", str(out), "--allow-degraded"], 90)
    assert proc.returncode in (0, 1), proc.stderr[-800:]
    findings = [f for r in json.loads(out.read_text(encoding="utf-8")) for f in r["findings"]]
    places = [(f["check_id"], f["file"].replace("\\", "/"), f["line"]) for f in findings]
    assert len(places) == len(set(places))
    assert not [p for p in places if {"linked", "also", "node_modules"} & set(p[1].split("/"))]
    for name in ("a", "b"):
        assert any(file == f"{name}/app.py" for _c, file, _l in places)
        assert any(file == f"{name}/requirements.txt" for _c, file, _l in places)


@needs_junctions
def test_a_templates_link_to_a_folder_read_elsewhere_is_still_a_template_folder(tmp_path, junction):
    make_tree(tmp_path, {"shared/page.html": "{{ x|safe }}\n", "app/app.py": ""})
    junction(tmp_path / "shared", tmp_path / "app" / "templates")
    project = PyProject(tmp_path)
    assert templates.find_template(project, "page.html", ("app/app.py", 1)) is not None
    assert [p.name for p in templates.all_templates(project)] == ["page.html"]


@needs_junctions
def test_a_link_in_a_skipped_folder_still_makes_its_names_unknown(tmp_path, junction):
    make_tree(tmp_path, {"shared/lib/auth.py": "def login_required(f): return f\n",
                         "app.py": "from vendor.lib.auth import login_required\n"})
    junction(tmp_path / "shared" / "lib", tmp_path / "vendor" / "lib")
    project = PyProject(tmp_path)
    assert project.local_unresolved("app", "login_required")
    assert project.skipped_dirs == {"vendor": 1}


def _unknown_link(monkeypatch, name: str) -> None:
    """The folder called `name` is taken for a link whose real folder cannot be told."""
    monkeypatch.setattr(fsutil, "_is_junction", lambda entry: entry.name == name)
    real = os.path.realpath

    def realpath(p, **kw):
        if kw.get("strict"):
            raise OSError("no")
        return real(p, **kw)
    monkeypatch.setattr(os.path, "realpath", realpath)


def test_a_skipped_link_that_cannot_be_told_makes_its_names_unknown(tmp_path, monkeypatch):
    make_tree(tmp_path, {"vendor/odd/auth.py": "",
                         "app.py": "from vendor.odd.auth import login_required\n"})
    _unknown_link(monkeypatch, "odd")
    assert PyProject(tmp_path).local_unresolved("app", "login_required")


def test_a_link_that_cannot_be_told_is_reported_as_unread(tmp_path, monkeypatch):
    make_tree(tmp_path, {"odd/requirements.txt": "django==1.0\n", "app.py": ""})
    project = PyProject(tmp_path)
    _unknown_link(monkeypatch, "odd")
    assert [u.file for u in manifests.read_inventory(project).unread] == ["odd"]


def test_an_unreadable_folder_is_still_reported(tmp_path, monkeypatch):
    make_tree(tmp_path, {"locked/requirements.txt": "django==1.0\n", "app.py": ""})
    project = PyProject(tmp_path)
    real = os.scandir

    def scandir(path="."):
        if Path(path).name == "locked":
            raise PermissionError(13, "denied", str(path))
        return real(path)
    monkeypatch.setattr(os, "scandir", scandir)
    [unread] = manifests.read_inventory(project).unread
    assert (unread.file, unread.why) == ("locked", "directory could not be listed (PermissionError)")


# -- the path guard beside core.fsutil.names_other_root. Text only: none of these goes to the filesystem. ----------
HOSTILE = [r"\\host\share", "//host/share", r"\\?\UNC\host\share", "/x", r"\x", r"C:\x", "C:x", r"/\host/share",
           r"\/host/share", r"\??\UNC\host\share", "/??/UNC/host/share", r"\??/UNC/host/share", "file://host/share",
           " //host/share", "../x", r"..\..\x", "a/../../x"]


@pytest.mark.parametrize("text", HOSTILE)
def test_the_guard_refuses_all_that_the_shared_helper_refuses(tmp_path, text):
    root = tmp_path / "scan"
    if names_other_root(text):
        assert localpath.local_path(root, root, text) is None


@pytest.mark.parametrize("text", [t for t in HOSTILE if "??" in t] + [r"\\host\share", "//host/share",
                                  "file://host/share", "C:x"])
def test_never_opened_covers_every_spelling(text):
    """The manifest reader judges includes with this pattern alone."""
    assert localpath.NEVER_OPENED.match(text)
