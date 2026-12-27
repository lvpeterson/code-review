"""A path written in a scanned file never reaches a filesystem call when it could leave the scan folder's
own drive or share: on Windows, touching `//host/share/x` alone sends the user's login hash to that host.

Every hostile path below contains MARK. The guard replaces the filesystem calls and fails BEFORE the real
call when one is handed such a path, so no host is ever contacted, even when the code under test is wrong."""
import os
from pathlib import Path

import pytest

from checks import tf_graph
from checks.dnl.project import load_projects
from core.fsutil import names_other_root
from enumerator import enumerate_target

MARK = "evilmark"

OTHER_ROOT = [
    rf"\\{MARK}\share\x",
    f"//{MARK}/share/x",
    rf"/\{MARK}/share/x",
    rf"\\?\UNC\{MARK}\share\x",
    rf"\\.\UNC\{MARK}\share\x",
    rf"\??\UNC\{MARK}\share\x",
    rf"C:\{MARK}\x",
    f"C:/{MARK}/x",
    f"C:{MARK}/x",
    f"/{MARK}/x",
    rf"\{MARK}\x",
]
ESCAPES = [f"../../{MARK}/x", rf"..\..\{MARK}\x", f"sub/../../../{MARK}/x"]


@pytest.fixture
def guard(monkeypatch):
    def wrap(owner, name):
        real = getattr(owner, name, None)
        if real is None:
            return

        def checked(*args, **kwargs):
            if args and isinstance(args[0], (str, bytes, os.PathLike)) and MARK in os.fsdecode(args[0]):
                pytest.fail(f"{name} was handed {os.fsdecode(args[0])}")
            return real(*args, **kwargs)
        monkeypatch.setattr(owner, name, checked)

    def install():
        for name in ("resolve", "stat", "lstat", "is_file", "is_dir", "exists", "open", "read_bytes",
                     "read_text", "iterdir", "is_symlink", "readlink"):
            wrap(Path, name)
        for name in ("stat", "lstat", "open", "scandir", "listdir", "readlink"):
            wrap(os, name)
        for name in ("realpath", "isfile", "isdir", "exists", "lexists"):
            wrap(os.path, name)
    return install


def test_the_guard_stops_a_hostile_path(guard):
    guard()
    for call in (Path.resolve, Path.is_file, os.stat):
        with pytest.raises(pytest.fail.Exception):
            call(Path(f"{MARK}/x"))


@pytest.mark.parametrize("ref", OTHER_ROOT)
def test_other_root_is_seen_in_the_text(ref):
    assert names_other_root(ref)


@pytest.mark.parametrize("ref", ["x.props", "./x.props", "../x.props", r"..\build\x.props", "a/b:c", ""])
def test_relative_text_is_not_another_root(ref):
    assert not names_other_root(ref)


# -- Directory.Build.props / Directory.Packages.props imports --------------

def _solution(root: Path, ref: str, name: str = "Directory.Build.props") -> None:
    app = root / "src" / "App"
    app.mkdir(parents=True)
    (app / "App.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk" />')
    (root / "src" / name).write_text(f'<Project><Import Project="{ref}" /></Project>')


@pytest.mark.parametrize("name", ["Directory.Build.props", "Directory.Packages.props"])
@pytest.mark.parametrize("ref", [r + ".props" for r in OTHER_ROOT + ESCAPES])
def test_hostile_props_import_is_refused_with_a_note(tmp_path, guard, ref, name):
    _solution(tmp_path, ref, name)
    guard()
    notes: list[str] = []
    load_projects(tmp_path, notes)
    assert [n for n in notes if ref in n and "not read" in n and f"src/{name}" in n], notes


def test_hostile_import_with_a_property_is_noted_too(tmp_path, guard):
    ref = rf"\\{MARK}\$(Share)\x.props"
    _solution(tmp_path, ref)
    guard()
    notes: list[str] = []
    load_projects(tmp_path, notes)
    assert any(ref in n and "not read" in n for n in notes)


def test_refused_import_is_noted_once_for_many_projects(tmp_path, guard):
    ref = f"//{MARK}/share/x.props"
    _solution(tmp_path, ref)
    (tmp_path / "src" / "Two").mkdir()
    (tmp_path / "src" / "Two" / "Two.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk" />')
    guard()
    notes: list[str] = []
    load_projects(tmp_path, notes)
    assert sum(ref in n for n in notes) == 1


@pytest.mark.parametrize("ref", ["../Directory.Build.props", r"..\Directory.Build.props", "build/x.props",
                                 r".\build\x.props", "../src/build/x.props"])
def test_import_inside_the_scan_folder_still_applies(tmp_path, ref):
    _solution(tmp_path, ref)
    (tmp_path / "src" / "build").mkdir()
    body = "<Project><PropertyGroup><TargetFramework>net6.0</TargetFramework></PropertyGroup></Project>"
    (tmp_path / "Directory.Build.props").write_text(body)
    (tmp_path / "src" / "build" / "x.props").write_text(body)
    notes: list[str] = []
    app = next(p for p in load_projects(tmp_path, notes) if p.name == "App")
    assert app.target_frameworks == ["net6.0"]
    assert not any("not read" in n for n in notes)


# -- Terraform file(), archive_file and Lambda handler paths ---------------

def _policy(ref):
    return f'resource "aws_iam_policy" "p" {{\n  policy = file("{ref}")\n}}\n'


def _containers(ref):
    return f'resource "aws_ecs_task_definition" "t" {{\n  container_definitions = file("{ref}")\n}}\n'


def _lambda(attr, ref, handler="app.handler"):
    return (f'data "archive_file" "z" {{\n  type = "zip"\n  {attr} = "{ref}"\n}}\n'
            'resource "aws_lambda_function" "f" {\n  filename = data.archive_file.z.output_path\n'
            f'  handler = "{handler}"\n}}\n')


TF = {
    "policy": _policy,
    "containers": _containers,
    "source_dir": lambda ref: _lambda("source_dir", ref),
    "source_file": lambda ref: _lambda("source_file", ref + ".py"),
    "handler": lambda ref: _lambda("source_dir", "code", ref + ".handler"),
}


@pytest.mark.parametrize("ref", OTHER_ROOT)
@pytest.mark.parametrize("kind", TF)
def test_hostile_terraform_path_is_refused_with_a_note(tmp_path, guard, kind, ref):
    tf_graph.clear_cache()
    (tmp_path / "code").mkdir()
    (tmp_path / "main.tf").write_text(TF[kind](ref))
    guard()
    results = enumerate_target(tmp_path, force_language="infra", force_framework="terraform")
    notes = [n for r in results for n in r.notes]
    assert [n for n in notes if MARK in n and "not read" in n and "Terraform in ." in n], notes


def test_terraform_handler_made_of_dots_is_refused(tmp_path, guard):
    """Dots in a handler become slashes, so this one turns into //host/share/x.py."""
    tf_graph.clear_cache()
    (tmp_path / "code").mkdir()
    (tmp_path / "main.tf").write_text(_lambda("source_dir", "code", f"..{MARK}.share.x.handler"))
    guard()
    assert any(MARK in n and "not read" in n for n in tf_graph.load(tmp_path).notes)


def test_terraform_relative_paths_still_followed(tmp_path):
    tf_graph.clear_cache()
    (tmp_path / "code").mkdir()
    (tmp_path / "code" / "app.py").write_text("def handler(e, c): pass\n")
    (tmp_path / "p.json").write_text("{}")
    (tmp_path / "main.tf").write_text(_policy("${path.module}/p.json") + _lambda("source_dir", "./code"))
    proj = tf_graph.load(tmp_path)
    assert (tmp_path / "p.json").resolve() in proj.policy_file_links
    assert proj.lambdas[0].code_files == [(tmp_path / "code" / "app.py").resolve()]
    assert proj.notes == []
