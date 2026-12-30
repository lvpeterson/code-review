"""Folders linked to each other, as npm and pnpm workspaces make them (junctions on Windows, symlinks elsewhere),
must not make a scan run without end, hide a file, or report one twice."""
import os
import subprocess
import sys
import threading
from itertools import islice
from pathlib import Path

import pytest

import enumerator
from checks import crypto, gitlab_ci, iam_policy, repo_files, shell, tf_graph
from checks.dnl import files as dnl_files
from checks.javaengine import project as java_project
from checks.sqlcode import files as sql_files
from core import fsutil
from languages.go import buildfiles, files as go_files, helper as go_helper, rules_inventory, rules_sca

NAMES = [f"p{i}" for i in range(9)]
REPO = Path(__file__).resolve().parent.parent


def _junction(target: Path, link: Path) -> None:
    link.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


def _symlink(target: Path, link: Path) -> None:
    link.parent.mkdir(parents=True, exist_ok=True)
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks not allowed here")


def _w(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


FILES = {
    "app.js": "const express = require('express');\nconst app = express();\napp.get('/x', (q, r) => r.send(q.query.a));\n",
    "A.java": "class A {}\n", "pom.xml": "<project/>\n", "main.tf": 'variable "a" {}\n', "run.sh": "#!/bin/sh\nls\n",
    "q.sql": "CREATE PROCEDURE p AS\nBEGIN\nEND;\n", "x.gitlab-ci.yml": "stages: [a]\n", "policy.json": '{"Statement": []}\n',
    "main.go": "package main\n", "go.mod": "module a\ngo 99.0\n", "Dockerfile": "FROM golang:1.21\n", "Web.config": "<configuration/>\n",
    "lib.bcprov-jdk18on-1.70.jar": "", "server.key": "k\n",
}


@pytest.fixture(params=[_junction, _symlink], ids=["junction", "symlink"])
def workspace(request, tmp_path):
    """Every package has every other one in its node_modules, and once more in a folder no scanner skips."""
    root = tmp_path / "ws"
    for a in NAMES:
        for name, text in FILES.items():
            _w(root / a / name, text)
    for a in NAMES:
        for b in NAMES:
            if a != b:
                request.param(root / b, root / a / "node_modules" / b)
                request.param(root / b, root / a / "linked" / b)
    return root


def _timed(fn, seconds=20):
    """fn() in a thread, so that a walk without an end fails the test and does not stop the run."""
    out: list = []

    def work():
        try:
            out.append(("ok", fn()))
        except BaseException as ex:  # noqa: BLE001 -- handed to the test
            out.append(("error", ex))
    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(seconds)
    assert out, "the walk did not end"
    kind, value = out[0]
    if kind == "error":
        raise value
    return value


WALKS = {
    "iter_files": lambda r: fsutil.iter_files(r, (".js",)),
    "iter_named_files": lambda r: fsutil.iter_named_files(r, ("pom.xml",)),
    "crypto": lambda r: crypto._iter(r, (".java",)),
    "bc_inventory": lambda r: (p for _a, _v, p, _l in crypto.bc_inventory(r) if p.suffix == ".jar"),
    "gitlab": gitlab_ci.iter_ci_files,
    "iam": lambda r: (p for p in iam_policy._iter_policy_candidates(r)),
    "shell": lambda r: (p for p in shell.iter_shell_files(r) if p.suffix == ".sh"),
    "sql": sql_files.iter_sql_files,
    "terraform": tf_graph.iter_tf_files,
    "dotnet": lambda r: dnl_files.iter_dnl_files(r, (".config",)),
    "go": go_files.iter_go_files,
    "go.mod": go_files.iter_go_mods,
    "go build": lambda r: (p for p in buildfiles.iter_build_files(r) if p.name == "Dockerfile"),
    "dockerfiles": rules_sca._dockerfiles,
    "newer go": lambda r: (r / d / "go.mod" for d, _v in go_helper.modules_needing_newer_go(r, (1, 26, 0))),
    "repo files": lambda r: (r / f.file for f in repo_files.scan_project(r) if f.check_id == "REPO-002"),
    "java project": lambda r: (r / f for f in java_project._walk(r) if f.endswith("A.java")),
}


@pytest.mark.parametrize("name", WALKS)
def test_each_file_is_read_once(workspace, name):
    found = _timed(lambda: list(islice(WALKS[name](workspace), 1000)))
    assert sorted(p.relative_to(workspace).parts[0] for p in found) == NAMES
    assert all(len(p.relative_to(workspace).parts) == 2 for p in found), "the file's own path is the one reported"


def test_api_description_search_ends(workspace):
    assert _timed(lambda: rules_inventory._spec_in_dir(str(workspace))) is False


def test_lambda_source_search_ends(workspace):
    _w(workspace / "l.tf", 'resource "aws_lambda_function" "f" {\n  handler = "main.handler"\n  role = "r"\n}\n')
    _w(workspace / "p0" / "main.py", "def handler(e, c): pass\n")
    [fn] = _timed(lambda: tf_graph.load(workspace)).lambdas
    assert [p.name for p in fn.code_files] == ["main.py"]


def test_the_whole_scan_ends(workspace):
    """The real command, with a time limit."""
    for a in NAMES:
        (workspace / a / "go.mod").unlink()     # no Go toolchain needed
        (workspace / a / "main.go").unlink()
    proc = subprocess.run([sys.executable, "main.py", str(workspace), "--allow-degraded"], cwd=REPO, timeout=120,
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    assert proc.returncode in (0, 1), proc.stderr[-500:]


needs_junctions = pytest.mark.skipif(os.name != "nt", reason="walks never enter a symlink; junctions are a Windows feature")


def _js(root: Path) -> list[str]:
    return sorted(p.relative_to(root).as_posix() for p in _timed(lambda: list(islice(fsutil.iter_files(root, (".js",)), 100))))


@needs_junctions
def test_linked_folder_outside_the_project_is_still_read(tmp_path):
    root = tmp_path / "ws"
    _w(root / "a.js", "")
    _w(tmp_path / "out" / "sub" / "b.js", "")
    _junction(tmp_path / "out", root / "one")
    _junction(tmp_path / "out", root / "two")
    _junction(root, tmp_path / "out" / "back")
    assert _js(root) == ["a.js", "one/sub/b.js"]


@needs_junctions
def test_link_to_a_folder_that_is_skipped_itself_is_still_read(tmp_path):
    """The only path that reaches the file without passing a skipped folder is the link."""
    _w(tmp_path / "node_modules" / "shared" / "b.js", "")
    _junction(tmp_path / "node_modules" / "shared", tmp_path / "src" / "shared")
    assert _js(tmp_path) == ["src/shared/b.js"]


@needs_junctions
def test_link_to_a_parent_of_the_project_ends(tmp_path):
    root = tmp_path / "ws"
    _w(root / "a.js", "")
    _w(tmp_path / "beside" / "c.js", "")
    _junction(tmp_path, root / "up")
    assert _js(root) == ["a.js", "up/beside/c.js"]


@needs_junctions
def test_linked_folder_read_under_its_own_path_is_noted(tmp_path):
    _w(tmp_path / "infra" / "main.tf", 'variable "a" {}\n')
    _junction(tmp_path / "infra", tmp_path / "deploy")
    _junction(tmp_path / "infra", tmp_path / "node_modules" / "infra")   # never read before either
    results = enumerator.enumerate_target(tmp_path)
    [note] = [n for r in results for n in r.notes if "linked folder" in n.lower()]
    assert "deploy (infra)" in note and "node_modules" not in note


def test_project_without_links_has_no_note(tmp_path):
    _w(tmp_path / "main.tf", 'variable "a" {}\n')
    assert not [n for r in enumerator.enumerate_target(tmp_path) for n in r.notes if "linked folder" in n.lower()]


def test_unreadable_link_is_noted_not_entered(tmp_path, monkeypatch):
    """A link whose real folder cannot be told could lead back to where it is."""
    (tmp_path / "a").mkdir()
    monkeypatch.setattr(fsutil, "_is_junction", lambda entry: entry.name == "a")
    real = os.path.realpath

    def realpath(p, **kw):
        if kw.get("strict"):
            raise OSError("no")
        return real(p, **kw)
    monkeypatch.setattr(os.path, "realpath", realpath)
    not_read: list = []
    assert [d for d, _s, _f in fsutil.walk(tmp_path, not_read)] == [str(tmp_path)]
    assert not_read == [(str(tmp_path / "a"), None)]
