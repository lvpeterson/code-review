"""npm and pnpm link the packages of a workspace to each other (junctions on Windows, symlinks elsewhere). The
JavaScript project model must end, read each package once, still know it by its name, and say what it left out."""
import json
import os
from pathlib import Path

import pytest

from checks.jsengine import auth, project, routes_express
from tests.test_linked_folders import _junction, _symlink, _timed, _w

NAMES = [f"p{i}" for i in range(9)]
_GUARD = ("const jwt = require('jsonwebtoken');\n"
          "exports.auth = (req, res, next) => {\n  try { jwt.verify(req.headers.authorization, 'k'); }\n"
          "  catch (e) { return res.status(401).end(); }\n  next();\n};\n")


def _app(module: str) -> str:
    return (f"const express = require('express');\nconst {{ auth }} = require('{module}');\nconst app = express();\n"
            "app.get('/x', auth, (q, r) => r.json({}));\n")


@pytest.fixture(params=[_junction, _symlink], ids=["junction", "symlink"])
def link(request):
    return request.param


@pytest.fixture
def pnpm(tmp_path, link):
    """Every package links every other one, and the store links back, as `pnpm install` leaves it."""
    root = tmp_path / "ws"
    _w(root / "package.json", json.dumps({"name": "root", "private": True}))
    _w(root / "pnpm-workspace.yaml", "packages:\n  - 'packages/**'\n  - '!**/fixtures/**'\n")
    for a in NAMES:
        p = root / "packages" / a
        _w(p / "package.json", json.dumps({"name": f"@ws/{a}", "main": "index.js"}))
        _w(p / "index.js", _GUARD if a == "p0" else _app("@ws/p0"))
    for a in NAMES:
        p = root / "packages" / a
        for b in NAMES:
            if a != b:
                link(root / "packages" / b, p / "node_modules" / "@ws" / b)
                link(root / "packages" / b, p / "linked" / b)
                link(root / "packages" / b, root / "node_modules" / ".pnpm" / a / "node_modules" / "@ws" / b)
    _w(root / "packages" / "p1" / "fixtures" / "x" / "package.json", json.dumps({"name": "@ws/fixture"}))
    _w(root / "packages" / "p1" / "fixtures" / "x" / "index.js", "exports.a = 1;\n")
    return root


def _model(root: Path, seconds=60):
    project.reset_cache()
    return _timed(lambda: project.get_model(root), seconds)


def test_linked_packages_are_read_once_and_known_by_name(pnpm, js_mode):
    model = _model(pnpm)
    assert model.files == sorted([f"packages/{a}/index.js" for a in NAMES] + ["packages/p1/fixtures/x/index.js"])
    assert model.workspace_entries == {f"@ws/{a}": f"packages/{a}/index.js" for a in NAMES}
    assert not [n for n in model.notes if "not followed" in n]
    routes, events = routes_express.discover(model)
    assert len(routes) == 8 and {auth.resolve(model, r, events).state for r in routes} == {"protected"}


def test_import_through_a_link_never_loses_the_route(tmp_path, js_mode, link):
    _w(tmp_path / "package.json", json.dumps({"name": "root"}))
    _w(tmp_path / "shared" / "auth.js", _GUARD)
    _w(tmp_path / "shared" / "open.js", "exports.auth = (q, r, n) => n();\n")
    _w(tmp_path / "app" / "a.js", _app("./lib/auth"))
    _w(tmp_path / "app" / "b.js", _app("./lib/open"))
    link(tmp_path / "shared", tmp_path / "app" / "lib")
    model = _model(tmp_path)
    assert model.files == ["app/a.js", "app/b.js", "shared/auth.js", "shared/open.js"]
    routes, events = routes_express.discover(model)
    state = {r.file: auth.resolve(model, r, events).state for r in routes}
    assert state["app/a.js"] in ("protected", "unknown") and state["app/b.js"] in ("unprotected", "unknown")


def test_workspace_pattern_that_names_a_link(tmp_path, link):
    _w(tmp_path / "package.json", json.dumps({"name": "root", "workspaces": ["apps/*"]}))
    _w(tmp_path / "src" / "lib" / "package.json", json.dumps({"name": "lib", "main": "index.js"}))
    _w(tmp_path / "src" / "lib" / "index.js", "exports.a = 1;\n")
    link(tmp_path / "src" / "lib", tmp_path / "apps" / "lib")
    assert _timed(lambda: project.discover(tmp_path)).workspace_entries == {"lib": "src/lib/index.js"}


@pytest.mark.parametrize("pattern, found", [
    ("packages/*", {"a"}), ("packages/**", {"a", "b"}), ("./packages/*/", {"a"}), ("**", {"a", "b", "c"}),
    ("packages/a", {"a"}), ("pack*/a", {"a"}), ("packages/[ab]", {"a"}), ("tools/?", {"c"}), ("*", set()),
    ("packages", set()), ("../ws/packages/*", {"a"}), ("packages/../tools/*", {"c"})])
def test_workspace_patterns(tmp_path, pattern, found):
    root = tmp_path / "ws"
    _w(root / "package.json", json.dumps({"name": "root", "workspaces": [pattern]}))
    for rel, name in (("packages/a", "a"), ("packages/a/nested/b", "b"), ("tools/c", "c")):
        _w(root / rel / "package.json", json.dumps({"name": name}))
        _w(root / rel / "index.js", "exports.a = 1;\n")
    assert set(project.discover(root).workspace_entries) == found


def test_linked_source_that_is_not_read_is_noted(tmp_path):
    root = tmp_path / "ws"
    _w(root / "app.js", "exports.a = 1;\n")
    _w(tmp_path / "outside" / "auth.js", "exports.a = 1;\n")
    _w(root / "dist" / "gen" / "g.js", "exports.a = 1;\n")
    _symlink(tmp_path / "outside", root / "lib")
    _symlink(root / "dist" / "gen", root / "gen")
    model = project.discover(root)
    assert model.files == ["app.js"] and model.first_party_excluded
    notes = [n for n in model.notes if "not followed" in n]
    assert len(notes) == 1 and "lib" in notes[0] and "gen" in notes[0]


@pytest.mark.skipif(os.name != "nt", reason="walks enter a junction, never a symlink")
def test_junction_to_source_outside_or_in_a_skipped_folder_is_read(tmp_path):
    root = tmp_path / "ws"
    _w(tmp_path / "outside" / "auth.js", "exports.a = 1;\n")
    _w(root / "node_modules" / "shared" / "s.js", "exports.a = 1;\n")
    _junction(tmp_path / "outside", root / "lib")
    _junction(root / "node_modules" / "shared", root / "shared")
    model = project.discover(root)
    assert model.files == ["lib/auth.js", "shared/s.js"] and not [n for n in model.notes if "not followed" in n]
