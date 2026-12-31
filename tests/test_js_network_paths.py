"""A path written in a scanned JavaScript project must never reach a filesystem call when it can name
another host: on Windows the call alone logs in to that host.

Every hostile path contains MARK. The Python guard (test_scanned_paths) fails before the real call. In the
Node helper a preload script records and refuses such calls, so no host is ever contacted, even when the
code under test is wrong."""
import json
import os
from pathlib import Path

import pytest

from checks.jsengine import project
from tests.test_scanned_paths import MARK, OTHER_ROOT, guard  # noqa: F401

# Q: stands for a mapped drive. The ids are numbers, so MARK never gets into the test folder's name.
REFS = [*OTHER_ROOT, f"Q:/{MARK}/x", rf"Q:\{MARK}\x"]
_each_ref = pytest.mark.parametrize("ref", REFS, ids=[f"ref{i}" for i in range(len(REFS))])

_PRELOAD = """
const fs = require('fs');
const log = %s;
const append = fs.appendFileSync.bind(fs);
const wrap = (owner, name) => {
  const real = owner[name];
  const checked = function (p, ...rest) {
    if (String(p).includes(%s)) {
      append(log, name + ' ' + p + '\\n');
      throw Object.assign(new Error('refused by the test'), { code: 'ENOENT' });
    }
    return real.call(this, p, ...rest);
  };
  Object.assign(checked, real);
  owner[name] = checked;
};
for (const n of ['statSync', 'lstatSync', 'readFileSync', 'openSync', 'readdirSync', 'existsSync',
  'accessSync', 'readlinkSync', 'opendirSync', 'realpathSync']) wrap(fs, n);
if (fs.realpathSync.native) wrap(fs.realpathSync, 'native');
"""

_APP = "const express = require('express');\nconst app = express();\napp.get('/x', (q, r) => r.json({}));\n"


@pytest.fixture
def calls(tmp_path_factory, monkeypatch, js_mode, guard):  # noqa: F811
    """Paths with MARK that the Node helper handed to the filesystem and that can leave this machine. The
    helper may look on the scanned project's own drive: a base tsconfig or node_modules can sit above it."""
    d = tmp_path_factory.mktemp("preload")
    log = d / "log.txt"
    (d / "guard.cjs").write_text(_PRELOAD % (json.dumps(log.as_posix()), json.dumps(MARK)), encoding="utf-8")
    monkeypatch.setenv("NODE_OPTIONS", f'--require "{(d / "guard.cjs").as_posix()}"')
    guard()

    def seen():
        found = log.read_text(encoding="utf-8").splitlines() if log.is_file() else []
        return [c for c in found if not _own_drive(c.split(" ", 1)[1], tmp_path_factory.getbasetemp())]
    return seen


def _own_drive(path: str, base: Path) -> bool:
    if os.name != "nt":
        return path[:1] == "/" and path[1:2] != "/"
    return path[:2].lower() == base.drive.lower() and path[2:3] in ("/", "\\")


def _model(root: Path, files: dict):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text if isinstance(text, str) else json.dumps(text), encoding="utf-8")
    project.reset_cache()
    return project.get_model(root)


def test_the_node_guard_sees_a_hostile_path(tmp_path, calls, js_mode, ts_helper):
    import subprocess
    subprocess.run([str(ts_helper), "-e", f"require('fs').existsSync('{MARK}/x')"], capture_output=True)
    assert calls() == [f"existsSync {MARK}/x"]


@_each_ref
@pytest.mark.parametrize("field", ["main", "module", "exports"])
def test_package_entry(tmp_path, calls, ref, field):
    model = _model(tmp_path, {
        "package.json": {"name": "root", "workspaces": ["packages/*"]},
        "packages/lib/package.json": {"name": "lib", field: ref}, "packages/lib/index.js": "exports.a = 1;\n",
        "app.js": _APP + "const l = require('lib');\n"})
    assert calls() == [] and "app.js" in model.ir
    assert model.workspace_entries == {"lib": "packages/lib/index.js"}


@_each_ref
def test_workspace_pattern(tmp_path, calls, ref):
    model = _model(tmp_path, {
        "package.json": {"name": "root", "workspaces": [ref, ref + "/*", "!" + ref, "./" + ref, "packages/*"]},
        "packages/lib/package.json": {"name": "lib", "main": "index.js"}, "packages/lib/index.js": "exports.a = 1;\n",
        "app.js": _APP})
    assert calls() == [] and "app.js" in model.ir
    assert "lib" in model.workspace_entries


@_each_ref
@pytest.mark.parametrize("config", [
    lambda r: {"extends": r}, lambda r: {"extends": [r + ".json"]}, lambda r: {"include": [r + "/**/*", "**/*"]},
    lambda r: {"files": [r + ".ts", "app.js"]}, lambda r: {"include": ["**/*"], "exclude": [r]},
    lambda r: {"references": [{"path": r}]},
    lambda r: {"compilerOptions": {"allowJs": True, "typeRoots": [r]}},
    lambda r: {"compilerOptions": {"allowJs": True, "types": [r]}},
    lambda r: {"compilerOptions": {"allowJs": True, "baseUrl": r}},
    lambda r: {"compilerOptions": {"allowJs": True, "paths": {"@/*": [r + "/*"]}}},
    lambda r: {"compilerOptions": {"allowJs": True, "rootDirs": [".", r]}},
], ids=["extends", "extends_list", "include", "files", "exclude", "references", "typeRoots", "types", "baseUrl",
        "paths", "rootDirs"])
def test_tsconfig(tmp_path, calls, ref, config):
    model = _model(tmp_path, {
        "package.json": {"name": "root"}, "tsconfig.json": config(ref),
        "app.js": _APP + "const a = require('@/a');\nconst b = require('./b');\nconst c = require('c');\n",
        "b.js": "exports.b = 1;\n"})
    assert calls() == [] and set(model.ir) == {"app.js", "b.js"}


@_each_ref
@pytest.mark.parametrize("tail", ["", "/node_modules/pkg", "/node_modules/pkg/index.js"])
def test_import(tmp_path, calls, ref, tail):
    spec = json.dumps(ref + tail)
    model = _model(tmp_path, {
        "package.json": {"name": "root"},
        "app.js": _APP + f"const a = require({spec});\nimport({spec});\n",
        "m.ts": f"import x from {spec};\n/// <reference path={spec} />\nexport * from {spec};\n",
        "ref.ts": f"/// <reference path=\"{ref + tail}\" />\n/// <reference types=\"{ref + tail}\" />\nexport const y = 1;\n"})
    assert calls() == [] and "app.js" in model.ir


@_each_ref
def test_passport_registrations_search(tmp_path, calls, ref):
    from checks.jsengine import auth, routes_express
    model = _model(tmp_path, {
        "package.json": {"name": "root", "dependencies": {"passport": "1", "passport-jwt": "4"}},
        "app.js": (_APP.replace("app.get('/x',", "app.get('/x', passport.authenticate('jwt'),").replace(
            "const app", "const passport = require('passport');\n"
            "const { Strategy, ExtractJwt } = require('passport-jwt');\n"
            "passport.use(new Strategy({ secretOrKey: 'k', jwtFromRequest: "
            "ExtractJwt.fromAuthHeaderAsBearerToken() }, (p, done) => done(null, p)));\n"
            f"require({json.dumps(ref)});\nconst app", 1))})
    routes, events = routes_express.discover(model)
    assert [auth.resolve(model, r, events).state for r in routes] == ["unknown"]
    assert calls() == []


def test_scanning_one_package_still_reads_the_base_config_above_it(tmp_path, ts_helper):
    (tmp_path / "tsconfig.base.json").write_text(json.dumps(
        {"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["./web/src/*"]}}}), encoding="utf-8")
    model = _model(tmp_path / "web", {
        "package.json": {"name": "web"}, "tsconfig.json": {"extends": "../tsconfig.base.json"},
        "src/x.ts": "import { b } from '@/b';\nexport const x = b;\n", "src/b.ts": "export const b = 2;\n"})
    assert [i.resolved for i in model.ir["src/x.ts"].imports] == ["src/b.ts"]


def test_ordinary_configs_still_work(tmp_path, js_mode, ts_helper):
    model = _model(tmp_path, {
        "package.json": {"name": "root", "workspaces": ["./packages/*"]},
        "packages/lib/package.json": {"name": "lib", "main": "./src/index.ts"},
        "packages/lib/src/index.ts": "export const a = 1;\n",
        "tsconfig.base.json": {"compilerOptions": {"paths": {"@/*": ["./src/*"]}}},
        "apps/web/tsconfig.json": {"extends": "../../tsconfig.base.json", "include": ["../../src/**/*", "**/*"]},
        "src/x.ts": "import { b } from '@/b';\nexport const x = b;\n", "src/b.ts": "export const b = 2;\n"})
    assert model.workspace_entries == {"lib": "packages/lib/src/index.ts"}
    if js_mode == "helper":
        assert [i.resolved for i in model.ir["src/x.ts"].imports] == ["src/b.ts"]


# A mapped drive spelled so that a stripped or appended part turns it into one: `dist/Q:x` without `dist/`,
# `./Q:x` with an extension added next to it.
_AFTER_JOIN = [f"Q:/{MARK}/x", f"Q:{MARK}/x", f"Q:{MARK}"]


@pytest.mark.parametrize("prefix", ["dist/", "./dist/", "dist/./", "x/", ""])
@pytest.mark.parametrize("ref", [*_AFTER_JOIN, "Q:"], ids=["slash", "relative", "bare", "letter"])
def test_package_entry_behind_dist(tmp_path, calls, prefix, ref):
    model = _model(tmp_path, {
        "package.json": {"name": "root", "workspaces": ["packages/*"]},
        "packages/lib/package.json": {"name": "lib", "main": prefix + ref + (".js" if MARK in ref else "")},
        "packages/lib/index.js": "exports.a = 1;\n", "app.js": _APP})
    assert calls() == [] and "app.js" in model.ir


@pytest.mark.parametrize("spec", [f"./Q:{MARK}", f"./a/Q:{MARK}", f"../Q:{MARK}/x", f".\\Q:{MARK}"],
                         ids=["here", "below", "above", "backslash"])
def test_hidden_source_behind_a_relative_spec(tmp_path, calls, spec):
    from checks.jsengine import auth, routes_express
    s = json.dumps(spec)
    model = _model(tmp_path, {
        "package.json": {"name": "root", "dependencies": {"passport": "1", "passport-jwt": "4"}},
        "app.js": (_APP.replace("app.get('/x',", "app.get('/x', passport.authenticate('jwt'),").replace(
            "const app", "const passport = require('passport');\n"
            "const { Strategy, ExtractJwt } = require('passport-jwt');\n"
            "passport.use(new Strategy({ secretOrKey: 'k', jwtFromRequest: "
            "ExtractJwt.fromAuthHeaderAsBearerToken() }, (p, done) => done(null, p)));\n"
            f"require({s});\nconst app", 1)),
        "b.js": f"export * from {s};\nexport * from './x';\n", "x.js": "export const a = 1;\n",
        "c.js": "const { a } = require('./b');\nconst express = require('express');\n"
                "express().get('/c', a, (q, r) => r.json({}));\n"})
    routes, events = routes_express.discover(model)
    assert {auth.resolve(model, r, events).state for r in routes} == {"unknown"}
    assert calls() == []
