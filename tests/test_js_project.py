import json
from pathlib import Path

from checks.jsengine import project


def _w(root: Path, rel: str, text: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def test_npm_workspaces_found(tmp_path):
    _w(tmp_path, "package.json", json.dumps({"workspaces": ["packages/*"]}))
    _w(tmp_path, "packages/api/package.json",
       json.dumps({"name": "@acme/api", "dependencies": {"express": "^4"}}))
    _w(tmp_path, "packages/db/package.json",
       json.dumps({"name": "@acme/db", "main": "dist/index.js"}))
    _w(tmp_path, "packages/db/src/index.ts", "export const x = 1;\n")
    model = project.discover(tmp_path)
    ws = [p for p in model.packages if p.workspace]
    assert len(ws) == 2
    api = next(p for p in ws if p.name == "@acme/api")
    assert "express" in api.deps
    assert model.workspace_entries["@acme/db"] == "packages/db/src/index.ts"


def test_pnpm_workspace_yaml_parsed(tmp_path):
    _w(tmp_path, "package.json", "{}")
    _w(tmp_path, "pnpm-workspace.yaml", "packages:\n  - 'apps/*'\n  - '!apps/legacy'\n")
    _w(tmp_path, "apps/web/package.json", '{"name": "web"}')
    _w(tmp_path, "apps/legacy/package.json", '{"name": "legacy"}')
    model = project.discover(tmp_path)
    names = {p.name for p in model.packages if p.workspace}
    assert names == {"web"}


def test_jsonc_tsconfig_with_comments_and_trailing_commas(tmp_path):
    p = _w(tmp_path, "tsconfig.json",
           '\ufeff{ // c\n "compilerOptions": {"baseUrl": ".",}, /* x */ }')
    data = project.read_jsonc(p)
    assert data["compilerOptions"]["baseUrl"] == "."


def test_read_jsonc_invalid_adds_note(tmp_path):
    p = _w(tmp_path, "package.json", "{nope")
    notes: list[str] = []
    assert project.read_jsonc(p, notes) == {}
    assert notes and notes[0].startswith("package.json: invalid JSON (")
    assert notes[0].endswith("); ignored")


def test_excluded_files_counted_not_silent(tmp_path):
    _w(tmp_path, "node_modules/x/index.js", "x\n")
    _w(tmp_path, "src/app.min.js", "x\n")
    _w(tmp_path, "src/big.js", "// " + "a" * 1_100_000 + "\n")
    _w(tmp_path, "src/app.js", "const a = 1;\n")
    _w(tmp_path, "src/types.d.ts", "export {};\n")
    model = project.discover(tmp_path)
    assert model.files == ["src/app.js"]
    assert "excluded 1 JS/TS files (generated or third-party dir)" in model.notes
    assert "excluded 1 JS/TS files (minified or bundled)" in model.notes
    assert "excluded 1 JS/TS files (too large)" in model.notes


def test_long_line_few_lines_is_minified(tmp_path):
    _w(tmp_path, "a.js", "var a=" + "1+" * 6000 + "1;\n")
    model = project.discover(tmp_path)
    assert model.files == []
    assert model.excluded["minified or bundled"] == 1


def test_package_of_picks_deepest_dir(tmp_path):
    _w(tmp_path, "package.json", '{"name": "root"}')
    _w(tmp_path, "packages/a/package.json", '{"name": "a"}')
    _w(tmp_path, "packages/a/src/x.js", "1\n")
    _w(tmp_path, "top.js", "1\n")
    model = project.discover(tmp_path)
    assert project.package_of(model, "packages/a/src/x.js").name == "a"
    assert project.package_of(model, "top.js").name == "root"
