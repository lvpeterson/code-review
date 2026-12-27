# Python Engine Foundation and Routes Implementation Plan (Plan 1 of 4)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the shared Python engine's foundation (`checks/py/`: parsing with a no-silent-skip fallback, project model, call resolution, three-state auth) and move the Flask, FastAPI and Django analyzers onto it with accurate routes, per-route API surface and resolved auth.

**Architecture:** One `PyProject` per scan (cached by root) holds every parsed module, import bindings and a symbol index; `callgraph.py` resolves calls; `auth.py` classifies guards (decorators, dependencies, permission classes, hooks) as protecting / never denying / unknown by reading their definitions. Analyzers stay in `languages/python/`, discover routes, write auth state and API surface into `Route.meta`, and emit AUTH-001 / PY-AUTHZ-004 through `checks/py/auth.py`. Project-level findings (unparsed-file fallback) are emitted once, by the owner framework.

**Tech Stack:** Python 3.10+ stdlib (`ast`, `re`, `dataclasses`, `functools`), pytest. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-11-17-python-design.md` (sections Packaging, Project model, Parsing and degraded mode, Routes, Auth, Environments, API surface per route, Report, and decisions 1, 2, 5, 6, 7 of "Decisions settled after the builder check").

## Global Constraints

- Public repo: fixtures, tests, docs and commit messages are generic -- no client, engagement, target app, local path or person names.
- Do not touch `checks/dnl/` or `languages/dotnet*`.
- Rule ids are quoted string literals in source (the OWASP inventory reads source); every new id gets a row in `core/owasp_web.py`.
- Stdlib `ast` only; no new runtime dependency; Python 3.10+ (`requires-python = ">=3.10"`).
- Docs and comments use `--`, never em-dashes.
- Unknown is REVIEW, never clean: an unresolved auth mechanism yields AUTH-001 at `confidence="REVIEW"`, never "protected".
- Tests run with the repo venv from the worktree root: `../../../.venv/Scripts/python -m pytest` (Windows) / `../../../.venv/bin/python -m pytest` (Linux). Below this is written `PYTEST`.
- Whenever a task adds a rule-id literal reachable from `languages/python/`, the README coverage row changes: regenerate it with `PYTEST tests/test_owasp_readme.py`, and if it fails paste the rows printed by `python -c "import sys; sys.path[:0]=['.','tests']; import owasp_inventory as i; from core.owasp_web import RULES; print('\n'.join(i.coverage_rows(RULES)))"` between the `owasp-coverage` markers in `README.md`.
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. No push, merge or PR.

## Review Focus

1. **`--language python --framework flask` forced on a repo whose detected owner is django** -- project-level findings must still appear exactly once (the owner is chosen among the frameworks actually being run). Test in Task 6.
2. **The same function name defined in two modules** (`views.index` in two apps) -- Django and auth resolution must pick the one the import or `urls.py` reference points at, not the last one indexed (today's `_build_view_index` keys by bare name). Test in Task 10.
3. **A file that parses on 3.12 but not on the running interpreter, or a Python 2 file inside an otherwise fine project** -- the project still analyzes, the file is listed in one note, and fallback findings carry `confidence="REVIEW"`. Test in Task 2.
4. **A decorator that exists only to cache or log (`@cache.cached`, `@limiter.limit`, `@log_calls`) on a public route** -- the route is unprotected (AUTH-001), not "protected" and not REVIEW noise; a resolved auth-named decorator that never denies is PY-AUTHZ-004. Test in Task 5.
5. **Circular imports and recursive helpers** (`a` imports `b` imports `a`; a guard that calls itself) -- resolution terminates and returns a verdict. Tests in Tasks 3 and 5.

---

## File Structure

| File | Responsibility |
|---|---|
| `checks/py/__init__.py` | Package marker, one-line docstring. |
| `checks/py/parse.py` | `ParsedFile`, parse with retry and error classification, regex fallback rules for unparsed files, the unparsed-files note. |
| `checks/py/project.py` | `PyProject`, `Module`, `Symbol`: file walk, source roots, module names, import bindings, symbol index, name resolution, per-root cache. |
| `checks/py/callgraph.py` | Resolve a call inside a symbol to a project `Symbol`; list callees. |
| `checks/py/env.py` | Dev/test module and config-class naming (shared with Plan 3). |
| `checks/py/auth.py` | Three-state auth model, guard classification, route meta writer, AUTH-001 / PY-AUTHZ-004 emitters. |
| `checks/py/surface.py` | Handler return-kind detection (`json` / `html` / unknown) for `api_surface`. |
| `checks/py/owner.py` | Owner-framework choice and project-level findings/notes for the owner. |
| `languages/python/generic_analyzer.py` | `("python", "generic")` analyzer: no routes, project-level findings when owner. |
| `languages/python/flask_analyzer.py`, `fastapi_analyzer.py`, `django_analyzer.py` | Route discovery on `PyProject`, auth via `checks/py/auth.py`. |
| `languages/python/detector.py`, `__init__.py` | Add `generic`. |
| `core/models.py`, `core/owasp_web.py`, `core/base.py`, `enumerator.py`, `core/html_report.py` | `Finding.api_surface`, override in `api_surface_for`, `peer_frameworks`, auth line from `Route.meta`. |
| `tests/owasp_inventory.py` | Count id literals in `checks/py/` package modules. |
| `pyproject.toml` | Add `checks.py` to `packages`. |
| `tests/pyfix.py` | `make_tree(root, files)` test helper. |

---

### Task 1: Package scaffold, `Finding.api_surface`, inventory support for `checks/py/`

**Files:**
- Create: `checks/py/__init__.py`, `tests/pyfix.py`, `tests/test_py_inventory.py`, `tests/test_py_surface_override.py`
- Modify: `core/models.py` (Finding), `core/owasp_web.py:290-300` (`api_surface_for`), `tests/owasp_inventory.py` (`_scan`, `_module_families`, `families_of`), `pyproject.toml` (`packages`)

**Interfaces:**
- Produces: `Finding.api_surface: Optional[bool] = None` (last field of `Finding`); `api_surface_for(result, finding)` returns `finding.api_surface` when it is not `None`, else today's logic. `tests/pyfix.make_tree(root: Path, files: dict[str, str]) -> Path` (writes each relative path, creating parents, UTF-8; returns root). Inventory helpers `owasp_inventory.module_key(rel: str) -> str` (`"checks/auth.py"` -> `"auth"`, `"checks/py/parse.py"` -> `"py.parse"`) and `owasp_inventory.import_key(module: str) -> str | None` (`"checks.auth"` -> `"auth"`, `"checks.py.parse"` -> `"py.parse"`, `"checks.py"` -> `"py"`, else `None`).

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_py_surface_override.py
from core.models import Finding, ScanResult, Route
from core.owasp_web import api_surface_for

def _f(**kw):
    return Finding("SQLI-001", "high", "t", "d", "a.py", 1, **kw)

def test_finding_override_true_beats_framework():
    assert api_surface_for(ScanResult("python", "flask"), _f(api_surface=True)) is True

def test_finding_override_false_beats_api_framework():
    assert api_surface_for(ScanResult("python", "fastapi"), _f(api_surface=False)) is False

def test_no_override_keeps_route_then_framework():
    r = Route("/x", ["GET"], "h", "a.py", 1, meta={"api_surface": True})
    assert api_surface_for(ScanResult("python", "flask"), _f(route=r)) is True
    assert api_surface_for(ScanResult("python", "fastapi"), _f()) is True
    assert api_surface_for(ScanResult("python", "flask"), _f()) is False
```

```python
# tests/test_py_inventory.py
import owasp_inventory as inv

def test_module_key_top_level_and_package():
    assert inv.module_key("checks/auth.py") == "auth"
    assert inv.module_key("checks/py/parse.py") == "py.parse"

def test_import_key():
    assert inv.import_key("checks.auth") == "auth"
    assert inv.import_key("checks.py.parse") == "py.parse"
    assert inv.import_key("checks.py") == "py"
    assert inv.import_key("core.models") is None
```

- [ ] **Step 2: Run to verify they fail**

Run: `PYTEST tests/test_py_surface_override.py tests/test_py_inventory.py -v`
Expected: FAIL (`unexpected keyword argument 'api_surface'`, `module 'owasp_inventory' has no attribute 'module_key'`).

- [ ] **Step 3: Implement**

- `core/models.py`: add `api_surface: Optional[bool] = None` after `owasp` with a comment: set by an analyzer when the finding has no route but is known to sit on (or off) an API surface (Lambda trigger, project-level settings); wins over route and framework in `core/owasp_web.api_surface_for`.
- `core/owasp_web.api_surface_for`: new step 0 (`if finding.api_surface is not None: return finding.api_surface`), docstring renumbered.
- `tests/owasp_inventory.py`: add `module_key` / `import_key`; in `_scan` record imports with `import_key` (covering `from checks import x` -> `x`, `from checks.py import parse` -> `py.parse`, `from checks.py.parse import y` -> `py.parse`, `import checks.py.parse` -> `py.parse`); in `_module_families` / `families_of` replace `Path(rel).stem` with `module_key(rel)` for `checks/` files (EXCLUDED_EDGES keys stay top-level names, so `("aws_lambda", "tf_graph")` still matches). Update the module docstring's rule 2 to say package modules under `checks/` are keyed `pkg.module`.
- `checks/py/__init__.py`: docstring "Shared Python analysis engine (project model, call resolution, auth, taint, rules) used by languages/python/."
- `pyproject.toml`: add `"checks.py"` after `"checks.dnl"`.
- `tests/pyfix.py`: `make_tree` as in Interfaces.

- [ ] **Step 4: Run tests**

Run: `PYTEST tests/test_py_surface_override.py tests/test_py_inventory.py tests/test_owasp_readme.py tests/test_owasp_all_rules.py -v`
Expected: all PASS (README table unchanged: no new ids yet).

- [ ] **Step 5: Commit**

```bash
git add checks/py/__init__.py tests/pyfix.py tests/test_py_inventory.py tests/test_py_surface_override.py core/models.py core/owasp_web.py tests/owasp_inventory.py pyproject.toml
git commit -m "Add checks/py package scaffold, Finding.api_surface override and inventory support for package modules"
```

---

### Task 2: Parsing with retry, error classification and REVIEW fallback

**Files:**
- Create: `checks/py/parse.py`, `tests/test_py_parse.py`
- Modify: `README.md` (coverage row, if it changes)

**Interfaces:**
- Produces:
  - `@dataclass class ParsedFile: path: Path; rel: str; text: str; tree: ast.Module | None; error: str | None` (`error` in `{"python2", "newer-syntax", "syntax"}` or `None`).
  - `parse_file(path: Path, root: Path) -> ParsedFile`
  - `parse_text(text: str, rel: str, path: Path | None = None) -> ParsedFile`
  - `FALLBACK_RULES: list[LineRule]`
  - `fallback_findings(pf: ParsedFile) -> list[Finding]` (empty when `pf.tree` is not `None`; every finding `confidence="REVIEW"`)
  - `unparsed_note(files: list[ParsedFile]) -> str | None`

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_py_parse.py
from checks.py.parse import parse_text, fallback_findings, unparsed_note

def test_valid_source_parses():
    pf = parse_text("x = 1\n", "a.py")
    assert pf.tree is not None and pf.error is None

def test_python2_print_classified():
    pf = parse_text('print "hi"\n', "legacy.py")
    assert pf.tree is None and pf.error == "python2"

def test_python2_except_comma_classified():
    pf = parse_text("try:\n    pass\nexcept Exception, e:\n    pass\n", "legacy.py")
    assert pf.error == "python2"

def test_broken_file_classified_syntax():
    assert parse_text("def f(:\n", "b.py").error == "syntax"

def test_newer_syntax_classified_when_unsupported(monkeypatch):
    import checks.py.parse as p
    monkeypatch.setattr(p, "_try_parse", lambda text, rel: None)  # simulate an interpreter that rejects it
    assert p.parse_text("type Point = tuple[int, int]\n", "n.py").error == "newer-syntax"

def test_fallback_flags_sinks_as_review():
    src = ('print "x"\n'
           'cursor.execute("SELECT * FROM t WHERE id = %s" % uid)\n'
           'data = pickle.loads(blob)\n'
           'subprocess.call(cmd, shell=True)\n'
           'yaml.load(f)\n'
           'requests.get(u, verify=False)\n'
           'DEBUG = True\n'
           'render_template_string(t)\n')
    ids = {(f.check_id, f.line) for f in fallback_findings(parse_text(src, "legacy.py"))}
    assert {("SQLI-001", 2), ("DESER-001", 3), ("CMD-001", 4), ("DESER-001", 5),
            ("PY-CRY-006", 6), ("CONFIG-001", 7), ("PY-SSTI-001", 8)} <= ids
    assert all(f.confidence == "REVIEW" for f in fallback_findings(parse_text(src, "legacy.py")))

def test_fallback_skips_safe_yaml_and_parsed_files():
    assert not fallback_findings(parse_text('print "x"\nyaml.load(f, Loader=yaml.SafeLoader)\n', "l.py"))
    assert fallback_findings(parse_text("cursor.execute('x' % y)\n", "ok.py")) == []

def test_unparsed_note_lists_files_and_reasons():
    files = [parse_text('print "a"\n', f"m{i}.py") for i in range(25)]
    note = unparsed_note(files)
    assert "25 Python file(s) could not be parsed" in note
    assert "m0.py (python2)" in note and "and 5 more" in note
    assert unparsed_note([parse_text("x=1\n", "a.py")]) is None
```

- [ ] **Step 2: Run to verify failure**

Run: `PYTEST tests/test_py_parse.py -v`
Expected: FAIL (`No module named 'checks.py.parse'`).

- [ ] **Step 3: Implement `checks/py/parse.py`**

- `_try_parse(text, rel) -> ast.Module | None`: `ast.parse(text, filename=rel)`, then on `SyntaxError` retry with `feature_version=sys.version_info[:2]`; `None` if both fail. Strip a UTF-8 BOM first.
- Classification when parsing fails: `python2` if any of these match the comment-masked text: `^\s*print\s+[^\s(=]` , `except\s+[\w.]+\s*,\s*\w+\s*:`, `^\s*exec\s+["'\w]`, backtick repr, `ur"`/`ur'` literals, `0[0-7]+\b` octal, `<>` operator; `newer-syntax` if any of: `^\s*type\s+\w+(\[.*\])?\s*=`, `def\s+\w+\[`, `class\s+\w+\[`, `except\*`; else `syntax`.
- `FALLBACK_RULES` (all `confidence="REVIEW"`, severity `medium`, comment style `"hash"`): SQLI-001 (`execute(many)?\(\s*(f["']|["'][^"']*["']\s*(%|\+|\.format))`), DESER-001 (`(c?pickle|marshal|dill|jsonpickle)\.(loads?|decode)\(` and `yaml\.(load|unsafe_load|full_load)\(` with `exclude=r"SafeLoader|CSafeLoader"`), CMD-001 (`shell\s*=\s*True|os\.(system|popen)\(`), PY-INJ-001 (`\b(eval|exec)\(`), PY-CRY-006 (`verify\s*=\s*False|_create_unverified_context|CERT_NONE`), CONFIG-001 (`^\s*DEBUG\s*=\s*True\b`), PY-SSTI-001 (`render_template_string\(`), PY-XSS-001 (`\b(mark_safe|Markup)\(`). Titles and notes name the risk and end with "This file could not be parsed, so this is a pattern match: verify by hand."
- `fallback_findings` also runs `checks.secrets` over the text the same way `checks/aws_lambda.py` does today (read how `scan_file` there calls it and reuse that call).
- `unparsed_note`: `None` when no file has `error`; else `"{n} Python file(s) could not be parsed and got pattern checks only (findings marked REVIEW): " + ", ".join(f"{rel} ({error})" for first 20) + (f", and {n-20} more" if n > 20) + ". Python 2 files and syntax newer than this interpreter cannot be analyzed in depth."`

- [ ] **Step 4: Add the new ids to `core/owasp_web.py`**

Add rows (before the PL/SQL block, under a `# Python engine (checks/py/).` comment): `_add(["PY-INJ-001"], "A05", "A03", "API8")`, `_add(["PY-SSTI-001"], "A05", "A03", "API8")`, `_add(["PY-XSS-001"], "A05", "A03", None)`, `_add(["PY-CRY-006"], "A08", "A08", "API10", "always")`.

- [ ] **Step 5: Run tests**

Run: `PYTEST tests/test_py_parse.py tests/test_owasp_all_rules.py tests/test_owasp_readme.py -v`
Expected: parse tests PASS. `test_owasp_readme` may still pass (parse.py is not yet imported by `languages/python/`); if it fails, regenerate the row per Global Constraints.

- [ ] **Step 6: Commit**

```bash
git add checks/py/parse.py tests/test_py_parse.py core/owasp_web.py README.md
git commit -m "Add Python parsing with error classification and REVIEW pattern fallback for unparsed files"
```

---

### Task 3: Project model -- files, source roots, modules, imports, symbols

**Files:**
- Create: `checks/py/project.py`, `checks/py/env.py`, `tests/test_py_project.py`

**Interfaces:**
- Consumes: `parse_file`, `ParsedFile` (Task 2).
- Produces:
  - `@dataclass class Module: name: str; pf: ParsedFile; is_test: bool; is_package: bool; aliases: list[str]`
  - `@dataclass(frozen=True) class Symbol: module: str; qualname: str; kind: str; node: ast.AST = field(compare=False, hash=False)` (`kind` in `{"function", "class", "method", "assign"}`; `qualname` like `"f"`, `"C"`, `"C.m"`, `"NAME"`).
  - `class PyProject` with attributes `root: Path`, `modules: dict[str, Module]`, `unparsed: list[ParsedFile]` and methods:
    - `module(name: str) -> Module | None` (canonical name or alias)
    - `module_for_rel(rel: str) -> Module | None`
    - `iter_modules(include_tests: bool = False) -> Iterator[Module]`
    - `symbols(module: str) -> dict[str, Symbol]` (top-level functions, classes, methods as `C.m`, module-level simple assignments)
    - `binding(module: str, local: str) -> str | None` (fully qualified dotted target of an import binding: `from .a import b as c` in `pkg.x` -> `binding("pkg.x", "c") == "pkg.a.b"`; `import requests as r` -> `"requests"`; `None` if not imported)
    - `resolve(module: str, dotted: str) -> Symbol | None` (local symbol, else follow import binding through modules and package `__init__` re-exports, up to 10 hops, cycle-safe; `"mod.func"` where `mod` is an imported project module resolves inside it; `None` for externals)
    - `qualify(module: str, dotted: str) -> str` (rewrite the first segment through `binding`, for matching externals against tables: `qualify("app.v", "rq.get") == "requests.get"` when `import requests as rq`)
  - `get_project(root: Path) -> PyProject` (cached by `root.resolve()`), `clear_project_cache() -> None`
  - `checks/py/env.py`: `is_dev_module(rel: str) -> bool`, `is_dev_class(name: str) -> bool`, `is_test_file(rel: str) -> bool`

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_py_project.py
from pathlib import Path
from pyfix import make_tree
from checks.py.project import get_project, clear_project_cache
from checks.py import env

def _proj(tmp_path, files):
    clear_project_cache()
    return get_project(make_tree(tmp_path, files))

def test_module_names_and_package_flag(tmp_path):
    p = _proj(tmp_path, {"app/__init__.py": "", "app/views.py": "def index(): pass\n"})
    assert p.module("app.views").is_package is False
    assert p.module("app").is_package is True

def test_src_layout_root(tmp_path):
    p = _proj(tmp_path, {"pyproject.toml": "", "src/pkg/__init__.py": "", "src/pkg/core.py": "X = 1\n"})
    assert p.module("pkg.core") is not None
    assert p.module("src.pkg.core") is not None  # alias from the target root

def test_manage_py_dir_is_source_root(tmp_path):
    p = _proj(tmp_path, {"backend/manage.py": "", "backend/shop/__init__.py": "", "backend/shop/views.py": ""})
    assert p.module("shop.views") is not None

def test_relative_import_binding_and_resolve(tmp_path):
    p = _proj(tmp_path, {
        "pkg/__init__.py": "from .auth import require_login\n",
        "pkg/auth.py": "def require_login(f):\n    return f\n",
        "pkg/views.py": "from . import auth as a\nfrom pkg import require_login as rl\n",
    })
    assert p.binding("pkg.views", "rl") == "pkg.require_login"
    assert p.resolve("pkg.views", "rl").qualname == "require_login"
    assert p.resolve("pkg.views", "a.require_login").module == "pkg.auth"

def test_external_names_qualify_but_do_not_resolve(tmp_path):
    p = _proj(tmp_path, {"m.py": "import requests as rq\nfrom flask import request\n"})
    assert p.resolve("m", "rq.get") is None
    assert p.qualify("m", "rq.get") == "requests.get"
    assert p.qualify("m", "request.args") == "flask.request.args"

def test_methods_indexed_with_class_prefix(tmp_path):
    p = _proj(tmp_path, {"s.py": "class Svc:\n    def find(self, x):\n        return x\n"})
    assert p.symbols("s")["Svc.find"].kind == "method"

def test_import_cycle_terminates(tmp_path):
    p = _proj(tmp_path, {"a.py": "from b import x\n", "b.py": "from a import x\n"})
    assert p.resolve("a", "x") is None

def test_unparsed_files_collected_and_venv_skipped(tmp_path):
    p = _proj(tmp_path, {"ok.py": "x = 1\n", "old.py": 'print "x"\n',
                         "env/lib/site-packages/dep.py": "y = 1\n", ".tox/t.py": "z = 1\n"})
    assert [pf.rel for pf in p.unparsed] == ["old.py"]
    assert {m.name for m in p.iter_modules()} == {"ok"}

def test_test_files_flagged_and_excluded_by_default(tmp_path):
    p = _proj(tmp_path, {"app.py": "", "tests/test_app.py": "", "conftest.py": ""})
    assert {m.name for m in p.iter_modules()} == {"app"}
    assert p.module("tests.test_app").is_test

def test_cache_is_per_root(tmp_path):
    root = make_tree(tmp_path, {"a.py": ""})
    clear_project_cache()
    assert get_project(root) is get_project(Path(str(root)))

def test_env_naming():
    assert env.is_dev_module("proj/settings/dev.py") and env.is_dev_module("settings_local.py")
    assert not env.is_dev_module("proj/settings/prod.py") and not env.is_dev_module("proj/settings.py")
    assert env.is_dev_class("DevelopmentConfig") and env.is_dev_class("TestingConfig")
    assert not env.is_dev_class("ProductionConfig")
    assert env.is_test_file("tests/test_x.py") and env.is_test_file("x_test.py") and env.is_test_file("conftest.py")
```

- [ ] **Step 2: Run to verify failure**

Run: `PYTEST tests/test_py_project.py -v`
Expected: FAIL (`No module named 'checks.py.project'`).

- [ ] **Step 3: Implement `checks/py/env.py`**

- `is_dev_module`: the file stem, or the stem with a `settings_`/`config_` prefix removed, is one of `dev`, `development`, `local`, `test`, `testing`, `ci` (case-insensitive).
- `is_dev_class`: class name matches `(?i)(dev|development|test|testing|local)` as a whole word or CamelCase segment.
- `is_test_file`: name `test_*.py`, `*_test.py`, `conftest.py`, or any path part `tests`/`test`.

- [ ] **Step 4: Implement `checks/py/project.py`**

- Walk `.py` files with `core.fsutil.iter_files` plus an extra skip set: `env`, `site-packages`, `__pypackages__`, `.tox`, `.nox`, `.eggs`, `*.egg-info` folders, `migrations` is **not** skipped.
- Source roots: the target; every directory holding `pyproject.toml`, `setup.py`, `setup.cfg` or `manage.py`; and `src/` under any of those. Canonical module name comes from the deepest root containing the file; names from the other roots go in `aliases`. `__init__.py` names the package.
- Import bindings per module from `Import`/`ImportFrom` anywhere in the module (relative imports resolved against the module's package; `from x import *` binds every public name of project module `x` lazily at resolve time).
- `resolve` follows: local symbols -> binding -> if the binding target names a project module, return its symbol; if it names `mod.attr`, recurse `resolve(mod, attr)`; carry a visited set; max 10 hops.
- Unparsed files are kept in `unparsed` and not turned into modules.

- [ ] **Step 5: Run tests**

Run: `PYTEST tests/test_py_project.py -v`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add checks/py/project.py checks/py/env.py tests/test_py_project.py
git commit -m "Add Python project model: source roots, module names, import bindings, symbol resolution"
```

---

### Task 4: Call resolution

**Files:**
- Create: `checks/py/callgraph.py`, `tests/test_py_callgraph.py`

**Interfaces:**
- Consumes: `PyProject`, `Symbol` (Task 3).
- Produces:
  - `enclosing_class(project: PyProject, sym: Symbol) -> Symbol | None`
  - `class_bases(project: PyProject, cls: Symbol) -> list[Symbol]` (resolved project bases, transitively, cycle-safe)
  - `find_method(project: PyProject, cls: Symbol, name: str) -> Symbol | None` (own method, else first base defining it, in MRO-like left-to-right depth-first order)
  - `resolve_call(project: PyProject, sym: Symbol, call: ast.Call) -> Symbol | None`
  - `callees(project: PyProject, sym: Symbol) -> list[Symbol]` (unique, in source order; nested functions inside `sym` are walked as part of `sym`)
  - `call_name(project: PyProject, sym: Symbol, call: ast.Call) -> str` (qualified dotted name for unresolved calls, via `PyProject.qualify`; `""` when not a name/attribute chain)

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_py_callgraph.py
import ast
from pyfix import make_tree
from checks.py.project import get_project, clear_project_cache
from checks.py.callgraph import callees, resolve_call, call_name, find_method

def _p(tmp_path, files):
    clear_project_cache()
    return get_project(make_tree(tmp_path, files))

def test_plain_imported_and_module_attr_calls(tmp_path):
    p = _p(tmp_path, {
        "svc.py": "def load(x):\n    return x\n",
        "h.py": "import svc\nfrom svc import load\ndef helper(): pass\n"
                "def view(v):\n    helper()\n    load(v)\n    svc.load(v)\n",
    })
    names = [(s.module, s.qualname) for s in callees(p, p.symbols("h")["view"])]
    assert names == [("h", "helper"), ("svc", "load")]

def test_self_super_and_inherited_methods(tmp_path):
    p = _p(tmp_path, {"c.py":
        "class Base:\n    def check(self): pass\n    def run(self): pass\n"
        "class Child(Base):\n    def run(self):\n        self.check()\n        super().run()\n"})
    got = [s.qualname for s in callees(p, p.symbols("c")["Child.run"])]
    assert got == ["Base.check", "Base.run"]
    assert find_method(p, p.symbols("c")["Child"], "check").qualname == "Base.check"

def test_class_instantiation_resolves_to_class(tmp_path):
    p = _p(tmp_path, {"c.py": "class Svc:\n    pass\ndef f():\n    Svc()\n"})
    assert [s.qualname for s in callees(p, p.symbols("c")["f"])] == ["Svc"]

def test_unresolved_call_name_is_qualified(tmp_path):
    p = _p(tmp_path, {"m.py": "import jwt as j\ndef f(t):\n    j.decode(t)\n"})
    sym = p.symbols("m")["f"]
    call = next(n for n in ast.walk(sym.node) if isinstance(n, ast.Call))
    assert resolve_call(p, sym, call) is None
    assert call_name(p, sym, call) == "jwt.decode"

def test_recursive_function_terminates(tmp_path):
    p = _p(tmp_path, {"r.py": "def f(n):\n    return f(n - 1)\n"})
    assert [s.qualname for s in callees(p, p.symbols("r")["f"])] == ["f"]
```

- [ ] **Step 2: Run to verify failure**

Run: `PYTEST tests/test_py_callgraph.py -v`
Expected: FAIL (`No module named 'checks.py.callgraph'`).

- [ ] **Step 3: Implement `checks/py/callgraph.py`** per Interfaces. `self.x()` / `cls.x()` resolve through `find_method` on the enclosing class; `super().x()` searches the bases only; `Name(...)`/`a.b(...)` go through `PyProject.resolve` from `sym.module`.

- [ ] **Step 4: Run tests**

Run: `PYTEST tests/test_py_callgraph.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add checks/py/callgraph.py tests/test_py_callgraph.py
git commit -m "Add Python call resolution: imports, self/super, inheritance, qualified names for externals"
```

---

### Task 5: Three-state auth model and guard classification

**Files:**
- Create: `checks/py/auth.py`, `tests/test_py_auth.py`
- Modify: `core/owasp_web.py` (PY-AUTHZ-004 row)

**Interfaces:**
- Consumes: `PyProject`, `Symbol`, `callees`, `call_name` (Tasks 3-4).
- Produces:
  - Constants `PROTECTED = "protected"`, `UNPROTECTED = "unprotected"`, `UNKNOWN = "unknown"`.
  - `@dataclass class Guard: name: str; verdict: str; symbol: Symbol | None = None` (`verdict` in `{"protects", "never", "unknown", "not_guard"}`)
  - `body_denies(project: PyProject, sym: Symbol, depth: int = 3) -> bool`
  - `is_auth_named(name: str) -> bool`
  - `classify_guard(project: PyProject, module: str, dotted: str, known: set[str]) -> Guard`
  - `@dataclass class AuthResult: state: str; source: str = ""; unresolved: str = ""; guards: list[Guard] = field(default_factory=list)`
  - `decide(route_guards: list[Guard], globals_: list[tuple[str, str]] ) -> AuthResult` -- `globals_` is a list of `(verdict, source)` for mechanisms that apply to this route, verdict `"protects"` / `"unknown"`; precedence: any route guard `protects` -> PROTECTED (source `"@name"` of the first); else any global `protects` -> PROTECTED (its source); else any route guard or global `unknown` -> UNKNOWN (unresolved names joined); else UNPROTECTED.
  - `apply(route: Route, result: AuthResult) -> None` -- sets `route.meta["auth_state"]`, `["auth_source"]`, `["auth_unresolved"]` (only when non-empty) and replaces `route.auth_decorators` with the names of guards whose verdict is `protects`.
  - `PUBLIC_MARKERS: frozenset[str]` = `{"public", "public_route", "public_endpoint", "allow_anonymous", "no_auth", "skip_auth", "login_not_required", "AllowAny"}`
  - `NON_AUTH_DECORATORS: frozenset[str]` (leaf names never treated as guards even when unresolved): `wraps`, `cached`, `cache_page`, `memoize`, `limit`, `exempt`, `cross_origin`, `staticmethod`, `classmethod`, `property`, `csrf_exempt`, `require_http_methods`, `require_GET`, `require_POST`, `require_safe`, `api_view`, `action`, `swagger_auto_schema`, `extend_schema`, `doc`, `response`, `marshal_with`, `use_kwargs`, `expose`, `retry`, `timeit`, `transaction`, `atomic`, `never_cache`, `vary_on_headers`, `gzip_page`.
  - `missing_auth_findings(routes: list[Route]) -> list[Finding]` -- `"AUTH-001"` for UNPROTECTED (severity `medium` for POST/PUT/PATCH/DELETE, else `low`) and UNKNOWN (same severity, `confidence="REVIEW"`, description names `auth_unresolved`); routes with `explicit_access` are skipped.
  - `never_denies_findings(guards: list[Guard], project: PyProject) -> list[Finding]` -- one `"PY-AUTHZ-004"` (severity `high`) per distinct guard symbol with verdict `never`, at the symbol's file and line.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_py_auth.py
from pyfix import make_tree
from core.models import Route
from checks.py.project import get_project, clear_project_cache
from checks.py import auth as A

KNOWN = {"login_required"}

def _p(tmp_path, files):
    clear_project_cache()
    return get_project(make_tree(tmp_path, files))

GUARDS = (
    "from flask import abort, g, redirect, url_for\nimport jwt\n"
    "def require_admin(f):\n    def w(*a, **k):\n        if not g.user.is_admin:\n            abort(403)\n        return f(*a, **k)\n    return w\n"
    "def needs_token(f):\n    def w(*a, **k):\n        jwt.decode(k['t'], 'k', algorithms=['HS256'])\n        return f(*a, **k)\n    return w\n"
    "def auth_logged(f):\n    def w(*a, **k):\n        print('call')\n        return f(*a, **k)\n    return w\n"
    "def log_calls(f):\n    return f\n"
    "def via_helper(f):\n    def w(*a, **k):\n        _check()\n        return f(*a, **k)\n    return w\n"
    "def _check():\n    if not g.user:\n        return redirect(url_for('login'))\n"
    "def loop_guard(f):\n    return loop_guard(f)\n"
)

def test_classify(tmp_path):
    p = _p(tmp_path, {"g.py": GUARDS, "v.py": "from g import *\nfrom ext import custom_auth, cached\n"})
    v = lambda n: A.classify_guard(p, "v", n, KNOWN).verdict
    assert v("require_admin") == "protects"
    assert v("needs_token") == "protects"          # verifier call counts as deny
    assert v("via_helper") == "protects"           # deny found in a callee
    assert v("auth_logged") == "never"             # auth-named, resolved, no deny
    assert v("log_calls") == "not_guard"           # resolved, not auth-named, no deny
    assert v("custom_auth") == "unknown"           # unresolved, auth-named
    assert v("cached") == "not_guard"              # unresolved, NON_AUTH
    assert v("login_required") == "protects"       # unresolved, known library name
    assert v("loop_guard") == "not_guard"          # recursion terminates

def test_project_definition_beats_known_name(tmp_path):
    p = _p(tmp_path, {"d.py": "def login_required(f):\n    return f\n"})
    assert A.classify_guard(p, "d", "login_required", KNOWN).verdict == "never"

def test_decide_precedence():
    prot, unk, nev = A.Guard("a", "protects"), A.Guard("b", "unknown"), A.Guard("c", "never")
    assert A.decide([unk, prot], []).state == A.PROTECTED
    assert A.decide([unk], []).state == A.UNKNOWN and A.decide([unk], []).unresolved == "b"
    assert A.decide([nev], []).state == A.UNPROTECTED
    assert A.decide([], [("protects", "before_request x")]).source == "before_request x"
    assert A.decide([], [("unknown", "middleware M")]).state == A.UNKNOWN

def test_findings(tmp_path):
    r_unp = Route("/a", ["POST"], "a", "v.py", 1)
    r_unk = Route("/b", ["GET"], "b", "v.py", 2)
    r_pub = Route("/c", ["GET"], "c", "v.py", 3, explicit_access="PermitAll")
    A.apply(r_unp, A.AuthResult(A.UNPROTECTED))
    A.apply(r_unk, A.AuthResult(A.UNKNOWN, unresolved="custom_auth"))
    A.apply(r_pub, A.AuthResult(A.UNPROTECTED))
    fs = A.missing_auth_findings([r_unp, r_unk, r_pub])
    assert [(f.route.path, f.severity, f.confidence) for f in fs] == [("/a", "medium", None), ("/b", "low", "REVIEW")]
    assert "custom_auth" in fs[1].description
    assert r_unk.meta["auth_state"] == "unknown"

def test_never_denies_finding(tmp_path):
    p = _p(tmp_path, {"g.py": GUARDS})
    g = A.classify_guard(p, "g", "auth_logged", KNOWN)
    fs = A.never_denies_findings([g, g], p)
    assert [(f.check_id, f.file, f.severity) for f in fs] == [("PY-AUTHZ-004", "g.py", "high")]
```

- [ ] **Step 2: Run to verify failure**

Run: `PYTEST tests/test_py_auth.py -v`
Expected: FAIL (`No module named 'checks.py.auth'`).

- [ ] **Step 3: Implement `checks/py/auth.py`**

`body_denies(sym)` is true when, anywhere in `sym.node` (nested functions included):
- a `raise` statement (any exception fails the request);
- a call whose qualified name ends with `abort`, `redirect_to_login`, or is a constructor of `HttpResponseForbidden`, `HttpResponseNotAllowed`, `PermissionDenied`, `NotAuthenticated`, `AuthenticationFailed`, `Unauthorized`, `Forbidden`;
- a `redirect(...)`/`HttpResponseRedirect(...)` whose arguments contain a string with `login` or a `url_for('...login...')`;
- a `return` of a tuple whose last element is the literal `401` or `403`, or a call with keyword `status`/`status_code` equal to `401`/`403` or an attribute name containing `401`/`403`;
- inside a method named `has_permission`/`has_object_permission`: a `return` of anything other than the literal `True`;
- an unresolved call whose leaf name matches `(?i)verify|decode|authenticate|check_password|check_auth|validate_token|require_`;
- or a resolved callee (via `callees`) for which `body_denies(callee, depth - 1)` holds; depth 0 stops; a visited set prevents cycles.

`is_auth_named`: `(?i)auth|login|permission|perm_|role|admin|token|jwt|require|protect|secure|staff|superuser|signed_in|logged_in`.

`classify_guard`: leaf = last dotted segment; leaf in `PUBLIC_MARKERS` -> `not_guard` (callers set `explicit_access`); resolve via `PyProject.resolve`; resolved -> `protects` if `body_denies` else (`never` if `is_auth_named(leaf)` else `not_guard`); unresolved -> `protects` if leaf in `known`, `not_guard` if leaf in `NON_AUTH_DECORATORS`, `unknown` if `is_auth_named(leaf)`, else `not_guard`.

- [ ] **Step 4: Add `_add(["PY-AUTHZ-004"], "A01", "A01", "API5")` to the Python engine block of `core/owasp_web.py`.**

- [ ] **Step 5: Run tests**

Run: `PYTEST tests/test_py_auth.py tests/test_owasp_all_rules.py -v`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add checks/py/auth.py tests/test_py_auth.py core/owasp_web.py
git commit -m "Add three-state auth model and guard classification by reading guard definitions"
```

---

### Task 6: Owner framework, generic analyzer, project-level findings

**Files:**
- Create: `checks/py/owner.py`, `languages/python/generic_analyzer.py`, `tests/test_py_owner.py`
- Modify: `core/base.py` (`peer_frameworks`), `enumerator.py` (`_run_frameworks`), `languages/python/detector.py`, `languages/python/__init__.py`, `languages/python/lambda_analyzer.py` (append project-level output), `README.md` (coverage row)

**Interfaces:**
- Consumes: `get_project`, `fallback_findings`, `unparsed_note` (Tasks 2-3).
- Produces:
  - `BaseFrameworkAnalyzer.peer_frameworks: list[str] | None = None` (class attribute; `enumerator._run_frameworks` sets `analyzer.peer_frameworks = list(frameworks)` before `analyze()`).
  - `OWNER_ORDER = ("django", "flask", "fastapi", "generic", "aws_lambda")`
  - `owner_framework(root: Path, running: list[str]) -> str | None` -- first of `OWNER_ORDER` in `running`.
  - `project_level(root: Path, framework: str, peers: list[str] | None) -> tuple[list[Finding], list[str]]` -- `running = peers if peers is not None else detect_frameworks(root) + [framework]`; returns `([], [])` unless `framework` is the owner; else fallback findings for every unparsed file (for test files, per `env.is_test_file`, only SECRET-* findings, as the spec allows) plus the unparsed note (when any).
  - `detect_frameworks` returns `"generic"` (sorted with the rest) when Python sources exist and none of `django`, `flask`, `fastapi` is found.
  - `("python", "generic")` analyzer: `find_routes() -> []`; `analyze()` returns `ScanResult` with `project_level(...)` findings and notes.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_py_owner.py
from pyfix import make_tree
from checks.py.owner import owner_framework, project_level
from checks.py.project import clear_project_cache
from languages.python.detector import detect_frameworks
from languages.python.generic_analyzer import GenericAnalyzer
from languages.python.flask_analyzer import FlaskAnalyzer
from languages.python.django_analyzer import DjangoAnalyzer
import enumerator

OLD = 'print "x"\ncursor.execute("q %s" % v)\n'

def test_owner_order_is_explicit_not_alphabetical():
    assert owner_framework(None, ["aws_lambda", "flask"]) == "flask"
    assert owner_framework(None, ["fastapi", "django"]) == "django"

def test_generic_detected_without_web_framework(tmp_path):
    make_tree(tmp_path, {"tool.py": "import tornado\n"})
    assert detect_frameworks(tmp_path) == ["generic"]

def test_generic_not_added_with_flask(tmp_path):
    make_tree(tmp_path, {"requirements.txt": "flask\n", "app.py": ""})
    assert "generic" not in detect_frameworks(tmp_path)

def test_generic_analyzer_emits_fallback_and_note(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"old.py": OLD, "ok.py": "x = 1\n"})
    res = GenericAnalyzer(tmp_path).analyze()
    assert [f.check_id for f in res.findings] == ["SQLI-001"]
    assert any("could not be parsed" in n for n in res.notes)

def test_only_owner_emits(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "flask\ndjango\n", "manage.py": "", "old.py": OLD})
    assert project_level(tmp_path, "flask", ["django", "flask"]) == ([], [])
    assert project_level(tmp_path, "django", ["django", "flask"])[0]

def test_unparsed_test_file_gets_only_secrets(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"tests/test_old.py": OLD})
    assert [f.check_id for f in GenericAnalyzer(tmp_path).analyze().findings] == []

def test_forced_non_owner_framework_still_emits(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "flask\ndjango\n", "manage.py": "", "old.py": OLD})
    results = enumerator.enumerate_target(tmp_path, force_language="python", force_framework="flask")
    assert sum(f.check_id == "SQLI-001" for r in results for f in r.findings) == 1

def test_full_scan_emits_project_findings_once(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "flask\ndjango\n", "manage.py": "", "old.py": OLD})
    results = [r for r in enumerator.enumerate_target(tmp_path) if r.language == "python"]
    assert sum(f.check_id == "SQLI-001" for r in results for f in r.findings) == 1
```

- [ ] **Step 2: Run to verify failure**

Run: `PYTEST tests/test_py_owner.py -v`
Expected: FAIL (`No module named 'checks.py.owner'`).

- [ ] **Step 3: Implement** `checks/py/owner.py`, `peer_frameworks` (`core/base.py` class attribute with a comment; set in `enumerator._run_frameworks`), the `generic` detection branch, `languages/python/generic_analyzer.py` (class `GenericAnalyzer`, registered `@register("python", "generic")`), its import in `languages/python/__init__.py`, and in `FlaskAnalyzer.analyze`, `FastAPIAnalyzer.analyze`, `DjangoAnalyzer.analyze`, `LambdaAnalyzer.analyze` append `project_level(self.target_path, self.framework, self.peer_frameworks)` findings and notes to the result. `generic` is not added to the root README text as a framework name yet (Plan 4 rewrites the README).

- [ ] **Step 4: Run tests and regenerate the README row**

Run: `PYTEST tests/test_py_owner.py tests/test_owasp_readme.py tests/test_owasp_all_rules.py tests/test_flask_analyzer.py tests/test_fastapi_analyzer.py tests/test_django_analyzer.py tests/test_infra.py tests/test_iac_context.py -v`
Expected: owner tests PASS; `test_owasp_readme` FAILS until the python row is regenerated (the fallback ids are now reachable from `languages/python/`) -- regenerate per Global Constraints and rerun to PASS. Existing analyzer and Lambda tests PASS unchanged.

- [ ] **Step 5: Commit**

```bash
git add checks/py/owner.py languages/python/generic_analyzer.py tests/test_py_owner.py core/base.py enumerator.py languages/python/detector.py languages/python/__init__.py languages/python/flask_analyzer.py languages/python/fastapi_analyzer.py languages/python/django_analyzer.py languages/python/lambda_analyzer.py README.md
git commit -m "Emit Python project-level findings once via an explicit owner framework; add generic Python analyzer"
```

---

### Task 7: Flask routes on the project model, with API surface

**Files:**
- Create: `checks/py/surface.py`, `tests/test_py_flask_routes.py`
- Modify: `languages/python/flask_analyzer.py` (`find_routes`, blueprint prefix logic)

**Interfaces:**
- Consumes: `get_project`, `PyProject.resolve`, `find_method` (Tasks 3-4).
- Produces:
  - `surface.return_kind(project: PyProject, sym: Symbol) -> str | None` -- `"html"` if any `return` returns a call ending in `render_template`, `render`, `TemplateResponse`, `render_to_response`, `HTMLResponse`; `"json"` if any `return` returns `jsonify(...)`, `JsonResponse(...)`, `JSONResponse(...)`, a dict/list literal, a dict/list comprehension, or `Response(...)` with `mimetype`/`content_type`/`media_type` containing `json`; `"html"` wins over `"json"` when both appear; `None` otherwise.
  - Flask routes carry `meta["api_surface"]` (`True` for json or Flask-RESTful/restx/smorest resources, `False` for html, key absent when unknown), `meta["kind"] = "http"`, and `source_file`/`source_start_line`/`source_end_line` for the resolved handler.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_py_flask_routes.py
from pyfix import make_tree
from checks.py.project import clear_project_cache
from languages.python.flask_analyzer import FlaskAnalyzer

def _routes(tmp_path, files):
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "flask\n", **files})
    return {(r.path, tuple(r.methods)): r for r in FlaskAnalyzer(tmp_path).find_routes()}

def test_add_url_rule_and_methodview(tmp_path):
    rs = _routes(tmp_path, {"app.py":
        "from flask import Flask, jsonify\nfrom flask.views import MethodView\napp = Flask(__name__)\n"
        "def ping():\n    return jsonify(ok=True)\n"
        "app.add_url_rule('/ping', 'ping', ping, methods=['GET'])\n"
        "class ItemAPI(MethodView):\n    def get(self, id):\n        return {}\n    def delete(self, id):\n        return {}\n"
        "app.add_url_rule('/items/<int:id>', view_func=ItemAPI.as_view('item'))\n"})
    assert ("/ping", ("GET",)) in rs and rs[("/ping", ("GET",))].meta["api_surface"] is True
    assert ("/items/<int:id>", ("DELETE", "GET")) in rs

def test_restful_add_resource_and_restx_route(tmp_path):
    rs = _routes(tmp_path, {"api.py":
        "from flask import Flask\nfrom flask_restful import Api, Resource\nfrom flask_restx import Namespace\n"
        "app = Flask(__name__)\napi = Api(app, prefix='/api')\nns = Namespace('users', path='/users')\n"
        "class Todo(Resource):\n    def get(self, tid): pass\n    def put(self, tid): pass\n"
        "api.add_resource(Todo, '/todos/<tid>')\n"
        "@ns.route('/<int:uid>')\nclass User(Resource):\n    def get(self, uid): pass\n"})
    assert ("/api/todos/<tid>", ("GET", "PUT")) in rs
    assert rs[("/api/todos/<tid>", ("GET", "PUT"))].meta["api_surface"] is True
    assert ("/users/<int:uid>", ("GET",)) in rs

def test_nested_blueprints_chain_prefixes(tmp_path):
    rs = _routes(tmp_path, {"bp.py":
        "from flask import Flask, Blueprint, render_template\napp = Flask(__name__)\n"
        "parent = Blueprint('p', __name__, url_prefix='/admin')\nchild = Blueprint('c', __name__, url_prefix='/users')\n"
        "@child.route('/')\ndef users():\n    return render_template('u.html')\n"
        "parent.register_blueprint(child)\napp.register_blueprint(parent)\n"})
    r = rs[("/admin/users/", ("GET",))]
    assert r.meta["api_surface"] is False

def test_unknown_return_leaves_api_surface_absent(tmp_path):
    rs = _routes(tmp_path, {"app.py":
        "from flask import Flask\napp = Flask(__name__)\n@app.route('/x')\ndef x():\n    return helper()\n"})
    assert "api_surface" not in rs[("/x", ("GET",))].meta
```

- [ ] **Step 2: Run to verify failure**

Run: `PYTEST tests/test_py_flask_routes.py -v`
Expected: FAIL (routes missing / `KeyError`).

- [ ] **Step 3: Implement** `checks/py/surface.py` and rewrite `FlaskAnalyzer.find_routes` to iterate `get_project(root).iter_modules()` (keep the app-index veto and mock-patch exclusion). Methods for class views: the defined `get/post/put/patch/delete/head/options` methods (uppercased, sorted), else `methods = [...]`. Prefixes: `Api(app, prefix=...)`, `Namespace(path=...)` (default `/<name>`), `api.add_namespace(ns, path=...)` override, blueprint prefixes chained through `register_blueprint` on blueprints (cycle-safe). flask-smorest `Blueprint.route` on a `MethodView` class is handled like `@ns.route`.

- [ ] **Step 4: Run tests**

Run: `PYTEST tests/test_py_flask_routes.py tests/test_flask_analyzer.py -v`
Expected: PASS (existing Flask tests unchanged).

- [ ] **Step 5: Commit**

```bash
git add checks/py/surface.py tests/test_py_flask_routes.py languages/python/flask_analyzer.py
git commit -m "Flask routes on the project model: add_url_rule, MethodView, RESTful/restx, nested blueprints, API surface"
```

---

### Task 8: Flask auth resolution

**Files:**
- Create: `tests/test_py_flask_auth.py`
- Modify: `languages/python/flask_analyzer.py` (`run_baseline_checks`, `analyze`, remove `_detect_global_before_request_auth`)

**Interfaces:**
- Consumes: `classify_guard`, `decide`, `apply`, `missing_auth_findings`, `never_denies_findings`, `PUBLIC_MARKERS` (Task 5).
- Produces: every Flask route has `meta["auth_state"]`; findings AUTH-001 (three-state) and PY-AUTHZ-004; `result.global_auth_source` still set when a protecting app-wide hook exists (for the report link), but AUTH-001 descriptions no longer get the presence-only caveat.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_py_flask_auth.py
from pyfix import make_tree
from checks.py.project import clear_project_cache
from languages.python.flask_analyzer import FlaskAnalyzer

HEAD = "from flask import Flask, Blueprint, abort, g, request\nfrom flask_login import login_required\napp = Flask(__name__)\n"

def _scan(tmp_path, body):
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "flask\n", "app.py": HEAD + body})
    res = FlaskAnalyzer(tmp_path).analyze()
    return {r.path: r for r in res.routes}, res.findings

def test_known_and_resolved_decorators(tmp_path):
    rs, fs = _scan(tmp_path,
        "def admin_only(f):\n    def w(*a, **k):\n        if not g.user.admin:\n            abort(403)\n        return f(*a, **k)\n    return w\n"
        "@app.route('/a')\n@login_required\ndef a(): pass\n"
        "@app.route('/b')\n@admin_only\ndef b(): pass\n"
        "@app.route('/c')\ndef c(): pass\n")
    assert rs["/a"].meta["auth_state"] == "protected" and rs["/b"].meta["auth_source"] == "@admin_only"
    assert rs["/c"].meta["auth_state"] == "unprotected"
    assert [f.route.path for f in fs if f.check_id == "AUTH-001"] == ["/c"]

def test_app_before_request_with_literal_exemptions(tmp_path):
    rs, fs = _scan(tmp_path,
        "PUBLIC = {'login', 'health'}\n"
        "@app.before_request\ndef gate():\n    if request.endpoint in PUBLIC:\n        return\n    if not g.user:\n        abort(401)\n"
        "@app.route('/login', methods=['POST'])\ndef login(): pass\n"
        "@app.route('/data')\ndef data(): pass\n")
    assert rs["/data"].meta["auth_state"] == "protected"
    assert rs["/login"].meta["auth_state"] == "unprotected"

def test_blueprint_before_request_scoped(tmp_path):
    rs, _ = _scan(tmp_path,
        "bp = Blueprint('admin', __name__, url_prefix='/admin')\n"
        "@bp.before_request\ndef gate():\n    if not g.user:\n        abort(401)\n"
        "@bp.route('/x')\ndef x(): pass\n@app.route('/y')\ndef y(): pass\napp.register_blueprint(bp)\n")
    assert rs["/admin/x"].meta["auth_state"] == "protected" and rs["/y"].meta["auth_state"] == "unprotected"

def test_unknown_guard_is_review(tmp_path):
    rs, fs = _scan(tmp_path, "from mylib import require_scope\n@app.route('/z')\n@require_scope('read')\ndef z(): pass\n")
    f = next(f for f in fs if f.check_id == "AUTH-001")
    assert rs["/z"].meta["auth_state"] == "unknown" and f.confidence == "REVIEW"

def test_cache_decorator_is_not_auth_and_never_denies_is_flagged(tmp_path):
    rs, fs = _scan(tmp_path,
        "from flask_caching import Cache\ncache = Cache()\n"
        "def require_login(f):\n    return f\n"
        "@app.route('/p')\n@cache.cached(60)\ndef p(): pass\n"
        "@app.route('/q')\n@require_login\ndef q(): pass\n")
    assert rs["/p"].meta["auth_state"] == "unprotected" and rs["/p"].auth_decorators == []
    assert rs["/q"].meta["auth_state"] == "unprotected"
    assert any(f.check_id == "PY-AUTHZ-004" for f in fs)

def test_methodview_decorators_and_public_marker(tmp_path):
    rs, fs = _scan(tmp_path,
        "from flask.views import MethodView\n"
        "def public(f):\n    return f\n"
        "class V(MethodView):\n    decorators = [login_required]\n    def get(self): pass\n"
        "app.add_url_rule('/v', view_func=V.as_view('v'))\n"
        "@app.route('/open')\n@public\ndef open_(): pass\n")
    assert rs["/v"].meta["auth_state"] == "protected"
    assert rs["/open"].explicit_access == "PermitAll"
    assert not any(f.check_id == "AUTH-001" and f.route.path == "/open" for f in fs)
```

- [ ] **Step 2: Run to verify failure**

Run: `PYTEST tests/test_py_flask_auth.py -v`
Expected: FAIL (`KeyError: 'auth_state'`).

- [ ] **Step 3: Implement** in `flask_analyzer.py`: per route, guards = `classify_guard` for each non-route decorator, plus `MethodView.decorators` / Flask-RESTful `method_decorators` entries; public markers set `explicit_access = "PermitAll"`. Hooks: every function decorated `@<app>.before_request` (app scope) or `@<bp>.before_request` (that blueprint and its nested children) whose body `body_denies` -> global `("protects", "before_request '<name>' in <file>:<line>")`. Exemptions: in that hook, an `if` whose test compares `request.endpoint` (`in` / `==`) or `request.path` (`startswith` / `in` / `==`) against a literal or a module-level literal set/list/tuple and whose body returns without denying -> those endpoint names (default endpoint = handler function name, or the `endpoint=` / `as_view` name) or path prefixes are exempt (the hook does not apply to them); a non-literal exemption -> the hook applies as `"unknown"` to every route in scope. `KNOWN_AUTH_INDICATORS` stays as the `known` set, extended with `fresh_login_required`, `roles_accepted`, `auth_token_required`, `http_auth_required`, `verify_jwt_in_request`. Findings: `missing_auth_findings(routes)` + `never_denies_findings(all guards)` + `idor_checks.check_id_param_routes(routes)` + debug-mode check.

- [ ] **Step 4: Run tests**

Run: `PYTEST tests/test_py_flask_auth.py tests/test_flask_analyzer.py -v`
Expected: new tests PASS. If an existing `test_flask_analyzer.py` assertion relied on the old presence-only behaviour (unfiltered `auth_decorators`, the global caveat text), update it to the three-state result and say why in the commit message (spec decision 7); no assertion that a finding is raised may become "not raised".

- [ ] **Step 5: Commit**

```bash
git add tests/test_py_flask_auth.py languages/python/flask_analyzer.py tests/test_flask_analyzer.py
git commit -m "Flask: three-state auth from resolved decorators, scoped before_request hooks and exemption lists"
```

---

### Task 9: FastAPI routes and auth

**Files:**
- Create: `tests/test_py_fastapi.py`
- Modify: `languages/python/fastapi_analyzer.py`

**Interfaces:**
- Consumes: Tasks 3-5, `surface.return_kind` (Task 7).
- Produces: FastAPI routes from decorators, `add_api_route`, `api_route(methods=...)`, `websocket` (method `"WS"`, `meta["kind"] = "ws"`), sub-app `mount` prefixes (`StaticFiles` mounts listed with `meta["kind"] = "static"`, never flagged); `meta["api_surface"]` `False` only when `response_class=HTMLResponse` or the handler returns `TemplateResponse`, else `True`; `meta["auth_state"]` from `Depends`/`Security` parameter defaults and `Annotated[..., Depends(x)]` annotations, decorator `dependencies=`, router constructor `dependencies=`, `include_router(..., dependencies=...)` (applies to that router's routes, chained), app constructor `dependencies=`, and protecting middleware.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_py_fastapi.py
from pyfix import make_tree
from checks.py.project import clear_project_cache
from languages.python.fastapi_analyzer import FastAPIAnalyzer

HEAD = ("from fastapi import FastAPI, APIRouter, Depends, HTTPException, Security\n"
        "from fastapi.responses import HTMLResponse\nfrom typing import Annotated, Optional\n")
DEPS = ("def current_user(token: str = ''):\n    if not token:\n        raise HTTPException(status_code=401)\n    return token\n"
        "def maybe_user(token: str = '') -> Optional[str]:\n    return token or None\n")

def _scan(tmp_path, body):
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "fastapi\n", "deps.py": HEAD + DEPS, "main.py": HEAD + "from deps import *\n" + body})
    res = FastAPIAnalyzer(tmp_path).analyze()
    return {(r.path, r.methods[0]): r for r in res.routes}, res.findings

def test_param_and_annotated_dependencies(tmp_path):
    rs, _ = _scan(tmp_path, "app = FastAPI()\n"
        "@app.get('/a')\ndef a(u=Depends(current_user)): pass\n"
        "@app.get('/b')\ndef b(u: Annotated[str, Depends(current_user)]): pass\n"
        "@app.get('/c')\ndef c(u=Depends(maybe_user)): pass\n")
    assert rs[("/a", "GET")].meta["auth_state"] == "protected"
    assert rs[("/b", "GET")].meta["auth_state"] == "protected"
    assert rs[("/c", "GET")].meta["auth_state"] == "unprotected"

def test_optional_user_dependency_never_denies(tmp_path):
    _, fs = _scan(tmp_path, "app = FastAPI()\n@app.get('/c')\ndef c(u=Depends(maybe_user)): pass\n")
    assert any(f.check_id == "PY-AUTHZ-004" for f in fs)

def test_router_and_include_router_dependencies(tmp_path):
    rs, _ = _scan(tmp_path, "app = FastAPI()\n"
        "admin = APIRouter(prefix='/admin', dependencies=[Depends(current_user)])\n"
        "items = APIRouter()\nopen_ = APIRouter()\n"
        "@admin.get('/x')\ndef x(): pass\n@items.get('/i')\ndef i(): pass\n@open_.get('/o')\ndef o(): pass\n"
        "app.include_router(admin)\napp.include_router(items, prefix='/v1', dependencies=[Security(current_user)])\napp.include_router(open_)\n")
    assert rs[("/admin/x", "GET")].meta["auth_state"] == "protected"
    assert rs[("/v1/i", "GET")].meta["auth_state"] == "protected"
    assert rs[("/o", "GET")].meta["auth_state"] == "unprotected"

def test_add_api_route_websocket_mount_and_html(tmp_path):
    rs, fs = _scan(tmp_path, "from fastapi.staticfiles import StaticFiles\napp = FastAPI()\nsub = FastAPI()\n"
        "def h(): pass\napp.add_api_route('/h', h, methods=['POST'])\n"
        "@app.websocket('/ws')\nasync def ws(sock): pass\n"
        "@sub.get('/s')\ndef s(): pass\napp.mount('/sub', sub)\napp.mount('/static', StaticFiles(directory='st'))\n"
        "@app.get('/page', response_class=HTMLResponse)\ndef page(): pass\n")
    assert ("/h", "POST") in rs and rs[("/ws", "WS")].meta["kind"] == "ws"
    assert ("/sub/s", "GET") in rs
    assert rs[("/page", "GET")].meta["api_surface"] is False and rs[("/h", "POST")].meta["api_surface"] is True
    assert not any(f.route and f.route.path.startswith("/static") for f in fs)

def test_middleware_gate(tmp_path):
    rs, _ = _scan(tmp_path, "from starlette.middleware.base import BaseHTTPMiddleware\n"
        "from starlette.responses import JSONResponse\n"
        "class Gate(BaseHTTPMiddleware):\n    async def dispatch(self, request, call_next):\n"
        "        if request.url.path.startswith('/public'):\n            return await call_next(request)\n"
        "        if 'authorization' not in request.headers:\n            return JSONResponse({}, status_code=401)\n"
        "        return await call_next(request)\n"
        "app = FastAPI()\napp.add_middleware(Gate)\n"
        "@app.get('/public/x')\ndef px(): pass\n@app.get('/private')\ndef pv(): pass\n")
    assert rs[("/private", "GET")].meta["auth_state"] == "protected"
    assert rs[("/public/x", "GET")].meta["auth_state"] == "unprotected"
```

- [ ] **Step 2: Run to verify failure**

Run: `PYTEST tests/test_py_fastapi.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement** on `get_project`: router graph (`include_router` and `mount`, prefix and dependencies chained, cycle-safe; reuse `core.paths.resolve_mount_prefix` where it fits), guards from every `Depends(x)`/`Security(x)` (parameter defaults, `Annotated` metadata, `dependencies=` lists) classified with `classify_guard` (known set = current `KNOWN_AUTH_INDICATORS` plus `get_current_active_superuser`, `current_active_user`, `HTTPBearer`, `APIKeyHeader`, `OAuth2PasswordBearer`; a `Depends` whose callable is a class resolves to its `__call__` or `__init__`). Middleware: classes passed to `app.add_middleware` or `Middleware(...)` in `FastAPI(middleware=[...])` whose `dispatch`/`__call__` `body_denies` are global guards with path-prefix exemptions read as in Flask (literal `startswith`/`in` comparisons on `request.url.path`). `_extra_param_names` keeps working.

- [ ] **Step 4: Run tests**

Run: `PYTEST tests/test_py_fastapi.py tests/test_fastapi_analyzer.py -v`
Expected: PASS; existing assertions changed only per spec decision 7, with reasons in the commit message.

- [ ] **Step 5: Commit**

```bash
git add tests/test_py_fastapi.py languages/python/fastapi_analyzer.py tests/test_fastapi_analyzer.py
git commit -m "FastAPI: add_api_route, websockets, mounts, API surface and three-state auth from dependencies and middleware"
```

---

### Task 10: Django and DRF routes with derived methods

**Files:**
- Create: `tests/test_py_django_routes.py`
- Modify: `languages/python/django_analyzer.py` (`find_routes`, `_build_view_index` replaced by `PyProject.resolve`), `tests/test_django_analyzer.py` (hardcoded-methods assertions, if any)

**Interfaces:**
- Consumes: Tasks 3-4, `surface.return_kind`.
- Produces: Django routes resolved from `ROOT_URLCONF` (literal in any settings module, else every `urls.py` is a root) through `include()` (module string, imported module, `(patterns, app_name)` tuple or list), views resolved through the importing module's bindings (no bare-name index); DRF router expansion; `meta["methods_unknown"] = True` when methods default; `meta["unreached"] = True` for routes in `urls.py` files not reached from `ROOT_URLCONF`; `meta["api_surface"]`; `meta["view"] = "<module>.<qualname>"`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_py_django_routes.py
from pyfix import make_tree
from checks.py.project import clear_project_cache
from languages.python.django_analyzer import DjangoAnalyzer

def _routes(tmp_path, files):
    clear_project_cache()
    make_tree(tmp_path, {"manage.py": "", "proj/__init__.py": "", "proj/settings.py": "ROOT_URLCONF = 'proj.urls'\n", **files})
    return {(r.path, tuple(r.methods)): r for r in DjangoAnalyzer(tmp_path).find_routes()}

def test_include_prefix_and_same_name_views_in_two_apps(tmp_path):
    rs = _routes(tmp_path, {
        "proj/urls.py": "from django.urls import path, include\nurlpatterns = [path('shop/', include('shop.urls')), path('blog/', include('blog.urls'))]\n",
        "shop/__init__.py": "", "blog/__init__.py": "",
        "shop/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('', views.index)]\n",
        "blog/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('', views.index)]\n",
        "shop/views.py": "from django.views.decorators.http import require_POST\n@require_POST\ndef index(request): pass\n",
        "blog/views.py": "from django.shortcuts import render\ndef index(request):\n    return render(request, 'b.html')\n",
    })
    shop = rs[("shop/", ("POST",))]
    assert shop.source_file.replace("\\", "/") == "shop/views.py"
    blog = next(r for (p, _), r in rs.items() if p == "blog/")
    assert blog.source_file.replace("\\", "/") == "blog/views.py" and blog.meta["methods_unknown"] is True
    assert blog.methods == ["GET", "POST", "PUT", "PATCH", "DELETE"] and blog.meta["api_surface"] is False

def test_class_view_methods_and_api_view(tmp_path):
    rs = _routes(tmp_path, {
        "proj/urls.py": "from django.urls import path\nfrom app import views\n"
                        "urlpatterns = [path('c/', views.C.as_view()), path('f/', views.f), path('g/', views.G.as_view())]\n",
        "app/__init__.py": "",
        "app/views.py": "from django.views import View\nfrom rest_framework.decorators import api_view\n"
                        "from rest_framework.generics import ListCreateAPIView\n"
                        "class C(View):\n    def get(self, r): pass\n    def post(self, r): pass\n"
                        "@api_view(['GET', 'DELETE'])\ndef f(request): pass\n"
                        "class G(ListCreateAPIView):\n    pass\n",
    })
    assert ("c/", ("GET", "POST")) in rs
    assert rs[("f/", ("DELETE", "GET"))].meta["api_surface"] is True
    assert ("g/", ("GET", "POST")) in rs

def test_drf_router_expansion_with_actions(tmp_path):
    rs = _routes(tmp_path, {
        "proj/urls.py": "from django.urls import path, include\nfrom rest_framework.routers import DefaultRouter\n"
                        "from app.views import UserViewSet\nrouter = DefaultRouter()\nrouter.register(r'users', UserViewSet)\n"
                        "urlpatterns = [path('api/', include(router.urls))]\n",
        "app/__init__.py": "",
        "app/views.py": "from rest_framework import viewsets\nfrom rest_framework.decorators import action\n"
                        "class UserViewSet(viewsets.ModelViewSet):\n"
                        "    @action(detail=True, methods=['post'])\n    def set_password(self, request, pk=None): pass\n",
    })
    paths = {p for p, _ in rs}
    assert {"api/users/", "api/users/<pk>/", "api/users/<pk>/set_password/"} <= paths
    assert ("api/users/<pk>/", ("DELETE", "GET", "PATCH", "PUT")) in rs
    assert all(r.meta["api_surface"] is True for r in rs.values())

def test_unreached_urls_still_listed(tmp_path):
    rs = _routes(tmp_path, {
        "proj/urls.py": "urlpatterns = []\n",
        "old/__init__.py": "", "old/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('legacy/', views.v)]\n",
        "old/views.py": "def v(request): pass\n",
    })
    r = next(r for (p, _), r in rs.items() if p == "legacy/")
    assert r.meta["unreached"] is True
```

- [ ] **Step 2: Run to verify failure**

Run: `PYTEST tests/test_py_django_routes.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement** per Interfaces. Method derivation order: class views -> defined handler methods (`get/post/put/patch/delete/head/options`, uppercased, sorted, `head` dropped when `get` exists) or `http_method_names`; DRF generic views from a table (`ListAPIView` GET; `CreateAPIView` POST; `ListCreateAPIView` GET, POST; `RetrieveAPIView` GET; `RetrieveUpdateAPIView` GET, PATCH, PUT; `RetrieveDestroyAPIView` DELETE, GET; `RetrieveUpdateDestroyAPIView` DELETE, GET, PATCH, PUT; `UpdateAPIView` PATCH, PUT; `DestroyAPIView` DELETE), resolved through project bases; viewsets -> list routes `GET`/`POST` (for the actions the class has: `ModelViewSet` all, `ReadOnlyModelViewSet` GET only, mixins by name), detail routes `GET`/`PUT`/`PATCH`/`DELETE`; `@action(detail=..., methods=[...], url_path=...)` default `["GET"]`. Function views -> `@require_http_methods([...])`, `@require_GET`/`@require_POST`/`@require_safe` (GET, HEAD -> `["GET"]`), `@api_view([...])` (default `["GET"]`), `request.method == "X"` / `in (...)` comparisons in the body; else all five verbs + `methods_unknown`. Router detail path uses `<pk>` (or the literal `lookup_url_kwarg`/`lookup_field` on the viewset), Django path style. Router URLs are reached through `include(router.urls)`, `path("", include(router.urls))`, `urlpatterns += router.urls` and `urlpatterns = [...] + router.urls`, with the router variable resolved in the same module. Keep `extra_param_names` via `core.bodyscan`. Update any `test_django_analyzer.py` assertion that encodes the hardcoded `["GET", "POST"]`, with the reason in the commit message.

- [ ] **Step 4: Run tests**

Run: `PYTEST tests/test_py_django_routes.py tests/test_django_analyzer.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add tests/test_py_django_routes.py languages/python/django_analyzer.py tests/test_django_analyzer.py
git commit -m "Django: include() prefixes from ROOT_URLCONF, import-resolved views, DRF routers and derived methods

Replaces the hardcoded GET/POST methods for every Django route with methods
derived from the view; tests asserting the old default are updated."
```

---

### Task 11: Django and DRF auth resolution

**Files:**
- Create: `tests/test_py_django_auth.py`
- Modify: `languages/python/django_analyzer.py` (`run_baseline_checks`, `analyze`, remove `_detect_drf_default_permissions` presence note)

**Interfaces:**
- Consumes: Task 5, Task 10 routes (`meta["view"]`), `env.is_dev_module` (Task 3).
- Produces: `meta["auth_state"]` for every Django route, AUTH-001 / PY-AUTHZ-004 findings; settings read from every non-dev settings module (`settings.py`, `settings/*.py`, `settings_*.py`, following `from .base import *`).

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_py_django_auth.py
from pyfix import make_tree
from checks.py.project import clear_project_cache
from languages.python.django_analyzer import DjangoAnalyzer

VIEWS_HEAD = ("from django.contrib.auth.decorators import login_required\n"
              "from django.contrib.auth.mixins import LoginRequiredMixin\nfrom django.utils.decorators import method_decorator\n"
              "from django.views import View\nfrom rest_framework.views import APIView\n"
              "from rest_framework.permissions import AllowAny, IsAuthenticated, BasePermission\n")

def _scan(tmp_path, views, urls, settings="", extra=None):
    clear_project_cache()
    make_tree(tmp_path, {"manage.py": "", "proj/__init__.py": "",
                         "proj/settings.py": "ROOT_URLCONF = 'proj.urls'\n" + settings,
                         "proj/urls.py": "from django.urls import path\nfrom django.contrib.auth.decorators import login_required\nfrom app import views as v\nurlpatterns = [" + urls + "]\n",
                         "app/__init__.py": "", "app/views.py": VIEWS_HEAD + views, **(extra or {})})
    res = DjangoAnalyzer(tmp_path).analyze()
    return {r.path: r for r in res.routes}, res.findings

def test_decorators_mixins_method_decorator_and_urls_wrapping(tmp_path):
    rs, _ = _scan(tmp_path,
        "@login_required\ndef a(r): pass\n"
        "class B(LoginRequiredMixin, View):\n    def get(self, r): pass\n"
        "@method_decorator(login_required, name='dispatch')\nclass C(View):\n    def get(self, r): pass\n"
        "def d(r): pass\ndef e(r): pass\n",
        "path('a/', v.a), path('b/', v.B.as_view()), path('c/', v.C.as_view()), path('d/', login_required(v.d)), path('e/', v.e)")
    assert {p: r.meta["auth_state"] for p, r in rs.items()} == {
        "a/": "protected", "b/": "protected", "c/": "protected", "d/": "protected", "e/": "unprotected"}

def test_drf_defaults_and_overrides(tmp_path):
    rs, fs = _scan(tmp_path,
        "class P(APIView):\n    def get(self, r): pass\n"
        "class Q(APIView):\n    permission_classes = [AllowAny]\n    def get(self, r): pass\n",
        "path('p/', v.P.as_view()), path('q/', v.Q.as_view())",
        settings="REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}\n")
    assert rs["p/"].meta["auth_state"] == "protected"
    assert rs["q/"].explicit_access == "PermitAll"

def test_drf_missing_default_is_allow_any(tmp_path):
    rs, _ = _scan(tmp_path, "class P(APIView):\n    def get(self, r): pass\n", "path('p/', v.P.as_view())")
    assert rs["p/"].meta["auth_state"] == "unprotected"

def test_dev_only_default_counts_as_absent(tmp_path):
    rs, _ = _scan(tmp_path, "class P(APIView):\n    def get(self, r): pass\n", "path('p/', v.P.as_view())",
                  extra={"proj/settings_dev.py": "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}\n"})
    assert rs["p/"].meta["auth_state"] == "unprotected"

def test_custom_permission_never_denies(tmp_path):
    rs, fs = _scan(tmp_path,
        "class Anyone(BasePermission):\n    def has_permission(self, request, view):\n        return True\n"
        "class Owner(BasePermission):\n    def has_permission(self, request, view):\n        return request.user.is_staff\n"
        "class P(APIView):\n    permission_classes = [Anyone]\n    def get(self, r): pass\n"
        "class Q(APIView):\n    permission_classes = [Owner]\n    def get(self, r): pass\n",
        "path('p/', v.P.as_view()), path('q/', v.Q.as_view())")
    assert rs["p/"].meta["auth_state"] == "unprotected" and rs["q/"].meta["auth_state"] == "protected"
    assert any(f.check_id == "PY-AUTHZ-004" for f in fs)

def test_login_required_middleware(tmp_path):
    rs, _ = _scan(tmp_path,
        "from django.contrib.auth.decorators import login_not_required\n"
        "def a(r): pass\n@login_not_required\ndef b(r): pass\n",
        "path('a/', v.a), path('b/', v.b)",
        settings="MIDDLEWARE = ['django.contrib.auth.middleware.LoginRequiredMiddleware']\n")
    assert rs["a/"].meta["auth_state"] == "protected" and rs["b/"].explicit_access == "PermitAll"
```

- [ ] **Step 2: Run to verify failure**

Run: `PYTEST tests/test_py_django_auth.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement.** Guards per route: view decorators; `method_decorator(x, name="dispatch")` on the class or `@method_decorator(x)` on `dispatch`; mixin bases (`LoginRequiredMixin`, `PermissionRequiredMixin`, `UserPassesTestMixin`, `StaffuserRequiredMixin` count as protecting; project mixins classified by their `dispatch` / `test_func`); wrapping calls in `urls.py` (`login_required(view)`, `staff_member_required(view)`, `permission_required(...)(view)`); DRF `permission_classes` on the view or its project bases (each class classified through `has_permission`; `AllowAny` alone -> `explicit_access = "PermitAll"`; `IsAuthenticated`, `IsAdminUser`, `IsAuthenticatedOrReadOnly` (protects non-GET only: GET/HEAD/OPTIONS routes treat it as unprotected), `DjangoModelPermissions`, `DjangoObjectPermissions`, `TokenHasScope` known). DRF views without `permission_classes` use `REST_FRAMEWORK["DEFAULT_PERMISSION_CLASSES"]` from non-dev settings (missing key -> `AllowAny` -> unprotected). Middleware from non-dev settings `MIDDLEWARE`: `LoginRequiredMiddleware` protects every non-DRF view without `login_not_required`; project middleware classes whose `__call__`/`process_view`/`process_request` `body_denies` protect with path exemptions read as in Flask; unresolved non-Django middleware with an auth-named class -> `"unknown"` global. Known set: current `KNOWN_AUTH_INDICATORS` plus the names above and `user_passes_test`.

- [ ] **Step 4: Run tests**

Run: `PYTEST tests/test_py_django_auth.py tests/test_django_analyzer.py -v`
Expected: PASS (existing assertions changed only per spec decision 7).

- [ ] **Step 5: Commit**

```bash
git add tests/test_py_django_auth.py languages/python/django_analyzer.py tests/test_django_analyzer.py
git commit -m "Django: three-state auth from decorators, mixins, urls wrapping, DRF permissions and middleware"
```

---

### Task 12: Report reads auth state and route meta

**Files:**
- Create: `tests/test_py_report_meta.py`
- Modify: `core/html_report.py` (`_render_auth_route_row`, the route card where methods render)

**Interfaces:**
- Consumes: `Route.meta` keys `auth_state`, `auth_source`, `auth_unresolved`, `methods_unknown`, `unreached`, `kind`.
- Produces: when `auth_state` is present it decides the auth cell: `protected` -> clean, text `auth_source`; `unknown` -> the AUTH-001 finding's severity, text `"unresolved: <auth_unresolved> (REVIEW)"`; `unprotected` -> the finding as today. Routes without `auth_state` (other languages) render exactly as before. `methods_unknown` adds a `methods unknown` badge; `unreached` adds `not reached from ROOT_URLCONF`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_py_report_meta.py
from pathlib import Path
from core.models import Route, Finding
from core.html_report import _render_auth_route_row

def test_protected_shows_source(tmp_path):
    r = Route("/a", ["GET"], "a", "app.py", 1, meta={"auth_state": "protected", "auth_source": "before_request 'gate' in app.py:4"})
    html = _render_auth_route_row(r, None, tmp_path)
    assert "before_request &#x27;gate&#x27; in app.py:4" in html or "before_request 'gate' in app.py:4" in html
    assert 'data-severity="clean"' in html

def test_unknown_shows_unresolved_and_review(tmp_path):
    r = Route("/b", ["GET"], "b", "app.py", 2, meta={"auth_state": "unknown", "auth_unresolved": "require_scope"})
    f = Finding("AUTH-001", "low", "t", "d", "app.py", 2, route=r, confidence="REVIEW")
    html = _render_auth_route_row(r, f, tmp_path)
    assert "unresolved: require_scope (REVIEW)" in html

def test_methods_unknown_and_unreached_badges(tmp_path):
    r = Route("x/", ["GET", "POST", "PUT", "PATCH", "DELETE"], "x", "urls.py", 3,
              meta={"auth_state": "unprotected", "methods_unknown": True, "unreached": True})
    html = _render_auth_route_row(r, None, tmp_path)
    assert "methods unknown" in html and "not reached from ROOT_URLCONF" in html

def test_other_languages_unchanged(tmp_path):
    r = Route("/j", ["GET"], "j", "A.java", 1, auth_decorators=["PreAuthorize"])
    assert "@PreAuthorize" in _render_auth_route_row(r, None, tmp_path)
```

- [ ] **Step 2: Run to verify failure**

Run: `PYTEST tests/test_py_report_meta.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement** in `core/html_report.py` per Interfaces, escaping all meta text with the existing `_esc`.

- [ ] **Step 4: Run tests**

Run: `PYTEST tests/test_py_report_meta.py tests/test_report.py tests/test_report_owasp.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add tests/test_py_report_meta.py core/html_report.py
git commit -m "HTML report: auth cell from resolved auth state; methods-unknown and unreached badges"
```

---

### Task 13: Whole-suite verification and Python README note

**Files:**
- Modify: `languages/python/README.md` (short "Engine (in progress)" section), `README.md` (coverage row if needed)

- [ ] **Step 1: Run the full suite**

Run: `PYTEST -q`
Expected: all tests pass (dotnet helper tests may skip without the .NET SDK, as before).

- [ ] **Step 2: Smoke-scan a synthetic mixed project**

Run: `../../../.venv/Scripts/python main.py tests/fixtures/python_smoke --json <scratchpad>/smoke.json` (any path outside the repo) after creating `tests/fixtures/python_smoke/` with a minimal Flask app (one protected, one unprotected route), a FastAPI router with a dependency, a Django `urls.py` with `include()`, and one Python 2 file.
Expected: JSON lists flask, fastapi and django results, each route with `auth_state` in `meta`, exactly one SQLI-001 REVIEW finding from the Python 2 file, and one unparsed-files note. Keep the fixture (it becomes a regression fixture); add `tests/test_py_smoke.py` asserting those three facts through `enumerator.enumerate_target`.

- [ ] **Step 3: Update `languages/python/README.md`**

Add an "Engine" section at the top: routes and auth now come from `checks/py/` (project model, call resolution, three-state auth); unparsed files get REVIEW pattern checks and a note; `generic` covers Python code with no recognised framework; taint and the remaining rule families arrive in later plans. Remove the stale "Known gap: methods hardcoded" and "auth_decorators isn't filtered" bullets.

- [ ] **Step 4: Run the README and OWASP tests, then commit**

Run: `PYTEST tests/test_owasp_readme.py tests/test_owasp_all_rules.py tests/test_py_smoke.py -v`
Expected: PASS.

```bash
git add languages/python/README.md README.md tests/fixtures/python_smoke tests/test_py_smoke.py
git commit -m "Python engine foundation: smoke fixture, README engine section"
```
