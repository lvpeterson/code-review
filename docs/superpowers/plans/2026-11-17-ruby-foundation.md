# Ruby Foundation Implementation Plan (Plan 1 of 4)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the Ruby engine's foundation: a cached project model and IR over tree-sitter, Rails / Sinatra / Grape routes resolved to the code that handles them, effective auth per route, API-surface stamping, an analysis-gaps list in every report format, and the RB-AUTHN / RB-AUTHZ / RB-CSRF rules, every finding tagged with OWASP Web 2025 / Web 2021 / API 2023.

**Architecture:** `languages/ruby/engine/` lowers every `.rb` file and ERB-free Ruby source into a small Ruby-shaped IR (`frontend.py`, `ir.py`), builds one `RubyProject` per scan (constant table, concerns, method resolution order, versions), and runs route resolvers (`rails_routes.py`, `sinatra_routes.py`, `grape_routes.py`) and one auth resolver (`auth.py`) on the IR only -- tree-sitter is touched only by the frontend. `languages/ruby/` registers `rails`, `sinatra` and `grape` analyzers on the shared cached model; `rules_auth.py` emits findings through `findings.rb_finding()`, and `tag_results()` adds the OWASP tags from `core/owasp_web.py`.

**Tech Stack:** Python 3.10+, pytest, `tree-sitter==0.26.0`, `tree-sitter-ruby==0.23.1` (both already pinned). No Ruby interpreter.

**Spec:** `docs/superpowers/specs/2026-11-17-ruby-design.md`

**Later plans (not in scope here):**
- Plan 2: taint evaluator, summaries and solver, source / cleanser / sink tables, callback-action-view flow, ERB views, RB-INJ / XSS / PATH / REDIR / SSRF / DESER / IDOR / LOG-003 / CONSUME; removes the shared IDOR-001 call.
- Plan 3: config reader with version defaults, RB-CFG / XXE / CRY / SEC / SESS / AUTH / LOG / ERR / INT / MASS / RES / DES / INV; registers the `config` analyzer.
- Plan 4: Gemfile / lockfile parsing, advisory and end-of-life tables, RB-SCA, entry points, `tests/test_ruby_owasp_coverage.py`, the per-category table in `languages/ruby/README.md`; registers the `deps` analyzer.

## Global Constraints

- Public repo: fixtures are synthetic and written from scratch; nothing committed names a client, engagement, target app, local path or person. Scan outputs of real apps stay outside the repo.
- Prose and comments use `--`, never em-dashes.
- Tests run from the repo venv: `../../../.venv/Scripts/python.exe -m pytest` on Windows, `.venv/bin/python -m pytest` on Linux, from the repo (or worktree) root. The suite is green before Task 1 and after every task.
- Must run on Linux and Windows: paths compared with `/` separators, files read with `core.fsutil.read_text_safe`.
- Parser: tree-sitter only, imported only in `languages/ruby/engine/frontend.py` (and the existing `languages/ruby/_ts_utils.py` until Task 12 removes it).
- Rule ids are quoted literals of shape `RB-<FAMILY>-NNN`, all under `languages/ruby/` (the OWASP inventory attributes them to the ruby family from their location).
- Every new RB- id is added to `core/owasp_web.py` with `_add`, with the 2025 / 2021 / API codes from the spec's rule catalog, in the same commit that first emits it.
- Severity values `high | medium | low | info`; `confidence="REVIEW"` whenever the verdict depends on something unresolved.
- **Auth states use the ASP.NET Core branch's names and shape** (so one report never mixes two vocabularies): `"protected" | "anonymous" | "unprotected" | "unknown"` (the spec's "authenticated" = `protected`, "none" = `unprotected`), stored as `Route.meta["auth"] = {"state": str, "source": str, "reasons": list[str], "notes": list[str], "authorization": list[str]}`. `Route.auth_decorators = [source]` only when `protected`; `Route.explicit_access = "PermitAll"` when `anonymous`.
- **Never a false safe.** Anything the resolvers cannot evaluate yields `unknown` plus a gap entry, never `protected` or `unprotected`. A resolver that raises turns every route it was resolving into `unknown` with the exception in `reasons` (pattern of `rules_auth_core._failed` on the ASP.NET Core branch).
- Do not touch `checks/dnl/` or `languages/dotnet*`.
- Branch: `feature/ruby-foundation`, cut from the commit holding this plan; rebase onto `main` before merging. Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. No push, no PR unless the user asks.

## Review Focus

1. A `routes.rb` that is valid Ruby but uses constructs the walker does not model (a loop over an array literal of resource names, a helper method called inside `draw`) must keep every route it can see and record a gap, not drop the file (test in Task 5).
2. A controller whose auth callback is defined in a gem concern that is not in the repo (`include Authentication` with no such module in the project) must give `unknown`, not `unprotected` (test in Task 9).
3. A file with a syntax error (tree-sitter `ERROR` node) inside one method must not lose the other methods of the file, and auth depending on that method must be `unknown` (test in Task 2 and Task 9).
4. A Rails app where `routes.rb` exists but yields no routes (all routes drawn by unmodelled code) must produce an RB-AUTHN-002 REVIEW finding at the routes file, not an empty clean result (test in Task 11).
5. The same controller class reopened in two files (`class OrdersController` in `app/controllers` and again in a decorator under `app/decorators`) must merge callbacks from both before auth is resolved (test in Task 3).

---

### Task 1: Report plumbing -- analysis gaps and unknown auth

**Files:**
- Modify: `core/models.py` (`ScanResult`)
- Modify: `core/report.py` (`print_console`, `_scan_result_to_dict`)
- Modify: `core/html_report.py` (`render_html`, `_render_group`)
- Test: `tests/test_report_gaps.py`

**Interfaces:**
- Produces: `ScanResult.analysis_gaps: list[tuple[str, int, str]]` (file, line, reason), `field(default_factory=list)`.
- Produces: JSON key `"analysis_gaps"` per result: list of `[file, line, reason]`.
- Produces: console auth `?` when `not route.auth_decorators and (route.meta.get("auth") or {}).get("state") == "unknown"` -- exactly the ASP.NET Core branch's two lines and comment in `print_console`, so the later merge is a no-op.
- Produces: console line `ANALYSIS GAPS: <n>` after `routes found`, followed by up to 10 entries `  gap: <file>:<line> -- <reason>` and `  ... <k> more` when there are more.
- Produces: HTML amber banner (inline style, `background:#8a5a00;color:#fff`, class `gaps-banner`, `role="status"`) listing the total gap count when any result has gaps, placed after the degraded banner; and in `_render_group` a `<details class="analysis-gaps">` with a summary `Analysis gaps (<n>)` and one `<li>` per gap (`file:line -- reason`, escaped).

- [ ] **Step 1: Write the failing tests**

```python
def test_gaps_default_empty():
    assert ScanResult(language="ruby", framework="rails").analysis_gaps == []

def test_json_has_gaps(tmp_path):
    r = ScanResult(language="ruby", framework="rails", analysis_gaps=[("config/routes.rb", 4, "loop over routes")])
    write_json([r], tmp_path / "o.json")
    assert json.loads((tmp_path / "o.json").read_text())[0]["analysis_gaps"] == [["config/routes.rb", 4, "loop over routes"]]

def test_console_unknown_auth_is_question_mark(capsys):
    route = Route(path="/x", methods=["GET"], handler_name="x#show", file="config/routes.rb", line=2,
                  meta={"auth": {"state": "unknown"}})
    print_console([ScanResult(language="ruby", framework="rails", routes=[route])])
    assert "auth=?" in capsys.readouterr().out

def test_console_lists_gaps(capsys):
    gaps = [(f"a{i}.rb", i, "why") for i in range(12)]
    print_console([ScanResult(language="ruby", framework="rails", analysis_gaps=gaps)])
    out = capsys.readouterr().out
    assert "ANALYSIS GAPS: 12" in out and "gap: a0.rb:0 -- why" in out and "... 2 more" in out

def test_html_banner_and_section(tmp_path):
    r = ScanResult(language="ruby", framework="rails", analysis_gaps=[("app/x.rb", 3, "<dyn>")])
    html = render_html([r], tmp_path)
    assert 'class="gaps-banner"' in html and "Analysis gaps (1)" in html and "&lt;dyn&gt;" in html

def test_html_no_banner_without_gaps(tmp_path):
    assert 'class="gaps-banner"' not in render_html([ScanResult(language="ruby", framework="rails")], tmp_path)
```

- [ ] **Step 2: Run to verify they fail**

Run: `python -m pytest tests/test_report_gaps.py -v`
Expected: FAIL (`unexpected keyword argument 'analysis_gaps'`).

- [ ] **Step 3: Implement the field and the three renderings as specified in Interfaces.**

- [ ] **Step 4: Run the new tests and the full suite**

Run: `python -m pytest tests/test_report_gaps.py -v` then `python -m pytest -q`
Expected: all PASS.

- [ ] **Step 5: Commit** -- `git commit -m "Report analysis gaps and unknown auth in console, JSON and HTML"`

---

### Task 2: Engine package, IR and tree-sitter frontend

**Files:**
- Create: `languages/ruby/engine/__init__.py` (docstring only), `languages/ruby/engine/ir.py`, `languages/ruby/engine/frontend.py`
- Modify: `pyproject.toml` (`packages` += `"languages.ruby.engine"`; `[tool.setuptools.package-data]` += `"languages.ruby.engine" = ["data/*.json"]`)
- Test: `tests/test_rb_frontend.py`

**Interfaces:**
- Produces (`ir.py`, all `@dataclass`):
  - `Expr` kinds via one class `Expr(kind: str, line: int, value: object = None, receiver: Expr | None = None, name: str = "", args: list[Expr] = [], kwargs: dict[str, Expr] = {}, block: Block | None = None, block_pass: Expr | None = None, parts: list[Expr] = [], safe_nav: bool = False)`. `kind` in `"str" | "sym" | "int" | "float" | "nil" | "true" | "false" | "regex" | "interp"` (string with interpolation; `parts`) `| "array"` (`args`) `| "hash"` (`kwargs`, symbol and string keys normalised to `str`; non-literal keys under `"<expr:N>"`) `| "lvar" | "ivar" | "cvar" | "gvar" | "const"` (`value` = full constant path text like `"Admin::Orders"`, leading `::` stripped) `| "self" | "call" | "cmd"` (backtick / `%x`, lowered to `call` with `name="`"`) `| "lambda" | "range" | "other"`.
  - `Block(params: list[str], body: list[Stmt], line: int, end_line: int)`.
  - `Stmt(kind: str, line: int, target: Expr | None = None, expr: Expr | None = None, cond: Expr | None = None, then: list[Stmt] = [], orelse: list[Stmt] = [], negated: bool = False, rescues: list[Rescue] = [], ensure: list[Stmt] = [])`. `kind` in `"expr" | "assign" | "opassign" | "return" | "if"` (`unless` and modifiers become `if` with `negated=True`; ternary stays an `Expr` of kind `"other"` only when nested in an expression, as a statement it is `if`) `| "case" | "loop" | "begin" | "yield" | "break" | "next"`.
  - `Rescue(classes: list[str], var: str | None, body: list[Stmt], line: int)`.
  - `MethodIR(owner: str, name: str, singleton: bool, params: list[str], body: list[Stmt], file: str, line: int, end_line: int, visibility: str, partial: bool)`. `visibility` in `"public" | "private" | "protected"`; `partial=True` when the method's subtree contains an `ERROR` or `MISSING` node.
  - `ClassIR(name: str, kind: str, superclass: str | None, file: str, line: int, end_line: int, body: list[Stmt], methods: list[MethodIR], includes: list[str], extends: list[str], prepends: list[str], concern_included: list[Stmt], concern_class_methods: list[MethodIR])`. `kind` in `"class" | "module"`. `body` holds the class-level statements (callback calls, `helpers do`, verbs) in source order, methods excluded.
  - `FileIR(path: str, classes: list[ClassIR], top: list[Stmt], top_methods: list[MethodIR], errors: list[int])`. `path` is relative to the scan root with `/`; `errors` holds lines of `ERROR` nodes.
- Produces (`frontend.py`): `parse_file(root: Path, path: Path) -> FileIR` and `parse_source(src: str, rel: str = "<mem>") -> FileIR`.

Lowering rules the tests pin (the rest follows the spec's IR section):
- Nested `module A; class B` and `class A::B` both give `ClassIR.name == "A::B"`; superclass text resolved the same way (raw text, not yet resolved against nesting -- Task 3 resolves).
- `private` alone switches visibility for following `def`s; `private def x` and `private :x, :y` set it for named methods.
- `ActiveSupport::Concern`: a module with `extend ActiveSupport::Concern` puts the body of `included do ... end` in `concern_included` and the `def`s of `class_methods do ... end` in `concern_class_methods`.
- Instance-method `def self.x` and `class << self` methods are `singleton=True`.
- Heredocs and `%Q` / `%q` / `%w` / `%i` literals lower to `str` / `interp` / `array`.

- [ ] **Step 1: Write the failing tests**

```python
def test_nested_and_compact_class_names():
    f = parse_source("module Admin\n class OrdersController < ApplicationController\n end\nend\nclass Admin::X < Grape::API; end\n")
    assert [c.name for c in f.classes] == ["Admin", "Admin::OrdersController", "Admin::X"]
    assert f.classes[1].superclass == "ApplicationController" and f.classes[2].superclass == "Grape::API"

def test_callback_call_keeps_symbol_and_kwargs():
    f = parse_source("class C\n before_action :authenticate_user!, only: [:show, :edit]\nend\n")
    call = f.classes[0].body[0].expr
    assert call.kind == "call" and call.name == "before_action"
    assert call.args[0].kind == "sym" and call.args[0].value == "authenticate_user!"
    assert [a.value for a in call.kwargs["only"].args] == ["show", "edit"]

def test_visibility_forms():
    f = parse_source("class C\n def a; end\n private\n def b; end\n public def c; end\n def d; end\n private :d\nend\n")
    assert {m.name: m.visibility for m in f.classes[0].methods} == {"a": "public", "b": "private", "c": "public", "d": "private"}

def test_unless_modifier_lowers_to_negated_if():
    m = parse_source("class C\n def show\n  redirect_to login_path unless current_user\n end\nend\n").classes[0].methods[0]
    s = m.body[0]
    assert s.kind == "if" and s.negated and s.cond.name == "current_user" and s.then[0].expr.name == "redirect_to"

def test_interpolation_parts():
    e = parse_source('x = "a#{params[:id]}b"\n').top[0].expr
    assert e.kind == "interp" and [p.kind for p in e.parts] == ["str", "call", "str"]

def test_concern_bodies():
    f = parse_source("module Auth\n extend ActiveSupport::Concern\n included do\n  before_action :require_login\n end\n class_methods do\n  def x; end\n end\nend\n")
    c = f.classes[0]
    assert c.concern_included[0].expr.name == "before_action" and c.concern_class_methods[0].name == "x"

def test_error_node_marks_only_its_method():
    f = parse_source("class C\n def ok\n  1\n end\n def bad\n  foo(\n end\nend\n")
    by = {m.name: m.partial for m in f.classes[0].methods}
    assert by.get("ok") is False and f.errors

def test_singleton_methods():
    f = parse_source("class C\n def self.a; end\n class << self\n  def b; end\n end\nend\n")
    assert {m.name for m in f.classes[0].methods if m.singleton} == {"a", "b"}
```

- [ ] **Step 2: Run to verify they fail** -- `python -m pytest tests/test_rb_frontend.py -v` (ImportError).

- [ ] **Step 3: Implement `ir.py` dataclasses and `frontend.py` lowering.** Walk tree-sitter nodes by type (`program`, `module`, `class`, `singleton_class`, `method`, `singleton_method`, `call`, `assignment`, `operator_assignment`, `if`/`unless`/`if_modifier`/`unless_modifier`/`conditional`, `case`/`case_match`, `while`/`until`/`for`, `begin`/`rescue`/`ensure`, `string`/`interpolation`/`heredoc_body`, `element_reference` lowered to a `call` named `"[]"`). Unknown node types lower to `Expr(kind="other")` / `Stmt(kind="expr")` -- never dropped silently from statement lists. Use `read_text_safe` for files.

- [ ] **Step 4: Run the tests and the full suite** -- all PASS.

- [ ] **Step 5: Commit** -- `git commit -m "Add Ruby engine IR and tree-sitter frontend"`

---

### Task 3: Project model -- constants, concerns, method lookup, versions

**Files:**
- Create: `languages/ruby/engine/project.py`, `languages/ruby/engine/versions.py`
- Test: `tests/test_rb_project.py`

**Interfaces:**
- Consumes: `frontend.parse_file`, `ir.*` (Task 2).
- Produces (`project.py`):
  - `RUBY_SKIP_DIRS = {"tmp", "log", "coverage", "spec", "test", "public", "storage"}` (on top of `core.fsutil._SKIP_DIRS`).
  - `@dataclass Gap(file: str, line: int, reason: str)`.
  - `class RubyProject` with attributes `root: Path`, `files: dict[str, FileIR]`, `classes: dict[str, ClassInfo]`, `gaps: list[Gap]`, `versions: Versions`, `cache: dict`, and methods:
    - `resolve_const(name: str, nesting: list[str]) -> str | None` -- Ruby lexical lookup: try `nesting[-1]::name`, then outward, then top level; returns the full name if known.
    - `ancestors(cls: str) -> list[str]` -- MRO: prepends (last first), the class, includes (last first, each with its own includes), then the superclass's ancestors. Unknown superclass or module names stay in the list as names with no `ClassInfo` (callers treat them as opaque).
    - `find_method(cls: str, name: str, singleton: bool = False) -> MethodIR | None` -- first match along `ancestors`, including concern `included` bodies' `def`s and `concern_class_methods` for singleton lookup.
    - `class_body(cls: str) -> list[tuple[str, Stmt]]` -- class-level statements of every ancestor that is a project class, root ancestor first, each paired with its owner name; a concern's `concern_included` statements appear at the position of its `include`.
    - `controller_for(ref: str) -> str` -- `"admin/orders"` -> `"Admin::OrdersController"`; `"orders"` -> `"OrdersController"` (camelize each segment, split on `_`).
    - `is_dynamic(cls: str) -> bool` -- the class or a project ancestor defines `method_missing` or calls `define_method`.
    - `gap(file: str, line: int, reason: str) -> None` -- appends a `Gap` once (deduplicated).
  - `@dataclass ClassInfo(name: str, kind: str, superclass: str | None, defs: list[ClassIR])` -- one per constant; reopened classes accumulate `defs` (file order sorted by path), merged methods and body.
  - `get_project(root: Path) -> RubyProject` -- builds once per resolved root and caches it in a module-level dict (pattern of `dotnet_legacy`'s shared model). `reset_cache()` for tests.
- Produces (`versions.py`): `@dataclass Versions(rails: str | None, load_defaults: str | None, ruby: str | None, sinatra: str | None, grape: str | None)` and `read_versions(root: Path) -> Versions`: Rails from `Gemfile.lock` spec lines `    rails (x.y.z)` or `    railties (x.y.z)`, else the first version number in the Gemfile `gem "rails", "..."` requirement; `load_defaults` from `config.load_defaults X.Y` in `config/application.rb`; Ruby from `.ruby-version`, the Gemfile `ruby "x"` directive, or the lockfile `RUBY VERSION` section; Sinatra / Grape from the lockfile. `version_at_least(v: str | None, floor: str) -> bool | None` returns `None` when `v` is None.
- Engines: directories under `engines/`, `components/` or `gems/` holding `lib/**/engine.rb` are walked as part of the same project (their classes carry their own namespace from source).

- [ ] **Step 1: Write the failing tests**

```python
def test_reopened_class_merges(tmp_path):
    w(tmp_path, "app/controllers/orders_controller.rb", "class OrdersController < ApplicationController\n before_action :a\nend\n")
    w(tmp_path, "app/decorators/orders_decorator.rb", "class OrdersController\n before_action :b\nend\n")
    p = get_project(tmp_path)
    names = [s.expr.args[0].value for _, s in p.class_body("OrdersController") if s.expr is not None and s.expr.name == "before_action"]
    assert sorted(names) == ["a", "b"]

def test_ancestors_with_concern(tmp_path):
    w(tmp_path, "app/controllers/concerns/auth.rb", "module Auth\n extend ActiveSupport::Concern\n included do\n  before_action :require_login\n end\nend\n")
    w(tmp_path, "app/controllers/application_controller.rb", "class ApplicationController < ActionController::Base\n include Auth\nend\n")
    w(tmp_path, "app/controllers/x_controller.rb", "class XController < ApplicationController; end\n")
    p = get_project(tmp_path)
    assert p.ancestors("XController")[:3] == ["XController", "ApplicationController", "Auth"]
    assert p.ancestors("XController")[-1] == "ActionController::Base"
    assert any(s.expr.name == "before_action" for owner, s in p.class_body("XController") if owner == "Auth")

def test_lexical_const_resolution(tmp_path):
    w(tmp_path, "a.rb", "module Admin\n class Base; end\n class Users < Base; end\nend\n")
    p = get_project(tmp_path)
    assert p.resolve_const("Base", ["Admin"]) == "Admin::Base"
    assert p.ancestors("Admin::Users")[1] == "Admin::Base"

def test_controller_for():
    assert RubyProject.controller_for("admin/user_roles") == "Admin::UserRolesController"

def test_versions_from_lockfile(tmp_path):
    w(tmp_path, "Gemfile.lock", "GEM\n  specs:\n    rails (7.1.3)\n    sinatra (3.2.0)\n\nRUBY VERSION\n   ruby 3.2.2p53\n")
    w(tmp_path, "config/application.rb", "module App\n class Application < Rails::Application\n  config.load_defaults 7.0\n end\nend\n")
    v = read_versions(tmp_path)
    assert (v.rails, v.sinatra, v.ruby, v.load_defaults) == ("7.1.3", "3.2.0", "3.2.2", "7.0")
    assert version_at_least("5.1.7", "5.2") is False and version_at_least(None, "5.2") is None

def test_parse_error_recorded_as_gap(tmp_path):
    w(tmp_path, "app/x.rb", "class X\n def a(\nend\n")
    assert any(g.file == "app/x.rb" and "parse" in g.reason for g in get_project(tmp_path).gaps)

def test_skips_spec_and_vendor(tmp_path):
    w(tmp_path, "spec/x_spec.rb", "class XSpec; end\n"); w(tmp_path, "vendor/g/y.rb", "class Y; end\n")
    assert get_project(tmp_path).classes == {}
```

(`w` writes a file under `tmp_path`, creating parents; every test calls `reset_cache()` via an autouse fixture.)

- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement `project.py` and `versions.py` as specified.** Each file with `errors` adds one gap `"parse error: file partially analyzed"` at the first error line.
- [ ] **Step 4: Run the tests and the full suite** -- all PASS.
- [ ] **Step 5: Commit** -- `git commit -m "Add Ruby project model: constants, concerns, MRO, versions"`

---

### Task 4: Rails routes -- core DSL

**Files:**
- Create: `languages/ruby/engine/rails_routes.py`
- Test: `tests/test_rb_rails_routes.py`

**Interfaces:**
- Consumes: `RubyProject` (Task 3), `core.paths.join_path_segments`.
- Produces: `@dataclass RailsRoute(verb: str, path: str, controller: str | None, action: str | None, file: str, line: int, kind: str = "action", ctx: dict = {})`. `controller` is the route ref (`"admin/orders"`), `kind` in `"action" | "redirect" | "mounted-app" | "engine"`, `ctx` carries `{"auth": [...], "constraints": [...], "defaults": {...}, "mount": str | None}` from the scope stack.
- Produces: `rails_routes(project: RubyProject) -> list[RailsRoute]` -- walks every `routes.draw` block found in `config/routes.rb` and in-repo engines' `config/routes.rb`; `draw(:name)` loads `config/routes/name.rb` (relative to the file's `config/`) in the current scope.

Semantics the tests pin (from the spec's Rails routes section):
- `resources :orders` -> 8 routes: index GET `/orders`, create POST `/orders`, new GET `/orders/new`, edit GET `/orders/:id/edit`, show GET `/orders/:id`, update PATCH and PUT `/orders/:id`, destroy DELETE `/orders/:id`. `resource :profile` -> 7 (no index, no `:id`), controller `profiles`.
- `only:` / `except:` (symbol or array), `path:`, `controller:`, `module:`, `param:` (renames `:id`).
- Nested `resources :a do resources :b end` -> `/a/:a_id/b...`; `shallow: true` (on the parent or a `shallow do` block) moves `show/edit/update/destroy` of the child to `/b/:id`.
- `member do get :preview end` -> GET `/orders/:id/preview` action `preview`; `collection do ... end` -> `/orders/search`; `get :x, on: :member`.
- `namespace :admin` = path `/admin` + module `admin` (controller refs become `admin/...`); `scope "/v1", module: "api"`; `scope module: :x` (no path); `scope ":locale"`; `controller :pages do get "about" => :about end`.
- Verb targets: `to: "c#a"`, `"path" => "c#a"`, `controller: "c", action: "a"`, bare `get :about` inside `controller`/`resources` blocks, `root "home#index"` / `root to: ...`, `match "x", to: "c#a", via: [:get, :post]` (one route per verb; `via: :all` -> verb `ANY`), `to: redirect("/y")` -> `kind="redirect"`, no controller.
- `concern :commentable do resources :comments end` + `resources :posts, concerns: :commentable` / `concerns :commentable`.
- `constraints(...)` and `defaults(...)` blocks and options push onto `ctx`; a lambda / class constraint is recorded as `{"kind": "lambda", "file", "line", "body": Block}` for Task 9.
- `(.:format)` and other optional segments are dropped from paths.
- Unmodelled statements inside a draw block (loops, method calls not in the DSL, string-built paths) -> `project.gap(file, line, "routes: <construct> not evaluated")`; walking continues with the next statement, and routes inside a loop body whose values are array literals of symbols/strings ARE expanded (one iteration per element) with a gap still recorded.

- [ ] **Step 1: Write the failing tests** -- one test per bullet above, asserting `(verb, path, controller, action)` tuples. Example:

```python
def test_resources_expansion(tmp_path):
    routes = draw(tmp_path, "resources :orders")
    got = {(r.verb, r.path, r.controller, r.action) for r in routes}
    assert ("PUT", "/orders/:id", "orders", "update") in got and ("PATCH", "/orders/:id", "orders", "update") in got
    assert len(routes) == 8

def test_shallow_nesting(tmp_path):
    got = {(r.verb, r.path, r.action) for r in draw(tmp_path, "resources :posts, shallow: true do\n resources :comments\nend")
           if r.controller == "comments"}
    assert ("GET", "/posts/:post_id/comments", "index") in got and ("GET", "/comments/:id", "show") in got

def test_loop_over_literal_array_expands_and_records_gap(tmp_path):
    routes = draw(tmp_path, "%i[a b].each do |n|\n resources n, only: :index\nend\nget 'x', to: 'x#y'")
    assert {r.path for r in routes} == {"/a", "/b", "/x"}
    assert get_project(tmp_path).gaps

def test_unmodelled_call_keeps_following_routes(tmp_path):
    routes = draw(tmp_path, "extra_routes(self)\nget 'x', to: 'x#y'")
    assert [(r.path, r.action) for r in routes] == [("/x", "y")]
    assert any("not evaluated" in g.reason for g in get_project(tmp_path).gaps)
```

(`draw(tmp_path, body)` writes `config/routes.rb` as `Rails.application.routes.draw do\n<body>\nend\n`, resets the cache and returns `rails_routes(get_project(tmp_path))`.)

- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement `rails_routes` as a recursive walker over IR statements with an immutable scope record (`path_parts`, `module_parts`, `controller`, `name_prefix`, `shallow`, `ctx`).**
- [ ] **Step 4: Run the tests and the full suite** -- all PASS.
- [ ] **Step 5: Commit** -- `git commit -m "Resolve the Rails routing DSL"`

---

### Task 5: Rails routes -- Devise, mounts, action resolution

**Files:**
- Modify: `languages/ruby/engine/rails_routes.py`
- Create: `languages/ruby/engine/tables.py` (route-related tables only in this plan; later plans add theirs)
- Test: `tests/test_rb_rails_routes_resolve.py`

**Interfaces:**
- Consumes: Task 4's `RailsRoute`, `rails_routes`.
- Produces (`tables.py`): `DEVISE_ROUTES: dict[str, list[tuple[str, str, str, str]]]` keyed by Devise module (`database_authenticatable`, `registerable`, `recoverable`, `confirmable`, `lockable`, `omniauthable`) to `(verb, path_suffix, controller_suffix, action)`, e.g. `("POST", "/sign_in", "sessions", "create")`; default modules when `devise_for` gives none: `database_authenticatable`, `registerable`, `recoverable`. `KNOWN_MOUNTED_APPS: dict[str, dict]` keyed by constant (`"Sidekiq::Web"`, `"Resque::Server"`, `"RailsAdmin::Engine"`, `"Flipper::UI"`, `"GraphiQL::Rails::Engine"`, `"LetterOpenerWeb::Engine"`, `"PgHero::Engine"`, `"Blazer::Engine"`, `"MissionControl::Jobs::Engine"`, `"Coverband::Reporters::Web"`) to `{"admin": True, "dev_only": bool}`.
- Produces: `devise_for :users` (with `skip:`, `only:`, `controllers: { sessions: "users/sessions" }`, `path:`) expands from `DEVISE_ROUTES` with controller refs `devise/sessions` (or the override) and `ctx["devise"] = True`. `devise_scope`, `authenticate :user do`, `authenticated :user do`, `unauthenticated do` push `{"kind": "devise", "scope": "user", "mode": "authenticate"|"authenticated"|"unauthenticated", "file", "line"}` onto `ctx["auth"]`.
- Produces: `mount X => "/p"` / `mount X, at: "/p"`: X a project `Rails::Engine` subclass -> its own routes are drawn under `/p` (`kind="action"`, refs keep the engine's namespace); X a project `Grape::API` subclass -> one placeholder `RailsRoute(kind="engine", ctx["mount"]=X)` that Task 7 expands; X in `KNOWN_MOUNTED_APPS` or anything else -> `RailsRoute(verb="ANY", kind="mounted-app", ctx["mount"]=X)`.
- Produces: `@dataclass ResolvedAction(cls: str | None, method: MethodIR | None, template: str | None, file: str | None, start: int | None, end: int | None)` and `resolve_action(project: RubyProject, route: RailsRoute) -> ResolvedAction`: controller class via `controller_for` + `resolve_const`, then `find_method(cls, action)` (public methods only; a private method of that name does not count); with no method, the first existing `app/views/<controller>/<action>.*` file -> `template` (implicit render). Missing class or missing action and template -> gap `"route target <ref>#<action> not found"` and an all-`None` result.
- Produces: `request_param_names(method: MethodIR | None) -> list[str]` -- literal keys of `params[...]`, `params.fetch(...)`, `params.require(...)`, `params.dig(...)` reads in the method body (used for `extra_param_names`; Task 12 adds the callbacks' reads).

- [ ] **Step 1: Write the failing tests:** `devise_for :users` gives POST `/users/sign_in` -> `devise/sessions#create` and `skip: [:registrations]` removes registration routes; `authenticate :user do resources :x end` puts a devise entry with `mode == "authenticate"` on the x routes' `ctx["auth"]`; `mount Sidekiq::Web => "/sidekiq"` gives one `mounted-app` route at `/sidekiq`; an in-repo engine (`engines/blog/lib/blog/engine.rb` with `module Blog; class Engine < ::Rails::Engine; isolate_namespace Blog; end; end` and `engines/blog/config/routes.rb` drawing `resources :posts`) mounted at `/blog` gives GET `/blog/posts` with controller ref `blog/posts`; `resolve_action` finds a public method and its line range, falls back to a template for an action with no method, and returns all `None` plus a gap for a missing controller; `request_param_names` returns `["id", "order"]` for a body reading `params[:id]` and `params.require(:order)`.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run the tests and the full suite** -- all PASS.
- [ ] **Step 5: Commit** -- `git commit -m "Resolve Devise routes, mounts and Rails actions"`

---

### Task 6: Sinatra routes

**Files:**
- Create: `languages/ruby/engine/sinatra_routes.py`
- Test: `tests/test_rb_sinatra_routes.py`

**Interfaces:**
- Consumes: `RubyProject`.
- Produces: `@dataclass SinatraRoute(verb: str, path: str, app: str, file: str, line: int, end_line: int, block: Block, conditions: dict)` where `app` is `"<classic>"` or the modular class name; and `@dataclass SinatraApp(name: str, file: str, filters: list[tuple[str, str | None, Block, int]], helpers: list[MethodIR], middleware: list[tuple[str, int, str]], settings: dict[str, Expr], prefix: str)` -- filters as `(kind "before"|"after", path pattern or None, block, line)`, middleware as `(constant, line, file)`.
- Produces: `sinatra_apps(project: RubyProject) -> tuple[list[SinatraApp], list[SinatraRoute]]`:
  - verbs `get post put patch delete options head link unlink`; string, regex (path text kept as `regex:<source>`) and `mustermann` patterns;
  - classic app = top-level statements of files that call verbs at top level; modular = classes whose ancestors include `Sinatra::Base` or `Sinatra::Application`;
  - `namespace "/api" do ... end` (sinatra-contrib) prefixes nested routes and filters;
  - `helpers do def x ... end end` and `helpers ModuleName` (project module's methods) collected; `set` / `enable` / `disable` into `settings` (`enable :sessions` -> `settings["sessions"] = Expr(kind="true")`);
  - `use X` inside the class into `middleware`;
  - `config.ru`: `map "/p" do run App end` sets `App.prefix = "/p"` and route paths are prefixed; `use X` lines above `run App` / inside the `map` block are appended to that app's middleware with the `config.ru` file and line.

- [ ] **Step 1: Write the failing tests:** a classic `get '/users/:id' do ... end` gives `("GET", "/users/:id", "<classic>")` with the block's line range; a modular `class Api < Sinatra::Base` with `namespace '/v1' do get '/x' do end end` gives `/v1/x` under `Api`; `config.ru` with `use Rack::Auth::Basic do |u, p| ... end` and `map '/admin' do run AdminApp end` gives AdminApp routes prefixed `/admin` and `Rack::Auth::Basic` in AdminApp's middleware; `before '/admin/*' do halt 401 unless ok? end` is recorded with pattern `/admin/*`; `helpers AuthHelpers` pulls the project module's methods.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run the tests and the full suite** -- all PASS.
- [ ] **Step 5: Commit** -- `git commit -m "Resolve Sinatra classic and modular routes"`

---

### Task 7: Grape routes

**Files:**
- Create: `languages/ruby/engine/grape_routes.py`
- Test: `tests/test_rb_grape_routes.py`

**Interfaces:**
- Consumes: `RubyProject`, Task 5's mount placeholders (`RailsRoute(kind="engine")`).
- Produces: `@dataclass GrapeRoute(verb: str, path: str, api: str, file: str, line: int, end_line: int, block: Block, params: list[tuple[str, str | None, bool]], filters: list[Block], helpers: list[MethodIR], version: dict)` -- `params` as `(name, type text or None, required)` from the enclosing `params do ... end` blocks; `filters` are the `before` blocks in scope (outermost first); `version` `{"value": "v1", "using": "path"|"header"|"param"|"accept_version_header"}`.
- Produces: `grape_routes(project: RubyProject, mounts: dict[str, str] | None = None) -> list[GrapeRoute]` -- `mounts` maps an API constant to its Rails mount path. Walks every class whose ancestors include `Grape::API` or `Grape::API::Instance`: `prefix`, `version` (path versions add a segment after the prefix), `namespace` / `resource` / `resources` / `group` / `segment` (string or symbol), `route_param :id` (adds `/:id`), verbs and `route :any, "x"`, `mount Other` / `mount Other => "/x"` (recursive, cycle-safe; an unknown constant is a gap), `helpers do ... end` and `helpers Module`. Only root APIs (not mounted by another API) are walked as roots; their path starts at their Rails mount path when given.

- [ ] **Step 1: Write the failing tests:** `class API < Grape::API; prefix :api; version "v1", using: :path; resource :orders do route_param :id do get do end end end end` gives `("GET", "/api/v1/orders/:id")`; a `params do requires :id, type: Integer end` block before the verb records `("id", "Integer", True)`; `mount V2::Orders` inside `API` pulls in V2 routes under API's prefix; a Rails `mount API => "/"` makes `grape_routes(project, {"API": "/"})` start at `/`; `mount Missing::Thing` records a gap.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run the tests and the full suite** -- all PASS.
- [ ] **Step 5: Commit** -- `git commit -m "Resolve Grape API routes and mounts"`

---

### Task 8: Deny classifier and authenticator tables

**Files:**
- Create: `languages/ruby/engine/deny.py`
- Modify: `languages/ruby/engine/tables.py`
- Test: `tests/test_rb_deny.py`

**Interfaces:**
- Consumes: IR, `RubyProject.find_method`.
- Produces (`tables.py`): `KNOWN_AUTHENTICATORS: set[str]` -- `authenticate_user!` and the general pattern `authenticate_<scope>!` (matched by regex `^authenticate_[a-z_]+!$`), `authenticate!`, `http_basic_authenticate_with`, `authenticate_or_request_with_http_basic`, `authenticate_or_request_with_http_token`, `authenticate_or_request_with_http_digest`, `doorkeeper_authorize!`, `require_authentication`, `require_login` (only counted when the project does not define it -- a project definition is classified instead), `login_required`; `KNOWN_AUTHORIZERS: set[str]` -- `authorize`, `authorize!`, `policy_scope`, `authorized_scope`, `load_and_authorize_resource`, `authorize_resource`; `KNOWN_AUTH_MIDDLEWARE: set[str]` -- `Rack::Auth::Basic`, `Rack::Auth::Digest::MD5`, `Warden::Manager`, `Rack::JWT::Auth`, `OmniAuth::Builder` is NOT in it (it does not deny). `DENY_STATUSES = {401, 403, "unauthorized", "forbidden"}`.
- Produces (`deny.py`): `DENIES, NEVER, UNKNOWN = "denies", "never", "unknown"` and `classify_method(project: RubyProject, cls: str | None, method: MethodIR, depth: int = 0) -> tuple[str, list[str]]` (verdict, reasons) and `classify_block(project, cls, block: Block | list[Stmt], depth=0) -> tuple[str, list[str]]`. A deny statement is any of: `redirect_to ...`, `head :unauthorized|:forbidden|401|403`, `render ... status: <DENY_STATUSES>`, `raise ...`, `throw :warden` / `throw :halt`, Sinatra `halt 401|403 ...` / `halt` with a deny status first arg / `error 401|403`, `redirect ...`, Grape `error!(..., 401|403)`, a call to a known authenticator, or a call to a project method classified `DENIES` (recursion capped at depth 4 -- beyond is `UNKNOWN`). Verdict rules: `DENIES` when the body contains an unconditional deny, or a deny guarded by a condition that tests absence of a user (`unless current_user`, `unless user_signed_in?`, `if current_user.nil?`, `unless session[:user_id]`, `unless logged_in?`, `unless warden.authenticated?`, any negated predicate ending in `signed_in?`, `logged_in?`, `authenticated?`, `current_<x>`) and reaches no `return` / `next` before it; `NEVER` when no deny statement and no call to an unclassifiable method occurs; `UNKNOWN` otherwise (deny under some other condition, `partial` method, call to an unresolved method that could deny, dynamic dispatch with a non-literal name). Reasons name the line and construct.

- [ ] **Step 1: Write the failing tests** (each builds a one-class project from source and classifies one method):

```python
@pytest.mark.parametrize("body,verdict", [
    ("redirect_to login_path unless current_user", "denies"),
    ("head :unauthorized unless user_signed_in?", "denies"),
    ("return if current_user\nrender json: {}, status: 401", "unknown"),
    ("@x = 1", "never"),
    ("raise NotAuthorized unless current_user.admin?", "unknown"),
    ("authenticate_user!", "denies"),
    ("helper_that_denies", "denies"),          # project method: redirect_to unless current_user
    ("gem_helper_not_in_repo", "unknown"),
    ("send(params[:m])", "unknown"),
])
def test_classify(tmp_path, body, verdict): ...

def test_partial_method_is_unknown(tmp_path): ...
def test_recursion_cap_is_unknown(tmp_path): ...  # a calls b calls a
def test_sinatra_halt_401_denies(tmp_path): ...
def test_grape_error_bang_403_denies(tmp_path): ...
```

`raise ... unless current_user.admin?` is `unknown` for authentication (it is an authorization check; Task 9 records it under `authorization`).
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run the tests and the full suite** -- all PASS.
- [ ] **Step 5: Commit** -- `git commit -m "Classify Ruby methods and blocks that deny unauthenticated requests"`

---

### Task 9: Rails auth resolver

**Files:**
- Create: `languages/ruby/engine/auth.py`
- Test: `tests/test_rb_auth_rails.py`

**Interfaces:**
- Consumes: Tasks 3, 5, 8.
- Produces: `PROTECTED, ANONYMOUS, UNPROTECTED, UNKNOWN = "protected", "anonymous", "unprotected", "unknown"`; `@dataclass AuthInfo(state: str, source: str, reasons: list[str], notes: list[str], authorization: list[str], skipped: list[str])` with `.as_meta() -> dict` (the Global Constraints shape; `skipped` goes into `notes` as `"skipped: <name> at <file>:<line>"`).
- Produces: `resolve_rails(project: RubyProject, route: RailsRoute, action: ResolvedAction) -> AuthInfo`, following the spec's Auth / Rails steps:
  1. Callbacks from `project.class_body(cls)` in order: `before_action`, `prepend_before_action` (moved to the front), `append_before_action`, `around_action`, `*_filter` aliases, with `only:` / `except:` (symbol or array) / `if:` / `unless:`; `skip_before_action` / `skip_around_action` / `skip_filter` remove earlier callbacks of that name for the matching actions (`raise: false` accepted).
  2. Each applicable callback: name in `KNOWN_AUTHENTICATORS` (and not a project method) -> authenticator; project method -> `classify_method`; a lambda / proc / block callback, a name with no project definition and not known, or any `if:` / `unless:` option -> unknown candidate.
  3. A skipped authenticator for this action -> recorded in `skipped`.
  4. Inline check: `classify_block` on the action body's statements up to the first `render` / `respond_to` / `redirect_to` / model call (`<Const>.<method>`), `DENIES` -> authenticator with source `"inline <file>:<line>"`.
  5. Route context: `ctx["auth"]` devise `authenticate` / `authenticated` -> authenticator; `unauthenticated` -> no effect; a lambda constraint whose body references `warden`, `session`, `current_user` or `user_signed_in?` -> authenticator; any other lambda / class constraint -> unknown candidate.
  6. `project.is_dynamic(cls)`, `action.method.partial`, an unresolved controller class (`action.cls is None`), or an opaque ancestor between the class and `ActionController::Base` / `ActionController::API` (an ancestor name with no `ClassInfo` that is not a framework base) -> unknown candidate with that reason.
  7. State: `PROTECTED` if any authenticator applies (unknown candidates become `notes`); else `ANONYMOUS` if `skipped` is non-empty; else `UNKNOWN` if any unknown candidate; else `UNPROTECTED`. `source` is the first authenticator's description (`"before_action authenticate_user! (app/controllers/application_controller.rb:2)"`).
  8. Authorization: `KNOWN_AUTHORIZERS` calls in the action body or in its applicable callbacks, `after_action :verify_authorized` / `:verify_policy_scoped`, `check_authorization`, and `raise` / deny statements guarded by a role predicate (`admin?`, `role ==`, `has_role?`, `can?`) -> one entry each in `authorization`.
- Produces: `resolve_rails_safe(project, route, action) -> AuthInfo` -- wraps `resolve_rails`; on any exception returns `AuthInfo(UNKNOWN, "none", [f"{type(e).__name__}: {e}"], [], [], [])`.
- Produces: `rails_auth_note(project) -> tuple[str, int, str] | None` -- the `ApplicationController` authenticator (file, line, description) for `ScanResult.global_auth_source`, only when it is unconditional (no `only:` / `except:` / `if:` / `unless:`).

- [ ] **Step 1: Write the failing tests:** global `before_action :authenticate_user!` on ApplicationController -> `protected`; same plus `skip_before_action :authenticate_user!, only: [:index]` -> index `anonymous` (and `skipped` filled), show `protected`; `before_action :authenticate_user!, if: :api?` -> `unknown`; a lambda callback -> `unknown`; `include Authentication` with no such module in the project and nothing else -> `unknown` (Review Focus 2); a project `require_login` that does `redirect_to login_path unless current_user` -> `protected` with the method as source; a `require_login` that only sets `@x` -> `unprotected`; inline `redirect_to login_path unless current_user` in the action -> `protected` with an `inline` source; `define_method` in the controller with nothing else -> `unknown`; `authenticate :user do` route context -> `protected`; a partial (parse-error) callback method -> `unknown` (Review Focus 3); Pundit `authorize @order` in the action -> one `authorization` entry; `resolve_rails_safe` with a monkeypatched `resolve_rails` that raises -> `unknown` with the exception text.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run the tests and the full suite** -- all PASS.
- [ ] **Step 5: Commit** -- `git commit -m "Resolve effective auth for Rails routes"`

---

### Task 10: Sinatra and Grape auth, API surface

**Files:**
- Modify: `languages/ruby/engine/auth.py`
- Create: `languages/ruby/engine/surface.py`
- Modify: `core/owasp_web.py` (`API_FRAMEWORKS` += `"grape"`)
- Test: `tests/test_rb_auth_sinatra_grape.py`, `tests/test_rb_surface.py`

**Interfaces:**
- Consumes: Tasks 6, 7, 8, 9.
- Produces: `resolve_sinatra(project, app: SinatraApp, route: SinatraRoute) -> AuthInfo` -- `before` filters whose pattern matches the route path (Sinatra pattern: `*` matches any run of characters, `:name` one segment; no pattern = all routes; a regex or conditioned filter -> unknown candidate) and the route block, classified with `classify_block` (helpers resolved against `app.helpers` first); middleware: a constant in `KNOWN_AUTH_MIDDLEWARE` -> authenticator with source `"use <X> (<file>:<line>)"`; a project class whose `call` method contains a deny (`[401, ...]` / `[403, ...]` array return, `Rack::Response` with 401/403) -> unknown candidate (author's call in the spec); other middleware -> ignored. Same state rules as Task 9 (no `anonymous` in Sinatra).
- Produces: `resolve_grape(project, route: GrapeRoute) -> AuthInfo` -- `route.filters` and the endpoint block classified (helpers from `route.helpers`); `doorkeeper_authorize!`, `oauth2` (grape-doorkeeper / wine_bouncer) and `http_basic` / `http_digest` in an enclosing scope -> authenticator. A Grape API mounted in Rails inside a `constraints` lambda or Devise `authenticate` block inherits that context as in Task 9 step 5 (passed in via the mount's `RailsRoute.ctx`, argument `mount_ctx: dict | None = None`).
- Produces: `resolve_sinatra_safe` / `resolve_grape_safe` -- same wrapper as Task 9.
- Produces (`surface.py`): `rails_api_surface(project, route: RailsRoute, action: ResolvedAction) -> bool | None` -- True when `ActionController::API` is in `ancestors(cls)`, or `route.ctx["defaults"].get("format") == "json"`, or a `format: :json` constraint, or every `render` in the action uses `json:` / `xml:` and no template exists for the action; False when the action has an `.html.*` template or renders a template / `html:`; None otherwise. `sinatra_api_surface(...) -> None` always in this plan (Sinatra is not guessed). Grape routes: always True (set in Task 12).

- [ ] **Step 1: Write the failing tests:** Sinatra `before do halt 401 unless session[:uid] end` -> all routes `protected`; `before '/admin/*' do ... end` protects `/admin/x` but not `/public`; `config.ru` `use Rack::Auth::Basic` above `run App` -> `protected`; a project middleware returning `[401, {}, []]` -> `unknown`; Grape `before { authenticate! }` with a project helper `authenticate!` that does `error!("401 Unauthorized", 401) unless current_user` -> `protected`; Grape endpoint with no filter -> `unprotected`; `rails_api_surface` True for a controller under `ActionController::API`, False for an action with `show.html.erb`, None for an action rendering a variable with no template; `api_surface_for` returns True for a finding in a `grape` result with no route.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run the tests and the full suite** -- all PASS.
- [ ] **Step 5: Commit** -- `git commit -m "Resolve Sinatra and Grape auth and Rails API surface"`

---

### Task 11: Auth rules -- RB-AUTHN, RB-AUTHZ, RB-CSRF

**Files:**
- Create: `languages/ruby/engine/findings.py`, `languages/ruby/engine/rules_auth.py`
- Modify: `core/owasp_web.py` (one new `# Ruby (languages/ruby)` block)
- Test: `tests/test_rb_rules_auth.py`

**Interfaces:**
- Consumes: `Route` objects carrying `meta["auth"]`, `meta["controller"]`, `meta["action"]`, `meta["kind"]`, `meta["mount"]`, `meta["framework"]` (`"rails" | "sinatra" | "grape"`); `RubyProject` (versions, classes, Gemfile text for gem presence).
- Produces (`findings.py`): `rb_finding(check_id: str, severity: str, title: str, description: str, file: str, line: int, *, route: Route | None = None, confidence: str | None = None) -> Finding` (no OWASP tagging -- `tag_results()` does it).
- Produces (`rules_auth.py`): `auth_findings(project: RubyProject, routes: list[Route]) -> list[Finding]` and `csrf_findings(project: RubyProject, routes: list[Route]) -> list[Finding]`.
- `core/owasp_web.py` entries (exact, from the spec catalog):

```python
_add(["RB-AUTHN-001", "RB-AUTHN-002", "RB-AUTHZ-001", "RB-AUTHZ-002", "RB-AUTHZ-003", "RB-AUTHZ-004"], "A01", "A01", "API5")
_add(["RB-CSRF-001"], "A01", "A01", None)
```

Rules (severities are this plan's pick, following DNL-AUTHZ-001 on the ASP.NET Core branch):
- **RB-AUTHN-001** per `unprotected` route: high when a verb is POST/PUT/PATCH/DELETE/ANY, medium otherwise. Skipped for routes anonymous by design (same regex as the ASP.NET Core branch's `_ANON_BY_DESIGN`, on the action name and the last literal path segment), for Devise routes (`ctx["devise"]`), and for `redirect` routes.
- **RB-AUTHN-002** per `unknown` route: medium, `confidence="REVIEW"`, description lists `reasons`. Also one per Rails routes file that exists but yields no routes: medium REVIEW at `config/routes.rb:1` with title `Rails routes could not be resolved` (Review Focus 4).
- **RB-AUTHZ-001** per `anonymous` route that is state-changing (verb POST/PUT/PATCH/DELETE or action `create|update|destroy`) or whose path or controller matches `(?i)admin|manage|role|permission|setting|config`, unless anonymous by design: medium.
- **RB-AUTHZ-002** per `protected` route whose controller ref or path matches the same sensitive regex, or whose action matches `(?i)^(delete|remove|purge|approve|grant|revoke|reset|impersonate)`, with an empty `authorization` list: medium, `confidence="REVIEW"`.
- **RB-AUTHZ-003** once per controller class (at its class line) when the Gemfile names `pundit` (or a class includes `Pundit` / `Pundit::Authorization`) and the controller's applicable `after_action` list has neither `verify_authorized` nor `verify_policy_scoped`, or has them skipped (`skip_after_action :verify_authorized`); likewise for `cancancan` with `check_authorization` / `skip_authorization_check`. Low; only for controllers that have at least one route.
- **RB-AUTHZ-004** per `mounted-app` route whose constant is in `KNOWN_MOUNTED_APPS` with `admin: True` and auth state not `protected`: high (`unprotected`) or medium REVIEW (`unknown`).
- **RB-CSRF-001** (Rails) per controller with routes, unless its ancestors include `ActionController::API` (and not `ActionController::RequestForgeryProtection` explicitly included): `skip_forgery_protection` or `skip_before_action :verify_authenticity_token` applying to a non-GET action -> medium; `protect_from_forgery with: :null_session` in a controller whose routes are `protected` by a Devise / session authenticator -> medium; no `protect_from_forgery` anywhere in the ancestors and Rails version (`versions.load_defaults` else `versions.rails`) below 5.2 -> medium; version unknown and no `protect_from_forgery` -> low REVIEW. One finding per controller per reason. (Sinatra) an app with `settings["sessions"]` true or `Rack::Session::*` middleware, and neither `Rack::Protection::AuthenticityToken` / `Rack::Csrf` middleware nor a `protection` setting enabling `authenticity_token`: low REVIEW (Sinatra's default protection keeps HttpOrigin and RemoteToken on with sessions, so the gap is partial). Both: any `get` route whose action matches `(?i)^(create|update|destroy|delete|remove)` -> low, title `State-changing action reachable by GET`.

- [ ] **Step 1: Write the failing tests** -- one per bullet above built from `Route` objects with hand-filled `meta` and a small `tmp_path` project for version / Gemfile cases; plus `owasp_for("RB-AUTHN-001", api_surface=True)["api2023"] == "API5:2023 Broken Function Level Authorization"` and `"api2023" not in owasp_for("RB-CSRF-001", True)`.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run the tests and the full suite** (including `tests/test_owasp_all_rules.py`) -- all PASS.
- [ ] **Step 5: Commit** -- `git commit -m "Add Ruby auth, authorization and CSRF rules"`

---

### Task 12: Analyzers, detector and retiring the old Ruby auth checks

**Files:**
- Rewrite: `languages/ruby/rails_analyzer.py`, `languages/ruby/sinatra_analyzer.py`, `languages/ruby/detector.py`, `languages/ruby/__init__.py`
- Create: `languages/ruby/grape_analyzer.py`
- Delete: `languages/ruby/_ts_utils.py`
- Modify: `tests/test_rails_analyzer.py`, `tests/test_sinatra_analyzer.py` (rewritten in place), `tests/owasp_inventory.py` (`API_CAPABLE` += `"ruby"`), `README.md` (coverage table regenerated, ruby line in "Currently implemented", API-surface paragraph)
- Test: `tests/test_rb_analyzers.py`, `tests/test_rb_detector.py`

**Interfaces:**
- Consumes: everything above.
- Produces: `@register("ruby", "rails") RailsAnalyzer`, `@register("ruby", "sinatra") SinatraAnalyzer`, `@register("ruby", "grape") GrapeAnalyzer`, each overriding `analyze()` to: get the shared `get_project(self.target_path)`, build its `Route`s (fields: `path`, `methods=[verb]`, `handler_name` -- Rails `ref#action`, Sinatra `"<verb> '<path>'"`, Grape `"<API> <verb> <path>"`; `file`/`line` = registration; `source_file`/`source_start_line`/`source_end_line` = resolved code; `extra_param_names` = `request_param_names` of the action plus its applicable callbacks (Rails) or literal `params[...]` keys of the block (Sinatra / Grape); `meta` = `framework`, `controller`, `action`, `kind`, `mount`, `api_surface` (only when not None), `auth`), resolve auth with the `_safe` resolvers, then return a `ScanResult` with `routes`, `findings = idor_checks.check_id_param_routes(routes) + auth_findings(...) + csrf_findings(...)` (IDOR-001 stays until plan 2), `analysis_gaps` = the project's gaps whose file belongs to this framework (Rails: `config/routes*` and `app/**`; Sinatra: files holding Sinatra apps and `config.ru`; Grape: files holding Grape APIs; gaps matching no framework go to the first analyzer that runs, tracked in `project.cache["gaps_owned"]`), `framework_version` / `framework_version_label` from `project.versions`, and `global_auth_source` = `rails_auth_note` (Rails only). Rails routes of `kind="engine"` are replaced by the Grape routes of that mount in the **grape** result (not duplicated in rails).
- Produces (`detector.py`): `detect_language` unchanged; `detect_frameworks(target_path) -> list[str]` returns, in order: `"rails"` when the Gemfile or Gemfile.lock names the gem `rails` or `railties` (regex `^\s*gem\s+["'](rails|railties)["']` in the Gemfile, `^\s{4}(rails|railties) \(` in the lockfile) or `config/routes.rb` / `config/application.rb` exists; `"sinatra"` when either names `sinatra` (same patterns) or a `.rb` file contains `Sinatra::Base` / `require 'sinatra'` / `require "sinatra"`; `"grape"` when either names `grape` or a `.rb` file contains `< Grape::API`. `config` and `deps` are NOT returned yet (plans 3 and 4 add them with their analyzers).
- Removes: `checks.auth.check_missing_auth_indicator` and `apply_global_auth_note` calls from Ruby; `KNOWN_AUTH_INDICATORS` constants.

- [ ] **Step 1: Write the failing tests** -- in `tests/test_rb_detector.py`: Gemfile with only `gem "sprockets-rails"` and no Rails files -> `"rails"` not detected; Gemfile `gem 'rails', '~> 7.1'` with no other file -> detected; `gem "grape"` -> `grape`. In `tests/test_rb_analyzers.py`: a Rails app with `resources :orders` and `OrdersController#show` -> the show route has `source_file == "app/controllers/orders_controller.rb"` and correct line range; RB-AUTHN-001 fires on `orders#create` with no auth; a Grape API mounted in Rails appears only in the grape result with `meta["api_surface"] is True`; IDOR-001 still fires on `/orders/:id`; AUTH-001 never appears in any Ruby result; one gap appears in exactly one result. Rewrite `tests/test_rails_analyzer.py` and `tests/test_sinatra_analyzer.py` in place: keep every route assertion (Rails `resources` now 8 routes with the PUT alias -- update the count and add the PUT assertion), replace the `auth_decorators` / `global_auth_source` assertions with `meta["auth"]["state"]` and `global_auth_source` from `rails_auth_note`.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement; add `"ruby"` to `API_CAPABLE`; regenerate the README coverage table** by printing `owasp_inventory.TABLE_HEADER` and `coverage_rows(RULES)` from a scratch script (outside the repo) and pasting the rows between the `owasp-coverage` markers.
- [ ] **Step 4: Run the full suite** -- all PASS, including `tests/test_owasp_readme.py`.
- [ ] **Step 5: Commit** -- `git commit -m "Rebuild Ruby analyzers on the shared engine; add Grape"`

---

### Task 13: Fixture apps, false-safe tests and the Ruby README

**Files:**
- Create: `tests/fixtures/ruby/rails42/` (synthetic Rails 4.2-style app: `Gemfile.lock` with `rails (4.2.11)`, `before_filter`, no `protect_from_forgery` in one controller, `config/routes.rb` with nested and shallow resources and a `match ... via:`), `tests/fixtures/ruby/rails7/` (Rails 7.1: concerns, `draw(:admin)`, Devise `devise_for` and `authenticate :user do`, Pundit with one controller missing `verify_authorized`, an `ActionController::API` namespace, `mount Sidekiq::Web` without a constraint, an in-repo engine, a Grape API mounted at `/api`, one controller with `define_method`), `tests/fixtures/ruby/sinatra_classic/`, `tests/fixtures/ruby/sinatra_modular/` (with `config.ru` `use Rack::Auth::Basic` on one mapped app and `enable :sessions` on another), each with an `expected.json` listing `[check_id, file, line, confidence]` and route-state expectations `{"<verb> <path>": "<state>"}`
- Create: `tests/test_rb_fixtures.py`
- Rewrite: `languages/ruby/README.md`

**Interfaces:**
- Consumes: `enumerator.enumerate_target(root, force_language="ruby")`.
- `test_rb_fixtures.py` parametrizes over the four fixture dirs: the set of `(check_id, file, line, confidence)` from all ruby results equals `expected.json["findings"]` exactly; every listed route state matches; and, for every fixture, no route whose resolution involved a gap is `protected` or `unprotected` (it must be `unknown`).

- [ ] **Step 1: Write the fixtures and the expected files** (hand-derived from the rules above, not from running the code), and the test.
- [ ] **Step 2: Run** `python -m pytest tests/test_rb_fixtures.py -v`; investigate each mismatch -- fix the code when the expectation is right per this plan and the spec, fix the expectation only when the plan's rule text supports the code's result (note which in the commit message).
- [ ] **Step 3: Rewrite `languages/ruby/README.md`** in the style of `languages/dotnet_legacy/README.md`: analyzers, route DSL coverage, the auth states and how each is decided, the plan-1 rule table with triggers, the gaps the engine records, and an updated "what still needs a human" list (taint, config, dependency rules arrive in later plans -- say so).
- [ ] **Step 4: Run the full suite** -- all PASS.
- [ ] **Step 5: Commit** -- `git commit -m "Add Ruby fixture apps, false-safe tests and README"`

---

### Task 14: Real-code acceptance pass (no repo changes unless fixes)

**Files:** none committed except fixes and their tests; measurements stay in the scratchpad.

- [ ] **Step 1:** Clone 2-3 public open-source apps (one large Rails app, one Sinatra app, one using Grape) into a scratch directory outside the repo; record their commit hashes in the scratch notes only.
- [ ] **Step 2:** Run `python main.py <app> --language ruby --json <scratch>/out.json` for each, timing it.
- [ ] **Step 3:** For each app compute the share of routes with `meta.auth.state == "unknown"` and the wall time. Targets (spec): at most 15% unknown; a large Rails monorepo under 10 minutes.
- [ ] **Step 4:** Inspect a sample of 20 `protected` and 20 `unprotected` routes per app by hand. Any `protected` route that is not actually protected is a release blocker: write a synthetic failing test reproducing the construct, fix, commit.
- [ ] **Step 5:** For target misses that are not fixed, add a generic "known limits" entry to `languages/ruby/README.md` (no app names) and commit. Report the measurements (without app names in any committed file) to the user.

---

## Self-review notes

- Spec coverage for plan 1: packaging and naming (Tasks 2, 12), project model (3), IR (2), Rails routes (4, 5), Sinatra routes (6), Grape routes (7), auth (8, 9, 10), API surface (10, 12), analysis gaps and report (1, 12), detector (12), RB-AUTHN / AUTHZ / CSRF (11), retiring AUTH-001 and keeping IDOR-001 (12), fixtures and false-safe tests (13), acceptance on real code (14). Entry points, taint, views, config, dependencies and the coverage test are later plans.
- Spec deviations recorded here: auth state names follow the ASP.NET Core branch (Global Constraints); `config` / `deps` are not detected until their analyzers exist (Task 12), so the enumerator never prints "no analyzer registered".
