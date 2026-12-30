# Ruby Taint Implementation Plan (Plan 2 of 4)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Follow request input through Ruby code -- across assignments, callbacks, project methods, objects and ERB views -- to dangerous calls, and report each flow with its source-to-sink path; replace the name-only IDOR-001 check with RB-IDOR-001.

**Architecture:** An evaluator (`taint.py`) runs over the plan 1 IR and produces sink hits; a solver (`solver.py`) gives each project method a summary, so calls across files resolve without re-evaluation. `entries.py` turns each Rails / Sinatra / Grape route into an ordered run (callbacks, action, view) and adds a pass over code no route reaches. `views.py` turns ERB into the same IR. `rules_taint.py` and `rules_idor.py` turn hits into findings. Only `frontend.py` imports tree-sitter.

**Tech Stack:** Python 3.10+, pytest, `tree-sitter==0.26.0`, `tree-sitter-ruby==0.23.1` (already pinned). No Ruby interpreter, no new dependency.

**Spec:** `docs/superpowers/specs/2026-11-17-ruby-design.md` (sections IR, Engine, Views, Rule catalog)

**Later plans (not in scope):** plan 3 -- configuration, crypto, session, logging, error, mass-assignment, resource and business-flow rules, including the configuration halves of RB-XSS-004 and RB-DESER-001; plan 4 -- dependencies, entry points, the every-category coverage test.

## Global Constraints

- **Never a false "safe".** An unknown call passes taint through. Anything the engine cannot evaluate adds a gap, weakens the flow (REVIEW), or both. It never removes taint and never drops a sink silently.
- A REVIEW finding needs a tainted flow, except RB-XSS-003. Untainted non-literal arguments are not reported.
- Findings use `rb_finding(...)`; every `RB-` id is a quoted literal under `languages/ruby/`, added to `core/owasp_web.py` with `_add` and to the README coverage table in the commit that first emits it.
- Public repo: fixtures are synthetic; nothing committed names a client, engagement, target app, person or local path. Real-app output stays outside the repo. Prose uses `--`, never em-dashes.
- New engine modules stay under about 700 lines; report DONE_WITH_CONCERNS rather than splitting without guidance.
- Only `frontend.py` imports tree-sitter. Do not touch `checks/dnl/` or `languages/dotnet*`. Do not change any auth verdict, except in Task 1.
- Analysis cost never grows with call-chain depth: summaries are computed iteratively, and a 1,500-method call chain must neither hit RecursionError nor lose its sink.
- Tests run in the foreground from the worktree root with `../../../.venv/Scripts/python.exe -m pytest` (Linux: `.venv/bin/python -m pytest`); targeted tests while iterating, the full suite once per task before the final commit. No background jobs; never kill a process you did not start.
- Branch `feature/ruby-taint`. No merge (including `main`), rebase, push, amend or stash.
- Since plan 1, a route is `protected` only through the short list of proven forms (`engine/proven.py`, README). No task may add a
  form to that list or turn any route `protected`; a new shape that seems safe goes to the user's list instead.
- Whatever the engine cannot read, resolve or list gets a visible note or gap in the report (as `LANG-COV-001` does), never silence.
- Process: a fresh implementer per task and per fix round, progress saved in the task folder after each step, at most two
  fix rounds per task; review on Sonnet, on Opus for tasks that decide access (1, 6 and 10). Leftovers go to the user's list.
- The full suite is shared: take the lock described in the controller's brief and run it as four parallel groups.

## Review Focus

1. A route the engine cannot resolve still has a controller method reading `params` into SQL: the flow is reported (without a route), not lost (Task 7).
2. `redirect_to @post` and `link_to @post.title, @post` after `@post = Post.find(params[:id])` report nothing, while `raw @post.body` and `system(@post.command)` are REVIEW (Task 4).
3. Input changed in place (`sql << params[:q]`, `opts.merge!(params.to_unsafe_h)`, a helper that appends to its argument) still taints the variable (Tasks 4 and 5).
4. Checks that look safe but are not: `x =~ /^[a-z]+$/` (line anchors), `redirect_to "/#{x}"` (`//host`), `"https://example.com#{x}"`, `system("sh", "-c", x)` are all reported (Tasks 3 and 6).
5. A template that cannot be found, read or parsed is a gap, and the action's other flows are still reported (Task 9).

## File Structure

| File (`languages/ruby/engine/`) | Responsibility |
|---|---|
| `taint_values.py` | `Origin`, `Flow`, `Value`, joins and substitution; no Ruby knowledge |
| `taint_tables.py` | Data: sources, pass-through methods, cleansers, mutators |
| `sinks.py` | `match_sinks`: which argument of a call is dangerous, and how sure we are |
| `taint.py` | Evaluates one body, in statement order |
| `guards.py` | Narrow recognition of checks that make a value safe |
| `solver.py` | Call resolution, method summaries, fixed point |
| `entries.py` | Ordered run per route; the unreached-code pass |
| `views.py` / `view_flow.py` | ERB to IR / which template an action renders, with which values |
| `rules_taint.py` / `rules_idor.py` | Hits to findings / object-level authorization |

## Design decisions that refine the spec

- **Per-origin state.** `cleansed`, `weak` and the path are kept per origin instead of once per value. A safe origin joined with an unsafe one leaves the unsafe one reported, so the result is never cleaner than the spec's intersection.
- **Two kinds of unknown call.** Known string, array and hash methods pass taint at full strength. Any other unresolved call passes it on marked `weak`, which makes the finding REVIEW.
- **Record lookups.** A finder result (`find`, `find_by`, `where(...).first`, ...) is tagged `record`. The record itself is clean. Reading an attribute gives an origin of kind `stored`, which is always weak, except `id`, `created_at`, `updated_at` and `?` predicates, which are clean. Only the `html`, `cmd`, `code`, `template`, `deser`, `sql`, `path`, `redirect`, `url` and `ssrf` sinks report `stored` origins; `log` does not.
- **`external` origins** come only from reading the response of a known HTTP client, and report only as RB-CONSUME-001.
- **`render html:`** escapes unless the string is `html_safe`, so tainted input there is REVIEW; the `html_safe` call itself is the firm finding.

---

### Task 1: Close the open auth gaps from plan 1

**Files:**
- Modify: `languages/ruby/engine/auth.py` (`_identity_reason`, `_constraint_object_identity`), `languages/ruby/engine/rails_routes.py` (`constraint_entries`), `languages/ruby/README.md`
- Test: `tests/test_rb_constraint_objects.py`

**Interfaces:**
- Consumes: the constraint entry keys `const` and `instance`.
- Produces: a constraint entry key `has_args: bool` (true when `.new` has positional, keyword or block arguments). No signature changes.

Behaviour: a header, env or cookie read through any receiver (`get_header`, `fetch`, `[]`, `dig`, `fetch_header`, `has_header?`, `key?`) whose key is not a literal counts as reading identity. A `matches?` that reads an instance variable, on a constraint built with `has_args`, is not understood. Either one leaves the route `unknown`.

- [ ] **Step 1: Write the failing tests** (helpers as in the existing file; every route below has no authenticator):

```python
@pytest.mark.parametrize("body", [
    "r.get_header(KEY)", "r.env.fetch(KEY)", "r.headers[KEY]", "r.fetch_header(KEY)", "r.headers.dig(KEY)", "r.has_header?(KEY)"])
def test_header_read_with_non_literal_key_stays_unknown(tmp_path, body): ...   # KEY = "HTTP_AUTHORIZATION"; state == "unknown"
def test_lambda_passed_to_new_and_called_stays_unknown(tmp_path): ...          # Foo.new(->(r) { r.session[:u] }), matches? calls @check.call(r)
def test_new_with_args_not_read_by_matches_still_follows_callbacks(tmp_path): ...  # state == "unprotected"
def test_literal_harmless_header_still_follows_callbacks(tmp_path): ...        # r.headers["X-Region"] -> "unprotected"
```

A Grape API class that is the target of a `mount` outside any Grape class body (an engine initializer, `class_eval`, `add_api_endpoint "X" do ... end`, or any other block) has filters and a mount path we cannot see. Its routes, and those of every API mounted inside it, are never `unprotected`. Without a trusted authenticator of their own they are `unknown`, with the reason `API <X> is also mounted outside a Grape class (<file>:<line>)` and a gap. A Rails `mount` in a routes file is already followed and is unaffected. This can only move UNPROTECTED to UNKNOWN. `Modify` also covers `auth_rack.py` (`_mounted_by`, `resolve_grape`); the tests go in `tests/test_rb_auth_sinatra_grape.py`:

```python
@pytest.mark.parametrize("wrap", [
    "initializer 'x' do\n  add_api_endpoint 'API::Root' do\n    mount ::API::Things\n  end\nend",
    "API::Root.class_eval do\n  mount API::Things\nend", "Rails.application.config.to_prepare { API::Root.mount API::Things }"])
def test_grape_api_mounted_outside_a_class_body_is_unknown(tmp_path, wrap): ...   # also for an API nested inside API::Things
def test_grape_api_mounted_only_in_classes_or_rails_routes_is_unchanged(tmp_path): ...  # still "unprotected"
def test_own_authenticator_still_protects_an_externally_mounted_api(tmp_path): ...
```

- [ ] **Step 2: Run** `python -m pytest tests/test_rb_constraint_objects.py tests/test_rb_auth_sinatra_grape.py -q` -- the two non-literal-key and lambda tests and the externally mounted tests fail.
- [ ] **Step 3: Implement;** replace the README sentence about constraints with the final rule, and rewrite the Grape known limit (a Grape API mounted outside a class body is now `unknown`).
- [ ] **Step 4: Run** `python -m pytest tests/test_rb_*.py -q`, then the full suite -- all pass.
- [ ] **Step 5: Commit** -- `Treat hidden constraint reads and external Grape mounts as unknown`

---

### Task 2: Keep everything taint needs in the IR

**Files:**
- Modify: `languages/ruby/engine/ir.py`, `languages/ruby/engine/frontend.py`, `languages/ruby/README.md` (remove the known limit on heredocs and default values)
- Test: `tests/test_rb_frontend.py`

**Interfaces:**
- Already there (from the callback-rule fixes): `MethodIR.defaults` and `Block.defaults`, both `dict[str, Expr]` keyed by the plain parameter name without `:`. The default-value tests below pin them; add only what is missing.
- Produces: `Expr.dyn_keys: list[Expr]` (hash and keyword-argument keys that are neither symbols, plain strings nor constants, in source order), using `field(default_factory=list)`.
- Every existing walker that visits sub-expressions also visits `dyn_keys` and `defaults`: `deny.expr_tree` / `stmt_exprs` / `scan_expr`, `project._walk_exprs`, `rails_actions.request_param_names`, the visitors in `sinatra_routes` / `grape_routes`, and any other the implementer finds with `grep -n "kwargs.values()"`. They see more, so a verdict may only move toward `unknown`.

- [ ] **Step 1: Write the failing tests**

```python
def test_parameter_defaults_are_kept():
    m = parse_source("class C\n def a(x, y = params[:z], k: cookies[:c], **o)\n end\nend\n").classes[0].methods[0]
    assert m.params == ["x", "y", "k:", "**o"]
    assert m.defaults["y"].name == "[]" and m.defaults["k"].receiver.name == "cookies" and set(m.defaults) == {"y", "k"}

def test_block_and_lambda_defaults_are_kept(): ...      # `foo { |a, b = params[:x]| }` and `->(a = params[:x]) {}`
def test_dynamic_hash_keys_are_kept():
    e = parse_source("User.where(params[:c] => v, name: 1)\n").top[0].expr
    assert [k.name for k in e.dyn_keys] == ["[]"] and "name" in e.kwargs
def test_interpolated_string_key_is_dynamic(): ...      # `{ "a#{x}" => 1 }` -> dyn_keys[0].kind == "interp"
def test_two_heredocs_on_one_line_pair_in_order(): ...  # foo(<<~A, <<~B): each argument holds its own body
def test_heredoc_nested_in_interpolation_pairs(): ...   # the inner heredoc's text is not swapped with the outer's
def test_request_param_names_sees_defaults(): ...       # def show(id = params[:order_id]) -> ["order_id"]
```

- [ ] **Step 2: Run** `python -m pytest tests/test_rb_frontend.py -q` -- the new tests fail. (If a heredoc test already passes, keep it and say so in the report.)
- [ ] **Step 3: Implement.** Pair each heredoc body with its start by source order within its own nesting level.
- [ ] **Step 4: Run** `python -m pytest tests/test_rb_*.py -q`, then the full suite -- all pass. List any auth verdict that moved in the report.
- [ ] **Step 5: Commit** -- `Keep parameter defaults, dynamic keys and heredoc pairing in the Ruby IR`

---

### Task 3: Taint values, source and cleanser tables, sink matching

**Files:**
- Create: `languages/ruby/engine/taint_values.py`, `taint_tables.py`, `sinks.py`
- Modify: `languages/ruby/engine/versions.py` (`Versions.psych`, from the lockfile)
- Test: `tests/test_rb_taint_values.py`, `tests/test_rb_sinks.py`

**Interfaces:**
- Produces (`taint_values.py`):
  - `Origin(kind: str, detail: str, file: str, line: int)`, frozen; `kind` is `"source" | "param" | "ivar" | "external" | "stored"`.
  - `Flow(cleansed: frozenset[str] = frozenset(), weak: bool = False, path: tuple[tuple[str, int, str], ...] = ())`, frozen; a hop is `(file, line, text)`. At most `MAX_HOPS = 12` hops: the first 6 and last 6.
  - `Value(flows: dict[Origin, Flow], tag: str = "", cls: str | None = None, fields: dict[str, "Value"] = {}, literal: str | None = None)`. `tag` is `"" | "record" | "relation" | "http_client" | "http_response" | "pathname" | "html_safe" | "params" | "upload"`; `cls` is the exact project class of an instance; `literal` is a known literal text or literal prefix. `CLEAN = Value({})`. Values are never mutated after they are built.
  - `join(*values) -> Value`: unions origins; for an origin in both, intersects `cleansed`, ANDs `weak`, keeps the shorter path; keeps `tag`, `cls` and `literal` only when all agree; joins fields.
  - `cleanse(v, *kinds)` (`"*"` = every kind), `weaken(v)`, `add_hop(v, file, line, text)`, `substitute(v, mapping: dict[Origin, Value]) -> Value` (the result's `cleansed` is the union of both sides, `weak` is their OR, and the paths are concatenated), and `state_key(v) -> tuple` (everything except paths; used for convergence).
- Produces (`taint_tables.py`): `SINK_KINDS = ("sql", "cmd", "code", "template", "ldap", "html", "url", "script", "path", "redirect", "ssrf", "deser", "log")`, plus the sets and dicts `REQUEST_ATTRS`, `PARAMS_METHODS`, `UPLOAD_ATTRS`, `PASS_THROUGH`, `CLEAN_METHODS`, `CLEANSERS: dict[str, frozenset[str]]`, `MUTATORS`, `FINDERS`, `RELATION_METHODS`, `SAFE_RECORD_ATTRS`, `HTTP_CALLS` and `HTTP_READERS`. Members come from the spec's Sources and Cleansers bullets. `CLEANSERS` also has `to_i`, `to_f`, `Integer` and `Float` (`*`); `j` and `escape_javascript` (`script`, `html`); `inspect`, `to_json` and `dump` (`log`); and `CGI.escape`, `ERB::Util.url_encode` and `URI.encode_www_form_component` (`redirect`, `ssrf`, `url`, `path`, `html`).
- Produces (`sinks.py`): `SinkArg(kind: str, value: Value, label: str, review: bool, why: str = "")` and `match_sinks(call: Expr, recv: Value, args: list[Value], kwargs: dict[str, Value], ctx: SinkCtx) -> list[SinkArg]`. `SinkCtx(project, cls: str | None, framework: str, text: Callable[[Expr | None], str], resolved: bool)`. With `resolved=True` (the call resolved to a project method), only rows naming a full constant path match. `SinkArg.review` is set by the rules below, and `why` gives the reason.

Sink rules (the test file has one parametrized case for each line, both the dangerous and the safe form):
- **sql:** the first argument of the spec's RB-INJ-001 methods, on any receiver. An array uses its first element; hash arguments, keyword values and placeholder arguments are safe. A tainted `dyn_keys` entry is REVIEW. The finding is firm when the receiver is a model constant, a `relation`, `ActiveRecord::Base`, or text ending in `connection`; otherwise REVIEW. `order` and `pluck` on Rails >= 6.1 are REVIEW (Rails rejects raw strings there); an unknown Rails version is firm. `Arel.sql` and `Sequel.lit` are always firm. `select`, `from`, `lock`, `group` and `joins` with a block and no argument are not sinks.
- **cmd:** `system`, `exec`, `spawn`, backticks, `IO.popen` and `Open3.*` with one command string (after an optional leading environment hash). With several arguments, or an array, only the program name is dangerous -- except that when the program is a shell (`sh`, `bash`, `zsh`, `dash`, `ksh`, `cmd`, `cmd.exe`, `powershell`, `pwsh`, with or without a directory), every argument after `-c`, `/c`, `/C` or `-Command` is. A tainted `Kernel#open`, `IO.read`, `IO.readlines`, `IO.foreach` or `IO.binread` is `cmd` as well as `path`, unless the value's `literal` prefix is non-empty and does not start with `|`.
- **code:** string forms of `eval`, `instance_eval`, `class_eval` and `module_eval`; the first argument of `send`, `public_send`, `__send__`, `method`, `const_get`, `define_method`, `require`, `load` and `require_relative`; the receiver of `constantize` and `safe_constantize`. With a literal name prefix, `send` is REVIEW.
- **template:** `render inline:`, `ERB.new`, `Liquid::Template.parse` (REVIEW), `Haml::Engine.new`, `Slim::Template.new`; in Sinatra, the first argument of `erb`, `haml`, `slim` and `liquid`.
- **ldap:** `Net::LDAP::Filter.construct`, and `search(filter:)` on text containing `ldap`.
- **path:** `File.*`, `IO.*`, `Dir.*` and `FileUtils.*` operations that open, read, write, list or change a path; `send_file`; `render file:`; `render template:` and a bare `render x` (both REVIEW); `Pathname` I/O methods on a `pathname` value. Building a path (`File.join`, `expand_path`, `Pathname.new`, `Rails.root.join`) is not a sink.
- **redirect:** the first argument of `redirect_to` and `redirect`, and `redirect_back(fallback_location:)`. Safe: a `record` value; a `literal` prefix matching `^/[^/\\]` or `^https?://[^/\\?#]+/`; `*_path` results; `*_url` and `url_for` results unless a tainted `host`, `domain`, `subdomain`, `protocol`, `port` or `only_path` is passed, a tainted `**splat` is passed, or a `params` value is passed whole. With `load_defaults` >= 7.0 and no `allow_other_host: true`, REVIEW.
- **ssrf:** the URL or host of every client in the spec's RB-SSRF-001 row, including `url:` and `base_uri:`. A verb call on an `http_client` value is REVIEW. A `literal` prefix matching `^https?://[^/\\?#]+/` makes it REVIEW, not safe.
- **deser:** `Marshal.load` / `restore`, `YAML.unsafe_load`, `YAML.load` (safe with Psych >= 4, or Ruby >= 3.1 when Psych is unknown; REVIEW when both are unknown), `Oj.load` (safe with a literal `mode:` of `strict`, `null`, `compat`, `json`, `rails` or `wab`), `JSON.load` (REVIEW) and `JSON.parse(create_additions: true)`.
- **html:** `html_safe` (the receiver), `raw`, `safe_concat`, `content_tag` / `tag` with `escape: false`, `render html:` (REVIEW), and `render plain:` / `body:` with an HTML `content_type:`. **url:** the URL argument of `link_to` (the first when there is a block), `button_to`, `image_tag` and `iframe` helpers. **script:** `render json:, callback:` (REVIEW). **log:** every argument of a log-level call whose receiver text ends in `logger`.

- [ ] **Step 1: Write the failing tests.** For values: `join` keeps the dirtier state for each origin; `substitute` composes `cleansed`, `weak` and paths; `state_key` ignores paths; hops are capped at 12. For sinks: every line above, e.g.

```python
@pytest.mark.parametrize("src,expected", [
    ("User.where(T)", [("sql", False)]), ("User.where('a = ?', T)", []), ("User.where([T, 1])", [("sql", False)]),
    ("User.where(name: T)", []), ("thing.where(T)", [("sql", True)]), ("User.where(T => 1)", [("sql", True)]),
    ("system(T)", [("cmd", False)]), ("system('ls', T)", []), ("system('sh', '-c', T)", [("cmd", False)]),
    ("system({'A' => '1'}, T)", [("cmd", False)]), ("IO.popen(['ls', T])", []), ("system('/bin/bash', '-c', T)", [("cmd", False)]),
    ('redirect_to("/#{T}")', [("redirect", False)]), ('redirect_to("/a/#{T}")', []),
    ('redirect_to("https://example.com#{T}")', [("redirect", False)]), ('redirect_to("https://example.com/#{T}")', []),
    ('Net::HTTP.get("https://example.com/#{T}")', [("ssrf", True)]), ("Pathname.new(T)", []), ("Marshal.load(T)", [("deser", False)]),
])
def test_sink_rows(src, expected): ...   # T is a tainted Value; compares [(kind, review)]
```

  plus one table each for the Rails, `load_defaults`, Psych and Ruby version rules, and `resolved=True` on a project `Runner.execute(T)` -> `[]`.
- [ ] **Step 2: Run** `python -m pytest tests/test_rb_taint_values.py tests/test_rb_sinks.py -q` -- ImportError.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the new tests, then the full suite -- all pass.
- [ ] **Step 5: Commit** -- `Add Ruby taint values, tables and sink matching`

---

### Task 4: Evaluate one body

**Files:**
- Create: `languages/ruby/engine/taint.py`
- Test: `tests/test_rb_taint.py`

**Interfaces:**
- Consumes: Task 3; the `guards.py` hook (Task 6) through `Frame.guard`.
- Produces:
  - `Hit(kind: str, label: str, file: str, line: int, origin: Origin, flow: Flow, review: bool, why: str = "")`, frozen. One per unsafe origin; an origin whose `cleansed` contains the kind or `"*"` is dropped.
  - `Frame(project, cls: str | None, singleton: bool, file: str, framework: str, helpers: dict[str, MethodIR], call: CallHook | None, guard: GuardHook | None, partial: bool = False)`. `framework` is `"rails" | "sinatra" | "grape" | "view" | ""`. `CallHook = Callable[[Frame, Expr, Value, list[Value], dict[str, Value], Env], CallResult | None]` (`None` = unresolved). `CallResult(ret: Value, hits: list[Hit], yields: list[list[Value]], arg_out: dict[int | str, Value], recv_out: Value | None, ivars_out: dict[str, Value], candidates: int = 1)`.
  - `Env(locals: dict[str, Value], ivars: dict[str, Value])` with `copy()` and `join(other)`.
  - `Outcome(ret: Value, env: Env, hits: list[Hit], yields: list[list[Value]])`, and `evaluate(stmts: list[Stmt], frame: Frame, env: Env) -> Outcome`. `ret` joins every explicit return, every `break` / `next` value where Ruby uses it, and the last expression (implicit return).

Evaluation rules:
- Statements run in order. Both branches run on copies and are joined; loops and blocks run twice; each `rescue` body starts from the join of every intermediate state of its `begin` body, and `ensure` runs after everything. `case` results, `other` nodes and ternaries evaluate every child and return the join.
- **Sources:** per the spec. Receiver-less `params`, `request`, `cookies`, `headers`, `env` and `declared(...)` count only when neither a local nor a project method in scope has that name. They are firm in a controller, view, helper, Sinatra or Grape frame, and weak in any other class. When a project method overrides one of them, its result is joined with the weak source.
- **Calls, in order:** check sinks (always, even for resolved calls, with `resolved` set); then `Frame.call`; then the cleanser, clean-method, record and HTTP tables; then `PASS_THROUGH` (full strength); otherwise the weakened join of the receiver, all arguments, `dyn_keys` and the block's result. A cleanser row applies only to unresolved calls.
- **Containers:** `<<`, `concat`, `push`, `append`, `prepend`, `insert`, `unshift`, `replace`, `store`, `merge!`, `update`, `[]=`, attribute setters and every other `MUTATORS` entry join the argument into the receiver's root variable (local or ivar), including through `a[:x]` and `a.b`. After `b = a`, a change through either name reaches both (alias sets in `Env`). `x[k]` returns the receiver's taint only, unless the receiver is a constant that is not `SCREAMING_CASE`; the default argument or block of `fetch` is joined in.
- **Strings:** interpolation, `+`, `%`, `format` and `join` join their parts. `literal` is the leading literal text, up to the first non-literal part.
- **Blocks** see and change outer locals. `each`, `map`, `select`, `tap`, `then`, `each_with_object`, `inject`, `each_with_index`, `each_pair` and the like bind block parameters from the receiver, and any other unresolved call binds them from the weakened receiver and arguments. A lambda or proc stored in a variable runs with its definition-time environment when `.call`, `.()`, `[]` or `yield` uses it; one that is never called is still evaluated once, with clean parameters, so sinks over captured values are found. `&:sym` acts as a call of `sym` on each element.
- **Dynamic dispatch:** a literal name behaves as a direct call; an untainted non-literal name adds the gap `dynamic dispatch not evaluated` and weakens the result.
- **Errors:** an exception in one statement adds the gap `taint: statement not evaluated`, taints its assignment target with a weak join of everything it mentions, and evaluation continues. In a `partial` frame every hit is REVIEW.

- [ ] **Step 1: Write the failing tests.** Each evaluates source text and compares `[(kind, review, line)]`: direct and interpolated SQL; taint through `||`, a ternary, `case`, `if` / `begin` expressions and `rescue`; each mutator, through an alias and through an index; `Env` isolation between branches; loop-carried taint; closures that read and write outer locals; a stored lambda called later, and one never called; `&:to_i` cleanses while `&:strip` keeps; implicit return; parameter and block defaults; `**opts` and `*args`; safe navigation; firm, weak and shadowed sources; Review Focus 2 (record rules) and 3; a pass-through call stays firm while a gem call becomes REVIEW; a dynamic `send` gap; and a forced internal error that keeps the hits of the other statements.
- [ ] **Step 2: Run** `python -m pytest tests/test_rb_taint.py -q` -- ImportError.
- [ ] **Step 3: Implement.** If it passes about 700 lines, move call handling into `taint_calls.py` (the one split this plan allows up front).
- [ ] **Step 4: Run** the new tests, then the full suite -- all pass.
- [ ] **Step 5: Commit** -- `Evaluate taint through one Ruby method body`

---

### Task 5: Follow calls across methods, objects and files

**Files:**
- Create: `languages/ruby/engine/solver.py`
- Test: `tests/test_rb_solver.py`

**Interfaces:**
- Consumes: `evaluate`, `Frame`, `CallResult` (Task 4); `project.find_method`, `resolve_const`, `ancestors`.
- Produces: `Summary(ret: Value, hits: tuple[Hit, ...], yields: tuple[tuple[Value, ...], ...], param_out: dict[str, Value], ivars_out: dict[str, Value], ivars_read: frozenset[str], failed: bool = False, capped: bool = False)`, written over `Origin("param", name, ...)` and `Origin("ivar", "@name", ...)`; and `Solver(project)` with `hook: CallHook`, `summary(method: MethodIR, cls: str | None) -> Summary` and `prepare(methods: Iterable[tuple[MethodIR, str | None]]) -> None` (computes every reachable summary bottom-up). `get_solver(project) -> Solver` is cached in `project.cache["rb_solver"]`. A summary is keyed by the method and the receiving class, because `self` calls depend on the class.

Rules:
- Resolution follows the spec: `self` calls through the MRO of the receiving class; `Const.meth`; `Const.new(...)` (runs `initialize` and returns a `Value` with `cls` and `fields`); a receiver with a known `cls`; `super` (the next definition in the MRO, with the same arguments when none are given); otherwise every project method of that name. One candidate is firm. Up to `MAX_CANDIDATES = 8` are joined and weakened; above that, the call is treated as unresolved, the weakened unknown-call result is returned and the gap `call to <name>: too many candidates` is added. Names in `PASS_THROUGH`, `CLEAN_METHODS` or the framework tables never fall back to a name-only match. An unresolved part is never dropped: an MRO with an opaque or partial class joins the weakened unknown-call result.
- `attr_reader`, `attr_writer`, `attr_accessor`, `Struct.new(:a, :b)`, `delegate` with literal names, `alias` and `alias_method` work as methods. Memoized ivars (`@x ||= ...`) count as both a read and a write.
- Arguments bind positional, optional (with `defaults`), splat, keyword, `**opts` and block parameters. A hash passed last also feeds keyword parameters. An argument that cannot be matched to a parameter joins into every parameter (weak).
- Argument changes are returned (`param_out`), and so are changes to the receiver's fields, so `helper(list)` with `list << x` taints the caller's `list`. A callee's `yield` feeds the caller's block parameters, and the block's result feeds back into the callee's return value.
- Strongly connected components come from an iterative Tarjan pass and are iterated until every `state_key` is stable, with a cap of `max(50, 3 * size)` rounds. At the cap: `capped=True`, the gap `taint: no fixed point for <name>`, and each parameter flows, weak, into the return value, the ivars, `param_out` and every sink kind already seen in the component. A method that raises an error gets the same fallback with `failed=True`, plus a gap.
- A hit inside a callee is reported at the callee's sink line, and its path includes the call site.

- [ ] **Step 1: Write the failing tests:** a sink two files away, with the full path; return-value flow; `Foo.new(params[:q]).call`, through a variable and through `self.call(x)` -> `new(x).call`; inherited, overridden, concern, prepended and `super` methods (the subclass override is used for `self` calls in a base-class method); every parameter kind; attribute macros, `Struct`, `delegate` and `alias`; `param_out` and field changes; `yield` in both directions; recursion and mutual recursion converge; a 1,500-method chain keeps its sink under the default recursion limit; a cleanser inside a callee cleans only that kind; one, several and too many candidates; an opaque ancestor weakens; a forced failure and a forced cap both stay REVIEW with a gap; and two runs give identical results.
- [ ] **Step 2: Run** `python -m pytest tests/test_rb_solver.py -q` -- ImportError.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the new tests, then the full suite -- all pass.
- [ ] **Step 5: Commit** -- `Resolve Ruby calls across files with method summaries`

---

### Task 6: Checks that make a value safe

**Files:**
- Create: `languages/ruby/engine/guards.py`
- Modify: `languages/ruby/engine/taint.py` (call the hook at `if`, ternary, `case`, `&&` and early exits)
- Test: `tests/test_rb_guards.py`

**Interfaces:**
- Produces: `GuardEffect(target: str, kinds: frozenset[str])` (`target` is a local or ivar name, or `params[:key]` with a literal key) and `guard_effects(cond: Expr, negated: bool, frame: Frame, env: Env) -> tuple[list[GuardEffect], list[GuardEffect]]` (effects when the condition is true, and when it is false).

Only these forms count, and each one cleans only the tested variable, until that variable is assigned or changed in place:
- Membership in a fixed list -- `LIST.include?(x)`, `x.in?(LIST)`, `LIST.key?(x)`, or `case x when <literals>`: cleans `*`. `LIST` is an array, `%w[]`, set, or hash of literals, or a constant defined exactly once in the project as one of those (with or without `.freeze`).
- `x.match?(re)`, `x =~ re`, `re.match?(x)` or `re === x`, where `re` is a literal of the form `\A<class><quantifier>\z` with no options, the class contains only letters, digits, `_` and `-`, or `\w` / `\d`, and the quantifier is `+` or `{n}` / `{n,m}`: cleans `*` except `code` and `template`. `^`, `$` and `\Z` never count.
- `URI.parse(x).host` or `URI(x).host` compared with `==` to a literal host, or tested for membership in a fixed list: cleans `redirect` and `ssrf`. `start_with?`, `end_with?`, `include?` on the host and any regex on a URL never count.
- `p.start_with?(BASE)`, where `p` was assigned from `File.expand_path` or `File.realpath`, and `BASE` is untainted and its literal text ends in `/` or is written as `"#{base}/"` or `base + "/"`: cleans `path`.
- A true condition applies to the `then` branch. `return` / `raise` / `head` followed by `return` / `halt` / `error!` / `next` when the check fails applies it to the rest of the body. `a && b` applies both when true; `a || b` applies neither when true.

- [ ] **Step 1: Write the failing tests:** each form as `if`, `unless`, modifier, ternary, `case` and early exit. Each must also have its broken variant still reported: `^...$`, `\Z`, a `.` or `/` in the class, the `m` or `i` option, a list constant defined twice or changed with `<<`, a list containing a tainted element, `||`, the check placed after the sink, reassignment or `<<` after the check, checking a different variable or key, `redirect_to` without `return`, `host.end_with?("example.com")`, `start_with?("/srv/data")` without a trailing separator, and `start_with?` on an unresolved path.
- [ ] **Step 2: Run** `python -m pytest tests/test_rb_guards.py -q` -- ImportError.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the new tests plus Tasks 3-5's tests, then the full suite -- all pass.
- [ ] **Step 5: Commit** -- `Recognise narrow allowlist and containment checks in Ruby taint`

---

### Task 7: Run every route, then the code no route reaches

**Files:**
- Create: `languages/ruby/engine/entries.py`
- Modify: `languages/ruby/_base.py`, `rails_analyzer.py`, `sinatra_analyzer.py`, `grape_analyzer.py` (record each route's run; no change to routes or auth)
- Test: `tests/test_rb_entries.py`

**Interfaces:**
- Consumes: `get_solver`, `evaluate`, `class_events` / `replay` (auth.py), `resolve_action`, the Sinatra and Grape route records.
- Produces: `RouteRun(route: Route, framework: str, cls: str | None, bodies: list[Body], helpers: dict[str, MethodIR], action: ResolvedAction | None, complete: bool)`, where `Body(stmts: list[Stmt], file: str, method: MethodIR | None, role: str, maybe: bool)` and `role` is `"callback" | "around" | "filter" | "action"`. `RunResult(run: RouteRun, hits: list[Hit], env: Env, ret: Value, complete: bool)`. `run_route(project, run) -> RunResult`, `run_unreached(project, runs: list[RouteRun]) -> list[Hit]`, and `taint_results(project, runs) -> tuple[list[RunResult], list[Hit]]`, cached in `project.cache["rb_taint"]`. Each analyzer's `build` appends its runs to `project.cache["rb_runs"]`.

Rules:
- Rails order is: callbacks from `replay`, then the action, all sharing one ivar environment. A conditional callback (`Cb.uncertain`, or `maybe`) runs on a copy that is joined with the state without it. Around callbacks run around everything after them, and `yield` continues the chain. A callback given as a literal block or lambda runs too. A skipped callback does not run. A callback that cannot be resolved adds a gap, sets `complete=False`, and weakens every ivar it could have set; it never removes taint. `after_action` bodies run last.
- Sinatra: matching `before` filters (`pattern_applies`; `None` means maybe), the route block, then `after` filters. Pattern captures and splats are sources, both as block parameters and in `params`. Grape: filters by kind, then the block; `declared(params)` and `route_param` are sources; a declared `Integer`, `Float`, `BigDecimal`, `Date`, `Time` or `Grape::API::Boolean` parameter is clean when read by its literal name, unless the API rescues validation errors and continues.
- The unreached pass evaluates every project method, top-level body and class body that no run reached. Hits that already came from a route are dropped. Remaining hits from a controller, helper, Sinatra or Grape class keep their confidence; all others become REVIEW. Only `source`, `external` and `stored` origins are kept; `param` and `ivar` origins are not request data.
- Runs with the same class, callbacks and action share one result. The whole pass has a budget of `TAINT_BUDGET_S = 240` seconds of wall time, read through an injectable clock. When it runs out, the remaining runs are marked incomplete, and one gap says how many routes and methods were not analyzed; nothing already found is lost.
- One failed run adds one gap (`taint analysis failed`), and the others continue.

- [ ] **Step 1: Write the failing tests:** an ivar set in a callback reaches the action's sink; inherited, concern, prepended, conditional, skipped and around callbacks (a sink before `yield`, and one after it); a block callback; an unresolved callback leaves existing taint in place; Sinatra filters, splat captures and helpers; Grape filters, helpers, typed parameters and the rescued-validation exception; Review Focus 1 (an unresolved route's controller method, a routes file that yields nothing, and a job class that calls `params`); no hit is reported by both passes; sharing two identical runs evaluates once; the budget, with a fake clock; and one forced failure.
- [ ] **Step 2: Run** `python -m pytest tests/test_rb_entries.py -q` -- ImportError.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** the new tests plus `tests/test_rb_*.py`, then the full suite -- all pass, and no auth state changes.
- [ ] **Step 5: Commit** -- `Run Ruby taint per route and over unreached code`

---

### Task 8: Report taint findings

**Files:**
- Create: `languages/ruby/engine/rules_taint.py`
- Modify: `languages/ruby/_base.py` (`_compute`), `core/owasp_web.py`, `README.md` (coverage table)
- Test: `tests/test_rb_rules_taint.py`, `tests/test_rb_analyzers.py`

**Interfaces:**
- Consumes: `taint_results` (Task 7).
- Produces: `taint_findings(project, results: list[RunResult], unreached: list[Hit], running: list[str]) -> list[Finding]`, and `RULE_FOR_KIND: dict[str, tuple[str, str, str]]` = kind -> (id, severity, title):
  `sql` RB-INJ-001 high; `cmd` RB-INJ-002 high; `code` RB-INJ-003 high; `template` RB-INJ-004 high; `ldap` RB-INJ-005 high; `html` RB-XSS-001 high; `url` RB-XSS-002 medium; `script` RB-XSS-004 medium; `path` RB-PATH-001 high; `redirect` RB-REDIR-001 medium; `ssrf` RB-SSRF-001 high; `deser` RB-DESER-001 high; `log` RB-LOG-003 low. An `external` origin that reaches `sql`, `cmd`, `code`, `deser`, `redirect` or `html` is RB-CONSUME-001 medium, and reports nothing at other sinks.
- `core/owasp_web.py` (exact, from the spec's catalog; RB-XSS-003 and RB-IDOR-001 are added by Tasks 9 and 10):

```python
_add(["RB-INJ-001", "RB-INJ-002", "RB-INJ-003", "RB-INJ-004", "RB-INJ-005"], "A05", "A03", "API8")
_add(["RB-XSS-001", "RB-XSS-002", "RB-XSS-004"], "A05", "A03", None)
_add(["RB-PATH-001", "RB-REDIR-001"], "A01", "A01", None)
_add(["RB-SSRF-001"], "A01", "A10", "API7", "always")
_add(["RB-DESER-001"], "A08", "A08", None)
_add(["RB-LOG-003"], "A09", "A09", None)
_add(["RB-CONSUME-001"], "A08", "A08", "API10", "always")
```

Rules:
- One finding per (rule id, file, line). It is firm if any flow into it is firm, otherwise `confidence="REVIEW"`, with severity unchanged. The description gives the sink, the shortest firm path (or the shortest weak one) with each hop as `file:line text`, up to 3 source names, the reason for REVIEW, and how many other routes reach it.
- The finding's route is, in order of preference, one on an API surface, then one that is `unprotected` or `anonymous`, then the first by path -- always from a framework in `running`. If only routes outside `running` reach the sink, the finding is reported without a route, never dropped. Output order is stable.
- Reported source text holds names only (`params[:q]`), never literal values from the scanned code, because the code may contain secrets.
- The Sinatra response body (the block's return value, `body x`, `halt 200, x`) is an `html` sink unless it comes from a template helper or `to_json`, or a non-HTML `content_type` is set first on every path.
- A failure in this step becomes a gap through the existing wrapper in `_compute`, and auth findings are unaffected.

- [ ] **Step 1: Write the failing tests:** the mapping for every kind, and for `external`; OWASP tags through `enumerate_target` on a small Rails app and a Grape app (API8 only on the API route; API7 and API10 always); de-duplication; firm winning over REVIEW; route preference; a forced `--framework` run still reports the finding; a secret literal next to the sink is not in the description; Sinatra response bodies (HTML, JSON, conditional `content_type`, `erb`); stable output across two runs; and a forced rule failure that keeps the auth findings and adds a gap.
- [ ] **Step 2: Run** `python -m pytest tests/test_rb_rules_taint.py -q` -- ImportError.
- [ ] **Step 3: Implement;** regenerate the README coverage table from `owasp_inventory.coverage_rows(RULES)` with a scratch script kept outside the repo.
- [ ] **Step 4: Run** the new tests, `tests/test_owasp*.py` and `tests/test_rb_*.py`, then the full suite -- all pass. Update a fixture's `expected.json` only where its code really contains the reported flow, and list each change.
- [ ] **Step 5: Commit** -- `Report Ruby taint findings with source-to-sink paths`

---

### Task 9: Follow values into ERB views

**Files:**
- Create: `languages/ruby/engine/views.py`, `languages/ruby/engine/view_flow.py`
- Modify: `languages/ruby/engine/entries.py` (run the view after the action), `rules_taint.py` (RB-XSS-003), `core/owasp_web.py` (`RB-XSS-003`: A05, A03, None), `README.md` (coverage table)
- Test: `tests/test_rb_views.py`, `tests/test_rb_view_flow.py`

**Interfaces:**
- Produces (`views.py`): `Template(file: str, method: MethodIR | None, engine: str, gaps: list[tuple[int, str]])`, `load_template(project, rel: str) -> Template` (cached), and `erb_to_ruby(text: str) -> tuple[str, list[tuple[int, str]]]`. The result has exactly as many lines as the template, so IR line numbers match the file. `<%= e %>` becomes `__rb_out("<ctx>", e)` and `<%== e %>` becomes `__rb_raw("<ctx>", e)`, where `<ctx>` is `html`, `attr`, `url` (the start of an `href`, `src`, `action`, `formaction` or `data` attribute value) or `script` (inside `<script>` or an `on*` attribute). Output tags that open a block (`do |f|` or `{ |f|`) keep the block open. `<%# %>` and `<%% ... %>` are not code; `-%>` and `<%-` are handled.
- Produces (`view_flow.py`): `render_targets(project, run: RouteRun, calls: list[Expr]) -> list[RenderTarget]`, where `RenderTarget(template: str | None, kind: str, locals: dict[str, Expr], line: int, file: str)`, and `run_view(project, run: RouteRun, result: RunResult) -> list[Hit]`.

Rules:
- `__rb_raw` is an `html` sink. `__rb_out` is safe in `html` and `attr`; in `url` it is a `url` sink, unless the value's `literal` prefix starts with `/`, `#`, `http://` or `https://`; in `script` it is a REVIEW `script` sink, unless `j` or `escape_javascript` was applied. `raw x.to_json` and `x.to_json.html_safe` in `script` are firm `script` findings. Unquoted attribute values (`<a title=<%= x %>>`) are an `html` sink.
- Views see the run's ivars, their `locals:`, `params`, `request`, `cookies` and `flash`. A receiver-less call resolves, in order, to the controller's `helper_method` names, then to methods in `app/helpers/**` (join all matches), then to the tables.
- Targets: an implicit render when the action neither rendered nor redirected on every path; `render` with a symbol, string, `action:`, `template:`, `partial:` (with `locals:`, `collection:`, `as:`, `object:`) or a record or collection (`render @posts` -> `posts/_post`); `render layout:`; the controller's layout (the literal `layout` macro, inherited, otherwise `layouts/<controller>` or `layouts/application`), with `yield` and `content_for`; Sinatra's `erb :name, locals:` and inline `__END__` templates; Grape has no views. Lookup covers the controller's inherited view folders, in-repo engines and every format variant, and evaluates all matches. ViewComponent and Phlex classes are evaluated as ordinary Ruby.
- A target that is missing, dynamic, unreadable or unparseable is a gap and sets `complete=False`. A partial cycle stops with a gap. A (template, ivar and local `state_key`) pair is evaluated once.
- Templates no run reaches are evaluated once on their own: direct sources (such as `params`) are reported, and any non-literal `raw`, `html_safe` or `<%==` with no tainted flow is RB-XSS-003 medium REVIEW. The same RB-XSS-003 check covers reached templates and Ruby code. It skips values made only of literals, `t(...)` / `I18n.t(...)` with a key ending in `_html`, and calls to Rails' own HTML-building helpers.
- Haml and Slim: each file adds the gap `template language not modelled`, and each `!=`, `==`, `.html_safe` or `raw(` on a non-literal is RB-XSS-003 REVIEW.

- [ ] **Step 1: Write the failing tests:** line numbers stay the same for multi-line tags, `-%>`, comments, `<%%`, and tags inside strings; each context, including attributes split over lines, unquoted attributes, `</script>` and a multi-tag script; block output tags (`form_with do |f|`, braces, `else` branches); an ivar from a callback reaching `<%==` in the view; locals, collections and `as:`; nested partials, a cycle, layouts, `content_for` and `yield`; helper resolution, including two helpers with one name; each render form; early `render` or `redirect_to` with `return` (no implicit view) compared with one that is only conditional (the view runs); JSON and JS formats; Sinatra `erb` and `__END__`; `url` context with a safe prefix, a `javascript:` value and a `*_path` helper; `j` and `raw to_json`; RB-XSS-003 and its three exceptions; Haml and Slim; Review Focus 5 for missing, unreadable and broken templates; and an unreached template.
- [ ] **Step 2: Run** `python -m pytest tests/test_rb_views.py tests/test_rb_view_flow.py -q` -- ImportError.
- [ ] **Step 3: Implement;** regenerate the README coverage table.
- [ ] **Step 4: Run** the new tests plus `tests/test_rb_*.py` and `tests/test_owasp*.py`, then the full suite -- all pass.
- [ ] **Step 5: Commit** -- `Follow Ruby taint into ERB views`

---

### Task 10: RB-IDOR-001 replaces IDOR-001

**Files:**
- Create: `languages/ruby/engine/rules_idor.py`
- Modify: `languages/ruby/_base.py` (remove the `checks.idor` call and import), `core/owasp_web.py` (`RB-IDOR-001`: A01, A01, `"API1"`), `README.md` (coverage table), the existing tests and fixtures that expect IDOR-001 for Ruby
- Test: `tests/test_rb_rules_idor.py`

**Interfaces:**
- Consumes: `RunResult`, `find_id_like_params` (`checks/idor.py`), `AuthInfo.authorization`.
- Produces: `idor_findings(project, results: list[RunResult], routes: list[Route]) -> list[Finding]`, and `Lookup(model: str, key: str, file: str, line: int, scoped: str | None, var: str | None, origin: Origin)`. The evaluator records one `Lookup` for every finder whose key has a `source` flow -- including inside callees, with the caller's origin substituted -- in a new `Outcome.lookups` / `Summary.lookups` / `RunResult.lookups` list.

Rules:
- A lookup is a `FINDERS` call whose key is `id` (positional or keyword) or an id-like name (`checks.idor._is_id_like`), including `where(id: x).first`, `find_by_id`, `find_by_<id-like>` and `exists?` / `destroy` / `delete` / `update` / `update_all` by id.
- It is **scoped** only when: the chain starts at `current_<noun>`, or at a local or ivar assigned only from one; the chain includes `policy_scope(...)`, `authorized_scope(...)` or `accessible_by(...)`; a `where` / `find_by` in the same chain has a condition whose value comes from `current_<noun>`; the same variable is passed to `authorize`, `authorize!` or `allowed_to?` on every path before it is used in a response or a write; CanCan's `load_and_authorize_resource` covers this action and this model; or a guard denies when `x.<owner attribute>` differs from `current_<noun>` or its id. `authorize` on another object or a class, a check after a write, and an `authorize` whose result is ignored where that does not raise do not count.
- Findings: an unscoped lookup is RB-IDOR-001 medium -- firm when the route writes (POST, PUT, PATCH, DELETE or ANY, or a write on that record), and REVIEW for reads, because the record may be public. One per (file, line), with the route chosen as in Task 8.
- **No lost coverage:** a route with an id-like parameter that gives no lookup finding still gets one low REVIEW RB-IDOR-001 at the route, unless the run is `complete`, every lookup using the parameter is scoped, and the parameter never reaches an unresolved call. A parameter the complete run never reads is not reported.

- [ ] **Step 1: Write the failing tests:** each lookup form and each scoped form, every one paired with its broken variant (authorize on another variable; on a class; only on one branch; after `destroy`; `current_user` assigned in one branch only; `where(user_id: params[:user_id])`; an owner comparison that only logs); a lookup in a callback, a service object and a model method; a nested parent lookup that is scoped, with an unscoped child lookup (`Comment.find(params[:id])`); CanCan `only:` and `except:`; firm writes and REVIEW reads; and the coverage rule -- an unresolved action, a partial class, an id passed to a gem call, a missing template, a budget-limited run, a parameter that is never read, and one where every lookup is scoped. Also: no Ruby result contains IDOR-001, and every fixture route that had IDOR-001 before now has RB-IDOR-001 or appears in a list in the test with the scoped lookup that clears it.
- [ ] **Step 2: Run** `python -m pytest tests/test_rb_rules_idor.py -q` -- ImportError.
- [ ] **Step 3: Implement;** regenerate the README coverage table.
- [ ] **Step 4: Run** the new tests plus `tests/test_rb_*.py` and `tests/test_owasp*.py`, then the full suite -- all pass.
- [ ] **Step 5: Commit** -- `Replace IDOR-001 for Ruby with lookup-based RB-IDOR-001`

---

### Task 11: End-to-end fixtures and the Ruby README

**Files:**
- Create: `tests/fixtures/ruby/taint_rails/` (services, concerns, callbacks, helpers, views, partials, a layout, one Haml file and one job), `tests/fixtures/ruby/taint_rack/` (a modular Sinatra app and a Grape API), each with `expected.json`; `tests/test_rb_taint_fixtures.py`
- Modify: `tests/test_rb_fixtures.py` (add both folders to the existing parametrization), `languages/ruby/README.md`

- [ ] **Step 1: Write `expected.json` by hand, from the code and the rules, before running the scanner.** Every rule in this plan has at least one firm case, or a REVIEW case where the rule is REVIEW only, plus at least one safe look-alike. Each entry is `[check_id, file, line, confidence]`. `test_rb_taint_fixtures.py` also checks that the lines marked `# safe:` have no finding, that each `# sink: RB-...` marker has exactly that finding, and that the hops of two long flows (callback -> service -> model, and action -> partial) match in order.
- [ ] **Step 2: Run** `python -m pytest tests/test_rb_taint_fixtures.py tests/test_rb_fixtures.py -q`. Check each mismatch against this plan's text. If the engine is wrong, fix it in a separate commit with a unit test; if the expectation is wrong, fix it and explain why in the report.
- [ ] **Step 3: Update `languages/ruby/README.md`:** how taint works, what makes a finding REVIEW, the sources, the guard forms that count (and the look-alikes that do not), a rule table (id, severity, trigger), and the known limits. Remove the statements this plan makes untrue.
- [ ] **Step 4: Run** the full suite -- all pass.
- [ ] **Step 5: Commit** -- `Add Ruby taint fixtures and document taint analysis`

---

### Task 12: Check the results on real code

**Files:** none committed except fixes, their tests and README limits. Clones, output and app names stay outside the repo. Use the existing scratch clones; never run anything inside them.

- [ ] **Step 1:** Scan each app with `python main.py <app> --language ruby --json <scratch file>` in the foreground, one at a time. Record wall time, findings per rule split into firm and REVIEW, gaps grouped by reason, and whether the budget ran out. Target: the largest app takes less than 10 minutes in total, with no auth state different from the pre-plan scan.
- [ ] **Step 2:** For each rule in each app, read up to 10 firm and 10 REVIEW findings in the source and record which are real, wrong, or undecidable. Target: at most 30% of the firm findings sampled are wrong.
- [ ] **Step 3:** In each app, search the source for 30 sink calls that visibly use request data, across as many rules as possible, and check that each is reported or explained by a guard. **A missed one is a release blocker.** Reproduce it as a synthetic failing test, fix it and commit.
- [ ] **Step 4:** Fix the largest cause of wrong firm findings if that cannot hide a real flow. Otherwise, document it in the README in general terms. If a target is still missed, report DONE_WITH_CONCERNS with the numbers.
- [ ] **Step 5:** Run the full suite. Commit each fix separately, with nothing that identifies an app.

---

## Self-review notes

- **Spec coverage:** IR completeness (2); values, sources, cleansers and sinks (3); evaluation, unknown calls, blocks, ivars and dynamic dispatch (4); project calls, summaries, the fixed point and its fallback (5); guard-style cleansers, including the spec's host allowlist (6); the callback -> action -> view order (7 and 9); RB-INJ / XSS / PATH / REDIR / SSRF / DESER / LOG-003 / CONSUME (8 and 9); RB-IDOR-001 and removing IDOR-001 (10); fixtures and README (11); real code (12). The configuration halves of RB-XSS-004 and RB-DESER-001 belong to plan 3. Entry points belong to plan 4, although Task 7 already scans job code for direct sources.
- **Open gaps from plan 1** (two constraint shapes, and Grape APIs mounted outside a class body) are Task 1.
- **Order:** 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12. Each task uses the interfaces of the ones before it, so none run in parallel.
