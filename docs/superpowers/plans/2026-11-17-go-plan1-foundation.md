# Go Plan 1: Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the tree-sitter gin/net_http analyzers with a fact-based Go
package: a go/types helper and a tree-sitter degraded front end emit one fact
schema, and Python resolves routes and three-state auth for net/http, gin,
echo, chi, gorilla/mux, fiber and gRPC, emitting GO-AUTHZ-001/004/007.

**Architecture:** `tools/go-ir/` (Go) loads packages hermetically and writes
facts JSON; `languages/go/frontend_ts.py` writes the same JSON without Go.
`languages/go/model.py` prepares the facts once per scan (preflight, gate on
`--allow-degraded`), `auth.py` and `routes.py` turn facts into `Route`s with
an auth verdict, `rules_auth.py` emits findings, `analyzers.py` registers one
analyzer per framework. Taint (Plan 2), config/code rules (Plan 3) and SCA
(Plan 4) build on this.

**Tech Stack:** Go 1.26 (`go/packages`, `go/types`, `golang.org/x/tools`
vendored), Python 3.10+, tree-sitter-go 0.25.0, pytest, jsonschema (dev only),
Docker (`golang:1.26` based test image).

**Spec:** `docs/superpowers/specs/2026-11-17-go-design.md`

## Global Constraints

- Public repo: no client, engagement, target app, local path or person in
  any committed file; prose uses `--`, never em-dashes; fixtures are synthetic.
- Do not modify `checks/dnl/` or `languages/dotnet*`. Importing
  `checks.dnl.helper.PreflightError` (so `main.py` keeps its single `except`)
  is allowed; changing that module is not.
- Rule ids are quoted string literals in Python under `languages/go/` (the
  OWASP inventory reads source; `checks/` subpackages are not attributed).
- Minimum Go: 1.26 (the older of the two supported releases on 2026-11-17).
  `golang.org/x/tools`: the newest tag whose `go` directive is <= 1.26,
  chosen in Task 1 and recorded in `tools/go-ir/go.mod` and its README. Docker
  test image tag `golang:1.26`.
- Hermetic helper runs: `GOPROXY=off`, `GOTOOLCHAIN=local`, `CGO_ENABLED=0`,
  `GOENV=off`, `GOFLAGS` stripped of `-mod=mod`, `-toolexec*`, `-exec*`
  (then `-mod=readonly` added unless the module has `vendor/`), `GOWORK=off`
  unless the target root has `go.work`, temporary `GOCACHE`, `GOMODCACHE`
  and `GOPATH` passed through from the host `go env`. Nothing downloaded, no
  target code run.
- `go/packages` shells out to `go list`, so the helper needs Go on PATH at
  scan time, not only at build time. Preflight checks both.
- Unknown is never clean: `Finding.confidence` is `None` or `"REVIEW"`;
  unknown auth is GO-AUTHZ-001 at `"REVIEW"`.
- No GO-AUTHZ-002. Only GO-AUTHZ-001 joins `MISSING_AUTH_IDS`.
- Existing suite stays green with and without Go; run Python tests with the
  repo venv (`../../../.venv/Scripts/python -m pytest` from the worktree on
  Windows, `.venv/bin/python -m pytest` in the container).
- Helper-touching tasks end with the Docker run (`tools/go-ir/test-in-docker.sh`
  or `.ps1`), network disabled for the test run.

## Review Focus

1. **Router built in one function, routes registered in another**
   (`setupRoutes(r *gin.Engine)` in `routes.go`): the helper follows it; the
   degraded front end must mark the routes' router `complete: false` so auth
   is unknown, never "unprotected with a full path". Test in Task 6 and
   Task 11.
2. **Order-sensitive frameworks with `Use` after a route, or `Use` in another
   function** (gin, fiber): a route registered before `Use` is not covered;
   `seq: null` on either side makes auth unknown. Test in Task 11.
3. **Middleware applied under a condition** (`if cfg.Auth { r.Use(mw) }`):
   `conditional: true`, auth unknown. Test in Task 6 and Task 11.
4. **Target needs a newer Go** (`go 1.99` in `go.mod`): exit 2 with "install
   Go 1.99 or newer" without the flag; with it, that module is degraded and
   named in the reason. Test in Task 4.
5. **Broken or noisy source** (a `.go` file with a syntax error, a
   `vendor/` tree, a generated file): no crash, vendor and generated files
   produce no routes, a diagnostic note names the broken file. Test in
   Task 6 and Task 8.

---

## File Structure

```
tools/go-ir/
  go.mod, go.sum, vendor/            helper module, x/tools vendored
  main.go                            CLI: probe | facts
  internal/facts/facts.go            schema structs (json tags = schema)
  internal/tables/tables.go          reads languages/go/data/go_tables.json
  internal/load/load.go              module discovery, packages.Load, unresolved modules
  internal/routes/routes.go          routers, routes, uses, wrappers (types + name fallback)
  internal/routes/origin.go          receiver origin: type or import path + constructor
  internal/mw/classify.go            middleware / handler deny classification
  internal/*/testdata/               Go unit-test modules
  Dockerfile.test                    golang:1.26 + python3 + repo requirements
  test-in-docker.sh, test-in-docker.ps1
  README.md
languages/go/
  __init__.py                        imports detector, analyzers
  detector.py                        rewritten
  data/go_tables.json                framework + middleware catalog (Plan 2+ add sinks)
  data/facts.schema.json             fact schema v1
  facts.py                           dataclasses, load_facts, merge_facts
  tables.py                          load_tables, catalog lookup
  helper.py                          find/build/probe/preflight/run_facts, hermetic env
  frontend_ts.py                     degraded producer (tree-sitter-go)
  model.py                           GoModel, prepare, get_model
  routes.py                          full paths, Route objects, api_surface
  auth.py                            classify, effective chain, resolve -> AuthVerdict
  rules_auth.py                      GO-AUTHZ-001/004/007
  analyzers.py                       registered analyzers
  dangerous_sinks.py, _ts_utils.py   KEPT until Plan 2 (interim CMD/PATH/SSRF/REDIRECT-001)
  gin_analyzer.py, net_http_analyzer.py   DELETED (Task 12)
tests/
  conftest.py                        + go_helper fixture, needs_go marker
  fixtures/go/facts/*.json           hand-written fact documents
  fixtures/go/apps/<name>/           synthetic apps (go.mod, sources, stub vendor/)
  test_go_facts.py, test_go_tables.py, test_go_helper.py, test_go_detector.py,
  test_go_frontend.py, test_go_helper_facts.py, test_go_auth.py,
  test_go_routes.py, test_go_analyzers.py, test_go_parity.py
  test_gin_analyzer.py, test_net_http_analyzer.py   rewritten into test_go_frontend.py / test_go_analyzers.py, then deleted
```

## Fact schema v1 (contract for every task)

Top level: `schema_version` (1), `producer` (`"go-ir"` | `"frontend_ts"`),
`go_version` (string or null), `modules`, `unresolved_modules` (module
paths), `diagnostics` (strings), `functions`, `routers`, `routes`,
`middleware_uses`, `root_wrappers`, `notes`. Unknown is always explicit,
never an absent field.

- **Module:** `dir` (relative, `"."` for root), `path`, `go`, `toolchain`
  (nullable), `requires` (list of `[path, version]`), `producer`.
- **Function:** `id` (producer-unique), `name`, `receiver` (type name or
  null), `file`, `start_line`, `end_line`, `body`.
- **MiddlewareRef:** `name` (display, bare name as `bare_name()` gives it),
  `function` (function id or null), `import_path` (or null), `symbol` (or
  null), `resolution` (`"type"` | `"name"`), `behaviour` (`"denies"` |
  `"never_denies"` | `"fail_open"` | `"unknown"` | null when the producer did
  not analyse it), `reads_credentials` (bool), `reason` (string or null),
  `file`, `line`.
- **Router:** `id`, `framework` (`net_http` `gin` `echo` `chi` `gorilla_mux`
  `fiber` `grpc`), `kind` (`mux` `engine` `group` `subrouter` `app`
  `grpc_server`), `parent` (router id or null), `prefix` (literal path
  segment this router adds, `""` if none), `middleware` (MiddlewareRef list
  attached at creation: gin `Group("/x", mw)`, echo `Group("/x", mw)`, chi
  `With(mw)` / `Group(fn)` scope), `complete` (bool: parent chain and prefix
  fully known), `file`, `line`, `resolution`.
- **Route:** `router` (id or null), `framework`, `methods` (list or null for
  any), `path` (as written, framework syntax kept), `handler` (function id or
  null), `handler_name`, `middleware` (route-level MiddlewareRefs, outermost
  first, wrappers included), `seq` (int or null), `file`, `line`,
  `resolution`, `snippet` (<= 120 chars), `handler_auth` (`"denies"` |
  `"none"` | `"unknown"`), `response_kind` (`"json"` | `"template"` |
  `"mixed"` | null), `extra_params` (strings).
- **MiddlewareUse:** `router`, `kind` (`"use"` | `"pre"`), `prefix` (fiber
  `Use("/api", mw)`, else `""`), `middleware` (MiddlewareRef), `seq` (int or
  null), `conditional` (bool), `file`, `line`.
- **RootWrapper:** `router` (the mux or grpc server reached), `middleware`
  (outermost first; gRPC interceptors here), `conditional`, `file`, `line`.

`seq` is the registration order on one router tree: source order within a
function, and call order when the producer follows a call from the function
that owns the router. A producer that cannot order two registrations emits
`null`.

---

### Task 1: Helper module, probe, Docker test loop

**Files:**
- Create: `tools/go-ir/go.mod`, `tools/go-ir/main.go`,
  `tools/go-ir/internal/facts/facts.go`, `tools/go-ir/Dockerfile.test`,
  `tools/go-ir/test-in-docker.sh`, `tools/go-ir/test-in-docker.ps1`,
  `tools/go-ir/README.md`, `tools/go-ir/vendor/` (generated)
- Modify: `.gitignore` (add `tools/go-ir/bin/`), `tests/conftest.py`,
  `pyproject.toml` (dev extra `jsonschema`, pytest marker `needs_go`,
  package-data `"languages.go" = ["data/*.json"]`), `requirements.txt` (no
  change; jsonschema is dev only)
- Test: `tests/test_go_helper.py`

**Interfaces:**
- Produces: CLI `go-ir probe` printing one JSON line
  `{"schema_version": 1, "go_version": "<go env GOVERSION>", "ok": true}`,
  exit 0; exit 3 with a message on stderr when `go env GOVERSION` fails.
  `facts.go` declares Go structs for every schema object above with exact
  json tags. Fixture `go_helper` (session scope) -> `str` binary path, skips
  with "Go toolchain not on PATH; go-ir helper cannot be built" when
  `shutil.which("go")` is None. Marker `needs_go`.

- [ ] **Step 1: Write the failing test**

```python
import json, subprocess, pytest

pytestmark = pytest.mark.needs_go

def test_probe_reports_schema_and_go_version(go_helper):
    out = subprocess.run([go_helper, "probe"], capture_output=True, text=True, check=True).stdout
    doc = json.loads(out)
    assert doc["schema_version"] == 1 and doc["ok"] is True
    assert doc["go_version"].startswith("go1.")
```

- [ ] **Step 2: Run on Windows to verify it skips, then in Docker to verify it fails**

Run: `../../../.venv/Scripts/python -m pytest tests/test_go_helper.py -v`
Expected: SKIPPED (Go toolchain not on PATH)

- [ ] **Step 3: Create the module and the Docker loop**

`go.mod`: `module github.com/appsec-review/go-ir`, `go 1.26`, require the
chosen `golang.org/x/tools` tag. `go mod vendor` once (network allowed for
this one command, inside `golang:1.26`). `Dockerfile.test`: `FROM golang:1.26`,
install `python3 python3-venv`, create `/venv`, `pip install -r
requirements.txt pytest jsonschema`. `test-in-docker.sh [pytest args]`: build
the image once (tag `appsec-review-go-test`), then `docker run --rm --network
none -v "$REPO":/src -w /src appsec-review-go-test sh -c "cd tools/go-ir &&
go vet -mod=vendor ./... && go test -mod=vendor ./... && go build -mod=vendor
-o bin/go-ir . && cd /src && /venv/bin/python -m pytest $ARGS"`, default args
`-q`. The `.ps1` twin does the same with PowerShell quoting. `go_helper`
fixture: `go build -mod=vendor -o tools/go-ir/bin/go-ir[.exe] .` in
`tools/go-ir`, `check=True`.

- [ ] **Step 4: Run in Docker to verify it passes**

Run: `tools/go-ir/test-in-docker.ps1 tests/test_go_helper.py -v`
Expected: Go tests pass (none yet), `test_probe_reports_schema_and_go_version PASSED`

- [ ] **Step 5: Commit**

```bash
git add .gitignore pyproject.toml tests/conftest.py tests/test_go_helper.py tools/go-ir
git commit -m "Add go-ir helper skeleton with probe and Docker test loop"
```

### Task 2: Fact schema and Python fact model

**Files:**
- Create: `languages/go/data/facts.schema.json`, `languages/go/facts.py`,
  `tests/fixtures/go/facts/minimal.json`, `tests/fixtures/go/facts/gin_groups.json`,
  `tests/fixtures/go/facts/unknowns.json`
- Test: `tests/test_go_facts.py`

**Interfaces:**
- Produces (`languages/go/facts.py`): `SCHEMA_VERSION = 1`;
  `class FactsError(Exception)`; dataclasses `Module`, `Function`,
  `MiddlewareRef`, `Router`, `RouteFact`, `MiddlewareUse`, `RootWrapper`,
  `Facts` with the schema's field names (snake case as in JSON);
  `Facts.functions: dict[str, Function]`, `Facts.routers: dict[str, Router]`,
  the rest lists. `load_facts(doc: dict) -> Facts` (raises `FactsError` on a
  wrong `schema_version` or a missing required key, naming it);
  `merge_facts(a: Facts, b: Facts) -> Facts` (lists concatenated, dicts
  unioned, a duplicate router or function id raises `FactsError`, `producer`
  becomes `"mixed"` when they differ). `SCHEMA_PATH: Path`.

- [ ] **Step 1: Write the failing tests**

```python
def test_every_fixture_validates_against_the_schema():
    schema = json.loads(SCHEMA_PATH.read_text())
    for p in FIXTURES.glob("*.json"):
        jsonschema.validate(json.loads(p.read_text()), schema)

def test_load_facts_round_trips_gin_groups():
    f = load_facts(json.loads((FIXTURES / "gin_groups.json").read_text()))
    assert f.routers["r2"].parent == "r1" and f.routers["r2"].prefix == "/api"
    assert f.routes[0].middleware[0].resolution in ("type", "name")

def test_unknown_is_explicit_not_absent():
    doc = json.loads((FIXTURES / "unknowns.json").read_text())
    del doc["routes"][0]["handler_auth"]
    with pytest.raises(FactsError, match="handler_auth"):
        load_facts(doc)

def test_wrong_schema_version_is_rejected():
    with pytest.raises(FactsError, match="schema_version"):
        load_facts({"schema_version": 2})

def test_merge_marks_mixed_producer_and_rejects_duplicate_ids():
    a = load_facts(_doc("minimal.json")); b = load_facts(_doc("minimal.json", producer="go-ir"))
    with pytest.raises(FactsError, match="duplicate"):
        merge_facts(a, b)
```

`unknowns.json` carries one route with `router: null`, one MiddlewareRef with
`behaviour: "unknown"` and a `reason`, one `seq: null`, one
`conditional: true` use, and `unresolved_modules: ["github.com/gin-gonic/gin"]`.

- [ ] **Step 2: Run to verify they fail**

Run: `../../../.venv/Scripts/python -m pytest tests/test_go_facts.py -v`
Expected: FAIL (ModuleNotFoundError: languages.go.facts)

- [ ] **Step 3: Write the schema and `facts.py`**

JSON Schema draft 2020-12, `additionalProperties: false` on every object,
every field above required (nullable via `["string", "null"]`), enums as
listed. `load_facts` checks required keys by hand (no jsonschema at runtime).

- [ ] **Step 4: Run to verify they pass**

Run: `../../../.venv/Scripts/python -m pytest tests/test_go_facts.py -v`
Expected: 5 passed

- [ ] **Step 5: Commit**

```bash
git add languages/go/data/facts.schema.json languages/go/facts.py tests/fixtures/go/facts tests/test_go_facts.py
git commit -m "Add Go fact schema v1 and Python fact model"
```

### Task 3: Framework and middleware catalog

**Files:**
- Create: `languages/go/data/go_tables.json`, `languages/go/tables.py`
- Test: `tests/test_go_tables.py`

**Interfaces:**
- Produces: `go_tables.json` keys:
  - `frameworks.<name>`: `import_paths` (module path prefixes, all supported
    major versions: gin `github.com/gin-gonic/gin`; echo
    `github.com/labstack/echo/v4`, `/v5`; chi `github.com/go-chi/chi`,
    `/v5`; gorilla_mux `github.com/gorilla/mux`; fiber
    `github.com/gofiber/fiber/v2`, `/v3`; grpc `google.golang.org/grpc`;
    net_http `net/http`), `constructors` (func name -> router kind, e.g. gin
    `Default`/`New` -> `engine`, echo `New` -> `app`, chi `NewRouter`/`NewMux`
    -> `mux`, mux `NewRouter` -> `mux`, fiber `New` -> `app`, grpc
    `NewServer` -> `grpc_server`, net_http `NewServeMux` -> `mux`),
    `router_types` (type names), `verbs` (method name -> HTTP methods list,
    null for any), `group_methods` (method -> `{"prefix_arg": int|null,
    "middleware_from": int|null, "kind": str}`), `use_methods` (`Use`, echo
    `Pre`), `mount_methods`, `route_chain_methods` (gorilla `Methods`,
    `PathPrefix`, `Subrouter`, `Handler`, `HandlerFunc`), `next_calls`
    (how a middleware calls the next handler), `deny_calls` (abort and
    status-writing calls with the argument index holding the status).
  - `middleware_catalog`: list of `{import_path, symbol, behaviour, note}`.
    Must include: `github.com/go-chi/jwtauth` (`Verifier` never_denies with
    note "Verifier only parses; Authenticator denies", `Authenticator`
    denies), `github.com/labstack/echo-jwt/v4` `JWT`/`WithConfig` denies,
    `github.com/appleboy/gin-jwt/v2` `MiddlewareFunc` denies,
    `github.com/gin-gonic/gin` `BasicAuth`/`BasicAuthForRealm` denies,
    `github.com/gofiber/contrib/jwt` `New` denies,
    `github.com/gofiber/fiber/v2/middleware/basicauth` `New` denies,
    `github.com/labstack/echo/v4/middleware` `BasicAuth`/`KeyAuth`/`JWT`
    denies, `github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/auth`
    `UnaryServerInterceptor`/`StreamServerInterceptor` denies.
  - `benign_middleware`: logger, recovery, CORS, gzip, request-id,
    timeout, secure-headers entries per framework (`{import_path, symbol}`).
  - `auth_name_vocabulary`: today's `KNOWN_AUTH_INDICATORS` names plus
    lowercase stems `auth`, `jwt`, `token`, `session`, `login`, `acl`,
    `permission`, `rbac`, `guard`.
- Produces (`tables.py`): `load_tables() -> Tables` (cached);
  `Tables.frameworks: dict[str, dict]`; `Tables.catalog_behaviour(import_path:
  str | None, symbol: str | None) -> str | None` (prefix match on import path,
  `"benign"` for benign entries); `Tables.looks_like_auth(name: str) -> bool`;
  `Tables.framework_for_import(import_path: str) -> str | None`.

- [ ] **Step 1: Write the failing tests**

```python
def test_all_frameworks_present():
    assert set(load_tables().frameworks) == {"net_http", "gin", "echo", "chi", "gorilla_mux", "fiber", "grpc"}

def test_jwtauth_verifier_alone_never_denies():
    t = load_tables()
    assert t.catalog_behaviour("github.com/go-chi/jwtauth/v5", "Verifier") == "never_denies"
    assert t.catalog_behaviour("github.com/go-chi/jwtauth/v5", "Authenticator") == "denies"

def test_benign_and_unknown_entries():
    t = load_tables()
    assert t.catalog_behaviour("github.com/gin-gonic/gin", "Logger") == "benign"
    assert t.catalog_behaviour("example.com/unknown", "Thing") is None

def test_auth_vocabulary():
    t = load_tables()
    assert t.looks_like_auth("requireToken") and t.looks_like_auth("JWTAuth")
    assert not t.looks_like_auth("gzipHandler")

def test_framework_for_import_handles_major_versions():
    assert load_tables().framework_for_import("github.com/go-chi/chi/v5") == "chi"
```

- [ ] **Step 2: Run to verify they fail**

Run: `../../../.venv/Scripts/python -m pytest tests/test_go_tables.py -v`
Expected: FAIL (ModuleNotFoundError)

- [ ] **Step 3: Write `go_tables.json` and `tables.py`**

- [ ] **Step 4: Run to verify they pass**

Run: `../../../.venv/Scripts/python -m pytest tests/test_go_tables.py -v`
Expected: 5 passed

- [ ] **Step 5: Commit**

```bash
git add languages/go/data/go_tables.json languages/go/tables.py tests/test_go_tables.py
git commit -m "Add Go framework and auth middleware catalog"
```

### Task 4: Python helper driver and preflight

**Files:**
- Create: `languages/go/helper.py`
- Test: `tests/test_go_helper.py` (extend)

**Interfaces:**
- Consumes: `checks.dnl.helper.PreflightError` (import only).
- Produces:
  - `HELPER_ENV = "CODE_REVIEW_GO_IR"`, `MIN_GO = (1, 26)`.
  - `DEGRADED_REASON = "Go helper not available (--allow-degraded): Go parsed with tree-sitter (no types, single-function data flow); findings may be incomplete and are marked REVIEW."`
  - `find_go() -> str | None`; `go_version(go: str) -> tuple[int, int, int]`
    (from `go env GOVERSION`).
  - `find_helper(repo_root: Path = REPO_ROOT) -> Path | None` (env, then
    `tools/go-ir/bin/`, then PATH; a repo-local binary older than any
    `tools/go-ir/**/*.go` or `go.mod` counts as missing when Go is present).
  - `build_helper(go: str, repo_root: Path = REPO_ROOT) -> Path`;
    `probe(binary: Path) -> None` (PreflightError on bad output).
  - `hermetic_env(base: Mapping[str, str], gocache: Path, host: dict[str, str], use_workspace: bool, vendored: bool) -> dict[str, str]`
    where `host` holds `GOMODCACHE` and `GOPATH` from `go env`.
  - `modules_needing_newer_go(target: Path, installed: tuple[int, int, int]) -> list[tuple[str, str]]`
    -> `(module dir relative, required version)` for each `go.mod` (outside
    `vendor/`, `testdata/`) whose `go` or `toolchain` exceeds `installed`.
  - `@dataclass PreflightOutcome: binary: Path | None; go: str | None; degraded_dirs: list[str]; reason: str | None`.
  - `preflight(target: Path, allow_degraded: bool) -> PreflightOutcome`.
  - `run_facts(outcome: PreflightOutcome, target: Path, timeout: int = 1800) -> dict`
    (runs `go-ir facts --root <target> --tables <go_tables.json> --skip <dir>...`
    with `hermetic_env`; non-zero exit or bad JSON -> `PreflightError`).

- [ ] **Step 1: Write the failing tests** (no Go needed; monkeypatch `find_go`, `find_helper`, `go_version`)

```python
def test_no_go_without_flag_exits_with_install_steps(tmp_path, monkeypatch):
    _write(tmp_path, "go.mod", "module example.com/app\n\ngo 1.26\n")
    monkeypatch.setattr(helper, "find_go", lambda: None)
    with pytest.raises(PreflightError, match="Go toolchain"):
        helper.preflight(tmp_path, allow_degraded=False)

def test_no_go_with_flag_degrades_everything(tmp_path, monkeypatch):
    monkeypatch.setattr(helper, "find_go", lambda: None)
    out = helper.preflight(tmp_path, allow_degraded=True)
    assert out.binary is None and out.reason == helper.DEGRADED_REASON

def test_target_needing_newer_go_is_named(tmp_path, monkeypatch):
    _write(tmp_path, "svc/go.mod", "module example.com/svc\n\ngo 1.99\n")
    _fake_go(monkeypatch, (1, 26, 2))
    with pytest.raises(PreflightError, match=r"install Go 1\.99 or newer"):
        helper.preflight(tmp_path, allow_degraded=False)
    out = helper.preflight(tmp_path, allow_degraded=True)
    assert out.degraded_dirs == ["svc"] and "svc" in out.reason

def test_hermetic_env_strips_dangerous_goflags():
    env = helper.hermetic_env({"GOFLAGS": "-mod=mod -toolexec=/x -v", "GOPROXY": "https://proxy"},
                              Path("/c"), {"GOMODCACHE": "/m", "GOPATH": "/p"}, False, False)
    assert env["GOPROXY"] == "off" and env["GOTOOLCHAIN"] == "local" and env["CGO_ENABLED"] == "0"
    assert env["GOENV"] == "off" and env["GOWORK"] == "off" and env["GOCACHE"] == "/c"
    assert env["GOFLAGS"].split() == ["-v", "-mod=readonly"]

def test_old_go_on_path_is_rejected(tmp_path, monkeypatch):
    _fake_go(monkeypatch, (1, 24, 0))
    with pytest.raises(PreflightError, match="1.26"):
        helper.preflight(tmp_path, allow_degraded=False)
```

Plus, `needs_go`: `test_preflight_builds_and_probes_real_helper(go_helper, tmp_path)`
asserts `outcome.binary` exists and `outcome.degraded_dirs == []`.

- [ ] **Step 2: Run to verify they fail**

Run: `../../../.venv/Scripts/python -m pytest tests/test_go_helper.py -v`
Expected: FAIL (ModuleNotFoundError: languages.go.helper); probe test SKIPPED

- [ ] **Step 3: Implement `languages/go/helper.py`**

Messages: missing Go -> "error: Go code detected but the Go toolchain is not on PATH.\nThe go-ir helper needs Go 1.26 or newer to load packages (types, data flow).\nInstall Go from https://go.dev/dl/ or rerun with --allow-degraded." Newer-go -> one line per module "module <dir> needs Go <v>: install Go <v> or newer". With `--allow-degraded`, print `DEGRADED: <reason>` to stderr like the .NET preflight. When some (not all) modules are degraded, `reason` is `"Go modules analysed without the helper (need a newer Go): <dirs>; their findings are marked REVIEW."`

- [ ] **Step 4: Run to verify they pass**

Run: `../../../.venv/Scripts/python -m pytest tests/test_go_helper.py -v`
Expected: 5 passed, 2 skipped (needs_go); in Docker all 7 pass.

- [ ] **Step 5: Commit**

```bash
git add languages/go/helper.py tests/test_go_helper.py
git commit -m "Add Go helper driver, hermetic env and preflight gate"
```

### Task 5: Detector rewrite

**Files:**
- Modify: `languages/go/detector.py`
- Test: `tests/test_go_detector.py`

**Interfaces:**
- Consumes: `tables.load_tables().framework_for_import`.
- Produces: `detect_language(target: Path) -> bool` (`go.mod`, `go.work`, or a
  `.go` file outside `vendor/`, `testdata/`); `detect_frameworks(target: Path)
  -> list[str]` (sorted subset of the seven frameworks, from `go.mod`
  requires of every module plus import specs in non-vendor `.go` files;
  `net_http` when a file imports `net/http` and calls `HandleFunc`, `Handle`,
  `NewServeMux`, `ListenAndServe` or `ListenAndServeTLS`);
  `unrecognised_routers(target: Path) -> list[str]` (import paths matching the
  spec heuristic: a third-party import whose path contains `router`, `mux`,
  `http` or `web`, not in the catalog, in a file that calls methods named
  `GET`/`Get`/`POST`/`Post`/...). `config` and `deps` are not reported in
  Plan 1 (they have no rules yet; Plans 3 and 4 add them).

- [ ] **Step 1: Write the failing tests**

```python
@pytest.mark.parametrize("mod,fw", [
    ("github.com/gin-gonic/gin v1.10.0", "gin"), ("github.com/labstack/echo/v4 v4.12.0", "echo"),
    ("github.com/go-chi/chi/v5 v5.1.0", "chi"), ("github.com/gorilla/mux v1.8.1", "gorilla_mux"),
    ("github.com/gofiber/fiber/v2 v2.52.5", "fiber"), ("google.golang.org/grpc v1.67.0", "grpc")])
def test_framework_from_go_mod(tmp_path, mod, fw): ...  # assert fw in detect_frameworks(tmp_path)

def test_import_without_go_mod_is_enough(tmp_path): ...       # chi import in main.go -> ["chi"]
def test_vendor_and_testdata_are_ignored(tmp_path): ...       # gin only under vendor/ -> []
def test_frameworks_are_not_exclusive(tmp_path): ...          # gin + net_http HandleFunc -> both
def test_unrecognised_router_is_reported(tmp_path): ...       # import "example.com/fastrouter"; r.GET(...) -> ["example.com/fastrouter"]
```

- [ ] **Step 2: Run to verify they fail**

Run: `../../../.venv/Scripts/python -m pytest tests/test_go_detector.py -v`
Expected: FAIL (echo/chi/... not detected, `unrecognised_routers` missing)

- [ ] **Step 3: Rewrite `detector.py`**

- [ ] **Step 4: Run to verify they pass**

Run: `../../../.venv/Scripts/python -m pytest tests/test_go_detector.py -v`
Expected: 10 passed

- [ ] **Step 5: Commit**

```bash
git add languages/go/detector.py tests/test_go_detector.py
git commit -m "Detect echo, chi, gorilla/mux, fiber and gRPC Go targets"
```

### Task 6: Degraded front end: core, net/http and gin

**Files:**
- Create: `languages/go/frontend_ts.py`
- Test: `tests/test_go_frontend.py` (absorbs the still-valid cases of
  `tests/test_gin_analyzer.py` and `tests/test_net_http_analyzer.py`)

**Interfaces:**
- Consumes: `_ts_utils` helpers (copy what is needed into `frontend_ts.py`;
  `_ts_utils.py` stays for `dangerous_sinks.py` until Plan 2), `tables`.
- Produces: `extract_facts(root: Path, dirs: list[str] | None = None) -> dict`
  (schema doc, `producer: "frontend_ts"`, every fact `resolution: "name"`;
  `dirs` limits to those module dirs). Internals the later frontend task
  extends: `_imports(tree, src) -> dict[str, str]` (local name -> import
  path, default name = last path element without major-version suffix),
  `_function_index(files) -> dict[str, Function dict]` keyed
  `"<pkg dir>.<Name>"` / `"<pkg dir>.(<Recv>).<Name>"`,
  `_router_origin(ident, fn_node, imports) -> tuple[str, str] | None`
  (framework, kind) by following `:=`/`=`/`var` in the same function to a
  catalog constructor or `Group`-like call, or a parameter/field typed with
  a catalog router type via the import alias, `_classify_middleware(fn_node,
  src, framework) -> tuple[str, bool, str | None]` (behaviour,
  reads_credentials, reason) per the algorithm below.

Classification algorithm (both producers implement it; the helper adds
resolved one-level calls across packages):
1. Find the next-call per `next_calls` for the framework (net/http
   `next.ServeHTTP(...)` or call of the wrapped handler parameter; gin and
   fiber `c.Next()`; echo calling the `next` parameter; gRPC calling the
   `handler` parameter).
2. A *deny exit* is a `return` reached without the next-call where the
   branch writes 401 or 403 or aborts (`deny_calls`), or calls a function in
   the same package that does (one level).
3. `denies` when a deny exit sits in a branch whose condition reads request
   data (header, cookie, query, `Authorization`, token or session parse
   results); `never_denies` when every path reaches the next-call;
   `fail_open` when a deny exit exists but the `err != nil` branch after a
   token/session parse or verify call reaches the next-call; otherwise
   `unknown` with a reason. `reads_credentials` when the body reads the
   `Authorization` header, a cookie, or calls a catalog JWT/session parse.
4. The same steps on a route handler body give `handler_auth`
   (`denies` / `none` / `unknown`).

Order and completeness in the front end: `seq` is source order within one
function, `null` across functions; a router that is a function parameter
gets `complete: false` and `parent: null`; a `Use`/`Handle` inside `if`,
`switch` or a loop gets `conditional: true`.

- [ ] **Step 1: Write the failing tests** (each writes a small `main.go` into `tmp_path`, calls `extract_facts`, then `load_facts`)

```python
def test_gin_group_prefix_and_group_middleware(tmp_path):
    # r := gin.Default(); api := r.Group("/api", authMiddleware); api.GET("/orders/:id", getOrder)
    f = load_facts(extract_facts(tmp_path))
    route = f.routes[0]; grp = f.routers[route.router]
    assert grp.prefix == "/api" and f.routers[grp.parent].kind == "engine"
    assert [m.name for m in grp.middleware] == ["authMiddleware"]

def test_gin_use_order_is_recorded(tmp_path):
    # r.GET("/a", h); r.Use(auth); r.GET("/b", h)
    f = load_facts(extract_facts(tmp_path))
    use = f.middleware_uses[0]
    assert f.routes[0].seq < use.seq < f.routes[1].seq

def test_router_passed_to_another_function_is_incomplete(tmp_path):
    # main(): r := gin.Default(); setup(r)   routes.go: func setup(r *gin.Engine) { r.GET("/x", h) }
    f = load_facts(extract_facts(tmp_path))
    assert f.routers[f.routes[0].router].complete is False

def test_conditional_use_is_flagged(tmp_path):
    # if cfg.Auth { r.Use(auth) }
    assert load_facts(extract_facts(tmp_path)).middleware_uses[0].conditional is True

def test_middleware_classification(tmp_path):
    # denyingMW: if r.Header.Get("Authorization") == "" { http.Error(w, "no", 401); return }; next.ServeHTTP(w, r)
    # passMW:    log.Println(r.URL); next.ServeHTTP(w, r)
    # failOpen:  tok, err := parse(r.Header.Get("Authorization")); if err != nil { next.ServeHTTP(w, r); return }; if !tok.Valid { http.Error(w, "x", 403); return }; next.ServeHTTP(w, r)
    ...  # assert behaviours "denies", "never_denies", "fail_open"; reads_credentials True for 1 and 3

def test_net_http_go122_pattern_wrappers_and_strip_prefix(tmp_path):
    # mux.HandleFunc("GET /items/{id}", requireToken(log(getItem))); root.Handle("/api/", http.StripPrefix("/api", mux)); http.ListenAndServe(":8080", authMW(root))
    f = load_facts(extract_facts(tmp_path))
    r = f.routes[0]
    assert r.methods == ["GET"] and r.path == "/items/{id}" and r.handler_name == "getItem"
    assert [m.name for m in r.middleware] == ["requireToken", "log"]
    assert f.routers[r.router].prefix == "/api"
    assert [m.name for w in f.root_wrappers for m in w.middleware] == ["authMW"]

def test_method_sniffing_and_default(tmp_path): ...       # r.Method == "GET" -> ["GET"]; nothing -> None (any)
def test_receiver_method_handler_resolves(tmp_path): ...  # s.getOrder -> handler id "...(Server).getOrder", body present
def test_query_params_are_extra_params(tmp_path): ...     # c.Query("page") -> extra_params == ["page"]
def test_unconfirmed_identifier_is_not_a_router(tmp_path): ...  # client.GET("/x") on a non-gin value -> no routes
def test_syntax_error_file_is_a_diagnostic(tmp_path): ...  # broken.go next to main.go -> routes from main.go, diagnostic names broken.go
def test_vendor_and_generated_files_give_no_routes(tmp_path): ...
```

- [ ] **Step 2: Run to verify they fail**

Run: `../../../.venv/Scripts/python -m pytest tests/test_go_frontend.py -v`
Expected: FAIL (ModuleNotFoundError: languages.go.frontend_ts)

- [ ] **Step 3: Implement `frontend_ts.py` for net/http and gin**

`net/http` methods: pattern prefix, else `r.Method ==` comparisons in the
handler body, else `null` (any). Python later expands `null` to the five
common verbs for display, as today.

- [ ] **Step 4: Run to verify they pass**

Run: `../../../.venv/Scripts/python -m pytest tests/test_go_frontend.py -v`
Expected: 12 passed

- [ ] **Step 5: Commit**

```bash
git add languages/go/frontend_ts.py tests/test_go_frontend.py
git commit -m "Add degraded Go front end with net/http and gin facts"
```

### Task 7: Degraded front end: echo, chi, gorilla/mux, fiber, gRPC

**Files:**
- Modify: `languages/go/frontend_ts.py`
- Test: `tests/test_go_frontend.py` (extend)

**Interfaces:**
- Consumes: Task 6 internals.
- Produces: same `extract_facts` output for the remaining frameworks.
  gRPC: `pb.RegisterXServer(s, impl)` -> one route per exported method of
  `impl`'s type with path `"/<pkg>.<X>/<Method>"` where `<pkg>` is the Go
  package name of the generated `pb` import (the front end cannot read the
  proto package; the helper refines it), handler = that method; interceptor
  options on the `grpc.NewServer` call -> one `RootWrapper` on the server.
  `reflection.Register(s)` -> note `"grpc reflection registered at
  <file>:<line>"` in `notes`.

- [ ] **Step 1: Write the failing tests**

```python
def test_echo_group_pre_and_route_middleware(tmp_path): ...
    # e := echo.New(); e.Pre(mw0); g := e.Group("/v1", mw1); g.GET("/u/:id", h, mw2)
    # router chain /v1 with [mw1]; use kind "pre"; route middleware [mw2]
def test_chi_route_group_mount_with(tmp_path): ...
    # r.Route("/api", func(r chi.Router) { r.Use(a); r.With(b).Get("/x", h) }); r.Mount("/admin", adminRouter())
    # inline sub-router prefix "/api" complete; With(b) -> route middleware [b]; Mount prefix "/admin", parent complete False when adminRouter() is another function
def test_gorilla_methods_subrouter_use(tmp_path): ...
    # s := r.PathPrefix("/api").Subrouter(); s.Use(auth); s.HandleFunc("/x", h).Methods("POST")
def test_fiber_use_prefix_and_order(tmp_path): ...
    # app.Use("/api", auth) recorded with prefix "/api"; seq order preserved
def test_grpc_services_and_interceptors(tmp_path): ...
    # s := grpc.NewServer(grpc.ChainUnaryInterceptor(authUnary)); pb.RegisterOrdersServer(s, &srv{}) with methods Get, List
    # routes "/pb.Orders/Get", "/pb.Orders/List"; root wrapper [authUnary]
def test_import_alias_is_followed(tmp_path): ...
    # import r "github.com/go-chi/chi/v5"; m := r.NewRouter(); m.Get("/x", h) -> one chi route
```

- [ ] **Step 2: Run to verify they fail**

Run: `../../../.venv/Scripts/python -m pytest tests/test_go_frontend.py -v`
Expected: the six new tests FAIL

- [ ] **Step 3: Extend `frontend_ts.py`**

- [ ] **Step 4: Run to verify they pass**

Run: `../../../.venv/Scripts/python -m pytest tests/test_go_frontend.py -v`
Expected: 18 passed

- [ ] **Step 5: Commit**

```bash
git add languages/go/frontend_ts.py tests/test_go_frontend.py
git commit -m "Degraded Go front end: echo, chi, gorilla/mux, fiber and gRPC"
```

### Task 8: Helper loading: modules, functions, unresolved imports

**Files:**
- Create: `tools/go-ir/internal/load/load.go`, `tools/go-ir/internal/tables/tables.go`,
  `tools/go-ir/internal/load/load_test.go`, `tools/go-ir/internal/load/testdata/...`
- Modify: `tools/go-ir/main.go` (`facts` subcommand)
- Create: `tests/fixtures/go/apps/` (see below)
- Test: `tests/test_go_helper_facts.py`

**Interfaces:**
- Produces (Go):
  - `tables.Read(path string) (*tables.Tables, error)` mirroring the JSON.
  - `load.Load(root string, skip []string) (*load.Program, error)`;
    `Program.Modules []facts.Module`, `Program.Packages []*packages.Package`
    (module packages only, `_test.go` loaded but marked), `Program.Unresolved
    []string` (module paths of imports that failed to resolve, sorted,
    unique), `Program.Diagnostics []string` (`"<file>:<line>: <msg>"`).
    Module discovery: every `go.mod` under root outside `vendor/`,
    `testdata/` and hidden dirs; `go.work` at root -> one load from root.
    `packages.Config{Mode: NeedName|NeedFiles|NeedSyntax|NeedTypes|NeedTypesInfo|NeedDeps|NeedImports|NeedModule, Dir: moduleDir, Tests: true}`,
    pattern `./...`, errors tolerated.
  - `go-ir facts --root R --tables T [--skip DIR]...` writes the schema doc
    (functions, modules, unresolved modules, diagnostics; empty routers and
    routes until Task 9) to stdout, exit 0 even with load errors.
- Fixture apps under `tests/fixtures/go/apps/` (synthetic names only):
  `nethttp/`, `gin/`, `echo/`, `chi/`, `gorillamux/`, `fiber/`, `grpcsvc/`,
  each with `go.mod` (`go 1.26`) and a `vendor/` of minimal stub packages
  (same import paths, only the types and functions the app uses, plus a
  consistent `vendor/modules.txt` with `## explicit; go 1.26` lines) so
  `-mod=vendor` type-checks offline; `nodeps/` (gin imported, no vendor, no
  cache) for the name fallback; `workspace/` (`go.work` with two modules);
  `broken/` (one file with a syntax error). Add a session fixture `apps` to
  `tests/conftest.py` returning `REPO_ROOT / "tests/fixtures/go/apps"`. How stubs are produced is the
  builder's call; they are committed.

- [ ] **Step 1: Write the failing tests**

Go (`load_test.go`): `TestLoadVendoredModuleResolvesTypes` (gin stub app:
the `*gin.Engine` type of `r` resolves, `Unresolved` empty),
`TestLoadMissingDepIsUnresolved` (nodeps: `Unresolved == ["github.com/gin-gonic/gin"]`,
packages still have syntax), `TestWorkspaceLoadsBothModules`,
`TestSkipDirIsNotLoaded`.

Python (`needs_go`):

```python
def test_facts_doc_validates_and_lists_functions(go_helper, apps):
    doc = _facts(go_helper, apps / "gin")
    jsonschema.validate(doc, SCHEMA)
    assert doc["producer"] == "go-ir" and any(f["name"] == "getOrder" for f in doc["functions"])

def test_unresolved_modules_reported(go_helper, apps):
    assert _facts(go_helper, apps / "nodeps")["unresolved_modules"] == ["github.com/gin-gonic/gin"]

def test_broken_file_is_a_diagnostic_not_a_crash(go_helper, apps):
    doc = _facts(go_helper, apps / "broken")
    assert any("bad.go" in d for d in doc["diagnostics"])

def test_helper_never_touches_network(go_helper, apps, tmp_path):
    # run with hermetic_env and an empty GOMODCACHE: completes, nodeps still unresolved, exit 0
```

`_facts` calls `helper.run_facts` with a `PreflightOutcome(binary=go_helper, go=shutil.which("go"), degraded_dirs=[], reason=None)`.

- [ ] **Step 2: Run in Docker to verify they fail**

Run: `tools/go-ir/test-in-docker.ps1 tests/test_go_helper_facts.py -v`
Expected: Go tests FAIL (package load undefined); Python tests FAIL

- [ ] **Step 3: Implement `tables`, `load`, the `facts` subcommand**

Unresolved detection: a `packages.Error` of kind `ListError`/`TypeError`
mentioning an import path, mapped to its module path by the longest prefix
among `go.mod` requires (or the path's first three elements for
`github.com/x/y` style when not required).

- [ ] **Step 4: Run in Docker to verify they pass**

Run: `tools/go-ir/test-in-docker.ps1 tests/test_go_helper_facts.py -v`
Expected: 4 Go tests pass, 4 Python tests pass

- [ ] **Step 5: Commit**

```bash
git add tools/go-ir tests/fixtures/go/apps tests/test_go_helper_facts.py
git commit -m "go-ir: hermetic package loading, functions and unresolved modules"
```

### Task 9: Helper routes, routers, uses and wrappers

**Files:**
- Create: `tools/go-ir/internal/routes/routes.go`, `tools/go-ir/internal/routes/origin.go`,
  `tools/go-ir/internal/routes/routes_test.go`
- Modify: `tools/go-ir/main.go`
- Test: `tests/test_go_helper_facts.py` (extend)

**Interfaces:**
- Consumes: `load.Program`, `tables.Tables`.
- Produces: `routes.Extract(p *load.Program, t *tables.Tables) routes.Result`
  with `Routers []facts.Router`, `Routes []facts.Route`, `Uses
  []facts.MiddlewareUse`, `Wrappers []facts.RootWrapper`, `Notes []string`.
  `origin.Of(expr ast.Expr, info *types.Info, file *ast.File) (framework,
  kind string, resolution string, ok bool)`: resolved when the expression's
  type is (a pointer to) a catalog router type in a catalog import path;
  else name fallback through the file's import alias and the defining
  assignment, constructor or parameter type (`resolution: "name"`).
  Router identity follows SSA-free value tracking: locals, struct fields,
  function parameters (every call site of the function passes a known
  router -> parent set and `complete: true`; any unknown call site ->
  `complete: false`), returned routers (`func adminRouter() chi.Router`).
  `seq`: depth-first walk from each router's creating function in source
  order, following calls that receive the router; a registration reached by
  more than one path, inside a loop, or from a goroutine gets `seq: null`.
  `conditional`: registration inside `if`/`switch`/`select` in any
  function on that path. gRPC paths use the generated `_ServiceDesc`
  `ServiceName` constant when it resolves.

- [ ] **Step 1: Write the failing tests**

Go (`routes_test.go`, testdata modules with stub vendor):
`TestGinSetupInOtherFunctionIsComplete`, `TestChiMountReturnedRouter`,
`TestGinUseAfterRouteOrder`, `TestConditionalUse`, `TestNetHTTPRootWrapperThroughLocal`
(`h := authMW(mux); srv := &http.Server{Handler: h}; srv.ListenAndServe()`),
`TestGrpcServiceNameFromDesc`, `TestNameFallbackWhenUnresolved` (nodeps app:
routes found, every fact `resolution == "name"`).

Python (`needs_go`): for each fixture app, `extract_facts` (front end) and
`run_facts` (helper) produce the same `(framework, methods, path,
handler_name, file, line)` set for routes registered in `main`, and the
helper marks `setupRoutes` routes in `gin` app `complete: true` where the
front end says `false`.

- [ ] **Step 2: Run in Docker to verify they fail**

Run: `tools/go-ir/test-in-docker.ps1 tests/test_go_helper_facts.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `routes` and `origin`**

- [ ] **Step 4: Run in Docker to verify they pass**

Run: `tools/go-ir/test-in-docker.ps1 tests/test_go_helper_facts.py -v`
Expected: all pass

- [ ] **Step 5: Commit**

```bash
git add tools/go-ir tests/test_go_helper_facts.py
git commit -m "go-ir: routes, routers, middleware uses and wrappers for six frameworks and gRPC"
```

### Task 10: Helper middleware and handler classification

**Files:**
- Create: `tools/go-ir/internal/mw/classify.go`, `tools/go-ir/internal/mw/classify_test.go`
- Modify: `tools/go-ir/internal/routes/routes.go` (fill `behaviour`,
  `reads_credentials`, `reason`, `handler_auth`, `response_kind`,
  `extra_params`)
- Test: `tests/test_go_helper_facts.py` (extend)

**Interfaces:**
- Produces: `mw.Classify(body *ast.BlockStmt, fn *types.Func, pkg *packages.Package, prog *load.Program, t *tables.Tables, framework string) mw.Result`
  with `Behaviour string`, `ReadsCredentials bool`, `Reason string`; the
  Task 6 algorithm, with deny helpers resolved one call level across
  packages through `types.Info.Uses`. Middleware factories (`func Auth(cfg)
  gin.HandlerFunc { return func(c *gin.Context) {...} }`) are classified on
  the returned literal. A middleware whose body is not in the program
  (unresolved or library) gets `behaviour: null` so Python consults the
  catalog. `mw.ResponseKind(body, info) string` (json / template / mixed /
  "") and `mw.ExtraParams(body, info) []string` (query/form keys read by
  constant name).

- [ ] **Step 1: Write the failing tests**

Go: `TestDenies`, `TestNeverDenies`, `TestFailOpen`, `TestDenyInHelperOtherPackage`,
`TestFactoryReturnsLiteral`, `TestLibraryMiddlewareIsNull`, `TestGrpcInterceptorDenies`
(`status.Error(codes.Unauthenticated, ...)` before `handler(ctx, req)`),
`TestResponseKind`.

Python (`needs_go`): helper and front end agree on `behaviour` for the
three Task 6 middleware shapes in the `nethttp` fixture app.

- [ ] **Step 2: Run in Docker to verify they fail**

Run: `tools/go-ir/test-in-docker.ps1 tests/test_go_helper_facts.py -v`
Expected: FAIL

- [ ] **Step 3: Implement `mw`**

- [ ] **Step 4: Run in Docker to verify they pass**

Run: `tools/go-ir/test-in-docker.ps1 tests/test_go_helper_facts.py -v`
Expected: all pass

- [ ] **Step 5: Commit**

```bash
git add tools/go-ir tests/test_go_helper_facts.py
git commit -m "go-ir: classify middleware, interceptors and handlers"
```

### Task 11: Model, routes and three-state auth

**Files:**
- Create: `languages/go/model.py`, `languages/go/routes.py`, `languages/go/auth.py`
- Modify: `enumerator.py` (call `languages.go.model.prepare` for `go`, next
  to the `dotnet_legacy` preflight)
- Test: `tests/test_go_auth.py`, `tests/test_go_routes.py`

**Interfaces:**
- Consumes: `helper.preflight/run_facts`, `frontend_ts.extract_facts`,
  `facts.load_facts/merge_facts`, `tables.load_tables`.
- Produces:
  - `model.py`: `@dataclass GoModel: root: Path; facts: Facts; degraded: str | None; notes: list[str]; cache: dict`;
    `prepare(target: Path, allow_degraded: bool) -> GoModel` (preflight;
    helper facts for non-degraded dirs, front-end facts for degraded dirs,
    merged; notes: unresolved modules
    `"unresolved Go modules (name matching, REVIEW): <list>"`, diagnostics,
    `unrecognised_routers` notes `"unrecognised Go router <path>: its routes are not listed"`;
    cached per resolved root); `get_model(target: Path) -> GoModel` (cached or
    strict `prepare`).
  - `routes.py`: `full_path(route: RouteFact, facts: Facts) -> str` (join
    prefixes up the parent chain, single slashes, keep framework parameter
    syntax); `display_methods(route: RouteFact) -> list[str]` (`null` ->
    `["GET", "POST", "PUT", "PATCH", "DELETE"]`); `to_route(rf: RouteFact,
    facts: Facts, verdict: AuthVerdict) -> core.models.Route` (`path` from
    `full_path`; `auth_decorators` = names in `verdict.middleware`;
    `source_file/start/end` from the handler function; `extra_param_names`;
    `meta`: `api_surface` per spec (gin, echo, fiber, grpc True;
    net_http/chi/gorilla_mux True for `json`, False for `template`, absent
    otherwise), `auth_state`, `auth_source`, `resolution`).
  - `auth.py`: `@dataclass AuthVerdict: state: str; source: str | None; middleware: list[MiddlewareRef]; reasons: list[str]`
    (`state` in `"protected" | "unprotected" | "unknown"`);
    `classify(mw: MiddlewareRef, tables: Tables) -> str` (catalog first, then
    producer `behaviour`, then `"unknown"` with name-only reason when
    `looks_like_auth`, else `"unknown"` for unresolved, else `"benign"`);
    `effective_chain(route: RouteFact, facts: Facts) -> tuple[list[MiddlewareRef], list[str]]`;
    `resolve(route: RouteFact, facts: Facts, tables: Tables) -> AuthVerdict`.

Chain rules (`effective_chain`), each incompleteness appended as a reason:
- gin: engine/group `Use` with `seq` lower than the route's `seq` on the
  route's router or an ancestor, plus each ancestor's creation middleware,
  plus route middleware. Either `seq` null -> reason "order unknown".
- fiber: as gin, and a `Use` prefix must be a prefix of the route's full path.
- echo: every `pre` and `use` on the root and ancestors regardless of `seq`,
  plus group creation middleware and route middleware.
- chi and gorilla/mux: every `use` on the router and ancestors, plus `With`
  (route middleware) and creation middleware.
- net/http: route middleware (wrappers), creation middleware of mounted
  sub-muxes, and `root_wrappers` on any ancestor mux.
- grpc: `root_wrappers` on the server.
- Router `complete: false`, `router: null`, or any `conditional: true`
  entry in the chain -> reason.

`resolve`: any `denies` in the chain or `handler_auth == "denies"` ->
protected (source names the middleware and where it was attached: global
use, group, route, wrapper, interceptor, handler); else any `unknown` or
`fail_open` classification or any incompleteness reason -> unknown; else
unprotected.

- [ ] **Step 1: Write the failing tests** (build `Facts` from small inline dicts via a `_facts(**overrides)` helper in the test)

```python
def test_gin_use_after_route_does_not_protect_it(): ...      # seq route 1, use 2 -> unprotected
def test_gin_use_with_null_seq_is_unknown(): ...             # reasons contains "order unknown"
def test_echo_use_applies_regardless_of_order(): ...         # protected, source "global use"
def test_fiber_use_prefix_must_match(): ...                  # Use("/admin", auth) does not protect /api/x
def test_incomplete_router_is_unknown_not_unprotected(): ... # complete False, nothing denies -> unknown
def test_conditional_use_is_unknown(): ...
def test_name_only_middleware_is_unknown(): ...              # unresolved "requireAuth" -> unknown, reason "name-only"
def test_unresolved_unnamed_middleware_is_unknown(): ...     # unresolved "Something" from example.com/lib -> unknown
def test_benign_only_chain_is_unprotected(): ...             # gin Logger + Recovery -> unprotected
def test_jwtauth_verifier_alone_does_not_protect(): ...      # chi Use(jwtauth.Verifier(...)) only -> unprotected
def test_fail_open_middleware_is_unknown(): ...
def test_handler_denies_counts_as_protected(): ...           # source "handler"
def test_net_http_root_wrapper_protects_mounted_routes(): ...
def test_grpc_interceptor_protects_methods(): ...
```

`test_go_routes.py`: `test_full_path_composes_nested_prefixes` (engine ->
`/api` -> `/v1` + `/orders/:id` -> `/api/v1/orders/:id`),
`test_trailing_slashes_collapse`, `test_any_method_displays_common_verbs`,
`test_api_surface_rules` (gin True; net_http json True, template False,
null -> key absent), `test_model_degraded_without_go(tmp_path, monkeypatch)`
(no Go, `allow_degraded=True` -> `model.degraded == DEGRADED_REASON`, facts
from the front end), `test_model_notes_unresolved_and_unrecognised(tmp_path, monkeypatch)`.

- [ ] **Step 2: Run to verify they fail**

Run: `../../../.venv/Scripts/python -m pytest tests/test_go_auth.py tests/test_go_routes.py -v`
Expected: FAIL (ModuleNotFoundError)

- [ ] **Step 3: Implement `model.py`, `routes.py`, `auth.py`; hook the enumerator**

- [ ] **Step 4: Run to verify they pass**

Run: `../../../.venv/Scripts/python -m pytest tests/test_go_auth.py tests/test_go_routes.py -v`
Expected: 20 passed

- [ ] **Step 5: Commit**

```bash
git add languages/go/model.py languages/go/routes.py languages/go/auth.py enumerator.py tests/test_go_auth.py tests/test_go_routes.py
git commit -m "Go model, route paths and three-state auth resolution"
```

### Task 12: Analyzers, GO-AUTHZ rules, OWASP rows, README; retire old analyzers

**Files:**
- Create: `languages/go/rules_auth.py`, `languages/go/analyzers.py`, `tests/test_go_analyzers.py`
- Modify: `languages/go/__init__.py` (import `detector`, `analyzers`),
  `core/owasp_web.py` (rows + `API_FRAMEWORKS` adds `echo`, `fiber`, `grpc`),
  `core/allowlist.py` (`MISSING_AUTH_IDS` adds `"GO-AUTHZ-001"`),
  `tests/test_owasp_all_rules.py` (`_run` passes `allow_degraded=True`;
  the go case asserts `GO-AUTHZ-001` tagged A01 and API5 for gin instead of
  relying on Go being installed), `README.md` (coverage table regenerated
  from `tests/owasp_inventory.coverage_rows`, Go framework list),
  `languages/go/README.md` (rewritten for the new package),
  `pyproject.toml` (description mentions the Go frameworks)
- Delete: `languages/go/gin_analyzer.py`, `languages/go/net_http_analyzer.py`,
  `tests/test_gin_analyzer.py`, `tests/test_net_http_analyzer.py`
- Keep: `languages/go/dangerous_sinks.py`, `languages/go/_ts_utils.py`,
  `tests/test_go_dangerous_sinks.py` (interim until Plan 2)

**Interfaces:**
- Consumes: `model.get_model`, `auth.resolve`, `routes.to_route`.
- Produces:
  - `rules_auth.check(model: GoModel, routes: list[tuple[RouteFact, Route, AuthVerdict]]) -> list[Finding]`:
    - `"GO-AUTHZ-001"` per route with state unprotected (confidence None) or
      unknown (confidence `"REVIEW"`, description lists `verdict.reasons`);
      severity `"medium"` for POST/PUT/PATCH/DELETE or any-method, `"low"`
      otherwise (same split as AUTH-001).
    - `"GO-AUTHZ-004"` per middleware function classified `never_denies`
      that `looks_like_auth` or `reads_credentials`, at the function's
      definition; `"medium"`; one finding per function, not per route.
    - `"GO-AUTHZ-007"` per `grpc_server` router with at least one route and
      no denying interceptor (`"high"` when unprotected, `"REVIEW"` when
      unknown).
    - In degraded or `resolution: "name"` cases every finding is `"REVIEW"`.
  - `analyzers.py`: one `BaseFrameworkAnalyzer` per framework, registered as
    `("go", "<framework>")`. Each reports its framework's routes and the
    GO-AUTHZ findings for them; GO-AUTHZ-004 and GO-AUTHZ-007 go to the
    analyzer of the middleware's or server's framework; model notes and
    `degraded` go on every Go `ScanResult`. Interim (removed in Plan 2): the
    first enumerated Go analyzer also runs `detect_dangerous_sinks(root)`;
    every analyzer runs `checks.idor.check_id_param_routes(routes)`.
  - `core/owasp_web.py` rows (comment "Go (languages/go)"):
    `_add(["GO-AUTHZ-001", "GO-AUTHZ-004", "GO-AUTHZ-007"], "A01", "A01", "API5")`.

- [ ] **Step 1: Write the failing tests**

```python
def _scan(tmp_path, files, monkeypatch):
    monkeypatch.setattr(helper, "find_go", lambda: None)   # degraded path; runs everywhere
    for rel, text in files.items(): _w(tmp_path, rel, text)
    return enumerate_target(tmp_path, allow_degraded=True)

def test_unprotected_gin_route_is_go_authz_001_review_in_degraded(tmp_path, monkeypatch):
    res = _scan(tmp_path, {"go.mod": GIN_MOD, "main.go": GIN_OPEN}, monkeypatch)
    f = next(f for r in res for f in r.findings if f.check_id == "GO-AUTHZ-001")
    assert f.confidence == "REVIEW" and f.owasp["2025"].startswith("A01") and "api2023" in f.owasp

def test_group_auth_protects_routes(tmp_path, monkeypatch): ...   # no GO-AUTHZ-001 on /api routes
def test_never_denying_auth_middleware_is_go_authz_004(tmp_path, monkeypatch): ...
def test_grpc_server_without_interceptor_is_go_authz_007(tmp_path, monkeypatch): ...
def test_allow_path_suppresses_go_authz_001(tmp_path, monkeypatch): ...  # apply_allowlist(res, ["/health"])
def test_every_go_result_carries_degraded_reason(tmp_path, monkeypatch): ...
def test_route_auth_line_uses_go_authz_001(tmp_path, monkeypatch): ...   # render_html contains the GO-AUTHZ-001 route marker
def test_no_old_shared_auth_id_from_go(tmp_path, monkeypatch): ...       # no "AUTH-001" findings
def test_preflight_error_without_flag(tmp_path, monkeypatch): ...        # enumerate_target(..., allow_degraded=False) raises PreflightError
```

Plus `needs_go`: `test_helper_scan_of_gin_app_is_not_review(apps)` (the
vendored `gin` fixture: GO-AUTHZ-001 on the open route has
`confidence is None`; the grouped route has none).

- [ ] **Step 2: Run to verify they fail**

Run: `../../../.venv/Scripts/python -m pytest tests/test_go_analyzers.py -v`
Expected: FAIL (ModuleNotFoundError: languages.go.rules_auth)

- [ ] **Step 3: Implement, wire, delete the old analyzers, update mappings and READMEs**

Regenerate the README table by printing `TABLE_HEADER` and
`coverage_rows(RULES)` from `tests/owasp_inventory.py` and pasting between
the markers. The go row keeps A01 and A05 (interim shared ids) and gains
API5 from GO-AUTHZ-*.

- [ ] **Step 4: Run the full suite**

Run: `../../../.venv/Scripts/python -m pytest -q`
Expected: all pass (needs_go tests skipped on Windows)

Run: `tools/go-ir/test-in-docker.ps1 -q`
Expected: all pass, including needs_go

- [ ] **Step 5: Commit**

```bash
git add -A languages/go core/owasp_web.py core/allowlist.py tests README.md pyproject.toml
git commit -m "Go analyzers on the fact model with GO-AUTHZ-001/004/007; retire gin/net_http analyzers"
```

### Task 13: Parity and acceptance

**Files:**
- Create: `tests/test_go_parity.py`
- Modify: `tools/go-ir/README.md` (CLI contract, versions, Docker loop),
  `languages/go/README.md` (known gaps after Plan 1)

**Interfaces:**
- Consumes: everything above.

- [ ] **Step 1: Write the parity tests** (`needs_go`)

For every fixture app: run the scan once with the helper and once with
`find_go` patched to None and `allow_degraded=True`. Assert the helper's
route set (framework, methods, path, handler, file, line) is a superset of
the degraded set, and for every route present in both, the helper's auth
state is never `unprotected` where the degraded state is `protected`, and
the degraded state is never `protected` where the helper says
`unprotected` or `unknown` (a false "safe" in either producer fails).

- [ ] **Step 2: Run in Docker**

Run: `tools/go-ir/test-in-docker.ps1 tests/test_go_parity.py -v`
Expected: all pass (fix the producer that disagrees, not the test)

- [ ] **Step 3: Acceptance on public Go services**

Clone two or three public open-source Go services (one gin, one chi or
echo, one with gRPC) into the session scratchpad, never into the repo, and
scan each inside the Docker image with network enabled only for the clone
and `go mod download` on the host copy (the scan itself runs with
`--network none`). Record per target: routes found vs a hand spot-check of
ten routes, auth state for those ten, every REVIEW finding has a reason, no
known-unprotected route shown protected. Any false "safe" blocks the plan.
Write the summary (no target names, no paths) into the session notes
folder, not the repo.

- [ ] **Step 4: Commit**

```bash
git add tests/test_go_parity.py tools/go-ir/README.md languages/go/README.md
git commit -m "Go helper and degraded front end parity tests; document Plan 1 state"
```
