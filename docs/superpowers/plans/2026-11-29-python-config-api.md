# Python Configuration and API Rules Implementation Plan (Plan 3 of 4)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the non-taint rule families to the shared Python engine: settings and app configuration, CSRF, cookies, sessions, JWT, crypto, secrets, errors, logging, object- and property-level authorization, resources, integrity, business flows, inventory and API consumption.

**Architecture:** `rules.py` registers three kinds of rule function: code rules (run once per project, emitted by the owner framework), framework rules (run by each web analyzer with its routes) and Lambda rules (run by the Lambda analyzer with its handlers). `config_model.py` gives every configuration rule one four-state view of Django settings, Flask config and FastAPI/Starlette apps. `valueflow.py` follows request, current-user and loaded-object marks through a route's code without dropping them at `int()`, because an integer id is still an object reference. `merge.postprocess` attaches routes to code findings and lets LMB ids win on Lambda code.

**Tech Stack:** Python 3.10+ stdlib (`ast`, `re`, `dataclasses`), pytest. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-11-17-python-design.md` -- sections Environments, Object and property level, Configuration, Sessions/authentication/crypto, Integrity, Errors, Logging, Resources, Business flows, Inventory, API consumption, Lambda port, Rule catalog, and decisions 2, 3, 4, 7 of "Decisions settled after the builder check". CONFIG-003 and the PY-SCA rules are Plan 4.

**Builds on:** Plans 1 and 2 on this branch -- `project.py`, `callgraph.py`, `auth.py`, `guards.py`, `owner.py`, `entry.py` (`handler_functions`, `entries_for_route`), `rules_taint.py` (`pick_route`, `_is_test_module`), `merge.py`, `templates.py` (`all_templates`, `rel_path`), and `languages/python/_django_auth.py` (`_Settings`, used for auth only).

## Global Constraints

- Public repo: fixtures, tests, docs and commit messages are generic -- no client, engagement, target app, local path or person names.
- Do not touch `checks/dnl/` or `languages/dotnet*`. Do not merge, push, open a PR, or create git worktrees.
- Rule ids are quoted string literals. A new id gets its `core/owasp_web.py` row (Python engine block) in the task that first emits it; `test_no_stale_non_dnl_mapping` rejects earlier rows.
- Stdlib only; Python 3.10+. Docs and comments use `--`, never em-dashes.
- Markdown files stay LF.
- **A false "safe" is the worst outcome.** A value the engine cannot read is REVIEW, never clean. Noise is secondary but must not swamp real apps.
- When the environment cannot be determined, assume production. Dev/test-only code is not flagged for misconfiguration.
- `os.environ.get("X", default)` and `os.getenv("X", default)`: the default is what ships. `os.environ["X"]` (no default) is not flagged.
- Secrets in dev-only files are reported one severity lower when they look real (not placeholders like `changeme`, `xxx`, `dev-secret`).
- Plan 1 auth behaviour and Plan 2 taint findings do not change. `tests/test_infra.py` and `tests/test_iac_context.py` are never edited; if an assertion there breaks, stop and report BLOCKED (spec decision 4).
- A test asserting that a finding is raised is never weakened to "not raised" unless the same risk is now raised under another id at the same location and the test asserts that id (spec decision 7).
- Tests run in the FOREGROUND, never as background jobs, from the worktree root: `../../../.venv/Scripts/python -m pytest` (written `PYTEST`). Per task run the task's tests, `tests/test_py_*.py`, the three web analyzer test files, `tests/test_infra.py`, `tests/test_iac_context.py`, `tests/test_owasp_readme.py` and `tests/test_owasp_all_rules.py`. Task 14 runs the full suite including .NET.
- If `test_owasp_readme` fails after new ids, regenerate the root README `python` row from `owasp_inventory.coverage_rows(RULES)`.
- **Config policy (Tasks 3, 4, 13):** an insecure `const` value gives the listed severity; `unknown` gives the same id at REVIEW, one severity lower (low stays low); `env` gives nothing; a "missing" rule fires at the listed severity when the view is `complete`, otherwise at REVIEW. A finding anchors at the assignment, or when missing at line 1 of the settings file (the constructor line for Flask and ASGI apps). Settings and config findings carry `api_surface=any_api(routes)`.
- **Task cycle:** write the task's tests, run them and see them fail for the right reason, implement, run the task's tests and the per-task set, commit.
- **Rule kinds:** a "framework rule" is `(project, routes, framework) -> list[Finding]`, a "code rule" is `(project) -> list[Finding]`, a "Lambda rule" is `(project, entry_points) -> list[Finding]`. A task that adds one appends it to the matching tuple in `checks/py/rules.py`.
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. **A settings value the reader cannot resolve** (`DEBUG = get_flag()`, or `from thirdparty_settings import *` before a "missing" check) -- REVIEW, never "correctly configured". Tasks 2 and 3.
2. **An ownership check an attacker can skip** (`if obj.owner != user and request.args.get("strict"): abort(403)`), or one on a different object -- still PY-AUTHZ-001. Task 10.
3. **Two id parameters where only one load is owner-scoped** -- the other load is reported, and IDOR-001 is not suppressed for an id whose load was never seen. Task 10.
4. **A rule function that crashes on unusual code** -- the other rules still report and one note names the failed rule. Task 1.
5. **Rate limiting or docs protection configured for a different route or app object** -- it does not clear this route or app. Task 13.

---

## File Structure

| File | Responsibility |
|---|---|
| `checks/py/rulebase.py` | `py_finding`, cached call-site index, module iteration, failure tracking. |
| `checks/py/rules.py` | The three rule registries and their runners. |
| `checks/py/config_model.py` | Four-state values; Django settings, Flask config and ASGI app views. |
| `checks/py/rules_config_django.py`, `rules_config_web.py` | Configuration rules (Django; Flask and FastAPI/Starlette). |
| `checks/py/rules_csrf.py` | AUTH-003. |
| `checks/py/rules_crypto.py` | SECRET-*, PY-CRY-*. |
| `checks/py/rules_session.py` | PY-SESS-* found in code. |
| `checks/py/rules_errors.py`, `rules_logging.py` | PY-ERR-001..003; PY-LOG-002, -003. |
| `checks/py/valueflow.py` | Request / user / loaded-object marks per route. |
| `checks/py/rules_object.py` | PY-AUTHZ-001 and the IDOR-001 fallback. |
| `checks/py/rules_property.py` | MASS-001, PY-AUTHZ-002, PY-AUTHZ-003. |
| `checks/py/rules_resources.py`, `rules_integrity.py` | PY-RES-001, -003, -005 and literal ReDoS; PY-INT-*, PY-CONSUME-002. |
| `checks/py/rules_flows.py`, `rules_inventory.py` | PY-DES-001; PY-INV-*. |
| `checks/py/owner.py`, `merge.py`, `languages/python/*_analyzer.py` | Wiring. |
| `tests/pyrules.py` | `ids(findings)` -> set of `(check_id, posix file, line, severity, confidence)`. |

---

### Task 1: Rule runner, route attribution and LMB precedence

**Files:**
- Create: `checks/py/rulebase.py`, `checks/py/rules.py`, `tests/pyrules.py`, `tests/test_py_rule_runner.py`
- Modify: `checks/py/owner.py`, `checks/py/merge.py`, the three web analyzers' `run_baseline_checks`, `languages/python/lambda_analyzer.py`

**Interfaces (produces):**
- `rulebase.py_finding(check_id, severity, title, description, file, line, *, route=None, confidence=None, api_surface=None) -> Finding` (posix `file`).
- `rulebase.app_modules(project) -> Iterator[Module]` -- every module except those matched by `rules_taint._is_test_module`.
- `@dataclass(frozen=True) CallSite: module: str; call: ast.Call; qualified: str; func: Symbol | None` and `rulebase.call_sites(project) -> list[CallSite]`, cached on the project, covering module bodies, nested functions, lambdas, decorators and defaults. `func` is the innermost enclosing function.
- `rulebase.run(project, funcs, *args) -> list[Finding]` calls each rule in a `try`; a failure is recorded once by rule name. `rulebase.failure_note(project) -> str | None` returns `"Python rule(s) failed and were skipped: <sorted names>. Review those areas by hand."`
- `rules.CODE_RULES`, `rules.FRAMEWORK_RULES`, `rules.LAMBDA_RULES` (tuples, empty for now), `rules.code_findings(project)` (cached on the project), `rules.framework_findings(project, routes, framework)` and `rules.lambda_rule_findings(project, entry_points)`. The Lambda analyzer adds the last one. A Lambda rule sets `api_surface` itself (`True` when a reaching handler has an API trigger by `lambda_analyzer._is_api_trigger`, else `False`), and `stamp_api_surface` keeps a value a Lambda rule already set.
- `rulebase.any_api(routes) -> bool | None`: `True` when any route has `meta["api_surface"] is True`, else `None` (spec decision 3).
- `owner.project_level` adds `code_findings` once; each web analyzer's `run_baseline_checks` adds `framework_findings`.
- `merge.postprocess`, inside its existing failure guard and in this order:
  1. exact duplicates `(check_id, posix file, line)` of non-taint findings from `code_findings` collapse across Python results (first in `OWNER_ORDER` wins);
  2. a route-less code finding inside a handler's source range (`source_file` or `file`, `source_start_line..source_end_line`) gets `rules_taint.pick_route` of the matching routes and that route's `api_surface`. One inside a Lambda handler gets the value `stamp_api_surface` would give it, whichever framework owns the finding. Copy the finding first; cached findings are shared. A finding outside every handler keeps `route=None`. Config findings keep the `api_surface` they were given;
  3. LMB precedence: `LMB_CONFIG = {"LMB-007": {"PY-LOG-002"}, "LMB-008": {"PY-CRY-006"}, "LMB-009": {"PY-RES-001"}, "LMB-010": {"PY-CRY-001", "PY-CRY-002"}, "LMB-012": {"PY-ERR-001"}}`. A web finding is dropped only when the LMB finding is at the same file and line; for LMB-012, also when the web line is inside the `except` block that LMB-012 is anchored in. Never drop by file alone;
  4. `failure_note` goes once on the owner's result.

**Tests** (`tests/test_py_rule_runner.py`; inject rules with `monkeypatch.setattr(rules, "CODE_RULES", (...,))`; expected first failure: no module `checks.py.rules`):
- `test_crashing_rule_keeps_others_and_adds_one_note`: one rule raises, the next returns a finding; the finding is present and exactly one note names the failed rule, with Flask and FastAPI both running.
- `test_code_rules_emitted_once_across_frameworks`.
- `test_finding_inside_handler_gets_api_route`: Flask `jsonify` handler -> `route.path == "/a"`, `api_surface is True`; a module-level finding keeps `route is None`.
- `test_attribution_does_not_mutate_cached_findings`: run `enumerate_target` twice on one cached project; `code_findings(project)[0].route` stays `None`.
- `test_lmb_id_wins_only_on_the_same_line`: an injected PY-CRY-006 on an LMB-008 line is dropped, one on the next line stays.
- `test_call_sites_cover_nested_code`: calls in a nested def, lambda, decorator, default argument and module body are all returned with qualified names.
- `test_test_modules_excluded`.
- `test_code_finding_in_lambda_handler_gets_trigger_surface`: with Flask as owner, a code finding in an API Gateway handler is `True` and in an SQS handler `False`.
- `test_lambda_rules_run_once_with_entry_points`.

**Commit:** `Python rule runner: code and framework rules, route attribution, LMB precedence`

---

### Task 2: Configuration model

**Files:** Create `checks/py/config_model.py`, `tests/test_py_config_model.py`. Modify `checks/py/env.py` and `languages/python/_django_auth.py`: move `_is_dev_settings`, `_is_settings_module` and `_abs_import` into `env.py` as `is_dev_settings(rel)`, `is_settings_module(mod)` and `abs_import(mod, node)`, then import them back. This is a pure move.

**Interfaces (produces):**
- `@dataclass(frozen=True) Value: state: str; value: object = None; file: str = ""; line: int = 0; node: ast.AST | None = None; module: str = ""` where `state` is `"absent"`, `"const"`, `"env"` (environment read with no default) or `"unknown"`.
- `read_value(project, module: str, node) -> Value` resolves:
  - literals and containers (an unreadable element makes the container `unknown`, but `value` holds the readable elements), and names bound once to a constant, across modules;
  - `os.environ.get` / `os.getenv` / `environ.get` with a default (the default), or without (`env`);
  - django-environ (`env("X", default=...)`, `env.bool`, `env.str`, `env.list`, `env.int`) and decouple `config("X", default=..., cast=bool)`;
  - `bool()`, `int()`, `str()`, `not`, `==`, `!=`, `in`, `.lower()`, `.upper()`, `.strip()`, `.split()` over readable values. `bool("False")` is `True`, as in Python;
  - `timedelta(...)` as total seconds, integer arithmetic, and `a if c else b` only when `c` is readable.
- `truthy(v: Value) -> bool | None`: `None` unless `const`. django-environ and decouple boolean casts parse text (`"False"` is false); a raw string follows Python truthiness.
- `@dataclass SettingsView: module: str; file: str; complete: bool; values: dict[str, Value]` with `get(name) -> Value`. `complete` is `False` when an unresolved or conditional star import, `globals().update`, `exec`, or a settings-generating call (`django_heroku.settings(locals())`) could add names. Conditional or repeated assignments that disagree are `unknown`. Assignments under `if DEBUG:` are dev-only and do not count.
- `django_settings(project) -> list[SettingsView]`: non-dev settings modules not star-imported by another, plus each non-dev module named by a literal `DJANGO_SETTINGS_MODULE` in `manage.py`, `wsgi.py` or `asgi.py`. Cached.
- `@dataclass FlaskApp: name: str; module: str; file: str; line: int; complete: bool; values: dict[str, Value]; extensions: frozenset[str]` and `flask_apps(project) -> list[FlaskApp]`. Reads `app.config[...] =`, `.update(...)`, `.from_mapping(...)`, `.from_object(<class, module or dotted string>)` with inheritance, `app.secret_key`, `app.debug`, and factory-local apps. `from_pyfile`, `from_envvar`, `from_prefixed_env` or an unresolved `from_object` sets `complete=False`. Dev classes (`env.is_dev_class`) and `if app.debug:` / `app.config["ENV"] == "development"` blocks are skipped. `extensions` holds qualified constructor names applied as `X(app)` or `x.init_app(app)`.
- `@dataclass AsgiApp: name: str; module: str; file: str; line: int; kind: str; kwargs: dict[str, Value]; middleware: list[AsgiMiddleware]; complete: bool` (`kind` is `"fastapi"` or `"starlette"`; `**kwargs` or unreadable middleware sets `complete=False`), `@dataclass AsgiMiddleware: qualified: str; kwargs: dict[str, Value]; file: str; line: int`, and `asgi_apps(project) -> list[AsgiApp]`.
- `config_notes(project) -> list[str]`: one note listing unreadable sources (`from_pyfile`, `from_envvar`, `from_prefixed_env`) with file and line. The owner emits it.

**Tests** (expected first failure: module missing):
- `test_read_value_table`, parametrized: `True` -> const True; `os.environ.get("D", "True")` -> const `"True"`; `os.environ["D"]` and `os.getenv("D")` -> env; `os.getenv("D", "0") == "1"` -> const False; `bool(os.getenv("D", "False"))` -> const True; `env.bool("D", default=False)` -> const False; `config("D", default="False", cast=bool)` -> truthy False; `get_flag()` -> unknown; `timedelta(days=31)` -> const 2678400; `["*"] + extra()` -> unknown.
- `test_settings_chain_and_override`: base `DEBUG = True`, prod star-imports it and sets `False` -> only the prod view, `DEBUG` const False.
- `test_named_settings_module_is_included`: `wsgi.py` names `proj.settings.base`, which prod also imports -> both views.
- `test_dev_settings_skipped`, `test_assignment_under_if_debug_ignored`, `test_conflicting_branches_are_unknown`.
- `test_external_star_import_makes_view_incomplete`, parametrized over an external star import, `globals().update(x)` and `django_heroku.settings(locals())`.
- `test_flask_config_sources`: every source above reaches `values`, with inheritance; `DevConfig` is skipped; `from_envvar` gives `complete=False` and one note.
- `test_flask_factory_and_init_app`: an app built in `create_app()` with `csrf.init_app(app)` has `"flask_wtf.csrf.CSRFProtect"` in `extensions`.
- `test_two_flask_apps_do_not_share_config`.
- `test_asgi_apps_and_middleware`: constructor kwargs, `add_middleware(...)`, `middleware=[Middleware(...)]`; `FastAPI(**opts)` -> `complete=False`.

Existing `tests/test_py_django_auth.py` passes unchanged.

**Commit:** `Python configuration model: Django settings, Flask config and ASGI apps with four-state values`

---

### Task 3: Django configuration rules

**Files:** Create `checks/py/rules_config_django.py`, `tests/test_py_config_django.py`. Modify `languages/python/django_analyzer.py` (delete `_detect_debug_mode`; CONFIG-001 now comes from here), `core/owasp_web.py`.

**Interfaces:** consumes `django_settings`, `truthy`, `any_api`. Produces framework rule `django_config` (returns `[]` unless `framework == "django"`).

The config policy in Global Constraints applies to every row.

| id | insecure value (severity) |
|---|---|
| CONFIG-001 | `DEBUG` truthy (medium, via `config_checks.debug_mode_finding`); missing is safe (Django default False) |
| CONFIG-002 | `CORS_ALLOW_ALL_ORIGINS` / `CORS_ORIGIN_ALLOW_ALL` true: high with `CORS_ALLOW_CREDENTIALS` true, else medium; `CORS_ALLOWED_ORIGIN_REGEXES` / `CORS_ORIGIN_REGEX_WHITELIST` entry that matches both `https://evil.example` and `http://a.b` (same severities) |
| PY-CFG-001 | `ALLOWED_HOSTS` contains `"*"` (medium) |
| PY-CFG-002 | `SECURE_SSL_REDIRECT` false or missing (low); `SECURE_HSTS_SECONDS` 0 or missing (low); `SECURE_PROXY_SSL_HEADER` set (low, REVIEW) |
| PY-CFG-003 | `MIDDLEWARE` known, without `SecurityMiddleware`, `CsrfViewMiddleware`, `XFrameOptionsMiddleware` or (when `django.contrib.auth` is installed) `AuthenticationMiddleware`: one finding per missing class (medium; `XFrameOptionsMiddleware` low); `SecurityMiddleware` not first (low) |
| PY-CFG-004 | `X_FRAME_OPTIONS` other than `DENY` / `SAMEORIGIN`, `SECURE_CONTENT_TYPE_NOSNIFF` false, `SECURE_REFERRER_POLICY` in `unsafe-url`, `no-referrer-when-downgrade`, `origin-when-cross-origin` (low) |
| AUTH-006 | `SESSION_COOKIE_SECURE` / `CSRF_COOKIE_SECURE` false or missing (medium); `SESSION_COOKIE_HTTPONLY` false (medium); `SESSION_COOKIE_SAMESITE` const `None`, `"None"` or `False` (low) |
| PY-SESS-002 | first `PASSWORD_HASHERS` entry contains `MD5`, `SHA1` or `Unsalted` (high); `AUTH_PASSWORD_VALIDATORS` `[]` or missing (low) |
| PY-SESS-003 | `SESSION_COOKIE_AGE` over 2592000 (low) |
| PY-RES-002 | `DATA_UPLOAD_MAX_MEMORY_SIZE` or `DATA_UPLOAD_MAX_NUMBER_FIELDS` const `None` (medium); `FILE_UPLOAD_MAX_MEMORY_SIZE` over 104857600 (low) |
| PY-ERR-004 | `DEBUG_PROPAGATE_EXCEPTIONS` true with no `handler500` in any urls module (low) |
| PY-LOG-004 | `LOGGING["disable_existing_loggers"]` true and no non-empty `handlers` (low); `LOGGING_CONFIG = None` with no `logging.config` call in the project (low) |

OWASP rows from the spec table: PY-CFG-001..004, PY-SESS-002, PY-SESS-003, PY-RES-002, PY-ERR-004, PY-LOG-004.

**Tests:** one parametrized test per table row, covering insecure const, secure const, env-without-default (no finding), insecure env default (`os.environ.get("DEBUG", "True")` -> CONFIG-001) and unknown (`get_flag()` -> REVIEW). Also:
- `test_missing_settings_review_when_view_incomplete`: an external star import turns the missing HSTS, SSL and cookie rules into REVIEW, not silence.
- `test_dev_settings_not_flagged`, `test_prod_override_clears_base`.
- `test_hardened_settings_are_clean`: a fully hardened file yields no id from this table.
- `test_unknown_middleware_is_review`: `MIDDLEWARE = build()` -> PY-CFG-003 REVIEW.
- `test_api_surface_stamped_when_any_route_is_api`.

`tests/test_django_analyzer.py` debug tests pass unchanged through `run_baseline_checks`.

**Commit:** `Django configuration rules: debug, hosts, CORS, transport, middleware, cookies, passwords, limits, logging`

---

### Task 4: Flask and FastAPI configuration rules

**Files:** Create `checks/py/rules_config_web.py`, `tests/test_py_config_web.py`. Modify `languages/python/flask_analyzer.py` (delete `_detect_debug_mode`).

**Interfaces:** consumes `flask_apps`, `asgi_apps`, `call_sites`; applies the config policy in Global Constraints. Produces framework rules `flask_config` and `asgi_config`, and code rule `cookie_calls`. `flask_config` also keeps the old detector's reach: `<x>.run(debug=True)` and `<x>.debug = True` on any object are reported even when the app object cannot be resolved.

- CONFIG-001: Flask `DEBUG`, `app.debug`, `run(debug=...)`; `werkzeug.serving.run_simple(use_debugger=True)`, `werkzeug.debug.DebuggedApplication(...)` (high for both Werkzeug forms); FastAPI/Starlette `debug=True`. Skip only inside a recognised dev guard. `if __name__ == "__main__":` is not a dev guard.
- CONFIG-002:
  - `flask_cors.CORS(...)` and `@cross_origin(...)`: missing or wildcard `origins`, including inside `resources={...}`, with `supports_credentials=True` -> high, otherwise low. The `CORS_ORIGINS` and `CORS_SUPPORTS_CREDENTIALS` app config keys count.
  - `CORSMiddleware`: `allow_origins` containing `"*"`, or an `allow_origin_regex` that matches `https://evil.example`, with `allow_credentials=True` -> high. Without credentials -> low, and only when some route has `auth_state == "protected"`.
- PY-CFG-001 (low, REVIEW): an ASGI app with no `TrustedHostMiddleware`, or one with `allowed_hosts` containing `"*"`, when a handler whose path or name matches `reset|forgot|invite|verify` reads `request.base_url`, `request.url_for` or `request.headers["host"]`; the same for Flask handlers using `url_for(..., _external=True)`, `request.host_url` or `request.url_root` with no const `SERVER_NAME`.
- PY-CFG-002: `flask_talisman.Talisman(force_https=False)` (medium); `ProxyFix` with any `x_*` value over 1 (low, REVIEW).
- PY-CFG-004: `Talisman(content_security_policy=None)` or `False` (low).
- AUTH-006:
  - Flask `SESSION_COOKIE_SECURE` false or missing (medium), `SESSION_COOKIE_HTTPONLY` false (medium), `SESSION_COOKIE_SAMESITE` missing or `None` (low). The missing checks apply only when the project uses `flask.session` or Flask-Login.
  - `SessionMiddleware(https_only=...)` false or missing (medium).
  - `cookie_calls`: any `*.set_cookie(name, ...)` whose name matches `(?i)sess|token|auth|jwt|sid|remember` and lacks `secure` or `httponly` as a readable true (medium). Unreadable flags, a `**kwargs` splat or an unreadable name -> REVIEW low. `set_signed_cookie` is included.
- PY-SESS-003: `PERMANENT_SESSION_LIFETIME` or `SessionMiddleware(max_age=...)` over 2592000 seconds (low). `max_age=None` is a browser-session cookie and is fine.
- PY-RES-002 (medium): a Flask app with `MAX_CONTENT_LENGTH` missing or `None` while some handler reads `request.files`.
- PY-ERR-004 (low): `PROPAGATE_EXCEPTIONS` true with no `errorhandler(500)`, `errorhandler(Exception)` or `register_error_handler` equivalent.
- PY-LOG-004 (low, code rule `logging_disabled`): module-level `logging.disable(...)` outside dev guards, with no argument or a level of at least `CRITICAL`.

**Tests:** a positive, secure, env-default and unknown case per bullet, plus:
- `test_two_apps_are_judged_separately`: one app hardened and one not -> findings only for the second.
- `test_main_block_debug_is_flagged`, `test_dev_config_class_not_flagged`.
- `test_from_envvar_turns_missing_into_review`.
- `test_cors_low_only_with_protected_route`.
- `test_cookie_splat_and_dynamic_name_are_review`, `test_theme_cookie_not_flagged`.
- `test_unresolved_app_object_debug_still_flagged`.

`tests/test_flask_analyzer.py` passes unchanged.

**Commit:** `Flask and FastAPI configuration rules: debug, CORS, hosts, proxies, cookies, limits`

---

### Task 5: CSRF (AUTH-003)

**Files:** Create `checks/py/rules_csrf.py`, `tests/test_py_csrf.py`.

**Interfaces:** consumes the configuration model, `entry.handler_functions`, `templates.all_templates`. Produces framework rules `django_csrf` and `flask_csrf`. The text is Python-specific; do not reuse the Spring helper.

Django, for routes whose methods include POST, PUT, PATCH or DELETE (`methods_unknown` counts as mutating):
- `@csrf_exempt` on the view, on `dispatch` through `method_decorator`, on the class, or wrapping the view in `urls.py`: medium. If every effective authentication class is a known header-token class (`TokenAuthentication`, `JWTAuthentication`, `JWTStatelessUserAuthentication`, `OAuth2Authentication`), report nothing. If the authentication classes are unresolved, REVIEW.
- A DRF `SessionAuthentication` subclass whose `enforce_csrf` cannot raise (no `raise` and no `super().enforce_csrf`): medium at the class; high when it is a route's or the default authentication class.
- `MIDDLEWARE` known without `CsrfViewMiddleware`: one project finding (medium), in addition to PY-CFG-003.

Flask, per app:
- `WTF_CSRF_ENABLED` false (medium); unknown -> REVIEW.
- Cookie-session app (uses `flask.session`, Flask-Login, or `set_cookie` with an auth-like name) and no `CSRFProtect` or `SeaSurf` on that app: one AUTH-003 (medium) per mutating route that reads `request.form` or renders a template containing `<form`, unless the handler itself calls `validate_on_submit()` on a `FlaskForm` or calls `validate_csrf`. Routes that only read JSON are REVIEW low. An incomplete extension view gives REVIEW.
- `@csrf.exempt` or `csrf.exempt(bp)` on such a route (medium), even when `CSRFProtect` is present.

**Tests:** one positive and one negative per bullet, plus `test_token_auth_exempt_is_clean_but_unresolved_auth_is_review`, `test_mixed_session_and_token_auth_is_flagged`, `test_validate_on_submit_must_be_in_this_handler`, `test_csrf_protect_on_another_app_does_not_count`, `test_exempt_in_urls_py` and `test_get_only_route_not_flagged`.

**Commit:** `Python CSRF rules for Django, DRF and Flask`

---

### Task 6: Secrets, crypto and TLS

**Files:** Create `checks/py/rules_crypto.py`, `tests/test_py_crypto.py`. Modify `core/owasp_web.py` (PY-CRY-001..005).

**Interfaces:** consumes `call_sites`, `read_value`. Produces code rules `secret_scan`, `crypto_calls` and `tls_calls`.

- `secret_scan`: `scan_text(text, secrets.secret_rules(), rel, "hash")` over every parsed module, including tests and dev files; unparsed files already get it from the fallback. Files matching `env.is_dev_module`, `is_dev_settings` or `is_test_file` drop one severity, and their placeholder values (`changeme`, `xxx`, `dev-secret`, `test`, `example`, `dummy`) are skipped. Also, when the shared rules did not already report that line, a `SECRET_KEY` literal (Django setting, Flask config or `app.secret_key`) that is not a placeholder, including an environment default, is SECRET-005 high with no REVIEW confidence. A placeholder `SECRET_KEY` outside dev files is SECRET-006 high, because it ships.
- "Security context" means that the enclosing function, the assignment target, or an identifier in the arguments matches `(?i)token|secret|passw|otp|reset|verif|session|nonce|salt|sign|hmac|auth|api_?key|csrf|invite|code`, matched on name segments (so `encode` and `barcode` do not match).
- PY-CRY-001 (medium in a security context, otherwise no finding): `hashlib.md5`, `sha1`, `new("md5"|"sha1")`, `cryptography` `MD5()` / `SHA1()`, `Crypto.Hash.MD5` / `SHA`. `usedforsecurity=False` suppresses it. `hmac.new(..., "md5"|"sha1")` is low. A digest name that cannot be read in a security context is REVIEW. Password hashing belongs to PY-SESS-002 (Task 7) and is not reported here too.
- PY-CRY-002 (medium): `random.*` and `numpy.random.*` in a security context, including `from random import choice`. `random.SystemRandom` and `secrets` are safe.
- PY-CRY-003 (high): `algorithms.TripleDES`, `ARC4`, `Blowfish`, `IDEA`, `CAST5`, `SEED`, and `modes.ECB`; pycryptodome `DES.new`, `DES3.new`, `ARC4.new`, `ARC2.new`, `Blowfish.new`, `AES.new(k, AES.MODE_ECB)`. `AES.new` with an unreadable mode is REVIEW.
- PY-CRY-004 (high): a readable constant key, IV or nonce passed to the constructors above, `Fernet(...)`, `AESGCM(...)`, `ChaCha20Poly1305(...)`, `modes.CBC`, `CTR`, `GCM`, or `.encrypt(nonce, ...)`. A constant KDF salt (`pbkdf2_hmac`, `scrypt`, `PBKDF2HMAC(salt=...)`) is medium.
- PY-CRY-005: RSA or DSA key size under 2048 (`rsa.generate_private_key`, `RSA.generate`, `rsa.newkeys`): high. PKCS#1 v1.5 encryption (`padding.PKCS1v15()` passed to `encrypt` / `decrypt`, or `PKCS1_v1_5` imported from `Crypto.Cipher`): medium. PKCS#1 v1.5 signatures are fine.
- PY-CRY-006 (high): `verify=False` on requests or httpx calls, clients and sessions (including `session.verify = False`); aiohttp `ssl=False` or `verify_ssl=False`; urllib3 `cert_reqs="CERT_NONE"`; `ssl._create_unverified_context` (called, or assigned to `ssl._create_default_https_context`); `ctx.verify_mode = ssl.CERT_NONE`; `ctx.check_hostname = False`; `paramiko.AutoAddPolicy` and `WarningPolicy` (medium). Unreadable `verify=` values: a path, `True` or an `env` read is fine; an insecure environment default is flagged; anything else is REVIEW.

**Tests:** a parametrized positive and negative table per id, plus `test_usedforsecurity_false`, `test_md5_cache_key_is_clean`, `test_name_segments_not_substrings`, `test_aliases_and_from_imports`, `test_secret_in_dev_file_is_one_severity_lower`, `test_shipping_placeholder_secret_key`, `test_env_default_secret_key`, `test_secret_not_duplicated_with_lambda_scan`, `test_verify_env_default_false`.

**Commit:** `Python secrets, crypto and TLS rules`

---

### Task 7: JWT, passwords and sessions in code

**Files:** Create `checks/py/rules_session.py`, `tests/test_py_session.py`. Modify `core/owasp_web.py` (PY-SESS-001, -004, -005).

**Interfaces:** consumes `call_sites`, `read_value`. Produces code rules `jwt_rules`, `password_hashing`, `session_fixation`, `timing_compare`.

- PY-SESS-001:
  - PyJWT `jwt.decode` and python-jose `jose.jwt.decode`: `verify=False`, or `verify_signature` false in `options` -> high. `algorithms` containing `none` in any case, or derived from `get_unverified_header` -> high. `algorithms` missing while verification is on -> medium. `verify_exp` or `verify_aud` false -> medium. An options dict built earlier in the same function is read; unreadable options or algorithms -> REVIEW medium.
  - `get_unverified_claims` / `get_unverified_header` (jose) and `jwt.decode_complete` follow the same rules. A read of unverified claims is REVIEW unless the same token variable also goes to a verifying decode in that function.
  - authlib `JsonWebToken([...])` containing `none` -> high.
- PY-SESS-002: `hashlib` md5, sha1, sha224, sha256, sha384, sha512 or blake2 over an argument whose name segment matches `passw|passwd|pwd|passphrase` -> high, also when the data passes through local variables, `.encode()` or concatenation with a salt. `pbkdf2_hmac` and `scrypt` are not flagged for the algorithm; `pbkdf2_hmac` with fewer than 100000 readable iterations is medium.
- PY-SESS-003 (medium): `jwt.encode` (PyJWT, jose) with a payload that can be read and has no `exp`, following `.update({...})` and `payload["exp"] = ...` in the same function. An unreadable payload is REVIEW low.
- PY-SESS-004 (medium, REVIEW): a Flask function named like `login|signin|sign_in|authenticate`, or that checks a password, stores `session[<user, uid, account or auth key>]` without an earlier `session.clear()` or `session.regenerate()` in that function. Flask-Login's `login_user` and Django's `login()` do not match.
- PY-SESS-005 (medium): `==` or `!=` where one operand's name segments match `token|secret|signature|hmac|digest|api_?key|csrf|otp` and the other is neither a literal presence value (`None`, `""`, a bool) nor a name with a `type|name|id|count|len|status` segment, inside an `if`, `return`, `assert` or `while`. `compare_digest` is safe.

**Tests:** a positive and negative table per id, plus `test_options_dict_variable`, `test_alg_from_unverified_header`, `test_none_algorithm_any_case`, `test_unverified_peek_then_verified_decode_is_clean`, `test_password_through_locals_and_salt`, `test_exp_added_after_payload`, `test_clear_after_store_is_still_flagged`, `test_token_type_compare_is_clean`.

**Commit:** `Python JWT, password hashing, session and timing-comparison rules`

---

### Task 8: Errors and logging

**Files:** Create `checks/py/rules_errors.py`, `checks/py/rules_logging.py`, `tests/test_py_errors_logging.py`. Modify `core/owasp_web.py` (PY-ERR-001..003, PY-LOG-002, -003).

**Interfaces:** consumes `call_sites`, `entry.handler_functions`, `auth.is_auth_named`. Produces framework rules `error_detail` and `auth_failure_logging`, and code rules `swallowed_errors`, `fail_open`, `sensitive_logging`.

- PY-ERR-001 (low; medium for a traceback): inside an `except E as e` of a handler, of a project function that a handler returns directly, or of a registered error handler (Flask `errorhandler`, FastAPI `exception_handler`, Django `handler500`), a response or returned value, or an `HTTPException(detail=...)`, `abort(..., description=...)` or Django `Http404(...)`, contains `str(e)`, `repr(e)`, `e.args`, `e`, an f-string with `e`, `traceback.format_exc()` or `sys.exc_info()`. Local variables are followed. Logging the exception is fine. Exception types defined in the project whose handler returns a fixed string are fine.
- PY-ERR-002 (medium): a handler whose body is only `pass`, `continue` or `...` for a bare `except`, `Exception`, `BaseException` or an auth-named exception, when the `try` body calls something whose name segments match `auth|permission|token|signature|verify|validate|decode|payment|charge|csrf|login`. `contextlib.suppress(Exception)` is equivalent.
- PY-ERR-003 (high): in a function that is auth-named, or is `has_permission`, `has_object_permission` or `test_func`, an `except` branch (including a tuple or a nested `try`) that returns a truthy constant or the user object, or that only passes while the statements after the `try` return a truthy constant. `return` of an unreadable call is REVIEW medium. Returning `False` or `None`, raising, or denying is fine. One location reported as PY-ERR-003 is not also PY-ERR-002.
- PY-LOG-002 (medium): a logging call (`logging.*`, a name bound from `getLogger`, `app.logger`, `current_app.logger`, loguru, structlog, or `print` inside a handler) whose arguments, including lazy `%s` arguments, f-string parts and `extra=`, contain a name, attribute or constant key with a segment in `password|passwd|pwd|secret|token|apikey|api_key|authorization|cvv|ssn|card_number|private_key`, or the whole `request.headers`, `.data`, `.json`, `.get_json()`, `.form`, `.POST`, `.body`, `.cookies` or `.COOKIES`. Values passed through a function whose name matches `mask|redact|hash|scrub`, `len()` or `bool()` are fine, as are names with a `count|id|type|expiry|ttl|name` segment after the match (`token_count`).
- PY-LOG-003 (low, REVIEW): in a handler whose path or name matches `login|signin|token|auth|reset|forgot|otp|2fa|mfa`, some failure branch (returns or raises 400, 401 or 403, or calls `abort`) has no logging call in that branch or in a project function it calls. One finding per handler.

**Tests:** a positive and negative table per id, plus `test_error_via_local_and_helper`, `test_logged_exception_generic_response_is_clean`, `test_registered_error_handler_detail`, `test_fail_open_fallthrough`, `test_fail_open_nested_try`, `test_fail_closed_is_clean`, `test_suppress_contextmanager`, `test_lazy_logging_args_and_extra`, `test_masked_value_is_clean`, `test_logger_alias`, `test_auth_failure_logged_in_helper_is_clean`.

**Commit:** `Python error-handling and logging rules`

---

### Task 9: Value flow for object rules

**Files:** Create `checks/py/valueflow.py`, `tests/test_py_valueflow.py`.

**Interfaces:**
- Consumes `entry.entries_for_route`, `entry.handler_functions`, `callgraph.resolve_call`, `auth.classify_guard`, and the FastAPI analyzer's dependency-target resolution in `entry.py`.
- Produces:
  - Marks are strings: `REQUEST = "request"`, `USER = "user"`, `USER_UNSURE = "user?"`, and `"load:<n>"` for the n-th load site of a route.
  - `@dataclass LoadSite: id: int; frame: Frame; node: ast.AST; model: str; key_marks: frozenset[str]; param_names: frozenset[str]; implicit: bool` -- `param_names` are the route or request parameter names that reach the key.
  - `@dataclass(eq=False) Frame: fn: Symbol; marks: dict[str, frozenset[str]]; origins: dict[str, frozenset[str]]; caller: Frame | None; call: ast.Call | None` -- `origins` maps a local name to the request parameter names it derives from.
  - `@dataclass RouteFlow: frames: list[Frame]; loads: list[LoadSite]; truncated: bool`
  - `route_flow(project, route, framework) -> RouteFlow`, cached per route, maximum call depth 4 and 200 frames; `truncated` is `True` when either limit is hit or a call that receives a REQUEST mark does not resolve to a project function and is not a known library call.
  - `lambda_flow(project, entry_point) -> RouteFlow`, same shape. `event` is REQUEST (through `json.loads(event["body"])`, `pathParameters`, `queryStringParameters`, headers). USER is only `event["requestContext"]["authorizer"]` and what is under it, or the Cognito fields of `event["requestContext"]["identity"]`, by subscript or `.get()` chain, including through locals.
  - `expr_marks(project, flow, frame, node) -> frozenset[str]` and `expr_origins(project, flow, frame, node) -> frozenset[str]`.
- Rules:
  - **Every** route parameter is REQUEST, typed or not. `int()`, `UUID()`, Pydantic fields and converters keep marks. Assignments are flow-insensitive unions. A call to a project function returns that function's return marks, or the union of its argument marks when unresolved.
  - USER sources: `flask_login.current_user`, `g.user` / `g.current_user`, `session[<auth-like key>]`, `get_jwt_identity()` / `get_current_user()` / `current_user` from flask_jwt_extended; Django `request.user`, `request.auth` and `self.request.user`; a FastAPI parameter whose `Depends` / `Security` target has `classify_guard` verdict `protects`. An `unknown` verdict gives USER_UNSURE. Any other dependency gives its return marks. A value that came from a header, query or body is never USER.
  - Load sites (model name when readable): Django `<Model>.objects.get|filter|get_or_404|exclude(...)`, related managers, `get_object_or_404`, `get_list_or_404`; SQLAlchemy `session.get`, `query(X).get|filter|filter_by`, `select(X).where(...)` passed to `execute`, `scalar` or `scalars`, Flask-SQLAlchemy `X.query.get|get_or_404|filter_by`, `db.session.get`; Mongo `find_one`; boto3 DynamoDB `get_item(Key=...)`; any unresolved method named `get_*_by_id`, `find_by_id` or `get_by_id` -- each only when its key arguments carry REQUEST. A chained query is one load site.
  - Implicit loads: DRF `self.get_object()`; DRF generic retrieve, update and destroy views and viewset detail routes; Django `DetailView`, `UpdateView` and `DeleteView`. `param_names` is the lookup kwarg.

**Tests:** `test_int_and_uuid_keep_request_mark`, `test_load_in_another_module_is_seen_with_origins` (a repository function; origin `order_id`), `test_loaded_object_mark_returns_to_caller`, `test_user_sources_per_framework` (parametrized), `test_header_dependency_is_not_user`, `test_unknown_dependency_is_user_unsure`, `test_user_id_from_query_is_request_not_user`, `test_implicit_loads` (parametrized over DRF and Django generic views), `test_chained_query_is_one_load`, `test_recursion_terminates`, `test_depth_limit_and_unresolved_call_set_truncated`, `test_constant_key_is_not_a_load`, `test_lambda_flow_event_is_request_and_authorizer_is_user`, `test_lambda_header_is_not_user`, `test_dynamodb_get_item_is_a_load`.

**Commit:** `Python value flow: request, user and loaded-object marks per route`

---

### Task 10: Object-level authorization (PY-AUTHZ-001, IDOR-001)

**Files:** Create `checks/py/rules_object.py`, `tests/test_py_object_authz.py`. Modify the three web analyzers (replace the direct `idor_checks.check_id_param_routes` call) and `core/owasp_web.py` (PY-AUTHZ-001).

**Interfaces:** consumes `route_flow`, `expr_marks`, `expr_origins`, `guards`. Produces framework rule `object_authz`, Lambda rule `lambda_object_authz`, and `ownership(project, flow, site) -> str` returning `"owned"`, `"unclear"` or `"unowned"`.

A load is **owned** only with one of these, on that load or on the object it returned:
1. **Scoped query:** the same query chain has an AND-ed equality between a field and an expression marked USER and not REQUEST (`.filter(id=pk, owner=request.user)`), or a DynamoDB `Key` holds a USER, non-REQUEST value, or the chain starts from a USER-marked object (`request.user.orders.get(pk=pk)`, `current_user.orders`). A condition under `Q(...) | Q(...)`, `or_(...)`, `.exclude(...)`, `!=` or `.union(...)` is not scoping. A query whose filters are added under a condition is `unclear`.
2. **Checked object:** a comparison between an expression carrying this site's `load:<n>` mark and a USER expression (not REQUEST) gates a deny before the object is returned, changed or passed on. Polarity must be right: `!=` denies, or `==` allows and everything else denies. In a deny condition, `or` may add anything; each extra `and` operand must be built only from USER values or constants (`and not user.is_staff`). Any REQUEST, configuration or unreadable `and` operand makes the check unsound. A deny that a broad `except` can swallow does not count.
3. **Object permission:** DRF `get_object()` or `check_object_permissions(request, obj)` with an effective permission class whose resolved `has_object_permission` contains form 2, or whose every return depends on a comparison of the object with `request.user`; a DRF `get_queryset` or Django `get_queryset` whose every return is scoped (form 1) for implicit loads; `user.has_perm("...", obj)` gating a deny; `guardian.shortcuts.get_objects_for_user`, or guardian's `get_object_or_403`.
4. **Project helper:** a resolved helper that receives the loaded object and a USER value and satisfies form 2 by raising or aborting, or whose boolean return gates a deny in the caller.

Evidence that uses USER_UNSURE, an unresolved helper that receives both the object and the user, an unresolved permission class, or a `truncated` flow in which the object or id leaves the analysed frames is `unclear`. Anything else is `unowned`.

Findings:
- `unowned` -> PY-AUTHZ-001: high when the route mutates (POST, PUT, PATCH, DELETE, including `methods_unknown`), otherwise medium. `unclear` -> the same id at REVIEW, one severity lower. A route whose guards include a resolved role, staff, superuser or scope check is also REVIEW, because privileged users may legitimately reach every object.
- Routes with `auth_state == "unprotected"` are REVIEW: AUTH-001 is the main finding there, and the object may be public.
- One finding per load site, anchored at the load, with every reaching route listed as in `rules_taint.with_callers`.
- **Lambda:** the same verdicts for handlers with an API or unknown trigger (unknown is REVIEW); handlers with only event triggers (SQS, S3, SNS, EventBridge, schedule) are skipped. Medium, or high when the flow also writes the object (`save`, `delete`, `commit`, `update_item`, `delete_item`, `put_item`). One finding per load site, listing the handlers. A site also reached by a web route is reported once, with the web route (`postprocess`, spec decision 5). Lambda has no IDOR-001.
- **IDOR-001** stays, with `confidence="REVIEW"`, for each route with an id-like parameter that does not reach any seen load. Build it with `idor_checks.check_id_param_routes`, then drop it only when **every** id-like path and extra parameter of the route reaches a load site (through `param_names`). Each such load has its own verdict: `owned` yields no finding; `unowned` and `unclear` yield PY-AUTHZ-001. When `truncated` is true, IDOR-001 always stays.

**Tests:**
- Positive table (PY-AUTHZ-001): Flask-SQLAlchemy `get_or_404`, `db.session.get`, a FastAPI repository module with `order_id: int`, Django `get_object_or_404`, a DRF `ModelViewSet` with `queryset = X.objects.all()`, `UpdateView`, Mongo `find_one`.
- Negative table (neither id): each owned form above, per framework.
- `test_attacker_controlled_and_operand_is_unowned`, `test_staff_bypass_operand_is_owned`, `test_wrong_polarity_is_unowned`, `test_check_on_another_object_is_unowned`, `test_check_after_return_or_mutation_is_unowned`, `test_or_scoped_query_is_unowned`, `test_exclude_owner_is_unowned`, `test_user_id_from_query_is_not_ownership`, `test_swallowed_deny_is_unowned`, `test_has_object_permission_returning_true_is_unowned`, `test_has_object_permission_never_called_is_unowned` (a manual `get` in an `APIView`), `test_one_unscoped_return_in_get_queryset_is_unowned`.
- `test_two_ids_one_unscoped`: `/orders/<oid>/items/<iid>` with the order scoped and the item not -> PY-AUTHZ-001 on the item load only.
- `test_idor_kept_for_id_without_seen_load`, `test_idor_kept_when_flow_truncated`.
- `test_unresolved_helper_is_review`, `test_unknown_user_dependency_is_review`, `test_role_guard_is_review`, `test_unprotected_route_is_review`.
- `test_lambda_unowned_load` (API Gateway handler, DynamoDB `get_item`; `api_surface is True`), `test_lambda_authorizer_scoped_key_is_owned`, `test_lambda_queue_handler_skipped`, `test_load_shared_by_web_and_lambda_reported_once`.

Existing IDOR-001 assertions in the analyzer tests pass, or change only under spec decision 7 and are named in the commit message.

**Commit:** `Python object-level authorization: ownership of loaded objects, IDOR-001 as the fallback`

---

### Task 11: Property-level and function-level authorization

**Files:** Create `checks/py/rules_property.py`, `tests/test_py_property_authz.py`. Modify `core/owasp_web.py` (PY-AUTHZ-002, -003).

**Interfaces:** consumes `route_flow`, `expr_marks`, `call_sites`, `callgraph.class_bases`. Produces framework rules `mass_assignment`, `exposure` and `function_level`, Lambda rules `lambda_mass_assignment` and `lambda_function_level`, and:
- `models(project) -> dict[str, ModelInfo]`, keyed `"module:Class"`, with `@dataclass ModelInfo: sym: Symbol; kind: str; fields: frozenset[str]; complete: bool`; `kind` is `"django"`, `"sqlalchemy"` (including SQLModel with `table=True`) or `"pydantic"`. Project base classes contribute fields. `AbstractUser` adds `password`, `is_staff`, `is_superuser`, `groups` and `user_permissions`. An unresolved base makes it incomplete.
- `WRITE_SENSITIVE`: `is_admin`, `is_staff`, `is_superuser`, `balance`, `price`, `verified`, and names whose first segment is `role`, `roles`, `permission`, `permissions` or `owner`. `READ_SENSITIVE`: `is_admin`, `ssn`, `api_key`, and names with a segment in `password`, `hash`, `token`, `secret` or `role`.

- **MASS-001:**
  - `Model(**x)`, `Model.objects.create(**x)`, `.update(**x)`, `.update_or_create(defaults=x)`, SQLAlchemy `.values(**x)` and `query.update(x)`, where `x` carries REQUEST: high if the model is complete and has a WRITE_SENSITIVE field; medium otherwise; REVIEW when the model is unresolved.
  - `for k, v in x.items(): setattr(obj, k, v)` and `obj.__dict__.update(x)` with REQUEST: high.
  - `x` is safe when it is a dict literal with constant keys, a comprehension filtered by membership in a constant collection, or `.model_dump()` / `.dict()` of a Pydantic model that is complete, does not allow extra fields, and has no WRITE_SENSITIVE field. A Pydantic model with `extra="allow"` (`ConfigDict`, `model_config` or `class Config`) is never safe; one that has a WRITE_SENSITIVE field is high. DRF `validated_data` and Django `cleaned_data` are judged by their serializer or form, below.
  - DRF `ModelSerializer` or Django `ModelForm` reachable from a writable route (`serializer_class`, `get_serializer_class`, `form_class`, or constructed with `data=` or POST data): `fields = "__all__"` or `exclude` -> medium, or high when the model has a writable WRITE_SENSITIVE field; an explicit list containing a writable WRITE_SENSITIVE field -> high. `read_only_fields`, `read_only=True`, `editable=False` and `extra_kwargs` read-only entries count as read-only. Unresolved fields or model -> REVIEW.
- **PY-AUTHZ-002** (medium; high when the field has a `password`, `hash` or `secret` segment):
  - a FastAPI route with no `response_model` and no return annotation that filters fields, returning (directly, in a list or dict, or through a resolved helper) an ORM or Pydantic object with READ_SENSITIVE fields. A `response_model` that itself has READ_SENSITIVE fields is also reported, unless they are excluded (`response_model_exclude`, `Field(exclude=True)`);
  - `jsonify(obj.__dict__)`, `vars(obj)`, `model_to_dict(obj)` with no safe `fields` or `exclude`, and `serializers.serialize(fmt, qs)` with no safe `fields`, for such models;
  - a DRF serializer used by a readable route that exposes a READ_SENSITIVE field without `write_only`.
  - An unresolved returned object on these shapes is REVIEW low.
- **PY-AUTHZ-003** (medium, REVIEW): a route with `auth_state == "protected"` whose path or handler name has a segment in `admin`, `manage`, `internal` or `staff`, or that mutates a resource segment in `user(s)`, `role(s)` or `permission(s)` with a verb word (`delete`, `remove`, `grant`, `revoke`, `promote`, `ban`, `disable`) or the DELETE method, when no guard or check on the path is role-like: a known role guard (`roles_required`, `permission_required`, `staff_member_required`, `user_passes_test` on staff or superuser, `IsAdminUser`, `DjangoModelPermissions`, `Security(..., scopes=[...])`, `PermissionRequiredMixin`), or a deny gated on a USER attribute with a segment in `role`, `staff`, `superuser`, `admin`, `permission` or `scope`, judged with the Task 10 polarity and `and` rules. Self-service paths (`/me`, `/self`, `/profile`) are skipped only when the load is `owned`.
- **Lambda:** `lambda_mass_assignment` applies the MASS-001 code forms (not serializers or forms) with `event` as REQUEST, for any trigger. `lambda_function_level` gives PY-AUTHZ-003 (medium, REVIEW) for a handler with an API or unknown trigger whose function or file name matches the same admin or verb-plus-resource segments, when no deny is gated on a USER claim with a role-like segment (including `cognito:groups`).

**Tests:** a positive and negative table per bullet, plus `test_extra_allow_never_safe`, `test_allowlist_comprehension_is_safe`, `test_filtered_by_request_supplied_list_is_flagged`, `test_dict_literal_with_constant_keys_is_safe`, `test_read_only_fields_forms`, `test_unresolved_model_is_review`, `test_inherited_sensitive_field`, `test_response_model_exposing_hash`, `test_return_annotation_filters`, `test_get_serializer_class_branches_all_judged`, `test_role_check_with_request_bypass_does_not_count`, `test_scope_dependency_counts`, `test_administrator_segment_is_not_substring`, `test_lambda_body_into_orm_constructor`, `test_lambda_admin_handler_without_group_check`, `test_lambda_group_check_is_clean`.

**Commit:** `Python mass assignment, data exposure and function-level authorization rules`

---

### Task 12: Resources, integrity and API consumption

**Files:** Create `checks/py/rules_resources.py`, `checks/py/rules_integrity.py`, `tests/test_py_resources_integrity.py`. Modify `core/owasp_web.py` (PY-RES-001, -003, -005, PY-INT-001..003, PY-CONSUME-002).

**Interfaces:** consumes `call_sites`, `read_value`, `route_flow`, `templates.all_templates`, `taint` client constructors. Produces code rules `http_timeouts`, `regex_literals`, `template_integrity`, `dynamic_code`, `runtime_install`, `signed_data` and `insecure_upstream`, and framework rules `pagination` and `decompression`.

- PY-RES-001 (low): module-level `requests.*` calls, `requests.Session` methods, `urllib.request.urlopen` and `urllib3` requests with no `timeout`, or `timeout=None`. httpx and aiohttp have default timeouts, so only `timeout=None` counts there. A `**kwargs` splat is REVIEW. A session whose adapter or subclass sets a timeout is REVIEW, not clean.
- PY-RES-003 (medium): a REQUEST value used as `.limit(x)`, `[:x]`, `[a:x]`, `Paginator(_, x)`, `per_page=x`, `page_size=x` or `LIMIT` parameter without a cap. Caps are `min(x, <const>)`, a preceding comparison that denies or reassigns when above a constant, FastAPI `Query(le=..., lt=...)`, `Annotated` / `conint(le=...)`, `Literal`, `Enum`, and Flask-SQLAlchemy `max_per_page=`. A lower bound alone, `max(x, ...)` and `int(x)` are not caps. DRF: a list view with no pagination class, while the default pagination class or `PAGE_SIZE` is missing -> low (REVIEW when settings are incomplete); a paginator with `page_size_query_param` and no `max_page_size` -> medium.
- PY-RES-004 literal form (medium): a constant pattern with a nested quantifier (`(a+)+`, `(a*)*`, `(a|aa)+` with overlapping single-character alternatives), detected by a small parser over `re._parser` (falling back to `sre_parse` on 3.10), applied to a REQUEST-marked string. Without REQUEST, no finding. Do not run the pattern. Possessive quantifiers and atomic groups are safe.
- PY-RES-005 (medium): `gzip.decompress`, `zlib.decompress`, `bz2.decompress`, `lzma.decompress`, `zipfile.ZipFile(...).read` / `extractall`, `tarfile` `extractall`, and `GzipFile(...).read()` with no size, on a REQUEST value. `decompressobj().decompress(data, max_length)`, a bounded `.read(n)`, and a check of `file_size` totals that denies are safe.
- PY-INT-001 (low): `<script src>` or `<link rel="stylesheet" href>` in a template with an absolute or protocol-relative URL and no `integrity=`. Quotes of either kind, multi-line tags and any attribute order are handled. Commented-out tags are skipped. One finding per tag.
- PY-INT-002 (medium, REVIEW): `importlib.import_module`, `__import__`, `django.utils.module_loading.import_string` or `pkg_resources` / `entry_points().load` with a non-constant argument that has no request or upstream taint. Taint cases are already PY-INJ-001; add `import_string` to that sink row. Skip a line already reported as PY-INJ-001. `itsdangerous` `loads_unsafe` and Django `signing.loads` without `max_age` in a function matching `reset|invite|verify` are PY-INT-002 as well (medium, REVIEW).
- PY-INT-003: `pip install` through `subprocess`, `os.system`, `pip.main` or `pip._internal` (string or list form, including `sys.executable, "-m", "pip"`) -> medium. `exec` / `eval` / `compile` of a response reader -> high, and the same-line PY-CONSUME-001 stays. A shell string matching `(curl|wget)[^|]*\|\s*(sudo\s+)?(ba|z|da)?sh` -> high.
- PY-CONSUME-002 (medium): a known HTTP client call whose URL, or the client's `base_url`, has a readable prefix `http://` and a host that is not `localhost`, `127.0.0.0/8`, `::1`, `*.local`, `*.internal`, `*.svc`, a single-label name, or an RFC 1918 address; environment defaults count. Also (low, REVIEW): an httpx client or call with `follow_redirects=True`, or an aiohttp call, that sends a credential in a custom header (`X-Api-Key` and similar, excluding `Authorization`, which clients strip across hosts) or in the body.

**Tests:** a positive and negative table per bullet, plus `test_min_caps_but_max_does_not`, `test_lower_bound_is_not_a_cap`, `test_cap_on_other_variable_does_not_count`, `test_query_ge_only_is_flagged`, `test_redos_parser_does_not_execute_pattern` (a 5000-character pattern analysed in under one second), `test_partial_constant_url_prefix`, `test_env_default_http_url`, `test_multiline_script_tag`, `test_commented_tag_skipped`, `test_lambda_timeout_keeps_lmb_009`.

**Commit:** `Python resource, integrity and API-consumption rules`

---

### Task 13: Business flows and inventory

**Files:** Create `checks/py/rules_flows.py`, `checks/py/rules_inventory.py`, `tests/test_py_flows_inventory.py`. Modify `core/owasp_web.py` (PY-DES-001, PY-INV-001..004).

**Interfaces:** consumes the configuration model, `guards`, `entry.handler_functions`, `route_flow`. Produces framework rules `business_flows`, `docs_exposed`, `api_versions`, `debug_endpoints` and `django_admin`, Lambda rule `lambda_flows`, and `flow_note(project) -> str | None` (emitted by the owner).

- **PY-DES-001** (medium; `always` API6): a mutating route (`methods_unknown` counts) whose path or handler segments match a flow: login (`login|signin|token|authenticate`), signup (`signup|register`), reset (`reset|forgot` with `password`), otp (`otp|2fa|mfa|verify`), payment (`checkout|payment|pay|order|orders`), coupon (`coupon|voucher|redeem`), invite (`invite`), or content (`contact|comment|comments|post|posts`). One finding per `(flow, route)`, the most specific flow first. It is cleared only by a control that covers **this** route:
  - Flask-Limiter `@limiter.limit(...)`, or a non-empty `default_limits` / `RATELIMIT_DEFAULT` on this route's app, unless the route is `@limiter.exempt`;
  - slowapi `@limiter.limit` on the handler (its `default_limits` count only with `SlowAPIMiddleware` on this app); fastapi-limiter `RateLimiter` in the route's, router's or app's dependencies;
  - a non-empty DRF `throttle_classes` on the view, or non-empty `DEFAULT_THROTTLE_CLASSES` with rates for a DRF view that does not override them with `[]`. A `ScopedRateThrottle` counts only with a `throttle_scope`;
  - `django_ratelimit` `@ratelimit(..., block=True)` (`block=False` counts only when the handler denies on `request.limited`; the default is `True` from version 4 and unknown otherwise, so it is REVIEW);
  - django-axes installed, for login flows only;
  - a CAPTCHA verification call (`recaptcha|hcaptcha|turnstile|captcha` in the qualified name or a constant URL) whose result gates a deny, or a CAPTCHA field on the validated form.
  - Unreadable limits or settings, or an unresolved decorator whose name matches `limit|throttle|captcha`, make it REVIEW low.
- `flow_note`: `"No rate-limiting or anti-automation library was found for: <flows>."` when the project has flow routes and uses none of these libraries.
- `lambda_flows`: a Lambda handler whose trigger is API Gateway or a function URL, or is unknown, and whose function, file or Terraform route path matches a flow -> PY-DES-001 REVIEW low. Code cannot show API Gateway throttling. Handlers triggered only by S3, SQS, SNS or EventBridge are skipped.
- **PY-INV-001:** for each FastAPI app outside dev code, `openapi_url` and at least one of `docs_url` or `redoc_url` not `None` -> one finding (medium when any route is `protected`, otherwise low). `openapi_url=None` disables all three. `unknown` -> REVIEW; an environment default counts. drf-spectacular, drf-yasg, flasgger and flask-restx docs (`doc` not `False`) with no auth -> medium. Auth on a different docs route does not count.
- **PY-INV-002** (low, REVIEW): routes under two or more version segments `v<digits>` for the same resource path after the version, or anywhere in one API when no paths match; one finding per older version, on its first route, saying whether its auth states differ from the newer version's (medium when the older one has any route less protected than its counterpart). DRF `ALLOWED_VERSIONS` with more than one entry, or a versioning class with none, is also reported.
- **PY-INV-003** (low unless stated): `debug_toolbar` or `silk` URLs outside `if settings.DEBUG:` (medium); `graphiql=True`, or Strawberry / Graphene / Ariadne views with GraphiQL on by default and not disabled (medium); GraphQL introspection not disabled when a GraphQL view is mounted (low, REVIEW); a route path segment in `debug`, `_debug`, `console`, `__debug__` without auth (medium); unauthenticated `/metrics`, or a health route that returns environment, settings or version details.
- **PY-INV-004** (low): `admin.site.urls` mounted at `admin/` with no `django_otp`, `admin_honeypot`, IP-restricting middleware that denies, or a custom `AdminSite.has_permission` that checks more than the default.

**Tests:** a positive and negative table per bullet, plus `test_limiter_on_other_route_does_not_clear`, `test_limiter_on_other_app_does_not_clear`, `test_limiter_exempt_route_is_flagged`, `test_throttle_override_empty_is_flagged`, `test_scoped_throttle_without_scope_is_flagged`, `test_captcha_result_ignored_is_flagged`, `test_axes_clears_login_only`, `test_openapi_none_disables_docs`, `test_docs_env_default`, `test_old_version_less_protected_is_medium`, `test_toolbar_in_debug_guard_is_clean`, `test_lambda_flow_skips_queue_handlers`, `test_post_segment_not_substring` (`/posture` is not a flow).

**Commit:** `Python business-flow and API inventory rules`

---

### Task 14: Noise check, Lambda parity, docs and full verification

**Files:** Modify `tests/fixtures/python_smoke/`, `tests/test_py_smoke.py`, `languages/python/README.md` (LF), `README.md`. Create `tests/test_py_plan3_integration.py`.

- [ ] **Step 1: Integration tests.**
  - `test_lambda_ids_unchanged`: a handler with `verify=False`, no timeout, `md5` in token code, `str(e)` returned and the whole event logged reports LMB-008, -009, -010, -012 and -007 and none of the web ids in `LMB_CONFIG`. The same patterns in a helper module report the web ids.
  - `test_generic_project_gets_code_rules`: PY-CRY-003, PY-SESS-001, PY-ERR-003 and a SECRET id are reported for code with no framework.
  - `test_hardened_apps_have_no_confirmed_findings`: three small hardened apps (Flask, FastAPI, Django/DRF; about 8 routes each) give no finding from this plan's ids with `confidence is None`, except PY-INV-004.
  - `test_plan3_ids_reachable_per_framework`: one deliberately weak app per framework reports at least one id for each of API1, API3, API4, API5, API6, API8 and API9, with the API tag present after `tag_results`. A weak API Gateway Lambda app reports at least one tagged id for each of API1 through API8 and API10 (API9 is CONFIG-003, Plan 4).
- [ ] **Step 2: Smoke fixture.** Add an unowned object load to the Flask app; assert PY-AUTHZ-001 attached to its route. Keep the existing assertions, extending exact route-state dicts only for the new route.
- [ ] **Step 3: README.** Document the configuration model and its four states, each rule family with ids, what clears PY-AUTHZ-001 and PY-DES-001, LMB precedence, rule-failure notes and known limits. In "What still needs a human", remove only the bullets this plan makes false.
- [ ] **Step 4: Performance.** Time the per-project code rules and framework rules on a generated 2,000-module project; together they must add under 30 seconds. Record the number in the report; fix a hotspot if it is over.
- [ ] **Step 5: Run the FULL suite including .NET in the foreground.** If one run would exceed the tool's time limit, run it as consecutive foreground parts that together cover every file in `tests/`, and report each part's count and their sum. Include `tests/test_dnl_*` and `tests/test_aspnet*`, and report any skips and their reasons.
- [ ] **Step 6: Commit** -- `Python Plan 3: integration tests, smoke fixture and documentation`
