# Python: flask, fastapi, django, generic, aws_lambda

Route extraction uses the stdlib `ast` module (no dependency). Shared
decorator/call-parsing helpers live in `_ast_utils.py`.

## Engine

Routes and auth for Flask, FastAPI and Django come from `checks/py/` (project
model, call resolution, environment, three-state auth, guard soundness,
response surface), not from per-framework text scans. `generic` covers Python
code with no recognised framework: it has no routes, and owns the
project-level findings when nothing else does.

- **Three-state auth**: each route is `protected` (with `auth_source`),
  `unprotected`, or `unknown` (`auth_unresolved` names the mechanism). Unknown
  yields AUTH-001 at `REVIEW`, never "protected". The state, source and
  `methods_unknown` / `methods_seen` / `unreached` / `kind` / `view_kind` /
  `api_surface` live in `Route.meta` and drive the HTML report.
- **Evidence rule**: a guard protects only with positive auth evidence -- a
  verifier call, a server-side auth-state read, a lookup fed a request value,
  or a comparison against a real secret. Guards that only check a value is
  present, swallow the deny, or condition it on config, env or HTTP method are
  `unknown`. Security-scheme-only FastAPI dependencies (`HTTPBearer` and
  similar) are `unknown` too.
- **Hooks and middleware** (Flask `before_request`, FastAPI/Starlette
  middleware) count only when reachable from the app, registered
  unconditionally, and exempting paths by literal.
- **PY-AUTHZ-004** flags a guard that is auth-named but never denies.
- **Unparsed files** (Python 2, syntax newer than the running interpreter) get
  `REVIEW` pattern checks and one note listing them; they are never analyzed
  in depth. The fallback reuses the id `PY-XSS-001` for `mark_safe`/`Markup`
  matches in these files.
- **Unanalyzable local modules**: an auth name imported from a local module the
  engine could not analyze (an unparsed file, or a file under a skipped
  directory inside the target) is `unknown`, even when the name looks like a
  known library guard.
- **Skipped directories**: virtualenv and vendored directories are not
  scanned. `env/` and `.env/` are skipped only when they look like a
  virtualenv (a `pyvenv.cfg` or a `lib/site-packages` inside); otherwise they
  are ordinary application code. Skipped directories that contain `.py` files
  are listed (count and first 10) in one note.
- **Not yet**: taint tracing and the remaining rule families arrive in later
  plans.

## Detection

If none of the three web frameworks is detected, `generic` is selected (see
Engine). `detector.py` checks `requirements.txt`/`pyproject.toml`/`setup.py`/`Pipfile`
text (or falls back to per-file source scan) for `"django"`/`"fastapi"`/
`"flask"` substrings, or a `manage.py` file for Django specifically. More
than one can be detected in the same repo (a Flask app growing FastAPI
services alongside it mid-migration is a real pattern this is built to
handle, not an edge case).

**Flask/FastAPI decorator collision**: Flask 2.x's shortcut decorators
(`@app.get(...)`, `@app.post(...)`) are syntactically identical to
FastAPI's. `_app_index.py` builds a project-wide index of which framework
each variable name (`app`, a `Blueprint`, an `APIRouter`, ...) was actually
constructed as, and each analyzer vetoes a match only when it can prove the
object belongs to the *other* framework. An unresolved name (most commonly:
`app` built in one module, imported into the blueprint/router modules that
decorate routes on it) is claimed by **both** analyzers rather than
neither -- under-reporting is worse than an occasional duplicate for a
triage tool, so expect ambiguous cases to sometimes show up in both
sections.

**`unittest.mock.patch` collision**: `@patch(...)`/`@mock.patch(...)`
(constant in test files) parses to a decorator literally named `patch`,
identical to `@app.patch(...)`. `mock_import_names()` tracks what a file
imports from `unittest.mock` so both Flask and FastAPI exclude it before
ever treating it as a route.

## Flask

- **Routes**: `@app.route(path, methods=[...])` (default `["GET"]`) and the
  2.x shortcuts `@app.get`/`@app.post`/`@app.put`/`@app.patch`/`@app.delete`
  (fixed method, ignores any `methods=`). Blueprint routes work the same way.
- **Blueprint prefix**: `Blueprint(..., url_prefix=...)` and/or
  `app.register_blueprint(bp, url_prefix=...)` -- the `register_blueprint`
  kwarg wins if both are present, matching real Flask precedence.
- **Auth**: each stacked decorator is classified by reading its definition
  (see Engine). Known library names that are not defined in the project
  (`KNOWN_AUTH_INDICATORS`, e.g. `login_required` from `flask_login`) count as
  protecting. Project-defined guards are judged by their bodies. Names imported
  from a local module the engine could not analyze are `unknown`.
- **Global auth**: a `@before_request` function protects only when it passes
  the guard soundness rules in Engine (deny on auth state, literal exemptions,
  reachable, unconditionally registered). Otherwise it is `unknown`.
- **CONFIG-001 (debug mode)**: `<x>.run(debug=True)` or `<x>.debug = True`,
  matched on the trailing attribute name so any object works.
- **extra_param_names**: `request.args/form/json.get(...)` via the shared
  `core/bodyscan.py` regex scan.

## FastAPI

- **Routes**: `@<obj>.get/post/put/patch/delete/options/head(path)`.
- **Router mounts**: `parent.include_router(child, prefix=...)`, resolved
  through the full chain (a router mounted into a router mounted into the
  app) via the shared `core/paths.py:resolve_mount_prefix()`.
- **Auth**: FastAPI's idiom is `Depends(x)` as a parameter default -- each
  dependency is classified by reading its definition; one that only declares a
  security scheme (`HTTPBearer`, `OAuth2PasswordBearer`) is `unknown`.
- **Global auth**: `dependencies=[Depends(x), ...]` on the `FastAPI(...)`/
  `APIRouter(...)` constructor, plus middleware, under the same evidence rules.
- **extra_param_names**: every function parameter that isn't a path param
  and doesn't have a `Depends(...)` default -- precise, since FastAPI binds
  query/body params directly as typed parameters.
- **No CONFIG checks implemented** (no debug-mode or CORS-wildcard check for
  FastAPI specifically).

## Django

- **Routes**: views are resolved through imports from `ROOT_URLCONF`
  (`path`/`re_path`/`url`, `include(...)` with prefixes, and DRF routers), to
  the module that really defines them (function, class-based view,
  `Class.as_view()`, or a viewset action). `urls.py` files not reached from
  `ROOT_URLCONF` are marked `unreached`. `source_file`/`source_start_line`
  point at the *view's* file, not `urls.py`.
- **Methods**: derived from the view (`require_http_methods`, `api_view`,
  `http_method_names`, class-based handler methods, router actions). When they
  cannot be derived the route lists all five verbs and is marked
  `methods_unknown`.
- **Auth** (three-state, see Engine): decorators (`login_required`,
  `permission_required`, project decorators judged by their bodies),
  mixins, `method_decorator`, wrapping in `urls.py` (`login_required(view)`),
  and DRF `permission_classes` (including `AllowAny` as explicit public).
  Global sources are the `REST_FRAMEWORK["DEFAULT_PERMISSION_CLASSES"]` of
  non-dev settings modules and auth middleware (such as
  `LoginRequiredMiddleware`) listed in `MIDDLEWARE`; dev, test and CI settings
  modules never count. A settings or middleware value that cannot be read
  statically is `unknown`.
- **CONFIG-001 (debug mode)**: `DEBUG = True` assigned in a file named
  `settings.py`.
- **extra_param_names**: `request.GET/POST/data.get(...)` via `core/bodyscan.py`.

## AWS Lambda (`aws_lambda`)

Detected from source, not the manifest: any `.py` with a
`def x(event, context)` handler (a Lambda is often a lone file with no
requirements.txt, and can live next to a Flask/Django app). Implemented in
`lambda_analyzer.py` + `checks/aws_lambda.py`.

Handlers are listed as **Entry Points** (kind `LambdaHandler`, with a
best-guess trigger -- API Gateway / S3 / SQS / SNS / EventBridge -- from the
event keys the handler reads), not Routes: the HTTP path, if any, lives in
API Gateway / function-URL config. LMB findings show up in the Findings tab,
correlated onto their handler's card, and count toward the OWASP ISR
coverage table in the Infrastructure tab.

Taint: names derived from `event` are followed through assignments, loops,
`with`, f-strings, and into helper functions in the **same module** (the
helper's parameter becomes tainted). Sinks:

| id | what |
|---|---|
| LMB-001 | event data -> `os.system`/`subprocess(shell=True)` (high); shell with any non-literal (REVIEW) |
| LMB-002 | `eval`/`exec`/`compile` |
| LMB-003 | `pickle`/`marshal`/`dill`/`jsonpickle`, `yaml.load` without SafeLoader |
| LMB-004 | SQL built with f-strings/`%`/`+`/`.format` (high when tainted) |
| LMB-005 | event data -> outbound request URL (SSRF, incl. the Lambda runtime API / VPC services) |
| LMB-006 | event data -> filesystem path (`/tmp` is shared across warm invocations) |
| LMB-016 | event data chooses the `RoleArn` for `sts.assume_role` |

Configuration-style (no taint needed): LMB-007 whole event logged
(headers/tokens into CloudWatch); LMB-008 `verify=False`; LMB-009 requests
without `timeout`; LMB-010 md5/sha1, `random` in token-generating code;
LMB-011 secrets read from env vars; LMB-012 `str(e)`/tracebacks returned to
the caller; LMB-013 `ACL="public-read"`; LMB-014 static boto3 keys; LMB-015
`Access-Control-Allow-Origin: *`; LMB-017 fixed `/tmp` paths; LMB-018
presigned URLs valid > 24h. Plus SECRET-xxx.

**LMB-019** -- when the same repo deploys the function with Terraform, each
handler file is matched to its `aws_lambda_function` (via `handler` +
`archive_file` source_dir/source_file) and gets: the execution role's
permissions (admin / privilege escalation / writes, from every attached
policy), and its public triggers (function URL with no auth, invoke
permission to `*`, API Gateway). That context is appended to every finding
in the file, and LMB-019 is high when an admin-level role meets a
high-severity code finding or a public trigger.

Not followed: attributes on objects, data from other modules / layers,
values round-tripped through S3/DynamoDB. The Terraform side of the same
function (runtime, env vars, function URL auth, invoke permissions) is
checked by `infra/terraform` (TF-LMB-xxx).

## What still needs a human

- **No ownership-check tracing anywhere** (true for every language here) --
  IDOR-001 only flags an id-like param exists, never whether the handler/
  view actually checks the caller owns the referenced object.
- **Flask/FastAPI**: no CSRF check, no SQL-injection check, no command/path/
  SSRF injection checks -- none of the dangerous-sink checks built for
  Spring this session exist yet for Python. If a Flask/FastAPI/Django app
  uses raw SQL (`cursor.execute(f"... {var}")`, string-built ORM `.raw()`/
  `.extra()` calls), that's unchecked in parsed files (unparsed files get a
  `REVIEW` pattern check) -- trace it by hand.
- **Django-specific**: no CSRF check (`@csrf_protect`/`csrf_exempt`
  presence), no check for `.raw()`/`.extra()` unsanitized SQL. Where a route
  shows `methods_unknown`, verify the view's HTTP-method handling yourself.
- **No framework-version detection** (CONFIG-003 equivalent) for any of the
  three -- an outdated Flask/FastAPI/Django pinned in `requirements.txt` is
  not flagged; check manually.
