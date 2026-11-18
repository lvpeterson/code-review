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
- **Taint and templates**: dangerous-sink tracing (SQL, commands, paths, SSRF
  and more) and template XSS are described under Taint and Templates below.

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

## Taint

Implemented in `checks/py/taint.py` (per-function solver), `summaries.py`
(cross-function summaries), `entry.py` (what is tainted on entry) and
`rules_taint.py` (findings). The solver is flow-sensitive for plain-name
assignment, merges branches by union and iterates loops to a fixpoint.

**Sources** (a label has a kind: `request`, `event`, `upstream`, `unknown`):

| Framework | Tainted on entry |
|---|---|
| Flask | `flask.request` and its attributes (`args`, `form`, `json`, `cookies`, `headers`, `files`, ...); path parameters, except converters that cannot carry text (`int`, `float`, `uuid`) |
| FastAPI | handler parameters that are not framework objects or `Depends`, plus the `Request` object; each dependency function in `Depends(...)` (also in a route's or router's `dependencies=[...]`) is analyzed with its own parameters seeded, and what it returns is tainted at the handler |
| Django | URL kwargs (except safe converters), `request.GET/POST/body/FILES/COOKIES/META/headers/data/query_params/...`; class-based views also taint `self.kwargs` and `self.args` |
| Generic | every parameter of a function with no framework route |
| Lambda | the handler's first parameter (`event`); `context` is not tainted |
| Upstream | response readers (`.json()`, `.text`, `.content`, `.read()`, `.iter_content()`, `.iter_lines()`, `.raw`) on module-level calls of `requests`/`httpx`/`urllib.request`/`urllib3`/`aiohttp`, or on calls of a receiver built in the same function or module (or `self.x` in the class) from `requests.Session()`/`requests.session()`, `httpx.Client()`/`AsyncClient()`, `aiohttp.ClientSession()` or `urllib3.PoolManager()`, or on a parameter annotated with one of those types (directly, `Optional[...]`, `X | None` or as a string; an unannotated `client` parameter is not); a stored response (`r = s.get(u); r.json()`) keeps the label. Receiver names are never guessed (`session.get(...)`, `db_session.get(...)` are not upstream). Kind `upstream` |

**Propagation.** Taint flows through assignments, containers, f-strings, `%`,
`+` and `.format`, loops, `with`, comprehensions, `self` attributes and
resolved calls. Each function gets a summary (which parameters reach the
return value, which sinks a parameter reaches, which parameters are mutated in
place, which `self` attributes are stored); the caller applies it and reports
the callee's sink at the callee's own line. Helpers in other project modules
are followed, and recursive call cycles are solved together to a fixpoint.
Imports resolve across the project, including a Lambda package's bare sibling
imports and sibling-directory scripts. Stdlib and builtin module names never
resolve to a project file. A project module that shadows a stdlib or library
name (a local `requests.py`, say) does not hide the library sink: a call is
still matched by its qualified library name.

**Sanitizers.** `int`, `float`, `bool`, `uuid.UUID`, `decimal.Decimal` and
`datetime.*` clear taint. Kind sanitizers only clean the matching sink kind:
`shlex.quote` (cmd), `secure_filename`/`os.path.basename`/`safe_join`/
`send_from_directory` (path), `url_has_allowed_host_and_scheme` (redirect),
`escape`/`format_html`/`bleach.clean` (html), `escape_filter_chars` (ldap). A
branch that skips the sanitizer still reports, because sanitizing marks the
value clean for that kind rather than erasing it. A project function that
sanitizes on every return path is itself a sanitizer. Guard-style sanitizers
are deliberately narrow: only a redirect check (`if
url_has_allowed_host_and_scheme(u): ...`, negated, or with an early exit) and
path containment (`startswith`/`is_relative_to`/`os.path.commonpath` against an
untainted base, on a name bound only by `realpath`/`abspath`/`resolve()`).

**Sinks.**

| Rule | Kind | Examples |
|---|---|---|
| SQLI-001 | sql | `cursor.execute/executemany/executescript`, `.raw()`, `.extra(where=...)`, `RawSQL`, `sqlalchemy.text`, asyncpg `fetch/fetchrow/fetchval` (receivers named like a connection or pool, or bound from `asyncpg.connect`, `asyncpg.create_pool` or `<pool>.acquire()` in the same function, module or class, including `self.pool`), `pandas.read_sql/read_sql_query`, peewee `execute_sql`, tortoise `execute_query`, databases `fetch_all/fetch_one/fetch_val`; bound parameters (the second argument) are not a sink |
| SORT-001 | sql_order | `.order_by(...)`, `.extra(order_by=...)` |
| CMD-001 | cmd | `os.system/popen/exec*/spawn*`; `subprocess.*` with a shell, a non-literal program, or a launcher / argument-injection program (`git`, `tar`, `sh`, ...) |
| PY-INJ-001 | code | `eval`, `exec`, `compile`, `importlib.import_module`, `__import__` |
| PY-SSTI-001 | ssti | `render_template_string`, `jinja2.Template`, `*.from_string` |
| PATH-001 | path | `open`, `os.remove/rename/...`, `shutil.*`, `send_file`, `FileResponse`, `extract/extractall`, pathlib I/O methods, `zipfile.ZipFile`, `tarfile.open` |
| REDIRECT-001 | redirect | `redirect`, `HttpResponseRedirect`, `RedirectResponse` |
| SSRF-001 | ssrf | `requests`/`httpx`/`urllib`/`aiohttp` calls, `boto3.client(endpoint_url=...)` |
| DESER-001 | deser | `pickle`, `marshal`, `dill`, `shelve`, `yaml.load` without a safe loader, `yaml.unsafe_load`, `numpy.load(allow_pickle=True)`, `torch.load` without `weights_only` |
| XML-001 | xml | stdlib and `lxml` parsers (not when `defusedxml` is imported, except for `lxml`) |
| PY-XSS-001 | html | `Markup`, `mark_safe`, `SafeString` (and template output, see Templates) |
| PY-XSS-003 | html | a built string returned from a Flask view, or passed to `HTMLResponse`/`make_response`/`HttpResponse` (not when the content type is not HTML) |
| PY-INJ-002 | nosql | pymongo/motor, collection-like receivers and collections aliased from a db/client object (`users = db.users`, `db['users']`, `client.app.users`, `self.users = self.db.users`, `self.client.app.users`): `find`, `update_*`, `delete_*`, `aggregate` |
| PY-INJ-003 | ldap | `search_s`, `search_ext`, ... (python-ldap positional filter included) |
| PY-INJ-004 | xpath | `.xpath(...)` |
| PY-LOG-001 | log | a built (f-string, `%`, `+`, `.format`) log message |
| PY-RES-004 | redos | `re.compile/match/search/...` with a tainted pattern |
| PY-CONSUME-001 | any | upstream-only data reaching one of the sinks above |

**Findings.** One finding per (rule, file, sink line). Request or event taint
gives the rule's own severity (high for SQL, command, code, path, SSRF,
deserialization, XML, SSTI, XSS and the injection rules; medium for the rest).
The routes that reach a sink are listed at the end of the description
("Reached from: ..."), the finding is attached to the first API-surface route,
and `api_surface` is copied from it. PY-CONSUME-001 is high for sql, cmd, code,
deser, ssti and path sinks and medium otherwise; it is dropped when the same
sink also has a request or event finding, which then notes the upstream reach.

**REVIEW fallback.** A sink the engine cannot prove constant is never silently
clean. A sink with a non-constant argument but no traced source, a sink reached
only by values from code the engine could not analyze (label kind `unknown`),
and a method call on an unresolved receiver with an HTTP-verb name are reported
at `REVIEW` with severity lowered one step. A function that fails to analyze
falls back to a by-name sink scan (REVIEW). Noise-prone rows (`redos`, `html`,
receiver-style path rows) are reported only when tainted.

**Budget.** Summaries are computed lazily and memoized. Two environment
variables bound the work: `APPSEC_PY_TAINT_SECONDS` (default 120) and
`APPSEC_PY_TAINT_MAX_FUNCTIONS` (default 20000). Past either, remaining
functions are treated as unresolved (taint passes through, sinks are reported
as REVIEW) and one note on the result says the analysis was cut off. A second
note appears when a recursive cycle did not converge.

**Multiple frameworks.** Flask, FastAPI and generic results can all analyze one
project; `merge.py` keeps one finding per (rule, file, line), preferring a
confirmed finding over a REVIEW one and a route-attached finding over a
route-less one, and unions the "Reached from" lists.

**Known limits.**

- Attributes on arbitrary objects are not tracked; only `self` attributes are.
- Data round-tripped through a store (database, cache, session, file, queue) is
  not followed.
- Dynamic dispatch (`getattr`, registries, callbacks kept in dicts) is not
  resolved; the call is treated as unresolved (taint flows through, sinks are
  still matched by name).
- Decorators that change a function's arguments or return value are not
  modeled.
- Mutation through aliases (`b = a; b.append(x)`) is not followed to `a`.
- Guard sanitizers exist only for redirect and path containment; other
  validation (regex checks, allowlist `in` tests, length checks) does not clean
  taint.
- A custom query builder that concatenates is seen only at its `execute`.
- `from os import *` (and other star imports of sink libraries) does not bind
  the names, so `system(x)` is not matched; import the names explicitly.
- `getattr(module, 'name')(x)` and callables kept in dicts (`CB['a'](x)`) are
  not resolved to the sink they hold.
- Mongo collections are recognized when assigned from a pymongo/motor client
  or from an attribute or subscript of a db/client object (including `self.x`
  and `cls.x` attributes assigned anywhere in the class, and module-level
  objects), or reached through such a client (`self.client.app.users`).
  Collections passed in as parameters, returned by helpers or built by other
  means are reported only as REVIEW when the call name is distinctive
  (`update_one`, `aggregate`, ...).

## Templates

Implemented in `checks/py/templates.py`. Jinja2 and Django templates (`.html`,
`.htm`, `.jinja`, `.jinja2`, `.j2`, `.djhtml`) are scanned as text, with no
template engine imported. Template roots are every `templates/` directory plus
literal `template_folder=`, `Jinja2Templates(directory=)`, `FileSystemLoader(...)`
and Django `TEMPLATES[...]["DIRS"]` entries.

The scan records, per variable and line, expressions rendered unescaped
(`|safe`, unless an escape filter precedes it; everything inside
`{% autoescape off %}`) and expressions in attribute or script contexts
(`href=`, `src=`, `action=`, `on*=` values, `<script>` blocks, unless a JSON,
number or URL-encoding filter is applied). `{% include %}` and `{% extends %}`
are followed from the rendered template.

A render call (`render_template`, `render`, `TemplateResponse`,
`render_to_string`, `get_template(...).render(...)`) with a literal template
name reports the taint of each context variable. A tainted variable that
reaches an unescaped or attribute line gives **PY-XSS-001** (high) on the
template line, attached to the route that renders it. A `|safe` variable no
render call passes tainted is a REVIEW finding; attribute-context variables are
reported only when tainted. A template variable named `request` is itself a
request source.

**PY-XSS-002** (medium) is a code-level scan: a Jinja2 `Environment` or
`Jinja2Templates` with autoescape provably off (absent for `Environment`, or a
falsy constant).

Not modeled: `{% raw %}`, `{% set %}` re-binding, loop variables. A render call
whose template name is not a literal is not linked, so only the REVIEW
fallback applies to that template.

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

Taint: the LMB taint rules run on the shared Python engine (see Taint above)
with `event` as the source. Data is followed through assignments, loops,
`with`, f-strings, `self` attributes and into helper functions in **other
modules** of the same deployment package (a Lambda package is rooted at the
handler's directory, so `from db import q` resolves to the sibling file). The
sink rows are shared with the web rules and mapped to LMB ids. A sink with a
non-literal but untainted argument is REVIEW. When a web route and a Lambda
path reach the same line, the web finding wins. Sinks:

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

Not followed: attributes on arbitrary objects beyond `self`, code in Lambda
layers outside the repo, values round-tripped through S3/DynamoDB. The Terraform side of the same
function (runtime, env vars, function URL auth, invoke permissions) is
checked by `infra/terraform` (TF-LMB-xxx).

## What still needs a human

- **No ownership-check tracing anywhere** (true for every language here) --
  IDOR-001 only flags an id-like param exists, never whether the handler/
  view actually checks the caller owns the referenced object.
- **Flask/FastAPI/Django**: no CSRF check (`@csrf_protect`/`csrf_exempt`
  presence). Injection sinks are traced (see Taint) within the limits listed
  there: data stored and read back, dynamic dispatch and state on other
  objects are not followed, so a REVIEW finding or an absent one still needs a
  look at how the value is produced. Unparsed files get only the `REVIEW`
  pattern check.
- Where a Django route shows `methods_unknown`, verify the view's HTTP-method
  handling yourself.
- **No framework-version detection** (CONFIG-003 equivalent) for any of the
  three -- an outdated Flask/FastAPI/Django pinned in `requirements.txt` is
  not flagged; check manually.
