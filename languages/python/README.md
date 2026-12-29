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
- **A check called with arguments** protects only when that is proven. A
  setting is any parameter, or value derived from one, that is not given plain
  request or user data; a test of that data is a setting too. Either every test
  of a setting is computed from the literals at the call and what is left denies,
  or the callee denies on its whole body with every branch on a setting taken or
  not. Anything else that could deny is `unknown` (AUTH-001 at REVIEW).
  A list, set or `**` option keeps its written value only while every use of it
  is a known read; a second name, a hand-over, or a change in place (also of a
  value inside it) makes it unknown. A decorator with a setting that can hand
  back more than one function protects only if each of them runs the check.
- **A denial that may be ended** is not proof. A handler ends what is denied
  inside its `try`, at any depth, whatever it catches, unless every path through
  it raises or answers with an error, and a denial in another handler of that
  `try` is then no proof either. Where such a handler is narrow, has no `raise`
  and guards no `raise`, `assert` or project call, a real check that follows the
  `try` still counts (an optional login, then a check). A hook or middleware gets
  nothing from a helper that swallows its own check. A context manager hands
  the exception on only when it is a library's and not `suppress`, or a project's
  own that is read and proven to. One that cannot be traced to either (a
  parameter, a loop or `with` target, something on `self`, a method of a project
  object, a conditional expression) is not proof. A check inside a loop that may
  not run does not count, nor does one too many calls deep to judge. Not
  followed, so read as a check that runs: one in a `match` case, a comprehension
  or generator, a call of an `async def` without `await`, under a decorator that
  swallows, or in an `except*` block. Also read as a check that runs: an error
  answer that a hook or a helper only passes into another call it returns, or
  that is replaced before it is returned; in a hook or middleware, a check in a
  helper's loop over something empty (the request's cookies); a helper that
  decodes a token without checking its signature and then denies on its claims;
  `partial(suppress, ...)` around a check in a helper, hook or middleware; a
  helper that calls an object whose `__call__` swallows; a handler that calls a
  function which denies only under a setting; a check in the `else` of a `try`
  whose handler lets the request through; in a hook, an optional login inside a
  `try` whose outer handler denies; and in a hook or middleware, a helper that
  reaches a swallowing check only under a setting, or a method that swallows its
  check in a subclass of the middleware class whose `dispatch` calls it.
  The other way round, a token loader hook followed by a second hook that tests
  `getattr(g, "user", None)` or `g.get("user")`, or by a check inside the view,
  is listed for review. So is a route behind a hook or middleware that calls a
  helper which looks the user up inside a `try`, or a `with` the scan cannot read
  through, and then denies. So is a login that tries a token first and checks the
  session in the handler when that fails.
- **A way out before the check** is not proof. A hook or middleware gets nothing
  from a helper that can finish without denying and without having run its
  check, unless that way is a literal exemption or a server-side login test.
  A check that only a test of the request or a setting leads to does not count
  as run for the other arm. A test of an argument the helper was given is taken
  to be about the caller, which is not always so.
- **An answer is a denial only where it is sent.** An error response, login
  redirect or status tuple that a helper returns counts where the hook or
  middleware returns it; in a FastAPI dependency only a raise denies, and a
  returned one is a way past the check like any other. Where the login has
  already run by then, the route stays protected: a permission or account test that
  only returns its answer there is not reported.
- **PY-AUTHZ-004** flags a guard that is auth-named but never denies.
- **Unparsed files** (Python 2, syntax newer than the running interpreter) get
  `REVIEW` pattern checks and one note listing them; they are never analyzed
  in depth. The fallback reuses the id `PY-XSS-001` for `mark_safe`/`Markup`
  matches in these files.
- **Newer syntax**: `except A, B:` without parentheses (Python 3.14) is
  classed `newer-syntax` when it lists exception types (every name after the
  first dotted or capitalised, or three names or more) and nothing else in the
  file is a Python 2 sign.
- **Guards in unparsed files**: a dependency, `Annotated` alias, decorator,
  base class, mixin, permission class, view or app/router object that comes
  from a project file that did not parse makes the route `unknown` (REVIEW),
  never protected and not a certain missing-auth finding. So does an unparsed
  file that wires `before_request` (Flask) or dependencies or middleware
  (FastAPI) and is linked to the route by imports, or (Django) that names a
  permission default or an auth-like middleware. A call into an unparsed file
  never counts as a verifier. A load is `PY-AUTHZ-001` for review when a call
  or guard named like an access check is in such a file. A route with no
  reference to an unparsed file stays as it was.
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
Engine). A dependency file anywhere in the tree that declares something (or
cannot be read) is a Python signal too, so a manifest-only project is checked.
Runtime files, Dockerfiles and Lambda templates are not a signal on their own.
`detector.py` checks `requirements.txt`/`pyproject.toml`/`setup.py`/`Pipfile`
text (or falls back to per-file source scan) for `"django"`/`"fastapi"`/
`"flask"` substrings, or a `manage.py` file for Django specifically. A
`manage.py` counts only with Django evidence, because Flask projects use the
name for their own commands: it mentions `django` in any case (or cannot be
read), or some `.py` file imports `django` or `rest_framework`. More
than one can be detected in the same repo (a Flask app growing FastAPI
services alongside it mid-migration is a real pattern this is built to
handle, not an edge case).

**Flask/FastAPI decorator collision**: Flask 2.x's shortcut decorators
(`@app.get(...)`, `@app.post(...)`) are syntactically identical to
FastAPI's. `_app_index.py` builds a project-wide index of which framework
each variable name (`app`, a `Blueprint`, an `APIRouter`, ...) was actually
constructed as (by module, following imports, assignments and factory
returns), and each analyzer vetoes a match only on a visible constructor of the
*other* framework -- never on what a module happens to import. With no such
proof both analyzers keep the route -- under-reporting is worse than a
duplicate --
and `merge.py` keeps one finding per check id, file and line across the Flask
and FastAPI results, with a note naming both.

**`unittest.mock.patch` collision**: `@patch(...)`/`@mock.patch(...)`
(constant in test files) parses to a decorator literally named `patch`,
identical to `@app.patch(...)`. `mock_import_names()` tracks what a file
imports from `unittest.mock` so both Flask and FastAPI exclude it before
ever treating it as a route.

## Flask

- **Routes**: `@app.route(path, methods=[...])` (default `["GET"]`) and the
  2.x shortcuts `@app.get`/`@app.post`/`@app.put`/`@app.patch`/`@app.delete`
  (fixed method, ignores any `methods=`). Blueprint routes work the same way.
- **Registrars (followed)**: a project function or method whose own body hands
  one of its parameters to `add_url_rule` / `add_resource` (or to another
  registrar, at most 3 deep) as the view or resource. Each call of it is a route.
  A function is matched by the resolved name, a method by the class of the
  object, found from its constructor call. On any other object (a parameter, an
  annotation, an attribute) the method name counts only with a literal url
  starting with `/` and a view that is a project function or class.
- **A route registered through a project helper is always for review as to
  login** (AUTH-001 at REVIEW): never protected, never certainly unprotected.
  Whatever guards the view, its class or a `before_request` hook carry, the
  helper, the names on the way to the view or the object registered on may undo
  them, and proving they do not is not attempted. The finding names the guards
  that were seen, as a hint. The same holds for a helper's own registration
  line when it stays listed, also when reading the helpers failed. The other
  rules run on the route as on a direct one.
- **The object registered on only gives the shown prefix.** It is applied when the
  object is a Flask / flask-restful object, passed on bare, whose name is bound
  once. Otherwise (a project subclass, a computed prefix, a second object of that
  name) the address is marked as possibly lacking a prefix.
- **Values are not guessed.** A url, endpoint or method list is known when it is
  a literal or the wrapper's own parameter passed on unchanged (`**kwargs`
  untouched). Otherwise the url literals written at the call are shown, and
  unknown methods are listed as GET and POST.
- **Direct `methods=`** that is not a literal list (or a name bound once to one)
  marks the route's methods as incomplete.
- **Registrations only counted**: one scan note gives the number and up to 5
  places for registrations whose routes are not checked: a view that is not a
  project function or class (a loop, a computed name, a local variable), a
  registrar handed on as a value (under an imported name too), a view name with
  more than one binding, a wrapper that cannot be followed (more than 3
  levels, a cycle, more than 1000 forwarding calls in one call or 5000 in a
  scan; the note says when the budget was spent), a method name that may be a registration on an unknown object, `.route()`
  used other than as a decorator, and FastAPI `add_api_route` / Starlette
  `add_route` inside a wrapper or with an endpoint that cannot be resolved. A
  method name on an unknown object with no url argument is ignored. If reading
  wrappers fails, the scan goes on with direct registrations and says so.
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
  matched on the trailing attribute name so any object works, and `DEBUG` in
  the app's configuration (see Configuration and API rules).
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
- **Configuration**: debug mode, CORS, docs exposure and the other rules under
  Configuration and API rules, read from the `FastAPI(...)`/`Starlette(...)`
  constructor and `add_middleware` calls.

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
- **CONFIG-001 (debug mode)**: `DEBUG = True` in a settings module that is not
  dev or test only (see Configuration and API rules).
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
| SQLI-001 | sql | `cursor.execute/executemany/executescript`, `.raw()`, `.extra(where=...)`, `RawSQL`, `sqlalchemy.text`, asyncpg `fetch/fetchrow/fetchval` (receivers named like a connection or pool, or bound from `asyncpg.connect`, `asyncpg.create_pool` or `<pool>.acquire()` in the same function, module or class, including `self.pool`), `pandas.read_sql/read_sql_query`, peewee `execute_sql`, tortoise `execute_query`, databases `fetch_all/fetch_one/fetch_val`; the boto3 statement text of DynamoDB PartiQL (`execute_statement`, `batch_execute_statement`, `execute_transaction`), RDS Data, Redshift Data and Athena `start_query_execution` (REVIEW unless the client is provably that service's); bound parameters are not a sink |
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

**flask-restful / flask-restx resources.** A plain `return` in a resource
method is serialised, so PY-XSS-003 is REVIEW there, and silent only when all of
this is proven: the class ends at the library's `Resource` with no override of
`dispatch_request`, `make_response`, `output`, `representation(s)` or
`default_mediatype` (also none anywhere else on an Api); the registration is on an
`Api` or `Namespace` the library made, bound once; every decorator is known to
pass the value on; and the value is data by its form: a container, comprehension,
string or number (constant or operation), data read from `request`, or a name
bound once to one of these. A serialiser such as `to_dict()`, any other call, an
attribute or an unpacked value is not proof. It stays certain where the return is
read as a response object.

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

**Limit:** a template folder, template name or config file path in scanned code that
is outside the scan root, or is a network, device or drive-relative path, is never
opened, so its contents are not checked; a scan note counts them (names that only
climb with `..` are not looked up and not counted). The note also covers a template
folder that may lie above the scan root and is not found inside it. When the scan
root is itself on a Windows network share, an absolute path inside that root is
opened like any other. There is one gap in that note: when only a subfolder is
scanned and a template folder of the same name exists inside it, a template
folder above the scan root is skipped without a note (for example Django
`DIRS: [BASE_DIR.parent / 'templates']` with a `templates/` of the app's own).
Scan the project root.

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
| LMB-004 | SQL built with f-strings/`%`/`+`/`.format` (high when tainted), including the boto3 statement APIs (see SQLI-001) |
| LMB-005 | event data -> outbound request URL (SSRF, incl. the Lambda runtime API / VPC services) |
| LMB-006 | event data -> filesystem path (`/tmp` is shared across warm invocations) |
| LMB-016 | event data chooses the `RoleArn` for `sts.assume_role` |

`event` is traced to the sinks above, to the sinks that belong to no web
framework under their own ids (SORT-001, PY-SSTI-001, PY-INJ-002 to -004,
XML-001, with the severity and certainty a request would get) and to the
**proxy response** the handler returns (REST or HTTP API, ALB, function URL):

- PY-XSS-003: event data in `body` with an HTML `Content-Type` (`headers` or
  `multiValueHeaders`, any case). A missing, non-constant or unreadable type is
  REVIEW low. `application/json`, `+json`, `text/plain` and escaped values are
  clean, and so is `json.dumps` with no type when every header is readable.
- REDIRECT-001: event data in a `Location` header of a 3xx reply, with the
  checks `flask.redirect` accepts. A missing or unreadable `statusCode` is
  REVIEW; another constant status does not redirect. A URL signed by a boto3 S3
  client is clean.

The response is read from dict literals, `dict(...)`, stores, `update`,
unpacking, and project helper functions whose value is returned or that are
handed the dict; methods are followed only in part (see the missed replies
below). A reply that cannot be followed (a library response object, a
call that does not resolve, a handler under an unknown decorator) is listed in
one scan note, and is REVIEW when event data went into the call. A library given
the whole event (`app.resolve(event, context)`) is listed only.

**Missed replies.** These give no finding. The scan note on Lambda projects names
only the first two. **Check such handlers by hand for XSS and open redirects.**

- **Class-based handlers**: one method stores event data on `self`
  (`self.v = event[...]`, `self.event = event`) and another builds the HTML body
  or `Location` header from it. Some forms are reported (data passed to the
  constructor, stored on the class, or set with `setattr`); `A().handle(event)`
  is not.
- **Reply builders**: `__init__` or a class attribute sets the response dict, a
  later method fills in `body` or `Location`, and the dict is returned.
- Headers taken as `h = r.get('headers') or {}` and then changed.
- A reply returned as `Resp(v).__dict__`.
- A base class whose `run` returns the result of a method that the subclass
  overrides to build the HTML reply.
- A reply built by a dict comprehension, or round-tripped through
  `json.loads(json.dumps(..))`.
- A handler bound as `handler = A().handle`, which is not seen as a handler.

For Lambda some sinks are weaker than for a web route:

- Outbound request URLs (LMB-005) are always REVIEW.
- A built log message (f-string, `+`, `%`) is PY-LOG-001 REVIEW low.
- **Event data used as a regular expression pattern** (`re.compile(event['q'])`)
  is not reported. Search the handlers for `re.` calls on event values.
- A web framework's response constructor, `Markup` or redirect returned from a
  handler is REVIEW low, as a reply that is not followed.

Configuration-style (no taint needed): LMB-007 whole event logged
(headers/tokens into CloudWatch); LMB-008 `verify=False`; LMB-009 requests
without `timeout`; LMB-010 md5/sha1, `random` in token-generating code;
LMB-011 secrets read from env vars; LMB-012 `str(e)`/tracebacks returned to
the caller; LMB-013 `ACL="public-read"`; LMB-014 static boto3 keys; LMB-015
`Access-Control-Allow-Origin: *`; LMB-017 fixed `/tmp` paths; LMB-018
presigned URLs valid > 24h. Plus SECRET-xxx.

**Handlers and helpers.** LMB-007 and LMB-012 are judged by one walk of each
function in statement order (`checks/py/lambda_flow.py`), in the handler
function and in the functions it calls, on the line where the thing happens and
once per line. A call is followed through the project's imports, and also
through `src/` and a layer's `python/` directory, where packaging puts a module
at another name.

- LMB-007: the event is logged or printed -- the event itself, its `headers`,
  `multiValueHeaders`, `body` (parsed or not), `requestContext` or `Records`,
  one record of it, a second name for it, a copy (`dict(event)`, `{**event}`,
  `event.copy()`, `copy.deepcopy`) or a structure that carries one of these
  (`{'event': event}`, `'{}'.format(event)`, `json.dumps({..., **fields})`,
  `logger.info(msg, *args)`). A logger held on an object (`self.logger`) counts,
  as does a decorator of a handler. A local dict, list or set that the event (or
  a part of it) is stored in -- `[k] =`, `update`, `append`, `setdefault`, `|=`, `+=`
  or a tuple assignment -- holds it until the name is bound anew; all of these but
  `|=` and `+=` count through a second name of it too.
  Not reported: a picked field (a request id, one header, a record's name), a
  count, `event.keys()`, a masked value (`mask`, `redact`, `sanitize`, ...), a
  comprehension that tests the key, a copy whose `headers` were removed or
  overwritten on every path, and a copy of a part (the parsed body) whose secret
  field was. An `if` with no `else` that tests for that very thing (`if data:`,
  `if 'headers' in data:`, `if body.get('password'):`) counts as every path.
  The finding is certain while at least one path reaches the line with the event
  untouched and what took that path is not the data: a mask behind a switch, a
  setting or another variable, a log in the `except` that a failed redaction
  reaches, a loop that may not run, a `try` around a new binding of the name
  (`event = mask(event)`). So some careful code is still reported as certain:
  headers masked in a loop through a second name (`headers =
  safe.get('headers') or {}`, then `headers[k] = '***'` for `k` in
  `list(headers)`), or a mask under a test kept in another variable (`has =
  'password' in event`, then `if has: event = mask(event)`).
- LMB-012: the reply carries `str(e)`, `repr(e)`, `f'{e}'`, `'%s' % e`,
  `e.args` or a traceback -- written in the `return`, or kept first in a name,
  a dictionary key, an attribute or a list, under any number of names (`dict()`
  of collected text is one exception, under Not followed below). Text that is
  only logged, is dropped, or is replaced by something else before the `return`
  is not reported. A client error's `e.response`, its `Error` and that
  `Message` are error text; its code and status are not, also when `e.response`
  is kept first in a plain name (`resp = e.response`). Kept another way
  (`e.response or {}`, a dictionary, an attribute), its code and status are
  still reported. Text collected beside other fields (`errors.append({'id': i,
  'error': str(e)})`, `failed[i] = str(e)`) counts when its field, or the whole
  record, reaches the reply: reading the ids alone, by name (also under a
  second name of the record) or as a dictionary's keys (`keys()`, `list`,
  `sorted`, a loop), is not reported, though `', '.join(failed)` still is. A
  field deleted or popped from one record held in a name (`del info['cause']`,
  `info.pop('cause')`) is gone. It is still reported when the popped value is
  used, when the field is removed under a second name of the record, and when
  it is removed from records in a list (`for r in errors: r.pop('error')`,
  `errors[0].pop('error')`). A helper counts when its result is part of the
  handler's reply.
- REVIEW low, where the code does not prove it:
  - on every path something may have taken the event away: rebound by a call
    that is not understood, masked in place by a call, or a field removed from
    the event itself -- also `headers`, since the body and `multiValueHeaders`
    stay;
  - one secret-named field taken out of a copy of the whole event (the headers
    stay);
  - the only paths that still hold the event skipped or broke off the mask,
    removal or rebinding because of what the data is: a test of the event or a
    part (`isinstance(event, dict)`, `event is not None`, `if k in body:`, also a
    request field that the sender chooses), or an exception or `suppress` around
    the removal or field write itself;
  - the only key under which a local container held the event was deleted,
    popped or overwritten (certain when the popped value is used:
    `x = log.pop('event')`);
  - a list of records that keep collected error text in a field, handed as it is
    to a call that is not read (`map`, `jsonify`, a reply helper), or a
    comprehension that filters a record's keys;
  - collected error text read back where the field is not known (the record was
    built by a call that is not read, or the field is named by a variable);
  - kept exception text handed to a call that is not read, whose result is
    returned later (`out = build(msg)` ... `return out`);
  - exception text written under more than 200 keys or attributes of one name;
  - more than one file, or a file matched by name only, may be what an import
    runs;
  - the exception text may not reach the reply (the result is unpacked, or one
    key of it is read);
  - a chain of helpers past 50 calls, or a helper revisited past the limit;
  - a function in the handler's package (or in `src/` or a layer) that nothing
    is seen to call, and that logs a parameter named `event` or returns
    exception text from its own `except`;
  - a function kept in a dispatch table or registered with a router, that logs a
    whole `event`, `evt` or `lambda_event`.

  Modules that import a web framework are left out of the last two unless
  Lambda code passes the function around.

A loop that pops keys from a collection written in the `for` line is read as
those names. Over any other collection it is not known which fields go: taken
from the event itself a handler file's finding stays certain and a helper's is
REVIEW; taken from a copy, the copy is read as stripped.

In a handler file a name the handlers give the event is read as the event in
every function, called or not (REVIEW for a parameter of that name that is not
shown to be handed it). In a helper file only what a function is handed counts.

The two differ in one more way. A handler file that logs the name its handler
gives the event, as it stands (`print(event)`, `json.dumps(event)`, in an
f-string or beside an operator) with `print` or a logger called `logging`,
`logger`, `log`, `LOGGER`, `LOG` or `_logger`, is never silent there: where the walk reads the
name as something else (`event = redact(event)`, a comprehension that tests the
key, `{**event, 'headers': None}` under the event's own name) the line is REVIEW
low. In a helper file the same line is not reported.

Not followed, so the line is silent:
- a dispatch table or router outside the handler's own folder, `src/` and
  layers (the root too, when the handler is in a subfolder), even when it is
  imported plainly;
- the event kept on an object (`self.event = event`, then logged), or other
  parts such as `queryStringParameters`;
- the event put into a container that a call of your own made
  (`log = base_log()`, `log['event'] = event`), or logged by reading it back
  under that key (`logger.info(log['event'])`);
- a call named like a mask (`redact_none(event)`), or the event passed through a
  function that returns it unchanged and kept under a new name;
- exception text kept on `self` by one method and returned by another, or put
  into the reply by a helper that is handed the reply to fill;
- collected or grouped error text in a dictionary that goes through `dict()`,
  `copy.copy` or `copy.deepcopy` before the reply (`errors[key].append(str(e))`,
  then `return {'errors': dict(errors)}`; or `dict(by)` where `by = {i: str(e)
  for i in ids}`);
- `resp.text`, `resp.content` and `resp.headers` after `resp = e.response` on a
  `requests` error, as `e.response.text` is not reported either (`resp.json()`
  is);
- `|=` or `+=` on a second name of a local container (`entry = log`, then
  `entry |= {'event': event}`);
- records read in a comprehension (`[print(r) for r in event['Records']]`);
- printing that is not a logging call (`pprint`, `sys.stdout.write`, Powertools'
  `log_event=True`), and error text from `sys.exc_info()` or a validator's
  `e.errors()`.

A scan note on every Lambda project names what the logging and error rules do not
follow.

**LMB-019** -- when the same repo deploys the function with Terraform, each
handler file is matched to its `aws_lambda_function` (via `handler` +
`archive_file` source_dir/source_file) and gets: the execution role's
permissions (admin / privilege escalation / writes, from every attached
policy), and its public triggers (function URL with no auth, invoke
permission to `*`, API Gateway). That context is appended to every finding
in the file, and LMB-019 is high when an admin-level role meets a
high-severity code finding or a public trigger.

Not followed: attributes on arbitrary objects beyond `self`, code in Lambda
layers outside the repo, values round-tripped through S3/DynamoDB.

The Terraform side of the same function (runtime, env vars, function URL auth,
invoke permissions) is checked by `infra/terraform` (TF-LMB-xxx).

## Configuration and API rules

Rules are registered in `checks/py/rules.py`: code rules run once per project,
framework rules once per web framework, Lambda rules once over the handlers.
A rule that fails on a project is skipped and named in a note; the others still
run. A note also lists files that could not be parsed, skipped directories and
configuration that could not be read completely. An absent finding next to one
of these notes is not evidence that the code is fine.

### Configuration model

`checks/py/config_model.py` reads Django settings modules, Flask config and
FastAPI/Starlette constructor and middleware arguments without running them.
Every value is in one of four states:

| state | meaning | what a rule does |
|---|---|---|
| `absent` | nothing that can set the name does | "missing setting" findings, at the listed severity only when the view is complete, else REVIEW |
| `const` | one readable value | an insecure value gives the listed severity |
| `env` | read from the environment with no default | nothing; `os.getenv("X")` with no default ships `None`, so where `None` is insecure it is REVIEW |
| `unknown` | cannot be read | the same id at REVIEW, one severity lower |

An environment read with a default uses the default: that is what ships. When
the environment cannot be determined the model assumes production. Code that
only runs in dev or test is not flagged for misconfiguration. A view or app
that could not be read completely is marked incomplete and listed in a note.

### Rules

| family | ids |
|---|---|
| Object level authorization | PY-AUTHZ-001 (IDOR-001 as fallback) |
| Property and function level | MASS-001 (over-posting), PY-AUTHZ-002 (excessive exposure), PY-AUTHZ-003 (admin function behind authentication only), PY-AUTHZ-004 (guard that never denies) |
| Debug, CORS, hosts, transport, headers | CONFIG-001, CONFIG-002, PY-CFG-001 (host header), PY-CFG-002 (TLS redirect, HSTS, proxy), PY-CFG-003 (security middleware), PY-CFG-004 (headers off) |
| CSRF and cookies | AUTH-003, AUTH-006 |
| Sessions and tokens | PY-SESS-001 (JWT verification), PY-SESS-002 (password storage), PY-SESS-003 (lifetime), PY-SESS-004 (fixation), PY-SESS-005 (timing-unsafe compare) |
| Secrets, crypto, TLS | SECRET-001 to -006, PY-CRY-001 (weak hash), PY-CRY-002 (predictable random), PY-CRY-003 (weak cipher or mode), PY-CRY-004 (static key or IV), PY-CRY-005 (weak RSA), PY-CRY-006 (TLS verification off) |
| Errors | PY-ERR-001 (detail sent to the client), PY-ERR-002 (swallowed exception), PY-ERR-003 (fail open), PY-ERR-004 (no production error handler) |
| Logging | PY-LOG-002 (sensitive data), PY-LOG-003 (auth failure not logged), PY-LOG-004 (logging disabled) |
| Resources | PY-RES-001 (no timeout), PY-RES-002 (request size limit off), PY-RES-003 (unbounded pagination), PY-RES-004 (ReDoS), PY-RES-005 (unbounded decompression) |
| Integrity and API consumption | PY-INT-001 (CDN without integrity), PY-INT-002 (code or signed data loaded unchecked), PY-INT-003 (runtime install or fetch-and-exec), PY-CONSUME-002 (plain HTTP or credential-carrying redirects) |
| Business flows and inventory | PY-DES-001 (no anti-automation), PY-INV-001 (API docs exposed), PY-INV-002 (old API versions), PY-INV-003 (debug endpoints), PY-INV-004 (default admin path) |

Lambda handlers run the object, property and function level rules, ReDoS,
pagination, decompression and business flows, besides the LMB rules below.

### What clears PY-AUTHZ-001

A load is owned only on evidence about that load or the object it returned: a
query limited to the current user (or the verified authorizer claims on
Lambda), a comparison of the object with the user that gates every use of it, a
DRF object permission or user-limited `get_queryset`, a child loaded through a
parent already shown to be owned, or a project helper doing one of these.
Evidence that cannot be read gives REVIEW. A role or scope requirement, or a
route with no authentication, lowers the finding one step; it does not clear it.

A DynamoDB key or item clears a call only on a proof, which has the gaps named
below. When the check
cannot finish a handler, the DynamoDB calls that can be found from it are listed as
REVIEW, and a scan note names the rule that failed; a call behind an object made at
module level (`repo = Repo(table)`) may be missing from that list. The user must be the
verified identity (authorizer claims, the session, the logged-in user, a FastAPI
auth dependency), compared for equality, and the dict's final content for that
name must be readable: a later `**x`, `update`, computed key, tuple, annotated,
augmented or loop-target write is not proven. Key names held in constants are
read like literal ones.

In Lambda handlers a key, item or values dict that leaves the function's sight
is judged by what can be written into it: under a second name; through an
expression (a comprehension, a serializer, a JSON round trip); taken out of a
list or dict that holds it (a loop, a subscript, `get`, `values`, `items`); kept
on an object, where the attribute is followed by its name through every method
of the handler; in the caller that passed it in; and in the project functions it
is handed to, which are read. This covers the keys and items of a batch or
transaction however they are put into the request. A write of client data found there is judged as if
the handler made it, and a use that is not known to be a pure read is REVIEW.
Code that is not followed adds nothing only when the check can prove all of
these: nothing else in the whole call is client data; every argument, and the
object or module the method is called on, is plain data; and that receiver was
never given client data. One proof serves names, parameters, attributes,
module-level values and call results. It follows the usual ways of filling a
value, not every way, so it can take a value for plain data when it is not.
Plain data is a constant; the request, the event and the context the handler is
given; a list or dict of plain data; what a library computes from plain data; an
instance of a project class that defines no method (`__init__` aside) and is
given and keeps only plain data; and a module-level value made of these, unless
the proof sees the project fill or rebind it by name (`STEPS.append(f)` or
`H[k] = v`, in this file or another, or `global HOOK`). Not proven, so REVIEW: a
function, lambda, method or `partial` that is handed over, a helper under a
project decorator included; a class that defines code, or an instance of one; a
module-level list or dict that is appended to by name; a name or object given
such a thing in one of the usual ways in the same function, or by a helper it is
passed to (`p.add(step)` then `p.run(item)`, `tool.register(step)` then
`tool.apply(item)`).

**Silence is not proof of an ownership check.** Code that the scanner does not
follow may change the record, and some such handlers get no finding at all. Not
followed, where that code changes the item in place:

- a module-level value filled some other way: passed to a function that appends
  to it (`reg(STEPS, f)`), appended to under a second name or through what a
  function returns (`got().append(f)`), set as an attribute (`settings.HOOK = f`,
  `Conf.hook = f`, `setattr`), or set under a condition (`HOOK = None`, then
  `if FLAG: HOOK = f`, or a `try` import);
- an object given code by a decorator (`@p.step`), a chained call
  (`p.stage('fix').add(f)`), a library function (`tool.attach(p, f)`), a second
  name (`steps = self.steps; steps.append(f)`), a loop or `with` name, or
  `p >> f`; also `tool.on(item).apply(f)`, a method named like a logging or table
  call (`p.log(f)`, `p.query(f)`), `list.append(fs, f)` or `heapq.heappush`;
- code inside square brackets, such as a validator in `Annotated[...]`
  (`TypeAdapter(Annotated[dict, BeforeValidator(fill)])`, or the same type on a
  model field);
- an object that holds the item and is then filled under a second name
  (`ctx = self.ctx; ctx.body = body`, `rows = ctx.rows; rows.append(item)`), by
  a method that returns `self` (`OrderContext(item).set(body)`), or two
  attributes down (`self.a.b.item = item`);
- what a project decorator on a helper does when the helper is called with the
  item.

A list, dict or object that holds the
item beside client data counts as client data, and an object of a project class
holds what its constructor was given. So library code that keeps the request
somewhere itself and is then given only the item is not seen, nor is a function
that a module or a module-level object was given at import or in a function that
does not use it beside the item. Also not seen: what a method or property of an
object that holds the item returns under another name (`ctx.first().update(body)`);
and these rarer ways of handing on an object that holds it: `me = self`,
`[self]` or `self.method`, `self` handed on by a class that inherits the
constructor, calling or entering the object (`ctx()`, `with ctx:`), a class or a
library module used as the holder, a module-level object filled in another
function, `(ctx := Ctx()).item = item`, and `partial(f, item)(body)`; nor a
module-level list that is filled under a second name outside the function. An import is a library's only when its first package name is not one
the project has. Project code that is missing is REVIEW: a relative import, a
name the module found does not define (a missing re-export or base class), a
method of a project object that is not followed (unless the class has a library's
base, which may be where the method is), a file that did not parse, and
code past the value flow's depth and frame limits. So are a callable with no
name (`handlers[0](row)`) and a chain of more than 80 names.

An item that comes from an object (a method's result, an attribute,
`model_dump()`, `asdict()`, a builder chain) is REVIEW once the object, its
constructor included, is given client data that can reach a key name or a name
that is not read; client data stored under another readable name (`o.title`) does
not count. A model made from a loaded row (`o = Order(**row)`) is the exception: what
changes it before `o.model_dump()` is written back is not seen. A comprehension's variable stands for the elements of its list, and a
helper with one `return` is read for a batch or transaction entry.

Claims that the
client can write over (`c = claims; c.update(body)`) are not the user. In web
routes a dict that is given away is still not proven, but it is not followed.

A row the handler loaded and writes back (`put_item(Item=row)`, or a copy,
spread, union or comprehension of it, however the row was reached) is its own
only while the client cannot replace the column that names the owner:
`row.update(body)`, `{**row, **body}`, `row[k] = body[k]` and
`row['user_id'] = body['user_id']` are reported; `row['title'] = body['title']`,
a key from a literal or constant list of other names, and `row.update(body)`
followed by an unconditional `row['user_id'] = sub` are not. A key attribute
given a client value by name, other than the one that loaded the row, is still
reported. The owner and key names come from the table definition and the `Key`
that loaded the row; with neither, names that look like a key or an owner column
count.

Only the claims that name one user (`sub`, `username`, `cognito:username`,
`email`, `uid`, `user_id`, `oid`, `principalId` and the like) are the user's own
id. Any other claim (`custom:tenant_id`, `custom:tid`, `custom:role`,
`account_id`), any claim held in a tenant-named column, and a claim whose name
is not read are shared by many users. A column names a person when it has a
person word (`user`, `owner`, `employee`, `patient`, `staff`, `teacher`,
`doctor`, `worker` and the like, as in `user_id` or `userEmail`), unless the name
without `id` ends in a tenant word; `agent` and `contact` are not person words.
Beside such a column, or a value that starts `USER#`, `OWNER#` or `MEMBER#`
(built with an f-string, `+`, `%` or `format`), whose value the client chooses,
it clears nothing, with or without a table definition, in a key, an item or a
query filter (string or `Attr`), and neither does a condition on it. Beside an
ordinary id (`order_id`) it clears as the user does (tenant isolation). On
Lambda, a token the handler verifies itself with `jwt.decode`, `algorithms` the
client does not choose and a key of the server's counts as the user; the client
may choose which key (`JWKS[kid]`), not supply it. In a Flask view a token
verified this way still does not count. A key dict passed to a function as a
parameter is read from the caller's argument, and is REVIEW when that cannot be
done.

Key names come from Terraform `aws_dynamodb_table`, SAM, CloudFormation and
serverless tables, and boto3 `create_table`, indexes included. A declaration is
used only when it is the only one in the project that can be the table, has no
`count`, `for_each` or `Condition`, is not under a branch, loop or `try`, and is
literal. Any other declaration whose name cannot be read makes every table named
by a literal unknown. The call's table is named by a literal, or by an
environment variable (no default) that every definition sets to tables of one
schema; a name from a parameter, a written attribute or a subclass is unknown.
Test files are not read.

With a schema, the user must be the partition key, or the sort key under a
partition key the client has no say in. Without one:

- `get_item`, `delete_item` and `query` are clean when the user is in a column
  whose name says it holds the owner (`user_id`, `owner`, `customer_id`,
  `tenant_id`, `account_id`, `created_by`), since the item reached carries that
  value; also when the user is the whole key, is in `pk` (or in `id` beside
  `sk`), or stands opposite a range-only query condition. A scan note counts the
  calls that only the column name cleared. A user in any other column (`sk`,
  `range`) is REVIEW. In a Lambda handler `username`, `email`, `uid`, `userSub`
  and `cognito_sub` name the owner only when the value is the matching claim
  (`cognito:username`, `email`, `sub`); with another claim they are REVIEW. A query
  `FilterExpression` string `owner = :u`, AND-ed comparisons only, also clears.
- `update_item` and `put_item` can create an item under a partition the client
  chose: with an owner-named column they are REVIEW low. A `put_item` with a
  client-chosen `id` or `pk`, or with a part that cannot be read (`**body`),
  stays medium, since it can replace whatever item holds the client's key.

A `ConditionExpression` or a comparison of the loaded object that only repeats a
value the key already gave the user clears nothing. A condition string with an
unresolved placeholder, `or`, `not` or `<>` clears nothing.

In Lambda handlers each Key, Item and ConditionExpression of `batch_get_item`,
`batch_write_item`, `transact_get_items` and `transact_write_items` is judged
like the single call. A slice, a sorted copy, a loop over chunks or a list
received as a parameter has the entries of its list. A request that cannot be
read is REVIEW when client data reaches it, and a request list filled in place
that cannot be read is REVIEW when the handler has client data at all. A check of
the returned items against the user is not credited for a batch or transaction
read. `put_item` and `delete_item` on a
`batch_writer` are judged like the table's, but without its table definition.
PartiQL statements, `scan` and paginators are not analysed. In web routes only
`get_item` is checked for ownership: `query`, `put_item`, `update_item`,
`delete_item`, batches and transactions there are not. A scan note says what of
this applies, with the count and first places of the unanalysed calls.

### What clears PY-DES-001

A rate limiter that covers that route, on that app, for every mutating method
(Flask-Limiter, slowapi, fastapi-limiter, DRF throttle classes and default
rates, django-ratelimit, django-axes for login), or a CAPTCHA that is verified
and denies on failure before the action. A control that is present but cannot
be read, or only has a suggestive name, gives REVIEW low. One finding per route
lists every flow it matches.

### Lambda id precedence

When a Lambda rule and a web rule fire on the same file and line, the Lambda id
stays and the web id is dropped: LMB-007 over PY-LOG-002, LMB-008 over
PY-CRY-006, LMB-009 over PY-RES-001, LMB-010 over PY-CRY-001, PY-CRY-002 and
PY-SESS-002, LMB-012 over PY-ERR-001 (same line or same `except` block). The
kept finding takes the higher severity and the more certain confidence of the
two.

### Known limits: what can be missed

Login and ownership: an open route shown as protected

A guard is for review, never protected, when it has more than one definition or file:

- a name bound twice at module level (also in `if` / `else` / `try` branches, by `del`, a loop or `global`), in the functions around the use, or in a class body (a guard list or method);
- a re-export or star import with two sources, or several files an import may load;
- an assignment to a project function or class from another place (`auth.guard = ...`), and for Django a `permission_classes` assigned outside its class (`views.V.permission_classes = []`);
- an app, router, blueprint or Api name that stands for more than one object: what it adds is not known;
- a `dependency_overrides` key outside tests. Where the keys are not all read (a loop variable, an alias, a mapping built elsewhere), every `Depends` guard of the project is for review;
- a local settings module that may set `REST_FRAMEWORK` or `MIDDLEWARE` to another value.

The same holds where its denial rests on such a function, class or dependency, and a helper like that does not clear an object access.

Which file an import loads:

- Every folder above the importing file may be on the run-time path. The nearest folder with a `pyproject.toml`, `setup.py`, `setup.cfg` or `manage.py` hides the folders above it. A folder named like a standard-library module is searched like any other.
- With no file there, a project file (tests left out) whose path ends in the dotted name is read. Whatever is read that way counts as a second meaning of the name, wherever it is used (a check, helper, hook, middleware, base class, router, alias, settings string, setting taken by name or star import), so it is for review: an installed package may have the same name. A bare name is read that way only for a check.
- Of several files that match, one counts only if it may have the imported name. With none, the import is the library's.
- `from package.module import name` loads the module; only `name` is looked up in what `package/module` binds, and a package's own binding comes before its submodule of that name.
- A relative import counts folders. One that climbs out of the scan, or past the marked folder to a file that is not there, is read as unknown.

Correct code that is shown for review:

- two definitions that both deny, such as a compatibility import (`json` / `simplejson`, `jwt` / `jose`, `flask.ext`);
- a guard that decides on a `get_db` or settings function with two definitions, or that is overridden outside tests;
- the same helper in two folders, or a copy of it in the service folder;
- a top-level package beside a module of the same name (`auth/` and `app/auth.py`), or `app/g.py` beside `app/app/g.py`;
- root `app/` and a marked `services/x/app/` with an absolute import in the service;
- a project function named like a library's and matched by the ending of its path alone, such as `app/ext/flask_login.py` with its own `login_required`;
- a login decorator that can leave the function without a check on some path: it returns the function it was given (by any name, `functools.wraps(f)(f)`, `a if x else f`, a helper that returns its argument, a class's `__new__`) or nothing, also where that is meant, such as a function marked as already checked, a class passed through after its `dispatch` is wrapped, a cache of wrapped functions, `if TYPE_CHECKING: return f`, or a switch that is a module constant (a literal default of the decorator itself is read);
- a login decorator whose checked wrapper goes through project code that the scan cannot read as handing it back, such as a class that stores it and calls it from `__call__`, a method kept on `self`, or an inner level that is returned (not called) and has a default switch of its own;
- a guard that calls, after `import x`, a name that one project file `x.py` elsewhere in the repository also defines can be read from that file;
- a FastAPI dependency factory that is correct can be shown for review, as for login decorators: one with a project's own `@wraps` pass-through decorator on it or on its inner function; one that returns an object whose `__call__` verifies through a helper that returns True or False (the usual `JWTBearer(HTTPBearer)`); a cache of made functions, a module constant as a switch, or a singleton `__new__`.

On a route that is for review, PY-AUTHZ-004 (a guard that never denies) is not reported when the guard has two candidate files or the route has the name of its dependency; the route itself is still reported as AUTH-001.

Each of the following errs on the unsafe side. A scan note on every Flask, FastAPI and Django project repeats them, except the
flask-restful one and the GraphQL one, which has its own note.

- Flask, FastAPI and Django: where a folder above the importing file holds a module, a second file of that name in another folder of the run-time import path (`PYTHONPATH`, `sys.path`, the folder the app is started from) is not looked for, so a route may be shown as protected when it is not.
- Flask, FastAPI and Django: a check replaced by `setattr` or `__dict__`, or by assigning to a library's attribute (`flask_login.login_required = ...`), is read as written, so a route may be shown as protected when it is not.
- Flask, FastAPI and Django: a name bound in a class body and used as a decorator in that class is read as the module's, so a route may be shown as protected when it is not.
- Flask, FastAPI and Django: in a login decorator, a library call that is given the checked wrapper first (`return some_library(wrapper)`), or a library decorator on the wrapper, is taken to hand that wrapper on, so a route may be shown as protected when it is not.
- Flask, FastAPI and Django: a login decorator whose wrapper is swapped later (`nonlocal wrapper` in an inner function, `wrapper.__code__ = ...`, a metaclass `__call__`), or whose wrapper runs the view before it checks, is read as written, so a route may be shown as protected when it is not.
- Flask, FastAPI and Django: in a login decorator or a dependency factory, an object made with `object.__new__` of another class, a project object named like a known library (`wrapt`), and a name bound by a `match` pattern are read as written, so a route may be shown as protected when it is not.
- FastAPI: a dependency factory passed without being called (`Depends(require)`), or called inside a dependency's own body or a middleware (`require('x')(user)`), is read by the function in it that checks, also when it can hand back a do-nothing function, so a route may be shown as protected when it is not.
- FastAPI: a dependency factory that can hand back what a library call makes of its checked function (`return toolkit.off(dep)`), and a dependency that yields before it checks, are read as checking, so a route may be shown as protected when it is not.
- FastAPI: a class with a `__call__` that checks, passed without being called (`Depends(Checker)`), is read by that `__call__`, which does not run, so a route may be shown as protected when it is not.
- Flask, FastAPI and Django: in a decorator, dependency or helper, a check that is defined but never called, or that compares with the wrong value (`== 0` for a missing user), counts as a check.
- Flask, FastAPI and Django: a denial in a `match` case, a comprehension or generator, an `async def` called without `await`, a function under a decorator that swallows, or an `except*` block is read as one that runs, so a route may be shown as protected when it is not.
- Flask, FastAPI and Django: `max` or `min` of a list option and a default is taken for a read, though it can hand back the list itself, so a change made through it is not seen.
- Flask, FastAPI and Django: in a hook or middleware, a check in a helper that loops over an empty list counts as a check.
- Flask, FastAPI and Django: helpers that call each other can be read as denying when one of them returns without a check.
- Flask, FastAPI and Django: in a `before_request` hook or middleware, options changed in place before the test, a user replaced by a constant (`if user is None: user = "anon"`), a check skipped for a request header, and a check defined inside a helper and never called are not all seen, so a route may be shown as protected when it is not.
- Flask, FastAPI and Django: an app object bound twice in the same words (`app = Flask(__name__)`, a hook, then `app = Flask(__name__)` again) is read as one app, so a route may be shown as protected when it is not.
- Flask, FastAPI and Django: an ownership helper that matches two files only by the ending of its path gives no finding at all, not even a review.
- Flask: flask-restful `method_decorators = {'get': [...]}` is read as covering `get`; a HEAD request looks up `head`, so it runs `get` without the list (the body is not sent).
- Flask, FastAPI and Django: a match on the user's organization, team or tenant counts as ownership. The check stops there: a route that lets one member open a colleague's private record of the same organization is not reported.
- GraphQL, any framework: resolvers and mutations are not listed as routes, and the scanner does not check whether they verify login or ownership. A scan note says so when a file that is not a test imports a known GraphQL library (graphene, Strawberry, Ariadne, Tartiflette, graphql-core or their framework packages); with another library nothing is said.

Configuration model

- Config written through a class-body alias, `importlib`, `__dict__` or `globals()` from another module, `type(self)` / `__init_subclass__`, or attribute mutation on a module-level container is not all followed.
- A project wrapper not named `*Middleware`, and a registrar that is named `*Middleware`, are read by the name.
- Instance config built by `dataclass(**args)`, `self.__dict__` or `__setattr__`, config names reached through two project functions, a key chosen by a call result, and `.debug` set on a registry or `importlib` app are not read.
- Project config files reached through a computed path keep the earlier values (the app is marked incomplete).
- An environment default used as a config dictionary key or a parameter default does not mark the app incomplete.
- A dev-named `local_settings` missing from the repository keeps the values read; a deployment file can override them.
- Deployment config sources (files, environment) keep known values; `.env` files are never read.
- `os.environ["A"] or True` reads as an environment value.
- An inline `config[getenv(...) or 'default']` selects one class while the factory form joins them; `partial(project_function, current_app.config)` counts as a library call.
- A factory referenced by a string (`FLASK_APP=pkg:create_app`) is not treated as a caller; a config dictionary changed by a library function it is passed to counts as only read; a library call whose result is the config is not followed.
- A test file named `tests.py` that uses a factory as a value still counts as a caller; an `__init__.py` holding only `exec` gets no settings view; oversized repository config files are skipped.
- A settings value changed through an alias of its container (`W = [H]; H.append("*")`), or `remove("*")` beside an environment element, can read as safe.
- `import base; base.M.append(x)` before `from base import *` leaves the list unchanged.
- `cfg = app.config; cfg |= ...`, config written by a helper and `current_app.config |=` are not read.
- HSTS values from 1 to 60 seconds, `-1` upload sizes, a `SecurityMiddleware` subclass under another name, settings missing while `DEBUG = True`, and structlog or `basicConfig` with `LOGGING_CONFIG = None` are not judged precisely.
- CORS regexes `(.*)?example\.com` and `.*\.com$` read as limited.
- Talisman set up in a function nobody calls still clears the cookie flags; `ssid` and `usersid` cookies are not treated as session cookies.
- Environment names set in a Dockerfile, compose file or `.env` are not considered; `ENV == 'development'` with no default is treated as a dev guard.

Object, property and function level authorization

- The user read from a request header by a `before_request` hook into `g.user` counts as the user.
- A verifier-named external call clears the request taint; a verifier counts whatever key or algorithm it is given; a header named `token` with no verifier is skipped.
- `request.auth`, `jwt` current user helpers, `Security`, `get_list_or_404` and `find_by_id` style loads are not all sources.
- `or_(owner == user, public == True)` and `filter(region=user.region)` count as limited to the user; `owner__in=[request.user, None]` counts as owned.
- A plain `begins_with(sub)` condition counts as limited; `sub` in a non-key `Key` attribute or in an SQL comment reads as scoping.
- Functions under the route decorators of Powertools' event handler (`@app.get(...)` of an `APIGatewayRestResolver`) are not read as handlers for whose data they reach, so a key the client chooses there gives no finding. A scan note says so.
- DynamoDB PartiQL statements, `scan` and paginators are not read as keyed access; in web routes neither are `query`, `put_item`, `update_item`, `delete_item`, batches and transactions.
- A DynamoDB key or item that a function changes without being given it (a module-level dict, a nested dict reached through a second name such as `c = event['requestContext']; c['authorizer'].update(body)`) is not followed. A method called on what another method returns (`Rec(sub).apply(body).save()`) is not followed at all, so a DynamoDB call inside it is not checked. What an object keeps is not always followed when its own method sends it: a field set from the client by the constructor or from outside (`o.owner = body['u']` then `o.save()`), or by a chain (`r = Rec(sub).apply(body)` then `r.save()`). Neither is a model made from a loaded row and changed (`o = Order(**row); o.owner = body['u']`, `o.model_copy(update=body)`, then `put_item(Item=o.model_dump())`). Library code that kept the request and is given only the item (`app.apply(item)`) is not seen.
- A tenant or account claim beside a client value in a column that does not name a person (`sk`, `member`, `participant_id`, a composite such as `f'ITEM#{id}'`) is clean, as is a check of the loaded object's tenant on a client-chosen user's key.
- Library code given only a key or item is trusted not to write client data into it; an absolute import the project does not have is taken for a library.
- A loaded row written back with a key attribute of an ordinary name (`name`, `slug`) replaced is clean when neither a table definition nor the loading `Key` shows the key names.
- A batch or transaction call that no handler reaches is neither checked nor listed.
- Without readable key names, a `pk` holding the user is trusted to be the partition key, an owner-named column is trusted to hold the owner, and a `put_item` with no client-chosen attribute that looks like a key (`{'tenant': ..., 'user_id': sub}`) is clean.
- A DynamoDB table declared by CDK, in a console or by a module without `hash_key` is not seen, so a declaration read elsewhere speaks for it; a template under `examples/` counts as one. An environment variable changed through an alias of `os.environ`, by `load_dotenv(override=True)`, in CDK `environment=` or in a template without `AWS::` text is not seen.
- Beside a key passed to a function as a parameter, a `ConditionExpression` is read as a real check.
- An environment variable is resolved from Lambda definitions in Terraform and templates: a service that gets the same name from somewhere else (a container definition, a shell) is assumed to get the same table.
- A self-referencing foreign key (`Order.objects.get(pk=item_id, order=order_id)`) is credited; a key overwritten through an alias after `pk=sub` is not seen.
- An intermediate name (`shop = order.shop`) is still treated as owned; `.get()` and `.filter_by()` on a relation of a loaded object are not load sites.
- An unguarded `.first()` parent used as `order=order` is credited.
- A route with a reset-token or e-mail key and no authentication is not reported as PY-AUTHZ-001.
- A role compared with any constant counts as a role gate (`role != "user"`); `is_user` swapped in with a lambda is not seen.
- A writing view whose only write is in code that is not followed and takes no request data can be silent; methods on objects with no known model are not followed.
- A helper's first non-`self` parameter is treated as the request.
- `roles` is not a sensitive field name in responses; a role decorator that admits ordinary users (`roles_accepted('user')`) or a `Security` scope lowers PY-AUTHZ-001 to REVIEW.
- `pk` alone is not an id-like name for the IDOR-001 fallback.

CSRF

- Partial `validate_on_submit` gating, comprehension exemptions in `urls.py`, Flask-JWT-Extended with cookie CSRF off and `MIDDLEWARE_CLASSES` projects are not all judged.
- `get_user(request._request)` in a DRF authentication class is not seen as a cookie read.

Secrets, crypto, sessions

- `api.fetch(url, verify=False)` on non-HTTP-verb methods, `ssl.SSLContext()` defaults, `paramiko.RSAKey.generate(1024)` and a bare `key` name are not flagged.
- A digest inside a class with a checksum-like name is lowered; wrappers more than one level deep, lambda callers and `hmac.new(...)` of constants used as a key are not followed; `pin` is not a security name.
- A token built by `random.choice` over a constant table or a query result in an unnamed function is not flagged.
- `password_hash = md5(password) + md5(token)` reports only PY-SESS-002; the token's PY-CRY-001 is hidden.
- PY-SESS-004 looks only at login, signin and similar handler names (not store helpers, OAuth `authorize` or `LoginView.post`); a class-level or annotated JWT codec is missed.
- An SQL or HTTP password compared through a `pw_dir`-like name matches `pw`; `Config.PASSPHRASE`-style class attributes are skipped; `except*` blocks are not walked.
- A call-site JWT options variable does not override the constructor's.
- A comparison with a short lowercase word is not reported by PY-SESS-005.

Errors and logging

- `return` in `finally`, a DRF `EXCEPTION_HANDLER` and whole `request.args` in logs are not checked.
- A `before_request` hook with `except: return None`, a JWT middleware that logs and continues, and `require_token()` falling off the end are not fail-open findings.
- A deny-named function without an auth word (`is_port_blocked`-like) is at most REVIEW; plain states such as `is_file_locked` are clean; returning `0` or `None` for a deny check is not covered.
- `raise make_error()` is not counted as a failed login; logger method aliases and `for k, v in request.headers.items()` logging are missed; instance-method calls are not followed for PY-ERR-001.
- LMB-007 does not follow the event kept on an object (`self.event`), parts other than headers, body, requestContext and records (`queryStringParameters`), or records read in a comprehension. `get_logger().info(event)` is seen only where the logger has a name.
- LMB-012 does not follow exception text kept on `self` by one method and returned by another, or written by a helper into a reply it was handed. An uncalled function that returns `str(e)` for a parameter (not its own `except`) is clean.
- A function picked at run time (`getattr(mod, name)(event)`) is REVIEW only when it logs a parameter named `event`.
- LMB-007 absorbing PY-LOG-002 drops the secret's name from the text.

Resources and integrity

- A session passed to an unannotated parameter, `fetch = requests.get` or `getattr(requests, 'get')` is not an HTTP call.
- A plain-HTTP URL overridden only in a subclass and read by a base method is not seen.
- A JavaScript string containing `<!--` hides the rest of the template from the CDN check.
- `islice`, `range` and `fetchmany` with a client count, `pd.read_csv(compression='gzip')` and line iteration over gzip are not checked.
- `curl ... | python3` is not matched.
- Conditional or augmented regex flags (`re.X if env else 0`, `F |= re.X`) are read as one constant.
- Request-based rules see only values that flow from a route or Lambda handler; ReDoS on a literal pattern in other code is not reported.

Business flows and inventory

- A CAPTCHA checked after the password check still clears the flow.
- DRF `include_docs_urls` and `flask_swagger_ui` mounts are not covered.
- An admin protected by an OTP middleware that is not read is REVIEW, not clean; graphene-django GraphiQL is flagged only with `graphiql=True`.
- A handler named `post_*` reads as the HTTP verb, not a posting flow.

Routes and frameworks

- PEP 695 type parameter expressions are not walked.
- FastAPI `request.url` is not treated as a Host-header read, and CORS without credentials is not reported when route authentication is unknown.

### Known limits: what may be reported more than needed

- A login check inside a `try` whose handler may swallow it (see above), inside a project context manager the scan cannot read through, or inside a loop that may not run, is REVIEW; so is a list option handed to a helper.
- A check called with arguments is REVIEW when its login test rests on a setting: a helper or lookup that reads one, a comparison with a setting beside another test (`role and ...` is fine, `request.path == only and ...` is not), a role test beside a switch whose value is not a literal, both branches of a setting denying with nothing after them, and a hook or middleware whose helper a setting changes and whose soundness cannot be shown.
- A branch on `DEBUG` or a list edit that cannot be read makes the value unknown (REVIEW), including `if "test" in sys.argv` edits; nested `DEBUG=True` fallbacks are REVIEW low.
- One write that cannot be linked to an app can mark views or apps incomplete (REVIEW on missing settings).
- An explicit `None` environment default, a renamed `SecurityMiddleware` subclass (certain medium) and `LOGGING_CONFIG = None` with structlog (certain low) are reported.
- A project override of a mounted library URL leaves the mount reported.
- A readable environment default, or a dev class that a non-test caller passes to a factory, counts as what ships.
- `from ext import *` with `cors.init_app` is low, not high; a `csrf_token` cookie without `HttpOnly`, hand-written CORS headers in `after_request` and pydantic settings defaults are reported.
- Environment guards written with `.lower()`, `in ('dev', 'local')` or settings-class attributes are not recognised.
- `'debug_toolbar' in settings.INSTALLED_APPS` with a DEBUG-only append is reported.
- `form.validate()` and nested-method CSRF gates, an exempt view with a `SessionAuthentication` subclass overriding `authenticate`, and a token authentication class reading an unrelated cookie are reported.
- Ownership checks inside a `with` block, a parent check made after the child was loaded by the parent (reported as certain), and `uid != current_user.id` before `get(uid)` are not credited.
- `and_()`, a variable-separator `join`, attribute calls inside filter arguments, external scoping managers and `request.user.visible(qs)` give REVIEW.
- A route on an app object whose constructor is out of sight is listed by both Flask and FastAPI; duplicate findings are merged, but a Flask-only rule can still fire on a FastAPI route.
- After one permission class that allows every read, later loads in the same route can be rated REVIEW.
- A DynamoDB key built by a helper, or a spread that is not a readable dict after the user's column (in web routes also a second name for the dict), is REVIEW even when the server built it, if another part of the key is the client's.
- `repo.query(**body)` and tuple-unpacked keys give REVIEW; a `put_item` with no key entry, or with the user outside the key, is REVIEW.
- DRF `get_queryset` filtered by a request value gives two findings; `IsOwner | AllowAny` is REVIEW low; nested routes may report twice; routes past the analysis cap lose the user marks.
- Parameterised raw `SELECT` and attribute stores on non-model locals count as writes on function views under `users/` (REVIEW low).
- PY-ERR-001 gives REVIEW low for `detail=e.errors()`, a re-raised `HTTPException` detail or an upstream status code only.
- PY-LOG-002 matches by name suffix (`password_changed`, `token_limit`, `has_password`); `session['user_agent']` in a login function is REVIEW; a reset token derived from the password reads as a password hash.
- A constant key hashed in another function counts as constant; a token-named counter compared with an integer can be flagged; an option both in a `partial` and at its call is reported on both lines.
- `pyproject.toml` ranges that pip-compile has already pinned can still be
  reported by PY-SCA-002 and 005 when the compiled file is `requirements.lock` or
  under `requirements.d/` without `requirements` in its name (not read), when its
  name does not show that it pins what is installed (such as
  `requirements/lambda.txt`, even in a Lambda project, or two files like
  `requirements/web.txt` and `worker.txt`; see "Compiled files"), when it or a
  file it includes has an unpinned or unread line (such as `-e file:.`), or when
  the pin is only under a platform marker. Advisories are still also checked at
  the lowest version of the range (REVIEW).
- `169.254.169.254` is flagged as plain HTTP; an unanchored `(?:\s*;\s*[\w-]+=[^;]*)*` is reported as ReDoS.
- A CAPTCHA gate under `if request.method == SOME_CONSTANT` or an unresolved captcha-named gate is reported.

### Known limits: scan cost and analysis depth

- Cost grows quadratically with the number of app objects (about 11 s for 200), with one name loaded many times in a module, with loads times branches in one handler, with repeated string building (`url = url + x`), very large functions and very large class method lists.
- Very long call or attribute chains (about 500 links) may leave a function unanalyzed by taint, with a note.
- A symlink loop can fail the configuration model on Python 3.12 and older, with a rule-failure note.

## Dependencies (A03)

Dependencies are read from the files in the repository and compared with a
bundled, dated table. Nothing is installed, imported or fetched. **No finding
does not mean no vulnerable dependency**: the table is a selection of
high-impact advisories and is never updated at scan time. Run `--sca` or another
dependency scanner for full coverage.

### Files read

- Requirements and constraints files: `.txt` or `.in` with a name segment that
  starts with `requirements` or `constraints` (`dev-requirements.txt`,
  `requirements.in`), files in a `requirements/` directory, and what they
  include with `-r` and `-c`.
- `pyproject.toml`, `setup.py`, `setup.cfg`, `Pipfile`.
- Lockfiles: `Pipfile.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`.
- `pip.conf`, `pip.ini` and `uv.toml`, for package index settings only.

What cannot be read is reported (PY-SCA-001, REVIEW low, "Dependencies not
fully read"): for example a file over 2 MB or one that does not parse, a
missing, remote or outside-the-root include, a value built from a variable, an
archive or a local path that is not a project the scan reads, `pylock.toml`, `requirements.lock` and a
`requirements.d/*.txt` file that is not otherwise read, and a conda `environment.yml|yaml` that
lists dependencies. Files that are not read and not reported are in the limits.

### Which version is checked

- A locked version and an `==` pin are checked as written. An `==` pin is still
  checked beside a lockfile that has a fixed version.
- A range that the nearest lockfile (same directory or above) satisfies is
  checked at the locked version.
- Any other range is checked at the lowest version it allows (REVIEW). A
  constraints file narrows a range only for the files that include it.
- A requirement with no lower bound is not matched to any advisory at that
  range. The note counts it, and PY-SCA-002 lists it, unless something pins it.

### Compiled files

A `pyproject.toml`, `setup.py` or `setup.cfg` range is pinned (PY-SCA-002 and
005, and the note) by a requirements `.txt` in the same directory or in its
`requirements/` or `requirements.d/` subdirectory that pins everything it lists
and was read in full. A name it does not pin at a version the range allows is
still listed. A sibling or parent directory's file does not count.

Main dependencies come from one file, the one that pins most of them, and only
from a file whose name says it is the main one or says nothing:
`requirements.txt`, or `main`, `base`, `prod`, `production`, `default`,
`common`, `all`, `app` or the project's name (`requirements/base.txt`,
`requirements-prod.txt`), or else the only compiled file of the project. A file
named for a purpose (`test`, `tests`, `testing`, `ci`, `tox`, `nox`, `build`,
`typing`, `types`, `mypy`, `lint`, `docs`, `doc`, `dev`, `windows`, `win`,
`macos`, `linux`, `lambda`, `aws`, `bench`, `release`, `tools`) covers only the
extra of the same name. Optional dependencies may come from any other compiled
file. Names outside these lists are not understood: a lone `requirements/rtd.txt`
counts as the main file.

The file is not checked to be pip-compile's output: a hand-written pinned list
counts too, though it says nothing about transitive dependencies.

- A requirement under an environment marker is checked (REVIEW).
- A version that cannot be read lists every advisory of the package (REVIEW).
- A git, URL or path dependency cannot be checked. If the package has rows, a
  PY-SCA-001 names its advisories.

Severity follows the advisory, one level lower for development or build use.
Findings under `tests/`, `test/`, `examples/` or `fixtures/` are REVIEW low.

### Rules

| id | what |
|---|---|
| PY-SCA-001 | a version with an advisory in the table; also a dependency or file that could not be checked |
| PY-SCA-002 | no `==` pin, and no lockfile or compiled file that covers it |
| PY-SCA-003 | an extra, plain HTTP or unverified package index |
| PY-SCA-004 | a git reference or archive URL whose content can change |
| PY-SCA-005 | an application with neither a lockfile nor `--hash` entries |
| PY-SCA-006 | `setup.py` code that runs commands or requests at install; REVIEW low for `cmdclass`, `exec`/`eval` of text not written there, or a `setup.py` that does not parse |
| CONFIG-003 | a Python, Django, Flask or Werkzeug line past end of life (below) |

For a library, 002 and 005 are REVIEW low.

Descriptions show a URL as scheme and host only. The HTML report shows no source
lines for PY-SCA and CONFIG-003 findings, but **it is not redacted**: snippets of
other findings show source as written, except in Python files.

- In `setup.py`, a line is hidden when it may hold part of a URL with more than a
  scheme and host (a path, query or user, or a piece of a split URL), or a value
  that goes into one, followed by name within the file, also as `$NAME` or
  `${NAME}` in a shell string. Of a statement with no string or number in it,
  only lines with a comment are hidden. Every line is hidden when the file does
  not parse.
- In other Python files a line is hidden only when it shows a URL with a user
  name or password, also one split before its `@` on that line. A token in a URL
  path or query, a URL split over lines, and a value that goes into a URL through
  a variable can still show.
- In no file are these hidden: a token outside any URL, a URL built without its
  text in the file (from another module, or character by character), and the
  handler code shown on route and entry-point cards.

Treat the report as sensitive.

### The scan note

One per scan. With a dependency file it gives the date of the advisory table and
counts what was not checked: unread files, git, URL or path dependencies,
requirements with no lower bound, ranges checked only at the lowest version,
ranges checked only at a locked version that pip does not use, and dependencies
with no row. With Python code and no dependency file it says so. It also names
where the Python version is read from, and says when the end-of-life table is
more than a year old. The advisory table has no age warning: read its date.

### Adding an advisory or end-of-life row

Advisory (`checks/py/data/py_advisories.json`): copy every field from the
published record (`https://github.com/advisories/GHSA-...`, or the same record
from GitHub's advisory API), never from memory. A withdrawn or unclear record is
left out.

    {"package": "...", "ghsa": "...", "cve": "... or null",
     "url": "https://github.com/advisories/<ghsa>",
     "affected": ">=2.0,<2.5||<1.9", "fixed": ["2.5", "1.9"],
     "severity": "critical|high|moderate|low", "summary": "one line, own words"}

In `tests/test_py_sca_data.py`, add one `CASES` entry per affected release line
(a vulnerable and a patched version); a new package also goes in `PACKAGES`.
Then update `as_of`.

End of life (`checks/py/data/py_eol.json`): a row is
`{"line": "3.12", "eol": "2028-10-31", "source": "https://..."}` or, for "older
than this is unsupported", `{"below": "3.1", "source": "https://..."}`. The
source is the project's own statement; a month with no day means its last day;
for Django the date is the end of extended support. Update `as_of`, and the
expected values in `tests/test_py_eol.py`.

## End of life (CONFIG-003)

Python lines and Django, Flask and Werkzeug versions (chosen as above) are
compared with the bundled table, one finding per file and release line.

The Python version is read from Dockerfiles (the official `python` image, also
from ECR Public and `mirror.gcr.io`, and the AWS Lambda Python image),
`runtime.txt`, `.python-version`, `Pipfile` and `Pipfile.lock`,
`requires-python` / `python_requires` / Poetry `python`, and `Runtime:` /
`runtime:` lines in `template.yaml|yml` and `serverless.yml|yaml`. Lambda
runtimes are judged by Python's end-of-life dates, not AWS's deprecation dates.

- Pins, locks and runtime files are medium.
- A specifier such as `requires-python` is judged by the lines it allows: none
  supported is medium, a mix is REVIEW low at the lowest line, and one with no
  lower bound that allows a supported line is not reported.
- A dependency range checked at its lowest version, a marker, or a runtime that
  cannot be judged is REVIEW low. So is a template runtime reference in a file
  that mentions python.

Flask and Werkzeug follow the Pallets policy: only the newest feature release is
supported. **FastAPI and Starlette have no rows**: neither project states which
release lines are unsupported.

## Limits of the dependency and end-of-life checks

A clean result says nothing about the following.

- **Advisories outside the table**, including every package with no row. Run
  `--sca`.
- **Indirect dependencies without a lockfile.** Commit a lockfile, or run a
  scanner on the installed environment.
- **Other places dependencies are listed**: `tox.ini`, cibuildwheel settings,
  `noxfile.py`, `pixi.toml`, `pip install` in a Dockerfile or CI file, conda
  files under other names, requirements files under other names (`reqs.txt`) that
  nothing includes, and `requires=` in `setup()`. Move them into a file that is
  read, or check them by hand.
- **Skipped and linked directories** (`vendor`, `venv`, `dist`, `build`, `bin`,
  `target`, `node_modules` and the like; a linked directory other than
  `requirements/`). Scan them as their own target.
- **A range beside a lockfile that pip ignores.** A `requirements.txt` range that
  a Poetry, uv, PDM or Pipenv lock satisfies is checked only at the locked
  version, though `pip install -r` can take a newer one. Pin it with `==`.
- **Later versions in an unlocked range.** Only the lowest is checked: an
  advisory that starts higher is not found. Lock or pin.
- **No lower bound** (`django`, `flask<2`): no advisory is matched. Add a bound
  or a lockfile.
- **A float or date anywhere in `pyproject.toml` on Python 3.10** leaves the whole
  file unread (it is reported). Run the scan on Python 3.11 or newer.
- **A URL requirement with `@` in its path** can lose its package name: it is
  reported as unread, without that package's advisories.
- **Python versions set elsewhere**: templates under other names or in JSON, uv
  and other non-official images (`pypy`, SAM build images), CI matrices, CDK.
  Terraform is checked only by TF-LMB-001, which flags `python2.7` and
  `python3.0` to `3.8` -- not later end-of-life lines. Check these by hand.
- **A project with only runtime files** (a Dockerfile, `runtime.txt` or a
  template, with no `.py` file or dependency file) is not detected as Python.
- **FastAPI and Starlette end of life.** Check their versions by hand.
- **The next Flask or Werkzeug feature release**: the floor (`below`) is raised
  by hand in `py_eol.json` when 3.2 ships; until then 3.1 reads as supported.
- **Install-time code** other than `setup.py` (build backends and hooks), and
  calls made there through `getattr` or `importlib`.
- **Index settings outside the repository** (environment variables, a user's
  `pip.conf`).

## OWASP coverage by framework

How many catalog rules (`checks/py/catalog.py`) can fire for each framework in each OWASP Web 2025 and
API 2023 category. A count says a rule exists and fires on the test fixtures or generated projects, not that
a category is covered in depth: see the limits above. API tags on most rules appear only on code an API
reaches.

The aws_lambda column holds for the `aws_lambda` and `generic` results of a scan taken together. Both
appear in every scan of a Lambda project with no web framework (beside Flask, Django or FastAPI, that
framework takes the place of `generic`): dependencies, end of life and most code rules are listed
there. API9 for Lambda rests on the end-of-life runtime rule (CONFIG-003) alone.

<!-- py-coverage:start -->
| Category | flask | fastapi | django | aws_lambda |
|---|---|---|---|---|
| A01 Broken Access Control | 9 | 9 | 10 | 12 |
| A02 Security Misconfiguration | 9 | 7 | 11 | 3 |
| A03 Software Supply Chain Failures | 7 | 7 | 7 | 7 |
| A04 Cryptographic Failures | 7 | 7 | 7 | 8 |
| A05 Injection | 11 | 11 | 11 | 14 |
| A06 Insecure Design | 7 | 6 | 7 | 7 |
| A07 Authentication Failures | 10 | 9 | 9 | 11 |
| A08 Software or Data Integrity Failures | 7 | 7 | 7 | 9 |
| A09 Security Logging and Alerting Failures | 4 | 4 | 4 | 4 |
| A10 Mishandling of Exceptional Conditions | 4 | 3 | 4 | 3 |
| API1 Broken Object Level Authorization | 2 | 2 | 2 | 1 |
| API2 Broken Authentication | 11 | 10 | 10 | 11 |
| API3 Broken Object Property Level Authorization | 1 | 2 | 2 | 1 |
| API4 Unrestricted Resource Consumption | 5 | 4 | 5 | 5 |
| API5 Broken Function Level Authorization | 3 | 3 | 3 | 1 |
| API6 Unrestricted Access to Sensitive Business Flows | 1 | 1 | 1 | 1 |
| API7 Server Side Request Forgery | 1 | 1 | 1 | 2 |
| API8 Security Misconfiguration | 15 | 13 | 16 | 15 |
| API9 Improper Inventory Management | 4 | 4 | 5 | 1 |
| API10 Unsafe Consumption of APIs | 3 | 3 | 3 | 4 |
<!-- py-coverage:end -->

## What still needs a human

- **Ownership and business rules.** PY-AUTHZ-001 to -004 follow the loads and
  checks they can read (see Configuration and API rules). Whether a check
  matches the intended policy, and every REVIEW finding, needs a person.
  IDOR-001 stays as the fallback for an id parameter whose load is not visible.
- **Injection**: sinks are traced (see Taint) within the limits listed there:
  data stored and read back, dynamic dispatch and state on other objects are
  not followed, so a REVIEW finding or an absent one still needs a look at how
  the value is produced. Unparsed files get only the `REVIEW` pattern check.
- Where a Django route shows `methods_unknown`, verify the view's HTTP-method
  handling yourself.
