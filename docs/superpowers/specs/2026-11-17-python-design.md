# Python: full OWASP coverage per framework on a shared Python engine

## Intent

The README coverage table says the `python` family covers every Web 2025
category except A03 and every API 2023 category except API3, API6 and API9.
That is true only because the family is counted as a whole: of its 28 rules,
19 are the AWS Lambda scanner's `LMB-*` rules and 6 are the shared
`SECRET-*` scanner (reached only through Lambda). The Flask, FastAPI and
Django analyzers emit three rules between them: AUTH-001 (no auth decorator),
IDOR-001 (an id-like parameter exists) and CONFIG-001 (debug mode; FastAPI not
even that). None of the shared `checks/` modules for injection, SQL, XML,
deserialization, binding or validation are wired into Python.

So a Flask app with SQL built in an f-string, `pickle.loads` on a cookie, or
`yaml.load` on an upload scans clean on A02-A10 today. That is the false
"safe" this project exists to remove. Files that fail to parse are also
skipped silently (`parse_source` returns `None`), which is a second, quieter
false "safe".

The goal is that a scan of any Flask, FastAPI, Django or AWS Lambda
codebase can raise every OWASP Web 2025 category (A01-A10) and every API
2023 category (API1-API10), each finding tagged Web 2025 + Web 2021 + API
2023 like the rest of the scanner, enforced per framework by tests.

This is one of the per-language gap-filling projects (ASP.NET Core, Ruby, Go,
JavaScript, Java, Python, SQL), each brainstormed and planned on its own.

## Goals

- One shared Python analysis engine (`checks/py/`) used by all four Python
  analyzers: project model, import resolution and call graph, project-wide
  taint with function summaries, rule modules by family.
- Coverage counted **per framework**: Flask, FastAPI, Django (including
  Django REST Framework) and AWS Lambda each reach A01-A10 and API1-API10,
  enforced statically (rule catalog) and dynamically (synthetic fixture apps).
  For Lambda, API categories are required on API Gateway / function-URL
  handlers only.
- Accurate routes and three-state auth (protected with source / unprotected /
  unknown) for every framework, with global mechanisms understood.
- Offline A03 coverage: dependency hygiene rules plus a small, dated,
  bundled advisory set and end-of-life table. `--sca` (osv-scanner) stays the
  authoritative, opt-in path.
- The Lambda scanner moves onto the shared engine with its `LMB-*` ids,
  messages and Terraform correlation unchanged.
- No silent skips: unparseable files and analysis budget cut-offs are
  reported, and a regex fallback keeps the main sinks visible as REVIEW.
- Stdlib `ast` only; no new runtime dependency. Runs on Linux and Windows,
  Python 3.10+ (the scanner's `requires-python`).

## Non-goals

- Live vulnerability lookups in the default scan. Online SCA stays behind
  `--sca`.
- Other Python web frameworks as first-class route sources (Tornado,
  Pyramid, Sanic, aiohttp server, Starlette-only apps, Litestar, Quart).
  Their code still gets the framework-neutral rules (taint from upstream
  responses, crypto, deserialization, secrets, SCA), but no routes or auth.
  Quart and Starlette may be cheap follow-ups because they share Flask's and
  FastAPI's shapes; not in this project.
- GraphQL resolver analysis (Graphene, Strawberry, Ariadne) beyond the
  inventory rule for exposed introspection or GraphiQL.
- Celery tasks, management commands, notebooks and scripts as taint entry
  points (their code is still scanned by the non-taint rules).
- Type inference beyond what the taint solver needs (no mypy-style
  checking, no stub resolution for third-party packages).
- Python 2 semantics. Python 2 files are reported as unparsed and get the
  regex fallback only.

## Anti-goals (a failure even if it "works")

- **A false "safe".** A route reported as protected when it is not, a sink
  skipped because a call did not resolve, a file skipped because it did not
  parse, or a clean dependency result presented as "no vulnerable
  dependencies". Unknown is REVIEW, never clean. Noise is secondary.
- Two taint engines or two route models in the Python family that can
  disagree in one report.
- Regressing Lambda: every existing Lambda test (`tests/test_infra.py`,
  `tests/test_iac_context.py`) passes unchanged after the port.
- Coverage that exists only on paper: a category "covered" in the catalog
  that no fixture app can actually trigger.
- Anything in the repo naming a client, engagement, target app, local path or
  person. All fixtures are synthetic.

## Constraints

- Public repo: generic fixtures, tests, docs and commit messages only.
- Do not touch `checks/dnl/` or `languages/dotnet*` (ASP.NET Core work is in
  progress there).
- Rule ids must be quoted literals (the OWASP inventory reads source).
- Every rule id gets a `core/owasp_web.py` row; `tests/test_owasp_all_rules.py`
  and `tests/test_owasp_readme.py` stay green.
- Existing suite stays green; tests run in the venv.
- Prose in docs uses `--`, never em-dashes.

## Approaches

### Overall shape

1. **Shared engine under `checks/py/` (chosen).** Same pattern as
   `checks/dnl/`: one project model per scan, one taint solver, rule modules
   by family; the four analyzers in `languages/python/` stay thin (routes,
   auth, framework sources) and hand their routes to the engine.
2. Grow each analyzer independently. Simpler at first, but four copies of
   taint and sink logic that drift apart, which is the "two models can
   disagree" anti-goal.
3. Grow `checks/aws_lambda.py` into the engine in place. Saves a move, but
   the module is Lambda-shaped (handler signature, `event`, Terraform
   correlation) and would bend the web frameworks around it.

### Supply chain (A03)

- A. Hygiene rules only (pinning, indexes, hashes, VCS refs). Never stale, no
  CVEs.
- **B. Hygiene rules plus a small bundled advisory set and end-of-life table
  (chosen),** with a dated note on every scan pointing to `--sca`.
- C. osv-scanner as the Python A03 path. Accurate, but A03 then depends on an
  external binary and is a gap without it.

### Taint depth

- A. Lambda-style, per module, REVIEW for every non-literal sink. Real apps
  put queries in `services/`/`repositories/` modules, so most real sinks
  would be REVIEW noise or missed.
- **B. Project-wide with function summaries, `self.` attributes and
  templates, REVIEW fallback for anything unresolved (chosen).**
- C. Wrap Pysa / Semgrep / CodeQL. Strongest, but a heavy toolchain for a
  stdlib-only Python scanner, and needs a degraded mode of its own.

### Lambda

- A. Leave `checks/aws_lambda.py` alone. Two engines.
- **B. Port Lambda onto the engine, keep ids and tests, count it as a fourth
  framework in coverage (chosen).** API categories are required only for API
  Gateway / function-URL handlers, which the scanner already guesses from the
  event keys.
- C. Port but exclude Lambda from coverage.

The user picked 1, B, B, B.

## Design

### Packaging

- `checks/py/` (package; listed in `pyproject.toml` `packages` and
  `package-data` for `checks/py/data/*.json`):
  - `project.py` -- `PyProject`: files, parsed trees, module names, parse
    failures, import graph, symbol index, call graph. Built once per scan and
    cached (keyed by target path), shared by all four analyzers.
  - `parse.py` -- parsing and the degraded-mode fallback.
  - `routes_*.py` helpers where shared (method derivation, prefix joining);
    framework route discovery stays in `languages/python/*_analyzer.py`.
  - `auth.py` -- three-state auth model and the decorator / dependency /
    permission-class resolvers.
  - `taint.py`, `summaries.py`, `taint_tables.py` -- solver, function
    summaries, sources / sinks / sanitizers tables.
  - `templates.py` -- Jinja2 and Django template scanning.
  - Rule modules: `rules_taint.py`, `rules_xss.py`, `rules_config.py`,
    `rules_session.py`, `rules_crypto.py`, `rules_object.py`,
    `rules_errors.py`, `rules_logging.py`, `rules_resources.py`,
    `rules_flows.py`, `rules_inventory.py`, `rules_integrity.py`,
    `rules_sca.py`.
  - `catalog.py` -- every rule id the engine can emit and the frameworks it
    applies to (see Coverage).
  - `data/py_advisories.json`, `data/py_eol.json`.
- `languages/python/` keeps `flask`, `fastapi`, `django`, `aws_lambda`
  analyzers and the detector. `checks/aws_lambda.py` keeps its public
  functions (`is_lambda_source`, `is_handler`, `scan_project`) as thin
  wrappers so the detector and the Terraform correlation keep working; its
  taint code is replaced by the engine.
- The engine runs **once per scan**; each analyzer receives the findings that
  belong to its routes / handlers, and project-level findings (settings, SCA,
  unparsed files, file-level sinks outside any route) are emitted by exactly
  one analyzer (owner order: django, flask, fastapi, aws_lambda -- first
  detected wins) so they are not duplicated across report sections.

### Project model

- Every `.py` file under the target, minus the usual excludes
  (`core/fsutil.iter_files`), plus virtualenv folders (`venv`, `.venv`,
  `env`, `site-packages`, `__pypackages__`), `node_modules` and build
  outputs. Test files (`test_*.py`, `*_test.py`, `tests/`, `conftest.py`) are
  modeled for import resolution but get no findings except SECRET-*.
- Module names from the path relative to each source root. Source roots: the
  target, every folder holding a `pyproject.toml`/`setup.py`/`setup.cfg`, and
  `src/` layouts.
- Imports resolved: absolute, relative (`from . import x`, `from ..a import
  b`), aliases, package `__init__` re-exports, `import a.b as c`. Unresolved
  imports are third-party or stdlib and resolve by dotted name against the
  sink / source tables.
- Symbol index: module-level functions, classes (with bases, resolved where
  possible), methods, module-level assignments (for config and constants).

### Parsing and degraded mode

1. `ast.parse(text)`.
2. On `SyntaxError`, retry with `feature_version` set to the running
   interpreter's minor version and with the most common blockers removed
   only where safe (none by default; the builder may add a narrow rewrite for
   PEP 695 `type` statements if tests show it is cheap and exact).
3. Still failing: the file is **unparsed**. It gets regex line rules
   (`core/rulescan.LineRule`, comment-masked) for the main sinks, emitted
   under the real rule ids at `confidence="REVIEW"`: SQL strings built with
   f-strings / `%` / `+` / `.format` passed to `execute`, `pickle`/`marshal`/
   `dill` loads, `yaml.load` without a safe loader, `subprocess` with
   `shell=True` and `os.system`, `eval`/`exec`, `verify=False`,
   `DEBUG = True`, `render_template_string`, `mark_safe`/`Markup`, plus
   SECRET-*.
4. One note per scan lists unparsed files (count plus the first 20 paths) and
   the reason (Python 2 syntax, newer syntax than the interpreter, broken
   file).
5. Analysis budget: summary computation and taint solving have a function
   count and wall-clock budget (defaults left to the builder, overridable by
   environment variable). When cut off, the remaining functions are treated
   as unresolved (REVIEW fallback applies) and a note says which part was
   cut.

### Routes

Common: every route carries the handler's resolved definition (file, start,
end) so the report shows the code, `methods`, `auth` (three-state, below) and
`meta["api_surface"]`.

**Flask**
- Keep the current decorator, blueprint prefix and app-index logic.
- Add: `add_url_rule(rule, endpoint, view_func, methods=...)`;
  `MethodView`/`View` subclasses registered with `as_view` (methods from the
  defined `get`/`post`/... methods or `methods = [...]`); Flask-RESTful /
  flask-restx `Api.add_resource` and `@ns.route` (methods from `Resource`
  methods); flask-smorest `Blueprint.route` with `MethodView`; nested
  blueprints (`bp.register_blueprint(child)`) with prefixes chained.
- `api_surface`: true for RESTful/restx/smorest resources, or when the handler
  returns `jsonify`/a `dict`/`list`/`Response(..., mimetype="application/json")`;
  false when it returns `render_template`; absent when unknown.

**FastAPI**
- Keep decorators and `include_router` prefix chains.
- Add: `app.add_api_route`, `@app.api_route(methods=...)`, `@app.websocket`
  (listed, method `WS`), `app.mount(path, sub_app)` for FastAPI/Starlette
  sub-applications (prefix chained; `StaticFiles` mounts listed as static),
  router-level and decorator-level `dependencies=`.
- `api_surface`: true unless `response_class=HTMLResponse` or the handler
  returns `TemplateResponse`.

**Django / DRF**
- Keep the two-pass `urls.py` -> view resolution.
- Add: `include()` with prefixes (module string or list, nested, with
  `ROOT_URLCONF` as the root when found; unreachable `urls.py` files still
  scanned and their routes flagged as "not reached from ROOT_URLCONF");
  `re_path`/`url` patterns kept as written; DRF `DefaultRouter`/
  `SimpleRouter.register(prefix, ViewSet)` expanded into list/detail routes
  per action (`list`, `create`, `retrieve`, `update`, `partial_update`,
  `destroy`, plus `@action` methods with their `methods=` and `detail=`);
  `@api_view([...])`; generic views (`ListCreateAPIView` and friends) mapped
  to their methods.
- **Methods are derived**, replacing the hardcoded `["GET", "POST"]`: class
  views from the defined handler methods and `http_method_names`; function
  views from `@require_http_methods`/`@require_GET`/`@require_POST`/
  `@require_safe`, `@api_view`, or `request.method == "..."` branches; else
  `["GET", "POST", "PUT", "PATCH", "DELETE"]` marked "methods unknown" (so
  severity scoring errs high, not low).
- `api_surface`: true for DRF views/viewsets/`@api_view`, or handlers
  returning `JsonResponse`; false for `render`/`TemplateResponse`; absent when
  unknown.

**AWS Lambda**
- Handlers stay Entry Points (kind `LambdaHandler`) with the trigger guess.
  API Gateway / function-URL handlers count as API surface; S3 / SQS / SNS /
  EventBridge handlers do not.

### Auth (three-state)

Each route resolves to **protected** (with the source: decorator, mixin,
permission class, dependency, global hook, middleware, settings default),
**unprotected**, or **unknown** (with what could not be resolved).
Unprotected and unknown both get AUTH-001; unknown at `confidence="REVIEW"`
with the note. AUTH-001 keeps honouring `--allow-path`. Explicitly public
markers (`AllowAny`, `@login_not_required`, `@public`-style decorators the
project defines, `include_in_schema` is not one) set `explicit_access` and
are not flagged.

Decorators, dependencies and permission classes are **resolved to their
definition** through the call graph:
- Protects: the body (or a callee) conditionally raises/aborts with 401/403
  (`abort(401|403)`, `raise HTTPException(status_code=401|403)`,
  `PermissionDenied`, `NotAuthenticated`), redirects to a login view, or
  returns a 401/403 response, on a branch depending on the request, session,
  token or user.
- Never denies (PY-AUTHZ-004): resolved, but no deny path (for example a
  FastAPI dependency that returns `Optional[User]` and `None` on failure, a DRF
  permission class whose `has_permission` returns `True` unconditionally, a
  decorator that only logs).
- Known library names (the current `KNOWN_AUTH_INDICATORS` sets, extended
  with flask-login, flask-jwt-extended, flask-httpauth, flask-security,
  fastapi-users, DRF and django-guardian names) count as protecting without
  resolution.
- Anything else unresolved: unknown.

Per framework:
- **Flask:** route decorators; `MethodView.decorators`; Flask-RESTful
  `method_decorators`; `before_request` on the app (global) or on a blueprint
  (that blueprint only) when it protects as above; exemption logic in a global
  hook (`if request.endpoint in PUBLIC`, `request.path.startswith(...)`)
  marks the matched endpoints unprotected when the list is literal, unknown
  otherwise. `login_manager` setup alone protects nothing.
- **FastAPI:** `Depends`/`Security` in parameters, decorator `dependencies=`,
  router and `include_router(..., dependencies=...)`, app `dependencies=`;
  middleware (`BaseHTTPMiddleware.dispatch`, pure ASGI middleware) that
  protects, with path exemptions handled as for Flask.
- **Django:** view decorators, `method_decorator` on `dispatch` or the class,
  mixins, wrapping in `urls.py` (`login_required(view)`), DRF
  `permission_classes`/`authentication_classes` and
  `REST_FRAMEWORK["DEFAULT_PERMISSION_CLASSES"]` (`AllowAny` default =
  unprotected; missing key = DRF default `AllowAny`), Django 5.1
  `LoginRequiredMiddleware` with `login_not_required`, project middleware
  that protects.
- **Lambda:** auth lives in API Gateway / function-URL config; no AUTH-001
  from code. When Terraform correlation (LMB-019) shows a public trigger
  without an authorizer, that existing finding stands.

Auth configured only in a dev-only settings module or config class (below)
counts as absent.

### Environments

As in the ASP.NET Core design: when the environment cannot be determined
(the usual case), rules assume production. Dev/test-only code is not flagged
for misconfiguration:
- Django settings modules named `dev`, `development`, `local`, `test`,
  `testing` (`settings/dev.py`, `settings_local.py`), and code under
  `if settings.DEBUG:`.
- Flask config classes named `*Dev*`, `*Development*`, `*Test*`, `*Testing*`,
  `*Local*`, and `if app.debug:` / `app.config["ENV"] == "development"` guards.
- `os.environ.get("X", default)` and `os.getenv`: **the default is what
  ships when the variable is unset**, so `DEBUG = os.environ.get("DEBUG",
  "True")` is flagged; `os.environ["X"]` (no default) is not.
Secrets in dev-only files are still reported one severity lower when they
look real (not placeholders like `changeme`, `xxx`, `dev-secret`).

### Taint

**Sources** (`taint_tables.py`), all `kind="request"` unless noted:
- Flask: `request.args`, `.form`, `.values`, `.json`, `.get_json()`, `.data`,
  `.get_data()`, `.files` (including `FileStorage.filename`), `.headers`,
  `.cookies`, `.view_args`, `.path`, `.full_path`, `.url`, `.host`,
  `.environ`; route parameters (converters `int`, `float`, `uuid` are typed
  and sanitize string sinks, `path` and `string` do not); `session` values
  are not sources.
- FastAPI: every handler parameter except those with `Depends`/`Security`
  defaults and framework types (`Request`, `WebSocket`, `BackgroundTasks`,
  `Response`); `Query`/`Path`/`Body`/`Header`/`Cookie`/`Form`/`File`/
  `UploadFile` (including `.filename`); Pydantic model parameters taint every
  field, with field types narrowing (`int`, `float`, `bool`, `UUID`, `Enum`,
  `Literal`, `conint` sanitize string sinks; `str`, `Any`, `dict`, `Json` do
  not); `Request.query_params`, `.path_params`, `.headers`, `.cookies`,
  `.json()`, `.form()`, `.body()`.
- Django/DRF: `request.GET`, `.POST`, `.body`, `.FILES`, `.COOKIES`, `.META`,
  `.headers`, `.path`, `.get_full_path()`, URL kwargs (typed by converter:
  `int`, `uuid`, `slug` sanitize, `str`, `path` do not); DRF `request.data`,
  `.query_params`, `serializer.validated_data` and `form.cleaned_data` (typed
  by declared field where resolvable), `self.kwargs`, `self.request` in class
  views.
- Lambda: the `event` parameter (unchanged semantics from today).
- `kind="upstream"`: responses of outbound HTTP calls (`requests`, `httpx`,
  `urllib`, `aiohttp`: `.json()`, `.text`, `.content`, `.read()`), for
  PY-CONSUME-001.

**Propagation:** assignments (including augmented, annotated, walrus,
unpacking), containers (a container holding taint is tainted; element-level
precision is not required), subscripts and `.get()`, string building
(f-strings, `%`, `.format`, `+`, `join`, `replace`, slicing, `strip`, case
changes), comprehensions, `for`/`with` targets, `self.<attr>` stores and loads
within a class (class-based views and service classes), `await` and
decorators transparent, return values via summaries.

**Interprocedural:** function summaries computed over the call graph
(bottom-up, fixpoint, recursion bounded): which parameters flow to the
return value, which reach which sink (with the sink's rule and argument), and
which reach `self` attributes. Calls resolve through imports, `self.method`,
`super()`, `ClassName.method`, instances constructed in the same function
(`svc = UserService(db); svc.find(x)`) and FastAPI `Depends(ServiceClass)`.
**Unresolved calls are conservative:** a tainted argument taints the return
value, and if the dotted name matches a sink table entry, the sink check
runs.

**Sinks and sanitizers** (rule ids in the catalog below):
- SQL (SQLI-001): DB-API `cursor.execute`/`executemany` where taint reaches
  the query string (taint only in the params argument is safe); Django
  `.raw()`, `.extra()`, `RawSQL`, `connection.cursor()`; SQLAlchemy `text()`,
  `session.execute(str)`, `engine.execute`, `exec_driver_sql`,
  `literal_column`; dynamic `order_by` / `extra(order_by=)` with a taint
  string (SORT-001). Bound parameters and ORM query methods are safe.
- Command (CMD-001): `os.system`, `os.popen`, `subprocess.*` with
  `shell=True` or a taint string as the program, `os.exec*`/`spawn*`.
  `shlex.quote` sanitizes; list arguments with a literal program are safe
  except for known argument-injection programs (left to the builder's table).
- Code (PY-INJ-001): `eval`, `exec`, `compile`, `importlib.import_module` /
  `__import__` with taint.
- SSTI (PY-SSTI-001): `render_template_string`, `jinja2.Template(...)`,
  `Environment.from_string`, Django `Template(...)` with taint in the
  template source.
- XSS (PY-XSS-001..003): see Templates.
- Path (PATH-001): `open`, `io.open`, `os.*`/`shutil.*` file ops, `Path(...)`,
  `send_file`, `FileResponse`, `zipfile`/`tarfile` `extract`/`extractall`
  (zip slip, also with untainted archives from uploads). Sanitizers:
  `secure_filename`, `os.path.basename`, `werkzeug.utils.safe_join`,
  `send_from_directory`, `realpath`/`resolve` followed by a `startswith`/
  `is_relative_to` check on the same value.
- Redirect (REDIRECT-001): `redirect`, `HttpResponseRedirect`,
  `RedirectResponse`, `Response(..., headers={"Location": ...})`. Sanitizers:
  `url_has_allowed_host_and_scheme`, `is_safe_url`, a `urlparse(...).netloc`
  comparison, a literal-prefix check that includes the host.
- SSRF (SSRF-001): `requests`/`httpx`/`urllib`/`aiohttp`/`urllib3` URLs,
  `boto3` endpoint URLs. A literal scheme+host prefix sanitizes.
- Deserialization (DESER-001): `pickle`/`cPickle`/`dill`/`marshal`/`shelve`/
  `jsonpickle`, `yaml.load`/`unsafe_load`/`full_load` without `SafeLoader`,
  `numpy.load(allow_pickle=True)`, `torch.load` without `weights_only=True`.
  Untainted but non-literal input: REVIEW.
- XML (XML-001): `lxml` parsers with `resolve_entities=True` (the default) or
  `no_network=False`, `xml.dom.minidom`/`xml.sax`/`xml.etree` on taint when
  `defusedxml` is not used.
- NoSQL (PY-INJ-002): `pymongo`/`motor` `find`/`update`/`delete` with a dict
  built from request data (operator injection), `$where` with taint.
- LDAP (PY-INJ-003): `ldap`/`ldap3` search filters with taint (escape
  functions sanitize).
- XPath (PY-INJ-004): `lxml` `xpath()` with a taint string.
- Logging (PY-LOG-001): taint in a log message built by f-string / `%` /
  `+` (logging's lazy `%s` arguments are safe).
- ReDoS (PY-RES-004): `re.compile`/`re.match`/... with a taint pattern.
- Mass assignment (MASS-001): see Object and property level.
- Upstream (PY-CONSUME-001): `kind="upstream"` taint reaching SQL, command,
  code, path, redirect, deserialization or template sinks.

**REVIEW fallback:** a sink whose argument is non-literal, not tainted, and
not provably constant (for example built from a parameter of a function
with no resolved callers, or an unresolved call) is reported at lower
severity with `confidence="REVIEW"`, as Lambda does today. A literal-only
argument is clean.

### Templates (A05 XSS)

- Template files: `.html`, `.htm`, `.jinja`, `.jinja2`, `.j2`, `.djhtml`
  under `templates/` folders or Flask / Jinja2Templates / Django
  `TEMPLATES[...]["DIRS"]`.
- Linking: `render_template("x.html", name=value)`,
  `Jinja2Templates.TemplateResponse("x.html", {...})`, Django `render(request,
  "x.html", {...})`/`TemplateResponse` pass per-variable taint into the
  template; `{% include %}`/`{% extends %}` followed by name.
- PY-XSS-001: a tainted variable rendered with `|safe`, inside
  `{% autoescape false %}`/`{% autoescape off %}`, wrapped in `Markup(...)` or
  `mark_safe(...)` in code, or in a `href`/`src`/`on*` attribute or `<script>`
  block (escaping does not prevent `javascript:` URLs or JS context
  injection). `|safe` on an untainted or unresolved variable is REVIEW.
- PY-XSS-002: autoescape disabled -- `jinja2.Environment()` created without
  `autoescape=True`/`select_autoescape` (Flask's own environment is safe),
  Django `TEMPLATES` `OPTIONS["autoescape"] = False`.
- PY-XSS-003: HTML built from taint and returned directly: `make_response`/
  `Response`/`HttpResponse`/`HTMLResponse` with a taint string and an HTML or
  default content type. `format_html` and `escape` sanitize.

### Object and property level (API1, API3, API5)

- **PY-AUTHZ-001 (BOLA, API1):** a route parameter or request value used to
  load an object (`Model.objects.get(pk=...)`, `get_object_or_404`,
  `.filter(id=...)`, SQLAlchemy `session.get`/`query.get`/`filter_by(id=...)`,
  repository `get_*_by_id`) with no comparison against the current user on the
  path (`request.user`, `current_user`, `g.user`, the auth dependency's
  return value, owner filters like `.filter(owner=request.user)`, DRF
  `get_queryset` filtering by user, `has_object_permission`). IDOR-001 stays as
  the REVIEW-level fallback when an id-like parameter exists but the load is
  not visible to the engine; a route where the engine sees an ownership check
  gets neither.
- **MASS-001 (API3, over-posting):** `Model(**data)`, `Model.objects.create(
  **data)`, `.update(**data)`, `for k, v in data.items(): setattr(obj, k, v)`,
  `obj.__dict__.update(data)` with request data; DRF `ModelSerializer` with
  `fields = "__all__"` or `exclude` on a writable route; sensitive-looking
  model fields (`is_admin`, `is_staff`, `is_superuser`, `role*`, `permission*`,
  `owner*`, `balance`, `price`, `verified`) writable through a serializer or
  `ModelForm` (`fields = "__all__"`, or listed and not `read_only`); Pydantic
  models with `extra="allow"` (or `Config.extra = "allow"`) passed into ORM
  constructors.
- **PY-AUTHZ-002 (API3, excessive exposure):** a FastAPI route with no
  `response_model` returning an ORM object or Pydantic model that has
  sensitive-looking fields (`password*`, `*_hash`, `*token*`, `*secret*`,
  `is_admin`, `role*`, `ssn`, `api_key`); `jsonify(obj.__dict__)`,
  `model_to_dict(obj)` or `serializers.serialize` of such models; DRF
  serializers exposing such fields readable.
- **PY-AUTHZ-003 (API5, function level):** admin-looking routes (path or name
  containing `admin`, `manage`, `internal`, `staff`, or destructive verbs on
  user/role/permission resources) protected only by authentication (no role,
  staff, superuser, permission or scope check on the path). REVIEW.
- **PY-AUTHZ-004 (API5):** an auth decorator, dependency, permission class or
  hook that never denies (above).
- **AUTH-001:** missing or unknown auth (above).

### Configuration (A02, API8)

Read from Django settings modules (`DJANGO_SETTINGS_MODULE` in `manage.py`/
`wsgi.py`/`asgi.py` when literal, else every `settings*.py` and
`settings/*.py`, with `from .base import *` chains followed), Flask config
(`app.config[...]`, `.update()`, `from_object` classes, `from_mapping`;
`from_pyfile`/`from_envvar`/`from_prefixed_env` are noted as unreadable), and
FastAPI / Starlette constructor arguments and `add_middleware` calls.

- CONFIG-001 debug: Django `DEBUG = True`, Flask `debug=True`/`DEBUG`,
  `app.run(debug=True)`, FastAPI/Starlette `debug=True`, Werkzeug
  `use_debugger`/`DebuggedApplication`, env defaults as above.
- CONFIG-002 CORS: flask-cors `origins="*"` / `CORS(app)` with
  `supports_credentials=True`, FastAPI `CORSMiddleware` `allow_origins=["*"]`
  or `allow_origin_regex=".*"` with `allow_credentials=True` (high) or without
  (low on authenticated APIs), django-cors-headers `CORS_ALLOW_ALL_ORIGINS`/
  `CORS_ORIGIN_ALLOW_ALL` / permissive regexes.
- PY-CFG-001 host header: `ALLOWED_HOSTS = ["*"]` outside dev, FastAPI with no
  `TrustedHostMiddleware` when absolute URLs are built from `request.base_url`/
  `url_for(_external=True)` for password-reset links (REVIEW).
- PY-CFG-002 transport: `SECURE_SSL_REDIRECT = False` / missing,
  `SECURE_HSTS_SECONDS` 0 or missing, `SECURE_PROXY_SSL_HEADER` set without a
  proxy, Talisman `force_https=False`, Werkzeug `ProxyFix` trusting more hops
  than configured proxies (REVIEW).
- PY-CFG-003 security middleware: Django `SecurityMiddleware`,
  `CsrfViewMiddleware`, `XFrameOptionsMiddleware`,
  `AuthenticationMiddleware` removed, or `SecurityMiddleware` not first.
- PY-CFG-004 security headers off: `X_FRAME_OPTIONS = "ALLOW..."`,
  `SECURE_CONTENT_TYPE_NOSNIFF = False`, `SECURE_REFERRER_POLICY` unsafe,
  Talisman `content_security_policy=None` (low).
- AUTH-003 CSRF: Django `@csrf_exempt` on a mutating view with session auth,
  `CsrfViewMiddleware` removed (also PY-CFG-003), `CSRF_COOKIE_HTTPONLY`
  irrelevant (not flagged); Flask apps using cookie sessions with HTML form
  POST routes and no `CSRFProtect`/`FlaskForm` (Flask-WTF) on them;
  `WTF_CSRF_ENABLED = False`; DRF `SessionAuthentication` subclass that
  disables `enforce_csrf`.

### Sessions, authentication, crypto (A07, A04, API2)

- AUTH-006 cookies: Django `SESSION_COOKIE_SECURE`/`CSRF_COOKIE_SECURE` False
  or missing, `SESSION_COOKIE_HTTPONLY = False`, `SESSION_COOKIE_SAMESITE =
  None`; Flask `SESSION_COOKIE_SECURE`/`HTTPONLY`/`SAMESITE`; `set_cookie`
  without `secure`/`httponly` for session-like or token-like cookie names.
- PY-SESS-001 JWT verification off: PyJWT `decode` with
  `options={"verify_signature": False}`, `verify=False` (old API), algorithms
  including `none` or taken from the token header, missing `algorithms=`;
  python-jose / authlib equivalents; `verify_exp: False`/`verify_aud: False`.
- PY-SESS-002 weak password storage: passwords hashed with `md5`/`sha1`/
  `sha256` (unsalted, fast) instead of a password hasher; Django
  `PASSWORD_HASHERS` led by `MD5PasswordHasher`/`UnsaltedSHA1...`;
  `AUTH_PASSWORD_VALIDATORS = []` (low).
- PY-SESS-003 session lifetime: `PERMANENT_SESSION_LIFETIME`/
  `SESSION_COOKIE_AGE` over 30 days, `SESSION_EXPIRE_AT_BROWSER_CLOSE`
  irrelevant; JWTs encoded with no `exp` claim.
- PY-SESS-004 session fixation: hand-written login that sets
  `session["user_id"]` without `session.clear()`/regeneration (Flask; Django
  `login()` rotates, so not flagged). REVIEW.
- PY-SESS-005 timing-unsafe comparison of secrets, tokens, HMACs or API keys
  with `==` instead of `hmac.compare_digest`/`secrets.compare_digest`.
- SECRET-001..006: the shared secret scanner runs on every Python file (today
  only on Lambda). Django `SECRET_KEY` / Flask `SECRET_KEY` literals that are
  not placeholders are SECRET-001-family findings.
- PY-CRY-001 weak hash for security use (md5/sha1 for tokens, signatures,
  integrity); PY-CRY-002 `random` for tokens, OTPs, reset codes, session ids
  (as LMB-010); PY-CRY-003 weak ciphers or modes (DES, 3DES, RC4, Blowfish,
  ECB) in `cryptography`/`pycryptodome`; PY-CRY-004 static key or IV; PY-CRY-005
  RSA under 2048 bits, PKCS#1 v1.5 encryption padding; PY-CRY-006 TLS
  verification off (`verify=False`, `ssl._create_unverified_context`,
  `CERT_NONE`, `check_hostname = False`).

### Integrity (A08)

- DESER-001 and XML-001 as above.
- PY-INT-001 CDN `<script>`/`<link>` in templates without `integrity=`.
- PY-INT-002 code loaded from data: dynamic import or plugin loading from
  request or upstream data (overlaps PY-INJ-001 on taint; this one covers
  config- or database-driven module paths at REVIEW).
- PY-INT-003 runtime installs or fetch-and-exec: `pip install` via
  `subprocess`/`os.system`, `exec(requests.get(...).text)`.
- Signed-data misuse: itsdangerous `loads_unsafe`, Django `signing.loads`
  with `max_age=None` on reset tokens (REVIEW) -- folded into PY-INT-002/003
  numbering at the builder's call if a separate id reads better.

### Errors (A10)

- PY-ERR-001 exception detail returned to the client: `str(e)`, `repr(e)`,
  `traceback.format_exc()`, `e.args` in a response body or JSON (as LMB-012).
- PY-ERR-002 swallowed exceptions in security-relevant code: `except: pass`
  / `except Exception: pass|continue` around auth, permission, token,
  signature, payment or validation calls.
- PY-ERR-003 fail-open: an `except` branch in an auth/permission/verification
  function that returns `True`, the user, or falls through to the allowed
  path.
- PY-ERR-004 no production error handler: Flask/Django/FastAPI apps without a
  500 handler while `PROPAGATE_EXCEPTIONS = True` or
  `DEBUG_PROPAGATE_EXCEPTIONS = True` (low).

### Logging (A09)

- PY-LOG-001 log injection (taint).
- PY-LOG-002 sensitive data logged: variables or attributes named like
  passwords, tokens, secrets, card numbers or the whole request (`request.
  headers`, `request.data`, `request.json`, `event`) passed to logging calls
  (as LMB-007 for Lambda, which stays LMB-007).
- PY-LOG-003 authentication failures not logged: login, token and
  password-reset handlers whose failure branches return 401/403 or an error
  with no logging call on that branch. REVIEW.
- PY-LOG-004 logging disabled in production config: Django `LOGGING` with
  `disable_existing_loggers` and no handlers, `logging.disable(...)` at module
  level (low).

### Resources (API4)

- PY-RES-001 outbound HTTP without `timeout` (as LMB-009).
- PY-RES-002 request size limits off: Flask `MAX_CONTENT_LENGTH` unset while
  upload routes exist, Django `DATA_UPLOAD_MAX_MEMORY_SIZE = None` /
  `FILE_UPLOAD_MAX_MEMORY_SIZE` very large, `DATA_UPLOAD_MAX_NUMBER_FIELDS =
  None`.
- PY-RES-003 unbounded pagination: a request value used as a limit / page size
  / slice bound without a cap (`min(...)`, a validator, `le=` on a FastAPI
  `Query`); DRF list views with no pagination class and no `PAGE_SIZE`, or
  `max_page_size` missing when `page_size_query_param` is set.
- PY-RES-004 ReDoS (taint pattern, or a known catastrophic pattern applied to
  request data).
- PY-RES-005 decompression: `gzip`/`zlib`/`zipfile` reading request data with
  no size bound.

### Business flows (API6)

- PY-DES-001: sensitive flows found by route path and handler name (login,
  signin, token, signup, register, password reset / forgot, OTP / verify /
  2fa, checkout / payment / order, coupon / voucher / redeem, invite, contact
  / comment / post creation) with **no visible anti-automation**: no
  Flask-Limiter / slowapi / fastapi-limiter / DRF throttle classes
  (`DEFAULT_THROTTLE_CLASSES` or per view) / `django-ratelimit` /
  django-axes, and no CAPTCHA verification call on the path. One finding per
  flow; a project-level note when none of these libraries is used at all.
  Lambda: handler names and API Gateway paths from Terraform when available.

### Inventory (API9)

- PY-INV-001 API docs exposed: FastAPI apps without `docs_url=None`/
  `redoc_url=None`/`openapi_url=None` outside dev (medium when routes are
  authenticated, low otherwise); drf-spectacular / drf-yasg / flasgger /
  flask-restx docs routes with no auth.
- PY-INV-002 more than one API version mounted (`/v1` and `/v2` prefixes,
  DRF versioning with several allowed versions), the older one flagged for
  review of whether it is still meant to be live and gets the same auth.
- PY-INV-003 debug and introspection endpoints: django-debug-toolbar in
  `urlpatterns` outside a `DEBUG` guard, GraphQL `graphiql=True` or
  introspection enabled, Werkzeug or Flask debug endpoints, `/metrics` and
  health endpoints exposing internals without auth (low).
- PY-INV-004 Django admin on the default `admin/` path with no extra
  protection (low).
- CONFIG-003 end-of-life runtime or framework (A03, API9 always): see SCA.

### API consumption (API10)

- PY-CONSUME-001 upstream data reaching a sink (taint `kind="upstream"`).
- PY-CONSUME-002 upstream API calls over `http://` (non-localhost literal
  URLs) or following redirects across hosts with credentials attached.
- PY-CRY-006 TLS verification off (API10 always).

### SCA and versions (A03)

Manifests read: `requirements*.txt` (and `-r`/`-c` includes),
`constraints*.txt`, `pyproject.toml` (PEP 621 `dependencies` and
`optional-dependencies`, Poetry `tool.poetry.dependencies`, PDM, Hatch),
`poetry.lock`, `Pipfile`, `Pipfile.lock`, `uv.lock`, `pdm.lock`, `setup.py`
(`install_requires`, literal only), `setup.cfg`, `runtime.txt`,
`.python-version`, `Dockerfile` `FROM python:X`. TOML via `tomllib` (3.11+)
with a minimal fallback parser on 3.10 for the keys above (builder's call; no
new dependency).

- PY-SCA-001 bundled advisory match: resolved versions (lockfile first, else
  `==` pins) against `data/py_advisories.json`, PEP 440 version comparison
  (`packaging` is not a dependency; a small comparator following PEP 440
  ordering, tested against known edge cases). Severity from the data. Range
  pins (`>=`, `~=`) are checked at their lowest allowed version and say so.
- PY-SCA-002 unpinned or range-pinned direct dependencies when no lockfile
  exists (low; medium for security-sensitive packages).
- PY-SCA-003 untrusted package index: `--extra-index-url` (dependency
  confusion), `--index-url`/`[[tool.poetry.source]]`/`[[tool.uv.index]]` over
  `http://`, `--trusted-host`.
- PY-SCA-004 VCS or URL dependencies without an immutable reference
  (`git+https://...` with no commit hash, branch or tag refs, `http://`
  archives).
- PY-SCA-005 no lockfile and no `--hash` entries for an application (low).
- PY-SCA-006 install-time code: `setup.py` with custom `cmdclass`, network
  calls or `subprocess` at module level.
- CONFIG-003 end-of-life Python runtime (from `requires-python` lower bound,
  `runtime.txt`, `.python-version`, Dockerfile base image) or end-of-life
  Django / Flask / FastAPI-Starlette / Werkzeug major or minor line, from
  `data/py_eol.json` (dated).
- Advisory data: a small, hand-verified set (GHSA / CVE id, affected range,
  fixed version, severity, summary, URL) for high-impact advisories in
  Django, Flask, Werkzeug, Jinja2, MarkupSafe, itsdangerous, Starlette,
  FastAPI, python-multipart, PyYAML, requests, urllib3, cryptography, PyJWT,
  python-jose, Pillow, lxml, gunicorn, uvicorn, SQLAlchemy, psycopg2, DRF,
  aiohttp, Paramiko. The file carries `as_of`; the README documents how to
  add entries (same discipline as `dnl_advisories.json`).
- **Every scan with Python manifests adds one note:** the bundled advisory
  set's date, that it covers selected high-impact advisories only, and that a
  clean result is not "no vulnerable dependencies" -- run `--sca` for full
  coverage. A scan with Python code but no manifest at all says that
  dependency versions could not be checked.

### Lambda port

- Handlers found and trigger guessed as today; `event` is a source in the
  engine; LMB-001..006 and LMB-016 become sink rules of the engine emitting
  the same ids, severities and messages; LMB-007..015, 017, 018 stay as
  configuration rules in a Lambda rule module; LMB-019 Terraform context is
  unchanged (it reads findings by file).
- Lambda gains cross-module flows (helpers in other modules and layers that
  are in the repo) and the web rule families that apply to handler code
  (deserialization, XML, crypto, JWT, errors, logging, SCA, mass assignment
  from `json.loads(event["body"])` into ORM constructors).
- Where a web rule and an LMB rule describe the same thing on a handler (for
  example PY-ERR-001 vs LMB-012, PY-RES-001 vs LMB-009, PY-CRY-006 vs
  LMB-008), the LMB id wins on Lambda handlers and the web id is not emitted
  there, so Lambda reports do not change ids.
- Acceptance: `tests/test_infra.py` and `tests/test_iac_context.py` Lambda
  tests pass unchanged, before any new Lambda tests are added.

## Rule catalog and OWASP mapping

Shared ids reused (existing rows in `core/owasp_web.py`, unchanged):
AUTH-001, AUTH-003, AUTH-006, IDOR-001, MASS-001, SQLI-001, CMD-001,
SORT-001, PATH-001, REDIRECT-001, SSRF-001, XML-001, DESER-001, CONFIG-001,
CONFIG-002, CONFIG-003, SECRET-001..006, LMB-001..019.

New ids (rows to add; categories mirror the DNL precedent so one risk reads
the same in every language):

| ids | Web 2025 | Web 2021 | API 2023 | mode |
|---|---|---|---|---|
| PY-INJ-001..004, PY-SSTI-001 | A05 | A03 | API8 | api_surface |
| PY-XSS-001..003 | A05 | A03 | -- | |
| PY-AUTHZ-001 | A01 | A01 | API1 | api_surface |
| PY-AUTHZ-002 | A06 | A04 | API3 | api_surface |
| PY-AUTHZ-003, PY-AUTHZ-004 | A01 | A01 | API5 | api_surface |
| PY-CFG-001..004 | A02 | A05 | API8 | api_surface |
| PY-SESS-001, -003, -004 | A07 | A07 | API2 | api_surface |
| PY-SESS-002 | A07 | A07 | API2 | api_surface |
| PY-SESS-005 | A04 | A02 | API2 | api_surface |
| PY-CRY-001..005 | A04 | A02 | -- | |
| PY-CRY-006 | A08 | A08 | API10 | always |
| PY-INT-001..003 | A08 | A08 | -- | |
| PY-ERR-001 | A10 | A05 | API8 | api_surface |
| PY-ERR-002..004 | A10 | A04 | -- | |
| PY-LOG-001..004 | A09 | A09 | -- | |
| PY-RES-001..005 | A06 | A04 | API4 | api_surface |
| PY-DES-001 | A06 | A04 | API6 | always |
| PY-INV-001..004 | A02 | A05 | API9 | always |
| PY-CONSUME-001, -002 | A08 | A08 | API10 | always |
| PY-SCA-001 | A03 | A06 | -- | |
| PY-SCA-002..006 | A03 | A08 | -- | |

### API surface per route

`Route.meta["api_surface"]` is set by the analyzers as described under
Routes; when absent, `core/owasp_web.api_surface_for` falls back to the
framework (`fastapi` is API-only; Flask and Django are not guessed). Without
per-route marking, Flask and Django findings would never carry API tags, so
the per-route signal is required for per-framework API coverage.

## Coverage enforcement

1. **Catalog test (static).** `checks/py/catalog.py` lists every engine rule
   id with the frameworks it applies to (`all`, or a subset such as
   `{"django"}` for Django settings rules). For each of flask, fastapi,
   django, aws_lambda, the union of the mapped categories covers A01-A10 and
   API1-API10, counting an API tag only when the rule is `always` or the
   framework can mark API surface (all four can: per-route for Flask and
   Django, framework for FastAPI, trigger for Lambda). A test also checks the
   catalog against the source: every id literal under `checks/py/` and
   `languages/python/` is in the catalog and vice versa.
2. **Fixture test (dynamic).** Synthetic fixture apps (below) are scanned
   end to end; for each framework the emitted findings' OWASP tags include
   every A01-A10 and API1-API10 (Lambda: API categories on the API Gateway
   fixture). This proves reachability, not just declaration.
3. **Inventory.** `tests/owasp_inventory.py` learns the `checks/py/` package
   (today `checks.py.x` imports resolve to module name `py`): id literals in
   `checks/py/` modules reached from `languages/python/` count for the
   `python` family. The root README row is regenerated (python: Web 2025 gaps
   "none", API 2023 gaps "none").
4. **Python README.** `languages/python/README.md` is rewritten (routes, auth
   model, taint, rules, degraded mode, advisory data, what still needs a
   human) and gains a per-framework coverage table generated from the catalog;
   a test fails if it drifts.

## Report

- Same tabs. Routes show the resolved handler body for every framework,
  derived methods ("methods unknown" when defaulted), and an auth line naming
  the source or what could not be resolved.
- Notes: unparsed files, analysis budget cut-off, bundled advisory date and
  `--sca` pointer, unreadable config sources (`from_pyfile`, `from_envvar`).
- Lambda reports unchanged apart from new findings.

## Testing

- Fixtures under `tests/fixtures/python/` (generic names):
  `flask_app` (blueprints, MethodView, Flask-RESTful, Jinja templates,
  services module), `fastapi_app` (routers, dependencies, Pydantic models,
  sub-app mount), `django_app` (settings split base/dev/prod, `include()`,
  class views, DRF router and viewsets, templates), `lambda_apigw` (API
  Gateway handler with helpers in another module) and `lambda_sqs`,
  `mixed_flask_fastapi`, `unparseable` (Python 2 file, broken file), and
  `deps_*` manifests (requirements with hashes and without, poetry.lock,
  Pipfile.lock, uv.lock, pyproject variants).
- Unit tests per rule: positive, negative, REVIEW, each shown to fail before
  the rule exists.
- Engine tests: import resolution (relative, aliases, re-exports), summaries
  (param to return, param to sink, recursion, `self` attributes), unresolved
  calls conservative, budget cut-off note, parse fallback.
- Auth tests per framework: protected / unprotected / unknown, never-denies,
  global hooks with exemption lists, dev-only auth counts as absent.
- Regression: existing `tests/test_flask_analyzer.py`,
  `test_fastapi_analyzer.py`, `test_django_analyzer.py` keep passing, except
  assertions that encode a deliberately replaced heuristic (Django's
  hardcoded methods), each changed in the same commit as the replacement with
  the reason in the commit message. Lambda tests unchanged.
- OWASP tests: all-rules, README table, catalog and fixture coverage.
- Linux container run at the end of each plan, as for the .NET work.
- Acceptance: scans of public open-source Flask, FastAPI and Django apps
  cloned into the session scratchpad only, never committed or named in the
  repo; findings sampled by hand for false "safe" (known sinks not reported)
  first, noise second.

## Suggested plan split

1. **Engine foundation and routes.** `checks/py/` package, project model,
   imports and call graph, parse fallback and notes, route upgrades for all
   three web frameworks (methods, DRF routers, `include()`, mounts,
   MethodView / RESTful), `api_surface`, three-state auth with resolvers,
   inventory support for `checks/py/`.
2. **Taint.** Sources, summaries, solver, sinks and sanitizers, templates and
   XSS / SSTI, injection families, path / redirect / SSRF, deserialization /
   XML, upstream consumption, REVIEW fallback, Lambda port onto the engine.
3. **Configuration and API rules.** Settings / config readers, environments,
   CONFIG / CORS / CSRF / cookies / transport / headers, sessions and JWT,
   crypto, errors, logging, object and property level, resources, business
   flows, inventory.
4. **SCA and coverage.** Manifest and lockfile readers, hygiene rules,
   advisory and EOL data, CONFIG-003, catalog and fixture coverage tests,
   README updates (root and Python), acceptance.

## Decisions settled in the brainstorm

- Coverage counts per framework (flask, fastapi, django, aws_lambda), not per
  language family.
- A03: hygiene rules plus a dated bundled advisory set; `--sca` stays the
  authoritative path; every scan says the bundled set is not exhaustive.
- Taint: project-wide with function summaries, `self` attributes and
  templates; REVIEW fallback for anything unresolved; stdlib only.
- Lambda moves onto the engine with ids and tests unchanged and counts in
  coverage (API categories on API Gateway / function-URL handlers only).
- Unparseable files are never skipped silently: note plus regex REVIEW
  fallback.

## Author's calls (check these)

- Shared ids reused where they already name the risk; Python-only risks get
  `PY-*` ids; LMB ids unchanged; on Lambda handlers the LMB id wins over an
  overlapping web id.
- Project-level findings are emitted once, by the first detected framework in
  the order django, flask, fastapi, aws_lambda.
- Environment defaults to production; dev-named settings modules and config
  classes are not flagged for misconfiguration; `os.environ.get` defaults are
  treated as what ships.
- Django methods default to all five verbs, marked "methods unknown", when
  they cannot be derived.
- IDOR-001 remains as the REVIEW fallback beside the new PY-AUTHZ-001.
- Test files are modeled but only get SECRET-* findings.

## Decisions settled after the builder check (author's calls)

1. **Python code with no recognised framework.** The detector adds a
   `generic` framework for `python` when Python sources exist and none of
   flask / fastapi / django is detected (Lambda may still be detected beside
   it). Its analyzer lists no routes and runs the engine's framework-neutral
   rules (upstream taint, crypto, deserialization, XML, secrets, errors,
   logging, SCA). Owner order for project-level findings is explicit, not
   the detector's alphabetical order: django, flask, fastapi, generic,
   aws_lambda. `generic` is not part of the per-framework coverage test.
2. **API tags without a route.** `core/owasp_web.api_surface_for` gains one
   first step: a finding-level override. `Finding` gets an optional
   `api_surface: Optional[bool] = None` field (default keeps today's
   behaviour for every other language); when not `None` it wins. Lambda
   findings on API Gateway / function-URL handlers set it `True`, other
   triggers `False`.
3. **Project-level findings and API tags.** Settings and config findings
   (PY-CFG-*, CONFIG-*, AUTH-006, PY-SESS-* from settings, PY-RES-002,
   PY-INV-*) set `api_surface=True` when at least one route of that
   framework in the scan is API surface, else leave it `None`. This is what
   makes the fixture test meaningful for Flask and Django rather than
   passing on paper.
4. **Lambda port compatibility.** Every existing assertion in the Lambda
   tests must hold; the engine need not emulate old internals beyond that.
   New findings in old fixtures are fine unless a test asserts absence or an
   exact count; if such an assertion breaks, the builder stops and asks the
   user rather than editing the test or pinning old behaviour.
5. **Finding identity for shared sinks.** One finding per (rule, sink
   location), not one per calling route. `finding.route` is the first API
   caller if any, else the first caller (stable order: file, line); the
   description lists every caller route (first 10 plus a count). `api_surface`
   follows the chosen route. The finding belongs to the analyzer that owns
   that route; a sink reached only from Lambda handlers belongs to
   aws_lambda; reached from both, the web route wins.
6. **Route data.** No new fields on the shared `Route`. "methods unknown",
   auth state and source, unresolved-auth note, "not reached from
   ROOT_URLCONF" and the `WS` kind live in `Route.meta` (`methods_unknown`,
   `auth_state`, `auth_source`, `auth_unresolved`, `unreached`, `kind`). The
   HTML report reads those keys when present; other languages are
   unaffected.
7. **Existing analyzer tests.** Assertions in `test_flask_analyzer.py`,
   `test_fastapi_analyzer.py` and `test_django_analyzer.py` may change where
   a heuristic is deliberately replaced (three-state auth, IDOR-001 becoming
   the fallback, derived methods), each with its reason in the commit
   message. A test asserting that a finding is raised may never be weakened
   to "not raised" unless the same risk is now raised under another id on
   the same location, and the test is updated to assert that id.
8. **Advisory data provenance.** Every advisory and EOL entry is checked
   against its primary source (the GHSA advisory page, python.org /
   djangoproject.com / the project's release policy) during the build, with
   the URL recorded in the entry. A small correct set beats a large unsure
   one: about two or three advisories per listed package is enough for the
   first version; packages with nothing verified are left out rather than
   guessed.
9. **Budget semantics.** A cut-off keeps every finding already computed and
   marks only the rest as unresolved (REVIEW fallback). The defaults must let
   a typical 2,000-file Django app finish without a cut-off on a normal
   laptop (target: under two minutes for the engine); an acceptance scan
   checks it.

## Left to the builder

- Exact module boundaries inside `checks/py/` and helper names.
- Severity per rule, following existing LMB / DNL conventions.
- Budget defaults and the environment variable name.
- The argument-injection program table for CMD-001.
- Which advisories go in the first bundled set (high-impact, hand-verified,
  each with a fixture test).
- Whether signed-data misuse gets its own `PY-INT-*` id.
