# Python Taint and Templates Implementation Plan (Plan 2 of 4)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Project-wide taint tracking with function summaries for Flask, FastAPI, Django and Lambda, every taint sink family in the spec (SQL, command, code, SSTI, path, redirect, SSRF, deserialization, XML, NoSQL, LDAP, XPath, log injection, ReDoS, upstream consumption), Jinja2/Django template XSS, a REVIEW fallback for unresolved sinks, an analysis budget, and the Lambda scanner moved onto the engine with its LMB ids unchanged.

**Architecture:** A data table (`taint_tables.py`) names sources, sinks and sanitizers. An intraprocedural solver (`taint.py`) propagates labels through one function; `summaries.py` computes per-function summaries bottom-up over the Plan 1 call graph (cached on the project, budgeted). `entry.py` turns a route or Lambda handler into parameter seeds; global sources (`flask.request.*`, upstream HTTP responses) are matched anywhere. `rules_taint.py` runs the analysis from every route handler plus one project-wide pass, and turns sink hits into findings with one finding per (rule, sink location). A Python post-processing hook merges duplicates across the Python framework results. `templates.py` links render calls to template files for XSS.

**Tech Stack:** Python 3.10+ stdlib (`ast`, `re`, `time`, `os`), pytest. No new dependencies; no Jinja2 import (templates are scanned textually).

**Spec:** `docs/superpowers/specs/2026-11-17-python-design.md` (sections Taint, Templates, Lambda port, Integrity's DESER/XML, Logging PY-LOG-001, Resources PY-RES-004, API consumption PY-CONSUME-001, Parsing and degraded mode item 5 (budget), Rule catalog, and decisions 2, 4, 5, 9 of "Decisions settled after the builder check").

**Builds on Plan 1** (merged on this branch): `checks/py/project.py` (`get_project`, `PyProject.resolve/qualify/binding/symbols/iter_modules/module/module_for_rel/local_unresolved`, `Symbol(module, qualname, kind, node)`), `checks/py/callgraph.py` (`resolve_call`, `callees`, `call_name`, `find_method`, `class_bases`, `enclosing_class`), `checks/py/owner.py` (`OWNER_ORDER`, `project_level`, `append_project_level`), `checks/py/surface.py`, the three web analyzers and `checks/aws_lambda.py`.

## Global Constraints

- Public repo: fixtures, tests, docs and commit messages are generic -- no client, engagement, target app, local path or person names.
- Do not touch `checks/dnl/` or `languages/dotnet*`.
- Rule ids are quoted string literals in source; every new id gets a row in `core/owasp_web.py` (Python engine block).
- Stdlib only; Python 3.10+.
- Docs and comments use `--`, never em-dashes.
- A false "safe" is the worst outcome: a sink skipped because a call did not resolve is a defect; unresolved means conservative (taint flows through) or REVIEW, never clean. Noise is secondary.
- Plan 1 auth behaviour (Route.meta auth_state etc., `checks/py/auth.py`, `checks/py/guards.py`) must not change; their tests stay green unchanged.
- Existing Lambda assertions in `tests/test_infra.py` and `tests/test_iac_context.py` pass unchanged (spec decision 4: if one breaks, stop and ask rather than edit it).
- Tests: `../../../.venv/Scripts/python -m pytest <files> -v` from the worktree root (written `PYTEST` below). Per task, also run the suite once without the .NET tests: `PYTEST -q --ignore-glob="tests/test_dnl_*" --ignore-glob="tests/test_aspnet*"`. The true full suite runs in the last task.
- When a task adds a rule-id literal reachable from `languages/python/`, regenerate the README coverage row (`tests/test_owasp_readme.py` shows the expected rows; paste them between the `owasp-coverage` markers).
- Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. No push, merge or PR.

## Review Focus

1. **Mutual recursion across modules** (`a.f` calls `b.g` calls `a.f`, both passing the tainted value) -- summaries terminate and the sink in `b.g` is still reported. Test in Task 4.
2. **Budget cut-off on a large project** -- remaining functions are treated as unresolved (taint flows through, sinks become REVIEW), findings computed so far are kept, and one note names the cut-off; never a silent clean. Test in Task 4.
3. **A sanitizer on one branch only** (`if x: v = int(v)` then `cursor.execute(f"... {v}")`) -- taint survives (branch merge is union). Test in Task 3.
4. **One sink reached from a Flask route and a FastAPI route in the same repo** -- exactly one finding across both results, owned by the earlier framework in `OWNER_ORDER`, listing both callers. Test in Task 6.
5. **Taint through `*args`/`**kwargs`/dict unpacking into a helper** (`helper(**request.json)` -> `def helper(**kw): os.system(kw['c'])`) -- conservative: tainted. Test in Task 4.

---

## File Structure

| File | Responsibility |
|---|---|
| `checks/py/taint_tables.py` | Source, sink and sanitizer tables; `match_sink`, `match_source`, `is_sanitizer`. Data plus small matchers. |
| `checks/py/taint.py` | `Label`, `Taint`, `SinkHit`, intraprocedural solver `analyze_function`. |
| `checks/py/summaries.py` | `Summary`, `SummaryCache` (per project), bottom-up computation, budget. |
| `checks/py/entry.py` | Seeds for a route handler per framework and for a Lambda handler; `handler_symbol`. |
| `checks/py/rules_taint.py` | Run analysis for a framework's routes and the project-wide pass; sink hits -> findings (identity, severity, REVIEW fallback). |
| `checks/py/templates.py` | Template file discovery, textual scanning, render-call linking; PY-XSS-001/002/003 hits. |
| `checks/py/merge.py` | Cross-result merge of duplicate taint findings (`postprocess(results)`). |
| `languages/python/__init__.py` | Exposes `postprocess`. |
| `enumerator.py` | Calls `module.postprocess(results_for_language)` when a language package defines it. |
| `languages/python/{flask,fastapi,django,generic}_analyzer.py` | Set `meta["handler"]`; call `rules_taint` from `run_baseline_checks`. |
| `checks/aws_lambda.py`, `languages/python/lambda_analyzer.py` | LMB sink rules via the engine; `Finding.api_surface` stamped by trigger. |
| `core/owasp_web.py`, `README.md`, `languages/python/README.md` | New rows, coverage row, Taint section. |
| `tests/pytaint.py` | Test helper `run(tmp_path, files, framework)`. |

---

### Task 1: Handler link on routes and the test helper

**Files:**
- Create: `checks/py/entry.py` (only `handler_symbol` in this task), `tests/pytaint.py`, `tests/test_py_handler_link.py`
- Modify: `languages/python/flask_analyzer.py` (`_route_for`), `languages/python/fastapi_analyzer.py` (route emission), `languages/python/django_analyzer.py` (`_add` / `_emit_view`)

**Interfaces:**
- Produces:
  - Every Python route whose handler resolved carries `meta["handler"] = "<module>:<qualname>"` (Django keeps `meta["view"]` as is and adds `meta["handler"]`; for class-based views and viewsets the handler is the class, e.g. `"app.views:UserViewSet"`; FastAPI/Flask function handlers `"app.main:get_item"`; Flask MethodView/Resource classes the class).
  - `entry.handler_symbol(project: PyProject, route: Route) -> Symbol | None` (parses `meta["handler"]`, looks it up in `project.symbols(module)`; `None` when absent).
  - `entry.handler_functions(project: PyProject, route: Route) -> list[Symbol]` -- the function symbols to analyze for this route: the function itself, or for a class the methods named after the route's methods (`get`, `post`, ... lowercase), DRF actions (`list`, `create`, `retrieve`, `update`, `partial_update`, `destroy`, and the `@action` name from `meta["view_kind"]`), plus `dispatch`/`__call__` when defined; found through `callgraph.find_method` so inherited methods count.
  - `tests/pytaint.run(tmp_path, files: dict[str, str], framework: str) -> list[Finding]` -- clears the project cache, writes the tree with `pyfix.make_tree`, runs the framework analyzer's `analyze()` with `peer_frameworks=[framework]`, passes `[result]` through `languages.python.postprocess` (identity until Task 6) and returns the findings.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_py_handler_link.py
from pyfix import make_tree
from checks.py.project import get_project, clear_project_cache
from checks.py.entry import handler_symbol, handler_functions
from languages.python.flask_analyzer import FlaskAnalyzer
from languages.python.fastapi_analyzer import FastAPIAnalyzer
from languages.python.django_analyzer import DjangoAnalyzer

def _routes(cls, tmp_path, files):
    clear_project_cache()
    make_tree(tmp_path, files)
    return cls(tmp_path).find_routes(), get_project(tmp_path)

def test_flask_function_and_methodview(tmp_path):
    rs, p = _routes(FlaskAnalyzer, tmp_path, {"requirements.txt": "flask\n", "app.py":
        "from flask import Flask\nfrom flask.views import MethodView\napp = Flask(__name__)\n"
        "@app.route('/a')\ndef a(): pass\n"
        "class V(MethodView):\n    def get(self): pass\n    def post(self): pass\n"
        "app.add_url_rule('/v', view_func=V.as_view('v'))\n"})
    by = {r.path: r for r in rs}
    assert by["/a"].meta["handler"] == "app:a" and handler_symbol(p, by["/a"]).qualname == "a"
    assert [s.qualname for s in handler_functions(p, by["/v"])] == ["V.get", "V.post"]

def test_fastapi_handler(tmp_path):
    rs, p = _routes(FastAPIAnalyzer, tmp_path, {"requirements.txt": "fastapi\n", "main.py":
        "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/i/{x}')\ndef item(x: int): pass\n"})
    assert rs[0].meta["handler"] == "main:item"

def test_django_viewset_actions(tmp_path):
    rs, p = _routes(DjangoAnalyzer, tmp_path, {"manage.py": "", "proj/__init__.py": "",
        "proj/settings.py": "ROOT_URLCONF = 'proj.urls'\n",
        "proj/urls.py": "from django.urls import path, include\nfrom rest_framework.routers import DefaultRouter\n"
                        "from app.views import UVS\nr = DefaultRouter()\nr.register('u', UVS)\nurlpatterns = [path('', include(r.urls))]\n",
        "app/__init__.py": "",
        "app/views.py": "from rest_framework import viewsets\nclass UVS(viewsets.ModelViewSet):\n"
                        "    def list(self, request): pass\n    def retrieve(self, request, pk=None): pass\n"})
    detail = next(r for r in rs if r.meta.get("view_kind") == "detail")
    assert detail.meta["handler"] == "app.views:UVS"
    assert "UVS.retrieve" in [s.qualname for s in handler_functions(p, detail)]

def test_unresolved_handler_has_no_link(tmp_path):
    rs, p = _routes(FlaskAnalyzer, tmp_path, {"requirements.txt": "flask\n", "app.py":
        "from flask import Flask\nfrom ext import view\napp = Flask(__name__)\napp.add_url_rule('/e', 'e', view)\n"})
    assert "handler" not in rs[0].meta and handler_symbol(p, rs[0]) is None
```

- [ ] **Step 2: Run to verify failure** -- `PYTEST tests/test_py_handler_link.py -v`; expected FAIL (`No module named 'checks.py.entry'`).
- [ ] **Step 3: Implement** `meta["handler"]` in the three analyzers where the handler symbol is already known, `checks/py/entry.py` (`handler_symbol`, `handler_functions`), `tests/pytaint.py`, and `languages/python/__init__.py` `postprocess(results) -> list` returning `results` unchanged for now.
- [ ] **Step 4: Run** `PYTEST tests/test_py_handler_link.py tests/test_py_flask_routes.py tests/test_py_fastapi.py tests/test_py_django_routes.py -v` -- PASS; then the suite without .NET once.
- [ ] **Step 5: Commit** -- `git commit -m "Python routes link to their handler symbol; taint test helper"` (with trailer).

---

### Task 2: Taint tables -- sources, sinks, sanitizers

**Files:**
- Create: `checks/py/taint_tables.py`, `tests/test_py_taint_tables.py`

**Interfaces:**
- Produces:
  - `@dataclass(frozen=True) class SinkSpec: rule: str; kind: str; args: tuple[int | str, ...]; lambda_rule: str | None = None` -- `args` are the positional indexes and/or keyword names whose taint triggers the sink (`"*"` = any argument). `kind` in `{"sql", "sql_order", "cmd", "code", "ssti", "path", "redirect", "ssrf", "deser", "xml", "nosql", "ldap", "xpath", "log", "redos", "html"}`.
  - `match_sink(qualified: str, call: ast.Call) -> SinkSpec | None` -- `qualified` is the call's qualified dotted name (from `callgraph.call_name`) or, for method calls on unknown receivers, `"*.<attr>"` forms are matched by attribute name where the table says so (e.g. `*.execute`, `*.executemany`, `*.raw`, `*.extra`, `*.find`).
  - `GLOBAL_SOURCES: dict[str, str]` -- qualified attribute prefixes that are tainted wherever read, mapped to label kind: every `flask.request.<attr>` in the spec's Flask list -> `"request"`; `"<requests|httpx|urllib.request|aiohttp>.<call>(...).json/.text/.content/.read"` handled by `match_upstream(call_expr) -> bool`.
  - `REQUEST_OBJECT_ATTRS: frozenset[str]` -- attributes of a request object parameter that yield request taint: Django `GET POST body FILES COOKIES META headers path path_info data query_params` and methods `get_full_path`; Starlette `query_params path_params headers cookies url json form body`.
  - `TYPE_SANITIZERS: frozenset[str]` (qualified callables whose result is never string-injectable: `int`, `float`, `bool`, `uuid.UUID`, `decimal.Decimal`, `datetime.*`) and `SANITIZERS: dict[str, frozenset[str]]` mapping sink kind -> qualified sanitizer callables (`cmd`: `shlex.quote`; `path`: `werkzeug.utils.secure_filename`, `os.path.basename`, `werkzeug.utils.safe_join`, `flask.send_from_directory` (as a sink that is safe); `redirect`: `django.utils.http.url_has_allowed_host_and_scheme`, `django.utils.http.is_safe_url`; `html`: `markupsafe.escape`, `html.escape`, `django.utils.html.escape`, `django.utils.html.format_html`; `ldap`: `ldap.filter.escape_filter_chars`, `ldap3.utils.conv.escape_filter_chars`; `sql`: none -- bound parameters are handled by `args`).
  - Sink rows (rule id / kind / args / lambda_rule), exactly:
    - SQL `SQLI-001` `sql` arg 0 (lambda `LMB-004`): `*.execute`, `*.executemany`, `*.executescript`, `*.raw`, `django.db.models.expressions.RawSQL`, `*.extra` (kw `where`, `select`, `tables`), `sqlalchemy.text`, `sqlalchemy.sql.text`, `*.exec_driver_sql`, `sqlalchemy.literal_column`.
    - `SORT-001` `sql_order` arg `"*"`: `*.order_by` (string arg only, checked in the solver), `*.extra` kw `order_by`.
    - `CMD-001` `cmd` (lambda `LMB-001`): `os.system`, `os.popen`, `os.exec*`, `os.spawn*` arg `"*"`; `subprocess.run|call|Popen|check_output|check_call|getoutput|getstatusoutput` arg 0 (string argument, or any argument when `shell=True`; a list whose first element is a literal is safe unless the program is in `ARG_INJECTION_PROGRAMS = {"git", "tar", "find", "zip", "rsync", "ssh", "scp", "curl", "wget"}`, which is a builder-checked table).
    - `PY-INJ-001` `code` (lambda `LMB-002`): `eval`, `exec`, `compile`, `importlib.import_module`, `__import__` arg 0.
    - `PY-SSTI-001` `ssti`: `flask.render_template_string` arg 0, `jinja2.Template` arg 0, `*.from_string` arg 0, `django.template.Template` arg 0, `django.template.engines.*.from_string` arg 0.
    - `PATH-001` `path` (lambda `LMB-006`): `open`, `io.open`, `codecs.open`, `os.remove|unlink|rmdir|rename|replace|makedirs|listdir`, `shutil.*`, `pathlib.Path`, `os.path.join` (result propagates; sink only via the consuming call), `flask.send_file`, `fastapi.responses.FileResponse`, `starlette.responses.FileResponse`, `django.http.FileResponse`, `*.extract`, `*.extractall` arg `"*"`.
    - `REDIRECT-001` `redirect`: `flask.redirect`, `django.shortcuts.redirect`, `django.http.HttpResponseRedirect`, `django.http.HttpResponsePermanentRedirect`, `fastapi.responses.RedirectResponse`, `starlette.responses.RedirectResponse` arg 0.
    - `SSRF-001` `ssrf` (lambda `LMB-005`): `requests.get|post|put|patch|delete|head|options|request` arg 0 / kw `url` (for `request`, arg 1), `requests.Session.*` via `*.get` only when the receiver resolves to a `requests.Session`/`httpx.Client` instance (else REVIEW only), `httpx.*` same, `urllib.request.urlopen`, `urllib.request.Request`, `aiohttp.ClientSession.*` same rule, `urllib3.*.request` arg 1, `boto3.client|resource` kw `endpoint_url`.
    - `DESER-001` `deser` (lambda `LMB-003`): `pickle.load|loads`, `cPickle.*`, `dill.load|loads`, `marshal.load|loads`, `shelve.open`, `jsonpickle.decode`, `yaml.load` (unless `Loader` is `SafeLoader`/`CSafeLoader`/`yaml.SafeLoader`), `yaml.unsafe_load`, `yaml.full_load`, `numpy.load` with `allow_pickle=True`, `torch.load` without `weights_only=True` arg 0.
    - `XML-001` `xml`: `lxml.etree.fromstring|parse|XML` arg 0 (always a sink unless the parser argument is an `XMLParser(resolve_entities=False)`), `xml.dom.minidom.parseString|parse`, `xml.sax.parseString|parse`, `xml.etree.ElementTree.fromstring|parse|XML` arg 0 -- only when `defusedxml` is not imported in the module.
    - `PY-INJ-002` `nosql`: `*.find|find_one|update_one|update_many|delete_one|delete_many|aggregate|count_documents` arg 0 when the receiver root name matches `(?i)coll|collection|db|mongo|table` or resolves to a pymongo/motor type.
    - `PY-INJ-003` `ldap`: `*.search_s|search|search_ext|search_ext_s` arg 1 or kw `filterstr`/`search_filter`.
    - `PY-INJ-004` `xpath`: `*.xpath` arg 0, `lxml.etree.XPath` arg 0.
    - `PY-LOG-001` `log`: `logging.*|logger.*|log.*|*.debug|info|warning|warn|error|exception|critical` arg 0 only when arg 0 is an f-string, `%`-formatted, `+`-built or `.format()`-built expression (lazy `%s` arguments are safe).
    - `PY-RES-004` `redos`: `re.compile|match|search|fullmatch|findall|finditer|sub|subn|split` arg 0.
    - `LMB-016` `assume_role` (lambda only): `*.assume_role` kw `RoleArn`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_py_taint_tables.py
import ast
from checks.py import taint_tables as T

def call(src):
    return next(n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Call))

def test_sql_and_lambda_rule():
    s = T.match_sink("*.execute", call("cur.execute(q)"))
    assert (s.rule, s.kind, s.args, s.lambda_rule) == ("SQLI-001", "sql", (0,), "LMB-004")

def test_yaml_safe_loader_is_not_a_sink():
    assert T.match_sink("yaml.load", call("yaml.load(f, Loader=yaml.SafeLoader)")) is None
    assert T.match_sink("yaml.load", call("yaml.load(f)")).rule == "DESER-001"

def test_subprocess_list_literal_program_safe_unless_arg_injection():
    assert T.match_sink("subprocess.run", call("subprocess.run(['ls', x])")) is None
    assert T.match_sink("subprocess.run", call("subprocess.run(['git', x])")).rule == "CMD-001"
    assert T.match_sink("subprocess.run", call("subprocess.run(x, shell=True)")).rule == "CMD-001"

def test_log_only_when_message_is_built():
    assert T.match_sink("logging.info", call("logging.info('u %s', u)")) is None
    assert T.match_sink("logging.info", call("logging.info(f'u {u}')")).rule == "PY-LOG-001"

def test_sources_and_sanitizers():
    assert T.GLOBAL_SOURCES["flask.request.args"] == "request"
    assert "GET" in T.REQUEST_OBJECT_ATTRS and "query_params" in T.REQUEST_OBJECT_ATTRS
    assert "shlex.quote" in T.SANITIZERS["cmd"] and "int" in T.TYPE_SANITIZERS
    assert T.match_upstream(call("requests.get(u).json()"))

def test_every_rule_id_is_mapped():
    from core.owasp_web import RULES
    assert all(s in RULES for s in T.all_rule_ids())
```

- [ ] **Step 2: Run to verify failure** -- `PYTEST tests/test_py_taint_tables.py -v`; FAIL (module missing).
- [ ] **Step 3: Implement** `checks/py/taint_tables.py` with the rows above plus `all_rule_ids() -> set[str]`; add `core/owasp_web.py` rows (Python engine block): `_add(["PY-INJ-002", "PY-INJ-003", "PY-INJ-004"], "A05", "A03", "API8")`, `_add(["PY-XSS-002", "PY-XSS-003"], "A05", "A03", None)`, `_add(["PY-LOG-001"], "A09", "A09", None)`, `_add(["PY-RES-004"], "A06", "A04", "API4")`, `_add(["PY-CONSUME-001"], "A08", "A08", "API10", "always")`.
- [ ] **Step 4: Run** `PYTEST tests/test_py_taint_tables.py tests/test_owasp_all_rules.py tests/test_owasp_readme.py -v`; regenerate the README row if `test_owasp_readme` fails (ids are not yet reachable from `languages/python/`, so it likely passes).
- [ ] **Step 5: Commit** -- `"Add Python taint tables: sources, sinks, sanitizers"`.

---

### Task 3: Intraprocedural solver

**Files:**
- Create: `checks/py/taint.py`, `tests/test_py_taint_solver.py`

**Interfaces:**
- Consumes: `taint_tables`, `PyProject`, `Symbol`, `callgraph.call_name/resolve_call`.
- Produces:
  - `@dataclass(frozen=True) class Label: kind: str; origin: str` -- `kind` in `{"request", "upstream", "event", "param"}`; `"param"` labels carry the parameter index in `origin` (`"p0"`, `"p1"`, `"kw:name"`, `"self:attr"`) and are used only while computing summaries.
  - `Taint = frozenset[Label]`; `NO_TAINT = frozenset()`.
  - `@dataclass class SinkHit: spec: SinkSpec; node: ast.Call; module: str; func: str; labels: Taint; constant: bool` -- `constant` is True when every triggering argument is provably constant (literals, f-strings of literals, module-level constant names, concatenations of those).
  - `@dataclass class FunctionResult: hits: list[SinkHit]; returns: Taint; self_stores: dict[str, Taint]; unresolved_calls: int`
  - `analyze_function(project, sym: Symbol, seeds: dict[str, Taint], summary_of: Callable[[Symbol], "Summary | None"], self_taint: dict[str, Taint] | None = None, request_params: frozenset[str] = frozenset()) -> FunctionResult`
    - `seeds` maps parameter names to taint; `request_params` names parameters that are request objects (attribute reads in `REQUEST_OBJECT_ATTRS` yield `Label("request", ...)`; the bare object is not string taint).
    - Propagation (flow-insensitive per function is acceptable; branch merge is union; a variable's taint is the union of all assignments): Assign, AugAssign, AnnAssign, NamedExpr, tuple/list unpacking (every target gets the union), For/With/comprehension targets, Subscript and `.get()` on tainted containers, Attribute reads on tainted values, string building (f-string, `%`, `+`, `.format`, `.join`, slicing, `str()`, `.strip/lower/upper/replace/encode/decode/split`), containers holding taint, `await`, `*args`/`**kwargs` passing.
    - Sanitizers: a call to a `TYPE_SANITIZERS` callable returns `NO_TAINT`; a call to a `SANITIZERS[kind]` callable returns taint marked as sanitized for that kind (represent with an extra `Label("sanitized:<kind>", origin)` alongside, and `match_sink` checks skip a hit whose only labels are sanitized for that kind).
    - Calls: a resolved project callee is handed to `summary_of(callee)`; Task 4 defines how a returned `Summary` applies (argument taint to the return value, and the callee's parameter sinks reported at the callee's sink node with the caller's labels). When `summary_of` returns `None` (this task's tests always pass `lambda s: None`; later: budget cut-off) or the callee is unresolved: the call returns the union of its argument taint (conservative), and if `match_sink` matches the qualified name the sink is checked at this call.
    - Global sources: an attribute chain whose qualified name starts with a `GLOBAL_SOURCES` key is tainted with that kind; `taint_tables.match_upstream` calls yield `Label("upstream", ...)`.
    - `self.<attr>` reads return `self_taint.get(attr)`; `self.<attr> = v` records into `self_stores`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_py_taint_solver.py
from pyfix import make_tree
from checks.py.project import get_project, clear_project_cache
from checks.py.taint import analyze_function, Label

R = frozenset({Label("request", "t")})

def _hits(tmp_path, src, seeds=None, fn="f", req=frozenset()):
    clear_project_cache()
    make_tree(tmp_path, {"m.py": src})
    p = get_project(tmp_path)
    res = analyze_function(p, p.symbols("m")[fn], seeds or {}, lambda s: None, request_params=req)
    return {(h.spec.rule, h.node.lineno, bool(h.labels), h.constant) for h in res.hits}, res

def test_fstring_sql_from_param(tmp_path):
    hits, _ = _hits(tmp_path, "def f(q, cur):\n    cur.execute(f'SELECT {q}')\n", {"q": R})
    assert ("SQLI-001", 2, True, False) in hits

def test_bound_parameter_is_safe(tmp_path):
    hits, _ = _hits(tmp_path, "def f(q, cur):\n    cur.execute('SELECT ?', (q,))\n", {"q": R})
    assert not any(h[0] == "SQLI-001" and h[2] for h in hits)

def test_branch_sanitizer_does_not_clean(tmp_path):
    hits, _ = _hits(tmp_path, "def f(v, cur, c):\n    if c:\n        v = int(v)\n    cur.execute('x' + v)\n", {"v": R})
    assert ("SQLI-001", 4, True, False) in hits

def test_type_sanitizer_cleans(tmp_path):
    hits, _ = _hits(tmp_path, "def f(v, cur):\n    v = int(v)\n    cur.execute('x' + str(v))\n", {"v": R})
    assert not any(h[2] for h in hits)

def test_flask_global_request_source(tmp_path):
    hits, _ = _hits(tmp_path, "import os\nfrom flask import request\ndef f():\n    os.system(request.args['c'])\n")
    assert ("CMD-001", 4, True, False) in hits

def test_django_request_object_attrs(tmp_path):
    hits, _ = _hits(tmp_path, "import pickle\ndef f(request):\n    pickle.loads(request.body)\n", req=frozenset({"request"}))
    assert ("DESER-001", 3, True, False) in hits

def test_unresolved_call_is_conservative(tmp_path):
    hits, _ = _hits(tmp_path, "import os\nfrom ext import norm\ndef f(c):\n    os.system(norm(c))\n", {"c": R})
    assert ("CMD-001", 4, True, False) in hits

def test_constant_argument_flagged_constant(tmp_path):
    hits, _ = _hits(tmp_path, "import os\nCMD = 'ls'\ndef f():\n    os.system(CMD + ' -l')\n")
    assert ("CMD-001", 4, False, True) in hits

def test_upstream_source(tmp_path):
    hits, _ = _hits(tmp_path, "import requests, os\ndef f(u):\n    d = requests.get(u).json()\n    os.system(d['c'])\n")
    assert any(h[0] == "CMD-001" and h[2] for h in hits)

def test_self_store_recorded(tmp_path):
    _, res = _hits(tmp_path, "class C:\n    def f(self, v):\n        self.q = v\n", {"v": R}, fn="C.f")
    assert res.self_stores["q"] == R
```

- [ ] **Step 2: Run to verify failure** -- FAIL (module missing).
- [ ] **Step 3: Implement** `checks/py/taint.py` per Interfaces.
- [ ] **Step 4: Run** `PYTEST tests/test_py_taint_solver.py tests/test_py_taint_tables.py -v` -- PASS.
- [ ] **Step 5: Commit** -- `"Add intraprocedural Python taint solver"`.

---

### Task 4: Function summaries, interprocedural flow and budget

**Files:**
- Create: `checks/py/summaries.py`, `tests/test_py_summaries.py`
- Modify: `checks/py/taint.py` (call handling uses summaries)

**Interfaces:**
- Consumes: Task 3 solver, `callgraph`.
- Produces:
  - `@dataclass class ParamSink: param: str; hit: SinkHit` (the sink inside the callee, or deeper, reachable from that parameter).
  - `@dataclass class Summary: param_to_return: frozenset[str]; param_sinks: list[ParamSink]; param_to_self: dict[str, frozenset[str]]; returns_sources: Taint` -- parameter keys as in `Label.origin` (`"p0"`, `"kw:name"`, `"self:attr"`); `returns_sources` holds non-param labels (global/upstream sources) the function returns.
  - `class SummaryCache` (one per `PyProject`, stored on it): `summary(sym) -> Summary | None` (None when cut off by the budget), `cut_off: bool`, `cut_off_note() -> str | None`.
  - `get_summaries(project) -> SummaryCache`.
  - Budget: environment variables `APPSEC_PY_TAINT_MAX_FUNCTIONS` (default `20000`) and `APPSEC_PY_TAINT_SECONDS` (default `120`); when exceeded, `summary()` returns `None` for not-yet-computed functions (callers fall back to conservative), `cut_off` is True, and the note reads `"Python taint analysis stopped after {n} functions / {s}s (budget); functions not summarized were treated as unresolved (taint passes through, sinks reported as REVIEW). Raise APPSEC_PY_TAINT_SECONDS / APPSEC_PY_TAINT_MAX_FUNCTIONS to analyze further."`.
  - Computation: lazy, memoized, recursion handled by marking a function "in progress" and returning a conservative summary (every param flows to return, no param sinks) to the recursive caller, then iterating each strongly connected component to a fixpoint (max 5 iterations).
  - Interprocedural reporting: when a caller passes taint `L` into parameter `p` of a callee whose summary has `ParamSink(p, hit)`, the solver emits a `SinkHit` copy of `hit` (same node, module, func, spec) with labels `L` -- one hit per (sink node, label set).
  - Receivers resolved for method calls: `self.m()`, `super().m()`, `ClassName.m()`, instances constructed in the same function (`svc = Svc(db); svc.find(x)`), FastAPI `Depends(Svc)` parameters (treated as instances of `Svc`), and class-level `self.<attr>` taint: a class's `self_stores` from all methods are unioned and fed as `self_taint` to every method of that class (`self:attr` labels in summaries).

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_py_summaries.py
import os
from pyfix import make_tree
from checks.py.project import get_project, clear_project_cache
from checks.py.taint import analyze_function, Label
from checks.py.summaries import get_summaries

R = frozenset({Label("request", "t")})

def _run(tmp_path, files, mod, fn, seeds):
    clear_project_cache()
    make_tree(tmp_path, files)
    p = get_project(tmp_path)
    cache = get_summaries(p)
    res = analyze_function(p, p.symbols(mod)[fn], seeds, cache.summary)
    return {(h.module, h.node.lineno, h.spec.rule) for h in res.hits if h.labels}, cache

def test_sink_in_other_module_via_helper(tmp_path):
    hits, _ = _run(tmp_path, {
        "repo.py": "def find(cur, name):\n    cur.execute(f\"SELECT * FROM u WHERE n='{name}'\")\n",
        "views.py": "from repo import find\ndef v(cur, n):\n    find(cur, n)\n"}, "views", "v", {"n": R})
    assert ("repo", 2, "SQLI-001") in hits

def test_param_to_return_through_helper(tmp_path):
    hits, _ = _run(tmp_path, {"m.py": "import os\ndef wrap(x):\n    return 'echo ' + x\ndef v(c):\n    os.system(wrap(c))\n"},
                   "m", "v", {"c": R})
    assert ("m", 5, "CMD-001") in hits

def test_service_instance_and_self_attribute(tmp_path):
    hits, _ = _run(tmp_path, {"svc.py":
        "class Svc:\n    def __init__(self, cur):\n        self.cur = cur\n"
        "    def set(self, q):\n        self.q = q\n    def run(self):\n        self.cur.execute('x' + self.q)\n"
        "def v(cur, q):\n    s = Svc(cur)\n    s.set(q)\n    s.run()\n"}, "svc", "v", {"q": R})
    assert ("svc", 7, "SQLI-001") in hits

def test_mutual_recursion_terminates_and_reports(tmp_path):
    hits, _ = _run(tmp_path, {
        "a.py": "from b import g\ndef f(x, n):\n    if n:\n        return g(x, n - 1)\n",
        "b.py": "import os\nfrom a import f\ndef g(x, n):\n    os.system(x)\n    return f(x, n)\n"}, "a", "f", {"x": R})
    assert ("b", 4, "CMD-001") in hits

def test_kwargs_unpacking_is_conservative(tmp_path):
    hits, _ = _run(tmp_path, {"m.py": "import os\ndef h(**kw):\n    os.system(kw['c'])\ndef v(d):\n    h(**d)\n"},
                   "m", "v", {"d": R})
    assert ("m", 3, "CMD-001") in hits

def test_budget_cut_off_note_and_conservative(tmp_path, monkeypatch):
    monkeypatch.setenv("APPSEC_PY_TAINT_MAX_FUNCTIONS", "1")
    hits, cache = _run(tmp_path, {"m.py": "import os\ndef h(x):\n    return x\ndef k(x):\n    return h(x)\ndef v(c):\n    os.system(k(c))\n"},
                       "m", "v", {"c": R})
    assert ("m", 7, "CMD-001") in hits and cache.cut_off and "budget" in cache.cut_off_note()
```

- [ ] **Step 2: Run to verify failure** -- FAIL.
- [ ] **Step 3: Implement** `summaries.py` and wire `analyze_function` call handling to it per Interfaces.
- [ ] **Step 4: Run** `PYTEST tests/test_py_summaries.py tests/test_py_taint_solver.py -v` -- PASS.
- [ ] **Step 5: Commit** -- `"Add Python function summaries with cross-module flow, recursion handling and budget"`.

---

### Task 5: Entry seeds per framework

**Files:**
- Modify: `checks/py/entry.py`
- Create: `tests/test_py_entry.py`

**Interfaces:**
- Produces:
  - `@dataclass class Entry: functions: list[Symbol]; seeds: dict[str, Taint]; request_params: frozenset[str]; framework: str; route: Route | None`
  - `entries_for_route(project, route: Route, framework: str) -> list[Entry]` (one per analyzed handler function) -- seeds:
    - Flask: path parameters not typed by `int`/`float`/`uuid` converters -> `Label("request", "path:<name>")`; `request` globals come from `GLOBAL_SOURCES` (no seed needed).
    - FastAPI: every parameter except `Depends`/`Security` defaults and framework types (`Request`, `WebSocket`, `BackgroundTasks`, `Response`, `SecurityScopes`); a parameter annotated (directly or via `Annotated`) with `int`, `float`, `bool`, `UUID`, an `Enum` subclass, `Literal[...]`, or `conint`/`confloat` is not seeded; a Pydantic model parameter is seeded (all fields tainted -- field-type narrowing is applied by the solver when a field read's declared type is a `TYPE_SANITIZERS` type, resolved through the model class's annotations); `Request`/`WebSocket` params go in `request_params`.
    - Django: the first positional parameter after `self` (`request`) goes in `request_params`; URL kwargs typed by converters `int`/`uuid`/`slug` are not seeded, `str`/`path`/untyped are seeded; in class views `self.request` and `self.kwargs` are request objects (treat `self.request` as a request object; `self.kwargs[...]` as request taint).
  - `entries_for_lambda(project, module: str, handler: Symbol) -> list[Entry]` -- the first parameter (`event`) seeded with `Label("event", "event")`.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_py_entry.py
from pyfix import make_tree
from checks.py.project import get_project, clear_project_cache
from checks.py.entry import entries_for_route
from languages.python.fastapi_analyzer import FastAPIAnalyzer
from languages.python.flask_analyzer import FlaskAnalyzer

def _entries(cls, fw, tmp_path, files):
    clear_project_cache()
    make_tree(tmp_path, files)
    p = get_project(tmp_path)
    return {r.path: entries_for_route(p, r, fw) for r in cls(tmp_path).find_routes()}

def test_fastapi_typed_params_not_seeded(tmp_path):
    es = _entries(FastAPIAnalyzer, "fastapi", tmp_path, {"requirements.txt": "fastapi\n", "main.py":
        "from fastapi import FastAPI, Depends, Request\nfrom pydantic import BaseModel\napp = FastAPI()\n"
        "class Body(BaseModel):\n    name: str\n    age: int\n"
        "def dep(): pass\n"
        "@app.post('/i/{iid}')\ndef h(iid: int, q: str, body: Body, req: Request, d=Depends(dep)): pass\n"})
    e = es["/i/{iid}"][0]
    assert set(e.seeds) == {"q", "body"} and e.request_params == frozenset({"req"})

def test_flask_path_converters(tmp_path):
    es = _entries(FlaskAnalyzer, "flask", tmp_path, {"requirements.txt": "flask\n", "app.py":
        "from flask import Flask\napp = Flask(__name__)\n@app.route('/u/<int:uid>/<name>')\ndef h(uid, name): pass\n"})
    assert set(es["/u/<int:uid>/<name>"][0].seeds) == {"name"}
```

(Add one Django test: a function view's `request` is in `request_params`; a `<int:pk>` kwarg is not seeded, a `<slug>` untyped kwarg is.)

- [ ] **Step 2: Run to verify failure** -- FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `PYTEST tests/test_py_entry.py tests/test_py_handler_link.py -v` -- PASS.
- [ ] **Step 5: Commit** -- `"Python taint entry seeds for Flask, FastAPI, Django and Lambda handlers"`.

---

### Task 6: Taint findings, identity, REVIEW fallback and the cross-result merge

**Files:**
- Create: `checks/py/rules_taint.py`, `checks/py/merge.py`, `tests/test_py_rules_taint.py`
- Modify: `languages/python/{flask,fastapi,django,generic}_analyzer.py` (`run_baseline_checks` appends taint findings), `languages/python/__init__.py` (`postprocess` -> `merge.postprocess`), `enumerator.py` (`_run_frameworks`: after running a language's frameworks, if the language package has `postprocess`, replace that language's results with `postprocess(results)`), `checks/py/owner.py` (owner emits the budget note), `README.md` (coverage row)

**Interfaces:**
- Produces:
  - `rules_taint.route_findings(project, routes: list[Route], framework: str) -> list[Finding]` -- runs `entries_for_route` for every route, collects hits with labels, and builds one finding per `(rule, module file, sink line)`:
    - `route` = the first caller route with `meta.get("api_surface") is True`, else the first by `(file, line)`; `description` ends with `"Reached from: "` + up to 10 `"METHOD path (file:line)"` entries + `", and N more"`.
    - Severity: tainted `request`/`event` -> `high` for SQLI-001, CMD-001, PY-INJ-001..004, PY-SSTI-001, DESER-001, SSRF-001, PATH-001, XML-001; `medium` for REDIRECT-001, SORT-001, PY-RES-004, PY-LOG-001; `upstream`-only labels -> rule `PY-CONSUME-001` (severity `high` for sql/cmd/code/deser/ssti/path kinds, `medium` otherwise), the description naming the sink kind.
    - Titles and descriptions: one line naming the sink and the source kind, then a fix hint per kind (bound parameters; argument lists without a shell; avoid eval; `safe_join`/`secure_filename`; `url_has_allowed_host_and_scheme`; allowlist hosts; `yaml.safe_load`/no pickle on untrusted data; `defusedxml`; escape filters; lazy logging arguments; do not compile user patterns).
  - `rules_taint.project_findings(project) -> list[Finding]` -- one pass over every function of every non-test module with no parameter seeds (global sources and upstream calls still taint): emits tainted hits as above (route `None`), and for sinks with untainted, non-constant triggering arguments a `confidence="REVIEW"` finding (severity one step lower than the tainted one; title prefixed "Review:"). Hits with `constant=True` are dropped.
  - Finding `owasp` is left empty (tagged later by `tag_results`); `Finding.api_surface` is set from the chosen route's `meta["api_surface"]` when present.
  - Each web analyzer's `run_baseline_checks` appends `route_findings(project, routes, self.framework)`; the owner analyzer (via `owner.project_level`) appends `project_findings(project)` and the summary cache's `cut_off_note()`; `generic` gets both through the owner path.
  - `merge.postprocess(results: list[ScanResult]) -> list[ScanResult]` -- for Python results only: findings with the same `(check_id, file, line)` across results are merged into the one in the result whose framework is earliest in `OWNER_ORDER`; a route-attached finding beats a route-less one; a non-REVIEW beats a REVIEW one; caller lists in descriptions are unioned (keep the "Reached from" list deduplicated and capped at 10 + "and N more").

- [ ] **Step 1: Write the failing tests** (use `tests/pytaint.run`; for the cross-framework case call `enumerator.enumerate_target`)

```python
# tests/test_py_rules_taint.py
import enumerator
from pyfix import make_tree
from checks.py.project import clear_project_cache
from pytaint import run

def ids(fs):
    return {(f.check_id, f.file.replace("\\", "/"), f.line, f.confidence) for f in fs}

def test_flask_route_sql_injection_in_repo_module(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "repo.py": "def find(cur, n):\n    cur.execute(f\"SELECT * FROM u WHERE n='{n}'\")\n",
        "app.py": "import sqlite3\nfrom flask import Flask, request\nfrom repo import find\napp = Flask(__name__)\n"
                  "@app.route('/s')\ndef s():\n    find(sqlite3.connect('x').cursor(), request.args['n'])\n    return ''\n"}, "flask")
    f = next(f for f in fs if f.check_id == "SQLI-001")
    assert (f.file.replace("\\", "/"), f.line, f.severity, f.confidence) == ("repo.py", 2, "high", None)
    assert f.route is not None and f.route.path == "/s" and "Reached from: GET /s" in f.description

def test_fastapi_param_to_command(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "fastapi\n", "main.py":
        "import os\nfrom fastapi import FastAPI\napp = FastAPI()\n@app.get('/x')\ndef x(cmd: str):\n    os.system(cmd)\n"}, "fastapi")
    assert ("CMD-001", "main.py", 6, None) in ids(fs)

def test_typed_param_is_not_tainted_but_review(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "fastapi\n", "main.py":
        "import os\nfrom fastapi import FastAPI\napp = FastAPI()\n@app.get('/x')\ndef x(n: int):\n    os.system('kill ' + str(n))\n"}, "fastapi")
    assert ("CMD-001", "main.py", 6, None) not in ids(fs)

def test_review_fallback_for_unreached_non_constant_sink(tmp_path):
    fs = run(tmp_path, {"tool.py": "import os\ndef go(c):\n    os.system(c)\n", "k.py": "x = 1\n"}, "generic")
    assert ("CMD-001", "tool.py", 3, "REVIEW") in ids(fs)

def test_constant_sink_not_reported(tmp_path):
    fs = run(tmp_path, {"tool.py": "import os\ndef go():\n    os.system('ls')\n"}, "generic")
    assert not any(f.check_id == "CMD-001" for f in fs)

def test_upstream_consumption(tmp_path):
    fs = run(tmp_path, {"tool.py": "import requests, pickle\ndef go(u):\n    pickle.loads(requests.get(u).content)\n"}, "generic")
    assert any(f.check_id == "PY-CONSUME-001" and f.line == 3 for f in fs)

def test_one_finding_across_flask_and_fastapi(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "flask\nfastapi\n",
        "shared.py": "import os\ndef run_cmd(c):\n    os.system(c)\n",
        "fl.py": "from flask import Flask, request\nfrom shared import run_cmd\napp = Flask(__name__)\n"
                 "@app.route('/f')\ndef f():\n    run_cmd(request.args['c'])\n    return ''\n",
        "fa.py": "from fastapi import FastAPI\nfrom shared import run_cmd\napi = FastAPI()\n"
                 "@api.get('/a')\ndef a(c: str):\n    run_cmd(c)\n"})
    res = [r for r in enumerator.enumerate_target(tmp_path) if r.language == "python"]
    hits = [(r.framework, f) for r in res for f in r.findings if f.check_id == "CMD-001" and f.line == 3]
    assert len(hits) == 1 and hits[0][0] == "flask"
    assert "/f" in hits[0][1].description and "/a" in hits[0][1].description
```

(Add tests: Django view `pickle.loads(request.body)` -> DESER-001 high; REDIRECT-001 from `redirect(request.args['next'])` medium and suppressed by `url_has_allowed_host_and_scheme`; a budget-cut scan has the budget note exactly once.)

- [ ] **Step 2: Run to verify failure** -- FAIL.
- [ ] **Step 3: Implement** per Interfaces. The enumerator change is generic: `module = LANGUAGE_MODULES[language_name]; if hasattr(module, "postprocess"): results[start:] = module.postprocess(results[start:])`, applied right after that language's frameworks ran (both in the forced and the detected path).
- [ ] **Step 4: Run** `PYTEST tests/test_py_rules_taint.py tests/test_py_owner.py tests/test_py_smoke.py tests/test_flask_analyzer.py tests/test_fastapi_analyzer.py tests/test_django_analyzer.py tests/test_owasp_readme.py tests/test_owasp_all_rules.py -v`; regenerate the README python row (new ids now reachable); then the suite without .NET once. Existing assertions that a route has no findings may need to tolerate new taint findings only if the fixture genuinely contains a sink -- name any changed assertion in the commit message.
- [ ] **Step 5: Commit** -- `"Python taint findings: one per sink, route attribution, REVIEW fallback, cross-framework merge"`.

---

### Task 7: Template XSS and SSTI

**Files:**
- Create: `checks/py/templates.py`, `tests/test_py_templates.py`
- Modify: `checks/py/rules_taint.py` (route and project passes call the template module), `checks/py/taint_tables.py` (render-call table)

**Interfaces:**
- Produces:
  - `TEMPLATE_EXTS = (".html", ".htm", ".jinja", ".jinja2", ".j2", ".djhtml", ".txt.j2")`; template roots: every `templates/` directory, `Flask(..., template_folder=...)` literals, `Jinja2Templates(directory=...)` literals, Django `TEMPLATES[...]["DIRS"]` literals (string paths or `BASE_DIR / "x"` forms).
  - `find_template(project, name: str) -> Path | None` (first match across roots; Django app `templates/` dirs included).
  - `scan_template(path: Path) -> TemplateScan` with `safe_vars: dict[str, list[int]]` (vars rendered with `|safe`, `|safe` inside filters chain, or inside `{% autoescape false|off %}` blocks -> line numbers), `attr_vars: dict[str, list[int]]` (vars inside `href=`/`src=`/`action=`/`on*=` attribute values or `<script>` blocks), `includes: list[str]` (`{% include %}`/`{% extends %}` names).
  - Render calls (table in `taint_tables`): `flask.render_template(name, **ctx)`, `*.TemplateResponse(name, ctx_dict)` (Starlette/FastAPI `Jinja2Templates`), `django.shortcuts.render(request, name, ctx)`, `django.template.response.TemplateResponse(request, name, ctx)`, `django.template.loader.render_to_string(name, ctx)`. The solver reports per-variable taint for literal template names and literal context keys.
  - Rules:
    - `PY-XSS-001` (high when the variable's taint is request/event/upstream; `confidence="REVIEW"` medium when untainted or unresolved): a context variable that reaches `safe_vars` or `attr_vars` of the template (or an included template); also `markupsafe.Markup(x)` / `django.utils.safestring.mark_safe(x)` with a tainted argument in code (solver sink kind `html`).
    - `PY-XSS-002` (medium): `jinja2.Environment(...)` without `autoescape=True` or `select_autoescape(...)`; Django `TEMPLATES` with `OPTIONS["autoescape"] = False`.
    - `PY-XSS-003` (high): a tainted string returned in `flask.make_response`/`flask.Response`/`django.http.HttpResponse`/`fastapi.responses.HTMLResponse`/`starlette.responses.HTMLResponse` whose content type is HTML or unspecified (for Flask/Django the default is HTML), or a tainted f-string/`%`/`+` returned directly from a Flask view (Flask renders `str` returns as HTML). `escape`/`format_html` sanitize (`SANITIZERS["html"]`).
  - Findings anchor at the template file and line for `|safe`/attribute cases (route from the render call's caller), and at the code line for Markup/mark_safe/XSS-003.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_py_templates.py
from pytaint import run

def test_safe_filter_with_tainted_context(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "templates/p.html": "<p>{{ bio|safe }}</p>\n<p>{{ name }}</p>\n",
        "app.py": "from flask import Flask, request, render_template\napp = Flask(__name__)\n"
                  "@app.route('/p')\ndef p():\n    return render_template('p.html', bio=request.args['b'], name='x')\n"}, "flask")
    hits = [(f.check_id, f.file.replace("\\", "/"), f.line, f.confidence) for f in fs if f.check_id.startswith("PY-XSS")]
    assert ("PY-XSS-001", "templates/p.html", 1, None) in hits
    assert not any(h[2] == 2 for h in hits)

def test_href_attribute_context(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "templates/l.html": "<a href=\"{{ url }}\">x</a>\n",
        "app.py": "from flask import Flask, request, render_template\napp = Flask(__name__)\n"
                  "@app.route('/l')\ndef l():\n    return render_template('l.html', url=request.args['u'])\n"}, "flask")
    assert any(f.check_id == "PY-XSS-001" and f.line == 1 for f in fs)

def test_autoescape_off_environment(tmp_path):
    fs = run(tmp_path, {"t.py": "import jinja2\nenv = jinja2.Environment(loader=None)\n"}, "generic")
    assert any(f.check_id == "PY-XSS-002" and f.line == 2 for f in fs)

def test_raw_html_response(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "fastapi\n", "main.py":
        "from fastapi import FastAPI\nfrom fastapi.responses import HTMLResponse\napp = FastAPI()\n"
        "@app.get('/h')\ndef h(n: str):\n    return HTMLResponse(f'<h1>{n}</h1>')\n"}, "fastapi")
    assert any(f.check_id == "PY-XSS-003" and f.line == 6 for f in fs)

def test_ssti(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n", "app.py":
        "from flask import Flask, request, render_template_string\napp = Flask(__name__)\n"
        "@app.route('/t')\ndef t():\n    return render_template_string(request.args['t'])\n"}, "flask")
    assert any(f.check_id == "PY-SSTI-001" and f.severity == "high" for f in fs)
```

(Add: Django `render(request, 't.html', {'x': request.GET['x']})` with `{% autoescape off %}{{ x }}{% endautoescape %}` -> PY-XSS-001; `{{ x|safe }}` with an untainted variable -> PY-XSS-001 REVIEW; `escape()`-wrapped HTML response -> no PY-XSS-003; an included template's `|safe` is found.)

- [ ] **Step 2: Run to verify failure** -- FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `PYTEST tests/test_py_templates.py tests/test_py_rules_taint.py tests/test_owasp_readme.py -v` -- PASS; README row regenerated if needed; suite without .NET once.
- [ ] **Step 5: Commit** -- `"Python template XSS (|safe, autoescape off, attribute contexts), raw HTML responses and SSTI"`.

---

### Task 8: Lambda on the engine

**Files:**
- Modify: `checks/aws_lambda.py` (taint sinks via the engine), `languages/python/lambda_analyzer.py` (stamp `Finding.api_surface`, drop the "intra-module only" note), `checks/py/rules_taint.py` (Lambda entry point)
- Create: `tests/test_py_lambda_engine.py`

**Interfaces:**
- Consumes: `entries_for_lambda`, `rules_taint`, `taint_tables` (`SinkSpec.lambda_rule`).
- Produces:
  - `checks/aws_lambda.scan_project(root)` keeps its signature and return shape; LMB-001..006 and LMB-016 come from the engine with the SAME ids, titles, severities, descriptions and lines as today (copy the current strings from `_Checker.call`); non-taint LMB rules (007..015, 017, 018) and LMB-019 stay as they are. On Lambda handlers the LMB id is used instead of the web id (`SinkSpec.lambda_rule`); overlapping web rules for the same node are not emitted from the Lambda path (PY-ERR-001/LMB-012, PY-RES-001/LMB-009, PY-CRY-006/LMB-008 overlaps come in Plan 3 and follow the same rule).
  - The engine now follows helpers in other modules and `self` attributes for Lambda too (gain: cross-module flows).
  - `LambdaAnalyzer.analyze` sets `finding.api_surface = True` for findings whose line falls inside an API Gateway / function-URL handler's range (EntryPoint trigger guess `"API Gateway"`/`"Function URL"`), `False` for other triggers, `None` for findings outside handlers.
  - The old note "Taint tracking is intra-module only..." is removed; when the engine was cut off by the budget the owner note covers it.

- [ ] **Step 1: Write the failing tests**

```python
# tests/test_py_lambda_engine.py
from pyfix import make_tree
from checks.py.project import clear_project_cache
from checks import aws_lambda
from languages.python.lambda_analyzer import LambdaAnalyzer

def test_cross_module_helper_is_followed(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {
        "fn/db.py": "def q(cur, n):\n    cur.execute(f\"SELECT * FROM t WHERE n='{n}'\")\n",
        "fn/handler.py": "import sqlite3\nfrom db import q\ndef handler(event, context):\n    q(sqlite3.connect(':memory:').cursor(), event['n'])\n"})
    fs, _ = aws_lambda.scan_project(tmp_path)
    assert any(f.check_id == "LMB-004" and f.file.replace('\\', '/') == "fn/db.py" and f.severity == "high" for f in fs)

def test_api_surface_stamped_by_trigger(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"fn/h.py": "import os\ndef handler(event, context):\n    os.system(event['body'])\n"
                                     "    return {'statusCode': 200}\n"})
    res = LambdaAnalyzer(tmp_path).analyze()
    f = next(f for f in res.findings if f.check_id == "LMB-001")
    assert f.api_surface is True
```

(Add: an SQS-shaped handler (`for r in event['Records']: ... r['body']`) -> `api_surface is False`; no `SQLI-001`/`CMD-001` web ids are emitted for Lambda handler sinks.)

- [ ] **Step 2: Run to verify failure** -- FAIL.
- [ ] **Step 3: Implement.** Do not edit `tests/test_infra.py` or `tests/test_iac_context.py`; if an assertion there breaks, stop and report BLOCKED with the failing assertion (spec decision 4).
- [ ] **Step 4: Run** `PYTEST tests/test_py_lambda_engine.py tests/test_infra.py tests/test_iac_context.py tests/test_py_rules_taint.py -v` -- PASS; suite without .NET once.
- [ ] **Step 5: Commit** -- `"Lambda taint rules on the shared Python engine; API surface stamped by trigger"`.

---

### Task 9: Docs, smoke fixture and full verification

**Files:**
- Modify: `languages/python/README.md` (Taint and Templates sections; Lambda section updated; "What still needs a human" trimmed of the now-false "no SQL/command/path/SSRF checks" bullets), `README.md` (coverage row if changed), `tests/fixtures/python_smoke/` and `tests/test_py_smoke.py` (one tainted SQL sink reached from the Flask route, asserted as `SQLI-001` high attached to `/account` or a new `/search` route)

- [ ] **Step 1:** Extend the smoke fixture and test; run `PYTEST tests/test_py_smoke.py -v` -- PASS.
- [ ] **Step 2:** Write the README sections: sources per framework, propagation and summaries, sanitizers, sinks table (rule id, kind, examples), REVIEW fallback, budget and its environment variables, templates, Lambda engine and LMB ids, known limits (attributes on arbitrary objects beyond `self`, data round-tripped through stores, dynamic dispatch, decorators that change arguments).
- [ ] **Step 3:** Run the TRUE full suite (`PYTEST -q`, including .NET; background, long timeout; if the .NET tests stall over 30 minutes from machine load, stop and run them separately with `PYTEST -x -q tests/test_dnl_* tests/test_aspnet*`), plus `tests/test_owasp_readme.py` and `tests/test_owasp_all_rules.py`.
- [ ] **Step 4: Commit** -- `"Python taint: smoke fixture, README taint and template sections"`.
