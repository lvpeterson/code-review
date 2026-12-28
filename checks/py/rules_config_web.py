"""Flask and FastAPI configuration rules: framework rules `flask_config` and `asgi_config`, code
rules `cookie_calls` and `logging_disabled`.

Settings come from the configuration model (`config_model.flask_apps` / `asgi_apps`), library calls
from `call_sites`. The config policy is that of `rules_config_django`: a readable insecure value
gives the listed severity, an unreadable one the same id at REVIEW one lower, an environment read
nothing (`os.getenv("X")` without a default ships None), and a missing setting is REVIEW when the
app's configuration could not be read completely. A finding is cleared only on evidence that covers
it: an unread splat, list element or app is never taken as safe.

`flask_config` also keeps the reach of the earlier Flask debug check: every `<x>.run(debug=True)`
and `<x>.debug = True` in any scanned file, whether or not `<x>` is a known app.
"""
from __future__ import annotations

import ast
import re
from types import SimpleNamespace
from typing import Iterator, Optional

from checks import config as config_checks
from checks.py import config_model as cm
from checks.py import env as pyenv
from checks.py import rulebase
from checks.py.callgraph import _dotted, callees
from checks.py.entry import handler_functions
from checks.py.project import Module, PyProject
from checks.py.rulebase import any_api, app_modules, call_sites, py_finding
from checks.py.rules_config_django import (_LOWER, _Report, _bad_samesite, _num, _over, _regex_verdict, _scalar,
                                          _show, _slots)
from core.fsutil import iter_files, read_text_safe

_MAX_AGE = 2592000
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
_REGEX_CHARS = "*\\]?$^[]()"  # what flask-cors takes as the sign that an origin string is a pattern
_COOKIE_NAME = re.compile(r"(?i)sess|token|auth|jwt|remember")  # and `sid` as a whole word: not `sidebar`
_SENSITIVE = frozenset({"reset", "resets", "forgot", "forgotten", "invite", "invites", "invitation",
                        "verify", "verification"})
_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_DEV_GUARD_SETTINGS = "settings"
_DEV_ENV = frozenset({"dev", "development", "debug"})
# compared with a debug variable, only these mean "this is development"
_DEV_ON = frozenset({"true", "1", "yes", "on", "dev", "development", "debug", "local", "test", "testing"})
# variables that name the environment, and the values of one that only mean development (P44)
_ENV_NAMES = frozenset({"FLASK_ENV", "ENV", "APP_ENV", "ENVIRONMENT", "DJANGO_ENV", "STAGE"})
_ENV_DEV = frozenset({"development", "dev", "local", "test", "testing", "debug"})
_PRODUCTION = frozenset({"prod", "production"})
_DEV_ENV_FILL = frozenset({"flask", "app", "is", "mode", "fastapi", "django", "api", "server", "local"})


# -- shared helpers ---------------------------------------------------------------------------------


class _WebReport(_Report):
    """The Django report builder, anchored at an explicit location (no settings-module wording)."""

    def at(self, file: str, line: int, rid: str, severity: str, review: bool, title: str, desc: str,
           setting: str = "") -> None:
        view = SimpleNamespace(file=file, module="")
        self.add(view, rid, setting or title, severity, review, title, desc, cm.Value("const", None, file, line))


def _dedupe(findings: list) -> list:
    """One finding per rule, location and title: a certain one wins over a REVIEW one."""
    rank = {"high": 3, "medium": 2, "low": 1, "info": 0}
    best: dict = {}
    for f in findings:
        key = (f.check_id, f.file, f.line, f.title)
        cur = best.get(key)
        if cur is None or (f.confidence is None, rank[f.severity]) > (cur.confidence is None, rank[cur.severity]):
            best[key] = f
    return list(best.values())


def _rel(project: PyProject, module: str) -> str:
    return str(project.module(module).pf.rel).replace("\\", "/")


def _dotted_q(project: PyProject, module: str, node) -> str:
    d = _dotted(node)
    return project.qualify(module, d) if d else ""


def _read(project: PyProject, pair) -> cm.Value:
    return cm.read_value(project, pair[0], pair[1])


def _call_opts(site) -> tuple:
    """(keyword name -> (module, node), has a `**` splat)."""
    opts = {k.arg: (site.module, k.value) for k in site.call.keywords if k.arg is not None}
    return opts, any(k.arg is None for k in site.call.keywords)


def _is_app_node(node, apps: list) -> bool:
    name = _dotted(node).rsplit(".", 1)[-1]
    return name in ("app", "current_app", "application") or any(name == a.name for a in apps)


def _guard_value(project: PyProject, module: str, n, apps: list) -> Optional[bool]:
    """What a condition is in production, for the guards that only mean development or testing."""
    env = _dev_env(project, module, n)
    if env is not None and not env[0]:  # a truthy default is on where the variable is not set
        return False
    if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.Not):
        r = _guard_value(project, module, n.operand, apps)
        return None if r is None else not r
    if isinstance(n, ast.BoolOp):
        rs = [_guard_value(project, module, x, apps) for x in n.values]
        hit = isinstance(n.op, ast.Or)
        if any(r is hit for r in rs):
            return hit
        return (not hit) if all(r is (not hit) for r in rs) else None
    if isinstance(n, ast.Name):
        return False if n.id == "DEBUG" else None
    if isinstance(n, ast.Attribute):
        if n.attr == "DEBUG" and _dotted_q(project, module, n.value).rsplit(".", 1)[-1] == _DEV_GUARD_SETTINGS:
            return False
        return False if n.attr == "debug" and _is_app_node(n.value, apps) else None
    if isinstance(n, ast.Subscript):
        return False if _config_key(n) == "DEBUG" else None
    if isinstance(n, ast.Compare) and len(n.ops) == 1:
        op, a, b = n.ops[0], n.left, n.comparators[0]
        if isinstance(op, (ast.In, ast.NotIn)):
            if isinstance(a, ast.Constant) and a.value == "test" and _dotted_q(project, module, b) == "sys.argv":
                return isinstance(op, ast.NotIn)
        elif isinstance(op, (ast.Eq, ast.NotEq)):
            for x, y in ((a, b), (b, a)):
                default = _dev_env(project, module, x)
                if default is not None and isinstance(y, ast.Constant) and isinstance(y.value, str) \
                        and y.value.lower() in _DEV_ON and default[0] != y.value:
                    return isinstance(op, ast.NotEq)
                if isinstance(y, ast.Constant) and y.value == "development" and _config_key(x) == "ENV":
                    return isinstance(op, ast.NotEq)
                if isinstance(y, ast.Constant) and isinstance(y.value, str):
                    name = _env_name(project, module, x)
                    if name is None:
                        continue
                    default = name[0]
                    if y.value.lower() in _ENV_DEV \
                            and not (isinstance(default, str) and default.lower() in _DEV_ON):
                        return isinstance(op, ast.NotEq)
                    # `!= "production"` where "production" is what ships
                    if isinstance(op, ast.NotEq) and y.value in _PRODUCTION and default == y.value:
                        return False
        if isinstance(op, ast.NotIn) and isinstance(b, (ast.Tuple, ast.List, ast.Set)) \
                and all(isinstance(e, ast.Constant) and e.value in _PRODUCTION for e in b.elts):
            name = _env_name(project, module, a)
            if name is not None and name[0] in [e.value for e in b.elts]:
                return False
    return None


def _env_read(project: PyProject, module: str, n) -> Optional[tuple]:
    """(variable name, default) of an environment read with a literal name and default."""
    default = None
    if isinstance(n, ast.Subscript) and _dotted_q(project, module, n.value) == "os.environ":
        key = n.slice
    elif isinstance(n, ast.Call) and _dotted_q(project, module, n.func) in ("os.environ.get", "os.getenv") \
            and n.args:
        key = n.args[0]
        node = n.args[1] if len(n.args) > 1 else next((k.value for k in n.keywords if k.arg == "default"), None)
        if node is not None:
            if not isinstance(node, ast.Constant):
                return None
            default = node.value
    else:
        return None
    if not (isinstance(key, ast.Constant) and isinstance(key.value, str)):
        return None
    return key.value, default


def _dev_env(project: PyProject, module: str, n) -> Optional[tuple]:
    """(default,) for a read of an environment variable that only a developer sets (`DEV`,
    `FLASK_DEBUG`) and that is off when it is not set, else None."""
    read = _env_read(project, module, n)
    if read is None:
        return None
    words = {w.lower() for w in _WORDS.findall(read[0])}
    return (read[1],) if words & _DEV_ENV and words <= _DEV_ENV | _DEV_ENV_FILL else None


def _bindings(project: PyProject, module: str) -> tuple:
    """(how often each name is bound in a module, the attribute names assigned anywhere)."""
    cache = project.__dict__.setdefault("_web_bindings", {})
    if None not in cache:
        cache[None] = {n.attr for mod in project.iter_modules(include_tests=True) for n in ast.walk(mod.pf.tree)
                       if isinstance(n, ast.Attribute) and not isinstance(n.ctx, ast.Load)}
    if module not in cache:
        names: dict = {}
        for n in ast.walk(project.module(module).pf.tree):
            name = n.id if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load) \
                else n.arg if isinstance(n, ast.arg) else None
            if name:
                names[name] = names.get(name, 0) + 1
        cache[module] = names
    return cache[module], cache[None]


def _env_name(project: PyProject, module: str, n) -> Optional[tuple]:
    """(default,) when `n` reads a variable that names the environment (`ENV`, `FLASK_ENV`):
    the read itself, or a name bound once to it and never rebound."""
    if isinstance(n, (ast.Name, ast.Attribute)):
        dotted = _dotted(n)
        sym = project.resolve(module, dotted) if dotted else None
        if sym is None or sym.kind != "assign" or "." in sym.qualname:
            return None
        names, attributes = _bindings(project, sym.module)
        if names.get(sym.qualname) != 1 or sym.qualname in attributes:
            return None
        if module != sym.module and _bindings(project, module)[0].get(dotted.split(".")[0]):
            return None
        module, n = sym.module, getattr(sym.node, "value", None)
    read = _env_read(project, module, n)
    if read is None or read[0] not in _ENV_NAMES or read[0] in _env_writes(project):
        return None
    return (read[1],)


def _env_writes(project: PyProject) -> set:
    """Environment variables the code itself sets: what ships is then not the read's default."""
    cache = project.__dict__.setdefault("_web_env_writes", {})
    if None not in cache:
        out = cache[None] = set()
        for mod in project.iter_modules():
            for n in ast.walk(mod.pf.tree):
                key = None
                if isinstance(n, ast.Subscript) and not isinstance(n.ctx, ast.Load) \
                        and _dotted_q(project, mod.name, n.value) == "os.environ":
                    key = n.slice
                elif isinstance(n, ast.Call) and n.args \
                        and _dotted_q(project, mod.name, n.func) == "os.environ.setdefault":
                    key = n.args[0]
                if isinstance(key, ast.Constant):
                    out.add(key.value)
    return cache[None]


def _ships_debug(project: PyProject, module: str, test, apps: list) -> bool:
    """True when a debug flag the condition tests is readably on in what ships: the guarded code
    then runs in production."""
    def on(v) -> bool:
        return v is not None and v.state == "const" and bool(v.value)

    for n in ast.walk(test):
        app_debug = (isinstance(n, ast.Attribute) and n.attr == "debug" and _is_app_node(n.value, apps)) \
            or _config_key(n) == "DEBUG"
        if app_debug:
            if any(on(getattr(a, "values", {}).get("DEBUG")) or on(getattr(a, "kwargs", {}).get("debug"))
                   for a in apps):
                return True
        elif (isinstance(n, ast.Name) and n.id == "DEBUG") or (isinstance(n, ast.Attribute) and n.attr == "DEBUG"):
            if on(cm.read_value(project, module, n)):
                return True
    return False


def _config_key(n) -> Optional[str]:
    if isinstance(n, ast.Subscript) and isinstance(n.value, ast.Attribute) and n.value.attr == "config" \
            and isinstance(n.slice, ast.Constant):
        return n.slice.value
    return None


def _dev_only(project: PyProject, mod: Module, apps: list) -> set:
    """ids of the nodes that only run in development or testing."""
    cache = project.__dict__.setdefault("_web_dev_only", {})
    hit = cache.get(mod.name)
    if hit is not None:
        return hit
    hit = cache[mod.name] = set()

    def mark(nodes) -> None:
        for n in nodes:
            hit.update(id(x) for x in ast.walk(n))

    for n in ast.walk(mod.pf.tree):
        if isinstance(n, ast.If):
            r = _guard_value(project, mod.name, n.test, apps)
            if r is not None and not _ships_debug(project, mod.name, n.test, apps):
                mark(n.orelse if r else n.body)
        elif isinstance(n, ast.ClassDef) and pyenv.is_dev_class(n.name):
            mark(n.body)
    return hit


def _guarded(project: PyProject, site, apps: list) -> bool:
    return id(site.call) in _dev_only(project, project.module(site.module), apps)


def _all_apps(project: PyProject) -> list:
    return cm.flask_apps(project) + cm.asgi_apps(project)


def _decorators(project: PyProject) -> Iterator[tuple]:
    for mod in app_modules(project):
        for node in ast.walk(mod.pf.tree):
            if isinstance(node, _FUNCS + (ast.ClassDef,)):
                for d in node.decorator_list:
                    yield mod, node, d


def _instance_sites(project: PyProject, ctor: str) -> Iterator[tuple]:
    """(call site, options, splat, app argument or None) for every `ctor(...)` and every
    `<instance>.init_app(...)` of one, with the constructor's options under the call's."""
    sites = call_sites(project)
    ctors: dict = {}  # qualified name bound to an instance -> (options, splat, site)
    calls = [s for s in sites if s.qualified.split(".")[-1] == ctor.split(".")[-1]
             and s.qualified.split(".")[0] == ctor.split(".")[0]]
    by_id = {id(s.call): s for s in calls}
    for mod in app_modules(project):
        for st in ast.walk(mod.pf.tree):
            if isinstance(st, ast.Assign) and id(st.value) in by_id:
                for t in st.targets:
                    d = _dotted(t)
                    if d:
                        ctors[f"{mod.name}.{d}"] = id(st.value)
    initialised: set = set()
    for s in sites:
        f = s.call.func
        if not (isinstance(f, ast.Attribute) and f.attr == "init_app"):
            continue
        d = _dotted(f.value)
        if not d:
            continue
        q = project.qualify(s.module, d)
        key = ctors.get(q) or ctors.get(f"{s.module}.{d}")
        if key is None:
            continue
        initialised.add(key)
        opts, splat = _call_opts(by_id[key])
        more, more_splat = _call_opts(s)
        opts.update(more)
        yield s, opts, splat or more_splat, (s.module, s.call.args[0]) if s.call.args else None
    for s in calls:
        if id(s.call) in initialised and not s.call.args and "app" not in _call_opts(s)[0]:
            continue
        opts, splat = _call_opts(s)
        app = (s.module, s.call.args[0]) if s.call.args else opts.get("app")
        yield s, opts, splat, app


def _apps_for(project: PyProject, pair, apps: list) -> list:
    """The Flask apps an app expression names; every app when it cannot be told."""
    if pair is None:
        return apps
    module, node = pair
    d = _dotted(node)
    q = project.qualify(module, d) if d else ""
    found = [a for a in apps if d and (q == f"{a.module}.{a.name}" or (a.module == module and a.name == d))]
    return found or apps


# -- CONFIG-001 debug -------------------------------------------------------------------------------

_DEBUG_TITLE = "Debug mode appears to be enabled"


def _debug_reach(project: PyProject, routes: list, framework: str) -> list:
    """`<x>.run(debug=True)` and `<x>.debug = True` on any object in any file: the reach of the
    earlier Flask check, which nothing may fall out of. In a test file or behind a development
    guard it is a REVIEW item."""
    out: list = []
    for rel, line, desc, dev in _debug_sites(project):
        f = config_checks.debug_mode_finding(rel, line, desc)
        f.api_surface = any_api(routes)
        if dev:
            f.severity, f.confidence = "low", "REVIEW"
            f.description += " It is in a test file or behind a development guard."
            f._dev_site = True  # type: ignore[attr-defined]
        out.append(f)
    return out


def _debug_sites(project: PyProject) -> list:
    """(file, line, text, development or test only) of each site `_debug_reach` reports. It reads
    every file, and each web analyzer of a scan asks, so it is worked out once per project."""
    hit = project.__dict__.get("_web_debug_sites")
    if hit is not None:
        return hit
    from languages.python._ast_utils import dotted_name, literal, parse_source  # lazy: avoids a cycle

    out: list = []
    apps = _all_apps(project)
    for py_file in iter_files(project.root, (".py",)):
        rel = str(py_file.relative_to(project.root)).replace("\\", "/")
        mod = project.module_for_rel(rel)
        tree = mod.pf.tree if mod else parse_source(read_text_safe(py_file), str(py_file))
        if tree is None:
            continue
        dev = _dev_only(project, mod, apps) if mod else set()
        for node in ast.walk(tree):
            desc = None
            if isinstance(node, ast.Call):
                d = dotted_name(node.func)
                if d and d.rsplit(".", 1)[-1] == "run" and any(
                        k.arg == "debug" and literal(k.value) is True for k in node.keywords):
                    desc = f"{d}(debug=True)"
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    d = dotted_name(target)
                    if d and d.rsplit(".", 1)[-1] == "debug" and literal(node.value) is True:
                        desc = f"{d} = True"
            if desc:
                out.append((rel, node.lineno, desc, id(node) in dev or pyenv.is_test_file(rel)))
    project.__dict__["_web_debug_sites"] = out
    return out


def _debug_value(rep: _WebReport, v: cm.Value, file: str, line: int, what: str) -> None:
    if v.state == "const" and v.value:
        rep.at(file, line, "CONFIG-001", "medium", False, _DEBUG_TITLE, f"{what} = {_show(v.value)}")
    elif v.state == "unknown":
        rep.at(file, line, "CONFIG-001", "medium", True, _DEBUG_TITLE,
               f"{what} could not be read and may enable debug mode")


def _flask_debug(project: PyProject, routes: list, framework: str) -> list:
    rep = _WebReport(any_api(routes))
    apps = cm.flask_apps(project)
    every = apps + cm.asgi_apps(project)
    for app in apps:
        v = app.values.get("DEBUG")
        if v is not None:
            _debug_value(rep, v, v.file or app.file, v.line or app.line, "DEBUG")
    for s in call_sites(project):
        f = s.call.func
        if s.qualified in ("werkzeug.serving.run_simple", "werkzeug.run_simple"):
            opts, splat = _call_opts(s)
            pair = opts.get("use_debugger") or ((s.module, s.call.args[4]) if len(s.call.args) > 4 else None)
            if _guarded(project, s, every) or (pair is None and not splat):
                continue
            v = _read(project, pair) if pair else cm.Value("unknown")
            title = "Werkzeug interactive debugger is enabled"
            if v.state == "const" and v.value:
                rep.at(_rel(project, s.module), s.call.lineno, "CONFIG-001", "high", False, title,
                       "run_simple(use_debugger=True)")
            elif v.state == "unknown":
                rep.at(_rel(project, s.module), s.call.lineno, "CONFIG-001", "high", True, title,
                       "run_simple(use_debugger=...) could not be read")
        elif s.qualified in ("werkzeug.debug.DebuggedApplication", "werkzeug.DebuggedApplication"):
            if not _guarded(project, s, every):
                rep.at(_rel(project, s.module), s.call.lineno, "CONFIG-001", "high", False,
                       "Werkzeug interactive debugger is enabled", "DebuggedApplication wraps the application")
        elif isinstance(f, ast.Attribute) and f.attr == "run" and not s.qualified.startswith(("asyncio.", "subprocess.")):
            opts, splat = _call_opts(s)
            app_like = _is_app_node(f.value, every)
            pair = opts.get("debug")
            if (pair is None and not (splat and app_like)) or _guarded(project, s, every):
                continue
            if pair is not None:
                n = pair[1]
                if isinstance(n, ast.Attribute) and n.attr == "debug" and _is_app_node(n.value, every) \
                        or _config_key(n) == "DEBUG":
                    continue  # the app's own setting, judged above
            v = _read(project, pair) if pair else cm.Value("unknown")
            _debug_value(rep, v, _rel(project, s.module), s.call.lineno, f"{_dotted(f) or 'run'}(debug)")
    return rep.findings()


def _asgi_debug(project: PyProject, routes: list, framework: str) -> list:
    rep = _WebReport(any_api(routes))
    for app in cm.asgi_apps(project):
        v = app.kwargs.get("debug")
        if v is not None:
            _debug_value(rep, v, v.file or app.file, v.line or app.line, "debug")
    return rep.findings()


# -- CONFIG-002 CORS --------------------------------------------------------------------------------

_CORS_TITLE = "CORS allows requests from any origin"
_WORST = {"ok": 0, "review": 1, "all": 2}


def _worst(verdicts) -> str:
    return max(verdicts, key=_WORST.__getitem__, default="ok")


def _one_origin(x) -> str:
    if x is cm.ENV_READ:
        return "ok"
    if not isinstance(x, str):
        return "review"
    s = x.strip()
    if s in ("*", ".*"):
        return "all"
    if s.lower() == "null":
        return "review"
    if any(c in s for c in _REGEX_CHARS):
        return {"bad": "all", "review": "review", "ok": "ok"}[_regex_verdict(s)]
    return "ok"


def _compiled(project: PyProject, module: str, node) -> Optional[str]:
    if isinstance(node, ast.Call) and node.args and _dotted_q(project, module, node.func) == "re.compile":
        v = cm.read_value(project, module, node.args[0])
        if v.state == "const" and isinstance(v.value, str):
            return v.value
    return None


def _regex_origin(pattern: str) -> str:
    return {"bad": "all", "review": "review", "ok": "ok"}[_regex_verdict(pattern)]


def _origins(project: PyProject, v: cm.Value, module: str = "", node=None) -> str:
    """all / review / ok for a flask-cors `origins` value."""
    node = node if node is not None else v.node
    module = module or v.module
    if v.state == "env":
        return "ok"
    if v.state == "const":
        items = v.value if isinstance(v.value, (list, tuple, set, frozenset)) else [v.value]
        return _worst([_one_origin(x) for x in items])
    pattern = _compiled(project, module, node)
    if pattern is not None:
        return _regex_origin(pattern)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return _worst([_origins(project, cm.read_value(project, module, e), module, e) for e in node.elts])
    items = _slots(v)
    if items is not None:
        verdict = _worst([_one_origin(x) for x in items])
        return verdict if verdict != "ok" or v.partial else "review"
    return "review"


def _truth(v: cm.Value) -> str:
    """yes / no / unsure: whether a credentials flag is on."""
    if v.state == "const":
        return "yes" if v.value else "no"
    if v.state == "env" and v.optional:
        return "no"
    if v.state == "absent":
        return "no"
    return "unsure"


def _any_creds(states) -> str:
    states = list(states)
    return "yes" if "yes" in states else "unsure" if "unsure" in states else "no"


def _cors_add(rep: _WebReport, file: str, line: int, origins: str, creds: str, what: str,
              protected: Optional[bool] = None) -> None:
    """One finding. `protected` (ASGI only) is whether any route needs authentication: without
    credentials a finding is raised only then."""
    if origins == "ok":
        return
    if creds == "no" and protected is False:
        return
    review = origins == "review"
    if creds == "yes":
        severity, tail = "high", " Credentials are allowed, so any site can make authenticated requests."
    elif creds == "unsure":
        severity, tail = "high" if review else "medium", " Credentials could not be confirmed to be off."
    else:
        severity, tail = "low", ""
    text = (f"{what} allows every origin." if not review
            else f"{what} could not be read or judged completely, or may match origins on other sites.")
    rep.at(file, line, "CONFIG-002", severity, review, _CORS_TITLE, text + tail)


def _flask_cors_judge(project: PyProject, opts: dict, splat: bool, apps: list) -> list:
    """[(origins verdict, credentials)] for one CORS site or `cross_origin` decorator."""
    def config(key: str) -> list:
        return [(a, a.values.get(key)) for a in apps]

    def origins_of(pair) -> str:
        if pair is not None:
            return _origins(project, _read(project, pair), pair[0], pair[1])
        out = []
        for a, v in config("CORS_ORIGINS"):
            out.append(_origins(project, v) if v is not None else "all" if a.complete else "review")
        return "review" if splat else _worst(out) if out else "all"

    def creds_of(pair) -> str:
        if pair is not None:
            return _truth(_read(project, pair))
        states = [_truth(v) if v is not None else "no" if a.complete else "unsure"
                  for a, v in config("CORS_SUPPORTS_CREDENTIALS")]
        state = _any_creds(states)
        return "unsure" if splat and state == "no" else state

    top_o, top_c = opts.get("origins"), opts.get("supports_credentials")
    res = opts.get("resources")
    values: list = []
    if res is None:
        values = [v for _a, v in config("CORS_RESOURCES") if v is not None]
    elif not isinstance(res[1], ast.Dict):
        values = [_read(project, res)]
    out: list = []
    plain = res is None and not values

    if res is not None and isinstance(res[1], ast.Dict):
        module, node = res
        for key, val in zip(node.keys, node.values):
            if key is None:  # `**other` inside the dict
                out.append(("review", creds_of(top_c)))
                continue
            if isinstance(val, ast.Dict):
                entry = {k.value: (module, x) for k, x in zip(val.keys, val.values) if isinstance(k, ast.Constant)}
                if len(entry) != len(val.keys):
                    out.append(("review", creds_of(top_c)))
                out.append((origins_of(entry.get("origins", top_o)),
                            creds_of(entry.get("supports_credentials", top_c))))
            else:
                out += _resource_value(project, cm.read_value(project, module, val),
                                       lambda: origins_of(top_o), lambda: creds_of(top_c))
    for v in values:
        if v.state == "const" and isinstance(v.value, dict):
            for entry in v.value.values():
                if not isinstance(entry, dict):
                    out.append(("review", creds_of(top_c)))
                    continue
                o = _worst([_one_origin(x) for x in _listed(entry["origins"])]) if "origins" in entry \
                    else origins_of(top_o)
                c = ("yes" if entry["supports_credentials"] else "no") if "supports_credentials" in entry \
                    else creds_of(top_c)
                out.append((o, c))
        elif v.state == "const":  # a path or a list of paths: the top-level options apply
            plain = True
        elif v.state != "env":
            out.append(("review", creds_of(top_c)))
    if plain or splat:
        out.append((origins_of(top_o), creds_of(top_c)))
    return out


def _listed(x) -> list:
    return list(x) if isinstance(x, (list, tuple, set, frozenset)) else [x]


def _resource_value(project: PyProject, v: cm.Value, origins, creds) -> list:
    if v.state == "const" and isinstance(v.value, dict):
        o = _worst([_one_origin(x) for x in _listed(v.value["origins"])]) if "origins" in v.value else origins()
        c = ("yes" if v.value["supports_credentials"] else "no") if "supports_credentials" in v.value else creds()
        return [(o, c)]
    return [("review", creds())]


def _flask_cors(project: PyProject, routes: list, framework: str) -> list:
    rep = _WebReport(any_api(routes))
    apps = cm.flask_apps(project)
    sites: list = []  # (file, line, what, opts, splat, apps)
    every = _all_apps(project)
    for s, opts, splat, app in _instance_sites(project, "flask_cors.CORS"):
        if _guarded(project, s, every):
            continue
        sites.append((_rel(project, s.module), s.call.lineno, "CORS()", opts, splat, _apps_for(project, app, apps)))
    for mod, _node, d in _decorators(project):
        call = d if isinstance(d, ast.Call) else None
        q = _dotted_q(project, mod.name, call.func if call else d)
        if not (q.startswith("flask_cors.") and q.rsplit(".", 1)[-1] == "cross_origin") \
                or id(d) in _dev_only(project, mod, every):
            continue
        opts = {k.arg: (mod.name, k.value) for k in call.keywords if k.arg} if call else {}
        splat = bool(call) and any(k.arg is None for k in call.keywords)
        sites.append((str(mod.pf.rel).replace("\\", "/"), d.lineno, "@cross_origin", opts, splat, apps))
    for file, line, what, opts, splat, covered in sites:
        judged = [(o, c) for o, c in _flask_cors_judge(project, opts, splat, covered) if o != "ok"]
        if not judged:
            continue
        # the worst one: certain before unreadable, credentials before none
        o, c = max(judged, key=lambda x: (x[1] == "yes", x[1] == "unsure", x[0] == "all"))
        _cors_add(rep, file, line, o, c, what)
    return rep.findings()


def _middleware_sites(project: PyProject, leaf: str, library: tuple) -> list:
    """(options, splat or incomplete, file, line) of every use of the middleware class `leaf`: what
    the model attached to an app, plus calls it could not attach to one."""
    calls: dict = {}
    for s in call_sites(project):
        f = s.call.func
        cls = None
        if isinstance(f, ast.Attribute) and f.attr == "add_middleware":
            cls = s.call.args[0] if s.call.args else next(
                (k.value for k in s.call.keywords if k.arg == "middleware_class"), None)
        elif s.qualified.rsplit(".", 1)[-1] == "Middleware" and s.qualified.startswith(("starlette", "fastapi")):
            cls = s.call.args[0] if s.call.args else None
        elif s.qualified.rsplit(".", 1)[-1] == leaf and s.qualified.startswith(library):
            cls = f
        if cls is None:
            continue
        q = _dotted_q(project, s.module, cls)
        if q.rsplit(".", 1)[-1] != leaf:
            continue
        calls[(_rel(project, s.module), s.call.lineno)] = s
    out: list = []
    every = _all_apps(project)
    seen = {site for site, s in calls.items() if _guarded(project, s, every)}  # development only
    for app in cm.asgi_apps(project):
        for m in app.middleware:
            if m.qualified.rsplit(".", 1)[-1] != leaf:
                continue
            site = (str(m.file).replace("\\", "/"), m.line)
            if site in seen and _guarded(project, calls[site], every):
                continue
            seen.add(site)
            s = calls.get(site)
            splat = s is not None and _call_opts(s)[1]
            out.append((m.kwargs, splat or not app.complete, site[0], site[1]))
    for site, s in calls.items():
        if site not in seen:
            opts, splat = _call_opts(s)
            out.append(({k: _read(project, v) for k, v in opts.items() if k != "middleware_class"}, True,
                        site[0], site[1]))
    return out


def _asgi_cors(project: PyProject, routes: list, framework: str) -> list:
    rep = _WebReport(any_api(routes))
    protected = any(r.meta.get("auth_state") == "protected" or r.meta.get("auth_lowered") for r in routes)
    for kws, open_, file, line in _middleware_sites(project, "CORSMiddleware", ("fastapi", "starlette")):
        cred = kws.get("allow_credentials")
        creds = _truth(cred) if cred is not None else "unsure" if open_ else "no"
        verdicts: list = []
        v = kws.get("allow_origins")
        if v is not None and v.state == "const":
            items = v.value
            star = "*" in items if isinstance(items, (str, list, tuple, set, frozenset, dict)) else False
            verdicts.append("all" if star else "ok")
        elif v is not None and v.state != "env":
            items = _slots(v)
            if items is None:
                verdicts.append("review")
            elif any(x == "*" for x in items if isinstance(x, str)):
                verdicts.append("all")
            else:
                verdicts.append("review" if any(x is cm.UNREADABLE for x in items) or not v.partial else "ok")
        rx = kws.get("allow_origin_regex")
        if rx is not None and rx.state == "const":
            if rx.value is not None:  # Starlette matches the whole origin
                verdicts.append(_regex_origin(f"(?:{rx.value})\\Z") if isinstance(rx.value, str) else "review")
        elif rx is not None and rx.state != "env":
            verdicts.append("review")
        if v is None and rx is None and open_:
            verdicts.append("review")
        _cors_add(rep, file, line, _worst(verdicts), creds, "CORSMiddleware", protected)
    return rep.findings()


# -- PY-CFG-001 host header -------------------------------------------------------------------------

_HOST_TITLE = "Links are built from the request's Host header"


def _sensitive(route) -> bool:
    words = {w.lower() for text in (route.path, route.handler_name) for w in _WORDS.findall(text or "")}
    return bool(words & _SENSITIVE)


def _closure(project: PyProject, route) -> list:
    """The route's handler functions and what they call, two levels down."""
    front = list(handler_functions(project, route))
    seen = list(front)
    for _ in range(2):
        front = [c for fn in front for c in callees(project, fn) if c not in seen and c.kind != "class"]
        seen += front
    return seen


def _host_read(project: PyProject, sym, flask: bool) -> Optional[tuple]:
    """(line, what) of the first read of the Host header in a function."""
    args = sym.node.args.posonlyargs + sym.node.args.args + sym.node.args.kwonlyargs
    named = {a.arg for a in args if a.arg in ("request", "req")
             or (a.annotation is not None and _dotted(a.annotation).rsplit(".", 1)[-1] in ("Request", "HTTPConnection"))}

    def is_request(n) -> bool:
        d = _dotted(n)
        if not d:
            return False
        q = project.qualify(sym.module, d)
        return q == "flask.request" or d in named or d in ("request", "self.request")

    for n in ast.walk(sym.node):
        if isinstance(n, ast.Attribute) and is_request(n.value):
            if n.attr in (("host_url", "url_root", "host") if flask else ("base_url", "url_for")):
                return n.lineno, f"request.{n.attr}"
        key = base = None
        if isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Constant):
            base, key = n.value, n.slice.value
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "get" and n.args \
                and isinstance(n.args[0], ast.Constant):
            base, key = n.func.value, n.args[0].value
        if isinstance(key, str) and key.lower() == "host" and isinstance(base, ast.Attribute) \
                and base.attr == "headers" and is_request(base.value):
            return n.lineno, "request.headers['host']"
    return None


def _external_url(project: PyProject, sym) -> Optional[tuple]:
    for n in ast.walk(sym.node):
        if isinstance(n, ast.Call) and _dotted_q(project, sym.module, n.func) in ("flask.url_for",
                                                                              "flask.helpers.url_for"):
            for k in n.keywords:
                if k.arg is None or (k.arg == "_external"
                                     and not (isinstance(k.value, ast.Constant) and not k.value.value)):
                    return n.lineno, "url_for(_external=True)"
    return None


def _route_apps(route, apps: list) -> list:
    keys = [tuple(k) for k in route.meta.get("flask_apps") or []]
    found = [a for a in apps if (a.module, a.name) in keys]
    return found or apps


def _flask_host(project: PyProject, routes: list, framework: str) -> list:
    if framework != "flask":
        return []
    rep = _WebReport(any_api(routes))
    apps = cm.flask_apps(project)
    for route in routes:
        if not _sensitive(route) or pyenv.is_test_file(str(route.file).replace("\\", "/")):
            continue
        covered = _route_apps(route, apps)
        named = bool(covered) and all(
            (v := a.values.get("SERVER_NAME")) is not None and v.state == "const" and v.value for a in covered)
        for sym in _closure(project, route):
            hit = _host_read(project, sym, True) or (None if named else _external_url(project, sym))
            if hit:
                rep.at(_rel(project, sym.module), hit[0], "PY-CFG-001", "low", True, _HOST_TITLE,
                       f"{hit[1]} in a password-reset, invite or verification handler takes the host from the "
                       "request, so a forged Host header can point the link at another site.")
                break
    return rep.findings()


def _asgi_host(project: PyProject, routes: list, framework: str) -> list:
    apps = cm.asgi_apps(project)
    if framework != "fastapi" or not apps:
        return []

    def protected(app) -> bool:
        if not app.complete:  # added under a condition, or partly unread
            return False
        for m in app.middleware:
            if m.qualified.rsplit(".", 1)[-1] == "TrustedHostMiddleware":
                v = m.kwargs.get("allowed_hosts")
                if v is None:
                    continue
                if v.state == "env" or (v.state == "const" and isinstance(v.value, (list, tuple, set, frozenset))
                                        and "*" not in v.value):
                    return True
        return False

    if all(protected(a) for a in apps):
        return []
    rep = _WebReport(any_api(routes))
    for route in routes:
        if not _sensitive(route) or pyenv.is_test_file(str(route.file).replace("\\", "/")):
            continue
        for sym in _closure(project, route):
            hit = _host_read(project, sym, False)
            if hit:
                rep.at(_rel(project, sym.module), hit[0], "PY-CFG-001", "low", True, _HOST_TITLE,
                       f"{hit[1]} in a password-reset, invite or verification handler takes the host from the "
                       "request, and no TrustedHostMiddleware limits which hosts are accepted.")
                break
    return rep.findings()


# -- PY-CFG-002 and PY-CFG-004 ----------------------------------------------------------------------


def _talisman(project: PyProject, routes: list, framework: str) -> list:
    rep = _WebReport(any_api(routes))
    every = _all_apps(project)
    for s, opts, splat, _app in _instance_sites(project, "flask_talisman.Talisman"):
        if _guarded(project, s, every):
            continue
        file, line = _rel(project, s.module), s.call.lineno
        pair = opts.get("force_https")
        v = _read(project, pair) if pair else None
        title = "Talisman does not force HTTPS"
        if v is not None and ((v.state == "const" and not v.value) or (v.state == "env" and v.optional)):
            rep.at(file, line, "PY-CFG-002", "medium", v.state == "env", title, "Talisman(force_https=False)")
        elif (v is not None and v.state == "unknown") or (v is None and (splat or len(s.call.args) > 1)):
            rep.at(file, line, "PY-CFG-002", "medium", True, title, "Talisman's force_https could not be read.")
        pair = opts.get("content_security_policy")
        v = _read(project, pair) if pair else None
        title = "Talisman sends no Content-Security-Policy"
        if v is not None and v.state == "const" and (v.value is None or v.value is False):
            rep.at(file, line, "PY-CFG-004", "low", False, title, f"content_security_policy={v.value!r}")
        elif (v is not None and v.state == "unknown" and not v.partial
              and not isinstance(v.full or v.value, (dict, str))) or (v is None and splat):
            rep.at(file, line, "PY-CFG-004", "low", True, title, "content_security_policy could not be read.")
    return rep.findings()


_PROXY_ARGS = ("x_for", "x_proto", "x_host", "x_port", "x_prefix")


def _proxy_fix(project: PyProject, routes: list, framework: str) -> list:
    rep = _WebReport(any_api(routes))
    every = _all_apps(project)
    for s in call_sites(project):
        if s.qualified not in ("werkzeug.middleware.proxy_fix.ProxyFix", "werkzeug.contrib.fixers.ProxyFix") \
                or _guarded(project, s, every):
            continue
        opts, splat = _call_opts(s)
        for name, node in zip(_PROXY_ARGS, s.call.args[1:]):
            opts.setdefault(name, (s.module, node))
        bad: list = []
        unread = splat or any(isinstance(a, ast.Starred) for a in s.call.args)
        for name in _PROXY_ARGS:
            if name not in opts:
                continue
            v = _read(project, opts[name])
            if v.state == "const" and (_num(v.value) or 0) > 1:
                bad.append(f"{name}={_show(v.value)}")
            elif v.state == "unknown":
                unread = True
        if bad or unread:
            text = (f"ProxyFix trusts more than one proxy hop ({', '.join(bad)})." if bad
                    else "ProxyFix's hop counts could not be read.")
            rep.at(_rel(project, s.module), s.call.lineno, "PY-CFG-002", "low", True,
                   "ProxyFix may trust forwarded headers from the client",
                   text + " With fewer proxies than that, a client can forge the forwarded address or host.")
    return rep.findings()


# -- AUTH-006 and PY-SESS-003 -----------------------------------------------------------------------


def _uses_session(project: PyProject) -> bool:
    for mod in app_modules(project):
        for n in ast.walk(mod.pf.tree):
            if isinstance(n, ast.ImportFrom) and not n.level:
                m = n.module or ""
                if m.split(".")[0] == "flask_login" or (m == "flask" and any(a.name == "session" for a in n.names)):
                    return True
            elif isinstance(n, ast.Import):
                if any(a.name.split(".")[0] == "flask_login" for a in n.names):
                    return True
            elif isinstance(n, ast.Attribute) and n.attr == "session" \
                    and _dotted_q(project, mod.name, n) == "flask.session":
                return True
    return False


# setting, severity, title, text, insecure predicate, None is insecure, missing is insecure
_COOKIE_ROWS = (
    ("SESSION_COOKIE_SECURE", "medium", "SESSION_COOKIE_SECURE does not mark the session cookie Secure",
     "The session cookie is also sent over plain HTTP.", lambda x: not x, True, True),
    ("SESSION_COOKIE_HTTPONLY", "medium", "SESSION_COOKIE_HTTPONLY does not mark the session cookie HttpOnly",
     "Script on the page can read the session cookie.", lambda x: not x, True, False),
    ("SESSION_COOKIE_SAMESITE", "low", "SESSION_COOKIE_SAMESITE turns SameSite off",
     "The session cookie is sent on cross-site requests unless the browser's default stops it.",
     _bad_samesite, True, True),
)


# the session cookie settings flask-talisman turns on itself, and the argument that stops it
_TALISMAN_COOKIE = {"SESSION_COOKIE_SECURE": "session_cookie_secure",
                    "SESSION_COOKIE_HTTPONLY": "session_cookie_http_only"}


def _every_run(project: PyProject, site, apps: list) -> bool:
    """False when the call sits under a condition, a loop or a `try` in its module."""
    for n in ast.walk(project.module(site.module).pf.tree):
        if isinstance(n, ast.If) and _guard_value(project, site.module, n.test, apps) is True:
            branches = n.orelse  # the body always runs in production
        elif isinstance(n, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.IfExp, ast.BoolOp)):
            branches = [n]
        else:
            continue
        if any(x is site.call for b in branches for x in ast.walk(b)):
            return False
    return True


def _talisman_apps(project: PyProject, site, pair, apps: list) -> list:
    """The apps a Talisman call is positively about: the one its argument names, or the only app
    when the argument is a parameter or an app-like name. An instance never given an app covers none."""
    if pair is None:
        return []
    module, node = pair
    d = _dotted(node)
    q = project.qualify(module, d) if d else ""
    found = [a for a in apps if d and (q == f"{a.module}.{a.name}" or (a.module == module and a.name == d))]
    if found or len(apps) != 1:
        return found
    return apps if d and (_is_app_node(node, apps) or _is_param(project.module(module), d)) else []


def _talisman_cookie(project: PyProject, app, apps: list, arg: str) -> Optional[tuple]:
    """(state, site) for what the Talisman calls on `app` do to one session cookie flag: `on`,
    `unsure` (unreadable), `maybe` (on, but only under a condition) or `off`; None without one."""
    every = _all_apps(project)
    found: dict = {}
    for s, opts, splat, target in _instance_sites(project, "flask_talisman.Talisman"):
        if _guarded(project, s, every) or app not in _talisman_apps(project, s, target or opts.get("app"), apps):
            continue
        pair = opts.get(arg)
        if pair is None:
            state = "unsure" if splat or len(s.call.args) > 1 else "on"
        else:
            v = _read(project, pair)
            if v.state == "const":
                state = "on" if v.value else "off"
            else:
                state = "on" if v.state == "env" and not v.optional else "unsure"
        if state != "off" and not _every_run(project, s, every):
            state = "maybe" if state == "on" else "unsure"
        found.setdefault(state, s)
    return next(((x, found[x]) for x in ("on", "unsure", "maybe", "off") if x in found), None)


def _flask_settings(project: PyProject, routes: list, framework: str) -> list:
    rep = _WebReport(any_api(routes))
    apps = cm.flask_apps(project)
    session = _uses_session(project)
    for app in apps:
        view = cm.SettingsView(app.module, app.file, app.complete, app.values)

        def emit(name: str, severity: str, review: bool, title: str, text: str, v: cm.Value, rid="AUTH-006") -> None:
            at = (v.file, v.line) if v.state != "absent" and v.file and v.line else (app.file, app.line)
            rep.at(at[0], at[1], rid, severity, review, title, text, name)

        for name, severity, title, text, bad, none_bad, missing_bad in _COOKIE_ROWS:
            hit = _scalar(view, name, bad, none_bad=none_bad, missing_bad=missing_bad and session)
            talisman = None
            if name in _TALISMAN_COOKIE and view.get(name).state == "absent":
                talisman = _talisman_cookie(project, app, apps, _TALISMAN_COOKIE[name])
            if talisman is not None:
                state, s = talisman
                if state == "on" or (state == "maybe" and hit is None):
                    continue
                how = {"off": f"Talisman({_TALISMAN_COOKIE[name]}=False) leaves {name} unset.",
                       "unsure": f"{name} is not set and Talisman's {_TALISMAN_COOKIE[name]} could not be read.",
                       "maybe": f"{name} is not set and Talisman, which sets it, only runs under a condition."}[state]
                rep.at(_rel(project, s.module), s.call.lineno, "AUTH-006", severity,
                       state != "off" or not app.complete, title, f"{how} {text}", name)
                continue
            if hit is None:
                continue
            kind, v, review = hit
            lead = {"const": f"{name} = {_show(v.value)}.", "missing": f"{name} is not set.",
                    "incomplete": f"{name} is not set in what could be read of the app's configuration.",
                    "none": f"{name} is read from the environment with no default.",
                    "unknown": f"{name} could not be read."}[kind]
            emit(name, severity, review, title, f"{lead} {text}", v)
        hit = _scalar(view, "PERMANENT_SESSION_LIFETIME", _over(_MAX_AGE), none_bad=False, missing_bad=False)
        if hit is not None:
            emit("PERMANENT_SESSION_LIFETIME", "low", hit[2], "Sessions last more than 30 days",
                 "PERMANENT_SESSION_LIFETIME is over 30 days, or could not be read.", hit[1], "PY-SESS-003")
    return rep.findings()


def _asgi_session(project: PyProject, routes: list, framework: str) -> list:
    rep = _WebReport(any_api(routes))
    for kws, open_, file, line in _middleware_sites(project, "SessionMiddleware", ("starlette", "fastapi")):
        v = kws.get("https_only")
        title = "SessionMiddleware does not mark the session cookie Secure"
        if v is None:
            rep.at(file, line, "AUTH-006", "medium", open_, title,
                   "https_only is not set, so the session cookie is also sent over plain HTTP.")
        elif (v.state == "const" and not v.value) or (v.state == "env" and v.optional):
            rep.at(file, line, "AUTH-006", "medium", v.state == "env", title, "https_only is off.")
        elif v.state == "unknown":
            rep.at(file, line, "AUTH-006", "medium", True, title, "https_only could not be read.")
        v = kws.get("max_age")
        title = "Sessions last more than 30 days"
        if v is not None and v.state == "const" and (_num(v.value) or 0) > _MAX_AGE:
            rep.at(file, line, "PY-SESS-003", "low", False, title, f"max_age={_show(v.value)}")
        elif (v is not None and v.state == "unknown") or (v is None and open_ and _has_splat(project, file, line)):
            rep.at(file, line, "PY-SESS-003", "low", True, title, "max_age could not be read.")
    return rep.findings()


def _has_splat(project: PyProject, file: str, line: int) -> bool:
    return any(s.call.lineno == line and _rel(project, s.module) == file and _call_opts(s)[1]
               for s in call_sites(project))


# -- PY-RES-002 and PY-ERR-004 ----------------------------------------------------------------------


_FLASK_FORMS = frozenset({"flask_wtf.FlaskForm", "flask_wtf.form.FlaskForm", "flask_wtf.Form"})
_FILE_FIELDS = frozenset({"FileField", "MultipleFileField"})


def _form_traits(project: PyProject, sym, seen: set) -> tuple:
    """(is a FlaskForm, has a file field) for a project class, its project bases included."""
    if sym is None or sym.kind != "class" or id(sym.node) in seen:
        return False, False
    seen.add(id(sym.node))
    form = files = False
    for st in sym.node.body:
        if isinstance(st, (ast.Assign, ast.AnnAssign)) and st.value is not None:
            for n in ast.walk(st.value):
                if isinstance(n, ast.Call) and _dotted(n.func).rsplit(".", 1)[-1] in _FILE_FIELDS:
                    q = _dotted_q(project, sym.module, n.func)
                    files = files or "." not in q or q.startswith(("flask_wtf.", "wtforms."))
    for base in sym.node.bases:
        if _dotted_q(project, sym.module, base) in _FLASK_FORMS:
            form = True
            continue
        d = _dotted(base)
        f, x = _form_traits(project, project.resolve(sym.module, d) if d else None, seen)
        form, files = form or f, files or x
    return form, files


def _file_reads(project: PyProject, module: str, node) -> list:
    """The nodes that read uploaded files: `request.files`, or a Flask-WTF form with a file field
    being built, which reads them itself."""
    out: list = []
    for n in ast.walk(node):
        if isinstance(n, ast.Attribute) and n.attr == "files" \
                and _dotted_q(project, module, n) == "flask.request.files":
            out.append(n)
        elif isinstance(n, ast.Call):
            d = _dotted(n.func)
            if d and all(_form_traits(project, project.resolve(module, d), set())):
                out.append(n)
    return out


def _upload_apps(project: PyProject, routes: list, apps: list) -> list:
    """The apps with a handler that reads uploaded files; all of them when a read cannot be
    tied to a route."""
    reads = [n for m in app_modules(project) for n in _file_reads(project, m.name, m.pf.tree)]
    if not reads:
        return []
    found: list = []
    covered: set = set()
    for route in routes:
        for sym in _closure(project, route):
            if _file_reads(project, sym.module, sym.node):
                covered.update(id(n) for n in ast.walk(sym.node))
                found += [a for a in _route_apps(route, apps) if a not in found]
    if any(id(n) not in covered for n in reads):
        return apps
    return found


def _upload_limit(project: PyProject, routes: list, framework: str) -> list:
    if framework != "flask":
        return []
    rep = _WebReport(any_api(routes))
    title = "Request bodies have no size limit"
    for app in _upload_apps(project, routes, cm.flask_apps(project)):
        view = cm.SettingsView(app.module, app.file, app.complete, app.values)
        hit = _scalar(view, "MAX_CONTENT_LENGTH", lambda x: x is None, none_bad=True, missing_bad=True)
        if hit is None:
            continue
        kind, v, review = hit
        at = (v.file, v.line) if v.state != "absent" and v.file and v.line else (app.file, app.line)
        rep.at(at[0], at[1], "PY-RES-002", "medium", review, title,
               "A handler reads uploaded files and MAX_CONTENT_LENGTH is not set to a limit"
               + (" (it could not be read)." if review else "."), "MAX_CONTENT_LENGTH")
    return rep.findings()


_SERVER_ERRORS = frozenset({"Exception", "builtins.Exception", "werkzeug.exceptions.InternalServerError"})


def _handled_apps(project: PyProject, apps: list) -> list:
    """The apps with a handler for server errors that is registered on every run."""
    out: list = []
    for mod in app_modules(project):
        stack: list = [(st, False) for st in mod.pf.tree.body]
        while stack:
            st, inside = stack.pop()
            calls: list = []
            if isinstance(st, _FUNCS):
                calls = [d for d in st.decorator_list if isinstance(d, ast.Call)]
                stack += [(c, True) for c in st.body]
            elif isinstance(st, ast.Expr) and isinstance(st.value, ast.Call):
                calls = [st.value]
            for c in calls:
                f = c.func
                if not (isinstance(f, ast.Attribute) and f.attr in ("errorhandler", "register_error_handler",
                                                                  "app_errorhandler") and c.args):
                    continue
                arg = c.args[0]
                if not (isinstance(arg, ast.Constant) and arg.value == 500) \
                        and _dotted_q(project, mod.name, arg) not in _SERVER_ERRORS:
                    continue
                recv = _dotted(f.value)
                q = project.qualify(mod.name, recv) if recv else ""
                named = [a for a in apps if q == f"{a.module}.{a.name}" or (a.module == mod.name and a.name == recv)]
                if not named and len(apps) == 1 and (f.attr == "app_errorhandler" or (inside and _is_param(mod, recv))):
                    named = apps
                out += [a for a in named if a not in out]
    return out


def _is_param(mod: Module, name: str) -> bool:
    return any(isinstance(n, _FUNCS) and any(a.arg == name for a in n.args.args) for n in ast.walk(mod.pf.tree))


def _propagate(project: PyProject, routes: list, framework: str) -> list:
    rep = _WebReport(any_api(routes))
    apps = cm.flask_apps(project)
    handled = _handled_apps(project, apps)
    title = "Exceptions propagate with no server-error handler"
    for app in apps:
        v = app.values.get("PROPAGATE_EXCEPTIONS")
        if v is None or app in handled or not ((v.state == "const" and v.value) or v.state == "unknown"):
            continue
        rep.at(v.file or app.file, v.line or app.line, "PY-ERR-004", "low", v.state == "unknown", title,
               "PROPAGATE_EXCEPTIONS is on (or could not be read) and no errorhandler(500) or "
               "errorhandler(Exception) is registered.")
    return rep.findings()


# -- rules ------------------------------------------------------------------------------------------


def _once(findings: list) -> list:
    """Every web analyzer of a scan runs the framework rules: mark the findings so that the merge
    keeps one copy of each, as for code rules."""
    out = _dedupe(findings)
    for f in out:
        f._code_rule = True  # type: ignore[attr-defined]
    return out


def flask_config(project: PyProject, routes: list, framework: str) -> list:
    parts = (_debug_reach, _flask_debug, _flask_cors, _flask_host, _talisman, _proxy_fix, _flask_settings,
             _upload_limit, _propagate)
    out = rulebase.run(project, parts, routes, framework)
    # the same site judged from the configuration model must not restore the full severity
    dev = {(f.file, f.line) for f in out if getattr(f, "_dev_site", False)}
    out = [f for f in out if f.check_id != "CONFIG-001" or (f.file, f.line) not in dev
           or getattr(f, "_dev_site", False)]
    return _once(out)


def asgi_config(project: PyProject, routes: list, framework: str) -> list:
    parts = (_asgi_debug, _asgi_cors, _asgi_host, _asgi_session)
    return _once(rulebase.run(project, parts, routes, framework))


def _code_finding(rid: str, severity: str, review: bool, title: str, desc: str, file: str, line: int):
    return py_finding(rid, _LOWER[severity] if review else severity, title, desc, file, line,
                      confidence="REVIEW" if review else None)


def _sensitive_cookie(name: str) -> bool:
    return bool(_COOKIE_NAME.search(name)) or any(w.lower() == "sid" for w in _WORDS.findall(name))


def _deletes(project: PyProject, site, opts: dict, splat: bool) -> bool:
    """`set_cookie` with max_age=0, or expires=0 and no max_age, removes the cookie."""
    args = site.call.args
    if splat or any(isinstance(a, ast.Starred) for a in args):
        return False

    def zero(pair) -> bool:
        v = _read(project, pair)
        return v.state == "const" and v.value == 0 and v.value is not False

    age = opts.get("max_age") or ((site.module, args[2]) if len(args) > 2 else None)
    if age is not None and not (isinstance(age[1], ast.Constant) and age[1].value is None):
        return zero(age)
    expires = opts.get("expires") or ((site.module, args[3]) if len(args) > 3 else None)
    return expires is not None and zero(expires)


def cookie_calls(project: PyProject) -> list:
    out: list = []
    title = "A session or token cookie is set without Secure and HttpOnly"
    every = None
    for s in call_sites(project):
        f = s.call.func
        leaf = f.attr if isinstance(f, ast.Attribute) else ""
        if leaf not in ("set_cookie", "set_signed_cookie"):
            continue
        every = _all_apps(project) if every is None else every
        if _guarded(project, s, every):
            continue
        opts, splat = _call_opts(s)
        if leaf == "set_cookie" and _deletes(project, s, opts, splat):
            continue
        args = s.call.args
        starred = any(isinstance(a, ast.Starred) for a in args)
        flags: dict = {}
        for name, pos in (("secure", 6), ("httponly", 7)):
            pair = opts.get(name)
            if pair is None and leaf == "set_cookie" and not starred and len(args) > pos:
                pair = (s.module, args[pos])
            if pair is None:
                flags[name] = "unsure" if splat or starred else "off"
                continue
            v = _read(project, pair)
            if v.state == "const":
                flags[name] = "on" if v.value else "off"
            elif v.state == "env" and not v.optional:
                flags[name] = "on"  # the deployment decides
            else:
                flags[name] = "unsure"
        if all(x == "on" for x in flags.values()):
            continue
        pair = opts.get("key") or ((s.module, args[0]) if args and not starred else None)
        v = _read(project, pair) if pair else None
        name = v.value if v is not None and v.state == "const" and isinstance(v.value, str) else None
        if name is not None and not _sensitive_cookie(name):
            continue
        lacking = ", ".join(sorted(k for k, x in flags.items() if x != "on"))
        review = name is None or "off" not in flags.values()
        out.append(_code_finding(
            "AUTH-006", "medium", review, title,
            f"{leaf}({name!r}) does not set {lacking} to True." if name is not None
            else f"{leaf} with a name that could not be read does not set {lacking} to True.",
            _rel(project, s.module), s.call.lineno))
    return out


_LEVELS = {"logging.CRITICAL": 50, "logging.FATAL": 50, "logging.ERROR": 40, "logging.WARNING": 30,
           "logging.WARN": 30, "logging.INFO": 20, "logging.DEBUG": 10, "logging.NOTSET": 0, "sys.maxsize": 10 ** 9}


def logging_disabled(project: PyProject) -> list:
    out: list = []
    apps = None
    for s in call_sites(project):
        if s.qualified != "logging.disable" or s.func is not None or _in_function(project, s):
            continue
        apps = _all_apps(project) if apps is None else apps
        if _guarded(project, s, apps):
            continue
        node = s.call.args[0] if s.call.args else next(
            (k.value for k in s.call.keywords if k.arg == "level"), None)
        level = 50
        if node is not None:
            level = _LEVELS.get(_dotted_q(project, s.module, node))
            if level is None:
                v = cm.read_value(project, s.module, node)
                if v.state == "env" and not v.optional:
                    continue
                level = _num(v.value) if v.state == "const" else None
        if level is not None and level < 50:
            continue
        out.append(_code_finding(
            "PY-LOG-004", "low", level is None, "Logging is disabled",
            "logging.disable() at module level drops every log record up to CRITICAL, security events included."
            if level is not None else "logging.disable() with a level that could not be read.",
            _rel(project, s.module), s.call.lineno))
    return out


def _in_function(project: PyProject, site) -> bool:
    return any(isinstance(n, _FUNCS + (ast.Lambda,)) and any(x is site.call for x in ast.walk(n))
               for n in ast.walk(project.module(site.module).pf.tree))
