"""Findings from the Python taint engine.

Two entry points:

- `route_findings`: analyze every route's handler functions (and the functions
  FastAPI runs for it) with its parameters seeded, and report tainted sinks.
- `project_findings`: analyze every function of every non-test module (plus the
  module-level code) with no parameter seeds, so sinks reached only by global
  sources, by upstream data, by unresolved calls or by no route at all still
  surface: tainted -> normal severity, untainted but not provably constant ->
  a REVIEW finding. A function the engine could not analyze falls back to a
  by-name sink scan (REVIEW).

One finding per (rule, file, sink line); the callers (routes) that reach a sink
are listed at the end of the description ("Reached from: ...").
"""
from __future__ import annotations

import ast
import copy
from typing import Optional

from checks.py import restful
from checks.py import taint_tables as T
from checks.py import templates as TPL
from checks.py.callgraph import call_name
from checks.py.entry import _defs, entries_for_lambda, entries_for_route, entry_self_taint
from checks.py.project import PyProject, Symbol
from checks.py.summaries import get_summaries
from checks.py.taint import FunctionResult, Label, SinkHit, analyze_function, unsanitize
from core.models import Finding, Route

_HIGH = frozenset({"SQLI-001", "CMD-001", "PY-INJ-001", "PY-INJ-002", "PY-INJ-003", "PY-INJ-004",
                   "PY-SSTI-001", "DESER-001", "SSRF-001", "PATH-001", "XML-001", "PY-XSS-001", "PY-XSS-003"})
_CONSUME_HIGH = frozenset({"sql", "cmd", "code", "deser", "ssti", "path"})
_LOWER = {"high": "medium", "medium": "low", "low": "info", "info": "info"}
MAX_CALLERS = 10

# sink kind -> (what the sink is, fix hint)
_KIND = {
    "sql": ("SQL query", "Use bound parameters instead of building the query string."),
    "sql_order": ("SQL ORDER BY clause", "Map the requested sort key to an allowlist of columns and directions."),
    "cmd": ("OS command", "Pass an argument list without a shell (shell=False) and validate the arguments."),
    "code": ("dynamic code evaluation",
             "Avoid eval/exec/dynamic imports of untrusted input; use a lookup table or ast.literal_eval."),
    "ssti": ("template source",
             "Do not build templates from user input; pass data as render context and use escape filters."),
    "path": ("file path", "Resolve the path against a fixed base with safe_join or secure_filename and reject traversal."),
    "redirect": ("redirect target",
                 "Validate the target with url_has_allowed_host_and_scheme or an allowlist of paths."),
    "ssrf": ("outbound request URL", "Allowlist hosts and schemes, and block internal address ranges."),
    "deser": ("deserializer", "Use yaml.safe_load or a data-only format (JSON); never unpickle untrusted data."),
    "xml": ("XML parser", "Parse with defusedxml, or disable entity resolution and network access."),
    "nosql": ("NoSQL query", "Reject operator objects (keys starting with '$') and cast values to expected types."),
    "ldap": ("LDAP filter", "Escape values with ldap.filter.escape_filter_chars."),
    "xpath": ("XPath expression", "Use XPath variables instead of string building."),
    "html": ("HTML output", "Escape the value (markupsafe.escape / django.utils.html.format_html) or render it "
                            "through an autoescaping template; never mark user data safe."),
    "log": ("log message", "Pass user data as lazy logging arguments (logger.info('x %s', value))."),
    "redos": ("regular expression", "Do not compile user patterns; escape with re.escape or use a safe engine."),
}
_SOURCE = {
    "request": "request-controlled input",
    "event": "event input",
    "upstream": "data from an upstream response",
    "unknown": "values from code the engine could not analyze",
}


def _base_severity(rule: str, kind: str) -> str:
    if rule == T.UPSTREAM_RULE:
        return "high" if kind in _CONSUME_HIGH else "medium"
    return "high" if rule in _HIGH else "medium"


def _sink_name(node) -> str:
    if not isinstance(node, ast.Call):
        return "the response"
    try:
        return ast.unparse(node.func)[:60]
    except Exception:
        return "call"


def _kinds(hit: SinkHit) -> set:
    return {unsanitize(lab).kind for lab in hit.labels} - {"param"}


def _classify(hit: SinkHit) -> Optional[tuple]:
    """(rule, review, source kind or None) for one hit, None when it is not reportable."""
    spec = hit.spec
    if spec.lambda_only or spec.kind == "render":
        return None  # render hits are linked to templates, not reported as sinks
    kinds = _kinds(hit)
    if kinds & {"request", "event"}:
        return spec.rule, spec.review_only, ("request" if "request" in kinds else "event")
    if "upstream" in kinds:
        return T.UPSTREAM_RULE, spec.review_only, "upstream"
    if "unknown" in kinds:
        return spec.rule, True, "unknown"
    if hit.constant or spec.review_only or spec.kind in ("redos", "html") or "recv" in spec.args:
        return None  # untainted: review-only rows and regex compiles are too noisy to list
    return spec.rule, True, None


class _Group:
    """Everything known about one (rule, file, line) sink."""

    def __init__(self, rule: str, spec, file: str, line: int, node: ast.Call, source: Optional[str], review: bool):
        self.rule = rule
        self.spec = spec
        self.file = file
        self.line = line
        self.node = node
        self.source = source
        self.review = review
        self.routes: list = []
        self.also_upstream = False

    def merge(self, source: Optional[str], review: bool) -> None:
        if self.review and not review:  # a non-REVIEW observation upgrades the group
            self.review = False
            self.source = source
        elif self.review == review and self.source is None:
            self.source = source


_UPSTREAM_ALSO = " Also reachable from upstream API data."


def caller_text(route: Route) -> str:
    methods = "/".join(m.upper() for m in route.methods) if route.methods else "ANY"
    return f"{methods} {route.path} ({route.file}:{route.line})"


def pick_route(routes: list) -> Optional[Route]:
    """The first api-surface route, else the first by (file, line)."""
    if not routes:
        return None
    for r in routes:
        if r.meta.get("api_surface") is True:
            return r
    return min(routes, key=lambda r: (str(r.file), r.line))


def with_callers(base: str, callers: list) -> str:
    if not callers:
        return base
    shown = ", ".join(callers[:MAX_CALLERS])
    more = len(callers) - MAX_CALLERS
    return f"{base} Reached from: {shown}" + (f", and {more} more" if more > 0 else "")


def dedupe_routes(routes: list) -> list:
    out: list = []
    seen: set = set()
    for r in routes:
        t = caller_text(r)
        if t not in seen:
            seen.add(t)
            out.append(r)
    return out


def build_finding(rule: str, spec_kind: str, source: Optional[str], review: bool, sink: str,
                  file: str, line: int, routes: list, also_upstream: bool = False) -> Finding:
    what, hint = _KIND.get(spec_kind, (spec_kind, ""))
    cap = what[:1].upper() + what[1:]
    if rule == T.UPSTREAM_RULE:
        title = f"Upstream data consumed by {what}: {sink}"
        base = f"Data from an upstream response reaches {sink} ({what}) without validation. {hint}"
    elif source is None:
        title = f"{cap}: non-constant argument reaches {sink}"
        base = (f"{sink} ({what}) is called with an argument that is not provably constant; "
                f"no attacker-controlled source was traced to it. Check where the value comes from. {hint}")
    else:
        src = _SOURCE[source]
        title = f"{cap}: {src} reaches {sink}"
        base = f"{src[:1].upper() + src[1:]} reaches {sink} ({what}). {hint}"
    if also_upstream:
        base += _UPSTREAM_ALSO
    sev = _base_severity(rule, spec_kind)
    if review:
        sev = _LOWER[sev]
        title = "Review: " + title
    routes = dedupe_routes(routes)
    route = pick_route(routes)
    f = Finding(check_id=rule, severity=sev, title=title,
                description=with_callers(base, [caller_text(r) for r in routes]),
                file=file, line=line, route=route, confidence="REVIEW" if review else None)
    if route is not None and "api_surface" in route.meta:
        f.api_surface = route.meta.get("api_surface")
    f._taint_sink = sink  # type: ignore[attr-defined]
    f._taint_source = source  # type: ignore[attr-defined]
    f._taint_base = base  # type: ignore[attr-defined]
    f._taint_routes = routes  # type: ignore[attr-defined]
    return f



def suppress_consume(lists: list) -> list:
    """Drop PY-CONSUME-001 findings for a sink that also has a request/event finding
    (same file, line and sink); the surviving finding says so. Returns new lists."""
    strong: dict = {}
    for fs in lists:
        for f in fs:
            if (f.check_id != T.UPSTREAM_RULE and getattr(f, "_taint_source", None) in ("request", "event")
                    and getattr(f, "_taint_sink", None) is not None):
                strong.setdefault((str(f.file), f.line, f._taint_sink), []).append(f)
    if not strong:
        return lists
    hit: set = set()
    out: list = []
    for fs in lists:
        keep: list = []
        for f in fs:
            k = (str(f.file), f.line, getattr(f, "_taint_sink", None))
            if f.check_id == T.UPSTREAM_RULE and k in strong:
                hit.add(k)
                continue
            keep.append(f)
        out.append(keep)
    for li, fs in enumerate(out):
        for i, f in enumerate(fs):
            k = (str(f.file), f.line, getattr(f, "_taint_sink", None))
            if k in hit and f in strong.get(k, []) and not getattr(f, "_taint_base", "").endswith(_UPSTREAM_ALSO):
                g = copy.copy(f)
                g._taint_base = f._taint_base + _UPSTREAM_ALSO
                g.description = with_callers(g._taint_base, [caller_text(r) for r in g._taint_routes])
                fs[i] = g
    return out


def _rel(project: PyProject, module: str) -> str:
    m = project.module(module)
    return m.pf.rel if m is not None else module


_RET_SPEC = T.SinkSpec(T.XSS_RESPONSE_RULE, "html", ("*",))
_RET_REVIEW_SPEC = T.SinkSpec(T.XSS_RESPONSE_RULE, "html", ("*",), review_only=True)


def _fallback_hits(project: PyProject, fn: Symbol) -> list:
    """By-name sink scan for a function the solver could not analyze: every matching
    call is reported as an unknown-taint hit (REVIEW)."""
    out: list = []
    unknown = frozenset({Label("unknown", f"{fn.qualname}:analysis-failed")})
    for n in ast.walk(fn.node):
        if isinstance(n, ast.Call):
            try:
                specs = T.match_sinks(call_name(project, fn, n), n)
            except Exception:
                continue
            for spec in specs:
                out.append(SinkHit(spec, n, fn.module, fn.qualname, unknown, False))
    return out


def _analyze(project: PyProject, fn: Symbol, seeds: dict, self_taint: Optional[dict],
             request_params: frozenset) -> FunctionResult:
    cache = get_summaries(project)
    try:
        return analyze_function(project, fn, seeds, cache.summary, self_taint, request_params)
    except Exception:
        cache.failed.append(fn)
        return FunctionResult(hits=_fallback_hits(project, fn))


def _ret_hits(project: PyProject, route: Route, fn: Symbol, res: FunctionResult) -> list:
    """A built string returned from a Flask view is rendered as HTML (PY-XSS-003). A resource's
    plain value is serialised instead (see `restful`)."""
    if not res.ret_strs:
        return []
    how = restful.return_disposition(project, route, fn)
    out: list = []
    for expr, labels in res.ret_strs:
        spec = _RET_SPEC
        if how != restful.HTML and not restful.may_be_response(project, fn, expr):
            if how == restful.PLAIN and not restful.may_be_library_object(project, fn, expr):
                continue
            spec = _RET_REVIEW_SPEC
        out.append(SinkHit(spec, expr, fn.module, fn.qualname, labels, False))
    return out


def _template_findings(project: PyProject, renders: list, fallback: bool) -> list:
    out: list = []
    for u in TPL.link_templates(project, renders, fallback):
        routes = dedupe_routes(u.routes)
        route = pick_route(routes)
        review = u.review
        where = ("an HTML attribute or script block" if u.kind == "attr" else
                 "a |safe filter or an autoescape-off block")
        if u.source is None:
            title = f"Review: template renders {u.var} unescaped"
            base = (f"The template renders '{u.var}' through {where}. No render call in the project was traced "
                    "passing it tainted data, but it is not provably constant; check where the value comes from. "
                    "Escape it or remove |safe.")
        else:
            src = _SOURCE[u.source]
            title = f"Template XSS: {src} reaches {u.var} in {where}"
            base = (f"{src[:1].upper() + src[1:]} reaches the template variable '{u.var}', which is rendered "
                    f"through {where}, so HTML or script in it is not escaped. Remove |safe / the autoescape-off "
                    "block, or escape the value (and validate URL schemes in href/src).")
            if review:
                title = "Review: " + title
        sev = "high"
        if review:
            sev = _LOWER[sev]
        f = Finding(check_id="PY-XSS-001", severity=sev, title=title,
                    description=with_callers(base, [caller_text(r) for r in routes]),
                    file=u.file, line=u.line, route=route, confidence="REVIEW" if review else None)
        if route is not None and "api_surface" in route.meta:
            f.api_surface = route.meta.get("api_surface")
        f._taint_sink = f"template:{u.var}"  # type: ignore[attr-defined]
        f._taint_source = u.source  # type: ignore[attr-defined]
        f._taint_base = base  # type: ignore[attr-defined]
        f._taint_routes = routes  # type: ignore[attr-defined]
        out.append(f)
    return out


def _record(project: PyProject, groups: dict, hits: list, routes: list) -> None:
    for h in hits:
        c = _classify(h)
        if c is None:
            continue
        rule, review, source = c
        file = _rel(project, h.module)
        key = (rule, file, h.node.lineno)
        g = groups.get(key)
        if g is None:
            g = groups[key] = _Group(rule, h.spec, file, h.node.lineno, h.node, source, review)
        else:
            g.merge(source, review)
        if source in ("request", "event") and "upstream" in _kinds(h):
            g.also_upstream = True
        g.routes.extend(routes)


def _finish(groups: dict) -> list:
    # A returned string is the sink even when it is itself a call (`return os.popen(c).read()`): name the response.
    return [build_finding(g.rule, g.spec.kind, g.source, g.review,
                          "the response" if g.spec in (_RET_SPEC, _RET_REVIEW_SPEC) else _sink_name(g.node), g.file, g.line, g.routes,
                          g.also_upstream)
            for g in groups.values()]


def route_findings(project: PyProject, routes: list, framework: str) -> list:
    """Tainted sinks reached from the given routes. Untainted sinks are left to the
    project-wide pass (REVIEW)."""
    groups: dict = {}
    memo: dict = {}
    renders: list = []
    cache = get_summaries(project)
    for route in routes:
        try:
            entries = entries_for_route(project, route, framework)
        except Exception:
            cache.failed.append(Symbol(str(route.file), str(route.handler_name), "function", ast.Pass()))
            continue
        for entry in entries:
            for fn in entry.functions:
                self_taint = entry_self_taint(project, entry, fn)
                key = (id(fn.node), frozenset(entry.seeds.items()), entry.request_params,
                       frozenset(self_taint.items()))
                res = memo.get(key)
                if res is None:
                    res = memo[key] = _analyze(project, fn, entry.seeds, self_taint, entry.request_params)
                hits = list(res.hits)
                if framework == "flask":
                    hits += _ret_hits(project, route, fn, res)
                renders.extend((h, [route]) for h in hits if h.spec.kind == "render")
                _record(project, groups, [h for h in hits if _kinds(h) and h.spec.kind != "render"], [route])
    return _finish(groups) + _template_findings(project, renders, False)


def _module_entry(tree: ast.Module) -> Optional[ast.ClassDef]:
    """Module-level statements as one pseudo-class body. Function bodies are analyzed as
    their own entries, so they are left out (class bodies keep their other statements)."""
    def strip(body: list) -> list:
        out: list = []
        for st in body:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if isinstance(st, ast.ClassDef):
                c = ast.ClassDef(name=st.name, bases=st.bases, keywords=st.keywords,
                                 body=strip(st.body), decorator_list=st.decorator_list)
                ast.copy_location(c, st)
                out.append(c)
            else:
                out.append(st)
        return out

    body = strip(tree.body)
    if not body:
        return None
    node = ast.ClassDef(name="<module>", bases=[], keywords=[], body=body, decorator_list=[])
    node.lineno, node.col_offset = 1, 0
    return node


def _project_symbols(module: str, tree: ast.Module) -> list:
    out = [Symbol(module, qual, kind, node) for qual, kind, node in _defs(tree) if kind in ("function", "method")]
    top = _module_entry(tree)
    if top is not None:
        out.append(Symbol(module, "<module>", "class", top))
    return out


def _is_test_module(rel: str) -> bool:
    """test_*.py, *_test.py, conftest.py, or anything under a top-level tests/ or test/ directory."""
    parts = rel.replace("\\", "/").split("/")
    name = parts[-1]
    if name == "conftest.py" or (name.startswith("test_") and name.endswith(".py")) or name.endswith("_test.py"):
        return True
    return len(parts) > 1 and parts[0] in ("tests", "test")


def project_findings(project: PyProject) -> list:
    """One pass over every function and module body of every non-test module."""
    cached = project.__dict__.get("_taint_project_findings")
    if cached is not None:
        return list(cached)
    cache = get_summaries(project)
    groups: dict = {}
    renders: list = []
    for mod in project.iter_modules(include_tests=True):
        if _is_test_module(mod.pf.rel):
            continue
        for fn in _project_symbols(mod.name, mod.pf.tree):
            self_taint = cache.self_taint(fn) if fn.kind == "method" else {}
            hits = _analyze(project, fn, {}, self_taint, frozenset()).hits
            renders.extend((h, []) for h in hits if h.spec.kind == "render")
            _record(project, groups, [h for h in hits if h.spec.kind != "render"], [])
    lam = {(str(f.file).replace("\\", "/"), f.line, f.check_id) for f in lambda_findings(project)}
    if lam:  # a sink the Lambda path reports with an LMB id is not reported again with the web id
        groups = {k: g for k, g in groups.items()
                  if not (g.spec.lambda_rule and (g.file.replace("\\", "/"), g.line, g.spec.lambda_rule) in lam)}
    out = suppress_consume([_finish(groups) + _template_findings(project, renders, True)])[0]
    out = out + TPL.env_findings(project, _is_test_module)
    project.__dict__["_taint_project_findings"] = out
    return list(out)


# -- AWS Lambda handlers -----------------------------------------------------------------
#
# Handler files (those with a `def x(event, context)` signature) are analyzed with the event
# parameter seeded; every other function and the module body of those files runs unseeded so an
# untainted non-literal sink still surfaces as REVIEW, as the old name-based scanner did. The
# sink rows are the shared taint tables; the rule id is `SinkSpec.lambda_rule`.

_LMB_TAINT = frozenset({"event", "request"})
# Sink kinds that belong to no web framework and have no LMB id: an event reaching one is reported
# with the rule id, severity and certainty a request reaching it would get.
_NEUTRAL_KINDS = frozenset({"sql_order", "ssti", "nosql", "ldap", "xpath", "xml"})


class _LamRec:
    def __init__(self, hit: SinkHit, tainted: bool, unknown: bool):
        self.hit = hit
        self.tainted = tainted
        self.unknown = unknown


def _lambda_record(project: PyProject, recs: dict, hits: list) -> None:
    for h in hits:
        rule = h.spec.lambda_rule
        if not rule or h.spec.kind == "render":
            continue
        kinds = _kinds(h)
        tainted = bool(kinds & _LMB_TAINT)
        unknown = "unknown" in kinds
        key = (rule, _rel(project, h.module), h.node.lineno)
        prev = recs.get(key)
        if prev is None:
            recs[key] = _LamRec(h, tainted, unknown)
        else:
            prev.unknown = prev.unknown or unknown
            sharper = prev.hit.spec.review_only and not h.spec.review_only
            if tainted and (not prev.tainted or sharper):
                prev.hit, prev.tainted = h, True


def _lambda_finding(key: tuple, rec: _LamRec) -> Optional[Finding]:
    from checks.py import lambda_util as A
    from core.rulescan import make_finding
    rule, file, line = key
    c = rec.hit.node
    name = A.dotted(c.func)
    first = A.first_arg(c)
    t, unk = rec.tainted, rec.unknown

    def mk(sev, title, note, conf=None):
        return make_finding(rule, sev, title, note, file, line, conf)

    if rule == "LMB-001":
        shell = A.kw(c, "shell")
        shell_true = isinstance(shell, ast.Constant) and shell.value is True
        if t:
            return mk("high", f"Event data reaches {name}()",
                      "A value derived from the Lambda event is used to build a command. With shell=True "
                      "/ os.system any ;, | or $() in it runs as a command in the function's execution "
                      "role. Pass an argument list without a shell, and validate against an allow-list.")
        if (name not in A.SUBPROCESS or shell_true) and not A.is_literal(first):
            return mk("medium", f"{name}() with a shell and a non-literal command",
                      "Trace where the command string comes from.", "REVIEW")
    elif rule == "LMB-002":
        if t:
            return mk("high", f"Event data reaches {name}()",
                      "Arbitrary code execution in the function's role. Use json.loads / ast.literal_eval.")
        if not A.is_literal(first):
            return mk("medium", f"{name}() of a non-literal", "Trace the argument's source.", "REVIEW")
    elif rule == "LMB-003":
        return mk("high" if t else "medium",
                  f"Unsafe deserialization: {name}()" + (" of event data" if t else ""),
                  "pickle/marshal/unsafe YAML can execute code while loading. Use json, or "
                  "yaml.safe_load.", None if t else "REVIEW")
    elif rule == "LMB-004":
        note = ("Use parameterized queries (cursor.execute(sql, params)) -- never f-strings, % or + "
                "to splice values into SQL.")
        built = A.built_string(first)
        if t and rec.hit.spec.review_only:
            return mk("medium", "Event data may reach an SQL statement", note, "REVIEW")
        if t:
            return mk("high", "SQL built with string formatting from event data" if built
                      else "Event data reaches an SQL statement", note)
        if built:
            return mk("medium", "SQL built with string formatting", note, "REVIEW")
    elif rule == "LMB-005":
        if rec.hit.spec.review_only and not A.HTTP.match(name):
            return None  # `*.get` on an unresolved receiver that is not a client-looking name
        if t or unk:
            return mk("high" if t else "medium", "Event data controls an outbound request URL (SSRF)",
                      "The caller chooses where the function connects -- including internal VPC "
                      "services and the Lambda runtime API. Allow-list hosts/schemes and resolve + "
                      "check the IP before connecting.", "REVIEW")
    elif rule == "LMB-006":
        if t or unk:
            return mk("medium" if t else "low", f"Event data used as a filesystem path ({name})",
                      "../ sequences let the caller read/overwrite files outside the intended "
                      "directory (/tmp is shared across warm invocations). Use os.path.basename + a "
                      "fixed directory, or a generated name.", None if t else "REVIEW")
    elif rule == "LMB-016":
        if t or unk:
            return mk("high" if t else "medium", "Event data chooses which IAM role to assume",
                      "The caller picks the RoleArn -- a confused-deputy path to any role that trusts "
                      "this function's role. Map an allow-listed identifier to the ARN server-side.",
                      None if t else "REVIEW")
    return None


def lambda_findings(project: PyProject) -> list:
    """LMB-001..006, LMB-016 and the framework-neutral sinks an event reaches, for the project's
    Lambda handler files (cached per project)."""
    cached = project.__dict__.get("_lambda_findings")
    if cached is None:
        cached = project.__dict__["_lambda_findings"] = _lambda_scan(project)
    return [copy.copy(f) for f in cached]


def _lambda_scan(project: PyProject) -> list:
    from checks.py import lambda_util as A
    from checks.py.lambda_response import response_findings
    mods = [m for m in project.iter_modules(include_tests=True)
            if m.pf.tree is not None and A.is_lambda_source(m.pf.text)]
    if not mods:
        return []
    cache = get_summaries(project)
    recs: dict = {}
    neutral: dict = {}
    every: list = []
    for mod in mods:
        handlers = [Symbol(mod.name, q, k, n) for q, k, n in _defs(mod.pf.tree)
                    if k in ("function", "method") and A.is_handler(n)]
        every += handlers
        for h in handlers:
            self_taint = cache.self_taint(h) if h.kind == "method" else {}
            for entry in entries_for_lambda(project, mod.name, h):
                hits = _analyze(project, h, entry.seeds, self_taint, entry.request_params).hits
                _lambda_record(project, recs, hits)
                _record(project, neutral, [hit for hit in hits if not hit.spec.lambda_rule
                                           and hit.spec.kind in _NEUTRAL_KINDS and "event" in _kinds(hit)], [])
        skip = {id(h.node) for h in handlers}
        for fn in _project_symbols(mod.name, mod.pf.tree):
            if id(fn.node) in skip:
                continue
            self_taint = cache.self_taint(fn) if fn.kind == "method" else {}
            _lambda_record(project, recs, _analyze(project, fn, {}, self_taint, frozenset()).hits)
    out: list = []
    for key, rec in recs.items():
        f = _lambda_finding(key, rec)
        if f is not None:
            out.append(f)
    return out + _finish(neutral) + response_findings(project, every)
