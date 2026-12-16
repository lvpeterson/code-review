"""Go inventory and request size rules over the watch facts, the Plan 1 router facts and the handler source:
GO-INV-001 (a debug endpoint is mounted), GO-INV-002 (API documentation is served), GO-INV-003 (an older API version
is still served), GO-INV-004 (gRPC reflection is on), GO-RES-002 (a request body is read with no size limit) and
GO-RES-005 (a protected API with no rate limiter).

Confidence follows the other config rules: a finding is definite (``confidence=None``) only when the type checker
resolved the fact it stands on and the run is not degraded. Anything the scanner cannot see (a handler it could not
resolve, a middleware it cannot read, a value that is not a constant) is ``"REVIEW"``, never "safe". GO-INV-003 is
always REVIEW: two versions with one path in common are a hint that the older one was never retired, not a proof.
"""
from __future__ import annotations

import ast
import os
import posixpath
import re
from dataclasses import dataclass, replace

from core.models import Finding
from languages.go import watch
from languages.go.auth import effective_chain, resolve
from languages.go.facts import CallFact, Function, MiddlewareRef, RouteFact, Value
from languages.go.model import GoModel
from languages.go.routes import full_path
from languages.go.rules_config import _At, _check_pprof, _go_text, _imports, _module
from languages.go.rules_crypto import _num
from languages.go.rules_errors import (_Region, _file_lines, _function_region, _function_text, _is, _match,
                                       _route_region)
from languages.go.tables import load_tables, pkg_candidates
from languages.go.watch import calls_for, composites_for

REVIEW = watch.REVIEW
GIN, FIBER = "github.com/gin-gonic/gin", "github.com/gofiber/fiber"
MIB32 = 32 << 20


def _degraded(model: GoModel) -> bool:
    return bool(model.degraded)


def _surely(fact, model: GoModel) -> str | None:
    """None when the fact itself settles it (type-resolved, run not degraded), else REVIEW."""
    return None if fact.resolution == "type" and not _degraded(model) else REVIEW


def _both(*confs: str | None) -> str | None:
    return REVIEW if any(c == REVIEW for c in confs) else None


def _why(conf: str | None, reason: str) -> str:
    return f" It is REVIEW because {reason}." if conf == REVIEW else ""


def _api(c: CallFact) -> str:
    base = [p for p in (c.pkg or "").split("/") if p and not re.fullmatch(r"v\d+", p)]
    return ".".join([base[-1] if base else "?", *([c.recv] if c.recv else []), c.name])


def _routes(model: GoModel) -> list[RouteFact]:
    """The HTTP routes (a gRPC method has no URL path and no body the rules below read)."""
    return [r for r in model.facts.routes if r.framework != "grpc"]


def _reg_end(model: GoModel, rf: RouteFact) -> int:
    """The last line of the statement that registers a route: the line where the parentheses opened on its first line
    are closed again (a registration that spans lines keeps its handler on the later lines)."""
    lines = _file_lines(model, rf.file)
    if not lines or not 0 < rf.line <= len(lines):
        return rf.line
    depth, opened = 0, False
    for i in range(rf.line - 1, min(len(lines), rf.line + 40)):
        for ch in lines[i]:
            if ch == "(":
                depth, opened = depth + 1, True
            elif ch == ")":
                depth -= 1
        if opened and depth <= 0:
            return i + 1
    return rf.line


def _route_at(model: GoModel, file: str, line: int) -> RouteFact | None:
    """The route whose registration statement covers ``file:line`` (the innermost when several do)."""
    best = None
    for rf in _routes(model):
        if rf.file == file and rf.line <= line <= _reg_end(model, rf) and (best is None or rf.line > best.line):
            best = rf
    return best


# -- GO-INV-001 debug endpoints --------------------------------------------------------------------------------------
_DEBUG_PATH = re.compile(r"^/debug(?:/|$)")


def _check_debug(model: GoModel) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for f in _check_pprof(model):                          # the pprof and expvar mounts of GO-CFG-003
        if (f.file, f.line) in seen:
            continue
        seen.add((f.file, f.line))
        out.append(watch.finding(
            "GO-INV-001", "low", "a debug endpoint is mounted",
            f"{f.title[0].upper()}{f.title[1:]}. Debug endpoints (pprof, expvar, anything under /debug/) describe the "
            "inside of the process and are not part of the API. Keep them off the public listener: serve them on a "
            "loopback address or behind authentication, and list them in the API inventory."
            + _why(f.confidence, "the scanner could not confirm that the mount is served on a listener, or the call "
                                 "was matched by name only"), _At(f.file, f.line), f.confidence))
    for rf in _routes(model):
        path = full_path(rf, model.facts)
        if not _DEBUG_PATH.match(path) or (rf.file, rf.line) in seen:
            continue
        seen.add((rf.file, rf.line))
        conf = _surely(rf, model)
        out.append(watch.finding(
            "GO-INV-001", "low", "a debug endpoint is mounted",
            f"The route `{path}` is a debug endpoint. Anything under /debug/ describes the inside of the process and "
            "is not part of the API. Keep it off the public listener: serve it on a loopback address or behind "
            "authentication, and list it in the API inventory."
            + _why(conf, "the route was matched by name only or the run is degraded"), rf, conf))
    return out


# -- GO-INV-002 API documentation -------------------------------------------------------------------------------------
_STATIC = {"StaticFile", "StaticFileFS", "Static", "StaticFS", "File", "ServeFile", "ServeFileFS", "FileServer",
           "FileServerFS"}
_DIR_MOUNTS = {"Static", "StaticFS", "FileServer", "FileServerFS"}
_SPEC_FILE = re.compile(r"(?i)^(?:swagger|openapi)[\w.-]*\.(?:json|ya?ml)$")
_DOCS_WORD = re.compile(r"(?i)swagger|openapi|docs?\b|spec\b|api[-_]?doc")
_STRING = re.compile(r'"((?:[^"\\\n]|\\.)*)"|`([^`]*)`')


def _strings(c: CallFact) -> list[str]:
    out = []
    for a in c.args:
        for m in _STRING.finditer(a.text):
            out.append(m.group(1) if m.group(1) is not None else m.group(2))
    return out


def _spec_in_dir(root: str) -> bool:
    seen = 0
    for base, dirs, files in os.walk(root):
        depth = base[len(root):].count(os.sep)
        if depth >= 4:
            dirs[:] = []
        seen += len(files)
        if any(_SPEC_FILE.match(f) for f in files):
            return True
        if seen > 2000:
            break
    return False


def _mount_state(model: GoModel, c: CallFact) -> str:
    """``spec`` when the mount serves an API description (a file named like one, or a directory that holds one),
    ``maybe`` when it may (a directory that is not in the repository and is named like documentation), else ``no``."""
    strings = _strings(c)
    if any(_SPEC_FILE.match(posixpath.basename(s)) for s in strings):
        return "spec"
    if c.name not in _DIR_MOUNTS:
        return "no"
    dirs_seen = False
    here = posixpath.dirname(c.file)
    for s in strings:
        if not s or s.startswith("/") or "://" in s:
            continue
        for base in dict.fromkeys((here, _module(model, c.file), "")):
            d = model.root / base / s.removeprefix("./")
            if d.is_dir():
                dirs_seen = True
                if _spec_in_dir(str(d)):
                    return "spec"
                break
    if dirs_seen:
        return "no"
    return "maybe" if _DOCS_WORD.search(" ".join(a.text for a in c.args)) else "no"


def _docs_ref(ref: MiddlewareRef) -> bool:
    row = load_tables().watch_call(ref.import_path, None, ref.symbol or "") if ref.import_path else None
    return bool(row and "GO-INV-002" in row["rules"])


def _doc_verdict(model: GoModel, rf: RouteFact):
    """The auth verdict of a route whose handler is a documentation handler: the handler itself never denies, and it
    is not a middleware, so it is left out of the chain the verdict is made from."""
    rf = replace(rf, middleware=[m for m in rf.middleware if not _docs_ref(m)],
                 handler_auth="none" if rf.handler is None and rf.handler_auth == "unknown" else rf.handler_auth)
    return resolve(rf, model.facts, load_tables())


def _check_docs(model: GoModel) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for c in calls_for(model, "GO-INV-002"):
        if (c.file, c.line) in seen:
            continue
        static = c.name in _STATIC
        what = "API documentation"
        if static:
            state = _mount_state(model, c)
            if state == "no":
                continue
            what = "an API description file"
        else:
            state = "spec"
        seen.add((c.file, c.line))
        rf = _route_at(model, c.file, c.line)
        call_conf = _surely(c, model)
        if state == "maybe":
            out.append(watch.finding(
                "GO-INV-002", "low", "API documentation may be served",
                f"`{_api(c)}` serves a directory the scanner could not find in the repository and whose name looks like "
                "documentation, so it cannot tell whether an OpenAPI or Swagger file is served. Check what the "
                "directory holds and put the route behind authentication. It is REVIEW because the directory was not "
                "found.", c, REVIEW))
            continue
        if rf is None:
            out.append(watch.finding(
                "GO-INV-002", "low", "API documentation is served",
                f"`{_api(c)}` serves {what}. No route of the scanner covers this call, so it cannot tell whether the "
                "documentation sits behind authentication. Put it behind authentication or leave it out of production. "
                "It is REVIEW because the route's auth is unknown.", c, REVIEW))
            continue
        verdict = _doc_verdict(model, rf)
        path = full_path(rf, model.facts)
        if verdict.state == "protected":
            continue
        if verdict.state == "unprotected":
            conf = _both(call_conf, _surely(rf, model))
            out.append(watch.finding(
                "GO-INV-002", "medium", "API documentation is served without authentication",
                f"`{_api(c)}` serves {what} on `{path}` and no authentication guards the route. The documentation "
                "lists every endpoint, parameter and model of the API, which is a map for an attacker. Put it behind "
                "authentication or leave it out of production."
                + _why(conf, "the call was matched by name only or the run is degraded"), c, conf))
        else:
            out.append(watch.finding(
                "GO-INV-002", "low", "API documentation is served",
                f"`{_api(c)}` serves {what} on `{path}`. The scanner could not tell whether authentication guards "
                f"the route ({'; '.join(verdict.reasons[:2]) or 'a middleware was not analysed'}). Put it behind "
                "authentication or leave it out of production. It is REVIEW because the route's auth is unknown.",
                c, REVIEW))
    return out


# -- GO-INV-003 API versions -------------------------------------------------------------------------------------------
_VERSION = re.compile(r"(?:^|/)v(\d+)(?=/|$)")
_PARAM = re.compile(r"\{[^}]*\}|:[A-Za-z_]\w*[?]?|\*\w*")


def _check_versions(model: GoModel) -> list[Finding]:
    groups: dict[str, dict[int, dict[str, RouteFact]]] = {}
    for rf in _routes(model):
        path = full_path(rf, model.facts)
        m = _VERSION.search(path)
        if not m:
            continue
        suffix = _PARAM.sub("{}", path[m.end():]).rstrip("/")
        if not suffix:
            continue
        slot = groups.setdefault(path[:m.start()], {}).setdefault(int(m.group(1)), {})
        cur = slot.get(suffix)
        if cur is None or (rf.file, rf.line) < (cur.file, cur.line):
            slot[suffix] = rf
    out: list[Finding] = []
    for prefix, versions in sorted(groups.items()):
        for v in sorted(versions):
            shared = sorted((rf for s, rf in versions[v].items() if any(s in versions[n] for n in versions if n > v)),
                            key=lambda r: (r.file, r.line))
            if not shared:
                continue
            newer = sorted(n for n in versions if n > v and any(s in versions[n] for s in versions[v]))
            rf = shared[0]
            out.append(watch.finding(
                "GO-INV-003", "low", f"an older API version (v{v}) is still served",
                f"`{full_path(rf, model.facts)}` is served in version v{v} and the same path is served in "
                f"{', '.join(f'v{n}' for n in newer)}, so v{v} is the older version. An old version is often left "
                "running after its replacement, with fixes and access checks that only the new one got. Retire it, "
                "or confirm it gets the same fixes. It is REVIEW because the scanner cannot tell whether v"
                f"{v} is still wanted.", rf, REVIEW))
    return out


# -- GO-INV-004 gRPC reflection -----------------------------------------------------------------------------------------
def _check_reflection(model: GoModel) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for c in calls_for(model, "GO-INV-004"):
        if (c.file, c.line) in seen:
            continue
        seen.add((c.file, c.line))
        conf = _surely(c, model)
        out.append(watch.finding(
            "GO-INV-004", "low", "gRPC reflection is enabled",
            f"`{_api(c)}` turns on server reflection, which lets any client list every service and method and fetch "
            "their message definitions. Enable it only in development, or keep it behind authentication."
            + _why(conf, "the call was matched by name only or the run is degraded"), c, conf))
    return out


# -- GO-RES-002 request body size ---------------------------------------------------------------------------------------
_READ_CALLS = {("io", "ReadAll"), ("io/ioutil", "ReadAll"), ("encoding/json", "NewDecoder")}
_LIMIT_CALLS = {("net/http", "MaxBytesReader"), ("net/http", "MaxBytesHandler")}
# (import path without version, symbol) of a middleware that limits the body
_LIMIT_MIDDLEWARE = {("github.com/labstack/echo/middleware", "BodyLimit"),
                     ("github.com/labstack/echo/middleware", "BodyLimitWithConfig"),
                     ("github.com/gin-contrib/size", "RequestSizeLimiter"), ("net/http", "MaxBytesHandler")}
_FUNC_CALL = re.compile(r"(?<![\w])(?:[A-Za-z_]\w*\s*\.\s*)*([A-Za-z_]\w*)\s*\(")
_BODY_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_MAX_REGIONS = 60


def _in_limit(pkg: str | None, table: set[tuple[str, str]], name: str) -> bool:
    return bool(pkg) and any((p, name) in table for p in pkg_candidates(pkg))


def _calls_in(calls: list[CallFact], file: str, start: int, end: int) -> list[CallFact]:
    return [c for c in calls if c.file == file and start <= c.line <= end]


def _body_arg(c: CallFact) -> bool:
    return bool(c.args) and c.args[0].text.strip().endswith(".Body")


@dataclass
class _Reach:
    regions: list[_Region]
    unique: list[_Region]           # the regions a limit may be read from: the handler and the callees named once
    ambiguous: bool                 # a callee name matches more than one project function


def _by_name(model: GoModel) -> dict[str, list[Function]]:
    if "inv_names" not in model.cache:
        names: dict[str, list[Function]] = {}
        for f in model.facts.functions.values():
            names.setdefault(f.name, []).append(f)
        model.cache["inv_names"] = names
    return model.cache["inv_names"]


def _reach(model: GoModel, start: _Region, own: Function | None) -> _Reach:
    """The handler's region and the project functions it calls, up to three levels down (by name)."""
    names = _by_name(model)
    regions, unique = [start], [start]
    ambiguous = False
    seen = {own.id} if own is not None else set()
    todo = [(start, 0, True)]
    while todo and len(regions) < _MAX_REGIONS:
        reg, depth, certain = todo.pop()
        if depth >= 3:
            continue
        for name in dict.fromkeys(m.group(1) for m in _FUNC_CALL.finditer(reg.text)):
            cands = [f for f in names.get(name, []) if f.id not in seen]
            if not cands:
                continue
            sure = certain and len(names[name]) == 1
            ambiguous = ambiguous or len(names[name]) > 1
            for f in cands:
                seen.add(f.id)
                sub = _function_region(model, f)
                if sub is None:
                    continue
                regions.append(sub)
                if sure:
                    unique.append(sub)
                todo.append((sub, depth + 1, sure))
    return _Reach(regions, unique, ambiguous)


def _ref_limits(model: GoModel, ref: MiddlewareRef, limits: list[CallFact]) -> str:
    """``yes`` (limits the body), ``no`` (known not to) or ``maybe`` (the scanner cannot read it)."""
    if ref.import_path and ref.symbol and _in_limit(ref.import_path, _LIMIT_MIDDLEWARE, ref.symbol):
        return "yes"
    fn = model.facts.functions.get(ref.function) if ref.function else None
    if fn is not None:
        return "yes" if _calls_in(limits, fn.file, fn.start_line, fn.end_line) else "no"
    if ref.import_path:
        return "no"
    return "maybe"


def _chain_limit(model: GoModel, rf: RouteFact, limits: list[CallFact]) -> tuple[str, list[str]]:
    refs, reasons = effective_chain(rf, model.facts)
    states = [_ref_limits(model, r, limits) for r in refs]
    if "yes" in states:
        return "yes", []
    notes = list(reasons)
    if "maybe" in states:
        notes.append("a middleware on the route could not be read")
    return ("maybe" if notes else "no"), notes


def _doc_call_on(model: GoModel, rf: RouteFact, docs: list[CallFact]) -> bool:
    return bool(_calls_in(docs, rf.file, rf.line, _reg_end(model, rf)))


def _check_bodies(model: GoModel) -> list[Finding]:
    calls = calls_for(model, "GO-RES-002")
    reads = [c for c in calls if (c.pkg and any((p, c.name) in _READ_CALLS for p in pkg_candidates(c.pkg)))
             or (c.recv == "Request" and c.name == "ParseMultipartForm" and _is(c.pkg, "net/http"))]
    limits = [c for c in calls if _in_limit(c.pkg, _LIMIT_CALLS, c.name)]
    docs = calls_for(model, "GO-INV-002")
    out: list[Finding] = []
    for rf in _routes(model):
        if _doc_call_on(model, rf, docs):
            continue
        chain, notes = _chain_limit(model, rf, limits)
        if chain == "yes":
            continue
        end = _reg_end(model, rf)
        if _calls_in(limits, rf.file, rf.line, end):
            continue
        sev = "low" if rf.framework == "echo" else "medium"
        region = _route_region(model, rf)
        if region is None:
            if rf.methods is not None and not _BODY_METHODS & {m.upper() for m in rf.methods}:
                continue
            out.append(watch.finding(
                "GO-RES-002", sev, "handler not resolved: request body size not checked",
                f"The handler of the route `{full_path(rf, model.facts)}` (`{rf.handler_name}`) could not be resolved "
                "to a function, so the scanner did not look for a body read with no size limit, and no "
                "`http.MaxBytesReader`, `http.MaxBytesHandler` or body limit middleware is on the route. Check that "
                "the handler caps the request body. It is REVIEW because the handler body was not read.", rf, REVIEW))
            continue
        own = model.facts.functions.get(rf.handler) if rf.handler else None
        reach = _reach(model, region, own)
        if any(_calls_in(limits, r.file, r.start, r.end) for r in reach.unique):
            continue
        found = [c for r in reach.regions for c in _calls_in(reads, r.file, r.start, r.end)
                 if c.name == "ParseMultipartForm" or _body_arg(c)]
        bad, why = [], []
        for c in {(c.file, c.line, c.name): c for c in found}.values():
            if c.name == "ParseMultipartForm":
                n = _num(c.args[0]) if c.args else None
                if n is not None and n <= MIB32:
                    continue
                if n is None:
                    why.append(f"the size passed to `{_api(c)}` at {c.file}:{c.line} is not a constant")
            bad.append(c)
        if not bad:
            continue
        conf = REVIEW if (_degraded(model) or notes or reach.ambiguous or why
                          or any(c.resolution != "type" for c in bad)) else None
        if _degraded(model):
            why.append("the run is degraded")
        if notes:
            why += notes
        if reach.ambiguous:
            why.append("a function the handler calls matches more than one function of the project")
        if any(c.resolution != "type" for c in bad):
            why.append("a read was matched by name only")
        shown = ", ".join(f"`{_api(c)}({c.args[0].text if c.args else ''})` at {c.file}:{c.line}" for c in bad[:3])
        lead = "no body limit middleware is on the route" if rf.framework != "echo" else "no `middleware.BodyLimit` is on the route"
        out.append(watch.finding(
            "GO-RES-002", sev, "request body read with no size limit",
            f"The handler of `{full_path(rf, model.facts)}` reads the request body ({shown}), {lead} and the handler "
            "calls no `http.MaxBytesReader` or `http.MaxBytesHandler`, so a client can send a body as large as it "
            "likes and use up memory. Wrap the body with `http.MaxBytesReader` before reading it."
            + _why(conf, "; ".join(dict.fromkeys(why))), rf, conf))
    return out


def _eval_int(expr: str) -> int | None:
    """The value of a Go integer expression made of integer literals with ``+ - * <<`` and parentheses, else None."""
    e = expr.split("//")[0].strip().rstrip(";").replace("_", "")
    try:
        tree = ast.parse(e, mode="eval")
    except SyntaxError:
        return None

    def ev(n) -> int:
        if isinstance(n, ast.Constant) and type(n.value) is int:
            return n.value
        if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Add, ast.Sub, ast.Mult, ast.LShift)):
            a, b = ev(n.left), ev(n.right)
            if isinstance(n.op, ast.LShift):
                if not 0 <= b <= 62:
                    raise ValueError
                return a << b
            r = a + b if isinstance(n.op, ast.Add) else a - b if isinstance(n.op, ast.Sub) else a * b
            if abs(r) > 1 << 80:
                raise ValueError
            return r
        raise ValueError

    try:
        return ev(tree.body)
    except (ValueError, RecursionError):
        return None


def _size_finding(model: GoModel, c, v: Value, what: str, fix: str) -> Finding | None:
    n = _num(v)
    if n is not None and n <= MIB32:
        return None
    conf = watch.confidence(c, v, degraded=_degraded(model)) if n is not None else REVIEW
    shown = f"`{v.text}`" if len(v.text) <= 60 else "an expression"
    if n is None:
        body = (f"{what} is set to {shown}, which is not a constant, so the scanner cannot tell whether it is over 32 "
                f"MiB. {fix}")
    else:
        body = f"{what} is set to {shown}, {n // (1 << 20)} MiB, over the 32 MiB a request body should need. {fix}"
    return watch.finding("GO-RES-002", "medium", "request body limit is above 32 MiB", body
                         + _why(conf, "the value is not a constant, or it was matched by name only, or the run "
                                      "is degraded"), c, conf)


def _check_limits(model: GoModel) -> list[Finding]:
    out: list[Finding] = []
    gin_lines: set[tuple[str, int]] = set()
    done: set[str] = set()
    for c in composites_for(model, "GO-RES-002"):
        if c.type_name == "Engine" and _is(c.pkg, GIN) and "MaxMultipartMemory" in c.fields:
            gin_lines.add((c.file, c.line))
            f = _size_finding(model, c, c.fields["MaxMultipartMemory"],
                              "The gin engine's `MaxMultipartMemory`", "Lower it, or cap the body with "
                              "`http.MaxBytesReader`.")
        elif c.type_name == "Config" and _is(c.pkg, FIBER) and "BodyLimit" in c.fields:
            f = _size_finding(model, c, c.fields["BodyLimit"], "The fiber `Config.BodyLimit`",
                              "Lower it, or limit the routes that need a large body.")
        else:
            continue
        if f is not None:
            out.append(f)
    # The name-matching front end cannot tell which variable is a gin engine, so it emits no assign fact: read the
    # assignment from the source of every file that imports gin.
    for file, line, alias, path in _imports(model):
        if not _is(path, GIN) or alias in ("_", "."):
            continue
        if file in done:
            continue
        done.add(file)
        for i, raw in enumerate(_go_text(model, file).splitlines(), 1):
            m = re.search(r"\b[A-Za-z_][\w.]*\.MaxMultipartMemory\s*=\s*(.+)$", raw.split("//")[0])
            if not m or (file, i) in gin_lines:
                continue
            n = _eval_int(m.group(1))
            if n is not None and n <= MIB32:
                continue
            at = _At(file, i)
            shown = f"`{m.group(1).strip()}`" if len(m.group(1).strip()) <= 60 else "an expression"
            out.append(watch.finding(
                "GO-RES-002", "medium", "request body limit is above 32 MiB",
                f"The gin engine's `MaxMultipartMemory` is set to {shown}"
                + (f", {n // (1 << 20)} MiB, over the 32 MiB a request body should need." if n is not None
                   else ", which is not a constant the scanner can read, so it cannot tell whether it is over 32 MiB.")
                + " Lower it, or cap the body with `http.MaxBytesReader`. It is REVIEW because the assignment was "
                "read from the source, not from a typed fact.", at, REVIEW))
    return out


# -- GO-RES-005 rate limiting ---------------------------------------------------------------------------------------------
_LIMITER_NAME = re.compile(r"(?i)rate[-_]?limit|throttl|limiter")


def _limiter_entries() -> list[tuple[str, str]]:
    return [tuple(e.partition("#")[::2]) for e in load_tables().watch.get("flows", {}).get("limiters", [])]


def _limiter_path(path: str | None, symbol: str | None = None) -> bool:
    if not path:
        return False
    for entry, sym in _limiter_entries():
        for cand in pkg_candidates(path):
            if sym:
                if cand == entry and symbol == sym:
                    return True
            elif cand == entry or cand.startswith(entry + "/"):
                return True
    return False


def _all_refs(model: GoModel) -> list[MiddlewareRef]:
    facts = model.facts
    refs = [m for r in facts.routers.values() for m in r.middleware]
    refs += [u.middleware for u in facts.middleware_uses]
    refs += [m for w in facts.root_wrappers for m in w.middleware]
    refs += [m for rf in facts.routes for m in rf.middleware]
    return refs


def _has_limiter(model: GoModel) -> bool:
    for ref in _all_refs(model):
        if _limiter_path(ref.import_path, ref.symbol) or _LIMITER_NAME.search(ref.name):
            return True
    if any(_LIMITER_NAME.search(f.name) for f in model.facts.functions.values()):
        return True
    if any(_limiter_path(c.pkg) for c in model.facts.calls):
        return True
    symbols = [(e, s) for e, s in _limiter_entries() if s]
    for file, line, alias, path in _imports(model):
        if _limiter_path(path):
            return True
        for entry, sym in symbols:
            if entry in pkg_candidates(path):
                name = alias or [p for p in path.split("/") if not re.fullmatch(r"v\d+", p)][-1]
                if re.search(r"\b" + re.escape(name) + r"\s*\.\s*" + re.escape(sym) + r"\b", _go_text(model, file)):
                    return True
    return False


def _check_rate_limit(model: GoModel) -> list[Finding]:
    routes = sorted(_routes(model), key=lambda r: (r.file, r.line))
    if not routes:
        return []
    tables = load_tables()
    protected = [rf for rf in routes if resolve(rf, model.facts, tables).state == "protected"]
    if not protected or _has_limiter(model):
        return []
    unreadable = any(r.function is None and r.import_path is None for r in _all_refs(model))
    conf = REVIEW if _degraded(model) or unreadable else None
    rf = protected[0]
    why = "the run is degraded" if _degraded(model) else "a middleware could not be read and may be a rate limiter"
    return [watch.finding(
        "GO-RES-005", "low", "no rate limiting found",
        f"The project has {len(routes)} route(s), {len(protected)} of them behind authentication, and no rate "
        "limiter appears in any middleware chain, import or call (`golang.org/x/time/rate`, `ulule/limiter`, "
        "`tollbooth`, `httprate`, the fiber and echo limiter middleware, `throttled`, `go-limiter`). Without one a "
        "client can guess credentials and call expensive endpoints as fast as the server answers. Add a limiter "
        "per client or per user." + _why(conf, why), rf, conf)]


def check_project(model: GoModel) -> list[Finding]:
    out: list[Finding] = []
    for check in (_check_debug, _check_docs, _check_versions, _check_reflection, _check_bodies, _check_limits,
                  _check_rate_limit):
        out += check(model)
    # a front end that cannot tell echo from gin emits one call fact per candidate: one finding is enough
    unique: dict[tuple, Finding] = {}
    for f in out:
        unique.setdefault((f.check_id, f.file, f.line, f.title), f)
    return list(unique.values())
