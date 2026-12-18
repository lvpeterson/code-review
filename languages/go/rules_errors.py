"""Go error handling and logging rules over the watch facts, the Plan 1 router facts and the handler source:
GO-ERR-001 (an ignored error of a call that decides security), GO-ERR-002 (error text sent to the client), GO-ERR-003
(no panic recovery: an engine with no recovery middleware, a goroutine in a handler with no ``recover()``),
GO-LOG-002 (a secret or a dumped request in a log call) and GO-LOG-003 (a denial that is never logged).

Confidence follows the other config rules: a finding is definite (``confidence=None``) only when the type checker
resolved the fact it stands on and the run is not degraded. Anything the scanner cannot see (a middleware or a goroutine
target whose body it has not got, a router it could not link to its constructor, a name-matched call) is ``"REVIEW"``,
never "safe". GO-LOG-003 is always REVIEW: it is a hint that a denial leaves no trace, not a proof.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from core.models import Finding
from languages.go import watch
from languages.go.watch import calls_for
from languages.go.facts import CallFact, Function, MiddlewareRef, RouteFact, Router, Value
from languages.go.model import GoModel
from languages.go.tables import _tokens, load_tables, pkg_candidates

REVIEW = watch.REVIEW

GIN, ECHO, FIBER = "github.com/gin-gonic/gin", "github.com/labstack/echo", "github.com/gofiber/fiber"
_FRAMEWORK_OF = {GIN: "gin", ECHO: "echo", FIBER: "fiber"}
# (import path of the recovery middleware, its symbols) per framework
_RECOVERY = {
    "gin": (GIN, {"Recovery", "RecoveryWithWriter", "CustomRecovery", "CustomRecoveryWithWriter"}),
    "echo": (ECHO + "/middleware", {"Recover", "RecoverWithConfig"}),
    "fiber": (FIBER + "/middleware/recover", {"New"}),
}
_LEAK_STATUS_ARG = {("net/http", None, "Error"): 2}     # every other leaking call takes the status first (or by Status())
_EXEMPT_LAST = frozenset({"length", "len", "count", "hash", "valid", "ok", "set", "id", "ids", "type", "kind", "name",
                          "exp", "expiry", "expires", "at", "url"})
_BOOL_CALL = re.compile(r"^[\w.]*?\b(?:Has|Is|Can|Should)[A-Z_]\w*\s*\(.*\)$", re.S)
_ATTR_CALL = re.compile(r"""^[\w.]+\.(?:String|Any|Str|Stringer|Reflect|Binary|ByteString)\(\s*"([^"]+)"\s*,\s*(.+)\)$""", re.S)
_LOGOUT_WORDS = frozenset({"logout", "signout", "logoff", "signoff"})
_DUMPS = frozenset({"DumpRequest", "DumpRequestOut"})
_DENIAL = re.compile(r"\b(?:401|403)\b|StatusUnauthorized|StatusForbidden|ErrUnauthorized|ErrForbidden")
_RECOVER_CALL = re.compile(r"\brecover\s*\(\s*\)")
_RECOVERY_NAME = re.compile(r"(?i)recover|panic|guard|safe|protect|catch|handle")
_LOGGER_LINE = re.compile(r"(?i)(?<![\w.])\w*log\w*\s*\.\s*\w+\s*\(|\bfmt\s*\.\s*F?[Pp]rint|\bprintln?\s*\(")
_KEY = re.compile(r"[A-Za-z_][\w.\-]*")


@dataclass(frozen=True)
class _At:
    """A place in a file for a finding that has no fact of its own (a function, a goroutine)."""
    file: str
    line: int


def _is(pkg: str | None, base: str) -> bool:
    return bool(pkg) and base in pkg_candidates(pkg)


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


# -- source ---------------------------------------------------------------------------------------------------------------
def _strip(text: str) -> str:
    """The text with comments, strings and runes blanked to spaces (line breaks and offsets kept)."""
    out: list[str] = []
    i, n = 0, len(text)

    def blank(s: str) -> str:
        return re.sub(r"[^\n]", " ", s)

    while i < n:
        c, nxt = text[i], text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = text.find("\n", i)
            j = n if j < 0 else j
        elif c == "/" and nxt == "*":
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
        elif c == "`":
            j = text.find("`", i + 1)
            j = n if j < 0 else j + 1
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] not in (c, "\n"):
                j += 2 if text[j] == "\\" else 1
            j = min(j + 1, n)
        else:
            out.append(c)
            i += 1
            continue
        out.append(blank(text[i:j]))
        i = j
    return "".join(out)


def _file_lines(model: GoModel, rel: str) -> list[str] | None:
    """The stripped source lines of a file (index 0 is line 1), or None when it cannot be read."""
    cache = model.cache.setdefault("err_src", {})
    if rel not in cache:
        try:
            p = model.root / rel
            cache[rel] = _strip(p.read_text(encoding="utf-8", errors="replace")).split("\n") \
                if p.stat().st_size <= 1024 * 1024 else None
        except OSError:
            cache[rel] = None
    return cache[rel]


def _match(text: str, i: int, op: str, cl: str) -> int:
    """Index of the bracket that closes the one at ``i``, or -1."""
    depth = 0
    for j in range(i, len(text)):
        if text[j] == op:
            depth += 1
        elif text[j] == cl:
            depth -= 1
            if depth == 0:
                return j
    return -1


def _literal_body(text: str, after: int) -> tuple[int, int] | None:
    """(start, end) offsets of the body of the function literal whose ``func`` keyword ends at ``after``."""
    p = text.find("(", after)
    if p < 0:
        return None
    q = _match(text, p, "(", ")")
    b = text.find("{", q) if q >= 0 else -1
    e = _match(text, b, "{", "}") if b >= 0 else -1
    return (b, e) if e >= 0 else None


@dataclass(frozen=True)
class _Region:
    file: str
    start: int
    end: int
    text: str            # the stripped lines start..end, joined by newlines


def _region(model: GoModel, file: str, start: int, end: int) -> _Region | None:
    lines = _file_lines(model, file)
    if lines is None or start < 1 or end < start:
        return None
    return _Region(file, start, min(end, len(lines)), "\n".join(lines[start - 1:end]))


def _inline_region(model: GoModel, file: str, line: int) -> _Region | None:
    """The function literal that starts on or after ``line`` (an inline handler or middleware)."""
    lines = _file_lines(model, file)
    if lines is None or not 0 < line <= len(lines):
        return None
    text = "\n".join(lines[line - 1:])
    m = re.search(r"\bfunc\b", text)
    body = _literal_body(text, m.end()) if m else None
    if body is None:
        return None
    return _region(model, file, line, line + text.count("\n", 0, body[1]))


def _function_region(model: GoModel, fn: Function) -> _Region | None:
    return _region(model, fn.file, fn.start_line, fn.end_line)


def _raw_lines(model: GoModel, rel: str) -> list[str]:
    """The source lines of a file with strings kept (an import path is a string), or an empty list."""
    cache = model.cache.setdefault("err_raw", {})
    if rel not in cache:
        try:
            p = model.root / rel
            cache[rel] = p.read_text(encoding="utf-8", errors="replace").split("\n") \
                if p.stat().st_size <= 1024 * 1024 else []
        except OSError:
            cache[rel] = []
    return cache[rel]


_HTTP_IMPORT = re.compile(r'^\s*(?:import\s+)?(?:([A-Za-z_]\w*)\s+)?"net/http"')


def _wrapped_handler(model: GoModel, rf: RouteFact) -> Function | None:
    """The function ``x`` of a registration written ``http.HandlerFunc(x)`` (any import alias of net/http) when ``x`` is
    a plain function of the same package, else None."""
    if rf.handler is not None or rf.handler_name.startswith("<inline"):
        return None
    lines = _raw_lines(model, rf.file)
    if not lines:
        return None
    aliases = set()
    for ln in lines:
        m = _HTTP_IMPORT.match(ln)
        if m and m.group(1) not in ("_", "."):
            aliases.add(m.group(1) or "http")
    text = " ".join(lines[max(rf.line - 1, 0):rf.line + 4])
    for a in aliases:
        m = re.search(r"(?<![\w.])" + re.escape(a) + r"\.HandlerFunc\(\s*([A-Za-z_]\w*)\s*\)", text)
        if m:
            here = rf.file.rpartition("/")[0]
            cands = [f for f in model.facts.functions.values()
                     if f.name == m.group(1) and not f.receiver and f.file.rpartition("/")[0] == here]
            return cands[0] if len(cands) == 1 else None
    return None


def _route_region(model: GoModel, rf: RouteFact) -> _Region | None:
    """The source of a route's handler: its function, the literal written in the registration, or the function of an
    ``http.HandlerFunc(x)`` conversion."""
    if rf.handler and rf.handler in model.facts.functions:
        return _function_region(model, model.facts.functions[rf.handler])
    if rf.handler is None and rf.handler_name.startswith("<inline"):
        return _inline_region(model, rf.file, rf.line)
    fn = _wrapped_handler(model, rf)
    return _function_region(model, fn) if fn is not None else None


def _function_text(fn: Function) -> str:
    return _strip(fn.body)


def _recovers(model: GoModel, text: str, depth: int = 0) -> str:
    """``yes`` when the stripped code calls ``recover()`` (or defers a project function that does), ``unknown`` when
    it defers something named like a recovery whose body the scanner has not got, else ``no``."""
    if _RECOVER_CALL.search(text):
        return "yes"
    state = "no"
    for m in re.finditer(r"\bdefer\s+([A-Za-z_][\w.]*)\s*\(", text):
        name = m.group(1).split(".")[-1]
        cands = [f for f in model.facts.functions.values() if f.name == name]
        if cands and depth < 3:
            sub = {_recovers(model, _function_text(f), depth + 1) for f in cands}
            if sub == {"yes"}:
                return "yes"
            if sub != {"no"}:
                state = "unknown"
        elif not cands and _RECOVERY_NAME.search(name):
            state = "unknown"
    return state


def _target_state(model: GoModel, name: str) -> tuple[str, bool]:
    """(state, unique) of the project functions called ``name``: ``yes`` all recover, ``no`` none does, else
    ``unknown`` (also when there is none to read)."""
    cands = [f for f in model.facts.functions.values() if f.name == name]
    if not cands:
        return "unknown", False
    states = {_recovers(model, _function_text(f)) for f in cands}
    return (states.pop() if len(states) == 1 else "unknown"), len(cands) == 1


# -- GO-ERR-001 ignored errors ---------------------------------------------------------------------------------------
def _check_ignored(model: GoModel) -> list[Finding]:
    out = []
    for c in calls_for(model, "GO-ERR-001"):
        if not c.error_ignored:
            continue
        conf = _surely(c, model)
        if c.name == "CompareHashAndPassword" and c.assigned_to and all(a == "_" for a in c.assigned_to):
            out.append(watch.finding(
                "GO-ERR-001", "low", f"result of {_api(c)} is discarded",
                f"`_ = {_api(c)}(...)` drops the result on purpose. That is the usual way to spend the same time "
                f"when the user is unknown (a timing guard), but if this is the real password check the login "
                f"accepts any password. It is REVIEW because the scanner cannot tell the two apart: check that the "
                f"real check is made elsewhere and its error is used.", c, REVIEW))
            continue
        out.append(watch.finding(
            "GO-ERR-001", "medium", f"error of {_api(c)} is ignored",
            f"The error returned by `{_api(c)}` is dropped. A failure here (a random source that did not fill the "
            f"buffer, a password or token that did not verify, a commit, a permission change, a TLS handshake or a "
            f"session save that did not happen) then goes unnoticed and the code carries on as if it had worked. "
            f"Check the error and fail closed." +
            _why(conf, "the call was matched by name, or the run is degraded, so the scanner is not sure the "
                       "dropped value is the error"), c, conf))
    return out


# -- GO-ERR-002 error text sent to the client ------------------------------------------------------------------------
def _has_error_text(v: Value) -> bool:
    return v.error_text or any(_has_error_text(i) for i in v.items)


def _text_guess(v: Value) -> bool:
    """True when the source text of an argument calls ``.Error()`` and the producer did not mark it as error text. The
    front end does not read inside a composite literal of a named map type (``gin.H{"error": err.Error()}``), so the
    text stands in for it."""
    return ".Error()" in v.text or any(_text_guess(i) for i in v.items)


def _status(model: GoModel, c: CallFact, statuses: dict[tuple[str, int], Value]) -> Value | None:
    idx = _LEAK_STATUS_ARG.get((c.pkg, c.recv, c.name), None if c.recv == "Ctx" else 0)
    if idx is None:
        return statuses.get((c.file, c.line))
    return c.args[idx] if idx < len(c.args) else None


def _check_leaks(model: GoModel) -> list[Finding]:
    calls = calls_for(model, "GO-ERR-002")
    statuses = {(c.file, c.line): c.args[0] for c in calls
                if c.recv == "Ctx" and c.name == "Status" and _is(c.pkg, FIBER) and c.args}
    out = []
    for c in calls:
        if c.name == "Status" and c.recv == "Ctx":
            continue
        sure = any(_has_error_text(a) for a in c.args)
        if not sure and not any(_text_guess(a) for a in c.args):
            continue
        st = _status(model, c, statuses)
        code = st.const if st is not None and isinstance(st.const, int) and not isinstance(st.const, bool) else None
        low = code is not None and 400 <= code < 500
        conf = _surely(c, model) if sure else REVIEW
        shown = f"a constant {code} status" if code is not None else "a status the scanner cannot read as a constant" \
            if st is not None else "no status it can see"
        out.append(watch.finding(
            "GO-ERR-002", "low" if low else "medium", "error text is sent to the client",
            f"`{_api(c)}` writes the text of an error into the response ({shown}). Error text can carry SQL, file "
            f"paths, host names and library internals. Log the error and send a fixed message." +
            _why(conf, "the call was matched by name, or the run is degraded, or only the source text of the "
                       "argument shows the error, so the scanner is not sure the value is error text"), c, conf))
    return out


# -- GO-ERR-003 panic recovery ---------------------------------------------------------------------------------------
def _refs(model: GoModel, router: Router) -> list[tuple[MiddlewareRef, bool]]:
    """(middleware, conditional) applied to one router: its own list and every ``Use`` on it."""
    out = [(m, False) for m in router.middleware]
    out += [(u.middleware, u.conditional) for u in model.facts.middleware_uses if u.router == router.id]
    return out


def _ref_state(model: GoModel, fw: str, ref: MiddlewareRef) -> str:
    """``yes`` (recovers a panic), ``no`` (known not to) or ``maybe`` (the scanner cannot tell)."""
    base, names = _RECOVERY[fw]
    if ref.import_path and ref.symbol:
        if _is(ref.import_path, base) and ref.symbol in names:
            return "yes"
        if "recover" in ref.symbol.lower():
            return "yes"
    fn = model.facts.functions.get(ref.function) if ref.function else None
    if fn is not None:
        st = _recovers(model, _function_text(fn))
        return "yes" if st == "yes" else "maybe" if st == "unknown" else "no"
    if ref.import_path and ref.behaviour is not None:
        return "no"
    return "maybe"


def _descendants(model: GoModel, rid: str) -> list[Router]:
    out, todo = [], [rid]
    while todo:
        cur = todo.pop()
        for r in model.facts.routers.values():
            if r.parent == cur and r not in out:
                out.append(r)
                todo.append(r.id)
    return out


def _check_engines(model: GoModel) -> list[Finding]:
    facts = model.facts
    creates = [c for c in calls_for(model, "GO-ERR-003")
               if c.recv is None and c.name in ("New", "Default")
               and any(_is(c.pkg, base) for base in _FRAMEWORK_OF)]
    engines = {(r.file, r.line): r for r in facts.routers.values()
               if r.framework in _RECOVERY and r.parent is None and r.kind in ("engine", "app")}
    made = {(c.file, c.line) for c in creates}
    # recovery set on an engine the scanner could not tie to a constructor may be the engine a constructor made
    orphan_recovery = {fw: False for fw in _RECOVERY}
    for key, r in engines.items():
        if key not in made and any(_ref_state(model, r.framework, m) == "yes" for m, _ in _refs(model, r)):
            orphan_recovery[r.framework] = True
    out: list[Finding] = []
    for c in creates:
        fw = next(name for base, name in _FRAMEWORK_OF.items() if _is(c.pkg, base))
        if fw == "gin" and c.name == "Default":
            continue                                    # gin.Default() installs Logger and Recovery
        r = engines.get((c.file, c.line))
        if r is None:
            out.append(_engine_finding(c, fw, REVIEW, "the scanner could not tie this engine to the routes and "
                                       "middleware it knows, so it cannot see which recovery middleware it has"))
            continue
        states = [(_ref_state(model, fw, m), cond) for m, cond in _refs(model, r)]
        grouped = any(_ref_state(model, fw, m) == "yes" for g in _descendants(model, r.id) for m, _ in _refs(model, g))
        if any(s == "yes" and not cond for s, cond in states):
            continue
        reasons = []
        if any(s == "yes" for s, _ in states):
            reasons.append("a recovery middleware is applied only under a condition")
        if any(s == "maybe" for s, _ in states):
            reasons.append("a middleware on it may recover panics and the scanner cannot read it")
        if grouped:
            reasons.append("a recovery middleware is applied to a route group but not to the whole engine")
        if orphan_recovery[fw]:
            reasons.append("a recovery middleware is applied to an engine the scanner could not link to a "
                           "constructor")
        if not r.complete:
            reasons.append("the middleware list of this engine is incomplete")
        if c.resolution != "type" or r.resolution != "type" or _degraded(model):
            reasons.append("the engine was matched by name or the run is degraded")
        out.append(_engine_finding(c, fw, REVIEW if reasons else None, "; ".join(reasons)))
    return out


def _engine_finding(c: CallFact, fw: str, conf: str | None, reason: str) -> Finding:
    names = {"gin": "gin.Recovery() or gin.CustomRecovery()", "echo": "middleware.Recover()",
             "fiber": "recover.New()"}
    return watch.finding(
        "GO-ERR-003", "medium", f"no panic recovery on the {fw} engine",
        f"A {fw} engine is created here and no recovery middleware is applied to it. A panic in a handler then "
        f"ends the request without a controlled response (and, in a goroutine, the whole process). Add "
        f"`{names[fw]}`." + _why(conf, reason), c, conf)


_GO_STMT = re.compile(r"(?<![\w.])go\s+(?=\S)")


def _goroutines(model: GoModel) -> list[Finding]:
    regions: dict[tuple[str, int, int], tuple[_Region, RouteFact]] = {}
    out: list[Finding] = []
    unresolved: set[tuple[str, int]] = set()
    for rf in model.facts.routes:
        reg = _route_region(model, rf)
        if reg is not None:
            regions.setdefault((reg.file, reg.start, reg.end), (reg, rf))
        elif (rf.file, rf.line) not in unresolved:
            unresolved.add((rf.file, rf.line))
            out.append(watch.finding(
                "GO-ERR-003", "low", "route handler not resolved: goroutine recovery not checked",
                f"The handler of the route `{rf.path}` (`{rf.handler_name}`) could not be resolved to a function, so "
                f"the scanner did not look for a goroutine started in it without `recover()`. Check that any goroutine "
                f"the handler starts recovers from a panic. It is REVIEW because the handler body was not read.",
                rf, REVIEW))
    seen: set[tuple[str, int]] = set()
    for c in model.facts.calls:
        if not c.in_go:
            continue
        for reg, _ in regions.values():
            if c.file == reg.file and reg.start <= c.line <= reg.end and (c.file, c.line) not in seen:
                seen.add((c.file, c.line))
                conf = _surely(c, model)
                out.append(_goroutine_finding(_api(c), c, conf,
                                              "the call was matched by name, or the run is degraded"))
    for reg, rf in regions.values():
        for m in _GO_STMT.finditer(reg.text):
            line = reg.start + reg.text.count("\n", 0, m.start())
            if (reg.file, line) in seen:
                continue
            rest = reg.text[m.end():]
            fm = re.match(r"func\b", rest)
            if fm:
                body = _literal_body(rest, fm.end())
                state, unique, what = ("unknown", False, "a function literal the scanner could not read") if body is None \
                    else (_recovers(model, rest[body[0]:body[1] + 1]), True, "a function literal")
            else:
                nm = re.match(r"([A-Za-z_][\w.]*)\s*\(", rest)
                if nm is None:
                    state, unique, what = "unknown", False, "a goroutine whose target the scanner could not read"
                else:
                    state, unique = _target_state(model, nm.group(1).split(".")[-1])
                    what = f"`{nm.group(1)}`"
            if state == "yes":
                continue
            seen.add((reg.file, line))
            if state == "no" and unique and rf.resolution == "type" and not _degraded(model):
                conf, why = None, ""
            else:
                conf = REVIEW
                why = ("the scanner cannot see the body of the function the goroutine runs" if state == "unknown"
                       else "the function was matched by name, the route was matched by name or the run is degraded")
            out.append(_goroutine_finding(what, _At(reg.file, line), conf, why))
    return out


def _goroutine_finding(what: str, at, conf: str | None, why: str) -> Finding:
    return watch.finding(
        "GO-ERR-003", "medium", "goroutine started in a handler has no panic recovery",
        f"A route handler starts a goroutine running {what} and no `recover()` is called in it. A panic in a goroutine "
        f"cannot be caught by the web framework's recovery middleware, so it ends the whole process. Defer a function "
        f"that calls `recover()` at the top of the goroutine." + _why(conf, why), at, conf)


# -- GO-LOG-002 secrets in logs -------------------------------------------------------------------------------------
def _secret_name(name: str) -> bool:
    toks = _tokens(name)
    return bool(toks) and load_tables().is_secret_name(name) and toks[-1] not in _EXEMPT_LAST


def _secret_names(v: Value) -> list[str]:
    if v.kind != "const" and (v.returns == ["bool"] or _BOOL_CALL.match(v.text.strip())):
        return []                                       # a yes/no answer is not the secret
    found = [n for n in v.names if _secret_name(n)]
    for i in v.items:
        found += _secret_names(i)
    return found


_HEADER_GET = re.compile(r"""\.Header\.Get\(\s*"([^"]+)"\s*\)$""")
_SELECTOR = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*(?:\(\))?")


def _value_name(value: str) -> str | None:
    """The name a logged value carries: the last identifier of a selector (``user.Password``) or the header name
    of ``r.Header.Get("Authorization")``; None for any other expression."""
    m = _HEADER_GET.search(value)
    if m is not None:
        return m.group(1)
    if _SELECTOR.fullmatch(value):
        return value.removesuffix("()").split(".")[-1]
    return None


def _secret_args(c: CallFact) -> tuple[list[str], list[str]]:
    """(names of secret-named arguments, secret-looking keys followed by a value). The second is a key/value pair of
    a structured logger (``slog.Info("login", "password", pw)``), where the secret is not named by its value."""
    direct, pairs = [], []
    for i, a in enumerate(c.args):
        m = _ATTR_CALL.match(a.text.strip()) if a.kind != "const" else None
        if m is not None:                                # slog.String("token", v): the key says what v is
            key, value = m.group(1), m.group(2).strip()
            if re.fullmatch(r"[A-Za-z_]\w*", value):
                (direct if _secret_name(value) else pairs if _secret_name(key) else []).append(
                    value if _secret_name(value) else key)
            elif (vname := _value_name(value)) is not None and _secret_name(vname):
                direct.append(vname)                     # the value's own name says it is a secret
            elif _secret_name(key) or _secret_names(a):
                pairs.append(key)                        # the key says so, the value's name does not
            continue
        direct += _secret_names(a)
        if (i > 0 and isinstance(a.const, str) and a.kind == "const" and _KEY.fullmatch(a.const)
                and _secret_name(a.const) and i + 1 < len(c.args) and c.args[i + 1].kind != "const"):
            pairs.append(a.const)
    return list(dict.fromkeys(direct)), list(dict.fromkeys(pairs))


def _enclosing(model: GoModel, c: CallFact) -> Function | None:
    best = None
    for f in model.facts.functions.values():
        if f.file == c.file and f.start_line <= c.line <= f.end_line and (best is None or f.start_line > best.start_line):
            best = f
    return best


def _dump_findings(model: GoModel, logs: list[CallFact]) -> list[Finding]:
    out = []
    for d in calls_for(model, "GO-LOG-002"):
        if d.name not in _DUMPS or not _is(d.pkg, "net/http/httputil"):
            continue
        held = {a for a in d.assigned_to if a not in ("_", "err", "")}
        hit = next((lc for lc in logs if lc.file == d.file and lc.function == d.function and any(
            (set(a.names) & held) or d.name in a.names for a in lc.args)), None)
        if hit is not None:
            conf = _both(_surely(d, model), _surely(hit, model))
            out.append(watch.finding(
                "GO-LOG-002", "medium", "a dumped request is logged",
                f"`{_api(d)}` writes the whole request, with its Authorization and Cookie headers and its body, and "
                f"the result is logged in the same function (line {hit.line}). Log the method, the path and a request "
                f"id instead." + _why(conf, "the calls were matched by name, or the run is degraded"), d, conf))
            continue
        fn = _enclosing(model, d)
        reg = _function_region(model, fn) if fn is not None else None
        if reg is None or not held:
            continue
        for i, ln in enumerate(reg.text.split("\n"), reg.start):
            if i != d.line and any(re.search(rf"\b{re.escape(v)}\b", ln) for v in held) and _LOGGER_LINE.search(ln):
                out.append(watch.finding(
                    "GO-LOG-002", "medium", "a dumped request may be logged",
                    f"`{_api(d)}` writes the whole request, with its Authorization and Cookie headers and its body, "
                    f"and the result is used on line {i}, which looks like a log call the scanner did not model. "
                    f"It is REVIEW because that call is not one the scanner knows as a logger.", d, REVIEW))
                break
    return out


def _check_logs(model: GoModel) -> list[Finding]:
    logs = [c for c in calls_for(model, "GO-LOG-002") if c.name not in _DUMPS or not _is(c.pkg, "net/http/httputil")]
    out = []
    for c in logs:
        direct, pairs = _secret_args(c)
        if not direct and not pairs:
            continue
        conf = _surely(c, model) if direct else REVIEW
        names = ", ".join(f"`{n}`" for n in (direct or pairs))
        out.append(watch.finding(
            "GO-LOG-002", "medium" if direct else "low", "a secret may be written to the log",
            f"`{_api(c)}` logs {names}, whose name says it holds a secret (a password, a token, a key, a cookie). "
            f"A log is read by more people and kept longer than the secret should be. Log an identifier, never the "
            f"value." + (_why(conf, "the call was matched by name, or the run is degraded") if direct else
                        " It is REVIEW because the secret-looking word is a key of a key/value pair, and the scanner "
                        "cannot tell what the value is."), c, conf))
    return out + _dump_findings(model, logs)


# -- GO-LOG-003 denials that leave no log ---------------------------------------------------------------------------
def _login_words(model: GoModel) -> frozenset[str]:
    return frozenset(load_tables().watch.get("flows", {}).get("login_words", []))


def _name_words(name: str) -> set[str]:
    toks = [t for t in _tokens(name)]
    return set(toks) | {a + b for a, b in zip(toks, toks[1:])}


def _is_login(model: GoModel, rf: RouteFact, fn: Function | None) -> bool:
    words = _login_words(model)
    seen: set[str] = set()
    segs = [x for x in rf.path.split("/") if x]
    for seg in segs:
        seen |= _name_words(seg)
    hname = fn.name if fn is not None else rf.handler_name if not rf.handler_name.startswith("<") else ""
    seen |= _name_words(hname)
    for part in ([segs[-1]] if segs else []) + [hname]:
        w = _name_words(part)
        if w & _LOGOUT_WORDS and not w & words:
            return False                                # ending a session is not logging in
    return bool(seen & words)


def _logged(model: GoModel, file: str, start: int, end: int) -> bool:
    return any(c.file == file and start <= c.line <= end for c in calls_for(model, "GO-LOG-003"))


def _check_denials(model: GoModel) -> list[Finding]:
    facts = model.facts
    out: list[Finding] = []
    seen: set[tuple[str, int]] = set()

    def report(at, subject: str, extra: str) -> None:
        if (at.file, at.line) in seen:
            return
        seen.add((at.file, at.line))
        out.append(watch.finding(
            "GO-LOG-003", "low", "a denial is not logged",
            f"{subject} denies a request (401 or 403) and no log call was found in it. Failed logins and refused "
            f"requests are the first thing an investigation looks for. Log the denial with the route, the client "
            f"address and a request id, never the credential. {extra} It is REVIEW because the log call may be "
            f"made by a function this one calls.", at, REVIEW))

    refs: dict[object, MiddlewareRef] = {}
    all_refs = [m for r in facts.routers.values() for m in r.middleware]
    all_refs += [u.middleware for u in facts.middleware_uses]
    all_refs += [m for w in facts.root_wrappers for m in w.middleware]
    all_refs += [m for rf in facts.routes for m in rf.middleware]
    for m in all_refs:
        if m.behaviour == "denies":
            refs.setdefault(m.function or (m.name, m.file, m.line), m)
    for m in refs.values():
        fn = facts.functions.get(m.function) if m.function else None
        if fn is not None:
            if not _logged(model, fn.file, fn.start_line, fn.end_line):
                report(_At(fn.file, fn.start_line), f"The middleware `{m.name}`", "")
            continue
        if m.import_path and not m.function:
            continue                                    # a library middleware: its logging is not ours to add
        reg = _inline_region(model, m.file, m.line) if m.name.startswith("<inline") else None
        if reg is not None:
            if not _logged(model, reg.file, reg.start, reg.end):
                report(_At(m.file, m.line), "An inline middleware", "")
            continue
        report(_At(m.file, m.line), f"The middleware `{m.name}`",
               "The scanner could not read its body, so it did not look for a log call.")
    for rf in facts.routes:
        fn = facts.functions.get(rf.handler) if rf.handler else None
        if fn is None:
            fn = _wrapped_handler(model, rf)
        if not _is_login(model, rf, fn):
            continue
        reg = _route_region(model, rf)
        if reg is None:
            if (rf.file, rf.line) not in seen:
                seen.add((rf.file, rf.line))
                out.append(watch.finding(
                    "GO-LOG-003", "low", "login handler not resolved: denial logging not checked",
                    f"The handler of the login route `{rf.path}` (`{rf.handler_name}`) could not be resolved to a "
                    f"function, so the scanner did not look for a log call on a denial. Check that it logs failed "
                    f"logins. It is REVIEW because the handler body was not read.", rf, REVIEW))
            continue
        if not (_DENIAL.search(reg.text) or rf.handler_auth == "denies"):
            continue                                    # no denial seen and none tagged: a 400 alone is not one
        if not _logged(model, reg.file, reg.start, reg.end):
            report(_At(reg.file, reg.start), f"The login handler `{rf.handler_name}`", "")
    return out


def check_project(model: GoModel) -> list[Finding]:
    out: list[Finding] = []
    for check in (_check_ignored, _check_leaks, _check_engines, _goroutines, _check_logs, _check_denials):
        out += check(model)
    # a front end that cannot tell echo from gin emits one call fact per candidate: one finding is enough
    unique: dict[tuple, Finding] = {}
    for f in out:
        unique.setdefault((f.check_id, f.file, f.line, f.title), f)
    return list(unique.values())
