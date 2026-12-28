"""Go server and framework configuration rules over the watch facts and a few repo files: GO-CFG-001..006 (debug
mode, CORS, profiling endpoints, plaintext listeners, security headers, gRPC transport) and GO-RES-001, GO-RES-003
(server timeouts, outbound HTTP timeouts).

Same confidence rule as the other config rules (``watch.confidence``): definite only when the type checker resolved
the fact or the deciding value is a literal written at that spot in a run that is not degraded. A value the scanner
cannot resolve (a variable origin list, a variable listener address, a named option, an option list passed as
``opts...``) is ``"REVIEW"``, never "safe". Module-wide facts (a header set somewhere, a cookie set somewhere) are read
per Go module, the deepest ``go.mod`` directory that owns the file.
"""
from __future__ import annotations

import os
import posixpath
import re
from dataclasses import dataclass
from pathlib import Path

from core.models import Finding
from languages.go import flow_text, watch
from languages.go.watch import calls_for, composites_for
from languages.go.auth import resolve
from languages.go.facts import CallFact, CompositeFact, Value
from languages.go.files import iter_go_files
from languages.go.model import GoModel, _owner
from languages.go.rules_crypto import _bool, _num
from languages.go.tables import load_tables, pkg_candidates

REVIEW = watch.REVIEW
_MAX_BYTES = 1024 * 1024

GIN, ECHO, FIBER = "github.com/gin-gonic/gin", "github.com/labstack/echo", "github.com/gofiber/fiber"
GRPC = "google.golang.org/grpc"


@dataclass(frozen=True)
class _At:
    """A place in a file for a finding that has no fact of its own (an import)."""
    file: str
    line: int


def _is(pkg: str | None, base: str) -> bool:
    return bool(pkg) and base in pkg_candidates(pkg)


def _degraded(model: GoModel) -> bool:
    return bool(model.degraded)


def _module(model: GoModel, file: str) -> str:
    return _owner(file, [m.dir for m in model.facts.modules]) or "."


def _dir(file: str) -> str:
    return posixpath.dirname(file) or "."


def _read(path: Path) -> str | None:
    try:
        if path.stat().st_size > _MAX_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _surely(fact, model: GoModel) -> str | None:
    """None when the fact itself settles it (type-resolved, run not degraded), else REVIEW. For a decision that rests
    on what a fact says exists (a call, a missing field) rather than on a value."""
    return None if fact.resolution == "type" and not _degraded(model) else REVIEW


def _both(*confs: str | None) -> str | None:
    return REVIEW if any(c == REVIEW for c in confs) else None


def _why(conf: str | None, reason: str) -> str:
    return f" It is REVIEW because {reason}." if conf == REVIEW else ""


# -- repo files and sources ---------------------------------------------------------------------------------------------
def _repo_texts(model: GoModel) -> list[str]:
    """Dockerfile*, *.env, Makefile, *.yaml and *.yml at the repo root and in deploy/, each at most 1 MiB."""
    if "cfg_repo" in model.cache:
        return model.cache["cfg_repo"]
    out: list[str] = []
    for d in (model.root, model.root / "deploy"):
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for n in names:
            if not (n.startswith("Dockerfile") or n.endswith((".env", ".yaml", ".yml")) or n == "Makefile"):
                continue
            p = d / n
            if p.is_file():
                text = _read(p)
                if text is not None:
                    out.append(text)
    model.cache["cfg_repo"] = out
    return out


def _go_text(model: GoModel, rel: str) -> str:
    cache = model.cache.setdefault("cfg_src", {})
    if rel not in cache:
        cache[rel] = _read(model.root / rel) or ""
    return cache[rel]


def _is_main_dir(model: GoModel, d: str) -> bool:
    """True when a non-test file of the directory declares ``package main``."""
    cache = model.cache.setdefault("cfg_main", {})
    if d not in cache:
        found = False
        base = model.root / d
        try:
            names = sorted(os.listdir(base))
        except OSError:
            names = []
        for n in names:
            if n.endswith(".go") and not n.endswith("_test.go") and (base / n).is_file():
                if re.search(r"(?m)^package\s+main\b", _read(base / n) or ""):
                    found = True
                    break
        cache[d] = found
    return cache[d]


_IMPORT = re.compile(r'^(?:([A-Za-z_.][\w]*)\s+)?"([^"]+)"')


def _file_imports(text: str) -> list[tuple[int, str, str]]:
    """(line, alias, path) of every import of one Go file."""
    out, in_block = [], False
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.split("//")[0].strip()
        if in_block:
            if s.startswith(")"):
                in_block = False
                continue
            m = _IMPORT.match(s)
            if m:
                out.append((i, m.group(1) or "", m.group(2)))
        elif s.startswith("import"):
            rest = s[len("import"):].strip()
            if rest.startswith("("):
                in_block = True
                rest = rest[1:].strip()
            m = _IMPORT.match(rest)
            if m:
                out.append((i, m.group(1) or "", m.group(2)))
        elif s.startswith(("func ", "type ", "var ", "const ")):
            break
    return out


def _imports(model: GoModel) -> list[tuple[str, int, str, str]]:
    """(file, line, alias, path) of every import of every non-test Go file under the root (not vendor)."""
    if "cfg_imports" in model.cache:
        return model.cache["cfg_imports"]
    out = []
    for p in iter_go_files(model.root):
        if p.name.endswith("_test.go"):
            continue
        text = _read(p)
        if text is None:
            continue
        rel = p.relative_to(model.root).as_posix()
        out += [(rel, line, alias, path) for line, alias, path in _file_imports(text)]
    model.cache["cfg_imports"] = out
    return out


# -- addresses ----------------------------------------------------------------------------------------------------------
def _host(target: str) -> str | None:
    """The host of a listen address or a gRPC target, or None for a unix socket."""
    s = target.strip()
    if s.startswith(("unix:", "unix-abstract:")):
        return None
    if "://" in s:
        rest = s.split("://", 1)[1]
        s = rest.split("/", 1)[1] if "/" in rest else rest
    else:
        s = re.sub(r"^(?:ipv4|ipv6|dns|passthrough):", "", s)
    if s.startswith("["):
        return s[1:].split("]", 1)[0]
    if s.count(":") > 1:                     # a bare IPv6 address
        return s
    return s.split(":", 1)[0]


def _addr(v: Value) -> str:
    """``public`` (all interfaces or another host), ``loopback``, ``local`` (a unix socket) or ``unknown``."""
    if not isinstance(v.const, str):
        return "unknown"
    h = _host(v.const)
    if h is None:
        return "local"
    if h in ("localhost", "::1", "0:0:0:0:0:0:0:1") or h.startswith("127."):
        return "loopback"
    return "public"


# -- grouping of composites ---------------------------------------------------------------------------------------------
@dataclass
class _Group:
    facts: list[CompositeFact]
    fields: dict[str, tuple[Value, CompositeFact]]      # field -> (last value, the fact that set it)

    @property
    def first(self) -> CompositeFact:
        return self.facts[0]


def _groups(composites: list[CompositeFact]) -> list[_Group]:
    """One group per value: a literal with the field assignments that follow it on the same variable, or the
    assignments on a variable that has no literal. The last setting of a field wins."""
    out: list[_Group] = []
    current: dict[tuple, _Group] = {}
    for c in sorted(composites, key=lambda c: (c.file, c.function or "", c.closure_line or 0, c.line)):
        key = (c.file, c.function, c.closure_line, c.var)
        if c.var and c.origin == "assign" and key in current:
            g = current[key]
        else:
            g = _Group([], {})
            out.append(g)
            if c.var:
                current[key] = g
        g.facts.append(c)
        for name, value in c.fields.items():
            g.fields[name] = (value, c)
    return out


# -- GO-CFG-001 debug mode ---------------------------------------------------------------------------------------------
_GIN_RELEASE = re.compile(r"""GIN_MODE["']?\s*[=:]?\s*(?:["']?value["']?\s*:\s*)?["']?release\b""")
_ECHO_DEBUG = re.compile(r"\b(\w+)\.Debug\s*=\s*true\b")


def _set_mode_state(v: Value | None) -> str:
    if v is None:
        return "unknown"
    if v.const == "release" or (v.names and v.names[-1] == "ReleaseMode"):
        return "release"
    if v.const in ("debug", "test") or (v.names and v.names[-1] in ("DebugMode", "TestMode")):
        return "debug"
    return "unknown"


def _no_comments(text: str) -> str:
    """The text with every line whose first non-space character is ``#`` emptied (line numbers stay)."""
    return "\n".join("" if ln.lstrip().startswith("#") else ln for ln in text.splitlines())


def _check_gin_mode(model: GoModel) -> list[Finding]:
    calls = [c for c in calls_for(model, "GO-CFG-001") if _is(c.pkg, GIN)]
    engines = [c for c in calls if c.name in ("New", "Default")]
    modes = [c for c in calls if c.name == "SetMode"]
    if not engines or any(_GIN_RELEASE.search(_no_comments(t)) for t in _repo_texts(model)):
        return []
    state: dict[str, list[str]] = {}
    for c in modes:
        state.setdefault(_dir(c.file), []).append(_set_mode_state(c.args[0] if c.args else None))
    module_release = {_module(model, c.file) for c in modes
                      if _set_mode_state(c.args[0] if c.args else None) == "release"}
    by_dir: dict[str, list[CallFact]] = {}
    for c in sorted(engines, key=lambda c: (c.file, c.line)):
        by_dir.setdefault(_dir(c.file), []).append(c)
    out: list[Finding] = []
    reported_modules: set[str] = set()
    for main_pass in (True, False):
        for d, es in by_dir.items():
            main = _is_main_dir(model, d)
            if main != main_pass:
                continue
            mod = _module(model, es[0].file)
            sts = state.get(d, [])
            if main and "release" in sts:
                continue
            if not main and (mod in module_release or mod in reported_modules):
                continue
            if main:
                reported_modules.add(mod)
            if "unknown" in sts:
                why = "gin.SetMode is called with a value the scanner cannot read"
            elif "debug" in sts:
                why = "gin.SetMode is called with a mode other than release"
            else:
                why = "no gin.SetMode(gin.ReleaseMode) call was found in this package"
            where = "the main package" if main else "a package of this module"
            out.append(watch.finding(
                "GO-CFG-001", "low", "gin runs in debug mode",
                f"A gin engine is created in {where} and {why}, and no `GIN_MODE=release` is set in a Dockerfile, "
                f".env file, Makefile or yaml file at the repo root or in deploy/. gin then logs every route and "
                f"prints debug output. Call `gin.SetMode(gin.ReleaseMode)` or set GIN_MODE=release in the "
                f"deployment. It is REVIEW because the mode may be set outside the source.", es[0], REVIEW))
    return out


def _check_echo_debug(model: GoModel) -> list[Finding]:
    degraded = _degraded(model)
    out: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for g in _groups([c for c in composites_for(model, "GO-CFG-001") if _is(c.pkg, ECHO) and c.type_name == "Echo"]):
        got = g.fields.get("Debug")
        if got is None:
            continue
        v, fact = got
        for f in g.facts:
            seen.add((f.file, f.line))
        b = _bool(v)
        if b is False:
            continue
        conf = watch.confidence(fact, v, degraded=degraded) if b is True else REVIEW
        out.append(watch.finding(
            "GO-CFG-001", "medium", "echo debug mode is on",
            "`Debug` is set to true on the echo instance. echo then returns error details and stack traces to the "
            "client. Remove it or set it only in a development build." +
            _why(conf, "the value is not the literal `true` written at that spot, or the type checker did not resolve it"),
            fact, conf))
    # An `e.Debug = true` the producers could not tie to an echo value (a function that does not type-check).
    for c in calls_for(model, "GO-CFG-001"):
        if not (_is(c.pkg, ECHO) and c.name == "New"):
            continue
        for i, line in enumerate(_go_text(model, c.file).splitlines(), 1):
            if _ECHO_DEBUG.search(line.split("//")[0]) and (c.file, i) not in seen:
                seen.add((c.file, i))
                out.append(watch.finding(
                    "GO-CFG-001", "medium", "echo debug mode is on",
                    "`Debug = true` is assigned in a file that creates an echo instance, and the scanner could not tie "
                    "it to that instance. echo then returns error details and stack traces to the client. It is REVIEW "
                    "because the assignment was found in the source text only.", _At(c.file, i), REVIEW))
    return out


# -- GO-CFG-002 CORS ---------------------------------------------------------------------------------------------------
_ORIGIN_LISTS = ("AllowedOrigins", "AllowOrigins")
_ORIGIN_FUNCS = ("AllowOriginFunc", "AllowOriginsFunc", "AllowOriginRequestFunc", "AllowOriginVaryRequestFunc")


def _origin_decision(g: _Group, implicit_all: bool):
    """("wild", Value, fact) | ("unknown", Value, fact) | ("implicit", None, fact) | ("none", None, None)."""
    wild = unknown = None
    unset = True
    if "AllowAllOrigins" in g.fields:
        v, f = g.fields["AllowAllOrigins"]
        unset = False
        if _bool(v) is True:
            wild = wild or (v, f)
        elif _bool(v) is None:
            unknown = unknown or (v, f)
    for name in _ORIGIN_LISTS:
        if name not in g.fields:
            continue
        v, f = g.fields[name]
        if v.kind == "nil" or (v.kind == "composite" and not v.items) or v.const == "":
            continue
        unset = False
        if v.kind == "composite":
            star = next((i for i in v.items if isinstance(i.const, str) and i.const.strip() == "*"), None)
            if star is not None:
                wild = wild or (star, f)
            elif any(not isinstance(i.const, str) for i in v.items):
                unknown = unknown or (v, f)
        elif isinstance(v.const, str):
            if any(p.strip() == "*" for p in v.const.split(",")):
                wild = wild or (v, f)
        else:
            unknown = unknown or (v, f)
    for name in _ORIGIN_FUNCS:
        if name not in g.fields:
            continue
        v, f = g.fields[name]
        if v.kind == "nil":
            continue
        unset = False
        if v.kind == "func":
            if v.returns and all(r == "true" for r in v.returns):
                wild = wild or (v, f)
        else:
            unknown = unknown or (v, f)
    if wild:
        return "wild", wild[0], wild[1]
    if unknown:
        return "unknown", unknown[0], unknown[1]
    if unset and implicit_all:
        return "implicit", None, g.first
    return "none", None, None


def _constructor_origins(c: CallFact) -> str:
    """Does this CORS constructor allow every origin: ``yes``, ``no`` or ``unknown``. Most take no argument. fiber's ``New``
    with a config is judged by the config. echo v5's ``CORS`` takes the origins and refuses an empty list at startup."""
    args = [a for a in c.args if not a.text.startswith(("//", "/*"))]   # the fallback front end lists comments too
    if c.name == "New":
        return "no" if args and not args[0].text.endswith(".ConfigDefault") else "yes"
    if c.name == "CORS" and "/echo/v5/" in (c.pkg or ""):
        if any(a.const == "*" for a in args):
            return "yes"
        return "no" if all(isinstance(a.const, str) for a in args) else "unknown"
    return "yes"


def _check_cors(model: GoModel) -> list[Finding]:
    degraded = _degraded(model)
    out: list[Finding] = []
    for g in _groups(composites_for(model, "GO-CFG-002")):
        gin = _is(g.first.pkg, "github.com/gin-contrib/cors")
        kind, ov, fact = _origin_decision(g, implicit_all=not gin)
        if kind == "none":
            continue
        creds = g.fields.get("AllowCredentials")
        cv = creds[0] if creds else None
        credentialed = cv is not None and _bool(cv) is not False
        sev = "high" if credentialed else "low"
        if kind == "wild" and ov.kind != "func":
            conf = watch.confidence(fact, *([ov] + ([cv] if cv is not None else [])), degraded=degraded)
        elif kind == "wild":                                   # a function literal whose every return is true
            fconf = None if fact.resolution == "type" or not degraded else REVIEW
            conf = _both(fconf, watch.confidence(fact, cv, degraded=degraded) if cv is not None else None)
        else:
            conf = REVIEW
        if kind == "wild":
            what = "allows every origin"
        elif kind == "implicit":
            what = "sets no origin list, and this library then allows every origin"
        else:
            what = "takes its allowed origins from a value the scanner cannot read"
        creds_text = ("and allows credentials" if cv is not None and _bool(cv) is True else
                      "and may allow credentials (the value is not a constant)" if credentialed else
                      "and does not allow credentials")
        reason = ("the origin or the credentials setting is not a constant written at that spot, or the type checker "
                  "did not resolve it" if kind == "wild" else
                  "the library default or the origin value cannot be read from the source")
        out.append(watch.finding(
            "GO-CFG-002", sev, "CORS allows any origin" + (" with credentials" if credentialed else ""),
            f"The CORS configuration {what} {creds_text}. A page on any site can then read responses"
            f"{' that carry the visitor' + chr(39) + 's cookies' if credentialed else ''}. List the trusted origins."
            + _why(conf, reason), fact, conf))
    for c in calls_for(model, "GO-CFG-002"):
        if _is_header_write(c):
            continue                                   # a header written by hand: _check_hand_cors
        every = _constructor_origins(c)
        if every == "no":
            continue
        conf = _surely(c, model) if every == "yes" else REVIEW
        out.append(watch.finding(
            "GO-CFG-002", "low", "CORS allows any origin",
            f"`{c.name}` builds a CORS configuration that {'allows' if every == 'yes' else 'may allow'} every origin, without "
            "credentials. List the trusted origins."
            + _why(conf, "the call was matched by name only" if every == "yes" else "the origins are not constants"), c, conf))
    taken = {(f.file, f.line) for f in out}
    out += [f for f in _check_hand_cors(model) if (f.file, f.line) not in taken]
    return out


# CORS headers written by hand: ``w.Header().Set/Add``, a ``Header()`` map write, gin ``c.Header``, echo
# ``c.Response().Header().Set`` (net/http's Header) and fiber ``c.Set``. The writes come from the watch rows (facts) and
# from the source text (a map write is not a call). What the origin is, and whether a check stands before it, is read
# from the text of the closure or function that holds the write.
_ACAO, _ACAC = "access-control-allow-origin", "access-control-allow-credentials"
_HEADER_WRITES = {("Header", "Set"), ("Header", "Add"), ("Context", "Header"), ("Ctx", "Set"), ("Ctx", "Append")}
_CANON = re.compile(r"""^\s*(?:\w+\.)?Canonical(?:MIME)?HeaderKey\s*\(\s*"([^"]*)"\s*\)\s*$""")
_MAP_WRITE = re.compile(r"""\[\s*(?:(?:\w+\.)?Canonical(?:MIME)?HeaderKey\s*\(\s*)?"([^"]*)"\s*\)?\s*\]\s*=\s*(.+)$""")
_CRED_WRITE = re.compile(r"""\(\s*(?:(?:\w+\.)?Canonical(?:MIME)?HeaderKey\s*\(\s*)?"access-control-allow-credentials"\s*\)?\s*,\s*([^\n]+?)\)\s*$""", re.I)
_ORIGIN_READ = re.compile(r"""[\w.()]*\(\s*"origin"\s*\)|[\w.]+\[\s*"origin"\s*\](?:\[0\])?""", re.I)
_COND_START = re.compile(r"\s*(?:\}\s*)?(?:else\s+)?(?:if|switch|for|case)\b")
_COND_CALL = re.compile(r"\w\s*\([^)]*\b(?:r|req|request|c|ctx)\b(?!\s*\.)")
_ORIGIN_VAR = re.compile(r"""\b(\w+)\s*:?=\s*[^\n]*"origin\b""", re.I)


def _is_header_write(c: CallFact) -> bool:
    return c.recv is not None and (c.recv, c.name) in _HEADER_WRITES


def _header_name(v: Value) -> str | None:
    if isinstance(v.const, str):
        return v.const.strip().lower()
    m = _CANON.match(v.text)
    return m.group(1).strip().lower() if m else None


def _brace_end(lines: list[str], start: int) -> int | None:
    """The line where the block opened on or after ``start`` closes (braces outside strings and comments)."""
    depth, seen = 0, False
    for i in range(start, len(lines) + 1):
        code = re.sub(r'"(?:[^"\\]|\\.)*"|`[^`]*`|\'(?:[^\'\\]|\\.)+\'', "", _code_part(lines[i - 1]))
        for ch in code:
            if ch == "{":
                depth, seen = depth + 1, True
            elif ch == "}":
                depth -= 1
        if seen and depth <= 0:
            return i
    return None


def _hand_lines(text: str) -> list[str]:
    """The lines of a Go file with comments and raw strings blanked, split on ``\n`` only (as Go counts lines)."""
    src = flow_text.blank_comments(text)
    # quoted strings and runes are matched first, so a backtick inside one does not open a raw string
    src = re.sub(r""" "(?:\\.|[^"\\\n])*" | '(?:\\.|[^'\\\n])*' | `[^`]*` """,
                 lambda m: re.sub(r"[^\n]", " ", m.group(0)) if m.group(0)[0] == "`" else m.group(0), src, flags=re.X)
    return src.split("\n")


def _hand_scope(model: GoModel, file: str, line: int, fn_id: str | None, closure_line: int | None) -> list[tuple[int, str]]:
    """(line number, code) of the closure that holds the write, else the function, else the write's own line."""
    lines = _hand_lines(_go_text(model, file))
    fn = model.facts.functions.get(fn_id) if fn_id else None
    lo, hi = (fn.start_line, fn.end_line) if fn else (line, line)
    if closure_line and closure_line <= line:
        end = _brace_end(lines, closure_line)
        if end is not None and end >= line:
            lo, hi = closure_line, end
    lo, hi = max(lo, 1), min(hi, len(lines))
    return [(i, _code_part(lines[i - 1])) for i in range(lo, hi + 1)]


def _hand_writes(model: GoModel) -> list[tuple]:
    """(file, line, header, value text, value const, call or None, function id, closure line) of every write of an
    Access-Control-Allow-Origin header, one per line."""
    out: dict[tuple[str, int], tuple] = {}
    for c in calls_for(model, "GO-CFG-002"):
        if not _is_header_write(c) or len(c.args) < 2 or c.file.endswith("_test.go"):
            continue
        if _header_name(c.args[0]) == _ACAO:
            v = c.args[1]
            cur = out.get((c.file, c.line))
            if cur is None or (cur[5] is not None and c.resolution == "type" and cur[5].resolution != "type"):
                out[(c.file, c.line)] = (c.file, c.line, _ACAO, v.text, v.const, c, c.function, c.closure_line)
    for p in iter_go_files(model.root):
        if p.name.endswith("_test.go"):
            continue
        text = _read(p)
        if text is None or _ACAO not in text.lower():
            continue
        rel = p.relative_to(model.root).as_posix()
        for i, raw in enumerate(_hand_lines(text), 1):
            m = _MAP_WRITE.search(_code_part(raw))
            if not m or m.group(1).strip().lower() != _ACAO or (rel, i) in out:
                continue
            val = m.group(2).strip()
            lit = re.fullmatch(r'\[\]string\s*\{\s*"([^"]*)"\s*\}', val)
            fn = next((f for f in model.facts.functions.values() if f.file == rel and f.start_line <= i <= f.end_line), None)
            out[(rel, i)] = (rel, i, _ACAO, val, lit.group(1) if lit else None, None, fn.id if fn else None, None)
    return sorted(out.values(), key=lambda t: (t[0], t[1]))


def _hand_credentials(scope: list[tuple[int, str]]) -> str:
    """``yes``, ``maybe`` (a value that is not a literal) or ``no``: the Access-Control-Allow-Credentials write of the scope."""
    state = "no"
    for _, code in scope:
        if _ACAC not in code.lower():
            continue
        m = _CRED_WRITE.search(code)
        val = m.group(1).strip() if m else (_MAP_WRITE.search(code).group(2).strip() if _MAP_WRITE.search(code) else "")
        lit = re.fullmatch(r'(?:\[\]string\s*\{\s*)?"([^"]*)"\s*\}?', val)
        if lit and lit.group(1).strip().lower() == "true":
            return "yes"
        if not lit:
            state = "maybe"
    return state


def _check_hand_cors(model: GoModel) -> list[Finding]:
    degraded = _degraded(model)
    out: list[Finding] = []
    for file, line, _name, text, const, call, fn_id, closure_line in _hand_writes(model):
        if isinstance(const, str) and const.strip() != "*":
            continue                                           # a fixed origin
        scope = _hand_scope(model, file, line, fn_id, closure_line)
        if isinstance(const, str):
            sure = None if call is None else watch.confidence(call, call.args[1], degraded=degraded)
            conf = REVIEW if call is None else sure
            out.append(Finding(
                check_id="GO-CFG-002", severity="low", title="CORS allows any origin",
                description=("`Access-Control-Allow-Origin: *` is written by hand. A page on any site can read the responses that carry no "
                             "credentials. List the trusted origins." + _why(conf, "the write was matched by name only or read from the source text")),
                file=file, line=line, route=None, confidence=conf))
            continue
        origin_vars = {m.group(1) for ln, code in scope if ln != line for m in [_ORIGIN_VAR.search(code)] if m}
        words = re.compile(r"\b(?:" + "|".join(map(re.escape, sorted(origin_vars))) + r")\b") if origin_vars else None
        reflected = bool(re.search(r'"origin"', text, re.I) or (words and words.search(text)))
        if not reflected:
            out.append(Finding(
                check_id="GO-CFG-002", severity="low", title="CORS origin is set from a value the scanner cannot read",
                description=("`Access-Control-Allow-Origin` is written by hand from a value the scanner cannot read (`" + text[:60] +
                             "`). If it can be `*` or the request's `Origin`, any site can read the responses. It is REVIEW because the value "
                             "is not a constant."),
                file=file, line=line, route=None, confidence=REVIEW))
            continue
        creds = _hand_credentials(scope)
        bare = text.strip() in origin_vars or bool(_ORIGIN_READ.fullmatch(text.strip()))
        assigns = {ln for ln, code in scope if _ORIGIN_VAR.search(code) and not re.match(r"\s*(?:if|switch|for)\b", code)}
        wcode = next((code for ln, code in scope if ln == line), "")
        checked = not bare or not scope or bool(_COND_START.match(wcode))
        for ln, code in scope:
            if checked:
                break
            if ln != line and ln not in assigns and _COND_START.match(code) and _COND_CALL.search(code):
                checked = True                                 # a condition on a call handed the request or context
                break
            if ln == line or ln in assigns or re.search(r'"vary"', code, re.I) or _ACAC in code.lower():
                continue
            if re.search(r'"origin"', code, re.I) or (words and words.search(code)):
                checked = True
                break
        sev = "low" if creds == "no" else "high"
        conf = _both(REVIEW if checked or creds == "maybe" or call is None else None,
                     _surely(call, model) if call is not None else REVIEW)
        why = ("a check on the origin may stand in the same function (an allow list, a comparison or a helper), or the value is not the "
               "bare `Origin` header, which the scanner does not follow" if checked else
               "the credentials value is not a constant" if creds == "maybe" else
               "the write was matched by name only or read from the source text")
        out.append(Finding(
            check_id="GO-CFG-002", severity=sev,
            title="CORS reflects the request's Origin" + (" with credentials" if creds != "no" else ""),
            description=("`Access-Control-Allow-Origin` is set to the request's `Origin`"
                         + (" and the same function sets `Access-Control-Allow-Credentials: true`" if creds == "yes" else
                            " and the same function may set `Access-Control-Allow-Credentials` (the value is not a constant)" if creds == "maybe" else
                            "") + ", so every site is allowed"
                         + (" and can read responses that carry the visitor's cookies" if creds != "no" else "")
                         + ". Compare the origin to a fixed list of trusted origins before sending it back." + _why(conf, why)),
            file=file, line=line, route=None, confidence=conf))
    return out


# -- GO-CFG-003 profiling endpoints ------------------------------------------------------------------------------------
def _handler_is_default(v: Value | None) -> str:
    """``default`` (nil or DefaultServeMux), ``custom``, or ``unknown`` (a variable of no known type) for the handler argument of a listener."""
    if v is None:
        return "unknown"
    if v.kind == "nil" or "DefaultServeMux" in v.names or "DefaultServeMux" in v.text:
        return "default"
    if v.kind == "other" and v.type is None and re.fullmatch(r"[\w.]+", v.text.strip()):
        return "unknown"                                   # a plain variable whose value the scanner cannot read
    return "custom"


def _default_mux_listeners(model: GoModel) -> tuple[list[tuple[str, CallFact | CompositeFact]], set[str]]:
    """((module, fact) of every listener that serves DefaultServeMux: a nil handler, or a Server value with no handler
    that the same file starts; the modules with a listener whose handler cannot be resolved: a variable handler, or a
    started Server value that is not built in the file that starts it)."""
    default = []
    unresolved: set[str] = set()
    for c in model.facts.calls:
        if c.pkg != "net/http" or c.recv is not None or c.name not in ("ListenAndServe", "ListenAndServeTLS"):
            continue
        idx = 1 if c.name == "ListenAndServe" else 3
        kind = _handler_is_default(c.args[idx] if len(c.args) > idx else None)
        if kind == "default":
            default.append((_module(model, c.file), c))
        elif kind == "unknown":
            unresolved.add(_module(model, c.file))
    starts = [c for c in model.facts.calls if c.pkg == "net/http" and c.recv == "Server" and c.name in _SERVE]
    started = {c.file for c in starts}
    built = {c.file for c in model.facts.composites if c.pkg == "net/http" and c.type_name == "Server"}
    unresolved |= {_module(model, c.file) for c in starts if c.file not in built}
    for c in model.facts.composites:
        if c.pkg == "net/http" and c.type_name == "Server" and c.file in started and c.origin == "literal":
            kind = "default" if "Handler" not in c.fields else _handler_is_default(c.fields["Handler"])
            if kind == "default":
                default.append((_module(model, c.file), c))
            elif kind == "unknown":
                unresolved.add(_module(model, c.file))
    return default, unresolved


_PPROF_IMPORT = "net/http/pprof"
_SERVE = ("ListenAndServe", "ListenAndServeTLS", "Serve", "ServeTLS")


def _check_pprof(model: GoModel) -> list[Finding]:
    out: list[Finding] = []
    listeners, unresolved = _default_mux_listeners(model)
    for file, line, alias, path in _imports(model):
        if path not in (_PPROF_IMPORT, "expvar"):
            continue
        mod = _module(model, file)
        mine = [f for m, f in listeners if m == mod]
        same = [f for f in mine if _dir(f.file) == _dir(file)]
        if not mine and mod not in unresolved and _module_has_listener(model, mod):
            continue                                       # every listener in the module has its own handler
        conf = _surely(same[0], model) if same else REVIEW
        if same:
            where = "and this package serves the default mux (a nil handler)"
        elif mine:
            where = "and another package of this module serves the default mux"
        elif mod in unresolved:
            where = ("and a server of this module is started with a handler the scanner cannot resolve (a variable, or "
                     "a server value built in another file), so it cannot tell whether the default mux is served")
        else:
            where = "and the scanner found no listener in this module, so it cannot tell whether the default mux is served"
        if path == _PPROF_IMPORT:
            out.append(watch.finding(
                "GO-CFG-003", "medium", "pprof endpoints are exposed",
                f"`net/http/pprof` is imported {where}. Importing it registers /debug/pprof/* on the default mux, "
                "which hands out heap and goroutine dumps and CPU profiles. Serve pprof on a loopback listener with "
                "its own mux." + _why(conf, "the listener is in another package or was not found"), _At(file, line), conf))
        else:
            out.append(watch.finding(
                "GO-CFG-003", "low", "expvar endpoint is exposed",
                f"`expvar` is imported {where}. It registers /debug/vars on the default mux, which lists command line "
                "arguments and memory statistics. Serve it on a loopback listener with its own mux."
                + _why(conf, "the listener is in another package or was not found"), _At(file, line), conf))
    for c in calls_for(model, "GO-CFG-003"):
        if c.name in _SERVE:
            continue
        conf = _surely(c, model)
        out.append(watch.finding(
            "GO-CFG-003", "medium", "pprof endpoints are exposed",
            f"`{c.name}` mounts the pprof handlers, which hand out heap and goroutine dumps and CPU profiles. Mount "
            "them only on a loopback listener or behind authentication." + _why(conf, "the call was matched by name only"),
            c, conf))
    return out


def _module_has_listener(model: GoModel, mod: str) -> bool:
    return any(_module(model, c.file) == mod and c.pkg == "net/http" and c.name in _SERVE for c in model.facts.calls)


# -- GO-CFG-004 plaintext listener --------------------------------------------------------------------------------------
_TLS_PROXY_WORDS = ("ingress", "tls:", "certificate", "traefik", "nginx")


def _tls_on_own_name(model: GoModel, lit: CompositeFact) -> bool:
    """True when the literal's own variable is the receiver of a ``ListenAndServeTLS`` call in its file."""
    return any(c.pkg == "net/http" and c.recv == "Server" and c.name == "ListenAndServeTLS" and c.file == lit.file
               and _receiver(model, c) == lit.var for c in model.facts.calls)


def _check_plaintext(model: GoModel) -> list[Finding]:
    if any(w in t.lower() for t in _repo_texts(model) for w in _TLS_PROXY_WORDS):
        return []
    tables = load_tables()
    triggers: set[str] = set()
    for c in model.facts.composites:                    # the cookie literals GO-SESS-001 already watches
        row = tables.watch_type(c.pkg, c.type_name)
        if row and c.type_name == "Cookie" and "GO-SESS-001" in row["rules"]:
            triggers.add(_module(model, c.file))
    for c in calls_for(model, "GO-CFG-004"):
        if c.name == "SetCookie":
            triggers.add(_module(model, c.file))
    for rf in model.facts.routes:
        if resolve(rf, model.facts, tables).state == "protected":
            triggers.add(_module(model, rf.file))
    out: list[Finding] = []

    def report(fact, v: Value | None, unmatched: bool = False) -> None:
        a = "public" if v is None else _addr(v)
        if a in ("loopback", "local") or _module(model, fact.file) not in triggers:
            return
        what = ("on all interfaces or a public address" if a == "public" else
                "on an address the scanner cannot read")
        if unmatched:                                   # no plain start is matched to this server by its own name
            out.append(watch.finding(
                "GO-CFG-004", "low", "Plain HTTP listener",
                f"A server literal that listens for plain HTTP {what} sits in a module that sets cookies or has routes "
                "behind authentication, but its start is not matched to this server: no start by its own variable name "
                "was found (start not matched to this server). It may be started another way. Check that it is not "
                "served in clear text. It is REVIEW because the start cannot be proven.", fact, REVIEW))
            return
        out.append(watch.finding(
            "GO-CFG-004", "medium", "Plain HTTP listener",
            f"The server listens for plain HTTP {what} in a module that sets cookies or has routes behind "
            "authentication, and no TLS-terminating proxy is mentioned in a Dockerfile, Makefile or yaml file at the "
            "repo root or in deploy/. Credentials and session cookies would travel in clear text. Use "
            "ListenAndServeTLS or put a TLS proxy in front. It is REVIEW because TLS may end elsewhere.", fact, REVIEW))

    for c in calls_for(model, "GO-CFG-004"):
        if c.pkg == "net/http" and c.recv is None and c.name == "ListenAndServe" and c.args:
            report(c, c.args[0])
    plain: dict[str, set[str | None]] = {}              # file -> receivers of a plain ListenAndServe (None: unread)
    mapped: dict[str, set[str]] = {}                    # module -> variables passed to a function that starts one
    unmapped: set[str] = set()                          # modules where a started parameter could not be followed
    for c in calls_for(model, "GO-CFG-004"):
        if not (c.pkg == "net/http" and c.recv == "Server" and c.name == "ListenAndServe"):
            continue
        recv = _receiver(model, c)
        fn = model.facts.functions.get(c.function) if c.function else None
        pos = _param_position(_func_header(model, fn), recv) if fn is not None and recv and not c.closure_line else None
        if pos is None:
            known = {x.var for x in model.facts.composites
                     if x.file == c.file and x.pkg == "net/http" and x.type_name == "Server" and x.var}
            plain.setdefault(c.file, set()).add(recv if recv in known and not c.closure_line else None)
            continue                                    # a receiver that is not a literal's variable: unread (None)
        mod = _module(model, c.file)
        plain.setdefault(c.file, set())
        sites = _call_sites(model, fn, pos)
        if not sites:
            unmapped.add(mod)
        for site in sites:
            arg = (site.arg or "").strip().lstrip("&").strip()
            if not re.fullmatch(r"[A-Za-z_]\w*", arg) or (
                    site.fn is not None and _param_position(_func_header(model, site.fn), arg) is not None):
                if arg and re.match(r"(?:\w+\.)?Server\s*\{|new\(|\w+\s*\(", arg):
                    continue                            # a literal or a constructor: its var is None, never skipped
                unmapped.add(mod)                       # a field, a parameter passed on, or nothing readable
            else:
                mapped.setdefault(mod, set()).add(arg)
    for g in _groups([c for c in model.facts.composites if c.pkg == "net/http" and c.type_name == "Server"
                      and (c.file in plain or _module(model, c.file) in mapped or _module(model, c.file) in unmapped)]):
        mod = _module(model, g.first.file)
        recvs = set(plain.get(g.first.file, ())) | mapped.get(mod, set())
        if mod in unmapped:
            recvs.add(None)
        unmatched = False
        if None not in recvs and g.first.var and g.first.var not in recvs:
            if g.first.origin != "literal" or _tls_on_own_name(model, g.first):
                continue                                # a field set elsewhere, or started by TLS on its own name
            unmatched = True                            # no plain start by its own name: REVIEW low
        if _is_param_group(model, g):
            kinds = _param_servers(model, g)
            if "zero" not in kinds and "unknown" not in kinds:
                continue                                # a field set on a server built by a literal: judged there
        got = g.fields.get("Addr")                      # no Addr: the server listens on all interfaces (":http")
        report(got[1] if got else g.first, got[0] if got else None, unmatched)
    return out


# -- GO-CFG-005 security headers ---------------------------------------------------------------------------------------
_HEADER_NAMES = ("content-security-policy", "x-frame-options")
_EXEC = {("Template", "Execute"), ("Template", "ExecuteTemplate"), ("Context", "HTML"), ("Ctx", "Render")}
_HEADER_SET = {("Header", "Set"), ("Header", "Add"), ("Context", "Header"), ("Ctx", "Set"), ("Ctx", "Append")}


def _check_headers(model: GoModel) -> list[Finding]:
    execs: dict[str, list[CallFact]] = {}
    hidden: set[str] = set()
    unknown: set[str] = set()
    for c in calls_for(model, "GO-CFG-005"):
        mod = _module(model, c.file)
        key = (c.recv, c.name)
        if key in _EXEC:
            execs.setdefault(mod, []).append(c)
        elif c.recv is None:
            hidden.add(mod)                                          # a security-header middleware
        elif key in _HEADER_SET:
            first = c.args[0] if c.args else None
            if first is not None and isinstance(first.const, str):
                if first.const.strip().lower() in _HEADER_NAMES:
                    hidden.add(mod)
            else:
                unknown.add(mod)
    out: list[Finding] = []
    for mod, es in execs.items():
        if mod in hidden:
            continue
        fact = sorted(es, key=lambda c: (c.file, c.line))[0]
        conf = REVIEW if mod in unknown else _surely(fact, model)
        reason = ("a header is set with a name the scanner cannot read" if mod in unknown
                  else "the template call was matched by name only")
        out.append(watch.finding(
            "GO-CFG-005", "low", "No security headers on an HTML app",
            "The module renders HTML templates and sets no `Content-Security-Policy` or `X-Frame-Options` header, and "
            "uses no security-header middleware (unrolled/secure, gin-contrib/secure, echo Secure, fiber helmet). "
            "Add a CSP and frame protection." + _why(conf, reason), fact, conf))
    return out


# -- GO-CFG-006 gRPC transport -----------------------------------------------------------------------------------------
_CREDS = re.compile(r"\bCreds\s*\(")
_GRPC_OPTION = re.compile(r"^grpc\.\w+\(")
_INSECURE = re.compile(r"WithInsecure\s*\(|insecure\.NewCredentials\s*\(")


def _creds_state(args: list[Value]) -> str:
    """``yes`` (a grpc.Creds option), ``unknown`` (an option the scanner cannot read) or ``no``."""
    state = "no"
    for a in args:
        t = a.text.strip()
        if _CREDS.search(t):
            if "insecure.NewCredentials" in t:
                continue                                   # grpc.Creds(insecure.NewCredentials()) is no credential
            return "yes"
        if t.endswith("...") or not _GRPC_OPTION.match(t):
            state = "unknown"
    return state


def _check_grpc(model: GoModel) -> list[Finding]:
    out: list[Finding] = []
    calls = calls_for(model, "GO-CFG-006")
    listens: dict[str, list[CallFact]] = {}
    for c in calls:
        if c.pkg == "net" and c.name == "Listen":
            net = c.args[0].const if c.args else None
            if net is None or (isinstance(net, str) and net.startswith("tcp")):
                listens.setdefault(_module(model, c.file), []).append(c)
    for c in calls:
        if not (_is(c.pkg, GRPC) and c.recv is None):
            continue
        if c.name == "NewServer":
            creds = _creds_state(c.args)
            if creds == "yes":
                continue
            ls = listens.get(_module(model, c.file), [])
            kinds = [(l, _addr(l.args[1]) if len(l.args) > 1 else "unknown") for l in ls]
            public = [l for l, k in kinds if k == "public"]
            if not public and kinds and all(k in ("loopback", "local") for _, k in kinds):
                continue
            if public and creds == "no":
                conf = _both(watch.confidence(public[0], public[0].args[1], degraded=_degraded(model)),
                             _surely(c, model))
            else:
                conf = REVIEW
            why = ("the options include a value the scanner cannot read, which may add `grpc.Creds`"
                   if creds == "unknown" else "no listener on a constant address was found in this module")
            where = ("on a non-loopback address" if public else "on an address the scanner could not determine")
            out.append(watch.finding(
                "GO-CFG-006", "medium", "gRPC server without transport credentials",
                f"`grpc.NewServer` is created without a `grpc.Creds` option and the module serves {where}. Traffic "
                "and any tokens in it are sent in clear text. Pass `grpc.Creds(credentials.NewTLS(...))` or serve on "
                "loopback behind a TLS proxy." + _why(conf, why), c, conf))
        elif c.name in ("Dial", "DialContext", "NewClient"):
            insecure = any(_INSECURE.search(a.text) for a in c.args)
            spread = any(a.text.strip().endswith("...") for a in c.args)
            seen = any(re.search(r"\bWith(?:Transport)?Credentials\b", a.text) for a in c.args)
            if not insecure and not (spread and not seen):
                continue
            idx = 1 if c.name == "DialContext" else 0
            if len(c.args) <= idx:
                continue
            target = c.args[idx]
            a = _addr(target)
            if a in ("loopback", "local"):
                continue
            conf = (_both(watch.confidence(c, target, degraded=_degraded(model)), _surely(c, model))
                    if a == "public" else REVIEW)
            if not insecure:
                conf = REVIEW
            where = "a non-loopback target" if a == "public" else "a target the scanner cannot read"
            what = ("insecure transport credentials" if insecure else
                    "an option list passed as `opts...` in which no credential option is visible")
            reason = ("the target or the call is not resolved" if insecure
                      else "the spread options may add `grpc.WithInsecure` or may carry the credentials")
            out.append(watch.finding(
                "GO-CFG-006", "medium", "gRPC client without transport security",
                f"The client dials {where} with {what}. Traffic and any tokens in it may be sent in clear text. Use "
                "`credentials.NewTLS(...)`." + _why(conf, reason), c, conf))
    return out


def _receiver(model: GoModel, c: CallFact) -> str | None:
    """The variable a method call is made on (``srv`` in ``srv.Serve(l)``), read from the call's source line.
    None when the line cannot be read or the receiver is not a plain name (``s.srv.Serve(l)``)."""
    text = _read(model.root / c.file)
    lines = text.splitlines() if text is not None else []
    if not 0 < c.line <= len(lines):
        return None
    m = re.search(rf"(?<![\w.])(\w+)\.{re.escape(c.name)}\s*\(", lines[c.line - 1])
    return m.group(1) if m else None


def _param_names(header: str) -> set[str]:
    """Names of the receiver and the parameters in a ``func`` header (the text up to the body's ``{``)."""
    names: set[str] = set()
    for m in re.finditer(r"\(([^()]*)\)", header):
        for piece in m.group(1).split(","):
            words = piece.split()
            if words and re.fullmatch(r"[A-Za-z_]\w*", words[0]):
                names.add(words[0])
    return names


def _is_param_group(model: GoModel, g: "_Group") -> bool:
    """True when a group is only field assignments (no literal) on a server that is a parameter or the receiver of
    its function (or of the closure around it), or a field of one: the server was built by the caller."""
    if any(f.origin != "assign" for f in g.facts) or not g.first.var:
        return False
    root = g.first.var.split(".")[0]
    fn = model.facts.functions.get(g.first.function) if g.first.function else None
    headers: list[str] = []
    if fn is not None:
        headers.append(fn.body.split("{")[0] if fn.body else "")
        text = _go_text(model, fn.file).splitlines()
        if 0 < fn.start_line <= len(text):
            headers.append(text[fn.start_line - 1].split("{")[0])
    if g.first.closure_line:
        text = _go_text(model, g.first.file).splitlines()
        if 0 < g.first.closure_line <= len(text):
            headers.append(text[g.first.closure_line - 1])
    return any(root in _param_names(h) for h in headers if h.lstrip().startswith("func") or "func(" in h)


def _split_args(text: str, i: int) -> list[str] | None:
    """The top-level, comma-separated arguments of the call whose ``(`` is just before index ``i`` in ``text``;
    None when the call is not closed."""
    depth, quote, start, out = 1, None, i, []
    while i < len(text):
        ch = text[i]
        if quote is not None:
            if ch == "\\" and quote != "`":
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                last = text[start:i].strip()
                if last:
                    out.append(last)
                return out
        elif ch == "," and depth == 1:
            out.append(text[start:i].strip())
            start = i + 1
        i += 1
    return None


def _func_header(model: GoModel, fn) -> str:
    head = fn.body.split("{")[0] if fn.body else ""
    if not head.lstrip().startswith("func"):
        lines = _go_text(model, fn.file).splitlines()
        head = lines[fn.start_line - 1].split("{")[0] if 0 < fn.start_line <= len(lines) else ""
    return head


def _param_position(head: str, name: str) -> int | None:
    """Index of the parameter ``name`` in a ``func`` header (the receiver is not a parameter); None when absent."""
    m = re.match(r"\s*func\s*(?:\([^()]*\)\s*)?\w+\s*(?:\[[^\]]*\]\s*)?\(", head)
    if m is None:
        return None
    pieces = _split_args(head, m.end())
    for i, piece in enumerate(pieces or []):
        words = piece.split()
        if words and words[0] == name:
            return i
    return None


@dataclass
class _Site:
    file: str
    line: int
    arg: str | None                                  # None: the call has too few arguments to reach the parameter
    fn: object | None                                # the function the call is in


def _enclosing_fn(model: GoModel, file: str, line: int):
    best = None
    for f in model.facts.functions.values():
        if f.file == file and f.start_line <= line <= f.end_line and (best is None or f.start_line > best.start_line):
            best = f
    return best


def _call_sites(model: GoModel, fn, pos: int) -> list[_Site]:
    """Every call of ``fn`` in the Go files of its module, with the argument at position ``pos``."""
    mod = _module(model, fn.file)
    files = {f.file for f in model.facts.functions.values()} | {c.file for c in model.facts.composites}
    pat = re.compile((r"\.%s\s*\(" if fn.receiver else r"(?<![\w.])%s\s*\(") % re.escape(fn.name))
    out: list[_Site] = []
    for file in sorted(files):
        if _module(model, file) != mod or file.endswith("_test.go"):
            continue
        text = _go_text(model, file)
        for m in pat.finditer(text):
            before = text[text.rfind("\n", 0, m.start()) + 1:m.start()]
            if before.lstrip().startswith("//") or re.search(r"\bfunc\s*(?:\([^()]*\)\s*)?$", before):
                continue                                  # a comment or the declaration itself
            args = _split_args(text, m.end())
            line = text.count("\n", 0, m.start()) + 1
            out.append(_Site(file, line, args[pos] if args is not None and pos < len(args) else None,
                             _enclosing_fn(model, file, line)))
    return out


_ZERO_NEW = r"\b%s\s*:?=\s*new\(\s*(?:\w+\.)?Server\s*\)"
_ZERO_VAR = r"\bvar\s+%s\s+(?:\w+\.)?Server\b(?!\s*=)"
_SERVER_LITERALS = lambda model: [c for c in model.facts.composites                       # noqa: E731
                                  if c.pkg == "net/http" and c.type_name == "Server" and c.origin == "literal"]


def _server_groups(model: GoModel) -> list["_Group"]:
    if "cfg_server_groups" not in model.cache:
        model.cache["cfg_server_groups"] = _groups(
            [c for c in model.facts.composites if c.pkg == "net/http" and c.type_name == "Server"])
    return model.cache["cfg_server_groups"]


def _judge_literals(model: GoModel, lits: list[CompositeFact]) -> str:
    groups = [g for g in _server_groups(model) if any(f in lits for f in g.facts)]
    if not lits or not groups:
        return "unknown"
    safe = all(any(s == "set" for _, s, _, _ in _timeouts(g, ("ReadHeaderTimeout", "ReadTimeout"))) for g in groups)
    return "safe" if safe else "literal"


def _zero_bound(text: str, name: str) -> bool:
    return bool(re.search(_ZERO_NEW % re.escape(name), text) or re.search(_ZERO_VAR % re.escape(name), text))


def _site_kind(model: GoModel, site: _Site) -> str:
    """How the server a call passes is built: ``safe`` (a literal that sets a read timeout), ``literal`` (a literal
    that does not: it is judged on its own), ``zero`` (``new(http.Server)`` or a zero-value variable) or ``unknown``."""
    arg = (site.arg or "").strip().lstrip("&").strip()
    if not arg:
        return "unknown"
    mod = _module(model, site.file)
    if re.fullmatch(r"new\(\s*(?:\w+\.)?Server\s*\)", arg):
        return "zero"
    if re.fullmatch(r"[A-Za-z_]\w*", arg):
        if site.fn is not None and _param_position(_func_header(model, site.fn), arg) is not None:
            return "unknown"                              # passed on from the caller's own parameter
        fn_id = site.fn.id if site.fn is not None else None
        lits = [c for c in _SERVER_LITERALS(model) if c.var == arg and c.line <= site.line and
                ((c.file == site.file and c.function == fn_id) or (c.function is None and _module(model, c.file) == mod))]
        lo = site.fn.start_line if site.fn is not None else 1
        if lits:
            last = max(lits, key=lambda c: c.line)
            after = "\n".join(_go_text(model, site.file).splitlines()[last.line:site.line])
            if _zero_bound(after, arg):
                return "zero"                             # a zero value bound after the literal (nested block, reassigned)
            return _judge_literals(model, [last])
        body = "\n".join(_go_text(model, site.file).splitlines()[max(lo - 1, 0):site.line])
        if _zero_bound(body, arg):
            return "zero"
        return "unknown"
    if re.match(r"(?:\w+\.)?Server\s*\{", arg):
        lits = [c for c in _SERVER_LITERALS(model) if c.file == site.file and c.var is None
                and site.line <= c.line <= site.line + (site.arg or "").count("\n") + 1]
        return _judge_literals(model, lits)
    m = re.match(r"(\w+)\s*\(", arg)
    if m:
        ctor = [f for f in model.facts.functions.values()
                if f.name == m.group(1) and f.receiver is None and _module(model, f.file) == mod]
        if len(ctor) == 1:
            return _judge_literals(model, [c for c in _SERVER_LITERALS(model) if c.function == ctor[0].id])
    return "unknown"


def _param_servers(model: GoModel, g: "_Group") -> list[str]:
    """The kind of construction (see ``_site_kind``) at each call site of the function whose parameter this group's
    field assignments are made on; ``["unknown"]`` when the function, the parameter or any call cannot be found."""
    fn = model.facts.functions.get(g.first.function) if g.first.function else None
    root = g.first.var.split(".")[0] if g.first.var else ""
    if fn is None or g.first.closure_line or not root or root == fn.receiver:
        return ["unknown"]
    pos = _param_position(_func_header(model, fn), root)
    if pos is None:
        return ["unknown"]
    return [_site_kind(model, s) for s in _call_sites(model, fn, pos)] or ["unknown"]


# -- GO-RES-001 server timeouts ---------------------------------------------------------------------------------------
_NONZERO_DURATION = re.compile(r"^(?:[1-9][\d_]*\s*\*\s*)?(?:time\.\w+)(?:\s*\*\s*[1-9][\d_]*)?$|^[1-9][\d_]*\s*\*\s*time\.\w+$")


def _timeout_state(v: Value | None) -> str:
    """``absent``, ``zero``, ``set`` or ``unknown`` for a timeout field value."""
    if v is None:
        return "absent"
    if v.kind == "nil":
        return "zero"
    n = _num(v)
    if n is not None:
        return "zero" if n == 0 else "set"
    if v.kind != "const" and _NONZERO_DURATION.match(v.text.strip()):
        return "set"
    return "unknown"


def _timeouts(g: _Group, names: tuple[str, ...]) -> list[tuple[str, str, CompositeFact | None, Value | None]]:
    out = []
    for n in names:
        got = g.fields.get(n)
        out.append((n, _timeout_state(got[0] if got else None), got[1] if got else None, got[0] if got else None))
    return out


def _check_server_timeouts(model: GoModel) -> list[Finding]:
    degraded = _degraded(model)
    out: list[Finding] = []
    cs = composites_for(model, "GO-RES-001")
    for g in _groups([c for c in cs if c.pkg == "net/http" and c.type_name == "Server"]):
        ts = _timeouts(g, ("ReadHeaderTimeout", "ReadTimeout"))
        if any(s == "set" for _, s, _, _ in ts):
            continue
        severity = "medium"
        if any(s == "unknown" for _, s, _, _ in ts):
            unk = next(t for t in ts if t[1] == "unknown")
            conf, fact, severity = REVIEW, unk[2], "low"
            why = "the timeout comes from configuration, so check that its default is non-zero"
        elif _is_param_group(model, g) and not any(s == "zero" for _, s, _, _ in ts):
            kinds = _param_servers(model, g)
            if "zero" not in kinds and "unknown" not in kinds and not all(k == "safe" for k in kinds):
                continue                                # built by a literal in each caller: judged there
            if "zero" in kinds:
                conf, fact = _surely(g.first, model), g.first
                why = "the server was built as a zero value by a caller, which the scanner read from the source"
            elif "unknown" in kinds:
                conf, fact, severity = REVIEW, g.first, "low"
                why = "the server is a parameter and the scanner found no call that builds it"
            else:
                conf, fact, severity = REVIEW, g.first, "low"
                why = ("the callers appear to set timeouts, but the scanner cannot prove the server passed in is "
                       "that one")
        else:
            zeros = [t for t in ts if t[1] == "zero"]
            if zeros:
                fact = sorted((t[2] for t in zeros), key=lambda f: f.line)[-1]
                conf = watch.confidence(fact, *[t[3] for t in zeros], degraded=degraded)
                why = "the zero is not a constant written at that spot, or the type checker did not resolve it"
            else:
                fact = g.first
                conf = _surely(fact, model)
                why = "the server literal was matched by name only"
        out.append(watch.finding(
            "GO-RES-001", severity, "HTTP server without read timeouts",
            "The `http.Server` sets neither `ReadHeaderTimeout` nor `ReadTimeout` (or sets them to zero). A client that "
            "opens a connection and sends headers slowly keeps it open forever (slowloris). Set `ReadHeaderTimeout`."
            + _why(conf, why), fact, conf))
    for g in _groups([c for c in cs if _is(c.pkg, FIBER) and c.type_name == "Config"]):
        t = _timeouts(g, ("ReadTimeout",))[0]
        if t[1] == "set":
            continue
        out.append(watch.finding(
            "GO-RES-001", "low", "fiber server without a read timeout",
            "The fiber `Config` sets no `ReadTimeout` (or sets it to zero), so a slow client keeps a connection open "
            "forever. Set `ReadTimeout`. It is REVIEW because fiber's default depends on its version and the config "
            "may be completed elsewhere.", t[2] or g.first, REVIEW))
    fiber_configs = {c.file for c in cs if _is(c.pkg, FIBER) and c.type_name == "Config"}
    for c in calls_for(model, "GO-RES-001"):
        if _is(c.pkg, FIBER) and c.recv is None and c.name == "New":
            if c.args and (c.args[0].kind == "composite" or c.file in fiber_configs):
                continue
            out.append(watch.finding(
                "GO-RES-001", "low", "fiber server without a read timeout",
                "`fiber.New` is called with no `Config` that sets `ReadTimeout`, so a slow client keeps a connection "
                "open forever. Set `ReadTimeout`. It is REVIEW because the config may be built elsewhere.", c, REVIEW))
        elif c.pkg == "net/http" and c.recv is None and c.name in ("ListenAndServe", "ListenAndServeTLS"):
            conf = _surely(c, model)
            out.append(watch.finding(
                "GO-RES-001", "medium", "HTTP server without read timeouts",
                f"`http.{c.name}` starts a server that cannot have timeouts. A slow client keeps a connection open "
                "forever (slowloris). Build an `http.Server` with `ReadHeaderTimeout` and call its method."
                + _why(conf, "the call was matched by name only"), c, conf))
    built: dict[str, set[str]] = {}
    for c in model.facts.composites:
        if c.pkg == "net/http" and c.type_name == "Server" and c.var:
            built.setdefault(c.file, set()).add(c.var)
    for c in sorted(model.facts.calls, key=lambda c: (c.file, c.line)):
        if c.pkg == "net/http" and c.recv == "Server" and c.name in _SERVE and \
                _receiver(model, c) not in built.get(c.file, set()):
            out.append(watch.finding(
                "GO-RES-001", "medium", "HTTP server started, timeouts not visible",
                f"`Server.{c.name}` starts a server whose `http.Server` value is not built in this file (a zero value, "
                "`new(http.Server)`, or a literal in another file), so the scanner cannot see whether it sets "
                "`ReadHeaderTimeout` or `ReadTimeout`. Set `ReadHeaderTimeout`. It is REVIEW because the server's "
                "fields are not visible.", c, REVIEW))
    return out


# -- GO-RES-003 outbound HTTP timeouts --------------------------------------------------------------------------------
def _code_part(raw: str) -> str:
    """The line up to a ``//`` comment. A ``//`` inside an interpreted string, a raw string or a rune literal is code."""
    quote = None
    i = 0
    while i < len(raw):
        ch = raw[i]
        if quote is None:
            if raw.startswith("//", i):
                return raw[:i]
            if ch in "\"'`":
                quote = ch
        elif ch == "\\" and quote != "`":
            i += 1                                    # skip the escaped character
        elif ch == quote:
            quote = None
        i += 1
    return raw


def _default_client_lines(model: GoModel) -> set[tuple[str, int]]:
    """(file, line) of every ``http.DefaultClient`` in a non-test file that imports net/http. The facts carry no
    receiver for it, so it is found in the source text."""
    if "cfg_default_client" in model.cache:
        return model.cache["cfg_default_client"]
    out: set[tuple[str, int]] = set()
    for p in iter_go_files(model.root):
        if p.name.endswith("_test.go"):
            continue
        text = _read(p)
        if text is None or "DefaultClient" not in text:
            continue
        alias = next((a or "http" for _, a, path in _file_imports(text) if path == "net/http" and a not in ("_", ".")),
                     None)
        if alias is None:
            continue
        pat = re.compile(rf"\b{re.escape(alias)}\.DefaultClient\b")
        rel = p.relative_to(model.root).as_posix()
        for i, raw in enumerate(text.splitlines(), 1):
            if pat.search(_code_part(raw)):
                out.add((rel, i))
    model.cache["cfg_default_client"] = out
    return out


def _check_client_timeouts(model: GoModel) -> list[Finding]:
    degraded = _degraded(model)
    out: list[Finding] = []
    safe_modules: set[str] = set()
    for g in _groups([c for c in composites_for(model, "GO-RES-003") if c.pkg == "net/http" and c.type_name == "Client"]):
        t = _timeouts(g, ("Timeout",))[0]
        if t[1] == "set":
            safe_modules.add(_module(model, g.first.file))
            continue
        if t[1] == "unknown":
            safe_modules.add(_module(model, g.first.file))   # the client is reported here; its calls need no second one
            conf, fact = REVIEW, t[2]
            why = "the timeout comes from configuration, so check that its default is non-zero"
        elif t[1] == "zero":
            fact = t[2]
            conf = watch.confidence(fact, t[3], degraded=degraded)
            why = "the zero is not a constant written at that spot, or the type checker did not resolve it"
        else:
            fact, conf, why = g.first, _surely(g.first, model), "the client literal was matched by name only"
        out.append(watch.finding(
            "GO-RES-003", "low", "HTTP client without a timeout",
            "The `http.Client` has no `Timeout` (or it is zero), so a stalled server holds the request and its "
            "goroutine forever. Set `Timeout`." + _why(conf, why), fact, conf))
    default_lines = _default_client_lines(model)
    for file, line in sorted(default_lines):
        out.append(watch.finding(
            "GO-RES-003", "low", "HTTP request with http.DefaultClient",
            "`http.DefaultClient` is used, and it has no timeout, so a stalled server holds the request and its "
            "goroutine forever. Use a client with `Timeout`. It is REVIEW because the use was found in the source "
            "text only.", _At(file, line), REVIEW))
    for c in calls_for(model, "GO-RES-003"):
        if c.pkg != "net/http":
            continue
        if (c.file, c.line) in default_lines:
            continue                                       # already reported as a DefaultClient use
        if c.recv is None:
            conf = _surely(c, model)
            out.append(watch.finding(
                "GO-RES-003", "low", "HTTP request without a timeout",
                f"`http.{c.name}` uses `http.DefaultClient`, which has no timeout, so a stalled server holds the "
                "request forever. Use a client with `Timeout`." + _why(conf, "the call was matched by name only"), c, conf))
        elif c.recv == "Client" and _module(model, c.file) not in safe_modules:
            out.append(watch.finding(
                "GO-RES-003", "low", "HTTP client call, no client with a timeout in this module",
                f"`Client.{c.name}` is called and no `http.Client` with a `Timeout` is built in this module, so the "
                "client may be `http.DefaultClient`, which has no timeout. It is REVIEW because the receiver is not "
                "visible in the facts.", c, REVIEW))
    return out


# -- entry point -----------------------------------------------------------------------------------------------------
def check_project(model: GoModel) -> list[Finding]:
    out: list[Finding] = []
    for check in (_check_gin_mode, _check_echo_debug, _check_cors, _check_pprof, _check_plaintext, _check_headers,
                  _check_grpc, _check_server_timeouts, _check_client_timeouts):
        out += check(model)
    return out
