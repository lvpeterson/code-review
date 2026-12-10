"""ORDS (Oracle REST Data Services) routes and project-wide facts.

An ORDS install script defines REST services inside the database: a module (a base path), templates
(URI patterns) and handlers (an HTTP method plus the SQL or PL/SQL that runs), and privileges that
protect them. Each handler (and each `define_service`, which is module, template and handler in one
call) becomes one `Route` here, so the report lists the REST surface of the schema and the web checks
see it as an API (`meta["api_surface"]`).

Privileges are project-wide: a privilege defined in one file protects a route defined in another, so
`build_ords_facts` reads every ORDS file first. A privilege whose name, patterns or module list cannot be
read is `unknown`: nothing is guessed, and `OrdsFacts.any_unknown` tells the checks that a route may be
protected by something this scanner could not see.

Nothing is dropped silently: an unreadable route part becomes `<dynamic>`, a handler whose module is
defined nowhere gets `<unknown module>`, and each case adds a scan note.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from checks.sqlcode import engine as _engine
from checks.sqlcode import ords as _ords
from checks.sqlcode import plsql_rules
from checks.sqlcode.dialect import PLSQL, classify_project
from checks.sqlcode.files import read_sql_text
from checks.sqlcode.ords import OrdsCall, OrdsValue, parse_ords
from core.base import BaseFrameworkAnalyzer
from core.models import Finding, Route, ScanResult
from core.owasp_web import owasp_for
from core.registry import register
from languages.sql.adapter import hit_to_finding

DYNAMIC = "<dynamic>"
UNKNOWN_MODULE = "<unknown module>"
_SNIPPET_MAX = 2000

_DYNAMIC_VALUE = OrdsValue(None, True, None)


@dataclass
class Privilege:
    name: str
    patterns: list[str] = field(default_factory=list)
    modules: list[str] = field(default_factory=list)
    unknown: bool = False          # the name, a pattern or the module list could not be read
    file: str = ""                 # where it is defined (absolute path as given), for notes
    line: int = 0
    mapping: bool = False          # a CREATE_PRIVILEGE_MAPPING (one pattern added to a privilege by name)


@dataclass
class OrdsFacts:
    modules: dict[str, OrdsValue] = field(default_factory=dict)   # module name (lower case) -> base path
    privileges: list[Privilege] = field(default_factory=list)
    any_unknown: bool = False      # some privilege (or file) could not be read: a route may be protected
    dynamic_modules: bool = False  # a module is defined under a name that is not a literal
    unreadable: list[str] = field(default_factory=list)


# -- Arguments of a call, read again from its own text -----------------------------------------------
# The parser keeps only the scalar value of an argument. A privilege's patterns and modules are arrays
# (`owa.vc_arr('/hr/*', ...)`), so those are read here from the call text.
_CALL_OPEN = re.compile(r"(?<![\w$#])ORDS(?:_SERVICES)?\s*\.\s*([A-Za-z_]\w*)\s*\(", re.IGNORECASE)
_ARRAY_CTOR = re.compile(
    r"(?:[A-Za-z_]\w*\s*\.\s*)?(?:owa\s*\.\s*vc_arr|odcivarchar2list|apex_t_varchar2)\s*\(", re.IGNORECASE)
_NULLISH = re.compile(r"NULL", re.IGNORECASE)


def _pieces(masked: str, lits: dict, text: str, open_p: int, body_end: int, order: "tuple[str, ...] | str"):
    """{parameter: (a, b)} for the arguments of one call, by name or position (same rules as the parser)."""
    out: dict[str, tuple[int, int]] = {}
    index = 0
    spans = _ords._split_args(masked, open_p + 1, body_end, text)
    if isinstance(order, str):                  # a procedure name: its order depends on the argument count
        named = sum(1 for a, b in spans if _ords._NAMED.match(masked, a, b))
        order = _ords.positional_order(order, len(spans) - named, named > 0)
    for a, b in spans:
        nm = _ords._NAMED.match(masked, a, b)
        if nm:
            key = nm.group(1).lower()
            if key.startswith("p_"):
                key = key[2:]
            va = nm.end()
            while va < b and masked[va].isspace():
                va += 1
            out[key] = (va, b)
        else:
            if index < len(order):
                out[order[index]] = (a, b)
            index += 1
    return out


def _array(masked: str, lits: dict, text: str, a: int, b: int) -> tuple[list[str], bool]:
    """(strings, unknown) of one array argument: owa.vc_arr('a', 'b') or one string or NULL. Anything
    else, or any element that is not a plain string, is unknown (never read as empty)."""
    if a >= b:
        return [], True
    raw = masked[a:b]
    if _NULLISH.fullmatch(raw):
        return [], False
    m = _ARRAY_CTOR.match(masked, a, b)
    if m is None:
        v = _ords._value(masked, lits, a, b)
        if v.dynamic or v.text is None or v.span is None:
            return [], True
        return [v.text], False
    inner_b = b
    while inner_b > m.end() and masked[inner_b - 1].isspace():
        inner_b -= 1
    if inner_b <= m.end() or masked[inner_b - 1] != ")":
        return [], True
    values: list[str] = []
    unknown = False
    for x, y in _ords._split_args(masked, m.end(), inner_b - 1, text):
        v = _ords._value(masked, lits, x, y)
        if v.dynamic or v.text is None or v.span is None:
            unknown = True
        else:
            values.append(v.text)
    return values, unknown


def _privilege_from_call(call: OrdsCall, file: str) -> Privilege:
    name_v = call.args.get("privilege_name")
    name = name_v.text if name_v is not None and not name_v.dynamic and name_v.text else None
    unknown = name is None
    patterns: list[str] = []
    modules: list[str] = []
    masked, lits = _ords._lex(call.text)
    m = _CALL_OPEN.search(masked)
    if m is None:
        unknown = True
    else:
        pairs = _ords._paren_map(masked)
        open_p = m.end() - 1
        end = pairs.get(open_p, len(masked))
        pieces = _pieces(masked, lits, call.text, open_p, end, "define_privilege")
        if _ords.AMBIGUOUS in pieces or _ords.AMBIGUOUS in call.args:
            unknown = True                       # 3 or 4 positional arguments: modules or label, not known
        for key, sink in (("patterns", patterns), ("modules", modules)):
            if key in pieces:
                vals, unk = _array(masked, lits, call.text, *pieces[key])
                sink.extend(vals)
                unknown = unknown or unk
            elif key in call.args:               # the parser saw it, this pass did not: never absent
                unknown = True
        if open_p not in pairs:
            unknown = True                       # an unclosed call: the lists may be cut short
    return Privilege(name or DYNAMIC, patterns, modules, unknown, file, call.line)


def _mappings(text: str, file: str) -> list[Privilege]:
    """ORDS.CREATE_PRIVILEGE_MAPPING(privilege_name, pattern): one pattern added to a privilege.
    The parser does not read this procedure, so it is read here."""
    if "privilege_mapping" not in text.lower():
        return []
    masked, lits = _ords._lex(text)
    pairs = _ords._paren_map(masked)
    nl = [i for i, ch in enumerate(text) if ch == "\n"]
    out: list[Privilege] = []
    for m in _CALL_OPEN.finditer(masked):
        if m.group(1).lower() != "create_privilege_mapping":
            continue
        open_p = m.end() - 1
        end = pairs.get(open_p, len(masked))
        pieces = _pieces(masked, lits, text, open_p, end, ("privilege_name", "pattern"))
        line = sum(1 for i in nl if i < m.start()) + 1
        name_v = _ords._value(masked, lits, *pieces["privilege_name"]) if "privilege_name" in pieces else _DYNAMIC_VALUE
        pat_v = _ords._value(masked, lits, *pieces["pattern"]) if "pattern" in pieces else _DYNAMIC_VALUE
        name = name_v.text if not name_v.dynamic and name_v.text and name_v.span else None
        pat = pat_v.text if not pat_v.dynamic and pat_v.text is not None and pat_v.span else None
        out.append(Privilege(name or DYNAMIC, [pat] if pat is not None else [], [],
                             name is None or pat is None or open_p not in pairs, file, line, True))
    return out


def _literal(v: OrdsValue | None) -> str | None:
    return v.text if v is not None and not v.dynamic and v.text is not None else None


def build_ords_facts(paths: list[Path]) -> OrdsFacts:
    """The modules and privileges of every ORDS file of the project. A file that cannot be read is
    listed in `unreadable` and sets `any_unknown` (it may hold a privilege)."""
    facts = OrdsFacts()
    for path in paths:
        try:
            parsed = parse_ords(path)
            text = "\n".join(read_sql_text(path).splitlines())
        except OSError:
            facts.unreadable.append(str(path))
            facts.any_unknown = True
            continue
        for call in parsed.modules() + parsed.services():
            name = _literal(call.args.get("module_name"))
            base = call.args.get("base_path")
            base = base if base is not None else _DYNAMIC_VALUE
            if name is None:
                facts.dynamic_modules = True
                continue
            key = name.lower()
            old = facts.modules.get(key)
            if old is not None and (old.dynamic or base.dynamic or old.text != base.text):
                base = _DYNAMIC_VALUE            # defined twice with different paths: never guess
            facts.modules[key] = base
        for call in parsed.privileges():
            facts.privileges.append(_privilege_from_call(call, str(path)))
        facts.privileges.extend(_mappings(text, str(path)))
    if facts.dynamic_modules or any(p.unknown for p in facts.privileges):
        facts.any_unknown = True
    return facts


# -- Coverage -----------------------------------------------------------------------------------------
@lru_cache(maxsize=1024)
def _pattern_re(pattern: str) -> re.Pattern:
    return re.compile(".*".join(re.escape(p) for p in pattern.split("*")), re.DOTALL)


def _norm_pattern(p: str) -> str:
    """The pattern with a leading `/` (ORDS reads `a/b` as `/a/b`). A trailing `/` is kept: it is part of the
    path."""
    if not p.startswith(("/", "*")):
        p = "/" + p
    return p


def _slash_variants(s: str) -> set[str]:
    stripped = s.rstrip("/") or "/"
    return {s, stripped, stripped.rstrip("/") + "/"}


def coverage(priv: Privilege, route_path: str, module: str | None) -> str | None:
    """How the privilege covers the route: "exact" (its module list holds the route's module, or a pattern
    matches the route path as written: `*` stands for any characters, case-sensitive like ORDS), "slash" (a
    pattern matches only after a trailing `/` is added or removed on the route or the pattern side: ORDS may
    not treat those as one path, so this is not coverage), or None. An unknown privilege is never said to
    cover: see OrdsFacts.any_unknown. A pattern is not matched against a path with a `<dynamic>` or
    `<unknown module>` part (its real value is not known)."""
    if priv.unknown:
        return None
    if module is not None and module in priv.modules:
        return "exact"
    if DYNAMIC in route_path or UNKNOWN_MODULE in route_path:
        return None
    slash = False
    routes_ = _slash_variants(route_path)
    for pat in priv.patterns:
        norm = _norm_pattern(pat)
        if _pattern_re(norm).fullmatch(route_path):
            return "exact"
        if not slash:
            slash = any(_pattern_re(v).fullmatch(r) for v in _slash_variants(norm) for r in routes_)
    return "slash" if slash else None


def covers(priv: Privilege, route_path: str, module: str | None) -> bool:
    """True when the privilege is known to protect the route (an exact coverage, see `coverage`)."""
    return coverage(priv, route_path, module) == "exact"


# -- Routes -------------------------------------------------------------------------------------------
def _join(base: str, pattern: str) -> str:
    """Base path and template pattern with exactly one `/` between them."""
    if base not in (DYNAMIC, UNKNOWN_MODULE) and not base.startswith("/"):
        base = "/" + base
    return base.rstrip("/") + "/" + pattern.lstrip("/")


def handler_calls(path: Path) -> list[OrdsCall]:
    """The `define_handler` and `define_service` calls of the file, in line order (one Route each)."""
    parsed = parse_ords(path)
    return sorted(parsed.handlers() + parsed.services(), key=lambda c: c.line)


def routes(path: Path, root: Path, facts: OrdsFacts) -> list[Route]:
    """One Route per `define_handler` and per `define_service` of the file. Raises OSError when the file
    cannot be read."""
    rel = str(Path(path).relative_to(root))
    calls = handler_calls(path)
    out: list[Route] = []
    for call in calls:
        module = _literal(call.args.get("module_name"))
        pattern = _literal(call.args.get("pattern"))
        method = _literal(call.args.get("method"))
        is_service = call.proc == "define_service"
        unknown_module = False
        if is_service:
            base_text = _literal(call.args.get("base_path"))
        elif module is None:
            base_text = None
        else:
            known = facts.modules.get(module.lower())
            if known is None:
                if facts.dynamic_modules:
                    base_text = None                       # defined under a name not read: unknown, not absent
                else:
                    base_text, unknown_module = UNKNOWN_MODULE, True
            else:
                base_text = _literal(known)
        dyn_path = base_text is None or pattern is None
        base = DYNAMIC if base_text is None else base_text
        route_path = _join(base, DYNAMIC if pattern is None else pattern)
        src_v = call.args.get("source")
        dyn_source = src_v is not None and src_v.dynamic
        st = _literal(call.args.get("source_type"))
        dynamic = dyn_path or method is None or unknown_module or dyn_source or module is None
        covering: list[str] = []
        slash_only: list[str] = []
        for priv in facts.privileges:
            kind = coverage(priv, route_path, module)
            if kind == "exact" and priv.name not in covering:
                covering.append(priv.name)
            elif kind == "slash" and priv.name not in slash_only:
                slash_only.append(priv.name)
        slash_only = [n for n in slash_only if n not in covering]
        out.append(Route(
            path=route_path,
            methods=[method.upper() if method is not None else DYNAMIC],
            handler_name=f"{module if module is not None else DYNAMIC}/{pattern if pattern is not None else DYNAMIC}",
            file=rel,
            line=call.line,
            auth_decorators=covering,
            raw_snippet=call.text[:_SNIPPET_MAX],
            meta={"api_surface": True, "ords_source_type": st, "dynamic": dynamic,
                  "dynamic_path": dyn_path or unknown_module or module is None,
                  "unknown_module": unknown_module, "ords_service": is_service,
                  "slash_only_privileges": slash_only},
        ))
    return out


# -- Embedded source ----------------------------------------------------------------------------------
_BLOCK_START = re.compile(r"\s*(?:begin|declare|<<)", re.IGNORECASE)


def _is_plsql_block(call: OrdsCall, source: str) -> bool:
    """A source is a PL/SQL block when its source type says so; with no readable source type, when it
    starts like a block."""
    st = _literal(call.args.get("source_type"))
    if st is not None and st.strip():
        return "plsql" in st.lower()
    return _BLOCK_START.match(source) is not None


def embedded_hits(path: Path, call: OrdsCall) -> tuple[list[_engine.SqlHit], bool] | None:
    """(hits, degraded) of the literal `p_source` of one handler, scanned with the PL/SQL rules, with the
    lines of the real file. None when there is no literal source (a dynamic or absent one is not scanned).
    The source is wrapped so the rules see a unit: BEGIN .. END; for a PL/SQL block, `;` after a query. The
    wrapper adds no line to a hit: the first source line is the line where the literal's contents start."""
    v = call.args.get("source")
    if v is None or v.dynamic or v.text is None or v.span is None:
        return None
    first, _last = _ords.span_lines(path, v.span)
    source = v.text
    if _is_plsql_block(call, source):
        text, offset = "BEGIN\n" + source + "\nEND;\n", first - 2
    else:
        text, offset = source + ";\n", first - 1
    last = first + source.count("\n")
    hits, degraded, _unterminated, long_lines = _engine.scan_text(
        text, str(path), plsql_rules.RULES, PLSQL, _engine.ProjectFacts(), offset)
    return [h for h in hits if first <= h.line_no <= last], degraded or long_lines


# -- Analyzer -----------------------------------------------------------------------------------------
@register("sql", "ords")
class OrdsAnalyzer(BaseFrameworkAnalyzer):
    _facts: OrdsFacts | None = None
    _notes: list[str] | None = None
    _pairs: list[tuple[Path, OrdsCall, Route]] | None = None
    _file_routes: list[tuple[Path, list[Route]]] | None = None

    def _ords_files(self) -> list[Path]:
        return classify_project(self.target_path).files_for("ords")

    def facts(self) -> OrdsFacts:
        if self._facts is None:
            self._facts = build_ords_facts(self._ords_files())
        return self._facts

    def find_routes(self) -> list[Route]:
        facts = self.facts()
        notes: list[str] = []
        found: list[Route] = []
        pairs: list[tuple[Path, OrdsCall, Route]] = []
        file_routes: list[tuple[Path, list[Route]]] = []
        root = self.target_path
        for name in facts.unreadable:
            notes.append(f"{Path(name).relative_to(root)}: the ORDS file could not be read; its routes and "
                         "privileges are not known; review that file by hand")
        for path in self._ords_files():
            if str(path) in facts.unreadable:
                continue
            try:
                got = routes(path, root, facts)
            except OSError:
                notes.append(f"{path.relative_to(root)}: the ORDS file could not be read; its routes and "
                             "privileges are not known; review that file by hand")
                continue
            for r in got:
                if r.meta.get("unknown_module"):
                    notes.append(f"ORDS handler whose module is not defined in the scanned files: {r.file}:{r.line}")
                if r.meta.get("dynamic"):
                    notes.append(f"ORDS handler with a dynamic pattern, base path or source: {r.file}:{r.line}")
            found.extend(got)
            pairs.extend(zip([path] * len(got), handler_calls(path), got))
            file_routes.append((path, got))
        self._pairs = pairs
        self._file_routes = file_routes
        for p in facts.privileges:
            if p.unknown:
                notes.append("ORDS privilege with a dynamic name, pattern or module list (a route may be "
                             f"protected by it): {Path(p.file).relative_to(root)}:{p.line}")
        if facts.dynamic_modules:
            notes.append("ORDS module defined under a name that is not a literal: its handlers have "
                         "an unknown base path")
        self._notes = notes
        return found

    def run_baseline_checks(self, routes: list[Route]) -> list[Finding]:
        """The PL/SQL rules over each handler's literal source, reported under that handler's route, then the
        ORDS rules (handler rules carry the route; ORDS-CFG-001 and ORDS-EXPOSE-001 are file-level)."""
        findings: list[Finding] = []
        notes: list[str] = []
        root = self.target_path
        for path, call, route in self._pairs or []:
            try:
                got = embedded_hits(path, call)
            except OSError:
                continue                    # find_routes already noted an unreadable file
            if got is None:
                continue
            hits, degraded = got
            if degraded:
                notes.append(f"{route.file}:{route.line}: the ORDS handler source has an unterminated literal "
                             "or comment, or a line too long to match; its hits are marked REVIEW")
            for h in hits:
                f = hit_to_finding(h, str(path.relative_to(root)))
                f.route = route
                findings.append(f)
        self._embedded_notes = notes
        facts = self.facts()
        for path, got in self._file_routes or []:
            rel = str(path.relative_to(root))
            for rule_id, conf, line, message, route in _ords.check_rules_routed(parse_ords(path), facts, got):
                findings.append(Finding(
                    check_id=rule_id, severity=_ords.SEVERITY[rule_id], title=_ords.TITLES[rule_id],
                    description=message, file=rel, line=line, route=route, confidence=conf,
                    # An ORDS.ENABLE_* call has no route, but AutoREST is an API surface: tag it here
                    # (the tagger skips findings that already carry tags).
                    owasp=owasp_for(rule_id, True) if route is None else {}))
        return findings

    _embedded_notes: list[str] | None = None

    def analyze(self) -> ScanResult:
        result = super().analyze()
        result.notes.extend(self._notes or [])
        result.notes.extend(self._embedded_notes or [])
        return result
