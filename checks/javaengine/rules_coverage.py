"""What the scan could not cover: JAVA-FW-001 (routes not extracted) and JAVA-PARSE-001 (parse
problems that may hide routes)."""
from __future__ import annotations

import re

from core.fsutil import read_text_safe
from core.models import Finding, Route

from checks.javaengine import frameworks, webxml
from checks.javaengine.findings import java_finding
from checks.javaengine.ir import FileIR, iter_types, overlaps

_FW_TITLE = "Routes not extracted: framework not recognised"
_PARSE_TITLE = "Parse problem: routes or protections may be missing"
_ANNOTATIONS = re.compile(
    r"@\s*(?:[A-Za-z_$][\w$]*\s*\.\s*)*"
    r"(?:RestController|Controller|RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|"
    r"PatchMapping|RepositoryRestResource|Path|GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|"
    r"ApplicationPath|WebServlet|WebFilter|ServletSecurity|PreAuthorize|PostAuthorize|Secured|"
    r"RolesAllowed|PermitAll|DenyAll|Authenticated|EnableWebSecurity|EnableMethodSecurity|"
    r"EnableWebFluxSecurity|EnableGlobalMethodSecurity)(?![\w$])")


def _parse(severity: str, description: str, file: str, line: int, route: Route | None = None) -> Finding:
    return java_finding("JAVA-PARSE-001", severity, _PARSE_TITLE, description, file, line,
                        route=route, confidence="REVIEW")


def _framework(description: str, file: str, line: int) -> Finding:
    return java_finding("JAVA-FW-001", "low", _FW_TITLE, description, file, line, confidence="REVIEW")


def _spans(f: FileIR) -> str:
    return ", ".join(f"{a}-{b}" for a, b in f.error_regions)


def _header_hit(f: FileIR) -> bool:
    for t in iter_types(f):
        start = min([t.line] + [a.line for a in t.annotations])
        members = ([m.start_line for m in t.methods if m.synthetic in (None, "element")]
                   + [fl.line for fl in t.fields] + [i.line for i in t.inner])
        end = min(members) - 1 if members else t.end_line
        if overlaps(f.error_regions, start, max(start, end)):
            return True
    return False


def _hides_something(model, f: FileIR) -> bool:
    if any(m.partial for t in iter_types(f) for m in t.methods) or _header_hit(f):
        return True
    lines = read_text_safe(model.root / f.path).split("\n")
    return any(_ANNOTATIONS.search("\n".join(lines[a - 1:b])) for a, b in f.error_regions)


def _parse_findings(model, routes: list[Route]) -> list[Finding]:
    out: list[Finding] = []
    if model.unavailable:
        anchors = frameworks.java_sources(model) or [m.build_file for m in model.modules if m.build_file]
        if anchors:
            out.append(_parse("high", f"Java sources were not analysed: {model.unavailable}. No routes, "
                                      "protections or code findings could be read.", anchors[0], 1))
    partial = [r for r in routes if r.meta.get("partial")]
    with_route = {r.file for r in partial}
    for f in model.files:
        if not f.parsed:
            line = f.error_regions[0][0] if f.error_regions else 1
            out.append(_parse("high", "This file could not be parsed, so none of it was analysed. Any route "
                                      "or protection in it is missing from the report.", f.path, line))
        elif f.error_regions and f.path not in with_route and _hides_something(model, f):
            out.append(_parse("medium", f"Syntax errors at lines {_spans(f)} may hide a route, handler or "
                                        "protection. Review the file by hand.", f.path, f.error_regions[0][0]))
    for w in webxml.load(model):
        if not w.parsed:
            out.append(_parse("high", f"The deployment descriptor was not read ({w.reason}). Its servlets, "
                                      "filters and security constraints are missing from the report.", w.path, 1))
    for r in partial:
        f = model.file(r.file)
        where = f" (syntax errors at lines {_spans(f)})" if f and f.error_regions else ""
        out.append(_parse("medium", f"The route {r.path} overlaps a syntax error{where}; its path, methods, "
                                    "handler body or protection may be wrong or incomplete.",
                          r.file, r.line, route=r))
    return out


def _mains(model) -> dict[str, tuple[str, int]]:
    """{module dir: (file, line)} of the first `main` method of each module."""
    out: dict[str, tuple[str, int]] = {}
    for f in sorted(model.files, key=lambda x: x.path):
        lines = [m.line for t in iter_types(f) for m in t.methods
                 if m.name == "main" and m.synthetic is None and m.return_type == "void"
                 and (not m.params or (len(m.params) == 1 and "String" in m.params[0].type))]
        if lines:
            out.setdefault(model.module_of(f.path).dir, (f.path, min(lines)))
    return out


def _framework_findings(model, routes: list[Route]) -> list[Finding]:
    out: list[Finding] = []
    ran = ("Java sources were not analysed either." if model.unavailable
           else "Code and configuration rules still ran.")
    routed = {model.module_of(r.file).dir for r in routes}
    mains = _mains(model)
    for mod in model.modules:
        where = f"module {mod.dir}" if mod.dir else "the root module"
        others = frameworks.unmodelled(model, mod.dir)
        for name, file, line in others:
            out.append(_framework(f"{name} is used in {where}. The scanner does not model it, so its routes "
                                  f"and their protections are not listed. {ran}", file, line))
        where = where[0].upper() + where[1:]
        foreign = frameworks.other_language_web(model, mod.dir)
        if foreign:
            languages = "/".join(dict.fromkeys(lang for _, _, lang in foreign))
            none = "" if mod.dir in routed else " It has no routes listed at all."
            out.append(_framework(f"{where} has web code in {len(foreign)} {languages} file(s), which are not "
                                  "analysed, so their routes and protections are not listed. Review them by "
                                  f"hand.{none}", *foreign[0][:2]))
        if foreign or others or mod.dir in routed:
            continue
        signs, anchor = frameworks.web_signs(model, mod)
        anchor = mains.get(mod.dir) or anchor
        if signs:
            text = (f"{where} looks like a web application ({', '.join(signs)}), but no routes were "
                    "extracted from it.")
        elif mod.dir in mains:
            text = f"{where} has a `main` method but no recognised web framework, so no routes were extracted from it."
            if routed:
                text += " Other modules of this scan have routes; if this one only starts them, nothing is missing."
        else:
            continue
        out.append(_framework(f"{text} If it serves requests, review its endpoints by hand. {ran}", *anchor))
    return out


def check(model, routes: list[Route]) -> list[Finding]:
    return _parse_findings(model, routes) + _framework_findings(model, routes)
