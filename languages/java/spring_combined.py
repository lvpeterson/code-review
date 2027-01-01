"""The live `("java", "spring")` analyzer: the engine's Spring routes, entry points and findings,
plus every finding of the older `SpringAnalyzer` that the engine does not replace or repeat."""
from __future__ import annotations

import re
from collections import Counter

from pathlib import Path

from checks.javaengine.findings import java_finding
from core.fsutil import iter_files
from core.models import Finding, Route, ScanResult
from core.registry import register

from . import engine_analyzers, spring_analyzer

# The older rules the engine does itself: AUTH-001 (JAVA-AUTHZ-001) and AUTH-002 (JAVA-AUTHZ-003).
# CSRF, actuator, CORS and cookie flag findings (AUTH-006) give way only on the same line (SAME_FLAW).
REPLACED = {"AUTH-001", "AUTH-002"}

# The older presence checks and the engine rule that follows the flow. An older finding is dropped only
# where the engine reports the same kind of flaw on the same line; every other one stays. A cookie finding
# is dropped only when the engine's one says at least as much, at least as strongly.
SAME_FLAW = {"CMD-001": "JAVA-INJ-003", "PATH-001": "JAVA-PATH-001", "SSRF-001": "JAVA-SSRF-001",
             "SQLI-001": "JAVA-INJ-001",
             "IDOR-001": "JAVA-AUTHZ-004", "MASS-001": "JAVA-AUTHZ-009",
             "AUTH-003": "JAVA-CSRF-001", "AUTH-004": "JAVA-CFG-003", "AUTH-005": "JAVA-CFG-003",
             "CONFIG-002": "JAVA-CFG-001", "AUTH-006": "JAVA-SESS-001", "CONFIG-003": "JAVA-SCA-002"}

# the object rules are shown low; where one replaces an older finding, the higher severity stays
_KEEPS_SEVERITY = {"IDOR-001", "MASS-001"}
_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Older rule -> (engine rule, words its text must have). Dropped only where the engine finding on the
# same line is at least as strong: as certain and as severe.
SAME_FLAW_AS_STRONG = {"REDIRECT-001": ("JAVA-REDIR-001", ""), "DESER-001": ("JAVA-DESER-001", ""),
                       "VALID-001": ("JAVA-VALID-001", "need @Validated"),
                       "VALID-002": ("JAVA-VALID-001", "no @Valid")}

_PARSER_CHECKS = (
    "IDOR (IDOR-001), request validation (VALID-001/002), mass assignment (MASS-001), sort field "
    "allowlisting (SORT-001), XML/XXE media types (XML-001), CORS (CONFIG), @JsonTypeInfo "
    "deserialization (DESER-001), path traversal (PATH-001), SSRF (SSRF-001), SQL concatenation "
    "(SQLI-001), open redirect (REDIRECT-001) and proxy self-invocation (PROXY-001)")
_ALL_CHECKS = (
    _PARSER_CHECKS + ", command execution (CMD-001), Jackson default typing (DESER-001), CSRF disabled "
    "(AUTH-003), actuator exposure (AUTH-004/005), cookie flags (AUTH-006) and the framework version")


def _not_run(description: str, file: str) -> Finding:
    return java_finding("JAVA-PARSE-002", "medium", "Older Spring checks did not run",
                        description, file, 1, confidence="REVIEW")


def _unread(file: str) -> Finding:
    return _not_run(
        f"{file} could not be read by the older Java parser, so these checks did not run on it: "
        f"{_PARSER_CHECKS}. What other files' checks learn from it (entity classes for mass assignment) "
        "is missing too. The engine's own JAVA- rules check most of these on every Java project, this file "
        "included when the engine can read it. Text searches (command execution, CSRF, cookie flags, Jackson default typing) "
        "still ran, but judged CSRF and cookie flags on the whole file, so a flag set elsewhere in it "
        "may hide one. The engine's routes and JAVA- findings are not affected. "
        "Review this file by hand.", file)


class _Matcher:
    """The engine route that an older route-tied finding belongs to."""

    def __init__(self, model, routes: list[Route]):
        self.model = model
        self.routes = routes

    def find(self, old: Route) -> Route | None:
        path = old.path.rstrip("/")
        methods = set(old.methods)
        found = [r for r in self.routes if r.path.rstrip("/") == path and methods & set(r.methods)]
        file = old.file.replace("\\", "/")
        same = [r for r in found if file in (r.file, r.meta.get("controller_file"))]
        if same:
            found = same
        else:   # never across modules: the same path there is another application
            module = self.model.module_of(file).dir
            found = [r for r in found if self.model.module_of(r.file).dir == module]
        if not any(r.handler_name == old.handler_name for r in same):
            # the engine's path carries the context path, the older one does not
            prefixed = [r for r in self.routes
                        if r.meta.get("security_path", r.path).rstrip("/") == path
                        and methods & set(r.methods) and r.handler_name == old.handler_name
                        and file in (r.file, r.meta.get("controller_file"))]
            if prefixed:
                return max(prefixed, key=lambda r: len(methods & set(r.methods)))
        named = [r for r in found if r.handler_name == old.handler_name]
        found = named or found
        if not found or (len(found) > 1 and not same):
            return None
        return max(found, key=lambda r: len(methods & set(r.methods)))     # the first of equals


def _place(check_id: str, f: Finding) -> tuple[str, str, int]:
    return check_id, f.file.replace("\\", "/"), f.line


def _covers(new: Finding, old: Finding) -> bool:
    if old.check_id != "AUTH-006":
        return True
    return (new.confidence is None or old.confidence is not None) \
        and _RANK[new.severity] >= _RANK[old.severity] \
        and all(flag in new.title for flag in ("Secure", "HttpOnly") if flag in old.title)


def _raise_to(old: Finding, check_id: str, engine: list[Finding]) -> None:
    """The finding that takes the place of `old` is never shown less severe than it was."""
    place = _place(check_id, old)
    for f in engine:
        places = {_place(f.check_id, f)} | {(f.check_id, file.replace("\\", "/"), line)
                                           for file, line in getattr(f, "places", ())}
        if place in places and _RANK.get(old.severity, 0) > _RANK.get(f.severity, 0):
            f.severity = old.severity


# The older validation titles name every parameter; the engine finding must name each of them.
_NAMED = re.compile(r"(?:annotation\(s\) on|param\(s\)) (.+?) (?:are not enforced|missing @Valid)")


def _names_all(f: Finding, old: Finding, words: str) -> bool:
    found = _NAMED.search(old.title)
    if found is None:
        return True
    part = next((p for p in f.description.split(". Review:")[0].split("; ") if words in p), "").lower()
    return all(re.search(rf"(?<![\w.]){re.escape(name.lower())}(?!\w)", part) for name in found.group(1).split(", "))


def _covered(old: Finding, engine: list[Finding]) -> bool:
    rule, words = SAME_FLAW_AS_STRONG.get(old.check_id, ("", ""))
    return any(_place(f.check_id, f) == _place(rule, old) and words in f.description and _names_all(f, old, words)
               and (not f.confidence or bool(old.confidence))
               and _RANK.get(f.severity, 0) >= _RANK.get(old.severity, 0) for f in engine)


def _not_certain(findings: list[Finding], accepted: dict) -> None:
    """A certain older finding on a line the engine read and found no problem with is REVIEW, never dropped."""
    for f in findings:
        reason = accepted.get(_place(f.check_id, f))
        if reason and f.confidence is None:
            f.confidence = "REVIEW"
            f.description += f" Review: the newer check read this and reports nothing, because {reason}."


def _carry(findings: list[Finding], matcher: _Matcher, engine: list[Finding]) -> list[Finding]:
    reported: dict = {}
    for f in engine:
        reported.setdefault(_place(f.check_id, f), []).append(f)
        for file, line in getattr(f, "places", ()):     # one finding that names several handlers
            reported.setdefault((f.check_id, file.replace("\\", "/"), line), []).append(f)
    # The engine reports one redirect a line: where the older checks saw two calls, both stay.
    redirects = Counter(_place(f.check_id, f) for f in findings if f.check_id == "REDIRECT-001")
    out = []
    for f in findings:
        if f.check_id in REPLACED or redirects[_place(f.check_id, f)] < 2 and _covered(f, engine):
            continue
        same = reported.get(_place(SAME_FLAW.get(f.check_id, ""), f), ())
        if any(_covers(new, f) for new in same):
            if f.check_id in _KEEPS_SEVERITY:
                _raise_to(f, SAME_FLAW[f.check_id], engine)
            continue
        if f.route is not None:
            old = f.route
            f.route = matcher.find(old)
            if f.route is None:
                f.description += (f" Not linked to a route: no engine route has the same method and path "
                                  f"({'/'.join(old.methods)} {old.path}, handler {old.handler_name}).")
        out.append(f)
    return out


@register("java", "spring")
class SpringCombinedAnalyzer(engine_analyzers.SpringEngineAnalyzer):
    def analyze(self) -> ScanResult:
        result = super().analyze()
        got = engine_analyzers._results(self.model)
        # only routes that are in the report: those of an analyzer that runs, or taken over here
        shown = {*(self.peer_frameworks or ()), *self._reported()}
        routes = [r for kind in engine_analyzers._KINDS if kind in shown
                  for r in got["by_kind"][kind][0]]
        reported = [f for kind in engine_analyzers._KINDS if kind in shown for f in got["by_kind"][kind][1]]
        unread: set[str] = set()
        token = spring_analyzer.unread_files.set(unread)
        try:
            old = spring_analyzer.SpringAnalyzer(self.target_path).analyze()
            kept = _carry(old.findings, _Matcher(self.model, routes), reported)
            _not_certain(kept, self.model.cache.get("config_accepted", {}))
            result.findings += kept
            result.framework_version = old.framework_version
            result.framework_version_label = old.framework_version_label
            result.framework_version_source = old.framework_version_source
        except Exception as exc:  # noqa: BLE001  (the engine's results must still be reported)
            reason = f"the older Spring checks failed ({type(exc).__name__})"
            result.findings.append(_not_run(
                f"The older Spring analyzer failed ({type(exc).__name__}: {exc}), so none of these checks "
                f"ran on any file: {_ALL_CHECKS}. The engine's routes and JAVA- findings are not affected: its "
                "own rules check most of these on every Java project, with their own limits. Review the code "
                "for these by hand.", self._anchor()))
            result.degraded = "; ".join(filter(None, (result.degraded, reason)))
        finally:
            spring_analyzer.unread_files.reset(token)
        result.findings += [_unread(file) for file in sorted(unread)]
        return result

    def _anchor(self) -> str:
        files = sorted(p.relative_to(self.target_path).as_posix()
                       for p in iter_files(Path(self.target_path), (".java",)))
        return files[0] if files else "."


_ENGINE_FAILED = "Java engine step failed: "


def _drop_repeated_reasons(results: list[ScanResult]) -> None:
    """The combined result does not repeat a degraded reason that another result carries. With
    nothing else to say it keeps its own, so it still reads degraded."""
    def reasons(result: ScanResult) -> list[str]:
        return (result.degraded or "").removeprefix(_ENGINE_FAILED).split("; ")

    for result in results:
        if result.framework != "spring" or not result.degraded:
            continue
        carried = {reason for other in results if other is not result for reason in reasons(other)}
        own = [reason for reason in reasons(result) if reason not in carried]
        if own:
            result.degraded = "; ".join(own)


def postprocess(results: list[ScanResult]) -> list[ScanResult]:
    """Put each finding in the result that lists its route (an older finding can sit on a WebFlux
    route): the report shows a route's findings only beside the route."""
    _drop_repeated_reasons(results)
    listed = {id(route): result for result in results for route in result.routes}
    for result in results:
        keep = []
        for f in result.findings:
            home = listed.get(id(f.route), result) if f.route is not None else result
            (keep if home is result else home.findings).append(f)
        result.findings = keep
    return results
