"""SQLI-001, CMD-001, PHP-INJ-001 and PHP-INJ-002: what the value engine found, as findings and notes."""
from __future__ import annotations

from checks.php import tables
from checks.php.flow import Hit, Use, follow
from checks.php.project import Budget, Project
from checks.php.values import TAINTED, const_text, is_built, judge
from core.models import Finding

SCAN_SECONDS = 240.0    # for following values in a whole project
_PLACES = 20
_CLOSURES = ("anonymous_function", "arrow_function")

_RULES = {
    Use.SQL: ("SQLI-001", "SQL injection", "part of the SQL text"),
    Use.COMMAND: ("CMD-001", "Command injection", "part of the command"),
    Use.CODE: ("PHP-INJ-001", "Code injection", "what is run as code"),
    Use.INCLUDE: ("PHP-INJ-002", "File inclusion", "the file that is read and run"),
}


def level(hit: Hit) -> str | None:
    """"certain", "review", "counted" (only in a note) or None."""
    bad = judge(hit.value, hit.use)
    if not bad:
        return None
    certain = any(leaf.state == TAINTED and not soft for leaf, soft in bad)
    soft = any(leaf.state == TAINTED and soft for leaf, soft in bad)
    built = is_built(hit.value)
    if hit.kind == "callback":
        return "certain" if certain else "review" if soft else None
    if hit.kind == "callback-input":     # what runs is not known, and it is given client input
        return "certain" if certain else "review"
    if hit.kind == "assert":
        return "certain" if certain else "review" if soft or built else None
    if hit.kind == "unknown-class":
        looks = bool(tables.SQL_TEXT.search(const_text(hit.value)))
        if certain:
            return "certain" if looks or tables.SQL_NAMES.search(hit.receiver) else "review"
        return "review" if soft or looks else "counted"
    if certain:
        return "certain"
    lost = any("lost" in leaf.marks for leaf, _ in bad)
    if hit.use is not Use.SQL or soft or built or lost:
        return "review"
    return "counted"


def _text(hit: Hit, found: str) -> str:
    rule = _RULES[hit.use]
    bad = judge(hit.value, hit.use)
    where = f"{hit.call} (line {hit.node.start_point[0] + 1})"
    if found == "certain":
        source = next(leaf.source for leaf, soft in bad if leaf.state == TAINTED and not soft)
        return f"Request data from {source or 'the request'} reaches {where} as {rule[2]}."
    tainted = next((leaf for leaf, _ in bad if leaf.state == TAINTED), None)
    if tainted is not None:
        return (f"Request data from {tainted.source or 'the request'} reaches {where} as {rule[2]} after a check or "
                "change that may not be enough. Check it by hand.")
    params = sorted({p for leaf, _ in bad for p in leaf.params})
    origin = f" (parameter ${params[0]})" if params else ""
    return f"A value that could not be followed{origin} reaches {where} as {rule[2]}. Check where it comes from."


def _finding(hit: Hit, found: str) -> Finding:
    check_id, title, _ = _RULES[hit.use]
    certain = found == "certain"
    return Finding(check_id=check_id, severity="high" if certain else "medium", title=title,
                   description=_text(hit, found), file=hit.func.file, line=hit.node.start_point[0] + 1,
                   confidence=None if certain else "REVIEW")


def _listed(places: list) -> str:
    more = f", and {len(places) - _PLACES} more" if len(places) > _PLACES else ""
    return ", ".join(places[:_PLACES]) + more


def scan(project: Project) -> tuple[list[Finding], list[str]]:
    """(findings, notes)."""
    findings: list[Finding] = []
    counted, cut, left = [], [], []
    budget = Budget(SCAN_SECONDS)
    for rel, file in project.files.items():
        walked: set = set()
        for func in file.funcs:
            if func.unread or func.abstract or func.node.start_byte in walked and func.node.type in _CLOSURES:
                continue
            if budget.spent():
                left.append(rel)
                break
            result = follow(func, project)
            walked |= result.closures
            if result.cut:
                cut.append(f"{rel}:{func.node.start_point[0] + 1}")
            for hit in result.hits:
                found = level(hit)
                if found == "counted":
                    counted.append(f"{rel}:{hit.node.start_point[0] + 1}")
                elif found:
                    findings.append(_finding(hit, found))
    notes = []
    unread = [f"{rel}:{span.start_line} ({span.why})" for rel, span in project.unread]
    if unread:
        notes.append(f"PHP code that was not read, so that nothing in it was followed ({len(unread)}): "
                     f"{_listed(unread)}.")
    if cut:
        notes.append(f"Functions that were not followed to the end, their budget was spent ({len(cut)}): "
                     f"{_listed(cut)}.")
    if left:
        notes.append(f"Files whose values were not all followed, the time for the scan was spent ({len(left)}): "
                     f"{_listed(left)}.")
    if counted:
        word = "SQL query gets its whole text" if len(counted) == 1 else "SQL queries get their whole text"
        notes.append(f"{len(counted)} {word} from somewhere that was not followed, and got no finding: "
                     f"{_listed(counted)}.")
    return findings, notes
