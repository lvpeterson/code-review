"""PHP-XSS-001 (request data printed raw) and PHP-XSS-002 (escaped, but the place needs more): the rules of what the
value engine found where a page is printed. `rules_taint` asks `level` and `rule_of`.

Values that could not be followed are not one finding each: a page prints dozens. `grouped` makes one finding of a rule
for a file, which lists the lines.
"""
from __future__ import annotations

from checks.php.flow import Hit
from checks.php.rules_uses import Rule
from checks.php.tables import JS_USES, Use
from checks.php.values import TAINTED, judge
from core.models import Finding

_LINES = 20
# made up by the program, counted, or an extension from the server's own list: nothing anyone typed
_QUIET = frozenset({"generated", "guessed", "measure"})
_RAW = "text that is printed into the page without escaping"
_PLACES = {
    Use.HTML: "text of the page",
    Use.HTML_ATTR: "a value in single quotes, where only ENT_QUOTES encodes the quote",
    Use.URL_START: "the start of a URL attribute, where escaping does not stop a javascript: address",
    Use.URL_AFTER: "part of a URL attribute",
    Use.URL_AFTER_SINGLE: "part of a URL attribute in single quotes, where only ENT_QUOTES encodes the quote",
    Use.DATA_ATTR: "an attribute that scripts may run or that is not known to be harmless",
    Use.DATA_ATTR_SINGLE: "an attribute that scripts may run or that is not known to be harmless",
    Use.EVENT: "script of an event handler or a javascript: address, which is run after entities are decoded",
    Use.JS: "code of a script",
    Use.JS_SQ: "a string of a script",
    Use.JS_DQ: "a string of a script",
    Use.JS_TPL: "a template string of a script",
    Use.JS_DATA: "the content of a script block that holds data or a template",
    Use.MARKUP: "a tag, an unquoted attribute, a style or srcdoc, where escaping is not enough",
    Use.UNPLACED: "a place that depends on which branch was taken",
}


def _bad(hit: Hit) -> list:
    return [(leaf, soft) for leaf, soft in judge(hit.value, hit.use)
            if leaf.state == TAINTED or not leaf.marks & _QUIET]


def _escaped(leaf, use: Use) -> bool:
    """Whether something was done to the value that is enough in the text of a page."""
    return ("escaped" in leaf.marks or Use.URL_AFTER in leaf.safe
            or "json" in leaf.marks and (use in JS_USES or use is Use.EVENT and use in leaf.maybe))


def escaped(hit: Hit) -> bool:
    bad = _bad(hit)
    certain = [leaf for leaf, soft in bad if leaf.state == TAINTED and not soft]
    leaves = certain or [leaf for leaf, _ in bad]
    return bool(leaves) and all(_escaped(leaf, hit.use) for leaf in leaves)


def level(hit: Hit) -> str | None:
    """"certain", "review", "grouped" (one finding for the file) or None."""
    bad = _bad(hit)
    if not bad:
        return None
    if any(leaf.state == TAINTED and not soft for leaf, soft in bad):
        return "certain"
    return "review" if any(leaf.state == TAINTED for leaf, _ in bad) else "grouped"


def rule_of(hit: Hit) -> Rule:
    if escaped(hit):
        return Rule("PHP-XSS-002", "Cross-site scripting: escaping is not enough here", _PLACES[hit.use], "medium")
    what = _RAW if hit.use in (Use.HTML, Use.HTML_ATTR) else f"{_PLACES[hit.use]}, without escaping"
    return Rule("PHP-XSS-001", "Cross-site scripting", what, "high")


def grouped(hits: dict) -> list[Finding]:
    """`hits`: {(file, rule id): [hit]} of the values that could not be followed."""
    out = []
    for (rel, check_id), found in sorted(hits.items()):
        lines = sorted({hit.node.start_point[0] + 1 for hit in found})
        more = f" and {len(lines) - _LINES} more" if len(lines) > _LINES else ""
        listed = ("line " if len(lines) == 1 else "lines ") + ", ".join(map(str, lines[:_LINES])) + more
        if check_id == "PHP-XSS-001":
            title, severity = "Cross-site scripting", "low"
            text = (f"Values that could not be followed are printed into the page without escaping on {listed}. "
                    "Check where each comes from, and escape what a user could have typed.")
        else:
            title, severity = "Cross-site scripting: escaping is not enough here", "low"
            text = (f"Values that could not be followed are printed on {listed} where escaping may not be enough (a "
                    "script, a URL attribute, an event handler and the like). Check where each comes from.")
        out.append(Finding(check_id=check_id, severity=severity, title=title, description=text, file=rel,
                           line=lines[0], confidence="REVIEW"))
    return out
