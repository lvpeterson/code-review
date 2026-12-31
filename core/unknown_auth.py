"""Readable text for routes whose login check could not be confirmed. A language opts in by filling
`Route.meta["auth"]["why_unknown"]`: {"check_found": {name, file, line} or None, "causes": [{key, text, file, line}]}
with the deciding cause first. The wording never says or suggests that such a route needs a login."""
from __future__ import annotations

from core.models import Route

MAX_CAUSE_LINES = 10


def _auth(route: Route) -> dict:
    a = route.meta.get("auth") if isinstance(route.meta, dict) else None
    return a if isinstance(a, dict) else {}


def _n(count: int) -> str:
    return f"{count} route{'' if count == 1 else 's'}"


def _at(cause: dict) -> str:
    return f" ({cause['file']}:{cause['line']})" if cause.get("file") else ""


def route_text(why: dict) -> str:
    """One sentence per route: the check that was seen, then the deciding causes."""
    seen = why.get("check_found")
    head = (f"Login check seen: {seen['name']}{_at(seen)}, but the scanner could not confirm that it stops visitors "
            "who are not logged in." if seen else "No login check found.")
    return f"login NOT CONFIRMED. {head} Because: " + "; ".join(c["text"] + _at(c) for c in why["causes"])


def from_tests(route: Route) -> bool:
    """Did the analyzer find that only test code makes this route? Such routes are listed last."""
    return isinstance(route.meta, dict) and bool(route.meta.get("test_code"))


def count_text(routes: list[Route]) -> str:
    """" (3 from test code)", or "" when there are none."""
    n = sum(map(from_tests, routes))
    return f" ({n} from test code)" if n else ""


def summary_lines(routes: list[Route]) -> list[str]:
    """A headline and one line per cause. A route counts once, under its first cause, so the lines add up. Empty when
    no route carries an explanation."""
    unknown = [_auth(r) for r in routes if _auth(r).get("state") == "unknown"]
    if not any(a.get("why_unknown") for a in unknown):
        return []
    groups: dict[tuple, list[dict]] = {}
    bare = 0
    for a in unknown:
        causes = (a.get("why_unknown") or {}).get("causes")
        if causes:
            groups.setdefault((causes[0]["key"], causes[0]["text"]), []).append(causes[0])
        else:
            bare += 1
    lines = [f"Login check not confirmed on {len(unknown)} of {_n(len(routes))}. "
             + ("This route is not cleared: check it by hand." if len(unknown) == 1
                else "These are not cleared: check each by hand.")]
    ordered = sorted(groups.items(), key=lambda g: -len(g[1]))
    for (_, text), hits in ordered[:MAX_CAUSE_LINES]:
        one_place = len({_at(h) for h in hits}) == 1
        lines.append(f"  {_n(len(hits))}: {text}{_at(hits[0]) if one_place else ''}")
    rest = ordered[MAX_CAUSE_LINES:]
    if rest:
        lines.append(f"  {_n(sum(len(h) for _, h in rest))}: {len(rest)} other cause{'' if len(rest) == 1 else 's'} "
                     "(listed per route)")
    if bare:
        lines.append(f"  {_n(bare)}: no short reason available")
    return lines
