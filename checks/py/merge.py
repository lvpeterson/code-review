"""Cross-result merge of Python taint findings.

Several Python framework analyzers can run on one project (Flask + FastAPI +
generic ...). Each reports the taint findings of its own routes, and the owner
adds the project-wide pass, so one sink can appear many times. `postprocess`
keeps one finding per (check_id, file, line) for the taint rule ids:

- it lives in the result whose framework is earliest in `OWNER_ORDER`;
- its content is the best member: a non-REVIEW finding beats a REVIEW one, a
  route-attached finding beats a route-less one, then owner order;
- the "Reached from" callers of the members with the same confidence are unioned
  (deduplicated, capped at 10 + "and N more"), and the route is re-picked.

`collapse` does the same inside one finding list (used by the owner path).
"""
from __future__ import annotations

import copy
from pathlib import Path

from checks.py import taint_tables as T
from checks.py import project as _project
from checks.py.owner import OWNER_ORDER, owner_framework
from checks.py.rules_taint import caller_text, dedupe_routes, pick_route, suppress_consume, with_callers

_TAINT_IDS = frozenset(T.all_rule_ids()) - {T.XSS_ENV_RULE}  # PY-XSS-002 comes from the owner pass only


_LMB_WEB = T.lambda_web_rules()  # LMB-001 -> {"CMD-001"}, ...


def _drop_lambda_duplicates(py: list) -> None:
    """A sink a web route reaches wins over the Lambda path's LMB finding for the same line
    (a REVIEW web finding does not hide a confirmed Lambda finding)."""
    web: dict = {}
    for r in py:
        for f in r.findings:
            if f.check_id in _TAINT_IDS and f.check_id not in _LMB_WEB:
                k = (f.check_id, str(f.file).replace("\\", "/"), f.line)
                web[k] = web.get(k, True) and f.confidence == "REVIEW"
    if not web:
        return
    for r in py:
        keep = []
        for f in r.findings:
            rules = _LMB_WEB.get(f.check_id)
            if rules:
                f_file = str(f.file).replace("\\", "/")
                hit = [web[(w, f_file, f.line)] for w in rules if (w, f_file, f.line) in web]
                if hit and (f.confidence == "REVIEW" or not all(hit)):
                    continue
            keep.append(f)
        r.findings = keep


def _order(framework: str) -> int:
    return OWNER_ORDER.index(framework) if framework in OWNER_ORDER else len(OWNER_ORDER)


def _key(f):
    return (f.check_id, str(f.file).replace("\\", "/"), f.line)


def _base(f) -> str:
    base = getattr(f, "_taint_base", None)
    if base is not None:
        return base
    d = f.description
    i = d.rfind(" Reached from: ")
    return d if i < 0 else d[:i]


def _merged(members: list):
    """members: [(owner order, position, finding)] -> one finding."""
    ranked = sorted(members, key=lambda m: (m[2].confidence == "REVIEW", m[2].route is None, m[0], m[1]))
    best = ranked[0][2]
    same = [m[2] for m in sorted(members, key=lambda m: (m[0], m[1])) if (m[2].confidence == "REVIEW") == (best.confidence == "REVIEW")]
    if len(same) == 1:
        return best
    routes: list = []
    for f in same:
        routes.extend(getattr(f, "_taint_routes", None) or ([f.route] if f.route is not None else []))
    routes = dedupe_routes(routes)
    best = copy.copy(best)  # never mutate a cached finding
    best.route = pick_route(routes) if routes else best.route
    best.description = with_callers(_base(best), [caller_text(r) for r in routes])
    if best.route is not None and "api_surface" in best.route.meta:
        best.api_surface = best.route.meta.get("api_surface")
    best._taint_base = _base(best)  # type: ignore[attr-defined]
    best._taint_routes = routes  # type: ignore[attr-defined]
    return best


def _merge_lists(lists: list, orders: list) -> list:
    """Merge duplicates across several finding lists in place semantics; returns new lists."""
    groups: dict = {}
    for li, (findings, order) in enumerate(zip(lists, orders)):
        for pos, f in enumerate(findings):
            if f.check_id in _TAINT_IDS:
                groups.setdefault(_key(f), []).append((order, li, pos, f))
    drop: set = set()
    place: dict = {}
    for members in groups.values():
        if len(members) == 1:
            continue
        target = min(members, key=lambda m: (m[0], m[1], m[2]))
        merged = _merged([(m[0], m[1] * 1_000_000 + m[2], m[3]) for m in members])
        for m in members:
            drop.add((m[1], m[2]))
        drop.discard((target[1], target[2]))
        place[(target[1], target[2])] = merged
    out: list = []
    for li, findings in enumerate(lists):
        out.append([place.get((li, pos), f) for pos, f in enumerate(findings) if (li, pos) not in drop])
    return out


def collapse(findings: list) -> list:
    """One taint finding per (check_id, file, line) inside a single list."""
    return suppress_consume(_merge_lists([findings], [0]))[0]


def postprocess(results: list) -> list:
    """Merge duplicate taint findings across the Python results (other results pass through)."""
    py = [r for r in results if r.language == "python"]
    if not py:
        return results
    before = [list(r.findings) for r in py]
    try:
        merged = suppress_consume(_merge_lists([r.findings for r in py], [_order(r.framework) for r in py]))
        for r, fs in zip(py, merged):
            r.findings = fs
        _drop_lambda_duplicates(py)
        _owner_notes(py)
    except Exception:
        # Never fail the scan over the merge: keep every analyzer's own findings.
        for r, fs in zip(py, before):
            r.findings = fs
        owner = owner_framework([r.framework for r in py])
        target = next((r for r in py if r.framework == owner), py[0])
        note = "Python result merge failed; findings may be duplicated across frameworks"
        if note not in target.notes:
            target.notes.append(note)
    return results


_NOTE_MARKS = (("Python taint analysis stopped", "Some recursive call cycles"),
               ("Python functions could not be analyzed",))


def _owner_notes(py: list) -> None:
    """Budget and failure notes, read after every analyzer ran, on the owner's result."""
    owner = owner_framework([r.framework for r in py])
    target = next((r for r in py if r.framework == owner), None)
    if target is None:
        return
    roots = {Path(r._taint_root).resolve() for r in py if getattr(r, "_taint_root", None) is not None}
    for root in roots:  # only the projects of this scan, never other cached ones
        proj = _project._CACHE.get(root)
        cache = proj.__dict__.get("_summary_cache") if proj is not None else None
        if cache is None:
            continue
        for note, marks in zip((cache.cut_off_note(), cache.failed_note()), _NOTE_MARKS):
            if not note:
                continue
            target.notes[:] = [n for n in target.notes if not any(m in n for m in marks)]
            target.notes.append(note)
