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

After that, `postprocess` runs the rule steps (see `_RULE_STEPS`): exact duplicates of code-rule
findings collapse, route-less code findings inside a handler get that handler's route and API
surface, a web finding yields to the Lambda id for the same line (`LMB_CONFIG`), and one note
lists the rules that failed. They only touch findings marked `_code_rule` or the ids in
`LMB_CONFIG`, none of which is a taint id, so the taint merge above is never undone by them.
"""
from __future__ import annotations

import copy
from pathlib import Path

from checks.py import taint_tables as T
from checks.py import project as _project
from checks.py import rulebase
from checks.py.localpath import REFUSED_NOTE, refused_note
from checks.py.owner import OWNER_ORDER, owner_framework
from checks.py.rules_taint import caller_text, dedupe_routes, pick_route, suppress_consume, with_callers
from core.failures import noted_failure
from core.models import ScanResult

_TAINT_IDS = frozenset(T.all_rule_ids()) - {T.XSS_ENV_RULE}  # PY-XSS-002 comes from the owner pass only


_LMB_WEB = T.lambda_web_rules()  # LMB-001 -> {"CMD-001"}, ...

# Lambda id -> web ids it replaces on the same file and line. A task adds a pair when it first
# emits the web id (the tests/owasp_inventory.py counts quoted ids as emitted). None of these is
# a taint id: taint duplicates are handled by `_drop_lambda_duplicates`.
LMB_CONFIG: dict = {"LMB-007": {"PY-LOG-002"}, "LMB-008": {"PY-CRY-006"}, "LMB-009": {"PY-RES-001"}, "LMB-010": {"PY-CRY-001", "PY-CRY-002", "PY-SESS-002"},
                    "LMB-012": {"PY-ERR-001"}}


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
    failed: list = []
    try:
        merged = suppress_consume(_merge_lists([r.findings for r in py], [_order(r.framework) for r in py]))
        for r, fs in zip(py, merged):
            r.findings = fs
        _drop_lambda_duplicates(py)
        _owner_notes(py)
    except MemoryError:
        raise
    except Exception as ex:
        # Never end the scan over the merge: keep every analyzer's own findings.
        failed.append(noted_failure("python", "all frameworks", "merging the taint findings",
                                    "findings can be listed once per framework, and notes can be missing", ex))
        for r, fs in zip(py, before):
            r.findings = fs
        owner = owner_framework([r.framework for r in py])
        target = next((r for r in py if r.framework == owner), py[0])
        note = "Python result merge failed; findings may be duplicated across frameworks"
        if note not in target.notes:
            target.notes.append(note)
    failed += _rule_steps(py)
    return results + failed if failed else results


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


# -- rule steps ---------------------------------------------------------------------------------


def _posix(f) -> str:
    return str(f.file).replace("\\", "/")


def _is_code_finding(f) -> bool:
    return bool(getattr(f, "_code_rule", False)) and f.check_id not in _TAINT_IDS


def _is_rule_finding(f) -> bool:
    return (getattr(f, "_code_rule", False) or getattr(f, "_lambda_rule", False)) and f.check_id not in _TAINT_IDS


def _collapse_code_duplicates(py: list) -> None:
    """Only true duplicates of code-rule and Lambda-rule findings collapse: same id, file, line,
    severity, confidence, title and description. Two findings that differ in any of these (a
    "missing A" and a "missing B" anchored at the same line) are both kept. The result earliest
    in OWNER_ORDER keeps the finding."""
    seen: set = set()
    for r in sorted(py, key=lambda r: _order(r.framework)):  # stable: ties keep scan order
        keep = []
        for f in r.findings:
            if _is_rule_finding(f):
                k = (f.check_id, _posix(f), f.line, f.severity, f.confidence, f.title, f.description)
                if k in seen:
                    continue
                seen.add(k)
            keep.append(f)
        r.findings = keep


def _collapse_secret_duplicates(py: list) -> None:
    """The Lambda scan runs the shared secret rules too. Where the code rule reports the same
    line, its finding stays (it knows dev files and placeholders) and takes the Lambda copy's
    longer description (deployment context)."""
    code: dict = {}
    for r in py:
        for i, f in enumerate(r.findings):
            if _is_code_finding(f) and f.check_id.startswith("SECRET-"):
                code[(f.check_id, _posix(f), f.line)] = (r, i)
    if not code:
        return
    gone: list = []
    for r in py:
        for f in r.findings:
            if _is_rule_finding(f) or not f.check_id.startswith("SECRET-"):
                continue
            hit = code.get((f.check_id, _posix(f), f.line))
            if hit is None:  # a generic hit the code rule raised to "default credential"
                if f.check_id == "SECRET-005" and ("SECRET-006", _posix(f), f.line) in code:
                    gone.append(f)
                continue
            owner, i = hit
            mine = owner.findings[i]
            if f.description.startswith(mine.description) and f.description != mine.description:
                owner.findings[i] = mine = copy.copy(mine)
                mine.description = f.description
            gone.append(f)
    drop = {id(f) for f in gone}
    for r in py:
        r.findings = [f for f in r.findings if id(f) not in drop]


def _attribute_code_findings(py: list) -> None:
    """A route-less code finding inside a handler's source range gets that handler's route
    (`pick_route` when several routes share the handler) and its API surface; inside a Lambda
    handler it gets the surface `stamp_api_surface` gives. Findings are copied first: the
    code-rule findings are cached on the project and shared. A finding that already carries an
    `api_surface` (config findings, Lambda rules) keeps it."""
    from languages.python.lambda_analyzer import stamp_api_surface
    ranges: dict = {}
    entry_points: list = []
    for r in py:
        entry_points.extend(r.entry_points)
        for route in r.routes:
            lo, hi = route.source_start_line, route.source_end_line
            if lo is None or hi is None:
                continue
            ranges.setdefault(str(route.source_file or route.file).replace("\\", "/"), []).append((lo, hi, route))
    for r in py:
        out = list(r.findings)
        lambda_idx: list = []
        for i, f in enumerate(out):
            if (not _is_code_finding(f) or not rulebase.usable_location(f)  # a bad line or file only skips this finding
                    or f.route is not None or f.api_surface is not None):
                continue
            hit = [rt for lo, hi, rt in ranges.get(_posix(f), ()) if lo <= f.line <= hi]
            if not hit:
                lambda_idx.append(i)
                continue
            route = pick_route(hit)
            f = out[i] = copy.copy(f)
            f.route = route
            if "api_surface" in route.meta:
                f.api_surface = route.meta.get("api_surface")
        if lambda_idx and entry_points:
            sub = [out[i] for i in lambda_idx]
            stamp_api_surface(sub, entry_points)
            for i, f in zip(lambda_idx, sub):
                out[i] = f
        r.findings = out


_SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _lmb_covers(lmb, web) -> bool:
    """`web` reports what `lmb` reports: same file and line; for LMB-012, also the except block
    it is anchored in."""
    if web.check_id not in LMB_CONFIG.get(lmb.check_id, ()) or _posix(web) != _posix(lmb):
        return False
    if web.line == lmb.line:
        return True
    span = getattr(web, "_except_span", None)
    return lmb.check_id == "LMB-012" and span is not None and all(span[0] <= x <= span[1] for x in (web.line, lmb.line))


def _apply_lmb_precedence(py: list) -> None:
    """A web finding is dropped when its Lambda id covers it (`_lmb_covers`). Never by file
    alone. The Lambda finding that stays takes the higher severity and the more certain
    confidence of the two."""
    lambdas: dict = {}  # by file: `_lmb_covers` never crosses one
    for r in py:
        for f in r.findings:
            if f.check_id in LMB_CONFIG:
                lambdas.setdefault(_posix(f), []).append(f)
    dropped = [w for r in py for w in r.findings if any(_lmb_covers(f, w) for f in lambdas.get(_posix(w), ()))]
    if not dropped:
        return
    gone = {id(w) for w in dropped}
    by_file: dict = {}
    for w in dropped:
        by_file.setdefault(_posix(w), []).append(w)
    for r in py:
        out = list(r.findings)
        for i, f in enumerate(out):
            others = [o for o in by_file.get(_posix(f), ()) if _lmb_covers(f, o)]
            if not others:
                continue
            severity = max([f.severity] + [o.severity for o in others], key=lambda x: _SEVERITY.get(x, 0))
            confidence = None if any(x.confidence is None for x in [f] + others) else f.confidence
            if (severity, confidence) != (f.severity, f.confidence):
                out[i] = f = copy.copy(f)  # findings are cached and shared
                f.severity, f.confidence = severity, confidence
        r.findings = [f for f in out if id(f) not in gone]


# The two analyzers that both claim a route when an app's framework cannot be decided.
_UNDECIDED = ("flask", "fastapi")
_BOTH_NOTE = " Reported by both the flask and fastapi analyzers."


def _one_per_place(py: list) -> None:
    """One finding per (check_id, file, line) across the Flask and FastAPI results. Findings of
    one result are never merged with each other: the i-th of one pairs with the i-th of the
    other. The one that stays takes the higher severity and the more certain confidence. Code-rule
    findings pair only with the same title and text: two that differ say two things.
    Object-load findings are keyed by load site in `_one_object_finding`."""
    pair = sorted((r for r in py if r.framework in _UNDECIDED), key=lambda r: _order(r.framework))
    if len(pair) != 2:
        return
    places: list = []
    for r in pair:
        seen: dict = {}
        for f in r.findings:
            if getattr(f, "_authz_col", None) is None:
                said = (f.title, f.description) if _is_rule_finding(f) else ()
                seen.setdefault(_key(f) + said, []).append(f)
        places.append(seen)
    replace: dict = {}
    gone: set = set()
    for key, mine in places[0].items():
        for a, b in zip(mine, places[1].get(key, ())):
            sure = b if a.confidence is not None and b.confidence is None else a
            best = copy.copy(sure)  # findings are cached and shared
            best.severity = max(a.severity, b.severity, key=lambda x: _SEVERITY.get(x, 0))
            best.description += _BOTH_NOTE
            replace[id(a)] = best
            gone.add(id(b))
    for r in pair:
        r.findings = [replace.get(id(f), f) for f in r.findings if id(f) not in gone]


def _one_object_finding(py: list) -> None:
    """One PY-AUTHZ-001 per load site. The web finding wins over the Lambda one (spec decision
    5) and takes its severity and certainty where higher; web findings of several analyzers
    are merged, with every caller listed."""
    groups: dict = {}
    frameworks: dict = {}
    for r in sorted(py, key=lambda r: _order(r.framework)):
        for f in r.findings:
            frameworks.setdefault(id(f), set()).add(r.framework)
            col = getattr(f, "_authz_col", None)
            if col is not None:
                groups.setdefault((_posix(f), f.line, col), []).append(f)
    replace: dict = {}
    gone: set = set()
    for members in groups.values():
        if len(members) == 1:
            continue
        web = [f for f in members if not getattr(f, "_lambda_rule", False)]
        kept = web or members
        sure = [f for f in members if f.confidence is None]
        best = copy.copy(next((f for f in kept if f.confidence is None), kept[0]))
        best.severity = max((f.severity for f in (sure or members)), key=lambda x: _SEVERITY.get(x, 0))
        if sure and best.confidence is not None:
            best.confidence, best.title = None, sure[0].title
        callers = list(dict.fromkeys(c for f in members for c in f._authz_callers))
        best.description = with_callers((sure[0] if sure else best)._authz_base, callers)
        if set(_UNDECIDED) <= set().union(*(frameworks[id(f)] for f in members)):
            best.description += _BOTH_NOTE
        replace[id(kept[0])] = best
        gone |= {id(f) for f in members if f is not kept[0]}
    for r in py:
        r.findings = [replace.get(id(f), f) for f in r.findings if id(f) not in gone]


def _failure_note(py: list) -> ScanResult | None:
    """The failed-rule note, once, on the owner's result. Every analyzer of a scan shares the
    cached project of its root, so the failures of all rule kinds are read from there; any
    older copy of the note is replaced. Returns the failed part that names those rules."""
    names: set = set()
    for root in {Path(r._taint_root).resolve() for r in py if getattr(r, "_taint_root", None) is not None}:
        proj = _project._CACHE.get(root)
        if proj is not None:
            names |= rulebase.failed_rules(proj)
    for r in py:
        r.notes[:] = [n for n in r.notes if not n.startswith(rulebase.FAILURE_NOTE)]
    if not names:
        return
    owner = owner_framework([r.framework for r in py])
    target = next((r for r in py if r.framework == owner), py[0])
    target.notes.append(rulebase.failure_note_for(names))
    return noted_failure("python", "all frameworks", "running the Python rules",
                         f"what these rules look for: {', '.join(sorted(names))}")


def _flow_note(py: list) -> None:
    """The "no anti-automation library" note, once, on the owner's result: the flows are only known
    after every framework analyzer has read its routes."""
    from checks.py.rules_flows import flow_note
    notes: set = set()
    for root in {Path(r._taint_root).resolve() for r in py if getattr(r, "_taint_root", None) is not None}:
        proj = _project._CACHE.get(root)
        note = flow_note(proj) if proj is not None else None
        if note:
            notes.add(note)
    if notes:
        owner = owner_framework([r.framework for r in py])
        target = next((r for r in py if r.framework == owner), py[0])
        target.notes.extend(sorted(notes - set(target.notes)))


def _refused_path_note(py: list) -> None:
    """The note of scanned paths that were not opened, once, on the owner's result. Read after every analyzer:
    templates are linked, and so refused, while each one runs."""
    notes: set = set()
    for root in {Path(r._taint_root).resolve() for r in py if getattr(r, "_taint_root", None) is not None}:
        proj = _project._CACHE.get(root)
        note = refused_note(proj) if proj is not None else None
        if note:
            notes.add(note)
    for r in py:
        r.notes[:] = [n for n in r.notes if not n.startswith(REFUSED_NOTE)]
    if notes:
        owner = owner_framework([r.framework for r in py])
        next((r for r in py if r.framework == owner), py[0]).notes.extend(sorted(notes))


def _rule_steps(py: list) -> list:
    """The rule steps, each guarded on its own: a failing step keeps the findings of the steps
    before it (and of the taint merge), adds one note and gives a failed part. Returns the failed parts."""
    failed: list = []
    for step in (_collapse_code_duplicates, _collapse_secret_duplicates, _attribute_code_findings, _apply_lmb_precedence, _one_object_finding, _one_per_place,
                 _flow_note, _refused_path_note, _failure_note):
        snapshot = [list(r.findings) for r in py]
        try:
            got = step(py)
            if isinstance(got, ScanResult):
                failed.append(got)
        except MemoryError:
            raise
        except Exception as ex:
            failed.append(noted_failure("python", "all frameworks", getattr(step, "__name__", "a rule step"),
                                        "code findings may be duplicated or lack their route and API surface", ex))
            for r, fs in zip(py, snapshot):
                r.findings = fs
            owner = owner_framework([r.framework for r in py])
            target = next((r for r in py if r.framework == owner), py[0])
            note = ("Python rule post-processing failed; code findings may be duplicated or lack their "
                    "route and API surface")
            if note not in target.notes:
                target.notes.append(note)
    return failed
