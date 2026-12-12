"""Go analysis model: facts from the helper (or the degraded front end)."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path

from languages.go import detector, frontend_taint, frontend_ts
from languages.go.facts import SCHEMA_VERSION, Facts, FactsError, LimitedFunction, load_facts, merge_facts
from languages.go.helper import preflight, run_facts

_CACHE: dict[Path, "GoModel"] = {}
_LOAD_FAILED = "load-failed "
_INCOMPLETE = "Go taint analysis is incomplete: single-function checks failed."
_LIST_MAX = 10
_FUNC_DECLS = ("function_declaration", "method_declaration")


@dataclass
class GoModel:
    root: Path
    facts: Facts
    degraded: str | None
    notes: list[str] = field(default_factory=list)
    cache: dict = field(default_factory=dict)


def clear_cache() -> None:
    _CACHE.clear()


def _under(file: str, d: str) -> bool:
    return d == "." or file == d or file.startswith(d.rstrip("/") + "/")


def _owner(file: str, dirs: list[str]) -> str | None:
    """Deepest module dir containing the file ("." only as a last resort)."""
    best = None
    for d in dirs:
        if _under(file, d) and (best is None or best == "." or (d != "." and len(d) > len(best))):
            best = d
    return best


def _drop_dirs(facts: Facts, failed: list[str], all_dirs: list[str]) -> Facts:
    """Remove facts owned by the failed module dirs, so the front end's facts
    for those dirs cannot collide with them."""
    def dead(file: str) -> bool:
        return _owner(file, all_dirs) in failed

    return replace(
        facts,
        functions={i: f for i, f in facts.functions.items() if not dead(f.file)},
        routers={i: r for i, r in facts.routers.items() if not dead(r.file)},
        routes=[r for r in facts.routes if not dead(r.file)],
        middleware_uses=[u for u in facts.middleware_uses if not dead(u.file)],
        root_wrappers=[w for w in facts.root_wrappers if not dead(w.file)],
        # A flow follows its source and sink; hops alone never drop it.
        flows=[x for x in facts.flows if not dead(x.source.file) and not dead(x.sink.file)],
        structs={i: s for i, s in facts.structs.items() if not dead(s.file)},
        responses=[r for r in facts.responses if not dead(r.file)],
        limited_functions=[x for x in facts.limited_functions if not dead(x.file)],
        notes=[n for n in facts.notes if not n.startswith(_LOAD_FAILED)],
    )


def _combine(*reasons: str | None) -> str | None:
    parts = [r for r in reasons if r]
    return " ".join(parts) if parts else None


def _listed(items: list[str]) -> str:
    """At most ten items, then ``and <k> more``."""
    text = ", ".join(items[:_LIST_MAX])
    rest = len(items) - _LIST_MAX
    return f"{text} and {rest} more" if rest > 0 else text


def _decl_lines(d) -> tuple[int, int]:
    return d.node.start_point[0] + 1, d.node.end_point[0] + 1


def _find_decls(by_file: dict, lf: LimitedFunction) -> list:
    """The front end's declarations for a helper limited function. A function or method starts at the
    same line in both producers. A package-level variable is a spec for the helper and the whole
    ``var`` declaration for the front end, so those match by overlap."""
    decls = by_file.get(lf.file, [])
    exact = [d for d in decls if d.node.type in _FUNC_DECLS and _decl_lines(d)[0] == lf.start_line]
    if exact:
        return exact
    found = []
    for d in decls:
        if d.node.type in _FUNC_DECLS:
            continue
        start, end = _decl_lines(d)
        if start <= lf.end_line and end >= lf.start_line:
            found.append(d)
    return found


def _rerun_limited(root: Path, limited: list[LimitedFunction]) -> tuple[list, list[str], bool]:
    """Front-end single-function flows for the functions the helper did not fully analyse.

    Returns ``(flows, notes, incomplete)``. ``incomplete`` is true when a limited function could not be
    analysed by the front end either (not found, unreadable or unparsable file, analysis failed): it is
    named in a note and never treated as clean."""
    lims = [x for x in limited if not x.file.endswith("_test.go")]   # the front end never reads tests
    if not lims:
        return [], [], False
    dirs = sorted({x.file.rpartition("/")[0] or "." for x in lims})
    ix = frontend_taint.Index.load(root, dirs)
    bad_files = {d.rpartition(": ")[0] for d in ix.diagnostics
                 if d.endswith(": unreadable") or d.endswith(": syntax error")}
    by_file: dict[str, list] = {}
    for d in ix.decls:
        by_file.setdefault(d.fi.rel, []).append(d)
    only: set = set()
    helper_id: dict[str, str] = {}      # front-end function id -> helper function id
    ranges: dict[tuple, list[tuple[int, int]]] = {}   # package-level declaration -> limited line ranges
    lf_of: dict[tuple, list[LimitedFunction]] = {}
    missed: list[LimitedFunction] = []
    for lf in lims:
        decls = _find_decls(by_file, lf)
        if not decls:
            if lf.function.endswith(".init") and lf.start_line == lf.end_line == 1:
                continue    # the implicit package initializer of a package without initializers
            missed.append(lf)
            continue
        if lf.file in bad_files:
            missed.append(lf)
        for d in decls:
            key = (d.fi.rel, _decl_lines(d)[0])
            only.add(key)
            lf_of.setdefault(key, []).append(lf)
            if d.fn_id and d.node.type in _FUNC_DECLS:
                helper_id[d.fn_id] = lf.function
            else:
                ranges.setdefault(key, []).append((lf.start_line, lf.end_line))
    flows, fe_limited, _diags = frontend_taint.analyze_scan(root, dirs, only, index=ix)
    for x in fe_limited:
        if x["reason"] == "analysis failed" or x.get(frontend_taint._DROPPED):
            missed.extend(lf_of.get((x["file"], x["start_line"]), []))
    keep = []
    for fl in flows:
        for end in ("source", "sink"):
            pt = fl[end]
            pt["function"] = helper_id.get(pt["function"])
        keep.append(fl)
    if ranges:
        # a package-level declaration can hold specs the helper did finish: only the limited ones count
        inside = [fl for fl in keep if fl["sink"]["function"] is not None
                  or any(lo <= fl["sink"]["line"] <= hi
                         for k, rs in ranges.items() if k[0] == fl["sink"]["file"] for lo, hi in rs)]
        keep = inside
    notes = []
    notes.append(f"taint limited to single functions for {len(lims)} function(s) in: " + _listed(dirs))
    miss_names = []
    for lf in missed:
        name = f"{lf.function} ({lf.file}:{lf.start_line})"
        if name not in miss_names:
            miss_names.append(name)
    if miss_names:
        notes.append(f"single-function checks could not analyse {len(miss_names)} limited function(s) "
                     f"(not analysed): {_listed(miss_names)}")
    return keep, notes, bool(miss_names)


def _flow_objects(raw: list) -> list:
    doc = {"schema_version": SCHEMA_VERSION, "producer": frontend_ts.PRODUCER, "go_version": None,
           "modules": [], "unresolved_modules": [], "diagnostics": [], "functions": [], "routers": [],
           "routes": [], "middleware_uses": [], "root_wrappers": [], "notes": [], "flows": raw,
           "structs": [], "responses": [], "limited_functions": []}
    return load_facts(doc).flows


def prepare(target: Path, allow_degraded: bool) -> GoModel:
    root = Path(target).resolve()
    merge_note = None
    rerun_notes_all: list[str] = []
    outcome = preflight(root, allow_degraded)
    degraded = outcome.reason
    if outcome.binary is None:
        facts = load_facts(frontend_ts.extract_facts(root))
    else:
        facts = load_facts(run_facts(outcome, root))
        failed = [n[len(_LOAD_FAILED):] for n in facts.notes if n.startswith(_LOAD_FAILED)]
        dirs = list(outcome.degraded_dirs) + [d for d in failed if d not in outcome.degraded_dirs]
        if failed:
            mod_dirs = [m.dir for m in facts.modules] + failed
            facts = _drop_dirs(facts, failed, mod_dirs)
            degraded = _combine(
                degraded,
                "Go modules analysed without the helper (load failed): "
                f"{', '.join(failed)}; their findings are marked REVIEW.",
            )
        if facts.limited_functions:
            try:
                raw, rerun_notes, incomplete = _rerun_limited(root, facts.limited_functions)
                facts = replace(facts, flows=facts.flows + _flow_objects(raw))
                rerun_notes_all.extend(rerun_notes)
                if incomplete:
                    degraded = _combine(degraded, _INCOMPLETE)
            except Exception as ex:
                rerun_notes_all.append(f"single-function checks failed for limited functions: {ex}")
                degraded = _combine(degraded, _INCOMPLETE)
        if dirs:
            try:
                facts = merge_facts(facts, load_facts(frontend_ts.extract_facts(root, dirs)))
            except FactsError as ex:
                merge_note = f"front-end facts for {', '.join(dirs)} could not be merged: {ex}"
                degraded = _combine(degraded, "Go modules not analysed (fact merge failed): "
                                    f"{', '.join(dirs)}; their routes are missing.")

    notes: list[str] = []
    if merge_note:
        notes.append(merge_note)
    if facts.unresolved_modules:
        notes.append("unresolved Go modules (name matching, REVIEW): "
                     + ", ".join(facts.unresolved_modules))
    notes.extend(rerun_notes_all)
    notes.extend(facts.diagnostics)
    notes.extend(n for n in facts.notes if not n.startswith(_LOAD_FAILED))
    for path in detector.unrecognised_routers(root):
        notes.append(f"unrecognised Go router {path}: its routes are not listed")
    model = GoModel(root=root, facts=facts, degraded=degraded, notes=notes)
    _CACHE[root] = model
    return model


def get_model(target: Path) -> GoModel:
    root = Path(target).resolve()
    cached = _CACHE.get(root)
    if cached is not None:
        return cached
    return prepare(root, False)
