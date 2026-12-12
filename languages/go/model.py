"""Go analysis model: facts from the helper (or the degraded front end)."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import NamedTuple

from languages.go import detector, frontend_objects, frontend_taint, frontend_ts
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


class Rerun(NamedTuple):
    flows: list
    notes: list
    incomplete: bool
    structs: list       # front-end structs (schema dicts) used by the limited functions
    responses: list     # front-end responses inside limited declarations, with helper function ids


def _rerun_limited(root: Path, limited: list[LimitedFunction]) -> Rerun:
    """Front-end single-function flows, structs and responses for the functions the helper did not fully
    analyse (the helper emits no structs or responses from functions limited as ``types unresolved`` or
    ``analysis failed``).

    ``incomplete`` is true when a limited function could not be analysed by the front end either (not
    found, unreadable or unparsable file, analysis failed, objects not extractable): it is named in a
    note and never treated as clean."""
    lims = [x for x in limited if not x.file.endswith("_test.go")]   # the front end never reads tests
    if not lims:
        return Rerun([], [], False, [], [])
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
    failed_objs: list = []
    structs, responses = frontend_objects.extract_objects(root, dirs, index=ix, only=only, failed=failed_objs)
    for key in failed_objs:
        missed.extend(lf_of.get(key, []))
    spans = [(x.file, x.start_line, x.end_line) for x in lims]
    responses = [r for r in responses
                 if any(r["file"] == f and lo <= r["line"] <= hi for f, lo, hi in spans)]
    for r in responses:
        r["function"] = helper_id.get(r["function"])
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
    return Rerun(keep, notes, bool(miss_names), structs, responses)


def _fe_facts(flows=(), structs=(), responses=()) -> Facts:
    doc = {"schema_version": SCHEMA_VERSION, "producer": frontend_ts.PRODUCER, "go_version": None,
           "modules": [], "unresolved_modules": [], "diagnostics": [], "functions": [], "routers": [],
           "routes": [], "middleware_uses": [], "root_wrappers": [], "notes": [], "flows": list(flows),
           "structs": list(structs), "responses": list(responses), "limited_functions": []}
    return load_facts(doc)


def _add_rerun_objects(facts: Facts, rr: Rerun) -> Facts:
    """Add the front end's flows, responses and structs for limited functions. A front-end struct is
    matched to a helper struct by file and line: the helper's struct is kept (never replaced) and only
    becomes persisted when the front end sees a limited function persist it. A response the helper
    already has (same file, line and type) is not added twice."""
    fe = _fe_facts(rr.flows, rr.structs, rr.responses)
    by_pos = {(s.file, s.line): s.id for s in facts.structs.values()}
    ids: dict[str, str] = {}
    for s in fe.structs.values():
        ids[s.id] = by_pos.get((s.file, s.line), s.id)
    structs = dict(facts.structs)
    for s in fe.structs.values():
        target = ids[s.id]
        if target in facts.structs:
            if s.persisted and not facts.structs[target].persisted:
                structs[target] = replace(facts.structs[target], persisted=True)
        elif target not in structs:
            fields = [replace(f, type_ref=ids.get(f.type_ref, f.type_ref)) for f in s.fields]
            structs[target] = replace(s, fields=fields)
    have = {(r.file, r.line, r.type) for r in facts.responses}
    responses = list(facts.responses)
    for r in fe.responses:
        r = replace(r, type=ids.get(r.type, r.type))
        if (r.file, r.line, r.type) not in have:
            have.add((r.file, r.line, r.type))
            responses.append(r)
    return replace(facts, flows=facts.flows + fe.flows, structs=structs, responses=responses)


def _in(span, file: str, line: int) -> bool:
    return span.file == file and span.start_line <= line <= span.end_line


def _front_end_limit_notes(fe: Facts) -> list[str]:
    """Name the functions the front end could not fully analyse. One that gave no flow was not analysed."""
    lims = [x for x in fe.limited_functions if not x.file.endswith("_test.go")]
    if not lims:
        return []

    def has_flow(x) -> bool:
        return any(_in(x, f.sink.file, f.sink.line) or _in(x, f.source.file, f.source.line)
                   for f in fe.flows)

    def name(x) -> str:
        return f"{x.function} ({x.file}:{x.start_line})"

    notes = [f"Go front end limited its analysis of {len(lims)} function(s) ({_reasons(lims)}): "
             + _listed([name(x) for x in lims])]
    bare = [x for x in lims if not has_flow(x)]
    if bare:
        notes.append(f"Go front end gave no flows for {len(bare)} limited function(s), so they were "
                     "not analysed: " + _listed([name(x) for x in bare]))
    return notes


def _reasons(lims) -> str:
    out: dict[str, int] = {}
    for x in lims:
        out[x.reason] = out.get(x.reason, 0) + 1
    return ", ".join(f"{r}: {n}" for r, n in sorted(out.items()))


def prepare(target: Path, allow_degraded: bool) -> GoModel:
    root = Path(target).resolve()
    merge_note = None
    rerun_notes_all: list[str] = []
    outcome = preflight(root, allow_degraded)
    degraded = outcome.reason
    if outcome.binary is None:
        facts = load_facts(frontend_ts.extract_facts(root))
        rerun_notes_all.extend(_front_end_limit_notes(facts))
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
                rr = _rerun_limited(root, facts.limited_functions)
                facts = _add_rerun_objects(facts, rr)
                rerun_notes_all.extend(rr.notes)
                if rr.incomplete:
                    degraded = _combine(degraded, _INCOMPLETE)
            except Exception as ex:
                rerun_notes_all.append(f"single-function checks failed for limited functions: {ex}")
                degraded = _combine(degraded, _INCOMPLETE)
        if dirs:
            try:
                fe = load_facts(frontend_ts.extract_facts(root, dirs))
                facts = merge_facts(facts, fe)
                rerun_notes_all.extend(_front_end_limit_notes(fe))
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
