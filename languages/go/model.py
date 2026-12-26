"""Go analysis model: facts from the helper (or the degraded front end)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import NamedTuple

from languages.go import detector, frontend_objects, frontend_taint, frontend_ts
from languages.go.frontend_common import _is_generated, _line
from languages.go.facts import SCHEMA_VERSION, Facts, FactsError, LimitedFunction, load_facts, merge_facts
from languages.go.helper import preflight, run_facts

_CACHE: dict[Path, "GoModel"] = {}
_LOAD_FAILED = "load-failed "
_INCOMPLETE = "Go taint analysis is incomplete: single-function checks failed."
_LIST_MAX = 10
_FUNC_DECLS = ("function_declaration", "method_declaration")
# Classes whose request flows the taint rules always report (languages.go.rules_taint._RULES). A test keeps
# the two in step.
_REPORTED_REQUEST_CLASSES = frozenset({
    "sql", "command", "nosql", "ldap", "template", "xss_html", "xss_context", "xss_text_template", "xss_write",
    "path", "redirect", "ssrf", "log", "deser", "alloc"})


def _replaces_unproven(flow) -> bool:
    """True when a helper flow may stand in for the front end's unproven flow at the same (class, file, line):
    only a flow that gives a finding on its own, i.e. a request source and a class whose request flows are always
    reported. A model_write, object_id or outbound flow, or a flow of a class no rule reports, never does: the
    object rules judge those by type and by what they find, and an outbound value is reported for a few classes only."""
    return flow.source.kind == "request" and flow.cls in _REPORTED_REQUEST_CLASSES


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
        calls=[x for x in facts.calls if not dead(x.file)],
        composites=[x for x in facts.composites if not dead(x.file)],
        compares=[x for x in facts.compares if not dead(x.file)],
        assigns=[x for x in facts.assigns if not dead(x.file)],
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
    structs: list       # front-end structs (schema dicts) used by the full-set declarations
    responses: list     # front-end responses inside full-set declarations, with helper function ids


_NOT_FOLLOWED = ("Values passed to or returned by them were not followed for XSS, logging, deserialization "
                 "and object ids.")


def _skipped(file: str, skip: list[str]) -> bool:
    return any(_under(file, d) for d in skip)


def _generated_file(root: Path, rel: str, cache: dict) -> bool:
    """True when the file starts with the standard "Code generated ... DO NOT EDIT" marker."""
    if rel not in cache:
        try:
            cache[rel] = _is_generated((root / rel).read_bytes())
        except OSError:
            cache[rel] = False
    return cache[rel]


def _name(fn: str | None, file: str, line: int) -> str:
    return f"{fn or 'package var'} ({file}:{line})"


def _rerun(root: Path, facts: Facts, skip: list[str]) -> Rerun:
    """Front-end single-function flows, structs and responses next to the helper's facts.

    The front end runs over EVERY declaration (one parse of the tree) and its flows are kept as follows:

    * limited functions (the helper did not fully analyse them) and functions the helper never loaded (files
      excluded by a build constraint): every flow, and their responses and structs;
    * every other function: only ``unproven`` flows whose (class, sink file, sink line) has no helper flow.
      The helper follows values it analysed; what crosses into a function it could not analyse, or arrives
      from code nobody calls, stays a REVIEW flow here.

    ``skip`` lists module dirs the front end covers with its own facts (load failed). ``incomplete`` is true
    when a full-set declaration, or a whole part, could not be analysed by the front end: it is named in a
    note and never treated as clean."""
    if "." in skip:
        return Rerun([], [], False, [], [])
    lims = [x for x in facts.limited_functions if not x.file.endswith("_test.go")]   # the front end never reads tests
    # A function of a generated file ("Code generated ... DO NOT EDIT") is never read by the front end: it is
    # named in a note of its own and does not make the scan incomplete. Another reason still does.
    gen_cache: dict[str, bool] = {}
    is_gen = [_generated_file(root, x.file, gen_cache) for x in lims]
    gen_lims = [x for x, g in zip(lims, is_gen) if g]
    lims = [x for x, g in zip(lims, is_gen) if not g]
    ix = frontend_taint.Index.load(root, None)
    bad_files = {d.rpartition(": ")[0] for d in ix.diagnostics
                 if d.endswith(": unreadable") or d.endswith(": syntax error")}
    by_file: dict[str, list] = {}
    for d in ix.decls:
        by_file.setdefault(d.fi.rel, []).append(d)
    known = {(f.file, f.start_line): fid for fid, f in facts.functions.items()}
    helper_id: dict[tuple, str] = {}                  # (file, front-end function id) -> helper function id
    ranges: dict[str, list[tuple[int, int]]] = {}     # file -> line ranges whose flows are all kept
    full: set = set()                                 # (file, line) of the declarations kept whole
    names: dict[tuple, list[str]] = {}                # full-set declaration -> display names
    lf_of: dict[tuple, list[LimitedFunction]] = {}
    missed: list[str] = []
    limited_keys: set = set()

    def miss(name: str) -> None:
        if name not in missed:
            missed.append(name)

    for lf in lims:
        decls = _find_decls(by_file, lf)
        if not decls:
            if lf.function.endswith(".init") and lf.start_line == lf.end_line == 1:
                continue    # the implicit package initializer of a package without initializers
            miss(_name(lf.function, lf.file, lf.start_line))
            continue
        if lf.file in bad_files:
            miss(_name(lf.function, lf.file, lf.start_line))
        for d in decls:
            key = (d.fi.rel, _decl_lines(d)[0])
            full.add(key)
            limited_keys.add(key)
            lf_of.setdefault(key, []).append(lf)
            names.setdefault(key, []).append(_name(lf.function, lf.file, lf.start_line))
            if d.fn_id and d.node.type in _FUNC_DECLS:
                helper_id[(d.fi.rel, d.fn_id)] = lf.function
                ranges.setdefault(d.fi.rel, []).append(_decl_lines(d))
            else:
                ranges.setdefault(d.fi.rel, []).append((lf.start_line, lf.end_line))
    live = [d for d in ix.decls if not _skipped(d.fi.rel, skip)]
    # A file the helper shows no sign of having loaded: no function of it, and no limited entry (a package
    # initializer entry included). The facts list no loaded files, so this is judged per file, and it holds for a
    # file with only variables, types or routes registered in init as well.
    seen_files = {f.file for f in facts.functions.values()} | {x.file for x in facts.limited_functions}
    excluded_files: list[str] = []
    sure_files: set = set()                           # excluded for a function the helper does not know
    for d in live:
        key = (d.fi.rel, _decl_lines(d)[0])
        unknown_func = d.node.type in _FUNC_DECLS and key not in known and key not in limited_keys
        if unknown_func or d.fi.rel not in seen_files:
            if unknown_func:
                sure_files.add(d.fi.rel)
            if d.fi.rel not in excluded_files:
                excluded_files.append(d.fi.rel)
    for d in live:
        key = (d.fi.rel, _decl_lines(d)[0])
        if key in limited_keys:
            continue
        if d.fi.rel in excluded_files:
            full.add(key)
            ranges.setdefault(d.fi.rel, []).append(_decl_lines(d))
            names.setdefault(key, []).append(_name(d.fn_id or d.name, d.fi.rel, key[1]))
        elif d.fn_id and key in known:
            helper_id[(d.fi.rel, d.fn_id)] = known[key]
    rest = {(d.fi.rel, _decl_lines(d)[0]) for d in live} - full
    rest_names = [_name(d.fn_id or d.name, d.fi.rel, _decl_lines(d)[0]) for d in live
                  if (d.fi.rel, _decl_lines(d)[0]) in rest]
    rest_fn = {(d.fi.rel, _decl_lines(d)[0]): known.get((d.fi.rel, _decl_lines(d)[0])) or d.fn_id or d.name for d in live
               if (d.fi.rel, _decl_lines(d)[0]) in rest}
    full_names = [n for k in sorted(names) for n in names[k]]
    notes: list[str] = []
    incomplete = False

    # -- flows
    flows: list = []
    fe_limited: list = []
    try:
        if full:
            flows, fe_limited, _diags = frontend_taint.analyze_scan(root, None, full, index=ix)
    except Exception as ex:
        notes.append(f"single-function flow checks failed for limited functions: {ex} (not analysed: "
                     f"{_listed(full_names + rest_names if rest else full_names)})")
        incomplete = True
        flows = []
        rest = set() if rest else rest
    for x in fe_limited:
        if x["reason"] == "analysis failed" or x.get(frontend_taint._DROPPED):
            for n in names.get((x["file"], x["start_line"]), []):
                miss(n)
    unproven: list = []
    if rest:
        try:
            more, more_lim, _d = frontend_taint.analyze_scan(root, None, rest, index=ix, with_unproven=True)
            for x in more_lim:
                if x["reason"] == "analysis failed" or x.get(frontend_taint._DROPPED):
                    miss(_name(rest_fn.get((x["file"], x["start_line"])), x["file"], x["start_line"]))
            have = {(f.cls, f.sink.file, f.sink.line) for f in facts.flows if _replaces_unproven(f)}
            unproven = [fl for fl in more if fl["source"]["kind"] == "unproven"
                        and (fl["class"], fl["sink"]["file"], fl["sink"]["line"]) not in have]
        except Exception as ex:
            notes.append(f"single-function flow checks failed for the other functions: {ex} (not analysed: "
                         f"{_listed(rest_names)})")
            incomplete = True

    # -- objects (structs and responses of the full set; persisted over the whole index)
    structs: list = []
    responses: list = []
    if full:
        failed_objs: list = []
        pos = {(s.file, s.line) for s in facts.structs.values() if s.persisted}
        extra = {(pkg.dir, name) for pkg in ix.pkgs.values() for name, (spec, fi) in pkg.types.items()
                 if (fi.rel, _line(spec)) in pos}
        try:
            structs, responses = frontend_objects.extract_objects(
                root, None, index=ix, only=full, failed=failed_objs, persist_all=True, persisted_extra=extra)
        except Exception as ex:
            notes.append(f"single-function object checks failed for limited functions: {ex} (responses and "
                         f"structs not analysed: {_listed(full_names)})")
            incomplete = True
        for key in failed_objs:
            for n in names.get(key, []):
                miss(n)
        spans = [(f, lo, hi) for f, rs in ranges.items() for lo, hi in rs]
        responses = [r for r in responses if any(r["file"] == f and lo <= r["line"] <= hi for f, lo, hi in spans)]
        for r in responses:
            r["function"] = helper_id.get((r["file"], r["function"]))

    # -- merge: the helper's ids for functions and structs
    struct_ids: dict[str, str] = {}
    by_pos = {(s.file, s.line): s.id for s in facts.structs.values()}
    for pkg in ix.pkgs.values():
        for name, (spec, fi) in pkg.types.items():
            sid = by_pos.get((fi.rel, _line(spec)))
            if sid:
                struct_ids[f"{pkg.dir}.{name}"] = sid
    keep = []
    for fl in flows:
        sink = fl["sink"]
        if any(sink["file"] == f and lo <= sink["line"] <= hi for f, lo, hi in
               [(f, lo, hi) for f, rs in ranges.items() for lo, hi in rs]):
            keep.append(fl)
    for fl in keep + unproven:
        for end in ("source", "sink"):
            pt = fl[end]
            pt["function"] = helper_id.get((pt["file"], pt["function"]))
        if fl["type"] is not None:
            fl["type"] = struct_ids.get(fl["type"], fl["type"])
    keep += unproven

    if lims:
        dirs = sorted({x.file.rpartition("/")[0] or "." for x in lims})
        notes.insert(0, f"taint limited to single functions for {len(lims)} function(s) in: {_listed(dirs)}; "
                        f"limited functions: {_listed([_name(x.function, x.file, x.start_line) for x in lims])}. "
                        + _NOT_FOLLOWED)
    # A file the helper shows no function of is named only when something says it was left out of the build (a
    # constraint, a GOOS or GOARCH suffix, cgo) or when it gave a flow or a response: a plain file of package
    # variables and types is not noise worth a note.
    gave = {fl["sink"]["file"] for fl in keep} | {fl["source"]["file"] for fl in keep} | \
        {r["file"] for r in responses}
    by_rel = {d.fi.rel: d.fi for d in live}
    named = [f for f in excluded_files if f in sure_files or f in gave or _build_constrained(by_rel[f])]
    if named:
        notes.append(f"Go files excluded from the build or not loaded by the helper ({len(named)}): "
                     f"{_listed(named)}; they were analysed by the front end only and their routes are "
                     "not listed. " + _NOT_FOLLOWED)
    if gen_lims:
        gen_files = sorted({x.file for x in gen_lims})
        notes.append(f"generated, not analysed: {len(gen_lims)} function(s) in {_listed(gen_files)}")
    if missed:
        notes.append(f"single-function checks could not analyse {len(missed)} function(s) "
                     f"(not analysed): {_listed(missed)}")
    return Rerun(keep, notes, incomplete or bool(missed), structs, responses)


_GOOS = ("aix", "android", "darwin", "dragonfly", "freebsd", "hurd", "illumos", "ios", "js", "linux", "nacl",
         "netbsd", "openbsd", "plan9", "solaris", "wasip1", "windows", "zos")
_GOARCH = ("386", "amd64", "amd64p32", "arm", "armbe", "arm64", "arm64be", "loong64", "mips", "mipsle", "mips64",
           "mips64le", "mips64p32", "mips64p32le", "ppc", "ppc64", "ppc64le", "riscv", "riscv64", "s390", "s390x",
           "sparc", "sparc64", "wasm")
_CONSTRAINT = re.compile(rb"^[ \t]*//[ \t]*(?:go:build|\+build)\b", re.M)
_CGO = re.compile(rb'^[ \t]*import[ \t]+"C"|^[ \t]*"C"[ \t]*$', re.M)


def _build_constrained(fi) -> bool:
    """The file has a build constraint, a GOOS or GOARCH name suffix, or imports ``C``."""
    stem = fi.rel.rsplit("/", 1)[-1][:-3].split("_")
    if len(stem) > 1 and (stem[-1] in _GOOS or stem[-1] in _GOARCH):
        return True
    return bool(_CONSTRAINT.search(fi.src) or _CGO.search(fi.src))


def _fe_facts(flows=(), structs=(), responses=()) -> Facts:
    doc = {"schema_version": SCHEMA_VERSION, "producer": frontend_ts.PRODUCER, "go_version": None,
           "modules": [], "unresolved_modules": [], "diagnostics": [], "functions": [], "routers": [],
           "routes": [], "middleware_uses": [], "root_wrappers": [], "notes": [], "flows": list(flows),
           "structs": list(structs), "responses": list(responses), "limited_functions": [],
           "calls": [], "composites": [], "compares": [], "assigns": []}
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
        try:
            rr = _rerun(root, facts, dirs)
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
    if any(n.startswith("watch facts failed") for n in notes):
        degraded = _combine(degraded, "Go config rules incomplete: watch facts failed.")
    model = GoModel(root=root, facts=facts, degraded=degraded, notes=notes)
    _CACHE[root] = model
    return model


def get_model(target: Path) -> GoModel:
    root = Path(target).resolve()
    cached = _CACHE.get(root)
    if cached is not None:
        return cached
    return prepare(root, False)
