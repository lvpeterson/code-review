"""Go analysis model: facts from the helper (or the degraded front end)."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path

from languages.go import detector, frontend_ts
from languages.go.facts import Facts, FactsError, load_facts, merge_facts
from languages.go.helper import preflight, run_facts

_CACHE: dict[Path, "GoModel"] = {}
_LOAD_FAILED = "load-failed "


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


def prepare(target: Path, allow_degraded: bool) -> GoModel:
    root = Path(target).resolve()
    merge_note = None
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
