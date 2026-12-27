"""Deployment units: which modules deploy a source file, and what reaches each of them.

A closure follows the dependency edges of a module. Build exclusions apply along every path,
so each reached module keeps the exclusion sets of the paths that lead to it. An exclusion on
an edge applies only beyond that edge's target, and a module's wildcard exclusion
(`transitive = false`) only beyond its direct dependencies.
Whether a module's own module-wide exclusions reach the consumers of that module is not known,
so they are certain only when resolving from that module. An edge that cannot be decided never counts as reached: its target is listed as uncertain, with a reason.
"""
from __future__ import annotations

from dataclasses import dataclass

from checks.javaengine.ir import iter_types
from checks.javaengine.project import Exclusion

_SAME_GROUP = {"", "${project.groupId}", "${groupId}", "${pom.groupId}"}
_BOOT = "org.springframework.boot"
_SPRING_SECURITY = "org.springframework.security"
_SPRING_GROUPS = {_BOOT, _SPRING_SECURITY}
_APPLICATION = {"SpringBootApplication", "QuarkusMain"}
_OTHER_LANGUAGES = ("kotlin", "groovy", "scala")  # their entry points are not parsed
_MAX_PATHS = 64  # distinct exclusion sets followed per module; beyond this it is uncertain


@dataclass
class Closure:
    dirs: list[str]                    # reachable module dirs, the start first
    uncertain: list[tuple[str, str]]   # (dir, reason): may be reachable


@dataclass
class Reach:
    paths: dict          # dir -> exclusion sets (frozensets), one per certain path
    uncertain: dict      # dir -> reason


@dataclass(frozen=True)
class _Declared(Exclusion):
    """An exclusion and the module whose build declares it."""
    module: str = ""


def global_exclusions(mod, start: str) -> list:
    """The module-wide exclusions of `mod` as they act on a path from `start`: as declared when
    `mod` is `start`, else uncertain, as they may not reach the module's consumers."""
    return [_Declared(e.group, e.artifact, e.certain and mod.dir == start, e.line, mod.dir)
            for e in mod.global_exclusions]


def cited(e, fallback: str) -> str:
    """Where an exclusion is, for a reason."""
    return f"line {e.line} of the build of module {label(getattr(e, 'module', fallback))}"


def label(module_dir: str) -> str:
    return module_dir or "root module"


def modules_by_dir(model) -> dict:
    out = model.cache.get("units_by_dir")
    if out is None:
        out = model.cache["units_by_dir"] = {m.dir: m for m in model.modules}
    return out


def _by_artifact(model) -> dict:
    out = model.cache.get("units_by_artifact")
    if out is None:
        out = model.cache["units_by_artifact"] = {}
        for m in model.modules:
            if m.artifact_id:
                out.setdefault(m.artifact_id, []).append(m)
    return out


def excluded(exclusions, group, artifact) -> tuple[str, object]:
    """('yes' | 'maybe' | 'no', the deciding Exclusion) for a dependency or module `group:artifact`."""
    maybe = None
    for e in sorted(exclusions, key=lambda x: (x.line, x.group or "", x.artifact or "", x.certain)):
        if e.artifact is not None and e.artifact != artifact:
            continue
        known = bool(group) and "${" not in group
        if not known and e.artifact is None and e.group in _SPRING_GROUPS:
            continue  # a module of unknown group is not one of Spring's own
        if e.group is not None and known and e.group != group:
            continue
        if e.certain and (e.group is None or known):
            return "yes", e
        maybe = maybe or e
    return ("maybe", maybe) if maybe else ("no", None)


def removes_security(e) -> bool:
    """The exclusion can match the security starter or a Spring Security artifact."""
    if e.artifact is None:
        return e.group in (None, _BOOT, _SPRING_SECURITY)
    if e.group == _SPRING_SECURITY:
        return True
    if e.artifact.startswith("spring-security-"):
        return e.group is None
    return e.group in (None, _BOOT) and (e.artifact == "spring-boot-starter-security"
                                         or e.artifact.startswith("spring-boot-starter-oauth2-"))


def _effect(model, e):
    """What an exclusion can do on a path: which modules it matches and whether it removes
    security. Exclusions with the same effect are interchangeable; None when it does nothing."""
    cache = model.cache.setdefault("units_effect", {})
    key = (e.group, e.artifact, e.certain)
    if key not in cache:
        coords = model.cache.get("units_coords")
        if coords is None:
            coords = model.cache["units_coords"] = list(dict.fromkeys(
                (m.group_id, m.artifact_id) for m in model.modules))
        hits = tuple(excluded((e,), g, a)[0] for g, a in coords)
        removes = removes_security(e)
        cache[key] = (hits, removes, e.certain) if removes or any(h != "no" for h in hits) else None
    return cache[key]


def _extend(model, ctx: dict, exclusions) -> dict:
    """`ctx` (effect -> Exclusion) with the exclusions that add an effect to it."""
    out = ctx
    for e in exclusions:
        effect = _effect(model, e)
        if effect is not None and effect not in out:
            if out is ctx:
                out = dict(ctx)
            out[effect] = e
    return out


def _wildcard(e) -> bool:
    """Certainly everything (`transitive = false`): it cuts what lies beyond a direct
    dependency, never the dependency itself."""
    return e.group is None and e.artifact is None and e.certain


def is_optional(mod, group: str, artifact: str) -> bool:
    return (group, artifact) in mod.optional_dependencies


def _edges(model, mod, root_edge: bool):
    """(target dir, certain, reason, exclusion keys, optional) for each edge out of `mod`."""
    by_dir = modules_by_dir(model)
    for p in mod.project_deps:
        if p in by_dir and p != mod.dir:
            yield p, True, "", [p], False
    for p in mod.uncertain_project_deps:
        if p in by_dir and p != mod.dir:
            yield p, False, f"project reference {p or ':'} is declared conditionally", [p], False
    declared = [(d, True) for d in mod.effective_dependencies]
    declared += [(d, False) for d in mod.uncertain_dependencies]
    for (group, artifact, _), sure in declared:
        for other in _by_artifact(model).get(artifact, ()):
            if other.dir == mod.dir:
                continue
            name = f"{group}:{artifact}" if group else artifact
            keys = [other.dir, f"{group}:{artifact}"]
            optional = is_optional(mod, group, artifact)
            if other.group_id is not None and (group == other.group_id or group in _SAME_GROUP):
                why = "" if sure else f"dependency {name} is declared conditionally"
                yield other.dir, sure, why, keys, optional
            elif other.group_id is None or "${" in group or "${" in other.group_id:
                yield other.dir, False, f"dependency {name} may be module {label(other.dir)}", keys, optional
    if root_edge and mod.build_file is None and mod.dir != "" and "" in by_dir:
        yield "", True, "", [], False


def reach(model, start: str, root_edge: bool = True) -> Reach:
    """What `start` reaches. `root_edge` False leaves out the edge to the root module that a
    module without a build file has: it shares the root's build but does not deploy its code."""
    cache = model.cache.setdefault("units_reach", {})
    if (start, root_edge) in cache:
        return cache[(start, root_edge)]
    by_dir = modules_by_dir(model)
    edge_cache = model.cache.setdefault("units_edges", {})
    states: dict[str, list] = {start: [(frozenset(), True)]}
    reasons: dict[str, str] = {}
    blocked: dict[str, object] = {}
    todo = [(start, {}, True, "")]
    while todo:
        cur, ctx, sure, why = todo.pop(0)
        mod = by_dir[cur]
        own = global_exclusions(mod, start)
        out_ctx = _extend(model, ctx, own)
        direct_ctx = _extend(model, ctx, [a for e, a in zip(mod.global_exclusions, own) if not _wildcard(e)])
        edges = edge_cache.get((cur, root_edge))
        if edges is None:
            edges = edge_cache[(cur, root_edge)] = list(_edges(model, mod, root_edge))
        for target, edge_sure, edge_why, keys, optional in edges:
            if optional and cur != start:
                continue  # an optional dependency does not reach dependants
            other = by_dir[target]
            # the edge's own exclusions start beyond its target
            hit, exclusion = excluded(direct_ctx.values(), other.group_id, other.artifact_id)
            if hit == "yes":
                blocked.setdefault(target, exclusion)
                continue
            if hit == "maybe":
                edge_sure = False
                edge_why = f"it may be excluded by the exclusion at {cited(exclusion, cur)}"
            now = sure and edge_sure
            reason = why or edge_why
            if not now:
                reasons.setdefault(target, reason)
            ectx = _extend(model, out_ctx, [_Declared(e.group, e.artifact, e.certain, e.line, cur)
                                            for k in keys for e in mod.edge_exclusions.get(k, [])])
            paths_key = frozenset(ectx.values())
            seen = states.setdefault(target, [])
            if any(now == s and ectx.keys() == {_effect(model, e) for e in c} for c, s in seen):
                continue
            if len(seen) >= _MAX_PATHS:
                reasons.setdefault(target, "too many dependency paths to follow")
                blocked.setdefault(target, None)
                continue
            seen.append((paths_key, now))
            todo.append((target, ectx, now, "" if now else reason))
    paths: dict = {}
    uncertain: dict = {}
    maven = (by_dir[start].build_file or "").endswith("pom.xml")
    for d, found in states.items():
        sure_paths = [c for c, s in found if s]
        # Maven picks one path per artifact, so an exclusion on another path may be the one used.
        disputed = maven and d in blocked and d != start
        if sure_paths and not disputed:
            paths[d] = sure_paths
        elif found:
            uncertain[d] = reasons.get(d) or "dependency paths disagree about an exclusion"
    unresolved = [r for d in states for r in by_dir[d].unresolved_project_deps]
    # an artifactId left as a placeholder can name any module of the tree
    unresolved += [a for d in states for _, a, _ in by_dir[d].effective_dependencies if "${" in a]
    if unresolved:
        why = "unresolved project reference " + ", ".join(sorted(set(unresolved)))
        for m in model.modules:
            if m.dir not in paths:
                uncertain.setdefault(m.dir, why)
    result = cache[(start, root_edge)] = Reach(paths, uncertain)
    return result


def closure(model, module_dir: str) -> Closure:
    if module_dir not in modules_by_dir(model):
        return Closure([m.dir for m in model.modules], [])
    r = reach(model, module_dir)
    return Closure(list(r.paths), [(m.dir, r.uncertain[m.dir]) for m in model.modules if m.dir in r.uncertain])


def _is_main(t, m) -> bool:
    if m.name != "main" or "static" not in m.modifiers or len(m.params) != 1:
        return False
    if "public" not in m.modifiers and t.kind != "interface":
        return False
    p = m.params[0]
    kind = p.type.replace(" ", "").replace("java.lang.", "")
    return kind in ("String[]", "String...") or (p.varargs and kind == "String")


def deployable(model, module_dir: str) -> bool:
    """The module can run on its own: a war (or possibly one), an application class or a main, or
    sources in a language whose entry points are not read."""
    cache = model.cache.get("units_deployable")
    if cache is None:
        cache = set()
        for f in model.files:
            where = model.module_of(f.path).dir
            if where in cache:
                continue
            for t in iter_types(f):
                if t.kind == "annotation":
                    continue
                names = {n.rsplit(".", 1)[-1] for a in t.annotations for n in model.index.annotation_names(a, f)}
                if names & _APPLICATION or any(_is_main(t, m) for m in t.methods):
                    cache.add(where)
                    break
        model.cache["units_deployable"] = cache
    mod = modules_by_dir(model).get(module_dir)
    if module_dir in cache or (mod and (mod.packaging == "war" or mod.packaging_uncertain)):
        return True
    other = model.cache.setdefault("units_other_language", {})
    if module_dir not in other:
        other[module_dir] = any((model.root / module_dir / "src" / "main" / x).is_dir() for x in _OTHER_LANGUAGES)
    return other[module_dir]


def _deployers(model, target: str) -> list[str]:
    """Modules that certainly reach `target`, itself included."""
    return [m.dir for m in model.modules if target in reach(model, m.dir, False).paths]


def units_for(model, rel: str) -> list[str]:
    """Dirs of the modules that deploy the code at `rel`; sorted, never empty."""
    target = model.module_of(rel).dir
    cache = model.cache.setdefault("units_for", {})
    if target not in cache:
        found = _deployers(model, target)
        units = []
        for c in found:
            own = reach(model, c, False).paths
            top = all(d in own for d in found if d != c and c in reach(model, d, False).paths)
            if top or deployable(model, c):
                units.append(c)
        cache[target] = sorted(units) or [target]
    return cache[target]


def possible_units(model, rel: str) -> list[tuple[str, str]]:
    """(dir, reason) of modules that may also deploy the code at `rel`."""
    target = model.module_of(rel).dir
    cache = model.cache.setdefault("units_possible", {})
    if target not in cache:
        found = set(_deployers(model, target))
        out = []
        for m in model.modules:
            if m.dir in found:
                continue
            why = reach(model, m.dir).uncertain.get(target)
            runs = deployable(model, m.dir)
            if why is None and m.build_unreadable and runs:
                why = "its build could not be fully read"
            if why is None:
                continue
            own = reach(model, m.dir, False).paths
            if runs or all(d in own for d in _deployers(model, m.dir)):
                out.append((m.dir, why))
        cache[target] = sorted(out)
    return cache[target]
