"""When Spring Boot's default security applies.

Each question here accepts only a short list of plain forms; everything else is left
undecided, which the caller reports as `unknown`.
"""
from __future__ import annotations

import re
from bisect import bisect_left

from core.fsutil import read_text_safe

from checks.javaengine import config as appconfig
from checks.javaengine import units

_BUILD_OUTPUT = {"target", "build", "out", ".gradle", "bin"}
_TEST_PATH = re.compile(r"(?:^|/)src/(?:test|it|integrationTest)/|^tests?/")
_CONFIG_NAME = re.compile(r"(?:^|/)application[^/]*\.(?:properties|yml|yaml)$", re.I)

# The only artifacts that say which stack an application runs on.
_WEB_ARTIFACTS = {
    **dict.fromkeys((
        "spring-boot-starter-web", "spring-boot-starter-webmvc", "spring-webmvc",
        "spring-boot-starter-data-rest", "spring-boot-starter-web-services", "spring-boot-starter-jersey",
        "spring-boot-starter-tomcat", "spring-boot-starter-jetty", "spring-boot-starter-undertow"), "servlet"),
    **dict.fromkeys(("spring-boot-starter-webflux", "spring-webflux"), "reactive"),
}
_WEB_TYPE_KEY = "spring.main.web-application-type"
_WEB_TYPE_MENTION = re.compile(r"web[-_]?application[-_]?type", re.I)
_PLACEHOLDER = re.compile(r"\$\{|@[^@\s]+@")


def unresolved(value: str) -> bool:
    """A placeholder of Spring or of build-time resource filtering."""
    return bool(_PLACEHOLDER.search(value))


def config_of(model, mod):
    return model.config_for(f"{mod.dir}/x" if mod.dir else "x")


def unread_configs(model, mod) -> list[tuple[str, str]]:
    """(path, text) of the module's `application*` files the configuration loader did not read."""
    cache = model.cache.setdefault("unread_configs", {})
    if mod.dir not in cache:
        base = model.root / mod.dir if mod.dir else model.root
        loaded = {appconfig._rel(path, model.root) for _, path, _ in appconfig._candidate_files(base)}
        cache[mod.dir] = [(r, read_text_safe(model.root / r)) for r in other_files(model, mod)
                          if _CONFIG_NAME.search(r) and r not in loaded]
    return cache[mod.dir]


def _web_kind(artifact: str) -> str | None:
    if artifact in _WEB_ARTIFACTS:
        return _WEB_ARTIFACTS[artifact]
    return "servlet" if "webmvc" in artifact else None  # a third-party starter: not proof


def stack_of(model, reached, unit: str) -> tuple[str, bool]:
    """(the stack the unit certainly runs on, or "" when it cannot be told; True when no web
    artifact is in sight at all)."""
    by_dir = units.modules_by_dir(model)
    sure: set[str] = set()
    maybe: set[str] = set()
    for mod in model.modules:
        certain = mod.dir in reached.paths
        if not certain and mod.dir not in reached.uncertain:
            continue
        declared = [(d, certain) for d in mod.effective_dependencies]
        declared += [(d, False) for d in mod.uncertain_dependencies]
        for (group, artifact, _), declared_surely in declared:
            kind = _web_kind(artifact)
            if kind is None or (mod.dir != unit and units.is_optional(mod, group, artifact)):
                continue
            if (declared_surely and artifact in _WEB_ARTIFACTS
                    and not _may_be_excluded(mod, unit, reached.paths[mod.dir], group, artifact)):
                sure.add(kind)
            else:
                maybe.add(kind)
    if len(sure) != 1 or maybe - sure:
        return "", not (sure or maybe)
    stack = next(iter(sure))
    for mod in (by_dir[d] for d in reached.paths):
        values = config_of(model, mod).all_values(_WEB_TYPE_KEY)
        if any(unresolved(v.value) or v.value.strip().lower() != stack for v in values):
            return "", False
        if any(_WEB_TYPE_MENTION.search(text) for _, text in unread_configs(model, mod)):
            return "", False
    return stack, False


def _may_be_excluded(mod, unit: str, paths, group: str, artifact: str) -> bool:
    own = [*units.global_exclusions(mod, unit),
           *(e for e in mod.edge_exclusions.get(f"{group}:{artifact}", []) if e.artifact != artifact)]
    return any(units.excluded([*path, *own], group, artifact)[0] != "no" for path in paths)


def _module_files(model) -> dict[str, list[str]]:
    """Module dir -> its non-Java files outside test roots and build output."""
    out = model.cache.get("security_files")
    if out is None:
        out = model.cache["security_files"] = {}
        for rel in model.all_files:
            if rel.endswith(".java"):
                continue
            owner = model.module_of(rel).dir
            inner = rel[len(owner) + 1:] if owner else rel
            if "/" in inner and inner.split("/", 1)[0] in _BUILD_OUTPUT:
                continue
            if not _TEST_PATH.search(inner):
                out.setdefault(owner, []).append(rel)
    return out


def other_files(model, mod) -> list[str]:
    """The module's non-Java files, plus those in `resources` beside each source root."""
    ordered = model.cache.get("sorted_files")
    if ordered is None:
        ordered = model.cache["sorted_files"] = sorted(model.all_files)
    out = list(_module_files(model).get(mod.dir, []))
    seen = set(out)
    for root in mod.source_roots:
        beside = root.rpartition("/")[0]
        beside = f"{beside}/resources/" if beside else "resources/"
        for i in range(bisect_left(ordered, beside), len(ordered)):
            rel = ordered[i]
            if not rel.startswith(beside):
                break
            if rel not in seen:
                seen.add(rel)
                out.append(rel)
    return out
