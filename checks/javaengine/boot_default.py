"""When Spring Boot's default security applies.

Each question here accepts only a short list of plain forms; everything else is left
undecided, which the caller reports as `unknown`.
"""
from __future__ import annotations

import posixpath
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
        "spring-boot-starter-tomcat", "spring-boot-starter-jetty", "spring-boot-starter-undertow",
        "spring-boot-starter-hateoas", "spring-boot-starter-oauth2-authorization-server",
        "spring-cloud-starter-netflix-eureka-server"), "servlet"),
    **dict.fromkeys(("spring-boot-starter-webflux", "spring-webflux"), "reactive"),
}
# Spring Boot runs the servlet stack when Spring MVC is on the classpath at all, and many libraries
# bring it. So the reactive stack is certain only when every dependency is known not to.
_BOOT_GROUP = "org.springframework.boot"
_NO_MVC = {
    _BOOT_GROUP: {
        "spring-boot", "spring-boot-autoconfigure", "spring-boot-configuration-processor",
        "spring-boot-devtools", "spring-boot-starter", "spring-boot-dependencies",
        *(f"spring-boot-starter-{s}" for s in (
            "webflux", "security", "actuator", "validation", "oauth2-client", "oauth2-resource-server",
            "data-r2dbc", "data-mongodb-reactive", "data-redis-reactive", "data-cassandra-reactive",
            "data-elasticsearch", "rsocket", "json", "logging", "test", "aop", "cache", "mail", "amqp",
            "kafka", "integration", "reactor-netty"))},
    "org.springframework.cloud": {"spring-cloud-dependencies"},  # a version list, like Boot's
    "org.springframework": {
        "spring-webflux", "spring-context", "spring-core", "spring-beans", "spring-aop",
        "spring-expression", "spring-r2dbc", "spring-tx", "spring-jdbc"},
}
_NO_MVC_GROUPS = re.compile(
    r"org\.springframework\.(?:security|kafka)|io\.projectreactor(?:\..*)?|io\.r2dbc|org\.postgresql"
    r"|com\.mysql|mysql|org\.mariadb.*|com\.h2database|org\.mongodb|org\.projectlombok"
    r"|com\.fasterxml\.jackson.*|org\.slf4j|ch\.qos\.logback|org\.apache\.logging\.log4j|io\.micrometer"
    r"|org\.jetbrains\.kotlinx?(?:\..*)?|jakarta\.validation|org\.hibernate\.validator")
# build notes that say a dependency, or a script that could add one, was not read
_LOST_DEPENDENCY = re.compile(r"dependenc[^:]* not resolved|not followed")
_LOCAL_JARS = re.compile(r"""\b(?:files|fileTree)\s*[({'"]""")
# The auto-configurations that create the default chain, by stack.
DEFAULT_CONFIGS = {
    "SecurityAutoConfiguration": "servlet",
    "ServletWebSecurityAutoConfiguration": "servlet",
    "SpringBootWebSecurityAutoConfiguration": "servlet",
    "ReactiveSecurityAutoConfiguration": "reactive",
    "ReactiveWebSecurityAutoConfiguration": "reactive",
}
MENTIONS_DEFAULT = re.compile(r"\b(?:%s)\b" % "|".join(DEFAULT_CONFIGS))
EXCLUDE_KEY = "spring.autoconfigure.exclude"
# Profiles no production deployment is named after.
_NON_PROD = {"dev", "development", "local", "test", "testing", "it", "ci", "h2", "mock", "debug", "localhost"}
_PLAIN_PROFILES = re.compile(r"\s*[\w\-]+\s*(?:[,|]\s*[\w\-]+\s*)*")
_ACTIVE = "spring.profiles.active"
_INCLUDE = "spring.profiles.include"
_DEFAULT = "spring.profiles.default"
_GROUP = "spring.profiles.group"
_WEB_TYPE_KEY = "spring.main.web-application-type"
_WEB_TYPE_MENTION = re.compile(r"web[-_]?application[-_]?type", re.I)
_PLACEHOLDER = re.compile(r"\$\{|@[^@\s]+@")
# `a.b.Outer$Inner`: what an exclude item looks like when no template or expression fills it in
_CLASS_NAME = re.compile(r"[^\W\d][\w$]*(?:\.[^\W\d][\w$]*)*")
# Spring reads these relative to the working directory, which may be the repository root.
_ROOT_CONFIG = re.compile(r"(?:config/(?:[^/]+/)?)?application[^/]*\.(?:properties|yml|yaml)", re.I)
_IMPORT_KEYS = ("spring.config.import", "spring.config.location", "spring.config.additional-location")
_LOCAL_PATH = re.compile(r"(file|classpath\*?):(.*)", re.S)


def unresolved(value: str) -> bool:
    """A placeholder of Spring or of build-time resource filtering."""
    return bool(_PLACEHOLDER.search(value))


def unreadable_list(value: str) -> bool:
    """Some item of an exclude list is not written as a class name."""
    return unresolved(value) or any(
        item.strip() and not _CLASS_NAME.fullmatch(item.strip()) for item in value.split(","))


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


# string and character literals (kept), then comments (dropped)
_JAVA_TOKENS = re.compile(
    r'''("""(?:\\.|[^\\])*?"""|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')|//[^\n]*|/\*.*?\*/''', re.S)


def java_code(text: str) -> str:
    """Java source without its comments."""
    return _JAVA_TOKENS.sub(lambda m: m.group(1) or " ", text)


def may_exclude(text: str) -> bool:
    """The text of a configuration file can exclude auto-configurations."""
    return EXCLUDE_KEY in text or ("autoconfigure:" in text and "exclude" in text)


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
    if stack == "reactive" and _may_bring_mvc(model, reached, unit):
        return "", False
    for mod in (by_dir[d] for d in reached.paths):
        values = config_of(model, mod).all_values(_WEB_TYPE_KEY)
        if any(unresolved(v.value) or v.value.strip().lower() != stack for v in values):
            return "", False
        texts = [text for _, text in unread_configs(model, mod)]
        texts += [read_text_safe(model.root / r) for r in (*imported_configs(model, mod), *root_configs(model, mod))]
        if any(_WEB_TYPE_MENTION.search(text) for text in texts):
            return "", False
    return stack, False


def _may_bring_mvc(model, reached, unit: str) -> bool:
    """Something on the unit's classpath is not known to leave Spring MVC out."""
    if any(_LOST_DEPENDENCY.search(n) for n in model.notes):
        return True
    by_dir = units.modules_by_dir(model)
    modules = [by_dir[d] for d in [*reached.paths, *reached.uncertain]]
    for mod in modules:
        if mod.unresolved_project_deps:
            return True
        for group, artifact, _ in [*mod.effective_dependencies, *mod.uncertain_dependencies]:
            if mod.dir != unit and units.is_optional(mod, group, artifact):
                continue
            inside = any(o.dir != mod.dir and o.group_id is not None
                         and (group == o.group_id or group in units._SAME_GROUP)
                         for o in units._by_artifact(model).get(artifact, ()))
            if not inside and not _without_mvc(group, artifact):
                return True
    builds = {m.build_file for m in [*modules, by_dir.get("")] if m and m.build_file}
    return any(_LOCAL_JARS.search(read_text_safe(model.root / b))
               for b in sorted(builds) if b.endswith((".gradle", ".kts")))


def _without_mvc(group: str, artifact: str) -> bool:
    return (artifact in _NO_MVC.get(group, ())
            or (group == "org.springdoc" and artifact.startswith("springdoc-openapi-starter-webflux-"))
            or bool(_NO_MVC_GROUPS.fullmatch(group)))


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


def _loaded(model, mod) -> set[str]:
    base = model.root / mod.dir if mod.dir else model.root
    return {appconfig._rel(path, model.root) for _, path, _ in appconfig._candidate_files(base)}


def root_configs(model, mod) -> list[str]:
    """`application*` files at the repository root or in its `config/`, not read for this module."""
    if not mod.dir:
        return []  # the root module's own files
    loaded = _loaded(model, mod)
    return [r for r in sorted(model.all_files) if _ROOT_CONFIG.fullmatch(r) and r not in loaded]


def imported_configs(model, mod) -> list[str]:
    """Files of the repository that the module's configuration imports with `file:` or `classpath:`."""
    cfg = config_of(model, mod)
    values = [cv.value for prefix in _IMPORT_KEYS for key in cfg.keys(prefix) for cv in cfg.all_values(key)]
    found: dict[str, None] = {}
    for item in (i.strip() for v in values for i in re.split(r"[,;]", v)):
        match = _LOCAL_PATH.fullmatch(item.removeprefix("optional:"))
        if not match or unresolved(item):
            continue
        kind, path = match.groups()
        path = re.sub(r"\[\.\w+\]$", "", path.strip())  # the extension hint of `name[.properties]`
        if kind != "file" or path.startswith("//"):
            path = path.lstrip("/")
        path = posixpath.normpath(path or ".")
        for rel in sorted(model.all_files):
            if any(name == path or (_CONFIG_NAME.search(name) and (posixpath.dirname(name) or ".") == path)
                   for name in _names_of(mod, rel, kind)):
                found.setdefault(rel)
    return list(found)


def _names_of(mod, rel: str, kind: str) -> list[str]:
    """The paths a `file:` or `classpath:` location may call a repository file by."""
    if kind == "file":  # relative to the working directory: the repository root or the module
        return [rel, rel[len(mod.dir) + 1:]] if mod.dir and rel.startswith(f"{mod.dir}/") else [rel]
    at = rel.rfind("resources/")
    return [rel[at + len("resources/"):]] if at >= 0 else []


# -- exclusions in configuration files -------------------------------------------

def _profile_settings(cfg, prefix: str) -> list:
    """Every value of a profile setting, list and group forms included."""
    return [cv for key in cfg.keys(prefix) for cv in cfg.all_values(key)]


def _names(values) -> set[str]:
    return {n for cv in values for n in re.findall(r"[\w\-]+", cv.value)}


def _activation(model) -> dict:
    """What any module's configuration says about which profiles are on."""
    out = model.cache.get("profile_activation")
    if out is None:
        configs = [config_of(model, m) for m in model.modules]
        every = {p: [v for c in configs for v in _profile_settings(c, p)]
                 for p in (_ACTIVE, _INCLUDE, _DEFAULT, _GROUP)}
        plain_active = [v for v in every[_ACTIVE] if v.profile is None]
        out = model.cache["profile_activation"] = {
            "named": set().union(*(_names(v) for v in every.values())),
            "unresolved": any(unresolved(v.value) for p in (_ACTIVE, _INCLUDE) for v in every[p]),
            # `default` is replaced or switched off
            "not_default": bool(_names(plain_active) - {"default"}
                                or _names(every[_DEFAULT]) - {"default"}),
        }
    return out


def _profile_exclude(model, cfg, profile: str) -> str:
    """"on", "off" or "unknown": whether a setting in `profile` applies in production."""
    if not _PLAIN_PROFILES.fullmatch(profile):
        return "unknown"
    names = set(re.findall(r"[\w\-]+", profile))
    named = _names(v for p in (_ACTIVE, _INCLUDE, _DEFAULT, _GROUP)
                   for v in _profile_settings(cfg, p) if v.profile is None)
    if names & named:
        return "on"
    act = _activation(model)
    if names <= _NON_PROD:
        return "unknown" if names & act["named"] or act["unresolved"] else "off"
    if "default" in names and not (act["not_default"] or act["unresolved"]):
        return "on"
    return "unknown"


def config_excludes(model, mod, off: dict, undecided: list) -> None:
    """Add what the module's configuration excludes to `off` (stack -> reason) or `undecided`."""
    cfg = config_of(model, mod)

    def apply(cv) -> None:
        where = f"{cv.file}:{cv.line}"
        if unreadable_list(cv.value):
            undecided.append(f"{EXCLUDE_KEY} ({where}) could not be resolved")
            return
        for item in cv.value.split(","):
            name = item.strip().rsplit(".", 1)[-1]
            if name in DEFAULT_CONFIGS:
                off.setdefault(DEFAULT_CONFIGS[name], f"Spring Boot default security is off: {name} "
                                                      f"is excluded by {EXCLUDE_KEY} ({where})")

    for cv in cfg.get_list(EXCLUDE_KEY, plain=True) or []:
        apply(cv)
    for key in cfg.keys(EXCLUDE_KEY):
        for cv in cfg.all_values(key):
            if cv.profile is None or not (MENTIONS_DEFAULT.search(cv.value) or unreadable_list(cv.value)):
                continue
            applies = _profile_exclude(model, cfg, cv.profile)
            if applies == "on":
                apply(cv)
            elif applies == "unknown":
                undecided.append(f"profile {cv.profile} may be active and exclude the default security "
                                 f"auto-configuration ({cv.file}:{cv.line})")
    for rel in imported_configs(model, mod):
        if may_exclude(read_text_safe(model.root / rel)):
            undecided.append(f"imported config file {rel} may exclude auto-configurations")
    for rel in root_configs(model, mod):
        if may_exclude(read_text_safe(model.root / rel)):
            undecided.append(f"config file at the repository root: {rel} may exclude auto-configurations")
    basic = cfg.get("security.basic.enabled")
    if basic is not None and basic.value.strip().lower() != "true":
        undecided.append(f"security.basic.enabled ({basic.file}:{basic.line}) may turn default security off")
