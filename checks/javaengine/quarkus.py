"""Quarkus HTTP permissions and related auth settings of a deployment unit.

A setting counts as read only when it is a plain literal in the unit's
`src/main/resources/application.properties`, `application.yaml`/`.yml` or
`META-INF/microprofile-config.properties`. Anything that may change it and cannot be evaluated
(a placeholder, a profile that may be production, another file, an environment variable, a
configuration source in code) leaves it unresolved, with a reason.

Matching knows exact paths and `/p/*` prefixes only; any other form is unresolved. The path
given to `permission_verdict` is the whole request path, `quarkus.http.root-path` included.

Quarkus checks HTTP permissions only when a security extension is in the build. Unless one is
certainly on the unit's runtime classpath, nothing here reads as protected.
"""
from __future__ import annotations

import itertools
import re
from dataclasses import dataclass, field

from core.fsutil import read_text_safe

from checks.javaengine import units
from checks.javaengine.auth import AuthVerdict
from checks.javaengine.boot_default import java_code
from checks.javaengine.project import _is_test_path

_HTTP = "quarkus.http.auth."
_JAXRS = "quarkus.security.jaxrs."
_DENY_UNANNOTATED = _JAXRS + "deny-unannotated-endpoints"
_DEFAULT_ROLES = _JAXRS + "default-roles-allowed"
_PROACTIVE = _HTTP + "proactive"
_ROOT_PATH = "quarkus.http.root-path"
_PLAIN_DEFAULT_ROLES = "quarkus.security.default-roles-allowed"
_RESOURCES = "src/main/resources/"
# Where a literal counts, with the ordinal of the source.
_SOURCES = {_RESOURCES + "application.properties": 250, _RESOURCES + "application.yaml": 250,
            _RESOURCES + "application.yml": 250,
            _RESOURCES + "META-INF/microprofile-config.properties": 100}
_LIST_PROPS = {"paths", "methods", "roles-allowed", "default-roles-allowed"}
_PERMISSION_PROPS = {"paths", "policy", "methods", "enabled", "shared", "auth-mechanism"}
_BUILTIN = {"permit": "public", "deny": "protected", "authenticated": "protected"}
_METHODS = {"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE"}
_SEGMENT = r'(?:"[^"]*"|[^."\[\]]+)(?:\[\d+\])?'
_KEY = re.compile(rf"{_SEGMENT}(?:\.{_SEGMENT})*")
_BAD_VALUE = re.compile(r"\$\{|\\|@[\w.\-]+@")
_PATH_SEGMENT = re.compile(r"[A-Za-z0-9._~\-!&'()+,=:]+")

# Other places that can set these keys: environment variables, system properties.
_OUTSIDE = re.compile(
    r"QUARKUS_(?:HTTP_AUTH|HTTP_ROOT_PATH|SECURITY_JAXRS|SECURITY_DEFAULT_ROLES|REST_PATH|RESTEASY_PATH|"
    r"RESTEASY_REACTIVE_PATH|CONFIG_LOCATIONS|CONFIG_PROFILE_PARENT)"
    r"|SMALLRYE_CONFIG_LOCATIONS"
    r"|-Dquarkus\.(?:http\.auth|http\.root-path|security\.jaxrs|security\.default-roles|config\.|profile"
    r"|(?:rest|resteasy|resteasy-reactive)\.path)"
    r"|-Dsmallrye\.config\."
    r"|(?<!</)(?:QUARKUS_PROFILE|MP_CONFIG_PROFILE|mp\.config\.profile|quarkus\.profile)"
    r"(?![ \t]*[=:>][ \t]*[\"']?prod(?![\w,\-]))")
# A .env file may also spell a key as in the application files, or in lower case.
_ENV_FILE_KEY = re.compile(r"(?i)quarkus[._]+(?:http[._]+(?:auth|root[._\-]*path)|security[._]+(?:jaxrs|default[._\-]*roles)"
    r"|(?:rest|resteasy|resteasy[._\-]*reactive)[._]+path)")
_DEPLOY_SUFFIXES = (".env", ".yml", ".yaml", ".sh", ".properties", ".xml", ".conf", ".config",
                    ".json", ".toml", ".gradle", ".kts", ".cmd", ".bat", ".ps1", ".tpl")
_MAX_DEPLOY_BYTES = 1_000_000
_SOURCE_SUFFIXES = (".java", ".kt", ".groovy", ".scala")
_CODE = re.compile(
    r"\b(?:ConfigSource|ConfigSourceProvider|ConfigSourceFactory|ConfigurableConfigSourceFactory"
    r"|ConfigSourceInterceptor|ConfigSourceInterceptorFactory|ConfigBuilderCustomizer"
    r"|SmallRyeConfigBuilderCustomizer)\b"
    r"|io\.quarkus\.vertx\.http\.(?:runtime\.)?security\.(?:HttpSecurity\b|\*)"
    r"|setProperty\(\s*\"(?:quarkus|smallrye|mp\.config)\.")
_SERVICES = re.compile(
    r"META-INF/services/(?:org\.eclipse\.microprofile\.config\.|io\.smallrye\.config\.)")
_REMOTE_SOURCES = ("quarkus-kubernetes-config", "quarkus-spring-cloud-config-client",
                   "quarkus-config-consul", "quarkus-config-etcd", "quarkus-config-jdbc",
                   "quarkus-config-zookeeper")
# io.quarkus extensions that bring in quarkus-security, which provides the security capability.
_SECURITY_EXTENSIONS = frozenset({
    "quarkus-security", "quarkus-oidc", "quarkus-smallrye-jwt", "quarkus-elytron-security-properties-file",
    "quarkus-elytron-security-jdbc", "quarkus-elytron-security-ldap", "quarkus-elytron-security-oauth2",
    "quarkus-security-jpa", "quarkus-security-jpa-reactive", "quarkus-security-webauthn",
    "quarkus-keycloak-authorization"})
_NOT_ENFORCED = ("no security extension is shown to be present; "
                 "Quarkus does not enforce HTTP permissions without one")
_MAX_CASES = 500
_OTHER = "\0"


@dataclass
class Permission:
    name: str
    paths: list[str]                # absolute; as written when the form is not understood
    methods: list[str] | None
    policy: str
    roles: list[str] | None
    enabled: bool | None
    shared: bool
    resolved: bool
    reason: str
    file: str
    line: int


@dataclass
class QuarkusAuth:
    present: bool
    permissions: list[Permission]
    deny_unannotated: bool | None
    default_roles: list[str] | None   # None: not set; []: set but unreadable
    proactive: bool | None
    reason: str                       # set: something may change any of the above
    security: bool = False            # a security extension is certainly present


@dataclass
class _Definition:
    value: object        # str, or a tuple of str for a list setting
    file: str
    line: int
    ordinal: int         # 0: a source whose values do not count as read
    prefixed: bool
    raw: str
    indexes: set = field(default_factory=set)   # of a list written `key[0]`, `key[1]`


@dataclass
class _Setting:
    value: object = None
    why: str = ""        # set: the value cannot be read
    file: str = ""
    line: int = 0


@dataclass
class _Reading:
    definitions: dict = field(default_factory=dict)   # key parts -> [_Definition]
    reasons: list = field(default_factory=list)       # why nothing can be trusted


# -- reading the configuration -------------------------------------------------

def _segments(key: str) -> list[str] | None:
    if not _KEY.fullmatch(key):
        return None
    return re.findall(_SEGMENT, key)


def _relevant(key: str) -> bool:
    loose = re.sub(r"[_\-\"' ]", "", key.lower())
    return loose.startswith(("quarkus.http.auth", "quarkus.security.jaxrs", "quarkus.http.rootpath",
                             "quarkus.security.defaultrolesallowed"))


def _profiles(raw: str) -> tuple[set[str], str]:
    if raw.startswith("%") and "." in raw:
        head, _, rest = raw[1:].partition(".")
        return {p.strip() for p in head.split(",")}, rest
    return set(), raw


def _dir_prefix(directory: str) -> str:
    return f"{directory}/" if directory else ""


def _read_config(model, unit: str, others: list[str], yaml_read: bool) -> _Reading:
    out = _Reading()
    for directory in [unit, *others]:
        config = model.config_for(_dir_prefix(directory) + "x")
        prefix = _dir_prefix(directory)
        for note in config.notes:
            if not re.search(r"application-(?:dev|test)\.", note):
                out.reasons.append(note)
        for cv in config.entries():
            _read_entry(out, cv, prefix, directory == unit, yaml_read)
    return out


def _read_entry(out: _Reading, cv, prefix: str, own: bool, yaml_read: bool) -> None:
    where = cv.file[len(prefix):] if cv.file.startswith(prefix) else cv.file
    name = where.rsplit("/", 1)[-1]
    file_profile = re.match(r"(?:application|bootstrap)-(.+)\.\w+$", name)
    if name.startswith("bootstrap") or (file_profile and file_profile.group(1) in ("dev", "test")):
        return
    profiles, key = _profiles(cv.raw_key.strip())
    if profiles and profiles <= {"dev", "test"}:
        return
    at = f"{cv.file}:{cv.line}"
    value = cv.value.strip()
    plain = key.replace('"', "")
    if plain.startswith(("quarkus.config.locations", "quarkus.config.profile.", "smallrye.config."))\
            or plain == "config_ordinal" or (plain in ("quarkus.profile", "mp.config.profile") and value != "prod") \
            or (plain == "quarkus.vault.secret-config-kv-path"):
        out.reasons.append(f"{at}: {plain} brings in configuration that is not read")
        return
    if not _relevant(key):
        return
    if not own:
        out.reasons.append(f"{at}: another module of the classpath sets {plain}")
        return
    parts = _segments(key)
    if parts is None:
        out.reasons.append(f"{at}: the key {key!r} cannot be parsed")
        return
    index = re.fullmatch(r"(.*?)\[(\d+)\]", parts[-1])
    if index:
        parts[-1] = index.group(1)
    for i, part in enumerate(parts):
        if part.startswith('"'):
            # only the name of a permission or policy may be quoted
            if i != 4 or parts[:3] != ["quarkus", "http", "auth"]:
                out.reasons.append(f"{at}: the key {key!r} cannot be parsed")
                return
            parts[i] = part[1:-1]
    ordinal = _SOURCES.get(where, 0)
    if profiles and "prod" not in profiles:
        ordinal = 0
    if where.endswith((".yml", ".yaml")) and not yaml_read:
        ordinal = 0
    listed = parts[-1] in _LIST_PROPS
    if index and not listed:
        out.reasons.append(f"{at}: the key {key!r} cannot be parsed")
        return
    definitions = out.definitions.setdefault(tuple(parts), [])
    if not listed:
        definitions.append(_Definition(value, cv.file, cv.line, ordinal, bool(profiles), cv.raw_key))
        return
    items = (value,) if index else tuple(v.strip() for v in value.split(",") if v.strip())
    raw = re.sub(r"\[\d+\]$", "", cv.raw_key.strip())
    last = definitions[-1] if definitions else None
    if index and last and last.raw == raw + "[]" and last.file == cv.file:
        # a repeated index replaces the item: which one stays is not worked out
        repeated = index.group(2) in last.indexes
        last.value = last.value + (("\\",) if repeated else items)
        last.indexes.add(index.group(2))
        return
    definitions.append(_Definition(items, cv.file, cv.line, ordinal, bool(profiles),
                                   raw + "[]" if index else raw,
                                   {index.group(2)} if index else set()))


def _setting(definitions: list[_Definition]) -> _Setting:
    """The production value of one key: its literal definitions must agree on it."""
    sure = [d for d in definitions if d.ordinal]
    unsure = [d for d in definitions if not d.ordinal]
    if not sure:
        d = unsure[-1]
        return _Setting(None, f"set at {d.file}:{d.line}, which may or may not apply", d.file, d.line)
    top = max((d.ordinal, d.prefixed) for d in sure)
    winners = [d for d in sure if (d.ordinal, d.prefixed) == top]
    # Within one properties file the last of identical keys wins.
    last = {}
    for d in winners:
        slot = (d.file, d.raw) if d.file.endswith(".properties") else (d.file, d.raw, d.line, d.value)
        last[slot] = d
    values = [d.value for d in last.values()]
    winner = list(last.values())[-1]
    result = _Setting(winner.value, "", winner.file, winner.line)
    at = f"{winner.file}:{winner.line}"
    others = [d for d in unsure if d.value != winner.value]
    others += [d for d in sure if d.prefixed and not winner.prefixed and d.value != winner.value]
    if any(v != values[0] for v in values):
        result.why = f"conflicting definitions, one at {at}"
    elif others:
        result.why = f"may be overridden at {others[0].file}:{others[0].line}"
    else:
        texts = winner.value if isinstance(winner.value, tuple) else (winner.value,)
        if not texts or any(not t or _BAD_VALUE.search(t) for t in texts):
            result.why = f"the value at {at} is not a plain literal"
    return result


def _boolean(setting: _Setting | None, default: bool) -> bool | None:
    if setting is None:
        return default
    if setting.why or setting.value not in ("true", "false"):
        return None
    return setting.value == "true"


def _config_path(path: str, root: str) -> tuple[str, bool]:
    """(absolute path, True when it is an exact path or a `/p/*` prefix)."""
    full = path if path.startswith("/") else root.rstrip("/") + "/" + path
    body = full[1:]
    parts = body.split("/") if body else []
    if parts and parts[-1] == "*":
        parts = parts[:-1]
    ok = path != "*" and all(_PATH_SEGMENT.fullmatch(p) and p not in (".", "..") for p in parts)
    return full, ok


def _policies(reading: _Reading) -> dict:
    """name -> (roles or None, why unreadable)."""
    found: dict = {}
    for parts, definitions in reading.definitions.items():
        if parts[:4] != ("quarkus", "http", "auth", "policy") or len(parts) < 6:
            continue
        name = parts[4]
        roles, why = found.get(name, (None, ""))
        if parts[5:] == ("roles-allowed",):
            setting = _setting(definitions)
            why = why or setting.why
            roles = None if setting.why else list(setting.value)
        elif parts[5] != "roles":
            why = why or f"policy {name} has settings that are not understood"
        found[name] = (roles, why)
    return found


def _permissions(reading: _Reading, root: str) -> list[Permission]:
    policies = _policies(reading)
    grouped: dict[str, dict] = {}
    for parts, definitions in reading.definitions.items():
        if parts[:4] != ("quarkus", "http", "auth", "permission"):
            continue
        if len(parts) < 6:
            if any(d.value for d in definitions):
                reading.reasons.append(
                    f"{definitions[0].file}:{definitions[0].line}: a permission key cannot be parsed")
            continue
        grouped.setdefault(parts[4], {})[".".join(parts[5:])] = definitions
    out = []
    for name, props in grouped.items():
        out.append(_permission(name, {p: _setting(ds) for p, ds in props.items()}, policies, root))
    out.sort(key=lambda p: (p.file, p.line, p.name))
    return out


def _permission(name: str, props: dict, policies: dict, root: str) -> Permission:
    why: list[str] = []
    for prop, setting in props.items():
        if prop not in _PERMISSION_PROPS:
            why.append(f"{setting.file}:{setting.line}: unknown setting {prop}")
        elif setting.why:
            why.append(f"{prop}: {setting.why}")
    enabled = _boolean(props.get("enabled"), True)
    shared = _boolean(props.get("shared"), False)
    if enabled is None or shared is None:
        why.append("enabled or shared is not true or false")

    paths: list[str] = []
    given = props.get("paths")
    if given is None or given.why:
        why.append("its paths cannot be told")
        paths = ["*"]
    else:
        for written in given.value:
            full, ok = _config_path(written, root)
            paths.append(full)
            if not ok:
                why.append(f"the path {written!r} is not an exact path or a /p/* prefix")

    methods = None
    if "methods" in props and not props["methods"].why:
        methods = list(props["methods"].value)
        if any(m not in _METHODS for m in methods):
            why.append("its methods are not all HTTP method names")

    policy, roles = "", None
    setting = props.get("policy")
    if setting is None or setting.why:
        why.append("its policy cannot be told")
    else:
        policy = setting.value
        if policy in policies:
            roles, problem = policies[policy]
            if problem or roles is None or policy in _BUILTIN:
                why.append(problem or f"policy {policy} is not defined by literal roles-allowed")
        elif policy not in _BUILTIN:
            why.append(f"policy {policy} is not defined in the configuration")

    first = min(props.values(), key=lambda s: (s.file, s.line))
    return Permission(name, paths, methods, policy, roles, enabled, bool(shared),
                      not why, "; ".join(why), first.file, first.line)


# -- sources outside the configuration files -----------------------------------

def _outside(model, dirs: list[str], artifacts: list[str]) -> list[str]:
    reasons = [f"{a} can supply configuration that is not in the repository"
               for a in _REMOTE_SOURCES if a in artifacts]
    for rel in sorted(model.all_files):
        mod = model.module_of(rel)
        local = rel[len(_dir_prefix(mod.dir)):]
        if _is_test_path(local):
            continue
        name = rel.rsplit("/", 1)[-1]
        if rel.endswith(_SOURCE_SUFFIXES):
            if mod.dir in dirs and _CODE.search(java_code(read_text_safe(model.root / rel))):
                reasons.append(f"{rel}: code may supply configuration or HTTP security rules")
        elif _SERVICES.search(rel):
            if mod.dir in dirs:
                reasons.append(f"{rel}: registers a configuration source")
        elif name.endswith(_DEPLOY_SUFFIXES) or name.startswith(("Dockerfile", ".env")) or "." not in name:
            path = model.root / rel
            try:
                if path.stat().st_size > _MAX_DEPLOY_BYTES:
                    continue
            except OSError:
                continue
            text = read_text_safe(path)
            env_file = name.startswith(".env") or name.endswith(".env")
            if _OUTSIDE.search(text) or (env_file and _ENV_FILE_KEY.search(text)):
                reasons.append(f"{rel}: sets Quarkus configuration outside the application files")
    return reasons


# -- the security capability ---------------------------------------------------

def _may_remove_security(exclusion) -> bool:
    group, artifact = exclusion.group, exclusion.artifact
    if group is not None and "${" not in group and group not in ("io.quarkus", "io.quarkus.security"):
        return False
    return artifact is None or "security" in artifact or "${" in artifact or artifact in _SECURITY_EXTENSIONS


def _test_scoped(model) -> set[str]:
    """Artifacts some POM declares for tests. The model leaves such a declaration out, so it does
    not show that a child narrows what it inherits."""
    found = set()
    for rel in sorted(model.all_files):
        if rel.rsplit("/", 1)[-1] != "pom.xml":
            continue
        text = re.sub(r"(?s)<!--.*?-->|<exclusions>.*?</exclusions>", "", read_text_safe(model.root / rel))
        for block in re.findall(r"(?s)<dependency>(.*?)</dependency>", text):
            artifact = re.search(r"<artifactId>\s*([\w.\-]+)\s*</artifactId>", block)
            if artifact and re.search(r"<scope>\s*test\s*</scope>", block):
                found.add(artifact.group(1))
    return found


def _secured(model, by_dir: dict, sure_dirs: list[str], dirs: list[str]) -> bool:
    """A security extension is certainly on the runtime classpath: declared for it, not optional,
    provided or conditional, and no exclusion or unread build can take it off."""
    for d in dirs:
        module = by_dir[d]
        edges = [e for found in module.edge_exclusions.values() for e in found]
        if module.build_unreadable or any(map(_may_remove_security, [*module.global_exclusions, *edges])):
            return False
    certain = _SECURITY_EXTENSIONS - _test_scoped(model)
    for d in sure_dirs:
        module = by_dir[d]
        doubted = {dep[:2] for dep in module.uncertain_dependencies} | set(module.optional_dependencies)
        if any(group == "io.quarkus" and artifact in certain and (group, artifact) not in doubted
               for group, artifact, _ in module.effective_dependencies):
            return True
    return False


# -- loading -------------------------------------------------------------------

def load(model, unit_dir: str) -> QuarkusAuth:
    cache = model.cache.setdefault("quarkus_auth", {})
    if unit_dir not in cache:
        cache[unit_dir] = _load(model, unit_dir)
    return cache[unit_dir]


def _load(model, unit_dir: str) -> QuarkusAuth:
    reached = units.closure(model, unit_dir)
    by_dir = units.modules_by_dir(model)
    dirs = list(reached.dirs) + [d for d, _ in reached.uncertain]

    def quarkus_in(module) -> list[tuple]:
        return [d for d in module if d[0] == "io.quarkus" or d[0].startswith("io.quarkus.")]

    sure = [d for m in reached.dirs for d in quarkus_in(by_dir[m].effective_dependencies)]
    maybe = [d for m in dirs for d in quarkus_in(by_dir[m].effective_dependencies
                                                 + by_dir[m].uncertain_dependencies)]
    if not maybe:
        return QuarkusAuth(False, [], False, None, True, "")
    artifacts = [d[1] for m in dirs for d in by_dir[m].effective_dependencies
                 + by_dir[m].uncertain_dependencies]
    others = [d for d in dirs if d != unit_dir]
    yaml_read = any(d[1] == "quarkus-config-yaml" for m in reached.dirs
                    for d in by_dir[m].effective_dependencies)
    reading = _read_config(model, unit_dir, others, yaml_read)
    if not sure:
        reading.reasons.append("Quarkus is only a conditional dependency")
    settings = {".".join(parts): _setting(ds) for parts, ds in reading.definitions.items()}

    root = "/"
    given = settings.get(_ROOT_PATH)
    if given is not None:
        if given.why or not _config_path("/" + given.value.strip("/"), "/")[1] or "*" in given.value:
            reading.reasons.append(f"{given.file}:{given.line}: {_ROOT_PATH} cannot be read")
        else:
            root = "/" + given.value.strip("/")

    permissions = _permissions(reading, root)
    reading.reasons.extend(_outside(model, dirs, artifacts))
    reason = "; ".join(dict.fromkeys(reading.reasons))

    deny = _boolean(settings.get(_DENY_UNANNOTATED), False)
    proactive = _boolean(settings.get(_PROACTIVE), True)
    roles = None
    if _DEFAULT_ROLES in settings:
        setting = settings[_DEFAULT_ROLES]
        roles = [] if setting.why or reason else list(setting.value)
    elif _PLAIN_DEFAULT_ROLES in settings:
        roles = []   # not verified to restrict endpoints: never read as protection
    if reason:
        deny = proactive = None
        for p in permissions:
            p.resolved = False
            p.reason = "; ".join(x for x in (p.reason, reason) if x)
    secured = _secured(model, by_dir, reached.dirs, dirs)
    if not secured:
        # none of these settings protects anything unless the check is installed
        deny = None if deny else deny
        roles = [] if roles is not None else None
        proactive = None if proactive else proactive
    return QuarkusAuth(True, permissions, deny, roles, proactive, reason, secured)


# -- matching ------------------------------------------------------------------

def _split_config(path: str) -> tuple[list[str], bool]:
    """(literal segments, True for a prefix). A form not understood is a prefix of the
    literal segments before the first part that is not."""
    full, ok = _config_path(path, "/")
    parts = full[1:].split("/") if full[1:] else []
    if ok:
        if parts and parts[-1] == "*":
            return parts[:-1], True
        return parts, False
    literal = []
    if path.startswith("/"):
        for part in parts:
            if not _PATH_SEGMENT.fullmatch(part) or part in (".", ".."):
                break
            literal.append(part)
    return literal, True


def _score(permission: Permission, segments: tuple) -> tuple[int, int] | None:
    """How specifically the permission matches: (segments, exact), or None."""
    best = None
    for path in permission.paths:
        literal, prefix = _split_config(path)
        if list(segments[:len(literal)]) != literal or (not prefix and len(segments) != len(literal)):
            continue
        score = (len(literal), 0 if prefix else 1)
        best = score if best is None or score > best else best
    return best


def _cases(q: QuarkusAuth, path: str) -> list[tuple] | None:
    """The concrete segment lists a route path can stand for, as far as the permissions can
    tell them apart; None when there are too many."""
    known = [_split_config(p)[0] for permission in q.permissions for p in permission.paths]
    parts = [p for p in path.split("?")[0].split("/") if p]
    choices: list[list[tuple]] = []
    for i, part in enumerate(parts):
        single = re.fullmatch(r"\{\s*[\w.\-]+\s*\}", part)
        if single:
            seen = [k[i] for k in known if len(k) > i]
            choices.append([(s,) for s in dict.fromkeys([*seen, _OTHER])])
        elif any(c in part for c in "{}*<>$"):
            # may stand for any number of segments
            tails = [(), (_OTHER,), (_OTHER, _OTHER)]
            for k in known:
                for end in range(i + 1, len(k) + 1):
                    tails.append(tuple(k[i:end]))
                if len(k) > i:
                    tails.append((*k[i:], _OTHER))
            choices.append(list(dict.fromkeys(tails)))
            break
        else:
            choices.append([(part,)])
    total = 1
    for options in choices:
        total *= len(options)
        if total > _MAX_CASES:
            return None
    return [tuple(itertools.chain.from_iterable(c)) for c in itertools.product(*choices)]


def _label(p: Permission) -> str:
    return f"quarkus permission {p.name} ({p.file}:{p.line})"


def _concrete(q: QuarkusAuth, segments: tuple, verb: str) -> AuthVerdict | None:
    # a literal `enabled=false` removes the permission whatever else it says
    matches = [(p, s) for p in q.permissions if p.enabled is not False
               for s in [_score(p, segments)] if s is not None]
    if not matches:
        return None
    for p, _ in matches:
        if not p.resolved:
            return AuthVerdict("unknown", _label(p), p.reason)
    if verb not in _METHODS:
        return AuthVerdict("unknown", _label(matches[0][0]), f"the request method {verb} is not known")

    applied: list[Permission] = []
    denied: Permission | None = None
    blocked: Permission | None = None
    own = [(p, s) for p, s in matches if not p.shared]
    if own:
        best = max(s for _, s in own)
        group = [p for p, s in own if s == best]
        chosen = [p for p in group if p.methods is not None and verb in p.methods] \
            or [p for p in group if p.methods is None]
        applied.extend(chosen)
        if not chosen:
            denied = group[0]
    for p, _ in matches:
        if p.shared:
            if p.methods is None or verb in p.methods:
                applied.append(p)
            else:
                blocked = p
    states = [(_BUILTIN.get(p.policy) or ("protected" if p.roles else "unknown"), p) for p in applied]
    if denied:
        states.append(("protected", denied))
    for wanted in ("unknown", "protected"):
        for state, p in states:
            if state == wanted:
                return AuthVerdict(state, _label(p), "" if state == "protected"
                                   else f"policy {p.policy} is not understood")
    if blocked:
        return AuthVerdict("unknown", _label(blocked),
                           f"a shared permission for other methods matches {verb}")
    if states:
        return AuthVerdict("public", _label(states[0][1]))
    return None


def _decide(q: QuarkusAuth, cases: list[tuple], verb: str) -> AuthVerdict | None:
    verdicts = [_concrete(q, segments, verb) for segments in cases]
    for v in verdicts:
        if v is not None and v.state == "unknown":
            return v
    if len({v.state if v else None for v in verdicts}) > 1:
        return AuthVerdict("unknown", "quarkus permissions",
                           "the path parameters decide which permission applies")
    return verdicts[0]


def permission_verdict(q: QuarkusAuth, path: str, verb: str) -> AuthVerdict | None:
    """What the HTTP permissions say about a request, or None when none applies. `public`
    means only that they let it through: annotations may still protect the endpoint."""
    if not q.present:
        return None
    if q.reason:
        return AuthVerdict("unknown", "quarkus configuration", q.reason)
    cases = _cases(q, path)
    if cases is None:
        return AuthVerdict("unknown", "quarkus permissions", "too many forms of the path to check")
    verb = verb.upper()
    verdict = _decide(q, cases, verb)
    if verb == "GET" and verdict is not None and verdict.state == "protected":
        head = _decide(q, cases, "HEAD")
        if head is None or head.state != "protected":
            return AuthVerdict("unknown", verdict.source,
                               "GET is restricted but HEAD, which runs the same handler, is not")
    if verdict is not None and verdict.state == "protected" and not q.security:
        return AuthVerdict("unknown", verdict.source, _NOT_ENFORCED)
    return verdict
