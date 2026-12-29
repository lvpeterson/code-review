"""Spring Security model: filter chains, ignoring rules and method security.

Chains are parsed from the lowered syntax tree (never regex). Anything that cannot
be resolved makes the chain `resolvable=False` with a reason, and `select` reports
`ambiguous=True` whenever an unresolvable chain or rule could have matched -- an
unknown is never presented as protected.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from xml.parsers import expat

from core.fsutil import read_text_safe

from checks.javaengine import boot_default, guards, units
from checks.javaengine import config as appconfig
from checks.javaengine.ir import FileIR, Method, TypeDecl, iter_types
from checks.javaengine.project import _is_test_path

UNRESOLVED_PATH = "<unresolved>"

_CHAIN_TYPES = {"SecurityFilterChain", "SecurityWebFilterChain", "DefaultSecurityFilterChain"}
_BUILDER_TYPES = {"HttpSecurity", "ServerHttpSecurity"}
_AUTHZ = {"authorizeHttpRequests", "authorizeRequests", "authorizeExchange"}
_REGISTRY_MATCHERS = {"requestMatchers", "antMatchers", "mvcMatchers", "regexMatchers",
                      "pathMatchers"}
_SPRING_APPLICATION = "org.springframework.boot.SpringApplication"
_LAUNCH = re.compile(r"\bSpringApplication\b|\bSpringApplicationBuilder\b|\brunApplication\b")
_ALWAYS_CHAIN_LEVEL = {"securityMatcher", "securityMatchers", "antMatcher", "mvcMatcher",
                       "regexMatcher"}
# matchers that compare the path as written, so `/a` does not match `/a/`
_EXACT_NAMES = {"antMatchers", "regexMatchers", "antMatcher", "regexMatcher"}
_EXACT_TYPES = {"AntPathRequestMatcher", "RegexRequestMatcher"}
_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE"}
_VERDICTS = {
    "permitAll": "permitAll", "denyAll": "denyAll", "authenticated": "authenticated",
    "fullyAuthenticated": "authenticated", "rememberMe": "authenticated",
    "anonymous": "anonymous", "hasRole": "role", "hasAnyRole": "role",
    "hasAuthority": "role", "hasAnyAuthority": "role",
}
_ORDER_CONSTANTS = {"HIGHEST_PRECEDENCE": -(2 ** 31), "LOWEST_PRECEDENCE": 2 ** 31 - 1}
_BASIC_AUTH_ORDER = 2 ** 31 - 1 - 5
_ADAPTER_DEFAULT_ORDER = 100
_NO, _MAYBE, _YES = 0, 1, 2

# Names that mark a file as security configuration; a file with syntax errors that mentions
# one may have had that configuration swallowed by the error region.
_SECURITY_TOKENS = re.compile(
    r"\b(?:SecurityFilterChain|SecurityWebFilterChain|HttpSecurity|ServerHttpSecurity|"
    r"WebSecurity|WebSecurityCustomizer|EnableMethodSecurity|EnableGlobalMethodSecurity|"
    r"EnableReactiveMethodSecurity|EnableWebSecurity|WebSecurityConfigurerAdapter|"
    r"EnableWebFluxSecurity|DefaultSecurityFilterChain|SpringBootApplication|"
    r"EnableAutoConfiguration)\b")

# -- when the Spring Boot default chain applies
STACKS = ("servlet", "reactive")
_BOOT_APPS = ("SpringBootApplication", "EnableAutoConfiguration")
_EXCLUDE_ARGS = ("exclude", "excludeName")
# annotations taken to be what their name says when no import says otherwise
_KNOWN_PACKAGES = ("java.", "javax.", "jakarta.", "org.springframework.")
_KNOWN_ANNOTATIONS = frozenset((
    "Deprecated", "SuppressWarnings", "FunctionalInterface", "SafeVarargs", "Target", "Retention",
    "Documented", "Inherited", "Repeatable", "SpringBootApplication", "SpringBootConfiguration",
    "EnableAutoConfiguration", "Configuration", "Component", "Service", "Repository", "Controller",
    "RestController", "ControllerAdvice", "RestControllerAdvice", "RequestMapping", "Import",
    "ImportResource", "ComponentScan", "PropertySource", "Order", "Primary", "DependsOn", "Secured",
    "PreAuthorize", "PostAuthorize", "PreFilter", "PostFilter", "RolesAllowed", "PermitAll", "DenyAll",
    "EnableMethodSecurity",
    "EnableGlobalMethodSecurity", "EnableWebSecurity", "EnableWebFluxSecurity", "EnableWebMvc",
    "EnableCaching", "EnableScheduling", "EnableAsync", "EnableTransactionManagement",
    "EnableJpaRepositories", "EnableConfigurationProperties"))
_ENABLERS = {"EnableWebSecurity": "servlet", "EnableWebFluxSecurity": "reactive"}
_SECURITY_NS = "http://www.springframework.org/schema/security"
# a class of Spring Security (a package name, as loggers use, has no capitalized segment)
_SECURITY_CLASS = re.compile(rb"org\.springframework\.security\.(?:[a-z0-9_]+\.)*[A-Z]")
_UNREAD_SOURCES = (".kt", ".groovy", ".scala")
_UNREAD_SECURITY = re.compile(
    r"\b(?:SecurityFilterChain|SecurityWebFilterChain|HttpSecurity|ServerHttpSecurity|"
    r"WebSecurityCustomizer|WebSecurityConfigurerAdapter)\b")
_RESOURCE_PATH = re.compile(r"(?:^|/)src/main/resources/")
NO_CONFIGURATION = "spring-security-config is a dependency but no security configuration was found"


@dataclass
class MatchRule:
    patterns: list[str] | None
    methods: list[str] | None
    verdict: str
    file: str
    line: int
    # Additions with defaults (not in the brief's signature): `regex` marks regexMatchers
    # patterns, `resolved=False` marks a matcher whose arguments could not be resolved
    # (patterns is then `[]`, never `None`), `reason` says why.
    regex: bool = False
    resolved: bool = True
    reason: str = ""
    module: str = ""  # dir of the module whose source declares the rule
    custom_check: str = ""  # not empty: the verdict rests on a custom authorization manager
    needs: tuple | None = None  # "role": the authorities that pass it; None: unread
    exact: bool = False  # ant/regex matcher: it does not match the trailing slash of the path


@dataclass
class Chain:
    name: str
    file: str
    line: int
    order: int | None
    matchers: list[str] | None
    rules: list[MatchRule]
    resolvable: bool
    reason: str
    reactive: bool
    calls: list[dict]
    matchers_resolved: bool = True   # False: `matchers` is incomplete, any request might match
    matchers_regex: bool = False     # `matchers` are regular expressions
    order_unknown: bool = False      # @Order present but not resolvable
    module: str = ""                 # dir of the module whose source declares the chain
    matchers_exact: bool = False     # some of `matchers` are ant/regex matchers


@dataclass
class MethodSecurity:
    pre_post: bool
    secured: bool
    jsr250: bool
    source: tuple[str, int] | None
    resolved: bool = True  # False: an enabling flag value could not be read
    # Subset of {"pre_post", "secured", "jsr250"} whose enabling flag could not be read
    # (and that no other enabling annotation turns on); `resolved` is `not unresolved_flags`.
    unresolved_flags: set[str] = field(default_factory=set)
    # How it is enabled: "new" (@EnableMethodSecurity, reactive) and/or "legacy"
    # (@EnableGlobalMethodSecurity); the two combine annotation kinds differently.
    modes: frozenset = frozenset()
    opaque: str = ""  # XML that can replace what the annotations say
    # flag -> why it is unreadable, when an enabler is conditional or not shown to be loaded
    why: dict[str, str] = field(default_factory=dict)


@dataclass
class _Enabler:
    """One `@Enable*MethodSecurity` or `<global-method-security>`."""
    ms: MethodSecurity
    what: str
    cls: int = 0             # id of the class that carries it; 0: XML, or not the annotation itself
    package: str = ""
    scanned: bool = False    # a concrete `@Configuration` class a default scan would pick up
    name: str = ""
    blocked: str = ""        # why the class may not be registered


@dataclass
class _Main:
    """A Spring Boot main class."""
    cls: int
    package: str
    blocked: str             # why it may not apply
    unrun: str               # why it may not be the class that is run
    narrowed: str            # why its scan may not be the default one
    imports: frozenset       # ids of the classes it names in a literal `@Import`
    excluded: frozenset      # simple names in `exclude` / `excludeName`
    exclude_unread: bool


@dataclass
class ModuleSignals:
    """Per-module security signals; `SecurityModel.starter` and friends are their union."""
    starter: bool
    external_config: str | None
    method_security: MethodSecurity
    hidden_config: str | None = None  # syntax errors may have hidden security configuration
    # stack ("servlet" / "reactive") -> why a production setting turns its default chain off
    default_off: dict[str, str] = field(default_factory=dict)
    enabled: frozenset = frozenset()  # stacks with an unconditional @Enable(WebFlux)Security
    # what method security rests on; whether it is active depends on what the unit loads
    enablers: list[_Enabler] = field(default_factory=list)
    mains: list[_Main] = field(default_factory=list)
    scan_filtered: str = ""  # a `@ComponentScan` with filters
    anon: frozenset = frozenset()  # custom authorities of anonymous callers
    anon_unread: str = ""  # why some could not be read
    anon_widened: bool = False  # a role hierarchy, prefix or mapper is in the module
    customizer: str = ""  # where a bean that may change the chains through `Customizer` is
    path_matching: frozenset = frozenset()  # of "slash_on", "suffix_on", "own_mvc"

@dataclass
class SecurityModel:
    chains: list[Chain]
    ignoring: list[MatchRule]
    starter: bool
    external_config: str | None
    method_security: MethodSecurity
    # Additions with defaults: signals per module dir (empty on a scoped view),
    # `hidden_config` (a syntax error may hide configuration; every route is undecidable),
    # and the cache of scoped views.
    modules: dict[str, ModuleSignals] = field(default_factory=dict)
    hidden_config: str | None = None
    scoped_view: bool = False
    _views: dict = field(default_factory=dict, repr=False)
    default_off: dict[str, str] = field(default_factory=dict)
    enabled: frozenset = frozenset()
    # not None: the default chain rests on spring-security-config and annotations alone,
    # so it exists only for these stacks
    config_only: frozenset | None = None
    stack: str = ""       # "servlet" / "reactive" when certain
    no_web: bool = True   # no web artifact in sight at all
    dirs: list[str] | None = None  # module dirs a scoped view reaches; None: all of them
    anon: frozenset = frozenset()
    anon_unread: str = ""
    anon_widened: bool = False
    customized: str = ""  # why a customizer bean may change what the chains allow
    slash_strict: bool = False  # the build proves Spring 6: no trailing-slash matching
    suffix_possible: bool = True  # Spring MVC may serve `{path}.*` for a mapping of `{path}`


def build(model) -> SecurityModel:
    cached = model.cache.get("security")
    if cached is None:
        cached = model.cache["security"] = _Builder(model).run()
    return cached


# -- module scoping ------------------------------------------------------------

_BOOT_STARTER = "spring-boot-starter-security"
_CONFIG_ARTIFACT = "spring-security-config"
_BOOT = "org.springframework.boot"
_SPRING_SECURITY = "org.springframework.security"


def _starter_reach(model, reached, unit: str, wanted: str) -> tuple[str, str]:
    """('present' | 'maybe' | 'dropped' | 'none', reason) for a security dependency in a unit."""
    by_dir = units.modules_by_dir(model)
    maven = (by_dir[unit].build_file or "").endswith("pom.xml")
    state, why = "none", ""
    for d, paths in reached.paths.items():
        mod = by_dir[d]
        for group, artifact, _ in mod.effective_dependencies:
            if artifact != wanted:
                continue
            if d != unit and units.is_optional(mod, group, artifact):
                state = "dropped" if state == "none" else state
                continue
            # an exclusion naming the dependency itself does nothing on its own edge
            own = [*units.global_exclusions(mod, unit), *(e for e in mod.edge_exclusions.get(f"{group}:{artifact}", [])
                                             if e.artifact != artifact)]
            results, found = [], []
            for path in paths:
                hits = [e for e in [*path, *own] if units.removes_security(e)]
                results.append("no" if not hits else "yes" if any(e.certain for e in hits) else "maybe")
                found += [e for e in hits if not e.certain] or hits
            if all(r == "yes" for r in results):
                state = "dropped" if state == "none" else state
            elif all(r == "no" for r in results) or (not maven and "no" in results):
                return "present", ""
            else:
                state = "maybe"
                first = min(found, key=lambda e: (e.line, getattr(e, "module", d), e.group or "", e.artifact or ""))
                why = f"the security starter may be excluded by the exclusion at {units.cited(first, d)}"
    return state, why


def _autoconfigure_excluded(model, reached) -> str:
    by_dir = units.modules_by_dir(model)
    for d in reached.paths:
        mod = by_dir[d]
        for e in [*mod.global_exclusions, *(x for v in mod.edge_exclusions.values() for x in v)]:
            if e.artifact == "spring-boot-autoconfigure" and e.group in (None, _BOOT):
                return (f"spring-boot-autoconfigure is excluded at line {e.line} of the build of module "
                        f"{units.label(d)}; Spring Boot default security may not apply")
    return ""


def _unread_build(mod) -> str:
    return f"build of module {units.label(mod.dir)} could not be fully read ({mod.build_unreadable})"


def _unknown_parent(mod) -> str:
    if mod.external_parent in (None, f"{_BOOT}:spring-boot-dependencies"):
        return ""
    return f"parent {mod.external_parent} is not in the scan and may add or exclude the security starter"


def _view(model, sec: SecurityModel, unit: str) -> SecurityModel:
    view = sec._views.get(unit)
    if view is not None:
        return view
    by_dir = units.modules_by_dir(model)
    reached = units.reach(model, unit)
    visible = list(reached.paths)
    sigs = [sec.modules[d] for d in visible if d in sec.modules]
    ms = _decide_method_security(sigs, sec.modules[unit].mains if unit in sec.modules else [])
    externals = [p for s in sigs if s.external_config for p in s.external_config.split("; ")]
    hidden = [s.hidden_config for s in sigs if s.hidden_config]
    hidden += [_unread_build(by_dir[d]) for d in visible if by_dir[d].build_unreadable]
    externals += [x for x in (_unknown_parent(by_dir[d]) for d in visible) if x]
    chains = [c for c in sec.chains if c.module in reached.paths]
    ignoring = [r for r in sec.ignoring if r.module in reached.paths]
    boot, boot_why = _starter_reach(model, reached, unit, _BOOT_STARTER)
    config, config_why = _starter_reach(model, reached, unit, _CONFIG_ARTIFACT)
    enabled = frozenset().union(*(s.enabled for s in sigs))
    starter = boot == "present" or (config == "present" and bool(enabled))
    if not starter and boot == "maybe":
        externals.append(boot_why)
    if boot != "present" and config == "maybe":
        externals.append(config_why)
    if boot != "present" and config == "present" and not enabled:
        externals.append(NO_CONFIGURATION)
    if not starter:
        externals += [f"version-catalog dependency {a} is not resolved and may be the security starter"
                      for d in visible for a in by_dir[d].unresolved_aliases]
    states = {boot, config}
    if "dropped" in states and not states & {"present", "maybe"} and chains:
        hidden.append(f"the security dependency does not reach {units.label(unit)}; "
                      "its filter chains may not apply")
    auto = _autoconfigure_excluded(model, reached)
    if auto:
        externals.append(auto)
    default_off: dict[str, str] = {}
    for s in sigs:
        for stack, why in s.default_off.items():
            default_off.setdefault(stack, why)
    stack, no_web = boot_default.stack_of(model, reached, unit)
    maybe = []
    for mod in model.modules:
        if mod.dir not in reached.uncertain:
            continue
        sig = sec.modules.get(mod.dir)
        if mod.build_unreadable:
            maybe.append(_unread_build(mod))
        if sig and sig.default_off:
            externals += [f"module {units.label(mod.dir)} may be deployed here ({reached.uncertain[mod.dir]}): {w}"
                          for w in dict.fromkeys(sig.default_off.values())]
        if mod.build_unreadable or _unknown_parent(mod) or (not starter and mod.unresolved_aliases) or any(
                a in (_BOOT_STARTER, _CONFIG_ARTIFACT) for _, a, _ in mod.effective_dependencies) or (sig and (
                sig.starter or sig.external_config or sig.hidden_config or sig.method_security.source)) or any(
                c.module == mod.dir for c in sec.chains) or any(r.module == mod.dir for r in sec.ignoring):
            maybe.append(f"module {units.label(mod.dir)} may provide security configuration "
                         f"({reached.uncertain[mod.dir]})")
    if maybe:
        ms.unresolved_flags |= {k for k in ("pre_post", "secured", "jsr250") if not getattr(ms, k)}
        ms.resolved = not ms.unresolved_flags
        hidden += maybe
    matching = frozenset().union(*(s.path_matching for s in sigs),
                                 *(sec.modules[d].path_matching for d in reached.uncertain if d in sec.modules))
    view = sec._views[unit] = SecurityModel(
        chains, ignoring, starter, "; ".join(dict.fromkeys(externals)) or None,
        ms, {}, "; ".join(dict.fromkeys(hidden)) or None, True, default_off=default_off, enabled=enabled,
        config_only=None if boot == "present" else enabled,
        stack=stack, no_web=no_web, dirs=visible,
        customized=_customized(model, sigs + [sec.modules[d] for d in reached.uncertain if d in sec.modules],
                               unit, visible),
        slash_strict="slash_on" not in matching and _proven_spring6(model, unit, visible),
        suffix_possible=_suffix_possible(model, unit, visible, matching),
        **_merge_anonymous(sigs + [sec.modules[d] for d in reached.uncertain if d in sec.modules]))
    return view


def views(model, sec: SecurityModel, rel: str) -> list[tuple[str, SecurityModel]]:
    """One (unit dir, view) per deployment unit of the source file at `rel`."""
    if sec.scoped_view or not sec.modules:
        return [(model.module_of(rel).dir, sec)]
    return [(u, _view(model, sec, u)) for u in units.units_for(model, rel)]


def possible_views(model, sec: SecurityModel, rel: str) -> list[tuple[str, str, SecurityModel]]:
    """(unit dir, reason, view) for modules that may also deploy the source file at `rel`."""
    if sec.scoped_view or not sec.modules:
        return []
    return [(u, why, _view(model, sec, u)) for u, why in units.possible_units(model, rel)]


def scoped(model, sec: SecurityModel, rel: str) -> SecurityModel:
    """The one view of `sec` for a source file at `rel`: its unit's, or its own module's when
    several units deploy it."""
    if sec.scoped_view or not sec.modules:
        return sec
    found = units.units_for(model, rel)
    return _view(model, sec, found[0] if len(found) == 1 else model.module_of(rel).dir)


# -- Ant / regex matching ----------------------------------------------------

def _segments(path: str) -> list[str]:
    path = path.strip("/")
    return path.split("/") if path else []


def _seg_regex(ps: str) -> re.Pattern | None:
    out: list[str] = []
    i = 0
    while i < len(ps):
        c = ps[i]
        if c == "?":
            out.append("[^/]")
        elif c == "*":
            out.append("[^/]*")
        elif c == "{":
            depth, j = 1, i + 1
            while j < len(ps) and depth:
                depth += (ps[j] == "{") - (ps[j] == "}")
                j += 1
            if depth:
                return None
            inner = ps[i + 1:j - 1]
            _, colon, rx = inner.partition(":")
            out.append(f"(?:{rx})" if colon else "[^/]+")
            i = j
            continue
        else:
            out.append(re.escape(c))
        i += 1
    try:
        return re.compile("".join(out))
    except re.error:
        return None


def _seg_match(ps: str, seg: str) -> int:
    if "{" in seg:  # a path-variable segment of a route template: any value
        plain = re.fullmatch(r"\*|\{[^{}:]*\}", ps)
        return _YES if plain else _MAYBE
    rx = _seg_regex(ps)
    if rx is None:
        return _MAYBE
    return _YES if rx.fullmatch(seg) else _NO


def _ant(pattern: str, path: str) -> int:
    pat, segs = _segments(pattern), _segments(path)

    @lru_cache(maxsize=None)
    def go(i: int, j: int) -> int:
        if i == len(pat):
            return _YES if j == len(segs) else _NO
        ps = pat[i]
        if ps == "**":
            best = go(i + 1, j)
            if j < len(segs):
                best = max(best, go(i, j + 1))
            return best
        if ps.startswith("{*") and ps.endswith("}"):
            return _YES  # PathPattern: the rest of the path
        if j == len(segs):
            return _NO
        m = _seg_match(ps, segs[j])
        return _NO if m == _NO else min(m, go(i + 1, j + 1))

    result = go(0, 0)
    open_ended = bool(pat) and (pat[-1] == "**" or pat[-1].startswith("{*"))
    slash_pattern = len(pattern) > 1 and pattern.endswith("/")
    slash_path = len(path) > 1 and path.endswith("/")
    if result == _YES and not open_ended and slash_pattern != slash_path:
        # Spring does not treat `/a` and `/a/` as the same path: whether the matcher applies
        # depends on the matcher type and mapping options, so it is not decided here.
        return _MAYBE
    return result


def _ant_exact(pattern: str, path: str) -> int:
    """`AntPathMatcher` for a path ending in `/`, which it does not treat as the bare path."""
    pat = _segments(pattern)
    if pat and (pat[-1] == "**" or pat[-1].startswith("{*")) or pattern.endswith("/"):
        return _ant(pattern, path)
    if pat and pat[-1] == "*":  # a last `*` also matches the empty segment after the slash
        head = "/" + "/".join(pat[:-1])
        bare = path.rstrip("/") or "/"
        return _ant(head, bare)
    return _NO


def _regex_exact(rx: str, path: str) -> int:
    try:
        pat = re.compile(rx)
    except re.error:
        return _MAYBE
    if "{" in path:
        return _MAYBE
    return _YES if pat.fullmatch(path) else _NO


def _regex(rx: str, path: str) -> int:
    try:
        pat = re.compile(rx)
    except re.error:
        return _MAYBE
    if "{" in path:
        return _MAYBE
    bare = path.rstrip("/") or "/"
    hits = [bool(pat.fullmatch(p)) for p in ((bare,) if bare == "/" else (bare, bare + "/"))]
    if all(hits):
        return _YES
    return _MAYBE if any(hits) else _NO  # whether the slash is there is not decided


def _patterns_match(patterns: list[str], regex: bool, path: str, exact: bool = False,
                    slash: bool = False, suffix: str = "") -> int:
    """With `slash`, `path` is the trailing-slash form of a mapping: ant/regex matchers take it
    as written, the MVC ones as the mapping itself. `suffix` (`.json`) does the same for the
    suffixed form of `path`, which an MVC pattern with a dot of its own matches as written."""
    best = _NO
    for p in patterns:
        if suffix:
            # an MVC pattern takes the suffix only where `p + ".*"` can match it: not after `/**`
            open_end = p.endswith("/**") or bool(re.search(r"/\{\*[^}]*\}$", p))
            seen = path + suffix if exact or "." in p or open_end else path
            got = (_regex_exact if exact else _regex)(p, seen) if regex else _ant(p, seen)
        elif slash and exact:
            got = _regex_exact(p, path) if regex else _ant_exact(p, path)
        else:
            seen = path.rstrip("/") or "/" if slash and not p.endswith("/") else path
            got = _regex(p, seen) if regex else _ant(p, seen)
        best = max(best, got)
    return best


def _norm_path(path: str) -> str:
    path = re.split(r"[?#]", path, maxsplit=1)[0]
    return path if path.startswith("/") else "/" + path


def _method_match(methods: list[str] | None, method: str) -> int:
    if methods is None:
        return _YES
    m = (method or "").upper()
    if m in methods:
        return _YES
    return _NO if m in _VERBS else _MAYBE


def _rule_match(r: MatchRule, path: str, method: str, slash: bool = False, suffix: str = "") -> int:
    pm = _method_match(r.methods, method)
    if pm == _NO:
        return _NO
    if r.patterns is None:
        return pm
    if not r.resolved:
        return min(_MAYBE, pm)
    return min(_patterns_match(r.patterns, r.regex, path, r.exact, slash, suffix), pm)


def _chain_match(c: Chain, path: str, slash: bool = False, suffix: str = "") -> int:
    if c.matchers is None:
        return _YES
    m = _patterns_match(c.matchers, c.matchers_regex, path, c.matchers_exact, slash, suffix)
    if not c.matchers_resolved:
        return max(m, _MAYBE)
    return m


def slash_variant(sec: SecurityModel, path: str) -> bool:
    """Whether `path + "/"` must be judged too: Spring MVC 5 serves it for the same mapping, and
    an ant or regex matcher of the servlet rules may not match it."""
    if path == UNRESOLVED_PATH or path.endswith("/") or sec.slash_strict:
        return False
    chains = [c for c in sec.chains if not c.reactive]
    return (any(r.exact for r in sec.ignoring) or any(c.matchers_exact for c in chains)
            or any(r.exact for c in chains for r in c.rules))


def suffix_variants(sec: SecurityModel, path: str) -> list[str]:
    """The suffixes of `path` to judge too: any one (`.json`, one nothing names), and each the
    servlet URL rules name, such as the `.css` of a static-resource opening."""
    # Spring adds no suffix to a mapping that has a dot anywhere
    if path == UNRESOLVED_PATH or path.endswith("/") or "." in path \
            or not sec.suffix_possible:
        return []
    chains = [c for c in sec.chains if not c.reactive]
    groups = [(r.patterns, r.regex) for r in [*sec.ignoring, *(r for c in chains for r in c.rules)]]
    groups += [(c.matchers, c.matchers_regex) for c in chains]
    named: list[str] = []
    for patterns, regex in groups:
        for p in patterns or []:
            if regex or "." in p:
                q = p.replace("\\.", ".").replace("[.]", ".")
                named += re.findall(r"[A-Za-z0-9_]+", q)
                named += re.findall(r"(?<=\.)[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+", q)  # `.min.js`
    return ["." + s for s in dict.fromkeys(["json", "anyother", *named])]


def select(sec: SecurityModel, path: str, method: str, *, slash: bool = False, suffix: str = "",
           reactive: bool | None = None) -> tuple[Chain | None, MatchRule | None, bool]:
    """(owning chain, first matching rule, ambiguous) for a request.

    `reactive` (when not None) restricts the chains to servlet or WebFlux ones.
    Callers must consult `ignored()` before `select()`: ignoring rules bypass every chain."""
    if path == UNRESOLVED_PATH:
        return None, None, True
    amb = reactive is not True and any(not r.resolved for r in sec.ignoring)
    path = _norm_path(path)
    chains = [(i, c) for i, c in enumerate(sec.chains) if reactive is None or c.reactive == reactive]
    keyed = sorted(chains, key=lambda p: (
        0 if p[1].order_unknown else 1,
        p[1].order if p[1].order is not None else 2 ** 40, p[0]))
    ordered = [c for _, c in keyed]
    owner: Chain | None = None
    for pos, ch in enumerate(ordered):
        m = _chain_match(ch, path, slash, suffix)
        if m == _NO:
            continue
        if m == _MAYBE or ch.order_unknown or not ch.resolvable:
            amb = True
        if m == _YES:
            owner = ch
            for other in ordered[pos + 1:]:
                if (not other.order_unknown and other.order == ch.order
                        and _chain_match(other, path, slash, suffix) != _NO):
                    amb = True  # equal order: Spring's pick between them is not defined
            break
    if owner is None:
        return None, None, amb
    for r in owner.rules:
        m = _rule_match(r, path, method, slash, suffix)
        if m == _NO:
            continue
        if m == _MAYBE or not r.resolved:
            amb = True
            continue
        return owner, r, amb
    return owner, None, amb


def ignored(sec: SecurityModel, path: str, method: str, *, slash: bool = False, suffix: str = "",
            reactive: bool | None = None) -> tuple[MatchRule | None, bool]:
    """(first `ignoring` rule that definitely matches, an unresolved one might).

    Callers must consult this before `select()`. `WebSecurity` ignoring is servlet-only:
    with `reactive=True` the result is always `(None, False)`."""
    if reactive is True:
        return None, False
    if path == UNRESOLVED_PATH:
        return None, True
    path = _norm_path(path)
    amb = False
    for r in sec.ignoring:
        m = _rule_match(r, path, method, slash, suffix)
        if m == _NO:
            continue
        if m == _MAYBE or not r.resolved:
            amb = True
            continue
        return r, amb
    return None, amb


# -- expression helpers ------------------------------------------------------

def _an(a) -> str:
    """Annotation simple name: the last dotted segment."""
    return a.name.rsplit(".", 1)[-1]


def _simple(name: str | None) -> str:
    out, depth = [], 0
    for ch in name or "":
        depth += (ch == "<") - (ch == ">")
        if depth == 0 and ch != ">":
            out.append(ch)
    return "".join(out).replace("[]", "").strip().rsplit(".", 1)[-1]


def _dotted(e) -> str | None:
    if not isinstance(e, dict):
        return None
    if e.get("k") == "name":
        return e["id"]
    if e.get("k") == "field":
        base = _dotted(e.get("obj"))
        return f"{base}.{e['name']}" if base else None
    return None


def _render(e, depth: int = 0) -> str:
    if not isinstance(e, dict) or depth > 4:
        return "..."
    k = e.get("k")
    if k == "name":
        return e["id"]
    if k == "field":
        return f"{_render(e.get('obj'), depth + 1)}.{e['name']}"
    if k == "call":
        obj = e.get("obj")
        head = f"{_render(obj, depth + 1)}." if obj is not None else ""
        return f"{head}{e['name']}({', '.join(_render(a, depth + 1) for a in e.get('args') or [])})"
    if k == "lit":
        return repr(e.get("v"))
    if k == "new":
        return f"new {e['type']}(...)"
    if k == "lambda":
        return "<lambda>"
    return f"<{k}>"


def _has_name(node, names: set[str]) -> bool:
    if isinstance(node, dict):
        if node.get("k") == "name" and node.get("id") in names:
            return True
        return any(_has_name(v, names) for key, v in node.items()
                   if key != "anon" and isinstance(v, (dict, list)))
    if isinstance(node, list):
        return any(_has_name(v, names) for v in node)
    return False


def _unwind(expr) -> tuple[dict | None, list[dict]]:
    calls: list[dict] = []
    cur = expr
    while isinstance(cur, dict) and cur.get("k") == "call" and cur.get("obj") is not None:
        calls.append(cur)
        cur = cur["obj"]
    calls.reverse()
    return cur, calls


def _local_env(m: Method) -> dict[str, dict]:
    """Locals of `m` that are declared once, never reassigned and have an initializer."""
    decls: dict[str, list] = {}
    blocked: set[str] = set()

    stack: list = [m.body or []]     # a stack, not recursion: expressions can be thousands deep
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            k = n.get("k")
            if k == "local" and "name" in n:
                decls.setdefault(n["name"], []).append(n.get("init"))
            elif k == "foreach" and "name" in n:
                blocked.add(n["name"])
            elif k == "lambda":
                blocked.update(n.get("params") or [])
            elif k == "assign":
                blocked.add(_dotted(n.get("target")) or "")
            elif k == "unary" and str(n.get("op", "")).replace("post", "") in ("++", "--"):
                blocked.add(_dotted(n.get("e")) or "")
            elif k is None and "types" in n and "name" in n:
                blocked.add(n["name"])
            stack.extend(reversed([v for key, v in n.items() if key != "anon" and isinstance(v, (dict, list))]))
        elif isinstance(n, list):
            stack.extend(reversed(n))

    blocked.update(p.name for p in m.params)
    return {n: i[0] for n, i in decls.items()
            if len(i) == 1 and i[0] is not None and n not in blocked}


_LIST_HEADS = {"List", "Set", "Arrays", "Stream"}


def _normalize(e, env: dict[str, dict], depth: int = 0):
    """Substitute effectively-final locals and fold array/list literals into `array`."""
    if not isinstance(e, dict) or depth > 8:
        return e
    k = e.get("k")
    if k == "name" and e["id"] in env:
        return _normalize(env[e["id"]], env, depth + 1)
    if k == "newarray" and e.get("items") is not None:
        return {"k": "array", "items": [_normalize(i, env, depth + 1) for i in e["items"]],
                "line": e.get("line", 0)}
    if k == "bin":
        return {**e, "l": _normalize(e["l"], env, depth + 1), "r": _normalize(e["r"], env, depth + 1)}
    if k == "call":
        obj, name, args = e.get("obj"), e["name"], e.get("args") or []
        head = _dotted(obj)
        if head is not None and head.rsplit(".", 1)[-1] in _LIST_HEADS and name in ("of", "asList"):
            items = [_normalize(a, env, depth + 1) for a in args]
            if len(items) == 1 and items[0].get("k") == "array":
                return items[0]
            return {"k": "array", "items": items, "line": e.get("line", 0)}
        if name == "toArray" and obj is not None:
            inner = _normalize(obj, env, depth + 1)
            if isinstance(inner, dict) and inner.get("k") == "array":
                return inner
    return e


# -- builder walk ------------------------------------------------------------

@dataclass
class _Spec:
    kind: str = "matchers"        # matchers | any | skip
    patterns: list[str] = field(default_factory=list)
    methods: list[str] | None = None
    regex: bool = False
    resolved: bool = True
    reason: str = ""
    line: int = 0
    exact: bool = False


@dataclass
class _State:
    mode: str
    pending: _Spec | None = None


class _Walk:
    """Walks one bean/configure method and gathers the chain (or ignoring) rules."""

    def __init__(self, bld: "_Builder", f: FileIR, t: TypeDecl, m: Method, kind: str) -> None:
        self.b = bld
        self.f, self.t, self.m, self.kind = f, t, m, kind
        self.env = _local_env(m)
        self.rules: list[MatchRule] = []
        self.matchers: list[str] | None = None
        self.matchers_resolved = True
        self.matchers_regex = False
        self.matchers_exact = False
        self.groups = 0
        self.reasons: list[str] = []
        self.calls: list[dict] = []
        self.known: set[str] = set()
        self.checked = ""     # the custom manager behind the last verdict
        self.needs: tuple | None = None  # the authorities that pass the last role verdict

    # -- flags and statements

    def flag(self, reason: str) -> None:
        if reason not in self.reasons:
            self.reasons.append(reason)

    def run(self, params: set[str], mode: str, body: list[dict] | None = None) -> None:
        aliases = {p: mode for p in params}
        self.known |= params
        self.stmts(self.m.body if body is None else body, aliases, True)

    def stmts(self, stmts, aliases: dict[str, str], top: bool) -> None:
        for st in stmts or []:
            if isinstance(st, dict):
                self.stmt(st, aliases, top)

    def stmt(self, st: dict, aliases: dict[str, str], top: bool) -> None:
        k = st.get("k")
        if k == "local":
            init = st.get("init")
            if init is None:
                return
            if isinstance(init, dict) and init.get("k") == "name" and init["id"] in aliases:
                aliases[st["name"]] = aliases[init["id"]]
                self.known.add(st["name"])
                return
            res = self.chain(init, aliases, top)
            if res is not None:
                aliases[st["name"]] = ("http" if _simple(st.get("type")) in _BUILDER_TYPES
                                       else res.mode)
                self.known.add(st["name"])
        elif k in ("expr", "return"):
            if st.get("e") is not None:
                self.chain(st["e"], aliases, top)
        elif k == "block":
            self.stmts(st.get("body"), aliases, top)
        elif k in ("local_class", "break", "continue", "empty"):
            return
        elif _has_name(st, self.known):
            self.flag(f"security builder used inside a {k} statement (conditional or looped "
                      "configuration is not modeled)")

    def chain(self, expr, aliases: dict[str, str], top: bool) -> _State | None:
        root, calls = _unwind(expr)
        if not (isinstance(root, dict) and root.get("k") == "name" and root["id"] in aliases):
            if _has_name(expr, self.known):
                self.flag(f"security builder passed to unanalyzed code ({_render(expr)})")
            return None
        st = _State(aliases[root["id"]])
        for c in calls:
            if top:
                self.calls.append(c)
            self.apply(c, st, top)
        if st.pending is not None:
            self.flag(f"{st.pending.kind} matcher at line {st.pending.line} has no authorization verdict")
        return st

    def lambda_body(self, lam: dict, mode: str, what: str) -> None:
        params = lam.get("params") or []
        if len(params) != 1:
            self.flag(f"{what} lambda has no usable parameter")
            return
        body = lam.get("body")
        stmts = body if isinstance(body, list) else [{"k": "expr", "e": body, "line": lam.get("line", 0)}]
        added = params[0] not in self.known
        self.known.add(params[0])
        self.stmts(stmts, {params[0]: mode}, False)
        if added:
            self.known.discard(params[0])

    # -- calls

    def apply(self, c: dict, st: _State, top: bool) -> None:
        name, args = c["name"], c.get("args") or []
        for a in args:
            handled = (isinstance(a, dict) and a.get("k") == "lambda"
                       and (name in _AUTHZ or name in ("securityMatchers", "requestMatchers")))
            if not handled and _has_name(a, self.known):
                self.flag(f"security builder passed to {name}()")
        if self.kind == "web":
            self.apply_web(c, st)
            return
        if name == "accessDecisionManager":
            self.flag("accessDecisionManager(...) replaces how access rules are decided; "
                      "its voters are not evaluated")
        mode = st.mode
        if name == "and" and not args:
            self.check_pending(st)
            st.mode = "http"
        elif mode in ("http", "other"):
            self.apply_builder(c, st, name, args)
        elif mode == "registry":
            self.apply_registry(c, st, name, args)
        elif mode == "matcher_cfg" and name in _REGISTRY_MATCHERS:
            self.add_chain_matchers(self.spec(name, args, c), new_group=False)

    def check_pending(self, st: _State) -> None:
        if st.pending is not None:
            self.flag(f"matcher at line {st.pending.line} has no authorization verdict")
            st.pending = None

    def apply_builder(self, c: dict, st: _State, name: str, args: list[dict]) -> None:
        if name == "disable" and not args and st.mode == "other":
            st.mode = "http"
        elif name in _AUTHZ:
            if not args:
                st.mode = "registry"
            elif isinstance(args[0], dict) and args[0].get("k") == "lambda":
                self.lambda_body(args[0], "registry", name)
                st.mode = "http"
            else:
                self.flag(f"{name} argument {_render(args[0])} is not an inline lambda")
                st.mode = "http"
        elif name in _ALWAYS_CHAIN_LEVEL or (st.mode == "http" and name in ("requestMatcher", "requestMatchers")):
            self.chain_level(c, st, name, args)
        elif name in ("apply", "with"):
            self.flag(f"custom configurer applied with {name}() is not analyzed")
            st.mode = "http"
        elif not args:
            st.mode = "other"

    def chain_level(self, c: dict, st: _State, name: str, args: list[dict]) -> None:
        if len(args) == 1 and isinstance(args[0], dict) and args[0].get("k") == "lambda":
            self.groups += 1
            self.lambda_body(args[0], "matcher_cfg", name)
            st.mode = "http"
        elif not args:
            self.groups += 1
            st.mode = "matcher_cfg"
        else:
            self.add_chain_matchers(self.spec(name, args, c), new_group=True)
            st.mode = "http"

    def add_chain_matchers(self, sp: _Spec, new_group: bool) -> None:
        if new_group:
            self.groups += 1
        if self.groups > 1:
            self.flag("more than one securityMatcher/requestMatcher group on the chain")
        if not sp.resolved:
            self.matchers_resolved = False
            self.flag(sp.reason)
        if sp.methods:
            self.matchers_resolved = False
            self.flag("securityMatcher restricted by HTTP method is not modeled")
        if self.matchers is not None and sp.patterns and self.matchers_regex != sp.regex:
            self.flag("securityMatcher mixes regex and ant patterns")
            self.matchers_resolved = False
        if sp.patterns or self.matchers is None:
            self.matchers_regex = sp.regex if sp.patterns else self.matchers_regex
        self.matchers = (self.matchers or []) + sp.patterns
        self.matchers_exact = self.matchers_exact or sp.exact

    def apply_registry(self, c: dict, st: _State, name: str, args: list[dict]) -> None:
        if name in _REGISTRY_MATCHERS or name in ("matchers", "anyRequest", "anyExchange",
                                                  "dispatcherTypeMatchers"):
            self.check_pending(st)
            st.pending = self.registry_spec(name, args, c)
        elif name == "servletPath" and st.pending is not None:
            st.pending.resolved = False
            st.pending.reason = st.pending.reason or "servletPath qualifier is not modeled"
        elif st.pending is not None:
            self.emit(st, self.verdict(name, args), c)

    def registry_spec(self, name: str, args: list[dict], c: dict) -> _Spec:
        line = self.line_of(c)
        if name in ("anyRequest", "anyExchange"):
            return _Spec("any", line=line)
        if name == "dispatcherTypeMatchers":
            texts = [_dotted(a) or "" for a in args]
            if texts and all(t.rsplit(".", 1)[-1] in ("FORWARD", "ERROR", "INCLUDE", "ASYNC")
                             for t in texts):
                return _Spec("skip", line=line)
            return _Spec(patterns=[], resolved=False, line=line,
                         reason="dispatcherTypeMatchers includes the request dispatch or is unresolved")
        if name == "matchers":
            return _Spec(patterns=[], resolved=False, line=line,
                         reason="matchers(...) with exchange matcher objects is not modeled")
        return self.spec(name, args, c)

    def emit(self, st: _State, verdict: str, c: dict) -> None:
        sp, st.pending = st.pending, None
        if sp is None or sp.kind == "skip":
            return
        if not sp.resolved:
            self.flag(sp.reason)
        self.rules.append(MatchRule(
            None if sp.kind == "any" else (sp.patterns if sp.resolved else []),
            sp.methods, verdict, self.t.file, sp.line, sp.regex, sp.resolved,
            "" if sp.resolved else sp.reason, custom_check=self.checked, needs=self.needs,
            exact=sp.exact))

    def apply_web(self, c: dict, st: _State) -> None:
        name = c["name"]
        if name == "ignoring" and st.mode == "web":
            st.mode = "ignoring"
        elif st.mode == "ignoring" and name == "anyRequest":
            self.rules.append(MatchRule(None, None, "permitAll", self.t.file, c.get("line", 0)))
        elif st.mode == "ignoring" and name not in _REGISTRY_MATCHERS and c.get("args"):
            self.rules.append(MatchRule([], None, "permitAll", self.t.file, self.line_of(c),
                                        resolved=False,
                                        reason=f"ignoring().{name}(...) is not modeled"))
        elif st.mode == "ignoring" and name in _REGISTRY_MATCHERS:
            sp = self.spec(name, c.get("args") or [], c)
            self.rules.append(MatchRule(sp.patterns if sp.resolved else [], sp.methods, "permitAll",
                                        self.t.file, sp.line, sp.regex, sp.resolved,
                                        "" if sp.resolved else sp.reason, exact=sp.exact))

    # -- verdicts

    def verdict(self, name: str, args: list[dict]) -> str:
        self.checked, self.needs = "", None
        if name in _VERDICTS:
            if _VERDICTS[name] == "role":
                self.needs = self.tested(name, args)
            return _VERDICTS[name]
        if name != "access" or len(args) != 1:
            return "unknown"
        arg = _normalize(args[0], self.env)
        if isinstance(arg, dict) and arg.get("k") == "new" and \
                _simple(arg.get("type")) == "WebExpressionAuthorizationManager" and arg.get("args"):
            arg = _normalize(arg["args"][0], self.env)
        vals = self.b.index.string_values(arg, self.f, self.t, self.m)
        if not vals:
            return self.manager(arg)
        self.b.model.cache.setdefault("access_expressions", []).extend(
            (v, self.f.path, self.m.line) for v in vals)
        found = {_spel_verdict(v) for v in vals}
        each = [spel_needs(v) for v in vals]
        self.needs = None if None in each else tuple(x for n in each for x in n)
        return found.pop() if len(found) == 1 else "unknown"

    def tested(self, name: str, args: list[dict]) -> tuple | None:
        """The authorities `hasRole` and the like accept; None when an argument is not read."""
        out: list[str] = []
        for a in args:
            vals = self.b.index.string_values(_normalize(a, self.env), self.f, self.t, self.m)
            if vals is None:
                return None
            out += [x for v in vals for x in _role_names(v, name.endswith("Role"))]
        return tuple(out) or None

    def manager(self, arg) -> str:
        """The verdict of an `access(<manager>)` that is not a SpEL string."""
        try:
            got = guards.access_manager(self.b.model, self.f, self.t, self.m, arg)
        except Exception as exc:  # noqa: BLE001 -- one manager must not lose the security model
            self.b.model.cache.setdefault("guard_errors", []).append(exc)
            return "unknown"
        if got.verdict == guards.NEVER:
            if not got.populates:
                self.b.model.cache.setdefault("never_denies", []).append(
                    (got.file, got.line, got.label, f"passed to access() in {self.t.name}.{self.m.name}"))
            return "access_permit"
        if got.verdict == guards.MAY:
            self.checked = got.label
            return "role"
        return "unknown"

    # -- matcher arguments

    def line_of(self, c: dict) -> int:
        lines = [a["line"] for a in c.get("args") or [] if isinstance(a, dict) and a.get("line")]
        return min(lines) if lines else c.get("line", 0)

    def spec(self, name: str, args: list[dict], c: dict) -> _Spec:
        sp = _Spec(line=self.line_of(c))
        pairs: list[tuple[str, str | None]] = []
        kinds: set[str] = set()
        bad: str | None = None
        method: str | None = None
        for raw in args:
            a = _normalize(raw, self.env)
            http = self._http_method(a)
            if http is not None:
                method = http
                continue
            got = self._matcher_object(a)
            if got is not None:
                items, rx, err = got
                if err:
                    bad = bad or err
                else:
                    kinds.add("regex" if rx else "ant")
                    pairs.extend(items)
                    sp.exact = sp.exact or self._exact_object(a)
                continue
            vals = self.b.index.string_values(a, self.f, self.t, self.m)
            if vals is None:
                bad = bad or f"{name} argument {_render(raw)} could not be resolved"
            else:
                kinds.add("regex" if name.startswith("regex") else "ant")
                pairs.extend((v, None) for v in vals)
                sp.exact = sp.exact or name in _EXACT_NAMES
        if len(kinds) > 1:
            bad = bad or f"{name} mixes regex and ant matchers"
        sp.regex = "regex" in kinds
        if bad:
            sp.resolved, sp.reason, sp.patterns = False, bad, []
            sp.methods = [method] if method else None
            return sp
        verbs = {m for _, m in pairs if m}
        if (method and verbs) or len(verbs) > 1 or (verbs and any(m is None for _, m in pairs)):
            sp.resolved, sp.reason = False, f"{name} mixes matchers with different HTTP methods"
        sp.patterns = [p for p, _ in pairs] or (["/**"] if method else [])
        sp.methods = [method] if method else (sorted(verbs) if verbs else None)
        if not pairs and not method and sp.resolved:
            sp.resolved, sp.reason = False, f"{name} has no resolvable matcher arguments"
        return sp

    @staticmethod
    def _exact_object(a: dict) -> bool:
        if a.get("k") == "new":
            return _simple(a.get("type")) in _EXACT_TYPES
        return a.get("name") in _EXACT_NAMES and _simple(_dotted(a.get("obj"))) in _EXACT_TYPES

    @staticmethod
    def _http_method(a) -> str | None:
        if (isinstance(a, dict) and a.get("k") == "field" and a["name"] in _VERBS
                and _simple(_dotted(a.get("obj"))) == "HttpMethod"):
            return a["name"]
        return None

    def _matcher_object(self, a):
        """(items, regex, error) for RequestMatcher-like arguments, else None."""
        if not isinstance(a, dict):
            return None
        k = a.get("k")
        if k == "new":
            ty = _simple(a.get("type"))
            if ty in ("AntPathRequestMatcher", "RegexRequestMatcher"):
                return self._pattern_args(a.get("args") or [], ty.startswith("Regex"))
            if ty == "MvcRequestMatcher" and len(a.get("args") or []) >= 2:
                return self._pattern_args(a["args"][1:], False)
            return [], False, f"request matcher {_render(a)} is not modeled"
        if k == "call":
            nm = a["name"]
            head = _simple(_dotted(a.get("obj")))
            if nm in ("antMatcher", "regexMatcher") and head in ("AntPathRequestMatcher", "RegexRequestMatcher"):
                return self._pattern_args(a.get("args") or [], nm.startswith("regex"))
            if nm == "pattern" and a.get("args"):
                return self._pattern_args(a["args"], False)
            obj = a.get("obj")
            if (nm == "matcher" and isinstance(obj, dict) and obj.get("k") == "call"
                    and obj["name"] == "withDefaults"
                    and _simple(_dotted(obj.get("obj"))) == "PathPatternRequestMatcher"):
                return self._pattern_args(a.get("args") or [], False)
            return [], False, f"request matcher {_render(a)} is not modeled"
        return None

    def _pattern_args(self, args: list[dict], rx: bool):
        """Matcher constructor/factory arguments: ([HttpMethod,] pattern[, method])."""
        norm = [_normalize(x, self.env) for x in args]
        method = self._http_method(norm[0]) if norm else None
        rest = norm[1:] if method else norm
        if not rest or len(rest) > 2:
            return [], rx, "request matcher arguments are not modeled"
        pats = self.b.index.string_values(rest[0], self.f, self.t, self.m)
        if pats is None:
            return [], rx, f"request matcher argument {_render(rest[0])} could not be resolved"
        if len(rest) == 2:
            second = self._http_method(rest[1])
            if second is None:
                vals = self.b.index.string_values(rest[1], self.f, self.t, self.m)
                second = vals[0].upper() if vals and len(vals) == 1 and vals[0].upper() in _VERBS else None
            if second is None or method:
                return [], rx, "request matcher HTTP method could not be resolved"
            method = second
        return [(p, method) for p in pats], rx, None


_SPEL_ATOM = re.compile(
    r"has(?:Role|AnyRole|Authority|AnyAuthority)\(\s*(?:'[^']*'|\"[^\"]*\")"
    r"(?:\s*,\s*(?:'[^']*'|\"[^\"]*\"))*\s*\)"
    r"|isAuthenticated\(\)|isFullyAuthenticated\(\)|fullyAuthenticated|authenticated")


def _spel_verdict(s: str) -> str:
    s = s.strip()
    if s in ("permitAll", "permitAll()", "true"):
        return "access_permit"
    if s in ("denyAll", "denyAll()", "false"):
        return "denyAll"
    if s in ("isAnonymous()", "anonymous"):
        return "anonymous"
    atoms = _SPEL_ATOM.findall(s)
    rest = re.sub(r"\band\b|\bor\b|&&|\|\||[()\s]", "", _SPEL_ATOM.sub("", s))
    if not atoms or rest:
        return "unknown"
    return "role" if any(x.startswith("has") for x in atoms) else "authenticated"


# -- model construction ------------------------------------------------------

class _Builder:
    def __init__(self, model) -> None:
        self.model = model
        self.index = model.index

    def run(self) -> SecurityModel:
        chains: list[Chain] = []
        ignoring: list[MatchRule] = []
        for f in self.model.files:
            mod = self.model.module_of(f.path).dir
            for t in iter_types(f):
                adapter = self._is_adapter(t)
                for m in t.methods:
                    if m.synthetic or m.is_constructor or m.name.startswith("lambda$"):
                        continue
                    n_chains, n_rules = len(chains), len(ignoring)
                    self._method(f, t, m, adapter, chains, ignoring)
                    for c in chains[n_chains:]:
                        c.module = mod
                    for r in ignoring[n_rules:]:
                        r.module = mod
        signals = {m.dir: self._signals(m) for m in self.model.modules}
        everything = list(signals.values())
        external = "; ".join(dict.fromkeys(
            p for s in everything if s.external_config for p in s.external_config.split("; ")))
        hidden = "; ".join(dict.fromkeys(s.hidden_config for s in everything if s.hidden_config))
        default_off: dict[str, str] = {}
        for s in everything:
            for stack, why in s.default_off.items():
                default_off.setdefault(stack, why)
        return SecurityModel(chains, ignoring, any(s.starter for s in everything),
                             external or None,
                             _decide_method_security(everything, [m for s in everything for m in s.mains]),
                             signals, hidden or None, default_off=default_off,
                             enabled=frozenset().union(*(s.enabled for s in everything)),
                             customized=next((c for d in signals if (c := _customized(
                                 self.model, everything, d, [d]))), ""),
                             **_merge_anonymous(everything))

    def _signals(self, mod) -> ModuleSignals:
        files = [f for f in self.model.files if self.model.module_of(f.path).dir == mod.dir]
        others = boot_default.other_files(self.model, mod)
        xml, xml_ms = self._xml_security(others)
        unread, mentioned = self._unread_sources(others)
        hidden = "; ".join(x for x in (self._hidden_config(files), *xml, *unread) if x) or None
        external = self._external_config(files, mod)
        default_off, undecided = self._default_off(files, mod, others)
        external = "; ".join(dict.fromkeys(x for x in (external, *mentioned, *undecided) if x)) or None
        if hidden:
            external = "; ".join(x for x in (external, hidden) if x)
        enabled = self._enabled(files)
        sig = ModuleSignals(self._starter(mod, enabled), external, None, hidden, default_off, enabled,
                            [*self._method_security(files), *xml_ms], self._boot_mains(mod, files, others),
                            self._scan_filtered(files))
        sig.anon, sig.anon_unread, sig.anon_widened = _Anonymous(self).read(files, others)
        sig.customizer = _Customizers(self).read(files, others)
        sig.path_matching = _path_matching(self.model, mod, files, others)
        sig.method_security = _decide_method_security([sig], sig.mains)
        return sig

    def _hidden_config(self, files: list[FileIR]) -> str | None:
        """Unparsed files and files with syntax errors may have lost security configuration to
        the error region; one that mentions a security type is reported (never skipped)."""
        reasons: list[str] = []
        for f in files:
            if f.parsed and not f.error_regions:
                continue
            try:
                text = read_text_safe(self.model.root / f.path)
            except OSError:
                text = ""
            if not text or _SECURITY_TOKENS.search(text):
                reasons.append(f"syntax errors in {f.path} may hide security configuration")
        return "; ".join(reasons) or None

    # -- chains

    def _is_adapter(self, t: TypeDecl) -> bool:
        names = {_simple(n) for n in t.extends}
        for s in self.index.supertypes(t):
            names |= {_simple(n) for n in s.extends}
        return "WebSecurityConfigurerAdapter" in names

    def _is_bean(self, m: Method) -> bool:
        return any(_an(a) == "Bean" for a in m.annotations)

    def _method(self, f, t, m, adapter, chains, ignoring) -> None:
        rt = _simple(m.return_type)
        first = _simple(m.params[0].type) if m.params else ""
        if self._is_bean(m) and rt in _CHAIN_TYPES:
            chains.append(self._chain(f, t, m, m.name, _order_ann(m, t), first))
        elif adapter and m.name == "configure" and first == "HttpSecurity":
            chains.append(self._chain(f, t, m, t.name, _order_ann(m, t, adapter_fallback=True), first))
        elif adapter and m.name == "configure" and first == "WebSecurity":
            ignoring.extend(self._cond_rules(f, t, m, self._ignoring(f, t, m, {m.params[0].name}, m.body)))
        elif self._is_bean(m) and rt == "WebSecurityCustomizer":
            ignoring.extend(self._cond_rules(f, t, m, self._customizer(f, t, m)))

    def _conditional(self, f, t, m) -> str | None:
        """Reason when the method, its type or an enclosing type is @Profile/@Conditional*."""
        anns = list(m.annotations) if m is not None else []
        cur, seen = t, set()
        while cur is not None and id(cur) not in seen:
            seen.add(id(cur))
            anns += cur.annotations
            cur = self.index.resolve_type(cur.outer, f) if cur.outer else None
        for a in anns:
            n = _an(a)
            if n == "Profile" or n.startswith("Conditional"):
                return f"is conditional (@{n}); it may be inactive"
        return None

    def _order_of(self, f, t, ann) -> tuple[int | None, str | None]:
        if ann is None:
            return None, None
        expr = ann.args.get("value")
        if expr is None:
            return None, "@Order has no value"
        v = self._int(expr, f, t, 0)
        if v is None:
            return None, "@Order value could not be resolved"
        return v, None

    def _chain(self, f, t, m, name, order_info, first) -> Chain:
        ann, default = order_info
        order, order_err = self._order_of(f, t, ann)
        if ann is None:
            order = default
        reactive = _simple(m.return_type) == "SecurityWebFilterChain" or first == "ServerHttpSecurity"
        reasons: list[str] = []
        if order_err:
            reasons.append(order_err)
        cond = self._conditional(f, t, m)
        if cond:
            reasons.append(f"chain bean {cond}")
        if first not in _BUILDER_TYPES:
            reasons.append("chain method has no HttpSecurity/ServerHttpSecurity parameter")
            return Chain(name, t.file, m.line, order, None, [], False, "; ".join(reasons),
                         reactive, [], order_unknown=bool(order_err))
        w = _Walk(self, f, t, m, "http")
        w.run({m.params[0].name}, "http")
        reasons += w.reasons
        return Chain(name, t.file, m.line, order, w.matchers, w.rules, not reasons,
                     "; ".join(reasons), reactive, w.calls, w.matchers_resolved,
                     w.matchers_regex, bool(order_err), matchers_exact=w.matchers_exact)

    # -- ignoring

    def _cond_rules(self, f, t, m, rules: list[MatchRule]) -> list[MatchRule]:
        cond = self._conditional(f, t, m)
        if not cond:
            return rules
        reason = f"ignoring source {cond}"
        out = [MatchRule([], r.methods, r.verdict, r.file, r.line, r.regex, False, reason, exact=r.exact)
               for r in rules]
        return out or [MatchRule([], None, "permitAll", t.file, m.line, resolved=False, reason=reason)]

    def _ignoring(self, f, t, m, params, body) -> list[MatchRule]:
        w = _Walk(self, f, t, m, "web")
        w.run(params, "web", body)
        out = list(w.rules)
        if w.reasons:
            out.append(MatchRule([], None, "permitAll", t.file, m.line, resolved=False,
                                 reason="; ".join(w.reasons)))
        return out

    def _customizer(self, f, t, m) -> list[MatchRule]:
        unres = [MatchRule([], None, "permitAll", t.file, m.line, resolved=False,
                           reason="WebSecurityCustomizer bean body is not analyzable")]
        rets = [s for s in _walk_stmts(m.body) if s.get("k") == "return" and s.get("e")]
        if len(rets) != 1:
            return unres
        e = rets[0]["e"]
        if isinstance(e, dict) and e.get("k") == "lambda" and len(e.get("params") or []) == 1:
            body = e["body"] if isinstance(e["body"], list) else \
                [{"k": "expr", "e": e["body"], "line": e.get("line", 0)}]
            lam = next((x for x in t.methods if x.name == e.get("method")), m)
            return self._ignoring(f, t, lam, {e["params"][0]}, body)
        if isinstance(e, dict) and e.get("k") == "new" and e.get("anon"):
            anon = self.index.resolve_type(e["anon"], f)
            cm = next((x for x in anon.methods if x.name == "customize" and x.params), None) \
                if anon else None
            if cm is not None:
                return self._ignoring(f, anon, cm, {cm.params[0].name}, cm.body)
        return unres

    # -- constants

    def _const(self, e, f, t):
        d = _dotted(e)
        if d is None or t is None:
            return None
        head, _, last = d.rpartition(".")
        if head:
            owner = self.index.resolve_type(head, f)
            scopes = [owner] + self.index.supertypes(owner) if owner else []
        else:
            scopes, cur, seen = [], t, set()
            while cur is not None and id(cur) not in seen:
                seen.add(id(cur))
                scopes += [cur] + self.index.supertypes(cur)
                cur = self.index.resolve_type(cur.outer, f) if cur.outer else None
        for s in scopes:
            for fld in s.fields:
                if fld.name == last and {"static", "final"} <= fld.modifiers and fld.init is not None:
                    return fld.init, self.index.file_of(s), s
        return None

    def _int(self, e, f, t, depth: int) -> int | None:
        if depth > 8 or not isinstance(e, dict):
            return None
        k = e.get("k")
        if k == "lit":
            v = e.get("v")
            return v if e.get("t") == "int" and isinstance(v, int) else None
        if k == "unary" and e.get("op") in ("-", "+"):
            v = self._int(e.get("e"), f, t, depth + 1)
            return None if v is None else (-v if e["op"] == "-" else v)
        if k == "cast":
            return self._int(e.get("e"), f, t, depth + 1)
        if k == "bin" and e.get("op") in ("+", "-", "*"):
            a, b = self._int(e["l"], f, t, depth + 1), self._int(e["r"], f, t, depth + 1)
            if a is None or b is None:
                return None
            return {"+": a + b, "-": a - b, "*": a * b}[e["op"]]
        if k in ("name", "field"):
            found = self._const(e, f, t)
            if found is not None:
                return self._int(found[0], found[1], found[2], depth + 1)
            d = _dotted(e) or ""
            head, _, last = d.rpartition(".")
            if last in _ORDER_CONSTANTS and head in ("", "Ordered", "org.springframework.core.Ordered"):
                return _ORDER_CONSTANTS[last]
            if last == "BASIC_AUTH_ORDER" and head.rsplit(".", 1)[-1] == "SecurityProperties":
                return _BASIC_AUTH_ORDER
        return None

    def _bool(self, e, f, t, depth: int = 0) -> bool | None:
        if depth > 6 or not isinstance(e, dict):
            return None
        if e.get("k") == "lit" and e.get("t") == "bool":
            return e["v"]
        if e.get("k") in ("name", "field"):
            found = self._const(e, f, t)
            if found is not None:
                return self._bool(found[0], found[1], found[2], depth + 1)
        return None

    # -- signals

    def _starter(self, mod, enabled: frozenset) -> bool:
        artifacts = {dep[1] for dep in mod.effective_dependencies}
        return _BOOT_STARTER in artifacts or (_CONFIG_ARTIFACT in artifacts and bool(enabled))

    # -- the default chain

    def _expand(self, a, f, t):
        """`a` and the annotations it is composed of: (annotation, file, type, depth)."""
        todo, seen = [(a, f, t, 0)], set()
        while todo:
            cur, cf, ct, depth = todo.pop(0)
            yield cur, cf, ct, depth
            decl = self.index.resolve_type(cur.name, cf)
            if decl is None or decl.kind != "annotation" or id(decl) in seen:
                continue
            seen.add(id(decl))
            df = self.index.file_of(decl)
            todo += [(inner, df, decl, depth + 1) for inner in decl.annotations]

    def _annotated(self, files: list[FileIR]):
        for f in files:
            for t in iter_types(f):
                if t.kind == "annotation":
                    continue  # a declared meta-annotation counts only where it is used
                for a in t.annotations:
                    yield f, t, a

    def _enabled(self, files: list[FileIR]) -> frozenset:
        out = set()
        for f, t, a in self._annotated(files):
            for cur, _cf, _ct, _d in self._expand(a, f, t):
                if _an(cur) in _ENABLERS and not self._conditional(f, t, None):
                    out.add(_ENABLERS[_an(cur)])
        return frozenset(out)

    def _class_names(self, e, f, t) -> tuple[list[str], bool]:
        """(simple names the expression lists, False when part of it cannot be read)."""
        items = e.get("items", []) if isinstance(e, dict) and e.get("k") == "array" else [e]
        names: list[str] = []
        resolved = True
        for item in items:
            if isinstance(item, dict) and item.get("k") == "class_lit":
                if self.index.resolve_type(item["type"], f) is None:  # not the repository's own class
                    names.append(_simple(item["type"]))
                continue
            values = self.index.string_values(item, f, t)
            if values is None or any(boot_default.unreadable_list(v) for v in values):
                resolved = False
                continue
            names += [p.strip().rsplit(".", 1)[-1] for v in values for p in v.split(",") if p.strip()]
        return names, resolved

    def _mentions_default(self, e, f, t) -> bool:
        return any(n in boot_default.DEFAULT_CONFIGS for n in self._class_names(e, f, t)[0])

    def _annotation_excludes(self, files: list[FileIR], off: dict, undecided: list) -> None:
        for f, t, a in self._annotated(files):
            expanded = list(self._expand(a, f, t))
            sources = [x for x in expanded if _an(x[0]) in _BOOT_APPS]
            where = f"{f.path}:{a.line}"
            if not sources:
                if any(k in a.args and self._mentions_default(a.args[k], f, t) for k in _EXCLUDE_ARGS):
                    undecided.append(f"@{_an(a)} ({where}) may exclude the default security auto-configuration")
                continue
            composed = expanded[0] not in sources
            if composed:
                sources.append(expanded[0])
            found: list[tuple[str, str]] = []
            unread = False
            for ann, af, at, _depth in sources:
                for key in _EXCLUDE_ARGS:
                    if key not in ann.args:
                        continue
                    names, resolved = self._class_names(ann.args[key], af, at)
                    found += [(n, _an(ann)) for n in names if n in boot_default.DEFAULT_CONFIGS]
                    if not resolved:
                        unread = True
                        undecided.append(f"{key} of @{_an(ann)} ({where}) could not be resolved")
            if composed:
                other = any(self._mentions_default(v, f, t) for k, v in a.args.items() if k not in _EXCLUDE_ARGS)
                declared = self.index.resolve_type(a.name, f)
                text = read_text_safe(self.model.root / declared.file) if declared and not found else ""
                if other or boot_default.MENTIONS_DEFAULT.search(text):
                    unread = True
                    undecided.append(f"@{_an(a)} ({where}) may exclude the default security auto-configuration")
            if not found:
                continue
            cond = self._conditional(f, t, None)
            for name, annotation in found:
                if cond:
                    undecided.append(f"{name} is excluded at {where} by a type that {cond}")
                elif not unread:
                    off.setdefault(boot_default.DEFAULT_CONFIGS[name], f"Spring Boot default security is off: {name} "
                                                           f"is excluded by @{annotation} ({where})")

    def _default_off(self, files: list[FileIR], mod, others: list[str]) -> tuple[dict, list[str]]:
        off: dict[str, str] = {}
        undecided: list[str] = []
        self._annotation_excludes(files, off, undecided)
        boot_default.config_excludes(self.model, mod, off, undecided)
        for f in files:
            if boot_default.EXCLUDE_KEY in boot_default.java_code(read_text_safe(self.model.root / f.path)):
                undecided.append(f"{f.path} sets {boot_default.EXCLUDE_KEY} in code")
        for rel, text in boot_default.unread_configs(self.model, mod):
            if boot_default.may_exclude(text):
                undecided.append(f"config file outside the default resources folder: {rel} may exclude "
                                 "auto-configurations")
        # settings the loader does not read: other files on the classpath, and skipped YAML
        base = self.model.root / mod.dir if mod.dir else self.model.root
        loaded = {appconfig._rel(path, self.model.root) for _, path, _ in appconfig._candidate_files(base)}
        skipped = {n.split(":", 1)[0] for n in boot_default.config_of(self.model, mod).notes}
        extra = [r for r in others if r.endswith((".properties", ".yml", ".yaml"))
                 and _RESOURCE_PATH.search(r) and r not in loaded]
        for rel in [*extra, *sorted(skipped)]:
            if boot_default.MENTIONS_DEFAULT.search(read_text_safe(self.model.root / rel)):
                undecided.append(f"{rel} names a default security auto-configuration and was not analyzed")
        return off, undecided

    # -- files other than the parsed Java sources

    def _xml_security(self, files: list[str]) -> tuple[list[str], list[_Enabler]]:
        """(XML that is not modelled, the method security that XML enables)."""
        out, enabling = [], []
        for rel in files:
            if not rel.lower().endswith(".xml"):
                continue
            try:
                data = (self.model.root / rel).read_bytes()
            except OSError:
                continue
            plain = data.replace(b"\0", b"")  # UTF-16 and UTF-32
            at = plain.find(_SECURITY_NS.encode())
            line = _security_element_line(data, plain.count(b"\n", 0, at) + 1) if at >= 0 else 0
            if line:
                found, modelled = _xml_method_security(data, rel)
                if found and "test" not in rel.split("/")[:-1]:
                    enabling += found
                else:
                    modelled = False
                if not modelled:
                    out.append(f"Spring Security XML configuration in {rel}:{line} is not modelled")
                    continue
            named = _SECURITY_CLASS.search(plain)
            if named:
                line = plain.count(b"\n", 0, named.start()) + 1
                out.append(f"XML in {rel}:{line} names a Spring Security class, which is not modelled")
        return out, enabling

    def _unread_sources(self, files: list[str]) -> tuple[list[str], list[str]]:
        """(configuration that may hide chains, mentions of the default auto-configurations)
        in sources of languages that are not parsed."""
        hidden, mentioned = [], []
        for rel in files:
            if not rel.endswith(_UNREAD_SOURCES):
                continue
            text = read_text_safe(self.model.root / rel)
            if _UNREAD_SECURITY.search(text):
                hidden.append(f"security configuration in {rel} is not analyzed")
            elif boot_default.MENTIONS_DEFAULT.search(text):
                mentioned.append(f"{rel} names a default security auto-configuration and is not analyzed")
        return hidden, mentioned

    def _external_config(self, files: list[FileIR], mod) -> str | None:
        reasons: list[str] = []
        for f in files:
            for t in iter_types(f):
                for a in t.annotations:
                    if _an(a) != "Import":
                        continue
                    v = a.args.get("value")
                    items = v.get("items", []) if isinstance(v, dict) and v.get("k") == "array" else [v]
                    for it in items:
                        if isinstance(it, dict) and it.get("k") == "class_lit":
                            ty = it["type"]
                            if "Security" in _simple(ty) and self.index.resolve_type(ty, f) is None:
                                reasons.append(f"@Import of {ty}, which is not in the repository, "
                                               f"may configure security ({f.path}:{a.line})")
        for group, artifact, _ in mod.effective_dependencies:
            if "security" in artifact.lower() and group not in (_SPRING_SECURITY, _BOOT):
                dep = f"{group}:{artifact}" if group else artifact
                msg = f"build dependency {dep} may provide security configuration"
                if msg not in reasons:
                    reasons.append(msg)
        for group, artifact, _ in mod.uncertain_dependencies:
            if "security" in artifact.lower() or group == _SPRING_SECURITY:
                dep = f"{group}:{artifact}" if group else artifact
                msg = f"build dependency {dep} is declared conditionally and may provide security"
                if msg not in reasons:
                    reasons.append(msg)
        return "; ".join(reasons) or None

    def _method_security(self, files: list[FileIR]) -> list[_Enabler]:
        out: list[_Enabler] = []
        wanted = ("EnableMethodSecurity", "EnableGlobalMethodSecurity", "EnableReactiveMethodSecurity")
        for f in files:
            test = _is_test_path(self._in_module(f))
            for t in iter_types(f):
                if t.kind == "annotation":
                    continue  # a declared meta-annotation counts only where it is used
                for a in t.annotations:
                    hit = self._enable_ann(a, f, wanted)
                    if hit is None:
                        continue
                    ann, af = hit
                    self._ms_unres: set[str] = set()
                    p, s, j = self._flags(ann, af, t)
                    mode = "legacy" if _an(ann) == "EnableGlobalMethodSecurity" else "new"
                    ms = MethodSecurity(p, s, j, (f.path, a.line), not self._ms_unres, self._ms_unres,
                                        frozenset({mode}))
                    e = _Enabler(ms, f"@{_an(ann)} on {t.name} ({f.path}:{a.line})")
                    # proven forms only: the Spring annotation itself, on a concrete production class
                    if (ann is a and not test and t.kind == "class" and "abstract" not in t.modifiers
                            and _an(a) != "EnableReactiveMethodSecurity" and self._spring(a, f)):
                        e.cls, e.package, e.name = id(t), t.package, t.name
                        e.blocked = self._blocked(t)
                        e.scanned = (t.outer is None or "static" in t.modifiers) and any(
                            _an(x) == "Configuration" and self._spring(x, f) for x in t.annotations)
                    out.append(e)
        return out

    # -- whether an enabler is one of the proven forms

    def _in_module(self, f: FileIR) -> str:
        d = self.model.module_of(f.path).dir
        return f.path[len(d) + 1:] if d else f.path

    def _spring(self, a, f) -> bool:
        """`a` is the JDK or Spring annotation its name says, not one of the repository or a library."""
        if self.index.resolve_type(a.name, f) is not None:
            return False
        name = _an(a)
        if "." in a.name:
            return a.name.startswith(_KNOWN_PACKAGES)
        for imp in f.imports:
            if not imp.endswith(".*") and imp.rsplit(".", 1)[-1] == name:
                return imp.startswith(_KNOWN_PACKAGES)
        return name in _KNOWN_ANNOTATIONS

    def _blocked(self, t: TypeDecl) -> str:
        """Why an annotation on `t` or an enclosing type may keep it from being registered."""
        cur, seen = t, set()
        while cur is not None and id(cur) not in seen:
            seen.add(id(cur))
            cf = self.index.file_of(cur)
            todo = [(a, cf) for a in cur.annotations]
            while todo:
                a, af = todo.pop(0)
                name = _an(a)
                if name == "Profile" or name.startswith("Conditional"):
                    return f"@{name} on {cur.name}"
                decl = self.index.resolve_type(a.name, af)
                if decl is not None and decl.kind == "annotation":
                    if id(decl) not in seen:
                        seen.add(id(decl))
                        todo += [(x, self.index.file_of(decl)) for x in decl.annotations]
                elif not self._spring(a, af):
                    return f"@{name} on {cur.name} is not a known annotation"
            cur = self.index.resolve_type(cur.outer, cf) if cur.outer else None
        return ""

    def _launches(self, files: list[FileIR], others: list[str]) -> tuple[bool, set[int]]:
        """(whether production code launches a `SpringApplication`; ids of the classes that a
        `main` passes literally to a launch -- or, when no `main` launches, a war's `configure`)."""
        launched, in_main, run, war = False, False, set(), set()
        for f in files:
            if _is_test_path(self._in_module(f)):
                continue
            if not f.parsed or f.error_regions:
                launched |= bool(_LAUNCH.search(read_text_safe(self.model.root / f.path)))
            static = any(i.startswith(_SPRING_APPLICATION) for i in f.static_imports)
            todo = list(iter_types(f))
            while todo:
                t = todo.pop()
                bodies = [(m.name, m.body, m) for m in t.methods]
                bodies += [("", x.init, None) for x in t.fields]
                for where, body, m in bodies:
                    builders = _builders(m)
                    for n in _nodes(body):
                        if isinstance(n, TypeDecl):  # an anonymous class
                            todo.append(n)
                            continue
                        found = _launch_classes(n, static, builders)
                        if found is None:
                            continue
                        launched = True
                        in_main |= where == "main"
                        if where in ("main", "configure"):
                            for name in found:
                                target = self.index.resolve_type(name, f)
                                if target is not None:
                                    (run if where == "main" else war).add(id(target))
        for rel in others:  # a launch in Kotlin or another unparsed source names no class we read
            if rel.endswith(_UNREAD_SOURCES) and not _is_test_path(rel):
                launched |= bool(_LAUNCH.search(read_text_safe(self.model.root / rel)))
        return launched, run if in_main else war

    def _inherited_boot(self, t: TypeDecl) -> tuple[TypeDecl | None, set[str]]:
        """(`t` or the superclass whose boot annotations make `t` a main class -- they are
        `@Inherited`; the names of that class's Spring annotations)."""
        cur, seen = t, set()
        while cur is not None and id(cur) not in seen:
            seen.add(id(cur))
            cf = self.index.file_of(cur)
            names = {_an(a) for a in cur.annotations if self._spring(a, cf)}
            if ("SpringBootApplication" in names
                    or {"SpringBootConfiguration", "EnableAutoConfiguration"} <= names):
                return cur, names
            cur = self.index.resolve_type(cur.extends[0], cf) if cur.extends else None
        return None, set()

    def _boot_mains(self, mod, files: list[FileIR], others: list[str]) -> list[_Main]:
        out: list[_Main] = []
        launched, run = self._launches(files, others)
        for f in files:
            if not f.parsed or f.error_regions or _is_test_path(self._in_module(f)):
                continue
            for t in iter_types(f):
                if t.kind != "class" or "abstract" in t.modifiers:
                    continue
                src, names = self._inherited_boot(t)
                if src is None:
                    continue
                sf = self.index.file_of(src)
                anns = {_an(a): a for a in src.annotations if self._spring(a, sf)}
                # Spring reads composed annotations and those of superclasses too
                scans = [x for c in (t, *self.index.supertypes(t)) for a in c.annotations
                         for x, _f, _t, _d in self._expand(a, self.index.file_of(c), c)]
                narrowed = "" if "SpringBootApplication" in names else "main class has no default component scan"
                narrowed = narrowed or next((f"{t.name} narrows its component scan" for a in scans
                                             if _an(a).startswith("ComponentScan")
                                             or {"scanBasePackages", "scanBasePackageClasses"} & set(a.args)), "")
                imports: set[int] = set()
                excluded: set[str] = set()
                unread = False
                for c in (t, src):
                    cf = self.index.file_of(c)
                    for a in c.annotations:
                        if _an(a) != "Import" or not self._spring(a, cf):
                            continue
                        for it in _items(a.args.get("value")):
                            if isinstance(it, dict) and it.get("k") == "class_lit":
                                target = self.index.resolve_type(it["type"], cf)
                                if target is not None:
                                    imports.add(id(target))
                for a in [*anns.values(), *(x for x in scans if x not in src.annotations)]:
                    for key in _EXCLUDE_ARGS:
                        for it in _items(a.args[key]) if key in a.args else []:
                            if isinstance(it, dict) and it.get("k") == "class_lit":
                                excluded.add(_simple(it["type"]))
                                continue
                            values = self.index.string_values(it, f, t)
                            if values is None:
                                unread = True
                            else:
                                excluded |= {v.rsplit(".", 1)[-1] for v in values}
                unrun = f"{t.name} is not the class that is run" if launched and id(t) not in run else ""
                out.append(_Main(id(t), t.package, self._blocked(t) or self._blocked(src), unrun, narrowed,
                                 frozenset(imports), frozenset(excluded), unread))
        return out

    def _scan_filtered(self, files: list[FileIR]) -> str:
        for f in files:
            if _is_test_path(self._in_module(f)):
                continue
            for t in iter_types(f):
                for a in t.annotations:
                    if _an(a) == "ComponentScans" or (_an(a) == "ComponentScan" and
                                                      {"excludeFilters", "includeFilters", "useDefaultFilters"}
                                                      & set(a.args)):
                        return f"a @ComponentScan with filters ({f.path}:{a.line})"
        return ""

    def _enable_ann(self, a, f, wanted, seen: set | None = None):
        seen = set() if seen is None else seen
        if _an(a) in wanted:
            return a, f
        if _an(a) in ("Override", "Bean", "Configuration"):
            return None
        decl = self.index.resolve_type(a.name, f)
        if decl is not None and decl.kind == "annotation" and id(decl) not in seen:
            seen.add(id(decl))
            df = self.index.file_of(decl)
            for inner in decl.annotations:
                if _an(inner) in wanted:
                    return inner, df
                got = self._enable_ann(inner, df, wanted, seen)
                if got is not None:
                    return got
        return None

    def _flags(self, a, f, t) -> tuple[bool, bool, bool]:
        names = {"prePostEnabled": "pre_post", "securedEnabled": "secured",
                 "jsr250Enabled": "jsr250"}

        def flag(key: str, default: bool) -> bool:
            e = a.args.get(key)
            if e is None:
                return default
            v = self._bool(e, f, t)
            if v is None:
                self._ms_unres.add(names[key])
            return bool(v)  # unresolvable counts as not enabled
        if _an(a) == "EnableReactiveMethodSecurity":
            return True, False, False
        if _an(a) == "EnableMethodSecurity":
            return flag("prePostEnabled", True), flag("securedEnabled", False), flag("jsr250Enabled", False)
        return flag("prePostEnabled", False), flag("securedEnabled", False), flag("jsr250Enabled", False)


def _security_element_line(data: bytes, fallback: int) -> int:
    """Line of the first element or attribute in the Spring Security namespace, 0 when the
    document declares it and uses nothing; `fallback` when the XML cannot be parsed."""
    parser = expat.ParserCreate(namespace_separator="}")
    found: list[int] = []
    prefix = _SECURITY_NS + "}"

    def start(name, attrs) -> None:
        if not found and any(n.startswith(prefix) for n in (name, *attrs)):
            found.append(parser.CurrentLineNumber)

    parser.StartElementHandler = start
    try:
        parser.Parse(data, True)
    except Exception:  # noqa: BLE001 -- malformed or in an unknown encoding
        return found[0] if found else fallback
    return found[0] if found else 0


_XML_FLAGS = (("pre_post", "pre-post-annotations"), ("secured", "secured-annotations"),
              ("jsr250", "jsr250-annotations"))
# attributes of <global-method-security> that replace how access is decided
_XML_OPAQUE = ("metadata-source-ref", "access-decision-manager-ref", "run-as-manager-ref", "mode")


def _items(expr) -> list:
    return expr.get("items", []) if isinstance(expr, dict) and expr.get("k") == "array" else [expr]


def _walk_xml(data: bytes, element) -> None:
    """Call `element(local name, namespace, attrs, ancestors, line)` for each element.
    Raises on malformed XML."""
    parser = expat.ParserCreate(namespace_separator="}")
    stack: list[tuple[str, str]] = []  # (local name, namespace)

    def start(name, attrs) -> None:
        ns, _, local = name.rpartition("}")
        element(local, ns, attrs, stack, parser.CurrentLineNumber)
        stack.append((local, ns))

    parser.StartElementHandler = start
    parser.EndElementHandler = lambda _: stack.pop()
    parser.Parse(data, True)


def _xml_method_security(data: bytes, rel: str) -> tuple[list[_Enabler], bool]:
    """(what each `<global-method-security>` in this document enables; whether the document
    uses nothing else of the Spring Security namespace)."""
    prefix = _SECURITY_NS + "}"
    found: list[tuple[dict, int]] = []
    other, opaque = [], []

    def element(local, ns, attrs, stack, line) -> None:
        mine = local if ns == _SECURITY_NS else ""
        parent = stack[-1][0] if stack and stack[-1][1] == _SECURITY_NS else ""
        if parent == "global-method-security" and mine != "expression-handler":
            opaque.append(local)
        if mine == "global-method-security":
            found.append((attrs, line))
            opaque.extend(k for k in _XML_OPAQUE if k in attrs)
        elif mine and not (mine == "expression-handler" and parent == "global-method-security"):
            other.append(mine)
        if any(a.startswith(prefix) for a in attrs):
            other.append(local)

    try:
        _walk_xml(data, element)
    except Exception:  # noqa: BLE001 -- malformed or in an unknown encoding
        return [], False
    out = []
    for attrs, line in found:
        flags = {k: attrs.get(x) == "enabled" for k, x in _XML_FLAGS}
        unread = {k for k, x in _XML_FLAGS if attrs.get(x) not in (None, "enabled", "disabled")}
        why = (f"<global-method-security> in {rel}:{line} uses {opaque[0]}, "
               "which can replace what the annotations say") if opaque else ""
        ms = MethodSecurity(flags["pre_post"], flags["secured"], flags["jsr250"], (rel, line),
                            not unread, unread, frozenset({"legacy"}), why)
        out.append(_Enabler(ms, f"<global-method-security> in {rel}:{line}"))
    return out, bool(found) and not other


NOT_SHOWN = "method security not shown to be enabled"


def _nodes(body):
    """Every lowered node in `body`, lambda bodies and anonymous classes included."""
    todo = [body]
    while todo:
        n = todo.pop()
        if isinstance(n, dict):
            yield n
            todo += n.values()
        elif isinstance(n, list):
            todo += n
        elif isinstance(n, TypeDecl):
            yield n


_BUILDER = "SpringApplicationBuilder"


def _on_builder(e, builders: set[str]) -> bool:
    """`e` is a chain rooted at `new SpringApplicationBuilder(...)` or at a variable of one."""
    root, _calls = _unwind(e)
    if not isinstance(root, dict):
        return False
    if root.get("k") == "new":
        return _simple(root.get("type")) == _BUILDER and not root.get("anon")
    return root.get("k") == "name" and root["id"] in builders


def _builders(m: Method | None) -> set[str]:
    """The names in `m` that hold a `SpringApplicationBuilder`: a local whose only assignment is a
    chain from `new SpringApplicationBuilder(...)`, and the one a war's `configure` is handed."""
    if m is None:
        return set()
    out: set[str] = set()
    given = {p.name for p in m.params if m.name == "configure" and _simple(p.type) == _BUILDER}
    decls: dict[str, list] = {}
    assigned: set[str] = set()
    for n in _nodes(m.body):
        if not isinstance(n, dict):
            continue
        if n.get("k") == "local" and "name" in n:
            decls.setdefault(n["name"], []).append(n.get("init"))
        elif n.get("k") == "assign":
            assigned.add(_dotted(n.get("target")) or "")
    out |= given - assigned - set(decls)
    for name, inits in decls.items():
        if len(inits) == 1 and name not in assigned and _on_builder(inits[0], out):
            out.add(name)
    return out


def _launch_classes(n: dict, static: bool, builders: set[str]) -> list[str] | None:
    """The classes `n` names literally when it launches a `SpringApplication` (empty when it
    names none that can be read); None when it is not a launch."""
    k = n.get("k")
    args = n.get("args") or []
    if k == "call":
        obj = _dotted(n.get("obj"))
        ours = _simple(obj) == "SpringApplication" or (n.get("obj") is None and static)
        if n.get("name") == "from" and ours:
            return []  # the class is run by the `main` referred to, which names it elsewhere
        if n.get("name") == "run" and ours:
            args = args[:1]
        elif n.get("name") not in ("sources", "child", "parent") or not args:
            return None
        elif not any(isinstance(a, dict) and a.get("k") == "class_lit" for a in args):
            return None
        elif not _on_builder(n.get("obj"), builders):
            return []  # not known to be a builder: it names no class
    elif k == "new":
        if _simple(n.get("type")) not in ("SpringApplication", "SpringApplicationBuilder"):
            return None
    elif k == "mref":
        return [] if n.get("name") == "run" and _simple(n.get("type") or _dotted(n.get("obj"))) == (
            "SpringApplication") else None
    else:
        return None
    out = []
    for a in args:
        a = _normalize(a, {})
        out += [i["type"] for i in _items(a) if isinstance(i, dict) and i.get("k") == "class_lit"]
    return out


# -- custom anonymous authorities --------------------------------------------

_ANON_TEXT = re.compile(r"\banonymous\b|Anonymous(?:Auth|Configurer|Spec)")
_HTTP_TEXT = re.compile(r"\b(?:HttpSecurity|ServerHttpSecurity|AnonymousConfigurer|AnonymousSpec)\b")
# what can hand the holder of one authority another one, or rename what a role test looks for
_WIDENS = re.compile(r"\b(?:RoleHierarchy\w*|GrantedAuthorityDefaults|GrantedAuthoritiesMapper|rolePrefix)\b")
_ANON_FILTER = "AnonymousAuthenticationFilter"
_ANON_PROVIDER = "AnonymousAuthenticationProvider"
_ANON_SETTERS = ("authenticationFilter", "authenticationProvider")
# the DSL types a `Customizer<...>` bean is applied by
_DSL_TYPE = re.compile(r"(?:Configurer|Config|Spec|Registry|HttpSecurity)$")
_SPEL_HAS = re.compile(r"has(Role|AnyRole|Authority|AnyAuthority)\(([^()]*)\)")


def _role_names(value: str, role: bool) -> list[str]:
    """The authorities that pass a test for the role or authority `value`."""
    if not role:
        return [value]
    return [value, "ROLE_" + value] if value.startswith("ROLE_") else ["ROLE_" + value]


def spel_needs(s: str) -> tuple[str, ...] | None:
    """The authorities the role and authority tests of a SpEL expression accept; None when unread."""
    out: list[str] = []
    for kind, args in _SPEL_HAS.findall(s):
        for q in re.findall(r"'([^']*)'|\"([^\"]*)\"", args):
            out += _role_names(q[0] or q[1], kind.endswith("Role"))
    return tuple(out) or None


def anonymous_passes(sec: SecurityModel, needs, role: bool = True) -> str:
    """Why a test may be passed by an anonymous caller through custom anonymous authorities, or ''.
    `needs` are the authorities that pass a role test (None: unread); `role` False: the test is
    for authentication, which only unread authorities put in doubt."""
    if sec.anon_unread:
        return sec.anon_unread
    if not role or not sec.anon:
        return ""
    if needs is None:
        return "custom anonymous authorities are set and the authorities tested could not be read"
    held = sorted(set(needs) & sec.anon)
    if held:
        return f"anonymous callers hold {', '.join(held)}"
    if sec.anon_widened and sec.anon - {"ROLE_ANONYMOUS"}:
        return ("custom anonymous authorities are set, and a role hierarchy, prefix or mapper may "
                "give them more")
    return ""


def _chained_on_anonymous(obj, names: set[str]) -> bool:
    """The receiver `obj` is the anonymous configurer: `x.anonymous()...` or a variable of it."""
    while isinstance(obj, dict) and obj.get("k") == "call":
        if obj.get("name") == "anonymous" and not obj.get("args"):
            return True
        if obj.get("name") == "getConfigurer" and any(
                isinstance(a, dict) and _simple(a.get("type")) == "AnonymousConfigurer"
                for a in obj.get("args") or []):
            return True
        obj = obj.get("obj")
    return isinstance(obj, dict) and obj.get("k") == "name" and obj["id"] in names


class _Anonymous:
    """What the production sources of one module set as the authorities of anonymous callers."""

    def __init__(self, bld: "_Builder") -> None:
        self.b = bld
        self.authorities: set[str] = set()
        self.unread = ""
        self.filter_read = False
        self.provider = ""
        self.untyped = ""  # a Customizer bean that may be the anonymous one
        self.mentioned = False

    def doubt(self, where: str) -> None:
        self.unread = self.unread or f"the anonymous authorities set at {where} could not be read"

    def values(self, exprs: list, f, t, m, env) -> list[str] | None:
        out: list[str] = []
        for raw in exprs:
            e = _normalize(raw, env)
            k = e.get("k") if isinstance(e, dict) else None
            items = None
            if k == "array":
                items = e.get("items") or []
            elif k == "new" and _simple(e.get("type")) == "SimpleGrantedAuthority" and not e.get("anon"):
                items = e.get("args") or []
            elif k == "call":
                head = _simple(_dotted(e.get("obj")))
                if (head, e.get("name")) in (("AuthorityUtils", "createAuthorityList"),
                                             ("AuthorityUtils", "commaSeparatedStringToAuthorityList"),
                                             ("Collections", "singletonList"), ("Collections", "singleton")):
                    items = e.get("args") or []
            if items is not None:
                got = self.values(items, f, t, m, env)
            else:
                got = self.b.index.string_values(e, f, t, m)
            if got is None:
                return None
            out += [p.strip() for v in got for p in v.split(",") if p.strip()]
        return out

    def take(self, exprs: list, f, t, m, env, line: int) -> None:
        got = self.values(exprs, f, t, m, env)
        if not got:
            self.doubt(f"{f.path}:{line}")
        else:
            self.authorities.update(got)

    def java(self, f) -> None:
        text = read_text_safe(self.b.model.root / f.path)
        if (not f.parsed or f.error_regions) and _ANON_TEXT.search(text):
            self.doubt(f.path)
        http = bool(_HTTP_TEXT.search(text))
        self.mentioned = self.mentioned or bool(_ANON_TEXT.search(text))
        todo = list(iter_types(f))
        while todo:
            t = todo.pop()
            if any(_simple(n) == _ANON_FILTER for n in t.extends):
                self.doubt(f.path)
            self.component(f, t)
            bodies = [(m, m.body) for m in t.methods]
            bodies += [(None, x.init) for x in t.fields]
            for m, body in bodies:
                nodes = list(_nodes(body))
                env = _local_env(m) if m is not None else {}
                if m is not None and any(_an(a) == "Bean" for a in m.annotations):
                    made = _simple(m.return_type)
                    if made == _ANON_PROVIDER:
                        self.provider = self.provider or f"{f.path}:{m.line}"
                    elif made == _ANON_FILTER and not any(
                            n.get("k") == "new" and _simple(n.get("type")) == _ANON_FILTER
                            for n in nodes if isinstance(n, dict)):
                        self.doubt(f"{f.path}:{m.line}")
                    self.dsl_bean(m, f, t, env)
                names = {p.name for p in (m.params if m is not None else ())
                         if _simple(p.type) in ("AnonymousConfigurer", "AnonymousSpec")}
                for n in nodes:
                    if isinstance(n, dict) and n.get("k") == "local" and (
                            _simple(n.get("type")) in ("AnonymousConfigurer", "AnonymousSpec")
                            or _chained_on_anonymous(n.get("init"), set())):
                        names.add(n.get("name"))
                for n in nodes:
                    if isinstance(n, TypeDecl):  # an anonymous class
                        todo.append(n)
                    else:
                        self.node(n, f, t, m, env, names, http)

    def component(self, f, t) -> None:
        """A class that is itself a Customizer, directly or through a supertype: its own typed
        `customize` is read as the lambda of a bean. Without one, what an inherited method does to
        an anonymous configurer is not read."""
        if t.kind == "interface" or "abstract" in t.modifiers:
            return
        index = self.b.index
        chain = (t, *index.supertypes(t))
        clauses = [x for c in chain for x in (*c.extends, *c.implements)]
        if not any(_simple(x) == "Customizer" for x in clauses):
            return
        typed = [m for m in t.methods if m.name == "customize" and len(m.params) == 1
                 and _simple(m.params[0].type) in ("AnonymousConfigurer", "AnonymousSpec")]
        for m in typed:
            self.customizer({"k": "lambda", "params": [m.params[0].name], "body": m.body},
                            f, t, m, _local_env(m), f"{f.path}:{m.line}")
        if typed:
            return
        written = [(a, c) for c in chain
                   if any(_simple(x) == "Customizer" for x in (*c.extends, *c.implements))
                   for a in _declared_arguments(self.b, c)]
        headers = " ".join(_header(self.b, c) for c in chain)
        if "AnonymousConfigurer" in headers or "AnonymousSpec" in headers:
            self.doubt(f"{f.path}:{t.line}")
        elif any(self._untyped_customizer(f"Customizer<{a}>" if a else "Customizer", index.file_of(c))
                 for a, c in written):
            self.untyped = self.untyped or f"{f.path}:{t.line}"

    def dsl_bean(self, m: Method, f, t, env) -> None:
        """Spring Security 7 applies a `@Bean Customizer<T>` to the `HttpSecurity` method that
        takes one, so an anonymous one is read like the argument of `anonymous(...)`."""
        rt, where = m.return_type or "", f"{f.path}:{m.line}"
        if "AnonymousConfigurer" in rt or "AnonymousSpec" in rt:
            for s in _walk_stmts(m.body):
                if s["k"] == "return" and s.get("e"):
                    self.customizer(s["e"], f, t, m, env, where)
        elif self._untyped_customizer(rt, f):
            self.untyped = self.untyped or where

    def _untyped_customizer(self, rt: str, f) -> bool:
        """The return type `rt` is a Customizer of a type that cannot be read."""
        index = self.b.index
        if _simple(rt) != "Customizer":
            decl = index.resolve_type(_simple(rt), f)
            return decl is not None and any(
                _simple(x) == "Customizer" for c in (decl, *index.supertypes(decl))
                for x in (*c.extends, *c.implements))
        if "<" not in rt:
            return True
        arg = rt[rt.index("<") + 1:rt.rindex(">")].strip()
        name = _simple(arg)
        if "?" in arg.split("<")[0]:
            return True
        # what is left unknown is a type variable
        return not (_DSL_TYPE.search(name) or index.resolve_type(name, f) is not None
                    or any(i.rsplit(".", 1)[-1] == name for i in f.imports))

    def node(self, n: dict, f, t, m, env, names: set[str], http: bool) -> None:
        k, line = n.get("k"), n.get("line", 0)
        where = f"{f.path}:{line or (m.line if m is not None else 1)}"
        if k == "new":
            made, args = _simple(n.get("type")), n.get("args") or []
            if made == _ANON_FILTER:
                if n.get("anon") or len(args) not in (1, 3):
                    self.doubt(where)
                else:
                    self.filter_read = True
                    if len(args) == 3:
                        self.take(args[2:], f, t, m, env, line)
            elif made == "AnonymousAuthenticationToken" and len(args) == 3:
                self.take(args[2:], f, t, m, env, line)
            elif made == _ANON_PROVIDER:
                self.provider = self.provider or where
            elif made == "AnonymousConfigurer":
                self.doubt(where)
        elif k == "mref":
            if _simple(n.get("type") or _dotted(n.get("obj"))) == _ANON_FILTER:
                self.doubt(where)
        elif k == "call":
            name, args = n.get("name"), n.get("args") or []
            if name == "authorities" and _chained_on_anonymous(n.get("obj"), names):
                self.take(args, f, t, m, env, line)
            elif name in _ANON_SETTERS and _chained_on_anonymous(n.get("obj"), names):
                self.doubt(where)
            elif name == "anonymous" and len(args) == 1 and http:
                self.customizer(args[0], f, t, m, env, where)

    def customizer(self, arg, f, t, m, env, where: str) -> None:
        """The argument of `anonymous(...)`: only a lambda read in full, `X::disable` and
        `withDefaults()` are known."""
        k = arg.get("k") if isinstance(arg, dict) else None
        if k == "mref" and arg.get("name") == "disable":
            return
        if k == "call" and arg.get("name") == "withDefaults" and not arg.get("args"):
            return
        params = arg.get("params") or [] if k == "lambda" else []
        if len(params) != 1:
            self.doubt(where)
            return
        nodes = [n for n in _nodes(arg.get("body")) if isinstance(n, dict)]
        understood: set[int] = set()
        for n in nodes:
            if n.get("k") != "call":
                continue
            root, calls = _unwind(n)
            if not (isinstance(root, dict) and root.get("k") == "name" and root["id"] == params[0]):
                continue
            understood.add(id(root))
            for c in calls:
                if c["name"] == "authorities":
                    self.take(c.get("args") or [], f, t, m, env, c.get("line", 0))
                elif c["name"] not in ("principal", "key", "disable", "and"):
                    self.doubt(where)
        if any(n.get("k") == "name" and n.get("id") == params[0] and id(n) not in understood for n in nodes):
            self.doubt(where)

    def xml(self, rel: str) -> None:
        try:
            data = (self.b.model.root / rel).read_bytes()
        except OSError:
            return
        if b"nonymous" not in data.replace(b"\0", b""):
            return

        def element(local, ns, attrs, stack, line) -> None:
            if local == "anonymous" and ns == _SECURITY_NS:
                value = attrs.get("granted-authority")
                if value is None or attrs.get("enabled") == "false":
                    return
                if "${" in value or "#{" in value:
                    self.doubt(f"{rel}:{line}")
                self.authorities.update(p.strip() for p in value.split(",") if p.strip())
            elif any(a.endswith((_ANON_FILTER, _ANON_PROVIDER)) for a in attrs.values()):
                self.doubt(f"{rel}:{line}")

        try:
            _walk_xml(data, element)
        except Exception:  # noqa: BLE001 -- malformed or in an unknown encoding
            self.doubt(rel)

    def read(self, files: list[FileIR], others: list[str]) -> tuple[frozenset, str, bool]:
        production = [f for f in files if not _is_test_path(self.b._in_module(f))]
        for f in production:
            self.java(f)
        for rel in others:
            d = self.b.model.module_of(rel).dir
            if _is_test_path(rel[len(d) + 1:] if d else rel):
                continue
            if rel.lower().endswith(".xml"):
                self.xml(rel)
            elif rel.endswith(_UNREAD_SOURCES):
                text = read_text_safe(self.b.model.root / rel)
                self.mentioned = self.mentioned or bool(_ANON_TEXT.search(text))
                if _ANON_TEXT.search(text) and (_HTTP_TEXT.search(text) or "AnonymousAuth" in text):
                    self.doubt(rel)
        if self.provider and not self.filter_read:
            self.doubt(self.provider)
        if self.untyped and (self.mentioned or self.authorities or self.unread):
            self.doubt(self.untyped)
        widened = any(_WIDENS.search(read_text_safe(self.b.model.root / rel))
                      for rel in [*(f.path for f in production), *(r for r in others if r.endswith(".xml"))])
        return frozenset(self.authorities), self.unread, widened


def _merge_anonymous(sigs: list[ModuleSignals]) -> dict:
    return {"anon": frozenset().union(*(s.anon for s in sigs)),
            "anon_unread": next((s.anon_unread for s in sigs if s.anon_unread), ""),
            "anon_widened": any(s.anon_widened for s in sigs)}


# -- customizer beans -------------------------------------------------------

# Spring Security 7 hands every `HttpSecurity` (and `ServerHttpSecurity`) bean, before the chain
# method sees it, to each `Customizer<HttpSecurity>` bean and to each bean that fits one of its
# `Customizer` methods (`HttpSecurityConfiguration.applyTopLevelCustomizers`). 6.x does not.
# These settings only write response headers or turn requests away, so they let nobody reach a route.
_NO_ACCESS = frozenset({"HeadersConfigurer", "CorsConfigurer", "CsrfConfigurer",
                        "HeaderSpec", "CorsSpec", "CsrfSpec"})
_ANON_DSL = frozenset({"AnonymousConfigurer", "AnonymousSpec"})  # read by `_Anonymous`
_CUSTOMIZER = f"{_SPRING_SECURITY}.config.Customizer"
_UNREAD_CUSTOMIZER = re.compile(r"\bCustomizer\s*<\s*([\w.]*)")


def _erased(name: str) -> list[str]:
    """The segments of a type name without its type arguments."""
    out, depth = [], 0
    for ch in name:
        depth += (ch == "<") - (ch == ">")
        if depth == 0 and ch != ">":
            out.append(ch)
    return "".join(out).strip().split(".")


def _inert(arg: str) -> bool:
    """A `Customizer` of the type argument `arg` cannot change who reaches a route."""
    parts = _erased(arg)
    return parts[-1] in _ANON_DSL or any(p in _NO_ACCESS for p in parts)


def _header(b: "_Builder", t: TypeDecl) -> str:
    """The declaration of `t` after its name, as written: `TypeDecl` keeps supertypes without
    their type arguments. '' when it is not found."""
    text = read_text_safe(b.model.root / b.index.file_of(t).path)
    text = _BUILD_COMMENTS.sub(" ", "\n".join(text.split("\n")[t.line - 1:]))
    start = re.search(rf"\b(?:class|interface|record|enum)\s+{re.escape(t.name)}(?!\w)", text)
    return text[start.end():].partition("{")[0] if start else ""


def _declared_arguments(b: "_Builder", t: TypeDecl) -> list[str]:
    """The type argument of each `Customizer` in the header of `t`, '' for a raw one."""
    header = _header(b, t)
    out: list[str] = []
    for found in re.finditer(r"\bCustomizer\b\s*", header):
        i = j = found.end()
        depth = 0
        while header[i:i + 1] == "<" and j < len(header):
            depth += (header[j] == "<") - (header[j] == ">")
            if not depth:
                break
            j += 1
        out.append(header[i + 1:j].strip())
    return out or [""]


def _leaves_its_setting(body) -> bool:
    """Nothing is chained on `disable()` or `and()`, which return the `HttpSecurity` itself."""
    for n in _nodes(body):
        obj = n.get("obj") if isinstance(n, dict) and n.get("k") == "call" else None
        while isinstance(obj, dict) and obj.get("k") == "call":
            if obj.get("name") in ("disable", "and"):
                return False
            obj = obj.get("obj")
    return True


class _Customizers:
    """Where one module declares a bean that may change the chains through `Customizer`."""

    def __init__(self, bld: "_Builder") -> None:
        self.b = bld

    def spring(self, name: str, f) -> bool:
        """`name`, written in `f`, may be Spring Security's `Customizer`."""
        if _simple(name) != "Customizer":
            return False
        written = ".".join(_erased(name))
        if "." in written:
            return written == _CUSTOMIZER
        imported = [i for i in f.imports if i.rsplit(".", 1)[-1] == "Customizer"]
        if imported:
            return _CUSTOMIZER in imported
        return self.b.index.resolve_type("Customizer", f) is None

    def arguments(self, name: str, f) -> list[str] | None:
        """The type arguments of the `Customizer`s that the return type `name` is or extends, ''
        for a raw one; None when it is none."""
        if _simple(name) == "Customizer":
            if not self.spring(name, f):
                return None
            return [name[name.index("<") + 1:name.rindex(">")].strip() if "<" in name else ""]
        decl = self.b.index.resolve_type(_simple(name), f)
        return None if decl is None else self.inherited(decl)

    def inherited(self, t: TypeDecl) -> list[str] | None:
        index = self.b.index
        out = [a for c in (t, *index.supertypes(t))
               if any(self.spring(x, index.file_of(c)) for x in (*c.extends, *c.implements))
               for a in _declared_arguments(self.b, c)]
        return out or None

    def registered(self, t: TypeDecl, texts: str) -> bool:
        """A class that may itself be a bean: annotated, or named by an import or XML."""
        if t.kind == "interface" or "abstract" in t.modifiers:
            return False
        return bool(t.annotations) or re.search(
            rf"\b{re.escape(t.name)}\.class\b|\b{re.escape(t.qualified)}[\"']", texts) is not None

    def returned(self, m: Method, f) -> list[str] | None:
        out = [a for s in _walk_stmts(m.body) if s["k"] == "return"
               and isinstance(s.get("e"), dict) and s["e"].get("k") == "new"
               for a in self.arguments(s["e"].get("type") or "", f) or []]
        return out or None

    def read(self, files: list[FileIR], others: list[str]) -> str:
        """'path:line' of the first such bean in the production sources, or ''."""
        root = self.b.model.root
        production = [f for f in files if not _is_test_path(self.b._in_module(f))]
        other = []
        for rel in others:
            d = self.b.model.module_of(rel).dir
            if not _is_test_path(rel[len(d) + 1:] if d else rel):
                other.append(rel)
        texts = None
        for f in production:
            for t in iter_types(f):
                for m in t.methods:
                    if not any(_an(a) == "Bean" for a in m.annotations):
                        continue
                    args = self.arguments(m.return_type or "", f)
                    if args is None:  # declared as something wider than what it returns
                        args = self.returned(m, f)
                    if args is not None and not (all(map(_inert, args)) and _leaves_its_setting(m.body)):
                        return f"{f.path}:{m.line}"
                args = self.inherited(t)
                if args is None:
                    continue
                if texts is None:
                    texts = "".join(read_text_safe(root / r) for r in
                                    [*(x.path for x in production), *(r for r in other if r.endswith(".xml"))])
                if self.registered(t, texts) and not (all(map(_inert, args)) and all(
                        _leaves_its_setting(m.body)
                        for c in (t, *self.b.index.supertypes(t)) for m in c.methods)):
                    return f"{f.path}:{t.line}"
        for rel in other:
            if rel.endswith(_UNREAD_SOURCES):
                if any(not _inert(a) for a in _UNREAD_CUSTOMIZER.findall(read_text_safe(root / rel))):
                    return rel
        return ""


# -- the Spring Security version a build names ------------------------------

_BUILD_FILES = ("pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
                "gradle.properties", "gradle/libs.versions.toml")
_BUILD_COMMENTS = re.compile(r"<!--.*?-->|/\*.*?\*/|(?<![:\w\"'/])//[^\n]*", re.S)
# what may set the version somewhere this does not read
_VERSION_ELSEWHERE = re.compile(r"apply\s*\(?\s*from\b|resolutionStrategy|useVersion|"
                                r"(?:group|module)\s*[:=]\s*[\"']org\.springframework\.security|"
                                r"=\s*[\"']org\.springframework\.(?:boot|security)")  # a catalog entry
_CONVENTIONS = ("buildSrc", "build-logic")  # convention plugins may set a version
_POM_BLOCK = re.compile(r"<(parent|dependency|plugin)>(.*?)</\1>", re.S)
_NAMED_VERSIONS = (
    ("boot", re.compile(r"org\.springframework\.boot[\"']\s*\)?\s*version\s*\(?\s*[\"']?([^\"'\s)]*)")),
    ("boot", re.compile(r"org\.springframework\.boot:[\w.-]+:([^\"'\s)]+)")),
    ("security", re.compile(r"org\.springframework\.security:spring-security-(?:config|bom):([^\"'\s)]+)")),
    ("other", re.compile(r"org\.springframework\.security:(?!spring-security-(?:config|bom):)[\w.-]+:([^\"'\s)]+)")),
    ("security", re.compile(r"<spring-security\.version>\s*([^<]*?)\s*</")),
    ("security", re.compile(r"(?i:spring[-_.]?security[-_.]?version)[\"'\]]*\s*(?:=|:|,)\s*[\"']?([^\"'\s)]*)")),
    ("boot", re.compile(r"<spring-boot\.version>\s*([^<]*?)\s*</")),
)
# "other": a jar that can be versioned on its own, so an old one shows nothing
_APPLIES_FROM = {"boot": 4, "security": 7, "other": 7}


def _chain_text(model, mod_dir: str, build_file: str | None) -> str:
    """The build files of a module and of the directories above it, comments removed."""
    dirs = [mod_dir]
    while dirs[-1]:
        dirs.append(dirs[-1].rpartition("/")[0])
    rels = [f"{d}/{n}" if d else n for d in [*dirs, *_CONVENTIONS] for n in _BUILD_FILES]
    if build_file and build_file not in rels:
        rels.append(build_file)
    return "\n".join(_BUILD_COMMENTS.sub(" ", read_text_safe(model.root / r))
                     for r in rels if (model.root / r).is_file())


def _named_versions(text: str) -> list[tuple[str, str]]:
    out = [(kind, v) for kind, rx in _NAMED_VERSIONS for v in rx.findall(text)]
    for _, block in _POM_BLOCK.findall(text):
        group = re.search(r"<groupId>\s*org\.springframework\.(boot|security)\s*</groupId>", block)
        version = re.search(r"<version>\s*([^<]*?)\s*</version>", block)
        if group and version:
            kind = group.group(1)
            if kind == "security" and not re.search(r"<artifactId>\s*spring-security-(?:config|bom)\s*<", block):
                kind = "other"
            out.append((kind, version.group(1)))
    return out


def _with_parent_poms(model, dirs: list[str]) -> list[str] | None:
    """`dirs` and the modules that are their Maven parents, wherever they lie; None when a parent
    other than Spring Boot's is not in the scan."""
    by_dir = units.modules_by_dir(model)
    out = list(dict.fromkeys(dirs))
    for d in out:  # grows as parents are found
        build = by_dir[d].build_file or ""
        if not build.endswith("pom.xml"):
            continue
        text = _BUILD_COMMENTS.sub(" ", read_text_safe(model.root / build))
        for tag, block in _POM_BLOCK.findall(text):
            if tag != "parent" or re.search(r"<groupId>\s*org\.springframework\.boot\s*</groupId>", block):
                continue
            named = re.search(r"<artifactId>\s*([^<]*?)\s*</artifactId>", block)
            found = [m.dir for m in model.modules if named and m.artifact_id == named.group(1)]
            if not found:
                return None
            out += [x for x in found if x not in out]
    return out


def _before_customizer_beans(model, unit: str, dirs: list[str]) -> bool:
    """The build shows a Spring Security that applies no customizer bean: the unit names a
    Boot 2 or 3 or a Security 5 or 6 version, and nothing names a later or an unreadable one."""
    by_dir = units.modules_by_dir(model)
    old = False
    own = _with_parent_poms(model, [unit])
    every = _with_parent_poms(model, [unit, *dirs])
    if own is None or every is None:
        return False
    for d in every:
        text = _chain_text(model, d, by_dir[d].build_file)
        if _VERSION_ELSEWHERE.search(text):
            return False
        for kind, version in _named_versions(text):
            major = re.match(r"(\d+)\.", version)
            if major is None or int(major.group(1)) >= _APPLIES_FROM[kind]:
                return False
            old = old or (d in own and kind != "other")
    return old


_FRAMEWORK_VERSIONS = (
    re.compile(r"org\.springframework:spring-[\w.-]+:([^\"'\s)]+)"),
    re.compile(r"<spring(?:-framework)?\.version>\s*([^<]*?)\s*</"),
    re.compile(r"(?<![\w.-])(?i:spring(?:[-_.]?framework)?[-_.]?version)[\"'\]]*\s*(?:=|:|,)\s*[\"']?([^\"'\s)]*)"),
)


def _framework_versions(text: str) -> list[str]:
    out = [v for rx in _FRAMEWORK_VERSIONS for v in rx.findall(text)]
    for _, block in _POM_BLOCK.findall(text):
        if re.search(r"<groupId>\s*org\.springframework\s*</groupId>", block):
            out += re.findall(r"<version>\s*([^<]*?)\s*</version>", block)
    return out


def _proven_spring6(model, unit: str, dirs: list[str]) -> bool:
    """The build shows Spring Boot 3 / Framework 6 or later for the unit, and nothing older or
    unreadable."""
    by_dir = units.modules_by_dir(model)
    own = _with_parent_poms(model, [unit])
    every = _with_parent_poms(model, [unit, *dirs])
    if own is None or every is None:
        return False
    proven = False
    for d in every:
        if by_dir[d].build_unreadable:
            return False
        text = _chain_text(model, d, by_dir[d].build_file)
        if _VERSION_ELSEWHERE.search(text):
            return False
        found = [(3, v) for kind, v in _named_versions(text) if kind == "boot"]
        found += [(6, v) for v in _framework_versions(text)]
        for least, version in found:
            major = re.match(r"(\d+)\.", version)
            if major is None or int(major.group(1)) < least:
                return False
            proven = proven or d in own
    return proven


# -- path matching settings ----------------------------------------------------

_JAVA_COMMENT = re.compile(r"""("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')|//[^\n]*|/\*.*?\*/""", re.S)
_TURNED_ON = {
    "slash_on": re.compile(r"\bsetUseTrailingSlashMatch\s*\((?!\s*false\s*\))|::\s*setUseTrailingSlashMatch\b"),
    "suffix_on": re.compile(r"\bsetUse(?:Registered)?SuffixPatternMatch\s*\((?!\s*false\s*\))|"
                            r"::\s*setUse(?:Registered)?SuffixPatternMatch\b"),
    # MVC set up by hand: Boot's `use-suffix-pattern=false` is not applied to it
    "own_mvc": re.compile(r"@(?:[\w.]+\.)?EnableWebMvc\b|\bWebMvcAutoConfiguration\b|"
                          r"\bextends\s+(?:[\w.]+\.)?(?:WebMvcConfigurationSupport|DelegatingWebMvcConfiguration)\b|"
                          r"\bnew\s+(?:[\w.]+\.)?RequestMappingHandlerMapping\b"),
}
_TURNED_ON_XML = {
    "slash_on": re.compile(r"\btrailing-slash\s*=\s*[\"'](?!false[\"'])|"
                           r"useTrailingSlashMatch(?![^<>]*[\"']false[\"'])"),
    "suffix_on": re.compile(r"\b(?:suffix-pattern|registered-suffixes-only)\s*=\s*[\"'](?!false[\"'])|"
                            r"use(?:Registered)?SuffixPatternMatch(?![^<>]*[\"']false[\"'])"),
    "own_mvc": re.compile(r"<(?:[\w-]+:)?annotation-driven\b|\bRequestMappingHandlerMapping\b"),
}
_SUFFIX_KEYS = ("spring.mvc.pathmatch.use-suffix-pattern", "spring.mvc.pathmatch.use-registered-suffix-pattern")


def _path_matching(model, mod, files: list[FileIR], others: list[str]) -> frozenset:
    """What the module's sources and configuration say about Spring MVC path matching."""
    found: set[str] = set()
    for f in files:
        text = _JAVA_COMMENT.sub(lambda m: m.group(1) or " ", read_text_safe(model.root / f.path))
        found.update(k for k, rx in _TURNED_ON.items() if rx.search(text))
    for rel in others:
        if rel.endswith(".xml") and rel.rpartition("/")[2] != "pom.xml":
            text = _BUILD_COMMENTS.sub(" ", read_text_safe(model.root / rel))
            if "springframework" in text:
                found.update(k for k, rx in _TURNED_ON_XML.items() if rx.search(text))
    config = model.config_for(f"{mod.dir}/pom.xml" if mod.dir else "pom.xml")
    if any(v.value.strip().lower() != "false" for key in _SUFFIX_KEYS for v in config.all_values(key)):
        found.add("suffix_on")
    return frozenset(found)


def _suffix_possible(model, unit: str, dirs: list[str], matching: frozenset) -> bool:
    """Spring MVC may have suffix pattern matching on: before Framework 5.3 it is the default,
    which Boot 2 turns off for the MVC it configures itself."""
    if "suffix_on" in matching:
        return True
    by_dir = units.modules_by_dir(model)
    own = _with_parent_poms(model, [unit])
    every = _with_parent_poms(model, [unit, *dirs])
    if own is None or every is None:
        return True
    boot = any(group == _BOOT for d in every for group, _, _ in by_dir[d].effective_dependencies)
    found: list[tuple[bool, str, str]] = []  # (in the unit or a parent, kind, version)
    properties: set[str] = set()
    for d in every:
        if by_dir[d].build_unreadable:
            return True
        text = _chain_text(model, d, by_dir[d].build_file)
        if _VERSION_ELSEWHERE.search(text):
            return True
        properties.update(re.findall(r"<(spring(?:-boot|-framework)?\.version)>\s*\d", text))
        found += [(d in own, "boot", v) for kind, v in _named_versions(text) if kind == "boot"]
        found += [(d in own, "framework", v) for v in _framework_versions(text)]
    # a reference to a property whose literal value is among the versions adds nothing
    found = [x for x in found if not (x[2].startswith("${") and x[2][2:-1] in properties)]

    def proven(kind: str, least: tuple[int, int]) -> bool:
        versions = [(mine, re.match(r"(\d+)\.(\d+)", v)) for mine, k, v in found if k == kind]
        return any(mine for mine, _ in versions) and all(
            m is not None and (int(m.group(1)), int(m.group(2))) >= least for _, m in versions)

    framework = proven("framework", (5, 3))
    if not boot and not any(k == "boot" for _, k, _ in found):
        return not framework
    if not proven("boot", (2, 0)):
        return True
    older = not framework and any(k == "framework" for _, k, _ in found)
    return "own_mvc" in matching and not framework and (older or not proven("boot", (2, 4)))


def _customized(model, sigs: list[ModuleSignals], unit: str, dirs: list[str]) -> str:
    """Why a customizer bean may change the chains of `unit`, or ''."""
    where = next((s.customizer for s in sigs if s.customizer), "")
    if not where or _before_customizer_beans(model, unit, dirs):
        return ""
    return f"a customizer bean may change this chain's rules ({where})"


def _unproven(e: _Enabler, main: _Main, filtered: str) -> str:
    """Why `e` is not shown to be active in the application `main` starts; '' when it is."""
    if main.blocked or e.blocked or main.unrun:
        return main.blocked or e.blocked or main.unrun
    if filtered:
        return filtered
    if main.exclude_unread or e.name in main.excluded:
        return "the application's exclude list may drop it"
    if e.cls == main.cls or e.cls in main.imports:
        return ""
    if e.scanned and main.package and (e.package == main.package or e.package.startswith(main.package + ".")):
        return main.narrowed
    return "it is not on the main class, a @Configuration class in its package, or a class it imports"


def _decide_method_security(sigs: list[ModuleSignals], mains: list[_Main]) -> MethodSecurity:
    """What the modules that are deployed together enable. A flag is on only through an enabler in
    a proven form, under every Spring Boot main class of `mains`; through any other it is unreadable."""
    filtered = next((s.scan_filtered for s in sigs if s.scan_filtered), "")
    certain: list[_Enabler] = []
    maybe: list[tuple[_Enabler, str]] = []
    for e in (e for s in sigs for e in s.enablers):
        if not e.cls:
            why = "not an @Enable*MethodSecurity annotation on a class of the Spring Boot application"
        elif not mains:
            why = "no Spring Boot main class"
        else:
            why = next((w for w in (_unproven(e, m, filtered) for m in mains) if w), "")
        if why:
            maybe.append((e, f"{NOT_SHOWN} ({e.what}: {why})"))
        else:
            certain.append(e)
    flags = ("pre_post", "secured", "jsr250")
    on = {k: any(getattr(e.ms, k) for e in certain) for k in flags}
    unread = {k for e in certain for k in e.ms.unresolved_flags}
    reasons: dict[str, str] = {}
    for e, reason in maybe:
        for k in flags:
            if not on[k] and (getattr(e.ms, k) or k in e.ms.unresolved_flags):
                unread.add(k)
                reasons.setdefault(k, reason)
    if any(s.hidden_config for s in sigs):  # a swallowed @Enable*MethodSecurity may turn a flag on
        unread |= set(flags)
    unread = {k for k in unread if not on[k]}
    active = [*certain, *(e for e, _ in maybe)]
    # how it is enabled matters only once one is proven; then another that may apply counts too
    return MethodSecurity(
        on["pre_post"], on["secured"], on["jsr250"],
        next((e.ms.source for e in active), None), not unread, unread,
        frozenset().union(*(e.ms.modes for e in active)) if certain else frozenset(),
        next((e.ms.opaque for e in active if e.ms.opaque), ""), reasons)


def _order_ann(m: Method, t: TypeDecl, adapter_fallback: bool = False):
    """(@Order annotation or None, order when absent) for a chain method."""
    for a in m.annotations:
        if _an(a) == "Order":
            return a, None
    if adapter_fallback:
        for a in t.annotations:
            if _an(a) == "Order":
                return a, None
        return None, _ADAPTER_DEFAULT_ORDER
    return None, None


def _walk_stmts(body):
    """Every statement (dict with a 'k') in a body, excluding lambda and anonymous bodies."""
    out: list[dict] = []

    stack = [body or []]    # no recursion: a long expression nests thousands of nodes deep
    while stack:
        n = stack.pop()
        if isinstance(n, list):
            stack.extend(reversed(n))
        elif isinstance(n, dict):
            if n.get("k") in ("return", "expr", "local"):
                out.append(n)
            if n.get("k") == "lambda":
                continue
            stack.extend(reversed([v for key, v in n.items()
                                   if key != "anon" and isinstance(v, (dict, list))]))
    return out


# Public names for the helpers other engine modules share.
an = _an
simple = _simple
spel_verdict = _spel_verdict
