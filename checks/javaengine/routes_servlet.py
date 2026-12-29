"""Servlet routes from `@WebServlet`, `web.xml`, registration beans and `addServlet`.

A path is certain only for a literal url-pattern in one of the forms the Servlet specification
defines, from a registration that certainly applies to the deployment. Everything else is still
listed: with `path_unresolved` when the path cannot be told, and with `auth_unresolved` when the
mapping may not be the one that serves."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from core.fsutil import read_text_safe
from core.models import Route

from checks.javaengine import project, routes_spring, security_spring, ts, units, webxml
from checks.javaengine.ir import TypeDecl, iter_types, overlaps
from checks.javaengine.project import _is_test_path

UNRESOLVED = "<unresolved>"
_BOOT = "org.springframework.boot"
_ALL = ["GET", "POST", "PUT", "DELETE", "PATCH"]
_DO = {"doGet": "GET", "doPost": "POST", "doPut": "PUT", "doDelete": "DELETE",
       "doPatch": "PATCH", "doHead": "HEAD", "doOptions": "OPTIONS"}
_ROOT_SERVLETS = ("HttpServlet", "GenericServlet")
_DISPATCHERS = frozenset((
    "org.springframework.web.servlet.DispatcherServlet",
    "org.glassfish.jersey.servlet.ServletContainer",
    "com.sun.jersey.spi.container.servlet.ServletContainer",
    "com.sun.jersey.spi.spring.container.servlet.SpringServlet",
    "org.jboss.resteasy.plugins.server.servlet.HttpServletDispatcher",
    "org.jboss.resteasy.plugins.server.servlet.HttpServlet30Dispatcher",
    "javax.faces.webapp.FacesServlet", "jakarta.faces.webapp.FacesServlet",
    "org.apache.catalina.servlets.DefaultServlet", "org.apache.jasper.servlet.JspServlet",
    "org.eclipse.jetty.servlet.DefaultServlet", "org.eclipse.jetty.ee10.servlet.DefaultServlet",
    "org.eclipse.jetty.jsp.JettyJspServlet",
))
_CLASS_NAME = re.compile(r"[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)+")
_CONTAINER_NAMES = ("default", "jsp")   # servlets the container itself declares
_BAD = re.compile(r"[\s*$\{\}#?;%\\@]|[^\x20-\x7e\u00a0-\uffff]")
_WEB_ROOTS = ("WebContent", "web", "webapp", "war")   # web roots of builds we have no file for
_MOVED_WEBAPP = re.compile(r"webXml|maven\.war\.webxml|warSourceDirectory|webAppDir")
_GRADLE = (".gradle", ".gradle.kts")
# calls on a registration bean that do not change where the servlet is served
_SAFE_SETTERS = ("setName", "setLoadOnStartup", "addInitParameter", "setInitParameters",
                 "setAsyncSupported", "setMultipartConfig", "setOrder")
_LISTS = ("of", "asList", "singletonList", "singleton")
_MAPPERS = ("addUrlMappings", "setUrlMappings")
# calls that change what a registration bean registers, wherever they are made from
_MUTATORS = ("setEnabled", "setServlet", "setFilter", *_MAPPERS)
_READS = ("toString", "equals", "hashCode")
_EDITS = ("add", "addAll", "remove", "removeAll", "removeIf", "retainAll", "clear")
# registration beans that do not register a servlet
_OTHER_BEANS = ("FilterRegistrationBean", "DelegatingFilterProxyRegistrationBean",
                "ServletListenerRegistrationBean")
# servlet names a registration cannot take: the container's own, and Boot's dispatcher
_TAKEN_NAMES = ("dispatcherServlet", *_CONTAINER_NAMES)
_XML_BEAN = re.compile(r"<(?:\w+:)?bean\b[^>]*?\s(?:id|name)\s*=\s*[\"']([^\"']+)[\"']")
# code that handles registration beans, or can reach any bean without naming its type
_HANDLES = re.compile(
    r"(?<!Filter)(?<!FilterProxy)(?<!ServletListener)RegistrationBean|ServletContextInitializer"
    r"|BeanPostProcessor|PostProcessorAdapter|BeanDefinitionRegistryPostProcessor|addInitializers"
    r"|register(?:Bean|BeanDefinition|Singleton)\b|\bgetBean(?:sOfType|sWithAnnotation|Provider)?\s*(?:<[^()\n]*>\s*)?\("
    r"|\bget(?:Declared)?Method\s*\((?!\s*\))|\bget(?:Declared)?Methods\s*\(")
# beans that can register servlets in code of their own
_REGISTRARS = ("ServletContextInitializer", "WebServerFactoryCustomizer",
               "BeanDefinitionRegistryPostProcessor")
# types outside the repository that are known not to register a servlet; any other may
_UNRELATED = frozenset(_OTHER_BEANS + (
    "String", "Boolean", "Integer", "Long", "Double", "Runnable", "List", "Set", "Map",
    "boolean", "int", "long", "double", "String[]", "Filter", "OncePerRequestFilter", "GenericFilterBean",
    "SecurityFilterChain", "SecurityWebFilterChain", "WebSecurityCustomizer", "RequestMatcher",
    "CorsConfiguration", "CorsConfigurationSource", "UrlBasedCorsConfigurationSource", "CorsFilter",
    "RouterFunction", "RouteLocator", "ViewResolver", "WebMvcConfigurer", "WebFluxConfigurer",
    "RestTemplate", "RestClient", "WebClient", "ObjectMapper", "DataSource", "JdbcTemplate",
    "RedisTemplate", "CacheManager", "MessageSource", "Executor", "TaskExecutor",
    "PasswordEncoder", "UserDetailsService", "InMemoryUserDetailsManager", "AuthenticationManager",
    "AuthenticationProvider", "AuthenticationEntryPoint", "AccessDeniedHandler",
    "AuthenticationSuccessHandler", "AuthenticationFailureHandler", "LogoutSuccessHandler",
    "CommandLineRunner", "ApplicationRunner", "OpenAPI", "GroupedOpenApi", "Docket"))
_UNRELATED_PACKAGES = ("java.", "javax.", "jakarta.", "org.springframework.", "org.springdoc.",
                       "springfox.", "io.swagger.", "com.fasterxml.")
_SERVLET_ANNOTATIONS = ("WebServlet", "WebFilter", "WebListener", "ServletComponentScan")
# annotations of a servlet class that do not decide whether it is registered
_ON_SERVLET = _SERVLET_ANNOTATIONS + ("WebInitParam", "MultipartConfig", "ServletSecurity", "RunAs",
                                      "DeclareRoles")
_UNFOLLOWED_SOURCES = (".kt", ".groovy", ".scala")
_JVM_SOURCES = (".java", *_UNFOLLOWED_SOURCES)
_CONFIG_FILES = (".properties", ".yml", ".yaml")
_NO_SERVER = re.compile(
    r"(?i:web-?application-?type[\s'\"]*[=:,][\s'\"]*none\b|web-?environment\s*[=:]\s*false\b)"
    r"|WebApplicationType\s*\.\s*NONE\b|(?:\bweb|setWebApplicationType)\s*\(\s*NONE\b")
_COMPONENTS = frozenset(("Configuration", "Component", "Service", "Repository", "Controller",
                         "RestController", "SpringBootApplication", "SpringBootConfiguration"))
# annotations that do not decide whether a class or a `@Bean` method is registered
_PLAIN = _COMPONENTS | frozenset((
    "Bean", "Order", "Primary", "Lazy", "Role", "DependsOn", "Deprecated", "SuppressWarnings",
    "EnableAutoConfiguration", "ComponentScan", "ServletComponentScan", "EnableWebSecurity",
    "EnableWebMvc", "EnableScheduling", "EnableAsync", "EnableCaching", "EnableTransactionManagement",
    "EnableMethodSecurity", "EnableGlobalMethodSecurity", "EnableConfigurationProperties",
    "EnableJpaRepositories", "PropertySource", "Slf4j", "Log4j2", "Log", "Data",
    "RequiredArgsConstructor", "AllArgsConstructor", "NoArgsConstructor"))


def servlet_path_of(pattern: str) -> str | None:
    """The path a literal url-pattern serves, or None when its form is not one the spec defines."""
    if pattern in ("", "/"):
        return "/"   # "" is the context root
    if pattern.startswith("*."):
        ext = pattern[2:]
        return pattern if ext and "/" not in ext and not _BAD.search(ext) else None
    body = pattern[:-2] if pattern.endswith("/*") else pattern
    if pattern.startswith("/") and not _BAD.search(body):
        return pattern
    return None


def pattern_kind(pattern: str) -> str:
    """How a literal url-pattern of a spec form matches."""
    if pattern == "":
        return "context_root"
    if pattern == "/":
        return "default"
    if pattern.startswith("*."):
        return "extension"
    return "prefix" if pattern.endswith("/*") else "exact"


# -- unit facts ----------------------------------------------------------------

def _closure(model, unit: str) -> list:
    by_dir = units.modules_by_dir(model)
    if unit not in by_dir:
        return list(model.modules)
    return [by_dir[d] for d in units.reach(model, unit).paths]


def _boot(model, unit: str) -> bool:
    return any(d[0] == _BOOT for m in _closure(model, unit) for d in m.effective_dependencies)


def _web_xmls(model, unit: str) -> list:
    return [w for w in webxml.load(model) if w.module == unit and not w.fragment]


def _build_scripts(model, mod) -> list[str]:
    """The build files that can configure where a module's web application is read from."""
    if not mod.build_file.endswith("pom.xml"):
        # the module's own script, those of the directories above it, and any applied script
        return [r for r in model.all_files if r.endswith(_GRADLE) and (
            r.rsplit("/", 1)[-1] not in ("build.gradle", "build.gradle.kts")
            or "/" not in r or f"{mod.dir}/".startswith(r.rsplit("/", 1)[0] + "/"))]
    builds = {m.dir: m.build_file for m in model.modules if (m.build_file or "").endswith("pom.xml")}
    poms = {d: pom for d, rel in builds.items() if (pom := project._parse_pom(model.root / rel)) is not None}
    chain = [mod.dir]
    while chain[-1] in poms:
        up = project._pom_parent_dir(chain[-1], poms[chain[-1]], poms)
        if up is None or up in chain:
            break
        chain.append(up)
    return [builds[d] for d in chain]


def _moved_webapp(model, mod) -> str:
    """Why the web application directory or web.xml may not be the default one, or ""."""
    if mod.external_parent:
        return (f"parent {mod.external_parent} is not in the scan: "
                "the web application directory may be moved")
    for rel in _build_scripts(model, mod):
        if _MOVED_WEBAPP.search(read_text_safe(model.root / rel)):
            return f"{rel} configures web.xml or the web application directory: it may be moved"
    return ""


def servlet_stack(model, unit_dir: str) -> str:
    """"container" (web.xml and annotations are processed), "embedded", or "unclear": a Boot war, or
    a jar build that also has a web.xml, which an embedded server may or may not load."""
    mod = units.modules_by_dir(model).get(unit_dir)
    war = bool(mod) and mod.packaging == "war"
    if _boot(model, unit_dir):
        return "unclear" if war else "embedded"
    if war:
        return "container"
    if not _web_xmls(model, unit_dir):
        return "embedded"
    return "unclear" if mod and mod.build_file else "container"


_JAR_WEB_XML = ("jar packaging: whether web.xml is deployed (an embedded server may load it) "
                "is not known")


def _unit_doubt(model, unit: str) -> str:
    """Why the build facts of a unit cannot be trusted, or ""."""
    mods = _closure(model, unit)
    for m in mods:
        if m.build_unreadable:
            return f"the build could not be fully read ({m.build_unreadable})"
    mod = units.modules_by_dir(model).get(unit)
    if mod and mod.packaging_uncertain:
        return "war or jar packaging is not certain"
    if not _boot(model, unit) and any(d[0] == _BOOT for m in mods for d in m.uncertain_dependencies):
        return "Spring Boot may be on the classpath"
    return ""


# -- model ---------------------------------------------------------------------

class _Enablers(security_spring._Builder):
    """The scan rule, for which the Servlet annotations are known ones."""

    def _spring(self, a, f) -> bool:
        if _simple(a.name) in (*_SERVLET_ANNOTATIONS, "Lazy") and self.index.resolve_type(a.name, f) is None:
            name = a.name if "." in a.name else next(
                (i for i in f.imports if i.rsplit(".", 1)[-1] == a.name), "")
            if not name or name.startswith(("javax.", "jakarta.", "org.springframework.")):
                return True
        return super()._spring(a, f)


@dataclass
class _Target:
    kind: str                       # "type", "ext", "jsp" or "unknown"
    name: str = ""
    type: TypeDecl | None = None

    def key(self):
        return (self.kind, id(self.type) if self.type is not None else self.name)


@dataclass
class _Reg:
    target: _Target
    pattern: str | None             # as written; None: it cannot be read
    source: str                     # where the mapping came from
    file: str
    line: int
    unit: str
    reason: str = ""                # why the mapping may not be the one that serves
    doubtful_path: bool = False     # a literal pattern that still cannot be relied on
    origin: int = 0                 # the `new` node of a registration bean, else 0


@dataclass
class _Route:
    regs: list[_Reg] = field(default_factory=list)


def _simple(name: str | None) -> str:
    return (name or "").split("<", 1)[0].replace("[]", "").replace("...", "").strip().rsplit(".", 1)[-1]


def _walk(n):
    """Every lowered node under `n`, in source order, without recursion."""
    stack = [n]
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            yield n
            stack.extend(reversed([v for v in n.values() if isinstance(v, (dict, list))]))
        elif isinstance(n, list):
            stack.extend(reversed(n))


def _is_call(e, name: str | None = None) -> bool:
    return isinstance(e, dict) and e.get("k") == "call" and (name is None or e.get("name") == name)


def _var(e) -> str | None:
    if isinstance(e, dict):
        if e.get("k") == "name":
            return e["id"]
        if e.get("k") == "field" and (e.get("obj") or {}).get("k") == "this":
            return e["name"]
    return None


class _Discovery:
    def __init__(self, model) -> None:
        self.model = model
        self.index = model.index
        self.spring = routes_spring._Discovery(model)
        self.regs: list[_Reg] = []
        self.types = [t for f in model.files for t in iter_types(f)]
        self.by_name: dict[str, list[TypeDecl]] = {}
        for t in self.types:
            self.by_name.setdefault(t.qualified, []).append(t)
        self.annotated: dict[str, list[TypeDecl]] = {}   # servlet name -> @WebServlet classes
        self._facts: dict[str, tuple] = {}
        self._scans: dict[str, list[tuple]] = {}
        self._mains: dict[str, list] = {}
        self._assigned: set[str] | None = None
        self._writes: dict[str, list] | None = None
        self.remapped = False   # url mappings are changed somewhere that is not followed
        # (file, where, the servlet may be replaced) for changes outside a bean's own method
        self.changes: list[tuple[str, str, bool]] = []
        # (class, method, servlet argument, registrations) of each plainly built registration bean
        self.wraps: list[tuple] = []
        # origin -> (class, `@Bean` method or None, the name it sets or None) of a registration bean
        self.built: dict[int, tuple] = {}

    # -- units -------------------------------------------------------------

    def units_of(self, rel: str) -> list[str]:
        return units.units_for(self.model, rel)

    def facts(self, unit: str) -> tuple:
        """(servlet stack, Spring Boot, why the build is in doubt)."""
        if unit not in self._facts:
            self._facts[unit] = (servlet_stack(self.model, unit), _boot(self.model, unit),
                                 _unit_doubt(self.model, unit))
        return self._facts[unit]

    def scanners(self, unit: str, package: str) -> list[TypeDecl]:
        """The classes of the unit whose `@ServletComponentScan` covers `package`."""
        if unit not in self._scans:
            dirs = {m.dir for m in _closure(self.model, unit)}
            found: list[tuple] = []
            for t in self.types:
                if self.model.module_of(t.file).dir not in dirs:
                    continue
                f = self.index.file_of(t)
                for a in t.annotations:
                    if _simple(a.name) != "ServletComponentScan":
                        continue
                    if not a.args:
                        found.append((t.package, t))
                    for key in ("value", "basePackages"):
                        if key in a.args:
                            found += [(p, t) for p in self.index.string_values(a.args[key], f, t) or []]
                    for e in routes_spring._items(a.args.get("basePackageClasses") or {"k": "array"}):
                        hit = self.index.resolve_type(e.get("type", ""), f)
                        if hit is not None:
                            found.append((hit.package, t))
            self._scans[unit] = found
        return [c for p, c in self._scans[unit] if not p or package == p or package.startswith(p + ".")]

    def mains(self, mod) -> list:
        """The Boot main classes of a module, read with the Servlet annotations known."""
        if mod.dir not in self._mains:
            files = [f for f in self.model.files if self.model.module_of(f.path).dir == mod.dir]
            self._mains[mod.dir] = _Enablers(self.model)._boot_mains(
                mod, files, security_spring.boot_default.other_files(self.model, mod))
        return self._mains[mod.dir]

    def unscanned(self, t: TypeDecl, unit: str) -> str:
        """Why the class `t` is not shown to be scanned by the Boot application(s) of a unit, or "".

        The rule is the one method security enablers are held to."""
        model = security_spring.build(self.model)
        sigs = [model.modules[m.dir] for m in _closure(self.model, unit) if m.dir in model.modules]
        mains = [x for m in _closure(self.model, unit) for x in self.mains(m)]
        f = self.index.file_of(t)
        module = self.model.module_of(t.file).dir
        found = security_spring._Enabler(
            None, "", cls=id(t), package=t.package, name=t.name,
            blocked=_Enablers(self.model)._blocked(t),
            scanned=(t.outer is None or "static" in t.modifiers)
            and any(self.has_annotation(t, name, f) for name in _COMPONENTS))
        filtered = next((sig.scan_filtered for sig in sigs if sig.scan_filtered), "")
        if _is_test_path(t.file[len(module) + 1:] if module else t.file):
            why = "it is test code"
        elif not mains:
            why = "no Spring Boot main class"
        else:
            why = next((w for w in (security_spring._unproven(found, x, filtered) for x in mains) if w), "")
        return f"configuration not shown to be scanned ({why})" if why else ""

    # -- descriptors -------------------------------------------------------

    def web_reason(self, w, unit: str) -> str:
        stack, boot, doubt = self.facts(unit)
        if doubt:
            return doubt
        if w.fragment:
            return "web-fragment.xml: whether the fragment is included is not known"
        mod = units.modules_by_dir(self.model).get(unit)
        inside = w.path[len(unit) + 1:] if unit else w.path
        standard = inside == "src/main/webapp/WEB-INF/web.xml" or (
            mod is not None and mod.build_file is None
            and inside in [f"{r}/WEB-INF/web.xml" for r in _WEB_ROOTS])
        if not standard:
            return f"{w.path} is outside the module's web root: it may not be deployed"
        moved = _moved_webapp(self.model, mod) if mod and mod.build_file else ""
        if moved:
            return moved
        if boot:
            return ("Spring Boot war: web.xml is ignored when it is run with java -jar" if stack == "unclear"
                    else "Spring Boot with jar packaging: an executable jar ignores web.xml")
        return _JAR_WEB_XML if stack == "unclear" else ""

    def annotation_reason(self, t: TypeDecl, name: str, unit: str) -> str:
        stack, boot, doubt = self.facts(unit)
        if doubt:
            return doubt
        if self.gate(t):
            return self.gate(t)
        f = self.index.file_of(t)
        for a in t.annotations:
            if (_simple(a.name) not in (*_ON_SERVLET, *_PLAIN)
                    or self.index.resolve_type(a.name, f) is not None):
                return f"@{_simple(a.name)} on {t.name} may decide whether it is registered"
        if boot:
            carriers = self.scanners(unit, t.package)
            if not carriers:
                return "Spring Boot registers @WebServlet only with a @ServletComponentScan that covers it"
            whys = [self.unscanned(c, unit) for c in carriers]
            if all(whys):
                return f"@ServletComponentScan on {carriers[0].name}: {whys[0]}"
        if stack == "unclear" and not boot:
            return _JAR_WEB_XML
        if stack == "embedded":
            return "" if boot else "no war packaging or web.xml: whether @WebServlet is read is not known"
        module = self.model.module_of(t.file).dir
        for w in webxml.load(self.model):
            if w.fragment and w.module == module and (not w.parsed or w.metadata_complete):
                return f"{w.path} sets metadata-complete or cannot be read: annotation scanning may be off"
        for w in _web_xmls(self.model, unit):
            if w.absolute_ordering and module != unit:
                return f"absolute-ordering in {w.path}: annotation scanning may be off for this library"
            if not w.parsed:
                return f"{w.path} could not be read: metadata-complete and mappings are unknown"
            if w.metadata_complete:
                return f"metadata-complete in {w.path}: annotations are not read"
            if any(s.name == name and s.patterns for s in w.servlets):
                return f"{w.path} maps this servlet name, which replaces the annotation's url-patterns"
        return ""

    def overridden(self, pattern: str | None, t: TypeDecl, unit: str) -> str:
        """A descriptor that maps the same pattern to another servlet takes it from the annotation."""
        dirs = {m.dir for m in _closure(self.model, unit)}
        for w in webxml.load(self.model):
            if (w.module in dirs if w.fragment else w.module == unit):
                if any(pattern in s.patterns and (s.cls or "").replace("$", ".") != t.qualified
                       for s in w.servlets):
                    return f"web.xml may override: {w.path} also maps {pattern}"
        return ""

    def find_class(self, cls: str, unit: str) -> list[_Target]:
        hits = self.by_name.get(cls.replace("$", "."), [])
        near = {m.dir for m in _closure(self.model, unit)}
        hits = [t for t in hits if self.model.module_of(t.file).dir in near] or hits
        return [_Target("type", t.qualified, t) for t in hits] or [_Target("ext", cls)]

    def named(self, name: str, unit: str) -> list[_Target]:
        """The servlets a servlet-name stands for in a unit."""
        out: list[_Target] = []
        dirs = {m.dir for m in _closure(self.model, unit)}
        for w in webxml.load(self.model):
            if w.module not in dirs:
                continue
            for s in w.servlets:
                if s.name != name:
                    continue
                if s.jsp_file:
                    out.append(_Target("jsp", s.jsp_file))
                elif s.cls:
                    out += self.find_class(s.cls, unit)
        if not out:
            out = [_Target("type", t.qualified, t) for t in self.annotated.get(name, [])]
        if not out and name not in _CONTAINER_NAMES:
            out = [_Target("unknown", name or "servlet")]
        return list({t.key(): t for t in out}.values())

    def descriptors(self) -> None:
        for w in webxml.load(self.model):
            for unit in ([w.module] if not w.fragment else self.units_of(w.path)):
                if not w.parsed:
                    self.unread(w, unit)
                    continue
                reason = self.web_reason(w, unit)
                for s in w.servlets:
                    if not s.patterns:
                        continue
                    for target in self.named(s.name, unit):
                        for p in s.patterns:
                            self.regs.append(_Reg(target, p, f"{w.path.rsplit('/', 1)[-1]} ({w.path}:{s.line})",
                                                  w.path, s.line, unit, reason, w.fragment))

    def unread(self, w, unit: str) -> None:
        """A descriptor that was not read but maps servlets stays visible."""
        try:
            data = (self.model.root / w.path).read_bytes().replace(b"\0", b"")
        except OSError:
            return
        at = data.find(b"servlet-mapping")
        if at >= 0:
            name = w.path.rsplit("/", 1)[-1]
            line = data.count(b"\n", 0, at) + 1
            self.regs.append(_Reg(_Target("unknown", name), None, f"{name} ({w.path}:{line})",
                                  w.path, line, unit, w.reason))

    # -- annotations -------------------------------------------------------

    def literal(self, e, f, t, m=None) -> str | None:
        """The one string `e` stands for. An array held in a constant can be changed: not read."""
        if not isinstance(e, dict):
            return None
        vals = self.index.string_values(
            {"k": "bin", "op": "+", "l": e, "r": {"k": "lit", "t": "str", "v": ""}}, f, t, m)
        return vals[0] if vals is not None and len(vals) == 1 else None

    def web_servlet(self, t: TypeDecl):
        f = self.index.file_of(t)
        return next((a for a in t.annotations if _simple(a.name) == "WebServlet"
                     and self.index.resolve_type(a.name, f) is None), None)

    def annotations(self) -> None:
        found = []
        for t in self.types:
            a = self.web_servlet(t)
            if a is None or t.kind != "class" or "abstract" in t.modifiers:
                continue
            f = self.index.file_of(t)
            name = t.qualified
            if "name" in a.args:
                name = self.literal(a.args["name"], f, t) or name
            self.annotated.setdefault(name, []).append(t)
            found.append((t, a, name))
        for t, a, name in found:
            f = self.index.file_of(t)
            patterns = [self.literal(e, f, t) for key in ("value", "urlPatterns") if key in a.args
                        for e in routes_spring._items(a.args[key])]
            for unit in self.units_of(t.file):
                reason = self.annotation_reason(t, name, unit)
                for p in patterns:
                    self.regs.append(_Reg(_Target("type", t.qualified, t), p,
                                          f"@WebServlet ({t.file}:{a.line})", t.file, a.line, unit,
                                          reason or self.overridden(p, t, unit)))

    # -- registrations in code ---------------------------------------------

    def external(self, name: str, f) -> str:
        if "." in name:
            return name
        hit = next((i for i in f.imports if i.rsplit(".", 1)[-1] == name), None)
        if hit is None:
            hit = next((d for d in sorted(_DISPATCHERS) if d.rsplit(".", 1)[-1] == name
                        and d.rsplit(".", 1)[0] + ".*" in f.imports), name)
        return hit

    def declared(self, type_name: str, f) -> _Target:
        """The servlet behind a declared type, when the runtime class can only be that."""
        base = type_name.split("<", 1)[0].strip()
        hit = self.index.resolve_type(base, f)
        if hit is None:
            if _simple(base) in ("", "var", "Servlet", *_ROOT_SERVLETS):
                return _Target("unknown", "servlet")
            return _Target("ext", self.external(base, f))
        if hit.kind == "class" and "abstract" not in hit.modifiers and not self.index.implementations(hit):
            return _Target("type", hit.qualified, hit)
        return _Target("unknown", hit.name)

    def target(self, e, t: TypeDecl, f, env: dict, depth: int = 0) -> _Target:
        unknown = _Target("unknown", "servlet")
        if not isinstance(e, dict) or depth > 4:
            return unknown
        k = e.get("k")
        if k == "new" and _simple(e["type"]) == "ServletHolder" and e.get("args"):
            return self.target(e["args"][-1], t, f, env, depth + 1)   # Jetty wraps the servlet
        if k in ("new", "class_lit"):
            if e.get("anon") and e["anon"] in self.by_name:
                anon = self.by_name[e["anon"]][0]
                return _Target("type", anon.qualified, anon)
            hit = self.index.resolve_type(e["type"], f)
            return _Target("type", hit.qualified, hit) if hit else _Target("ext", self.external(e["type"], f))
        if k == "lit" and e.get("t") == "str" and _CLASS_NAME.fullmatch(e["v"]):
            return self.find_class(e["v"], self.units_of(t.file)[0])[0]
        name = _var(e)
        if name is not None:
            if self.reassigned(e, name, t, env):
                return unknown
            type_name, init = env.get(name, (None, None))
            if type_name is None:
                fld = next((x for x in t.fields if x.name == name), None)
                type_name, init = (fld.type, fld.init) if fld else (None, None)
            if isinstance(init, dict) and init.get("k") == "new":
                return self.target(init, t, f, env, depth + 1)
            return self.declared(type_name, f) if type_name else unknown
        if k == "call" and not e.get("args") and (e.get("obj") is None or e["obj"].get("k") == "this"):
            m = next((m for m in t.methods if m.name == e["name"] and not m.params), None)
            if m is not None and m.return_type:
                return self.declared(m.return_type, f)
        return unknown

    def reassigned(self, e: dict, name: str, t: TypeDecl, env: dict) -> bool:
        """Whether the local, parameter or field `e` names is given a value more than once."""
        local = e["k"] == "name" and name in env
        fld = None if local else next((x for x in t.fields if x.name == name), None)
        if not local and fld is None:
            return False
        if self._writes is None:
            self._writes = {}   # variable name -> [(class, written through a field access, node)]
            for owner, _m, body in self.bodies():
                for x in _walk(body):
                    if x.get("k") == "assign" and (v := _var(x.get("target"))):
                        entry = (owner, x["target"]["k"] == "field", x)
                        if all(y[2] is not x for y in self._writes.setdefault(v, [])):
                            self._writes[v].append(entry)
        family = t.file
        writes = [x for owner, qualified, x in self._writes.get(name, [])
                  if owner.file == family or (not local and qualified and "private" not in fld.modifiers)]
        if local:   # a parameter or an initialised local already has a value
            return bool(writes)
        return len(writes) + (fld.init is not None) > 1

    def items(self, e, f, t, m) -> list[str | None]:
        """The url-patterns an argument stands for; None for one that cannot be read."""
        if _is_call(e) and e["name"] in _LISTS and _simple(_var(e.get("obj")) or "") in (
                "List", "Set", "Arrays", "Collections"):
            return [self.literal(x, f, t, m) for x in e["args"]]
        if isinstance(e, dict) and e.get("k") == "newarray":
            if e.get("items") is None:
                return [None]
            return [self.literal(x, f, t, m) for x in e["items"]]
        return [self.literal(x, f, t, m) for x in routes_spring._items(e)]

    def code_reg(self, target: _Target, patterns: list, what: str, t, line: int, reason: str,
                 doubtful: bool = False, scan: bool = False, fallback: str = "") -> None:
        for unit in self.units_of(t.file):
            _stack, boot, doubt = self.facts(unit)
            why = doubt or reason
            if not why and not boot:
                why = "a registration bean registers only under Spring Boot"
            if not why and scan:
                why = self.unscanned(t, unit)
            why = why or fallback
            for p in patterns or [None]:
                self.regs.append(_Reg(target, p, f"{what} ({t.file}:{line})", t.file, line, unit, why,
                                      doubtful))

    def has_annotation(self, node, name: str, f) -> bool:
        return any(_simple(a.name) == name and self.index.resolve_type(a.name, f) is None
                   for a in node.annotations)

    def gate(self, t: TypeDecl, m=None) -> str:
        """The `@Profile` or `@Conditional*` that class `t` (or its method `m`) is registered under."""
        chain = [t]
        while chain[-1].outer and chain[-1].outer in self.by_name:
            chain.append(self.by_name[chain[-1].outer][0])
        anns = [*(m.annotations if m else []), *(a for c in chain for a in c.annotations),
                *(a for c in self.index.supertypes(t) for a in c.annotations)]
        hit = next((a for a in anns if _simple(a.name) == "Profile"
                    or _simple(a.name).startswith("Conditional")), None)
        if hit is None:
            return ""
        label = f"@{_simple(hit.name)}"
        if _simple(hit.name) == "Profile":
            f = self.index.file_of(t)
            given = [self.literal(e, f, t) for e in routes_spring._items(hit.args.get("value") or {"k": "array"})]
            label = " ".join([label, ", ".join(x for x in given if x)]).strip()
        return f"registered only under a condition ({label})"

    def conditional(self, t: TypeDecl, m) -> str:
        """Why Spring may not register what the `@Bean` method `m` of `t` builds, or ""."""
        f = self.index.file_of(t)
        chain = [t]
        while chain[-1].outer and chain[-1].outer in self.by_name:
            chain.append(self.by_name[chain[-1].outer][0])
        if self.gate(t, m):
            return self.gate(t, m)
        for node in (m, *chain):
            where = self.index.file_of(node) if isinstance(node, TypeDecl) else f
            for a in node.annotations:
                if _simple(a.name) not in _PLAIN or self.index.resolve_type(a.name, where) is not None:
                    return f"@{_simple(a.name)} may decide whether it is registered"
        if not any(self.has_annotation(t, name, f) for name in _COMPONENTS):
            return f"{t.name} is not shown to be a Spring component"
        if (t.kind != "class" or "abstract" in t.modifiers or self.index.implementations(t)
                or any("static" not in c.modifiers for c in chain[:-1])):
            return f"{t.name} is not shown to be a Spring component"
        if m.partial or self.spring._header_partial(t):
            return "the declaration could not be fully read"
        return ""

    def bodies(self):
        for t in self.types:
            for m in t.methods:
                if m.body is not None and m.synthetic in (None, "init"):   # init: initializer blocks
                    yield t, m, m.body
            for fld in t.fields:
                if fld.init is not None:
                    yield t, None, [{"k": "expr", "e": fld.init, "line": fld.line}]

    def code(self) -> None:
        for t, m, body in self.bodies():
            f = self.index.file_of(t)
            nodes = list(_walk(body))
            env = {p.name: (p.type, None) for p in (m.params if m else [])}
            env.update({n["name"]: (n["type"], n.get("init")) for n in nodes if n.get("k") == "local"})
            used: set[int] = set()
            self.beans(t, m, f, body, nodes, env, used)
            self.programmatic(t, m, f, nodes, env, used)
            self.outside(t, m, f, nodes)
        self.post_processors()
        self.changed_outside()
        if self.remapped:
            for reg in self.regs:
                if reg.source.startswith("ServletRegistrationBean ("):
                    reg.reason = reg.reason or "url mappings are changed by code that is not followed"
                    reg.doubtful_path = True

    # -- changes made from outside a bean's own method ------------------------

    def registration_type(self, name: str, f) -> bool | str | None:
        """Whether a declared type is a servlet registration bean; None when it cannot be told, and
        "like" for a type outside the repository that may be one."""
        base = name.split("<", 1)[0].strip()
        simple = _simple(base)
        if base.endswith("]") or simple in ("", "var", "Object"):
            return None
        hit = self.index.resolve_type(base, f)
        if hit is None:
            if "ServletRegistrationBean" in name[len(base):]:
                return "like"   # a container of registration beans
            if simple in _OTHER_BEANS:
                return False
            if "Registration" in simple:
                return True if simple.endswith("RegistrationBean") else None
            imported = "." in base or any(i.rsplit(".", 1)[-1] == simple for i in f.imports)
            if not imported:
                return None
            return "like" if self.foreign(base, f) else False
        top = self.chain(hit)[1] or ""
        if top.endswith("RegistrationBean"):
            return top not in _OTHER_BEANS
        if hit.kind not in ("class", "record", "enum") or "Registration" in top:
            return None
        chain = self.chain(hit)[0]
        return "like" if top and self.foreign(top, self.index.file_of(chain[-1])) else False

    def foreign(self, name: str, f) -> bool:
        """A type outside the repository, the JDK and Spring that is not known to be unrelated."""
        full = self.external(name, f)
        return (_simple(name) not in _UNRELATED and not _simple(name).endswith("Servlet")
                and not full.startswith(_UNRELATED_PACKAGES))

    def never_assigned(self, name: str, t: TypeDecl) -> bool:
        """A field of `t` that nothing injects or assigns: it holds no bean."""
        fld = next((x for x in t.fields if x.name == name), None)
        if (fld is None or fld.init is not None or fld.annotations
                or any(_simple(a.name) not in _COMPONENTS for a in t.annotations)):
            return False
        if self._assigned is None:
            self._assigned = {v for _t, _m, body in self.bodies() for x in _walk(body)
                              if x.get("k") == "assign" and (v := _var(x.get("target")))}
        return name not in self._assigned

    def receiver(self, e, t: TypeDecl, m, f, nodes) -> bool | str | None:
        """`registration_type` of what `e` evaluates to."""
        if not isinstance(e, dict):
            return None
        k = e.get("k")
        types: list[tuple] = []
        if k in ("new", "cast"):
            given = e["type"] if isinstance(e["type"], list) else [e["type"]]
            types = [(x, f) for x in given]
        elif k == "name":
            var = e["id"]
            if any((x.get("k") == "lambda" and var in x.get("params", ()))
                   or (x.get("k") == "instanceof" and var == x.get("bind")) for x in nodes):
                return None
            for x in nodes:
                if x.get("k") == "local" and x.get("name") == var:
                    init = x.get("init")
                    if x["type"] == "var":
                        types.append((init["type"] if isinstance(init, dict) and init.get("k") == "new"
                                      else "var", f))
                    else:
                        types.append((x["type"], f))
            types += [(p.type, f) for p in (m.params if m else []) if p.name == var]
            if not types and self.never_assigned(var, t):
                return False
            if not types:
                kind, text, where = self.index._lookup_var(var, f, t, m)
                types = [(text or "var", where)] if kind else [(var, f)]
        elif k == "field":
            base = e.get("obj") or {}
            owner = t if base.get("k") == "this" else None
            if owner is not None and self.never_assigned(e["name"], t):
                return False
            if owner is None and base.get("k") == "name":
                owner = self.index.resolve_type(base["id"], f)
            found = self.index._find_field(owner, e["name"]) if owner is not None else None
            if found is None:
                return None
            types = [(found[0].type, self.index.file_of(found[1]))]
        elif k == "call":
            hits = self.index.resolve_call(f, t, m, e) if m is not None else []
            types = [(x.return_type or "var", self.index.file_of(o)) for o, x in hits]
        states = [self.registration_type(x, where) for x, where in types]
        if any(x is True for x in states):
            return True
        if states and all(x is False for x in states):
            return False
        return "like" if "like" in states else None

    def outside(self, t: TypeDecl, m, f, nodes) -> None:
        """Calls that may change a registration bean that this body did not itself build."""
        module = self.model.module_of(t.file).dir
        if _is_test_path(t.file[len(module) + 1:] if module else t.file):
            return
        assigned = {_var(x.get("target")) for x in nodes if x.get("k") == "assign"}
        own = {x["name"] for x in nodes if x.get("k") == "local" and x["name"] not in assigned
               and isinstance(x.get("init"), dict) and x["init"].get("k") == "new"
               and _simple(x["init"].get("type")) == "ServletRegistrationBean"}

        def other(e) -> bool:
            return (isinstance(e, dict) and e.get("k") not in ("this", "super")
                    and not (e.get("k") == "name" and e["id"] in own))

        for x in nodes:
            name, obj = x.get("name"), x.get("obj")
            hit = False
            if x.get("k") in ("instanceof", "class_lit") and isinstance(x.get("type"), str):
                if self.registration_type(x["type"], f) is True:
                    self.changes.append((t.file, f"{t.file}:{x.get('line', 0)}", False))
            if x.get("k") in ("call", "new"):   # a registration handed to other code
                for a in x.get("args") or []:
                    if ((_var(a) is not None or _is_call(a)) and other(a)
                            and self.receiver(a, t, m, f, nodes) in (True, "like")):
                        self.changes.append((t.file, f"{t.file}:{x.get('line', 0)}", False))
            if x.get("k") == "mref" and name in _MUTATORS:
                hit = (self.registration_type(x["type"], f) if x.get("type")
                       else self.receiver(obj, t, m, f, nodes)) is not False
            elif not _is_call(x) or not other(obj):
                continue
            elif name in _MUTATORS:
                hit = self.receiver(obj, t, m, f, nodes) is not False
            elif name in _EDITS and _is_call(obj, "getUrlMappings"):
                hit = other(obj.get("obj")) and self.receiver(obj["obj"], t, m, f, nodes) is not False
            elif name == "getUrlMappings" or not (name.startswith(("get", "is")) or name in _READS
                                                  or (name in _SAFE_SETTERS and name != "setName")):
                hit = self.receiver(obj, t, m, f, nodes) is True
            if hit:
                replaced = name == "setServlet"
                self.changes.append((t.file, f"{t.file}:{x.get('line', 0)}", replaced))

    def post_processors(self) -> None:
        """A bean post processor is handed every bean, the registration beans among them."""
        for t in self.types:
            module = self.model.module_of(t.file).dir
            if _is_test_path(t.file[len(module) + 1:] if module else t.file):
                continue
            names = [*t.implements, *(m.return_type or "" for m in t.methods
                                      if any(_simple(a.name) == "Bean" for a in m.annotations))]
            if any(_simple(n).endswith("PostProcessor") for n in names):
                self.changes.append((t.file, f"{t.file}:{t.line}", False))

    def changed_outside(self) -> None:
        """Which bean a change reaches is not told apart: every registration bean it can reach."""
        for rel in self.model.all_files:
            if (rel.endswith(_UNFOLLOWED_SOURCES) and not rel.endswith(".gradle.kts")
                    and "ServletRegistrationBean" in read_text_safe(self.model.root / rel)):
                self.changes.append((rel, rel, True))
        for rel, where, replaced in self.changes:
            units_ = set(self.units_of(rel))
            for reg in self.regs:
                if reg.source.startswith("ServletRegistrationBean (") and reg.unit in units_:
                    reg.reason = reg.reason or (
                        f"registration changed in code outside its @Bean method ({where})")
                    if replaced:
                        reg.target = _Target("unknown", "servlet")

    def straight(self, body, nodes, n, var) -> bool:
        """The bean `n` is built, changed and returned by top-level statements and nothing else."""
        returns = [x for x in nodes if x.get("k") == "return"]
        if len(returns) != 1 or not body or body[-1] is not returns[0]:
            return False
        if any(x.get("k") == "local_class" or (x.get("k") == "new" and x.get("anon")) for x in nodes):
            return False   # code inside a class body is not walked here
        result = returns[0].get("e")
        if result is n:
            return True
        if (var is None or not isinstance(result, dict) or result.get("k") != "name" or result["id"] != var
                or not any(s.get("k") == "local" and s.get("init") is n for s in body)):
            return False
        allowed = {id(result)}
        for s in body:
            e = s.get("e")
            if s.get("k") == "expr" and _is_call(e) and e["name"] in (
                    *_MAPPERS, "setServlet", "setEnabled", *_SAFE_SETTERS):
                allowed.add(id(e.get("obj")))
        word = re.compile(rf"(?<![\w$]){re.escape(var)}(?![\w$])")
        return all(id(x) in allowed for x in nodes if x.get("k") == "name" and x["id"] == var) and not any(
            x.get("k") == "unknown" and word.search(x.get("text", "")) for x in nodes)

    def beans(self, t, m, f, body, nodes, env, used: set) -> None:
        """Certain only for the plain form; otherwise every mapping that is seen is listed with a reason."""
        for n in nodes:
            if n.get("k") != "new" or _simple(n.get("type")) != "ServletRegistrationBean":
                continue
            args = n.get("args") or []
            rest, always = args[1:], True
            if rest and rest[0].get("k") == "lit" and rest[0].get("t") == "bool":
                always, rest = rest[0]["v"], rest[1:]
            patterns = [p for a in rest for p in self.items(a, f, t, m)]
            var = next((x["name"] for x in nodes if x.get("k") == "local" and x.get("init") is n), None) \
                or next((_var(x.get("target")) for x in nodes
                         if x.get("k") == "assign" and x.get("value") is n), None)
            calls = [x for x in nodes if var is not None and _is_call(x) and _var(x.get("obj")) == var
                     and x["name"] in (*_MAPPERS, "setServlet", "setEnabled")]
            used.update(id(x) for x in calls)
            names = [self.literal((x.get("args") or [None])[0], f, t, m) for x in nodes
                     if var is not None and _is_call(x, "setName") and _var(x.get("obj")) == var]
            followed = m is not None and not n.get("anon") and self.straight(body, nodes, n, var)
            servlets = args[:1]
            disabled = any(x["name"] == "setEnabled" for x in calls)
            for x in calls:   # in source order: with straight-line code a later call wins
                given = x.get("args") or []
                if x["name"] == "setServlet" and len(given) == 1:
                    servlets = [given[0]] if followed else [*servlets, given[0]]
                elif x["name"] in _MAPPERS:
                    added = [p for a in given for p in self.items(a, f, t, m)]
                    patterns = added if followed and x["name"] == "setUrlMappings" else patterns + added
            if followed:
                if not patterns and always:
                    patterns = ["/*"]   # ServletRegistrationBean's default
            else:
                if always and not any(self.items(a, f, t, m) for a in rest):
                    patterns = ["/*", *patterns]
                patterns = patterns + [None]
            if m is None or not self.has_annotation(m, "Bean", f):
                reason = "not built by a @Bean method: the bean is not shown to be registered"
            else:
                reason = self.conditional(t, m)
            if disabled:
                on = all(a.get("k") == "lit" and a.get("v") is True
                         for x in calls if x["name"] == "setEnabled" for a in x.get("args") or [])
                reason = reason or ("registration changed in code" if on
                                    else "the registration may be disabled")
            if not followed:
                reason = reason or "the registration is not built in straight-line code: it cannot be followed"
            first = len(self.regs)
            for servlet in servlets or [None]:
                self.code_reg(self.target(servlet, t, f, env), patterns, "ServletRegistrationBean",
                              t, n["line"], reason, not followed, scan=True)
            for r in self.regs[first:]:
                r.origin = id(n)
            bean = m if m is not None and self.has_annotation(m, "Bean", f) else None
            self.built[id(n)] = (t, bean, names)
            if followed and m is not None and servlets:
                self.wraps.append((t, m, servlets[-1], self.regs[first:]))
        for n in nodes:
            if _is_call(n) and n["name"] in _MAPPERS and id(n) not in used:
                self.remapped = True
                self.code_reg(_Target("unknown", "servlet"), [None], n["name"], t, n["line"],
                              "mappings added to a registration that is not followed")

    def programmatic(self, t, m, f, nodes, env, used: set) -> None:
        """`addServlet(...)` and `addMapping(...)` on a servlet registration."""
        why = "registered in code: whether it runs is not known"
        adds = [n for n in nodes if _is_call(n, "addServlet") and n.get("args")]
        mappings: dict[int, list] = {id(n): [] for n in adds}
        for n in nodes:
            if not _is_call(n, "addMapping"):
                continue
            recv = n.get("obj")
            while _is_call(recv) and recv["name"] not in ("addServlet", "getServletRegistration"):
                recv = recv.get("obj")
            var = _var(recv)
            type_name, init = env.get(var, (None, None)) if var else (None, None)
            if var and type_name is None:
                type_name = next((x.type for x in t.fields if x.name == var), None)
            if _is_call(init):
                recv = init
            patterns = [p for a in n.get("args") or [] for p in self.items(a, f, t, m)]
            if _is_call(recv, "addServlet") and id(recv) in mappings:
                mappings[id(recv)] += patterns
            elif _is_call(recv, "getServletRegistration"):
                name = self.literal((recv.get("args") or [None])[0], f, t, m)
                for unit in self.units_of(t.file):
                    targets = self.named(name, unit) if name is not None else [_Target("unknown", "servlet")]
                    for target in targets:
                        self.code_reg(target, patterns, "addMapping", t, n["line"], why)
            elif "Registration" in (type_name or ""):
                self.code_reg(_Target("unknown", "servlet"), [None], "addMapping", t, n["line"], why)
        for n in adds:
            args = n["args"]
            targets = [self.target(a, t, f, env) for a in args]
            # the servlet is the last argument that names one (a path or a name may follow or lead)
            known = [x for x in targets if x.kind in ("type", "ext")]
            self.code_reg(known[-1] if known else _Target("unknown", "servlet"), mappings[id(n)],
                          "addServlet", t, n["line"], why)

    def proxied(self, t: TypeDecl) -> bool:
        """Calls between the `@Bean` methods of `t` are sure to return the one bean."""
        f = self.index.file_of(t)
        for a in t.annotations:
            if (_simple(a.name) in ("Configuration", "SpringBootApplication", "SpringBootConfiguration")
                    and self.index.resolve_type(a.name, f) is None):
                flag = a.args.get("proxyBeanMethods")
                return flag is None or (flag.get("k") == "lit" and flag.get("v") is True)
        return False

    def wrapped_beans(self) -> set[int]:
        """`@Bean` methods whose one bean is the servlet of a registration that certainly applies."""
        out: set[int] = set()
        for t, m, servlet, regs in self.wraps:
            if not _is_call(servlet) or any(r.reason for r in regs):
                continue
            f = self.index.file_of(t)
            hits = self.index.resolve_call(f, t, m, servlet)
            if len(hits) != 1:
                continue
            owner, callee = hits[0]
            obj = servlet.get("obj")
            if obj is None or obj.get("k") == "this":
                holder = t
            else:   # a configuration class handed to this method is the proxy
                type_name = next((p.type for p in m.params if p.name == _var(obj)), None)
                holder = self.index.resolve_type(type_name, f) if type_name else None
            if holder is None or (owner is not holder and owner not in self.index.supertypes(holder)):
                continue
            of = self.index.file_of(owner)
            if (self.proxied(holder) and not {"static", "private", "final"} & callee.modifiers
                    and self.has_annotation(callee, "Bean", of)
                    and all(_simple(a.name) in _PLAIN for a in callee.annotations)):
                out.add(id(callee))
        return out

    def bean_route(self, target: _Target, name: str | None, t: TypeDecl, line: int, reason: str) -> None:
        """Spring Boot registers a servlet that is a bean itself, under a path taken from its name."""
        self.code_reg(target, [None if name is None else f"/{name}/"], "servlet bean", t, line, reason,
                      True, scan=True,
                      fallback="Spring Boot maps a servlet bean to /<name>/, or to / when it is the only one")

    def bean_servlets(self) -> None:
        """`@Bean` methods and component classes that are servlets."""
        wrapped = self.wrapped_beans()
        for t in self.types:
            f = self.index.file_of(t)
            boot = any(self.facts(unit)[1] for unit in self.units_of(t.file))
            ann = next((a for a in t.annotations if _simple(a.name) in _COMPONENTS
                        and self.index.resolve_type(a.name, f) is None), None)
            if boot and ann and t.kind == "class" and "abstract" not in t.modifiers and self.is_servlet(t):
                name = t.name if t.name[:2].isupper() and len(t.name) > 1 else t.name[:1].lower() + t.name[1:]
                if "value" in ann.args:
                    name = self.literal(ann.args["value"], f, t)
                self.bean_route(_Target("type", t.qualified, t), name, t, ann.line, self.gate(t))
            for m in t.methods:
                bean = next((a for a in m.annotations if _simple(a.name) == "Bean"), None)
                if bean is None or not m.return_type or id(m) in wrapped:
                    continue
                hit = self.index.resolve_type(m.return_type.split("<", 1)[0].strip(), f)
                if not (self.is_servlet(hit) if hit else _simple(m.return_type).endswith("Servlet")):
                    continue
                target = self.declared(m.return_type, f)
                name = m.name
                for key in ("name", "value"):
                    given = routes_spring._items(bean.args[key]) if key in bean.args else []
                    if given:
                        name = self.literal(given[0], f, t)
                if boot:
                    self.bean_route(target, name, t, m.line, self.conditional(t, m))
                elif target.kind != "type":   # an in-repo class is listed by `unmapped`
                    self.code_reg(target, [None], "servlet bean", t, m.line, self.conditional(t, m))

    # -- registrations through other types ------------------------------------

    def may_register(self, name: str, f) -> bool:
        """Whether a type is not shown to be unrelated to servlet registration."""
        base = name.split("<", 1)[0].strip()
        hit = self.index.resolve_type(base, f)
        if hit is not None:
            chain, top = self.chain(hit)
            if top is None:
                return False
            base, f = chain[-1].extends[0].split("<", 1)[0].strip(), self.index.file_of(chain[-1])
        full = self.external(base, f)
        if full.startswith("java."):
            return False
        return _simple(base) not in _UNRELATED or ("." in full and not full.startswith(_UNRELATED_PACKAGES))

    def servlet_value(self, e, t: TypeDecl, m, f, env: dict) -> bool:
        """Whether an expression is a servlet, or the class of one."""
        if not isinstance(e, dict):
            return False
        k = e.get("k")
        if k == "cond":
            return any(self.servlet_value(e.get(x), t, m, f, env) for x in ("a", "b"))
        if k == "newarray" and any(self.servlet_value(x, t, m, f, env) for x in e.get("items") or []):
            return True
        if k == "cast" and self.servlet_value(e.get("e"), t, m, f, env):
            return True
        if k in ("new", "class_lit", "cast", "newarray"):
            types = [(e.get("type"), f)]
        elif _var(e) is not None:
            type_name, init = env.get(_var(e), (None, None))
            if type_name is None:
                type_name = next((x.type for x in t.fields if x.name == _var(e)), None)
            if type_name == "var" and isinstance(init, dict) and init.get("k") == "new":
                type_name = init.get("type")
            types = [(type_name, f)]
        elif k == "call":
            types = [(x.return_type, self.index.file_of(o)) for o, x in self.index.resolve_call(f, t, m, e)]
        else:
            return False
        for name, where in types:
            if not isinstance(name, str):
                continue
            base = name.split("<", 1)[0].strip()
            hit = self.index.resolve_type(base, where)
            if self.is_servlet(hit) if hit else _simple(base).endswith("Servlet"):
                return True
        return False

    def values(self, e, nodes, seen: frozenset = frozenset()) -> list[dict]:
        """What a returned expression may be: a local's every value, both sides of a ternary."""
        if not isinstance(e, dict):
            return []
        if e.get("k") == "cond":
            return [*self.values(e.get("a"), nodes, seen), *self.values(e.get("b"), nodes, seen)]
        if e.get("k") == "cast":
            return self.values(e.get("e"), nodes, seen)
        if e.get("k") == "name" and e["id"] not in seen:
            var = e["id"]
            local = [x for x in nodes if x.get("k") == "local" and x.get("name") == var]
            if local:
                given = [x.get("init") for x in local]
                given += [x.get("value") for x in nodes
                          if x.get("k") == "assign" and _var(x.get("target")) == var]
                return [v for g in given for v in self.values(g, nodes, seen | {var})]
        return [e]

    def note(self, what: str, t, line: int) -> None:
        text = f"{t.file}:{line}: {what}: it may be a servlet registration, and no route is listed for it"
        if text not in self.model.notes:
            self.model.notes.append(text)

    def unlisted_changes(self) -> None:
        """A change that reaches no listed registration is noted."""
        listed = ("ServletRegistrationBean (", "ServletRegistrationBean subclass (", "@Bean registration (")
        for rel, where, _replaced in self.changes:
            units_ = set(self.units_of(rel))
            if not any(r.source.startswith(listed) and r.unit in units_ for r in self.regs):
                text = f"{where}: a servlet registration may be changed here, and no route is listed for it"
                if text not in self.model.notes:
                    self.model.notes.append(text)

    def other_registrations(self) -> None:
        """A `@Bean` of a type that may register a servlet: what it is given, or returns unread."""
        for t, m, body in self.bodies():
            f = self.index.file_of(t)
            if (m is None or not m.return_type
                    or not any(_simple(a.name) == "Bean" for a in m.annotations)):
                continue
            nodes = list(_walk(body))
            env = {p.name: (p.type, None) for p in m.params}
            env.update({n["name"]: (n["type"], n.get("init")) for n in nodes if n.get("k") == "local"})
            returned = [v for x in nodes if x.get("k") == "return"
                        for v in self.values(x.get("e"), nodes)]
            built = [e["type"] for e in returned if e.get("k") == "new"]
            # beans() lists what is plainly a ServletRegistrationBean; a lambda is code read here
            if returned and all(e.get("k") == "lambda" or (
                    e.get("k") == "new" and _simple(e.get("type")) == "ServletRegistrationBean")
                    for e in returned):
                continue
            declared = m.return_type.split("<", 1)[0].strip()
            hit = self.index.resolve_type(declared, f)
            if self.is_servlet(hit) if hit else _simple(declared).endswith("Servlet"):
                continue   # a servlet bean, listed as one
            if not any(self.may_register(x, f) for x in [m.return_type, *built]):
                continue
            def given(where) -> tuple[list, bool]:
                """(the path literals, whether a servlet is passed) by the calls under `where`."""
                args = [a for x in _walk(where) if x.get("k") in ("new", "call") for a in x.get("args") or []]
                paths = [p for a in args for p in self.items(a, f, t, m)
                         if p is not None and p.startswith(("/", "*"))]
                return list(dict.fromkeys(paths)), any(self.servlet_value(a, t, m, f, env) for a in args)

            target = _Target("unknown", _simple(declared))
            paths, servlet = given(body)
            listed = bool(paths) or servlet
            if listed:
                self.code_reg(target, paths, "@Bean registration", t, m.line,
                              "registration through a type the scan cannot read", True)
            # a returned value that is not built here and is handed nothing that shows what it maps
            if any(e.get("k") not in ("new", "lambda", "mref", "lit") and given(e) == ([], False)
                   for e in returned):
                self.code_reg(target, [None], "@Bean registration", t, m.line,
                              "registration built where the scan cannot read it", True)
            elif not listed and any(e.get("k") == "new" and self.may_register(e["type"], f)
                                    for e in returned):
                self.note(f"@Bean {m.name} builds a {_simple(declared)}", t, m.line)

    # -- the unit as a whole -------------------------------------------------

    def production(self, *suffixes: str):
        """(path, text) of the non-test files with one of `suffixes`."""
        for rel in self.model.all_files:
            if not rel.endswith(suffixes) or rel.endswith(".gradle.kts"):
                continue
            module = self.model.module_of(rel).dir
            if not _is_test_path(rel[len(module) + 1:] if module else rel):
                yield rel, read_text_safe(self.model.root / rel)

    def no_web_server(self) -> None:
        """A Boot application told not to start a web server serves no servlet it registers."""
        for rel, text in self.production(*_JVM_SOURCES, *_CONFIG_FILES):
            if not _NO_SERVER.search(text):
                continue
            units_ = set(self.units_of(rel))
            for reg in self.regs:
                if reg.unit in units_ and not reg.source.startswith(("web.xml", "web-fragment.xml")):
                    reg.reason = reg.reason or f"the app may not start a web server ({rel})"

    def bean_names(self, t: TypeDecl, m) -> list[str | None]:
        """The names of the bean a `@Bean` method declares; None for one that cannot be read."""
        f = self.index.file_of(t)
        ann = next(a for a in m.annotations if _simple(a.name) == "Bean")
        given = [e for key in ("name", "value") if key in ann.args
                 for e in routes_spring._items(ann.args[key])]
        return [self.literal(e, f, t) for e in given] or [m.name]

    def declared_names(self, unit: str) -> list[tuple]:
        """(name, declaring node, the class it is declared on or in) of every bean of a unit."""
        dirs = {m.dir for m in _closure(self.model, unit)}
        out: list[tuple] = []
        for t in self.types:
            module = self.model.module_of(t.file).dir
            if module not in dirs or _is_test_path(t.file[len(module) + 1:] if module else t.file):
                continue
            f = self.index.file_of(t)
            for a in t.annotations:
                if _simple(a.name) in _COMPONENTS and self.index.resolve_type(a.name, f) is None:
                    name = t.name if t.name[:2].isupper() else t.name[:1].lower() + t.name[1:]
                    if "value" in a.args:
                        name = self.literal(a.args["value"], f, t)
                    out.append((name, t, t))
            for m in t.methods:
                if any(_simple(a.name) == "Bean" for a in m.annotations):
                    out += [(name, m, t) for name in self.bean_names(t, m)]
        for rel, text in self.production(".xml"):
            if unit in self.units_of(rel):
                out += [(name, rel, None) for name in _XML_BEAN.findall(text)]
        return out

    def collisions(self) -> None:
        """A registration that shares a bean name, a servlet name or a url-pattern with another may
        be the one that is dropped: every registration involved is unknown."""
        hit: set[int] = set()
        for unit in dict.fromkeys(r.unit for r in self.regs if r.origin):
            regs = [r for r in self.regs if r.unit == unit]
            beans = {r.origin: self.built[r.origin] for r in regs if r.origin}
            declared = self.declared_names(unit)
            servlet_names: dict[int, list] = {}
            for origin, (t, m, set_names) in beans.items():
                own = self.bean_names(t, m) if m is not None else []
                servlet_names[origin] = set_names[-1:] or own[:1]
                if m is None:
                    continue
                overloads = [x for c in (t, *self.index.supertypes(t)) for x in c.methods
                             if x.name == m.name and x.synthetic is None]
                clash = any(n is None or (n in own and node is not m and not (node is t and owner is t))
                            for n, node, owner in declared)
                taken = any(n is None or n in _TAKEN_NAMES for n in servlet_names[origin])
                if len(overloads) > 1 or clash or None in own or taken:
                    hit |= {id(r) for r in regs if r.origin == origin}
            for a, names in servlet_names.items():
                if any(b != a and set(names) & set(other) for b, other in servlet_names.items()):
                    hit |= {id(r) for r in regs if r.origin == a}
            by_pattern: dict = {}
            for r in regs:
                by_pattern.setdefault(r.pattern, []).append(r)
            for pattern, same in by_pattern.items():
                if len({r.origin or (r.file, r.line) for r in same}) < 2 or not any(r.origin for r in same):
                    continue
                if pattern is not None:
                    hit |= {id(r) for r in same}
            unread = {r.origin for r in by_pattern.get(None, []) if r.origin}
            if unread:   # a pattern that cannot be read may be any of the others
                hit |= {id(r) for r in regs if r.origin and unread - {r.origin}}
        for r in self.regs:
            if id(r) in hit:
                r.reason = r.reason or "registrations collide: a bean name, servlet name or url-pattern is shared"

    def own_text(self, rel: str, text: str, own: set) -> str:
        """A Java file without its comments, its imports and the registration type names with which
        the plain `@Bean` methods `own` (name line, name) declare and build their registration."""
        src = text.encode("utf-8")
        out = bytearray(src)

        def builds(n) -> bool:
            return (n is not None and n.type == "object_creation_expression"
                    and _simple(ts.text(n.child_by_field_name("type"), src)) == "ServletRegistrationBean")

        def blank(n) -> None:
            for i in range(n.start_byte, n.end_byte):
                if out[i] not in b"\r\n":
                    out[i] = 32

        todo = [(ts.parse(src).root_node, False)]
        while todo:
            n, inside = todo.pop()
            if n.type in ("line_comment", "block_comment", "import_declaration", "package_declaration"):
                blank(n)
                continue
            if n.type == "method_declaration":
                name = n.child_by_field_name("name")
                inside = (ts.line(name), ts.text(name, src)) in own
                kind = n.child_by_field_name("type")
                if inside and _simple(ts.text(kind, src)) == "ServletRegistrationBean":
                    blank(kind)
            elif inside and builds(n):
                blank(n.child_by_field_name("type"))
            elif inside and n.type == "local_variable_declaration":
                kind = n.child_by_field_name("type")
                if (_simple(ts.text(kind, src)) == "ServletRegistrationBean"
                        and all(builds(d.child_by_field_name("value"))
                                for d in n.children_by_field_name("declarator"))):
                    blank(kind)
            todo += [(c, inside) for c in n.children]
        return out.decode("utf-8", errors="ignore")

    def registrars(self) -> list[tuple[str, str]]:
        """(file, where) of the beans whose code may register servlets and is not followed; noted."""
        found: list[tuple] = []
        for t in self.types:
            module = self.model.module_of(t.file).dir
            if _is_test_path(t.file[len(module) + 1:] if module else t.file):
                continue
            if any(_simple(n) == "BeanDefinitionRegistryPostProcessor" for n in t.implements):
                found.append((t.file, t.line, f"class {t.name} (BeanDefinitionRegistryPostProcessor)"))
            for m in t.methods:
                kind = _simple(m.return_type)
                if (kind not in _REGISTRARS or m.body is None
                        or not any(_simple(a.name) == "Bean" for a in m.annotations)):
                    continue
                nodes = list(_walk(m.body))
                returned = [v for x in nodes if x.get("k") == "return"
                            for v in self.values(x.get("e"), nodes)]
                if kind == "BeanDefinitionRegistryPostProcessor" or any(
                        v.get("k") in ("lambda", "mref") for v in returned):
                    found.append((t.file, m.line, f"@Bean {m.name} ({kind})"))
        for rel, line, what in found:
            text = f"{rel}:{line}: {what} may register servlets in code that is not followed"
            if text not in self.model.notes:
                self.model.notes.append(text)
        return [(rel, f"{rel}:{line}") for rel, line, _what in found]

    def handled_elsewhere(self) -> None:
        """A registration bean is certain only when nothing else in its unit handles one."""
        own: dict[str, set] = {}
        methods: dict[int, str] = {}   # `@Bean` methods that build a registration -> name
        for t, m, _names in self.built.values():
            if m is not None:
                own.setdefault(t.file, set()).add((m.line, m.name))
                methods[id(m)] = m.name
        found = self.registrars()
        for rel, text in self.production(*_JVM_SOURCES, ".xml"):
            if not _HANDLES.search(text):
                continue
            if rel.endswith(".java"):
                text = self.own_text(rel, text, own.get(rel, set()))
            hit = _HANDLES.search(text)
            if hit:
                found.append((rel, f"{rel}:{text.count(chr(10), 0, hit.start()) + 1}"))
        for t, m, body in self.bodies():   # the value one of those methods returns, used elsewhere
            module = self.model.module_of(t.file).dir
            if _is_test_path(t.file[len(module) + 1:] if module else t.file):
                continue
            f = self.index.file_of(t)
            for x in _walk(body):
                if x.get("k") not in ("call", "mref") or x.get("name") not in methods.values():
                    continue
                hits = self.index.resolve_call(f, t, m, x) if m is not None and x["k"] == "call" else []
                if not hits or any(id(h) in methods for _o, h in hits):
                    found.append((t.file, f"{t.file}:{x.get('line', 0)}"))
        for rel, where in found:
            units_ = set(self.units_of(rel))
            for reg in self.regs:
                if reg.origin and reg.unit in units_:
                    reg.reason = reg.reason or f"registration beans may be handled elsewhere ({where})"

    # -- servlet classes ---------------------------------------------------

    def chain(self, t: TypeDecl) -> tuple[list[TypeDecl], str | None]:
        """(the class and its in-repo superclasses, the first superclass outside the repository)."""
        out = [t]
        while out[-1].extends:
            up = self.index.resolve_type(out[-1].extends[0], self.index.file_of(out[-1]))
            if up is None:
                return out, _simple(out[-1].extends[0])
            if up in out:
                break
            out.append(up)
        return out, None

    def is_servlet(self, t: TypeDecl) -> bool:
        top = self.chain(t)[1]
        if top is not None and top.endswith("Servlet") and top != "DispatcherServlet":
            return True
        return any(_simple(n) == "Servlet" and self.index.resolve_type(n, self.index.file_of(c)) is None
                   for c in [t, *self.index.supertypes(t)]
                   for n in [*c.implements, *(c.extends if c.kind == "interface" else [])])

    def registration_classes(self) -> None:
        """An in-repo subclass of the registration bean maps what its `super(...)` is given: not followed."""
        for t in self.types:
            if t.kind == "class" and self.chain(t)[1] == "ServletRegistrationBean":
                self.code_reg(_Target("unknown", t.name), [None], "ServletRegistrationBean subclass",
                              t, t.line, "registered by a subclass of the registration bean, which is not followed")

    def unmapped(self) -> None:
        """A servlet class with no mapping that was read is listed all the same."""
        mapped: set[int] = set()
        for r in self.regs:
            if r.target.type is not None:
                mapped |= {id(c) for c in self.chain(r.target.type)[0]}
        for t in self.types:
            if (t.kind == "class" and "abstract" not in t.modifiers and id(t) not in mapped
                    and self.is_servlet(t)):
                for unit in self.units_of(t.file):
                    self.regs.append(_Reg(_Target("type", t.qualified, t), None, "no mapping found",
                                          t.file, t.line, unit, "no servlet mapping was found for this class"))

    def handlers(self, t: TypeDecl) -> list[tuple[list[str], TypeDecl | None, object]]:
        """(verbs, declaring type, method); a None method stands for the class itself."""
        chain, top = self.chain(t)
        found: dict[str, tuple] = {}
        for owner in chain:
            for m in owner.methods:
                if ((m.name in _DO or m.name == "service") and len(m.params) == 2 and m.body is not None
                        and not m.synthetic and {"public", "protected"} & m.modifiers
                        and "static" not in m.modifiers
                        and _simple(m.params[0].type).endswith("Request")
                        and _simple(m.params[1].type).endswith("Response")):
                    found.setdefault(m.name, (owner, m))
        if "service" in found:
            return [(list(_ALL), *found["service"])]
        out = [([verb], *found[name]) for name, verb in _DO.items() if name in found]
        if not out or top not in (None, "Object", *_ROOT_SERVLETS):
            # an outside superclass may handle what the repository does not
            rest = [v for v in _ALL if not any(v in verbs for verbs, _o, _m in out)]
            if rest:
                out.append((rest, None, None))
        return out

    # -- routes ------------------------------------------------------------

    def paths(self, reg: _Reg) -> tuple[str, str, bool]:
        """(path, path without the context path, the path cannot be relied on)."""
        config = self.model.config_for(f"{reg.unit}/x" if reg.unit else "x")
        cv = config.get("server.servlet.context-path") or config.get("server.context-path")
        ctx = cv.value.strip().strip("/") if cv is not None else ""
        bare = None if reg.pattern is None else servlet_path_of(reg.pattern)
        if bare is None:
            return UNRESOLVED, UNRESOLVED, True
        full = bare if not ctx else f"/{ctx}/{bare.lstrip('/')}"
        return full, bare, reg.doubtful_path or "${" in ctx

    def routes(self) -> list[Route]:
        grouped: dict[tuple, list] = {}
        for reg in self.regs:
            if reg.target.kind == "ext" and reg.target.name in _DISPATCHERS:
                continue   # a framework's own dispatcher: its routes come from that framework
            path, bare, doubtful = self.paths(reg)
            kind = None if bare == UNRESOLVED else pattern_kind(reg.pattern)   # "" and "/" share a path
            key = (reg.target.key(), path, bare, kind)
            if reg.target.kind == "unknown":
                key += (reg.file, reg.line)
            grouped.setdefault(key, []).append((reg, doubtful))
        out: list[Route] = []
        for key, entries in grouped.items():
            path, bare, kind = key[1], key[2], key[3]
            regs = [r for r, _ in entries]
            sure = [r for r, d in entries if not r.reason and not d]
            first = sure[0] if sure else regs[0]
            reason = "" if sure or any(not r.reason for r in regs) else \
                "; ".join(dict.fromkeys(r.reason for r in regs))
            meta = {"kind": "servlet", "api_surface": False, "security_path": bare, "pattern_kind": kind,
                    "controller_file": first.file,
                    "registration": list(dict.fromkeys(r.source for r in regs))}
            if reason:
                meta["registration_reason"] = meta["auth_unresolved"] = reason
            if all(d for _, d in entries):
                meta["path_unresolved"] = True
            out += self.emit(first, path, meta)
        return out

    def emit(self, reg: _Reg, path: str, meta: dict) -> list[Route]:
        target = reg.target
        t = target.type
        if t is None:
            cls = None if target.kind == "jsp" else target.name
            name = _simple(target.name) if target.kind == "ext" else target.name
            handler = (None, name, None) if target.kind != "ext" else (cls, None, None)
            return [Route(path=path, methods=list(_ALL), handler_name=name, file=reg.file, line=reg.line,
                          raw_snippet=reg.source, meta={**meta, "handler": handler, "partial": False})]
        out = []
        chain = self.chain(t)[0]
        header = any(self.spring._header_partial(c) for c in chain)
        for verbs, owner, m in self.handlers(t):
            f = self.index.file_of(owner or t)
            if m is None:
                partial = header or any(overlaps(self.index.file_of(c).error_regions, c.line, c.end_line)
                                        for c in chain)
                name, line, start, end = t.name, t.line, t.line, t.end_line
                handler = (None, t.name, None)   # no method: the class stands for it
            else:
                partial = header or m.partial
                name, line, end = m.name, m.line, m.end_line
                start = min([m.start_line, m.line] + [a.line for a in m.annotations])
                handler = (owner.qualified, m.name, len(m.params))
            out.append(Route(path=path, methods=list(verbs), handler_name=name, file=f.path, line=line,
                             raw_snippet=f"{reg.source} {name}", source_start_line=start,
                             source_end_line=end,
                             meta={**meta, "handler": handler, "partial": bool(partial),
                                   "servlet_class": t.qualified}))
        return out

    def run(self) -> list[Route]:
        self.annotations()   # first: web.xml may map a servlet by its annotation name
        self.descriptors()
        self.code()
        self.bean_servlets()
        self.registration_classes()
        self.other_registrations()
        self.unlisted_changes()
        self.no_web_server()
        self.collisions()
        self.handled_elsewhere()
        self.unmapped()
        return self.routes()


def discover(model) -> list[Route]:
    cached = model.cache.get("routes_servlet")
    if cached is None:
        cached = model.cache["routes_servlet"] = _Discovery(model).run()
    return cached
