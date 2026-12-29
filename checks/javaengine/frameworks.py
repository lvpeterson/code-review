"""Framework detection per module, and the web frameworks whose routes the engine does not extract.

Modelled detection reads non-test dependencies, imports and qualified names in Java sources, web.xml
and the routes the extractors found (so no route is left without a framework). A test-scoped
dependency or test source does not count; client-only libraries are not a server framework.
Unmodelled detection is wider on purpose (also dependencies that may not apply, config files and
other JVM languages): when unsure, a note is better than silence."""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass

from core.fsutil import read_text_safe

from checks.javaengine import routes_jaxrs, routes_servlet, routes_spring, webxml
from checks.javaengine.project import _BUILD_OUT, _is_test_path

_ORDER = ("spring", "webflux", "jaxrs", "servlet")
_NOT_SERVER = {"client", "test", "tests", "testing", "testtools", "tck"}
_SOURCES = (".java", ".kt", ".scala", ".groovy", ".jsp", ".jspx")
# web-app shape, at any depth (a tree without a build file is one module): {name: pattern}
_SHAPES = {
    "src/main/webapp": re.compile(r"(?:^|/)src/main/webapp/"),
    "grails-app": re.compile(r"(?:^|/)grails-app/"),
    "WebContent": re.compile(r"(?:^|/)WebContent/(?:WEB-INF/|.*\.(?:jsp|jspx|html|htm)$)"),
}
# code that a servlet container calls at startup, directly or through Spring's base classes
_INITIALIZER = re.compile(r"(?<![\w$])(?:SpringBootServletInitializer|WebApplicationInitializer|"
                          r"ServletContainerInitializer|AbstractAnnotationConfigDispatcherServletInitializer|"
                          r"AbstractDispatcherServletInitializer|AbstractReactiveWebInitializer|"
                          r"AbstractSecurityWebApplicationInitializer|"
                          r"AbstractHttpSessionApplicationInitializer)(?![\w$])")
_CAMEL = "Apache Camel"
_CAMEL_HTTP = ("camel-servlet", "camel-platform-http", "camel-jetty", "camel-jetty9", "camel-undertow",
               "camel-netty-http", "camel-netty4-http", "camel-rest", "camel-restlet", "camel-cxf",
               "camel-cxf-rest", "camel-cxf-soap", "camel-knative-http", "camel-websocket",
               "camel-atmosphere-websocket", "camel-vertx-websocket", "camel-spark-rest", "camel-coap",
               "camel-grpc")
_CAMEL_BUILDER = re.compile(r"RouteBuilder(?![\w$])|org\.apache\.camel\.")
_CAMEL_REST = re.compile(r"(?<![\w.$])(?:this\s*\.\s*)?(?:rest|restConfiguration)\s*\(")
# endpoint schemes that listen for requests when a route consumes from them
_CAMEL_SCHEMES = (r"(?:jetty|servlet|platform-http|undertow|netty-http|netty4-http|cxfrs|cxf|rest|restlet|"
                  r"spark-rest|websocket|atmosphere-websocket|vertx-websocket|knative|coaps?(?:\+tcp)?|grpc):")
_CAMEL_FROM = re.compile(r"(?<![\w$])fromF?\s*\(\s*\"" + _CAMEL_SCHEMES)
_CAMEL_XML = re.compile(r"<(?:[\w-]+:)?(?:from\s[^>]*?(?<![\w-])uri\s*=\s*[\"']" + _CAMEL_SCHEMES
                        + r"|rest(?=[\s/>]))")
_CAMEL_YAML = re.compile(r"(?m)^[ \t-]*(?:from\s*:\s*(?:uri\s*:\s*)?|uri\s*:\s*)[\"']?" + _CAMEL_SCHEMES
                         + r"|^-[ \t]*rest\s*:")
_CAMEL_FILE = re.compile(r"camel|<(?:routes|rests|routeContext)[\s>]|(?m:^-[ \t]*(?:from|route|rest)\s*:)", re.I)
_OTHER_LANGUAGES = {".kt": "Kotlin", ".groovy": "Groovy", ".scala": "Scala"}
_WEB_ANNOTATION = re.compile(r"@(?:RestController|RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|"
                             r"PatchMapping|RepositoryRestResource|WebServlet|WebFilter|ApplicationPath)(?![\w$])")
_SCALA = re.compile(r"_\d+(?:\.\d+)*$")


@dataclass(frozen=True)
class Row:
    """`deps`: (group, artifacts). A group matches exactly, `g.*` also its subgroups; an artifact entry
    matches whole `-` separated tokens from the start, `=x` only exactly x, and None any artifact.
    `imports`: package or class prefixes; `ignore`: longer prefixes that do not count; `named`: prefixes
    whose package wildcard counts only when the class name also appears in the file."""
    name: str
    deps: tuple = ()
    imports: tuple = ()
    ignore: tuple = ()
    configs: tuple = ()
    named: tuple = ()


def _jaxrs_names() -> tuple:
    """Server-side JAX-RS only: clients use the same `core` types."""
    return tuple(f"{root}.ws.rs.{n}" for root in ("javax", "jakarta")
                 for n in ("Path", "ApplicationPath", "core.Application", "container.ContainerRequestFilter")
                 ) + ("org.glassfish.jersey.server.ResourceConfig", "com.sun.jersey.api.core.ResourceConfig")


def _servlet_names() -> tuple:
    return tuple(f"{root}.servlet.{n}" for root in ("javax", "jakarta")
                 for n in ("Servlet", "Filter", "GenericServlet", "http.HttpServlet", "http.HttpFilter",
                           "annotation.WebServlet", "annotation.WebFilter"))


_MODELLED = (
    Row("spring",
        deps=(("org.springframework", ("spring-webmvc",)),
              ("org.springframework.boot", ("=spring-boot-starter-web", "spring-boot-starter-webmvc",
                                            "spring-boot-starter-data-rest")),
              ("org.springframework.data", ("spring-data-rest-webmvc",))),
        imports=("org.springframework.web.bind.annotation", "org.springframework.web.servlet",
                 "org.springframework.data.rest")),
    Row("webflux",
        deps=(("org.springframework", ("spring-webflux",)),
              ("org.springframework.boot", ("spring-boot-starter-webflux",))),
        imports=("org.springframework.web.reactive",),
        ignore=("org.springframework.web.reactive.function.client",)),
    Row("jaxrs",
        deps=(("javax.ws.rs", None), ("jakarta.ws.rs", None), ("org.glassfish.jersey.*", None),
              ("com.sun.jersey.*", None), ("org.jboss.resteasy.*", None), ("dev.resteasy.*", None),
              ("io.quarkus", ("quarkus-rest", "quarkus-resteasy")),
              ("io.dropwizard", None), ("io.helidon.microprofile.*", None), ("io.helidon.jersey", None),
              ("io.openliberty.features", ("jaxrs", "restfulWS")),
              ("org.apache.cxf", ("cxf-rt-frontend-jaxrs",))),
        imports=_jaxrs_names(), named=("javax.ws.rs.core.Application", "jakarta.ws.rs.core.Application")),
    Row("servlet", imports=_servlet_names()),
)

_UNMODELLED = (
    Row("Micronaut",
        deps=(("io.micronaut.*", ("micronaut-http-server", "micronaut-runtime", "micronaut-router",
                                "micronaut-http", "micronaut-management", "micronaut-function",
                                "micronaut-parent")),),
        imports=("io.micronaut.http",), ignore=("io.micronaut.http.client",)),
    Row("Struts 1",
        deps=(("org.apache.struts", ("struts-core", "struts-taglib", "struts-extras")),
              ("struts", ("struts",))),
        imports=("org.apache.struts.action", "org.apache.struts.actions"), configs=("struts-config.xml",)),
    Row("Struts 2", deps=(("org.apache.struts", ("struts2",)),),
        imports=("org.apache.struts2", "com.opensymphony.xwork2"), configs=("struts.xml",)),
    Row("JSF",
        deps=(("javax.faces", None), ("jakarta.faces", None), ("org.apache.myfaces.core", None),
              ("com.sun.faces", None), ("org.glassfish", ("javax.faces", "jakarta.faces"))),
        imports=("javax.faces", "jakarta.faces"), configs=("faces-config.xml",)),
    Row("Vaadin", deps=(("com.vaadin.*", None),), imports=("com.vaadin",)),
    Row("Play",
        deps=tuple((g, ("=play", "=play-java", "=play-server", "=play-guice", "=play-netty-server",
                        "=play-akka-http-server", "=play-pekko-http-server"))
                   for g in ("com.typesafe.play", "org.playframework")),
        imports=("play.mvc", "play.routing"), configs=("conf/routes",)),
    Row("Vert.x Web",
        deps=(("io.vertx", ("vertx-web",)),
              ("io.quarkus", ("quarkus-reactive-routes", "quarkus-vertx-web"))),
        imports=("io.vertx.ext.web", "io.vertx.reactivex.ext.web", "io.vertx.rxjava.ext.web",
                 "io.vertx.rxjava3.ext.web", "io.vertx.mutiny.ext.web", "io.vertx.core.http.HttpServer",
                 "io.quarkus.vertx.web"),
        ignore=("io.vertx.ext.web.client", "io.vertx.reactivex.ext.web.client",
                "io.vertx.rxjava.ext.web.client", "io.vertx.rxjava3.ext.web.client",
                "io.vertx.mutiny.ext.web.client")),
    Row("Spark", deps=(("com.sparkjava", None),),
        imports=("spark.Spark", "spark.Service", "spark.Route", "spark.Request", "spark.Response",
                 "spark.Filter")),
    Row("Javalin", deps=(("io.javalin", None),), imports=("io.javalin",), ignore=("io.javalin.testtools",)),
    Row("Ktor", deps=(("io.ktor", ("ktor-server",)),), imports=("io.ktor.server",)),
    Row("Netty server", deps=(("io.netty", ("netty-all", "netty-codec-http", "netty-codec-http2")),),
        imports=("io.netty.bootstrap.ServerBootstrap", "io.netty.handler.codec.http",
                 "reactor.netty.http.server")),
    Row("Undertow server", deps=(("io.undertow", ("undertow-core",)),),
        imports=("io.undertow.Undertow", "io.undertow.server")),
    Row("gRPC", deps=(("io.grpc", None), ("net.devh", ("grpc-server", "grpc-spring-boot-starter")),
                      ("org.springframework.grpc", None)),
        imports=("io.grpc", "net.devh.boot.grpc.server")),
    Row("com.sun.net.httpserver", imports=("com.sun.net.httpserver",)),
    Row("Akka/Pekko HTTP", deps=(("com.typesafe.akka", ("akka-http",)), ("org.apache.pekko", ("pekko-http",))),
        imports=("akka.http", "org.apache.pekko.http")),
    Row("Helidon SE", deps=(("io.helidon.webserver.*", None),), imports=("io.helidon.webserver",)),
    Row("JAX-WS", deps=(("org.apache.cxf", ("cxf-rt-frontend-jaxws",)), ("com.sun.xml.ws", None)),
        imports=("javax.jws", "jakarta.jws")),
    Row("WebSocket endpoint", imports=("javax.websocket.server", "jakarta.websocket.server")),
    Row("Wicket", deps=(("org.apache.wicket", None),), imports=("org.apache.wicket",)),
    Row("Tapestry", deps=(("org.apache.tapestry", None),), imports=("org.apache.tapestry5",)),
    Row("GWT RPC", imports=("com.google.gwt.user.server.rpc",)),
    Row("Grails", deps=(("org.grails.*", None), ("org.apache.grails.*", None)),
        imports=("org.grails", "grails.artefact", "grails.boot", "grails.converters", "grails.rest")),
    Row("Embedded Jetty", imports=("org.eclipse.jetty.server",)),
    Row("Embedded Tomcat", imports=("org.apache.catalina.startup.Tomcat",)),
    Row(_CAMEL,     # also the REST DSL, see _scan
        deps=(("org.apache.camel", _CAMEL_HTTP), ("org.apache.camel.springboot", _CAMEL_HTTP),
              ("org.apache.camel.quarkus",
               tuple(a.replace("camel-", "camel-quarkus-") for a in _CAMEL_HTTP)))),
    Row("http4k", deps=(("org.http4k", None),), imports=("org.http4k",), ignore=("org.http4k.client",)),
)


# -- dependencies ------------------------------------------------------------

def _dep_matches(row: Row, group: str, artifact: str) -> bool:
    artifact = _SCALA.sub("", artifact)
    tokens = artifact.split("-")
    if _NOT_SERVER & set(tokens):
        return False
    for want_group, artifacts in row.deps:
        base = want_group.removesuffix(".*")
        if group != base and not (base != want_group and group.startswith(base + ".")):
            continue
        if artifacts is None:
            return True
        for a in artifacts:
            if artifact == a.lstrip("=") or (not a.startswith("=") and artifact.startswith(a + "-")):
                return True
    return False


def _declared(mod, uncertain: bool) -> list[tuple[str, str]]:
    """(group, artifact) the module may run with; `uncertain` adds those that may not apply."""
    deps = list(mod.effective_dependencies)
    if uncertain:
        deps += mod.uncertain_dependencies
    out = [(d[0], d[1]) for d in deps]
    if uncertain and mod.external_parent:
        group, _, artifact = mod.external_parent.partition(":")
        out.append((group, artifact))
    return out


def _dep_line(model, mod, artifact: str) -> tuple[str, int] | None:
    """The build-file line naming `artifact`: the module's own file, then parents, then any."""
    builds = sorted(rel for rel in model.all_files
                    if posixpath.basename(rel) in ("pom.xml", "build.gradle", "build.gradle.kts")
                    or rel.endswith((".gradle", ".gradle.kts", ".versions.toml")))
    parts = mod.dir.split("/") if mod.dir else []
    above = ["/".join(parts[:n]) for n in range(len(parts), -1, -1)]
    order = [mod.build_file] if mod.build_file else []
    order += [r for d in above for r in builds if posixpath.dirname(r) == d]
    order += builds
    pattern = re.compile(rf"(?<![\w.\-]){re.escape(artifact)}(?![\w\-]|\.\w)")
    for rel in dict.fromkeys(order):
        text = _blank(read_text_safe(model.root / rel), _XML_COMMENT if rel.endswith(".xml") else _CODE_HIDDEN,
                      keep_strings=True)
        found = pattern.search(text)
        if found:
            return rel, text.count("\n", 0, found.start()) + 1
    return None


# -- source text -------------------------------------------------------------

_XML_COMMENT = re.compile(r"<!--.*?-->", re.S)
_CODE_HIDDEN = re.compile(r'//[^\n]*|/\*.*?\*/|"""(?:\\.|[^\\])*?"""|"(?:\\.|[^"\\\n])*"'
                          r"|'(?:\\.|[^'\\\n])*'", re.S)


def _blank(text: str, hidden: re.Pattern, keep_strings: bool = False) -> str:
    """`text` with comments (and string literals) removed, line numbers kept."""
    def cut(m):
        if keep_strings and m[0][0] in "\"'":
            return m[0]
        return "\n" * m[0].count("\n")

    return hidden.sub(cut, text)


class _Prefixes:
    def __init__(self, rows: tuple) -> None:
        self.rows = rows
        self.owner = {p: r for r in rows for p in r.imports}
        ordered = sorted(self.owner, key=len, reverse=True)
        self.pattern = re.compile(r"(?<![\w.$])(?:" + "|".join(map(re.escape, ordered)) + r")(?![\w$])")
        self.wildcard = re.compile(r"\bimport\s+(?:static\s+)?([\w.]+)\.\*")

    def find(self, text: str) -> dict[str, int]:
        """{row name: first line that names one of its prefixes}."""
        out: dict[str, int] = {}

        def add(row: Row, at: int) -> None:
            line = text.count("\n", 0, at) + 1
            if line < out.get(row.name, line + 1):
                out[row.name] = line

        for m in self.pattern.finditer(text):
            row = self.owner[m[0]]
            if not any(text.startswith(x, m.start()) for x in row.ignore):
                add(row, m.start())
        for m in self.wildcard.finditer(text):
            for prefix, row in self.owner.items():
                package, _, name = prefix.rpartition(".")
                if (package == m[1] and name[:1].isupper()
                        and (prefix not in row.named or re.search(rf"\b{name}\b", text))):
                    add(row, m.start())
        return out


_MODELLED_PREFIXES = _Prefixes(_MODELLED)
_UNMODELLED_PREFIXES = _Prefixes(_UNMODELLED)


def _inside(model, rel: str) -> str:
    module = model.module_of(rel).dir
    return rel[len(module) + 1:] if module else rel


def _production(model, rel: str) -> bool:
    inside = _inside(model, rel)
    return not (_is_test_path(inside) or ("/" in inside and inside.split("/", 1)[0] in _BUILD_OUT))


def java_sources(model) -> list[str]:
    """Non-test Java files, also when the grammar is unavailable and none were lowered."""
    if not model.unavailable:
        return sorted(f.path for f in model.files)
    return sorted(r for r in model.all_files if r.endswith(".java") and _production(model, r))


def _scan(model) -> dict:
    """{module dir: (modelled {name: (file, line)}, unmodelled {name: (file, line)})} from sources,
    descriptors and config files."""
    cached = model.cache.get("framework_scan")
    if cached is not None:
        return cached
    out: dict = {m.dir: ({}, {}) for m in model.modules}
    initializers = model.cache["framework_initializers"] = {}

    def add(rel: str, text: str, modelled: bool, unmodelled: bool = True) -> None:
        found = out.setdefault(model.module_of(rel).dir, ({}, {}))
        for use, prefixes, into in ((modelled, _MODELLED_PREFIXES, found[0]),
                                    (unmodelled, _UNMODELLED_PREFIXES, found[1])):
            if use:
                for name, line in prefixes.find(text).items():
                    into.setdefault(name, (rel, line))
        if not unmodelled:
            return
        code = _blank(text, _CODE_HIDDEN)       # a second pass is a no-op for already blanked text
        start = _INITIALIZER.search(code)
        if start:
            initializers.setdefault(model.module_of(rel).dir, (rel, code.count("\n", 0, start.start()) + 1))
        rest = _CAMEL_REST.search(code) if _CAMEL_BUILDER.search(code) else None
        if rest:
            found[1].setdefault(_CAMEL, (rel, code.count("\n", 0, rest.start()) + 1))

    def camel(rel: str, text: str, pattern: re.Pattern) -> None:
        hit = pattern.search(text)
        if hit:
            found = out.setdefault(model.module_of(rel).dir, ({}, {}))[1]
            found.setdefault(_CAMEL, (rel, text.count("\n", 0, hit.start()) + 1))

    java = java_sources(model)
    for rel in java:
        text = read_text_safe(model.root / rel)
        add(rel, _blank(text, _CODE_HIDDEN), True)
        kept = _blank(text, _CODE_HIDDEN, keep_strings=True)
        if _CAMEL_BUILDER.search(kept):
            camel(rel, kept, _CAMEL_FROM)
    camel_modules = {m.dir for m in model.modules
                     if any(g.startswith("org.apache.camel") for g, _ in _declared(m, uncertain=True))}
    for rel in sorted(model.all_files):
        suffix = posixpath.splitext(rel)[1]
        if suffix not in (".xml", ".yaml", ".yml") or posixpath.basename(rel) == "pom.xml" \
                or not _production(model, rel):
            continue
        text = read_text_safe(model.root / rel)
        if model.module_of(rel).dir not in camel_modules and not _CAMEL_FILE.search(text):
            continue
        if suffix == ".xml":
            if "camel" in text.lower() or re.search(r"<(?:routes|rests|routeContext)[\s>]", text):
                camel(rel, _blank(text, _XML_COMMENT), _CAMEL_XML)
        else:
            camel(rel, text, _CAMEL_YAML)
    foreign = model.cache["framework_foreign"] = {}
    for rel in sorted(model.all_files):
        suffix = posixpath.splitext(rel)[1]
        if suffix not in _OTHER_LANGUAGES or not _production(model, rel):
            continue
        text = _blank(read_text_safe(model.root / rel), _CODE_HIDDEN)
        add(rel, text, False)
        lines = list(_MODELLED_PREFIXES.find(text).values())
        annotation = _WEB_ANNOTATION.search(text)
        if annotation:
            lines.append(text.count("\n", 0, annotation.start()) + 1)
        if lines:
            foreign.setdefault(model.module_of(rel).dir, []).append((rel, min(lines), _OTHER_LANGUAGES[suffix]))
    descriptors = webxml.load(model)
    for w in descriptors:
        add(w.path, _blank(read_text_safe(model.root / w.path), _XML_COMMENT), False)
    for rel in sorted(model.all_files):
        for row in _UNMODELLED:
            if any(rel == c or rel.endswith("/" + c) for c in row.configs) and _production(model, rel):
                out.setdefault(model.module_of(rel).dir, ({}, {}))[1].setdefault(row.name, (rel, 1))
    for rel in sorted(model.all_files):     # Grails controllers need no import
        if _inside(model, rel).startswith("grails-app/") and _production(model, rel):
            out.setdefault(model.module_of(rel).dir, ({}, {}))[1].setdefault("Grails", (rel, 1))
    for w in descriptors:
        out.setdefault(w.module, ({}, {}))[0].setdefault("servlet", (w.path, 1))
    model.cache["framework_scan"] = out
    return out


def _routes(model) -> dict:
    """{module dir: framework names of the routes the extractors found there}."""
    cached = model.cache.get("framework_routes")
    if cached is None:
        cached = model.cache["framework_routes"] = {}
        for route in (routes_spring.discover(model) + routes_spring.discover_functional(model)
                      + routes_jaxrs.discover(model) + routes_servlet.discover(model)):
            kind = route.meta.get("kind")
            name = "spring" if kind == "springdata" else kind
            cached.setdefault(model.module_of(route.file).dir, set()).add(name)
    return cached


# -- public ------------------------------------------------------------------

def detect_module(model, module_dir: str) -> list[str]:
    """The modelled frameworks of one module, in the order spring, webflux, jaxrs, servlet."""
    found = set(_scan(model).get(module_dir, ({}, {}))[0]) | _routes(model).get(module_dir, set())
    for mod in model.modules:
        if mod.dir == module_dir:
            declared = _declared(mod, uncertain=False)
            found |= {row.name for row in _MODELLED if any(_dep_matches(row, *d) for d in declared)}
    return [name for name in _ORDER if name in found]


def detect(model) -> list[str]:
    """Frameworks of the whole tree; `java` when none is modelled, `deps` last when there is a build."""
    found: set[str] = set()
    for mod in model.modules:
        found.update(detect_module(model, mod.dir))
    out = [name for name in _ORDER if name in found]
    build = any(m.build_file for m in model.modules)
    if not out and (build or java_sources(model)):
        out = ["java"]
    if build or any(rel.endswith(".jar") for rel in model.all_files):
        out.append("deps")
    return out


def _files_of(model, module_dir: str) -> list[str]:
    """The module's production files, sorted."""
    cached = model.cache.get("framework_files")
    if cached is None:
        cached = model.cache["framework_files"] = {}
        for rel in sorted(model.all_files):
            if _production(model, rel):
                cached.setdefault(model.module_of(rel).dir, []).append(rel)
    return cached.get(module_dir, [])


def web_signs(model, mod) -> tuple[list[str], tuple[str, int] | None]:
    """(what marks `mod` as a web module, where to anchor that): detected frameworks, then web-app
    shape. ([], None) for a module without sources or webapp files, such as an aggregator."""
    mine = _files_of(model, mod.dir)
    webxmls = [r for r in mine if posixpath.basename(r) == "web.xml"]
    shaped = [r for r in mine if any(p.search(_inside(model, r)) for p in _SHAPES.values())]
    sources = [r for r in mine if r.endswith(_SOURCES)]
    if not (sources or webxmls or shaped or mod.packaging == "war"):
        return [], None
    declared = _declared(mod, uncertain=True)
    matched = {row.name: a for row in _MODELLED for g, a in declared if _dep_matches(row, g, a)}
    found = set(detect_module(model, mod.dir)) | set(matched)
    what = [name for name in _ORDER if name in found]
    if mod.packaging == "war" or mod.packaging_uncertain:
        what.append("war packaging")
    what += [name for name, p in _SHAPES.items() if any(p.search(_inside(model, r)) for r in shaped)]
    if webxmls:
        what.append("web.xml")
    _scan(model)
    initializer = model.cache["framework_initializers"].get(mod.dir)
    if initializer:
        what.append("servlet initializer")
    anchors = [_dep_line(model, mod, a) for a in matched.values()]
    anchors += _scan(model).get(mod.dir, ({}, {}))[0].values()
    anchors.append(initializer)
    anchors += [(r, 1) for r in webxmls + shaped]
    anchors += [(r, 1) for r in [mod.build_file] + sources if r]
    return what, next((a for a in anchors if a), None)


def other_language_web(model, module_dir: str) -> list[tuple[str, int, str]]:
    """(file, line, language) for each non-Java production file naming a modelled web API: not analysed."""
    _scan(model)
    return model.cache["framework_foreign"].get(module_dir, [])


def unmodelled(model, module_dir: str) -> list[tuple[str, str, int]]:
    """(framework, file, line) for each web framework of the module whose routes are not extracted."""
    sources = _scan(model).get(module_dir, ({}, {}))[1]
    mod = next((m for m in model.modules if m.dir == module_dir), None)
    declared = _declared(mod, uncertain=True) if mod else []
    out = []
    for row in _UNMODELLED:
        artifact = next((a for g, a in declared if _dep_matches(row, g, a)), None)
        at = None
        if artifact is not None:
            at = _dep_line(model, mod, artifact) or sources.get(row.name) or (mod.build_file or module_dir, 1)
        at = at or sources.get(row.name)
        if at:
            out.append((row.name, at[0], at[1]))
    return out
