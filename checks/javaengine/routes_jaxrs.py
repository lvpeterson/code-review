"""JAX-RS routes: `@Path` resources, verb annotations, sub-resource locators, application paths.

A path is certain only for literal `@Path` values under a prefix that can be read: one literal
`@ApplicationPath`, one configured path, or a plain deployment with none. Everything else is still
listed, with `path_unresolved` (and `<unresolved>` when not even the text of the path is known)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from core.fsutil import read_text_safe
from core.models import Route
from core.paths import join_path_segments

from checks.javaengine import units, webxml
from checks.javaengine.ir import Method, TypeDecl, iter_types, overlaps

UNRESOLVED = "<unresolved>"
_PACKAGES = ("javax.ws.rs", "jakarta.ws.rs")
_PREFIXES = tuple(p + "." for p in _PACKAGES)
_VERBS = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
_FALLBACK = ["GET", "POST", "PUT", "DELETE", "PATCH"]
_PARAMS = {"QueryParam", "FormParam", "HeaderParam", "CookieParam", "MatrixParam", "RestQuery",
           "RestForm", "RestHeader", "RestCookie", "RestMatrix"}
_PATH_PARAMS = {"PathParam", "RestPath"}
# annotations whose presence on a method or its parameters stops JAX-RS annotation inheritance
_JAXRS = {"Path", "Produces", "Consumes", "PathParam", "QueryParam", "FormParam", "HeaderParam",
          "CookieParam", "MatrixParam", "BeanParam", "DefaultValue", "Context", "Encoded", "Suspended"}
_INJECTED_TYPES = {"UriInfo", "HttpHeaders", "Request", "SecurityContext", "HttpServletRequest",
                   "HttpServletResponse", "ServletContext", "ServletConfig", "AsyncResponse", "Sse",
                   "SseEventSink", "ResourceContext", "Providers", "Application", "Configuration",
                   "HttpServerRequest", "HttpServerResponse", "RoutingContext", "SecurityIdentity",
                   "JsonWebToken", "Principal"}
_SECURITY = {"RolesAllowed", "PermitAll", "DenyAll", "Authenticated", "PermissionsAllowed",
             "Secured", "PreAuthorize", "RolesRequired", "ScopesAllowed"}
_CLIENTS = {"RegisterRestClient", "FeignClient"}
_OUTSIDE = "endpoint declared in a type outside the scan"
_DIFFERS = "security annotations differ across an override"
_CLASS_DIFFERS = "class-level security differs between the resource class and the declaring class"
_CLASS_DENY = "class-level @DenyAll is not applied by every runtime"
_NO_CONCRETE = "no concrete implementation in the scan"
_UNREAD_SUB = "sub-resource type the scan cannot read"
_JAXRS_IMPORTS = (*_PREFIXES, "org.jboss.resteasy.reactive.")
_SPEC = ("java.", "javax.", "jakarta.")   # the JDK and the specification APIs declare no endpoint
_FRAMEWORK = ("jakarta.", "javax.", "java.security.", "io.vertx.", "io.quarkus.", "org.jboss.",
              "org.eclipse.microprofile.", "org.glassfish.", "com.sun.")
_PRIMITIVES = {"boolean", "byte", "char", "short", "int", "long", "float", "double"}
# supertype names that need no import
_JAVA_LANG = {"Object", "Record", "Enum", "Cloneable", "Comparable", "AutoCloseable", "Runnable",
              "Iterable", "CharSequence", "Thread", "Throwable", "Exception", "RuntimeException", "Error"}
# the same for names an on-demand JDK or JAX-RS import brings in
_WILDCARD_API = {"Serializable", "Externalizable", "Closeable", "Comparator", "Callable", "Function",
                 "Supplier", "Consumer", "Predicate", "Iterator", "ArrayList", "HashMap", "HashSet",
                 "LinkedHashMap", "AbstractMap", "AbstractList", "AbstractSet", "Application",
                 "ExceptionMapper", "MessageBodyReader", "MessageBodyWriter", "ContextResolver",
                 "ParamConverter", "ParamConverterProvider", "ContainerRequestFilter",
                 "ContainerResponseFilter", "ClientRequestFilter", "ClientResponseFilter",
                 "ReaderInterceptor", "WriterInterceptor", "DynamicFeature", "Feature",
                 "StreamingOutput", "WebApplicationException"}
_SPRING = {"Controller", "RestController"}
_JERSEY_CONFIGS = {"ResourceConfig", "DefaultResourceConfig", "PackagesResourceConfig"}
_DISPATCHERS = {
    "org.glassfish.jersey.servlet.ServletContainer",
    "com.sun.jersey.spi.container.servlet.ServletContainer",
    "com.sun.jersey.spi.spring.container.servlet.SpringServlet",
    "org.jboss.resteasy.plugins.server.servlet.HttpServletDispatcher",
    "org.jboss.resteasy.plugins.server.servlet.HttpServlet30Dispatcher",
    "org.apache.cxf.jaxrs.servlet.CXFNonSpringJaxrsServlet",
    "org.apache.cxf.transport.servlet.CXFServlet",
}
# code that serves JAX-RS somewhere the annotations do not say
_CODE_DEPLOYMENT = re.compile(
    r"\b(ServletContainer|HttpServletDispatcher|setUrlPattern|createHttpServer|GrizzlyWebContainerFactory|"
    r"JettyHttpContainerFactory|JdkHttpServerFactory|NettyHttpContainerProvider|JAXRSServerFactoryBean|"
    r"UndertowJaxrsServer|SeBootstrap|ResteasyDeployment|CXFNonSpringJaxrsServlet)\b")
_CONFIG_KEYS = ("quarkus.rest.path", "quarkus.resteasy.path", "quarkus.resteasy-reactive.path")
_MEDIA = {"TEXT_HTML": "text/html", "TEXT_PLAIN": "text/plain", "TEXT_XML": "text/xml",
          "APPLICATION_XML": "application/xml", "APPLICATION_JSON": "application/json",
          "APPLICATION_FORM_URLENCODED": "application/x-www-form-urlencoded",
          "MULTIPART_FORM_DATA": "multipart/form-data",
          "APPLICATION_OCTET_STREAM": "application/octet-stream"}
_XML = re.compile(r"xml", re.IGNORECASE)
_WRAPPERS = {"CompletionStage", "CompletableFuture", "Uni", "Class"}
_LITERAL_CALLS = {"add", "addAll", "of", "asList", "singleton", "singletonList", "emptySet",
                  "unmodifiableSet"}
_REGISTERS = {"register", "registerClasses", "registerInstances"}
_MAX_DEPTH = 6
_MAX_PER_RESOURCE = 500


def _jaxrs_artifact(group: str, artifact: str) -> bool:
    """A dependency that brings JAX-RS."""
    return (group in ("jakarta.ws.rs", "javax.ws.rs", "io.dropwizard")
            or group.startswith(("org.glassfish.jersey", "com.sun.jersey", "org.jboss.resteasy",
                                 "io.helidon.microprofile"))
            or any(x in artifact for x in ("jaxrs", "jax-rs", "jersey", "resteasy"))
            or group == "io.quarkus" and artifact.startswith("quarkus-rest")
            or artifact in ("javaee-api", "javaee-web-api", "jakarta.jakartaee-api",
                            "jakarta.jakartaee-web-api", "microprofile"))


def discover(model) -> list[Route]:
    cached = model.cache.get("routes_jaxrs")
    if cached is None:
        cached = model.cache["routes_jaxrs"] = _Discovery(model).run()
    return cached


def is_resource(model, f, t: TypeDecl) -> bool:
    """A concrete class with a JAX-RS `@Path`, its own or inherited."""
    return _Discovery(model).is_resource(t)


def _short(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def _simple(name: str | None) -> str:
    return _short((name or "").split("<", 1)[0].replace("[]", "").replace("...", "").strip())


def _bare(e):
    """A lowered expression without its line numbers."""
    if isinstance(e, dict):
        return {k: _bare(v) for k, v in sorted(e.items()) if k not in ("ln", "line")}
    if isinstance(e, list):
        return [_bare(v) for v in e]
    return e


def _walk(n, skip=()):
    """Every lowered node under `n`, in source order, without recursion."""
    stack = [n]
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            if n.get("k") in skip:
                continue
            yield n
            stack.extend(reversed([v for v in n.values() if isinstance(v, (dict, list))]))
        elif isinstance(n, list):
            stack.extend(reversed(n))


def _template(value: str) -> tuple[str, bool]:
    """`{id: [0-9]+}` -> `{id}`; False when the braces do not balance."""
    out, i = [], 0
    while i < len(value):
        if value[i] != "{":
            if value[i] == "}":
                return value, False
            out.append(value[i])
            i += 1
            continue
        depth, j = 0, i
        while j < len(value):
            depth += (value[j] == "{") - (value[j] == "}")
            if depth == 0:
                break
            j += 1
        if depth:
            return value, False
        out.append("{" + value[i + 1:j].split(":", 1)[0].strip() + "}")
        i = j + 1
    return "".join(out), True


@dataclass
class _Decl:
    owner: TypeDecl
    method: object
    index: int


@dataclass
class _Res:
    """One effective method of a class: what runs and what supplies its JAX-RS annotations."""
    impl: _Decl
    supplier: _Decl
    uncertain: bool = False


@dataclass(frozen=True)
class _Prefix:
    context: str | None          # None: cannot be read
    app: str | None
    unresolved: bool = False


@dataclass
class _Sub:
    """What a route inherits from the resource class and the locators above it."""
    segments: list = field(default_factory=list)   # literal `@Path` values, None when unreadable
    locators: list = field(default_factory=list)
    unresolved: bool = False
    partial: bool = False
    chain: tuple = ()      # each locator's parameter types and line: overloads are distinct


class _Discovery:
    def __init__(self, model) -> None:
        self.model = model
        self.index = model.index
        self.types = [t for f in model.files for t in iter_types(f)]
        self._apps: dict[str, list[TypeDecl]] = {}
        self._jaxrs_modules: dict[str, bool] = {}
        self._code: dict[str, str] = {}
        self._prefixes: dict[tuple, list[_Prefix]] = {}
        self.other_language = bool(model.counts.get("kotlin") or model.counts.get("groovy")
                                   or model.counts.get("scala"))

    def note(self, text: str) -> None:
        if text not in self.model.notes:
            self.model.notes.append(text)

    # -- annotations -------------------------------------------------------

    def jaxrs(self, a, f) -> str | None:
        """The simple name of `a` when it is (or may be) the JAX-RS annotation of that name."""
        name = a.name
        if "." in name:
            pkg, _, simple = name.rpartition(".")
            return simple if pkg in _PACKAGES else None
        hit = self.index.resolve_type(name, f)
        if hit is not None:
            return name if hit.qualified.startswith(_PREFIXES) else None
        for imp in f.imports:
            if not imp.endswith(".*") and _short(imp) == name:
                return name if imp.rpartition(".")[0] in _PACKAGES else None
        return name

    def ann(self, annotations, f, name: str):
        return next((a for a in annotations if _short(a.name) == name and self.jaxrs(a, f)), None)

    def names(self, annotations, f) -> set[str]:
        out: set[str] = set()
        for a in annotations:
            out |= {_short(n) for n in self.index.annotation_names(a, f)}
        return out

    def type_names(self, t: TypeDecl) -> set[str]:
        return self.names(t.annotations, self.index.file_of(t))

    def verb(self, a, f) -> tuple[str | None, bool] | None:
        """(verb, False), (None, True) for one that cannot be read, or None for no verb annotation."""
        name = _short(a.name)
        hit = self.index.resolve_type(a.name, f)
        if hit is not None and hit.kind == "annotation" and not hit.qualified.startswith(_PREFIXES):
            hf = self.index.file_of(hit)
            meta = self.ann(hit.annotations, hf, "HttpMethod")
            if meta is None:
                return None
            vals = self.index.string_values(meta.args.get("value") or {}, hf, hit)
            if vals and len(vals) == 1:
                return vals[0], False
            return None, True
        if a.args:
            return None
        if name in _VERBS:  # verbs of the same name from a library (Dropwizard PATCH) included
            return name, False
        if hit is None and len(name) >= 3 and name.isalpha() and name.isupper():
            return None, True  # a verb annotation from a library
        return None

    def verbs(self, d: _Decl) -> tuple[list[str], bool]:
        f = self.index.file_of(d.owner)
        found = [v for a in d.method.annotations if (v := self.verb(a, f)) is not None]
        if not found:
            return [], False
        if any(unknown for _, unknown in found):
            return list(_FALLBACK), True
        got = list(dict.fromkeys(v for v, _ in found))
        return sorted(got, key=lambda v: (_VERBS.index(v) if v in _VERBS else len(_VERBS), v)), False

    def annotated(self, d: _Decl) -> bool:
        """The declaration carries a JAX-RS annotation, so it inherits none."""
        f = self.index.file_of(d.owner)
        # an all-caps annotation of a library may be no verb at all: it does not cancel inheritance
        if any(v is not None and (v[0] is not None or self.index.resolve_type(a.name, f) is not None)
               for a in d.method.annotations for v in [self.verb(a, f)]):
            return True
        every = list(d.method.annotations) + [a for p in d.method.params for a in p.annotations]
        return any(self.jaxrs(a, f) is not None and _short(a.name) in _JAXRS
                   or _short(a.name).startswith("Rest") and _short(a.name) in _PARAMS | _PATH_PARAMS
                   for a in every)

    def path_value(self, a, owner: TypeDecl, m=None) -> str | None:
        e = a.args.get("value")
        if e is None:
            return None
        vals = self.index.string_values(e, self.index.file_of(owner), owner, m)
        if vals is None or len(vals) != 1 or "${" in vals[0]:
            return None
        return vals[0]

    # -- hierarchy ---------------------------------------------------------

    def client(self, t: TypeDecl) -> bool:
        return t.kind == "interface" and bool(_CLIENTS & self.type_names(t))

    def chain(self, t: TypeDecl) -> tuple[list[TypeDecl], list[TypeDecl], list[str]]:
        """(the class and its superclasses, the interfaces, supertype names not in the scan)."""
        classes = [t] if t.kind != "interface" else []
        external: list[str] = []
        while classes and classes[-1].extends:
            cur = classes[-1]
            up = self.index.resolve_type(cur.extends[0], self.index.file_of(cur))
            if up is None:
                external.append(cur.extends[0])
                break
            if up in classes:
                break
            classes.append(up)
        interfaces = [t] if t.kind == "interface" else []
        queue = list(classes or interfaces)
        for cur in queue:
            cf = self.index.file_of(cur)
            for n in [*cur.implements, *(cur.extends if cur.kind == "interface" else [])]:
                up = self.index.resolve_type(n, cf)
                if up is None:
                    external.append(n)
                elif up not in interfaces and up.kind == "interface":
                    interfaces.append(up)
                    queue.append(up)
        for x in interfaces:
            if self.client(x):
                self.note(f"{x.file}:{x.line}: {x.name} is a REST client interface; "
                          "its annotations are not read for implementing classes")
        return classes, [x for x in interfaces if not self.client(x)], external

    def class_paths(self, t: TypeDecl) -> list[tuple[str | None, TypeDecl, bool]]:
        """(literal path or None, supplying type, uncertain) of the `@Path` that applies to `t`."""
        classes, interfaces, _ = self.chain(t)
        hits = []
        for x in classes + interfaces:
            a = self.ann(x.annotations, self.index.file_of(x), "Path")
            if a is None:
                continue
            hits.append((self.path_value(a, x), x))
            if x.kind != "interface":
                break
        if not hits:
            return []
        owner = hits[0][1]
        if owner is t:
            return [(*hits[0], False)]
        f = self.index.file_of(t)
        uncertain = any(self.jaxrs(a, f) is not None and _short(a.name) in _JAXRS for a in t.annotations)
        servers = [s for s in [owner, *self.index.implementations(owner)]
                   if s.kind == "class" and "abstract" not in s.modifiers]
        uncertain = uncertain or len(servers) > 1 or len({h[0] for h in hits}) > 1
        return list({value: (value, x, uncertain) for value, x in hits}.values())

    def spring(self, t: TypeDecl) -> bool:
        return any(_SPRING & self.type_names(x) for x in [t, *self.index.supertypes(t)])

    def is_resource(self, t: TypeDecl) -> bool:
        return (t.kind in ("class", "record") and "abstract" not in t.modifiers
                and not self.spring(t) and bool(self.class_paths(t)))

    def type_variable(self, name: str, d: _Decl) -> bool:
        base = _simple(name)
        if self.index.resolve_type(name, self.index.file_of(d.owner)) is not None:
            return False
        if base.isupper() and len(base) <= 2:
            return True
        text = read_text_safe(self.model.root / d.owner.file)
        return bool(re.search(r"<[^(){};]*\b" + re.escape(base) + r"\b[^(){};]*>\s*(extends|implements|\{)",
                              text))

    def may_override(self, a: _Decl, b: _Decl) -> bool:
        """`a` may be the same method as `b` at run time: equal parameter types, or a type variable."""
        x, y = a.method, b.method
        if x.name != y.name or len(x.params) != len(y.params):
            return False
        for p, q in zip(x.params, y.params):
            if _simple(p.type) == _simple(q.type) and p.type.count("[]") == q.type.count("[]"):
                hits = [self.index.resolve_type(p.type, self.index.file_of(a.owner)),
                        self.index.resolve_type(q.type, self.index.file_of(b.owner))]
                if None in hits or hits[0] is hits[1]:
                    continue
                return False
            if {p.type, q.type} & _PRIMITIVES \
                    or not (self.type_variable(p.type, a) or self.type_variable(q.type, b)):
                return False
        return True

    def same_method(self, a: _Decl, b: _Decl) -> bool:
        """`a`, the nearer declaration, overrides `b`. A type variable counts only with `@Override`:
        else it may be an overload, which must not take or hide the other's annotations."""
        if not self.may_override(a, b):
            return False
        return any(_short(n.name) == "Override" for n in a.method.annotations) or all(
            _simple(p.type) == _simple(q.type) and p.type.count("[]") == q.type.count("[]")
            for p, q in zip(a.method.params, b.method.params))

    def declared(self, t: TypeDecl):
        """Every method of `t` and its supertypes that can override or be overridden."""
        classes, interfaces, _ = self.chain(t)
        for owner in classes + interfaces:
            for i, m in enumerate(owner.methods):
                if not (m.is_constructor or m.synthetic or m.name.startswith("lambda$")
                        or {"static", "private"} & m.modifiers):
                    yield _Decl(owner, m, i)

    def methods(self, t: TypeDecl) -> list[_Res]:
        """The resource methods and locators of `t`."""
        groups: list[list[_Decl]] = []
        ambiguous: set[int] = set()
        for d in self.declared(t):
            hits = [g for g in groups if not any(x.owner is d.owner for x in g)
                    and self.same_method(g[0], d)]
            if not hits:
                groups.append([d])
                continue
            if len(hits) > 1:
                ambiguous.update(id(g) for g in hits)
            for g in hits:
                g.append(d)
        out: list[_Res] = []
        for g in groups:
            impl = next((d for d in g if d.method.body is not None), g[0])
            sources = [d for d in g if self.annotated(d)] or [d for d in g if self.verbs(d)[0]]
            if not sources:
                continue
            first = sources[0]
            chosen = [first]
            if first.owner.kind == "interface":  # interfaces have no order between them
                for d in sources[1:]:
                    if d.owner.kind == "interface" and self.says(d) != self.says(first) \
                            and first.owner not in self.index.supertypes(d.owner) \
                            and d.owner not in self.index.supertypes(first.owner):
                        chosen.append(d)
            doubt = len(chosen) > 1 or id(g) in ambiguous
            if self.only_parameters(first):  # lenient runtimes still inherit the verb and path
                also = next((d for d in sources[1:] if not self.only_parameters(d)), None)
                if also is not None:
                    chosen, doubt = [also], True
            out += [_Res(impl, d, doubt) for d in chosen]
        return out

    def only_parameters(self, d: _Decl) -> bool:
        """JAX-RS annotations on the parameters and none on the method itself."""
        f = self.index.file_of(d.owner)
        return not any(self.verb(a, f) is not None or _short(a.name) in ("Path", "Produces", "Consumes")
                       for a in d.method.annotations)

    def says(self, d: _Decl) -> tuple:
        """The route a declaration's annotations describe."""
        a = self.ann(d.method.annotations, self.index.file_of(d.owner), "Path")
        return (tuple(self.verbs(d)[0]), a is None, a and self.path_value(a, d.owner))

    # -- applications and prefixes -----------------------------------------

    def dirs(self, unit: str) -> set[str]:
        by_dir = units.modules_by_dir(self.model)
        if unit not in by_dir:
            return set(by_dir)
        return set(units.reach(self.model, unit).paths)

    def artifacts(self, unit: str) -> set[tuple[str, str]]:
        """(group, artifact) of every dependency in the unit."""
        by_dir = units.modules_by_dir(self.model)
        dirs = self.dirs(unit)
        return {(d[0], d[1]) for m in self.model.modules if m.dir in dirs and m.dir in by_dir
                for d in m.effective_dependencies}

    def is_application(self, t: TypeDecl) -> bool:
        if t.kind != "class" or "abstract" in t.modifiers:
            return False
        if self.ann(t.annotations, self.index.file_of(t), "ApplicationPath"):
            return True
        top = self.chain(t)[0][-1]
        if not top.extends:
            return False
        f = self.index.file_of(top)
        if self.index.resolve_type(top.extends[0], f) is not None:
            return False
        name = top.extends[0].split("<", 1)[0]
        if _short(name) in _JERSEY_CONFIGS:
            return True
        if _short(name) != "Application":
            return False
        if "." in name:
            return name.startswith(_PREFIXES)
        single = [i for i in f.imports if _short(i) == "Application"]
        if single:
            return single[0].startswith(_PREFIXES)
        return any(i.startswith(_PACKAGES) for i in f.imports)

    def apps(self, unit: str) -> list[TypeDecl]:
        if unit not in self._apps:
            dirs = self.dirs(unit)
            self._apps[unit] = [t for t in self.types
                                if self.model.module_of(t.file).dir in dirs and self.is_application(t)]
        return self._apps[unit]

    def includes(self, app: TypeDecl, resource: TypeDecl) -> bool | None:
        """Whether the application serves the class; None when that is not decided."""
        classes = self.chain(app)[0]
        jersey = bool(classes[-1].extends) and _simple(classes[-1].extends[0]) in _JERSEY_CONFIGS
        listed: list[str] = []
        overridden = False
        for c in classes:
            for m in c.methods:
                if not m.body:
                    continue
                if jersey:
                    for n in _walk(m.body):
                        if n.get("k") != "call":
                            continue
                        name, args = n.get("name"), n.get("args") or []
                        if name in ("packages", "files", "registerResources", "addAll"):
                            return None
                        if name not in _REGISTERS:
                            continue
                        overridden = True
                        for x in args[:1] if name == "register" else args:
                            if x.get("k") not in ("class_lit", "new"):
                                return None
                            listed.append(_simple(x.get("type")))
                elif m.name in ("getClasses", "getSingletons") and not m.params:
                    overridden = True
                    for n in _walk(m.body):
                        kind = n.get("k")
                        if kind in ("if", "for", "foreach", "while", "do", "cond", "switch", "try",
                                    "lambda", "mref"):
                            return None
                        if kind == "call" and n.get("name") not in _LITERAL_CALLS:
                            return None
                        if kind in ("class_lit", "new"):
                            listed.append(_simple(n.get("type")))
        if not overridden or resource.name in listed:
            return True
        # nothing but the collections themselves: an empty answer means scanning
        return False if any(not x.endswith(("Set", "List")) for x in listed) else None

    def config_value(self, unit: str, key: str) -> tuple[bool, str | None, bool]:
        """(present, value or None when it cannot be read, profiles make it uncertain)."""
        config = self.model.config_for(f"{unit}/x" if unit else "x")
        cv, every = config.get(key), config.all_values(key)
        doubt = any(x.profile is not None for x in every) and not (
            any(x.profile is None for x in every) and len({x.value for x in every}) == 1)
        if cv is None:
            return False, None, doubt
        return True, None if "${" in cv.value else cv.value, doubt

    def code_deployment(self, unit: str) -> str:
        """Why the deployment of a unit is not the plain one, or ""."""
        if unit not in self._code:
            dirs = self.dirs(unit)
            why = ""
            for f in self.model.files:
                if self.model.module_of(f.path).dir in dirs and \
                        _CODE_DEPLOYMENT.search(read_text_safe(self.model.root / f.path)):
                    why = f"{f.path} sets up the deployment in code"
                    break
            artifacts = {a for _, a in self.artifacts(unit)}
            if not why and {"cxf-rt-frontend-jaxrs", "cxf-spring-boot-starter-jaxrs"} & artifacts:
                why = "Apache CXF: the endpoint address is configured elsewhere"
            if any(a.startswith("dropwizard-") for a in artifacts):
                self.note(f"Dropwizard module {units.label(unit)}: a rootPath in YAML is not read")
                for rel in self.model.all_files:
                    if not why and rel.endswith((".yml", ".yaml")) \
                            and self.model.module_of(rel).dir in dirs \
                            and "rootPath" in read_text_safe(self.model.root / rel):
                        why = f"{rel} sets rootPath"
            if why:
                self.note(f"JAX-RS paths are uncertain: {why}")
            self._code[unit] = why
        return self._code[unit]

    def descriptor_paths(self, unit: str, apps: list[TypeDecl]) -> tuple[list[str | None], bool]:
        """(JAX-RS servlet mappings of the unit's web.xml files, doubt)."""
        paths: list[str | None] = []
        doubt = False
        names = {a.qualified for a in apps} | {p + ".core.Application" for p in _PACKAGES}
        dirs = self.dirs(unit)
        for w in webxml.load(self.model):
            if w.module not in dirs:
                continue
            if not w.parsed or any(k.startswith("resteasy.servlet.mapping") for k in w.context_params) \
                    or any((x.cls or "") in _DISPATCHERS for x in w.filters):
                doubt = True
            for s in w.servlets:
                if not ((s.cls or "") in _DISPATCHERS or s.name in names or (s.cls or "") in names):
                    continue
                doubt = doubt or w.fragment
                for p in s.patterns:
                    paths.append(p[:-2] if p.endswith("/*") and "${" not in p else None)
        return paths, doubt

    def prefixes(self, unit: str, resource: TypeDecl) -> list[_Prefix]:
        key = (unit, id(resource))
        if key not in self._prefixes:
            self._prefixes[key] = self._prefix(unit, resource)
        return self._prefixes[key]

    def _prefix(self, unit: str, resource: TypeDecl) -> list[_Prefix]:
        boot = any(g == "org.springframework.boot" for g, _ in self.artifacts(unit))
        unsure = False
        parts: list[str | None] = []
        keys = ["quarkus.http.root-path", "quarkus.servlet.context-path"]
        if boot:
            keys += ["server.context-path", "server.servlet.context-path"]
        read = {}
        for key in keys:
            present, value, doubt = self.config_value(unit, key)
            unsure = unsure or doubt
            if present:
                read[key] = value
        if "quarkus.servlet.context-path" in read:  # only a servlet container serves under it
            names = {a for _, a in self.artifacts(unit)}
            unsure = unsure or "quarkus-undertow" not in names or bool(
                names & {"quarkus-rest", "quarkus-resteasy-reactive"})
        old, new = "server.context-path", "server.servlet.context-path"
        if old in read and new in read:
            unsure = unsure or read[old] != read[new]
            del read[old]
        parts = list(read.values())
        context = None if None in parts else join_path_segments(*parts) if len(parts) > 1 \
            else "".join(parts)
        if self.model.config_for(f"{unit}/x" if unit else "x").notes:
            unsure = True  # a skipped document may set a prefix
        apps = self.apps(unit)
        if not apps and any(self.is_application(t) for t in self.types):
            unsure = True  # an application in a module this one is not linked to
        app_keys = [self.config_value(unit, k) for k in _CONFIG_KEYS]
        configured = [v for present, v, _ in app_keys if present]
        mapped, doubt = self.descriptor_paths(unit, apps)
        unsure = unsure or doubt or bool(mapped and boot) or bool(self.code_deployment(unit))
        present, jersey, doubt = self.config_value(unit, "spring.jersey.application-path")
        unsure = unsure or doubt or any(d for _, _, d in app_keys)
        spring = [jersey] if present else []
        fallback = configured or mapped or spring or [""]
        overrides = configured + mapped + spring

        def norm(v):
            return None if v is None else v.strip("/")

        chosen: list[str | None] = []
        if apps:
            serving = [(a, self.includes(a, resource)) for a in apps]
            usable = [a for a, inc in serving if inc is not False]
            if not usable:
                usable, unsure = apps, True
            elif len(apps) > 1 and (len(usable) != 1 or any(inc is None for _, inc in serving)):
                unsure = True
            for app in usable:
                a = self.ann(app.annotations, self.index.file_of(app), "ApplicationPath")
                if a is None:
                    chosen += fallback
                    continue
                value = self.path_value(a, app)
                chosen.append(value)
                for other in overrides:  # which of the two wins is not modelled
                    if other is None or value is None or norm(other) != norm(value):
                        chosen.append(other)
                        unsure = True
        else:
            chosen = list(fallback)
            if len({norm(v) for v in overrides}) > 1:
                chosen, unsure = list(overrides), True
        return [_Prefix(context, v, unsure or context is None or v is None) for v in dict.fromkeys(chosen)]

    # -- routes ------------------------------------------------------------

    def run(self) -> list[Route]:
        routes: list[Route] = []
        seen: set[tuple] = set()
        reached: set[int] = set()
        pending: list[TypeDecl] = []

        def add(found: list[Route]) -> None:
            for r in found:
                key = (r.path, tuple(r.methods), r.file, r.line, r.meta["resource"],
                       tuple(r.meta["locators"]), r.handler_name, r.meta.pop("_identity"),
                       tuple(r.auth_decorators), r.meta.get("auth_unresolved"))
                if key not in seen:
                    seen.add(key)
                    routes.append(r)

        for t in self.types:
            if t.kind == "annotation" or self.client(t) or self.spring(t):
                continue
            paths = self.class_paths(t)
            concrete = t.kind in ("class", "record") and "abstract" not in t.modifiers
            lost = False
            if not paths:
                if concrete:
                    pending.append(t)
                continue
            if not concrete:
                if any(s.kind != "interface" and "abstract" not in s.modifiers
                       for s in self.index.implementations(t)) or not self.methods(t):
                    continue
                if t.kind == "interface" and not self.other_language:
                    self.note(f"{t.file}:{t.line}: {t.name} has @Path but no implementation in the "
                              "scan; not listed")
                    continue
                lost = True
            for value, supplier, uncertain in paths:
                sub = _Sub([value], [], uncertain or lost,
                           self.header_partial(supplier) or self.header_partial(t))
                found = self.resource(t, t, sub, [t], reached, [0])
                if lost:
                    for r in found:
                        r.meta["auth_unresolved"] = _NO_CONCRETE
                add(found)
        unlisted: list[tuple[TypeDecl, list]] = []
        skipped: dict[str, list[TypeDecl]] = {}
        for t in pending:  # no `@Path` in sight
            if id(t) in reached:
                continue
            verbs = [r.supplier for r in self.methods(t) if self.verbs(r.supplier)[0]]
            # the `@Path` may be where we cannot look
            if verbs and (self.chain(t)[2] or self.other_language) \
                    or "$" not in t.qualified and self.outside(t):
                sub = _Sub([None], [], True, self.header_partial(t))
                add(self.resource(t, t, sub, [t], reached, [0]))
            elif verbs:
                unlisted.append((t, verbs))
            elif "$" not in t.qualified and self.unread(t) and self.overrides(t):
                skipped.setdefault(self.model.module_of(t.file).dir, []).append(t)
        listed = {x for r in routes for x in r.meta["declarations"]}
        for t, verbs in unlisted:
            if any((self.index.file_of(d.owner).path, d.owner.qualified, d.index) not in listed
                   for d in verbs):
                self.note(f"{t.file}:{t.line}: {t.name} has resource methods but no @Path and no "
                          "locator returns it; not listed")
        for module, found in skipped.items():
            t = found[0]
            self.note(f"{t.file}:{t.line}: {len(found)} class(es) of {units.label(module)}, {t.name} first, "
                      "override methods of types not in the scan; no JAX-RS dependency or import there, "
                      "so no endpoint is listed for them")
        return routes

    def header_partial(self, t: TypeDecl) -> bool:
        """A syntax error in the type's annotation and header lines."""
        f = self.index.file_of(t)
        if not f.error_regions:
            return False
        start = min([t.line] + [a.line for a in t.annotations])
        member_lines = ([m.start_line for m in t.methods if m.synthetic in (None, "element")]
                        + [fl.line for fl in t.fields] + [i.line for i in t.inner])
        end = (min(member_lines) - 1) if member_lines else t.end_line
        return overlaps(f.error_regions, start, max(start, end))

    def resource(self, root: TypeDecl, t: TypeDecl, sub: _Sub, stack: list, reached: set,
                 count: list) -> list[Route]:
        out: list[Route] = []
        reached.add(id(t))
        external = self.chain(t)[2]
        if external:
            self.note(f"{t.file}:{t.line}: {t.name} extends or implements {', '.join(external)}, not in "
                      "the scan; what is declared there cannot be read")
        found_here = self.methods(t)
        if self.outside(t):
            out += self.outside_routes(root, t, sub, found_here)
        for res in found_here:
            d = res.supplier
            a = self.ann(d.method.annotations, self.index.file_of(d.owner), "Path")
            value = "" if a is None else self.path_value(a, d.owner, d.method)
            verbs, verbs_unknown = self.verbs(d)
            partial = (sub.partial or res.impl.method.partial or d.method.partial
                       or self.header_partial(d.owner) or self.header_partial(res.impl.owner))
            here = _Sub(sub.segments + [value], sub.locators, sub.unresolved or res.uncertain, partial,
                        sub.chain)
            if verbs:
                count[0] += 1
                out.extend(self.routes_for(root, t, res, here, verbs, verbs_unknown))
                continue
            if a is None:
                continue
            types, unknown, unsure = self.returned(res.impl)
            locators = sub.locators + [(t.qualified, res.impl.method.name)]
            m = res.impl.method
            chain = sub.chain + ((t.qualified, m.name, tuple(p.type for p in m.params), m.line),)
            inner = _Sub(here.segments, locators, here.unresolved or unsure, partial, chain)
            found: list[Route] = []
            cycle = False
            for x in types:
                if x in stack:
                    cycle = True
                elif len(stack) >= _MAX_DEPTH or count[0] >= _MAX_PER_RESOURCE:
                    unknown = True
                else:
                    listed = self.resource(root, x, inner, stack + [x], reached, count)
                    if self.abstract_only(x):  # what runs is not in the scan
                        for r in listed:
                            self.unknown(r, _NO_CONCRETE)
                    found.extend(listed)
            if len(types) > 1:
                self.one_answer(found)
            out.extend(found)
            if unknown or (not found and not cycle):
                lost = _Sub([None], locators, True, partial, chain)
                routes = self.routes_for(root, t, res, lost, list(_FALLBACK), True)
                reason = _NO_CONCRETE if types and all(map(self.abstract_only, types)) else _UNREAD_SUB
                for r in routes:  # the locator's own annotations say nothing about the object
                    self.unknown(r, reason)
                out.extend(routes)
        return out

    def abstract_only(self, t: TypeDecl) -> bool:
        """An interface or abstract class with no concrete class in the scan."""
        return not any(x.kind != "interface" and "abstract" not in x.modifiers
                       for x in [t, *self.index.implementations(t)])

    def one_answer(self, found: list[Route]) -> None:
        """Any of several classes may serve a locator: where their handlers disagree, none is certain."""
        def key(r):
            return r.path, tuple(r.methods), r.handler_name, r.meta["handler"][2]

        said: dict[tuple, list] = {}
        for r in found:
            said.setdefault(key(r), []).append((r.auth_decorators, r.meta.get("auth_unresolved")))
        mixed = {k for k, v in said.items() if any(x != v[0] for x in v)}
        for r in found:
            if key(r) in mixed and not r.meta.get("auth_unresolved"):
                self.unknown(r, _DIFFERS)

    def returned(self, d: _Decl) -> tuple[list[TypeDecl], bool, bool]:
        """(types a locator can return, something else may be returned, which of them is unsure)."""
        m, owner = d.method, d.owner
        f = self.index.file_of(owner)
        declared = (m.return_type or "").strip()
        while "<" in declared and declared.endswith(">") and _simple(declared) in _WRAPPERS:
            declared = declared[declared.index("<") + 1:-1].strip()
            declared = re.sub(r"^\?\s*(extends\s+)?", "", declared)
        base = self.index.resolve_type(declared, f) if declared else None
        if base is not None and base.kind != "interface" and "abstract" not in base.modifiers \
                and not self.index.implementations(base):
            return [base], False, False  # the returned object can only be of this class
        built: list[TypeDecl] = []
        other = m.body is None
        for n in _walk(m.body or [], skip=("lambda", "local_class")):
            if n.get("k") != "return" or not n.get("e"):
                continue
            exprs = [n["e"]]
            while exprs:
                e = exprs.pop(0)
                kind = e.get("k")
                if kind == "cond":
                    exprs += [v for key, v in e.items() if key != "c" and isinstance(v, dict)]
                    continue
                if kind == "lit" and e.get("t") == "null":
                    continue
                if kind == "call" and e.get("name") in ("getResource", "initResource") \
                        and len(e.get("args") or []) == 1:
                    e = e["args"][0]
                    kind = e.get("k")
                hit = None
                if kind == "new" and e.get("anon"):
                    hit = next((x for x in self.types if x.qualified == e["anon"]), None)
                elif kind in ("new", "class_lit"):
                    hit = self.index.resolve_type(e.get("type", ""), f)
                elif kind == "this":
                    hit = owner
                if hit is None:
                    other = True
                elif hit not in built:
                    built.append(hit)
        unsure = False
        if other and base is not None:
            concrete = [x for x in [base, *self.index.implementations(base)]
                        if x.kind != "interface" and "abstract" not in x.modifiers]
            built += [x for x in concrete or [base] if x not in built]
            unsure = True
            other = not concrete
        return built, other, unsure

    # -- one route ---------------------------------------------------------

    def params(self, res: _Res, template_names: set[str], quarkus: bool):
        """(query/body/form names, path variable names, entity parameters)."""
        impl, sup = res.impl, res.supplier
        f = self.index.file_of(sup.owner)
        extra, bound, body = [], [], []
        for i, p in enumerate(impl.method.params):
            annotations = sup.method.params[i].annotations if i < len(sup.method.params) else []
            names = self.names(annotations, f)
            if names & _PATH_PARAMS:
                bound.append(p.name)
            elif names & _PARAMS:
                extra.append(p.name)
            elif "BeanParam" in names:
                fields, paths = self.bean(p.type, f)
                extra += fields or ([] if paths else [p.name])
                bound += paths
            elif names & {"Context", "Suspended", "Auth"} or self.injected(p.type, impl.owner):
                continue
            elif quarkus and p.name in template_names:
                bound.append(p.name)
            else:
                extra.append(p.name)
                body.append((p.name, _simple(p.type), bool({"Valid", "Validated"} & names)))
        return extra, bound, body

    def injected(self, type_name: str, owner: TypeDecl) -> bool:
        """The type is the framework's own, not one of the repository with the same name."""
        name, simple = type_name.split("<", 1)[0].strip(), _simple(type_name)
        f = self.index.file_of(owner)
        if simple not in _INJECTED_TYPES or self.index.resolve_type(name, f) is not None:
            return False
        if "." in name:
            return name.startswith(_FRAMEWORK)
        single = [i for i in f.imports if not i.endswith(".*") and _short(i) == simple]
        if single:
            return single[0].startswith(_FRAMEWORK)
        return any(i.endswith(".*") and i.startswith(_FRAMEWORK) for i in f.imports)

    def members(self, t: TypeDecl) -> tuple[list[str], list[str]]:
        """(parameter members, path parameter members) injected into a class or its supertypes."""
        extra, bound = [], []
        for x in [t, *self.index.supertypes(t)]:
            f = self.index.file_of(x)
            members = [(y.name, y.annotations) for y in x.fields]
            members += [(p.name, p.annotations) for p in x.record_components]
            for m in x.methods:
                if m.is_constructor:
                    members += [(p.name, p.annotations) for p in m.params]
                elif m.name.startswith("set"):
                    members.append((m.name, m.annotations))
            for name, annotations in members:
                names = self.names(annotations, f)
                if names & _PATH_PARAMS:
                    bound.append(name)
                elif names & _PARAMS:
                    extra.append(name)
        return extra, bound

    def bean(self, type_name: str, f) -> tuple[list[str], list[str]]:
        hit = self.index.resolve_type(type_name, f)
        return self.members(hit) if hit is not None else ([], [])

    def media(self, key: str, res: _Res, t: TypeDecl) -> tuple[list[str], bool]:
        """(values of `@Produces`/`@Consumes`, all of them read)."""
        d = res.supplier
        a, owner = self.ann(d.method.annotations, self.index.file_of(d.owner), key), d.owner
        if a is None:
            classes, interfaces, _ = self.chain(t)
            for x in [d.owner, *classes, *interfaces]:
                a = self.ann(x.annotations, self.index.file_of(x), key)
                if a is not None:
                    owner = x
                    break
        if a is None:
            return [], True
        e = a.args.get("value") or {}
        out, known = [], True
        for item in e.get("items", []) if e.get("k") == "array" else [e]:
            vals = self.index.string_values(item, self.index.file_of(owner), owner)
            constant = item.get("name") or item.get("id")
            if vals is not None:
                out += vals
            elif item.get("k") in ("field", "name") and constant in _MEDIA:
                out.append(_MEDIA[constant])
            else:
                known = False
        return out, known

    def security(self, res: _Res) -> tuple[list[str], str | None]:
        """Security annotation names of the method that runs, else of its class."""
        d = res.impl
        f = self.index.file_of(d.owner)
        found = self.names(d.method.annotations, f) & _SECURITY or self.type_names(d.owner) & _SECURITY
        access = next((a for a in ("DenyAll", "PermitAll") if a in found), None)
        return sorted(found), access

    def class_denies(self, res: _Res) -> bool:
        """The running method says nothing and its class says `@DenyAll`, which Jersey's role
        filter applies only on methods."""
        d = res.impl
        return not self.said(d.method.annotations, d.owner) and "DenyAll" in self.type_names(d.owner)

    def said(self, annotations, owner: TypeDecl) -> frozenset:
        """The security annotations among `annotations`, with their values."""
        f = self.index.file_of(owner)
        return frozenset((_short(a.name), repr(_bare(a.args))) for a in annotations
                         if {_short(n) for n in self.index.annotation_names(a, f)} & _SECURITY)

    def secured(self, d: _Decl) -> frozenset:
        """What a method says, else its class."""
        return self.said(d.method.annotations, d.owner) or self.said(d.owner.annotations, d.owner)

    def class_differs(self, t: TypeDecl, res: _Res, located: bool) -> TypeDecl | None:
        """For a method with no security of its own: a resource class whose class-level security,
        none included, is not that of the class declaring it. Runtimes disagree on which applies."""
        if self.said(res.impl.method.annotations, res.impl.owner):
            return None
        declaring = self.said(res.impl.owner.annotations, res.impl.owner)
        types = [t]
        if located:  # an interface or abstract class is never the object returned
            types += self.index.implementations(t)
            types = [x for x in types
                     if x.kind != "interface" and "abstract" not in x.modifiers] or [t]
        return next((x for x in types if self.said(x.annotations, x) != declaring), None)

    def differs(self, t: TypeDecl, res: _Res, located: bool) -> bool:
        """Another declaration of the handler may mean other security than the running method's.
        A declaration above it counts only when it says something; the object a locator returns may
        be of any subclass of `t`, so one that may run instead counts whatever it says."""
        mine = [res.impl] + ([] if res.supplier is res.impl else [res.supplier])
        runs = self.secured(res.impl)
        above = self.index.supertypes(res.impl.owner)
        types = [t, *(self.index.implementations(t) if located else [])]
        for other in (d for x in types for d in self.declared(x)):
            if not any(other.owner is not d.owner and self.may_override(d, other) for d in mine):
                continue
            theirs = self.secured(other)
            if theirs == runs:
                continue
            if theirs or (other.owner not in above
                          and (other.owner.kind != "interface" or other.method.body is not None)):
                return True
        return False

    # -- types outside the scan --------------------------------------------

    def outside(self, t: TypeDecl) -> list[str]:
        """Supertypes not in the scan that may declare endpoints of `t`."""
        external = self.unread(t)
        if not external:
            return []
        classes, interfaces, _ = self.chain(t)
        files = [self.index.file_of(x) for x in classes + interfaces]
        if self.class_paths(t) or any(i.startswith(_JAXRS_IMPORTS) for f in files for i in f.imports):
            return external
        # no JAX-RS in sight here: a generated or library interface may still carry it all
        return external if self.overrides(t) and self.jaxrs_module(t) else []

    def unread(self, t: TypeDecl) -> list[str]:
        """Supertypes of `t`, not of the JDK or a specification, that the scan cannot read."""
        classes, interfaces, external = self.chain(t)
        if not external or self.is_application(t) \
                or (not self.class_paths(t) and "Provider" in self.type_names(t)):
            return []
        files = [self.index.file_of(x) for x in classes + interfaces]
        return [n for n in external if not self.spec_type(n, files)]

    def overrides(self, t: TypeDecl) -> bool:
        """A method marked `@Override`, other than those of `Object`."""
        return any(d.owner.kind != "interface" and d.method.name not in ("toString", "hashCode", "equals")
                   and any(_short(a.name) == "Override" for a in d.method.annotations)
                   for d in self.declared(t))

    def jaxrs_module(self, t: TypeDecl) -> bool:
        """A module that deploys the type, or its own, depends on or imports JAX-RS."""
        here = [self.model.module_of(t.file).dir, *units.units_for(self.model, t.file)]
        for unit in here:
            if unit not in self._jaxrs_modules:
                dirs = self.dirs(unit)
                self._jaxrs_modules[unit] = any(
                    _jaxrs_artifact(g, a) for g, a in self.artifacts(unit)) or any(
                    i.startswith(_JAXRS_IMPORTS) for f in self.model.files
                    if self.model.module_of(f.path).dir in dirs for i in f.imports)
            if self._jaxrs_modules[unit]:
                return True
        return False

    def spec_type(self, name: str, files: list) -> bool:
        """A supertype of the JDK or of a specification API."""
        name = name.split("<", 1)[0].strip()
        if name.startswith(_SPEC):
            return True
        head = name.split(".", 1)[0]
        single = [i for f in files for i in f.imports if not i.endswith(".*") and _short(i) == head]
        if single:
            return all(i.startswith(_SPEC) for i in single)
        return head in _JAVA_LANG or head in _WILDCARD_API and any(
            i.endswith(".*") and i.startswith(_SPEC) for f in files for i in f.imports)

    def outside_routes(self, root: TypeDecl, t: TypeDecl, sub: _Sub, found: list) -> list[Route]:
        """Methods that may implement an endpoint declared outside the scan, and, for a `@Path`
        class, whatever it inherits from there."""
        def shape(m):
            return (m.name, tuple(_simple(p.type) for p in m.params))

        routed = [res for res in found if self.verbs(res.supplier)[0] or self.ann(
            res.supplier.method.annotations, self.index.file_of(res.supplier.owner), "Path")]
        listed = {shape(d.method) for res in routed for d in (res.impl, res.supplier)}
        todo: list[_Decl] = []
        for d in self.declared(t):
            m = d.method
            if d.owner.kind == "interface" or m.body is None or shape(m) in listed:
                continue
            if shape(m) in (("toString", ()), ("hashCode", ()), ("equals", ("Object",))):
                continue
            if {"public", "protected"} & m.modifiers \
                    or any(_short(a.name) == "Override" for a in m.annotations):
                listed.add(shape(m))
                todo.append(d)
        if self.class_paths(t):
            todo.append(_Decl(t, Method("<inherited>", [], None, [], set(), None, t.line, t.line,
                                        t.line), -1))
        out: list[Route] = []
        for d in todo:
            here = _Sub(sub.segments + [None], sub.locators, True,
                        sub.partial or d.method.partial or self.header_partial(d.owner), sub.chain)
            routes = self.routes_for(root, t, _Res(d, d), here, list(_FALLBACK), True)
            for r in routes:
                self.unknown(r, _OUTSIDE)
            out += routes
        return out

    def unknown(self, r: Route, reason: str) -> None:
        r.auth_decorators, r.explicit_access = [], None
        r.meta["auth_unresolved"] = reason

    def routes_for(self, root: TypeDecl, t: TypeDecl, res: _Res, sub: _Sub, verbs: list,
                   verbs_unknown: bool) -> list[Route]:
        impl, d = res.impl, res.supplier
        m = impl.method
        hf = self.index.file_of(impl.owner)
        cleaned, readable = [], True
        for s in sub.segments:
            value, ok = _template(s) if s is not None else ("", False)
            readable = readable and ok
            cleaned.append(value)
        produces, p_known = self.media("Produces", res, t)
        consumes, _ = self.media("Consumes", res, t)
        api = not (produces and p_known and all(v.split(";")[0].strip() == "text/html" for v in produces))
        auth, access = self.security(res)
        partial = sub.partial or m.partial or d.method.partial
        fields, path_fields = self.members(t)
        out = []
        maybe_units = units.possible_units(self.model, root.file)
        for unit in units.units_for(self.model, root.file):
            quarkus = any("quarkus" in g for g, _ in self.artifacts(unit))
            prefixes = self.prefixes(unit, root)
            if any(self.prefixes(u, root) != prefixes for u, _ in maybe_units):
                prefixes = [_Prefix(p.context, p.app, True) for p in prefixes]
            for pre in prefixes:
                unresolved = sub.unresolved or pre.unresolved
                path, secure, template = UNRESOLVED, None, None
                if readable and pre.context is not None and pre.app is not None:
                    app, app_ok = _template(pre.app)
                    path = join_path_segments(pre.context, app, *cleaned)
                    secure = join_path_segments(app, *cleaned)
                    template = join_path_segments(pre.context, pre.app, *sub.segments)
                    unresolved = unresolved or not app_ok
                else:
                    unresolved = True
                extra, bound, body = self.params(res, set(re.findall(r"\{([^{}]+)\}", path)), quarkus)
                extra += [x for x in fields if x not in extra]
                bound += [x for x in path_fields if x not in bound]
                route = Route(
                    path=path, methods=list(verbs), handler_name=m.name, file=hf.path, line=m.line,
                    auth_decorators=list(auth), raw_snippet=f"@Path(...) {m.name}(...)",
                    explicit_access=access, extra_param_names=list(dict.fromkeys(extra)),
                    path_variable_binding_names=list(dict.fromkeys(bound)),
                    source_start_line=min([m.start_line, m.line] + [a.line for a in m.annotations]),
                    source_end_line=m.end_line,
                    request_body_validations={n: v for n, _, v in body},
                    request_body_param_types={n: ty for n, ty, _ in body if ty},
                    xml_media_types=[v for v in produces + consumes if _XML.search(v)],
                    meta={"kind": "jaxrs", "api_surface": api,
                          "handler": (impl.owner.qualified, m.name, len(m.params)),
                          "partial": bool(partial), "produces": list(produces),
                          "consumes": list(consumes), "resource": root.qualified,
                          "locators": list(sub.locators), "controller": t.qualified,
                          "controller_file": t.file,
                          "declarations": [(self.index.file_of(x.owner).path, x.owner.qualified, x.index)
                                           for x in ([impl] if d is impl else [impl, d])
                                           if x.index >= 0],
                          "_identity": (sub.chain, tuple(p.type for p in m.params))},
                )
                if secure is not None:
                    route.meta["security_path"] = secure
                    if template != path:
                        route.meta["path_template"] = template
                if unresolved:
                    route.meta["path_unresolved"] = True
                if verbs_unknown:
                    route.meta["methods_unresolved"] = True
                if self.differs(t, res, bool(sub.locators)):
                    self.unknown(route, _DIFFERS)
                elif self.class_denies(res):
                    self.unknown(route, _CLASS_DENY)
                elif other := self.class_differs(t, res, bool(sub.locators)):
                    self.unknown(route, _CLASS_DIFFERS)
                    self.note(f"{other.qualified}: inherited methods of {impl.owner.qualified} with no "
                              f"security annotation of their own read unknown: {_CLASS_DIFFERS}. Runtimes "
                              "disagree on which of the two applies, so a role annotation on a base class "
                              "counts only when the resource class repeats it")
                out.append(route)
        return out
