"""Auth layers of a JAX-RS route: security annotations (and whether the runtime enforces them),
Quarkus unannotated-endpoint defaults and HTTP permissions, and request filters.

Everything that makes a route protected is matched against a short list of forms; the rest is
`unknown`."""
from __future__ import annotations

from core.fsutil import read_text_safe

from checks.javaengine import auth, auth_servlet, guards, quarkus, routes_jaxrs, units, webxml
from checks.javaengine.auth import AuthVerdict
from checks.javaengine.ir import Method, TypeDecl, iter_types

_PERMIT_STYLE = ("jakarta.annotation.security", "javax.annotation.security")
# The annotations a runtime evaluates, with the packages that make the name the real one.
_STANDARD = {"RolesAllowed": _PERMIT_STYLE, "PermitAll": _PERMIT_STYLE, "DenyAll": _PERMIT_STYLE,
             "Authenticated": ("io.quarkus.security",), "PermissionsAllowed": ("io.quarkus.security",)}
_QUARKUS_ONLY = {"Authenticated", "PermissionsAllowed"}
_ROLE_PARAM = "resteasy.role.based.security"
_ROLES_FEATURE = "RolesAllowedDynamicFeature"
# The container of these enforces @RolesAllowed itself, whatever the JAX-RS runtime is told.
_EJB = {"Stateless", "Singleton", "Stateful"}
_EJB_PACKAGES = ("jakarta.ejb", "javax.ejb")
_EXITS = {"return", "break", "continue", "yield"}
_REQUEST_CONTEXT = "ContainerRequestContext"
# Annotations that leave a filter class registered in every build and for every request.
_PLAIN_FILTER = {"Provider", "Priority", "PreMatching", "ApplicationScoped", "Singleton", "RequestScoped",
                 "Dependent", "Component", "Slf4j", "Log4j", "Log4j2", "Log", "CommonsLog",
                 "RequiredArgsConstructor", "AllArgsConstructor", "NoArgsConstructor", "Unremovable",
                 "RegisterForReflection", "SuppressWarnings", "Deprecated"}
_PATH_KEYS = ("quarkus.http.root-path", "quarkus.servlet.context-path")
_REST_KEYS = ("quarkus.rest.path", "quarkus.resteasy.path", "quarkus.resteasy-reactive.path")


def _simple(name: str) -> str:
    return name.split("<", 1)[0].strip().rsplit(".", 1)[-1]


def _discovery(model):
    out = model.cache.get("auth_jaxrs_discovery")
    if out is None:
        out = model.cache["auth_jaxrs_discovery"] = routes_jaxrs._Discovery(model)
    return out


def _dirs(model, unit: str) -> list[str]:
    reached = units.closure(model, unit)
    return list(reached.dirs) + [d for d, _ in reached.uncertain]


def _artifacts(model, unit: str) -> set[tuple[str, str]]:
    by_dir = units.modules_by_dir(model)
    return {(d[0], d[1]) for x in _dirs(model, unit) if x in by_dir
            for d in [*by_dir[x].effective_dependencies, *by_dir[x].uncertain_dependencies]}


def _files(model, unit: str) -> list:
    dirs = set(_dirs(model, unit))
    return [f for f in model.files if model.module_of(f.path).dir in dirs]


def _nodes(model, unit: str):
    """Every expression and statement node of the unit's code."""
    for f in _files(model, unit):
        for t in iter_types(f):
            yield from guards._walk([m.body for m in t.methods] + [x.init for x in t.fields])


def _web(model, unit: str) -> list:
    dirs = set(_dirs(model, unit))
    return [w for w in webxml.load(model) if w.module in dirs]


# -- registration ----------------------------------------------------------------

def _names_type(model, e, f, simple: str, target: TypeDecl | None) -> bool:
    """`X.class` or `new X()` of the type `simple` (`target` when it is in the repository)."""
    if not isinstance(e, dict) or e.get("k") not in ("class_lit", "new") or e.get("anon"):
        return False
    written = e.get("type") or ""
    return _simple(written) == simple and model.index.resolve_type(written, f) is target


def _call_registers(model, e, f, simple, target, receiver) -> bool:
    """A register call chain whose base receiver passes `receiver` and that names the type."""
    calls = []
    while isinstance(e, dict) and e.get("k") == "call" and e.get("name") in routes_jaxrs._REGISTERS:
        calls.append(e)
        e = e.get("obj")
    if not calls or not receiver(e):
        return False
    for c in calls:
        args = c.get("args") or []
        if c["name"] == "register":
            args = args if len(args) == 1 else []   # a second argument may narrow the contracts
        if any(_names_type(model, a, f, simple, target) for a in args):
            return True
    return False


def _surely_runs(model, f, body: list, simple, target, receiver) -> bool:
    """A top-level statement of `body`, with no way out before it, registers the type."""
    for s in body or []:
        if s.get("k") == "expr" and _call_registers(model, s.get("e"), f, simple, target, receiver):
            return True
        if any(d.get("k") in _EXITS or d.get("k") == "throw" for d in guards._walk(s)):
            return False
    return False


def _lists(model, app: TypeDecl, simple, target) -> bool:
    """A plain `getClasses`/`getSingletons` that names the type."""
    f = model.index.file_of(app)
    for m in app.methods:
        if m.name not in ("getClasses", "getSingletons") or m.params or not m.body:
            continue
        nodes = list(guards._walk(m.body))
        if any(n.get("k") in ("if", "for", "foreach", "while", "do", "cond", "switch", "try", "lambda",
                              "mref") or n.get("k") == "call" and n.get("name") not in routes_jaxrs._LITERAL_CALLS
               for n in nodes):
            continue
        if any(_names_type(model, n, f, simple, target) for n in nodes):
            return True
    return False


def _jersey_config(model, app: TypeDecl) -> bool:
    top = _discovery(model).chain(app)[0][-1]
    return bool(top.extends) and _simple(top.extends[0]) in routes_jaxrs._JERSEY_CONFIGS


def _built_in_code(model, unit: str) -> bool:
    """An application object made in code, apart from the application classes."""
    for d in _nodes(model, unit):
        if d.get("k") == "call" and (d.get("obj") or {}).get("id") == "ResourceConfig":
            return True
        if d.get("k") == "new" and _simple(d.get("type") or "") in ("ResourceConfig", "Application") \
                and not (d.get("anon") is None and _simple(d.get("type") or "") == "Application"):
            return True
    return False


def _dispatched(model, unit: str) -> list:
    """The unit's descriptors that declare a JAX-RS servlet or filter."""
    return [w for w in _web(model, unit)
            if any((x.cls or "") in routes_jaxrs._DISPATCHERS for x in [*w.servlets, *w.filters])]


def _dropwizard_registers(model, unit: str, simple, target) -> bool:
    apps = []
    for f in _files(model, unit):
        for t in iter_types(f):
            if t.kind == "class" and "abstract" not in t.modifiers and t.extends \
                    and _simple(t.extends[0]) == "Application" and model.index.resolve_type(t.extends[0], f) is None \
                    and any(i.startswith("io.dropwizard.") and i.endswith(("Application", "*")) for i in f.imports):
                apps.append((t, f))
    if len(apps) != 1:
        return False
    t, f = apps[0]
    runs = [m for m in t.methods if m.name == "run" and len(m.params) == 2]
    if len(runs) != 1:
        return False
    env = runs[0].params[1].name

    def jersey(e) -> bool:
        return isinstance(e, dict) and e.get("k") == "call" and e.get("name") == "jersey" \
            and (e.get("obj") or {}).get("id") == env

    return _surely_runs(model, f, runs[0].body, simple, target, jersey)


def _registered(model, unit: str, simple: str, target: TypeDecl | None) -> bool:
    """Whether every application of the unit certainly registers the type."""
    if _built_in_code(model, unit):
        return False
    apps = _discovery(model).apps(unit)
    if not apps:
        return _dropwizard_registers(model, unit, simple, target)

    def own(e) -> bool:
        return e is None or e.get("k") == "this"

    for app in apps:
        f = model.index.file_of(app)
        if guards._conditional(model, app):
            return False
        for w in _dispatched(model, unit):
            if app.qualified not in read_text_safe(model.root / w.path):
                return False
        if _jersey_config(model, app):
            ctors = [m for m in app.methods if m.is_constructor and m.synthetic is None]
            if not ctors or not all(not guards._conditional(model, app, m)
                                    and _surely_runs(model, f, m.body, simple, target, own) for m in ctors):
                return False
        elif len(apps) != 1 or not _lists(model, app, simple, target):
            return False
    return True


def _mentions(model, unit: str, simple: str) -> bool:
    return any(d.get("k") in ("class_lit", "new") and _simple(d.get("type") or "") == simple
               for d in _nodes(model, unit))


# -- enforcement -----------------------------------------------------------------

def enforcement(model, unit_dir: str) -> tuple[str, str]:
    """(`on` | `off` | `unknown`, why): whether the unit's runtime applies the security
    annotations of its JAX-RS resources."""
    cache = model.cache.setdefault("jaxrs_enforcement", {})
    if unit_dir not in cache:
        cache[unit_dir] = _enforcement(model, unit_dir)
    return cache[unit_dir]


def _role_params(model, unit: str) -> tuple[list[str], bool]:
    """(values of the role parameter in the descriptors that are certainly deployed, whether one that
    could not be read or may not be deployed could say otherwise). Which descriptors are deployed
    follows the unit classification used for web.xml security constraints."""
    values, unread = [], False
    disc = auth_servlet._disc(model)
    stack, _boot, doubt = disc.facts(unit)
    for w in auth_servlet._descriptors(model, unit):
        overridden = _ROLE_PARAM in w.init_params  # which of them is read is not modelled
        if w.parsed and _ROLE_PARAM not in w.context_params and not overridden:
            continue
        if stack == "embedded" and not doubt:
            auth_servlet._note(model, f"{w.path} is ignored: {units.label(unit)} runs an embedded server, "
                                      f"so its {_ROLE_PARAM} setting does not apply")
        elif not w.parsed or overridden or w.fragment or disc.web_reason(w, unit):
            unread = True
        else:
            values.append(w.context_params[_ROLE_PARAM].strip())
    return values, unread


def _enforcement(model, unit: str) -> tuple[str, str]:
    q = quarkus.load(model, unit)
    if q.present:
        if q.security:
            return "on", "Quarkus with a security extension"
        return "unknown", ("Quarkus with no known security extension certainly present (one can also arrive "
                           "transitively)")
    if _registered(model, unit, _ROLES_FEATURE, None):
        return "on", f"{_ROLES_FEATURE} is registered"
    if _mentions(model, unit, _ROLES_FEATURE):
        return "unknown", f"{_ROLES_FEATURE} is registered conditionally or not by every application"
    values, unread = _role_params(model, unit)
    others = any(a.startswith(("jersey-", "cxf-")) or g.startswith(("org.glassfish.jersey", "com.sun.jersey",
                 "org.apache.cxf")) for g, a in _artifacts(model, unit))
    if values and not unread and not others and len(set(values)) == 1:
        if values[0] == "true":
            return "on", f"{_ROLE_PARAM}=true in web.xml"
        if values[0] == "false":
            return "off", f"{_ROLE_PARAM}=false in web.xml and no {_ROLES_FEATURE} registration"
    return "unknown", (f"no {_ROLES_FEATURE} registration, {_ROLE_PARAM} setting or Quarkus security "
                       "extension shows that the runtime applies it")


def _ejb(model, a, f) -> bool:
    """Whether `a` may be an EJB component annotation. `Singleton` also exists in CDI, so it counts
    only with an EJB import or package."""
    name = _simple(a.name)
    if name not in _EJB:
        return False
    if "." in a.name:
        return a.name.rpartition(".")[0] in _EJB_PACKAGES
    if model.index.resolve_type(a.name, f) is not None:
        return False
    single = [i for i in f.imports if not i.endswith(".*") and i.rsplit(".", 1)[-1] == name]
    if single:
        return any(i.rpartition(".")[0] in _EJB_PACKAGES for i in single)
    return name != "Singleton" or any(i.endswith(".*") and i[:-2] in _EJB_PACKAGES for i in f.imports)


def resource_enforcement(model, unit_dir: str, route) -> tuple[str, str]:
    """`enforcement` for one route: an EJB resource is never `off`."""
    state, why = enforcement(model, unit_dir)
    if state != "off":
        return state, why
    found = auth._locate(model, route)
    owners = [x for x in (found[0] if found else None, _controller(model, route)) if x is not None]
    types = [y for x in owners for y in [x, *model.index.supertypes(x)]] + _located_types(model, route)[0]
    if any(_ejb(model, a, model.index.file_of(t)) for t in types for a in t.annotations):
        return "unknown", f"the resource is an EJB, whose container applies them itself ({why})"
    return state, why


# -- annotations -----------------------------------------------------------------

def _standard(model, a, f) -> str | None:
    """The simple name when `a` is certainly the annotation a runtime evaluates."""
    name = _simple(a.name)
    packages = _STANDARD.get(name)
    if packages is None:
        return None
    if "." in a.name:
        return name if a.name.rpartition(".")[0] in packages else None
    if model.index.resolve_type(a.name, f) is not None:
        return None
    single = [i for i in f.imports if not i.endswith(".*") and i.rsplit(".", 1)[-1] == name]
    if single:
        return name if all(i.rpartition(".")[0] in packages for i in single) else None
    return name if any(i.endswith(".*") and i[:-2] in packages for i in f.imports) else None


def _security_names(model, a, f) -> set[str]:
    return {_simple(n) for n in model.index.annotation_names(a, f)} & routes_jaxrs._SECURITY


def _element(model, annotations, f):
    """('', None) when the element says nothing; (name, annotation) for one standard annotation;
    ('?', reason) when what it says cannot be evaluated."""
    found = []
    for a in annotations:
        names = _security_names(model, a, f)
        if not names:
            continue
        name = _standard(model, a, f)
        if name is None:
            return "?", f"@{_simple(a.name)} is not a security annotation that is evaluated here"
        found.append((name, a))
    if not found:
        return "", None
    if len({n for n, _ in found}) > 1:
        return "?", "conflicting security annotations: " + ", ".join(f"@{n}" for n, _ in found)
    return found[0]


def _any_security(model, types: list[TypeDecl], methods: list[tuple[TypeDecl, Method]]) -> bool:
    return any(_security_names(model, a, model.index.file_of(t)) for t in types for a in t.annotations) \
        or any(_security_names(model, a, model.index.file_of(t)) for t, m in methods for a in m.annotations)


def _controller(model, route) -> TypeDecl | None:
    f = model.file(route.meta.get("controller_file") or "")
    return next((t for t in iter_types(f) if t.qualified == route.meta.get("controller")), None) if f else None


def interface_note(model, route) -> str:
    """A reason to add when an interface above the handler carries a security annotation."""
    c = _controller(model, route)
    if c is None:
        return ""
    for t in [c, *model.index.supertypes(c)]:
        if t.kind == "interface" and _any_security(
                model, [t], [(t, m) for m in t.methods if m.name == route.handler_name]):
            return f"the security annotation is on an interface ({t.name}), which is not taken from there"
    return ""


def _located_types(model, route) -> tuple[list[TypeDecl], list[tuple[TypeDecl, Method]]]:
    """The classes and locator methods above a sub-resource route."""
    by_name = auth._types(model)
    types, methods = [], []
    for qualified, name in route.meta.get("locators") or []:
        entry = by_name.get(qualified)
        if entry is None:
            continue
        chain = [entry[0], *model.index.supertypes(entry[0])]
        types += chain
        methods += [(t, m) for t in chain for m in t.methods if m.name == name]
    return types, methods


def _verdict(model, unit: str, route, name: str) -> AuthVerdict:
    source = f"@{name}"
    state, why = resource_enforcement(model, unit, route)
    if state == "off":
        return AuthVerdict("unprotected", source, f"@{name} is not enforced: {why}")
    if state == "unknown":
        return AuthVerdict("unknown", source, f"@{name} may not be enforced: {why}")
    if name in _QUARKUS_ONLY and not quarkus.load(model, unit).present:
        return AuthVerdict("unknown", source, f"@{name} is evaluated by Quarkus only")
    return AuthVerdict("public" if name == "PermitAll" else "protected", source)


def _annotation_layer(model, unit: str, route) -> AuthVerdict | None:
    found = auth._locate(model, route)
    if found is None or found[2] is None:
        return AuthVerdict("unknown", "", "the handler method could not be pinned down")
    t, f, m = found
    q = quarkus.load(model, unit)
    defaults = q.present and (q.deny_unannotated is not False or q.default_roles is not None)
    if route.meta.get("locators"):
        types, methods = _located_types(model, route)
        c = _controller(model, route)
        owners = [t, *model.index.supertypes(t), *([c, *model.index.supertypes(c)] if c else [])]
        if _any_security(model, [*owners, *types], [(t, m), *methods]):
            state, why = resource_enforcement(model, unit, route)
            if state == "off":
                return AuthVerdict("unprotected", "", f"the security annotations are not enforced: {why}")
            return AuthVerdict("unknown", "", "whether security annotations of a sub-resource or its locator "
                                              "are enforced depends on the runtime and how the object is made")
        return AuthVerdict("unknown", "", "Quarkus defaults for unannotated endpoints may or may not cover "
                                          "a sub-resource") if defaults else None
    name, a = _element(model, m.annotations, f)
    if not name:
        name, a = _element(model, t.annotations, f)
    if name == "?":
        return AuthVerdict("unknown", "", a)
    if name:
        return _verdict(model, unit, route, name)
    if not defaults:
        return None
    if q.default_roles:
        if q.security:
            return AuthVerdict("protected", "quarkus default-roles-allowed")
    annotated = route.meta.get("controller") == t.qualified \
        and any(_standard(model, x, f) for other in t.methods for x in other.annotations)
    if q.deny_unannotated and q.security and annotated:
        return AuthVerdict("protected", "quarkus deny-unannotated-endpoints")
    return AuthVerdict("unknown", "", "whether Quarkus denies or restricts this unannotated endpoint by "
                                      "default could not be told")


# -- Quarkus HTTP permissions ----------------------------------------------------

def _path_doubt(model, unit: str, route) -> str:
    """Why `route.path` may not be the path Quarkus matches permissions against."""
    by_dir = units.modules_by_dir(model)
    yaml_read = any(d[1] == "quarkus-config-yaml" for x in _dirs(model, unit) if x in by_dir
                    for d in by_dir[x].effective_dependencies)
    seen: dict[str, set] = {}
    for directory in _dirs(model, unit):
        prefix = f"{directory}/" if directory else ""
        for cv in model.config_for(prefix + "x").entries():
            profiles, key = quarkus._profiles(cv.raw_key.strip())
            key = key.replace('"', "")
            if key not in (*_PATH_KEYS, *_REST_KEYS) or (profiles and profiles <= {"dev", "test"}):
                continue
            where = cv.file[len(prefix):] if cv.file.startswith(prefix) else cv.file
            if where.rsplit("/", 1)[-1].startswith(("application-dev.", "application-test.")):
                continue
            if profiles or "${" in cv.value or where not in quarkus._SOURCES or directory != unit \
                    or where.endswith((".yml", ".yaml")) and not yaml_read:
                return f"{key} at {cv.file}:{cv.line} may or may not apply"
            seen.setdefault(key, set()).add(cv.value.strip())
    if any(len(v) > 1 for v in seen.values()):
        return "a path prefix has conflicting definitions"
    apps = _discovery(model).apps(unit)
    if any(k in seen for k in _REST_KEYS) and any(
            _simple(a.name) == "ApplicationPath" for x in apps for a in x.annotations):
        return "both a configured REST path and @ApplicationPath"
    return ""


def _permission_layer(model, unit: str, route, verb: str) -> AuthVerdict | None:
    q = quarkus.load(model, unit)
    if not q.present:
        return None
    got = quarkus.permission_verdict(q, route.path, verb)
    doubt = _path_doubt(model, unit, route)
    if doubt and (q.permissions or q.reason):
        return AuthVerdict("unknown", "quarkus permissions", f"the full request path is not certain: {doubt}")
    return got


# -- request filters -------------------------------------------------------------

def _binding_types(model, annotations, f) -> list[TypeDecl]:
    """The `@NameBinding` annotations of the repository written directly on an element."""
    out = []
    for a in annotations:
        decl = model.index.resolve_type(a.name, f)
        if decl is not None and decl.kind == "annotation" \
                and any(_simple(x.name) == "NameBinding" for x in decl.annotations):
            out.append(decl)
    return out


def _bound(model, unit: str, route, bindings: list[TypeDecl]) -> str:
    """'yes' | 'maybe' | 'no': whether a name-bound filter applies to the route."""
    found = auth._locate(model, route)
    if found is None or found[2] is None:
        return "maybe"
    t, f, m = found
    c = _controller(model, route) or t
    apps = _discovery(model).apps(unit)

    def on(x: TypeDecl) -> set[int]:
        return {id(b) for b in _binding_types(model, x.annotations, model.index.file_of(x))}

    have = {id(b) for b in _binding_types(model, m.annotations, f)} | (on(t) & on(c))
    if len(apps) == 1:
        have |= on(apps[0])
    wanted = {id(b) for b in bindings}
    if wanted <= have:
        return "yes"
    # somewhere a runtime might still take it from: a supertype, an overridden method, a stereotype
    names = {b.name for b in bindings}
    near = [x for owner in (t, c) for x in [owner, *model.index.supertypes(owner)]] + list(apps)
    written = list(m.annotations) + [a for x in near for a in x.annotations] \
        + [a for x in near for o in x.methods if o.name == m.name for a in o.annotations]
    seen = set()
    for a in written:
        seen |= {_simple(n) for n in model.index.annotation_names(a, f)}
    return "maybe" if names <= seen else "no"


def _principal_checked(model, f, m: Method) -> bool:
    """Every path through the filter that does not abort has found `getUserPrincipal()` non-null."""
    if m.partial or len(m.params) != 1 or _simple(m.params[0].type) != _REQUEST_CONTEXT \
            or model.index.resolve_type(m.params[0].type, f) is not None:
        return False
    ctx = m.params[0].name
    nodes = list(guards._walk(m.body or []))
    if any(d.get("k") == "unknown" for d in nodes):
        return False
    assigned = {(d.get("target") or {}).get("id") for d in nodes if d.get("k") == "assign"}
    if ctx in assigned or any(d.get("k") == "local" and d.get("name") == ctx for d in nodes):
        return False
    local = {s["name"]: s.get("init") for s in m.body or []
             if s.get("k") == "local" and s["name"] not in assigned}

    def call(e, name, receiver, depth=0) -> bool:
        if isinstance(e, dict) and e.get("k") == "name" and e.get("id") in local and depth < 3:
            return call(local[e["id"]], name, receiver, depth + 1)
        return isinstance(e, dict) and e.get("k") == "call" and e.get("name") == name \
            and not e.get("args") and receiver(e.get("obj"))

    def context(e) -> bool:
        return isinstance(e, dict) and e.get("id") == ctx

    def security(e) -> bool:
        return call(e, "getSecurityContext", context)

    def aborts_if_null(c) -> bool:
        if not isinstance(c, dict) or c.get("k") != "bin":
            return False
        if c.get("op") == "||":
            return aborts_if_null(c.get("l")) or aborts_if_null(c.get("r"))
        return c.get("op") == "==" and any(
            isinstance(a, dict) and a.get("k") == "lit" and a.get("t") == "null"
            and call(b, "getUserPrincipal", security) for a, b in ((c["l"], c["r"]), (c["r"], c["l"])))

    def exits(s) -> bool:
        return any(d.get("k") in _EXITS for d in guards._walk(s))

    def aborts(body) -> bool:
        for s in body or []:
            e = s.get("e") if s.get("k") == "expr" else None
            if s.get("k") == "throw" or e and e.get("k") == "call" and e.get("name") == "abortWith" \
                    and context(e.get("obj")):
                return True
            if exits(s):
                return False
        return False

    for s in m.body or []:
        if s.get("k") == "if" and aborts_if_null(s.get("c")) and aborts(s.get("then")):
            return True
        if exits(s):
            return False
    return False


def _principal_is_replaced(model, unit: str) -> bool:
    """Code of the unit can decide what `getUserPrincipal()` returns."""
    if any(d.get("k") == "call" and d.get("name") == "setSecurityContext" for d in _nodes(model, unit)):
        return True
    return any(m.name == "getUserPrincipal" for f in _files(model, unit) for t in iter_types(f)
               for m in t.methods)


def _filter_type(model, g) -> tuple[TypeDecl | None, Method | None]:
    entry = auth._types(model).get(g.qualified)
    if entry is None:
        return None, None
    t = entry[0]
    if g.server:
        return t, next((m for m in t.methods if m.name == g.method and m.line == g.line), None)
    found = guards._find(model, t, "jaxrs_filter")
    return t, found[0][1] if len(found) == 1 else None


def _surely_registered(model, unit: str, r, t: TypeDecl) -> bool:
    f = model.index.file_of(t)
    for a in t.annotations:
        if _simple(a.name) not in _PLAIN_FILTER and not _binding_types(model, [a], f):
            return False
    q = quarkus.load(model, unit)
    apps = _discovery(model).apps(unit)
    listing = any(m.name in ("getClasses", "getSingletons") for a in apps
                  for c in _discovery(model).chain(a)[0] for m in c.methods)
    if q.present:
        excluding = any(cv.raw_key.replace('"', "").rsplit("%", 1)[-1].find("quarkus.arc.exclude") >= 0
                        for cv in model.config_for(f"{unit}/x" if unit else "x").entries())
        return r.how == "provider" and r.module == unit and not listing and not excluding
    if _registered(model, unit, t.name, t):
        return True
    return r.how == "provider" and r.module == unit and len(apps) == 1 and not listing \
        and not _jersey_config(model, apps[0]) and not _dispatched(model, unit) \
        and not _built_in_code(model, unit)


def _filter_layers(model, unit: str, route) -> list[AuthVerdict]:
    dirs = set(_dirs(model, unit))
    grouped: dict[tuple, list] = {}
    for r in guards.registrations(model):
        if r.guard.kind == "jaxrs_filter" and r.module in dirs:
            grouped.setdefault((r.guard.qualified, r.guard.method, r.guard.line), []).append(r)
    out = []
    for regs in grouped.values():
        g = regs[0].guard
        if not g.auth_related or g.verdict == guards.NEVER:
            continue
        where = f"request filter {g.name} ({g.file}:{g.line})"
        t, m = _filter_type(model, g)
        bindings = []
        if t is not None:
            tf = model.index.file_of(t)
            bindings = _binding_types(model, [*t.annotations, *(m.annotations if g.server and m else [])], tf)
        applies = _bound(model, unit, route, bindings) if bindings else "yes"
        if applies == "no":
            continue
        if t is not None and m is not None and not g.server and applies == "yes" \
                and any(_surely_registered(model, unit, r, t) for r in regs) \
                and _principal_checked(model, model.index.file_of(guards._owner_of(model, t, m)), m) \
                and not _principal_is_replaced(model, unit):
            out.append(AuthVerdict("protected", where))
        else:
            out.append(AuthVerdict("unknown", "", f"{where} may enforce auth: {g.reason}"))
    return out


# -- entry point -----------------------------------------------------------------

def layers(model, unit_dir: str, route, verb: str) -> list[AuthVerdict]:
    """What the JAX-RS and Quarkus layers say about one method of a route."""
    out = [_annotation_layer(model, unit_dir, route), _permission_layer(model, unit_dir, route, verb),
           *_filter_layers(model, unit_dir, route)]
    return [v for v in out if v is not None]
