"""Servlet container auth for servlet-stack routes: `web.xml` security constraints,
`@ServletSecurity`, the filters a descriptor declares and whether Spring Security is in the way.

A constraint protects only when it is written in a plain form, is certainly deployed and certainly
covers every path the route stands for; anything else is `unknown` or does not count."""
from __future__ import annotations

import re
from typing import NamedTuple

from checks.javaengine import guards, routes_servlet, security_spring, units, webxml
from checks.javaengine.auth import _RANK, AuthVerdict, _declared, _locate
from checks.javaengine.frontend import lower_file
from checks.javaengine.ir import iter_types
from checks.javaengine.routes_servlet import pattern_kind, servlet_path_of

SERVLET_STACK = ("servlet", "spring", "springdata", "jaxrs")
_SPRING_KINDS = ("spring", "springdata")
_SET_KINDS = ("prefix", "extension", "default")
_MUTATING = ("POST", "PUT", "PATCH", "DELETE")
_CHECKED_VERBS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD")
_OTHER_VERB = "OTHER"                      # stands for any method no constraint names
_METHOD = re.compile(r"[A-Z][A-Z_-]*")
_PROXY = "org.springframework.web.filter.DelegatingFilterProxy"
_PROXY_NAME = "springSecurityFilterChain"
_HIDDEN_METHOD = "org.springframework.web.filter.HiddenHttpMethodFilter"
_DISPATCHER = "org.springframework.web.servlet.DispatcherServlet"
# filters that certainly do not decide who may call
_HARMLESS = frozenset((
    "org.springframework.web.filter.CharacterEncodingFilter", "org.springframework.web.filter.CorsFilter",
    _HIDDEN_METHOD, "org.apache.catalina.filters.CorsFilter",
    "org.apache.catalina.filters.SetCharacterEncodingFilter",
    "org.eclipse.jetty.servlets.GzipFilter", "org.eclipse.jetty.servlets.CrossOriginFilter",
    "net.sf.ehcache.constructs.web.filter.GzipFilter"))
_INITIALIZERS = ("WebApplicationInitializer", "AbstractDispatcherServletInitializer",
                 "AbstractAnnotationConfigDispatcherServletInitializer",
                 "AbstractReactiveWebInitializer")
_PARTLY = "covers only part of this route or cannot be shown to cover it"


class _Entry(NamedTuple):
    """The constraints of one url-pattern."""
    pattern: str
    relation: str
    rank: tuple
    label: str
    constraints: list        # web.xml `Constraint`s, or
    annotation: object       # the `_Annotation` of the route's own servlet


class _Annotation(NamedTuple):
    default: bool            # the class-level constraint restricts
    explicit: bool           # it is written
    methods: dict            # method -> restricts
    label: str
    file: str
    line: int


# -- patterns -------------------------------------------------------------------

def _rank(pattern: str) -> tuple:
    kind = pattern_kind(pattern)
    if kind in ("exact", "context_root"):
        return 3, 0
    if kind == "prefix":
        return 2, len(pattern) - 2
    return (1, 0) if kind == "extension" else (0, 0)


def _templated(segment: str) -> bool:
    return any(c in segment for c in "{*?")


def relation(constraint_pattern: str, route_path: str, kind: str | None = None) -> str:
    """How the paths a url-pattern covers relate to the paths of a route: `full` (all of them),
    `partial`, `maybe` (cannot be told) or `none`. `kind` is the route's `pattern_kind`; without it a
    path of a servlet wildcard form is read as one. `kind="template"` is any other route."""
    c, path = constraint_pattern, route_path
    if servlet_path_of(c) is None:
        return "maybe"
    ck = pattern_kind(c)
    if ck == "default" or c == "/*":
        return "full"
    if kind is None:
        kind = "prefix" if path.endswith("/*") else "extension" if path.startswith("*.") \
            else "default" if path == "/" else "context_root" if path == "" else "template"
    if kind == "default" or (kind != "template" and path == "/*"):
        return "partial"
    if kind == "context_root":
        kind, path = "exact", "/"
    if ck == "context_root":
        if any(_templated(s) for s in path.split("/")):
            return "maybe"
        return "full" if path == "/" else "none"
    if kind == "prefix":
        base = path[:-2]
        if ck == "prefix":
            q = c[:-2]
            if base == q or base.startswith(q + "/"):
                return "full"
            return "partial" if q.startswith(base + "/") else "none"
        if ck == "extension":
            return "partial"
        return "partial" if c == base or c.startswith(base + "/") else "none"
    if kind == "extension":
        if ck == "extension":
            return "full" if c == path else "none"
        if ck == "prefix":
            return "partial"
        return "partial" if c.endswith(path[1:]) else "none"
    segments = path.split("/")
    templated = kind == "template" and any(_templated(s) for s in segments)
    if ck == "prefix":
        for i, want in enumerate(c[:-2].split("/")):
            if i >= len(segments):
                return "maybe" if templated else "none"
            if templated and _templated(segments[i]):
                return "maybe"
            if segments[i] != want:
                return "none"
        return "full"
    if ck == "extension":
        if templated and _templated(segments[-1]):
            tail = segments[-1].rsplit("}", 1)[-1]
            return "none" if "." in tail and not tail.endswith(c[1:]) else "maybe"
        return "full" if path.endswith(c[1:]) else "none"
    if not templated:
        return "full" if c == path else "none"
    literal = re.split(r"[{*?]", path, maxsplit=1)[0]
    return "maybe" if c.startswith(literal.rstrip("/")) else "none"


# -- unit facts -----------------------------------------------------------------

def _disc(model):
    out = model.cache.get("auth_servlet_disc")
    if out is None:
        out = model.cache["auth_servlet_disc"] = routes_servlet._Discovery(model)
    return out


def _descriptors(model, unit: str) -> list:
    """The unit's web.xml files and the fragments of the modules it reaches."""
    dirs = {m.dir for m in routes_servlet._closure(model, unit)}
    return [w for w in webxml.load(model) if (w.module in dirs if w.fragment else w.module == unit)]


def _note(model, text: str) -> None:
    if text not in model.notes:
        model.notes.append(text)


def _counted(model, unit: str) -> list:
    """(descriptor, why it is not certainly in effect or "") for those that are not ignored."""
    stack, _boot, doubt = _disc(model).facts(unit)
    out = []
    for w in _descriptors(model, unit):
        if stack == "embedded" and not doubt:
            if not w.parsed or w.constraints or w.filters:
                _note(model, f"{w.path} is ignored: {units.label(unit)} runs an embedded server, so its "
                             "security constraints and filters are not applied")
            continue
        out.append((w, _disc(model).web_reason(w, unit)))
    return out


def _dispatcher_at_root(model, unit: str) -> bool:
    """Whether the paths of the unit's controllers are certainly context-relative."""
    cache = model.cache.setdefault("auth_servlet_dispatcher", {})
    if unit not in cache:
        stack, boot, _doubt = _disc(model).facts(unit)
        if boot:
            cache[unit] = True     # a servlet path is carried on the route
        else:
            mapped = [s.patterns for w, why in _counted(model, unit) if not why
                      for s in w.servlets if s.cls == _DISPATCHER and s.patterns]
            cache[unit] = bool(mapped) and all(p == ["/"] for p in mapped) \
                and not _subclasses(model, unit, _INITIALIZERS)
    return cache[unit]


def _subclasses(model, unit: str, names: tuple) -> list:
    """The production types of a unit that have one of `names` in their line."""
    dirs = {m.dir for m in routes_servlet._closure(model, unit)}
    out = []
    for f in model.files:
        module = model.module_of(f.path).dir
        if module not in dirs or routes_servlet._is_test_path(f.path[len(module) + 1:] if module else f.path):
            continue
        for t in iter_types(f):
            chain = [t, *model.index.supertypes(t)]
            if any(security_spring.simple(n) in names for c in chain for n in (*c.extends, *c.implements)):
                out.append(t)
    return out


def _suffixed(pattern: str, path: str) -> bool:
    """Whether an exact pattern names a path of the route with a dot-extension added."""
    if pattern_kind(pattern) != "exact":
        return False
    start = pattern.rfind("/") + 1
    return any(ch == "." and i > start and relation(pattern[:i], path, "template") != "none"
               for i, ch in enumerate(pattern))


def _covers(model, unit: str, route, pattern: str) -> str:
    """`relation`, held to what the framework of the route really serves: Spring MVC and JAX-RS also
    answer a trailing slash or suffix, and a controller's path depends on where the dispatcher is."""
    kind = route.meta.get("kind")
    path = route.meta.get("security_path", route.path)
    if kind == "servlet":
        return relation(pattern, path, route.meta.get("pattern_kind") or "exact")
    got = relation(pattern, path, "template")
    if pattern in ("/", "/*"):
        return got
    # suffix and trailing-slash matching let these serve the handler, on a path the route does not name
    if pattern_kind(pattern) == "extension" or pattern == path.rstrip("/") + "/":
        return "maybe"
    if got == "none" and _suffixed(pattern, path):
        return "maybe"
    if kind in _SPRING_KINDS and (route.meta.get("servlet_path") or not _dispatcher_at_root(model, unit)):
        return "maybe"
    if got == "full" and (pattern_kind(pattern) != "prefix" or not path.startswith(pattern[:-1])):
        return "maybe"
    return got


# -- @ServletSecurity -----------------------------------------------------------

def _nested(expr, name: str):
    """The arguments of the annotation `@name(...)` written as an annotation value, or None."""
    if not isinstance(expr, dict) or expr.get("k") != "unknown":
        return None
    ir = lower_file("_nested.java", "class _N { " + str(expr.get("text")) + " void f() {} }")
    try:
        ann = ir.types[0].methods[0].annotations[0]
    except IndexError:
        return None
    return ann.args if ann.name == name and not ir.error_regions else None


def _restricts(model, args: dict, semantic_key: str, f, t):
    """Whether an `@HttpConstraint`/`@HttpMethodConstraint` denies or asks for a role; None: unread."""
    semantic = "PERMIT"
    if semantic_key in args:
        e = args[semantic_key]
        semantic = e.get("name") if e.get("k") == "field" else e.get("id") if e.get("k") == "name" else None
        if semantic not in ("PERMIT", "DENY"):
            return None
    roles = []
    if "rolesAllowed" in args:
        roles = model.index.string_values(args["rolesAllowed"], f, t)
        if roles is None:
            return None
    return bool(roles) or semantic == "DENY"


def _parse_annotation(model, a, f, t) -> _Annotation | None:
    """The `@ServletSecurity` written on `t`, or None when any part cannot be read."""
    if set(a.args) - {"value", "httpMethodConstraints"}:
        return None
    default = explicit = False
    if "value" in a.args:
        args = _nested(a.args["value"], "HttpConstraint")
        if args is None or set(args) - {"value", "rolesAllowed", "transportGuarantee"}:
            return None
        default = _restricts(model, args, "value", f, t)
        if default is None:
            return None
        # the container makes no constraint of a class-level one that says nothing but the defaults
        transport = args.get("transportGuarantee") or {}
        explicit = default or bool(transport) and (transport.get("name") or transport.get("id")) != "NONE"
    methods: dict = {}
    given = a.args.get("httpMethodConstraints")
    if given is not None:
        for e in (given.get("items") or []) if given.get("k") == "array" else [given]:
            args = _nested(e, "HttpMethodConstraint")
            if args is None or set(args) - {"value", "emptyRoleSemantic", "rolesAllowed", "transportGuarantee"} \
                    or "value" not in args:
                return None
            names = model.index.string_values(args["value"], f, t)
            got = _restricts(model, args, "emptyRoleSemantic", f, t)
            if got is None or not names or len(names) != 1 or not _METHOD.fullmatch(names[0]) \
                    or names[0] in methods:
                return None
            methods[names[0]] = got
    return _Annotation(default, explicit, methods, f"@ServletSecurity on {t.name}", f.path, a.line)


def _security_annotation(model, t):
    """(annotation, its class, file) from the servlet class or an in-repo superclass, or None."""
    for c in _disc(model).chain(t)[0]:
        f = model.index.file_of(c)
        for a in c.annotations:
            if a.name.rsplit(".", 1)[-1] == "ServletSecurity" and model.index.resolve_type(a.name, f) is None:
                return a, c, f
    return None


def _annotation_active(model, t, unit: str) -> tuple[str, str]:
    """('yes' | 'no' | 'maybe', why) -- whether the container reads the annotations of `t`."""
    disc = _disc(model)
    stack, boot, doubt = disc.facts(unit)
    if doubt:
        return "maybe", doubt
    module = model.module_of(t.file).dir
    for w, why in _counted(model, unit):
        if w.fragment and w.module != module:
            continue
        if not w.parsed:
            return "maybe", f"{w.path} could not be read"
        if w.metadata_complete:
            return ("maybe", why or f"{w.path} sets metadata-complete") if why or w.fragment else ("no", "")
        if w.absolute_ordering and module != unit:
            return "maybe", f"absolute-ordering in {w.path}"
    if boot:   # a servlet handed over as an instance need not have its annotation processed
        return "maybe", "whether the annotation applies to a servlet that Spring Boot registers is not known"
    if stack != "container":
        return "maybe", "no war packaging or web.xml: whether annotations are read is not known"
    return "yes", ""


def _route_pattern(route) -> str:
    kind = route.meta.get("pattern_kind")
    return "" if kind == "context_root" else route.meta.get("security_path", route.path)


# -- constraints ----------------------------------------------------------------

def _plain(c) -> bool:
    names = [*(c.methods or []), *(c.omissions or [])]
    return bool(c.patterns) and all(servlet_path_of(p) is not None for p in c.patterns) \
        and not (c.methods and c.omissions) and all(_METHOD.fullmatch(n) for n in names)


def _applies(c, verb: str) -> bool:
    if c.methods is not None:
        return verb in c.methods
    return c.omissions is None or verb not in c.omissions


def _group_verdict(e: _Entry, verb: str, deny_uncovered: bool) -> AuthVerdict:
    """What the constraints of one url-pattern say for one method."""
    uncovered = AuthVerdict("protected", f"deny-uncovered-http-methods ({e.label})") if deny_uncovered else \
        AuthVerdict("unprotected", "", f"{verb} is left uncovered by the security constraint on {e.pattern}")
    a = e.annotation
    if a is not None:
        if verb not in a.methods and not a.explicit and a.methods:
            return uncovered
        if a.methods.get(verb, a.default):
            return AuthVerdict("protected", a.label)
        if verb in a.methods or a.explicit:
            return AuthVerdict("public", a.label)
        return AuthVerdict("unprotected", "", f"{a.label} restricts nothing")
    covering = [c for c in e.constraints if _applies(c, verb)]
    if any(c.roles == [] for c in covering):
        return AuthVerdict("protected", e.label)
    if any(c.roles is None for c in covering):
        if any(c.roles for c in covering):
            return AuthVerdict("unprotected", "",
                               f"a security-constraint without auth-constraint cancels the role constraint "
                               f"on {e.pattern} for {verb}")
        return AuthVerdict("public", e.label)
    return AuthVerdict("protected", e.label) if covering else uncovered


def _entries(model, unit: str, route) -> tuple[list[_Entry], bool, str]:
    """(constraint groups that relate to the route, deny-uncovered, why nothing can be decided)."""
    xmls = _counted(model, unit)
    groups: dict[str, list] = {}
    first: dict[str, str] = {}
    exact: set[str] = set()
    deny, doubt = False, ""
    for w, why in xmls:
        if not w.parsed:
            return [], False, f"{w.path} {w.reason}"
        deny = deny or (w.deny_uncovered and not why)
        for c in w.constraints:
            exact.update(c.patterns)
            if not _plain(c):
                return [], False, f"a security constraint in {w.path}:{c.line} is not in a form that is read"
            for p in dict.fromkeys(c.patterns):
                if _covers(model, unit, route, p) == "none":
                    continue
                if why:
                    doubt = doubt or f"security constraint on {p} ({w.path}:{c.line}): {why}"
                groups.setdefault(p, []).append(c)
                first.setdefault(p, f"web.xml security-constraint on {p} ({w.path}:{c.line})")
    out = [_Entry(p, _covers(model, unit, route, p), _rank(p), first[p], cs, None) for p, cs in groups.items()]
    if route.meta.get("kind") == "servlet" and (cls := route.meta.get("servlet_class")):
        t = next((x for x in _disc(model).by_name.get(cls, [])), None)
        found = _security_annotation(model, t) if t is not None else None
        pattern = _route_pattern(route)
        if found is not None and pattern not in exact:
            a, c, f = found
            active, why = _annotation_active(model, t, unit)
            if active == "maybe":
                doubt = doubt or f"@ServletSecurity on {c.name}: {why}"
            elif active == "yes":
                parsed = _parse_annotation(model, a, f, c)
                if parsed is None:
                    doubt = doubt or f"@ServletSecurity on {c.name} could not be read"
                else:
                    out.append(_Entry(pattern, "full", _rank(pattern), parsed.label, [], parsed))
    return out, deny, doubt


def _one_verb(entries: list[_Entry], deny: bool, verb: str) -> AuthVerdict | None:
    full = [e for e in entries if e.relation == "full"]
    others = [e for e in entries if e.relation != "full"]
    if not full:
        if not others:
            return None
        named = "; ".join(f"{e.label} {_PARTLY}" for e in others)
        return AuthVerdict("unprotected", "", named)
    best = max(full, key=lambda e: e.rank)
    got = _group_verdict(best, verb, deny)
    if got.state == "protected":
        for e in others:
            if e.rank >= best.rank and _group_verdict(e, verb, deny).state != "protected":
                return AuthVerdict("unknown", "", f"{e.label} may open part of what {best.pattern} restricts")
    return got


def container_verdict(model, unit_dir: str, route, verb: str) -> AuthVerdict | None:
    """What the container's constraints say for one method, or None when none apply."""
    if route.meta.get("kind") not in SERVLET_STACK:
        return None
    entries, deny, doubt = _entries(model, unit_dir, route)
    if doubt:
        return AuthVerdict("unknown", "", doubt)
    got = _one_verb(entries, deny, verb)
    if got is not None and verb in ("PUT", "PATCH", "DELETE") \
            and any(fd.cls == _HIDDEN_METHOD for fd, _w, _why in _declared_filters(model, unit_dir, route)):
        # that filter turns a POST, which is what the container checks, into this method
        post = _one_verb(entries, deny, "POST") \
            or AuthVerdict("unprotected", "", "no security constraint applies to POST")
        if _RANK[post.state] < _RANK[got.state]:
            got = AuthVerdict(post.state, post.source,
                              f"HiddenHttpMethodFilter lets a POST run {verb}: {post.reason}".rstrip(": "))
    return got


_CONDITIONS = {"params", "headers"}


def _takes_every_head(model, route) -> bool:
    """Whether a route mapped to HEAD alone certainly takes every HEAD request of its path."""
    if route.methods != ["HEAD"] or any(route.meta.get(k) for k in (
            "partial", "path_unresolved", "methods_unresolved", "auth_unresolved", "produces", "consumes")):
        return False
    if route.meta.get("kind") == "servlet":   # a `doHead` that overrides, not an overload of the name
        found = _locate(model, route)
        return found is not None and found[2] is not None and found[2].name == "doHead" \
            and [security_spring.simple(p.type) for p in found[2].params] \
            == ["HttpServletRequest", "HttpServletResponse"]
    declared = _declared(model, route.meta.get("declarations") or ())
    if not declared or route.meta.get("maybe_declarations"):
        return False
    # a condition may sit on any class mapping of the controller's line, not only where it is declared
    cf = model.file(route.meta.get("controller_file") or "")
    ctl = next((x for x in iter_types(cf) if x.qualified == route.meta.get("controller")), None) if cf else None
    if ctl is None:
        return False
    classes = [ctl, *model.index.supertypes(ctl), *(t for _m, t, _f in declared)]
    annotations = [a for m, _t, _f in declared for a in m.annotations] + [a for t in classes for a in t.annotations]
    return not any(_CONDITIONS & set(a.args) for a in annotations)


def _handler_key(route) -> tuple | None:
    owner = route.meta.get("servlet_class") or route.meta.get("controller")
    if not owner:
        return None
    return (route.meta.get("kind"), owner, route.meta.get("controller_file"), route.path,
            route.meta.get("security_path"), bool(route.meta.get("servlet_path")))


def mark_own_head(model, routes) -> None:
    """Flag the GET routes whose HEAD requests certainly go to a handler of their own."""
    own = {_handler_key(r) for r in routes if _takes_every_head(model, r)} - {None}
    for r in routes:
        if _handler_key(r) in own:
            r.meta["own_head"] = True


def with_head(route, methods: list[str]) -> list[str]:
    """`methods` and, where a servlet stack or WebFlux would run the GET handler for it, HEAD."""
    if route.meta.get("kind") in (*SERVLET_STACK, "webflux") and "GET" in methods and "HEAD" not in methods \
            and not route.meta.get("own_head"):
        return [*methods, "HEAD"]
    return methods


def verbs_of(route) -> list[str]:
    """The methods to judge a route by; GET is also asked by HEAD, and a handler that takes every
    method also takes any other."""
    methods = [m.upper() for m in route.methods]
    everything = not methods or route.meta.get("methods_unresolved") or set(_MUTATING + ("GET",)) <= set(methods)
    if everything:
        return list(dict.fromkeys([*methods, *_CHECKED_VERBS, _OTHER_VERB]))
    return with_head(route, methods)


# -- filters ----------------------------------------------------------------------

def _servlet_patterns(model, w, names: list[str]) -> list[str] | None:
    """The url-patterns behind the servlet-names of a filter mapping; None when not all are known."""
    out: list[str] = []
    for name in names:
        found = [p for s in w.servlets if s.name == name for p in s.patterns]
        if not found:
            return None
        out += found
    return out


def _declared_filters(model, unit: str, route) -> list:
    """(filter, descriptor, why it is not certainly in effect) for the descriptor filters that may
    see a request of the route."""
    out = []
    for w, why in _counted(model, unit):
        for fd in w.filters:
            named = _servlet_patterns(model, w, fd.servlet_names)
            if named is not None and all(_covers(model, unit, route, p) == "none"
                                         for p in [*fd.patterns, *named]):
                continue
            out.append((fd, w, why))
    return out


def filter_layer(model, unit_dir: str, route) -> AuthVerdict | None:
    """`unknown` when a filter whose code is not judged elsewhere may decide who gets through."""
    if route.meta.get("kind") not in SERVLET_STACK:
        return None
    disc = _disc(model)
    read = {g.qualified for g in guards.discover(model) if g.kind == "servlet_filter"}
    why: list[str] = []
    for w, reason in _counted(model, unit_dir):
        if not w.parsed:
            why.append(f"{w.path} {w.reason}")
    for fd, w, _reason in _declared_filters(model, unit_dir, route):
        where = f"filter {fd.name} ({w.path}:{fd.line})"
        if fd.cls is None:
            why.append(f"{where} has no filter-class that is read")
        elif fd.cls == _PROXY:
            chains = security_spring.build(model).chains
            if fd.name != _PROXY_NAME or not any(not c.reactive for c in chains):
                why.append(f"{where} delegates to a bean that is not read")
        elif disc.by_name.get(fd.cls.replace("$", ".")):
            if fd.cls.replace("$", ".") not in read:
                why.append(f"{where}: {fd.cls} could not be read as a filter")
        elif fd.cls not in _HARMLESS:
            why.append(f"{where}: {fd.cls} is not in the scan")
    for t in disc.types:   # an annotated filter that is not read as a guard
        f = model.index.file_of(t)
        a = next((x for x in t.annotations if x.name.rsplit(".", 1)[-1] == "WebFilter"
                  and model.index.resolve_type(x.name, f) is None), None)
        if a is None or t.qualified in read or "abstract" in t.modifiers \
                or unit_dir not in units.units_for(model, t.file):
            continue
        values = [model.index.string_values(a.args[k], f, t) for k in ("value", "urlPatterns") if k in a.args]
        if values and all(v is not None for v in values) and "servletNames" not in a.args \
                and all(_covers(model, unit_dir, route, p) == "none" for v in values for p in v):
            continue
        why.append(f"@WebFilter {t.name} ({f.path}:{a.line}) could not be read as a filter")
    return AuthVerdict("unknown", "", "; ".join(dict.fromkeys(why))) if why else None


def web_registrations(model, guard, t) -> list[tuple]:
    """(patterns or None, certain, reason, module) for the descriptor mappings of an in-repo filter."""
    out = []
    for w in webxml.load(model):
        for fd in w.filters:
            if (fd.cls or "").replace("$", ".") != guard.qualified:
                continue
            for unit in (units.units_for(model, w.path) if w.fragment else [w.module]):
                stack, _boot, doubt = _disc(model).facts(unit)
                if stack == "embedded" and not doubt:
                    continue
                named = _servlet_patterns(model, w, fd.servlet_names)
                patterns = None if named is None else [*fd.patterns, *named]
                certain = patterns is not None and not _disc(model).web_reason(w, unit)
                out.append((patterns, certain, f"{w.path.rsplit('/', 1)[-1]} filter-mapping ({w.path}:{fd.line})",
                            w.module))
    return out


def web_filter_certain(model, t) -> bool:
    """A `@WebFilter` is held to the proof a `@WebServlet` is."""
    disc = _disc(model)
    got = [disc.annotation_reason(t, t.qualified, unit) for unit in units.units_for(model, t.file)]
    return bool(got) and not any(got)


# -- Spring Security in front of a servlet-stack route ----------------------------

def _chain_mapped(model, unit: str, route) -> bool:
    """Whether Spring Security is certainly registered for the route in an external container."""
    for w, why in _counted(model, unit):
        if why or not w.parsed:
            continue
        for fd in w.filters:
            if fd.name == _PROXY_NAME and fd.cls == _PROXY and fd.plain \
                    and any(_covers(model, unit, route, p) == "full" for p in fd.request_patterns):
                return True
    disc = _disc(model)
    return any(t.kind == "class" and "abstract" not in t.modifiers and not disc.gate(t)
               and not any(m.name == "getSecurityDispatcherTypes" for m in t.methods)
               for t in _subclasses(model, unit, ("AbstractSecurityWebApplicationInitializer",)))


def limit_url(model, sec, route, unit: str, u: AuthVerdict) -> AuthVerdict:
    """The URL-level verdict, held to where Spring Security really sits for a servlet-stack route."""
    kind = route.meta.get("kind")
    chains = [c for c in sec.chains if not c.reactive]
    if kind not in SERVLET_STACK or not chains or u.state == "unknown":
        return u
    stack, boot, _doubt = _disc(model).facts(unit)
    if not boot:
        if stack == "container" and not _chain_mapped(model, unit, route):
            return AuthVerdict("unknown", "", "no springSecurityFilterChain filter-mapping or "
                               "AbstractSecurityWebApplicationInitializer is shown to cover this route",
                               u.ignored)
        if stack != "container" and kind not in _SPRING_KINDS:
            return AuthVerdict("unknown", "", "it is not shown that Spring Security filters this route",
                               u.ignored)
    if kind == "servlet" and route.meta.get("pattern_kind") in _SET_KINDS and u.state != "unprotected" \
            and (sec.ignoring or any(c.matchers is not None or any(r.patterns is not None for r in c.rules)
                                     for c in chains)):
        return AuthVerdict("unknown", "", "the route stands for a set of paths, and path matchers may "
                           "treat some of them differently", u.ignored)
    return u


# -- JAVA-AUTHZ-007 ----------------------------------------------------------------

def _finding(uncovered: list, what: str, file: str, line: int, certain: bool) -> tuple:
    severity = "high" if set(uncovered) & set(_MUTATING) else "medium"
    return (severity, "Security constraint leaves HTTP methods uncovered",
            f"{what} restricts some HTTP methods only; {', '.join(uncovered)} can be requested without it.",
            file, line, "HIGH" if certain else "REVIEW")


def verb_findings(model) -> list[tuple]:
    """(severity, title, description, file, line, confidence) for constraints that leave methods out."""
    out: dict[tuple, tuple] = {}
    deny_units: set[str] = set()
    for mod in model.modules:
        xmls = [(w, why) for w, why in _counted(model, mod.dir) if w.parsed]
        if any(w.deny_uncovered and not why for w, why in xmls):
            deny_units.add(mod.dir)
            continue
        unclear = _disc(model).facts(mod.dir)[0] == "unclear"
        for w, why in xmls:
            # a descriptor that may not be deployed does not cover what another one leaves out
            everything = [c for o, doubt in xmls if o is w or not doubt for c in o.constraints]
            for i, c in enumerate(w.constraints):
                if c.roles is None or not (c.methods or c.omissions) or not _plain(c):
                    continue
                uncovered = [v for v in _CHECKED_VERBS if any(
                    not any(_applies(o, v) for o in everything if p in o.patterns) for p in c.patterns)]
                if uncovered:
                    out.setdefault((w.path, c.line, tuple(c.patterns), i), _finding(
                        uncovered, f"The security constraint on {', '.join(c.patterns)}", w.path, c.line,
                        not (why or unclear)))
    for t in _disc(model).types:
        f = model.index.file_of(t)
        a = next((x for x in t.annotations if x.name.rsplit(".", 1)[-1] == "ServletSecurity"
                  and model.index.resolve_type(x.name, f) is None), None)
        got = _parse_annotation(model, a, f, t) if a is not None else None
        if got is None or got.default or not any(got.methods.values()):
            continue
        uncovered = [v for v in _CHECKED_VERBS if v not in got.methods]
        for unit in units.units_for(model, t.file):
            active = _annotation_active(model, t, unit)[0]
            if active == "no" or not uncovered or (not got.explicit and unit in deny_units):
                continue
            certain = active == "yes" and _disc(model).facts(unit)[0] != "unclear"
            out.setdefault((f.path, a.line, ()), _finding(uncovered, got.label, f.path, a.line, certain))
    return [out[k] for k in sorted(out)]
