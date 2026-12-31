"""Configuration findings: JAVA-CFG-001 (CORS), JAVA-CFG-002 (security headers), JAVA-CFG-003 (actuator),
JAVA-CFG-004 (dev features), JAVA-CSRF-001, JAVA-INV-001 (API docs, GraphiQL, introspection),
JAVA-INV-002 (old API versions, debug controllers) and JAVA-CRY-002 (HSTS or TLS off).

A finding is certain only when the code or a production setting shows it. Values of dev, test and local
profiles are left out (`Config.get`), and so is code under a `@Profile` that production does not match.
"""
from __future__ import annotations

import re
from xml.parsers import expat

from core.models import Route

from checks.javaengine import auth, config as appconfig, security_spring, sites, units
from checks.javaengine.findings import java_finding
from checks.javaengine.project import _is_test_path
from checks.javaengine.rules_auth import _failed

_HTTP = ("org.springframework.security.config.annotation.web.builders.HttpSecurity",
         "org.springframework.security.config.web.server.ServerHttpSecurity")
_CORS_TYPES = ("org.springframework.web.cors.CorsConfiguration",
               "org.springframework.web.servlet.config.annotation.CorsRegistry",
               "org.springframework.web.servlet.config.annotation.CorsRegistration",
               "org.springframework.web.reactive.config.CorsRegistry",
               "org.springframework.web.reactive.config.CorsRegistration")
_SECURITY_NS = "http://www.springframework.org/schema/security"
_MVC_NS = "http://www.springframework.org/schema/mvc"
_PLACEHOLDER = re.compile(r"\$\{([^:{}]+)(?::([^{}]*))?\}")
_ANY_HOST = re.compile(r"(?:[a-z]+|\*)://\*(?::(?:\*|\d+|\[\*\]))?")
_SENSITIVE = ("env", "heapdump", "threaddump", "configprops", "beans", "mappings", "loggers", "httptrace",
              "httpexchanges", "shutdown", "jolokia", "gateway", "logfile", "sessions")
_SEVERE = {"env", "heapdump", "shutdown", "jolokia", "gateway", "*"}
_OTHER_SECURITY = ("shiro", "sa-token", "keycloak", "pac4j", "apereo", "cas-client")
_BOOT_1 = re.compile(r"spring-boot-starter-parent</artifactId>\s*<version>1\.|springBootVersion\s*=\s*['\"]1\.")
_VERSION = re.compile(r"v(\d{1,3})")
_DEBUG_NAME = re.compile(r"Debug|^Test[A-Z]|Test(?:Controller|Resource|Servlet|Api|Endpoint)$")


def check(model, routes) -> list:
    out: list = []
    for name, fn in (("CORS", _cors), ("CSRF", _csrf), ("security header", _headers),
                     ("TLS", _tls), ("actuator", _actuator), ("dev feature", _dev),
                     ("API inventory", _inventory)):
        try:
            out.extend(fn(model, routes))
        except Exception as exc:  # noqa: BLE001  (one rule crashing must not hide the others)
            _failed(model, f"configuration check ({name})", exc)
    seen, unique = set(), []
    for f in sorted(out, key=lambda f: f.confidence is not None):   # a certain one wins its place
        key = (f.check_id, f.file, f.line)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique


def _finding(check_id, severity, title, description, file, line, sure=True, route=None):
    return java_finding(check_id, severity, title, description, file, line, route=route,
                        confidence=None if sure else "REVIEW")


# -- shared ------------------------------------------------------------------

def _text(model, rel: str) -> str:
    cache = model.cache.setdefault("config_texts", {})
    if rel not in cache:
        cache[rel] = appconfig.read_text_safe(model.root / rel)
    return cache[rel]


def _lines(model, rel: str) -> list[str]:
    cache = model.cache.setdefault("config_lines", {})
    if rel not in cache:
        cache[rel] = _text(model, rel).split("\n")
    return cache[rel]


def _at(model, rel: str, start: int, token: str, span: int = 60) -> int:
    """The line at or after `start` that writes `token`: the lowered tree gives every call of a fluent
    chain the line the chain starts on."""
    lines = _lines(model, rel)
    for i in range(max(start - 1, 0), min(len(lines), start + span)):
        if token in lines[i]:
            return i + 1
    return start


def _scope(model, body) -> str:
    """'prod', 'nonprod' (a `@Profile` production does not match) or 'conditional'."""
    anns = list(body.m.annotations)
    t, seen = body.t, set()
    while t is not None and id(t) not in seen:
        seen.add(id(t))
        anns += t.annotations
        t = model.index.resolve_type(t.outer, body.f) if t.outer else None
    state = "prod"
    for a in anns:
        name = sites.simple(a.name)
        if name == "Profile":
            values = model.index.string_values(a.args.get("value") or {}, body.f, body.t)
            if not values:
                state = "conditional"
            elif not any(appconfig._profile_matches(v) for v in values):
                return "nonprod"
        elif name.startswith("Conditional"):
            state = "conditional"
    return state


def _where(body) -> str:
    """`Type.method`; an anonymous class has no name of its own."""
    name = body.t.name
    return body.m.name if name.startswith("$") else f"{name}.{body.m.name}"


def _branches(body) -> set[int]:
    """ids of the nodes that run only on some paths (inside an if, switch, loop or ?:)."""
    cache = getattr(body, "_branches", None)
    if cache is None:
        cache = body._branches = set()
        stack = [(body.m.body or [], False)]
        while stack:
            n, inside = stack.pop()
            if isinstance(n, list):
                stack.extend((x, inside) for x in n)
            elif isinstance(n, dict):
                if inside:
                    cache.add(id(n))
                forks = n.get("k") in ("if", "switch", "cond", "for", "foreach", "while")
                stack.extend((v, inside or (forks and key not in ("c", "e", "iter", "init")))
                             for key, v in n.items() if key != "anon" and isinstance(v, (dict, list)))
    return cache


def _only_tests(body, node, name: str | None) -> bool:
    """Every condition around `node` looks at the variable `name` and nothing else."""
    if name is None:
        return False
    for n in sites.walk(body.m.body or []):
        if n.get("k") in ("if", "switch", "cond", "for", "foreach", "while") \
                and any(x is node for x in sites.walk(n)):
            names = {x["id"] for x in sites.walk(n.get("c")) if x.get("k") == "name"}
            if n.get("k") != "if" or names != {name}:
                return False
    return True


def _sure(model, body, node) -> bool | None:
    """True: always runs in production. False: only on a condition. None: not in production."""
    scope = _scope(model, body)
    if scope == "nonprod":
        return None
    return scope == "prod" and id(node) not in _branches(body)


def _root(node):
    """The leftmost receiver of a call chain."""
    while isinstance(node, dict) and node.get("k") == "call" and node.get("obj") is not None:
        node = node["obj"]
    return node


def _parents(body) -> dict[int, object]:
    """id(receiver) -> the site that calls on it."""
    cache = getattr(body, "_parents", None)
    if cache is None:
        cache = body._parents = {id(s.node["obj"]): s for s in body.calls
                                 if s.node["k"] == "call" and s.node.get("obj") is not None}
    return cache


def _on_http(site, depth: int = 0) -> bool:
    """The call chain starts at an HttpSecurity or ServerHttpSecurity, directly or through a lambda of one."""
    root = _root(site.node)
    if not isinstance(root, dict) or root.get("k") != "name" or depth > 8:
        return False
    if sites.is_type(site.body, site.body.type_of(root), *_HTTP):
        return True
    for i, node in enumerate(site.inside):
        if node.get("k") == "lambda" and root["id"] in (node.get("params") or []):
            by_node = getattr(site.body, "_by_node", None)
            if by_node is None:
                by_node = site.body._by_node = {id(s.node): s for s in site.body.calls}
            outer = by_node.get(id(site.inside[i + 1])) if i + 1 < len(site.inside) else None
            return outer is not None and _on_http(outer, depth + 1)
    return False


def _applied(site, direct: bool = False) -> list[tuple[str, dict]]:
    """(name, call) of what is done to the configurer that `site` (csrf, headers ...) returns or is given.
    `direct` keeps only calls on the configurer itself, not on a sub-configurer of it."""
    args = site.args
    out: list[tuple[str, dict]] = []
    if not args:                                        # fluent: x.csrf().disable()
        parents, node = _parents(site.body), site.node
        while (s := parents.get(id(node))) is not None and s.name != "and":
            out.append((s.name, s.node))
            node = s.node
            if direct:
                break
        return out
    arg = args[0]
    if arg.get("k") == "mref":
        return [(arg["name"], site.node)]
    if arg.get("k") != "lambda" or len(arg.get("params") or []) != 1:
        return out
    param = arg["params"][0]
    for n in sites.walk(arg.get("body")):
        if n.get("k") != "call":
            continue
        start = n.get("obj") if direct else _root(n)
        if isinstance(start, dict) and start.get("k") == "name" and start["id"] == param:
            out.append((n["name"], n))
    return out


def _enabled(body, *names) -> list:
    """The calls that turn a login or session feature on in this method."""
    return [s for s in body.calls if s.name in names and _on_http(s)
            and not any(n == "disable" for n, _ in _applied(s, direct=True))]


def _http_bodies(model) -> list:
    cached = model.cache.get("config_http_bodies")
    if cached is None:
        cached = model.cache["config_http_bodies"] = [
            b for b in sites.bodies(model) if any(_on_http(s) for s in b.calls)]
    return cached


def _reach(model, mod) -> list:
    by_dir = units.modules_by_dir(model)
    return [by_dir[d] for d in units.reach(model, mod.dir).paths]


def _artifacts(model, mod) -> set[str]:
    cache = model.cache.setdefault("config_artifacts", {})
    if mod.dir not in cache:
        cache[mod.dir] = {a for m in _reach(model, mod) for _, a, _ in m.effective_dependencies}
    return cache[mod.dir]


def _any_rel(mod) -> str:
    return f"{mod.dir}/x" if mod.dir else "x"


def _config(model, mod):
    return model.config_for(_any_rel(mod))


def _value(cv) -> tuple[str | None, bool]:
    """(the value of a setting, True when it is written out). A `${VAR:default}` gives the default,
    which the environment can replace; a plain placeholder gives None."""
    if "${" not in cv.value and not re.search(r"@[\w.]+@", cv.value):
        return cv.value.strip(), True
    m = _PLACEHOLDER.fullmatch(cv.value.strip())
    return (m.group(2).strip(), False) if m and m.group(2) is not None else (None, False)


def _setting(config, key: str) -> tuple[str, bool, object]:
    """(lower-case production value or "", written out, ConfigValue or None)."""
    cv = config.get(key)
    if cv is None:
        return "", True, None
    text, literal = _value(cv)
    return (text or "").lower(), literal, cv


def _items(config, key: str) -> tuple[list[str], bool, object]:
    """(production items of a list setting, all written out, first ConfigValue or None)."""
    got = config.get_list(key) or []
    out, literal = [], True
    for cv in got:
        text, sure = _value(cv)
        literal = literal and sure
        out += [p.strip() for p in (text or "").split(",") if p.strip()]
    return out, literal, got[0] if got else None


def _module_files(model, mod, *suffixes) -> list[str]:
    by_module = model.cache.get("config_files")
    if by_module is None:
        by_module = model.cache["config_files"] = {}
        for r in model.all_files:
            where = model.module_of(r).dir
            if not _is_test_path(r[len(where) + 1:] if where else r):
                by_module.setdefault(where, []).append(r)
    return [r for r in by_module.get(mod.dir, ()) if r.lower().endswith(suffixes)]


def _xml(model) -> list[tuple[str, list]]:
    """(file, elements) of the Spring Security and MVC XML files; an element is
    (namespace, name, attributes, line, parent index)."""
    cached = model.cache.get("config_xml")
    if cached is not None:
        return cached
    cached = model.cache["config_xml"] = []
    for mod in model.modules:
        for rel in _module_files(model, mod, ".xml"):
            text = _text(model, rel)
            if _SECURITY_NS not in text and _MVC_NS not in text:
                continue
            elements: list = []
            stack: list[int] = []
            parser = expat.ParserCreate(namespace_separator=" ")

            def start(name, attrs, parser=parser, elements=elements, stack=stack):
                ns, _, local = name.rpartition(" ")
                elements.append((ns, local, attrs, parser.CurrentLineNumber, stack[-1] if stack else -1))
                stack.append(len(elements) - 1)

            parser.StartElementHandler = start
            parser.EndElementHandler = lambda _n, stack=stack: stack.pop()
            try:
                parser.Parse((model.root / rel).read_bytes(), True)
            except (expat.ExpatError, OSError):
                model.notes.append(f"{rel} is not readable XML; its security settings were not checked")
                continue
            cached.append((rel, elements))
    return cached


def _xml_chains(model):
    """(file, <http> element, its descendants)."""
    for rel, elements in _xml(model):
        owner: dict[int, int] = {}
        children: dict[int, list] = {}
        for i, (ns, name, attrs, line, parent) in enumerate(elements):
            top = owner.get(parent, -1)
            if top >= 0:
                owner[i] = top
                children[top].append(elements[i])
            elif ns == _SECURITY_NS and name == "http":
                owner[i] = i
                children[i] = []
        for i, kids in children.items():
            yield rel, elements[i], kids


# -- access to a path --------------------------------------------------------

def _access(model, mod, path: str) -> str:
    """'protected', 'public' or 'unknown' for a GET of `path` in the application(s) of `mod`."""
    cache = model.cache.setdefault("config_access", {})
    key = (mod.dir, path)
    if key not in cache:
        try:
            sec = security_spring.build(model)
            rel = next((f.path for f in model.files if model.module_of(f.path).dir == mod.dir), _any_rel(mod))
            reactive = bool(sec.chains) and all(c.reactive for c in sec.chains)
            route = Route(path, ["GET"], "<framework endpoint>", rel, 1,
                          meta={"kind": "webflux" if reactive else "spring"})
            state = auth.resolve(model, sec, route).state
            state = state if state in ("protected", "unknown") else "public"
            if state == "public" and any(x in a for a in _artifacts(model, mod) for x in _OTHER_SECURITY):
                state = "unknown"       # a library the security model does not read may guard it
            cache[key] = state
        except Exception as exc:  # noqa: BLE001
            _failed(model, "configuration check (access)", exc)
            cache[key] = "unknown"
    return cache[key]


def _worst(states) -> str:
    states = set(states)
    return "public" if "public" in states else "unknown" if "unknown" in states else "protected"


# -- CORS ----------------------------------------------------------------------

_ORIGIN_SETTERS = {"allowedOrigins": False, "allowedOriginPatterns": True, "setAllowedOrigins": False,
                   "setAllowedOriginPatterns": True, "addAllowedOrigin": False, "addAllowedOriginPattern": True}
_CREDENTIALS = ("allowCredentials", "setAllowCredentials")
_CORS_TITLE = "CORS lets other sites read responses"


def _broad(value: str) -> bool:
    return value in ("*", "/.*/", "/.+/") or bool(_ANY_HOST.fullmatch(value))


def _cors_verdict(values, patterns, creds, unresolved) -> tuple[str, bool, str] | None:
    """(severity, certain, what). `creds` is True, False or None (unreadable)."""
    every = [*values, *patterns]
    anyhost = [p for p in patterns if _broad(p)] + [v for v in values if v.startswith("/") and _broad(v)]
    null = "null" in every
    star = "*" in values
    if creds is not False and (anyhost or null):
        who = 'the "null" origin (sandboxed frames send it)' if null and not anyhost else "any origin"
        if creds:
            return "high", True, f"{who} is allowed together with credentials, so another site can read " \
                                 "responses as the logged-in user"
        return "medium", False, f"{who} is allowed and it could not be read whether credentials are too"
    if creds and star:
        return "medium", False, ('origin "*" is set together with credentials: Spring 5.3 and later reject '
                                 "this at runtime, older versions answer with the caller's origin. Check the "
                                 "version, and do not move to origin patterns to silence the error")
    if star or anyhost or null:
        return "low", False, ("any origin is allowed, without credentials. Check that nothing returned here "
                              "relies on the caller's network position or on a credential the page can send")
    if unresolved and creds is not False:
        return "medium", False, ("credentials are allowed and the list of origins could not be read. Check "
                                 "where it comes from and that it cannot hold a wildcard")
    return None


def _expr_origins(model, site, expr) -> tuple[list[str], bool, bool]:
    """(origins, something unread, all written out) of one argument."""
    body = site.body
    env = security_spring._local_env(body.m)
    expr = security_spring._normalize(expr, env)
    if isinstance(expr, dict) and expr.get("k") == "call" and (
            expr["name"] in ("singletonList", "singleton")
            or (expr.get("obj") is None and expr["name"] in ("asList", "of")
                and any(i.rsplit(".", 1)[-1] in (expr["name"], "*") for i in body.f.static_imports))):
        expr = {"k": "array", "items": expr.get("args") or []}
    if isinstance(expr, dict) and expr.get("k") == "array":
        out, unread, literal = [], False, True
        for item in expr.get("items") or []:
            got = _expr_origins(model, site, item)
            out, unread, literal = out + got[0], unread or got[1], literal and got[2]
        return out, unread, literal
    name = None
    if isinstance(expr, dict) and expr.get("k") == "name":
        name = expr["id"]
    elif isinstance(expr, dict) and expr.get("k") == "field" and (expr.get("obj") or {}).get("k") == "this":
        name = expr["name"]
    fld = next((x for x in body.t.fields if x.name == name), None) if name else None
    ann = sites.annotation(fld.annotations, "Value") if fld else None
    if ann is not None:
        got = model.index.string_values(ann.args.get("value") or {}, body.f, body.t)
        m = _PLACEHOLDER.fullmatch(got[0]) if got and len(got) == 1 else None
        if m is None:
            return [], True, False
        cv = model.config_for(body.f.path).get(m.group(1))
        if cv is not None:
            text, literal = _value(cv)
        else:
            text, literal = m.group(2), False
        if text is None:
            return [], True, False
        return [p.strip() for p in text.split(",") if p.strip()], False, literal
    got = sites.strings(site, expr, model)
    return (got, False, True) if got is not None else ([], True, False)


def _bool(expr) -> bool | None:
    if isinstance(expr, dict) and expr.get("k") == "field" and expr.get("name") in ("TRUE", "FALSE"):
        return expr["name"] == "TRUE"
    v = sites.literal(expr)
    return v if isinstance(v, bool) else None


def _cors_group(site) -> tuple:
    node = site.node.get("obj")
    while isinstance(node, dict) and node.get("k") == "call" and node["name"] != "addMapping":
        node = node.get("obj")
    if site.name == "addMapping":
        kept = next((n["name"] for n in sites.walk(site.body.m.body or [])
                     if n.get("k") == "local" and n.get("init") is site.node), None)
        if kept:
            return ("name", kept)
        node = site.node
    if isinstance(node, dict) and node.get("k") == "name":
        return ("name", node["id"])
    if isinstance(node, dict) and node.get("k") == "field":
        return ("name", node["name"])
    return ("node", id(node))


def _cors_proven(site) -> bool:
    root = _root(site.node)
    if isinstance(root, dict) and root.get("k") == "new":
        return sites.is_type(site.body, site.body.type_of(root), *_CORS_TYPES)
    return isinstance(root, dict) and sites.is_type(site.body, site.body.type_of(root), *_CORS_TYPES)


def _cors_code(model) -> list:
    groups: dict = {}
    names = [*_ORIGIN_SETTERS, *_CREDENTIALS, "applyPermitDefaultValues", "addMapping"]
    for s in sites.sites(model, *names):
        groups.setdefault((id(s.body), _cors_group(s)), []).append(s)
    out = []
    for group in groups.values():
        setters = [s for s in group if s.name in _ORIGIN_SETTERS]
        mapping = next((s for s in group if s.name == "addMapping"
                        and sites.is_type(s.body, s.owner, *_CORS_TYPES)), None)
        default = next((s for s in group if s.name == "applyPermitDefaultValues"), mapping)
        if not setters and default is None:
            continue
        first = setters[0] if setters else default
        body = first.body
        sure = _sure(model, body, first.node)
        if sure is None:
            continue
        values, patterns, unread = [], [], False
        for s in setters:
            for a in s.args:
                got, lost, literal = _expr_origins(model, s, a)
                (patterns if _ORIGIN_SETTERS[s.name] else values).extend(got)
                unread = unread or lost
                sure = sure and literal
        if not setters:
            values = ["*"]
        flags = [_bool(s.args[0]) if s.args else None for s in group if s.name in _CREDENTIALS]
        creds = False if not flags or flags[-1] is False else flags[-1]
        verdict = _cors_verdict(values, patterns, creds, unread)
        if verdict is None:
            continue
        severity, certain, what = verdict
        certain = certain and sure and _cors_proven(first)
        out.append(_finding("JAVA-CFG-001", severity, _CORS_TITLE, f"In {_where(body)}, {what}.",
                            body.f.path, _at(model, body.f.path, first.line, first.name), certain))
    return out


def _cors_annotations(model) -> list:
    out = []
    for f in model.files:
        for t in security_spring.iter_types(f):
            places = [(a, None) for a in t.annotations]
            places += [(a, m) for m in t.methods for a in m.annotations]
            for a, m in places:
                if sites.simple(a.name) != "CrossOrigin":
                    continue
                body = sites.Body(f, t, m or sites.Method("", [], None, [], set(), [], a.line, a.line, a.line))
                sure = _sure(model, body, None)
                if sure is None:
                    continue
                host = sites.Site(body, {"line": a.line}, "CrossOrigin", None, ())
                values, patterns, unread = [], [], False
                for key, into in (("value", values), ("origins", values), ("originPatterns", patterns)):
                    if key in a.args:
                        got, lost, literal = _expr_origins(model, host, a.args[key])
                        into.extend(got)
                        unread, sure = unread or lost, sure and literal
                if not {"value", "origins", "originPatterns"} & set(a.args):
                    values = ["*"]
                creds: bool | None = False
                if "allowCredentials" in a.args:
                    got = model.index.string_values(a.args["allowCredentials"], f, t)
                    creds = {"true": True, "false": False, "": False}.get(got[0].lower()) \
                        if got and len(got) == 1 else None
                verdict = _cors_verdict(values, patterns, creds, unread)
                if verdict is None:
                    continue
                severity, certain, what = verdict
                certain = certain and sure and \
                    "org.springframework.web.bind.annotation.CrossOrigin" in _qualified(f, a.name)
                where = f"{t.name}.{m.name}" if m else t.name
                out.append(_finding("JAVA-CFG-001", severity, _CORS_TITLE,
                                    f"On @CrossOrigin of {where}, {what}.", f.path, a.line, certain))
    return out


def _qualified(f, name: str) -> set[str]:
    if "." in name:
        return {name}
    return {i for i in f.imports if i.endswith("." + name)} \
        or {i[:-1] + name for i in f.imports if i.endswith(".*")}


_SERVLET_RESPONSE = ("jakarta.servlet.http.HttpServletResponse",)
_RESPONSES = (*_SERVLET_RESPONSE, "org.springframework.http.server.reactive.ServerHttpResponse",
              "org.springframework.http.server.ServerHttpResponse",
              "jakarta.ws.rs.container.ContainerResponseContext", "org.springframework.http.HttpHeaders")
_REQUESTS = ("jakarta.servlet.http.HttpServletRequest", "jakarta.ws.rs.container.ContainerRequestContext",
             "org.springframework.http.server.reactive.ServerHttpRequest", "org.springframework.http.HttpHeaders",
             "org.springframework.http.server.ServerHttpRequest", "jakarta.ws.rs.core.HttpHeaders")
_HEADER_WRITES = ("setHeader", "addHeader", "header", "add", "set", "putSingle", "put",
                  "setAccessControlAllowOrigin", "setAccessControlAllowCredentials")
_ALLOW_ORIGIN = "access-control-allow-origin"
_ALLOW_CREDENTIALS = "access-control-allow-credentials"


def _header_writes(model):
    """(site, header name, value expression) of CORS response headers."""
    for s in sites.sites(model, *_HEADER_WRITES):
        if s.name.startswith("setAccessControl"):
            if len(s.args) == 1:
                yield s, _ALLOW_ORIGIN if s.name.endswith("Origin") else _ALLOW_CREDENTIALS, s.args[0]
            continue
        if len(s.args) != 2:
            continue
        got = sites.strings(s, s.args[0], model)
        if got and len(got) == 1 and got[0].lower() in (_ALLOW_ORIGIN, _ALLOW_CREDENTIALS):
            yield s, got[0].lower(), s.args[1]


def _proven_in_chain(body, node, types) -> bool:
    while isinstance(node, dict):
        if sites.is_type(body, body.type_of(node), *types):
            return True
        node = node.get("obj")
    return False


def _origin_read(body, expr) -> dict | None:
    """The call that reads the request's Origin header, when `expr` is one."""
    if not isinstance(expr, dict) or expr.get("k") != "call":
        return None
    if expr["name"] == "getOrigin":
        return expr
    args = expr.get("args") or []
    if expr["name"] in ("getHeader", "getHeaderString", "getFirst", "getFirstHeader") and len(args) == 1 \
            and str(sites.literal(args[0])).lower() == "origin":
        return expr
    return None


def _assigned(body) -> dict[str, list]:
    out: dict[str, list] = {}
    for n in sites.walk(body.m.body or []):
        if n.get("k") == "local" and n.get("init") is not None:
            out.setdefault(n["name"], []).append(n["init"])
        elif n.get("k") == "assign" and (n.get("target") or {}).get("k") == "name":
            out.setdefault(n["target"]["id"], []).append(n.get("value"))
    return out


def _origin_check(body, name: str) -> str:
    """How conditions treat the variable: 'exact' (an allow-list), 'weak' (something else) or ''."""
    def is_name(e) -> bool:
        return isinstance(e, dict) and e.get("k") == "name" and e["id"] == name

    found = ""
    for n in sites.walk(body.m.body or []):
        if n.get("k") not in ("if", "cond"):
            continue
        for c in sites.walk(n.get("c")):
            if c.get("k") != "call":
                continue
            obj, args = c.get("obj"), c.get("args") or []
            if not (is_name(obj) or any(map(is_name, args))) or c["name"] in ("isEmpty", "isBlank", "hasText"):
                continue
            kind = body.type_of(obj) or ""
            exact = (c["name"] == "contains" and any(map(is_name, args)) and kind.startswith("java.util.")) \
                or (c["name"] in ("equals", "equalsIgnoreCase")
                    and any(isinstance(x, dict) and x.get("k") == "lit" for x in [obj, *args]))
            if not exact:
                return "weak"
            found = "exact"
    return found


def _cors_headers(model) -> list:
    writes = list(_header_writes(model))
    credentials: dict[int, bool | None] = {}
    files: set[str] = set()
    for s, name, value in writes:
        if name == _ALLOW_CREDENTIALS:
            got = sites.strings(s, value, model)
            text = got[0].lower() if got and len(got) == 1 else None
            flag = _bool(value) if text is None else text == "true"
            if flag is not False:
                credentials[id(s.body)] = flag
                files.add(s.file)
    out = []
    for s, name, value in writes:
        if name != _ALLOW_ORIGIN:
            continue
        body = s.body
        sure = _sure(model, body, s.node)
        if sure is None:
            continue
        creds = credentials.get(id(body), None if s.file in files else False)
        variable = value["id"] if value.get("k") == "name" else None
        candidates = _assigned(body).get(variable, []) if variable else [value]
        read = next((r for r in (_origin_read(body, c) for c in candidates) if r), None)
        if read is not None:
            sure = sure or (_scope(model, body) == "prod" and _only_tests(body, s.node, variable))
            check_kind = _origin_check(body, variable) if variable else ""
            if check_kind == "exact":
                continue
            if creds is False:
                severity, certain, what = "low", False, \
                    "the request's Origin is echoed back, without credentials. Check which origins should read this"
            elif check_kind == "weak":
                severity, certain, what = "medium", False, \
                    "the request's Origin is echoed back after a check that is not an exact allow-list. " \
                    "Verify that no other origin passes it"
            else:
                severity, what = "high", \
                    "the request's Origin is echoed back with credentials allowed, so any site can read " \
                    "responses as the logged-in user"
                certain = creds is True and sure and _proven_in_chain(body, s.node.get("obj"), _RESPONSES) \
                    and _proven_in_chain(body, read.get("obj"), _REQUESTS)
        else:
            got = sites.strings(s, value, model)
            if got is None:
                if creds is False:
                    continue
                verdict = _cors_verdict([], [], creds, True)
            else:
                verdict = _cors_verdict([g for g in got if g != "*"], [g for g in got if g == "*"],
                                        False if "*" in got else creds, False)
            if verdict is None:
                continue
            severity, certain, what = verdict
            certain = certain and sure and _proven_in_chain(body, s.node.get("obj"), _RESPONSES)
        out.append(_finding("JAVA-CFG-001", severity, _CORS_TITLE, f"In {body.t.name}.{body.m.name}, {what}.",
                            s.file, _at(model, s.file, s.line, s.name), certain))
    return out


def _cors_config(model) -> list:
    out = []
    for mod in model.modules:
        config = _config(model, mod)
        groups = [("management.endpoints.web.cors", "the actuator endpoints"),
                  ("spring.graphql.cors", "the GraphQL endpoint")]
        for prefix in ("spring.cloud.gateway.globalcors", "spring.cloud.gateway.server.webflux.globalcors"):
            groups += [(base, "the gateway") for base in sorted(
                {re.sub(r"\.allowedorigin(?:s|patterns)(?:\[\d+\])?$", "", k) for k in config.keys(prefix)
                 if re.search(r"\.allowedorigin(?:s|patterns)(?:\[\d+\])?$", k)})]
        quarkus = "true" in (_setting(config, "quarkus.http.cors")[0], _setting(config, "quarkus.http.cors.enabled")[0])
        if quarkus:
            groups.append(("quarkus.http.cors", "the application"))
        for base, what_of in groups:
            own = base == "quarkus.http.cors"
            values, literal, cv = _items(config, f"{base}.origins" if own else f"{base}.allowed-origins")
            patterns, lit2, cv2 = ([], True, None) if own else _items(config, f"{base}.allowed-origin-patterns")
            cv = cv or cv2
            if cv is None:
                continue
            flag, lit3, flag_cv = _setting(config, f"{base}.access-control-allow-credentials" if own
                                           else f"{base}.allow-credentials")
            creds = False if flag_cv is None or flag == "false" else True if flag == "true" else None
            verdict = _cors_verdict(values, patterns, creds, not (literal and lit2))
            if verdict is None:
                continue
            severity, certain, what = verdict
            out.append(_finding("JAVA-CFG-001", severity, _CORS_TITLE, f"In the CORS settings of {what_of}, {what}.",
                                cv.file, cv.line, certain and literal and lit2 and lit3))
    for rel, elements in _xml(model):
        for ns, name, attrs, line, _parent in elements:
            if ns != _MVC_NS or name != "mapping" or not ({"allowed-origins", "allowed-origin-patterns"} & set(attrs)):
                continue
            split = lambda key: [p.strip() for p in attrs.get(key, "").split(",") if p.strip()]  # noqa: E731
            flag = attrs.get("allow-credentials", "false").lower()
            verdict = _cors_verdict(split("allowed-origins"), split("allowed-origin-patterns"),
                                    {"true": True, "false": False}.get(flag), False)
            if verdict:
                severity, certain, what = verdict
                out.append(_finding("JAVA-CFG-001", severity, _CORS_TITLE, f"In the XML CORS mapping, {what}.",
                                    rel, line, certain))
    return out


def _cors(model, routes) -> list:
    return _cors_annotations(model) + _cors_code(model) + _cors_headers(model) + _cors_config(model)


# -- CSRF ----------------------------------------------------------------------

_COOKIE_LOGIN = ("formLogin", "oauth2Login", "saml2Login", "rememberMe")
_FILTERS = ("addFilter", "addFilterBefore", "addFilterAfter", "addFilterAt")


def _stateless(body) -> bool:
    for s in body.calls:
        if s.name == "sessionCreationPolicy" and s.args:
            a = s.args[0]
            if "STATELESS" in (a.get("name"), a.get("id")):
                return True
        if s.name == "securityContextRepository" and s.args \
                and "NoOpServerSecurityContextRepository" in security_spring._render(s.args[0]):
            return True
    return False


def _cookie_filter(model, body) -> str:
    """The name of a filter added to this chain that reads cookies or the session, else ""."""
    for s in _enabled(body, *_FILTERS):
        decl = model.index.resolve_type(body.type_of(s.args[0]) or "", body.f) if s.args else None
        if decl is None:
            continue
        for other in sites.bodies(model):
            if other.t.qualified == decl.qualified and any(
                    c.name in ("getCookies", "getSession") or (c.name == "getCookie") for c in other.calls):
                return decl.name
    return ""


def _opaque(body) -> bool:
    """The builder is configured somewhere this method does not show."""
    for s in body.calls:
        if s.name in ("apply", "with") and _on_http(s):
            return True
        if any(a.get("k") == "name" and sites.is_type(body, body.type_of(a), *_HTTP) for a in s.args):
            return True
    return False


def _csrf_login(model, body) -> tuple[str, bool, str] | None:
    """(severity, certain, why CSRF off matters) for one chain method, None when it is normal."""
    cookie = sorted({s.name for s in _enabled(body, *_COOKIE_LOGIN)})
    stateless = _stateless(body)
    if cookie:
        listed = ", ".join(cookie)
        if stateless and "rememberMe" not in cookie:
            return "medium", False, (f"the chain enables {listed} and is STATELESS. Check whether any cookie or "
                                     "session still logs the user in")
        return "medium", True, (f"the chain logs users in with {listed}, so the browser sends the login with "
                                "requests another site makes")
    if _enabled(body, "x509"):
        return "medium", False, "the chain uses client certificates, which a browser sends by itself"
    if _enabled(body, "httpBasic"):
        return "low", False, ("the chain uses HTTP Basic, which a browser resends by itself once typed. Check "
                              "that no browser uses this API")
    if any(s.name == "bearerTokenResolver" for s in body.calls):
        return "medium", False, "the bearer token is read by custom code. Check that it is not read from a cookie"
    name = _cookie_filter(model, body)
    if name:
        return "medium", False, f"the filter {name} reads cookies or the session, which may be the login"
    if stateless:
        return None
    if _enabled(body, "oauth2ResourceServer") and not _enabled(body, *_FILTERS) and not _opaque(body):
        return None
    return "medium", False, ("the kind of login this chain uses could not be told. If a session or cookie "
                             "identifies the user, state-changing requests can be forged")


def _csrf(model, routes) -> list:
    out = []
    title = "CSRF protection is off"
    for s in sites.sites(model, "csrf"):
        done = _applied(s)
        custom = next((n for name, n in done if name == "requireCsrfProtectionMatcher"), None)
        if custom is not None and _on_http(s) and _enabled(s.body, *_COOKIE_LOGIN) \
                and _sure(model, s.body, custom) is not None:
            out.append(_finding("JAVA-CSRF-001", "medium", "CSRF protection depends on a custom matcher",
                                f"{s.body.t.name}.{s.body.m.name} limits CSRF checks to what its own matcher "
                                "accepts. Check that it covers every state-changing request and no setting "
                                "turns it all off.", s.file, _at(model, s.file, s.line, "requireCsrfProtectionMatcher"),
                                False))
        off = next((n for name, n in done if name == "disable"), None)
        if off is None:
            off = next((n for name, n in done if name in ("ignoringRequestMatchers", "ignoringAntMatchers")
                        and any("/**" in (sites.strings(s, a, model) or []) for a in n.get("args") or [])), None)
        if off is None:
            continue
        body = s.body
        proven = _on_http(s)
        if not proven and not any(i.startswith("org.springframework.security") for i in body.f.imports):
            continue
        sure = _sure(model, body, off)
        if sure is None:
            continue
        got = _csrf_login(model, body) if proven else \
            ("medium", False, "the builder this is called on could not be identified")
        if got is None:
            continue
        severity, certain, why = got
        if not sure:
            why += "; it is only turned off on a condition, check when it holds"
        out.append(_finding("JAVA-CSRF-001", severity, title,
                            f"CSRF protection is turned off in {body.t.name}.{body.m.name}: {why}.",
                            s.file, _at(model, s.file, s.line, "csrf"), certain and sure and proven))
    for rel, http, kids in _xml_chains(model):
        kid = next((k for k in kids if k[0] == _SECURITY_NS and k[1] == "csrf"
                    and k[2].get("disabled", "").lower() == "true"), None)
        if kid is None:
            continue
        names = {k[1] for k in kids}
        cookie = names & {"form-login", "oauth2-login", "saml2-login", "remember-me"}
        stateless = http[2].get("create-session", "").lower() == "stateless"
        if stateless and not cookie and "http-basic" not in names:
            continue
        certain = bool(cookie) and (not stateless or "remember-me" in cookie)
        why = f"the chain uses {', '.join(sorted(cookie))}" if cookie else "the kind of login could not be told"
        out.append(_finding("JAVA-CSRF-001", "medium", title, f"CSRF protection is turned off in XML: {why}.",
                            rel, kid[3], certain))
    out += _no_csrf_at_all(model, routes)
    return out


_SESSION_TYPES = ("jakarta.servlet.http.HttpSession",)
_LOGIN_WORDS = re.compile(r"user|login|auth|account|principal|member|admin", re.I)


def _no_csrf_at_all(model, routes) -> list:
    """A login kept in the session, state-changing routes, and no CSRF defence anywhere: one REVIEW per module."""
    out, done = [], set()
    for s in sites.sites(model, "setAttribute"):
        mod = model.module_of(s.file)
        if mod.dir in done or not sites.is_type(s.body, s.owner, *_SESSION_TYPES) or len(s.args) != 2:
            continue
        got = sites.strings(s, s.args[0], model)
        if got is not None and not any(_LOGIN_WORDS.search(v) for v in got):
            continue
        if _sure(model, s.body, s.node) is None:
            continue
        done.add(mod.dir)
        if any(a.startswith(("spring-security", "spring-boot-starter-security", "shiro"))
               for a in _artifacts(model, mod)) or _http_bodies(model):
            continue
        if not any({m.upper() for m in r.methods} & {"POST", "PUT", "PATCH", "DELETE"}
                   and model.module_of(r.file).dir == mod.dir for r in routes):
            continue
        files = _module_files(model, mod, ".java", ".xml", ".jsp", ".html", ".xhtml", ".ftl", ".properties", ".yml")
        if any("csrf" in _text(model, r).lower() for r in files):
            continue
        out.append(_finding("JAVA-CSRF-001", "medium", "No CSRF protection found",
                            "A login is kept in the session here, the module has state-changing routes, and no "
                            "CSRF token or filter was found. Check how forged requests are stopped (SameSite "
                            "cookie, Origin check, gateway).", s.file, s.line, False))
    return out


# -- headers, HSTS, TLS ---------------------------------------------------------

def _serves_html(model, mod) -> bool:
    cache = model.cache.setdefault("config_html", {})
    if mod.dir not in cache:
        cache[mod.dir] = _has_pages(model, mod)
    return cache[mod.dir]


def _has_pages(model, mod) -> bool:
    for m in _reach(model, mod):
        if any(re.search(r"(?:^|/)(?:templates|static|webapp|META-INF/resources)/", r)
               for r in _module_files(model, m, ".html", ".ftl", ".ftlh", ".mustache", ".jsp", ".xhtml")):
            return True
        if any(any(x in a for x in ("thymeleaf", "freemarker", "mustache", "jasper", "vaadin"))
               for _, a, _ in m.effective_dependencies):
            return True
    return False


def _has_login(model) -> bool:
    if "config_login" not in model.cache:
        model.cache["config_login"] = _find_login(model)
    return model.cache["config_login"]


def _find_login(model) -> bool:
    return any(_enabled(b, *_COOKIE_LOGIN, "httpBasic", "oauth2ResourceServer", "x509")
               for b in _http_bodies(model)) or any(
        {k[1] for k in kids} & {"form-login", "http-basic", "oauth2-login", "x509"}
        for _, _, kids in _xml_chains(model))


def _headers(model, routes) -> list:
    out = []

    def add(rule, severity, title, description, site, token, sure):
        out.append(_finding(rule, severity, title, description, site.file,
                            _at(model, site.file, site.line, token), sure))

    for s in sites.sites(model, "headers", "frameOptions", "httpStrictTransportSecurity", "hsts"):
        if not _on_http(s):
            continue
        done = _applied(s, direct=s.name == "headers")
        off = next((n for name, n in done if name == "disable"), None)
        zero = next((n for name, n in done if name in ("maxAgeInSeconds", "maxAge") and n.get("args")
                     and (sites.literal(n["args"][0]) == 0 or n["args"][0].get("name") == "ZERO")), None)
        hsts = s.name in ("httpStrictTransportSecurity", "hsts")
        if off is None and not (hsts and zero):
            if s.name == "headers" and any(n == "defaultsDisabled" for n, _ in done):
                sure = _sure(model, s.body, s.node)
                if sure is not None:
                    add("JAVA-CFG-002", "low", "Default security headers are off",
                        "The default headers are turned off here. Check which ones are added back.", s,
                        "defaultsDisabled", False)
            continue
        sure = _sure(model, s.body, off or zero)
        if sure is None:
            continue
        where = f"{s.body.t.name}.{s.body.m.name}"
        if hsts:
            login = _has_login(model)
            add("JAVA-CRY-002", "low", "HSTS is off",
                f"Strict-Transport-Security is turned off in {where}, so a browser may still be led to plain "
                "HTTP." + ("" if login else " No login was found; check whether credentials are sent here.")
                + " Check whether a proxy adds the header.", s, s.name, sure and login)
        elif s.name == "headers":
            add("JAVA-CFG-002", "medium", "Security headers are off",
                f"All default security headers (frame options, content type options, HSTS, cache control) are "
                f"turned off in {where}.", s, "headers", sure)
        else:
            html = _serves_html(model, model.module_of(s.file))
            add("JAVA-CFG-002", "low", "Frame options are off",
                f"X-Frame-Options is turned off in {where}, so other sites can put these pages in a frame."
                + ("" if html else " No HTML pages were found; check whether this chain serves any."),
                s, "frameOptions", sure and html)
    for rel, _http, kids in _xml_chains(model):
        for ns, name, attrs, line, _parent in kids:
            if ns == _SECURITY_NS and attrs.get("disabled", "").lower() == "true":
                if name == "headers":
                    out.append(_finding("JAVA-CFG-002", "medium", "Security headers are off",
                                        "All default security headers are turned off in XML.", rel, line))
                elif name == "frame-options":
                    out.append(_finding("JAVA-CFG-002", "low", "Frame options are off",
                                        "X-Frame-Options is turned off in XML. Check whether pages are served.",
                                        rel, line, False))
                elif name == "hsts":
                    out.append(_finding("JAVA-CRY-002", "low", "HSTS is off",
                                        "Strict-Transport-Security is turned off in XML. Check whether a proxy "
                                        "adds the header.", rel, line, _has_login(model)))
    out += _no_csp(model, out)
    return out


def _no_csp(model, found) -> list:
    """HTML pages behind Spring Security and no Content-Security-Policy anywhere: one REVIEW per module."""
    out, done = [], set()
    for b in _http_bodies(model):
        mod = model.module_of(b.f.path)
        if mod.dir in done or _scope(model, b) == "nonprod":
            continue
        done.add(mod.dir)
        if any(f.title == "Security headers are off" and model.module_of(f.file).dir == mod.dir for f in found):
            continue
        if not _serves_html(model, mod):
            continue
        files = _module_files(model, mod, ".java", ".xml", ".properties", ".yml", ".html")
        if any(("contentsecuritypolicy" in t) or ("content-security-policy" in t)
               for t in (_text(model, r).lower() for r in files)) or sites.sites(model, "contentSecurityPolicy"):
            continue
        out.append(_finding("JAVA-CFG-002", "low", "No Content Security Policy on HTML pages",
                            "This application serves HTML and no Content-Security-Policy was found. Check whether "
                            "a proxy adds one.", b.f.path, b.m.line, False))
    return out


_PROXY_KEYS = ("server.forward-headers-strategy", "server.use-forward-headers", "server.tomcat.remoteip.protocol-header",
               "server.tomcat.protocol-header", "server.tomcat.remote-ip-header")


def _tls(model, routes) -> list:
    out = []
    for s in sites.sites(model, "requiresInsecure"):
        sure = _sure(model, s.body, s.node)
        if sure is not None and any(i.startswith("org.springframework.security") for i in s.body.f.imports):
            out.append(_finding("JAVA-CRY-002", "medium", "Requests are forced to plain HTTP",
                                f"{s.body.t.name}.{s.body.m.name} requires an insecure channel.", s.file,
                                _at(model, s.file, s.line, "requiresInsecure"), sure))
    https = bool(sites.sites(model, "requiresSecure", "redirectToHttps", "requiresChannel")) \
        or bool(sites.news(model, "ForwardedHeaderFilter"))
    by_dir = units.modules_by_dir(model)
    done: set[str] = set()
    for b in _http_bodies(model):
        if _scope(model, b) == "nonprod" or not _enabled(b, "formLogin", "httpBasic"):
            continue
        for unit in units.units_for(model, b.f.path):
            if unit in done:
                continue
            done.add(unit)
            config = _config(model, by_dir[unit])
            enabled, _literal, cv = _setting(config, "server.ssl.enabled")
            if cv is not None and enabled == "false":
                file, line, what = cv.file, cv.line, "server.ssl.enabled is false"
            elif config.keys("server.ssl") or https:
                continue
            else:
                file, line, what = b.f.path, b.m.line, "no TLS setting and no redirect to HTTPS was found"
            if any(config.get(k) for k in _PROXY_KEYS):
                continue
            out.append(_finding("JAVA-CRY-002", "low", "TLS is not set up while passwords are sent",
                                f"This application takes form or Basic logins and {what}. Check that a proxy or "
                                "load balancer ends TLS in front of it.", file, line, False))
    return out


# -- actuator --------------------------------------------------------------------

_ACTUATOR = {"spring-boot-starter-actuator", "spring-boot-actuator-autoconfigure"}


def _anchor(model, cv) -> int:
    """The `exposure:` line when it sits right above, where the older check anchors."""
    lines = _lines(model, cv.file)
    return cv.line - 1 if cv.line >= 2 and lines[cv.line - 2].strip() == "exposure:" else cv.line


def _actuator(model, routes) -> list:
    out = []
    for mod in model.modules:
        config = _config(model, mod)
        include, literal, cv = _items(config, "management.endpoints.web.exposure.include")
        written = config.get_list("management.endpoints.web.exposure.include") or []
        if cv is None and written:
            cv = written[0]
        health, health_literal, health_cv = _setting(config, "management.endpoint.health.show-details")
        out += _actuator_boot1(model, mod, config)
        if cv is None and health_cv is None:
            continue
        present = bool(_ACTUATOR & _artifacts(model, mod))
        missing = "" if present else " No actuator dependency was found in the build; check that it is not " \
                                     "brought in another way."
        base, base_literal, base_cv = _setting(config, "management.endpoints.web.base-path")
        base = "/" + (config.get("management.endpoints.web.base-path").value.strip().strip("/")
                      if base_cv is not None and base_literal else "actuator")
        base = base.rstrip("/")
        port, port_literal, port_cv = _setting(config, "management.server.port")
        if port == "-1":
            continue
        separate = port_cv is not None and port != (_setting(config, "server.port")[0] or "8080")
        unread = [c for c in written if _value(c)[0] is None]
        if cv is not None and (include or unread):
            excluded = set(_items(config, "management.endpoints.web.exposure.exclude")[0])
            shutdown = _setting(config, "management.endpoint.shutdown.enabled")[0] == "true" \
                or _setting(config, "management.endpoint.shutdown.access")[0] in ("unrestricted", "read-only")
            names = [n for n in (_SENSITIVE if "*" in include else include) if n in _SENSITIVE
                     and n not in excluded and (n != "shutdown" or shutdown)]
            if "*" in excluded:
                names = []
            values = _setting(config, "management.endpoint.env.show-values")[0] == "always" \
                or _setting(config, "management.endpoint.configprops.show-values")[0] == "always"
            if names or unread:
                state = _worst(_access(model, mod, f"{base}/{n}") for n in names) if names else "unknown"
                if state != "protected" or (values and {"env", "configprops"} & set(names)):
                    shown = "*" if "*" in include else ", ".join(names)
                    if unread and not names:
                        what = "The list of exposed actuator endpoints comes from a placeholder; check its value."
                        title, severity = "Actuator exposure could not be read", "medium"
                    else:
                        title = f"Sensitive actuator endpoints exposed: {shown}"
                        severity = "high" if _SEVERE & set([*names, *include]) else "medium"
                        what = {"public": f"{shown} under {base} can be called without logging in.",
                                "unknown": f"{shown} under {base} is exposed and it could not be told whether a "
                                           "login is required.",
                                "protected": f"{shown} under {base} needs a login and shows values in clear: "
                                             "check that only administrators get in."}[state]
                    if values:
                        what += " show-values=always prints property values, secrets included."
                    if separate:
                        what += f" Management runs on its own port ({port}); check who can reach it."
                    certain = state == "public" and present and literal and base_literal and not separate
                    out.append(_finding("JAVA-CFG-003", severity, title, what + missing, cv.file,
                                        _anchor(model, cv), certain))
        if health_cv is not None and health == "always":
            state = _access(model, mod, f"{base}/health")
            if state != "protected":
                out.append(_finding("JAVA-CFG-003", "low", "Actuator health shows all details",
                                    "management.endpoint.health.show-details=always lists disks, databases and "
                                    "versions" + (" to anonymous callers." if state == "public" else
                                                  "; check who can call it.") + missing,
                                    health_cv.file, health_cv.line,
                                    state == "public" and present and health_literal and not separate))
    return out


def _actuator_boot1(model, mod, config) -> list:
    """Spring Boot 1.x serves env, heapdump and the rest by default; this setting removes their own login."""
    off, literal, cv = _setting(config, "management.security.enabled")
    if off != "false":
        return []
    base = config.get("management.context-path")
    base = "/" + base.value.strip().strip("/") if base and "${" not in base.value else ""
    state = _worst(_access(model, mod, f"{base.rstrip('/')}/{n}") for n in ("env", "heapdump"))
    if state == "protected":
        return []
    builds = {m.build_file for m in (mod, units.modules_by_dir(model).get("")) if m and m.build_file}
    boot1 = any(_BOOT_1.search(_text(model, b)) for b in builds)
    present = bool(_ACTUATOR & _artifacts(model, mod))
    what = "management.security.enabled=false removes the login of the Spring Boot 1 actuator endpoints (env, " \
           "heapdump and others)" + (", which can be called without logging in." if state == "public" else
                                     "; it could not be told whether the application still requires one.")
    if not (boot1 and present):
        what += " Check that this is Spring Boot 1 with the actuator."
    return [_finding("JAVA-CFG-003", "high", "Actuator security is turned off", what, cv.file, cv.line,
                     state == "public" and literal and boot1 and present and not config.get("management.port"))]


# -- dev features ------------------------------------------------------------------

def _build_line(model, mod, artifact: str) -> tuple[str, int] | None:
    """(build file, line) that names the artifact; the module's build file line 1 when it is inherited."""
    if not mod.build_file:
        return None
    for i, line in enumerate(_lines(model, mod.build_file), 1):
        if artifact in line:
            return mod.build_file, i
    return mod.build_file, 1


def _dev(model, routes) -> list:
    out = []
    for mod in model.modules:
        config = _config(model, mod)
        on, literal, cv = _setting(config, "spring.h2.console.enabled")
        if on == "true":
            h2 = "h2" in _artifacts(model, mod)
            others = _setting(config, "spring.h2.console.settings.web-allow-others")[0] == "true"
            out.append(_finding(
                "JAVA-CFG-004", "high" if others else "medium", "H2 database console enabled in production",
                "spring.h2.console.enabled=true gives a database console in the browser"
                + (" and web-allow-others lets any host use it." if others else ".")
                + ("" if h2 else " The H2 dependency was not found in the build; check that it is absent."),
                cv.file, cv.line, literal and h2))
        for key in ("debug", "trace"):
            on, literal, cv = _setting(config, key)
            if on == "true":
                out.append(_finding("JAVA-CFG-004", "low", "Debug mode enabled in production",
                                    f"{key}=true is set for production and logs internal details of the "
                                    "application.", cv.file, cv.line, literal))
        cv = config.get("spring.devtools.remote.secret")
        if cv is not None and cv.value.strip():
            out.append(_finding("JAVA-CFG-004", "high", "Remote devtools configured",
                                "spring.devtools.remote.secret turns on remote restart, which runs uploaded code "
                                "when devtools is in the packaged application. Check the build.", cv.file, cv.line,
                                False))
        cv = config.get("quarkus.live-reload.password")
        if cv is not None and cv.value.strip():
            out.append(_finding("JAVA-CFG-004", "medium", "Quarkus remote development configured",
                                "quarkus.live-reload.password allows remote development against a running "
                                "application. Check that production is not built as a mutable jar.", cv.file,
                                cv.line, False))
        for group, artifact, _ in mod.dependencies:
            if artifact != "spring-boot-devtools" or units.is_optional(mod, group, artifact):
                continue
            where = _build_line(model, mod, artifact)
            if where and "developmentOnly" not in _lines(model, where[0])[where[1] - 1]:
                out.append(_finding("JAVA-CFG-004", "low", "Devtools is a runtime dependency",
                                    "spring-boot-devtools is not marked optional or development-only. Check that "
                                    "the deployed package leaves it out.", *where, False))
    for s in sites.sites(model, "createTcpServer", "createWebServer", "createPgServer"):
        flags = [v for a in s.args for v in (sites.strings(s, a, model) or [])]
        if not s.on("org.h2.tools.Server") or not any(v.endswith("AllowOthers") for v in flags):
            continue
        sure = _sure(model, s.body, s.node)
        if sure is not None:
            out.append(_finding("JAVA-CFG-004", "high", "H2 server open to other hosts",
                                f"{s.body.t.name}.{s.body.m.name} starts an H2 server that accepts remote "
                                "connections.", s.file, s.line, sure))
    return out


# -- inventory ---------------------------------------------------------------------

_SPRINGDOC = re.compile(r"springdoc-openapi(?:-starter)?(?:-webmvc|-webflux)?-(?:ui|api)")
_SPRINGFOX = ("springfox-boot-starter", "springfox-swagger-ui", "springfox-swagger2")
_GRAPHQL = ("spring-boot-starter-graphql", "graphql-spring-boot-starter", "graphql-dgs-spring-boot-starter",
            "graphql-dgs-spring-graphql-starter", "dgs-starter")


def _unit_configs(model, mod) -> list:
    by_dir = units.modules_by_dir(model)
    rel = next((f.path for f in model.files if model.module_of(f.path).dir == mod.dir), _any_rel(mod))
    return [(by_dir[u], _config(model, by_dir[u])) for u in units.units_for(model, rel)]


def _exposed(out, state, explicit, title, what, where) -> None:
    """A documentation or schema endpoint that is on: certain only when a setting turns it on and no login guards it."""
    if state == "protected":
        return
    tail = " It can be reached without logging in." if state == "public" else \
        " Check whether it needs a login."
    out.append(_finding("JAVA-INV-001", "low", title, what + tail, *where,
                        explicit and state == "public"))


def _api_docs(model) -> list:
    out = []
    swagger = [s for f in model.files for t in security_spring.iter_types(f) for a in t.annotations
               if sites.simple(a.name).startswith(("EnableSwagger2", "EnableOpenApi"))
               for s in [(f, t)] if _scope(model, sites.Body(
                   f, t, sites.Method("", [], None, [], set(), [], t.line, t.line, t.line))) != "nonprod"]
    for mod in model.modules:
        declared = [a for _, a, _ in mod.dependencies]
        doc = next((a for a in declared if _SPRINGDOC.fullmatch(a)), None)
        fox = next((a for a in declared if a in _SPRINGFOX
                    and (a == "springfox-boot-starter" or swagger)), None)
        graph = next((a for a in declared if a in _GRAPHQL), None)
        if not (doc or fox or graph):
            continue
        for unit, config in _unit_configs(model, mod):
            build = _build_line(model, mod, doc or fox or graph)
            if doc or fox:
                keys = ("springdoc.api-docs.enabled", "springdoc.swagger-ui.enabled") if doc \
                    else ("springfox.documentation.enabled",)
                off = _setting(config, keys[0])[0] == "false"
                on = next((cv for k in keys for v, lit, cv in [_setting(config, k)] if v == "true" and lit), None)
                if not off:
                    if doc:
                        api = config.get("springdoc.api-docs.path")
                        paths = [api.value.strip() if api else "/v3/api-docs", "/swagger-ui/index.html"]
                    else:
                        paths = ["/v2/api-docs", "/swagger-ui.html"]
                    where = (on.file, on.line) if on else _build_line(model, mod, doc or fox)
                    if where:
                        _exposed(out, _worst(_access(model, unit, p) for p in paths), on is not None,
                                 "API documentation served in production",
                                 f"{doc or fox} publishes the API description" +
                                 ("" if on else " by default, and no production setting turns it off") + ".", where)
            if graph and build:
                path = next((config.get(k).value.strip() for k in ("spring.graphql.http.path", "spring.graphql.path")
                             if config.get(k)), "/graphql")
                value, literal, cv = _setting(config, "spring.graphql.graphiql.enabled")
                if value == "true":
                    _exposed(out, _access(model, unit, "/graphiql"), literal, "GraphiQL enabled in production",
                             "spring.graphql.graphiql.enabled=true serves a query console.", (cv.file, cv.line))
                value, literal, cv = _setting(config, "spring.graphql.schema.introspection.enabled")
                if value == "false" or _setting(config, "dgs.graphql.introspection.enabled")[0] == "false" \
                        or sites.sites(model, "enabledJvmWide") \
                        or sites.news(model, "NoIntrospectionGraphqlFieldVisibility") \
                        or sites.sites(model, "newNoIntrospectionGraphqlFieldVisibility"):
                    continue
                on = value == "true" and literal
                console = " DGS also serves GraphiQL unless dgs.graphql.graphiql.enabled is false." \
                    if "dgs" in graph and _setting(config, "dgs.graphql.graphiql.enabled")[0] != "false" else ""
                _exposed(out, _access(model, unit, path), on, "GraphQL introspection enabled",
                         "The GraphQL schema can be read through introspection" +
                         ("" if on else ", which is on by default and no production setting turns it off") + "."
                         + console,
                         (cv.file, cv.line) if on else build)
    for mod in model.modules:
        config = _config(model, mod)
        guarded = bool(config.keys("quarkus.http.auth.permission"))
        for key, what in (("quarkus.swagger-ui.always-include", "Swagger UI"),
                          ("quarkus.smallrye-graphql.ui.always-include", "GraphiQL")):
            value, literal, cv = _setting(config, key)
            if value == "true":
                _exposed(out, "unknown" if guarded else "public", literal, f"{what} included in production",
                         f"{key}=true ships {what} in the production build.", (cv.file, cv.line))
    return out


def _class_at(model, rel: str, line: int):
    f = model.file(rel)
    best = None
    for t in security_spring.iter_types(f) if f else ():
        if t.line <= line <= t.end_line:
            best = t
    return f, best


def _inventory(model, routes) -> list:
    out = _api_docs(model)
    live = []
    for r in routes:
        f, t = _class_at(model, r.meta.get("controller_file") or r.file, r.line)
        if t is None:
            f, t = _class_at(model, r.file, r.line)
        if t is not None and _scope(model, sites.Body(f, t, sites.Method(
                "", [], None, [], set(), [], t.line, t.line, t.line))) == "nonprod":
            continue
        live.append((r, t))
    versions: dict = {}
    for r, _t in live:
        parts = r.path.split("/")
        for i, part in enumerate(parts):
            m = _VERSION.fullmatch(part)
            if m:
                shape = "/".join([*parts[:i], "{version}", *parts[i + 1:]])
                for method in r.methods:
                    versions.setdefault((model.module_of(r.file).dir, shape, method), {})[int(m.group(1))] = r
                break
    old: dict = {}
    for found in versions.values():
        for number, r in found.items():
            if number < max(found):
                old.setdefault((r.file, number), {})[r.path] = (r, max(found))
    for (file, number), found in sorted(old.items()):
        r, newest = min(found.values(), key=lambda x: x[0].line)
        listed = ", ".join(sorted(found)[:5]) + (f" and {len(found) - 5} more" if len(found) > 5 else "")
        out.append(_finding("JAVA-INV-002", "low", "Old API version still mapped",
                            f"Version {number} is still served beside version {newest}: {listed}. Check that the "
                            "old one has the same checks, or remove it.", file, r.line, False, r))
    done = set()
    for r, t in sorted(live, key=lambda x: (x[0].file, x[0].line)):
        named = t is not None and _DEBUG_NAME.search(t.name)
        if not named and "debug" not in r.path.lower().split("/"):
            continue
        key = (r.file, t.name if t else r.path)
        if key in done or (r.meta.get("auth") or {}).get("state") == "protected":
            continue
        done.add(key)
        out.append(_finding("JAVA-INV-002", "medium", "Debug or test endpoint in production code",
                            f"{r.path} ({r.handler_name}) looks like a debug or test endpoint, has no "
                            "non-production @Profile and no proven login. Check that it should be deployed.",
                            r.file, r.line, False, r))
    return out
