"""Configuration findings: JAVA-CFG-001 (CORS), JAVA-CFG-002 (security headers), JAVA-CFG-003 (actuator),
JAVA-CFG-004 (dev features), JAVA-CSRF-001, JAVA-INV-001 (API docs, GraphiQL, introspection),
JAVA-INV-002 (old API versions, debug controllers) and JAVA-CRY-002 (HSTS or TLS off).

A finding is certain only when the code or a production setting shows it. Values of dev, test and local
profiles are left out (`Config.get`), and so is code under a `@Profile` of those names. A profile with any
other name (prd, cloud ...) may be the production one: what only it shows is REVIEW. A profile expression is
left out only when it cannot be true in production (`_profile_verdict`).
"""
from __future__ import annotations

import re
from functools import lru_cache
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
              "httpexchanges", "shutdown", "jolokia", "gateway", "logfile", "sessions", "refresh", "restart",
              "auditevents", "conditions", "startup", "flyway")
_OFF_BY_DEFAULT = ("shutdown", "restart")
_NONPROD_WORDS = frozenset(("dev", "devel", "develop", "development", "test", "tests", "testing", "unittest",
                            "junit", "it", "local", "localhost", "ci", "e2e", "mock"))
_PROD_NAMES = ("prod", "production")
_MAYBE_PROD_NAMES = ("prd", "live")
_UNSURE_WORDS = frozenset(("not", "non", "no", *_PROD_NAMES, *_MAYBE_PROD_NAMES))
_PLAIN = "\0plain"      # the settings without any that need a profile of unknown use
_SEVERE = {"env", "heapdump", "shutdown", "jolokia", "gateway", "*"}
_OTHER_SECURITY = ("shiro", "sa-token", "keycloak", "pac4j", "apereo", "cas-client")
_BOOT_1 = re.compile(r"spring-boot-starter-parent</artifactId>\s*<version>1\.|springBootVersion\s*=\s*['\"]1\.")
_VERSION = re.compile(r"v(\d{1,3})")
_DEBUG_NAME = re.compile(r"Debug|^Test[A-Z]|Test(?:Controller|Resource|Servlet|Api|Endpoint)$")


def _run(model, routes, checks) -> list:
    out: list = []
    for name, fn in checks:
        try:
            out.extend(fn(model, routes))
        except Exception as exc:  # noqa: BLE001  (one rule crashing must not hide the others)
            _failed(model, f"configuration check ({name})", exc)
    return out


def _key(f) -> tuple:
    return f.check_id, f.file, f.line


_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _flaw(model, f) -> tuple:
    """What a finding is about, wherever its setting is written. CORS and TLS have several places per
    module, so theirs stays with the line."""
    if f.check_id in ("JAVA-CFG-001", "JAVA-CRY-002"):
        return _key(f)
    return f.check_id, model.module_of(f.file).dir, f.title.partition(": ")[0]


def _holds(model, f, side: list) -> bool:
    """`side` proves what `f` says: the same flaw, as severe, with every endpoint that `f` names."""
    same = [g for g in side if g.confidence is None and _flaw(model, g) == _flaw(model, f)]
    named = lambda g: {n for n in g.title.partition(": ")[2].split(", ") if n}  # noqa: E731
    have = set().union(*map(named, same))
    return any(_RANK[g.severity] >= _RANK[f.severity] for g in same) and ("*" in have or named(f) <= have)


def _without_unknown(model, out: list, here: list, plain: list) -> None:
    """A finding stays or becomes certain only when it is proven with and without the settings that need
    a profile of unknown use to be off; `here` has them, `plain` does not."""
    note = " This depends on which other profiles are active; check what production runs."
    shown = {_key(f) for f in here}
    for f in out:
        if f.confidence is None and _key(f) in shown and not _holds(model, f, plain):
            f.confidence = "REVIEW"
            f.description += note
            if any(g.confidence is None and _flaw(model, g) == _flaw(model, f) for g in plain):
                said = (f"{f.title.partition(': ')[0]} ({f.file}): certain with and without another profile, but not "
                        "for the same names; reported as REVIEW.")
                if said not in model.notes:
                    model.notes.append(said)
    for g in plain:
        at = next((i for i, f in enumerate(out) if _key(f) == _key(g)), None)
        if g.confidence is None and _holds(model, g, here):
            if any(_holds(model, g, [f]) for f in out):
                continue                      # already reported as certain, here or on another line
            if at is None:
                out.append(g)
            else:
                out[at] = g
        elif at is None:
            g.confidence = "REVIEW"
            g.description += note
            out.append(g)


def _other_profiles(model, routes, out: list) -> None:
    """Settings of a profile that may or may not be production: what only they show is added as REVIEW,
    and a finding that an active profile takes away is not certain."""
    names: set[str] = set()
    active: set[str] = set()
    switched: set[str] = set()        # profiles the base settings always switch on
    negated = False                   # a setting that holds only while some profile is off
    for mod in model.modules:
        config = _config(model, mod)
        for _nk, cv, applies, _src in config._entries:
            names.update(_profile_names(cv.profile))
            negated = negated or (applies and _profile_verdict(cv.profile) == "maybe")
        for key in ("spring.profiles.active", "spring.profiles.include"):
            active.update(p.lower() for p in _items(config, key)[0])
        included = config.get_list("spring.profiles.include", plain=True) or []
        switched.update(p.strip().lower() for cv in included for p in cv.value.split(","))
    if switched & names:
        model.notes.append("The base settings switch on another profile (spring.profiles.include); what only that "
                           "profile's settings show is REVIEW.")
    # only the rules that read settings
    checks = (("CORS", _cors), ("TLS", _tls), ("actuator", _actuator), ("dev feature", _dev),
              ("API inventory", lambda m, _r: _api_docs(m)))
    if negated:
        here = _run(model, routes, checks)
        model.cache["config_profile"] = _PLAIN
        try:
            plain = _run(model, routes, checks)
        finally:
            del model.cache["config_profile"]
        _without_unknown(model, out, here, plain)
    base = {_key(f) for f in out}
    for name in sorted(names):
        model.cache["config_profile"] = name
        try:
            extra = _run(model, routes, checks)
        finally:
            del model.cache["config_profile"]
        note = f' This comes from the "{name}" profile; check whether production runs it.'
        for f in extra:
            if _key(f) not in base:
                base.add(_key(f))
                f.confidence = "REVIEW"
                f.description += note
                out.append(f)
        if name in active:
            there = {_key(f) for f in extra}
            for f in out:
                if f.confidence is None and _key(f) not in there and f.check_id in (
                        "JAVA-CFG-001", "JAVA-CFG-003", "JAVA-CFG-004"):
                    f.confidence = "REVIEW"
                    f.description += f' The active profile "{name}" may change this.'


def check(model, routes) -> list:
    out = _run(model, routes, (("CORS", _cors), ("CSRF", _csrf), ("security header", _headers),
                               ("TLS", _tls), ("actuator", _actuator), ("dev feature", _dev),
                               ("API inventory", _inventory)))
    try:
        _other_profiles(model, routes, out)
    except Exception as exc:  # noqa: BLE001
        _failed(model, "configuration check (other profiles)", exc)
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


def _evaluate(expr: str, production: tuple) -> tuple[bool, bool] | None:
    """(can be true, can be false) in production, or None when the expression cannot be parsed. The names in
    `production` are active, a dev or test name is not, any other name may be either."""
    tokens = re.findall(r"[,;|&!()]|[^\s,;|&!()]+", expr)
    pos = 0

    def take() -> str | None:
        nonlocal pos
        pos += 1
        return tokens[pos - 1] if pos <= len(tokens) else None

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def any_of() -> tuple[bool, bool]:
        true, false = all_of()
        while peek() in (",", ";", "|"):
            take()
            t, f = all_of()
            true, false = true or t, false and f
        return true, false

    def all_of() -> tuple[bool, bool]:
        true, false = one()
        while peek() == "&":
            take()
            t, f = one()
            true, false = true and t, false or f
        return true, false

    def one() -> tuple[bool, bool]:
        token = take()
        if token == "!":
            true, false = one()
            return false, true
        if token == "(":
            value = any_of()
            if take() != ")":
                raise ValueError("unbalanced")
            return value
        if token is None or token in ",;|&)":
            raise ValueError("unexpected token")
        name = token.lower()
        if name in production:
            return True, False
        words = set(re.split(r"[-_.]", name))
        if words & _NONPROD_WORDS and not words & _UNSURE_WORDS:
            return False, True
        return True, True

    try:
        value = any_of()
    except (ValueError, RecursionError):
        return None
    return value if pos == len(tokens) else None


@lru_cache(maxsize=1024)
def _profile_verdict(expr: str | None) -> str | None:
    """None: cannot be true in production. "sure": true for a plain "prod", whatever else is active.
    "maybe": depends on a profile whose use is not known."""
    if expr is None:
        return "sure"
    can = _evaluate(expr, _PROD_NAMES + _MAYBE_PROD_NAMES)
    if can is None:
        return "maybe"
    if not can[0]:
        return None
    return "maybe" if _evaluate(expr, _PROD_NAMES)[1] else "sure"


def _profile_names(expr: str | None) -> list[str]:
    """What a "maybe" expression is tried under: its plain (not negated) names of unknown use, or itself."""
    if _profile_verdict(expr) != "maybe":
        return []
    names = [t.lower() for t in re.findall(r"(?<![!\w.-])[^\s,;|&!()]+", expr)]
    return [n for n in names if n not in _PROD_NAMES and _profile_verdict(n) is not None] or [expr]


_LIBRARY_HEADERS = ("org.springframework.http.HttpHeaders", "com.google.common.net.HttpHeaders",
                    "io.netty.handler.codec.http.HttpHeaderNames", "jakarta.ws.rs.core.HttpHeaders")
_HEADER_CONSTANTS = {"ACCESS_CONTROL_ALLOW_ORIGIN": "Access-Control-Allow-Origin",
                     "ACCESS_CONTROL_ALLOW_CREDENTIALS": "Access-Control-Allow-Credentials",
                     "ORIGIN": "Origin"}
_CORS_CONFIGURATION = ("org.springframework.web.cors.CorsConfiguration",)


def _library_constant(body, expr) -> tuple[str, bool] | None:
    """(value, owner proven) of a header name or wildcard constant of a library."""
    if not isinstance(expr, dict) or expr.get("k") not in ("name", "field"):
        return None
    if expr["k"] == "name":
        name = expr["id"]
        owners = [i.rsplit(".", 1)[0] for i in body.f.static_imports if i.rsplit(".", 1)[-1] in (name, "*")]
    else:
        name, parts, obj = expr.get("name"), [], expr.get("obj")
        while isinstance(obj, dict) and obj.get("k") == "field":
            parts.append(obj["name"])
            obj = obj.get("obj")
        if not isinstance(obj, dict) or obj.get("k") != "name":
            return None
        owner = ".".join([obj["id"], *reversed(parts)])
        owners = [owner] if "." in owner else sorted(_qualified(body.f, owner)) or [owner]
    norm = {sites._norm(o) for o in owners}
    if name == "ALL":
        return ("*", True) if norm & set(_CORS_CONFIGURATION) else None
    if name not in _HEADER_CONSTANTS:
        return None
    proven = bool(norm & set(_LIBRARY_HEADERS))
    if not proven and (name == "ORIGIN" and not any(o.endswith(("HttpHeaders", "HttpHeaderNames")) for o in norm)):
        return None
    return _HEADER_CONSTANTS[name], proven


def _values(model, body, expr) -> tuple[list[str] | None, bool]:
    """(the strings of an expression or None, proven), library constants included."""
    got = sites.strings(body, expr, model)
    if got is not None:
        return got, True
    constant = _library_constant(body, expr)
    return ([constant[0]], constant[1]) if constant else (None, False)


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
            else:
                verdicts = {_profile_verdict(v) for v in values}
                if "sure" not in verdicts:
                    if "maybe" not in verdicts:
                        return "nonprod"
                    state = "conditional"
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


def _condition_names(condition) -> set[str]:
    """The variables a condition reads; a class named to call a static method is not one."""
    nodes = list(sites.walk(condition))
    static = set()
    for n in nodes:
        obj = n.get("obj") if n.get("k") == "call" else None
        if isinstance(obj, dict) and str(obj.get("id") or obj.get("name") or "")[:1].isupper():
            while isinstance(obj, dict) and obj.get("k") == "field":     # a qualified class name
                obj = obj.get("obj")
            static.add(id(obj))
    return {n["id"] for n in nodes if n.get("k") == "name" and id(n) not in static}


def _guards(body) -> dict[int, set]:
    """id(call node) -> what the conditions around it read; None stands for a loop or switch."""
    cache = getattr(body, "_guards", None)
    if cache is None:
        cache = body._guards = {}
        stack = [(body.m.body or [], frozenset())]
        while stack:
            n, around = stack.pop()
            if isinstance(n, list):
                stack.extend((x, around) for x in n)
            elif isinstance(n, dict):
                if n.get("k") == "call" and around:
                    cache[id(n)] = around
                if n.get("k") in ("if", "switch", "cond", "for", "foreach", "while"):
                    names = _condition_names(n.get("c")) if n.get("k") == "if" else set()
                    around = around | (frozenset(names) if names else frozenset([None]))
                stack.extend((v, around) for v in n.values() if isinstance(v, (dict, list)))
    return cache


def _only_tests(body, node, name: str | None) -> bool:
    """Every condition around `node` looks at the variable `name` and nothing else."""
    return name is not None and _guards(body).get(id(node), frozenset()) <= {name}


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
    return _config_at(model, _any_rel(mod))


def _config_at(model, rel: str):
    """The production settings. While `config_profile` is set, that profile's settings come on top, or with
    `_PLAIN` the ones that need a profile of unknown use to be off are taken away."""
    config = model.config_for(rel)
    name = model.cache.get("config_profile")
    cache = model.cache.setdefault("config_overlays", {})
    key = (model.module_of(rel).dir, name)
    if key not in cache:
        base, extra, changed = [], [], False
        for entry in config._entries:
            nk, cv, applies, src = entry
            verdict = _profile_verdict(cv.profile)
            if applies and (verdict is None or (verdict == "maybe" and name == _PLAIN)):
                base.append((nk, cv, False, src))
                changed = True
            elif not applies and name in _profile_names(cv.profile):
                extra.append((nk, cv, True, src))
            else:
                base.append(entry)
        cache[key] = appconfig.Config(notes=config.notes, _entries=base + extra) if changed or extra else config
    return cache[key]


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
            cached.append((rel, _by_profile(elements)))
    return cached


def _by_profile(elements: list) -> list:
    """Without the elements under `<beans profile>` of a dev or test name; those of another profile are
    marked `#cond`."""
    out: list = []
    where: list[int] = []               # old index -> new index, -2 when left out
    for ns, name, attrs, line, parent in elements:
        up = where[parent] if parent >= 0 else -1
        conditional = up >= 0 and "#cond" in out[up][2]
        if up != -2 and name == "beans" and attrs.get("profile"):
            spec = attrs["profile"]      # an expression keeps its spaces
            split = r"[,;]" if re.search(r"[&|()]", spec) else r"[,;\s]+"
            verdicts = {_profile_verdict(v.strip()) for v in re.split(split, spec) if v.strip()}
            if verdicts and "sure" not in verdicts:
                if "maybe" in verdicts:
                    conditional = True
                else:
                    up = -2
        if up == -2:
            where.append(-2)
            continue
        where.append(len(out))
        out.append((ns, name, {**attrs, "#cond": "1"} if conditional else attrs, line, up))
    return out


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
    if isinstance(expr, dict) and expr.get("k") == "call" and expr["name"] == "split" \
            and [sites.literal(a) for a in expr.get("args") or []] == [","] and expr.get("obj") is not None:
        expr = security_spring._normalize(expr["obj"], env)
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
        cv = _config_at(model, body.f.path).get(m.group(1))
        if cv is not None:
            text, literal = _value(cv)
        else:
            text, literal = m.group(2), False
        if text is None:
            return [], True, False
        return [p.strip() for p in text.split(",") if p.strip()], False, literal
    got, proven = _values(model, site.body, expr)
    return (got, False, proven) if got is not None else ([], True, False)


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
                yield s, _ALLOW_ORIGIN if s.name.endswith("Origin") else _ALLOW_CREDENTIALS, s.args[0], True
            continue
        if len(s.args) != 2:
            continue
        got, proven = _values(model, s.body, s.args[0])
        if got and len(got) == 1 and got[0].lower() in (_ALLOW_ORIGIN, _ALLOW_CREDENTIALS):
            yield s, got[0].lower(), s.args[1], proven


def _proven_in_chain(body, node, types) -> bool:
    while isinstance(node, dict):
        if sites.is_type(body, body.type_of(node), *types):
            return True
        node = node.get("obj")
    return False


def _origin_read(model, body, expr) -> dict | None:
    """The call that reads the request's Origin header, when `expr` is one."""
    if not isinstance(expr, dict) or expr.get("k") != "call":
        return None
    if expr["name"] == "getOrigin":
        return expr
    args = expr.get("args") or []
    if expr["name"] in ("getHeader", "getHeaderString", "getFirst", "getFirstHeader") and len(args) == 1 \
            and [v.lower() for v in _values(model, body, args[0])[0] or []] == ["origin"]:
        return expr
    return None


def _assigned(body) -> dict[str, list]:
    cache = getattr(body, "_assigned", None)
    if cache is None:
        cache = body._assigned = {}
        for n in sites.walk(body.m.body or []):
            if n.get("k") == "local" and n.get("init") is not None:
                cache.setdefault(n["name"], []).append(n["init"])
            elif n.get("k") == "assign" and (n.get("target") or {}).get("k") == "name":
                cache.setdefault(n["target"]["id"], []).append(n.get("value"))
    return cache


_PRESENCE = ("isEmpty", "isBlank", "hasText", "hasLength", "isNotEmpty", "isNotBlank", "isNullOrEmpty",
             "nonNull", "isNull", "requireNonNull", "length")
_LOGGERS = ("log", "logger", "LOG", "LOGGER", "out", "err")
_LOG_CALLS = ("trace", "debug", "info", "warn", "error", "println", "print", "printf", "format")


def _says_nothing(call) -> bool:
    """A null or empty test: it lets every real origin through."""
    if call["name"] in _PRESENCE:
        return True
    if call["name"] not in ("equals", "equalsIgnoreCase"):
        return False
    for x in [call.get("obj"), *(call.get("args") or [])]:
        if not isinstance(x, dict):
            continue
        if x.get("k") == "lit" and (x.get("v") is None or str(x.get("v")).lower() in ("", "null")):
            return True
        if x.get("k") == "field" and x.get("name") == "EMPTY":
            return True
    return False


def _origin_check(model, body, variable: str | None, read) -> str:
    """How the method treats the Origin: 'exact' (an allow-list), 'weak' (another comparison), 'unread'
    (handed to a call that may check it) or ''."""
    cache = getattr(body, "_origin_checks", None)
    if cache is None:
        cache = body._origin_checks = {}
    if variable not in cache:
        cache[variable] = _find_origin_check(model, body, variable, read)
    return cache[variable]


def _find_origin_check(model, body, variable, read) -> str:
    # every variable that only ever holds the header: a check on one is a check on the Origin
    held = {n for n, values in _assigned(body).items()
            if all(_origin_read(model, body, v) is not None for v in values)} | {variable}

    def is_origin(e) -> bool:
        if not isinstance(e, dict):
            return False
        if e.get("k") == "name":
            return e["id"] in held
        return _origin_read(model, body, e) is not None

    def takes(c) -> bool:
        return is_origin(c.get("obj")) or any(map(is_origin, c.get("args") or []))

    source = read.get("obj") or {}
    nodes = list(sites.walk(body.m.body or []))
    found, unread = "", False
    in_condition: set[int] = set()
    for n in nodes:
        if n.get("k") == "switch" and is_origin(n.get("c") or n.get("e")):
            return "weak"
        if n.get("k") not in ("if", "cond", "while"):
            continue
        inside = list(sites.walk(n.get("c")))
        exits = any(x.get("k") in ("return", "throw") for x in sites.walk(n))
        negated = {id(x.get("e")) for x in inside if x.get("k") == "unary" and x.get("op") == "!"}
        for c in inside:
            in_condition.add(id(c))
            if c.get("k") != "call":
                continue
            if not takes(c):
                # `if (!allowed(request)) return;` may look at the Origin itself
                if exits and source.get("k") == "name" and any(
                        a.get("k") == "name" and a["id"] == source["id"] for a in c.get("args") or []):
                    unread = True
                continue
            if _says_nothing(c) or _origin_read(model, body, c) is not None:
                continue
            obj, args = c.get("obj"), c.get("args") or []
            # refusing only the origin "*" lets every real origin through
            if (exits or id(c) in negated) and c["name"] in ("equals", "equalsIgnoreCase") \
                    and any(sites.literal(x) == "*" for x in [obj, *args]):
                continue
            kind = body.type_of(obj) or ""
            exact = (c["name"] == "contains" and any(map(is_origin, args)) and kind.startswith("java.util.")) \
                or (c["name"] in ("equals", "equalsIgnoreCase")
                    and any(isinstance(x, dict) and x.get("k") == "lit" for x in [obj, *args]))
            if not exact:
                return "weak"
            # checked through a variable that is not the one written
            other = any(is_origin(x) and x.get("k") == "name" and x["id"] != variable for x in [obj, *args])
            found = "unread" if other or found == "unread" else "exact"
    if found:
        return found
    for n in nodes:
        if id(n) in in_condition:
            continue
        if n.get("k") == "new" and any(map(is_origin, n.get("args") or [])):
            return "unread"
        if n.get("k") != "call" or not takes(n) or _says_nothing(n) \
                or _origin_read(model, body, n) is not None:
            continue
        obj, args = n.get("obj") or {}, n.get("args") or []
        if n["name"] in _LOG_CALLS and str(obj.get("id") or obj.get("name")) in _LOGGERS:
            continue
        if n["name"] == "setAccessControlAllowOrigin":
            continue
        if n["name"] in _HEADER_WRITES and len(args) == 2 and \
                [v.lower() for v in _values(model, body, args[0])[0] or []] in ([_ALLOW_ORIGIN], ["vary"]):
            continue
        return "unread"
    return "unread" if unread else ""


_HEADER_READS = ("getHeader", "getHeaders", "getHeaderString", "getFirst", "getFirstHeader")


def _request_handed_over(body, read, write) -> bool:
    """Before `write`, the request the Origin is read from is passed to a call that may refuse the origin."""
    root = read.get("obj")
    while isinstance(root, dict) and root.get("k") != "name":
        root = root.get("obj") or root.get("e")
    if not root:
        return False
    cache = getattr(body, "_handed", None)
    if cache is None:
        nodes = list(sites.walk(body.m.body or []))
        cache = body._handed = (nodes, {id(n): i for i, n in enumerate(nodes)}, {})
    nodes, order, first = cache
    name = root["id"]
    if name not in first:
        names = {name}
        for value in _assigned(body).get(name, []):
            while isinstance(value, dict) and value.get("k") == "cast":
                value = value.get("e")
            if isinstance(value, dict) and value.get("k") == "name":
                names.add(value["id"])

        def is_request(e) -> bool:
            while isinstance(e, dict) and (e.get("k") == "cast" or (
                    e.get("k") == "call" and e.get("name") in ("getRequest", "getHeaders"))):
                e = e.get("e") or e.get("obj")
            return isinstance(e, dict) and e.get("k") == "name" and e["id"] in names

        def takes(n) -> bool:
            if n.get("k") not in ("call", "new") or not any(map(is_request, n.get("args") or [])):
                return False
            if n["k"] == "new":
                return True
            obj = n.get("obj") or {}
            logs = n["name"] in _LOG_CALLS and str(obj.get("id") or obj.get("name")) in _LOGGERS
            return not (logs or n["name"] in _HEADER_READS or n["name"] == "doFilter" or _says_nothing(n))

        first[name] = next((i for i, n in enumerate(nodes) if takes(n)), None)
    return first[name] is not None and first[name] < order.get(id(write), len(nodes))


def _cors_headers(model) -> list:
    writes = list(_header_writes(model))
    credentials: dict[int, bool | None] = {}
    files: set[str] = set()
    for s, name, value, _proven in writes:
        if name == _ALLOW_CREDENTIALS:
            got = sites.strings(s, value, model)
            text = got[0].lower() if got and len(got) == 1 else None
            flag = _bool(value) if text is None else text == "true"
            if flag is not False:
                credentials[id(s.body)] = flag
                files.add(s.file)
    out = []
    for s, name, value, named in writes:
        if name != _ALLOW_ORIGIN:
            continue
        body = s.body
        sure = _sure(model, body, s.node)
        if sure is None:
            continue
        creds = credentials.get(id(body), None if s.file in files else False)
        variable = value["id"] if value.get("k") == "name" else None
        candidates = _assigned(body).get(variable, []) if variable else [value]
        read = next((r for r in (_origin_read(model, body, c) for c in candidates) if r), None)
        if read is not None:
            sure = sure or (_scope(model, body) == "prod" and _only_tests(body, s.node, variable))
            check_kind = _origin_check(model, body, variable, read)
            if check_kind == "exact":
                continue
            if not check_kind and _request_handed_over(body, read, s.node):
                check_kind = "unread"
            if creds is False:
                severity, certain, what = "low", False, \
                    "the request's Origin is echoed back, without credentials. Check which origins should read this"
            elif check_kind == "weak":
                severity, certain, what = "medium", False, \
                    "the request's Origin is echoed back after a check that is not an exact allow-list. " \
                    "Verify that no other origin passes it"
            elif check_kind == "unread":
                severity, certain, what = "medium", False, \
                    "the request's Origin is echoed back with credentials, and another call that may check it " \
                    "could not be read. Verify that it rejects every origin that is not listed"
            else:
                severity, what = "high", \
                    "the request's Origin is echoed back with credentials allowed, so any site can read " \
                    "responses as the logged-in user"
                certain = creds is True and sure and _proven_in_chain(body, s.node.get("obj"), _RESPONSES) \
                    and _proven_in_chain(body, read.get("obj"), _REQUESTS)
        else:
            got = _values(model, body, value)[0]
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
                            s.file, _at(model, s.file, s.line, s.name), certain and named))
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
                                    rel, line, certain and "#cond" not in attrs))
    return out


def _token_only(model) -> bool:
    """Every security chain is stateless or bearer-token only, so a browser adds no login by itself."""
    if "config_token_only" not in model.cache:
        bodies = _http_bodies(model)
        model.cache["config_token_only"] = bool(bodies) and not any(True for _ in _xml_chains(model)) \
            and all(_csrf_login(model, b) is None for b in bodies) \
            and any(_stateless(b) or _enabled(b, "oauth2ResourceServer") for b in bodies)
    return model.cache["config_token_only"]


def _cors(model, routes) -> list:
    out = _cors_annotations(model) + _cors_code(model) + _cors_headers(model) + _cors_config(model)
    for f in out:
        if f.confidence is None and "credentials" in f.description and _token_only(model):
            f.confidence = "REVIEW"
            f.description += " The security chains look token-only; check whether any cookie logs a user in."
    return out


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
        calls = _enabled(body, *_COOKIE_LOGIN)
        if all(id(s.node) in _branches(body) for s in calls):
            return "medium", False, (f"the chain enables {listed} on a condition. Check when it holds; with it "
                                     "the browser sends the login with requests another site makes")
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


_EVERY_PATH = ("/**", "**")
_EVERY_REGEX = (".*", "/.*", ".+", "/.+")


def _matches_all(model, body, expr, env, depth: int = 0) -> bool:
    """A path or matcher object that matches every request."""
    expr = security_spring._normalize(expr, env)
    if not isinstance(expr, dict) or depth > 8:
        return False
    k = expr.get("k")
    args = expr.get("args") or []
    if k == "array":
        return any(_matches_all(model, body, i, env, depth + 1) for i in expr.get("items") or [])
    if k == "field" and expr.get("name") == "INSTANCE" and "AnyRequestMatcher" in security_spring._render(expr):
        return True
    if k == "new":
        kind = sites.simple(str(body.type_of(expr) or expr.get("type") or ""))
        if kind == "OrRequestMatcher":
            return any(_matches_all(model, body, a, env, depth + 1) for a in args)
        if not kind.endswith("Matcher") or kind.startswith("Negated") or len(args) != 1:
            return False
        values = sites.strings(body, args[0], model) or []
        return any(v in (_EVERY_REGEX if "Regex" in kind else _EVERY_PATH) for v in values)
    if k == "call" and expr["name"] in ("antMatcher", "matcher", "pattern", "regexMatcher") and len(args) == 1:
        values = sites.strings(body, args[0], model) or []
        return any(v in (_EVERY_REGEX if expr["name"] == "regexMatcher" else _EVERY_PATH) for v in values)
    return any(v in _EVERY_PATH for v in sites.strings(body, expr, model) or [])


def _accept(model, rule: str, file: str, line: int, reason: str) -> None:
    """The setting at this line was read and is no problem: the older `rule` there is not certain."""
    model.cache.setdefault("config_accepted", {})[(rule, file.replace("\\", "/"), line)] = reason


def _csrf(model, routes) -> list:
    out = []
    logins: dict[int, object] = {}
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
            env = security_spring._local_env(s.body.m) if done else {}
            off = next((n for name, n in done if name in ("ignoringRequestMatchers", "ignoringAntMatchers")
                        and any(_matches_all(model, s.body, a, env) for a in n.get("args") or [])), None)
        if off is None:
            continue
        body = s.body
        proven = _on_http(s)
        if not proven and not any(i.startswith("org.springframework.security") for i in body.f.imports):
            continue
        sure = _sure(model, body, off)
        if sure is None:
            if proven:
                _accept(model, "AUTH-003", s.file, _at(model, s.file, s.line, "csrf"),
                        "this code is under a profile or path that is not used in production")
            continue
        if proven and id(body) not in logins:
            logins[id(body)] = _csrf_login(model, body)
        got = logins[id(body)] if proven else \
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
        if stateless and not cookie and not names & {"http-basic", "x509"}:
            continue
        certain = bool(cookie) and (not stateless or "remember-me" in cookie) and "#cond" not in kid[2]
        why = f"the chain uses {', '.join(sorted(cookie))}" if cookie else \
            "the chain uses client certificates, which a browser sends by itself" if "x509" in names \
            else "the kind of login could not be told"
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


def _frames_replaced(model, body) -> str:
    """'yes': this method sets another framing rule; 'maybe': it could not be read; "" none found."""
    cache = getattr(body, "_frames", None)
    if cache is not None:
        return cache
    state = ""
    report_only = any(s.name == "reportOnly" for s in body.calls)

    def policy(expr) -> str:
        got = sites.strings(body, expr, model)
        if got is None:
            return "maybe"
        text = " ".join(got).lower()
        if "frame-ancestors" not in text or report_only:
            return ""
        return "maybe" if re.search(r"frame-ancestors[^;]{0,200}?(?<![.\w/:])\*(?![.\w])", text) else "yes"

    found = []
    for s in body.calls:
        if s.name == "XFrameOptionsHeaderWriter":
            found.append("maybe" if "ALLOW_FROM" in " ".join(map(security_spring._render, s.args)) else "yes")
        elif s.name == "StaticHeadersWriter" and len(s.args) == 2:
            header = [v.lower() for v in sites.strings(body, s.args[0], model) or []]
            if not header:
                found.append("maybe")
            elif header == ["x-frame-options"]:
                found.append("yes")
            elif header == ["content-security-policy"]:
                found.append(policy(s.args[1]))
        elif s.name in ("policyDirectives", "contentSecurityPolicy") and len(s.args) == 1 \
                and s.args[0].get("k") not in ("lambda", "mref"):
            found.append(policy(s.args[0]))
        elif s.name == "addHeaderWriter" and not (s.args and s.args[0].get("k") == "new"
                                                  and any(w in security_spring._render(s.args[0])
                                                          for w in ("XFrameOptions", "StaticHeaders"))):
            found.append("maybe")
    state = "yes" if "yes" in found else "maybe" if "maybe" in found else ""
    body._frames = state
    return state


def _frames_set_elsewhere(model) -> bool:
    """Some code writes X-Frame-Options or a Content-Security-Policy with frame-ancestors itself."""
    if "config_framing" not in model.cache:
        found = False
        for s in sites.sites(model, "setHeader", "addHeader"):
            if len(s.args) != 2:
                continue
            header = [v.lower() for v in sites.strings(s, s.args[0], model) or []]
            value = " ".join(sites.strings(s, s.args[1], model) or ["?"]).lower()
            if header == ["x-frame-options"] or (header == ["content-security-policy"]
                                                 and ("frame-ancestors" in value or value == "?")):
                found = True
                break
        model.cache["config_framing"] = found
    return model.cache["config_framing"]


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
            replaced = _frames_replaced(model, s.body)
            if replaced == "yes":
                continue
            if not replaced and _frames_set_elsewhere(model):
                replaced = "maybe"
            add("JAVA-CFG-002", "low", "Frame options are off",
                f"X-Frame-Options is turned off in {where}, so other sites can put these pages in a frame."
                + ("" if html else " No HTML pages were found; check whether this chain serves any.")
                + (" Another framing rule may replace it; check the response headers." if replaced else ""),
                s, "frameOptions", sure and html and not replaced)
    for rel, _http, kids in _xml_chains(model):
        for ns, name, attrs, line, _parent in kids:
            if ns == _SECURITY_NS and attrs.get("disabled", "").lower() == "true":
                sure = "#cond" not in attrs
                if name == "headers":
                    out.append(_finding("JAVA-CFG-002", "medium", "Security headers are off",
                                        "All default security headers are turned off in XML.", rel, line, sure))
                elif name == "frame-options":
                    out.append(_finding("JAVA-CFG-002", "low", "Frame options are off",
                                        "X-Frame-Options is turned off in XML. Check whether pages are served.",
                                        rel, line, False))
                elif name == "hsts":
                    out.append(_finding("JAVA-CRY-002", "low", "HSTS is off",
                                        "Strict-Transport-Security is turned off in XML. Check whether a proxy "
                                        "adds the header.", rel, line, sure and _has_login(model)))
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
            every = (s.node.get("obj") or {}).get("name") == "anyRequest"
            out.append(_finding("JAVA-CRY-002", "medium", "Requests are forced to plain HTTP",
                                f"{s.body.t.name}.{s.body.m.name} requires an insecure channel" +
                                ("." if every else " for some paths; check what is sent on them."), s.file,
                                _at(model, s.file, s.line, "requiresInsecure"), sure and every))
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


def _endpoint(config, name: str) -> str:
    """'on' (a setting turns it on), 'off', 'default' (no setting) or 'unknown'."""
    base = f"management.endpoint.{name}"
    every = "management.endpoints"
    if _setting(config, f"{every}.access.max-permitted")[0] == "none":
        return "off"
    for key, off, on in ((f"{base}.access", ("none",), ("unrestricted", "read-only", "readonly")),
                         (f"{base}.enabled", ("false",), ("true",)),
                         (f"{every}.access.default", ("none",), ()),
                         (f"{every}.enabled-by-default", ("false",), ())):
        value, _literal, cv = _setting(config, key)
        if cv is None:
            continue
        value = value.replace("_", "-")
        if value in off:
            return "off"
        if value in on:
            return "on"
        if not on:
            return "default"
        return "unknown"
    return "default"


def _default_health_is_public(model, mod) -> bool:
    """Spring Boot's own chain, used when the application defines none, leaves /health open."""
    artifacts = _artifacts(model, mod)
    return "spring-boot-starter-security" in artifacts and not _http_bodies(model) \
        and not any(True for _ in _xml_chains(model)) \
        and not any(x in a for a in artifacts for x in _OTHER_SECURITY)


_SWITCH_KEY = re.compile(r"management\.(server\.port|endpoints\.web\.exposure\.exclude(\[\d+\])?"
                         r"|endpoints?\..*(enabled|enabledbydefault|access|access\.default|maxpermitted))")


def _unsettled(config) -> bool:
    """A path mapping moves an endpoint, or a placeholder decides what is switched off."""
    return bool(config.keys("management.endpoints.web.path-mapping")) or any(
        _SWITCH_KEY.fullmatch(k) and config.get(k) and not _value(config.get(k))[1] for k in config.keys("management"))


def _accept_exposure(model, config, cv, reason: str) -> None:
    if model.cache.get("config_profile") is None and not _unsettled(config):
        line = _anchor(model, cv)
        for at in (line, line - 1):         # nested YAML: the older check points at `exposure:`
            _accept(model, "AUTH-004", cv.file, at, reason)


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
            if cv is not None:
                _accept_exposure(model, config, cv, "the settings switch off the management port")
            continue
        separate = port_cv is not None and port != (_setting(config, "server.port")[0] or "8080")
        unread = [c for c in written if _value(c)[0] is None]
        if cv is not None and (include or unread):
            excluded = set(_items(config, "management.endpoints.web.exposure.exclude")[0])
            shutdown = _setting(config, "management.endpoint.shutdown.enabled")[0] == "true" \
                or _setting(config, "management.endpoint.shutdown.access")[0] in ("unrestricted", "read-only")
            listed = [n for n in (_SENSITIVE if "*" in include else include) if n in _SENSITIVE
                      and n not in excluded]
            states = {n: _endpoint(config, n) for n in listed}
            names = [n for n in listed if states[n] != "off" and (n not in _OFF_BY_DEFAULT or states[n] == "on"
                     or (n == "shutdown" and shutdown))]
            off = [n for n in listed if states[n] == "off"]
            if "*" in excluded:
                names = []
            # heapdump is closed by default from Spring Boot 3.5, which the settings do not show
            proven = [n for n in names if states[n] == "on" or (states[n] == "default" and n != "heapdump")
                      or (n == "shutdown" and shutdown)]
            values = _setting(config, "management.endpoint.env.show-values")[0] == "always" \
                or _setting(config, "management.endpoint.configprops.show-values")[0] == "always"
            if not names and not unread and listed:
                _accept_exposure(model, config, cv, "every sensitive endpoint it lists is switched off or excluded")
            if names or unread:
                state = _worst(_access(model, mod, f"{base}/{n}") for n in names) if names else "unknown"
                if state != "protected" or (values and {"env", "configprops"} & set(names)):
                    every = "*" in include and not off
                    shown = "*" if every else ", ".join(names)
                    if unread and not names:
                        what = "The list of exposed actuator endpoints comes from a placeholder; check its value."
                        title, severity = "Actuator exposure could not be read", "medium"
                    else:
                        title = f"Sensitive actuator endpoints exposed: {shown}"
                        severity = "high" if _SEVERE & set([*names, *(["*"] if every else [])]) else "medium"
                        what = {"public": f"{shown} under {base} can be called without logging in.",
                                "unknown": f"{shown} under {base} is exposed and it could not be told whether a "
                                           "login is required.",
                                "protected": f"{shown} under {base} needs a login and shows values in clear: "
                                             "check that only administrators get in."}[state]
                    if values:
                        what += " show-values=always prints property values, secrets included."
                    if separate:
                        what += f" Management runs on its own port ({port}); check who can reach it."
                    if names == ["heapdump"] and not proven:
                        what += " From Spring Boot 3.5 heapdump also needs management.endpoint.heapdump.access."
                    certain = bool(proven) and present and literal and base_literal and not separate \
                        and _worst(_access(model, mod, f"{base}/{n}") for n in proven) == "public"
                    out.append(_finding("JAVA-CFG-003", severity, title, what + missing, cv.file,
                                        _anchor(model, cv), certain))
                elif names and not unread and "shutdown" not in names and not separate and base_literal:
                    _accept_exposure(model, config, cv, "the security configuration requires a login for the exposed "
                                                "endpoints; check which users may call them")
        shown_health = (cv is None or "*" in include or "health" in include or bool(unread)) \
            and not {"health", "*"} & set(_items(config, "management.endpoints.web.exposure.exclude")[0]) \
            and _endpoint(config, "health") != "off"
        if health_cv is not None and health == "always" and shown_health:
            state = _access(model, mod, f"{base}/health")
            if state == "protected" and base_literal and _default_health_is_public(model, mod):
                state = "public"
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
            artifacts = _artifacts(model, mod) if on == "true" else set()
            spring = any(a.startswith("spring-boot") for a in artifacts)
            if on == "true" and (spring or not any(a.startswith("quarkus") for a in artifacts)):
                out.append(_finding("JAVA-CFG-004", "low", "Debug mode enabled in production",
                                    f"{key}=true is set for production and logs internal details of the "
                                    "application.", cv.file, cv.line, literal and spring))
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
_KNIFE4J = re.compile(r"knife4j(?:-openapi([23]))?(?:-jakarta)?-spring-boot-starter")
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
        for a in declared:
            knife = _KNIFE4J.fullmatch(a)
            if knife and knife.group(1) == "3":
                doc = doc or a
            elif knife:
                fox = fox or a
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
