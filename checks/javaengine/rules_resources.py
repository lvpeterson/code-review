"""Resource, business-flow and consumption findings: JAVA-RES-001 (unbounded body or upload), RES-002
(no rate limiting on logins), RES-003 (unbounded pages or GraphQL queries), RES-004 (ReDoS), RES-005
(outbound call without a timeout), RES-006 (decompression without a cap), JAVA-DES-001 (business flow
without throttling), JAVA-CONSUME-001 (external response reaches a sink) and CONSUME-002 (redirects).

Values from the request are followed inside one method and one call away from a route handler; what
rests on more than that is left out (see the Java README)."""
from __future__ import annotations

import re

from checks.javaengine import sites
from checks.javaengine.findings import java_finding
from checks.javaengine.ir import iter_types

_REQUEST = tuple(f"jakarta.servlet.{n}" for n in ("http.HttpServletRequest", "ServletRequest"))
_BOUND = {"RequestParam", "PathVariable", "RequestBody", "RequestHeader", "CookieValue", "MatrixVariable",
          "ModelAttribute", "QueryParam", "PathParam", "HeaderParam", "FormParam", "CookieParam"}
_SIMPLE = {"String", "int", "Integer", "long", "Long"}
_KEEP = {"trim", "strip", "toString", "toLowerCase", "toUpperCase", "intern", "substring", "orElse", "get"}
_STATIC_KEEP = {"valueOf", "format", "join", "parseInt", "parseLong", "requireNonNull"}
# what a regular expression can come in, and what cannot carry one
_TEXT = {"String", "CharSequence", "StringBuilder", "StringBuffer"}
_NUMBERS = {"int", "long", "short", "byte", "double", "float", "boolean", "char", "Integer", "Long", "Short", "Byte",
            "Double", "Float", "Boolean", "Character", "BigInteger", "BigDecimal"}
_INERT = _NUMBERS | {"UUID", "Instant", "LocalDate", "LocalDateTime", "LocalTime", "OffsetDateTime",
                     "ZonedDateTime", "Date"}
_CONTAINERS = {"List", "Set", "Collection", "Map", "Optional"}
# parameter annotations that bind or mark a value without restricting what it may hold
_UNRESTRICTING = _BOUND | {"NotNull", "NotBlank", "NotEmpty", "Nullable", "NonNull", "Nonnull", "Valid", "Validated",
                           "Parameter", "ApiParam", "DefaultValue", "Encoded"}


def _facts(model, body) -> dict:
    """What several rules ask about one method, read once."""
    cache = model.cache.setdefault("resources_facts", {})
    facts = cache.get(id(body))
    if facts is None:
        facts = cache[id(body)] = {"inits": {}, "held": {}, "receivers": set(), "conditions": set(),
                                   "checked": set(), "escaped": None, "lambdas": set()}
        for n in sites.walk(body.m.body):
            k = n.get("k")
            if k == "local" and n.get("name") and n.get("init") is not None:
                facts["inits"].setdefault(n["name"], n["init"])
                facts["held"].setdefault(id(_strip_cast(n["init"])), n["name"])
            elif k == "if":
                facts["conditions"].update(x["id"] for x in sites.walk(n.get("c")) if x.get("k") == "name")
            elif k == "call":
                if n.get("obj") is not None:
                    facts["receivers"].add(id(_strip_cast(n["obj"])))
                if _CHECKING.search(n.get("name") or ""):
                    facts["checked"].update(x["id"] for x in sites.walk(n.get("args")) if x.get("k") == "name")
            elif k == "lambda":
                facts["lambdas"].update(n.get("params") or [])
    return facts


def _kind_of_type(model, body, text: str) -> str:
    """"text" (may hold a pattern), "inert" (a number, id or enum) or "unknown"."""
    text = (text or "").strip()
    base, _, rest = text.partition("<")
    name = base.strip().rsplit(".", 1)[-1]
    if rest:
        inner = [a.strip().rsplit(".", 1)[-1] for a in rest.rstrip(">. []").split(",")]
        if name in _CONTAINERS and all(a in _TEXT for a in inner):
            return "text"
        return "inert" if name in _CONTAINERS and all(a in _INERT for a in inner) else "unknown"
    if name.endswith(("[]", "...")):
        name = name.rstrip("[]. ")
        return "text" if name in _TEXT or name == "char" else "unknown"
    if name in _TEXT:
        return "text"
    if name in _INERT:
        return "inert"
    decl = model.index.resolve_type(base.strip(), body.f) if base else None
    return "inert" if decl is not None and decl.kind == "enum" else "unknown"


# -- where request values are -----------------------------------------------

def _handlers(model, routes) -> dict:
    """id(Body) -> route, for the bodies that are route handlers."""
    at = {}
    for r in routes:
        at.setdefault((r.meta.get("controller_file") or r.file, r.line), r)
        at.setdefault((r.file, r.line), r)
    return {id(b): at[(b.f.path, b.m.line)] for b in sites.bodies(model) if (b.f.path, b.m.line) in at}


def _from_request(body, call) -> bool:
    return call.get("name") in ("getParameter", "getHeader", "getQueryString") and \
        sites.is_type(body, body.type_of(call.get("obj")), *_REQUEST)


def _pattern_quote(body, call) -> bool:
    obj = call.get("obj")
    if call.get("name") != "quote":
        return False
    if obj is None:
        return "java.util.regex.Pattern.quote" in " ".join(body.f.static_imports)
    return (obj.get("id") or obj.get("name")) == "Pattern"


def _flow(body, e, names, text=False):
    """How a request value reaches `e`: "direct", "derived" (a getter or another method's parameter),
    "wrapped" (through a call that may escape or bound it) or None. With `text`, a value that became a number is
    dropped: it can no longer carry a pattern."""
    found = set()
    stack = [(e, None)]
    while stack:
        n, how = stack.pop()
        if not isinstance(n, dict):
            continue
        k = n.get("k")
        if k == "name":
            if n.get("id") in names:
                found.add(how or names[n["id"]])
        elif k == "bin" and n.get("op") == "+":
            stack += [(n.get("l"), how), (n.get("r"), how)]
        elif k == "cast":
            stack.append((n.get("e"), how))
        elif k == "cond":
            stack += [(n.get("a"), how), (n.get("b"), how)]
        elif k == "field":
            stack.append((n.get("obj"), how or "derived"))
        elif k == "call":
            name, obj, args = n.get("name") or "", n.get("obj"), n.get("args") or []
            if _from_request(body, n):
                found.add(how or "direct")
            elif _pattern_quote(body, n):
                continue    # Pattern.quote: the value is literal text from here on
            elif text and (name in ("parseInt", "parseLong", "hashCode", "length")
                           or name == "valueOf" and (obj or {}).get("id") in _NUMBERS):
                continue
            elif name in _STATIC_KEEP or name == "max" and (obj or {}).get("id") in ("Math", "Integer", "Long"):
                stack += [(a, how) for a in args] + [(obj, how)]
            elif name in _KEEP:
                stack.append((obj, how))
            elif re.match(r"(get|is)[A-Z]", name) and not args:
                stack.append((obj, "derived" if how != "wrapped" else how))
            else:
                stack += [(a, "wrapped") for a in args] + [(obj, "wrapped")]
    return next((h for h in ("direct", "derived", "wrapped") if h in found), None)


def _locals(model, body, names: dict, text: bool) -> dict:
    for n in sites.walk(body.m.body):
        if n.get("k") == "local" and n.get("name"):
            name, value = n["name"], n.get("init")
            if text and n.get("type") not in (None, "var") and _kind_of_type(model, body, n["type"]) == "inert":
                continue
        elif n.get("k") == "assign" and (n.get("target") or {}).get("k") == "name":
            name, value = n["target"].get("id"), n.get("value")
        else:
            continue
        how = _flow(body, value, names, text)
        if how:
            names[name] = how
        elif any(x.get("k") == "call" and _pattern_quote(body, x) for x in sites.walk(value)):
            names.pop(name, None)
        elif text and n.get("k") == "assign" and name in names \
                and any(x.get("k") == "name" and x.get("id") in names for x in sites.walk(value)) \
                and any(x.get("k") == "call" for x in sites.walk(value)):
            names[name] = "wrapped"     # q = TABLE.get(q): what it holds now is not what was sent
    return names


def _request_names(model, routes, handlers, text=False) -> dict:
    """id(Body) -> {variable: "direct" | "derived"}, including one call away from a handler. With `text`, only
    values that can carry a pattern: "direct" then needs a string type and no restricting annotation."""
    out, by_method = {}, {id(b.m): b for b in sites.bodies(model)}
    for body in sites.bodies(model):
        names = {}
        route = handlers.get(id(body))
        if route is not None:
            for p in body.m.params:
                anns = {a.name.rsplit(".", 1)[-1] for a in p.annotations}
                kind = _kind_of_type(model, body, p.type) if text else None
                if kind == "inert":
                    continue
                if anns & _BOUND or (not anns and p.type in _SIMPLE):
                    names[p.name] = "direct"
                    if text and (kind != "text" or anns - _UNRESTRICTING):
                        names[p.name] = "derived"
                elif not anns and p.type.endswith(("Request", "Form", "Dto", "DTO", "Query")):
                    names[p.name] = "derived"
        out[id(body)] = _locals(model, body, names, text)
    hops: dict[int, dict] = {}
    bounded: dict[tuple[int, str], bool] = {}

    def is_bounded(body, name):
        key = id(body), name
        if key not in bounded:
            bounded[key] = name in _capped(model, body)
        return bounded[key]
    for body in sites.bodies(model):
        if id(body) not in handlers or not out[id(body)]:
            continue
        for site in body.calls:
            if site.node["k"] != "call" or not site.args:
                continue
            passed = [(i, a) for i, a in enumerate(site.args)
                      if _flow(body, a, out[id(body)], text) in ("direct", "derived")
                      and not (not text and a.get("k") == "name" and is_bounded(body, a["id"]))]
            if not passed:
                continue
            targets = model.index.resolve_call(body.f, body.t, body.m, site.node)
            if len(targets) != 1 or id(targets[0][1]) not in by_method:
                continue
            callee = by_method[id(targets[0][1])]
            params = targets[0][1].params
            for i, _a in passed:
                if i < len(params) and not (text and _kind_of_type(model, callee, params[i].type) == "inert"):
                    hops.setdefault(id(callee), {})[params[i].name] = "derived"
    for body in sites.bodies(model):
        if id(body) in hops:
            out[id(body)] = _locals(model, body, {**hops[id(body)], **out[id(body)]}, text)
    return out


def _mentions(expr, name: str) -> bool:
    return any(n.get("k") == "name" and n.get("id") == name for n in sites.walk(expr))


_CHECKING = re.compile(r"(?i)valid|check|limit|clamp|cap|restrict|sanit|^min$|verify|assert")


def _comparisons(cond, name: str):
    """"big" or "small" for each comparison in `cond` that, when true, says `name` is large or is small."""
    stack = [(cond, False)]
    while stack:
        n, negated = stack.pop()
        if not isinstance(n, dict):
            continue
        if n.get("k") == "unary" and n.get("op") == "!":
            stack.append((n.get("e"), not negated))
        elif n.get("k") == "bin" and n.get("op") in ("&&", "||"):
            stack += [(n.get("l"), negated), (n.get("r"), negated)]
        elif n.get("k") == "bin" and n.get("op") in ("<", "<=", ">", ">="):
            big, small = (n.get("l"), n.get("r")) if n["op"].startswith(">") else (n.get("r"), n.get("l"))
            for side, kind in ((big, "big"), (small, "small")):
                if _mentions(side, name):
                    yield ("small" if kind == "big" else "big") if negated else kind


def _assigns(block, name: str) -> bool:
    return any(n.get("k") == "assign" and (n.get("target") or {}).get("id") == name for n in sites.walk(block))


def _rejects(block, name: str) -> bool:
    """The block leaves without using the value."""
    return any(n.get("k") in ("throw", "continue", "break")
               or n.get("k") == "return" and not _mentions(n.get("e"), name) for n in sites.walk(block))


def _bounds_above(node: dict, name: str) -> bool:
    """This `if`, `?:` or loop keeps `name` from being larger than some value. A lower bound does not count."""
    k = node.get("k")
    if k == "if":
        then, other = node.get("then"), node.get("else")
        for kind in _comparisons(node.get("c"), name):
            if kind == "big" and (_assigns(then, name) or _rejects(then, name)
                                  or _mentions(other, name) and not _mentions(then, name)):
                return True
            if kind == "small" and (_rejects(other, name) or _assigns(other, name)
                                    or _mentions(then, name) and not _assigns(then, name)):
                return True
    elif k == "cond":
        a, b = _mentions(node.get("a"), name), _mentions(node.get("b"), name)
        return any((b and not a) if kind == "big" else (a and not b) for kind in _comparisons(node.get("c"), name))
    elif k in ("while", "do"):
        return _assigns(node.get("body"), name) and "big" in _comparisons(node.get("c"), name)
    return False


# the first word of a call that says it caps what it is given, when its code cannot be read
_CAP_WORDS = {"clamp", "cap", "limit", "restrict"}
# calls that throw unless their condition holds
_REQUIRES = {"checkArgument", "checkState", "isTrue", "assertTrue"}


def _capped(model, body, depth=0) -> set:
    """The names of one method that have an upper bound."""
    cache = model.cache.setdefault("resources_capped", {})
    if id(body) in cache:
        return cache[id(body)]
    names: set = set()
    cache[id(body)] = names
    for p in body.m.params:
        a = sites.annotation(p.annotations, "Max", "Range", "DecimalMax")
        if a and (not a.name.endswith("Range") or "max" in a.args):     # @Range(min = 1) has no upper bound
            names.add(p.name)
    for n in sites.walk(body.m.body):
        k = n.get("k")
        if k in ("if", "cond", "while", "do"):
            for x in {x["id"] for x in sites.walk(n.get("c")) if x.get("k") == "name"} - names:
                if _bounds_above(n, x):
                    names.add(x)
        elif k == "local" and n.get("name") and _is_cap(model, body, n.get("init"), names, depth):
            names.add(n["name"])
        elif k == "assign" and (n.get("target") or {}).get("k") == "name" \
                and _is_cap(model, body, n.get("value"), names, depth):
            names.add(n["target"].get("id"))
        elif k == "call":
            args = n.get("args") or []
            if n.get("name") in _REQUIRES and args:
                names.update(x["id"] for x in sites.walk(args[0]) if x.get("k") == "name"
                             and "small" in _comparisons(args[0], x["id"]))
                continue
            plain = [(i, a["id"]) for i, a in enumerate(args) if isinstance(a, dict) and a.get("k") == "name"]
            if not plain:
                continue
            callee = _callee(model, body, n, depth)
            if callee is not None:
                inner = _capped(model, callee, depth + 1)
                names.update(x for i, x in plain if i < len(callee.m.params) and callee.m.params[i].name in inner)
            elif _named_cap(n):
                names.update(x for _i, x in plain)
    return names


def _named_cap(call) -> bool:
    words = _words(call.get("name") or "")
    # `limit` alone is Stream.limit and the like: it uses a size, it does not cap one
    return bool(words) and words[0] in _CAP_WORDS and words != ["limit"]


def _callee(model, body, call, depth):
    """The one project method this call runs, followed two calls deep."""
    if depth >= 2:
        return None
    by_method = model.cache.get("resources_methods")
    if by_method is None:
        by_method = model.cache["resources_methods"] = {id(b.m): b for b in sites.bodies(model)}
    targets = model.index.resolve_call(body.f, body.t, body.m, call)
    return by_method.get(id(targets[0][1])) if len(targets) == 1 else None


def _is_cap(model, body, e, capped, depth=0) -> bool:
    """The value of the expression has an upper bound."""
    e = _strip_cast(e)
    if not isinstance(e, dict):
        return False
    k = e.get("k")
    if k == "name":
        return e.get("id") in capped
    if k == "cond":
        given = {x["id"] for x in sites.walk(e.get("c")) if x.get("k") == "name"}
        return any(_bounds_above(e, x) for x in given)
    if k != "call":
        return False
    name, obj, args = e.get("name") or "", (e.get("obj") or {}).get("id"), e.get("args") or []
    params = {p.name: "direct" for p in body.m.params}

    def fixed(a):       # not something the caller of this method chose
        return _flow(body, a, params) is None

    if obj in ("Math", "Integer", "Long", "NumberUtils", "Ints"):
        if name == "clamp" and len(args) == 3:
            return fixed(args[2]) or _is_cap(model, body, args[2], capped, depth)
        if name in ("min", "max") and len(args) == 2:
            bounded = [_is_cap(model, body, a, capped, depth) for a in args]
            if name == "min":
                return any(bounded) or any(fixed(a) for a in args)
            return all(b or fixed(a) for a, b in zip(args, bounded))
    if name in ("toIntExact", "parseInt", "valueOf", "intValue"):
        return _is_cap(model, body, args[0] if args else e.get("obj"), capped, depth)
    callee = _callee(model, body, e, depth)
    if callee is None:
        return _named_cap(e)
    inner = _capped(model, callee, depth + 1)
    returns = [n.get("e") for n in sites.walk(callee.m.body) if n.get("k") == "return"]
    for i, p in enumerate(callee.m.params[:len(args)]):
        if fixed(args[i]):
            continue
        used = [r for r in returns if _mentions(r, p.name)]
        if p.name not in inner and not (used and all(_is_cap(model, callee, r, inner, depth + 1) for r in used)):
            return False
    return True


# -- RES-001 ------------------------------------------------------------------

_SIZE_KEYS = ("spring.servlet.multipart.max-file-size", "spring.servlet.multipart.max-request-size",
              "spring.http.multipart.max-file-size", "spring.http.multipart.max-request-size",
              "server.tomcat.max-swallow-size", "server.tomcat.max-http-form-post-size",
              "server.tomcat.max-http-post-size", "server.jetty.max-http-form-post-size",
              "server.jetty.max-http-post-size", "server.undertow.max-http-post-size",
              "spring.codec.max-in-memory-size", "quarkus.http.limits.max-body-size")
_UNITS = {"": 1, "B": 1, "K": 1 << 10, "KB": 1 << 10, "M": 1 << 20, "MB": 1 << 20, "G": 1 << 30,
          "GB": 1 << 30, "T": 1 << 40, "TB": 1 << 40}
_SIZE = re.compile(r"(-?\d{1,18}) ?([KMGT]?B?)", re.I)
_PLACEHOLDER = re.compile(r"\$\{[^:{}]*:([^{}]*)\}")


def _unbounded(value: str) -> bool:
    m = _SIZE.fullmatch(value.strip())
    if not m:
        return False
    n = int(m[1])
    return n < 0 or n * _UNITS[m[2].upper()] > 1 << 30


def _config_body_limits(model) -> list:
    out, seen = [], set()
    for module in model.modules:
        config = model.config_for(f"{module.dir}/_" if module.dir else "_")
        for key in _SIZE_KEYS:
            cv = config.get(key)
            if cv is None or (cv.file, cv.line) in seen:
                continue
            placeholder = _PLACEHOLDER.fullmatch(cv.value.strip())
            if not _unbounded(placeholder[1] if placeholder else cv.value):
                continue
            seen.add((cv.file, cv.line))
            note = " The value is the default of a placeholder: check what the deployment sets." \
                if placeholder else ""
            out.append(java_finding(
                "JAVA-RES-001", "medium", "Unbounded request body or upload size",
                f"{key}={cv.value} allows a request with no practical size limit, which can exhaust "
                f"memory or disk. A limit at a proxy cannot be seen here.{note}",
                cv.file, cv.line, confidence="REVIEW" if placeholder else None))
    return out


# -- throttling, RES-002 and DES-001 ------------------------------------------

# matched against the words of a name joined with spaces, so only whole words count
_RATE = re.compile(r"\b(rate ?limit(?:s|er|ers|ing|ed)?|throttl(?:e|es|ed|er|ers|ing)|bucket ?4j|"
                   r"(?:re|h)? ?captcha|turnstile|brute ?force|do ?s ?filter|qo ?s ?filter|anti ?bot|sentinel resource)\b")
_LOCKOUT = re.compile(r"\b(lock ?outs?|(?:login|sign ?in|log in|password|pwd|auth|otp) (?:\w+ )?"
                      r"(?:attempts?|retry|retries|fail(?:ed|ure)? count)|fail(?:ed|ure)? (?:login|sign ?in|attempt)s?|"
                      r"(?:login|sign ?in) fail(?:ed)? count)\b")
_RETRY = re.compile(r"\b(max attempts?|attempts? (?:count|limit))\b")
_ATTEMPTS = {"attempt", "attempts", "lockout", "lockouts", "lock"}    # in the file that holds the setting
_NEARLY = re.compile(r"\b(lock (?:account|user)s?|account locked?)\b")     # worth naming, proves nothing
_LOGINISH = re.compile(r"(?i)login|sign_?in|auth(?!or(?!i))|passw|otp|security")
# types whose code runs around a request or a login: what they name is in use
_AROUND = re.compile(r"(Filter|Interceptor|GatewayFilterFactory|UserDetailsService|AuthenticationProvider|"
                     r"AuthenticationFailureHandler|AuthenticationSuccessHandler|UserDetailsChecker)(Adapter)?$")
_REGISTERS = re.compile(r"^(addFilter\w*|addInterceptor\w*|setFilter|filters)$")


def _says(text: str, pattern) -> bool:
    return bool(pattern.search(" ".join(_words(text))))


def _body_names(body) -> list[str]:
    """The names one method uses: what it calls, reads, creates and declares."""
    out = [a.name for a in body.m.annotations] + [a.name for a in body.t.annotations]
    out += [p.type for p in body.m.params] + [p.name for p in body.m.params]
    for s in body.calls:
        out += [s.name, s.owner or ""]
    for n in sites.walk(body.m.body):
        k = n.get("k")
        if k == "name":
            out.append(n.get("id") or "")
        elif k == "field":
            out.append(n.get("name") or "")
        elif k == "local":
            out += [n.get("name") or "", n.get("type") or ""]
    return out


_BUCKET4J = ("io.github.bucket4j", "com.github.bucket4j")


def _used_bodies(model, flow_bodies: list) -> dict:
    """id -> Body for the flow handlers, the code around requests and logins, and one call away from them."""
    used = {id(b): b for b in flow_bodies}
    subtypes: dict[str, list] = {}
    for body in sites.bodies(model):
        parents = [p.split("<")[0].rsplit(".", 1)[-1] for p in body.t.extends + body.t.implements]
        for parent in parents:
            subtypes.setdefault(parent, []).append(body)
        if any(_AROUND.search(p) for p in parents) \
                or sites.annotation(body.t.annotations, "WebFilter", "Aspect", "Provider") \
                or sites.annotation(body.m.annotations, "EventListener") \
                and any("Authentication" in p.type for p in body.m.params) \
                or any(s.node["k"] == "call" and _REGISTERS.match(s.name) or s.name == "FilterRegistrationBean"
                       for s in body.calls):
            used[id(body)] = body
    by_method = {id(b.m): b for b in sites.bodies(model)}
    for body in list(used.values()):
        for site in body.calls:
            if site.node["k"] != "call":
                continue
            for owner, method in model.index.resolve_call(body.f, body.t, body.m, site.node):
                if id(method) in by_method:
                    used[id(by_method[id(method)])] = by_method[id(method)]
                if method.body is None:     # an interface: what implements it
                    for other in subtypes.get(owner.name, ()):
                        if other.m.name == method.name:
                            used[id(other)] = other
    return used


def _signals(model, flow_bodies: list) -> tuple[bool, bool, list, list]:
    """(a rate limit or CAPTCHA is in use, a lockout or retry counter is in use, names that suggest a rate
    limit but are not seen in use, the same for a lockout)."""
    used = _used_bodies(model, flow_bodies)
    in_use: list[tuple[str, str]] = []      # (name, file it is in)
    seen: list[tuple[str, str]] = []
    for body in used.values():
        names = _body_names(body)
        if _AROUND.search(body.t.name) or any(_AROUND.search(p.split("<")[0])
                                              for p in body.t.extends + body.t.implements):
            names.append(body.t.name)
        in_use += [(n, body.f.path) for n in names]
        if any(i.startswith(_BUCKET4J) for i in body.f.imports):      # a `var` bucket has no written type
            in_use += [("bucket4j", body.f.path) for s in body.calls if s.name.startswith("tryConsume")]
    for f in model.files:
        seen += [(i, f.path) for i in f.imports]
        for t in iter_types(f):
            seen.append((t.name, f.path))
            annotations = list(t.annotations)
            for m in t.methods:
                seen.append((m.name, f.path))
                annotations += m.annotations
            for x in t.fields:
                seen.append((x.name, f.path))
                annotations += x.annotations
            in_use += [(a.name, f.path) for a in annotations]
            if any(_AROUND.search(p.split("<")[0]) for p in t.extends + t.implements) \
                    or sites.annotation(t.annotations, "WebFilter", "Aspect"):
                in_use.append((t.name, f.path))
    for body in sites.bodies(model):
        seen += [(s.name, body.f.path) for s in body.calls]
    for module in model.modules:
        seen += [(d[1], "") for d in module.effective_dependencies + module.uncertain_dependencies]
        for cv in model.config_for(f"{module.dir}/_" if module.dir else "_").entries():
            text = f"{cv.raw_key}={cv.value}"
            filtering = "requestratelimiter" in text.lower() or cv.raw_key.startswith("bucket4j.filters")
            (in_use if filtering else seen).append((cv.raw_key, cv.file))
            if filtering:
                in_use.append((cv.value, cv.file))
    for rel in model.all_files:
        if rel.endswith("web.xml"):
            try:
                xml = (model.root / rel).read_text("utf-8", "replace")
            except OSError:
                continue
            xml = re.sub(r"(?s)<!--.*?-->", " ", xml)
            in_use += [(w, rel) for w in re.findall(r"<(?:filter|listener)-(?:class|name)>\s*([^<\s]+)", xml)]
    rate = any(_says(w, _RATE) for w, _ in in_use)
    lockout = any(_says(w, _LOCKOUT) or (_says(w, _RETRY) and _ATTEMPTS & set(_words(p.rsplit("/", 1)[-1])))
                  for w, p in in_use)
    lockout = lockout or any(
        s.name in ("increment", "incr") and id(s.body) in used
        and re.search(r"Redis|ValueOperations|Jedis", s.owner or "")
        and _LOGINISH.search(f"{s.body.t.name} {s.body.m.name}")
        for s in sites.sites(model, "increment", "incr"))
    every = seen + in_use
    rate_like = sorted({w for w, _ in every if _says(w, _RATE)})
    lock_like = sorted({w for w, _ in every if w != "isAccountNonLocked"
                        and (_says(w, _LOCKOUT) or _says(w, _NEARLY))})
    return rate, lockout, rate_like, lock_like


def _words(text: str) -> list[str]:
    return [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d[a-z]+", text)]


_NOT_A_FLOW = {"logout", "signout", "unregister", "unique", "list", "export", "remove", "delete", "clean",
               "unlock", "history", "logs", "csrf", "xsrf"}


def _flow_kind(route) -> str | None:
    """"login", "password reset", "one-time code", "signup", "checkout", "coupon", "invite" or None."""
    verbs = {m.upper() for m in route.methods}
    if verbs and not verbs & {"POST", "PUT", "PATCH", "ANY", "*"} and not route.meta.get("methods_unresolved"):
        return None
    path = [s for s in route.path.split("/") if s and not s.startswith("{")]
    words = _words("/".join(path)) + _words(route.handler_name)
    have = set(words)
    pairs = {a + b for a, b in zip(words, words[1:])}
    if have & _NOT_A_FLOW:
        return None
    if have & {"reset", "forgot", "forget", "recover"} and (have & {"password", "pwd", "passwd"}) \
            or "forgotpassword" in have:
        return "password reset"
    if have & {"otp", "totp", "mfa", "2fa"} or "verifycode" in pairs:
        return "one-time code"
    if have & {"signup", "register", "registration"} or "signup" in pairs:
        return "signup"
    if have & {"login", "signin", "logon", "authenticate"} or pairs & {"login", "signin"} \
            or (path and path[-1].lower() in ("token", "tokens")):
        return "login"
    if have & {"checkout", "purchase", "payment", "payments", "pay"}:
        return "checkout"
    if have & {"coupon", "coupons", "redeem", "voucher", "promo"}:
        return "coupon"
    if have & {"invite", "invitation", "invitations"}:
        return "invite"
    return None


_GUESSING = ("login", "password reset", "one-time code")


def _throttling(model, routes, handlers) -> list:
    flows = [(r.file, r.line, _flow_kind(r), f"{'/'.join(r.methods) or 'any'} {r.path}") for r in routes]
    form_logins = []
    for body in sites.bodies(model):
        route = handlers.get(id(body))
        if route is not None and any(
                s.name in ("authenticate", "login") and sites.simple(s.owner) in
                ("AuthenticationManager", "HttpServletRequest", "Subject") for s in body.calls):
            flows = [f for f in flows if f[:2] != (route.file, route.line)]
            flows.append((route.file, route.line, "login", f"{'/'.join(route.methods)} {route.path}"))
    for s in sites.sites(model, "formLogin"):
        if sites.simple(s.owner) in ("HttpSecurity", "ServerHttpSecurity"):
            flows.append((s.file, s.line, "login", "Spring Security form login"))
            form_logins.append(s.body)
    flows = sorted({f for f in flows if f[2]})
    if not flows:
        return []
    anchors = {f[:2] for f in flows}
    flow_bodies = [b for b in sites.bodies(model) if (r := handlers.get(id(b))) is not None
                   and ((r.meta.get("controller_file") or r.file, r.line) in anchors or (r.file, r.line) in anchors)]
    rate, lockout, rate_like, lock_like = _signals(model, flow_bodies + form_logins)
    by_module: dict[str, list] = {}
    for f in flows:
        by_module.setdefault(model.module_of(f[0]).dir, []).append(f)
    out = []
    unseen = "A limit at a proxy, gateway or WAF cannot be seen from the code."
    for _dir, found in sorted(by_module.items()):
        for check_id, title, wanted, skip, what in (
                ("JAVA-RES-002", "No rate limiting on login endpoints", True, rate or lockout,
                 "no rate limit, CAPTCHA or lockout was found in the project"),
                ("JAVA-DES-001", "Sensitive business flow without rate limiting", False, rate,
                 "no rate limit or CAPTCHA was found in the project")):
            chosen = [f for f in found if (f[2] in _GUESSING) is wanted]
            if skip or not chosen:
                continue
            like = sorted(set(rate_like + lock_like)) if wanted else rate_like
            noted = "" if not like else (f" Names that suggest a limit exist ({', '.join(n[:60] for n in like[:5])}) "
                                         "but none is seen in use by these handlers, a filter, an interceptor or an "
                                         "annotation: check them.")
            listed = "; ".join(f"{kind}: {where}" for _f, _l, kind, where in chosen[:12])
            more = f"; and {len(chosen) - 12} more" if len(chosen) > 12 else ""
            out.append(java_finding(
                check_id, "low", title,
                f"{listed}{more} -- {what}. {unseen} Check whether these can be called without limit.{noted}",
                chosen[0][0], chosen[0][1], confidence="REVIEW"))
    return out


# -- RES-003 ------------------------------------------------------------------

_REPOSITORY = re.compile(r"(Repository|Repo|Dao|DAO|Mapper)$")
_NARROWED = {"findFirst", "findAny", "count", "limit", "anyMatch", "allMatch", "noneMatch", "size",
             "isEmpty"}
_UNPAGED = "JAVA-RES-003"


def _page(check, description, file, line, severity="medium"):
    return java_finding(_UNPAGED, severity, check, description, file, line, confidence="REVIEW")


def _page_sizes(model, names) -> list:
    out = []
    found = [s for s in sites.sites(model, "of", "ofSize") if sites.simple(s.owner) == "PageRequest"]
    for s in found + sites.news(model, "PageRequest"):
        args = s.args
        size = args[0] if s.name == "ofSize" and args else args[1] if len(args) > 1 else None
        if size is None or _flow(s.body, size, names[id(s.body)]) is None:
            continue
        capped = _capped(model, s.body)
        if _is_cap(model, s.body, size, capped):
            continue
        used = {n["id"] for n in sites.walk(size) if n.get("k") == "name" and n.get("id") in names[id(s.body)]}
        if used and used <= capped:
            continue
        out.append(_page("Page size taken from the request without a cap",
                         "The page size of this PageRequest comes from the request and no upper bound was found "
                         "(spring.data.web.pageable.max-page-size applies only to Pageable parameters). Check "
                         "that one request cannot load the whole table.", s.file, s.line))
    return out


def _page_settings(model, routes, handlers) -> list:
    out = []
    pageable = {model.module_of(r.file).dir for r in routes if r.accepts_pageable_or_sort}
    for module in model.modules:
        config = model.config_for(f"{module.dir}/_" if module.dir else "_")
        for key in ("spring.data.web.pageable.max-page-size", "spring.data.rest.max-page-size"):
            cv = config.get(key)
            if cv and cv.value.isdigit() and int(cv.value) > 10000 and (module.dir in pageable or "rest" in key):
                out.append(_page("Very large maximum page size",
                                 f"{key}={cv.value}: one request may load that many rows. Check the table sizes.",
                                 cv.file, cv.line))
    for body in sites.bodies(model):
        if id(body) not in handlers:
            continue
        for p in body.m.params:
            a = sites.annotation(p.annotations, "PageableDefault")
            size = sites.literal((a.args.get("size") or a.args.get("value"))) if a else None
            if isinstance(size, int) and size > 1000:
                out.append(_page("Very large default page size",
                                 f"@PageableDefault(size = {size}) returns that many rows when no size is asked.",
                                 body.f.path, a.line))
    return out


def _whole_table(body, expr) -> list:
    """The repository findAll() calls whose whole result `expr` gives."""
    nodes = list(sites.walk(expr))
    if any(n.get("k") == "call" and n.get("name") in _NARROWED for n in nodes):
        return []
    return [n for n in nodes if n.get("k") == "call" and n.get("name") == "findAll" and not n.get("args")
            and _REPOSITORY.search(sites.simple(body.type_of(n.get("obj"))))]


def _returned(body) -> list:
    """What the method returns, plus the initialiser of each local named there."""
    inits = {n["name"]: n.get("init") for n in sites.walk(body.m.body) if n.get("k") == "local" and n.get("name")}
    out = []
    for n in sites.walk(body.m.body):
        if n.get("k") == "return":
            value = n.get("e")
            out.append(value)
            out += [inits[x["id"]] for x in sites.walk(value) if x.get("k") == "name" and inits.get(x.get("id"))]
    return out


def _find_all(model, handlers) -> list:
    out, by_method = [], {id(b.m): b for b in sites.bodies(model)}
    per_module: dict[str, int] = {}
    for body in sites.bodies(model):
        route = handlers.get(id(body))
        if route is None or not route.meta.get("api_surface"):
            continue
        hit = None
        for value in _returned(body):
            direct = _whole_table(body, value)
            if direct:
                hit = direct[0]
                break
            for call in (n for n in sites.walk(value) if n.get("k") == "call"):
                targets = model.index.resolve_call(body.f, body.t, body.m, call)
                callee = by_method.get(id(targets[0][1])) if len(targets) == 1 else None
                if callee and any(_whole_table(callee, v) for v in _returned(callee)):
                    hit = call
                    break
            if hit:
                break
        module = model.module_of(body.f.path).dir
        if hit is None or per_module.get(module, 0) >= 3:
            continue
        per_module[module] = per_module.get(module, 0) + 1
        out.append(_page("Whole table returned by an API route",
                         f"{route.path} returns the result of findAll() without paging. Check how large the table "
                         "can grow.", body.f.path, hit.get("line") or body.m.line, severity="low"))
    return out


_GRAPHQL = re.compile(r"^(graphql-java|spring-boot-starter-graphql|graphql-spring-boot-starter|"
                      r"graphql-dgs[\w-]*|graphql-java-kickstart[\w-]*)$")


def _graphql(model) -> list:
    users = [m for m in model.modules if any(_GRAPHQL.match(d[1]) for d in m.effective_dependencies)]
    if not users:
        return []
    for f in model.files:
        if any(re.search(r"MaxQuery(Depth|Complexity)Instrumentation", i) for i in f.imports):
            return []
    for body in sites.bodies(model):
        if any(s.name in ("MaxQueryDepthInstrumentation", "MaxQueryComplexityInstrumentation") for s in body.calls):
            return []
    for module in model.modules:
        config = model.config_for(f"{module.dir}/_" if module.dir else "_")
        if any(re.search(r"(?i)max-?query-?(depth|complexity)", cv.raw_key) for cv in config.entries()):
            return []
    out = []
    for module in users:
        anchor = next(((f.path, 1) for f in model.files if model.module_of(f.path) is module
                       and any(i.startswith(("graphql.", "org.springframework.graphql", "com.netflix.graphql"))
                               for i in f.imports)), (module.build_file, 1))
        if anchor[0]:
            out.append(_page("GraphQL without a query depth or complexity limit",
                             "GraphQL is used and no MaxQueryDepthInstrumentation or "
                             "MaxQueryComplexityInstrumentation was found: a nested query can be made very "
                             "expensive. A limit at a gateway cannot be seen.", *anchor))
    return out


# -- RES-004 ------------------------------------------------------------------

def _parse_regex(p: str):
    """[[(atom, unbounded, optional)]] per alternative; an atom is a pattern string or a list of
    alternatives (a group). None when the pattern cannot be read."""
    stack = [[[]]]
    atomic = [False]
    i, n = 0, len(p)
    while i < n:
        c = p[i]
        if c == "(":
            m = re.compile(r"\(\?(?:<?[=!]|>)|\(\?<\w+>|\(\?[a-zA-Z-]*:|\(").match(p, i)
            stack.append([[]])
            atomic.append(m[0].startswith(("(?=", "(?!", "(?<=", "(?<!", "(?>")))
            i = m.end()
            continue
        if c == "|":
            stack[-1].append([])
            i += 1
            continue
        if c == ")":
            if len(stack) == 1:
                return None
            atom = stack.pop()
            if atomic.pop():
                atom = ""       # lookaround or atomic group: no backtracking into it
            i += 1
        elif c == "[":
            j, depth = i + 1, 1
            if p[j:j + 1] == "^":
                j += 1
            if p[j:j + 1] == "]":
                j += 1
            while j < n and depth:
                if p[j] == "\\":
                    j += 1
                elif p[j] == "[":
                    depth += 1
                elif p[j] == "]":
                    depth -= 1
                j += 1
            if depth:
                return None
            atom, i = p[i:j], j
        elif c == "\\":
            m = re.compile(r"\\(?:[pP]\{\w+\}|x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|.)", re.S).match(p, i)
            if not m:
                return None
            atom, i = m[0], m.end()
        elif c in "^$":
            i += 1
            continue
        else:
            atom, i = (c if c == "." else re.escape(c)), i + 1
        unbounded = optional = False
        q = re.compile(r"(?:([*+?])|\{(\d{1,6})(,(\d{0,6}))?\})([?+])?").match(p, i)
        if q:
            sign, low, comma, high, mode = q.groups()
            unbounded = sign in ("*", "+") or (comma is not None and not high)
            optional = sign in ("*", "?") or low == "0"
            if mode == "+":
                unbounded = False      # possessive: never gives back
            i = q.end()
        stack[-1][-1].append((atom, unbounded, optional))
    return stack[0] if len(stack) == 1 else None


def _overlap(a: str, b: str) -> bool:
    try:
        ra, rb = re.compile(a, re.ASCII), re.compile(b, re.ASCII)
    except re.error:
        return True
    return any(ra.fullmatch(chr(c)) and rb.fullmatch(chr(c)) for c in range(128))


def _flat(seq):
    """The elements of a sequence with unquantified single-alternative groups opened."""
    out, todo = [], list(reversed(seq))
    while todo:
        atom, unbounded, optional = todo.pop()
        if isinstance(atom, list) and len(atom) == 1 and not unbounded and not optional:
            todo += reversed(atom[0])
        else:
            out.append((atom, unbounded, optional))
    return out


def _inner_unbounded(atom) -> bool:
    todo = [atom]
    while todo:
        a = todo.pop()
        if isinstance(a, list):
            for alt in a:
                for x, unbounded, _o in alt:
                    if unbounded:
                        return True
                    todo.append(x)
    return False


def exponential(pattern: str) -> str | None:
    """"certain" for a repeated group that holds only one repeated atom, as in (a+)+; "maybe" when a
    repeated group holds a repetition and nothing was found that separates the rounds; else None."""
    tree = _parse_regex(pattern) if len(pattern) <= 2000 else None
    if tree is None:
        return None
    verdict, todo = None, [tree]
    while todo:
        alts = todo.pop()
        for alt in alts:
            for atom, unbounded, _optional in alt:
                if not isinstance(atom, list):
                    continue
                todo.append(atom)
                if not unbounded:
                    continue
                for inner in atom:
                    seq = _flat(inner)
                    loops = [x for x in seq if x[1]]
                    if not loops:
                        if _inner_unbounded(atom):
                            verdict = verdict or "maybe"
                        continue
                    if len(seq) == 1 and len(atom) == 1 and isinstance(seq[0][0], str):
                        return "certain"
                    separated = any(
                        isinstance(m[0], str) and not m[2] and all(
                            u is m or (isinstance(u[0], str) and not _overlap(m[0], u[0])) for u in loops)
                        and any(u is not m for u in loops) for m in seq)
                    if not separated:
                        verdict = "maybe"
    return verdict


_AS_PATTERN = {"matches": 1, "replaceAll": 2, "replaceFirst": 2, "split": 1}


def _redos(model, names, handlers) -> list:
    out = []

    def add(site, confidence, text):
        out.append(java_finding("JAVA-RES-004", "medium", "Regular expression denial of service", text,
                                site.file, site.line, confidence=confidence))

    matched: dict[int, dict] = {}       # id(body) -> {id(node): the matcher() or matches() call chained on it}

    def chained(body):
        found = matched.get(id(body))
        if found is None:
            found = matched[id(body)] = {}
            for x in body.calls:
                if x.name == "matches" or x.name == "matcher" and x.args:
                    obj = x.node.get("obj")
                    while isinstance(obj, dict):
                        found.setdefault((x.name, id(obj)), x)
                        obj = obj.get("obj")
        return found
    for s in sites.sites(model, "compile", "matches", "replaceAll", "replaceFirst", "split", "matcher"):
        body, mine, args = s.body, names[id(s.body)], s.args
        # the parameter of a lambda has no declared type here: it may well be a String
        untyped = s.owner is None and (s.node.get("obj") or {}).get("id") in _facts(model, body)["lambdas"]
        regex_class = s.on("java.util.regex.Pattern")
        string = s.owner == "java.lang.String"
        if regex_class and s.name in ("compile", "matches") and args:
            pattern, subject = args[0], args[1] if s.name == "matches" and len(args) > 1 else None
            if s.name == "compile" and any(x.get("name") == "LITERAL" for x in sites.walk(args[1:])):
                continue
        elif (string or untyped) and len(args) == _AS_PATTERN.get(s.name):
            pattern, subject = args[0], s.node.get("obj")
        else:
            continue
        how = _flow(body, pattern, mine, True)
        if how:
            used = [n["id"] for n in sites.walk(pattern) if n.get("k") == "name" and n.get("id") in mine]
            facts = _facts(model, body)
            checked = any(u in facts["conditions"] or u in facts["checked"] for u in used)
            sure = how == "direct" and not checked and not untyped and id(body) in handlers
            add(s, None if sure else "REVIEW",
                "A value from the request is used as a regular expression: a chosen pattern can keep a thread "
                "busy for a very long time. Use Pattern.quote for literal text."
                + ("" if sure else " Check what escaping or validation is applied before this."))
            continue
        for value in sites.strings(body, pattern, model) or []:
            shape = exponential(value)
            if not shape:
                continue
            full = s.name == "matches" or value.endswith("$") or ("matches", id(s.node)) in chained(body)
            if regex_class and s.name == "compile":
                user = chained(body).get(("matcher", id(s.node)))
                subject = user.args[0] if user else None
            sure = shape == "certain" and full and not untyped and _flow(body, subject, mine, True) == "direct" \
                and id(body) in handlers
            add(s, None if sure else "REVIEW",
                f"The pattern {value[:80]!r} has a repetition inside a repetition, which can backtrack "
                "exponentially on a crafted input." + ("" if sure else " Check what input reaches it."))
            break
    return out


# -- RES-005 ------------------------------------------------------------------

def _type_calls(model, body) -> list:
    """Every call of the top-level class that holds `body`."""
    top = body.t.qualified
    cache = model.cache.setdefault("resources_types", {})
    if not cache:
        for b in sites.bodies(model):
            outer = next((t.qualified for t in b.f.types
                          if b.t.qualified == t.qualified or b.t.qualified.startswith(t.qualified + ".")),
                         b.t.qualified)
            cache.setdefault(id(b), outer)
            cache.setdefault(outer, []).extend(b.calls)
    return cache.get(cache.get(id(body), top), [])


def _holder(model, body, node):
    """(name, calls that can see it, escapes, is a field) for the variable the client is kept in.
    Name "" for a client used where it is made; None when it goes somewhere else."""
    facts = _facts(model, body)
    name = facts["held"].get(id(node))
    if name is not None:
        if facts["escaped"] is None:
            facts["escaped"] = _escaped(body.m.body)
        return name, body.calls, name in facts["escaped"], False
    if body.m.name.startswith("<field ") and body.m.body[0]["e"] is node:
        name = body.m.name[7:-1]
        calls = _type_calls(model, body)
        by_file = model.cache.get("resources_files")
        if by_file is None:
            by_file = model.cache["resources_files"] = {}
            for b in sites.bodies(model):
                by_file.setdefault(b.f.path, []).append(b)
        cache = model.cache.setdefault("resources_escaped", {})
        if body.f.path not in cache:
            cache[body.f.path] = set().union(*(_escaped(b.m.body) for b in by_file[body.f.path]))
        private = any(x.name == name and "private" in x.modifiers for x in body.t.fields)
        return name, calls, not private or name in cache[body.f.path], True
    if id(node) in facts["receivers"]:
        return "", body.calls, False, False
    return None


def _strip_cast(e):
    while isinstance(e, dict) and e.get("k") == "cast":
        e = e.get("e")
    return e


def _is_var(e, name: str) -> bool:
    e = _strip_cast(e)
    return isinstance(e, dict) and e.get("k") in ("name", "field") and name in (e.get("id"), e.get("name"))


_STREAM_WRAPPERS = ("Reader", "Stream", "Writer", "Scanner")


def _escaped(block) -> set:
    """The variables that are passed on, returned or stored (calls on them do not count)."""
    out = set()
    for n in sites.walk(block):
        k = n.get("k")
        values = []
        if k in ("call", "new") and not str(n.get("type", "")).endswith(_STREAM_WRAPPERS):
            values = n.get("args") or []
        elif k == "return":
            values = [n.get("e")]
        elif k == "assign":
            values = [n.get("value")]
        for value in values:
            value = _strip_cast(value)
            if isinstance(value, dict) and value.get("k") in ("name", "field"):
                out.add(value.get("id") or value.get("name"))
    return out


def _used_in_handler(model, body, handlers, name: str, node) -> bool:
    if not name:
        return id(body) in handlers
    if not body.m.name.startswith("<field "):
        return id(body) in handlers and any(_is_var(s.node.get("obj"), name) for s in body.calls
                                            if s.node["k"] == "call")
    used = model.cache.get("resources_used")
    if used is None:
        used = model.cache["resources_used"] = set()
        for b in sites.bodies(model):
            if id(b) in handlers:
                for s in b.calls:
                    obj = _strip_cast(s.node.get("obj")) if s.node["k"] == "call" else None
                    if isinstance(obj, dict) and obj.get("k") in ("name", "field"):
                        used.add((b.f.path, obj.get("id") or obj.get("name")))
    return (body.f.path, name) in used


def _jvm_timeouts(model) -> bool:
    """A build or start file sets the JVM's default timeouts: whether production runs with them is unknown."""
    for rel in model.all_files:
        if rel.endswith((".gradle", ".gradle.kts", "gradle.properties", "pom.xml", ".sh", "Dockerfile",
                         "jvm.config", ".yml", ".yaml")):
            try:
                if "sun.net.client.default" in (model.root / rel).read_text("utf-8", "replace"):
                    return True
            except OSError:
                pass
    return False


_FILE_MAKERS = {("get", "Paths"), ("of", "Path")}


def _local_source(model, body, e) -> bool:
    """The expression is a file or a class path resource."""
    facts = _facts(model, body)
    for _ in range(4):
        e = _strip_cast(e)
        if not isinstance(e, dict):
            return False
        if e.get("k") == "name" and e.get("id") in facts["inits"]:
            e = facts["inits"][e["id"]]
            continue
        break
    if sites.simple(body.type_of(e)) in ("File", "Path"):
        return True
    if e.get("k") == "new":
        return sites.simple(e.get("type")) == "File"
    name, obj = e.get("name"), e.get("obj") or {}
    return (name, obj.get("id")) in _FILE_MAKERS or name in (
        "toPath", "toFile", "getResource", "createTempFile", "createTempDirectory", "toAbsolutePath")


_LOCAL_SCHEMES = ("file", "jar", "jrt", "classpath")


def _file_url(model, body, call) -> bool:
    """A call known to give the URL of a file or class path resource."""
    name = call.get("name")
    if name in ("getResource", "getSystemResource"):
        return _callee(model, body, call, 0) is None      # not a project method of that name
    obj = _strip_cast(call.get("obj"))
    if name != "getURL" or not isinstance(obj, dict):
        return False
    kind = obj.get("type") if obj.get("k") == "new" else body.type_of(obj)
    return sites.simple(kind) in ("ClassPathResource", "FileSystemResource")


_URL_NAME = re.compile(r"(?i)(url|endpoint)$")


def _url_like(e) -> bool:
    """A call of unknown type that says it gives a URL: URL.of(...), props.getEndpoint()."""
    e = _strip_cast(e)
    if not isinstance(e, dict) or e.get("k") != "call":
        return False
    obj = e.get("obj") or {}
    return e.get("name") == "of" and (obj.get("id") or obj.get("name")) == "URL" \
        or bool(_URL_NAME.search(e.get("name") or ""))


def _parts(e) -> list:
    """The pieces of a `+` concatenation, left to right."""
    out = []
    while isinstance(e, dict) and e.get("k") == "bin" and e.get("op") == "+":
        out.append(e.get("r"))
        e = e.get("l")
    return [e, *reversed(out)]


def _resolved(model, body, e):
    facts = _facts(model, body)
    for _ in range(4):
        e = _strip_cast(e)
        if not (isinstance(e, dict) and e.get("k") == "name" and e.get("id") in facts["inits"]
                and not _assigns(body.m.body, e["id"])):
            break
        e = facts["inits"][e["id"]]
    return e


def _address(texts) -> str:
    low = [t.lower() for t in texts]
    if all(t.startswith(("file:", "jar:file:", "jrt:", "classpath:")) for t in low):
        return "local"
    return "remote" if all(t.startswith(("http:", "https:", "ftp:")) for t in low) else "unknown"


def _jar_inside(model, body, parts) -> str:
    """What a jar: URL is wrapped around: "local", "remote" or "unknown"."""
    if not parts:
        return "unknown"
    texts = sites.strings(body, parts[0], model)
    if texts:
        return _address(texts)
    e = _resolved(model, body, parts[0])
    if isinstance(e, dict) and e.get("k") == "bin":
        return _jar_inside(model, body, _parts(e))
    if isinstance(e, dict) and e.get("k") == "call" and e.get("name") in ("toString", "toExternalForm",
                                                                          "toASCIIString"):
        e = _resolved(model, body, e.get("obj"))
    if isinstance(e, dict) and e.get("k") == "call" and e.get("name") in ("toURI", "toUri"):
        return "local" if _local_source(model, body, e.get("obj")) else "unknown"
    return "local" if isinstance(e, dict) and _url_origin(model, body, e)[1] == "local" else "unknown"


def _jar_url(model, body, args) -> str | None:
    """For `new URL(...)` of a jar: address, where what it wraps is; None for any other address."""
    if len(args) == 1:
        parts = _parts(_resolved(model, body, args[0]))
    elif len(args) >= 3:
        parts = [args[0]]
    else:
        return None
    heads = sites.strings(body, _resolved(model, body, parts[0]), model)
    if not heads or not all(t.lower() == "jar" or t.lower().startswith("jar:") for t in heads):
        return None
    if len(args) >= 3:
        return _jar_inside(model, body, _parts(args[-1]))
    if all(t.lower() == "jar:" for t in heads):
        return _jar_inside(model, body, parts[1:])
    return _address([t[4:] for t in heads])


def _url_origin(model, body, url) -> tuple[dict | None, str]:
    """(the expression that made the URL, "local", "remote" or "unknown")."""
    facts = _facts(model, body)
    made = url
    if isinstance(url, dict) and url.get("k") == "name" and url.get("id") in facts["inits"] \
            and facts["inits"][url["id"]].get("t") != "null" and _assigns(body.m.body, url["id"]):
        return url, "unknown"       # it may hold another URL by the time it is opened
    for _ in range(4):
        if isinstance(made, dict) and made.get("k") == "name" and made.get("id") in facts["inits"]:
            made = _strip_cast(facts["inits"][made["id"]])
    if not isinstance(made, dict):
        return made, "remote"
    if made.get("k") == "call" and made.get("name") == "toURL":
        source = _strip_cast(made.get("obj"))
        for _ in range(4):
            if isinstance(source, dict) and source.get("k") == "name" and source.get("id") in facts["inits"]:
                source = _strip_cast(facts["inits"][source["id"]])
        if not isinstance(source, dict):
            return made, "unknown"
        if source.get("k") == "call" and source.get("name") in ("toURI", "toUri"):
            return made, "local" if _local_source(model, body, source.get("obj")) else "unknown"
        return made, "local" if _local_source(model, body, source) else "remote"
    if made.get("k") == "call":
        return made, "local" if _file_url(model, body, made) else "unknown"
    if made.get("k") != "new":
        return made, "remote"
    args = made.get("args") or []
    wrapped = _jar_url(model, body, args)
    if wrapped is not None:
        return made, wrapped
    first = args[0] if args else None
    while isinstance(first, dict) and first.get("k") == "bin":
        first = first.get("l")
    if isinstance(first, dict) and first.get("k") == "name" and first.get("id") in facts["inits"] \
            and not _assigns(body.m.body, first["id"]):
        first = facts["inits"][first["id"]]
    texts = sites.strings(body, first, model)
    if texts:
        if all(t.lower() in _LOCAL_SCHEMES or t.lower().startswith(("file:", "jar:file:", "jrt:", "classpath:"))
               for t in texts):
            return made, "local"
    elif len(args) > 1:
        return made, "unknown"      # resolved against another URL, or the protocol is not known
    return made, "remote"


# calls that hand on an element of what they are called on
_HANDS_ON = {"get", "orElse", "orElseThrow", "orElseGet", "stream", "findFirst", "findAny", "filter", "sorted",
             "peek", "distinct", "limit", "skip", "toList", "iterator", "next", "values", "getFirst", "getLast"}


def _declared(body, e) -> tuple[str | None, dict | None]:
    """(declared type text, `var` initialiser) of a local, parameter or field named by `e`."""
    obj = e.get("obj") or {}
    if e.get("k") == "field" and obj.get("k") != "this":
        return None, None
    name = e.get("id") or e.get("name")
    if e.get("k") == "name":
        for n in sites.walk(body.m.body):
            if n.get("k") == "local" and n.get("name") == name:
                text = n.get("type")
                return (None, n.get("init")) if text == "var" else (text, None)
        for p in body.m.params:
            if p.name == name:
                return p.type, None
    for t in (body.t, *body.f.types):
        for x in t.fields:
            if x.name == name:
                return x.type, None
    return None, None


def _element(model, body, e, opened=False, depth=0) -> str | None:
    """What `e` gives, read from declarations: "url", "other", or None when nothing says. `opened` means a
    call of _HANDS_ON was passed on the way, so a generic type argument is what counts."""
    e = _strip_cast(e)
    if not isinstance(e, dict) or depth > 6:
        return None
    text, k = None, e.get("k")
    if k in ("name", "field"):
        text, init = _declared(body, e)
        if init is not None:
            return _element(model, body, init, opened, depth + 1)
    elif k == "index":
        return _element(model, body, e.get("obj"), True, depth + 1)
    elif k == "call":
        target = _callee(model, body, e, 0)
        if target is not None:
            text, body = target.m.return_type, target
        elif e.get("name") in _HANDS_ON and e.get("obj") is not None:
            return _element(model, body, e["obj"], True, depth + 1)
        else:
            return "other" if (e.get("name") or "").endswith("Source") else None
    if not text:
        return None
    text = text.strip()
    generic = "<" in text
    while "<" in text and text.endswith((">", "]")):
        inner, level, start = text[text.index("<") + 1:text.rindex(">")], 0, 0
        for i, ch in enumerate(inner):
            level += (ch == "<") - (ch == ">")
            if ch == "," and level == 0:
                start = i + 1
        text = inner[start:].strip()
    words = text.replace("...", "").replace("[]", "").split()
    name = words[-1] if words else ""
    if len(name) < 2 or name == "?":
        return None
    if name.rsplit(".", 1)[-1] == "URL" and model.index.resolve_type(name, body.f) is None:
        return "url"
    # `config.get()` on a type with no argument says nothing about what comes out
    return None if opened and not generic and not text.endswith(("[]", "...")) else "other"


_SETTERS = {"setConnectTimeout", "setReadTimeout"}


def _aliases(body, name: str) -> set:
    """The names that hold the same object as `name` in this method."""
    names = {name}
    for _ in range(3):
        for n in sites.walk(body.m.body):
            k = n.get("k")
            if k == "local" and _is_any(n.get("init"), names):
                names.add(n.get("name"))
            elif k == "assign" and _is_any(n.get("value"), names):
                names.add((n.get("target") or {}).get("id"))
            elif k == "instanceof" and _is_any(n.get("e"), names):
                names.update(pair[1] for pair in n.get("binds") or [] if len(pair) == 2)
    return names - {None}


def _is_any(e, names: set) -> bool:
    return any(_is_var(e, n) for n in names)


def _setters(model, body, calls, names: set, depth=0) -> set:
    """The timeout setters run on one of these variables, here or by a project method it is passed to."""
    out = set()
    for c in calls:
        if c.node["k"] == "call" and c.name in _SETTERS and _is_any(c.node.get("obj"), names):
            out.add(c.name)
        for i, a in enumerate(c.args):
            if _is_any(a, names):
                out |= _param_setters(model, c, i, depth)
    return out


def _param_setters(model, call, i: int, depth: int) -> set:
    """What a project method does to the argument in place `i`."""
    target = _callee(model, call.body, call.node, depth) if call.node["k"] == "call" else None
    if target is None or i >= len(target.m.params):
        return set()
    return _setters(model, target, target.calls, _aliases(target, target.m.params[i].name), depth + 1)


def _assigned(body) -> list:
    """(variable, value) of every local with a value and every assignment to a name or `this.name`."""
    out = []
    for n in sites.walk(body.m.body):
        if n.get("k") == "local" and n.get("init") is not None:
            out.append((n.get("name"), _strip_cast(n["init"])))
        elif n.get("k") == "assign":
            target = n.get("target") or {}
            out.append((target.get("id") or target.get("name"), _strip_cast(n.get("value"))))
    return out


def _local_names(body) -> set:
    return {p.name for p in body.m.params} | {n.get("name") for n in sites.walk(body.m.body)
                                              if n.get("k") == "local"}


def _connection(model, s) -> tuple[set, bool]:
    """(timeout setters run on the connection this call opens, whether another could be meant)."""
    out = set()
    for c in s.body.calls:
        if c.name in _SETTERS and _strip_cast(c.node.get("obj")) is s.node:
            out.add(c.name)         # url.openConnection().setReadTimeout(..)
        for i, a in enumerate(c.args):
            if _strip_cast(a) is s.node:
                out |= _param_setters(model, c, i, 0)
    name = next((n for n, value in _assigned(s.body) if value is s.node), None)
    if name is None:
        return out, False
    bodies = [s.body]
    if name not in _local_names(s.body):        # a field: any method of the class can set it
        seen = {id(s.body): s.body}
        for c in _type_calls(model, s.body):
            if name not in _local_names(c.body):
                seen.setdefault(id(c.body), c.body)
        bodies = list(seen.values())
    opened, later = 0, []
    for b in bodies:
        values = {id(value) for n, value in _assigned(b)
                  if n == name and isinstance(value, dict) and value.get("k") == "call"}
        opened += len(values)
        if b is s.body:
            at = next(i for i, c in enumerate(b.calls) if c.node is s.node)
            for c in b.calls[at + 1:]:
                if id(c.node) in values:
                    break
                later.append(c)
    if opened <= 1:
        for b in bodies:
            out |= _setters(model, b, b.calls, _aliases(b, name))
        return out, False
    # the variable holds more than one connection: only what follows this one, up to the next, is its own
    out |= _setters(model, s.body, later, _aliases(s.body, name))
    return out, any(_setters(model, b, b.calls, _aliases(b, name)) for b in bodies)


def _only_used_here(body, name: str) -> bool:
    """Every mention of the variable is a call on it, an assignment or a comparison."""
    names, known = _aliases(body, name), set()
    for n in sites.walk(body.m.body):
        k = n.get("k")
        used = []
        if k == "call":
            used = [n.get("obj")]
        elif k == "local":
            used = [n.get("init")]
        elif k == "assign":
            used = [n.get("target"), n.get("value")]
        elif k == "bin" and n.get("op") in ("==", "!="):
            used = [n.get("l"), n.get("r")]
        elif k == "instanceof":
            used = [n.get("e")]
        known.update(id(_strip_cast(x)) for x in used if x is not None)
    return all(id(n) in known for n in sites.walk(body.m.body) if n.get("k") == "name" and n.get("id") in names)


def _timed_factory(model, body, calls, e, depth=0) -> bool:
    """The request factory given to a RestTemplate is one that a timeout is set on."""
    e = _strip_cast(e)
    if not isinstance(e, dict) or depth > 2:
        return False
    k = e.get("k")
    if k == "new":
        return any(_timed_factory(model, body, calls, a, depth + 1) for a in e.get("args") or [])
    if k == "call":
        target = _callee(model, body, e, 0)
        return target is not None and any(c.name in _SETTERS for c in target.calls)
    name = e.get("id") or e.get("name")
    if k not in ("name", "field") or not name:
        return False
    if name in _local_names(body):
        if _setters(model, body, body.calls, _aliases(body, name)):
            return True
        value = next((v for n, v in _assigned(body) if n == name), None)
    else:
        seen = {id(c.body): c.body for c in _type_calls(model, body)}
        if any(_setters(model, b, b.calls, _aliases(b, name)) for b in seen.values()
               if name not in _local_names(b)):
            return True
        value = next((x.init for x in body.t.fields if x.name == name), None)
    return value is not None and _timed_factory(model, body, calls, value, depth + 1)


def _timeouts(model) -> list:
    out = []

    def add(site, sure, what):
        out.append(java_finding(
            "JAVA-RES-005", "low", "Outbound call without a timeout",
            f"{what} A server that does not answer then holds the request thread."
            + ("" if sure else " Check whether this runs in a request path and whether a timeout is set "
               "where the client is configured."),
            site.file, site.line, confidence=None if sure else "REVIEW"))

    for s in sites.sites(model, "setProperty"):
        if any(str(sites.literal(a)).startswith("sun.net.client.default") for a in s.args):
            return []
    handlers = model.cache["resources_handlers"]
    factory_set = any(sites.sites(model, "setRequestFactory"))
    jvm = _jvm_timeouts(model)
    type_names: dict[int, set] = {}

    def names_of(calls):
        if id(calls) not in type_names:
            type_names[id(calls)] = {c.name for c in calls}
        return type_names[id(calls)]

    for s in sites.news(model, "RestTemplate"):
        if not s.on("org.springframework.web.client.RestTemplate") or s.args:
            continue
        held = _holder(model, s.body, s.node)
        sure = False
        what = "This RestTemplate uses the default request factory, which waits without limit."
        if held:
            name, calls, escapes, field = held
            given = [c for c in calls if name and c.name == "setRequestFactory" and len(c.args) == 1
                     and _is_var(c.node.get("obj"), name)]
            if given:
                if all(_timed_factory(model, c.body, calls, c.args[0]) for c in given):
                    continue
                what = "No timeout is seen on the request factory given to this RestTemplate."
            else:
                sure = not escapes and not (field and factory_set) \
                    and _used_in_handler(model, s.body, handlers, name, s.node) and not jvm
        add(s, sure, what)

    for s in sites.sites(model, "openConnection", "openStream"):
        obj = s.node.get("obj")
        if not (s.on("java.net.URL") or s.owner is None and obj is not None and (
                _url_like(obj) or not s.args and _element(model, s.body, obj) != "other")):
            continue
        made, origin = _url_origin(model, s.body, _strip_cast(s.node.get("obj")))
        if origin == "local":
            continue
        built = origin == "remote" and isinstance(made, dict) \
            and (made.get("k") == "new" or made.get("name") == "toURL") and not jvm
        if s.name == "openStream":
            sure = built and id(s.body) in handlers
            add(s, sure, "URL.openStream() cannot be given a timeout.")
            continue
        set_, another = _connection(model, s)
        if len(set_) == 2:
            continue
        held = _holder(model, s.body, s.node)
        sure = bool(held) and not set_ and not another and built and not held[2] and not held[3] \
            and id(s.body) in handlers and (not held[0] or _only_used_here(s.body, held[0]))
        add(s, sure, "This connection is opened without " + (
            "one of setConnectTimeout and setReadTimeout." if set_ else "setConnectTimeout or setReadTimeout."))

    request_timeout = any(sites.sites(model, "timeout"))
    # a wait that gives up: the request thread is freed even without a timeout on the client
    gives_up = any(sites.sites(model, "orTimeout", "completeOnTimeout")) or any(
        len(s.args) == 2 and (re.search(r"SECONDS|MINUTES|TimeUnit", str(s.args[1]))
                              or sites.simple(s.body.type_of(s.args[1])) == "TimeUnit")
        for s in sites.sites(model, "get"))
    for s in sites.sites(model, "newHttpClient", "newBuilder"):
        if not s.on("java.net.http.HttpClient"):
            continue
        outer = [s.node] + [n for n in s.inside if n.get("k") == "call"]
        chain = {n.get("name") for n in outer}
        calls = names_of(_type_calls(model, s.body))
        if "connectTimeout" in chain or "timeout" in calls \
                or (s.name == "newBuilder" and "build" not in chain and "connectTimeout" in calls):
            continue
        built = next((n for n in outer if n.get("name") in ("build", "newHttpClient")), None)
        held = _holder(model, s.body, built) if built else None
        sure = bool(held) and not held[2] and not request_timeout and not gives_up \
            and _used_in_handler(model, s.body, handlers, held[0], built)
        add(s, sure, "This java.net.http.HttpClient has no connectTimeout and its requests set no timeout.")
    return out


# -- RES-006 ------------------------------------------------------------------

_UNZIP = ("ZipInputStream", "GZIPInputStream", "ZipFile", "GzipCompressorInputStream", "ZipArchiveInputStream",
          "JarInputStream", "InflaterInputStream")
_COUNTED = re.compile(r"(?i)total|count|size|entr|bytes|max|limit|num")


def _compressed_size(body, n) -> bool:
    if n.get("k") != "call":
        return False
    name = n.get("name")
    return name in ("getContentLength", "getContentLengthLong") or name == "getSize" \
        and sites.simple(body.type_of(n.get("obj"))) in ("MultipartFile", "Part")


def _counts(body) -> bool:
    for n in sites.walk(body.m.body):
        if n.get("k") == "bin" and n.get("op") in ("<", "<=", ">", ">="):
            a, b = n.get("l"), n.get("r")
            if sites.literal(a) in (0, -1) or sites.literal(b) in (0, -1):
                continue        # a read loop's end test
            if any(_compressed_size(body, x) for side in (a, b) for x in sites.walk(side)):
                continue
            if any(_COUNTED.search(x.get("id") or x.get("name") or "")
                   for side in (a, b) for x in sites.walk(side) if x.get("k") in ("name", "field", "call")):
                return True
    return any(s.name in ("BoundedInputStream", "LimitInputStream", "LimitedInputStream") for s in body.calls)


_COPIES = {"copy", "copyInputStreamToFile", "copyToFile", "write", "writeByteArrayToFile", "transferTo"}
_TO_FILE = {"FileOutputStream", "newOutputStream"}


def _tainted(body, tainted: set) -> set:
    """The variables that hold the upload, or a file it was written to."""
    behind: dict[str, set] = {}     # an output stream -> the names of its file
    for n in sites.walk(body.m.body):
        k = n.get("k")
        if k == "local" and n.get("init") is not None:
            init = _strip_cast(n["init"])
            if sites.simple(init.get("type")) in _TO_FILE or init.get("name") in _TO_FILE:
                behind[n["name"]] = {x["id"] for x in sites.walk(init.get("args")) if x.get("k") == "name"}
            if _reads_upload(body, init, tainted):
                tainted.add(n["name"])
        elif k == "call" and n.get("name") in _COPIES:
            args, obj = n.get("args") or [], _strip_cast(n.get("obj"))
            source = next((i for i, a in enumerate(args) if _reads_upload(body, a, tainted)), None)
            targets = []
            if n["name"] == "transferTo" and _reads_upload(body, obj, tainted):
                targets = args
            elif source is not None:
                targets = args[:source] + args[source + 1:]
                if n["name"] == "write" and obj:
                    targets = targets + [obj] if (obj.get("id") or "") not in ("Files", "FileUtils") else targets
            for x in (x for t in targets for x in sites.walk(t) if x.get("k") == "name"):
                tainted.add(x["id"])
                tainted.update(behind.get(x["id"], ()))
    return tainted


def _decompression(model, names, handlers) -> list:
    out, seen, tainted_in = [], set(), {}
    for s in sites.news(model, *_UNZIP):
        body = s.body
        if not s.args or id(body) in seen:
            continue
        upload = {p.name for p in body.m.params
                  if sites.simple(p.type) in ("MultipartFile", "Part", "FilePart", "HttpServletRequest")}
        if id(body) in handlers:       # the raw request body: a stream or an entity
            upload |= {p.name for p in body.m.params
                       if sites.simple(p.type.split("<")[0]) in ("InputStream", "ServletInputStream", "HttpEntity",
                                                                 "RequestEntity")
                       and not sites.annotation(p.annotations, "Context")}
        if id(body) not in tainted_in:
            tainted_in[id(body)] = _tainted(body, set(names[id(body)]) | upload)
        tainted = tainted_in[id(body)]
        if not _reads_upload(body, s.args[0], tainted) or _counts(body):
            continue
        seen.add(id(body))
        out.append(java_finding(
            "JAVA-RES-006", "medium", "Decompression of request input without a size cap",
            "Compressed data from the request is unpacked and no count of the bytes or entries was found: a "
            "small upload can expand to fill memory or disk. Check for a limit on what is read.",
            s.file, s.line, confidence="REVIEW"))
    return out


def _reads_upload(body, expr, tainted: set) -> bool:
    for n in sites.walk(expr):
        if n.get("k") == "name" and n.get("id") in tainted:
            return True
        if n.get("k") == "call" and n.get("name") in ("getInputStream", "getBytes") and sites.simple(
                body.type_of(n.get("obj"))) in ("MultipartFile", "Part", "HttpServletRequest"):
            return True
    return False


# -- CONSUME ------------------------------------------------------------------

_REST = ("org.springframework.web.client.RestTemplate", "org.springframework.web.client.RestOperations")
_REST_CALLS = ("getForObject", "getForEntity", "exchange", "postForObject", "postForEntity", "patchForObject")
_CLEAN = re.compile(r"^(matches|contains|startsWith|endsWith|equals\w*|length|size|isEmpty|isBlank|hashCode|"
                    r"compareTo|indexOf|getStatusCode\w*|is2xxSuccessful|parse\w+|hasBody)$")
_SQL = ("executeQuery", "executeUpdate", "execute", "prepareStatement", "prepareCall", "createQuery",
        "createNativeQuery", "query", "queryForObject", "queryForList", "queryForMap", "update", "batchUpdate")
_SQL_OWNERS = {"Statement", "PreparedStatement", "Connection", "JdbcTemplate", "NamedParameterJdbcTemplate",
               "EntityManager", "Session"}


def _is_response(body, call) -> bool:
    name, obj = call.get("name"), call.get("obj")
    if name in _REST_CALLS:
        return sites.is_type(body, body.type_of(obj), *_REST)
    if name == "send":
        return sites.is_type(body, body.type_of(obj), "java.net.http.HttpClient")
    if name in ("bodyToMono", "bodyToFlux", "toEntity", "body"):
        return any(sites.simple(body.type_of(n)) in ("WebClient", "RestClient") for n in sites.walk(obj))
    return False


def _external(body, expr, names: set) -> bool:
    stack = [expr]
    while stack:
        n = stack.pop()
        if not isinstance(n, dict):
            continue
        k = n.get("k")
        if k == "name" and n.get("id") in names:
            return True
        if k == "bin" and n.get("op") == "+":
            stack += [n.get("l"), n.get("r")]
        elif k in ("cast", "newarray", "array"):
            stack += [n.get("e"), *(n.get("items") or [])]
        elif k == "cond":
            stack += [n.get("a"), n.get("b")]
        elif k == "call":
            if _is_response(body, n):
                return True
            name = n.get("name") or ""
            if name in _STATIC_KEEP - {"parseInt", "parseLong"}:
                stack += [*(n.get("args") or []), n.get("obj")]
            elif not _CLEAN.match(name):
                stack.append(n.get("obj"))      # a getter or converter on the response
    return False


def _sink(site, names: set, html_response: bool):
    """What the external value reaches at this call, or None."""
    body, name, args = site.body, site.name, site.args
    owner = sites.simple(site.owner)
    first = args[:1]
    if site.node["k"] == "new":
        if name == "ProcessBuilder":
            first, what = args, "a command"
        elif name in ("File", "FileInputStream", "FileOutputStream", "FileWriter", "FileReader"):
            first, what = args, "a file path"
        else:
            return None
    elif name in _SQL and owner in _SQL_OWNERS:
        what = "SQL text"
    elif name == "exec" and site.on("java.lang.Runtime"):
        what = "a command"
    elif (name == "get" and site.on("java.nio.file.Paths")) or (name == "of" and site.on("java.nio.file.Path")) \
            or (name == "resolve" and owner == "Path"):
        first, what = args, "a file path"
    elif html_response and name in ("write", "print", "println", "append") and (
            "Writer" in owner or any(x.get("name") == "getWriter" for x in sites.walk(site.node.get("obj")))):
        what = "an HTML response"
    elif name == "body" and any(x.get("name") == "TEXT_HTML" for x in sites.walk(site.node.get("obj"))):
        what = "an HTML response"
    else:
        return None
    return what if any(_external(body, a, names) for a in first) else None


def _consume(model) -> list:
    out = []
    users = {}
    for s in sites.sites(model, *_REST_CALLS, "send", "bodyToMono", "bodyToFlux", "toEntity", "body"):
        if _is_response(s.body, s.node):
            users[id(s.body)] = s.body
    for body in users.values():
        names: set = set()
        for n in sites.walk(body.m.body):
            if n.get("k") == "local" and n.get("name") and _external(body, n.get("init"), names):
                names.add(n["name"])
            elif n.get("k") == "assign" and (n.get("target") or {}).get("k") == "name" \
                    and _external(body, n.get("value"), names):
                names.add(n["target"]["id"])
            elif n.get("k") == "foreach" and _external(body, n.get("iter"), names):
                names.add(n.get("name"))
            elif n.get("k") == "call" and n.get("name") in ("append", "insert") and (n.get("obj") or {}).get("id") \
                    and any(_external(body, a, names) for a in n.get("args") or []):
                names.add(n["obj"]["id"])      # a StringBuilder that took the value
        html = any(n.get("k") == "lit" and "text/html" in str(n.get("v")) for n in sites.walk(body.m.body)) \
            or any(n.get("name") == "TEXT_HTML" for n in sites.walk(body.m.body))
        for s in body.calls:
            what = _sink(s, names, html)
            if what:
                out.append(java_finding(
                    "JAVA-CONSUME-001", "medium", "External response reaches a sink unchecked",
                    f"The body of a response from another service goes into {what}. Treat it like user input: "
                    "check who can influence that service and whether the value is validated.",
                    s.file, s.line, confidence="REVIEW"))
    return out


_LAX = ("org.apache.http.impl.client.LaxRedirectStrategy",
        "org.apache.hc.client5.http.impl.LaxRedirectStrategy")


def _redirects(model) -> list:
    out = []

    def add(site, confidence, text):
        out.append(java_finding("JAVA-CONSUME-002", "low", "Outbound client follows redirects anywhere",
                                text + " The other side can then send the client to another host, internal "
                                "ones included.", site.file, site.line, confidence=confidence))

    for s in sites.sites(model, "followRedirects", "followSslRedirects", "setFollowRedirects",
                         "setInstanceFollowRedirects", "setRedirectsEnabled"):
        if len(s.args) != 1:
            continue
        arg = s.args[0]
        if arg.get("name") == "ALWAYS" or arg.get("id") == "ALWAYS":
            names = {x.get("name") or x.get("id") for x in sites.walk(arg)}
            proven = any("java.net.http" in i for i in s.body.f.imports + s.body.f.static_imports) \
                or {"java", "net", "http"} <= names
            if "Redirect" in names or "ALWAYS" in names and proven:
                add(s, None if proven else "REVIEW",
                    "Redirect.ALWAYS follows every redirect, from https to http as well.")
        elif sites.literal(arg) is True:
            add(s, "REVIEW", "Redirect following is switched on explicitly. Check where the response goes.")
    lax = "LaxRedirectStrategy follows redirects of POST requests too."
    for s in sites.news(model, "LaxRedirectStrategy"):
        add(s, None if s.on(*_LAX) else "REVIEW", lax)
    for body in sites.bodies(model):
        for n in sites.walk(body.m.body):
            obj = n.get("obj") if n.get("k") == "field" and n.get("name") == "INSTANCE" else None
            if not obj or (obj.get("id") or obj.get("name")) != "LaxRedirectStrategy":
                continue
            parts, node = [], obj
            while isinstance(node, dict):
                parts.append(node.get("id") or node.get("name") or "")
                node = node.get("obj")
            proven = ".".join(reversed(parts)) in _LAX or any(i in _LAX for i in body.f.imports)
            site = sites.Site(body, n, "INSTANCE", None, ())
            add(site, None if proven else "REVIEW", lax)
    return out


def check(model, routes) -> list:
    handlers = model.cache["resources_handlers"] = _handlers(model, routes)
    names = _request_names(model, routes, handlers)
    out = []
    out += _config_body_limits(model)
    out += _throttling(model, routes, handlers)
    out += _page_sizes(model, names)
    out += _page_settings(model, routes, handlers)
    out += _find_all(model, handlers)
    out += _graphql(model)
    out += _redos(model, _request_names(model, routes, handlers, text=True), handlers)
    out += _timeouts(model)
    out += _decompression(model, names, handlers)
    out += _consume(model)
    out += _redirects(model)
    seen, unique = set(), []
    for f in out:
        key = (f.check_id, f.file, f.line)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique
