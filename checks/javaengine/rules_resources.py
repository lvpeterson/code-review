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


def _flow(body, e, names):
    """How a request value reaches `e`: "direct", "derived" (a getter or another method's parameter),
    "wrapped" (through a call that may escape or bound it) or None."""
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
            elif name == "quote":
                continue    # Pattern.quote: the value is literal text from here on
            elif name in _STATIC_KEEP:
                stack += [(a, how) for a in args] + [(obj, how)]
            elif name in _KEEP:
                stack.append((obj, how))
            elif re.match(r"(get|is)[A-Z]", name) and not args:
                stack.append((obj, "derived" if how != "wrapped" else how))
            else:
                stack += [(a, "wrapped") for a in args] + [(obj, "wrapped")]
    return next((h for h in ("direct", "derived", "wrapped") if h in found), None)


def _locals(body, names: dict) -> dict:
    for n in sites.walk(body.m.body):
        if n.get("k") == "local" and n.get("name"):
            name, value = n["name"], n.get("init")
        elif n.get("k") == "assign" and (n.get("target") or {}).get("k") == "name":
            name, value = n["target"].get("id"), n.get("value")
        else:
            continue
        how = _flow(body, value, names)
        if how:
            names[name] = how
        elif any(x.get("k") == "call" and x.get("name") == "quote" for x in sites.walk(value)):
            names.pop(name, None)
    return names


def _request_names(model, routes, handlers) -> dict:
    """id(Body) -> {variable: "direct" | "derived"}, including one call away from a handler."""
    out, by_method = {}, {id(b.m): b for b in sites.bodies(model)}
    for body in sites.bodies(model):
        names = {}
        route = handlers.get(id(body))
        if route is not None:
            for p in body.m.params:
                anns = {a.name.rsplit(".", 1)[-1] for a in p.annotations}
                if anns & _BOUND or (not anns and p.type in _SIMPLE):
                    names[p.name] = "direct"
                elif not anns and p.type.endswith(("Request", "Form", "Dto", "DTO", "Query")):
                    names[p.name] = "derived"
        out[id(body)] = _locals(body, names)
    hops: dict[int, dict] = {}
    bounded: dict[tuple[int, str], bool] = {}

    def is_bounded(body, name):
        key = id(body), name
        if key not in bounded:
            bounded[key] = _capped(body, name)
        return bounded[key]
    for body in sites.bodies(model):
        if id(body) not in handlers or not out[id(body)]:
            continue
        for site in body.calls:
            if site.node["k"] != "call" or not site.args:
                continue
            passed = [(i, a) for i, a in enumerate(site.args)
                      if _flow(body, a, out[id(body)]) in ("direct", "derived")
                      and not (a.get("k") == "name" and is_bounded(body, a["id"]))]
            if not passed:
                continue
            targets = model.index.resolve_call(body.f, body.t, body.m, site.node)
            if len(targets) != 1 or id(targets[0][1]) not in by_method:
                continue
            params = targets[0][1].params
            for i, _a in passed:
                if i < len(params):
                    hops.setdefault(id(by_method[id(targets[0][1])]), {})[params[i].name] = "derived"
    for body in sites.bodies(model):
        if id(body) in hops:
            out[id(body)] = _locals(body, {**hops[id(body)], **out[id(body)]})
    return out


def _mentions(expr, name: str) -> bool:
    return any(n.get("k") == "name" and n.get("id") == name for n in sites.walk(expr))


_CHECKING = re.compile(r"(?i)valid|check|limit|clamp|cap|restrict|sanit|^min$|verify|assert")


def _capped(body, name: str, skip=None) -> bool:
    """The variable has an upper bound, or is handed to something that looks like it gives one."""
    for p in body.m.params:
        if p.name == name and sites.annotation(p.annotations, "Max", "Range", "DecimalMax"):
            return True
    for n in sites.walk(body.m.body):
        if n is skip:
            continue
        if n.get("k") == "bin" and n.get("op") in ("<", "<=", ">", ">="):
            upper, other = (n.get("l"), n.get("r")) if n["op"].startswith(">") else (n.get("r"), n.get("l"))
            lower = other
            # `name > X` or `X < name` bounds it from above; so does `name <= X` unless X is 0 or 1
            if upper and _mentions(upper, name) and sites.literal(lower) not in (0, 1, -1):
                return True
            if lower and _mentions(lower, name) and sites.literal(upper) not in (0, 1, -1, None):
                return True
            if lower and _mentions(lower, name) and (upper or {}).get("k") in ("name", "field"):
                return True
        if n.get("k") == "call" and _CHECKING.search(n.get("name") or "") \
                and any(_mentions(a, name) for a in n.get("args") or []):
            return True
    return False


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

_RATE = re.compile(r"(?i)rate[_\-]?limit|throttl|bucket4j|captcha|turnstile|brute[_\-]?force|dosfilter|"
                   r"qosfilter|flow[_\-]?control|sentinelresource|anti[_\-]?bot")
_LOCKOUT = re.compile(r"(?i)lock[_\-]?out|lock(account|user)|account[_\-]?lock(?!ed)|failed[_\-]?(login|attempt)|"
                      r"(login|signin|password|pwd|auth|otp)\w{0,12}?(attempt|retry|fail\w{0,8}count)")
_RETRY = re.compile(r"(?i)max[_\-]?(retry|attempt)|retry[_\-]?(count|limit)")
_AUTHISH = re.compile(r"(?i)login|auth|passw|user|account|security|otp")


def _signals(model) -> tuple[bool, bool]:
    """(a rate limit or CAPTCHA, a lockout or retry counter) anywhere in the project."""
    words: list[tuple[str, str]] = []       # (word, file it is in)
    for f in model.files:
        words += [(i, f.path) for i in f.imports]
        for t in iter_types(f):
            words += [(t.name, f.path)] + [(a.name, f.path) for a in t.annotations]
            for m in t.methods:
                words += [(m.name, f.path)] + [(a.name, f.path) for a in m.annotations]
            words += [(x.name, f.path) for x in t.fields]
    for body in sites.bodies(model):
        words += [(s.name, body.f.path) for s in body.calls]
    for module in model.modules:
        words += [(d[1], "") for d in module.effective_dependencies + module.uncertain_dependencies]
        for cv in model.config_for(f"{module.dir}/_" if module.dir else "_").entries():
            words += [(cv.raw_key, cv.file), (cv.value, cv.file)]
    for rel in model.all_files:
        if rel.endswith("web.xml"):
            try:
                words.append(((model.root / rel).read_text("utf-8", "replace"), rel))
            except OSError:
                pass
    rate = any(_RATE.search(w) for w, _ in words)
    lockout = any(_LOCKOUT.search(w) or (_RETRY.search(w) and _AUTHISH.search(p.rsplit("/", 1)[-1]))
                  for w, p in words if w != "isAccountNonLocked")
    lockout = lockout or any(
        s.name in ("increment", "incr") and re.search(r"Redis|ValueOperations|Jedis", s.owner or "")
        and _AUTHISH.search(f"{s.body.t.name} {s.body.m.name}")
        for s in sites.sites(model, "increment", "incr"))
    return rate, lockout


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
    flows = sorted({f for f in flows if f[2]})
    if not flows:
        return []
    rate, lockout = _signals(model)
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
            listed = "; ".join(f"{kind}: {where}" for _f, _l, kind, where in chosen[:12])
            more = f"; and {len(chosen) - 12} more" if len(chosen) > 12 else ""
            out.append(java_finding(
                check_id, "low", title,
                f"{listed}{more} -- {what}. {unseen} Check whether these can be called without limit.",
                chosen[0][0], chosen[0][1], confidence="REVIEW"))
    return out


# -- RES-003 ------------------------------------------------------------------

_REPOSITORY = re.compile(r"(Repository|Repo|Dao|DAO|Mapper)$")
_NARROWED = {"findFirst", "findAny", "filter", "count", "limit", "anyMatch", "allMatch", "noneMatch", "size",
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
        if size is None or _flow(s.body, size, names[id(s.body)]) not in ("direct", "derived"):
            continue
        used = {n["id"] for n in sites.walk(size) if n.get("k") == "name" and n.get("id") in names[id(s.body)]}
        if any(_capped(s.body, n, skip=s.node) for n in used):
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

    for s in sites.sites(model, "compile", "matches", "replaceAll", "replaceFirst", "split", "matcher"):
        body, mine, args = s.body, names[id(s.body)], s.args
        regex_class = s.on("java.util.regex.Pattern")
        string = s.owner == "java.lang.String"
        if regex_class and s.name in ("compile", "matches") and args:
            pattern, subject = args[0], args[1] if s.name == "matches" and len(args) > 1 else None
            if s.name == "compile" and any(x.get("name") == "LITERAL" for x in sites.walk(args[1:])):
                continue
        elif string and len(args) == _AS_PATTERN.get(s.name):
            pattern, subject = args[0], s.node.get("obj")
        else:
            continue
        how = _flow(body, pattern, mine)
        if how:
            used = [n["id"] for n in sites.walk(pattern) if n.get("k") == "name" and n.get("id") in mine]
            checked = any(n.get("k") == "if" and any(_mentions(n.get("c"), u) for u in used)
                          for n in sites.walk(body.m.body)) \
                or any(n is not s.node and n.get("k") == "call" and _CHECKING.search(n.get("name") or "")
                       and any(_mentions(a, u) for a in n.get("args") or [] for u in used)
                       for n in sites.walk(body.m.body))
            sure = how == "direct" and not checked and id(body) in handlers
            add(s, None if sure else "REVIEW",
                "A value from the request is used as a regular expression: a chosen pattern can keep a thread "
                "busy for a very long time. Use Pattern.quote for literal text."
                + ("" if sure else " Check what escaping or validation is applied before this."))
            continue
        for value in sites.strings(body, pattern, model) or []:
            shape = exponential(value)
            if not shape:
                continue
            full = s.name == "matches" or value.endswith("$") or any(
                x.name == "matches" and any(n is s.node for n in sites.walk(x.node.get("obj")))
                for x in body.calls)
            if regex_class and s.name == "compile":
                users = [x for x in body.calls if x.name == "matcher" and x.args
                         and any(n is s.node for n in sites.walk(x.node.get("obj")))]
                subject = users[0].args[0] if users else None
            sure = shape == "certain" and full and _flow(body, subject, mine) == "direct" and id(body) in handlers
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
    for n in sites.walk(body.m.body):
        if n.get("k") == "local" and n.get("init") is not None and _strip_cast(n["init"]) is node:
            return n["name"], body.calls, _escapes(body.m.body, n["name"]), False
    if body.m.name.startswith("<field ") and body.m.body[0]["e"] is node:
        name = body.m.name[7:-1]
        calls = _type_calls(model, body)
        others = [b for b in sites.bodies(model) if b.f is body.f]
        private = any(x.name == name and "private" in x.modifiers for x in body.t.fields)
        return name, calls, not private or any(_escapes(b.m.body, name) for b in others), True
    if any(x.get("k") == "call" and _strip_cast(x.get("obj")) is node for x in sites.walk(body.m.body)):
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


def _escapes(block, name: str) -> bool:
    """The variable itself is passed on, returned or stored (calls on it do not count)."""
    for n in sites.walk(block):
        k = n.get("k")
        if k in ("call", "new") and not str(n.get("type", "")).endswith(_STREAM_WRAPPERS):
            if any(_is_var(a, name) for a in n.get("args") or []):
                return True
        elif k == "return" and _is_var(n.get("e"), name):
            return True
        elif k == "assign" and _is_var(n.get("value"), name):
            return True
    return False


def _used_in_handler(model, body, handlers, name: str, node) -> bool:
    if not name:
        return id(body) in handlers
    scope = [body] if not body.m.name.startswith("<field ") else [b for b in sites.bodies(model) if b.f is body.f]
    return any(id(b) in handlers and any(s.node["k"] == "call" and _is_var(s.node.get("obj"), name) for s in b.calls)
               for b in scope)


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
    for s in sites.news(model, "RestTemplate"):
        if not s.on("org.springframework.web.client.RestTemplate") or s.args:
            continue
        held = _holder(model, s.body, s.node)
        sure = False
        if held:
            name, calls, escapes, field = held
            if name and any(c.name == "setRequestFactory" and _is_var(c.node.get("obj"), name) for c in calls):
                if any(c.name in ("setReadTimeout", "setConnectTimeout") for c in _type_calls(model, s.body)):
                    continue
            else:
                sure = not escapes and not (field and factory_set) \
                    and _used_in_handler(model, s.body, handlers, name, s.node)
        add(s, sure, "This RestTemplate uses the default request factory, which waits without limit.")

    for s in sites.sites(model, "openConnection", "openStream"):
        if not s.on("java.net.URL"):
            continue
        url = _strip_cast(s.node.get("obj"))
        made = url
        if url and url.get("k") == "name":
            made = next((n.get("init") for n in sites.walk(s.body.m.body)
                         if n.get("k") == "local" and n.get("name") == url.get("id")), None) or url
        if made.get("k") == "call" and made.get("name") != "toURL":
            continue        # getResource and the like: a local file, not a server
        built = made.get("k") == "new" or made.get("name") == "toURL"
        first = (made.get("args") or [None])[0] if made.get("k") == "new" else None
        while isinstance(first, dict) and first.get("k") == "bin":
            first = first.get("l")
        text = sites.literal(first)
        if isinstance(text, str) and ":" in text and not text.lower().startswith("http"):
            continue
        set_ = {c.name for c in _type_calls(model, s.body)} & {"setConnectTimeout", "setReadTimeout"}
        if s.name == "openStream":
            sure = built and id(s.body) in handlers
            add(s, sure, "URL.openStream() cannot be given a timeout.")
            continue
        if len(set_) == 2:
            continue
        held = _holder(model, s.body, s.node)
        sure = bool(held) and not set_ and built and not held[2] and not held[3] and id(s.body) in handlers
        add(s, sure, "This connection is opened without " + (
            "one of setConnectTimeout and setReadTimeout." if set_ else "setConnectTimeout or setReadTimeout."))

    request_timeout = any(sites.sites(model, "timeout"))
    for s in sites.sites(model, "newHttpClient", "newBuilder"):
        if not s.on("java.net.http.HttpClient"):
            continue
        outer = [s.node] + [n for n in s.inside if n.get("k") == "call"]
        chain = {n.get("name") for n in outer}
        calls = {c.name for c in _type_calls(model, s.body)}
        if "connectTimeout" in chain or "timeout" in calls \
                or (s.name == "newBuilder" and "build" not in chain and "connectTimeout" in calls):
            continue
        built = next((n for n in outer if n.get("name") in ("build", "newHttpClient")), None)
        held = _holder(model, s.body, built) if built else None
        sure = bool(held) and not held[2] and not request_timeout \
            and _used_in_handler(model, s.body, handlers, held[0], built)
        add(s, sure, "This java.net.http.HttpClient has no connectTimeout and its requests set no timeout.")
    return out


# -- RES-006 ------------------------------------------------------------------

_UNZIP = ("ZipInputStream", "GZIPInputStream", "ZipFile", "GzipCompressorInputStream", "ZipArchiveInputStream",
          "JarInputStream", "InflaterInputStream")
_COUNTED = re.compile(r"(?i)total|count|size|entr|bytes|max|limit|num")


def _counts(body) -> bool:
    for n in sites.walk(body.m.body):
        if n.get("k") == "bin" and n.get("op") in ("<", "<=", ">", ">="):
            a, b = n.get("l"), n.get("r")
            if sites.literal(a) in (0, -1) or sites.literal(b) in (0, -1):
                continue        # a read loop's end test
            if any(_COUNTED.search(x.get("id") or x.get("name") or "")
                   for side in (a, b) for x in sites.walk(side) if x.get("k") in ("name", "field", "call")):
                return True
    return any(s.name in ("BoundedInputStream", "LimitInputStream", "LimitedInputStream") for s in body.calls)


def _decompression(model, names) -> list:
    out, seen = [], set()
    for s in sites.news(model, *_UNZIP):
        body = s.body
        if not s.args or id(body) in seen:
            continue
        upload = {p.name for p in body.m.params
                  if sites.simple(p.type) in ("MultipartFile", "Part", "FilePart", "HttpServletRequest")}
        tainted = set(names[id(body)]) | upload
        for n in sites.walk(body.m.body):
            if n.get("k") == "local" and n.get("init") is not None and _reads_upload(body, n["init"], tainted):
                tainted.add(n["name"])
            elif n.get("k") == "call" and n.get("name") == "transferTo" and _reads_upload(body, n.get("obj"), tainted):
                tainted.update(x["id"] for x in sites.walk(n.get("args")) if x.get("k") == "name")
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
    for s in sites.news(model, "LaxRedirectStrategy"):
        add(s, None if s.on(*_LAX) else "REVIEW", "LaxRedirectStrategy follows redirects of POST requests too.")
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
    out += _redos(model, names, handlers)
    out += _timeouts(model)
    out += _decompression(model, names)
    out += _consume(model)
    out += _redirects(model)
    seen, unique = set(), []
    for f in out:
        key = (f.check_id, f.file, f.line)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique
