"""The sinks of the taint walk that are not one library call: what a handler returns (a view name, a
redirect, a response body), what is written into a response, and the `Location` header.

`taint.py` calls `returned`, `called` and `adjust`; `prefixed` notes what constant text in front of a
value settles."""
from __future__ import annotations

import re
from dataclasses import replace

from checks.javaengine.taint_tables import Sink

# What `ALLOWED.contains(x)` on a constant collection settles.
LISTED = frozenset({"redirect", "view", "template", "jndi"})
# A redirect target whose start names the host, or stays on this one: "https://x.example/", "/x", "?q=".
# `\x00` is a base from configuration and `\x01` unknown text: "/" + x is "//evil.example".
# A relative path that starts with a word and then `/` or `?` ("items/", "page.jsp?q=") names no host
# and no scheme, so it stays on this one.
_SAFE_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^/?#{}%\\\s\x01]+[/?]|\x00*\?|\x00*/[^/\\\x00\x01]"
                       r"|(?:\.{1,2}/|[A-Za-z0-9_][A-Za-z0-9_.\-]*[/?])")
_SAFE_NAME = re.compile(r"java:|[A-Za-z]+://[^/?#\x01]+/")
_MAPPINGS = frozenset({"GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping", "RequestMapping",
                       "ExceptionHandler"})
_VERBS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH"})
_WRITE = frozenset({"print", "println", "write", "printf", "format", "append"})
# Calls that send a value on rather than test it, matched by name.
WRITES_ON = frozenset({"setHeader", "addHeader", "header", "location", "setLocation", "addAttribute", "addObject",
                       "setAttribute", "set"})
# Builders that start at the current application's address.
_CURRENT = frozenset({"fromCurrentContextPath", "fromCurrentRequest", "fromCurrentRequestUri",
                      "fromCurrentServletMapping"})
# The response headers where a value from the request does harm by itself.
_HEADERS = frozenset({"set-cookie", "cookie", "content-type"})
FORWARD = "Internal forward to a path from the request"
# What a builder chain may do between its fixed start and the print, and the ways to print it.
_ADDS = frozenset({"queryParam", "queryParams", "queryParamIfPresent", "replaceQuery", "replaceQueryParam",
                   "replaceQueryParams", "query", "fragment", "pathSegment", "uriVariables", "build",
                   "buildAndExpand", "expand", "encode", "toUri"})
_PRINTS = frozenset({"toUriString", "toUri", "toString", "toASCIIString", "toURL"})
# Path text that, added to "/", cannot name a host: no leading slash, backslash or blank, no variable.
_PLAIN_PATH = re.compile(r"(?:[^/\\{}\x00-\x20][^{}\x00-\x1f]*)?")
# A type or getter that builds URLs, by the end of its name.
_URL_BUILDER = re.compile(r"(?:UriComponentsBuilder|UriBuilder|URIBuilder|HttpUrl(?:\.Builder)?|"
                          r"(?<![A-Za-z])UriComponents)$")
MADE_BY_BUILDER = ("the address was made with a URL builder, and the scan does not judge which builder "
                   "calls keep the host; check what the request can change")
# A path added later cannot move the host behind these: a named host, or "/" and at least one more character.
_HOST_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^/?#{}\\\s]+(?:[/?#]|$)")
_DEEP_PATH = re.compile(r"/[^/\\{}]")
_URL_STARTS = frozenset({"fromUriString", "fromHttpUrl"})
# Calls on a printed URL that leave it whole.
_WHOLE = _PRINTS | {"valueOf", "create", "trim", "concat", "format", "formatted", "requireNonNull", "of", "just"}
# In `Taint.cleansed`: "redirect" came from such a chain, and is lost when the text is taken apart.
_BUILT = "built"
_CHECK = re.compile(r"(?i)contains|startswith|endswith|matches|equals|matcher|find|valid|allow|safe|check|match|white")
_REDIRECT_STATUS = re.compile(r"FOUND|SEE_OTHER|MOVED|TEMPORARY_REDIRECT|PERMANENT_REDIRECT|seeOther|"
                              r"temporaryRedirect|^30[12378]$")


def _strip(text: str) -> str:
    return text[len("redirect:"):] if text.startswith("redirect:") else text


def safe_url(head: str | None) -> bool:
    return head is not None and _SAFE_URL.match(_strip(head)) is not None


def _fixed_start(walk, e: dict) -> bool:
    """A builder that starts at this application or at a constant path."""
    name, args, obj = e.get("name"), e.get("args") or [], e.get("obj")
    if name in _CURRENT:
        return "ServletUriComponentsBuilder" in _words(obj)
    if name != "fromPath" or "UriComponentsBuilder" not in _words(obj):
        return False
    start = walk.constant(args[0]) if len(args) == 1 else None
    return start is not None and re.match(r"/?[A-Za-z0-9_]", start) is not None


def _url_start(walk, e: dict) -> bool:
    """A builder that starts at a constant URL with its host, or at a constant path below the root."""
    args = e.get("args") or []
    if e.get("name") not in _URL_STARTS or "UriComponentsBuilder" not in _words(e.get("obj")) or len(args) != 1:
        return False
    start = walk.constant(args[0])
    return start is not None and (_HOST_URL.match(start) or _DEEP_PATH.match(start)) is not None


def _added(walk, e: dict) -> list[str] | None:
    """The constant text a `path` or `pathSegment` call appends; None when any of it is not constant."""
    texts = [walk.constant(a) for a in e.get("args") or []]
    if None in texts:
        return None
    return texts if e.get("name") == "path" else ["/" + t for t in texts]


def _path_start(walk, e: dict) -> str | None:
    """What stands before a variable path: "fixed" when the target cannot move any more, "open" when a
    constant start leaves it open, None when the chain cannot be read down to such a start."""
    text = ""
    while isinstance(e, dict) and e.get("k") == "call":
        name, args = e.get("name"), e.get("args") or []
        if name in _CURRENT and "ServletUriComponentsBuilder" in _words(e.get("obj")):
            return "fixed"
        if name == "fromPath" or name in _URL_STARTS:
            start = walk.constant(args[0]) if len(args) == 1 else None
            if start is None or "UriComponentsBuilder" not in _words(e.get("obj")):
                return None
            if name != "fromPath" and _HOST_URL.match(start):
                return "fixed"
            return "fixed" if _DEEP_PATH.match(start + text) else "open"
        if name in ("path", "pathSegment"):
            added = _added(walk, e)
            text = "" if added is None else "".join(added) + text
        elif name not in _ADDS:
            return None
        e = e.get("obj")
    return None


def _root_chain(walk, e) -> bool:
    """A chain that starts at exactly "/" and adds only a query, a fragment or constant path text."""
    while isinstance(e, dict) and e.get("k") == "call":
        name, args = e.get("name"), e.get("args") or []
        if name == "fromPath" or name in _URL_STARTS:
            return ("UriComponentsBuilder" in _words(e.get("obj")) and len(args) == 1
                    and walk.constant(args[0]) == "/")
        if name in ("path", "pathSegment"):
            texts = [walk.constant(a) for a in args]
            if not all(t is not None and _PLAIN_PATH.fullmatch(t) for t in texts):
                return False
        elif name not in _ADDS:
            return False
        e = e.get("obj")
    return False


def url_builder(walk, e: dict) -> bool:
    """A call on a URL builder, or a new one. Only this call is looked at: the mark stays on the value."""
    if e.get("k") == "new":
        return _URL_BUILDER.search(walk.env.type_of(e) or "") is not None
    obj = e.get("obj")
    if e.get("k") != "call" or not isinstance(obj, dict):
        return False
    text = obj.get("name") if obj.get("k") == "call" else walk.env.type_of(obj) or obj.get("id") or obj.get("name")
    return _URL_BUILDER.search(text or "") is not None


def _spells_builder(node, names: set) -> bool:
    for n in _walk(node):
        if n.get("k") == "name" and n.get("id") in names:
            return True
        for key in ("id", "name", "type"):
            if isinstance(n.get(key), str) and _URL_BUILDER.search(n[key]):
                return True
    return False


def _made_by_builder(walk, expr) -> bool:
    """The address is spelled with a URL builder, here or in a local it is made from. Constant builder
    text carries no mark of its own."""
    names = getattr(walk.m, "builder_locals", None)
    if names is None:
        names = walk.m.builder_locals = set()
        for node in _walk_in_order(walk.m.body):
            if node.get("k") == "local" and _spells_builder(node.get("init"), names):
                names.add(node.get("name"))
    return _spells_builder(expr, names)


def fixed_builder(walk, e: dict) -> bool:
    """One unbroken chain that prints a URL: from a fixed start, through calls that can only add to the
    query, the fragment or the path. A list of what is safe: any other call, or a builder held in a
    variable, settles nothing. A variable path counts only behind a target it cannot move."""
    if e.get("name") not in _PRINTS:
        return False
    if _root_chain(walk, e.get("obj")):
        return True
    while True:
        e = e.get("obj")
        if not isinstance(e, dict) or e.get("k") != "call":
            return False
        if _fixed_start(walk, e) or _url_start(walk, e):
            return True
        name = e.get("name")
        if name in ("path", "pathSegment"):
            if _added(walk, e) is None:
                return _path_start(walk, e.get("obj")) == "fixed"
        elif name not in _ADDS:
            return False


def held_builder(walk, e: dict) -> bool:
    """A call on a local that began as a fixed builder: what was done to it since is not followed."""
    seen: set[str] = set()
    while isinstance(e, dict):
        if e.get("k") == "name":
            name = e.get("id") or ""
            if name in seen:
                return False
            seen.add(name)
            e = walk.collections.get(name)
        elif e.get("k") != "call":
            return False
        elif _fixed_start(walk, e):
            return bool(seen)
        else:
            e = e.get("obj")
    return False


def built(walk, e: dict, recv, value):
    """`value` after a call, with what a fixed builder chain says about its host."""
    if e.get("name") in ("path", "pathSegment") and _added(walk, e) is None:
        # A variable path behind a start that does not fix the target, or behind one that cannot be read
        # (then only when nothing before it came from the request): for the reader to check.
        start = _path_start(walk, e.get("obj"))
        if start == "open" or start is None and recv is None:
            value = replace(value, doubted=value.doubted | value.origins)
    if _BUILT in value.cleansed and e.get("name") not in _WHOLE \
            and not walk.index.resolve_call(walk.f, walk.t, walk.m, e):
        value = replace(value, cleansed=value.cleansed - {_BUILT, "redirect"})
    if fixed_builder(walk, e):
        return replace(value, cleansed=value.cleansed | {_BUILT, "redirect"})
    if e.get("name") in _PRINTS and held_builder(walk, e):
        walk.doubt(value)
    return value


def prefixed(value, prefix: str):
    """`value` behind the constant text `prefix`."""
    cleans = set()
    if safe_url(prefix):
        cleans.add("redirect")
    if _SAFE_NAME.match(prefix):
        cleans.add("jndi")
    return replace(value, cleansed=value.cleansed | cleans) if cleans else value


def _walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            yield n
            stack.extend(n.values())
        elif isinstance(n, list):
            stack.extend(n)


def _simple(a) -> str:
    return a.name.rsplit(".", 1)[-1]


def _words(e) -> list[str]:
    """Every literal and identifier spelled in an expression."""
    out = []
    for n in _walk(e):
        for key in ("v", "name", "id"):
            if isinstance(n.get(key), (str, int)):
                out.append(str(n[key]))
    return out


def _content(words: list[str]) -> str | None:
    """"html", "safe" (another type), or None when the words name no content type."""
    if any("html" in w.lower() for w in words):
        return "html"
    if any("/" in w or re.search(r"JSON|PLAIN|XML|OCTET|PDF|CSV|_STREAM|IMAGE_", w) for w in words):
        return "safe"
    return None


def _facts(walk):
    """What one walk over the method tells: each local's names, the names a condition tests with something like
    an allow list, what each variable starts with and the calls that can set a content type."""
    found = getattr(walk.m, "web_facts", None)
    if found is None:
        locals_, tested, inits, typing = [], set(), {}, []
        for node in _walk_in_order(walk.m.body):
            if node.get("init") is not None and node.get("name") is not None:
                inits.setdefault(node["name"], node["init"])
            if node.get("k") == "local":
                locals_.append((node.get("name"), {n.get("id") for n in _walk(node.get("init"))
                                                   if n.get("k") == "name"}))
            elif node.get("k") in ("if", "cond"):
                for call in _walk(node.get("c")):
                    if call.get("k") == "call" and _CHECK.search(call.get("name") or ""):
                        used = [call.get("obj"), *(call.get("args") or [])]
                        tested.update(n.get("id") for n in _walk(used) if n.get("k") == "name")
            elif node.get("k") == "call" and node.get("name") in ("setContentType", "setHeader", "addHeader"):
                typing.append(node)
        found = walk.m.web_facts = (locals_, tested, inits, typing)
    return found


def _walk_in_order(node):
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            yield n
            stack.extend(reversed(list(n.values())))
        elif isinstance(n, list):
            stack.extend(reversed(n))


def checked(walk, exprs: list) -> bool:
    """A condition in this method tests one of the names in `exprs` with something like an allow list."""
    names = {n["id"] for n in _walk(exprs) if n.get("k") == "name" and walk.state.get(n.get("id"))}
    if not names:
        return False
    locals_, tested, _, _ = _facts(walk)
    if names & tested:
        return True
    if not tested:
        return False
    for _ in range(2):      # `u = new URL(url); host = u.getHost();` then a test of `host`
        for name, used in locals_:
            if not used.isdisjoint(names):
                names.add(name)
    return bool(names & tested)


_CHECKED = "a condition in this method tests the value first; read whether it limits it enough"


def _hit(walk, value, line: int, cls: str, rule: str, severity: str, owner: str, method: str, title: str,
         exprs: list, review: str = "") -> None:
    if value is None or value.clean_for(cls):
        return
    if not review and cls in LISTED and checked(walk, exprs):
        review = _CHECKED
    sink = Sink(cls, owner, method, (0,), rule, severity, title=title, review=review, named=False)
    walk.add_hit(sink, value, walk.f.path, line, walk.method_key())


def _redirect(walk, value, expr, line: int, owner: str, method: str, title: str) -> None:
    head = walk.head(expr)
    if safe_url(head):
        return
    review = ""
    if head is not None and _strip(head).startswith("\x00"):
        review = "a configured base comes first; check that it names the host or ends inside a path"
    elif _made_by_builder(walk, expr):
        review = MADE_BY_BUILDER
    _hit(walk, value, line, "redirect", "JAVA-REDIR-001", "medium", owner, method, title, [expr], review)


def _view(walk, value, expr, line: int, owner: str, method: str) -> None:
    head = walk.head(expr)
    if head is not None and head.startswith("redirect:"):
        _redirect(walk, value, expr, line, owner, method, "Open redirect via a redirect: view name")
        return
    review = ""
    if any(re.match(r"passes through [^(]*\.(?!format)", h.text)
           and not h.text.startswith(("passes through String.", "passes through Mono.just"))
           for h in value.hops):
        review = "a helper builds this view name; check what it can return"
    title = "View name built from request input"
    if head is not None and head.startswith("forward:"):
        title = FORWARD
    _hit(walk, value, line, "view", "JAVA-INJ-005", "high", owner, method, title, [expr], review)


def adjust(walk, sink: Sink, exprs: list, value) -> Sink | None:
    """A table sink that a tainted value reaches: the sink to report, or None when the text settles it."""
    if sink.cls not in ("redirect", "view", "header", "jndi", "template"):
        return sink
    first = exprs[0] if exprs else None
    if sink.cls == "view":
        if (walk.wide.type_of(first) or "").endswith("View"):    # `new ModelAndView(new RedirectView(u))`
            return None
        _view(walk, value, exprs[0], exprs[0].get("line") or walk.m.line, sink.type.rsplit(".", 1)[-1], sink.method)
        return None
    if sink.cls == "header" and (_is_location(walk, first) or not _risky_header(walk, first)):
        return None
    if sink.cls == "redirect":
        head = walk.head(first)
        if safe_url(head):
            return None
        if head is not None and _strip(head).startswith("\x00"):
            return replace(sink, review="a configured base comes first; check that it names the host or ends "
                                        "inside a path")
        if not sink.review and _made_by_builder(walk, first):
            return replace(sink, review=MADE_BY_BUILDER)
    if sink.cls == "jndi":
        head = walk.head(first)
        if head is not None and _SAFE_NAME.match(head):
            return None
    if not sink.review and checked(walk, exprs):
        return replace(sink, review=_CHECKED)
    return sink


def _is_location(walk, e) -> bool:
    if not isinstance(e, dict):
        return False
    if e.get("k") == "field":
        return e.get("name") == "LOCATION"
    text = walk.constant(e) if e.get("k") in ("lit", "name") else None
    return text is not None and text.lower() == "location"


def _risky_header(walk, e) -> bool:
    """A CORS, cookie or content type header, or one whose name cannot be read."""
    if not isinstance(e, dict):
        return True
    if e.get("k") == "field" and _dotted_words(e.get("obj"))[-1:] == ["HttpHeaders"]:
        text = (e.get("name") or "").replace("_", "-")
    else:
        text = walk.constant(e) if e.get("k") in ("lit", "name") else None
    return text is None or text.lower() in _HEADERS or text.lower().startswith("access-control-")


def _dotted_words(e) -> list[str]:
    out = []
    while isinstance(e, dict):
        out.append(e.get("name") or e.get("id") or "")
        e = e.get("obj")
    return out[::-1]


def _published(e):
    """`x` of `Mono.just(x)`."""
    if (isinstance(e, dict) and e.get("k") == "call" and e.get("name") == "just" and len(e.get("args") or []) == 1
            and _dotted_words(e.get("obj"))[-1:] == ["Mono"]):
        return e["args"][0]
    return e


def returned(walk, expr, value, line: int) -> None:
    """`return expr` of a method, with `value` tainted: what a framework does with it."""
    m, t = walk.m, walk.t
    anns = {_simple(a) for a in m.annotations}
    cls = {_simple(a) for a in t.annotations}
    spring = bool(cls & {"Controller", "RestController", "ControllerAdvice", "RestControllerAdvice"})
    mapped = bool(anns & _MAPPINGS)
    jaxrs = bool(anns & _VERBS)
    if not (spring or mapped or jaxrs):
        return
    kind = (m.return_type or "").replace(" ", "")
    body = jaxrs or bool(cls & {"RestController", "RestControllerAdvice"}) or "ResponseBody" in anns | cls \
        or kind.startswith("ResponseEntity")
    if not body:
        mono = re.fullmatch(r"(?:[\w.]*\.)?Mono<(?:java\.lang\.)?String>", kind)
        if mono:
            expr = _published(expr)
        elif kind.rsplit(".", 1)[-1] != "String":
            return
        arms, stack = [], [expr]
        while stack:
            e = stack.pop()
            if isinstance(e, dict) and e.get("k") == "cond":
                stack += [e.get("a"), e.get("b")]
            else:
                arms.append(e)
        redirect = next((a for a in arms if (walk.head(a) or "").startswith("redirect:")), None)
        if redirect is not None:
            _redirect(walk, value, redirect, line, t.name, "return", "Open redirect via a redirect: view name")
        elif mapped:
            _view(walk, value, expr, line, t.name, "return")
        return
    if not (mapped or jaxrs):
        return
    if kind.rsplit(".", 1)[-1] not in ("String", "Response") and kind not in ("ResponseEntity<String>",):
        return
    declared = None
    for a in [*m.annotations, *t.annotations]:
        arg = a.args.get("produces") if _simple(a) in _MAPPINGS else a.args.get("value") if _simple(a) == "Produces" \
            else None
        if arg is not None:
            declared = _content(_words(arg))
            break
    for n in _walk(expr):
        if n.get("k") == "call" and n.get("name") in ("contentType", "type") and n.get("args"):
            declared = _content(_words(n["args"])) or declared
    if declared == "safe":
        return
    review = "" if declared == "html" else (
        "no content type is declared, so the framework may answer a browser with text/html; check what this "
        "method produces")
    _hit(walk, value, line, "xss", "JAVA-XSS-001", "medium", t.name, "return",
         "Request input returned in a response body", [expr], review)


def _response(walk, e) -> bool | None:
    """True: `e` is a writer of a servlet response; False: perhaps; None: not one."""
    if not isinstance(e, dict) or e.get("k") != "call" or e.get("name") not in ("getWriter", "getOutputStream"):
        return None
    obj = e.get("obj")
    if not isinstance(obj, dict):
        return None
    type_q = walk.wide.type_of(obj)
    if type_q and type_q.rsplit(".", 1)[-1] in ("HttpServletResponse", "ServletResponse"):
        return True
    return False if type_q is None and (obj.get("id") or "").lower() in ("response", "resp", "res") else None


def _writer(walk, e) -> bool | None:
    if not isinstance(e, dict):
        return None
    if e.get("k") == "call":
        return _response(walk, e)
    if e.get("k") != "name" or not walk.declared(e.get("id") or ""):
        return None
    return _response(walk, _facts(walk)[2].get(e["id"]))


def _response_type(walk) -> str | None:
    """"html", "safe", "unreadable" or None (not set), from the whole method."""
    found = None
    for node in _facts(walk)[3]:
        name, args = node.get("name"), node.get("args") or []
        if name == "setContentType" and args:
            value = args[0]
        elif name in ("setHeader", "addHeader") and len(args) == 2 and walk.constant(args[0]) is not None \
                and walk.constant(args[0]).lower() in ("content-type", "content-disposition"):
            value = args[1]
            if walk.constant(args[0]).lower() == "content-disposition":
                if any("attachment" in w for w in _words(value)):
                    return "safe"
                continue
        else:
            continue
        kind = _content(_words(value)) or "unreadable"
        if kind == "html":
            return kind
        found = kind if found in (None, "safe") else found
    return found


def _chain(e) -> tuple[str, list[str]]:
    """The name a call chain starts from, and every word in the chain."""
    words = []
    while isinstance(e, dict) and e.get("k") == "call":
        words.append(e.get("name") or "")
        words += _words(e.get("args") or [])
        e = e.get("obj")
    words += _words(e)
    return (e.get("id") or e.get("name") or "") if isinstance(e, dict) else "", words


def called(walk, e: dict, type_q: str | None, name: str, args: list) -> None:
    line, obj, exprs = e.get("line", 0), e.get("obj"), e.get("args") or []
    if obj is None:
        return
    if name in _WRITE and any(a is not None for a in args):
        proven = _writer(walk, obj)
        if proven is None:
            return
        kind = _response_type(walk)
        if kind == "safe":
            return
        value = None
        for a in args:
            value = a if value is None else value.merge(value, a)
        review = ""
        if not proven:
            review = "the receiver could not be proven to be a servlet response"
        elif kind != "html":
            review = ("no content type is set in this method; check what the response is served as" if kind is None
                      else "the content type could not be read; check whether it is HTML")
        _hit(walk, value, line, "xss", "JAVA-XSS-001", "medium", "Response writer", name,
             "Request input written into a response", exprs, review)
    elif name in ("location", "setLocation") and len(args) == 1:
        root, words = _chain(obj)
        if name == "setLocation":
            redirect = (type_q or "").rsplit(".", 1)[-1] == "HttpHeaders" \
                or obj.get("k") == "call" and obj.get("name") == "getHeaders"
        else:
            redirect = root in ("ResponseEntity", "ServerResponse", "Response") \
                and any(_REDIRECT_STATUS.search(w) for w in words)
        if redirect:
            _redirect(walk, args[0], exprs[0], line, root or "HttpHeaders", name, "Open redirect via a Location header")
    elif name in ("setHeader", "addHeader", "add", "set", "header") and len(args) == 2 \
            and _is_location(walk, exprs[0]):
        _redirect(walk, args[1], exprs[1], line, (type_q or "?").rsplit(".", 1)[-1], name,
                  "Open redirect via a Location header")
