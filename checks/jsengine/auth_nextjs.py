"""Is a Next.js route reached only with a session?

Two things can protect a route: its own handler (with the wrappers around it), and the app's
middleware. Middleware counts only where Next.js really runs it: the file next to `app/` or `pages/`
of the same app, a `matcher` that can be read and covers every URL of the route, and a function that
is known to deny. Server actions are never covered by middleware, and layouts, client components and
the check of the page around an action never count.
"""
from __future__ import annotations

import copy
import dataclasses
import os
import posixpath
import re
from dataclasses import dataclass
from types import SimpleNamespace

from checks.jsengine import guards, next_version, routes_nextjs as nx, session_tables as tables
from checks.jsengine.auth import AuthState, record, too_deep
from checks.jsengine.auth_tables import _variants
from checks.jsengine.bindings import export_origins, origins, resolve_function, resolve_value
from checks.jsengine.common import read_lines, unrun
from checks.jsengine.exprs import chain, is_name, nodes, pattern_names, prop_of, proving, text, unwrap_await
from checks.jsengine.flow import tree, tree_body
from checks.jsengine.next_matcher import covers
from checks.jsengine.options import UNREADABLE, option_sets
from checks.jsengine.project import package_of
from core.models import Route

_API_WRAPPER = "npm:@auth0/nextjs-auth0#withApiAuthRequired"
_PAGE_WRAPPER = "npm:@auth0/nextjs-auth0#withPageAuthRequired"
PROTECTIVE_WRAPPERS = {_API_WRAPPER: ("app_route", "pages_api"), _PAGE_WRAPPER: ("page",)}
_AXIOM = "npm:next-axiom#withAxiom"  # with exactly two parameters the function is taken for a config
# library wrappers that call the handler with the request they were given and keep no result
_TRANSPARENT = {
    "npm:@sentry/nextjs#wrapRouteHandlerWithSentry", "npm:@sentry/nextjs#wrapApiHandlerWithSentry",
    "npm:@sentry/nextjs#wrapGetServerSidePropsWithSentry", "npm:next-axiom#withAxiomRouteHandler", _AXIOM}
_NEXT_AUTH = ("npm:next-auth/middleware#default", "npm:next-auth/middleware#withAuth")
_CLERK = "npm:@clerk/nextjs/server#clerkMiddleware"
_NEXT_AUTH_OPTIONS = {"pages", "cookies", "secret"}
_NEXT_AUTH_SKIPS = ("/api/auth", "/_next", "/favicon.ico")  # compared as text prefixes by the library
# what `getServerSideProps` may read of its context for the context to stand for the request
_CONTEXT_PARTS = {"req", "res", "cookies", "params", "query", "resolvedUrl", "locale", "locales", "defaultLocale"}
_GETTER_HELPERS = 2

_ADVISED = f"Newer advisories may exist (checked {next_version.CHECKED}): check for updates"
_NOTE_TAIL = (". CVE-2025-29927 and later middleware bypasses let a visitor skip middleware; first fixed: "
              f"{next_version.FIXED}. {_ADVISED}.")


@dataclass
class _Middleware:
    """What the middleware of one app does. `state`: "none" (nothing that protects), "protects",
    or "unknown". `matchers` is None when it runs for every path, "maybe" when that cannot be told."""

    state: str
    why: str
    files: list
    matchers: object = None
    skips: tuple = ()  # paths next-auth never checks: (path, is a prefix)
    reads_paths: bool = False  # a first-party function that looks at the path of the request


@dataclass
class _Verdict:
    """What the handler and its wrappers give a route."""

    protected: str = ""
    unknown: list = dataclasses.field(default_factory=list)
    files: list = dataclasses.field(default_factory=list)
    notes: list = dataclasses.field(default_factory=list)  # reasons that change no state


def never(model, ctx) -> list:
    return []


# -- helpers ----------------------------------------------------------------------

def _is(key: str, wanted) -> bool:
    return any(v in wanted for v in _variants(key))


def _replaced(model, key: str) -> bool:
    names = {key.rpartition("#")[2], "default"}
    return guards._replaced(model, key, names, None)


def _library(model, found, wanted) -> str | None:
    """The symbol of `wanted` that every origin in `found` is, and that nothing replaces."""
    if not found or any(o.kind not in ("npm", "call") or not _is(o.key, wanted) for o in found):
        return None
    key = found[0].key
    return None if any(_replaced(model, o.key) for o in found) else key


def _params(fn) -> frozenset:
    """The name of the first parameter, the request of a handler."""
    return frozenset({fn.params[0].name}) if fn.params and fn.params[0].name else frozenset()


def _context_request(model, file, fn) -> frozenset:
    """The names that hold the request of `getServerSideProps`: `context` when only its request
    parts are read, or what `req` and `cookies` are destructured into."""
    if not fn.params:
        return frozenset()
    first = fn.params[0]
    if not first.name:
        return frozenset(nm.get("id") for nm, path, _ in pattern_names(first.pattern)
                         if path in (("req",), ("cookies",)))
    parts = set()
    every = list(tree(model.ir[file], fn))
    held = {id(n.get("obj")) for n in every if n.get("k") == "member" and prop_of(n) in _CONTEXT_PARTS}
    for n in every:
        if is_name(n, first.name) and id(n) not in held:
            parts.add("whole")
    return frozenset() if parts else frozenset({first.name})


def _request(model, info, file, fn) -> frozenset:
    if info.kind in ("app_route", "pages_api"):
        return _params(fn)
    if info.kind == "page" and info.export == "getServerSideProps":
        return _context_request(model, file, fn)
    return frozenset()


def _analyze(model, file, fn, request, out: _Verdict, **kw):
    got = guards.analyze(model, file, fn, request=request, **kw)
    out.files += [file, *got.files]
    return got


# -- wrappers ---------------------------------------------------------------------

def _passes_on(model, w) -> tuple | None:
    """(file, closure) when the first-party wrapper `w` does nothing with the handler but call it in
    the one function it returns."""
    target = resolve_function(model, w.file, w.call.get("callee") or {}, w.fn)
    if target is None or w.closure is None or not w.param:
        return None
    rel, factory = target
    file = model.ir[rel]
    crel, closure = w.closure
    if crel != rel:
        return None
    name = w.param
    if sum(n.get("k") == "return" for n in nodes(factory.body)) != 1:
        return None
    everything = list(tree_body(file, factory.body, {factory.id}))
    if any(is_name(n, "arguments") for n in everything):
        return None
    inside = list(tree(file, closure))
    mine = {id(n) for n in inside}
    called = {id(n.get("callee")) for n in inside if n.get("k") == "call"}
    for n in [*nodes(factory.body), *everything, *inside]:
        if is_name(n, name) and not (id(n) in mine and id(n) in called):
            return None
    return rel, closure


def _without_handler(model, rel, closure, name: str):
    """`closure` with every call of the handler `name` left out; its arguments are still evaluated.
    Made once: the analysis keeps what it saw by the function's id."""
    cache = model.cache.setdefault("jsnext_rest", {})
    if (rel, closure.id, name) in cache:
        return cache[(rel, closure.id, name)]
    body = copy.deepcopy(closure.body)
    for n in list(nodes(body)):
        if n.get("k") == "call" and is_name(n.get("callee"), name):
            args, line = n.get("args") or [], n.get("line", 0)
            n.clear()
            n.update({"k": "arr", "line": line, "items": args})
    cache[(rel, closure.id, name)] = out = dataclasses.replace(closure, id=f"{closure.id}~{name}", body=body)
    return out


def _same_request(model, rel, closure, name: str) -> bool:
    """Is every call of the handler `name` in `closure` given the closure's own first parameter
    first, as it came in?"""
    file = model.ir[rel]
    every = list(tree(file, closure))
    calls = [n for n in every if n.get("k") == "call" and is_name(n.get("callee"), name)]
    first = closure.params[0].name if closure.params else None
    if not first:
        return False
    for call in calls:
        given = (call.get("args") or [{}])[0]
        if given.get("k") == "spread":  # `...args` to `...args`
            given = given.get("e") or {}
        if not is_name(given, first):
            return False
    # no other binding of the same name
    inner = [file.function(n.get("ref")) for n in every if n.get("k") == "func"]
    declared = {q.name for g in inner if g for q in g.params} | {g.name for g in inner if g}
    declared |= {nm.get("id") for g in inner if g for q in g.params for nm, _, _ in pattern_names(q.pattern)}
    for n in every:
        if n.get("k") == "var":
            declared |= {n.get("name")} | {nm.get("id") for nm, _, _ in pattern_names(n.get("pattern"))}
        elif n.get("k") == "try":
            declared.add(n.get("param"))
        elif n.get("k") in ("assign", "assignx"):
            declared |= {nm.get("id") for nm, _, _ in pattern_names(n.get("target"))}
    if first in declared:
        return False
    return not _changes(model, rel, closure, every, first, {id(c) for c in calls})


def _changes(model, rel, closure, every: list, first: str, skip: set) -> bool:
    """May `closure` change the request `first`, itself, through an alias or through what it calls?
    The calls in `skip` are those of the handler."""
    analysis = guards._Analysis(model, "handler", frozenset(), (rel, "", None))
    names = frozenset({first})
    held = analysis._held(rel, closure, every, names)

    def holds(v) -> bool:
        return analysis._holds(rel, closure, v, names, held)

    def rooted(t) -> bool:
        base = chain(t)[0]
        return isinstance(t, dict) and t.get("k") == "member" and is_name(base) and holds(base)

    for n in every:
        k = n.get("k")
        if k in ("assign", "assignx") and rooted(n.get("target")):
            return True
        if k == "unary" and n.get("op") in ("delete", "++", "--") and rooted(n.get("e")):
            return True
        if k in ("call", "new") and id(n) not in skip:
            callee = n.get("callee") or {}
            if callee.get("k") == "member" and prop_of(callee) in guards._WRITERS and holds(callee.get("obj")):
                return True
            if analysis._may_write(rel, closure, n, names, held, set()):
                return True
    return False


def _plain(e) -> bool:
    """A literal, or an object or array of literals."""
    if not isinstance(e, dict):
        return False
    if e.get("k") in ("str", "num", "bool", "null", "regex") or _literal_text(e) is not None:
        return True
    if e.get("k") == "arr":
        return all(map(_plain, e.get("items") or []))
    if e.get("k") == "obj":
        props = _plain_props(e)
        return props is not None and all(_plain(v) for _, v in props)
    return False


def _one_parameter(model, rel: str, fn) -> bool:
    """At most one parameter, without a rest or default one."""
    if len(fn.params) > 1 or any((p.pattern or {}).get("k") == "assignx" for p in fn.params):
        return False
    if not fn.params:
        return True
    # the IR does not mark a rest parameter: look for `...name` or `...{` in the function's lines
    named = re.escape(fn.params[0].name) + r"\b" if fn.params[0].name else r"[\[{]"
    lines = read_lines(model, rel)[max(fn.line - 1, 0):fn.end_line]
    return not re.search(r"\.\.\.\s*(?:" + named + ")", "\n".join(lines))


def _transparent(model, handler, at: int) -> bool:
    """Is the library wrapper `handler.wrappers[at]` known to hand the request straight on?"""
    w = handler.wrappers[at]
    key = _library(model, w.origins, _TRANSPARENT)
    args = w.call.get("args") or []
    if not key or not args or args[0].get("k") == "spread" or not all(map(_plain, args[1:])):
        return False
    if not _is(key, {_AXIOM}):
        return True
    if at + 1 == len(handler.wrappers):
        return _one_parameter(model, handler.file, handler.fn)
    inner = _passes_on(model, handler.wrappers[at + 1])
    return inner is not None and _one_parameter(model, *inner)


def _protects(model, info, router: str, found) -> str | None:
    """The protective library wrapper that `found` is, where it counts for this export."""
    key = _library(model, found, set(PROTECTIVE_WRAPPERS))
    if not key or info.kind not in next(v for k, v in PROTECTIVE_WRAPPERS.items() if _is(key, {k})):
        return None
    if info.kind == "page" and router == "pages" and info.export != "getServerSideProps":
        return None
    return key


def _wrapped(model, info, router: str, handler, out: _Verdict) -> tuple[bool, bool]:
    """Judge the wrappers, outermost first. The first value is False when one of them lets a visitor
    do work before anything inside it can check; the second, when what is inside them may be given
    another request than the one that came in."""
    same = True
    for at, w in enumerate(handler.wrappers):
        name = text(w.call.get("callee"))
        out.files.append(w.file)
        if _protects(model, info, router, w.origins):
            out.protected = f"{name} requires a session"
            return True, same
        if _transparent(model, handler, at):
            continue
        if w.origins and all(o.kind != "func" for o in w.origins):
            # it may answer by itself, or run the function it is given only for something else
            out.unknown.append(f"wrapped by {name}(), which is not read")
            return False, same
        passed = _passes_on(model, w)
        if passed is None:
            out.unknown.append(f"{name}() may use the handler it is given in another way than calling it")
            return False, same
        rel, closure = passed
        request = _request(model, info, rel, closure) if same else frozenset()
        got = _analyze(model, rel, closure, request, out, sensitive=frozenset({w.param}))
        if got.state == "guarded":
            out.protected = f"{name}(): {got.reason}"
            return True, same
        rest = _without_handler(model, rel, closure, w.param)
        if not guards.only_harmless(model, rel, rest, request=request):
            out.unknown.append(f"{name}() does work of its own that no session check covers")
            return False, same
        # a wrapper that looks at no session at all adds nothing; one that might is unknown
        if got.state == "unknown" and guards.analyze(model, rel, rest, request=request).state != "none":
            out.unknown.append(f"{name}(): {got.reason}")
        same = same and _same_request(model, rel, closure, w.param)
    return True, same


# -- the handler ------------------------------------------------------------------

def _forwarded(model, rel: str, name: str) -> bool:
    """Is the export `name` handed on from another module (`export .. from`)?"""
    index = nx._exports_of(model, rel)
    return name in index.forwards or name not in index.records and name not in index.cjs


def _page_companions(model, route, info, out: _Verdict) -> None:
    """`generateMetadata` and `generateViewport` run without the check of the page."""
    for other in ("generateMetadata", "generateViewport"):
        if other not in nx._exports_of(model, route.file).names:
            continue
        handler = nx._resolve_export(model, route.file, other)[1]
        ok = handler is not None and not handler.wrappers
        if ok:
            request = frozenset()
            ok = guards.only_harmless(model, handler.file, handler.fn, request=request) \
                or _analyze(model, handler.file, handler.fn, request, out).state == "guarded"
        if not ok:
            out.protected = ""
            out.unknown.append(f"{other} runs without the check of the page")


def _library_export(model, info, route_file: str, router: str, out: _Verdict) -> None:
    """`export const getServerSideProps = withPageAuthRequired()`: the wrapper needs no handler."""
    if info.expr is None or info.export and nx.exportwrites.rewritten(model, route_file, info.export):
        return
    file, expr, fn = info.expr
    got = resolve_value(model, file, expr, fn, deep=True)
    if got:
        expr, file, fn = got
    call, _ = unwrap_await(expr)
    if isinstance(call, dict) and call.get("k") == "call":
        if _protects(model, info, router, origins(model, file, call.get("callee") or {}, fn)):
            out.protected = f"{text(call.get('callee'))} requires a session"
            out.files.append(file)


def _static_props_note(model, route_file: str, out: _Verdict) -> None:
    """`getStaticProps` runs when the site is built: the page wrapper has no visitor to check there."""
    if "getStaticProps" not in nx._exports_of(model, route_file).names:
        return
    found = nx._resolve_export(model, route_file, "getStaticProps")[2]
    if found is None:
        return
    file, expr, fn = found
    got = resolve_value(model, file, expr, fn, deep=True)
    if got:
        expr, file, fn = got
    call, _ = unwrap_await(expr)
    if isinstance(call, dict) and call.get("k") == "call" \
            and _library(model, origins(model, file, call.get("callee") or {}, fn), {_PAGE_WRAPPER}):
        out.notes.append(f"getStaticProps is wrapped by {text(call.get('callee'))}(), which checks no session there")
        out.files.append(file)


def _router(route: Route, info) -> str:
    """"app" or "pages": the router that serves the file."""
    parts = route.file[len(info.app_root) + 1 if info.app_root else 0:].split("/")
    if parts[0] == "src":
        parts = parts[1:]
    return "pages" if parts[0] == "pages" or parts[0] != "app" and "pages" in parts else "app"


def _in_browser(model, rel: str) -> bool:
    return nx._file_directive(model, rel, "use client") is not None


def _handler(model, route: Route, info) -> _Verdict:
    out = _own_code(model, route, info)
    # whatever the page's check is, these run without it
    if out.protected and info.kind == "page" and info.export == "default" and _router(route, info) == "app":
        _page_companions(model, route, info, out)
    return out


def _own_code(model, route: Route, info) -> _Verdict:
    out = _Verdict(files=[route.file])
    page = info.kind == "page"
    router = _router(route, info)
    # a component of the pages router runs in the browser too
    component = page and info.export == "default" and router == "pages"
    if page and info.export == "default" and not component and _in_browser(model, route.file):
        return out  # it runs in the browser: nothing in it protects
    if info.export and info.kind != "action" and _forwarded(model, route.file, info.export):
        out.unknown.append(f"{info.export} is a re-export of another module")
        return out
    _library_export(model, info, route.file, router, out)
    if out.protected:
        return out
    handler = info.handler
    if handler is None:
        out.unknown.append("the handler could not be read")
        return out
    out.files.append(handler.file)
    if page and info.export == "default" and not component and _in_browser(model, handler.file):
        return out
    if component:
        _static_props_note(model, route.file, out)
        if handler.wrappers:
            out.unknown.append("the page is wrapped by code that runs in the browser too")
        if nx._sets_initial_props(model, route.file) and not route.meta.get("static_page"):
            out.unknown.append("getInitialProps is not evaluated")
        return out
    judged, same = _wrapped(model, info, router, handler, out)
    if judged and not out.protected:
        request = _request(model, info, handler.file, handler.fn) if same else frozenset()
        got = _analyze(model, handler.file, handler.fn, request, out)
        if got.state == "guarded":
            out.protected = got.reason
        elif got.state == "unknown":
            out.unknown.append(got.reason)
    return out


# -- middleware -------------------------------------------------------------------

def _next_16(model, root: str) -> bool:
    """Does the app ask for `next` 16 or later at its lowest?"""
    pkg = package_of(model, root + "/package.json" if root else "package.json")
    packages = [pkg] + sorted((p for p in model.packages if p is not pkg and
                               (p.rel == "" or pkg is not None and pkg.rel.startswith(p.rel + "/"))),
                              key=lambda p: -len(p.rel))
    for p in packages:
        for field in ("dependencies", "devDependencies"):
            deps = p.manifest.get(field) if p is not None else None
            spec = deps.get("next") if isinstance(deps, dict) else None
            if isinstance(spec, str):
                return all(_at_least_16(part) for part in spec.split("||"))
    return False


def _at_least_16(spec: str) -> bool:
    got = re.match(r"^\s*(?:\^|~|>=|=)?\s*v?(\d+)(?:\.(?:\d+|x|\*)){0,2}(?:-[\w.]+)?"
                   r"(?:\s*(?:-|<=?)\s*v?[\d.x*]+(?:-[\w.]+)?)?\s*$", spec)
    return bool(got) and int(got.group(1)) >= 16


def _locations(model, root: str) -> list[str]:
    """The folders Next.js looks for middleware in; two when which one it is cannot be told."""
    base = model.root / root if root else model.root
    out = []
    for prefix in ("", "src"):
        if any((base / prefix / d).is_dir() for d in ("app", "pages")):
            out.append(posixpath.join(root, prefix) if prefix else root)
    return out


def _literal_text(e) -> str | None:
    if isinstance(e, dict) and e.get("k") == "str":
        return e.get("v", "")
    if isinstance(e, dict) and e.get("k") == "tpl" and not e.get("tag") \
            and all(isinstance(p, str) for p in e.get("parts") or []):
        return "".join(e.get("parts") or [])
    return None


def _plain_props(e) -> list | None:
    props = e.get("props") or []
    if any(p.get("spread") or p.get("computed") is not None or p.get("key") is None for p in props):
        return None
    return [(p["key"], p.get("value") or {}) for p in props]


def _matchers(value):
    """The patterns of a `matcher` literal, a None for each entry whose effect depends on more than
    the path; "maybe" when Next.js could not read it from the code."""
    entries = value.get("items") or [] if value.get("k") == "arr" else [value]
    out = []
    for e in entries:
        pattern = _literal_text(e)
        if pattern is None and e.get("k") == "obj":
            props = _plain_props(e)
            keys = dict(props or [])
            if props is None or len(keys) != len(props) or _literal_text(keys.get("source")) is None:
                return "maybe"
            if set(keys) - {"source", "locale"}:
                out.append(None)  # `has`, `missing`: only for some requests
                continue
            pattern = _literal_text(keys["source"])
        if pattern is None:
            return "maybe"
        out.append(pattern)
    return out or "maybe"


def _config(model, rel: str):
    """None (no matcher: every path), a list of patterns, or "maybe"."""
    index = nx._exports_of(model, rel)
    if "config" not in index.names and "config" not in index.cjs:
        return "maybe" if nx._unreadable_export(model, rel) is not None else None
    records = index.records.get("config", [])
    if len(records) != 1 or records[0].local is not None or "config" in index.forwards or "config" in index.cjs:
        return "maybe"
    f = model.ir[rel]
    if any(n.get("k") in ("assign", "assignx") and is_name(n.get("target"), "config")
           for g in f.functions for n in nodes(g.body)):
        return "maybe"
    found = [s for s in f.function(f.top).body if s.get("k") == "var" and s.get("name") == "config"]
    init = found[0].get("init") if len(found) == 1 else None
    props = _plain_props(init) if init and init.get("k") == "obj" else None
    if props is None:
        return "maybe"
    values = [v for k, v in props if k == "matcher"]
    if not values:
        return None
    return _matchers(values[0]) if len(values) == 1 else "maybe"


def _pages_option(model, rel, value, fn) -> tuple | None:
    """The paths named in `pages.signIn` and `pages.error`, or None."""
    sets = option_sets(model, rel, value, fn)
    if not sets or any(s is None or UNREADABLE in s for s in sets):
        return None
    out = []
    for s in sets:
        for key in ("signIn", "error"):
            if key in s:
                path = _literal_text(s[key])
                if path is None:
                    return None
                out.append(path)
    return tuple(out)


def _secret(model, rel, value, fn) -> bool:
    """A secret with no fallback: an environment variable or a literal."""
    if value.get("k") == "name":
        got = resolve_value(model, rel, value, fn)
        value = got[0] if got else value
    return _literal_text(value) is not None or guards._env(value)


def _with_auth(model, rel, call, fn) -> tuple | str:
    """The paths a `withAuth(..)` call adds to those it never checks, or why it proves nothing."""
    args = call.get("args") or []
    if len(args) > 2 or any(a.get("k") == "spread" for a in args):
        return "its arguments cannot be read"
    options = None
    if len(args) == 2:
        options = args[1]
    elif args and args[0].get("k") != "func" and resolve_function(model, rel, args[0], fn) is None:
        options = args[0]
    if options is None:
        return ()
    sets = option_sets(model, rel, options, fn)
    if not sets or any(s is None or UNREADABLE in s for s in sets):
        return "its options cannot be read"
    named: tuple = ()
    for s in sets:
        if set(s) - _NEXT_AUTH_OPTIONS:
            return f"the option {sorted(set(s) - _NEXT_AUTH_OPTIONS)[0]} can change who is let through"
        if "secret" in s and not _secret(model, rel, s["secret"], fn):
            return "its secret has a fallback"
        if "pages" in s:
            got = _pages_option(model, rel, s["pages"], fn)
            if got is None:
                return "its pages cannot be read"
            named += got
    return named


def _next_auth(named: tuple, files: list) -> _Middleware:
    skips = tuple((p, True) for p in _NEXT_AUTH_SKIPS) + tuple((p, False) for p in named) \
        + (("/api/auth/signin", False), ("/api/auth/error", False))
    return _Middleware("protects", "next-auth middleware requires a session", files, skips=skips)


def _reads_paths(model, files) -> bool:
    """Does any of `files` look at the path or the URL of a request?"""
    for rel in files:
        for fn in model.ir[rel].functions if rel in model.ir else ():
            every = list(nodes(fn.body))
            # `new URL('/login', req.url)` only gives the address to send to; an assignment sets it
            plain = {id(a) for n in every if n.get("k") == "new" and is_name(n.get("callee"), "URL")
                     for a in (n.get("args") or [])[1:]}
            plain |= {id(n.get("target")) for n in every if n.get("k") in ("assign", "assignx")}
            held = {id(n.get("obj")) for n in every if n.get("k") == "member"}
            for n in every:
                prop = prop_of(n)
                if id(n) not in plain and (prop in ("pathname", "href", "url")
                                           or prop == "nextUrl" and id(n) not in held):
                    return True
                pattern = n.get("pattern") if n.get("k") == "var" else None
                if any({"pathname", "href", "url"} & set(path) for _, path, _ in pattern_names(pattern)):
                    return True
    return False


def _function(model, rel: str, name: str) -> _Middleware:
    """What the exported middleware function does."""
    files = [rel]

    def unknown(why):
        return _Middleware("unknown", why, files)

    found = nx._exported(model, rel, name, set())
    if len(found) != 1:
        return unknown(f"{rel}: the middleware has no single definition")
    file, expr, fn, _ = found[0]
    if expr is None:
        sources = [(imp, imported) for imp, imported in nx._exports_of(model, rel).forwards.get(name, ())]
        if len(sources) != 1 or sources[0][0].resolved is not None or sources[0][0].spec.startswith((".", "/")):
            return unknown(f"{rel}: the middleware is handed on from a module that is not read")
        key = f"npm:{sources[0][0].spec}#{sources[0][1]}"
        if _is(key, set(_NEXT_AUTH)) and not _replaced(model, key):
            return _next_auth((), files)
        return unknown(f"{rel}: {key[4:]} is not read")
    files.append(file)
    if nx.exportwrites.rewritten(model, rel, name):
        return unknown(f"{rel}: the middleware export may be changed")
    made = origins(model, file, expr, fn)
    if len(made) != 1:
        return unknown(f"{rel}: the middleware could not be read")
    o = made[0]
    if o.kind == "npm" and _is(o.key, set(_NEXT_AUTH)) and not _replaced(model, o.key):
        return _next_auth((), files)
    if o.kind == "call" and o.site is not None and _is(o.key, set(_NEXT_AUTH)) and not _replaced(model, o.key):
        home = model.ir[o.file]
        scope = fn if o.file == file else home.function(home.top)
        files.append(o.file)
        got = _with_auth(model, o.file, o.site, scope)
        return unknown(f"{rel}: withAuth: {got}") if isinstance(got, str) else _next_auth(got, files)
    if o.kind == "call" and o.site is not None and _is(o.key, {_CLERK}) and not o.site.get("args") \
            and not _replaced(model, o.key):
        return _Middleware("none", "clerkMiddleware() without a handler checks nothing", files)
    target = model.ir.get(o.file)
    h = target.function(o.key) if o.kind == "func" and target else None
    if h is None:
        what = o.key[4:] if o.key.startswith("npm:") else text(expr)
        return unknown(f"{rel}: the middleware {what} is not read")
    got = guards.analyze(model, o.file, h, mode="middleware", request=_params(h))
    files += [o.file, *got.files]
    state = {"guarded": "protects", "none": "none"}.get(got.state, "unknown")
    return _Middleware(state, f"{rel}: {got.reason}", files, reads_paths=_reads_paths(model, files))


def _middleware(model, ctx, root: str) -> _Middleware:
    cache = model.cache.setdefault("jsnext_middleware", {})
    if root not in cache:
        cache[root] = _read_middleware(model, ctx, root)
    return cache[root]


def _read_middleware(model, ctx, root: str) -> _Middleware:
    config = ctx.apps.get(root) or nx._Config()
    places = _locations(model, root)
    found = []
    for place in places:
        for kind in ("middleware", "proxy"):
            for ext in config.extensions:
                rel = posixpath.join(place, f"{kind}.{ext}") if place else f"{kind}.{ext}"
                if os.path.lexists(model.root / rel) and not unrun(model, rel):
                    found.append((kind, rel))
    old = sorted(rel for rel in model.files + model.excluded_files
                 if posixpath.basename(rel).startswith("_middleware.")
                 and nx._root_of(rel, ctx.roots) == root and "pages" in rel.split("/")[:-1])
    if old:
        return _Middleware("unknown", f"{old[0]} is a _middleware file of an old Next.js, which is not read",
                           old[:1] + [rel for _, rel in found])
    if not found:
        return _Middleware("none", "", [])
    files = [rel for _, rel in found]

    def unknown(why):
        return _Middleware("unknown", why, files)

    kind, rel = found[0]
    if len(found) > 1:
        return unknown(f"which of {', '.join(files)} Next.js runs cannot be told")
    if len(places) > 1:
        return unknown(f"app/ or pages/ exist both with and without src/, so whether {rel} runs cannot be told")
    if rel not in model.ir:
        return unknown(f"{rel} was not read")
    if kind == "proxy" and not _next_16(model, root):
        return unknown(f"{rel} runs only from Next.js 16 on, and the app does not ask for that")
    if config.static_export:
        return unknown(f"the app is exported as static files, where {rel} does not run")
    names = nx._exports_of(model, rel)
    name = kind if kind in names.names or kind in names.cjs else "default"
    if name not in names.names and name not in names.cjs:
        return unknown(f"{rel} has no export that could be read as the middleware")
    got = _function(model, rel, name)
    got.matchers = _config(model, rel)
    if config.rewrites_unread and got.matchers is not None:
        # a rewrite can serve a route under a path the matcher leaves out
        if got.matchers == "maybe" or "/:path*" not in got.matchers:
            got.matchers = "maybe"
    return got


def _matched(mw: _Middleware, config, path: str, catch_all: bool) -> str:
    """Does the matcher cover `path`, a route path without the base path?"""
    if mw.matchers is None:
        return "yes"
    if mw.matchers == "maybe":
        return "maybe"
    if None in mw.matchers:  # `has`, `missing`: CVE-2026-154809, whatever the other entries cover
        return "maybe"
    answers = []
    for pattern in mw.matchers:
        got = covers(pattern, path, catch_all)  # i18n apps: every route path is in doubt already
        if config.base and path == "/" and pattern != "/" and got == "yes" \
                and covers(config.base + pattern, config.base, False) != "yes":
            got = "maybe"  # with a base path, `/base` has no slash after it
        answers.append(got)
    return "yes" if "yes" in answers else "maybe" if "maybe" in answers else "no"


def _skipped(mw: _Middleware, path: str) -> str:
    """May the library leave `path` unchecked?"""
    fixed = path.split(":", 1)[0]
    result = "no"
    for other, prefix in mw.skips:
        if path.startswith(other) if prefix else path == other:
            return "yes"
        if ":" in path and other.startswith(fixed):
            result = "maybe"
    return result


def _coverage(model, ctx, route: Route, info, mw: _Middleware) -> str:
    config = ctx.apps.get(info.app_root) or nx._Config()
    path = route.path
    base = "/" + config.base.strip("/") if config.base.strip("/") else ""
    if base:
        if path != base and not path.startswith(base + "/"):
            return "maybe"
        path = path[len(base):] or "/"
    paths = [path]
    if "[[..." in route.file and ":" in path:  # an optional catch-all answers its parent too
        paths.append(path[:path.rindex("/")] or "/")
    catch_all = bool(route.meta.get("catch_all"))
    answers = set()
    for p in paths:
        skipped = _skipped(mw, p)
        got = "no" if skipped == "yes" else _matched(mw, config, p, catch_all and ":" in p)
        answers.add("maybe" if skipped == "maybe" and got == "yes" else got)
    got = answers.pop() if len(answers) == 1 else "maybe"
    # with URLs left as they are, `/_next/data/..` of a page reaches the middleware under that name
    if got == "yes" and config.raw_data_urls and (mw.skips or mw.reads_paths) \
            and info.kind == "page" and _router(route, info) == "pages":
        return "maybe"
    return got


# -- layouts ----------------------------------------------------------------------

def _calls_getter(model, rel: str, fn, depth=0, seen=None) -> bool:
    seen = set() if seen is None else seen
    analysis = guards._Analysis(model, "handler", frozenset(), (rel, "", None))
    scope = SimpleNamespace(rel=rel, scope=SimpleNamespace(fn=fn))
    for n in tree(model.ir[rel], fn):
        if n.get("k") != "call":
            continue
        if analysis.lookup(scope, n):
            return True
        for o in analysis.callees(scope, n.get("callee") or {}):
            target = model.ir.get(o.file) if o.kind == "func" else None
            h = target.function(o.key) if target else None
            if h is not None and depth < _GETTER_HELPERS and (o.file, h.id) not in seen:
                seen.add((o.file, h.id))
                if _calls_getter(model, o.file, h, depth + 1, seen):
                    return True
    return False


def _layout_reads(model, layout: str) -> bool:
    cache = model.cache.setdefault("jsnext_layouts", {})
    if layout not in cache:
        handler = nx._resolve_export(model, layout, "default")[1]
        cache[layout] = handler is not None and _calls_getter(model, handler.file, handler.fn)
    return cache[layout]


def _layouts(model, rel: str) -> list[str]:
    """The layouts above `rel` that read a session."""
    parts = rel.split("/")[:-1]
    if "app" not in parts:
        return []
    out = []
    for i in range(parts.index("app") + 1, len(parts) + 1):
        folder = "/".join(parts[:i])
        for ext in ("tsx", "ts", "jsx", "js"):
            layout = f"{folder}/layout.{ext}"
            if layout in model.ir and _layout_reads(model, layout):
                out.append(layout)
    return out


# -- resolution -------------------------------------------------------------------

def _count(model, route: Route, version: str | None, plugin: str = "") -> None:
    """Keep the one note about routes that only middleware covers. `version` is the installed next version
    of such a route ("" when none could be read), None for every other route. `plugin` is set when a config
    plugin keeps a route on a fixed 14.x in doubt."""
    seen = model.cache.setdefault("jsnext_middleware_only", {})
    key = (route.file, route.line, route.path, tuple(route.methods))
    if version is None:
        route.meta.pop("middleware_only", None)
        seen.pop(key, None)
    else:
        route.meta["middleware_only"] = True
        seen[key] = version, plugin
    model.notes[:] = [n for n in model.notes if not n.endswith(_NOTE_TAIL)]
    if seen:
        good = [v for v, p in seen.values() if next_version.fixed(v) and not p]
        new = sum(map(next_version.unlisted, good))
        unlisted = f"{new} on a release from 17.0.0 with no known bypass as of {next_version.CHECKED}, " if new else ""
        found = "".join(f"; next {v}: {next_version.line_fix(v)}" if v else "; no installed next version could be read"
                        for v in sorted({v for v, _ in seen.values()}) if not next_version.fixed(v))
        found += "".join(f"; {_plugin_doubt(p)}" for p in sorted({p for _, p in seen.values() if p}))
        model.notes.append(f"{len(seen)} {'route is' if len(seen) == 1 else 'routes are'} covered only by Next.js "
                           f"middleware: {len(good) - new} on a fixed Next.js version, {unlisted}"
                           f"{len(seen) - len(good)} REVIEW (the installed version is affected or could not be read"
                           f"{found}){_NOTE_TAIL}")


def _plugin_doubt(plugin: str) -> str:
    return f"the config plugin {plugin} may turn on i18n (CVE-2026-44573, which has no fix in 14.x)"


def _installed_next(model, app_root: str) -> tuple[str | None, str]:
    cache = model.cache.setdefault("jsnext_versions", {})
    if app_root not in cache:
        cache[app_root] = next_version.installed(model.root, app_root)
    return cache[app_root]


def _shortfall(version: str | None, where: str) -> str:
    """Why the installed version does not keep a middleware-only route protected."""
    if not version:
        return f"no installed next version could be read ({where}); first fixed: {next_version.FIXED}"
    short = "is a pre-release or build" if "-" in version or "+" in version else "is not a fixed version"
    return f"next {version} ({where}) {short}; {next_version.line_fix(version)}"


def _resolve(model, route: Route, ctx) -> tuple[AuthState, str | None, str]:
    info = ctx.routes.get(id(route))
    if info is None:
        why = "route registration not found"
        return AuthState("unknown", why, [why], [route.file]), None, ""
    flags = []
    if route.meta.get("app_root_unverified"):
        flags.append("whether Next.js serves the file at this path could not be verified")
    if route.meta.get("prefix_unverified"):
        flags.append("the URL of the route could not be verified (base path, i18n or a rewrite)")
    handler = _handler(model, route, info)
    files = list(handler.files)
    reasons, unknown = list(handler.notes), list(handler.unknown)
    covering = ""
    if info.kind == "action":
        reasons.append("a server action is a route of its own: it is posted to whichever page uses it, so "
                       "middleware and the check of a page or layout do not count for it")
    else:
        mw = _middleware(model, ctx, info.app_root)
        files += mw.files
        coverage = _coverage(model, ctx, route, info, mw) if mw.files else "no"
        if mw.files and (mw.state != "none" or mw.why):
            reasons.append(mw.why + {"yes": "", "no": " (it does not cover this route)",
                                     "maybe": " (whether it covers this route cannot be told)"}[coverage])
        if flags and mw.files:
            reasons.append("middleware is not counted while the path of the route is in doubt")
        elif mw.state == "protects" and coverage == "yes":
            covering = mw.why
        elif mw.state != "none" and coverage != "no":
            unknown.append(mw.why if mw.state == "unknown" else
                           f"whether the matcher of {mw.files[0]} covers {route.path} cannot be told")
    for layout in _layouts(model, route.file):
        reasons.append(f"{layout} reads the session, but a layout check does not protect a route")
        files.append(layout)
    reasons = list(dict.fromkeys(reasons + unknown + flags))
    files = list(dict.fromkeys(files))
    if handler.protected or covering:
        source = handler.protected or covering
        installed, plugin = None, ""
        if not handler.protected:  # only middleware: a visitor can skip it on an affected version
            version, where = _installed_next(model, info.app_root)
            installed = version or ""
            if not next_version.fixed(installed):
                why = ("only Next.js middleware protects this route and CVE-2025-29927 and later middleware "
                       f"bypasses can skip it: {_shortfall(version, where)}. {_ADVISED}")
                return AuthState("unknown", why, list(dict.fromkeys([why] + reasons)), files), installed, ""
            if version.startswith("14."):
                plugin = ctx.apps[info.app_root].plugin
            if plugin:
                why = f"only Next.js middleware protects this route and {_plugin_doubt(plugin)}"
                return AuthState("unknown", why, list(dict.fromkeys([why] + reasons)), files), installed, plugin
        return AuthState("protected", source, list(dict.fromkeys([source] + reasons)), files), installed, plugin
    if unknown or flags or route.meta.get("handler_unresolved"):
        why = (unknown + flags + ["the handler could not be read"])[0]
        return AuthState("unknown", why, reasons or [why], files), None, ""
    return AuthState("unprotected", "no authentication was found", reasons, files), None, ""


def resolve(model, route: Route, ctx) -> AuthState:
    """Resolve `route`'s auth state and record it on the route."""
    if route.meta.get("page"):
        route.meta["auth_severity"] = "low"
    try:
        with proving(model):
            state, installed, plugin = _resolve(model, route, ctx)
    except RecursionError:  # evaluating deeply nested code: no verdict, and the other routes go on
        why = too_deep(model, route.file, route.line)
        state, installed, plugin = AuthState("unknown", why, [why], [route.file]), None, ""
    if state.state == "unprotected" and route.meta.get("static_page"):
        route.explicit_access = "PermitAll"  # the page shows the same to everybody: nothing to protect
    _count(model, route, installed, plugin)
    return record(route, state, [state.source] if state.state == "protected" else [])
