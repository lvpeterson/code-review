"""Next.js route discovery on the JS IR: the routes are files and exports, not registration calls.

App Router `route.*` files, Pages API files, pages of both routers and server actions (`'use server'`)
are listed. What cannot be read gives a flag on the route (`handler_unresolved`, `prefix_unverified`,
`app_root_unverified`) or one scan note with a count and a `file:line`; nothing is dropped silently.
This lists routes only: it says nothing about authentication.
"""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass

from checks.jsengine import exportwrites, guards
from checks.jsengine.bindings import export_names, resolve_function, resolve_value
from checks.jsengine.common import is_test_file, read_lines, request_fields, unrun
from checks.jsengine.exprs import chain, is_name, is_null, is_undefined, nodes, pattern_names, prop_of
from checks.jsengine.handlers import Handler, resolve_handler
from checks.jsengine.ir import FunctionIR
from checks.jsengine.options import walk_parents
from checks.jsengine.project import EXCLUDED_DIRS, SOURCE_EXTS
from core.models import Route
from core.paths import join_path_segments

_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
_ANY_METHOD = _METHODS[:5]
_DEFAULT_EXTS = ["tsx", "ts", "jsx", "js"]
_CONFIG = re.compile(r"^next\.config\.(js|mjs|cjs|ts|mts|cts)$")
_CONFIG_KEYS = ("basePath", "pageExtensions", "rewrites", "i18n")
_PAGE_SPECIALS = {"_app", "_document", "_error", "_middleware", "404", "500"}
_METADATA = re.compile(r"^(sitemap|robots|manifest|(icon|apple-icon|opengraph-image|twitter-image)\d*)$")
_INTERCEPT = re.compile(r"^(\(\.{1,3}\))+")
_GROUP = re.compile(r"^\(.*\)$")
_CATCH_ALL = re.compile(r"^\[\[\.\.\.([^\]]+)\]\]$|^\[\.\.\.([^\]]+)\]$")
_DYNAMIC = re.compile(r"^\[([^\]]+)\]$")
_DIRECTIVE_LINE = re.compile(r"""(?:^|\{)\s*(['"])use server\1\s*(?:;|\}|//|/\*|$)""")
_MAX_DEPTH = 10

# (note key) -> text after the count; one note per key and scan
_NOTES = {
    "methods": "route files with HTTP methods that could not all be read, so some routes may not be listed",
    "actions": "'use server' files with exports that could not all be read, so some server actions may not be listed",
    "no_default": "page or pages/api files have no default export that can be read, so they are not listed",
    "unread": "files under app/ or pages/ were not read (generated-folder name, minified, too large or "
              "unreadable), so their routes are not listed",
    "deep": "files in a Next.js app are nested too deeply to read in full; server actions in them may not be listed",
    "directive": "places with a 'use server' line gave no server action",
    "outside": "files that look like pages lie outside every Next.js app and are not listed",
    "metadata": "Next.js metadata files (sitemap, robots, icons) are served but not listed",
    "not_source": "Next.js apps name files in pageExtensions that the scan does not read (such as .mdx); "
                  "those pages are not listed",
    "extensions": "Next.js apps have a pageExtensions value that is not a literal list; which files are routes "
                  "is not certain and compound names may be missed",
    "rewrites": "Next.js apps have rewrites that are not followed",
}
_TEST_NOTE = "Next.js routes in test files are not listed"


@dataclass
class NextRoute:
    kind: str                          # "app_route" | "pages_api" | "page" | "action"
    app_root: str                      # rel dir of the Next app ("" for the target root)
    handler: Handler | None
    expr: tuple[str, dict, FunctionIR] | None   # (file, exported expression, its function), when there is one


@dataclass
class NextContext:
    routes: dict[int, NextRoute]       # id(Route) -> NextRoute
    roots: list[str]


@dataclass
class _Config:
    base: str = ""
    base_unverified: bool = False
    extensions: tuple = tuple(_DEFAULT_EXTS)
    extensions_dynamic: bool = False   # pageExtensions is written, but not as a literal list
    extensions_doubt: bool = False     # the config could not be read in full
    i18n: bool = False
    rewrites: tuple = ()               # destinations of the literal rewrites


class _Notes:
    def __init__(self):
        self.found: dict[str, set] = {}

    def add(self, key: str, rel: str, line: int = 1) -> None:
        self.found.setdefault(key, set()).add((rel, line))

    def write(self, model) -> None:
        for key, text in _NOTES.items():
            at = sorted(self.found.get(key, ()))
            if at:
                note = f"{len(at)} {text} (for example {at[0][0]}:{at[0][1]})"
                if note not in model.notes:
                    model.notes.append(note)


def _within(rel: str, root: str) -> bool:
    return root == "" or rel.startswith(root + "/")


def _root_of(rel: str, roots) -> str | None:
    return max((r for r in roots if _within(rel, r)), key=len, default=None)


def _stem(name: str, extensions) -> str | None:
    """The file name without its page extension; None when it has none of them."""
    for ext in sorted(extensions, key=len, reverse=True):
        if name.endswith("." + ext) and len(name) > len(ext) + 1:
            return name[:-len(ext) - 1]
    return None


def _names(model, rel: str) -> set[str]:
    """The export names of `rel`, with those of CommonJS writes below the top level (`if (x) exports.GET = ..`)."""
    out = export_names(model, rel)
    for fn in model.ir[rel].functions:
        for n in nodes(fn.body):
            if n.get("k") not in ("assign", "assignx"):
                continue
            base, props = chain(n.get("target"))
            if is_name(base, "module") and props[:1] == ("exports",):
                props = props[1:]
            elif not is_name(base, "exports"):
                continue
            if len(props) == 1 and props[0]:
                out.add(props[0])
    return out


# -- next.config ----------------------------------------------------------------

def _returns(f: FunctionIR) -> list[dict]:
    return [n["e"] for n in nodes(f.body) if n.get("k") == "return" and n.get("e")]


class _ConfigReader:
    """The object literals a config expression may stand for. `complete` turns False when some part of
    it cannot be read, `branched` True when there is more than one way it can come out."""

    def __init__(self, model):
        self.model = model
        self.objects: list = []  # (obj expr, file, function)
        self.complete = True
        self.branched = False
        self.seen: set = set()

    def read(self, e, rel, fn, depth=0) -> None:
        while isinstance(e, dict) and e.get("k") == "await":
            e = e.get("e")
        if not isinstance(e, dict) or depth > _MAX_DEPTH:
            self.complete = False
            return
        if (id(e), rel) in self.seen:
            return
        self.seen.add((id(e), rel))
        k = e.get("k")
        if k == "obj":
            self.objects.append((e, rel, fn))
            for pr in e.get("props") or []:
                if pr.get("spread"):
                    self.read(pr.get("value"), rel, fn, depth + 1)
        elif k == "func":
            f = self.model.ir[rel].function(e.get("ref"))
            self._function(rel, f, depth)
        elif k == "cond":
            self.branched = True
            self.read(e.get("then"), rel, fn, depth + 1)
            self.read(e.get("else"), rel, fn, depth + 1)
        elif k == "bin" and e.get("op") in ("||", "??", "&&"):
            self.branched = True
            self.read(e.get("l"), rel, fn, depth + 1)
            self.read(e.get("r"), rel, fn, depth + 1)
        elif k in ("name", "member"):
            self._follow(e, rel, fn, depth)
        elif k == "call":
            self._call(e, rel, fn, depth)
        else:
            self.complete = False

    def _follow(self, e, rel, fn, depth) -> None:
        r = resolve_value(self.model, rel, e, fn, deep=True)
        if r is not None and r[0] is not e and r[0].get("k") not in ("name", "member"):
            self.read(r[0], r[1], r[2], depth + 1)
            return
        found = resolve_function(self.model, rel, e, fn)
        if found:
            self._function(found[0], found[1], depth)
        else:
            self.complete = False

    def _function(self, rel, f, depth) -> None:
        returns = _returns(f) if f else []
        if not returns:
            self.complete = False
            return
        if len(returns) > 1:
            self.branched = True
        for r in returns:
            self.read(r, rel, f, depth + 1)

    def _call(self, e, rel, fn, depth) -> None:
        callee, args = e.get("callee") or {}, e.get("args") or []
        if is_name(callee, "require"):
            r = resolve_value(self.model, rel, e, fn, deep=True)
            if r is not None and r[0] is not e:
                self.read(r[0], r[1], r[2], depth + 1)
            else:
                self.complete = False
            return
        if is_name(callee.get("obj"), "Object") and prop_of(callee) == "assign":
            for a in args:
                self.read(a, rel, fn, depth + 1)
            return
        own = resolve_function(self.model, rel, callee, fn)
        if own:
            self._function(own[0], own[1], depth)
            if args:
                self.read(args[0], rel, fn, depth + 1)
            return
        # a library's wrapper: the config is its first argument (`withPlugins([..], config)`: the second)
        if args and args[0].get("k") == "arr":
            args = args[1:]
        if args:
            self.read(args[0], rel, fn, depth + 1)
        else:
            self.complete = False


def _literal_str(model, v, rel, fn) -> str | None:
    if v.get("k") == "name":
        r = resolve_value(model, rel, v, fn, deep=True)
        if r is None:
            return None
        v = r[0]
    if v.get("k") == "str":
        return v.get("v", "")
    if v.get("k") == "tpl" and not v.get("tag") and all(isinstance(p, str) for p in v.get("parts") or []):
        return "".join(v.get("parts") or [])
    return None


def _later_writes(model, rel: str, reader: _ConfigReader, values: dict) -> None:
    """What the config file does to an object after it is made."""
    f = model.ir[rel]
    top = f.function(f.top)
    plain = {id(s) for s in (top.body if top else [])}  # statements that always run
    made = {id(obj) for obj, _, _ in reader.objects}
    for fn in f.functions:
        for n in nodes(fn.body):
            k = n.get("k")
            if k == "expr" and (n.get("e") or {}).get("k") == "call":  # a call for its effect
                call = n["e"]
                for i, a in enumerate(call.get("args") or []):
                    r = resolve_value(model, rel, a, fn) if a.get("k") == "name" else None
                    assigned = i == 0 and a.get("k") == "name" and prop_of(call.get("callee") or {}) == "assign"
                    if assigned or r is not None and id(r[0]) in made:
                        reader.complete = False
            if k not in ("assign", "assignx"):
                continue
            target = n.get("target") or {}
            base = chain(target)[0]
            if target.get("k") != "member" or is_name(base, "process"):
                continue
            key = prop_of(target)
            if key in _CONFIG_KEYS:
                values.setdefault(key, []).append((n.get("value") or {}, rel, fn))
                if id(n) not in plain:
                    reader.branched = True
            elif key is None:
                reader.complete = False


def _config_values(model, files: list[str]):
    """({key: [(value, file, function)]}, complete, branched) of the config files of one app."""
    reader = _ConfigReader(model)
    values: dict[str, list] = {}
    for rel in files:
        f = model.ir.get(rel)
        if f is None or f.too_deep:
            reader.complete = False
            continue
        exported = _exported(model, rel, "default", set())
        if not exported:
            reader.complete = False
        if len(exported) > 1:
            reader.branched = True
        for erel, expr, efn, _ in exported:
            reader.read(expr, erel, efn) if expr is not None else setattr(reader, "complete", False)
        _later_writes(model, rel, reader, values)
    for obj, rel, fn in reader.objects:
        for pr in obj.get("props") or []:
            if pr.get("spread"):
                continue
            key, computed = pr.get("key"), pr.get("computed")
            if computed is not None:
                key = computed.get("v") if computed.get("k") == "str" else None
                if key is None:
                    reader.complete = False
            if key in _CONFIG_KEYS:
                values.setdefault(key, []).append((pr.get("value") or {}, rel, fn))
    return values, reader.complete, reader.branched


def _rewrite_destinations(model, value, rel, fn) -> list[str] | None:
    """The destinations of a literal `rewrites`; None when it is not simple."""
    if value.get("k") == "func":
        f = model.ir[rel].function(value.get("ref"))
        todo = _returns(f) if f else []
        if not todo:
            return None
    else:
        todo = [value]
    out = []
    while todo:
        e = todo.pop()
        while e.get("k") == "await":
            e = e.get("e") or {}
        if e.get("k") == "arr":
            for item in e.get("items") or []:
                props = {p.get("key"): p.get("value") for p in item.get("props") or []}
                dest = props.get("destination") or {}
                if item.get("k") != "obj" or dest.get("k") != "str" or any(p.get("spread") for p in item["props"]):
                    return None
                out.append(dest.get("v", ""))
        elif e.get("k") == "obj" and e.get("props") and all(
                p.get("key") in ("beforeFiles", "afterFiles", "fallback") for p in e["props"]):
            todo += [p.get("value") or {} for p in e["props"]]
        else:
            return None
    return out


def _read_config(model, files: list[str], notes: _Notes) -> _Config:
    cfg = _Config()
    if not files:
        return cfg
    values, complete, branched = _config_values(model, files)
    cfg.extensions_doubt = not complete

    found, dynamic = set(), False
    for v, rel, fn in values.get("basePath", []):
        if v.get("k") in ("bool", "null") or is_undefined(v):
            continue  # `basePath: false` turns it off for one rewrite
        text = _literal_str(model, v, rel, fn)
        if text is None:
            dynamic = True
        elif text.strip("/"):
            found.add(text)
    if len(found) == 1 and not dynamic:
        cfg.base = next(iter(found))
    cfg.base_unverified = dynamic or len(found) > 1 or not complete or (branched and bool(found))

    listed: list[str] = []
    for v, rel, fn in values.get("pageExtensions", []):
        if v.get("k") == "name":
            r = resolve_value(model, rel, v, fn, deep=True)
            v, rel, fn = r if r else (v, rel, fn)
        items = v.get("items") or [] if v.get("k") == "arr" else []
        texts = [_literal_str(model, i, rel, fn) for i in items]
        if not items or None in texts:
            cfg.extensions_dynamic = True
        listed += [t.lstrip(".") for t in texts if t]
    if values.get("pageExtensions"):
        if branched:
            cfg.extensions_dynamic = True
        if cfg.extensions_dynamic:
            listed += _DEFAULT_EXTS
        cfg.extensions = tuple(dict.fromkeys(listed)) or tuple(_DEFAULT_EXTS)
        if cfg.extensions_dynamic:
            notes.add("extensions", files[0])
        unread = [e for e in cfg.extensions if "." + e.rsplit(".", 1)[-1] not in SOURCE_EXTS]
        if unread:
            notes.add("not_source", files[0])

    cfg.i18n = any(not (is_null(v) or is_undefined(v)) for v, _, _ in values.get("i18n", []))

    destinations: list[str] = []
    for v, rel, fn in values.get("rewrites", []):
        d = _rewrite_destinations(model, v, rel, fn)
        if d is None:
            notes.add("rewrites", rel, v.get("line", 1) or 1)
        else:
            destinations += d
    cfg.rewrites = tuple(destinations)
    return cfg


def _rewritten_to(destination: str, path: str, catch_all: bool) -> bool:
    """May the rewrite destination name the route `path`?"""
    if not destination.startswith("/"):
        return False  # another site
    want = [s for s in re.split(r"[?#]", destination)[0].split("/") if s]
    have = [s for s in path.split("/") if s]
    for i, w in enumerate(want):
        if w.startswith(":") and w.endswith("*"):
            return True
        if w.startswith(":") and w.endswith("+"):
            return i < len(have)
        if i >= len(have):
            return False
        if catch_all and i == len(have) - 1:
            return True
        if ":" not in w and w != have[i] and not have[i].startswith(":"):
            return False
    return len(want) == len(have)


# -- exports --------------------------------------------------------------------

def _cjs_values(model, rel: str, name: str) -> list:
    """(expr, function, line) of every write of `module.exports` / `exports` that gives `name`."""
    out = []
    for fn in model.ir[rel].functions:
        for n in nodes(fn.body):
            if n.get("k") not in ("assign", "assignx"):
                continue
            base, props = chain(n.get("target"))
            value, line = n.get("value") or {}, n.get("line", 1)
            if is_name(base, "module") and props[:1] == ("exports",):
                props = props[1:]
            elif not is_name(base, "exports"):
                continue
            if props == (name,):
                out.append((value, fn, line))
            elif props == ():
                if name == "default":
                    out.append((value, fn, line))
                elif value.get("k") == "obj":
                    out += [(pr.get("value") or {}, fn, pr.get("value", {}).get("line", line))
                            for pr in value.get("props") or []
                            if not pr.get("spread") and pr.get("key") == name]
    return out


def _exported(model, rel: str, name: str, seen: set):
    """[(file, expression or None, function, line)] for the export `name` of `rel`; the line is in
    `rel`. More than one entry means more than one definition."""
    if (rel, name) in seen:
        return []
    seen.add((rel, name))
    f = model.ir[rel]
    top = f.function(f.top)
    out = []
    for imp in f.imports:
        for n in imp.names:
            if n.get("local") is None and n.get("exported") == name:
                inner = None
                if imp.resolved in model.ir and n.get("imported") != "*":
                    inner = _exported(model, imp.resolved, n["imported"], seen)
                out += [(a, b, c, imp.line) for a, b, c, _ in inner] if inner else [(rel, None, top, imp.line)]
    if out:
        return out
    cjs = _cjs_values(model, rel, name)
    if cjs:
        return [(rel, value, fn, line) for value, fn, line in cjs]
    records = [x for x in f.exports if x.name == name]
    for ex in records:
        if ex.value is not None:
            out.append((rel, ex.value, top, ex.line))
        elif ex.sym:  # `export default h`: the declaration may be in the file `h` comes from
            home, _, ident = ex.sym.partition("#")
            ident = ident.split("@")[0]
            home = home if home in model.ir else rel
            if home != rel and ident == "default":
                out += [(a, b, c, ex.line) for a, b, c, _ in _exported(model, home, "default", seen)]
            else:
                target = model.ir[home]
                out.append((home, {"k": "name", "line": ex.line, "id": ident, "sym": ex.sym},
                            target.function(target.top), ex.line))
    if records and not out:  # tree-sitter: no symbol for `export default x`, the statement names `x`
        out = [(rel, st["e"], top, ex.line) for ex in records for st in (top.body if top else [])
               if st.get("k") == "expr" and st.get("line") == ex.line and is_name(st.get("e"))]
    if records:
        return out or [(rel, None, top, records[0].line)]
    if name != "default":
        for imp in f.imports:
            if imp.resolved in model.ir and any(
                    n.get("local") is None and n.get("exported") == "*" for n in imp.names) \
                    and name in export_names(model, imp.resolved):
                out += [(a, b, c, imp.line) for a, b, c, _ in _exported(model, imp.resolved, name, seen)]
    return out


def _resolve_export(model, rel: str, name: str):
    """(line in `rel`, handler or None, (file, expression, function) or None) of the export `name`."""
    found = _exported(model, rel, name, set())
    if not found:
        return 1, None, None
    line = found[0][3]
    if len(found) != 1 or found[0][1] is None:
        return line, None, None
    file, expr, fn, _ = found[0]
    if exportwrites.rewritten(model, rel, name):
        return line, None, (file, expr, fn)
    return line, resolve_handler(model, file, expr, fn), (file, expr, fn)


def _unreadable_export(model, rel: str, seen=None) -> int | None:
    """The line of the first export of `rel` whose names cannot be listed; None when all can."""
    seen = set() if seen is None else seen
    if rel in seen:
        return None
    seen.add(rel)
    f = model.ir[rel]
    for imp in f.imports:
        if any(n.get("local") is None and n.get("exported") == "*" for n in imp.names):
            if imp.resolved not in model.ir or _unreadable_export(model, imp.resolved, seen) is not None:
                return imp.line
    for fn in f.functions:
        for n, parent, _ in walk_parents(fn.body):
            k = n.get("k")
            if k in ("assign", "assignx"):
                target = n.get("target") or {}
                base, props = chain(target)
                value = n.get("value") or {}
                whole = is_name(base, "module") and props == ("exports",)
                if whole and not (value.get("k") == "obj" and all(
                        not p.get("spread") and p.get("computed") is None for p in value.get("props") or [])):
                    return n.get("line", 1)
                if (is_name(base, "exports") and props[:1] == (None,)) \
                        or (is_name(base, "module") and props[:2] == ("exports", None)):
                    return n.get("line", 1)
            elif k == "call" and any(is_name(a, "exports") or chain(a)[1] == ("exports",)
                                     and is_name(chain(a)[0], "module") for a in n.get("args") or []):
                return n.get("line", 1)
    return None


# -- directives -------------------------------------------------------------------

def _directive(model, rel: str, body: list, text: str) -> int | None:
    """The line of the directive `text` among the leading string statements of `body`. A template
    literal is not one."""
    lines = read_lines(model, rel)
    for s in body:
        e = s.get("e") or {}
        if s.get("k") != "expr" or e.get("k") != "str":
            return None
        line = e.get("line", 0)
        if e.get("v") == text and 0 < line <= len(lines) and \
                (f"'{text}'" in lines[line - 1] or f'"{text}"' in lines[line - 1]):
            return line
    return None


def _file_directive(model, rel: str, text: str) -> int | None:
    f = model.ir[rel]
    top = f.function(f.top)
    line = _directive(model, rel, top.body if top else [], text)
    if line is None or any(i.line < line for i in f.imports):
        return None
    return line


# -- handlers ---------------------------------------------------------------------

def _methods(model, file: str, fn: FunctionIR) -> list[str]:
    """The methods `fn` compares `req.method` with; every one when there is no comparison, or when
    `req.method` is also used in a way that does not tell which methods are handled."""
    req = fn.params[0].name if fn.params else None
    if not req:
        return list(_ANY_METHOD)
    f = model.ir[file]
    scopes, found, other = [fn], set(), False
    while scopes:
        g = scopes.pop()
        for n, parent, grand in walk_parents(g.body):
            if n.get("k") == "func":
                inner = f.function(n.get("ref"))
                if inner:
                    scopes.append(inner)
            if n.get("k") == "var" and is_name(n.get("init"), req) and any(
                    "method" in path for _, path, _ in pattern_names(n.get("pattern"))):
                other = True
            if n.get("k") != "member" or prop_of(n) != "method" or not is_name(n.get("obj"), req):
                continue
            p = parent if isinstance(parent, dict) else {}
            if p.get("k") == "bin" and p.get("op") in ("===", "=="):
                against = p.get("r") if p.get("l") is n else p.get("l")
                if (against or {}).get("k") == "str":
                    found.add(against["v"].upper())
                else:
                    other = True
            elif p.get("k") == "switch" and p.get("e") is n:
                tests = [c.get("test") for c in p.get("cases") or [] if c.get("test") is not None]
                if all(t.get("k") == "str" for t in tests):
                    found.update(t["v"].upper() for t in tests)
                else:
                    other = True
            elif p.get("k") == "tpl" or p.get("k") == "bin" and p.get("op") == "+" or "k" not in p:
                continue  # part of a message
            else:
                other = True
    methods = [m for m in _METHODS if m in found]
    return methods if methods and not other else list(_ANY_METHOD)


def _sets_initial_props(model, rel: str) -> bool:
    return any(n.get("k") in ("assign", "assignx") and prop_of(n.get("target")) == "getInitialProps"
               for fn in model.ir[rel].functions for n in nodes(fn.body))


def _harmless(model, handler: Handler | None) -> bool:
    # a wrapper may fetch or write whatever the component it wraps does
    return handler is not None and not handler.wrappers \
        and guards.only_harmless(model, handler.file, handler.fn, request=frozenset())


def _param_names(fn: FunctionIR) -> list[str]:
    out = []
    for p in fn.params:
        if p.name:
            out.append(p.name)
        else:
            out += [n["id"] for n, _, _ in pattern_names(p.pattern)]
    return out


# -- paths --------------------------------------------------------------------------

def _url(segments: list[str], app_router: bool):
    """(url parts, catch-all, intercepted, private) for the folders and file stem of a route."""
    parts, catch_all, intercepted = [], False, False
    for s in segments:
        if app_router:
            if s.startswith("_"):
                return [], False, False, True
            marker = _INTERCEPT.match(s)
            if marker:
                intercepted, s = True, s[marker.end():]
            elif _GROUP.match(s) or s.startswith("@"):
                continue
            if s.lower().startswith("%5f"):
                s = "_" + s[3:]
        hit = _CATCH_ALL.match(s)
        if hit:
            catch_all, s = True, ":" + (hit.group(1) or hit.group(2))
        else:
            s = _DYNAMIC.sub(r":\1", s)
        parts.append(s)
    return parts, catch_all, intercepted, False


class _Discovery:
    def __init__(self, model):
        self.model = model
        self.notes = _Notes()
        self.routes: list[Route] = []
        self.context: dict[int, NextRoute] = {}
        self.skipped = 0
        self.counting = False  # in test files: what would be a route elsewhere is counted
        self.handled: set = set()  # (file, fid) listed as a server action
        self.directives: set = set()  # (file, line) of the 'use server' lines accounted for

        next_roots = {p.rel for p in model.packages if "next" in p.deps}
        self.configs: dict[str, list[str]] = {}
        for rel in model.files + model.excluded_files:
            if _CONFIG.match(posixpath.basename(rel)) and not is_test_file(rel) \
                    and not EXCLUDED_DIRS & set(rel.split("/")[:-1]):
                self.configs.setdefault(posixpath.dirname(rel), []).append(rel)
        next_roots |= set(self.configs)
        self.evidence = bool(next_roots)
        self.roots = sorted(next_roots) or [""]
        self.config = {r: _read_config(model, self.configs.get(r, []), self.notes) for r in self.roots}
        self.direct = set()  # (root, "app" | "pages") present without `src/`
        for rel in model.files + model.excluded_files:
            root = _root_of(rel, self.roots)
            if root is not None:
                head = rel[len(root) + 1 if root else 0:].split("/")
                if len(head) > 1:
                    self.direct.add((root, head[0]))

    def place(self, rel: str):
        """(app root or None, "app" | "pages" | None, the path below it, canonical and unambiguous)."""
        root = _root_of(rel, self.roots)
        if root is None:
            return None, None, [], False
        below = rel[len(root) + 1 if root else 0:].split("/")
        src = below[0] == "src"
        below = below[1:] if src else below
        if len(below) < 2 or below[0] not in ("app", "pages"):
            return root, None, [], False
        doubled = src and ((root, "app") in self.direct or (root, "pages") in self.direct)
        return root, below[0], below[1:], not doubled

    def locate(self, rel: str, config: _Config):
        """(kind, url segments, verified) when the file is a route by its place and name, else None."""
        root, top, below, sure = self.place(rel)
        parts = rel.split("/")
        extensions = config.extensions if top else _DEFAULT_EXTS
        name = parts[-1]
        stem = _stem(name, extensions)
        if (config.extensions_doubt or config.extensions_dynamic) and top == "app":
            loose = _stem(name, _DEFAULT_EXTS)
            if loose and "." in loose and loose.split(".")[0] in ("route", "page"):
                stem, sure = loose.split(".")[0], False
        if stem is None:
            return None
        if config.extensions_dynamic or config.extensions_doubt and "." in stem:
            sure = False
        if top == "app":
            return ("app_route" if stem == "route" else "page", below[:-1], sure) \
                if stem in ("route", "page") else None
        if top == "pages":
            dirs = below[:-1]
            url = dirs if stem == "index" else [*dirs, stem]
            if below[0] == "api" and len(below) > 1:
                return "pages_api", url, sure
            if not dirs and stem in _PAGE_SPECIALS:
                return None
            return "page", url, sure
        dirs = parts[:-1]
        if stem == "route" and "app" in dirs:
            at = next((i for i, p in enumerate(dirs) if p == "app" and i and dirs[i - 1] == "src"), dirs.index("app"))
            return "app_route", dirs[at + 1:], False
        for i in range(len(dirs)):
            if dirs[i] == "pages" and (parts[i + 1:i + 2] == ["api"]):
                url = dirs[i + 1:] + ([] if stem == "index" else [stem])
                return "pages_api", url, False
        looks = stem == "page" and "app" in dirs or "pages" in dirs
        if looks and self.evidence:
            self.notes.add("outside", rel)
        return None

    def add(self, rel, kind, app_root, path, methods, name, line, handler, expr, meta, extra=None):
        source = handler.file if handler else None
        start = handler.fn.line if handler else None
        end = (handler.fn.end_line or start) if handler else None
        if extra is None:
            extra = request_fields(self.model, source, handler.fn) if handler else []
        full = {"framework": "nextjs", "kind": kind, "api_surface": kind != "page",
                "handler_fid": handler.fn.id if handler else None}
        full.update({k: v for k, v in meta.items() if v})
        if not handler:
            full["handler_unresolved"] = True
        lines = read_lines(self.model, rel)
        route = Route(
            path=path, methods=methods, handler_name=name, file=rel, line=line,
            raw_snippet=lines[line - 1].strip()[:120] if 0 < line <= len(lines) else "",
            source_file=source, source_start_line=start, source_end_line=end, extra_param_names=extra, meta=full,
        )
        self.routes.append(route)
        self.context[id(route)] = NextRoute(kind, app_root, handler, expr)

    def file_routes(self, rel: str) -> None:
        near = _root_of(rel, self.roots)
        config = self.config[near] if near is not None else _Config()
        top = self.place(rel)[1]
        if top == "app":
            stem = _stem(posixpath.basename(rel), config.extensions)
            if stem and _METADATA.match(stem):
                self.notes.add("metadata", rel)
        where = self.locate(rel, config)
        if where is None:
            return
        kind, segments, sure = where
        url, catch_all, intercepted, private = _url(segments, top == "app" or kind == "app_route")
        if private and not self.counting or intercepted and kind == "page":
            return
        if kind == "pages_api" and not sure and url[:1] != ["api"]:
            url = ["api", *url]
        path = join_path_segments(config.base, *url)
        meta = {"catch_all": catch_all, "app_root_unverified": not sure or intercepted,
                "prefix_unverified": config.base_unverified or config.i18n or any(
                    _rewritten_to(d, join_path_segments(*url), catch_all) for d in config.rewrites)}
        root = near or ""
        if kind == "app_route":
            self.app_route(rel, root, path, meta)
        elif kind == "pages_api":
            self.pages_api(rel, root, path, meta)
        else:
            self.page(rel, root, path, meta, top)

    def app_route(self, rel, root, path, meta) -> None:
        names = _names(self.model, rel)
        listed = [m for m in _METHODS if m in names]
        for method in listed:
            line, handler, expr = _resolve_export(self.model, rel, method)
            self.add(rel, "app_route", root, path, [method], method, line, handler, expr, meta)
        bad = _unreadable_export(self.model, rel)
        if bad is not None or not listed:
            self.notes.add("methods", rel, bad or 1)

    def pages_api(self, rel, root, path, meta) -> None:
        if "default" not in _names(self.model, rel) and not _cjs_values(self.model, rel, "default"):
            self.notes.add("no_default", rel)
            return
        line, handler, expr = _resolve_export(self.model, rel, "default")
        methods = _methods(self.model, handler.file, handler.fn) if handler else list(_ANY_METHOD)
        name = handler.fn.name if handler and handler.fn.name else "default"
        self.add(rel, "pages_api", root, path, methods, name, line, handler, expr, meta)

    def page(self, rel, root, path, meta, top) -> None:
        names = _names(self.model, rel)
        wanted = "getServerSideProps" if top == "pages" and "getServerSideProps" in names else "default"
        if wanted == "default" and "default" not in names and not _cjs_values(self.model, rel, "default"):
            self.notes.add("no_default", rel)
            return
        line, handler, expr = _resolve_export(self.model, rel, wanted)
        client = top == "app" and _file_directive(self.model, rel, "use client") is not None
        static = client
        if not static and _harmless(self.model, handler) and not _sets_initial_props(self.model, rel) \
                and not (handler.file != rel and _sets_initial_props(self.model, handler.file)):
            static = all(_harmless(self.model, _resolve_export(self.model, rel, other)[1])
                         for other in ("generateMetadata", "generateViewport") if other in names)
        name = handler.fn.name if wanted == "default" and handler and handler.fn.name else wanted
        self.add(rel, "page", root, path, ["GET"], name, line, handler, expr,
                 {**meta, "page": True, "static_page": static})

    # -- server actions -------------------------------------------------------------

    def action(self, rel, name, line, handler, expr) -> None:
        self.add(rel, "action", _root_of(rel, self.roots) or "", f"/@action/{name}", ["POST"], name, line, handler,
                 expr, {}, extra=_param_names(handler.fn) if handler else [])

    def exported_actions(self, rel: str) -> None:
        at = _file_directive(self.model, rel, "use server")
        if at is None:
            return
        self.directives.add((rel, at))
        for export in sorted(_names(self.model, rel)):
            line, handler, expr = _resolve_export(self.model, rel, export)
            name = export
            if export == "default":
                at = handler.fn.line if handler else line
                name = handler.fn.name if handler and handler.fn.name else f"inline-L{at}"
            if handler:
                self.handled.add((handler.file, handler.fn.id))
                body = _directive(self.model, handler.file, handler.fn.body, "use server")
                if body is not None:
                    self.directives.add((handler.file, body))
            self.action(rel, name, line, handler, expr)
        bad = _unreadable_export(self.model, rel)
        if bad is not None:
            self.notes.add("actions", rel, bad)

    def inline_actions(self, rel: str) -> None:
        f = self.model.ir[rel]
        attributes = None
        for fn in f.functions:
            at = _directive(self.model, rel, fn.body, "use server") if fn.id != f.top else None
            if at is None:
                continue
            self.directives.add((rel, at))
            if (rel, fn.id) in self.handled:
                continue
            if attributes is None:
                attributes = _jsx_attribute_functions(self.model, rel)
            name = fn.name if fn.name and fn.id not in attributes else f"inline-L{fn.line}"
            self.action(rel, name, fn.line, Handler(rel, fn, []), None)

    def run(self) -> None:
        model = self.model
        files = sorted(model.ir)
        test = {rel for rel in files if unrun(model, rel, is_test_file)}
        for passing in (self.file_routes, self.exported_actions, self.inline_actions):
            for rel in files:
                if rel not in test:
                    passing(rel)
        self.unread()
        # what test files would give is counted, not listed, and leaves no note
        routes, context, notes = self.routes, self.context, self.notes
        self.routes, self.context, self.notes = [], {}, _Notes()
        self.counting = True
        for passing in (self.file_routes, self.exported_actions, self.inline_actions):
            for rel in sorted(test):
                passing(rel)
        self.skipped = len(self.routes)
        self.routes, self.context, self.notes = routes, context, notes

    def unread(self) -> None:
        """One note each for what was not read, and for 'use server' lines that gave nothing."""
        model = self.model
        for rel in model.excluded_files + [r for r in model.files if r not in model.ir]:
            _, top, below, _ = self.place(rel)
            stem = posixpath.splitext(posixpath.basename(rel))[0]
            if (top == "pages" or top == "app" and stem.split(".")[0] in ("route", "page")) \
                    and not is_test_file(rel):
                self.notes.add("unread", rel)
        for rel, f in model.ir.items():
            if unrun(model, rel, is_test_file):
                continue
            if f.too_deep:
                self.notes.add("deep", rel)
            for i, text in enumerate(read_lines(model, rel), 1):
                if "use server" in text and _DIRECTIVE_LINE.search(text) and (rel, i) not in self.directives:
                    self.notes.add("directive", rel, i)


def _jsx_attribute_functions(model, rel: str) -> set[str]:
    """The functions written as the value of a JSX attribute."""
    out = set()
    for fn in model.ir[rel].functions:
        for n in nodes(fn.body):
            items = n.get("items") or [] if n.get("k") == "jsx" else []
            if len(items) > 1:
                out |= {p["value"].get("ref") for p in items[1].get("props") or []
                        if (p.get("value") or {}).get("k") == "func"}
    return out


def discover(model) -> tuple[list[Route], NextContext]:
    """(routes, what each one is) for the Next.js apps of the model."""
    found = _Discovery(model)
    found.run()
    found.notes.write(model)
    if found.skipped:
        model.notes[:] = [n for n in model.notes if not n.endswith(_TEST_NOTE)]
        model.notes.append(f"{found.skipped} {_TEST_NOTE}")
    return found.routes, NextContext(found.context, found.roots)
