"""Next.js route discovery on the JS IR: the routes are files and exports, not registration calls.

App Router `route.*` files, Pages API files, pages of both routers and server actions (`'use server'`)
are listed. What cannot be read gives a flag on the route (`handler_unresolved`, `prefix_unverified`,
`app_root_unverified`) or one scan note with a count and a `file:line`; nothing is dropped silently.
This lists routes only: it says nothing about authentication.
"""
from __future__ import annotations

import os
import posixpath
import re
from dataclasses import dataclass, field

from checks.jsengine import exportwrites, guards
from checks.jsengine.bindings import export_names, handed_on, origins, resolve_function, resolve_value
from checks.jsengine.common import is_test_file, read_lines, request_fields, unrun
from checks.jsengine.exprs import chain, is_name, is_null, is_undefined, nodes, pattern_names, prop_of
from checks.jsengine.handlers import Handler, resolve_handler
from checks.jsengine.ir import FunctionIR
from checks.jsengine.options import walk_parents
from checks.jsengine.project import EXCLUDED_DIRS, SOURCE_EXTS
from core.fsutil import is_link
from core.models import Route
from core.paths import join_path_segments

_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
_ANY_METHOD = _METHODS[:5]
_DEFAULT_EXTS = ["tsx", "ts", "jsx", "js"]
_CONFIG = re.compile(r"^next\.config\.(js|mjs|cjs|ts|mts|cts)$")
_SKIP_NORMALIZE = ("skipMiddlewareUrlNormalize", "skipProxyUrlNormalize")
_CONFIG_KEYS = ("basePath", "pageExtensions", "rewrites", "i18n", "experimental", *_SKIP_NORMALIZE)
_PAGE_SPECIALS = {"_app", "_document", "_error", "_middleware", "404", "500"}
_METADATA = re.compile(r"^(sitemap|robots|manifest|(icon|apple-icon|opengraph-image|twitter-image)\d*)$")
_INTERCEPT = re.compile(r"^(\(\.{1,3}\))+")
_GROUP = re.compile(r"^\(.*\)$")
_CATCH_ALL = re.compile(r"^\[\[\.\.\.([^\]]+)\]\]$|^\[\.\.\.([^\]]+)\]$")
_DYNAMIC = re.compile(r"^\[([^\]]+)\]$")
_STATIC_EXPORT = re.compile(r"""\boutput['"]?\s*(?::|=(?!=))[^,;}\n]*['"`]export['"`]""")
_DIRECTIVE_LINE = re.compile(r"""(?:^|\{)\s*(['"])use server\1\s*(?:;|\}|//|/\*|$)""")
_MAX_DEPTH = 10
# Config plugins known to leave `i18n` alone, read in their published source: {package: (how the wrapper
# that takes the config is reached, export)}. "call": `withX(options)(config)`; "npm": `withX(config, options)`.
_KEEPS_I18N = {
    "@next/bundle-analyzer": ("call", "default"),
    "@next/mdx": ("call", "default"),
    "next-pwa": ("call", "default"),
    "@ducanh2912/next-pwa": ("call", "default"),
    "next-intl/plugin": ("call", "default"),
    "@sentry/nextjs": ("npm", "withSentryConfig"),
}
# what may stand before a file's `'use server'`: space, comments, a shebang and other directives
_HEAD_DIRECTIVE = re.compile(
    r"""\A\ufeff?(?:\s|//[^\n]*(?![^\n])|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/|\#![^\n]*(?![^\n])"""
    r"""|(['"])use (?:strict|client)\1|;)*(['"])use server\2""")
_HEAD_BYTES = 65536
# the `res` methods that only write the response
_WRITERS = {"status", "send", "json", "end", "write", "writeHead", "setHeader", "getHeader", "removeHeader",
            "appendHeader", "redirect"}

# (note key) -> text after the count; one note per key and scan
_NOTES = {
    "methods": "route files with HTTP methods that could not all be read, so some routes may not be listed",
    "actions": "'use server' files with exports that could not all be read, so some server actions may not be listed",
    "no_default": "page or pages/api files have no default export that can be read, so they are not listed",
    "unread": "files under app/ or pages/ were not read (generated-folder name, minified, too large or "
              "unreadable), so their routes are not listed",
    "deep": "files in a Next.js app are nested too deeply to read in full; server actions in them may not be listed",
    "directive": "places with a 'use server' line gave no server action",
    "unread_actions": "'use server' files that were not read (generated-folder name, minified, too large or "
                      "unreadable), so their server actions are not listed",
    "page_exports": "page files with exports that could not all be read, so they are not marked static",
    "slot": "parallel route default files make calls that are not listed (a slot has no path of its own)",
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
    export: str | None = None          # the export of the route file that is the handler


@dataclass
class NextContext:
    routes: dict[int, NextRoute]       # id(Route) -> NextRoute
    roots: list[str]
    apps: dict = field(default_factory=dict)   # app root -> what its next.config says (`_Config`)


@dataclass
class _Config:
    base: str = ""
    base_unverified: bool = False
    extensions: tuple = tuple(_DEFAULT_EXTS)
    extensions_dynamic: bool = False   # pageExtensions is written, but not as a literal list
    extensions_doubt: bool = False     # the config could not be read in full
    i18n: bool = False
    rewrites: tuple = ()               # destinations of the literal rewrites
    rewrites_unread: bool = False      # there are rewrites that could not be read
    plugin: str = ""                   # a wrapper of the config that is not known to leave `i18n` alone
    static_export: bool = False        # `output: 'export'`: no server runs, so no middleware
    raw_data_urls: bool = False        # middleware may see `/_next/data/..` paths as they are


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


@dataclass
class _Exports:
    """The exports of one file by name, read once: a file of server actions has many."""
    names: set         # with CommonJS writes below the top level (`if (x) exports.GET = ..`)
    forwards: dict     # name -> [(Import, imported)] of `export .. from`
    stars: list        # the `export * from` Imports
    records: dict      # name -> [Export]
    cjs: dict          # name -> [(value, function, line)] of `module.exports` / `exports` writes
    statements: dict   # line -> the statements of the module body that are a bare name


def _exports_of(model, rel: str) -> _Exports:
    cache = model.cache.setdefault("jsnext_exports", {})
    if rel in cache:
        return cache[rel]
    f = model.ir[rel]
    out = cache[rel] = _Exports(set(export_names(model, rel)), {}, [], {}, {}, {})
    for imp in f.imports:
        for n in imp.names:
            if n.get("local") is None:
                if n.get("exported") == "*":
                    out.stars.append(imp)
                out.forwards.setdefault(n.get("exported"), []).append((imp, n.get("imported")))
    for ex in f.exports:
        out.records.setdefault(ex.name, []).append(ex)
    for fn in f.functions:
        for n in nodes(fn.body):
            if n.get("k") not in ("assign", "assignx"):
                continue
            base, props = chain(n.get("target"))
            value, line = n.get("value") or {}, n.get("line", 1)
            if is_name(base, "module") and props[:1] == ("exports",):
                props = props[1:]
            elif not is_name(base, "exports"):
                continue
            if len(props) == 1 and props[0]:
                out.names.add(props[0])
                out.cjs.setdefault(props[0], []).append((value, fn, line))
            elif props == ():
                out.cjs.setdefault("default", []).append((value, fn, line))
                if value.get("k") == "obj":
                    for pr in value.get("props") or []:
                        if not pr.get("spread") and pr.get("key") != "default":
                            out.cjs.setdefault(pr.get("key"), []).append(
                                (pr.get("value") or {}, fn, pr.get("value", {}).get("line", line)))
    top = f.function(f.top)
    for st in (top.body if top else []):
        if st.get("k") == "expr" and is_name(st.get("e")):
            out.statements.setdefault(st.get("line"), []).append(st)
    return out


# -- next.config ----------------------------------------------------------------

def _reassigned(model, rel: str, e) -> bool:
    """Is a name that `e` is reached through, or one it was taken from, given another value in the file?"""
    written, held = set(), {}
    for f in model.ir[rel].functions:
        for n in nodes(f.body):
            if n.get("k") in ("assign", "assignx"):
                written.update(name.get("sym") for name, _, _ in pattern_names(n.get("target")))
            elif n.get("k") == "var" and n.get("init"):
                held[n.get("sym")] = n["init"]
                held.update((name.get("sym"), n["init"]) for name, _, _ in pattern_names(n.get("pattern")))
    written.discard(None)
    while isinstance(e, dict):
        if e.get("k") == "name":
            if e.get("sym") in written:
                return True
            e = held.pop(e.get("sym"), None)
        else:
            e = e.get({"member": "obj", "call": "callee", "await": "e"}.get(e.get("k")))
    return False


def _unknown_plugin(model, rel: str, callee: dict, fn) -> str:
    """The name of the library wrapper `callee` unless it is known to leave `i18n` alone, else ""."""
    written = chain(callee)[0].get("id") or "a config wrapper"
    found = origins(model, rel, callee, fn)
    names = []
    for o in found:
        package, _, export = o.key[4:].rpartition("#")
        if not o.key.startswith("npm:"):
            names.append(written)
        elif len(found) > 1 or _KEEPS_I18N.get(package) != (o.kind, export) or _reassigned(model, rel, callee) \
                or guards._replaced(model, o.key, {export, "default"}, None):
            names.append(package)
    return " or ".join(dict.fromkeys(names)) if found else written


def _returns(f: FunctionIR) -> list[dict]:
    return [n["e"] for n in nodes(f.body) if n.get("k") == "return" and n.get("e")]


def _results(e) -> list:
    """The expressions `e` may come out as, through `await`, `?:`, `||`, `??` and `&&`."""
    out, todo = [], [e]  # a stack: a chain of alternatives may be longer than the recursion limit
    while todo:
        e = todo.pop()
        if not isinstance(e, dict):
            continue
        k = e.get("k")
        if k == "await":
            todo.append(e.get("e"))
        elif k == "cond":
            todo += [e.get("else"), e.get("then")]
        elif k == "bin" and e.get("op") in ("||", "??", "&&"):
            todo += [e.get("r"), e.get("l")]
        else:
            out.append(e)
    return out


def _wrapped_config(args: list):
    """The argument of a config wrapper that is the config (`withPlugins([..], config)`: the second)."""
    if args and args[0].get("k") == "arr":
        args = args[1:]
    return args[0] if args else None


def _only_wrapped(model, rel: str, sym: str | None, wrappers: list, returning: set) -> bool:
    """Is `sym` a variable of `rel` that is declared once with an object literal (or an already wrapped
    value) and used only as the config of a wrapper, or as what the file exports? A write to it, to a
    member of it, a second name for it or any other use may change what the wrapper gets."""
    f = model.ir[rel]
    if not sym or any(ex.sym == sym and ex.name != "default" for ex in f.exports):
        return False
    declared, used, allowed = [], [], set()
    name = sym.split("@")[0]  # `var c` written twice has one symbol a line
    for fn in f.functions:
        here = [n for n in nodes(fn.body) if n.get("k") == "var" and str(n.get("sym")).split("@")[0] == name]
        if any(n.get("sym") == sym for n in here):
            declared = here
        if fn.id == f.top:
            for st in fn.body:  # `export default c`
                if st.get("k") == "expr":
                    allowed.update(map(id, _results(st.get("e"))))
        for n in nodes(fn.body):
            k = n.get("k")
            if k == "name" and n.get("sym") == sym:
                used.append(n)
            elif k == "call" and (rel, n) in wrappers:
                # the export statement is lowered again, so the call is matched by what it says
                allowed.update(map(id, _results(_wrapped_config(n.get("args") or []))))
            elif k in ("assign", "assignx") and n.get("op") == "=":
                base, props = chain(n.get("target"))
                if is_name(base, "module") and props == ("exports",) or \
                        is_name(base, "exports") and props == ("default",):
                    allowed.update(map(id, _results(n.get("value"))))
            elif k == "return" and fn.id in returning:
                allowed.update(map(id, _results(n.get("e"))))
    if len(declared) != 1:
        return False
    init = declared[0].get("init") or {}
    while init.get("k") == "await":
        init = init.get("e") or {}
    literal = init.get("k") == "obj" or init.get("k") == "call" and not is_name(init.get("callee"), "require")
    return literal and all(id(n) in allowed for n in used)


class _ConfigReader:
    """The object literals a config expression may stand for. `complete` turns False when some part of
    it cannot be read, `branched` True when there is more than one way it can come out."""

    def __init__(self, model):
        self.model = model
        self.objects: list = []  # (obj expr, file, function)
        self.complete = True
        self.branched = False
        self.plugin = ""
        self.seen: set = set()
        self.calls: set = set()  # the calls that make the config: wrappers, factories, `require`
        self.wrappers: list = []  # (file, call) of the library wrappers of the config
        self.held: list = []      # (file, name) of the variables given to a call as the config
        self.returning: set = set()  # the ids of the functions whose returns are read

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
        self.returning.add(f.id)
        for r in returns:
            self.read(r, rel, f, depth + 1)

    def _call(self, e, rel, fn, depth) -> None:
        self.calls.add(id(e))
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
        self.held += [(rel, a) for a in _results(_wrapped_config(args)) if a.get("k") == "name"
                      and not is_undefined(a)]
        own = resolve_function(self.model, rel, callee, fn)
        if own:
            self._function(own[0], own[1], depth)
            if args:
                self.read(args[0], rel, fn, depth + 1)
            return
        # a library's wrapper: the config is its first argument (`withPlugins([..], config)`: the second)
        self.plugin = self.plugin or _unknown_plugin(self.model, rel, callee, fn)
        self.wrappers.append((rel, e))
        config = _wrapped_config(args)
        if config:
            self.read(config, rel, fn, depth + 1)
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


def _props(obj: dict):
    """(key or None, property) of the plain properties of an object literal."""
    for pr in obj.get("props") or []:
        if pr.get("spread"):
            continue
        key, computed = pr.get("key"), pr.get("computed")
        if computed is not None:
            key = computed.get("v") if computed.get("k") == "str" else None
        yield key, pr


def _config_parts(model, reader: _ConfigReader) -> dict:
    """{id of a value: "*" for a config object, the key for the value of one of its keys}."""
    out = {}
    for obj, rel, fn in reader.objects:
        for key, pr in _props(obj):
            if key in _CONFIG_KEYS:
                value = pr.get("value") or {}
                if value.get("k") == "name":
                    r = resolve_value(model, rel, value, fn, deep=True)
                    value = r[0] if r else value
                out[id(value)] = key
    out.update((id(obj), "*") for obj, _, _ in reader.objects)
    return out


def _part_of_config(model, rel: str, e: dict, fn, parts: dict, unpacked: dict, depth=0) -> str | None:
    """What of the config the name or member `e` stands for: "*" the object, a key, or None."""
    base, props = chain(e)
    if is_name(base, "module") and props[:1] == ("exports",):
        held, props = "*", props[1:]
    elif is_name(base, "exports"):
        held = "*"
    elif is_name(base) and base.get("sym") in unpacked:
        held = unpacked[base["sym"]]
    elif is_name(base) and depth <= _MAX_DEPTH:
        r = resolve_value(model, rel, base, fn, deep=True) or resolve_value(model, rel, base, fn)
        if r is None:
            return None
        held = parts.get(id(r[0]))
        if held is None and r[0].get("k") == "member":  # `const exts = c.pageExtensions`
            held = _part_of_config(model, r[1], r[0], r[2], parts, unpacked, depth + 1)
    else:
        return None
    if held != "*" or not props:
        return held
    return props[0] if props[0] in _CONFIG_KEYS else None


def _unpacked(model, rel: str, parts: dict) -> dict:
    """{sym: key} of the names that take a key out of the config (`const { pageExtensions } = c`)."""
    out: dict = {}
    for fn in model.ir[rel].functions:
        for n in nodes(fn.body):
            if n.get("k") == "var" and n.get("pattern") and n.get("init") \
                    and _part_of_config(model, rel, n["init"], fn, parts, out) == "*":
                out.update((name.get("sym"), path[0]) for name, path, _ in pattern_names(n["pattern"])
                           if path and path[0] in _CONFIG_KEYS and name.get("sym"))
    return out


def _handed(e):
    """The names and members written in a call argument; a call inside it is looked at by itself."""
    todo = [e]
    while todo:
        e = todo.pop()
        if isinstance(e, list):
            todo += e
        elif isinstance(e, dict):
            if e.get("k") in ("name", "member"):
                yield e
            elif e.get("k") not in ("call", "new"):
                todo += [v for v in e.values() if isinstance(v, (dict, list))]


def _later_writes(model, rel: str, reader: _ConfigReader, values: dict, parts: dict) -> set[str]:
    """What the config file does to the config after it is made. Writes are added to `values`; the
    result names the keys a call may have changed ("*": any of them)."""
    f = model.ir[rel]
    top = f.function(f.top)
    plain = {id(s) for s in (top.body if top else [])}  # statements that always run
    changed = set()
    unpacked = _unpacked(model, rel, parts)
    for fn in f.functions:
        for n in nodes(fn.body):
            k = n.get("k")
            if k in ("call", "new") and id(n) not in reader.calls:
                callee = n.get("callee") or {}
                touched = list(_handed(n.get("args") or []))
                if (rel, n) in reader.wrappers:  # an export statement, lowered again
                    given = set(map(id, _results(_wrapped_config(n.get("args") or []))))
                    touched = [e for e in touched if not (e.get("k") == "name" and id(e) in given)]
                if callee.get("k") == "member":  # a method call on the config, or on a part of it
                    touched.append(callee.get("obj") or {})
                changed.update(_part_of_config(model, rel, e, fn, parts, unpacked) for e in touched)
            if k not in ("assign", "assignx"):
                continue
            target = n.get("target") or {}
            base = chain(target)[0]
            if target.get("k") != "member" or is_name(base, "process"):
                continue
            key = prop_of(target)
            if key in _CONFIG_KEYS:
                values.setdefault(key, []).append((n.get("value") or {}, rel, fn))
                if id(n) not in plain and key != "experimental":  # read for one flag only
                    reader.branched = True
            elif key is None:
                reader.complete = False
    changed.discard(None)
    return changed


def _config_values(model, files: list[str]):
    """({key: [(value, file, function)]}, complete, branched, keys a call may have changed, unknown
    plugin) of the config files of one app."""
    reader = _ConfigReader(model)
    values: dict[str, list] = {}
    read = []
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
        read.append(rel)
    for rel, name in reader.held:
        if not _only_wrapped(model, rel, name.get("sym"), reader.wrappers, reader.returning):
            reader.complete = False
    parts = _config_parts(model, reader)
    changed = set()
    for rel in read:
        changed |= _later_writes(model, rel, reader, values, parts)
    if "*" in changed:
        reader.complete = False
    for obj, rel, fn in reader.objects:
        for key, pr in _props(obj):
            if key is None and pr.get("computed") is not None:
                reader.complete = False
            if key in _CONFIG_KEYS:
                values.setdefault(key, []).append((pr.get("value") or {}, rel, fn))
    return values, reader.complete, reader.branched, changed, reader.plugin


def _is_off(v: dict) -> bool:
    return is_null(v) or is_undefined(v) or v.get("k") == "bool" and not v.get("v")


def _experimental_skips(model, v: dict, rel: str, fn) -> bool:
    """May this `experimental` value turn on a skip of URL normalization? One that cannot be read may."""
    if v.get("k") == "name" and not is_undefined(v):
        got = resolve_value(model, rel, v, fn, deep=True)
        v = got[0] if got else v
    if _is_off(v):
        return False
    if v.get("k") != "obj":
        return True
    if any(p.get("spread") or p.get("computed") is not None and p["computed"].get("k") != "str"
           for p in v.get("props") or []):
        return True
    return any(key in _SKIP_NORMALIZE and not _is_off(pr.get("value") or {}) for key, pr in _props(v))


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
    values, complete, branched, changed, cfg.plugin = _config_values(model, files)
    cfg.extensions_doubt = not complete
    cfg.static_export = any(_STATIC_EXPORT.search(line) for rel in files for line in read_lines(model, rel))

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
    cfg.base_unverified = dynamic or len(found) > 1 or not complete or "basePath" in changed \
        or (branched and bool(found))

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
    if values.get("pageExtensions") or "pageExtensions" in changed:
        if branched or "pageExtensions" in changed:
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
    # anything but a literal `false` may turn it on, and so may a part of the config that is not read
    cfg.raw_data_urls = not complete or "experimental" in changed \
        or any(key in changed or any(not _is_off(v) for v, _, _ in values.get(key, [])) for key in _SKIP_NORMALIZE) \
        or any(_experimental_skips(model, *found) for found in values.get("experimental", []))

    if "rewrites" in changed or "*" in changed and values.get("rewrites"):
        notes.add("rewrites", files[0])
        cfg.rewrites_unread = True
    destinations: list[str] = []
    for v, rel, fn in values.get("rewrites", []):
        d = _rewrite_destinations(model, v, rel, fn)
        if d is None:
            notes.add("rewrites", rel, v.get("line", 1) or 1)
            cfg.rewrites_unread = True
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

def _exported(model, rel: str, name: str, seen: set):
    """[(file, expression or None, function, line)] for the export `name` of `rel`; the line is in
    `rel`. More than one entry means more than one definition."""
    if (rel, name) in seen:
        return []
    seen.add((rel, name))
    f = model.ir[rel]
    top = f.function(f.top)
    index = _exports_of(model, rel)
    out = []
    for imp, imported in index.forwards.get(name, ()):
        inner = None
        if imp.resolved in model.ir and imported != "*":
            inner = _exported(model, imp.resolved, imported, seen)
        out += [(a, b, c, imp.line) for a, b, c, _ in inner] if inner else [(rel, None, top, imp.line)]
    if out:
        return out
    cjs = index.cjs.get(name)
    if cjs:
        return [(rel, value, fn, line) for value, fn, line in cjs]
    records = index.records.get(name, [])
    for ex in records:
        if ex.value is not None:
            out.append((rel, ex.value, top, ex.line))
        elif via := handed_on(model, ex):
            out.append((rel, via, top, ex.line))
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
        out = [(rel, st["e"], top, ex.line) for ex in records for st in index.statements.get(ex.line, ())]
    if records:
        return out or [(rel, None, top, records[0].line)]
    if name != "default":
        for imp in index.stars:
            if imp.resolved in model.ir and name in _exports_of(model, imp.resolved).names:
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


def _is_action_file(model, rel: str) -> bool:
    """Does a file that was not read begin with `'use server'`? Only its head is read, and no link."""
    try:
        path = model.root / rel
        if is_link(os.lstat(path)):
            return False
        with open(path, "rb") as fh:
            head = fh.read(_HEAD_BYTES)
    except OSError:
        return False
    return _HEAD_DIRECTIVE.match(head.decode("utf-8", errors="replace")) is not None


# -- handlers ---------------------------------------------------------------------

def _quiet(e) -> bool:
    """Nothing is called or changed when `e` is evaluated (a function written in it is not run)."""
    return not any(n.get("k") in ("call", "new", "assign", "assignx", "jsx", "class", "unknown")
                   or n.get("k") == "tpl" and n.get("tag")
                   or n.get("k") == "unary" and n.get("op") in ("++", "--", "delete")
                   for n in nodes(e))


def _responds(e: dict, res: str | None) -> bool:
    """A chain of calls on `res` that only write the response, with nothing else run."""
    while e.get("k") == "await":
        e = e.get("e") or {}
    ran = False
    while res and e.get("k") == "call":
        callee = e.get("callee") or {}
        args = e.get("args") or []
        if prop_of(callee) not in _WRITERS or not _quiet(args) or any(n.get("k") == "func" for n in nodes(args)):
            return False
        e, ran = callee.get("obj") or {}, True
    return ran and is_name(e, res)


def _rejects(stmts: list, res: str | None) -> bool:
    """Only answers: `res.*` calls and `return`."""
    for s in stmts:
        k, e = s.get("k"), s.get("e")
        if k == "block":
            if not _rejects(s.get("body") or [], res):
                return False
        elif k not in ("expr", "return") or e and not (
                _responds(e, res) or _quiet(e) and (k == "return" or e.get("k") == "str")):
            return False
    return True


class _Branches:
    """Reads a handler whose work is all inside branches on `req.method`."""

    def __init__(self, req: str, res: str | None):
        self.req, self.res = req, res
        self.found: set = set()

    def method(self, e) -> bool:
        return isinstance(e, dict) and prop_of(e) == "method" and is_name(e.get("obj"), self.req)

    def test(self, e) -> bool:
        """`req.method === 'X'`, or several of them joined by `||`."""
        if e.get("k") != "bin":
            return False
        if e.get("op") == "||":
            return self.test(e.get("l") or {}) and self.test(e.get("r") or {})
        for side, other in ((e.get("l"), e.get("r")), (e.get("r"), e.get("l"))):
            if e.get("op") in ("===", "==") and self.method(side) and (other or {}).get("k") == "str":
                self.found.add(other["v"].upper())
                return True
        return False

    def switch(self, s: dict) -> bool:
        cases = s.get("cases") or []
        if not self.method(s.get("e")):
            return False
        for i, case in enumerate(cases):
            test, body = case.get("test"), case.get("body") or []
            if test is None:
                # a default that does not end falls into the cases below it
                ends = i == len(cases) - 1 or bool(body) and body[-1].get("k") == "return"
                if not ends or not _rejects(body, self.res):
                    return False
            elif test.get("k") != "str":
                return False
            else:
                self.found.add(test["v"].upper())
        return True

    def only(self, stmts: list) -> bool:
        """Is there no work outside the branches?"""
        todo = list(stmts)
        while todo:
            s = todo.pop()
            k, e = s.get("k"), s.get("e")
            if k == "if":
                other = s.get("else") or []
                if not self.test(s.get("cond") or {}):
                    return False
                if len(other) == 1 and other[0].get("k") == "if":
                    todo.append(other[0])
                elif not _rejects(other, self.res):
                    return False
            elif k == "switch":
                if not self.switch(s):
                    return False
            elif k == "var":
                pattern = nodes(s.get("pattern"))
                if not _quiet(s.get("init")) or any(n.get("k") in ("call", "new") for n in pattern):
                    return False
            elif k == "block":
                todo += s.get("body") or []
            elif k == "expr":
                if not (_responds(e or {}, self.res) or (e or {}).get("k") == "str"):
                    return False
            elif k != "return" or e and not (_quiet(e) or _responds(e, self.res)):
                return False
        return True


def _compared(model, file: str, fn: FunctionIR) -> set[str]:
    """Every string that `fn`, or a function written in it, compares something with."""
    f = model.ir[file]
    scopes, out = [fn], []
    while scopes:
        for n in nodes(scopes.pop().body):
            k = n.get("k")
            if k == "func":
                inner = f.function(n.get("ref"))
                if inner:
                    scopes.append(inner)
            elif k == "bin" and n.get("op") in ("===", "==", "!==", "!="):
                out += [n.get("l"), n.get("r")]
            elif k == "switch":
                out += [c.get("test") for c in n.get("cases") or []]
            elif k == "call" and prop_of(n.get("callee")) == "includes":
                owner = (n.get("callee") or {}).get("obj") or {}
                out += owner.get("items") or []
    return {e["v"].upper() for e in out if (e or {}).get("k") == "str"}


def _methods(model, handler: Handler) -> list[str]:
    """The methods the handler branches on, when no work can run for another method. Else every
    method, with the HEAD / OPTIONS it compares with."""
    fn = handler.fn
    if not handler.wrappers and fn.params and not any(p.pattern for p in fn.params):
        branches = _Branches(fn.params[0].name, fn.params[1].name if len(fn.params) > 1 else None)
        if branches.only(fn.body) and branches.found and not branches.found - set(_METHODS):
            return [m for m in _METHODS if m in branches.found]
    compared = _compared(model, handler.file, fn)
    return _ANY_METHOD + [m for m in ("HEAD", "OPTIONS") if m in compared]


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


def _shown(name: str) -> str:
    """A function name for an action path: a computed method name is source text, not a name."""
    return "<dynamic>" if name.startswith("[") else name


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
            if url[:1] == ["api"]:
                return "pages_api", url, sure
            if not dirs and stem in _PAGE_SPECIALS:
                return None
            return "page", url, sure
        dirs = parts[:-1]
        if stem == "route" and "app" in dirs:
            at = next((i for i, p in enumerate(dirs) if p == "app" and i and dirs[i - 1] == "src"), dirs.index("app"))
            return "app_route", dirs[at + 1:], False
        for i in range(len(dirs)):
            if dirs[i] == "pages" and (dirs[i + 1:] + [stem])[0] == "api":
                url = dirs[i + 1:] + ([] if stem == "index" else [stem])
                return "pages_api", url, False
        looks = stem == "page" and "app" in dirs or "pages" in dirs
        if looks and self.evidence:
            self.notes.add("outside", rel)
        return None

    def add(self, rel, kind, app_root, path, methods, name, line, handler, expr, meta, extra=None, export=None):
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
        self.context[id(route)] = NextRoute(kind, app_root, handler, expr, export)

    def file_routes(self, rel: str) -> None:
        near = _root_of(rel, self.roots)
        config = self.config[near] if near is not None else _Config()
        top = self.place(rel)[1]
        if top == "app":
            stem = _stem(posixpath.basename(rel), config.extensions)
            if stem and _METADATA.match(stem):
                self.notes.add("metadata", rel)
            folders = self.place(rel)[2][:-1]
            if stem == "default" and any(x.startswith("@") for x in folders) \
                    and not any(x.startswith("_") for x in folders):
                self.slot_default(rel)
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
        names = _exports_of(self.model, rel).names
        listed = [m for m in _METHODS if m in names]
        for method in listed:
            line, handler, expr = _resolve_export(self.model, rel, method)
            self.add(rel, "app_route", root, path, [method], method, line, handler, expr, meta, export=method)
        bad = _unreadable_export(self.model, rel)
        if bad is not None or not listed:
            self.notes.add("methods", rel, bad or 1)

    def pages_api(self, rel, root, path, meta) -> None:
        if "default" not in _exports_of(self.model, rel).names \
                and "default" not in _exports_of(self.model, rel).cjs:
            self.notes.add("no_default", rel)
            return
        line, handler, expr = _resolve_export(self.model, rel, "default")
        methods = _methods(self.model, handler) if handler else list(_ANY_METHOD)
        name = handler.fn.name if handler and handler.fn.name else "default"
        self.add(rel, "pages_api", root, path, methods, name, line, handler, expr, meta, export="default")

    def page(self, rel, root, path, meta, top) -> None:
        index = _exports_of(self.model, rel)
        names = index.names
        wanted = "getServerSideProps" if top == "pages" and "getServerSideProps" in names else "default"
        bad = _unreadable_export(self.model, rel)
        if bad is not None:
            self.notes.add("page_exports", rel, bad)
        if wanted == "default" and "default" not in names and "default" not in index.cjs:
            self.notes.add("no_default", rel)
            return
        line, handler, expr = _resolve_export(self.model, rel, wanted)
        static = bad is None and self.static(rel, top, handler)
        name = handler.fn.name if wanted == "default" and handler and handler.fn.name else wanted
        self.add(rel, "page", root, path, ["GET"], name, line, handler, expr,
                 {**meta, "page": True, "static_page": static}, export=wanted)

    def static(self, rel, top, handler) -> bool:
        """Does showing the page `rel` run no sensitive operation on the server?"""
        if top == "app" and _file_directive(self.model, rel, "use client") is not None:
            return True
        if not _harmless(self.model, handler) or _sets_initial_props(self.model, rel) \
                or handler.file != rel and _sets_initial_props(self.model, handler.file):
            return False
        others = ("generateMetadata", "generateViewport") if top == "app" else ("getStaticProps",)
        return all(_harmless(self.model, _resolve_export(self.model, rel, other)[1])
                   for other in others if other in _exports_of(self.model, rel).names)

    def slot_default(self, rel) -> None:
        """`default` of a parallel route slot: no path of its own, but its calls run."""
        names = _exports_of(self.model, rel).names
        if "default" not in names and _unreadable_export(self.model, rel) is None:
            return
        line, handler, _ = _resolve_export(self.model, rel, "default")
        if not self.static(rel, "app", handler):
            self.notes.add("slot", rel, line)

    # -- server actions -------------------------------------------------------------

    def action(self, rel, name, line, handler, expr, export=None) -> None:
        self.add(rel, "action", _root_of(rel, self.roots) or "", f"/@action/{name}", ["POST"], name, line, handler,
                 expr, {}, extra=_param_names(handler.fn) if handler else [], export=export)

    def exported_actions(self, rel: str) -> None:
        at = _file_directive(self.model, rel, "use server")
        if at is None:
            return
        self.directives.add((rel, at))
        for export in sorted(_exports_of(self.model, rel).names):
            line, handler, expr = _resolve_export(self.model, rel, export)
            name = export
            if export == "default":
                at = handler.fn.line if handler else line
                name = _shown(handler.fn.name) if handler and handler.fn.name else f"inline-L{at}"
            if handler:
                self.handled.add((handler.file, handler.fn.id))
                body = _directive(self.model, handler.file, handler.fn.body, "use server")
                if body is not None:
                    self.directives.add((handler.file, body))
            self.action(rel, name, line, handler, expr, export)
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
            name = _shown(fn.name) if fn.name and fn.id not in attributes else f"inline-L{fn.line}"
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
            if rel.endswith(tuple(SOURCE_EXTS)) and not is_test_file(rel) and _is_action_file(model, rel):
                self.notes.add("unread_actions", rel)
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
    return found.routes, NextContext(found.context, found.roots, found.config)
