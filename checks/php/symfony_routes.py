"""Symfony's routes: from attributes, doc-comment annotations and YAML, XML and PHP route files, followed from what the
kernel loads. A registration that is not read is counted with its place; its routes are never guessed.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ElementTree
from dataclasses import dataclass, field, replace

from checks.php.parse import _preorder, node_text
from checks.php.project import Cls, Func, Project, _arguments, _bare, _value, _variable, _written
from checks.php.symfony_values import (Attr, ancestors, annotations, attributes, method, value)
from checks.php.yaml_min import UNREAD, load

ROUTE_ATTRIBUTES = frozenset({"symfony\\component\\routing\\attribute\\route",
                              "symfony\\component\\routing\\annotation\\route"})
# their argument order, after which everything is given by name
_POSITIONS = ("path", "name", "requirements", "options", "defaults", "host", "methods", "schemes", "condition")
_LISTED = 30        # prefixes and localized paths of one route
# the keys of a route and of an import in a route file; `_` or `-` as each format writes them
_ROUTE_KEYS = frozenset({"path", "controller", "methods", "requirements", "defaults", "options", "host", "schemes",
                         "condition", "format", "locale", "utf8", "stateless"})
_IMPORT_KEYS = _ROUTE_KEYS - {"path", "controller"} | {"resource", "type", "prefix", "name_prefix", "exclude",
                                                       "trailing_slash_on_root"}
_ENV = r"(?:\$\w+(?:->\w+)?->env\(\)|\$\w+->getEnvironment\(\)|\$this->environment|\$\w*[Ee]nvironment)"
_ENV_TEST = re.compile(rf"""\(\s*(?:{_ENV}\s*([!=])==?\s*['"](\w+)['"]|['"](\w+)['"]\s*([!=])==?\s*{_ENV})\s*\)""")
_DEPTH = 8
_IMPORTS = 400
_ROUTES = 5000
_FRAMEWORK = "symfony\\bundle\\frameworkbundle\\controller\\"
# attributes of libraries that write paths of their own, but register no route
_NO_ROUTES = ("openapi\\", "nelmio\\", "doctrine\\", "symfony\\component\\validator\\",
              "symfony\\component\\serializer\\")
# the class names that route libraries use (FOSRestBundle, API Platform, SensioFrameworkExtraBundle)
_ROUTE_WORDS = frozenset({"route", "get", "post", "put", "patch", "delete", "head", "options", "link", "unlink",
                          "apiresource", "getcollection"})


@dataclass(frozen=True)
class Ctx:
    """What the imports on the way add to a route."""
    prefixes: tuple = (("", ""),)       # (locale, prefix)
    methods: tuple = ()                 # when an import sets them, they replace the route's
    dev: bool = False
    doubt: str = ""                     # why the path may not be the whole truth
    trailing: bool = True
    defaults: tuple = ()                # parameters an import gives a default, so that they may be left out
    requirements: tuple = ()            # parameters an import gives a pattern, which may then hold a "/"
    cond: str = ""                      # the condition of an import


@dataclass
class RouteDef:
    path: str | None                    # None when not read
    methods: tuple                      # () is every verb
    requirements: dict
    defaults: dict
    handler: str
    file: str
    line: int
    cls: Cls | None = None              # the controller, when it is in the project
    owner: Cls | None = None            # the class that writes the method
    func: Func | None = None
    framework: bool = False             # the handler is Symfony's own, which reads nothing of the project
    dev: bool = False
    doubts: list = field(default_factory=list)      # why the path may not be what is written here
    unread: str = ""                                # why the handler is not known
    cond: str = ""                                  # an expression that must hold for the route to match
    differs: str = ""                               # what else sets it apart from a route of the same path


class Reader:
    def __init__(self, project: Project, app):
        self.project, self.app = project, app
        self.routes: list[RouteDef] = []
        self.problems: list = []        # "what (place)" of each registration that was not read
        self.unlisted: list = []        # (what, place) of those whose routes are not in the list at all
        self.used: set = set()          # route files that were loaded
        self.loaded: dict = {}          # controller class -> [Ctx]
        self.imports = 0
        self.all_read = True            # the kernel's own imports were understood
        self.classes_in: dict = {}      # file -> the concrete classes in it
        for cls in app.classes:
            self.classes_in.setdefault(cls.file, []).append(cls)

    def problem(self, what: str, where: str, unlisted: bool = False) -> None:
        self.problems.append(f"{what} ({where})")
        if unlisted:
            self.unlisted.append((what, where))

    # ------------------------------------------------------------ paths of resources

    def resolve(self, folder: str, resource: str) -> str | None:
        """A resource as a path below the project root. `folder` is where it is written."""
        resource = resource.replace("\\", "/")
        for start in ("%kernel.project_dir%", "\0root"):
            if resource.startswith(start):
                folder, resource = self.app.prefix.rstrip("/"), resource[len(start):].lstrip("/")
                break
        else:
            if resource.startswith("/") or "%" in resource or "\0" in resource:
                return None
        parts = [p for p in folder.split("/") if p]
        for part in resource.split("/"):
            if part == "..":
                if not parts:
                    return None
                parts.pop()
            elif part not in ("", "."):
                parts.append(part)
        return "/".join(parts)

    def cut(self, where: str) -> None:
        self.problem("more prefixes, paths or imports of one controller than are listed", where, unlisted=True)

    def matching(self, pattern: str) -> list | None:
        """The files a path or glob stands for: itself, or all below it when it is a folder."""
        if not set("*?{") & set(pattern):
            if pattern in self.app.files:
                return [pattern]
            below = pattern + "/" if pattern else ""
            return sorted(f for f in self.app.files if f.startswith(below))
        if len(pattern) > 300 or pattern.count("*") > 3:
            return None
        out, i, braces = [], 0, 0
        while i < len(pattern):
            c = pattern[i]
            if pattern.startswith("**/", i):
                out.append("(?:[^/]*/)*")
                i += 3
                continue
            if c == "*":
                out.append("[^/]*")
            elif c == "?":
                out.append("[^/]")
            elif c == "{":
                out.append("(?:")
                braces += 1
            elif c == "}" and braces:
                out.append(")")
                braces -= 1
            elif c == "," and braces:
                out.append("|")
            else:
                out.append(re.escape(c))
            i += 1
        if braces:
            return None
        regex = re.compile("".join(out) + r"(?:/.*)?")
        return sorted(f for f in self.app.files if len(f) < 2000 and regex.fullmatch(f))

    # ------------------------------------------------------------ imports

    def load(self, resource, kind, folder: str, ctx: Ctx, where: str, stack: tuple, exclude=()) -> None:
        self.imports += 1
        if self.imports > _IMPORTS or len(stack) > _DEPTH:
            self.problem("imports nested too deeply or too many", where, unlisted=True)
            return
        if isinstance(resource, dict):
            resource = resource.get("path")
        if isinstance(resource, list):
            for one in resource:
                self.load(one, kind, folder, ctx, where, stack, exclude)
            return
        if not isinstance(resource, str) or not isinstance(kind, (str, type(None))):
            self.problem("an import that was not read", where, unlisted=True)
            return
        attribute = kind in ("attribute", "annotation")
        if resource == "routing.controllers" or resource == "attributes" and kind == "tagged_services":
            for cls in self.app.classes:
                self.controller(cls, ctx)
            return
        if resource.startswith("@"):
            self.problem(f"routes of a bundle, {resource[:80]}", where, unlisted=True)
            return
        if kind not in (None, "yaml", "yml", "xml", "php", "attribute", "annotation", "directory", "glob"):
            self.problem(f"routes of the loader {kind[:40]}", where, unlisted=True)
            return
        named = self.project.cls(resource.lstrip("\\")) if "/" not in resource else None
        if named is not None:
            self.controller(named, ctx)
            return
        path = self.resolve(folder, resource)
        found = None if path is None else self.matching(path)
        if found is None:
            self.problem("an import of a path that was not read", where, unlisted=True)
            return
        skip: set = set()
        for one in exclude if isinstance(exclude, list) else [exclude] if exclude else []:
            left = self.resolve(folder, one) if isinstance(one, str) else None
            found_left = None if left is None else self.matching(left)
            if found_left is None:
                self.problem("an exclude that was not read", where)
            skip.update(found_left or ())
        globbed = bool(set("*?{") & set(path))
        if globbed and not found and not path.startswith(self.app.prefix + "config/"):
            self.problem(f"an import of {resource[:80]}, which matched no file that was read,", where, unlisted=True)
        # a `directory` or `glob` import loads every file; a folder given plainly gives only its classes
        every = found == [path] or globbed or kind in ("directory", "glob")
        found = [f for f in found if f not in skip]
        for rel in found:
            file = self.project.files.get(rel)
            if rel.endswith(".php") and (file is None or file.tree.unread):
                self.problem("a file that was not wholly read", rel, unlisted=True)
        if not found and not set("*?{") & set(path):
            self.problem(f"an import of {resource[:80]}, which is not in the project,", where, unlisted=True)
        for rel in found:
            suffix = rel.rsplit(".", 1)[-1].lower()
            if suffix in ("php", "inc"):
                if rel in self.classes_in:
                    for cls in self.classes_in[rel]:
                        self.controller(cls, ctx)
                elif not attribute and (every or "/config/" in "/" + rel):
                    self.php_file(rel, ctx, stack)
            elif suffix in ("yaml", "yml", "xml") and not attribute and (every or "/config/" in "/" + rel):
                if rel in stack:
                    continue
                self.used.add(rel)
                (self.xml_file if suffix == "xml" else self.yaml_file)(rel, ctx, stack + (rel,))

    def given(self, ctx: Ctx, defaults, requirements) -> Ctx:
        """The context below an import that sets defaults or requirements."""
        def names(found) -> tuple:
            found = _mapping(found)
            return tuple(str(k) for k in found)

        return replace(ctx, defaults=ctx.defaults + names(defaults),
                       requirements=ctx.requirements + names(requirements))

    def prefixed(self, ctx: Ctx, prefix, where: str, methods=None, trailing=True) -> Ctx:
        """The context below an import with this prefix."""
        if prefix is None:
            own = (("", ""),)
        elif isinstance(prefix, str):
            own = (("", prefix),)
        elif isinstance(prefix, dict) and prefix and all(isinstance(p, str) for p in prefix.values()):
            own = tuple((str(k), p) for k, p in list(prefix.items())[:_LISTED])
            if len(prefix) > _LISTED:
                self.cut(where)
        else:
            self.problem("a prefix that was not read", where)
            return replace(ctx, doubt=f"a prefix that was not read ({where})")
        combined = []
        for locale, outer in ctx.prefixes:
            for inner_locale, inner in own:
                if locale and inner_locale and locale != inner_locale:
                    continue
                joined = "/".join(p for p in (outer.strip("/"), inner.strip().strip("/")) if p)
                combined.append((inner_locale or locale, "/" + joined if joined else ""))
        methods = _verbs(methods)
        if methods is None:
            self.problem("the methods of an import that were not read", where)
            methods = ()
        if len(combined) > _LISTED:
            self.cut(where)
        return replace(ctx, prefixes=tuple(combined[:_LISTED]), methods=ctx.methods or methods,
                       trailing=ctx.trailing and trailing is not False)

    # ------------------------------------------------------------ YAML

    def yaml_file(self, rel: str, ctx: Ctx, stack: tuple) -> None:
        loaded = load(self.app.text(rel))
        if loaded.error:
            self.problem(f"a route file that was not read: {loaded.error}", rel, unlisted=True)
            return
        for document in loaded.documents:
            if document is not None:
                self.yaml_map(document, rel, ctx, stack, 0)

    def yaml_map(self, document, rel: str, ctx: Ctx, stack: tuple, depth: int) -> None:
        if not isinstance(document, dict):
            self.problem("routes that were not read", f"{rel}:1", unlisted=True)
            return
        folder = rel.rpartition("/")[0]
        for name, entry in document.items():
            line = document.lines.get(name, 1)
            where = f"{rel}:{line}"
            if name.startswith("when@"):
                env = name[5:]
                if env != "test" and depth == 0 and entry is not None:
                    self.yaml_map(entry, rel, replace(ctx, dev=ctx.dev or env == "dev"), stack, 1)
                continue
            if not isinstance(entry, dict):
                self.problem("a route that was not read", where, unlisted=True)
            elif "resource" in entry:
                inner = self.prefixed(ctx, entry.get("prefix"), where, entry.get("methods"),
                                      entry.get("trailing_slash_on_root", True))
                inner = self.given(inner, entry.get("defaults"), entry.get("requirements"))
                inner = self.limited(inner, entry, _IMPORT_KEYS, where)
                self.load(entry["resource"], entry.get("type"), folder, inner, where, stack, entry.get("exclude"))
            elif "path" in entry:
                defaults = _mapping(entry.get("defaults"))
                controller = entry.get("controller", defaults.get("_controller"))
                for key in ("format", "locale"):
                    if key in entry:
                        defaults = {**defaults, "_" + key: entry[key]}
                here = self.limited(ctx, entry, _ROUTE_KEYS, where)
                self.written(entry.get("path"), entry.get("methods"), controller, entry.get("requirements"),
                             defaults, rel, line, here, str(entry.get("host") or ""))
            elif "alias" not in entry:
                self.problem("a route that was not read", where, unlisted=True)

    def limited(self, ctx: Ctx, entry: dict, known: frozenset, where: str) -> Ctx:
        """The context below a route or an import: its condition, and a doubt for a key that is not known."""
        strange = sorted(str(k) for k in entry if k not in known)
        if strange:
            ctx = replace(ctx, doubt=f"a route with a key that is not read, {strange[0][:40]} ({where})")
        if entry.get("condition") not in (None, ""):
            ctx = replace(ctx, cond=ctx.cond + f"{entry['condition']!r};"[:500])
        return ctx

    # ------------------------------------------------------------ XML

    def xml_file(self, rel: str, ctx: Ctx, stack: tuple) -> None:
        text = self.app.text(rel)
        if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.I):
            self.problem("an XML route file with a DOCTYPE, which is not read", rel, unlisted=True)
            return
        try:
            root = ElementTree.fromstring(text.lstrip("\ufeff").strip())
        except (ElementTree.ParseError, ValueError, LookupError):
            self.problem("an XML route file that was not read", rel, unlisted=True)
            return
        lines = text.split("\n")

        def line_of(mark) -> int:
            return next((n for n, t in enumerate(lines, 1) if mark and f'"{mark}"' in t), 1)

        def local(node) -> str:
            return node.tag.rpartition("}")[2] if isinstance(node.tag, str) else ""

        def localized(node, name: str):
            found = {c.get("locale", ""): (c.text or "").strip() for c in node if local(c) == name}
            return found or node.get(name)

        def keyed(node, name: str) -> dict:
            return {c.get("key"): (c.text or "").strip() for c in node if local(c) == name}

        todo = [(node, ctx) for node in root]
        folder = rel.rpartition("/")[0]
        for node, here in todo:     # `todo` grows with what is under <when>
            kind = local(node)
            if kind == "when":
                env = node.get("env")
                if env != "test":
                    todo += [(c, replace(here, dev=here.dev or env == "dev")) for c in node if local(c) != "when"]
            elif kind == "route":
                line = line_of(node.get("id"))
                defaults = keyed(node, "default")
                self.written(localized(node, "path"), node.get("methods"),
                             node.get("controller", defaults.get("_controller")), keyed(node, "requirement"),
                             defaults, rel, line, self.limited(here, _conditions(node), {"condition"}, rel),
                             node.get("host") or "")
            elif kind == "import":
                where = f"{rel}:{line_of(node.get('resource'))}"
                inner = self.prefixed(here, localized(node, "prefix"), where, node.get("methods"),
                                      node.get("trailing-slash-on-root") != "false")
                exclude = [(c.text or "").strip() for c in node if local(c) == "exclude"]
                exclude += [node.get("exclude")] if node.get("exclude") else []
                inner = self.given(inner, keyed(node, "default"), keyed(node, "requirement"))
                inner = self.limited(inner, _conditions(node), {"condition"}, where)
                self.load(node.get("resource"), node.get("type"), folder, inner, where, stack, exclude)
            elif kind:
                self.problem("an XML route element that was not read", rel, unlisted=True)

    # ------------------------------------------------------------ one written route

    def written(self, path, methods, controller, requirements, defaults, rel: str, line: int, ctx: Ctx,
                host: str = "") -> None:
        """A route of a route file."""
        where = f"{rel}:{line}"
        cls = owner = func = None
        framework = False
        handler, unread = "?", ""
        if isinstance(controller, (list, tuple)) and len(controller) == 2:
            controller = "::".join(str(c) for c in controller)
        if isinstance(controller, str):
            name, _, called = controller.partition("::")
            name = name.lstrip("\\")
            handler = controller.rpartition("\\")[2]
            cls = self.project.cls(name)
            if cls is not None:
                owner, func = method(self.project, cls, (called or "__invoke").lower())
            if func is None:
                cls = owner = None
                framework = name.lower() in (_FRAMEWORK + "templatecontroller", _FRAMEWORK + "redirectcontroller")
                if not framework:
                    unread = f"the controller was not read ({where})"
        else:
            unread = f"the controller was not read ({where})"
        verbs = _verbs(methods)
        if verbs is None:
            self.problem("the methods of a route that were not read", where)
            verbs = ()
        if func is not None:
            rel_shown, line_shown = owner.file, func.node.start_point[0] + 1
        else:
            rel_shown, line_shown = rel, line
        route = RouteDef(None, verbs, _mapping(requirements), _mapping(defaults), handler,
                         rel_shown, line_shown, cls, owner, func, framework, unread=unread, differs=host)
        self.add(route, path, ctx, where)

    def add(self, route: RouteDef, path, ctx: Ctx, where: str) -> None:
        """Adds the route under every prefix that applies."""
        if isinstance(path, str):
            paths = [("", path)]
        elif isinstance(path, dict) and path and all(isinstance(p, str) for p in path.values()):
            paths = [(str(k), p) for k, p in list(path.items())[:_LISTED]]
            if len(path) > _LISTED:
                self.cut(where)
        else:
            paths = [("", None)]
            self.problem("the path of a route that was not read", where)
        for locale, own in paths:
            for prefix_locale, prefix in ctx.prefixes:
                if locale and prefix_locale and locale != prefix_locale:
                    continue
                if len(self.routes) >= _ROUTES:
                    if ("too many routes", where) not in self.unlisted[-1:]:
                        self.problem("too many routes", where, unlisted=True)
                    continue
                full = None
                if own is not None:
                    full = own if not prefix else prefix + "/" + own.lstrip("/")
                    if prefix and not own.strip("/") and not ctx.trailing:
                        full = prefix
                    full = "/" + full.strip().lstrip("/")
                    full = full[:1000]
                doubts = route.doubts + ([ctx.doubt] if ctx.doubt else []) \
                    + ([] if full is not None else [f"the path was not read ({where})"])
                self.routes.append(replace(
                    route, path=full, methods=ctx.methods or route.methods, dev=ctx.dev or route.dev, doubts=doubts,
                    cond=ctx.cond + route.cond,
                    defaults={**dict.fromkeys(ctx.defaults, True), **route.defaults},
                    requirements={**route.requirements, **dict.fromkeys(ctx.requirements, "?")}))

    # ------------------------------------------------------------ attributes and annotations

    def controller(self, cls: Cls, ctx: Ctx) -> None:
        known = self.loaded.setdefault(cls, [])
        if ctx in known:
            return
        if len(known) >= 8:
            self.cut(f"{cls.file}:{cls.node.start_point[0] + 1}")
            return
        known.append(ctx)
        self.class_routes(cls, ctx)

    def route_kind(self, name: str) -> str | None:
        """"route" for Symfony's Route, "own" for a project subclass that changes what the arguments mean."""
        if name.lower() in ROUTE_ATTRIBUTES:
            return "route"
        cls = self.project.cls(name)
        if cls is None:
            return None
        chain, names = ancestors(self.project, cls)
        if not names & ROUTE_ATTRIBUTES:
            return None
        return "own" if any(c.methods or c.props for c in chain) else "route"

    def markers(self, cls: Cls, node) -> list:
        """[(Attr, kind)] of the Route attributes, or of the annotations when there is no such attribute."""
        for read in (attributes, annotations) if self.app.annotated else (attributes,):
            found = [(a, self.route_kind(a.name)) for a in read(self.project, cls, node)]
            found = [(a, kind) for a, kind in found if kind]
            if found:
                return found
        return []

    def may_register(self, cls: Cls, node) -> None:
        """Counts an attribute or annotation that may register a route and is no Route of Symfony's. A name proves
        nothing: it only adds a place to the list of what is not listed."""
        for read in (attributes, annotations) if self.app.annotated else (attributes,):
            for attr in read(self.project, cls, node):
                short = attr.name.rpartition("\\")[2]
                if not short[:1].isupper() or attr.name.lower().startswith(_NO_ROUTES) \
                        or self.route_kind(attr.name):
                    continue        # a lower case one is a tag of the doc comment
                path = attr.arg("path", 0)
                path = attr.arg("uriTemplate") if path is None else path
                if short.lower() in _ROUTE_WORDS or isinstance(path, str) and path.startswith("/"):
                    where = (f"the attribute {short[:40]} may register a route", f"{cls.file}:{attr.line}")
                    if where not in self.unlisted:
                        self.problem(*where, unlisted=True)

    def class_routes(self, cls: Cls, ctx: Ctx) -> None:
        if not cls.concrete or cls.kind != "class":
            return
        self.may_register(cls, cls.node)
        own = self.markers(cls, cls.node)
        prefix = own[0] if own else None
        seen: set = set()
        any_method = False
        for owner in ancestors(self.project, cls)[0]:
            for name, func in owner.methods.items():
                if name in seen:
                    continue
                seen.add(name)
                self.may_register(owner, func.node)
                for found in self.markers(owner, func.node):
                    any_method = True
                    self.attribute_route(cls, owner, func, prefix, found, ctx)
        if not any_method and prefix:
            owner, func = method(self.project, cls, "__invoke")
            if func is not None:
                for found in own:
                    self.attribute_route(cls, owner, func, None, found, ctx)

    def attribute_route(self, cls, owner, func, prefix, found, ctx: Ctx) -> None:
        marker, kind = found
        where = f"{owner.file}:{marker.line}"
        methods, requirements, defaults, doubts, dev = (), {}, {}, [], False
        paths: list = [("", "")]
        cond, host = "", ""
        for one in [prefix, found] if prefix else [found]:
            attr, attr_kind = one
            if attr_kind == "own":
                doubts.append(f"a Route class of the project may change the path ({where})")
            values = _route_values(attr)
            if values is None:
                self.problem("the arguments of a route that were not read", where)
                doubts.append(f"the route's arguments were not read ({where})")
                paths = [("", None)]
                continue
            path = values.get("path", "")
            if isinstance(path, dict) and path and all(isinstance(p, str) for p in path.values()):
                new = [(str(k), p) for k, p in list(path.items())[:_LISTED]]
                if len(path) > _LISTED:
                    self.cut(where)
            else:
                new = [("", path if isinstance(path, str) else "" if path is None else None)]
            paths = [(k or locale, None if a is None or b is None else a + b) for locale, a in paths for k, b in new
                     if not (locale and k and locale != k)]
            if len(paths) > _LISTED:
                self.cut(where)
                paths = paths[:_LISTED]
            verbs = _verbs(values.get("methods"))
            if verbs is None:
                self.problem("the methods of a route that were not read", where)
                methods = None
            elif methods is not None:
                methods = tuple(dict.fromkeys(methods + verbs))
            for key, into in (("requirements", requirements), ("defaults", defaults)):
                if isinstance(values.get(key), dict):
                    into.update(values[key])
                elif values.get(key) is not None:
                    self.problem(f"the {key} of a route that were not read", where)
                    into["\0unread"] = True
            if values.get("condition") not in (None, ""):
                cond += f"{values['condition']!r};"[:500]
            host += str(values.get("host") or "")[:200]
            env = values.get("env")
            envs = [env] if isinstance(env, str) else env if isinstance(env, list) else []
            if envs and all(e in ("dev", "test") for e in envs):
                if "dev" not in envs:
                    return
                dev = True
        for param in func.params:       # a default in the signature makes the parameter optional
            if param.default is not None:
                defaults.setdefault(param.name, True)
        route = RouteDef(None, methods or (), requirements, defaults, f"{cls.name.rpartition(chr(92))[2]}::{func.name}",
                         owner.file, func.node.start_point[0] + 1, cls, owner, func, dev=dev, doubts=doubts,
                         cond=cond, differs=host)
        localized = {k: p for k, p in paths if k and p is not None}
        self.add(route, localized or paths[0][1], ctx, where)

    # ------------------------------------------------------------ PHP route files and the kernel

    def php_file(self, rel: str, ctx: Ctx, stack: tuple) -> None:
        file = self.project.files.get(rel)
        if rel in stack:
            return
        self.used.add(rel)
        closure = None
        if file is not None:
            for node in file.tree.root.named_children:
                if node.type == "return_statement":
                    closure = next((c for c in node.named_children if c.type == "anonymous_function"), closure)
        if closure is None or file.tree.unread:
            self.problem("a PHP route file that was not read", rel, unlisted=True)
            return
        holder = Cls("routes", None, [], [], {}, {}, closure, rel)
        self.project._contexts.setdefault(holder, file.top.ctx)
        self.php_function(holder, closure, ctx, stack + (rel,))

    def php_function(self, holder: Cls, node, ctx: Ctx, stack: tuple) -> None:
        """The registrations of a function that gets the routing configurator as its first parameter."""
        tree = self.project.files[holder.file].tree
        params = node.child_by_field_name("parameters")
        first = next((p for p in params.named_children if p.type == "simple_parameter"), None) if params else None
        body = node.child_by_field_name("body")
        if first is None or body is None:
            self.problem("route registrations that were not read", holder.file, unlisted=True)
            self.all_read = False
            return
        name = _variable(tree, first.child_by_field_name("name"))
        kind = first.child_by_field_name("type")
        builder = kind is not None and _written(tree, kind).endswith("RouteCollectionBuilder")
        variables: dict = {}
        todo = [(c, ctx) for c in reversed(body.named_children)]
        while todo:     # in the order written; every branch is walked
            statement, here = todo.pop()
            where = f"{holder.file}:{statement.start_point[0] + 1}"
            if statement.type == "comment":
                continue
            if statement.type in ("compound_statement", "else_clause"):
                todo += [(c, here) for c in reversed(statement.named_children)]
                continue
            if statement.type in ("if_statement", "else_if_clause"):
                then, other = self.branches(tree, statement.child_by_field_name("condition"), here, where)
                if other is not None:
                    todo += [(a, other) for a in reversed(statement.children_by_field_name("alternative"))]
                inner = statement.child_by_field_name("body")
                if then is not None and inner is not None:
                    todo.append((inner, then))
                continue
            expression = statement.named_children[0] if statement.type == "expression_statement" else None
            if expression is not None and expression.type == "assignment_expression":
                target = _variable(tree, expression.child_by_field_name("left"))
                right = expression.child_by_field_name("right")
                if target and right is not None and right.type != "member_call_expression" \
                        and not any(_variable(tree, n) == name for n, _ in _preorder(right)):
                    variables[target] = self.php_value(holder, right, variables)
                    continue
                expression = right
            chain = []
            while expression is not None and expression.type == "member_call_expression" and len(chain) < 40:
                called = expression.child_by_field_name("name")
                chain.append((node_text(tree, called), [_value(a) for a in _arguments(expression)]))
                expression = expression.child_by_field_name("object")
            if _variable(tree, expression) == name and chain:
                self.php_chain(holder, chain[::-1], here, where, variables, builder, stack)
            elif any(_variable(tree, n) == name for n, _ in _preorder(statement)):
                self.problem("route registrations that were not read", where, unlisted=True)
                self.all_read = False

    def branches(self, tree, condition, ctx: Ctx, where: str) -> tuple:
        """The contexts of the two branches of an `if`: None for one that only the test environment takes."""
        text = node_text(tree, condition)[:200] if condition is not None else ""
        found = _ENV_TEST.fullmatch(text if text.startswith("(") else f"({text})")
        if found is None:
            if not re.fullmatch(r"\(?\s*!?\s*(?:\\?is_file|\\?file_exists|\\?is_dir)\s*\([^&|]*\)\s*\)?", text):
                self.problem("a registration under a condition that was not read", where)
            return ctx, ctx
        operator, env = found[1] or found[4], found[2] or found[3]
        named = None if env == "test" else replace(ctx, dev=ctx.dev or env == "dev")
        return (named, ctx) if operator == "=" else (ctx, named)

    def php_value(self, holder: Cls, node, variables: dict):
        """A constant of a route file, where the project folder is written "\\0root"."""
        tree = self.project.files[holder.file].tree
        parts, todo = [], [node]
        while todo and len(parts) < 30:
            node = _bare(todo.pop())
            if node is None:
                return UNREAD
            operator = node.child_by_field_name("operator") if node.type == "binary_expression" else None
            if operator is not None and operator.type == ".":
                todo += [node.child_by_field_name("right"), node.child_by_field_name("left")]
                continue
            text = node_text(tree, node)[:200]
            folder = holder.file.rpartition("/")[0]
            here = "\0root" + ("/" + folder[len(self.app.prefix):] if len(folder) >= len(self.app.prefix) else "")
            if node.type == "variable_name" and text.lstrip("$") in variables:
                found = variables[text.lstrip("$")]
            elif re.fullmatch(r"\$this->getProjectDir\(\)", text):
                found = "\0root"
            elif re.fullmatch(r"\$this->(?:getEnvironment\(\)|environment)", text):
                found = "prod"
            elif re.fullmatch(r"\$this->(?:getRootDir\(\)|rootDir)", text):
                found = here
            elif text == "__DIR__":
                found = here
            elif re.fullmatch(r"\\?dirname\(__DIR__\)", text):
                found = here.rpartition("/")[0] or "\0root"
            else:
                found = value(self.project, holder, node)
            if len(parts) == 0 and not todo:
                return found
            if not isinstance(found, str):
                return UNREAD
            parts.append(found)
        return UNREAD if todo else "".join(parts)

    def php_chain(self, holder, chain: list, ctx: Ctx, where: str, variables: dict, builder: bool,
                  stack: tuple) -> None:
        tree = self.project.files[holder.file].tree
        (first, args), rest = chain[0], chain[1:]
        given = [self.php_value(holder, a, variables) for a in args]
        calls = {}
        for name, arguments in rest:
            calls[name] = [self.php_value(holder, a, variables) for a in arguments]
        known = {"controller", "methods", "prefix", "namePrefix", "requirements", "defaults", "options", "host",
                 "condition", "schemes", "stateless", "format", "locale", "utf8", "trailingSlashOnRoot"}

        def one(name: str):
            return (calls.get(name) or [None])[0]

        if set(calls) - known:
            self.problem("a route registration with calls that are not read", where)
            ctx = replace(ctx, doubt=f"a route registration with calls that are not read ({where})")
        if one("condition") not in (None, ""):
            ctx = replace(ctx, cond=ctx.cond + f"{one('condition')!r};"[:500])
        methods = one("methods")
        if first == "import" and given:
            if builder:
                prefix = given[1] if len(given) > 1 else None
                kind = given[2] if len(given) > 2 else None
                exclude = None
            else:
                prefix = calls.get("prefix", [None])[0]
                kind = given[1] if len(given) > 1 else None
                exclude = given[3] if len(given) > 3 else None
                named = {node_text(tree, a.parent.child_by_field_name("name")): v for a, v in zip(args, given)
                         if a.parent.child_by_field_name("name") is not None}
                kind, exclude = named.get("type", kind), named.get("exclude", exclude)
            trailing = calls.get("prefix", [None, True])
            inner = self.prefixed(ctx, prefix, where, methods, trailing[1] if len(trailing) > 1 else True)
            if kind == "glob":
                kind = None
            inner = self.given(inner, one("defaults"), one("requirements"))
            self.load(given[0], kind, holder.file.rpartition("/")[0], inner, where, stack, exclude)
        elif first == "add" and len(given) >= 2:
            path, controller = (given[0], given[1]) if builder else (given[1], one("controller"))
            defaults = _mapping(one("defaults"))
            controller = controller if controller is not None else defaults.get("_controller")
            for key in ("format", "locale"):
                if key in calls:
                    defaults = {**defaults, "_" + key: one(key)}
            line = int(where.rsplit(":", 1)[1])
            self.written(path, methods, controller, one("requirements"), defaults, holder.file, line, ctx,
                         str(one("host") or ""))
        else:
            self.problem("a route registration that is not read", where, unlisted=True)
            self.all_read = False

    # ------------------------------------------------------------ what is loaded

    def read(self) -> None:
        config = self.app.prefix + "config"
        loaded = self.app.loaded
        if loaded is not None and loaded.router is not None:
            resource, kind, where = loaded.router
            self.load(resource, kind, "", Ctx(), where, ())
        kernels = [(cls, func) for cls, func in (method(self.project, k, "configureroutes") for k in self.app.kernels)
                   if func is not None]
        for owner, func in kernels:
            before = self.imports
            self.php_function(owner, func.node, Ctx(), (owner.file,))
            self.all_read = self.all_read and self.imports + len(self.routes) > before
        if not kernels and loaded is None:
            for pattern in ("routes/dev/*.{php,yaml}", "routes/prod/*.{php,yaml}", "routes/*.{php,yaml}"):
                ctx = Ctx(dev=pattern.startswith("routes/dev"))
                for rel in self.matching(f"{config}/{pattern}") or ():
                    self.default(rel, ctx)
            for rel in (f"{config}/routes.yaml", f"{config}/routes.php"):
                if rel in self.app.files:
                    self.default(rel, Ctx())
                    break
        for kernel in self.app.kernels:     # `config/routes/dev` of a kernel that names the environment by a variable
            for rel in self.matching(f"{config}/routes/dev") or ():
                if rel not in self.used:
                    self.default(rel, Ctx(dev=True))
        if loaded is not None and loaded.router is None and not kernels:
            self.problem("no routing resource of framework.router was found", "the kernel's config", unlisted=True)
        if not self.all_read:
            for rel in sorted(self.app.files):
                if rel.startswith((config + "/routes/", config + "/routes.")) and rel not in self.used \
                        and not rel.startswith(config + "/routes/test/"):
                    self.default(rel, Ctx(doubt=f"whether {rel} is loaded is not known"))
        self.kernel_methods()
        self.not_loaded()

    def default(self, rel: str, ctx: Ctx) -> None:
        if rel not in self.used:
            self.load("\0root/" + rel[len(self.app.prefix):], None, "", ctx, rel, ())

    def kernel_methods(self) -> None:
        """Routes on the methods of the kernel itself."""
        for kernel in self.app.kernels:
            if any(self.markers(kernel, f.node) for f in kernel.methods.values()):
                self.controller(kernel, Ctx())

    def not_loaded(self) -> None:
        """Controllers with routes that no import was seen to load: listed, but with nothing sure about their path."""
        before = len(self.routes)
        for cls in self.app.classes:
            if cls not in self.loaded:
                self.class_routes(cls, Ctx(doubt=f"no route file that was read loads {cls.file}"))
        self.orphans = len(self.routes) - before


def _mapping(given) -> dict:
    """The requirements or defaults of a route. What is given but not read stands for every parameter."""
    if isinstance(given, dict):
        return given
    return {} if given is None or given == [] else {"\0unread": True}


def _conditions(node) -> dict:
    """The `<condition>` of an XML route or import."""
    found = [(c.text or "").strip() for c in node if isinstance(c.tag, str) and c.tag.rpartition("}")[2] == "condition"]
    found += [node.get("condition")] if node.get("condition") else []
    return {"condition": " ".join(found)} if found else {}


def _route_values(attr: Attr) -> dict | None:
    if attr.args is None:
        return None
    out, at = {}, 0
    for key, given in attr.args:
        if key is None:
            if at >= len(_POSITIONS):
                at += 1
                continue
            key = _POSITIONS[at]
            at += 1
        out[key] = given
    return out


def _verbs(methods) -> tuple | None:
    """The verbs of a `methods` value: () for every verb, None when not read."""
    if methods is None or methods == "":
        return ()
    if isinstance(methods, str):
        methods = re.split(r"[|,\s]+", methods.strip())
    if isinstance(methods, list) and all(isinstance(m, str) for m in methods):
        return tuple(dict.fromkeys(m.upper() for m in methods if m))
    return None
