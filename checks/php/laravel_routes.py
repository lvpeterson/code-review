"""Which routes an application registers: the files that are loaded, and every registration in them with its groups.

Registrations under a condition are read and marked `optional`; a loop is read when its list is constant; a method
that registers routes is followed from the place that calls it. A registration in any other form (through a macro, with
a computed path, in another loop) is counted with its place and its routes are missing: none is guessed."""
from __future__ import annotations

import re
from typing import NamedTuple

from tree_sitter import Node

from checks.php.laravel_handlers import Handlers
from checks.php.laravel_middleware import entries
from checks.php.laravel_syntax import (CALLS, CLOSURES, Source, body_of, expression, lineage, nodes, params_of,
                                       statements)
from checks.php.laravel_values import ANY, patterns
from checks.php.laravel_version import App
from checks.php.project import Func, Project, _arguments, _value

_VERBS = {"get": ["GET"], "post": ["POST"], "put": ["PUT"], "patch": ["PATCH"], "delete": ["DELETE"],
          "options": ["OPTIONS"], "query": ["QUERY"], "any": ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]}
_SINGLE = frozenset(_VERBS) | {"match", "view", "redirect", "permanentredirect", "inertia", "fallback"}
# name -> (kind, whether the argument is a list of several)
_RESOURCES = {"resource": ("resource", False), "apiresource": ("api", False), "singleton": ("singleton", False),
              "apisingleton": ("apisingleton", False), "resources": ("resource", True),
              "apiresources": ("api", True), "singletons": ("singleton", True),
              "apisingletons": ("apisingleton", True)}
_REGISTERS = _SINGLE | frozenset(_RESOURCES) | {"group", "loadroutesfrom"}
# (method of the controller, verbs, on one record, what is added to the path)
_ACTIONS = {
    "index": (["GET"], False, ""), "create": (["GET"], False, "/create"), "store": (["POST"], False, ""),
    "show": (["GET"], True, ""), "edit": (["GET"], True, "/edit"), "update": (["PUT", "PATCH"], True, ""),
    "destroy": (["DELETE"], True, "")}
_ONE = ("show", "edit", "update")
_OF_KIND = {"resource": tuple(_ACTIONS), "api": ("index", "store", "show", "update", "destroy"),
            "singleton": _ONE, "apisingleton": ("show", "update")}
# change neither what runs before the handler nor which routes there are
_IGNORED = frozenset({"name", "as", "domain", "where", "wherenumber", "wherealpha", "wherealphanumeric", "whereuuid",
                      "whereulid", "wherein", "setwheres", "scopebindings", "withoutscopedbindings", "withtrashed",
                      "missing", "defaults", "block", "withoutblocking", "fallback", "metadata", "setbindingfields",
                      "names", "parameters", "parameter", "shallow", "scoped"})
_SETTINGS = frozenset({"pattern", "patterns", "model", "bind", "resourceverbs", "singularresourceparameters",
                       "resourceparameters", "aliasmiddleware", "middlewaregroup", "pushmiddlewaretogroup",
                       "prependmiddlewaretogroup", "removemiddlewarefromgroup", "macro", "mixin", "current",
                       "currentroutename", "has", "getroutes", "matched", "substitutebindings"})
_LOADS = 500        # route files and group bodies of one application
_ROUTES = 5000
_LINKS = 60
_ENTRIES = 400      # the entries of a list that a loop is read for
_INCLUDES = ("include_expression", "include_once_expression", "require_expression", "require_once_expression")
_OWN_SCOPE = CLOSURES | {"function_definition", "class_declaration", "object_creation_expression"}
# the methods of a provider that the framework calls by itself
_ENTRY_METHODS = frozenset({"register", "boot", "map", "booted", "booting"})


class Context(NamedTuple):
    middleware: tuple = ()
    excluded: tuple = ()
    prefix: str = ""
    namespace: str = ""
    controller: str | None = None
    unknown: tuple = ()
    optional: bool = False      # registered only when a condition holds
    replaced: bool = False      # middleware of it is given twice where the later one may replace the earlier


class Handler(NamedTuple):
    kind: str               # "controller", "closure", "none" (the framework answers) or "unknown"
    cls: str = ""
    method: str = ""        # as written
    func: Func | None = None


class Registration(NamedTuple):
    verbs: list
    path: str
    handler: Handler
    file: str
    line: int
    context: Context
    view: bool = False


def _join(*parts: str) -> str:
    return "/" + "/".join(p.strip("/") for p in parts if p.strip("/"))


def _singular(word: str) -> str:
    if word.endswith("ies"):
        return word[:-3] + "y"
    return word[:-1] if word.endswith("s") else word


def _state() -> dict:
    """What the calls of one chain set. `given` counts how often it was given middleware."""
    return {"middleware": [], "excluded": [], "prefix": "", "namespace": "", "controller": None, "unknown": [],
            "given": 0}


def _span(source: Source, node: Node) -> tuple:
    """Where a call is. The calls of one chain all start at the same place, so its end counts too."""
    return source.rel, node.start_byte, node.end_byte


def registers(source: Source, node: Node, routers: set) -> bool:
    """Whether anything below the node registers a route."""
    for call in nodes(node, "scoped_call_expression", "member_call_expression"):
        name = call.child_by_field_name("name")
        name = source.text(name).lower() if name is not None else ""
        if name == "loadroutesfrom":
            return True
        if name not in _REGISTERS and name != "routes":
            continue
        holder = call.child_by_field_name("scope") or call.child_by_field_name("object")
        for _ in range(_LINKS):     # no further down a chain, so that a long one costs no more than its length
            if holder is None or holder.type not in ("member_call_expression", "scoped_call_expression"):
                break
            holder = holder.child_by_field_name("scope") or holder.child_by_field_name("object")
        if holder is None:
            continue
        written = source.text(holder) if holder.end_byte - holder.start_byte <= 80 else ""
        route = source.facade(holder, "route") or source.variable(holder) in routers \
            or "'router'" in written or '"router"' in written
        if route and name in _REGISTERS or name == "routes" and source.facade(holder, "auth"):
            return True
    return False


class Reader:
    def __init__(self, project: Project, app: App, mine):
        self.project, self.app, self.mine = project, app, mine
        self.found: list[Registration] = []
        self.unread: list[str] = []         # places of registrations that were not read
        self.loaded: set[str] = set()       # files whose statements are read
        self._todo: list = []               # (source, statements, context, router variables, of a provider)
        self._seen: set = set()
        self._done = 0
        self._reached: set = set()          # nodes of the methods that were followed from a call
        self._given = 0                     # how often the chain before a registration gave middleware
        self._methods: dict = {}            # (method, of a provider) -> what holds for every call of it
        self.taken: set = set()             # where the calls are that are listed or reported (`_span`)

    def read(self) -> None:
        if self.app.style == "new":
            self._routing()
        others = self._providers()
        self._drain()
        for source, func, context in others:        # methods that nothing that was read calls
            if func.node.id not in self._reached:
                why = f"{func.qualname}() is not seen to be called, so what stands around its routes is not known"
                context = context._replace(unknown=context.unknown + (f"{why} ({source.at(func.node)})",))
                self._queue(source, statements(body_of(func.node)), context, {"router"}, True)
                self._drain()

    def _drain(self) -> None:
        while self._done < len(self._todo):
            source, body, context, routers, provider = self._todo[self._done]
            self._done += 1
            for statement in body:
                if len(self.found) > _ROUTES:
                    self.unread.append(f"more than {_ROUTES} routes, the rest was not read")
                    return
                self._statement(source, statement, context, routers, provider)
                if not context.optional and _may_leave(source, statement):
                    context = context._replace(optional=True)

    def _queue(self, source: Source, body: list, context: Context, routers: set, provider: bool = False) -> None:
        key = (source.rel, body[0].start_byte if body else -1, context, tuple(sorted(source.bound.items())))
        if key in self._seen:
            return
        if len(self._seen) >= _LOADS:
            self.unread.append(f"{source.rel} (too many route files and groups)")
            return
        self._seen.add(key)
        self._todo.append((source, body, context, routers, provider))

    def _paths(self, source: Source, node: Node | None) -> list[str]:
        """The project files that an expression for a route file may name. Where a part of it is chosen at run time,
        every file that it could name."""
        if node is None:
            return []
        exact = self.project.include_target(node, source.file)
        if exact in self.project.files:
            return [exact]
        out: list[str] = []
        for path in patterns(source, node, self.app.root):
            if ANY not in path:
                found = [path] if path in self.project.files else []
            elif path.endswith(".php") and path.startswith(self.app.root) \
                    and "/" in path[len(self.app.root):].split(ANY)[0]:
                form = re.compile("[^/]*".join(map(re.escape, path.split(ANY))))
                found = [rel for rel in sorted(self.project.files) if form.fullmatch(rel)]
            else:
                found = []
            if not found:
                return []
            out += [rel for rel in found if rel not in out]
        return out

    def _load(self, source: Source, node: Node | None, context: Context, place: Node, routers=frozenset()) -> None:
        paths = self._paths(source, node)
        if not paths:
            self.unread.append(source.at(place))
        for path in paths:
            file = self.project.files[path]
            self.loaded.add(path)
            inside = context
            if file.top.unread:
                self.unread.append(f"{path} (the file was not read in full)")
                inside = context._replace(unknown=context.unknown + (f"{path} was not read in full",))
            self._queue(Source(self.project, file), statements(file.tree.root), inside, set(routers) | {"router"})

    def _closure(self, source: Source, node: Node, context: Context, provider: bool = False) -> None:
        parameters = node.child_by_field_name("parameters")
        routers = {"router"}
        if parameters is not None and parameters.named_children:
            routers.add(source.variable(parameters.named_children[0].child_by_field_name("name")))
        body = body_of(node)
        if node.type == "arrow_function":
            self._expression(source, body, body, context, routers, provider)
        else:
            self._queue(source, statements(body), context, routers, provider)

    # ---------------------------------------------------------------- where routes come from

    def _routing(self) -> None:
        """`withRouting` of bootstrap/app.php (11 and later)."""
        source, node = self.app.configure
        self.loaded.add(source.rel)
        while node.parent is not None and node.parent.type == "member_call_expression" \
                and node.parent.child_by_field_name("object") == node:
            node = node.parent
        names = ("using", "web", "api", "commands", "channels", "pages", "health", "apiPrefix", "then")
        for call in source.chain(node)[1]:
            if call.name != "withrouting":
                continue
            given = {}
            for i, argument in enumerate(_arguments(call.node)):
                label = argument.child_by_field_name("name")
                key = source.text(label) if label is not None else names[i] if i < len(names) else None
                if key not in names or argument.type != "argument":
                    self.unread.append(source.at(call.node))
                    continue
                value = _value(argument)
                if value is not None and value.type != "null":
                    given[key] = value
            prefix = source.string(given["apiPrefix"]) if "apiPrefix" in given else "api"
            for key in ("using", "then"):
                if key in given:
                    if given[key].type in CLOSURES:
                        self._closure(source, given[key], Context())
                    else:
                        self.unread.append(source.at(given[key]))
            for key, context in (("web", Context(("web",))),
                                 ("api", Context(("api",), prefix="{?}" if prefix is None else prefix))):
                # with `then`, Laravel loads these files even beside `using`
                # (Foundation/Configuration/ApplicationBuilder.php withRouting)
                if key in given and ("using" not in given or "then" in given):
                    listed = source.values(given[key])
                    for value in [given[key]] if listed is None else listed:
                        self._load(source, value, context, value)
            if "pages" in given:
                self.unread.append(source.at(given["pages"]))
            if "health" in given:
                path = source.string(given["health"])
                if path is None:
                    self.unread.append(source.at(given["health"]))
                else:
                    self.found.append(Registration(["GET"], _join(path), Handler("none"), source.rel,
                                                   source.line(given["health"]), Context()))

    def _providers(self) -> list:
        """Reads the methods of the providers that the framework calls; gives the others."""
        others = []
        for _, group in sorted(self.project.classes.items()):
            for cls in group:
                if not self.mine(cls.file) or cls.parent is None or not self._is_provider(cls.name):
                    continue
                source = Source(self.project, self.project.files[cls.file])
                self.loaded.add(cls.file)
                for name, func in cls.methods.items():
                    body = body_of(func.node)
                    if body is None or func.file != cls.file:
                        continue
                    context = Context(unknown=(f"{cls.file} was not read in full",)) if func.unread else Context()
                    if func.unread:
                        self.unread.append(f"{cls.file} (a method was not read in full)")
                    if name in _ENTRY_METHODS:
                        self._queue(source, statements(body), context, {"router"}, True)
                    else:
                        others.append((source, func, context))
        return others

    def _is_provider(self, name: str) -> bool:
        return (lineage(self.project, name)[1] or "").lower().endswith("serviceprovider")

    def _follow(self, source: Source, node: Node, context: Context, routers: set) -> bool:
        """`X::m()`, `self::m()` or `$this->m()` where m registers routes: it is read with what surrounds the call."""
        if node.type == "scoped_call_expression":
            name = source.class_name(node.child_by_field_name("scope"))
        elif node.type == "member_call_expression" and source.text(node.child_by_field_name("object")) == "$this":
            cls = source.scope(node).cls
            name = cls.name if cls else None
        else:
            return False
        written = node.child_by_field_name("name")
        cls = self.project.cls(name) if name else None
        if cls is None or written is None or written.type != "name":
            return False
        what, value = self.project._find(cls, source.text(written).lower())
        func = value[0] if what == "found" else None
        if func is None or not self.mine(func.file) or body_of(func.node) is None:
            return False
        file = self.project.files[func.file]
        inner = Source(self.project, file)
        provider = self._is_provider(name)
        key = (func.node.id, provider)
        if key not in self._methods:        # the body is read once, however many calls there are
            written = None
            if provider or registers(inner, body_of(func.node), {"router"}):
                written = {inner.variable(n.child_by_field_name("left")) for n in
                           nodes(func.node, "assignment_expression", "augmented_assignment_expression")}
            self._methods[key] = written
        written_again = self._methods[key]
        if written_again is None:
            return False
        args = source.arguments(node)
        given = {p.name: source.string(a) for p, a in zip(func.params, args) if a is not None and not p.by_ref}
        inner.bound = {k: v for k, v in given.items() if v is not None and k not in written_again}
        passed = {p.name for p, a in zip(func.params, args) if a is not None and source.variable(a) in routers}
        if func.unread:
            context = context._replace(unknown=context.unknown + (f"{func.file} was not read in full",))
        self._reached.add(func.node.id)
        self.taken.add(_span(source, node))
        self.loaded.add(func.file)
        self._queue(inner, statements(body_of(func.node)), context, {"router"} | passed, provider)
        return True

    # ---------------------------------------------------------------- statements

    def _statement(self, source: Source, statement: Node, context: Context, routers: set, provider: bool) -> None:
        node = expression(statement)
        if node is None and statement.type == "return_statement":
            node = next((c for c in statement.named_children if c.type != "comment"), None)
            if node is None:
                return
        if node is not None:
            self._expression(source, node, statement, context, routers, provider)
            return
        if statement.type == "if_statement":
            self._branches(source, statement, context._replace(optional=True), routers, provider)
        elif statement.type in ("compound_statement", "colon_block"):
            self._queue(source, statements(statement), context, routers, provider)
        elif statement.type == "foreach_statement" and self._loop(source, statement, context, routers, provider):
            return
        elif registers(source, statement, routers) or not provider and any(True for _ in nodes(statement, *_INCLUDES)):
            self.unread.append(source.at(statement))

    def _branches(self, source: Source, statement: Node, context: Context, routers: set, provider: bool) -> None:
        for part in [statement, *statement.children_by_field_name("alternative")]:
            condition = part.child_by_field_name("condition")
            if condition is not None and registers(source, condition, routers):
                self.unread.append(source.at(condition))
            body = part.child_by_field_name("body")
            if body is None:
                continue
            if body.type in ("compound_statement", "colon_block"):
                self._queue(source, statements(body), context, routers, provider)
            else:
                self._queue(source, [body], context, routers, provider)

    def _loop(self, source: Source, statement: Node, context: Context, routers: set, provider: bool) -> bool:
        """A loop over a constant list: its body is read once for each entry. False for any other loop."""
        parts = [c for c in statement.named_children if c.type != "comment"]
        body = statement.child_by_field_name("body")
        if len(parts) != 3 or body is None:
            return False
        holders = parts[1].named_children if parts[1].type == "pair" else [parts[1]]
        if any(h.type != "variable_name" for h in holders):
            return False
        items = source.items(parts[0])
        if items is None or len(items) > _ENTRIES:
            return False
        names = [source.variable(h) for h in holders]
        rounds = []
        for i, (key, value) in enumerate(items):
            texts = [source.string(value)]
            if len(names) == 2:
                texts.insert(0, str(i) if key is None else source.string(key))
            if None in texts:
                return False
            rounds.append(dict(zip(names, texts)))
        inside = statements(body) if body.type in ("compound_statement", "colon_block") else [body]
        for bound in rounds:
            self._queue(Source(self.project, source.file, {**source.bound, **bound}), inside, context, routers,
                        provider)
        return True

    def _expression(self, source: Source, node: Node, statement: Node, context: Context, routers: set,
                    provider: bool) -> None:
        if node.type == "assignment_expression":
            node = node.child_by_field_name("right")
            why = f"the route is kept in a variable, which may add to it ({source.at(statement)})"
            kept, before = True, len(self.found)
        else:
            kept = False
        if node.type in _INCLUDES:
            target = next((c for c in node.named_children if c.type != "comment"), None)
            if not provider or target is not None and ("routes" in source.text(target)
                                                       or any("routes/" in p for p in self._paths(source, target))):
                self._load(source, target, context, statement, routers)
            return
        base, calls = source.chain(node)
        if base is not None and calls and (source.facade(base, "route") or source.variable(base) in routers):
            if kept:
                context = context._replace(unknown=context.unknown + (why,))
            self._chain(source, calls, context, routers)
            return
        if base is not None and len(calls) == 1 and self._follow(source, node, context, routers):
            return
        if provider and base is not None and calls and source.text(base) == "$this" and len(calls) == 1:
            args = calls[0].args
            if calls[0].name == "routes" and len(args) == 1 and args[0] is not None and args[0].type in CLOSURES:
                self._closure(source, args[0], context, True)
                return
            if calls[0].name == "loadroutesfrom" and len(args) == 1:
                self.taken.add(_span(source, calls[0].node))
                self._load(source, args[0], context, statement)
                return
        if registers(source, statement, routers) or not provider and self._helper_call(source, node):
            self.unread.append(source.at(statement))

    def _helper_call(self, source: Source, node: Node) -> bool:
        """A call in a route file that may register routes where they are not seen."""
        if node.type == "scoped_call_expression":
            name = source.class_name(node.child_by_field_name("scope")) or ""
            return self.project.cls(name) is None and not name.lower().startswith("illuminate\\") \
                and "\\" in name
        if node.type not in CALLS:
            return False
        written = node.child_by_field_name("function" if node.type == "function_call_expression" else "name")
        return written is not None and "route" in source.text(written).lower()

    def _chain(self, source: Source, calls: list, context: Context, routers: set) -> None:
        state = _state()
        for i, call in enumerate(calls):
            if call.name in _SINGLE or call.name in _RESOURCES or call.name == "group":
                self.taken.add(_span(source, call.node))
            if call.name in _SINGLE or call.name in _RESOURCES:
                self._given = state["given"]
                return self._register(source, call, calls[i + 1:], self._merged(context, state))
            if call.name == "group":
                return self._group(source, call, context, state, routers)
            if len(calls) == 1 and call.name in _SETTINGS:
                return
            if not self._modify(source, call, state):
                if i == 0 and len(calls) == 1:
                    break
                state["unknown"].append(f"{call.name or 'a computed'}() is a method the reader does not know "
                                        f"({source.at(call.node)})")
        if state["unknown"] or len(calls) == 1 and calls[0].name not in _IGNORED:
            self.unread.append(source.at(calls[0].node))

    def _modify(self, source: Source, call, state: dict) -> bool:
        """A call that sets something of a group or a route. False when the reader does not know it."""
        name, args = call.name, call.args
        if name in ("middleware", "withoutmiddleware"):
            target = state["middleware" if name == "middleware" else "excluded"]
            for arg in args or [None]:
                target += entries(source, arg)
            state["given"] += name == "middleware"
        elif name == "can":
            state["given"] += 1
            state["middleware"].append("can:")
        elif name == "prefix":
            text = source.string(args[0]) if len(args) == 1 else None
            state["prefix"] = _join("{?}" if text is None else text, state["prefix"])
        elif name == "namespace":
            state["namespace"] = self._namespace(source, args[0] if len(args) == 1 else None)
        elif name == "controller":
            state["controller"] = (source.class_name(args[0]) if len(args) == 1 else None) or "{?}"
        else:
            return name in _IGNORED
        return True

    def _namespace(self, source: Source, node: Node | None) -> str:
        if node is not None and node.type == "binary_expression":
            left = node.child_by_field_name("left")
            right = source.string(node.child_by_field_name("right"))
            if right is not None and source.text(left) == "$this->namespace":
                return self._namespace(source, left) + right
        if node is not None and node.type == "member_access_expression" and source.text(node) == "$this->namespace":
            cls = source.scope(node).cls
            prop = cls.props.get("namespace") if cls else None
            if prop is None or prop.default is None or prop.default.type == "null":
                return ""
            node = prop.default
        if node is not None and node.type == "null":
            return ""
        text = source.string(node)
        return "{?}" if text is None else text

    def _merged(self, context: Context, state: dict) -> Context:
        namespace = state["namespace"]
        if namespace.startswith("\\"):
            namespace = namespace.strip("\\")
        else:
            namespace = "\\".join(p.strip("\\") for p in (context.namespace, namespace) if p)
        prefix = "/".join(p.strip("/") for p in (context.prefix, state["prefix"]) if p.strip("/"))
        return Context(context.middleware + tuple(state["middleware"]), context.excluded + tuple(state["excluded"]),
                       prefix, namespace, state["controller"] or context.controller,
                       (context.unknown + tuple(state["unknown"][:3]))[:6], context.optional,
                       context.replaced or state["given"] > 1)

    def _group(self, source: Source, call, context: Context, state: dict, routers: set) -> None:
        args = call.args
        if len(args) == 2:
            items = source.items(args[0])
            if items is None:
                state["unknown"].append(f"the attributes of a group could not be read ({source.at(call.node)})")
                state["middleware"].append(None)
            for key, value in items or ():
                label = source.literal(key) if key is not None else None
                if label in ("middleware", "prefix", "namespace", "controller", "as", "domain", "where"):
                    fake = type(call)(label, [value], call.node)
                    self._modify(source, fake, state)
                elif label == "excluded_middleware":
                    state["excluded"] += entries(source, value)
                else:
                    state["unknown"].append(f"a group attribute that is not known ({source.at(call.node)})")
        body = args[-1] if 1 <= len(args) <= 2 else None
        merged = self._merged(context, state)
        if body is not None and body.type in CLOSURES:
            self._closure(source, body, merged)
        else:
            self._load(source, body, merged, call.node, routers)

    # ---------------------------------------------------------------- one registration

    def _register(self, source: Source, call, after: list, context: Context) -> None:
        if call.name in _RESOURCES:
            return self._resource(source, call, after, context)
        state = _state()
        before = state["given"] = self._given
        for step in after:
            if not self._modify(source, step, state) or step.name in ("namespace", "controller"):
                state["unknown"].append(f"{step.name or 'a computed'}() is a method the reader does not know "
                                        f"({source.at(step.node)})")
        args, name = list(call.args), call.name
        verbs, action = _VERBS.get(name), None
        if name == "match":
            listed = source.values(args[0]) if args else None
            texts = [source.string(v) for v in ([args[0]] if listed is None and args else listed or ())]
            verbs = [t.upper() for t in texts if t] if texts and None not in texts else None
            args = args[1:]
            if verbs is None:
                self.unread.append(source.at(call.node))
                return
        if name == "fallback":
            path, args = "{fallback}", [None, *args]
        else:
            path = source.string(args[0]) if args else None
        if path is None:
            self.unread.append(source.at(call.node))
            return
        if name in ("view", "inertia"):
            handler, verbs = Handler("none"), ["GET"]
        elif name in ("redirect", "permanentredirect"):
            handler, verbs = Handler("none"), _VERBS["any"]
        else:
            action = args[1] if len(args) > 1 else None
            handler = self._action(source, action, context, state)
            verbs = verbs or ["GET"]
        state["given"] = before + state.pop("keyed", 0)
        merged = self._merged(context, state)
        self.found.append(Registration(verbs, _join(merged.prefix, path), handler, source.rel,
                                       source.line(call.node), merged, name in ("view", "inertia")))

    def _action(self, source: Source, node: Node | None, context: Context, state: dict) -> Handler:
        items = source.items(node)
        if items is not None and any(key is not None for key, _ in items):
            keyed = {source.literal(key): value for key, value in items if key is not None}
            if len(keyed) != len(items) or not set(keyed) <= {"uses", "middleware", "as"}:
                return Handler("unknown")
            if "middleware" in keyed:
                state["middleware"] += entries(source, keyed["middleware"])
                state["keyed"] = 1
            node = keyed.get("uses")
            items = source.items(node)
        if node is None:
            return Handler("unknown")
        if node.type in CLOSURES:
            return Handler("closure", func=source.scope(node))
        if items is not None:
            if len(items) != 2 or any(key is not None for key, _ in items):
                return Handler("unknown")
            cls, method = source.class_name(items[0][1]), source.string(items[1][1])
            return Handler("controller", cls, method) if cls and method else Handler("unknown")
        text = source.string(node)
        if text is None:
            return Handler("unknown")
        constant = node.type == "class_constant_access_expression"
        cls, at, method = text.partition("@")
        if not at:
            if context.controller and not constant:
                return Handler("controller", context.controller, text)
            method = "__invoke"
        if not constant:
            namespace = context.namespace
            if cls.startswith("\\"):
                cls = cls[1:]
            elif namespace and not cls.lower().startswith(namespace.lower() + "\\"):
                cls = f"{namespace}\\{cls}"
        return Handler("controller", cls, method)

    def _resource(self, source: Source, call, after: list, context: Context) -> None:
        kind, several = _RESOURCES[call.name]
        args = call.args
        if several:
            pairs = source.items(args[0]) if args else None
            pairs = [(source.string(k) if k is not None else None, v) for k, v in pairs or ()]
            options = args[1] if len(args) > 1 else None
        else:
            pairs = [(source.string(args[0]) if args else None, args[1] if len(args) > 1 else None)]
            options = args[2] if len(args) > 2 else None
        if not pairs or any(name is None or controller is None for name, controller in pairs):
            self.unread.append(source.at(call.node))
            return
        state = _state()
        state["given"] = self._given
        limits: dict = {"only": None, "except": set(), "for": [], "without": [], "extra": set()}

        def names(values: list) -> list | None:
            listed = source.values(values[0]) if len(values) == 1 else None
            texts = [source.string(v) for v in (values if listed is None else listed)]
            return None if None in texts else texts

        def limit(key: str, values: list, node: Node) -> None:
            texts = names(values)
            if texts is None:
                state["unknown"].append(f"only/except of a resource could not be read ({source.at(node)})")
            elif key == "only":
                limits["only"] = set(texts)
            else:
                limits["except"] |= set(texts)

        if options is not None:
            items = source.items(options)
            for key, value in items or ():
                label = source.literal(key) if key is not None else None
                if label in ("only", "except"):
                    limit(label, [value], options)
                elif label in ("middleware", "excluded_middleware"):
                    state["middleware" if label == "middleware" else "excluded"] += entries(source, value)
                    state["given"] += label == "middleware"
                elif label not in ("names", "parameters", "as", "shallow", "wheres"):
                    items = None
                    break
            if items is None:
                state["unknown"].append(f"the options of a resource could not be read ({source.at(call.node)})")
        for step in after:
            if step.name in ("only", "except"):
                limit(step.name, step.args, step.node)
            elif step.name in ("middlewarefor", "withoutmiddlewarefor") and len(step.args) == 2:
                texts = names(step.args[:1])
                if texts is None:
                    state["unknown"].append(f"{step.name}() could not be read ({source.at(step.node)})")
                else:
                    state["given"] += step.name == "middlewarefor"
                    limits["for" if step.name == "middlewarefor" else "without"].append(
                        (set(texts), entries(source, step.args[1])))
            elif step.name in ("creatable", "destroyable"):
                limits["extra"].add(step.name)
            elif not self._modify(source, step, state) or step.name in ("namespace", "controller"):
                state["unknown"].append(f"{step.name or 'a computed'}() is a method the reader does not know "
                                        f"({source.at(step.node)})")
        merged = self._merged(context, state)
        actions = list(_OF_KIND[kind])
        if "creatable" in limits["extra"]:
            actions += ["create", "store", "destroy"]
        elif "destroyable" in limits["extra"]:
            actions.append("destroy")
        for name, controller in pairs:
            cls = source.string(controller)
            if cls is not None and controller.type != "class_constant_access_expression" and context.namespace:
                cls = cls[1:] if cls.startswith("\\") else f"{context.namespace}\\{cls}"
            parts = name.strip("/").split(".")
            base = "".join(f"{p}/{{{_singular(p)}}}/" for p in parts[:-1]) + parts[-1]
            record = "" if "singleton" in kind else f"/{{{_singular(parts[-1].rpartition('/')[2])}}}"
            for action in actions:
                if limits["only"] is not None and action not in limits["only"] or action in limits["except"]:
                    continue
                verbs, on_one, suffix = _ACTIONS[action]
                own = merged
                for wanted, extra in limits["for"]:
                    if action in wanted:
                        own = own._replace(middleware=own.middleware + tuple(extra))
                for wanted, extra in limits["without"]:
                    if action in wanted:
                        own = own._replace(excluded=own.excluded + tuple(extra))
                path = _join(own.prefix, base, record if on_one else "", suffix)
                handler = Handler("controller", cls, action) if cls else Handler("unknown")
                self.found.append(Registration(verbs, path, handler, source.rel, source.line(call.node), own))


def _may_leave(source: Source, statement: Node) -> bool:
    """Whether the rest of the file or function may not run after this statement."""
    node = expression(statement)
    if node is not None and node.type == "function_call_expression":
        name = node.child_by_field_name("function")
        return source.text(name).lstrip("\\").lower() in ("abort", "abort_if", "abort_unless")
    todo = [statement]
    while todo:
        part = todo.pop()
        if part.type in ("return_statement", "exit_statement", "throw_expression", "goto_statement") \
                or Handlers.dies(source, part):
            return True
        if part.type not in _OWN_SCOPE:     # what is left inside a function or class leaves only that
            todo += part.named_children
    return False


# ------------------------------------------------------------------ what was not listed

_ADDS_ROUTES = _REGISTERS | {"addroute"}
# what a file that may register a route holds
_MAY_ADD = re.compile(rb"(?:->|::)\s*(?:" + "|".join(sorted(_ADDS_ROUTES)).encode() + rb"|path)\s*\(|route|"
                      rb"#\[\s*(?:\w+\\)*(?:get|post|put|patch|delete|options|any)\b", re.I)
_ROUTER_TYPES = frozenset({"illuminate\\routing\\router", "illuminate\\contracts\\routing\\registrar",
                           "illuminate\\routing\\routeregistrar"})
_STATIC_PAGES = {"folio": ("path", "route"), "volt": ("route",)}      # packages that add routes by a facade
_ROUTER_ARGUMENT = re.compile(r"""\(\s*(?:['"]router['"]|\\?(?:[\w\\]*\\)?(?:Router|Registrar)::class)\s*[,)]|"""
                              r"""\[\s*['"]router['"]\s*\]|->\s*router\b""")
_VERB_ATTRIBUTES = frozenset({"get", "post", "put", "patch", "delete", "options", "any", "route"})


def _routers(source: Source, root: Node) -> set:
    """The variables of a file that may hold the router."""
    found = {"router"}
    for node in nodes(root, "simple_parameter", "assignment_expression", "scoped_call_expression",
                      "member_call_expression"):
        if node.type == "simple_parameter":
            kind = node.child_by_field_name("type")
            if kind is not None and (source.class_name(next(iter(kind.named_children), kind)) or "").lower() \
                    in _ROUTER_TYPES:
                found.add(source.variable(node.child_by_field_name("name")))
        elif node.type == "assignment_expression":
            right = node.child_by_field_name("right")
            if right.end_byte - right.start_byte <= 200 and _ROUTER_ARGUMENT.search(source.text(right)):
                found.add(source.variable(node.child_by_field_name("left")))
        else:
            # `callAfterResolving('router', function ($r) {...})`: what the closure is given is the router
            args = source.arguments(node)
            first = args[0] if args else None
            if first is not None and first.end_byte - first.start_byte <= 80 \
                    and source.text(first).strip("'\"\\").rpartition("\\")[2].lower() in ("router", "router::class"):
                for closure in args[1:]:
                    if closure is not None and closure.type in CLOSURES:
                        parameters = closure.child_by_field_name("parameters")
                        for p in parameters.named_children if parameters is not None else ():
                            found.add(source.variable(p.child_by_field_name("name")))
    return found


def _on_router(source: Source, call: Node, routers: set) -> bool:
    holder = call.child_by_field_name("scope") or call.child_by_field_name("object")
    for _ in range(_LINKS):     # no further down a chain, so that a long one costs no more than its length
        if holder is None:
            return False
        if holder.end_byte - holder.start_byte <= 200 and _ROUTER_ARGUMENT.search(source.text(holder)):
            return True
        if holder.type not in ("member_call_expression", "scoped_call_expression"):
            return source.facade(holder, "route") or source.variable(holder) in routers
        holder = holder.child_by_field_name("scope") or holder.child_by_field_name("object")
    return True


_SCALARS = frozenset({"integer", "float", "null", "boolean"})
# the chains of these helpers of the framework hand out no router, and nor do these facades by their short names
_NO_ROUTER_HELPERS = frozenset({"cache", "collect", "config", "cookie", "logger", "redirect", "request", "response",
                                "session"})
_ALIASES = frozenset({"app", "arr", "artisan", "auth", "blade", "broadcast", "bus", "cache", "config", "context",
                      "cookie", "crypt", "date", "db", "eloquent", "event", "file", "gate", "hash", "http", "js",
                      "lang", "log", "mail", "notification", "number", "password", "process", "queue",
                      "ratelimiter", "redirect", "redis", "request", "response", "schema", "session", "storage",
                      "str", "url", "validator", "view", "vite"})
_FRAMEWORKS = ("illuminate\\", "symfony\\", "guzzlehttp\\", "psr\\", "carbon\\")
_MODELS = frozenset({"illuminate\\database\\eloquent\\model", "illuminate\\foundation\\auth\\user",
                     "illuminate\\database\\eloquent\\relations\\pivot"})
_CHAINED = ("member_call_expression", "nullsafe_member_call_expression", "scoped_call_expression")


def _something_else(source: Source, name: str | None, method: str) -> bool:
    """Whether an object of this class is surely no router: the project's class has the method itself or is a model,
    or it is a class of the framework or of a library that is not a router."""
    if name is None:
        return False
    cls = source.project.cls(name)
    if cls is not None and source.project._find(cls, method)[0] == "found":
        return True
    outer = (lineage(source.project, name)[1] or "").lower()
    if outer in _MODELS:
        return True
    return outer.startswith(_FRAMEWORKS) and outer not in _ROUTER_TYPES \
        and outer != "illuminate\\support\\facades\\route"


def _known_object(source: Source, call: Node, method: str) -> bool:
    """Whether what a method is called on is known to be something else than a router."""
    direct = base = call.child_by_field_name("scope") or call.child_by_field_name("object")
    for _ in range(_LINKS):
        if base is None or base.type not in _CHAINED:
            break
        base = base.child_by_field_name("scope") or base.child_by_field_name("object")
    if base is None:
        return False
    if base.type == "function_call_expression":
        written = source.text(base.child_by_field_name("function")).lstrip("\\").lower()
        return written in _NO_ROUTER_HELPERS and written not in source.project.functions
    if base.type == "parenthesized_expression":
        made = next(iter(base.named_children), None)
        if made is None or made.type != "object_creation_expression":
            return False
        written = next((c for c in made.named_children if c.type in ("name", "qualified_name")), None)
        return _something_else(source, source.class_name(written), method)
    if base.type in ("name", "qualified_name", "relative_scope"):
        name = source.class_name(base)
        if name is not None and name.lower() in _ALIASES and source.project.cls(name) is None:
            return True
        return _something_else(source, name, method)
    scope = source.scope(call)
    if base.type == "variable_name":
        if source.text(base) == "$this":
            return base == direct and scope.cls is not None \
                and source.project._find(scope.cls, method)[0] == "found"
        param = params_of(scope).get(source.variable(base))
        return _something_else(source, param.type if param else None, method)
    if base.type == "member_access_expression" and scope.cls is not None \
            and source.text(base.child_by_field_name("object")) == "$this":
        name = source.text(base.child_by_field_name("name"))
        prop = scope.cls.props.get(name)
        kind = prop.type if prop is not None else None
        constructor = scope.cls.methods.get("__construct")
        if kind is None and constructor is not None:
            param = params_of(constructor).get(name)
            kind = param.type if param and param.promoted else None
        return _something_else(source, kind, method)
    return False


def _path(source: Source, node: Node) -> bool:
    """Whether an argument may be the path of a route."""
    if node.type in _SCALARS or node.type == "array_creation_expression" or node.type in CLOSURES:
        return False
    return not (node.type == "class_constant_access_expression" and source.text(node).lower().endswith("::class"))


def _handler(source: Source, node: Node, path: Node | None) -> bool:
    """Whether an argument may be what answers a route."""
    if node.type in _SCALARS:
        return False
    if node.type == "array_creation_expression":
        items = source.items(node)
        if items is None:
            return True
        if any(key is not None for key, _ in items):
            return any(key is not None and source.literal(key) == "uses" or value.type in CLOSURES
                       for key, value in items)
        return len(items) == 2
    if node.type in ("string", "encapsed_string"):
        text = source.literal(node)
        if text is None or "@" in text or "\\" in text or text.endswith("Controller"):
            return True
        return path is not None and ("/" in source.text(path) or "{" in source.text(path))
    return True


def _shape(source: Source, name: str, node: Node) -> bool:
    """Whether the arguments of a call are those of a registration: a path with a handler, or a group."""
    given = list(_arguments(node))
    args = [a if a.type != "argument" else _value(a) for a in given]
    if any(a is not None and a.type == "variadic_unpacking" for a in args):
        return True
    if not args or None in args:
        return False
    if name == "group":
        last = args[-1]
        if last.type in CLOSURES or len(args) == 2 and args[0].type == "array_creation_expression":
            return True
        if len(args) == 2:
            return last.type in ("variable_name", "member_access_expression", "function_call_expression")
        text = source.text(last).lower() if last.end_byte - last.start_byte <= 200 else ""
        return len(args) == 1 and (last.type in ("variable_name", "member_access_expression")
                                   or "route" in text or ".php" in text)
    if name in ("resources", "apiresources", "singletons", "apisingletons"):
        first = args[0]
        if first.type == "array_creation_expression":
            items = source.items(first)
            return items is None or any(key is not None and value.type not in _SCALARS for key, value in items)
        return first.type not in _SCALARS and first.type not in ("string", "encapsed_string")
    if name == "fallback":
        return len(args) == 1 and _handler(source, args[0], None)
    if len(args) < 2:
        return False
    if name == "addroute":
        return True
    if name == "match":
        return len(args) > 2 and _path(source, args[1]) and _handler(source, args[2], args[1])
    if name in _RESOURCES:
        return _path(source, args[0]) and args[1].type not in _SCALARS | CLOSURES | {"array_creation_expression"}
    if name in ("view", "inertia", "redirect", "permanentredirect"):
        return args[0].type in ("string", "encapsed_string") and "/" in source.text(args[0]) \
            and args[1].type not in _SCALARS
    return _path(source, args[0]) and _handler(source, args[1], args[0])


def _registration_like(source: Source, node: Node, routers: set) -> bool:
    """Whether a call or an attribute may register a route."""
    if node.type == "attribute":
        written = next((c for c in node.named_children if c.type in ("name", "qualified_name")), None)
        name = (source.class_name(written) or "").lower()
        return name.rpartition("\\")[2] in _VERB_ATTRIBUTES and not name.startswith("illuminate\\") \
            and source.project.cls(name) is None
    name = node.child_by_field_name("name")
    name = source.text(name).lower() if name is not None else ""
    if node.type == "scoped_call_expression":
        if name == "routes":
            return True
        package = (source.class_name(node.child_by_field_name("scope")) or "").lower().rpartition("\\")[2]
        if package in _STATIC_PAGES:
            return name in _STATIC_PAGES[package]
    if name == "loadroutesfrom":
        return True
    if name not in _ADDS_ROUTES:
        return False
    if _on_router(source, node, routers):
        return next(iter(_arguments(node)), None) is not None
    holder = node.child_by_field_name("object")
    if name == "singleton" and holder is not None and source.text(holder) in ("$this->app", "$app", "app()"):
        return False        # the container's, not a resource
    return _shape(source, name, node) and not _known_object(source, node, name)


def unlisted(project: Project, readers: list, apart: list) -> list:
    """Places that may register a route and are not on the list: whatever no reader took, in any file of the
    repository but tests, vendor/ and the files of `apart`, which are reported as a whole."""
    taken = set().union(*(reader.taken for reader in readers))
    skipped = set(apart)
    out = []
    for rel, file in sorted(project.files.items()):
        if rel in skipped or {"tests", "vendor"} & set(rel.split("/")[:-1]) or not _MAY_ADD.search(file.tree.text):
            continue
        source = Source(project, file)
        routers = _routers(source, file.tree.root)
        for node in nodes(file.tree.root, "scoped_call_expression", "member_call_expression",
                          "nullsafe_member_call_expression", "attribute"):
            if _span(source, node) not in taken and _registration_like(source, node, routers):
                out.append(source.at(node.child_by_field_name("name") or node))
    return list(dict.fromkeys(out))
