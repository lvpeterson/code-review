"""What the middleware names of one application stand for, and what each of them says about a login.

An entry is the text Laravel holds, `name` or `name:parameters`, or None for one that could not be read. Each entry
becomes `Item`s: "login" (the framework's login middleware, named but not proven to hold), "absent" (no login check)
or "maybe" (may be a check, or not understood)."""
from __future__ import annotations

import re
from typing import NamedTuple

from tree_sitter import Node

from checks.php.laravel_guards import busy_constructor, passes, private_only
from checks.php.laravel_syntax import CLOSURES, Source, body_of, expression, lineage, statements
from checks.php.laravel_values import class_constant, constant_variable
from checks.php.laravel_version import App
from checks.php.parse import _preorder
from checks.php.project import Project, _arguments, _value

# What the listing rests on, read in the framework's source (branches 8.x to 13.x; BASE is
# https://github.com/laravel/framework/blob/13.x/src/Illuminate):
#  BASE/Routing/MiddlewareNameResolver.php -- a group by its whole name, else an alias with its parameters
#  BASE/Routing/Router.php -- `withoutMiddleware` takes out the same text, and subclasses of an excluded class
#  BASE/Routing/Route.php -- Route::middleware adds; HasMiddleware replaces the constructor's; from 13 the attributes
#      of Routing/Attributes/Controllers are added, and #[WithoutMiddleware] excludes
#  BASE/Routing/RouteRegistrar.php -- a second middleware() replaces; the chain's wins over a resource's options
#  BASE/Routing/RouteGroup.php -- nested groups merge their middleware
#  BASE/Routing/PendingResourceRegistration.php, ResourceRegistrar.php -- middlewareFor replaces for its method
#  BASE/Routing/RouteCollection.php -- the same verb and path again replaces the route
#  BASE/Routing/RouteFileRegistrar.php -- a route file also has `$router`
#  BASE/Foundation/Configuration/Middleware.php -- replacements only in what a group starts with; removals there
#      before prepends and appends
#  BASE/Foundation/Configuration/ApplicationBuilder.php -- withRouting puts `web` and `api` around the files
#  BASE/Foundation/Http/Kernel.php -- `$middlewareAliases` from 10, `$routeMiddleware` in all
#  BASE/Routing/FiltersControllerMiddleware.php -- what `only` and `except` leave out
_MW = "illuminate\\auth\\middleware\\"
AUTHENTICATE = _MW + "authenticate"
_LOGINS = frozenset({AUTHENTICATE, _MW + "authenticatewithbasicauth"})
# can, verified, password.confirm: each may refuse a visitor
_MAYBE = frozenset({_MW + "authorize", _MW + "ensureemailisverified", _MW + "requirepassword"})
_DEFAULT_ALIASES = {
    "auth": _MW + "Authenticate", "auth.basic": _MW + "AuthenticateWithBasicAuth", "can": _MW + "Authorize",
    "auth.session": "Illuminate\\Session\\Middleware\\AuthenticateSession",
    "cache.headers": "Illuminate\\Http\\Middleware\\SetCacheHeaders", "guest": _MW + "RedirectIfAuthenticated",
    "password.confirm": _MW + "RequirePassword", "verified": _MW + "EnsureEmailIsVerified",
    "precognitive": "Illuminate\\Foundation\\Http\\Middleware\\HandlePrecognitiveRequests",
    "signed": "Illuminate\\Routing\\Middleware\\ValidateSignature",
    "throttle": "Illuminate\\Routing\\Middleware\\ThrottleRequests"}
# code of other packages that is known to ask for no login
_HARMLESS = frozenset({"fruitcake\\cors\\handlecors", "fideloper\\proxy\\trustproxies",
                       "laravel\\sanctum\\http\\middleware\\ensurefrontendrequestsarestateful"})
_LOGS_IN = re.compile(rb"\b(?:login|loginusingid|onceusingid|once|setuser|viarequest|remoteuser)\s*\(", re.I)
_RUNTIME = re.compile(rb"\b(aliasmiddleware|middlewaregroup|pushmiddlewaretogroup|prependmiddlewaretogroup|"
                      rb"appendmiddlewaretogroup|removemiddlewarefromgroup|pushmiddleware|prependmiddleware)\s*\(\s*"
                      rb"(?:['\"]([\w.:\\-]{0,100})['\"])?", re.I)
# whole lists set at run time, and middleware put on routes that are registered already
_REPLACES = re.compile(rb"\b(?:setMiddlewareGroups|setGlobalMiddleware|setMiddlewareAliases|"
                       rb"syncMiddlewareToRouter)\s*\(", re.I)
_REACHES_ROUTES = re.compile(rb"\b(?:getRoutes|getByName|getByAction)\s*\(", re.I)
_ADDS = re.compile(rb"->\s*middleware\s*\(", re.I)
# a provider, a route file or the bootstrap file that goes through the registered routes, or takes from them
_GOES_THROUGH = re.compile(rb"\b(?:getRoutes|getByName|getByAction)\s*\(|"
                           rb"\brouter(?:['\"]\s*[)\]])?\s*->\s*routes\b(?!\s*\()", re.I)
_TAKES = re.compile(rb"withoutMiddleware|setAction", re.I)
_SETS_UP = re.compile(rb"\bextends\s+[\\\w]*ServiceProvider\b")
_REGISTERING = frozenset({"get", "post", "put", "patch", "delete", "options", "any", "match", "resource",
                          "apiresource", "resources", "apiresources", "singleton", "apisingleton", "view",
                          "redirect", "permanentredirect", "fallback", "group"})
_OF_ROUTES = frozenset({"getroutes", "getbyname", "getbyaction", "current", "getcurrentroute"})
# the drivers that the framework and its own packages bring; anything else is code of the project or a package
_DRIVERS = frozenset({"session", "token", "sanctum", "passport"})
_OWN_DRIVER = re.compile(
    rb"(?:\bviaRequest|(?:\bAuth::|\bauth\(\s*\)\s*->|\$(?:this->)?auth\s*->|\[\s*['\"]auth['\"]\s*\]\s*->|"
    rb"\b(?:app|resolve)\(\s*['\"]auth['\"]\s*\)\s*->)\s*extend)\s*\(\s*(?:['\"]([\w.\-]{0,100})['\"]\s*,)?",
    re.I)
_MANAGER = re.compile(rb"\b(?:AuthManager|Auth\\Factory)\b")
_EXTENDS = re.compile(rb"->\s*extend\s*\(")
# the guards, or the default one, set while the application runs
_GUARDS_SET = re.compile(rb"(?:\bconfig\s*\(\s*\[|(?:\bConfig::|\bconfig\(\s*\)\s*->)\s*set\s*\(\s*\[?)"
                         rb"\s*['\"]auth(?:['\"]|\.(?:guards|defaults))", re.I)
_DEFAULT_SET = re.compile(rb"\b(?:shouldUse|setDefaultDriver)\s*\(", re.I)
# what, bound another way, can run anything before a route
_ROUTING_BINDINGS = frozenset({"router", "illuminate\\routing\\router"})
_KERNEL = "illuminate\\contracts\\http\\kernel"
# the calls of `withMiddleware` that cannot take a login away, nor add one
_OTHER_SETUP = frozenset({"statefulapi", "throttleapi", "throttlewithredis", "validatecsrftokens", "redirectgueststo",
                          "redirectusersto", "redirectto", "trustproxies", "trusthosts", "encryptcookies",
                          "trimstrings", "convertemptystringstonull", "preventrequestsduringmaintenance", "priority",
                          "appendtoprioritylist", "prependtoprioritylist", "authenticatesessions"})


class Item(NamedTuple):
    kind: str
    why: str
    cls: str = ""               # lower case
    params: str = ""
    family: frozenset = frozenset()     # the class and what it extends
    lead: bool = False          # the reason the reader wants first
    loose: bool = False         # a login class that changes more than where a visitor is sent
    takes: bool = False         # something that may take a login off again


def entries(source: Source, node: Node | None) -> list:
    """The middleware that an expression names: a name, a class, `X::using(...)` or a list of these. What a variable
    or a class constant holds is worked out once."""
    if node is None or node.type not in ("variable_name", "class_constant_access_expression"):
        return _entries(source, node)
    if node.type == "variable_name":
        held = constant_variable(source, node)
    else:
        held = class_constant(source, node)
    if held is None:
        return _entries(source, node)
    done = source.project.__dict__.setdefault("_laravel_entries", {})
    key = (source.rel, held.start_byte, held.end_byte, tuple(sorted(source.bound.items())))
    if key not in done:
        done[key] = _entries(source, node)
    return list(done[key])


def _entries(source: Source, node: Node | None) -> list:
    listed = source.values(node)
    out = []
    for value in [node] if listed is None else listed:
        inner = source.values(value)
        for part in [value] if inner is None else inner:
            out.append(_entry(source, part))
    return out


def _entry(source: Source, node: Node | None) -> str | None:
    if node is None:
        return None
    text = source.string(node)
    if text is not None:
        return text.lstrip("\\") or None
    if node.type == "scoped_call_expression":
        base, calls = source.chain(node)
        if len(calls) == 1 and calls[0].name == "using":
            name = source.class_name(base)
            params = [source.string(a) for a in calls[0].args]
            if name and None not in params:
                return f"{name}:{','.join(params)}" if params else name
    return None


class Setup:
    def __init__(self, project: Project, app: App, mine):
        """`mine`: whether a file (by its path) belongs to this application."""
        self.project, self.app = project, app
        self.aliases: dict[str, str] = {}
        self.groups: dict[str, list] = {}
        self.everywhere: list = []
        self.broken: list[str] = []             # why no route of the application can be judged
        self.bad_aliases: dict = {}             # name (None: all) -> why
        self.bad_groups: dict = {}
        self._classes: dict[str, Item] = {}
        self.reaches = False                    # the routes are gone through: a login may be off any of them
        self.guards: dict = {}                  # name -> driver, None when it could not be read
        self.default: str | None = None
        self.replaced: set = set()              # drivers that the project makes itself; None: any
        self._guards()
        if app.style == "new":
            self._configured()
        elif app.style == "old":
            self._kernel()
        else:
            self.broken.append(f"{app.root}bootstrap/app.php was not read, so what runs before a route is not known")
        if app.broken:
            self.broken.append(app.broken)
        self._runtime()
        bound = project._bound
        if bound and (_ROUTING_BINDINGS & set(bound) or app.style == "new" and _KERNEL in bound):
            self.broken.append("the container is told to build the router or the HTTP kernel another way")

    # ---------------------------------------------------------------- the old way: the HTTP kernel

    def _kernel(self) -> None:
        cls = self.project.cls(self.app.kernel)
        if cls is None or not cls.file.startswith(self.app.root):
            self.broken.append("the HTTP kernel was not read")
            return
        if (cls.parent or "").lower() != "illuminate\\foundation\\http\\kernel" or cls.methods or cls.traits:
            self.broken.append(f"the HTTP kernel has code of its own ({cls.file})")
            return
        source = Source(self.project, self.project.files[cls.file])

        def read(name: str) -> list:
            prop = cls.props.get(name)
            if prop is None:
                return []
            items = source.items(prop.default)
            if items is None:
                self.broken.append(f"${name} of the HTTP kernel could not be read ({cls.file})")
                return []
            return items

        self.everywhere = [_entry(source, value) for _, value in read("middleware")]
        for key, value in read("middlewareGroups"):
            name = source.string(key)
            if name is None:
                self.broken.append(f"a middleware group has a computed name ({cls.file})")
            else:
                self.groups[name] = entries(source, value)
        names = ["routeMiddleware"]
        if self.app.major is None or self.app.major >= 10:
            names.append("middlewareAliases")
        for prop in names:
            for key, value in read(prop):
                name, target = source.string(key), _entry(source, value)
                if name is None:
                    self.bad_aliases[None] = f"a middleware alias has a computed name ({cls.file})"
                elif target is None:
                    self.bad_aliases[name] = f"the middleware '{name}' could not be read ({cls.file})"
                else:
                    self.aliases[name] = target

    # ---------------------------------------------------------------- the new way: withMiddleware

    def _configured(self) -> None:
        source, node = self.app.configure
        if source.file.top.unread:
            self.broken.append(f"{source.rel} was not read in full")
        while node.parent is not None and node.parent.type == "member_call_expression" \
                and node.parent.child_by_field_name("object") == node:
            node = node.parent
        self.aliases = dict(_DEFAULT_ALIASES)
        self.groups = {"web": [], "api": []}         # what a group starts with: what `group()` and `use()` give
        base_global: list = []
        swaps: list = []                            # (group or "", what is looked for, what it becomes)
        added: dict[str, list] = {}
        removed: dict[str, list] = {}
        configures = [c for c in source.chain(node)[1] if c.name == "withmiddleware"]
        if len(configures) > 1:
            self.broken.append(f"withMiddleware is called more than once ({source.rel})")
        for call in configures:
            closure = call.args[0] if len(call.args) == 1 else None
            parameters = closure.child_by_field_name("parameters") if closure is not None else None
            if closure is None or closure.type not in CLOSURES or closure.type == "arrow_function" \
                    or parameters is None or not parameters.named_children:
                self.broken.append(f"withMiddleware could not be read ({source.at(call.node)})")
                continue
            variable = source.variable(parameters.named_children[0].child_by_field_name("name"))
            for statement in statements(body_of(closure)):
                base, calls = source.chain(expression(statement))
                if base is None or source.variable(base) != variable or not calls:
                    self.broken.append(f"withMiddleware does more than it can be read for ({source.at(statement)})")
                    continue
                for step in calls:
                    self._setup_call(source, step, added, removed, base_global, swaps)
        # Laravel replaces only in what a group starts with; a replacement that finds nothing adds nothing
        for group, search, new in swaps:
            held = self.groups.get(group, []) if group else base_global
            if search is not None and search in held:
                held[held.index(search)] = new
            else:
                added.setdefault(group, []).append(None if self._names_a_login(new) else new)
        for group, names in removed.items():
            for name in names:
                self._removed(group, name, added.get(group, []) + ([] if group else base_global), source)
        self.everywhere += base_global
        for group, names in added.items():
            if group:
                self.groups.setdefault(group, []).extend(names)
            else:
                self.everywhere += names

    def _removed(self, group: str, name: str | None, added: list, source: Source) -> None:
        """A removal from a group ("" for the global list). What was added here may or may not go: unknown."""
        gone = {item.cls for item in self.expand(name)}
        if name is None or any(item.cls in gone for entry in added
                               for item in self.expand(entry)):
            why = f"middleware is removed again in {source.rel}"
            if group:
                self.bad_groups[group] = why
            else:
                self.broken.append(why)
        elif group:
            self.groups[group] = [e for e in self.groups.get(group, []) if e != name]

    def _names_a_login(self, entry: str | None) -> bool:
        if entry is None:
            return False
        name = entry.partition(":")[0]
        if name in self.groups or name in self.bad_aliases or None in self.bad_aliases:
            return True
        lines, outer, _ = lineage(self.project, self.aliases.get(name, name).partition(":")[0])
        family = {c.name.lower() for c in lines} | {(outer or "").lower()}
        return bool(family & _LOGINS)

    def _setup_call(self, source: Source, call, added: dict, removed: dict, base_global: list, swaps: list) -> None:
        def arguments(*names: str) -> dict | None:
            out = {}
            for i, argument in enumerate(_arguments(call.node)):
                label = argument.child_by_field_name("name")
                key = source.text(label) if label is not None else names[i] if i < len(names) else None
                if key not in names or argument.type != "argument":
                    return None
                out[key] = _value(argument)
            return out

        def replace(group: str, search, new) -> None:
            swaps.append((group, search, new))

        def unread() -> None:
            self.broken.append(f"a change of the middleware could not be read ({source.at(call.node)})")

        name = call.name
        if name == "alias":
            items = source.items(call.args[0]) if len(call.args) == 1 else None
            if items is None:
                self.bad_aliases[None] = f"the middleware aliases could not be read ({source.at(call.node)})"
                return
            for key, value in items:
                alias, target = source.string(key), _entry(source, value)
                if alias is None:
                    self.bad_aliases[None] = f"a middleware alias has a computed name ({source.at(call.node)})"
                elif target is None:
                    self.bad_aliases[alias] = f"the middleware '{alias}' could not be read ({source.at(call.node)})"
                else:
                    self.aliases[alias] = target
        elif name in ("web", "api"):
            given = arguments("append", "prepend", "remove", "replace")
            if given is None:
                return unread()
            for key, value in given.items():
                if key == "replace":
                    items = source.items(value)
                    if items is None:
                        return unread()
                    for search, new in items:
                        replace(name, _entry(source, search), _entry(source, new))
                else:
                    (removed if key == "remove" else added).setdefault(name, []).extend(entries(source, value))
        elif name in ("group", "appendtogroup", "prependtogroup", "removefromgroup"):
            given = arguments("group", "middleware")
            group = source.string(given.get("group")) if given else None
            if not group or "middleware" not in given:
                return unread()
            if name == "group":
                self.groups[group] = entries(source, given["middleware"])
                return None
            target = removed if name == "removefromgroup" else added
            target.setdefault(group, []).extend(entries(source, given["middleware"]))
        elif name == "replaceingroup":
            given = arguments("group", "search", "replace")
            group = source.string(given.get("group")) if given else None
            if not group or len(given) != 3:
                return unread()
            replace(group, _entry(source, given["search"]), _entry(source, given["replace"]))
        elif name == "use" and len(call.args) == 1:
            base_global[:] = entries(source, call.args[0])
        elif name in ("append", "prepend", "remove") and len(call.args) == 1:
            (removed if name == "remove" else added).setdefault("", []).extend(entries(source, call.args[0]))
        elif name == "replace" and len(call.args) == 2:
            replace("", _entry(source, call.args[0]), _entry(source, call.args[1]))
        elif name not in _OTHER_SETUP:
            unread()

    # ---------------------------------------------------------------- changes anywhere

    def _runtime(self) -> None:
        """Changes of the middleware in any file: a package of the same repository can make them too."""
        for rel, file in sorted(self.project.files.items()):
            if {"tests", "vendor"} & set(rel.split("/")[:-1]):
                continue
            text = file.tree.text
            noted: set = set()
            for match in _RUNTIME.finditer(text):
                call = match[1].decode().lower()
                name = match[2].decode().replace("\\\\", "\\") if match[2] is not None else None
                if (call, name) in noted:
                    continue
                noted.add((call, name))
                why = f"middleware is changed at run time ({rel}:{text.count(b'\n', 0, match.start()) + 1})"
                if call == "aliasmiddleware":
                    self.bad_aliases[name] = why
                elif call in ("pushmiddleware", "prependmiddleware"):
                    self.everywhere.append(name)
                else:
                    self.bad_groups[name] = why
            self._reach(rel, file)
            self._drivers(text)
            if _REPLACES.search(text) or _REACHES_ROUTES.search(text) and _ADDS.search(text):
                self.broken.append(f"middleware may be added to routes at run time ({rel})")

    def _reach(self, rel: str, file) -> None:
        text = file.tree.text
        if b"middleware.disable" in text:       # a switch that turns all middleware off
            self.reaches = True
        parts = rel.split("/")[:-1]
        if self.reaches or not ({"routes", "bootstrap", "Providers"} & set(parts) or _SETS_UP.search(text)):
            return
        if _GOES_THROUGH.search(text):
            self.reaches = True
        elif _TAKES.search(text):
            source = Source(self.project, file)
            self.reaches = file.top.unread or any(
                self._takes_elsewhere(source, node) for node, _ in _preorder(file.tree.root))

    @staticmethod
    def _takes_elsewhere(source: Source, node: Node) -> bool:
        """`withoutMiddleware` or `setAction` on something that is not the registration itself."""
        if node.type not in ("member_call_expression", "nullsafe_member_call_expression", "scoped_call_expression"):
            return False
        name = node.child_by_field_name("name")
        if name is None or source.text(name).lower() not in ("withoutmiddleware", "setaction"):
            return False
        base, calls = source.chain(node)
        names = {c.name for c in calls}
        if base is None or names & _OF_ROUTES:
            return True
        return not (source.facade(base, "route")
                    or base.type == "variable_name" and names & _REGISTERING)

    # ---------------------------------------------------------------- guards

    def _guards(self) -> None:
        """The guards of config/auth.php: `return [...]` written out."""
        file = self.project.files.get(self.app.root + "config/auth.php")
        if file is None or file.top.unread:
            return
        source = Source(self.project, file)
        returns = [c for c in file.tree.root.named_children if c.type == "return_statement"]
        if len(returns) != 1:
            return

        def keyed(node) -> dict:
            items = source.items(node)
            if items is None:
                return {}
            names = [source.string(key) if key is not None else None for key, _ in items]
            return {} if None in names else dict(zip(names, (value for _, value in items)))

        whole = keyed(next((c for c in returns[0].named_children if c.type != "comment"), None))
        for name, guard in keyed(whole.get("guards")).items():
            self.guards[name] = source.string(keyed(guard).get("driver"))
        given = keyed(whole.get("defaults")).get("guard")
        base, calls = source.chain(given)
        if base is None and len(calls) == 1 and calls[0].name == "env" and len(calls[0].args) == 2:
            given = calls[0].args[1]        # what holds when the environment does not say
        self.default = source.string(given)

    def _drivers(self, text: bytes) -> None:
        for match in _OWN_DRIVER.finditer(text):
            self.replaced.add(match[1].decode() if match[1] is not None else None)
        if _GUARDS_SET.search(text) or _MANAGER.search(text) and _EXTENDS.search(text):
            self.replaced.add(None)
        if _DEFAULT_SET.search(text):
            self.default = None

    def holds(self, item: Item) -> bool:
        """Whether a login asks only guards of config/auth.php whose driver is the framework's own."""
        names = item.params.split(",") if item.params else [""]
        if _MW + "authenticatewithbasicauth" in item.family | {item.cls}:
            names = names[:1]           # the second is the field of the user
        for name in names:
            driver = self.guards.get(name or self.default)
            if driver not in _DRIVERS or driver in self.replaced or None in self.replaced:
                return False
        return True

    # ---------------------------------------------------------------- entries

    def expand(self, entry: str | None, seen: tuple = ()) -> list[Item]:
        """What an entry of a route's middleware runs."""
        if entry is None:
            return [Item("maybe", "a middleware that could not be read")]
        name, colon, params = entry.partition(":")
        if name in self.bad_groups or None in self.bad_groups and name in self.groups:
            return [Item("maybe", self.bad_groups.get(name) or self.bad_groups[None], name.lower(), params)]
        if not colon and name in self.groups:
            if name in seen or len(seen) > 8:
                return [Item("maybe", f"the middleware group '{name}' holds itself")]
            out = []
            for inner in self.groups[name]:
                out += self.expand(inner, (*seen, name))
                if len(out) > 200:
                    return out[:200] + [Item("maybe", "too much middleware to read")]
            return out
        why = self.bad_aliases.get(name) or self.bad_aliases.get(None)
        if why:
            return [Item("maybe", why, name.lower(), params)]
        alias = name
        target = self.aliases.get(name)
        if target is not None:
            name, _, own = target.partition(":")
            params = params if colon else own
        elif "\\" not in name and name.lower() not in self.project.classes:
            return [Item("maybe", f"the middleware '{name}' is not defined in this application")]
        item = self._class(name)
        item = item._replace(params=params)
        if item.kind == "login":
            shown = f"Laravel's `{entry}`" if item.cls in _LOGINS else \
                f"`{entry}`, which extends Laravel's login middleware,"
            return [item._replace(why=shown)]
        if alias == "auth" and item.kind in ("maybe", "absent") and self.project.cls(name) is not None:
            return [self._own_auth(name, item)]
        return [item]

    def _own_auth(self, name: str, item: Item) -> Item:
        """A project's own class as `auth` that is not the framework's: unknown whatever it does, and named first."""
        cls = self.project.cls(name)
        handle = cls.methods.get("handle")
        place = f"{handle.file}:{handle.node.start_point[0] + 1}" if handle else cls.file
        why = item.why if item.kind == "maybe" else f"the project's middleware {name} may be a check ({place})"
        return item._replace(kind="maybe", why=why, lead=True)

    def _class(self, name: str) -> Item:
        key = name.lower()
        done = self._classes.get(key)
        if done is None:
            done = self._classes[key] = self._judge_class(name, key)
        return done

    def _judge_class(self, name: str, key: str) -> Item:
        bound = self.project._bound
        if key in bound or key in _LOGINS and "auth" in bound:
            return Item("maybe", f"the container is told to build {name} another way", key, "", frozenset({key}))
        lines, outer, sure = lineage(self.project, name)
        family = frozenset([c.name.lower() for c in lines] + ([outer.lower()] if outer else []) + [key])
        if not sure:
            return Item("maybe", f"the middleware {name} is not one certain class", key, "", family)
        if not lines:
            if key in _LOGINS:
                return Item("login", "", key, "", family)
            if key in _MAYBE:
                return Item("maybe", f"the middleware {name} may refuse the request", key, "", family)
            if key.startswith("illuminate\\") or key in _HARMLESS:
                return Item("absent", "", key, "", family)
            return Item("maybe", f"the middleware {name} is not the project's and was not read", key, "", family)
        base = (outer or "").lower()
        methods = {m for c in lines for m in c.methods}
        traits = any(c.traits for c in lines)
        if base in _LOGINS:
            loose = traits or not methods <= {"redirectto"}
            return Item("login", "", key, "", family, loose=loose)
        harmless = base in _HARMLESS or base.startswith("illuminate\\") and base not in _MAYBE
        busy = busy_constructor(self.project, lines)
        if busy:
            return Item("maybe", f"the constructor of the middleware {name} may stop the request ({busy})", key, "",
                        family)
        if harmless and not traits and not any(private_only(c, frozenset({"hosts"})) for c in lines):
            return Item("absent", "", key, "", family)
        place = lines[0].file
        if any(_LOGS_IN.search(self.project.files[c.file].tree.text) for c in lines):
            return Item("maybe", f"the middleware {name} may log a visitor in ({place})", key, "", family)
        handle = next((c.methods["handle"] for c in lines if "handle" in c.methods), None)
        # an own `handle`, on nothing or on a framework class that asks for no login, that surely only hands on
        if (outer is None or harmless) and handle is not None and not traits \
                and not {"__invoke", "__call"} & methods and passes(self.project, handle):
            return Item("absent", "", key, "", family)
        if handle is not None:
            place = f"{handle.file}:{handle.node.start_point[0] + 1}"
        return Item("maybe", f"the project's middleware {name} may be a check ({place})", key, "", family)


def apply_exclusions(setup: Setup, items: list[Item], excluded: list) -> list[Item]:
    """`withoutMiddleware`: what it takes out, and doubt where it may or may not."""
    if not excluded:
        return items
    gone = []
    for entry in excluded:
        gone += setup.expand(entry)
    exact = {(g.cls, g.params) for g in gone if g.cls}
    classes = {g.cls for g in gone if g.cls}
    out = [i for i in items if (i.cls, i.params) not in exact or not i.cls]
    if any(i.kind == "login" and i.family & classes for i in out):
        out.append(Item("maybe", "withoutMiddleware may take the login away", takes=True))
    if any(e is None for e in excluded) or any(not g.cls for g in gone):
        out.append(Item("maybe", "a withoutMiddleware that could not be read", takes=True))
    return out
