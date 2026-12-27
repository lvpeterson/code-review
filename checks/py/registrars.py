"""Routes registered through a project wrapper around `add_url_rule` / `add_resource`.

A registrar is a project function or method whose own body hands one of its parameters, as the
view or resource, to `add_url_rule`, `add_resource` or another registrar (at most 3 deep). A call
of a registrar is read as the direct call it stands for. It proves little:

- the registrar is PLAIN when it hands the view on bare, does nothing else with it, and its name
  has one binding; the routes of any other are unknown;
- the view is proven when every name from the call to its definition has one binding and nothing
  stores into it; only its own guards can then protect the route;
- the object registered on gives the shown prefix only, never a guard.

What cannot be read is listed in `scan().unread`, for one scan note.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Optional

from checks.py.callgraph import _dotted, class_bases, find_method
from checks.py.auth import rests_on_unparsed
from checks.py.project import PyProject, Symbol
from checks.py.rules_taint import _is_test_module

DIRECT = ("add_url_rule", "add_resource")
_FASTAPI = {"add_api_route": "endpoint", "add_api_websocket_route": "endpoint", "add_route": "route",
            "add_websocket_route": "route"}
_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
_WEB = ("flask", "apiflask", "quart", "fastapi", "starlette")
_WEB_CLASSES = ("Flask", "Blueprint", "Api", "Namespace")
_READS = frozenset({"__name__", "__qualname__", "__doc__", "__module__"})  # reading these changes nothing
_GUARD_LISTS = ("decorators", "method_decorators")
_VERBS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"})
# Attributes that hang a check on an app, blueprint or Api; any use of one is taken for a guard.
_HOOKS = frozenset({"before_request", "before_app_request", "before_first_request", "before_app_first_request",
                    "before_request_funcs", "url_value_preprocessor", "app_url_value_preprocessor",
                    "url_value_preprocessors", "view_functions", "add_middleware", "request_started"})
_OVERRIDES = ("preprocess_request", "full_dispatch_request")
_UNREAD_GUARD = re.compile(r"\bbefore_(app_)?request\b|\bdecorators\b|\bwsgi_app\b")
_MUTATORS = frozenset({"append", "extend", "insert", "update", "setdefault", "pop", "popitem", "remove", "clear",
                       "sort", "reverse", "add", "discard", "__setitem__", "__delitem__", "__setattr__"})
_TWICE = "a name of the view has more than one binding"
_MAX_DEPTH = 3
_MAX_NAMES = 200
_MAX_FORWARDS = 1000  # forwarding calls read for one call of a registrar
_BUDGET = 5000  # and in one scan


@dataclass(eq=False)
class Fn:
    """One function: its own calls, and (read on demand) what its body does with each name."""
    module: str
    node: ast.AST
    cls: Optional[Symbol]  # the class a method belongs to
    parent: Optional[ast.AST]  # the function around a nested one
    calls: list = field(default_factory=list)  # (call, unconditional)
    _facts: Optional["_Facts"] = None

    def __post_init__(self):
        a = self.node.args
        static = any(_dotted(d) == "staticmethod" for d in self.node.decorator_list)
        self.positional = [p.arg for p in a.posonlyargs + a.args]
        self.kwonly = [p.arg for p in a.kwonlyargs]
        self.vararg = a.vararg.arg if a.vararg else None
        self.kwarg = a.kwarg.arg if a.kwarg else None
        self.params = set(self.positional + self.kwonly + [x for x in (self.vararg, self.kwarg) if x])
        self.method = self.cls is not None and not static
        self.me = self.positional[0] if self.method and self.positional else None

    @property
    def facts(self) -> "_Facts":
        if self._facts is None:
            self._facts = _Facts(self.node)
        return self._facts


class _Facts:
    """Every use and binding of every name in a function body, nested functions included."""

    def __init__(self, fn: ast.AST):
        self.uses: dict = {}  # name -> [(Name node, parent)]
        self.binds: dict = {}  # name -> [value or None]
        self.loops: dict = {}  # name -> p, for `for name in p:`
        self.changed: set = set()  # names bound other than by `=`, or stored into / mutated
        self.view_functions = False
        self.cache: dict = {}
        stack = [(st, fn) for st in fn.body]
        while stack:
            node, parent = stack.pop()
            stack.extend((c, node) for c in ast.iter_child_nodes(node))
            if isinstance(node, ast.Name):
                self.uses.setdefault(node.id, []).append((node, parent))
            elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                value = None if isinstance(node, ast.AugAssign) else node.value
                for t in targets:
                    for x in (t.elts if isinstance(t, (ast.Tuple, ast.List)) else [t]):
                        if isinstance(x, ast.Name):
                            self.binds.setdefault(x.id, []).append(value)
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                for x in ast.walk(node.target):
                    if isinstance(x, ast.Name):
                        self.binds.setdefault(x.id, []).append(node.iter)
                        if isinstance(node.iter, ast.Name) and x is node.target:
                            self.loops[x.id] = node.iter.id
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                self.changed.update(node.names)
            elif isinstance(node, ast.ExceptHandler) and node.name:
                self.changed.add(node.name)
            elif isinstance(node, ast.alias):
                self.changed.add((node.asname or node.name).split(".")[0])
            elif isinstance(node, (*_FUNC, ast.ClassDef)):
                self.changed.add(node.name)
            elif isinstance(node, ast.arguments):
                self.changed.update(a.arg for a in node.posonlyargs + node.args + node.kwonlyargs
                                    + [x for x in (node.vararg, node.kwarg) if x])
            elif type(node).__name__ in ("MatchAs", "MatchStar", "MatchMapping"):
                self.changed.add(getattr(node, "name", None) or getattr(node, "rest", None))
            if isinstance(node, ast.Attribute) and node.attr == "view_functions":
                self.view_functions = True
            target = None
            if isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(node.ctx, (ast.Store, ast.Del)):
                target = node.value
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Attribute) and node.func.attr in _MUTATORS:
                    target = node.func.value
                elif _dotted(node.func) in ("setattr", "delattr") and node.args:
                    target = node.args[0]
            while isinstance(target, (ast.Attribute, ast.Subscript)):
                target = target.value
            if isinstance(target, ast.Name):
                self.changed.add(target.id)

    def rebound(self, name: str) -> bool:
        return name in self.changed or self.stored(name)

    def stored(self, name: str) -> bool:
        key = ("stored", name)
        if key not in self.cache:
            self.cache[key] = any(not isinstance(n.ctx, ast.Load) for n, _ in self.uses.get(name, ()))
        return self.cache[key]

    def local(self, name: str) -> bool:
        return name in self.binds or self.stored(name)

    def only_iterated(self, name: str) -> bool:
        """Nothing that gets `name` could have changed what it holds."""
        key = ("iterated", name)
        if key not in self.cache:
            self.cache[key] = not self.rebound(name) and all(
                isinstance(p, (ast.For, ast.AsyncFor, ast.comprehension, ast.Compare))
                for _, p in self.uses.get(name, ()))
        return self.cache[key]

    def only_passed(self, name: str, passed: set) -> bool:
        """`name` is used only as one of the `passed` nodes, returned, compared, or asked for its name."""
        key = ("passed", name)
        if key not in self.cache:  # `passed` is the same set on every ask of one registrar
            self.cache[key] = name not in self.changed and all(isinstance(n.ctx, ast.Load) and (
                id(n) in passed or isinstance(p, (ast.Return, ast.Compare))
                or (isinstance(p, ast.Attribute) and p.attr in _READS and isinstance(p.ctx, ast.Load)))
                for n, p in self.uses.get(name, ()))
        return self.cache[key]


@dataclass(eq=False)
class Site:
    """One call of an application or test module, with the functions around it."""
    module: str
    call: ast.Call
    fns: tuple  # Fn, outermost first
    cls: Optional[Symbol]
    decorator: bool
    shadow: frozenset = frozenset()  # names a lambda, comprehension or class body around the call binds


@dataclass(eq=False)
class V:
    """A value, with where it was written. `known` False: it is not a literal or a parameter passed
    on unchanged."""
    module: str
    node: Optional[ast.AST]
    fns: tuple = ()
    known: bool = True
    default: bool = False  # a registrar's own default
    shadow: frozenset = frozenset()


@dataclass(eq=False)
class Registration:
    """The direct call that a call of a registrar stands for."""
    module: str  # where the registrar call is written
    attr: str  # "add_url_rule" | "add_resource"
    call: ast.Call
    view_module: str
    owner_module: str
    owner: str  # dotted name of the object registered on
    owner_known: bool  # a web object made where its only binding is
    path_guess: bool  # the url is undecided
    opaque: str  # name of the registrar that is not plain, else ""
    exempts: list  # (module, `csrf.exempt` dotted, unconditional) applied by the registrars
    site: ast.Call = None
    methods_unknown: bool = False  # `call` lists a stand-in for methods the registrar does not show
    unproven: str = ""  # why the view's own guards prove nothing


@dataclass
class Scan:
    registrations: dict = field(default_factory=dict)  # module -> [Registration]
    forwarders: set = field(default_factory=set)  # ids of calls whose registrations are all listed
    leftover: dict = field(default_factory=dict)  # id(direct forwarding call) -> Registration, when not listed
    unread: list = field(default_factory=list)  # (rel file, line, col) of calls whose routes are not checked
    exempts: set = field(default_factory=set)  # ids of `.exempt(view)` calls inside followed registrars
    guard: str = ""  # a check on an app, blueprint or Api somewhere in the project
    spent: int = 0  # calls left unread by the step budget
    failed: bool = False


def view_target(project: PyProject, module: str, expr: Optional[ast.AST], depth: int = 0):
    """(handler Symbol or None, display name) for a view_func / resource argument."""
    if expr is None or depth > 3:
        return None, "?"
    if (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "as_view"):
        return view_target(project, module, expr.func.value, depth + 1)
    name = _dotted(expr)
    if not name:
        return None, "<lambda>" if isinstance(expr, ast.Lambda) else "?"
    sym = project.resolve(module, name)
    if sym is not None and sym.kind == "assign":
        value = getattr(sym.node, "value", None)
        if isinstance(value, ast.Call):
            return view_target(project, sym.module, value, depth + 1)
        return None, name.rsplit(".", 1)[-1]
    return sym, (sym.qualname.rsplit(".", 1)[-1] if sym else name.rsplit(".", 1)[-1])


def _unread_node() -> ast.AST:
    return ast.Call(ast.Name("_unread", ast.Load()), [], [])


def _literal(node) -> bool:
    if isinstance(node, (ast.List, ast.Tuple)):
        return all(isinstance(e, ast.Constant) for e in node.elts)
    return isinstance(node, ast.Constant)


def _literals(call: ast.Call) -> list:
    """The string literals written in the arguments of a call."""
    args = list(call.args) + [k.value for k in call.keywords]
    return list(dict.fromkeys(n.value for a in args for n in ast.walk(a)
                              if isinstance(n, ast.Constant) and isinstance(n.value, str)))


def _view_expr(call: ast.Call, attr: str) -> Optional[ast.AST]:
    index, name = (0, "resource") if attr == "add_resource" else (2, "view_func")
    if len(call.args) > index and not any(isinstance(a, ast.Starred) for a in call.args[:index + 1]):
        return call.args[index]
    return next((k.value for k in call.keywords if k.arg == name), None)


def _as_view(expr) -> tuple:
    """(expr without `.as_view(name)`, the name or None)."""
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "as_view":
        return expr.func.value, (expr.args[0] if expr.args else None)
    return expr, None


def _kw(call: ast.Call, name: str) -> Optional[ast.AST]:
    return next((k.value for k in call.keywords if k.arg == name), None)


# -- what a registrar does with its parameters -------------------------------------------------


def _reach(fn: Fn, expr) -> set:
    """The parameters `expr` is built from, through locals; a name only called is not one of them
    unless there is no other. Cached by the names `expr` uses, so work does not grow with the calls."""
    called = {n.func.id for n in ast.walk(expr) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    facts = fn.facts
    start = frozenset(n.id for n in ast.walk(expr) if isinstance(n, ast.Name))
    if ("reach", start) not in facts.cache:
        out: set = set()
        seen: set = set()
        todo = list(start)
        while todo and len(seen) < _MAX_NAMES:
            name = todo.pop()
            if name in seen or name == fn.me:
                continue
            seen.add(name)
            if name in fn.params:
                out.add(name)
            if ("from", name) not in facts.cache:
                facts.cache["from", name] = frozenset(
                    n.id for v in facts.binds.get(name, ()) if v is not None
                    for n in ast.walk(v) if isinstance(n, ast.Name))
            todo += facts.cache["from", name]
        facts.cache["reach", start] = out
    out = facts.cache["reach", start]
    return (out - called) or out


def _view_params(fn: Fn, expr) -> set:
    if expr is None:
        return set()
    expr = _as_view(expr)[0]
    if isinstance(expr, ast.Name) and expr.id in fn.params:
        return set() if expr.id == fn.me else {expr.id}
    return _reach(fn, expr)


def _value(fn: Fn, expr, env: dict) -> tuple:
    """([V, ...], count is exact) for an expression written in registrar `fn`."""
    facts = fn.facts
    if isinstance(expr, ast.Starred):
        name = expr.value.id if isinstance(expr.value, ast.Name) else None
        if name and name == fn.vararg and not facts.rebound(name):
            return list(env.get(name, ())), True
        return [V(fn.module, None, known=False)], False
    if isinstance(expr, ast.Name):
        name = expr.id
        if name in fn.params:
            got = env.get(name)
            if not facts.rebound(name) and isinstance(got, V):
                return [got], True
        source = facts.loops.get(name)
        if source in fn.params and len(facts.binds.get(name, ())) == 1 and name not in fn.params \
                and name not in facts.changed and not facts.rebound(source) \
                and (source == fn.vararg or facts.only_iterated(source)):
            got = env.get(source)
            if source == fn.vararg:
                return list(got or ()), True
            if isinstance(got, V) and got.known and isinstance(got.node, (ast.List, ast.Tuple)):
                return [V(got.module, e, got.fns, shadow=got.shadow) for e in got.node.elts], True
    if _literal(expr):
        return [V(fn.module, expr)], True
    return [V(fn.module, None, known=False)], True


def _bind(fn: Fn, call: ast.Call, skip: bool, value) -> dict:
    """A registrar's parameters as `call` fills them: name -> V, `*name` -> [V], `**name` ->
    [(keyword, V)]. `value(expr)` reads an argument where the call is written."""
    positional = fn.positional[1:] if skip else fn.positional
    env: dict = {}
    star: list = []
    extra: list = []
    lost = False  # an unpacking of unknown length: what fills the rest is not known
    i = 0
    for a in call.args:
        got, exact = value(a)
        lost = lost or not exact
        for v in got:
            if not lost and i < len(positional):
                env[positional[i]] = v
                i += 1
            else:
                star.append(v)
    for k in call.keywords:
        if k.arg is None:
            got, exact = value(k)
            for name, v in got:
                if name in positional or name in fn.kwonly:
                    env[name] = v
                else:
                    extra.append((name, v))
            lost = lost or not exact
            continue
        got = value(k.value)[0]
        v = got[0] if len(got) == 1 else V(fn.module, None, known=False)
        if k.arg in positional or k.arg in fn.kwonly:
            env[k.arg] = v
        else:
            extra.append((k.arg, v))
    args = fn.node.args
    defaults = list(zip(fn.positional[len(fn.positional) - len(args.defaults):], args.defaults))
    defaults += [(n, d) for n, d in zip(fn.kwonly, args.kw_defaults) if d is not None]
    unknown = V(fn.module, None, known=False)
    for name, default in defaults:
        env.setdefault(name, unknown if lost else V(fn.module, default, default=True))
    if lost:
        for name in positional + fn.kwonly:
            env.setdefault(name, unknown)
    if fn.vararg:
        env[fn.vararg] = star
    if fn.kwarg:
        env[fn.kwarg] = extra
    return env


# -- what the project as a whole proves ---------------------------------------------------------


def _bound(tree: ast.AST) -> tuple:
    """(module-level name -> its bindings, name -> line of the first, line of the last star import,
    name -> bindings in any scope, the module writes names dynamically)."""
    top: dict = {}
    line: dict = {}
    every: dict = {}
    star, dynamic = 0, False
    stack = [(tree, True, False)]
    while stack:
        node, module_scope, no_value = stack.pop()
        found: list = []  # (name, what it is bound to)
        if isinstance(node, (*_FUNC, ast.ClassDef)):
            found = [(node.name, id(node))]
        elif isinstance(node, ast.Import):
            found = [(a.asname, "i:" + a.name) if a.asname else (a.name.split(".")[0], "i:" + a.name.split(".")[0])
                     for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            if any(a.name == "*" for a in node.names):
                star = max(star, node.lineno)
            found = [(a.asname or a.name, f"f:{node.level}:{node.module}:{a.name}") for a in node.names
                     if a.name != "*"]
        elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load) and not no_value:
            found = [(node.id, id(node))]
        elif isinstance(node, ast.arg):
            found = [(node.arg, id(node))]
        elif isinstance(node, ast.Global):
            for n in node.names:
                top.setdefault(n, set()).add(id(node))
        elif isinstance(node, ast.ExceptHandler) or type(node).__name__ in ("MatchAs", "MatchStar", "MatchMapping"):
            name = getattr(node, "name", None) or getattr(node, "rest", None)
            found = [(name, id(node))] if name else []
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            dynamic = dynamic or node.func.id in ("exec", "globals") or node.func.id == "vars" and not node.args
        for name, what in found:
            every.setdefault(name, set()).add(what)
            if module_scope:
                top.setdefault(name, set()).add(what)
                line[name] = min(line.get(name, node.lineno if hasattr(node, "lineno") else 0),
                                 getattr(node, "lineno", 0))
        inner = module_scope and not isinstance(node, (*_FUNC, ast.ClassDef))
        unset = node.target if isinstance(node, ast.AnnAssign) and node.value is None else None
        stack.extend((c, inner, c is unset) for c in ast.iter_child_nodes(node))
    return top, line, star, every, dynamic


def _body_binds(node: ast.AST, name: str) -> int:
    """Bindings of `name` in the body of a class or function, nested scopes not entered."""
    count = 0
    stack = list(node.body)
    while stack:
        n = stack.pop()
        if isinstance(n, (*_FUNC, ast.ClassDef)):
            count += n.name == name
            continue
        if isinstance(n, ast.Name):
            count += n.id == name and not isinstance(n.ctx, ast.Load)
        elif isinstance(n, ast.alias):
            count += (n.asname or n.name).split(".")[0] == name
        stack.extend(ast.iter_child_nodes(n))
    return count


class _Proof:
    """Single bindings, stores into objects, and guards that are not on the view."""

    def __init__(self, project: PyProject):
        self.project = project
        self.modules: dict = {}  # module -> _bound(tree)
        self.attrs: set = set()  # every attribute name stored or deleted outside tests
        self.tampered: set = set()  # (module, qualname) of functions and classes stored into or mutated
        self.written: set = set()  # modules whose names are written from outside, "*" when unknown
        self.guard = ""
        self._loaded = False

    def bound(self, module: str) -> tuple:
        mod = self.project.module(module)
        if mod.name not in self.modules:
            self.modules[mod.name] = _bound(mod.pf.tree)
        return self.modules[mod.name]

    def once(self, module: str, name: str) -> bool:
        """`name` has exactly one module-level binding, and nothing can rebind it unseen."""
        top, line, star, every, dynamic = self.bound(module)
        bindings = top.get(name) or every.get(name, ())  # none at module level: a function's own import
        if dynamic or "*" in self.written or self.project.module(module).name in self.written:
            return False
        return len(bindings) == 1 and not star > line.get(name, star)

    def proven(self, module: str, dotted: str) -> Optional[Symbol]:
        """The function or class `dotted` names, when every name on the way there is bound once."""
        parts = dotted.split(".")
        for _ in range(8):
            if not self.once(module, parts[0]):
                return None
            sym = self.project.symbols(module).get(".".join(parts))
            if sym is not None:
                return sym if len(parts) == 1 and sym.kind in ("function", "class") else None
            target = self.project.binding(module, parts[0])
            if target is None:
                return None
            full = target.split(".") + parts[1:]
            importer = self.project.module(module)
            for i in range(len(full) - 1, 0, -1):
                found = self.project.module_for_import(importer.name, ".".join(full[:i]))
                if found is not None:
                    module, parts = found.name, full[i:]
                    break
            else:
                return None
        return None

    # -- the walk of the whole project, made only when something is registered through a wrapper

    def load(self) -> "_Proof":
        if self._loaded:
            return self
        self._loaded = True
        stored: list = []  # (module, expression stored into)
        for mod in self.project.iter_modules():
            restful = "flask_rest" in mod.pf.text
            for node in ast.walk(mod.pf.tree):
                why = self._node(mod.name, node, stored, restful)
                if why and not self.guard:
                    self.guard = f"{why} in {mod.pf.rel.replace(chr(92), '/')}:{getattr(node, 'lineno', 0)}"
        for pf in self.project.unparsed:
            if not self.guard and _UNREAD_GUARD.search(pf.text):
                self.guard = "a file that did not parse may set a guard"
        for module, node in stored:
            while isinstance(node, (ast.Attribute, ast.Subscript, ast.Call)):
                d = _dotted(node)
                if d and d.split(".")[0] not in ("self", "cls"):
                    self._tamper(module, d)
                node = node.func if isinstance(node, ast.Call) else node.value
            if isinstance(node, ast.Name):
                self._tamper(module, node.id)
        return self

    def _namespace(self, module: str, target) -> None:
        """`target`'s attributes are written by a name that cannot be read: a module among them
        proves nothing any more."""
        if isinstance(target, ast.Subscript) and _dotted(target.value) and \
                self.project.qualify(module, _dotted(target.value)) == "sys.modules":
            self.written.add("*")
            return
        d = _dotted(target)
        if d:
            importer = self.project.module(module)
            found = self.project.module_for_import(importer.name, self.project.qualify(module, d))
            if found is not None:
                self.written.add(found.name)

    def _tamper(self, module: str, dotted: str) -> None:
        sym = self.project.resolve(module, dotted)
        if sym is not None and sym.kind in ("function", "class", "method"):
            self.tampered.add((sym.module, sym.qualname))

    def _node(self, module: str, node, stored: list, restful: bool) -> str:
        """Note what `node` stores into; a text when it sets a check outside the view."""
        if isinstance(node, ast.Attribute):
            if node.attr == "__dict__":
                self._namespace(module, node.value)
            if not isinstance(node.ctx, ast.Load):
                self.attrs.add(node.attr)
                stored.append((module, node.value))
                if node.attr in _GUARD_LISTS or node.attr == "dispatch_request":
                    return f"'{node.attr}' is assigned"
            return f"'{node.attr}' is used" if node.attr in _HOOKS else ""
        if isinstance(node, _FUNC):
            return f"'{node.name}' is redefined" if node.name in _OVERRIDES else ""
        if isinstance(node, ast.Subscript) and not isinstance(node.ctx, ast.Load):
            stored.append((module, node.value))
            key = node.slice
            return "a 'decorators' key is set" if isinstance(key, ast.Constant) and key.value == "decorators" else ""
        if isinstance(node, ast.Dict):
            return "a 'decorators' key is set" if any(
                isinstance(k, ast.Constant) and k.value == "decorators" for k in node.keys) else ""
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Attribute) and t.attr == "wsgi_app"
                                                for t in node.targets):
            d = _dotted(node.value.func) if isinstance(node.value, ast.Call) else ""
            return "" if d and self.project.qualify(module, d).startswith("werkzeug.") else "WSGI middleware is set"
        return self._call(module, node, stored, restful) if isinstance(node, ast.Call) else ""

    def _call(self, module: str, node: ast.Call, stored: list, restful: bool) -> str:
        func = node.func
        leaf = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        first = node.args[0] if node.args else None
        second = node.args[1].value if len(node.args) > 1 and isinstance(node.args[1], ast.Constant) else None
        if isinstance(func, ast.Attribute) and leaf in _MUTATORS:
            stored.append((module, func.value))
            if isinstance(func.value, ast.Attribute) and func.value.attr in _GUARD_LISTS:
                return f"'{func.value.attr}' is changed"
        if leaf == "vars" and first is not None:
            self._namespace(module, first)
        if leaf in ("setattr", "delattr") and first is not None:
            stored.append((module, first))
            if not isinstance(second, str) or isinstance(first, ast.Subscript):
                self._namespace(module, first)
            if isinstance(second, str):
                self.attrs.add(second)
                if second in _GUARD_LISTS or second in _HOOKS:
                    return f"'{second}' is assigned"
        if leaf == "getattr" and second in _HOOKS:
            return f"'{second}' is used"
        if leaf == "setdefault" and isinstance(first, ast.Constant) and first.value == "decorators":
            return "a 'decorators' key is set"
        for k in node.keywords:
            if k.arg == "decorators" and not (isinstance(k.value, ast.Constant) and k.value.value is None
                                              or isinstance(k.value, (ast.List, ast.Tuple)) and not k.value.elts):
                return "'decorators=' is given"
        # Api(app, prefix, default_mediatype, decorators, ...): a fourth argument, or one unpacked
        unpacked = any(isinstance(a, ast.Starred) for a in node.args) or any(k.arg is None for k in node.keywords)
        if restful and leaf == "__init__" and len(node.args) > 3:
            return "a constructor may be given decorators"
        if (len(node.args) > 3 or unpacked) and self._api(module, func):
            return "an Api may be given decorators"
        return ""

    def _api(self, module: str, func) -> bool:
        d = _dotted(func)
        if not d:
            return False
        sym = self.project.resolve(module, d)
        if sym is None:
            q = self.project.qualify(module, d)
            return q.startswith("flask_rest") and q.endswith(("Api", "Namespace"))
        return sym.kind == "class" and any(
            self.project.qualify(c.module, _dotted(b)).startswith("flask_rest")
            for c in [sym, *class_bases(self.project, sym)] for b in getattr(c.node, "bases", ()))

    def unsound(self, sym: Symbol) -> str:
        """Why the guards written on `sym` may not be the ones that run, else ""."""
        self.load()
        is_class = sym.kind == "class"
        if is_class and sym.node.decorator_list:
            return "the resource class is decorated"
        for c in [sym, *class_bases(self.project, sym)] if is_class else [sym]:
            if c.node.name in self.attrs or (c.module, c.qualname) in self.tampered \
                    or not self.once(c.module, c.qualname.split(".")[0]):
                return f"'{c.node.name}' is bound or stored into more than once"
            named = [d.func if isinstance(d, ast.Call) else d for d in c.node.decorator_list]
            if isinstance(c.node, ast.ClassDef):
                named += c.node.bases
                for attr in _GUARD_LISTS:
                    if _body_binds(c.node, attr) > 1:
                        return f"'{attr}' of '{c.node.name}' is set more than once"
                for st in c.node.body:
                    if isinstance(st, _FUNC):
                        continue
                    if any(isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
                           and n.value.id in _GUARD_LISTS for n in ast.walk(st)):
                        return f"a guard list of '{c.node.name}' is changed"
                    if any(isinstance(t, ast.Name) and t.id in _GUARD_LISTS
                           for t in getattr(st, "targets", [getattr(st, "target", None)])):
                        named += [n for n in ast.walk(st.value) if isinstance(n, ast.Name)] if st.value else []
            top = self.bound(c.module)[0]
            for e in named:
                d = _dotted(e)
                if not d or len(top.get(d.split(".")[0], ())) > 1 or d.rsplit(".", 1)[-1] in self.attrs:
                    return f"a base or decorator of '{c.node.name}' is not bound once"
        return ""


# -- the scan ---------------------------------------------------------------------------------


@dataclass(eq=False)
class _Forward:
    call: ast.Call  # the call inside the registrar
    top: bool
    attr: str
    target: Optional["_Registrar"] = None  # None for a direct add_url_rule / add_resource


@dataclass(eq=False)
class _Registrar:
    fn: Fn
    forwards: list = field(default_factory=list)
    vparams: set = field(default_factory=set)  # parameters that reach a view argument
    uses: list = field(default_factory=list)  # (call, listed) | (call, _Registrar) for a forwarding use
    plain: bool = True
    judged: bool = False
    forwarded_kwargs: set = field(default_factory=set)  # ids of the `x` in `**x` it forwards
    exempts: list = field(default_factory=list)


class _Scanner:
    def __init__(self, project: PyProject):
        self.project = project
        self.fns: list = []
        self.sites: list = []
        self.refs: list = []  # (module, expr node, fns) of a Name/Attribute load that is not itself called
        self.by_node: dict = {}  # id(function node) -> _Registrar
        self.by_name: dict = {}  # name -> [_Registrar]
        self.shapes: dict = {}  # name -> True when every method registrar of that name reads the same
        self.proof = _Proof(project)
        self.out = Scan()
        self.done: set = set()  # ids of calls already counted
        self.left = _BUDGET
        self._load()
        if self.by_node:
            self.out.guard = self.proof.load().guard
        for reg in self.by_node.values():
            self._judge(reg)

    def _load(self) -> None:
        """Index the modules that register routes, then those that name a registrar, and so on."""
        left = list(self.project.iter_modules(include_tests=True))
        now = [m for m in left if _WORDS.search(m.pf.text)]
        for _ in range(_MAX_DEPTH + 1):
            if not now:
                return
            _index(self.project, now, self.fns, self.sites, self.refs)
            taken = {m.name for m in now}
            left = [m for m in left if m.name not in taken]
            self.by_node.clear()
            self.by_name.clear()
            self._find()
            now = [m for m in left if any(name in m.pf.text for name in self.by_name)] if self.by_name else []

    # -- which functions are registrars -----------------------------------------------------

    def _find(self) -> None:
        taken: set = set()  # ids of calls already known to forward
        for _depth in range(_MAX_DEPTH):
            found = []
            for fn in self.fns:
                if not fn.params or fn.node.name in DIRECT:
                    continue
                for call, top in fn.calls:
                    if id(call) in taken:
                        continue
                    forward, params = self._forward(fn, call, top)
                    if params:
                        taken.add(id(call))
                        found.append((fn, forward, params))
            if not found:
                return
            for fn, forward, params in found:
                reg = self.by_node.get(id(fn.node))
                if reg is None:
                    reg = self.by_node[id(fn.node)] = _Registrar(fn)
                    self.by_name.setdefault(fn.node.name, []).append(reg)
                reg.forwards.append(forward)
                reg.vparams |= params

    def _forward(self, fn: Fn, call: ast.Call, top: bool) -> tuple:
        """(the forwarding call, the parameters of `fn` it hands on as the view) or (None, set())."""
        func = call.func
        leaf = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if leaf in DIRECT and isinstance(func, ast.Attribute):
            base = func.value
            own = _dotted(base).split(".")[0] in fn.params or (
                isinstance(base, ast.Call) and _dotted(base.func) == "super")
            if not own and not self._web(fn.module, base, (fn,), fn.cls, leaf):
                return None, set()
            return _Forward(call, top, leaf), _view_params(fn, _view_expr(call, leaf))
        if leaf in self.by_name:
            targets, by_name = self._matches(Site(fn.module, call, (fn,), fn.cls, False))
            for target in [] if by_name else targets:
                if target.fn.node is fn.node:
                    continue
                env = _bind(target.fn, call, self._skips(target.fn, call), _raw(fn))
                params: set = set()
                for name in target.vparams:
                    got = env.get(name)
                    for v in ([got] if isinstance(got, V) else got or ()):
                        v = v[1] if isinstance(v, tuple) else v
                        params |= _view_params(fn, v.node)
                if params:
                    return _Forward(call, top, target.forwards[0].attr, target), params
        return None, set()

    def _judge(self, reg: _Registrar, seen: frozenset = frozenset()) -> None:
        """Set `plain` and `exempts`: the registrar, and every one it forwards to, hands the view on
        unchanged and does nothing else with it."""
        if reg.judged:
            return
        fn = reg.fn
        facts = fn.facts
        reg.forwarded_kwargs = {id(k.value) for f in reg.forwards for k in f.call.keywords if k.arg is None}
        passed: set = set()  # ids of the Name nodes that are a view argument of a forwarding call
        plain = all(_dotted(d) in ("staticmethod", "classmethod") for d in fn.node.decorator_list) \
            and not facts.view_functions and self._single(fn) \
            and all(self._once_at(fn.module, f.call.func, (fn,), frozenset()) for f in reg.forwards)
        names: set = set(reg.vparams)
        exempts: list = []
        for f in reg.forwards:
            if f.target is None:
                views = [_view_expr(f.call, f.attr)]
            else:
                env = _bind(f.target.fn, f.call, self._skips(f.target.fn, f.call), _raw(fn))
                views = [env[p].node for p in f.target.vparams if isinstance(env.get(p), V)]
                plain = plain and len(views) == len(f.target.vparams)
                if f.target not in seen and len(seen) < _MAX_DEPTH:
                    self._judge(f.target, seen | {reg})
                    plain = plain and f.target.plain
                    exempts += f.target.exempts
                else:
                    plain = False
            for view in views:
                base = _as_view(view)[0]
                if isinstance(base, ast.Name) and base.id in reg.vparams:
                    passed.add(id(base))
                    names.add(base.id)
                else:
                    plain = False
                    names |= {n.id for n in ast.walk(view) if isinstance(n, ast.Name)}
        reg.plain = plain and all(facts.only_passed(n, passed) for n in reg.vparams)
        for call, top in fn.calls:
            func = call.func
            if isinstance(func, ast.Attribute) and func.attr == "exempt" \
                    and any(isinstance(a, ast.Name) and a.id in names for a in call.args):
                exempts.append((fn.module, _dotted(func), top))
        reg.exempts, reg.judged = list(dict.fromkeys(exempts)), True

    def _single(self, fn: Fn) -> bool:
        """The registrar's own name has one binding, so what runs is the body that was read."""
        name = fn.node.name
        if name in self.proof.attrs or "add_url_rule" in self.proof.attrs or "add_resource" in self.proof.attrs:
            return False
        if fn.cls is not None:
            return not fn.cls.node.decorator_list and _body_binds(fn.cls.node, name) == 1 \
                and len(self.proof.bound(fn.module)[0].get(fn.cls.node.name, ())) <= 1
        if fn.parent is not None:
            return _body_binds(fn.parent, name) == 1
        return self.proof.once(fn.module, name)

    def _once_at(self, module: str, func, fns: tuple, shadow: frozenset) -> bool:
        """The name `func` is called by means one thing where it is written."""
        d = _dotted(func)
        if not d:
            return True
        head, dot, _ = d.partition(".")
        if head in shadow:
            return False
        for f in reversed(fns):
            if head in f.params or head in f.facts.binds or head in f.facts.changed:
                # a local object: its class decides the method. A local function: one definition.
                return bool(dot) or head not in f.params and head not in f.facts.binds \
                    and _body_binds(f.node, head) == 1
        sym = self.project.resolve(module, d)
        if sym is not None and sym.kind == "function":
            return self.proof.proven(module, d) is not None
        return len(self.proof.bound(module)[0].get(head, ())) <= 1

    # -- which registrar a call names --------------------------------------------------------

    def _skips(self, fn: Fn, call: ast.Call) -> bool:
        """The first parameter is filled by the receiver, not by an argument."""
        if not fn.method or not isinstance(call.func, ast.Attribute):
            return False
        d = _dotted(call.func.value)
        sym = self.project.resolve(fn.module, d) if d else None
        return any(_dotted(x) == "classmethod" for x in fn.node.decorator_list) \
            or not (sym is not None and sym.kind == "class")

    def _outside(self, module: str, name: str) -> bool:
        """`name` is imported from a package that is not the project's and not a web framework."""
        head = name.split(".")[0]
        if self.project.binding(module, head) is None or self.project.local_unresolved(module, name) \
                or self.project.unparsed_origin(module, name):
            return False
        q = self.project.qualify(module, name)
        top = q.split(".")[0]
        importer = self.project.module(module)
        return bool(top) and not top.startswith(_WEB) and self.project.module_for_import(importer.name, top) is None \
            and self.project.module(top) is None

    def _made(self, module: str, node, fns: tuple, cls: Optional[Symbol], depth: int = 0):
        """What the constructor call of `node` makes: a project class Symbol, "web" for a framework
        class, False for something else, None when no constructor is found."""
        if depth > 4 or node is None:
            return None
        if isinstance(node, (ast.List, ast.Dict, ast.Set, ast.Tuple, ast.Constant, ast.ListComp, ast.DictComp)):
            return False
        if isinstance(node, ast.Call):
            d = _dotted(node.func)
            if d == "super":
                bases = class_bases(self.project, cls) if cls is not None else []
                return bases[0] if bases else None
            if not d:
                return None
            sym = self.project.resolve(module, d)
            if sym is not None:
                return sym if sym.kind == "class" else None
            q = self.project.qualify(module, d)
            if q.startswith(".") or self.project.local_unresolved(module, d):
                return None
            leaf = q.rpartition(".")[2]
            if not (leaf[:1].isupper() or leaf in ("set", "list", "dict")):
                return None
            return "web" if leaf in _WEB_CLASSES or (q.startswith(_WEB) and leaf[:1].isupper()) else False
        d = _dotted(node)
        if not d:
            return None
        head = d.split(".")[0]
        for fn in reversed(fns):
            if head in fn.params:
                return (cls if head == fn.me else None) if d == head else None
            if fn.facts.local(head):
                values = fn.facts.binds.get(head, [])
                if d != head or len(values) != 1:
                    return None
                return self._made(module, values[0], fns, cls, depth + 1)
        sym = self.project.resolve(module, d)
        if sym is None:
            return False if self._outside(module, d) else None
        if sym.kind == "assign":
            return self._made(sym.module, getattr(sym.node, "value", None), (), None, depth + 1)
        return None

    def _web(self, module: str, base, fns: tuple, cls: Optional[Symbol], attr: str) -> bool:
        """`base` is not proven to be something other than a web app object."""
        got = self._made(module, base, fns, cls)
        if got is False:
            return False
        if not isinstance(got, Symbol) or find_method(self.project, got, attr) is None:
            return True
        # A project class with its own method: a web object only when it also has an outside base.
        return any(self.project.resolve(c.module, _dotted(b)) is None and _dotted(b) != "object"
                   for c in [got, *class_bases(self.project, got)] for b in getattr(c.node, "bases", ()))

    def _matches(self, site: Site) -> tuple:
        """(registrars this call runs, True when they were matched by the method name alone)."""
        func = site.call.func
        leaf = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        return self._named(site.module, func, leaf, site.fns, site.cls)

    def _named(self, module: str, func, leaf: str, fns: tuple, cls: Optional[Symbol]) -> tuple:
        if isinstance(func, ast.Name):
            around = {id(f.node) for f in fns}
            local = [r for r in self.by_name.get(leaf, ()) if r.fn.parent is not None and id(r.fn.parent) in around]
            if local:
                return local[-1:], False
        d = _dotted(func)
        sym = self.project.resolve(module, d) if d else None
        if sym is not None and sym.kind in ("function", "method"):
            reg = self.by_node.get(id(sym.node))
            return ([reg] if reg is not None else []), False
        if not isinstance(func, ast.Attribute):
            return [], False
        methods = [r for r in self.by_name.get(func.attr, ()) if r.fn.cls is not None]
        if not methods:
            return [], False
        got = self._made(module, func.value, fns, cls)
        if got is False or got == "web":
            return [], False
        if got is not None:
            found = find_method(self.project, got, func.attr)
            if found is not None:
                reg = self.by_node.get(id(found.node))
                return ([reg] if reg is not None else []), False
            mine = bool(fns) and isinstance(func.value, ast.Name) and func.value.id == fns[-1].me
            if not mine and not rests_on_unparsed(self.project, got):
                return [], False  # a class without that method
        return methods, True

    def _agree(self, name: str) -> bool:
        if name not in self.shapes:  # no `ast.dump`: it recurses with the depth of an expression
            self.shapes[name] = len({
                tuple((type(n).__name__, *(v for _, v in ast.iter_fields(n) if isinstance(v, (str, int))))
                      for part in (r.fn.node.args, *r.fn.node.body) for n in ast.walk(part))
                for r in self.by_name[name] if r.fn.cls is not None}) == 1
        return self.shapes[name]

    # -- reading every call -------------------------------------------------------------------

    def count(self, module: str, node) -> None:
        if not _is_test_module(self.project.module(module).pf.rel) and id(node) not in self.done:
            self.done.add(id(node))
            self.out.unread.append((self.project.module(module).pf.rel.replace("\\", "/"), node.lineno,
                                    node.col_offset))

    def _owner(self, fn: Fn, call: ast.Call, env: dict) -> Optional[V]:
        """The object `call` registers on, when it is `self` or a parameter passed on bare."""
        base = call.func.value if isinstance(call.func, ast.Attribute) else None
        if isinstance(base, ast.Call) and _dotted(base.func) == "super":
            return env.get("<self>")
        if isinstance(base, ast.Name) and base.id in fn.params and not fn.facts.rebound(base.id):
            got = env.get("<self>" if base.id == fn.me else base.id)
            return got if isinstance(got, V) else None
        return V(fn.module, base, (fn,), known=False) if base is not None else None

    def _known(self, owner: Optional[V], cls: Optional[Symbol]) -> bool:
        """`owner` is an object of a web library, and its name has one binding in the module that
        makes it -- else another object of that name would lend it a prefix."""
        d = _dotted(owner.node) if owner is not None and owner.node is not None else ""
        if not d or not owner.known or owner.default or d.split(".")[0] in owner.shadow \
                or self._made(owner.module, owner.node, owner.fns, cls) != "web":
            return False
        sym = self.project.resolve(owner.module, d)
        module, name = (sym.module, sym.qualname) if sym is not None and sym.kind == "assign" else (owner.module, d)
        return len(self.proof.bound(module)[3].get(name.split(".")[0], ())) == 1

    def _expand(self, reg: _Registrar, env: dict, site: Site, seen: frozenset) -> tuple:
        """(direct registrations one call of `reg` stands for, all of it was read)."""
        if reg in seen or len(seen) >= _MAX_DEPTH:
            return [], False
        out: list = []
        complete = True
        for forward in reg.forwards:
            self.left -= 1
            if self.left < 0 or self.start - self.left > _MAX_FORWARDS:
                return out, False
            fn, call = reg.fn, forward.call
            owner = self._owner(fn, call, env)
            if forward.target is None:
                got, ok = self._direct_call(reg, forward, env, owner, site)
            else:
                skip = self._skips(forward.target.fn, call)
                sent = _bind(forward.target.fn, call, skip, lambda a: _arg(reg, a, env))
                sent["<self>"] = owner if skip or not forward.target.fn.method else (
                    _value(fn, call.args[0], env)[0][0] if call.args else None)
                got, ok = self._expand(forward.target, sent, site, seen | {reg})
            complete = complete and ok
            for r in got:
                if not reg.plain or self._overrides(fn, forward, owner):
                    r.opaque = r.opaque or fn.node.name
                out.append(r)
        return out, complete

    def _overrides(self, fn: Fn, forward: _Forward, owner: Optional[V]) -> bool:
        """The project redefines, on the object's class, the method the registrar calls."""
        base = forward.call.func.value if isinstance(forward.call.func, ast.Attribute) else None
        if base is None:
            return False
        name, meant = forward.call.func.attr, None
        if forward.target is not None:
            meant = forward.target.fn.node
        made = self._made(owner.module, owner.node, owner.fns, fn.cls) if owner is not None else None
        for cls in (made, fn.cls if _dotted(base) == fn.me else None):
            found = find_method(self.project, cls, name) if isinstance(cls, Symbol) else None
            if found is not None and found.node is not meant \
                    and not (isinstance(base, ast.Call) and cls is made):
                return True
        return False

    def _direct_call(self, reg: _Registrar, forward: _Forward, env: dict, owner: Optional[V],
                     site: Site) -> tuple:
        fn, call, attr = reg.fn, forward.call, forward.attr
        values: list = []  # positional arguments as the call site fills them
        exact = True
        for a in call.args:
            got, ok = _value(fn, a, env)
            exact = exact and ok
            values += got
        view_expr = _view_expr(call, attr)
        base, as_name = _as_view(view_expr)
        unread = V(fn.module, None, known=False)
        bare = isinstance(base, ast.Name) and base.id in reg.vparams
        if bare:
            views = _value(fn, base, env)[0]
        else:  # not plain, so unknown: list what was passed in, for the rules that read the handler
            views = []
            for name in sorted(_view_params(fn, view_expr)):
                got = env.get(name) or []
                views += [v[1] if isinstance(v, tuple) else v for v in ([got] if isinstance(got, V) else got)]
            views = views or [unread]
        spread: dict = {}  # endpoint / methods that `**name` carries
        unsure: list = []  # they may also be changed or added
        for k in call.keywords:
            if k.arg is not None:
                continue
            name = k.value.id if isinstance(k.value, ast.Name) else None
            if name and name == fn.kwarg and fn.facts.only_passed(name, reg.forwarded_kwargs):
                for key, v in env.get(name, ()):
                    spread.setdefault(key, []).append(v)
                    if key == "**":
                        unsure.append(v)
            else:
                unsure.append(unread)

        def keyword(name: str, position: Optional[int]) -> Optional[list]:
            expr = _kw(call, name)
            if expr is None and position is not None and exact and len(values) > position:
                return [values[position]]
            if expr is not None:
                return _value(fn, expr, env)[0]
            return [unread] if unsure else spread.get(name)

        keywords: list = []
        path_guess = False
        if attr == "add_url_rule":
            expr = _kw(call, "rule")
            if expr is None and call.args and not isinstance(call.args[0], ast.Starred):
                expr = call.args[0]
            urls = _value(fn, expr, env)[0] if expr is not None else values[:1] if exact else []
        else:
            urls = []
            for a in call.args[1:]:
                urls += _value(fn, a, env)[0]
        if any(not u.known for u in urls):  # show the url literals written at the call instead
            path_guess = True
            urls = [u for u in urls if u.known] + [V(fn.module, ast.Constant(x))
                                                   for x in _literals(site.call) if x.startswith("/")]
        url_nodes = [u.node for u in urls] or [_unread_node()]
        endpoint = keyword("endpoint", 1 if attr == "add_url_rule" else None)
        if endpoint is None and as_name is not None and attr == "add_url_rule":
            endpoint = _value(fn, as_name, env)[0]
        if endpoint:
            node = endpoint[0].node if endpoint[0].known else _unread_node()
            keywords.append(ast.keyword("endpoint", node))
        methods = keyword("methods", None) if attr == "add_url_rule" else None
        hidden = bool(methods) and not methods[0].known
        if methods:
            node = methods[0].node if methods[0].known else ast.List(
                [ast.Constant(m) for m in dict.fromkeys(
                    ["GET", "POST", *(x for x in _literals(site.call) if x.upper() in _VERBS)])], ast.Load())
            keywords.append(ast.keyword("methods", node))
        owner_dotted = _dotted(owner.node) if owner is not None and owner.node is not None else ""
        known = self._known(owner, fn.cls)
        out: list = []
        read: list = []
        lost = False
        for v in views:
            node = v.node if v.node is not None else _unread_node()
            if attr == "add_url_rule":
                calls = [ast.Call(call.func, [], [ast.keyword("rule", u), ast.keyword("view_func", node), *keywords])
                         for u in url_nodes]
            else:
                calls = [ast.Call(call.func, [node, *url_nodes], list(keywords))]
            got = [Registration(site.module, attr, c, v.module, owner.module if owner else fn.module, owner_dotted,
                                known, path_guess, "", reg.exempts, site.call, hidden) for c in calls]
            out += got
            proof = self._proof(v)
            if proof is not None:
                for r in got:
                    r.unproven = proof
                read += got
            # A part that is a constant (a flag, a default) is no view; any other that is unread counts the call.
            if proof is None or proof == _TWICE:
                lost = lost or v.node is None or not isinstance(v.node, ast.Constant)
        direct_bare = bare and len(views) == 1 and views[0].known
        return read, bool(read) and not lost and (not direct_bare or len(read) == len(out))

    def _resolved(self, v: V) -> Optional[Symbol]:
        """The project function or class `v` names where it is written."""
        if v.node is None:
            return None
        head = _dotted(_as_view(v.node)[0]).split(".")[0]
        if head in v.shadow or any(head in f.params or f.facts.local(head) for f in v.fns) \
                or any(head in f.facts.changed for f in v.fns) and len(self.proof.bound(v.module)[3].get(head, ())) != 1:
            return None
        sym = view_target(self.project, v.module, v.node)[0]
        return sym if sym is not None and sym.kind in ("function", "class", "method") else None

    def _proof(self, v: V) -> Optional[str]:
        """None: no view can be named. "": its own guards are the ones that run. Else why not."""
        sym = self._resolved(v)
        if sym is None:
            return None
        module, node = v.module, v.node
        for _ in range(4):
            d = _dotted(_as_view(node)[0])
            alias = self.project.resolve(module, d) if d else None
            if alias is None or alias.kind != "assign":
                break
            if not (self.proof.once(module, d.split(".")[0]) and self.proof.once(alias.module, alias.qualname)):
                return _TWICE
            module, node = alias.module, getattr(alias.node, "value", None)
        if not d or self.proof.proven(module, d) is None:
            return _TWICE
        return self.proof.unsound(sym)

    def _call(self, reg: _Registrar, site: Site) -> tuple:
        """(registrations of one call of `reg`, all of it was read)."""
        call = site.call

        def value(a) -> tuple:
            if isinstance(a, ast.keyword):
                return [("**", V(site.module, None, known=False))], False
            return [V(site.module, a, site.fns, shadow=site.shadow)], not isinstance(a, ast.Starred)

        skip = self._skips(reg.fn, call)
        receiver = call.func.value if reg.fn.method and isinstance(call.func, ast.Attribute) else None
        if reg.fn.method and receiver is not None and not skip and call.args:
            receiver = call.args[0]
            env = _bind(reg.fn, ast.Call(call.func, call.args[1:], call.keywords), True, value)
        else:
            env = _bind(reg.fn, call, skip, value)
        env["<self>"] = V(site.module, receiver, site.fns, shadow=site.shadow) if receiver is not None else None
        self.start = self.left
        got, complete = self._expand(reg, env, site, frozenset())
        if self.left < 0:
            self.out.spent += 1
        if not self._once_at(site.module, call.func, site.fns, site.shadow):
            for r in got:
                r.opaque = r.opaque or reg.fn.node.name
        return got, complete

    def _by_name_only(self, targets: list, site: Site) -> None:
        """A method registrar's name on an object whose class is not proven: a route only with a
        literal url and a project view; otherwise counted when it looks like a registration."""
        call = site.call
        args = list(call.args) + [k.value for k in call.keywords]
        items = [x for a in args for x in (a.elts if isinstance(a, (ast.List, ast.Tuple)) else [a])]
        url = any(isinstance(x, ast.Constant) and isinstance(x.value, str) and x.value.startswith("/") for x in items)
        agree = self._agree(targets[0].fn.node.name)
        got, complete = self._call(targets[0], site) if agree else ([], False)
        if url:
            if agree and complete:
                targets[0].uses.append((call, True))
                for r in got:  # the object's class is not proven: nothing says this wrapper runs
                    r.opaque = r.opaque or targets[0].fn.node.name
                self.out.registrations.setdefault(site.module, []).extend(got)
            else:
                self.count(site.module, call)
            return
        more = sum(not isinstance(a, ast.Constant) for a in args) > 1 or any(isinstance(a, ast.Starred) for a in args)
        params = {p for fn in site.fns for p in fn.params}
        forwarded = sum(any(isinstance(n, ast.Name) and n.id in params for n in ast.walk(a)) for a in args) > 1
        if forwarded or (more and (got or any(isinstance(a, ast.Starred) for a in args))):
            self.count(site.module, call)

    def read(self) -> Scan:
        forwarding = {id(f.call): r for r in self.by_node.values() for f in r.forwards}
        for site in self.sites:
            call = site.call
            targets, by_name = self._matches(site) if self.by_name else ([], False)
            own = forwarding.get(id(call))
            if own is not None:
                for reg in [] if by_name else targets:
                    reg.uses.append((call, own))
            elif by_name:
                self._by_name_only(targets, site)
            else:
                for reg in targets:
                    got, complete = self._call(reg, site)
                    reg.uses.append((call, complete))
                    if not complete:
                        self.count(site.module, call)
                    self.out.registrations.setdefault(site.module, []).extend(got)
        self._references()
        self._by_getattr()
        self._followed()
        self._direct(forwarding)
        return self.out

    def _by_getattr(self) -> None:
        """`getattr(api, "add_org_resource")`: its calls are not seen."""
        for site in self.sites:
            args = site.call.args
            if isinstance(site.call.func, ast.Name) and site.call.func.id == "getattr" and len(args) > 1 \
                    and isinstance(args[1], ast.Constant) and isinstance(args[1].value, str):
                named = self.by_name.get(args[1].value, ())
                if named and self._made(site.module, args[0], site.fns, site.cls) is not False:
                    for reg in named:
                        reg.uses.append((None, False))
                    self.count(site.module, site.call)

    def _references(self) -> None:
        """A registrar handed on as a value (`add = api.add_org_resource`): its calls are not seen."""
        if not self.by_name:
            return
        for module, node, fns in self.refs:
            leaf = node.attr if isinstance(node, ast.Attribute) else node.id
            if leaf not in self.by_name:
                continue
            targets, by_name = self._named(module, node, leaf, fns, fns[-1].cls if fns else None)
            if by_name and not self._agree(leaf):
                self.count(module, node)
                continue
            for reg in targets[:1]:
                reg.uses.append((None, False))
                self.count(module, node)

    def _followed(self) -> None:
        """Every use of a registrar is listed: its own forwarding calls stand for nothing more.
        Any other direct forwarding call stays listed, with what it registers unknown."""
        followed: set = set()
        for _ in range(_MAX_DEPTH + 1):
            for reg in self.by_node.values():
                if reg.uses and all(u in followed if isinstance(u, _Registrar) else u for _, u in reg.uses):
                    followed.add(reg)
        for reg in self.by_node.values():
            if reg in followed:
                self.out.forwarders.update(id(f.call) for f in reg.forwards)
                self.out.exempts.update(
                    id(c) for c, _ in reg.fn.calls
                    if isinstance(c.func, ast.Attribute) and c.func.attr == "exempt"
                    and any(isinstance(a, ast.Name) and a.id in reg.fn.params for a in c.args))
                continue
            for f in reg.forwards:
                if f.target is None:
                    self.out.leftover[id(f.call)] = self._as_written(reg.fn.module, f.attr, f.call, reg.exempts,
                                                                     "" if reg.plain else reg.fn.node.name)
                if not reg.uses:  # nothing calls it that could be read
                    self.count(reg.fn.module, f.call)

    def _as_written(self, module: str, attr: str, call: ast.Call, exempts: list, opaque: str) -> Registration:
        """A forwarding call listed as it stands: its view is a parameter, so nothing is proven."""
        return Registration(module, attr, call, module, module, _dotted(call.func.value), False, True, opaque,
                            exempts, call, unproven="the view is not known")

    def _shadowed(self, site: Site, attr: str, view) -> None:
        """The view is a parameter around the call, but the module has that name too: listed, unknown."""
        if view is None:
            return
        head = _dotted(_as_view(view)[0]).split(".")[0]
        if any(head in f.params and head != f.me for f in site.fns) \
                and view_target(self.project, site.module, view)[0] is not None:
            self.out.leftover[id(site.call)] = self._as_written(site.module, attr, site.call, [],
                                                                 site.fns[-1].node.name)

    def _direct(self, forwarding: dict) -> None:
        """Direct registrations whose view cannot be read, `.route()` used as a function, and
        FastAPI/Starlette registrations inside a wrapper or with an endpoint that cannot be read."""
        for site in self.sites:
            call = site.call
            func = call.func
            if not isinstance(func, ast.Attribute) or id(call) in forwarding:
                continue
            attr = func.attr
            if attr in DIRECT:
                view = _view_expr(call, attr)
                if view is None and not (any(isinstance(a, ast.Starred) for a in call.args)
                                         or any(k.arg is None for k in call.keywords)):
                    continue
                if not self._resolved(V(site.module, view, site.fns, shadow=site.shadow)) \
                        and self._web(site.module, func.value, site.fns, site.cls, attr):
                    self.count(site.module, call)
                    self._shadowed(site, attr, view)
            elif attr == "route" and not site.decorator and (call.args or call.keywords):
                if self._web(site.module, func.value, site.fns, site.cls, attr):
                    self.count(site.module, call)
            elif attr in _FASTAPI:
                key = "endpoint" if "api" in attr else _FASTAPI[attr]
                view = call.args[1] if len(call.args) > 1 else next(
                    (k.value for k in call.keywords if k.arg in (key, "endpoint")), None)
                if view is None:
                    continue
                d = _dotted(view)
                sym = self.project.resolve(site.module, d) if d else None
                fn = site.fns[-1] if site.fns else None
                wrapped = fn is not None and any(isinstance(n, ast.Name) and n.id in fn.params
                                                 for n in ast.walk(view))
                if (wrapped or sym is None or sym.kind not in ("function", "method")) \
                        and self._web(site.module, func.value, site.fns, site.cls, attr):
                    self.count(site.module, call)


def _raw(fn: Fn):
    """Reads an argument of a call in `fn` as the expression itself."""
    def value(a) -> tuple:
        if isinstance(a, ast.keyword):
            return [], True
        return [V(fn.module, a)], not isinstance(a, ast.Starred)
    return value


def _arg(reg: _Registrar, a, env: dict) -> tuple:
    """`_value` for one argument of a forwarding call, `**x` included."""
    fn = reg.fn
    if not isinstance(a, ast.keyword):
        return _value(fn, a, env)
    name = a.value.id if isinstance(a.value, ast.Name) else None
    if name and name == fn.kwarg and fn.facts.only_passed(name, reg.forwarded_kwargs):
        return list(env.get(name, ())), True
    return [("**", _undecided(fn, a.value, env))], False


# Only a module whose text has one of these (or a registrar's name) can hold anything read here.
_WORDS = re.compile("|".join(DIRECT + tuple(_FASTAPI))
                    + r"|^(?![ \t]*@).*\.route\(", re.MULTILINE)


def _index(project: PyProject, modules: list, fns: list, sites: list, refs: list) -> None:
    """Add the functions, call sites and non-call name loads of `modules`."""
    conditional = (ast.If, ast.IfExp, ast.Try, ast.While, ast.For, ast.AsyncFor, ast.BoolOp,
                   *(getattr(ast, n) for n in ("Match", "TryStar") if hasattr(ast, n)))
    for mod in modules:
        symbols = project.symbols(mod.name)
        classes = {id(s.node): s for s in symbols.values() if s.kind == "class"}
        decorators: set = set()
        called: set = set()
        stack = [(mod.pf.tree, (), None, True, frozenset())]
        while stack:
            node, around, cls, top, shadow = stack.pop()
            fn = around[-1] if around else None
            if isinstance(node, (*_FUNC, ast.ClassDef)):
                decorators.update(id(d) for d in node.decorator_list)
                stack.extend((d, around, cls, top, shadow) for d in node.decorator_list)
            if isinstance(node, _FUNC):
                inner = Fn(mod.name, node, cls, fn.node if fn is not None else None)
                fns.append(inner)
                stack.extend((c, around + (inner,), None, True, frozenset()) for c in reversed(node.body))
                stack.extend((d, around, cls, top, shadow) for d in node.args.defaults + node.args.kw_defaults
                             if d is not None)
                continue
            if isinstance(node, ast.ClassDef):
                sym = classes.get(id(node)) or Symbol(mod.name, node.name, "class", node)
                own = {t.id for st in node.body for t in ast.walk(st) if not isinstance(st, (*_FUNC, ast.ClassDef))
                       and isinstance(t, ast.Name) and not isinstance(t.ctx, ast.Load)}
                own |= {st.name for st in node.body if isinstance(st, (*_FUNC, ast.ClassDef))}
                own |= {(a.asname or a.name).split(".")[0] for st in node.body
                        if isinstance(st, (ast.Import, ast.ImportFrom)) for a in st.names}
                stack.extend((c, around, sym, top, shadow | own) for c in reversed(node.body))
                continue
            if isinstance(node, ast.Call):
                called.add(id(node.func))
                sites.append(Site(mod.name, node, around, cls if not around else around[-1].cls,
                                  id(node) in decorators, shadow))
                if fn is not None:
                    fn.calls.append((node, top))
            elif isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load):
                if id(node) not in called:
                    refs.append((mod.name, node, around))
            inner_top = top and not isinstance(node, conditional)
            if isinstance(node, ast.Lambda):
                a = node.args
                shadow = shadow | {p.arg for p in a.posonlyargs + a.args + a.kwonlyargs
                                   + [x for x in (a.vararg, a.kwarg) if x]}
            elif isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                shadow = shadow | {t.id for g in node.generators for t in ast.walk(g.target)
                                   if isinstance(t, ast.Name)}
            stack.extend((c, around, cls, inner_top, shadow) for c in reversed(list(ast.iter_child_nodes(node))))


def scan(project: PyProject) -> Scan:
    """Every registration through a wrapper, and what could not be read (cached per project)."""
    got = project.__dict__.get("_registrar_scan")
    if got is None:
        try:
            got = _Scanner(project).read()
        except Exception:  # scanned code must not stop the scan; the note says what was not read
            got = Scan(failed=True)
        project.__dict__["_registrar_scan"] = got
    return got
