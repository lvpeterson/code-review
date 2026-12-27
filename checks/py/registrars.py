"""Routes registered through a project wrapper around `add_url_rule` / `add_resource`.

A registrar is a project function or method whose own body hands one of its parameters, as the
view or resource, to `add_url_rule`, `add_resource` or another registrar (at most 3 deep). A call
of a registrar is read as the direct call it stands for, so the route goes through the same path
as a direct one. Nothing here guesses what a value went through:

- a registrar is PLAIN when it hands the view on bare and does nothing else with it (`_plain`);
  the routes of any other are opaque, and their authentication is unknown;
- a url, endpoint, method list or object registered on is known only when it is a literal or the
  registrar's own parameter passed on unchanged; every value keeps the module it was written in.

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
_MUTATORS = frozenset({"append", "extend", "insert", "update", "setdefault", "pop", "popitem", "remove", "clear",
                       "sort", "reverse", "add", "discard", "__setitem__", "__delitem__", "__setattr__"})
# Limits of one call of a registrar; a call that reaches one is counted in the note.
_MAX_DEPTH = 3
_MAX_FORWARDS = 1000
_MAX_TOTAL = 20_000  # forwards read in one scan
_MAX_NAMES = 200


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


@dataclass(eq=False)
class V:
    """A value, with where it was written. `known` False: it is not a literal or a parameter passed
    on unchanged, and `guess` holds what the call filled the parameters it is built from with."""
    module: str
    node: Optional[ast.AST]
    fns: tuple = ()
    known: bool = True
    default: bool = False  # a registrar's own default
    guess: tuple = ()


@dataclass(eq=False)
class Registration:
    """The direct call that a call of a registrar stands for."""
    module: str  # where the registrar call is written
    attr: str  # "add_url_rule" | "add_resource"
    call: ast.Call
    view_module: str
    owner_module: str
    owner: str  # dotted name of the object registered on
    owner_known: bool  # its constructor call was found
    held: bool  # the registrar registers on an object the instance holds
    path_guess: bool  # the url or the prefix is undecided
    opaque: str  # name of the registrar that is not plain, else ""
    exempts: list  # (module, `csrf.exempt` dotted, unconditional) applied by the registrars
    site: ast.Call = None
    methods_unknown: bool = False  # `call` lists a stand-in for methods the registrar does not show


@dataclass
class Scan:
    registrations: dict = field(default_factory=dict)  # module -> [Registration]
    forwarders: set = field(default_factory=set)  # ids of calls whose registrations are all listed
    leftover: dict = field(default_factory=dict)  # id(direct forwarding call) -> Registration, when not listed
    unread: list = field(default_factory=list)  # (rel file, line, col) of calls whose routes are not checked
    exempts: set = field(default_factory=set)  # ids of `.exempt(view)` calls inside followed registrars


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


def _strings(values) -> list:
    """The string literals written in `values`, or in what an undecided one is built from."""
    out: list = []
    for v in values:
        for x in (v.guess if not v.known else (v,)):
            nodes = x.node.elts if isinstance(x.node, (ast.List, ast.Tuple)) else [x.node]
            out += [n.value for n in nodes if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    return list(dict.fromkeys(out))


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
    unless there is no other."""
    called = {n.func.id for n in ast.walk(expr) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    out: set = set()
    seen: set = set()
    todo = [n.id for n in ast.walk(expr) if isinstance(n, ast.Name)]
    while todo and len(seen) < _MAX_NAMES:
        name = todo.pop()
        if name in seen or name == fn.me:
            continue
        seen.add(name)
        if name in fn.params:
            out.add(name)
        for value in fn.facts.binds.get(name, ()):
            if value is not None:
                todo += [n.id for n in ast.walk(value) if isinstance(n, ast.Name)]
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
        return [_undecided(fn, expr.value, env)], False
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
                return [V(got.module, e, got.fns) for e in got.node.elts], True
    if _literal(expr):
        return [V(fn.module, expr)], True
    return [_undecided(fn, expr, env)], True


def _undecided(fn: Fn, expr, env: dict) -> V:
    guess: list = []
    for name in sorted(_reach(fn, expr)):
        got = env.get(name)
        if isinstance(got, V):
            got = [got]
        for item in got or ():
            item = item[1] if isinstance(item, tuple) else item
            guess += item.guess if not item.known else [item]
    return V(fn.module, None, known=False, guess=tuple(guess[:_MAX_NAMES]))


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
        v = got[0] if len(got) == 1 else V(got[0].module if got else fn.module, None, known=False, guess=tuple(got))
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
        self.out = Scan()
        self.done: set = set()  # ids of calls already counted
        self.left = _MAX_TOTAL
        self._load()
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
            and not facts.view_functions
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
        if name not in self.shapes:
            self.shapes[name] = len({
                (ast.dump(r.fn.node.args), tuple(ast.dump(s) for s in r.fn.node.body))
                for r in self.by_name[name] if r.fn.cls is not None}) == 1
        return self.shapes[name]

    # -- reading every call -------------------------------------------------------------------

    def count(self, module: str, node) -> None:
        if not _is_test_module(self.project.module(module).pf.rel) and id(node) not in self.done:
            self.done.add(id(node))
            self.out.unread.append((self.project.module(module).pf.rel.replace("\\", "/"), node.lineno,
                                    node.col_offset))

    def _owner(self, fn: Fn, call: ast.Call, env: dict) -> tuple:
        """(V of the object `call` registers on, or None; it is held by the instance)."""
        base = call.func.value if isinstance(call.func, ast.Attribute) else None
        if isinstance(base, ast.Call) and _dotted(base.func) == "super":
            return env.get("<self>"), False
        if isinstance(base, ast.Name) and base.id in fn.params and not fn.facts.rebound(base.id):
            got = env.get("<self>" if base.id == fn.me else base.id)
            return (got if isinstance(got, V) else None), False
        held = base is not None and fn.me is not None and _dotted(base).split(".")[0] == fn.me
        return (V(fn.module, base, (fn,), known=False) if base is not None else None), held

    def _expand(self, reg: _Registrar, env: dict, site: Site, budget: list, seen: frozenset) -> tuple:
        """(direct registrations one call of `reg` stands for, all of it was read)."""
        if reg in seen or len(seen) >= _MAX_DEPTH:
            return [], False
        out: list = []
        complete = True
        for forward in reg.forwards:
            budget[0] -= 1
            if budget[0] < 0:
                return out, False
            fn, call = reg.fn, forward.call
            owner, held = self._owner(fn, call, env)
            if forward.target is None:
                got, ok = self._direct_call(reg, forward, env, owner, held, site)
            else:
                skip = self._skips(forward.target.fn, call)
                sent = _bind(forward.target.fn, call, skip, lambda a: _arg(reg, a, env))
                sent["<self>"] = owner if skip or not forward.target.fn.method else (
                    _value(fn, call.args[0], env)[0][0] if call.args else None)
                got, ok = self._expand(forward.target, sent, site, budget, seen | {reg})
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

    def _direct_call(self, reg: _Registrar, forward: _Forward, env: dict, owner: Optional[V], held: bool,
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
        if isinstance(base, ast.Name) and base.id in reg.vparams:
            view = _value(fn, base, env)[0]
        else:
            view = [_undecided(fn, base, env)]
        views: list = []
        for v in view:
            views += [v] if v.known else list(v.guess) or [v]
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
                unsure.append(_undecided(fn, k.value, env))

        def keyword(name: str, position: Optional[int]) -> Optional[list]:
            expr = _kw(call, name)
            if expr is None and position is not None and exact and len(values) > position:
                return [values[position]]
            if expr is not None:
                return _value(fn, expr, env)[0]
            got = spread.get(name)
            if unsure:
                return [V(fn.module, None, known=False, guess=tuple((got or []) + unsure))]
            return got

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
        if any(not u.known for u in urls):
            path_guess = True
            urls = [u for u in urls if u.known] + [V(fn.module, ast.Constant(s))
                                                   for s in _strings(u for u in urls if not u.known)]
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
                [ast.Constant(m) for m in dict.fromkeys(["GET", "POST", *_strings(methods)])], ast.Load())
            keywords.append(ast.keyword("methods", node))
        owner_dotted = _dotted(owner.node) if owner is not None and owner.node is not None else ""
        known = bool(owner_dotted) and owner.known and not owner.default \
            and self._made(owner.module, owner.node, owner.fns, fn.cls) not in (None, False)
        out: list = []
        for v in views:
            node = v.node if v.node is not None else _unread_node()
            if attr == "add_url_rule":
                calls = [ast.Call(call.func, [], [ast.keyword("rule", u), ast.keyword("view_func", node), *keywords])
                         for u in url_nodes]
            else:
                calls = [ast.Call(call.func, [node, *url_nodes], list(keywords))]
            out += [Registration(site.module, attr, c, v.module, owner.module if owner else fn.module,
                                 owner_dotted, known, held, path_guess or not known, "", reg.exempts, site.call,
                                 hidden)
                    for c in calls]
        read = [r for r, v in zip(out, [v for v in views for _ in (url_nodes if attr == "add_url_rule" else [0])])
                if self._resolved(v)]
        # A part that is a constant (a flag, a default) is no view; any other that is unread counts the call.
        lost = any(v.node is None or not isinstance(v.node, ast.Constant) for v in views if not self._resolved(v))
        direct_bare = len(view) == 1 and view[0].known
        return read, bool(read) and not lost and (not direct_bare or len(read) == len(out))

    def _resolved(self, v: V) -> bool:
        """`v` names a project function or class where it is written."""
        if v.node is None:
            return False
        head = _dotted(_as_view(v.node)[0]).split(".")[0]
        if any(head in f.params or f.facts.local(head) for f in v.fns):
            return False
        sym = view_target(self.project, v.module, v.node)[0]
        return sym is not None and sym.kind in ("function", "class", "method")

    def _call(self, reg: _Registrar, site: Site) -> tuple:
        """(registrations of one call of `reg`, all of it was read)."""
        call = site.call

        def value(a) -> tuple:
            if isinstance(a, ast.keyword):
                return [("**", V(site.module, None, known=False))], False
            return [V(site.module, a, site.fns)], not isinstance(a, ast.Starred)

        skip = self._skips(reg.fn, call)
        receiver = call.func.value if reg.fn.method and isinstance(call.func, ast.Attribute) else None
        if reg.fn.method and receiver is not None and not skip and call.args:
            receiver = call.args[0]
            env = _bind(reg.fn, ast.Call(call.func, call.args[1:], call.keywords), True, value)
        else:
            env = _bind(reg.fn, call, skip, value)
        env["<self>"] = V(site.module, receiver, site.fns) if receiver is not None else None
        budget = [min(_MAX_FORWARDS, self.left)]
        start = budget[0]
        got = self._expand(reg, env, site, budget, frozenset())
        self.left -= start - max(budget[0], 0)
        return got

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
                    self.out.leftover[id(f.call)] = Registration(
                        reg.fn.module, f.attr, f.call, reg.fn.module, reg.fn.module, _dotted(f.call.func.value),
                        False, False, True, "" if reg.plain else reg.fn.node.name, reg.exempts, f.call)
                if not reg.uses:  # nothing calls it that could be read
                    self.count(reg.fn.module, f.call)

    def _shadowed(self, site: Site, attr: str, view) -> None:
        """The view is a parameter around the call, but the module has that name too: listed, unknown."""
        if view is None:
            return
        head = _dotted(_as_view(view)[0]).split(".")[0]
        if any(head in f.params and head != f.me for f in site.fns) \
                and view_target(self.project, site.module, view)[0] is not None:
            self.out.leftover[id(site.call)] = Registration(
                site.module, attr, site.call, site.module, site.module, _dotted(site.call.func.value), False, False,
                True, site.fns[-1].node.name, [], site.call)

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
                if not self._resolved(V(site.module, view, site.fns)) \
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
        stack = [(mod.pf.tree, (), None, True)]
        while stack:
            node, around, cls, top = stack.pop()
            fn = around[-1] if around else None
            if isinstance(node, (*_FUNC, ast.ClassDef)):
                decorators.update(id(d) for d in node.decorator_list)
                stack.extend((d, around, cls, top) for d in node.decorator_list)
            if isinstance(node, _FUNC):
                inner = Fn(mod.name, node, cls, fn.node if fn is not None else None)
                fns.append(inner)
                stack.extend((c, around + (inner,), None, True) for c in reversed(node.body))
                stack.extend((d, around, cls, top) for d in node.args.defaults + node.args.kw_defaults
                             if d is not None)
                continue
            if isinstance(node, ast.ClassDef):
                sym = classes.get(id(node)) or Symbol(mod.name, node.name, "class", node)
                stack.extend((c, around, sym, top) for c in reversed(node.body))
                continue
            if isinstance(node, ast.Call):
                called.add(id(node.func))
                sites.append(Site(mod.name, node, around, cls if not around else around[-1].cls,
                                  id(node) in decorators))
                if fn is not None:
                    fn.calls.append((node, top))
            elif isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load):
                if id(node) not in called:
                    refs.append((mod.name, node, around))
            inner_top = top and not isinstance(node, conditional)
            stack.extend((c, around, cls, inner_top) for c in reversed(list(ast.iter_child_nodes(node))))


def scan(project: PyProject) -> Scan:
    """Every registration through a wrapper, and what could not be read (cached per project)."""
    got = project.__dict__.get("_registrar_scan")
    if got is None:
        got = project.__dict__["_registrar_scan"] = _Scanner(project).read()
    return got
