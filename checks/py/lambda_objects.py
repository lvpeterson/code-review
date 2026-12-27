"""Object state for the Lambda reply reader: what a project class instance holds, across methods.

An instance is an `_Obj` in the reader's heap: attribute name -> ref. Its methods are inlined with
`self` bound to it, so a field written by one method is what another method reads -- per field, per
instance, in call order, one state per path like every other value. Paths are merged by the
reader's join (a field with two values holds a choice). Inlining is capped by the reader's depth
and call caps, and by recursion.

Where the state cannot be proven -- an unknown base, `setattr` or `__dict__`, an unknown method, a
call that was not followed, an instance handed to unread code -- the values that went into the
object are kept in its bag, and a read that would otherwise be clean is REVIEW.

Under all of that are the net in `lambda_net` and the escape rule in `lambda_escape`, which do not
depend on the paths followed.
"""
from __future__ import annotations

import ast
from typing import NamedTuple, Optional

from checks.py.callgraph import _dotted, class_bases
from checks.py.lambda_escape import LOOSE, Escape
from checks.py.lambda_net import Net, field_writes
from checks.py.project import Symbol
from checks.py.taint import NO_TAINT

_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
_DEFERRED = (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp, ast.FunctionDef,
             ast.AsyncFunctionDef)
# Bases that add no state the reader cannot see.
_PLAIN_BASES = frozenset({"object", "ABC", "abc.ABC", "Generic", "typing.Generic", "Protocol", "typing.Protocol",
                          "NamedTuple", "typing.NamedTuple"})
# Subclasses of these are values, not holders of attributes: the reader treats them as before.
_VALUE_BASES = frozenset({"dict", "OrderedDict", "defaultdict", "UserDict", "list", "str", "bytes", "tuple", "set",
                          "int", "TypedDict", "Enum", "IntEnum", "StrEnum", "Flag"})
_PLAIN_DECORATORS = frozenset({"dataclass", "total_ordering", "final"})
_MUTATORS = frozenset({"append", "appendleft", "extend", "add", "insert", "update", "setdefault", "write", "push",
                       "__setitem__"})


class _Class(NamedTuple):
    sym: Symbol
    mro: tuple          # the class, then its project bases
    methods: dict       # name -> (Symbol, "method" | "static" | "class" | "property")
    setters: dict       # property name -> Symbol
    owners: dict        # id(method node) -> the class that defines it
    opaque: bool        # a base that is not known may hold state
    dynamic: bool       # attributes are written in ways that cannot be followed
    record: bool        # dataclass or NamedTuple: fields come from the annotations
    writers: frozenset  # methods that may change the object
    overridden: frozenset  # methods a subclass replaces: the solver may read the wrong one
    written: dict  # field -> ((method symbol, the values it writes, copies a field, in a loop))


class _Obj:
    def __init__(self, info: _Class, origin: int, fields=None, dirty: bool = False, bag=()):
        self.info, self.origin = info, origin   # origin: the constructor call, read as a plain value
        self.fields: dict = dict(fields or {})
        self.dirty = dirty
        self.bag: tuple = tuple(bag)

    def copy(self) -> "_Obj":
        return _Obj(self.info, self.origin, self.fields, self.dirty, self.bag)

    @property
    def unproven(self) -> bool:
        return self.dirty or self.info.opaque


def _decorators(fn) -> set:
    return {_dotted(d.func if isinstance(d, ast.Call) else d) for d in fn.decorator_list}


def _me(fn) -> Optional[str]:
    args = fn.args.posonlyargs + fn.args.args
    return args[0].arg if args else None


def _root_name(node) -> Optional[str]:
    while isinstance(node, (ast.Subscript, ast.Attribute, ast.Call)):
        node = node.func if isinstance(node, ast.Call) else node.value
    return node.id if isinstance(node, ast.Name) else None


def _scan_method(fn) -> tuple:
    """(writes self, writes it in a way that cannot be followed, the self methods it calls, those it
    calls where the reader does not look)."""
    me = _me(fn)
    writes, dynamic, calls, unseen = False, False, set(), set()
    stack = [(n, False) for n in fn.body]
    while stack:
        n, deferred = stack.pop()
        wrote = False
        if isinstance(n, (ast.Attribute, ast.Subscript)) and isinstance(n.ctx, (ast.Store, ast.Del)):
            wrote = _root_name(n) == me
        if isinstance(n, ast.Attribute) and n.attr == "__dict__" and _root_name(n) == me:
            dynamic = True
        elif isinstance(n, ast.Call):
            name = _dotted(n.func)
            if name in ("setattr", "vars", "object.__setattr__") and n.args and _root_name(n.args[0]) == me:
                dynamic = True
            if isinstance(n.func, ast.Attribute) and _root_name(n.func) == me:
                base = n.func.value
                if isinstance(base, ast.Name):
                    calls.add(n.func.attr)
                    if deferred:
                        unseen.add(n.func.attr)
                elif n.func.attr in _MUTATORS:
                    wrote = True
        writes |= wrote
        dynamic |= wrote and deferred
        inside = deferred or isinstance(n, _DEFERRED)
        stack += [(c, inside) for c in ast.iter_child_nodes(n)]
    return writes, dynamic, calls, unseen


def class_info(project, sym: Symbol) -> Optional[_Class]:
    """What the reader needs about the class `sym`; None when its instances are plain values."""
    cache = project.__dict__.setdefault("_lambda_classes", {})
    if id(sym.node) in cache:
        return cache[id(sym.node)]
    cache[id(sym.node)] = None
    if not isinstance(sym.node, ast.ClassDef):
        return None
    mro = (sym, *class_bases(project, sym))
    methods, setters, owners, scans = {}, {}, {}, {}
    opaque = dynamic = record = False
    overridden: set = set()
    every: dict = {}  # id(function) -> (symbol, name)
    supered: set = set()
    unseen: set = set()
    for cls in mro:
        for base in cls.node.bases:
            name = _dotted(base.value if isinstance(base, ast.Subscript) else base)
            found = project.resolve(cls.module, name) if name else None
            if name.rpartition(".")[2] == "NamedTuple":
                record = True
            if found is not None and found.kind == "class":
                continue
            if name.rpartition(".")[2] in _VALUE_BASES:
                return None
            opaque |= name not in _PLAIN_BASES
        dynamic |= any(k.arg == "metaclass" for k in cls.node.keywords)
        for dec in _decorators(cls.node):
            record |= dec.rpartition(".")[2] == "dataclass"
            dynamic |= dec.rpartition(".")[2] not in _PLAIN_DECORATORS
        own: dict = {}
        for fn in (n for n in cls.node.body if isinstance(n, _FUNCS)):
            names = _decorators(fn)
            method = Symbol(cls.module, f"{cls.qualname}.{fn.name}", "method", fn)
            owners[id(fn)] = cls
            if any(d.endswith(".setter") for d in names):
                setters.setdefault(fn.name, method)
            elif any(d.endswith(".deleter") for d in names):
                continue
            else:
                kind = ("static" if "staticmethod" in names else "class" if "classmethod" in names else
                        "property" if {d.rpartition(".")[2] for d in names} & {"property", "cached_property"}
                        else "method")
                own[fn.name] = (method, kind)
            if not names & {"staticmethod", "classmethod"}:
                every[id(fn)] = (method, fn.name)
            supered |= {n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute) and Objects.is_super(n.value)}
            writes, hidden, calls, deferred = _scan_method(fn)
            unseen |= deferred
            dynamic |= hidden or fn.name in ("__getattr__", "__setattr__", "__getattribute__")
            have = scans.get(fn.name, (False, set()))
            scans[fn.name] = (have[0] or writes, have[1] | calls)
        for name, found in own.items():
            if methods.setdefault(name, found) is not found:
                overridden.add(name)
    callers: dict = {}
    for name, (_, calls) in scans.items():
        for c in calls:
            callers.setdefault(c, []).append(name)
    writers = {name for name, (writes, _) in scans.items() if writes}
    stack = list(writers)
    while stack:
        for name in callers.get(stack.pop(), ()):
            if name not in writers:
                writers.add(name)
                stack.append(name)
    dynamic |= bool(unseen & writers)
    reached = {id(m.node) for m, _ in methods.values()} | {id(m.node) for m in setters.values()}
    written: dict = {}
    for key, (method, name) in every.items():
        if key in reached or name in supered:  # a replaced method nothing calls writes nothing
            for field, (values, copies, looped) in field_writes(method.node).items():
                written[field] = written.get(field, ()) + ((method, values, copies, looped),)
    out = cache[id(sym.node)] = _Class(sym, mro, methods, setters, owners, opaque, dynamic, record,
                                       frozenset(writers), frozenset(overridden), written)
    return out


class Objects(Net, Escape):
    """The object half of the reply reader (mixed into its `_Walker`)."""

    def init_objects(self) -> None:
        self.class_refs: dict = {}   # (class, attribute) -> the ref every instance shares
        self.field_refs: set = set()
        self.running: set = set()    # methods being inlined, to stop at recursion
        self.reads: dict = {}        # id(function) -> the attribute names it reads on `self`
        self.whole: dict = {}        # function -> it uses `self` as a value
        self.loads: dict = {}        # id(function) -> the attribute names it loads from `self`
        self.sources: dict = {}      # function -> what each of its names may hold
        self.loose: set = set()      # instances that escaped, for the handler being read
        self.init_net()

    def one(self, pairs: list) -> tuple:
        """One (state, ref) for every path's (state, ref): each field holds what any path left."""
        if len(pairs) == 1:
            return pairs[0]
        from checks.py.lambda_response import _State
        joined = self.join([_State({**s.env, "<value>": r}, s.heap, s.imprecise) for s, r in pairs], True)
        ref = joined.env.pop("<value>")
        return joined, ref

    # -- finding the object ------------------------------------------------

    def is_local(self, frame, name: str) -> bool:
        return name in frame.params or frame.fn is None and not frame.class_body

    def instances(self, state, ref: int) -> list:
        """The instances at `ref`: itself, or those among the values joined paths left there."""
        from checks.py.lambda_response import _Seq
        obj = state.heap.get(ref)
        if isinstance(obj, _Obj):
            return [ref]
        if isinstance(obj, _Seq) and obj.choice:
            return [r for r in obj.items if isinstance(state.heap.get(r), _Obj)]
        return []

    def held_object(self, frame, state, expr) -> Optional[int]:
        """The instance `expr` names (a variable, a module instance, a field chain); no side effects."""
        if isinstance(expr, ast.Name):
            ref = state.env.get(expr.id)
            if ref is None and not self.is_local(frame, expr.id):
                ref = self.module_value(state, frame.ctx.sym.module, expr.id)
        elif isinstance(expr, ast.Attribute):
            base = self.held_object(frame, state, expr.value)
            ref = None
            for one in [] if base is None else self.instances(state, base):
                ref = state.heap[one].fields.get(expr.attr, ref)
        else:
            return None
        return ref if self.instances(state, ref) else None

    def receiver(self, frame, state, expr) -> Optional[tuple]:
        """(state, ref of an instance) for the receiver `expr`, else None. A chain of calls is
        unrolled, so its length does not nest."""
        links: list = []
        while isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and not self.is_super(expr.func.value):
            links.append(expr)
            expr = expr.func.value
        if isinstance(expr, ast.Call):
            got = self.first_object(frame, state, expr)
        else:
            ref = self.held_object(frame, state, expr)
            got = None if ref is None else (state, ref)
        for call in reversed(links):
            if got is None:
                # not a chain on an object: the call itself may still build or return one
                got = self.first_object(frame, state, call)
                continue
            state, ref = got
            out = self.dispatch(frame, call, state.fork(), ref)
            got = self.as_object(self.one(out)) if out else None
        return got

    def as_object(self, pair: tuple) -> Optional[tuple]:
        return pair if self.instances(*pair) else None

    def first_object(self, frame, state, call) -> Optional[tuple]:
        """The instance `call` builds or returns (a constructor, a factory, a chain step)."""
        if self.is_super(call) or self.resolve(frame, call) is None and self.class_of(frame, call) is None:
            if not (isinstance(call.func, ast.Attribute) and self.held_object(frame, state, call.func.value)):
                return None
        out = self.call(frame, call, state.fork())
        return self.as_object(self.one(out)) if out else None

    @staticmethod
    def is_super(expr) -> bool:
        return isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "super"

    def class_of(self, frame, call) -> Optional[_Class]:
        """The project class `call` constructs."""
        func = call.func
        if isinstance(func, ast.Name) and frame.cls is not None and func.id == frame.cls[0]:
            return frame.cls[1]
        if isinstance(func, ast.Name) and func.id in frame.local_defs:
            return None
        name = _dotted(func)
        sym = self.project.resolve(frame.ctx.sym.module, name) if name else None
        return class_info(self.project, sym) if sym is not None and sym.kind == "class" else None

    # -- calls -------------------------------------------------------------

    def object_call(self, frame, call, state) -> Optional[list]:
        """A constructor or a method of an instance; None when `call` is neither."""
        func = call.func
        info = self.class_of(frame, call)
        if info is not None:
            return self.construct(frame, call, state, info)
        if isinstance(func, ast.Name):
            ref = state.env.get(func.id)
            if self.instances(state, ref) or ref is None and not self.is_local(frame, func.id) \
                    and self.held_object(frame, state, func) is not None:
                ref = self.held_object(frame, state, func)
                return self.dispatch(frame, call, state, ref, "__call__")
            aliased = self.unalias(frame, func)
            if not isinstance(aliased, ast.Attribute):
                return None
            func = aliased
            call = ast.copy_location(ast.Call(func=func, args=call.args, keywords=call.keywords), call)
            self.synthetic.append(call)
        if isinstance(func, ast.Call):  # `G()(event)`
            got = self.first_object(frame, state, func)
            return None if got is None else self.dispatch(frame, call, got[0], got[1], "__call__")
        if not isinstance(func, ast.Attribute):
            return None
        if self.is_super(func.value):
            return self.super_call(frame, call, state)
        got = self.receiver(frame, state, func.value)
        return None if got is None else self.dispatch(frame, call, got[0], got[1])

    def dispatch(self, frame, call, state, ref: int, name: str = "") -> Optional[list]:
        if not isinstance(state.heap[ref], _Obj):
            out: list = []
            for one in self.instances(state, ref):
                out += self.dispatch(frame, call, state.fork(), one, name) or []
            return self.squash(out) or None
        obj = state.heap[ref]
        name = name or call.func.attr
        found = obj.info.methods.get(name)
        if found is None or name in obj.fields or found[1] == "property":
            if not obj.unproven:
                return None
            state, args = self.arguments(frame, call, state)
            return self.not_followed(frame, call, state, ref, args)
        sym, kind = found
        state, args = self.arguments(frame, call, state)
        if obj.unproven:  # it may keep them where the reader does not look
            self.keep(state, ref, [r for _, r in args])
        got = self.inline(frame, call, (sym.node, sym, call.func), state, args, recv=ref, info=obj.info)
        if got is None:
            return self.not_followed(frame, call, state, ref, args)
        if name in obj.info.overridden:
            for s, value in got:
                held = s.heap.get(value)
                if held is not None and hasattr(held, "fixed"):
                    held.fixed = True
        return got

    def super_call(self, frame, call, state) -> Optional[list]:
        if frame.method is None:
            return None
        me, info, owner = frame.method
        ref = state.env.get(me)
        if not isinstance(state.heap.get(ref), _Obj):
            return None
        after = info.mro[info.mro.index(owner) + 1:] if owner in info.mro else ()
        state, args = self.arguments(frame, call, state)
        for cls in after:
            sym = self.project.symbols(cls.module).get(f"{cls.qualname}.{call.func.attr}")
            if sym is not None and sym.kind == "method":
                got = self.inline(frame, call, (sym.node, sym, call.func), state, args, recv=ref, info=info)
                if got is not None:
                    return got
                break
        return self.not_followed(frame, call, state, ref, args) if info.opaque else None

    def not_followed(self, frame, call, state, ref: int, args: list) -> list:
        """A method the reader cannot read: it may put any argument anywhere in the object."""
        self.lose(state, ref, [r for _, r in args])
        return [(state, self.unread_from(frame, call, state, ref))]

    def lose(self, state, ref: int, values: list) -> None:
        obj = state.heap[ref].copy()
        obj.dirty = True
        state.heap[ref] = obj
        self.keep(state, ref, values)

    def keep(self, state, ref: int, values: list) -> None:
        """`values` went into the object."""
        obj = state.heap[ref].copy()
        obj.bag = tuple(dict.fromkeys(obj.bag + tuple(r for r in values if r != ref)))
        state.heap[ref] = obj

    def bag_taint(self, state, obj: _Obj) -> frozenset:
        out: set = set()
        for r in (*obj.bag, *obj.fields.values()):
            out |= self.taint_of(state, r)
        return frozenset(out)

    def unread_from(self, frame, expr, state, ref: int) -> int:
        """A value read from an unproven object: what the solver says of `expr`, else whatever
        went into the object, as REVIEW."""
        plain = self.leaf(state, frame, expr, True)
        if self.carries(state, plain):
            return plain
        taint = self.bag_taint(state, state.heap[ref])
        return self.review_leaf(state, frame, expr, taint) if taint else plain

    def review_leaf(self, state, frame, node, taint: frozenset) -> int:
        from checks.py.lambda_response import _Ctx, _Leaf
        leaf = _Leaf(node, _Ctx(frame.ctx.sym, {id(node): taint}))
        leaf.unfollowed = leaf.review = leaf.fixed = True
        return self.new(state, leaf)

    def construct(self, frame, call, state, info: _Class) -> list:
        state, args = self.arguments(frame, call, state)
        plain = self.leaf(state, frame, call, True)  # the instance read as a value, as for any other call
        ref = self.new(state, _Obj(info, plain, dirty=info.dynamic))
        self.made[ref] = info
        for cls in reversed(info.mro):
            for name, value in self.class_values(cls):
                self.set_field(state, ref, name, self.class_ref(state, cls, name, value))
        init = info.methods.get("__init__")
        out = [(state, ref)]
        if init is not None:
            sym = init[0]
            got = self.inline(frame, call, (sym.node, sym, call.func), state, args, recv=ref, info=info)
            if got is None:
                self.lose(state, ref, [r for _, r in args])
            else:
                out = [(s, ref) for s, _ in got]
        elif info.record:
            out = self.record_init(frame, call, state, info, ref, args)
        if info.opaque or info.dynamic:
            for s, _ in out:
                obj = s.heap[ref].copy()
                obj.bag = tuple(dict.fromkeys(obj.bag + tuple(r for _, r in args)))
                s.heap[ref] = obj
        if info.opaque or info.dynamic:
            for s, _ in out:  # it may also write into a dict it was given, under any key
                self.open_dicts(s, args)
        return out

    def class_values(self, cls: Symbol) -> list:
        out: list = []
        for st in cls.node.body:
            if isinstance(st, ast.Assign):
                out += [(t.id, st.value) for t in st.targets if isinstance(t, ast.Name)]
            elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.value is not None:
                out.append((st.target.id, st.value))
        return out

    def class_ref(self, state, cls: Symbol, name: str, value) -> int:
        """The one object every instance of `cls` shares for the class attribute `name`."""
        key = (id(cls.node), name)
        ref = self.class_refs.get(key)
        if ref is None:
            self.next_ref += 1
            ref = self.class_refs[key] = self.next_ref
        if ref not in state.heap:
            state.heap[ref] = state.heap[self.default(state, cls, value)]
        return ref

    def default(self, state, cls: Symbol, value) -> int:
        """The value of a class-body expression, `field(...)` included."""
        from checks.py.lambda_response import _Dict, _Seq
        frame = self.module_frame(cls.module)
        frame.class_body = True
        if isinstance(value, ast.Call) and _dotted(value.func).rpartition(".")[2] in ("field", "Field"):
            given = {k.arg: k.value for k in value.keywords}
            factory = given.get("default_factory")
            if isinstance(factory, ast.Lambda):
                value = factory.body
            elif factory is not None and _dotted(factory) in ("dict", "list"):
                return self.new(state, _Dict() if _dotted(factory) == "dict" else _Seq())
            else:
                value = given.get("default", factory or value)
        after, ref = self.one(self.eval(frame, value, state.fork()))
        state.heap.update(after.heap)
        return ref

    def record_init(self, frame, call, state, info: _Class, ref: int, args: list) -> list:
        """The `__init__` a dataclass or NamedTuple generates, then `__post_init__`."""
        names: list = []
        for cls in reversed(info.mro):
            names += [st.target.id for st in cls.node.body if isinstance(st, ast.AnnAssign)
                      and isinstance(st.target, ast.Name) and st.target.id not in names
                      and "ClassVar" not in ast.dump(st.annotation)]
        for name, value in zip(names, [r for k, r in args if k is None]):
            self.set_field(state, ref, name, value)
        for key, value in args:
            if key in names:
                self.set_field(state, ref, key, value)
            elif key in ("*", "**"):
                for name in names:
                    self.set_field(state, ref, name, value)
        post = info.methods.get("__post_init__")
        if post is None:
            return [(state, ref)]
        sym = post[0]
        got = self.inline(frame, call, (sym.node, sym, call.func), state, [], recv=ref, info=info)
        if got is None:
            self.lose(state, ref, [r for _, r in args])
            return [(state, ref)]
        return [(s, ref) for s, _ in got]

    # -- attributes ---------------------------------------------------------

    def set_field(self, state, ref: int, name: str, value: int) -> None:
        obj = state.heap[ref].copy()
        obj.fields[name] = value
        state.heap[ref] = obj
        self.field_refs.add(value)

    def read(self, frame, expr, state, ref: int) -> list:
        """[(state, ref)] for `<instance>.<attr>`."""
        out = []
        for s, value in self.read_field(frame, expr, state, ref):
            loose = LOOSE if ref in self.loose else frozenset()
            if not loose and not frame.ctx.taint(expr) and not (frame.method and _root_name(expr) == frame.method[0]) \
                    and not hasattr(s.heap.get(value), "extra"):  # a dict's shape is followed
                loose = self.stored(s, value)
            out.append((s, self.loosen(frame, s, expr, value, loose)))
        return out

    def read_field(self, frame, expr, state, ref: int) -> list:
        if not isinstance(state.heap[ref], _Obj):
            out: list = []
            for one in self.instances(state, ref):
                out += self.read(frame, expr, state.fork(), one)
            return self.squash(out)
        obj = state.heap[ref]
        name = expr.attr
        found = obj.info.methods.get(name)
        if name == "__dict__":
            taint = self.bag_taint(state, obj)
            return [(state, self.review_leaf(state, frame, expr, taint) if taint else self.leaf(state, frame, expr))]
        if found is not None and found[1] == "property":
            sym = found[0]
            call = ast.copy_location(ast.Call(func=expr, args=[], keywords=[]), expr)
            self.synthetic.append(call)
            got = self.inline(frame, call, (sym.node, sym, expr), state, [], recv=ref, info=obj.info)
            if got is None:
                return self.not_followed(frame, expr, state, ref, [])
            if frame.method and _root_name(expr) == frame.method[0]:
                got = [(s, self.used(frame, expr, s, v)) for s, v in got]
            return got
        value = obj.fields.get(name)
        if value is not None:
            value = self.field_value(frame, expr, state, value)
            if obj.dirty and obj.bag and not self.taint_of(state, value):
                # code that was not followed may have replaced it
                other = self.unread_from(frame, expr, state, ref)
                if self.taint_of(state, other):
                    value = self.choice(state, (value, other))
            return [(state, self.netted(state, frame, expr, value, obj.info, ref, name))]
        if found is not None:
            self.voided.update({(ref, id(found[0].node)), (-id(obj.info.sym.node), id(found[0].node))})
            return [(state, self.leaf(state, frame, expr))]
        if not obj.unproven:
            return [(state, self.netted(state, frame, expr, self.leaf(state, frame, expr), obj.info, ref, name))]
        return [(state, self.unread_from(frame, expr, state, ref))]

    def field_value(self, frame, expr, state, ref: int) -> int:
        """A field's value as `expr` reads it; each of the values paths may have left in it too."""
        from checks.py.lambda_response import _Seq
        held = state.heap.get(ref)
        if isinstance(held, _Seq) and held.choice:
            return self.choice(state, [self.field_value(frame, expr, state, r) for r in held.items])
        if held is not None and hasattr(held, "fixed") and not (
                frame.method and _root_name(expr) == frame.method[0]):
            held.fixed = True  # the solver does not see what another object's field holds
        return self.used(frame, expr, state, ref)

    def store_attribute(self, frame, state, target: ast.Attribute, value: int) -> None:
        owner = self.held_object(frame, state, target.value)
        if owner is not None and not isinstance(state.heap[owner], _Obj):
            for one in self.instances(state, owner):  # whichever it is: each may hold it
                have = state.heap[one].fields.get(target.attr)
                self.set_field(state, one, target.attr,
                               value if have is None else self.choice(state, (have, value)))
            return
        if owner is None:
            # `self.a.b = v`: the field that holds the object now holds the value too
            if isinstance(target.value, (ast.Attribute, ast.Subscript)):
                box = self.field_box(frame, state, target.value)
                if box is not None:
                    self.absorb(state, box, [value])
            return
        obj = state.heap[owner]
        setter = obj.info.setters.get(target.attr)
        if setter is None:
            self.set_field(state, owner, target.attr, value)
            return
        call = ast.copy_location(ast.Call(func=target, args=[], keywords=[]), target)
        self.synthetic.append(call)
        got = self.inline(frame, call, (setter.node, setter, target), state, [(None, value)], recv=owner,
                          info=obj.info)
        if got is None:
            self.lose(state, owner, [value])
        else:
            joined = self.one(got)[0]
            state.heap, state.imprecise = joined.heap, joined.imprecise

    def field_box(self, frame, state, expr) -> Optional[int]:
        """The ref of the field a longer target is rooted in (`self.a` of `self.a[0].b`)."""
        while isinstance(expr, (ast.Attribute, ast.Subscript)):
            if isinstance(expr, ast.Attribute):
                owner = self.held_object(frame, state, expr.value)
                if owner is not None and isinstance(state.heap[owner], _Obj):
                    return state.heap[owner].fields.get(expr.attr)
            expr = expr.value
        return None

    def attribute_box(self, frame, state, expr: ast.Attribute) -> Optional[int]:
        """The object a store into `<instance>.<attr>[...]` goes into."""
        owner = self.held_object(frame, state, expr.value)
        if owner is None or not isinstance(state.heap[owner], _Obj):
            return None
        obj = state.heap[owner]
        ref = obj.fields.get(expr.attr)
        if ref is None:
            ref = self.leaf(state, frame, expr, obj.unproven)
            self.set_field(state, owner, expr.attr, ref)
        return ref

    def absorb(self, state, box: int, values: list) -> None:
        """The container at `box` was changed in a way that keeps no shape: it holds its old value
        and `values`."""
        from checks.py.lambda_response import _Seq
        obj = state.heap.get(box)
        if isinstance(obj, _Obj):
            self.lose(state, box, values)
        elif isinstance(obj, _Seq):
            state.heap[box] = _Seq(dict.fromkeys(obj.items + tuple(values)), obj.choice)
        elif obj is not None:
            state.heap[box] = _Seq(dict.fromkeys((self.new(state, obj), *values)), choice=True)

    # -- calls inside expressions the reader does not evaluate ---------------

    def effects(self, frame, expr, state) -> None:
        """Run the calls inside `expr` that may change an object (`if not check(form, event)`), as
        if each stood as a statement of its own."""
        stack = [expr]
        while stack:
            e = stack.pop()
            if isinstance(e, _DEFERRED):
                if not isinstance(e, (ast.Lambda, *_FUNCS)):  # a comprehension runs where it stands
                    for call in (n for n in ast.walk(e) if isinstance(n, ast.Call)):
                        if self.involves(frame, call, state):
                            self.run(frame, call, state)
                self.unseen_writes(frame, e, state)
                continue
            if isinstance(e, ast.Call):
                if self.involves(frame, e, state):
                    self.run(frame, e, state)
                    continue
            if isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute):
                stack += [e.func.value, *e.args, *(k.value for k in e.keywords)]
                continue
            if isinstance(e, ast.Attribute):
                self.mark_value(frame, e, state)
            stack += list(ast.iter_child_nodes(e))

    def involves(self, frame, call, state) -> bool:
        """`call` is a method of an object, or is given one."""
        if isinstance(call.func, ast.Attribute):
            on = call.func.value
            if self.held_object(frame, state, on) is not None \
                    or isinstance(on, ast.Call) and self.receiver(frame, state.fork(), on) is not None:  # a chain
                return True
        if self.class_of(frame, call) is None and self.target(frame, call) is None:
            return False  # nothing to run: the calls inside it are looked at instead
        return any(self.held_object(frame, state, a) is not None for a in call.args) \
            or bool(self.passed(frame, call, state)[0])

    def run(self, frame, call, state) -> None:
        out = self.eval(frame, call, state.fork())
        if out:
            joined = self.one(out)[0]
            state.env, state.heap, state.imprecise = joined.env, joined.heap, joined.imprecise

    def unseen_writes(self, frame, expr, state) -> None:
        """A comprehension or lambda: a method it names may run at any time, and what a writer it
        calls wrote is unknown."""
        for e in ast.walk(expr):
            if isinstance(e, ast.Attribute):
                self.mark_value(frame, e, state)
            elif isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute):
                owner = self.held_object(frame, state, e.func.value)
                for one in [] if owner is None else self.instances(state, owner):
                    if e.func.attr in state.heap[one].info.writers:
                        self.lose(state, one, [self.leaf(state, frame, expr)])

    def overridden_results(self, frame, expr, state) -> Optional[int]:
        """`'<p>' + self.render()` where a subclass replaces `render`: the solver read the base's.
        What the override returns is REVIEW in the whole expression."""
        if frame.method is None or not frame.method[1].overridden:
            return None
        me, info, _ = frame.method
        taint: set = set()
        for e in ast.walk(expr):
            if (e is not expr and isinstance(e, ast.Call) and isinstance(e.func, ast.Attribute)
                    and isinstance(e.func.value, ast.Name) and e.func.value.id == me and e.func.attr in info.overridden):
                owner = self.held_object(frame, state, e.func.value)
                for s, value in (owner is not None and self.dispatch(frame, e, state.fork(), owner)) or ():
                    taint |= self.taint_of(s, value)
        if not taint or frame.ctx.taint(expr):
            return None
        return self.review_leaf(state, frame, expr, frozenset(taint))

    # -- the solver's view of `self` ------------------------------------------

    def uses_self(self, fn) -> bool:
        """`self` is used other than for an attribute or a plain return: the solver must hold it."""
        known = self.whole.get(fn)
        if known is None:
            me = _me(fn)
            skipped = {id(n.value) for n in ast.walk(fn) if isinstance(n, (ast.Attribute, ast.Return))}
            known = self.whole[fn] = any(
                isinstance(n, ast.Name) and n.id == me and isinstance(n.ctx, ast.Load) and id(n) not in skipped
                for n in ast.walk(fn))
        return known

    def field_taint(self, frame, state, sym: Symbol, fn, ref: int) -> dict:
        """attribute -> taint, for the solver's `self.<attr>` while it reads `fn`."""
        from checks.py.summaries import get_summaries
        obj = state.heap[ref]
        out = dict(get_summaries(self.project).self_taint(sym))
        for name, value in obj.fields.items():
            taint = self.taint_of(state, value)
            if taint:
                out[name] = out.get(name, NO_TAINT) | taint
        me = _me(fn)
        reads = self.reads.get(id(fn))
        if reads is None:
            reads = self.reads[id(fn)] = frozenset(
                n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
                and n.value.id == me)
        loaded = self.loads.get(id(fn))
        if loaded is None:  # a field only stored to here is not read here
            loaded = self.loads[id(fn)] = frozenset(
                n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Load)
                and isinstance(n.value, ast.Name) and n.value.id == me)
        for name in loaded | (frozenset(obj.info.written) if self.uses_self(fn) else frozenset()):
            labels = NO_TAINT if name in obj.info.methods else self.net(ref, obj.info, name)
            if labels:
                out[name] = out.get(name, NO_TAINT) | labels
        for name in reads:
            found = obj.info.methods.get(name)
            if found is None or found[1] != "property" or found[0].node in self.running:
                continue
            read = ast.copy_location(ast.Attribute(value=ast.Name(me, ast.Load()), attr=name, ctx=ast.Load()), fn)
            self.synthetic.append(read)
            call = ast.copy_location(ast.Call(func=read, args=[], keywords=[]), fn)
            self.synthetic.append(call)
            frame_like = frame
            got = self.inline(frame_like, call, (found[0].node, found[0], read), state.fork(), [], recv=ref,
                              info=obj.info)
            for s, value in got or ():
                taint = self.taint_of(s, value)
                if taint:
                    out[name] = out.get(name, NO_TAINT) | taint
        return out
