"""What other code can put into a dict: a DynamoDB key, item or values, or the verified claims.

A dict that leaves the function's sight is no longer proof. Every write through any name of the
dict is collected: in the function, under its other names, in the project functions it is handed to
(read), in the callers that passed it in and the helpers that returned it. Code that cannot be read
may write anything the client chose.
"""
from __future__ import annotations

import ast
import builtins
from typing import NamedTuple, Optional

from checks.py import dynamo_keys, dynamo_schema
from checks.py.callgraph import resolve_call

BOTO_CALLS = dynamo_keys.BOTO_CALLS
_DROPS = frozenset({"pop", "popitem", "clear"})
_ADDS = frozenset({"append", "insert", "extend", "add"})
_NAMESPACE = frozenset({"locals", "vars", "eval", "exec"})
_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
# What a container may be asked without giving out what is in it.
_ASKS = frozenset({"append", "insert", "extend", "add", "clear", "remove", "discard", "sort", "reverse", "index",
                   "count", "keys", "update", "__contains__", "__len__"})
_TAKES = frozenset({"get", "values", "items", "pop", "popitem", "copy", "setdefault", "__getitem__"})
# The result holds what the argument holds.
_REHOLDS = frozenset({"list", "tuple", "sorted", "set", "frozenset", "iter", "enumerate", "reversed", "dict", "zip",
                      "filter", "copy.copy", "itertools.chain", "itertools.batched", "itertools.zip_longest",
                      "dict.fromkeys"})
_PAIRS = frozenset({"enumerate", "zip", "items", "zip_longest"})  # iterating gives the holder of the element
_ANSWERS = frozenset({"len", "str", "repr", "print", "isinstance", "bool", "type", "any", "all", "json.dumps",
                      "json.dump", "copy.deepcopy"})  # gives out nothing that is held
# Methods of a text or a date, which no dict or list has: they change nothing.
_TEXT_READS = frozenset({"lower", "upper", "strip", "lstrip", "rstrip", "split", "rsplit", "partition", "startswith",
                         "endswith", "replace", "format", "encode", "decode", "isoformat", "isdigit", "casefold",
                         "title", "zfill", "removeprefix", "removesuffix"})
# Their result is a number or a text, whatever they are given.
_GIVES_DATA = frozenset({"str", "int", "float", "bool", "len", "repr", "hash", "isinstance", "json.dumps"})
# They can hand out anything the project has, whatever they are given.
_REACHES = frozenset({"functools.partial", "getattr", "globals", "__import__", "importlib.import_module"}) | _NAMESPACE
_DEEP = 5
_HOPS = 80  # names followed one from another; past it the dict is unread, and the stack is not spent
_OWN = object()  # the name's own binding says which loops make it afresh
_TESTS = (ast.Compare, ast.FormattedValue, ast.UnaryOp, ast.If, ast.While, ast.Assert, ast.Expr, ast.BinOp,
          ast.AugAssign, ast.Return, ast.Yield, ast.JoinedStr, ast.Slice)
_HOLDER_READS = (ast.Compare, ast.FormattedValue, ast.UnaryOp, ast.If, ast.IfExp, ast.While, ast.Assert, ast.Expr,
                 ast.Return, ast.Yield, ast.comprehension)


class Write(NamedTuple):
    name: Optional[str]  # None: a name that cannot be read
    client: bool         # the client chooses the name or the value
    hidden: bool         # not a plain `d[k] = v` on the dict's own name in this function
    unread: bool         # code that is not read was given the dict
    but: frozenset = frozenset()  # where the name is not read: the names it is not


UNREAD = Write(None, True, True, True)


class Writes:
    """The writes of one value flow. `client(frame, expr)` says the client chooses `expr`."""

    def __init__(self, run, shape_of, client):
        self.run, self.project, self.shape_of, self.client = run, run.project, shape_of, client
        self._attributes: dict = {}  # id(function) -> {attribute name: its nodes}
        self._unfound = None
        self._hops = 0
        self._trail: list = []  # (frame, name, containers around the dict) of the uses being walked
        self._listed = None  # the request names already read, while what replaces an entry counts
        self._packaged = None
        self._mixed = 0  # walking an object that was given client data beside the dict
        self._proofs: dict = {}  # (id(frame), id(node)) -> it is proven plain data
        self._proven: set = set()  # (id(frame), name) proven plain data
        self._changed_names = None  # module-level names something in the project fills or sets
        self._baring: set = set()  # classes being looked into
        self._kept = None  # attribute name -> (where it is read, value) of everything stored under it
        self._upward = False  # walking a value the dict holds: only what is done to it counts
        self._row = None  # reading a loaded row that is sent back: (settled(names), kept(frame, value))
        self._back: dict = {}  # id(helper's frame) -> (caller, call, until, made) it hands back to

    def _index(self, frame) -> tuple:
        shape = self.shape_of(frame.fn.node)
        return shape, dynamo_keys.index(shape)

    def _kids(self, frame, call) -> list:
        return [k for k in self.run.children.get((id(frame), id(call)), ()) if isinstance(k.fn.node, _FUNC)]

    def _ask(self, walk, row=None, listed=None) -> list:
        """One question, with nothing of a question it is asked inside."""
        kept = self._row, self._listed, self._upward, self._trail, self._back, self._mixed
        self._row, self._listed, self._upward, self._trail, self._back, self._mixed = row, listed, False, [], {}, 0
        try:
            return walk()
        finally:
            self._row, self._listed, self._upward, self._trail, self._back, self._mixed = kept

    def of_use(self, frame, use, until) -> list:
        """The writes that handing the dict over at `use` can lead to."""
        return self._ask(lambda: self._use(frame, use, until, set(), False))

    def of(self, frame, node, until) -> list:
        """Every write into the dict `node` is, up to the call `until`."""
        return self._ask(lambda: self._expr(frame, node, until, set(), True))

    def row(self, frame, node, until, settled, kept) -> list:
        """Every write into the loaded row `node` sends back, what it is built of included.
        `settled(names)`: the owner columns are among them; `kept(frame, value, name)`: the value is
        the user's or the row's own."""
        return self._ask(lambda: self._expr(frame, node, until, set(), True), row=(settled, kept))

    def entries(self, frame, node, until, depth: int, listed: set) -> list:
        """Every write into the dicts `depth` containers inside `node`, a request, and into what
        holds them: an entry put in place of another, except under the names `listed`, whose
        entries were read."""
        return self._ask(lambda: self._expr(frame, node, until, set(), False, depth), listed=listed)

    def nested(self, frame, node, until) -> list:
        """What code may write into the dicts that `node` holds (`**params`)."""
        return self._ask(lambda: self._expr(frame, node, until, set(), False, 1))

    def own(self, frame, name: str, until) -> list:
        """The writes into the dict `name` that this function and what it calls make."""
        return self._ask(lambda: self._name(frame, name, until, set(), False, callers=False))

    def through(self, frame, name: str) -> list:
        return self._ask(lambda: self._name(frame, name, None, set(), False))

    # -- the dict's names --------------------------------------------------------------
    # `depth` says how many containers are around the dict: 0, the value is the dict itself.

    def _expr(self, frame, node, until, seen: set, root: bool, depth: int = 0) -> list:
        """The writes into the dicts found `depth` containers inside `node`."""
        if isinstance(node, ast.Name):
            return self._name(frame, node.id, until, seen, root, depth=depth)
        out: list = []
        parts: list = []  # (node, depth)
        row = self._row is not None and not depth
        if isinstance(node, ast.Constant):
            return []
        defaults = self._answered(node)
        if defaults is not None:  # `get_item(..).get("Item", {..})`: the table's answer, or the default
            for a in defaults:
                out += self._expr(frame, a, until, seen, False, depth)
            return [w._replace(hidden=True) for w in out]
        if self._field(frame, node) and self._taken_from(frame, node) is None:
            return [UNREAD] if row and self._brings(frame, node) else []
        if row:
            got = self._built_of(frame, node, until, seen)
            if got is not None:
                return got
        if isinstance(node, ast.Attribute):
            return self._attribute(frame, node.attr, until, seen, depth, stored=True)
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):  # holds what the list does
            return [w._replace(hidden=True) for w in self._expr(frame, node.value, until, seen, False, depth)]
        taken = self._taken_from(frame, node)
        if taken is not None and depth < _DEEP:  # `rows[0]`: what `rows` holds, one container in
            out = self._expr(frame, taken, until, seen, False, depth + 1)
            if row and isinstance(node, ast.Call):  # `.get("Item", default)`
                for a in node.args[1:]:
                    out += self._expr(frame, a, until, seen, False)
            return [w._replace(hidden=True) for w in out]
        if isinstance(node, ast.Dict):
            parts = [(v, depth if k is None else depth - 1) for k, v in zip(node.keys, node.values)
                     if k is None or depth]
        elif isinstance(node, (ast.List, ast.Tuple, ast.Set)) and depth:
            parts = [(e.value, depth) if isinstance(e, ast.Starred) else (e, depth - 1) for e in node.elts]
        elif isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)) and depth:
            parts = [(node.elt, depth - 1)]
        elif isinstance(node, ast.DictComp) and depth:
            parts = [(node.value, depth - 1)]
        elif isinstance(node, ast.IfExp):
            parts = [(node.body, depth), (node.orelse, depth)]
        elif isinstance(node, ast.BoolOp):
            parts = [(v, depth) for v in node.values]
        elif isinstance(node, ast.BinOp):
            parts = [(node.left, depth), (node.right, depth)]
        elif isinstance(node, (ast.NamedExpr, ast.Await)):
            parts = [(node.value, depth)]
        elif isinstance(node, ast.Call):
            if self._boto(node.func):
                return []  # what the table returns is not what was sent
            kids = self._kids(frame, node)
            for child in kids:
                if (id(child), None, depth) in seen:
                    continue
                seen.add((id(child), None, depth))
                shape = self.shape_of(child.fn.node)
                for n in ast.walk(child.fn.node):
                    if isinstance(n, (ast.Return, ast.Yield, ast.YieldFrom)) and n.value is not None and shape.own(n):
                        d = depth - 1 if isinstance(n, ast.Yield) else depth
                        if d >= 0:
                            out += self._expr(child, n.value, None, seen, False, d)
            if not kids and self._copies(frame, node):
                func = node.func
                parts = [(p, depth) for p in ([func.value] if isinstance(func, ast.Attribute) and func.attr == "copy"
                                              and not node.args else node.args)]
            elif not kids:
                out += self._within(frame, node, until, seen, depth)
                if row and self._mixes(frame, node):
                    out.append(UNREAD)
        else:
            out += self._within(frame, node, until, seen, depth)
            if row and self._brings(frame, node):
                out.append(UNREAD)
        for p, d in parts:
            out += self._expr(frame, p, until, seen, False, d)
        return [w._replace(hidden=True) for w in out]

    def _answered(self, node):
        """The defaults of a read from what a boto3 call returned; None when `node` is no such read."""
        defaults: list = []
        read = False
        while True:
            if isinstance(node, ast.Subscript) and not isinstance(node.slice, ast.Slice):
                node = node.value
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get":
                defaults += node.args[1:]
                node = node.func.value
            else:
                return defaults if read and isinstance(node, ast.Call) and self._boto(node.func) else None
            read = True

    # -- a loaded row that is sent back --------------------------------------------------

    def _brings(self, frame, node) -> bool:
        """`node` holds client data that is not the loaded row's."""
        return not self.run._loaded(frame, node) and self.client(frame, node)

    def _mixes(self, frame, call: ast.Call) -> bool:
        """Code that is not read is given the client's data beside the row, or code of the project."""
        given = [*call.args, *(k.value for k in call.keywords)]
        if isinstance(call.func, ast.Attribute):
            given.append(call.func.value)
        return any(self._brings(frame, a) for a in given) or not all(self._data_only(frame, a) for a in given[:len(
            call.args) + len(call.keywords)])

    def _built_of(self, frame, node, until, seen: set):
        """What a display, a union, a comprehension or a copy puts into the row; None when `node` is
        none of them."""
        if isinstance(node, ast.Dict):
            return self._display(frame, list(zip(node.keys, node.values)), until, seen)
        if isinstance(node, ast.BinOp):
            return self._display(frame, [(None, node.left), (None, node.right)], until, seen)
        if isinstance(node, ast.DictComp):
            return self._rebuilt(frame, node, until, seen)
        if isinstance(node, ast.Call) and not self._kids(frame, node) and self._copies(frame, node):
            func = node.func
            given = [func.value] if isinstance(func, ast.Attribute) and func.attr == "copy" and not node.args \
                else node.args
            entries = [(None, a) for a in given]
            entries += [(None if k.arg is None else ast.Constant(value=k.arg), k.value) for k in node.keywords]
            return self._display(frame, entries, until, seen)
        return None

    def _display(self, frame, entries: list, until, seen: set) -> list:
        settled, kept = self._row
        out: list = []
        fixed: set = set()  # written since the last spread with the user or the row's own value
        for k, v in entries:
            if k is None:
                got = self._source(frame, v, until, seen)
                if self.run._loaded(frame, v) and not isinstance(v, ast.DictComp):
                    out = got  # the row's own names are written over what came before
                else:
                    out += got
                fixed = set()
                continue
            names, never = dynamo_keys.key_names(self.project, frame.fn, self.shape_of(frame.fn.node), k)
            client = self.client(frame, v) or names is None and self.client(frame, k)
            out += [Write(name, bool(client), True, False, never) for name in ([None] if names is None else names)]
            if names and len(names) == 1 and kept(frame, v, names[0]):
                fixed.add(names[0])
                out[-1] = out[-1]._replace(client=False)
        if fixed:
            every = settled(fixed)
            out = [w for w in out if not (w.name in fixed or w.name is None and every)]
        return [w._replace(hidden=True) for w in out]

    def _source(self, frame, x, until, seen: set) -> list:
        """What taking the entries of `x` into a dict writes."""
        shape = self.shape_of(frame.fn.node)
        names, never = dynamo_keys.taken(self.project, frame.fn, shape, x)
        if names is not None or never:
            client = bool(self.client(frame, x))
            if names is None:
                return [Write(None, client, True, False, never)]
            return [Write(n, client, True, False) for n in names]
        if self._row is not None:
            values = [v for _s, v in shape.bindings.get(x.id, ())] if isinstance(x, ast.Name) else [x]
            if values and all(isinstance(v, (ast.Dict, ast.DictComp)) for v in values):
                return self._expr(frame, x, until, seen, False)  # its entries are read one by one
            given = self._brings(frame, x)
        else:
            given = self.client(frame, x)
        return [Write(None, bool(given), True, False), *self._expr(frame, x, until, seen, False)]

    def _rebuilt(self, frame, node: ast.DictComp, until, seen: set) -> list:
        """`{k: f(v) for k, v in row.items()}` keeps the row's names; its values may bring others."""
        over = node.generators[0]
        shape = self.shape_of(frame.fn.node)
        target, iterated = over.target, over.iter
        if len(node.generators) == 1 and isinstance(node.key, ast.Name) and isinstance(target, ast.Tuple) \
                and len(target.elts) == 2 and getattr(target.elts[0], "id", None) == node.key.id \
                and isinstance(iterated, ast.Call) and isinstance(iterated.func, ast.Attribute) \
                and iterated.func.attr == "items" and self.run._loaded(frame, iterated.func.value):
            own = {n.id for n in ast.walk(target) if isinstance(n, ast.Name)}
            out = self._expr(frame, iterated.func.value, until, seen, False)
            if self._carries(frame, node.value, own):
                out.append(Write(None, True, True, False))
            return [w._replace(hidden=True) for w in out]
        names, never = dynamo_keys.key_names(self.project, frame.fn, shape, node.key)
        out = self._expr(frame, node.value, until, seen, False)
        client = bool(self.client(frame, node.value) or names is None and self.client(frame, node))
        out += [Write(n, client, True, False, never) for n in ([None] if names is None else names)]
        return [w._replace(hidden=True) for w in out]

    def _taken_from(self, frame, node):
        """The list or dict built here that `node` is an element of: `rows[0]`, `rows.get(k)`."""
        if isinstance(node, ast.Subscript) and not isinstance(node.slice, ast.Slice):
            base = node.value
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr in ("get", "pop", "setdefault"):
            base = node.func.value
        else:
            return None
        root = base
        while isinstance(root, ast.Subscript):
            root = root.value
        if not isinstance(root, ast.Name):
            return None
        binds = self.shape_of(frame.fn.node).bindings.get(root.id, ())
        built = (ast.List, ast.Dict, ast.ListComp, ast.DictComp)
        if self._row is not None and self.run._loaded(frame, root):
            return base  # `resp["Item"]`, `items[0]`: the row that is changed through `resp`
        return base if any(isinstance(v, built) for _s, v in binds) else None

    def _added(self, frame, n, until, seen: set, depth: int) -> list:
        """`n.append(x)`, `n[k] = x`: the writes into what is added."""
        shape = self.shape_of(frame.fn.node)
        up = shape.parent.get(id(n))
        out: list = []
        if isinstance(up, ast.Attribute) and up.attr in _ADDS:
            call = shape.parent.get(id(up))
            if self._listed is not None and (id(frame), n.id) not in self._listed \
                    and any(self.client(frame, a) for a in getattr(call, "args", ())):
                out.append(UNREAD)
            for a in getattr(call, "args", ()):
                out += self._expr(frame, a, until, seen, False, depth if up.attr == "extend" else depth - 1)
        elif isinstance(up, ast.Subscript) and up.value is n and isinstance(up.ctx, ast.Store):
            statement = shape.statement(up)
            if isinstance(statement, ast.Assign) and up in statement.targets:
                value = statement.value
                was = self._row
                if not isinstance(value, (ast.Dict, ast.BinOp, ast.DictComp)):
                    self._row = None  # a value put into the row is not the row
                try:
                    out += self._expr(frame, value, until, seen, False, depth - 1)
                finally:
                    self._row = was
        return [w._replace(hidden=True) for w in out]

    def _field(self, frame, node) -> bool:
        """`claims['sub']`: a named field of the request. It is not a dict built here, and what
        else is done with the request says nothing of it."""
        if not (isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant)
                and isinstance(node.slice.value, str)) or self._taken_from(frame, node) is not None:
            return False
        while isinstance(node, ast.Subscript):
            node = node.value
        return isinstance(node, ast.Name) and bool(self.run.marks(frame, node) & {"request", "user"})

    def _scalar(self, frame, name: str) -> bool:
        """`sub = claims['sub']`: every binding is a text or a named field of a dict of the request
        that is itself such a field, so the name is no dict built here."""
        binds = self.shape_of(frame.fn.node).bindings.get(name, ())
        return bool(binds) and all(
            isinstance(v, (ast.Constant, ast.JoinedStr)) or isinstance(v, ast.Subscript) and self._field(frame, v)
            for _s, v in binds)

    def _within(self, frame, node, until, seen: set, depth: int) -> list:
        """An expression with no rule of its own may hand out any dict named in it."""
        out: list = []
        bound: set = set()  # the names of its own comprehensions and lambdas
        todo, found = [node], []
        while todo:
            n = todo.pop()
            if self._field(frame, n):
                continue
            if isinstance(n, ast.comprehension):
                bound |= {x.id for x in ast.walk(n.target) if isinstance(x, ast.Name)}
                todo.append(n.iter)
                todo += n.ifs
                continue
            if isinstance(n, ast.Lambda):
                bound |= {a.arg for a in ast.walk(n.args) if isinstance(a, ast.arg)}
            if isinstance(n, ast.Call) and isinstance(n.func, (ast.Name, ast.Attribute)):
                func = n.func
                # A method's receiver is what is called, not what is passed on: `ser.serialize(x)`.
                if isinstance(func, ast.Attribute) and (func.attr in dynamo_keys.DICT_READS
                                                        or not isinstance(func.value, (ast.Name, ast.Attribute))):
                    todo.append(func.value)
                todo += [*n.args, *(k.value for k in n.keywords)]
                continue
            if isinstance(n, ast.Attribute):
                found.append(n)
                continue
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                found.append(n)
            todo += ast.iter_child_nodes(n)
        for n in found:
            if isinstance(n, ast.Attribute):
                out += self._attribute(frame, n.attr, until, seen, depth, stored=True)
            elif n.id not in bound and self._data(frame, n.id) and not self._scalar(frame, n.id):
                out += self._name(frame, n.id, until, seen, False, depth=depth)
        return out

    def _data(self, frame, name: str) -> bool:
        """A local, a parameter or a module-level value: not an import, a function or a class."""
        shape = self.shape_of(frame.fn.node)
        if name in shape.bindings or name in dynamo_keys.index(shape)[2] or self._iterated(shape, name):
            return True
        symbol = self.project.symbols(frame.fn.module).get(name)
        return symbol is not None and symbol.kind == "assign"

    def _iterated(self, shape, name: str) -> list:
        """What the loops that bind `name` go over."""
        got = shape.__dict__.get("_iterables")
        if got is None:
            got = shape.__dict__["_iterables"] = {}
            for n in ast.walk(shape.fn):
                if isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
                    for x in ast.walk(n.target):
                        if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store):
                            got.setdefault(x.id, []).append(n.iter)
        return got.get(name, [])

    def _copies(self, frame, call: ast.Call) -> bool:
        func = call.func
        name = self._called(frame, func)
        return name in ("dict", "copy.copy", "copy.deepcopy") \
            or isinstance(func, ast.Attribute) and func.attr == "copy"

    def _name(self, frame, name: str, until, seen: set, root: bool, callers: bool = True, depth: int = 0,
              made=_OWN) -> list:
        # An object with client data is looked at again past the call it was first followed up to.
        visit = (id(frame), name, depth, self._upward, self._mixed and (1 if until is None else id(until)))
        if visit in seen:
            return []
        if self._hops >= _HOPS:
            return [UNREAD]
        seen.add(visit)
        self._hops += 1
        try:
            return self._follow(frame, name, until, seen, root, callers, depth, made)
        finally:
            self._hops -= 1

    def _follow(self, frame, name: str, until, seen: set, root: bool, callers: bool, depth: int, made) -> list:
        shape, (uses, nested, _rebound) = self._index(frame)
        out: list = []
        if any(self._reaches_locals(shape, n) for spelled in _NAMESPACE & uses.keys() for n in uses[spelled]):
            out.append(UNREAD)
        binds = shape.bindings.get(name, ())
        if made is _OWN:
            made = binds[0][0] if len(binds) == 1 else None
        for n in uses.get(name, ()):
            inner = id(n) in nested
            if not inner and until is not None and not dynamo_keys.runs_before(shape, until, n, made):
                continue
            got = self._use(frame, n, until, seen, root and not inner, made, depth)
            if depth and not self._upward:  # what is put into it is in it
                got = got + self._added(frame, n, until, seen, depth)
            out += [UNREAD] * bool(got) if inner else got  # a nested function's values are not followed
        for statement, value in binds:
            if self._upward and not isinstance(statement, ast.AugAssign):
                continue  # something else bound to the name is not the value
            if until is not None and statement.lineno > until.end_lineno \
                    and not dynamo_keys.runs_before(shape, until, statement, None):
                continue
            if isinstance(statement, ast.AugAssign):
                out += self._expr(frame, statement.value, until, seen, False, depth) if depth \
                    else self._entries(frame, [statement.value], [], until, seen)
            elif value is not None:
                out += self._expr(frame, value, until, seen, False, depth)
        if self._upward:
            return out
        for iterable in self._iterated(shape, name):
            out += [w._replace(hidden=True)
                    for w in self._expr(frame, iterable, until, seen, False, depth + 1)] if depth < _DEEP else []
        args = getattr(frame.fn.node, "args", None)
        if callers and args is not None and frame.call is not None and frame.caller is not None \
                and name in {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}:
            for value in _passed(frame, name):
                out += [w._replace(hidden=True)
                        for w in self._expr(frame.caller, value, frame.call, seen, False, depth)]
        return out

    def _attribute(self, frame, attr: str, until, seen: set, depth: int, stored: bool = False) -> list:
        """A dict kept on an object, followed by the attribute's name through every method of the flow:
        which object a receiver is, is not read. `stored`: what is assigned to it counts too."""
        if (".", attr, depth, stored) in seen:
            return []
        seen.add((".", attr, depth, stored))
        out: list = []
        done: set = set()
        for other in [frame, *self.run.flow.frames]:
            fn = other.fn.node
            if not isinstance(fn, _FUNC) or id(fn) in done:
                continue
            done.add(id(fn))
            index = self._attributes.get(id(fn))
            if index is None:
                index = self._attributes[id(fn)] = {}
                for n in ast.walk(fn):
                    if isinstance(n, ast.Attribute):
                        index.setdefault(n.attr, []).append(n)
            shape = self.shape_of(fn)
            for n in index.get(attr, ()):
                if until is not None and other is frame \
                        and not dynamo_keys.runs_before(shape, until, n, None):
                    continue
                up = shape.parent.get(id(n))
                if isinstance(n.ctx, ast.Load):
                    out += self._use(other, n, None, seen, False, None, depth)
                elif stored and isinstance(up, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and up.value is not None:
                    out += self._expr(other, up.value, None, seen, False, depth)
        return [w._replace(hidden=True) for w in out]

    # -- code that is not read -----------------------------------------------------------

    def _harmless(self, frame, call: ast.Call) -> bool:
        """Library code can add only what the client chose elsewhere in its reach: nothing in the
        call but the dict's own name is client data, everything handed over, the receiver too, is
        proven plain data, and the receiver was never given client data. A list or dict that holds
        the dict may hold the client's data beside it, so its name is not the dict's own."""
        own = {name for at, name, depth in self._trail if at == id(frame) and not depth}
        func = call.func
        if isinstance(func, ast.Attribute) and self._fed(frame, call, func.value, own):
            return False
        given = [*call.args, *(k.value for k in call.keywords)]
        holders = {name for at, name, depth in self._trail if at == id(frame) and depth}
        if self._mixed or any(isinstance(x, ast.Name) and x.id in holders and self._is_object(frame, x.id)
                              and self._object_given(frame, x.id, call, own) for a in given for x in ast.walk(a)):
            return False
        if isinstance(func, ast.Attribute) and not (
                isinstance(func.value, ast.Name) and self._unbound(frame, func.value.id)):
            given.append(func.value)  # what it was given before goes along
        # `asdict` hands back a copy and runs nothing of the object's.
        return (self._called(frame, func) == "dataclasses.asdict" or all(self._data_only(frame, a) for a in given)) \
            and not any(self._carries(frame, a, own) for a in [*call.args, *(k.value for k in call.keywords)])

    def _unbound(self, frame, name: str) -> bool:
        """A name nothing here defines (an import that is missing from the file): there is no object
        of the project's to prove."""
        args = getattr(frame.fn.node, "args", None)
        shape = self.shape_of(frame.fn.node)
        self._sources(shape, name)
        return name not in shape.bindings and name not in shape.__dict__["_blocks"] \
            and not self._iterated(shape, name) and not hasattr(builtins, name) \
            and not (args is not None and any(isinstance(a, ast.arg) and a.arg == name for a in ast.walk(args))) \
            and self.project.binding(frame.fn.module, name) is None \
            and self.project.resolve(frame.fn.module, name) is None

    def _carries(self, frame, node, own: set) -> bool:
        """Some part of `node` other than the names `own` is the client's."""
        if isinstance(node, ast.Name):
            return node.id not in own and self.client(frame, node)
        if isinstance(node, (ast.Attribute, ast.Subscript, ast.Call)) \
                and not any(isinstance(x, ast.Name) and x.id in own for x in ast.walk(node)):
            return self.client(frame, node)
        return any(self._carries(frame, x, own) for x in ast.iter_child_nodes(node))

    def _nested(self, shape) -> set:
        got = shape.__dict__.get("_nested_defs")
        if got is None:
            got = shape.__dict__["_nested_defs"] = {
                n.name for n in ast.walk(shape.fn) if isinstance(n, _FUNC) and n is not shape.fn}
        return got

    def _sources(self, shape, name: str) -> list:
        """Every expression whose value `name`, or what it holds, can be: what it is bound to, what
        a loop or `with` takes it from, and what is put into it or handed to a method of it."""
        got = shape.__dict__.get("_sources")
        if got is None:
            got = shape.__dict__["_sources"] = {}
            blocks = shape.__dict__["_blocks"] = set()  # the names `with` and `except` bind
            for bound, rows in shape.bindings.items():
                for statement, value in rows:
                    value = value if value is not None else getattr(statement, "value", None)
                    if value is not None:
                        got.setdefault(bound, []).append(value)
            for n in ast.walk(shape.fn):
                if isinstance(n, ast.withitem) and isinstance(n.optional_vars, ast.Name):
                    got.setdefault(n.optional_vars.id, []).append(n.context_expr)
                    blocks.add(n.optional_vars.id)
                elif isinstance(n, ast.ExceptHandler) and n.name and n.type is not None:
                    got.setdefault(n.name, []).append(n.type)
                    blocks.add(n.name)
                else:
                    for root, _attr, values in _puts(n):
                        got.setdefault(root, []).extend(values)
        return got.get(name, []) + self._iterated(shape, name)

    def _data_only(self, frame, node) -> bool:
        """`node` is proven to be plain data: no code of the project is in it or reached through it.
        The one proof of everything handed over with the dict."""
        key = (id(frame), id(node))
        got = self._proofs.get(key)
        if got is None:
            got = self._proofs[key] = self._prove(frame, node)
        return got

    def _prove(self, frame, node) -> bool:
        """Every part must be data, so a name or a call met a second time needs no second look."""
        todo, seen, names = [(frame, node)], set(), set()
        while todo:
            f, n = todo.pop()
            if isinstance(n, (ast.Constant, ast.JoinedStr, ast.Compare, ast.UnaryOp)):
                continue
            if isinstance(n, ast.Name):
                if (id(f), n.id) in names or (id(f), n.id) in self._proven:
                    continue
                names.add((id(f), n.id))
                parts = self._data_name(f, n.id)
                if parts is None:
                    return False
                todo += parts
                continue
            if (id(f), id(n)) in seen:  # also `self.n = self.n + 1`
                continue
            seen.add((id(f), id(n)))
            if isinstance(n, ast.Call):
                parts = self._data_call(f, n)
            elif isinstance(n, (ast.List, ast.Tuple, ast.Set, ast.BoolOp)):
                parts = [(f, x) for x in (n.values if isinstance(n, ast.BoolOp) else n.elts)]
            elif isinstance(n, ast.Dict):
                parts = [(f, x) for x in (*n.keys, *n.values) if x is not None]
            elif isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
                parts = [(f, n.elt)]
            elif isinstance(n, ast.DictComp):
                parts = [(f, n.key), (f, n.value)]
            elif isinstance(n, ast.IfExp):
                parts = [(f, n.body), (f, n.orelse)]
            elif isinstance(n, ast.BinOp):
                parts = [(f, n.left), (f, n.right)]
            elif isinstance(n, ast.Attribute):
                parts = self._data_attribute(f, n)
            elif isinstance(n, (ast.NamedExpr, ast.Await, ast.Starred, ast.Subscript)):
                parts = [(f, n.value)]  # what is in data is data
            else:
                parts = None
            if parts is None:
                return False
            todo += parts
        self._proven |= names
        return True

    def _data_name(self, frame, name: str) -> Optional[list]:
        """What must be data for the name to be; None when that cannot be told."""
        shape, (uses, _nested, _rebound) = self._index(frame)
        if name in self._nested(shape):
            return None
        parts = [(frame, v) for v in self._sources(shape, name)]
        args = getattr(frame.fn.node, "args", None)
        param = args is not None and name in {a.arg for a in ast.walk(args) if isinstance(a, ast.arg)}
        local = param or name in shape.bindings or name in shape.__dict__["_blocks"] \
            or bool(self._iterated(shape, name))
        if not local or any(isinstance(v, (ast.List, ast.Dict, ast.Set))  # not what the table answered
                            or isinstance(v, ast.Call) and not self._boto(v.func) for _f, v in parts):
            others = self._other_names(frame, name)  # it can be filled under another name
            if others is None:
                return None
            parts += others
        if param:
            positional = args.posonlyargs + args.args
            if name in {a.arg for a in (args.vararg, args.kwarg) if a is not None} \
                    or frame.fn.kind == "method" and positional and positional[0].arg == name:
                return None
            if frame.call is None or frame.caller is None:
                # The request, and what the platform gives the handler itself (`event`, `context`).
                given = self.run.marks(frame, ast.Name(id=name, ctx=ast.Load())) & {"request", "user"} \
                    or not self._redecorated(frame) and name in [a.arg for a in positional[:2]]
                return parts if given else None
            passed = _passed(frame, name)
            if passed:
                return parts + [(frame.caller, v) for v in passed]
            if any(isinstance(a, ast.Starred) for a in frame.call.args) \
                    or any(k.arg is None for k in frame.call.keywords):
                return None
            defaults = dict(zip([a.arg for a in positional][::-1], args.defaults[::-1]))
            defaults.update({a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None})
            return parts + [(frame, defaults[name])] if name in defaults else None
        if local:
            return parts or None
        # Not this function's own: the value itself, and what this function puts into it.
        return parts if self._data_module(frame.fn.module, name, set()) else None

    def _data_attribute(self, frame, node: ast.Attribute) -> Optional[list]:
        """`settings.BUS`, `Kind.CREATED`, `self.steps`, `ctx.data`."""
        dotted = self._dotted(node)
        root = dotted.partition(".")[0]
        if dotted and root not in ("self", "cls"):
            shape = self.shape_of(frame.fn.node)
            args = getattr(frame.fn.node, "args", None)
            own = root in shape.bindings or args is not None and any(
                isinstance(a, ast.arg) and a.arg == root for a in ast.walk(args))
            symbol = self.project.symbols(frame.fn.module).get(root)
            target = self.project.binding(frame.fn.module, root)
            if not own and (symbol is not None and symbol.kind == "class"
                            or target is not None and self._projects(target)):
                if not self._data_dotted(frame.fn.module, dotted, set()):
                    return None
                return [(frame, v) for v in self._sources(shape, root)]  # `S.hook = f` here
        if isinstance(node.value, ast.Name) and node.value.id in ("self", "cls") and frame.fn.kind == "method":
            return self._kept_values(frame, node.attr)
        return [(frame, node.value)]

    def _kept_values(self, frame, attr: str) -> Optional[list]:
        """What `self.attr` can be: everything the handler's functions and the class store under the
        name. None when nothing does (a method, a property, a library base) or a store is unproven."""
        if self._kept is None:
            self._kept = {}
            for other in self.run.flow.frames:
                if not isinstance(other.fn.node, _FUNC):
                    continue
                for n in ast.walk(other.fn.node):
                    for _root, name, values in _puts(n):
                        if name is not None:
                            self._kept.setdefault(name, []).extend((other, v) for v in values)
        cls = frame.fn.qualname.rpartition(".")[0]
        symbols = self.project.symbols(frame.fn.module)
        if f"{cls}.{attr}" in symbols and symbols[f"{cls}.{attr}"].kind == "method":
            return None
        out = list(self._kept.get(attr, ()))
        found = bool(out)
        owner = symbols.get(cls)
        classes, seen = [owner] if owner is not None else [], set()
        read = {id(other.fn.node) for other in self.run.flow.frames}
        while classes:
            symbol = classes.pop()
            if id(symbol.node) in seen:
                continue
            seen.add(id(symbol.node))
            for st in symbol.node.body:
                if isinstance(st, _FUNC):
                    if id(st) in read:
                        continue
                    params = {a.arg for a in ast.walk(st.args) if isinstance(a, ast.arg)}
                    values = [v for n in ast.walk(st) for _r, name, vs in _puts(n) if name == attr for v in vs]
                elif isinstance(st, (ast.Assign, ast.AnnAssign)) and st.value is not None and any(
                        getattr(t, "id", None) == attr
                        for t in (st.targets if isinstance(st, ast.Assign) else [st.target])):
                    params, values = set(), [st.value]
                else:
                    continue
                found = found or bool(values)
                if not all(self._data_value(symbol.module, v, set(), params) for v in values):
                    return None
            for base in symbol.node.bases:
                got = self.project.resolve(symbol.module, self._dotted(base))
                if got is not None and got.kind == "class":
                    classes.append(got)
        return out if found else None

    def _other_names(self, frame, name: str) -> Optional[list]:
        """The names a list or dict goes on to: a second name, a parameter of a project function."""
        shape, (uses, _nested, _rebound) = self._index(frame)
        out: list = []
        for n in uses.get(name, ()):
            up = shape.parent.get(id(n))
            if isinstance(up, ast.Assign) and up.value is n:
                for t in up.targets:  # `ctx.item = d`: what holds it is judged too
                    if not isinstance(t, (ast.Name, ast.Attribute, ast.Subscript)):
                        return None
                    out.append((frame, ast.Name(id=t.id, ctx=ast.Load()) if isinstance(t, ast.Name) else t))
                continue
            keyword = None
            if isinstance(up, ast.keyword):
                keyword, up = up.arg, shape.parent.get(id(up))
            if not isinstance(up, ast.Call) or up.func is n:
                continue
            for child in self._kids(frame, up):
                args = child.fn.node.args
                positional = [a.arg for a in args.posonlyargs + args.args]
                if child.fn.kind == "method":
                    positional = positional[1:]
                if keyword is None:
                    i = next((i for i, a in enumerate(up.args) if a is n), len(positional))
                    keyword = positional[i] if i < len(positional) else None
                if keyword is None:
                    return None
                out.append((child, ast.Name(id=keyword, ctx=ast.Load())))
        return out

    def _class_of(self, frame, call: ast.Call):
        symbol = resolve_call(self.project, frame.fn, call) \
            if isinstance(call.func, (ast.Name, ast.Attribute)) else None
        return symbol if symbol is not None and symbol.kind == "class" else None

    def _data_call(self, frame, call: ast.Call) -> Optional[list]:
        kids = self._kids(frame, call)
        symbol = self._class_of(frame, call)
        if symbol is not None:  # an instance holds what it was given, and what `__init__` keeps
            if not self._bare(symbol, made=True) \
                    or f"{symbol.qualname}.__init__" in self.project.symbols(symbol.module) and not kids:
                return None
            parts = [(frame, a) for a in [*call.args, *(k.value for k in call.keywords)]]
            todo = list(kids)
            while todo:
                child = todo.pop()
                args = child.fn.node.args
                me = next((a.arg for a in args.posonlyargs + args.args), None)
                parts += [(child, v) for v in self._sources(self.shape_of(child.fn.node), me)
                          if me is not None and v is not None]
                for n in ast.walk(child.fn.node):
                    if isinstance(n, ast.Call) and _tail(n.func) == "__init__":
                        parts += [(child, a) for a in [*n.args, *(k.value for k in n.keywords)]
                                  if getattr(a, "id", None) != me]
                        todo += self._kids(child, n)
            return parts
        if kids:
            parts: list = []
            for child in kids:
                if self._redecorated(child):
                    return None
                shape = self.shape_of(child.fn.node)
                parts += [(child, n.value) for n in ast.walk(child.fn.node)
                          if isinstance(n, (ast.Return, ast.Yield, ast.YieldFrom))
                          and n.value is not None and shape.own(n)]
            return parts
        if self._boto(call.func):
            return []
        name = self._called(frame, call.func)
        if name in _REACHES:
            return None
        if name in _GIVES_DATA:
            return []
        if self._project_code(frame, call):
            return None
        given = [*call.args, *(k.value for k in call.keywords)]
        func = call.func
        if isinstance(func, ast.Attribute) and not (
                isinstance(func.value, ast.Name) and self._library(frame, func.value.id)):
            given.append(func.value)
        return [(frame, a) for a in given]

    def _library(self, frame, name: str) -> bool:
        """`name` is an import of a library: what it computes does not hand back what another of its
        functions was given."""
        target = self.project.binding(frame.fn.module, name)
        return target is not None and not self._projects(target) \
            and name not in self.shape_of(frame.fn.node).bindings

    def _bare(self, symbol, seen: tuple = (), made: bool = False) -> bool:
        """A class of the project that defines no code: no method or lambda in it or its bases.
        `made`: an instance, whose `__init__` has run and is judged by what it keeps."""
        if id(symbol.node) in self._baring:
            return True  # a class named by its own values: the look already under way decides
        if len(self._baring) >= _HOPS:
            return False
        self._baring.add(id(symbol.node))
        try:
            if not all(self._data_value(symbol.module, st.value, set(), set()) for st in symbol.node.body
                       if isinstance(st, (ast.Assign, ast.AnnAssign)) and st.value is not None):
                return False  # `steps = [assign]`
        finally:
            self._baring.discard(id(symbol.node))
        if symbol.node.decorator_list and any(
                self.project.resolve(symbol.module, self._dotted(d.func if isinstance(d, ast.Call) else d))
                for d in symbol.node.decorator_list) or symbol.node.keywords:
            return False
        if any(isinstance(n, (*_FUNC, ast.Lambda)) for st in symbol.node.body
               if not (made and isinstance(st, _FUNC) and st.name == "__init__") for n in ast.walk(st)) \
                or not self._bases_found(symbol):
            return False
        for base in symbol.node.bases:
            while isinstance(base, ast.Subscript):
                base = base.value
            found = self.project.resolve(symbol.module, self._dotted(base))
            if found is not None and (found in seen or not self._bare(found, (*seen, symbol), made)):
                return False
        return True

    def _redecorated(self, frame) -> bool:
        """A decorator of the project may hand back something else than the body does."""
        for d in frame.fn.node.decorator_list:
            d = d.func if isinstance(d, ast.Call) else d
            dotted = self._dotted(d)
            if not dotted or self.project.resolve(frame.fn.module, dotted) is not None:
                return True
        return False

    def _data_module(self, module: str, name: str, seen: set) -> bool:
        """A name the function does not bind is plain data: a builtin, something of a library, a
        class that defines no code, or a module-level value made of such that nothing in the project
        fills or sets -- also in another file."""
        target = self.project.binding(module, name)
        symbol = self.project.symbols(module).get(name)
        if symbol is None:
            if target is not None:
                return not self._projects(target) or self._data_dotted(module, name, seen)
            if self.project.resolve(module, name) is not None:  # `from settings import *`
                return self._data_dotted(module, name, seen)
            return hasattr(builtins, name) and name not in _REACHES
        if symbol.kind == "class":
            return self._bare(symbol)
        if symbol.kind != "assign" or len(seen) >= _HOPS:
            return False
        if (module, name) in seen:
            return True
        seen.add((module, name))
        value = getattr(symbol.node, "value", None)
        if value is None or name.rpartition(".")[2] in self._filled():
            return False
        return self._data_value(module, value, seen, set())

    def _data_value(self, module: str, value, seen: set, params: set) -> bool:
        """An expression read outside any frame: a module-level or class-level value."""
        todo = [value]
        while todo:
            n = todo.pop()
            if isinstance(n, ast.Name):
                if n.id in params or not self._data_module(module, n.id, seen):
                    return False
                continue
            if isinstance(n, ast.Lambda):
                return False
            if isinstance(n, ast.Attribute):
                target = self.project.binding(module, self._dotted(n).partition(".")[0])
                if target is not None and self._projects(target):
                    if not self._data_dotted(module, self._dotted(n), seen):
                        return False
                    continue
            todo += [c for c in ast.iter_child_nodes(n) if isinstance(c, (ast.expr, ast.keyword))]
        return True

    def _data_dotted(self, module: str, dotted: str, seen: set) -> bool:
        """`settings.BUS`, `Kind.CREATED.value`: what the project has under the longest part of it."""
        parts = dotted.split(".")
        for i in range(len(parts), 0, -1):
            symbol = self.project.resolve(module, ".".join(parts[:i]))
            if symbol is not None:
                if symbol.kind == "assign":
                    return self._data_module(symbol.module, symbol.qualname, seen)
                return symbol.kind == "class" and self._bare(symbol)
        return False

    def _filled(self) -> set:
        """The names, not their own function's, that something in the project puts a value into or
        sets anew: `STEPS.append(f)`, `H[k] = v`, `global HOOK`."""
        if self._changed_names is None:
            got = self.project.__dict__.get("_dynamo_filled")
            if got is None:
                got = self.project.__dict__["_dynamo_filled"] = set()
                for m in self.project.modules.values():
                    todo = [(m.pf.tree, frozenset())]
                    while todo:
                        node, local = todo.pop()
                        if isinstance(node, _FUNC):
                            local = local | {a.arg for a in ast.walk(node.args) if isinstance(a, ast.arg)} | {
                                x.id for x in ast.walk(node)
                                if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)}
                            local -= {name for x in ast.walk(node) if isinstance(x, ast.Global) for name in x.names}
                        if isinstance(node, ast.Global):
                            got.update(node.names)
                        x = node.value if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Store) else \
                            node.func.value if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                            and node.func.attr in _ADDS | {"update", "setdefault"} else \
                            node.target if isinstance(node, ast.AugAssign) else None
                        if x is not None and getattr(x, "id", None) not in local:
                            got.add(_tail(x))
                        todo += [(c, local) for c in ast.iter_child_nodes(node)]
            self._changed_names = got
        return self._changed_names

    def _projects(self, target: str) -> bool:
        """An import of `target` is the project's own: its first package is one the project has."""
        if self._packaged is None:
            got = self.project.__dict__.get("_dynamo_packages")
            if got is None:
                got = self.project.__dict__["_dynamo_packages"] = {
                    name.split(".")[0] for m in self.project.modules.values() for name in (m.name, *m.aliases)}
            self._packaged = got
        return target.split(".")[0] in self._packaged

    def _fed(self, frame, call: ast.Call, receiver, own: set) -> bool:
        """The receiver of `call` is an object that was given client data."""
        root, attr = receiver, None
        while isinstance(root, (ast.Attribute, ast.Subscript, ast.Call)):
            if isinstance(root, ast.Call):
                given = [*root.args, *(k.value for k in root.keywords)]
                if any(self._carries(frame, a, own) for a in given):
                    return True
                root = root.func
                continue
            attr = getattr(root, "attr", attr)
            root = root.value
        if not isinstance(root, ast.Name):
            return False
        if root.id in ("self", "cls"):
            if attr is None:
                return False
            return any(self._told(f, n, call, own) for f in self.run.flow.frames if isinstance(f.fn.node, _FUNC)
                       for n in ast.walk(f.fn.node) if isinstance(n, ast.Attribute) and n.attr == attr)
        shape, (uses, _nested, _rebound) = self._index(frame)
        binds = shape.bindings.get(root.id, ())
        if not binds and self.project.binding(frame.fn.module, root.id) is not None:
            return False  # a module
        if root.id in own:
            return False
        if self.client(frame, root) or any(v is not None and self.client(frame, v) for _s, v in binds):
            return True
        return any(self._told(frame, n, call, own) for n in uses.get(root.id, ()))

    def _told(self, frame, n, call: ast.Call, own: set) -> bool:
        """The use `n` of an object gives it client data."""
        shape = self.shape_of(frame.fn.node)
        up = shape.parent.get(id(n))
        if isinstance(getattr(n, "ctx", None), ast.Store):
            value = getattr(up, "value", None)
            return value is not None and self._carries(frame, value, own)
        if isinstance(up, ast.keyword):
            up = shape.parent.get(id(up))
        if isinstance(up, ast.Call) and up is not call and up.func is not n:  # handed with something else
            return any(a is not n and self._carries(frame, a, own)
                       for a in [*up.args, *(k.value for k in up.keywords)])
        above = shape.parent.get(id(up)) if up is not None else None
        if isinstance(up, ast.Attribute) and isinstance(above, ast.Call) and above.func is up and above is not call:
            return any(self._carries(frame, a, own) for a in [*above.args, *(k.value for k in above.keywords)])
        if isinstance(up, (ast.Attribute, ast.Subscript)) and isinstance(up.ctx, ast.Store):
            value = getattr(shape.statement(up), "value", None)
            return value is not None and self._carries(frame, value, own)
        return False

    def unfound_code(self) -> bool:
        """The flow calls project code that cannot be found or did not parse: it may reach anything
        that is kept on an object."""
        if self._unfound is None:
            self._unfound = any(
                isinstance(n, ast.Call) and not self._kids(f, n) and self._missing(f, n.func)
                for f in self.run.flow.frames if isinstance(f.fn.node, _FUNC) for n in ast.walk(f.fn.node))
        return self._unfound

    def _missing(self, frame, func) -> bool:
        root = func
        while isinstance(root, ast.Attribute):
            root = root.value
        if not isinstance(root, ast.Name):
            return False
        dotted = self._dotted(func)
        if self.project.local_unresolved(frame.fn.module, dotted) or self._missing_relative(frame.fn.module, root.id):
            return True
        return func is root and not hasattr(builtins, root.id) and not self._data(frame, root.id) \
            and self.project.binding(frame.fn.module, root.id) is None \
            and root.id not in self.project.symbols(frame.fn.module)

    def _missing_relative(self, module: str, name: str) -> bool:
        """`from .x import name`, where the project has no `x`."""
        mod = self.project.module(module)
        target = self.project.binding(module, name)
        if mod is None or target is None:
            return False
        relative = any(isinstance(n, ast.ImportFrom) and n.level
                       and any((a.asname or a.name) == name for a in n.names) for n in ast.walk(mod.pf.tree))
        return relative and self.project.module_for_import(module, target.rpartition(".")[0]) is None \
            and self.project.module_for_import(module, target) is None

    def _dotted(self, func) -> str:
        parts: list = []
        while isinstance(func, ast.Attribute):
            parts.append(func.attr)
            func = func.value
        return ".".join([func.id, *reversed(parts)]) if isinstance(func, ast.Name) else ""

    def _reaches_locals(self, shape, n: ast.Name) -> bool:
        """`locals()`, `eval` or `exec` can change any local; `vars(x)` only reads `x`."""
        up = shape.parent.get(id(n))
        return n.id != "vars" or not (isinstance(up, ast.Call) and up.func is n and up.args)

    # -- one use -----------------------------------------------------------------------

    def _use(self, frame, n, until, seen: set, root: bool, made=None, depth: int = 0) -> list:
        if not isinstance(n, ast.Name):
            return self._walk(frame, n, until, seen, root, made, depth)
        self._trail.append((id(frame), n.id, depth))
        try:
            return self._walk(frame, n, until, seen, root, made, depth)
        finally:
            self._trail.pop()

    def _walk(self, frame, n, until, seen: set, root: bool, made, depth: int) -> list:
        """What can be written through the use `n` of a value that is `depth` containers around the
        dict (0: the dict itself). Whatever takes an element out is followed as that element; what
        is not known to be a pure read, a write with known names or followed code is unread."""
        if depth > _DEEP:
            return [UNREAD]
        shape = self.shape_of(frame.fn.node)
        parent = shape.parent
        up = parent.get(id(n))
        root = root and not depth
        if (isinstance(up, (ast.IfExp, ast.BoolOp, ast.NamedExpr, ast.Await))
                or depth and isinstance(up, ast.BinOp)) and not (isinstance(up, ast.IfExp) and up.test is n):
            out: list = []
            if isinstance(up, ast.NamedExpr):
                out = self._name(frame, up.target.id, until, seen, False, depth=depth, made=made)
                if out and not depth:
                    return out
            return out + self._use(frame, up, until, seen, root, made, depth)
        if isinstance(up, ast.withitem) and up.context_expr is n:
            return self._entered(frame, up, until, seen, depth, made)
        if isinstance(up, (ast.Return, ast.Yield, ast.YieldFrom)) and id(frame) in self._back and shape.own(up):
            caller, call, then, made = self._back[id(frame)]  # the helper hands it back
            return self._use(caller, call, then, seen, False, made, depth + isinstance(up, ast.Yield))
        if isinstance(up, ast.Subscript) and up.value is n:
            if not depth:
                return self._key(frame, up, until, seen, root, made)
            if not isinstance(up.ctx, ast.Load):
                return self._entry_replaced(frame, up)
            held = depth if isinstance(up.slice, ast.Slice) else depth - 1
            return [w._replace(hidden=True) for w in self._use(frame, up, until, seen, False, made, held)]
        if isinstance(up, ast.Attribute) and up.value is n:
            return self._method(frame, n, up, until, seen, made, depth)
        if isinstance(up, ast.keyword):
            call = parent.get(id(up))
            if up.arg is None and (not depth or self._boto(call.func)):
                return []  # `**d` is a copy
            if not depth:
                if self._called(frame, call.func) == "dict":  # `dict(Key=d)` holds it
                    return self._use(frame, call, until, seen, False, made, 1)
                return self._handed(frame, call, n, up.arg, until, seen, 0)
            return self._given(frame, call, n, up.arg, until, seen, depth, made)
        if isinstance(up, ast.Call):
            if up.func is n:
                return []
            if depth:
                return self._given(frame, up, n, None, until, seen, depth, made)
            return self._handed(frame, up, n, None, until, seen, 0)
        if isinstance(up, ast.Starred):
            return self._use(frame, up, until, seen, False, made, depth) if depth else []
        if isinstance(up, ast.Dict):
            spread = any(k is None and v is n for k, v in zip(up.keys, up.values))
            if any(k is n for k in up.keys) or spread and not depth:
                return []
            return self._use(frame, up, until, seen, False, made, depth if spread else depth + 1)
        if isinstance(up, (ast.List, ast.Tuple, ast.Set)):
            return self._use(frame, up, until, seen, False, made, depth + (not isinstance(n, ast.Starred)))
        if isinstance(up, (ast.ListComp, ast.SetComp, ast.GeneratorExp)) and up.elt is n \
                or isinstance(up, ast.DictComp) and up.value is n:
            return self._use(frame, up, until, seen, False, made, depth + 1)
        if isinstance(up, (ast.Assign, ast.AnnAssign)) and up.value is n:
            return self._stored(frame, up, until, seen, depth, made)
        if isinstance(up, (ast.For, ast.AsyncFor, ast.comprehension)) and up.iter is n:
            return self._looped(frame, up.target, n, until, seen, depth, made) if depth else []
        if depth:
            if isinstance(up, ast.AugAssign) and up.value is n and isinstance(up.target, ast.Name):
                return self._name(frame, up.target.id, until, seen, False, depth=depth, made=made)
            if isinstance(up, _HOLDER_READS):
                return []
        elif isinstance(up, (ast.comprehension, ast.Subscript, ast.Starred)) or isinstance(up, _TESTS) \
                or isinstance(up, ast.DictComp) and up.key is n:
            return []
        return [UNREAD]

    def _entry_replaced(self, frame, up: ast.Subscript) -> list:
        """A store into what holds the dicts of a request puts something else in."""
        if self._listed is None or not isinstance(up.ctx, ast.Store) \
                or isinstance(up.value, ast.Name) and (id(frame), up.value.id) in self._listed:
            return []
        statement = self.shape_of(frame.fn.node).statement(up)
        value = getattr(statement, "value", None)
        return [Write(None, True, True, False)] if value is None or self.client(frame, value) else []

    def _below(self, frame, node, key, until, seen: set, made) -> list:
        """`node` is what the dict holds under `key`: what changes it is a write of that name."""
        was, self._upward = self._upward, True
        try:
            got = self._use(frame, node, until, seen, False, made)
        finally:
            self._upward = was
        if not got:
            return []
        name = None if key is None else dynamo_schema.literal(self.project, frame.fn, key)
        return [Write(name, any(w.client for w in got), True, any(w.unread for w in got))]

    def _key(self, frame, up: ast.Subscript, until, seen: set, root: bool, made=None) -> list:
        """`d[k]`, on the dict itself."""
        if isinstance(up.ctx, ast.Load):
            return self._below(frame, up, up.slice, until, seen, made)
        if not isinstance(up.ctx, ast.Store):
            return []
        shape = self.shape_of(frame.fn.node)
        statement = shape.statement(up)
        value = getattr(statement, "value", None) or getattr(statement, "iter", None)
        # A tuple, annotated, augmented or loop-target write is one the key check does not see.
        plain = isinstance(statement, ast.Assign) and up in statement.targets
        write = self._item(frame, up.slice, value, not (root and plain))
        keys: list = []
        if write.name is None:
            names, never = dynamo_keys.key_names(self.project, frame.fn, shape, up.slice)
            if names is not None:
                return [write._replace(name=n, hidden=True) for n in names]
            write = write._replace(but=never)
            if isinstance(up.slice, ast.Name) and self._row is None:  # a key copied from another dict
                for iterable in self._iterated(shape, up.slice.id):
                    keys += self._expr(frame, iterable, until, seen, False)
        return [write, *keys]

    def _method(self, frame, n, up: ast.Attribute, until, seen: set, made, depth: int) -> list:
        """`n.name`, on the dict or on a holder of it."""
        call = self.shape_of(frame.fn.node).parent.get(id(up))
        called = isinstance(call, ast.Call) and call.func is up
        if not depth:
            if called and up.attr == "get" and call.args:
                return self._below(frame, call, call.args[0], until, seen, made)
            if called and up.attr in ("values", "items"):
                return [w._replace(name=None, hidden=True)
                        for w in self._use(frame, call, until, seen, False, made, 1)]
            if up.attr in dynamo_keys.DICT_READS or up.attr in _DROPS or up.attr in dynamo_keys._LOGS \
                    or up.attr in _TEXT_READS:
                return []
        if depth and isinstance(n, ast.Name) and not up.attr.startswith("__") and self._is_object(frame, n.id):
            if not called or self._kids(frame, call):
                return []  # an attribute is followed by its name, a method of the project is read
            own = {name for at, name, level in self._trail if at == id(frame) and not level}
            return [UNREAD] if self._mixed or self._object_given(frame, n.id, call, own) else []
        if depth and self._constructs(frame, n):
            return [UNREAD] if called and self._mixed and not self._kids(frame, call) else []
        if not called:
            return [UNREAD]
        if depth:
            if up.attr in _ASKS:
                return []
            if up.attr not in _TAKES:
                return [UNREAD]
            held = depth if up.attr in ("values", "items", "copy") else depth - 1
            out = self._use(frame, call, until, seen, False, made, held)
            if up.attr == "items":  # pairs: the element is one container further in
                out += self._pairs(frame, call, until, seen, depth, made)
            return [w._replace(hidden=True) for w in out]
        if up.attr in ("update", "__ior__"):
            return self._entries(frame, call.args, call.keywords, until, seen)
        if up.attr in ("setdefault", "__setitem__") and call.args:
            return [self._item(frame, call.args[0], call.args[1] if len(call.args) > 1 else None, True)]
        if not isinstance(n, ast.Name) and not any(
                self.client(frame, a) for a in [*call.args, *(k.value for k in call.keywords)]):
            return []  # a method of what a library returned: `dumps(d).decode()`
        return [UNREAD]

    def _entered(self, frame, item: ast.withitem, until, seen: set, depth: int, made) -> list:
        """`with <holder> as w`: `w` may be the same."""
        target = item.optional_vars
        if target is None:
            return []
        if not isinstance(target, ast.Name):
            return [UNREAD]
        return [w._replace(hidden=True)
                for w in self._name(frame, target.id, until, seen, False, depth=depth, made=made)]

    def _returned_attribute(self, frame, attr: str) -> bool:
        """A method hands out what is kept under `attr`, perhaps to a caller that is not followed:
        `__enter__`, a property."""
        cls = frame.fn.qualname.rpartition(".")[0]
        nodes = [f.fn.node for f in self.run.flow.frames]
        if cls:
            nodes += [s.node for name, s in self.project.symbols(frame.fn.module).items()
                      if name.startswith(cls + ".")]
        return any(isinstance(n, (ast.Return, ast.Yield)) and isinstance(n.value, ast.Attribute)
                   and n.value.attr == attr for node in nodes if isinstance(node, _FUNC) for n in ast.walk(node))

    def _is_object(self, frame, name: str) -> bool:
        """An attribute is set on the name, or a constructor made it: it is an object, not a list or
        a dict."""
        shape, (uses, _nested, _rebound) = self._index(frame)
        if any(self._constructs(frame, v) for _s, v in shape.bindings.get(name, ())):
            return True
        for n in uses.get(name, ()):
            up = shape.parent.get(id(n))
            if isinstance(up, ast.Attribute) and up.value is n and isinstance(up.ctx, ast.Store) \
                    or isinstance(up, ast.Call) and getattr(up.func, "id", "") == "setattr" and up.args[:1] == [n]:
                return True
        return False

    def _given_client(self, frame, name: str) -> bool:
        """The object `name` was given client data, here or by the caller that passed it in."""
        own = {n for at, n, depth in self._trail if at == id(frame) and not depth}
        if name in ("self", "cls"):
            return any(isinstance(n, ast.Attribute) and isinstance(n.ctx, ast.Store)
                       and getattr(n.value, "id", "") == name
                       and self._told(f, n.value, None, own)
                       for f in self.run.flow.frames if isinstance(f.fn.node, _FUNC) for n in ast.walk(f.fn.node))
        if self._object_given(frame, name, None, own):
            return True
        args = getattr(frame.fn.node, "args", None)
        if args is None or frame.call is None or frame.caller is None \
                or name not in {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}:
            return False
        return any(self.client(frame.caller, v) or isinstance(v, ast.Name) and self._given_client(frame.caller, v.id)
                   for v in _passed(frame, name))

    def _object_given(self, frame, name: str, call, own: set) -> bool:
        """The object `name`, under any of its names, was given client data other than the dict:
        bound to it, stored at any depth on it, or passed to what is called on it or with it."""
        shape, (uses, _nested, _rebound) = self._index(frame)
        names, todo = set(), [name]
        while todo:
            current = todo.pop()
            if current in names:
                continue
            names.add(current)
            for _s, v in shape.bindings.get(current, ()):
                if isinstance(v, ast.Name):
                    todo.append(v.id)
                elif v is not None and self.client(frame, v):
                    return True
            if current not in own and self.client(frame, ast.Name(id=current, ctx=ast.Load())):
                return True
            for n in uses.get(current, ()):
                up = shape.parent.get(id(n))
                if isinstance(up, ast.Assign) and up.value is n:
                    todo += [t.id for t in up.targets if isinstance(t, ast.Name)]
                node = n
                while isinstance(up, (ast.Attribute, ast.Subscript)) and up.value is node:
                    node, up = up, shape.parent.get(id(up))
                if node is not n and isinstance(node.ctx, ast.Store):
                    value = getattr(shape.statement(node), "value", None)
                    if value is not None and self._carries(frame, value, own):
                        return True
                elif node is not n and isinstance(up, ast.Call) and up.func is node:
                    if up is not call and any(self._carries(frame, a, own)
                                              for a in [*up.args, *(k.value for k in up.keywords)]):
                        return True
                elif self._told(frame, n, call, own):
                    return True
        return False

    def _kept_on(self, frame, target, until, seen: set, depth: int) -> list:
        """The dict, or a holder of it, is set as an attribute of `target`: the object holds it as a
        list or a dict does."""
        root, levels = target, 1
        while isinstance(root, (ast.Attribute, ast.Subscript)):
            root, levels = root.value, levels + 1
        if not isinstance(root, ast.Name):
            return []  # what a call returned: only the attribute's name says where it goes
        name, shape = root.id, self.shape_of(frame.fn.node)
        args = getattr(frame.fn.node, "args", None)
        passed = args is not None and name in {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}
        if not passed and not self._data(frame, name):
            return []  # a module: followed by the attribute's name
        mixed = self._given_client(frame, name)
        kept: list = []
        if name in ("self", "cls") and levels > 1:  # `self.ctx.item = d`: `self.ctx` holds it
            on = target
            while on.value is not root:
                on = on.value
            if isinstance(on, ast.Attribute):
                own = {n for at, n, d in self._trail if at == id(frame) and not d}
                told = any(self._told(f, n, None, own) for f in self.run.flow.frames if isinstance(f.fn.node, _FUNC)
                           for n in ast.walk(f.fn.node) if isinstance(n, ast.Attribute) and n.attr == on.attr)
                self._mixed += told
                try:
                    kept = self._attribute(frame, on.attr, None, seen, depth + levels - 1) if told else []
                finally:
                    self._mixed -= told
        if name in ("self", "cls"):  # handed whole by any method of the class
            cls = frame.fn.qualname.rpartition(".")[0]
            return [UNREAD] if mixed and any(
                self._handed_whole(f, name) for f in self.run.flow.frames
                if isinstance(f.fn.node, _FUNC) and f.fn.qualname.rpartition(".")[0] == cls) else kept
        self._mixed += mixed
        try:
            out = self._name(frame, name, until, seen, False, depth=depth + levels)
            if passed and name not in shape.bindings and frame.call is not None and frame.caller is not None:
                for v in _passed(frame, name):  # the caller's object holds it from here on
                    if isinstance(v, ast.Name):
                        out += self._name(frame.caller, v.id, None, seen, False, depth=depth + levels)
        finally:
            self._mixed -= mixed
        return out

    def _handed_whole(self, frame, name: str) -> bool:
        """`tool.run(self)`: the object itself goes to code that is not read."""
        shape, (uses, _nested, _rebound) = self._index(frame)
        for n in uses.get(name, ()):
            up = shape.parent.get(id(n))
            if isinstance(up, ast.keyword):
                up = shape.parent.get(id(up))
            if isinstance(up, ast.Call) and up.func is not n and not self._kids(frame, up) \
                    and not self._boto(up.func) and self._called(frame, up.func) not in _ANSWERS | {"super", "setattr"}:
                return True
        return False

    def _stored(self, frame, statement, until, seen: set, depth: int, made) -> list:
        """The value, `depth` containers around the dict, is assigned."""
        out: list = []
        targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
        for t in targets:
            if isinstance(t, ast.Name):
                out += self._name(frame, t.id, until, seen, False, depth=depth, made=made)
            elif isinstance(t, (ast.Tuple, ast.List)) and depth:
                for e in t.elts:
                    e = e.value if isinstance(e, ast.Starred) else e
                    if not isinstance(e, ast.Name):
                        return [UNREAD]
                    for d in (depth - 1, depth):
                        out += self._name(frame, e.id, until, seen, False, depth=d, made=made)
            elif isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name):
                out += self._name(frame, t.value.id, until, seen, False, depth=depth + 1, made=made)
            elif isinstance(t, ast.Attribute):
                out += self._attribute(frame, t.attr, None, seen, depth)
                out += [UNREAD] * (self.unfound_code() or self._returned_attribute(frame, t.attr))
                out += self._kept_on(frame, t.value, until, seen, depth)
            else:
                return [UNREAD]
        return [w._replace(hidden=True) for w in out]

    def _looped(self, frame, target, iterated, until, seen: set, depth: int, made) -> list:
        """The names a loop over a holder binds."""
        pairs = isinstance(iterated, ast.Call) and _tail(iterated.func) in _PAIRS
        if isinstance(iterated, ast.Call) and _tail(iterated.func) == "items" \
                and isinstance(target, ast.Tuple) and len(target.elts) == 2:
            target, pairs = target.elts[1], False  # the first is the key, which names it
        if isinstance(target, ast.Name):
            held = [depth - 1] + [depth] * pairs
            names = [target.id]
        elif isinstance(target, (ast.Tuple, ast.List)):
            held = [depth - 1, depth - 2] if pairs else [depth - 1, max(depth - 2, 0)]
            names = [x.id for x in ast.walk(target) if isinstance(x, ast.Name)]
            if any(isinstance(x, (ast.Attribute, ast.Subscript)) for x in ast.walk(target)):
                return [UNREAD]
        else:
            return [UNREAD]
        out: list = []
        for name in names:
            for d in dict.fromkeys(x for x in held if x >= 0):
                out += self._name(frame, name, until, seen, False, depth=d, made=made)
        return [w._replace(hidden=True) for w in out]

    def _pairs(self, frame, call, until, seen: set, depth: int, made) -> list:
        parent = self.shape_of(frame.fn.node).parent
        up = parent.get(id(call))
        if isinstance(up, (ast.For, ast.AsyncFor, ast.comprehension)) and up.iter is call:
            return []  # `_looped` reads pairs
        return self._use(frame, call, until, seen, False, made, depth + 1)

    def _given(self, frame, call, n, keyword: Optional[str], until, seen: set, depth: int, made) -> list:
        """A holder is an argument of `call`."""
        func = call.func
        if self._boto(func):
            return []
        name = self._called(frame, func)
        if name in _REHOLDS:
            more = 1 if name in ("enumerate", "zip", "itertools.zip_longest", "dict.fromkeys") \
                or name == "dict" and keyword is not None else 0
            parent = self.shape_of(frame.fn.node).parent
            if more and isinstance(parent.get(id(call)), (ast.For, ast.AsyncFor, ast.comprehension)):
                more = 0  # `_looped` reads pairs
            return self._use(frame, call, until, seen, False, made, depth + more)
        if not self._kids(frame, call):
            if name in _ANSWERS or isinstance(func, ast.Attribute) and func.attr in dynamo_keys._LOGS:
                return []
            if isinstance(func, ast.Attribute) and func.attr in _ADDS:
                return self._put_into(frame, func.value, until, seen, depth - (func.attr == "extend"), made)
        return self._handed(frame, call, n, keyword, until, seen, depth)

    def _put_into(self, frame, receiver, until, seen: set, depth: int, made=None) -> list:
        """A value `depth` containers around the dict is appended to `receiver`."""
        depth += 1
        while isinstance(receiver, ast.Subscript):
            receiver, depth = receiver.value, depth + 1
        if isinstance(receiver, ast.Name):
            return self._name(frame, receiver.id, until, seen, False, depth=depth, made=made)
        if isinstance(receiver, ast.Attribute):
            return self._attribute(frame, receiver.attr, None, seen, depth) + [UNREAD] * self.unfound_code() \
                + self._kept_on(frame, receiver.value, None, seen, depth)
        return [UNREAD]

    def _boto(self, func) -> bool:
        return isinstance(func, ast.Attribute) and func.attr in BOTO_CALLS

    def _item(self, frame, key, value, hidden: bool) -> Write:
        name = dynamo_schema.literal(self.project, frame.fn, key)
        client = value is not None and self.client(frame, value) or name is None and self.client(frame, key)
        if client and name is not None and value is not None and self._row is not None \
                and self._row[1](frame, value, name):
            client = False  # the value the row was loaded by
        return Write(name, bool(client), hidden, False)

    def _entries(self, frame, given: list, keywords: list, until, seen: set) -> list:
        """What `update(*given, **keywords)` puts in."""
        out: list = []
        for x in given:
            if isinstance(x, ast.Dict):
                for k, v in zip(x.keys, x.values):
                    out += self._entries(frame, [v], [], until, seen) if k is None \
                        else [self._item(frame, k, v, True)]
                continue
            out += self._source(frame, x, until, seen)
        for k in keywords:
            if k.arg is None:
                out += self._entries(frame, [k.value], [], until, seen)
            else:
                out.append(Write(k.arg, bool(self.client(frame, k.value)), True, False))
        return out

    def _called(self, frame, func) -> str:
        parts: list = []
        while isinstance(func, ast.Attribute):
            parts.append(func.attr)
            func = func.value
        if not isinstance(func, ast.Name):
            return ""
        return self.project.qualify(frame.fn.module, ".".join([func.id, *reversed(parts)]))

    def _handed(self, frame, call, n, keyword: Optional[str], until, seen: set, depth: int = 0) -> list:
        """The dict, or a holder of it, is an argument of `call`."""
        func = call.func
        if isinstance(func, ast.Attribute) and func.attr in BOTO_CALLS:
            return []
        kids = self._kids(frame, call)
        if not kids:
            if getattr(func, "id", "") == "setattr" and len(call.args) == 3 and call.args[2] is n:
                attr = call.args[1]
                if not (isinstance(attr, ast.Constant) and isinstance(attr.value, str)):
                    return [UNREAD]
                return [w._replace(hidden=True)
                        for w in self._attribute(frame, attr.value, None, seen, depth)
                        + self._kept_on(frame, call.args[0], until, seen, depth)]
            if dynamo_keys.pure(func):
                return []
            if not depth and self._called(frame, func) == "dict.update" and call.args and call.args[0] is n:
                return self._entries(frame, call.args[1:], call.keywords, until, seen)
            if self._called(frame, func) == "dict.fromkeys":  # the value under every key
                return self._use(frame, call, until, seen, False, None, depth + 1)
            if not depth and isinstance(func, ast.Attribute) and func.attr in _ADDS:
                return self._put_into(frame, func.value, until, seen, 0)
            symbol = resolve_call(self.project, frame.fn, call)
            if symbol is not None and symbol.node is frame.fn.node and self._harmless(frame, call):
                return []  # a function that calls itself: its body is what is being read
            if self._project_code(frame, call) or not self._harmless(frame, call):
                return [UNREAD]
            # A library given only this adds nothing. Its result may be the same, or an element.
            return self._use(frame, call, until, seen, False, None, depth) \
                + (self._use(frame, call, until, seen, False, None, depth - 1) if depth else [])
        out: list = []
        for child in kids:
            args = child.fn.node.args
            positional = [a.arg for a in args.posonlyargs + args.args]
            if child.fn.kind == "method" and not any(
                    getattr(d, "id", "") == "staticmethod" for d in child.fn.node.decorator_list):
                positional = positional[1:]
            if keyword is not None:
                name = keyword if keyword in positional or keyword in {a.arg for a in args.kwonlyargs} else None
            else:
                i = next((i for i, a in enumerate(call.args) if a is n), len(positional))
                starred = any(isinstance(a, ast.Starred) for a in call.args)
                name = positional[i] if i < len(positional) and not starred else None
            if name is None:
                out.append(UNREAD)
                continue
            back, self._back[id(child)] = self._back.get(id(child)), (frame, call, until, None)
            try:
                out += [w._replace(hidden=True)
                        for w in self._name(child, name, None, seen, False, callers=False, depth=depth)]
            finally:
                if back is None:
                    del self._back[id(child)]
                else:
                    self._back[id(child)] = back
        if self._constructs(frame, call):  # the object holds what its constructor was given
            own = {name for at, name, d in self._trail if at == id(frame) and not d}
            mixed = any(self._carries(frame, a, own) for a in [*call.args, *(k.value for k in call.keywords)])
            self._mixed += mixed
            try:
                out += [w._replace(hidden=True) for w in self._use(frame, call, until, seen, False, None, depth + 1)]
            finally:
                self._mixed -= mixed
        return out

    def _constructs(self, frame, call) -> bool:
        return isinstance(call, ast.Call) and isinstance(call.func, (ast.Name, ast.Attribute)) \
            and getattr(call.func, "attr", "") != "__init__" \
            and any(k.fn.qualname.endswith(".__init__") for k in self._kids(frame, call))

    def _project_code(self, frame, call: ast.Call) -> bool:
        """A call of the project's own code that was not followed: missing, unparsed, past the
        value flow's limits, a method the class does not show, or a callable held in a local."""
        func = call.func
        if isinstance(func, ast.Attribute) and self._instance(frame, func.value):
            return True
        symbol = resolve_call(self.project, frame.fn, call) if isinstance(func, (ast.Name, ast.Attribute)) else None
        if symbol is not None and symbol.kind == "class":  # its own constructor can keep the dict
            return f"{symbol.qualname}.__init__" in self.project.symbols(symbol.module) \
                or not self._bases_found(symbol)
        if self._in_project(frame, func):
            return True
        if not isinstance(func, (ast.Name, ast.Attribute)) or self._missing(frame, func):
            return True  # also a lambda, a table of functions, what a call returned
        if isinstance(func, ast.Name):
            if self._data(frame, func.id):
                return True
        elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "self":
            return True
        return symbol is not None and symbol.kind in ("function", "method")

    def _instance(self, frame, node) -> bool:
        """`node` is an object of a class the project has: its methods are the project's code."""
        if isinstance(node, ast.Name):
            values = [v for _s, v in self.shape_of(frame.fn.node).bindings.get(node.id, ())]
            if not values:
                got = dynamo_schema.bound(self.project, frame.fn, node)
                values = [] if got is None else [got[0]]
        else:
            values = [node]
        for value in values:
            if isinstance(value, ast.Call) and isinstance(value.func, (ast.Name, ast.Attribute)):
                symbol = resolve_call(self.project, frame.fn, value)
                if symbol is not None and symbol.kind == "class" \
                        and not (self._bases_found(symbol) and self._library_base(symbol)):
                    return True
        return False

    def _library_base(self, symbol) -> bool:
        """A base of the class is a library's: a method the class does not show may be the library's."""
        for base in symbol.node.bases:
            while isinstance(base, ast.Subscript):
                base = base.value
            dotted = self._dotted(base) if isinstance(base, (ast.Name, ast.Attribute)) else ""
            found = self.project.resolve(symbol.module, dotted) if dotted else None
            if found is None and dotted and not hasattr(builtins, dotted):
                return True
        return False

    def _in_project(self, frame, func) -> bool:
        """`func`, or what it is a method of, is imported from a package the project has, and was not
        found there or not followed."""
        root = func
        while isinstance(root, (ast.Attribute, ast.Subscript, ast.Call)):
            root = root.func if isinstance(root, ast.Call) else root.value
        if not isinstance(root, ast.Name):
            return False
        binds = self.shape_of(frame.fn.node).bindings.get(root.id, ())
        if binds:  # an object made by such code
            return any(isinstance(v, ast.Call) and isinstance(v.func, (ast.Name, ast.Attribute))
                       and self._dotted(v.func).partition(".")[0] != root.id and self._in_project(frame, v.func)
                       and not self._found_class(frame, v) for _s, v in binds)
        target = self.project.binding(frame.fn.module, root.id)
        return target is not None and self._projects(target)

    def _found_class(self, frame, call: ast.Call) -> bool:
        symbol = resolve_call(self.project, frame.fn, call)
        return symbol is not None and symbol.kind == "class" and self._bases_found(symbol)

    def _bases_found(self, symbol, seen: tuple = ()) -> bool:
        """Every base of the class is a library's or a class of the project that was read."""
        for base in symbol.node.bases:
            while isinstance(base, ast.Subscript):
                base = base.value
            if not isinstance(base, (ast.Name, ast.Attribute)):
                return False
            dotted = self._dotted(base)
            if not dotted:
                return False
            found = self.project.resolve(symbol.module, dotted)
            if found is not None:
                if found.kind != "class" or found in seen or not self._bases_found(found, (*seen, symbol)):
                    return False
                continue
            first = dotted.partition(".")[0]
            target = self.project.binding(symbol.module, first)
            if target is None and not hasattr(builtins, first) or target is not None and self._projects(target) \
                    or self._missing_relative(symbol.module, first):
                return False
        return True


def _puts(n) -> list:
    """What the node `n` puts into a name or an attribute of it: [(the name at the root, the
    attribute nearest the value or None, the values)]."""
    values: list = []
    targets: list = []
    if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and n.value is not None:
        values = [n.value]
        for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
            targets += [e for e in ast.walk(t) if isinstance(e, (ast.Attribute, ast.Subscript))
                        and isinstance(e.ctx, ast.Store)]
    elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) \
            and n.func.attr not in BOTO_CALLS and n.func.attr not in dynamo_keys._LOGS:
        values = [*n.args, *(k.value for k in n.keywords)]  # a method was given them: it may keep them
        targets = [n.func.value]
    elif isinstance(n, ast.Call) and getattr(n.func, "id", "") == "setattr" and len(n.args) == 3:
        values = n.args[2:]
        targets = [ast.Attribute(value=n.args[0], attr=getattr(n.args[1], "value", None))]
    out: list = []
    for t in targets:
        attr = None
        while isinstance(t, (ast.Attribute, ast.Subscript)):
            if attr is None and isinstance(t, ast.Attribute):
                attr = t.attr
            t = t.value
        if isinstance(t, ast.Name) and values:
            out.append((t.id, attr, values))
    return out


def _tail(func) -> str:
    return func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")


def _passed(frame, name: str) -> list:
    """What the caller of a helper passed for one of its parameters."""
    a = frame.fn.node.args
    pos = [p.arg for p in a.posonlyargs + a.args]
    if frame.fn.kind == "method":
        pos = pos[1:]
    passed = [k.value for k in frame.call.keywords if k.arg == name]
    if name in pos and pos.index(name) < len(frame.call.args):
        passed.append(frame.call.args[pos.index(name)])
    return passed
