"""What a DynamoDB key, item or condition holds when the call runs, as far as one function proves it.

A name in a key or item is proven only when nothing read here can put something else under it: no
later `**x`, `update`, computed key, tuple, annotated, augmented or loop-target write, no second
name for the dict and no call that is given it. Everything else is unproven, and the caller reports.
"""
from __future__ import annotations

import ast
import re
from typing import Optional

from checks.py import dynamo_schema, dynamo_user

_MAX_SPREAD = 6
DICT_READS = frozenset({"get", "keys", "values", "items", "copy"})
# Calls that read a dict they are given and keep no way to change it.
_PURE = frozenset({"dict", "len", "str", "repr", "print", "isinstance", "bool", "sorted", "list", "set", "any",
                   "all", "tuple", "frozenset", "type", "iter", "enumerate", "json.dumps", "json.dump", "copy.copy",
                   "copy.deepcopy"})
_LOGS = frozenset({"debug", "info", "warning", "warn", "error", "exception", "critical", "log"})
_CALL_KEYWORDS = frozenset({"Item", "Key", "ExpressionAttributeValues", "ExpressionAttributeNames",
                            "RequestItems", "TransactItems"})
BOTO_CALLS = frozenset({"get_item", "put_item", "delete_item", "update_item", "query", "batch_get_item",
                        "batch_write_item", "transact_get_items", "transact_write_items"})
_NAMESPACE = frozenset({"locals", "vars", "eval", "exec"})  # reach any local without naming it
_LOOPS = (ast.For, ast.AsyncFor, ast.While, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_NESTED = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


class Doc:
    def __init__(self, closed: bool = True):
        self.values: dict = {}      # name -> {id(node): node}, everything that may be under it
        self.unsure: set = set()    # names something unread may have written
        self.closed = closed        # no name other than those in `values` can be there
        self.every: dict = {}       # id(node) -> node, every value ever seen going in
        self.opaque: dict = {}      # id(node) -> node, the parts that could not be laid out

    def put(self, name: str, node) -> None:
        self.values[name] = {id(node): node}
        self.unsure.discard(name)
        self.every[id(node)] = node

    def may(self, name: str, node) -> None:
        if name not in self.values:
            self.unsure.add(name)
        self.values.setdefault(name, {})[id(node)] = node
        self.every[id(node)] = node

    def spoil(self, name: str, node) -> None:
        self.may(name, node)
        self.unsure.add(name)

    def unknown(self, *nodes) -> None:
        self.unsure |= set(self.values)
        self.closed = False
        for n in nodes:
            self.opaque[id(n)] = self.every[id(n)] = n

    def merge(self, inner: "Doc") -> None:
        if not inner.closed:
            self.unsure |= set(self.values) - set(inner.values)
            self.closed = False
        for name, nodes in inner.values.items():
            if name not in inner.unsure:
                self.values[name] = dict(nodes)
                self.unsure.discard(name)
            else:
                self.values.setdefault(name, {}).update(nodes)
                self.unsure.add(name)
        self.every.update(inner.every)
        self.opaque.update(inner.opaque)


def pure(func) -> bool:
    """A call of `func` reads the dict it is given and cannot change it."""
    if isinstance(func, ast.Attribute) and func.attr in _LOGS:
        return True
    name = ""
    if isinstance(func, ast.Name):
        name = func.id
    elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        name = f"{func.value.id}.{func.attr}"
    return name in _PURE


_UNKNOWN = (None, frozenset())  # (the names, else the names it is not)
_LEAVES = (ast.Continue, ast.Break, ast.Return, ast.Raise)


def key_names(project, sym, shape, key) -> tuple:
    """(names, excluded) of what the key expression `key` can be: a literal, or a loop or
    comprehension variable taken from a constant collection of strings or tested against one.
    `names` None: any name but `excluded`."""
    said = dynamo_schema.literal(project, sym, key)
    if said is not None:
        return (said,), frozenset()
    if not isinstance(key, ast.Name) or key.id in shape.bindings:
        return _UNKNOWN
    only, never, node = [], set(), key

    def narrow(test, holds: bool) -> None:
        got = _bounded(project, sym, shape, test, key.id, holds)
        if got[0] is not None:
            only.append(got[0])
        never.update(got[1])

    while node is not shape.fn:
        up = shape.parent.get(id(node))
        if up is None:
            return _UNKNOWN
        if isinstance(up, ast.If) and node is not up.test:
            narrow(up.test, node in up.body)
        for block in (getattr(up, "body", None), getattr(up, "orelse", None)):
            if isinstance(block, list) and node in block:
                for st in block[:block.index(node)]:
                    if isinstance(st, ast.If) and not st.orelse and isinstance(st.body[-1], _LEAVES):
                        narrow(st.test, False)
        loops = [up] if isinstance(up, (ast.For, ast.AsyncFor)) else getattr(up, "generators", [])
        for loop in loops:
            if not any(isinstance(n, ast.Name) and n.id == key.id for n in ast.walk(loop.target)):
                continue
            if isinstance(loop.target, ast.Name):
                every = _strings(project, sym, shape, loop.iter)
                if every is not None:
                    only.append(every)
            for test in getattr(loop, "ifs", ()):
                narrow(test, True)
            if only:
                return tuple(sorted(frozenset.intersection(*only) - never)), frozenset()
            return None, frozenset(never)
        node = up
    return _UNKNOWN


def _bounded(project, sym, shape, test, name: str, holds: bool) -> tuple:
    """(the names `name` can be, the names it cannot) where `test` is `holds`."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _bounded(project, sym, shape, test.operand, name, not holds)
    if isinstance(test, ast.BoolOp):
        parts = [_bounded(project, sym, shape, v, name, holds) for v in test.values]
        if isinstance(test.op, ast.And) == holds:  # every part is as `holds` says
            only = [p[0] for p in parts if p[0] is not None]
            return (frozenset.intersection(*only) if only else None), frozenset().union(*(p[1] for p in parts))
        if all(p[0] is not None for p in parts):
            return frozenset().union(*(p[0] for p in parts)), frozenset()
        return _UNKNOWN
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.left, ast.Name)
            and test.left.id == name):
        return _UNKNOWN
    op, other = test.ops[0], test.comparators[0]
    if isinstance(op, (ast.Eq, ast.NotEq)):
        said = dynamo_schema.literal(project, sym, other)
        every = None if said is None else frozenset({said})
    elif isinstance(op, (ast.In, ast.NotIn)):
        every = _strings(project, sym, shape, other)
    else:
        return _UNKNOWN
    if every is None:
        return _UNKNOWN
    if isinstance(op, (ast.Eq, ast.In)) == holds:
        return every, frozenset()
    return None, every


def _strings(project, sym, shape, node, depth: int = 0) -> Optional[frozenset]:
    """The strings of a constant collection, None when `node` is not one."""
    if depth > 3:
        return None
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and len(node.args) == 1 \
            and node.func.id in ("frozenset", "set", "tuple", "list", "sorted"):
        return _strings(project, sym, shape, node.args[0], depth + 1)
    if isinstance(node, ast.Name):
        binds = shape.bindings.get(node.id, ())
        if binds:
            uses = index(shape)[0].get(node.id, ())
            if len(binds) != 1 or binds[0][1] is None or any(
                    isinstance(shape.parent.get(id(n)), ast.Attribute) for n in uses):
                return None
            return _strings(project, sym, shape, binds[0][1], depth + 1)
        symbol = project.symbols(sym.module).get(node.id)
        value = getattr(symbol.node, "value", None) if symbol is not None and symbol.kind == "assign" else None
        return None if value is None else _strings(project, sym, shape, value, depth + 1)
    if isinstance(node, (ast.Tuple, ast.List, ast.Set, ast.Dict)):
        items = node.keys if isinstance(node, ast.Dict) else node.elts
        if all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in items):
            return frozenset(e.value for e in items)
    return None


def taken(project, sym, shape, node) -> tuple:
    """(names, excluded), as `key_names`, of the entries that taking `node` into a dict puts there:
    a dict comprehension with a narrowed key, or the dump of a pydantic model with fixed fields."""
    if isinstance(node, ast.DictComp):
        return key_names(project, sym, shape, node.key)
    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr in ("model_dump", "dict") and not node.args
            and not any(k.arg in (None, "by_alias") for k in node.keywords)):
        return _UNKNOWN
    made = node.func.value
    if isinstance(made, ast.Name):
        binds = shape.bindings.get(made.id, ())
        made = binds[0][1] if len(binds) == 1 else None
    if not (isinstance(made, ast.Call) and isinstance(made.func, ast.Name)):
        return _UNKNOWN
    fields = _fields(project, project.resolve(sym.module, made.func.id))
    return (fields, frozenset()) if fields is not None else _UNKNOWN


def _fields(project, symbol) -> Optional[tuple]:
    """The fields of a pydantic model that takes no others and renames none."""
    if symbol is None or symbol.kind != "class" or [
            project.qualify(symbol.module, getattr(b, "id", getattr(b, "attr", ""))) for b in symbol.node.bases
    ] != ["pydantic.BaseModel"] or symbol.node.keywords:
        return None
    names = []
    for st in symbol.node.body:
        if any(isinstance(n, ast.Constant) and n.value == "allow" or isinstance(n, ast.keyword)
               and n.arg in ("extra", "alias", "serialization_alias", "alias_generator") for n in ast.walk(st)):
            return None
        if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
            names.append(st.target.id)
    return tuple(n for n in names if n != "model_config")


def index(shape) -> tuple:
    """(name -> its uses, ids of the uses inside a nested def or lambda, names that something other
    than a plain assignment binds), once per function."""
    got = shape.__dict__.get("_dict_uses")
    if got is None:
        uses: dict = {}
        nested: set = set()
        args = getattr(shape.fn, "args", None)
        rebound = {a.arg for a in ast.walk(args) if isinstance(a, ast.arg)} if args else set()
        plain = {id(t) for rows in shape.bindings.values() for st, _v in rows
                 for t in (st.targets if isinstance(st, ast.Assign) and len(st.targets) == 1
                           else [getattr(st, "target", None)])}
        for n in ast.walk(shape.fn):
            if isinstance(n, _NESTED) and n is not shape.fn:
                nested |= {id(x) for x in ast.walk(n) if isinstance(x, ast.Name)}
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                uses.setdefault(n.id, []).append(n)
            elif isinstance(n, ast.Name) and id(n) not in plain:
                rebound.add(n.id)  # a loop or `with` target, one of several targets, `del`
            elif isinstance(n, (ast.Import, ast.ImportFrom)):
                rebound |= {(a.asname or a.name).partition(".")[0] for a in n.names}
            elif isinstance(n, ast.ExceptHandler) and n.name:
                rebound.add(n.name)
            if isinstance(n, (ast.Global, ast.Nonlocal)):
                for name in n.names:
                    rebound.add(name)
        for rows in uses.values():
            rows.sort(key=lambda x: (x.lineno, x.col_offset))
        got = shape.__dict__["_dict_uses"] = (uses, nested, rebound)
    return got


def _loops(shape, node) -> list:
    out = []
    while node is not None and node is not shape.fn:
        node = shape.parent.get(id(node))
        if isinstance(node, _LOOPS):
            out.append(node)
    return out


def runs_before(shape, call, use, bound) -> bool:
    """`use` may run before `call`: written before it, or in a loop around the call that does not
    make the dict afresh."""
    if (use.lineno, use.col_offset) <= (call.end_lineno, call.end_col_offset):
        return True
    theirs = {id(x) for x in _loops(shape, use)}
    made = {id(x) for x in _loops(shape, bound)} if bound is not None else set()
    return any(id(loop) in theirs and id(loop) not in made for loop in _loops(shape, call))


class Reader:
    """Reads the dicts of one call, `call`, in one function. `other(use)` says what handing a dict
    over at `use` can write into it; without it, everything."""

    def __init__(self, project, sym, shape, call: ast.Call, other=None):
        self.project, self.sym, self.shape, self.call, self.other = project, sym, shape, call, other
        self._memo: dict = {}
        self._names: dict = {}

    def name(self, node) -> Optional[str]:
        return dynamo_schema.literal(self.project, self.sym, node)

    def doc(self, node, depth: int = 0) -> Optional[Doc]:
        """The dict `node` is when the call runs; None when it is not one that can be read."""
        if isinstance(node, ast.NamedExpr):
            node = node.value
        if id(node) in self._memo:
            return self._memo[id(node)]
        self._memo[id(node)] = None  # a dict spread into itself
        got = None
        if depth <= _MAX_SPREAD:
            if isinstance(node, ast.Dict):
                got = self._display(list(zip(node.keys, node.values)), depth)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "dict" \
                    and len(node.args) <= 1 and self.project.binding(self.sym.module, "dict") is None:
                got = self._display([(None, a) for a in node.args] + [
                    (None if k.arg is None else ast.Constant(value=k.arg), k.value) for k in node.keywords], depth)
            elif isinstance(node, ast.Name):
                if node.id not in self._names:
                    self._names[node.id] = None  # a dict spread into itself
                    self._names[node.id] = self._named(node.id, depth)
                got = self._names[node.id]
        self._memo[id(node)] = got
        return got

    def _display(self, entries: list, depth: int) -> Doc:
        out = Doc()
        for k, v in entries:
            if k is None:
                inner = self.doc(v, depth + 1)
                if inner is None:
                    out.unknown(v)
                else:
                    out.merge(inner)
                continue
            name = self.name(k)
            if name is None:
                out.unknown(v)
            else:
                out.put(name, v)
        return out

    # -- a dict held in a name ---------------------------------------------------------

    def _changed(self, name: str) -> bool:
        uses = index(self.shape)[0]
        for n in uses.get(name, ()):
            up = self.shape.parent.get(id(n))
            if isinstance(up, ast.Subscript) and up.value is n and not isinstance(up.ctx, ast.Load) \
                    or isinstance(up, ast.Attribute) and up.value is n and up.attr not in DICT_READS:
                return True
        return False

    def _named(self, name: str, depth: int) -> Optional[Doc]:
        uses, nested, rebound = index(self.shape)
        binds = self.shape.bindings.get(name, ())
        if len(binds) != 1 or binds[0][1] is None or name in rebound or _NAMESPACE & uses.keys():
            return None
        statement, value = binds[0]
        if isinstance(statement, ast.AugAssign):
            return None
        out = Doc()
        base = self.doc(value, depth + 1) if isinstance(value, (ast.Dict, ast.Call)) else None
        if base is None:
            out.unknown(value)
        else:
            out.merge(base)
        escaped = isinstance(value, ast.Name) and self._changed(value.id)  # two names for one dict
        for n in uses.get(name, ()):
            if id(n) not in nested and not runs_before(self.shape, self.call, n, statement):
                continue
            if id(n) not in nested and self._use(out, n):
                continue
            if self.other is None:
                escaped = True
                continue
            for write in self.other(n):
                if write.name is None:
                    out.unknown(value)
                else:
                    out.spoil(write.name, value)
        if escaped:
            out.unknown(value)
        return out

    def _use(self, out: Doc, n: ast.Name) -> bool:
        """Apply one use of the dict's name; False when it may hand the dict to other code."""
        parent = self.shape.parent
        up = parent.get(id(n))
        if isinstance(up, ast.Subscript) and up.value is n:
            if not isinstance(up.ctx, ast.Load):
                self._write(out, up)
                return True
            return self.other is None  # what is done below the name is for the reader of every use
        if isinstance(up, ast.Attribute) and up.value is n:
            call = parent.get(id(up))
            if not (isinstance(call, ast.Call) and call.func is up) \
                    or self.other is not None and up.attr in ("get", "values", "items"):
                return False
            if up.attr not in DICT_READS:
                out.unknown(*call.args, *(k.value for k in call.keywords))
            return True
        if isinstance(up, ast.keyword):
            call = parent.get(id(up))
            func = getattr(call, "func", None)
            boto = isinstance(func, ast.Attribute) and func.attr in BOTO_CALLS and up.arg in _CALL_KEYWORDS
            holds = isinstance(func, ast.Name) and func.id == "dict"  # `dict(Key=d)`
            return up.arg is None or boto or pure(func) and not holds
        if isinstance(up, ast.Dict):
            return any(k is None and v is n for k, v in zip(up.keys, up.values))
        if isinstance(up, ast.Call):
            return pure(up.func)
        if isinstance(up, (ast.For, ast.AsyncFor, ast.comprehension)):
            return up.iter is n
        return isinstance(up, (ast.Compare, ast.FormattedValue, ast.Return, ast.UnaryOp, ast.If, ast.While,
                               ast.Assert, ast.Expr))

    def _write(self, out: Doc, target: ast.Subscript) -> None:
        """`d[k] = v` and every other statement that stores into or deletes from the dict."""
        name = self.name(target.slice)
        statement = self.shape.statement(target)
        value = getattr(statement, "value", None) or getattr(statement, "iter", None) or target
        plain = isinstance(statement, ast.Assign) and target in statement.targets
        if name is None:
            names, never = key_names(self.project, self.sym, self.shape, target.slice)
            if names is None:
                kept = {n for n in never if n in out.values and n not in out.unsure}
                out.unknown(value)
                out.unsure -= kept
            for n in names or ():
                out.spoil(n, value)
        elif not plain:
            out.spoil(name, value)
        elif id(self.call) in {id(x) for st in self.shape.following(statement) for x in ast.walk(st)}:
            out.put(name, value)
        else:
            out.may(name, value)


# -- conditions --------------------------------------------------------------------------

_COLUMN = r"([#\w.]+)"
_ATOM = re.compile(rf"""[(\s]*(?:
      begins_with\s*\(\s*{_COLUMN}\s*,\s*(:\w+)\s*\)
    | {_COLUMN}\s+between\s+(:\w+)\s+and\s+(:\w+)
    | {_COLUMN}\s*(<>|<=|>=|=|<|>)\s*(:\w+)
    | (:\w+)\s*=\s*{_COLUMN}
    )[)\s]*""", re.IGNORECASE | re.VERBOSE)
_AND = re.compile(r"and\b", re.IGNORECASE)


def atoms(text: str) -> Optional[list]:
    """(column, placeholder, "eq" | "range" | "other") of a condition that is AND-ed comparisons
    and nothing else; None for any other text."""
    out: list = []
    pos = 0
    while True:
        m = _ATOM.match(text, pos)
        if m is None:
            return None
        prefix, value, between, low, high, column, op, right, left, other = m.groups()
        if prefix:
            out.append((prefix, value, "range"))
        elif between:
            out += [(between, low, "range"), (between, high, "range")]
        elif column:
            out.append((column, right, "eq" if op == "=" else "other" if op == "<>" else "range"))
        else:
            out.append((other, left, "eq"))
        pos = m.end()
        if pos >= len(text):
            return out
        joined = _AND.match(text, pos)
        if joined is None:
            return None
        pos = joined.end()


# -- what pins ---------------------------------------------------------------------------


class Part:
    def __init__(self, name: str, user: bool, client: bool, proven: bool, op: str = "eq",
                 claims: frozenset = frozenset(), prefixed: bool = False):
        self.name, self.user, self.client, self.proven, self.op = name, user, client, proven, op
        self.claims = claims  # the claims the user's value is read from, where that is known
        self.prefixed = prefixed  # the value starts `USER#`: a person's, whatever the column is called


def foreign(parts: list, loose: bool = False) -> bool:
    """The user is here only as a claim many users share, and the client chooses which person's row:
    in a column or value that names one, or (`loose`) in names that are not read."""
    users = [p for p in parts if p.user and p.op == "eq"]
    return bool(users) and all(dynamo_user.shared(p.claims) or dynamo_user.tenant_column(p.name) for p in users) \
        and (loose or any(p.client and (p.prefixed or dynamo_user.person(p.name)) for p in parts))


def pins(parts: list, open_: bool, schema, owner_names: frozenset, loose: bool = False) -> Optional[str]:
    """Why the key reaches only the caller's own items: "proven" by the key's shape or the declared
    keys, "column" by a column that says it holds the owner, or None. `open_` says that names not in
    `parts` may be there."""
    users = [p for p in parts if p.user and p.op == "eq"]
    if not users or foreign(parts, loose):
        return None
    if schema:
        partition, sort = schema
        if any(p.name == partition for p in users):
            return "proven"
        head = [p for p in parts if p.name == partition]
        if head and not open_ and all(p.proven and not p.client for p in head) and any(p.name == sort for p in users):
            return "proven"
        return None
    if any(p.name.lower() == "pk" for p in users):
        return "proven"
    if not open_:
        clients = [p for p in parts if p.client]
        if len(users) == len(parts) or not clients:
            return "proven"
        if any(p.name.lower() == "id" for p in users) and all(p.name.lower() == "sk" for p in clients):
            return "proven"
        # A query takes anything but equality on the sort key only, so the user's is the partition.
        if all(p.op == "range" and p.name.lower() != "pk" for p in clients):
            return "proven"
    if any(p.name.replace("_", "").lower() in owner_names or dynamo_user.claimed(p.name, p.claims)
           for p in users):
        return "column"
    return None
