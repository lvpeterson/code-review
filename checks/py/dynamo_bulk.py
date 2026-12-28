"""The single-item calls a DynamoDB batch or transaction is made of.

Each Key, Item and ConditionExpression of `batch_get_item`, `batch_write_item`,
`transact_get_items` and `transact_write_items` becomes the `get_item`, `put_item`, `delete_item`
or `update_item` it stands for, so the same code judges it. A part of the request list that cannot
be read is returned as it is. A list may come from a caller, so each node is read in the function
that holds it (`home`).
"""
from __future__ import annotations

import ast

from checks.py import aws_clients, dynamo_escape, dynamo_keys, dynamo_schema

_REQUEST = {"batch_get_item": "RequestItems", "batch_write_item": "RequestItems",
            "transact_get_items": "TransactItems", "transact_write_items": "TransactItems"}
CALLS = frozenset(_REQUEST)
_WRITE_REQUESTS = {"PutRequest": "put_item", "DeleteRequest": "delete_item"}
_TRANSACT = {"Get": "get_item", "Put": "put_item", "Delete": "delete_item", "Update": "update_item",
             "ConditionCheck": ""}  # a condition check reads and writes nothing
_MAX = 8
_LEFT_OVER = frozenset({"UnprocessedKeys", "UnprocessedItems"})
_SAME_ENTRIES = frozenset({"list", "tuple", "sorted", "reversed", "iter", "batched", "chunked"})
_READS = frozenset({"index", "count", "copy", "pop", "remove", "clear", "sort", "reverse"})


class Requests:
    """`entries`: (single-item call, its Key or Item). `unread`: parts that could not be read."""

    def __init__(self, writes, frame, shape_of, call: ast.Call):
        self.writes, self.project, self.shape_of = writes, writes.project, shape_of
        self.frame, self.sym, self.shape, self.call = frame, frame.fn, shape_of(frame.fn.node), call
        self.entries: list = []
        self.unread: list = []
        self.built: list = []  # unread parts that are filled in place, under a name or an attribute
        self.home: dict = {}  # id(node) -> (its frame, the call there that leads to this one)
        sym, project = self.sym, self.project
        leaf = call.func.attr
        keyword = _REQUEST[leaf]
        given = next((k.value for k in call.keywords if k.arg == keyword), None)
        if given is None:  # `client.batch_get_item(**params)`
            for k in call.keywords:
                if k.arg is None:
                    given = dict(self._named_pairs(k.value)).get(keyword, given)
        if given is None:
            return
        service = aws_clients.service_of(project, sym, call.func.value)
        self.resource = service == "resource:dynamodb"
        if leaf.startswith("batch"):
            for table, request in self._dict(given):
                if leaf == "batch_get_item":
                    for name, keys in self._named_pairs(request):
                        if name == "Keys":
                            for key in self._list(keys):
                                self._add("get_item", table, {"Key": key})
                else:
                    for entry in self._list(request):
                        for name, body in self._named_pairs(entry):
                            self._wrapped(_WRITE_REQUESTS, name, body, table)
        else:
            for entry in self._list(given):
                for name, body in self._named_pairs(entry):
                    self._wrapped(_TRANSACT, name, body, None)

    def _wrapped(self, ops: dict, name: str, body, table) -> None:
        op = ops.get(name)
        if op is None:
            self.unread.append(body)
        elif op:
            given = dict(self._named_pairs(body))
            table = given.pop("TableName", table)
            if ("Item" if op == "put_item" else "Key") in given:
                self._add(op, table, given)
            else:
                self.unread.append(body)

    def _add(self, op: str, table, given: dict) -> None:
        receiver = self.call.func.value
        keywords = [ast.keyword(arg=k, value=v) for k, v in given.items()]
        if table is not None and self.resource:
            receiver = ast.Call(func=ast.Attribute(value=receiver, attr="Table", ctx=ast.Load()),
                                args=[table], keywords=[])
            ast.fix_missing_locations(ast.copy_location(receiver, self.call))
        elif table is not None:
            keywords.append(ast.keyword(arg="TableName", value=table))
        single = ast.Call(func=ast.Attribute(value=receiver, attr=op, ctx=ast.Load()), args=[], keywords=keywords)
        ast.copy_location(single, self.call)
        ast.copy_location(single.func, self.call.func)
        node = given["Item" if op == "put_item" else "Key"]
        self.entries.append((single, node, *self.home.get(id(node), (self.frame, self.call))))

    # -- reading the request -----------------------------------------------------------

    def _retried(self, node) -> bool:
        """What the service says it has not done yet of a batch: a part of a request already judged."""
        if isinstance(node, ast.Subscript):
            key, base = node.slice, node.value
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get" \
                and node.args:
            key, base = node.args[0], node.func.value
        else:
            return False
        return isinstance(key, ast.Constant) and key.value in _LEFT_OVER and self._answer(base)

    def _answer(self, node) -> bool:
        """`node` is what a batch call returned."""
        if isinstance(node, ast.Name):
            binds = self.shape.bindings.get(node.id, ())
            return bool(binds) and all(v is not None and not isinstance(v, ast.Name) and self._answer(v)
                                       for _s, v in binds)
        if isinstance(node, ast.Await):
            node = node.value
        return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in CALLS

    def _named_pairs(self, node) -> list:
        """(literal name, value) of a dict; an entry under another name is unread."""
        out = []
        for key, value in self._dict(node):
            name = dynamo_schema.literal(self.project, self.home.get(id(value), (self.frame, None))[0].fn, key)
            if name is None:
                self.unread.append(value)
            else:
                out.append((name, value))
        return out

    def _uses(self, name: str) -> list:
        uses = dynamo_keys.index(self.shape)[0]
        return [n for n in uses.get(name, ()) if dynamo_keys.runs_before(self.shape, self.call, n, None)]

    def _given_away(self, node) -> bool:
        """The use `node` hands the list or dict to code that may add to it."""
        up = self.shape.parent.get(id(node))
        keyword = None
        if isinstance(up, ast.keyword):
            keyword, up = up.arg, self.shape.parent.get(id(up))
            if keyword is None:
                return False
        if not isinstance(up, ast.Call) or up.func is node:
            return False
        func = up.func
        if dynamo_keys.pure(func) or isinstance(func, ast.Attribute) and func.attr in dynamo_keys.BOTO_CALLS:
            return False
        kids = self.writes._kids(self.frame, up)
        if not kids:  # a library adds what the client chose only where it is given some
            return self.writes.carries(self.frame, up, node)
        return not all(self._only_read(k, up, node, keyword) for k in kids)

    def _only_read(self, child, call, node, keyword) -> bool:
        """The helper `child` only slices, measures, goes over or sends what it is given."""
        args = child.fn.node.args
        positional = [a.arg for a in args.posonlyargs + args.args]
        if child.fn.kind == "method":
            positional = positional[1:]
        if keyword is None:
            i = next((i for i, a in enumerate(call.args) if a is node), len(positional))
            keyword = positional[i] if i < len(positional) else None
        shape = self.shape_of(child.fn.node)
        if keyword is None or keyword in shape.bindings:
            return False
        for n in dynamo_keys.index(shape)[0].get(keyword, ()):
            up = shape.parent.get(id(n))
            if isinstance(up, ast.Subscript) and up.value is n and isinstance(up.ctx, ast.Load) \
                    and isinstance(up.slice, ast.Slice):
                continue
            if isinstance(up, (ast.For, ast.AsyncFor, ast.comprehension, ast.Dict, ast.Compare, ast.UnaryOp,
                               ast.If, ast.While)):
                continue
            if isinstance(up, ast.Call) and dynamo_keys.pure(up.func):
                continue
            if isinstance(up, ast.keyword) and getattr(shape.parent.get(id(up)).func, "attr", "") \
                    in dynamo_keys.BOTO_CALLS:
                continue
            return False
        return True

    def _passed_in(self, name: str) -> list:
        """(caller's frame, the call there, argument) for a parameter that is not rebound here."""
        frame, fn = self.frame, self.frame.fn.node
        args = getattr(fn, "args", None)
        if args is None or frame.call is None or frame.caller is None or name in self.shape.bindings \
                or name not in {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}:
            return []
        return [(frame.caller, frame.call, v) for v in dynamo_escape._passed(frame, name)]

    def _there(self, frame, call, node, read, depth: int) -> list:
        """`read(node)` in another function; what it returns is at home there."""
        kept = self.frame, self.sym, self.shape, self.call
        self.frame, self.sym, self.shape, self.call = frame, frame.fn, self.shape_of(frame.fn.node), call
        try:
            out = read(node, depth + 1)
            for row in out:
                for n in row if isinstance(row, tuple) else (row,):
                    self.home.setdefault(id(n), (frame, call))
        finally:
            self.frame, self.sym, self.shape, self.call = kept
        return out

    def _named_part(self, node: ast.Name, before: int) -> None:
        """A name with a part that was not read: filled in place, or merely bound to it."""
        if len(self.unread) == before:
            return
        for n in self._uses(node.id):
            up = self.shape.parent.get(id(n))
            if isinstance(up, ast.Attribute) and up.value is n and up.attr not in dynamo_keys.DICT_READS | _READS \
                    or isinstance(up, ast.Subscript) and up.value is n \
                    and (not isinstance(up.ctx, ast.Load)
                         or isinstance(self.shape.parent.get(id(up)), (ast.Attribute, ast.Subscript))) \
                    or self._given_away(n):
                self.built.append(node)
                return

    def _dict(self, node, depth: int = 0) -> list:
        """(key node, value node) of the dict `node`."""
        if self._retried(node):
            return []
        if isinstance(node, ast.Dict) and depth < _MAX:
            out = []
            for k, v in zip(node.keys, node.values):
                out += [(k, v)] if k is not None else self._dict(v, depth + 1)
            return out
        if not isinstance(node, ast.Name) or depth >= _MAX:
            self._unreadable(node)
            return []
        passed = self._passed_in(node.id)
        binds = self.shape.bindings.get(node.id, ())
        if not passed and (not binds or any(v is None for _s, v in binds)):
            self._unreadable(node)
            return []
        before = len(self.unread)
        out = []
        for frame, call, value in passed:
            out += self._there(frame, call, value, self._dict, depth)
        for _statement, value in binds:
            out += self._dict(value, depth + 1)
        for n in self._uses(node.id):
            up = self.shape.parent.get(id(n))
            if isinstance(up, ast.Subscript) and up.value is n:
                statement = self.shape.statement(up)
                if isinstance(up.ctx, ast.Store) and isinstance(statement, ast.Assign):
                    out.append((up.slice, statement.value))
                elif not isinstance(up.ctx, ast.Load) \
                        or isinstance(self.shape.parent.get(id(up)), (ast.Attribute, ast.Subscript)):
                    self.unread.append(node)
            elif isinstance(up, ast.Attribute) and up.value is n and up.attr not in dynamo_keys.DICT_READS \
                    or self._given_away(n):
                self.unread.append(node)
        self._named_part(node, before)
        return out

    def _unreadable(self, node) -> None:
        self.unread.append(node)
        if isinstance(node, ast.Attribute):
            self.built.append(node)

    def _list(self, node, depth: int = 0) -> list:
        """The element expressions of the list `node`. A slice or a sorted copy has its list's."""
        if depth < _MAX:
            if isinstance(node, (ast.List, ast.Tuple)):
                out = []
                for e in node.elts:
                    out += self._list(e.value, depth + 1) if isinstance(e, ast.Starred) else [e]
                return out
            if isinstance(node, (ast.ListComp, ast.GeneratorExp)):
                return [node.elt]
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                return self._list(node.left, depth + 1) + self._list(node.right, depth + 1)
            if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
                return self._list(node.value, depth + 1)
            if isinstance(node, ast.Call) and node.args and not self.writes._kids(self.frame, node) \
                    and getattr(node.func, "id", getattr(node.func, "attr", "")) in _SAME_ENTRIES:
                return self._list(node.args[0], depth + 1)
            if isinstance(node, ast.Name):
                return self._built(node, depth)
        self._unreadable(node)
        return []

    def _looped(self, node: ast.Name, iterable, depth: int) -> list:
        """The list a loop variable is: a part of what the loop goes over."""
        kids = self.writes._kids(self.frame, iterable) if isinstance(iterable, ast.Call) else []
        out: list = []
        for child in kids:
            shape = self.shape_of(child.fn.node)
            yields = [n.value for n in ast.walk(child.fn.node)
                      if isinstance(n, ast.Yield) and n.value is not None and shape.own(n)]
            if not yields:
                self.unread.append(node)
            for value in yields:
                out += self._there(child, iterable, value, self._list, depth)
        if not kids:
            for part in self._list(iterable, depth + 1):
                out += self._list(part, depth + 1)
        return out

    def _built(self, node: ast.Name, depth: int) -> list:
        """A list held in a name: what it is bound to and what is added to it."""
        binds = self.shape.bindings.get(node.id, ())
        passed = self._passed_in(node.id)
        iterables = [] if binds or passed else self.writes._iterated(self.shape, node.id)
        if not (binds or passed or iterables) \
                or any(v is None and not isinstance(s, ast.AugAssign) for s, v in binds):
            self._unreadable(node)
            return []
        before = len(self.unread)
        out: list = []
        for frame, call, value in passed:
            out += self._there(frame, call, value, self._list, depth)
        for iterable in iterables:
            out += self._looped(node, iterable, depth)
        for statement, value in binds:
            out += self._list(statement.value if isinstance(statement, ast.AugAssign) else value, depth + 1)
        for n in self._uses(node.id):
            up = self.shape.parent.get(id(n))
            if isinstance(up, ast.Attribute) and up.value is n:
                call = self.shape.parent.get(id(up))
                args = call.args if isinstance(call, ast.Call) and call.func is up else []
                if up.attr == "append" and len(args) == 1:
                    out.append(args[0])
                elif up.attr == "insert" and len(args) == 2:
                    out.append(args[1])
                elif up.attr == "extend" and len(args) == 1:
                    out += self._list(args[0], depth + 1)
                elif up.attr not in _READS:
                    self.unread.append(node)
            elif isinstance(up, ast.Subscript) and up.value is n and isinstance(up.ctx, ast.Store):
                statement = self.shape.statement(up)
                self.unread.append(getattr(statement, "value", node))
            elif self._given_away(n):
                self.unread.append(node)
        self._named_part(node, before)
        return out
