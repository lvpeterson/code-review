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
        self.listed: set = set()  # (id(frame), name) of the request's names whose stores were read
        self.given, self.depth = None, 4 if call.func.attr == "batch_write_item" else 3
        self.appends: list = []  # (path of names into the request, entry appended there)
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
        self.given = given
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
        for path, entry in self.appends:  # `request["orders"]["Keys"].append(key)`
            if leaf == "batch_get_item" and len(path) == 2 and path[1] == "Keys":
                self._add("get_item", ast.Constant(value=path[0]), {"Key": entry})
            elif leaf == "batch_write_item" and len(path) == 1:
                for name, body in self._named_pairs(entry):
                    self._wrapped(_WRITE_REQUESTS, name, body, ast.Constant(value=path[0]))
            else:
                self.unread.append(entry)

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
        kept = "Item" if op == "put_item" else "Key"
        elements = self._elements(given[kept])
        if elements is not None:
            for element in elements:
                self._add(op, table, {**given, kept: element})
            return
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

    def _elements(self, node):
        """What the comprehension variable `node` stands for: the elements of its list; None when
        it is not one."""
        if not isinstance(node, ast.Name):
            return None
        frame, call = self.home.get(id(node), (self.frame, self.call))
        args = getattr(frame.fn.node, "args", None)
        if args is not None and frame.caller is not None and frame is not self.frame \
                and node.id not in self.shape_of(frame.fn.node).bindings \
                and node.id in {x.arg for x in args.posonlyargs + args.args + args.kwonlyargs}:
            passed = dynamo_escape._passed(frame, node.id)  # a helper's parameter: what it was given
            if len(passed) != 1 or not isinstance(passed[0], ast.Name):
                return None
            self.home.setdefault(id(passed[0]), (frame.caller, frame.call))
            return self._elements(passed[0])
        parent = self.shape_of(frame.fn.node).parent
        up = parent.get(id(node))
        while up is not None:
            for over in getattr(up, "generators", ()):
                if isinstance(over.target, ast.Name) and over.target.id == node.id:
                    if frame is self.frame:
                        return self._list(over.iter)
                    return self._there(frame, call, over.iter, self._list, 0)
            up = parent.get(id(up))
        return None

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
        before = len(self.unread)
        try:
            out = read(node, depth + 1)
            for n in self.unread[before:]:  # what was not read there is judged there
                self.home.setdefault(id(n), (frame, call))
            for row in out:
                for n in row if isinstance(row, tuple) else (row,):
                    for part in ast.walk(n) if n is not None else ():
                        self.home.setdefault(id(part), (frame, call))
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
                         or isinstance(self.shape.parent.get(id(up)), (ast.Attribute, ast.Subscript))):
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
        if isinstance(node, ast.Call) and depth < _MAX:
            got = self._returned(node, depth)
            if got is not None:
                return got
        if not isinstance(node, ast.Name) or depth >= _MAX:
            self._unreadable(node)
            return []
        passed = self._passed_in(node.id)
        binds = self.shape.bindings.get(node.id, ())
        if not passed and (not binds or any(v is None for _s, v in binds)):
            self._unreadable(node)
            return []
        before = len(self.unread)
        self.listed.add((id(self.frame), node.id))
        out = []
        for frame, call, value in passed:
            out += self._there(frame, call, value, self._dict, depth)
        for _statement, value in binds:
            out += self._dict(value, depth + 1)
        for n in self._uses(node.id):
            up = self.shape.parent.get(id(n))
            if isinstance(up, ast.Subscript) and up.value is n:
                if node is self.given and self._appended(up):
                    continue
                statement = self.shape.statement(up)
                if isinstance(up.ctx, ast.Store) and isinstance(statement, ast.Assign):
                    out.append((up.slice, statement.value))
                elif not isinstance(up.ctx, ast.Load) \
                        or isinstance(self.shape.parent.get(id(up)), (ast.Attribute, ast.Subscript)):
                    self.unread.append(node)
            elif isinstance(up, ast.Attribute) and up.value is n and up.attr not in dynamo_keys.DICT_READS:
                self.unread.append(node)
        self._named_part(node, before)
        return out

    def _returned(self, call: ast.Call, depth: int):
        """The pairs of the dict a helper with one `return` hands back."""
        returns = []
        for child in self.writes._kids(self.frame, call):
            shape = self.shape_of(child.fn.node)
            values = [n.value for n in ast.walk(child.fn.node)
                      if isinstance(n, (ast.Return, ast.Yield, ast.YieldFrom)) and shape.own(n)]
            if len(values) != 1 or values[0] is None:
                return None
            returns.append((child, values[0]))
        if not returns:
            return None
        out: list = []
        for child, value in returns:
            out += self._there(child, value, value, self._dict, depth)
        return out

    def _appended(self, up: ast.Subscript) -> bool:
        """`request[a][b].append(x)`: note the entry and where it goes."""
        path: list = []
        while isinstance(up, ast.Subscript) and isinstance(up.ctx, ast.Load):
            name = dynamo_schema.literal(self.project, self.sym, up.slice)
            if name is None:
                return False
            path.append(name)
            node, up = up, self.shape.parent.get(id(up))
        call = self.shape.parent.get(id(up))
        if not (path and isinstance(up, ast.Attribute) and up.value is node and up.attr == "append"
                and isinstance(call, ast.Call) and call.func is up and len(call.args) == 1):
            return False
        self.appends.append((tuple(path), call.args[0]))
        return True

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
            if isinstance(node, ast.Attribute) and getattr(node.value, "id", "") == "self":
                return self._collected(node, depth)
        self._unreadable(node)
        return []

    def _collected(self, node: ast.Attribute, depth: int) -> list:
        """A list kept on the object, a unit of work: what the methods of the flow start it with and
        append to it. Anything else done with it, or a flow that shows none of that, is unread."""
        out: list = []
        done: set = set()
        other = False
        for frame in [self.frame, *self.writes.run.flow.frames]:
            fn = frame.fn.node
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or id(fn) in done:
                continue
            done.add(id(fn))
            shape = self.shape_of(fn)
            for n in ast.walk(fn):
                if not (isinstance(n, ast.Attribute) and n.attr == node.attr) or n is node:
                    continue
                up = shape.parent.get(id(n))
                if isinstance(n.ctx, ast.Store) and isinstance(up, ast.Assign):
                    out += self._there(frame, up, up.value, self._list, depth)
                    continue
                call = shape.parent.get(id(up))
                if isinstance(up, ast.Attribute) and isinstance(call, ast.Call) and call.func is up \
                        and up.attr in ("append", "extend") and len(call.args) == 1:
                    if up.attr == "extend":
                        out += self._there(frame, call, call.args[0], self._list, depth)
                    else:
                        out.append(call.args[0])
                        for part in ast.walk(call.args[0]):
                            self.home.setdefault(id(part), (frame, call))
                elif not (isinstance(up, ast.keyword) or isinstance(up, ast.Call) and dynamo_keys.pure(up.func)):
                    other = True
        if other or not out:
            self._unreadable(node)
        return out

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
        self.listed.add((id(self.frame), node.id))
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
        self._named_part(node, before)
        return out
