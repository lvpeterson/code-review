"""The single-item calls a DynamoDB batch or transaction is made of.

Each Key, Item and ConditionExpression of `batch_get_item`, `batch_write_item`,
`transact_get_items` and `transact_write_items` becomes the `get_item`, `put_item`, `delete_item`
or `update_item` it stands for, so the same code judges it. A part of the request list that cannot
be read is returned as it is.
"""
from __future__ import annotations

import ast

from checks.py import aws_clients, dynamo_keys, dynamo_schema

_REQUEST = {"batch_get_item": "RequestItems", "batch_write_item": "RequestItems",
            "transact_get_items": "TransactItems", "transact_write_items": "TransactItems"}
CALLS = frozenset(_REQUEST)
_WRITE_REQUESTS = {"PutRequest": "put_item", "DeleteRequest": "delete_item"}
_TRANSACT = {"Get": "get_item", "Put": "put_item", "Delete": "delete_item", "Update": "update_item",
             "ConditionCheck": ""}  # a condition check reads and writes nothing
_MAX = 8
_LEFT_OVER = frozenset({"UnprocessedKeys", "UnprocessedItems"})


def _retried(node) -> bool:
    """What the service says it has not done yet of a batch: a part of a request already judged."""
    if isinstance(node, ast.Subscript):
        key = node.slice
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get" \
            and node.args:
        key = node.args[0]
    else:
        return False
    return isinstance(key, ast.Constant) and key.value in _LEFT_OVER


class Requests:
    """`entries`: (single-item call, its Key or Item). `unread`: parts that could not be read."""

    def __init__(self, project, sym, shape, call: ast.Call):
        self.project, self.sym, self.shape, self.call = project, sym, shape, call
        self.entries: list = []
        self.unread: list = []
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
        self.entries.append((single, given["Item" if op == "put_item" else "Key"]))

    # -- reading the request -----------------------------------------------------------

    def _named_pairs(self, node) -> list:
        """(literal name, value) of a dict; an entry under another name is unread."""
        out = []
        for key, value in self._dict(node):
            name = dynamo_schema.literal(self.project, self.sym, key)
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
        if isinstance(up, ast.keyword):
            call = self.shape.parent.get(id(up))
            func = getattr(call, "func", None)
            return not (up.arg is None or dynamo_keys.pure(func)
                        or isinstance(func, ast.Attribute) and func.attr in dynamo_keys.BOTO_CALLS)
        if isinstance(up, ast.Call):
            return up.func is not node and not dynamo_keys.pure(up.func)
        return False

    def _dict(self, node, depth: int = 0) -> list:
        """(key node, value node) of the dict `node`."""
        if _retried(node):
            return []
        if isinstance(node, ast.Dict) and depth < _MAX:
            out = []
            for k, v in zip(node.keys, node.values):
                out += [(k, v)] if k is not None else self._dict(v, depth + 1)
            return out
        if not isinstance(node, ast.Name) or depth >= _MAX:
            self.unread.append(node)
            return []
        binds = self.shape.bindings.get(node.id, ())
        if not binds or any(v is None for _s, v in binds):
            self.unread.append(node)
            return []
        out = []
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
        return out

    def _list(self, node, depth: int = 0) -> list:
        """The element expressions of the list `node`."""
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
            if isinstance(node, ast.Name):
                return self._built(node, depth)
        self.unread.append(node)
        return []

    def _built(self, node: ast.Name, depth: int) -> list:
        """A list held in a name: what it is bound to and what is added to it."""
        binds = self.shape.bindings.get(node.id, ())
        if not binds or any(v is None and not isinstance(s, ast.AugAssign) for s, v in binds):
            self.unread.append(node)
            return []
        out: list = []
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
                elif up.attr not in ("index", "count", "copy", "pop", "remove", "clear", "sort", "reverse"):
                    self.unread.append(node)
            elif isinstance(up, ast.Subscript) and up.value is n and isinstance(up.ctx, ast.Store):
                statement = self.shape.statement(up)
                self.unread.append(getattr(statement, "value", node))
            elif self._given_away(n):
                self.unread.append(node)
        return out
