"""Whose id a value of the user's is, for a DynamoDB key in a Lambda handler.

The claim a value is read from says whether it names one user or a tenant that many users share,
and whether it may stand in a column such as `email`. A token the handler verifies itself with
`jwt.decode`, a key and algorithms is the user too.
"""
from __future__ import annotations

import ast

from checks.py import auth as pyauth
from checks.py import dynamo_schema

_FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)
_TENANT = frozenset({"tenant", "tenants", "account", "accounts", "org", "orgs", "organization", "organisation",
                     "company", "workspace", "team", "teams", "group", "groups"})
# The claims (as `column` spells them) that name one user. Every other claim is many users'.
_OWN_IDS = frozenset({"sub", "username", "email", "emailaddress", "uid", "userid", "user", "oid", "id", "upn",
                      "usersub", "cognitosub", "preferredusername", "principalid", "cognitoidentityid", "userarn"})
# Words that make a column one that says which person a row is for.
_PERSON_WORDS = frozenset({"owner", "user", "username", "employee", "patient", "student", "driver", "author",
                           "profile", "assignee", "member", "customer", "person", "recipient", "creator", "sub",
                           "uid", "email", "staff", "teacher", "doctor", "worker"})
# Columns that name the owner only when the value is the matching claim.
_CLAIMED = {"username": frozenset({"username"}), "email": frozenset({"email"}), "uid": frozenset({"uid", "sub"}),
            "usersub": frozenset({"usersub", "sub"}), "cognitosub": frozenset({"cognitosub", "sub"})}
# Columns that say which person of a tenant a row is for.
PERSON_COLUMNS = frozenset(_CLAIMED) | {"owner", "ownerid", "user", "userid", "createdby", "customerid",
                                        "memberid", "sub"}
_DECODE = frozenset({"jwt.decode", "jose.jwt.decode", "authlib.jose.jwt.decode"})
_SAME = frozenset({"str", "lower", "upper", "strip"})
_UNNAMED = "?"


def column(name: str) -> str:
    return name.replace("_", "").lower()


def _words(name: str) -> list:
    return [w.lower() for w in pyauth._NAME_SEGMENT.findall(name.replace("_", " "))]


def _tenant(word: str) -> bool:
    return word in _TENANT or word.removesuffix("id") in _TENANT or word.removesuffix("ids") in _TENANT


def person(name: str) -> bool:
    """A column that says which person a row is for. A person word wins over a tenant word, unless
    the name, without `id`, ends in the tenant word (`user_group`)."""
    words = _words(name)
    if not (column(name) in PERSON_COLUMNS or set(words) & _PERSON_WORDS):
        return False
    if words and words[-1] in ("id", "ids"):
        words = words[:-1]
    return not (words and _tenant(words[-1]))


def tenant_column(name: str) -> bool:
    """A column that names a tenant: whatever claim it holds, many users share it."""
    return any(_tenant(w) for w in _words(name)) and not person(name)


def shared(claims: frozenset) -> bool:
    """No id in the value is known to be one user's: a tenant's, a role, a claim whose name is
    not read."""
    # `cognito:username` is the claim `username`.
    return bool(claims) and all(c == _UNNAMED or column(c.rpartition(":")[2]) not in _OWN_IDS for c in claims)


def claimed(name: str, claims: frozenset) -> bool:
    """A column such as `email` holds the owner: the value is the matching claim."""
    allowed = _CLAIMED.get(column(name))
    # `cognito:username` is the claim `username`.
    return bool(allowed and claims) and all(column(c.rpartition(":")[2]) in allowed for c in claims)


class Identity:
    """`run` is the value flow; `user(frame, node)` says the value is the user's."""

    def __init__(self, run, shape_of, user, passed):
        self.run, self.project, self.shape_of = run, run.project, shape_of
        self.user, self.passed = user, passed

    def _kids(self, frame, call) -> list:
        return [k for k in self.run.children.get((id(frame), id(call)), ()) if isinstance(k.fn.node, _FUNC)]

    def _sources(self, frame, name: str) -> list:
        """(frame, value) for everything the name can hold; a None value is one that is not read."""
        fn = frame.fn.node
        binds = [(frame, v) for _s, v in self.shape_of(fn).bindings.get(name, ())
                 if not (isinstance(v, ast.Constant) and v.value in (None, ""))]
        args = getattr(fn, "args", None)
        if args is not None and name in {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}:
            given = self.passed(frame, name) if frame.call is not None and frame.caller is not None else []
            binds += [(frame.caller, v) for v in given] or [(frame, None)]
        return binds

    def _returns(self, frame) -> list:
        shape = self.shape_of(frame.fn.node)
        return [n.value for n in ast.walk(frame.fn.node) if isinstance(n, ast.Return) and shape.own(n)
                and n.value is not None and not (isinstance(n.value, ast.Constant) and n.value.value in (None, ""))]

    def claims(self, frame, node) -> frozenset:
        """The names of the claims (or fields) the user's part of `node` is read from."""
        out: set = set()
        seen: set = set()
        todo = [(frame, node)]  # not by recursion: a value may pass through very many names
        while todo:
            frame, node = todo.pop()
            if (id(frame), id(node)) not in seen:
                seen.add((id(frame), id(node)))
                names, parts = self._claimed(frame, node)
                out |= names
                todo += parts
        return frozenset(out)

    def _claimed(self, frame, node) -> tuple:
        """(the names read at `node`, the (frame, value) pairs it is made of)."""
        none, unnamed = (frozenset(), []), (frozenset({_UNNAMED}), [])
        if isinstance(node, ast.Constant):
            return none
        if isinstance(node, ast.Name):
            got = self._sources(frame, node.id)
            if not got or any(v is None for _f, v in got):
                return unnamed
            return frozenset(), got
        if isinstance(node, ast.Attribute):
            return frozenset({node.attr}), []
        if isinstance(node, ast.Subscript):
            key = dynamo_schema.literal(self.project, frame.fn, node.slice)
            return (frozenset({key}), []) if key else unnamed
        parts: list = []
        if isinstance(node, ast.JoinedStr):
            parts = [v.value for v in node.values if isinstance(v, ast.FormattedValue)]
        elif isinstance(node, ast.BinOp):
            parts = [node.left, node.right]
        elif isinstance(node, ast.IfExp):
            parts = [node.body, node.orelse]
        elif isinstance(node, ast.BoolOp):
            parts = node.values
        elif isinstance(node, ast.Dict):
            parts = node.values
        elif isinstance(node, (ast.NamedExpr, ast.Await)):
            parts = [node.value]
        elif isinstance(node, ast.Call):
            func = node.func
            method = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            kids = self._kids(frame, node)
            if method == "get" and isinstance(func, ast.Attribute) and node.args:
                key = dynamo_schema.literal(self.project, frame.fn, node.args[0])
                return (frozenset({key}), []) if key else unnamed
            if kids:
                got = [(k, v) for k in kids for v in self._returns(k)]
                return (frozenset(), got) if got else unnamed
            if method not in _SAME:
                return unnamed
            parts = [func.value] if isinstance(func, ast.Attribute) and not node.args else node.args
        else:
            return unnamed
        # What is not the user's says nothing about whose id the value is.
        return frozenset(), [(frame, p) for p in parts
                             if not isinstance(p, ast.Constant) and self.user(frame, p)]

    # -- a token the handler verifies itself ----------------------------------------------

    def verified(self, frame, node, seen: frozenset = frozenset()) -> bool:
        """`node` is what `jwt.decode` with a key and algorithms returned, or is read from it."""
        if isinstance(node, ast.Await):
            node = node.value
        if isinstance(node, ast.Name):
            if (id(frame), node.id) in seen:
                return False
            seen |= {(id(frame), node.id)}
            got = self._sources(frame, node.id)
            # A plain name for another name is followed here, not by recursion: the chain may be very long.
            while len(got) == 1 and isinstance(got[0][1], ast.Name) and (id(got[0][0]), got[0][1].id) not in seen:
                frame, node = got[0]
                seen |= {(id(frame), node.id)}
                got = self._sources(frame, node.id)
            return bool(got) and all(v is not None and self.verified(f, v, seen) for f, v in got)
        if isinstance(node, ast.Subscript):
            return isinstance(node.slice, ast.Constant) and self.verified(frame, node.value, seen)
        if not isinstance(node, ast.Call):
            return False
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "get" and node.args:
            return isinstance(node.args[0], ast.Constant) and self.verified(frame, func.value, seen) \
                and all(isinstance(a, ast.Constant) or self.verified(frame, a, seen) for a in node.args[1:])
        if isinstance(func, ast.Name) and func.id == "str" and len(node.args) == 1:
            return self.verified(frame, node.args[0], seen)
        parts: list = []
        while isinstance(func, ast.Attribute):
            parts.append(func.attr)
            func = func.value
        name = self.project.qualify(frame.fn.module, ".".join([func.id, *reversed(parts)])) \
            if isinstance(func, ast.Name) else ""
        if name in _DECODE:
            return self._checks(frame, node)
        kids = self._kids(frame, node)
        if not kids or all((id(k), None) in seen for k in kids):
            return False
        returns = [(k, v) for k in kids for v in self._returns(k)]
        return bool(returns) and all(self.verified(k, v, seen | {(id(k), None)}) for k, v in returns)

    def _checks(self, frame, call: ast.Call) -> bool:
        """The `decode` call checks the signature with a key the client does not choose."""
        kw = {k.arg: k.value for k in call.keywords}
        if None in kw or pyauth._is_unverified(call):
            return False
        for name in ("verify", "verify_signature", "options"):
            value = kw.get(name)
            if value is not None and not isinstance(value, ast.Dict if name == "options" else ast.Constant):
                return False
        key = call.args[1] if len(call.args) > 1 else kw.get("key")
        algorithms = call.args[2] if len(call.args) > 2 else kw.get("algorithms")
        if key is None or algorithms is None or isinstance(key, ast.Constant) and not key.value:
            return False
        if any(isinstance(n, ast.Constant) and str(n.value).lower() == "none" for n in ast.walk(algorithms)):
            return False
        return "request" not in self.run.marks(frame, algorithms) and self._served(frame, key)

    def _served(self, frame, node, seen: frozenset = frozenset()) -> bool:
        """`node` is a key the server holds: the client may say which one, not what it is."""
        if "request" not in self.run.marks(frame, node):
            return True
        if isinstance(node, (ast.Await, ast.Attribute, ast.Subscript)):
            return self._served(frame, node.value, seen)
        if isinstance(node, ast.Name):
            if (id(frame), node.id) in seen:
                return False
            seen |= {(id(frame), node.id)}
            got = self._sources(frame, node.id)
            return bool(got) and all(v is not None and self._served(f, v, seen) for f, v in got)
        if isinstance(node, (ast.GeneratorExp, ast.ListComp)):
            over = node.generators[0]  # `x for x in KEYS if ...`: one of KEYS
            return isinstance(node.elt, ast.Name) and isinstance(over.target, ast.Name) \
                and node.elt.id == over.target.id and self._served(frame, over.iter, seen)
        if isinstance(node, ast.IfExp):
            return self._served(frame, node.body, seen) and self._served(frame, node.orelse, seen)
        if isinstance(node, ast.BoolOp):
            return all(self._served(frame, v, seen) for v in node.values)
        if not isinstance(node, ast.Call):
            return False
        kids = self._kids(frame, node)
        if kids:
            returns = [(k, v) for k in kids for v in self._returns(k) if (id(k), None) not in seen]
            return bool(returns) and all(self._served(k, v, seen | {(id(k), None)}) for k, v in returns)
        func = node.func
        parts = [*node.args, *(k.value for k in node.keywords)]
        if isinstance(func, ast.Attribute):
            if func.attr.startswith("get_signing_key"):
                return self._served(frame, func.value, seen)
            if func.attr == "get" and self._mapping(frame, func.value):
                return all(self._served(frame, a, seen) for a in parts[1:])
            parts.append(func.value)
        elif isinstance(func, ast.Name) and func.id == "next":
            parts = node.args
        return bool(parts) and all(self._served(frame, a, seen) for a in parts)

    def _mapping(self, frame, node) -> bool:
        """A collection of the server's that `.get` selects from, not a client that fetches."""
        if isinstance(node, ast.Subscript):
            return "request" not in self.run.marks(frame, node)
        if not isinstance(node, ast.Name):
            return False
        values = [v for _s, v in self.shape_of(frame.fn.node).bindings.get(node.id, ())]
        if not values:
            symbol = self.project.symbols(frame.fn.module).get(node.id)
            values = [getattr(symbol.node, "value", None)] if symbol is not None else []
        return bool(values) and all(
            isinstance(v, (ast.Dict, ast.DictComp, ast.Subscript)) or isinstance(v, ast.Call)
            and getattr(v.func, "attr", "") in ("json", "load", "loads") for v in values)
