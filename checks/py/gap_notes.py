"""Scan notes for what the Python rules do not check or can get wrong. Read from imports, call names, keywords
and the client bindings the rules already use; no finding comes from here."""
from __future__ import annotations

import ast
import re

from checks.py import aws_clients, dynamo_schema
from checks.py.project import PyProject, Symbol
from checks.py.registrars import scan

_DYNAMO = frozenset({"dynamodb", "resource:dynamodb"})
_BULK = frozenset({"batch_get_item", "batch_write_item", "transact_get_items", "transact_write_items"})
_PARTIQL = frozenset({"execute_statement", "batch_execute_statement", "execute_transaction"})
_PARTIQL_KEYWORDS = frozenset({"Statement", "Statements", "TransactStatements"})
_SCAN_KEYWORDS = frozenset({"TableName", "FilterExpression", "ExpressionAttributeValues",
                            "ExpressionAttributeNames", "ProjectionExpression", "ExclusiveStartKey"})
_KEYED = {"get_item": "Key", "put_item": "Item", "update_item": "Key", "delete_item": "Key",
          "query": "KeyConditionExpression"}
_WEB = frozenset({"django", "flask", "fastapi"})
_GRAPHQL = frozenset({"graphene", "graphene_django", "graphene_sqlalchemy", "strawberry", "strawberry_django", "ariadne",
                      "ariadne_django", "tartiflette", "flask_graphql", "graphql_server", "graphql",
                      "starlette_graphene3"})
_WORDS = re.compile(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])")


def _calls(project: PyProject, mod):
    """(symbol of the function around it, call) for every call in the module."""
    stack = [(mod.pf.tree, "", Symbol(mod.name, "<module>", "class", mod.pf.tree))]
    while stack:
        node, prefix, sym = stack.pop()
        if isinstance(node, ast.Call):
            yield sym, node
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                stack.append((child, f"{prefix}{child.name}.", sym))
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                kind = "method" if isinstance(node, ast.ClassDef) else "function"
                inner = Symbol(mod.name, prefix + child.name, kind, child)
                stack.append((child, f"{prefix}{child.name}.", inner))
            else:
                stack.append((child, prefix, sym))


def _a_table(project: PyProject, sym: Symbol, node) -> bool:
    """The receiver is made by `.Table(...)` or is named as a table."""
    for _ in range(4):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "Table":
            return True
        inner = node.func if isinstance(node, ast.Call) else node
        name = inner.attr if isinstance(inner, ast.Attribute) else getattr(inner, "id", "")
        if {"table", "tables"} & {w.lower() for w in _WORDS.findall(name)}:
            return True
        got = dynamo_schema.bound(project, sym, node)
        if got is None:
            return False
        node, sym = got
    return False


def _dynamo_calls(project: PyProject) -> tuple:
    """(the project uses DynamoDB, places of the calls no rule judges, keyed call names seen)."""
    uses, unread, keyed = False, set(), set()
    for mod in project.iter_modules():
        for sym, call in _calls(project, mod):
            func = call.func
            leaf = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            words = {k.arg for k in call.keywords}
            first = call.args[0] if call.args else next(
                (k.value for k in call.keywords if k.arg == "service_name"), None)
            if leaf in ("client", "resource") and isinstance(first, ast.Constant) and first.value == "dynamodb":
                uses = True
            if not isinstance(func, ast.Attribute):
                continue
            if leaf in _KEYED and (_KEYED[leaf] in words or None in words):
                keyed.add(leaf)
                uses = uses or _KEYED[leaf] in words
                continue
            if leaf in _BULK:
                uses = uses or bool(words & {"RequestItems", "TransactItems"})
            elif leaf in _PARTIQL:
                uses = uses or bool(words & _PARTIQL_KEYWORDS)
            elif leaf == "get_paginator":
                if not (call.args and isinstance(call.args[0], ast.Constant) and call.args[0].value in ("scan", "query")):
                    continue
            elif leaf != "scan":
                continue
            service = aws_clients.service_of(project, sym, func.value)
            if service is not None and service not in _DYNAMO:
                continue
            if leaf in _PARTIQL and service is None and not words & _PARTIQL_KEYWORDS:
                continue
            if leaf == "scan" and service is None and not words & _SCAN_KEYWORDS \
                    and not _a_table(project, sym, func.value):
                continue
            unread.add((mod.pf.rel.replace("\\", "/"), call.lineno, call.col_offset, leaf))
    return uses, sorted(unread), keyed


def _dynamo_note(project: PyProject, running) -> list:
    uses, unread, keyed = _dynamo_calls(project)
    if not uses:
        return []
    parts: list = []
    bulk = False
    if "aws_lambda" in running:  # a Lambda handler's batches and transactions are checked
        bulk = any(leaf in _BULK for _file, _line, _col, leaf in unread)
        unread = [row for row in unread if row[3] not in _BULK]
    if unread:
        shown = ", ".join(f"{file}:{line}" for file, line, _col, _leaf in unread[:5])
        kinds = "PartiQL, scan or paginator" if "aws_lambda" in running \
            else "batch, transact, PartiQL, scan or paginator"
        one = len(unread) == 1
        parts.append(f"{len(unread)} DynamoDB {'call' if one else 'calls'} ({kinds}) "
                     f"{'was' if one else 'were'} not checked for whose data "
                     f"{'it reaches' if one else 'they reach'}: {shown}{', ...' if len(unread) > 5 else ''}.")
    if _WEB & set(running) and (keyed - {"get_item"} or bulk):
        parts.append("In web routes only get_item is checked for whose data it reaches, not query, put_item, "
                     "update_item, delete_item, batch or transact calls.")
    if keyed:
        parts.append("A key or item that a function changes without being given it (a module-level dict), a call "
                     "inside a method called on what another method returns, a client value an object keeps and its "
                     "own method sends (`Order(body['id']).save()`), a model made from a loaded row and changed "
                     "before it is written back (`Order(**row)`), library code that kept the request and is given "
                     "only the item, a function such code was given at import, a change through what a method of an "
                     "object that holds the item returns, an object that holds it handed on in a rarer way (`[self]`, "
                     "`with ctx:`, `partial`), or a tenant or account claim beside a client value in a column that does not "
                     "name a person (such as `sk`), can go unreported. So can a change by code that is not followed: a module-level "
                     "value filled indirectly or under a condition, code given to an object by a decorator, a chain, a library "
                     "function or a second name, code inside `Annotated[...]`, an object that holds the item filled under a "
                     "second name or two attributes down, or a project decorator on a helper. Silence there is not proof of an "
                     "ownership check.")
    return [f"DynamoDB limits: {' '.join(parts)}"] if parts else []


def _lambda_note(project: PyProject, running) -> list:
    if "aws_lambda" not in running:
        return []
    return ["Lambda logging and error rules do not follow: the event or error text kept on an object between "
            "methods; records logged inside a comprehension; or parts of the event such as the query string. Error text "
            "collected in a dictionary and passed through `dict()` or `copy.deepcopy` can go unreported. An "
            "HTML body or redirect built from event data that a class keeps between its methods can go unreported."]


def _route_note(project: PyProject, running) -> list:
    if not {"flask", "fastapi"} & set(running):
        return []
    got = scan(project)
    if got.failed:
        return ["Routes registered through project wrappers were not read (the scanner failed on this project); "
                "only direct route registrations were checked."]
    unread = sorted(got.unread)
    if not unread:
        return []
    one = len(unread) == 1
    shown = ", ".join(f"{file}:{line}" for file, line, _col in unread[:5])
    return [f"{len(unread)} route registration {'call' if one else 'calls'} could not be read (a view that is not a "
            f"project function or class, a loop or computed name, or a wrapper that is not followed), so "
            f"{'its routes were' if one else 'their routes were'} not checked: {shown}{', ...' if len(unread) > 5 else ''}."
            + (f" The step budget for wrapped registrations was spent: {got.spent} of these were not read."
               if got.spent else "")]


def _login_note(project: PyProject, running) -> list:
    """The known ways an open route can read as protected."""
    if not _WEB & set(running):
        return []
    parts = ["where a folder above the importing file holds a module, a file of the same name in another folder of the "
             "import path (PYTHONPATH, sys.path, or the folder the app is started from) is not looked for",
             "a check replaced by setattr or __dict__, or by assigning to a library's attribute "
             "(`flask_login.login_required = ...`), is read as written",
             "a name bound in a class body and used as a decorator in that class is read as the module's",
             "a login decorator that passes its checked wrapper to a library call, or puts a library decorator on it, is "
             "taken to get that wrapper back",
             "a login decorator whose wrapper is swapped later (nonlocal, `__code__`, a metaclass) or that runs the view "
             "before it checks is read as written",
             "in a login decorator or dependency factory, an object made with `object.__new__` of another class, a project "
             "object named like a known library, and a name bound by a match pattern are read as written",
             "a FastAPI dependency factory passed without being called (`Depends(require)`), or called inside a "
             "dependency (`require('x')(user)`), is read by the function in it that checks, also when it can hand "
             "back a do-nothing function",
             "a FastAPI dependency factory that hands its checked function to a library call, a dependency that yields before "
             "it checks, and a class with a checking `__call__` passed without being called (`Depends(Checker)`) are read as "
             "checking",
             "in a hook or middleware, options changed in place, a missing user replaced by a constant, a skip for a request "
             "header and a check that is defined but never called are not all seen",
             "an app object bound twice in the same words is read as one",
             "in a decorator, dependency or helper, a check that is defined but never called, or that compares with the "
             "wrong value, counts as a check",
             "a denial in a match case, a comprehension or generator, an async def called without await, a function "
             "under a decorator that swallows, or an except* block is read as one that runs",
             "max or min of a list option and a default is taken for a read, so a change made through it is not seen",
             "in a hook or middleware, a check in a helper that loops over something empty (a list, the request's cookies) counts as a check",
             "helpers that call each other can be read as denying when one of them does not",
             "an error answer that a hook or a helper only passes into another call it returns counts as sent",
             "a permission or account test that only returns its answer in a FastAPI dependency, after the login, is not "
             "reported",
             "an error answer that is replaced before it is returned counts as sent",
             "a helper that decodes a token without checking its signature and then denies on what the token says counts as "
             "checking",
             "a helper that skips its check under a test of one of its own arguments can count as checking",
             "`partial(suppress, ...)`, a helper that calls an object whose `__call__` swallows, a handler that calls a "
             "function which denies only under a setting, and in a hook an optional login inside a `try` whose outer "
             "handler denies can each leave a check counted that does not run",
             "in a hook or middleware, so can a helper that reaches a swallowing check only under a setting, or a "
             "method that swallows its check in a subclass of the middleware class whose `dispatch` calls it",
             "a check in the else of a try whose handler lets the request through still counts as a check"]
    return [f"Python login and ownership limits: a route can be shown as protected when it is not: {'; '.join(parts)}. "
            "A match on the user's organization, team or tenant counts as ownership, so a colleague's private record in the "
            "same organization can be open without a finding. So can a route whose ownership helper matches two files by the "
            "ending of their path alone. Check these by hand. The other way round, a token loader hook followed by a "
            "second hook that tests `getattr(g, \"user\", None)` or `g.get(\"user\")`, or by a check inside the view, is "
            "listed for review. So is a route behind a hook or middleware that calls a helper which looks the user up "
            "inside a `try`, or a `with` the scan cannot read through, and then denies, and a login that "
            "tries a token first and checks the session in the handler when that fails."]


def _imports(project: PyProject, wanted) -> bool:
    """The project imports one of the packages or modules `wanted`, or something inside one."""
    for mod in project.iter_modules():
        if not any(name in mod.pf.text for name in wanted):  # most files need no walk
            continue
        for node in ast.walk(mod.pf.tree):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                [node.module or ""] if isinstance(node, ast.ImportFrom) and not node.level else []
            if any(name == w or name.startswith(w + ".") for name in names for w in wanted):
                return True
    return False


def _graphql_note(project: PyProject, running) -> list:
    if not _imports(project, _GRAPHQL):
        return []
    return ["GraphQL limits: this project imports a GraphQL library. Its resolvers and mutations are not listed as routes, "
            "and whether they check login and ownership was not checked. Review them by hand."]


def _powertools_note(project: PyProject, running) -> list:
    if "aws_lambda" not in running or not _imports(project, ("aws_lambda_powertools.event_handler",)):
        return []
    return ["Powertools limits: this project imports the Powertools event handler. Whose data the functions under its "
            "route decorators (`@app.get(...)`) reach was not checked. Review them by hand."]


def gap_notes(project: PyProject, running) -> list:
    return (_dynamo_note(project, running) + _lambda_note(project, running) + _route_note(project, running)
            + _login_note(project, running) + _graphql_note(project, running) + _powertools_note(project, running))
