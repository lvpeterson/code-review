"""Scan notes for what the Python DynamoDB and Lambda rules do not check."""
from __future__ import annotations

import pytest

from pytaint import run_results

_DYN = "DynamoDB limits: "
_LAM = "Lambda logging and error rules do not follow: "

_HEAD = """import json
import boto3

dynamodb = boto3.resource('dynamodb')
client = boto3.client('dynamodb')
table = dynamodb.Table('t')
"""


def _lambda(body: str, head: str = _HEAD) -> dict:
    lines = "".join(f"    {line}\n" for line in body.splitlines())
    return {"app.py": f"{head}\n\ndef handler(event, context):\n{lines}    return {{'statusCode': 204}}\n"}


def _flask(body: str) -> dict:
    lines = "".join(f"    {line}\n" for line in body.splitlines())
    return {"app.py": f"from flask import Flask\n{_HEAD}\napp = Flask(__name__)\n\n\n"
                      f"@app.route('/x', methods=['POST'])\ndef x():\n{lines}    return 'ok'\n"}


def _notes(tmp_path, files, frameworks, prefix) -> list:
    return [n for r in run_results(tmp_path, files, frameworks) for n in r.notes if n.startswith(prefix)]


_BULK_CALLS = [
    "dynamodb.batch_get_item(RequestItems={})",
    "client.batch_write_item(RequestItems={})",
    "client.transact_get_items(TransactItems=[])",
    "client.transact_write_items(TransactItems=[])",
]


# Batches and transactions are checked in Lambda handlers, and only there.
@pytest.mark.parametrize("call", _BULK_CALLS)
def test_a_batch_or_transaction_outside_lambda_is_counted(tmp_path, call):
    notes = _notes(tmp_path, _flask(call), ["flask"], _DYN)
    assert len(notes) == 1 and "1 DynamoDB call " in notes[0] and "batch, transact" in notes[0], notes


@pytest.mark.parametrize("call", _BULK_CALLS)
def test_a_batch_or_transaction_in_lambda_is_not_counted_as_unchecked(tmp_path, call):
    notes = _notes(tmp_path, _lambda(call), ["lambda"], _DYN)
    assert not any("not checked for whose data" in n for n in notes), notes


@pytest.mark.parametrize("call", [
    "client.execute_statement(Statement='SELECT * FROM t')",
    "client.batch_execute_statement(Statements=[])",
    "client.execute_transaction(TransactStatements=[])",
    "table.scan()",
    "dynamodb.Table('u').scan()",
    "client.scan(TableName='t')",
    "client.get_paginator('scan')",
    "client.get_paginator('query')",
    "dynamodb.meta.client.get_paginator('query')",
])
def test_each_unchecked_call_is_counted(tmp_path, call):
    notes = _notes(tmp_path, _lambda(call), ["lambda"], _DYN)
    assert len(notes) == 1 and "1 DynamoDB call " in notes[0] and "app.py:10" in notes[0], notes


@pytest.mark.parametrize("frameworks", [["lambda"], ["flask", "lambda"], ["lambda", "flask"],
                                        ["generic", "lambda"]], ids="_".join)
def test_one_note_with_the_count_and_first_places(tmp_path, frameworks):
    notes = _notes(tmp_path, _lambda("\n".join(["table.scan()"] * 7)), frameworks, _DYN)
    assert len(notes) == 1, notes
    assert "7 DynamoDB calls " in notes[0] and "app.py:10, app.py:11" in notes[0]
    assert "app.py:14, ..." in notes[0] and "app.py:15" not in notes[0]


@pytest.mark.parametrize("call", [
    "table.get_item(Key={'pk': 'a'})",
    "with table.batch_writer() as b:\n    b.put_item(Item={'pk': 'a'})",
])
def test_keyed_calls_get_the_caveat_and_no_count(tmp_path, call):
    notes = _notes(tmp_path, _lambda(call), ["lambda"], _DYN)
    assert len(notes) == 1, notes
    assert "changes without being given it" in notes[0] and "tenant or account claim" in notes[0]
    assert "were not checked" not in notes[0] and "web routes" not in notes[0]


@pytest.mark.parametrize("call", ["table.put_item(Item={})", "table.update_item(Key={})",
                                  "table.delete_item(Key={})",
                                  "table.query(KeyConditionExpression='pk = :p')"])
def test_web_routes_say_only_get_item_is_checked(tmp_path, call):
    notes = _notes(tmp_path, _flask(call), ["flask"], _DYN)
    assert len(notes) == 1 and "In web routes" in notes[0], notes


def test_a_web_project_with_get_item_only_has_no_web_sentence(tmp_path):
    notes = _notes(tmp_path, _flask("table.get_item(Key={})"), ["flask"], _DYN)
    assert len(notes) == 1 and "web routes" not in notes[0], notes


@pytest.mark.parametrize("files", [
    {"app.py": "import nmap\n\n\ndef handler(event, context):\n    scanner.scan()\n    table.scan()\n"},
    {"app.py": "import boto3\nrds = boto3.client('rds-data')\n\n\ndef handler(event, context):\n"
               "    rds.execute_statement(sql='select 1')\n"},
    {"app.py": "def handler(event, context):\n    return 1\n",
     "tests/test_app.py": _HEAD + "table.scan()\n"},
], ids=["other-scan", "rds-data", "test-file"])
def test_no_dynamodb_note_without_dynamodb(tmp_path, files):
    assert not _notes(tmp_path, files, ["lambda"], _DYN)


def test_other_scans_in_a_dynamodb_project_are_not_counted(tmp_path):
    notes = _notes(tmp_path, _lambda("redis.scan(0)\nscanner.scan('10.0.0.0/8')"), ["lambda"], _DYN)
    assert not notes, notes


@pytest.mark.parametrize("frameworks", [["lambda"], ["flask", "lambda"], ["lambda", "generic"]], ids="_".join)
def test_one_lambda_note(tmp_path, frameworks):
    notes = _notes(tmp_path, _lambda("pass", head=""), frameworks, _LAM)
    assert len(notes) == 1, notes
    for part in ("kept in a variable", "copy", "second name", "headers", "records", "parsed body logged in the handler function itself",
                 "keeps between its methods"):
        assert part in notes[0]


def test_no_lambda_or_dynamodb_note_in_a_plain_web_project(tmp_path):
    files = {"app.py": "from flask import Flask\napp = Flask(__name__)\n"}
    assert not _notes(tmp_path, files, ["flask"], (_DYN, _LAM))


def test_column_note_says_the_definition_was_not_tied(tmp_path):
    notes = _notes(tmp_path, _lambda("sub = event['requestContext']['authorizer']['claims']['sub']\n"
                                     "oid = event['pathParameters']['id']\n"
                                     "table.get_item(Key={'order_id': oid, 'user_id': sub})"),
                   ["lambda"], "DynamoDB calls taken as the caller's own")
    assert len(notes) == 1 and "no table definition could be tied to these calls" in notes[0], notes


@pytest.mark.parametrize("body,count", [
    ("users = dynamodb.Table('users')\nusers.scan()", 1),
    ("users = dynamodb.Table('users')\npeople = users\npeople.scan()", 1),
    ("scanner = Scanner()\nscanner.scan('10.0.0.0/8')", 0),
], ids=["named-otherwise", "second-name", "no-table"])
def test_a_scan_receiver_is_followed_to_its_binding(tmp_path, body, count):
    results = run_results(tmp_path, _lambda(body), ["lambda"])
    notes = [n for r in results for n in r.notes]
    assert not [n for n in notes if "failed" in n], notes
    assert len([n for n in notes if n.startswith(_LAM)]) == 1, notes
    found = [n for n in notes if n.startswith(_DYN)]
    assert len(found) == count and all("1 DynamoDB call " in n for n in found), notes


_LOGIN = "Python login and ownership limits: "
_GQL = "GraphQL limits: "
_APPS = {
    "flask": "from flask import Flask\napp = Flask(__name__)\n@app.route('/x')\ndef x():\n    return 'ok'\n",
    "fastapi": "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/x')\ndef x():\n    return 'ok'\n",
    "django": "from django.http import HttpResponse\ndef x(request):\n    return HttpResponse('ok')\n",
}
_ANY_WEB = ("shown as protected when it is not", "import path", "started from", "setattr", "library's attribute",
            "class body", "organization, team or tenant counts as ownership", "colleague's private record",
            "passes its checked wrapper to a library call", "do-nothing function", "without being called", "runs the view before it checks", "yields before it checks", "(`Depends(Checker)`)", "replaced by a constant", "never called", "bound twice in the same words",
            "ownership helper matches two files")
_CLOSED = ("optional=True", "method_decorators", "MethodView", "dispatch_request", "main folder", "defined twice",
           "from another module", "inside a function", "role", "is_active")


@pytest.mark.parametrize("framework", sorted(_APPS))
def test_login_note_names_each_way_a_route_can_read_as_protected(tmp_path, framework):
    notes = _notes(tmp_path, {"app.py": _APPS[framework]}, [framework], _LOGIN)
    assert len(notes) == 1, notes
    assert [p for p in _ANY_WEB if p not in notes[0]] == []
    assert [p for p in _CLOSED if p in notes[0]] == []


def test_one_login_note_for_several_frameworks(tmp_path):
    notes = _notes(tmp_path, {"app.py": _APPS["flask"], "api.py": _APPS["fastapi"]}, ["fastapi", "flask"], _LOGIN)
    assert len(notes) == 1, notes


def test_no_login_note_without_a_web_framework(tmp_path):
    assert not _notes(tmp_path, _lambda("pass"), ["lambda"], _LOGIN)


@pytest.mark.parametrize("line", [
    "import graphene", "from graphene_django.views import GraphQLView", "import strawberry.fastapi as sf",
    "from strawberry_django import type", "from ariadne import QueryType", "from flask_graphql import GraphQLView",
    "from graphql import GraphQLError", "def late():\n    import graphene",
])
def test_graphql_note_when_a_library_is_imported(tmp_path, line):
    notes = _notes(tmp_path, {"app.py": _APPS["flask"], "schema.py": f"{line}\n"}, ["flask"], _GQL)
    assert len(notes) == 1, notes
    for part in ("resolvers", "login", "ownership", "not checked"):
        assert part in notes[0]


@pytest.mark.parametrize("text", ["import graphite", "# graphene is not used here", "from .graphql import x",
                                  "NAME = 'strawberry'"])
def test_no_graphql_note_without_a_library(tmp_path, text):
    assert not _notes(tmp_path, {"app.py": _APPS["flask"], "schema.py": f"{text}\n"}, ["flask"], _GQL)


_POWERTOOLS = ("from aws_lambda_powertools.event_handler import APIGatewayRestResolver\n" + _HEAD
               + "app = APIGatewayRestResolver()\n\n\n@app.get('/orders/<order_id>')\ndef order(order_id):\n"
                 "    return table.get_item(Key={'order_id': order_id})['Item']\n\n\n"
                 "def handler(event, context):\n    return app.resolve(event, context)\n")


def test_powertools_routes_are_named_as_not_checked(tmp_path):
    notes = _notes(tmp_path, {"app.py": _POWERTOOLS}, ["lambda"], "Powertools limits: ")
    assert len(notes) == 1 and "was not checked" in notes[0], notes


@pytest.mark.parametrize("code,frameworks", [
    (_POWERTOOLS.replace("aws_lambda_powertools.event_handler", "local_tools.event_handler"), ["lambda"]),
    ("from aws_lambda_powertools import Logger\n" + _HEAD + "def handler(event, context):\n    return 1\n", ["lambda"]),
    (_POWERTOOLS, ["flask"]),
], ids=["own_package", "logger_only", "no_lambda"])
def test_no_powertools_note_without_its_event_handler(tmp_path, code, frameworks):
    assert _notes(tmp_path, {"app.py": code}, frameworks, "Powertools limits: ") == []
