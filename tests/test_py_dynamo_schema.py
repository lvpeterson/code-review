"""DynamoDB key names read from the project: Terraform, templates and `create_table`."""
import pytest

from checks.py import dynamo_schema
from tests.test_py_object_authz import _authz, run

_APP = ("import os\nimport boto3\nfrom boto3.dynamodb.conditions import Key, Attr\n"
        "table = boto3.resource('dynamodb').Table({name})\n"
        "def handler(event, context):\n"
        "    oid = event['pathParameters']['id']\n"
        "    sub = event['requestContext']['authorizer']['claims']['sub']\n")


def _probe(tmp_path, call, name="'orders'", extra=None):
    body = "".join(f"    {line}\n" for line in call.split("\n"))
    files = {"fn.py": _APP.format(name=name) + body + "    return {'statusCode': 204}\n", **(extra or {})}
    return [(x.severity, x.confidence) for x in _authz(run(tmp_path, files, "lambda"))]


_REVIEW = [("medium", "REVIEW")]


def _tf(hash_key, range_key, name='"orders"', env="", extra=""):
    return {"infra/main.tf": (
        f'resource "aws_dynamodb_table" "orders" {{\n  name = {name}\n  hash_key = "{hash_key}"\n'
        f'  range_key = "{range_key}"\n{extra}}}\n{env}')}


def _sam(hash_key, range_key, name="orders", env=""):
    return {"template.yaml": (
        "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Orders:\n    Type: AWS::DynamoDB::Table\n"
        f"    Properties:\n      TableName: {name}\n      KeySchema:\n        - AttributeName: {hash_key}\n"
        f"          KeyType: HASH\n        - AttributeName: {range_key}\n          KeyType: RANGE\n{env}")}


def _serverless(hash_key, range_key):
    return {"serverless.yml": (
        "service: s\nprovider:\n  name: aws\n  environment:\n    TABLE: !Ref Orders\nresources:\n  Resources:\n"
        "    Orders:\n      Type: AWS::DynamoDB::Table\n      Properties:\n"
        f"        KeySchema: [{{AttributeName: {hash_key}, KeyType: HASH}}, "
        f"{{AttributeName: {range_key}, KeyType: RANGE}}]\n")}


def _create(hash_key, range_key):
    return {"setup_db.py": (
        "import boto3\nNAME = 'orders'\nboto3.client('dynamodb').create_table(TableName=NAME, KeySchema=[\n"
        f"    {{'AttributeName': '{hash_key}', 'KeyType': 'HASH'}},\n"
        f"    {{'AttributeName': '{range_key}', 'KeyType': 'RANGE'}}])\n")}


_SOURCES = {"terraform": _tf, "sam": _sam, "serverless": _serverless, "create_table": _create}
_NAMES = {"serverless": "os.environ['TABLE']"}
_GET = "table.get_item(Key={'order_id': oid, 'customer': sub})"


@pytest.mark.parametrize("kind", _SOURCES)
@pytest.mark.parametrize("call", [
    _GET,
    "table.delete_item(Key={'order_id': oid, 'customer': sub})",
    "table.put_item(Item={'order_id': oid, 'customer': sub})",
    "table.query(KeyConditionExpression=Key('customer').eq(sub) & Key('order_id').eq(oid))",
], ids=["get", "delete", "put", "query"])
def test_the_user_as_declared_partition_key_is_clean(tmp_path, kind, call):
    assert _probe(tmp_path, call, _NAMES.get(kind, "'orders'"), _SOURCES[kind]("customer", "order_id")) == []


@pytest.mark.parametrize("kind", _SOURCES)
@pytest.mark.parametrize("call", [
    _GET,
    "table.delete_item(Key={'order_id': oid, 'customer': sub})",
    "table.put_item(Item={'order_id': oid, 'customer': sub})",
    "table.query(KeyConditionExpression=Key('customer').eq(sub) & Key('order_id').eq(oid))",
], ids=["get", "delete", "put", "query"])
def test_the_user_as_declared_sort_key_is_review(tmp_path, kind, call):
    assert _probe(tmp_path, call, _NAMES.get(kind, "'orders'"), _SOURCES[kind]("order_id", "customer")) == _REVIEW


def test_a_schema_overrules_the_usual_names(tmp_path):
    call = "table.get_item(Key={'pk': sub, 'sk': oid})"
    assert _probe(tmp_path, call, extra=_tf("sk", "pk")) == _REVIEW


@pytest.mark.parametrize("call", [
    "table.put_item(Item={'customer': oid, 'sk': sub})",
    "table.put_item(Item={'customer': oid, 'owner': sub})",
], ids=["sort", "owner"])
def test_a_put_under_a_declared_partition_key_the_client_chooses_is_review(tmp_path, call):
    assert _probe(tmp_path, call, extra=_tf("customer", "sk")) == _REVIEW


def test_a_condition_on_the_declared_sort_key_restates_the_key(tmp_path):
    call = ("table.delete_item(Key={'order_id': oid, 'owner': sub}, "
            "ConditionExpression=Attr('owner').eq(sub))")
    assert _probe(tmp_path, call, extra=_tf("order_id", "owner")) == _REVIEW


def test_an_index_is_judged_by_its_own_keys(tmp_path):
    index = ('  global_secondary_index {\n    name = "by-customer"\n    hash_key = "customer"\n'
             '    range_key = "at"\n  }\n')
    call = "table.query(IndexName='{}', KeyConditionExpression=Key('customer').eq(sub) & Key('at').eq(oid))"
    files = _tf("order_id", "at", extra=index)
    assert _probe(tmp_path, call.format("by-customer"), extra=files) == []
    assert _probe(tmp_path, call.format("by-other"), extra=files) == _REVIEW


@pytest.mark.parametrize("value", [
    "aws_dynamodb_table.orders.name", '"orders"',
], ids=["reference", "literal"])
def test_a_resolved_environment_variable_names_the_table(tmp_path, value):
    env = ('resource "aws_lambda_function" "f" {\n  handler = "fn.handler"\n  environment {\n'
           f'    variables = {{\n      TABLE = {value}\n    }}\n  }}\n}}\n')
    files = _tf("customer", "order_id", env=env)
    assert _probe(tmp_path, _GET, "os.environ.get('TABLE')", files) == []


def test_sam_globals_name_the_table(tmp_path):
    env = "Globals:\n  Function:\n    Environment:\n      Variables:\n        TABLE: !Ref Orders\n"
    files = _sam("customer", "order_id", env=env)
    assert _probe(tmp_path, _GET, "os.environ['TABLE']", files) == []


def test_the_client_api_names_the_table(tmp_path):
    call = ("boto3.client('dynamodb').get_item(TableName='orders', "
            "Key={'order_id': {'S': oid}, 'customer': {'S': sub}})")
    delete = call.replace("get_item", "delete_item")
    assert _probe(tmp_path, delete, extra=_tf("customer", "order_id")) == []
    assert _probe(tmp_path, delete, extra=_tf("order_id", "customer")) == _REVIEW


_OTHER = 'resource "aws_dynamodb_table" "b" {\n  name = "orders"\n  hash_key = "order_id"\n}\n'
_LAMBDA_ENV = 'resource "aws_lambda_function" "{}" {{\n  environment {{\n    variables = {}\n  }}\n}}\n'


@pytest.mark.parametrize("name,files", [
    ("'other'", _tf("customer", "order_id")),
    ("'orders'", {**_tf("customer", "order_id"), "other/main.tf": _OTHER}),
    ("'orders'", _tf("customer", "order_id", name='"${var.stage}-orders"')),
    ("'orders'", _tf("customer", "order_id", name="var.table")),
    ("os.environ.get('TABLE', 'x')", _tf("customer", "order_id",
                                         env=_LAMBDA_ENV.format("f", '{ TABLE = "orders" }'))),
    ("os.environ['TABLE']", _tf("customer", "order_id")),
    ("os.environ['TABLE']", _tf("customer", "order_id", env=(
        _LAMBDA_ENV.format("f", '{ TABLE = "orders" }') + _LAMBDA_ENV.format("g", '{ TABLE = "other" }')))),
    ("os.environ['TABLE']", _tf("customer", "order_id", env=(
        _LAMBDA_ENV.format("f", '{ TABLE = "orders" }') + _LAMBDA_ENV.format("g", "var.env")))),
    ("os.environ['TABLE']", _tf("customer", "order_id", env=(
        _LAMBDA_ENV.format("f", '{ TABLE = "orders" }') + 'module "m" {\n  env = { TABLE = "x" }\n}\n'))),
    ("os.environ['TABLE']", {**_tf("customer", "order_id", env=_LAMBDA_ENV.format("f", '{ TABLE = "orders" }')),
                             "boot.py": "import os\nos.environ['TABLE'] = input()\n"}),
    ("name", _tf("customer", "order_id")),
    ("'orders'", {"tests/conftest.py": _create("customer", "order_id")["setup_db.py"]}),
    ("'orders'", _sam("customer", "order_id", name="!Sub '${Stage}-orders'")),
], ids=["no_table", "two_schemas", "interpolated", "variable_name", "env_default", "env_unset",
        "env_two_tables", "env_unread", "env_module", "env_written", "unbound", "test_only", "sub_name"])
def test_a_table_not_proven_to_be_the_declared_one_is_unknown(tmp_path, name, files):
    assert _probe(tmp_path, _GET, name, files) == _REVIEW


def test_yaml_reader():
    docs = dynamo_schema.load_yaml(
        "A: !Ref B # c\nL:\n- K: 'x # y'\n  M: [1, {a: b}]\n- !GetAtt x.y\nZ: &a\n  q: 1\nM: |\n  text: no\n"
        "N: {a: 1,\n    b: 2}\n")
    assert docs[0]["A"] == ("ref", "B")
    assert docs[0]["L"][0] == {"K": "x # y", "M": ["1", {"a": "b"}]}
    assert docs[0]["Z"] is docs[0]["M"] is dynamo_schema._UNREAD
    assert docs[0]["N"] == {"a": "1", "b": "2"}


@pytest.mark.parametrize("text", [
    "[" * 5000, "a:\n" + "".join(" " * i + "b:\n" for i in range(1, 500)), "{: ]", "- - - x", "a: !Ref",
], ids=["brackets", "deep", "broken", "nested_dash", "empty_ref"])
def test_a_hostile_template_does_not_stop_the_scan(tmp_path, text):
    files = {"template.yaml": "# AWS::DynamoDB::Table\n" + text}
    assert _probe(tmp_path, _GET, extra=files) == _REVIEW


@pytest.mark.parametrize("call", [
    "item = {}\nitem['customer'] = sub\nitem.update(json.loads(event['body']))\ntable.put_item(Item=item)",
    "item = {}\nitem['customer'] = sub\nitem |= json.loads(event['body'])\ntable.put_item(Item=item)",
    "item = {}\nitem['customer'] = sub\nitem[oid] = oid\ntable.put_item(Item=item)",
    "item = {'order_id': oid}\nitem['customer'] = sub\nalias = item\nalias['customer'] = oid\ntable.put_item(Item=item)",
    "item = {'order_id': oid}\nitem['customer'] = sub\nfill(item, event)\ntable.put_item(Item=item)",
    "item = json.loads(event['body'])\nif oid:\n    item['customer'] = sub\ntable.put_item(Item=item)",
], ids=["update", "merge", "computed_name", "alias", "helper", "sometimes"])
def test_a_partition_key_that_may_be_overwritten_is_not_proven(tmp_path, call):
    assert _probe(tmp_path, call, extra=_tf("customer", "order_id")) == _REVIEW


@pytest.mark.parametrize("call", [
    "item = json.loads(event['body'])\nitem['customer'] = sub\ntable.put_item(Item=item)",
    "item = {'customer': sub, 'order_id': oid}\nitem['note'] = 'x'\ntable.put_item(Item=item)\nreturn item",
    "item = {'order_id': oid}\nitem['customer'] = sub\nprint(item['order_id'], item.get('note'))\n"
    "table.put_item(Item=item)",
], ids=["copied", "literal_then_write", "read_between"])
def test_a_partition_key_always_written_as_the_user_is_proven(tmp_path, call):
    found = _probe(tmp_path, call, extra=_tf("customer", "order_id"))
    assert found == []
