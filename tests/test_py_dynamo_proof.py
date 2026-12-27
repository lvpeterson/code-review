"""DynamoDB: a key or item clears a call only on a full proof of what it holds, against a schema that
can only be this table's, or by a column that says it names the owner."""
import pytest

from tests.test_py_object_authz import _authz, run


def _files(call, name="'orders'", pre="", extra=None):
    body = "".join(f"    {line}\n" for line in call.split("\n"))
    table = f"table = boto3.resource('dynamodb').Table({name})\n" if name else ""
    return {"fn.py": ("import os, json, uuid\nimport boto3\nfrom boto3.dynamodb.conditions import Key, Attr\n" + pre +
                      table + "def handler(event, context):\n    oid = event['pathParameters']['id']\n"
                      "    body = json.loads(event['body'])\n"
                      "    sub = event['requestContext']['authorizer']['claims']['sub']\n" + body +
                      "    return {'statusCode': 204}\n"), **(extra or {})}


def _probe(tmp_path, call, name="'orders'", pre="", extra=None):
    found = run(tmp_path, _files(call, name, pre, extra), "lambda")
    return [(x.severity, x.confidence) for x in _authz(found)]


def _tf(hash_key, range_key, name='"orders"', extra="", env="", label="orders"):
    sort = f'  range_key = "{range_key}"\n' if range_key else ""
    return (f'resource "aws_dynamodb_table" "{label}" {{\n  name = {name}\n  hash_key = "{hash_key}"\n'
            f'{sort}{extra}}}\n{env}')


def _cfn(hash_key, range_key, name="orders", more=""):
    return ("Resources:\n  Orders:\n    Type: AWS::DynamoDB::Table\n" + more +
            f"    Properties:\n      TableName: {name}\n      KeySchema:\n"
            f"        - AttributeName: {hash_key}\n          KeyType: HASH\n"
            f"        - AttributeName: {range_key}\n          KeyType: RANGE\n")


_GOOD = {"main.tf": _tf("customer", "order_id")}
_BAD = {"main.tf": _tf("order_id", "customer")}
_GET = "return table.get_item(Key={'order_id': oid, 'customer': sub})"
_DEL = "table.delete_item(Key={'order_id': oid, 'customer': sub})"


def _found(got):
    assert got and all(confidence == "REVIEW" or severity != "low" for severity, confidence in got), got


# -- I1: a put whose partition key may be overwritten (named: these findings were lost) --------

_LOST = {
    "computed_name_in_literal": "table.put_item(Item={'customer': sub, 'order_id': oid, body['f']: body['v']})",
    "fstring_name_in_literal": "table.put_item(Item={'customer': sub, 'order_id': oid, f\"{body['f']}\": body['v']})",
    "request_overwrites_user_id": "table.put_item(Item={'user_id': sub, 'order_id': str(uuid.uuid4()), "
                                  "body['f']: body['v']})",
    "update_later_in_a_loop": "item = {'customer': sub, 'order_id': oid}\nfor line in body['lines']:\n"
                              "    table.put_item(Item=item)\n    item.update(line)",
    "tuple_target": "item = {'customer': sub, 'order_id': oid}\nitem['customer'], z = body['c'], 1\n"
                    "table.put_item(Item=item)",
    "annotated": "item = {'customer': sub, 'order_id': oid}\nitem['customer']: str = body['c']\n"
                 "table.put_item(Item=item)",
    "augmented": "item = {'customer': sub, 'order_id': oid}\nitem['customer'] += body['c']\n"
                 "table.put_item(Item=item)",
    "for_target": "item = {'customer': sub, 'order_id': oid}\nfor item['customer'] in body['l']:\n"
                  "    table.put_item(Item=item)",
    "nested_function": "item = {'customer': sub, 'order_id': oid}\ndef f():\n    item.update(body)\nf()\n"
                       "table.put_item(Item=item)",
}


@pytest.mark.parametrize("call", _LOST.values(), ids=_LOST)
def test_a_put_whose_user_column_may_be_overwritten_is_reported(tmp_path, call):
    _found(_probe(tmp_path, call, extra=_GOOD))


# -- I4, I6: the key no longer holds the user, or the condition only repeats the key ----------

_OVERWRITTEN = {
    "spread": "x = {'order_id': oid, 'customer': body['c']}\ntable.delete_item(Key={'customer': sub, **x})",
    "spread_get": "x = {'order_id': oid, 'customer': body['c']}\nreturn table.get_item(Key={'customer': sub, **x})",
    "inline_spread": "table.delete_item(Key={'customer': sub, **{'customer': body['c']}})",
    "repeated": "table.delete_item(Key={'customer': sub, 'order_id': oid, 'customer': body['c']})",
    "computed": "table.delete_item(Key={'customer': sub, 'order_id': oid, body['f']: body['v']})",
    "alias": "key = {'customer': sub, 'order_id': oid}\nk = key\nk['customer'] = body['c']\n"
             "table.delete_item(Key=key)",
}


@pytest.mark.parametrize("extra", [None, _GOOD, _BAD], ids=["none", "good", "bad"])
@pytest.mark.parametrize("call", _OVERWRITTEN.values(), ids=_OVERWRITTEN)
def test_a_key_that_no_longer_holds_the_user_is_reported(tmp_path, call, extra):
    _found(_probe(tmp_path, call, extra=extra))


_RESTATED = {
    "added": "key = {'order_id': oid}\nkey['sk'] = sub\n"
             "table.delete_item(Key=key, ConditionExpression=Attr('sk').eq(sub))",
    "dict_call": "table.delete_item(Key=dict(order_id=oid, sk=sub), ConditionExpression=Attr('sk').eq(sub))",
    "helper": "table.delete_item(Key=mk(oid, sub), ConditionExpression=Attr('sk').eq(sub))",
    "loaded": "key = {'order_id': oid}\nkey['sk'] = sub\no = table.get_item(Key=key)['Item']\n"
              "if o['sk'] != sub:\n    return {'statusCode': 403}\nreturn o",
    "loaded_dict_call": "o = table.get_item(Key=dict(order_id=oid, sk=sub)).get('Item')\n"
                        "if o.get('sk') != sub:\n    return {'statusCode': 403}\nreturn o",
}
_MK = "def mk(a, b):\n    return {'order_id': a, 'sk': b}\n"


@pytest.mark.parametrize("call", _RESTATED.values(), ids=_RESTATED)
def test_a_check_that_repeats_the_key_adds_no_proof(tmp_path, call):
    _found(_probe(tmp_path, call, pre=_MK))


# -- I5: query conditions that do not pin the user --------------------------------------------

_CONDITIONS = {
    "fstring": "return table.query(KeyConditionExpression=f'{PK} = :o AND {SK} = :u', "
               "ExpressionAttributeValues={':o': oid, ':u': sub})",
    "filter_not_equal": "return table.query(KeyConditionExpression='thread_id = :t', "
                        "FilterExpression='owner <> :u', ExpressionAttributeValues={':t': oid, ':u': sub})",
    "filter_greater": "return table.query(KeyConditionExpression='thread_id = :t', "
                      "FilterExpression='owner > :u', ExpressionAttributeValues={':t': oid, ':u': sub})",
    "filter_or": "return table.query(KeyConditionExpression='thread_id = :t', "
                 "FilterExpression='owner = :u OR shared = :s', "
                 "ExpressionAttributeValues={':t': oid, ':u': sub, ':s': body['s']})",
    "unused_value": "return table.query(KeyConditionExpression='thread_id = :o', "
                    "ExpressionAttributeValues={':o': oid, ':u': sub})",
    "unresolved_placeholder": "return table.query(KeyConditionExpression='owner = :u AND at = :a', "
                              "ExpressionAttributeValues={':u': sub, **body})",
    "placeholder_overwritten": "return table.query(KeyConditionExpression='owner = :u', "
                               "ExpressionAttributeValues={':u': sub, **{':u': oid}})",
}


@pytest.mark.parametrize("call", _CONDITIONS.values(), ids=_CONDITIONS)
def test_a_condition_that_does_not_pin_the_user_is_review(tmp_path, call):
    _found(_probe(tmp_path, call, pre="PK = 'pk'\nSK = 'sk'\n"))


# -- I2, I3: a schema that may not be this table's --------------------------------------------

_DYNAMIC = ("import boto3, os\nK = [{'AttributeName': 'customer', 'KeyType': 'HASH'}, "
            "{'AttributeName': 'order_id', 'KeyType': 'RANGE'}]\n")
_CREATE = "boto3.client('dynamodb').create_table(TableName='orders', KeySchema=K)\n"
_SWAPPED = ("[{'AttributeName': 'order_id', 'KeyType': 'HASH'}, {'AttributeName': 'customer', 'KeyType': 'RANGE'}]")

_UNPROVEN_SCHEMAS = {
    "count_zero": {"main.tf": _tf("customer", "order_id", extra="  count = 0\n")},
    "count_condition": {"main.tf": _tf("customer", "order_id", extra="  count = var.legacy ? 1 : 0\n")},
    "for_each": {"main.tf": _tf("customer", "order_id", extra="  for_each = toset([])\n")},
    "cfn_condition": {"template.yaml": _cfn("customer", "order_id", more="    Condition: IsLegacy\n")},
    "under_if": {"db.py": _DYNAMIC + "if os.environ.get('LOCAL'):\n    " + _CREATE},
    "dead": {"db.py": _DYNAMIC + "if False:\n    " + _CREATE},
    "after_return": {"db.py": _DYNAMIC + "def make():\n    if os.environ.get('X'):\n        return\n    " + _CREATE},
    "in_try": {"db.py": _DYNAMIC + "try:\n    " + _CREATE + "except Exception:\n    pass\n"},
    "schema_twice": {"db.py": _DYNAMIC + f"if os.environ.get('L'):\n    K = {_SWAPPED}\n" + _CREATE},
    "schema_appended": {"db.py": _DYNAMIC + "K.reverse()\n" + _CREATE},
    "name_parameter": {"db.py": _DYNAMIC + "def make(orders='orders'):\n    boto3.client('dynamodb')"
                                ".create_table(TableName=orders, KeySchema=K)\n"},
    "twins": {"main.tf": _tf("customer", "order_id", extra="  count = var.v2 ? 0 : 1\n")
              + _tf("order_id", "customer", name="local.name", label="v2")},
    "other_var": {"a/main.tf": _tf("customer", "order_id"), "b/main.tf": _tf("order_id", "customer", name="var.n")},
    "other_local": {"a/main.tf": _tf("customer", "order_id"),
                    "b/main.tf": _tf("order_id", "customer", name="local.n")},
    "other_sub": {"a/main.tf": _tf("customer", "order_id"),
                  "template.yaml": _cfn("order_id", "customer", name="!Sub orders")},
    "other_env_name": {**_GOOD, "mig.py": "import boto3, os\nN = os.environ.get('T', 'orders')\n"
                       f"boto3.client('dynamodb').create_table(TableName=N, KeySchema={_SWAPPED})\n"},
    "other_fstring": {**_GOOD, "mig.py": "import boto3, os\nS = os.environ.get('S', '')\n"
                      f"boto3.client('dynamodb').create_table(TableName=f'{{S}}orders', KeySchema={_SWAPPED})\n"},
    "other_spec": {**_GOOD, "mig.py": "import boto3\nboto3.client('dynamodb').create_table(**spec())\n"},
    "unterminated": {**_GOOD, "template.yaml": '# AWS::\nResources: {"' + '\\"' * 50 + "\n"},
    "long_line": {**_GOOD, "template.yaml": "# AWS::\nA: " + "x" * 200_000 + "\n"},
}


@pytest.mark.parametrize("files", _UNPROVEN_SCHEMAS.values(), ids=_UNPROVEN_SCHEMAS)
def test_a_schema_that_may_not_be_this_table_clears_nothing(tmp_path, files):
    _found(_probe(tmp_path, _GET, extra=files))


def test_the_only_unconditional_literal_schema_clears(tmp_path):
    files = {**_GOOD, "other/main.tf": _tf("order_id", "customer", name='"audit"', label="audit")}
    assert _probe(tmp_path / "a", _GET, extra=files) == []
    files = {"db.py": _DYNAMIC + "def make():\n    " + _CREATE}
    assert _probe(tmp_path / "b", _GET, extra=files) == []


_REPO = ("{g}class Repo:\n    def __init__(self, table_name):\n"
         "        self.table = boto3.resource('dynamodb').Table(table_name)\n"
         "    def get(self, oid, sub):\n        return self.table.get_item(Key={{'order_id': oid, 'customer': sub}})\n")
_SUB = ("class Base:\n    table_name = 'orders'\n    def rm(self, oid, sub):\n"
        "        boto3.resource('dynamodb').Table(self.table_name).delete_item("
        "Key={'order_id': oid, 'customer': sub})\nclass Audit(Base):\n    table_name = 'audit'\n")
_ATTR = ("class Repo:\n    table_name = 'orders'\n    def rm(self, oid, sub):\n"
         "        boto3.resource('dynamodb').Table(self.table_name).delete_item("
         "Key={'order_id': oid, 'customer': sub})\n")
_NAMES = {
    "init_parameter": ("return Repo('audit').get(oid, sub)", _REPO.format(g="table_name = 'orders'\n")),
    "subclass": ("Audit().rm(oid, sub)", _SUB),
    "written_attribute": ("r = Repo()\nr.table_name = 'audit'\nr.rm(oid, sub)", _ATTR),
    "closure_parameter": ("mk('audit', oid, sub)",
                          "name = 'orders'\ndef mk(name, a, b):\n    def rm(oid, sub):\n"
                          "        boto3.resource('dynamodb').Table(name).delete_item("
                          "Key={'order_id': oid, 'customer': sub})\n    return rm(a, b)\n"),
    "rebound_global": ("boto3.resource('dynamodb').Table(NAME).delete_item(Key={'order_id': oid, 'customer': sub})",
                       "NAME = 'orders'\ndef s():\n    global NAME\n    NAME = 'x'\n"),
    "rebound_local": ("name = 'orders'\nif body.get('a'):\n    name = 'audit'\n"
                      "boto3.resource('dynamodb').Table(name).delete_item(Key={'order_id': oid, 'customer': sub})", ""),
}


@pytest.mark.parametrize("call,pre", _NAMES.values(), ids=_NAMES)
def test_a_table_name_not_resolved_on_every_path_is_unknown(tmp_path, call, pre):
    _found(_probe(tmp_path, call, None, pre, _GOOD))


def test_an_attribute_bound_once_names_the_table(tmp_path):
    assert _probe(tmp_path, "Repo().rm(oid, sub)", None, _ATTR, _GOOD) == []


# -- I7: time ---------------------------------------------------------------------------------


def test_hostile_text_is_read_in_linear_time(tmp_path):
    import time
    pre = "".join(f"d{i} = {{{', '.join([f'**d{i + 1}'] * 150)}}}\n" for i in reversed(range(4)))
    files = {"template.yaml": '# AWS::\nA: {"' + '\\"' * 40_000 + "\n"}
    start = time.perf_counter()
    _probe(tmp_path, "d4 = {'order_id': oid}\n" + pre + "table.delete_item(Key={**d0, 'customer': sub})", extra=files)
    assert time.perf_counter() - start < 10


# -- I8: key names held in constants ----------------------------------------------------------


def test_constant_key_names_read_like_the_literal_ones(tmp_path):
    pre = "PK = 'pk'\nSK = 'sk'\nHK = 'customer'\nRK = 'order_id'\n"
    assert _probe(tmp_path, "return table.get_item(Key={PK: sub, SK: oid})", pre=pre) == []
    assert _probe(tmp_path, "return table.get_item(Key={HK: sub, RK: oid})", pre=pre, extra=_GOOD) == []
    _found(_probe(tmp_path, "return table.get_item(Key={HK: sub, RK: oid})", pre=pre, extra=_BAD))


# -- a second name for the dict, or another binding of the name --------------------------------

_SHARED = {
    "two_aliases": "key = {'customer': sub, 'order_id': oid}\na = key\nb = key\na['customer'] = sub\n"
                   "b['customer'] = body['c']\ntable.delete_item(Key=key)",
    "chained_assignment": "key = other = {'customer': sub, 'order_id': oid}\nother['customer'] = body['c']\n"
                          "table.delete_item(Key=key)",
    "either_of_two": "key = {'customer': sub, 'order_id': oid}\nk = key or {}\nk['customer'] = body['c']\n"
                     "table.delete_item(Key=key)",
    "loop_target": "item = {'customer': sub, 'order_id': oid}\nfor item in body['l']:\n"
                   "    table.put_item(Item=item)",
    "with_target": "item = {'customer': sub, 'order_id': oid}\nwith opened(body) as item:\n"
                   "    table.put_item(Item=item)",
    "other_call_item_keyword": "item = {'customer': sub, 'order_id': oid}\nfill(Item=item, data=body)\n"
                               "table.put_item(Item=item)",
    "locals": "key = {'customer': sub, 'order_id': oid}\nlocals()['key']['customer'] = body['c']\n"
              "table.delete_item(Key=key)",
    "two_returns": "table.delete_item(Key=mk(body, sub, oid))",
}


@pytest.mark.parametrize("call", _SHARED.values(), ids=_SHARED)
def test_a_dict_that_other_code_can_change_is_not_proven(tmp_path, call):
    pre = ("def mk(b, s, o):\n    if b.get('c'):\n        return {'customer': b['c'], 'order_id': o}\n"
           "    return {'customer': s, 'order_id': o}\n")
    _found(_probe(tmp_path, call, pre=pre, extra=_GOOD))


def test_a_parameter_bound_again_on_one_path_is_not_proven(tmp_path):
    pre = ("def drop(table, sub, oid, key):\n    if not key:\n        key = {'customer': sub, 'order_id': oid}\n"
           "    table.delete_item(Key=key)\n")
    _found(_probe(tmp_path, "drop(table, sub, oid, body.get('key'))", pre=pre, extra=_GOOD))


@pytest.mark.parametrize("files", [
    {"tests/main.tf": _tf("customer", "order_id")},
    {**_GOOD, "db.py": "import os\nos.environ |= {'TABLE': 'x'}\n"},
], ids=["test_folder", "environment_merged"])
def test_a_table_the_project_does_not_prove_is_unknown(tmp_path, files):
    env = 'resource "aws_lambda_function" "f" {\n  environment {\n    variables = { TABLE = "orders" }\n  }\n}\n'
    name = "'orders'"
    if "db.py" in files:
        name, files = "os.environ['TABLE']", {**files, "main.tf": _tf("customer", "order_id", env=env)}
    _found(_probe(tmp_path, _GET, name, extra=files))
