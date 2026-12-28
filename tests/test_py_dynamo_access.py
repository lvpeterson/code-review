"""DynamoDB ownership in Lambda: a dict handed to other code, batch and transact calls, tenant claims,
and keys that must not be a sure finding."""
import pytest

from tests.test_py_object_authz import _authz, run

_HEAD = ("import os, json, uuid, copy, logging\nimport boto3\nfrom boto3.dynamodb.conditions import Key, Attr\n"
         "logger = logging.getLogger()\n"
         "dynamodb = boto3.resource('dynamodb')\ntable = dynamodb.Table('orders')\n"
         "client = boto3.client('dynamodb')\n")


def _found(tmp_path, call, pre="", extra=None):
    body = "".join(f"    {line}\n" for line in call.split("\n"))
    code = (_HEAD + pre + "def handler(event, context):\n    oid = event['pathParameters']['id']\n"
            "    body = json.loads(event['body'])\n"
            "    claims = event['requestContext']['authorizer']['claims']\n"
            "    sub = claims['sub']\n" + body + "    return {'statusCode': 204}\n")
    found = run(tmp_path, {"fn.py": code, **(extra or {})}, "lambda")
    return [(x.severity, x.confidence) for x in _authz(found)]


def _review(got):
    assert got and all(confidence == "REVIEW" for _severity, confidence in got), got


def _tf(hash_key, range_key, name="orders"):
    return (f'resource "aws_dynamodb_table" "t" {{\n  name = "{name}"\n  hash_key = "{hash_key}"\n'
            f'  range_key = "{range_key}"\n}}\n')


_SCHEMA = {"main.tf": _tf("user_id", "order_id")}

# -- 1: a dict that leaves the function's sight --------------------------------------------

_HELPERS = """
def apply_fields(target, fields):
    for k, v in fields.items():
        target[k] = v

def hand_on(target, fields):
    apply_fields(target, fields)

def give_back(target, fields):
    target.update(fields)
    return target

class Repo:
    def fill(self, target, fields):
        target.update(fields)
"""
_PUT = "item = {'user_id': sub, 'order_id': str(uuid.uuid4())}\n%s\ntable.put_item(Item=item)"
_GET = "key = {'user_id': sub}\n%s\nreturn table.get_item(Key=key)"
_DEL = "key = {'user_id': sub}\n%s\ntable.delete_item(Key=key)"
_WRITES = {
    "positional": "apply_fields(D, body)",
    "keyword": "apply_fields(fields=body, target=D)",
    "two_deep": "hand_on(D, body)",
    "returned": "D = give_back(D, body)",
    "returned_other_name": "other = give_back(D, {})\nother.update(body)",
    "method": "Repo().fill(D, body)",
    "update": "D.update(body)",
    "dict_update": "dict.update(D, body)",
    "bound_update": "merge = D.update\nmerge(body)",
    "setitem": "D.__setitem__(body['f'], body['v'])",
    "setdefault": "D.setdefault(body['f'], body['v'])",
    "in_place_or": "D |= body",
    "alias": "other = D\nother.update(body)",
    "alias_store": "other = D\nother[body['f']] = body['v']",
    "tuple_target": "D['user_id'], extra = body['u'], 1",
    "loop_target": "for D['user_id'] in body['l']:\n    pass",
    "unread_code": "enrich(D)",
    "stored_in_an_object": "Repo().pending = D\nenrich()",
}


@pytest.mark.parametrize("step", _WRITES.values(), ids=_WRITES)
@pytest.mark.parametrize("shape,name", [(_PUT, "item"), (_GET, "key"), (_DEL, "key")], ids=["put", "get", "delete"])
def test_a_dict_other_code_writes_client_data_into_is_reported(tmp_path, step, shape, name):
    got = _found(tmp_path, shape % step.replace("D", name), _HELPERS)
    assert got, got


@pytest.mark.parametrize("extra", [{}, _SCHEMA], ids=["no_schema", "schema"])
def test_a_helper_writing_client_data_is_reported_with_and_without_a_schema(tmp_path, extra):
    _review(_found(tmp_path, _PUT % "apply_fields(item, body)", _HELPERS, extra))


def test_an_imported_helper_is_read(tmp_path):
    got = _found(tmp_path, _DEL % "apply_fields(key, event['pathParameters'])",
                 "from util import apply_fields\n", {"util.py": _HELPERS})
    _review(got)


def test_an_imported_helper_writing_only_server_values_stays_clean(tmp_path):
    util = "import time\ndef stamp(item):\n    item['created'] = int(time.time())\n"
    assert _found(tmp_path, _PUT % "stamp(item)", "from util import stamp\n", {"util.py": util}) == []


def test_a_copied_template_updated_with_the_body_is_reported(tmp_path):
    _review(_found(tmp_path, "item = copy.deepcopy(TPL)\nitem['user_id'] = sub\nitem.update(body)\n"
                             "table.put_item(Item=item)", "TPL = {'kind': 'order'}\n"))


def test_a_module_dict_updated_with_the_body_is_reported(tmp_path):
    _review(_found(tmp_path, "TPL.update(body)\ntable.put_item(Item=TPL)", "TPL = {'kind': 'order'}\n"))


def test_a_dict_updated_by_the_caller_of_the_writing_helper_is_reported(tmp_path):
    pre = "def save(row):\n    table.put_item(Item=row)\n"
    _review(_found(tmp_path, "item = {'user_id': sub}\nitem.update(body)\nsave(item)", pre))


def test_a_dict_built_and_updated_in_a_helper_is_reported(tmp_path):
    pre = "def make(sub, body):\n    key = {'user_id': sub}\n    key.update(body)\n    return key\n"
    _review(_found(tmp_path, "table.delete_item(Key=make(sub, body))", pre))
    _review(_found(tmp_path, "key = make(sub, body)\ntable.delete_item(Key=key)", pre))


def test_a_spread_of_an_updated_dict_is_reported(tmp_path):
    _review(_found(tmp_path, "base = {'user_id': sub}\nbase.update(body)\ntable.delete_item(Key={**base})"))


def test_values_of_a_condition_updated_with_the_body_do_not_clear(tmp_path):
    _review(_found(tmp_path, "values = {':u': sub}\nvalues.update(body)\n"
                             "table.query(KeyConditionExpression='user_id = :u', ExpressionAttributeValues=values)"))


def test_params_whose_key_is_updated_are_reported(tmp_path):
    _review(_found(tmp_path, "key = {'user_id': sub}\nparams = {'Key': key}\nkey.update(body)\n"
                             "table.delete_item(**params)"))


_CLAIMS = {
    "alias_updated": "c = claims\nc.update(body)\ntable.delete_item(Key={'user_id': c['sub']})",
    "original_read": "c = claims\nc.update(body)\ntable.delete_item(Key={'user_id': claims['sub']})",
    "helper": "apply_fields(claims, body)\ntable.delete_item(Key={'user_id': claims.get('sub')})",
    "get": "c = claims\nc.update(body)\nreturn table.get_item(Key={'user_id': c['sub']})",
}


@pytest.mark.parametrize("call", _CLAIMS.values(), ids=_CLAIMS)
def test_claims_the_client_can_write_over_are_not_the_user(tmp_path, call):
    assert _found(tmp_path, call, _HELPERS)


_CLEAN_HANDLING = {
    "logged": "logger.info(D)\nprint(json.dumps(D))",
    "validated": "check(D)",
    "read_by_a_helper": "describe(D)",
    "stamped": "stamp(D)",
    "constant_field": "D['status'] = 'new'",
    "constant_update": "D.update({'status': 'new'})",
    "copied": "other = dict(D)\nother.update(body)",
    "deep_copied": "other = copy.deepcopy(D)\napply_fields(other, body)",
    "spread": "other = {**D, **body}",
    "claims_logged": "log_claims(claims)\nenrich(claims)",
    "after_the_call": "",
}
_READERS = _HELPERS + """
def check(d):
    for name in ('user_id',):
        if name not in d:
            raise ValueError(name)

def describe(d):
    logger.info('row %s', d.get('user_id'))

def stamp(d):
    d['created'] = 'now'

def log_claims(c):
    logger.info(c.get('sub'))
"""


@pytest.mark.parametrize("step", _CLEAN_HANDLING.values(), ids=_CLEAN_HANDLING)
def test_handling_that_cannot_write_client_data_stays_clean(tmp_path, step):
    call = "key = {'user_id': sub}\n%s\ntable.delete_item(Key=key)\napply_fields(key, body)" % step.replace("D", "key")
    assert _found(tmp_path, call, _READERS) == []


def test_client_data_beside_a_read_helper_keeps_the_proof(tmp_path):
    call = "item = {'user_id': sub, 'id': str(uuid.uuid4()), 'note': body['note']}\n%stable.put_item(Item=item)"
    assert _found(tmp_path / "a", call % "stamp(item)\n", _READERS, {"main.tf": _tf("user_id", "id")}) \
        == _found(tmp_path / "b", call % "", _READERS, {"main.tf": _tf("user_id", "id")}) == []
