"""DynamoDB ownership in Lambda: a dict handed to other code, batch and transact calls, tenant claims,
and keys that must not be a sure finding."""
import pytest

from checks.py import rulebase, rules_object
from tests.test_py_object_authz import _authz, run

_HEAD = ("import os, json, uuid, copy, logging\nimport boto3\nfrom boto3.dynamodb.conditions import Key, Attr\n"
         "logger = logging.getLogger()\n"
         "dynamodb = boto3.resource('dynamodb')\ntable = dynamodb.Table('orders')\n"
         "client = boto3.client('dynamodb')\n")


@pytest.fixture(autouse=True)
def _no_rule_fails(monkeypatch):
    """A rule that raises is skipped, which would pass every test that expects no finding."""
    def strict(project, funcs, *args):
        return [f for fn in funcs for f in fn(project, *args)]
    monkeypatch.setattr(rulebase, "run", strict)

    def raised(project, ep, sites, error):
        raise error
    monkeypatch.setattr(rules_object, "_handler_failed", raised)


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
    "vars_of_another": "seen = vars(context)",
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


# -- 2: batch and transact calls -------------------------------------------------------------

_BULK = {
    "batch_get": "dynamodb.batch_get_item(RequestItems={'orders': {'Keys': [{'order_id': oid}]}})",
    "batch_get_typed": "client.batch_get_item(RequestItems={'orders': {'Keys': [{'order_id': {'S': oid}}]}})",
    "batch_get_comprehension": "dynamodb.batch_get_item(RequestItems={'orders': "
                               "{'Keys': [{'order_id': i} for i in body['ids']]}})",
    "batch_get_built": "keys = []\nfor i in body['ids']:\n    keys.append({'order_id': i})\n"
                       "request = {'orders': {'Keys': keys}}\ndynamodb.batch_get_item(RequestItems=request)",
    "batch_get_unread_keys": "dynamodb.batch_get_item(RequestItems={'orders': {'Keys': body['keys']}})",
    "batch_get_unread_request": "dynamodb.batch_get_item(RequestItems=body['r'])",
    "batch_get_built_elsewhere": "dynamodb.batch_get_item(RequestItems=build(body['ids']))",
    "batch_get_table_variable": "name = os.environ['T']\ndynamodb.batch_get_item(RequestItems="
                                "{name: {'Keys': [{'order_id': oid}]}})",
    "batch_put": "dynamodb.batch_write_item(RequestItems={'orders': [{'PutRequest': {'Item': {'id': oid}}}]})",
    "batch_delete": "client.batch_write_item(RequestItems={'orders': "
                    "[{'DeleteRequest': {'Key': {'order_id': {'S': oid}}}}]})",
    "batch_delete_comprehension": "dynamodb.batch_write_item(RequestItems={'orders': "
                                  "[{'DeleteRequest': {'Key': {'order_id': i}}} for i in body['ids']]})",
    "batch_put_updated": "item = {'user_id': sub}\nitem.update(body)\n"
                         "dynamodb.batch_write_item(RequestItems={'orders': [{'PutRequest': {'Item': item}}]})",
    "transact_get": "client.transact_get_items(TransactItems=[{'Get': {'TableName': 'orders', "
                    "'Key': {'order_id': {'S': oid}}}}])",
    "transact_delete": "client.transact_write_items(TransactItems=[{'Delete': {'TableName': 'orders', "
                       "'Key': {'order_id': {'S': oid}}}}])",
    "transact_update": "client.transact_write_items(TransactItems=[{'Update': {'TableName': 'orders', "
                       "'Key': {'order_id': {'S': oid}}, 'UpdateExpression': 'SET a = :a'}}])",
    "transact_put_second": "client.transact_write_items(TransactItems=[{'Put': {'TableName': 'log', "
                           "'Item': {'id': {'S': str(uuid.uuid4())}}}}, {'Put': {'TableName': 'orders', "
                           "'Item': {'id': {'S': oid}}}}])",
    "transact_appended": "ops = []\nfor i in body['ids']:\n    ops.append({'Delete': {'TableName': 'orders', "
                         "'Key': {'order_id': {'S': i}}}})\nclient.transact_write_items(TransactItems=ops)",
    "transact_unread": "client.transact_write_items(TransactItems=body['ops'])",
    "transact_unread_entry": "client.transact_write_items(TransactItems=[make(oid)])",
    "resource_meta_client": "dynamodb.meta.client.transact_write_items(TransactItems=[{'Delete': "
                            "{'TableName': 'orders', 'Key': {'order_id': oid}}}])",
}


@pytest.mark.parametrize("call", _BULK.values(), ids=_BULK)
def test_batch_and_transact_calls_by_a_client_key_are_reported(tmp_path, call):
    _review(_found(tmp_path, call))


_BULK_CLEAN = {
    "own_keys": "dynamodb.batch_get_item(RequestItems={'orders': {'Keys': [{'user_id': sub}]}})",
    "own_keys_typed": "client.batch_get_item(RequestItems={'orders': {'Keys': [{'user_id': {'S': sub}}]}})",
    "own_and_chosen": "dynamodb.batch_get_item(RequestItems={'orders': "
                      "{'Keys': [{'user_id': sub, 'order_id': i} for i in body['ids']]}})",
    "own_built": "keys = []\nfor i in body['ids']:\n    keys.append({'user_id': sub, 'order_id': i})\n"
                 "dynamodb.batch_get_item(RequestItems={'orders': {'Keys': keys}})",
    "server_keys": "dynamodb.batch_get_item(RequestItems={'orders': {'Keys': [{'id': 'settings'}]}})",
    "server_unread": "dynamodb.batch_write_item(RequestItems=build())",
    "retried": "request = {'orders': {'Keys': [{'user_id': sub}]}}\nwhile request:\n"
               "    got = dynamodb.batch_get_item(RequestItems=request)\n"
               "    request = got.get('UnprocessedKeys')",
    "retried_direct": "got = dynamodb.batch_get_item(RequestItems={'orders': {'Keys': [{'user_id': sub}]}})\n"
                      "while got['UnprocessedKeys']:\n"
                      "    got = dynamodb.batch_get_item(RequestItems=got['UnprocessedKeys'])",
    "own_delete": "client.batch_write_item(RequestItems={'orders': "
                  "[{'DeleteRequest': {'Key': {'user_id': {'S': sub}, 'order_id': {'S': oid}}}}]})",
    "own_transact": "client.transact_write_items(TransactItems=[{'Delete': {'TableName': 'orders', "
                    "'Key': {'user_id': {'S': sub}, 'order_id': {'S': oid}}}}])",
    "condition": "client.transact_write_items(TransactItems=[{'Delete': {'TableName': 'orders', "
                 "'Key': {'order_id': {'S': oid}}, 'ConditionExpression': 'owner = :u', "
                 "'ExpressionAttributeValues': {':u': {'S': sub}}}}])",
}


@pytest.mark.parametrize("call", _BULK_CLEAN.values(), ids=_BULK_CLEAN)
def test_batch_and_transact_calls_by_the_users_key_are_clean(tmp_path, call):
    assert _found(tmp_path, call) == []


@pytest.mark.parametrize("name", ["resource", "client", "condition"])
def test_a_bulk_entry_is_judged_with_the_tables_schema(tmp_path, name):
    key = "'Key': {'order_id': oid, 'customer': sub}"
    call = {"resource": "dynamodb.batch_get_item(RequestItems={'orders': {'Keys': [{'order_id': oid, "
                        "'customer': sub}]}})",
            "client": "client.transact_write_items(TransactItems=[{'Delete': {'TableName': 'orders', %s}}])" % key,
            "condition": "client.transact_write_items(TransactItems=[{'Delete': {'TableName': 'orders', %s, "
                         "'ConditionExpression': Attr('customer').eq(sub)}}])" % key}[name]
    assert _found(tmp_path / "good", call, extra={"main.tf": _tf("customer", "order_id")}) == []
    _review(_found(tmp_path / "bad", call, extra={"main.tf": _tf("order_id", "customer")}))


def test_a_bulk_put_of_the_users_item_is_judged_like_a_put(tmp_path):
    item = "{'user_id': sub, 'id': body['id']}"
    single = _found(tmp_path / "a", f"table.put_item(Item={item})")
    bulk = _found(tmp_path / "b", "dynamodb.batch_write_item(RequestItems={'orders': "
                                  f"[{{'PutRequest': {{'Item': {item}}}}}]}})")
    assert single == bulk != []


def test_the_note_no_longer_lists_batch_and_transact_as_unchecked(tmp_path):
    from checks.py.project import clear_project_cache
    from tests.pytaint import run_results
    code = ("import boto3\nclient = boto3.client('dynamodb')\ndef handler(event, context):\n"
            "    client.batch_get_item(RequestItems={})\n    client.execute_statement(Statement='x')\n")
    clear_project_cache()
    notes = [n for r in run_results(tmp_path, {"fn.py": code}, ["lambda"]) for n in r.notes]
    note = next(n for n in notes if n.startswith("DynamoDB limits"))
    assert "1 DynamoDB call (PartiQL, scan or paginator)" in note, note


# -- 3: a tenant or account claim is many users' ----------------------------------------------

_T = "tenant = claims['custom:tenant_id']\n"
_SHARED = {
    "get": "return table.get_item(Key={'tenant_id': tenant, 'user_id': body['user_id']})",
    "delete": "table.delete_item(Key={'tenant_id': tenant, 'user_id': body['user_id']})",
    "update": "table.update_item(Key={'tenant_id': tenant, 'owner_id': body['o']}, UpdateExpression='x')",
    "put": "table.put_item(Item={'tenant_id': tenant, 'user_id': body['user_id']})",
    "pk": "table.delete_item(Key={'pk': tenant, 'user_id': body['user_id']})",
    "fstring": "table.delete_item(Key={'tenant_id': f'T#{tenant}', 'userId': oid})",
    "inline": "table.delete_item(Key={'org': claims.get('org_id'), 'email': body['email']})",
    "account_query": "return table.query(KeyConditionExpression='account_id = :a AND user_id = :u', "
                     "ExpressionAttributeValues={':a': claims['account_id'], ':u': body['u']})",
    "query_objects": "return table.query(KeyConditionExpression=Key('account_id').eq(tenant) "
                     "& Key('user_id').eq(body['u']))",
    "query_filter": "return table.query(KeyConditionExpression='tenant_id = :t', FilterExpression='user_id = :u', "
                    "ExpressionAttributeValues={':t': tenant, ':u': body['u']})",
    "condition": "table.delete_item(Key={'user_id': body['u']}, "
                 "ConditionExpression=Attr('tenant_id').eq(tenant))",
    "condition_text": "table.delete_item(Key={'user_id': body['u']}, ConditionExpression='tenant_id = :t', "
                      "ExpressionAttributeValues={':t': tenant})",
    "spread": "table.delete_item(Key={**event['pathParameters'], 'tenant_id': tenant})",
    "batch": "dynamodb.batch_get_item(RequestItems={'orders': "
             "{'Keys': [{'tenant_id': tenant, 'user_id': u} for u in body['users']]}})",
}


@pytest.mark.parametrize("call", _SHARED.values(), ids=_SHARED)
def test_a_tenant_claim_beside_a_client_chosen_user_is_for_review(tmp_path, call):
    _review(_found(tmp_path, _T + call))


@pytest.mark.parametrize("call", ["get", "delete", "put", "pk"])
def test_a_schema_with_the_tenant_as_partition_does_not_clear_a_client_user(tmp_path, call):
    name = "pk" if call == "pk" else "tenant_id"
    _review(_found(tmp_path, _T + _SHARED[call], extra={"main.tf": _tf(name, "user_id")}))


_SHARED_CLEAN = {
    "ordinary_id": "table.delete_item(Key={'tenant_id': tenant, 'order_id': oid})",
    "ordinary_id_get": "return table.get_item(Key={'tenant_id': tenant, 'order_id': oid})",
    "own_user": "table.delete_item(Key={'tenant_id': tenant, 'user_id': sub})",
    "both_in_one": "table.delete_item(Key={'pk': f'{tenant}#{sub}', 'user_id': body['u']})",
    "own_filter": "return table.query(KeyConditionExpression='tenant_id = :t', FilterExpression='user_id = :u', "
                  "ExpressionAttributeValues={':t': tenant, ':u': sub})",
    "tenant_alone": "return table.query(KeyConditionExpression=Key('tenant_id').eq(tenant))",
}


@pytest.mark.parametrize("call", _SHARED_CLEAN.values(), ids=_SHARED_CLEAN)
def test_tenant_isolation_and_the_users_own_id_stay_clean(tmp_path, call):
    assert _found(tmp_path, _T + call) == []


# -- 4: no sure finding where the user is in every binding, or verified by the handler -----------

_TWICE = {
    "branches": "if body.get('x'):\n    key = {'user_id': sub, 'order_id': oid}\nelse:\n"
                "    key = {'user_id': sub, 'order_id': 'latest'}\nreturn table.get_item(Key=key)",
    "reused": "key = {'user_id': sub, 'order_id': oid}\nreturn table.get_item(Key=key)\n"
              "key = {'user_id': sub, 'profile': 'main'}\nreturn table.get_item(Key=key)",
}


@pytest.mark.parametrize("call", _TWICE.values(), ids=_TWICE)
def test_a_key_bound_twice_with_the_user_in_each_is_not_sure(tmp_path, call):
    assert all(confidence == "REVIEW" for _s, confidence in _found(tmp_path, call))


def test_a_key_bound_twice_without_the_user_in_one_stays_sure(tmp_path):
    got = _found(tmp_path, "if body.get('x'):\n    key = {'user_id': sub}\nelse:\n    key = {'user_id': oid}\n"
                           "return table.get_item(Key=key)")
    assert any(confidence in (None, "") for _s, confidence in got), got


_DECODE = "u = jwt.decode(event['headers']['authorization'], os.environ['K'], algorithms=['HS256'])['sub']\n"
_OWN = {
    "get": "return table.get_item(Key={'user_id': u})",
    "get_two": "return table.get_item(Key={'user_id': u, 'order_id': oid})",
    "delete": "table.delete_item(Key={'user_id': u, 'order_id': oid})",
    "put": "table.put_item(Item={'pk': u, 'note': body['n']})",
}


@pytest.mark.parametrize("call", _OWN.values(), ids=_OWN)
def test_a_token_the_handler_verifies_is_the_user(tmp_path, call):
    got = _found(tmp_path, _DECODE + call, "import jwt\n")
    assert all(confidence == "REVIEW" for _s, confidence in got), got
    assert call.startswith("table.put") or got == []


def test_a_token_verified_in_a_helper_is_the_user(tmp_path):
    pre = ("import jwt\ndef who(event):\n    token = event['headers']['authorization']\n"
           "    claims = jwt.decode(token, os.environ['K'], algorithms=['RS256'])\n    return claims.get('sub')\n")
    assert _found(tmp_path, "return table.get_item(Key={'user_id': who(event)})", pre) == []


_UNVERIFIED = {
    "no_key": "jwt.decode(token, algorithms=['HS256'])",
    "no_algorithms": "jwt.decode(token, K)",
    "off": "jwt.decode(token, K, algorithms=['HS256'], options={'verify_signature': False})",
    "options_variable": "jwt.decode(token, K, algorithms=['HS256'], options=OPTS)",
    "none_algorithm": "jwt.decode(token, K, algorithms=['none'])",
    "client_key": "jwt.decode(token, body['key'], algorithms=['HS256'])",
    "one_branch": "jwt.decode(token, K, algorithms=['HS256']) if body.get('x') else body",
    "unverified_claims": "jose.jwt.get_unverified_claims(token)",
}


@pytest.mark.parametrize("claims", _UNVERIFIED.values(), ids=_UNVERIFIED)
def test_a_token_that_is_not_verified_is_not_the_user(tmp_path, claims):
    got = _found(tmp_path, f"token = event['headers']['authorization']\nc = {claims}\n"
                           "table.delete_item(Key={'user_id': c['sub']})", "import jwt, jose.jwt\nK = 'k'\n")
    assert got, got


def test_verified_claims_the_client_writes_over_are_not_the_user(tmp_path):
    assert _found(tmp_path, "c = jwt.decode(event['headers']['authorization'], os.environ['K'], "
                            "algorithms=['HS256'])\nc.update(body)\ntable.delete_item(Key={'user_id': c['sub']})",
                  "import jwt\n")


# -- 5: columns that name the owner only when they hold the matching claim -----------------------

_NAMED = [("username", "cognito:username"), ("username", "username"), ("email", "email"), ("uid", "sub"),
          ("uid", "uid"), ("user_sub", "sub"), ("userSub", "sub"), ("cognito_sub", "sub")]


@pytest.mark.parametrize("name,claim", _NAMED, ids=[f"{n}-{c}" for n, c in _NAMED])
def test_an_owner_name_holding_the_matching_claim_is_accepted(tmp_path, name, claim):
    key = f"{{'{name}': claims['{claim}'], 'note_id': oid}}"
    assert _found(tmp_path / "g", f"return table.get_item(Key={key})") == []
    assert _found(tmp_path / "d", f"table.delete_item(Key={key})") == []


@pytest.mark.parametrize("name,claim", [("email", "sub"), ("username", "sub"), ("uid", "custom:tenant_id"),
                                        ("user_sub", "email"), ("cognito_sub", "name")])
def test_an_owner_name_holding_another_claim_is_review(tmp_path, name, claim):
    _review(_found(tmp_path, f"table.delete_item(Key={{'{name}': claims['{claim}'], 'note_id': oid}})"))


# -- 1: probes of the rule --------------------------------------------------------------------

_HELD = """
class Svc:
    def save(self, sub, body):
        self.item = {'user_id': sub}
        self.item.update(body)
        table.put_item(Item=self.item)

    def remove(self, sub, body):
        self.key = {'user_id': sub}
        self.merge(body)
        table.delete_item(Key=self.key)

    def merge(self, body):
        self.key.update(body)

def fill_from_event(target, event):
    target.update(json.loads(event['body']))
"""
_PROBES = {
    "attribute_update": "Svc().save(sub, body)",
    "attribute_method": "Svc().remove(sub, body)",
    "starred": "k = {'user_id': sub}\nfill_from_event(*[k, event])\ntable.delete_item(Key=k)",
    "params_nested": "p = {'Key': {'user_id': sub}}\np['Key'].update(body)\ntable.delete_item(**p)",
    "params_helper": "p = {'Key': {'user_id': sub}}\napply_fields(p['Key'], body)\ntable.delete_item(**p)",
    "params_alias": "k = {'user_id': sub}\np = {'Key': k}\nq = p['Key']\nq.update(body)\ntable.delete_item(Key=k)",
    "in_a_list": "k = {'user_id': sub}\nfor d in [k]:\n    d.update(body)\ntable.delete_item(Key=k)",
    "item_updated_after_it_is_listed": "item = {'user_id': sub}\nops = [{'PutRequest': {'Item': item}}]\n"
                                       "item.update(body)\ndynamodb.batch_write_item(RequestItems={'orders': ops})",
}


@pytest.mark.parametrize("call", _PROBES.values(), ids=_PROBES)
def test_a_dict_reached_another_way_is_reported(tmp_path, call):
    _review(_found(tmp_path, call, _HELPERS + _HELD))


def test_params_that_are_only_read_stay_clean(tmp_path):
    call = ("params = {'Key': {'user_id': sub}}\nlogger.info(params['Key'])\n"
            "logger.info(params['Key']['user_id'])\ntable.delete_item(**params)")
    got = _found(tmp_path / "a", call)
    assert got == _found(tmp_path / "b", "params = {'Key': {'user_id': sub}}\ntable.delete_item(**params)")


# -- fix round: findings the code before this feature gave ---------------------------------------

_ROWS = ("order = {'user_id': sub, 'order_id': str(uuid.uuid4()), 'title': body['title']}\n"
         "audit = {'user_id': sub, 'order_id': 'AUDIT'}\n")
_TAKEN_OUT = {
    "loop": "rows = [order, audit]\nfor r in rows:\n    r.update(body['common'])",
    "inline_loop": "for r in [order, audit]:\n    r.update(body['common'])",
    "appended": "rows = []\nrows.append(order)\nfor r in rows:\n    r.update(body['common'])",
    "helper": "rows = [order, audit]\napply_rows(rows, body)",
    "values": "rows = {'o': order}\nfor r in rows.values():\n    r.update(body['common'])",
    "items": "rows = {'o': order}\nfor k, r in rows.items():\n    r.update(body[k])",
    "subscript": "rows = {'o': order, 'a': audit}\nrows['o'].update(body['common'])",
    "key_loop": "rows = {'o': order, 'a': audit}\nfor k in rows:\n    rows[k].update(body['common'])",
    "get": "rows = {'o': order}\nrows.get('o').update(body['common'])",
    "pop": "rows = [order]\nrows.pop().update(body['common'])",
    "comprehension": "rows = [order, audit]\n[r.update(body['common']) for r in rows]",
    "enumerate": "for i, r in enumerate([order]):\n    r.update(body['common'])",
    "enumerate_pair": "for pair in enumerate([order]):\n    pair[1].update(body['common'])",
    "tuple": "for r in tuple([order]):\n    r.update(body['common'])",
    "sorted": "for r in sorted([order], key=str):\n    r.update(body['common'])",
    "list_index": "list([order])[0].update(body['common'])",
    "copied_list": "rows = [order]\nmore = rows[:]\nmore[0].update(body['common'])",
    "added_lists": "rows = [order] + [audit]\nrows[0].update(body['common'])",
    "nested": "grid = [[order]]\nfor row in grid:\n    for r in row:\n        r.update(body['common'])",
    "spread_container": "rows = {'o': order}\ncopied = {**rows}\ncopied['o'].update(body['common'])",
    "next": "rows = [order]\nnext(iter(rows)).update(body['common'])",
    "setdefault": "rows = {}\nrows.setdefault('o', order).update(body['common'])",
    "zip": "for r, x in zip([order], body['l']):\n    r.update(x)",
    "stored_then_loop": "rows = {}\nrows['o'] = order\nfor r in rows.values():\n    r.update(body['common'])",
}
_ROW_HELPERS = "def apply_rows(rows, fields):\n    for r in rows:\n        r.update(fields)\n"


@pytest.mark.parametrize("step", _TAKEN_OUT.values(), ids=_TAKEN_OUT)
def test_a_dict_taken_out_of_a_container_and_changed_is_reported(tmp_path, step):
    _review(_found(tmp_path, _ROWS + step + "\ntable.put_item(Item=order)", _ROW_HELPERS))


_HELD_READ = {
    "loop_read": "for r in [order, audit]:\n    logger.info(r['order_id'])\n    print(r.get('title'))",
    "length": "rows = [order, audit]\nif len(rows) > 1:\n    logger.info(rows)",
    "sum": "total = 0\nfor r in [order]:\n    total += int(r['order_id'] == oid)",
    "fixed_write": "for r in [order, audit]:\n    r['status'] = 'new'",
    "value_read": "rows = {'o': order}\nlogger.info(rows['o']['title'].strip())",
    "dumped": "rows = [order]\nlogger.info(json.dumps(rows))\nnames = [r['title'] for r in rows]",
}


@pytest.mark.parametrize("step", _HELD_READ.values(), ids=_HELD_READ)
def test_a_dict_in_a_container_that_is_only_read_stays_clean(tmp_path, step):
    assert _found(tmp_path, _ROWS + step + "\ntable.put_item(Item=order)", extra=_SCHEMA) == []


_PARAMS = {
    "get": "params = {'Key': key}\nparams.get('Key').update(body)\nreturn table.get_item(Key=key)",
    "dict_keyword": "params = dict(Key=key)\nparams['Key'].update(body)\nreturn table.get_item(Key=key)",
    "dict_keyword_spread": "params = dict(Key=key)\nparams['Key'].update(body)\ntable.delete_item(**params)",
    "alias_in_loop": "for x in body['extra']:\n    table.delete_item(Key=key)\n    nxt = key\n"
                     "    nxt['user_id'] = x['user_id']",
}


@pytest.mark.parametrize("step", _PARAMS.values(), ids=_PARAMS)
def test_a_key_changed_through_params_or_a_second_name_is_reported(tmp_path, step):
    _review(_found(tmp_path, "key = {'user_id': sub, 'order_id': oid}\n" + step, extra=_SCHEMA))


@pytest.mark.parametrize("alg", ["body['alg']", "jwt.get_unverified_header(tok)['alg']"], ids=["body", "header"])
def test_an_algorithm_the_client_chooses_is_not_verification(tmp_path, alg):
    got = _found(tmp_path, "tok = event['headers']['authorization']\n"
                           f"c = jwt.decode(tok, os.environ['K'], algorithms=[{alg}])\n"
                           "table.delete_item(Key={'user_id': c['sub'], 'order_id': oid})", "import jwt\n")
    assert got, got
    sure = _found(tmp_path / "get", "tok = event['headers']['authorization']\n"
                                    f"c = jwt.decode(tok, os.environ['K'], algorithms=[{alg}])\n"
                                    "return table.get_item(Key={'user_id': c['sub'], 'order_id': oid})",
                  "import jwt\n")
    assert any(confidence in (None, "") for _s, confidence in sure), sure


# -- fix round: a written dict passed through an expression --------------------------------------

_SER = ("from decimal import Decimal\nfrom boto3.dynamodb.types import TypeSerializer\nser = TypeSerializer()\n"
        "def fill(d, b):\n    d.update(b)\n"
        "def typed(d):\n    return {k: ser.serialize(v) for k, v in d.items()}\n"
        "def rows(sub, b):\n    row = {'user_id': sub}\n    row.update(b)\n    yield row\n"
        "def params(sub, b):\n    p = {'Key': {'user_id': sub}}\n    p['Key'].update(b)\n    return p\n")
_FILLED = "item = {'user_id': sub, 'order_id': str(uuid.uuid4())}\nfill(item, body)\n"
_THROUGH = {
    "comprehension": "client.put_item(TableName='o', Item={k: ser.serialize(v) for k, v in item.items()})",
    "serialize_m": "client.put_item(TableName='o', Item=ser.serialize(item)['M'])",
    "decimal_round_trip": "table.put_item(Item=json.loads(json.dumps(item), parse_float=Decimal))",
    "unread_function": "table.put_item(Item=marshall(item))",
    "filtered": "table.put_item(Item={k: v for k, v in item.items() if v})",
    "new_name": "clean = {k: v for k, v in item.items() if v}\ntable.put_item(Item=clean)",
    "helper_comprehension": "client.put_item(TableName='o', Item=typed(item))",
    "copy_loop": "out = {}\nfor k, v in item.items():\n    out[k] = v\ntable.put_item(Item=out)",
    "generator": "for row in rows(sub, body):\n    table.put_item(Item=row)",
    "params_returned": "table.delete_item(**params(sub, body))",
    "params_returned_named": "p = params(sub, body)\ntable.delete_item(**p)",
    "batch": "dynamodb.batch_write_item(RequestItems={'orders': [{'PutRequest': {'Item': typed(item)}}]})",
}


@pytest.mark.parametrize("step", _THROUGH.values(), ids=_THROUGH)
def test_a_written_dict_passed_through_an_expression_is_reported(tmp_path, step):
    _review(_found(tmp_path, _FILLED + step, _SER))


_KEY_THROUGH = {
    "key_comprehension": "key = {k: str(v) for k, v in key.items()}\nreturn table.get_item(Key=key)",
    "key_typed": "return client.get_item(TableName='o', Key=typed(key))",
    "key_delete": "table.delete_item(Key=marshall(key))",
}


@pytest.mark.parametrize("step", _KEY_THROUGH.values(), ids=_KEY_THROUGH)
def test_a_written_key_passed_through_an_expression_is_reported(tmp_path, step):
    _review(_found(tmp_path, "key = {'user_id': sub}\nfill(key, body)\n" + step, _SER, _SCHEMA))


@pytest.mark.parametrize("step", ["client.put_item(TableName='o', Item={k: ser.serialize(v) for k, v in item.items()})",
                                  "table.put_item(Item=json.loads(json.dumps(item), parse_float=Decimal))",
                                  "client.put_item(TableName='o', Item=typed(item))",
                                  "out = {}\nfor k, v in item.items():\n    out[k] = v\ntable.put_item(Item=out)"],
                         ids=["comprehension", "decimal", "helper", "copy_loop"])
def test_an_unwritten_dict_passed_through_an_expression_stays_clean(tmp_path, step):
    call = "item = {'user_id': sub, 'order_id': str(uuid.uuid4())}\n" + step
    assert _found(tmp_path, call, _SER) == []


# -- fix round: a dict kept on an object ---------------------------------------------------------

_REC = """
class Rec:
    def __init__(self, u):
        self.item = {'user_id': u, 'order_id': str(uuid.uuid4())}
    def apply(self, b):
        self.item.update(b)
        return self
    def save(self):
        table.put_item(Item=self.item)
    def to_item(self):
        return self.item
    def stamp(self):
        self.item['created'] = 'now'

class Work:
    def __init__(self):
        self.items = []
    def add(self, i):
        self.items.append({'Delete': {'TableName': 'orders', 'Key': {'order_id': {'S': i}}}})
    def commit(self):
        client.transact_write_items(TransactItems=self.items)
"""
_OBJECTS = {
    "apply_save": "r = Rec(sub)\nr.apply(body)\nr.save()",
    "attribute": "r = Rec(sub)\nr.apply(body)\ntable.put_item(Item=r.item)",
    "to_item": "r = Rec(sub)\nr.apply(body)\ntable.put_item(Item=r.to_item())",
    "from_outside": "r = Rec(sub)\nr.item.update(body)\nr.save()",
}


@pytest.mark.parametrize("call", _OBJECTS.values(), ids=_OBJECTS)
def test_an_attribute_dict_written_in_another_method_is_reported(tmp_path, call):
    _review(_found(tmp_path, call, _REC))


@pytest.mark.parametrize("call", ["r = Rec(sub)\nr.stamp()\nr.save()", "r = Rec(sub)\ntable.put_item(Item=r.to_item())",
                                  "r = Rec(sub)\nr.stamp()\ntable.put_item(Item=r.item)"],
                         ids=["stamped", "to_item", "attribute"])
def test_an_attribute_dict_the_client_cannot_write_stays_clean(tmp_path, call):
    assert _found(tmp_path, call, _REC) == []


# -- fix round: a request built in place, and batches of the caller's own keys ---------------------

_IN_PLACE = {
    "appended_keys": "req = {'orders': {'Keys': []}}\nfor i in body['ids']:\n"
                     "    req['orders']['Keys'].append({'order_id': i})\ndynamodb.batch_get_item(RequestItems=req)",
    "appended_writes": "req = {'orders': []}\nfor i in body['ids']:\n"
                       "    req['orders'].append({'DeleteRequest': {'Key': {'order_id': i}}})\n"
                       "dynamodb.batch_write_item(RequestItems=req)",
    "defaultdict": "req = defaultdict(list)\nfor i in body['ids']:\n"
                   "    req['orders'].append({'DeleteRequest': {'Key': {'order_id': i}}})\n"
                   "dynamodb.batch_write_item(RequestItems=req)",
    "setdefault": "req = {}\nfor i in body['ids']:\n"
                  "    req.setdefault('orders', {'Keys': []})['Keys'].append({'order_id': i})\n"
                  "dynamodb.batch_get_item(RequestItems=req)",
    "unit_of_work": "w = Work()\nw.add(oid)\nw.commit()",
    "filled_then_listed": "items = [{'user_id': sub, 'order_id': str(i)} for i in range(3)]\nfor it in items:\n"
                          "    fill(it, body)\ndynamodb.batch_write_item(RequestItems={'orders': "
                          "[{'PutRequest': {'Item': i}} for i in items]})",
    "unprocessed_from_body": "dynamodb.batch_get_item(RequestItems=body['UnprocessedKeys'])",
    "unprocessed_from_body_get": "dynamodb.batch_write_item(RequestItems=body.get('UnprocessedItems'))",
    "sliced_client_keys": "keys = [{'order_id': i} for i in body['ids']]\n"
                          "dynamodb.batch_get_item(RequestItems={'orders': {'Keys': keys[:100]}})",
    "client_keys_to_helper": "load([{'order_id': i} for i in body['ids']])",
    "client_keys_chunked": "for part in chunks([{'order_id': i} for i in body['ids']], 100):\n"
                           "    dynamodb.batch_get_item(RequestItems={'orders': {'Keys': part}})",
}
_BATCHES = ("from collections import defaultdict\n" + _REC + _SER +
            "def load(keys):\n    return dynamodb.batch_get_item(RequestItems={'orders': {'Keys': keys}})\n"
            "def tx(ops):\n    client.transact_write_items(TransactItems=ops)\n"
            "def chunks(rows, n):\n    for i in range(0, len(rows), n):\n        yield rows[i:i + n]\n")


@pytest.mark.parametrize("call", _IN_PLACE.values(), ids=_IN_PLACE)
def test_a_request_built_in_place_from_client_data_is_reported(tmp_path, call):
    _review(_found(tmp_path, call, _BATCHES))


_OWN_KEYS = "keys = [{'user_id': sub, 'order_id': i} for i in body['ids']]\n"
_GET_ALL = "dynamodb.batch_get_item(RequestItems={'orders': {'Keys': %s}})"
_OWN_BATCHES = {
    "slices": _OWN_KEYS + "for n in range(0, len(keys), 100):\n    " + _GET_ALL % "keys[n:n+100]",
    "first": _OWN_KEYS + _GET_ALL % "keys[:100]",
    "listed": _GET_ALL % "list([{'user_id': sub, 'order_id': i} for i in body['ids']])",
    "sorted": _OWN_KEYS + _GET_ALL % "sorted(keys, key=str)",
    "chunked": _OWN_KEYS + "for part in chunks(keys, 100):\n    " + _GET_ALL % "part",
    "helper": _OWN_KEYS + "load(keys)",
    "write_slices": "reqs = [{'PutRequest': {'Item': {'user_id': sub, 'order_id': str(uuid.uuid4())}}} "
                    "for t in body['titles']]\nfor n in range(0, len(reqs), 25):\n"
                    "    dynamodb.batch_write_item(RequestItems={'orders': reqs[n:n+25]})",
    "transact_helper": "tx([{'Delete': {'TableName': 'orders', 'Key': {'user_id': {'S': sub}, "
                       "'order_id': {'S': i}}}} for i in body['ids']])",
    "transact_typed_put": "item = {'user_id': sub, 'order_id': str(uuid.uuid4())}\n"
                          "client.transact_write_items(TransactItems=[{'Put': {'TableName': 'orders', "
                          "'Item': {k: ser.serialize(v) for k, v in item.items()}}}])",
}


@pytest.mark.parametrize("call", _OWN_BATCHES.values(), ids=_OWN_BATCHES)
def test_batches_of_the_callers_own_keys_stay_clean(tmp_path, call):
    assert _found(tmp_path, call, _BATCHES, _SCHEMA) == []


# -- fix round: a loaded row changed and written back ---------------------------------------------

_LOAD = "item = table.get_item(Key={'user_id': sub, 'order_id': oid})['Item']\n"
_REPLACED = {
    "update": "item.update(body)\ntable.put_item(Item=item)",
    "spread": "table.put_item(Item={**item, **body})",
    "rebound_spread": "item = {**item, **body}\ntable.put_item(Item=item)",
    "loop": "for k in body:\n    item[k] = body[k]\ntable.put_item(Item=item)",
    "key_attribute": "item['user_id'] = body['user_id']\ntable.put_item(Item=item)",
    "sort_key": "item['order_id'] = body['order_id']\ntable.put_item(Item=item)",
    "helper": "fill(item, body)\ntable.put_item(Item=item)",
    "helper_returns": "table.put_item(Item=merge(item, body))",
    "spread_key": "table.put_item(Item={**item, 'user_id': body['u']})",
    "delete_by_overwritten": "item['user_id'] = body['user_id']\n"
                             "table.delete_item(Key={'user_id': item['user_id'], 'order_id': oid})",
}
_MERGE = _SER + "def merge(a, b):\n    return {**a, **b}\n"


@pytest.mark.parametrize("extra", [{}, _SCHEMA], ids=["no_schema", "schema"])
@pytest.mark.parametrize("step", _REPLACED.values(), ids=_REPLACED)
def test_a_loaded_row_whose_key_the_client_can_replace_is_reported(tmp_path, step, extra):
    got = _found(tmp_path, _LOAD + step, _MERGE, extra)
    assert got, got


_WRITTEN_BACK = {
    "title": "item['title'] = body['title']\ntable.put_item(Item=item)",
    "title_update": "item.update({'title': body['title']})\ntable.put_item(Item=item)",
    "title_spread": "table.put_item(Item={**item, 'title': body['title']})",
    "fixed": "item['status'] = 'done'\ntable.put_item(Item=item)",
    "unchanged": "table.put_item(Item=item)",
    "checked": "if item['user_id'] != sub:\n    return {'statusCode': 403}\nitem['title'] = body['title']\n"
               "table.put_item(Item=item)",
}


@pytest.mark.parametrize("extra", [{}, _SCHEMA], ids=["no_schema", "schema"])
@pytest.mark.parametrize("step", _WRITTEN_BACK.values(), ids=_WRITTEN_BACK)
def test_a_loaded_row_with_its_key_kept_is_written_back_clean(tmp_path, step, extra):
    assert _found(tmp_path, _LOAD + step, _MERGE, extra) == []


# -- fix round: only a known claim is the user's own ----------------------------------------------

_OTHER_CLAIMS = ["custom:tenantid", "custom:organizationid", "custom:tid", "custom:merchant_id", "custom:shop_id",
                 "custom:school_id", "custom:clinic_id", "custom:client_id", "custom:role"]


@pytest.mark.parametrize("claim", _OTHER_CLAIMS)
def test_any_other_claim_is_shared(tmp_path, claim):
    key = f"{{'tenant_id': claims['{claim}'], 'user_id': body['user_id']}}"
    _review(_found(tmp_path / "g", f"return table.get_item(Key={key})"))
    _review(_found(tmp_path / "d", f"table.delete_item(Key={key})"))


@pytest.mark.parametrize("name", ["employee_id", "patient_id", "student_id", "driver_id", "author_id", "profile_id",
                                  "userEmail", "assignee"])
def test_a_person_column_is_known_by_its_words(tmp_path, name):
    _review(_found(tmp_path, f"table.delete_item(Key={{'tenant_id': claims['custom:tenant_id'], "
                             f"'{name}': body['v']}})"))


_PREFIXED = {
    "user": "f\"USER#{body['u']}\"", "owner": "'OWNER#' + body['u']", "member": "f\"MEMBER#{body['u']}\"",
}


@pytest.mark.parametrize("value", _PREFIXED.values(), ids=_PREFIXED)
def test_a_person_prefix_in_the_value_names_a_person(tmp_path, value):
    _review(_found(tmp_path, "table.delete_item(Key={'tenant_id': claims['custom:tenant_id'], "
                             f"'sk': {value}}})"))


@pytest.mark.parametrize("call", [
    "return table.query(KeyConditionExpression=Key('tenant_id').eq(claims['custom:tenant_id']), "
    "FilterExpression=Attr('user_id').eq(body['u']))",
    "return table.query(KeyConditionExpression=Key('tenant_id').eq(claims['custom:tenant_id']), "
    "FilterExpression=Attr('status').eq('open') & Attr('patient_id').eq(body['u']))"], ids=["one", "and"])
def test_an_attr_filter_is_read(tmp_path, call):
    _review(_found(tmp_path, call))


_OWN_CLAIMS = ["sub", "username", "cognito:username", "email", "uid", "user_id", "oid", "custom:user_id"]


@pytest.mark.parametrize("claim", _OWN_CLAIMS)
def test_an_own_id_claim_is_the_users(tmp_path, claim):
    assert _found(tmp_path, f"table.delete_item(Key={{'pk': claims['{claim}'], 'user_id': body['u']}})") == []


def test_a_tenant_beside_an_ordinary_id_or_prefix_stays_clean(tmp_path):
    key = "{'tenant_id': claims['custom:tenantid'], 'sk': f\"ORDER#{oid}\"}"
    assert _found(tmp_path, f"table.delete_item(Key={key})") == []


# -- fix round: unread library code adds only what it is given --------------------------------------

_LIBS = ("import sys, jsonschema, orjson, sentry_sdk, structlog\nimport json as js\nfrom pprint import pprint\n"
         "from aws_lambda_powertools import Logger, Tracer, Metrics\nfrom pydantic import BaseModel\n"
         "from models_lib import cache, always_merger, merge\nplog = Logger()\ntracer = Tracer()\n"
         "metrics = Metrics()\nS = {}\n"
         "class Model(BaseModel):\n    user_id: str = ''\n"
         "class Box:\n    pass\n")
_NEW = "item = {'user_id': sub, 'order_id': str(uuid.uuid4())}\n"
_LIBRARY = {
    "jsonschema": "jsonschema.validate(item, S)", "model": "Model.model_validate(item)",
    "append_keys": "plog.append_keys(item=item)", "metadata": "tracer.put_metadata('item', item)",
    "metrics": "metrics.add_metadata(key='item', value=item)", "bind": "structlog.get_logger().bind(item=item)",
    "pprint": "pprint(item)", "orjson": "orjson.dumps(item)", "alias": "js.dumps(item)",
    "context": "sentry_sdk.set_context('item', item)", "size": "sys.getsizeof(item)", "cache": "cache.get(item)",
    "stored_in_a_dict": "ctx = {}\nctx['order'] = item\nlogger.info(ctx)", "stored_on_an_object": "Box().last = item",
    "merged_with_server_data": "always_merger.merge(item, S)",
}


@pytest.mark.parametrize("step", _LIBRARY.values(), ids=_LIBRARY)
def test_a_library_given_only_the_dict_adds_nothing(tmp_path, step):
    assert _found(tmp_path, _NEW + step + "\ntable.put_item(Item=item)", _LIBS, _SCHEMA) == []


_LIBRARY_WITH_CLIENT = {
    "merger": "always_merger.merge(item, body)", "merge_returns": "item = merge(item, body)",
    "receiver": "o = Model(**body)\no.fill(item)", "keyword": "jsonschema.validate(item, defaults=body)",
    "project_callable": "cache.run(item, apply_rows)",
}


@pytest.mark.parametrize("step", _LIBRARY_WITH_CLIENT.values(), ids=_LIBRARY_WITH_CLIENT)
def test_a_library_given_the_clients_data_too_may_write_it(tmp_path, step):
    _review(_found(tmp_path, _NEW + step + "\ntable.put_item(Item=item)", _LIBS + _ROW_HELPERS, _SCHEMA))


_MISSING = {
    "undefined": ("", "enrich(item)", {}),
    "relative": ("from .gone import enrich\n", "enrich(item)", {}),
    "did_not_parse": ("from helpers import enrich\n", "enrich(item)", {"helpers.py": "def enrich(:\n"}),
}


@pytest.mark.parametrize("pre,step,extra", _MISSING.values(), ids=_MISSING)
def test_project_code_that_cannot_be_read_stays_review(tmp_path, pre, step, extra):
    _review(_found(tmp_path, _NEW + step + "\ntable.put_item(Item=item)", pre, {**_SCHEMA, **extra}))


# -- fix round: a key the server selects, and a key the caller passed ------------------------------

_KID = "t = event['headers']['authorization']\nkid = jwt.get_unverified_header(t)['kid']\n"
_SELECTED = {
    "subscript": "k = JWKS[kid]", "get": "k = JWKS.get(kid)",
    "next": "k = next(x for x in KEYS if x['kid'] == kid)", "helper": "k = pick(kid)",
    "client_method": "k = jwks.get_signing_key(kid).key",
    "built": "k = RSAAlgorithm.from_jwk(json.dumps(JWKS[kid]))",
}
_KEYSTORE = ("import jwt, requests\nfrom jwt.algorithms import RSAAlgorithm\nJWKS = {}\nKEYS = []\n"
             "jwks = jwt.PyJWKClient('https://idp.example.com/keys')\n"
             "def pick(kid):\n    return JWKS[kid]\n")


@pytest.mark.parametrize("step", _SELECTED.values(), ids=_SELECTED)
def test_a_key_selected_from_the_servers_collection_is_the_servers(tmp_path, step):
    got = _found(tmp_path, _KID + step + "\nc = jwt.decode(t, k, algorithms=['RS256'])\n"
                           "return table.get_item(Key={'user_id': c['sub'], 'order_id': oid})", _KEYSTORE)
    assert got == [], got


_CHOSEN = {
    "body": "k = body['k']", "header": "k = event['headers']['key']",
    "url": "k = requests.get(jwt.get_unverified_header(t)['jku']).json()['k']",
    "fallback": "k = JWKS.get(kid, body['k'])", "either": "k = JWKS[kid] if body.get('x') else body['k']",
}


@pytest.mark.parametrize("step", _CHOSEN.values(), ids=_CHOSEN)
def test_a_key_the_client_supplies_still_verifies_nothing(tmp_path, step):
    got = _found(tmp_path, _KID + step + "\nc = jwt.decode(t, k, algorithms=['RS256'])\n"
                           "return table.get_item(Key={'user_id': c['sub'], 'order_id': oid})", _KEYSTORE)
    assert any(confidence in (None, "") for _s, confidence in got), got


_REPO = ("class Repo:\n    def get(self, key):\n        return table.get_item(Key=key).get('Item')\n"
         "    def remove(self, key):\n        table.delete_item(Key=key)\n"
         "def twice(key):\n    return table.get_item(Key=key)\n"
         "def changed(key, b):\n    key.update(b)\n    return table.get_item(Key=key)\n")


@pytest.mark.parametrize("call", ["return Repo().get({'user_id': sub, 'order_id': oid})",
                                  "return Repo().get({'user_id': sub})",
                                  "key = {'user_id': sub, 'order_id': oid}\nreturn Repo().get(key)",
                                  "Repo().remove({'user_id': sub, 'order_id': oid})"],
                         ids=["two_parts", "user_only", "named", "delete"])
def test_a_key_the_caller_built_from_the_user_is_clean(tmp_path, call):
    assert _found(tmp_path, call, _REPO, _SCHEMA) == []


def test_a_key_the_caller_built_from_the_client_stays_sure(tmp_path):
    got = _found(tmp_path, "return Repo().get({'user_id': body['u'], 'order_id': oid})", _REPO, _SCHEMA)
    assert any(confidence in (None, "") for _s, confidence in got), got


def test_a_parameter_key_that_cannot_be_read_is_review(tmp_path):
    _review(_found(tmp_path, "return changed({'user_id': sub}, body)", _REPO, _SCHEMA))
    # One function called with the user's key and with the client's: the client's call is reported.
    assert _found(tmp_path / "two", "twice({'user_id': sub})\nreturn twice({'user_id': body['u']})", _REPO, _SCHEMA)


# -- fix round: what a list holds when an element of it is sent ------------------------------------

_ONE = "items = [{'user_id': sub, 'order_id': '1'}]\n"
_WRITER = ("def fill(d, b):\n    d.update(b)\n"
           "def write(rows):\n    dynamodb.batch_write_item(RequestItems={'orders': "
           "[{'PutRequest': {'Item': i}} for i in rows]})\n")
_ELEMENTS = {
    "indexed": _ONE + "items[0].update(body)\ntable.put_item(Item=items[0])",
    "gotten": "rows = {'a': {'user_id': sub}}\nrows['a'].update(body)\ntable.put_item(Item=rows.get('a'))",
    "appended_then_sent": "rows = []\nfor x in body['items']:\n    it = {'user_id': sub, 'order_id': str(uuid.uuid4())}\n"
                          "    fill(it, x)\n    rows.append(it)\nwrite(rows)",
    "stored_then_sent": "rows = {}\nit = {'user_id': sub}\nfill(it, body)\nrows['a'] = it\n"
                        "table.put_item(Item=rows['a'])",
}


@pytest.mark.parametrize("call", _ELEMENTS.values(), ids=_ELEMENTS)
def test_an_element_that_was_written_is_reported(tmp_path, call):
    _review(_found(tmp_path, call, _WRITER))


@pytest.mark.parametrize("call", [_ONE + "table.put_item(Item=items[0])",
                                  "rows = []\nit = {'user_id': sub, 'order_id': str(uuid.uuid4())}\nrows.append(it)\n"
                                  "write(rows)"], ids=["indexed", "appended"])
def test_an_element_nobody_wrote_stays_clean(tmp_path, call):
    assert _found(tmp_path, call, _WRITER, _SCHEMA) == []


# -- fix round: callables and results that are not read --------------------------------------------

_CTX = ("import contextlib, orjson\n"
        "class ctx:\n    def __init__(self, d):\n        self.d = d\n    def __enter__(self):\n        return self.d\n"
        "    def __exit__(self, *a):\n        pass\n")
_HANDED_OUT = {
    "lambda": "(lambda z: z.update(body['x']))(key)",
    "project_context": "with ctx(key) as w:\n    w['user_id'] = body['c']",
    "library_context": "with contextlib.nullcontext(key) as w:\n    w['user_id'] = body['c']",
    "library_result": "same = contextlib.nullcontext(key)\nwith same as w:\n    w.update(body)",
}


@pytest.mark.parametrize("step", _HANDED_OUT.values(), ids=_HANDED_OUT)
def test_a_dict_handed_out_by_a_callable_or_a_result_is_reported(tmp_path, step):
    _review(_found(tmp_path, "key = {'user_id': sub}\n" + step + "\ntable.delete_item(Key=key)", _CTX))


@pytest.mark.parametrize("step", ["logger.info(orjson.dumps(key).decode())",
                                  "with contextlib.nullcontext(key) as w:\n    logger.info(w['user_id'])"],
                         ids=["result_method", "context_read"])
def test_a_library_result_that_is_only_read_stays_clean(tmp_path, step):
    assert _found(tmp_path, "key = {'user_id': sub}\n" + step + "\ntable.delete_item(Key=key)", _CTX) == []


# -- fix round: other ways out of a container ----------------------------------------------------

_WAYS = {
    "helper_returns_element": "first([order]).update(body)",
    "helper_returns_holder": "keep(order)[0].update(body)",
    "class_attribute_list": "Held.put(order)\nfor r in Held.rows:\n    r.update(body)",
    "fromkeys": "m = dict.fromkeys(['a'], order)\nm['a'].update(body)",
    "max": "max([order], key=str).update(body)",
    "deque": "q = deque([order])\nq.popleft().update(body)",
    "while_pop": "q = [order]\nwhile q:\n    x = q.pop()\n    x.update(body)",
    "lambda_map": "list(map(lambda r: r.update(body), [order]))",
}
_WAY_HELPERS = ("from collections import deque\ndef first(rows):\n    return rows[0]\ndef keep(d):\n    return [d]\n"
                "class Held:\n    rows = []\n    @staticmethod\n    def put(d):\n        Held.rows.append(d)\n")


@pytest.mark.parametrize("step", _WAYS.values(), ids=_WAYS)
def test_another_way_out_of_a_container_is_followed(tmp_path, step):
    _review(_found(tmp_path, _ROWS + step + "\ntable.put_item(Item=order)", _WAY_HELPERS, _SCHEMA))


@pytest.mark.parametrize("step", ["first([order])", "logger.info(keep(order)[0]['title'])",
                                  "Held.put(order)\nfor r in Held.rows:\n    logger.info(r['title'])"],
                         ids=["element", "holder", "class_attribute"])
def test_a_helper_that_only_hands_the_dict_back_stays_clean(tmp_path, step):
    assert _found(tmp_path, _ROWS + step + "\ntable.put_item(Item=order)", _WAY_HELPERS, _SCHEMA) == []


@pytest.mark.parametrize("step", ["d{n}.update(body)", "d{n}['status'] = 'x'\nlogger.info(body)"],
                         ids=["written", "unwritten"])
@pytest.mark.parametrize("shape", ["d{i1} = d{i}", "d{i1} = {{**d{i}}}", "d{i1} = [d{i}]"], ids=["alias", "spread", "list"])
def test_a_long_chain_of_names_does_not_crash_the_rule(tmp_path, shape, step):
    chain = "\n".join(shape.format(i=i, i1=i + 1) for i in range(400))
    call = f"d0 = {{'user_id': sub}}\n{chain}\n{step.format(n=400)}\ntable.delete_item(Key=d0)"
    _found(tmp_path, call)
    got = _found(tmp_path / "bad", f"d0 = {{'user_id': body['u']}}\n{chain}\ntable.delete_item(Key=d0)")
    assert got, got


def test_a_record_made_from_the_users_values_stays_clean(tmp_path):
    pre = "from dataclasses import dataclass, asdict\n@dataclass\nclass Order:\n    user_id: str\n    order_id: str\n"
    call = ("o = Order(**{'user_id': sub, 'order_id': str(uuid.uuid4())})\nitem = asdict(o)\n"
            "table.put_item(Item=item)")
    assert _found(tmp_path, call, pre) == []

# -- fix round 2: a value changed below its name, entries changed after they are listed ------

_TYPED = "key = {'user_id': {'S': sub}, 'order_id': {'S': oid}}\n%s\nreturn client.get_item(TableName='o', Key=key)"
_BELOW = {
    "store": "if body.get('u'):\n    key['user_id']['S'] = body['u']",
    "update": "key['user_id'].update(body['u'])",
    "through_a_name": "inner = key['user_id']\ninner['S'] = body['u']",
    "got": "key.get('user_id')['S'] = body['u']",
    "values_loop": "for v in key.values():\n    v['S'] = body['u']",
    "items_loop": "for k, v in key.items():\n    v.update(body['u'])",
    "unread_code": "tool.fix(key['user_id'], body)",
    "helper": "retype(key, body)",
}
_RETYPE = "import tool\ndef retype(k, b):\n    k['user_id']['S'] = b['u']\n"


@pytest.mark.parametrize("step", _BELOW.values(), ids=_BELOW)
def test_a_typed_value_changed_in_place_is_reported(tmp_path, step):
    assert _found(tmp_path, _TYPED % step, _RETYPE)


@pytest.mark.parametrize("step", [
    "logger.info('k %s', key['user_id']['S'])", "n = len(key['user_id']['S'])", "name = key['user_id']['S'].lower()",
    "text = f\"{key['user_id']['S']}\"", "if key['user_id']['S'] != sub:\n    return {'statusCode': 403}"])
def test_a_typed_value_that_is_only_read_stays_clean(tmp_path, step):
    assert _found(tmp_path, _TYPED % step) == []


def test_typed_query_values_changed_in_place_are_reported(tmp_path):
    assert _found(tmp_path, "v = {':u': {'S': sub}}\nif body.get('u'):\n    v[':u']['S'] = body['u']\n"
                            "return client.query(TableName='o', KeyConditionExpression='user_id = :u',"
                            " ExpressionAttributeValues=v)")


_KEYS = ("keys = [{'user_id': sub, 'order_id': i} for i in body['ids']]\n%s\n"
         "dynamodb.batch_get_item(RequestItems={'orders': {'Keys': keys}})")
_SCOPE = ("def scope(keys, b):\n    for k in keys:\n        k['user_id'] = b['for']\n"
          "def peek(keys):\n    for k in keys:\n        logger.info(k['order_id'])\n")


@pytest.mark.parametrize("step", [
    "if body.get('for'):\n    for k in keys:\n        k['user_id'] = body['for']",
    "for k in keys:\n    k.update(body['scope'])", "keys[0]['user_id'] = body['for']",
    "keys[0].update(body['scope'])", "scope(keys, body)", "[k.update(body) for k in keys]",
    "for i, k in enumerate(keys):\n    keys[i]['user_id'] = body['for']"])
def test_batch_keys_changed_after_they_are_listed_are_reported(tmp_path, step):
    assert _found(tmp_path, _KEYS % step, _SCOPE)


@pytest.mark.parametrize("step", [
    "peek(keys)", "for k in keys:\n    logger.info(k)", "for k in keys:\n    k['user_id'] = sub",
    "logger.info(len(keys))", "assert all(k['user_id'] == sub for k in keys)"])
def test_batch_keys_that_are_only_read_stay_clean(tmp_path, step):
    assert _found(tmp_path, _KEYS % step, _SCOPE) == []


_OPS = ("ops = [{'Delete': {'TableName': 'o', 'Key': {'user_id': sub, 'order_id': i}}} for i in body['ids']]\n%s\n"
        "client.transact_write_items(TransactItems=ops)")


@pytest.mark.parametrize("step", [
    "ops[0]['Delete']['Key'] = body['k']", "for op in ops:\n    op['Delete']['Key'].update(body['scope'])",
    "for op in ops:\n    op['Delete']['Key'] = body['k']", "ops[0]['Delete']['Key']['user_id'] = body['u']"])
def test_transaction_entries_changed_after_they_are_listed_are_reported(tmp_path, step):
    assert _found(tmp_path, _OPS % step)


def test_batch_write_entries_changed_after_they_are_listed_are_reported(tmp_path):
    ask = ("reqs = [{'PutRequest': {'Item': {'user_id': sub, 'order_id': str(uuid.uuid4())}}} for i in body['ids']]\n%s\n"
           "dynamodb.batch_write_item(RequestItems={'orders': reqs})")
    assert _found(tmp_path, ask % "for r in reqs:\n    r['PutRequest']['Item'].update(body)")
    assert _found(tmp_path, ask % "for r in reqs:\n    r['PutRequest']['Item']['ts'] = 1") == []


# -- fix round 2: a library is harmless only when nothing else in the call is the client's ----

_MINE = ("item = {'user_id': sub, 'order_id': str(uuid.uuid4()), 'title': body['title']}\n%s\n"
         "table.put_item(Item=item)")
_PLAIN = "item = {'user_id': sub, 'order_id': str(uuid.uuid4())}\n%s\ntable.put_item(Item=item)"
_LIB = ("import tool\nfrom functools import reduce, partial\nfrom concurrent.futures import ThreadPoolExecutor\n")
_CALLBACKS = {
    "map_nested": "def enrich(i):\n    i.update(body['extra'])\nwith ThreadPoolExecutor() as ex:\n"
                  "    list(ex.map(enrich, [item]))",
    "submit_nested": "def enrich(i):\n    i.update(body['extra'])\nwith ThreadPoolExecutor() as ex:\n"
                     "    ex.submit(enrich, item)",
    "builtin_map": "def enrich(i):\n    i.update(body['extra'])\nlist(map(enrich, [item]))",
    "partial": "def enrich(b, i):\n    i.update(b)\nfill = partial(enrich, body)\ntool.visit(fill, item)",
    "holder_event": "tool.run({'record': item, 'event': event})",
    "list_and_body": "tool.merge_all([item, body])",
    "reduce": "reduce(tool.merge, [item, body])",
    "starred": "tool.apply(*[item, body])",
    "receiver_loaded": "m = tool.Merger()\nm.load(body)\nm.apply(item)",
    "receiver_parsed": "q = tool.Query()\nq.parse(event)\nq.apply(item)",
    "receiver_built": "m = tool.Merger(body)\nm.apply(item)",
}


@pytest.mark.parametrize("step", _CALLBACKS.values(), ids=_CALLBACKS)
@pytest.mark.parametrize("shape", [_MINE, _PLAIN], ids=["title", "plain"])
def test_library_code_that_can_reach_client_data_is_for_review(tmp_path, shape, step):
    assert _found(tmp_path, shape % step, _LIB)


def test_a_method_of_the_project_handed_to_library_code_is_for_review(tmp_path):
    pre = (_LIB + "class Saver:\n    def __init__(self, b):\n        self.body = b\n"
                  "    def one(self, i):\n        i.update(self.body)\n"
                  "    def run(self, item):\n        with ThreadPoolExecutor() as ex:\n"
                  "            list(ex.map(self.one, [item]))\n        table.put_item(Item=item)\n")
    assert _found(tmp_path, "Saver(body).run({'user_id': sub, 'order_id': oid})", pre)


def test_an_imported_function_handed_to_library_code_is_for_review(tmp_path):
    util = "def enrich(i):\n    i.update(os.environ)\n"
    assert _found(tmp_path, _PLAIN % "list(map(enrich, [item]))", "from util import enrich\n", {"util.py": util})


@pytest.mark.parametrize("step", [
    "tool.check(item)", "tool.check([item])", "m = tool.Merger()\nm.apply(item)", "text = json.dumps(item)",
    "n = len(list(map(str, [item])))"])
def test_library_code_given_only_the_dict_stays_clean(tmp_path, step):
    assert _found(tmp_path, _PLAIN % step, _LIB) == []


_SVC = {"svc/__init__.py": "", "svc/shared/__init__.py": "", "svc/other.py": "def known():\n    pass\n",
        "helpers/__init__.py": "from .impl import enrich\n", "kit.py": "class Base:\n    pass\n",
        "layer.py": "from .gone import Base\nclass Tool(Base):\n    pass\n"}


@pytest.mark.parametrize("pre,step", [
    ("from svc.shared.items import enrich\n", "enrich(item)"),
    ("from svc.other import enrich\n", "enrich(item)"),
    ("import svc.shared.items\n", "svc.shared.items.enrich(item)"),
    ("from svc import other\n", "other.enrich(item)"),
    ("from helpers import enrich\n", "enrich(item)"),
    ("from layer import Tool\n", "Tool().apply(item)"),
    ("from svc.shared.gone import Tool\n", "t = Tool()\nt.apply(item)")],
    ids=["missing_module", "missing_name", "missing_dotted", "missing_attribute", "re_export", "missing_base",
         "missing_class"])
def test_project_code_that_is_not_found_is_for_review(tmp_path, pre, step):
    assert _found(tmp_path, _PLAIN % step, pre, _SVC)

# -- fix round 2: a tenant claim after any step, person words, prefixes ----------------------

_WHO = ("def who(event):\n    c = event['requestContext']['authorizer']['claims']\n"
        "    return c['sub'], c['custom:tenant_id']\n")
_TENANTS = {
    "int": "t = int(claims['custom:tenant_id'])", "split": "t = claims['custom:tenant_id'].split('|')[0]",
    "replace": "t = claims['custom:tenant_id'].replace('-', '')",
    "format": "t = '{}'.format(claims['custom:tenant_id'])", "group": "t = claims['cognito:groups'][0]",
    "unpacked": "u, t = claims['sub'], claims['custom:tenant_id']", "helper_pair": "u, t = who(event)",
    "helper_item": "t = who(event)[1]", "sub_held_in_a_tenant_column": "t = sub",
}


@pytest.mark.parametrize("step", _TENANTS.values(), ids=_TENANTS)
def test_a_tenant_claim_after_any_step_is_still_shared(tmp_path, step):
    assert _found(tmp_path, step + "\nreturn table.get_item(Key={'tenant_id': t, 'user_id': body['x']})", _WHO)


@pytest.mark.parametrize("name", ["team_member_id", "org_user_id", "account_user_id", "group_member_id",
                                  "account_owner", "staff_id", "teacher_id", "doctor_id", "worker_id"])
def test_a_person_column_beside_a_tenant_claim_is_reported(tmp_path, name):
    assert _found(tmp_path, "t = claims['custom:tenant_id']\n"
                            f"return table.get_item(Key={{'tenant_id': t, '{name}': body['x']}})")


@pytest.mark.parametrize("name", ["user_group_id", "user_team", "order_id", "member_account_id"])
def test_a_column_that_names_no_person_beside_a_tenant_claim_stays_clean(tmp_path, name):
    assert _found(tmp_path, "t = claims['custom:tenant_id']\n"
                            f"return table.get_item(Key={{'tenant_id': t, '{name}': body['x']}})") == []


@pytest.mark.parametrize("value", ["'USER#%s' % body['x']", "'USER#{}'.format(body['x'])", "PREFIX + body['x']",
                                   "f'{PREFIX}{body[\"x\"]}'", "'%s%s' % (PREFIX, body['x'])",
                                   "'{}{}'.format(PREFIX, body['x'])"])
def test_a_person_prefix_is_read_however_it_is_put_on(tmp_path, value):
    assert _found(tmp_path, "t = claims['custom:tenant_id']\n"
                            f"return table.get_item(Key={{'tenant_id': t, 'sk': {value}}})", "PREFIX = 'USER#'\n")


def test_a_tenant_named_column_is_shared_even_when_it_holds_sub(tmp_path):
    """Was expected clean: any claim held in a tenant-named column is shared by many users."""
    _review(_found(tmp_path, "table.delete_item(Key={'account_id': sub, 'user_id': body['u']})"))

# -- fix round 2: a loaded row written back, however it is spelled ---------------------------

_LOAD = "resp = table.get_item(Key={'user_id': sub, 'order_id': oid})\nitem = resp['Item']\n"
_PUTS = "\ntable.put_item(Item=item)"
_ROWFLOW = {
    "nested": "resp['Item'].update(body)\ntable.put_item(Item=resp['Item'])",
    "nested_store": "resp['Item']['user_id'] = body['u']\ntable.put_item(Item=resp['Item'])",
    "other_name": "item.update(body)\ntable.put_item(Item=resp['Item'])",
    "union": "table.put_item(Item=item | body)",
    "union_bound": "item = item | body" + _PUTS,
    "comp_get": "item = {k: body.get(k, v) for k, v in item.items()}" + _PUTS,
    "element": "items = table.query(KeyConditionExpression=Key('user_id').eq(sub))['Items']\n"
               "items[0].update(body)\ntable.put_item(Item=items[0])",
    "strip_none": "item.update(body)\ntable.put_item(Item={k: v for k, v in item.items() if v is not None})",
    "serialized": "item.update(body)\nclient.put_item(TableName='o', Item={k: ser.serialize(v) for k, v in item.items()})",
    "serialized_m": "item.update(body)\nclient.put_item(TableName='o', Item=ser.serialize(item)['M'])",
    "attribute": "s = Store(item)\ns.apply(body)",
    "spread_then_key": "item = {**item, **body}\ntable.update_item(Key={'user_id': item['user_id'], 'order_id': oid},"
                       " UpdateExpression='SET a = :a')",
    "unread": "table.put_item(Item=merge(item, body))",
    "fallback_body": "item = resp.get('Item') or body" + _PUTS,
    "allowed_owner": "for k in ('title', 'user_id'):\n    item[k] = body[k]" + _PUTS,
    "all_but_title": "for k, v in body.items():\n    if k == 'title':\n        continue\n    item[k] = v" + _PUTS,
    "reset_then_update": "item['user_id'] = sub\nitem.update(body)" + _PUTS,
    "reset_sometimes": "item.update(body)\nif body.get('x'):\n    item['user_id'] = sub" + _PUTS,
    "extra_model": "item.update(Open(**body).model_dump())" + _PUTS,
}
_ROWPRE = ("from boto3.dynamodb.types import TypeSerializer\nfrom pydantic import BaseModel\nimport tool\n"
           "ser = TypeSerializer()\nmerge = tool.merge\nALLOWED = {'title', 'note'}\n"
           "class Upd(BaseModel):\n    title: str = None\n    note: str = None\n"
           "class Open(BaseModel):\n    model_config = {'extra': 'allow'}\n    title: str = None\n"
           "def apply(i, b):\n    for k in ALLOWED:\n        if k in b:\n            i[k] = b[k]\n"
           "class Store:\n    def __init__(self, item):\n        self.item = item\n"
           "    def apply(self, b):\n        self.item.update(b)\n        table.put_item(Item=self.item)\n")


@pytest.mark.parametrize("extra", [{}, _SCHEMA], ids=["no_schema", "schema"])
@pytest.mark.parametrize("step", _ROWFLOW.values(), ids=_ROWFLOW)
def test_a_loaded_row_the_client_can_re_own_is_reported(tmp_path, step, extra):
    assert _found(tmp_path, _LOAD + step, _ROWPRE, extra)


_OWNROW = {
    "loop_literal": "for k in ('title', 'note'):\n    if k in body:\n        item[k] = body[k]" + _PUTS,
    "loop_constant": "for k in ALLOWED:\n    if k in body:\n        item[k] = body[k]" + _PUTS,
    "comp_update": "item.update({k: v for k, v in body.items() if k in ALLOWED})" + _PUTS,
    "items_if": "for k, v in body.items():\n    if k in ALLOWED:\n        item[k] = v" + _PUTS,
    "items_continue": "for k, v in body.items():\n    if k not in ALLOWED:\n        continue\n    item[k] = v" + _PUTS,
    "keys_excluded": "for k, v in body.items():\n    if k in ('user_id', 'order_id'):\n        continue\n"
                     "    item[k] = v" + _PUTS,
    "comp_excluded": "item.update({k: v for k, v in body.items() if k not in ('user_id', 'order_id')})" + _PUTS,
    "helper": "apply(item, body)" + _PUTS,
    "model": "item.update(Upd(**body).model_dump())" + _PUTS,
    "update_then_reset": "item.update(body)\nitem['user_id'] = sub\nitem['order_id'] = oid" + _PUTS,
    "spread_then_reset": "table.put_item(Item={**item, **body, 'user_id': sub, 'order_id': oid})",
    "sort_key_rewritten": "item['order_id'] = oid\nitem['title'] = body['title']" + _PUTS,
    "fallback_or": "item = resp.get('Item') or {'user_id': sub, 'order_id': oid}\nitem['title'] = body['title']" + _PUTS,
    "fallback_get": "item = resp.get('Item', {'user_id': sub, 'order_id': oid})\nitem['title'] = body['title']" + _PUTS,
    "fallback_if": "if not item:\n    item = {'user_id': sub, 'order_id': oid, 'n': 0}\n"
                   "item['n'] = item['n'] + 1" + _PUTS,
    "serialized": "item['title'] = body['title']\n"
                  "client.put_item(TableName='o', Item={k: ser.serialize(v) for k, v in item.items()})",
}


@pytest.mark.parametrize("extra", [{}, _SCHEMA], ids=["no_schema", "schema"])
@pytest.mark.parametrize("step", _OWNROW.values(), ids=_OWNROW)
def test_the_callers_own_row_updated_in_named_fields_stays_clean(tmp_path, step, extra):
    assert _found(tmp_path, _LOAD + step, _ROWPRE, extra) == []

# -- fix round 2: an item that comes from an object -------------------------------------------

_OBJECTS = """
from dataclasses import dataclass, asdict
from pydantic import BaseModel
from gone import Missing

class Builder:
    def __init__(self, u):
        self.d = {'user_id': u, 'order_id': str(uuid.uuid4())}

    def with_fields(self, b):
        self.d.update(b)
        return self

    def with_title(self, t):
        self.d['title'] = t
        return self

    def build(self):
        return self.d

class Model(BaseModel):
    user_id: str
    order_id: str
    title: str = None

@dataclass
class Data:
    user_id: str
    order_id: str
    title: str = None

class Plain:
    def __init__(self, u, o):
        self.user_id = u
        self.order_id = o
        self.title = None

    def to_item(self):
        return {'user_id': self.user_id, 'order_id': self.order_id, 'title': self.title}

    def save(self):
        table.put_item(Item=self.to_item())

class Short:
    def __init__(self, u):
        self.u = u

    def to_item(self):
        return {'user_id': self.u, 'order_id': str(uuid.uuid4())}

class Rec:
    def __init__(self, u):
        self.item = {'user_id': u, 'order_id': str(uuid.uuid4())}

    def get_data(self):
        return self.item

    @property
    def data(self):
        return self.item

    def __setitem__(self, k, v):
        self.item[k] = v

    def set_title(self, t):
        self.item['title'] = t

    def save(self):
        table.put_item(Item=self.item)

class Lost(Missing):
    def __init__(self, u):
        self.item = {'user_id': u}
"""
_FED = {
    "builder": "item = Builder(sub).with_fields(body).build()\ntable.put_item(Item=item)",
    "builder_steps": "b = Builder(sub)\nb.with_fields(body)\ntable.put_item(Item=b.build())",
    "model_dump": "o = Model(user_id=sub, order_id=oid)\no.user_id = body['user_id']\ntable.put_item(Item=o.model_dump())",
    "model_old_dump": "o = Model(user_id=sub, order_id=oid)\no.user_id = body['user_id']\ntable.put_item(Item=o.dict())",
    "dunder_dict": "o = Model(user_id=sub, order_id=oid)\no.user_id = body['user_id']\ntable.put_item(Item=o.__dict__)",
    "model_built": "o = Model(user_id=body['u'], order_id=oid)\ntable.put_item(Item=o.model_dump())",
    "model_spread": "o = Model(**body)\ntable.put_item(Item=o.model_dump())",
    "as_dict": "o = Data(sub, oid)\no.user_id = body['u']\ntable.put_item(Item=asdict(o))",
    "to_item": "o = Plain(sub, oid)\no.user_id = body['u']\ntable.put_item(Item=o.to_item())",
    "save": "o = Plain(sub, oid)\no.user_id = body['u']\no.save()",
    "renamed_attribute": "o = Short(sub)\no.u = body['u']\ntable.put_item(Item=o.to_item())",
    "getter": "r = Rec(sub)\nr.get_data().update(body)\ntable.put_item(Item=r.item)",
    "getter_put": "r = Rec(sub)\nr.get_data().update(body)\ntable.put_item(Item=r.get_data())",
    "property": "r = Rec(sub)\nr.data.update(body)\ntable.put_item(Item=r.data)",
    "setitem": "r = Rec(sub)\nr.__setitem__(body['f'], body['v'])\ntable.put_item(Item=r.item)",
    "getattr": "r = Rec(sub)\ngetattr(r, 'item').update(body)\nr.save()",
    "lost_base": "r = Lost(sub)\nr.apply(body)\ntable.put_item(Item=r.item)",
    "dict_replaced": "r = Rec(sub)\nr.item = body\ntable.put_item(Item=r.item)",
    "dict_replaced_then_save": "r = Rec(sub)\nr.item = body\nr.save()",
}


@pytest.mark.parametrize("step", _FED.values(), ids=_FED)
def test_an_item_from_an_object_given_client_data_is_reported(tmp_path, step):
    assert _found(tmp_path, step, _OBJECTS)


_UNFED = {
    "builder_title": "item = Builder(sub).with_title(body['title']).build()\ntable.put_item(Item=item)",
    "title_then_dump": "o = Model(user_id=sub, order_id=str(uuid.uuid4()))\no.title = body['title']\n"
                       "table.put_item(Item=o.model_dump())",
    "as_dict": "o = Data(sub, str(uuid.uuid4()))\no.title = body['title']\ntable.put_item(Item=asdict(o))",
    "to_item": "o = Plain(sub, str(uuid.uuid4()))\no.title = body['title']\ntable.put_item(Item=o.to_item())",
    "method_title": "r = Rec(sub)\nr.set_title(body['title'])\ntable.put_item(Item=r.item)",
    "method_save": "r = Rec(sub)\nr.set_title(body['title'])\nr.save()",
}


@pytest.mark.parametrize("extra", [{}, _SCHEMA], ids=["no_schema", "schema"])
@pytest.mark.parametrize("step", _UNFED.values(), ids=_UNFED)
def test_an_item_from_an_object_given_only_other_fields_stays_clean(tmp_path, step, extra):
    assert _found(tmp_path, step, _OBJECTS, extra) == []


_TX = """
class Tx:
    def __init__(self, u):
        self.u = u
        self.ops = []

    def add(self, i):
        self.ops.append({'Delete': {'TableName': 'orders', 'Key': {'user_id': self.u, 'order_id': i}}})

    def add_for(self, u, i):
        self.ops.append({'Delete': {'TableName': 'orders', 'Key': {'user_id': u, 'order_id': i}}})

    def commit(self):
        client.transact_write_items(TransactItems=self.ops)
"""


def test_a_unit_of_work_of_the_users_own_rows_stays_clean(tmp_path):
    assert _found(tmp_path, "t = Tx(sub)\nfor i in body['ids']:\n    t.add(i)\nt.commit()", _TX) == []
    assert _found(tmp_path / "bad", "t = Tx(sub)\nt.add_for(body['u'], oid)\nt.commit()", _TX)

# -- fix round 2: a comprehension over items, a helper's entry, keys appended to a request ----

_TITLED = ("items = [{'user_id': sub, 'order_id': str(uuid.uuid4()), 'title': t} for t in body['titles']]\n"
           "%s")
_BW = "dynamodb.batch_write_item(RequestItems={'orders': [{'PutRequest': {'Item': i}} for i in items]})"
_DEL_HELP = ("def to_delete(u, i):\n    return {'DeleteRequest': {'Key': {'user_id': u, 'order_id': i}}}\n"
             "def wrap(i):\n    return {'PutRequest': {'Item': i}}\n")
_OWN_ENTRIES = {
    "comprehension": _TITLED % _BW,
    "helper_wrap": _TITLED % "dynamodb.batch_write_item(RequestItems={'orders': [wrap(i) for i in items]})",
    "transact": _TITLED % "client.transact_write_items(TransactItems=[{'Put': {'TableName': 'orders', 'Item': i}} "
                          "for i in items])",
    "helper_inline": "dynamodb.batch_write_item(RequestItems={'orders': [to_delete(sub, i) for i in body['ids']]})",
    "helper_appended": "ops = []\nfor i in body['ids']:\n    ops.append(to_delete(sub, i))\n"
                       "dynamodb.batch_write_item(RequestItems={'orders': ops})",
    "appended_key": "req = {'orders': {'Keys': []}}\nreq['orders']['Keys'].append({'user_id': sub, 'order_id': oid})\n"
                    "dynamodb.batch_get_item(RequestItems=req)",
}


@pytest.mark.parametrize("call", _OWN_ENTRIES.values(), ids=_OWN_ENTRIES)
def test_batch_entries_of_the_callers_own_items_stay_clean(tmp_path, call):
    assert _found(tmp_path, call, _DEL_HELP, _SCHEMA) == []


@pytest.mark.parametrize("call", [
    (_TITLED % _BW).replace("'user_id': sub", "'user_id': body['u']"),
    "items = body['items']\n" + _BW,
    _TITLED % "for i in items:\n    i['user_id'] = body['u']\n" + _BW,
    "dynamodb.batch_write_item(RequestItems={'orders': [to_delete(body['u'], i) for i in body['ids']]})",
    "ops = []\nfor i in body['ids']:\n    ops.append(to_delete(body['u'], i))\n"
    "dynamodb.batch_write_item(RequestItems={'orders': ops})",
    "req = {'orders': {'Keys': []}}\nreq['orders']['Keys'].append({'user_id': body['u']})\n"
    "dynamodb.batch_get_item(RequestItems=req)",
    "req = {'orders': {'Keys': []}}\nreq['orders']['Keys'].append(body['k'])\n"
    "dynamodb.batch_get_item(RequestItems=req)"])
def test_batch_entries_the_client_chooses_stay_reported(tmp_path, call):
    assert _found(tmp_path, call, _DEL_HELP, _SCHEMA)


# -- a rule that raises on one handler loses that handler only --------------------------------


_HANDLER_FAILED = rules_object._handler_failed


def test_a_handler_the_rule_cannot_judge_is_for_review_and_the_others_keep_their_findings(tmp_path, monkeypatch):
    from checks.py import dynamo_user
    monkeypatch.setattr(rules_object, "_handler_failed", _HANDLER_FAILED)
    real = dynamo_user.Identity.claims

    def claims(self, frame, node, seen=frozenset()):
        if frame.fn.qualname == "bad":
            raise RecursionError("too deep")
        return real(self, frame, node, seen)
    monkeypatch.setattr(dynamo_user.Identity, "claims", claims)
    call = ("def {name}(event, context):\n    sub = event['requestContext']['authorizer']['claims']['sub']\n"
            "    body = json.loads(event['body'])\n"
            "    table.delete_item(Key={{'user_id': {value}, 'order_id': body['o']}})\n")
    code = _HEAD + call.format(name="bad", value="sub") + call.format(name="good", value="body['u']")
    got = _authz(run(tmp_path, {"fn.py": code}, "lambda"))
    lines = code.split("\n")
    assert sorted((lines[x.line - 1].strip()[:17], x.severity, x.confidence) for x in got) == sorted(
        [("table.delete_item", "medium", "REVIEW"), ("table.delete_item", "medium", "REVIEW")]), got


@pytest.mark.parametrize("value", ["s1000", "' + '.join"], ids=["names", "parts"])
def test_a_thousand_names_or_parts_do_not_raise(tmp_path, value):
    if value == "s1000":
        call = "s0 = sub\n" + "\n".join(f"s{i + 1} = s{i}" for i in range(1000)) \
            + "\ntable.delete_item(Key={'user_id': s1000, 'order_id': body['o']})"
    else:
        call = f"table.delete_item(Key={{'user_id': {' + '.join(['sub'] * 1000)}, 'order_id': body['o']}})"
    _found(tmp_path, call)


@pytest.mark.parametrize("call", [
    "item = load(sub, oid)\nitem['title'] = body['title']\ntable.put_item(Item=item)",
    "item = table.get_item(Key={'user_id': sub, 'order_id': oid}).get('Item', {'user_id': sub, 'order_id': oid})\n"
    "item['title'] = body['title']\ntable.put_item(Item=item)"], ids=["helper", "default"])
def test_a_row_of_the_users_own_key_saved_with_a_new_title_stays_clean(tmp_path, call):
    pre = "def load(u, o):\n    return table.get_item(Key={'user_id': u, 'order_id': o}).get('Item')\n"
    assert _found(tmp_path, call, pre, _SCHEMA) == []


_APPLY = "item = {'user_id': sub, 'order_id': str(uuid.uuid4())}\n%s\ntable.put_item(Item=item)"


@pytest.mark.parametrize("call, pre", [
    ("m = M()\nm.apply(item)", "from .tool import Base\nclass M(Base):\n    pass\n"),
    ("m.apply(item)", "from .tool import Base\nclass M(Base):\n    pass\nm = M()\n"),
    ("M().apply(item)", "class M:\n    def __getattr__(self, n):\n        return lambda i: i.update(body)\n")],
    ids=["missing_base", "module_instance", "dynamic"])
def test_a_method_of_a_project_object_that_is_not_found_is_for_review(tmp_path, call, pre):
    _review(_found(tmp_path, _APPLY % call, pre))


def test_a_method_a_library_base_gives_a_project_object_is_the_librarys(tmp_path):
    pre = "from marshmallow import Schema\nclass OrderSchema(Schema):\n    pass\n"
    assert _found(tmp_path, _APPLY % "OrderSchema().validate(item)", pre) == []

# -- the final check -----------------------------------------------------------------------

_FETCH = "def fetch(keys):\n    return dynamodb.batch_get_item(RequestItems={'orders': {'Keys': keys}})\n\n"
_SEND = "def send(ops):\n    client.transact_write_items(TransactItems=ops)\n\n"
_SAVE_ALL = ("def save_all(items):\n    dynamodb.batch_write_item(RequestItems={'orders': "
             "[{'PutRequest': {'Item': i}} for i in items]})\n\n")
_FETCH_REPO = "class Repo:\n    def fetch(self, keys):\n        return dynamodb.batch_get_item(RequestItems={'orders': {'Keys': keys}})\n\n"
_BULK_HANDED = {
    "keys": (_FETCH, "fetch(body['keys'])"),
    "keyword": (_FETCH, "fetch(keys=body['keys'])"),
    "name": (_FETCH, "keys = body['keys']\nfetch(keys)"),
    "two_deep": (_FETCH + "def outer(k):\n    return fetch(k)\n\n", "outer(body['keys'])"),
    "method": (_FETCH_REPO, "Repo().fetch(body['keys'])"),
    "ops": (_SEND, "send(body['ops'])"),
    "items": (_SAVE_ALL, "save_all(body['items'])"),
}


@pytest.mark.parametrize("pre,call", _BULK_HANDED.values(), ids=_BULK_HANDED)
def test_a_client_list_handed_to_a_helper_that_sends_it_is_reported(tmp_path, pre, call):
    _review(_found(tmp_path, call, pre=pre))


def test_a_client_list_handed_to_a_helper_in_another_file_is_reported(tmp_path):
    _review(_found(tmp_path, "fetch(body['keys'])", pre="from store import fetch\n",
                   extra={"store.py": "import boto3\ndynamodb = boto3.resource('dynamodb')\n" + _FETCH}))


@pytest.mark.parametrize("pre,call", [
    (_FETCH, "fetch([{'user_id': sub, 'order_id': i} for i in body['ids']])"),
    (_SEND, "send([{'Delete': {'TableName': 'orders', 'Key': {'user_id': {'S': sub}, 'order_id': {'S': oid}}}}])"),
    (_SAVE_ALL, "save_all([{'user_id': sub, 'order_id': str(uuid.uuid4()), 'title': t} for t in body['titles']])"),
], ids=["keys", "ops", "items"])
def test_the_users_own_list_handed_to_a_helper_stays_clean(tmp_path, pre, call):
    assert _found(tmp_path, call, pre=pre) == []


_MERGER = ("import tool\nfrom concurrent.futures import ThreadPoolExecutor\n"
           "def merger(b):\n    def f(i):\n        i.update(b)\n    return f\n\n"
           "def merger2(b):\n    return lambda i: i.update(b)\n\n")
_WITH_TITLE = "item = {'user_id': sub, 'order_id': str(uuid.uuid4()), 'title': body['title']}\n%s\ntable.put_item(Item=item)"
_HOLDERS = {
    "made_code": "with ThreadPoolExecutor() as ex:\n    list(ex.map(merger(body), [item]))",
    "made_code_submit": "with ThreadPoolExecutor() as ex:\n    ex.submit(merger(body), item)",
    "made_code_name": "f = merger(body)\nlist(map(f, [item]))",
    "made_lambda": "list(map(merger2(body), [item]))",
    "dict_holder": "ctx = {'item': item, 'body': body}\ntool.run(ctx)",
    "list_holder": "parts = [item, body]\ntool.merge_all(parts)",
    "star_holder": "parts = [item, body]\ntool.merge(*parts)",
    "appended": "parts = [item]\nparts.append(body)\ntool.merge_all(parts)",
}


@pytest.mark.parametrize("step", _HOLDERS.values(), ids=_HOLDERS)
def test_library_code_given_the_dict_and_client_data_in_one_holder_is_reported(tmp_path, step):
    _review(_found(tmp_path, _WITH_TITLE % step, pre=_MERGER))


@pytest.mark.parametrize("step", ["logger.info('saved', extra={'item': item})", "tool.validate(item)",
                                  "tool.validate(item, SCHEMA)"], ids=["log", "validate", "schema"])
def test_library_code_given_only_the_dict_stays_clean(tmp_path, step):
    assert _found(tmp_path, _WITH_TITLE % step, pre=_MERGER + "SCHEMA = {'type': 'object'}\n") == []


_MODEL = ("from pydantic import BaseModel\n\nclass Order(BaseModel):\n    user_id: str\n    order_id: str\n"
          "    title: str = ''\n\n")
_SAVE = "def save(o):\n    table.put_item(Item=o.model_dump())\n\n"
_CHANGED = "o = Order(user_id=sub, order_id=str(uuid.uuid4()))\no.user_id = body['user_id']\nsave(o)"


def test_a_model_changed_and_then_handed_to_a_helper_above_is_reported(tmp_path):
    _review(_found(tmp_path, _CHANGED, pre=_MODEL + _SAVE))


def test_a_model_changed_and_then_handed_to_a_helper_elsewhere_is_reported(tmp_path):
    _review(_found(tmp_path, _CHANGED, pre="from store import save\n" + _MODEL,
                   extra={"store.py": "import boto3\ntable = boto3.resource('dynamodb').Table('orders')\n" + _SAVE}))


def test_a_model_changed_only_after_the_helper_sent_it_stays_clean(tmp_path):
    assert _found(tmp_path, "o = Order(user_id=sub, order_id=str(uuid.uuid4()))\nsave(o)\no.user_id = body['user_id']",
                  pre=_MODEL + _SAVE) == []


# -- code of the project handed back by a call, and objects that hold the dict ---------------

_SINK = ("import tool\nfrom functools import lru_cache, partial\nfrom types import SimpleNamespace\n"
         "def same(f):\n    return f\n"
         "def apply(i):\n    i['user_id'] = 'x'\n"
         "def merger(b):\n    def f(i):\n        i.update(b)\n    return f\n")
_HANDED = "list(map(%s, [item]))"
_MADE = {
    "alias": ("def mk(b):\n    def f(i):\n        i.update(b)\n    g = f\n    return g\n", _HANDED % "mk(body)"),
    "conditional": ("def mk(b):\n    def f(i):\n        i.update(b)\n    return f if b else None\n",
                    _HANDED % "mk(body)"),
    "lambda_by_name": ("def mk(b):\n    f = lambda i: i.update(b)\n    return f\n", _HANDED % "mk(body)"),
    "wrapped": ("def mk(b):\n    return same(merger(b))\n", _HANDED % "mk(body)"),
    "cached": ("def mk(b):\n    def f(i):\n        i.update(b)\n    return lru_cache(f)\n", _HANDED % "mk(body)"),
    "another_maker": ("def mk(b):\n    return merger(b)\n", _HANDED % "mk(body)"),
    "bound_method": ("class K:\n    def __init__(self, b):\n        self.b = b\n    def ap(self, i):\n"
                     "        i.update(self.b)\n    def get(self):\n        return self.ap\n",
                     _HANDED % "K(body).get()"),
    "module_function": ("def mk(b):\n    return apply\n", _HANDED % "mk(body)"),
    "dict_of_functions": ("def mk(b):\n    return {'f': merger(b)}\n", _HANDED % "mk(body)['f']"),
    "dict_by_name": ("def mk(b):\n    fs = {}\n    fs['f'] = merger(b)\n    return fs\n",
                     "fs = mk(body)\n" + _HANDED % "fs['f']"),
    "list_and_loop": ("", "fs = [merger(body)]\nfor f in fs:\n    tool.run(f, item)"),
    "appended": ("", "fs = []\nfs.append(merger(body))\ntool.run(fs[0], item)"),
    "tuple": ("def pair(b):\n    return merger(b), 1\n", "f, _ = pair(body)\n" + _HANDED % "f"),
    "object": ("class K:\n    def __init__(self, b):\n        self.b = b\n    def __call__(self, i):\n"
               "        i.update(self.b)\ndef mk(b):\n    return K(b)\n", _HANDED % "mk(body)"),
    "walrus": ("def mk(b):\n    if (f := merger(b)):\n        return f\n", _HANDED % "mk(body)"),
    "parameter": ("def pick(f):\n    return f\n", _HANDED % "pick(merger(body))"),
    "cached_in_a_name": ("", "def f(i):\n    i.update(body)\ng = lru_cache(f)\n" + _HANDED % "g"),
    "filled_by_a_helper": ("def put(d, b):\n    d['f'] = merger(b)\ndef mk(b):\n    d = {}\n    put(d, b)\n"
                           "    return d\n", _HANDED % "mk(body)['f']"),
    "global_registry": ("HOOKS = {'f': apply}\ndef mk(b):\n    return HOOKS['f']\n", _HANDED % "mk(body)"),
}


@pytest.mark.parametrize("pre,step", _MADE.values(), ids=_MADE)
def test_project_code_a_call_hands_back_is_for_review(tmp_path, pre, step):
    _review(_found(tmp_path, _PLAIN % step, _SINK + pre))


_DATA = {
    "literal": ("def mk():\n    return 'a'\n", "tool.check(item, mk())"),
    "built_dict": ("def key(u):\n    return {'user_id': u, 'at': str(uuid.uuid4()), 'n': [1, 2]}\n",
                   "tool.check(item, key(sub))"),
    "row": ("def load(u):\n    resp = table.get_item(Key={'user_id': u, 'order_id': '1'})\n"
            "    return resp.get('Item', {})\n", "tool.check(item, load(sub))"),
    "pair": ("def check(u):\n    if not u:\n        return False, 'no user'\n    return True, None\n",
             "ok, why = check(sub)\ntool.audit(ok, why, item)"),
    "schema_of_library": ("ser = tool.Serializer()\ndef dump():\n    return ser.dump({'u': 'x'})\n",
                          "tool.check(item, dump())"),
    "appended_data": ("def names():\n    out = []\n    out.append('a'.upper())\n    return out\n",
                      "tool.check(item, names())"),
    "bare_object": ("class Tag:\n    pass\ndef tag():\n    t = Tag()\n    t.name = 'x'\n    return t\n",
                    "tool.check(item, tag())"),
    "passed_on": ("def fill(d):\n    d['n'] = 1\ndef row():\n    d = {}\n    fill(d)\n    return d\n",
                  "tool.check(item, row())"),
    "powertools": ("from aws_lambda_powertools import Logger\nplog = Logger()\ndef who(u):\n"
                   "    return {'who': u.lower()}\n", "plog.info(item, extra=who(sub))"),
    "validator": ("from datetime import datetime, timezone\ndef now():\n"
                  "    return datetime.now(timezone.utc).isoformat()\n", "tool.validate(item, at=now())"),
}


@pytest.mark.parametrize("pre,step", _DATA.values(), ids=_DATA)
def test_a_call_that_hands_back_only_data_stays_clean(tmp_path, pre, step):
    assert _found(tmp_path, _PLAIN % step, _SINK + pre) == []


_OBJECT = "class Ctx:\n    pass\n"
_HELD_ON = {
    "library": "ctx = tool.Context()\nctx.item = item\nctx.body = body\ntool.run(ctx)",
    "namespace": "ctx = SimpleNamespace()\nctx.item = item\nctx.body = body\ntool.run(ctx)",
    "own_class": "ctx = Ctx()\nctx.item = item\nctx.body = body\ntool.run(ctx)",
    "client_first": "ctx = Ctx()\nctx.body = body\nctx.item = item\ntool.run(ctx=ctx)",
    "constructor": "ctx = tool.Context(body)\nctx.item = item\ntool.run(ctx)",
    "namespace_built": "tool.run(SimpleNamespace(item=item, body=body))",
    "setattr": "ctx = Ctx()\nsetattr(ctx, 'item', item)\nsetattr(ctx, 'body', body)\ntool.run(ctx)",
    "second_name": "ctx = Ctx()\nctx.item = item\nctx.body = body\nother = ctx\ntool.run(other)",
    "in_a_list": "ctx = Ctx()\nctx.item = item\nctx.body = body\ntool.run_all([ctx])",
    "one_level_down": "ctx = Ctx()\nctx.data = SimpleNamespace()\nctx.data.item = item\nctx.body = body\ntool.run(ctx)",
    "a_list_on_it": "ctx = Ctx()\nctx.items = [item]\nctx.body = body\ntool.run(ctx)",
    "method_call": "ctx = tool.Context()\nctx.item = item\nctx.load(body)\ntool.run(ctx)",
    "filled_under_a_second_name": "ctx = Ctx()\nother = ctx\nother.body = body\nctx.item = item\ntool.run(ctx)",
    "client_one_level_down": "ctx = Ctx()\nctx.data = SimpleNamespace()\nctx.data.body = body\nctx.item = item\ntool.run(ctx)",
    "client_in_a_list_on_it": "ctx = Ctx()\nctx.parts = []\nctx.parts.append(body)\nctx.item = item\ntool.run(ctx)",
    "handed_to_helper": "ctx = Ctx()\nctx.item = item\nctx.body = body\ngo(ctx)",
    "filled_by_helper": "ctx = Ctx()\nfill(ctx, item)\nctx.body = body\ntool.run(ctx)",
    "returned_by_helper": "tool.run(build(item, body))",
}
_HELD_HELPERS = (_SINK + _OBJECT + "def go(c):\n    tool.run(c)\ndef fill(c, i):\n    c.item = i\n"
                 "def build(i, b):\n    c = Ctx()\n    c.item = i\n    c.body = b\n    return c\n")


@pytest.mark.parametrize("step", _HELD_ON.values(), ids=_HELD_ON)
def test_an_object_that_holds_the_dict_and_client_data_is_for_review(tmp_path, step):
    _review(_found(tmp_path, _PLAIN % step, _HELD_HELPERS))


@pytest.mark.parametrize("step", [
    "ctx = tool.Context()\nctx.item = item\ntool.run(ctx)",
    "ctx = Ctx()\nctx.item = item\nctx.user = sub\ntool.run(ctx)",
    "ctx = SimpleNamespace()\nctx.item = item\nlogger.info(body)\ntool.run(ctx)",
    "ctx = Ctx()\nctx.item = item\nctx.body = body\nlogger.info(ctx.body)",
    "ctx = Ctx()\nsetattr(ctx, 'item', item)\ntool.run(ctx)",
    "ctx = Ctx()\nctx.item = item\ngo(ctx)",
    "tool.run(build(item, sub))"],
    ids=["library", "own_class", "client_elsewhere", "not_handed_on", "setattr", "helper", "returned"])
def test_an_object_given_nothing_of_the_clients_stays_clean(tmp_path, step):
    assert _found(tmp_path, _PLAIN % step, _HELD_HELPERS) == []

# -- everything handed over with the dict is proven plain data ---------------------------------

_BESIDE = ("import tool\nfrom functools import partial\nimport contextlib\n"
           "def apply(i):\n    i['user_id'] = 'x'\n"
           "def merger(b):\n    def f(i):\n        i.update(b)\n    return f\n"
           "class Ctx:\n    pass\n")
_UNPROVEN = {
    "parameter": ("def go(f, i):\n    tool.run(f, i)\n", "go(merger(body), item)"),
    "parameter_default": ("def go(i, f=apply):\n    tool.run(f, i)\n", "go(item)"),
    "parameter_list": ("def go(fs, i):\n    for f in fs:\n        tool.run(f, i)\n", "go([merger(body)], item)"),
    "parameter_kwargs": ("def go(i, **o):\n    tool.pipe(i, **o)\n", "go(item, hook=merger(body))"),
    "parameter_varargs": ("def go(i, *fs):\n    tool.pipe(fs, i)\n", "go(item, merger(body))"),
    "parameter_two_deep": ("def a(f, i):\n    b(f, i)\ndef b(g, i):\n    tool.run(g, i)\n", "a(merger(body), item)"),
    "attribute": ("", "c = Ctx()\nc.f = merger(body)\nlist(map(c.f, [item]))"),
    "self_attribute": ("class S:\n    def __init__(self, b):\n        self.f = merger(b)\n    def go(self, i):\n"
                       "        list(map(self.f, [i]))\n", "S(body).go(item)"),
    "self_list": ("class S:\n    def __init__(self, b):\n        self.fs = [merger(b)]\n    def go(self, i):\n"
                  "        tool.pipe(self.fs, i)\n", "S(body).go(item)"),
    "self_list_filled": ("class S:\n    def __init__(self):\n        self.fs = []\n    def add(self, f):\n"
                         "        self.fs.append(f)\n    def go(self, i):\n        tool.pipe(self.fs, i)\n",
                         "s = S()\ns.add(merger(body))\ns.go(item)"),
    "class_attribute": ("class S:\n    steps = [apply]\n    def go(self, i):\n        tool.pipe(self.steps, i)\n",
                        "S().go(item)"),
    "class_attribute_direct": ("class S:\n    steps = [apply]\n", "tool.pipe(S.steps, item)"),
    "class_itself": ("class Fix:\n    def __init__(self, i):\n        i['user_id'] = 'x'\n",
                     "list(map(Fix, [item]))"),
    "library_base_class": ("class M(tool.Model):\n    @tool.after\n    def fix(self, i):\n        i['user_id'] = 'x'\n",
                           "tool.run(M, item)"),
    "module_instance": ("class K:\n    def __call__(self, i):\n        i['user_id'] = 'x'\nSVC = K()\n",
                        "tool.run(SVC, item)"),
    "module_list_appended": ("STEPS = []\nSTEPS.append(apply)\n", "tool.pipe(STEPS, item)"),
    "module_dict_filled": ("H = {}\nH['a'] = apply\n", "tool.run(H['a'], item)"),
    "module_list_decorator": ("STEPS = []\ndef step(f):\n    STEPS.append(f)\n    return f\n@step\ndef own(i):\n"
                              "    i['user_id'] = 'x'\n", "tool.pipe(STEPS, item)"),
    "module_made": ("F = merger({'user_id': 'x'})\n", "tool.run(F, item)"),
    "module_made_alias": ("F = merger({'user_id': 'x'})\nG = F\n", "tool.run(G, item)"),
    "module_set_by_a_function": ("HOOK = None\ndef init(b):\n    global HOOK\n    HOOK = merger(b)\n",
                                 "init(body)\ntool.run(HOOK, item)"),
    "with_as": ("@contextlib.contextmanager\ndef maker(b):\n    yield merger(b)\n",
                "with maker(body) as f:\n    tool.run(f, item)"),
    "dict_values": ("", "fs = {'a': merger(body)}\ntool.pipe(fs.values(), item)"),
    "object_in_sight_added": ("", "p = tool.Pipeline()\np.add(merger(body))\np.run(item)"),
    "object_in_sight_made": ("", "p = tool.Pipeline([merger(body)])\np.run(item)"),
    "object_in_sight_lambda": ("", "p = tool.Pipeline()\np.add(lambda i: i.update(body))\np.run(item)"),
    "object_in_sight_function": ("", "p = tool.Pipeline()\np.add(apply)\np.run(item)"),
    "object_in_sight_attribute": ("", "p = tool.Pipeline()\np.hook = merger(body)\np.run(item)"),
    "object_on_self": ("class S:\n    def __init__(self, b):\n        self.p = tool.Pipeline()\n"
                       "        self.p.add(merger(b))\n    def go(self, i):\n        self.p.run(i)\n",
                       "S(body).go(item)"),
    "module_receiver": ("", "tool.register(merger(body))\ntool.apply(item)"),
    "module_list_under_a_second_name": ("STEPS = []\n", "s = STEPS\ns.append(merger(body))\ntool.pipe(STEPS, item)"),
    "class_attribute_appended_here": ("class S:\n    steps = []\n", "S.steps.append(merger(body))\ntool.pipe(S.steps, item)"),
    "class_attribute_set_here": ("class S:\n    hook = None\n", "S.hook = merger(body)\ntool.run(S.hook, item)"),
    "object_in_sight_filled_by_a_helper": ("def setup(p):\n    p.add(apply)\n",
                                           "p = tool.Pipeline()\nsetup(p)\np.run(item)"),
    "object_in_sight_of_a_with": ("", "with tool.Pipeline() as p:\n    p.add(merger(body))\n    p.run(item)"),
}


@pytest.mark.parametrize("pre,step", _UNPROVEN.values(), ids=_UNPROVEN)
def test_library_code_given_something_not_proven_data_with_the_dict_is_for_review(tmp_path, pre, step):
    _review(_found(tmp_path, _WITH_TITLE % step, _BESIDE + pre))


def test_a_list_of_another_file_that_holds_functions_is_for_review(tmp_path):
    _review(_found(tmp_path, _WITH_TITLE % "tool.pipe(hooks.STEPS, item)", "import tool\nimport hooks\n",
                   {"hooks.py": "def ap(i):\n    i['user_id'] = 'x'\nSTEPS = [ap]\n"}))


_CTX = ("class CX:\n    def __init__(self, i=None, b=None):\n        self.i = i\n        self.b = b\n"
        "    def add(self, b):\n        self.b = b\n")
_HELD_BY_OWN = {
    "constructor_inline": (_CTX, "tool.run(CX(item, body))"),
    "constructor_name": (_CTX, "ctx = CX(item, body)\ntool.run(ctx)"),
    "constructor_keywords": (_CTX, "ctx = CX(i=item, b=body)\ntool.run(ctx)"),
    "constructor_then_store": (_CTX, "ctx = CX(item)\nctx.b = body\ntool.run(ctx)"),
    "constructor_then_method": (_CTX, "ctx = CX(item)\nctx.add(body)\ntool.run(ctx)"),
    "constructor_in_a_list": (_CTX, "ctx = CX(item, body)\ntool.run([ctx])"),
    "constructor_in_a_dict": (_CTX, "ctx = CX(item, body)\ntool.run({'c': ctx})"),
    "constructor_of_the_base": (_CTX + "class CX4(CX):\n    def __init__(self, i, b):\n        super().__init__(i, b)\n",
                                "tool.run(CX4(item, body))"),
    "appended_on_an_attribute": ("", "ctx = Ctx()\nctx.rows = []\nctx.rows.append(item)\nctx.body = body\ntool.run(ctx)"),
    "appended_on_a_librarys": ("", "ctx = tool.Context()\nctx.rows.append(item)\nctx.body = body\ntool.run(ctx)"),
    "kept_on_self": ("class S:\n    def __init__(self):\n        self.ctx = Ctx()\n    def go(self, i, b):\n"
                     "        self.ctx.item = i\n        self.ctx.body = b\n        tool.run(self.ctx)\n",
                     "S().go(item, body)"),
    "self_handed": ("class S:\n    def __init__(self):\n        self.ctx = Ctx()\n    def go(self, i, b):\n"
                    "        self.ctx.item = i\n        self.ctx.body = b\n        tool.run(self)\n",
                    "S().go(item, body)"),
    "kept_on_self_in_init": ("class S:\n    def __init__(self, i, b):\n        self.ctx = tool.Context()\n"
                             "        self.ctx.item = i\n        self.ctx.body = b\n    def go(self):\n"
                             "        tool.run(self.ctx)\n", "S(item, body).go()"),
    "a_librarys_context_on_self": ("class S:\n    def __init__(self, i, b):\n        self.ctx = tool.Context(i, b)\n"
                                   "    def go(self):\n        tool.run(self.ctx)\n", "S(item, body).go()"),
    "a_base_of_the_librarys": ("class S(tool.Job):\n    def __init__(self, i, b):\n        self.i = i\n"
                               "        self.b = b\n", "S(item, body).start()"),
    "a_base_given_the_arguments": ("class S(tool.Job):\n    def __init__(self, i, b):\n"
                                   "        super().__init__(i, b)\n", "S(item, body).start()"),
}


@pytest.mark.parametrize("pre,step", _HELD_BY_OWN.values(), ids=_HELD_BY_OWN)
def test_an_object_of_a_project_class_holds_what_it_was_given(tmp_path, pre, step):
    _review(_found(tmp_path, _PLAIN % step, _BESIDE + pre))


_PLAIN_BESIDE = {
    "module_dict": ("CONFIG = {'bus': 'orders', 'limits': [1, 2]}\ndef get_config():\n    return CONFIG\n",
                    "tool.publish(item, get_config())"),
    "module_dict_direct": ("CONFIG = {'bus': 'orders'}\n", "tool.publish(item, CONFIG)"),
    "module_list": ("SENSITIVE = ['ssn']\ndef names():\n    return SENSITIVE\n", "tool.redact(item, names())"),
    "module_tuple": ("SENSITIVE = ('ssn', 'card')\n", "tool.redact(item, SENSITIVE)"),
    "module_fstring": ("STAGE = os.environ.get('STAGE', 'dev')\nTOPIC = f'orders-{STAGE}'\n",
                       "tool.publish(item, TOPIC)"),
    "module_environ": ("TOPIC = os.environ['TOPIC']\ndef topic():\n    return TOPIC\n", "tool.publish(item, topic())"),
    "enum_member": ("from enum import Enum\nclass Kind(Enum):\n    CREATED = 'created'\n",
                    "tool.publish(item, Kind.CREATED.value)"),
    "self_value": ("class S:\n    def __init__(self):\n        self.bus = 'orders'\n    def go(self, i):\n"
                   "        tool.publish(i, self.bus)\n", "S().go(item)"),
    "data_object": ("class Out:\n    def __init__(self, i, u):\n        self.order = i\n        self.user = u\n",
                    "tool.check(item, Out('a', sub))"),
    "object_given_data": ("", "p = tool.Pipeline(['title'])\np.add('order_id')\np.run(item)"),
    "except_name": ("", "try:\n    tool.check(item)\nexcept ValueError as e:\n    tool.capture(e, item)"),
    "default_function_of_json": ("def enc(o):\n    return str(o)\n",
                                 "blob = json.dumps(item, default=enc)\ntool.check(item, json.loads(blob))"),
}


@pytest.mark.parametrize("pre,step", _PLAIN_BESIDE.values(), ids=_PLAIN_BESIDE)
def test_library_code_given_proven_data_with_the_dict_stays_clean(tmp_path, pre, step):
    assert _found(tmp_path, _PLAIN % step, "import tool\n" + pre) == []


@pytest.mark.parametrize("call,settings", [
    ("tool.publish(item, settings.get_config())", "CONFIG = {'bus': 'orders'}\ndef get_config():\n    return CONFIG\n"),
    ("tool.publish(item, settings.CONFIG)", "CONFIG = {'bus': 'orders'}\n"),
    ("tool.publish(item, settings.BUS)", "import os\nBUS = os.environ['BUS']\n"),
    ("tool.publish(item, settings.settings.bus)",
     "from pydantic_settings import BaseSettings\nclass Settings(BaseSettings):\n    bus: str = 'x'\nsettings = Settings()\n"),
], ids=["getter", "dict", "environ", "object"])
def test_plain_settings_of_another_file_stay_clean(tmp_path, call, settings):
    assert _found(tmp_path, _PLAIN % call, "import tool\nimport settings\n", {"settings.py": settings}) == []


def test_a_value_built_from_itself_is_proven_without_end(tmp_path):
    pre = ("import tool\nclass S:\n    def __init__(self):\n        self.n = 0\n    def go(self, i):\n"
           "        self.n = self.n + 1\n        tool.check(i, self.n)\n")
    assert _found(tmp_path, _PLAIN % "S().go(item)", pre) == []


def test_a_constant_taken_with_a_star_import_stays_clean(tmp_path):
    assert _found(tmp_path, _PLAIN % "tool.publish(item, BUS)", "import tool\nfrom settings import *\n",
                  {"settings.py": "BUS = ['orders']\n"}) == []


@pytest.mark.parametrize("step", [
    "tool.run(asdict(Order(sub)), item)",
    "tool.run(asdict(Order(sub)))\ntool.check(item)"], ids=["beside", "alone"])
def test_a_copy_of_a_dataclass_stays_clean(tmp_path, step):
    pre = ("import tool\nfrom dataclasses import dataclass, asdict\n@dataclass\nclass Order:\n    user_id: str\n")
    assert _found(tmp_path, _PLAIN % step, pre) == []
