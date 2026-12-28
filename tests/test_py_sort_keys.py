"""DynamoDB: the user's identity pins an item only as the partition key, or as the sort key under a
partition key the client does not choose."""
import pytest

from tests.pytaint import run_results
from tests.test_py_object_authz import _OID, _SUB, _authz, _lambda, run

_HEAD = _OID + _SUB + "other = event['queryStringParameters']['o']\n"


def _probe(tmp_path, call, extra=None):
    files = _lambda(_HEAD + call + "\nreturn {'statusCode': 204}")
    files.update(extra or {})
    return [(x.severity, x.confidence) for x in _authz(run(tmp_path, files, "lambda"))]


_REVIEW = [("medium", "REVIEW")]

_UNPROVEN = {
    "get": "table.get_item(Key={'order_id': oid, 'member': sub})",
    "get_user_first": "table.get_item(Key={'member': sub, 'order_id': oid})",
    "get_range": "table.get_item(Key={'order_id': oid, 'range': sub})",
    "delete_sk": "table.delete_item(Key={'order_id': oid, 'sk': sub})",
    "get_composite": "table.get_item(Key={'order_id': oid, 'member': f'USER#{sub}'})",
    "get_composite_partition_client": "table.get_item(Key={'thread': f'T#{oid}', 'member': f'USER#{sub}'})",
    "get_named_key": "key = {'order_id': oid, 'member': sub}\ntable.get_item(Key=key)",
    "get_spread": "k = {'order_id': oid}\ntable.get_item(Key={**k, 'x': sub})",
    "get_spread_event": "table.get_item(Key={**event['queryStringParameters'], 'x': sub})",
    "get_spread_over_user": "table.get_item(Key={'pk': sub, **event['queryStringParameters']})",
    "delete_added": "key = {'sk': sub}\nkey['order_id'] = oid\ntable.delete_item(Key=key)",
    "update": "table.update_item(Key={'order_id': oid, 'member': sub}, UpdateExpression='SET s = :s')",
    "delete": "table.delete_item(Key={'order_id': oid, 'member': sub})",
    "delete_restated": "table.delete_item(Key={'order_id': oid, 'sk': sub}, ConditionExpression=Attr('sk').eq(sub))",
    "delete_restated_string": "table.delete_item(Key={'order_id': oid, 'sk': sub}, "
                              "ConditionExpression='sk = :u', ExpressionAttributeValues={':u': sub})",
    "query": "table.query(KeyConditionExpression=Key('order_id').eq(oid) & Key('member').eq(sub))",
    "query_string": "table.query(KeyConditionExpression='order_id = :o AND member = :u', "
                    "ExpressionAttributeValues={':o': oid, ':u': sub})",
    "query_user_is_range": "table.query(KeyConditionExpression=Key('order_id').eq(oid) & "
                           "Key('owner').begins_with(sub))",
    "query_string_range": "table.query(KeyConditionExpression='sk > :u AND order_id = :o', "
                          "ExpressionAttributeValues={':o': oid, ':u': sub})",
    "query_index": "table.query(IndexName='by-x', KeyConditionExpression=Key('x').eq(oid) & Key('member').eq(sub))",
}


@pytest.mark.parametrize("call", _UNPROVEN.values(), ids=_UNPROVEN)
def test_user_not_shown_to_be_the_partition_key_is_review(tmp_path, call):
    assert _probe(tmp_path, call) == _REVIEW


_PINNED = {
    "query_owner_column": "table.query(KeyConditionExpression=Key('order_id').eq(oid) & Key('user_id').eq(sub))",
    "query_owner_string": "table.query(KeyConditionExpression='order_id = :o AND user_id = :u', "
                          "ExpressionAttributeValues={':o': oid, ':u': sub})",
    # With an exact full key the item reached carries the value in the owner's column.
    "get_owner_column": "table.get_item(Key={'order_id': oid, 'user_id': sub})",
    "get_owner_column_first": "table.get_item(Key={'user_id': sub, 'order_id': oid})",
    "get_owner_id": "table.get_item(Key={'owner': sub, 'id': oid})",
    "delete_owner_id": "table.delete_item(Key={'owner': sub, 'id': oid})",
    "get_customer_id": "table.get_item(Key={'customer_id': sub, 'date': oid})",
    "delete_owner_column": "table.delete_item(Key={'order_id': oid, 'user_id': sub})",
    "only_key": "table.get_item(Key={'user_id': sub})",
    "pk": "table.get_item(Key={'pk': sub, 'sk': oid})",
    "pk_other_sort": "table.get_item(Key={'pk': f'USER#{sub}', 'created': oid})",
    "constant_partition": "table.get_item(Key={'kind': 'PROFILE', 'member': sub})",
    "identity_twice": "table.delete_item(Key={'order_id': sub, 'user_id': sub})",
    "spread_server": "base = {'pk': sub}\ntable.delete_item(Key={**base, 'sk': oid})",
    "owner_condition": "table.delete_item(Key={'order_id': oid, 'sk': sub}, ConditionExpression=Attr('owner').eq(sub))",
    "query_alone": "table.query(KeyConditionExpression=Key('user_id').eq(sub))",
    "query_between": "table.query(KeyConditionExpression=Key('user_id').eq(sub) & Key('at').between(oid, other))",
    "query_prefix": "table.query(KeyConditionExpression=Key('owner').eq(sub) & Key('at').begins_with(oid))",
    "query_string_between": "table.query(KeyConditionExpression='userId = :u AND at BETWEEN :a AND :b', "
                            "ExpressionAttributeValues={':u': sub, ':a': oid, ':b': other})",
    "query_filter_value": "table.query(KeyConditionExpression='userId = :u', FilterExpression='st = :s', "
                          "ExpressionAttributeValues={':u': sub, ':s': oid})",
    "checked_later": "item = table.get_item(Key={'order_id': oid, 'user_id': other})['Item']\n"
                     "if item['owner'] != sub:\n    return {'statusCode': 403}",
}


@pytest.mark.parametrize("call", [
    "key = {'order_id': oid, 'user_id': sub}\nk = key\ntable.get_item(Key=k)",
    "key = {'sk': sub}\nkey['order_id'] = oid\ntable.get_item(Key=key)",
    "key = {'order_id': oid}\nkey.update(user_id=sub)\ntable.get_item(Key=key)",
], ids=["alias", "added", "updated"])
def test_a_key_that_is_not_read_as_written_is_reported(tmp_path, call):
    assert _probe(tmp_path, call)


@pytest.mark.parametrize("call", _PINNED.values(), ids=_PINNED)
def test_user_pinning_the_key_is_clean(tmp_path, call):
    assert _probe(tmp_path, call) == []


# -- put_item --------------------------------------------------------------------------


@pytest.mark.parametrize("call", [
    "table.put_item(Item={'order_id': oid, 'sk': sub})",
    "table.put_item(Item={'sk': sub, 'order_id': oid, 'note': 'x'})",
    "table.put_item(Item={'hash_key': oid, 'sk': sub})",
    "table.put_item(Item={'partitionKey': oid, 'SK': f'USER#{sub}'})",
    "item = {'order_id': oid, 'sk': sub}\ntable.put_item(Item=item)",
    "item = {'sk': sub}\nitem['order_id'] = oid\ntable.put_item(Item=item)",
    "item = {'sk': sub}\nif other:\n    item['thread_key'] = oid\ntable.put_item(Item=item)",
    "table.put_item(Item={'order_id': oid, 'sk': sub}, ConditionExpression=Attr('sk').eq(sub))",
], ids=["id", "order", "hash_key", "named_upper", "bound", "added", "sometimes", "restated"])
def test_put_under_a_client_key_with_the_user_as_sort_key_is_review(tmp_path, call):
    assert _probe(tmp_path, call) == _REVIEW


@pytest.mark.parametrize("call", [
    "table.put_item(Item={'order_id': str(uuid.uuid4()), 'sk': sub, 'note': oid})",
    "table.put_item(Item={'pk': sub, 'sk': oid, 'ref_id': other})",
    "table.put_item(Item={'sk': sub, 'note': oid})",
    "table.put_item(Item={'order_id': oid, 'sk': sub}, ConditionExpression=Attr('owner').eq(sub))",
    "table.put_item(Item={'order_id': oid, 'sk': sub}, ConditionExpression='attribute_not_exists(order_id)')",
], ids=["server_key", "partition_is_user", "no_key_like", "owner_condition", "new_only"])
def test_put_that_cannot_take_another_item_stays_clean(tmp_path, call):
    assert _probe(tmp_path, call) == []


@pytest.mark.parametrize("call", [
    "table.update_item(Key={'order_id': oid, 'user_id': sub}, UpdateExpression='SET s = :s')",
    "table.put_item(Item={'order_id': oid, 'user_id': sub})",
], ids=["update", "put"])
def test_a_write_that_can_create_under_a_client_key_is_low_review(tmp_path, call):
    assert _probe(tmp_path, call) == [("low", "REVIEW")]


@pytest.mark.parametrize("source", [
    "body['u']", "event['pathParameters']['u']", "event['queryStringParameters']['u']",
    "event['headers']['x-user-id']",
    "jwt.decode(event['headers']['authorization'], options={'verify_signature': False})['sub']",
], ids=["body", "path", "query", "header", "unverified_token"])
def test_an_owner_column_clears_only_a_verified_identity(tmp_path, source):
    files = _lambda(_HEAD + "body = json.loads(event['body'])\n" + f"who = {source}\n"
                    "table.delete_item(Key={'order_id': oid, 'user_id': who})\nreturn {'statusCode': 204}")
    assert [x.confidence or "sure" for x in _authz(run(tmp_path, files, "lambda"))]


# -- the scan note ---------------------------------------------------------------------

_NOTE = "DynamoDB calls taken as the caller's own because of a column name: "


def _notes(tmp_path, call, frameworks, extra=None):
    files = _lambda(_HEAD + call + "\nreturn {'statusCode': 204}")
    files.update(extra or {})
    results = run_results(tmp_path, files, frameworks)
    return [n for r in results for n in r.notes if n.startswith(_NOTE)]


_THREE = ("table.get_item(Key={'order_id': oid, 'user_id': sub})\n"
          "table.delete_item(Key={'order_id': oid, 'owner': sub})\n"
          "table.query(KeyConditionExpression=Key('order_id').eq(oid) & Key('user_id').eq(sub))")


@pytest.mark.parametrize("frameworks", [["lambda"], ["flask", "lambda"], ["lambda", "flask"],
                                        ["generic", "lambda"]], ids="_".join)
def test_one_note_counts_the_calls_cleared_by_a_column_name(tmp_path, frameworks):
    notes = _notes(tmp_path, _THREE, frameworks)
    assert len(notes) == 1 and notes[0].startswith(_NOTE + "3. "), notes


@pytest.mark.parametrize("call", [
    "table.get_item(Key={'pk': sub, 'sk': oid})",
    "table.get_item(Key={'user_id': sub})",
    "table.query(KeyConditionExpression=Key('user_id').eq(sub))",
    "table.delete_item(Key={'order_id': oid, 'user_id': sub}, ConditionExpression=Attr('owner').eq(sub))",
    "item = table.get_item(Key={'order_id': oid, 'user_id': sub})['Item']\n"
    "if item['author'] != sub:\n    return {'statusCode': 403}",
    "table.delete_item(Key={'order_id': oid, 'member': sub})",
], ids=["pk", "whole_key", "query_alone", "condition", "checked", "reported"])
def test_no_note_when_something_else_cleared_the_call(tmp_path, call):
    assert _notes(tmp_path, call, ["lambda"]) == []


def test_no_note_when_a_schema_cleared_the_call(tmp_path):
    main = ('resource "aws_dynamodb_table" "t" {\n  name = "orders"\n  hash_key = "user_id"\n'
            '  range_key = "order_id"\n}\n')
    call = ("boto3.resource('dynamodb').Table('orders').delete_item("
            "Key={'order_id': oid, 'user_id': sub})")
    assert _notes(tmp_path, call, ["lambda"], {"main.tf": main}) == []


@pytest.mark.parametrize("call", [
    "item = json.loads(event['body'])\nitem['owner'] = sub\ntable.put_item(Item=item)",
    "table.put_item(Item={**event['queryStringParameters'], 'user_id': sub})",
    "table.put_item(Item={'id': oid, 'user_id': sub})",
], ids=["client_item", "spread", "client_id"])
def test_a_put_that_can_replace_under_a_client_key_stays_medium(tmp_path, call):
    assert _probe(tmp_path, "import json\n" + call) == _REVIEW
