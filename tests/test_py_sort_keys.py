"""DynamoDB: the user's identity pins an item only as the partition key, or as the sort key under a
partition key the client does not choose."""
import pytest

from tests.test_py_object_authz import _OID, _SUB, _authz, _lambda, run

_HEAD = _OID + _SUB + "other = event['queryStringParameters']['o']\n"


def _probe(tmp_path, call, extra=None):
    files = _lambda(_HEAD + call + "\nreturn {'statusCode': 204}")
    files.update(extra or {})
    return [(x.severity, x.confidence) for x in _authz(run(tmp_path, files, "lambda"))]


_REVIEW = [("medium", "REVIEW")]

_UNPROVEN = {
    "get": "table.get_item(Key={'order_id': oid, 'user_id': sub})",
    "get_user_first": "table.get_item(Key={'user_id': sub, 'order_id': oid})",
    "get_owner_id": "table.get_item(Key={'owner': sub, 'id': oid})",
    "get_composite": "table.get_item(Key={'order_id': oid, 'member': f'USER#{sub}'})",
    "get_composite_partition_client": "table.get_item(Key={'thread': f'T#{oid}', 'member': f'USER#{sub}'})",
    "get_named_key": "key = {'order_id': oid, 'user_id': sub}\ntable.get_item(Key=key)",
    "get_spread": "k = {'order_id': oid}\ntable.get_item(Key={**k, 'x': sub})",
    "get_spread_event": "table.get_item(Key={**event['queryStringParameters'], 'x': sub})",
    "get_spread_over_user": "table.get_item(Key={'pk': sub, **event['queryStringParameters']})",
    "delete_added": "key = {'sk': sub}\nkey['order_id'] = oid\ntable.delete_item(Key=key)",
    "update": "table.update_item(Key={'order_id': oid, 'user_id': sub}, UpdateExpression='SET s = :s')",
    "delete": "table.delete_item(Key={'order_id': oid, 'user_id': sub})",
    "delete_restated": "table.delete_item(Key={'order_id': oid, 'sk': sub}, ConditionExpression=Attr('sk').eq(sub))",
    "delete_restated_string": "table.delete_item(Key={'order_id': oid, 'user_id': sub}, "
                              "ConditionExpression='user_id = :u', ExpressionAttributeValues={':u': sub})",
    "query": "table.query(KeyConditionExpression=Key('order_id').eq(oid) & Key('user_id').eq(sub))",
    "query_string": "table.query(KeyConditionExpression='order_id = :o AND user_id = :u', "
                    "ExpressionAttributeValues={':o': oid, ':u': sub})",
    "query_user_is_range": "table.query(KeyConditionExpression=Key('order_id').eq(oid) & "
                           "Key('owner').begins_with(sub))",
    "query_string_range": "table.query(KeyConditionExpression='sk > :u AND order_id = :o', "
                          "ExpressionAttributeValues={':o': oid, ':u': sub})",
    "query_index": "table.query(IndexName='by-x', KeyConditionExpression=Key('x').eq(oid) & Key('owner').eq(sub))",
}


@pytest.mark.parametrize("call", _UNPROVEN.values(), ids=_UNPROVEN)
def test_user_not_shown_to_be_the_partition_key_is_review(tmp_path, call):
    assert _probe(tmp_path, call) == _REVIEW


_PINNED = {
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
