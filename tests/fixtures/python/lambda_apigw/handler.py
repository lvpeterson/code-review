import json
import logging
import sqlite3

import boto3
import jwt
import requests

import helpers

log = logging.getLogger()
table = boto3.resource("dynamodb").Table("accounts")


def handler(event, context):
    log.info(event)
    path = event["path"]
    body = json.loads(event["body"] or "{}")
    claims = jwt.decode(event["headers"]["authorization"], options={"verify_signature": False})
    account_id = event["pathParameters"]["id"]
    if path == "/login":
        helpers.record_attempt(body["email"], body["password"])
        return reply(200, {"token": helpers.password_digest(body["password"])})
    if path == "/admin/delete":
        table.delete_item(Key={"id": account_id})
        return reply(204, {})
    if path == "/search":
        db = sqlite3.connect("/var/task/accounts.db")
        query = event["queryStringParameters"]["q"]
        found = db.execute("SELECT id FROM accounts WHERE email = '" + query + "'").fetchall()
        return reply(200, {"rows": found})
    table.put_item(Item={**body, "owner": claims["sub"]})
    rows = table.scan(Limit=int(event["queryStringParameters"]["limit"]))
    try:
        requests.get(body["logo_url"], verify=False)
    except Exception as exc:
        return reply(500, {"error": str(exc)})
    item = table.get_item(Key={"id": account_id})["Item"]
    return reply(200, {"item": item, "rows": rows["Items"]})


def reply(status, payload):
    return {"statusCode": status, "headers": {"Access-Control-Allow-Origin": "*"}, "body": json.dumps(payload)}
