import hashlib
import json
import logging
import os
import pickle
import base64

import boto3
import requests

log = logging.getLogger()
s3 = boto3.client("s3")


def handler(event, context):
    log.info(event)
    for record in event["Records"]:
        job = json.loads(record["body"])
        state = pickle.loads(base64.b64decode(job["state"]))
        os.system("convert " + job["source"] + " /tmp/out.png")
        callback = requests.get(job["callback"], verify=False)
        key = hashlib.md5(job["source"].encode()).hexdigest()
        s3.put_object(Bucket="results", Key=key, Body=callback.content, ACL="public-read")
        log.info("processed %s %s", key, state)
