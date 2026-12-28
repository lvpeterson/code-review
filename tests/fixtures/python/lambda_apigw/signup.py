import json

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from helpers import reset_token
from models import Profile

engine = create_engine("sqlite:////var/task/accounts.db")


def handler(event, context):
    with Session(engine) as session:
        session.add(Profile(**json.loads(event["body"])))
        session.commit()
    return {"statusCode": 201, "body": json.dumps({"reset_token": reset_token()})}
