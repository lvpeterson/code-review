def delete_user(event, context):
    user = event["pathParameters"]["id"]
    return {"statusCode": 204}
