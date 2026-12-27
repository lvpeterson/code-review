"""boto3 statement APIs (DynamoDB PartiQL, RDS Data, Redshift Data, Athena) as SQL sinks."""
import pytest

import pytaint

SQL = ("SQLI-001", "LMB-004")


def _flask(body: str) -> dict:
    return {"requirements.txt": "flask\nboto3\n",
            "app.py": "import boto3\nfrom flask import Flask, request\napp = Flask(__name__)\n"
                      "@app.route('/q')\ndef q():\n    v = request.args['v']\n" + body + "    return 'ok'\n"}


def _sql(tmp_path, files, framework="flask"):
    return [(f.check_id, f.severity, f.confidence) for f in pytaint.run(tmp_path, files, framework)
            if f.check_id in SQL]


BUILT = "f\"SELECT * FROM t WHERE a = '{v}'\""


@pytest.mark.parametrize("body", [
    f"    boto3.client('dynamodb').execute_statement(Statement={BUILT})\n",
    f"    c = boto3.client('dynamodb')\n    c.execute_statement(Statement={BUILT})\n",
    f"    c = boto3.session.Session().client('dynamodb')\n    c.batch_execute_statement(Statements=[{{'Statement': {BUILT}}}])\n",
    f"    c = boto3.client('dynamodb')\n    c.execute_transaction(TransactStatements=[{{'Statement': {BUILT}}}])\n",
    f"    boto3.resource('dynamodb').meta.client.execute_statement(Statement={BUILT})\n",
    f"    r = boto3.resource('dynamodb')\n    r.meta.client.execute_statement(Statement={BUILT})\n",
    f"    c = boto3.client('rds-data')\n    c.execute_statement(resourceArn='a', secretArn='b', sql={BUILT})\n",
    f"    c = boto3.client(service_name='rds-data')\n    c.batch_execute_statement(sql={BUILT})\n",
    f"    c = boto3.client('redshift-data')\n    c.execute_statement(Database='d', Sql={BUILT})\n",
    f"    c = boto3.client('redshift-data')\n    c.batch_execute_statement(Sqls=[{BUILT}])\n",
    f"    c = boto3.client('athena')\n    c.start_query_execution(QueryString={BUILT})\n",
])
def test_known_client_is_sure(tmp_path, body):
    assert _sql(tmp_path, _flask(body)) == [("SQLI-001", "high", None)]


def test_module_and_self_clients_are_sure(tmp_path):
    files = _flask(f"    db.execute_statement(Statement={BUILT})\n    Repo().find(v)\n")
    files["app.py"] = files["app.py"].replace("app = Flask", "db = boto3.client('dynamodb')\napp = Flask")
    files["app.py"] += ("class Repo:\n    def __init__(self):\n        self.rds = boto3.client('rds-data')\n"
                        "    def find(self, v):\n        self.rds.execute_statement(sql='x' + v)\n")
    assert _sql(tmp_path, files) == [("SQLI-001", "high", None)] * 2


def test_client_from_another_module_is_sure(tmp_path):
    files = _flask(f"    db.execute_statement(Statement={BUILT})\n")
    files["app.py"] = files["app.py"].replace("import boto3\n", "from clients import db\n")
    files["clients.py"] = "import boto3\ndb = boto3.client('dynamodb')\n"
    assert _sql(tmp_path, files) == [("SQLI-001", "high", None)]


@pytest.mark.parametrize("body", [
    f"    get_client().execute_statement(Statement={BUILT})\n",                       # unknown factory
    f"    c = boto3.client(request.args['s'])\n    c.execute_statement(Statement={BUILT})\n",
    f"    c = boto3.client('dynamodb')\n    c = other()\n    c.execute_statement(Statement={BUILT})\n",
    f"    c = boto3.client('rds-data')\n    c.execute_statement(Statement={BUILT})\n",  # wrong service
    f"    c = boto3.client('dynamodb')\n    p = {{'Statement': {BUILT}}}\n    c.execute_statement(**p)\n",
    "    c = boto3.client('dynamodb')\n    items = [{'Statement': x} for x in v.split()]\n"
    "    c.batch_execute_statement(Statements=items)\n",
])
def test_unproven_is_review(tmp_path, body):
    got = _sql(tmp_path, _flask(body))
    assert got and all(sev == "medium" and conf == "REVIEW" for _, sev, conf in got), got


@pytest.mark.parametrize("body", [
    "    c = boto3.client('dynamodb')\n    c.execute_statement(Statement='SELECT * FROM t WHERE a = ?', "
    "Parameters=[{'S': v}])\n",
    "    c = boto3.client('dynamodb')\n    c.batch_execute_statement(Statements=[{'Statement': 'SELECT ?', "
    "'Parameters': [{'S': v}]}])\n",
    "    c = boto3.client('rds-data')\n    c.execute_statement(sql='SELECT :a', parameters=[{'name': 'a', "
    "'value': {'stringValue': v}}])\n",
    "    c = boto3.client('athena')\n    c.start_query_execution(QueryString='SELECT ?', ExecutionParameters=[v])\n",
    "    other().execute_statement(v)\n",
    "    c = boto3.client('athena')\n    c.start_query_execution(WorkGroup=v, QueryString='SELECT 1')\n",
])
def test_bound_parameters_are_clean(tmp_path, body):
    assert _sql(tmp_path, _flask(body)) == []


def _handler(body: str) -> dict:
    return {"requirements.txt": "boto3\n",
            "handler.py": "import boto3\nfrom data import run\ndb = boto3.client('dynamodb')\n"
                          "def handler(event, context):\n    v = event['q']\n" + body + "    return {}\n",
            "data.py": "def run(client, v):\n    client.execute_statement(Statement='S ' + v)\n"}


def test_lambda_event(tmp_path):
    got = _sql(tmp_path, _handler(f"    db.execute_statement(Statement={BUILT})\n"), "lambda")
    assert got == [("LMB-004", "high", None)]


def test_lambda_client_passed_to_helper_is_review(tmp_path):
    got = _sql(tmp_path, _handler("    run(db, v)\n"), "lambda")
    assert got == [("LMB-004", "medium", "REVIEW")]
