from pyfix import make_tree
from checks.py.project import clear_project_cache
from checks import aws_lambda
from languages.python.lambda_analyzer import LambdaAnalyzer


def _norm(f):
    return f.file.replace("\\", "/")


def test_cross_module_helper_is_followed(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {
        "fn/db.py": "def q(cur, n):\n    cur.execute(f\"SELECT * FROM t WHERE n='{n}'\")\n",
        "fn/handler.py": "import sqlite3\nfrom db import q\ndef handler(event, context):\n    q(sqlite3.connect(':memory:').cursor(), event['n'])\n"})
    fs, _ = aws_lambda.scan_project(tmp_path)
    assert any(f.check_id == "LMB-004" and _norm(f) == "fn/db.py" and f.severity == "high" for f in fs)


def test_api_surface_stamped_by_trigger(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"fn/h.py": "import os\ndef handler(event, context):\n    os.system(event['body'])\n"
                                     "    return {'statusCode': 200}\n"})
    res = LambdaAnalyzer(tmp_path).analyze()
    f = next(f for f in res.findings if f.check_id == "LMB-001")
    assert f.api_surface is True


def test_sqs_handler_is_not_api_surface(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"fn/h.py": "import os\ndef handler(event, context):\n    for r in event['Records']:\n"
                                     "        os.system(r['body'])\n"})
    res = LambdaAnalyzer(tmp_path).analyze()
    f = next(f for f in res.findings if f.check_id == "LMB-001")
    assert f.api_surface is False and f.severity == "high"


def test_finding_outside_handler_has_no_api_surface(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"fn/h.py": "import yaml\ndef handler(event, context):\n    return {'statusCode': 200}\n"
                                     "def load(text):\n    return yaml.load(text)\n"})
    res = LambdaAnalyzer(tmp_path).analyze()
    f = next(f for f in res.findings if f.check_id == "LMB-003")
    assert f.line == 5 and f.api_surface is None and f.severity == "medium" and f.confidence == "REVIEW"


def test_no_web_ids_for_lambda_handler_sinks(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {
        "fn/db.py": "def q(cur, n):\n    cur.execute(f\"SELECT * FROM t WHERE n='{n}'\")\n",
        "fn/h.py": "import os, sqlite3\nfrom db import q\ndef handler(event, context):\n    os.system(event['c'])\n"
                   "    q(sqlite3.connect(':memory:').cursor(), event['n'])\n    return {'statusCode': 200}\n"})
    res = LambdaAnalyzer(tmp_path).analyze()
    ids = {f.check_id for f in res.findings}
    assert {"LMB-001", "LMB-004"} <= ids
    assert not ids & {"CMD-001", "SQLI-001"}


def test_assume_role_and_download_file(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"fn/h.py": "import boto3\ndef handler(event, context):\n"
                                     "    boto3.client('sts').assume_role(RoleArn=event['r'], RoleSessionName='x')\n"
                                     "    boto3.client('s3').download_file('b', 'k', event['p'])\n"})
    fs, _ = aws_lambda.scan_project(tmp_path)
    got = {(f.check_id, f.line, f.severity) for f in fs}
    assert ("LMB-016", 3, "high") in got and ("LMB-006", 4, "medium") in got


def test_untainted_deserialization_is_review(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"fn/h.py": "import pickle\ndef handler(event, context):\n    return pickle.loads(open('/opt/x', 'rb').read())\n"})
    fs, _ = aws_lambda.scan_project(tmp_path)
    f = next(f for f in fs if f.check_id == "LMB-003")
    assert (f.severity, f.confidence) == ("medium", "REVIEW")


def test_web_route_wins_over_lambda_for_same_sink(tmp_path):
    from languages import python as _py
    from languages.python.flask_analyzer import FlaskAnalyzer
    clear_project_cache()
    make_tree(tmp_path, {
        "requirements.txt": "flask\n",
        "util.py": "import os\ndef run(c):\n    os.system(c)\n",
        "app.py": "from flask import Flask, request\nfrom util import run\napp = Flask(__name__)\n"
                  "@app.route('/x')\ndef x():\n    run(request.args['c'])\n    return ''\n"
                  "def handler(event, context):\n    run(event['c'])\n    return {'statusCode': 200}\n"})
    fl, lam = FlaskAnalyzer(tmp_path), LambdaAnalyzer(tmp_path)
    for a in (fl, lam):
        a.peer_frameworks = ["flask", "aws_lambda"]
    results = _py.postprocess([fl.analyze(), lam.analyze()])
    got = [(f.check_id, f.line) for r in results for f in r.findings if f.file.replace("\\", "/") == "util.py"
           and f.check_id in ("CMD-001", "LMB-001")]
    assert got == [("CMD-001", 3)]
