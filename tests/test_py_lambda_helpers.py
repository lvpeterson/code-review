"""LMB-007 and LMB-012 in helper functions outside the handler file."""
from __future__ import annotations

import pytaint


def found(tmp_path, files, cid):
    return sorted((str(f.file).replace("\\", "/"), f.line, f.severity, f.confidence)
                  for f in pytaint.run(tmp_path, files, "lambda") if f.check_id == cid)


def sure(path, line):
    return (path, line, "medium", None)


def review(path, line):
    return (path, line, "low", "REVIEW")


HANDLER = """from util import log_it

def handler(event, context):
    log_it(event)
    return {'statusCode': 200}
"""


def test_helper_in_the_same_package(tmp_path):
    files = {"fn/app.py": HANDLER, "fn/util.py": "def log_it(data):\n    print(data)\n"}
    assert found(tmp_path, files, "LMB-007") == [sure("fn/util.py", 2)]


def test_helper_imported_with_an_alias(tmp_path):
    files = {"app.py": "from util import log_it as audit\n\ndef handler(event, context):\n    audit(event)\n",
             "util.py": "import logging\nlogger = logging.getLogger()\n\ndef log_it(data):\n    logger.info(data)\n"}
    assert found(tmp_path, files, "LMB-007") == [sure("util.py", 5)]


def test_helper_imported_as_a_module(tmp_path):
    files = {"app.py": "import common.util\nimport common.util as u\n\ndef handler(event, context):\n"
                       "    common.util.a(event)\n    u.b(event)\n",
             "common/__init__.py": "",
             "common/util.py": "def a(x):\n    print(x)\n\ndef b(y):\n    print(f'got {y}')\n"}
    assert found(tmp_path, files, "LMB-007") == [sure("common/util.py", 2), sure("common/util.py", 5)]


def test_helper_two_levels_deep(tmp_path):
    files = {"app.py": "from a import first\n\ndef handler(event, context):\n    first(event)\n",
             "a.py": "from b import second\n\ndef first(e):\n    second(1, value=e)\n",
             "b.py": "import json\n\ndef second(n, value):\n    print(json.dumps(value))\n"}
    assert found(tmp_path, files, "LMB-007") == [sure("b.py", 4)]


def test_method_of_a_class_in_another_module(tmp_path):
    files = {"app.py": "from svc import Audit\n\naudit = Audit()\n\ndef handler(event, context):\n"
                       "    audit.record(event)\n    local = Audit()\n    local.other(event)\n    Audit.static(event)\n",
             "svc.py": "class Audit:\n    def record(self, item):\n        print(item)\n\n"
                       "    def other(self, item):\n        print(item)\n\n"
                       "    @staticmethod\n    def static(item):\n        print(item)\n"}
    assert found(tmp_path, files, "LMB-007") == [sure("svc.py", 3), sure("svc.py", 6), sure("svc.py", 10)]


def test_one_finding_for_two_handlers(tmp_path):
    files = {"one.py": HANDLER, "two.py": HANDLER, "util.py": "def log_it(data):\n    print(data)\n"}
    assert found(tmp_path, files, "LMB-007") == [sure("util.py", 2)]


def test_whole_parts_of_the_event(tmp_path):
    files = {"app.py": "import json\nfrom util import a, b, c\n\ndef handler(event, context):\n"
                       "    a(event['headers'])\n    body = json.loads(event.get('body') or '{}')\n    b(body)\n"
                       "    c(event.get('requestContext', {}))\n",
             "util.py": "def a(headers):\n    print(headers)\n\ndef b(body):\n    print(body)\n\n"
                        "def c(ctx):\n    print(ctx)\n"}
    assert found(tmp_path, files, "LMB-007") == [sure("util.py", 2), sure("util.py", 5), sure("util.py", 8)]


def test_helper_in_the_handler_file_under_another_name(tmp_path):
    files = {"app.py": "def show(x):\n    print(x)\n\ndef handler(event, context):\n    show(event)\n"}
    assert found(tmp_path, files, "LMB-007") == [sure("app.py", 2)]


def test_decorator_that_logs_the_event(tmp_path):
    files = {"app.py": "from deco import logged, traced\n\n@logged\ndef handler(event, context):\n    return 1\n\n"
                       "@traced(level=1)\ndef second(event, context):\n    return 1\n",
             "deco.py": "def logged(fn):\n    def wrapper(*args, **kwargs):\n        print(args[0])\n"
                        "        return fn(*args, **kwargs)\n    return wrapper\n\n"
                        "def traced(level):\n    def inner(fn):\n        def wrapper(evt, ctx):\n            print(evt)\n"
                        "            return fn(evt, ctx)\n        return wrapper\n    return inner\n"}
    assert found(tmp_path, files, "LMB-007") == [sure("deco.py", 3), sure("deco.py", 10)]


def test_helper_nobody_calls_is_review(tmp_path):
    files = {"app.py": "def handler(event, context):\n    return 1\n",
             "util.py": "def log_it(event):\n    print(event)\n"}
    assert found(tmp_path, files, "LMB-007") == [review("util.py", 2)]


def test_chain_nobody_calls_and_dynamic_call_are_review(tmp_path):
    files = {"app.py": "import util\n\ndef handler(event, context):\n    getattr(util, 'x')(event)\n"
                       "    run(util.passed, event)\n",
             "util.py": "def top():\n    inner({})\n\ndef inner(event):\n    print(event)\n\n"
                        "def passed(event):\n    print(event)\n"}
    assert found(tmp_path, files, "LMB-007") == [review("util.py", 5), review("util.py", 8)]


def test_helper_used_only_by_a_flask_view(tmp_path):
    files = {"app.py": "def handler(event, context):\n    return 1\n",
             "web.py": "from flask import Flask\nfrom audit import log_it\napp = Flask(__name__)\n\n"
                       "@app.route('/x')\ndef view():\n    log_it({})\n    return 'ok'\n",
             "audit.py": "def log_it(event):\n    print(event)\n"}
    assert found(tmp_path, files, "LMB-007") == []


def test_no_lambda_no_finding(tmp_path):
    assert found(tmp_path, {"util.py": "def log_it(event):\n    print(event)\n"}, "LMB-007") == []


def test_safe_logging_helpers(tmp_path):
    files = {"app.py": "from util import field, red, rid, caller, copy, clean\n\ndef handler(event, context):\n"
                       "    field(event)\n    red(event)\n    rid(event, context)\n    caller(redact(event))\n"
                       "    copy({**event, 'headers': None})\n    safe = dict(event)\n    safe.pop('headers')\n"
                       "    clean(safe)\n    clean(event['userId'])\n",
             "util.py": "def field(event):\n    print(event['path'])\n    print(event.get('path'))\n\n"
                        "def red(event):\n    safe = redact(event)\n    print(safe)\n    print(redact(event))\n\n"
                        "def rid(data, context):\n    print(context.aws_request_id)\n\n"
                        "def caller(event):\n    print(event)\n\n"
                        "def copy(event):\n    print(event)\n\n"
                        "def clean(event):\n    print(event)\n"}
    assert found(tmp_path, files, "LMB-007") == []
