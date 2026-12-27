"""Sinks that belong to no web framework get the same verdict from a Lambda event as from a Flask request."""
import pytest

import pytaint

# name -> (imports, statements using `v` and `db`)
SINKS = {
    "django_order_by": ("from models import Memo\n", "Memo.objects.all().order_by(v)"),
    "django_extra_order": ("from models import Memo\n", "Memo.objects.extra(order_by=[v])"),
    "sqlalchemy_order_by": ("", "db.query(Memo).order_by(v)"),
    "jinja_from_string": ("import jinja2\n", "jinja2.Environment(autoescape=True).from_string(v).render()"),
    "jinja_template": ("from jinja2 import Template\n", "Template(v).render()"),
    "pymongo_find": ("from pymongo import MongoClient\n", "MongoClient().app.users.find({'$where': v})"),
    "unknown_collection": ("", "other().find_one({'a': v})"),
    "python_ldap": ("import ldap\n", "ldap.initialize('ldap://x.test').search_s('dc=x', 2, '(uid=' + v + ')')"),
    "ldap3": ("from ldap3 import Connection\n", "Connection('x.test').search('dc=x', '(uid=' + v + ')')"),
    "lxml_xpath": ("from lxml import etree\n", "etree.parse('a.xml').xpath(\"//u[@n='\" + v + \"']\")"),
    "lxml_parse": ("from lxml import etree\n", "etree.fromstring(v, etree.XMLParser(resolve_entities=True))"),
    "elementtree": ("import xml.etree.ElementTree as ET\n", "ET.fromstring(v)"),
}
IDS = ("SORT-001", "PY-SSTI-001", "PY-INJ-002", "PY-INJ-003", "PY-INJ-004", "XML-001")


def _verdicts(tmp_path, files, framework):
    return sorted((f.check_id, f.severity, f.confidence or "sure") for f in pytaint.run(tmp_path, files, framework)
                  if f.check_id in IDS)


@pytest.mark.parametrize("name", SINKS)
def test_event_is_judged_like_a_request(tmp_path, name):
    imports, stmt = SINKS[name]
    flask = {"requirements.txt": "flask\n",
             "app.py": f"from flask import Flask, request\n{imports}app = Flask(__name__)\n@app.route('/q')\n"
                       f"def q():\n    v = request.args['v']\n    {stmt}\n    return 'ok'\n"}
    lam = {"requirements.txt": "boto3\n",
           "handler.py": f"{imports}def handler(event, context):\n    v = event['queryStringParameters']['v']\n"
                         f"    {stmt}\n    return None\n"}
    want = _verdicts(tmp_path / "flask", flask, "flask")
    assert want and _verdicts(tmp_path / "lambda", lam, "lambda") == want


@pytest.mark.parametrize("handler", [
    "from data import find\ndef handler(event, context):\n    find(event['q'])\n",
    "from data import find\nasync def handler(event, context):\n    find(event['q'])\n",
    "from data import find\ndef traced(f):\n    return f\n@traced\ndef handler(event, context):\n    find(event['q'])\n",
])
def test_event_through_a_helper_module(tmp_path, handler):
    files = {"handler.py": handler, "data.py": "from jinja2 import Template\ndef find(v):\n    Template(v).render()\n"}
    got = [(f.check_id, f.file.replace("\\", "/"), f.confidence) for f in pytaint.run(tmp_path, files, "lambda")
           if f.check_id == "PY-SSTI-001"]
    assert got == [("PY-SSTI-001", "data.py", None)]


def test_one_finding_when_lambda_and_generic_both_run(tmp_path):
    files = {"handler.py": "from jinja2 import Template\ndef handler(event, context):\n    Template(event['q']).render()\n"}
    got = [(f.check_id, f.confidence) for r in pytaint.run_results(tmp_path, files, ["generic", "lambda"])
           for f in r.findings if f.check_id == "PY-SSTI-001"]
    assert got == [("PY-SSTI-001", None)]


@pytest.mark.parametrize("stmt", [
    "from jinja2 import Template\ndef handler(event, context):\n    Template('<p>{{ a }}</p>').render(a=event['q'])\n",
    "from models import Memo\ndef handler(event, context):\n    Memo.objects.order_by('name')\n",
    "def handler(event, context):\n    for r in event['Records']:\n        print(r['body'].find('a'))\n",
])
def test_ordinary_handlers_are_clean(tmp_path, stmt):
    assert _verdicts(tmp_path, {"handler.py": stmt}, "lambda") == []
