"""Final whole-branch review fixes for the Python taint engine."""
import pytest

from pytaint import run
from checks.py import merge as _merge

FLASK = "from flask import Flask, request, session, redirect, url_for\nimport os\napp = Flask(__name__)\n"


def _flask(body, head=""):
    src = FLASK + head + "@app.route('/x')\ndef h():\n" + "".join(
        "    " + ln + "\n" for ln in body.strip().split("\n")) + "    return 'ok'\n"
    return {"requirements.txt": "flask\n", "app.py": src}


def _async_flask(body, head=""):
    src = FLASK + head + "@app.route('/x')\nasync def h():\n" + "".join(
        "    " + ln + "\n" for ln in body.strip().split("\n")) + "    return 'ok'\n"
    return {"requirements.txt": "flask\n", "app.py": src}


def _hits(tmp_path, files, fw="flask", ids=None):
    fs = run(tmp_path, files, fw)
    skip = ("AUTH", "IDOR", "CORS", "SECRET", "CSRF", "DEBUG", "RL", "INFO")
    # the helpers' unpinned manifest is rightly reported by the two dependency hygiene rules
    out = [f for f in fs if not f.check_id.startswith(skip) and f.check_id not in ("PY-SCA-002", "PY-SCA-005")]
    return [f for f in out if ids is None or f.check_id in ids]


def _confirmed(hits):
    return [f for f in hits if f.confidence != "REVIEW"]


# -- 1: upstream labels ------------------------------------------------------------

@pytest.mark.parametrize("body", [
    "os.system(session.get('uid'))",
    "u = db_session.get(User, 1)\nos.system(u.name)",
    "u = session.query(User).get(1)\nopen(u.path)",
    "http_cfg = {'a': 'b'}\nos.system(http_cfg.get('a'))",
])
def test_bare_get_calls_are_not_upstream(tmp_path, body):
    assert _hits(tmp_path, _flask(body), ids=("PY-CONSUME-001",)) == []


@pytest.mark.parametrize("body,head", [
    ("os.system(requests.get('http://a').json())", "import requests\n"),
    ("s = requests.Session()\nos.system(s.get('http://a').json())", "import requests\n"),
    ("r = requests.get('http://a')\nos.system(r.text)", "import requests\n"),
    ("s = requests.Session()\nr = s.get('http://a')\nos.system(r.json())", "import requests\n"),
    ("os.system(hx.get('http://a').text)", "import httpx as hx\n"),
    ("c = httpx.Client()\nos.system(c.get('http://a').content)", "import httpx\n"),
    ("os.system(requests.Session().get('http://a').json())", "import requests\n"),
])
def test_response_readers_are_upstream(tmp_path, body, head):
    assert _hits(tmp_path, _flask(body, head), ids=("PY-CONSUME-001",))


def test_async_client_is_upstream(tmp_path):
    files = _async_flask("async with httpx.AsyncClient() as c:\n    os.system((await c.get('http://a')).json())",
                         "import httpx\n")
    assert _hits(tmp_path, files, ids=("PY-CONSUME-001",))


def test_self_client_is_upstream(tmp_path):
    src = ("import requests, os\nfrom flask import Flask\napp = Flask(__name__)\n"
           "class C:\n    def __init__(self):\n        self.c = requests.Session()\n"
           "    def go(self):\n        os.system(self.c.get('http://a').json())\n"
           "@app.route('/x')\ndef h():\n    C().go()\n    return 'ok'\n")
    assert _hits(tmp_path, {"requirements.txt": "flask\n", "app.py": src}, ids=("PY-CONSUME-001",))


# -- 2a: ldap positional filter ----------------------------------------------------

def test_ldap_search_s_third_positional_filter(tmp_path):
    hits = _hits(tmp_path, _flask("t = request.args['t']\nl = ldap.initialize('x')\nl.search_s('dc=x', 2, '(cn=' + t + ')')",
                                  "import ldap\n"), ids=("PY-INJ-003",))
    assert _confirmed(hits)


# -- 2b: SQL rows -------------------------------------------------------------------

DBS = "from databases import Database\ndatabase = Database('x')\n"


@pytest.mark.parametrize("body,head", [
    ("t = request.args['t']\nconn = await asyncpg.connect('x')\nawait conn.fetch('select ' + t)", "import asyncpg\n"),
    ("t = request.args['t']\npool = get_pool()\nawait pool.fetchrow('select ' + t)", ""),
    ("t = request.args['t']\nconn = await asyncpg.connect('x')\nawait conn.fetchval(f'select {t}')", "import asyncpg\n"),
    ("t = request.args['t']\npd.read_sql('select ' + t, 'x')", "import pandas as pd\n"),
    ("t = request.args['t']\npd.read_sql_query('select ' + t, 'x')", "import pandas as pd\n"),
    ("t = request.args['t']\ndb.execute_sql('select ' + t)", "from peewee import SqliteDatabase\ndb = SqliteDatabase('x')\n"),
    ("t = request.args['t']\nconn.execute_query('select ' + t)", ""),
    ("t = request.args['t']\nawait database.fetch_all('select ' + t)", DBS),
    ("t = request.args['t']\nawait database.fetch_one(query='select ' + t)", DBS),
    ("t = request.args['t']\nawait database.fetch_val('select ' + t)", DBS),
])
def test_extra_sql_sinks(tmp_path, body, head):
    hits = _hits(tmp_path, _async_flask(body, head), ids=("SQLI-001",))
    assert hits, body


def test_fetch_on_unrelated_receiver_is_not_sql(tmp_path):
    hits = _hits(tmp_path, _flask("t = request.args['t']\nfeed.fetch(t)"), ids=("SQLI-001",))
    assert hits == []


# -- 2c: aliased mongo collection ----------------------------------------------------

MONGO = "import pymongo\ndb = pymongo.MongoClient().db\nusers = db.users\n"


@pytest.mark.parametrize("body,head", [
    ("users.find({'n': request.args['t']})", MONGO),
    ("users.find(request.json)", MONGO),
    ("users.find_one({'n': request.args['t']})", "import pymongo\ndb = pymongo.MongoClient()['app']\nusers = db['users']\n"),
    ("users.update_one({'n': request.args['t']}, {'$set': {'a': 1}})",
     "import pymongo\nclient = pymongo.MongoClient()\nusers = client.app.users\n"),
])
def test_aliased_collection_matches_nosql(tmp_path, body, head):
    hits = _hits(tmp_path, _flask(body, head), ids=("PY-INJ-002",))
    assert _confirmed(hits), body


def test_unknown_receiver_find_is_not_confirmed(tmp_path):
    hits = _hits(tmp_path, _flask("t = request.args['t']\nrows = thing.find(t)"), ids=("PY-INJ-002",))
    assert _confirmed(hits) == []


# -- 3: constants -------------------------------------------------------------------

SQLT = "import sqlite3\nfrom sqlalchemy import text\ndb = sqlite3.connect('x')\n"


@pytest.mark.parametrize("body,head", [
    ("db.execute(text('select 1 where a = :i'), {'i': request.args['a']})", SQLT),
    ("return redirect(url_for('home'))", ""),
    ("open(os.path.join(BASE, 'a.txt'))", "BASE = '/srv'\n"),
    ("open(os.path.abspath(os.path.dirname('/a/b')))", ""),
    ("open(os.path.join(os.path.dirname(__file__), 'a.txt'))", ""),
    ("open(settings.DATA_DIR)", "from config import settings\n"),
    ("open(os.getenv('F'))", ""),
    ("open(app.config['UPLOAD'])", ""),
    ("open(os.environ['F'])", ""),
])
def test_safe_idioms_not_reported(tmp_path, body, head):
    assert _hits(tmp_path, _flask(body, head)) == []


def test_reverse_is_constant(tmp_path):
    src = ("from django.urls import reverse\nfrom django.shortcuts import redirect\n"
           "def v(request):\n    return redirect(reverse('home'))\n")
    files = {"requirements.txt": "django\n", "manage.py": "", "app/__init__.py": "",
             "app/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('x', views.v)]\n",
             "app/views.py": src}
    assert _hits(tmp_path, files, "django", ids=("REDIRECT-001",)) == []


@pytest.mark.parametrize("body,head,rule", [
    ("db.execute(text('select ' + request.args['a']))", SQLT, "SQLI-001"),
    ("return redirect(url_for('home') + request.args['u'])", "", "REDIRECT-001"),
    ("open(os.path.join(BASE, request.args['f']))", "BASE = '/srv'\n", "PATH-001"),
])
def test_tainted_variants_still_reported(tmp_path, body, head, rule):
    assert _confirmed(_hits(tmp_path, _flask(body, head), ids=(rule,)))


def test_url_for_with_tainted_kwarg_not_constant(tmp_path):
    hits = _hits(tmp_path, _flask("return redirect(url_for('home', next=request.args['n']))"), ids=("REDIRECT-001",))
    assert hits


# -- 5: popen read from a view --------------------------------------------------------

def test_popen_response_title_names_response(tmp_path):
    hits = _hits(tmp_path, _flask("return os.popen('ls ' + request.args['d']).read()"))
    xss = [f for f in hits if f.check_id == "PY-XSS-003"]
    assert xss
    for f in xss:
        assert "popen" not in f.title.lower()
        assert "response" in f.title.lower()
    assert any(f.check_id == "CMD-001" for f in hits)


# -- 6: merge failure --------------------------------------------------------------------

def test_merge_failure_keeps_results_and_notes(tmp_path, monkeypatch):
    from languages import python as _py
    from languages.python.flask_analyzer import FlaskAnalyzer
    from pyfix import make_tree
    from checks.py.project import clear_project_cache
    clear_project_cache()
    make_tree(tmp_path, _flask("os.system(request.args['c'])"))
    res = FlaskAnalyzer(tmp_path).analyze()
    before = len(res.findings)

    def boom(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setattr(_merge, "_merge_lists", boom)
    out = _py.postprocess([res])
    assert len(out[0].findings) == before
    assert any("Python result merge failed" in n for n in out[0].notes)
