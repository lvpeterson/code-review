"""Plan 2 parked gaps: asyncpg receivers, Mongo collections on self, upstream client factories/annotations."""
import pytest

from pytaint import run

FLASK = "from flask import Flask, request\nimport os, pickle\nimport httpx, requests, aiohttp, urllib3\nimport asyncpg\nimport pymongo\nfrom pymongo import MongoClient\nfrom typing import Optional\napp = Flask(__name__)\n"


def _app(head, body, async_=False):
    src = (FLASK + head + "@app.route('/x', methods=['GET', 'POST'])\n" + ("async " if async_ else "")
           + "def h():\n" + "".join("    " + ln + "\n" for ln in body.strip().split("\n")) + "    return 'ok'\n")
    return {"requirements.txt": "flask\n", "app.py": src}


def _ids(tmp_path, files, want):
    fs = run(tmp_path, files, "flask")
    return [f for f in fs if f.check_id == want]


# -- 1: asyncpg receivers ---------------------------------------------------------

ASYNC_SQL = [
    ("connect", "", "c = await asyncpg.connect('dsn')\nawait c.fetch('select ' + request.args['t'])"),
    ("pool acquire", "", "p = await asyncpg.create_pool('dsn')\nasync with p.acquire() as cx:\n    await cx.fetchrow('select ' + request.args['t'])"),
    ("acquire await", "", "p = await asyncpg.create_pool('dsn')\ncx = await p.acquire()\nawait cx.fetchval('select ' + request.args['t'])"),
    ("async with connect", "", "async with asyncpg.connect('dsn') as k:\n    await k.fetch('select ' + request.args['t'])"),
    ("module level", "P = None\nC = asyncpg.connect('dsn')\n", "await C.fetch('select ' + request.args['t'])"),
]


@pytest.mark.parametrize("name,head,body", ASYNC_SQL, ids=[c[0] for c in ASYNC_SQL])
def test_asyncpg_other_names(tmp_path, name, head, body):
    assert _ids(tmp_path, _app(head, body, True), "SQLI-001"), name


def test_asyncpg_self_pool(tmp_path):
    head = ("class Repo:\n    async def setup(self):\n        self.pool = await asyncpg.create_pool('dsn')\n"
            "    async def get(self, t):\n        return await self.pool.fetch('select ' + t)\n"
            "repo = Repo()\n")
    assert _ids(tmp_path, _app(head, "await repo.get(request.args['t'])", True), "SQLI-001")


def test_asyncpg_unrelated_fetch_not_flagged(tmp_path):
    body = "c = make()\nawait c.fetch('select ' + request.args['t'])"
    assert not _ids(tmp_path, _app("def make():\n    return object()\n", body, True), "SQLI-001")


def test_asyncpg_bound_param_clean(tmp_path):
    body = "c = await asyncpg.connect('dsn')\nawait c.fetch('select $1', request.args['t'])"
    assert not _ids(tmp_path, _app("", body, True), "SQLI-001")


# -- 2: Mongo on self -------------------------------------------------------------

def test_mongo_self_collection_alias(tmp_path):
    head = ("class Repo:\n    def __init__(self):\n        self.db = pymongo.MongoClient().app\n"
            "        self.users = self.db.users\n    def find(self, t):\n        return self.users.find({'n': t})\n"
            "repo = Repo()\n")
    assert _ids(tmp_path, _app(head, "repo.find(request.args['t'])"), "PY-INJ-002")


def test_mongo_self_client_chain(tmp_path):
    head = ("class Repo:\n    def __init__(self):\n        self.client = MongoClient()\n"
            "    def find(self):\n        return self.client.app.users.find(request.json)\n"
            "repo = Repo()\n")
    assert _ids(tmp_path, _app(head, "repo.find()"), "PY-INJ-002")


def test_mongo_self_alias_defined_later(tmp_path):
    head = ("class Repo:\n    def find(self, t):\n        return self.users.find({'n': t})\n"
            "    def __init__(self):\n        self.users = self.db.users\n        self.db = MongoClient().app\n"
            "repo = Repo()\n")
    assert _ids(tmp_path, _app(head, "repo.find(request.args['t'])"), "PY-INJ-002")


def test_mongo_module_client_chain(tmp_path):
    head = "mc = MongoClient()\n"
    assert _ids(tmp_path, _app(head, "mc.app.users.find(request.json)"), "PY-INJ-002")


def test_mongo_self_plain_attr_not_flagged(tmp_path):
    head = ("class Repo:\n    def __init__(self):\n        self.items = ['a']\n"
            "    def find(self, t):\n        return self.items.find(t)\n"
            "repo = Repo()\n")
    assert not _ids(tmp_path, _app(head, "repo.find(request.args['t'])"), "PY-INJ-002")


# -- 3: upstream clients ----------------------------------------------------------

def _consume(tmp_path, head, body):
    return _ids(tmp_path, _app(head, body), "PY-CONSUME-001")


def test_requests_session_factory(tmp_path):
    assert _consume(tmp_path, "", "s = requests.session()\npickle.loads(s.get('http://a').content)")


@pytest.mark.parametrize("ann", [
    "httpx.Client", "httpx.AsyncClient", "requests.Session", "aiohttp.ClientSession", "urllib3.PoolManager",
    "Optional[httpx.Client]", "'httpx.Client'", "httpx.Client | None", "Optional['requests.Session']",
])
def test_annotated_client_param(tmp_path, ann):
    head = f"def f(c: {ann}, u):\n    os.system(c.get(u).json()['c'])\n"
    assert _consume(tmp_path, head, "f(None, 'http://a')")


def test_from_import_annotation(tmp_path):
    head = "from httpx import Client\ndef f(c: Client, u):\n    os.system(c.get(u).json()['c'])\n"
    assert _consume(tmp_path, head, "f(None, 'http://a')")


def test_untyped_client_param_stays_clean(tmp_path):
    head = "def f(client, u):\n    os.system(client.get(u).json()['c'])\n"
    assert not _consume(tmp_path, head, "f(None, 'http://a')")


def test_other_annotation_stays_clean(tmp_path):
    head = "def f(c: dict, u):\n    os.system(c.get(u).json()['c'])\n"
    assert not _consume(tmp_path, head, "f({}, 'http://a')")
