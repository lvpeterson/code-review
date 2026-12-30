"""PY-RES-001/003/004/005, PY-INT-001..003 and PY-CONSUME-002."""
from __future__ import annotations

import time

import pytest

from checks.py import rules_resources as R
from pyrules import ids
from pytaint import run, run_results

FLASK = "import requests\nfrom flask import Flask, request, abort\napp = Flask(__name__)\n"


def lib(tmp_path, source: str, check_id: str, name: str = "lib.py") -> list:
    """Code-rule findings of one module in a Flask project."""
    found = run(tmp_path, {"app.py": "from flask import Flask\napp = Flask(__name__)\n", name: source}, "flask")
    return ids(found, check_id)


def view(tmp_path, body: str, check_id: str, head: str = "") -> list:
    """A Flask view whose body is `body` (indented here)."""
    src = FLASK + head + "@app.route('/x', methods=['POST'])\ndef x():\n" + "".join(
        f"    {line}\n" for line in body.split("\n")) + "    return 'ok'\n"
    return ids(run(tmp_path, {"app.py": src}, "flask"), check_id)


def sure(found) -> str:
    assert len(found) == 1, found
    return "REVIEW" if found[0].confidence == "REVIEW" else "yes"


def verdict(found) -> str:
    return sure(found) if found else "no"


# -- PY-RES-001 -----------------------------------------------------------------------------

TIMEOUT = [
    ("import requests\nrequests.get('https://a.example.com')\n", "yes"),
    ("import requests as r\nr.post('https://a.example.com', json={})\n", "yes"),
    ("from requests import get\nget('https://a.example.com')\n", "yes"),
    ("import requests\nrequests.request('GET', 'https://a.example.com', timeout=None)\n", "yes"),
    ("import requests\nrequests.get('https://a.example.com', timeout=(3, None))\n", "yes"),
    ("import requests\nT = None\nrequests.get('https://a.example.com', timeout=T)\n", "yes"),
    ("import requests\ns = requests.Session()\ns.get('https://a.example.com')\n", "yes"),
    ("import requests\nwith requests.Session() as s:\n    s.get('https://a.example.com')\n", "yes"),
    ("import requests\nclass C:\n    def __init__(self):\n        self.s = requests.session()\n"
     "    def f(self):\n        self.s.post('https://a.example.com')\n", "yes"),
    ("import requests\ndef make():\n    s = requests.Session()\n    return s\nmake().get('https://a.example.com')\n",
     "yes"),
    ("import requests\nclass S(requests.Session):\n    pass\nS().get('https://a.example.com')\n", "yes"),
    ("import requests\nfrom requests.adapters import HTTPAdapter\ns = requests.Session()\n"
     "s.mount('https://', HTTPAdapter(max_retries=3))\ns.get('https://a.example.com')\n", "yes"),
    ("from urllib.request import urlopen\nurlopen('https://a.example.com')\n", "yes"),
    ("import urllib3\nhttp = urllib3.PoolManager()\nhttp.request('GET', 'https://a.example.com')\n", "yes"),
    ("import httpx\nhttpx.get('https://a.example.com', timeout=None)\n", "yes"),
    ("import httpx\nc = httpx.Client(timeout=None)\n", "yes"),
    ("import httpx\nc = httpx.Client(timeout=httpx.Timeout(None))\n", "yes"),
    ("import aiohttp\nasync def f():\n    async with aiohttp.ClientSession() as s:\n"
     "        await s.get('https://a.example.com', timeout=None)\n", "yes"),
    ("import requests\ndef f(**kwargs):\n    requests.get('https://a.example.com', **kwargs)\n", "REVIEW"),
    ("import requests\ndef f(t=None):\n    requests.get('https://a.example.com', timeout=t)\n", "REVIEW"),
    ("import os, requests\nrequests.get('https://a.example.com', timeout=os.getenv('T'))\n", "REVIEW"),
    ("import requests\nclass S(requests.Session):\n    def request(self, *a, **k):\n"
     "        k.setdefault('timeout', 5)\n        return super().request(*a, **k)\nS().get('https://a.example.com')\n",
     "REVIEW"),
    ("import requests\nfrom requests.adapters import HTTPAdapter\nclass T(HTTPAdapter):\n"
     "    def send(self, r, **k):\n        k['timeout'] = 5\n        return super().send(r, **k)\n"
     "s = requests.Session()\ns.mount('https://', T())\ns.get('https://a.example.com')\n", "REVIEW"),
    ("import requests\nfrom requests_toolbelt import TimeoutAdapter\ns = requests.Session()\n"
     "s.mount('https://', TimeoutAdapter())\ns.get('https://a.example.com')\n", "REVIEW"),
    ("import requests, asyncio\nasyncio.to_thread(requests.get, 'https://a.example.com')\n", "REVIEW"),
    ("import requests, asyncio\nasyncio.to_thread(requests.get, 'https://a.example.com', timeout=5)\n", "no"),
    ("import requests\nrequests.get('https://a.example.com', timeout=5)\n", "no"),
    ("import requests\nT = 10\nrequests.get('https://a.example.com', timeout=T)\n", "no"),
    ("import requests\nrequests.get('https://a.example.com', **{'timeout': 5})\n", "REVIEW"),
    ("from django.conf import settings\nimport requests\n"
     "requests.get('https://a.example.com', timeout=settings.HTTP_TIMEOUT)\n", "no"),
    ("from urllib.request import urlopen\nurlopen('https://a.example.com', None, 5)\n", "no"),
    ("import urllib3\nhttp = urllib3.PoolManager(timeout=5)\nhttp.request('GET', 'https://a.example.com')\n", "no"),
    ("import httpx\nhttpx.get('https://a.example.com')\nhttpx.Client().get('https://a.example.com')\n", "no"),
    ("import aiohttp\nasync def f():\n    async with aiohttp.ClientSession() as s:\n"
     "        await s.get('https://a.example.com')\n", "no"),
    ("d = {}\nd.get('a')\nsession = {}\nsession.get('x')\n", "no"),
]


@pytest.mark.parametrize("source,want", TIMEOUT)
def test_http_timeout(tmp_path, source, want):
    found = lib(tmp_path, source, "PY-RES-001")
    assert verdict(found) == want
    assert all(f.severity == "low" for f in found)


def test_lambda_timeout_keeps_lmb_009(tmp_path):
    src = "import requests\ndef lambda_handler(event, context):\n    requests.get('https://a.example.com')\n"
    found = run(tmp_path, {"lambda_function.py": src}, "lambda")
    assert [f.line for f in ids(found, "LMB-009")] == [3]
    assert not ids(found, "PY-RES-001")


# -- PY-RES-003 -----------------------------------------------------------------------------

N = "n = int(request.args.get('n', 10))\n"
PAGES = [
    (N + "db.q().limit(n)", "yes"),
    (N + "items[:n]", "yes"),
    (N + "items[0:n]", "yes"),
    ("db.q().limit(request.args.get('n', type=int))", "yes"),
    (N + "Paginator(items, n)", "yes"),
    (N + "db.q().paginate(page=1, per_page=n)", "yes"),
    (N + "api.list(page_size=n)", "yes"),
    (N + "cur.execute('SELECT * FROM t WHERE a = %s LIMIT %s', ('a', n))", "yes"),
    (N + "cur.execute('SELECT * FROM t LIMIT :lim', {'lim': n})", "yes"),
    (N + "db.q().limit(max(n, 1))", "yes"),
    (N + "if n < 1:\n    n = 1\ndb.q().limit(n)", "yes"),
    (N + "if n > 100:\n    print(n)\ndb.q().limit(n)", "yes"),
    (N + "if n > 100 and request.args.get('s'):\n    n = 100\ndb.q().limit(n)", "yes"),
    (N + "n = min(n, 100)\nn = int(request.args.get('m'))\ndb.q().limit(n)", "yes"),
    (N + "if n > 100:\n    abort(400)\nn = int(request.args.get('m'))\ndb.q().limit(n)", "yes"),
    (N + "if request.args.get('c'):\n    n = min(n, 100)\ndb.q().limit(n)", "yes"),
    (N + "db.q().limit(min(n, int(request.args.get('max'))))", "yes"),
    (N + "items[n:n + 10]", "no"),
    ("s = 'abcdef'\ni = request.args.get('q').find(':')\ns[:i]", "no"),
    (N + "db.q().limit(min(n, 100))", "no"),
    (N + "db.q().limit(int(min(100, n)))", "no"),
    (N + "db.q().limit(max(1, min(n, 100)))", "no"),
    (N + "n = min(n, 100)\ndb.q().limit(n)", "no"),
    (N + "if n > 100:\n    n = 100\ndb.q().limit(n)", "no"),
    (N + "if n > 100:\n    abort(400)\ndb.q().limit(n)", "no"),
    (N + "if not 0 < n <= 100:\n    raise ValueError()\ndb.q().limit(n)", "no"),
    (N + "if n < 0 or n > 100:\n    return 'no'\ndb.q().limit(n)", "no"),
    (N + "if n <= 100:\n    db.q().limit(n)", "no"),
    (N + "n = n if n < 100 else 100\ndb.q().limit(n)", "no"),
    (N + "db.q().paginate(page=1, per_page=n, max_per_page=50)", "no"),
    (N + "size = min(n, 100)\npage = int(request.args.get('p'))\nstart = (page - 1) * size\n"
         "items[start:start + size]", "no"),
    ("size = min(int(request.args.get('s')), 100)\np = int(request.args.get('p'))\nitems[(p - 1) * size:p * size]",
     "no"),
    ("db.q().limit(20)", "no"),
    (N + "db.q().limit(helper(n))", "no"),
    (N + "db.q().limit(lib.clamp(n))", "REVIEW"),
    (N + "db.q().limit(min(n, total))", "REVIEW"),
]


@pytest.mark.parametrize("body,want", PAGES)
def test_pagination(tmp_path, body, want):
    head = "def helper(v):\n    return min(v, 100)\n"
    found = view(tmp_path, body, "PY-RES-003", head)
    assert verdict(found) == want
    assert all(f.severity == "medium" for f in found)


def test_min_caps_but_max_does_not(tmp_path):
    assert verdict(view(tmp_path / "a", N + "items[:min(n, 50)]", "PY-RES-003")) == "no"
    assert verdict(view(tmp_path / "b", N + "items[:max(n, 50)]", "PY-RES-003")) == "yes"


def test_lower_bound_is_not_a_cap(tmp_path):
    assert verdict(view(tmp_path, N + "if n < 1:\n    abort(400)\nitems[:n]", "PY-RES-003")) == "yes"


def test_cap_on_other_variable_does_not_count(tmp_path):
    body = N + "m = int(request.args.get('m'))\nif m > 100:\n    abort(400)\nitems[:n]"
    assert verdict(view(tmp_path, body, "PY-RES-003")) == "yes"


def test_cap_in_the_caller_counts_and_in_another_route_does_not(tmp_path):
    head = "def load(v):\n    return db.q().limit(v)\n"
    body = N + "load(min(n, 10))"
    assert verdict(view(tmp_path / "a", body, "PY-RES-003", head)) == "no"
    head += ("@app.route('/capped')\ndef capped():\n    return load(min(int(request.args['n']), 10))\n")
    assert verdict(view(tmp_path / "b", N + "load(n)", "PY-RES-003", head)) == "yes"


FASTAPI = ("from typing import Annotated, Literal\nfrom enum import Enum\nfrom fastapi import FastAPI, Query\n"
           "from pydantic import BaseModel, Field, conint\napp = FastAPI()\nMAX = 100\n"
           "Size = Annotated[int, Query(le=50)]\nclass E(int, Enum):\n    A = 10\n"
           "class P(BaseModel):\n    capped: int = Field(10, le=100)\n    open: int = 10\n")


@pytest.mark.parametrize("param,want", [
    ("n: int = 10", "yes"),
    ("n: int = Query(10)", "yes"),
    ("n: int = Query(10, le=100)", "no"),
    ("n: int = Query(10, lt=MAX)", "no"),
    ("n: Annotated[int, Query(le=100)] = 10", "no"),
    ("n: Size = 10", "no"),
    ("n: conint(le=100) = 10", "no"),
    ("n: Literal[10, 20] = 10", "no"),
    ("n: E = E.A", "no"),
])
def test_fastapi_caps(tmp_path, param, want):
    src = FASTAPI + f"@app.get('/x')\ndef x({param}):\n    return items[:n]\n"
    assert verdict(ids(run(tmp_path, {"main.py": src}, "fastapi"), "PY-RES-003")) == want


def test_query_ge_only_is_flagged(tmp_path):
    src = FASTAPI + "@app.get('/x')\ndef x(n: int = Query(10, ge=1)):\n    return items[:n]\n"
    assert verdict(ids(run(tmp_path, {"main.py": src}, "fastapi"), "PY-RES-003")) == "yes"


def test_pydantic_field_cap(tmp_path):
    src = FASTAPI + "@app.post('/x')\ndef x(p: P):\n    a = items[:p.capped]\n    return items[:p.open]\n"
    found = ids(run(tmp_path, {"main.py": src}, "fastapi"), "PY-RES-003")
    assert [f.line for f in found] == [src.count("\n")]


def drf(tmp_path, view_attrs: str, settings: str, extra: str = "", base: str = "ListAPIView") -> list:
    files = {
        "manage.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'proj.settings')\n",
        "proj/__init__.py": "",
        "proj/settings.py": "SECRET_KEY = 'x'\nINSTALLED_APPS = ['rest_framework', 'shop']\n"
                            "ROOT_URLCONF = 'proj.urls'\n" + settings,
        "proj/urls.py": "from django.urls import path\nfrom shop import views\n"
                        "urlpatterns = [path('items/', views.Items.as_view())]\n",
        "shop/__init__.py": "",
        "shop/views.py": "from rest_framework.generics import ListAPIView, RetrieveAPIView\n"
                         "from rest_framework.pagination import PageNumberPagination, LimitOffsetPagination\n"
                         + extra + f"class Items({base}):\n    queryset = Item.objects.all()\n" + view_attrs,
    }
    return ids(run(tmp_path, files, "django"), "PY-RES-003")


PAGED = ("REST_FRAMEWORK = {'DEFAULT_PAGINATION_CLASS': 'rest_framework.pagination.PageNumberPagination',\n"
         "                  'PAGE_SIZE': 20}\n")


@pytest.mark.parametrize("attrs,settings,want", [
    ("", "", "yes"),
    ("", "REST_FRAMEWORK = {'PAGE_SIZE': 20}\n", "yes"),
    ("", "REST_FRAMEWORK = {'DEFAULT_PAGINATION_CLASS': 'rest_framework.pagination.PageNumberPagination'}\n", "yes"),
    ("", PAGED, "no"),
    ("    pagination_class = None\n", PAGED, "yes"),
    ("    pagination_class = PageNumberPagination\n", PAGED, "no"),
    ("    pagination_class = PageNumberPagination\n", "", "yes"),
    ("", "from os import environ\nREST_FRAMEWORK = load()\n", "REVIEW"),
])
def test_drf_list_pagination(tmp_path, attrs, settings, want):
    found = drf(tmp_path, attrs, settings)
    assert verdict(found) == want
    assert all(f.severity == "low" for f in found)


def test_drf_detail_view_is_not_a_list(tmp_path):
    assert not drf(tmp_path, "", "", base="RetrieveAPIView")


@pytest.mark.parametrize("paginator,want", [
    ("class Pg(PageNumberPagination):\n    page_size = 10\n    page_size_query_param = 'size'\n", "yes"),
    ("class Pg(PageNumberPagination):\n    page_size = 10\n    page_size_query_param = 'size'\n"
     "    max_page_size = None\n", "yes"),
    ("class Pg(LimitOffsetPagination):\n    default_limit = 10\n", "yes"),
    ("class Pg(PageNumberPagination):\n    page_size = 10\n    page_size_query_param = 'size'\n"
     "    max_page_size = 100\n", "no"),
    ("class Pg(PageNumberPagination):\n    page_size = 10\n", "no"),
])
def test_drf_paginator_without_max(tmp_path, paginator, want):
    found = drf(tmp_path, "    pagination_class = Pg\n", PAGED, paginator)
    assert verdict(found) == want
    assert all(f.severity == "medium" for f in found)


def test_lambda_pagination(tmp_path):
    src = ("def lambda_handler(event, context):\n    n = int(event['queryStringParameters']['n'])\n"
           "    return items[:n]\n")
    assert [f.line for f in ids(run(tmp_path, {"lambda_function.py": src}, "lambda"), "PY-RES-003")] == [3]


# -- PY-RES-004 -----------------------------------------------------------------------------

BAD = [r"(a+)+$", r"(a*)*b", r"(a|aa)+$", r"^(\w+\s?)*$", r"(.*,)*x", r"(\d+[a-z]*)+$", r"(?:.|\s)*x",
       r"([a-zA-Z0-9]+)*@", r"(x+x+)+y", r"(\s*\w+\s*)+:", r"^(([a-z])+.)+[A-Z]", r"(a{1,10}){1,}$", r"(?i)(a+A)+$"]
FINE = [r"^[a-z0-9]+$", r"(\.[a-z]+)+$", r"^([a-z0-9-]+\.)+[a-z]{2,}$", r"(\s*,\s*\d+)*", r"(ab|cd)+",
        r"(a|b)*", r"(?>a+)+$", r"(a++)+$", r"(?:a+)++$", r"\d{3}-\d{4}", r"([a-z]+[0-9]+)+", r"(ab?)+",
        r"(\d{1,3}\.){3}\d{1,3}", r"(a+)?", r"(a+){2}", r"(?:ab|a)+$", r"^(\d+)(\.\d+)*$"]


@pytest.mark.parametrize("pattern", BAD)
def test_redos_bad(pattern):
    assert R.catastrophic(pattern)


@pytest.mark.parametrize("pattern", FINE)
def test_redos_fine(pattern):
    try:
        import re
        re.compile(pattern)
    except re.error:
        pytest.skip("syntax needs Python 3.11")
    assert R.catastrophic(pattern) is False


def test_redos_parser_does_not_execute_pattern():
    pattern = "(a+)+" * 1000
    assert len(pattern) == 5000
    start = time.perf_counter()
    assert R.catastrophic(pattern)
    assert time.perf_counter() - start < 1.0


@pytest.mark.parametrize("body,want", [
    ("re.match(r'(a+)+$', request.args['q'])", "yes"),
    ("re.sub(r'(a+)+$', '', request.args['q'])", "yes"),
    ("P.fullmatch(request.args['q'])", "yes"),
    ("re.compile(r'(a+)+$').search(request.form['q'])", "yes"),
    ("re.match(r'(a+)+$', 'aaaa')", "no"),
    ("re.match(r'^a+$', request.args['q'])", "no"),
    ("re.sub(r'(a+)+$', request.args['q'], 'aaa')", "no"),
])
def test_redos_needs_request(tmp_path, body, want):
    found = view(tmp_path, body, "PY-RES-004", "import re\nP = re.compile(r'(a+)+$')\n")
    assert verdict(found) == want
    assert all(f.severity == "medium" for f in found)


# -- PY-RES-005 -----------------------------------------------------------------------------

Z = "z = zipfile.ZipFile(request.files['f'])\n"
T = "t = tarfile.open(fileobj=request.files['f'].stream)\n"
ZIPS = [
    ("gzip.decompress(request.data)", "yes"),
    ("zlib.decompress(base64.b64decode(request.json['d']))", "yes"),
    ("bz2.decompress(request.get_data())", "yes"),
    ("lzma.decompress(request.data)", "yes"),
    ("zlib.decompressobj().decompress(request.data)", "yes"),
    ("d = zlib.decompressobj()\nd.decompress(request.data, 0)", "yes"),
    (Z + "z.extractall('/tmp/x')", "yes"),
    (Z + "z.read('a.txt')", "yes"),
    ("with zipfile.ZipFile(request.files['f']) as z:\n    z.extractall('/tmp/x')", "yes"),
    (T + "t.extractall('/tmp/x', filter='data')", "yes"),
    ("gzip.GzipFile(fileobj=request.stream).read()", "yes"),
    ("g = gzip.open(request.files['f'])\njson.load(g)", "yes"),
    ("g = gzip.GzipFile(fileobj=request.stream)\ng.read(-1)", "yes"),
    ("if len(request.data) > 1000:\n    abort(413)\ngzip.decompress(request.data)", "yes"),
    (Z + "if sum(i.file_size for i in z.infolist()) > 10:\n    print('big')\nz.extractall('/tmp/x')", "yes"),
    (Z + "o = zipfile.ZipFile('local.zip')\nif sum(i.file_size for i in o.infolist()) > 10:\n    abort(413)\n"
         "z.extractall('/tmp/x')", "yes"),
    (Z + "for i in z.infolist():\n    if i.file_size > 10:\n        abort(413)\nz.extractall('/tmp/x')", "REVIEW"),
    (Z + "if sum(i.file_size for i in z.infolist()) > 1000000:\n    abort(413)\nz.extractall('/tmp/x')", "no"),
    (Z + "total = 0\nfor i in z.infolist():\n    total += i.file_size\n    if total > 10:\n        abort(413)\n"
         "z.extractall('/tmp/x')", "no"),
    (Z + "total = sum(i.file_size for i in z.infolist())\nif total > 10:\n    raise ValueError()\n"
         "z.read('a')", "no"),
    ("zlib.decompressobj().decompress(request.data, 65536)", "no"),
    ("gzip.GzipFile(fileobj=request.stream).read(65536)", "no"),
    ("gzip.decompress(open('local.gz', 'rb').read())", "no"),
    ("zipfile.ZipFile('local.zip').extractall('/tmp/x')", "no"),
]


@pytest.mark.parametrize("body,want", ZIPS)
def test_decompression(tmp_path, body, want):
    head = "import gzip, zlib, bz2, lzma, zipfile, tarfile, json, base64\n"
    found = view(tmp_path, body, "PY-RES-005", head)
    assert verdict(found) == want
    assert all(f.severity == "medium" for f in found)


# -- PY-INT-001 -----------------------------------------------------------------------------


def page(tmp_path, html: str) -> list:
    return lib(tmp_path, html, "PY-INT-001", "templates/p.html")


@pytest.mark.parametrize("html,count", [
    ('<script src="https://cdn.example.com/a.js"></script>', 1),
    ("<script src='//cdn.example.com/a.js'></script>", 1),
    ("<SCRIPT defer SRC=https://cdn.example.com/a.js></SCRIPT>", 1),
    ('<link href="https://cdn.example.com/a.css" rel="stylesheet">', 1),
    ('<script src="https://cdn.example.com/a.js" integrity=""></script>', 1),
    ('<script data-integrity="x" src="https://cdn.example.com/a.js"></script>', 1),
    ('<script src="https://cdn.example.com/a.js" data-x="a>b"></script>', 1),
    ('<script src="https://a.example.com/a.js"></script><script src="https://a.example.com/b.js"></script>', 2),
    ('<script src="https://cdn.example.com/a.js" integrity="sha384-abc" crossorigin></script>', 0),
    ('<script src="/static/a.js"></script><script src="{% static \'a.js\' %}"></script>', 0),
    ('<link href="https://cdn.example.com/f.ico" rel="icon">', 0),
    ('<a href="https://cdn.example.com/">x</a><script>var a = 1;</script>', 0),
])
def test_template_integrity(tmp_path, html, count):
    found = page(tmp_path, html + "\n")
    assert len(found) == count
    assert all(f.severity == "low" for f in found)


def test_multiline_script_tag(tmp_path):
    found = page(tmp_path, '<p>\n<script\n  defer\n  src="https://cdn.example.com/a.js"\n></script>\n')
    assert [f.line for f in found] == [2]


def test_commented_tag_skipped(tmp_path):
    tag = '<script src="https://cdn.example.com/a.js"></script>'
    html = f"<!-- {tag}\n -->\n{{# {tag} #}}\n{{% comment %}}\n{tag}\n{{% endcomment %}}\n{tag}\n"
    assert [f.line for f in page(tmp_path, html)] == [7]


# -- PY-INT-002 -----------------------------------------------------------------------------


@pytest.mark.parametrize("source,want", [
    ("import importlib\nfrom django.conf import settings\nimportlib.import_module(settings.BACKEND)\n", True),
    ("from django.utils.module_loading import import_string\nfrom django.conf import settings\n"
     "import_string(settings.BACKEND)\n", True),
    ("from django.conf import settings\n__import__(settings.BACKEND)\n", True),
    ("import pkg_resources\nfrom django.conf import settings\n"
     "for e in pkg_resources.iter_entry_points(settings.GROUP):\n    e.load()\n", True),
    ("from importlib.metadata import entry_points\ndef f(cfg):\n"
     "    for e in entry_points(group=cfg['group']):\n        e.load()\n", True),
    ("import importlib\nimportlib.import_module('a.b')\nNAME = 'a'\n__import__(NAME)\n", False),
    ("import importlib\nfor m in ('a', 'b'):\n    importlib.import_module(m)\n", False),
    ("from importlib.metadata import entry_points\nfor e in entry_points(group='x'):\n    e.load()\n", False),
    ("import importlib\nfrom django.conf import settings\nload = importlib.import_module\nload(settings.X)\n", True),
    ("import json\nwith open('a') as f:\n    json.load(f)\n", False),
])
def test_dynamic_import(tmp_path, source, want):
    found = lib(tmp_path, source, "PY-INT-002")
    assert bool(found) is want
    assert all(f.severity == "medium" and f.confidence == "REVIEW" for f in found)


def test_import_string_of_request_data_is_inj_001_only(tmp_path):
    head = "from django.utils.module_loading import import_string\n"
    found = run(tmp_path, {"app.py": FLASK + head + "@app.route('/x')\ndef x():\n"
                                                    "    return import_string(request.args['n'])\n"}, "flask")
    assert [f.check_id for f in found if f.check_id in ("PY-INJ-001", "PY-INT-002")] == ["PY-INJ-001"]


@pytest.mark.parametrize("source,want", [
    ("from itsdangerous import URLSafeSerializer\ndef f(t):\n    return URLSafeSerializer('k').loads_unsafe(t)\n", True),
    ("from django.core import signing\ndef reset_password(t):\n    return signing.loads(t)\n", True),
    ("from django.core import signing\ndef verify_email(t):\n    return signing.loads(t, max_age=None)\n", True),
    ("from django.core import signing\nclass InviteView:\n    def get(self, t):\n        return signing.loads(t)\n",
     True),
    ("from django.core import signing\ndef reset_password(t):\n    return signing.loads(t, max_age=3600)\n", False),
    ("from django.core import signing\ndef read_cart(t):\n    return signing.loads(t)\n", False),
    ("from django.core import signing\ndef preset_colors(t):\n    return signing.loads(t)\n", False),
])
def test_signed_data(tmp_path, source, want):
    assert bool(lib(tmp_path, source, "PY-INT-002")) is want


# -- PY-INT-003 -----------------------------------------------------------------------------


@pytest.mark.parametrize("source,severity", [
    ("import os\nos.system('pip install x')\n", "medium"),
    ("import os\ndef f(p):\n    os.system(f'pip3 install --upgrade {p}')\n", "medium"),
    ("import subprocess, sys\nsubprocess.check_call([sys.executable, '-m', 'pip', 'install', 'x'])\n", "medium"),
    ("import subprocess\ncmd = ['pip', '-q', 'install', 'x']\nsubprocess.run(cmd)\n", "medium"),
    ("import pip\npip.main(['install', 'x'])\n", "medium"),
    ("from pip._internal import main\nmain(['install', 'x'])\n", "medium"),
    ("import requests\nexec(requests.get('https://a.example.com/p').text)\n", "high"),
    ("from urllib.request import urlopen\nr = urlopen('https://a.example.com/p')\neval(r.read().decode())\n", "high"),
    ("import requests\ns = requests.Session()\nexec(compile(s.get('https://a.example.com/p').content, 'p', 'exec'))\n",
     "high"),
    ("import requests\ndef fetch():\n    return requests.get('https://a.example.com/p').text\n"
     "def go():\n    exec(fetch())\n", "high"),
    ("import os\nos.system('curl -s https://a.example.com/i | sh')\n", "high"),
    ("import subprocess\nsubprocess.run('wget -qO- https://a.example.com/i | sudo bash', shell=True)\n", "high"),
    ("import subprocess\nsubprocess.run(['sh', '-c', 'curl https://a.example.com/i | zsh'])\n", "high"),
])
def test_runtime_install(tmp_path, source, severity):
    found = lib(tmp_path, source, "PY-INT-003")
    assert [f.severity for f in found] == [severity]


@pytest.mark.parametrize("source", [
    "import os\nos.system('pip list')\n",
    "import subprocess\nsubprocess.run(['pip', 'freeze'])\n",
    "print('run pip install x first')\n",
    "import os\nos.system('curl -s https://a.example.com/f | sha256sum')\n",
    "import os\nos.system('curl -o f https://a.example.com/f')\n",
    "exec('x = 1')\n",
])
def test_runtime_install_negative(tmp_path, source):
    assert not lib(tmp_path, source, "PY-INT-003")


def test_exec_of_response_keeps_consume_001(tmp_path):
    found = lib(tmp_path, "import requests\nexec(requests.get('https://a.example.com/p').text)\n", "PY-INT-003")
    assert found
    found = run(tmp_path, {}, "flask")
    assert [f.line for f in ids(found, "PY-CONSUME-001")] == [2]


# -- PY-CONSUME-002 -------------------------------------------------------------------------


@pytest.mark.parametrize("source,want", [
    ("import requests\nrequests.get('http://api.example.com/x', timeout=5)\n", "yes"),
    ("import requests\nrequests.request('GET', url='http://8.8.8.8/x', timeout=5)\n", "yes"),
    ("import httpx\nc = httpx.Client(base_url='http://api.example.com')\n", "yes"),
    ("import aiohttp\ns = aiohttp.ClientSession('http://api.example.com')\n", "yes"),
    ("from urllib.request import urlopen\nurlopen('http://169.254.169.254/latest', timeout=5)\n", "yes"),
    ("import requests\nU = 'http://api.example.com'\ndef f(i):\n    requests.get(U + '/x/' + i, timeout=5)\n", "yes"),
    ("import requests\ndef f(h):\n    requests.get(f'http://{h}/x', timeout=5)\n", "REVIEW"),
    ("import requests\ndef f(e):\n    requests.get(f'http://api-{e}/x', timeout=5)\n", "REVIEW"),
    ("import requests\nrequests.get('https://api.example.com/x', timeout=5)\n", "no"),
    ("import requests\nrequests.get('http://localhost:8000/x', timeout=5)\n"
     "requests.get('http://127.0.0.5/x', timeout=5)\nrequests.get('http://[::1]:80/x', timeout=5)\n"
     "requests.get('http://10.1.2.3/x', timeout=5)\nrequests.get('http://172.16.0.1/x', timeout=5)\n"
     "requests.get('http://192.168.1.1/x', timeout=5)\nrequests.get('http://orders:8080/x', timeout=5)\n"
     "requests.get('http://a.b.svc/x', timeout=5)\nrequests.get('http://db.internal/x', timeout=5)\n"
     "requests.get('http://p.local/x', timeout=5)\nrequests.get('http://x.ns.svc.cluster.local/x', timeout=5)\n", "no"),
    ("import requests\ndef f(p, n):\n    requests.get(f'http://localhost:{p}/x', timeout=5)\n"
     "    requests.get(f'http://{n}.ns.svc.cluster.local/x', timeout=5)\n", "no"),
    ("u = 'http://api.example.com'\nprint(u.startswith('http://'))\nd = {}\nd.get('http://api.example.com')\n", "no"),
])
def test_insecure_upstream(tmp_path, source, want):
    found = lib(tmp_path, source, "PY-CONSUME-002")
    assert verdict(found) == want
    assert all(f.severity == "medium" for f in found)


@pytest.mark.parametrize("source", [
    "import requests\ndef f(base='http://api.example.com'):\n    requests.get(base + '/x', timeout=1)\n",
    "import requests\nclass A:\n    def __init__(self, base='http://api.example.com'):\n"
    "        self.base = base\n    def f(self):\n        requests.get(f'{self.base}/x', timeout=1)\n",
])
def test_parameter_default_http_url(tmp_path, source):
    assert verdict(lib(tmp_path, source, "PY-CONSUME-002")) == "yes"


def test_partial_constant_url_prefix(tmp_path):
    src = ("import requests\ndef f(i):\n    requests.get(f'http://api.example.com/users/{i}', timeout=5)\n"
           "    requests.get('http://api.example.com/{}'.format(i), timeout=5)\n"
           "    requests.get('http://api.example.com/%s' % i, timeout=5)\n")
    assert [f.line for f in lib(tmp_path, src, "PY-CONSUME-002")] == [3, 4, 5]


@pytest.mark.parametrize("expr", ["os.getenv('U', 'http://api.example.com')",
                                  "os.environ.get('U', 'http://api.example.com')",
                                  "os.getenv('U') or 'http://api.example.com'"])
def test_env_default_http_url(tmp_path, expr):
    src = f"import os, requests\nURL = {expr}\nrequests.get(URL + '/x', timeout=5)\n"
    assert [f.line for f in lib(tmp_path, src, "PY-CONSUME-002")] == [3]


@pytest.mark.parametrize("source,want", [
    ("import httpx\nhttpx.get('https://a.example.com', headers={'X-Api-Key': k}, follow_redirects=True)\n", True),
    ("import httpx\nc = httpx.Client(follow_redirects=True, headers={'X-Auth-Token': k})\n", True),
    ("import httpx\nc = httpx.Client(follow_redirects=True)\nc.headers['X-Api-Key'] = k\n"
     "c.get('https://a.example.com')\n", True),
    ("import httpx\nhttpx.post('https://a.example.com', json={'client_secret': k}, follow_redirects=True)\n", True),
    ("import aiohttp\nasync def f(k):\n    async with aiohttp.ClientSession() as s:\n"
     "        await s.get('https://a.example.com', headers={'X-API-KEY': k})\n", True),
    ("import httpx\nhttpx.get('https://a.example.com', headers={'Authorization': k}, follow_redirects=True)\n", False),
    ("import httpx\nhttpx.get('https://a.example.com', headers={'X-Api-Key': k})\n", False),
    ("import httpx\nhttpx.get('https://a.example.com', headers={'Accept': 'a'}, follow_redirects=True)\n", False),
    ("import aiohttp\nasync def f(k):\n    async with aiohttp.ClientSession() as s:\n"
     "        await s.get('https://a.example.com', headers={'X-Api-Key': k}, allow_redirects=False)\n", False),
])
def test_redirects_with_credentials(tmp_path, source, want):
    found = lib(tmp_path, source, "PY-CONSUME-002")
    assert bool(found) is want
    assert all(f.severity == "low" and f.confidence == "REVIEW" for f in found)


# -- whole scan -----------------------------------------------------------------------------


def test_two_analyzers_report_once(tmp_path):
    files = {"app.py": FLASK + "@app.route('/x')\ndef x():\n    requests.get('http://api.example.com')\n"
                               "    return items[:int(request.args['n'])]\n",
             "main.py": "from fastapi import FastAPI\napi = FastAPI()\n@api.get('/y')\ndef y():\n    return 1\n"}
    results = run_results(tmp_path, files, ["flask", "fastapi"])
    found = [f for r in results for f in r.findings]
    for cid in ("PY-RES-001", "PY-RES-003", "PY-CONSUME-002"):
        assert len(ids(found, cid)) == 1, cid
    assert not [n for r in results for n in r.notes if "rule(s) failed" in n]


# -- inherited and property sessions --------------------------------------------------------

URL = "'https://a.example.com'"
INHERITED = [
    f"import requests\nclass Base:\n    session = requests.Session()\nclass C(Base):\n"
    f"    def f(self):\n        self.session.get({URL})\n",
    f"import requests\nclass Base:\n    def __init__(self):\n        self.s = requests.Session()\nclass C(Base):\n"
    f"    def f(self):\n        self.s.get({URL})\n",
    f"import requests\nclass Base:\n    session = requests.Session()\nclass C(Base):\n"
    f"    def reset(self):\n        self.session = None\n    def f(self):\n        self.session.get({URL})\n",
    f"import requests\nclass C:\n    @property\n    def s(self):\n        return requests.Session()\n"
    f"    def f(self):\n        self.s.get({URL})\n",
    f"import requests\nfrom functools import cached_property\nclass Base:\n    @cached_property\n"
    f"    def s(self):\n        return requests.Session()\nclass C(Base):\n    def f(self):\n        self.s.get({URL})\n",
]


@pytest.mark.parametrize("source", INHERITED)
def test_inherited_and_property_session(tmp_path, source):
    assert verdict(lib(tmp_path, source, "PY-RES-001")) == "yes"


@pytest.mark.parametrize("source", [
    f"import httpx\nclass Base:\n    session = httpx.Client(timeout=5)\nclass C(Base):\n"
    f"    def f(self):\n        self.session.get({URL})\n",
    f"import requests\nclass Base:\n    session = requests.Session()\nclass C(Base):\n"
    f"    def f(self):\n        self.session.get({URL}, timeout=3)\n",
    f"import requests, httpx\nclass Base:\n    session = requests.Session()\nclass C(Base):\n"
    f"    session = httpx.Client(timeout=5)\n    def f(self):\n        self.session.get({URL})\n",
])
def test_inherited_session_with_timeout(tmp_path, source):
    assert lib(tmp_path, source, "PY-RES-001") == []


def test_base_session_in_another_module(tmp_path):
    files = {"app.py": "from flask import Flask\napp = Flask(__name__)\n",
             "base.py": "import requests\nclass Base:\n    session = requests.Session()\n",
             "lib.py": f"from base import Base\nclass C(Base):\n    def f(self):\n        self.session.get({URL})\n"}
    assert verdict(ids(run(tmp_path, files, "flask"), "PY-RES-001")) == "yes"


# -- http:// held in a class attribute ------------------------------------------------------

API = "'http://api.partner.com'"


@pytest.mark.parametrize("source", [
    f"import requests\nclass B:\n    base_url = {API}\nclass C(B):\n    def f(self):\n"
    f"        requests.get(self.base_url + '/x', timeout=3)\n",
    f"import requests\nclass C:\n    BASE = {API}\n    @classmethod\n    def f(cls):\n"
    f"        requests.get(f'{{cls.BASE}}/v1', timeout=3)\n",
    f"import requests\nclass C:\n    BASE = {API}\ndef f():\n    requests.get(C.BASE + '/v1', timeout=3)\n",
    f"import requests\nclass B:\n    BASE = {API}\nclass C(B):\n    pass\ndef f():\n"
    f"    requests.get(C.BASE + '/v1', timeout=3)\n",
])
def test_http_url_in_class_attribute(tmp_path, source):
    assert verdict(lib(tmp_path, source, "PY-CONSUME-002")) == "yes"


@pytest.mark.parametrize("url, want", [(API, "yes"), ("'https://api.partner.com'", "no")])
def test_http_url_in_imported_class(tmp_path, url, want):
    files = {"app.py": "from flask import Flask\napp = Flask(__name__)\n",
             "config.py": f"class Config:\n    API = {url}\n",
             "lib.py": "import requests\nfrom config import Config\nimport config\n"
                       "def f():\n    requests.get(Config.API + '/a', timeout=3)\n"}
    assert verdict(ids(run(tmp_path, files, "flask"), "PY-CONSUME-002")) == want


def test_subclass_https_override_wins(tmp_path):
    source = (f"import requests\nclass B:\n    BASE = {API}\nclass C(B):\n    BASE = 'https://api.partner.com'\n"
              f"    def f(self):\n        requests.get(self.BASE + '/x', timeout=3)\n")
    assert lib(tmp_path, source, "PY-CONSUME-002") == []


# -- DRF's own LimitOffsetPagination has no max_limit ---------------------------------------

LIMIT_OFFSET = ("REST_FRAMEWORK = {\n    'DEFAULT_PAGINATION_CLASS': 'rest_framework.pagination.LimitOffsetPagination',\n"
                "    'PAGE_SIZE': 20}\n")


@pytest.mark.parametrize("attrs,settings,extra", [
    ("    pagination_class = LimitOffsetPagination\n", PAGED, ""),
    ("    pagination_class = LimitOffsetPagination\n", "", ""),
    ("", LIMIT_OFFSET, ""),
    ("", LIMIT_OFFSET.replace(",\n    'PAGE_SIZE': 20", ""), ""),
])
def test_drf_builtin_limit_offset(tmp_path, attrs, settings, extra):
    found = drf(tmp_path, attrs, settings, extra)
    # without PAGE_SIZE the low "returns every row" finding stays beside it
    assert verdict([f for f in found if f.severity == "medium"]) == "yes", found


@pytest.mark.parametrize("attrs,settings,extra", [
    ("    pagination_class = Pg\n", LIMIT_OFFSET, "class Pg(LimitOffsetPagination):\n    max_limit = 100\n"),
    ("    pagination_class = PageNumberPagination\n", LIMIT_OFFSET, ""),
    ("    pagination_class = None\n", LIMIT_OFFSET, ""),
])
def test_drf_limit_offset_not_reported(tmp_path, attrs, settings, extra):
    assert [f for f in drf(tmp_path, attrs, settings, extra) if f.severity == "medium"] == []


# -- regex flags, linear alternations, variable parts around a separator --------------------

VERBOSE = 'P = r"""\n  ^ (?: [a-z]+ \\s? )+ $   # words\n"""\n'


@pytest.mark.parametrize("body,head,want", [
    ("re.match(P, request.form['q'], re.VERBOSE)", VERBOSE, "yes"),
    ("re.match(P, request.form['q'], flags=re.X | re.I)", VERBOSE, "yes"),
    ("re.sub(P, '', request.form['q'], 0, re.X)", VERBOSE, "yes"),
    ("re.compile(P, re.VERBOSE).match(request.form['q'])", VERBOSE, "yes"),
    ("Q.match(request.form['q'])", VERBOSE + "F = re.X\nQ = re.compile(P, flags=F)\n", "yes"),
    ("re.match(P, request.form['q'])", VERBOSE.replace('r"""', 'r"""(?x)'), "yes"),
    ("re.match(r'(a+ )+ $', request.form['q'], re.X)", "", "yes"),
    ("re.match(r'(a+A)+$', request.form['q'], re.I)", "", "yes"),
    ("re.match(r'^[a-z]+$', request.form['q'], load())", "", "REVIEW"),
    ("re.compile(r'^[a-z]+$', **opts).match(request.form['q'])", "", "REVIEW"),
    ("re.match(r'(a+)+$', request.form['q'], load())", "", "yes"),
    ("re.match(r'^[a-z]+$', request.form['q'], re.I)", "", "no"),
])
def test_redos_flags(tmp_path, body, head, want):
    assert verdict(view(tmp_path, body, "PY-RES-004", "import re\n" + head)) == want


LINEAR = [r'"(?:[^"\\]|\\.)*"', r"'(?:\\.|[^\\'])*'", r"(?:%[0-9a-f]{2}|[a-z0-9])*$", r"^(?:foo|ba)+$",
          r"^(?:[a-z]|--)+$", r"^(?:\s|#[^\n]*\n)*$"]
AMBIGUOUS = [r"(a+|b)*$", r"(?:1[a-z]*|a)*$", r"(?:#[a-z#]*|y)*$", r"(?:x|\w\w)+$", r"(?:\s*,|;)*\s*x",
             r"(?:\s|#[^\n]*\n?)*$", r"(?:a\d*|\d)+$", r"(?:x(?:a|a?)|y)+$", r"(?:xa?a?|y)+$"]
FLANKED = [r"^(\s*,\s*)*$", r"(?:\s*;\s*)+x", r"^(\w+,\w+)*$", r"(?:-*=-*)*$"]


@pytest.mark.parametrize("pattern", LINEAR)
def test_redos_linear_alternation(pattern):
    assert R.catastrophic(pattern) in (False, "low")  # clean only where the plain check said so


@pytest.mark.parametrize("pattern", AMBIGUOUS + FLANKED)
def test_redos_ambiguous_iteration(pattern):
    assert R.catastrophic(pattern) is not False


@pytest.mark.parametrize("pattern", [r"(?:\s*,)*$", r"(?:,\s*\w+)*", r"^(?:\s*\w+\s*=\s*\w+\s*;)*$",
                                     r"^[A-Z][a-z]+(?: [A-Z][a-z]+)*$", r"^\d+(,\d{3})*(\.\d+)?$"])
def test_redos_separated_iteration(pattern):
    assert R.catastrophic(pattern) is False


def test_redos_flanked_separator_on_request_data(tmp_path):
    assert verdict(view(tmp_path, r"re.match(r'^(\s*,\s*)*$', request.form['q'])", "PY-RES-004", "import re\n")) == "yes"


# variable parts beside or around the alternation: it never clears or downgrades these
BESIDE = [r"^(?:\s*(?:and\s*|or\s*))*$", r"^(?:\s*(?:,\s*|;x))*$", r"^(?:(?:ax*|b)x*)*$",
          r"^(?:(?:and\s*|or\s*)\s*)*$", r"^(?:(?:,\s*|;)\s*)*$", r"^(?:\s*(?:\w+\s*=|;\s*))*$",
          r"^(?:\s*(?:,\s*|\|\s*))*$", r"^(\s*,\s*)*$", r"^(?:x*(?:ax*|b))*$", r"^(?:(?:a|bx*)x*y?)*$",
          r"^(?:(?:a|bc)x?x?)*$", r"^(?:\s*(?:--[a-z]+\s*|-[a-z]))*$", r"^(?:\s*(?:#[^\n]*|,\s*))*$",
          r"^(?:(?:(?:and\s*|or\s*))*\s*)*$",
          r"^(?:(?:a,\s*|\s*;b))*$"]


def on_request(tmp_path, pattern):
    body = 're.match(P, request.args["q"])'
    return view(tmp_path, body, "PY-RES-004", "import re\nP = %r\n" % pattern)


@pytest.mark.parametrize("pattern", BESIDE)
def test_redos_variable_part_beside_alternation(tmp_path, pattern):
    found = on_request(tmp_path, pattern)
    assert verdict(found) == "yes"
    assert [f.severity for f in found] == ["medium"]


@pytest.mark.parametrize("pattern", LINEAR)
def test_redos_alternation_alone_is_review_low(tmp_path, pattern):
    found = on_request(tmp_path, pattern)
    assert verdict(found) == "REVIEW"
    assert [f.severity for f in found] == ["low"]


@pytest.mark.parametrize("flag", ["re.RegexFlag.IGNORECASE", "re.RegexFlag.X"])
def test_redos_regexflag_members_are_read(tmp_path, flag):
    body = "re.match(r'^[a-z]+$', request.form['q'], %s)" % flag
    assert verdict(view(tmp_path, body, "PY-RES-004", "import re\n")) == "no"


@pytest.mark.parametrize("pattern", ["(a|a)*" * 1000, "(?:" + "[a-z]|" * 3000 + "a)+", "(a+)" * 4000,
                                     "(?:(?:a|b)*c)*" * 1300, "(?:" + r"a*," * 2000 + ")*",
                                     "(?:" + "|".join("%s\\d*;" % chr(0x100 + i) for i in range(2500)) + ")*"])
def test_redos_analysis_cost(pattern):
    # CPU time, and the best of three: other work on the machine must not fail this, a slow analysis always does.
    spent = []
    while len(spent) < 3 and (not spent or min(spent) >= 0.3):
        start = time.process_time()
        R.catastrophic(pattern)
        spent.append(time.process_time() - start)
    assert min(spent) < 0.3


@pytest.mark.parametrize("source,want", [
    ("import importlib\nimportlib.import_module(__name__ + '.signals')\n", "no"),
    ("import importlib\nimportlib.import_module(f'{__package__}.x')\n", "no"),
    ("import importlib\nimportlib.import_module(__package__)\n", "no"),
    ("import importlib\nfrom django.conf import settings\nimportlib.import_module(f'{__name__}.{settings.P}')\n", "REVIEW"),
    ("import importlib\nfrom django.conf import settings\nimportlib.import_module(__name__ + settings.P)\n", "REVIEW"),
])
def test_dynamic_import_of_own_name(tmp_path, source, want):
    assert verdict(lib(tmp_path, source, "PY-INT-002")) == want


def test_import_of_request_data_still_reported(tmp_path):
    body = "importlib.import_module(request.args['m'])"
    assert view(tmp_path, body, "PY-INJ-001", "import importlib\n")


# -- duplicate alternatives and side-by-side repeats are never clean -------------


@pytest.mark.parametrize("pattern", [r"^(a|a)*$", r"^(?:[a]|a)*$", r"^(?:ab|cd|ab)+$", r"^(?:,\s*\s*)*$",
                                     r"(?:x\d*\d*)*", r"^(?:x(?:\d+\d+))*$"])
def test_redos_duplicated_readings_are_review(pattern):
    assert R.catastrophic(pattern) is not False


@pytest.mark.parametrize("pattern", [r"^(a|b)*$", r"^(?:a|a)$", r"^\s*\s*x$", r"^(?:,\d*\s*)*$",
                                     r"^(?:foo|foobar;)*$"])
def test_redos_distinct_readings_stay_clean(pattern):
    assert R.catastrophic(pattern) is False


def test_dynamic_import_in_a_folder_is_reported_once(tmp_path):
    files = {"kit/m.py": "import importlib\ndef a(n):\n    return importlib.import_module(n)\n"}
    found = [f.check_id for r in run_results(tmp_path, files, ["generic"]) for f in r.findings]
    assert found == ["PY-INJ-001"]
