"""Value flow for object rules: request, user and loaded-object marks per route."""
import ast
import random

import pytest

from pyfix import make_tree
from checks import aws_lambda
from checks.py import valueflow
from checks.py import entry as pyentry
from checks.py.project import clear_project_cache, get_project
from checks.py.valueflow import REQUEST, USER, USER_UNSURE, expr_marks, expr_origins, lambda_flow, route_flow
from languages.python.django_analyzer import DjangoAnalyzer
from languages.python.fastapi_analyzer import FastAPIAnalyzer
from languages.python.flask_analyzer import FlaskAnalyzer

_ANALYZERS = {"flask": FlaskAnalyzer, "fastapi": FastAPIAnalyzer, "django": DjangoAnalyzer}
_FLASK = "from flask import Flask, request, session, g\napp = Flask(__name__)\n"
_FASTAPI = "from fastapi import FastAPI, Depends, Header, HTTPException\napp = FastAPI()\n"


def _flows(tmp_path, framework, files):
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": framework + "\n", **files})
    project = get_project(tmp_path)
    routes = _ANALYZERS[framework](tmp_path).find_routes()
    return project, {r.path: route_flow(project, r, framework) for r in routes}


def _one(tmp_path, framework, files):
    project, flows = _flows(tmp_path, framework, files)
    assert len(flows) == 1, list(flows)
    return project, next(iter(flows.values()))


def _marks(project, flow, source):
    """Marks of the argument of every `probe(...)` call whose source text is `source`."""
    out = []
    for frame in flow.frames:
        for n in ast.walk(frame.fn.node):
            if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "probe" \
                    and ast.unparse(n.args[0]) == source:
                out.append(expr_marks(project, flow, frame, n.args[0]))
    assert out, source
    return frozenset().union(*out)


def _django(views, urls):
    return {"urls.py": "from django.urls import path\nimport views\nurlpatterns = [" + urls + "]\n",
            "views.py": views}


def test_int_and_uuid_keep_request_mark(tmp_path):
    project, flow = _one(tmp_path, "flask", {"app.py": _FLASK + (
        "from uuid import UUID\n"
        "@app.route('/o/<int:oid>')\n"
        "def h(oid):\n"
        "    a = int(oid)\n"
        "    b = UUID(request.args.get('u'))\n"
        "    probe(a)\n    probe(b)\n    probe(oid)\n")})
    for name in ("a", "b", "oid"):
        assert REQUEST in _marks(project, flow, name)


def test_load_in_another_module_is_seen_with_origins(tmp_path):
    project, flow = _one(tmp_path, "flask", {
        "repo.py": "from models import Order\ndef load(key):\n    return Order.query.get(key)\n",
        "models.py": "class Order:\n    pass\n",
        "app.py": _FLASK + "import repo\n@app.route('/o/<int:order_id>')\ndef h(order_id):\n"
                           "    return repo.load(order_id)\n"})
    assert [(s.model, s.param_names, s.implicit) for s in flow.loads] == [("Order", {"order_id"}, False)]
    assert REQUEST in flow.loads[0].key_marks
    assert flow.loads[0].frame.fn.qualname == "load" and flow.loads[0].frame.caller.fn.qualname == "h"
    assert not flow.truncated


def test_loaded_object_mark_returns_to_caller(tmp_path):
    project, flow = _one(tmp_path, "flask", {
        "repo.py": "from models import Order\ndef load(key):\n    obj = Order.query.get_or_404(key)\n    return obj\n",
        "models.py": "class Order:\n    pass\n",
        "app.py": _FLASK + "import repo\n@app.route('/o/<order_id>')\ndef h(order_id):\n"
                           "    o = repo.load(order_id)\n    probe(o)\n    probe(o.owner_id)\n"})
    mark = f"load:{flow.loads[0].id}"
    assert _marks(project, flow, "o") == {mark}
    assert _marks(project, flow, "o.owner_id") == {mark}


@pytest.mark.parametrize("framework,files,expr", [
    ("flask", {"app.py": _FLASK + "from flask_login import current_user\n@app.route('/x')\ndef h():\n"
               "    probe(current_user.id)\n"}, "current_user.id"),
    ("flask", {"app.py": _FLASK + "@app.route('/x')\ndef h():\n    probe(g.user.id)\n"}, "g.user.id"),
    ("flask", {"app.py": _FLASK + "@app.route('/x')\ndef h():\n    probe(session['user_id'])\n"},
     "session['user_id']"),
    ("flask", {"app.py": _FLASK + "@app.route('/x')\ndef h():\n    probe(session.get('user_id'))\n"},
     "session.get('user_id')"),
    ("flask", {"app.py": _FLASK + "from flask_jwt_extended import get_jwt_identity\n@app.route('/x')\ndef h():\n"
               "    who = get_jwt_identity()\n    probe(who)\n"}, "who"),
    ("django", _django("def v(request):\n    probe(request.user.id)\n", "path('x/', views.v)"),
     "request.user.id"),
    ("django", _django("from django.views import View\nclass V(View):\n    def get(self, request):\n"
                       "        probe(self.request.user)\n", "path('x/', views.V.as_view())"),
     "self.request.user"),
    ("fastapi", {"main.py": _FASTAPI + "def get_current_user(token: str = Header()):\n"
                 "    if not token:\n        raise HTTPException(401)\n    return jwt.decode(token, 'k')\n"
                 "@app.get('/x')\ndef h(u=Depends(get_current_user)):\n    probe(u['sub'])\n"}, "u['sub']"),
])
def test_user_sources_per_framework(tmp_path, framework, files, expr):
    if framework == "fastapi":
        files = {"main.py": "import jwt\n" + files["main.py"]}
    project, flow = _one(tmp_path, framework, files)
    assert _marks(project, flow, expr) == {USER}


@pytest.mark.parametrize("dep", [
    "def who(x_user_id: str = Header()):\n    return x_user_id\n",
    "def who(x_user_id: str = Header()):\n    if not x_user_id:\n        raise HTTPException(401)\n"
    "    return x_user_id\n",
    "def who(x_user_id: str = Header(), db=None):\n    u = db.get(User, x_user_id)\n"
    "    if not u:\n        raise HTTPException(401)\n    return u\n",
])
def test_header_dependency_is_not_user(tmp_path, dep):
    project, flow = _one(tmp_path, "fastapi", {"main.py": _FASTAPI + "class User:\n    pass\n" + dep +
                         "@app.get('/x')\ndef h(u=Depends(who)):\n    probe(u)\n"})
    got = _marks(project, flow, "u")
    assert USER not in got and USER_UNSURE not in got and got


def test_unknown_dependency_is_user_unsure(tmp_path):
    project, flow = _one(tmp_path, "fastapi", {"main.py": _FASTAPI + (
        "from vendor_sdk import require_login\n"
        "@app.get('/x')\ndef h(u=Depends(require_login)):\n    probe(u.id)\n")})
    assert _marks(project, flow, "u.id") == {USER_UNSURE}


def test_security_scheme_value_is_not_user(tmp_path):
    project, flow = _one(tmp_path, "fastapi", {"main.py": _FASTAPI + (
        "from fastapi.security import APIKeyHeader, OAuth2PasswordRequestForm\n"
        "api_key_auth = APIKeyHeader(name='x')\n"
        "@app.post('/x')\ndef h(k=Depends(api_key_auth), form: OAuth2PasswordRequestForm = Depends()):\n"
        "    probe(k)\n    probe(form.username)\n")})
    assert _marks(project, flow, "k") == {REQUEST}
    assert _marks(project, flow, "form.username") == {REQUEST}


def test_user_id_from_query_is_request_not_user(tmp_path):
    project, flow = _one(tmp_path, "flask", {"app.py": _FLASK + (
        "from flask_login import current_user\n"
        "@app.route('/x')\ndef h():\n"
        "    uid = request.args.get('user_id') or current_user.id\n"
        "    other = current_user.id\n"
        "    if request.args:\n        other = lookup()\n"
        "    mixed = f\"{current_user.id}:{request.args['k']}\"\n"
        "    chosen = session['selected_user_id']\n"
        "    probe(uid)\n    probe(other)\n    probe(mixed)\n    probe(chosen)\n"
        "def lookup():\n    return DEFAULT\n")})
    assert _marks(project, flow, "uid") == {REQUEST}
    assert _marks(project, flow, "other") == frozenset()
    assert _marks(project, flow, "mixed") == {REQUEST}
    assert _marks(project, flow, "chosen") == {REQUEST}


@pytest.mark.parametrize("views,url,names", [
    ("from rest_framework import generics\nfrom m import Order\nclass V(generics.RetrieveAPIView):\n"
     "    queryset = Order.objects.all()\n", "path('o/<int:pk>/', views.V.as_view())", {"pk"}),
    ("from rest_framework import generics\nfrom m import Order\nclass V(generics.DestroyAPIView):\n"
     "    queryset = Order.objects.all()\n    lookup_field = 'uuid'\n",
     "path('o/<uuid>/', views.V.as_view())", {"uuid"}),
    ("from django.views.generic import DetailView\nfrom m import Order\nclass V(DetailView):\n"
     "    model = Order\n", "path('o/<int:pk>/', views.V.as_view())", {"pk"}),
    ("from django.views.generic import UpdateView\nfrom m import Order\nclass V(UpdateView):\n"
     "    model = Order\n    pk_url_kwarg = 'oid'\n", "path('o/<int:oid>/', views.V.as_view())", {"oid"}),
    ("from django.views.generic import DeleteView\nfrom m import Order\nclass V(DeleteView):\n"
     "    model = Order\n    def get_context_data(self, **kw):\n        return kw\n",
     "path('o/<slug>/', views.V.as_view())", {"pk", "slug"}),
    ("from rest_framework.views import APIView\nfrom rest_framework import generics\nfrom m import Order\n"
     "class V(generics.GenericAPIView):\n    queryset = Order.objects.all()\n"
     "    def get(self, request, pk):\n        return self.get_object()\n",
     "path('o/<int:pk>/', views.V.as_view())", {"pk"}),
])
def test_implicit_loads(tmp_path, views, url, names):
    _project, flow = _one(tmp_path, "django", _django(views, url))
    assert [(s.implicit, s.model, set(s.param_names)) for s in flow.loads] == [(True, "Order", names)]
    assert REQUEST in flow.loads[0].key_marks


def test_viewset_detail_route_loads_and_list_does_not(tmp_path):
    _project, flows = _flows(tmp_path, "django", {
        "urls.py": "from rest_framework.routers import DefaultRouter\nimport views\nr = DefaultRouter()\n"
                   "r.register('o', views.V)\nurlpatterns = r.urls\n",
        "views.py": "from rest_framework import viewsets\nfrom m import Order\nclass V(viewsets.ModelViewSet):\n"
                    "    queryset = Order.objects.all()\n"})
    got = {path: len(f.loads) for path, f in flows.items()}
    assert sorted(got.values()) == [0, 1], got
    assert got[next(p for p in got if "<pk>" in p)] == 1


@pytest.mark.parametrize("body", [
    "    return Order.objects.filter(tenant=1).filter(pk=oid).select_related('x').get()\n",
    "    qs = Order.objects.all()\n    qs = qs.filter(pk=oid)\n    qs = qs.filter(a=oid)\n    return qs.first()\n",
    "    return get_object_or_404(Order.objects.filter(a=oid), pk=oid)\n",
])
def test_chained_query_is_one_load(tmp_path, body):
    _project, flow = _one(tmp_path, "django", _django(
        "from django.shortcuts import get_object_or_404\nfrom m import Order\ndef v(request, oid):\n" + body,
        "path('o/<int:oid>/', views.v)"))
    assert len(flow.loads) == (2 if body.count("get_object_or_404(") else 1)
    assert all(s.model == "Order" for s in flow.loads)


def test_user_filter_counts_only_on_the_same_path(tmp_path):
    _project, flow = _one(tmp_path, "django", _django(
        "from m import Order\ndef v(request, oid):\n"
        "    a = Order.objects.filter(owner=request.user).get(pk=oid)\n"
        "    b = request.user.orders.get(pk=oid)\n"
        "    qs = Order.objects.all()\n"
        "    if request.GET.get('mine'):\n        qs = qs.filter(owner=request.user)\n"
        "    c = qs.get(pk=oid)\n"
        "    q = Order.objects.filter(pk=oid)\n    mine = q.filter(owner=request.user)\n    d = q.get()\n",
        "path('o/<int:oid>/', views.v)"))
    users = {s.node.lineno: USER in s.key_marks for s in flow.loads}
    assert users == {3: True, 4: True, 8: False, 9: False}, users


@pytest.mark.parametrize("load,model", [
    ("db.session.get(Order, oid)", "Order"),
    ("db.session.query(Order).filter(Order.id == oid).first()", "Order"),
    ("Order.query.filter_by(id=oid).first()", "Order"),
    ("db.session.execute(select(Order).where(Order.id == oid))", "Order"),
    ("mongo.db.orders.find_one({'_id': oid})", "orders"),
    ("repository.get_order_by_id(oid)", ""),
])
def test_load_forms(tmp_path, load, model):
    _project, flow = _one(tmp_path, "flask", {"app.py": _FLASK + (
        "from sqlalchemy import select\nfrom ext import db, mongo, repository\nfrom m import Order\n"
        "@app.route('/o/<oid>')\ndef h(oid):\n    return " + load + "\n")})
    assert [(s.model, set(s.param_names)) for s in flow.loads] == [(model, {"oid"})]


def test_recursion_terminates(tmp_path):
    _project, flow = _one(tmp_path, "flask", {"app.py": _FLASK + (
        "from m import Order\n"
        "def walk(x, n):\n    Order.query.get(x)\n    return walk(x, n - 1) or ping(x)\n"
        "def ping(x):\n    return walk(x, 0)\n"
        "@app.route('/o/<oid>')\ndef h(oid):\n    return walk(oid, 3)\n")})
    assert len(flow.loads) == 1 and len(flow.frames) == 3 and not flow.truncated


@pytest.mark.parametrize("files", [
    {"app.py": _FLASK + "".join(f"def f{i}(x):\n    return f{i + 1}(x)\n" for i in range(6))
     + "def f6(x):\n    return x\n@app.route('/o/<oid>')\ndef h(oid):\n    return f0(oid)\n"},
    {"app.py": _FLASK + "from services import repo\n@app.route('/o/<oid>')\ndef h(oid):\n    return repo.fetch(oid)\n"},
    {"app.py": _FLASK + "class S:\n    pass\n@app.route('/o/<oid>')\ndef h(oid):\n    return S().fetch(oid)\n"},
    {"app.py": _FLASK + "@app.route('/o/<oid>')\ndef h(oid):\n    return HANDLERS[oid](oid)\n"},
    {"app.py": _FLASK + "from concurrent.futures import ThreadPoolExecutor\ndef load(x):\n    return x\n"
                        "@app.route('/o/<oid>')\ndef h(oid):\n    return ThreadPoolExecutor().submit(load, oid)\n"},
    {"app.py": _FLASK + "from ext import db\n@app.route('/o/<oid>')\ndef h(oid):\n"
                        "    return db.session.execute(text('select 1 where id=:i'), {'i': oid})\n"},
])
def test_depth_limit_and_unresolved_call_set_truncated(tmp_path, files):
    _project, flow = _one(tmp_path, "flask", files)
    assert flow.truncated


def test_library_calls_do_not_truncate(tmp_path):
    _project, flow = _one(tmp_path, "flask", {"app.py": _FLASK + (
        "import json, logging\nfrom flask import jsonify\nfrom ext import db\nlogger = logging.getLogger(__name__)\n"
        "@app.route('/o/<oid>')\ndef h(oid):\n"
        "    items = []\n    items.append(oid.strip().lower())\n"
        "    logger.info(str(oid))\n    db.session.commit()\n"
        "    return jsonify(json.dumps(request.get_json().get('a')), items)\n")})
    assert not flow.truncated and not flow.loads


def test_constant_key_is_not_a_load(tmp_path):
    _project, flow = _one(tmp_path, "flask", {"app.py": _FLASK + (
        "from flask_login import current_user\nfrom m import Order\n"
        "@app.route('/o')\ndef h():\n"
        "    Order.query.get(1)\n    Order.query.filter_by(owner=current_user.id).all()\n"
        "    request.args.get('a', type=int)\n    {}.get(request.args['k'])\n")})
    assert flow.loads == []


def _lambda(tmp_path, source):
    clear_project_cache()
    make_tree(tmp_path, {"handler.py": source})
    project = get_project(tmp_path)
    _findings, entry_points = aws_lambda.scan_project(tmp_path)
    assert len(entry_points) == 1
    return project, lambda_flow(project, entry_points[0])


def test_lambda_flow_event_is_request_and_authorizer_is_user(tmp_path):
    project, flow = _lambda(tmp_path, (
        "import json\n"
        "def who(event):\n    ctx = event.get('requestContext') or {}\n"
        "    return ctx.get('authorizer', {}).get('claims', {}).get('sub')\n"
        "def lambda_handler(event, context):\n"
        "    body = json.loads(event['body'])\n"
        "    oid = event['pathParameters']['order_id']\n"
        "    q = event.get('queryStringParameters', {}).get('q')\n"
        "    a = event['requestContext']['authorizer']['claims']['sub']\n"
        "    c = event['requestContext']['identity']['cognitoIdentityId']\n"
        "    ip = event['requestContext']['identity']['sourceIp']\n"
        "    ctx = event['requestContext']\n    b = ctx['authorizer']['sub']\n"
        "    d = who(event)\n"
        "    probe(body['id'])\n    probe(oid)\n    probe(q)\n    probe(a)\n    probe(b)\n"
        "    probe(c)\n    probe(d)\n    probe(ip)\n    probe(ctx)\n"))
    for name in ("body['id']", "oid", "q", "ip", "ctx"):
        assert _marks(project, flow, name) == {REQUEST}, name
    for name in ("a", "b", "c", "d"):
        assert _marks(project, flow, name) == {USER}, name
    frame = flow.frames[0]
    assert expr_origins(project, flow, frame, ast.parse("oid", mode="eval").body) == {"order_id"}


def test_lambda_header_is_not_user(tmp_path):
    project, flow = _lambda(tmp_path, (
        "def lambda_handler(event, context):\n"
        "    uid = event['headers']['x-user-id']\n    probe(uid)\n"
        "    other = event['headers'].get('authorizer')\n    probe(other)\n"))
    assert _marks(project, flow, "uid") == {REQUEST}
    assert _marks(project, flow, "other") == {REQUEST}


def test_dynamodb_get_item_is_a_load(tmp_path):
    _project, flow = _lambda(tmp_path, (
        "import boto3\ntable = boto3.resource('dynamodb').Table('orders')\n"
        "def lambda_handler(event, context):\n"
        "    who = event['requestContext']['authorizer']['sub']\n"
        "    table.get_item(Key={'pk': who, 'sk': event['pathParameters']['id']})\n"
        "    table.get_item(Key={'pk': who})\n"))
    assert [set(s.param_names) for s in flow.loads] == [{"id"}]
    assert flow.loads[0].key_marks == {REQUEST, USER}
    assert not flow.truncated


def test_user_is_not_granted_when_another_value_can_reach_the_name(tmp_path):
    project, flow = _one(tmp_path, "flask", {"app.py": _FLASK + (
        "from flask_login import current_user\n"
        "@app.route('/x')\ndef h():\n"
        "    def same(x):\n        return x\n"
        "    a = same(current_user.id)\n    b = same(unknown)\n    later = b\n"
        "    session['user_id'] = request.args['u']\n"
        "    g.user = request.headers['u']\n"
        "    probe(a)\n    probe(b)\n    probe(later)\n"
        "    probe(session['user_id'])\n    probe(session.get('user_id'))\n    probe(g.user)\n")})
    for name in ("a", "b", "later"):
        assert USER not in _marks(project, flow, name), name
    for name in ("session['user_id']", "session.get('user_id')", "g.user"):
        assert _marks(project, flow, name) == {REQUEST}, name


@pytest.mark.parametrize("body", [
    "    return [Order.query.get(i) for i in request.json]\n",
    "    return list(map(lambda i: Order.query.get(i), request.json))\n",
    "    return Order.query.get(**request.json)\n",
    "    def get(x):\n        return Order.query.get(x)\n    return get(oid)\n",
    "    return repo.find(oid)\n",
    "    s = select(Order)\n    s = s.where(Order.id == oid)\n    return db.session.scalars(s)\n",
])
def test_indirect_loads_are_seen(tmp_path, body):
    _project, flow = _one(tmp_path, "flask", {"app.py": _FLASK + (
        "from sqlalchemy import select\nfrom ext import db\nfrom m import Order\n"
        "class Repo:\n    def find(self, x):\n        return Order.query.get(x)\nrepo = Repo()\n"
        "@app.route('/o/<oid>')\ndef h(oid):\n" + body)})
    assert [s.model for s in flow.loads] == ["Order"]


@pytest.mark.parametrize("body", [
    "    g.services.get(oid)\n",
    "    get = Order.query.get\n    get(oid)\n",
    "    Repo().find(oid)\n",
    "    db.session.execute(delete(Order).where(Order.id == oid))\n",
    "    Order.objects.get_by_natural_key(oid)\n",
    "    Order.objects.raw('select 1 where id=%s', [oid])\n",
])
def test_flows_that_cannot_be_followed_are_truncated(tmp_path, body):
    _project, flow = _one(tmp_path, "flask", {"app.py": _FLASK + (
        "from sqlalchemy import delete\nfrom ext import db\nfrom m import Order\n"
        "class Repo:\n    def find(self, x):\n        raise NotImplementedError\n"
        "@app.route('/o/<oid>')\ndef h(oid):\n" + body)})
    assert flow.truncated


@pytest.mark.parametrize("body,expected", [
    ("u = db.query(models.User).filter(models.User.id == user_id).first()", False),
    ("u = (await db.execute(select(models.User).where(models.User.id == user_id))).scalar_one_or_none()", False),
])
def test_user_picked_by_query_parameter_is_not_user(tmp_path, body, expected):
    project, flow = _one(tmp_path, "fastapi", {"main.py": _FASTAPI + (
        "from sqlalchemy import select\nfrom db import get_db\nimport models\n"
        "async def get_current_user(user_id: int, db=Depends(get_db)):\n    " + body + "\n"
        "    if not u:\n        raise HTTPException(401)\n    return u\n"
        "@app.get('/x')\ndef h(u=Depends(get_current_user)):\n    probe(u.id)\n")})
    got = _marks(project, flow, "u.id")
    assert (USER in got) is expected and any(m.startswith("load:") for m in got)


def test_select_executed_returns_the_loaded_object(tmp_path):
    project, flow = _one(tmp_path, "fastapi", {"main.py": _FASTAPI + (
        "from sqlalchemy import select\nfrom db import get_db\nimport models\n"
        "@app.get('/o/{oid}')\nasync def h(oid: int, db=Depends(get_db)):\n"
        "    r = (await db.execute(select(models.Order).where(models.Order.id == oid))).scalar_one_or_none()\n"
        "    probe(r)\n")})
    assert _marks(project, flow, "r") == {f"load:{flow.loads[0].id}"}


def test_owner_entry_of_a_key_document_stays_visible(tmp_path):
    _project, flow = _one(tmp_path, "flask", {"app.py": _FLASK + (
        "from flask_login import current_user\nfrom ext import db\nfrom m import Order\n"
        "@app.route('/o/<oid>')\ndef h(oid):\n"
        "    db.orders.find_one({'_id': oid, 'owner': current_user.id})\n"
        "    db.orders.find_one({'$or': [{'_id': oid}, {'owner': current_user.id}]})\n"
        "    Order.objects.get_by_id(oid)\n")})
    assert [USER in s.key_marks for s in flow.loads] == [True, False, False]


@pytest.mark.parametrize("dump", ["dict", "model_dump"])
def test_inherited_library_method_keeps_the_receiver_marks(tmp_path, dump):
    _project, flow = _one(tmp_path, "flask", {"app.py": _FLASK + (
        "from pydantic import BaseModel\nfrom m import Order\n"
        "class OrderIn(BaseModel):\n    id: int\n"
        "@app.route('/o', methods=['POST'])\ndef h():\n"
        f"    data = OrderIn(**request.json).{dump}()\n"
        "    return Order.query.get(data['id'])\n")})
    assert [REQUEST in s.key_marks for s in flow.loads] == [True]
    assert not flow.truncated


def test_unknown_method_on_a_request_instance_is_truncated(tmp_path):
    project, flow = _one(tmp_path, "flask", {"app.py": _FLASK + (
        "from vendor import Base\nclass Repo(Base):\n    pass\n"
        "@app.route('/o/<oid>')\ndef h(oid):\n    r = Repo(oid)\n    probe(r.fetch_it())\n")})
    assert REQUEST in _marks(project, flow, "r.fetch_it()")
    assert flow.truncated


@pytest.mark.parametrize("key", ["org_id", "tenant_id", "account_id"])
def test_client_selectable_session_key_is_not_user(tmp_path, key):
    _project, flows = _flows(tmp_path, "flask", {"app.py": _FLASK + (
        "from m import Project\n"
        "@app.route('/switch')\ndef switch():\n"
        f"    session['{key}'] = request.args['org']\n"
        "    return 'ok'\n"
        "@app.route('/p/<pid>')\ndef h(pid):\n"
        f"    return Project.query.filter_by(id=pid, org=session['{key}']).first()\n")})
    loads = flows["/p/<pid>"].loads
    assert [s.key_marks for s in loads] == [{REQUEST}]


@pytest.mark.parametrize("body", [
    "    return Order.objects.exclude(owner=request.user).get(pk=oid)\n",
    "    return Order.objects.filter(pk=oid).exclude(blocked=request.user)\n",
    "    return Order.objects.filter(~Q(owner=request.user), pk=oid)\n",
    "    return Order.objects.get(~Q(owner=request.user), pk=oid)\n",
    "    return get_object_or_404(Order, ~Q(owner=request.user), pk=oid)\n",
    "    return session.query(Order).filter(Order.id == oid, Order.owner != request.user.id)\n",
    "    return session.query(Order).filter(Order.id == oid, Order.owner.not_in([request.user.id]))\n",
])
def test_negated_condition_is_not_an_ownership_key(tmp_path, body):
    _project, flow = _one(tmp_path, "django", _django(
        "from django.db.models import Q\nfrom django.shortcuts import get_object_or_404\nfrom m import Order\n"
        "from ext import session\ndef v(request, oid):\n" + body, "path('o/<int:oid>/', views.v)"))
    assert flow.loads
    for s in flow.loads:
        assert REQUEST in s.key_marks and USER not in s.key_marks and USER_UNSURE not in s.key_marks


_OWNED = "        return Order.objects.filter(owner=self.request.user)\n"
_GQ = "    def get_queryset(self):\n"


def _queryset_views(body, base="generics.RetrieveAPIView", mixin=False):
    head = "from rest_framework import generics, viewsets\nfrom m import Order\n"
    if mixin:
        return head + "class Scoped:\n" + _GQ + body + f"class V(Scoped, {base}):\n    pass\n"
    return head + f"class V({base}):\n    queryset = Order.objects.all()\n" + _GQ + body


def _implicit_marks(tmp_path, views, viewset=False):
    urls = {"urls.py": "from rest_framework.routers import DefaultRouter\nimport views\nr = DefaultRouter()\n"
                       "r.register('o', views.V, basename='o')\nurlpatterns = r.urls\n", "views.py": views}
    files = urls if viewset else _django(views, "path('o/<int:pk>/', views.V.as_view())")
    _project, flows = _flows(tmp_path, "django", files)
    loads = [s for f in flows.values() for s in f.loads if s.implicit]
    assert len(loads) == 1
    return loads[0].key_marks


@pytest.mark.parametrize("views,viewset", [
    (_queryset_views(_OWNED), False),
    (_queryset_views(_OWNED, mixin=True), False),
    (_queryset_views(_OWNED, "viewsets.ModelViewSet"), True),
    (_queryset_views("        return Order.objects.filter(owner=self.request.user, shop=self.kwargs['pk'])\n"), False),
    (_queryset_views("        return Order.objects.filter(owner=self.request.user).order_by('id')\n"), False),
    ("from rest_framework import generics\nfrom m import Order\nclass V(generics.GenericAPIView):\n" + _GQ + _OWNED
     + "    def get(self, request, pk):\n        return self.get_object()\n", False),
])
def test_overridden_get_queryset_scopes_the_implicit_load(tmp_path, views, viewset):
    marks = _implicit_marks(tmp_path, views, viewset)
    assert REQUEST in marks and USER in marks


@pytest.mark.parametrize("body", [
    "        if self.request.user.is_staff:\n            return Order.objects.all()\n" + _OWNED,
    "        qs = Order.objects.filter(owner=self.request.user)\n        if self.request.user.is_staff:\n"
    "            qs = Order.objects.all()\n        return qs\n",
    "        qs = Order.objects.filter(owner=self.request.user, shop=self.kwargs['pk'])\n"
    "        if self.request.user.is_staff:\n            qs = Order.objects.all()\n        return qs\n",
    "        a = Order.objects.filter(owner=self.request.user, shop=self.kwargs['pk'])\n"
    "        return a if self.kwargs['pk'] else Order.objects.all()\n",
    "        return Order.objects.filter(owner=self.request.GET['owner'])\n",
    "        return Order.objects.exclude(owner=self.request.user)\n",
    "        return super().get_queryset()\n",
])
def test_get_queryset_that_is_not_always_scoped_gives_no_user(tmp_path, body):
    marks = _implicit_marks(tmp_path, _queryset_views(body))
    assert REQUEST in marks and USER not in marks and USER_UNSURE not in marks


def test_no_get_queryset_override_leaves_request_only(tmp_path):
    views = "from rest_framework import generics\nfrom m import Order\nclass V(generics.RetrieveAPIView):\n" \
            "    queryset = Order.objects.all()\n"
    assert _implicit_marks(tmp_path, views) == {REQUEST}


def test_synthetic_implicit_frame_can_be_read(tmp_path):
    project, flow = _one(tmp_path, "django", _django(_queryset_views(_OWNED), "path('o/<int:pk>/', views.V.as_view())"))
    synthetic = [f for f in flow.frames if f.fn.kind == "class"]
    assert [s.frame for s in flow.loads if s.implicit] == synthetic
    for frame in flow.frames:
        pyentry._params(frame.fn)
        assert expr_marks(project, flow, frame, ast.parse("self.kwargs['pk']", mode="eval").body) is not None


@pytest.mark.parametrize("body", [
    "        return Order.objects.filter(owner=self.request.user) | Order.objects.filter(public=True)\n",
    "        return Order.objects.filter(owner=self.request.user).union(Order.objects.all())\n",
    "        return Order.objects.filter(owner=self.request.user, shop=self.kwargs['pk']).union(Order.objects.all())\n",
    "        return Order.objects.filter(Q(owner=self.request.user) | Q(public=True))\n",
    "        qs = Order.objects.filter(owner=self.request.user)\n        if self.request.user.is_staff:\n"
    "            qs = qs | Order.objects.all()\n        return qs\n",
    "        qs = Order.objects.filter(owner=self.request.user)\n        if self.request.user.is_staff:\n"
    "            qs |= Order.objects.all()\n        return qs\n",
])
def test_queryset_widened_by_a_union_is_not_user_scoped(tmp_path, body):
    assert USER not in _implicit_marks(tmp_path, _queryset_views(body))


def test_frame_cap_stops_further_rounds(tmp_path, monkeypatch):
    # Every function calls six others and passes a result on, so values keep growing for many rounds.
    pick = random.Random(1)
    src = "".join(f"def f{i}(x, y):\n" + "".join(f"    y = f{pick.randrange(40)}(y, x)\n" for _ in range(6))
                  + "    return y\n" for i in range(40))
    src += ("from flask_login import current_user\nfrom m import Order\n"
            "@app.route('/o/<oid>')\ndef h(oid):\n    Order.query.filter_by(id=oid, owner=current_user.id)\n"
            + "".join(f"    r{i} = f{i}(oid, oid)\n" for i in range(20)))
    ran = []
    run = valueflow._Engine._run
    monkeypatch.setattr(valueflow._Engine, "_run", lambda self, frame: ran.append(1) or run(self, frame))
    _project, flow = _one(tmp_path, "flask", {"app.py": _FLASK + src})
    assert flow.truncated and len(flow.frames) == valueflow.MAX_FRAMES
    assert len(ran) <= 2 * valueflow.MAX_FRAMES
    # A flow cut short may not have seen the value that disqualifies a user mark.
    assert flow.loads and all(USER not in s.key_marks for s in flow.loads)


_LIKED = "Exists(Like.objects.filter(user=self.request.user, order=OuterRef('pk')))"


@pytest.mark.parametrize("returned", [
    f"Order.objects.annotate(liked={_LIKED})",
    f"Order.objects.alias(liked={_LIKED})",
    "Order.objects.prefetch_related(Prefetch('likes', queryset=Like.objects.filter(user=self.request.user)))",
    "Order.objects.all().annotate(n=Count('likes', filter=Q(likes__user=self.request.user)))",
    "Order.objects.all().order_by(self.request.user.sort_pref)",
    "Order.objects.all().values_list(self.request.user.column)",
    "Order.active.annotate(liked=Value(self.request.user.id))",
])
def test_non_filtering_step_does_not_scope_the_implicit_load(tmp_path, returned):
    marks = _implicit_marks(tmp_path, _queryset_views(f"        return {returned}\n"))
    assert REQUEST in marks and USER not in marks and USER_UNSURE not in marks


@pytest.mark.parametrize("body", [
    "    return Order.objects.annotate(liked=Exists(Like.objects.filter(user=request.user))).get(pk=oid)\n",
    "    qs = Order.objects.prefetch_related(Prefetch('l', queryset=Like.objects.filter(user=request.user)))\n"
    "    return qs.get(pk=oid)\n",
    "    return Order.objects.order_by(request.user.sort_pref).filter(pk=oid)\n",
    "    return Order.active.annotate(v=Value(request.user.id)).get(pk=oid)\n",
    "    return select(Order, literal(request.user.id)).where(Order.id == oid)\n",
    "    return session.get(Order, oid, options=[load_for(request.user)])\n",
    "    return Order.objects.get_or_create(pk=oid, defaults={'owner': request.user})\n",
    "    return db.orders.find_one({'_id': oid}, {'likes': request.user.id})\n",
])
def test_non_filtering_argument_is_not_an_ownership_key(tmp_path, body):
    _project, flow = _one(tmp_path, "django", _django(
        "from django.db.models import Exists, Prefetch, Value\nfrom sqlalchemy import select, literal\n"
        "from m import Order, Like\nfrom ext import session, db, load_for\ndef v(request, oid):\n" + body,
        "path('o/<int:oid>/', views.v)"))
    assert flow.loads
    for s in flow.loads:
        assert REQUEST in s.key_marks and USER not in s.key_marks and USER_UNSURE not in s.key_marks


def test_filter_after_annotate_still_scopes(tmp_path):
    marks = _implicit_marks(tmp_path, _queryset_views(
        f"        return Order.objects.annotate(liked={_LIKED}).filter(owner=self.request.user)\n"))
    assert USER in marks
    _project, flow = _one(tmp_path / "explicit", "django", _django(
        "from m import Order\ndef v(request, oid):\n"
        "    return Order.objects.filter(owner=request.user).order_by('id').get(pk=oid)\n",
        "path('o/<int:oid>/', views.v)"))
    assert flow.loads and all(USER in s.key_marks for s in flow.loads)


@pytest.mark.parametrize("body", [
    "        if not self.request.user.is_authenticated:\n            return Order.objects.none()\n" + _OWNED,
    "        if getattr(self, 'swagger_fake_view', False):\n            return self.queryset.none()\n" + _OWNED,
    "        qs = super().get_queryset()\n        if not self.request.user.is_authenticated:\n"
    "            return qs.none()\n        return qs.filter(owner=self.request.user)\n",
    "        if self.kwargs['pk']:\n            return Order.objects.none()\n"
    "        return Order.objects.filter(owner=self.request.user, shop=self.kwargs['pk'])\n",
    "        return Order.objects.filter(owner=self.request.user) if self.request.user.is_authenticated "
    "else Order.objects.none()\n",
])
def test_empty_queryset_branch_does_not_withhold_user(tmp_path, body):
    marks = _implicit_marks(tmp_path, _queryset_views(body))
    assert REQUEST in marks and USER in marks


def test_only_an_empty_queryset_gives_no_user(tmp_path):
    marks = _implicit_marks(tmp_path, _queryset_views("        return Order.objects.none()\n"))
    assert USER not in marks


_QS = ("class OrderQS(models.QuerySet):\n"
       "    def with_likes(self, user):\n"
       "        return self.annotate(liked=Exists(Like.objects.filter(user=user, order=OuterRef('pk'))))\n"
       "    def for_user(self, user):\n        return self.filter(owner=user)\n"
       "    def mine(self, user):\n        return self.for_user(user)\n")
_MANAGERS = {
    "as_manager": _QS + "class Order(models.Model):\n    objects = OrderQS.as_manager()\n",
    "from_queryset": _QS + "class Order(models.Model):\n    objects = models.Manager.from_queryset(OrderQS)()\n",
    "from_queryset_alias": _QS + "OrderManager = models.Manager.from_queryset(OrderQS)\n"
                                 "class Order(models.Model):\n    objects = OrderManager()\n",
    "get_queryset_returns": _QS + "class OrderManager(models.Manager):\n    def get_queryset(self):\n"
                                  "        return OrderQS(self.model, using=self._db)\n"
                                  "class Order(models.Model):\n    objects = OrderManager()\n",
    "manager_subclass": ("class OrderManager(models.Manager):\n"
                         "    def with_likes(self, user):\n"
                         "        return self.get_queryset().annotate(liked=Exists(Like.objects.filter(user=user)))\n"
                         "    def for_user(self, user):\n        return self.get_queryset().filter(owner=user)\n"
                         "    def mine(self, user):\n        return super().get_queryset().filter(owner=user)\n"
                         "class Order(models.Model):\n    objects = OrderManager()\n"),
}
_MODELS_HEAD = ("from django.db import models\nfrom django.db.models import Exists, OuterRef\n"
                "class Like(models.Model):\n    pass\n")


def _explicit_marks(tmp_path, body, extra=None):
    files = _django("from m import Order\ndef v(request, oid):\n" + body, "path('o/<int:oid>/', views.v)")
    _project, flow = _one(tmp_path, "django", {**files, **(extra or {})})
    assert flow.loads
    return frozenset().union(*(s.key_marks for s in flow.loads))


@pytest.mark.parametrize("kind", _MANAGERS)
@pytest.mark.parametrize("method,scoped", [("with_likes", False), ("for_user", True), ("mine", True)])
def test_project_queryset_method_is_followed(tmp_path, kind, method, scoped):
    models = {"m.py": _MODELS_HEAD + _MANAGERS[kind]}
    explicit = _explicit_marks(tmp_path / "e",
                               f"    return Order.objects.{method}(request.user).get(pk=oid)\n", models)
    views = _queryset_views(f"        return Order.objects.{method}(self.request.user)\n")
    _project, flows = _flows(tmp_path / "i", "django",
                             {**_django(views, "path('o/<int:pk>/', views.V.as_view())"), **models})
    implicit = [s for f in flows.values() for s in f.loads if s.implicit]
    assert len(implicit) == 1
    for marks in (explicit, implicit[0].key_marks):
        assert REQUEST in marks and (USER in marks) is scoped and USER_UNSURE not in marks


def test_overridden_filter_calling_super_keeps_user(tmp_path):
    models = {"m.py": _MODELS_HEAD + (
        "class OrderQS(models.QuerySet):\n    def filter(self, *a, **kw):\n        return super().filter(*a, **kw)\n"
        "class Order(models.Model):\n    objects = OrderQS.as_manager()\n")}
    marks = _explicit_marks(tmp_path, "    return Order.objects.filter(owner=request.user).get(pk=oid)\n", models)
    assert REQUEST in marks and USER in marks


@pytest.mark.parametrize("chain", [
    "Order.objects.for_user(request.user)",
    "Order.active.for_user(request.user)",
    "Order.objects.with_likes(who=request.user)",
])
def test_unresolvable_query_method_is_user_unsure(tmp_path, chain):
    marks = _explicit_marks(tmp_path, f"    return {chain}.get(pk=oid)\n")
    assert REQUEST in marks and USER not in marks and USER_UNSURE in marks


def test_having_is_a_filtering_step(tmp_path):
    marks = _explicit_marks(tmp_path, "    return Order.objects.having(owner=request.user).get(pk=oid)\n")
    assert USER in marks


_EXT = "from ext import scope, paginate, resolve, get_objects_for_user\nimport ext\n"


def _ext_marks(tmp_path, body, helpers=""):
    views = _EXT + "from m import Order\n" + helpers + "def v(request, oid):\n" + body
    files = {**_django(views, "path('o/<int:oid>/', views.v)"), "m.py": _MODELS_HEAD + "class Order(models.Model):\n    pass\n"}
    _project, flow = _one(tmp_path, "django", files)
    assert flow.loads
    return frozenset().union(*(s.key_marks for s in flow.loads))


@pytest.mark.parametrize("body", [
    "    qs = scope(Order.objects.all(), request.user)\n    return qs.get(pk=oid)\n",
    "    return scope(Order.objects.all(), request.user).get(pk=oid)\n",
    "    return paginate(Order.objects.all(), request.user).get(pk=oid)\n",
    "    return scope(qs=Order.objects.all(), user=request.user).get(pk=oid)\n",
    "    return ext.filter(Order.objects.all(), request.user).get(pk=oid)\n",
    "    return request.user.visible(Order.objects.all()).get(pk=oid)\n",
    "    return scope(Order.objects.all(), Order.objects.filter(owner=request.user)).get(pk=oid)\n",
])
def test_unresolved_call_given_a_query_is_user_unsure(tmp_path, body):
    marks = _ext_marks(tmp_path, body)
    assert REQUEST in marks and USER not in marks and USER_UNSURE in marks


def test_project_function_passing_a_query_outside_is_user_unsure(tmp_path):
    marks = _ext_marks(tmp_path, "    return mine(Order.objects.all(), request.user).get(pk=oid)\n",
                       "def mine(qs, u):\n    return scope(qs, u)\n")
    assert REQUEST in marks and USER not in marks and USER_UNSURE in marks


@pytest.mark.parametrize("body", [
    "    return Order.objects.get(pk=oid, owner=resolve(request.user))\n",
    "    return get_objects_for_user(request.user, 'perm', klass=Order).get(pk=oid)\n",
])
def test_unresolved_call_without_a_query_keeps_user(tmp_path, body):
    marks = _ext_marks(tmp_path, body)
    assert USER in marks and USER_UNSURE not in marks


def test_with_parent_is_a_filtering_step(tmp_path):
    marks = _explicit_marks(tmp_path, "    return Order.objects.with_parent(request.user).get(pk=oid)\n")
    assert USER in marks and USER_UNSURE not in marks


def test_local_named_like_a_library_is_not_a_library(tmp_path):
    marks = _explicit_marks(tmp_path, "    queue = Order.objects.all()\n"
                                      "    return queue.with_likes(request.user).get(pk=oid)\n")
    assert REQUEST in marks and USER not in marks and USER_UNSURE in marks


def test_manager_classes_are_read_once_per_model(tmp_path, monkeypatch):
    seen = []
    real = valueflow._Engine._manager_classes

    def counting(self, module, value, visited):
        seen.append(module)
        return real(self, module, value, visited)

    monkeypatch.setattr(valueflow._Engine, "_manager_classes", counting)
    models = {"m.py": _MODELS_HEAD + _MANAGERS["as_manager"]}
    views = ("from m import Order\ndef a(request, oid):\n    Order.objects.for_user(request.user).get(pk=oid)\n"
             "    return Order.objects.for_user(request.user).get(pk=oid)\n"
             "def b(request, oid):\n    return Order.objects.for_user(request.user).get(pk=oid)\n")
    _flows(tmp_path, "django",
           {**_django(views, "path('a/<int:oid>/', views.a), path('b/<int:oid>/', views.b)"), **models})
    assert len(seen) == 1
