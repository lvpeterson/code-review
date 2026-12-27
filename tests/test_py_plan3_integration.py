"""Plan 3 end to end: Lambda id precedence, the generic owner, hardened apps and API coverage."""
import pytest

from pytaint import run_results
from checks.py.merge import LMB_CONFIG
from core.owasp_web import tag_results

_WEB_TWINS = {w for ids in LMB_CONFIG.values() for w in ids}

# This plan's ids; taint ids belong to Plan 2 and AUTH-001 to Plan 1.
_PLAN_PREFIXES = ("PY-AUTHZ-00", "PY-CFG-", "PY-SESS-", "PY-CRY-", "PY-ERR-", "PY-LOG-002", "PY-LOG-003",
                  "PY-LOG-004", "PY-RES-001", "PY-RES-002", "PY-RES-003", "PY-RES-005", "PY-INT-",
                  "PY-CONSUME-002", "PY-DES-", "PY-INV-", "MASS-", "CONFIG-", "SECRET-", "AUTH-003")


def _findings(tmp_path, files, *frameworks):
    results = run_results(tmp_path, files, list(frameworks))
    tag_results(results)
    return [f for r in results for f in r.findings]


def _ids(findings):
    return {f.check_id for f in findings}


def _api(findings):
    return {f.owasp["api2023"].split(":")[0] for f in findings if f.owasp.get("api2023")}


# -- Lambda ids keep their precedence ---------------------------------------------

_PATTERNS = (
    "def work(event):\n"
    "    logger.info(event)\n"
    "    requests.get('https://example.com', verify=False)\n"
    "    token = hashlib.md5(event['token'].encode()).hexdigest()\n"
    "    try:\n"
    "        return {'statusCode': 200, 'body': token}\n"
    "    except Exception as e:\n"
    "        return {'statusCode': 500, 'body': str(e)}\n"
)
_IMPORTS = "import hashlib\nimport logging\nimport requests\nlogger = logging.getLogger()\n"
_LAMBDA_IDS = {"LMB-007", "LMB-008", "LMB-009", "LMB-010", "LMB-012"}


def test_lambda_ids_unchanged(tmp_path):
    handler = _IMPORTS + _PATTERNS.replace("def work(event):", "def handler(event, context):")
    ids = _ids(_findings(tmp_path / "a", {"fn.py": handler}, "lambda"))
    assert _LAMBDA_IDS <= ids
    assert not ids & _WEB_TWINS

    helper = {
        "fn.py": "import helper\ndef handler(event, context):\n    return helper.work(event)\n",
        "helper.py": _IMPORTS + _PATTERNS,
    }
    found = _findings(tmp_path / "b", helper, "lambda")
    web = {f.check_id for f in found if f.file.endswith("helper.py")}
    assert {"PY-CRY-006", "PY-RES-001", "PY-CRY-001"} <= web


# -- the generic owner ------------------------------------------------------------


def test_generic_project_gets_code_rules(tmp_path):
    source = (
        "import hashlib\nimport jwt\nfrom Crypto.Cipher import AES\n"
        "SECRET_KEY = 'q8Zr2LmN5vXc7Tb1Kj4Hs6Gd9Fa3Pw0E'\n"
        "def encrypt(key, data):\n    return AES.new(key, AES.MODE_ECB).encrypt(data)\n"
        "def read_token(token):\n    return jwt.decode(token, options={'verify_signature': False})\n"
        "def is_admin(user):\n    try:\n        return check_role(user)\n    except Exception:\n"
        "        return True\n"
    )
    ids = _ids(_findings(tmp_path, {"tool.py": source}, "generic"))
    assert {"PY-CRY-003", "PY-SESS-001", "PY-ERR-003"} <= ids
    assert any(i.startswith("SECRET-") for i in ids), ids


# -- hardened apps ----------------------------------------------------------------

_HARD_FLASK = {
    "requirements.txt": "flask\nflask-login\nflask-wtf\nflask-sqlalchemy\nflask-limiter\n",
    "models.py": (
        "from flask_sqlalchemy import SQLAlchemy\ndb = SQLAlchemy()\n"
        "class Memo(db.Model):\n    id = db.Column(db.Integer, primary_key=True)\n"
        "    user_id = db.Column(db.Integer)\n    note = db.Column(db.String)\n"
    ),
    "app.py": (
        "import os\nimport requests\nfrom flask import Flask, abort, jsonify, request\n"
        "from flask_login import current_user, login_required\nfrom flask_wtf import CSRFProtect\n"
        "from flask_limiter import Limiter\nfrom models import Memo, db\n"
        "app = Flask(__name__)\napp.config['SECRET_KEY'] = os.environ['SECRET_KEY']\n"
        "app.config['SESSION_COOKIE_SECURE'] = True\napp.config['SESSION_COOKIE_HTTPONLY'] = True\n"
        "app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'\napp.config['MAX_CONTENT_LENGTH'] = 1048576\n"
        "CSRFProtect(app)\nlimiter = Limiter(app)\n"
        "@app.route('/health')\ndef health():\n    return 'ok'\n"
        "@app.route('/memos')\n@login_required\ndef memos():\n"
        "    page = request.args.get('page', 1, type=int)\n"
        "    size = min(request.args.get('size', 20, type=int), 100)\n"
        "    rows = Memo.query.filter_by(user_id=current_user.id).paginate(page=page, per_page=size)\n"
        "    return jsonify([r.id for r in rows.items])\n"
        "@app.route('/memos/<int:memo_id>')\n@login_required\ndef memo(memo_id):\n"
        "    row = Memo.query.filter_by(id=memo_id, user_id=current_user.id).first_or_404()\n"
        "    return jsonify({'id': row.id, 'note': row.note})\n"
        "@app.route('/memos', methods=['POST'])\n@login_required\ndef create():\n"
        "    row = Memo(user_id=current_user.id, note=request.form['note'])\n"
        "    db.session.add(row)\n    db.session.commit()\n    return jsonify({'id': row.id})\n"
        "@app.route('/memos/<int:memo_id>', methods=['POST'])\n@login_required\ndef update(memo_id):\n"
        "    row = Memo.query.filter_by(id=memo_id, user_id=current_user.id).first_or_404()\n"
        "    row.note = request.form['note']\n    db.session.commit()\n    return 'ok'\n"
        "@app.route('/memos/<int:memo_id>/delete', methods=['POST'])\n@login_required\n"
        "def delete(memo_id):\n    row = Memo.query.get_or_404(memo_id)\n"
        "    if row.user_id != current_user.id:\n        abort(403)\n"
        "    db.session.delete(row)\n    db.session.commit()\n    return 'ok'\n"
        "@app.route('/rates')\n@login_required\ndef rates():\n"
        "    return jsonify(requests.get('https://api.example.com/rates', timeout=5).json()['rates'])\n"
        "@app.route('/me')\n@login_required\ndef me():\n    return jsonify({'id': current_user.id})\n"
    ),
}

_HARD_FASTAPI = {
    "requirements.txt": "fastapi\nsqlalchemy\nhttpx\npyjwt\n",
    "app.py": (
        "import os\nimport httpx\nimport jwt\nfrom fastapi import Depends, FastAPI, Header, HTTPException, Query\n"
        "from pydantic import BaseModel\nfrom sqlalchemy.orm import Session\nfrom db import Memo, get_db\n"
        "app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)\n"
        "def current_user(authorization: str = Header(...)):\n"
        "    try:\n"
        "        return jwt.decode(authorization, os.environ['JWT_KEY'], algorithms=['HS256'])['sub']\n"
        "    except jwt.PyJWTError:\n        raise HTTPException(status_code=401)\n"
        "class MemoIn(BaseModel):\n    note: str\n"
        "class MemoOut(BaseModel):\n    id: int\n    note: str\n"
        "def own(db, memo_id, user):\n"
        "    row = db.query(Memo).filter(Memo.id == memo_id, Memo.user_id == user).first()\n"
        "    if row is None:\n        raise HTTPException(status_code=404)\n    return row\n"
        "@app.get('/ping')\ndef ping():\n    return {'ok': True}\n"
        "@app.get('/memos', response_model=list[MemoOut])\n"
        "def memos(limit: int = Query(20, le=100), user=Depends(current_user), db: Session = Depends(get_db)):\n"
        "    return db.query(Memo).filter(Memo.user_id == user).limit(limit).all()\n"
        "@app.get('/memos/{memo_id}', response_model=MemoOut)\n"
        "def memo(memo_id: int, user=Depends(current_user), db: Session = Depends(get_db)):\n"
        "    return own(db, memo_id, user)\n"
        "@app.post('/memos', response_model=MemoOut)\n"
        "def create(body: MemoIn, user=Depends(current_user), db: Session = Depends(get_db)):\n"
        "    row = Memo(note=body.note, user_id=user)\n    db.add(row)\n    db.commit()\n    return row\n"
        "@app.put('/memos/{memo_id}', response_model=MemoOut)\n"
        "def update(memo_id: int, body: MemoIn, user=Depends(current_user), db: Session = Depends(get_db)):\n"
        "    row = own(db, memo_id, user)\n    row.note = body.note\n    db.commit()\n    return row\n"
        "@app.delete('/memos/{memo_id}')\n"
        "def delete(memo_id: int, user=Depends(current_user), db: Session = Depends(get_db)):\n"
        "    db.delete(own(db, memo_id, user))\n    db.commit()\n    return {'ok': True}\n"
        "@app.get('/rates')\ndef rates(user=Depends(current_user)):\n"
        "    return httpx.get('https://api.example.com/rates', timeout=5).json()['rates']\n"
        "@app.get('/me')\ndef me(user=Depends(current_user)):\n    return {'id': user}\n"
    ),
    "db.py": (
        "from sqlalchemy import Column, Integer, String\nfrom sqlalchemy.orm import declarative_base\n"
        "Base = declarative_base()\n"
        "class Memo(Base):\n    __tablename__ = 'o'\n    id = Column(Integer, primary_key=True)\n"
        "    user_id = Column(String)\n    note = Column(String)\n"
        "def get_db():\n    return None\n"
    ),
}

_HARD_DJANGO = {
    "requirements.txt": "django\ndjangorestframework\n",
    "manage.py": "ROOT_URLCONF = 'proj.urls'\n",
    "proj/__init__.py": "",
    "proj/settings.py": (
        "import os\nSECRET_KEY = os.environ['SECRET_KEY']\nDEBUG = False\nALLOWED_HOSTS = ['example.com']\n"
        "ROOT_URLCONF = 'proj.urls'\nINSTALLED_APPS = ['django.contrib.admin', 'django.contrib.auth', "
        "'django.contrib.sessions', 'rest_framework', 'shop']\n"
        "MIDDLEWARE = ['django.middleware.security.SecurityMiddleware', "
        "'django.contrib.sessions.middleware.SessionMiddleware', 'django.middleware.common.CommonMiddleware', "
        "'django.middleware.csrf.CsrfViewMiddleware', "
        "'django.contrib.auth.middleware.AuthenticationMiddleware', "
        "'django.middleware.clickjacking.XFrameOptionsMiddleware']\n"
        "AUTH_PASSWORD_VALIDATORS = [{'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator'}]\n"
        "SESSION_COOKIE_SECURE = True\nCSRF_COOKIE_SECURE = True\nSECURE_SSL_REDIRECT = True\n"
        "SECURE_HSTS_SECONDS = 31536000\nSECURE_HSTS_INCLUDE_SUBDOMAINS = True\nSECURE_HSTS_PRELOAD = True\n"
        "REST_FRAMEWORK = {\n"
        "    'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated'],\n"
        "    'DEFAULT_RENDERER_CLASSES': ['rest_framework.renderers.JSONRenderer'],\n"
        "    'DEFAULT_PAGINATION_CLASS': 'rest_framework.pagination.PageNumberPagination',\n"
        "    'PAGE_SIZE': 20,\n}\n"
        "LOGGING = {'version': 1, 'handlers': {'c': {'class': 'logging.StreamHandler'}}, "
        "'loggers': {'django.security': {'handlers': ['c'], 'level': 'INFO'}}}\n"
    ),
    "proj/urls.py": (
        "from django.urls import path\nfrom shop import views\n"
        "urlpatterns = [\n"
        "    path('ping/', views.ping),\n"
        "    path('memos/', views.Memos.as_view()),\n"
        "    path('memos/<int:pk>/', views.MemoDetail.as_view()),\n"
        "    path('mine/', views.mine),\n"
        "    path('mine/<int:pk>/', views.one),\n"
        "    path('mine/<int:pk>/note/', views.note),\n"
        "    path('rates/', views.rates),\n"
        "    path('me/', views.me),\n]\n"
    ),
    "shop/__init__.py": "",
    "shop/models.py": (
        "from django.db import models\n"
        "class Memo(models.Model):\n    user = models.ForeignKey('auth.User', on_delete=models.CASCADE)\n"
        "    note = models.TextField()\n"
    ),
    "shop/serializers.py": (
        "from rest_framework import serializers\nfrom shop.models import Memo\n"
        "class MemoSerializer(serializers.ModelSerializer):\n    class Meta:\n        model = Memo\n"
        "        fields = ['id', 'note']\n"
    ),
    "shop/views.py": (
        "import requests\nfrom django.contrib.auth.decorators import login_required\n"
        "from django.http import JsonResponse\nfrom django.shortcuts import get_object_or_404\n"
        "from django.views.decorators.http import require_GET, require_POST\n"
        "from rest_framework import generics\nfrom shop.models import Memo\n"
        "from shop.serializers import MemoSerializer\n"
        "@require_GET\ndef ping(request):\n    return JsonResponse({'ok': True})\n"
        "class Memos(generics.ListCreateAPIView):\n    serializer_class = MemoSerializer\n"
        "    def get_queryset(self):\n        return Memo.objects.filter(user=self.request.user)\n"
        "    def perform_create(self, serializer):\n        serializer.save(user=self.request.user)\n"
        "class MemoDetail(generics.RetrieveUpdateDestroyAPIView):\n    serializer_class = MemoSerializer\n"
        "    def get_queryset(self):\n        return Memo.objects.filter(user=self.request.user)\n"
        "@login_required\n@require_GET\ndef mine(request):\n"
        "    return JsonResponse({'ids': [o.id for o in Memo.objects.filter(user=request.user)[:50]]})\n"
        "@login_required\n@require_GET\ndef one(request, pk):\n"
        "    row = get_object_or_404(Memo, pk=pk, user=request.user)\n"
        "    return JsonResponse({'note': row.note})\n"
        "@login_required\n@require_POST\ndef note(request, pk):\n"
        "    row = get_object_or_404(Memo, pk=pk, user=request.user)\n"
        "    row.note = request.POST['note']\n    row.save()\n    return JsonResponse({'ok': True})\n"
        "@login_required\n@require_GET\ndef rates(request):\n"
        "    got = requests.get('https://api.example.com/rates', timeout=5)\n"
        "    return JsonResponse({'rates': got.json()['rates']})\n"
        "@login_required\n@require_GET\ndef me(request):\n    return JsonResponse({'id': request.user.id})\n"
    ),
}


@pytest.mark.parametrize("files,framework", [
    (_HARD_FLASK, "flask"), (_HARD_FASTAPI, "fastapi"), (_HARD_DJANGO, "django"),
], ids=["flask", "fastapi", "django"])
def test_hardened_apps_have_no_confirmed_findings(tmp_path, files, framework):
    results = run_results(tmp_path, files, [framework])
    assert sum(len(r.routes) for r in results) >= 8
    sure = [(f.check_id, f.file, f.line, f.title) for r in results for f in r.findings
            if f.confidence is None and f.check_id != "PY-INV-004" and f.check_id.startswith(_PLAN_PREFIXES)]
    assert not sure


# -- weak apps reach every API category -------------------------------------------

_WEAK_FLASK = {
    "requirements.txt": "flask\nflask-login\nflask-sqlalchemy\nflasgger\n",
    "models.py": (
        "from flask_sqlalchemy import SQLAlchemy\ndb = SQLAlchemy()\n"
        "class User(db.Model):\n    id = db.Column(db.Integer, primary_key=True)\n"
        "    email = db.Column(db.String)\n    password_hash = db.Column(db.String)\n"
        "    is_admin = db.Column(db.Boolean)\n"
    ),
    "app.py": (
        "from flask import Flask, jsonify, request\nfrom flask_login import login_required\n"
        "from flasgger import Swagger\nfrom models import User, db\n"
        "app = Flask(__name__)\napp.config['SECRET_KEY'] = 'dev'\nSwagger(app)\n"
        "@app.route('/users/<int:user_id>')\n@login_required\ndef get_user(user_id):\n"
        "    return jsonify(User.query.get_or_404(user_id).to_dict())\n"
        "@app.route('/users/<int:user_id>', methods=['POST'])\n@login_required\ndef update_user(user_id):\n"
        "    user = User.query.get_or_404(user_id)\n"
        "    for key, value in request.json.items():\n        setattr(user, key, value)\n"
        "    db.session.commit()\n    return jsonify({'ok': True})\n"
        "@app.route('/users')\n@login_required\ndef users():\n"
        "    size = int(request.args.get('per_page', 20))\n"
        "    return jsonify([u.id for u in User.query.limit(size).all()])\n"
        "@app.route('/admin/users/<int:user_id>/delete', methods=['POST'])\n@login_required\n"
        "def admin_delete(user_id):\n    db.session.delete(User.query.get_or_404(user_id))\n"
        "    db.session.commit()\n    return jsonify({'ok': True})\n"
        "@app.route('/login', methods=['POST'])\ndef login():\n    return jsonify({'ok': True})\n"
        "if __name__ == '__main__':\n    app.run(debug=True)\n"
    ),
}

_WEAK_FASTAPI = {
    "requirements.txt": "fastapi\nsqlalchemy\n",
    "db.py": (
        "from sqlalchemy import Column, Integer, String, Boolean\nfrom sqlalchemy.orm import declarative_base\n"
        "Base = declarative_base()\n"
        "class User(Base):\n    __tablename__ = 'u'\n    id = Column(Integer, primary_key=True)\n"
        "    email = Column(String)\n    password_hash = Column(String)\n    is_admin = Column(Boolean)\n"
        "def get_db():\n    return None\ndef current_user():\n    return None\n"
    ),
    "app.py": (
        "from fastapi import Depends, FastAPI, Request\nfrom fastapi.middleware.cors import CORSMiddleware\n"
        "from sqlalchemy.orm import Session\nfrom db import User, current_user, get_db\n"
        "app = FastAPI()\n"
        "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)\n"
        "@app.get('/users/{user_id}')\n"
        "def get_user(user_id: int, me=Depends(current_user), db: Session = Depends(get_db)):\n"
        "    return db.query(User).filter(User.id == user_id).first()\n"
        "@app.put('/users/{user_id}')\n"
        "async def put_user(user_id: int, request: Request, me=Depends(current_user), "
        "db: Session = Depends(get_db)):\n"
        "    user = db.query(User).filter(User.id == user_id).first()\n"
        "    for key, value in (await request.json()).items():\n        setattr(user, key, value)\n"
        "    db.commit()\n    return {'ok': True}\n"
        "@app.get('/users')\n"
        "def users(limit: int = 20, me=Depends(current_user), db: Session = Depends(get_db)):\n"
        "    return db.query(User).limit(limit).all()\n"
        "@app.delete('/admin/users/{user_id}')\n"
        "def admin_delete(user_id: int, me=Depends(current_user), db: Session = Depends(get_db)):\n"
        "    db.query(User).filter(User.id == user_id).delete()\n    db.commit()\n    return {'ok': True}\n"
        "@app.post('/login')\ndef login():\n    return {'ok': True}\n"
    ),
}

_WEAK_DJANGO = {
    "requirements.txt": "django\ndjangorestframework\n",
    "manage.py": "ROOT_URLCONF = 'proj.urls'\n",
    "proj/__init__.py": "",
    "proj/settings.py": (
        "DEBUG = True\nSECRET_KEY = 'dev'\nALLOWED_HOSTS = ['*']\nROOT_URLCONF = 'proj.urls'\n"
        "INSTALLED_APPS = ['django.contrib.admin', 'django.contrib.auth', 'rest_framework', 'shop']\n"
        "MIDDLEWARE = []\n"
        "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}\n"
    ),
    "proj/urls.py": (
        "from django.contrib import admin\nfrom django.urls import path\nfrom shop import views\n"
        "urlpatterns = [\n    path('admin/', admin.site.urls),\n"
        "    path('users/', views.Users.as_view()),\n"
        "    path('users/<int:pk>/', views.UserDetail.as_view()),\n"
        "    path('admin-api/users/<int:pk>/delete/', views.admin_delete),\n"
        "    path('login/', views.login_view),\n]\n"
    ),
    "shop/__init__.py": "",
    "shop/models.py": (
        "from django.db import models\n"
        "class Account(models.Model):\n    email = models.CharField(max_length=99)\n"
        "    password_hash = models.CharField(max_length=99)\n    is_admin = models.BooleanField()\n"
    ),
    "shop/serializers.py": (
        "from rest_framework import serializers\nfrom shop.models import Account\n"
        "class AccountSerializer(serializers.ModelSerializer):\n    class Meta:\n        model = Account\n"
        "        fields = '__all__'\n"
    ),
    "shop/views.py": (
        "from django.http import HttpResponse\nfrom rest_framework import generics\n"
        "from rest_framework.decorators import api_view\nfrom shop.models import Account\n"
        "from shop.serializers import AccountSerializer\n"
        "class Users(generics.ListCreateAPIView):\n    serializer_class = AccountSerializer\n"
        "    queryset = Account.objects.all()\n"
        "class UserDetail(generics.RetrieveUpdateAPIView):\n    serializer_class = AccountSerializer\n"
        "    queryset = Account.objects.all()\n"
        "@api_view(['POST'])\ndef admin_delete(request, pk):\n"
        "    Account.objects.get(pk=pk).delete()\n    return HttpResponse('ok')\n"
        "@api_view(['POST'])\ndef login_view(request):\n    return HttpResponse('ok')\n"
    ),
}


@pytest.mark.parametrize("files,framework", [
    (_WEAK_FLASK, "flask"), (_WEAK_FASTAPI, "fastapi"), (_WEAK_DJANGO, "django"),
], ids=["flask", "fastapi", "django"])
def test_plan3_ids_reachable_per_framework(tmp_path, files, framework):
    found = _findings(tmp_path, files, framework)
    missing = {"API1", "API3", "API4", "API5", "API6", "API8", "API9"} - _api(found)
    assert not missing, sorted((f.check_id, tuple(f.owasp)) for f in found)


def test_weak_lambda_reaches_the_api_categories(tmp_path):
    handler = (
        "import json\nimport boto3\nimport jwt\nimport requests\n"
        "table = boto3.resource('dynamodb').Table('users')\n"
        "def handler(event, context):\n"
        "    path = event['path']\n"
        "    body = json.loads(event['body'])\n"
        "    claims = jwt.decode(event['headers']['authorization'], options={'verify_signature': False})\n"
        "    user_id = event['pathParameters']['id']\n"
        "    if path == '/login':\n        return {'statusCode': 200, 'body': body['password']}\n"
        "    if path == '/admin/delete':\n"
        "        table.delete_item(Key={'id': user_id})\n        return {'statusCode': 204}\n"
        "    table.put_item(Item={**body, 'owner': claims['sub']})\n"
        "    rows = table.scan(Limit=int(event['queryStringParameters']['limit']))\n"
        "    requests.get(body['callback'], verify=False)\n"
        "    item = table.get_item(Key={'id': user_id})['Item']\n"
        "    return {'statusCode': 200, 'headers': {'Access-Control-Allow-Origin': '*'},\n"
        "            'body': json.dumps([item, rows])}\n"
    )
    files = {
        "fn.py": handler,
        "models.py": "from django.db import models\nclass Profile(models.Model):\n"
                     "    is_admin = models.BooleanField()\n",
        "signup.py": "import json\nfrom models import Profile\ndef handler(event, context):\n"
                     "    Profile.objects.create(**json.loads(event['body']))\n    return {'statusCode': 201}\n",
        "admin.py": "def delete_user(event, context):\n    user = event['pathParameters']['id']\n"
                    "    return {'statusCode': 204}\n",
    }
    found = _findings(tmp_path, files, "lambda")
    wanted = {f"API{n}" for n in (1, 2, 3, 4, 5, 6, 7, 8, 10)}
    assert not wanted - _api(found), sorted((f.check_id, tuple(f.owasp)) for f in found)
