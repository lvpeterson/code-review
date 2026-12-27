"""Trial fixes: owner OR admin written as separate statements, newer syntax in unparsed files,
and what makes a project Django."""
import pytest

from pyfix import make_tree
from pytaint import run, run_results
from languages.python.detector import detect_frameworks
from checks.py.parse import _classify, parse_text, unparsed_note

# -- Part 0: owner OR admin as separate statements -------------------------------------

_AUTH = ("import jwt\n"
         "from typing import Annotated\n"
         "from fastapi import Depends, HTTPException\n"
         "from fastapi.security import OAuth2PasswordBearer\n"
         "from app.db import get_db\n"
         "from app.models import User\n"
         "oauth = OAuth2PasswordBearer('t')\n"
         "def get_current_user(token: str = Depends(oauth), s=Depends(get_db)) -> User:\n"
         "    payload = jwt.decode(token, 'k', algorithms=['HS256'])\n"
         "    user = s.get(User, payload.get('sub'))\n"
         "    if user is None:\n"
         "        raise HTTPException(401)\n"
         "    return user\n"
         "SessionDep = Annotated[object, Depends(get_db)]\n"
         "CurrentUser = Annotated[User, Depends(get_current_user)]\n")

_OWNER = "if user == current_user:\n    return user\n"
_ROLE = "if not current_user.is_superuser:\n    raise HTTPException(status_code=403)\n"
_REST = "if user is None:\n    raise HTTPException(status_code=404)\nreturn user\n"


def _app(body, single, params=""):
    body = "".join(f"    {line}\n" for line in body.splitlines())
    handler = ("@router.get('/users/{user_id}')\n"
               f"def read_user(user_id: int, session: SessionDep, current_user: CurrentUser{params}):\n"
               "    user = session.get(User, user_id)\n" + body)
    files = {"requirements.txt": "fastapi\n", "app/__init__.py": "",
             "app/db.py": "def get_db():\n    yield make()\n",
             "app/models.py": "class User:\n    pass\n"}
    if single:
        files["app/main.py"] = (_AUTH + "from fastapi import APIRouter, FastAPI\nrouter = APIRouter()\n"
                                + handler + "app = FastAPI()\napp.include_router(router)\n")
    else:
        files["app/deps.py"] = _AUTH
        files["app/users.py"] = ("from fastapi import APIRouter, HTTPException\n"
                                 "from app.deps import CurrentUser, SessionDep\n"
                                 "from app.models import User\nrouter = APIRouter()\n" + handler)
        files["app/main.py"] = ("from fastapi import FastAPI\nfrom app import users\n"
                                "app = FastAPI()\napp.include_router(users.router)\n")
    return files


def _authz(tmp_path, files):
    return [(f.severity, f.confidence) for f in run(tmp_path, files, "fastapi") if f.check_id == "PY-AUTHZ-001"]


_FORMS = pytest.mark.parametrize("single", [False, True], ids=["alias_in_deps", "one_file"])


@_FORMS
@pytest.mark.parametrize("body", [
    _OWNER + _ROLE + _REST,
    _OWNER + "if not (current_user.is_superuser or current_user.is_staff):\n    raise HTTPException(403)\n" + _REST,
    _OWNER + "if current_user.role != 'admin':\n    raise HTTPException(403)\n" + _REST,
    _OWNER + _ROLE + "user.name = 'x'\nreturn user\n",
    "if current_user.is_superuser:\n    return user\nif user != current_user:\n    raise HTTPException(403)\n"
    "return user\n",
], ids=["reported", "either_flag", "role_name", "write_after", "bypass_first"])
def test_owner_or_admin_in_statements_is_review(tmp_path, single, body):
    got = _authz(tmp_path, _app(body, single))
    assert len(got) == 1 and got[0][1] == "REVIEW", got


@_FORMS
@pytest.mark.parametrize("body,params", [
    (_OWNER + "user.name = 'x'\n" + _ROLE + _REST, ""),
    (_OWNER + "if flag:\n    return user\n" + _ROLE + _REST, ", flag: bool = False"),
    (_OWNER + "if not flag:\n    raise HTTPException(403)\n" + _REST, ", flag: bool = False"),
    (_OWNER + "if not user.is_superuser:\n    raise HTTPException(403)\n" + _REST, ""),
    (_OWNER + "if not current_user.is_superuser:\n    log()\n" + _REST, ""),
    (_OWNER + "if current_user.is_superuser:\n    raise HTTPException(403)\n" + _REST, ""),
    (_OWNER + "if current_user.is_superuser is False:\n    return user\nraise HTTPException(403)\n", ""),
    (_OWNER + "if current_user.is_superuser == False:\n    return user\nraise HTTPException(403)\n", ""),
    (_OWNER + "if current_user.role != 'admin':\n    return user\nraise HTTPException(403)\n", ""),
    (_OWNER + "if not current_user.is_superuser and flag:\n    raise HTTPException(403)\n" + _REST,
     ", flag: bool = False"),
    (_OWNER + "try:\n    if not current_user.is_superuser:\n        raise HTTPException(403)\n"
     "except HTTPException:\n    pass\n" + _REST, ""),
], ids=["write_before", "return_before", "client_flag", "object_flag", "no_exit", "wrong_polarity",
        "is_false", "eq_false", "not_admin_body", "and_client", "swallowed"])
def test_owner_or_admin_still_certain(tmp_path, single, body, params):
    got = _authz(tmp_path, _app(body, single, params))
    assert len(got) == 1 and got[0][1] is None, got


# -- T3: newer syntax ------------------------------------------------------------------

@pytest.mark.parametrize("text", [
    "try:\n    f()\nexcept ValueError, TypeError:\n    pass\n",
    "try:\n    f()\nexcept socket.error, KeyError:\n    pass\n",
    "try:\n    f()\nexcept A, B, c:\n    pass\n",
    "try:\n    f()\nexcept jwt.DecodeError, jwt.exceptions.expired:\n    pass\n",
])
def test_unparenthesised_exception_list_is_newer_syntax(text):
    assert _classify(text) == "newer-syntax"


@pytest.mark.parametrize("text", [
    "try:\n    f()\nexcept ValueError, e:\n    pass\n",
    "try:\n    f()\nexcept ValueError, TypeError:\n    print 'x'\n",
    "try:\n    f()\nexcept ValueError, TypeError:\n    pass\ntry:\n    f()\nexcept KeyError, err:\n    pass\n",
    "x = 0777\ntry:\n    f()\nexcept ValueError, TypeError:\n    pass\n",
])
def test_python2_signs_still_win(text):
    assert _classify(text) == "python2"


def test_note_names_each_class():
    files = [parse_text("try:\n    f()\nexcept A, B:\n    $\n", "new.py"), parse_text("print 'x'\n", "old.py")]
    note = unparsed_note(files)
    assert "new.py (newer-syntax)" in note and "old.py (python2)" in note
    assert "newer than this interpreter" in note


_BAD = "$\n"  # no Python version parses this
_GUARD = ("from fastapi import Depends, HTTPException\n"
          "def current_person(token=None):\n    if token is None:\n        raise HTTPException(401)\n"
          "    return token\n")


def _auth001(tmp_path, files, framework):
    return sorted((f.route.path, f.confidence or "certain") for f in run(tmp_path, files, framework)
                  if f.check_id == "AUTH-001")


def _fa(main, **extra):
    return {"requirements.txt": "fastapi\n", "app/__init__.py": "",
            "app/broken.py": _BAD + _GUARD,
            "app/main.py": "from fastapi import FastAPI, APIRouter, Depends\n" + main,
            **{k.replace("__", "/") + ".py": v for k, v in extra.items()}}


_PLAIN = "@app.get('/open')\ndef o():\n    return 1\n"
_UNREAD = [("/open", "certain"), ("/x", "REVIEW")]


@pytest.mark.parametrize("main", [
    "from app.broken import current_person\napp = FastAPI()\n@app.get('/x')\ndef x(u=Depends(current_person)):\n    return u\n",
    "from app import broken\napp = FastAPI()\n@app.get('/x')\ndef x(u=Depends(broken.current_person)):\n    return u\n",
    "from app.broken import current_person as cp\nfrom typing import Annotated\nP = Annotated[str, Depends(cp)]\n"
    "app = FastAPI()\n@app.get('/x')\ndef x(u: P):\n    return u\n",
    "from app.broken import CurrentUser\napp = FastAPI()\n@app.get('/x')\ndef x(u: CurrentUser):\n    return u\n",
    "from app.broken import CurrentUser\nfrom typing import Optional\napp = FastAPI()\n@app.get('/x')\n"
    "def x(u: Optional[CurrentUser] = None):\n    return u\n",
    "from app.broken import make\nUser = make()\napp = FastAPI()\n@app.get('/x')\ndef x(u: User):\n    return u\n",
    "from app.broken import Checker\napp = FastAPI()\n@app.get('/x')\ndef x(u: Checker = Depends()):\n    return u\n",
    "from app.broken import make\nneed = make('a')\napp = FastAPI()\n@app.get('/x', dependencies=[Depends(need)])\n"
    "def x():\n    return 1\n",
    "from app.broken import Base\nclass Need(Base):\n    pass\napp = FastAPI()\n@app.get('/x')\n"
    "def x(u=Depends(Need())):\n    return u\n",
    "from app.broken import require_user\ndef get_current_user(t=None):\n    return require_user(t)\napp = FastAPI()\n"
    "@app.get('/x')\ndef x(u=Depends(get_current_user)):\n    return u\n",
    "from app.broken import current_person\ndef get_current_user(t=Depends(current_person)):\n    return t\n"
    "app = FastAPI()\n@app.get('/x')\ndef x(u=Depends(get_current_user)):\n    return u\n",
    "from app.broken import current_person\nr = APIRouter(dependencies=[Depends(current_person)])\n"
    "@r.get('/x')\ndef x():\n    return 1\napp = FastAPI()\napp.include_router(r)\n",
    "from app.broken import *\napp = FastAPI()\n@app.get('/x')\ndef x(u=Depends(current_person)):\n    return u\n",
], ids=["depends", "dotted", "alias", "alias_in_unread", "optional_alias", "made_alias", "class_type", "made_dep",
        "base_class", "helper", "sub_dependency", "router", "star"])
def test_fastapi_unread_dependency_is_review(tmp_path, main):
    got = _auth001(tmp_path, _fa(main + _PLAIN), "fastapi")
    assert got == _UNREAD, got


@pytest.mark.parametrize("wiring", [
    "app = FastAPI(dependencies=[Depends(current_person)])\napp.include_router(items.router)\n",
    "app = FastAPI()\napp.include_router(items.router, dependencies=[Depends(current_person)])\n",
    "app = FastAPI()\napp.add_middleware(Auth)\napp.include_router(items.router)\n",
], ids=["app", "include", "middleware"])
def test_fastapi_wiring_in_an_unread_file_is_review(tmp_path, wiring):
    files = {"requirements.txt": "fastapi\n", "app/__init__.py": "",
             "app/items.py": "from fastapi import APIRouter\nrouter = APIRouter()\n@router.get('/x')\ndef x():\n    return 1\n",
             "app/main.py": _BAD + "from fastapi import FastAPI, Depends\nfrom app import items\n" + wiring,
             "other.py": "from fastapi import FastAPI\napp = FastAPI()\n" + _PLAIN}
    assert _auth001(tmp_path, files, "fastapi") == _UNREAD


def test_fastapi_unread_module_nobody_refers_to_changes_nothing(tmp_path):
    files = _fa("app = FastAPI()\n@app.get('/x')\ndef x():\n    return 1\n" + _PLAIN)
    assert _auth001(tmp_path, files, "fastapi") == [("/open", "certain"), ("/x", "certain")]


def _fl(app, broken=_BAD, **extra):
    return {"requirements.txt": "flask\n", "app/__init__.py": "", "app/broken.py": broken,
            "app/main.py": "from flask import Flask, Blueprint\nfrom flask.views import MethodView\n" + app,
            **{k.replace("__", "/") + ".py": v for k, v in extra.items()}}


_FPLAIN = "@other.route('/open')\ndef o():\n    return ''\n"
_FAPP = "app = Flask(__name__)\nother = app\n"


@pytest.mark.parametrize("app", [
    "from app.broken import guard\n" + _FAPP + "@app.route('/x')\n@guard\ndef x():\n    return ''\n",
    "from app.broken import make\nguard = make()\n" + _FAPP + "@app.route('/x')\n@guard.check\ndef x():\n    return ''\n",
    "from app.broken import guard\n" + _FAPP + "class V(MethodView):\n    method_decorators = [guard]\n"
    "    def get(self):\n        return ''\napp.add_url_rule('/x', view_func=V.as_view('v'))\n",
    "from app.broken import Base\n" + _FAPP + "class V(Base):\n    def get(self):\n        return ''\n"
    "app.add_url_rule('/x', view_func=V.as_view('v'))\n",
    "from app.broken import view\n" + _FAPP + "app.add_url_rule('/x', view_func=view)\n",
], ids=["decorator", "made_decorator", "method_decorators", "base_class", "view"])
def test_flask_unread_guard_is_review(tmp_path, app):
    got = _auth001(tmp_path, _fl(app + _FPLAIN), "flask")
    assert got == _UNREAD, got


_HOOKS = _BAD + "def init(app):\n    app.before_request(check)\n"


@pytest.mark.parametrize("app", [
    "from app.broken import init\n" + _FAPP + "init(app)\n@app.route('/x')\ndef x():\n    return ''\n",
    "from app.broken import check\n" + _FAPP + "app.before_request(check)\n@app.route('/x')\ndef x():\n    return ''\n",
    "from app.broken import require_login\n" + _FAPP + "@app.before_request\ndef gate():\n    require_login()\n"
    "@app.route('/x')\ndef x():\n    return ''\n",
], ids=["init_app", "registered", "hook_calls"])
def test_flask_unread_hook_is_review(tmp_path, app):
    got = _auth001(tmp_path, _fl(app, _HOOKS), "flask")
    assert got == [("/x", "REVIEW")], got


def test_flask_hook_in_an_unread_file_that_imports_the_blueprint(tmp_path):
    files = {"requirements.txt": "flask\n", "app/__init__.py": "",
             "app/views.py": "from flask import Blueprint\nbp = Blueprint('b', __name__)\n@bp.route('/x')\n"
                             "def x():\n    return ''\n",
             "app/hooks.py": _BAD + "from app.views import bp\n@bp.before_request\ndef gate():\n    pass\n",
             "other.py": "from flask import Flask\nother = Flask(__name__)\n" + _FPLAIN}
    assert _auth001(tmp_path, files, "flask") == _UNREAD


def _dj(urls, views, settings="INSTALLED_APPS = []\n", broken=_BAD, **extra):
    return {"requirements.txt": "django\ndjangorestframework\n", "app/__init__.py": "", "app/broken.py": broken,
            "app/settings.py": settings, "app/views.py": views,
            "app/urls.py": "from django.urls import path\nfrom app import views\nurlpatterns = [\n" + urls
                           + "    path('open', views.o),\n]\n",
            **{k.replace("__", "/") + ".py": v for k, v in extra.items()}}


_O = "def o(request):\n    return None\n"
_DJ_UNREAD = [("open", "certain"), ("x", "REVIEW")]


@pytest.mark.parametrize("views,url", [
    ("from app.broken import guard\n@guard\ndef x(request):\n    return None\n", "views.x"),
    ("from django.views import View\nfrom app.broken import Guard\nclass X(Guard, View):\n    pass\n",
     "views.X.as_view()"),
    ("from app.broken import BaseAPIView\nclass X(BaseAPIView):\n    pass\n", "views.X.as_view()"),
    ("from rest_framework.views import APIView\nfrom app.broken import Perm\nclass X(APIView):\n"
     "    permission_classes = [Perm]\n", "views.X.as_view()"),
    ("from rest_framework.views import APIView\nfrom rest_framework.permissions import BasePermission\n"
     "from app.broken import Base\nclass Perm(Base):\n    pass\nclass X(APIView):\n    permission_classes = [Perm]\n",
     "views.X.as_view()"),
    ("from rest_framework.views import APIView\nfrom app.broken import PERMS\nclass X(APIView):\n"
     "    permission_classes = PERMS\n", "views.X.as_view()"),
    ("from app.broken import x\n", "views.x"),
], ids=["decorator", "mixin", "base_view", "permission", "permission_base", "permission_list", "view"])
def test_django_unread_guard_is_review(tmp_path, views, url):
    got = _auth001(tmp_path, _dj(f"    path('x', {url}),\n", views + _O), "django")
    assert got == _DJ_UNREAD, got


_API = "from rest_framework.views import APIView\nclass O(APIView):\n    def get(self, request):\n        return None\n"


@pytest.mark.parametrize("settings,views,url,expected", [
    ("REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}\n",
     _API + _O, "views.O.as_view()", [("open", "certain"), ("x", "REVIEW")]),
    ("MIDDLEWARE = ['django.contrib.auth.middleware.LoginRequiredMiddleware']\n", _O, "views.o",
     [("open", "REVIEW"), ("x", "REVIEW")]),
    ("MIDDLEWARE = ['app.web.TokenAuthMiddleware']\n", _O, "views.o", [("open", "REVIEW"), ("x", "REVIEW")]),
    ("MIDDLEWARE = ['django.contrib.auth.middleware.AuthenticationMiddleware']\n", _O, "views.o",
     [("open", "certain"), ("x", "certain")]),
], ids=["drf_default", "login_required", "project_middleware", "django_authentication_only"])
def test_django_unread_settings_guard(tmp_path, settings, views, url, expected):
    files = _dj(f"    path('x', {url}),\n", views, _BAD + settings)
    assert _auth001(tmp_path, files, "django") == expected


def _own(extra, params="", decorator=""):
    return _fa("from app.db import get_db\nfrom app.models import Item\napp = FastAPI()\n" + _GUARD + extra
               + "@app.get('/items/{id}')\n" + decorator
               + f"def h(id: int, session=Depends(get_db), me=Depends(current_person){params}):\n    item = session.get(Item, id)\n"
                 "    BODY\n    return item\n", app__db="def get_db():\n    yield make()\n",
               app__models="class Item:\n    pass\n")


@pytest.mark.parametrize("imports,params,body", [
    ("from app.broken import check_owner\n", "", "check_owner(item)"),
    ("from app.broken import verify_access\n", "", "verify_access(id)"),
    ("from app import broken\n", "", "broken.ensure_owner(item)"),
    ("from app.broken import require_owner\n", ", u=Depends(require_owner)", "pass"),
], ids=["object", "id", "dotted", "dependency"])
def test_ownership_check_in_an_unread_file_is_review(tmp_path, imports, params, body):
    files = _own(imports, params)
    files["app/main.py"] = files["app/main.py"].replace("BODY", body)
    got = _authz(tmp_path, files)
    assert len(got) == 1 and got[0][1] == "REVIEW", got


@pytest.mark.parametrize("imports,params,body", [
    ("from app.broken import serialize\n", "", "serialize(item)"),
    ("from app.broken import login_dep\n", ", u=Depends(login_dep)", "pass"),
], ids=["not_a_check", "login_only"])
def test_unread_code_that_is_no_check_keeps_the_load_certain(tmp_path, imports, params, body):
    files = _own(imports, params)
    files["app/main.py"] = files["app/main.py"].replace("BODY", body)
    got = _authz(tmp_path, files)
    assert len(got) == 1 and got[0][1] is None, got


@pytest.mark.parametrize("app", [
    "def dep(t=None):\n    from app.broken import verify_token\n    return verify_token(t)\n",
    "from app.broken import verify_token\ndef dep(t=None):\n    return verify_token(t)\n",
], ids=["lazy_import", "module_import"])
def test_verifier_in_an_unread_file_does_not_protect(tmp_path, app):
    main = app + "app = FastAPI()\n@app.get('/x')\ndef x(u=Depends(dep)):\n    return u\n" + _PLAIN
    assert _auth001(tmp_path, _fa(main), "fastapi") == _UNREAD


# -- T2: what makes a project Django ---------------------------------------------------

_CLI = "from app import app\nif __name__ == '__main__':\n    app.cli()\n"
_FLASK = {"requirements.txt": "flask\n", "manage.py": _CLI,
          "app/__init__.py": "from flask import Flask\napp = Flask(__name__)\napp.config.from_object('settings')\n",
          "settings/__init__.py": "DEBUG = True\nSECRET_KEY = 'not-a-real-secret-0123456789'\n"}


def test_flask_with_a_cli_manage_py_is_not_django(tmp_path):
    make_tree(tmp_path, _FLASK)
    assert detect_frameworks(tmp_path) == ["flask"]


@pytest.mark.parametrize("extra", [
    {"manage.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 's')\n"},
    {"manage.py": "# Django entry point\nfrom boot import main\n"},
    {"site/models.py": "from django.db import models\n"},
    {"site/views.py": "def f():\n    import django\n"},
    {"site/api.py": "from rest_framework.views import APIView\n"},
    {"site/x.py": "import os, django.conf\n"},
    {"site/bom.py": "\ufeffimport django\n"},
    {"site/one.py": "try: import django\nexcept ImportError: pass\n"},
], ids=["settings_module", "mentions", "from_django", "indented", "rest_framework", "import_list", "bom", "one_line"])
def test_manage_py_with_django_evidence_is_django(tmp_path, extra):
    make_tree(tmp_path, {**_FLASK, **extra})
    assert detect_frameworks(tmp_path) == ["django", "flask"]


@pytest.mark.parametrize("text", ["import django_environ_like\n", "# from django import x\n", "x = 'import django'\n",
                                  "from mydjango import x\n"])
def test_no_django_import_is_no_evidence(tmp_path, text):
    make_tree(tmp_path, {**_FLASK, "helper.py": text})
    assert detect_frameworks(tmp_path) == ["flask"]


def test_manage_py_that_cannot_be_read_is_django(tmp_path):
    make_tree(tmp_path, {k: v for k, v in _FLASK.items() if k != "manage.py"})
    (tmp_path / "manage.py").mkdir()  # reading it fails
    assert "django" in detect_frameworks(tmp_path)


def test_django_manifest_alone_still_counts(tmp_path):
    make_tree(tmp_path, {**_FLASK, "requirements.txt": "flask\ndjango\n"})
    assert detect_frameworks(tmp_path) == ["django", "flask"]


def test_nested_manage_py_without_a_manifest_is_django(tmp_path):
    make_tree(tmp_path, {"site/manage.py": "import django\n", "site/proj/settings.py": "from django.urls import path\n"})
    assert "django" in detect_frameworks(tmp_path)


def test_lambda_beside_a_django_manage_py(tmp_path):
    make_tree(tmp_path, {"manage.py": "x = 1\n", "a/h.py": "def lambda_handler(event, context):\n    return {}\n",
                         "z/models.py": "from django.db import models\n"})
    assert {"aws_lambda", "django"} <= set(detect_frameworks(tmp_path))


def test_flask_cli_project_gets_no_django_settings_finding(tmp_path):
    results = run_results(tmp_path, _FLASK, ["flask"])
    assert [r.framework for r in results] == ["flask"]


@pytest.mark.parametrize("middleware,extra", [
    ("app.broken.Gate", {}),
    ("app.web.Gate", {"app__web": "from app.broken import Base\nclass Gate(Base):\n    pass\n"}),
], ids=["unread_module", "unread_base"])
def test_django_middleware_from_an_unread_file_is_review(tmp_path, middleware, extra):
    files = _dj("    path('x', views.o),\n", _O, f"MIDDLEWARE = ['{middleware}']\n", **extra)
    assert _auth001(tmp_path, files, "django") == [("open", "REVIEW"), ("x", "REVIEW")]


@pytest.mark.parametrize("wiring", [
    "from app.broken import Gate\napp = FastAPI()\napp.add_middleware(Gate)\n",
    "from app.broken import require_user\napp = FastAPI()\n@app.middleware('http')\nasync def gate(request, call_next):\n"
    "    require_user(request)\n    return await call_next(request)\n",
], ids=["class", "called"])
def test_fastapi_middleware_from_an_unread_file_is_review(tmp_path, wiring):
    main = wiring + "@app.get('/x')\ndef x():\n    return 1\n"
    assert _auth001(tmp_path, _fa(main), "fastapi") == [("/x", "REVIEW")]
