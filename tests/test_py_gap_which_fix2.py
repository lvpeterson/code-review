"""Which file an import loads (second round). The module path of an import is never read from a package's bindings;
a project folder named like a standard module is searched; only a file that may have the imported name stands for a
library's name; a relative import counts folders; a bare name matched by its ending alone is never certain."""
import json

import pytest

from core.report import write_json
from pytaint import run_results
from test_py_gap_resolution import (_DEP_OPEN, _DSTRICT, _FAST, _FLASK, _OPEN, _STRICT, _WRAP, _dep, _django,
                                    _fast_app, _flask_app)

_S = _WRAP + _STRICT
_F = _FAST + _dep()


def _pkg(pkg, name, body):
    """A package that re-exports `name` from its own file of that name."""
    return {f"{pkg}/__init__.py": f"from .{name} import {name}\n", f"{pkg}/{name}.py": body}


# -- objects: a lookup with no owner check, behind a package that re-exports it ----------------------
_MODEL = ("from flask_sqlalchemy import SQLAlchemy\ndb = SQLAlchemy()\nclass Doc(db.Model):\n"
          "    id = db.Column(db.Integer, primary_key=True)\n    owner_id = db.Column(db.Integer)\n")
_HELPER = "from m import Doc\ndef get_doc(i):\n    return Doc.query.get(i)\n"
_OWN = ("from flask_login import login_required, current_user\nfrom m import Doc\nfrom h.get_doc import get_doc\n"
        "@app.route('/p/<int:i>')\n@login_required\ndef p(i):\n    return str(get_doc(i))\n")
_DMODEL = ("from django.db import models\nclass Doc(models.Model):\n"
           "    owner = models.ForeignKey('auth.User', models.CASCADE)\n")
_FMODEL = ("from sqlalchemy import Column, Integer, create_engine\nfrom sqlalchemy.orm import declarative_base, Session\n"
           "Base = declarative_base()\nengine = create_engine('sqlite://')\nclass Doc(Base):\n    __tablename__ = 'd'\n"
           "    id = Column(Integer, primary_key=True)\n    owner_id = Column(Integer)\n")


def _sink(body, imports, imp="from svc.run_query import run_query", call="run_query"):
    return {**_pkg("svc", "run_query", imports + f"def run_query(q):\n{body}"),
            "app.py": f"{_FLASK}from flask import request\n{imp}\n@app.route('/p')\n"
                      f"def p(): return str({call}(request.args['a']))\n"}


_SQL = "    c = sqlite3.connect('x')\n    return c.execute('select * from t where a=' + q).fetchall()\n"
_RQ = ("flask", _sink(_SQL, "import sqlite3\n"))

FINDINGS = {
    "idor_flask": ("flask", {"m.py": _MODEL, **_pkg("h", "get_doc", _HELPER), "app.py": _FLASK + _OWN}),
    "idor_django": ("django", {
        "manage.py": "", "blog/__init__.py": "", "blog/models.py": _DMODEL,
        **_pkg("blog/sel", "get_doc", "from blog.models import Doc\ndef get_doc(i):\n    return Doc.objects.get(pk=i)\n"),
        "urls.py": "from django.urls import path\nfrom blog import views\nurlpatterns = [path('p/<int:i>', views.d)]\n",
        "blog/views.py": "from django.http import HttpResponse\nfrom django.contrib.auth.decorators import login_required\n"
                         "from blog.sel.get_doc import get_doc\n@login_required\ndef d(request, i):\n"
                         "    return HttpResponse(str(get_doc(i).owner_id))\n"}),
    "idor_fastapi": ("fastapi", {
        "app/__init__.py": "", "app/models.py": _FMODEL,
        **_pkg("app/crud", "get_doc", "from app.models import Doc\ndef get_doc(db, i):\n    return db.get(Doc, i)\n"),
        "app/deps.py": _F,
        "app/main.py": "from fastapi import FastAPI, Depends\nfrom sqlalchemy.orm import Session\n"
                       "from app.deps import guard\nfrom app.models import engine\nfrom app.crud.get_doc import get_doc\n"
                       "app = FastAPI()\ndef db():\n    with Session(engine) as s:\n        yield s\n"
                       "@app.get('/p/{i}', dependencies=[Depends(guard)])\n"
                       "def p(i: int, s: Session = Depends(db)):\n    return get_doc(s, i)\n"}),
    "sql": _RQ,
    "command": ("flask", _sink("    return os.system('ping ' + q)\n", "import os\n")),
    "ssrf": ("flask", _sink("    return requests.get(q).text\n", "import requests\n")),
    "ssti": ("flask", _sink("    return render_template_string(q)\n", "from flask import render_template_string\n")),
    "path": ("flask", _sink("    return open('/srv/' + q).read()\n", "")),
    "redirect": ("flask", _sink("    return redirect(q)\n", "from flask import redirect\n")),
    "sql_sibling_relative": ("flask", {
        **_pkg("svc", "run_query", f"import sqlite3\ndef run_query(q):\n{_SQL}"),
        "svc/api.py": f"{_FLASK}from flask import request\nfrom .run_query import run_query\n@app.route('/p')\n"
                      "def p(): return str(run_query(request.args['a']))\n"}),
    "sql_import_as": ("flask", _sink(_SQL, "import sqlite3\n", "import svc.run_query as rq", "rq.run_query")),
    "sql_import_dotted": ("flask", _sink(_SQL, "import sqlite3\n", "import svc.run_query", "svc.run_query.run_query")),
    "lambda_sql": ("lambda", {
        "template.yaml": "Resources:\n  F:\n    Type: AWS::Serverless::Function\n    Properties:\n      CodeUri: fn/\n"
                         "      Handler: app.handler\n      Runtime: python3.12\n",
        **{f"fn/{k}": v for k, v in _pkg("svc", "run_query", f"import sqlite3\ndef run_query(q):\n{_SQL}").items()},
        "fn/app.py": "from svc.run_query import run_query\ndef handler(event, context):\n"
                     "    return run_query(event['queryStringParameters']['a'])\n"}),
    # a fixture-like project: the package re-exports the check, the lookup and the sink from files of their names
    "project": ("flask", {
        "shop/__init__.py": "", "shop/models.py": _MODEL,
        **_pkg("shop/auth", "login_needed", _S.replace("def guard", "def login_needed")),
        **_pkg("shop/data", "find_orders", f"import sqlite3\ndef find_orders(q):\n{_SQL}"),
        **_pkg("shop/store", "get_doc", _HELPER.replace("from m ", "from shop.models ")),
        "shop/app.py": _FLASK + "from flask import request\nfrom shop.auth.login_needed import login_needed\n"
                       "from shop.data.find_orders import find_orders\nfrom shop.store.get_doc import get_doc\n"
                       "@app.route('/orders')\n@login_needed\ndef orders(): return str(find_orders(request.args['q']))\n"
                       "@app.route('/docs/<int:i>')\n@login_needed\ndef doc(i): return str(get_doc(i))\n"}),
}


# -- guards: the same layout ------------------------------------------------------------------------
_LOGIN_HOOK = ("from flask import Blueprint, abort\nfrom flask_login import current_user\nbp = Blueprint('b', __name__)\n"
               "@bp.before_request\ndef need():\n    if not current_user.is_authenticated:\n        abort(401)\n")
_MAIN = "from flask import Flask\nfrom %s import bp\nimport %s\napp = Flask(__name__)\napp.register_blueprint(bp)\n"
_DVIEW = ("from django.http import HttpResponse\nfrom django.contrib.auth.decorators import login_required\n"
          "@login_required\ndef home(request):\n    return HttpResponse('x')\n")
_ROUTER = "from fastapi import APIRouter\nrouter = APIRouter(prefix='/u')\n@router.get('/p')\ndef p(): return 1\n"

PROTECTED = {  # (framework, files, route)
    "flask": ("flask", {**_pkg("sec", "guard", _S), "app.py": _flask_app("from sec.guard import guard")}, "p"),
    "fastapi": ("fastapi", {**_pkg("sec", "guard", _F), "app.py": _fast_app("from sec.guard import guard")}, "p"),
    "django": ("django", {**_pkg("sec", "guard", _DSTRICT), **_django(
        view="from django.http import HttpResponse\nfrom sec.guard import guard\n@guard\n"
             "def d(request): return HttpResponse('x')\n")}, "p"),
    "include_router": ("fastapi", {
        **_pkg("pkg", "router", _ROUTER), "g.py": _F,
        "main.py": "from fastapi import FastAPI, Depends\nfrom g import guard\nfrom pkg.router import router\n"
                   "app = FastAPI()\napp.include_router(router, prefix='/z', dependencies=[Depends(guard)])\n"}, "z/u/p"),
    "django_view_module": ("django", {
        "manage.py": "", "blog/__init__.py": "", **_pkg("blog/views", "home", _DVIEW),
        "urls.py": "from django.urls import path\nfrom blog.views.home import home\nurlpatterns = [path('p', home)]\n"}, "p"),
    "flask_blueprint_hook": ("flask", {
        **_pkg("pk", "bp", _LOGIN_HOOK), "pk/views.py": "from pk.bp import bp\n@bp.route('/p')\ndef p(): return 'x'\n",
        "app.py": _MAIN % ("pk.bp", "pk.views")}, "p"),
}

# the package's own name for the module is not what `from package.module import name` loads
OPEN = {
    "package_alias_of_strict": ("flask", {
        "sec/__init__.py": "from . import strict as auth\n", "sec/strict.py": _S, "sec/auth.py": _OPEN,
        "app.py": _flask_app("from sec.auth import guard")}),
    "package_object_of_that_name": ("flask", {
        "sec/__init__.py": "from .impl import auth\n",
        "sec/impl.py": _WRAP + "class auth:\n" + "".join(f"    {x}\n" for x in ("@staticmethod\n" + _STRICT).splitlines()),
        "sec/auth.py": _OPEN, "app.py": _flask_app("from sec.auth import guard")}),
}

# -- C2: a project folder named like a standard module ---------------------------------------------
_LO = "def login_required(f):\n    return f\n"
_BPL = ("from flask import Blueprint\nbp = Blueprint('b', __name__)\nfrom %s.g import login_required\n@bp.route('/p')\n"
        "@login_required\ndef p(): return 'x'\n")
_M1 = "from flask import Flask\nfrom routes.x import bp\napp = Flask(__name__)\napp.register_blueprint(bp)\n"
STDLIB = {f"flask_{n}": ("flask", {f"b/{n}/g.py": _LO, "b/routes/x.py": _BPL % n, "b/main.py": _M1})
          for n in ("profile", "platform", "calendar", "code", "resource", "site", "token", "secrets", "types")}
STDLIB["fastapi_types"] = ("fastapi", {
    "b/types/deps.py": "def get_current_user():\n    return None\n",
    "b/api/x.py": _fast_app("from types.deps import get_current_user", "dependencies=[Depends(get_current_user)]")})
STDLIB["django_profile"] = ("django", {"b/profile/g.py": _LO, **_django(
    "b/", "from django.http import HttpResponse\nfrom profile.g import login_required\n@login_required\n"
          "def d(request): return HttpResponse('x')\n")})

# -- I1: project files that share a library's name and do not have what is imported ------------------
_JWT = "import jwt\ndef make(d): return jwt.encode(d, 'k')\n"
_FLM = "from flask_login import LoginManager\nlogin_manager = LoginManager()\n"
_LR = "from flask_login import login_required\n"


def _service(k, marked):
    base = f"services/{k}/"
    return {**({base + "pyproject.toml": ""} if marked else {base + "requirements.txt": ""}),
            base + "app/__init__.py": "", base + "app/core/__init__.py": "", base + "app/core/jwt.py": _JWT,
            base + "app/deps.py": _F, base + "app/main.py": _fast_app("from app.deps import guard").replace("/p", f"/{k}")}


def _drf(imp, extra, cls="[IsAuthenticated]"):
    return {"manage.py": "", "urls.py": "from django.urls import path\nfrom blog import views\n"
            "urlpatterns = [path('p', views.V.as_view())]\n", "blog/__init__.py": "",
            "blog/views.py": f"from rest_framework.views import APIView\nfrom rest_framework.response import Response\n"
                             f"{imp}\nclass V(APIView):\n    permission_classes = {cls}\n"
                             "    def get(self, request): return Response({})\n", **extra}


LIBRARY_NAMED = {
    "jwt_twice": ("fastapi", {
        "app/__init__.py": "", "app/tokens/__init__.py": "", "app/tokens/jwt.py": _JWT, "app/utils/__init__.py": "",
        "app/utils/jwt.py": "Y = 1\n", "app/deps.py": _F, "app/main.py": _fast_app("from app.deps import guard")}, ["p"]),
    "jwt_core_and_schemas": ("fastapi", {
        "app/__init__.py": "", "app/core/__init__.py": "", "app/core/jwt.py": _JWT, "app/schemas/__init__.py": "",
        "app/schemas/jwt.py": "class T: pass\n", "app/deps.py": _F,
        "app/main.py": _fast_app("from app.deps import guard")}, ["p"]),
    "three_marked_services": ("fastapi", {**_service("a", True), **_service("b", True), **_service("c", True)},
                              ["a", "b", "c"]),
    "three_services": ("fastapi", {**_service("a", False), **_service("b", False), **_service("c", False)},
                       ["a", "b", "c"]),
    "flask_login_twice": ("flask", {
        "a/ext/flask_login.py": _FLM, "b/ext/flask_login.py": _FLM,
        "b/app.py": _flask_app(_LR, "@login_required")}, ["p"]),
    "rest_framework_twice": ("django", _drf("from rest_framework import permissions", {
        "core/rest_framework.py": "X = 1\n", "conf/rest_framework.py": "Y = 1\n"}, "[permissions.IsAuthenticated]"), ["p"]),
    "rest_framework_permissions_twice": ("django", _drf("from rest_framework.permissions import IsAuthenticated", {
        "core/rest_framework/permissions.py": "X = 1\n", "common/rest_framework/permissions.py": "Y = 1\n"}), ["p"]),
}

# -- C4: a relative import that climbs above the marked folder, or out of the scan --------------------
_VL = "@login_required"
CLIMBS = {
    "above_pyproject": ("flask", {
        "svc/__init__.py": "", "svc/api/__init__.py": "", "svc/api/pyproject.toml": "", "svc/api/routes/__init__.py": "",
        "svc/api/routes/x.py": _flask_app("from ...common.g import login_required", _VL),
        "svc/common/__init__.py": "", "svc/common/g.py": _LO}),
    "above_setup_py": ("flask", {
        "svc/__init__.py": "", "svc/api/__init__.py": "", "svc/api/setup.py": "",
        "svc/api/x.py": _flask_app("from ..common import login_required", _VL), "svc/common/__init__.py": _LO}),
    "out_of_the_scan": ("flask", {
        "__init__.py": "", "x.py": _flask_app("from ..common.g import login_required", _VL)}),
    "out_of_the_scan_module": ("flask", {
        "__init__.py": "", "x.py": _flask_app("from .. import auth", "@auth.login_required")}),
    "above_marker_no_file": ("flask", {
        "svc/api/pyproject.toml": "", "svc/api/x.py": _flask_app("from ...common.g import login_required", _VL)}),
}

# -- M1: a bare name matched by its ending alone ----------------------------------------------------
_M1APP = {"app/__init__.py": "", "app/ext/__init__.py": "",
          "app/main.py": _flask_app(_LR, _VL)}
BY_ENDING_REVIEW = {
    "own_open_check": ("flask", {**_M1APP, "app/ext/flask_login.py": _LO}),
}
BY_ENDING_PROTECTED = {
    "setup_only": ("flask", {**_M1APP, "app/ext/flask_login.py": _FLM}),
    "re_export": ("flask", {**_M1APP, "app/ext/flask_login.py":
                            _FLM + "from flask_login import login_required, current_user\n"}),
}


def _signature(tmp_path, framework, files):
    """(routes with their auth state, findings as (rule, "REVIEW" or "certain", route or file))."""
    results = run_results(tmp_path, files, [framework])
    routes = sorted((r.path, r.meta.get("auth_state")) for x in results for r in x.routes)
    found = {(f.check_id, "REVIEW" if f.confidence == "REVIEW" else "certain",
              f.route.path if f.route else str(f.file).replace("\\", "/").split(tmp_path.name + "/")[-1])
             for x in results for f in x.findings}
    return routes, sorted(found)


def _xss(route="/p"):
    return ("PY-XSS-003", "certain", route)


def _direct(rule, review_config=False):
    return ([("/p", "unprotected")],
            sorted([("AUTH-001", "certain", "/p"), ("AUTH-006", "REVIEW" if review_config else "certain", "app.py"),
                    (rule, "certain", "/p"), _xss()]))


# What the code before the gap work reports for the same files.
_EXPECTED = {
    "idor_flask": ([("/p/<int:i>", "protected")],
                   [("AUTH-006", "REVIEW", "app.py"), ("PY-AUTHZ-001", "certain", "/p/<int:i>")]),
    "idor_django": ([("p/<int:i>", "protected")], [("PY-AUTHZ-001", "certain", "p/<int:i>")]),
    "idor_fastapi": ([("/p/{i}", "protected")],
                     [("PY-AUTHZ-001", "certain", "/p/{i}"), ("PY-INV-001", "REVIEW", "app/main.py")]),
    "sql": _direct("SQLI-001"),
    "command": _direct("CMD-001"),
    "ssrf": ([("/p", "unprotected")],
             sorted([("AUTH-001", "certain", "/p"), ("AUTH-006", "REVIEW", "app.py"), ("PY-CONSUME-001", "certain", "/p"),
                     ("PY-RES-001", "certain", "svc/run_query.py"), ("SSRF-001", "certain", "/p")])),
    "ssti": _direct("PY-SSTI-001", review_config=True),
    "path": _direct("PATH-001"),
    "redirect": _direct("REDIRECT-001", review_config=True),
    "sql_sibling_relative": ([("/p", "unprotected")],
                             [("AUTH-001", "certain", "/p"), ("AUTH-006", "certain", "svc/api.py"),
                              _xss(), ("SQLI-001", "certain", "/p")]),
    "sql_import_as": _direct("SQLI-001"),
    "sql_import_dotted": _direct("SQLI-001"),
    "lambda_sql": ([], [("LMB-004", "certain", "fn/svc/run_query.py"), ("PY-AUTHZ-001", "REVIEW", "fn/svc/run_query.py"),
                        ("PY-XSS-003", "REVIEW", "fn/svc/run_query.py")]),
    "project": ([("/docs/<int:i>", "protected"), ("/orders", "protected")],
                [("AUTH-006", "REVIEW", "shop/app.py"), ("PY-AUTHZ-001", "certain", "/docs/<int:i>"),
                 _xss("/orders"), ("SQLI-001", "certain", "/orders")]),
}


@pytest.mark.parametrize("case", sorted(FINDINGS))
def test_c1_the_module_path_is_not_read_from_the_package(tmp_path, case):
    assert _signature(tmp_path, *FINDINGS[case]) == _EXPECTED[case]


@pytest.mark.parametrize("case", sorted(PROTECTED))
def test_c1_a_guard_behind_the_same_name_still_protects(tmp_path, case):
    framework, files, route = PROTECTED[case]
    routes, found = _signature(tmp_path, framework, files)
    assert [state for path, state in routes if path.strip("/") == route] == ["protected"], routes
    assert not [f for f in found if f[0] == "AUTH-001"], found


@pytest.mark.parametrize("case", sorted(OPEN))
def test_c1_the_open_submodule_is_what_runs(tmp_path, case):
    routes, found = _signature(tmp_path, *OPEN[case])
    assert routes == [("/p", "unprotected")] and ("AUTH-001", "certain", "/p") in found, (routes, found)


def _not_protected(tmp_path, framework, files):
    routes, found = _signature(tmp_path, framework, files)
    assert routes and all(state != "protected" for _path, state in routes), routes
    assert [f for f in found if f[0] == "AUTH-001"], found


@pytest.mark.parametrize("case", sorted(STDLIB))
def test_c2_a_folder_named_like_a_standard_module_is_searched(tmp_path, case):
    _not_protected(tmp_path, *STDLIB[case])


@pytest.mark.parametrize("case", sorted(LIBRARY_NAMED))
def test_i1_a_file_without_the_name_is_not_the_import(tmp_path, case):
    framework, files, paths = LIBRARY_NAMED[case]
    routes, found = _signature(tmp_path, framework, files)
    assert [(p.strip("/"), s) for p, s in routes] == [(p, "protected") for p in paths], routes
    assert not [f for f in found if f[0] == "AUTH-001"], found


_HAS_IT = {
    "only_the_second_file_has_the_check": {"a/common/g.py": "X = 1\n", "b/common/g.py": _LO},
    "a_file_that_did_not_parse": {"a/common/g.py": _S.replace("def guard", "def login_required"),
                                  "b/common/g.py": "def login_required(f:\n"},
    "a_file_with_an_unread_star": {"a/common/g.py": _S.replace("def guard", "def login_required"),
                                   "b/common/g.py": "from somewhere_else import *\n"},
    "a_file_with_getattr": {"a/common/g.py": _S.replace("def guard", "def login_required"),
                            "b/common/g.py": "def __getattr__(name):\n    return lambda f: f\n"},
}


@pytest.mark.parametrize("case", sorted(_HAS_IT))
def test_i1_a_file_that_may_have_the_name_still_counts(tmp_path, case):
    files = {**_HAS_IT[case], "services/app.py": _flask_app("from common.g import login_required", "@login_required")}
    _not_protected(tmp_path, "flask", files)


@pytest.mark.parametrize("case", sorted(CLIMBS))
def test_c4_a_relative_import_counts_folders(tmp_path, case):
    _not_protected(tmp_path, *CLIMBS[case])


def test_c4_a_folder_above_the_marker_is_read_by_folder(tmp_path):
    files = dict(CLIMBS["above_pyproject"][1], **{"svc/common/g.py": _S.replace("def guard", "def login_required")})
    routes, found = _signature(tmp_path, "flask", files)
    assert routes == [("/p", "protected")] and not [f for f in found if f[0] == "AUTH-001"], (routes, found)


@pytest.mark.parametrize("case", sorted(BY_ENDING_REVIEW))
def test_m1_a_bare_name_matched_by_its_ending_is_review(tmp_path, case):
    routes, found = _signature(tmp_path, *BY_ENDING_REVIEW[case])
    assert routes == [("/p", "unknown")] and ("AUTH-001", "REVIEW", "/p") in found, (routes, found)


@pytest.mark.parametrize("case", sorted(BY_ENDING_PROTECTED))
def test_m1_a_file_that_only_sets_up_the_library_changes_nothing(tmp_path, case):
    routes, found = _signature(tmp_path, *BY_ENDING_PROTECTED[case])
    assert routes == [("/p", "protected")] and not [f for f in found if f[0] == "AUTH-001"], (routes, found)


@pytest.mark.parametrize("name, files", [
    ("django", {"shop/__init__.py": "", "manage.py": "",
                "shop/urls.py": "from django.contrib.auth.decorators import login_required\n"
                                "from django.urls import path\nfrom shop import views\n"
                                "urlpatterns = [path('p', login_required(views.p))]\n",
                "shop/views.py": "from django.http import HttpResponse\n\n\ndef p(request):\n"
                                 "    return HttpResponse('x')\n"}),
    ("flask", {"app.py": "from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n\n\n"
                         "@app.route('/p')\n@login_required\ndef p():\n    return 'x'\n"}),
    ("fastapi", {"app.py": "from fastapi import Depends, FastAPI\nfrom guards import check\napp = FastAPI()\n\n\n"
                           "@app.get('/p')\ndef p(user=Depends(check)):\n    return 'x'\n"}),
])
def test_what_an_import_names_can_be_written_to_the_json_report(tmp_path, name, files):
    results = run_results(tmp_path, files, [name])
    assert [r for r in results if r.routes]
    write_json(results, tmp_path / "out.json")
    assert json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
