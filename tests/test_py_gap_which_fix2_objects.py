"""An app, router or blueprint with more than one definition or file: what it adds is not known -- never
"protected", and never certainly open where one of them adds a check. Dependency overrides whose keys are not all
read, and a guard list assigned from outside its class, are for review."""
import pytest

from test_py_gap_resolution import (_DSTRICT, _FAST, _FLASK, _STRICT, _WRAP, _dep, _django, _fast_app, _state)

_F = _FAST + _dep()
_S = _WRAP + _STRICT
_R = "from fastapi import APIRouter, Depends\n"
_P = "@app.get('/p')\ndef p(): return 1\n"
_RP = "@r.get('/p')\ndef p(): return 1\napp = FastAPI()\napp.include_router(r)\n"
_HEAD = _FAST + "import os\nfrom g import guard\n"
_DEV = "if os.environ.get('DEV'):\n"
_PLAIN = "    app = FastAPI()\n"
_WITH = "    app = FastAPI(dependencies=[Depends(guard)])\n"


def _app(first, second, tail=_P):
    return {"g.py": _F, "app.py": _HEAD + _DEV + first + "else:\n" + second + tail}


_RPLAIN = "from fastapi import APIRouter\nr = APIRouter()\n"
_RWITH = _FAST + _R + "from g import guard\nr = APIRouter(dependencies=[Depends(guard)])\n"
_SWITCH = "import os\n" + _DEV + "    from r2 import r\nelse:\n    from r1 import r\n"
_HOOK = ("from flask import Blueprint, abort\nfrom flask_login import current_user\nbp = Blueprint('b', __name__)\n"
         "@bp.before_request\ndef need():\n    if not current_user.is_authenticated:\n        abort(401)\n")
_NOHOOK = "from flask import Blueprint\nbp = Blueprint('b', __name__)\n"
_ROUTE = "@bp.route('/p')\ndef p(): return 'x'\napp = Flask(__name__)\napp.register_blueprint(bp)\n"
_BPS = "from flask import Flask\nimport os\n" + _DEV + "    from b2 import bp\nelse:\n    from b1 import bp\n"
_NEED = ("def need():\n    if not current_user.is_authenticated:\n        abort(401)\n")
_APPS = {"a1.py": _FLASK + "@app.before_request\n" + _NEED, "a2.py": "from flask import Flask\napp = Flask(__name__)\n"}
_USE = "import os\n" + _DEV + "    from a2 import app\nelse:\n    from a1 import app\n"

OBJECTS = {
    "fastapi_app_plain_first": ("fastapi", _app(_PLAIN, _WITH)),
    "fastapi_app_deps_first": ("fastapi", _app(_WITH, _PLAIN)),
    "fastapi_app_in_a_factory": ("fastapi", {"g.py": _F, "app.py": _HEAD + "def create():\n    if os.environ.get('DEV'):\n"
                                 "        app = FastAPI()\n    else:\n        app = FastAPI(dependencies=[Depends(guard)])\n"
                                 "    @app.get('/p')\n    def p(): return 1\n    return app\n"}),
    "fastapi_router_twice": ("fastapi", {"g.py": _F, "app.py": _HEAD + _R + _DEV + "    r = APIRouter()\nelse:\n"
                             "    r = APIRouter(dependencies=[Depends(guard)])\n" + _RP}),
    "fastapi_router_import_switch": ("fastapi", {"g.py": _F, "r1.py": _RWITH, "r2.py": _RPLAIN,
                                                 "app.py": _FAST + _SWITCH + _RP}),
    "fastapi_router_in_two_folders": ("fastapi", {
        "b/common/g.py": _RPLAIN.replace("r =", "router ="), "common/g.py": _RWITH.replace("r =", "router =")
        .replace("from g import guard\n", _dep()),
        "b/r/x.py": _FAST + "from common.g import router\n@router.get('/p')\ndef p(): return 1\napp = FastAPI()\n"
                    "app.include_router(router)\n"}),
    "fastapi_included_app_switch": ("fastapi", {
        "g.py": _F, "a1.py": _FAST + "from g import guard\napp = FastAPI(dependencies=[Depends(guard)])\n",
        "a2.py": "from fastapi import FastAPI\napp = FastAPI()\n", "r.py": _RPLAIN + "@r.get('/p')\ndef p(): return 1\n",
        "main.py": "from r import r\n" + _USE + "app.include_router(r)\n"}),
    "flask_blueprint_twice": ("flask", {"app.py": "from flask import Flask, Blueprint, abort\nimport os\n"
        "from flask_login import current_user\n" + _DEV + "    bp = Blueprint('a', __name__)\nelse:\n"
        "    bp = Blueprint('b', __name__)\n    @bp.before_request\n    def need():\n"
        "        if not current_user.is_authenticated:\n            abort(401)\n" + _ROUTE}),
    "flask_blueprint_import_switch": ("flask", {"b1.py": _HOOK, "b2.py": _NOHOOK, "app.py": _BPS + _ROUTE}),
    "flask_blueprint_switch_other_order": ("flask", {"b1.py": _NOHOOK, "b2.py": _HOOK, "app.py": _BPS + _ROUTE}),
    "flask_blueprint_in_two_folders": ("flask", {
        "common/g.py": _HOOK, "b/common/g.py": _NOHOOK, "b/r/x.py": "from flask import Flask\nfrom common.g import bp\n"
        + _ROUTE}),
    "flask_app_switch": ("flask", {**_APPS, "main.py": _USE + "@app.route('/p')\ndef p(): return 'x'\n"}),
    "flask_parent_switch": ("flask", {
        "c.py": _NOHOOK + "@bp.route('/p')\ndef p(): return 'x'\n", **_APPS,
        "main.py": "from c import bp\n" + _USE + "app.register_blueprint(bp)\n"}),
    "flask_hook_on_a_switched_app": ("flask", {
        "a1.py": _APPS["a2.py"], "a2.py": _APPS["a2.py"],
        "main.py": "from flask import abort\nfrom flask_login import current_user\n" + _USE
                   + "@app.before_request\n" + _NEED + "@app.route('/p')\ndef p(): return 'x'\n"}),
}


@pytest.mark.parametrize("case", sorted(OBJECTS))
def test_c3_an_object_with_two_meanings_is_review(tmp_path, case):
    framework, files = OBJECTS[case]
    state, found = _state(tmp_path, files, framework)
    assert state == "unknown", (state, [f.description for f in found])
    assert [f.confidence for f in found] == ["REVIEW"]


_KEPT = {
    "same_definition_twice": ("fastapi", _app(_WITH, _WITH)),
    "wrapped_by_a_middleware": ("fastapi", {"g.py": _F, "app.py": _HEAD + "app = FastAPI(dependencies="
                                "[Depends(guard)])\n" + _P + "from starlette.middleware.cors import CORSMiddleware\n"
                                "app = CORSMiddleware(app, allow_origins=['https://example.com'])\n"}),
    "asgi_wrapper": ("fastapi", {"g.py": _F, "app.py": _HEAD + "import socketio\nsio = socketio.AsyncServer()\n"
                     "app = FastAPI(dependencies=[Depends(guard)])\n" + _P + "app = socketio.ASGIApp(sio, app)\n"}),
}


@pytest.mark.parametrize("case", sorted(_KEPT))
def test_c3_one_meaning_stays_protected(tmp_path, case):
    framework, files = _KEPT[case]
    state, found = _state(tmp_path, files, framework)
    assert state == "protected" and not found, (state, [f.description for f in found])


_STILL_OPEN = {
    "neither_app_adds_anything": ("fastapi", _app("    app = FastAPI(docs_url=None)\n", _PLAIN)),
    "neither_blueprint_has_a_hook": ("flask", {"b1.py": _NOHOOK, "b2.py": _NOHOOK, "app.py": _BPS + _ROUTE}),
}


@pytest.mark.parametrize("case", sorted(_STILL_OPEN))
def test_c3_where_no_meaning_adds_a_check_the_finding_stays_certain(tmp_path, case):
    framework, files = _STILL_OPEN[case]
    state, found = _state(tmp_path, files, framework)
    assert state == "unprotected" and [f.confidence for f in found] != ["REVIEW"] and found, (state, found)


# -- C5 ----------------------------------------------------------------------------------------------

def _overrides(tail, extra=None):
    return {"g.py": _F, "app.py": _fast_app() + "import os\n" + tail, **(extra or {})}


_OV = {
    "loop": _DEV + "    for dep in (guard,):\n        app.dependency_overrides[dep] = lambda: None\n",
    "function_parameter": "def setup(dep):\n    app.dependency_overrides[dep] = lambda: None\n",
    "a_mapping_variable": "OV = {guard: lambda: None}\n" + _DEV + "    app.dependency_overrides = OV\n",
    "an_alias": _DEV + "    o = app.dependency_overrides\n    o[guard] = lambda: None\n",
    "update_with_a_variable": "OV = {guard: lambda: None}\napp.dependency_overrides.update(OV)\n",
    "a_merge": "OV = {guard: lambda: None}\napp.dependency_overrides |= OV\n",
    "a_spread": "OV = {guard: lambda: None}\napp.dependency_overrides = {**OV}\n",
}


@pytest.mark.parametrize("case", sorted(_OV))
def test_c5_overrides_that_are_not_all_read_are_review(tmp_path, case):
    state, found = _state(tmp_path, _overrides(_OV[case]), "fastapi")
    assert state == "unknown" and [f.confidence for f in found] == ["REVIEW"], (state, found)


_OV_KEPT = {
    "tests_only": ("", {"tests/test_a.py": "from app import app\nfor d in []:\n    app.dependency_overrides[d] = 1\n"}),
    "another_dependency_by_name": ("def get_db(): return 1\napp.dependency_overrides[get_db] = get_db\n", None),
    "cleared_and_copied_to_a_sub_app": ("sub = FastAPI()\nsub.dependency_overrides = app.dependency_overrides\n"
                                        "app.dependency_overrides.clear()\n", None),
}


@pytest.mark.parametrize("case", sorted(_OV_KEPT))
def test_c5_read_overrides_keep_the_guard(tmp_path, case):
    state, found = _state(tmp_path, _overrides(*_OV_KEPT[case]), "fastapi")
    assert state == "protected" and not found, (state, [f.description for f in found])


_DRF = ("import os\nfrom rest_framework.views import APIView\nfrom rest_framework.permissions import IsAuthenticated\n"
        "from rest_framework.response import Response\nclass V(APIView):\n    permission_classes = [IsAuthenticated]\n"
        "    def get(self, request): return Response({})\n")
_URLS = {"manage.py": "import django\n",
         "urls.py": "from django.urls import path\nimport views\nurlpatterns = [path('p', views.V.as_view())]\n"}
_DLISTS = {
    "same_file": {**_URLS, "views.py": _DRF + _DEV + "    V.permission_classes = []\n"},
    "through_a_module": {**_URLS, "views.py": _DRF, "apps.py": "import os\nimport views\n" + _DEV
                         + "    views.V.permission_classes = []\n"},
    "on_a_base_class": {**_URLS, "views.py": _DRF.replace("class V(APIView):", "class B(APIView):")
                        + "class V(B):\n    pass\nB.permission_classes = []\n"},
}


@pytest.mark.parametrize("case", sorted(_DLISTS))
def test_c5_a_django_list_assigned_outside_its_class_is_review(tmp_path, case):
    state, found = _state(tmp_path, _DLISTS[case], "django")
    assert state == "unknown" and [f.confidence for f in found] == ["REVIEW"], (state, found)


def test_c5_a_flask_list_assigned_through_a_module_is_review(tmp_path):
    files = {"views.py": "from flask.views import MethodView\nfrom g import guard\nclass V(MethodView):\n"
                         "    decorators = [guard]\n    def get(self): return 'x'\n", "g.py": _S,
             "app.py": _FLASK + "import os\nimport views\n" + _DEV + "    views.V.decorators = []\n"
                       "app.add_url_rule('/p', view_func=views.V.as_view('v'))\n"}
    state, found = _state(tmp_path, files, "flask")
    assert state == "unknown" and [f.confidence for f in found] == ["REVIEW"], (state, found)


# -- M1 and M2 -------------------------------------------------------------------------------------

def test_m1_a_name_the_library_list_does_not_know_is_review(tmp_path):
    files = {"libs/decorators.py": "def require_admin(f):\n    return f\n",
             "services/app.py": _FLASK + "from decorators import require_admin\n@app.route('/p')\n@require_admin\n"
                                "def p(): return 'x'\n"}
    state, found = _state(tmp_path, files, "flask")
    assert state == "unknown" and [f.confidence for f in found] == ["REVIEW"], (state, found)


def test_m2_a_local_settings_module_that_gives_the_same_value_back_changes_nothing(tmp_path):
    files = {"manage.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'proj.settings')\n",
             "proj/__init__.py": "", "proj/urls.py": "from django.urls import path\nfrom blog import views\n"
             "urlpatterns = [path('p', views.V.as_view())]\n", "blog/__init__.py": "",
             "blog/views.py": "from rest_framework.views import APIView\nfrom rest_framework.response import Response\n"
                              "class V(APIView):\n    def get(self, request): return Response({})\n",
             "proj/settings/__init__.py": "from .base import *\ntry:\n    from .local import *\n"
                                          "except ImportError:\n    pass\n",
             "proj/settings/base.py": "ROOT_URLCONF = 'proj.urls'\nREST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': "
                                      "['rest_framework.permissions.IsAuthenticated']}\n",
             "proj/settings/local.py": "from .base import *\nDEBUG = True\n"}
    state, found = _state(tmp_path, files, "django")
    assert state == "protected" and not found, (state, [f.description for f in found])
