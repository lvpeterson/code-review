"""Which definition runs: a name bound in an enclosing function, a list or method bound twice in a class body, a
check replaced after it is defined. More than one meaning is for review."""
import pytest

from test_py_gap_resolution import (_DEP_OPEN, _DSTRICT, _FAST, _FLASK, _OPEN, _STRICT, _WRAP, _dep, _django,
                                    _fast_app, _flask_app, _state)

_S = _WRAP + _STRICT
_F = _FAST + _dep()
_DEV = "if os.environ.get('DEV'):\n"


def _not_protected(tmp_path, files, framework):
    state, found = _state(tmp_path, files, framework)
    assert state != "protected" and found, (state, [f.description for f in found])


def _protected(tmp_path, files, framework):
    state, found = _state(tmp_path, files, framework)
    assert state == "protected" and not found, (state, [f.description for f in found])


# -- C3: the functions that enclose the use -----------------------------------------------------

def _factory(body, top="", name="guard"):
    return (f"from flask import Flask\nimport os\n{top}def create_app(dev=False):\n    app = Flask(__name__)\n{body}"
            f"    @app.route('/p')\n    @{name}\n    def p(): return 'x'\n    return app\n")


_C3 = {
    "def_or_import": ("flask", {"g.py": _S, "app.py": _factory(
        "    if dev:\n        def guard(f):\n            return f\n    else:\n        from g import guard\n")}),
    "def_over_import": ("flask", {"g.py": _S, "app.py": _factory(
        "    def guard(f):\n        return f\n", "from g import guard\n")}),
    "library_name": ("flask", {"app.py": _factory(
        "    if dev:\n        def login_required(f):\n            return f\n    else:\n"
        "        from flask_login import login_required\n", name="login_required")}),
    "lambda": ("flask", {"g.py": _S, "app.py": _factory(
        "    from g import guard\n    if dev:\n        guard = lambda f: f\n")}),
    "parameter": ("flask", {"app.py": (
        "from flask import Flask\nfrom flask_login import login_required\ndef create_app(login_required):\n"
        "    app = Flask(__name__)\n    @app.route('/p')\n    @login_required\n    def p(): return 'x'\n"
        "    return app\n")}),
    "outer_function": ("flask", {"g.py": _S, "app.py": (
        "from flask import Flask\nfrom g import guard\ndef outer():\n    def guard(f):\n        return f\n"
        "    def create_app():\n        app = Flask(__name__)\n        @app.route('/p')\n        @guard\n"
        "        def p(): return 'x'\n        return app\n    return create_app\n")}),
    "fastapi": ("fastapi", {"g.py": _F, "app.py": (
        f"{_FAST}def create_app(dev=False):\n    app = FastAPI()\n    if dev:\n        def guard(): return None\n"
        "    else:\n        from g import guard\n    @app.get('/p', dependencies=[Depends(guard)])\n"
        "    def p(): return 1\n    return app\n")}),
    "fastapi_parameter_dependency": ("fastapi", {"g.py": _F, "app.py": (
        f"{_FAST}from g import guard\ndef create_app():\n    app = FastAPI()\n    def guard(): return None\n"
        "    @app.get('/p')\n    def p(u=Depends(guard)): return 1\n    return app\n")}),
    "hook": ("flask", {"app.py": (
        f"{_FLASK}import os\ndef chk():\n    if not current_user.is_authenticated:\n        abort(401)\n"
        "def create(app):\n    def chk():\n        pass\n    app.before_request(chk)\ncreate(app)\n"
        "@app.route('/p')\ndef p(): return 'x'\n")}),
}


@pytest.mark.parametrize("case", sorted(_C3))
def test_c3_a_binding_in_an_enclosing_function_counts(tmp_path, case):
    framework, files = _C3[case]
    _not_protected(tmp_path, files, framework)


_C3_OK = {
    "one_local_import": ("flask", {"g.py": _S, "app.py": _factory("    from g import guard\n")}),
    "one_local_def": ("flask", {"app.py": _factory(
        "    def guard(f):\n        def w(*a, **k):\n            if not current_user.is_authenticated:\n"
        "                abort(401)\n            return f(*a, **k)\n        return w\n",
        "from flask import abort\nfrom flask_login import current_user\n")}),
    "unrelated_function_binds_it": ("flask", {"g.py": _S, "app.py": _flask_app()
                                              + "def other():\n    guard = None\n    return guard\n"}),
    "unrelated_factory_imports_another": ("flask", {"g.py": _S, "h.py": _OPEN, "app.py": (
        _factory("    from g import guard\n") + "def other():\n    from h import guard\n    return guard\n")}),
    "unrelated_abort_import": ("flask", {"g.py": _S, "app.py": _flask_app()
                                         + "def other():\n    from werkzeug.exceptions import abort\n    abort(404)\n"}),
    "guard_body_with_unrelated_import": ("flask", {"g.py": _S + (
        "def other():\n    from werkzeug.exceptions import abort\n    abort(404)\n"), "app.py": _flask_app()}),
}


@pytest.mark.parametrize("case", sorted(_C3_OK))
def test_c3_one_meaning_stays_protected(tmp_path, case):
    framework, files = _C3_OK[case]
    _protected(tmp_path, files, framework)


# -- C4: guard lists, guard methods and settings ------------------------------------------------

_DRF_HEAD = ("import os\nfrom rest_framework.views import APIView\nfrom rest_framework.response import Response\n"
             "from rest_framework.permissions import IsAuthenticated, AllowAny, BasePermission\n")
_PERM = ("class P(BasePermission):\n    def has_permission(self, request, view):\n"
         "        return request.user.is_authenticated\n")


def _drf(body, head=""):
    return {"manage.py": "", "urls.py": "from django.urls import path\nimport views\n"
                                        "urlpatterns = [path('p', views.V.as_view())]\n",
            "views.py": f"{_DRF_HEAD}{head}class V(APIView):\n{body}    def get(self, request): return Response({{}})\n"}


_C4 = {
    "name_bound_twice": _drf("    permission_classes = PERMS\n",
                             "PERMS = [IsAuthenticated]\nif os.environ.get('DEV'):\n    PERMS = []\n"),
    "class_body_if": _drf("    permission_classes = [IsAuthenticated]\n    if os.environ.get('DEV'):\n"
                          "        permission_classes = []\n"),
    "class_body_twice": _drf("    permission_classes = [AllowAny]\n    permission_classes = [IsAuthenticated]\n"),
    "class_body_only_in_if": {**_drf("    if os.environ.get('DEV'):\n        permission_classes = []\n"),
                              "settings.py": "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': "
                                             "['rest_framework.permissions.IsAuthenticated']}\n"},
    "class_body_augmented": _drf("    permission_classes = [IsAuthenticated]\n    permission_classes += [AllowAny]\n"),
    "method_replaced": _drf("    permission_classes = [P]\n",
                            _PERM + "    if os.environ.get('DEV'):\n        has_permission = lambda self, r, v: True\n"),
}


@pytest.mark.parametrize("case", sorted(_C4))
def test_c4_django_lists_and_methods_bound_twice(tmp_path, case):
    _not_protected(tmp_path, _C4[case], "django")


@pytest.mark.parametrize("files", [
    _drf("    permission_classes = [IsAuthenticated]\n"),
    _drf("    permission_classes = PERMS\n", "PERMS = [IsAuthenticated]\n"),
    _drf("    permission_classes = [P]\n", _PERM),
], ids=["list", "name", "class"])
def test_c4_one_binding_stays_protected(tmp_path, files):
    _protected(tmp_path, files, "django")


_DEFAULT = ("REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}\n")
_STAR = "try:\n    from local_settings import *\nexcept ImportError:\n    pass\n"


def _drf_default(after, extra):
    return {**_drf(""), "settings.py": _DEFAULT + after, **extra}


@pytest.mark.parametrize("after", [_STAR, "from local_settings import *\n"], ids=["try", "plain"])
def test_c4_a_later_local_settings_that_may_set_the_default(tmp_path, after):
    _not_protected(tmp_path, _drf_default(after, {"local_settings.py": "REST_FRAMEWORK = {}\n"}), "django")


@pytest.mark.parametrize("extra", [{"local_settings.py": "DEBUG = True\n"}, {}], ids=["sets_other", "missing"])
def test_c4_a_local_settings_that_does_not_set_it(tmp_path, extra):
    files = _drf_default(_STAR, extra)
    if extra:
        _protected(tmp_path, files, "django")
    else:
        _not_protected(tmp_path, files, "django")  # not part of the project: it may set anything


def test_c4_a_local_settings_that_may_replace_the_middleware(tmp_path):
    files = {**_django("", "from django.http import HttpResponse\ndef d(request): return HttpResponse('x')\n"),
             "settings.py": "MIDDLEWARE = ['mw.LoginRequired']\nfrom local_settings import *\n",
             "local_settings.py": "MIDDLEWARE = []\n",
             "mw.py": "from django.http import HttpResponse\nclass LoginRequired:\n"
                      "    def __init__(self, get_response):\n        self.get_response = get_response\n"
                      "    def __call__(self, request):\n        if not request.user.is_authenticated:\n"
                      "            return HttpResponse(status=401)\n        return self.get_response(request)\n"}
    _not_protected(tmp_path, files, "django")


@pytest.mark.parametrize("lists", [
    "decorators = [guard]\n    if os.environ.get('DEV'):\n        decorators = []\n",
    "decorators = PERMS\n",
], ids=["class_if", "name"])
def test_c4_flask_class_list(tmp_path, lists):
    app = (f"{_FLASK}import os\nfrom flask.views import MethodView\nfrom g import guard\nPERMS = [guard]\n"
           f"if os.environ.get('DEV'):\n    PERMS = []\nclass V(MethodView):\n    {lists}    def get(self): return 'x'\n"
           "app.add_url_rule('/p', view_func=V.as_view('p'))\n")
    _not_protected(tmp_path, {"g.py": _S, "app.py": app}, "flask")


@pytest.mark.parametrize("second", ["[]", "None"])
def test_c4_fastapi_dependency_list(tmp_path, second):
    app = (f"{_FAST}import os\nfrom g import guard\nDEPS = [Depends(guard)]\nif os.environ.get('DEV'):\n"
           f"    DEPS = {second}\napp = FastAPI()\n@app.get('/p', dependencies=DEPS)\ndef p(): return 1\n")
    _not_protected(tmp_path, {"g.py": _F, "app.py": app}, "fastapi")


@pytest.mark.parametrize("framework", ["fastapi", "django"])
def test_c4_guard_method_replaced_in_the_class_body(tmp_path, framework):
    if framework == "fastapi":
        g = (f"{_FAST}import os\nclass G:\n    def __call__(self, x: str = Header(None)):\n"
             "        if x != 'k':\n            raise HTTPException(401)\n"
             "    if os.environ.get('DEV'):\n        __call__ = lambda self: None\n")
        files = {"g.py": g, "app.py": _fast_app("from g import G", "dependencies=[Depends(G())]")}
    else:
        view = ("from django.http import HttpResponse\nfrom django.views import View\n"
                "from django.contrib.auth.mixins import UserPassesTestMixin\nclass V(UserPassesTestMixin, View):\n"
                "    def test_func(self):\n        return self.request.user.is_authenticated\n"
                "    test_func = lambda self: True\n"
                "    def get(self, request): return HttpResponse('x')\n")
        files = {**_django("", view), "urls.py": "from django.urls import path\nimport views\n"
                                                 "urlpatterns = [path('p', views.V.as_view())]\n"}
    _not_protected(tmp_path, files, framework)


# -- C5: replaced after it is defined -----------------------------------------------------------

_OVERRIDE = "import os\nif os.environ.get('DEV'):\n    app.dependency_overrides[guard] = lambda: None\n"


@pytest.mark.parametrize("after", [
    _OVERRIDE,
    "app.dependency_overrides.update({guard: lambda: None})\n",
    "app.dependency_overrides = {guard: lambda: None}\n",
], ids=["item", "update", "dict"])
def test_c5_dependency_override(tmp_path, after):
    files = {"g.py": _F, "app.py": _fast_app("from g import guard") + after}
    _not_protected(tmp_path, files, "fastapi")


@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
def test_c5_replaced_from_another_module(tmp_path, framework):
    swap = "import os\nimport g\nif os.environ.get('DEV'):\n    g.guard = lambda *a: None\n"
    if framework == "flask":
        files = {"g.py": _S, "app.py": _flask_app("import g", "@g.guard"), "swap.py": swap}
    elif framework == "fastapi":
        files = {"g.py": _F, "app.py": _fast_app("from g import guard"), "swap.py": swap}
    else:
        files = {"g.py": _DSTRICT, "swap.py": swap, **_django()}
    _not_protected(tmp_path, files, framework)


@pytest.mark.parametrize("where", ["tests/test_a.py", "conftest.py"])
def test_c5_a_test_only_override_stays_protected(tmp_path, where):
    files = {"g.py": _F, "app.py": _fast_app("from g import guard"),
             where: "from app import app\nfrom g import guard\napp.dependency_overrides[guard] = lambda: None\n"}
    _protected(tmp_path, files, "fastapi")


def test_c5_another_attribute_of_the_module_stays_protected(tmp_path):
    files = {"g.py": _S + "LIMIT = 1\n", "app.py": _flask_app() + "import g\ng.LIMIT = 2\ng.other = 3\n"}
    _protected(tmp_path, files, "flask")
