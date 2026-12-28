"""A guard protects only when it is proven which code it is and that this code denies: a name with more than
one definition, or more than one file it may come from, is for review."""
import pytest

from pytaint import run_results

_FLASK = "from flask import Flask, abort\nfrom flask_login import current_user\napp = Flask(__name__)\n"
_FAST = "import jwt\nfrom fastapi import FastAPI, Depends, HTTPException, Header\n"
_WRAP = ("from functools import wraps\nfrom flask import abort\nfrom flask_login import current_user\nimport os\n")
_STRICT = ("def guard(f):\n    @wraps(f)\n    def w(*a, **k):\n        if not current_user.is_authenticated:\n"
           "            abort(401)\n        return f(*a, **k)\n    return w\n")
_OPEN = "def guard(f):\n    return f\n"
_DEV = "if os.environ.get('DEV'):\n"


def _indent(text):
    return "".join(f"    {line}\n" for line in text.splitlines())


def _dep(check="try:\n    jwt.decode(x, KEY, algorithms=['HS256'])\nexcept Exception:\n    raise HTTPException(401)\n"):
    return f"def guard(x: str = Header(None)):\n{_indent(check)}"


_DEP_OPEN = "def guard():\n    return None\n"
_DSTRICT = ("from functools import wraps\nfrom django.core.exceptions import PermissionDenied\nimport os\n"
            "def guard(f):\n    @wraps(f)\n    def w(request, *a, **k):\n"
            "        if not request.user.is_authenticated:\n            raise PermissionDenied()\n"
            "        return f(request, *a, **k)\n    return w\n")


def _flask_app(imp="from g import guard", deco="@guard"):
    return f"{_FLASK}{imp}\n@app.route('/p')\n{deco}\ndef p(): return 'x'\n"


def _fast_app(imp="from g import guard", dep="dependencies=[Depends(guard)]"):
    return f"{_FAST}{imp}\napp = FastAPI()\n@app.get('/p', {dep})\ndef p(): return 1\n"


def _django(prefix="", view="from django.http import HttpResponse\nfrom g import guard\n@guard\n"
                              "def d(request): return HttpResponse('x')\n"):
    return {f"{prefix}manage.py": "import django\n",
            f"{prefix}urls.py": "from django.urls import path\nimport views\nurlpatterns = [path('p', views.d)]\n",
            f"{prefix}views.py": view}


def _scan(tmp_path, files, framework):
    res = run_results(tmp_path, files, [framework])
    routes = {r.path.strip("/"): r for x in res for r in x.routes}
    return routes, [f for x in res for f in x.findings]


def _state(tmp_path, files, framework, path="p"):
    routes, findings = _scan(tmp_path, files, framework)
    return routes[path].meta["auth_state"], [f for f in findings if f.check_id == "AUTH-001" and f.route
                                             and f.route.path.strip("/") == path]


def _review(tmp_path, files, framework, named="guard"):
    state, found = _state(tmp_path, files, framework)
    assert state == "unknown", state
    assert [f.confidence for f in found] == ["REVIEW"]
    assert named in found[0].description and "more than one definition or file" in found[0].description, \
        found[0].description


def _protected(tmp_path, files, framework):
    state, found = _state(tmp_path, files, framework)
    assert state == "protected" and not found, (state, [f.description for f in found])


def _open(tmp_path, files, framework):
    state, found = _state(tmp_path, files, framework)
    assert state == "unprotected", state
    assert [f.confidence for f in found] != ["REVIEW"]


# -- the wrong one of two same-named files ------------------------------------------------------

def _unmarked(files):
    return {name: text for name, text in files.items() if not name.endswith("manage.py")}


_TWIN = {
    "flask": lambda near, far: {"g.py": far, "svc/g.py": near, "svc/app.py": _flask_app()},
    "fastapi": lambda near, far: {"g.py": far, "svc/g.py": near, "svc/app.py": _fast_app()},
    # without the `manage.py` in svc: a marked root nearest the importer hides the root file
    # (tests/test_py_gap_which_file.py)
    "django": lambda near, far: {"g.py": far, "svc/g.py": near, **_unmarked(_django("svc/"))},
}
_PAIR = {"flask": (_WRAP + _STRICT, _OPEN), "fastapi": (_FAST + _dep(), _DEP_OPEN), "django": (_DSTRICT, _OPEN)}


@pytest.mark.parametrize("framework", sorted(_TWIN))
def test_open_file_beside_the_app_is_not_read_as_the_strict_root_file(tmp_path, framework):
    strict, open_ = _PAIR[framework]
    _review(tmp_path, _TWIN[framework](open_, strict), framework)


@pytest.mark.parametrize("framework", sorted(_TWIN))
def test_strict_file_beside_the_app_with_an_open_root_file_is_for_review(tmp_path, framework):
    strict, open_ = _PAIR[framework]
    _review(tmp_path, _TWIN[framework](strict, open_), framework)


@pytest.mark.parametrize("near_open", [True, False])
def test_each_service_reads_its_own_file(tmp_path, near_open):
    strict, open_ = _PAIR["flask"]
    mine = open_ if near_open else strict
    other = strict if near_open else open_
    files = {"a/pyproject.toml": "[project]\nname='a'\n", "a/g.py": other,
             "b/pyproject.toml": "[project]\nname='b'\n", "b/g.py": mine, "b/app.py": _flask_app()}
    (_open if near_open else _protected)(tmp_path, files, "flask")


@pytest.mark.parametrize("framework", sorted(_TWIN))
def test_a_single_service_stays_protected(tmp_path, framework):
    strict, _ = _PAIR[framework]
    files = _TWIN[framework](strict, strict)
    del files["g.py"]
    _protected(tmp_path, files, framework)


def test_a_package_that_reexports_one_name_stays_protected(tmp_path):
    files = {"auth/__init__.py": "from .real import guard\n", "auth/real.py": _WRAP + _STRICT,
             "app.py": _flask_app("from auth import guard")}
    _protected(tmp_path, files, "flask")


def test_two_packages_of_one_name_are_for_review(tmp_path):
    files = {"auth/__init__.py": "from .real import guard\n", "auth/real.py": _WRAP + _STRICT,
             "svc/auth/__init__.py": "", "svc/app.py": _flask_app("from auth.real import guard")}
    _review(tmp_path, files, "flask")


# -- a check defined twice ----------------------------------------------------------------------

_TWICE = {
    "dev-after-strict": _STRICT + _DEV + _indent(_OPEN),
    "strict-after-open": _OPEN + _STRICT,
    "dev-else": _DEV + _indent(_OPEN) + "else:\n" + _indent(_STRICT),
    "except-fallback": "try:\n" + _indent(_STRICT) + "except ImportError:\n" + _indent(_OPEN),
    "assigned-again": _STRICT + _DEV + "    guard = lambda f: f\n",
    "deleted": _STRICT + _DEV + "    del guard\n",
    "global-write": _STRICT + "def setup():\n    global guard\n    guard = lambda f: f\n",
    "loop-target": _STRICT + "for guard in PLUGINS:\n    pass\n",
}


@pytest.mark.parametrize("shape", sorted(_TWICE))
def test_flask_guard_defined_twice_is_for_review(tmp_path, shape):
    _review(tmp_path, {"g.py": _WRAP + _TWICE[shape], "app.py": _flask_app()}, "flask")


def test_flask_guard_defined_twice_in_the_app_module(tmp_path):
    body = f"{_FLASK}from functools import wraps\nimport os\n{_STRICT}{_DEV}{_indent(_OPEN)}" \
           "@app.route('/p')\n@guard\ndef p(): return 'x'\n"
    _review(tmp_path, {"app.py": body}, "flask")


@pytest.mark.parametrize("dev_first", [True, False])
def test_fastapi_guard_defined_twice_is_for_review(tmp_path, dev_first):
    defs = [_dep(), "import os\n" + _DEV + _indent(_DEP_OPEN)]
    text = _FAST + "import os\n" + "".join(reversed(defs) if dev_first else defs)
    _review(tmp_path, {"g.py": text, "app.py": _fast_app()}, "fastapi")


def test_django_guard_defined_twice_is_for_review(tmp_path):
    _review(tmp_path, {"g.py": _DSTRICT + _DEV + _indent(_OPEN), **_django()}, "django")


_SWITCH = "import os\nif os.environ.get('NOAUTH'):\n    from noauth import guard\nelse:\n    from real import guard\n"
_SWITCH_BACK = "import os\nif os.environ.get('REAL'):\n    from real import guard\nelse:\n    from noauth import guard\n"


@pytest.mark.parametrize("switch", [_SWITCH, _SWITCH_BACK], ids=["real-last", "noauth-last"])
@pytest.mark.parametrize("framework", sorted(_TWIN))
def test_a_reexport_with_two_sources_is_for_review(tmp_path, framework, switch):
    strict, open_ = _PAIR[framework]
    files = {"g.py": switch, "real.py": strict, "noauth.py": open_}
    files.update({"flask": {"app.py": _flask_app()}, "fastapi": {"app.py": _fast_app()},
                  "django": _django()}[framework])
    _review(tmp_path, files, framework)


def test_star_imports_with_two_sources_are_for_review(tmp_path):
    files = {"g.py": "from real import *\nfrom noauth import *\n", "real.py": _WRAP + _STRICT, "noauth.py": _OPEN,
             "app.py": _flask_app()}
    _review(tmp_path, files, "flask")


@pytest.mark.parametrize("text", [
    "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from real import guard\nfrom real import guard\n",
    "try:\n    from real import guard\nexcept ImportError:\n    from real import guard\n",
    "from real import *\nfrom real import guard\n",
    "try:\n    import sentry_sdk\nexcept ImportError:\n    sentry_sdk = None\nfrom real import guard\n",
], ids=["type-checking", "try-same", "star-and-name", "optional-import"])
def test_one_meaning_stays_protected(tmp_path, text):
    _protected(tmp_path, {"g.py": text, "real.py": _WRAP + _STRICT, "app.py": _flask_app()}, "flask")


def test_a_test_module_does_not_change_the_answer(tmp_path):
    files = {"g.py": _WRAP + _STRICT, "tests/g.py": _OPEN, "app.py": _flask_app()}
    _protected(tmp_path, files, "flask")


def test_library_login_with_a_local_fallback_is_for_review(tmp_path):
    g = "try:\n    from flask_login import login_required as guard\nexcept ImportError:\n" + _indent(_OPEN)
    _review(tmp_path, {"g.py": g, "app.py": _flask_app()}, "flask")


def test_dotted_head_defined_twice_is_for_review(tmp_path):
    g = ("import os\nfrom flask_httpauth import HTTPTokenAuth\nif os.environ.get('DEV'):\n    auth = NoAuth()\n"
         "else:\n    auth = HTTPTokenAuth()\n")
    _review(tmp_path, {"g.py": g, "app.py": _flask_app("from g import auth", "@auth.login_required")}, "flask",
            "auth.login_required")


def test_neither_definition_denies_keeps_the_certain_finding(tmp_path):
    g = _OPEN + _DEV + _indent(_OPEN)
    state, found = _state(tmp_path, {"g.py": "import os\n" + g, "app.py": _flask_app()}, "flask")
    assert state == "unprotected" and [f.confidence for f in found] != ["REVIEW"]


# -- the denial rests on a callee defined twice -------------------------------------------------

_CHECK = "from flask import abort\ndef check():\n    if not current_user.is_authenticated:\n        abort(401)\n"
_CHECK_HEAD = "import os\nfrom flask_login import current_user\n"
_CALLS = ("from checks import check\ndef guard(f):\n    @wraps(f)\n    def w(*a, **k):\n{body}"
          "        return f(*a, **k)\n    return w\n")


def _callee(body, extra=""):
    checks = _CHECK_HEAD + _CHECK + _DEV + "    def check():\n        return True\n" + extra
    return {"checks.py": checks, "g.py": _WRAP + _CALLS.format(body=body), "app.py": _flask_app()}


@pytest.mark.parametrize("body", ["        check()\n", "        if not check():\n            abort(401)\n"],
                         ids=["statement", "condition"])
def test_denial_through_a_callee_defined_twice_is_for_review(tmp_path, body):
    _review(tmp_path, _callee(body), "flask")


def test_a_second_strict_callee_keeps_the_guard(tmp_path):
    files = _callee("        check()\n        other()\n", "def other():\n    if not current_user.is_authenticated:\n"
                                                         "        abort(401)\n")
    files["g.py"] = files["g.py"].replace("from checks import check", "from checks import check, other")
    _protected(tmp_path, files, "flask")


def test_fastapi_sub_dependency_defined_twice(tmp_path):
    g = (_FAST + "import os\ndef who(x: str = Header(None)):\n    return decode(x)\n" + _DEV
         + "    def who():\n        return 'dev'\n"
         "def guard(u=Depends(who)):\n    if not u:\n        raise HTTPException(401)\n")
    _review(tmp_path, {"g.py": g, "app.py": _fast_app()}, "fastapi")


def test_fastapi_annotated_alias_defined_twice(tmp_path):
    g = (_FAST + "import os\nfrom typing import Annotated\n" + _dep()
         + "User = Annotated[str, Depends(guard)]\n" + _DEV + "    User = str\n")
    app = f"{_FAST}from g import User\napp = FastAPI()\n@app.get('/p')\ndef p(u: User): return 1\n"
    _review(tmp_path, {"g.py": g, "app.py": app}, "fastapi", "guard")


def test_fastapi_dependency_list_defined_twice(tmp_path):
    g = _FAST + "import os\n" + _dep() + "DEPS = [Depends(guard)]\n" + _DEV + "    DEPS = []\n"
    state, found = _state(tmp_path, {"g.py": g, "app.py": _fast_app("from g import DEPS", "dependencies=DEPS")},
                          "fastapi")
    assert state == "unknown" and [f.confidence for f in found] == ["REVIEW"]


# -- classes, middleware, hooks -----------------------------------------------------------------

def _drf(permission):
    view = ("from rest_framework.views import APIView\nfrom rest_framework.response import Response\n"
            "from g import Guard\nclass V(APIView):\n    permission_classes = [Guard]\n"
            "    def get(self, request): return Response({})\n")
    files = _django(view=view)
    files["urls.py"] = "from django.urls import path\nimport views\nurlpatterns = [path('p', views.V.as_view())]\n"
    files["g.py"] = permission
    return files


_PERM = ("import os\nfrom rest_framework.permissions import BasePermission\nclass Guard(BasePermission):\n"
         "    def has_permission(self, request, view):\n        return request.user.is_authenticated\n")


def test_drf_permission_defined_once_stays_protected(tmp_path):
    _protected(tmp_path, _drf(_PERM), "django")


def test_drf_permission_defined_twice_is_for_review(tmp_path):
    dev = _DEV + "    class Guard(BasePermission):\n        def has_permission(self, request, view):\n" \
                 "            return True\n"
    _review(tmp_path, _drf(_PERM + dev), "django", "Guard")


def test_drf_permission_method_defined_twice_in_its_class(tmp_path):
    again = "    def has_permission(self, request, view):\n        return True\n"
    _review(tmp_path, _drf(_PERM + again), "django", "Guard")


@pytest.mark.parametrize("switch", [_SWITCH, _SWITCH_BACK], ids=["real-last", "noauth-last"])
def test_drf_permission_base_with_two_sources_is_for_review(tmp_path, switch):
    files = _drf("from g2 import guard\nclass Guard(guard):\n    pass\n")
    files.update({"g2.py": switch, "real.py": _PERM.replace("class Guard", "class guard"),
                  "noauth.py": "class guard:\n    pass\n"})
    _review(tmp_path, files, "django", "Guard")


def test_django_mixin_with_two_sources_is_for_review(tmp_path):
    view = ("from django.http import HttpResponse\nfrom django.views import View\nfrom g import Mixin\n"
            "class V(Mixin, View):\n    def get(self, request): return HttpResponse('x')\n")
    files = _django(view=view)
    files["urls.py"] = "from django.urls import path\nimport views\nurlpatterns = [path('p', views.V.as_view())]\n"
    files["g.py"] = ("try:\n    from django.contrib.auth.mixins import LoginRequiredMixin as Mixin\n"
                     "except ImportError:\n    from open import Mixin\n")
    files["open.py"] = "class Mixin:\n    pass\n"
    state, found = _state(tmp_path, files, "django")
    assert state == "unknown" and [f.confidence for f in found] == ["REVIEW"]


_HOOK = "from flask_jwt_extended import verify_jwt_in_request\ndef guard():\n    verify_jwt_in_request()\n"


@pytest.mark.parametrize("dev", [False, True])
def test_flask_hook_registered_by_name(tmp_path, dev):
    second = _DEV + "    def guard():\n        return None\n" if dev else ""
    app = f"{_FLASK}import os\n{_HOOK}{second}app.before_request(guard)\n@app.route('/p')\ndef p(): return 'x'\n"
    if dev:
        _review(tmp_path, {"app.py": app}, "flask")
    else:
        _protected(tmp_path, {"app.py": app}, "flask")


@pytest.mark.parametrize("twin", [False, True])
def test_django_middleware_string_reads_the_file_of_its_service(tmp_path, twin):
    def mw(deny):
        return ("from django.http import HttpResponse\nclass Guard:\n    def __init__(self, get_response):\n"
                "        self.get_response = get_response\n    def __call__(self, request):\n"
                f"{deny}        return self.get_response(request)\n")

    strict = mw("        if not request.user.is_authenticated:\n            return HttpResponse(status=401)\n")
    files = _django("svc/", "from django.http import HttpResponse\ndef d(request): return HttpResponse('x')\n")
    if twin:
        files = _unmarked(files)
    files["svc/settings.py"] = "MIDDLEWARE = ['g.Guard']\n"
    files["svc/g.py"] = strict
    if twin:
        files["g.py"] = mw("")
    state, found = _state(tmp_path, files, "django")
    if twin:
        assert state == "unknown" and [f.confidence for f in found] == ["REVIEW"]
        assert "more than one definition or file" in found[0].description
    else:
        assert state == "protected" and not found


# -- ownership through a helper -----------------------------------------------------------------

_MODELS = ("from flask_sqlalchemy import SQLAlchemy\ndb = SQLAlchemy()\nclass Doc(db.Model):\n"
           "    id = db.Column(db.Integer)\n    owner_id = db.Column(db.Integer)\n")
_VIEW = ("from flask_login import login_required\nfrom models import Doc\nfrom own import check\n"
         "@app.route('/d/<int:i>')\n@login_required\ndef d(i):\n    o = Doc.query.get(i)\n    check(o)\n"
         "    return o.text\n")
_OWN = ("import os\nfrom flask import abort\nfrom flask_login import current_user\ndef check(o):\n"
        "    if o.owner_id != current_user.id:\n        abort(403)\n")
_OWN_DEV = _DEV + "    def check(o):\n        pass\n"


def _object_findings(tmp_path, files):
    _, findings = _scan(tmp_path, files, "flask")
    return [f for f in findings if f.check_id in ("PY-AUTHZ-001", "IDOR-001")]


def test_owner_helper_defined_once_clears(tmp_path):
    assert not _object_findings(tmp_path, {"models.py": _MODELS, "own.py": _OWN, "app.py": _FLASK + _VIEW})


@pytest.mark.parametrize("files", [
    {"own.py": _OWN + _OWN_DEV},
    {"own.py": _OWN, "svc/own.py": "def check(o):\n    pass\n"},
], ids=["dev-after", "twin-file"])
def test_owner_helper_defined_twice_is_for_review(tmp_path, files):
    prefix = "svc/" if "svc/own.py" in files else ""
    found = _object_findings(tmp_path, {prefix + "models.py": _MODELS, prefix + "app.py": _FLASK + _VIEW, **files})
    assert found, "cleared by a helper that has two definitions"
    assert all("could not be read" in f.description or f.confidence == "REVIEW" for f in found), \
        [(f.confidence, f.description) for f in found]


def test_fastapi_instance_of_a_class_defined_twice(tmp_path):
    cls = ("class Checker:\n    def __call__(self, x: str = Header(None)):\n        try:\n"
           "            jwt.decode(x, KEY, algorithms=['HS256'])\n        except Exception:\n"
           "            raise HTTPException(401)\n")
    g = (_FAST + "import os\n" + cls + _DEV + "    class Checker:\n        def __call__(self):\n            return 1\n"
         "guard = Checker()\n")
    _review(tmp_path, {"g.py": g, "app.py": _fast_app()}, "fastapi")


# -- the view itself may be another one ---------------------------------------------------------

_GUARDED_VIEW = ("from flask_login import login_required\n@login_required\ndef plain():\n    return 'x'\n")


@pytest.mark.parametrize("framework,files", [
    ("flask", {"views.py": _GUARDED_VIEW, "svc/views.py": "def plain():\n    return 'x'\n",
               "svc/app.py": _FLASK + "from views import plain\napp.add_url_rule('/p', view_func=plain)\n"}),
    # two files inside the marked service may be `views`: svc/views.py is the one read here
    ("django", {"svc/pkg/views.py": "def d(request): pass\n", "svc/manage.py": "import django\n",
                "svc/views.py": "from django.contrib.auth.decorators import login_required\n@login_required\n"
                                "def d(request): pass\n",
                "svc/pkg/urls.py": "from django.urls import path\nimport views\nurlpatterns = [path('p', views.d)]\n"}),
], ids=["flask", "django"])
def test_a_view_from_one_of_two_files_is_for_review(tmp_path, framework, files):
    _review(tmp_path, files, framework, "login_required")


@pytest.mark.parametrize("first,second", [("real", "noauth"), ("noauth", "real")])
def test_a_guard_imported_two_ways_inside_a_factory_is_for_review(tmp_path, first, second):
    app = (f"{_FLASK}import os\ndef create_app():\n    if os.environ.get('X'):\n        from {first} import guard\n"
           f"    else:\n        from {second} import guard\n    @app.route('/p')\n    @guard\n"
           "    def p(): return 'x'\n")
    _review(tmp_path, {"real.py": _WRAP + _STRICT, "noauth.py": _OPEN, "app.py": app}, "flask")
