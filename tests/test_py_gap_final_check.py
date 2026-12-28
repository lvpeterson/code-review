"""What the last check of the login and ownership work found against the version before it: a guard that is not
proven is for review, a finding does not go silent when a route moves to review, and long helper chains stay fast."""
import time

import pytest

from pytaint import run_results

_FL = ("import os\nfrom functools import wraps\nfrom flask import Flask, abort, current_app, session\n"
       "app = Flask(__name__)\nDEBUG = os.environ.get('DEBUG')\n")
_DJ = ("import os\nfrom functools import wraps\nfrom django.conf import settings\n"
       "from django.core.exceptions import PermissionDenied\nfrom django.http import HttpResponse\n")
_URLS = "from django.urls import path\nfrom shop import views\nurlpatterns = [path('p', views.p)]\n"


def _run(tmp_path, framework, files):
    results = run_results(tmp_path, files, [framework])
    routes = [r for res in results for r in res.routes]
    found = {(f.check_id, f.confidence) for res in results for f in res.findings}
    return routes, found


def _flask(guard, use, path="/p"):
    return {"app.py": f"{_FL}{guard}\n@app.route('{path}', methods=['POST'])\n{use}\ndef p():\n    return 'x'\n"}


def _django(guard, use):
    return {"manage.py": "", "shop/__init__.py": "", "shop/urls.py": _URLS,
            "shop/views.py": f"{_DJ}{guard}\n{use}\ndef p(request):\n    return HttpResponse('x')\n"}


def _for_review(tmp_path, framework, files):
    routes, found = _run(tmp_path, framework, files)
    assert [r.meta["auth_state"] for r in routes] == ["unknown"], [r.meta for r in routes]
    assert ("AUTH-001", "REVIEW") in found, found


def _deco(head, inner, deny, before=""):
    """A decorator factory: `before` runs where the function is wrapped, `inner` in the wrapper."""
    arg = "request, " if "request" in deny else ""
    return (f"def need({head}):\n    def d(f):\n{before}        @wraps(f)\n        def w({arg}*a, **k):\n{inner}"
            f"            {deny}\n            return f({arg}*a, **k)\n        return w\n    return d\n")


_FDENY = "if {} and not session.get('user_id'): abort(401)"
_DDENY = "if {} and not request.user.is_authenticated: raise PermissionDenied()"
_BUILD = {"flask": (_flask, _FDENY, "current_app.config.get('OPEN')"), "django": (_django, _DDENY, "settings.OPEN")}


@pytest.mark.parametrize("framework", sorted(_BUILD))
@pytest.mark.parametrize("change", ["opts['strict'] = False", "opts.update(strict=False)", "opts.pop('strict')",
                                    "opts.setdefault('strict', False)", "del opts['strict']", "relax(opts)"])
def test_options_changed_in_place_are_for_review(tmp_path, framework, change):
    build, deny, setting = _BUILD[framework]
    inner = f"            if {setting}: {change}\n" if not change.startswith("del") \
        else f"            if {setting}:\n                {change}\n"
    guard = "from elsewhere import relax\n" + _deco("**opts", inner, deny.format("opts.get('strict')"))
    _for_review(tmp_path, framework, build(guard, "@need(strict=True)"))


@pytest.mark.parametrize("framework", sorted(_BUILD))
def test_options_only_read_still_protect(tmp_path, framework):
    build, deny, _ = _BUILD[framework]
    routes, found = _run(tmp_path, framework, build(_deco("**opts", "", deny.format("opts.get('strict')")),
                                                    "@need(strict=True)"))
    assert [r.meta["auth_state"] for r in routes] == ["protected"]
    assert not [f for f in found if f[0] == "AUTH-001"]


@pytest.mark.parametrize("framework", sorted(_BUILD))
def test_a_switched_decorator_that_hands_back_the_bare_function_is_for_review(tmp_path, framework):
    build, deny, setting = _BUILD[framework]
    guard = _deco("strict=True", "", deny.format("strict"), before=f"        if {setting}:\n            return f\n")
    _for_review(tmp_path, framework, build(guard, "@need()"))


@pytest.mark.parametrize("framework", sorted(_BUILD))
def test_a_check_skipped_by_an_exception_that_is_caught_is_for_review(tmp_path, framework):
    build, deny, _ = _BUILD[framework]
    test, _, denial = deny.format("True").replace("True and ", "").partition(": ")
    inner = ("            class Off(Exception): pass\n            try:\n                if not enabled:\n"
             f"                    raise Off\n                {test}:\n                    {denial}\n"
             "            except Off:\n                pass\n")
    last = "pass  # request" if framework == "django" else "pass"
    _for_review(tmp_path, framework, build(_deco("enabled=True", inner, last).replace("def need", "def require_login"),
                                           "@require_login(enabled=False)"))


@pytest.mark.parametrize("framework", sorted(_BUILD))
def test_a_list_compared_with_a_tuple_is_for_review(tmp_path, framework):
    build, deny, _ = _BUILD[framework]
    guard = _deco("roles=()", "", deny.format("roles == ('login',)"))
    _for_review(tmp_path, framework, build(guard, "@need(['login'])"))


_VERIFY = ("import os\nfrom fastapi import Depends, FastAPI, HTTPException, Request\n"
           "def verify_user(request: Request):\n    if not request.session.get('user'):\n"
           "        raise HTTPException(401)\n")
_ADMIN = "@app.post('/admin/purge')\ndef purge():\n    return 1\n"
_TWO_APPS = {
    "dependencies": _VERIFY + "if os.environ.get('D'): app = FastAPI(dependencies=[Depends(verify_user)])\n"
    "else: app = FastAPI(title='x', dependencies=[Depends(verify_user)])\n" + _ADMIN,
    "middleware": _VERIFY + "if os.environ.get('D'): app = FastAPI()\nelse: app = FastAPI(title='x')\n"
    "@app.middleware('http')\nasync def gate(request, call_next):\n    verify_user(request)\n"
    "    return await call_next(request)\n" + _ADMIN,
    "overrides": _VERIFY + "app = FastAPI(dependencies=[Depends(verify_user)])\nfrom conf import swaps\n"
    "for k, v in swaps.items():\n    app.dependency_overrides[k] = v\n" + _ADMIN,
}


@pytest.mark.parametrize("case", sorted(_TWO_APPS))
def test_an_admin_route_moved_to_review_keeps_its_role_finding(tmp_path, case):
    routes, found = _run(tmp_path, "fastapi", {"app.py": _TWO_APPS[case]})
    assert [r.meta["auth_state"] for r in routes] == ["unknown"]
    assert {("AUTH-001", "REVIEW"), ("PY-AUTHZ-003", "REVIEW")} <= found, found


def test_settings_of_two_projects_with_one_package_name_are_both_reported(tmp_path):
    files = {}
    for top in ("", "other/"):
        files.update({f"{top}manage.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'proj.settings')\n",
                      f"{top}proj/__init__.py": "", f"{top}proj/urls.py": "urlpatterns = []\n",
                      f"{top}proj/settings.py": "DEBUG = True\nROOT_URLCONF = 'proj.urls'\nSESSION_COOKIE_SECURE = False\n",
                      f"{top}proj/live_settings.py": "from proj.settings import *\n"})
    results = run_results(tmp_path, files, ["django"])
    at = {str(f.file).replace("\\", "/") for r in results for f in r.findings if f.check_id == "PY-SESS-002"}
    assert any(p.endswith("other/proj/settings.py") for p in at), at
    assert any(p.endswith("proj/settings.py") and "other/" not in p for p in at), at


def test_a_role_guard_moved_to_review_keeps_the_object_finding_for_review(tmp_path):
    body = ("from flask import Flask, abort\nfrom flask_jwt_extended import get_jwt, verify_jwt_in_request\n"
            "from functools import wraps\nfrom flask_sqlalchemy import SQLAlchemy\napp = Flask(__name__)\n"
            "db = SQLAlchemy(app)\nclass Note(db.Model):\n    id = db.Column(db.Integer, primary_key=True)\n"
            "    owner_id = db.Column(db.Integer)\ndef role_required(role, optional=False):\n    def d(f):\n"
            "        @wraps(f)\n        def w(*a, **k):\n            verify_jwt_in_request(optional=optional)\n"
            "            if get_jwt()['role'] != role: abort(403)\n            return f(*a, **k)\n        return w\n"
            "    return d\n@app.route('/notes/<int:nid>')\n@role_required('admin')\ndef note(nid):\n"
            "    return str(Note.query.get(nid).id)\n")
    _, found = _run(tmp_path, "flask", {"app.py": body})
    assert ("PY-AUTHZ-001", "REVIEW") in found and ("PY-AUTHZ-001", None) not in found, found


@pytest.mark.parametrize("loop", [False, True])
def test_helpers_that_hand_a_switch_on_are_judged_in_little_time(tmp_path, loop):
    n = 24
    helpers = "".join(
        f"def c{i}(a, strict=True):\n    c{(i + 1) % n if loop else i + 1}(a, strict)\n"
        + (f"    c{(i + 2) % n}(a, strict)\n" if loop else "")
        + "    if strict and not session.get('user_id'): abort(401)\n" for i in range(n))
    end = "" if loop else f"def c{n}(a, strict=True):\n    if strict and not session.get('user_id'): abort(401)\n"
    start = time.perf_counter()
    routes, _ = _run(tmp_path, "flask", {
        "app.py": f"{_FL}{helpers}{end}@app.before_request\ndef gate():\n    c0(1, True)\n"
                  "@app.route('/p')\ndef p():\n    return 'x'\n"})
    assert len(routes) == 1 and time.perf_counter() - start < 10


_LIB = {"flask": ("from functools import wraps\nfrom flask import abort, session\ndef need(f):\n    @wraps(f)\n"
                  "    def w(*a, **k):\n        if not session.get('user_id'): abort(401)\n        return f(*a, **k)\n"
                  "    return w\n"),
        "fastapi": ("from fastapi import HTTPException, Request\ndef need(request: Request):\n"
                    "    if not request.session.get('user'): raise HTTPException(401)\n"),
        "django": ("from functools import wraps\nfrom django.core.exceptions import PermissionDenied\ndef need(f):\n"
                   "    @wraps(f)\n    def w(request, *a, **k):\n        if not request.user.is_authenticated:\n"
                   "            raise PermissionDenied()\n        return f(request, *a, **k)\n    return w\n")}
_USES = {"flask": {"svc/app.py": "from flask import Flask\nfrom common.auth import need\napp = Flask(__name__)\n"
                                 "@app.route('/p')\n@need\ndef p():\n    return 'x'\n"},
         "fastapi": {"svc/app.py": "from fastapi import Depends, FastAPI\nfrom common.auth import need\napp = FastAPI()\n"
                                   "@app.get('/p')\ndef p(u=Depends(need)):\n    return 'x'\n"},
         "django": {"svc/manage.py": "", "svc/shop/__init__.py": "", "svc/shop/urls.py": _URLS,
                    "svc/shop/views.py": "from common.auth import need\nfrom django.http import HttpResponse\n@need\n"
                                         "def p(request):\n    return HttpResponse('x')\n"}}


@pytest.mark.parametrize("framework", sorted(_LIB))
def test_a_check_found_only_by_the_ending_of_its_path_is_for_review(tmp_path, framework):
    _for_review(tmp_path, framework, {**_USES[framework], "legacy/common/auth.py": _LIB[framework]})
