"""A login check is proof only where it is plain which code runs and that it denies. Each row once showed an open
route as protected, or is a correct form that must stay protected."""
import ast
import time

import pytest

from pytaint import run_results

_F = "from functools import wraps\nfrom flask import abort, session, current_app\n"
_FAPP = "app = Flask(__name__)\n"
_API = "from fastapi import FastAPI, Depends, HTTPException, Request, APIRouter\n"
_DJ = "from functools import wraps\nfrom django.core.exceptions import PermissionDenied\nfrom django.conf import settings\n"


def _files(framework, checks, use, extra=None):
    """One open-or-checked route `p`: `checks` is written before it, `use` is what guards it."""
    if framework == "flask":
        return {"svc/app.py": "from flask import Flask\n" + checks + _FAPP + f"@app.route('/p')\n{use}def p():\n    return 'x'\n",
                **(extra or {})}
    if framework == "fastapi":
        return {"svc/app.py": _API + checks + f"app = FastAPI()\n@app.get('/p')\ndef p({use}):\n    return 'x'\n",
                **(extra or {})}
    return {"svc/manage.py": "import django\n", "svc/settings.py": "ROOT_URLCONF = 'urls'\nMIDDLEWARE = []\n",
            "svc/urls.py": "from django.urls import path\nimport views\nurlpatterns = [path('p', views.p)]\n",
            "svc/views.py": "from django.http import HttpResponse\n" + checks
                            + f"{use}def p(request):\n    return HttpResponse('x')\n", **(extra or {})}


def _result(tmp_path, framework, files):
    for name, text in files.items():
        if name.endswith(".py"):
            ast.parse(text)
    res = run_results(tmp_path, files, [framework])
    routes = {r.path.strip("/"): r for x in res for r in x.routes}
    found = [f for x in res for f in x.findings if f.check_id == "AUTH-001" and f.route and f.route.path.strip("/") == "p"]
    return routes["p"].meta["auth_state"], found


def _not_protected(tmp_path, framework, files):
    state, found = _result(tmp_path, framework, files)
    assert state != "protected" and found, state


def _protected(tmp_path, framework, files):
    state, found = _result(tmp_path, framework, files)
    assert state == "protected" and not found, (state, [f.description for f in found])


# -- A-1: a file found only by the ending of its path -------------------------------------------

_LIB = {
    "flask": _F + "from flask.views import MethodView\ndef need(f):\n    @wraps(f)\n    def w(*a, **k):\n"
             "        if not session.get('user_id'): abort(401)\n        return f(*a, **k)\n    return w\n"
             "def check():\n    if not session.get('user_id'): abort(401)\n",
    "fastapi": _API + "from typing import Annotated\nfrom starlette.middleware.base import BaseHTTPMiddleware\n"
               "def need(request: Request):\n    if not request.session.get('user'): raise HTTPException(401)\n"
               "class M(BaseHTTPMiddleware):\n    async def dispatch(self, request, call_next):\n"
               "        if not request.session.get('user'): raise HTTPException(401)\n"
               "        return await call_next(request)\n"
               "router = APIRouter(dependencies=[Depends(need)])\nUser = Annotated[dict, Depends(need)]\n",
    "django": _DJ + "from rest_framework.permissions import BasePermission\ndef need(f):\n    @wraps(f)\n"
              "    def w(request, *a, **k):\n        if not request.user.is_authenticated: raise PermissionDenied\n"
              "        return f(request, *a, **k)\n    return w\ndef check(request):\n"
              "    if not request.user.is_authenticated: raise PermissionDenied\nclass M:\n"
              "    def __init__(self, g): self.g = g\n    def __call__(self, request):\n"
              "        if not request.user.is_authenticated: raise PermissionDenied\n        return self.g(request)\n"
              "class Mixin:\n    def dispatch(self, request, *a, **k):\n"
              "        if not request.user.is_authenticated: raise PermissionDenied\n"
              "        return super().dispatch(request, *a, **k)\nclass Perm(BasePermission):\n"
              "    def has_permission(self, request, view): return request.user.is_authenticated\n",
}
_PKG = "legacy/common/auth.py"


def _beside(framework, extra=None):
    return {_PKG: _LIB[framework], **(extra or {})}


def _split(framework):
    return {"legacy/common/auth/__init__.py": "from .need import *\n", "legacy/common/auth/need.py": _LIB[framework]}


_USE = {"flask": "@need\n", "fastapi": "u=Depends(need)", "django": "@need\n"}
_HOOK = "app = Flask(__name__)\n"
_ENDING = {}
for _fw in _USE:
    _ENDING.update({
        f"{_fw}-from": (_fw, _files(_fw, "from common.auth import need\n", _USE[_fw], _beside(_fw))),
        f"{_fw}-star": (_fw, _files(_fw, "from common.auth import *\n", _USE[_fw], _beside(_fw))),
        f"{_fw}-star-local": (_fw, _files(_fw, "from deps import need\n", _USE[_fw],
                                          _beside(_fw, {"svc/deps.py": "from common.auth import *\n"}))),
        f"{_fw}-package": (_fw, _files(_fw, "from common.auth import need\n", _USE[_fw], _split(_fw))),
    })
_ENDING.update({
    "flask-helper": ("flask", _files("flask", _F + "from common.auth import check\ndef need(f):\n    @wraps(f)\n"
                                     "    def w(*a, **k):\n        check()\n        return f(*a, **k)\n    return w\n",
                                     "@need\n", _beside("flask"))),
    "flask-hook": ("flask", {"svc/app.py": "from flask import Flask\nfrom common.auth import check\n" + _HOOK +
                             "@app.before_request\ndef g():\n    check()\n@app.route('/p')\ndef p(): return 'x'\n",
                             **_beside("flask")}),
    "flask-base-view": ("flask", {
        "svc/app.py": "from flask import Flask\nfrom common.views import Base\napp = Flask(__name__)\n"
                      "class V(Base):\n    def get(self): return 'x'\napp.add_url_rule('/p', view_func=V.as_view('v'))\n",
        "legacy/common/views.py": _LIB["flask"] + "class Base(MethodView):\n    decorators = [need]\n"}),
    "fastapi-add-middleware": ("fastapi", _files("fastapi", "from common.auth import M\n", "", _beside("fastapi")) | {
        "svc/app.py": _API + "from common.auth import M\napp = FastAPI()\napp.add_middleware(M)\n"
                             "@app.get('/p')\ndef p(): return 'x'\n"}),
    "fastapi-router": ("fastapi", {"svc/app.py": _API + "from common.auth import router\napp = FastAPI()\n"
                                   "@router.get('/p')\ndef p(): return 'x'\napp.include_router(router)\n",
                                   **_beside("fastapi")}),
    "fastapi-alias": ("fastapi", _files("fastapi", "from common.auth import User\n", "u: User", _beside("fastapi"))),
    "django-middleware-string": ("django", _files("django", "", "", _beside("django", {
        "svc/settings.py": "ROOT_URLCONF = 'urls'\nMIDDLEWARE = ['common.auth.M']\n"}))),
    "django-middleware-helper": ("django", _files("django", "", "", _beside("django", {
        "svc/settings.py": "ROOT_URLCONF = 'urls'\nMIDDLEWARE = ['mw.G']\n",
        "svc/mw.py": "from common.auth import check\nclass G:\n    def __init__(self, g): self.g = g\n"
                     "    def __call__(self, request):\n        check(request)\n        return self.g(request)\n"}))),
    "django-mixin": ("django", _files("django", "", "", _beside("django", {
        "svc/urls.py": "from django.urls import path\nimport views\nurlpatterns = [path('p', views.P.as_view())]\n",
        "svc/views.py": "from django.http import HttpResponse\nfrom django.views import View\nfrom common.auth import Mixin\n"
                        "class P(Mixin, View):\n    def get(self, request): return HttpResponse('x')\n"}))),
    "django-drf-default": ("django", _files("django", "", "", _beside("django", {
        "svc/settings.py": "ROOT_URLCONF = 'urls'\n"
                           "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['common.auth.Perm']}\n",
        "svc/urls.py": "from django.urls import path\nimport views\nurlpatterns = [path('p', views.P.as_view())]\n",
        "svc/views.py": "from rest_framework.views import APIView\nclass P(APIView):\n"
                        "    def get(self, request): return None\n"}))),
    "django-settings-star": ("django", _files("django", "", "", {
        "svc/settings.py": "from common.conf import *\nROOT_URLCONF = 'urls'\n",
        "legacy/common/conf.py": "MIDDLEWARE = ['django.contrib.auth.middleware.LoginRequiredMiddleware']\n"})),
})


@pytest.mark.parametrize("case", sorted(_ENDING))
def test_a_check_found_only_by_the_ending_of_its_path_is_not_proof(tmp_path, case):
    framework, files = _ENDING[case]
    _not_protected(tmp_path, framework, files)


@pytest.mark.parametrize("framework", sorted(_USE))
@pytest.mark.parametrize("statement", ["from common.auth import need\n", "from common.auth import *\n"])
def test_the_same_file_beside_the_importer_stays_protected(tmp_path, framework, statement):
    _protected(tmp_path, framework, _files(framework, statement, _USE[framework], {"svc/common/auth.py": _LIB[framework]}))


# -- A-2: an option value that something else may change ----------------------------------------

def _option(framework, body, given="['login']", head="flags"):
    """A check that decides on the option `head`, after `body` has run."""
    pre = "".join(f"            {line}\n" for line in body.splitlines())
    if framework == "fastapi":
        checks = (f"def require_login({head}):\n    def dep(request: Request):\n{pre.replace('            ', '        ')}"
                  "        if 'login' in MODES and not request.session.get('user'): raise HTTPException(401)\n"
                  "    return dep\n")
        use = f"u=Depends(require_login({given}))"
    else:
        arg, user, deny = ("", "session.get('user_id')", "abort(401)") if framework == "flask" \
            else ("request, ", "request.user.is_authenticated", "raise PermissionDenied")
        checks = (("" if framework == "flask" else _DJ) + (_F if framework == "flask" else "") +
                  f"def require_login({head}):\n    def d(f):\n        def w({arg}*a, **k):\n{pre}"
                  f"            if 'login' in MODES and not {user}: {deny}\n"
                  f"            return f({arg}*a, **k)\n        return w\n    return d\n")
        use = f"@require_login({given})\n"
    return _files(framework, "def relax(x): x.clear()\n" + checks.replace("MODES", _MODES.get(head, head)), use)


_MODES = {"opts": "opts['modes']"}
_CHANGED = {
    "second-name": "m = flags\nif DEBUG: m.remove('login')",
    "helper": "if DEBUG: relax(flags)",
    "handed-over-by-keyword": "if DEBUG: relax(x=flags)",
    "in-a-list": "for m in [flags]: m.clear()",
    "slice": "if DEBUG: flags[:] = []",
    "del": "if DEBUG: del flags[0]",
    "augmented": "if DEBUG: flags *= 0",
    "bound-method": "drop = flags.remove\nif DEBUG: drop('login')",
    "returned": "def get(): return flags\nif DEBUG: get().clear()",
}
_NESTED = {
    "element": "if DEBUG: opts['modes'].clear()",
    "element-second-name": "m = opts['modes']\nif DEBUG: m.clear()",
    "element-by-get": "if DEBUG: opts.get('modes').clear()",
    "element-handed-over": "if DEBUG: relax(opts['modes'])",
    "element-augmented": "if DEBUG: opts['modes'] *= 0",
    "handed-on": "if DEBUG: inner(**opts)",
}


@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
@pytest.mark.parametrize("case", sorted(_CHANGED))
def test_an_option_that_something_else_may_change_is_not_read(tmp_path, framework, case):
    _not_protected(tmp_path, framework, _option(framework, _CHANGED[case]))


@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
@pytest.mark.parametrize("case", sorted(_NESTED))
def test_a_value_inside_the_options_that_may_change_is_not_read(tmp_path, framework, case):
    _not_protected(tmp_path, framework, _nested(framework, _NESTED[case]))


def _nested(framework, body):
    files = _option(framework, body, "modes=['login']", "opts")
    return {name: text.replace("def require_login(opts)", "def require_login(**opts)") for name, text in files.items()}


_READ = {
    "none": "",
    "len": "n = len(flags)",
    "any": "n = any(flags)",
    "compare": "n = 'x' in flags",
    "loop": "for m in flags: str(m)",
    "set": "n = set(flags)",
    "join": "n = ', '.join(flags)",
    "count": "n = flags.count('login')",
    "truth": "if not flags: pass",
}


@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
@pytest.mark.parametrize("case", sorted(_READ))
def test_an_option_that_is_only_read_stays_protected(tmp_path, framework, case):
    _protected(tmp_path, framework, _option(framework, _READ[case]))


@pytest.mark.parametrize("framework", ["flask", "django"])
@pytest.mark.parametrize("given,behind,runs", [("['login']", False, True), ("['login']", True, True),
                                               ("[]", False, True), ("[]", True, False)])
def test_a_name_the_wrapper_makes_from_a_list_option_does_not_stop_the_scan(tmp_path, framework, given, behind, runs):
    arg, user, deny = ("", "session.get('user_id')", "abort(401)") if framework == "flask" \
        else ("request, ", "request.user.is_authenticated", "raise PermissionDenied")
    guard = "    " if behind else ""
    checks = ((_F if framework == "flask" else _DJ) +
              f"def require_login(flags):\n    def d(f):\n        def w({arg}*a, **k):\n            n = len(flags)\n"
              + ("            if n:\n" if behind else "")
              + f"            {guard}if not {user}: {deny}\n"
              f"            return f({arg}*a, **k)\n        return w\n    return d\n")
    files = _files(framework, checks, f"@require_login({given})\n")
    (_protected if runs else _not_protected)(tmp_path, framework, files)


# -- A-3: every function a decorator can hand back ----------------------------------------------

def _wrappers(framework, inner, tail, head="strict=True", given="strict=True"):
    """A decorator factory: `inner` defines functions, `tail` hands one back."""
    if framework == "fastapi":
        check = "if strict and not request.session.get('user'): raise HTTPException(401)"
        checks = (f"import os\nDEBUG = os.environ.get('D')\ndef require_login({head}):\n"
                  + "".join(f"    {line}\n" for line in inner.replace("A, ", "").replace("CHECK", check)
                            .replace("return await f(A)", "return request").replace("return f(A)", "return request").replace("(A)", "(request: Request)").splitlines())
                  + "".join(f"    {line}\n" for line in tail.splitlines()))
        return _files(framework, checks, f"u=Depends(require_login({given}))")
    args, user, deny = ("*a, **k", "session.get('user_id')", "abort(401)") if framework == "flask" \
        else ("request, *a, **k", "request.user.is_authenticated", "raise PermissionDenied")
    check = f"if strict and not {user}: {deny}"
    body = inner.replace("CHECK", check).replace("(A)", f"({args})").replace("request: Request", "request")
    checks = ((_F if framework == "flask" else _DJ) + f"import os\nDEBUG = os.environ.get('D')\ndef require_login({head}):\n"
              "    def d(f):\n" + "".join(f"        {line}\n" for line in body.splitlines())
              + "".join(f"        {line}\n" for line in tail.splitlines()) + "    return d\n")
    return _files(framework, checks, f"@require_login({given})\n")


_W = "def w(A):\n    CHECK\n    return f(A)\n"
_BARE = "def bare(A):\n    return f(A)\n"
_AW = "async def aw(A):\n    CHECK\n    return await f(A)\n"
_HANDED = {
    "second-function": (_W + _BARE, "if DEBUG: return bare\nreturn w"),
    "second-function-late": (_W + _BARE, "if not DEBUG: return w\nreturn bare"),
    "either": (_W + _BARE, "return bare if DEBUG else w"),
    "one-or-the-other": (_W + _BARE, "return DEBUG and bare or w"),
    "unwrapped": (_W, "if DEBUG: return w.__wrapped__\nreturn w"),
    "pair-with-one-open": (_W + "async def aw(A):\n    return await f(A)\n", "if DEBUG: return aw\nreturn w"),
    "check-switched-off-in-one": (_W + "def lax(A):\n    if DEBUG:\n        CHECK\n    return f(A)\n",
                                  "if DEBUG: return lax\nreturn w"),
}
_PAIR = {
    "one": (_W, "return w"),
    "sync-and-async": (_W + _AW, "if hasattr(f, 'x'): return aw\nreturn w"),
}


@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
@pytest.mark.parametrize("case", sorted(_HANDED))
def test_every_function_handed_back_has_to_run_the_check(tmp_path, framework, case):
    _not_protected(tmp_path, framework, _wrappers(framework, *_HANDED[case]))


@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
@pytest.mark.parametrize("case", sorted(_PAIR))
def test_wrappers_that_all_run_the_check_stay_protected(tmp_path, framework, case):
    _protected(tmp_path, framework, _wrappers(framework, *_PAIR[case]))


# -- A-4: a denial that a handler, a context manager or a loop may end --------------------------

_PRE = ("import os\nfrom contextlib import contextmanager\nCFG = os.environ.get('C')\nclass Off(Exception):\n    pass\n"
        "@contextmanager\ndef quiet():\n    try:\n        yield\n    except Off:\n        pass\n"
        "class Hush:\n    def __enter__(self): return self\n    def __exit__(self, *a): return True\n"
        "@contextmanager\ndef session_scope():\n    s = object()\n    try:\n        yield s\n    except Exception:\n"
        "        raise\n    finally:\n        str(s)\n"
        "class Timer:\n    def __enter__(self): return self\n    def __exit__(self, *a): return False\n")


def _guarded(framework, body, given="enabled=True"):
    """A check whose body is `body`; {U} is the user and {D} the denial."""
    head = "enabled=True, strict=True"
    if framework == "fastapi":
        text = body.replace("{U}", "request.session.get('user')").replace("{D}", "raise HTTPException(401)")
        checks = (_PRE + f"def require_login({head}):\n    def dep(request: Request):\n"
                  + "".join(f"        {line}\n" for line in text.splitlines()) + "    return dep\n")
        return _files(framework, checks, f"u=Depends(require_login({given}))")
    arg, user, deny = ("", "session.get('user_id')", "abort(401)") if framework == "flask" \
        else ("request, ", "request.user.is_authenticated", "raise PermissionDenied")
    text = body.replace("{U}", user).replace("{D}", deny).replace("request.headers", "session" if not arg else "request.headers")
    checks = ((_F if framework == "flask" else _DJ) + _PRE + f"def require_login({head}):\n    def d(f):\n"
              f"        def w({arg}*a, **k):\n" + "".join(f"            {line}\n" for line in text.splitlines())
              + f"            return f({arg}*a, **k)\n        return w\n    return d\n")
    return _files(framework, checks, f"@require_login({given})\n")


_X = "    if not enabled: raise Off()\n    if not {U}: {D}\n"
_ENDED = {
    "raise-under-a-condition": "try:\n" + _X + "except Off:\n    if CFG: raise",
    "raise-under-a-test-of-the-error": "try:\n" + _X + "except Off as e:\n    if e.args: raise",
    "raise-in-a-loop": "try:\n" + _X + "except Off:\n    for x in request.headers: raise",
    "one-handler-of-two": "try:\n" + _X + "except KeyError:\n    {D}\nexcept Off:\n    if CFG: {D}",
    "own-context-manager": "with quiet():\n" + _X,
    "own-context-class": "with Hush():\n" + _X,
    "finally-returns": "try:\n" + _X + "finally:\n    return 'x'",
    "value-error": "try:\n    if not {U}: raise ValueError\nexcept ValueError:\n    pass",
    "loop-that-may-not-run": "for h in request.headers:\n    if not {U}: {D}",
    "while": "while CFG:\n    if not {U}: {D}\n    break",
    "loop-else": "for h in ('a',):\n    if request.headers.get(h): break\nelse:\n    if not {U}: {D}",
    "loop-left-early": "for h in ('a',):\n    if CFG: break\n    if not {U}: {D}",
    "loop-continued": "for h in ('a',):\n    if CFG: continue\n    if not {U}: {D}",
}
_STILL = {
    "plain": "",
    "reraise": "try:\n    if CFG and not {U}: {D}\nexcept KeyError:\n    raise",
    "handler-denies": "try:\n    if CFG and not {U}: raise Off()\nexcept Off:\n    {D}",
    "handler-denies-both-ways": "try:\n    if CFG and not {U}: raise Off()\nexcept Off:\n    if CFG:\n        {D}\n    else:\n        {D}",
    "handler-returns-an-error": "try:\n    if CFG and not {U}: raise Off()\nexcept Off:\n    return 'no', 403",
    "unrelated-try": "try:\n    n = int('1')\nexcept ValueError:\n    n = 0",
    "own-context-manager-that-reraises": "with session_scope() as s:\n    if CFG and not {U}: {D}",
    "own-context-class-that-reraises": "with Timer():\n    if CFG and not {U}: {D}",
    "library-lock": "import threading\nwith threading.Lock():\n    if CFG and not {U}: {D}",
    "loop-over-written-values": "for h in ('a', 'b'):\n    if CFG and not {U}: {D}",
    "loop-that-may-not-run-after-the-check": "for h in request.headers:\n    if h == 'x': {D}",
}
_FIRST = "if not {U}: {D}\n"


@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
@pytest.mark.parametrize("case", sorted(_ENDED))
def test_a_denial_that_may_be_ended_is_not_proof(tmp_path, framework, case):
    _not_protected(tmp_path, framework, _guarded(framework, _ENDED[case], "enabled=False"))


@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
@pytest.mark.parametrize("case", sorted(_STILL))
def test_a_denial_that_nothing_ends_stays_protected(tmp_path, framework, case):
    files = _guarded(framework, _FIRST + _STILL[case])
    if framework == "fastapi" and case == "handler-returns-an-error":  # a dependency's answer goes to the route
        return _not_protected(tmp_path, framework, files)
    _protected(tmp_path, framework, files)


@pytest.mark.parametrize("handler", ["except ValueError:\n    pass", "finally:\n    return None"])
def test_a_route_for_review_keeps_its_admin_finding(tmp_path, handler):
    app = ("from fastapi import FastAPI, Depends, HTTPException, Request\napp = FastAPI()\n"
           "def require_login(request: Request):\n    try:\n        check(request)\n"
           "        if not request.session.get('user_id'):\n            raise HTTPException(status_code=401)\n"
           + "".join(f"    {line}\n" for line in handler.split("\n"))
           + "def check(request):\n    pass\n"
           "@app.post('/admin/purge', dependencies=[Depends(require_login)])\ndef purge():\n    return 'ok'\n")
    res = run_results(tmp_path, {"app.py": app, "requirements.txt": "fastapi\n"}, ["fastapi"])
    assert [r.meta["auth_state"] for x in res for r in x.routes] == ["unknown"]
    assert {"AUTH-001", "PY-AUTHZ-003"} <= {f.check_id for x in res for f in x.findings}


# -- B-1: a handler that does not deny ends the denial, whatever it catches ------------------------

_NARROW = "import jwt, logging\nlog = logging.getLogger(__name__)\n"
_DECODE = "jwt.decode(request.headers.get('a'), 'k', algorithms=['HS256'])"


def _narrow(framework, body, given="enabled=False", pre=""):
    """`_guarded` with a library's verifier in reach."""
    files = _guarded(framework, body, given)
    name = "svc/views.py" if framework == "django" else "svc/app.py"
    head = _API if framework == "fastapi" else ""
    text = files[name]
    at = text.index("def require_login(") if "def require_login(" in text else len(head)
    files[name] = text[:at] + _NARROW + pre + text[at:]
    return files


_B1_ENDED = {
    "library-error-logged": f"try:\n    {_DECODE}\nexcept jwt.InvalidTokenError:\n    log.warning('anonymous')",
    "header-that-is-missing": "try:\n    uid = int(request.headers['X'])\n    if not {U}: {D}\n"
                              "except (KeyError, ValueError):\n    pass",
    "error-read-only-on-one-path": f"try:\n    {_DECODE}\nexcept jwt.ExpiredSignatureError:\n    if request.headers: {{D}}",
}


def _in_a_helper(framework, body):
    """A check that only calls a helper, whose body is `body`."""
    user, deny = {"flask": ("session.get('user_id')", "abort(401)"),
                  "fastapi": ("request.session.get('user')", "raise HTTPException(401)"),
                  "django": ("request.user.is_authenticated", "raise PermissionDenied")}[framework]
    helper = _NARROW + "def check(request):\n" + "".join(
        f"    {line}\n" for line in body.replace("{U}", user).replace("{D}", deny).splitlines())
    if framework == "fastapi":
        checks = helper + "def need(request: Request):\n    check(request)\n"
    else:
        arg = "" if framework == "flask" else "request"
        checks = ((_F + "from flask import request\n" if framework == "flask" else _DJ) + helper
                  + f"def need(f):\n    @wraps(f)\n    def w({arg}):\n        check({arg or 'request'})\n"
                  f"        return f({arg})\n    return w\n")
    return _files(framework, checks, _USE[framework])


_B1_STILL = {
    "expired-and-invalid": f"try:\n    {_DECODE}\nexcept jwt.ExpiredSignatureError:\n    {{D}}\n"
                           "except jwt.InvalidTokenError:\n    raise\nif not {U}: {D}",
    "returns-401": f"try:\n    {_DECODE}\nexcept jwt.InvalidTokenError:\n    return 'no', 401\nif not {{U}}: {{D}}",
    "redirects": f"try:\n    {_DECODE}\nexcept jwt.InvalidTokenError:\n    return redirect('/login')\nif not {{U}}: {{D}}",
    "logs-then-raises": f"try:\n    {_DECODE}\nexcept jwt.InvalidTokenError:\n    log.warning('bad')\n    raise\n"
                        "if not {U}: {D}",
    "try-finally": "if not {U}: {D}\ntry:\n    if not {U}: {D}\nfinally:\n    log.debug('done')",
    "optional-login-then-check": f"try:\n    who = {_DECODE}\nexcept jwt.InvalidTokenError:\n    who = None\n"
                                 "if not {U}: {D}",
}


@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
@pytest.mark.parametrize("case", sorted(_B1_ENDED))
def test_a_handler_for_one_kind_of_error_ends_a_denial(tmp_path, framework, case):
    _not_protected(tmp_path, framework, _in_a_helper(framework, _B1_ENDED[case]))


@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
@pytest.mark.parametrize("case", sorted(_B1_STILL))
def test_a_handler_that_answers_or_raises_keeps_the_check(tmp_path, framework, case):
    files = _narrow(framework, _B1_STILL[case], "enabled=True")
    if framework == "fastapi" and case in ("returns-401", "redirects"):  # a dependency's answer goes to the route
        return _not_protected(tmp_path, framework, files)
    _protected(tmp_path, framework, files)


_LOADED = ("def load(request):\n    try:\n        request.who = " + _DECODE
           + "\n    except jwt.InvalidTokenError:\n        request.who = None\n")


@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
def test_a_loader_that_sets_nothing_before_a_real_check_stays_protected(tmp_path, framework):
    _protected(tmp_path, framework, _narrow(framework, "load(request)\n" + _FIRST, "enabled=True", _LOADED))


def _loader_hook(framework, catch):
    body = ("    try:\n        request.who = jwt.decode(request.headers.get('a'), 'k', algorithms=['HS256'])\n"
            f"    except {catch}:\n        request.who = None\n")
    if framework == "flask":
        return {"svc/app.py": "from flask import Flask, request\nimport jwt\napp = Flask(__name__)\n"
                              "@app.before_request\ndef load():\n" + body + "@app.route('/p')\ndef p(): return 'x'\n"}
    if framework == "fastapi":
        return {"svc/app.py": _API + "import jwt\napp = FastAPI()\n@app.middleware('http')\n"
                              "async def load(request: Request, call_next):\n" + body
                              + "    return await call_next(request)\n@app.get('/p')\ndef p(): return 'x'\n"}
    return _files(framework, "", "", {
        "svc/settings.py": "ROOT_URLCONF = 'urls'\nMIDDLEWARE = ['mw.G']\n",
        "svc/mw.py": "import jwt\nclass G:\n    def __init__(self, g): self.g = g\n    def __call__(self, request):\n"
                     + body.replace("\n    ", "\n        ").replace("    try", "        try", 1)
                     + "        return self.g(request)\n"})


@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
def test_a_hook_that_only_loads_the_user_is_not_a_login(tmp_path, framework):
    _not_protected(tmp_path, framework, _loader_hook(framework, "jwt.InvalidTokenError"))


def test_a_hook_that_loads_the_user_and_then_checks_stays_protected(tmp_path):
    files = _loader_hook("flask", "jwt.InvalidTokenError")
    files["svc/app.py"] = files["svc/app.py"].replace("from flask import Flask, request", "from flask import Flask, request, abort, g")\
        .replace("request.who = ", "g.user = ").replace("g.user = None\n", "g.user = None\n    if g.user is None: abort(401)\n")
    _protected(tmp_path, "flask", files)


@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
def test_a_check_a_helper_does_under_a_narrow_handler_is_not_proof_in_a_hook(tmp_path, framework):
    helper = ("def check(request):\n    try:\n        uid = int(request.headers['X'])\n"
              "        if not request.session.get('user'): raise PermissionError\n"
              "    except (KeyError, ValueError):\n        pass\n")
    files = _loader_hook(framework, "jwt.InvalidTokenError")
    name = "svc/mw.py" if framework == "django" else "svc/app.py"
    text = files[name]
    start = text.index("    try:") if framework == "flask" else text.index("try:") - 8 if framework == "django" \
        else text.index("    try:")
    end = text.index("request.who = None\n") + len("request.who = None\n")
    at = text.index("class G") if framework == "django" else text.index("app = ")
    files[name] = text[:at] + helper + text[at:start] + ("        " if framework == "django" else "    ") \
        + "check(request)\n" + text[end:]
    _not_protected(tmp_path, framework, files)


# -- B-2: a Django setting taken by name from a file found only by the ending of its path ----------

_LRM = "['django.contrib.auth.middleware.LoginRequiredMiddleware']"
_CONF = {"legacy/common/conf.py": f"MW = {_LRM}\nMIDDLEWARE = {_LRM}\n"
                                  "PERMS = ['rest_framework.permissions.IsAuthenticated']\n"
                                  "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': PERMS}\n"}
_BY_NAME = {
    "add-to-itself": "from common import conf\nMIDDLEWARE = []\nMIDDLEWARE = MIDDLEWARE + conf.MW\n",
    "add-assign": "from common.conf import MW\nMIDDLEWARE = []\nMIDDLEWARE += MW\n",
    "add": "from common.conf import MW\nMIDDLEWARE = [] + MW\n",
    "attribute": "import common.conf\nMIDDLEWARE = common.conf.MIDDLEWARE\n",
    "unpacked": "from common import conf as c\nMIDDLEWARE = [*c.MW]\n",
    "extend": "from common import conf as c\nMIDDLEWARE = []\nMIDDLEWARE.extend(c.MW)\n",
    "rest": "from common import conf as c\nMIDDLEWARE = []\nREST_FRAMEWORK = c.REST_FRAMEWORK\n",
    "rest-unpacked": "from common import conf as c\nMIDDLEWARE = []\nREST_FRAMEWORK = {**c.REST_FRAMEWORK}\n",
}


def _settings(text):
    files = _files("django", "", "", {"svc/settings.py": "ROOT_URLCONF = 'urls'\n" + text, **_CONF})
    if "REST_FRAMEWORK" in text:
        files["svc/urls.py"] = "from django.urls import path\nimport views\nurlpatterns = [path('p', views.P.as_view())]\n"
        files["svc/views.py"] = "from rest_framework.views import APIView\nclass P(APIView):\n    def get(self, request): return None\n"
    return files


@pytest.mark.parametrize("case", sorted(_BY_NAME))
def test_a_setting_taken_by_name_from_a_file_found_by_its_ending_is_unknown(tmp_path, case):
    _not_protected(tmp_path, "django", _settings(_BY_NAME[case]))


@pytest.mark.parametrize("case", sorted(_BY_NAME))
def test_a_setting_taken_by_name_from_a_proven_file_is_read(tmp_path, case):
    files = _settings(_BY_NAME[case])
    files["svc/common/conf.py"] = files.pop("legacy/common/conf.py")
    _protected(tmp_path, "django", files)


# -- B-3: a context manager passes the error on only where that is proven -----------------------

_CMS = ("import contextlib, threading\nfrom contextlib import suppress, nullcontext\nfrom opentelemetry import trace\n"
        "from flask_sqlalchemy import SQLAlchemy\nfrom sqlalchemy.orm import sessionmaker\n"
        "tracer = trace.get_tracer(__name__)\ndb = SQLAlchemy()\nLOCK = threading.Lock()\nSessionLocal = sessionmaker()\n"
        "NOERR = suppress(Exception)\ndef quietly():\n    return suppress(Exception)\n"
        "class Tool:\n    def quiet(self):\n        return suppress(Exception)\ntool = Tool()\n")
_CM_ENDS = {
    "local-name": "cm = suppress(Exception)\nwith cm:\n    if not {U}: {D}",
    "module-constant": "with NOERR:\n    if not {U}: {D}",
    "returns-suppress": "with quietly():\n    if not {U}: {D}",
    "conditional": "with (quietly() if CFG else nullcontext()):\n    if not {U}: {D}",
    "project-object": "with tool.quiet():\n    if not {U}: {D}",
    "unread-name": "with request.thing:\n    if not {U}: {D}",
    "subscript": "with LOCKS['a']:\n    if not {U}: {D}",
}
_CM_STILL = {
    "span": "with tracer.start_as_current_span('a'):\n    if not {U}: {D}",
    "transaction": "with db.session.begin():\n    if not {U}: {D}",
    "lock": "with LOCK:\n    if not {U}: {D}",
    "library-call": "with nullcontext():\n    if not {U}: {D}",
    "file": "with open('a') as fh:\n    if not {U}: {D}",
    "session-factory": "with SessionLocal() as s:\n    if not {U}: {D}",
    "local-session": "s = SessionLocal()\nwith s.begin():\n    if not {U}: {D}",
}


@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
@pytest.mark.parametrize("case", sorted(_CM_ENDS))
def test_a_context_manager_that_is_not_proven_to_pass_the_error_on(tmp_path, framework, case):
    _not_protected(tmp_path, framework, _narrow(framework, _FIRST + _CM_ENDS[case], "enabled=True", _CMS))


@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
@pytest.mark.parametrize("case", sorted(_CM_STILL))
def test_a_library_context_manager_keeps_the_check(tmp_path, framework, case):
    _protected(tmp_path, framework, _narrow(framework, _FIRST + _CM_STILL[case], "enabled=True", _CMS))


# -- B-4: too deep to judge is not proven ----------------------------------------------------------

def _chain(helpers, body):
    return {"svc/app.py": _F + "from flask import Flask\nM = current_app\n" + helpers + "def need(f):\n    @wraps(f)\n"
                          f"    def w(*a, **k):\n        {body}\n        return f(*a, **k)\n    return w\n" + _FAPP
                          + "@app.route('/p')\n@need\ndef p():\n    return 'x'\n"}


_DENY = "    if not session.get('user_id'): abort(401)\n"


def test_a_swallowed_check_two_helpers_down_is_not_proof(tmp_path):
    helpers = ("def low():\n    try:\n    " + _DENY + "    except Exception:\n        pass\n"
               "def chk():\n    if M:\n        low()\n        return\n" + _DENY + "def top():\n    chk()\n")
    _not_protected(tmp_path, "flask", _chain(helpers, "top()"))


def test_a_check_beside_a_call_three_helpers_down_stays_protected(tmp_path):
    helpers = ("def mid():\n" + _DENY + "def chk():\n    if M:\n        mid()\n        return\n" + _DENY
               + "def top():\n    chk()\n")
    _protected(tmp_path, "flask", _chain(helpers, "top()"))


@pytest.mark.parametrize("deep", [1, 2])
def test_a_plain_chain_of_helpers_stays_protected(tmp_path, deep):
    helpers = "def h1():\n" + _DENY + "".join(f"def h{i}():\n    h{i - 1}()\n" for i in range(2, deep + 1))
    _protected(tmp_path, "flask", _chain(helpers, f"h{deep}()"))


# -- B-6: each inner function is judged once ---------------------------------------------------------

@pytest.mark.parametrize("framework", ["flask", "django"])
def test_inner_functions_that_call_each_other_are_judged_once(tmp_path, framework):
    arg, user, deny = ("", "session.get('user_id')", "abort(401)") if framework == "flask" \
        else ("request, ", "request.user.is_authenticated", "raise PermissionDenied")
    inner = f"        def w0({arg}*a, **k): return f({arg}*a, **k)\n" + "".join(
        f"        def w{i}({arg}*a, **k):\n" + "".join(f"            w{j}({arg}*a, **k)\n" for j in range(i))
        + "            return 1\n" for i in range(1, 19))
    checks = ((_F if framework == "flask" else _DJ) + "def require_login(strict=True):\n    def d(f):\n" + inner
              + f"        def ok({arg}*a, **k):\n            if strict and not {user}: {deny}\n"
              + f"            return f({arg}*a, **k)\n        return w18 if settings.DEBUG else ok\n    return d\n")
    start = time.monotonic()
    _not_protected(tmp_path, framework, _files(framework, checks, "@require_login()\n"))
    assert time.monotonic() - start < 4


# -- N-2: a permission class with a docstring, a raise or a plain call ---------------------------

_AUTHED = "return bool(request.user and request.user.is_authenticated)"
_RAISES = "if not request.user.is_authenticated:\n    raise NotAuthenticated()\n"


def _drf(body, method="has_permission"):
    args = "self, request, view" + (", obj" if method == "has_object_permission" else "")
    views = ("from rest_framework.views import APIView\nfrom rest_framework.response import Response\n"
             "from rest_framework.permissions import BasePermission\n"
             "from rest_framework.exceptions import NotAuthenticated\nclass Perm(BasePermission):\n"
             f"    def {method}({args}):\n" + "".join(f"        {line}\n" for line in body.split("\n"))
             + "class P(APIView):\n    permission_classes = [Perm]\n    def post(self, request):\n"
             "        return Response({})\n")
    return {"svc/manage.py": "import django\n", "svc/settings.py": "ROOT_URLCONF = 'urls'\nMIDDLEWARE = []\n",
            "svc/urls.py": "from django.urls import path\nimport views\nurlpatterns = [path('p', views.P.as_view())]\n",
            "svc/views.py": views}


@pytest.mark.parametrize("body", ['"""Only users."""\n' + _AUTHED, _RAISES + "return True", "print('x')\n" + _AUTHED],
                         ids=["docstring", "raise", "call"])
def test_a_permission_class_that_is_read_stays_protected(tmp_path, body):
    _protected(tmp_path, "django", _drf(body))


@pytest.mark.parametrize("body", ['"""Only the owner."""\nreturn obj.owner == request.user',
                                  _RAISES + "return True", "print('x')\nreturn True"],
                         ids=["docstring", "raise", "call"])
def test_a_scan_finishes_on_an_object_permission(tmp_path, body):
    _result(tmp_path, "django", _drf(body, "has_object_permission"))


def test_a_permission_that_swallows_its_own_raise_is_for_review(tmp_path):
    body = ("try:\n    if not request.user.is_authenticated:\n        raise NotAuthenticated()\n"
            "except Exception:\n    pass\nreturn True")
    _not_protected(tmp_path, "django", _drf(body))


# -- N-1, N-3, N-4: a login in a decorator, dependency, helper, hook or middleware ---------------

_WEB3 = ["flask", "fastapi", "django"]
_DENIES = {"flask": "abort(401)", "fastapi": "raise HTTPException(401)", "django": "raise PermissionDenied"}
_USER = {"flask": "session.get('user_id')", "fastapi": "request.session.get('user_id')",
         "django": "request.user.is_authenticated"}
_HEAD = {"flask": _F + "from flask import Flask, request, g\nimport jwt, logging\nlog = logging.getLogger(__name__)\n",
         "fastapi": _API + "import jwt, logging\nlog = logging.getLogger(__name__)\n",
         "django": _DJ + "from django.http import HttpResponse\nimport jwt, logging\nlog = logging.getLogger(__name__)\n"}
_TOKEN_CALL = "jwt.decode(request.headers.get('Authorization', ''), 'k', algorithms=['HS256'])"


def _indent(body, n):
    return "".join(" " * n + line + "\n" for line in body.split("\n"))


def _login(framework, place, body, pre=""):
    """One route `p` guarded by `body`, written in a decorator or dependency, in a helper such a guard or a hook
    calls, or in a hook or middleware. `pre` is module code before it."""
    body, pre = (s.replace("{JW}", _TOKEN_CALL).replace("{D}", _DENIES[framework]).replace("{U}", _USER[framework])
                 for s in (body, pre))
    arg = "" if framework == "flask" else "request"
    typed = "request: Request" if framework == "fastapi" else arg
    if place.startswith("help-"):
        pre, body = pre + f"def load({typed}):\n" + _indent(body, 4), f"load({arg})"
        place = place[5:]
    head = _HEAD[framework] + pre
    if place == "guard":
        if framework == "fastapi":
            return _files(framework, pre.join([_HEAD[framework][len(_API):], ""]) + "def need(request: Request):\n"
                          + _indent(body, 4) + "    return None\n", "user=Depends(need)")
        passed = "request, *a, **k" if framework == "django" else "*a, **k"
        checks = (head[len(_F if framework == "flask" else _DJ):] + "def need(f):\n    @wraps(f)\n"
                  f"    def w({passed}):\n" + _indent(body, 8) + f"        return f({passed})\n    return w\n")
        return _files(framework, (_F if framework == "flask" else _DJ) + checks, "@need\n")
    if framework == "flask":
        return {"svc/app.py": head + _FAPP + "@app.before_request\ndef gate():\n" + _indent(body, 4)
                              + "@app.route('/p')\ndef p():\n    return 'x'\n"}
    if framework == "fastapi":
        return {"svc/app.py": head + "app = FastAPI()\n@app.middleware('http')\n"
                              "async def gate(request: Request, call_next):\n" + _indent(body, 4)
                              + "    return await call_next(request)\n@app.get('/p')\ndef p():\n    return 'x'\n"}
    files = _files(framework, "", "")
    files["svc/settings.py"] = "ROOT_URLCONF = 'urls'\nMIDDLEWARE = ['mw.Gate']\n"
    files["svc/mw.py"] = (head + "class Gate:\n    def __init__(self, get_response):\n"
                          "        self.get_response = get_response\n    def __call__(self, request):\n"
                          + _indent(body, 8) + "        return self.get_response(request)\n")
    return files


_SOFT = "try:\n    {JW}\nexcept jwt.InvalidTokenError:\n    pass"
_IN = _indent(_SOFT, 4)
_INNER_TRY = {
    "outer-finally": f"try:\n{_IN}finally:\n    log.info('done')",
    "outer-raises": f"try:\n{_IN}except Exception:\n    log.exception('x')\n    raise",
    "outer-else": f"try:\n    n = 1\nexcept ValueError:\n    raise\nelse:\n{_IN}",
    "in-handler": f"try:\n    log.info('x')\nexcept ValueError:\n{_IN}",
    "in-finally": f"try:\n    log.info('x')\nfinally:\n{_IN}",
    "under-if": f"try:\n    if request.headers.get('Authorization'):\n{_indent(_SOFT, 8)}finally:\n    log.info('x')",
    "return-none": "try:\n    try:\n        return {JW}\n    except jwt.InvalidTokenError:\n        return None\n"
                   "finally:\n    log.info('x')",
    "two-deep": f"try:\n    try:\n{_indent(_SOFT, 8)}    finally:\n        log.info('a')\nfinally:\n    log.info('b')",
}
_PLACES = ["guard", "help-guard", "hook", "help-hook"]


@pytest.mark.parametrize("framework", _WEB3)
@pytest.mark.parametrize("place", _PLACES)
@pytest.mark.parametrize("case", sorted(_INNER_TRY))
def test_a_login_swallowed_by_an_inner_try_is_for_review(tmp_path, framework, place, case):
    _not_protected(tmp_path, framework, _login(framework, place, _INNER_TRY[case]))


_TWO = "try:\n    {JW}\nexcept jwt.ExpiredSignatureError:\n    %s\nexcept jwt.InvalidTokenError:\n    %s"
_ONE_LETS_THROUGH = {
    "second-passes": _TWO % ("{D}", "log.info('anon')"),
    "first-passes": _TWO % ("log.info('old')", "{D}"),
    "denies-through-a-function": _TWO % ("deny()", "log.info('anon')"),
}
_DENY_FN = {"flask": "def deny():\n    abort(401)\n", "fastapi": "def deny():\n    raise HTTPException(401)\n",
            "django": "def deny():\n    raise PermissionDenied\n"}
_ALL_DENY = {
    "two": _TWO % ("{D}", "{D}"),
    "raise-again": _TWO % ("{D}", "raise"),
    "functions": _TWO % ("deny()", "raise"),
}


@pytest.mark.parametrize("framework", _WEB3)
@pytest.mark.parametrize("place", ["hook", "help-hook", "help-guard"])
@pytest.mark.parametrize("case", sorted(_ONE_LETS_THROUGH))
def test_a_denial_in_one_handler_while_another_lets_through(tmp_path, framework, place, case):
    _not_protected(tmp_path, framework, _login(framework, place, _ONE_LETS_THROUGH[case], _DENY_FN[framework]))


@pytest.mark.parametrize("framework", _WEB3)
@pytest.mark.parametrize("place", ["hook", "help-hook", "help-guard"])
@pytest.mark.parametrize("case", sorted(_ALL_DENY))
def test_handlers_that_all_deny_stay_protected(tmp_path, framework, place, case):
    _protected(tmp_path, framework, _login(framework, place, _ALL_DENY[case], _DENY_FN[framework]))


_OWN_SWALLOWED = {
    "broad": "try:\n    if not {U}: {D}\nexcept Exception:\n    pass",
    "narrow-raise": "try:\n    if not {U}: raise ValueError\nexcept ValueError:\n    pass",
    "finally-returns": "try:\n    if not {U}: {D}\nfinally:\n    return",
}


@pytest.mark.parametrize("framework", _WEB3)
@pytest.mark.parametrize("case", sorted(_OWN_SWALLOWED))
def test_a_helper_that_swallows_its_check_gives_a_hook_nothing(tmp_path, framework, case):
    _not_protected(tmp_path, framework, _login(framework, "help-hook", _OWN_SWALLOWED[case]))


_HELPER_WITH_TRY = {
    "handlers-deny": "try:\n    if not {U}: {D}\nexcept KeyError:\n    {D}",
    "try-finally": "try:\n    if not {U}: {D}\nfinally:\n    log.info('x')",
    "log-then-raise": "try:\n    if not {U}: {D}\nexcept Exception:\n    log.exception('x')\n    raise",
    "unrelated-try": "try:\n    n = int('1')\nexcept ValueError:\n    n = 0\nif not {U}: {D}",
    "unrelated-broad": "try:\n    log.info('x')\nexcept Exception:\n    pass\nif not {U}: {D}",
}


@pytest.mark.parametrize("framework", _WEB3)
@pytest.mark.parametrize("case", sorted(_HELPER_WITH_TRY))
def test_a_correct_helper_with_a_try_stays_protected_from_a_hook(tmp_path, framework, case):
    _protected(tmp_path, framework, _login(framework, "help-hook", _HELPER_WITH_TRY[case]))


@pytest.mark.parametrize("framework", _WEB3)
def test_a_second_login_in_the_only_handler_is_still_heard(tmp_path, framework):
    fallback = "def key():\n    if not {U}: {D}\n"
    body = "try:\n    check_token()\nexcept jwt.InvalidTokenError:\n    key()"
    pre = "def check_token():\n    jwt.decode('t', 'k', algorithms=['HS256'])\n" + fallback
    _protected(tmp_path, framework, _login(framework, "help-guard", body, pre))


@pytest.mark.parametrize("framework", _WEB3)
def test_a_helper_that_suppresses_its_check_gives_a_hook_nothing(tmp_path, framework):
    body = "with suppress(Exception):\n    if not {U}: {D}"
    _not_protected(tmp_path, framework, _login(framework, "help-hook", body, "from contextlib import suppress\n"))


@pytest.mark.parametrize("framework", _WEB3)
def test_a_correct_helper_beside_a_suppressed_call_stays_protected(tmp_path, framework):
    body = "with suppress(Exception):\n    note()\nif not {U}: {D}"
    pre = "from contextlib import suppress\ndef note():\n    log.info('x')\n"
    _protected(tmp_path, framework, _login(framework, "help-hook", body, pre))


# -- F-1: a middleware class whose own method swallows the check ----------------------------------

_MW = ("import jwt, logging\nfrom contextlib import suppress\nfrom fastapi import FastAPI, HTTPException, Request\n"
       "from starlette.middleware.base import BaseHTTPMiddleware\nlog = logging.getLogger(__name__)\n")
_JWT = "jwt.decode(request.headers['a'], 'k', algorithms=['HS256'])"
_SESS = "if not request.session.get('user'): raise HTTPException(401)"


def _method(name, body, kind="async "):
    return f"    {kind}def {name}(self, request):\n" + _indent(body, 8)


def _dispatch(body):
    return ("    async def dispatch(self, request, call_next):\n" + _indent(body, 8)
            + "        return await call_next(request)\n")


def _mw(cls, pre="", base="(BaseHTTPMiddleware)"):
    return {"svc/app.py": _MW + pre + f"class Gate{base}:\n" + cls + "app = FastAPI()\napp.add_middleware(Gate)\n"
                          "@app.get('/p')\ndef p():\n    return 'x'\n"}


def _loads(body, kind="async "):
    call = "await self.load(request)" if kind else "self.load(request)"
    return _mw(_dispatch(call) + _method("load", body, kind))


_BROAD = "try:\n    " + _JWT + "\nexcept Exception:\n    log.info('x')"
_ASGI = ("    def __init__(self, app):\n        self.app = app\n    async def __call__(self, scope, receive, send):\n"
         "        request = Request(scope)\n")
_OPEN_METHOD = {
    "broad": _loads(_BROAD),
    "sync": _loads(_BROAD, ""),
    "session": _loads("try:\n    " + _SESS + "\nexcept Exception:\n    log.info('x')"),
    "suppress": _loads("with suppress(Exception):\n    " + _JWT),
    "deeper": _mw(_dispatch("await self.load(request)") + _method("load", "await self.read(request)")
                  + _method("read", _BROAD)),
    "one-handler-lets-through": _loads("try:\n    " + _JWT + "\nexcept jwt.ExpiredSignatureError:\n"
                                       "    raise HTTPException(401)\nexcept jwt.InvalidTokenError:\n"
                                       "    request.state.user = None"),
    "named-authenticate": _mw(_dispatch("await self.authenticate(request)") + _method(
        "authenticate", "try:\n    " + _JWT + "\nexcept jwt.InvalidTokenError:\n    pass")),
    "plain-asgi": _mw(_ASGI + "        self.load(request)\n        await self.app(scope, receive, send)\n"
                      + _method("load", _BROAD, ""), base=""),
    "inherited-dispatch": _mw("    pass\n", "class Base(BaseHTTPMiddleware):\n" + _dispatch("await self.load(request)")
                              + _method("load", _BROAD), "(Base)"),
    # Neither `dispatch` nor `__call__`: what the whole class calls is still looked at.
    "neither-method": _mw(_method("process_request", "check(request)", ""),
                          "def check(request):\n    try:\n        " + _JWT + "\n    except Exception:\n        pass\n", ""),
}
_CHECKED_METHOD = {
    "handlers-deny": _loads("try:\n    " + _JWT + "\nexcept jwt.ExpiredSignatureError:\n    raise HTTPException(401)\n"
                            "except Exception:\n    raise HTTPException(401)"),
    "log-then-raise": _loads("try:\n    " + _JWT + "\nexcept Exception:\n    log.info('x')\n    raise"),
    "deny-if-missing": _loads(_SESS),
    "touch-after": _loads(_SESS + "\ntry:\n    log.info('x')\nexcept Exception:\n    pass"),
    "exempt-path": _mw(_dispatch("if request.url.path != '/health':\n    await self.load(request)")
                       + _method("load", _SESS)),
    "in-dispatch": _mw(_dispatch(_SESS)),
    "plain-call": _mw("    async def __call__(self, request):\n        " + _SESS + "\n", base=""),
}


@pytest.mark.parametrize("case", sorted(_OPEN_METHOD))
def test_a_middleware_method_that_swallows_its_check_is_not_proof(tmp_path, case):
    _not_protected(tmp_path, "fastapi", _OPEN_METHOD[case])


@pytest.mark.parametrize("case", sorted(_CHECKED_METHOD))
def test_a_correct_middleware_method_stays_protected(tmp_path, case):
    _protected(tmp_path, "fastapi", _CHECKED_METHOD[case])


# -- a check that is made by a call, handed back by a decorator, and may be ended ---------------

_OFF = "import settings\nCFG = settings.CFG\nclass Off(Exception):\n    pass\n"
_SWALLOWED = {
    "nested-try": "try:\n    try:\n        if not {U}: {D}\n    finally:\n        pass\nexcept Exception:\n    pass",
    "mixed-handlers": "try:\n    if not {U}: raise Off()\nexcept KeyError:\n    {D}\nexcept Off:\n    pass",
    "helper": "helper(request)",
}
_CHECKS = {"plain": "if not {U}: {D}", "good-helper": "sound(request)", "handlers-deny":
           "if not {U}: {D}\ntry:\n    try:\n        if CFG: raise Off()\n    finally:\n        pass\nexcept Off:\n    {D}"}


def _fill(framework, text, depth):
    user, deny = {"flask": ("session.get('user_id')", "abort(401)"),
                  "fastapi": ("request.session.get('user')", "raise HTTPException(401)"),
                  "django": ("request.user.is_authenticated", "raise PermissionDenied")}[framework]
    return "".join("    " * depth + line.replace("{U}", user).replace("{D}", deny) + "\n" for line in text.splitlines())


def _helpers(framework):
    head = {"flask": _F + "from flask import request\n", "fastapi": "", "django": _DJ}[framework]
    return (head + _OFF
            + "def helper(request):\n" + _fill(framework, "try:\n    if not {U}: {D}\nexcept Exception:\n    pass", 1)
            + "def sound(request):\n" + _fill(framework, "if not {U}: {D}", 1))


def _made(framework, kind, body):
    """A login check made by a call of a function or a class, and what uses it on the route."""
    pre = _helpers(framework)
    if framework == "fastapi":
        if kind == "function":
            made = "def require(role):\n    def dep(request: Request):\n" + _fill(framework, body, 2) + "    return dep\n"
        else:
            made = ("class require:\n    def __init__(self, role):\n        self.role = role\n"
                    "    def __call__(self, request: Request):\n" + _fill(framework, body, 2))
        return _files(framework, pre + made, "u=Depends(require('x'))")
    arg = "" if framework == "flask" else "request, "
    if kind == "function":
        made = ("def require(role):\n    def d(f):\n" + f"        def w({arg}*a, **k):\n" + _fill(framework, body, 3)
                + f"            return f({arg}*a, **k)\n        return w\n    return d\n")
    else:
        made = ("class require:\n    def __init__(self, role):\n        self.role = role\n    def __call__(self, f):\n"
                + f"        def w({arg}*a, **k):\n" + _fill(framework, body, 3)
                + f"            return f({arg}*a, **k)\n        return w\n")
    return _files(framework, pre + made, "@require('x')\n")


@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
@pytest.mark.parametrize("kind", ["function", "class"])
@pytest.mark.parametrize("case", sorted(_SWALLOWED))
def test_a_made_check_that_may_be_ended_is_not_proof(tmp_path, framework, kind, case):
    _not_protected(tmp_path, framework, _made(framework, kind, _SWALLOWED[case]))


@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
@pytest.mark.parametrize("kind", ["function", "class"])
@pytest.mark.parametrize("case", sorted(_CHECKS))
def test_a_made_check_that_nothing_ends_stays_protected(tmp_path, framework, kind, case):
    _protected(tmp_path, framework, _made(framework, kind, _CHECKS[case]))


def _switched(framework, body, tail):
    """A login decorator, or for FastAPI a dependency factory, that hands back something else on a setting."""
    pre = _helpers(framework)
    if framework == "fastapi":
        made = ("def require():\n    def dep(request: Request):\n" + _fill(framework, body, 2)
                + "    def other(request: Request):\n" + _fill(framework, "if not {U}: {D}", 2) + f"    {tail}\n")
        return _files(framework, pre + made, "u=Depends(require())")
    arg = "" if framework == "flask" else "request, "
    made = ("def need(f):\n" + f"    def dep({arg}*a, **k):\n" + _fill(framework, body, 2)
            + f"        return f({arg}*a, **k)\n" + f"    def other({arg}*a, **k):\n"
            + _fill(framework, "if not {U}: {D}", 2) + f"        return f({arg}*a, **k)\n    {tail}\n")
    return _files(framework, pre + made, "@need\n")


_TAILS = {"bare": "if settings.DEBUG:\n        return {BARE}\n    return dep",
          "either": "return other if settings.DEBUG else dep", "only": "return dep"}


@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
@pytest.mark.parametrize("tail", sorted(_TAILS))
@pytest.mark.parametrize("case", sorted(_SWALLOWED))
def test_a_check_handed_back_on_a_setting_that_may_be_ended(tmp_path, framework, tail, case):
    text = _TAILS[tail].replace("{BARE}", "lambda: None" if framework == "fastapi" else "f")
    _not_protected(tmp_path, framework, _switched(framework, _SWALLOWED[case], text))


@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
def test_a_check_handed_back_that_nothing_ends_stays_protected(tmp_path, framework):
    _protected(tmp_path, framework, _switched(framework, "if not {U}: {D}", _TAILS["only"]))


def _hooked(framework, kind, body, call):
    """A hook or a middleware class's own method that runs a check made by a call."""
    pre = _helpers(framework)
    if kind == "function":
        pre += "def require(role):\n    def dep(request):\n" + _fill(framework, body, 2) + "    return dep\n"
    else:
        pre += ("class require:\n    def __init__(self, role):\n        self.role = role\n"
                "    def __call__(self, request):\n" + _fill(framework, body, 2))
    pre += "check = require('x')\n"
    if framework == "flask":
        return {"svc/app.py": "from flask import Flask\n" + pre + _FAPP + "@app.before_request\ndef gate():\n"
                              f"    {call}\n@app.route('/p')\ndef p():\n    return 'x'\n"}
    if framework == "fastapi":
        return _mw(_dispatch("self.load(request)") + _method("load", call), pre)
    return _files(framework, "", "", {
        "svc/settings.py": "ROOT_URLCONF = 'urls'\nMIDDLEWARE = ['mw.G']\n",
        "svc/mw.py": pre + "class G:\n    def __init__(self, g): self.g = g\n    def load(self, request):\n"
                     f"        {call}\n    def __call__(self, request):\n        self.load(request)\n"
                     "        return self.g(request)\n"})


_CALLS = {"named": "check(request)", "inline": "require('x')(request)"}


@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
@pytest.mark.parametrize("kind", ["function", "class"])
@pytest.mark.parametrize("call", sorted(_CALLS))
@pytest.mark.parametrize("case", sorted(_SWALLOWED))
def test_a_hook_that_runs_a_made_check_that_may_be_ended(tmp_path, framework, kind, call, case):
    _not_protected(tmp_path, framework, _hooked(framework, kind, _SWALLOWED[case], _CALLS[call]))


# A real check made by a class, or held under a name, is for review in a hook on either branch alone.
@pytest.mark.parametrize("framework", ["flask", "fastapi", "django"])
def test_a_hook_that_runs_a_made_check_that_nothing_ends(tmp_path, framework):
    _protected(tmp_path, framework, _hooked(framework, "function", "if not {U}: {D}", _CALLS["inline"]))


def test_helpers_that_call_each_other_are_judged_in_time(tmp_path):
    helpers = "".join(f"def h{i}(x):\n" + "".join(f"    h{j}(x)\n" for j in range(40) if j != i)
                      + "    if not x: abort(401)\n" for i in range(40))
    inner = "".join(f"    def i{i}(*a):\n" + "".join(f"        i{j}(*a)\n" for j in range(20) if j != i)
                    + "        h0(session.get('user_id'))\n        return f(*a)\n" for i in range(20))
    files = _files("flask", _F + helpers + "def need(f):\n" + inner + "    return i0\n", "@need\n")
    start = time.time()
    _result(tmp_path, "flask", files)
    assert time.time() - start < 60
