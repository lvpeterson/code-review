"""A check called with arguments protects only when that is proven: it denies on its whole body with every
branch on a setting kept as taken or not, or every such test is computed from the literals at the call.

`MAIN` holds what the scanner on the main branch reports for the same trees (rules on arguments absent): a
finding it reports may drop to REVIEW here, it never disappears."""
import pytest

from pytaint import run_results

_FL = ("from flask import Flask, abort, request, g, redirect\nfrom flask.views import MethodView\n"
       "from flask_login import login_required, current_user\n"
       "from flask_jwt_extended import verify_jwt_in_request\nfrom functools import wraps\nimport settings\n"
       "from models import User\napp = Flask(__name__)\n")
_FA = ("from fastapi import FastAPI, Depends, HTTPException, Request, Header\n"
       "from fastapi.security import OAuth2PasswordBearer\nfrom functools import wraps\nimport jwt\n"
       "import settings\nfrom models import db, User\napp = FastAPI()\n"
       "oauth = OAuth2PasswordBearer(tokenUrl='t', auto_error=False)\n")
_DJ = ("from django.core.exceptions import PermissionDenied\nfrom django.http import HttpResponse, JsonResponse\n"
       "from django.shortcuts import redirect\nfrom django.conf import settings\n"
       "from django.utils.decorators import method_decorator\nfrom django.views import View\n"
       "from functools import wraps\nfrom models import User\n")
_FL_MODEL = ("from flask_sqlalchemy import SQLAlchemy\ndb = SQLAlchemy()\nclass User(db.Model):\n"
             "    id = db.Column(db.Integer)\n    email = db.Column(db.String)\n    phone = db.Column(db.String)\n")
_FA_MODEL = ("from sqlalchemy.orm import declarative_base\nfrom sqlalchemy import Column, Integer, String\n"
             "Base = declarative_base()\nclass User(Base):\n    __tablename__ = 'u'\n"
             "    id = Column(Integer, primary_key=True)\n    email = Column(String)\n    phone = Column(String)\n")
_DJ_MODEL = "from django.db import models\nclass User(models.Model):\n    email = models.TextField()\n" \
            "    phone = models.TextField()\n"

_PATH = "/admin/users"
_FL_VIEW = f"@app.route('{_PATH}', methods=['POST'])\ndef p(): return 'x'\n"
_FL_LOOKUP = (f"@app.route('{_PATH}', methods=['POST'])\ndef p():\n"
              "    u = User.query.filter_by(email=request.args['email']).first()\n    return {'phone': u.phone}\n")
_FA_VIEW = f"@app.post('{_PATH}')\ndef p(): return 1\n"
_FA_LOOKUP = (f"@app.post('{_PATH}')\ndef p(email: str):\n"
              "    u = db.query(User).filter(User.email == email).first()\n    return {'phone': u.phone}\n")
_DJ_VIEW = "def d(request): return HttpResponse('x')\n"
_DJ_LOOKUP = ("def d(request):\n    u = User.objects.get(email=request.GET['email'])\n"
              "    return JsonResponse({'phone': u.phone})\n")


def _flask(body, view=_FL_VIEW):
    return "flask", {"requirements.txt": "flask\n", "models.py": _FL_MODEL, "app.py": _FL + body + view}


def _fastapi(body, view=_FA_VIEW):
    return "fastapi", {"requirements.txt": "fastapi\n", "models.py": _FA_MODEL, "app.py": _FA + body + view}


def _on_dep(body, dep):
    return _fastapi(body, f"@app.post('{_PATH}')\ndef p(u=Depends({dep})): return 1\n")


def _django(views, urls="path('admin/users', views.d)", extra=None):
    return "django", {"requirements.txt": "django\n", "manage.py": "import django\n", "models.py": _DJ_MODEL,
                      "urls.py": f"from django.urls import path\nimport views\nurlpatterns = [{urls}]\n",
                      "views.py": _DJ + views, **(extra or {})}


def _middleware(check, call, view=_DJ_VIEW, hook="__call__"):
    entry = ("    def __call__(self, request):\n" f"        {call}\n        return self.get_response(request)\n"
             if hook == "__call__" else
             "    def __call__(self, request): return self.get_response(request)\n"
             f"    def process_view(self, request, *a):\n        {call}\n")
    mw = ("from django.conf import settings\nfrom django.core.exceptions import PermissionDenied\n"
          "from django.shortcuts import redirect\nAUTH_ON = True\ndef strict_mode(): return True\n" + check +
          "class AuthMw:\n    def __init__(self, get_response): self.get_response = get_response\n" + entry)
    return _django(view, extra={"mw.py": mw, "settings.py": "MIDDLEWARE = ['mw.AuthMw']\nROOT_URLCONF = 'urls'\n"})


def _fa_middleware(check, call, view=_FA_VIEW):
    return _fastapi(check + "@app.middleware('http')\nasync def mw(request: Request, call_next):\n"
                    f"    {call}\n    return await call_next(request)\n", view)


def _hook(check, call, view=_FL_VIEW):
    return _flask(check + f"@app.before_request\ndef gate():\n    {call}\n", view)


# -- N1: a branch on an unread setting may let the request through ---------------------

_LOAD = ("def load(t, anon=False):\n    try: c = jwt.decode(t, KEY, algorithms=['HS256'])\n"
         "    except jwt.PyJWTError:\n        if anon: return None\n        raise HTTPException(401)\n    return c\n")
_FL_LOAD = ("def load(anon=False):\n    try: verify_jwt_in_request()\n    except Exception:\n"
            "        if anon: return None\n        abort(401)\n")
_DJ_LOAD = ("def load(request, anon=False):\n    if not request.user.is_authenticated:\n"
            "        if anon: return None\n        raise PermissionDenied()\n")

N1 = {
    "fastapi_dep": _on_dep(_LOAD + "def cur(t=Depends(oauth)): return load(t, anon=settings.ANON)\n", "cur"),
    "fastapi_factory": _on_dep(_LOAD + "def mk(anon):\n    def dep(t=Depends(oauth)): return load(t, anon)\n"
                               "    return dep\n", "mk(anon=settings.ANON)"),
    "fastapi_guest": _on_dep(
        "def check(t, anon=False):\n    u = db.query(User).filter(User.token == t).first()\n"
        "    if u is None and anon: u = GUEST\n    if u is None: raise HTTPException(401)\n    return u\n"
        "def cur(t=Depends(oauth)): return check(t, anon=settings.ANON)\n", "cur"),
    "flask_wrapper": _flask(_FL_LOAD + "def lr(f):\n    @wraps(f)\n    def w(*a, **k):\n        load(anon=settings.ANON)\n"
                            "        return f(*a, **k)\n    return w\n",
                            f"@app.route('{_PATH}', methods=['POST'])\n@lr\ndef p(): return 'x'\n"),
    "django_wrapper": _django(_DJ_LOAD + "def lr(f):\n    @wraps(f)\n    def w(request, *a, **k):\n"
                              "        load(request, anon=settings.ANON)\n        return f(request, *a, **k)\n"
                              "    return w\n@lr\n" + _DJ_VIEW),
}

# -- N2: the arguments of a decorator, alias or urls.py wrapper are read ----------------

_REQ = ("def require(on=True):\n    def deco(f):\n        if not on: return f\n        @wraps(f)\n"
        "        def w(request, *a, **k):\n            if not request.user.is_authenticated: raise PermissionDenied()\n"
        "            return f(request, *a, **k)\n        return w\n    return deco\n")
_GET_USER = ("def get_user(optional=False):\n    def maybe(t=Depends(oauth)): return t\n"
             "    def strict(t=Depends(oauth)):\n        if not t: raise HTTPException(401)\n        return t\n"
             "    if optional: return maybe\n    return strict\n")
_FA_REQ = ("def require(on=True):\n    def deco(f):\n        if not on: return f\n        @wraps(f)\n"
           "        def w(request: Request):\n            if not request.headers.get('x'): raise HTTPException(401)\n"
           "            return f(request)\n        return w\n    return deco\n")


def _decorated(call):
    return _django(_REQ + f"{call}\n" + _DJ_VIEW)


N2 = {
    "django_false": _decorated("@require(on=False)"),
    "django_positional": _decorated("@require(False)"),
    "django_setting": _decorated("@require(on=settings.AUTH_ON)"),
    "django_default": _django(_REQ.replace("on=True", "on=False") + "@require()\n" + _DJ_VIEW),
    "django_method_decorator": _django(
        _REQ + "@method_decorator(require(on=False), name='dispatch')\nclass X(View):\n"
        "    def get(self, request): return HttpResponse('x')\n", "path('admin/users', views.X.as_view())"),
    "django_urls": _django(_REQ + _DJ_VIEW, "path('admin/users', views.require(on=False)(views.d))"),
    "fastapi_stacked": _fastapi(_FA_REQ, f"@app.post('{_PATH}')\n@require(on=False)\ndef p(request: Request): return 1\n"),
    "fastapi_alias": _on_dep(_GET_USER + "optional_user = get_user(optional=True)\n", "optional_user"),
}

# -- N3, N4: a test of request data, and anything computed from a switch, is a switch ----

_CHECK = "def check(strict=True):\n    if strict and not current_user.is_authenticated: abort(401)\n"

N3 = {name: _hook(_CHECK, call) for name, call in {
    "method_ne": "check(strict=request.method != 'GET')",
    "method_eq": "check(strict=request.method == 'POST')",
    "header": "check(strict=not request.headers.get('X-Internal'))",
    "attribute": "check(strict=request.is_json)",
    "local": "s = request.path.startswith('/admin')\n    check(s)",
}.items()}
N3["helper"] = _hook(_CHECK + "def writes(): return request.method != 'GET'\n", "check(writes())")
N3["verify"] = _hook("def check(strict=True):\n    if strict: verify_jwt_in_request()\n",
                     "check(request.method != 'GET')")
N3["django_middleware"] = _middleware(
    "def check(request, strict=True):\n    if strict and not request.user.is_authenticated: raise PermissionDenied()\n",
    "check(request, strict=request.method != 'GET')")

_DENY = " and not current_user.is_authenticated: abort(401)\n"
N4 = {
    "helper": _hook("def needs(mode): return mode == 'closed'\ndef check(mode='closed'):\n    if needs(mode)" + _DENY,
                    "check('open')"),
    "lookup": _hook("RULES = {'open': False}\ndef check(mode='closed'):\n    need = RULES.get(mode)\n    if need" + _DENY,
                    "check('open')"),
    "local": _hook("def check(strict=True):\n    ok = current_user.is_authenticated or not strict\n"
                   "    if not ok: abort(401)\n", "check(False)"),
    "loop": _hook("def check(*perms):\n    for p in perms:\n        if not current_user.is_authenticated: abort(403)\n",
                  "check()"),
    "all": _hook("def check(perms=()):\n    if not all(current_user.can(p) for p in perms): abort(403)\n", "check()"),
}

# -- N5: a verifier whose failure is swallowed does not count in a hook or middleware ----

_SWALLOW = ("def load(strict=True):\n    try: verify_jwt_in_request()\n    except Exception:\n"
            "        if strict: abort(401)\n")
_TOKEN = ("def load(t, strict=True):\n    try: jwt.decode(t, KEY, algorithms=['HS256'])\n    except Exception:\n"
          "        if strict: raise HTTPException(401)\n")

N5 = {
    "flask_off": _hook(_SWALLOW, "load(strict=False)"),
    "flask_setting": _hook(_SWALLOW, "load(strict=settings.STRICT)"),
    "flask_no_parameter": _hook("def load():\n    try: verify_jwt_in_request()\n    except Exception:\n        pass\n",
                                "load()"),
    "fastapi_middleware": _fa_middleware(_TOKEN, "load(request.headers.get('x'), strict=False)"),
    "django_middleware": _middleware(
        "def load(request, strict=True):\n    try: verify_token(request)\n    except Exception:\n"
        "        if strict: raise PermissionDenied()\n", "load(request, strict=False)"),
}

# -- N6: a route no longer protected keeps the role question ------------------------------

_MW_CHECK = ("def check(request, strict=True):\n"
             "    if strict and not request.user.is_authenticated: raise PermissionDenied()\n")
_FA_CHECK = ("def check(request, strict=True):\n"
             "    if strict and not request.headers.get('x'): raise HTTPException(401)\n")

N6 = {
    "django_middleware": _middleware(_MW_CHECK, "check(request, strict=settings.STRICT)"),
    "fastapi_middleware": _fa_middleware(_FA_CHECK, "check(request, settings.STRICT)"),
    "fastapi_factory": _on_dep(_GET_USER.replace("optional=False", "optional=True"), "get_user(optional=settings.OPT)"),
    "flask_wrapper": _flask(_SWALLOW + "def lr(f):\n    @wraps(f)\n    def w(*a, **k):\n        load(strict=False)\n"
                            "        return f(*a, **k)\n    return w\n",
                            f"@app.route('{_PATH}', methods=['POST'])\n@lr\ndef p(): return 'x'\n"),
    "flask_hook_optional": _hook("", "verify_jwt_in_request(optional=True)\n    if g.banned: abort(403)"),
}

# -- N7, N9: the object finding stays ------------------------------------------------------

N7 = {
    "django_middleware": _middleware(_MW_CHECK, "check(request, strict=settings.STRICT)", _DJ_LOOKUP),
    "fastapi_middleware": _fa_middleware(_FA_CHECK, "check(request, settings.STRICT)", _FA_LOOKUP),
    "flask_hook_optional": _hook("", "verify_jwt_in_request(optional=True)", _FL_LOOKUP),
    "flask_diamond": _flask(
        "class S(MethodView): decorators = [login_required]\nclass P(S): page = 1\nclass O(S): decorators = []\n"
        "class R(P, O):\n    def post(self):\n        u = User.query.filter_by(email=request.args['email']).first()\n"
        "        return {'phone': u.phone}\n", f"app.add_url_rule('{_PATH}', view_func=R.as_view('r'))\n"),
}

N9 = {
    "fastapi_lookup": _on_dep(
        "def check(t, strict=True):\n    if strict:\n        u = db.query(User).filter(User.token == t).first()\n"
        "        if u is None: raise HTTPException(401)\ndef cur(t=Depends(oauth)): check(t, settings.STRICT)\n", "cur"),
}

# -- N8: enforced middleware is never certain "no authentication" ---------------------------

_ENABLED = ("def check(request, enabled=True):\n"
            "    if enabled and not request.user.is_authenticated: raise PermissionDenied()\n")

N8 = {f"django_{name}": _middleware(_ENABLED, f"check(request, enabled={value})") for name, value in {
    "setting": "settings.AUTH_ENABLED", "constant": "AUTH_ON", "helper": "strict_mode()"}.items()}
N8["django_process_view"] = _middleware(_ENABLED, "check(request, enabled=settings.AUTH_ENABLED)", hook="process_view")
N8["django_key"] = _middleware(
    "def check(k, key):\n    if key and k != key: raise PermissionDenied()\n",
    "check(request.headers.get('x'), settings.KEY)")
N8["django_redirect"] = _middleware(
    "def check(user, url=None):\n    if not user.is_authenticated:\n        if url: return redirect(url)\n"
    "        raise PermissionDenied()\n", "check(request.user, '/login/')")
N8["django_mixin"] = _django(
    _ENABLED + "class M:\n    def dispatch(self, request, *a, **k):\n        check(request, enabled=settings.AUTH_ENABLED)\n"
    "        return super().dispatch(request, *a, **k)\nclass X(M, View):\n"
    "    def get(self, request): return HttpResponse('x')\n", "path('admin/users', views.X.as_view())")
N8["fastapi_middleware"] = _fa_middleware(_FA_CHECK, "check(request, strict=settings.STRICT)")

# A comparison with a value the call gives, which only decides whether the login test runs, is a switch.
_NOBODY = "not current_user.is_authenticated: abort(401)\n"
GATED = {
    "and_path": _hook(f"def check(only=None):\n    if request.path == only and {_NOBODY}", "check(settings.ONLY)"),
    "and_method": _hook(f"def check(methods=()):\n    if request.method in methods and {_NOBODY}",
                        "check(settings.METHODS)"),
    "and_literal": _hook(f"def check(only):\n    if request.path == only and {_NOBODY}", "check('/x')"),
    "nested": _hook(f"def check(only=None):\n    if request.path == only:\n        if {_NOBODY}",
                    "check(settings.ONLY)"),
    "exempt_path": _hook(f"def check(skip=()):\n    if request.path in skip: return\n    if {_NOBODY}",
                         "check(settings.PUBLIC)"),
    "exempt_endpoint": _hook(f"def check(skip):\n    if request.endpoint == skip: return\n    if {_NOBODY}",
                             "check(settings.PUBLIC)"),
    "prefix": _hook(f"def check(prefix):\n    if not request.path.startswith(prefix): return\n    if {_NOBODY}",
                    "check(settings.PREFIX)"),
}


@pytest.mark.parametrize("name", sorted(GATED))
def test_a_comparison_that_gates_the_login_test_is_a_switch(tmp_path, name):
    route, found, _findings = _scan(tmp_path, GATED[name])
    assert route.meta["auth_state"] == "unknown" and ("AUTH-001", "REVIEW") in found


# A decorator that may hand back the view itself.
_EITHER = ("def require(on=True):\n    def deco(f):\n        @wraps(f)\n        def w(*a, **k):\n"
           "            if not current_user.is_authenticated: abort(401)\n            return f(*a, **k)\n{}    return deco\n")
HANDED_BACK = {name: _flask(_EITHER.format(tail), f"@app.route('{_PATH}', methods=['POST'])\n@require(settings.ON)\n"
                                                    "def p(): return 'x'\n")
               for name, tail in {"either": "        return w if on else f\n",
                                  "picked": "        chosen = w if on else f\n        return chosen\n",
                                  "rebound": "        if not on: w = f\n        return w\n",
                                  "late": "        if not on: return f\n        return w\n"}.items()}


@pytest.mark.parametrize("name", sorted(HANDED_BACK))
def test_a_decorator_that_may_hand_back_the_view_does_not_protect(tmp_path, name):
    assert _scan(tmp_path, HANDED_BACK[name])[0].meta["auth_state"] != "protected"


def test_leaving_a_branch_out_does_not_make_the_rest_sound(tmp_path):
    """The check is unsound as written (its denial depends on the method); the setting must not hide that."""
    case = _on_dep("def get_user(methods):\n    def dep(request: Request, t=Depends(oauth)):\n"
                   "        u = verify_token(t)\n        if u is None and request.method in methods: raise HTTPException(401)\n"
                   "        return u\n    return dep\n", "get_user(settings.METHODS)")
    assert _scan(tmp_path, case)[0].meta["auth_state"] == "unknown"


@pytest.mark.parametrize("body", [
    "    if s and not current_user.is_authenticated: abort(401)\n    b(n, not s)\n    b(1, True)\n"
    "def b(n, s=False):\n    a(s=s, n=2)\n    a(3)\n",
    "    if s and not current_user.is_authenticated: abort(401)\n    x = " + "+".join(["n"] * 900) + "\n",
], ids=["mutual_recursion", "deep_expression"])
def test_a_callee_that_is_hard_to_judge_does_not_crash(tmp_path, body):
    case = _hook("def a(n=0, s=True):\n" + body, "a()")
    assert _scan(tmp_path, case)[0].meta["auth_state"] in ("protected", "unknown")


GROUPS = {"N1": N1, "N2": N2, "N3": N3, "N4": N4, "N5": N5, "N6": N6, "N7": N7, "N8": N8, "N9": N9}
CASES = {f"{group}-{name}": case for group, cases in GROUPS.items() for name, case in cases.items()}

# -- correct forms (review, section 5): these stay protected -------------------------------

_ROLE = ("def need(role):\n    def deco(f):\n        @wraps(f)\n        def w(*a, **k):\n"
         "            if not current_user.is_authenticated: abort(401)\n"
         "            if current_user.role != role: abort(403)\n            return f(*a, **k)\n        return w\n"
         "    return deco\n")


def _decorator(body, deco):
    return _flask(body, f"@app.route('{_PATH}', methods=['POST'])\n{deco}\ndef p(): return 'x'\n")


ROLES = ("'admin'", "Role.ADMIN", "settings.ADMIN_ROLE", "app.config['ADMIN']", "role_name('admin')")
CORRECT = {f"role-{role}": _decorator(_ROLE, f"@need({role})") for role in ROLES}
CORRECT.update({
    "role_optional": _decorator(_ROLE.replace("def need(role)", "def need(role=None)").replace(
        "if current_user.role", "if role and current_user.role"), "@need(Role.ADMIN)"),
    "hook_role_only": _hook("def check(role):\n    if current_user.role != role: abort(403)\n", "check(Role.ADMIN)"),
    "hook_loop_over_roles": _hook("def check(perms):\n    for p in perms:\n        if p not in current_user.perms: abort(403)\n",
                                  "check([Role.ADMIN])"),
    "hook_message": _hook("def check(msg=None):\n    if not current_user.is_authenticated: abort(401, msg)\n",
                          "check(settings.MSG)"),
    "hook_user_fallback": _hook("def check(user=None):\n    user = user or current_user\n"
                                "    if not user.is_authenticated: abort(401)\n", "check()"),
    "hook_strict_default": _hook(_CHECK, "check()"),
    "hook_strict_literal": _hook(_CHECK, "check(strict=True)"),
    "log_setting": _hook("def check(log=True):\n    if log: print(1)\n    if not current_user.is_authenticated: abort(401)\n",
                         "check(settings.LOG)"),
    "django_decorator": _decorated("@require()"),
    "django_middleware": _middleware(_MW_CHECK, "check(request)"),
    "django_middleware_detail": _middleware(
        "def check(request, msg=None):\n    if not request.user.is_authenticated:\n        if msg: raise PermissionDenied(msg)\n"
        "        raise PermissionDenied()\n", "check(request, settings.MSG)"),
    "fastapi_scope": _on_dep(
        "def dec(t, scope=None):\n    try: c = jwt.decode(t, KEY, algorithms=['HS256'])\n"
        "    except jwt.PyJWTError: raise HTTPException(401)\n"
        "    if scope and scope not in c['scopes']: raise HTTPException(403)\n    return c\n"
        "def dep(t=Depends(oauth)): return dec(t, settings.SCOPE)\n", "dep"),
})

# What the main branch reports for the route: A = AUTH-001, O = PY-AUTHZ-001, R = PY-AUTHZ-003; "!" certain, "?" REVIEW.
_RULES = {"A": "AUTH-001", "O": "PY-AUTHZ-001", "R": "PY-AUTHZ-003"}
MAIN = {
    "N1-django_wrapper": "A?",
    "N1-fastapi_dep": "A?",
    "N1-fastapi_factory": "A?",
    "N1-fastapi_guest": "A?",
    "N1-flask_wrapper": "A?",
    "N2-django_default": "R?",
    "N2-django_false": "R?",
    "N2-django_method_decorator": "R?",
    "N2-django_positional": "R?",
    "N2-django_setting": "R?",
    "N2-django_urls": "R?",
    "N2-fastapi_alias": "A?",
    "N2-fastapi_stacked": "A?",
    "N3-attribute": "R?",
    "N3-django_middleware": "R?",
    "N3-header": "R?",
    "N3-helper": "R?",
    "N3-local": "A?",
    "N3-method_eq": "R?",
    "N3-method_ne": "R?",
    "N3-verify": "R?",
    "N4-all": "R?",
    "N4-helper": "R?",
    "N4-local": "R?",
    "N4-lookup": "R?",
    "N4-loop": "R?",
    "N5-django_middleware": "R?",
    "N5-fastapi_middleware": "R?",
    "N5-flask_no_parameter": "R?",
    "N5-flask_off": "R?",
    "N5-flask_setting": "R?",
    "N6-django_middleware": "R?",
    "N6-fastapi_factory": "A?",
    "N6-fastapi_middleware": "A?",
    "N6-flask_hook_optional": "R?",
    "N6-flask_wrapper": "R?",
    "N7-django_middleware": "O! R?",
    "N7-fastapi_middleware": "A? O!",
    "N7-flask_diamond": "O! R?",
    "N7-flask_hook_optional": "O! R?",
    "N8-django_constant": "R?",
    "N8-django_helper": "R?",
    "N8-django_key": "A?",
    "N8-django_mixin": "A?",
    "N8-django_process_view": "R?",
    "N8-django_redirect": "A?",
    "N8-django_setting": "R?",
    "N8-fastapi_middleware": "A?",
    "N9-fastapi_lookup": "A?",
}


def _scan(tmp_path, case):
    framework, files = case
    res = run_results(tmp_path, files, [framework])
    routes = {r.path.lstrip("/"): r for x in res for r in x.routes}
    route = routes[_PATH.lstrip("/")]
    found = {(f.check_id, "" if f.confidence != "REVIEW" else "REVIEW") for x in res for f in x.findings
             if f.route is None or f.route.path.lstrip("/") == _PATH.lstrip("/")}
    return route, found, [f for x in res for f in x.findings]


@pytest.mark.parametrize("name", sorted(CASES))
def test_not_proven_is_review_and_nothing_main_reports_is_lost(tmp_path, name):
    route, found, _findings = _scan(tmp_path, CASES[name])
    main = {(_RULES[code[0]], "" if code[1] == "!" else "REVIEW") for code in MAIN[name].split()}
    assert route.meta["auth_state"] != "protected" and route.meta.get("auth_state") is not None
    # N7-flask: what Python runs there is open (an earlier decision), and the object finding stays beside AUTH-001.
    assert ("AUTH-001", "") not in found or ("AUTH-001", "") in main or name.startswith("N7-flask")
    assert {rule for rule, _c in main} <= {rule for rule, _c in found}
    if name.startswith("N7"):
        assert "PY-AUTHZ-001" in {rule for rule, _c in found}
    if name.startswith("N9"):
        assert ("PY-AUTHZ-001", "REVIEW") in found and ("PY-AUTHZ-001", "") not in found
    if name.startswith("N6"):
        assert ("PY-AUTHZ-003", "REVIEW") in found


UNREAD = sorted([f"N1-{n}" for n in N1] + ["N5-flask_setting"] + [f"N8-django_{n}" for n in (
    "setting", "constant", "helper", "process_view", "key", "mixin")] + ["N8-fastapi_middleware"])


@pytest.mark.parametrize("name", UNREAD)
def test_an_unread_setting_is_said_in_the_finding(tmp_path, name):
    _route, _found, findings = _scan(tmp_path, CASES[name])
    texts = [f.description for f in findings if f.check_id == "AUTH-001"]
    assert texts and all("depends on a setting the scan could not read" in t for t in texts)


@pytest.mark.parametrize("name", sorted(CORRECT))
def test_correct_form_stays_protected(tmp_path, name):
    route, _found, _findings = _scan(tmp_path, CORRECT[name])
    assert route.meta["auth_state"] == "protected"
