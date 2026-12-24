"""PY-DES-001 (business flows) and PY-INV-001..004 (API inventory)."""
from __future__ import annotations

import pytest

import pytaint

FLOW, DOCS, VERS, DBG, ADM = "PY-DES-001", "PY-INV-001", "PY-INV-002", "PY-INV-003", "PY-INV-004"


def run(tmp_path, files, framework, rid=FLOW):
    return [f for f in pytaint.run(tmp_path, files, framework) if f.check_id == rid]


def notes(tmp_path, files, framework):
    results = pytaint.run_results(tmp_path, files, [framework])
    return [n for r in results for n in r.notes]


def kinds(found):
    return sorted((f.severity, f.confidence) for f in found)


# -- flow matching ------------------------------------------------------------------------------

_FLASK = "from flask import Flask, request, abort\napp = Flask(__name__)\n"


def _flask(path, name="view", methods="['POST']"):
    return {"app.py": _FLASK + f"@app.route('{path}', methods={methods})\ndef {name}():\n    return {{}}\n"}


@pytest.mark.parametrize("path,name,flow", [
    ("/login", "view", "login"), ("/auth/token", "view", "login"), ("/x", "sign_in", "login"),
    ("/sign-up", "view", "signup"), ("/x", "register", "signup"),
    ("/password/reset", "view", "password reset"), ("/x", "forgot_password", "password reset"),
    ("/2fa", "view", "one-time code"), ("/x", "verify_email", "one-time code"),
    ("/checkout", "view", "payment"), ("/orders", "view", "payment"),
    ("/x", "redeem", "coupon"), ("/invite", "view", "invite"),
    ("/posts", "view", "content"), ("/x", "create_comment", "content"),
])
def test_flow_positive(tmp_path, path, name, flow):
    found = run(tmp_path, _flask(path, name), "flask")
    assert kinds(found) == [("medium", None)]
    assert flow in found[0].title


@pytest.mark.parametrize("path,name,methods", [
    ("/login", "view", "['GET']"), ("/posture", "view", "['POST']"), ("/x", "post_item", "['POST']"),
    ("/reset", "view", "['POST']"), ("/items/<int:order_id>", "view", "['POST']"),
    ("/payload", "view", "['POST']"), ("/x", "tokenize", "['POST']"),
])
def test_flow_negative(tmp_path, path, name, methods):
    assert run(tmp_path, _flask(path, name, methods), "flask") == []


def test_post_segment_not_substring(tmp_path):
    assert run(tmp_path, _flask("/posture"), "flask") == []
    assert len(run(tmp_path, _flask("/post"), "flask")) == 1


def test_one_finding_per_route_names_every_flow(tmp_path):
    found = run(tmp_path, _flask("/password/reset/verify"), "flask")
    assert kinds(found) == [("medium", None)]
    assert found[0].title.endswith(" on password reset, one-time code flow")


def test_one_finding_is_medium_when_any_flow_is_uncovered(tmp_path):
    files = _dj("def v(request):\n    return None\n", "v", "INSTALLED_APPS = ['axes']\n")
    files["proj/urls.py"] = files["proj/urls.py"].replace("'login/'", "'login/verify/'")
    found = run(tmp_path, files, "django")
    assert kinds(found) == [("medium", None)]
    assert found[0].title.endswith(" on one-time code flow")


def test_lambda_one_finding_names_every_flow(tmp_path):
    files = {"password_reset_verify.py": _HANDLER.format(name="handler", read="['body']")}
    found = run(tmp_path, files, "lambda")
    assert kinds(found) == [("low", "REVIEW")]
    assert found[0].title.endswith(" on password reset, one-time code flow")


# -- Flask-Limiter ------------------------------------------------------------------------------

_LIM = ("from flask import Flask\nfrom flask_limiter import Limiter\n"
        "from flask_limiter.util import get_remote_address\n"
        "app = Flask(__name__)\nlimiter = Limiter(get_remote_address, app=app{kw})\n")


def _lim(body, kw=""):
    return {"app.py": _LIM.format(kw=kw) + body}


_ROUTE = "@app.route('/login', methods=['POST'])\n{deco}def login():\n    return {{}}\n"


@pytest.mark.parametrize("deco,kw", [
    ("@limiter.limit('5/minute')\n", ""), ("", ", default_limits=['100/hour']"),
])
def test_limiter_clears(tmp_path, deco, kw):
    assert run(tmp_path, _lim(_ROUTE.format(deco=deco), kw), "flask") == []


def test_limiter_config_default_clears(tmp_path):
    body = "app.config['RATELIMIT_DEFAULT'] = '10/minute'\n" + _ROUTE.format(deco="")
    assert run(tmp_path, _lim(body), "flask") == []


@pytest.mark.parametrize("deco,kw", [
    ("", ""), ("", ", default_limits=[]"), ("@limiter.limit('5/minute')\n", ", enabled=False"),
    ("@limiter.limit('5/minute', methods=['GET'])\n", ""),
])
def test_limiter_does_not_clear(tmp_path, deco, kw):
    assert kinds(run(tmp_path, _lim(_ROUTE.format(deco=deco), kw), "flask")) == [("medium", None)]


@pytest.mark.parametrize("deco,kw", [
    ("@limiter.limit(load())\n", ""), ("", ", default_limits=load()"),
    ("@limiter.limit('5/m', exempt_when=lambda: request.headers.get('x'))\n", ""),
])
def test_limiter_unreadable_is_review(tmp_path, deco, kw):
    assert kinds(run(tmp_path, _lim(_ROUTE.format(deco=deco), kw), "flask")) == [("low", "REVIEW")]


def test_limit_above_route_is_review(tmp_path):
    body = "@limiter.limit('5/m')\n@app.route('/login', methods=['POST'])\ndef login():\n    return {}\n"
    assert kinds(run(tmp_path, _lim(body), "flask")) == [("low", "REVIEW")]


def test_limiter_on_other_route_does_not_clear(tmp_path):
    body = ("@app.route('/a', methods=['POST'])\n@limiter.limit('5/m')\ndef a():\n    return {}\n"
            + _ROUTE.format(deco=""))
    found = run(tmp_path, _lim(body), "flask")
    assert [f.route.path for f in found] == ["/login"]


def test_limiter_on_other_app_does_not_clear(tmp_path):
    body = ("other = Flask('other')\n@other.route('/login', methods=['POST'])\ndef login():\n    return {}\n")
    found = run(tmp_path, _lim(body, ", default_limits=['1/m']"), "flask")
    assert kinds(found) == [("medium", None)]


def test_limiter_exempt_route_is_flagged(tmp_path):
    body = _ROUTE.format(deco="@limiter.exempt\n")
    assert kinds(run(tmp_path, _lim(body, ", default_limits=['1/m']"), "flask")) == [("medium", None)]


def test_blueprint_limit_clears_only_that_blueprint(tmp_path):
    body = ("from flask import Blueprint\nbp = Blueprint('a', __name__)\nother = Blueprint('b', __name__)\n"
            "limiter.limit('5/m')(bp)\n"
            "@bp.route('/login', methods=['POST'])\ndef login():\n    return {}\n"
            "@other.route('/signup', methods=['POST'])\ndef signup():\n    return {}\n"
            "app.register_blueprint(bp)\napp.register_blueprint(other)\n")
    assert [f.route.path for f in run(tmp_path, _lim(body), "flask")] == ["/signup"]


def test_methodview_needs_every_method(tmp_path):
    body = ("from flask.views import MethodView\n"
            "class Login(MethodView):\n"
            "    @limiter.limit('5/m')\n    def post(self):\n        return {}\n"
            "    def put(self):\n        return {}\n"
            "app.add_url_rule('/login', view_func=Login.as_view('login'))\n")
    assert len(run(tmp_path, _lim(body), "flask")) == 1


def test_custom_limit_decorator_is_review(tmp_path):
    body = "from helpers import rate_limit\n" + _ROUTE.format(deco="@rate_limit\n")
    assert kinds(run(tmp_path, _lim(body), "flask")) == [("low", "REVIEW")]


def test_before_request_limiter_name_is_review(tmp_path):
    body = "@app.before_request\ndef throttle_all():\n    pass\n" + _ROUTE.format(deco="")
    assert kinds(run(tmp_path, _lim(body), "flask")) == [("low", "REVIEW")]


def test_dev_guarded_route_is_skipped(tmp_path):
    src = _FLASK + "if app.debug:\n    @app.route('/login', methods=['POST'])\n    def login():\n        return {}\n"
    assert run(tmp_path, {"app.py": src}, "flask") == []


# -- slowapi / fastapi-limiter ------------------------------------------------------------------

_SLOW = ("from fastapi import FastAPI, Request, APIRouter, Depends\nfrom slowapi import Limiter\n"
         "from slowapi.util import get_remote_address\nfrom slowapi.middleware import SlowAPIMiddleware\n"
         "limiter = Limiter(key_func=get_remote_address{kw})\napp = FastAPI()\napp.state.limiter = limiter\n")


def _slow(body, kw=""):
    return {"main.py": _SLOW.format(kw=kw) + body}


_POST = "@app.post('/login')\n{deco}def login(request: Request):\n    return {{}}\n"
_DEF = ", default_limits=['5/minute']"


def test_slowapi_limit_clears(tmp_path):
    assert run(tmp_path, _slow(_POST.format(deco="@limiter.limit('5/m')\n")), "fastapi") == []


def test_slowapi_default_needs_middleware(tmp_path):
    assert kinds(run(tmp_path, _slow(_POST.format(deco=""), _DEF), "fastapi")) == [("medium", None)]
    body = "app.add_middleware(SlowAPIMiddleware)\n" + _POST.format(deco="")
    assert run(tmp_path / "b", _slow(body, _DEF), "fastapi") == []


def test_slowapi_middleware_on_other_app_does_not_clear(tmp_path):
    body = ("admin = FastAPI()\nadmin.add_middleware(SlowAPIMiddleware)\n" + _POST.format(deco=""))
    assert kinds(run(tmp_path, _slow(body, _DEF), "fastapi")) == [("medium", None)]


_FL = ("from fastapi import FastAPI, APIRouter, Depends\nfrom fastapi_limiter.depends import RateLimiter\n")


@pytest.mark.parametrize("src", [
    "app = FastAPI()\n@app.post('/login', dependencies=[Depends(RateLimiter(times=5, seconds=60))])\n"
    "def login():\n    return {}\n",
    "app = FastAPI()\n@app.post('/login')\ndef login(x=Depends(RateLimiter(times=5, seconds=60))):\n    return {}\n",
    "app = FastAPI(dependencies=[Depends(RateLimiter(times=5, seconds=60))])\n"
    "@app.post('/login')\ndef login():\n    return {}\n",
    "app = FastAPI()\nr = APIRouter(dependencies=[Depends(RateLimiter(times=5, seconds=60))])\n"
    "@r.post('/login')\ndef login():\n    return {}\napp.include_router(r)\n",
    "app = FastAPI()\nr = APIRouter()\n@r.post('/login')\ndef login():\n    return {}\n"
    "app.include_router(r, dependencies=[Depends(RateLimiter(times=5, seconds=60))])\n",
])
def test_fastapi_limiter_clears(tmp_path, src):
    assert run(tmp_path, {"main.py": _FL + src}, "fastapi") == []


def test_fastapi_limiter_other_router_does_not_clear(tmp_path):
    src = ("app = FastAPI()\nr = APIRouter()\ns = APIRouter(dependencies=[Depends(RateLimiter(times=1, seconds=1))])\n"
           "@r.post('/login')\ndef login():\n    return {}\n"
           "app.include_router(r)\napp.include_router(s)\n")
    assert kinds(run(tmp_path, {"main.py": _FL + src}, "fastapi")) == [("medium", None)]


# -- DRF / django-ratelimit / axes --------------------------------------------------------------

_URLS = "from django.urls import path\nfrom app import views\nurlpatterns = [path('login/', views.{view})]\n"


def _dj(views, view="Login.as_view()", settings=""):
    return {"proj/settings.py": "INSTALLED_APPS = ['rest_framework']\n" + settings,
            "proj/urls.py": _URLS.format(view=view), "app/__init__.py": "", "app/views.py": views}


_API = ("from rest_framework.views import APIView\nfrom rest_framework.throttling import "
        "AnonRateThrottle, ScopedRateThrottle\nfrom rest_framework.response import Response\n"
        "class Login(APIView):\n{attrs}    def post(self, request):\n        return Response({{}})\n")

_RF = ("REST_FRAMEWORK = {'DEFAULT_THROTTLE_CLASSES': ['rest_framework.throttling.AnonRateThrottle'],"
       " 'DEFAULT_THROTTLE_RATES': {'anon': '5/minute'}}\n")


def _api(attrs="", settings=""):
    return _dj(_API.format(attrs=attrs), settings=settings)


@pytest.mark.parametrize("attrs,settings", [
    ("    throttle_classes = [AnonRateThrottle]\n", ""), ("", _RF),
    ("    throttle_classes = [ScopedRateThrottle]\n    throttle_scope = 'login'\n", ""),
])
def test_drf_throttle_clears(tmp_path, attrs, settings):
    assert run(tmp_path, _api(attrs, settings), "django") == []


def test_no_throttle_is_flagged(tmp_path):
    assert kinds(run(tmp_path, _api(), "django")) == [("medium", None)]


def test_throttle_override_empty_is_flagged(tmp_path):
    assert kinds(run(tmp_path, _api("    throttle_classes = []\n", _RF), "django")) == [("medium", None)]


def test_scoped_throttle_without_scope_is_flagged(tmp_path):
    assert kinds(run(tmp_path, _api("    throttle_classes = [ScopedRateThrottle]\n"), "django")) == [("medium", None)]


def test_drf_default_without_rates_is_flagged(tmp_path):
    rf = "REST_FRAMEWORK = {'DEFAULT_THROTTLE_CLASSES': ['rest_framework.throttling.AnonRateThrottle']}\n"
    assert kinds(run(tmp_path, _api(settings=rf), "django")) == [("medium", None)]


def test_drf_unreadable_settings_is_review(tmp_path):
    rf = "REST_FRAMEWORK = build()\n"
    assert kinds(run(tmp_path, _api(settings=rf), "django")) == [("low", "REVIEW")]


def test_drf_default_not_for_plain_django_view(tmp_path):
    views = "def login(request):\n    return None\n"
    assert len(run(tmp_path, _dj(views, "login", _RF), "django")) == 1


def test_obtain_auth_token_ignores_default(tmp_path):
    files = _dj("", "login", _RF)
    files["proj/urls.py"] = ("from django.urls import path\nfrom rest_framework.authtoken.views import "
                             "obtain_auth_token\nurlpatterns = [path('token/', obtain_auth_token)]\n")
    assert len(run(tmp_path, files, "django")) == 1


def _rl(deco, body="    return None\n", imp="from django_ratelimit.decorators import ratelimit\n"):
    return _dj(f"{imp}{deco}def login(request):\n{body}", "login")


@pytest.mark.parametrize("deco,body", [
    ("@ratelimit(key='ip', rate='5/m', block=True)\n", "    return None\n"),
    ("@ratelimit(key='ip', rate='5/m')\n", "    return None\n"),
    ("@ratelimit(key='ip', rate='5/m', block=False)\n",
     "    if getattr(request, 'limited', False):\n        return None\n    return 1\n"),
])
def test_ratelimit_clears(tmp_path, deco, body):
    assert run(tmp_path, _rl(deco, body), "django") == []


@pytest.mark.parametrize("deco,body", [
    ("@ratelimit(key='ip', rate='5/m', block=False)\n", "    return None\n"),
    ("@ratelimit(key='ip', rate='5/m', block=False)\n",
     "    if not request.limited:\n        return None\n    return 1\n"),
    ("@ratelimit(key='ip', rate=None)\n", "    return None\n"),
    ("@ratelimit(key='ip', rate='5/m', method='GET')\n", "    return None\n"),
])
def test_ratelimit_does_not_clear(tmp_path, deco, body):
    assert kinds(run(tmp_path, _rl(deco, body), "django")) == [("medium", None)]


def test_old_ratelimit_without_block_is_review(tmp_path):
    files = _rl("@ratelimit(key='ip', rate='5/m')\n", imp="from ratelimit.decorators import ratelimit\n")
    assert kinds(run(tmp_path, files, "django")) == [("low", "REVIEW")]


def test_method_decorator_ratelimit_clears(tmp_path):
    views = ("from django.views import View\nfrom django.utils.decorators import method_decorator\n"
             "from django_ratelimit.decorators import ratelimit\n"
             "@method_decorator(ratelimit(key='ip', rate='5/m'), name='post')\n"
             "class Login(View):\n    def post(self, request):\n        return None\n")
    assert run(tmp_path, _dj(views), "django") == []


def test_axes_clears_login_only(tmp_path):
    files = _dj("def login(request):\n    return None\n", "login", "INSTALLED_APPS = ['axes']\n")
    files["proj/urls.py"] = ("from django.urls import path\nfrom app import views\n"
                             "urlpatterns = [path('login/', views.login), path('signup/', views.login)]\n")
    assert [f.route.path.strip("/") for f in run(tmp_path, files, "django")] == ["signup"]


# -- CAPTCHA ------------------------------------------------------------------------------------

_CAP = ("import requests\nfrom flask import Flask, request, abort\napp = Flask(__name__)\n"
        "def check(token):\n"
        "    return requests.post('https://www.google.com/recaptcha/api/siteverify', data={{'r': token}}).json()\n"
        "@app.route('/login', methods=['POST'])\ndef login():\n{body}    do_login()\n    return {{}}\n")


@pytest.mark.parametrize("body", [
    "    ok = check(request.form['t'])\n    if not ok.get('success'):\n        abort(400)\n",
    "    if not verify_recaptcha(request.form['t']):\n        return {}, 400\n",
    "    if request.method == 'POST':\n        if not verify_captcha():\n            abort(400)\n",
    "    r = requests.post('https://hcaptcha.com/siteverify')\n    if r.json()['success'] is False:\n"
    "        raise ValueError()\n",
])
def test_captcha_gate_clears(tmp_path, body):
    assert run(tmp_path, {"app.py": _CAP.format(body=body)}, "flask") == []


@pytest.mark.parametrize("body", [
    "    verify_recaptcha(request.form['t'])\n",
    "    ok = verify_recaptcha(request.form['t'])\n    if not ok:\n        log('bad')\n",
    "    if request.form.get('t'):\n        if not verify_recaptcha(request.form['t']):\n            abort(400)\n",
    "    if request.args.get('a') and not verify_recaptcha():\n        abort(400)\n",
    "    try:\n        if not verify_recaptcha():\n            abort(400)\n    except Exception:\n        pass\n",
    "    if verify_recaptcha():\n        abort(400)\n",
])
def test_captcha_result_ignored_is_flagged(tmp_path, body):
    assert kinds(run(tmp_path, {"app.py": _CAP.format(body=body)}, "flask")) == [("medium", None)]


def test_captcha_form_field_clears_when_validated(tmp_path):
    forms = ("from flask_wtf import FlaskForm, RecaptchaField\n"
             "class LoginForm(FlaskForm):\n    recaptcha = RecaptchaField()\n")
    good = ("from flask import Flask\nfrom forms import LoginForm\napp = Flask(__name__)\n"
            "@app.route('/login', methods=['POST'])\ndef login():\n    form = LoginForm()\n"
            "    if form.validate_on_submit():\n        do_login()\n    return render_template('x')\n")
    assert run(tmp_path, {"forms.py": forms, "app.py": good}, "flask") == []
    bad = good.replace("    if form.validate_on_submit():\n        do_login()\n", "    do_login()\n")
    assert len(run(tmp_path / "b", {"forms.py": forms, "app.py": bad}, "flask")) == 1


# -- note ---------------------------------------------------------------------------------------


def test_flow_note_only_without_libraries(tmp_path):
    text = "No rate-limiting or anti-automation library was found for: login."
    assert text in notes(tmp_path, _flask("/login"), "flask")
    assert not [n for n in notes(tmp_path / "b", _lim(_ROUTE.format(deco="")), "flask") if "anti-automation" in n]
    assert not [n for n in notes(tmp_path / "c", _flask("/items"), "flask") if "anti-automation" in n]


# -- Lambda -------------------------------------------------------------------------------------

_HANDLER = "def {name}(event, context):\n    body = event{read}\n    return {{'statusCode': 200}}\n"


def test_lambda_flow_is_review(tmp_path):
    files = {"login.py": _HANDLER.format(name="handler", read="['body']")}
    found = run(tmp_path, files, "lambda")
    assert kinds(found) == [("low", "REVIEW")]
    assert found[0].api_surface is True


def test_lambda_flow_skips_queue_handlers(tmp_path):
    src = "def send_order(event, context):\n    for r in event['Records']:\n        r['receiptHandle']\n        r['body']\n"
    assert run(tmp_path, {"worker.py": src}, "lambda") == []


def test_lambda_terraform_route_path(tmp_path):
    files = {
        "src/fn.py": _HANDLER.format(name="handler", read="['body']"),
        "main.tf": 'resource "aws_lambda_function" "a" {\n  filename = "x.zip"\n  handler = "fn.handler"\n}\n'
                   'resource "aws_apigatewayv2_integration" "i" {\n'
                   '  integration_uri = aws_lambda_function.a.invoke_arn\n}\n'
                   'resource "aws_apigatewayv2_route" "r" {\n  route_key = "POST /login"\n'
                   '  target = "integrations/${aws_apigatewayv2_integration.i.id}"\n}\n'}
    assert kinds(run(tmp_path, files, "lambda")) == [("low", "REVIEW")]


def test_lambda_non_flow(tmp_path):
    assert run(tmp_path, {"items.py": _HANDLER.format(name="handler", read="['body']")}, "lambda") == []


# -- PY-INV-001 ---------------------------------------------------------------------------------

_APP = ("import os\nfrom fastapi import FastAPI, Depends\nfrom fastapi.security import OAuth2PasswordBearer\n"
        "app = FastAPI({args})\n@app.get('/x')\ndef x():\n    return {{}}\n")


def _fa(args=""):
    return {"main.py": _APP.format(args=args)}


@pytest.mark.parametrize("args", ["", "openapi_url='/o.json'", "docs_url=None",
                                  "redoc_url=None, openapi_url=os.getenv('O', '/openapi.json')"])
def test_docs_exposed(tmp_path, args):
    assert kinds(run(tmp_path, _fa(args), "fastapi", DOCS)) == [("low", None)]


@pytest.mark.parametrize("args", ["openapi_url=None", "docs_url=None, redoc_url=None", "openapi_url=''",
                                  "openapi_url=os.getenv('OPENAPI_URL')", "openapi_url=os.environ['O']"])
def test_docs_disabled(tmp_path, args):
    assert run(tmp_path, _fa(args), "fastapi", DOCS) == []


def test_openapi_none_disables_docs(tmp_path):
    assert run(tmp_path, _fa("openapi_url=None, docs_url='/docs'"), "fastapi", DOCS) == []


def test_docs_env_default(tmp_path):
    found = run(tmp_path, _fa("docs_url=os.getenv('D', '/docs'), redoc_url=None"), "fastapi", DOCS)
    assert kinds(found) == [("low", None)]
    assert run(tmp_path / "b", _fa("docs_url=os.getenv('D'), redoc_url=None"), "fastapi", DOCS) == []


def test_docs_unknown_is_review(tmp_path):
    assert kinds(run(tmp_path, _fa("openapi_url=url()"), "fastapi", DOCS)) == [("low", "REVIEW")]


def test_docs_medium_when_a_route_is_protected(tmp_path):
    src = ("from fastapi import FastAPI, Depends, HTTPException\nfrom fastapi.security import HTTPBearer\n"
           "import jwt\napp = FastAPI()\n"
           "def get_user(c=Depends(HTTPBearer())):\n"
           "    try:\n        return jwt.decode(c.credentials, K, algorithms=['HS256'])\n"
           "    except jwt.PyJWTError:\n        raise HTTPException(401)\n"
           "@app.get('/x')\ndef x(u=Depends(get_user)):\n    return {}\n")
    assert kinds(run(tmp_path, {"main.py": src}, "fastapi", DOCS)) == [("medium", None)]


def test_docs_dev_module_is_clean(tmp_path):
    assert run(tmp_path, {"dev.py": _APP.format(args="")}, "fastapi", DOCS) == []


def _spec(view, settings=""):
    return {"proj/settings.py": "INSTALLED_APPS = []\n" + settings,
            "proj/urls.py": "from django.urls import path\nfrom django.contrib.auth.decorators import login_required\n"
                            "from drf_spectacular.views import SpectacularAPIView\n"
                            f"urlpatterns = [path('schema/', {view})]\n"}


@pytest.mark.parametrize("view,settings", [
    ("SpectacularAPIView.as_view()", ""),
    ("SpectacularAPIView.as_view()",
     "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}\n"),
])
def test_spectacular_exposed(tmp_path, view, settings):
    assert kinds(run(tmp_path, _spec(view, settings), "django", DOCS)) == [("medium", None)]


@pytest.mark.parametrize("view,settings", [
    ("login_required(SpectacularAPIView.as_view())", ""),
    ("SpectacularAPIView.as_view()",
     "SPECTACULAR_SETTINGS = {'SERVE_PERMISSIONS': ['rest_framework.permissions.IsAdminUser']}\n"),
])
def test_spectacular_protected(tmp_path, view, settings):
    assert run(tmp_path, _spec(view, settings), "django", DOCS) == []


def test_auth_on_other_docs_route_does_not_count(tmp_path):
    files = _spec("SpectacularAPIView.as_view()")
    files["proj/urls.py"] = files["proj/urls.py"].replace(
        "urlpatterns = [", "urlpatterns = [path('s2/', login_required(SpectacularAPIView.as_view())), ")
    assert [f.line for f in run(tmp_path, files, "django", DOCS)] == [4]


def test_yasg_uses_drf_default_permission(tmp_path):
    urls = ("from django.urls import path\nfrom drf_yasg.views import get_schema_view\n"
            "schema_view = get_schema_view(None, public=True{kw})\n"
            "urlpatterns = [path('swagger/', schema_view.with_ui('swagger'))]\n")
    files = {"proj/settings.py": "INSTALLED_APPS = []\n", "proj/urls.py": urls.format(kw="")}
    assert kinds(run(tmp_path, files, "django", DOCS)) == [("medium", None)]
    files["proj/urls.py"] = urls.format(kw=", permission_classes=[IsAdminUser]")
    files["proj/urls.py"] = "from rest_framework.permissions import IsAdminUser\n" + files["proj/urls.py"]
    assert run(tmp_path / "b", files, "django", DOCS) == []


@pytest.mark.parametrize("src,hit", [
    ("from flasgger import Swagger\nSwagger(app)\n", True),
    ("from flask_restx import Api\napi = Api(app)\n", True),
    ("from flask_restx import Api\napi = Api()\napi.init_app(app)\n", True),
    ("from flask_restx import Api\napi = Api(app, doc=False)\n", False),
    ("", False),
])
def test_flask_docs(tmp_path, src, hit):
    found = run(tmp_path, {"app.py": _FLASK + src}, "flask", DOCS)
    assert kinds(found) == ([("medium", None)] if hit else [])


# -- PY-INV-002 ---------------------------------------------------------------------------------

_VER = ("from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n"
        "@app.route('/api/v1/{a}')\n{d1}def one():\n    return {{}}\n"
        "@app.route('/api/v2/{b}')\n{d2}def two():\n    return {{}}\n")


def _ver(a="users", b="users", d1="", d2=""):
    return {"app.py": _VER.format(a=a, b=b, d1=d1, d2=d2)}


def test_two_versions_reported(tmp_path):
    found = run(tmp_path, _ver(), "flask", VERS)
    assert kinds(found) == [("low", "REVIEW")]
    assert found[0].route.path == "/api/v1/users"


def test_old_version_less_protected_is_medium(tmp_path):
    found = run(tmp_path, _ver(d2="@login_required\n"), "flask", VERS)
    assert kinds(found) == [("medium", "REVIEW")]


def test_versions_without_matching_paths(tmp_path):
    assert len(run(tmp_path, _ver(a="users", b="orders"), "flask", VERS)) == 1


def test_one_version_is_clean(tmp_path):
    assert run(tmp_path, {"app.py": _FLASK + "@app.route('/api/v1/a')\ndef a():\n    return {}\n"},
               "flask", VERS) == []


@pytest.mark.parametrize("rf,hit", [
    ("{'ALLOWED_VERSIONS': ['1', '2']}", True),
    ("{'DEFAULT_VERSIONING_CLASS': 'rest_framework.versioning.URLPathVersioning'}", True),
    ("{'DEFAULT_VERSIONING_CLASS': 'rest_framework.versioning.URLPathVersioning', 'ALLOWED_VERSIONS': ['2']}", False),
    ("{}", False),
])
def test_drf_versioning(tmp_path, rf, hit):
    files = {"proj/settings.py": f"INSTALLED_APPS = []\nREST_FRAMEWORK = {rf}\n", "proj/urls.py": "urlpatterns = []\n"}
    assert len(run(tmp_path, files, "django", VERS)) == int(hit)


# -- PY-INV-003 ---------------------------------------------------------------------------------


def _urls(body, settings="INSTALLED_APPS = []\n"):
    return {"proj/settings.py": settings,
            "proj/urls.py": "from django.urls import path, include\nfrom django.conf import settings\n" + body}


def test_toolbar_outside_guard(tmp_path):
    files = _urls("urlpatterns = [path('__debug__/', include('debug_toolbar.urls'))]\n")
    assert kinds(run(tmp_path, files, "django", DBG)) == [("medium", None)]


def test_toolbar_in_debug_guard_is_clean(tmp_path):
    files = _urls("urlpatterns = []\nif settings.DEBUG:\n"
                  "    urlpatterns += [path('__debug__/', include('debug_toolbar.urls'))]\n")
    assert run(tmp_path, files, "django", DBG) == []


def test_silk_guard_with_shipped_debug_is_flagged(tmp_path):
    files = _urls("urlpatterns = []\nif settings.DEBUG:\n"
                  "    urlpatterns += [path('silk/', include('silk.urls'))]\n", "DEBUG = True\n")
    assert len(run(tmp_path, files, "django", DBG)) == 1


_GQL = "from flask import Flask\napp = Flask(__name__)\n"


def _gql(imp, view, extra=""):
    return {"app.py": _GQL + imp + extra + f"app.add_url_rule('/graphql', view_func={view})\n"}


_STRAW = "from strawberry.flask.views import GraphQLView\nimport strawberry\nfrom schema import schema\n"
_GRAPHENE = "from graphql_server.flask import GraphQLView\nfrom schema import schema\n"
_INTRO = "from graphql.validation import NoSchemaIntrospectionCustomRule\n"


def _titles(found):
    return sorted((f.severity, "IDE" if "IDE" in f.title else "introspection") for f in found)


@pytest.mark.parametrize("imp,view,ide", [
    (_STRAW, "GraphQLView.as_view('g', schema=schema)", True),
    (_STRAW, "GraphQLView.as_view('g', schema=schema, graphql_ide=None)", False),
    (_STRAW, "GraphQLView.as_view('g', schema=schema, graphiql=False)", False),
    (_GRAPHENE, "GraphQLView.as_view('g', schema=schema, graphiql=True)", True),
    (_GRAPHENE, "GraphQLView.as_view('g', schema=schema)", False),
])
def test_graphql_ide(tmp_path, imp, view, ide):
    found = run(tmp_path, _gql(imp, view), "flask", DBG)
    want = [("low", "introspection")] + ([("medium", "IDE")] if ide else [])
    assert _titles(found) == sorted(want)


def test_graphql_introspection_disabled(tmp_path):
    view = "GraphQLView.as_view('g', schema=schema, validation_rules=[NoSchemaIntrospectionCustomRule])"
    assert run(tmp_path, _gql(_GRAPHENE + _INTRO, view), "flask", DBG) == []


def test_graphql_introspection_disabled_only_in_dev_is_flagged(tmp_path):
    view = ("GraphQLView.as_view('g', schema=schema, "
            "validation_rules=[NoSchemaIntrospectionCustomRule] if app.debug else [])")
    assert len(run(tmp_path, _gql(_GRAPHENE + _INTRO, view), "flask", DBG)) == 1


def test_strawberry_schema_extension_disables_introspection(tmp_path):
    src = ("import strawberry\nfrom strawberry.fastapi import GraphQLRouter\nfrom fastapi import FastAPI\n"
           "from strawberry.extensions import DisableIntrospection\n"
           "schema = strawberry.Schema(Query, extensions=[DisableIntrospection()])\n"
           "app = FastAPI(openapi_url=None)\napp.include_router(GraphQLRouter(schema, graphql_ide=None))\n")
    assert run(tmp_path, {"main.py": src}, "fastapi", DBG) == []


def test_ariadne_defaults_and_disabled(tmp_path):
    src = ("from ariadne.asgi import GraphQL\nfrom fastapi import FastAPI\napp = FastAPI(openapi_url=None)\n"
           "app.mount('/graphql', GraphQL(schema{kw}))\n")
    found = run(tmp_path, {"main.py": src.format(kw="")}, "fastapi", DBG)
    assert _titles(found) == [("low", "introspection"), ("medium", "IDE")]
    off = src.format(kw=", introspection=False, explorer=ExplorerHttp405()")
    assert run(tmp_path / "b", {"main.py": "from ariadne.explorer import ExplorerHttp405\n" + off},
               "fastapi", DBG) == []


@pytest.mark.parametrize("path,hit", [("/debug", True), ("/_debug/vars", True), ("/console", True),
                                      ("/debugger", False), ("/debug-info", False)])
def test_debug_route(tmp_path, path, hit):
    found = run(tmp_path, _flask(path, "view", "['GET']"), "flask", DBG)
    assert kinds(found) == ([("medium", None)] if hit else [])


def test_debug_route_with_auth_is_clean(tmp_path):
    src = ("from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n"
           "@app.route('/debug')\n@login_required\ndef d():\n    return {}\n")
    assert run(tmp_path, {"app.py": src}, "flask", DBG) == []


def test_metrics_route(tmp_path):
    assert kinds(run(tmp_path, _flask("/metrics", "view", "['GET']"), "flask", DBG)) == [("low", None)]


@pytest.mark.parametrize("body,hit", [
    ("    return {'ok': True}\n", False),
    ("    return dict(os.environ)\n", True),
    ("    v = sys.version\n    return {'status': 'ok', 'python': v}\n", True),
    ("    return {'version': '1.2.3'}\n", True),
    ("    return jsonify(env=app.config['ENV'])\n", True),
    ("    if os.getenv('X'):\n        return 'ok'\n    return 'no', 503\n", False),
])
def test_health_route(tmp_path, body, hit):
    src = "import os, sys\n" + _FLASK + "@app.route('/health')\ndef health():\n" + body
    found = run(tmp_path, {"app.py": src}, "flask", DBG)
    assert kinds(found) == ([("low", None)] if hit else [])


# -- PY-INV-004 ---------------------------------------------------------------------------------


def _admin(urls="path('admin/', admin.site.urls)", settings="INSTALLED_APPS = []\n", extra="", top=""):
    return {"proj/settings.py": settings,
            "proj/urls.py": "from django.urls import path, re_path\nfrom django.contrib import admin\n"
                            f"{top}urlpatterns = [{urls}]\n{extra}"}


@pytest.mark.parametrize("urls", ["path('admin/', admin.site.urls)", "re_path(r'^admin/', admin.site.urls)"])
def test_admin_default(tmp_path, urls):
    assert kinds(run(tmp_path, _admin(urls), "django", ADM)) == [("low", None)]


def test_admin_other_path_is_clean(tmp_path):
    assert run(tmp_path, _admin("path('staff-x9/', admin.site.urls)"), "django", ADM) == []


def test_admin_otp_clears(tmp_path):
    settings = ("INSTALLED_APPS = ['django_otp']\nMIDDLEWARE = ['django_otp.middleware.OTPMiddleware']\n")
    assert run(tmp_path, _admin(settings=settings, top="from django_otp.admin import OTPAdminSite\n"
                                "admin.site.__class__ = OTPAdminSite\n"), "django", ADM) == []


def test_admin_otp_installed_only_is_review(tmp_path):
    files = _admin(settings="INSTALLED_APPS = ['django_otp']\n")
    assert kinds(run(tmp_path, files, "django", ADM)) == [("low", "REVIEW")]


_IPMW = ("from django.http import HttpResponseForbidden\n"
         "class AdminIP:\n    def __init__(self, get_response):\n        self.get_response = get_response\n"
         "    def __call__(self, request):\n"
         "        if request.path.startswith('{p}') and request.META['REMOTE_ADDR'] not in ALLOWED:\n"
         "            return HttpResponseForbidden()\n        return self.get_response(request)\n")


@pytest.mark.parametrize("prefix,hit", [("/admin", False), ("/api", True)])
def test_admin_ip_middleware(tmp_path, prefix, hit):
    files = _admin(settings="MIDDLEWARE = ['proj.mw.AdminIP']\n")
    files["proj/mw.py"] = _IPMW.format(p=prefix)
    assert bool(run(tmp_path, files, "django", ADM)) is hit


@pytest.mark.parametrize("expr,hit", [
    ("super().has_permission(request) and request.user.is_superuser", False),
    ("request.user.is_active and request.user.is_staff", True),
    ("super().has_permission(request) or request.user.is_superuser", True),
    ("True", True),
])
def test_admin_has_permission(tmp_path, expr, hit):
    site = ("from django.contrib.admin import AdminSite\nclass Site(AdminSite):\n"
            f"    def has_permission(self, request):\n        return {expr}\nsite = Site()\n")
    files = _admin("path('admin/', site.urls)", top="from proj.site import site\n")
    files["proj/site.py"] = site
    assert bool(run(tmp_path, files, "django", ADM)) is hit


# -- library-mounted auth routes ----------------------------------------------------------------


def _mount(include, settings=""):
    return {"proj/settings.py": "INSTALLED_APPS = ['rest_framework']\n" + settings,
            "proj/urls.py": f"from django.urls import path, include\nurlpatterns = [path('a/', include({include}))]\n"}


@pytest.mark.parametrize("target,flows", [
    ("django.contrib.auth.urls", "password reset, login"),
    ("djoser.urls", "password reset, signup"),
    ("djoser.urls.jwt", "login"),
    ("djoser.urls.authtoken", "login"),
    ("dj_rest_auth.urls", "password reset, login"),
    ("dj_rest_auth.registration.urls", "signup"),
])
def test_library_urls_are_flagged(tmp_path, target, flows):
    found = run(tmp_path, _mount(f"'{target}'"), "django")
    assert kinds(found) == [("medium", None)]
    assert found[0].title.endswith(f" on {flows} flow")
    assert found[0].line == 2


def test_two_mounts_on_one_line_are_one_finding(tmp_path):
    files = _mount("'djoser.urls'")
    files["proj/urls.py"] = ("from django.urls import path, include\nurlpatterns = [path('a/', include('djoser.urls')), "
                             "path('a/', include('djoser.urls.jwt'))]\n")
    found = run(tmp_path, files, "django")
    assert [f.title.rsplit(" on ", 1)[1] for f in found] == ["password reset, signup, login flow"]


def test_allauth_mount_is_left_out(tmp_path):
    assert run(tmp_path, _mount("'allauth.urls'"), "django") == []


def test_library_login_cleared_by_axes_but_not_reset(tmp_path):
    found = run(tmp_path, _mount("'django.contrib.auth.urls'", "INSTALLED_APPS = ['axes']\n"), "django")
    assert [f.title.rsplit(" on ", 1)[1] for f in found] == ["password reset flow"]
    assert run(tmp_path / "b", _mount("'djoser.urls.jwt'", "INSTALLED_APPS = ['axes']\n"), "django") == []


@pytest.mark.parametrize("target", ["djoser.urls", "djoser.urls.jwt", "dj_rest_auth.urls",
                                    "dj_rest_auth.registration.urls"])
def test_library_urls_cleared_by_drf_default_throttle(tmp_path, target):
    assert run(tmp_path, _mount(f"'{target}'", _RF), "django") == []


def test_drf_default_throttle_does_not_cover_django_auth_urls(tmp_path):
    assert kinds(run(tmp_path, _mount("'django.contrib.auth.urls'", _RF), "django")) == [("medium", None)]


_USERS = ("from fastapi import FastAPI, APIRouter, Depends\nfrom fastapi_users import FastAPIUsers\n"
          "app = FastAPI()\nusers = FastAPIUsers(manager, [backend])\n")


@pytest.mark.parametrize("call,flow", [
    ("users.get_auth_router(backend)", "login"),
    ("users.get_register_router(Read, Create)", "signup"),
    ("users.get_reset_password_router()", "password reset"),
    ("users.get_verify_router(Read)", "one-time code"),
])
def test_fastapi_users_routers_are_flagged(tmp_path, call, flow):
    found = run(tmp_path, {"main.py": _USERS + f"app.include_router({call}, prefix='/auth')\n"}, "fastapi")
    assert kinds(found) == [("medium", None)]
    assert found[0].title.endswith(f" on {flow} flow")


@pytest.mark.parametrize("src", [
    "app.include_router(users.get_auth_router(backend), dependencies=[Depends(RateLimiter(times=5, seconds=60))])\n",
    "r = users.get_auth_router(backend)\napp.include_router(r, dependencies=[Depends(RateLimiter(times=5, seconds=60))])\n",
    "r = APIRouter(dependencies=[Depends(RateLimiter(times=5, seconds=60))])\n"
    "r.include_router(users.get_auth_router(backend))\napp.include_router(r)\n",
    "from slowapi import Limiter\nfrom slowapi.middleware import SlowAPIMiddleware\n"
    "limiter = Limiter(key_func=key, default_limits=['5/m'])\napp.add_middleware(SlowAPIMiddleware)\n"
    "app.include_router(users.get_auth_router(backend))\n",
])
def test_fastapi_users_router_with_limit_is_clean(tmp_path, src):
    head = "from fastapi_limiter.depends import RateLimiter\n"
    assert run(tmp_path, {"main.py": head + _USERS + src}, "fastapi") == []


def test_fastapi_users_limit_on_other_router_does_not_clear(tmp_path):
    src = ("from fastapi_limiter.depends import RateLimiter\n" + _USERS
           + "app.include_router(users.get_register_router(R, C), dependencies=[Depends(RateLimiter(times=5, seconds=1))])\n"
           "app.include_router(users.get_auth_router(backend))\n")
    found = run(tmp_path, {"main.py": src}, "fastapi")
    assert [f.title.rsplit(" on ", 1)[1] for f in found] == ["login flow"]


# -- flag-gated docs ----------------------------------------------------------------------------


def _gated(cond, settings="", orelse=False):
    urls = ("import os\nfrom django.urls import path\nfrom django.conf import settings\n"
            "from drf_spectacular.views import SpectacularAPIView\nurlpatterns = []\n"
            f"if {cond}:\n")
    mount = "    urlpatterns += [path('schema/', SpectacularAPIView.as_view())]\n"
    urls += "    pass\nelse:\n" + mount if orelse else mount
    return {"proj/settings.py": "import os\nfrom helpers import env_flag\nINSTALLED_APPS = []\n" + settings,
            "proj/urls.py": urls}


@pytest.mark.parametrize("cond,settings", [
    ("settings.ENABLE_API_DOCS", "ENABLE_API_DOCS = os.getenv('ENABLE_API_DOCS', 'false') == 'true'\n"),
    ("settings.ENABLE_API_DOCS", "ENABLE_API_DOCS = False\n"),
    ("getattr(settings, 'DOCS', False)", ""),
    ("settings.DOCS and settings.OTHER", "DOCS = False\nOTHER = env_flag()\n"),
    ("os.getenv('DOCS')", ""),
])
def test_docs_behind_off_flag_are_clean(tmp_path, cond, settings):
    assert run(tmp_path, _gated(cond, settings), "django", DOCS) == []


@pytest.mark.parametrize("cond,settings,orelse,expected", [
    ("settings.SHOW_DOCS", "SHOW_DOCS = env_flag()\n", False, ("low", "REVIEW")),
    ("settings.SHOW_DOCS", "SHOW_DOCS = True\n", False, ("medium", None)),
    ("settings.SHOW_DOCS", "SHOW_DOCS = os.getenv('D', 'true') == 'true'\n", False, ("medium", None)),
    ("settings.SHOW_DOCS", "SHOW_DOCS = False\n", True, ("medium", None)),
    ("not settings.SHOW_DOCS", "SHOW_DOCS = False\n", False, ("medium", None)),
    ("os.environ['DOCS']", "", False, ("low", "REVIEW")),
])
def test_docs_flag_on_or_unreadable(tmp_path, cond, settings, orelse, expected):
    found = run(tmp_path, _gated(cond, settings, orelse), "django", DOCS)
    assert kinds(found) == [expected]


@pytest.mark.parametrize("src,expected", [
    ("app.config['ENABLE_DOCS'] = False\nif app.config['ENABLE_DOCS']:\n    Swagger(app)\n", []),
    ("if os.getenv('ENABLE_DOCS', 'false').lower() == 'true':\n    Swagger(app)\n", []),
    ("if flag():\n    Swagger(app)\n", [("low", "REVIEW")]),
    ("if os.getenv('ENABLE_DOCS', '1'):\n    Swagger(app)\n", [("medium", None)]),
])
def test_flasgger_flag(tmp_path, src, expected):
    head = "import os\nfrom flasgger import Swagger\nfrom helpers import flag\n"
    assert kinds(run(tmp_path, {"app.py": _FLASK + head + src}, "flask", DOCS)) == expected


def test_restx_behind_off_flag_is_clean(tmp_path):
    src = "import os\nfrom flask_restx import Api\nif os.getenv('DOCS') == '1':\n    api = Api(app)\n"
    assert run(tmp_path, {"app.py": _FLASK + src}, "flask", DOCS) == []


# -- CAPTCHA on LoginView and serializers -------------------------------------------------------

_CFORM = ("from captcha.fields import CaptchaField\nfrom django.contrib.auth.forms import AuthenticationForm\n"
          "class CF(AuthenticationForm):\n    captcha = CaptchaField()\n"
          "class Plain(AuthenticationForm):\n    pass\n")


def _login(urls, views=""):
    return {"proj/settings.py": "INSTALLED_APPS = []\n",
            "proj/urls.py": "from django.urls import path\nfrom django.contrib.auth.views import LoginView\n"
                            "from app.forms import CF, Plain\nfrom app import views\n" + urls,
            "app/__init__.py": "", "app/forms.py": _CFORM,
            "app/views.py": "from django.contrib.auth.views import LoginView\nfrom app.forms import CF, Plain\n" + views}


@pytest.mark.parametrize("urls,views", [
    ("urlpatterns = [path('login/', LoginView.as_view(authentication_form=CF))]\n", ""),
    ("urlpatterns = [path('login/', views.L.as_view())]\n",
     "class L(LoginView):\n    authentication_form = CF\n"),
    ("urlpatterns = [path('login/', views.L.as_view(authentication_form=CF))]\n", "class L(LoginView):\n    pass\n"),
])
def test_loginview_captcha_form_clears(tmp_path, urls, views):
    assert run(tmp_path, _login(urls, views), "django") == []


@pytest.mark.parametrize("urls,views,want", [
    ("urlpatterns = [\n    path(\n        'accounts/login/',\n"
     "        LoginView.as_view(template_name='registration/login.html', authentication_form=CF),\n    ),\n]\n", "", []),
    ("urlpatterns = [\n    path(\n        'login/',\n        views.L.as_view(authentication_form=CF),\n    ),\n]\n",
     "class L(LoginView):\n    pass\n", []),
    ("urlpatterns = [\n    path(\n        'login/',\n        views.L.as_view(authentication_form=Plain),\n    ),\n]\n",
     "class L(LoginView):\n    authentication_form = CF\n", [("medium", None)]),
])
def test_loginview_form_on_a_multiline_path(tmp_path, urls, views, want):
    assert kinds(run(tmp_path, _login(urls, views), "django")) == want


@pytest.mark.parametrize("urls,views", [
    ("urlpatterns = [path('login/', LoginView.as_view(authentication_form=Plain))]\n", ""),
    ("urlpatterns = [path('login/', views.L.as_view(authentication_form=Plain))]\n",
     "class L(LoginView):\n    authentication_form = CF\n"),
    ("urlpatterns = [path('login/', views.L.as_view())]\n",
     "class L(LoginView):\n    form_class = CF\n    authentication_form = Plain\n"),
    ("urlpatterns = [path('login/', LoginView.as_view()), "
     "\n               path('b/', LoginView.as_view(authentication_form=CF))]\n", ""),
])
def test_loginview_without_captcha_form_is_flagged(tmp_path, urls, views):
    assert kinds(run(tmp_path, _login(urls, views), "django")) == [("medium", None)]


_SER = ("from rest_framework.views import APIView\nfrom rest_framework import serializers\n"
        "from drf_recaptcha.fields import ReCaptchaV2Field\n"
        "class S(serializers.Serializer):\n    recaptcha = ReCaptchaV2Field({field})\n"
        "class Login(APIView):\n    def post(self, request):\n{body}        do_login()\n")


@pytest.mark.parametrize("body", [
    "        S(data=request.data, context={'request': request}).is_valid(raise_exception=True)\n",
    "        s = S(data=request.data)\n        s.is_valid(raise_exception=True)\n",
    "        if not S(data=request.data).is_valid():\n            return None\n",
])
def test_serializer_captcha_clears(tmp_path, body):
    assert run(tmp_path, _dj(_SER.replace("{field}", "").replace("{body}", body)), "django") == []


@pytest.mark.parametrize("field,body", [
    ("", "        S(data=request.data).is_valid()\n"),
    ("", "        S(data=request.data).is_valid(raise_exception=False)\n"),
    ("", "        S(data=request.data, partial=True).is_valid(raise_exception=True)\n"),
    ("required=False", "        S(data=request.data).is_valid(raise_exception=True)\n"),
])
def test_serializer_captcha_not_enforced_is_flagged(tmp_path, field, body):
    files = _dj(_SER.replace("{field}", field).replace("{body}", body))
    assert kinds(run(tmp_path, files, "django")) == [("medium", None)]


# -- CAPTCHA: method guards and what counts as a check ------------------------------------------


@pytest.mark.parametrize("test", [
    "request.method == 'GET'", "request.method in ('GET', 'HEAD')", "request.method == 'PUT'",
])
def test_captcha_under_other_method_does_not_clear(tmp_path, test):
    body = f"    if {test}:\n        if not verify_captcha():\n            abort(400)\n"
    assert kinds(run(tmp_path, {"app.py": _CAP.format(body=body)}, "flask")) == [("medium", None)]


def test_captcha_under_tuple_with_this_method_clears(tmp_path):
    body = "    if request.method in ('POST', 'PUT'):\n        if not verify_captcha():\n            abort(400)\n"
    assert run(tmp_path, {"app.py": _CAP.format(body=body)}, "flask") == []


@pytest.mark.parametrize("call", ["captcha_enabled()", "new_captcha()", "is_captcha_check_required()"])
def test_captcha_named_call_that_does_not_verify(tmp_path, call):
    body = f"    if not {call}:\n        abort(400)\n"
    assert kinds(run(tmp_path, {"app.py": _CAP.format(body=body)}, "flask")) == [("medium", None)]


@pytest.mark.parametrize("call", ["recaptcha.verify()", "check_captcha(x)", "turnstile.validate(x)",
                                  "validate_hcaptcha(x)"])
def test_captcha_verifier_names_clear(tmp_path, call):
    body = f"    if not {call}:\n        abort(400)\n"
    assert run(tmp_path, {"app.py": _CAP.format(body=body)}, "flask") == []
