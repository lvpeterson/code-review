from pyfix import make_tree
from checks.py.project import clear_project_cache
from languages.python.fastapi_analyzer import FastAPIAnalyzer

HEAD = ("from fastapi import FastAPI, APIRouter, Depends, HTTPException, Security\n"
        "from fastapi.responses import HTMLResponse\nfrom typing import Annotated, Optional\nimport jwt\n")
DEPS = ("def current_user(token: str = ''):\n    if not token:\n        raise HTTPException(status_code=401)\n"
        "    jwt.decode(token, 'k', algorithms=['HS256'])\n    return token\n"
        "def maybe_user(token: str = '') -> Optional[str]:\n    return token or None\n")

def _scan(tmp_path, body):
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "fastapi\n", "deps.py": HEAD + DEPS, "main.py": HEAD + "from deps import *\n" + body})
    res = FastAPIAnalyzer(tmp_path).analyze()
    return {(r.path, r.methods[0]): r for r in res.routes}, res.findings

def test_param_and_annotated_dependencies(tmp_path):
    rs, _ = _scan(tmp_path, "app = FastAPI()\n"
        "@app.get('/a')\ndef a(u=Depends(current_user)): pass\n"
        "@app.get('/b')\ndef b(u: Annotated[str, Depends(current_user)]): pass\n"
        "@app.get('/c')\ndef c(u=Depends(maybe_user)): pass\n")
    assert rs[("/a", "GET")].meta["auth_state"] == "protected"
    assert rs[("/b", "GET")].meta["auth_state"] == "protected"
    assert rs[("/c", "GET")].meta["auth_state"] == "unprotected"

def test_optional_user_dependency_never_denies(tmp_path):
    _, fs = _scan(tmp_path, "app = FastAPI()\n@app.get('/c')\ndef c(u=Depends(maybe_user)): pass\n")
    assert any(f.check_id == "PY-AUTHZ-004" for f in fs)

def test_router_and_include_router_dependencies(tmp_path):
    rs, _ = _scan(tmp_path, "app = FastAPI()\n"
        "admin = APIRouter(prefix='/admin', dependencies=[Depends(current_user)])\n"
        "items = APIRouter()\nopen_ = APIRouter()\n"
        "@admin.get('/x')\ndef x(): pass\n@items.get('/i')\ndef i(): pass\n@open_.get('/o')\ndef o(): pass\n"
        "app.include_router(admin)\napp.include_router(items, prefix='/v1', dependencies=[Security(current_user)])\napp.include_router(open_)\n")
    assert rs[("/admin/x", "GET")].meta["auth_state"] == "protected"
    assert rs[("/v1/i", "GET")].meta["auth_state"] == "protected"
    assert rs[("/o", "GET")].meta["auth_state"] == "unprotected"

def test_add_api_route_websocket_mount_and_html(tmp_path):
    rs, fs = _scan(tmp_path, "from fastapi.staticfiles import StaticFiles\napp = FastAPI()\nsub = FastAPI()\n"
        "def h(): pass\napp.add_api_route('/h', h, methods=['POST'])\n"
        "@app.websocket('/ws')\nasync def ws(sock): pass\n"
        "@sub.get('/s')\ndef s(): pass\napp.mount('/sub', sub)\napp.mount('/static', StaticFiles(directory='st'))\n"
        "@app.get('/page', response_class=HTMLResponse)\ndef page(): pass\n")
    assert ("/h", "POST") in rs and rs[("/ws", "WS")].meta["kind"] == "ws"
    assert ("/sub/s", "GET") in rs
    assert rs[("/page", "GET")].meta["api_surface"] is False and rs[("/h", "POST")].meta["api_surface"] is True
    assert not any(f.route and f.route.path.startswith("/static") for f in fs)

def test_middleware_gate(tmp_path):
    rs, _ = _scan(tmp_path, "from starlette.middleware.base import BaseHTTPMiddleware\n"
        "from starlette.responses import JSONResponse\n"
        "class Gate(BaseHTTPMiddleware):\n    async def dispatch(self, request, call_next):\n"
        "        if request.url.path.startswith('/public'):\n            return await call_next(request)\n"
        "        token = request.headers.get('authorization')\n"
        "        if not token or not verify_token(token):\n            return JSONResponse({}, status_code=401)\n"
        "        return await call_next(request)\n"
        "def verify_token(t):\n    if t != 'secret':\n        raise HTTPException(status_code=401)\n    return t\n"
        "app = FastAPI()\napp.add_middleware(Gate)\n"
        "@app.get('/public/x')\ndef px(): pass\n@app.get('/private')\ndef pv(): pass\n")
    assert rs[("/private", "GET")].meta["auth_state"] == "protected"
    assert rs[("/public/x", "GET")].meta["auth_state"] == "unprotected"


# -- soundness of global middleware: anything not provably sound is unknown --------

MW_HEAD = ("from starlette.middleware.base import BaseHTTPMiddleware\n"
           "from starlette.responses import JSONResponse\nimport os\nimport contextlib\n"
           "def verify_token(t):\n    return t == 'x'\n")
GATE_CLS = "class Gate(BaseHTTPMiddleware):\n    async def dispatch(self, request, call_next):\n"
DENY = ("        token = request.headers.get('authorization')\n"
        "        if not token or not verify_token(token):\n"
        "            return JSONResponse({}, status_code=401)\n")
PRESENCE = ("        if 'authorization' not in request.headers:\n"
            "            return JSONResponse({}, status_code=401)\n")
PROCEED = "        return await call_next(request)\n"


def _mw(dispatch_body, reg="app.add_middleware(Gate)\n", app="app = FastAPI()\n"):
    return (MW_HEAD + GATE_CLS + dispatch_body + app + reg
            + "@app.get('/private')\ndef pv(): pass\n")


def _state(tmp_path, body):
    rs, fs = _scan(tmp_path, body)
    return rs[("/private", "GET")], fs


def _unknown(tmp_path, body):
    route, fs = _state(tmp_path, body)
    assert route.meta["auth_state"] == "unknown"
    assert any(f.check_id == "AUTH-001" and f.confidence == "REVIEW" and f.route is route for f in fs)


def _states(tmp_path, files):
    clear_project_cache()
    make_tree(tmp_path, files)
    res = FastAPIAnalyzer(tmp_path).analyze()
    return {r.path: r.meta["auth_state"] for r in res.routes}


def test_middleware_config_flag_early_exit_is_unknown(tmp_path):
    _unknown(tmp_path, _mw("        if os.getenv('NOAUTH'):\n            return await call_next(request)\n" + DENY + PROCEED))


def test_middleware_method_early_exit_is_unknown(tmp_path):
    _unknown(tmp_path, _mw("        if request.method == 'OPTIONS':\n            return await call_next(request)\n" + DENY + PROCEED))


def test_middleware_header_presence_early_exit_is_unknown(tmp_path):
    _unknown(tmp_path, _mw("        if request.headers.get('x-internal'):\n            return await call_next(request)\n" + DENY + PROCEED))


def test_middleware_deny_only_under_method_is_unknown(tmp_path):
    body = ("        if request.method == 'POST':\n"
            "            if 'authorization' not in request.headers:\n"
            "                return JSONResponse({}, status_code=401)\n" + PROCEED)
    _unknown(tmp_path, _mw(body))


def test_middleware_swallowed_deny_is_unknown(tmp_path):
    body = ("        try:\n            if 'authorization' not in request.headers:\n"
            "                return JSONResponse({}, status_code=401)\n        except Exception:\n            pass\n" + PROCEED)
    _unknown(tmp_path, _mw(body))


def test_middleware_suppressed_deny_is_unknown(tmp_path):
    body = ("        with contextlib.suppress(Exception):\n            if 'authorization' not in request.headers:\n"
            "                return JSONResponse({}, status_code=401)\n" + PROCEED)
    _unknown(tmp_path, _mw(body))


def test_middleware_server_side_positive_exit_stays_protective(tmp_path):
    body = "        if request.state.user:\n            return await call_next(request)\n" + DENY + PROCEED
    route, _ = _state(tmp_path, _mw(body))
    assert route.meta["auth_state"] == "protected"


def test_middleware_negative_flag_exit_is_unknown(tmp_path):
    body = "        if not request.user.is_anonymous:\n            return await call_next(request)\n" + DENY + PROCEED
    _unknown(tmp_path, _mw(body))


def test_conditional_middleware_registration_is_unknown(tmp_path):
    _unknown(tmp_path, _mw(DENY + PROCEED, reg="if os.getenv('AUTH'):\n    app.add_middleware(Gate)\n"))
    _unknown(tmp_path, _mw(DENY + PROCEED, reg="def setup():\n    app.add_middleware(Gate)\nsetup()\n"))


def test_constructor_middleware_is_protective(tmp_path):
    body = _mw(DENY + PROCEED, reg="", app="from starlette.middleware import Middleware\n"
               "app = FastAPI(middleware=[Middleware(Gate)])\n")
    route, _ = _state(tmp_path, body)
    assert route.meta["auth_state"] == "protected"


def test_decorator_middleware_is_protective(tmp_path):
    body = (MW_HEAD + "app = FastAPI()\n@app.middleware('http')\nasync def gate(request, call_next):\n"
            + DENY + PROCEED + "@app.get('/private')\ndef pv(): pass\n")
    route, _ = _state(tmp_path, body)
    assert route.meta["auth_state"] == "protected"


def test_middleware_module_never_imported_is_unknown(tmp_path):
    gate = MW_HEAD + "from main import app\n" + GATE_CLS + DENY + PROCEED + "app.add_middleware(Gate)\n"
    states = _states(tmp_path, {"main.py": HEAD + "app = FastAPI()\n@app.get('/private')\ndef pv(): pass\n",
                                "gate.py": gate})
    assert states == {"/private": "unknown"}


def test_middleware_module_imported_is_protective(tmp_path):
    gate = MW_HEAD + GATE_CLS + DENY + PROCEED
    states = _states(tmp_path, {"main.py": HEAD + "from gate import Gate\napp = FastAPI()\napp.add_middleware(Gate)\n"
                                "@app.get('/private')\ndef pv(): pass\n", "gate.py": gate})
    assert states == {"/private": "protected"}


def test_http_middleware_does_not_protect_websockets(tmp_path):
    rs, _ = _scan(tmp_path, MW_HEAD + GATE_CLS + DENY + PROCEED
                  + "app = FastAPI()\napp.add_middleware(Gate)\n@app.websocket('/ws')\nasync def ws(s): pass\n")
    assert rs[("/ws", "WS")].meta["auth_state"] == "unprotected"


def test_outer_middleware_covers_mounted_app_but_sub_middleware_does_not_cover_outer(tmp_path):
    rs, _ = _scan(tmp_path, MW_HEAD + GATE_CLS + DENY + PROCEED + "app = FastAPI()\nsub = FastAPI()\nsub.add_middleware(Gate)\n"
                  "@sub.get('/s')\ndef s(): pass\n@app.get('/o')\ndef o(): pass\napp.mount('/sub', sub)\n")
    assert rs[("/sub/s", "GET")].meta["auth_state"] == "protected"
    assert rs[("/o", "GET")].meta["auth_state"] == "unprotected"


def test_test_module_middleware_never_counts(tmp_path):
    states = _states(tmp_path, {"main.py": HEAD + "app = FastAPI()\n@app.get('/private')\ndef pv(): pass\n",
                                "tests/test_gate.py": MW_HEAD + "from main import app\n" + GATE_CLS + DENY + PROCEED
                                + "app.add_middleware(Gate)\n"})
    assert states == {"/private": "unprotected"}


# -- dependencies ---------------------------------------------------------------

def test_app_constructor_dependencies_cover_routes_and_routers_not_mounts(tmp_path):
    rs, _ = _scan(tmp_path, "app = FastAPI(dependencies=[Depends(current_user)])\nr = APIRouter()\nsub = FastAPI()\n"
                  "@app.get('/a')\ndef a(): pass\n@r.get('/r')\ndef rr(): pass\n@sub.get('/s')\ndef s(): pass\n"
                  "app.include_router(r)\napp.mount('/sub', sub)\n")
    assert rs[("/a", "GET")].meta["auth_state"] == "protected"
    assert rs[("/r", "GET")].meta["auth_state"] == "protected"
    assert rs[("/sub/s", "GET")].meta["auth_state"] == "unprotected"


def test_decorator_dependencies_and_chained_include_router(tmp_path):
    rs, _ = _scan(tmp_path, "app = FastAPI()\nouter = APIRouter()\ninner = APIRouter()\n"
                  "@inner.get('/i')\ndef i(): pass\n"
                  "@app.get('/d', dependencies=[Depends(current_user)])\ndef d(): pass\n"
                  "outer.include_router(inner, prefix='/in')\n"
                  "app.include_router(outer, prefix='/out', dependencies=[Depends(current_user)])\n")
    assert rs[("/d", "GET")].meta["auth_state"] == "protected"
    assert rs[("/out/in/i", "GET")].meta["auth_state"] == "protected"


def test_conditional_include_router_dependencies_are_unknown(tmp_path):
    rs, _ = _scan(tmp_path, "import os\napp = FastAPI()\nr = APIRouter()\n@r.get('/r')\ndef rr(): pass\n"
                  "if os.getenv('AUTH'):\n    app.include_router(r, dependencies=[Depends(current_user)])\n"
                  "else:\n    app.include_router(r)\n")
    assert rs[("/r", "GET")].meta["auth_state"] == "unknown"


def test_annotated_alias_class_and_sub_dependencies(tmp_path):
    rs, _ = _scan(tmp_path, "CurrentUser = Annotated[str, Depends(current_user)]\n"
        "class Perm:\n    def __call__(self, token: str = ''):\n        if not token:\n            raise HTTPException(status_code=403)\n"
        "        jwt.decode(token, 'k', algorithms=['HS256'])\n"
        "class Loose:\n    def __call__(self):\n        return 1\n"
        "def active(u=Depends(current_user)):\n    return u\n"
        "app = FastAPI()\n"
        "@app.get('/alias')\ndef a(u: CurrentUser): pass\n"
        "@app.get('/cls')\ndef c(u=Depends(Perm())): pass\n"
        "@app.get('/sub')\ndef s(u=Depends(active)): pass\n"
        "@app.get('/loose')\ndef l(u=Depends(Loose())): pass\n"
        "@app.get('/nodeps')\ndef n(): pass\n")
    states = {p: r.meta["auth_state"] for (p, _), r in rs.items()}
    assert states == {"/alias": "protected", "/cls": "protected", "/sub": "protected",
                      "/loose": "unprotected", "/nodeps": "unprotected"}


def test_security_schemes_alone_are_unknown(tmp_path):
    rs, fs = _scan(tmp_path, "from fastapi.security import HTTPBearer, OAuth2PasswordBearer, APIKeyHeader\n"
        "scheme = OAuth2PasswordBearer(tokenUrl='t')\n"
        "app = FastAPI()\n"
        "@app.get('/bearer')\ndef a(c=Depends(HTTPBearer())): pass\n"
        "@app.get('/oauth')\ndef b(t=Depends(scheme)): pass\n"
        "@app.get('/apikey')\ndef k(t=Depends(APIKeyHeader(name='x'))): pass\n"
        "@app.get('/lenient')\ndef c(c=Depends(HTTPBearer(auto_error=False))): pass\n"
        "@app.get('/mystery')\ndef d(c=Depends(check_permissions)): pass\n")
    states = {p: r.meta["auth_state"] for (p, _), r in rs.items()}
    assert states == {"/bearer": "unknown", "/oauth": "unknown", "/apikey": "unknown",
                      "/lenient": "unprotected", "/mystery": "unknown"}
    assert any(f.check_id == "AUTH-001" and f.confidence == "REVIEW" and f.route.path == "/bearer"
               and "HTTPBearer" in f.description for f in fs)


def test_dependency_consuming_scheme(tmp_path):
    rs, fs = _scan(tmp_path, "import jwt\nfrom fastapi.security import OAuth2PasswordBearer\n"
        "scheme = OAuth2PasswordBearer(tokenUrl='t')\n"
        "def get_current_user(token: str = Depends(scheme)):\n    return token\n"
        "def verified_user(token: str = Depends(scheme)):\n"
        "    try:\n        payload = jwt.decode(token, 'k', algorithms=['HS256'])\n"
        "    except Exception:\n        raise HTTPException(status_code=401)\n"
        "    user = db.get(payload['sub'])\n    if not user:\n        raise HTTPException(status_code=401)\n    return user\n"
        "app = FastAPI()\n"
        "@app.get('/passthrough')\ndef a(u=Depends(get_current_user)): pass\n"
        "@app.get('/verified')\ndef b(u=Depends(verified_user)): pass\n")
    assert rs[("/passthrough", "GET")].meta["auth_state"] == "unprotected"
    assert rs[("/verified", "GET")].meta["auth_state"] == "protected"
    assert any(f.check_id == "PY-AUTHZ-004" for f in fs)


def _dep_state(tmp_path, dep_src, deco="@app.get('/p')\n"):
    rs, _ = _scan(tmp_path, dep_src + "app = FastAPI()\n" + deco + "def p(u=Depends(guard)): pass\n")
    return next(iter(rs.values())).meta["auth_state"]


def test_swallowed_or_conditional_dependency_denies_are_unknown(tmp_path):
    swallowed = [
        "def guard(token: str = ''):\n    try:\n        if not token:\n            raise HTTPException(status_code=401)\n"
        "    except HTTPException:\n        pass\n",
        "def guard(token: str = ''):\n    try:\n        if not token:\n            raise HTTPException(status_code=401)\n"
        "    except Exception:\n        return None\n",
        "def check(token):\n    if not token:\n        raise HTTPException(status_code=401)\n"
        "def guard(token: str = ''):\n    try:\n        check(token)\n    except Exception:\n        pass\n",
        "def guard(token: str = ''):\n    with contextlib.suppress(Exception):\n        if not token:\n"
        "            raise HTTPException(status_code=401)\n",
        "def guard(token: str = ''):\n    if os.getenv('AUTH') and not token:\n        raise HTTPException(status_code=401)\n",
        "def guard(token: str = ''):\n    if settings.AUTH_ON and not token:\n        raise HTTPException(status_code=401)\n",
    ]
    for src in swallowed:
        assert _dep_state(tmp_path, "import os\nimport contextlib\n" + src) == "unknown", src
    # a GET route behind a deny that only fires for POST is not protected
    src = ("def guard(request: Request, token: str = ''):\n    if request.method == 'POST' and not token:\n"
           "        raise HTTPException(status_code=401)\n")
    assert _dep_state(tmp_path, src, "@app.api_route('/p', methods=['GET'])\n") == "unknown"


def test_canonical_dependency_stays_protected(tmp_path):
    src = ("import jwt\ndef guard(token: str = ''):\n    try:\n        payload = jwt.decode(token, 'k', algorithms=['HS256'])\n"
           "    except jwt.PyJWTError:\n        raise HTTPException(status_code=401)\n"
           "    user = db.get(payload['sub'])\n    if not user:\n        raise HTTPException(status_code=401)\n    return user\n")
    assert _dep_state(tmp_path, src) == "protected"


def test_presence_only_middleware_is_unknown(tmp_path):
    _unknown(tmp_path, _mw(PRESENCE + PROCEED))
    _unknown(tmp_path, _mw("        if not request.headers.get('x-token'):\n"
                           "            return JSONResponse({}, status_code=401)\n" + PROCEED))


def test_bare_alias_of_route_decorator(tmp_path):
    rs, _ = _scan(tmp_path, "app = FastAPI()\nget = app.get\n@get('/z')\ndef z(): pass\n"
                  "flask_like = 1\n")
    assert ("/z", "GET") in rs
    rs, _ = _scan(tmp_path, "from unittest.mock import patch\napp = FastAPI()\npost = patch\n@post('/z')\ndef z(): pass\n")
    assert ("/z", "POST") not in rs


def test_api_route_methods_and_surface(tmp_path):
    rs, _ = _scan(tmp_path, "from fastapi.templating import Jinja2Templates\nt = Jinja2Templates(directory='x')\n"
        "app = FastAPI()\nhtml = APIRouter(default_response_class=HTMLResponse)\n"
        "@app.api_route('/m', methods=['GET', 'POST'])\ndef m(): pass\n"
        "@app.get('/tpl')\ndef tpl(request):\n    return t.TemplateResponse('a.html', {})\n"
        "@html.get('/h')\ndef h(): pass\n@app.get('/j')\ndef j():\n    return {'a': 1}\n"
        "app.include_router(html)\n")
    assert rs[("/m", "GET")].meta["api_surface"] is True
    assert rs[("/m", "GET")].methods == ["GET", "POST"]
    assert rs[("/tpl", "GET")].meta["api_surface"] is False
    assert rs[("/h", "GET")].meta["api_surface"] is False
    assert rs[("/j", "GET")].meta["api_surface"] is True


def test_static_mount_listed_and_never_flagged(tmp_path):
    rs, fs = _scan(tmp_path, "from fastapi.staticfiles import StaticFiles\napp = FastAPI()\n"
                   "app.mount('/static', StaticFiles(directory='st'))\n")
    assert rs[("/static", "GET")].meta["kind"] == "static"
    assert not any(f.route is rs[("/static", "GET")] for f in fs)




def test_include_router_dependencies_from_never_imported_module_are_unknown(tmp_path):
    hooks = HEAD + "from main import app, r\napp.include_router(r, dependencies=[Depends(current_user)])\n"
    states = _states(tmp_path, {"deps.py": HEAD + DEPS, "hooks.py": hooks,
                                "main.py": HEAD + "app = FastAPI()\nr = APIRouter()\n@r.get(\"/r\")\ndef rr(): pass\n"})
    assert states == {"/r": "unknown"}


# -- fix round 2: presence-only resolved guards, secret comparisons ---------------

def test_presence_only_dependencies_are_unknown(tmp_path):
    cases = [
        "def guard(x_api_key: str = Header(None)):\n    if not x_api_key:\n        raise HTTPException(status_code=401)\n",
        "def guard(request: Request):\n    if not request.headers.get('x-api-key'):\n        raise HTTPException(status_code=401)\n",
        "class guard:\n    def __call__(self, key: str = Header(None)):\n        if key is None:\n"
        "            raise HTTPException(status_code=401)\n",
        "def guard(key: Annotated[str, Header()]):\n    if not key:\n        raise HTTPException(status_code=403)\n",
    ]
    for src in cases:
        dep = "guard()" if src.startswith("class") else "guard"
        rs, _ = _scan(tmp_path, "from fastapi import Header, Request\n" + src + "app = FastAPI()\n"
                      "@app.get('/p')\ndef p(u=Depends(" + dep + ")): pass\n")
        assert rs[("/p", "GET")].meta["auth_state"] == "unknown", src


def test_presence_then_lookup_or_comparison_is_protected(tmp_path):
    cases = [
        "def guard(x_api_key: str = Header(None)):\n    if not x_api_key:\n        raise HTTPException(status_code=401)\n"
        "    user = db.get(x_api_key)\n    if not user:\n        raise HTTPException(status_code=401)\n    return user\n",
        "API_KEY = 'k'\ndef guard(x_api_key: str = Header(None)):\n    if x_api_key != API_KEY:\n"
        "        raise HTTPException(status_code=401)\n",
        "def guard(x_api_key: str = Header(None)):\n    if x_api_key != settings.API_KEY:\n"
        "        raise HTTPException(status_code=401)\n",
        "import os\ndef guard(x_api_key: str = Header(None)):\n    if x_api_key != os.environ['API_KEY']:\n"
        "        raise HTTPException(status_code=401)\n",
        "import hmac\ndef guard(x_api_key: str = Header('')):\n    if not hmac.compare_digest(x_api_key, settings.API_KEY):\n"
        "        raise HTTPException(status_code=401)\n",
    ]
    for src in cases:
        rs, _ = _scan(tmp_path, "from fastapi import Header\n" + src + "app = FastAPI()\n"
                      "@app.get('/p')\ndef p(u=Depends(guard)): pass\n")
        assert rs[("/p", "GET")].meta["auth_state"] == "protected", src


def test_settings_read_alone_or_combined_stays_unknown(tmp_path):
    cases = [
        "import os\ndef guard(token: str = ''):\n    if os.getenv('AUTH') and not token:\n        raise HTTPException(status_code=401)\n",
        "def guard(token: str = ''):\n    if settings.AUTH_ON:\n        raise HTTPException(status_code=401)\n",
        "def guard(key: str = Header(None)):\n    if key != settings.API_KEY and settings.AUTH_ON:\n"
        "        raise HTTPException(status_code=401)\n",
    ]
    for src in cases:
        rs, _ = _scan(tmp_path, "from fastapi import Header\n" + src + "app = FastAPI()\n"
                      "@app.get('/p')\ndef p(u=Depends(guard)): pass\n")
        assert rs[("/p", "GET")].meta["auth_state"] == "unknown", src


# -- fix round 3: positive-evidence model --------------------------------------------

_G = "def g(%s):\n    %s\n        raise HTTPException(status_code=401)\napp = FastAPI()\n@app.get('/x')\ndef x(u=Depends(g)): pass\n"
_PRESENCE_PROBES = {
    "in_empty": ("k: str = Header(None)", "if k in ('', None):"),
    "in_empty_list": ("k: str = Header(None)", "if k in ['']:"),
    "plain_param": ("api_key: str", "if not api_key:"),
    "or_false": ("request: Request", "if not request.headers.get('x') or False:"),
    "request_scope": ("request: Request", "if not request.scope.get('headers'):"),
    "cookie_membership": ("request: Request", "if 'k' not in request.cookies:"),
    "header_membership": ("request: Request", "if 'authorization' not in request.headers:"),
    "query_params": ("request: Request", "if not request.query_params:"),
    "unrelated_call": ("k: str = Header(None)", "if not k or not feature_on():"),
    "normalizer": ("k: str = Header(None)", "if not normalize(k):"),
    "length": ("k: str = Header(None)", "if len(k or '') < 5:"),
    "two_headers": ("request: Request", "if request.headers.get('a') != request.headers.get('b'):"),
    "form_param": ("k: str = Form(None)", "if not k:"),
    "cookie_param": ("k: str = Cookie(None)", "if not k:"),
}


def test_presence_probes_are_unknown(tmp_path):
    for name, (params, cond) in _PRESENCE_PROBES.items():
        rs, _ = _scan(tmp_path, "from fastapi import Header, Request, Form, Cookie\n" + _G % (params, cond))
        assert rs[("/x", "GET")].meta["auth_state"] == "unknown", name


def test_positive_evidence_stays_protected(tmp_path):
    cases = {
        "lookup": "def g(k: str = Header(None)):\n    user = db.get(k)\n    if not user:\n        raise HTTPException(status_code=401)\n",
        "lookup_inline": "def g(k: str = Header(None)):\n    if not db.get(k):\n        raise HTTPException(status_code=401)\n",
        "const_cmp": "KEY = 'abc'\ndef g(k: str = Header(None)):\n    if k != KEY:\n        raise HTTPException(status_code=401)\n",
        "literal_in": "def g(k: str = Header(None)):\n    if k not in ('f3a9c2e1b7d64a0598e2c1b3a7d9e4f0', 'a1b2c3d4e5f60718293a4b5c6d7e8f90'):\n        raise HTTPException(status_code=401)\n",
        "settings_cmp": "def g(k: str = Header(None)):\n    if k != settings.KEY:\n        raise HTTPException(status_code=401)\n",
        "digest": "import hmac\ndef g(k: str = Header('')):\n    if not hmac.compare_digest(k, settings.KEY):\n        raise HTTPException(status_code=401)\n",
        "jwt": "def g(token: str):\n    try:\n        jwt.decode(token, 'k', algorithms=['HS256'])\n"
               "    except jwt.PyJWTError:\n        raise HTTPException(status_code=401)\n",
        "plain_lookup": "def g(api_key: str):\n    row = repo.find(api_key)\n    if row is None:\n        raise HTTPException(status_code=401)\n",
    }
    for name, src in cases.items():
        rs, _ = _scan(tmp_path, "from fastapi import Header\n" + src + "app = FastAPI()\n"
                      "@app.get('/x')\ndef x(u=Depends(g)): pass\n")
        assert rs[("/x", "GET")].meta["auth_state"] == "protected", name


def test_project_helper_lookup_only_counts_when_it_queries(tmp_path):
    base = ("from fastapi import Header\ndef normalize(k):\n    return k.strip().lower()\n"
            "def find_user(k):\n    return db.query(k).first()\n")
    rs, _ = _scan(tmp_path, base + "def g(k: str = Header(None)):\n    if not normalize(k):\n"
                  "        raise HTTPException(status_code=401)\napp = FastAPI()\n@app.get('/x')\ndef x(u=Depends(g)): pass\n")
    assert rs[("/x", "GET")].meta["auth_state"] == "unknown"
    rs, _ = _scan(tmp_path, base + "def g(k: str = Header(None)):\n    if not find_user(k):\n"
                  "        raise HTTPException(status_code=401)\napp = FastAPI()\n@app.get('/x')\ndef x(u=Depends(g)): pass\n")
    assert rs[("/x", "GET")].meta["auth_state"] == "protected"


# -- fix round 4: literal comparisons, lookup calls, request-only denies ----------------

_R4_UNKNOWN = {
    "bearer_scheme": ("request: Request", "scheme = request.headers.get('authorization','').split(' ')[0]\n    if scheme != 'Bearer':"),
    "split_len": ("request: Request", "parts = request.headers.get('authorization','').split()\n    if len(parts) != 2:"),
    "len_32": ("k: str = Header(None)", "if len(k or '') != 32:"),
    "user_agent": ("request: Request", "if request.headers.get('user-agent') != 'MyApp/1.0':"),
    "origin_in": ("request: Request", "if request.headers.get('origin') not in ('https://a.com',):"),
    "xrw": ("request: Request", "if request.headers.get('x-requested-with') != 'XMLHttpRequest':"),
    "ip_allowlist": ("request: Request", "if request.client.host not in ['127.0.0.1']:"),
    "ip_settings": ("request: Request", "if request.client.host not in settings.ALLOWED_IPS:"),
    "forwarded_for": ("request: Request", "if request.headers.get('x-forwarded-for') != '10.0.0.1':"),
    "regex_not_lookup": ("k: str = Header(None)", "if not re.match(r'^[a-z]+$', k or ''):"),
    "hash_not_lookup": ("k: str = Header(None)", "if not hashlib.sha256(k.encode()).hexdigest():"),
    "request_only_unresolved": ("request: Request", "if not is_internal(request):"),
    "request_state_other": ("request: Request", "if not request.state.request_id:"),
}


def test_round4_must_be_unknown(tmp_path):
    for name, (params, cond) in _R4_UNKNOWN.items():
        rs, _ = _scan(tmp_path, "from fastapi import Header, Request\n" + _G % (params, cond))
        assert rs[("/x", "GET")].meta["auth_state"] == "unknown", name


def test_round4_request_only_helper_reading_headers_is_unknown(tmp_path):
    src = ("from fastapi import Request\ndef is_internal(request):\n"
           "    return request.client.host == '127.0.0.1' or request.headers.get('x-int') == '1'\n")
    rs, _ = _scan(tmp_path, src + _G % ("request: Request", "if not is_internal(request):"))
    assert rs[("/x", "GET")].meta["auth_state"] == "unknown"


_R4_PROTECTED = {
    "named_constant": "API_KEY = 'abc'\ndef g(x_api_key: str = Header(None)):\n    if x_api_key != API_KEY:\n        raise HTTPException(status_code=401)\n",
    "secret_literal": "def g(k: str = Header(None)):\n    if k != 'f3a9c2e1b7d64a0598e2c1b3a7d9e4f0':\n        raise HTTPException(status_code=401)\n",
    "settings": "def g(k: str = Header(None)):\n    if k != settings.API_KEY:\n        raise HTTPException(status_code=401)\n",
    "environ": "import os\ndef g(k: str = Header(None)):\n    if k != os.environ['API_KEY']:\n        raise HTTPException(status_code=401)\n",
    "digest": "import hmac\ndef g(k: str = Header('')):\n    if not hmac.compare_digest(k, settings.KEY):\n        raise HTTPException(status_code=401)\n",
    "model_lookup": "def g(k: str = Header(None)):\n    if not User.objects.get(token=k):\n        raise HTTPException(status_code=401)\n",
    "store_root": "def g(k: str = Header(None)):\n    if not cache.lookup_key(k):\n        raise HTTPException(status_code=401)\n",
    "state_user": "def g(request: Request):\n    if not request.state.user:\n        raise HTTPException(status_code=401)\n",
    "state_hasattr": "def g(request: Request):\n    if not hasattr(request.state, 'user'):\n        raise HTTPException(status_code=401)\n",
}


def test_round4_must_stay_protected(tmp_path):
    for name, src in _R4_PROTECTED.items():
        rs, _ = _scan(tmp_path, "from fastapi import Header, Request\n" + src + "app = FastAPI()\n"
                      "@app.get('/x')\ndef x(u=Depends(g)): pass\n")
        assert rs[("/x", "GET")].meta["auth_state"] == "protected", name


# -- fix round 5: unresolved bare-name lookups ------------------------------------------

def test_round5_bare_name_lookups(tmp_path):
    for name, (params, cond) in {
        "check_format": ("k: str = Header(None)", "if not check_format(k):"),
        "validate_key": ("k: str = Header(None)", "if not validate_key(k):"),
        "check_scheme": ("request: Request", "if not check_scheme(request):"),
        # final-review ruling: credential-shaped names are extractors, not store lookups
        "find_api_key": ("k: str = Header(None)", "if not find_api_key(k):"),
        "fetch_token": ("k: str = Header(None)", "if not fetch_token(k):"),
    }.items():
        rs, _ = _scan(tmp_path, "from fastapi import Header, Request\n" + _G % (params, cond))
        assert rs[("/x", "GET")].meta["auth_state"] == "unknown", name
    for name in ("get_user",):
        rs, _ = _scan(tmp_path, "from fastapi import Header\n" + _G % ("k: str = Header(None)", f"if not {name}(k):"))
        assert rs[("/x", "GET")].meta["auth_state"] == "protected", name


def test_round6_suffix_names_are_not_lookups(tmp_path):
    for name in ("format_exists", "key_lookup", "load"):
        rs, _ = _scan(tmp_path, "from fastapi import Header\n" + _G % ("k: str = Header(None)", f"if not {name}(k):"))
        assert rs[("/x", "GET")].meta["auth_state"] == "unknown", name
    rs, _ = _scan(tmp_path, "from fastapi import Header\n" + _G % ("k: str = Header(None)", "if not load_user(k):"))
    assert rs[("/x", "GET")].meta["auth_state"] == "protected"


def test_round6_rebound_auth_local_is_not_evidence(tmp_path):
    dep = "from fastapi import Request\ndef g(request: Request):\n    %s" + "app = FastAPI()\n@app.get('/x')\ndef x(u=Depends(g)): pass\n"
    ok = "ok = request.state.user\n    if not ok:\n        raise HTTPException(status_code=401)\n"
    rs, _ = _scan(tmp_path, dep % ok)
    assert rs[("/x", "GET")].meta["auth_state"] == "protected"
    rs, _ = _scan(tmp_path, dep % ok.replace("    if not ok", "    ok = True\n    if not ok"))
    assert rs[("/x", "GET")].meta["auth_state"] == "unknown"
    mw = ("from starlette.responses import JSONResponse\napp = FastAPI()\n@app.middleware('http')\nasync def mw(request, call_next):\n"
          "    ok = request.state.user\n    ok = True\n    if not ok:\n        return JSONResponse({}, status_code=401)\n"
          "    return await call_next(request)\n@app.get('/x')\ndef x(): pass\n")
    rs, _ = _scan(tmp_path, mw)
    assert rs[("/x", "GET")].meta["auth_state"] == "unknown"


def _r2_dep(tmp_path, params, body, pre=""):
    rs, _ = _scan(tmp_path, "from fastapi import Header, Request\nfrom flask_login import current_user\n" + pre +
                  "def dep(%s):\n%s" % (params, body) + "app = FastAPI()\n@app.get('/x')\ndef x(u=Depends(dep)): pass\n")
    return rs[("/x", "GET")].meta["auth_state"]


def test_round7_request_less_and_rebound_dependencies_are_unknown(tmp_path):
    st = "    ok = request.state.user\n"
    abt = "    if not ok:\n        raise HTTPException(status_code=401)\n"
    cu = "    ok = current_user.is_authenticated\n"
    req = "request: Request"
    for name, (params, body) in {
        "aug": (req, st + "    ok |= True\n" + abt),
        "for": (req, st + "    for ok in [True]:\n        pass\n" + abt),
        "unpack": (req, st + "    ok, y = True, 1\n" + abt),
        "other": (req, st + "    ok = other()\n" + abt),
        "compute_noreq": ("", "    ok = compute()\n" + abt),
        "noreq_aug": ("", cu + "    ok |= True\n" + abt),
        "noreq_unpack": ("", cu + "    ok, y = True, 1\n" + abt),
        "noreq_for": ("", cu + "    for ok in [True]:\n        pass\n" + abt),
        "with": (req, st + "    with open('f') as ok:\n        pass\n" + abt),
    }.items():
        assert _r2_dep(tmp_path, params, body) == "unknown", name
    assert _r2_dep(tmp_path, "", "    if not helper():\n        raise HTTPException(status_code=401)\n",
                   "def helper():\n    u = current_user\n") == "unknown"


def test_round7_canonical_dependencies_stay_protected(tmp_path):
    hdr = "token: str = Header(None)"
    for name, (params, body, pre) in {
        "jwt": (hdr, "    if not token:\n        raise HTTPException(status_code=401)\n    jwt.decode(token, 'k', algorithms=['HS256'])\n    return token\n", "import jwt\n"),
        "db_get": (hdr, "    u = db.get_user(token)\n    if not u:\n        raise HTTPException(status_code=401)\n    return u\n", ""),
        "db_query": (hdr, "    u = db.query(User).filter(User.t == token).first()\n    if u is None:\n        raise HTTPException(status_code=401)\n    return u\n", ""),
        "state_user": ("request: Request", "    if not request.state.user:\n        raise HTTPException(status_code=401)\n", ""),
        "state_local": ("request: Request", "    u = request.state.user\n    if not u:\n        raise HTTPException(status_code=401)\n", ""),
        "verify_local": (hdr, "    ok = verify_token(token)\n    if not ok:\n        raise HTTPException(status_code=401)\n", ""),
        "secret": ("key: str = Header(None)", "    if key != 'a-very-long-secret-key-value':\n        raise HTTPException(status_code=401)\n", ""),
        "returned_evidence": ("request: Request", "    if not get_current(request):\n        raise HTTPException(status_code=401)\n",
                              "def get_current(request):\n    return request.state.user\n"),
    }.items():
        assert _r2_dep(tmp_path, params, body, pre) == "protected", name


def test_round8_compositional_evidence(tmp_path):
    req = "request: Request"
    hdr = "request: Request, k: str = Header(None)"
    deny = "        raise HTTPException(status_code=401)\n"
    unknown = {
        "early allow arg": (req, "    if request.query_params.get('d'):\n        return 1\n    if not request.state.user:\n" + deny),
        "header allow": (hdr, "    if k == 'internal':\n        return 1\n    if not request.state.user:\n" + deny),
        "auth or hdr": (hdr, "    if not (request.state.user or k):\n" + deny),
        "local or true": (req, "    ok = request.state.user or True\n    if not ok:\n" + deny),
        "local ifexp": (req, "    ok = request.state.user if request.query_params.get('a') else True\n    if not ok:\n" + deny),
        "local and arg": (req, "    ok = request.state.user and request.query_params.get('a')\n    if not ok:\n" + deny),
        "and arg": (req, "    if not request.state.user and request.query_params.get('a'):\n" + deny),
    }
    for name, (params, body) in unknown.items():
        assert _r2_dep(tmp_path, params, body) == "unknown", name
    protected = {
        "or force": (req, "    if not request.state.user or request.query_params.get('force'):\n" + deny),
        "positive early return": (req, "    if request.state.user:\n        return request.state.user\n" + deny.replace("        ", "    ")),
    }
    for name, (params, body) in protected.items():
        assert _r2_dep(tmp_path, params, body) == "protected", name
