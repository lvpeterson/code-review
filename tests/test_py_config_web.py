"""Flask and FastAPI configuration rules (checks/py/rules_config_web.py), run end to end."""
import pytest

from pytaint import run, run_results

IDS = {"CONFIG-001", "CONFIG-002", "PY-CFG-001", "PY-CFG-002", "PY-CFG-004", "AUTH-006", "PY-SESS-003",
       "PY-RES-002", "PY-ERR-004", "PY-LOG-004"}
HEAD = "import os\nimport logging\nfrom flask import Flask\napp = Flask(__name__)\n"
FHEAD = "import os\nfrom fastapi import FastAPI, Request, Depends, HTTPException\nfrom fastapi.security import OAuth2PasswordBearer\napp = FastAPI()\n"


def flask(tmp_path, body, extra=None, head=HEAD):
    files = {"app.py": head + body}
    files.update(extra or {})
    return run(tmp_path, files, "flask")


def fast(tmp_path, body, extra=None, head=FHEAD):
    files = {"main.py": head + body}
    files.update(extra or {})
    return run(tmp_path, files, "fastapi")


def hits(fs, rid, text=None):
    return [f for f in fs if f.check_id == rid and (text is None or text.lower() in f.title.lower())]


def mine(fs):
    return [f for f in fs if f.check_id in IDS]


def sig(fs, rid, text=None):
    return sorted((f.severity, f.confidence) for f in hits(fs, rid, text))


HIGH, MED, LOW = ("high", None), ("medium", None), ("low", None)
R_MED, R_LOW = ("medium", "REVIEW"), ("low", "REVIEW")

HARD_FLASK = """from datetime import timedelta
from flask import session, request
from flask_cors import CORS
from flask_talisman import Talisman
from werkzeug.middleware.proxy_fix import ProxyFix
app.config.update(DEBUG=False, SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Lax", PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
                  MAX_CONTENT_LENGTH=1024 * 1024, SERVER_NAME="example.com")
CORS(app, origins=["https://app.example.com"], supports_credentials=True)
Talisman(app)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

@app.errorhandler(500)
def oops(e):
    return "error", 500

@app.route("/upload", methods=["POST"])
def upload():
    session["a"] = 1
    f = request.files["f"]
    resp = app.make_response("ok")
    resp.set_cookie("session_hint", "1", secure=True, httponly=True)
    return resp

if __name__ == "__main__":
    app.run()
"""

HARD_FAST = """from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)
app.add_middleware(SessionMiddleware, secret_key=os.environ["S"], https_only=True, max_age=3600)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["example.com"])

@app.post("/password/reset")
def reset(request: Request):
    return str(request.base_url)
"""


def test_hardened_flask_app_is_quiet(tmp_path):
    assert mine(flask(tmp_path, HARD_FLASK)) == []


def test_hardened_fastapi_app_is_quiet(tmp_path):
    assert mine(fast(tmp_path, HARD_FAST)) == []


def test_minimal_apps_are_quiet(tmp_path):
    assert mine(flask(tmp_path, "@app.route('/')\ndef i():\n    return 'x'\n")) == []


# -- CONFIG-001 -------------------------------------------------------------------------------------------


@pytest.mark.parametrize("body,want", [
    ("app.config['DEBUG'] = True\n", [MED]),
    ("app.debug = True\n", [MED]),
    ("app.run(debug=True)\n", [MED]),
    ("app.config['DEBUG'] = os.environ.get('D', 'True')\n", [MED]),
    ("app.run(debug=os.getenv('D', True))\n", [MED]),
    ("app.config['DEBUG'] = os.environ['D']\n", []),
    ("app.run(debug=os.environ.get('D'))\n", []),
    ("app.config['DEBUG'] = False\n", []),
    ("app.run(debug=False)\n", []),
    ("from x import flag\napp.config['DEBUG'] = flag\n", [R_LOW]),
    ("from x import flag\napp.run(debug=flag)\n", [R_LOW]),
    ("from x import opts\napp.run(**opts)\n", [R_LOW]),
])
def test_flask_debug(tmp_path, body, want):
    assert sig(flask(tmp_path, body), "CONFIG-001") == want


def test_main_block_debug_is_flagged(tmp_path):
    fs = flask(tmp_path, "if __name__ == '__main__':\n    app.run(debug=True)\n")
    assert sig(fs, "CONFIG-001") == [MED]


def test_unresolved_app_object_debug_still_flagged(tmp_path):
    fs = flask(tmp_path, "", extra={"tool.py": "def f(x, y):\n    x.run(debug=True)\n    y.debug = True\n",
                                    "tests/helper.py": "def g(z):\n    z.run(debug=True)\n"})
    assert sorted((f.file, f.line) for f in hits(fs, "CONFIG-001")) == [
        ("tests/helper.py", 2), ("tool.py", 2), ("tool.py", 3)]


@pytest.mark.parametrize("body,want", [
    ("from werkzeug.serving import run_simple\nrun_simple('0', 80, app, use_debugger=True)\n", [HIGH]),
    ("from werkzeug.serving import run_simple\nrun_simple('0', 80, app, False, True)\n", [HIGH]),
    ("from werkzeug.debug import DebuggedApplication\napp.wsgi_app = DebuggedApplication(app.wsgi_app, True)\n",
     [HIGH]),
    ("from werkzeug.serving import run_simple\nrun_simple('0', 80, app)\n", []),
    ("from werkzeug.serving import run_simple\nrun_simple('0', 80, app, use_debugger=os.environ['D'])\n", []),
    ("from werkzeug.serving import run_simple\nfrom x import d\nrun_simple('0', 80, app, use_debugger=d)\n", [R_MED]),
    ("from werkzeug.debug import DebuggedApplication\nif app.debug:\n    app.wsgi_app = DebuggedApplication(app)\n",
     []),
])
def test_werkzeug_debugger(tmp_path, body, want):
    assert sig(flask(tmp_path, body), "CONFIG-001") == want


def test_dev_config_class_not_flagged(tmp_path):
    cfg = "class Config:\n    DEBUG = False\n\nclass DevelopmentConfig(Config):\n    DEBUG = True\n"
    fs = flask(tmp_path, "from config import Config\napp.config.from_object(Config)\n", extra={"config.py": cfg})
    assert hits(fs, "CONFIG-001") == []


@pytest.mark.parametrize("body,want", [
    ("app = FastAPI(debug=True)\n", [MED]),
    ("app = FastAPI(debug=os.getenv('D', '1'))\n", [MED]),
    ("app = FastAPI(debug=os.environ['D'])\n", []),
    ("app = FastAPI(debug=False)\n", []),
    ("from x import d\napp = FastAPI(debug=d)\n", [R_LOW]),
    ("from starlette.applications import Starlette\napp = Starlette(debug=True)\n", [MED]),
])
def test_asgi_debug(tmp_path, body, want):
    assert sig(fast(tmp_path, body), "CONFIG-001") == want


# -- CONFIG-002 -------------------------------------------------------------------------------------------


@pytest.mark.parametrize("body,want", [
    ("CORS(app)\n", [LOW]),
    ("CORS(app, supports_credentials=True)\n", [HIGH]),
    ("CORS(app, origins='*', supports_credentials=True)\n", [HIGH]),
    ("CORS(app, origins=['https://a.example.com', '*'])\n", [LOW]),
    ("CORS(app, origins=r'https://.*', supports_credentials=True)\n", [HIGH]),
    ("import re\nCORS(app, origins=[re.compile('.*')], supports_credentials=True)\n", [HIGH]),
    ("CORS(app, resources={r'/api/*': {'origins': '*'}}, origins=['https://a.example.com'])\n", [LOW]),
    ("CORS(app, resources={r'/api/*': {'origins': '*', 'supports_credentials': True}})\n", [HIGH]),
    ("CORS(app, resources={r'/api/*': {'origins': 'https://a.example.com'}})\n", []),
    ("CORS(app, resources=r'/api/*')\n", [LOW]),
    ("CORS(app, origins=['https://a.example.com'], supports_credentials=True)\n", []),
    ("CORS(app, origins=os.environ['O'], supports_credentials=True)\n", []),
    ("CORS(app, origins=os.getenv('O', '*'), supports_credentials=True)\n", [HIGH]),
    ("from x import o\nCORS(app, origins=o, supports_credentials=True)\n", [R_MED]),
    ("from x import o\nCORS(app, origins=o)\n", [R_LOW]),
    ("from x import o\nCORS(app, **o)\n", [R_MED]),
    ("from x import r\nCORS(app, resources=r)\n", [R_LOW]),
    ("from x import c\nCORS(app, supports_credentials=c)\n", [MED]),
    ("app.config['CORS_ORIGINS'] = ['https://a.example.com']\nCORS(app)\n", []),
    ("app.config['CORS_ORIGINS'] = '*'\napp.config['CORS_SUPPORTS_CREDENTIALS'] = True\nCORS(app)\n", [HIGH]),
    ("c = CORS()\nc.init_app(app, supports_credentials=True)\n", [HIGH]),
    ("c = CORS(origins=['https://a.example.com'])\nc.init_app(app)\n", []),
])
def test_flask_cors(tmp_path, body, want):
    assert sig(flask(tmp_path, "from flask_cors import CORS\n" + body), "CONFIG-002") == want


@pytest.mark.parametrize("deco,want", [
    ("@cross_origin()", [LOW]),
    ("@cross_origin", [LOW]),
    ("@cross_origin(supports_credentials=True)", [HIGH]),
    ("@cross_origin(origins='https://a.example.com', supports_credentials=True)", []),
])
def test_cross_origin(tmp_path, deco, want):
    body = f"from flask_cors import cross_origin\n@app.route('/a')\n{deco}\ndef a():\n    return 'a'\n"
    assert sig(flask(tmp_path, body), "CONFIG-002") == want


PROTECTED = ("import jwt\ndef user(token: str = ''):\n"
             "    if not token:\n        raise HTTPException(status_code=401)\n    jwt.decode(token, 'k', algorithms=['HS256'])\n    return token\n"
             "@app.get('/me')\ndef me(u=Depends(user)):\n    return u\n")
MW = "from fastapi.middleware.cors import CORSMiddleware\napp.add_middleware(CORSMiddleware, {})\n"


@pytest.mark.parametrize("kw,want", [
    ("allow_origins=['*'], allow_credentials=True", [HIGH]),
    ("allow_origin_regex='.*', allow_credentials=True", [HIGH]),
    (r"allow_origin_regex=r'https://.*\.example\.com', allow_credentials=True", []),
    ("allow_origins=['https://a.example.com'], allow_credentials=True", []),
    ("allow_origins=os.environ['O'].split(','), allow_credentials=True", []),
    ("allow_origins=os.getenv('O', '*').split(','), allow_credentials=True", [HIGH]),
    ("allow_origins=ORIGINS, allow_credentials=True", [R_MED]),
    ("**opts", [R_MED]),
])
def test_asgi_cors(tmp_path, kw, want):
    assert sig(fast(tmp_path, "from x import ORIGINS, opts\n" + MW.format(kw)), "CONFIG-002") == want


def test_cors_low_only_with_protected_route(tmp_path):
    body = MW.format("allow_origins=['*']")
    assert hits(fast(tmp_path / "a", body + "@app.get('/')\ndef i():\n    return 1\n"), "CONFIG-002") == []
    assert sig(fast(tmp_path / "b", body + PROTECTED), "CONFIG-002") == [LOW]


def test_asgi_cors_on_unlinkable_app_is_still_judged(tmp_path):
    body = ("from fastapi.middleware.cors import CORSMiddleware\nfrom x import other\n"
            "other.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)\n")
    assert sig(fast(tmp_path, body), "CONFIG-002") == [HIGH]


# -- PY-CFG-001 ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("read", ["request.base_url", "request.url_for('x')", "request.headers['host']",
                                  "request.headers.get('Host')"])
def test_asgi_host_header(tmp_path, read):
    body = f"@app.post('/password/reset')\ndef send(request: Request):\n    return str({read})\n"
    assert sig(fast(tmp_path, body), "PY-CFG-001") == [R_LOW]


@pytest.mark.parametrize("mw,want", [
    ("allowed_hosts=['example.com']", []),
    ("allowed_hosts=['*']", [R_LOW]),
    ("", [R_LOW]),
    ("allowed_hosts=os.environ['H'].split(',')", []),
    ("allowed_hosts=HOSTS", [R_LOW]),
])
def test_asgi_trusted_host(tmp_path, mw, want):
    body = ("from x import HOSTS\nfrom fastapi.middleware.trustedhost import TrustedHostMiddleware\n"
            f"app.add_middleware(TrustedHostMiddleware, {mw})\n"
            "@app.post('/forgot')\ndef forgot(request: Request):\n    return str(request.base_url)\n")
    assert sig(fast(tmp_path, body), "PY-CFG-001") == want


def test_host_header_needs_a_sensitive_handler_and_follows_helpers(tmp_path):
    body = "@app.get('/items')\ndef items(request: Request):\n    return str(request.base_url)\n"
    assert hits(fast(tmp_path / "a", body), "PY-CFG-001") == []
    body = ("def link(request):\n    return str(request.base_url)\n"
            "@app.post('/invite')\ndef send(request: Request):\n    return link(request)\n")
    assert sig(fast(tmp_path / "b", body), "PY-CFG-001") == [R_LOW]


@pytest.mark.parametrize("cfg,read,want", [
    ("", "url_for('x', _external=True)", [R_LOW]),
    ("app.config['SERVER_NAME'] = 'example.com'\n", "url_for('x', _external=True)", []),
    ("app.config['SERVER_NAME'] = os.environ['S']\n", "url_for('x', _external=True)", [R_LOW]),
    ("", "url_for('x')", []),
    ("", "request.host_url", [R_LOW]),
    ("", "request.url_root", [R_LOW]),
    ("", "request.host", [R_LOW]),
    # SERVER_NAME does not check the Host header that host_url and url_root are built from
    ("app.config['SERVER_NAME'] = 'example.com'\n", "request.host_url", [R_LOW]),
])
def test_flask_host_header(tmp_path, cfg, read, want):
    body = (f"from flask import url_for, request\n{cfg}@app.route('/reset-password', methods=['POST'])\n"
            f"def send():\n    return {read}\n")
    assert sig(flask(tmp_path, body), "PY-CFG-001") == want


# -- PY-CFG-002, PY-CFG-004 ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("call,https,csp", [
    ("Talisman(app, force_https=False)", [MED], []),
    ("Talisman(app, force_https=os.getenv('F', False))", [MED], []),
    ("Talisman(app, force_https=os.environ['F'])", [], []),
    ("Talisman(app, force_https=flag)", [R_LOW], []),
    ("Talisman(app, content_security_policy=None)", [], [LOW]),
    ("Talisman(app, content_security_policy=False)", [], [LOW]),
    ("Talisman(app, content_security_policy={'default-src': \"'self'\"})", [], []),
    ("Talisman(app, content_security_policy=flag)", [], [R_LOW]),
    ("Talisman(app, content_security_policy=os.environ['C'])", [], []),
    ("t = Talisman()\nt.init_app(app, force_https=False)", [MED], []),
])
def test_talisman(tmp_path, call, https, csp):
    fs = flask(tmp_path, f"from flask_talisman import Talisman\nfrom x import flag\n{call}\n")
    assert (sig(fs, "PY-CFG-002"), sig(fs, "PY-CFG-004")) == (https, csp)


@pytest.mark.parametrize("args,want", [
    ("x_for=1, x_proto=1", []),
    ("x_for=2", [R_LOW]),
    ("2", [R_LOW]),
    ("x_host=os.getenv('H', '3')", [R_LOW]),
    ("x_for=os.environ['H']", []),
    ("x_for=n", [R_LOW]),
])
def test_proxy_fix(tmp_path, args, want):
    body = ("from werkzeug.middleware.proxy_fix import ProxyFix\nfrom x import n\n"
            f"app.wsgi_app = ProxyFix(app.wsgi_app, {args})\n")
    assert sig(flask(tmp_path, body), "PY-CFG-002") == want


# -- AUTH-006 ---------------------------------------------------------------------------------------------------------


SESS = "from flask import session\n"


def test_cookie_settings_missing_only_with_session_use(tmp_path):
    assert hits(flask(tmp_path / "a", ""), "AUTH-006") == []
    for i, use in enumerate((SESS, "import flask_login\n", "from flask_login import LoginManager\n")):
        fs = flask(tmp_path / f"b{i}", use)
        assert sig(fs, "AUTH-006", "SECURE") == [MED]
        assert sig(fs, "AUTH-006", "SAMESITE") == [LOW]
        assert sig(fs, "AUTH-006", "HTTPONLY") == []


@pytest.mark.parametrize("cfg,name,want", [
    ("SESSION_COOKIE_SECURE = False", "SECURE", [MED]),
    ("SESSION_COOKIE_SECURE = os.getenv('S', False)", "SECURE", [MED]),
    ("SESSION_COOKIE_SECURE = os.environ['S']", "SECURE", []),
    ("SESSION_COOKIE_SECURE = flag", "SECURE", [R_LOW]),
    ("SESSION_COOKIE_HTTPONLY = False", "HTTPONLY", [MED]),
    ("SESSION_COOKIE_HTTPONLY = os.environ['S']", "HTTPONLY", []),
    ("SESSION_COOKIE_SAMESITE = None", "SAMESITE", [LOW]),
    ("SESSION_COOKIE_SAMESITE = 'None'", "SAMESITE", [LOW]),
    ("SESSION_COOKIE_SAMESITE = 'Strict'", "SAMESITE", []),
])
def test_flask_cookie_settings(tmp_path, cfg, name, want):
    fs = flask(tmp_path, f"{SESS}from x import flag\napp.config.update({cfg.replace(' = ', '=')})\n")
    assert sig(fs, "AUTH-006", name) == want


def test_two_apps_are_judged_separately(tmp_path):
    body = (SESS + "app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_SAMESITE='Lax', DEBUG=False)\n"
            "other = Flask('o')\nother.config.update(DEBUG=True)\n")
    fs = mine(flask(tmp_path, body))
    line = (HEAD + body).splitlines().index("other = Flask('o')") + 1
    assert sorted((f.check_id, f.line) for f in fs) == [
        ("AUTH-006", line), ("AUTH-006", line), ("CONFIG-001", line + 1)]


def test_from_envvar_turns_missing_into_review(tmp_path):
    fs = flask(tmp_path, SESS + "app.config.from_envvar('SETTINGS')\n")
    assert sig(fs, "AUTH-006", "SECURE") == [R_LOW]
    assert sig(fs, "AUTH-006", "SAMESITE") == [R_LOW]


@pytest.mark.parametrize("kw,secure,life", [
    ("secret_key='k'", [MED], []),
    ("secret_key='k', https_only=False", [MED], []),
    ("secret_key='k', https_only=True, max_age=None", [], []),
    ("secret_key='k', https_only=True, max_age=2592001", [], [LOW]),
    ("secret_key='k', https_only=True, max_age=60 * 60 * 24 * 30", [], []),
    ("secret_key='k', https_only=os.environ['H']", [], []),
    ("secret_key='k', https_only=flag, max_age=flag", [R_LOW], [R_LOW]),
    ("**flag", [R_LOW], [R_LOW]),
])
def test_session_middleware(tmp_path, kw, secure, life):
    body = ("from x import flag\nfrom starlette.middleware.sessions import SessionMiddleware\n"
            f"app.add_middleware(SessionMiddleware, {kw})\n")
    fs = fast(tmp_path, body)
    assert (sig(fs, "AUTH-006"), sig(fs, "PY-SESS-003")) == (secure, life)


@pytest.mark.parametrize("value,want", [
    ("timedelta(days=31)", [LOW]),
    ("timedelta(days=30)", []),
    ("2592001", [LOW]),
    ("os.environ['L']", []),
    ("flag", [R_LOW]),
])
def test_permanent_session_lifetime(tmp_path, value, want):
    body = f"from datetime import timedelta\nfrom x import flag\napp.config['PERMANENT_SESSION_LIFETIME'] = {value}\n"
    assert sig(flask(tmp_path, body), "PY-SESS-003") == want


@pytest.mark.parametrize("call,want", [
    ("r.set_cookie('session_id', v)", [MED]),
    ("r.set_cookie('auth', v, secure=True)", [MED]),
    ("r.set_cookie('jwt', v, secure=True, httponly=False)", [MED]),
    ("r.set_cookie(key='remember_me', value=v, httponly=True)", [MED]),
    ("r.set_signed_cookie('token', v)", [MED]),
    ("r.set_cookie('sid', v, secure=True, httponly=True)", []),
    ("r.set_cookie('sid', v, 60, None, '/', None, True, True)", []),
    ("r.set_cookie('sid', v, secure=os.environ['S'], httponly=True)", []),
    ("r.set_cookie('sid', v, secure=flag, httponly=True)", [R_LOW]),
    ("r.set_cookie(COOKIE_NAME, v, secure=True, httponly=True)", []),
])
def test_cookie_calls(tmp_path, call, want):
    body = f"from x import flag, COOKIE_NAME\ndef f(r, v):\n    {call}\n"
    assert sig(flask(tmp_path, body), "AUTH-006") == want


@pytest.mark.parametrize("call", [
    "r.set_cookie('session', v, **opts)",
    "r.set_cookie(name, v)",
    "r.set_cookie(*opts)",
    "r.set_cookie('session', v, secure=True, **opts)",
])
def test_cookie_splat_and_dynamic_name_are_review(tmp_path, call):
    body = f"def f(r, v, name, opts):\n    {call}\n"
    assert sig(flask(tmp_path, body), "AUTH-006") == [R_LOW]


def test_theme_cookie_not_flagged(tmp_path):
    assert hits(flask(tmp_path, "def f(r):\n    r.set_cookie('theme', 'dark')\n"), "AUTH-006") == []


# -- PY-RES-002, PY-ERR-004, PY-LOG-004 -----------------------------------------------------------------------------


UP = "from flask import request\n@app.route('/u', methods=['POST'])\ndef u():\n    return request.files['f'].filename\n"


@pytest.mark.parametrize("cfg,want", [
    ("", [MED]),
    ("app.config['MAX_CONTENT_LENGTH'] = None\n", [MED]),
    ("app.config['MAX_CONTENT_LENGTH'] = 1000\n", []),
    ("app.config['MAX_CONTENT_LENGTH'] = os.environ['M']\n", []),
    ("app.config['MAX_CONTENT_LENGTH'] = int(os.getenv('M', '100'))\n", []),
    ("from x import m\napp.config['MAX_CONTENT_LENGTH'] = m\n", [R_LOW]),
    ("app.config.from_pyfile('c.cfg')\n", [R_LOW]),
])
def test_max_content_length(tmp_path, cfg, want):
    assert sig(flask(tmp_path, cfg + UP), "PY-RES-002") == want


def test_max_content_length_needs_an_upload_reader(tmp_path):
    assert hits(flask(tmp_path, ""), "PY-RES-002") == []


@pytest.mark.parametrize("body,want", [
    ("app.config['PROPAGATE_EXCEPTIONS'] = True\n", [LOW]),
    ("app.config['PROPAGATE_EXCEPTIONS'] = False\n", []),
    ("app.config['PROPAGATE_EXCEPTIONS'] = os.environ['P']\n", []),
    ("from x import p\napp.config['PROPAGATE_EXCEPTIONS'] = p\n", [R_LOW]),
    ("app.config['PROPAGATE_EXCEPTIONS'] = True\n@app.errorhandler(Exception)\ndef h(e):\n    return 'x', 500\n", []),
    ("app.config['PROPAGATE_EXCEPTIONS'] = True\ndef h(e):\n    return 'x', 500\napp.register_error_handler(500, h)\n",
     []),
    ("app.config['PROPAGATE_EXCEPTIONS'] = True\n@app.errorhandler(404)\ndef h(e):\n    return 'x', 404\n", [LOW]),
    ("app.config['PROPAGATE_EXCEPTIONS'] = True\nif app.debug:\n"
     "    app.register_error_handler(500, str)\n", [LOW]),
])
def test_propagate_exceptions(tmp_path, body, want):
    assert sig(flask(tmp_path, body), "PY-ERR-004") == want


@pytest.mark.parametrize("body,want", [
    ("logging.disable()\n", [LOW]),
    ("logging.disable(logging.CRITICAL)\n", [LOW]),
    ("logging.disable(50)\n", [LOW]),
    ("if __name__ == '__main__':\n    logging.disable(logging.CRITICAL)\n", [LOW]),
    ("logging.disable(logging.DEBUG)\n", []),
    ("logging.disable(os.environ['L'])\n", []),
    ("from x import level\nlogging.disable(level)\n", [R_LOW]),
    ("if app.debug:\n    logging.disable()\n", []),
    ("def quiet():\n    logging.disable()\n", []),
])
def test_logging_disabled(tmp_path, body, want):
    assert sig(flask(tmp_path, body), "PY-LOG-004") == want


def test_findings_carry_api_surface(tmp_path):
    fs = fast(tmp_path, MW.format("allow_origins=['*'], allow_credentials=True") + "@app.get('/')\ndef i():\n    return 1\n")
    assert [f.api_surface for f in hits(fs, "CONFIG-002")] == [True]


def test_two_web_analyzers_report_once(tmp_path):
    files = {"app.py": HEAD + "app.run(debug=True)\n", "main.py": FHEAD.replace("app = FastAPI()", "api = FastAPI(debug=True)")}
    results = run_results(tmp_path, files, ["flask", "fastapi"])
    assert sorted(f.file for r in results for f in hits(r.findings, "CONFIG-001")) == ["app.py", "main.py"]


def test_conditional_trusted_host_does_not_clear(tmp_path):
    body = ("from x import flag\nfrom fastapi.middleware.trustedhost import TrustedHostMiddleware\n"
            "if flag:\n    app.add_middleware(TrustedHostMiddleware, allowed_hosts=['example.com'])\n"
            "@app.post('/forgot')\ndef forgot(request: Request):\n    return str(request.base_url)\n")
    assert sig(fast(tmp_path, body), "PY-CFG-001") == [R_LOW]


# -- fix round 1 ------------------------------------------------------------------------------------------


def test_flask_star_import_is_read(tmp_path):
    body = ("from flask import *\napp = Flask(__name__)\napp.config['SESSION_COOKIE_HTTPONLY'] = False\n"
            "@app.route('/u', methods=['POST'])\ndef u():\n    session['a'] = 1\n    return request.files['f']\n")
    fs = flask(tmp_path, body, head="")
    assert sig(fs, "AUTH-006", "HTTPONLY") == [MED]
    assert sig(fs, "PY-RES-002") == [MED]


def test_flask_cors_star_import_is_read(tmp_path):
    fs = flask(tmp_path, "from flask import Flask\nfrom flask_cors import *\napp = Flask(__name__)\n"
               "CORS(app, supports_credentials=True)\n", head="")
    assert sig(fs, "CONFIG-002") == [HIGH]


@pytest.mark.parametrize("body", [
    "from x import settings\nif settings.DEBUG:\n    app.add_middleware(CORSMiddleware, allow_origins=['*'], "
    "allow_credentials=True)\n",
    "from x import settings\nif settings.DEBUG:\n    app.add_middleware(SessionMiddleware, secret_key='k', "
    "max_age=99999999)\n",
])
def test_asgi_middleware_behind_a_dev_guard(tmp_path, body):
    head = ("from fastapi.middleware.cors import CORSMiddleware\n"
            "from starlette.middleware.sessions import SessionMiddleware\n")
    assert mine(fast(tmp_path, head + body)) == []


@pytest.mark.parametrize("body", [
    "from flask_cors import CORS\nif app.debug:\n    CORS(app, supports_credentials=True)\n",
    "from flask_cors import cross_origin\nif app.debug:\n    @app.route('/a')\n"
    "    @cross_origin(supports_credentials=True)\n    def a():\n        return 'a'\n",
    "def f(r):\n    if app.debug:\n        r.set_cookie('session', 'v')\n",
    "from flask_cors import CORS\nif os.environ.get('DEV'):\n    CORS(app, supports_credentials=True)\n",
])
def test_flask_sites_behind_a_dev_guard(tmp_path, body):
    assert mine(flask(tmp_path, body)) == []


@pytest.mark.parametrize("body", [
    "app.config['DEBUG'] = True\nif app.debug:\n    CORS(app, supports_credentials=True)\n",
    "if not app.debug:\n    CORS(app, supports_credentials=True)\n",
    "if os.environ.get('DEV', 'false'):\n    CORS(app, supports_credentials=True)\n",
    "if os.environ.get('DEBUG_DISABLED'):\n    CORS(app, supports_credentials=True)\n",
])
def test_guards_that_ship_do_not_skip(tmp_path, body):
    assert hits(flask(tmp_path, "from flask_cors import CORS\n" + body), "CONFIG-002")


@pytest.mark.parametrize("body", [
    "if os.environ.get('DEV'):\n    app.run(debug=True)\n",
    "if os.getenv('FLASK_DEBUG') == '1':\n    app.debug = True\n",
    "if app.config['ENV'] == 'development':\n    app.run(debug=True)\n",
])
def test_old_debug_reach_behind_a_dev_guard_is_review(tmp_path, body):
    assert sig(flask(tmp_path, body), "CONFIG-001") == [R_LOW]


def test_old_debug_reach_in_a_test_file_is_review(tmp_path):
    fs = flask(tmp_path, "app.run(debug=True)\n",
               extra={"tests/conftest.py": "from app import app\napp.run(debug=True)\napp.debug = True\n"})
    assert sorted((f.file, f.severity, f.confidence) for f in hits(fs, "CONFIG-001")) == [
        ("app.py", "medium", None), ("tests/conftest.py", "low", "REVIEW"), ("tests/conftest.py", "low", "REVIEW")]


TALISMAN = "from flask import session\nfrom flask_talisman import Talisman\n"


@pytest.mark.parametrize("call,secure,httponly", [
    ("Talisman(app)", [], []),
    ("t = Talisman()\nt.init_app(app)", [], []),
    ("def setup(app):\n    Talisman(app)", [], []),
    ("Talisman(app, session_cookie_secure=False)", [MED], []),
    ("Talisman(app, session_cookie_http_only=False)", [], [MED]),
    ("from x import f\nTalisman(app, session_cookie_secure=f, session_cookie_http_only=f)", [R_LOW], [R_LOW]),
    ("from x import o\nTalisman(app, **o)", [R_LOW], [R_LOW]),
    ("from x import f\nif f:\n    Talisman(app)", [R_LOW], []),
    ("if app.debug:\n    Talisman(app)", [MED], []),
    ("t = Talisman()", [MED], []),
    ("app.config['SESSION_COOKIE_SECURE'] = False\nTalisman(app)", [MED], []),
])
def test_talisman_cookie_defaults(tmp_path, call, secure, httponly):
    fs = flask(tmp_path, f"{TALISMAN}{call}\n")
    assert (sig(fs, "AUTH-006", "SECURE"), sig(fs, "AUTH-006", "HTTPONLY")) == (secure, httponly)


def test_talisman_covers_only_its_own_app(tmp_path):
    body = TALISMAN + "other = Flask('o')\nTalisman(other)\n"
    fs = flask(tmp_path, body)
    assert [f.line for f in hits(fs, "AUTH-006", "SECURE")] == [4]


FORM = ("from flask_wtf import FlaskForm\nfrom flask_wtf.file import FileField\n"
        "from wtforms import MultipleFileField, StringField\n")
VIEW = "@app.route('/u', methods=['POST'])\ndef u():\n    f = {}()\n    return 'x'\n"


@pytest.mark.parametrize("cls,want", [
    ("class F(FlaskForm):\n    doc = FileField()\n", [MED]),
    ("class F(FlaskForm):\n    docs = MultipleFileField()\n", [MED]),
    ("class Base(FlaskForm):\n    doc = FileField()\nclass F(Base):\n    pass\n", [MED]),
    ("class F(FlaskForm):\n    name = StringField()\n", []),
])
def test_file_field_form_counts_as_upload(tmp_path, cls, want):
    assert sig(flask(tmp_path, FORM + cls + VIEW.format("F")), "PY-RES-002") == want


def test_file_field_form_from_another_module(tmp_path):
    body = "import forms\n" + VIEW.format("forms.F")
    fs = flask(tmp_path, body, extra={"forms.py": FORM + "class F(FlaskForm):\n    doc = FileField()\n"})
    assert sig(fs, "PY-RES-002") == [MED]


@pytest.mark.parametrize("write", ["app.config |= {'DEBUG': True, 'SESSION_COOKIE_HTTPONLY': False}",
                                   "app.config.update({'DEBUG': True, 'SESSION_COOKIE_HTTPONLY': False})"])
def test_config_merge_is_read(tmp_path, write):
    fs = flask(tmp_path, write + "\n")
    assert sig(fs, "CONFIG-001") == [MED]
    assert sig(fs, "AUTH-006", "HTTPONLY") == [MED]


def test_config_merge_leaves_the_app_readable(tmp_path):
    fs = flask(tmp_path, "from flask import session\napp.config |= {'SESSION_COOKIE_SAMESITE': 'Lax'}\n")
    assert sig(fs, "AUTH-006", "SECURE") == [MED]


def test_unread_config_merge_is_review(tmp_path):
    fs = flask(tmp_path, "from flask import session\nfrom x import extra\napp.config |= extra\n")
    assert sig(fs, "AUTH-006", "SECURE") == [R_LOW]


def test_apiflask_is_a_flask_app(tmp_path):
    head = "from apiflask import APIFlask\nfrom flask import session\napp = APIFlask(__name__)\n"
    fs = flask(tmp_path, "app.config['DEBUG'] = True\n", head=head)
    assert sig(fs, "CONFIG-001") == [MED]
    assert sig(fs, "AUTH-006", "SECURE") == [MED]


@pytest.mark.parametrize("call,want", [
    ("r.set_cookie('session', '', expires=0)", []),
    ("r.set_cookie('session', '', max_age=0)", []),
    ("r.set_cookie('session', '', 0)", []),
    ("r.set_cookie('session', v, max_age=3600, expires=0)", [MED]),
    ("r.set_cookie('session', v, max_age=flag, expires=0)", [MED]),
    ("r.set_cookie('sidebar', v)", []),
    ("r.set_cookie('x-inside', v)", []),
    ("r.set_cookie('sid', v)", [MED]),
    ("r.set_cookie('connect.sid', v)", [MED]),
    ("r.set_cookie('userSid', v)", [MED]),
    ("r.set_cookie('PHPSESSID', v)", [MED]),
    ("r.set_cookie('authtoken', v)", [MED]),
])
def test_cookie_deletion_and_name_segments(tmp_path, call, want):
    body = f"from x import flag\ndef f(r, v):\n    {call}\n"
    assert sig(flask(tmp_path, body), "AUTH-006") == want


CORS_STAR = "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)\n"
CORS_IMPORT = "from fastapi.middleware.cors import CORSMiddleware\n"


def guarded_cors(test, branch):
    if branch == "body":
        return f"{CORS_IMPORT}if {test}:\n    {CORS_STAR}"
    return f"{CORS_IMPORT}if {test}:\n    pass\nelse:\n    {CORS_STAR}"


@pytest.mark.parametrize("test,branch", [
    ("os.getenv('DEBUG') == 'false'", "body"),
    ("os.getenv('DEBUG') == 'False'", "body"),
    ("os.getenv('DEBUG') == '0'", "body"),
    ("os.environ['FLASK_DEBUG'] == '0'", "body"),
    ("'off' == os.getenv('DEBUG')", "body"),
    ("os.getenv('DEBUG') == 'no'", "body"),
    ("os.getenv('DEBUG') == 'production'", "body"),
    ("os.getenv('DEBUG') == 1", "body"),
    ("os.getenv('DEBUG') != 'false'", "else"),
    ("os.getenv('DEBUG') != 'false'", "body"),
    ("os.getenv('DEBUG') != 'prod'", "else"),
])
def test_off_word_comparison_is_not_a_dev_guard(tmp_path, test, branch):
    assert sig(fast(tmp_path, guarded_cors(test, branch)), "CONFIG-002") == [HIGH]


@pytest.mark.parametrize("test,branch", [
    ("os.getenv('DEBUG') == 'true'", "body"),
    ("os.getenv('DEBUG') == 'True'", "body"),
    ("os.getenv('DEBUG') == '1'", "body"),
    ("os.environ['FLASK_DEBUG'] == 'on'", "body"),
    ("os.getenv('DEBUG') != 'true'", "else"),
])
def test_on_word_comparison_is_a_dev_guard(tmp_path, test, branch):
    assert mine(fast(tmp_path, guarded_cors(test, branch))) == []


def test_werkzeug_debugger_under_an_off_word_comparison(tmp_path):
    fs = flask(tmp_path, "from werkzeug.debug import DebuggedApplication\nif os.getenv('DEBUG') == '0':\n"
               "    app.wsgi_app = DebuggedApplication(app.wsgi_app, True)\n")
    assert sig(fs, "CONFIG-001") == [HIGH]
