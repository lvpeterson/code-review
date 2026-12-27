"""Fixes logged during Plan 3: mixed Flask/FastAPI projects, environment-name dev guards,
recursion guards and noise filters that downgrade rather than silence."""
import pytest

import pytaint

_REQS = "flask\nfastapi\n"

_FLASK = """from flask import Flask, request
from models import Order

app = Flask(__name__)


@app.get('/flask/orders/<int:order_id>')
def flask_order(order_id):
    return Order.query.get(order_id).to_dict()
"""

_FASTAPI = """from fastapi import FastAPI
from models import Order, db

app = FastAPI()


@app.get('/fastapi/orders/{order_id}')
def fastapi_order(order_id: int):
    return db.query(Order).get(order_id)
"""

_MODELS = """from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer)
"""


def _scan(tmp_path, files):
    results = pytaint.run_results(tmp_path, files, ["flask", "fastapi"])
    return {r.framework: r for r in results}


def _paths(result):
    return sorted(r.path for r in result.routes)


@pytest.mark.parametrize("flask_file,fastapi_file", [("a_web.py", "b_api.py"), ("b_web.py", "a_api.py")])
def test_flask_and_fastapi_apps_with_the_same_name_each_keep_their_routes(tmp_path, flask_file, fastapi_file):
    by = _scan(tmp_path, {"requirements.txt": _REQS, "models.py": _MODELS,
                          flask_file: _FLASK, fastapi_file: _FASTAPI})
    assert _paths(by["flask"]) == ["/flask/orders/<int:order_id>"]
    assert _paths(by["fastapi"]) == ["/fastapi/orders/{order_id}"]
    assert all(r.meta.get("auth_state") for f in by for r in by[f].routes)
    found = [f for r in by.values() for f in r.findings]
    for rel in (flask_file, fastapi_file):
        ids = {f.check_id for f in found if str(f.file).endswith(rel)}
        assert "PY-AUTHZ-001" in ids, (rel, ids)


def test_factory_built_flask_app_is_not_vetoed_by_a_fastapi_app_of_the_same_name(tmp_path):
    flask = """from factory import create_app

app = create_app()


@app.route('/made')
def made():
    return 'x'
"""
    factory = """from flask import Flask


def create_app():
    return Flask(__name__)
"""
    by = _scan(tmp_path, {"requirements.txt": _REQS, "models.py": _MODELS, "web.py": flask,
                          "factory.py": factory, "api.py": _FASTAPI})
    assert "/made" in _paths(by["flask"])


def test_app_passed_as_a_parameter_is_kept_by_both_with_merged_findings(tmp_path):
    views = """from flask import jsonify
from models import Order


def register(app):
    @app.get('/registered/<int:order_id>')
    def registered(order_id):
        return Order.query.get(order_id).to_dict()
"""
    by = _scan(tmp_path, {"requirements.txt": _REQS, "models.py": _MODELS, "views.py": views, "api.py": _FASTAPI})
    assert "/registered/<int:order_id>" in _paths(by["flask"])
    assert "/registered/<int:order_id>" in _paths(by["fastapi"])
    places = [(f.check_id, f.line) for r in by.values() for f in r.findings if str(f.file).endswith("views.py")]
    assert {"AUTH-001", "PY-AUTHZ-001"} <= {c for c, _ in places}
    assert len(places) == len(set(places))


def test_imported_app_is_resolved_to_its_own_constructor(tmp_path):
    views = """from web import app


@app.get('/extra')
def extra():
    return 'x'
"""
    by = _scan(tmp_path, {"requirements.txt": _REQS, "models.py": _MODELS, "web.py": _FLASK,
                          "views.py": views, "zz_api.py": _FASTAPI})
    assert "/extra" in _paths(by["flask"])
    assert "/extra" not in _paths(by["fastapi"])


# -- ownership: fix round 1 --------------------------------------------------------------------

_FASTAPI_REQS = "fastapi\nflask-sqlalchemy\n"
_LOAD_IDS = {"AUTH-001", "PY-AUTHZ-001"}


def _ids(result):
    return sorted(f.check_id for f in result.findings if f.check_id in _LOAD_IDS)


def test_flask_route_in_a_module_importing_a_fastapi_helper_is_kept(tmp_path):
    views = """from fastapi.encoders import jsonable_encoder
from web import app
from models import Order


@app.get('/flask/orders/<int:order_id>')
def flask_order(order_id):
    return jsonable_encoder(Order.query.get(order_id))
"""
    web = "from flask import Flask\n\napp = Flask(__name__)\n"
    by = _scan(tmp_path, {"requirements.txt": _REQS, "models.py": _MODELS, "web.py": web, "views.py": views})
    assert _paths(by["flask"]) == ["/flask/orders/<int:order_id>"]
    assert _ids(by["flask"]) == ["AUTH-001", "PY-AUTHZ-001"]


def test_flask_app_mounted_under_fastapi_does_not_take_the_fastapi_routes(tmp_path):
    main = """from fastapi import FastAPI
from fastapi.middleware.wsgi import WSGIMiddleware
from flask import Flask
from models import Order, db

app = FastAPI()
flask_app = Flask(__name__)
app.mount('/v1', WSGIMiddleware(flask_app))


@app.get('/fastapi/orders/{order_id}')
def fastapi_order(order_id: int, next: str = ''):
    return db.query(Order).get(order_id)
"""
    by = _scan(tmp_path, {"requirements.txt": _REQS, "models.py": _MODELS, "main.py": main})
    assert _paths(by["flask"]) == []
    assert _paths(by["fastapi"]) == ["/fastapi/orders/{order_id}"]
    assert "PY-AUTHZ-001" in _ids(by["fastapi"])
    assert not {f.check_id for f in by["flask"].findings} & {"PY-XSS-003", "SSRF-001", "AUTH-001", "PY-AUTHZ-001"}


def test_fastapi_routes_in_a_module_importing_flask_sqlalchemy_are_not_flask_routes(tmp_path):
    api = """from fastapi import FastAPI
from flask_sqlalchemy import SQLAlchemy
from models import Order, db

app = FastAPI()


@app.get('/x/{order_id}')
def one(order_id: int):
    return db.query(Order).get(order_id)
"""
    by = _scan(tmp_path, {"requirements.txt": _REQS, "models.py": _MODELS, "api.py": api})
    assert _paths(by["flask"]) == []
    assert _paths(by["fastapi"]) == ["/x/{order_id}"]


@pytest.mark.parametrize("mine,cls,other", [("flask", "Flask", "fastapi"), ("fastapi", "FastAPI", "flask")])
def test_factory_app_imported_into_a_bare_module_follows_the_factory_module(tmp_path, mine, cls, other):
    web = f"""from {mine} import {cls}


def create_app():
    return {cls}(__name__)


app = create_app()
"""
    views = """from web import app


@app.get('/made')
def made():
    return 'x'
"""
    files = {"requirements.txt": _REQS, "models.py": _MODELS, "web.py": web, "views.py": views,
             "api.py": _FASTAPI if other == "fastapi" else _FLASK}
    by = _scan(tmp_path, files)
    assert "/made" in _paths(by[mine])
    assert "/made" not in _paths(by[other])


def test_extension_packages_do_not_count_as_the_framework(tmp_path):
    api = """from flask_sqlalchemy import SQLAlchemy
from deps import app
from models import Order, db


@app.get('/x/{order_id}')
def one(order_id: int):
    return db.query(Order).get(order_id)
"""
    by = {r.framework: r for r in pytaint.run_results(tmp_path, {"requirements.txt": _FASTAPI_REQS, "models.py": _MODELS, "api.py": api,
                          "deps.py": "from builder import build\n\napp = build()\n"}, ["fastapi"])}
    assert _paths(by["fastapi"]) == ["/x/{order_id}"]
    assert _ids(by["fastapi"]) == ["AUTH-001", "PY-AUTHZ-001"]


def test_undecidable_app_reports_each_finding_once(tmp_path):
    api = """from flask import Flask
from fastapi import FastAPI
from factory import build
from models import Order, db

app = build()


@app.get('/both/{order_id}')
def both(order_id: int):
    return db.query(Order).get(order_id)
"""
    by = _scan(tmp_path, {"requirements.txt": _REQS, "models.py": _MODELS, "api.py": api})
    assert _paths(by["flask"]) == _paths(by["fastapi"]) == ["/both/{order_id}"]
    found = [f for r in by.values() for f in r.findings if f.check_id in _LOAD_IDS]
    assert sorted(f.check_id for f in found) == ["AUTH-001", "PY-AUTHZ-001"]
    for f in found:
        assert "both the flask and fastapi" in f.description, f.description


def test_same_place_merge_keeps_the_stronger_finding_and_leaves_one_framework_alone():
    from checks.py.merge import postprocess
    from core.models import Finding, ScanResult

    def finding(severity, confidence, title):
        return Finding("AUTH-001", severity, title, "d.", "a.py", 3, confidence=confidence)

    flask = ScanResult("python", "flask", findings=[finding("low", "REVIEW", "weak"), finding("low", None, "second")])
    fastapi = ScanResult("python", "fastapi", findings=[finding("high", None, "strong")])
    postprocess([flask, fastapi])
    kept = flask.findings + fastapi.findings
    assert [(f.title, f.severity, f.confidence) for f in kept] == [("strong", "high", None), ("second", "low", None)]
    assert "flask and fastapi" in kept[0].description and "flask and fastapi" not in kept[1].description


# -- environment-name dev guards --------------------------------------------------------------

_GUARDED = """import os
from flask import Flask
from flask_cors import CORS
from flasgger import Swagger
from werkzeug.debug import DebuggedApplication
import settings
from settings import ENVIRONMENT

app = Flask(__name__)
ENV = os.getenv('ENV', 'production')

if {test}:
    Swagger(app)
    CORS(app, supports_credentials=True)
    app.wsgi_app = DebuggedApplication(app.wsgi_app, True)
"""
_SETTINGS = """import os

ENVIRONMENT = os.environ.get('APP_ENV', 'production')
"""
_GUARD_IDS = {"PY-INV-001", "CONFIG-001", "CONFIG-002"}


def _guarded(tmp_path, test, source=_GUARDED, settings=_SETTINGS):
    found = pytaint.run(tmp_path, {"requirements.txt": "flask\n", "app.py": source.replace("{test}", test),
                                   "settings.py": settings}, "flask")
    return {f.check_id for f in found} & _GUARD_IDS


@pytest.mark.parametrize("test", [
    "os.getenv('FLASK_ENV') == 'development'",
    "'dev' == os.getenv('DJANGO_ENV', 'production')",
    "ENV == 'dev'",
    "ENVIRONMENT == 'local'",
    "settings.ENVIRONMENT == 'testing'",
    "os.environ['STAGE'] == 'test'",
    "os.environ.get('ENV', 'production') != 'production'",
    "os.getenv('APP_ENV', 'prod') != 'prod'",
    "os.getenv('ENVIRONMENT', 'production') not in ('prod', 'production')",
    "ENV != 'production'",
])
def test_environment_name_guard_is_a_dev_guard(tmp_path, test):
    assert _guarded(tmp_path, test) == set()


@pytest.mark.parametrize("test", [
    "os.getenv('ENV', 'dev') == 'dev'",
    "os.getenv('ENV', 'development') == 'test'",
    "os.getenv('FLASK_ENV', 'Debug') == 'local'",
    "os.getenv('ENV', 'prod') != 'production'",
    "os.getenv('ENV', 'dev') != 'production'",
    "os.getenv('ENV', 'production') != 'dev'",
    "os.getenv('ENV', 'production') not in ('prod',)",
    "os.getenv('ENV', 'production') not in ('production', 'staging')",
    "os.getenv('ENV', default_env()) == 'dev'",
    "os.getenv('REGION') == 'dev'",
])
def test_environment_comparison_that_ships_is_reported(tmp_path, test):
    assert {"CONFIG-001", "CONFIG-002"} <= _guarded(tmp_path, test)


@pytest.mark.parametrize("rebinding", [
    "ENV = 'dev'\n",
    "def use():\n    global ENV\n    ENV = 'dev'\n",
    "settings.ENV = 'dev'\n",
])
def test_rebound_environment_name_is_reported(tmp_path, rebinding):
    source = _GUARDED.replace("if {test}:", rebinding + "if {test}:")
    assert {"CONFIG-001", "CONFIG-002"} <= _guarded(tmp_path, "ENV == 'dev'", source)


def test_parameter_shadowing_the_environment_name_is_reported(tmp_path):
    source = _GUARDED.replace("if {test}:\n", "def mount(app, ENV):\n  if {test}:\n")
    assert {"CONFIG-001", "CONFIG-002"} <= _guarded(tmp_path, "ENV == 'dev'", source)


def test_debug_run_under_an_environment_guard_stays_a_review_item(tmp_path):
    found = pytaint.run(tmp_path, {"requirements.txt": "flask\n", "app.py": (
        "import os\nfrom flask import Flask\napp = Flask(__name__)\n"
        "if os.getenv('FLASK_ENV') == 'development':\n    app.run(debug=True)\n")}, "flask")
    assert [(f.severity, f.confidence) for f in found if f.check_id == "CONFIG-001"] == [("low", "REVIEW")]


@pytest.mark.parametrize("write", [
    "os.environ.setdefault('FLASK_ENV', 'development')\n",
    "os.environ['FLASK_ENV'] = 'development'\n",
])
def test_environment_name_set_by_the_app_is_reported(tmp_path, write):
    source = _GUARDED.replace("if {test}:", write + "if {test}:")
    assert {"CONFIG-001", "CONFIG-002"} <= _guarded(tmp_path, "os.getenv('FLASK_ENV') == 'development'", source)


# -- recursion guards -------------------------------------------------------------------------

_FAILED = "Python rule(s) failed"


def _one(tmp_path, files, framework):
    """(finding ids, notes) of one analyzer."""
    result = pytaint.run_results(tmp_path, files, [framework])[0]
    return {f.check_id for f in result.findings}, "\n".join(result.notes)


def test_long_method_chains_degrade_the_expression_not_the_rule(tmp_path):
    links = ".copy()" * 500
    app = f"""from flask import Flask, request, jsonify
from models import User

app = Flask(__name__)


@app.post('/u/<int:uid>')
def update(uid):
    user = User.query.get(uid)
    data = request.args{links}
    for k, v in data.items():
        setattr(user, k, v)
    return jsonify(user{links})


@app.get('/dbg')
def dbg():
    return jsonify(User.query.get(1).__dict__)
"""
    models = _MODELS.replace("class Order(", "class User(") + "    password_hash = db.Column(db.String)\n"
    ids, notes = _one(tmp_path, {"requirements.txt": "flask\n", "app.py": app, "models.py": models}, "flask")
    assert _FAILED not in notes, notes
    assert {"MASS-001", "PY-AUTHZ-001", "PY-AUTHZ-002"} <= ids, ids


def test_deeply_dotted_authentication_classes_in_as_view(tmp_path):
    deep = "A" + ".b" * 1500
    files = {"requirements.txt": "django\ndjangorestframework\n",
             "urls.py": "from django.urls import path\nfrom views import V\n"
                        f"urlpatterns = [path('x/', V.as_view(authentication_classes=[{deep}]))]\n",
             "views.py": "from rest_framework.views import APIView\n\n\nclass V(APIView):\n"
                         "    def post(self, request):\n        return None\n",
             "settings.py": "DEBUG = True\nSECRET_KEY = 'x'\n"}
    ids, notes = _one(tmp_path, files, "django")
    assert _FAILED not in notes, notes
    assert {"AUTH-001", "CONFIG-001"} <= ids, ids


def test_long_cycle_of_module_level_helpers_is_unreadable(tmp_path):
    helpers = "".join(f"def h{i}():\n    return h{(i + 1) % 300}()\n\n\n" for i in range(300))
    app = ("from flask import Flask\n\napp = Flask(__name__)\n\n\n" + helpers
           + "app.debug = h0()\napp.config['SECRET_KEY'] = 'abc'\napp.config['SESSION_COOKIE_SECURE'] = False\n")
    ids, notes = _one(tmp_path, {"requirements.txt": "flask\n", "app.py": app}, "flask")
    assert _FAILED not in notes, notes
    assert {"CONFIG-001", "SECRET-005", "AUTH-006"} <= ids, ids


def test_self_referential_depends(tmp_path):
    app = """from fastapi import FastAPI, Depends
from sqlalchemy import text

app = FastAPI()


def a(x=None):
    return x


def a(x=Depends(a), q: str = ''):
    return q


def b(y=Depends(c)):
    return y


def c(z=Depends(b)):
    return z


@app.get('/r')
def r(v=Depends(a), w=Depends(b), name: str = '', db=None):
    db.execute(text("select " + name + v))
"""
    ids, notes = _one(tmp_path, {"requirements.txt": "fastapi\n", "app.py": app}, "fastapi")
    assert _FAILED not in notes, notes
    assert {"AUTH-001", "SQLI-001"} <= ids, ids


# -- noise filters downgrade, they never silence ----------------------------------------------


def _crypto(tmp_path, source, prefix, name="settings.py"):
    found = pytaint.run(tmp_path, {"requirements.txt": "flask\n", name: source}, "generic")
    # the unpinned manifest above is rightly reported by the two dependency hygiene rules
    return [(f.check_id, f.line, f.severity, f.confidence) for f in found
            if f.check_id.startswith(prefix) and f.check_id not in ("PY-SCA-002", "PY-SCA-005")]


@pytest.mark.parametrize("source", [
    "SECRET_KEY = 'CHANGE_ME_IN_PROD'\n",
    "SECRET_KEY = 'APP_SECRET'\n",
    "ENV = {'SECRET_KEY': 'DJANGO_SECRET_KEY'}\n",
    "app.config.setdefault('SECRET_KEY', 'SUPER_SECRET_VALUE')\n",
    "import os\nSECRET_KEY = os.getenv('KEY', 'THE_DEFAULT_KEY')\n",
])
def test_capitalised_secret_key_literal_is_a_review_item(tmp_path, source):
    line = source.count("\n")
    assert _crypto(tmp_path, source, "SECRET-") == [("SECRET-005", line, "low", "REVIEW")]


def test_placeholder_secret_key_keeps_its_own_finding(tmp_path):
    assert _crypto(tmp_path, "SECRET_KEY = 'changeme'\n", "SECRET-") == [("SECRET-006", 1, "high", None)]


@pytest.mark.parametrize("call", [
    "random.sample(token_chars, 8)",
    "random.sample(secret_alphabet, k=8)",
    "random.shuffle(password_chars)",
])
def test_sampling_security_named_data_is_a_review_item(tmp_path, call):
    source = f"import random\n\n\ndef f(a):\n    return {call}\n"
    assert _crypto(tmp_path, source, "PY-CRY-002", "util.py") == [("PY-CRY-002", 5, "low", "REVIEW")]


@pytest.mark.parametrize("call", ["random.sample(rows, 5)", "random.sample(STATUS_CODES, 2)",
                                  "random.sample(session.query(Quote).all(), 2)"])
def test_sampling_ordinary_data_stays_clean(tmp_path, call):
    source = f"import random\n\n\ndef f(rows):\n    return {call}\n"
    assert _crypto(tmp_path, source, "PY-CRY-002", "util.py") == []


@pytest.mark.parametrize("expression", [
    "hashlib.md5(password).hexdigest() + hashlib.md5(token).hexdigest()",
    "hashlib.md5(token).hexdigest() + hashlib.md5(password).hexdigest()",
])
def test_password_hash_does_not_hide_another_weak_hash_on_the_line(tmp_path, expression):
    source = f"import hashlib\n\n\ndef make_token(password, token):\n    return {expression}\n"
    found = _crypto(tmp_path, source, "PY-", "util.py")
    assert sorted(f[0] for f in found) == ["PY-CRY-001", "PY-SESS-002"], found


def test_password_hash_alone_is_still_reported_once(tmp_path):
    source = "import hashlib\n\n\ndef f(password):\n    password_hash = hashlib.md5(password).hexdigest()\n"
    assert [f[0] for f in _crypto(tmp_path, source, "PY-", "util.py")] == ["PY-SESS-002"]


# -- ownership: fix round 2 (P69: veto only on a visible foreign constructor) -------------------

_HELPER = "from fastapi.encoders import jsonable_encoder"
_FLASK_FACTORY = "from flask import Flask\n\ndef create_app():\n    return Flask(__name__)\n"
_WEB = "from factory import create_app\n\napp = create_app()\n"


def _view(imports, app="from web import app", path="/v/<int:order_id>"):
    return f"""{imports}
{app}
from models import Order


@app.get('{path}')
def v(order_id):
    return Order.query.get(order_id).to_dict()
"""


_NESTED = """def {head}:
    {body}@app.get('/v/<int:order_id>')
    def v(order_id):
        return Order.query.get(order_id).to_dict()
"""
_LAYOUTS = {
    "A_factory_helper_ext": ("flask", {"factory.py": _FLASK_FACTORY, "web.py": _WEB,
                                       "views.py": _view(_HELPER + "\nfrom flask_login import login_required")}),
    "A_factory_helper": ("flask", {"factory.py": _FLASK_FACTORY, "web.py": _WEB, "views.py": _view(_HELPER)}),
    "A2_mixed_project": ("flask", {"factory.py": _FLASK_FACTORY, "web.py": _WEB, "views.py": _view(_HELPER),
                                   "api.py": _FASTAPI}),
    "B_web_imports_helper": ("flask", {"factory.py": _FLASK_FACTORY, "web.py": _HELPER + "\n" + _WEB,
                                       "views.py": _view("")}),
    "C_same_module": ("flask", {"factory.py": _FLASK_FACTORY,
                                "web.py": _view(_HELPER, "from factory import create_app\napp = create_app()")}),
    "D_module_attribute": ("flask", {"factory.py": _FLASK_FACTORY,
                                     "web.py": "import factory\napp = factory.create_app()\n",
                                     "views.py": _view(_HELPER)}),
    "E_starlette_status": ("flask", {"factory.py": _FLASK_FACTORY, "web.py": _WEB,
                                     "views.py": _view("from starlette.status import HTTP_200_OK")}),
    "F_restx_namespace": ("flask", {"web.py": "from flask import Flask\napp = Flask(__name__)\n", "ns.py": """from flask_restx import Namespace, Resource
from fastapi.encoders import jsonable_encoder
from models import Order

ns = Namespace('o')


@ns.route('/v/<int:order_id>')
class R(Resource):
    def get(self, order_id):
        return Order.query.get(order_id).to_dict()
"""}),
    "G_openapi3": ("flask", {"views.py": _view(
        _HELPER, "from flask_openapi3 import OpenAPI\napp = OpenAPI(__name__)")}),
    "H_fastapi_factory": ("fastapi", {
        "factory.py": "from fastapi import FastAPI\ndef create_app():\n    return FastAPI()\n", "web.py": _WEB,
        "views.py": _view("from flask_login import login_required\nfrom flask.json import dumps",
                          path="/v/{order_id}"),
        "f.py": "from flask import Flask\nf = Flask(__name__)\n"}),
    "I_parameter": ("flask", {
        "web.py": "from flask import Flask\nfrom views import register\napp = Flask(__name__)\nregister(app)\n",
        "views.py": _HELPER + "\nfrom models import Order\n\n\n" + _NESTED.format(head="register(app)", body="")}),
    "J_local_factory": ("flask", {
        "factory.py": "from flask import Flask\ndef build():\n    return Flask('x')\n",
        "views.py": _HELPER + "\nfrom factory import build\nfrom models import Order\n\n\n"
                    + _NESTED.format(head="make()", body="app = build()\n    ")}),
    # a name bound elsewhere in the module to the other framework says nothing about these objects
    "parameter_shadows_a_fastapi_app": ("flask", {
        "views.py": "from fastapi import FastAPI\nfrom models import Order\n\napp = FastAPI()\n\n\n"
                    + _NESTED.format(head="register(app)", body="")}),
    "local_of_an_unread_call": ("flask", {
        "views.py": "from fastapi import FastAPI\nfrom models import Order\nfrom ext import build\n\n"
                    "app = FastAPI()\n\n\n" + _NESTED.format(head="make()", body="app = build()\n    ")}),
    "unpacked_from_an_unread_call": ("flask", {
        "views.py": "from fastapi import FastAPI\nfrom models import Order\nfrom ext import build\n\n"
                    "app = FastAPI()\n\n\n" + _NESTED.format(head="make()", body="app, db = build()\n    ")}),
    "factory_returns_either": ("flask", {
        "factory.py": "from flask import Flask\nfrom fastapi import FastAPI\n\ndef create_app(x=None):\n"
                      "    if x:\n        return FastAPI()\n    return Flask(__name__)\n",
        "web.py": _WEB, "views.py": _view("")}),
}


@pytest.mark.parametrize("name", sorted(_LAYOUTS))
def test_route_is_kept_when_no_foreign_constructor_is_visible(tmp_path, name):
    owner, files = _LAYOUTS[name]
    by = _scan(tmp_path, {"requirements.txt": _REQS, "models.py": _MODELS, **files})
    assert any("order_id" in p for p in _paths(by[owner])), _paths(by[owner])
    found = {f.check_id for r in by.values() for f in r.findings}
    assert {"AUTH-001", "PY-AUTHZ-001"} <= found


@pytest.mark.parametrize("name", ["A_factory_helper", "C_same_module", "D_module_attribute", "G_openapi3",
                                  "H_fastapi_factory", "J_local_factory"])
def test_visible_constructor_gives_one_owner(tmp_path, name):
    owner, files = _LAYOUTS[name]
    by = _scan(tmp_path, {"requirements.txt": _REQS, "models.py": _MODELS, **files})
    other = "fastapi" if owner == "flask" else "flask"
    assert not any("order_id" in p for p in _paths(by[other]))


@pytest.mark.parametrize("web", [
    "from flask import Flask\napp = Flask(__name__)\nalias = app\n",
    "from starlette.applications import Starlette\nalias = Starlette()\n",
])
def test_constructor_is_followed_through_assignments(tmp_path, web):
    views = "from web import alias\n\n\n@alias.route('/aliased')\ndef a():\n    return 'x'\n"
    by = _scan(tmp_path, {"requirements.txt": _REQS, "models.py": _MODELS, "web.py": web, "views.py": views})
    mine, other = ("fastapi", "flask") if "Starlette" in web else ("flask", "fastapi")
    assert "/aliased" not in _paths(by[other])
    if mine == "flask":
        assert "/aliased" in _paths(by[mine])


_REBOUND_VIEW = "\n@app.get('/rebound/<int:order_id>')\ndef rebound(order_id):\n    return Order.query.get(order_id).to_dict()\n"


@pytest.mark.parametrize("rebinding", [
    "for app in [Flask(__name__)]:\n    pass\n",
    "with contextlib.nullcontext(Flask(__name__)) as app:\n    pass\n",
    "if (app := Flask(__name__)):\n    pass\n",
    "for app in apps():\n    pass\n",
])
def test_name_rebound_outside_an_assignment_is_not_vetoed(tmp_path, rebinding):
    web = ("import contextlib\nfrom flask import Flask\nfrom fastapi import FastAPI\nfrom models import Order\n"
           "from factory import apps\n\napp = FastAPI()\n" + rebinding + _REBOUND_VIEW)
    factory = "from flask import Flask\n\n\ndef apps():\n    return [Flask(__name__)]\n"
    by = _scan(tmp_path, {"requirements.txt": _REQS, "models.py": _MODELS, "web.py": web, "factory.py": factory})
    assert "/rebound/<int:order_id>" in _paths(by["flask"])
    assert "/rebound/<int:order_id>" in _paths(by["fastapi"])
    places = [(f.check_id, f.line) for r in by.values() for f in r.findings if str(f.file).endswith("web.py")]
    assert {"AUTH-001", "PY-AUTHZ-001"} <= {c for c, _ in places}
    assert len(places) == len(set(places))


# -- which modules are Django settings (proven, unproven, not Django) ------------------------------

_HARDENED = """SECRET_KEY = __import_env__
DEBUG = False
ALLOWED_HOSTS = ['shop.example.com']
INSTALLED_APPS = ['django.contrib.auth']
MIDDLEWARE = ['django.middleware.security.SecurityMiddleware']
""".replace("__import_env__", "os.environ['SECRET_KEY']")

_DJ = {"requirements.txt": "django\n",
       "manage.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'proj.settings')\n",
       "proj/__init__.py": "", "proj/settings.py": "import os\n" + _HARDENED}


def _django(tmp_path, files):
    found = pytaint.run_results(tmp_path, files, ["django"])
    return sorted((f.check_id, f.severity, f.confidence or "SURE", str(f.file).replace("\\", "/"), f.line)
                  for r in found for f in r.findings)


def _in(found, rel):
    return [f for f in found if f[3].endswith(rel)]


@pytest.mark.parametrize("rel,text", [
    ("shop/notification_settings.py", "EMAIL_SUBJECT_PREFIX = '[shop] '\nMAX_DIGEST_ITEMS = 20\n"),
    ("shop/settings/__init__.py", "DEFAULT_CURRENCY = 'EUR'\n"),
    ("shop/tsql_settings.py", "QUOTED_IDENTIFIER = True\n"),
])
def test_a_settings_like_name_alone_adds_no_finding(tmp_path, rel, text):
    base = dict(_DJ, **{"shop/__init__.py": ""})
    assert _django(tmp_path / "with", dict(base, **{rel: text})) == _django(tmp_path / "without", base)


def test_settings_like_modules_of_a_project_without_django_are_clean(tmp_path):
    files = {"requirements.txt": "flask\n", "app.py": "from flask import Flask\napp = Flask(__name__)\n",
             "tools/tsql_settings.py": "DEBUG = True\nALLOWED_HOSTS = ['*']\nSESSION_COOKIE_SECURE = False\n",
             "tools/notification_settings.py": "MAX_DIGEST_ITEMS = 20\n"}
    found = pytaint.run_results(tmp_path, files, ["flask"])
    assert not [f for r in found for f in r.findings if str(f.file).endswith("_settings.py")]


@pytest.mark.parametrize("name,value,rid", [
    ("DEBUG", "True", "CONFIG-001"),
    ("ALLOWED_HOSTS", "['*']", "PY-CFG-001"),
    ("SESSION_COOKIE_SECURE", "False", "PY-CFG-004"),
])
def test_unproven_settings_report_explicit_values_as_review_only(tmp_path, name, value, rid):
    files = {"requirements.txt": "django\n",
             "manage.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'proj.settings.local')\n",
             "proj/__init__.py": "", "proj/settings/__init__.py": "",
             "proj/settings/local.py": "DEBUG = True\n",
             "proj/settings/prod.py": f"{name} = {value}\n"}
    found = _in(_django(tmp_path, files), "prod.py")
    assert len(found) == 1, found  # no missing-setting findings
    assert found[0][2] == "REVIEW" and found[0][4] == 1


def test_unproven_debug_is_one_severity_lower(tmp_path):
    files = dict(_DJ, **{"deploy/settings_prod.py": "DEBUG = True\n"})
    assert [f[:3] for f in _in(_django(tmp_path, files), "settings_prod.py")] == [("CONFIG-001", "low", "REVIEW")]


@pytest.mark.parametrize("marker", ["SECRET_KEY = 'k'", "INSTALLED_APPS = []", "if True:\n    DATABASES = {}",
                                    "MIDDLEWARE += ['x']", "DATABASES['default'] = {}"])
def test_an_unnamed_module_with_a_django_marker_is_proven(tmp_path, marker):
    files = {"requirements.txt": "django\n",
             "manage.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'proj.settings.local')\n",
             "proj/__init__.py": "", "proj/settings/__init__.py": "",
             "proj/settings/local.py": "DEBUG = True\n",
             "proj/settings/production.py": f"DEBUG = True\n{marker}\n"}
    found = _in(_django(tmp_path, files), "production.py")
    assert ("CONFIG-001", "medium", "SURE") in [f[:3] for f in found], found


@pytest.mark.parametrize("extra", [
    {"wsgi.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'deploy.live_settings')\n"},
    {"celery_app.py": "import os\nos.environ['DJANGO_SETTINGS_MODULE'] = 'deploy.live_settings'\n"},
    {"pytest.ini": "[pytest]\nDJANGO_SETTINGS_MODULE = deploy.live_settings\n"},
    {"pyproject.toml": "[tool.pytest.ini_options]\nDJANGO_SETTINGS_MODULE = \"deploy.live_settings\"\n"},
    {"setup.cfg": "[tool:pytest]\nDJANGO_SETTINGS_MODULE=deploy.live_settings\n"},
])
def test_a_named_module_is_proven(tmp_path, extra):
    files = {"requirements.txt": "django\n", "deploy/__init__.py": "",
             "deploy/live_settings.py": "DEBUG = True\n", **extra}
    found = _in(_django(tmp_path, files), "live_settings.py")
    assert ("CONFIG-001", "medium", "SURE") in [f[:3] for f in found], found


@pytest.mark.parametrize("files", [
    # a star-import chain from the named module, through a module with no settings name
    {"proj/settings.py": "from .parts import *\n", "proj/parts.py": "from .extra_settings import *\n",
     "proj/extra_settings.py": "DEBUG = True\n"},
    # `import X` from the named module
    {"proj/settings.py": "from . import extra_settings\nglobals().update(vars(extra_settings))\n",
     "proj/extra_settings.py": "DEBUG = True\n"},
    # an override file that star-imports a proven module
    {"proj/settings.py": "SECRET_KEY = 'k'\n", "proj/live_settings.py": "from .settings import *\nDEBUG = True\n"},
    # the named module loads files the engine cannot follow
    {"proj/settings.py": "exec(open('proj/extra_settings.py').read())\n", "proj/extra_settings.py": "DEBUG = True\n"},
])
def test_modules_reached_from_a_proven_module_are_proven(tmp_path, files):
    base = {"requirements.txt": "django\n",
            "manage.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'proj.settings')\n",
            "proj/__init__.py": ""}
    found = _django(tmp_path, {**base, **files})
    assert "CONFIG-001" in {f[0] for f in found}, found  # REVIEW where the merge could not read it


def test_a_lone_unnamed_settings_module_with_installed_apps_is_unchanged(tmp_path):
    files = {"settings.py": "INSTALLED_APPS = ['django.contrib.auth']\nDEBUG = True\n"}
    found = _django(tmp_path, files)
    assert ("CONFIG-001", "medium", "SURE") in [f[:3] for f in found]
    assert "PY-CFG-002" in {f[0] for f in found}  # missing settings are still reported


def test_the_debug_file_walk_runs_once_per_project_and_keeps_its_findings(tmp_path, monkeypatch):
    from checks.py import rules_config_web as web
    from checks.py.project import clear_project_cache, get_project
    from pyfix import make_tree
    clear_project_cache()
    make_tree(tmp_path, {"app.py": "server.run(debug=True)\n", "tests/test_app.py": "server.debug = True\n"})
    project = get_project(tmp_path)
    walks = []
    real = web.iter_files
    monkeypatch.setattr(web, "iter_files", lambda *a: walks.append(a) or real(*a))
    first, second = (web._debug_reach(project, [], fw) for fw in ("flask", "django"))
    assert len(walks) == 1
    assert [(f.file, f.line, f.severity) for f in first] == [(f.file, f.line, f.severity) for f in second]
    assert sorted(f.severity for f in second) == ["low", "medium"]
    assert first[0] is not second[0]
