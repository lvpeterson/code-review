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


def test_app_passed_as_a_parameter_stays_with_the_module_framework(tmp_path):
    views = """from flask import jsonify


def register(app):
    @app.get('/registered')
    def registered():
        return jsonify(ok=True)
"""
    by = _scan(tmp_path, {"requirements.txt": _REQS, "models.py": _MODELS, "views.py": views, "api.py": _FASTAPI})
    assert _paths(by["flask"]) == ["/registered"]
    assert _paths(by["fastapi"]) == ["/fastapi/orders/{order_id}"]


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
