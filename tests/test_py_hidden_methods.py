"""A route whose methods a registrar hides, or whose address it rewrites, says so, and no rule takes the listed
methods for all of them."""
import contextlib
import io

import pytest

from checks.py.project import clear_project_cache
from core.html_report import render_html
from core.report import print_console
from pytaint import run_results

_HEAD = ("from flask import Flask, request, jsonify\n"
         "from flask_login import LoginManager, login_required, current_user\n"
         "from models import db, Report\n"
         "app = Flask(__name__)\n"
         "app.config['SECRET_KEY'] = 'k'\n"
         "login = LoginManager(app)\n")
_DROP = ("def drop(report_id):\n"
         "    db.session.delete(Report.query.get(report_id))\n"
         "    db.session.commit()\n"
         "    return 'ok'\n")
_HIDDEN = ("def reg(rule, view):\n"
           "    opts = {}\n"
           "    opts['methods'] = ['DELETE']\n"
           "    app.add_url_rule(rule, view_func=view, **opts)\n"
           "reg('/reports/<report_id>', drop)\n")
_MODELS = ("from flask_sqlalchemy import SQLAlchemy\ndb = SQLAlchemy()\n"
           "class Report(db.Model):\n    id = db.Column(db.Integer, primary_key=True)\n"
           "    owner_id = db.Column(db.Integer)\n")


def _scan(tmp_path, app):
    clear_project_cache()
    [result] = run_results(tmp_path, {"app.py": app, "models.py": _MODELS,
                                      "requirements.txt": "flask\nflask-login\nflask-sqlalchemy\n"}, ["flask"])
    return result


def _ids(result):
    return {f.check_id for f in result.findings}


def _text(result):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        print_console([result])
    return [line for line in out.getvalue().splitlines() if line.startswith("  [")and " -> " in line]


def test_an_unsafe_delete_behind_hidden_methods_is_reported(tmp_path):
    result = _scan(tmp_path, _HEAD + _DROP.replace("def drop", "@login_required\ndef drop") + _HIDDEN)
    [route] = result.routes
    assert route.methods == ["GET", "POST"] and route.meta.get("methods_unknown")
    assert {"PY-AUTHZ-001", "AUTH-003"} <= _ids(result), [(f.check_id, f.title) for f in result.findings]


def test_without_a_guard_the_higher_auth_severity_is_used(tmp_path):
    hidden = _HIDDEN.replace("['DELETE']", "['OPTIONS']")
    result = _scan(tmp_path, _HEAD + _DROP + hidden.replace("opts = {}\n", "opts = {}\n    pass\n"))
    assert "PY-AUTHZ-001" in _ids(result)
    assert [f.severity for f in result.findings if f.check_id == "AUTH-001"] == ["medium"]


def test_a_visible_method_beside_unreadable_ones_does_not_exempt(tmp_path):
    reg = ("def reg(rule, view, extra):\n    app.add_url_rule(rule, view_func=view, methods=['GET', extra])\n"
           "reg('/reports/<report_id>', drop, VERB)\n")
    result = _scan(tmp_path, _HEAD + _DROP + reg)
    [route] = result.routes
    assert route.meta.get("methods_unknown") and {"GET", "POST"} <= set(route.methods)


_LOGIN = ("def signin():\n"
          "    user = Report.query.filter_by(name=request.form['u']).first()\n"
          "    if user and user.check_password(request.form['p']):\n"
          "        return 'ok'\n"
          "    return 'no', 401\n")


def _flow(result):
    return [f for f in result.findings if "flow" in f.title]


def test_a_rate_limit_finding_on_a_hidden_login_post(tmp_path):
    reg = ("def reg(rule, view, **kw):\n    app.add_url_rule(rule, view_func=view, **kw)\n"
           "OPTS = load()\nreg('/login', signin, **OPTS)\n")
    result = _scan(tmp_path, _HEAD + _LOGIN + reg)
    assert result.routes[0].meta.get("methods_unknown")
    assert _flow(result), [(f.check_id, f.title) for f in result.findings]


def test_a_limit_on_some_methods_does_not_clear_hidden_ones(tmp_path):
    app = (_HEAD + "from flask_limiter import Limiter\nlimiter = Limiter(app=app, key_func=lambda: 'k')\n"
           + _LOGIN.replace("def signin", "@limiter.limit('5/minute', methods=['POST'])\ndef signin")
           + "def reg(rule, view, **kw):\n    app.add_url_rule(rule, view_func=view, **kw)\n")
    [found] = _flow(_scan(tmp_path, app + "OPTS = load()\nreg('/login', signin, **OPTS)\n"))
    assert found.confidence == "REVIEW"
    assert not _flow(_scan(tmp_path / "known", app + "reg('/login', signin, methods=['POST'])\n"))


def test_an_address_the_wrapper_rewrites_is_marked_in_both_reports(tmp_path):
    reg = ("def reg(rule, view, **kw):\n    app.add_url_rule('/' + org() + rule, view_func=view, **kw)\n"
           "OPTS = load()\nreg('/reports/<report_id>', drop, **OPTS)\n")
    result = _scan(tmp_path, _HEAD + _DROP + reg)
    [route] = result.routes
    assert route.meta.get("path_unknown") and route.meta.get("methods_unknown")
    [line] = _text(result)
    assert line.endswith("(methods incomplete; address may lack a prefix)"), line
    html = render_html([result], tmp_path)
    assert "methods unknown" in html and "address may lack a prefix" in html


def test_a_route_without_marks_reads_as_before(tmp_path):
    result = _scan(tmp_path, _HEAD + _DROP + "app.add_url_rule('/reports/<report_id>', view_func=drop, "
                   "methods=['DELETE'])\n")
    [route] = result.routes
    assert not {"methods_unknown", "path_unknown"} & set(route.meta)
    [line] = _text(result)
    assert line.endswith("auth=-"), line
    html = render_html([result], tmp_path)
    assert "methods unknown" not in html and "address may lack a prefix" not in html


@pytest.mark.parametrize("call", ["reg('/r', Item)", "reg('/r', Item.as_view('item'))"])
def test_a_class_view_through_a_helper_keeps_its_own_methods(tmp_path, call):
    app = (_HEAD + "from flask.views import MethodView\n"
           "class Item(MethodView):\n    def delete(self):\n        return 'ok'\n"
           "def reg(rule, view):\n    opts = load()\n    app.add_url_rule(rule, view_func=view, **opts)\n"
           + call + "\n")
    [route] = _scan(tmp_path, app).routes
    assert route.methods == ["DELETE"] and not route.meta.get("methods_unknown")


def test_a_class_with_no_method_of_its_own_is_marked(tmp_path):
    app = (_HEAD + "from flask.views import View\n"
           "class Item(View):\n    def dispatch_request(self):\n        return 'ok'\n"
           "def reg(rule, view):\n    opts = load()\n    app.add_url_rule(rule, view_func=view, **opts)\n"
           "reg('/r', Item.as_view('item'))\n")
    [route] = _scan(tmp_path, app).routes
    assert route.meta.get("methods_unknown")


def _direct_methods(tmp_path, decl, expr):
    from test_py_registrars import _files, _routes
    app = ("from flask import Flask, jsonify\nfrom models import Report\napp = Flask(__name__)\n"
           "def kill(report_id):\n    return ''\n" + decl +
           f"app.add_url_rule('/r/<report_id>', view_func=kill, methods={expr})\n")
    return _routes(tmp_path, _files(app)).routes[0]


def test_a_direct_registration_with_hidden_delete_is_marked(tmp_path):
    for i, (decl, expr) in enumerate([("METHODS = pick('DELETE')\n", "METHODS"), ("", "[VERB]"),
                                      ("METHODS = ['GET']\nMETHODS.append('DELETE')\n", "METHODS"),
                                      ("METHODS = ['GET']\nif X:\n    METHODS = ['DELETE']\n", "METHODS")]):
        route = _direct_methods(tmp_path / str(i), decl, expr)
        assert route.meta.get("methods_unknown"), (decl, expr, route.methods)


def test_a_direct_registration_with_a_literal_list_bound_once_is_read(tmp_path):
    route = _direct_methods(tmp_path, "METHODS = ['DELETE']\n", "METHODS")
    assert route.methods == ["DELETE"] and not route.meta.get("methods_unknown"), (route.methods, route.meta)
