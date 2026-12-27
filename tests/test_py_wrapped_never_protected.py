"""A route registered through a project wrapper is never shown protected: its login check is for review.
Each shape below once did, or could, read as protected while the route was open."""
import ast
import builtins
import time

import pytest

from checks.py import registrars
from checks.py.project import clear_project_cache, get_project
from pyfix import make_tree
from test_py_registrars import _auth, _files, _note, _routes, _table

_H = ("from flask import Flask, Blueprint, request, jsonify, abort\n"
      "from flask_login import login_required, current_user\n"
      "from flask_restful import Api, Resource\n"
      "from flask.views import MethodView\n"
      "import os\n")
_VIEWS = ("from models import Report\n"
          "@login_required\ndef plain(report_id):\n    return jsonify(Report.query.get_or_404(report_id).to_dict())\n"
          "def opened(report_id):\n    return jsonify(Report.query.get_or_404(report_id).to_dict())\n")
_A = _H + "app = Flask(__name__)\n" + _VIEWS
_R = "def reg(app, rule, view):\n    app.add_url_rule(rule, view_func=view)\n"
_C = "reg(app, '/r/<report_id>', plain)\n"
_RS = (_H + "app = Flask(__name__)\napi = Api(app)\ndef rr(api, r, *u):\n    api.add_resource(r, *u)\n"
       "def rv(app, u, v):\n    app.add_url_rule(u, view_func=v)\n")
_G = "class G(Resource):\n    method_decorators = [login_required]\n"
_GET = "    def get(self):\n        return ''\n"
_DENY = "    if not current_user.is_authenticated:\n        abort(401)\n"
_HOOK = "@app.before_request\ndef g():\n" + _DENY
_REAL = ("from functools import wraps\nfrom flask import session, abort\ndef login_required(f):\n    @wraps(f)\n"
         "    def w(*a, **k):\n        if not session.get('user_id'):\n            abort(401)\n"
         "        return f(*a, **k)\n    return w\n")
_NO = "def login_required(f):\n    return f\n"
_OWN = "from flask import Flask\nfrom auth import login_required\napp = Flask(__name__)\n" + _VIEWS.replace(
    "from models", "from flask import jsonify\nfrom models")
_TWO_LEVELS = ("def _route(app, rule, view, **o):\n    app.add_url_rule(rule, view_func=view, **o)\n"
               "def get(app, rule, view, **o):\n    o['methods'] = ['GET']\n    _route(app, rule, view, **o)\n")


def _case(app, **extra):
    return app, extra


SHAPES = {
    "plain_wrapper": _case(_A + _R + _C),
    "open_view": _case(_A + _R + "reg(app, '/o', opened)\n"),
    "app_hook": _case(_A + _HOOK + _R + "reg(app, '/o', opened)\n"),
    "blueprint_hook": _case(_A + "bp = Blueprint('b', __name__)\n@bp.before_request\ndef g():\n" + _DENY + _R
                            + "reg(bp, '/o', opened)\napp.register_blueprint(bp)\n"),
    "decorating_wrapper": _case(_A + "def reg(app, rule, view):\n"
                                     "    app.add_url_rule(rule, view_func=login_required(view))\n" + _C),
    "jwt_optional": _case(_A.replace("@login_required", "@jwt_required(optional=True)") + _R + _C),
    "httpauth_optional": _case(_A.replace("@login_required", "@auth.login_required(optional=True)") + _R + _C),
    "resource_guard": _case(_RS + _G + _GET + "rr(api, G, '/g')\n"),
    "mv_method_decorators": _case(_RS + "class Q(MethodView):\n    method_decorators = [login_required]\n" + _GET
                                  + "rv(app, '/p', Q.as_view('q'))\n"),
    "own_dispatch": _case(_RS + _G + "class Q(G):\n    def dispatch_request(self, *a, **k):\n        return self.get()\n"
                          + _GET + "rr(api, Q, '/p')\n"),
    "own_as_view": _case(_RS + "class Q(MethodView):\n    decorators = [login_required]\n    @classmethod\n"
                               "    def as_view(cls, n):\n        return opened\n" + _GET
                         + "rv(app, '/p', Q.as_view('q'))\n"),
    "diamond": _case(_RS + "class A(Resource):\n    method_decorators = [login_required]\nclass B(A):\n    pass\n"
                           "class C(A):\n    method_decorators = []\nclass Q(B, C):\n" + _GET + "rr(api, Q, '/p')\n"),
    "metaclass": _case(_RS + "class M(type):\n    def __new__(m, n, b, d):\n        d['method_decorators'] = []\n"
                             "        return super().__new__(m, n, b, d)\nclass Z(Resource, metaclass=M):\n"
                             "    method_decorators = [login_required]\n" + _GET + "rr(api, Z, '/z')\n"),
    "class_guard_name": _case(_RS + "class Z(Resource):\n    login_required = lambda f: f\n"
                                    "    method_decorators = [login_required]\n" + _GET + "rr(api, Z, '/z')\n"),
    "type_setattr": _case(_RS + _G + "class Z(G):\n" + _GET + "type.__setattr__(Z, 'method_decorators', [])\n"
                          "rr(api, Z, '/z')\n"),
    "auth_reexport": _case(_OWN + _R + _C, auth__init="import os\nif os.environ.get('X'):\n    from .no import "
                           "login_required\nelse:\n    from .real import login_required\n",
                           auth__no=_NO, auth__real=_REAL),
    "auth_flag": _case(_OWN + _R + _C, auth=_REAL + "import os\nif os.environ.get('X'):\n"
                                                    "    login_required = lambda f: f\n"),
    "base_reexport": _case(_RS + "from bases import Secure\nclass Z(Secure):\n" + _GET + "rr(api, Z, '/z')\n",
                           bases__init="from flask_restful import Resource\nfrom flask_login import login_required\n"
                                       "class Secure(Resource):\n    method_decorators = [login_required]\n"),
    "sibling_module": _case("from flask import Flask\nfrom views2 import plain\napp = Flask(__name__)\n" + _R + _C,
                            views2="from flask_login import login_required\n@login_required\ndef plain(report_id):\n"
                                   "    return ''\n", svc__views2="def plain(report_id):\n    return ''\n"),
    "default_nested": _case(_A + "def init(app, plain):\n    def reg(rule, view=plain):\n"
                                 "        app.add_url_rule(rule, view_func=view)\n    reg('/r')\ninit(app, opened)\n"),
    "default_method": _case(_H + _VIEWS + "class E(Flask):\n    plain = opened\n    def reg(self, rule, view=plain):\n"
                                          "        self.add_url_rule(rule, view_func=view)\napp = E(__name__)\n"
                                          "app.reg('/r')\n"),
    "locals_write": _case(_A + "locals()['plain'] = opened\n" + _R + _C),
    "exec_write": _case(_A + "import builtins\nbuiltins.exec('plain = opened')\n" + _R + _C),
    "code_swap": _case(_A + "plain.__code__ = opened.__code__\n" + _R + _C),
    "wrapped_attr": _case(_A + _R + "reg(app, '/r', plain.__wrapped__)\n"),
    "override_add": _case(_H + _VIEWS + "import inspect\nclass E(Flask):\n    def add_url_rule(self, rule, "
                          "endpoint=None, view_func=None, **kw):\n        super().add_url_rule(rule, endpoint, "
                          "inspect.unwrap(view_func), **kw)\napp = E(__name__)\n" + _R + _C),
    "holder_proxy": _case(_A + "class S:\n    def __init__(self, app):\n        self.app = app\n"
                               "    def add(self, rule, view):\n        self.app.add_url_rule(rule, view_func=view)\n"
                               "s = S(object_from_somewhere(app))\ns.add('/r', plain)\n"),
    "loop_name": _case(_A + _R + "for plain in (opened,):\n    reg(app, '/r', plain)\n"),
    "rebound_name": _case(_A + _R + "plain = opened\n" + _C),
    "failed_two_levels": _case(_A + "@app.before_request\ndef g():\n    if request.endpoint == 'public':\n"
                                    "        return\n" + _DENY + _TWO_LEVELS
                               + "get(app, '/pub', opened, endpoint='public')\n"),
    "failed_param_name": _case(_A + "def reg3(app, rule, plain, **o):\n    app.add_url_rule(rule, view_func=plain, **o)\n"
                                    "def reg2(app, rule, view, extra=None):\n    opts = dict(extra or {})\n"
                                    "    reg3(app, rule, view, **opts)\nreg2(app, '/a', opened)\n"),
    "none_view": _case(_A + "def reg3(app, view, other=None):\n    app.add_url_rule('/a', view_func=view)\n"
                            "    app.add_url_rule('/b', view_func=other)\ndef reg2(app, view, *rest):\n"
                            "    reg3(app, view, *rest)\nreg2(app, plain, plain)\n"),
    "alias_partial": _case(_A + "from functools import partial\nfrom helpers import reg as r\n" + _HOOK
                           + "r(app, '/ok', plain)\nadd = partial(r, app)\nadd('/open', opened)\n", helpers=_R),
    "tuple_table": _case(_A + _HOOK + "def regall(app, items):\n    for rule, view in items:\n"
                                      "        app.add_url_rule(rule, view_func=view)\n"
                                      "regall(app, [('/open', opened)])\n"),
    "star_args": _case(_A + _HOOK + "def reg(*a, **k):\n    app.add_url_rule(*a, **k)\nreg('/o', view_func=opened)\n"),
    "kwargs_dict": _case(_A + _HOOK + "def reg(rule, view):\n    o = {}\n    o['view_func'] = view\n"
                                      "    app.add_url_rule(rule, **o)\nreg('/o', opened)\n"),
    "closure_view": _case(_A + _HOOK + "def reg(rule, view):\n    def w(*a):\n        return view(*a)\n"
                                       "    app.add_url_rule(rule, view_func=w)\nreg('/o', opened)\n"),
    "lambda_wrapper": _case(_A + _HOOK + "reg = lambda rule, view: app.add_url_rule(rule, view_func=view)\n"
                                         "reg('/o', opened)\n"),
    "outer_local": _case(_A + _HOOK + "def init(target):\n    held = target\n    def reg(rule):\n"
                                      "        app.add_url_rule(rule, view_func=held)\n    reg('/o')\ninit(opened)\n"),
}


def _scan(tmp_path, app, extra):
    return _routes(tmp_path, _files(app, **extra))


def _assert_never_protected(got):
    assert "protected" not in {r.meta.get("auth_state") for r in got.routes}, (_table(got), got.notes)
    assert got.routes or _note(got), "neither listed nor counted"
    for r in got.routes:
        assert r.meta.get("via_wrapper") and r.meta.get("auth_state") == "unknown", (_table(got), r.meta)
        assert not r.auth_decorators and not r.explicit_access, r
        found = [f for f in got.findings if f.check_id == "AUTH-001" and f.route is r]
        assert [f.confidence for f in found] == ["REVIEW"], (_table(got), _auth(got))
        assert "project helper" in found[0].description


@pytest.mark.parametrize("app,extra", SHAPES.values(), ids=SHAPES)
def test_a_wrapped_route_is_never_protected(tmp_path, app, extra):
    _assert_never_protected(_scan(tmp_path, app, extra))


@pytest.mark.parametrize("name", ["plain_wrapper", "open_view", "app_hook", "failed_two_levels", "star_args", "outer_local", "closure_view"])
def test_a_failed_scan_changes_nothing(tmp_path, monkeypatch, name):
    monkeypatch.setattr(registrars._Scanner, "read", lambda self: (_ for _ in ()).throw(RecursionError()))
    got = _scan(tmp_path, *SHAPES[name])
    _assert_never_protected(got)
    assert any("wrappers were not read" in n for n in got.notes), got.notes


def test_a_wrapper_calling_a_wrapper_with_changed_kwargs_is_read(tmp_path):
    got = _scan(tmp_path, *SHAPES["failed_two_levels"])
    assert not any("wrappers were not read" in n for n in got.notes), got.notes
    assert [r.path for r in got.routes] == ["/pub"], _table(got)


@pytest.mark.parametrize("name,seen", [("plain_wrapper", "login_required"), ("app_hook", "before_request 'g'"),
                                       ("resource_guard", "login_required")])
def test_the_finding_names_the_guard_that_was_seen(tmp_path, name, seen):
    got = _scan(tmp_path, *SHAPES[name])
    texts = [f.description for f in got.findings if f.check_id == "AUTH-001" and f.route.path != "?"]
    assert texts and all(f"seen: {seen}" in t for t in texts), texts


def test_no_guard_means_no_seen_text(tmp_path):
    got = _scan(tmp_path, *SHAPES["open_view"])
    assert not any("seen:" in f.description for f in got.findings), got.findings


def test_a_direct_route_beside_a_wrapper_keeps_its_guard(tmp_path):
    got = _scan(tmp_path, _A + _R + _C + "app.add_url_rule('/d/<report_id>', view_func=plain)\n", {})
    states = {r.path: r.meta.get("auth_state") for r in got.routes}
    assert states == {"/r/<report_id>": "unknown", "/d/<report_id>": "protected"}, states


def test_a_registration_in_a_factory_is_direct(tmp_path):
    app = (_A + "class Q(MethodView):\n    decorators = [login_required]\n" + _GET + "def create(config=None):\n"
           "    view = Q.as_view('q')\n    app.add_url_rule('/q', view_func=view)\n"
           "    app.add_url_rule('/p', view_func=plain)\n    return app\n")
    got = _scan(tmp_path, app, {})
    assert not any(r.meta.get("via_wrapper") for r in got.routes), _table(got)


@pytest.mark.parametrize("name", ["loop_name", "rebound_name"])
def test_a_view_name_with_two_bindings_is_counted_and_listed(tmp_path, name):
    got = _scan(tmp_path, *SHAPES[name])
    assert got.routes and _note(got), (_table(got), got.notes)


@pytest.mark.parametrize("use", [
    "add = partial(r, app)\n", "add = r\n", "for f in (r,):\n    f(app, '/open', opened)\n", "go(r)\n",
    "add = helpers.reg\n", "from helpers import reg as other\nadd = other\n",
], ids=["partial", "alias", "loop", "argument", "attribute", "second-alias"])
def test_a_registrar_under_another_name_used_as_a_value_is_counted(tmp_path, use):
    app = _A + "from functools import partial\nimport helpers\nfrom helpers import reg as r\nr(app, '/ok', plain)\n" + use
    got = _scan(tmp_path, app, {"helpers": _R})
    assert len(_note(got)) == 1, got.notes


def test_a_registrar_aliased_in_its_class_body_is_counted(tmp_path):
    app = (_H + _VIEWS + "class E(Flask):\n    def add(self, rule, view):\n"
           "        self.add_url_rule(rule, view_func=view)\n    put = add\napp = E(__name__)\napp.add('/ok', plain)\n"
           "app.put('/open', opened)\n")
    assert _note(_scan(tmp_path, app, {}))


def _timed_scan(tmp_path, app):
    """The registrar scan alone: what the rules then cost a route is the same for a direct one."""
    clear_project_cache()
    make_tree(tmp_path, _files(app))
    project = get_project(tmp_path)
    start = time.monotonic()
    got = registrars.scan(project)
    assert time.monotonic() - start < 30, time.monotonic() - start
    assert not got.failed
    return got


def test_a_large_class_registered_many_times_is_quick(tmp_path):
    body = "class Z(Resource):\n" + "".join(f"    a{i} = [{','.join('1' * 20)}]\n" for i in range(1500))
    body += "    method_decorators = [login_required]\n" + _GET + "".join(f"rr(api, Z, '/z{i}')\n" for i in range(4000))
    assert len(_timed_scan(tmp_path, _RS + body).registrations["app"]) == 4000


def test_a_large_expression_in_a_wrapper_called_many_times_is_quick(tmp_path):
    body = ("def reg(app, rule, view):\n    app.add_url_rule(rule, view_func=(lambda f: [" + ",".join(["1"] * 20000)
            + "] and f)(view))\n" + "".join(f"reg(app, '/z{i}', plain)\n" for i in range(4000)))
    assert len(_timed_scan(tmp_path, _A + body).registrations["app"]) == 4000


def test_the_scanner_module_names_nothing_that_is_not_defined():
    """A deleted helper that is still called fails only on the path that calls it."""
    tree = ast.parse(open(registrars.__file__, encoding="utf-8").read())
    bound = set(dir(builtins)) | {"__file__", "__name__"}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
        elif isinstance(node, ast.alias):
            bound.add((node.asname or node.name).split(".")[0])
        elif isinstance(node, ast.arg):
            bound.add(node.arg)
        elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            bound.add(node.id)
    assert not {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} - bound


@pytest.mark.parametrize("view", ["plain", "opened"])
def test_the_other_rules_answer_as_for_a_direct_route(tmp_path, view):
    """Ownership and function level read the verdict the view's guards give, so neither gets weaker."""
    admin = ("@app.route('/unused')\ndef unused():\n    return ''\n@login_required\ndef purge(report_id):\n"
             "    Report.query.get(report_id).delete()\n    return ''\n")
    wrapped = _scan(tmp_path / "w", _A + admin + _R + f"reg(app, '/r/<report_id>', {view})\n"
                    "reg(app, '/admin/purge/<report_id>', purge)\n", {})
    direct = _scan(tmp_path / "d", _A + admin + f"app.add_url_rule('/r/<report_id>', view_func={view})\n"
                   "app.add_url_rule('/admin/purge/<report_id>', view_func=purge)\n", {})

    def others(got):
        return sorted((f.check_id, f.severity, str(f.confidence), f.route.path) for f in got.findings
                      if f.check_id.startswith(("PY-AUTHZ", "IDOR")) and f.route is not None)
    assert others(wrapped) == others(direct) and others(direct)
