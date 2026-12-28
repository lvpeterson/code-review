"""A Flask guard protects only when proven: an optional login lets everybody in, and a guard list on a
class counts only when something runs it."""
import pytest

from pytaint import run_results

_APP = ("from flask import Flask, abort, Blueprint, request\nfrom flask_restful import Resource, Api\n"
        "from flask.views import MethodView, View\nfrom flask_login import login_required\n"
        "from flask_jwt_extended import jwt_required, verify_jwt_in_request, get_jwt_identity, get_jwt, jwt_optional\n"
        "from flask_httpauth import HTTPTokenAuth, MultiAuth\nfrom functools import wraps\n"
        "app = Flask(__name__)\nauth = HTTPTokenAuth()\napi = Api(app)\n")


def _scan(tmp_path, body, extra=None):
    res = run_results(tmp_path, {"requirements.txt": "flask\n", "app.py": _APP + body, **(extra or {})}, ["flask"])
    routes = {r.path: r for x in res for r in x.routes}
    return routes, [f for x in res for f in x.findings]


def _fn(deco):
    return f"@app.route('/p')\n{deco}\ndef p(): return 'x'\n"


def _state(tmp_path, body, extra=None):
    routes, findings = _scan(tmp_path, body, extra)
    return routes["/p"].meta["auth_state"], [f for f in findings if f.check_id == "AUTH-001" and f.route
                                             and f.route.path == "/p"]


def _review(tmp_path, body, seen=None):
    state, found = _state(tmp_path, body)
    assert state == "unknown", state
    assert [f.confidence for f in found] == ["REVIEW"]
    if seen:
        assert seen in found[0].description, found[0].description


@pytest.mark.parametrize("deco", [
    "@jwt_required(optional=True)", "@jwt_required(True)", "@jwt_required(optional=OPT)", "@jwt_required(OPT)",
    "@jwt_required(**KW)", "@jwt_required(*ARGS)", "@auth.login_required(optional=True)",
    "@auth.login_required(role='a', optional=flag())", "@auth.login_required(None, None, True)",
    "@auth.login_required(**KW)", "@login_required(optional=True)",
])
def test_optional_guard_is_review(tmp_path, deco):
    _review(tmp_path, _fn(deco), deco[1:].partition("(")[0])


@pytest.mark.parametrize("deco", ["@jwt_optional", "@jwt_optional()"])
def test_optional_by_name_is_not_protected(tmp_path, deco):
    assert _state(tmp_path, _fn(deco))[0] != "protected"


@pytest.mark.parametrize("deco", [
    "@jwt_required()", "@jwt_required", "@jwt_required(optional=False)", "@jwt_required(False)",
    "@jwt_required(fresh=True)", "@jwt_required(refresh=True, locations=['headers'])", "@auth.login_required",
    "@auth.login_required(role='admin')", "@auth.login_required(optional=False)", "@login_required",
])
def test_plain_guard_stays_protected(tmp_path, deco):
    assert _state(tmp_path, _fn(deco))[0] == "protected"


def test_imported_under_another_name(tmp_path):
    _review(tmp_path, "from flask_jwt_extended import jwt_required as auth_required\n" + _fn("@auth_required(True)"))


def test_project_factory_called_optional(tmp_path):
    body = ("def require(optional=False):\n    def deco(f):\n        @wraps(f)\n        def w(*a, **k):\n"
            "            if not request.headers.get('x') and not optional:\n                abort(401)\n"
            "            return f(*a, **k)\n        return w\n    return deco\n")
    _review(tmp_path, body + _fn("@require(optional=True)"), "require")


@pytest.mark.parametrize("body", [
    "class R(Resource):\n    method_decorators = [jwt_required(optional=True)]\n    def get(self): return 'x'\n"
    "api.add_resource(R, '/p')\n",
    "class R(Resource):\n    method_decorators = {'get': [jwt_required(optional=True)]}\n    def get(self): return 'x'\n"
    "api.add_resource(R, '/p')\n",
    "class R(MethodView):\n    decorators = [auth.login_required(optional=True)]\n    def get(self): return 'x'\n"
    "app.add_url_rule('/p', view_func=R.as_view('r'))\n",
    "other = Api(app, decorators=[jwt_required(optional=True)])\nclass R(Resource):\n    def get(self): return 'x'\n"
    "other.add_resource(R, '/p')\n",
    "from flask_restx import Namespace, Api as XApi\nns = Namespace('n', path='/', decorators=[jwt_required(True)])\n"
    "x = XApi(app)\nx.add_namespace(ns)\n@ns.route('/p')\nclass R(Resource):\n    def get(self): return 'x'\n",
], ids=["resource", "by_verb", "view", "api", "namespace"])
def test_optional_guard_in_a_list_is_review(tmp_path, body):
    _review(tmp_path, body)


def _hook(call):
    return f"@app.before_request\ndef gate():\n    {call}\n" + "@app.route('/p')\ndef p(): return 'x'\n"


@pytest.mark.parametrize("call", ["verify_jwt_in_request(optional=True)", "verify_jwt_in_request(True)",
                                  "verify_jwt_in_request(optional=OPT)", "verify_jwt_in_request(**KW)"])
def test_optional_verify_in_hook_is_no_denial(tmp_path, call):
    assert _state(tmp_path, _hook(call))[0] != "protected"


@pytest.mark.parametrize("call", [
    "verify_jwt_in_request()", "verify_jwt_in_request(optional=False)",
    "verify_jwt_in_request(optional=True)\n    if not get_jwt_identity():\n        abort(401)",
])
def test_verify_or_later_deny_in_hook_protects(tmp_path, call):
    assert _state(tmp_path, _hook(call))[0] == "protected"


def _wrapper(inner):
    return ("def token_required(f):\n    @wraps(f)\n    def w(*a, **k):\n" + inner +
            "        return f(*a, **k)\n    return w\n" + _fn("@token_required"))


def test_optional_verify_in_wrapper_is_no_denial(tmp_path):
    assert _state(tmp_path, _wrapper("        verify_jwt_in_request(optional=True)\n"))[0] != "protected"


def test_optional_verify_does_not_gate_a_later_conditional_deny(tmp_path):
    body = _wrapper("        verify_jwt_in_request(optional=True)\n        who = get_jwt_identity()\n"
                    "        if who and banned(who):\n            abort(403)\n")
    assert _state(tmp_path, body)[0] != "protected"


def test_passed_on_optional_is_read_at_the_call(tmp_path):
    body = ("def guard(optional=False):\n    def deco(f):\n        @wraps(f)\n        def w(*a, **k):\n"
            "            verify_jwt_in_request(optional=optional)\n            return f(*a, **k)\n        return w\n"
            "    return deco\n")
    assert _state(tmp_path, body + _fn("@guard()"))[0] == "protected"
    _review(tmp_path, body + _fn("@guard(optional=True)"))


@pytest.mark.parametrize("inner", [
    "        verify_jwt_in_request()\n",
    "        verify_jwt_in_request()\n        if get_jwt()['role'] != 'admin':\n            abort(403)\n",
    "        verify_jwt_in_request(optional=True)\n        if get_jwt_identity() is None:\n            abort(401)\n",
])
def test_wrapper_that_denies_stays_protected(tmp_path, inner):
    assert _state(tmp_path, _wrapper(inner))[0] == "protected"


def test_optional_call_of_a_project_check(tmp_path):
    body = ("def check(optional=False):\n    if not request.headers.get('x') and not optional:\n        abort(401)\n"
            + _wrapper("        check(optional=True)\n"))
    assert _state(tmp_path, body)[0] != "protected"


# -- lists on the class --------------------------------------------------------

def _cls(base, extra="", attr="method_decorators", pre=""):
    reg = "api.add_resource(R, '/p')\n" if "Resource" in base or base == "B" else \
        "app.add_url_rule('/p', view_func=R.as_view('r'))\n"
    return (f"{pre}class R({base}):\n    {attr} = [login_required]\n{extra}"
            "    def get(self): return 'x'\n" + reg)


_DISPATCH = "    def dispatch_request(self, *a, **k):\n"


@pytest.mark.parametrize("body", [
    _cls("MethodView"),
    _cls("View"),
    _cls("Resource", _DISPATCH + "        return self.get()\n"),
    _cls("Resource", _DISPATCH + "        if request.args.get('raw'):\n            return 'raw'\n"
         "        return super().dispatch_request(*a, **k)\n"),
    _cls("Resource", _DISPATCH + "        if a:\n            return super().dispatch_request(*a, **k)\n"
         "        return self.get()\n"),
    _cls("Resource", "    dispatch_request = plain\n"),
    _cls("Resource", "    @classmethod\n    def as_view(cls, *a, **k): return plain\n"),
    _cls("B", pre="class B(Resource):\n" + _DISPATCH + "        return self.get()\n"),
    "from somelib import Resource as Other\n" + _cls("Other").replace("app.add_url_rule('/p', view_func=R.as_view('r'))",
                                                                     "api.add_resource(R, '/p')"),
    _cls("MethodView", "    @classmethod\n    def as_view(cls, *a, **k): return plain\n", "decorators"),
    _cls("B", attr="decorators", pre="class B(MethodView):\n    def as_view(cls): return plain\n").replace(
        "api.add_resource(R, '/p')", "app.add_url_rule('/p', view_func=R.as_view('r'))"),
], ids=["methodview", "view", "own_dispatch", "early_return", "conditional_super", "assigned_dispatch",
        "own_as_view", "base_dispatch", "other_resource", "decorators_as_view", "base_as_view"])
def test_list_that_may_not_run_is_review(tmp_path, body):
    _review(tmp_path, body, "login_required")


@pytest.mark.parametrize("body", [
    _cls("Resource"),
    _cls("B", pre="class B(Resource):\n    pass\n"),
    _cls("Resource", _DISPATCH + "        return super().dispatch_request(*a, **k)\n"),
    _cls("Resource", _DISPATCH + "        log(request.path)\n        out = super(R, self).dispatch_request(*a, **k)\n"
         "        return out\n"),
    _cls("MethodView", attr="decorators"),
    _cls("View", "    def dispatch_request(self): return 'x'\n", "decorators"),
    _cls("Resource", attr="decorators"),
    "from flask import views\n" + _cls("views.MethodView", attr="decorators"),
    "from flask_restx import Resource as XR\n" + _cls("XR").replace("app.add_url_rule('/p', view_func=R.as_view('r'))",
                                                                  "api.add_resource(R, '/p')"),
], ids=["resource", "project_base", "plain_super", "super_then_return", "methodview_decorators", "view_decorators",
        "resource_decorators", "module_alias", "restx"])
def test_list_that_runs_stays_protected(tmp_path, body):
    assert _state(tmp_path, body)[0] == "protected"


# -- other rules that read the lists -------------------------------------------

_LIMIT = ("from flask_limiter import Limiter\nlimiter = Limiter(key_func, app=app)\n")


def _rate(tmp_path, base, attr):
    body = (_LIMIT + f"class Login({base}):\n    {attr} = [limiter.limit('5/minute')]\n"
            "    def post(self): return check_password(request.json['password'])\n"
            + ("api.add_resource(Login, '/login')\n" if base == "Resource" else
               "app.add_url_rule('/login', view_func=Login.as_view('login'))\n"))
    return [f.check_id for f in _scan(tmp_path, body)[1] if f.check_id == "PY-DES-001"]


def test_ignored_list_is_no_rate_limit(tmp_path):
    assert _rate(tmp_path, "MethodView", "method_decorators")


@pytest.mark.parametrize("base, attr", [("Resource", "method_decorators"), ("MethodView", "decorators")])
def test_applied_list_is_a_rate_limit(tmp_path, base, attr):
    assert not _rate(tmp_path, base, attr)
