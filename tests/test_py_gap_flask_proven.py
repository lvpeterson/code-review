"""A Flask guard is read with the arguments its call gives it and in Python's own lookup order, and a route
that stops counting as protected keeps the findings that asked about protected routes."""
import pytest

from pytaint import run_results

_APP = ("from flask import Flask, abort, request, g\nfrom flask_restful import Resource, Api\n"
        "from flask.views import MethodView, View\nfrom flask_login import login_required, current_user\n"
        "from flask_jwt_extended import jwt_required, verify_jwt_in_request, get_jwt_identity, get_jwt\n"
        "from functools import wraps\napp = Flask(__name__)\napi = Api(app)\n")
_V = "@app.route('/p')\ndef p(): return 'x'\n"
_RES = "api.add_resource(R, '/p')\n"
_MV = "app.add_url_rule('/p', view_func=R.as_view('r'))\n"
_GET = "    def get(self): return 'x'\n"


def _scan(tmp_path, body, extra=None):
    res = run_results(tmp_path, {"requirements.txt": "flask\n", "app.py": _APP + body, **(extra or {})}, ["flask"])
    routes = {r.path: r for x in res for r in x.routes}
    return routes, [f for x in res for f in x.findings]


def _state(tmp_path, body):
    routes, findings = _scan(tmp_path, body)
    return routes["/p"].meta["auth_state"], findings


def _fn(deco):
    return f"@app.route('/p')\n{deco}\ndef p(): return 'x'\n"


# -- C1 / I2: the value of a parameter at the call --------------------------------

def _hook(params, test, call):
    return (f"def check({params}):\n    if {test}:\n        abort(401)\n"
            f"@app.before_request\ndef gate():\n    {call}\n" + _V)


_NOT = "not current_user.is_authenticated and not optional"
_REQ = "not current_user.is_authenticated and required"


@pytest.mark.parametrize("params, test, call", [
    ("optional=False", _NOT, "check(True)"),
    ("optional=True", _NOT, "check()"),
    ("optional=False", _NOT, "check(optional=True)"),
    ("required=True", _REQ, "check(required=False)"),
    ("required=True", _REQ, "check(False)"),
    ("required=True", _REQ, "check(FLAG)"),
    ("required=True", _REQ, "check(**OPTS)"),
    ("optional=False", _NOT, "check(*ARGS)"),
    ("anon", "not current_user.is_authenticated and not anon", "check('yes')"),
    ("mode='strict'", "mode == 'strict' and not current_user.is_authenticated", "check('off')"),
    ("mode='off'", "mode == Mode.STRICT and not current_user.is_authenticated", "check()"),
    ("**kw", "not current_user.is_authenticated and not kw.get('optional')", "check(optional=True)"),
    ("**kw", "not current_user.is_authenticated and not kw.get('optional')", "check(**OPTS)"),
], ids=["pos", "default", "kw", "required_kw", "required_pos", "constant", "kwargs", "starargs", "string",
        "mode", "mode_enum", "kw_dict", "kw_dict_splat"])
def test_switched_off_check_in_a_hook_is_unknown(tmp_path, params, test, call):
    state, findings = _state(tmp_path, _hook(params, test, call))
    assert state == "unknown"
    assert [f.confidence for f in findings if f.check_id == "AUTH-001"] == ["REVIEW"]
    assert not [f for f in findings if f.check_id == "PY-AUTHZ-004"]


@pytest.mark.parametrize("params, test, call", [
    ("optional=False", _NOT, "check()"),
    ("optional=False", _NOT, "check(False)"),
    ("required=True", _REQ, "check()"),
    ("required=True", _REQ, "check(required=True)"),
    ("user", "not user.is_authenticated", "check(current_user)"),
    ("user=None", "not current_user.is_authenticated", "check()"),
    ("role=None", "not current_user.is_authenticated or role and current_user.role != role", "check()"),
    ("role", "not current_user.is_authenticated or current_user.role != role", "check(Role.ADMIN)"),
    ("**kw", "not current_user.is_authenticated and not kw.get('optional')", "check()"),
], ids=["default_off", "false", "required", "required_true", "user", "unused", "role_none", "role_enum",
        "kw_dict_empty"])
def test_check_that_is_on_protects(tmp_path, params, test, call):
    assert _state(tmp_path, _hook(params, test, call))[0] == "protected"


def test_data_through_a_local_is_no_switch(tmp_path):
    body = ("def check(user):\n    if not user.is_authenticated:\n        abort(401)\n@app.before_request\ndef gate():\n"
            "    who = current_user\n    check(who)\n" + _V)
    assert _state(tmp_path, body)[0] == "protected"


@pytest.mark.parametrize("helper, call", [
    ("def load(optional=False):\n    if optional:\n        verify_jwt_in_request(optional=True)\n"
     "    else:\n        verify_jwt_in_request()\n", "load(True)"),
    ("def load(optional=True):\n    if not optional:\n        verify_jwt_in_request()\n", "load()"),
    ("def load(strict=True):\n    if strict:\n        verify_jwt_in_request()\n", "load(strict=False)"),
    ("def load(optional=False):\n    if optional:\n        return\n    verify_jwt_in_request()\n", "load(True)"),
    ("def load(strict=True):\n    skip = not strict\n    if skip:\n        return\n    verify_jwt_in_request()\n",
     "load(False)"),
    ("def load(strict=True):\n    strict and verify_jwt_in_request()\n", "load(False)"),
    ("def load(optional=False):\n    verify_jwt_in_request(optional=optional)\n", "load(True)"),
    ("def load(**kw):\n    verify_jwt_in_request(**kw)\n", "load(optional=True)"),
    ("def inner(strict):\n    if strict:\n        verify_jwt_in_request()\ndef load(strict=True):\n"
     "    inner(strict)\n", "load(False)"),
    ("def load(strict=True):\n    try:\n        if not strict:\n            return\n    finally:\n        pass\n"
     "    verify_jwt_in_request()\n", "load(False)"),
    ("def load(strict=True):\n    while strict:\n        verify_jwt_in_request()\n        break\n", "load(False)"),
    ("def load(anon=False):\n    assert anon or current_user.is_authenticated\n", "load(True)"),
    ("def load(strict=True):\n    ok = strict and verify_jwt_in_request()\n", "load(False)"),
    ("def load(strict):\n    verify_jwt_in_request() if strict and request.args else None\n", "load(False)"),
], ids=["branches", "default_true", "strict_false", "early_return", "local", "short_circuit", "passed_on",
        "kwargs_passed_on", "two_deep", "try_return", "loop", "assert", "assigned", "conditional_expr"])
@pytest.mark.parametrize("where", ["hook", "wrapper"])
def test_switched_off_verify_is_not_protection(tmp_path, helper, call, where):
    body = helper + (f"@app.before_request\ndef gate():\n    {call}\n" + _V if where == "hook" else
                     f"def token(f):\n    @wraps(f)\n    def w(*a, **k):\n        {call}\n"
                     f"        return f(*a, **k)\n    return w\n" + _fn("@token"))
    assert _state(tmp_path, body)[0] != "protected"


def _factory(params, inner):
    return (f"def auth_req({params}):\n    def deco(f):\n        @wraps(f)\n        def w(*a, **k):\n{inner}"
            "            return f(*a, **k)\n        return w\n    return deco\n")


_PASSED = "            verify_jwt_in_request(optional=optional)\n"
_GATED = "            if not optional:\n                verify_jwt_in_request()\n"
_ROLE = ("            verify_jwt_in_request()\n            if role and get_jwt()['role'] != role:\n"
         "                abort(403)\n")


@pytest.mark.parametrize("params, inner, deco", [
    ("role=None, optional=False", _PASSED, "@auth_req(role='admin')"),
    ("optional=False", _PASSED, "@auth_req()"),
    ("optional=False", _PASSED, "@auth_req(optional=False)"),
    ("optional=False", _GATED, "@auth_req()"),
    ("role=None", _ROLE, "@auth_req()"),
    ("role=None", _ROLE, "@auth_req(role='admin')"),
    ("**kw", "            verify_jwt_in_request(**kw)\n", "@auth_req()"),
], ids=["passed_on_role", "passed_on", "passed_on_false", "gated", "role_none", "role", "kwargs"])
def test_factory_with_login_on_protects(tmp_path, params, inner, deco):
    assert _state(tmp_path, _factory(params, inner) + _fn(deco))[0] == "protected"


@pytest.mark.parametrize("params, inner, deco", [
    ("optional=False", _PASSED, "@auth_req(optional=True)"),
    ("optional=False", _PASSED, "@auth_req(True)"),
    ("optional=True", _PASSED, "@auth_req()"),
    ("optional=False", _PASSED, "@auth_req(**KW)"),
    ("optional=False", _GATED, "@auth_req(True)"),
    ("optional=True", _GATED, "@auth_req()"),
    ("role=None", "            if role:\n                verify_jwt_in_request()\n", "@auth_req()"),
], ids=["true", "pos", "default", "kwargs", "gated_pos", "gated_default", "under_role"])
def test_factory_with_login_off_is_review(tmp_path, params, inner, deco):
    state, findings = _state(tmp_path, _factory(params, inner) + _fn(deco))
    assert state == "unknown"
    assert [f.confidence for f in findings if f.check_id == "AUTH-001"] == ["REVIEW"]


# -- C2: dict method_decorators -----------------------------------------------

def _res(body, base="Resource", pre=""):
    return pre + f"class R({base}):\n{body}{_GET}" + _RES


@pytest.mark.parametrize("body", [
    _res("    method_decorators = {'GET': [login_required]}\n"),
    _res("    method_decorators = {'Get': [login_required]}\n"),
    _res("    method_decorators = {'get': [login_required]}\n", "XR", "from flask_restx import Resource as XR\n"),
], ids=["upper", "title", "restx"])
def test_dict_key_that_is_not_looked_up_is_unknown(tmp_path, body):
    assert _state(tmp_path, body)[0] == "unknown"


def test_dict_with_lower_keys_protects(tmp_path):
    assert _state(tmp_path, _res("    method_decorators = {'get': [login_required]}\n"))[0] == "protected"


# -- C3: Python's order --------------------------------------------------------

def _diamond(base, attr, reg):
    return (f"class Secured({base}):\n    {attr} = [login_required]\nclass Paged(Secured):\n    page = 20\n"
            f"class Public(Secured):\n    {attr} = []\nclass R(Paged, Public):\n{_GET}" + reg)


@pytest.mark.parametrize("body", [
    _diamond("MethodView", "decorators", _MV), _diamond("Resource", "method_decorators", _RES)],
    ids=["decorators", "method_decorators"])
def test_diamond_takes_the_public_list(tmp_path, body):
    assert _state(tmp_path, body)[0] != "protected"


@pytest.mark.parametrize("body", [
    "from lib import Mixin\n" + _res("", "Mixin, B",
                                     "class B(Resource):\n    method_decorators = [login_required]\n"),
    "class Mix:\n    method_decorators = [login_required]\n" + _res("", "Resource, Mix"),
], ids=["unread_first", "library_root_first"])
def test_list_behind_an_unread_base_is_not_proven(tmp_path, body):
    assert _state(tmp_path, body)[0] != "protected"


def test_diamond_that_keeps_the_list_protects(tmp_path):
    body = ("class Secured(MethodView):\n    decorators = [login_required]\nclass A(Secured):\n    pass\n"
            f"class B(Secured):\n    pass\nclass R(A, B):\n{_GET}" + _MV)
    assert _state(tmp_path, body)[0] == "protected"


def test_guard_method_behind_an_unread_base_is_not_proven(tmp_path):
    body = ("from lib import Thing\nclass Guarded:\n    def dispatch_request(self):\n"
            "        if not current_user.is_authenticated:\n            abort(401)\n        return 'x'\n"
            f"class R(Thing, Guarded, MethodView):\n{_GET}    decorators = []\n" + _MV)
    assert _state(tmp_path, body)[0] != "protected"


# -- M1: another binding of the list --------------------------------------------

_SET = "    method_decorators = [login_required]\n"


@pytest.mark.parametrize("body", [
    f"class R(Resource):\n{_SET}{_GET}R.method_decorators = []\n" + _RES,
    _res(_SET + "    def __init__(self):\n        self.method_decorators = []\n"),
    _res(_SET + "    def dispatch_request(self, *a, **k):\n        self.method_decorators = []\n"
         "        return super().dispatch_request(*a, **k)\n"),
    _res("    @property\n    def method_decorators(self):\n        return []\n", "B",
         f"class B(Resource):\n{_SET}"),
    _res(_SET + "    method_decorators += []\n"),
    _res(_SET + "    if DEBUG:\n        method_decorators = []\n"),
], ids=["on_class", "init", "dispatch", "property", "augmented", "conditional"])
def test_list_bound_another_way_is_unknown(tmp_path, body):
    assert _state(tmp_path, body)[0] == "unknown"


# -- I1: more bases -------------------------------------------------------------

def _based(bases, pre, attr="decorators", reg=_MV):
    return f"{pre}\nclass R({bases}):\n    {attr} = [login_required]\n{_GET}" + reg


@pytest.mark.parametrize("body", [
    _based("MethodView, ABC", "from abc import ABC"),
    "from typing import Generic, TypeVar\nT = TypeVar('T')\nclass Base(MethodView, Generic[T]):\n"
    f"    decorators = [login_required]\nclass R(Base[int]):\n{_GET}" + _MV,
    _based("MethodView, Protocol", "from typing import Protocol"),
    _based("MethodView, SomeMixin", "from somelib import SomeMixin"),
    _based("Resource, ABC", "from abc import ABC", "method_decorators", _RES),
    _based("SwaggerView", "from flasgger import SwaggerView"),
    _based("MethodResource", "from flask_apispec.views import MethodResource"),
    _based("MethodResource, Resource", "from flask_apispec import MethodResource", "method_decorators", _RES),
    _based("XR", "try:\n    from flask_restx import Resource as XR\nexcept ImportError:\n"
           "    from flask_restplus import Resource as XR", "method_decorators", _RES),
    _based("XR", "from flask_restplus import Resource as XR", "method_decorators", _RES),
], ids=["abc", "generic", "protocol", "mixin_after", "resource_abc", "swagger", "apispec", "apispec_resource",
        "try_import", "restplus"])
def test_harmless_base_keeps_the_list(tmp_path, body):
    assert _state(tmp_path, body)[0] == "protected"


@pytest.mark.parametrize("body", [
    _based("SomeMixin, MethodView", "from somelib import SomeMixin"),
    _based("MethodResource", "from flask_apispec import MethodResource", "method_decorators"),
    _based("XR", "try:\n    from flask_restx import Resource as XR\nexcept ImportError:\n"
           "    from somelib import Resource as XR", "method_decorators", _RES),
], ids=["mixin_first", "apispec_runs_no_method_list", "try_other"])
def test_base_that_may_replace_it_is_review(tmp_path, body):
    assert _state(tmp_path, body)[0] == "unknown"


# -- C4: what asked about a protected route still asks ----------------------------

_ADM = "@app.route('/admin/users/<int:i>', methods=['DELETE'])\n{}\ndef du(i): return 'x'\n"


def _authz3(tmp_path, body):
    return [f for f in _scan(tmp_path, body)[1] if f.check_id == "PY-AUTHZ-003"]


@pytest.mark.parametrize("body", [
    _ADM.format("@jwt_required(optional=True)"),
    "@app.before_request\ndef gate():\n    verify_jwt_in_request(optional=OPT)\n" + _ADM.format(""),
    "@app.before_request\ndef gate():\n    verify_jwt_in_request(optional=True)\n" + _ADM.format(""),
    "def check(optional=False):\n    if not current_user.is_authenticated and not optional:\n        abort(401)\n"
    "@app.before_request\ndef gate():\n    check(True)\n" + _ADM.format(""),
    "def token(f):\n    @wraps(f)\n    def w(*a, **k):\n        verify_jwt_in_request(optional=True)\n"
    "        return f(*a, **k)\n    return w\n" + _ADM.format("@token"),
    "class R(MethodView):\n    method_decorators = [login_required]\n    def delete(self, i): return 'x'\n"
    "app.add_url_rule('/admin/users/<int:i>', view_func=R.as_view('r'))\n",
    "class B(MethodView):\n    decorators = [login_required]\nclass O(B):\n    decorators = []\n"
    "class P(B):\n    pass\nclass R(P, O):\n    def delete(self, i): return 'x'\n"
    "app.add_url_rule('/admin/users/<int:i>', view_func=R.as_view('r'))\n",
], ids=["decorator", "hook_unread", "hook_optional", "hook_switch", "wrapper", "ignored_list", "diamond"])
def test_admin_route_that_lost_protection_is_still_asked_about(tmp_path, body):
    found = _authz3(tmp_path, body)
    assert [f.confidence for f in found] == ["REVIEW"]


@pytest.mark.parametrize("body", [
    _ADM.format(""), _ADM.format("@auth_thing"),
    "class R(MethodView):\n    decorators = build()\n    def delete(self, i): return 'x'\n"
    "app.add_url_rule('/admin/users/<int:i>', view_func=R.as_view('r'))\n",
], ids=["open", "unresolved", "non_literal"])
def test_other_routes_get_no_function_level_finding(tmp_path, body):
    assert not _authz3(tmp_path, body)
