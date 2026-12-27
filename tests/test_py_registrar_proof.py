"""A wrapped route is protected only on the view's own guard with everything proven; the object it is
registered on proves nothing."""
import time

import pytest

from test_py_registrars import _auth, _files, _note, _routes, _table

_H = ("from flask import Flask, Blueprint, request, jsonify, abort\n"
      "from flask_login import login_required, current_user\n"
      "from flask_restful import Api, Resource\n"
      "import os\n")
_PLAIN = "from models import Report\ndef plain(report_id):\n    return jsonify(Report.query.get_or_404(report_id).to_dict())\n"
_APP = _H + "app = Flask(__name__)\n" + _PLAIN
_GUARDED = _APP.replace("def plain", "@login_required\ndef plain")
_OPENED = "def opened(report_id):\n    return ''\n"
_REG = "def reg(app, rule, view):\n    app.add_url_rule(rule, view_func=view)\n"
_CALL = "reg(app, '/r/<report_id>', plain)\n"
_DENY = "    if not current_user.is_authenticated:\n        abort(401)\n"


def _hook(owner):
    return f"@{owner}.before_request\ndef g_{owner}():\n" + _DENY


_PATH_HOOK = ("@app.before_request\ndef g():\n    if request.path.startswith('/public'):\n        return None\n" + _DENY)
_Q = "class Q(Resource):\n    method_decorators = [login_required]\n    def get(self):\n        return ''\n"
_RS = _H + "app = Flask(__name__)\n"
_OPEN_Q = "class Q(Resource):\n    def get(self):\n        return ''\n"


def _states(result):
    return [r.meta.get("auth_state") for r in result.routes]


def _scan(tmp_path, app, **extra):
    return _routes(tmp_path, _files(app, **extra))


def _never_protected(got):
    assert "protected" not in _states(got), (_table(got), got.notes)
    assert got.routes or _note(got), "neither listed nor counted"
    assert not got.routes or _auth(got), _table(got)


def _review(got):
    """Every listed route is unknown, and every AUTH-001 is for review."""
    assert got.routes and set(_states(got)) == {"unknown"}, (_table(got), got.notes)
    assert {c for c, _ in _auth(got)} == {"REVIEW"}, _auth(got)


def _marked(got):
    assert all(r.meta.get("path_unknown") for r in got.routes), _table(got)


# -- N1: a local object with the name of a module object ---------------------------------------

_BP = "bp = Blueprint('a', __name__, url_prefix='/admin')\n" + _hook("bp") + "app.register_blueprint(bp)\n"
_LOCAL_BP = ("def init():\n    bp = Blueprint('o', __name__, url_prefix='/open')\n"
             "    reg(bp, '/r/<report_id>', plain)\n    app.register_blueprint(bp)\ninit()\n")
_LOCAL_APP = "def create():\n    app = Flask('x')\n    reg(app, '/r/<report_id>', plain)\n    return app\n"


@pytest.mark.parametrize("app,helpers", [
    (_APP + _BP + _REG + _LOCAL_BP, ""),
    (_APP.replace(_PLAIN, "from helpers import reg\n" + _PLAIN) + _BP + _LOCAL_BP, _REG),
    (_APP + _hook("app") + _REG + _LOCAL_APP, ""),
    (_APP.replace(_PLAIN, "from helpers import reg\n" + _PLAIN) + _hook("app") + _LOCAL_APP, _REG),
    (_H + "class E(Flask):\n    def reg(self, rule, view):\n        self.add_url_rule(rule, view_func=view)\n"
     + _PLAIN + "app = E(__name__)\n" + _hook("app")
     + "def create():\n    app = E('x')\n    app.reg('/r/<report_id>', plain)\n    return app\n", ""),
], ids=["local_bp", "local_bp_imported", "local_app", "local_app_imported", "local_app_method"])
def test_n1_a_local_object_gets_no_guard_of_a_module_object(tmp_path, app, helpers):
    got = _scan(tmp_path, app, **({"helpers": helpers} if helpers else {}))
    _review(got)
    _marked(got)


# -- N2: a prefix that is not simply known -----------------------------------------------------

_EB = "class E(Blueprint):\n    def reg(self, rule, view):\n        self.add_url_rule(rule, view_func=view)\n"
_EA = "class E(Api):\n    def add_o(self, r, *u):\n        self.add_resource(r, *u)\n"
_SUB = {
    "sub_bp": _APP + _PATH_HOOK + _EB + "bp = E('p', __name__, url_prefix='/public')\n"
              "bp.reg('/r/<report_id>', plain)\napp.register_blueprint(bp)\n",
    "sub_bp_init": _APP + _PATH_HOOK + "class E(Blueprint):\n    def __init__(self, n):\n"
                   "        super().__init__(n, __name__, url_prefix='/public')\n    def reg(self, rule, view):\n"
                   "        self.add_url_rule(rule, view_func=view)\n"
                   "bp = E('p')\nbp.reg('/r/<report_id>', plain)\napp.register_blueprint(bp)\n",
    "sub_bp_reg_prefix": _APP + _PATH_HOOK + _EB + "bp = E('p', __name__)\nbp.reg('/r/<report_id>', plain)\n"
                         "app.register_blueprint(bp, url_prefix='/public')\n",
    "sub_api": _RS + _PATH_HOOK + _EA + _OPEN_Q + "api = E(app, prefix='/public')\napi.add_o(Q, '/r')\n",
    "api_on_public_bp": _RS + _PATH_HOOK + "bp = Blueprint('p', __name__, url_prefix='/public')\n" + _EA + _OPEN_Q
                        + "api = E(bp)\napi.add_o(Q, '/r')\napp.register_blueprint(bp)\n",
    "computed": _APP + _PATH_HOOK + _REG + "bp = Blueprint('p', __name__, url_prefix=os.environ['P'])\n"
                "reg(bp, '/r/<report_id>', plain)\napp.register_blueprint(bp)\n",
}


@pytest.mark.parametrize("app", _SUB.values(), ids=_SUB)
def test_n2_an_undecided_prefix_is_not_cleared_by_a_path_exemption(tmp_path, app):
    got = _scan(tmp_path, app)
    _review(got)
    _marked(got)


@pytest.mark.parametrize("app", [
    _APP + _REG + "bp = Blueprint('p', __name__, url_prefix=os.environ['P'])\nreg(bp, '/r/<report_id>', plain)\n"
    "app.register_blueprint(bp)\n",
    _APP + _REG + "bp = Blueprint('p', __name__)\nreg(bp, '/r/<report_id>', plain)\n"
    "app.register_blueprint(bp, url_prefix=os.environ['P'])\n",
    _RS + _REG.replace("add_url_rule(rule, view_func=view)", "add_resource(view, rule)") + _OPEN_Q
    + "api = Api(app, prefix=os.environ['P'])\nreg(api, '/r', Q)\n",
], ids=["blueprint", "register_blueprint", "api"])
def test_n2_a_computed_prefix_is_marked(tmp_path, app):
    got = _scan(tmp_path, app)
    assert got.routes
    _marked(got)


def test_n2_a_literal_prefix_of_a_library_object_is_not_marked(tmp_path):
    app = (_APP + _REG + "bp = Blueprint('p', __name__, url_prefix='/p')\nreg(bp, '/r/<report_id>', plain)\n"
           "app.register_blueprint(bp)\n")
    got = _scan(tmp_path, app)
    assert [(r.path, r.meta.get("path_unknown"), r.meta.get("auth_state")) for r in got.routes] == \
        [("/p/r/<report_id>", None, "unknown")], _table(got)
    assert [c for c, _ in _auth(got)] == ["REVIEW"]


# -- point 2: a guard anywhere in the project ---------------------------------------------------

_GUARDS = {
    "app_hook": _hook("app"),
    "hook_elsewhere": "other = Flask('o')\n" + _hook("other"),
    "hook_call": "def check():\n" + _DENY + "app.before_request(check)\n",
    "hook_getattr": "def check():\n" + _DENY + "getattr(app, 'before_request')(check)\n",
    "bp_hook": "bp = Blueprint('a', __name__)\n" + _hook("bp"),
    "api_decorators": "api = Api(app, decorators=[login_required])\n",
    "api_positional": "api = Api(app, '', 'application/json', [login_required])\n",
    "api_kwargs": "OPTS = make()\napi = Api(app, **OPTS)\n",
    "decorators_stored": "api = Api(app)\napi.decorators.append(login_required)\n",
    "kwargs_key": "OPTS = {}\nOPTS['decorators'] = [login_required]\n",
    "wsgi": "class Gate:\n    def __init__(self, a):\n        self.a = a\napp.wsgi_app = Gate(app.wsgi_app)\n",
    "view_functions": "def seal():\n    for k in app.view_functions:\n        app.view_functions[k] = login_required(app.view_functions[k])\n",
    "preprocess": "class S(Flask):\n    def preprocess_request(self):\n        abort(401)\n",
}


@pytest.mark.parametrize("view", [_APP, _GUARDED], ids=["bare", "guarded_view"])
@pytest.mark.parametrize("guard", _GUARDS.values(), ids=_GUARDS)
def test_a_guard_anywhere_makes_a_wrapped_route_unknown(tmp_path, view, guard):
    _review(_scan(tmp_path, view + guard + _REG + _CALL))


@pytest.mark.parametrize("extra", [
    "from werkzeug.middleware.proxy_fix import ProxyFix\napp.wsgi_app = ProxyFix(app.wsgi_app)\n",
    "api = Api(app, decorators=[])\n",
], ids=["proxyfix", "empty_decorators"])
def test_a_wrapped_route_is_for_review_with_or_without_a_guard(tmp_path, extra):
    _review(_scan(tmp_path / "a", _APP + extra + _REG + _CALL))
    _review(_scan(tmp_path / "b", _GUARDED + extra + _REG + _CALL))


def test_a_guard_in_test_code_is_not_named(tmp_path):
    got = _scan(tmp_path, _APP + _REG + _CALL,
                tests__test_hooks="from app import app\n@app.before_request\ndef g():\n    pass\n")
    _review(got)
    assert not any("seen:" in f.description for f in got.findings), got.findings


def test_a_guard_does_not_change_a_direct_registration(tmp_path):
    got = _scan(tmp_path, _GUARDED + _hook("app") + "app.add_url_rule('/r/<report_id>', view_func=plain)\n")
    assert _states(got) == ["protected"], _table(got)


# -- N3: a view name, or a wrapper name, bound more than once ----------------------------------

_V = _GUARDED + _OPENED + _REG
_SHADOWS = {
    "mod_loop": _V + "for rule, plain in [('/a/<report_id>', opened), ('/b/<report_id>', plain)]:\n"
                "    reg(app, rule, plain)\n",
    "loopvar": _V + "for plain in [opened]:\n    reg(app, '/r/<report_id>', plain)\n",
    "class_body": _V + "class U:\n    plain = opened\n    reg(app, '/r/<report_id>', plain)\n",
    "lambda": _V + "go = lambda plain: reg(app, '/r/<report_id>', plain)\ngo(opened)\n",
    "lambda_local": _V + "def init():\n    for rule, v in [('/r/<report_id>', opened)]:\n"
                    "        (lambda plain: reg(app, rule, plain))(v)\ninit()\n",
    "comprehension": _V + "[reg(app, '/r/<report_id>', plain) for plain in [opened]]\n",
    "generator": _V + "list(reg(app, '/r/<report_id>', plain) for plain in [opened])\n",
    "second_def": _V + "def plain(report_id):\n    return ''\n" + _CALL,
    "if_def": _GUARDED + _REG + "if os.environ.get('X'):\n    def plain(report_id):\n        return ''\n" + _CALL,
    "try_def": _APP.replace(_PLAIN, "") + _REG + "try:\n    @login_required\n    def plain(report_id):\n        return ''\n"
               "except Exception:\n    def plain(report_id):\n        return ''\n" + _CALL,
    "global": _V + "def swap():\n    global plain\n    plain = opened\nswap()\n" + _CALL,
    "assigned": _V + "plain = opened\n" + _CALL,
    "reassigned_after": _V + _CALL + "plain = login_required(plain)\n",
    "walrus": _V + "if (plain := opened):\n    reg(app, '/r/<report_id>', plain)\n",
    "with_as": _V + "with open('x') as plain:\n    reg(app, '/r/<report_id>', plain)\n",
    "star_after": _V + "from other import *\n" + _CALL,
    "globals": _V + "globals()['plain'] = opened\n" + _CALL,
    "attr_store": _V + "import app as me\nme.plain = opened\n" + _CALL,
    "local_of_caller": _V + "def init():\n    plain = opened\n    reg(app, '/r/<report_id>', plain)\ninit()\n",
}


@pytest.mark.parametrize("app", _SHADOWS.values(), ids=_SHADOWS)
def test_n3_a_view_name_bound_twice_is_unproven(tmp_path, app):
    got = _scan(tmp_path, app, other="x = 1\n")
    _never_protected(got)
    assert got.routes or _note(got)
    assert None not in [c for c, _ in _auth(got)], _auth(got)


def test_n3_the_loop_is_counted(tmp_path):
    assert _note(_scan(tmp_path, _SHADOWS["mod_loop"]))


def test_n3_two_bindings_in_the_defining_module(tmp_path):
    views = ("from flask_login import login_required\ntry:\n    from fast import seen\nexcept ImportError:\n"
             "    @login_required\n    def seen(report_id):\n        return ''\n")
    got = _scan(tmp_path, _APP + _REG + "from more import seen\nreg(app, '/s', seen)\n", more=views,
                fast="def seen(report_id):\n    return ''\n")
    _never_protected(got)


_R = "def reg(api, r, u):\n    api.add_resource(r, u)\n"
_STRIP = "def reg(api, r, u):\n    r.method_decorators = []\n    api.add_resource(r, u)\n"
_END = "api = Api(app)\nreg(api, Q, '/p')\n"
_IN_IF = lambda a, b: "if os.environ.get('X'):\n" + "".join(f"    {x}\n" for x in a.splitlines()) + \
    "else:\n" + "".join(f"    {x}\n" for x in b.splitlines())
_WRAPPERS = {
    "rebound": _RS + _Q + "def strip(f):\n    return f\n" + _R + "reg = strip(reg)\n" + _END,
    "try_import": _RS + _Q + "try:\n    from fast import reg\nexcept ImportError:\n"
                  + "".join(f"    {x}\n" for x in _R.splitlines()) + _END,
    "if_def": _RS + _Q + _IN_IF(_STRIP, _R) + _END,
    "if_def_reversed": _RS + _Q + _IN_IF(_R, _STRIP) + _END,
    "param_of_caller": _RS + _Q + _R + "def init(reg):\n    reg(api, Q, '/p')\napi = Api(app)\ninit(other)\n",
    "loop_name": _RS + _Q + _R + "api = Api(app)\nfor reg in [strip(reg)]:\n    reg(api, Q, '/p')\n",
    "attr_store": _RS + _Q + _R + "import app as me\nme.reg = strip(me.reg)\n" + _END,
    "decorated_class": _RS + _Q + "@strip\nclass E(Api):\n    def add_o(self, r, u):\n        self.add_resource(r, u)\n"
                       "api = E(app)\napi.add_o(Q, '/p')\n",
    "method_twice": _RS + _Q + "class E(Api):\n    def add_o(self, r, u):\n        self.add_resource(r, u)\n"
                    "    add_o = strip(add_o)\napi = E(app)\napi.add_o(Q, '/p')\n",
    "add_resource_patched": _RS + _Q + _R + "api = Api(app)\napi.add_resource = strip(api.add_resource)\n"
                            "reg(api, Q, '/p')\n",
}


@pytest.mark.parametrize("app", _WRAPPERS.values(), ids=_WRAPPERS)
def test_n3_a_wrapper_name_bound_twice_is_not_plain(tmp_path, app):
    fast = "def reg(api, r, u):\n    r.method_decorators = []\n    api.add_resource(r, u)\n"
    _never_protected(_scan(tmp_path, app, fast=fast))


# -- the view's own guard, with everything proven ----------------------------------------------

_UNSOUND = {
    "stripped_attr": _Q + "Q.method_decorators = []\n",
    "stripped_clear": _Q + "Q.method_decorators.clear()\n",
    "stripped_setattr": _Q + "setattr(Q, 'method_decorators', [])\n",
    "method_replaced": _Q + "Q.get = lambda self: ''\n",
    "twice_in_body": "class Q(Resource):\n    method_decorators = [login_required]\n    if os.environ.get('X'):\n"
                     "        method_decorators = []\n    def get(self):\n        return ''\n",
    "cleared_in_body": "class Q(Resource):\n    method_decorators = [login_required]\n    method_decorators.clear()\n"
                       "    def get(self):\n        return ''\n",
    "base_twice": "class B(Resource):\n    method_decorators = [login_required]\nclass B(Resource):\n    pass\n"
                  "class Q(B):\n    def get(self):\n        return ''\n",
    "computed_base": "class B(Resource):\n    method_decorators = [login_required]\nclass Q(pick(B)):\n"
                     "    method_decorators = [login_required]\n    def get(self):\n        return ''\n",
    "decorator_twice": "def login_required(f):\n    return f\n" + _Q,
}


@pytest.mark.parametrize("view", _UNSOUND.values(), ids=_UNSOUND)
def test_an_unproven_resource_is_unknown(tmp_path, view):
    app = _RS + view + _REG.replace("add_url_rule(rule, view_func=view)", "add_resource(view, rule)") \
        + "api = Api(app)\nreg(api, '/p', Q)\n"
    _never_protected(_scan(tmp_path, app))


# -- N7 ------------------------------------------------------------------------------------------

_GA = _EA + _OPEN_Q
_N7 = {
    "deco": _RS + _GA + "api = E(app, decorators=[login_required])\napi.add_o(Q, '/r')\n",
    "init_deco": _RS + "class E(Api):\n    def __init__(self, *a, **k):\n"
                 "        super().__init__(*a, decorators=[login_required], **k)\n"
                 "    def add_o(self, r, *u):\n        self.add_resource(r, *u)\n" + _OPEN_Q
                 + "api = E(app)\napi.add_o(Q, '/r')\n",
    "guarded_bp": _RS + _GA + "bp = Blueprint('p', __name__)\n" + _hook("bp")
                  + "api = E(bp)\napi.add_o(Q, '/r')\napp.register_blueprint(bp)\n",
}


@pytest.mark.parametrize("app", _N7.values(), ids=_N7)
def test_n7a_a_guard_given_to_a_subclass_of_api_is_not_certain_unprotected(tmp_path, app):
    _review(_scan(tmp_path, app))


def test_n7b_a_match_by_name_alone_is_for_review(tmp_path):
    app = (_H + "class K(Flask):\n    def register(self, rule, v):\n        self.add_url_rule(rule, view_func=v)\n"
           "@login_required\ndef ok():\n    return ''\nk = K('k')\nk.register('/ok', ok)\n"
           "def start(msg):\n    return 'hi'\ndef setup(dispatcher):\n    dispatcher.register('/start', start)\n")
    got = _scan(tmp_path, app)
    states = {r.path: r.meta["auth_state"] for r in got.routes}
    assert states == {"/ok": "unknown", "/start": "unknown"}, _table(got)
    assert [c for c, _ in _auth(got)] == ["REVIEW", "REVIEW"], _auth(got)


def test_a_by_name_match_is_never_protected(tmp_path):
    app = (_GUARDED + "class K(Flask):\n    def register(self, rule, v):\n        self.add_url_rule(rule, view_func=v)\n"
           "def setup(x):\n    x.register('/p', plain)\n")
    _review(_scan(tmp_path, app))


def test_the_public_shape_is_for_review(tmp_path):
    from test_py_registrars import _ext_app
    got = _scan(tmp_path, _ext_app())
    assert [(r.handler_name, r.meta["auth_state"]) for r in sorted(got.routes, key=lambda r: r.path)] == \
        [("OpenResource", "unknown"), ("ReportResource", "unknown")], _table(got)


# -- N4 and N5: no crash, no hang, a step budget -------------------------------------------------

def _timed(tmp_path, app, limit, **extra):
    start = time.perf_counter()
    got = _scan(tmp_path, app, **extra)
    spent = time.perf_counter() - start
    assert spent < limit, spent
    return got


_K = "class K(Flask):\n    def add_org(self, rule, v):\n        self.add_url_rule(rule, view_func=v)\n        x = %s\n"


@pytest.mark.parametrize("terms", [1200, 2500])
def test_n4_a_long_expression_does_not_stop_the_scan(tmp_path, terms):
    app = (_H + _K % "+".join(["'a'"] * terms) + _PLAIN + "k = K('k')\ndef init(x):\n"
           "    x.add_org('/r/<report_id>', plain)\n")
    got = _timed(tmp_path, app, 30)
    _review(got)


@pytest.mark.parametrize("src", ["reg(app, '/r/<report_id>', plain" + ".a" * 900 + ")\n",
                                 "def r2(app, rule, view):\n    app.add_url_rule(rule, view_func=view" + ".a" * 900
                                 + ")\nr2(app, '/r', plain)\n"], ids=["call", "inside"])
def test_n4_a_long_attribute_chain_does_not_stop_the_scan(tmp_path, src):
    got = _timed(tmp_path, _APP + _REG + src, 30)
    _never_protected(got)


def test_a_failure_in_the_module_keeps_the_direct_routes(tmp_path, monkeypatch):
    from checks.py import registrars
    monkeypatch.setattr(registrars._Scanner, "read", lambda self: (_ for _ in ()).throw(RecursionError()))
    got = _scan(tmp_path, _GUARDED + "app.add_url_rule('/d/<report_id>', view_func=plain)\n" + _REG + _CALL)
    assert "/d/<report_id>" in [r.path for r in got.routes], _table(got)
    assert any("wrappers were not read" in n for n in got.notes), got.notes


def _many(names, times, calls, invocations):
    body = "def reg(rule, view):\n"
    for i in range(names):
        for _ in range(times):
            body += f"    x{i} = x{i - 1} or view\n" if i else "    x0 = view\n"
    body += "".join(f"    app.add_url_rule('/a{i}', view_func=x{names - 1})\n" for i in range(calls))
    return _APP + body + "reg('/r/<report_id>', plain)\n" * invocations


@pytest.mark.parametrize("invocations", [1, 10])
def test_n5_work_is_not_forwards_times_bindings(tmp_path, invocations):
    got = _timed(tmp_path, _many(40, 100, 600, invocations), 40)
    _never_protected(got)


def test_five_thousand_lines_of_functions_calling_each_other(tmp_path):
    body = "def f0(rule, view):\n    app.add_url_rule(rule, view_func=view)\n"
    body += "".join(f"def f{i}(rule, view):\n    f{i - 1}(rule, view)\n    f{i // 2}(rule, view)\n"
                    f"    f0(rule, view)\n    f{i}(rule, view)\n" for i in range(1, 1000))
    body += "".join(f"f{i}('/r{i}', plain)\n" for i in range(1000))
    got = _timed(tmp_path, _APP + body, 40)
    assert got.routes and _note(got), got.notes


def test_a_spent_budget_is_said_and_routes_already_read_stay(tmp_path, monkeypatch):
    from checks.py import registrars
    monkeypatch.setattr(registrars, "_BUDGET", 3)
    got = _scan(tmp_path, _APP + _REG + "".join(f"reg(app, '/r{i}', plain)\n" for i in range(8)))
    assert sorted(r.path for r in got.routes if r.path != "?") == ["/r0", "/r1", "/r2"], _table(got)
    note = _note(got)
    assert len(note) == 1 and "5 " in note[0] and "budget" in note[0], got.notes


# -- shapes beyond the review -------------------------------------------------------------------

_VV = ("from flask_login import login_required\n@login_required\ndef v(report_id):\n    return ''\n"
       "def opened(report_id):\n    return ''\n")
_WRITES = {
    "setattr_name": "for n in ['v']:\n    setattr(vv, n, vv.opened)\n",
    "dict_update": "vv.__dict__.update(v=vv.opened)\n",
    "dict_item": "vv.__dict__['v'] = vv.opened\n",
    "vars_item": "vars(vv)['v'] = vv.opened\n",
    "sys_modules": "import sys\nsetattr(sys.modules['vv'], 'v', vv.opened)\n",
    "sys_modules_dict": "import sys\nsys.modules['vv'].__dict__['v'] = vv.opened\n",
}


@pytest.mark.parametrize("write", _WRITES.values(), ids=_WRITES)
def test_a_view_written_into_its_module_from_outside_is_unproven(tmp_path, write):
    app = _H + "app = Flask(__name__)\n" + _REG + "import vv\n" + write + "reg(app, '/x', vv.v)\n"
    _never_protected(_scan(tmp_path, app, vv=_VV))


@pytest.mark.parametrize("patch", ["api.add_resource = strip(api.add_resource)\n",
                                   "import app as me\nme.api.add_resource = strip\n"], ids=["object", "module"])
def test_a_patched_add_resource_makes_the_wrapper_not_plain(tmp_path, patch):
    got = _scan(tmp_path, _RS + _Q + _R + "api = Api(app)\n" + patch + "reg(api, Q, '/p')\n")
    assert got.routes and "protected" not in _states(got), _table(got)


def test_a_direct_methods_name_is_looked_up_once_per_module(tmp_path):
    app = _GUARDED + "M = ['POST']\n" + "".join(
        f"app.add_url_rule('/r{i}', 'e{i}', plain, methods=M)\n" for i in range(2000))
    got = _timed(tmp_path, app, 40)
    assert {tuple(r.methods) for r in got.routes} == {("POST",)}
