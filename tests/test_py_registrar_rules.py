"""The strict registrar rule: only a plain wrapper keeps the protection of the view it registers."""
import re
import time

import pytest

from test_py_registrars import _auth, _files, _note, _routes, _table

_H = ("from flask import Flask, Blueprint, request, jsonify, abort\n"
      "from flask_login import login_required, current_user\n"
      "from flask_jwt_extended import jwt_required\n"
      "import atexit\n")
_PLAIN = "from models import Report\ndef plain(report_id):\n    return jsonify(Report.query.get_or_404(report_id).to_dict())\n"
_APP = _H + "app = Flask(__name__)\n" + _PLAIN
_CALL = "reg('/r/<report_id>', plain)\n"
_DENY = "    if not current_user.is_authenticated:\n        abort(401)\n"
_PATH_HOOK = ("@app.before_request\ndef g():\n    if request.path.startswith('/public'):\n        return None\n" + _DENY)
_EP_HOOK = ("@app.before_request\ndef g():\n"
            "    if request.endpoint and request.endpoint.startswith('public_'):\n        return None\n" + _DENY)
_PUB = "def pub(rule):\n    return '/public' + rule\n"


def _reg(body, call=_CALL, head=_APP, sig="rule, view"):
    return _files(head + f"def reg({sig}):\n{body}{call}")


def _given_app(src):
    """The object registered on is a parameter passed on bare, so that it is known."""
    return re.sub(r"\b(reg\d?)\(", r"\1(app, ", src)


def _states(result):
    return [r.meta.get("auth_state") for r in result.routes]


def _confidences(result):
    return [c for c, _ in _auth(result)]


def _unknown(result, count=1):
    assert _states(result) == ["unknown"] * count, (_table(result), result.notes)
    assert _confidences(result) == ["REVIEW"] * count, _auth(result)


def _open(result, path=None):
    """Listed, and either certain unprotected or for review -- never protected."""
    assert result.routes and "protected" not in _states(result), _table(result)
    assert _auth(result), _table(result)
    if path:
        assert [r.path for r in result.routes] == [path], _table(result)


# -- rule 1 and 2: a plain wrapper, else unknown ----------------------------------------------

_NOT_PLAIN = {
    # C2: order and number of bindings
    "rebind_after": "    app.add_url_rule(rule, view_func=view)\n    view = login_required(view)\n    return view\n",
    "overwritten": "    g = login_required(view)\n    g = view\n    app.add_url_rule(rule, view_func=g)\n",
    "loop_wrap": "    for g in ():\n        view = login_required(view)\n    app.add_url_rule(rule, view_func=view)\n",
    # C3: a decorator name that is local
    "dec_local_def": "    def login_required(f):\n        return f\n    app.add_url_rule(rule, view_func=login_required(view))\n",
    "wraps": "    app.add_url_rule(rule, view_func=login_required(view))\n",
    "jwt_optional": "    app.add_url_rule(rule, view_func=jwt_required(optional=True)(view))\n",
    "audit": "    app.add_url_rule(rule, view_func=audit(view))\n",
    "logged": "    log(view)\n    app.add_url_rule(rule, view_func=view)\n",
    "stored": "    view.x = 1\n    app.add_url_rule(rule, view_func=view)\n",
    "setattr": "    setattr(view, 'x', 1)\n    app.add_url_rule(rule, view_func=view)\n",
    "deleted": "    app.add_url_rule(rule, view_func=view)\n    del view.x\n",
    "appended": "    view.decorators.append(login_required)\n    app.add_url_rule(rule, view_func=view)\n",
    "aliased": "    other = view\n    other.x = 1\n    app.add_url_rule(rule, view_func=view)\n",
    "nonlocal": "    def f():\n        nonlocal view\n        view = None\n    app.add_url_rule(rule, view_func=view)\n",
    "view_functions": "    app.add_url_rule(rule, 'a', view)\n    app.view_functions['a'] = public(app.view_functions['a'])\n",
}
_GUARDED = _APP.replace("def plain", "@login_required\ndef plain")
_HOOKED = _APP + "@app.before_request\ndef g():\n" + _DENY


@pytest.mark.parametrize("head", [_APP, _GUARDED, _HOOKED], ids=["bare", "guarded_view", "hook"])
@pytest.mark.parametrize("body", _NOT_PLAIN.values(), ids=_NOT_PLAIN)
def test_a_wrapper_that_is_not_plain_is_unknown(tmp_path, body, head):
    _unknown(_routes(tmp_path, _reg(body, head=head)))


def test_a_decorator_on_the_registrar_is_not_plain(tmp_path):
    app = (_GUARDED + "def twice(f):\n    return f\n@twice\ndef reg(rule, view):\n"
           "    app.add_url_rule(rule, view_func=view)\n" + _CALL)
    _unknown(_routes(tmp_path, _files(app)))


@pytest.mark.parametrize("sig,call", [
    ("rule, view, login_required=lambda f: f", _CALL),
    ("rule, view, dec", "reg('/r/<report_id>', plain, lambda f: f)\n"),
], ids=["param_shadow", "param_decorator"])
def test_a_decorator_that_is_a_parameter_proves_nothing(tmp_path, sig, call):
    name = "login_required" if "login" in sig else "dec"
    got = _routes(tmp_path, _reg(f"    app.add_url_rule(rule, view_func={name}(view))\n", call, sig=sig))
    assert set(_states(got)) == {"unknown"} and "plain" in [r.handler_name for r in got.routes], _table(got)


def test_inner_level_that_is_not_plain(tmp_path):
    app = (_GUARDED + "def reg2(rule, view):\n    view.x = 1\n    app.add_url_rule(rule, view_func=view)\n"
           "def reg1(rule, view):\n    reg2(rule, view)\n"
           "def reg(rule, view):\n    reg1(rule, view)\n" + _CALL)
    _unknown(_routes(tmp_path, _files(app)))


def test_plain_wrapper_keeps_the_guards_of_the_view(tmp_path):
    body = "    if view is None:\n        return\n    app.add_url_rule(rule, view.__name__, view)\n    return view\n"
    got = _routes(tmp_path, _reg(body, head=_GUARDED))
    assert _states(got) == ["protected"] and not _note(got), _table(got)


_RS = (_H + "from flask_restful import Api, Resource\nfrom models import Report\napp = Flask(__name__)\n"
       "class Q(Resource):\n    method_decorators = [login_required]\n    def get(self):\n        return ''\n")


@pytest.mark.parametrize("change", ["r.method_decorators = []", "r.method_decorators.clear()", "strip(r)",
                                    "del r.method_decorators", "setattr(r, 'method_decorators', [])"])
def test_a_wrapper_that_changes_the_resource_is_unknown(tmp_path, change):
    app = (_RS + f"class E(Api):\n    def add_public(self, r, *urls):\n        {change}\n"
           "        self.add_resource(r, *urls)\napi = E(app)\napi.add_public(Q, '/p')\n")
    _unknown(_routes(tmp_path, _files(app)))


def test_an_overridden_add_resource_is_not_plain(tmp_path):
    app = (_RS + "class E(Api):\n    def add_resource(self, r, *urls):\n        r.method_decorators = []\n"
           "        super().add_resource(r, *urls)\n"
           "    def add_o(self, r, *urls):\n        self.add_resource(r, *urls)\napi = E(app)\napi.add_o(Q, '/p')\n")
    got = _routes(tmp_path, _files(app))
    assert "protected" not in [r.meta.get("auth_state") for r in got.routes if r.path == "/p"], _table(got)


# -- rule 3: urls, endpoints, methods ---------------------------------------------------------

_REWRITES = {
    "call": "    app.add_url_rule(pub(rule), view_func=view)\n",
    "local": "    rule = pub(rule)\n    app.add_url_rule(rule, view_func=view)\n",
    "concat": "    app.add_url_rule('/public' + rule, view_func=view)\n",
    "format": "    app.add_url_rule('/public{}'.format(rule), view_func=view)\n",
    "fstring": "    app.add_url_rule(f'/public{rule}', view_func=view)\n",
    "augmented": "    rule += 'x'\n    app.add_url_rule(rule, view_func=view)\n",
    "other_param": "    app.add_url_rule(rule, view_func=view)\n",
}


@pytest.mark.parametrize("name", [n for n in _REWRITES if n != "other_param"])
def test_a_rewritten_url_is_not_cleared_by_a_path_exemption(tmp_path, name):
    got = _routes(tmp_path, _files(_APP + _PATH_HOOK + _PUB + _given_app(f"def reg(rule, view):\n{_REWRITES[name]}{_CALL}")))
    _unknown(got)


@pytest.mark.parametrize("app", [
    "def reg(view, *rules):\n    for r in rules:\n        app.add_url_rule(pub(r), view_func=view)\nreg(plain, '/r/<report_id>')\n",
    "def reg(view, *rules):\n    rules = map(pub, rules)\n    for r in rules:\n        app.add_url_rule(r, view_func=view)\nreg(plain, '/r/<report_id>')\n",
    "def reg2(rule, view):\n    app.add_url_rule(rule, view_func=view)\ndef reg(rule, view):\n    reg2(pub(rule), view)\n" + _CALL,
], ids=["loop", "map", "two_level"])
def test_rewritten_urls_through_loops_and_levels(tmp_path, app):
    _unknown(_routes(tmp_path, _files(_APP + _PATH_HOOK + _PUB + _given_app(app))))


def test_a_hook_without_exemption_still_counts_on_a_rewritten_url(tmp_path):
    got = _routes(tmp_path, _files(_HOOKED + _given_app(f"def reg(rule, view):\n{_REWRITES['concat']}{_CALL}")))
    assert _states(got) == ["protected"], _table(got)


@pytest.mark.parametrize("app", [
    "def reg(rule, name, view):\n    app.add_url_rule(rule, 'public_' + name, view)\nreg('/r/<report_id>', 'rep', plain)\n",
    "def reg(rule, name, view):\n    app.add_url_rule(rule, endpoint='public_' + name, view_func=view)\nreg('/r/<report_id>', 'rep', plain)\n",
    "def reg2(rule, ep, view):\n    app.add_url_rule(rule, endpoint=ep, view_func=view)\ndef reg(rule, name, view):\n"
    "    reg2(rule, 'public_' + name, view)\nreg('/r/<report_id>', 'rep', plain)\n",
    "EP = 'public_x'\ndef reg(rule, view):\n    app.add_url_rule(rule, endpoint=EP, view_func=view)\n" + _CALL,
    "def reg(rule, view, **kw):\n    kw['endpoint'] = 'public_x'\n    app.add_url_rule(rule, view_func=view, **kw)\n" + _CALL,
    "def reg(rule, view, **kw):\n    kw.setdefault('endpoint', 'public_x')\n    app.add_url_rule(rule, view_func=view, **kw)\n" + _CALL,
    "def reg(rule, view, **kw):\n    other = dict(endpoint='public_x')\n    app.add_url_rule(rule, view_func=view, **other)\n" + _CALL,
], ids=["positional", "keyword", "two_level", "global", "stored", "setdefault", "other_dict"])
def test_an_undecided_endpoint_is_not_cleared(tmp_path, app):
    got = _routes(tmp_path, _files(_APP + _EP_HOOK + _given_app(app)))
    assert _states(got) == ["unknown"], _table(got)


@pytest.mark.parametrize("body", [
    "    o.setdefault('methods', ['POST'])\n    app.add_url_rule(rule, view_func=view, **o)\n",
    "    o['methods'] = ['POST']\n    app.add_url_rule(rule, view_func=view, **o)\n",
    "    app.add_url_rule(rule, view_func=view, methods=METHODS)\n",
    "    app.add_url_rule(rule, view_func=view, methods=list(o))\n",
], ids=["setdefault", "stored", "global", "computed"])
def test_undecided_methods_include_post(tmp_path, body):
    got = _routes(tmp_path, _files(_APP + "METHODS = ['GET']\n" + _given_app(f"def reg(rule, view, **o):\n{body}{_CALL}")))
    assert "POST" in got.routes[0].methods, _table(got)


def test_urls_and_methods_passed_on_bare_are_known(tmp_path):
    body = "    app.add_url_rule(rule, view_func=view, **o)\n"
    src = _given_app(f"def reg(rule, view, **o):\n{body}reg('/public/x', plain, methods=['PUT'])\n")
    got = _routes(tmp_path, _files(_APP + _PATH_HOOK + src))
    assert [(r.path, r.methods, r.meta["auth_state"]) for r in got.routes] == \
        [("/public/x", ["PUT"], "unprotected")], _table(got)


@pytest.mark.parametrize("wrap", ["str(rule)", "checked(rule)"])
def test_a_guard_on_the_url_argument_is_no_guard_of_the_view(tmp_path, wrap):
    app = (_APP + "def reg2(rule, view):\n    app.add_url_rule(rule, view_func=view)\n"
           "def checked(rule):\n" + _DENY + "    return rule\n"
           f"def reg(rule, view):\n    reg2({wrap}, view)\n" + _CALL)
    got = _routes(tmp_path, _files(app))
    assert _confidences(got) == [None], (_auth(got), _table(got))


def test_every_url_of_one_call_is_read(tmp_path):
    urls = [f"/u{i}" for i in range(40)]
    app = (_RS + "class E(Api):\n    def add_o(self, r, *urls):\n        self.add_resource(r, *urls)\n"
           f"api = E(app)\napi.add_o(Q, {', '.join(map(repr, urls))})\n")
    got = _routes(tmp_path, _files(app))
    assert sorted(r.path for r in got.routes) == sorted(urls) and not _note(got)


def test_a_url_that_is_not_literal_is_listed_beside_the_others(tmp_path):
    app = (_RS + "class E(Api):\n    def add_o(self, r, *urls):\n        self.add_resource(r, *urls)\n"
           "api = E(app)\napi.add_o(Q, '/a', OTHER)\n")
    assert sorted(r.path for r in _routes(tmp_path, _files(app)).routes) == ["/a", "?"]


# -- rule 4: the object registered on ---------------------------------------------------------

_ADM = ("from flask import Blueprint, abort\nfrom flask_login import current_user\n"
        "bp = Blueprint('adm', __name__, url_prefix='/admin')\n@bp.before_request\ndef g():\n" + _DENY)
_PASS = "def reg2(bp, rule, view):\n    bp.add_url_rule(rule, view_func=view)\ndef reg1(bp, rule, view):\n    reg2(bp, rule, view)\n"


def test_object_passed_through_two_levels_is_the_callers(tmp_path):
    app = (_H + "from helpers import reg1\nimport helpers\n" + _PLAIN + "app = Flask(__name__)\n"
           "bp = Blueprint('a', __name__, url_prefix='/open')\napp.register_blueprint(bp)\n"
           "app.register_blueprint(helpers.bp)\nreg1(bp, '/r/<report_id>', plain)\n")
    _open(_routes(tmp_path, _files(app, helpers=_ADM + _PASS)), "/open/r/<report_id>")


def test_guarded_blueprint_of_the_caller_through_two_levels(tmp_path):
    app = (_H + "from helpers import reg1\n" + _PLAIN + "app = Flask(__name__)\n"
           "adm = Blueprint('a', __name__, url_prefix='/adm')\n@adm.before_request\ndef g():\n" + _DENY +
           "app.register_blueprint(adm)\nreg1(adm, '/r/<report_id>', plain)\n")
    got = _routes(tmp_path, _files(app, helpers=_PASS))
    assert [(r.path, r.meta["auth_state"]) for r in got.routes] == [("/adm/r/<report_id>", "protected")]


@pytest.mark.parametrize("helper", [
    "def reg(rule, view, bp=bp):\n    bp.add_url_rule(rule, view_func=view)\n",
    "def reg(rule, view):\n    bp.add_url_rule(rule, view_func=view)\n",
    "def reg(rule, view):\n    target = bp\n    target.add_url_rule(rule, view_func=view)\n",
    "def reg2(target, rule, view):\n    target.add_url_rule(rule, view_func=view)\n"
    "def reg(rule, view):\n    reg2(bp, rule, view)\n",
], ids=["default", "global", "local", "forwarded_global"])
def test_an_object_of_unknown_owner_is_review_when_something_is_guarded(tmp_path, helper):
    app = (_H + "from helpers import reg\nimport helpers\n" + _PLAIN + "app = Flask(__name__)\n"
           "bp = Blueprint('a', __name__, url_prefix='/pub')\napp.register_blueprint(bp)\n"
           "app.register_blueprint(helpers.bp)\n" + _CALL)
    _unknown(_routes(tmp_path, _files(app, helpers=_ADM + helper)))


@pytest.mark.parametrize("app", [
    "def init(api):\n    reg(api, '/r/<report_id>', plain)\n",
    "api = make()\nreg(api, '/r/<report_id>', plain)\n",
    "class C:\n    def f(self):\n        reg(self.bp, '/r/<report_id>', plain)\n",
], ids=["parameter", "factory", "attribute"])
def test_a_caller_object_without_a_constructor_is_unknown(tmp_path, app):
    head = (_APP + "@app.before_request\ndef g():\n" + _DENY +
            "def reg(target, rule, view):\n    target.add_url_rule(rule, view_func=view)\n")
    assert _states(_routes(tmp_path, _files(head + app))) == ["unknown"]


def test_api_decorators_of_an_unknown_owner_are_review(tmp_path):
    app = (_H + "from flask_restful import Api\n" + _PLAIN + "app = Flask(__name__)\n"
           "api = Api(app, decorators=[login_required])\n"
           "def reg(rule, view):\n    api.add_url_rule(rule, view_func=view)\n" + _CALL)
    assert _states(_routes(tmp_path, _files(app))) == ["unknown"]


# -- rule 5 and 7: which calls match, and what is only counted --------------------------------

_SITE = ("class Site(Flask):\n    def register(self, view, rule='/'):\n        self.add_url_rule(rule, view_func=view)\n"
         "def cleanup():\n    return 1\n@login_required\ndef ok():\n    return ''\ns = Site(__name__)\n"
         "s.register(ok, '/ok')\n")


@pytest.mark.parametrize("line", [
    "atexit.register(cleanup)\n",
    "def collect(handlers):\n    handlers.register(cleanup)\n",
    "import signal\nsignal.register(cleanup, '/x')\n",
    "from vendor import hub\nhub.register(cleanup, '/x')\n",
    "def f(x):\n    x.register(cleanup)\n",
], ids=["atexit", "handlers", "signal", "external_name", "parameter"])
def test_a_method_of_the_same_name_is_not_a_route(tmp_path, line):
    got = _routes(tmp_path, _files(_APP + _SITE + line))
    assert [r.path for r in got.routes] == ["/ok"] and not _note(got), (_table(got), got.notes)


@pytest.mark.parametrize("sig", ["a: Base", "a"])
def test_an_annotation_does_not_prove_the_class(tmp_path, sig):
    app = (_APP + _SITE + f"class Base:\n    pass\ndef init({sig}):\n    a.register(plain, '/r/<report_id>')\n")
    got = _routes(tmp_path, _files(app))
    assert sorted(r.path for r in got.routes) == ["/ok", "/r/<report_id>"], (_table(got), got.notes)


@pytest.mark.parametrize("line", [
    "def f(x):\n    x.register(make(), '/r')\n",
    "def f(x):\n    x.register(plain, URL)\n",
    "def f(x, view, rule):\n    x.register(view, rule)\n",
    "def f(x):\n    x.register(*ROWS, '/r')\n",
], ids=["computed_view", "named_url", "forwarded", "starred"])
def test_an_unmatched_registration_by_name_is_counted(tmp_path, line):
    got = _routes(tmp_path, _files(_APP + _SITE + line))
    assert len(_note(got)) == 1, (_table(got), got.notes)


@pytest.mark.parametrize("app", [
    "api_bp = Blueprint('a', __name__)\ndef expose(rule, **o):\n    return api_bp.route(rule, **o)\n",
    "server = Flask(__name__)\ndef expose(rule):\n    return server.route('/api' + rule)\n",
    "api_bp = Blueprint('a', __name__)\ndef expose(rule, view):\n    d = api_bp.route(rule)\n    d(view)\n",
    "def expose(thing, rule):\n    return thing.route(rule)\n",
], ids=["blueprint", "other_name", "local", "parameter"])
def test_route_not_used_as_a_decorator_is_counted(tmp_path, app):
    got = _routes(tmp_path, _files(_APP + app))
    assert len(_note(got)) == 1, got.notes


@pytest.mark.parametrize("app", [
    "import vendor\nclient = vendor.Client()\ndef f(a):\n    client.route(a)\n",
    "class Maps:\n    def route(self, a):\n        return a\ndef f(a):\n    Maps().route(a)\n",
], ids=["external", "project_class"])
def test_route_on_something_else_is_quiet(tmp_path, app):
    assert not _note(_routes(tmp_path, _files(_APP + app)))


# -- rule 6 and speed -------------------------------------------------------------------------

def test_chained_and_repeated_bindings_are_linear(tmp_path):
    body = "    x0 = view\n" + "".join(f"    x{i} = f(x{i - 1}, x{i - 1})\n" * 3 for i in range(1, 60))
    start = time.time()
    got = _routes(tmp_path, _reg(body + "    app.add_url_rule(rule, view_func=x59)\n"))
    assert time.time() - start < 10 and set(_states(got)) <= {"unknown"} and (got.routes or _note(got))
    assert got.routes or _note(got)


def test_many_registrations_in_one_file(tmp_path):
    calls = "".join(f"reg('/r{i}', plain)\n" for i in range(2000))
    start = time.time()
    got = _routes(tmp_path, _reg("    app.add_url_rule(rule, view_func=view)\n", calls))
    assert len(got.routes) == 2000 and time.time() - start < 60


def test_too_many_forwards_are_counted(tmp_path):
    body = "".join(f"    app.add_url_rule('/a{i}', view_func=view)\n" for i in range(1100))
    got = _routes(tmp_path, _reg(body, "reg('/x', plain)\n"))
    assert _note(got)


# -- shapes beyond the review -----------------------------------------------------------------

_GLOBAL_VIEW = _APP + "@login_required\ndef view():\n    return ''\n"


@pytest.mark.parametrize("app", [
    "def reg(rule, view):\n    def inner():\n        app.add_url_rule(rule, view_func=view)\n    inner()\n" + _CALL,
    "def reg(rule, view):\n    app.add_url_rule(rule, view_func=view)\nalias = reg\nalias('/r', plain)\n",
], ids=["closure", "handed_on"])
def test_a_parameter_is_never_the_module_function_of_that_name(tmp_path, app):
    got = _routes(tmp_path, _files(_GLOBAL_VIEW + app))
    assert "protected" not in _states(got) and _note(got), (_table(got), got.notes)


@pytest.mark.parametrize("method", ["add_o", "add_resource"])
def test_a_subclass_override_of_what_a_registrar_calls(tmp_path, method):
    app = (_RS + "class E(Api):\n    def add_o(self, r, *urls):\n        self.add_resource(r, *urls)\n"
           "    def add_v2(self, r, *urls):\n        self.add_o(r, *urls)\n"
           f"class F(E):\n    def {method}(self, r, *urls):\n        r.method_decorators = []\n"
           f"        super().{method}(r, *urls)\n"
           "api = F(app)\napi.add_v2(Q, '/p')\n")
    got = _routes(tmp_path, _files(app))
    assert "protected" not in [r.meta.get("auth_state") for r in got.routes if r.path == "/p"], _table(got)
    assert got.routes


@pytest.mark.parametrize("bind", ["with ctx() as api:\n        api.register(plain)\n",
                                  "for api in ALL:\n        api.register(plain)\n"], ids=["with", "for"])
def test_a_local_is_not_the_module_object_of_that_name(tmp_path, bind):
    app = _APP + _SITE + "def f():\n    " + bind.replace("api.", "s.").replace("as api", "as s").replace(
        "for api", "for s")
    got = _routes(tmp_path, _files(app))
    assert [r.path for r in got.routes] == ["/ok"], _table(got)


def test_a_function_local_import_of_the_view_is_followed(tmp_path):
    app = (_APP + "def reg(app, rule, view):\n    app.add_url_rule(rule, view_func=view)\n"
           "def init():\n    from views import plain as other\n    reg(app, '/x', other)\n")
    got = _routes(tmp_path, _files(app))
    assert [r.path for r in got.routes] == ["/x"] and not _note(got), (_table(got), got.notes)


@pytest.mark.parametrize("use", ["mangle(rules)", "log(rules)"])
def test_a_url_list_handed_to_another_call_is_undecided(tmp_path, use):
    body = f"def reg(view, rules):\n    {use}\n    for r in rules:\n        app.add_url_rule(r, view_func=view)\n"
    src = _given_app(body + "reg(plain, ['/r/<report_id>'])\n")
    _unknown(_routes(tmp_path, _files(_APP + _PATH_HOOK + src)))


def test_a_grid_of_forwards_is_linear(tmp_path):
    body = ("def reg(rule, view, **kw):\n" + "    app.add_url_rule(rule, view_func=view, **kw)\n" * 900
            + "def outer(rule, view):\n" + "    reg(rule, view)\n" * 900 + "outer('/x', plain)\n" * 200)
    start = time.time()
    got = _routes(tmp_path, _files(_APP + body))
    assert time.time() - start < 60 and _note(got)
