"""Routes registered through a project wrapper around add_resource / add_url_rule."""
import pytest

from checks.py.project import clear_project_cache
from languages.python.flask_analyzer import FlaskAnalyzer
from pyfix import make_tree
from pytaint import run, run_results

_HEAD = ("from flask import Flask, request\n"
         "from flask_restful import Api, Resource\n"
         "from flask_login import login_required, current_user\n"
         "app = Flask(__name__)\n")
_VIEWS = ("from flask import jsonify, request\n"
          "from flask_restful import Resource\n"
          "from flask_login import login_required\n"
          "from models import Report\n"
          "class ReportResource(Resource):\n"
          "    method_decorators = [login_required]\n"
          "    def get(self, report_id):\n"
          "        report = Report.query.get_or_404(report_id)\n"
          "        return jsonify(report.to_dict())\n"
          "class OpenResource(Resource):\n"
          "    def post(self):\n"
          "        return jsonify(request.get_json())\n"
          "def plain(report_id):\n"
          "    return jsonify(Report.query.get_or_404(report_id).to_dict())\n")
_API_EXT = ("from flask_restful import Api\n"
            "def org_scoped_rule(url):\n    return '/<org>' + url\n"
            "class ApiExt(Api):\n"
            "    def add_org_resource(self, resource, *urls, **kwargs):\n"
            "        urls = [org_scoped_rule(url) for url in urls]\n"
            "        return self.add_resource(resource, *urls, **kwargs)\n")
_WRAP_CALLS = ('api.add_org_resource(ReportResource, "/api/reports/<report_id>", endpoint="report")\n'
               'api.add_org_resource(OpenResource, "/api/open", endpoint="open")\n')
_DIRECT_CALLS = ('api.add_resource(ReportResource, "/api/reports/<report_id>", endpoint="report")\n'
                 'api.add_resource(OpenResource, "/api/open", endpoint="open")\n')


def _files(app, **extra):
    return {"requirements.txt": "flask\nflask-restful\nflask-login\n",
            "models.py": "class Report:\n    pass\n", "views.py": _VIEWS, "app.py": app,
            **{k.replace("__", "/") + ".py": v for k, v in extra.items()}}


def _ext_app(calls=_WRAP_CALLS):
    return _HEAD + _API_EXT.replace("from flask_restful import Api\n", "") + (
        "from views import ReportResource, OpenResource\napi = ApiExt(app)\n" + calls)


def _routes(tmp_path, files):
    clear_project_cache()
    make_tree(tmp_path, files)
    a = FlaskAnalyzer(tmp_path)
    a.peer_frameworks = ["flask"]
    result = a.analyze()
    return result


def _table(result):
    return sorted((r.path, tuple(r.methods), r.handler_name, r.meta.get("auth_state", r.meta.get("auth")))
                  for r in result.routes)


def _ids(result):
    return sorted((f.check_id, f.severity, str(f.confidence), getattr(f.route, "path", ""))
                  for f in result.findings if f.check_id in ("PY-AUTHZ-001", "AUTH-001", "IDOR-001"))


def _note(result):
    return [n for n in result.notes if "not checked" in n and "registration" in n]


def _same_as_direct(tmp_path, wrapped, direct):
    a = _routes(tmp_path / "w", wrapped)
    b = _routes(tmp_path / "d", direct)
    assert [r[:3] for r in _table(a)] == [r[:3] for r in _table(b)]
    assert {r[3] for r in _table(a)} == {"unknown"}  # login is for review; every other rule is as direct
    assert [i for i in _ids(a) if i[0] != "AUTH-001"] == [i for i in _ids(b) if i[0] != "AUTH-001"] and _ids(a)
    assert sorted((i[2], i[3]) for i in _ids(a) if i[0] == "AUTH-001") == sorted(("REVIEW", r.path) for r in a.routes)
    assert not _note(a), _note(a)
    return a


def _direct():
    return _files(_HEAD + "from views import ReportResource, OpenResource\napi = Api(app)\n" + _DIRECT_CALLS)


def test_method_registrar_matches_direct_registration(tmp_path):
    a = _same_as_direct(tmp_path, _files(_ext_app()), _direct())
    assert any(f.check_id == "PY-AUTHZ-001" for f in a.findings)
    assert any(f.check_id == "AUTH-001" for f in a.findings)


def test_registrar_in_another_module(tmp_path):
    app = _HEAD + "from ext import ApiExt\nfrom views import ReportResource, OpenResource\napi = ApiExt(app)\n" + _WRAP_CALLS
    _same_as_direct(tmp_path, _files(app, ext=_API_EXT), _direct())


def test_api_object_defined_elsewhere_and_receiver_unknown(tmp_path):
    routes = ("from views import ReportResource, OpenResource\n"
              "def init(api):\n" + "".join("    " + line + "\n" for line in _WRAP_CALLS.splitlines()) )
    app = _HEAD + "from ext import ApiExt\nfrom routes import init\ninit(ApiExt(app))\n"
    got = _routes(tmp_path / "w", _files(app, ext=_API_EXT, routes=routes))
    direct = _routes(tmp_path / "d", _direct())
    # matched by the method name alone: the same routes, for review
    assert [r[:3] for r in _table(got)] == [r[:3] for r in _table(direct)] and not _note(got)
    assert {r[3] for r in _table(got)} == {"unknown"}


def test_subclass_and_two_levels(tmp_path):
    sub = ("from ext import ApiExt\n"
           "class Deeper(ApiExt):\n"
           "    def add_v2(self, resource, *urls, **kwargs):\n"
           "        return self.add_org_resource(resource, *urls, **kwargs)\n")
    calls = _WRAP_CALLS.replace("add_org_resource", "add_v2")
    app = _HEAD + "from sub import Deeper\nfrom views import ReportResource, OpenResource\napi = Deeper(app)\n" + calls
    _same_as_direct(tmp_path, _files(app, ext=_API_EXT, sub=sub), _direct())


def test_subclass_instance_of_registrar_class(tmp_path):
    app = (_HEAD + "from ext import ApiExt\nfrom views import ReportResource, OpenResource\n"
           "class Mine(ApiExt):\n    pass\napi = Mine(app)\n" + _WRAP_CALLS)
    _same_as_direct(tmp_path, _files(app, ext=_API_EXT), _direct())


_FUNC_DIRECT = (_HEAD + "from views import plain\n"
                "app.add_url_rule('/r/<report_id>', view_func=plain)\n")
_REGISTER = "def register(app, rule, view):\n    app.add_url_rule(rule, view_func=view)\n"


@pytest.mark.parametrize("call", ["register(app, '/r/<report_id>', plain)\n",
                                  "register(view=plain, rule='/r/<report_id>', app=app)\n"],
                         ids=["positional", "keyword"])
def test_function_registrar(tmp_path, call):
    app = _HEAD + "from helpers import register\nfrom views import plain\n" + call
    _same_as_direct(tmp_path, _files(app, helpers=_REGISTER), _files(_FUNC_DIRECT))


def test_function_registrar_through_module_and_nested(tmp_path):
    outer = "from helpers import register\ndef mount(app, view, rule):\n    register(app, rule, view)\n"
    app = _HEAD + "import outer\nfrom views import plain\nouter.mount(app, plain, '/r/<report_id>')\n"
    _same_as_direct(tmp_path, _files(app, helpers=_REGISTER, outer=outer), _files(_FUNC_DIRECT))


def test_nested_function_registrar(tmp_path):
    app = (_HEAD + "from views import plain\ndef setup():\n"
           "    def register(rule, view):\n        app.add_url_rule(rule, view_func=view)\n"
           "    register('/r/<report_id>', plain)\n")
    _same_as_direct(tmp_path, _files(app), _files(_FUNC_DIRECT))


def test_blueprint_receiver_keeps_prefix(tmp_path):
    app = (_HEAD + "from flask import Blueprint\nfrom helpers import register\nfrom views import plain\n"
           "bp = Blueprint('b', __name__, url_prefix='/api')\n"
           "register(bp, '/r/<report_id>', plain)\napp.register_blueprint(bp)\n")
    got = _routes(tmp_path, _files(app, helpers=_REGISTER))
    assert [r.path for r in got.routes] == ["/api/r/<report_id>"]


def _wrapped_view(body):
    helpers = ("from flask_login import login_required\nimport other\n"
               "def register(app, rule, view, public=False):\n" + body)
    app = _HEAD + "from helpers import register\nfrom views import plain\nregister(app, '/r/<report_id>', plain)\n"
    return _files(app, helpers=helpers)


def _auth(result):
    return [(f.confidence, f.severity) for f in result.findings if f.check_id == "AUTH-001"]


def test_wrapper_that_always_decorates_is_review(tmp_path):
    """A decorator inside a wrapper is never proof of protection."""
    got = _routes(tmp_path, _wrapped_view("    app.add_url_rule(rule, view_func=login_required(view))\n"))
    assert len(got.routes) == 1 and [c for c, _ in _auth(got)] == ["REVIEW"], _auth(got)


@pytest.mark.parametrize("body", [
    "    if not public:\n        view = login_required(view)\n    app.add_url_rule(rule, view_func=view)\n",
    "    if public:\n        app.add_url_rule(rule, view_func=view)\n        return\n"
    "    app.add_url_rule(rule, view_func=login_required(view))\n",
    "    app.add_url_rule(rule, view_func=other.check(view))\n",
    "    view.decorators = [login_required]\n    app.add_url_rule(rule, view_func=view)\n",
    "    try:\n        view = login_required(view)\n    except Exception:\n        pass\n"
    "    app.add_url_rule(rule, view_func=view)\n",
    "    app.add_url_rule(rule, view_func=view if public else login_required(view))\n",
    "    f = login_required(view) if not public else view\n    app.add_url_rule(rule, view_func=f)\n",
], ids=["conditional", "branches", "unknown", "attribute", "try", "inline-if", "local-if"])
def test_wrapper_that_might_protect_is_review(tmp_path, body):
    got = _routes(tmp_path, _wrapped_view(body))
    assert [c for c, _ in _auth(got)] == ["REVIEW"], (_auth(got), _table(got))


@pytest.mark.parametrize("body,confidence", [("", "REVIEW"), ("    log(view)\n", "REVIEW")], ids=["plain", "handed-on"])
def test_a_wrapper_plain_or_not_is_review(tmp_path, body, confidence):
    got = _routes(tmp_path, _wrapped_view(body + "    app.add_url_rule(rule, view_func=view)\n"))
    assert [c for c, _ in _auth(got)] == [confidence], _auth(got)


def test_rewritten_url_is_not_cleared_by_a_path_exemption(tmp_path):
    hook = ("@app.before_request\ndef guard():\n"
            "    if request.path.startswith('/api/open'):\n        return\n"
            "    if not current_user.is_authenticated:\n        abort(401)\n")
    wrapped = _files(_ext_app().replace("api = ApiExt(app)\n", "from flask import abort\n" + hook + "api = ApiExt(app)\n"))
    got = _routes(tmp_path, wrapped)
    states = {f.confidence for f in got.findings if f.check_id == "AUTH-001"}
    assert states == {"REVIEW"}, [(f.confidence, f.description) for f in got.findings if f.check_id == "AUTH-001"]
    assert len([f for f in got.findings if f.check_id == "AUTH-001"]) >= 1


@pytest.mark.parametrize("calls", [
    "for res, url in [(ReportResource, '/a'), (OpenResource, '/b')]:\n    api.add_org_resource(res, url)\n",
    "import views\napi.add_org_resource(getattr(views, 'x'), '/a')\n",
    "add = api.add_org_resource\nadd(ReportResource, '/a')\n",
    "args = [ReportResource, '/a']\napi.add_org_resource(*args)\n",
], ids=["loop", "computed", "alias", "starred"])
def test_unreadable_registration_is_counted(tmp_path, calls):
    got = _routes(tmp_path, _files(_ext_app(_WRAP_CALLS + calls)))
    note = _note(got)
    assert len(note) == 1 and note[0].count("app.py:") == 1 and "1 " in note[0], (got.notes, _table(got))
    assert len(got.routes) >= 2


def test_note_counts_all_and_shows_five(tmp_path):
    calls = "".join(f"api.add_org_resource(make_{i}(), '/x{i}')\n" for i in range(7))
    note = _note(_routes(tmp_path, _files(_ext_app(_WRAP_CALLS + calls))))
    assert len(note) == 1 and "7 " in note[0] and note[0].count("app.py:") == 5, note


@pytest.mark.parametrize("line", ["app.route('/x')(make_view())\n", "def f(view):\n    app.route('/x')(view)\n"])
def test_route_used_as_a_function_is_counted(tmp_path, line):
    got = _routes(tmp_path, _files(_HEAD + line))
    assert len(_note(got)) == 1, got.notes


def test_fastapi_wrapper_is_counted(tmp_path):
    app = ("from fastapi import FastAPI\napp = FastAPI()\n"
           "def add(path, fn):\n    app.add_api_route(path, fn)\n"
           "def h():\n    return 1\nadd('/a', h)\napp.add_api_route('/b', make())\napp.add_api_route('/c', h)\n")
    results = run_results(tmp_path, {"requirements.txt": "fastapi\n", "main.py": app}, ["fastapi"])
    notes = [n for r in results for n in r.notes if "registration" in n]
    assert len(notes) == 1 and "2 " in notes[0], notes


def test_unrelated_same_name_gives_no_route_and_no_note(tmp_path):
    other = ("class Registry:\n    def add_org_resource(self, resource, *urls):\n        self.items.append(resource)\n"
             "class Plain:\n    pass\n")
    calls = ("from other import Registry, Plain\nfrom views import plain\n"
             "Registry().add_org_resource(plain, '/nope')\n"
             "r = Registry()\nr.add_org_resource(plain, '/nope2')\n"
             "p = Plain()\np.add_org_resource(plain, '/nope3')\n")
    got = _routes(tmp_path, _files(_ext_app(_WRAP_CALLS + calls), other=other))
    assert not any("nope" in r.path for r in got.routes), _table(got)
    assert not _note(got), _note(got)


def test_disagreeing_method_registrars_with_unknown_receiver_are_counted(tmp_path):
    other = ("class Two:\n    def add_org_resource(self, url, resource):\n        self.app.add_url_rule(url, view_func=resource)\n")
    calls = ("from other import Two\nTwo().add_org_resource('/z', ReportResource)\n"
             "def f(thing):\n    thing.add_org_resource(ReportResource, '/q')\n")
    got = _routes(tmp_path, _files(_ext_app(_WRAP_CALLS + calls), other=other))
    assert len(_note(got)) == 1, (got.notes, _table(got))


def test_direct_only_project_is_unchanged_and_quiet(tmp_path):
    got = _routes(tmp_path, _direct())
    assert sorted(r.path for r in got.routes) == ["/api/open", "/api/reports/<report_id>"]
    assert not _note(got)


def test_found_twice_is_listed_once(tmp_path):
    app = _HEAD + "from helpers import register\nfrom views import plain\n" \
        "app.add_url_rule('/r/<report_id>', view_func=plain)\nregister(app, '/r/<report_id>', plain)\n"
    got = _routes(tmp_path, _files(app, helpers=_REGISTER))
    assert [r.path for r in got.routes] == ["/r/<report_id>"], _table(got)


def test_one_route_for_each_url_a_loop_hands_on(tmp_path):
    helpers = "def reg(view, *urls):\n    for u in urls:\n        app.add_url_rule(u, view_func=view)\n"
    app = _HEAD + "from helpers import reg\nfrom views import plain\nreg(plain, '/a', '/b')\n"
    got = _routes(tmp_path, _files(app, helpers=helpers))
    assert sorted(r.path for r in got.routes) == ["/a", "/b"] and not _note(got), _table(got)


@pytest.mark.parametrize("use", ["@expose\ndef other():\n    return ''\n", "getattr(helpers, 'expose')(plain)\n",
                                 "list(map(expose, [plain]))\n"], ids=["decorator", "getattr", "map"])
def test_a_registrar_handed_on_is_counted(tmp_path, use):
    helpers = "def expose(view):\n    app.add_url_rule('/x', view_func=view)\n    return view\n"
    app = _HEAD + "import helpers\nfrom helpers import expose\nfrom views import plain\nexpose(plain)\n" + use
    assert len(_note(_routes(tmp_path, _files(app, helpers=helpers)))) == 1


def test_object_held_by_the_instance_only_gives_the_prefix(tmp_path):
    app = (_HEAD + "from views import plain\nclass Router:\n    def __init__(self, bp):\n        self.bp = bp\n"
           "    def add(self, rule, view):\n        self.bp.add_url_rule(rule, view_func=view)\n"
           "Router(app).add('/a', plain)\n")
    got = _routes(tmp_path, _files(app))  # no check anywhere in the project: still for review, the address marked
    assert [c for c, _ in _auth(got)] == ["REVIEW"] and got.routes[0].meta.get("path_unknown"), (_auth(got), _table(got))


def test_cycle_does_not_hang(tmp_path):
    helpers = ("def a(view, url):\n    b(view, url)\n    app.add_url_rule(url, view_func=view)\n"
               "def b(view, url):\n    a(view, url)\n")
    app = _HEAD + "from helpers import a, b\nfrom views import plain\nb(plain, '/x')\n"
    _routes(tmp_path, _files(app, helpers=helpers))


@pytest.mark.parametrize("body,csrf", [
    ("    app.add_url_rule(rule, view_func=view, methods=['POST'])\n", True),
    ("    app.add_url_rule(rule, view_func=csrf.exempt(view), methods=['POST'])\n", True),
], ids=["plain", "exempt"])
def test_csrf_rule_sees_a_wrapped_post_view(tmp_path, body, csrf):
    app = ("from flask import Flask, request\nfrom flask_login import LoginManager, login_required\n"
           "from flask_wtf import CSRFProtect\nfrom helpers import register\nfrom views2 import save\n"
           "app = Flask(__name__)\nlm = LoginManager(app)\ncsrf = CSRFProtect(app)\nregister(app, '/save', save)\n")
    helpers = "from app import csrf\ndef register(app, rule, view):\n" + body
    views = ("from flask import request\nfrom flask_login import login_required\nfrom models import db\n"
             "@login_required\ndef save():\n    db.session.add(request.form['a'])\n    db.session.commit()\n    return ''\n")
    direct = app.replace("register(app, '/save', save)\n",
                         body.strip().replace("rule", "'/save'").replace("(view)", "(save)")
                         .replace("view_func=view", "view_func=save") + "\n")
    files = {"requirements.txt": "flask\nflask-login\nflask-wtf\n", "models.py": "db = make()\n",
             "views2.py": views}
    got = _routes(tmp_path / "w", {**files, "app.py": app, "helpers.py": helpers})
    want = _routes(tmp_path / "d", {**files, "app.py": direct})
    ids = lambda r: sorted((f.check_id, str(f.confidence), f.title) for f in r.findings if "CSRF" in f.title.upper())
    assert [r.methods for r in got.routes] == [["POST"]]
    if "exempt" in body:
        assert any("exempt" in f.title for f in got.findings), ids(got)
    else:
        assert ids(got) == ids(want)
