"""Trial fixes: what a flask-restful resource returns is serialised, a user from an unparsed file,
role tests everybody passes, and login lookups behind an unread guard."""
import pytest

from pytaint import run

# -- R1: a resource method's plain return value ------------------------------------------

_HEAD = ("from flask import Flask, request, make_response, Response, render_template_string, current_app\n"
         "from markupsafe import Markup\n"
         "from flask_restful import Api, Resource\n"
         "app = Flask(__name__)\n"
         "api = Api(app)\n")
_ADD = "api.add_resource(A, '/a')\n"


def _resource(body, extra="", base="Resource", register=_ADD, deco="", classbody=""):
    body = "".join(f"        {line}\n" for line in body.splitlines())
    return (_HEAD + extra + f"class A({base}):\n" + classbody + deco + "    def post(self):\n" + body + register)


def _xss(tmp_path, files):
    if isinstance(files, str):
        files = {"app.py": files}
    files = {"requirements.txt": "flask\nflask-restful\n", **files}
    return [(f.check_id, f.severity, f.confidence) for f in run(tmp_path, files, "flask")
            if f.check_id in ("PY-XSS-001", "PY-XSS-003")]


def _certain(got):
    return [g for g in got if g[2] is None]


@pytest.mark.parametrize("body", [
    "return request.get_json()['name']",
    "return request.args.get('q'), 201",
    "return 'hello ' + request.args['q']",
    "name = request.args['q']\nreturn f'hello {name}'",
    "return str(request.args['q'])",
    "return request.args['q'], 200, {'Content-Type': 'text/html'}",
    "return svc.lookup(request.args['q'])",
], ids=["json_key", "tuple", "concat", "fstring", "str", "header_overridden", "unread_call"])
def test_plain_resource_return_is_not_html(tmp_path, body):
    assert _xss(tmp_path, _resource(body)) == []


@pytest.mark.parametrize("src", [
    _resource("return request.args['q']", extra="from flask_restx import Resource\n"),
    _resource("return request.args['q']", extra="class Base(Resource):\n    pass\n", base="Base"),
    ("from flask import Flask, request\nfrom flask_restx import Api, Namespace, Resource\napp = Flask(__name__)\n"
     "api = Api(app)\nns = Namespace('n')\n@ns.route('/a')\nclass A(Resource):\n    def get(self):\n"
     "        return request.args['q']\napi.add_namespace(ns)\n"),
    _resource("return request.args['q']",
              extra="@api.representation('application/json')\ndef out(data, code, headers=None):\n    return data\n"),
    _resource("return request.args['q']",
              classbody="    def dispatch_request(self, *a, **k):\n        return super().dispatch_request(*a, **k)\n"),
], ids=["restx", "project_base", "namespace", "json_representation", "super_dispatch"])
def test_plain_resource_return_variants(tmp_path, src):
    assert _xss(tmp_path, src) == []


def test_five_resources_give_no_certain_finding(tmp_path):
    src = _HEAD + "".join(f"class R{i}(Resource):\n    def post(self):\n        return request.get_json()['name']\n"
                          f"api.add_resource(R{i}, '/r{i}')\n" for i in range(5))
    assert _certain(_xss(tmp_path, src)) == []


@pytest.mark.parametrize("src", [
    _resource("return make_response('<p>' + request.args['q'])"),
    _resource("return Response(request.args['q'])"),
    _resource("return Response(request.args['q'], mimetype='text/html')"),
    _resource("return Markup(request.args['q'])"),
    _resource("return current_app.response_class(request.args['q'])"),
    _resource("r = current_app.response_class(request.args['q'])\nreturn r"),
    _resource("return page(request.args['q'])",
              extra="def page(x):\n    return current_app.response_class(x)\n"),
    _resource("make = current_app.response_class\nreturn make(request.args['q'])"),
    _resource("return R(request.args['q'])", extra="from werkzeug.wrappers import Response as R\n"),
    _resource("return self.build(request.args['q'])",
              classbody="    def build(self, x):\n        return current_app.response_class(x)\n"),
    _resource("return Html(request.args['q'])", extra="class Html(Response):\n    pass\n"),
], ids=["make_response", "response", "response_html", "markup", "response_class",
        "bound_response_class", "helper", "class_alias", "import_alias", "method_helper", "subclass"])
def test_resource_building_html_stays_certain(tmp_path, src):
    assert _certain(_xss(tmp_path, src))


def test_resource_template_string_stays_certain(tmp_path):
    src = _resource("return render_template_string(request.args['q'])")
    found = run(tmp_path, {"app.py": src, "requirements.txt": "flask\n"}, "flask")
    assert any(f.check_id == "PY-SSTI-001" and f.confidence is None for f in found)


_OTHER = [
    ("@app.route('/a')\ndef f():\n    return request.args['q']\n"),
    ("from flask.views import MethodView\nclass A(MethodView):\n    def get(self):\n        return request.args['q']\n"
     "app.add_url_rule('/a', view_func=A.as_view('a'))\n"),
    ("class A(Resource):\n    def get(self):\n        return request.args['q']\n"
     "app.add_url_rule('/a', view_func=A.as_view('a'))\n"),
    ("class A(Resource):\n    def get(self):\n        return request.args['q']\n"
     "api.add_resource(A, '/a')\napp.add_url_rule('/b', view_func=A.as_view('b'))\n"),
    ("from somewhere import Base\nclass A(Base):\n    def get(self):\n        return request.args['q']\n" + _ADD),
    ("from somewhere import Mixin\nclass A(Mixin, Resource):\n    def get(self):\n        return request.args['q']\n"
     + _ADD),
]


@pytest.mark.parametrize("tail", _OTHER, ids=["function", "method_view", "url_rule", "both", "unknown_base",
                                              "unknown_mixin"])
def test_other_views_stay_certain(tmp_path, tail):
    assert _certain(_xss(tmp_path, _HEAD + tail))


_PLAIN = "return request.args['q']"
_HTML_OUT = "def out(data, code, headers=None):\n    return make_response(data, code)\n"


@pytest.mark.parametrize("src", [
    _resource(_PLAIN, extra="@api.representation('text/html')\n" + _HTML_OUT),
    _resource(_PLAIN, extra="KIND = pick()\n@api.representation(KIND)\n" + _HTML_OUT),
    _resource(_PLAIN, extra=_HTML_OUT + "api.representations['text/html'] = out\n"),
    _resource(_PLAIN, extra="api = Api(app, default_mediatype='text/html')\n"),
    _resource(_PLAIN, classbody="    representations = {'text/html': out}\n"),
    _resource(_PLAIN, classbody="    def dispatch_request(self, *a, **k):\n"
                                "        return wrap(super().dispatch_request(*a, **k))\n"),
    _resource(_PLAIN, classbody="    def dispatch_request(self, *a, **k):\n        x = super().dispatch_request()\n"
                                "        return wrap(x)\n"),
    _resource(_PLAIN, classbody="    def make_response(self, data):\n        return wrap(data)\n"),
    _resource(_PLAIN, extra="class Base(Resource):\n    def dispatch_request(self):\n        return wrap(1)\n",
              base="Base"),
    _resource(_PLAIN, extra="class MyApi(Api):\n    def make_response(self, data, *a, **k):\n"
                            "        return wrap(data)\n"),
    _resource(_PLAIN, extra="def html(f):\n    def inner(*a):\n        return make_response(f(*a))\n    return inner\n",
              deco="    @html\n"),
    _resource(_PLAIN, extra="def html(f):\n    def inner(*a):\n        v = f(*a)\n        return Response(v)\n"
                            "    return inner\n", classbody="    method_decorators = [html]\n"),
    _resource(_PLAIN, extra="def html(f):\n    def inner(*a):\n        return make_response(f(*a))\n    return inner\n"
                            "api = Api(app, decorators=[html])\n"),
], ids=["html_representation", "computed_type", "table_entry", "default_mediatype", "class_representations",
        "dispatch_wraps", "dispatch_rebuilds", "make_response", "base_dispatch", "api_subclass",
        "method_decorator", "method_decorators", "api_decorators"])
def test_another_representation_is_review(tmp_path, src):
    got = _xss(tmp_path, src)
    assert got and not _certain(got), got


def test_representation_in_an_unread_file_is_review(tmp_path):
    files = {"app.py": _resource(_PLAIN),
             "reps.py": "from app import api\n@api.representation('text/html')\ndef out(:\n"}
    got = _xss(tmp_path, files)
    assert got and not _certain(got), got


# -- R2: the user from a file that did not parse -------------------------------------------

_BROKEN = {"requirements.txt": "fastapi\n", "app/__init__.py": "",
           "app/db.py": "def get_db():\n    yield make()\n",
           "app/models.py": "class Item:\n    pass\nclass User:\n    pass\n",
           "app/deps.py": "def broken(:\n"}

_FAST = ("from fastapi import Depends, FastAPI, HTTPException\n"
         "from fastapi.security import OAuth2PasswordBearer\n"
         "from app.db import get_db\n"
         "from app.deps import CurrentUser, get_user\n"
         "from app import deps\n"
         "from app.models import Item, User\n"
         "app = FastAPI()\n"
         "oauth = OAuth2PasswordBearer('t')\n")


def _fast(body, params="current_user: CurrentUser", model="Item", helper=""):
    body = "".join(f"    {line}\n" for line in body.splitlines())
    main = (_FAST + helper + "@app.get('/items/{id}')\n"
            f"def h(id: int, {params}, session=Depends(get_db)):\n"
            f"    item = session.get({model}, id)\n" + body)
    return {**_BROKEN, "app/main.py": main}


def _authz(tmp_path, files, framework="fastapi"):
    return [(f.severity, f.confidence) for f in run(tmp_path, files, framework) if f.check_id == "PY-AUTHZ-001"]


def _one(got, confidence):
    assert len(got) == 1 and got[0][1] == confidence, got


_DENY = "    raise HTTPException(403)\n"


@pytest.mark.parametrize("files", [
    _fast("if not current_user.is_superuser and (item.owner_id != current_user.id):\n" + _DENY + "return item"),
    _fast("if item == current_user:\n    return item\nif not current_user.is_superuser:\n" + _DENY + "return item",
          model="User"),
    _fast("if item.owner_id != current_user.id:\n" + _DENY + "return item"),
    _fast("if not current_user.is_superuser:\n" + _DENY + "return item"),
    _fast("uid = current_user.id\nif item.owner_id != uid:\n" + _DENY + "return item"),
    _fast("u = get_user()\nif item.owner_id != u.id:\n" + _DENY + "return item", params="token: str = Depends(oauth)"),
    _fast("if item.owner_id != deps.get_user().id:\n" + _DENY + "return item", params="token: str = Depends(oauth)"),
    _fast("check(item, current_user)\nreturn item",
          helper="def check(obj, who):\n    if obj.owner_id != who.id:\n    " + _DENY),
    _fast("assert item.owner_id == current_user.id\nreturn item"),
], ids=["superuser_or_owner", "self_or_superuser", "owner", "role_only", "bound_id", "helper_call", "inline_call",
        "passed_to_helper", "assert"])
def test_user_from_an_unread_file_is_review(tmp_path, files):
    _one(_authz(tmp_path, files), "REVIEW")


@pytest.mark.parametrize("files", [
    _fast("return item"),
    _fast("log(current_user)\nreturn item"),
    _fast("if current_user:\n    log()\nreturn item"),
    _fast("if not current_user.role:\n" + _DENY + "return item"),
    _fast("if item.owner_id != id:\n" + _DENY + "return item"),
    _fast("if item.title != item_in.title:\n" + _DENY + "return item", params="item_in: CurrentUser"),
    _fast("if item.owner_id != user_in.owner_id:\n" + _DENY + "return item", params="user_in: CurrentUser"),
    _fast("u = deps.load_config()\nif item.owner_id != u.id:\n" + _DENY + "return item", params="token: str = Depends(oauth)"),
    _fast("if item.expires < deps.current_time or item.kind != deps.current_kind:\n" + _DENY + "return item",
          params="token: str = Depends(oauth)"),
], ids=["no_test", "passed_only", "truthiness", "any_role", "client_id", "body_model", "user_body_model",
        "not_a_user_helper", "current_something_else"])
def test_unread_user_without_a_comparison_stays_certain(tmp_path, files):
    _one(_authz(tmp_path, files), None)


def test_flask_user_from_an_unread_helper_is_review(tmp_path):
    files = {**_BROKEN, "requirements.txt": "flask\n",
             "app/main.py": "from flask import Flask, abort\nfrom flask_login import login_required\n"
                            "from app.deps import get_user\nfrom app.models import Item\napp = Flask(__name__)\n"
                            "@app.route('/items/<int:id>')\n@login_required\ndef h(id):\n"
                            "    item = Item.query.get_or_404(id)\n    user = get_user()\n"
                            "    if item.owner_id != user.id:\n        abort(403)\n    return item.name\n"}
    _one(_authz(tmp_path, files, "flask"), "REVIEW")


def test_django_user_from_an_unread_helper_is_review(tmp_path):
    files = {"requirements.txt": "django\n", "app/__init__.py": "", "app/deps.py": "def broken(:\n",
             "app/models.py": "from django.db import models\nclass Item(models.Model):\n    pass\n",
             "app/views.py": "from django.contrib.auth.decorators import login_required\n"
                             "from django.core.exceptions import PermissionDenied\n"
                             "from django.http import JsonResponse\nfrom django.shortcuts import get_object_or_404\n"
                             "from app.deps import get_user\nfrom app.models import Item\n"
                             "@login_required\ndef show(request, pk):\n    item = get_object_or_404(Item, pk=pk)\n"
                             "    user = get_user()\n    if item.owner_id != user.id:\n"
                             "        raise PermissionDenied\n    return JsonResponse({'n': item.name})\n",
             "app/urls.py": "from django.urls import path\nfrom app import views\n"
                            "urlpatterns = [path('items/<int:pk>/', views.show)]\n",
             "settings.py": "ROOT_URLCONF = 'app.urls'\n"}
    _one(_authz(tmp_path, files, "django"), "REVIEW")


@pytest.mark.parametrize("body", [
    "item = session.query(Item).filter(Item.id == id, Item.owner_id == current_user.id).first()",
    "item = session.query(Item).filter_by(id=id, owner_id=current_user.id).first()",
], ids=["filter", "filter_by"])
def test_unread_user_in_a_query_condition_is_review(tmp_path, body):
    files = _fast("return item")
    files["app/main.py"] = files["app/main.py"].replace("item = session.get(Item, id)", body)
    _one(_authz(tmp_path, files), "REVIEW")


# -- R3: role tests everybody passes -----------------------------------------------------

_USERS = ("import jwt\n"
          "from fastapi import Depends, FastAPI, HTTPException\n"
          "from fastapi.security import OAuth2PasswordBearer\n"
          "from app.db import get_db\n"
          "from app.models import Item, User\n"
          "app = FastAPI()\n"
          "oauth = OAuth2PasswordBearer('t')\n"
          "def current(token: str = Depends(oauth), s=Depends(get_db)) -> User:\n"
          "    payload = jwt.decode(token, 'k', algorithms=['HS256'])\n"
          "    user = s.get(User, payload.get('sub'))\n"
          "    if user is None:\n"
          "        raise HTTPException(401)\n"
          "    return user\n")


def _roles(test):
    main = (_USERS + "@app.get('/items/{id}')\n"
            "def h(id: int, session=Depends(get_db), cu=Depends(current)):\n"
            "    item = session.get(Item, id)\n"
            f"    if {test}:\n        raise HTTPException(403)\n    return item\n")
    main = main.replace("import Item, User", "import Item, Role, User")
    return {"requirements.txt": "fastapi\n", "app/__init__.py": "", "app/db.py": _BROKEN["app/db.py"],
            "app/models.py": _BROKEN["app/models.py"] + "class Role:\n    ADMIN = 'admin'\n    USER = 'user'\n",
            "app/main.py": main}


@pytest.mark.parametrize("test", [
    "cu.role is None", "not cu.role", "not cu.groups", "cu.role != 'user'", "cu.role not in ('user', 'admin')",
    "'read' not in cu.scopes", "cu.role != cu.default_role", "cu.role == 'guest'", "not cu.scopes",
    "cu.role == Role.USER", "cu.is_not_admin", "not cu.has_role('user')",
], ids=["role_none", "no_role", "no_groups", "role_user", "role_in_all", "scope_in", "role_self", "is_guest",
        "no_scopes", "enum_user", "not_admin_flag", "has_user_role"])
def test_role_test_everybody_passes_stays_certain(tmp_path, test):
    _one(_authz(tmp_path, _roles(test)), None)


@pytest.mark.parametrize("test", [
    "not cu.is_admin", "not cu.is_superuser", "not cu.is_staff", "cu.role != 'admin'",
    "cu.role not in ('admin', 'superuser')", "'admin' not in cu.scopes", "cu.role != Role.ADMIN",
    "cu.is_admin is False", "cu.is_admin == False", "not cu.has_role('admin')", "not (cu.is_admin or cu.is_staff)",
], ids=["admin", "superuser", "staff", "role_admin", "role_in", "scope_admin", "enum_admin", "is_false",
        "eq_false", "has_role", "either"])
def test_privileged_role_test_is_review(tmp_path, test):
    _one(_authz(tmp_path, _roles(test)), "REVIEW")


# -- R4: a login lookup behind an unread guard -------------------------------------------

_LOOKUP = ("from fastapi import Depends, FastAPI\n"
           "from app.db import get_db\n"
           "from app.deps import get_current_user\n"
           "from app.models import User\n"
           "app = FastAPI()\n"
           "@app.post('/users/{user_id}/x')\n"
           "def h(user_id: int, email: str, password: str = '', u=Depends(get_current_user), session=Depends(get_db)):\n"
           "    user = session.query(User).filter(User.email == email).first()\n")


@pytest.mark.parametrize("rest", [
    "    return user\n",
    "    if not verify_password(password, user.password):\n        return None\n    return user\n",
], ids=["returned", "password_checked"])
def test_login_lookup_behind_an_unread_guard_is_review(tmp_path, rest):
    _one(_authz(tmp_path, {**_BROKEN, "app/main.py": _LOOKUP + rest}), "REVIEW")


def test_login_lookup_on_an_open_route_is_left_to_auth(tmp_path):
    main = _LOOKUP.replace("u=Depends(get_current_user), ", "") + "    return user\n"
    assert _authz(tmp_path, {**_BROKEN, "app/main.py": main}) == []


# -- R1 again: a decorator that is not read, or a library object, may build the response itself ---------

_PASS = ("def keep(f):\n    @functools.wraps(f)\n    def inner(*a, **k):\n        return f(*a, **k)\n    return inner\n")

_UNREAD_DECO = {
    "class_based": ("class html:\n    def __init__(self, f):\n        self.f = f\n"
                    "    def __call__(self, *a):\n        return make_response(self.f(*a))\n", "    @html\n", ""),
    "third_party": ("from somelib import as_html\n", "    @as_html\n", ""),
    "third_party_call": ("import somelib\n", "    @somelib.render('page')\n", ""),
    "bound_name": ("from somelib import factory\nas_html = factory()\n", "    @as_html\n", ""),
    "method_decorators": ("from somelib import as_html\n", "", "    method_decorators = [as_html]\n"),
    "method_decorators_by_verb": ("from somelib import as_html\n", "", "    method_decorators = {'post': [as_html]}\n"),
    "method_decorators_name": ("from somelib import COMMON\n", "", "    method_decorators = COMMON\n"),
    "decorators": ("from somelib import as_html\n", "", "    decorators = [as_html]\n"),
    "api_decorators": ("from somelib import as_html\napi = Api(app, decorators=[as_html])\n", "", ""),
    "set_later": ("from somelib import as_html\nResource.method_decorators = [as_html]\n", "", ""),
    "replaces_the_view": ("def html(f):\n    def inner(*a):\n        return page()\n    return inner\n",
                          "    @html\n", ""),
    "rebinds_the_view": ("import somelib\ndef html(f):\n    f = somelib.wrap(f)\n    return f\n", "    @html\n", ""),
    "rebinds_the_wrapper": ("import somelib\ndef html(f):\n    def inner(*a):\n        return f(*a)\n"
                            "    inner = somelib.wrap(inner)\n    return inner\n", "    @html\n", ""),
    "returns_third_party": ("import somelib\ndef html(f):\n    return somelib.render(f)\n", "    @html\n", ""),
}


@pytest.mark.parametrize("case", _UNREAD_DECO.values(), ids=_UNREAD_DECO)
def test_a_decorator_that_is_not_read_is_review(tmp_path, case):
    extra, deco, classbody = case
    got = _xss(tmp_path, _resource(_PLAIN, extra=extra, deco=deco, classbody=classbody))
    assert got and not _certain(got), got


_PASSING = {
    "project_wraps": (_PASS, "    @keep\n", ""),
    "project_factory": ("def role(name):\n    def deco(f):\n        def inner(*a):\n            if not name:\n"
                        "                abort(403)\n            return f(*a)\n        return inner\n    return deco\n",
                        "    @role('admin')\n", ""),
    "wraps_call_form": ("def keep(f):\n    def inner(*a):\n        return f(*a)\n"
                        "    return functools.wraps(f)(inner)\n", "    @keep\n", ""),
    "ensure_sync": ("def keep(f):\n    def inner(*a):\n        return current_app.ensure_sync(f)(*a)\n"
                    "    return inner\n", "    @keep\n", ""),
    "registers_only": ("SEEN = []\ndef note(f):\n    SEEN.append(f)\n    return f\n", "    @note\n", ""),
    "login_required": ("from flask_login import login_required\n", "    @login_required\n", ""),
    "jwt_required": ("from flask_jwt_extended import jwt_required\n", "    @jwt_required()\n", ""),
    "marshal_with": ("from flask_restful import marshal_with\n", "    @marshal_with({})\n", ""),
    "namespace_docs": ("from flask_restx import Namespace\nns = Namespace('n')\n",
                       "    @ns.doc('x')\n    @ns.expect(None)\n", ""),
    "method_decorators": ("from flask_login import login_required\n" + _PASS, "",
                          "    method_decorators = [keep, login_required]\n"),
    "listed_elsewhere": ("from flask_login import login_required\nCOMMON = [login_required]\n", "",
                         "    method_decorators = COMMON\n"),
    "static": ("", "    @staticmethod\n", ""),
}


@pytest.mark.parametrize("case", _PASSING.values(), ids=_PASSING)
def test_a_decorator_that_passes_the_value_on_stays_clean(tmp_path, case):
    extra, deco, classbody = case
    extra = "import functools\nfrom flask import abort\n" + extra
    assert _xss(tmp_path, _resource(_PLAIN, extra=extra, deco=deco, classbody=classbody)) == []


@pytest.mark.parametrize("src", [
    _resource("return build(request.args['q'])", extra="from somelib import build\n"),
    _resource("return somelib.output_html(request.args['q'])", extra="import somelib\n"),
    _resource("r = build(request.args['q'])\nreturn r", extra="from somelib import build\n"),
    _resource("return made.render(request.args['q'])", extra="from somelib import Builder\nmade = Builder()\n"),
    _resource("b = Builder()\nreturn b.render(request.args['q'])", extra="from somelib import Builder\n"),
    _resource("return Builder().render(request.args['q'])", extra="from somelib import Builder\n"),
    _resource("return page(request.args['q'])", extra="from somelib import build\ndef page(x):\n    return build(x)\n"),
    _resource("return make(request.args['q'])", extra="import somelib\nmake = somelib.build\n"),
    _resource("make = somelib.build\nreturn make(request.args['q'])", extra="import somelib\n"),
    _resource("r, code = build(request.args['q'])\nreturn r", extra="from somelib import build\n"),
], ids=["imported", "module", "bound", "module_object", "local_object", "chained", "through_helper",
        "module_alias", "local_alias", "unpacked"])
def test_a_library_object_is_review(tmp_path, src):
    got = _xss(tmp_path, src)
    assert got and not _certain(got), got


@pytest.mark.parametrize("src", [
    _resource("return json.dumps(request.args['q'])", extra="import json\n"),
    _resource("return request.args.get('q')"),
    _resource("data = request.get_json()\nreturn data.get('q')"),
    _resource("return '<b>{}</b>'.format(request.args['q']).strip()"),
    _resource("return str(build(request.args['q']))", extra="from somelib import build\n"),
    _resource("return marshal(request.args['q'], {})", extra="from flask_restful import marshal\n"),
], ids=["stdlib", "request_get", "json_get", "str_methods", "str_of", "marshal"])
def test_plain_data_from_a_call_stays_clean(tmp_path, src):
    assert _xss(tmp_path, src) == []
