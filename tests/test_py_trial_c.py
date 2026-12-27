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
