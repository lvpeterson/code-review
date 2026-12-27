from pyfix import make_tree
from checks.py.project import clear_project_cache, get_project
from languages.python.flask_analyzer import FlaskAnalyzer


def _routes(tmp_path, files):
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "flask\n", **files})
    return {(r.path, tuple(r.methods)): r for r in FlaskAnalyzer(tmp_path).find_routes()}


def test_add_url_rule_and_methodview(tmp_path):
    rs = _routes(tmp_path, {"app.py":
        "from flask import Flask, jsonify\nfrom flask.views import MethodView\napp = Flask(__name__)\n"
        "def ping():\n    return jsonify(ok=True)\n"
        "app.add_url_rule('/ping', 'ping', ping, methods=['GET'])\n"
        "class ItemAPI(MethodView):\n    def get(self, id):\n        return {}\n    def delete(self, id):\n        return {}\n"
        "app.add_url_rule('/items/<int:id>', view_func=ItemAPI.as_view('item'))\n"})
    assert ("/ping", ("GET",)) in rs and rs[("/ping", ("GET",))].meta["api_surface"] is True
    assert ("/items/<int:id>", ("DELETE", "GET")) in rs


def test_restful_add_resource_and_restx_route(tmp_path):
    rs = _routes(tmp_path, {"api.py":
        "from flask import Flask\nfrom flask_restful import Api, Resource\nfrom flask_restx import Namespace\n"
        "app = Flask(__name__)\napi = Api(app, prefix='/api')\nns = Namespace('users', path='/users')\n"
        "class Todo(Resource):\n    def get(self, tid): pass\n    def put(self, tid): pass\n"
        "api.add_resource(Todo, '/todos/<tid>')\n"
        "@ns.route('/<int:uid>')\nclass User(Resource):\n    def get(self, uid): pass\n"})
    assert ("/api/todos/<tid>", ("GET", "PUT")) in rs
    assert rs[("/api/todos/<tid>", ("GET", "PUT"))].meta["api_surface"] is True
    assert ("/users/<int:uid>", ("GET",)) in rs


def test_nested_blueprints_chain_prefixes(tmp_path):
    rs = _routes(tmp_path, {"bp.py":
        "from flask import Flask, Blueprint, render_template\napp = Flask(__name__)\n"
        "parent = Blueprint('p', __name__, url_prefix='/admin')\nchild = Blueprint('c', __name__, url_prefix='/users')\n"
        "@child.route('/')\ndef users():\n    return render_template('u.html')\n"
        "parent.register_blueprint(child)\napp.register_blueprint(parent)\n"})
    r = rs[("/admin/users/", ("GET",))]
    assert r.meta["api_surface"] is False


def test_unknown_return_leaves_api_surface_absent(tmp_path):
    rs = _routes(tmp_path, {"app.py":
        "from flask import Flask\napp = Flask(__name__)\n@app.route('/x')\ndef x():\n    return helper()\n"})
    assert "api_surface" not in rs[("/x", ("GET",))].meta


def test_route_meta_and_source_location(tmp_path):
    rs = _routes(tmp_path, {"app.py":
        "from flask import Flask\napp = Flask(__name__)\n@app.route('/x')\ndef x():\n    return {}\n"})
    r = rs[("/x", ("GET",))]
    assert r.meta["kind"] == "http"
    assert r.source_file == r.file == "app.py"
    assert (r.source_start_line, r.source_end_line) == (3, 5)


def test_blueprint_across_modules_and_cycle_safety(tmp_path):
    rs = _routes(tmp_path, {
        "pkg/__init__.py": "",
        "pkg/views.py": "from flask import Blueprint\nbp = Blueprint('v', __name__, url_prefix='/v')\n"
                        "@bp.get('/a')\ndef a():\n    return {}\n"
                        "def view():\n    return 1\n",
        "app.py": "from flask import Flask\nfrom pkg.views import bp, view\napp = Flask(__name__)\n"
                  "app.register_blueprint(bp, url_prefix='/api')\n"
                  "app.add_url_rule('/view', view_func=view)\n",
        "loop.py": "from flask import Blueprint\na = Blueprint('a', __name__)\nb = Blueprint('b', __name__)\n"
                   "a.register_blueprint(b)\nb.register_blueprint(a)\n"
                   "@a.route('/l')\ndef l():\n    return {}\n",
    })
    assert ("/api/a", ("GET",)) in rs
    assert rs[("/view", ("GET",))].source_file.replace("\\", "/") == "pkg/views.py"
    assert any(p.endswith("/l") for p, _ in rs)


def test_namespace_added_to_api_and_class_methods_attr(tmp_path):
    rs = _routes(tmp_path, {"api.py":
        "from flask import Flask\nfrom flask.views import View\nfrom flask_restx import Api, Namespace, Resource\n"
        "app = Flask(__name__)\napi = Api(app, prefix='/v1')\nns = Namespace('things')\n"
        "@ns.route('/<id>')\nclass Thing(Resource):\n    def post(self, id): pass\n"
        "api.add_namespace(ns, path='/stuff')\n"
        "class Page(View):\n    methods = ['GET', 'POST']\n    def dispatch_request(self):\n        return 'x'\n"
        "app.add_url_rule('/page', view_func=Page.as_view('page'))\n"})
    assert ("/v1/stuff/<id>", ("POST",)) in rs
    assert ("/page", ("GET", "POST")) in rs


def test_smorest_blueprint_methodview_is_api(tmp_path):
    rs = _routes(tmp_path, {"api.py":
        "from flask import Flask\nfrom flask.views import MethodView\nfrom flask_smorest import Api, Blueprint\n"
        "app = Flask(__name__)\napi = Api(app)\nblp = Blueprint('pets', __name__, url_prefix='/pets')\n"
        "@blp.route('/<pid>')\nclass Pet(MethodView):\n    def get(self, pid):\n        return helper()\n"
        "api.register_blueprint(blp)\n"})
    assert rs[("/pets/<pid>", ("GET",))].meta["api_surface"] is True


def test_return_kind(tmp_path):
    from checks.py.surface import return_kind
    clear_project_cache()
    make_tree(tmp_path, {"m.py":
        "from flask import jsonify, render_template, Response\n"
        "def a():\n    return jsonify(1)\n"
        "def b():\n    return render_template('x')\n"
        "def c():\n    if x:\n        return {}\n    return render_template('x')\n"
        "def d():\n    return Response('x', mimetype='application/json')\n"
        "def e():\n    return foo()\n"
        "def f():\n    return [i for i in x]\n"
        "def g():\n    def inner():\n        return {}\n    return foo()\n"
        "def h():\n    return jsonify(1), 201\n"})
    p = get_project(tmp_path)
    syms = p.symbols("m")
    got = {k: return_kind(p, syms[k]) for k in "abcdefgh"}
    assert got == {"a": "json", "b": "html", "c": "html", "d": "json", "e": None,
                   "f": "json", "g": None, "h": "json"}
