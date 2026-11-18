from pyfix import make_tree
from checks.py.project import get_project, clear_project_cache
from checks.py.entry import handler_symbol, handler_functions
from languages.python.flask_analyzer import FlaskAnalyzer
from languages.python.fastapi_analyzer import FastAPIAnalyzer
from languages.python.django_analyzer import DjangoAnalyzer

def _routes(cls, tmp_path, files):
    clear_project_cache()
    make_tree(tmp_path, files)
    return cls(tmp_path).find_routes(), get_project(tmp_path)

def test_flask_function_and_methodview(tmp_path):
    rs, p = _routes(FlaskAnalyzer, tmp_path, {"requirements.txt": "flask\n", "app.py":
        "from flask import Flask\nfrom flask.views import MethodView\napp = Flask(__name__)\n"
        "@app.route('/a')\ndef a(): pass\n"
        "class V(MethodView):\n    def get(self): pass\n    def post(self): pass\n"
        "app.add_url_rule('/v', view_func=V.as_view('v'))\n"})
    by = {r.path: r for r in rs}
    assert by["/a"].meta["handler"] == "app:a" and handler_symbol(p, by["/a"]).qualname == "a"
    assert [s.qualname for s in handler_functions(p, by["/v"])] == ["V.get", "V.post"]

def test_fastapi_handler(tmp_path):
    rs, p = _routes(FastAPIAnalyzer, tmp_path, {"requirements.txt": "fastapi\n", "main.py":
        "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/i/{x}')\ndef item(x: int): pass\n"})
    assert rs[0].meta["handler"] == "main:item"

def test_django_viewset_actions(tmp_path):
    rs, p = _routes(DjangoAnalyzer, tmp_path, {"manage.py": "", "proj/__init__.py": "",
        "proj/settings.py": "ROOT_URLCONF = 'proj.urls'\n",
        "proj/urls.py": "from django.urls import path, include\nfrom rest_framework.routers import DefaultRouter\n"
                        "from app.views import UVS\nr = DefaultRouter()\nr.register('u', UVS)\nurlpatterns = [path('', include(r.urls))]\n",
        "app/__init__.py": "",
        "app/views.py": "from rest_framework import viewsets\nclass UVS(viewsets.ModelViewSet):\n"
                        "    def list(self, request): pass\n    def retrieve(self, request, pk=None): pass\n"})
    detail = next(r for r in rs if r.meta.get("view_kind") == "detail")
    assert detail.meta["handler"] == "app.views:UVS"
    assert "UVS.retrieve" in [s.qualname for s in handler_functions(p, detail)]

def test_unresolved_handler_has_no_link(tmp_path):
    rs, p = _routes(FlaskAnalyzer, tmp_path, {"requirements.txt": "flask\n", "app.py":
        "from flask import Flask\nfrom ext import view\napp = Flask(__name__)\napp.add_url_rule('/e', 'e', view)\n"})
    assert "handler" not in rs[0].meta and handler_symbol(p, rs[0]) is None


def _q(cls, tmp_path, files, path=None):
    rs, p = _routes(cls, tmp_path, files)
    r = rs[0] if path is None else next(x for x in rs if x.path == path)
    return r, p, [s.qualname for s in handler_functions(p, r)]


def test_flask_view_dispatch_request_only(tmp_path):
    r, p, q = _q(FlaskAnalyzer, tmp_path, {"requirements.txt": "flask\n", "app.py":
        "from flask import Flask\nfrom flask.views import View\napp = Flask(__name__)\n"
        "class V(View):\n    def dispatch_request(self): pass\n"
        "app.add_url_rule('/v', view_func=V.as_view('v'))\n"})
    assert q == ["V.dispatch_request"]


def test_flask_nested_handler(tmp_path):
    r, p, q = _q(FlaskAnalyzer, tmp_path, {"requirements.txt": "flask\n", "app.py":
        "from flask import Flask\ndef index(): pass\n"
        "def create_app():\n    app = Flask(__name__)\n    @app.route('/n')\n    def index(): pass\n    return app\n"})
    assert r.meta["handler"] == "app:create_app.<locals>.index"
    sym = handler_symbol(p, r)
    assert sym.qualname == "create_app.<locals>.index" and sym.node.lineno == 6
    assert q == ["create_app.<locals>.index"]


def _drf(views):
    return {"manage.py": "", "proj/__init__.py": "", "proj/settings.py": "ROOT_URLCONF = 'proj.urls'\n",
            "proj/urls.py": "from django.urls import path, include\n" + views[0],
            "app/__init__.py": "", "app/views.py": views[1]}


def test_drf_generic_view_hooks(tmp_path):
    r, p, q = _q(DjangoAnalyzer, tmp_path, _drf((
        "from app.views import L\nurlpatterns = [path('l/', L.as_view())]\n",
        "from rest_framework import generics\nclass L(generics.ListAPIView):\n"
        "    def get_queryset(self): return []\n")))
    assert "L.get_queryset" in q


def test_viewset_perform_create(tmp_path):
    files = _drf((
        "from rest_framework.routers import DefaultRouter\nfrom app.views import UVS\n"
        "r = DefaultRouter()\nr.register('u', UVS)\nurlpatterns = [path('', include(r.urls))]\n",
        "from rest_framework import viewsets\nclass UVS(viewsets.ModelViewSet):\n"
        "    def perform_create(self, serializer): pass\n"))
    rs, p = _routes(DjangoAnalyzer, tmp_path, files)
    assert rs
    assert all("UVS.perform_create" in [s.qualname for s in handler_functions(p, r)] for r in rs)


def test_viewset_as_view_mapping(tmp_path):
    r, p, q = _q(DjangoAnalyzer, tmp_path, _drf((
        "from app.views import VS\nurlpatterns = [path('x/', VS.as_view({'get': 'custom'}))]\n",
        "from rest_framework import viewsets\nclass VS(viewsets.ViewSet):\n    def custom(self, request): pass\n")))
    assert "VS.custom" in q


def test_django_view_unresolved_base(tmp_path):
    r, p, q = _q(DjangoAnalyzer, tmp_path, _drf((
        "from app.views import V\nurlpatterns = [path('v/', V.as_view())]\n",
        "from ext import Base\nclass V(Base):\n    def get(self, request): pass\n    def post(self, request): pass\n")))
    assert q == ["V.get", "V.post"]


def test_fastapi_handler_functions(tmp_path):
    rs, p = _routes(FastAPIAnalyzer, tmp_path, {"requirements.txt": "fastapi\n", "main.py":
        "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/i')\ndef item(): pass\n"})
    assert [s.qualname for s in handler_functions(p, rs[0])] == ["item"]


def test_fastapi_nested_handler(tmp_path):
    rs, p = _routes(FastAPIAnalyzer, tmp_path, {"requirements.txt": "fastapi\n", "main.py":
        "from fastapi import FastAPI\ndef make():\n    app = FastAPI()\n    @app.get('/i')\n    def item(): pass\n    return app\n"})
    assert rs[0].meta["handler"] == "main:make.<locals>.item"
    assert [s.qualname for s in handler_functions(p, rs[0])] == ["make.<locals>.item"]


def test_duplicate_top_level_defs_each_resolve_to_own(tmp_path):
    rs, p = _routes(FlaskAnalyzer, tmp_path, {"requirements.txt": "flask\n", "app.py":
        "import os\nfrom flask import Flask\napp = Flask(__name__)\nif os.environ.get('X'):\n"
        "    @app.route('/a')\n    def h(): pass\nelse:\n    @app.route('/b')\n    def h(): pass\n"})
    by = {r.path: r for r in rs}
    assert handler_symbol(p, by["/a"]).node.lineno == 6
    assert handler_symbol(p, by["/b"]).node.lineno == 9
    assert by["/a"].meta["handler"] != by["/b"].meta["handler"]


def test_duplicate_nested_defs_each_resolve_to_own(tmp_path):
    rs, p = _routes(FlaskAnalyzer, tmp_path, {"requirements.txt": "flask\n", "app.py":
        "from flask import Flask\ndef make(a):\n    app = Flask(__name__)\n    if a:\n"
        "        @app.route('/a')\n        def h(): pass\n    else:\n"
        "        @app.route('/b')\n        def h(): pass\n    return app\n"})
    by = {r.path: r for r in rs}
    assert handler_symbol(p, by["/a"]).node.lineno == 6
    assert handler_symbol(p, by["/b"]).node.lineno == 9
    assert [s.node.lineno for s in handler_functions(p, by["/b"])] == [9]


def test_diamond_keeps_overridden_base_methods(tmp_path):
    r, p, q = _q(DjangoAnalyzer, tmp_path, _drf((
        "from app.views import C\nurlpatterns = [path('c/', C.as_view())]\n",
        "from django.views import View\nclass Base(View):\n    def foo(self): pass\n"
        "class A(Base):\n    pass\nclass B(Base):\n    def foo(self): pass\n"
        "class C(A, B):\n    pass\n")))
    assert "B.foo" in q and "Base.foo" in q


def _alias_route(ref):
    from core.models import Route
    return Route(path="/x", methods=["GET"], handler_name="alias", file="m.py", line=1,
                 raw_snippet="", meta={"handler": ref})


def test_alias_handler_resolved(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"m.py": "def real(): pass\nalias = real\n"})
    p = get_project(tmp_path)
    assert [s.qualname for s in handler_functions(p, _alias_route("m:alias"))] == ["real"]


def test_alias_handler_unresolvable(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"m.py": "from ext import other\nalias = other\n"})
    p = get_project(tmp_path)
    assert handler_functions(p, _alias_route("m:alias")) == []
