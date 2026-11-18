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
