from pyfix import make_tree
from checks.py.project import get_project, clear_project_cache
from checks.py.entry import entries_for_route, entries_for_lambda, entry_self_taint
from checks.py.taint import analyze_function
from languages.python.django_analyzer import DjangoAnalyzer
from languages.python.fastapi_analyzer import FastAPIAnalyzer
from languages.python.flask_analyzer import FlaskAnalyzer


def _entries(cls, fw, tmp_path, files):
    clear_project_cache()
    make_tree(tmp_path, files)
    p = get_project(tmp_path)
    return {r.path: entries_for_route(p, r, fw) for r in cls(tmp_path).find_routes()}


def test_fastapi_typed_params_not_seeded(tmp_path):
    es = _entries(FastAPIAnalyzer, "fastapi", tmp_path, {"requirements.txt": "fastapi\n", "main.py":
        "from fastapi import FastAPI, Depends, Request\nfrom pydantic import BaseModel\napp = FastAPI()\n"
        "class Body(BaseModel):\n    name: str\n    age: int\n"
        "def dep(): pass\n"
        "@app.post('/i/{iid}')\ndef h(iid: int, q: str, body: Body, req: Request, d=Depends(dep)): pass\n"})
    e = es["/i/{iid}"][0]
    assert set(e.seeds) == {"q", "body"} and e.request_params == frozenset({"req"})


def test_fastapi_annotated_enum_literal_and_untyped(tmp_path):
    es = _entries(FastAPIAnalyzer, "fastapi", tmp_path, {"requirements.txt": "fastapi\n", "main.py":
        "import enum\nfrom typing import Annotated, Literal, Optional\nfrom uuid import UUID\n"
        "from fastapi import FastAPI, Depends, Query, BackgroundTasks\nfrom pydantic import conint\n"
        "app = FastAPI()\nclass Color(str, enum.Enum):\n    red = 'r'\n"
        "def dep(): pass\n"
        "@app.get('/x')\ndef h(a: Annotated[int, Query()], b: Annotated[str, Query()], c: Color, "
        "d: Literal['x', 'y'], e: conint(gt=0), f: UUID, g: Optional[int], k, "
        "u: Annotated[str, Depends(dep)], bg: BackgroundTasks, s: str | None = None): pass\n"})
    assert set(es["/x"][0].seeds) == {"b", "k", "s"}


def test_fastapi_model_field_narrowing(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "fastapi\n", "main.py":
        "from fastapi import FastAPI\nfrom pydantic import BaseModel\napp = FastAPI()\n"
        "class Body(BaseModel):\n    name: str\n    age: int\n"
        "@app.post('/i')\ndef h(body: Body, cur):\n"
        "    cur.execute('SELECT ' + body.name)\n    cur.execute('SELECT ' + body.age)\n"})
    p = get_project(tmp_path)
    r = FastAPIAnalyzer(tmp_path).find_routes()[0]
    e = entries_for_route(p, r, "fastapi")[0]
    res = analyze_function(p, e.functions[0], e.seeds, lambda s: None, request_params=e.request_params)
    tainted = {h.node.lineno for h in res.hits if h.labels}
    assert tainted == {9}


def test_flask_path_converters(tmp_path):
    es = _entries(FlaskAnalyzer, "flask", tmp_path, {"requirements.txt": "flask\n", "app.py":
        "from flask import Flask\napp = Flask(__name__)\n@app.route('/u/<int:uid>/<name>')\ndef h(uid, name): pass\n"})
    assert set(es["/u/<int:uid>/<name>"][0].seeds) == {"name"}


def test_flask_methodview_params_from_path(tmp_path):
    es = _entries(FlaskAnalyzer, "flask", tmp_path, {"requirements.txt": "flask\n", "app.py":
        "from flask import Flask\nfrom flask.views import MethodView\napp = Flask(__name__)\n"
        "class V(MethodView):\n    def get(self, uid, tag): pass\n    def post(self, uid, tag): pass\n"
        "app.add_url_rule('/v/<int:uid>/<path:tag>', view_func=V.as_view('v'))\n"})
    got = es["/v/<int:uid>/<path:tag>"]
    assert len(got) == 2 and all(set(e.seeds) == {"tag"} and len(e.functions) == 1 for e in got)


_DJ = {"manage.py": "", "proj/__init__.py": "", "proj/settings.py": "ROOT_URLCONF = 'proj.urls'\n",
       "app/__init__.py": ""}


def test_django_function_view(tmp_path):
    es = _entries(DjangoAnalyzer, "django", tmp_path, {**_DJ,
        "proj/urls.py": "from django.urls import path\nfrom app import views\n"
                        "urlpatterns = [path('u/<int:pk>/<slug>/', views.v)]\n",
        "app/views.py": "def v(request, pk, slug): pass\n"})
    e = next(iter(es.values()))[0]
    assert e.request_params == frozenset({"request"}) and set(e.seeds) == {"slug"}


def test_django_class_view_self_request_and_kwargs(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {**_DJ,
        "proj/urls.py": "from django.urls import path\nfrom app import views\n"
                        "urlpatterns = [path('u/<name>/', views.V.as_view())]\n",
        "app/views.py": "from django.views import View\nclass V(View):\n"
                        "    def get(self, request, name):\n        pass\n"
                        "    def helper(self):\n"
                        "        q = self.request.GET['q']\n        k = self.kwargs['name']\n"
                        "        self.cur.execute(q)\n        self.cur.execute(k)\n"})
    p = get_project(tmp_path)
    r = DjangoAnalyzer(tmp_path).find_routes()[0]
    es = entries_for_route(p, r, "django")
    get = next(e for e in es if e.functions[0].qualname == "V.get")
    assert get.request_params == frozenset({"request", "self.request"}) and set(get.seeds) == {"name"}
    helper = next(e for e in es if e.functions[0].qualname == "V.helper")
    fn = helper.functions[0]
    res = analyze_function(p, fn, helper.seeds, lambda s: None, entry_self_taint(p, helper, fn),
                           helper.request_params)
    assert {h.node.lineno for h in res.hits if h.labels} == {8, 9}


def test_lambda_event_seed(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"h.py": "def handler(event, context):\n    pass\n"})
    p = get_project(tmp_path)
    e = entries_for_lambda(p, "h", p.symbols("h")["handler"])[0]
    assert list(e.seeds) == ["event"] and next(iter(e.seeds["event"])).kind == "event"
