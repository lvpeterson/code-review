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
    lines = {i + 1: t for i, t in enumerate(open(tmp_path / "main.py", encoding="utf-8").read().splitlines())}
    name_line = next(i for i, t in lines.items() if "body.name" in t)
    assert tainted == {name_line}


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



def _fa(tmp_path, src):
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "fastapi\n", "main.py": src})
    p = get_project(tmp_path)
    r = FastAPIAnalyzer(tmp_path).find_routes()[0]
    return p, entries_for_route(p, r, "fastapi")


def _run(p, e):
    fn = e.functions[0]
    res = analyze_function(p, fn, e.seeds, lambda s: None, request_params=e.request_params)
    return {h.node.lineno for h in res.hits if h.labels}


def _line_of(tmp_path, text):
    src = (tmp_path / "main.py").read_text(encoding="utf-8").splitlines()
    return next(i + 1 for i, t in enumerate(src) if text in t)


_HDR = "from fastapi import FastAPI, Depends, Header, Request, Response\napp = FastAPI()\n"


def test_depends_return_taint_reaches_handler(tmp_path):
    p, es = _fa(tmp_path, _HDR + "def dep(q: str):\n    return q\n"
                "@app.get('/x')\ndef h(d=Depends(dep), cur=None):\n    cur.execute('S' + d)\n")
    assert es[0].functions[0].qualname == "h" and "d" in es[0].seeds
    assert _run(p, es[0]) == {_line_of(tmp_path, "cur.execute")}
    assert [e.functions[0].qualname for e in es] == ["h", "dep"] and set(es[1].seeds) == {"q"}


def test_dependency_own_header_param_sink(tmp_path):
    p, es = _fa(tmp_path, _HDR + "def dep(x: str = Header(), cur=None):\n    cur.execute('S' + x)\n"
                "@app.get('/x')\ndef h(d=Depends(dep)): pass\n")
    dep = next(e for e in es if e.functions[0].qualname == "dep")
    assert "x" in dep.seeds and _run(p, dep) == {_line_of(tmp_path, "cur.execute")}


def test_nested_depends_and_annotated_and_decorator(tmp_path):
    p, es = _fa(tmp_path, _HDR + "from typing import Annotated\n"
                "def inner(q: str):\n    return q\n"
                "def mid(v=Depends(inner)):\n    return v\n"
                "def side(z: str): pass\n"
                "@app.get('/x', dependencies=[Depends(side)])\n"
                "def h(d: Annotated[str, Depends(mid)], cur=None):\n    cur.execute('S' + d)\n")
    names = [e.functions[0].qualname for e in es]
    assert names[0] == "h" and set(names) == {"h", "mid", "inner", "side"}
    assert "d" in es[0].seeds and _run(p, es[0])


def test_dependency_cycle_terminates(tmp_path):
    p, es = _fa(tmp_path, _HDR + "def b(v=Depends(c)):\n    return v\n"
                "def c(v=Depends(b)):\n    return v\n"
                "@app.get('/x')\ndef h(d=Depends(b)): pass\n")
    assert {e.functions[0].qualname for e in es} == {"h", "b", "c"} and "d" in es[0].seeds


def test_constant_dependency_does_not_taint(tmp_path):
    _, es = _fa(tmp_path, _HDR + "def dep():\n    return 'k'\n@app.get('/x')\ndef h(d=Depends(dep)): pass\n")
    assert es[0].seeds == {}


def test_unresolved_dependency_seeds_param(tmp_path):
    _, es = _fa(tmp_path, _HDR + "from other import get_user\n@app.get('/x')\n"
                "def h(d=Depends(get_user)): pass\n")
    assert set(es[0].seeds) == {"d"}


def test_project_class_named_request_is_seeded(tmp_path):
    p, es = _fa(tmp_path, "from fastapi import FastAPI\nfrom pydantic import BaseModel\napp = FastAPI()\n"
                "class Request(BaseModel):\n    name: str\n    n: int\n"
                "@app.post('/x')\ndef h(r: Request, cur=None):\n    cur.execute(r.name)\n    cur.execute(r.n)\n")
    e = es[0]
    assert "r" in e.seeds and e.request_params == frozenset()
    assert _run(p, e) == {_line_of(tmp_path, "r.name")}


def test_foreign_response_and_union_members(tmp_path):
    _, es = _fa(tmp_path, _HDR + "from typing import Union\nfrom other import Response as R2\n"
                "@app.get('/x')\ndef h(a: Response, b: Union[str, Response], c: R2, d: Request | None): pass\n")
    assert set(es[0].seeds) == {"b", "c"} and es[0].request_params == frozenset({"d"})


def test_request_object_passed_to_helper_keeps_request_semantics(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {**_DJ,
        "proj/urls.py": "from django.urls import path\nfrom app import views\n"
                        "urlpatterns = [path('u/', views.V.as_view()), path('f/', views.fv)]\n",
        "app/views.py": "import os\nfrom django.views import View\n"
                        "def foo(r):\n    os.system(r.GET['c'])\n"
                        "class V(View):\n    def get(self, request):\n        foo(self.request)\n"
                        "def fv(request):\n    foo(request)\n"})
    p = get_project(tmp_path)
    from checks.py.summaries import get_summaries
    cache = get_summaries(p)
    routes = DjangoAnalyzer(tmp_path).find_routes()
    assert len(routes) == 2
    for r in routes:
        e = entries_for_route(p, r, "django")[0]
        fn = e.functions[0]
        res = analyze_function(p, fn, e.seeds, cache.summary, entry_self_taint(p, e, fn), e.request_params)
        assert any(h.labels for h in res.hits), r.path


def test_pydantic_field_shapes_stay_tainted(tmp_path):
    p, es = _fa(tmp_path, "from typing import Any, Optional\nfrom fastapi import FastAPI\n"
                "from pydantic import BaseModel\napp = FastAPI()\n"
                "class Inner(BaseModel):\n    n: int\n    s: str\n"
                "class B(BaseModel):\n    o: Optional[str]\n    l: list[str]\n    d: dict\n    a: Any\n"
                "    child: Inner\n    oi: Optional[int]\n"
                "@app.post('/x')\ndef h(b: B, cur=None):\n"
                "    cur.execute(b.o)\n    cur.execute(b.l)\n    cur.execute(b.d)\n    cur.execute(b.a)\n"
                "    cur.execute(b.child.s)\n    cur.execute(b.child.n)\n    cur.execute(b.oi)\n")
    got = _run(p, es[0])
    for expr in ("b.o", "b.l", "b.d", "b.a", "b.child.s", "b.child.n"):
        assert _line_of(tmp_path, f"cur.execute({expr})") in got, expr
    assert _line_of(tmp_path, "cur.execute(b.oi)") not in got
