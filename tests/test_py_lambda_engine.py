from pyfix import make_tree
from checks.py.project import clear_project_cache
from checks import aws_lambda
from languages.python.lambda_analyzer import LambdaAnalyzer


def _norm(f):
    return f.file.replace("\\", "/")


def test_cross_module_helper_is_followed(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {
        "fn/db.py": "def q(cur, n):\n    cur.execute(f\"SELECT * FROM t WHERE n='{n}'\")\n",
        "fn/handler.py": "import sqlite3\nfrom db import q\ndef handler(event, context):\n    q(sqlite3.connect(':memory:').cursor(), event['n'])\n"})
    fs, _ = aws_lambda.scan_project(tmp_path)
    assert any(f.check_id == "LMB-004" and _norm(f) == "fn/db.py" and f.severity == "high" for f in fs)


def test_api_surface_stamped_by_trigger(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"fn/h.py": "import os\ndef handler(event, context):\n    os.system(event['body'])\n"
                                     "    return {'statusCode': 200}\n"})
    res = LambdaAnalyzer(tmp_path).analyze()
    f = next(f for f in res.findings if f.check_id == "LMB-001")
    assert f.api_surface is True


def test_sqs_handler_is_not_api_surface(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"fn/h.py": "import os\ndef handler(event, context):\n    for r in event['Records']:\n"
                                     "        os.system(r['body'])\n"})
    res = LambdaAnalyzer(tmp_path).analyze()
    f = next(f for f in res.findings if f.check_id == "LMB-001")
    assert f.api_surface is False and f.severity == "high"


def test_finding_outside_handler_has_no_api_surface(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"fn/h.py": "import yaml\ndef handler(event, context):\n    return {'statusCode': 200}\n"
                                     "def load(text):\n    return yaml.load(text)\n"})
    res = LambdaAnalyzer(tmp_path).analyze()
    f = next(f for f in res.findings if f.check_id == "LMB-003")
    assert f.line == 5 and f.api_surface is None and f.severity == "medium" and f.confidence == "REVIEW"


def test_no_web_ids_for_lambda_handler_sinks(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {
        "fn/db.py": "def q(cur, n):\n    cur.execute(f\"SELECT * FROM t WHERE n='{n}'\")\n",
        "fn/h.py": "import os, sqlite3\nfrom db import q\ndef handler(event, context):\n    os.system(event['c'])\n"
                   "    q(sqlite3.connect(':memory:').cursor(), event['n'])\n    return {'statusCode': 200}\n"})
    res = LambdaAnalyzer(tmp_path).analyze()
    ids = {f.check_id for f in res.findings}
    assert {"LMB-001", "LMB-004"} <= ids
    assert not ids & {"CMD-001", "SQLI-001"}


def test_assume_role_and_download_file(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"fn/h.py": "import boto3\ndef handler(event, context):\n"
                                     "    boto3.client('sts').assume_role(RoleArn=event['r'], RoleSessionName='x')\n"
                                     "    boto3.client('s3').download_file('b', 'k', event['p'])\n"})
    fs, _ = aws_lambda.scan_project(tmp_path)
    got = {(f.check_id, f.line, f.severity) for f in fs}
    assert ("LMB-016", 3, "high") in got and ("LMB-006", 4, "medium") in got


def test_untainted_deserialization_is_review(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"fn/h.py": "import pickle\ndef handler(event, context):\n    return pickle.loads(open('/opt/x', 'rb').read())\n"})
    fs, _ = aws_lambda.scan_project(tmp_path)
    f = next(f for f in fs if f.check_id == "LMB-003")
    assert (f.severity, f.confidence) == ("medium", "REVIEW")


def test_web_route_wins_over_lambda_for_same_sink(tmp_path):
    from languages import python as _py
    from languages.python.flask_analyzer import FlaskAnalyzer
    clear_project_cache()
    make_tree(tmp_path, {
        "requirements.txt": "flask\n",
        "util.py": "import os\ndef run(c):\n    os.system(c)\n",
        "app.py": "from flask import Flask, request\nfrom util import run\napp = Flask(__name__)\n"
                  "@app.route('/x')\ndef x():\n    run(request.args['c'])\n    return ''\n"
                  "def handler(event, context):\n    run(event['c'])\n    return {'statusCode': 200}\n"})
    fl, lam = FlaskAnalyzer(tmp_path), LambdaAnalyzer(tmp_path)
    for a in (fl, lam):
        a.peer_frameworks = ["flask", "aws_lambda"]
    results = _py.postprocess([fl.analyze(), lam.analyze()])
    got = [(f.check_id, f.line) for r in results for f in r.findings if f.file.replace("\\", "/") == "util.py"
           and f.check_id in ("CMD-001", "LMB-001")]
    assert got == [("CMD-001", 3)]


def test_two_lambda_dirs_with_same_module_name(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {
        "fn1/utils.py": "def run(c):\n    return c\n",
        "fn1/h.py": "from utils import run\ndef handler(event, context):\n    run(event['c'])\n    return {}\n",
        "fn2/utils.py": "import os\ndef run(c):\n    os.system(c)\n",
        "fn2/h.py": "from utils import run\ndef handler(event, context):\n    run(event['c'])\n    return {}\n"})
    fs, _ = aws_lambda.scan_project(tmp_path)
    got = {(_norm(f), f.check_id, f.severity) for f in fs if f.check_id == "LMB-001"}
    assert got == {("fn2/utils.py", "LMB-001", "high")}


def test_lambda_dir_does_not_shadow_web_module(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {
        "requirements.txt": "flask\n",
        "app/db.py": "import os\ndef run(c):\n    os.system(c)\n",
        "app/main.py": "from flask import Flask, request\nfrom app.db import run\napp = Flask(__name__)\n"
                       "@app.route('/x')\ndef x():\n    run(request.args['c'])\n    return ''\n",
        "fn/db.py": "def run(c):\n    return c\n",
        "fn/h.py": "from db import run\ndef handler(event, context):\n    run(event['c'])\n    return {}\n"})
    from checks.py.project import get_project
    p = get_project(tmp_path)
    assert p.resolve("fn.h", "run").module == "fn.db"
    assert p.module("db") is None or p.module("db").pf.rel.replace("\\", "/") != "fn/db.py"
    fs, _ = aws_lambda.scan_project(tmp_path)
    assert not any(f.check_id == "LMB-001" for f in fs)


def test_guard_import_beside_handler_unchanged(tmp_path):
    from checks.py.project import get_project
    clear_project_cache()
    make_tree(tmp_path, {
        "guards.py": "def login_required(f):\n    return f\n",
        "h.py": "def handler(event, context):\n    return {}\n"})
    p = get_project(tmp_path)
    assert p.module("guards") is not None and p._local == {}  # root-level handler: no Lambda roots
    make_tree(tmp_path, {"d/guards.py": "def g(f):\n    return f\n", "d/h.py": "from guards import g\ndef handler(event, context):\n    return {}\n"})
    clear_project_cache()
    p = get_project(tmp_path)
    assert p.module("guards") is not None and p.module("guards").pf.rel.replace("\\", "/") == "guards.py"
    assert p.resolve("d.h", "g").module == "d.guards"


def test_trigger_needs_event_key_reads(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"fn/h.py": "import os\ndef handler(event, context):\n    os.system(event['cmd'])\n"
                                     "    return {'statusCode': 200}\n"})
    _, eps = aws_lambda.scan_project(tmp_path)
    assert eps[0].detail == ""
    clear_project_cache()
    make_tree(tmp_path, {"fn/h.py": "import os\ndef handler(event, context):\n    os.system(event.get('queryStringParameters'))\n"})
    _, eps = aws_lambda.scan_project(tmp_path)
    assert "API Gateway" in eps[0].detail


def test_api_surface_from_terraform_context(tmp_path):
    from core.models import EntryPoint
    from languages.python.lambda_analyzer import _is_api_trigger
    assert _is_api_trigger(EntryPoint("LambdaHandler", "SQS; public: function URL with no auth", "h", "h.py", 1))
    assert not _is_api_trigger(EntryPoint("LambdaHandler", "SQS", "h", "h.py", 1))


def test_flask_auth_unchanged_with_handler_in_same_dir(tmp_path):
    from languages.python.flask_analyzer import FlaskAnalyzer
    files = {
        "requirements.txt": "flask\n",
        "d/guards.py": "from functools import wraps\ndef login_required(f):\n    @wraps(f)\n    def w(*a, **k):\n"
                       "        from flask import session, abort\n        if 'u' not in session:\n            abort(401)\n"
                       "        return f(*a, **k)\n    return w\n",
        "d/app.py": "from flask import Flask\nfrom guards import login_required\napp = Flask(__name__)\n"
                    "@app.route('/a')\n@login_required\ndef a():\n    return ''\n"}

    def states():
        clear_project_cache()
        return [(r.path, r.meta.get("auth_state")) for r in FlaskAnalyzer(tmp_path).find_routes()]
    make_tree(tmp_path, files)
    before = states()
    make_tree(tmp_path, {"d/h.py": "def handler(event, context):\n    return {}\n"})
    assert states() == before


_GUARD_REAL = ("from flask import session, abort\nfrom functools import wraps\n"
               "def login_required(f):\n    @wraps(f)\n    def w(*a, **k):\n        if 'u' not in session:\n"
               "            abort(401)\n        return f(*a, **k)\n    return w\n")
_GUARD_NOOP = "def login_required(f):\n    return f\n"


def _svc_auth(tmp_path, guard, with_handler):
    from languages.python.flask_analyzer import FlaskAnalyzer
    clear_project_cache()
    files = {"requirements.txt": "flask\n", "svc/guards.py": guard,
             "svc/views.py": "from guards import login_required\n@login_required\ndef a():\n    return ''\n",
             "svc/app.py": "from flask import Flask\nfrom views import a\napp = Flask(__name__)\n"
                           "app.add_url_rule('/a', view_func=a)\n"}
    if with_handler:
        files["svc/h.py"] = "def handler(event, context):\n    return {}\n"
    make_tree(tmp_path, files)
    an = FlaskAnalyzer(tmp_path)
    an.peer_frameworks = ["flask"]
    res = an.analyze()
    return ([(r.path, r.meta.get("auth_state")) for r in an.find_routes()],
            sorted(f.check_id for f in res.findings if f.check_id == "PY-AUTHZ-004"))


def test_sibling_import_resolution_is_independent_of_handler_files(tmp_path):
    for guard in (_GUARD_REAL, _GUARD_NOOP):
        a = _svc_auth(tmp_path / "a", guard, False)
        b = _svc_auth(tmp_path / "b", guard, True)
        assert a == b
    noop = _svc_auth(tmp_path / "c", _GUARD_NOOP, False)
    assert noop[1] == ["PY-AUTHZ-004"]


def test_root_module_wins_over_sibling_when_normal(tmp_path):
    from checks.py.project import get_project
    clear_project_cache()
    make_tree(tmp_path, {"util.py": "def f():\n    pass\n", "pkg/util.py": "def f():\n    pass\n",
                         "pkg/m.py": "import util\n"})
    p = get_project(tmp_path)
    assert p.module_for_import("pkg.m", "util").pf.rel.replace("\\", "/") == "util.py"


def test_shadowing_project_files_never_hide_sinks(tmp_path):
    from pytaint import run
    cases = {"subprocess": ("import subprocess\n", "subprocess.run(request.args['c'], shell=True)", "CMD-001"),
             "requests": ("import requests\n", "requests.get(request.args['c'])", "SSRF-001"),
             "os": ("import os\n", "os.system(request.args['c'])", "CMD-001")}
    for i, (mod, (imp, call, cid)) in enumerate(cases.items()):
        for where in ("svc", ""):
            d = tmp_path / f"{i}{where or 'root'}"
            prefix = f"{where}/" if where else ""
            fs = run(d, {"requirements.txt": "flask\n", f"{prefix}{mod}.py": "def run(*a, **k):\n    pass\n",
                         f"{prefix}app.py": "from flask import Flask, request\n" + imp +
                         "app = Flask(__name__)\n@app.route('/x')\ndef x():\n    " + call + "\n    return ''\n"}, "flask")
            assert any(f.check_id == cid for f in fs), (mod, where)
    clear_project_cache()
    make_tree(tmp_path / "lam", {"fn/os.py": "x = 1\n", "fn/h.py": "import os\ndef handler(event, context):\n    os.system(event['c'])\n"})
    fs, _ = aws_lambda.scan_project(tmp_path / "lam")
    assert any(f.check_id == "LMB-001" for f in fs)


def test_package_dir_uses_absolute_import_semantics(tmp_path):
    from checks.py.project import get_project
    clear_project_cache()
    make_tree(tmp_path, {"pkg/__init__.py": "", "pkg/utils.py": "def f():\n    pass\n", "pkg/app.py": "import utils\n",
                         "svc/utils.py": "def f():\n    pass\n", "svc/app.py": "import utils\n"})
    p = get_project(tmp_path)
    assert p.module_for_import("pkg.app", "utils") is None
    assert p.module_for_import("svc.app", "utils").name == "svc.utils"


def test_django_star_import_bare_and_relative(tmp_path):
    from checks.py.project import get_project
    from languages.python._django_auth import _abs_import
    clear_project_cache()
    make_tree(tmp_path, {"cfg/__init__.py": "", "cfg/base.py": "X = 1\n", "cfg/settings.py": "from .base import *\n",
                         "script/base.py": "X = 1\n", "script/settings.py": "from base import *\n"})
    p = get_project(tmp_path)
    for mod, want in (("cfg.settings", "cfg.base"), ("script.settings", "script.base")):
        m = p.module(mod)
        st = next(n for n in m.pf.tree.body if hasattr(n, "names"))
        assert p.module_for_import(m.name, _abs_import(m, st)).name == want


def test_project_packages_named_like_stdlib_resolve(tmp_path):
    from pytaint import run
    for app in ("calendar", "email"):
        d = tmp_path / app
        fs = run(d, {"requirements.txt": "django\n", "proj/__init__.py": "",
                     "proj/settings.py": f"INSTALLED_APPS=['{app}']\nROOT_URLCONF='proj.urls'\n",
                     "proj/urls.py": f"from django.urls import path, include\nurlpatterns=[path('c/', include('{app}.urls'))]\n",
                     f"{app}/__init__.py": "",
                     f"{app}/urls.py": f"from django.urls import path\nfrom {app} import views\nurlpatterns=[path('x/', views.x)]\n",
                     f"{app}/views.py": "import os\nfrom django.http import HttpResponse\ndef x(request):\n"
                                        "    os.system(request.GET['c'])\n    return HttpResponse('')\n"}, "django")
        assert any(f.check_id == "CMD-001" and f.severity == "high" for f in fs), app
    fs = run(tmp_path / "fl", {"requirements.txt": "flask\n", "calendar/__init__.py": "",
                               "calendar/helpers.py": "import os\ndef go(c):\n    os.system(c)\n",
                               "app.py": "from flask import Flask, request\nfrom calendar.helpers import go\n"
                                         "app = Flask(__name__)\n@app.route('/x')\ndef x():\n    go(request.args['c'])\n    return ''\n"},
             "flask")
    assert any(f.check_id == "CMD-001" and f.severity == "high" for f in fs)


def test_builtin_modules_never_resolve_to_project_files(tmp_path):
    from checks.py.project import get_project
    clear_project_cache()
    make_tree(tmp_path, {"sys.py": "x = 1\n", "app.py": "import sys\n"})
    assert get_project(tmp_path).module_for_import("app", "sys") is None
