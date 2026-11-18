import enumerator
from pyfix import make_tree
from checks.py.project import clear_project_cache
from pytaint import run


def ids(fs):
    return {(f.check_id, f.file.replace("\\", "/"), f.line, f.confidence) for f in fs}


def test_flask_route_sql_injection_in_repo_module(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n",
        "repo.py": "def find(cur, n):\n    cur.execute(f\"SELECT * FROM u WHERE n='{n}'\")\n",
        "app.py": "import sqlite3\nfrom flask import Flask, request\nfrom repo import find\napp = Flask(__name__)\n"
                  "@app.route('/s')\ndef s():\n    find(sqlite3.connect('x').cursor(), request.args['n'])\n    return ''\n"}, "flask")
    f = next(f for f in fs if f.check_id == "SQLI-001")
    assert (f.file.replace("\\", "/"), f.line, f.severity, f.confidence) == ("repo.py", 2, "high", None)
    assert f.route is not None and f.route.path == "/s" and "Reached from: GET /s" in f.description


def test_fastapi_param_to_command(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "fastapi\n", "main.py":
        "import os\nfrom fastapi import FastAPI\napp = FastAPI()\n@app.get('/x')\ndef x(cmd: str):\n    os.system(cmd)\n"}, "fastapi")
    assert ("CMD-001", "main.py", 6, None) in ids(fs)


def test_typed_param_is_not_tainted_but_review(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "fastapi\n", "main.py":
        "import os\nfrom fastapi import FastAPI\napp = FastAPI()\n@app.get('/x')\ndef x(n: int):\n    os.system('kill ' + str(n))\n"}, "fastapi")
    assert ("CMD-001", "main.py", 6, None) not in ids(fs)
    assert ("CMD-001", "main.py", 6, "REVIEW") in ids(fs)


def test_review_fallback_for_unreached_non_constant_sink(tmp_path):
    fs = run(tmp_path, {"tool.py": "import os\ndef go(c):\n    os.system(c)\n", "k.py": "x = 1\n"}, "generic")
    assert ("CMD-001", "tool.py", 3, "REVIEW") in ids(fs)
    f = next(f for f in fs if f.check_id == "CMD-001")
    assert f.severity == "medium" and f.title.startswith("Review:") and f.route is None


def test_constant_sink_not_reported(tmp_path):
    fs = run(tmp_path, {"tool.py": "import os\ndef go():\n    os.system('ls')\n"}, "generic")
    assert not any(f.check_id == "CMD-001" for f in fs)


def test_upstream_consumption(tmp_path):
    fs = run(tmp_path, {"tool.py": "import requests, pickle\ndef go(u):\n    pickle.loads(requests.get(u).content)\n"}, "generic")
    f = next(f for f in fs if f.check_id == "PY-CONSUME-001" and f.line == 3)
    assert f.severity == "high" and "deserial" in f.description.lower()
    assert not any(f.check_id == "DESER-001" and f.confidence is None for f in fs)


def test_module_level_sink_is_reported(tmp_path):
    fs = run(tmp_path, {"tool.py": "import os, sys\nos.system(sys.argv[1])\n"}, "generic")
    assert ("CMD-001", "tool.py", 2, "REVIEW") in ids(fs)


def test_global_source_in_unreached_function_is_tainted(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n", "app.py":
        "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "def helper():\n    os.system(request.args['c'])\n"}, "flask")
    f = next(f for f in fs if f.check_id == "CMD-001")
    assert f.confidence is None and f.severity == "high" and f.route is None


def test_one_finding_across_flask_and_fastapi(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "flask\nfastapi\n",
        "shared.py": "import os\ndef run_cmd(c):\n    os.system(c)\n",
        "fl.py": "from flask import Flask, request\nfrom shared import run_cmd\napp = Flask(__name__)\n"
                 "@app.route('/f')\ndef f():\n    run_cmd(request.args['c'])\n    return ''\n",
        "fa.py": "from fastapi import FastAPI\nfrom shared import run_cmd\napi = FastAPI()\n"
                 "@api.get('/a')\ndef a(c: str):\n    run_cmd(c)\n"})
    res = [r for r in enumerator.enumerate_target(tmp_path) if r.language == "python"]
    hits = [(r.framework, f) for r in res for f in r.findings if f.check_id == "CMD-001" and f.line == 3]
    assert len(hits) == 1 and hits[0][0] == "flask"
    assert "/f" in hits[0][1].description and "/a" in hits[0][1].description
    assert hits[0][1].confidence is None


def test_django_pickle_body(tmp_path):
    fs = run(tmp_path, {"manage.py": "", "requirements.txt": "django\n", "app/__init__.py": "",
        "app/views.py": "import pickle\ndef v(request):\n    return pickle.loads(request.body)\n",
        "app/urls.py": "from django.urls import path\nfrom . import views\nurlpatterns = [path('v/', views.v)]\n"}, "django")
    f = next(f for f in fs if f.check_id == "DESER-001")
    assert f.severity == "high" and f.confidence is None and f.route is not None


def test_redirect_medium_and_suppressed(tmp_path):
    bad = run(tmp_path, {"requirements.txt": "flask\n", "app.py":
        "from flask import Flask, request, redirect\napp = Flask(__name__)\n"
        "@app.route('/r')\ndef r():\n    return redirect(request.args['next'])\n"}, "flask")
    f = next(f for f in bad if f.check_id == "REDIRECT-001")
    assert f.severity == "medium" and f.confidence is None
    good = run(tmp_path / "g", {"requirements.txt": "flask\n", "app.py":
        "from flask import Flask, request, redirect\nfrom django.utils.http import url_has_allowed_host_and_scheme\n"
        "app = Flask(__name__)\n@app.route('/r')\ndef r():\n    n = url_has_allowed_host_and_scheme(request.args['next'], None)\n"
        "    return redirect(n)\n"}, "flask")
    assert not any(f.check_id == "REDIRECT-001" and f.confidence is None for f in good)


def test_budget_note_once(tmp_path, monkeypatch):
    monkeypatch.setenv("APPSEC_PY_TAINT_MAX_FUNCTIONS", "1")
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "flask\n", "a.py":
        "import os\ndef a(x):\n    b(x)\ndef b(x):\n    c(x)\ndef c(x):\n    os.system(x)\n"
        "def d(x):\n    a(x)\n",
        "app.py": "from flask import Flask, request\nfrom a import d\napp = Flask(__name__)\n"
                  "@app.route('/')\ndef i():\n    d(request.args['x'])\n    return ''\n"})
    res = [r for r in enumerator.enumerate_target(tmp_path) if r.language == "python"]
    notes = [n for r in res for n in r.notes if "taint analysis stopped" in n]
    assert len(notes) == 1
    assert any(f.check_id == "CMD-001" and f.line == 7 for r in res for f in r.findings)


def test_many_callers_capped(tmp_path):
    routes = "".join(f"@app.route('/r{i}')\ndef r{i}():\n    h(request.args['c'])\n    return ''\n" for i in range(13))
    fs = run(tmp_path, {"requirements.txt": "flask\n", "app.py":
        "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "def h(c):\n    os.system(c)\n" + routes}, "flask")
    fl = [f for f in fs if f.check_id == "CMD-001"]
    assert len(fl) == 1 and fl[0].description.endswith(", and 3 more")
    assert fl[0].description.count(" (app.py:") == 10


def test_review_only_row_is_never_high_even_when_tainted(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n", "app.py":
        "from flask import Flask, request\napp = Flask(__name__)\n"
        "@app.route('/x')\ndef x(client):\n    return client.get(request.args['u'])\n"}, "flask")
    got = [f for f in fs if f.check_id == "SSRF-001"]
    assert got and all(f.confidence == "REVIEW" and f.severity == "medium" for f in got)


def test_lambda_only_rows_not_emitted(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n", "app.py":
        "import boto3\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.route('/x')\ndef x():\n    boto3.client('sts').assume_role(RoleArn=request.args['r'])\n    return ''\n"}, "flask")
    assert not any(f.check_id == "LMB-016" for f in fs)


def test_analysis_failure_falls_back_to_review(tmp_path, monkeypatch):
    import checks.py.rules_taint as rt

    def boom(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setattr(rt, "analyze_function", boom)
    fs = run(tmp_path, {"tool.py": "import os\ndef go(c):\n    os.system(c)\n"}, "generic")
    assert ("CMD-001", "tool.py", 3, "REVIEW") in ids(fs)


def test_failed_note_emitted(tmp_path, monkeypatch):
    import checks.py.rules_taint as rt
    monkeypatch.setattr(rt, "analyze_function", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    clear_project_cache()
    make_tree(tmp_path, {"tool.py": "import os\ndef go(c):\n    os.system(c)\n"})
    from languages.python.generic_analyzer import GenericAnalyzer
    res = GenericAnalyzer(tmp_path).analyze()
    assert sum("could not be analyzed" in n for n in res.notes) == 1


def test_merge_prefers_route_attached_and_non_review(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "fastapi\n", "main.py":
        "import os\nfrom fastapi import FastAPI\napp = FastAPI()\n@app.get('/x')\ndef x(cmd: str):\n    os.system(cmd)\n"}, "fastapi")
    got = [f for f in fs if f.check_id == "CMD-001" and f.line == 6]
    assert len(got) == 1 and got[0].confidence is None and got[0].route is not None
