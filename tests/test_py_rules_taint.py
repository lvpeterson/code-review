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


HEAD = ("import os\nfrom pathlib import Path\nfrom flask import Flask, request, redirect, abort\n"
        "from django.utils.http import url_has_allowed_host_and_scheme\napp = Flask(__name__)\nBASE = '/srv'\n")


def flask_body(tmp_path, body):
    return run(tmp_path, {"requirements.txt": "flask\n", "app.py":
        HEAD + "@app.route('/r')\ndef r():\n" + body}, "flask")


def live(fs, rule):
    return [f for f in fs if f.check_id == rule and f.confidence is None]


def test_redirect_guard_positive_branch(tmp_path):
    fs = flask_body(tmp_path, "    n = request.args['next']\n    if url_has_allowed_host_and_scheme(n, None):\n"
                              "        return redirect(n)\n    return ''\n")
    assert not live(fs, "REDIRECT-001")


def test_redirect_guard_early_exit(tmp_path):
    fs = flask_body(tmp_path, "    n = request.args['next']\n    if not url_has_allowed_host_and_scheme(n, None):\n"
                              "        abort(400)\n    return redirect(n)\n")
    assert not live(fs, "REDIRECT-001")


def test_redirect_guard_other_variable_or_outside_branch(tmp_path):
    fs = flask_body(tmp_path, "    n = request.args['next']\n    m = 'x'\n    if url_has_allowed_host_and_scheme(m, None):\n"
                              "        return redirect(n)\n    return ''\n")
    assert live(fs, "REDIRECT-001")
    fs = flask_body(tmp_path / "b", "    n = request.args['next']\n    if url_has_allowed_host_and_scheme(n, None):\n"
                                    "        pass\n    return redirect(n)\n")
    assert live(fs, "REDIRECT-001")


def test_path_guard_startswith(tmp_path):
    fs = flask_body(tmp_path, "    p = os.path.realpath(os.path.join(BASE, request.args['f']))\n"
                              "    if p.startswith(BASE):\n        return open(p).read()\n    return ''\n")
    assert not live(fs, "PATH-001")


def test_path_guard_early_exit_and_is_relative_to(tmp_path):
    fs = flask_body(tmp_path, "    p = BASE_PATH.joinpath(request.args['f']).resolve()\n"
                              "    if not p.is_relative_to(BASE):\n        abort(404)\n    return open(p).read()\n")
    assert not live(fs, "PATH-001")
    fs = flask_body(tmp_path / "c", "    p = os.path.abspath(os.path.join(BASE, request.args['f']))\n"
                                    "    if os.path.commonpath([BASE, p]) == BASE:\n        return open(p).read()\n    return ''\n")
    assert not live(fs, "PATH-001")


def test_path_guard_negatives(tmp_path):
    # unresolved value: startswith alone proves nothing
    fs = flask_body(tmp_path, "    p = request.args['f']\n    if p.startswith(BASE):\n        return open(p).read()\n    return ''\n")
    assert live(fs, "PATH-001")
    # sink outside the guarded branch
    fs = flask_body(tmp_path / "b", "    p = os.path.realpath(request.args['f'])\n    if p.startswith(BASE):\n        pass\n"
                                    "    return open(p).read()\n")
    assert live(fs, "PATH-001")
    # guard on a different variable
    fs = flask_body(tmp_path / "c", "    p = os.path.realpath(request.args['f'])\n    q = os.path.realpath(BASE)\n"
                                    "    if q.startswith(BASE):\n        return open(p).read()\n    return ''\n")
    assert live(fs, "PATH-001")


def test_untainted_review_only_and_redos_dropped_tainted_kept(tmp_path):
    fs = run(tmp_path, {"tool.py": "import re\ndef f(d, key, pat):\n    d.get(key)\n    re.compile(pat)\n"}, "generic")
    assert not [f for f in fs if f.check_id in ("SSRF-001", "PY-RES-004")]
    fs = run(tmp_path / "w", {"requirements.txt": "flask\n", "app.py":
        "import re\nfrom flask import Flask, request\napp = Flask(__name__)\n@app.route('/x')\ndef x(d):\n"
        "    d.get(request.args['k'])\n    re.compile(request.args['p'])\n    return ''\n"}, "flask")
    ssrf = [f for f in fs if f.check_id == "SSRF-001"]
    assert ssrf and all(f.confidence == "REVIEW" for f in ssrf)
    redos = [f for f in fs if f.check_id == "PY-RES-004"]
    assert redos and redos[0].severity == "medium" and redos[0].confidence is None


def test_nested_test_dir_in_app_code_is_analyzed(tmp_path):
    fs = run(tmp_path, {"src/app/test/util.py": "import os\ndef go(c):\n    os.system(c)\n",
                        "tests/helper.py": "import os\ndef go(c):\n    os.system(c)\n",
                        "test_x.py": "import os\ndef go(c):\n    os.system(c)\n"}, "generic")
    files = {f.file.replace("\\", "/") for f in fs if f.check_id == "CMD-001"}
    assert files == {"src/app/test/util.py"}


def test_request_finding_suppresses_consume(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n", "app.py":
        "import os, requests\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "@app.route('/x')\ndef x():\n    c = request.args['c'] + requests.get('http://a').text\n"
        "    os.system(c)\n    return ''\n"}, "flask")
    assert not [f for f in fs if f.check_id == "PY-CONSUME-001"]
    f = live(fs, "CMD-001")[0]
    assert "lso reachable from upstream API data" in f.description


def test_late_budget_note_reaches_owner_once(tmp_path):
    from checks.py.project import get_project
    from checks.py.summaries import get_summaries
    from languages import python as _py
    from languages.python.flask_analyzer import FlaskAnalyzer
    from languages.python.fastapi_analyzer import FastAPIAnalyzer
    clear_project_cache()
    make_tree(tmp_path, {"requirements.txt": "flask\nfastapi\n", "a.py": "x = 1\n"})
    rs = []
    for cls in (FlaskAnalyzer, FastAPIAnalyzer):
        a = cls(tmp_path)
        a.peer_frameworks = ["flask", "fastapi"]
        rs.append(a.analyze())
    get_summaries(get_project(tmp_path)).cut_off = True  # a later analyzer hit the budget
    _py.postprocess(rs)
    _py.postprocess(rs)
    assert sum("taint analysis stopped" in n for r in rs for n in r.notes) == 1
    assert any("taint analysis stopped" in n for n in rs[0].notes)


def test_merge_does_not_mutate_cached_project_findings(tmp_path):
    from checks.py.project import get_project
    from checks.py.rules_taint import project_findings
    run(tmp_path, {"requirements.txt": "fastapi\n", "main.py":
        "import os\nfrom fastapi import FastAPI\napp = FastAPI()\n@app.get('/x')\ndef x(cmd: str):\n    os.system(cmd)\n"}, "fastapi")
    cached = [f for f in project_findings(get_project(tmp_path)) if f.check_id == "CMD-001"]
    assert cached and cached[0].confidence == "REVIEW" and cached[0].route is None


def test_path_construction_guard_idiom_suppressed(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n", "app.py":
        "from pathlib import Path\nfrom flask import Flask, request, send_file, abort\napp = Flask(__name__)\nBS = '/srv'\n"
        "@app.route('/f')\ndef f():\n    p = Path(BS, request.args['n']).resolve()\n"
        "    if not p.is_relative_to(BS):\n        abort(400)\n    return send_file(p)\n"}, "flask")
    assert not live(fs, "PATH-001")


def test_pathlib_method_receiver_sinks(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n", "app.py":
        "from pathlib import Path\nfrom flask import Flask, request, send_file\napp = Flask(__name__)\n"
        "@app.route('/f')\ndef f():\n    return Path(request.args['f']).read_text()\n"
        "@app.route('/g')\ndef g():\n    return send_file(Path('/srv/a'))\n"}, "flask")
    got = [f for f in fs if f.check_id == "PATH-001"]  # any confidence
    assert [(f.line, f.severity, f.confidence) for f in got] == [(6, "high", None)]


def test_str_replace_on_tainted_value_is_not_a_path_sink(tmp_path):
    fs = flask_body(tmp_path, "    return request.args['f'].replace('a', 'b')\n")
    assert not [f for f in fs if f.check_id == "PATH-001"]


def test_guard_reassigned_name_is_reported(tmp_path):
    fs = flask_body(tmp_path, "    p = os.path.realpath(request.args['f'])\n    p = request.args['g']\n"
                              "    if p.startswith(BASE):\n        return open(p).read()\n    return ''\n")
    assert live(fs, "PATH-001")


def test_guard_sanitizes_only_the_tested_value(tmp_path):
    body = ("    n = request.args['f']\n    p = os.path.realpath(os.path.join(BASE, n))\n"
            "    if p.startswith(BASE):\n        return open(%s).read()\n    return ''\n")
    assert live(flask_body(tmp_path, body % "n"), "PATH-001")
    assert not live(flask_body(tmp_path / "b", body % "p"), "PATH-001")


def test_guard_with_tainted_base_is_reported(tmp_path):
    fs = flask_body(tmp_path, "    p = os.path.realpath(request.args['f'])\n"
                              "    if p.startswith(request.args['b']):\n        return open(p).read()\n    return ''\n")
    assert live(fs, "PATH-001")


def test_owner_notes_only_for_this_scan(tmp_path):
    from checks.py.project import get_project
    from checks.py.summaries import get_summaries
    from languages import python as _py
    from languages.python.flask_analyzer import FlaskAnalyzer
    clear_project_cache()
    make_tree(tmp_path / "a", {"requirements.txt": "flask\n", "a.py": "x = 1\n"})
    make_tree(tmp_path / "b", {"requirements.txt": "flask\n", "a.py": "x = 1\n"})
    a = FlaskAnalyzer(tmp_path / "a")
    a.peer_frameworks = ["flask"]
    ra = a.analyze()
    get_project(tmp_path / "b")
    get_summaries(get_project(tmp_path / "b")).cut_off = True  # another scan's project
    _py.postprocess([ra])
    assert not any("taint analysis stopped" in n for n in ra.notes)


def test_const_path_expressions_are_constant(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n", "app.py":
        "from pathlib import Path\nfrom flask import Flask, send_file\napp = Flask(__name__)\nROOT = Path('/srv')\n"
        "@app.route('/a')\ndef a():\n    return send_file(Path('/srv') / 'a.txt')\n"
        "@app.route('/b')\ndef b():\n    return send_file(Path('/srv').joinpath('x', 'y'))\n"}, "flask")
    assert not [f for f in fs if f.check_id == "PATH-001"]


def test_more_path_sinks(tmp_path):
    fs = run(tmp_path, {"requirements.txt": "flask\n", "app.py":
        "import tarfile, zipfile\nfrom pathlib import Path\nfrom PIL import Image\nfrom flask import Flask, request\n"
        "app = Flask(__name__)\nBS = '/srv'\n"
        "@app.route('/a')\ndef a():\n    Image.open(request.args['f'])\n    return ''\n"
        "@app.route('/b')\ndef b():\n    tarfile.open(request.files['a'].filename)\n    return ''\n"
        "@app.route('/c')\ndef c():\n    zipfile.ZipFile(request.args['z'])\n    return ''\n"
        "@app.route('/d')\ndef d():\n    Path(BS).joinpath('x').rename(request.args['t'])\n    return ''\n"
        "@app.route('/e')\ndef e():\n    return request.args['t'].replace('a', 'b')\n"}, "flask")
    got = {f.line: f.severity for f in live(fs, "PATH-001")}
    assert got == {9: "high", 13: "high", 17: "high", 21: "high"}
