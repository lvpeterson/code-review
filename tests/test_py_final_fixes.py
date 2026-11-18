"""Whole-branch review fixes: unanalyzable local auth modules, name-only lookups,
len() arguments, env/ directories and the skipped-directory note."""
import pytest

from pyfix import make_tree
from checks.py.owner import project_level
from checks.py.project import clear_project_cache, get_project
from languages.python.django_analyzer import DjangoAnalyzer
from languages.python.fastapi_analyzer import FastAPIAnalyzer
from languages.python.flask_analyzer import FlaskAnalyzer

PY2 = "def login_required(f):\n    print 'noop'\n    return f\n"
FLASK_HEAD = "from flask import Flask, request, abort\nfrom functools import wraps\napp = Flask(__name__)\n"
FA_HEAD = "from fastapi import FastAPI, Depends, Request, HTTPException\napp = FastAPI()\n"


def _run(analyzer, tmp_path, files):
    clear_project_cache()
    make_tree(tmp_path, files)
    res = analyzer(tmp_path).analyze()
    return {r.path: r for r in res.routes}, res


def _state(rs, path="/a"):
    return rs[path].meta["auth_state"]


# -- 1: unresolved local modules ------------------------------------------------

def test_flask_decorator_from_py2_module_is_unknown(tmp_path):
    rs, _ = _run(FlaskAnalyzer, tmp_path, {
        "app.py": FLASK_HEAD + "from legacy import login_required\n@app.route('/a')\n@login_required\ndef a(): return 'x'\n",
        "legacy.py": PY2})
    assert _state(rs) == "unknown"


def test_flask_decorator_from_skipped_dir_is_unknown(tmp_path):
    rs, _ = _run(FlaskAnalyzer, tmp_path, {
        "app.py": FLASK_HEAD + "from vendor.auth import login_required\n@app.route('/a')\n@login_required\ndef a(): return 'x'\n",
        "vendor/__init__.py": "", "vendor/auth.py": "def login_required(f): return f\n"})
    assert _state(rs) == "unknown"


def test_flask_star_import_from_unparsed_is_unknown(tmp_path):
    rs, _ = _run(FlaskAnalyzer, tmp_path, {
        "app.py": FLASK_HEAD + "from myauth import *\n@app.route('/a')\n@login_required\ndef a(): return 'x'\n",
        "myauth.py": PY2})
    assert _state(rs) == "unknown"


def test_flask_reexport_through_parsed_module_is_unknown(tmp_path):
    rs, _ = _run(FlaskAnalyzer, tmp_path, {
        "app.py": FLASK_HEAD + "from authx import login_required\n@app.route('/a')\n@login_required\ndef a(): return 'x'\n",
        "authx.py": "from legacy import login_required\n", "legacy.py": PY2})
    assert _state(rs) == "unknown"


def test_flask_real_library_import_stays_protected(tmp_path):
    rs, _ = _run(FlaskAnalyzer, tmp_path, {
        "app.py": FLASK_HEAD + "from flask_login import login_required\n@app.route('/a')\n@login_required\ndef a(): return 'x'\n",
        "legacy.py": PY2})
    assert _state(rs) == "protected"


def test_fastapi_depends_from_unparsed_module_is_unknown(tmp_path):
    rs, _ = _run(FastAPIAnalyzer, tmp_path, {
        "app.py": FA_HEAD + "from legacy import get_current_user\n@app.get('/a')\ndef a(u=Depends(get_current_user)): return {}\n",
        "legacy.py": "def get_current_user():\n    print 'x'\n"})
    assert _state(rs) == "unknown"


def test_django_decorator_from_unparsed_module_is_unknown(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {
        "manage.py": "", "proj/__init__.py": "", "proj/settings.py": "ROOT_URLCONF = 'proj.urls'\n",
        "proj/urls.py": "from django.urls import path\nfrom app import views as v\nurlpatterns = [path('a/', v.a)]\n",
        "app/__init__.py": "",
        "app/views.py": "from django.contrib.auth.decorators import login_required\nfrom legacy import login_required\n@login_required\ndef a(r): pass\n",
        "legacy.py": PY2})
    res = DjangoAnalyzer(tmp_path).analyze()
    assert {r.path: r.meta["auth_state"] for r in res.routes} == {"a/": "unknown"}


def test_local_unresolved_api(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {"app.py": "from legacy import x\nfrom flask_login import y\n", "legacy.py": PY2})
    p = get_project(tmp_path)
    assert p.local_unresolved("app", "x") is True
    assert p.local_unresolved("app", "y") is False


# -- 2 / 2b: name-only lookups ---------------------------------------------------

@pytest.mark.parametrize("helper", ["get_bearer_token", "get_token_from_header", "fetch_header", "get_api_key"])
def test_token_shaped_helper_is_not_a_lookup(tmp_path, helper):
    rs, _ = _run(FlaskAnalyzer, tmp_path, {
        "app.py": FLASK_HEAD + f"from somelib import {helper}\n"
                  "def guard(f):\n  @wraps(f)\n  def w(*a, **k):\n"
                  f"    t = {helper}(request.headers['Authorization'])\n    if not t:\n        abort(401)\n"
                  "    return f(*a, **k)\n  return w\n"
                  "@app.route('/a')\n@guard\ndef a(): return 'x'\n"})
    assert _state(rs) == "unknown"
    clear_project_cache()
    rs, _ = _run(FastAPIAnalyzer, tmp_path / "fa", {
        "app.py": FA_HEAD + f"from somelib import {helper}\n"
                  f"def guard(request: Request):\n    t = {helper}(request)\n    if not t:\n        raise HTTPException(401)\n"
                  "@app.get('/a', dependencies=[Depends(guard)])\ndef a(): return {}\n"})
    assert _state(rs) == "unknown"


def test_get_user_helper_stays_a_lookup(tmp_path):
    rs, _ = _run(FlaskAnalyzer, tmp_path, {
        "app.py": FLASK_HEAD + "from somelib import get_user\n"
                  "def guard(f):\n  @wraps(f)\n  def w(*a, **k):\n"
                  "    u = get_user(request.headers['X-Key'])\n    if not u:\n        abort(401)\n"
                  "    return f(*a, **k)\n  return w\n"
                  "@app.route('/a')\n@guard\ndef a(): return 'x'\n"})
    assert _state(rs) == "protected"


def test_len_argument_is_not_a_lookup(tmp_path):
    rs, _ = _run(FlaskAnalyzer, tmp_path, {
        "app.py": FLASK_HEAD + "import cache\n"
                  "def guard(f):\n  @wraps(f)\n  def w(*a, **k):\n"
                  "    k2 = request.headers.get('X-Key')\n    if not cache.get(len(k2)):\n        abort(401)\n"
                  "    return f(*a, **k)\n  return w\n"
                  "@app.route('/a')\n@guard\ndef a(): return 'x'\n"})
    assert _state(rs) == "unknown"


# -- 3: env directories and skipped-dir note --------------------------------------

def test_env_app_package_is_scanned(tmp_path):
    rs, _ = _run(FlaskAnalyzer, tmp_path, {
        "requirements.txt": "flask\n",
        "env/__init__.py": "",
        "env/web.py": "from flask import Flask\napp = Flask(__name__)\n@app.route('/a')\ndef a(): return 'x'\n"})
    assert "/a" in rs


def test_venv_shaped_env_is_skipped_and_named_in_note(tmp_path):
    clear_project_cache()
    make_tree(tmp_path, {
        "requirements.txt": "flask\n",
        "app.py": "from flask import Flask\napp = Flask(__name__)\n@app.route('/a')\ndef a(): return 'x'\n",
        "env/pyvenv.cfg": "home = x\n",
        "env/lib/site-packages/dep.py": "X = 1\n",
        "vendor/lib.py": "Y = 1\n"})
    p = get_project(tmp_path)
    assert p.module("dep") is None
    _, notes = project_level(tmp_path, "flask", ["flask"])
    joined = " ".join(notes)
    assert "env (1 file)" in joined and "vendor (1 file)" in joined


def test_skipped_note_lists_first_ten(tmp_path):
    clear_project_cache()
    files = {"app.py": "x = 1\n"}
    for i in range(12):
        files[f"d{i:02d}/.tox/m.py"] = "x = 1\n"
    make_tree(tmp_path, files)
    note = get_project(tmp_path).skipped_note()
    assert note.startswith("12 directories") and "and 2 more" in note
