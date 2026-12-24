from pathlib import Path
from pyfix import make_tree
from checks.py.project import get_project, clear_project_cache
from checks.py import env

def _proj(tmp_path, files):
    clear_project_cache()
    return get_project(make_tree(tmp_path, files))

def test_module_names_and_package_flag(tmp_path):
    p = _proj(tmp_path, {"app/__init__.py": "", "app/views.py": "def index(): pass\n"})
    assert p.module("app.views").is_package is False
    assert p.module("app").is_package is True

def test_src_layout_root(tmp_path):
    p = _proj(tmp_path, {"pyproject.toml": "", "src/pkg/__init__.py": "", "src/pkg/core.py": "X = 1\n"})
    assert p.module("pkg.core") is not None
    assert p.module("src.pkg.core") is not None  # alias from the target root

def test_manage_py_dir_is_source_root(tmp_path):
    p = _proj(tmp_path, {"backend/manage.py": "", "backend/shop/__init__.py": "", "backend/shop/views.py": ""})
    assert p.module("shop.views") is not None

def test_relative_import_binding_and_resolve(tmp_path):
    p = _proj(tmp_path, {
        "pkg/__init__.py": "from .auth import require_login\n",
        "pkg/auth.py": "def require_login(f):\n    return f\n",
        "pkg/views.py": "from . import auth as a\nfrom pkg import require_login as rl\n",
    })
    assert p.binding("pkg.views", "rl") == "pkg.require_login"
    assert p.resolve("pkg.views", "rl").qualname == "require_login"
    assert p.resolve("pkg.views", "a.require_login").module == "pkg.auth"

def test_external_names_qualify_but_do_not_resolve(tmp_path):
    p = _proj(tmp_path, {"m.py": "import requests as rq\nfrom flask import request\n"})
    assert p.resolve("m", "rq.get") is None
    assert p.qualify("m", "rq.get") == "requests.get"
    assert p.qualify("m", "request.args") == "flask.request.args"

def test_methods_indexed_with_class_prefix(tmp_path):
    p = _proj(tmp_path, {"s.py": "class Svc:\n    def find(self, x):\n        return x\n"})
    assert p.symbols("s")["Svc.find"].kind == "method"

def test_import_cycle_terminates(tmp_path):
    p = _proj(tmp_path, {"a.py": "from b import x\n", "b.py": "from a import x\n"})
    assert p.resolve("a", "x") is None

def test_unparsed_files_collected_and_venv_skipped(tmp_path):
    p = _proj(tmp_path, {"ok.py": "x = 1\n", "old.py": 'print "x"\n',
                         "env/lib/site-packages/dep.py": "y = 1\n", ".tox/t.py": "z = 1\n"})
    assert [pf.rel for pf in p.unparsed] == ["old.py"]
    assert {m.name for m in p.iter_modules()} == {"ok"}

def test_test_files_flagged_and_excluded_by_default(tmp_path):
    p = _proj(tmp_path, {"app.py": "", "tests/test_app.py": "", "conftest.py": ""})
    assert {m.name for m in p.iter_modules()} == {"app"}
    assert p.module("tests.test_app").is_test

def test_cache_is_per_root(tmp_path):
    root = make_tree(tmp_path, {"a.py": ""})
    clear_project_cache()
    assert get_project(root) is get_project(Path(str(root)))

def test_env_naming():
    assert env.is_dev_module("proj/settings/dev.py") and env.is_dev_module("settings_local.py")
    assert not env.is_dev_module("proj/settings/prod.py") and not env.is_dev_module("proj/settings.py")
    assert env.is_dev_class("DevelopmentConfig") and env.is_dev_class("TestingConfig")
    assert not env.is_dev_class("ProductionConfig")
    assert env.is_test_file("tests/test_x.py") and env.is_test_file("x_test.py") and env.is_test_file("conftest.py")

def test_unknown_module_and_star_import(tmp_path):
    p = _proj(tmp_path, {"a.py": "def f(): pass\n_p = 1\n", "b.py": "from a import *\n"})
    assert p.symbols("nope") == {}
    assert p.resolve("nope", "x") is None
    assert p.resolve("b", "f").module == "a"
    assert p.resolve("b", "_p") is None
    assert [m.name for m in p.iter_modules(include_tests=True)] == ["a", "b"]


def test_top_level_import_beats_function_local(tmp_path):
    p = _proj(tmp_path, {
        "a.py": "def helper(): pass\n", "b.py": "def helper(): pass\n",
        "m.py": "from a import helper\n\ndef f():\n    from b import helper\n    return helper\n",
    })
    assert p.binding("m", "helper") == "a.helper"
    assert p.resolve("m", "helper").module == "a"


def test_duplicate_module_name_kept_under_fallback(tmp_path):
    p = _proj(tmp_path, {"foo/__init__.py": "", "foo.py": "def g(): pass\n"})
    m = p.module_for_rel("foo.py")
    assert m is not None and m.name != "foo"
    assert "g" in p.symbols(m.name)
    assert p.module("foo").is_package is True


def test_known_library_star_import_binds_public_names(tmp_path):
    p = _proj(tmp_path, {
        "a.py": "from flask import *\nfrom flask_cors import *\nfrom flask_talisman import *\n"
                "from starlette.middleware.sessions import *\nfrom werkzeug.middleware.proxy_fix import *\n"
                "from django.utils.safestring import *\nfrom requests import *\n",
    })
    for local, want in (("Flask", "flask.Flask"), ("request", "flask.request"), ("CORS", "flask_cors.CORS"),
                        ("Talisman", "flask_talisman.Talisman"),
                        ("SessionMiddleware", "starlette.middleware.sessions.SessionMiddleware"),
                        ("ProxyFix", "werkzeug.middleware.proxy_fix.ProxyFix"),
                        ("mark_safe", "django.utils.safestring.mark_safe")):
        assert p.binding("a", local) == want
    assert p.binding("a", "get") is None  # not a library in the table


def test_library_star_table_yields_to_project_names(tmp_path):
    p = _proj(tmp_path, {
        "db.py": "session = object()\n",
        "a.py": "from flask import *\nfrom db import *\ndef abort(x): pass\n",
        "flask_cors.py": "def CORS(app): pass\n",
        "b.py": "from flask_cors import *\n",
    })
    assert p.resolve("a", "session").module == "db"
    assert p.qualify("a", "session") == "session"
    assert p.qualify("a", "abort") == "abort"
    assert p.binding("b", "CORS") is None
    assert p.resolve("b", "CORS").module == "flask_cors"
