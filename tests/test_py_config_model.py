import ast
import time

import pytest

from checks.py import config_model as cm
from checks.py.project import clear_project_cache, get_project
from pyfix import make_tree


@pytest.fixture(autouse=True)
def every_candidate_is_settings(monkeypatch):
    """These tests read values from bare settings files with no Django project around them. Which
    modules count as settings is tested in test_py_plan3_fixes."""
    from checks.py import config_model
    monkeypatch.setattr(config_model, "_proven_settings",
                        lambda p: {m.name for m in config_model._settings_candidates(p)})


def proj(tmp_path, files):
    clear_project_cache()
    make_tree(tmp_path, files)
    return get_project(tmp_path)


def rv(tmp_path, expr, pre=""):
    src = ("import os\nimport environ\nfrom datetime import timedelta\nfrom decouple import config\n"
           f"env = environ.Env()\n{pre}\nX = {expr}\n")
    p = proj(tmp_path, {"m.py": src})
    node = [s for s in p.module("m").pf.tree.body if isinstance(s, ast.Assign)][-1].value
    return cm.read_value(p, "m", node)


def settings(tmp_path, files):
    return {v.module: v for v in cm.django_settings(proj(tmp_path, files))}


# -- read_value ------------------------------------------------------------------------------


@pytest.mark.parametrize("expr,state,value", [
    ("True", "const", True),
    ('os.environ.get("D", "True")', "const", "True"),
    ('os.environ["D"]', "env", None),
    ('os.getenv("D")', "env", None),
    ('os.getenv("D", "0") == "1"', "const", False),
    ('bool(os.getenv("D", "False"))', "const", True),
    ('env.bool("D", default=False)', "const", False),
    ('config("D", default="False", cast=bool)', "const", False),
    ("get_flag()", "unknown", None),
    ("timedelta(days=31)", "const", 2678400),
    ('["*"] + extra()', "unknown", None),
])
def test_read_value_table(tmp_path, expr, state, value):
    v = rv(tmp_path, expr)
    assert v.state == state
    if state == "const":
        assert v.value == value and type(v.value) is type(value)
    if expr.startswith("config("):
        assert cm.truthy(v) is False


@pytest.mark.parametrize("expr,state,value", [
    ('os.getenv("X") or "default"', "const", "default"),
    ('os.getenv("X") == "1"', "const", False),
    ('os.getenv("X") != "1"', "const", True),
    ('not os.getenv("X")', "const", True),
    ('os.getenv("X") in ("a", "b")', "const", False),
    ('os.environ["X"] == "1"', "env", None),
    ('os.environ["X"] or "d"', "env", None),
    ('int(os.environ["X"])', "env", None),
    ('int(os.getenv("X"))', "env", None),
    ('bool(os.environ["X"])', "env", None),
    ('os.environ["X"].split(",")', "env", None),
    ('os.getenv("X").lower()', "env", None),
    ('int(os.environ["X"]) * 60', "env", None),
    ('os.environ["A"] == os.environ["B"]', "unknown", None),
    ('os.environ.get("X", "a,b").split(",")', "const", ["a", "b"]),
    ('os.environ.get("X", os.environ["Y"])', "unknown", None),
    ('os.environ.get(name, "dflt")', "const", "dflt"),
    ('"1" if os.getenv("A") == "1" else "b"', "const", "b"),
    ('1 if get() else 2', "unknown", None),
    ('bool("False")', "const", True),
    ('bool("")', "const", False),
    ('"0"', "const", "0"),
    ('"ON".lower()', "const", "on"),
    ('" a ".strip().upper()', "const", "A"),
    ('2 * 3 + 1', "const", 7),
    ('timedelta(hours=1, minutes=30)', "const", 5400),
    ('timedelta(days=1).total_seconds()', "const", 86400),
    ('"a" in ["a", "b"]', "const", True),
    ('{"a": 1}["a"]', "const", 1),
    ('f"x{1}"', "const", "x1"),
    ('env.bool("D")', "env", None),
    ('env("D")', "env", None),
    ('env("D", default="x")', "const", "x"),
    ('env.str("D", default="x")', "const", "x"),
    ('env.list("D", default=["a"])', "const", ["a"]),
    ('env.int("D", default=5)', "const", 5),
    ('config("D")', "env", None),
    ('config("D", default=False, cast=bool)', "const", False),
    ('config("D", default="1", cast=int)', "const", 1),
    ('2 ** 10000000', "unknown", None),
    ('"a" * 10000000', "unknown", None),
])
def test_read_value_policy(tmp_path, expr, state, value):
    v = rv(tmp_path, expr)
    assert v.state == state, v
    if state == "const":
        assert v.value == value and type(v.value) is type(value)


def test_container_with_unreadable_element_keeps_readable_ones(tmp_path):
    v = rv(tmp_path, '["a", get(), "b"]')
    assert v.state == "unknown" and v.value == ["a", "b"]
    v = rv(tmp_path, '{"k": 1, "z": get()}')
    assert v.state == "unknown" and v.value == {"k": 1}


def test_truthy():
    assert cm.truthy(cm.Value("const", "0")) is True
    assert cm.truthy(cm.Value("const", "False")) is True
    assert cm.truthy(cm.Value("const", "")) is False
    assert cm.truthy(cm.Value("const", [])) is False
    assert cm.truthy(cm.Value("env", cm.EnvRef("X"))) is None
    assert cm.truthy(cm.Value("unknown")) is None
    assert cm.truthy(cm.Value("absent")) is None


def test_names_resolve_across_modules_and_scopes(tmp_path):
    p = proj(tmp_path, {
        "base.py": "DEBUG = False\nHOSTS = ['a']\n",
        "m.py": ("from base import DEBUG, HOSTS\nimport base\nfrom base import HOSTS as H2\n"
                 "A = DEBUG\nB = base.DEBUG\nC = H2\n"
                 "class K:\n    LOCAL = 1\n    X = LOCAL + 1\n"
                 "def f():\n    DEBUG = True\n    return DEBUG\n"),
    })
    tree = p.module("m").pf.tree
    by = {s.targets[0].id: s.value for s in tree.body if isinstance(s, ast.Assign)}
    assert cm.read_value(p, "m", by["A"]).value is False
    assert cm.read_value(p, "m", by["B"]).value is False
    assert cm.read_value(p, "m", by["C"]).value == ["a"]
    k = [s for s in tree.body if isinstance(s, ast.ClassDef)][0]
    kx = [s for s in k.body if isinstance(s, ast.Assign)][-1].value
    assert cm.read_value(p, "m", kx).value == 2
    ret = [s for s in tree.body if isinstance(s, ast.FunctionDef)][0].body[-1].value
    assert cm.read_value(p, "m", ret).value is True  # the local binding, not the module one


def test_multiple_bindings_are_unknown_unless_they_agree(tmp_path):
    v = rv(tmp_path, "FLAG", "FLAG = True\nif get():\n    FLAG = False\n")
    assert v.state == "unknown"
    v = rv(tmp_path, "FLAG", "FLAG = True\nFLAG = True\n")
    assert v.state == "const" and v.value is True
    v = rv(tmp_path, "FLAG", "FLAG = True\nFLAG = False\n")
    assert v.state == "unknown"


def test_function_that_rebinds_a_global_makes_it_unknown(tmp_path):
    pre = "FLAG = False\ndef setup():\n    global FLAG\n    FLAG = True\nsetup()\n"
    assert rv(tmp_path, "FLAG", pre).state == "unknown"
    pre = "LIST = ['a']\ndef setup():\n    LIST.append('b')\nsetup()\n"
    assert rv(tmp_path, "LIST", pre).state == "unknown"


def test_self_reference_and_import_cycles_terminate(tmp_path):
    assert rv(tmp_path, "X2", "X2 = [1]\nX2 = X2 + [2]\nX2 = X2 + X2\n").state == "unknown"
    assert rv(tmp_path, "Y", "Y = Y + [1]\n").state == "unknown"
    assert rv(tmp_path, "P", "P = Q\nQ = P\n").state == "unknown"
    p = proj(tmp_path / "c", {"a.py": "from b import B\nA = B\n", "b.py": "from a import A\nB = A\n"})
    node = p.module("a").pf.tree.body[-1].value
    assert cm.read_value(p, "a", node).state == "unknown"


def test_deeply_nested_expression_does_not_crash(tmp_path):
    expr = " + ".join(["1"] * 3000)
    assert rv(tmp_path, expr).state == "unknown"  # past the nesting cap


# -- django settings --------------------------------------------------------------------------


def test_settings_chain_and_override(tmp_path):
    views = settings(tmp_path, {
        "proj/__init__.py": "", "proj/settings/__init__.py": "",
        "proj/settings/base.py": "DEBUG = True\nALLOWED_HOSTS = ['*']\n",
        "proj/settings/prod.py": "from .base import *\nDEBUG = False\n",
    })
    assert list(views) == ["proj.settings.prod"]
    v = views["proj.settings.prod"]
    assert v.complete and v.get("DEBUG").state == "const" and v.get("DEBUG").value is False
    assert v.get("ALLOWED_HOSTS").value == ["*"]
    assert v.get("DEBUG").file.endswith("prod.py") and v.get("DEBUG").line == 2
    assert v.get("NOPE").state == "absent" and v.get("NOPE").line == 1


def test_named_settings_module_is_included(tmp_path):
    views = settings(tmp_path, {
        "proj/__init__.py": "", "proj/settings/__init__.py": "",
        "proj/settings/base.py": "DEBUG = True\n",
        "proj/settings/prod.py": "from .base import *\nDEBUG = False\n",
        "wsgi.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'proj.settings.base')\n",
    })
    assert set(views) == {"proj.settings.prod", "proj.settings.base"}
    assert views["proj.settings.base"].get("DEBUG").value is True


def test_named_dev_module_is_not_a_view_and_leaves_remain(tmp_path):
    views = settings(tmp_path, {
        "proj/__init__.py": "", "proj/settings/__init__.py": "",
        "proj/settings/base.py": "DEBUG = False\n",
        "proj/settings/local.py": "from .base import *\nDEBUG = True\n",
        "manage.py": "import os\nos.environ['DJANGO_SETTINGS_MODULE'] = 'proj.settings.local'\n",
    })
    assert set(views) == {"proj.settings.base"}


def test_all_dev_settings_gives_no_view_and_a_note(tmp_path):
    p = proj(tmp_path, {"proj/__init__.py": "", "proj/settings/__init__.py": "",
                        "proj/settings/local.py": "DEBUG = True\n",
                        "proj/settings/dev.py": "DEBUG = True\n"})
    assert cm.django_settings(p) == []
    notes = cm.config_notes(p)
    assert len(notes) == 1 and "development module" in notes[0]


def test_dev_settings_skipped(tmp_path):
    views = settings(tmp_path, {"settings.py": "DEBUG = False\n", "settings_dev.py": "DEBUG = True\n",
                                "local_settings.py": "DEBUG = True\n"})
    assert set(views) == {"settings"}


def test_assignment_under_if_debug_ignored(tmp_path):
    v = settings(tmp_path, {"settings.py": (
        "import os\nDEBUG = os.environ['DEBUG'] == '1'\n"
        "if DEBUG:\n    ALLOWED_HOSTS = ['*']\n    SECRET = 'dev'\nelse:\n    SECRET = 'prod'\n"
        "if not DEBUG:\n    SECURE = True\n")})["settings"]
    assert v.get("ALLOWED_HOSTS").state == "absent"
    assert v.get("SECRET").value == "prod"
    assert v.get("SECURE").value is True


def test_if_debug_block_counts_when_debug_is_const_true(tmp_path):
    v = settings(tmp_path, {"settings.py": "DEBUG = True\nif DEBUG:\n    ALLOWED_HOSTS = ['*']\n"})["settings"]
    assert v.get("ALLOWED_HOSTS").value == ["*"]
    v = settings(tmp_path / "b", {"settings.py": "DEBUG = False\nif DEBUG:\n    ALLOWED_HOSTS = ['*']\n"})["settings"]
    assert v.get("ALLOWED_HOSTS").state == "absent"


def test_conflicting_branches_are_unknown(tmp_path):
    v = settings(tmp_path, {"settings.py": (
        "import os\nif os.environ['X'] == '1':\n    A = 1\n    B = 1\nelse:\n    A = 2\n    B = 1\n"
        "if get():\n    C = 1\n")})["settings"]
    assert v.get("A").state == "unknown"
    assert v.get("B").state == "const" and v.get("B").value == 1
    assert v.get("C").state == "unknown"  # may be absent


@pytest.mark.parametrize("src", [
    "from somelib.settings import *\n",
    "globals().update(x)\n",
    "import django_heroku\ndjango_heroku.settings(locals())\n",
])
def test_external_star_import_makes_view_incomplete(tmp_path, src):
    v = settings(tmp_path, {"settings.py": "DEBUG = False\n" + src})["settings"]
    assert v.complete is False
    assert v.get("DEBUG").state == "unknown"  # the call may have overridden it


@pytest.mark.parametrize("stmt", [
    "globals()['DEBUG'] = True",
    "setattr(sys.modules[__name__], 'DEBUG', True)",
    "locals().update(extra)",
    "vars().update(extra)",
    "exec(code)",
    "from somelib import *",
    "sys.modules[__name__].DEBUG = True",
    "globals().setdefault('A', 1)",
    "configure(globals())",
])
def test_dynamic_writes_never_leave_const_or_complete(tmp_path, stmt):
    v = settings(tmp_path, {"settings.py": f"import sys\nDEBUG = False\n{stmt}\n"})["settings"]
    assert v.complete is False
    assert v.get("DEBUG").state == "unknown"


def test_dynamic_write_in_function_makes_names_unknown(tmp_path):
    v = settings(tmp_path, {"settings.py": "DEBUG = False\ndef f():\n    globals()['DEBUG'] = True\nf()\n"})["settings"]
    assert v.get("DEBUG").state == "unknown" and v.complete is False


@pytest.mark.parametrize("stmt", [
    "MIDDLEWARE += extra()",
    "MIDDLEWARE.extend(more())",
    "MIDDLEWARE[0] = 'z'",
    "del MIDDLEWARE",
    "MIDDLEWARE = ['x'] + extra()",
    "try:\n    MIDDLEWARE = ['x']\nexcept Exception:\n    pass",
    "for i in x():\n    MIDDLEWARE = ['x']",
    "while get():\n    MIDDLEWARE = ['x']",
    "with ctx():\n    MIDDLEWARE = ['x']",
    "if get():\n    MIDDLEWARE = ['x']",
    "MIDDLEWARE.remove('zz')",
    "MIDDLEWARE.insert(f(), 'x')",
    "m = MIDDLEWARE\nm.append('x')",
    "if DEBUG:\n    MIDDLEWARE.append('x')",
    "MIDDLEWARE.pop()",
])
def test_mutating_forms_are_unknown_never_const_or_absent(tmp_path, stmt):
    v = settings(tmp_path, {"settings.py": f"MIDDLEWARE = ['a']\n{stmt}\n"})["settings"]
    assert v.get("MIDDLEWARE").state == "unknown", stmt


@pytest.mark.parametrize("stmt,expected", [
    ("MIDDLEWARE.append('x')", ["a", "x"]),
    ("MIDDLEWARE.insert(0, 'x')", ["x", "a"]),
    ("MIDDLEWARE.remove('a')", []),
    ("MIDDLEWARE.insert(-1, 'x')", ["x", "a"]),
    ("MIDDLEWARE.extend(['x', 'y'])", ["a", "x", "y"]),
    ("MIDDLEWARE.extend(('x',))", ["a", "x"]),
    ("MIDDLEWARE.append('x')\nMIDDLEWARE.insert(0, 'y')\nMIDDLEWARE.remove('a')", ["y", "x"]),
    ("if not DEBUG_OFF:\n    pass\nMIDDLEWARE.append('x')", ["a", "x"]),
    ("DEBUG = False\nif DEBUG:\n    MIDDLEWARE.append('x')", ["a"]),
])
def test_straight_line_list_changes_are_computed(tmp_path, stmt, expected):
    v = settings(tmp_path, {"settings.py": f"MIDDLEWARE = ['a']\n{stmt}\n"})["settings"].get("MIDDLEWARE")
    assert v.state == "const" and v.value == expected, stmt


def test_list_change_of_a_star_imported_list_is_computed(tmp_path):
    v = settings(tmp_path, {
        "base.py": "ALLOWED_HOSTS = []\n",
        "settings.py": "from base import *\nALLOWED_HOSTS.append('*')\n"})["settings"].get("ALLOWED_HOSTS")
    assert v.state == "const" and v.value == ["*"]


def test_two_modules_changing_the_same_star_imported_list_do_not_affect_each_other(tmp_path):
    views = settings(tmp_path, {
        "settings/__init__.py": "",
        "settings/base.py": "HOSTS = []\n",
        "settings/staging.py": "from .base import *\nHOSTS.append('a')\n",
        "settings/production.py": "from .base import *\nHOSTS.append('b')\n"})
    assert views["settings.staging"].get("HOSTS").value == ["a"]
    assert views["settings.production"].get("HOSTS").value == ["b"]


@pytest.mark.parametrize("stmt", ["MIDDLEWARE.append(os.environ['H'])",
                                  "MIDDLEWARE.extend([os.environ['H']])"])
def test_appending_an_environment_read_gives_a_partial_list(tmp_path, stmt):
    v = settings(tmp_path, {"settings.py": f"import os\nMIDDLEWARE = ['a']\n{stmt}\nMIDDLEWARE.append('z')\n"})["settings"]
    v = v.get("MIDDLEWARE")
    assert v.state == "unknown" and v.partial and v.full == ["a", cm.ENV_READ, "z"] and v.value == ["a", "z"]


@pytest.mark.parametrize("stmt", [
    "MIDDLEWARE.extend([*more()])",
    "MIDDLEWARE.append(*more())",
    "MIDDLEWARE.insert(True, 'x')",
    "MIDDLEWARE.clear()",
    "MIDDLEWARE.sort()",
    "MIDDLEWARE.reverse()",
    "del MIDDLEWARE[0]",
    "L = MIDDLEWARE\nMIDDLEWARE.append('x')",
    "def f():\n    MIDDLEWARE.append('x')",
    "for i in x():\n    MIDDLEWARE.append('x')",
    "try:\n    MIDDLEWARE.append('x')\nexcept Exception:\n    pass",
    "with ctx():\n    MIDDLEWARE.append('x')",
    "while get():\n    MIDDLEWARE.append('x')",
    "DEBUG = True\nif DEBUG:\n    MIDDLEWARE.append('x')",
    "MIDDLEWARE = build()\nMIDDLEWARE.append('x')",
])
def test_other_list_changes_stay_unknown(tmp_path, stmt):
    v = settings(tmp_path, {"settings.py": f"MIDDLEWARE = ['a']\n{stmt}\n"})["settings"].get("MIDDLEWARE")
    assert v.state == "unknown", stmt


def test_mutation_of_unbound_name_is_unknown_not_absent(tmp_path):
    for stmt in ("DATABASES['default'] = {'A': 1}", "INSTALLED_APPS.append('x')", "INSTALLED_APPS += ['x']"):
        v = settings(tmp_path / str(abs(hash(stmt))), {"settings.py": stmt + "\n"})["settings"]
        name = stmt.split("[")[0].split(".")[0].split(" ")[0]
        assert v.get(name).state == "unknown", stmt


def test_augmented_assign_is_computed_when_readable(tmp_path):
    v = settings(tmp_path, {
        "base.py": "INSTALLED_APPS = ['a']\n",
        "settings.py": "from base import *\nINSTALLED_APPS += ['b']\nX = ['q']\nX = X + ['r']\n"})["settings"]
    assert v.get("INSTALLED_APPS").value == ["a", "b"] and v.get("INSTALLED_APPS").state == "const"
    assert v.get("X").value == ["q", "r"]


def test_mutation_inside_a_called_function_is_unknown(tmp_path):
    v = settings(tmp_path, {"settings.py": "A = ['x']\ndef f():\n    A.append('y')\nf()\n"})["settings"]
    assert v.get("A").state == "unknown"


def test_names_imported_by_name_and_star_order(tmp_path):
    v = settings(tmp_path, {
        "base.py": "DEBUG = True\nSECRET = 'a'\n",
        "other.py": "SECRET = 'b'\nDEBUG = False\n",
        "settings.py": "from base import DEBUG\nfrom base import *\nSECRET = 'mine'\nfrom other import *\n"})["settings"]
    assert v.get("DEBUG").value is False  # the last write wins, in source order
    assert v.get("SECRET").value == "b"


def test_star_import_in_the_middle_overrides_earlier_assignments(tmp_path):
    v = settings(tmp_path, {"base.py": "DEBUG = True\n",
                            "settings.py": "DEBUG = False\nfrom base import *\n"})["settings"]
    assert v.get("DEBUG").value is True


def test_conditional_star_import_joins(tmp_path):
    v = settings(tmp_path, {"base.py": "DEBUG = True\nONLY = 1\n",
                            "settings.py": "DEBUG = False\nif get():\n    from base import *\n"})["settings"]
    assert v.get("DEBUG").state == "unknown" and v.get("ONLY").state == "unknown"


def test_try_except_local_settings_import_is_incomplete_when_unresolved(tmp_path):
    v = settings(tmp_path, {"settings.py": "DEBUG = False\ntry:\n    from missing_mod import *\nexcept ImportError:\n    pass\n"})["settings"]
    assert v.complete is False and v.get("DEBUG").state == "unknown"


def test_env_derived_setting_values(tmp_path):
    v = settings(tmp_path, {"settings.py": (
        "import os\nDEBUG = os.environ.get('DEBUG', 'False') == 'True'\nSECRET_KEY = os.environ['SECRET_KEY']\n"
        "HOSTS = os.environ.get('HOSTS', '*').split(',')\n")})["settings"]
    assert v.get("DEBUG").state == "const" and v.get("DEBUG").value is False
    assert v.get("SECRET_KEY").state == "env"
    assert v.get("HOSTS").value == ["*"]


def test_class_scoped_settings_and_functions_do_not_leak(tmp_path):
    v = settings(tmp_path, {"settings.py": "DEBUG = False\nclass C:\n    DEBUG = True\ndef f():\n    DEBUG = True\n"})["settings"]
    assert v.get("DEBUG").value is False


def test_settings_views_are_cached(tmp_path):
    p = proj(tmp_path, {"settings.py": "DEBUG = False\n"})
    a, b = cm.django_settings(p), cm.django_settings(p)
    assert a[0] is b[0]


def test_settings_performance_and_cache(tmp_path):
    files = {"settings/__init__.py": "", "settings/base.py": "\n".join(f"N{i} = {i}" for i in range(400))}
    for i in range(60):
        files[f"settings/s{i}.py"] = "from .base import *\n" + "\n".join(f"M{j} = N{j} + 1" for j in range(100))
    p = proj(tmp_path, files)
    t = time.time()
    views = cm.django_settings(p)
    cm.django_settings(p)
    assert time.time() - t < 5
    assert len(views) >= 60


# -- flask --------------------------------------------------------------------------------------


def flask(tmp_path, files):
    return {a.name: a for a in cm.flask_apps(proj(tmp_path, files))}


def test_flask_config_sources(tmp_path):
    apps = flask(tmp_path, {
        "cfg.py": ("class Base:\n    SECRET_KEY = 'k'\n    SESSION_COOKIE_SECURE = False\n"
                   "class Prod(Base):\n    SESSION_COOKIE_SECURE = True\n"
                   "class DevConfig(Base):\n    DEBUG = True\n    SESSION_COOKIE_SECURE = 'dev'\n"),
        "app.py": ("from flask import Flask\nimport cfg\nfrom cfg import Prod\n"
                   "app = Flask(__name__)\n"
                   "app.config['A'] = 1\n"
                   "app.config.update(B=2, C=3)\napp.config.update({'D': 4})\napp.config.from_mapping(E=5)\n"
                   "app.config.from_object(Prod)\n"
                   "app.config.from_object('cfg.Prod')\n"
                   "app.config.from_object(cfg.DevConfig)\n"
                   "app.secret_key = 'sk'\napp.debug = False\n"),
    })
    a = apps["app"]
    assert a.complete
    got = {k: v.value for k, v in a.values.items()}
    assert got["A"] == 1 and got["B"] == 2 and got["C"] == 3 and got["D"] == 4 and got["E"] == 5
    assert got["SESSION_COOKIE_SECURE"] is True  # inherited and overridden; DevConfig skipped
    assert got["SECRET_KEY"] == "sk" and got["DEBUG"] is False  # app.secret_key / app.debug
    assert a.values["A"].line == 5 and a.values["A"].file == "app.py"


def test_flask_from_envvar_is_incomplete_with_one_note(tmp_path):
    p = proj(tmp_path, {"app.py": ("from flask import Flask\napp = Flask(__name__)\napp.config['A'] = 1\n"
                                   "app.config.from_envvar('SETTINGS')\napp.config.from_pyfile('x.cfg')\n")})
    a = cm.flask_apps(p)[0]
    assert a.complete is False and a.values["A"].value == 1
    notes = cm.config_notes(p)
    assert len(notes) == 1 and "from_envvar" in notes[0] and "from_pyfile" in notes[0] and "app.py:4" in notes[0]


@pytest.mark.parametrize("stmt", [
    "app.config.update(**opts)", "app.config = x", "app.config.from_file('c.json', json.load)",
    "app.config.from_json('c.json')", "app.config.from_pyfile('c.py')", "app.config.from_prefixed_env()",
    "app.config.from_object(config[env_name])", "app.config.from_object(os.environ['C'])",
    "app.config.from_object(f'cfg.{name}')", "app.config.from_mapping(get())",
    "app.config[k] = 1", "app.config.clear()",
])
def test_flask_unreadable_config_forms_make_the_app_incomplete(tmp_path, stmt):
    apps = flask(tmp_path, {"app.py": f"import os, json\nfrom flask import Flask\napp = Flask(__name__)\n{stmt}\n"})
    assert apps["app"].complete is False


def test_flask_from_object_conditional_class_is_incomplete(tmp_path):
    apps = flask(tmp_path, {"app.py": (
        "from flask import Flask\nclass A:\n    X = 1\nclass B:\n    X = 2\n"
        "app = Flask(__name__)\ncfg = A if get() else B\napp.config.from_object(cfg)\n")})
    assert apps["app"].complete is False


def test_flask_dev_blocks_are_skipped(tmp_path):
    apps = flask(tmp_path, {"app.py": (
        "from flask import Flask\napp = Flask(__name__)\napp.config['ENV'] = get()\n"
        "if app.debug:\n    app.config['A'] = 'dev'\n"
        "if app.config['ENV'] == 'development':\n    app.config['B'] = 'dev'\n"
        "if os.environ.get('FLASK_ENV') == 'production':\n    app.config['C'] = 'prod'\n"
        "if __name__ == '__main__':\n    app.config['D'] = 'main'\n")})
    v = apps["app"].values
    assert "A" not in v and "B" not in v
    assert v["C"].state == "unknown" and v["D"].state == "unknown"


def test_flask_unreadable_condition_makes_value_unknown(tmp_path):
    apps = flask(tmp_path, {"app.py": (
        "from flask import Flask\napp = Flask(__name__)\nif get():\n    app.config['A'] = 1\n"
        "try:\n    app.config['B'] = 1\nexcept Exception:\n    pass\n")})
    assert apps["app"].values["A"].state == "unknown" and apps["app"].values["B"].state == "unknown"


def test_flask_factory_and_init_app(tmp_path):
    apps = flask(tmp_path, {
        "ext.py": "from flask_wtf.csrf import CSRFProtect\ncsrf = CSRFProtect()\n",
        "factory.py": ("from flask import Flask\nfrom ext import csrf\n"
                       "def create_app():\n    app = Flask(__name__)\n    app.config['SECRET_KEY'] = 's'\n"
                       "    csrf.init_app(app)\n    return app\n"),
    })
    a = apps["app"]
    assert "flask_wtf.csrf.CSRFProtect" in a.extensions
    assert a.values["SECRET_KEY"].value == "s" and a.values["SECRET_KEY"].state == "const"


def test_flask_extension_constructor_and_helper_with_app_parameter(tmp_path):
    apps = flask(tmp_path, {
        "setup.py": ("from flask_talisman import Talisman\nfrom flask_wtf.csrf import CSRFProtect\n"
                     "csrf = CSRFProtect()\n"
                     "def register(app):\n    csrf.init_app(app)\n    app.config['FROM_HELPER'] = 1\n"),
        "app.py": ("from flask import Flask\nfrom flask_talisman import Talisman\nfrom setup import register\n"
                   "app = Flask(__name__)\nTalisman(app)\nregister(app)\n"),
    })
    a = apps["app"]
    assert {"flask_talisman.Talisman", "flask_wtf.csrf.CSRFProtect"} <= set(a.extensions)
    assert a.values["FROM_HELPER"].value == 1 and a.complete


def test_two_flask_apps_do_not_share_config(tmp_path):
    p = proj(tmp_path, {
        "app.py": ("from flask import Flask\nfrom flask_wtf.csrf import CSRFProtect\n"
                   "a = Flask(__name__)\nb = Flask(__name__)\n"
                   "a.config['SECRET_KEY'] = 'a'\nb.config['SECRET_KEY'] = 'b'\nb.config['ONLY_B'] = 1\n"
                   "CSRFProtect(a)\n")})
    apps = {x.name: x for x in cm.flask_apps(p)}
    assert apps["a"].values["SECRET_KEY"].value == "a" and apps["b"].values["SECRET_KEY"].value == "b"
    assert "ONLY_B" not in apps["a"].values
    assert apps["a"].extensions and not apps["b"].extensions
    assert apps["a"].line != apps["b"].line


def test_flask_config_from_another_module_is_attributed(tmp_path):
    p = proj(tmp_path, {
        "extensions.py": "from flask import Flask\napp = Flask(__name__)\nother = Flask('o')\n",
        "wiring.py": "from extensions import app\napp.config['SECRET_KEY'] = 'x'\n",
    })
    apps = {a.name: a for a in cm.flask_apps(p)}
    assert apps["app"].values["SECRET_KEY"].state == "unknown"  # another module: may not run
    assert "SECRET_KEY" not in apps["other"].values  # never attached to the wrong app


def test_flask_unlinkable_current_app_write_marks_every_app_incomplete(tmp_path):
    apps = flask(tmp_path, {
        "a.py": "from flask import Flask\napp = Flask(__name__)\nother = Flask('o')\n",
        "b.py": "from flask import current_app\ndef f():\n    current_app.config['X'] = 1\n",
    })
    assert apps["app"].complete is False and apps["other"].complete is False
    assert apps["app"].values["X"].state == "unknown"  # the write may have added it to any app


def test_flask_helper_created_app_is_included(tmp_path):
    apps = flask(tmp_path, {
        "mk.py": "from flask import Flask\ndef make_app():\n    a = Flask(__name__)\n    a.config['K'] = 1\n    return a\n",
        "run.py": "from mk import make_app\napp = make_app()\napp.config['L'] = 2\n",
    })
    a = apps["a"]
    assert a.values["K"].value == 1 and a.values["L"].state == "unknown"  # run.py write may not apply


def test_flask_app_constructed_in_same_module_factory_call(tmp_path):
    apps = flask(tmp_path, {"app.py": (
        "from flask import Flask\nSECRET = 'abc'\n"
        "def create_app():\n    app = Flask(__name__)\n    app.config['SECRET_KEY'] = SECRET\n    return app\n"
        "app = create_app()\n")})
    assert apps["app"].values["SECRET_KEY"].value == "abc"


def test_flask_conditional_extension_makes_app_incomplete(tmp_path):
    apps = flask(tmp_path, {"app.py": (
        "from flask import Flask\nfrom flask_wtf.csrf import CSRFProtect\napp = Flask(__name__)\n"
        "if get():\n    CSRFProtect(app)\n")})
    a = apps["app"]
    assert a.complete is False and "flask_wtf.csrf.CSRFProtect" not in a.extensions


def test_flask_app_passed_to_unknown_function_is_incomplete(tmp_path):
    apps = flask(tmp_path, {"app.py": (
        "from flask import Flask\nimport thirdparty\napp = Flask(__name__)\nregistry.configure(app)\n")})
    assert apps["app"].complete is False


def test_flask_test_modules_are_not_apps(tmp_path):
    p = proj(tmp_path, {"tests/test_x.py": "from flask import Flask\napp = Flask(__name__)\n",
                        "app.py": "from flask import Flask\napp = Flask(__name__)\n"})
    assert [a.file for a in cm.flask_apps(p)] == ["app.py"]


# -- asgi ---------------------------------------------------------------------------------------


def asgi(tmp_path, files):
    return {a.name: a for a in cm.asgi_apps(proj(tmp_path, files))}


def test_asgi_apps_and_middleware(tmp_path):
    apps = asgi(tmp_path, {"main.py": (
        "from fastapi import FastAPI\nfrom starlette.applications import Starlette\n"
        "from starlette.middleware import Middleware\nfrom starlette.middleware.cors import CORSMiddleware\n"
        "from starlette.middleware.trustedhost import TrustedHostMiddleware\n"
        "app = FastAPI(title='t', docs_url=None, debug=True)\n"
        "app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)\n"
        "star = Starlette(debug=False, middleware=[Middleware(TrustedHostMiddleware, allowed_hosts=['a.example'])])\n"
        "@app.middleware('http')\nasync def mw(request, call_next):\n    return await call_next(request)\n")})
    a = apps["app"]
    assert a.kind == "fastapi" and a.complete
    assert a.kwargs["docs_url"].state == "const" and a.kwargs["docs_url"].value is None
    assert a.kwargs["debug"].value is True and a.kwargs["title"].value == "t"
    quals = {m.qualified: m for m in a.middleware}
    cors = quals["starlette.middleware.cors.CORSMiddleware"]
    assert cors.kwargs["allow_origins"].value == ["*"] and cors.line == 7
    assert "main.mw" in quals
    s = apps["star"]
    assert s.kind == "starlette" and s.complete
    assert s.middleware[0].qualified == "starlette.middleware.trustedhost.TrustedHostMiddleware"
    assert s.middleware[0].kwargs["allowed_hosts"].value == ["a.example"]


def test_asgi_kwargs_spread_is_incomplete(tmp_path):
    apps = asgi(tmp_path, {"main.py": "from fastapi import FastAPI\nopts = get()\napp = FastAPI(**opts)\n"})
    assert apps["app"].complete is False


def test_asgi_unreadable_middleware_is_incomplete(tmp_path):
    apps = asgi(tmp_path, {"main.py": (
        "from fastapi import FastAPI\nfrom starlette.middleware import Middleware\nmws = get()\n"
        "a = FastAPI(middleware=mws)\nb = FastAPI(middleware=[Middleware(*args)])\nc = FastAPI(middleware=[mk()])\n")})
    assert not apps["a"].complete and not apps["b"].complete and not apps["c"].complete


def test_asgi_middleware_on_app_from_another_module_or_factory(tmp_path):
    apps = asgi(tmp_path, {
        "core.py": "from fastapi import FastAPI\napp = FastAPI()\ndef build():\n    x = FastAPI()\n    return x\n",
        "wire.py": ("from core import app, build\nfrom starlette.middleware.cors import CORSMiddleware\n"
                    "app.add_middleware(CORSMiddleware, allow_origins=['*'])\n"
                    "y = build()\ny.add_middleware(CORSMiddleware, allow_origins=['b'])\n"),
    })
    assert apps["app"].middleware[0].kwargs["allow_origins"].value == ["*"]
    assert apps["x"].middleware[0].kwargs["allow_origins"].value == ["b"]
    assert apps["x"].complete and apps["app"].complete


def test_asgi_unlinkable_add_middleware_marks_every_app_incomplete(tmp_path):
    apps = asgi(tmp_path, {
        "a.py": "from fastapi import FastAPI\napp = FastAPI()\nsub = FastAPI()\n",
        "b.py": "def f(thing):\n    thing.add_middleware(M)\nf(get())\n",
        "c.py": "def g(app):\n    app.add_middleware(M)\n",
    })
    assert not apps["app"].complete and not apps["sub"].complete


def test_asgi_mounted_subapps_are_separate(tmp_path):
    apps = asgi(tmp_path, {"main.py": (
        "from fastapi import FastAPI\nfrom starlette.middleware.cors import CORSMiddleware\n"
        "app = FastAPI()\nsub = FastAPI()\nsub.add_middleware(CORSMiddleware, allow_origins=['*'])\n"
        "app.mount('/sub', sub)\n")})
    assert apps["app"].middleware == [] and apps["app"].complete
    assert len(apps["sub"].middleware) == 1


def test_asgi_helper_with_app_parameter(tmp_path):
    apps = asgi(tmp_path, {
        "mw.py": ("from starlette.middleware.cors import CORSMiddleware\n"
                  "def install(app):\n    app.add_middleware(CORSMiddleware, allow_origins=['*'])\n"),
        "main.py": "from fastapi import FastAPI\nfrom mw import install\napp = FastAPI()\ninstall(app)\nother = FastAPI()\n",
    })
    assert len(apps["app"].middleware) == 1 and apps["app"].complete
    assert apps["other"].middleware == [] and apps["other"].complete


def test_asgi_subclass_and_conditional_middleware(tmp_path):
    apps = asgi(tmp_path, {"main.py": (
        "from fastapi import FastAPI\nfrom starlette.middleware.cors import CORSMiddleware\n"
        "class My(FastAPI):\n    pass\napp = My()\n"
        "if get():\n    app.add_middleware(CORSMiddleware, allow_origins=['*'])\n")})
    a = apps["app"]
    assert a.kind == "fastapi" and a.complete is False and len(a.middleware) == 1


def test_asgi_test_modules_are_not_apps(tmp_path):
    p = proj(tmp_path, {"tests/test_a.py": "from fastapi import FastAPI\napp = FastAPI()\n",
                        "main.py": "from fastapi import FastAPI\napp = FastAPI()\n"})
    assert [a.file for a in cm.asgi_apps(p)] == ["main.py"]


def test_notes_empty_when_nothing_unreadable(tmp_path):
    p = proj(tmp_path, {"app.py": "from flask import Flask\napp = Flask(__name__)\n", "settings.py": "DEBUG = False\n"})
    assert cm.config_notes(p) == []


def test_no_app_projects_do_not_walk_functions(tmp_path):
    p = proj(tmp_path, {"a.py": "def f():\n    return 1\n"})
    assert cm.flask_apps(p) == [] and cm.asgi_apps(p) == []


# -- aliasing, other forms, owner note ------------------------------------------------------------


def test_in_place_change_through_an_alias_makes_every_holder_unknown(tmp_path):
    v = settings(tmp_path, {"settings.py": "BASE = ['a']\nMIDDLEWARE = BASE\nMIDDLEWARE.append('b')\nOTHER = ['x']\n"})["settings"]
    assert v.get("MIDDLEWARE").state == "unknown" and v.get("BASE").state == "unknown"
    assert v.get("OTHER").value == ["x"]


def test_in_place_change_of_an_imported_container_reaches_the_source(tmp_path):
    views = settings(tmp_path, {
        "base.py": "HOSTS = ['a']\n",
        "settings.py": "from base import HOSTS\nHOSTS.append('b')\n",
        "prod.py": "from base import *\n",
    })
    assert views["settings"].get("HOSTS").state == "unknown"


def test_django_configurations_class_settings_make_the_view_incomplete(tmp_path):
    v = settings(tmp_path, {"settings.py": "from configurations import Configuration\nclass Base(Configuration):\n    DEBUG = False\n"})["settings"]
    assert v.complete is False


def test_env_switch_star_import_follows_production(tmp_path):
    views = settings(tmp_path, {
        "settings/__init__.py": "import os\nif os.environ.get('ENV') == 'dev':\n    from .dev import *\nelse:\n    from .prod import *\n",
        "settings/dev.py": "DEBUG = True\n", "settings/prod.py": "DEBUG = False\n"})
    assert views["settings"].get("DEBUG").state == "unknown" and views["settings"].complete is False


def test_asgi_decorator_middleware_on_linked_and_unlinked_apps(tmp_path):
    apps = asgi(tmp_path, {
        "core.py": "from fastapi import FastAPI\napp = FastAPI()\ndef build():\n    return FastAPI()\n",
        "wire.py": ("from core import app\n@app.middleware('http')\nasync def mw(request, call_next):\n    return await call_next(request)\n"),
    })
    assert [m.qualified for m in apps["app"].middleware] == ["wire.mw"] and apps["app"].complete
    apps = asgi(tmp_path / "x", {
        "core.py": "from fastapi import FastAPI\napp = FastAPI()\nother = FastAPI()\n",
        "wire.py": "def f(thing):\n    @thing.middleware('http')\n    async def mw(r, n):\n        return await n(r)\nf(get())\n",
    })
    assert not apps["app"].complete and not apps["other"].complete


def test_asgi_app_constructed_in_an_argument_is_found(tmp_path):
    apps = asgi(tmp_path, {"main.py": "from fastapi import FastAPI\nfrom starlette.routing import Mount\nroutes = [Mount('/x', app=FastAPI())]\n"})
    assert len(apps) == 1


def test_owner_emits_the_config_note_and_a_crash_is_recorded(tmp_path, monkeypatch):
    from languages import python as _py
    from languages.python.flask_analyzer import FlaskAnalyzer
    clear_project_cache()
    make_tree(tmp_path, {"app.py": "from flask import Flask\napp = Flask(__name__)\napp.config.from_envvar('S')\n"})
    a = FlaskAnalyzer(tmp_path)
    a.peer_frameworks = [a.framework]
    notes = [n for r in _py.postprocess([a.analyze()]) for n in r.notes]
    assert sum("from_envvar" in n for n in notes) == 1

    def boom(project):
        raise RuntimeError("x")
    clear_project_cache()
    monkeypatch.setattr(cm, "config_notes", boom)
    a = FlaskAnalyzer(tmp_path)
    a.peer_frameworks = [a.framework]
    notes = [n for r in _py.postprocess([a.analyze()]) for n in r.notes]
    assert any("boom" in n for n in notes)


def test_comparing_two_environment_reads_is_unknown(tmp_path):
    assert rv(tmp_path, 'os.getenv("A") == os.getenv("B")').state == "unknown"
    assert rv(tmp_path, 'os.environ["A"] + os.environ["B"]').state == "unknown"


def test_config_readers_in_test_modules_are_not_noted(tmp_path):
    p = proj(tmp_path, {"app.py": "from flask import Flask\napp = Flask(__name__)\n",
                        "tests/test_a.py": "from flask import Flask\napp = Flask(__name__)\napp.config.from_envvar('X')\n"})
    assert cm.config_notes(p) == []


def test_conditional_star_import_makes_the_view_incomplete(tmp_path):
    v = settings(tmp_path, {"base.py": "A = 1\n", "settings.py": "if get():\n    from base import *\n"})["settings"]
    assert v.complete is False
    v = settings(tmp_path / "t", {"base.py": "A = 1\n", "settings.py": "try:\n    from base import *\nexcept ImportError:\n    pass\n"})["settings"]
    assert v.complete is False
    v = settings(tmp_path / "u", {"base.py": "A = 1\n", "settings.py": "from base import *\n"})["settings"]
    assert v.complete is True


def test_flask_write_through_a_loop_variable_marks_apps_incomplete(tmp_path):
    apps = flask(tmp_path, {"app.py": (
        "from flask import Flask\na = Flask('a')\nb = Flask('b')\n"
        "for x in (a, b):\n    x.config['K'] = 1\n")})
    assert apps["a"].complete is False and apps["b"].complete is False
    assert apps["a"].values["K"].state == "unknown"  # a write through a loop variable may reach either app


def test_flask_unlinkable_writes_only_flag_when_the_receiver_could_be_an_app(tmp_path):
    apps = flask(tmp_path, {"app.py": (
        "from flask import Flask\napp = Flask(__name__)\n"
        "class Plain:\n    def __init__(self):\n        self.config = {}\n        self.config['k'] = 1\n        self.debug = True\n"),
    })
    assert apps["app"].complete is True
    apps = flask(tmp_path / "s", {"app.py": (
        "from flask import Flask\napp = Flask(__name__)\n"
        "class Mine(Flask):\n    def setup(self):\n        self.config['k'] = 1\n")})
    assert apps["app"].complete is False


def test_flask_helper_called_for_two_apps_keeps_them_apart(tmp_path):
    apps = flask(tmp_path, {"app.py": (
        "from flask import Flask\na = Flask('a')\nb = Flask('b')\n"
        "def conf(app, key):\n    app.config['SECRET_KEY'] = key\n"
        "conf(a, 'one')\nconf(b, key='two')\nalias = a\nalias.config['ONLY_A'] = 1\n")})
    assert apps["a"].values["SECRET_KEY"].value == "one" and apps["b"].values["SECRET_KEY"].value == "two"
    assert apps["a"].values["ONLY_A"].value == 1 and "ONLY_A" not in apps["b"].values


# -- fix round 1, step 1: failures, cycles, size caps -----------------------------------------------


def test_cyclic_class_bases_do_not_crash_and_leave_the_app_incomplete(tmp_path):
    apps = flask(tmp_path, {"app.py": ("from flask import Flask\nclass A(B): pass\nclass B(A): pass\n"
                                       "app = Flask('x')\napp.config.from_object(A)\n")})
    assert apps["app"].complete is False


def _failing_once(monkeypatch):
    real = cm._HANDLERS[ast.Assign]
    state = {"n": 0}

    def flaky(self, s):
        state["n"] += 1
        if state["n"] == 1:
            raise RuntimeError("boom")
        return real(self, s)
    monkeypatch.setitem(cm._HANDLERS, ast.Assign, flaky)


@pytest.mark.parametrize("api", ["django_settings", "flask_apps", "asgi_apps", "config_notes", "read_value"])
def test_a_failure_is_never_cached_as_success(tmp_path, monkeypatch, api):
    files = {"settings.py": "DEBUG = False\n", "app.py": "from flask import Flask\napp = Flask(__name__)\n"}
    p = proj(tmp_path, files)
    _failing_once(monkeypatch)
    call = (lambda: cm.read_value(p, "settings", p.module("settings").pf.tree.body[0].value)) \
        if api == "read_value" else (lambda: getattr(cm, api)(p))
    with pytest.raises(RuntimeError):
        call()
    for other in ("django_settings", "flask_apps", "asgi_apps", "config_notes"):
        with pytest.raises(RuntimeError):
            getattr(cm, other)(p)  # the same error for every later caller, never partial data
    with pytest.raises(RuntimeError):
        call()


def timed(fn, limit):
    t = time.time()
    r = fn()
    assert time.time() - t < limit
    return r


def test_string_and_list_doubling_is_capped(tmp_path):
    src = "A = 'x'\n" + "A = A + A\n" * 40
    v = settings(tmp_path, {"proj/__init__.py": "", "proj/settings.py": src})
    assert timed(lambda: v["proj.settings"].get("A"), 2).state == "unknown"
    src = "A = [0]\n" + "A = A * 3\n" * 40 + "B = [*A, *A]\n" * 1
    v = timed(lambda: settings(tmp_path / "b", {"settings.py": src})["settings"], 3)
    assert v.get("A").state == "unknown" and v.get("B").state == "unknown"
    src = "A = {}\nA = {**A, 'k': 1}\n" + "A = {**A, **A}\n" * 40
    assert timed(lambda: settings(tmp_path / "c", {"settings.py": src})["settings"], 3).get("A").state == "const"


def test_nested_doubling_and_deep_nesting_are_capped(tmp_path):
    src = "A = [1]\n" + "A = [A, A]\n" * 40
    assert timed(lambda: settings(tmp_path, {"settings.py": src})["settings"], 3).get("A").state == "unknown"
    src = "A = " + "[" * 150 + "]" * 150 + "\n"
    assert timed(lambda: settings(tmp_path / "d", {"settings.py": src})["settings"], 3).get("A").state == "unknown"
    src = "A = 1\n" + "".join("    " * i + f"if get{i}():\n" for i in range(60)) + "    " * 60 + "A = 2\n"
    assert timed(lambda: settings(tmp_path / "e", {"settings.py": src})["settings"], 3).get("A").state == "unknown"


def test_join_replace_and_fstring_are_capped(tmp_path):
    for i, expr in enumerate(['",".join(L)', "S.replace('', 'abcdefghij')", "f'{S}{S}{S}'", "S * 100000"]):
        v = timed(lambda: rv(tmp_path / str(i), expr, "S = 'x' * 9000\nL = [S] * 5000\n"), 2)
        assert v.state == "unknown", expr


def test_many_calls_of_a_long_helper_are_bounded(tmp_path):
    src = ("from flask import Flask\napp = Flask(__name__)\ndef h(a):\n"
           + "".join(f"    z{i} = a + {i}\n" for i in range(200)) + "    return a\n"
           + "".join(f"V{i} = h({i})\n" for i in range(2000)))
    p = proj(tmp_path, {"app.py": src})
    timed(lambda: cm.flask_apps(p), 2)


# -- fix round 1, step 2: receiver linking (findings 3 and 5) ---------------------------------------


def test_flask_config_alias_is_linked(tmp_path):
    apps = flask(tmp_path, {"app.py": (
        "from flask import Flask\napp = Flask(__name__)\nconfig = app.config\nconfig['DEBUG'] = True\n"
        "cfg = app.config\ncfg.update(SECRET_KEY='x')\n")})
    a = apps["app"]
    assert a.complete and a.values["DEBUG"].value is True and a.values["SECRET_KEY"].value == "x"


def test_flask_config_passed_to_a_helper(tmp_path):
    apps = flask(tmp_path, {"app.py": (
        "from flask import Flask\napp = Flask(__name__)\nother = Flask('o')\n"
        "def setup(cfg):\n    cfg['DEBUG'] = True\nsetup(app.config)\n")})
    assert apps["app"].complete and apps["app"].values["DEBUG"].value is True
    assert "DEBUG" not in apps["other"].values
    apps = flask(tmp_path / "x", {"app.py": (
        "from flask import Flask\nimport thirdparty\napp = Flask(__name__)\nregistry.load(app.config)\n")})
    assert apps["app"].complete is False


def test_flask_app_held_on_self_is_linked_in_every_method(tmp_path):
    apps = flask(tmp_path, {"app.py": (
        "from flask import Flask\nclass Holder:\n"
        "    def later(self):\n        self.app.config['LATER'] = 1\n"
        "    def __init__(self):\n        self.app = Flask(__name__)\n        self.app.config['DEBUG'] = True\n")})
    (a,) = apps.values()
    assert a.complete and a.values["DEBUG"].value is True


def test_self_config_is_exempt_only_when_the_class_holds_no_app(tmp_path):
    apps = flask(tmp_path, {"app.py": (
        "from flask import Flask\napp = Flask(__name__)\n"
        "class Holder:\n    def __init__(self):\n        self.app = Flask('h')\n    def go(self):\n        self.config['x'] = 1\n")})
    assert all(a.complete is False for a in apps.values())
    apps = flask(tmp_path / "p", {"app.py": (
        "from flask import Flask\napp = Flask(__name__)\nclass Plain:\n    def go(self):\n        self.config['x'] = 1\n")})
    assert apps["app"].complete is True


def test_asgi_app_held_on_self(tmp_path):
    apps = asgi(tmp_path, {"main.py": (
        "from fastapi import FastAPI\nfrom starlette.middleware.cors import CORSMiddleware\nclass H:\n"
        "    def __init__(self):\n        self.app = FastAPI()\n        self.app.debug = True\n"
        "    def more(self):\n        self.app.add_middleware(CORSMiddleware, allow_origins=['*'])\n")})
    (a,) = apps.values()
    assert a.complete and a.kwargs["debug"].value is True and len(a.middleware) == 1
    apps = asgi(tmp_path / "u", {"main.py": (
        "from fastapi import FastAPI\napp = FastAPI()\nclass H:\n    def go(self, thing):\n        thing.app.debug = True\n")})
    assert apps["app"].complete is False


def test_asgi_wrapping_middleware_is_recorded(tmp_path):
    apps = asgi(tmp_path, {"main.py": (
        "from fastapi import FastAPI\nfrom starlette.middleware.cors import CORSMiddleware\n"
        "from starlette.middleware.trustedhost import TrustedHostMiddleware\n"
        "app = FastAPI()\nCORSMiddleware(app, allow_origins=['*'])\n"
        "wrapped = TrustedHostMiddleware(app, allowed_hosts=['a.example'])\n"
        "wrapped.add_middleware(CORSMiddleware)\n")})
    a = apps["app"]
    quals = {m.qualified: m for m in a.middleware}
    assert quals["starlette.middleware.cors.CORSMiddleware"].kwargs["allow_origins"].value == ["*"]
    assert quals["starlette.middleware.trustedhost.TrustedHostMiddleware"].kwargs["allowed_hosts"].value == ["a.example"]
    assert len(a.middleware) == 2  # the call on the wrapper is not a call on the app
    apps = asgi(tmp_path / "w", {"main.py": (
        "from fastapi import FastAPI\nfrom starlette.middleware.cors import CORSMiddleware\n"
        "app = FastAPI()\napp = CORSMiddleware(app, *extra)\n")})
    assert list(apps.values())[0].complete is False


# -- fix round 1, step 3: findings 4 and 7 ---------------------------------------------------------


def test_reads_in_the_same_module_respect_names_a_function_rebinds_or_mutates(tmp_path):
    v = settings(tmp_path, {"settings.py": (
        "DEBUG = False\nSECURE = not DEBUG\nCOPY = DEBUG\n"
        "A = ['a']\nB = list(A)\nC = A + []\nD = A\n"
        "def configure():\n    global DEBUG\n    DEBUG = True\n    A.append('*')\nconfigure()\n")})["settings"]
    for name in ("DEBUG", "SECURE", "COPY", "A", "B", "C", "D"):
        assert v.get(name).state == "unknown", name


def test_attribute_write_to_a_class_makes_that_name_unknown(tmp_path):
    cfg = "class C:\n    DEBUG = False\n    KEEP = 1\n"
    for i, body in enumerate([
        "C.DEBUG = True\napp.config.from_object(C)\n",
        "app.config.from_object(C)\nC.DEBUG = True\n",
        "setattr(C, 'DEBUG', True)\napp.config.from_object(C)\n",
        "C.NEW = True\napp.config.from_object(C)\n",
    ]):
        apps = flask(tmp_path / str(i), {"cfg.py": cfg, "app.py": (
            "from flask import Flask\nfrom cfg import C\napp = Flask(__name__)\n" + body)})
        a = apps["app"]
        name = "NEW" if "NEW" in body else "DEBUG"
        assert a.values[name].state == "unknown", body
        assert a.values["KEEP"].value == 1


def test_attribute_write_to_a_class_from_another_module_and_inheritance(tmp_path):
    apps = flask(tmp_path, {
        "cfg.py": "class Base:\n    DEBUG = False\nclass C(Base):\n    X = 1\n",
        "patch.py": "from cfg import Base\nBase.DEBUG = True\n",
        "app.py": "from flask import Flask\nfrom cfg import C\napp = Flask(__name__)\napp.config.from_object(C)\n"})
    assert apps["app"].values["DEBUG"].state == "unknown"


def test_unreadable_setattr_on_a_class_makes_the_app_incomplete(tmp_path):
    apps = flask(tmp_path, {"app.py": (
        "from flask import Flask\nclass C:\n    DEBUG = False\nsetattr(C, name(), 1)\n"
        "app = Flask(__name__)\napp.config.from_object(C)\n")})
    assert apps["app"].complete is False and apps["app"].values["DEBUG"].state == "unknown"


def test_attribute_write_to_a_module_makes_that_name_unknown(tmp_path):
    for i, extra in enumerate(["import conf\nconf.DEBUG = True\napp.config.from_object(conf)\n",
                               "import conf\nconf.DEBUG = True\napp.config.from_object('conf')\n",
                               "import conf\napp.config.from_object('conf')\nconf.DEBUG = True\n"]):
        apps = flask(tmp_path / str(i), {"conf.py": "DEBUG = False\nKEEP = 1\n", "app.py": (
            "from flask import Flask\napp = Flask(__name__)\n" + extra)})
        assert apps["app"].values["DEBUG"].state == "unknown", extra
        assert apps["app"].values["KEEP"].value == 1


def test_attribute_write_to_a_module_before_a_star_import(tmp_path):
    for i, body in enumerate(["import base\nbase.DEBUG = True\nfrom base import *\n",
                              "from base import *\nimport base\nbase.DEBUG = True\n",
                              "from base import DEBUG\nimport base\nbase.DEBUG = True\n"]):
        v = settings(tmp_path / str(i), {"base.py": "DEBUG = False\nKEEP = 1\n", "settings.py": body})["settings"]
        assert v.get("DEBUG").state == "unknown", body
    v = settings(tmp_path / "w", {"base.py": "DEBUG = False\n",
                                  "settings.py": "import base\nsetattr(base, name(), 1)\nfrom base import *\n"})["settings"]
    assert v.complete is False and v.get("DEBUG").state == "unknown"


# -- fix round 1, step 4: findings 1 and 2, ruling B ------------------------------------------------


def _setting(tmp_path, files, name="DEBUG"):
    return settings(tmp_path, files)["settings"].get(name)


@pytest.mark.parametrize("call,state,value", [
    ('env("DEBUG")', "const", True),
    ('env.bool("DEBUG")', "const", True),
    ('env.bool("DEBUG", default=False)', "const", False),
    ('env.bool("OTHER")', "env", None),
    ('env("OTHER", default="x")', "const", "x"),
    ('env.bool(name())', "unknown", None),
])
def test_django_environ_scheme_defaults(tmp_path, call, state, value):
    v = _setting(tmp_path, {"settings.py": f"import environ\nenv = environ.Env(DEBUG=(bool, True), PLAIN=bool)\nDEBUG = {call}\n"})
    assert v.state == state
    if state == "const":
        assert v.value == value


def test_django_environ_scheme_from_another_module_and_unreadable_schemes(tmp_path):
    v = _setting(tmp_path, {"envs.py": "import environ\nenv = environ.Env(DEBUG=(bool, True))\n",
                            "settings.py": "from envs import env\nDEBUG = env.bool('DEBUG')\n"})
    assert v.state == "const" and v.value is True
    for i, scheme in enumerate(["**opts", "DEBUG=(bool, get())", "DEBUG=get()"]):
        v = _setting(tmp_path / str(i), {"settings.py": f"import environ\nenv = environ.Env({scheme})\nDEBUG = env('DEBUG')\n"})
        assert v.state == "unknown", scheme
    v = _setting(tmp_path / "p", {"settings.py": "import environ\nenv = environ.Env(PLAIN=bool)\nDEBUG = env('DEBUG')\n"})
    assert v.state == "env" and v.optional is False


def test_values_the_code_writes_into_the_environment(tmp_path):
    base = "import os\n"
    cases = [
        ("os.environ.setdefault('D', 'True')\nDEBUG = os.environ['D']\n", "const", "True"),
        ("os.environ.setdefault('D', 'True')\nDEBUG = os.getenv('D')\n", "const", "True"),
        ("os.environ['D'] = 'x'\nDEBUG = os.environ.get('D', 'd')\n", "const", "x"),
        ("DEBUG = os.environ['D']\nos.environ.setdefault('D', 'True')\n", "unknown", None),
        ("if get():\n    os.environ['D'] = 'x'\nDEBUG = os.environ['D']\n", "unknown", None),
        ("def f():\n    os.environ['D'] = 'x'\nDEBUG = os.environ.get('D', 'd')\n", "unknown", None),
        ("os.environ.update(D='1')\nDEBUG = os.environ.get('D', 'd')\n", "const", "1"),
        ("os.putenv('D', '1')\nDEBUG = os.environ.get('D', 'd')\n", "unknown", None),
        ("os.environ[name()] = 'x'\nDEBUG = os.environ.get('Z', 'd')\n", "unknown", None),
        ("os.environ.update(extra())\nDEBUG = os.getenv('Z', 'd')\n", "unknown", None),
        ("os.environ['Q'] = 'x'\nDEBUG = os.environ.get('Z', 'd')\n", "const", "d"),
        ("os.environ['Q'] = 'x'\nDEBUG = os.environ.get(name(), 'd')\n", "unknown", None),
    ]
    for i, (body, state, value) in enumerate(cases):
        v = _setting(tmp_path / str(i), {"settings.py": base + body})
        assert (v.state, v.value) == (state, value), body


def test_environment_writes_in_another_module_count(tmp_path):
    files = {"wsgi.py": "import os\nos.environ.setdefault('DEBUG_FLAG', 'True')\n",
             "settings.py": "import os\nDEBUG = os.environ.get('DEBUG_FLAG', 'False')\nOTHER = os.environ.get('NOT_WRITTEN', 'x')\n"}
    v = settings(tmp_path, files)["settings"]
    assert v.get("DEBUG").state == "unknown" and v.get("OTHER").value == "x"
    files["manage.py"] = "import os\nos.environ[key()] = 'x'\n"
    v = settings(tmp_path / "w", files)["settings"]
    assert v.get("OTHER").state == "unknown"


def test_decouple_and_environ_reads_of_a_written_key_are_unknown(tmp_path):
    v = settings(tmp_path, {"settings.py": (
        "import os, environ\nfrom decouple import config\nenv = environ.Env()\nos.environ['D'] = 'True'\n"
        "A = config('D', default=False, cast=bool)\nB = env.bool('D', default=False)\n")})["settings"]
    assert v.get("A").state == "unknown" and v.get("B").state == "unknown"


def test_optional_environment_reads(tmp_path):
    cases = [
        ('os.getenv("X")', "env", True), ('os.environ.get("X")', "env", True), ('os.environ.get("X", None)', "env", True),
        ('os.environ["X"]', "env", False), ('int(os.getenv("X"))', "env", False),
        ('os.getenv("A") or os.getenv("B")', "env", True), ('config("X", default=None)', "env", True),
        ('env("X", default=None)', "env", True), ('env("X")', "env", False), ('config("X")', "env", False),
        ('bool(os.getenv("X"))', "const", False),
    ]
    for expr, state, optional in cases:
        v = rv(tmp_path / str(abs(hash(expr))), expr)
        assert (v.state, v.optional) == (state, optional if state == "env" else False), expr
    v = rv(tmp_path / "copy", "Y", "Y = os.getenv('X')\n")
    assert v.state == "env" and v.optional is True


# -- fix round 1, step 5: rulings A and C ------------------------------------------------------------


def test_unconditional_dev_import_is_followed(tmp_path):
    for i, body in enumerate(["from settings_dev import *\n", "from settings_dev import DEBUG\n"]):
        v = settings(tmp_path / str(i), {"settings_dev.py": "DEBUG = True\n",
                                         "settings.py": "DEBUG = False\n" + body})["settings"]
        assert v.get("DEBUG").value is True and v.complete is True, body


def test_conditional_dev_import_is_not_applied_but_incomplete(tmp_path):
    for i, body in enumerate(["try:\n    from settings_dev import *\nexcept ImportError:\n    pass\n",
                              "if get():\n    from settings_dev import *\n",
                              "try:\n    from settings_dev import DEBUG\nexcept ImportError:\n    pass\n",
                              "for x in y():\n    from settings_dev import DEBUG\n"]):
        v = settings(tmp_path / str(i), {"settings_dev.py": "DEBUG = True\n",
                                         "settings.py": "DEBUG = False\n" + body})["settings"]
        assert v.get("DEBUG").value is False and v.complete is False, body


def test_only_the_listed_guards_are_dev_only(tmp_path):
    v = settings(tmp_path, {"settings.py": (
        "import os, sys\nfrom django.conf import settings as dj\nDEBUG = os.environ['D'] == '1'\n"
        "if DEBUG:\n    A = 'dev'\n"
        "if 'test' in sys.argv:\n    B = 'dev'\n"
        "if dj.DEBUG:\n    C = 'dev'\n"
        "if __name__ == '__main__':\n    D = 'main'\n"
        "if os.environ.get('ENV') == 'production':\n    E = 'prod'\n"
        "if os.environ.get('MODE') == 'development':\n    F = 'dev'\n"
        "if TESTING:\n    G = 'dev'\n"
        "if not DEBUG:\n    H = 'prod'\n")})["settings"]
    for name in ("A", "B", "C"):
        assert v.get(name).state == "absent", name
    assert v.get("H").value == "prod"
    for name in ("D", "E", "F", "G"):
        assert v.get(name).state == "unknown", name


def test_flask_dev_guards(tmp_path):
    apps = flask(tmp_path, {"app.py": (
        "from flask import Flask\napp = Flask(__name__)\napp.config['ENV'] = get()\n"
        "if app.debug:\n    app.config['A'] = 'dev'\n"
        "if app.config['ENV'] == 'development':\n    app.config['B'] = 'dev'\n"
        "if app.config['ENV'] != 'development':\n    app.config['C'] = 'prod'\n"
        "if app.config['DEBUG']:\n    app.config['D'] = 'x'\n"
        "if app.config['ENV'] == 'staging':\n    app.config['E'] = 'x'\n")})
    v = apps["app"].values
    assert "A" not in v and "B" not in v and v["C"].value == "prod"
    assert v["D"].state == "unknown" and v["E"].state == "unknown"


# -- fix round 1, step 6: probes that still came back too certain ------------------------------------


@pytest.mark.parametrize("expr,pre", [
    ("bool(0)", "def bool(x):\n    return True\n"),
    ("bool(0)", "bool = lambda x: True\n"),
    ("config('D', default='False', cast=bool)", "def config(*a, **k):\n    return True\n"),
    ("int('1')", "from os.path import join as int\n"),
])
def test_a_shadowed_builtin_or_library_name_is_not_the_library(tmp_path, expr, pre):
    assert rv(tmp_path, expr, pre).state == "unknown"


def test_flask_config_reached_through_getattr(tmp_path):
    apps = flask(tmp_path, {"app.py": (
        "from flask import Flask\napp = Flask(__name__)\ngetattr(app, 'config')['DEBUG'] = True\n"
        "getattr(app, 'config').update(SECRET_KEY='x')\n")})
    a = apps["app"]
    assert a.complete and a.values["DEBUG"].value is True and a.values["SECRET_KEY"].value == "x"
    apps = flask(tmp_path / "n", {"app.py": (
        "from flask import Flask\napp = Flask(__name__)\ngetattr(app, name())['DEBUG'] = True\n")})
    assert apps["app"].complete is False


def test_a_class_that_a_decorator_or_metaclass_may_rewrite_is_not_trusted(tmp_path):
    for i, head in enumerate(["class C(metaclass=M):\n", "@rewrite\nclass C:\n"]):
        apps = flask(tmp_path / str(i), {"app.py": (
            "from flask import Flask\napp = Flask(__name__)\n" + head + "    DEBUG = False\napp.config.from_object(C)\n")})
        a = apps["app"]
        assert a.complete is False and a.values["DEBUG"].state == "unknown", head
    apps = flask(tmp_path / "dc", {"app.py": (
        "from flask import Flask\nfrom dataclasses import dataclass\napp = Flask(__name__)\n"
        "@dataclass\nclass C:\n    DEBUG = False\napp.config.from_object(C)\n")})
    assert apps["app"].complete and apps["app"].values["DEBUG"].value is False


# -- fix round 2: ordinary projects must stay readable ----------------------------------------------

def test_ordinary_flask_factory_with_extensions_blueprint_and_cli(tmp_path):
    apps = flask(tmp_path, {
        "config.py": ("class Config:\n    SECRET_KEY = 'a-key'\n    SESSION_COOKIE_SECURE = True\n"
                      "class ProdConfig(Config):\n    DEBUG = False\n"
                      "class DevConfig(Config):\n    DEBUG = True\n"),
        "extensions.py": "from flask_sqlalchemy import SQLAlchemy\ndb = SQLAlchemy()\n",
        "views.py": "from flask import Blueprint\nbp = Blueprint('main', __name__)\n@bp.route('/')\ndef index():\n    return 'ok'\n",
        "cli.py": "import click\ndef register_cli(app):\n    @app.cli.command('seed')\n    def seed():\n        click.echo('x')\n",
        "app.py": ("from flask import Flask\nfrom flask_cors import CORS\nfrom flask_talisman import Talisman\n"
                   "from config import ProdConfig\nfrom extensions import db\nfrom views import bp\nfrom cli import register_cli\n"
                   "def create_app():\n    app = Flask(__name__)\n    app.config.from_object(ProdConfig)\n"
                   "    db.init_app(app)\n    CORS(app)\n    Talisman(app)\n    app.register_blueprint(bp)\n"
                   "    register_cli(app)\n    return app\n"),
    })
    a = apps["app"]
    assert a.complete is True
    got = {k: (v.state, v.value) for k, v in a.values.items()}
    assert got == {"SECRET_KEY": ("const", "a-key"), "SESSION_COOKIE_SECURE": ("const", True),
                   "DEBUG": ("const", False)}
    assert {"flask_sqlalchemy.SQLAlchemy", "flask_cors.CORS", "flask_talisman.Talisman"} <= set(a.extensions)





# -- fix round 2, step 2: items 6 and 7 ------------------------------------------------------------


def _read_after(tmp_path, other, body="DEBUG = os.environ.get('D', 'd')\n"):
    files = dict(other)
    files["settings.py"] = "import os\n" + body
    return settings(tmp_path, files)["settings"].get("DEBUG")


def test_passing_the_environment_to_a_library_call_is_not_a_write(tmp_path):
    for i, src in enumerate([
        "import os, subprocess\nsubprocess.run(['x'], env=os.environ)\n",
        "import os, subprocess\ne = os.environ\nsubprocess.Popen(['x'], env=e)\n",
        "import os, json\njson.dumps(dict(os.environ))\nprint(os.environ.get('Z'))\nlist(os.environ)\n",
        "from os import environ\nimport subprocess\nsubprocess.check_call(['x'], env={**environ, 'A': '1'})\n",
    ]):
        v = _read_after(tmp_path / str(i), {"cmd.py": src})
        assert (v.state, v.value) == ("const", "d"), src


def test_a_plain_alias_of_the_environment_is_the_environment(tmp_path):
    for i, (src, state) in enumerate([
        ("import os\ne = os.environ\ne['D'] = '1'\n", "unknown"),
        ("import os\ne = os.environ\nee = e\nee.setdefault('D', '1')\n", "unknown"),
        ("import os\ne = os.environ\ne['OTHER'] = '1'\n", "const"),
        ("import os\ne = os.environ\ne.update(get())\n", "unknown"),
    ]):
        v = _read_after(tmp_path / str(i), {"cmd.py": src})
        assert v.state == state, src


def test_a_project_function_that_receives_the_environment(tmp_path):
    base = "import os\n"
    cases = [
        ("def prep(env):\n    env['D'] = '1'\nprep(os.environ)\n", "unknown"),
        ("def prep(env):\n    env['OTHER'] = '1'\nprep(os.environ)\n", "const"),
        ("def prep(env):\n    env[key()] = '1'\nprep(os.environ)\n", "unknown"),
        ("def prep(env):\n    return env.get('A')\nprep(os.environ)\n", "const"),
        ("def prep(env):\n    store.append(env)\nprep(os.environ)\n", "unknown"),
        ("def prep(env):\n    env.update({'D': '2'})\nprep(os.environ)\n", "unknown"),
        ("def run(cb):\n    cb(os.environ)\n", "unknown"),
    ]
    for i, (src, state) in enumerate(cases):
        v = _read_after(tmp_path / str(i), {"cmd.py": base + src})
        assert v.state == state, src


def test_ordinary_django_split_settings_with_environ_and_a_subprocess_command(tmp_path):
    views = settings(tmp_path, {
        "manage.py": ("import os\nimport sys\nif __name__ == '__main__':\n"
                      "    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings.local')\n"
                      "    from django.core.management import execute_from_command_line\n"
                      "    execute_from_command_line(sys.argv)\n"),
        "config/__init__.py": "", "config/settings/__init__.py": "",
        "config/settings/base.py": ("import environ\nfrom pathlib import Path\nenv = environ.Env()\n"
                                    "BASE_DIR = Path(__file__).resolve().parent.parent.parent\n"
                                    "DEBUG = env.bool('DJANGO_DEBUG', default=False)\n"
                                    "SECRET_KEY = env('DJANGO_SECRET_KEY', default='change-me-in-prod')\n"
                                    "ALLOWED_HOSTS = env.list('DJANGO_ALLOWED_HOSTS', default=['example.com'])\n"
                                    "INSTALLED_APPS = ['django.contrib.auth', 'app']\n"
                                    "MIDDLEWARE = ['django.middleware.security.SecurityMiddleware']\n"),
        "config/settings/production.py": ("from .base import *\nSECURE_SSL_REDIRECT = env.bool('DJANGO_SECURE_SSL_REDIRECT', default=True)\n"
                                          "SESSION_COOKIE_SECURE = True\nMIDDLEWARE += ['whitenoise.middleware.WhiteNoiseMiddleware']\n"),
        "config/settings/local.py": "from .base import *\nDEBUG = True\n",
        "app/__init__.py": "", "app/management/__init__.py": "", "app/management/commands/__init__.py": "",
        "app/management/commands/runall.py": ("import os\nimport subprocess\n\n"
                                              "def handle():\n    subprocess.run(['echo'], env=os.environ)\n"
                                              "    e = os.environ\n    subprocess.run(['env'], env=e)\n"),
    })
    assert set(views) == {"config.settings.production"}
    v = views["config.settings.production"]
    assert v.complete is True
    assert (v.get("DEBUG").state, v.get("DEBUG").value) == ("const", False)
    assert v.get("ALLOWED_HOSTS").value == ["example.com"] and v.get("ALLOWED_HOSTS").state == "const"
    assert v.get("SECURE_SSL_REDIRECT").value is True and v.get("SESSION_COOKIE_SECURE").value is True
    assert v.get("MIDDLEWARE").value == ["django.middleware.security.SecurityMiddleware",
                                         "whitenoise.middleware.WhiteNoiseMiddleware"]


def test_the_inline_budget_is_per_module_not_per_project(tmp_path):
    helper = "def h(a):\n" + "".join(f"    z{i} = {i}\n" for i in range(120)) + "    a.config['X'] = 1\n"
    files = {f"m{i}.py": ("from flask import Flask\napp = Flask(__name__)\n" + helper + "h(app)\n" * 5) for i in range(40)}
    p = proj(tmp_path, files)
    apps = cm.flask_apps(p)
    assert len(apps) == 40 and all(a.complete and a.values["X"].value == 1 for a in apps)


def test_hitting_the_budget_only_affects_what_the_skipped_call_can_reach(tmp_path):
    heavy = ("from flask import Flask\napp = Flask(__name__)\ndef h(n):\n" + "".join(f"    z{i} = n\n" for i in range(200))
             + "".join(f"V{i} = h({i})\n" for i in range(100)))
    p = proj(tmp_path, {"heavy.py": heavy, "other.py": "from flask import Flask\napp = Flask(__name__)\nother = 1\n"})
    by = {a.module: a for a in cm.flask_apps(p)}
    assert by["heavy"].complete is False and by["other"].complete is True


# -- fix round 2, step 3: app and config escapes (finding 3, item 8) ---------------------------------

_FL = "from flask import Flask\napp = Flask(__name__)\n"


def test_a_project_class_that_receives_the_app_is_followed(tmp_path):
    apps = flask(tmp_path, {"app.py": _FL + (
        "class W:\n    def __init__(self, a):\n        self.app = a\n        self.app.config['DEBUG'] = True\n"
        "    def go(self):\n        self.app.config['LATER'] = 1\n"
        "w = W(app)\n")})
    a = apps["app"]
    assert a.complete and a.values["DEBUG"].value is True and "LATER" in a.values
    apps = flask(tmp_path / "x", {"app.py": _FL + (
        "class Ext:\n    def init_app(self, a):\n        a.config['DEBUG'] = True\nExt().init_app(app)\n")})
    assert apps["app"].complete and apps["app"].values["DEBUG"].value is True
    apps = flask(tmp_path / "y", {"app.py": _FL + (
        "class Plain:\n    def __init__(self, a):\n        self.n = 1\nPlain(app)\n")})
    assert apps["app"].complete is True
    apps = flask(tmp_path / "z", {"app.py": _FL + "class NoInit:\n    x = 1\nNoInit(app)\nstore = [NoInit(app)]\n"})
    assert apps["app"].complete is False


@pytest.mark.parametrize("body", [
    "[app.config][0]['DEBUG'] = True\n",
    "{'c': app.config}['c']['DEBUG'] = True\n",
    "c = app.config if get() else {}\nc['DEBUG'] = True\n",
    "c = app.config or {}\nc['DEBUG'] = True\n",
    "for c in [app.config]:\n    c['DEBUG'] = True\n",
    "from werkzeug.local import LocalProxy\nLocalProxy(lambda: app.config)\n",
    "f(**{'cfg': app.config})\n",
    "app.__dict__['config']['DEBUG'] = True\n",
    "holder = {}\nholder['a'] = app\nholder['a'].config['DEBUG'] = True\n",
    "registry.append(app)\n",
    "tup = (app, 1)\ntup[0].config['DEBUG'] = True\n",
    "app.unknown_hook()\n",
])
def test_app_and_config_escapes_make_the_app_incomplete(tmp_path, body):
    apps = flask(tmp_path, {"app.py": _FL + body})
    assert apps["app"].complete is False, body


def test_call_results_derived_from_the_app(tmp_path):
    apps = flask(tmp_path, {"app.py": _FL + (
        "def g(a):\n    return a.config\ng(app)['DEBUG'] = True\n")})
    assert apps["app"].complete and apps["app"].values["DEBUG"].value is True
    apps = flask(tmp_path / "o", {"app.py": _FL + "def g(a):\n    return {}\ng(app)['DEBUG'] = True\n"})
    assert apps["app"].complete and "DEBUG" not in apps["app"].values
    apps = flask(tmp_path / "u", {"app.py": _FL + "import thirdparty\nthirdparty.make(app)['DEBUG'] = True\n"})
    assert apps["app"].complete


@pytest.mark.parametrize("body", [
    "x = app.config.get('K')\nif 'K' in app.config:\n    pass\n",
    "import logging\nlogging.info(app.config)\nprint(dict(app.config))\n",
    "@app.route('/')\ndef index():\n    return 'x'\n",
    "app.run()\napp.register_blueprint(bp)\napp.add_url_rule('/', 'i', f)\n",
    "from werkzeug.middleware.proxy_fix import ProxyFix\napp.wsgi_app = ProxyFix(app.wsgi_app)\n",
    "app.extensions['x'] = 1\napp.url_map.strict_slashes = False\n",
    "alias = app\nalias.config['DEBUG'] = True\n",
    "def create():\n    return app\nclient = app.test_client()\nwith app.app_context():\n    pass\n",
    "import click\n@app.cli.command('x')\ndef x():\n    pass\n",
    "for k in app.config:\n    pass\nitems = {k: v for k, v in app.config.items() if k.isupper()}\n",
    "import thirdparty\nthirdparty.setup(app)\nthirdparty.Ext().init_app(app)\n",
])
def test_known_safe_uses_do_not_make_the_app_incomplete(tmp_path, body):
    apps = flask(tmp_path, {"app.py": _FL + body})
    assert apps["app"].complete is True, body


def test_asgi_library_calls_and_project_wrappers(tmp_path):
    apps = asgi(tmp_path, {"main.py": (
        "import uvicorn\nfrom fastapi import FastAPI\napp = FastAPI()\n"
        "class Tracker:\n    def __init__(self, app):\n        self.app = app\n"
        "Tracker(app)\n"
        "if __name__ == '__main__':\n    uvicorn.run(app)\n")})
    a = apps["app"]
    assert a.complete is True and a.middleware == []
    apps = asgi(tmp_path / "m", {"main.py": (
        "from fastapi import FastAPI\napp = FastAPI()\n"
        "class AuditMiddleware:\n    def __init__(self, app):\n        self.app = app\n"
        "app = AuditMiddleware(app)\n")})
    (a,) = apps.values()
    assert [m.qualified for m in a.middleware] == ["main.AuditMiddleware"] and a.complete


def test_ordinary_fastapi_app_with_routers_middleware_lifespan_and_uvicorn(tmp_path):
    apps = asgi(tmp_path, {
        "items.py": "from fastapi import APIRouter\nrouter = APIRouter()\n@router.get('/')\ndef items():\n    return []\n",
        "main.py": ("from contextlib import asynccontextmanager\nimport uvicorn\nfrom fastapi import FastAPI\n"
                    "from starlette.middleware.cors import CORSMiddleware\nimport items\n"
                    "@asynccontextmanager\nasync def lifespan(app):\n    yield\n"
                    "app = FastAPI(title='svc', docs_url=None, lifespan=lifespan)\n"
                    "app.add_middleware(CORSMiddleware, allow_origins=['https://a.example'], allow_credentials=False)\n"
                    "app.include_router(items.router, prefix='/items')\n"
                    "@app.get('/health')\ndef health():\n    return {}\n"
                    "if __name__ == '__main__':\n    uvicorn.run(app, host='127.0.0.1', port=8000)\n"),
    })
    a = apps["app"]
    assert a.complete is True
    assert (a.kwargs["title"].state, a.kwargs["title"].value) == ("const", "svc")
    assert (a.kwargs["docs_url"].state, a.kwargs["docs_url"].value) == ("const", None)
    (mw,) = a.middleware
    assert mw.qualified == "starlette.middleware.cors.CORSMiddleware"
    assert mw.kwargs["allow_origins"].value == ["https://a.example"] and mw.kwargs["allow_credentials"].value is False


@pytest.mark.parametrize("body", [
    "app.user_middleware.append(m)\n",
    "mws = app.user_middleware\n",
    "app.user_middleware = []\n",
    "getattr(app, name())['DEBUG'] = True\n",
    "class W2:\n    pass\nW2.app = app\n",
])
def test_more_asgi_and_flask_escape_forms(tmp_path, body):
    apps = asgi(tmp_path, {"main.py": "from fastapi import FastAPI\napp = FastAPI()\n" + body})
    assert apps["app"].complete is False, body


# -- fix round 2, step 4: stacked ASGI wrappers (finding 5) -------------------------------------------

_AH = ("from fastapi import FastAPI\nfrom starlette.middleware.cors import CORSMiddleware\n"
       "from starlette.middleware.trustedhost import TrustedHostMiddleware\n"
       "from starlette.middleware.gzip import GZipMiddleware\napp = FastAPI()\n")
_CORS = "starlette.middleware.cors.CORSMiddleware"
_TRUST = "starlette.middleware.trustedhost.TrustedHostMiddleware"
_GZIP = "starlette.middleware.gzip.GZipMiddleware"


@pytest.mark.parametrize("body,layers", [
    ("w = CORSMiddleware(app, allow_origins=['*'])\nf = TrustedHostMiddleware(w, allowed_hosts=['a'])\n", [_CORS, _TRUST]),
    ("app = CORSMiddleware(app, allow_origins=['*'])\napp = TrustedHostMiddleware(app, allowed_hosts=['a'])\n", [_CORS, _TRUST]),
    ("x = TrustedHostMiddleware(CORSMiddleware(app, allow_origins=['*']), allowed_hosts=['a'])\n", [_CORS, _TRUST]),
    ("a = CORSMiddleware(app, allow_origins=['*'])\nb = GZipMiddleware(a)\nc = TrustedHostMiddleware(b, allowed_hosts=['a'])\n",
     [_CORS, _GZIP, _TRUST]),
])
def test_every_wrapper_layer_is_recorded_with_its_kwargs(tmp_path, body, layers):
    apps = asgi(tmp_path, {"main.py": _AH + body})
    (a,) = [x for x in apps.values() if x.kind == "fastapi"]
    assert a.complete and [m.qualified for m in a.middleware] == layers
    kws = {m.qualified: m.kwargs for m in a.middleware}
    assert kws[_CORS]["allow_origins"].value == ["*"]
    if _TRUST in kws:
        assert kws[_TRUST]["allowed_hosts"].value == ["a"]


def test_a_wrapper_that_cannot_be_read_or_that_escapes_makes_the_app_incomplete(tmp_path):
    for i, body in enumerate(["w = CORSMiddleware(app, **opts)\nf = GZipMiddleware(w)\n",
                              "w = CORSMiddleware(app)\nregistry.add(w)\n",
                              "w = CORSMiddleware(app)\nstore = [w]\n",
                              "w = CORSMiddleware(app)\nf = GZipMiddleware(w, extra)\n"]):
        apps = asgi(tmp_path / str(i), {"main.py": _AH + body})
        assert apps["app"].complete is False, body
    apps = asgi(tmp_path / "ok", {"main.py": _AH + "import uvicorn\nw = CORSMiddleware(app)\nuvicorn.run(w)\n"})
    assert apps["app"].complete is True


# -- fix round 2, step 5: config class and module escapes (finding 4) ---------------------------------

_CFGC = "class C:\n    DEBUG = False\n    KEEP = 1\n"


def _from_object_app(tmp_path, body, extra=None, name="DEBUG"):
    files = {"cfg.py": _CFGC, "app.py": "from flask import Flask\nfrom cfg import C\nimport cfg\napp = Flask(__name__)\n" + body}
    files.update(extra or {})
    a = flask(tmp_path, files)["app"]
    return a, a.values.get(name)


@pytest.mark.parametrize("body", [
    "C.DEBUG, other = True, 1\napp.config.from_object(C)\n",
    "C.DEBUG = other = True\napp.config.from_object(C)\n",
    "C.DEBUG: bool = True\napp.config.from_object(C)\n",
    "if get():\n    C.DEBUG = True\napp.config.from_object(C)\n",
    "x = 1; C.DEBUG = True\napp.config.from_object(C)\n",
    "(C).DEBUG = True\napp.config.from_object(C)\n",
    "CS = [C]\nCS[0].DEBUG = True\napp.config.from_object(C)\n",
    "c = C\nc.DEBUG = True\napp.config.from_object(C)\n",
    "def patch(k):\n    k.DEBUG = True\npatch(C)\napp.config.from_object(C)\n",
    "i = C()\ni.DEBUG = True\napp.config.from_object(i)\n",
    "C().DEBUG = True\napp.config.from_object(C)\n",
    "type.__setattr__(C, 'DEBUG', True)\napp.config.from_object(C)\n",
    "setattr(C, 'DEBUG', True)\napp.config.from_object(C)\n",
    "C.DEBUG += 1\napp.config.from_object(C)\n",
    "del C.DEBUG\napp.config.from_object(C)\n",
    "cfg.C.DEBUG = True\napp.config.from_object(C)\n",
    "stash = {'k': C}\nstash['k'].DEBUG = True\napp.config.from_object(C)\n",
])
def test_writes_to_a_config_class_in_any_form_make_the_name_unknown(tmp_path, body):
    a, v = _from_object_app(tmp_path, body)
    assert v is not None and v.state == "unknown", body
    assert a.values["KEEP"].value == 1


@pytest.mark.parametrize("body", [
    "register(C)\napp.config.from_object(C)\n",
    "def helper(k):\n    registry.add(k)\nhelper(C)\napp.config.from_object(C)\n",
    "for k in (C,):\n    k.DEBUG = True\napp.config.from_object(C)\n",
    "hold = [C]\nmore = hold\nhold.append(1)\nuse(hold)\napp.config.from_object(C)\n",
    "def get():\n    return C\nget().DEBUG = True\napp.config.from_object(C)\n",
])
def test_a_config_class_that_escapes_is_unknown_everywhere(tmp_path, body):
    a, v = _from_object_app(tmp_path, body)
    assert v.state == "unknown" and a.values["KEEP"].state == "unknown", body


def test_class_writes_from_another_module_and_a_classmethod(tmp_path):
    a, v = _from_object_app(tmp_path, "app.config.from_object(C)\n", {"patch.py": "from cfg import C\nC.DEBUG = True\n"})
    assert v.state == "unknown"
    a, v = _from_object_app(tmp_path / "m", "app.config.from_object(C)\n", {
        "cfg.py": "class C:\n    DEBUG = False\n    KEEP = 1\n    @classmethod\n    def enable(cls):\n        cls.DEBUG = True\n"})
    assert v.state == "unknown"


@pytest.mark.parametrize("body", [
    "x = C.DEBUG\nprint(C.KEEP)\napp.config.from_object(C)\n",
    "class Sub(C):\n    OTHER = 2\napp.config.from_object(C)\n",
    "import dataclasses\nisinstance(1, C)\nrepr(C)\napp.config.from_object(C)\n",
    "table = {'dev': C}\nchosen = table['dev']\napp.config.from_object(C)\n",
    "inst = C()\nprint(inst.DEBUG)\napp.config.from_object(inst)\n",
])
def test_known_safe_uses_of_a_config_class_keep_it_trusted(tmp_path, body):
    a, v = _from_object_app(tmp_path, body)
    assert v is not None and (v.state, v.value) == ("const", False), body
    assert a.values["KEEP"].value == 1


def test_writes_to_a_config_module_in_any_form(tmp_path):
    mods = {"conf.py": "DEBUG = False\nKEEP = 1\n"}
    for i, body in enumerate([
        "import conf\nconf.DEBUG, x = True, 1\n",
        "import conf as c\nc.DEBUG = True\n",
        "from . import conf\nconf.DEBUG = True\n",
        "import conf\nm = conf\nm.DEBUG = True\n",
        "import conf, importlib\nimportlib.import_module('conf').DEBUG = True\n",
        "import conf\ndef patch(m):\n    m.DEBUG = True\npatch(conf)\n",
        "import conf\nsetattr(conf, 'DEBUG', True)\n",
        "import conf, sys\nsys.modules['conf'].DEBUG = True\n",
    ]):
        a = flask(tmp_path / str(i), {**mods, "app.py": "from flask import Flask\napp = Flask(__name__)\n" + body
                                      + "app.config.from_object('conf')\n"})["app"]
        assert a.values["DEBUG"].state == "unknown" and a.values["KEEP"].value == 1, body
    v = settings(tmp_path / "dj", {"base.py": "DEBUG = False\nKEEP = 1\n",
                                   "settings.py": "import base\nbase.DEBUG, x = True, 1\nfrom base import *\n"})["settings"]
    assert v.get("DEBUG").state == "unknown" and v.get("KEEP").value == 1
    v = settings(tmp_path / "dj2", {"base.py": "DEBUG = False\n",
                                    "tweak.py": "import base\nbase.setup = 1\nbase.DEBUG = True\n",
                                    "settings.py": "from base import *\n"})["settings"]
    assert v.get("DEBUG").state == "unknown"


def test_a_config_module_that_escapes_is_unknown_everywhere(tmp_path):
    v = settings(tmp_path, {"base.py": "DEBUG = False\nKEEP = 1\n", "hook.py": "import base\nregister(base)\n",
                            "settings.py": "from base import *\n"})["settings"]
    assert v.get("DEBUG").state == "unknown" and v.get("KEEP").state == "unknown"
    v = settings(tmp_path / "s", {"base.py": "DEBUG = False\n", "use.py": "import base\nprint(base.DEBUG)\nfrom base import DEBUG\n",
                                  "settings.py": "from base import *\n"})["settings"]
    assert v.get("DEBUG").state == "const" and v.get("DEBUG").value is False


# -- fix round 2, step 6: django-environ's own writes (finding 2) ------------------------------------


def _env_read(tmp_path, pre, read):
    files = {"settings.py": f"import os\nimport environ\nenv = environ.Env()\n{pre}\nDEBUG = {read}\n"}
    return settings(tmp_path, files)["settings"].get("DEBUG")


def test_django_environ_overrides_and_environ_stores_are_environment_writes(tmp_path):
    cases = [
        ("environ.Env.read_env('.env', DEBUG='True')", "os.environ.get('DEBUG', 'False')", "unknown"),
        ("env.read_env(DEBUG='True')", "env.bool('DEBUG', default=False)", "unknown"),
        ("env.read_env('.env', overwrite=True, DEBUG='1')", "os.getenv('DEBUG', '0')", "unknown"),
        ("env.read_env(**opts())", "os.environ.get('OTHER', 'x')", "unknown"),
        ("env.ENVIRON['DEBUG'] = 'True'", "os.environ.get('DEBUG', 'False')", "unknown"),
        ("environ.Env.ENVIRON['DEBUG'] = 'True'", "os.environ.get('DEBUG', 'False')", "unknown"),
        ("env.ENVIRON.setdefault('DEBUG', 'True')", "env.bool('DEBUG', default=False)", "unknown"),
        ("env.ENVIRON.update(extra())", "os.environ.get('OTHER', 'x')", "unknown"),
        ("env.ENVIRON[name()] = '1'", "os.environ.get('OTHER', 'x')", "unknown"),
        ("e2 = env.ENVIRON\ne2['DEBUG'] = 'True'", "os.environ.get('DEBUG', 'False')", "unknown"),
        ("env.read_env('.env')", "os.environ.get('DEBUG', 'False')", "const"),
        ("env.read_env('.env', overwrite=True)", "os.environ.get('DEBUG', 'False')", "const"),
        ("env.read_env(DEBUG='True')", "os.environ.get('OTHER', 'x')", "const"),
        ("print(env.ENVIRON.get('DEBUG'))", "os.environ.get('DEBUG', 'False')", "const"),
    ]
    for i, (pre, read, state) in enumerate(cases):
        v = _env_read(tmp_path / str(i), pre, read)
        assert v.state == state, (pre, read, v)


def test_a_very_long_class_chain_is_capped_not_a_crash(tmp_path):
    src = "".join(f"class C{i}(C{i - 1}):\n    A{i} = {i}\n" if i else "class C0:\n    DEBUG = False\n" for i in range(600))
    src += "from flask import Flask\napp = Flask(__name__)\napp.config.from_object(C599)\n"
    apps = flask(tmp_path, {"app.py": src})
    assert apps["app"].complete is False


# -- fix round 3, step 1: visible writes that cannot be linked to one app ---------------------------

_TWO = ("from flask import Flask\na = Flask('a')\nb = Flask('b')\n"
        "a.config['DEBUG'] = False\nb.config['DEBUG'] = False\na.config['KEEP'] = 1\nb.config['KEEP'] = 2\n")


def _two(tmp_path, other, extra=None):
    files = {"app.py": _TWO, "other.py": other}
    files.update(extra or {})
    return flask(tmp_path, files)


def test_an_unlinkable_write_with_a_known_key_makes_that_key_unknown_on_every_app(tmp_path):
    for i, other in enumerate([
        "from flask import current_app\ndef f():\n    current_app.config['DEBUG'] = True\n",
        "def rec(state):\n    state.app.config['DEBUG'] = True\n",
        "def f(x):\n    x.config.update(DEBUG=True)\nf(get())\n",
        "def f(x):\n    x.config.setdefault('DEBUG', True)\nf(get())\n",
    ]):
        apps = _two(tmp_path / str(i), other)
        for n in ("a", "b"):
            v = apps[n].values["DEBUG"]
            assert v.state == "unknown" and v.value is False and apps[n].complete is False, other
        assert apps["a"].values["KEEP"].value == 1 and apps["b"].values["KEEP"].value == 2


def test_an_unlinkable_write_of_the_same_const_keeps_it_const(tmp_path):
    files = {"app.py": ("from flask import Flask\na = Flask('a')\nb = Flask('b')\n"
                        "a.config['DEBUG'] = True\nb.config['DEBUG'] = True\n"),
             "other.py": "from flask import current_app\ndef f():\n    current_app.config['DEBUG'] = True\n"}
    apps = flask(tmp_path, files)
    assert apps["a"].values["DEBUG"].state == "const" and apps["b"].values["DEBUG"].value is True
    assert apps["a"].complete is False


def test_an_unlinkable_write_may_add_a_key(tmp_path):
    apps = _two(tmp_path, "from flask import current_app\ndef f():\n    current_app.config['NEW'] = 1\n")
    assert apps["a"].values["NEW"].state == "unknown" and apps["b"].values["NEW"].state == "unknown"
    assert apps["a"].values["DEBUG"].value is False and apps["a"].values["DEBUG"].state == "const"


def test_an_unlinkable_write_with_an_unreadable_key_or_source_makes_every_value_unknown(tmp_path):
    for i, other in enumerate([
        "from flask import current_app\ndef f(k):\n    current_app.config[k] = 1\n",
        "from flask import current_app\ndef f(o):\n    current_app.config.update(o)\n",
        "from flask import current_app\ndef f():\n    current_app.config.from_object(load())\n",
        "def f(x):\n    x.config.from_pyfile(name())\nf(get())\n",
    ]):
        apps = _two(tmp_path / str(i), other)
        for n in ("a", "b"):
            assert all(v.state == "unknown" for v in apps[n].values.values()), other


def test_a_linked_write_with_an_unreadable_source_makes_every_value_unknown(tmp_path):
    for i, body in enumerate(["app.config.from_object(self_cfg())\n", "app.config.update(**opts())\n",
                              "app.config.from_object(f'cfg.{name()}')\n"]):
        apps = flask(tmp_path / str(i), {"app.py": _FL + "app.config['DEBUG'] = False\n" + body})
        assert apps["app"].values["DEBUG"].state == "unknown" and apps["app"].values["DEBUG"].value is False
        assert apps["app"].complete is False


def test_an_escape_without_a_visible_write_keeps_the_consts(tmp_path):
    apps = flask(tmp_path, {"app.py": _FL + "app.config['DEBUG'] = False\nregistry.append(app)\n"})
    assert apps["app"].complete is False and apps["app"].values["DEBUG"].state == "const"


def test_unlinkable_writes_in_tests_or_under_dev_guards_do_not_count(tmp_path):
    apps = _two(tmp_path, "from flask import current_app\ndef f():\n    pass\n",
                {"tests/test_x.py": "from flask import current_app\ncurrent_app.config['DEBUG'] = True\n",
                 "guarded.py": "from flask import current_app\nif DEBUG:\n    current_app.config['DEBUG'] = True\n"})
    assert apps["a"].values["DEBUG"].state == "const" and apps["a"].complete is True


def test_an_unlinkable_asgi_debug_write(tmp_path):
    apps = asgi(tmp_path, {"main.py": "from fastapi import FastAPI\napp = FastAPI(title='t', debug=False)\n",
                           "other.py": "def f(x):\n    x.app.debug = True\n"})
    a = apps["app"]
    assert a.kwargs["debug"].state == "unknown" and a.kwargs["title"].value == "t" and a.complete is False


# -- fix round 3, step 2: config instances and bases from outside the project ------------------------

_FH = "from flask import Flask\napp = Flask(__name__)\n"


@pytest.mark.parametrize("files", [
    {"cfg.py": "class C:\n    DEBUG = False\ninst = C()\n", "patch.py": "from cfg import inst\ninst.DEBUG = True\n",
     "app.py": _FH + "from cfg import inst\napp.config.from_object(inst)\n"},
    {"cfg.py": "class C:\n    DEBUG = False\ninst = C()\n", "patch.py": "import cfg\ncfg.inst.DEBUG = True\n",
     "app.py": _FH + "from cfg import inst\napp.config.from_object(inst)\n"},
    {"app.py": _FH + "class C:\n    DEBUG = False\ni = C()\ndef f():\n    i.DEBUG = True\napp.config.from_object(i)\n"},
    {"app.py": _FH + "class C:\n    DEBUG = False\ni = C()\nsetattr(i, 'DEBUG', True)\napp.config.from_object(i)\n"},
    {"app.py": _FH + "class C:\n    DEBUG = False\n    def go(self):\n        self.DEBUG = True\ni = C()\ni.go()\napp.config.from_object(i)\n"},
    {"app.py": _FH + "class C:\n    DEBUG = False\n    def go(self):\n        setattr(self, 'DEBUG', True)\napp.config.from_object(C())\n"},
    {"app.py": _FH + "class B:\n    def reset(self):\n        self.DEBUG = True\nclass C(B):\n    DEBUG = False\napp.config.from_object(C())\n"},
    {"app.py": _FH + "class C:\n    DEBUG = False\n    def __init__(self, d):\n        self.DEBUG = d\napp.config.from_object(C(get()))\n"},
    {"app.py": _FH + "class C:\n    DEBUG = False\n    def __init__(self):\n        if get():\n            self.DEBUG = True\napp.config.from_object(C())\n"},
])
def test_a_written_config_instance_is_unknown(tmp_path, files):
    a = flask(tmp_path, files)["app"]
    assert a.values["DEBUG"].state == "unknown", files


def test_instance_init_sets_certain_values_and_a_class_ignores_them(tmp_path):
    src = _FH + "class C:\n    DEBUG = False\n    KEEP = 1\n    def __init__(self):\n        self.DEBUG = True\n"
    a = flask(tmp_path, {"app.py": src + "app.config.from_object(C())\n"})["app"]
    assert (a.values["DEBUG"].state, a.values["DEBUG"].value, a.values["KEEP"].value) == ("const", True, 1)
    a = flask(tmp_path / "c", {"app.py": src + "app.config.from_object(C)\n"})["app"]
    assert (a.values["DEBUG"].state, a.values["DEBUG"].value) == ("const", False)
    src = _FH + "class C:\n    DEBUG = False\n    def go(self):\n        self.DEBUG = True\n"
    a = flask(tmp_path / "d", {"app.py": src + "app.config.from_object(C)\n"})["app"]
    assert (a.values["DEBUG"].state, a.values["DEBUG"].value) == ("const", False)


def test_classes_with_a_base_from_outside_the_project(tmp_path):
    for i, tail in enumerate(["app.config.from_object(S)\n", "app.config.from_object(S())\n"]):
        src = _FH + "from pydantic import BaseSettings\nclass S(BaseSettings):\n    DEBUG = False\n    KEEP = 1\n"
        a = flask(tmp_path / str(i), {"app.py": src + tail})["app"]
        assert a.complete is False
        assert (a.values["DEBUG"].state, a.values["DEBUG"].value) == ("unknown", False)
        assert (a.values["KEEP"].state, a.values["KEEP"].value) == ("unknown", 1)
    a = flask(tmp_path / "plain", {"app.py": _FH + "class S(object):\n    DEBUG = False\napp.config.from_object(S)\n"})["app"]
    assert a.complete is True and a.values["DEBUG"].state == "const"


# -- fix round 3, step 3: items 3 to 7 (common layouts) -----------------------------------------------

_WEBDEV_CFG = (
    "import os\nclass Config:\n    SECRET_KEY = os.environ.get('SECRET_KEY') or 'hard to guess string'\n"
    "    SQLALCHEMY_TRACK_MODIFICATIONS = False\n    SESSION_COOKIE_SECURE = True\n"
    "    @staticmethod\n    def init_app(app):\n        app.config['FROM_INIT'] = 1\n"
    "class DevelopmentConfig(Config):\n    DEBUG = True\n    SESSION_COOKIE_SECURE = False\n"
    "    SQLALCHEMY_DATABASE_URI = os.environ.get('DEV_DATABASE_URL') or 'sqlite:///dev.db'\n"
    "class TestingConfig(Config):\n    TESTING = True\n"
    "class ProductionConfig(Config):\n    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL')\n"
    "config = {'development': DevelopmentConfig, 'testing': TestingConfig, 'production': ProductionConfig,\n"
    "          'default': DevelopmentConfig}\n")
_WEBDEV_APP = ("from flask import Flask\nfrom config import config\n"
               "def create_app(config_name):\n    app = Flask(__name__)\n    app.config.from_object(config[config_name])\n"
               "    config[config_name].init_app(app)\n    return app\n")


def test_flask_web_development_layout_without_a_readable_name(tmp_path):
    a = flask(tmp_path, {"config.py": _WEBDEV_CFG, "app.py": _WEBDEV_APP})["app"]
    assert a.complete is True
    got = {k: (v.state, v.value) for k, v in a.values.items()}
    assert got["SECRET_KEY"] == ("const", "hard to guess string")
    assert got["SESSION_COOKIE_SECURE"] == ("const", True)  # production only: dev and test classes are left out
    assert got["SQLALCHEMY_TRACK_MODIFICATIONS"] == ("const", False)
    assert got["SQLALCHEMY_DATABASE_URI"][0] == "env"
    assert "DEBUG" not in got and "TESTING" not in got


def test_flask_web_development_layout_with_a_default_that_selects_the_dev_class(tmp_path):
    a = flask(tmp_path, {"config.py": _WEBDEV_CFG, "app.py": _WEBDEV_APP,
                         "wsgi.py": "import os\nfrom app import create_app\n"
                                    "application = create_app(os.getenv('FLASK_CONFIG') or 'default')\n"})["app"]
    assert a.complete is True
    got = {k: v.state for k, v in a.values.items()}
    assert got["SECRET_KEY"] == "const" and got["SQLALCHEMY_TRACK_MODIFICATIONS"] == "const"
    assert got["SESSION_COOKIE_SECURE"] == "unknown" and got["DEBUG"] == "unknown"
    assert got["SQLALCHEMY_DATABASE_URI"] == "unknown"


def test_a_literal_key_selects_one_class(tmp_path):
    for key, want in (("production", True), ("default", False)):
        a = flask(tmp_path / key, {"config.py": _WEBDEV_CFG, "app.py": (
            f"from flask import Flask\nfrom config import config\napp = Flask(__name__)\napp.config.from_object(config['{key}'])\n")})["app"]
        assert a.complete is True and a.values["SESSION_COOKIE_SECURE"].value is want
    a = flask(tmp_path / "dev", {"config.py": _WEBDEV_CFG, "app.py": (
        "from flask import Flask\nfrom config import config\napp = Flask(__name__)\napp.config.from_object(config['development'])\n")})["app"]
    assert "DEBUG" not in a.values  # a dev class named outright is not production
    a = flask(tmp_path / "missing", {"config.py": _WEBDEV_CFG, "app.py": (
        "from flask import Flask\nfrom config import config\napp = Flask(__name__)\napp.config.from_object(config['nope'])\n")})["app"]
    assert a.complete is False


def test_a_dict_that_is_not_all_classes_stays_unreadable(tmp_path):
    a = flask(tmp_path, {"app.py": (
        "from flask import Flask\nclass A:\n    X = 1\ntable = {'a': A, 'b': make()}\napp = Flask(__name__)\n"
        "app.config.from_object(table[name()])\n")})["app"]
    assert a.complete is False


def test_celery_conf_update_with_the_app_config_is_safe(tmp_path):
    apps = flask(tmp_path, {"app.py": _FH + (
        "from celery import Celery\ncelery = Celery(app.name)\ncelery.conf.update(app.config)\n"
        "class Local:\n    pass\nl = Local()\nl.conf.update(app.config)\n")})
    assert apps["app"].complete is False  # a method on a project object still follows the escape rule
    apps = flask(tmp_path / "ok", {"app.py": _FH + (
        "from celery import Celery\ncelery = Celery(app.name)\ncelery.conf.update(app.config)\n"
        "celery.conf.broker_url = app.config['URL']\n")})
    assert apps["app"].complete is True


@pytest.mark.parametrize("body", [
    "app.add_template_filter(f)\napp.add_template_global(f)\napp.add_template_test(f)\n",
    "app.endpoint('x')(f)\napp.send_static_file('a')\nlist(app.iter_blueprints())\napp.make_shell_context()\n",
    "app.select_jinja_autoescape('a')\napp.log_exception(None)\nk = app.app_ctx_globals_class\n",
    "from prometheus_flask_exporter import PrometheusMetrics\nPrometheusMetrics(app).info('a', 'b')\n",
])
def test_more_known_safe_flask_uses(tmp_path, body):
    assert flask(tmp_path, {"app.py": _FH + body})["app"].complete is True, body


def test_more_known_safe_asgi_uses(tmp_path):
    apps = asgi(tmp_path, {"main.py": (
        "from fastapi import FastAPI\nfrom prometheus_fastapi_instrumentator import Instrumentator\napp = FastAPI()\n"
        "def install(a):\n    a.add_exception_handler(ValueError, h)\n    a.openapi()\n    k = a.openapi_schema\n"
        "install(app)\nInstrumentator().instrument(app).expose(app)\n")})
    assert apps["app"].complete is True


def test_session_properties_are_config_writes(tmp_path):
    a = flask(tmp_path, {"app.py": _FH + (
        "from datetime import timedelta\napp.permanent_session_lifetime = timedelta(days=1)\n"
        "app.session_cookie_name = 'sid'\n")})["app"]
    assert a.complete is True
    assert (a.values["PERMANENT_SESSION_LIFETIME"].state, a.values["PERMANENT_SESSION_LIFETIME"].value) == ("const", 86400)
    assert a.values["SESSION_COOKIE_NAME"].value == "sid"


def test_a_missing_dev_named_settings_import_keeps_the_values_and_is_incomplete(tmp_path):
    base = "DEBUG = False\nSECURE = True\n"
    for i, mod in enumerate(["local_settings", "settings_local", "settings_dev"]):
        v = settings(tmp_path / str(i), {"proj/__init__.py": "", "proj/settings.py": (
            base + f"try:\n    from .{mod} import *\nexcept ImportError:\n    pass\n")})["proj.settings"]
        assert v.complete is False and v.get("DEBUG").value is False and v.get("SECURE").state == "const", mod
    v = settings(tmp_path / "other", {"proj/__init__.py": "", "proj/settings.py": (
        base + "try:\n    from .site_settings import *\nexcept ImportError:\n    pass\n")})["proj.settings"]
    assert v.complete is False and v.get("DEBUG").state == "unknown"


# -- fix round 3, step 4: the namespace checks no longer overlap the use scans -----------------------


def test_an_app_dict_write_is_an_escape_not_a_module_namespace_write(tmp_path):
    a = flask(tmp_path, {"app.py": _FH + "X = 1\napp.__dict__['y'] = True\napp.config['K'] = X\n"})["app"]
    assert a.complete is False and a.values["K"].value == 1  # the module's own names are still known


def test_a_class_dict_write_taints_the_class(tmp_path):
    a = flask(tmp_path, {"app.py": _FH + "class C:\n    DEBUG = False\nC.__dict__['DEBUG'] = True\napp.config.from_object(C)\n"})["app"]
    assert a.values["DEBUG"].state == "unknown"


def test_the_namespace_of_this_module_reached_through_sys_modules_is_still_a_write(tmp_path):
    v = settings(tmp_path, {"settings.py": "import sys\nDEBUG = False\nsys.modules[__name__].__dict__['DEBUG'] = True\n"})["settings"]
    assert v.complete is False and v.get("DEBUG").state == "unknown"


# -- fix round 3: ordinary projects, exact values ----------------------------------------------------


def test_ordinary_flask_web_development_layout(tmp_path):
    apps = flask(tmp_path, {
        "config.py": _WEBDEV_CFG,
        "app/__init__.py": ("from flask import Flask\nfrom flask_sqlalchemy import SQLAlchemy\nfrom flask_login import LoginManager\n"
                            "from config import config\ndb = SQLAlchemy()\nlogin_manager = LoginManager()\n"
                            "def create_app(config_name):\n    app = Flask(__name__)\n"
                            "    app.config.from_object(config[config_name])\n    config[config_name].init_app(app)\n"
                            "    db.init_app(app)\n    login_manager.init_app(app)\n"
                            "    from .main import main as main_blueprint\n    app.register_blueprint(main_blueprint)\n"
                            "    return app\n"),
        "app/main/__init__.py": "from flask import Blueprint\nmain = Blueprint('main', __name__)\n",
        "wsgi.py": "import os\nfrom app import create_app\napplication = create_app(os.getenv('FLASK_CONFIG') or 'default')\n",
    })
    (a,) = apps.values()
    assert a.complete is True
    assert {k: (v.state, v.value) for k, v in a.values.items() if v.state == "const"} == {
        "SECRET_KEY": ("const", "hard to guess string"), "SQLALCHEMY_TRACK_MODIFICATIONS": ("const", False),
        "FROM_INIT": ("const", 1)}
    assert {k for k, v in a.values.items() if v.state == "unknown"} == {
        "SESSION_COOKIE_SECURE", "DEBUG", "SQLALCHEMY_DATABASE_URI"}
    assert {"flask_sqlalchemy.SQLAlchemy", "flask_login.LoginManager"} <= set(a.extensions)


def test_ordinary_flask_app_with_celery(tmp_path):
    apps = flask(tmp_path, {
        "app.py": ("from flask import Flask\nfrom celery import Celery\n"
                   "app = Flask(__name__)\napp.config['SECRET_KEY'] = 'k'\napp.config['CELERY_BROKER_URL'] = 'redis://x'\n"
                   "def make_celery(app):\n    celery = Celery(app.import_name, broker=app.config['CELERY_BROKER_URL'])\n"
                   "    celery.conf.update(app.config)\n    return celery\n"
                   "celery = make_celery(app)\n")})
    a = apps["app"]
    assert a.complete is True
    assert {k: (v.state, v.value) for k, v in a.values.items()} == {
        "SECRET_KEY": ("const", "k"), "CELERY_BROKER_URL": ("const", "redis://x")}


def test_ordinary_fastapi_app_with_an_exception_handler_installed_by_a_project_function(tmp_path):
    apps = asgi(tmp_path, {
        "errors.py": ("from fastapi import Request\nfrom fastapi.responses import JSONResponse\n"
                      "def install(app):\n    async def on_error(request: Request, exc: ValueError):\n"
                      "        return JSONResponse({'detail': 'bad'}, status_code=400)\n"
                      "    app.add_exception_handler(ValueError, on_error)\n"),
        "main.py": ("from fastapi import FastAPI\nfrom errors import install\n"
                    "app = FastAPI(title='svc', docs_url=None)\ninstall(app)\n")})
    a = apps["app"]
    assert a.complete is True
    assert (a.kwargs["title"].value, a.kwargs["docs_url"].value, a.middleware) == ("svc", None, [])


def test_ordinary_django_settings_with_a_local_settings_import(tmp_path):
    v = settings(tmp_path, {
        "mysite/__init__.py": "",
        "mysite/settings.py": ("import os\nSECRET_KEY = os.environ.get('SECRET_KEY', 'django-insecure-abc123')\n"
                               "DEBUG = os.environ.get('DEBUG', 'False') == 'True'\n"
                               "ALLOWED_HOSTS = os.environ.get('ALLOWED_HOSTS', 'example.com').split(',')\n"
                               "SESSION_COOKIE_SECURE = not DEBUG\n"
                               "try:\n    from .local_settings import *\nexcept ImportError:\n    pass\n")})["mysite.settings"]
    assert v.complete is False
    got = {k: (v.get(k).state, v.get(k).value) for k in ("SECRET_KEY", "DEBUG", "ALLOWED_HOSTS", "SESSION_COOKIE_SECURE")}
    assert got == {"SECRET_KEY": ("const", "django-insecure-abc123"), "DEBUG": ("const", False),
                   "ALLOWED_HOSTS": ("const", ["example.com"]), "SESSION_COOKIE_SECURE": ("const", True)}


# -- fix round 4, item 1: deployment sources keep what was read ------------------------------------

_R4_HEAD = ("import os, json\nimport yaml\nimport tomllib\nimport configparser\nfrom dotenv import dotenv_values\n"
            "from flask import Flask\napp = Flask(__name__)\napp.config['SESSION_COOKIE_SECURE'] = True\n")


@pytest.mark.parametrize("stmt", [
    "app.config.update(json.load(open('c.json')))",
    "app.config.update(json.loads(open('c.json').read()))",
    "app.config.from_mapping(yaml.safe_load(open('c.yml')))",
    "app.config.update(tomllib.load(open('c.toml', 'rb')))",
    "app.config.update(dotenv_values('.env'))",
    "data = json.load(open('c.json'))\napp.config.update(data)",
    "app.config.update(os.environ)",
    "app.config.update(**os.environ)",
    "app.config.update({k: v for k, v in os.environ.items() if k.startswith('APP_')})",
    "app.config.update(dict(os.environ))",
    "cp = configparser.ConfigParser()\ncp.read('c.ini')\napp.config.update(dict(cp['flask']))",
    "app.config.from_object(os.environ['APP_SETTINGS'])",
    "app.config.from_pyfile('c.py', silent=True)",
    "app.config.from_envvar('SETTINGS')",
    "app.config.from_prefixed_env()",
    "app.config.from_file('c.toml', load=tomllib.load, text=False)",
    "app.config.from_json('c.json')",
])
def test_deployment_sources_keep_the_values_read_so_far(tmp_path, stmt):
    a = flask(tmp_path, {"app.py": _R4_HEAD + stmt + "\n"})["app"]
    assert a.complete is False
    assert (a.values["SESSION_COOKIE_SECURE"].state, a.values["SESSION_COOKIE_SECURE"].value) == ("const", True), stmt


@pytest.mark.parametrize("stmt", [
    "app.config.update(load_settings())",
    "app.config.from_mapping(helpers.get_settings())",
    "app.config.update(cfg or {'DEBUG': True})",
    "app.config.update(json.loads('{\"DEBUG\": true}'))",
    "app.config.update({**json.load(open('c.json')), 'DEBUG': True})",
    "app.config.update(dict(json.load(open('c.json')), DEBUG=True))",
    "app.config.from_object(make_cfg())",
    "app.config.update(*extra)",
    "app.config.update(a, b)",
    "app.config.update({k.lower(): 1 for k in os.environ})",
    "app.config.from_object(self)",
])
def test_other_unreadable_sources_make_every_value_unknown(tmp_path, stmt):
    a = flask(tmp_path, {"app.py": _R4_HEAD + stmt + "\n"})["app"]
    assert a.complete is False
    assert (a.values["SESSION_COOKIE_SECURE"].state, a.values["SESSION_COOKIE_SECURE"].value) == ("unknown", True), stmt


def test_a_readable_write_after_an_unreadable_source_is_exact_again(tmp_path):
    a = flask(tmp_path, {"app.py": _R4_HEAD + (
        "app.config['SECRET_KEY'] = 'k'\napp.config.update(load_settings())\n"
        "app.config['DEBUG'] = False\napp.config.update(TESTING=False)\n")})["app"]
    got = {k: v.state for k, v in a.values.items()}
    assert got == {"SESSION_COOKIE_SECURE": "unknown", "SECRET_KEY": "unknown", "DEBUG": "const", "TESTING": "const"}
    assert a.complete is False


_TUTORIAL = ("import os\nfrom flask import Flask\n\n"
             "def create_app(test_config=None):\n"
             "    app = Flask(__name__, instance_relative_config=True)\n"
             "    app.config.from_mapping(SECRET_KEY='dev', DATABASE=os.path.join(app.instance_path, 'flaskr.sqlite'))\n"
             "    if test_config is None:\n        app.config.from_pyfile('config.py', silent=True)\n"
             "    else:\n        app.config.from_mapping(test_config)\n"
             "    try:\n        os.makedirs(app.instance_path)\n    except OSError:\n        pass\n"
             "    return app\n")


def test_ordinary_flask_tutorial_factory(tmp_path):
    (a,) = flask(tmp_path, {"flaskr/__init__.py": _TUTORIAL}).values()
    assert a.complete is False
    assert {k: (v.state, v.value) for k, v in a.values.items() if v.state == "const"} == {"SECRET_KEY": ("const", "dev")}
    assert set(a.values) == {"SECRET_KEY", "DATABASE"}


def test_a_factory_parameter_with_a_readable_caller_joins_with_the_default(tmp_path):
    files = {"app.py": ("from flask import Flask\ndef create_app(cfg=None):\n    app = Flask(__name__)\n"
                        "    app.config['SESSION_COOKIE_SECURE'] = True\n    app.config['SECRET_KEY'] = 'k'\n"
                        "    app.config.update(cfg or {})\n    return app\n"),
             "wsgi.py": "from app import create_app\napplication = create_app({'SESSION_COOKIE_SECURE': False})\n"}
    a = flask(tmp_path, files)["app"]
    assert a.complete is True
    assert a.values["SESSION_COOKIE_SECURE"].state == "unknown"
    assert a.values["SECRET_KEY"].state == "const"


def test_a_factory_parameter_with_only_test_callers_keeps_the_default(tmp_path):
    files = {"app.py": ("from flask import Flask\ndef create_app(cfg=None):\n    app = Flask(__name__)\n"
                        "    app.config['SESSION_COOKIE_SECURE'] = True\n    app.config.update(cfg or {})\n    return app\n"
                        "application = create_app()\n"),
             "tests/test_app.py": "from app import create_app\ndef test_x():\n    create_app({'SESSION_COOKIE_SECURE': False})\n"}
    a = flask(tmp_path, files)["app"]
    assert a.complete is True
    assert (a.values["SESSION_COOKIE_SECURE"].state, a.values["SESSION_COOKIE_SECURE"].value) == ("const", True)


# -- fix round 4, item 2: a parameter passed to from_object ------------------------------------------

_R4_CFG = ("class Config:\n    SECRET_KEY = 'k'\n    DEBUG = True\n    SESSION_COOKIE_SECURE = True\n"
           "class ProdConfig(Config):\n    DEBUG = False\n"
           "class DevConfig(Config):\n    DEBUG = True\n    SESSION_COOKIE_SECURE = False\n"
           "class TestConfig(Config):\n    TESTING = True\n    DEBUG = False\n")


def _r4_factory(param="config_class=Config", imports="from config import Config, ProdConfig, DevConfig"):
    return (f"from flask import Flask\n{imports}\n\ndef create_app({param}):\n    app = Flask(__name__)\n"
            "    app.config.from_object(config_class)\n    return app\n")


def _r4(tmp_path, factory, extra=None, cfg=_R4_CFG):
    files = {"config.py": cfg, "app/__init__.py": factory}
    files.update(extra or {})
    (a,) = [x for x in flask(tmp_path, files).values()]
    return a, {k: (v.state, v.value) for k, v in a.values.items()}


def test_ordinary_flask_mega_tutorial_layout(tmp_path):
    a, got = _r4(tmp_path, _r4_factory(), {
        "microblog.py": "from app import create_app\napp = create_app()\n",
        "tests.py": "from app import create_app\nfrom config import Config\nclass TestConfig(Config):\n    TESTING = True\n"
                    "app = create_app(TestConfig)\n"})
    assert a.complete is True
    assert got == {"SECRET_KEY": ("const", "k"), "DEBUG": ("const", True), "SESSION_COOKIE_SECURE": ("const", True)}


def test_a_default_config_class_with_no_caller_is_exact(tmp_path):
    a, got = _r4(tmp_path, _r4_factory())
    assert a.complete is True and got["DEBUG"] == ("const", True)


def test_a_default_dev_class_ships_when_nothing_overrides_it(tmp_path):
    a, got = _r4(tmp_path, _r4_factory("config_class=DevConfig"), {
        "run.py": "from app import create_app\napp = create_app()\n"})
    assert a.complete is True
    assert got["DEBUG"] == ("const", True) and got["SESSION_COOKIE_SECURE"] == ("const", False)


def test_a_dotted_string_default_is_read(tmp_path):
    a, got = _r4(tmp_path, _r4_factory("config_class='config.Config'", ""))
    assert a.complete is True and got["DEBUG"] == ("const", True)


def test_a_caller_outside_the_tests_is_joined_with_the_default(tmp_path):
    a, got = _r4(tmp_path, _r4_factory(), {"wsgi.py": "from app import create_app\nfrom config import ProdConfig\n"
                                                         "app = create_app(ProdConfig)\n"})
    assert a.complete is True
    assert got["DEBUG"][0] == "unknown" and got["SECRET_KEY"] == ("const", "k")


def test_a_caller_that_agrees_with_the_default_stays_const(tmp_path):
    a, got = _r4(tmp_path, _r4_factory(), {"wsgi.py": "from app import create_app\nfrom config import Config\n"
                                                         "app = create_app(Config)\n"})
    assert a.complete is True and got["DEBUG"] == ("const", True)


def test_a_caller_with_an_unreadable_argument_keeps_the_default_as_unknown(tmp_path):
    a, got = _r4(tmp_path, _r4_factory(), {"wsgi.py": "import os\nfrom app import create_app\nfrom x import pick\n"
                                                         "app = create_app(pick(os.getenv('E')))\n"})
    assert a.complete is False
    assert got["DEBUG"] == ("unknown", True) and got["SECRET_KEY"] == ("unknown", "k")


def test_a_caller_given_by_keyword_and_by_name_string(tmp_path):
    a, got = _r4(tmp_path, _r4_factory(), {"wsgi.py": "from app import create_app\n"
                                                         "app = create_app(config_class='config.ProdConfig')\n"})
    assert a.complete is True and got["DEBUG"][0] == "unknown"


def test_a_starred_caller_makes_the_default_uncertain(tmp_path):
    a, got = _r4(tmp_path, _r4_factory(), {"wsgi.py": "from app import create_app\nargs = []\napp = create_app(*args)\n"})
    assert a.complete is False and got["DEBUG"] == ("unknown", True)


def test_a_parameter_without_default_or_callers_is_incomplete_not_unknown(tmp_path):
    a, got = _r4(tmp_path, _r4_factory("config_class"))
    assert a.complete is False and got == {}


def test_a_dotted_string_default_that_is_a_dev_class_ships(tmp_path):
    a, got = _r4(tmp_path, _r4_factory("config_class='config.DevConfig'", ""))
    assert a.complete is True and got["DEBUG"] == ("const", True) and got["SESSION_COOKIE_SECURE"] == ("const", False)


def test_a_dev_class_a_caller_outside_the_tests_passes_counts_and_a_test_caller_does_not(tmp_path):
    a, got = _r4(tmp_path, _r4_factory(), {
        "run.py": "from app import create_app\nfrom config import DevConfig\napp = create_app(DevConfig)\n",
        "tests/test_app.py": "from app import create_app\nfrom config import ProdConfig\ncreate_app(ProdConfig)\n"})
    assert a.complete is True and got["DEBUG"] == ("const", True)
    assert got["SESSION_COOKIE_SECURE"][0] == "unknown"  # Config says True, DevConfig False


@pytest.mark.parametrize("name", ["tests.py", "tests/test_x.py", "pkg/tests.py"])
def test_a_caller_in_a_test_file_is_not_counted(tmp_path, name):
    a, got = _r4(tmp_path, _r4_factory(), {
        name: "from app import create_app\nfrom config import DevConfig\napp = create_app(DevConfig)\n"})
    assert a.complete is True and got["SESSION_COOKIE_SECURE"] == ("const", True)


@pytest.mark.parametrize("arg", ["DevConfig", "'config.DevConfig'", "config_class=DevConfig", "config.DevConfig"])
def test_a_dev_class_passed_by_a_non_test_caller_in_any_form_counts(tmp_path, arg):
    a, got = _r4(tmp_path, _r4_factory(), {
        "wsgi.py": f"import config\nfrom app import create_app\nfrom config import DevConfig\napp = create_app({arg})\n"})
    assert a.complete is True and got["SESSION_COOKIE_SECURE"][0] == "unknown", arg


# -- fix round 4, item 3: writes to the class through the instance -------------------------------------

def _r4_cls(tmp_path, body, use="Config", extra=""):
    (a,) = flask(tmp_path, {
        "config.py": f"class Base:\n    SAFE = 1\n{extra}class Config(Base):\n    DEBUG = False\n    SECRET_KEY = 'k'\n{body}",
        "app.py": f"from flask import Flask\nfrom config import Config\napp = Flask(__name__)\napp.config.from_object({use})\n"}).values()
    return a, {k: (v.state, v.value) for k, v in a.values.items()}


@pytest.mark.parametrize("stmt", [
    "self.__class__.DEBUG = True", "type(self).DEBUG = True", "setattr(type(self), 'DEBUG', True)",
    "setattr(self.__class__, 'DEBUG', True)", "type(self).DEBUG = not type(self).DEBUG",
])
@pytest.mark.parametrize("use", ["Config", "Config()"])
def test_a_method_that_writes_a_class_attribute_through_the_instance_makes_it_unknown(tmp_path, stmt, use):
    a, got = _r4_cls(tmp_path, f"    def switch(self):\n        {stmt}\n", use)
    assert a.complete is True
    assert got["DEBUG"][0] == "unknown" and got["SECRET_KEY"] == ("const", "k")


@pytest.mark.parametrize("stmt", ["setattr(type(self), name, True)", "setattr(self.__class__, name, v)"])
def test_a_method_that_writes_an_unreadable_class_attribute_makes_the_result_incomplete(tmp_path, stmt):
    a, got = _r4_cls(tmp_path, f"    def switch(self, name, v):\n        {stmt}\n")
    assert a.complete is False
    assert got["DEBUG"][0] == "unknown" and got["SECRET_KEY"][0] == "unknown"


def test_a_base_class_method_writing_through_the_instance_reaches_the_subclass(tmp_path):
    a, got = _r4_cls(tmp_path, "", extra="    def go(self):\n        type(self).DEBUG = True\n")
    assert got["DEBUG"][0] == "unknown" and got["SECRET_KEY"] == ("const", "k") and a.complete is True


def test_a_method_that_only_reads_the_class_through_the_instance_changes_nothing(tmp_path):
    a, got = _r4_cls(tmp_path, "    def name(self):\n        return type(self).__name__ + str(self.__class__.DEBUG)\n")
    assert a.complete is True and got["DEBUG"] == ("const", False)


@pytest.mark.parametrize("body", [
    "c = type(self)\n        c.DEBUG = True", "k = self.__class__\n        k.DEBUG = True",
    "type(self).__dict__['DEBUG'] = True", "vars(type(self))['DEBUG'] = True",
    "return type(self)",
])
def test_the_class_of_self_kept_or_passed_on_may_write_any_name(tmp_path, body):
    a, got = _r4_cls(tmp_path, f"    def go(self):\n        {body}\n")
    assert a.complete is False and got["DEBUG"][0] == "unknown"


def test_the_class_of_self_used_to_build_or_compare_is_not_a_write(tmp_path):
    a, got = _r4_cls(tmp_path, "    def copy(self):\n        return type(self)()\n"
                               "    def same(self, o):\n        return type(self) is type(o) and isinstance(o, self.__class__)\n"
                               "    def label(self):\n        return self.__class__.__name__ + getattr(self.__class__, 'DEBUG')\n")
    assert a.complete is True and got["DEBUG"] == ("const", False)


# -- fix round 4, item 4: flask.current_app by its qualified name ------------------------------------

@pytest.mark.parametrize("other", [
    "from flask import current_app as ca\ndef f():\n    ca.debug = True\n",
    "import flask\ndef f():\n    flask.current_app.debug = True\n",
    "from flask import current_app as proxy\ndef f():\n    a = proxy\n    a.debug = True\n",
    "from flask import current_app\ndef f():\n    c = current_app.config\n    c['DEBUG'] = True\n",
    "from flask import current_app as ca\ndef f():\n    c = ca.config\n    c.update(DEBUG=True)\n",
    "from flask import current_app as ca\ndef f():\n    c = ca.config\n    c.setdefault('DEBUG', True)\n",
    "from flask import current_app\ndef helper(cfg):\n    cfg['DEBUG'] = True\ndef f():\n    helper(current_app.config)\n",
    "from flask import current_app\nfrom util import helper\ndef f():\n    helper(current_app.config)\n",
    "from flask import current_app as ca\ndef f():\n    setattr(ca, 'debug', True)\n",
    "from flask import current_app as ca\ndef f():\n    x = ca._get_current_object()\n    x.debug = True\n",
    "from flask import current_app as ca\ndef f():\n    x = ca._get_current_object()\n    x.config['DEBUG'] = True\n",
    "from flask import current_app\ndef f():\n    setattr(current_app, 'DEBUG', True)\n    current_app.config['DEBUG'] = True\n",
])
def test_current_app_is_recognised_by_its_qualified_name(tmp_path, other):
    apps = _two(tmp_path, other, {"util.py": "def helper(cfg):\n    cfg['DEBUG'] = True\n"})
    for n in ("a", "b"):
        v = apps[n].values["DEBUG"]
        assert (v.state, v.value, apps[n].complete) == ("unknown", False, False), other
        assert apps[n].values["KEEP"].state == "const"


def test_an_unreadable_write_through_current_app_makes_every_value_unknown(tmp_path):
    for i, other in enumerate([
        "from flask import current_app as ca\ndef f(k):\n    c = ca.config\n    c[k] = 1\n",
        "from flask import current_app as ca\ndef f(o):\n    c = ca.config\n    c.update(o)\n",
        "from flask import current_app as ca\ndef f(n):\n    setattr(ca, n, 1)\n",
    ]):
        apps = _two(tmp_path / str(i), other)
        for n in ("a", "b"):
            assert all(v.state == "unknown" for v in apps[n].values.values()), other


def test_current_app_reads_and_other_proxies_are_not_writes(tmp_path):
    apps = _two(tmp_path, "from flask import current_app\nfrom celery import current_app as celery_app\n"
                          "def f():\n    n = current_app.config['KEEP']\n    return current_app.debug, n, current_app.name\n")
    assert apps["a"].values["DEBUG"].state == "const" and apps["a"].values["KEEP"].value == 1


def test_current_app_in_a_test_module_does_not_count(tmp_path):
    apps = _two(tmp_path, "def f():\n    pass\n", {
        "tests/test_x.py": "from flask import current_app as ca\ndef f():\n    c = ca.config\n    c['DEBUG'] = True\n    ca.debug = True\n"})
    assert apps["a"].values["DEBUG"].state == "const" and apps["a"].complete is True


def test_a_helper_in_a_test_module_does_not_make_the_write_count_through_its_dotted_name(tmp_path):
    # the file of a write is a path: `tests/test_util.py` is a test file, `test_util` alone is a name
    apps = _two(tmp_path, "from flask import current_app\nfrom tests.test_util import helper\n"
                          "def f():\n    helper(current_app.config)\n",
                {"tests/__init__.py": "", "tests/test_util.py": "def helper(cfg):\n    cfg['DEBUG'] = True\n"})
    assert apps["a"].values["DEBUG"].state == "const"


def test_param_writes_of_a_helper_in_a_test_module_are_checked_by_path(tmp_path):
    other = "from tests.test_util import helper\ndef f(x):\n    helper(x)\n"
    helper = {"tests/__init__.py": "", "tests/test_util.py": "def helper(app):\n    app.config['DEBUG'] = True\n"}
    apps = _two(tmp_path, other, helper)
    assert apps["a"].values["DEBUG"].state == "const"
    apps = _two(tmp_path / "x", other.replace("tests.test_util", "util"),
                {"util.py": "def helper(app):\n    app.config['DEBUG'] = True\n"})
    assert apps["a"].values["DEBUG"].state == "unknown"


# -- fix round 5, item 7: factory calls through an alias; the caller index ----------------------------

_R5_FACTORY = ("from flask import Flask\ndef create_app(cfg=None):\n    app = Flask(__name__)\n"
               "    app.config['SESSION_COOKIE_SECURE'] = True\n    app.config.update(cfg or {})\n    return app\n")


@pytest.mark.parametrize("caller", [
    "from app import create_app as mk\napplication = mk({'SESSION_COOKIE_SECURE': False})\n",
    "import app as a\nf = a.create_app\napplication = f({'SESSION_COOKIE_SECURE': False})\n",
    "import app as a\napplication = a.create_app({'SESSION_COOKIE_SECURE': False})\n",
    "from app import create_app\nmk = create_app\napplication = mk({'SESSION_COOKIE_SECURE': False})\n",
    "from app import create_app\nmk = create_app\ndef run():\n    return mk(cfg={'SESSION_COOKIE_SECURE': False})\n",
])
def test_a_factory_called_through_an_alias_counts_as_a_caller(tmp_path, caller):
    a = flask(tmp_path, {"app.py": _R5_FACTORY, "wsgi.py": caller})["app"]
    assert a.values["SESSION_COOKIE_SECURE"].state == "unknown", caller
    assert a.complete is True


def test_many_factories_and_callers_stay_fast(tmp_path):
    files = {}
    for i in range(400):
        files[f"f{i}.py"] = _R5_FACTORY.replace("create_app", f"make{i}")
    files["wsgi.py"] = "".join(f"from f{i} import make{i}\n" for i in range(400)) + "".join(
        f"a{i} = make{i}({{'DEBUG': False}})\n" for i in range(400))
    p = proj(tmp_path, files)
    t = time.time()
    apps = cm.flask_apps(p)
    assert time.time() - t < 3
    assert len(apps) == 400


# -- fix round 5, item 6: a None default with a fallback ---------------------------------------------

def _r5_none(body, param="config_class=None"):
    return (f"from flask import Flask\nfrom config import Config, ProdConfig, DevConfig\n\ndef create_app({param}):\n"
            f"    app = Flask(__name__)\n{body}    return app\n")


@pytest.mark.parametrize("body", [
    "    app.config.from_object(config_class or Config)\n",
    "    config_class = config_class or Config\n    app.config.from_object(config_class)\n",
    "    if config_class is None:\n        config_class = Config\n    app.config.from_object(config_class)\n",
    "    if not config_class:\n        config_class = Config\n    app.config.from_object(config_class)\n",
    "    if config_class is None:\n        config_class = Config\n    else:\n        pass\n    app.config.from_object(config_class)\n",
])
def test_a_none_default_with_a_fallback_reads_the_fallback(tmp_path, body):
    a, got = _r4(tmp_path, _r5_none(body), {"run.py": "from app import create_app\napp = create_app()\n"})
    assert a.complete is True, body
    assert got == {"SECRET_KEY": ("const", "k"), "DEBUG": ("const", True), "SESSION_COOKIE_SECURE": ("const", True)}, body


@pytest.mark.parametrize("body", [
    "    app.config.from_object(config_class or Config)\n",
    "    config_class = config_class or Config\n    app.config.from_object(config_class)\n",
    "    if config_class is None:\n        config_class = Config\n    app.config.from_object(config_class)\n",
])
def test_a_none_default_with_a_fallback_joins_the_callers(tmp_path, body):
    a, got = _r4(tmp_path, _r5_none(body), {
        "wsgi.py": "from app import create_app\nfrom config import ProdConfig\napp = create_app(ProdConfig)\n"})
    assert a.complete is True
    assert got["DEBUG"][0] == "unknown" and got["SECRET_KEY"] == ("const", "k"), body


def test_a_fallback_that_is_a_dev_class_ships(tmp_path):
    a, got = _r4(tmp_path, _r5_none("    app.config.from_object(config_class or DevConfig)\n"))
    assert a.complete is True and got["SESSION_COOKIE_SECURE"] == ("const", False)


@pytest.mark.parametrize("body", [
    "    app.config.from_object(config_class or pick())\n",
    "    if config_class is None:\n        config_class = pick()\n    app.config.from_object(config_class)\n",
    "    config_class = config_class or Config\n    config_class = wrap(config_class)\n    app.config.from_object(config_class)\n",
])
def test_an_unreadable_fallback_is_not_read_as_safe(tmp_path, body):
    a, got = _r4(tmp_path, _r5_none(body).replace("import Config,", "import pick, wrap, Config,"))
    assert a.complete is False and got.get("DEBUG", ("unknown",))[0] == "unknown", body


def test_a_fallback_with_no_default_and_no_caller_keeps_the_values_and_is_incomplete(tmp_path):
    a, got = _r4(tmp_path, _r5_none("    app.config.from_object(config_class or Config)\n", "config_class"))
    assert a.complete is False and got["DEBUG"] == ("const", True)


# -- fix round 5, item 4: an environment default passed to from_object -------------------------------------

def _r5_env(arg, pre="", imports="import os\n"):
    return (f"{imports}from flask import Flask\napp = Flask(__name__)\n{pre}app.config.from_object({arg})\n")


def _r5_run(tmp_path, src, cfg=_R4_CFG):
    (a,) = flask(tmp_path, {"config.py": cfg, "app.py": src}).values()
    return a, {k: (v.state, v.value) for k, v in a.values.items()}


@pytest.mark.parametrize("arg,imports", [
    ('os.environ.get("APP_SETTINGS", "config.Config")', "import os\n"),
    ('os.getenv("APP_SETTINGS", "config.Config")', "import os\n"),
    ('os.getenv("APP_SETTINGS") or "config.Config"', "import os\n"),
    ('os.environ.get("APP_SETTINGS") or "config.Config"', "import os\n"),
    ('os.getenv("APP_SETTINGS", "config.DevConfig")', "import os\n"),
    ('getenv("APP_SETTINGS", "config.DevConfig")', "from os import getenv\n"),
    ('environ.get("APP_SETTINGS", "config.DevConfig")', "from os import environ\n"),
    ('os.getenv("APP_SETTINGS") or "config.DevConfig"', "import os\n"),
])
def test_an_environment_default_passed_to_from_object_is_applied_dev_class_or_not(tmp_path, arg, imports):
    a, got = _r5_run(tmp_path, _r5_env(arg, imports=imports))
    dev = "Dev" in arg
    assert a.complete is False, arg
    assert got["DEBUG"] == ("const", True), arg
    assert got["SESSION_COOKIE_SECURE"] == ("const", not dev), arg
    assert got["SECRET_KEY"] == ("const", "k")


def test_the_environment_default_wins_over_earlier_values(tmp_path):
    a, got = _r5_run(tmp_path, _r5_env('os.getenv("S", "config.DevConfig")',
                                       "app.config['SESSION_COOKIE_SECURE'] = True\napp.config['DEBUG'] = False\n"))
    assert got["SESSION_COOKIE_SECURE"] == ("const", False) and got["DEBUG"] == ("const", True)
    assert a.complete is False


def test_an_environment_default_in_a_module_is_applied(tmp_path):
    (a,) = flask(tmp_path, {"settings_dev.py": "DEBUG = True\nSECRET_KEY = 'k'\n",
                            "app.py": _r5_env('os.getenv("S", "settings_dev")')}).values()
    assert a.complete is False and (a.values["DEBUG"].state, a.values["DEBUG"].value) == ("const", True)


def test_an_environment_read_without_a_default_stays_a_deployment_source(tmp_path):
    a, got = _r5_run(tmp_path, _r5_env('os.environ["APP_SETTINGS"]', "app.config['DEBUG'] = False\n"))
    assert a.complete is False and got == {"DEBUG": ("const", False)}


def test_an_environment_default_that_cannot_be_read_softens_the_values(tmp_path):
    a, got = _r5_run(tmp_path, _r5_env('os.getenv("S", "config.Missing")', "app.config['DEBUG'] = False\n"))
    assert a.complete is False and got == {"DEBUG": ("unknown", False)}


def test_an_environment_key_the_project_writes_is_not_the_default(tmp_path):
    src = _r5_env('os.getenv("S", "config.Config")', "app.config['DEBUG'] = False\n")
    (a,) = flask(tmp_path, {"config.py": _R4_CFG, "app.py": src,
                            "other.py": "import os\nos.environ['S'] = 'config.DevConfig'\n"}).values()
    assert a.complete is False
    assert (a.values["DEBUG"].state, a.values["DEBUG"].value) == ("const", False)  # deployment source: kept
    assert "SECRET_KEY" not in a.values


def test_an_environment_key_the_module_writes_first_is_what_it_reads(tmp_path):
    a, got = _r5_run(tmp_path, _r5_env('os.getenv("S", "config.Config")', "os.environ['S'] = 'config.ProdConfig'\n"))
    assert a.complete is False and got["DEBUG"] == ("const", False)


# -- fix round 5, items 1 and 2: loaded dicts changed before they are applied, and branches ---------------

def _r5_cfg(tmp_path, stmt, head=_R4_HEAD):
    a = flask(tmp_path, {"app.py": head + stmt + "\n"})["app"]
    return a, {k: (v.state, v.value) for k, v in a.values.items()}


@pytest.mark.parametrize("stmt", [
    "c = json.load(open('c.json'))\nc['DEBUG'] = True\napp.config.update(c)",
    "c = json.load(open('c.json'))\nc.update({'DEBUG': True})\napp.config.update(c)",
    "c = json.load(open('c.json'))\nc.update(DEBUG=True)\napp.config.update(c)",
    "c = json.load(open('c.json'))\nc.update(dict(DEBUG=True))\napp.config.update(c)",
    "c = json.load(open('c.json'))\nc |= {'DEBUG': True}\napp.config.update(c)",
    "c = json.load(open('c.json'))\nc['DEBUG'] = True\napp.config.from_mapping(c)",
    "c = yaml.safe_load(open('c.yml'))\nc['DEBUG'] = True\napp.config.update(**c)",
    "e = os.environ.copy()\ne.update({'DEBUG': True})\napp.config.update(e)",
    "e = dict(os.environ)\ne['DEBUG'] = True\napp.config.update(e)",
    "c = json.load(open('c.json'))\nd = dict(c)\nd['DEBUG'] = True\napp.config.update(d)",
])
def test_a_readable_change_to_a_loaded_dict_applies_to_its_key(tmp_path, stmt):
    a, got = _r5_cfg(tmp_path, stmt)
    assert a.complete is False, stmt
    assert got == {"SESSION_COOKIE_SECURE": ("const", True), "DEBUG": ("const", True)}, stmt


@pytest.mark.parametrize("stmt", [
    "c = json.load(open('c.json'))\nc.setdefault('DEBUG', True)\napp.config.update(c)",
    "c = json.load(open('c.json'))\nif os.getenv('X'):\n    c['DEBUG'] = True\napp.config.update(c)",
    "c = json.load(open('c.json'))\nc['DEBUG'] = True\nc = json.load(open('d.json'))\napp.config.update(c)",
    "c = json.load(open('c.json'))\nc['DEBUG'] = compute()\napp.config.update(c)",
    "c = json.load(open('c.json'))\napp.config.update(c)\nc['DEBUG'] = True",
])
def test_a_change_that_may_not_apply_makes_its_key_unknown(tmp_path, stmt):
    a, got = _r5_cfg(tmp_path, stmt)
    assert a.complete is False, stmt
    assert got["DEBUG"][0] == "unknown", stmt
    assert got["SESSION_COOKIE_SECURE"] == ("const", True), stmt


@pytest.mark.parametrize("stmt", [
    "c = json.load(open('c.json'))\nhelper(c)\napp.config.update(c)",
    "c = json.load(open('c.json'))\nc[key] = True\napp.config.update(c)",
    "c = json.load(open('c.json'))\nc.update(extra())\napp.config.update(c)",
    "c = json.load(open('c.json'))\nc.update(**opts)\napp.config.update(c)",
    "c = json.load(open('c.json'))\nd = c\nd['DEBUG'] = True\napp.config.update(c)",
    "c = json.load(open('c.json'))\nc.merge(extra)\napp.config.update(c)",
    "c = json.load(open('c.json'))\nfor k in keys:\n    c[k] = True\napp.config.update(c)",
    "c = json.load(open('c.json'))\nc.update(DEBUG=True, **opts)\napp.config.update(c)",
    "c = json.load(open('c.json'))\nc = fix(c)\napp.config.update(c)",
    "c = json.load(open('c.json'))\nc |= extra()\napp.config.update(c)",
    "e = os.environ.copy()\nhelpers.patch(e)\napp.config.update(e)",
])
def test_anything_else_done_to_a_loaded_dict_makes_every_value_unknown(tmp_path, stmt):
    a, got = _r5_cfg(tmp_path, stmt)
    assert a.complete is False, stmt
    assert got["SESSION_COOKIE_SECURE"] == ("unknown", True), stmt


@pytest.mark.parametrize("stmt", [
    "c = json.load(open('c.json'))\nn = len(c)\nx = c.get('a')\nfor k in c:\n    pass\nprint(c)\napp.config.update(c)",
    "c = json.load(open('c.json'))\napp.config.update(c)\napp.config.update(c)",
    "c = json.load(open('c.json'))\nc.pop('A', None)\ndel c['B']\napp.config.update(c)",
])
def test_reading_a_loaded_dict_is_not_a_change(tmp_path, stmt):
    a, got = _r5_cfg(tmp_path, stmt)
    assert a.complete is False and got == {"SESSION_COOKIE_SECURE": ("const", True)}, stmt


@pytest.mark.parametrize("stmt", [
    "if os.getenv('X'):\n    c = json.load(open('c.json'))\nelse:\n    c = {'DEBUG': True}\napp.config.update(c)",
    "if os.getenv('X'):\n    c = {'DEBUG': True}\nelse:\n    c = json.load(open('c.json'))\napp.config.update(c)",
    "try:\n    c = json.load(open('c.json'))\nexcept OSError:\n    c = {'DEBUG': True}\napp.config.update(c)",
    "c = {'DEBUG': True}\nif os.getenv('X'):\n    c = json.load(open('c.json'))\napp.config.update(c)",
    "c = json.load(open('c.json'))\nif os.getenv('X'):\n    c = {'DEBUG': True}\napp.config.update(c)",
    "c = json.load(open('c.json'))\nc = dict(extra, **c)\napp.config.update(c)",
    "c = json.load(open('c.json'))\nfor _ in range(2):\n    c = load_more(c)\napp.config.update(c)",
])
def test_a_name_with_a_binding_that_is_not_a_deployment_source_is_not_one(tmp_path, stmt):
    a, got = _r5_cfg(tmp_path, stmt)
    assert a.complete is False, stmt
    assert got["SESSION_COOKIE_SECURE"] == ("unknown", True), stmt


def test_a_name_whose_bindings_are_all_deployment_sources_is_one(tmp_path):
    a, got = _r5_cfg(tmp_path, "if os.getenv('X'):\n    c = json.load(open('a.json'))\nelse:\n    c = json.load(open('b.json'))\n"
                               "app.config.update(c)")
    assert a.complete is False and got == {"SESSION_COOKIE_SECURE": ("const", True)}


def test_a_loaded_dict_read_in_a_with_block_still_gets_its_exact_changes(tmp_path):
    a, got = _r5_cfg(tmp_path, "with open('c.json') as f:\n    c = json.load(f)\nc['DEBUG'] = True\napp.config.update(c)")
    assert a.complete is False and got == {"SESSION_COOKIE_SECURE": ("const", True), "DEBUG": ("const", True)}


@pytest.mark.parametrize("stmt", [
    "c = json.load(open('c.json'))\nc['DEBUG'] = True\nlambda: c.update(DEBUG=False)\napp.config.update(c)",
    "c = json.load(open('c.json'))\nc['DEBUG'] = False\nc.clear()\napp.config.update(c)",
    "c = json.load(open('c.json'))\nc['DEBUG'] = False\ndel c['DEBUG']\napp.config.update(c)",
    "c = json.load(open('c.json'))\nc['DEBUG'] = False\nc.pop('DEBUG')\napp.config.update(c)",
    "c = json.load(open('c.json'))\nc['DEBUG'] = False\ndef g():\n    c['DEBUG'] = True\ng()\napp.config.update(c)",
])
def test_a_set_key_that_may_be_changed_or_removed_again_is_unknown(tmp_path, stmt):
    a, got = _r5_cfg(tmp_path, stmt)
    assert a.complete is False and got["DEBUG"][0] == "unknown", stmt


def test_the_changes_to_a_loaded_dict_apply_in_source_order(tmp_path):
    a, got = _r5_cfg(tmp_path, "c = json.load(open('c.json'))\nc.setdefault('DEBUG', False)\nc['DEBUG'] = True\n"
                               "app.config.update(c)")
    assert got["DEBUG"] == ("const", True)
    a, got = _r5_cfg(tmp_path / "b", "c = json.load(open('c.json'))\nc['DEBUG'] = True\nc.setdefault('DEBUG', False)\n"
                                     "app.config.update(c)")
    assert got["DEBUG"][0] == "unknown"


# -- fix round 5, item 3: config files that are in the repo ---------------------------------------------

_R5_FILE = "DEBUG = True\nSECRET_KEY = 'x'\nDEBUG_TB = 1\nmy_debug = 2\n"


def _r5_file(tmp_path, stmt, files, head=_R4_HEAD, app="app.py"):
    got = flask(tmp_path, {app: head + stmt + "\n", **files})
    a = got["app"]
    return a, {k: (v.state, v.value) for k, v in a.values.items()}


@pytest.mark.parametrize("stmt,files", [
    ("app.config.from_pyfile('settings.py')", {"settings.py": _R5_FILE}),
    ("app.config.from_pyfile('settings.py', silent=True)", {"settings.py": _R5_FILE}),
    ("app.config.from_pyfile('settings.py')", {"instance/settings.py": _R5_FILE}),
    ("app.config.from_pyfile('settings.py')", {"pkg/settings.py": _R5_FILE}),
    ("app.config.from_file('settings.toml', load=tomllib.load)", {"settings.toml": 'DEBUG = true\nSECRET_KEY = "x"\n'}),
    ("app.config.from_json('settings.json')", {"settings.json": '{"DEBUG": true, "SECRET_KEY": "x"}'}),
    ("c = json.load(open('settings.json'))\napp.config.update(c)", {"settings.json": '{"DEBUG": true, "SECRET_KEY": "x"}'}),
    ("app.config.update(json.load(open('settings.json')))", {"settings.json": '{"DEBUG": true, "SECRET_KEY": "x"}'}),
    ("with open('settings.yml') as f:\n    c = yaml.safe_load(f)\napp.config.update(c)",
     {"settings.yml": "DEBUG: true\nSECRET_KEY: x\n"}),
    ("app.config.from_mapping(tomllib.load(open('settings.toml', 'rb')))", {"settings.toml": 'DEBUG = true\nSECRET_KEY = "x"\n'}),
    ("app.config.from_pyfile('conf/../settings.py')", {"settings.py": _R5_FILE}),
])
def test_a_config_file_in_the_repo_makes_the_keys_it_names_unknown(tmp_path, stmt, files):
    a, got = _r5_file(tmp_path, stmt, files, app="pkg/app.py" if "pkg/settings.py" in files else "app.py")
    assert a.complete is False, stmt
    assert got["SESSION_COOKIE_SECURE"] == ("const", True)
    assert got["DEBUG"] == ("unknown", None) and got["SECRET_KEY"] == ("unknown", None), stmt
    assert "my_debug" not in got


def test_a_key_the_file_names_keeps_the_earlier_readable_value(tmp_path):
    a, got = _r5_file(tmp_path, "app.config['DEBUG'] = False\napp.config.from_pyfile('settings.py')",
                      {"settings.py": _R5_FILE})
    assert got["DEBUG"] == ("unknown", False) and got["DEBUG_TB"][0] == "unknown"
    assert "my_debug" not in got


@pytest.mark.parametrize("stmt,files", [
    ("app.config.from_pyfile('missing.py')", {}),
    ("app.config.from_pyfile('missing.py', silent=True)", {"settings.py": _R5_FILE}),
    ("app.config.from_pyfile('../outside.py')", {}),
    ("app.config.from_pyfile('/etc/app/settings.py')", {}),
    ("app.config.from_pyfile(os.path.join(os.getcwd(), 'settings.py'))", {"settings.py": _R5_FILE}),
    ("app.config.from_pyfile(name)", {"settings.py": _R5_FILE}),
    ("app.config.from_pyfile(os.environ['CFG'])", {"settings.py": _R5_FILE}),
    ("c = json.load(open('missing.json'))\napp.config.update(c)", {"settings.json": '{"DEBUG": true}'}),
    ("c = json.load(open(os.environ['CFG']))\napp.config.update(c)", {"settings.json": '{"DEBUG": true}'}),
])
def test_a_file_that_is_not_in_the_repo_or_whose_path_cannot_be_read_stays_a_deployment_source(tmp_path, stmt, files):
    a, got = _r5_file(tmp_path, stmt, files)
    assert a.complete is False and got == {"SESSION_COOKIE_SECURE": ("const", True)}, stmt


def test_a_config_file_is_matched_by_whole_words(tmp_path):
    a, got = _r5_file(tmp_path, "app.config.from_pyfile('settings.py')",
                      {"settings.py": "MY_DEBUG = 1\nDEBUGGER = 2\ndebug = 3\nDebug = 4\n"})
    assert set(got) == {"SESSION_COOKIE_SECURE", "MY_DEBUG", "DEBUGGER"}


def test_a_config_file_is_not_run(tmp_path):
    a, got = _r5_file(tmp_path, "app.config.from_pyfile('settings.py')",
                      {"settings.py": "raise SystemExit\nimport os\nos.system('x')\nVALUE = 1\n"})
    assert a.complete is False and got["VALUE"] == ("unknown", None)


# -- fix round 5, item 9: current_app.config handed to a library call -----------------------------------

_R5_CUR = ("from flask import Flask, current_app\nimport logging\nimport json\nimport redis\nfrom db import connect\n"
           "log = logging.getLogger(__name__)\napp = Flask(__name__)\napp.config['SESSION_COOKIE_SECURE'] = True\n"
           "def helper(c):\n    return 1\ndef view():\n    STMT\n")


@pytest.mark.parametrize("stmt", [
    "connect(current_app.config)", "dict(current_app.config)", "log.info(current_app.config)",
    "logging.getLogger().info(current_app.config)", "redis.Redis(**current_app.config)",
    "connect(config=current_app.config)", "len(current_app.config)", "print(current_app.config)",
    "x = current_app.config\n    connect(x)", "json.dumps(dict(current_app.config))",
    "connect(current_app._get_current_object())", "connect(current_app)",
])
def test_current_app_config_handed_to_a_library_call_keeps_the_app_complete(tmp_path, stmt):
    a = flask(tmp_path, {"app.py": _R5_CUR.replace("STMT", stmt)})["app"]
    assert a.complete is True, stmt
    assert {k: (v.state, v.value) for k, v in a.values.items()} == {"SESSION_COOKIE_SECURE": ("const", True)}


@pytest.mark.parametrize("stmt", [
    "helper(current_app.config)", "helper(current_app)", "x = current_app.config\n    helper(x)",
    "unknown_thing(current_app.config)", "obj.method(current_app.config)",
])
def test_current_app_config_handed_to_anything_else_is_still_an_escape(tmp_path, stmt):
    a = flask(tmp_path, {"app.py": _R5_CUR.replace("STMT", stmt)})["app"]
    assert a.complete is False, stmt


def test_a_library_call_does_not_hide_an_unlinked_app_like_name(tmp_path):
    src = ("from flask import Flask\nfrom db import connect\napp = Flask(__name__)\n"
           "def f(thing):\n    connect(thing.app)\n    thing.app.debug = True\n")
    assert flask(tmp_path, {"app.py": src})["app"].complete is False


# -- fix round 5, item 8: an incomplete result is never silent -------------------------------------------

def _incomplete_note(notes):
    return [n for n in notes if "could not be confirmed" in n]


def test_a_note_lists_every_incomplete_settings_view_flask_app_and_asgi_app(tmp_path):
    p = proj(tmp_path, {
        "proj/__init__.py": "", "proj/settings.py": "from extra import *\nDEBUG = False\n",
        "proj/settings_dev.py": "from extra import *\n",
        "flask_app.py": "from flask import Flask\napp = Flask(__name__)\napp.config.from_envvar('S')\n",
        "done.py": "from flask import Flask\nok = Flask(__name__)\nok.config['A'] = 1\n",
        "api.py": "from fastapi import FastAPI\napi = FastAPI(**opts)\n",
        "tests/test_x.py": "from flask import Flask\nt = Flask(__name__)\nt.config.from_envvar('S')\n"})
    notes = cm.config_notes(p)
    assert len(notes) == 1
    (n,) = _incomplete_note(notes)
    assert "proj/settings.py:1" in n and "flask_app.py:2" in n and "api.py:2" in n
    assert "done.py" not in n and "settings_dev" not in n and "test_x" not in n
    assert "manual check" in n and "from_envvar at flask_app.py:3" in notes[0]


def test_the_incomplete_note_lists_ten_and_counts_the_rest(tmp_path):
    files = {f"a{i:02d}.py": "from flask import Flask\napp = Flask(__name__)\napp.config.from_envvar('S')\n" for i in range(13)}
    (n,) = _incomplete_note(cm.config_notes(proj(tmp_path, files)))
    assert n.count(".py:2") == 10 and "a09.py:2" in n and "a10.py:2" not in n and "3 more" in n


def test_no_incomplete_note_when_everything_is_complete(tmp_path):
    p = proj(tmp_path, {"app.py": "from flask import Flask\napp = Flask(__name__)\napp.config['A'] = 1\n",
                        "settings.py": "DEBUG = False\n", "api.py": "from fastapi import FastAPI\napi = FastAPI()\n"})
    assert cm.config_notes(p) == []


def test_the_incomplete_note_reaches_the_owner_result_exactly_once(tmp_path):
    import pytaint
    files = {"requirements.txt": "flask\nfastapi\n",
             "app.py": "from flask import Flask\napp = Flask(__name__)\napp.config.update(load_settings())\n",
             "api.py": "from fastapi import FastAPI\napi = FastAPI(**opts)\n"}
    results = pytaint.run_results(tmp_path, files, ["flask", "fastapi"])
    hits = [(r.framework, n) for r in results for n in _incomplete_note(r.notes)]
    assert len(hits) == 1 and hits[0][0] == "flask", hits
    assert "app.py:2" in hits[0][1] and "api.py:2" in hits[0][1]
    clean = pytaint.run_results(tmp_path / "ok", {"app.py": "from flask import Flask\napp = Flask(__name__)\n"}, ["flask"])
    assert not [n for r in clean for n in _incomplete_note(r.notes)]


def test_the_incomplete_note_for_a_django_project_reaches_the_django_result(tmp_path):
    import pytaint
    files = {"manage.py": "", "requirements.txt": "django\n", "proj/__init__.py": "",
             "proj/settings.py": "from extra import *\nDEBUG = False\n"}
    results = pytaint.run_results(tmp_path, files, ["django", "generic"])
    hits = [(r.framework, n) for r in results for n in _incomplete_note(r.notes)]
    assert len(hits) == 1 and hits[0][0] == "django" and "proj/settings.py:1" in hits[0][1], hits


@pytest.mark.parametrize("caller", [
    "import functools\nfrom app import create_app\napplication = functools.partial(create_app, {'SESSION_COOKIE_SECURE': False})()\n",
    "from app import create_app\nF = {'a': create_app}\napplication = F['a']({'SESSION_COOKIE_SECURE': False})\n",
    "import app as a\nrun = a.create_app\nfn = [run][0]\napplication = fn({'SESSION_COOKIE_SECURE': False})\n",
    "from app import create_app\ndef go(f):\n    return f({'SESSION_COOKIE_SECURE': False})\napplication = go(create_app)\n",
])
def test_a_factory_used_as_a_value_makes_its_callers_unknown(tmp_path, caller):
    a = flask(tmp_path, {"app.py": _R5_FACTORY, "wsgi.py": caller})["app"]
    assert a.values["SESSION_COOKIE_SECURE"].state == "unknown", caller
    assert a.complete is False


def test_a_factory_that_is_only_called_or_imported_keeps_its_default(tmp_path):
    a = flask(tmp_path, {"app.py": _R5_FACTORY + "application = create_app()\n",
                         "wsgi.py": "from app import create_app\nimport app as m\nmk = create_app\nx = mk()\ny = m.create_app()\n"})["app"]
    assert a.complete is True and a.values["SESSION_COOKIE_SECURE"].state == "const"


# -- partly readable containers and list changes (Task 3 fix round 1) -----------------------------------------------


def _dj(tmp_path, body):
    return settings(tmp_path, {"settings.py": "import os\n" + body})["settings"]


def test_partial_list_keeps_every_element_in_place(tmp_path):
    v = _dj(tmp_path, 'L = ["a", get(), os.environ["H"], "b"]\n').get("L")
    assert v.state == "unknown" and v.partial is True
    assert v.full == ["a", cm.UNREADABLE, cm.ENV_READ, "b"]
    assert v.value == ["a", "b"]  # unchanged: readable elements only


def test_partial_dict_keeps_keys_and_nested_containers(tmp_path):
    body = ('BASE_DIR = get_base()\nLOGGING = {"version": 1, "disable_existing_loggers": False, '
            '"handlers": {"f": {"class": "x", "filename": os.path.join(BASE_DIR, "x.log")}}}\n')
    v = _dj(tmp_path, body).get("LOGGING")
    assert v.state == "unknown" and v.partial is True
    assert v.full["version"] == 1 and v.full["disable_existing_loggers"] is False
    assert v.full["handlers"]["f"]["class"] == "x" and v.full["handlers"]["f"]["filename"] is cm.UNREADABLE


def test_placeholders_equal_nothing_real_and_refuse_truthiness():
    for p in (cm.UNREADABLE, cm.ENV_READ):
        for real in (None, "", 0, False, [], {}, "*", "unreadable"):
            assert p != real and not (p == real)
        with pytest.raises(TypeError):
            bool(p)
    assert cm.UNREADABLE != cm.ENV_READ and cm.UNREADABLE == cm.UNREADABLE
    assert cm.UNREADABLE not in ["a", None, ""] and "*" not in [cm.UNREADABLE]


@pytest.mark.parametrize("expr", [
    '["a"] + extra()', '[*get(), "a"]', '{**get(), "a": 1}', '{get(): 1}', '{"a": 1, **get()}',
    '("a", *get())', 'get()',
])
def test_shapes_that_are_not_known_are_not_partial(tmp_path, expr):
    v = _dj(tmp_path, f"L = {expr}\n").get("L")
    assert v.state == "unknown" and v.partial is False and v.full is None


def test_const_container_is_not_partial(tmp_path):
    v = _dj(tmp_path, 'L = ["a", "b"]\n').get("L")
    assert v.state == "const" and v.partial is False and v.full is None


@pytest.mark.parametrize("expr", [
    "len(L)", "L[0]", "L[1]", "L[0:1]", "L[::2]", '"a" in L', '"*" in L', "bool(L)", "not L",
    'L + ["z"]', 'L == ["a", "b"]', "str(L)", 'list(L)', 'tuple(L)', 'sorted(L)', '",".join(L)',
    "L * 2", "L[-1]", "L.copy()", "L and 1", "L or 1", "[x for x in L]", "set(L)", "L if L else 2",
])
def test_operations_on_a_partial_container_never_yield_a_const(tmp_path, expr):
    v = _dj(tmp_path, f'L = ["a", get()]\nX = {expr}\n').get("X")
    assert v.state != "const", (expr, v)


def test_partial_dict_operations_never_yield_a_const(tmp_path):
    for expr in ('D["k"]', 'D.get("k")', '"k" in D', "len(D)", "bool(D)", "list(D.values())", "dict(D)", "{**D}"):
        v = _dj(tmp_path, f'D = {{"a": 1, "k": get()}}\nX = {expr}\n').get("X")
        assert v.state != "const", (expr, v)


def test_partial_survives_a_plain_alias_and_dies_on_a_change(tmp_path):
    v = _dj(tmp_path, 'L = ["a", get()]\nM = L\n').get("M")
    assert v.partial is True and v.full == ["a", cm.UNREADABLE]
    for stmt in ('L.append(get())', 'L += [get()]', 'L.pop()', 'L[0] = get()', 'del L[0]', 'L.sort()'):
        w = _dj(tmp_path, f'L = ["a", get()]\n{stmt}\n').get("L")
        assert w.state == "unknown" and w.partial is False and w.full is None, stmt


def test_partial_in_a_branch_join(tmp_path):
    same = "if c():\n    L = ['a', f()]\nelse:\n    L = ['a', g()]\n"
    v = _dj(tmp_path, same).get("L")
    assert v.state == "unknown" and v.partial is True and v.full == ["a", cm.UNREADABLE]
    other = "if c():\n    L = ['a', f()]\nelse:\n    L = ['a']\n"
    v = _dj(tmp_path, other).get("L")
    assert v.state == "unknown" and v.partial is False
    shape = "if c():\n    L = ['a', f()]\nelse:\n    L = [f(), 'a']\n"
    assert _dj(tmp_path, shape).get("L").partial is False
    cond = "L = ['a', f()]\nif c():\n    L = ['a', 'b']\n"
    assert _dj(tmp_path, cond).get("L").partial is False


def test_partial_tuple_and_nested_list(tmp_path):
    v = _dj(tmp_path, 'T = ("a", [1, get()], {"k": get()})\n').get("T")
    assert v.partial is True and v.full == ("a", [1, cm.UNREADABLE], {"k": cm.UNREADABLE})


def test_a_partial_value_assigned_to_an_unreadable_name_reads_nothing_extra(tmp_path):
    v = _dj(tmp_path, 'from elsewhere import Q\nL = [Q, "a"]\n').get("L")
    assert v.partial is True and v.full == [cm.UNREADABLE, "a"]


def test_partial_value_exported_through_a_star_import(tmp_path):
    files = {"base.py": 'import os\nL = ["a", get()]\n', "settings.py": "from base import *\n"}
    v = settings(tmp_path, files)["settings"].get("L")
    assert v.partial is True and v.full == ["a", cm.UNREADABLE]
