"""Which file an import loads: every folder above the importer may be on the run-time path, a package's own binding
comes before its submodule, and a relative import is read by folder. What is not proven is for review."""
import pytest

from pytaint import run_results
from test_py_gap_resolution import (_DEP_OPEN, _DSTRICT, _FAST, _FLASK, _OPEN, _STRICT, _WRAP, _dep, _django,
                                    _fast_app, _flask_app, _state)

_S = _WRAP + _STRICT
_F = _FAST + _dep()
_BP = "from flask import Blueprint\nbp = Blueprint('b', __name__)\nfrom %s import guard\n@bp.route('/p')\n@guard\ndef p(): return 'x'\n"
_MAIN = "from flask import Flask\nfrom %s import bp\napp = Flask(__name__)\napp.register_blueprint(bp)\n"


def _not_protected(tmp_path, files, framework):
    state, found = _state(tmp_path, files, framework)
    assert state != "protected" and found, (state, [f.description for f in found])


def _protected(tmp_path, files, framework):
    state, found = _state(tmp_path, files, framework)
    assert state == "protected" and not found, (state, [f.description for f in found])


# -- C1: a file under an ancestor folder that has no marker ---------------------------------------

_C1 = {
    "flask_common_from_routes": ("flask", {
        "a/pyproject.toml": "", "a/common/g.py": _S, "a/app.py": _FLASK, "b/requirements.txt": "flask\n",
        "b/common/g.py": _OPEN, "b/routes/x.py": _BP % "common.g", "b/main.py": _MAIN % "routes.x"}),
    "flask_common_from_main": ("flask", {
        "a/pyproject.toml": "", "a/common/g.py": _S, "b/requirements.txt": "flask\n", "b/common/g.py": _OPEN,
        "b/main.py": _flask_app("from common.g import guard")}),
    "fastapi_app_package": ("fastapi", {
        "a/pyproject.toml": "", "a/app/__init__.py": "", "a/app/g.py": _F, "b/requirements.txt": "fastapi\n",
        "b/Dockerfile": "FROM python\n", "b/app/__init__.py": "", "b/app/g.py": _DEP_OPEN,
        "b/app/main.py": _fast_app("from app.g import guard")}),
    "django": ("django", {
        "a/pyproject.toml": "", "a/common/__init__.py": "", "a/common/g.py": _DSTRICT,
        **_django("b/", "from django.http import HttpResponse\nfrom common.g import guard\n@guard\n"
                        "def d(request): return HttpResponse('x')\n"),
        "b/common/__init__.py": "", "b/common/g.py": _OPEN, "b/requirements.txt": "django\n"}),
    "requirements_only": ("fastapi", {
        "a/requirements.txt": "", "a/app/__init__.py": "", "a/app/g.py": _F, "b/requirements.txt": "fastapi\n",
        "b/app/__init__.py": "", "b/app/g.py": _DEP_OPEN, "b/app/main.py": _fast_app("from app.g import guard")}),
    "one_service_library_name_fastapi": ("fastapi", {
        "b/requirements.txt": "fastapi\n", "b/app/__init__.py": "",
        "b/app/g.py": "def get_current_user():\n    return None\n",
        "b/app/main.py": _fast_app("from app.g import get_current_user", "dependencies=[Depends(get_current_user)]")}),
    "one_service_library_name_flask": ("flask", {
        "b/requirements.txt": "flask\n", "b/app/__init__.py": "",
        "b/app/g.py": "def login_required(f):\n    return f\n",
        "b/app/main.py": _flask_app("from app.g import login_required", "@login_required")}),
    "root_strict_backend_open": ("fastapi", {
        "app/__init__.py": "", "app/g.py": _F, "backend/requirements.txt": "", "backend/app/__init__.py": "",
        "backend/app/g.py": _DEP_OPEN, "backend/app/main.py": _fast_app("from app.g import guard")}),
    "run_from_a_package_folder": ("flask", {
        "g.py": _S, "svc/__init__.py": "", "svc/g.py": _OPEN, "svc/app.py": _flask_app()}),
    "src_layout_without_marker": ("flask", {
        "a/pyproject.toml": "", "a/src/pk/__init__.py": "", "a/src/pk/g.py": _S, "b/requirements.txt": "",
        "b/src/pk/__init__.py": "", "b/src/pk/g.py": _OPEN, "b/src/pk/app.py": _flask_app("from pk.g import guard")}),
    "shared_library_folder": ("flask", {
        "libs/common/g.py": _OPEN, "services/b/app.py": _flask_app("from common.g import guard")}),
    "shared_library_folder_library_name": ("flask", {
        "libs/common/g.py": "def login_required(f):\n    return f\n",
        "services/b/app.py": _flask_app("from common.g import login_required", "@login_required")}),
    "single_part_library_name_elsewhere": ("flask", {
        "libs/decorators.py": "def login_required(f):\n    return f\n",
        "services/b/app.py": _flask_app("from decorators import login_required", "@login_required")}),
}


@pytest.mark.parametrize("case", sorted(_C1))
def test_c1_an_open_file_above_or_beside_the_importer_is_not_protected(tmp_path, case):
    framework, files = _C1[case]
    _not_protected(tmp_path, files, framework)


def test_c1_two_library_folders_are_review(tmp_path):
    files = {"x/common/g.py": _S, "y/common/g.py": _OPEN, "services/b/app.py": _flask_app("from common.g import guard")}
    state, found = _state(tmp_path, files, "flask")
    assert state == "unknown" and [f.confidence for f in found] == ["REVIEW"]


_C1_OK = {
    "only_file_in_a_folder_without_marker": ("fastapi", {
        "a/pyproject.toml": "", "b/requirements.txt": "", "b/app/__init__.py": "", "b/app/g.py": _F,
        "b/app/main.py": _fast_app("from app.g import guard")}),
    "service_marker_hides_neighbours_and_root": ("flask", {
        "common/g.py": _OPEN, "a/common/g.py": _OPEN, "b/pyproject.toml": "", "b/common/g.py": _S,
        "b/x/app.py": _flask_app("from common.g import guard")}),
    "root_and_service_both_marked_absolute": ("flask", {
        "pyproject.toml": "", "app/__init__.py": "", "app/g.py": _OPEN, "services/x/pyproject.toml": "",
        "services/x/app/__init__.py": "", "services/x/app/g.py": _S,
        "services/x/app/main.py": _flask_app("from app.g import guard")}),
    "library_import_with_no_twin": ("flask", {
        "app/__init__.py": "", "app/app.py": _flask_app("from flask_login import login_required", "@login_required")}),
}


@pytest.mark.parametrize("case", sorted(_C1_OK))
def test_c1_correct_layouts_stay_protected(tmp_path, case):
    framework, files = _C1_OK[case]
    _protected(tmp_path, files, framework)


# Found only by the ending of its path: an installed package may have the same name, so it is for review.
_C1_ENDING = {
    "shared_library_folder_strict": ("flask", {
        "libs/common/g.py": _S, "services/b/app.py": _flask_app("from common.g import guard")}),
    "tests_folder_copy": ("flask", {
        "tests/common/g.py": _OPEN, "libs/common/g.py": _S, "services/b/app.py": _flask_app("from common.g import guard")}),
}


@pytest.mark.parametrize("case", sorted(_C1_ENDING))
def test_c1_a_strict_file_found_only_by_its_ending_is_for_review(tmp_path, case):
    framework, files = _C1_ENDING[case]
    routes = [r for res in run_results(tmp_path, files, [framework]) for r in res.routes]
    assert routes and all(r.meta["auth_state"] == "unknown" for r in routes), [r.meta for r in routes]


def test_c1_a_module_named_like_a_library_in_a_package_is_not_read_for_the_library(tmp_path):
    files = {"app/__init__.py": "", "app/jwt.py": "def helper(): pass\n",
             "app/main.py": _fast_app("import jwt", "dependencies=[Depends(guard)]").replace(
                 "app = FastAPI()", _dep() + "app = FastAPI()")}
    _protected(tmp_path, files, "fastapi")


def test_c1_an_ownership_helper_of_the_own_service_does_not_clear(tmp_path):
    model = ("from flask_sqlalchemy import SQLAlchemy\ndb = SQLAlchemy()\nclass Doc(db.Model):\n"
             "    id = db.Column(db.Integer)\n    owner_id = db.Column(db.Integer)\n")
    check = ("from flask import abort\nfrom flask_login import current_user\ndef owned(o):\n"
             "    if o.owner_id != current_user.id: abort(403)\n")
    app = (_FLASK + "from flask_login import login_required\nfrom models import Doc\nfrom c.h import owned\n"
           "@app.route('/p/<int:i>')\n@login_required\ndef p(i):\n    o = Doc.query.get(i)\n    owned(o)\n"
           "    return o.x\n")
    files = {"a/pyproject.toml": "", "a/c/h.py": check, "b/c/h.py": "def owned(o): pass\n", "b/models.py": model,
             "b/r/x.py": app}
    res = run_results(tmp_path, files, ["flask"])
    assert [f.check_id for x in res for f in x.findings if f.check_id == "PY-AUTHZ-001"]


# -- C6: a relative import is read by folder ----------------------------------------------------

_LR_OPEN = "def login_required(f):\n    return f\n"


@pytest.mark.parametrize("name", ["login_required", "jwt_required"])
def test_c6_relative_import_of_a_package_that_lost_its_name(tmp_path, name):
    files = {"api/pyproject.toml": "", "api/app/__init__.py": "", "api/app/g.py": _S,
             "app/__init__.py": _flask_app(f"from .g import {name}", f"@{name}"),
             "app/g.py": _LR_OPEN.replace("login_required", name)}
    _not_protected(tmp_path, files, "flask")


def test_c6_relative_import_of_the_strict_file_stays_protected(tmp_path):
    files = {"api/pyproject.toml": "", "api/app/__init__.py": "", "api/app/g.py": _LR_OPEN.replace("login_required", "guard"),
             "app/__init__.py": _flask_app("from .g import guard"), "app/g.py": _S}
    _protected(tmp_path, files, "flask")


# -- C2: a package's own binding comes before its submodule -------------------------------------

_SWITCH = "import os\nif os.environ.get('DEV'):\n    from . import dev as auth\nelse:\n    from . import auth\n"
_TRY = "try:\n    from . import dev as auth\nexcept ImportError:\n    from . import auth\n"
_DJ_VIEW = "from django.http import HttpResponse\nfrom sec import auth\n@auth.guard\ndef d(request): return HttpResponse('x')\n"

_C2 = {
    "flask_switch": ("flask", {"sec/__init__.py": _SWITCH, "sec/auth.py": _S, "sec/dev.py": _OPEN,
                               "app.py": _flask_app("from sec import auth", "@auth.guard")}),
    "flask_try": ("flask", {"sec/__init__.py": _TRY, "sec/auth.py": _S, "sec/dev.py": _OPEN,
                            "app.py": _flask_app("from sec import auth", "@auth.guard")}),
    "fastapi_switch": ("fastapi", {"sec/__init__.py": _SWITCH, "sec/auth.py": _F, "sec/dev.py": _DEP_OPEN,
                                   "app.py": _fast_app("from sec import auth", "dependencies=[Depends(auth.guard)]")}),
    "django_switch": ("django", {"sec/__init__.py": _SWITCH, "sec/auth.py": _DSTRICT, "sec/dev.py": _OPEN,
                                 **_django("", _DJ_VIEW)}),
    "flask_function_named_like_the_submodule": ("flask", {
        "sec/__init__.py": "from .login_required import login_required\n", "sec/login_required.py": _LR_OPEN,
        "app.py": _flask_app("from sec import login_required", "@login_required")}),
    "flask_object_beside_a_strict_submodule": ("flask", {
        "sec/__init__.py": "from .dev import auth\n", "sec/auth.py": _S,
        "sec/dev.py": "class _A:\n    def guard(self, f):\n        return f\nauth = _A()\n",
        "app.py": _flask_app("from sec import auth", "@auth.guard")}),
}


@pytest.mark.parametrize("case", sorted(_C2))
def test_c2_the_package_binding_comes_first(tmp_path, case):
    framework, files = _C2[case]
    _not_protected(tmp_path, files, framework)


@pytest.mark.parametrize("init", ["", "from . import auth\n", "from .auth import guard\n"])
def test_c2_a_submodule_import_stays_protected(tmp_path, init):
    files = {"sec/__init__.py": init, "sec/auth.py": _S, "app.py": _flask_app("from sec import auth", "@auth.guard")}
    _protected(tmp_path, files, "flask")


def test_c2_a_function_named_like_its_module_stays_protected(tmp_path):
    files = {"sec/__init__.py": "from .guard import guard\n", "sec/guard.py": _S,
             "app.py": _flask_app("from sec import guard")}
    _protected(tmp_path, files, "flask")


@pytest.mark.parametrize("near_open", [True, False])
def test_c1_a_django_service_with_manage_py_reads_its_own_file(tmp_path, near_open):
    mine, other = (_OPEN, _DSTRICT) if near_open else (_DSTRICT, _OPEN)
    state, _ = _state(tmp_path, {"g.py": other, "svc/g.py": mine, **_django("svc/")}, "django")
    assert state == ("unprotected" if near_open else "protected")


def test_c1_a_bare_verifier_name_that_matches_a_project_file_is_not_trusted(tmp_path):
    guard = _WRAP + ("from checks import verify_token\n"
                     "def guard(f):\n    @wraps(f)\n    def w(*a, **k):\n        verify_token()\n"
                     "        return f(*a, **k)\n    return w\n")
    files = {"libs/checks.py": "def verify_token():\n    return None\n", "svc/g.py": guard, "svc/app.py": _flask_app()}
    _not_protected(tmp_path, files, "flask")
