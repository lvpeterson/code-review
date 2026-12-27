"""Trial fixes: the ownership check beside a superuser bypass, and dependency aliases from another module."""
import pytest

from pytaint import run

# -- T4: `not user.is_superuser and item.owner_id != user.id`, alias defined in deps.py ---------

_DEPS = ("import jwt\n"
         "from typing import Annotated\n"
         "from fastapi import Depends, HTTPException\n"
         "from fastapi.security import OAuth2PasswordBearer\n"
         "from app.db import get_db\n"
         "from app.models import User\n"
         "oauth = OAuth2PasswordBearer('t')\n"
         "def get_current_user(token: str = Depends(oauth), s=Depends(get_db)) -> User:\n"
         "    payload = jwt.decode(token, 'k', algorithms=['HS256'])\n"
         "    user = s.get(User, payload.get('sub'))\n"
         "    if user is None:\n"
         "        raise HTTPException(401)\n"
         "    return user\n"
         "SessionDep = Annotated[object, Depends(get_db)]\n"
         "CurrentUser = Annotated[User, Depends(get_current_user)]\n")

# `get_current_user` lives in a module the scan does not have
_DEPS_GONE = ("from typing import Annotated\n"
              "from fastapi import Depends\n"
              "from app.db import get_db\n"
              "from app.models import User\n"
              "from missing_lib.security import get_current_user\n"
              "SessionDep = Annotated[object, Depends(get_db)]\n"
              "CurrentUser = Annotated[User, Depends(get_current_user)]\n")

_COND = "not current_user.is_superuser and (item.owner_id != current_user.id)"


def _app(cond=_COND, method="get", deps=_DEPS, extra="", params="", imports="from app.api.deps import CurrentUser, SessionDep\n",
         files=None):
    check = f"    if {cond}:\n        raise HTTPException(403)\n" if cond else ""
    act = {"get": "    return item\n", "put": "    item.name = 'x'\n    session.commit()\n    return item\n",
           "delete": "    session.delete(item)\n    session.commit()\n"}[method]
    items = ("from fastapi import APIRouter, HTTPException\n" + imports +
             "from app.models import Item, Other\n"
             "router = APIRouter()\n" + extra +
             f"@router.{method}('/items/{{id}}')\n"
             f"def h(id: int, session: SessionDep, current_user: CurrentUser{params}):\n"
             "    item = session.get(Item, id)\n"
             "    if not item:\n        raise HTTPException(404)\n" + check + act)
    return {"requirements.txt": "fastapi\n", "app/__init__.py": "", "app/api/__init__.py": "",
            "app/api/routes/__init__.py": "",
            "app/db.py": "def get_db():\n    yield make()\n",
            "app/models.py": "class User:\n    pass\nclass Item:\n    pass\nclass Other:\n    pass\n",
            "app/api/deps.py": deps,
            "app/api/routes/items.py": items,
            "app/main.py": ("from fastapi import FastAPI\nfrom app.api.routes import items\n"
                            "app = FastAPI()\napp.include_router(items.router)\n"),
            **(files or {})}


def _authz(tmp_path, files):
    return [(f.severity, f.confidence) for f in run(tmp_path, files, "fastapi") if f.check_id == "PY-AUTHZ-001"]


def _certain(got):
    return len(got) == 1 and got[0][1] is None


def _review(got):
    return len(got) == 1 and got[0][1] == "REVIEW"


@pytest.mark.parametrize("method", ["get", "put", "delete"])
def test_superuser_bypass_beside_owner_check_is_clean(tmp_path, method):
    assert _authz(tmp_path, _app(method=method)) == []


@pytest.mark.parametrize("cond", [
    _COND,
    'current_user.role != "admin" and item.owner_id != current_user.id',
    "not current_user.is_superuser and item.owner_id != current_user.id and not current_user.is_staff",
])
@pytest.mark.parametrize("method", ["get", "delete"])
def test_unavailable_user_dependency_is_review(tmp_path, cond, method):
    got = _authz(tmp_path, _app(cond, method, deps=_DEPS_GONE))
    assert _review(got), got


@pytest.mark.parametrize("prefix", [
    "is_admin = current_user.role == 'admin'\n    if not is_admin",
    "if not current_user.has_role('admin')",
    "if current_user.role not in ('admin', 'root')",
])
def test_other_user_only_bypasses_with_unknown_user_are_review(tmp_path, prefix):
    files = _app(deps=_DEPS_GONE)
    files["app/api/routes/items.py"] = files["app/api/routes/items.py"].replace(
        f"if {_COND}", f"{prefix} and item.owner_id != current_user.id")
    got = _authz(tmp_path, files)
    assert _review(got), got


@pytest.mark.parametrize("deps", [_DEPS, _DEPS_GONE], ids=["proven", "unknown"])
def test_no_comparison_is_not_cleared(tmp_path, deps):
    got = _authz(tmp_path, _app(None, deps=deps))
    assert len(got) == 1, got
    if deps is _DEPS:
        assert _certain(got), got


@pytest.mark.parametrize("cond,params", [
    ("flag and item.owner_id != current_user.id", ", flag: bool = False"),
    ("not flag and item.owner_id != current_user.id", ", flag: bool = False"),
    ("not current_user.is_superuser and flag and item.owner_id != current_user.id", ", flag: bool = False"),
    ("current_user.role != flag and item.owner_id != current_user.id", ", flag: str = ''"),
    ("not current_user.has(flag) and item.owner_id != current_user.id", ", flag: str = ''"),
    ("not current_user.is_superuser and item.owner_id == current_user.id", ""),
    ("not current_user.is_superuser or item.owner_id == current_user.id", ""),
    ("not item.public and item.owner_id != current_user.id", ""),
    ("not current_user.is_superuser and (session.get(Other, id).owner_id != current_user.id)", ""),
])
def test_still_certain(tmp_path, cond, params):
    got = _authz(tmp_path, _app(cond, params=params))
    assert _certain(got), got


@pytest.mark.parametrize("cond", ["not flag and item.owner_id != current_user.id",
                                  "not (current_user.role == flag) and item.owner_id != current_user.id"])
def test_client_data_stays_certain_with_unknown_user(tmp_path, cond):
    got = _authz(tmp_path, _app(cond, params=", flag: str = ''", deps=_DEPS_GONE))
    assert _certain(got), got


_WEAK = "def get_current_user():\n    return None\n"


def test_alias_module_wins_over_handler_module_name(tmp_path):
    assert _authz(tmp_path, _app(extra=_WEAK)) == []


def test_handler_module_name_does_not_clear_an_unknown_dependency(tmp_path):
    strong = ("def get_current_user():\n    user = lookup()\n    if user is None:\n"
              "        raise HTTPException(401)\n    return user\n")
    got = _authz(tmp_path, _app(deps=_DEPS_GONE, extra=strong))
    assert _review(got), got


def test_alias_of_an_alias(tmp_path):
    files = _app(imports="from app.api.deps import SessionDep\nfrom app.api.more import Me as CurrentUser\n",
                 extra=_WEAK,
                 files={"app/api/more.py": "from app.api.deps import CurrentUser\nMe = CurrentUser\n"})
    assert _authz(tmp_path, files) == []


def test_alias_reexported_through_a_package(tmp_path):
    files = _app(imports="from app.api import CurrentUser, SessionDep\n", extra=_WEAK,
                 files={"app/api/__init__.py": "from app.api.deps import CurrentUser, SessionDep\n"})
    assert _authz(tmp_path, files) == []


def test_alias_that_wraps_an_alias(tmp_path):
    more = ("from typing import Annotated\nfrom app.api.deps import CurrentUser\n"
            "Me = Annotated[CurrentUser, 'me']\n")
    files = _app(imports="from app.api.deps import SessionDep\nfrom app.api.more import Me as CurrentUser\n",
                 extra=_WEAK, files={"app/api/more.py": more})
    assert _authz(tmp_path, files) == []


def test_alias_cycle_does_not_hang(tmp_path):
    files = _app(deps="from app.api.more import B as CurrentUser\nSessionDep = object\n",
                 files={"app/api/more.py": "from app.api.deps import CurrentUser as A\nB = A\n"})
    assert len(_authz(tmp_path, files)) <= 1


@pytest.mark.parametrize("cond", [
    "not current_user.is_superuser and not current_user.is_staff",
    "not current_user.is_superuser and not item.public",
])
def test_unknown_user_bypass_without_an_owner_check_stays_as_reported(tmp_path, cond):
    got = _authz(tmp_path, _app(cond, deps=_DEPS_GONE))
    assert _certain(got), got
