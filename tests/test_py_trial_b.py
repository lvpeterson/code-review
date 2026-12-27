"""Trial fixes: owner OR admin written as separate statements, newer syntax in unparsed files,
and what makes a project Django."""
import pytest

from pytaint import run

# -- Part 0: owner OR admin as separate statements -------------------------------------

_AUTH = ("import jwt\n"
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

_OWNER = "if user == current_user:\n    return user\n"
_ROLE = "if not current_user.is_superuser:\n    raise HTTPException(status_code=403)\n"
_REST = "if user is None:\n    raise HTTPException(status_code=404)\nreturn user\n"


def _app(body, single, params=""):
    body = "".join(f"    {line}\n" for line in body.splitlines())
    handler = ("@router.get('/users/{user_id}')\n"
               f"def read_user(user_id: int, session: SessionDep, current_user: CurrentUser{params}):\n"
               "    user = session.get(User, user_id)\n" + body)
    files = {"requirements.txt": "fastapi\n", "app/__init__.py": "",
             "app/db.py": "def get_db():\n    yield make()\n",
             "app/models.py": "class User:\n    pass\n"}
    if single:
        files["app/main.py"] = (_AUTH + "from fastapi import APIRouter, FastAPI\nrouter = APIRouter()\n"
                                + handler + "app = FastAPI()\napp.include_router(router)\n")
    else:
        files["app/deps.py"] = _AUTH
        files["app/users.py"] = ("from fastapi import APIRouter, HTTPException\n"
                                 "from app.deps import CurrentUser, SessionDep\n"
                                 "from app.models import User\nrouter = APIRouter()\n" + handler)
        files["app/main.py"] = ("from fastapi import FastAPI\nfrom app import users\n"
                                "app = FastAPI()\napp.include_router(users.router)\n")
    return files


def _authz(tmp_path, files):
    return [(f.severity, f.confidence) for f in run(tmp_path, files, "fastapi") if f.check_id == "PY-AUTHZ-001"]


_FORMS = pytest.mark.parametrize("single", [False, True], ids=["alias_in_deps", "one_file"])


@_FORMS
@pytest.mark.parametrize("body", [
    _OWNER + _ROLE + _REST,
    _OWNER + "if not (current_user.is_superuser or current_user.is_staff):\n    raise HTTPException(403)\n" + _REST,
    _OWNER + "if current_user.role != 'admin':\n    raise HTTPException(403)\n" + _REST,
    _OWNER + _ROLE + "user.name = 'x'\nreturn user\n",
    "if current_user.is_superuser:\n    return user\nif user != current_user:\n    raise HTTPException(403)\n"
    "return user\n",
], ids=["reported", "either_flag", "role_name", "write_after", "bypass_first"])
def test_owner_or_admin_in_statements_is_review(tmp_path, single, body):
    got = _authz(tmp_path, _app(body, single))
    assert len(got) == 1 and got[0][1] == "REVIEW", got


@_FORMS
@pytest.mark.parametrize("body,params", [
    (_OWNER + "user.name = 'x'\n" + _ROLE + _REST, ""),
    (_OWNER + "if flag:\n    return user\n" + _ROLE + _REST, ", flag: bool = False"),
    (_OWNER + "if not flag:\n    raise HTTPException(403)\n" + _REST, ", flag: bool = False"),
    (_OWNER + "if not user.is_superuser:\n    raise HTTPException(403)\n" + _REST, ""),
    (_OWNER + "if not current_user.is_superuser:\n    log()\n" + _REST, ""),
    (_OWNER + "if current_user.is_superuser:\n    raise HTTPException(403)\n" + _REST, ""),
    (_OWNER + "if current_user.is_superuser is False:\n    return user\nraise HTTPException(403)\n", ""),
    (_OWNER + "if current_user.is_superuser == False:\n    return user\nraise HTTPException(403)\n", ""),
    (_OWNER + "if current_user.role != 'admin':\n    return user\nraise HTTPException(403)\n", ""),
    (_OWNER + "if not current_user.is_superuser and flag:\n    raise HTTPException(403)\n" + _REST,
     ", flag: bool = False"),
    (_OWNER + "try:\n    if not current_user.is_superuser:\n        raise HTTPException(403)\n"
     "except HTTPException:\n    pass\n" + _REST, ""),
], ids=["write_before", "return_before", "client_flag", "object_flag", "no_exit", "wrong_polarity",
        "is_false", "eq_false", "not_admin_body", "and_client", "swallowed"])
def test_owner_or_admin_still_certain(tmp_path, single, body, params):
    got = _authz(tmp_path, _app(body, single, params))
    assert len(got) == 1 and got[0][1] is None, got
