"""A FastAPI dependency made by a call protects only when everything the call can hand back runs the check. A path
that gives back a do-nothing function leaves the route for review."""
import pytest

from pytaint import run_results
from test_py_gap_bare_return import _SITES
from test_py_gap_bare_return import _state as _decorated_state

_HEAD = ("from functools import partial, lru_cache\n"
         "from typing import Annotated\n"
         "import jwt\n"
         "import settings\n"
         "from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Security\n"
         "from fastapi.security import HTTPBearer, OAuth2PasswordBearer\n"
         "app = FastAPI()\n"
         "oauth2 = OAuth2PasswordBearer(tokenUrl='token')\n"
         "def get_current_user(token: str = Depends(oauth2)):\n"
         "    try:\n"
         "        return jwt.decode(token, settings.KEY, algorithms=['HS256'])\n"
         "    except jwt.PyJWTError:\n"
         "        raise HTTPException(status_code=401)\n")


def _in(block, levels=1):
    return "".join("    " * levels + line + "\n" for line in block.splitlines())


def _dep(name="dep", levels=1, kw=""):
    """A dependency whose own body denies."""
    return _in(f"{kw}def {name}(request: Request):\n"
               "    token = request.headers.get('authorization')\n"
               "    if not token:\n"
               "        raise HTTPException(status_code=401)\n"
               "    return jwt.decode(token, settings.KEY, algorithms=['HS256'])", levels)


def _user_dep(levels=1):
    """A dependency that takes the logged-in user and denies the wrong role."""
    return _in("def dep(user=Depends(get_current_user)):\n"
               "    if user['role'] != role:\n"
               "        raise HTTPException(status_code=403)\n"
               "    return user", levels)


_OFF = "    if settings.DEBUG:\n        return lambda: None\n"


def _factory(before="", after="    return dep\n", dep=None, sig="role"):
    return f"def require({sig}):\n" + before + (dep or _dep()) + after


def _class(call=None, extra=""):
    return ("class Require:\n    def __init__(self, role, enforce=True):\n        self.role = role\n" + extra
            + (call or _dep("__call__").replace("(request: Request)", "(self, request: Request)")))


def _route(use, name="p"):
    return f"@app.post('/admin')\ndef {name}(user={use}):\n    return 1\n"


_USE = "Depends(require('x'))"

BAD = {
    "lambda": _factory(_OFF) + _route(_USE),
    "lambda_after": _factory(after="    if settings.DEBUG:\n        return lambda: None\n    return dep\n") + _route(_USE),
    "noop_def": _factory("    def skip():\n        return None\n    if settings.DEBUG:\n        return skip\n") + _route(_USE),
    "noop_module": "def skip():\n    return None\n" + _factory("    if settings.DEBUG:\n        return skip\n") + _route(_USE),
    "conditional": _factory(after="    return (lambda: None) if settings.DEBUG else dep\n") + _route(_USE),
    "or": _factory(after="    return settings.SKIP or dep\n") + _route(_USE),
    "second_name": _factory(after="    out = dep\n    if settings.DEBUG:\n        out = lambda: None\n    return out\n")
    + _route(_USE),
    "no_return": _factory(after="    if not settings.DEBUG:\n        return dep\n") + _route(_USE),
    "bare_return": _factory("    if settings.DEBUG:\n        return\n") + _route(_USE),
    "with_user": _factory(_OFF, dep=_user_dep()) + _route(_USE),
    "security": _factory(_OFF) + _route("Security(require('x'), scopes=['a'])"),
    "keyword": _factory(_OFF) + _route("Depends(dependency=require('x'))"),
    "literal_on": _factory("    if off:\n        return lambda: None\n", sig="role, off=False")
    + _route("Depends(require('x', off=True))"),
    "library_object": _factory("    if settings.DEBUG:\n        return HTTPBearer(auto_error=False)\n") + _route(_USE),
    "nested_factory": _factory(_OFF) + "def admin():\n    return require('admin')\n" + _route("Depends(admin())"),
    "returns_instance": _class() + "def require(role):\n    if settings.DEBUG:\n        return lambda: None\n"
    "    return Require(role)\n" + _route(_USE),
    "method_factory": "class Perms:\n    @staticmethod\n" + _in(_factory(_OFF)) + _route("Depends(Perms.require('x'))"),
    "cached": "@lru_cache\n" + _factory(_OFF) + _route(_USE),
    "bound_name": _factory(_OFF) + "admin = require('admin')\n" + _route("Depends(admin)"),
    "annotated": _factory(_OFF) + "@app.post('/admin')\ndef p(user: Annotated[dict, Depends(require('x'))]):\n    return 1\n",
    "alias": _factory(_OFF) + "Admin = Annotated[dict, Depends(require('admin'))]\n"
    "@app.post('/admin')\ndef p(user: Admin):\n    return 1\n",
    "on_route": _factory(_OFF) + "@app.post('/admin', dependencies=[Depends(require('x'))])\ndef p():\n    return 1\n",
    "on_router": _factory(_OFF) + "router = APIRouter(dependencies=[Depends(require('x'))])\n"
    "@router.post('/admin')\ndef p():\n    return 1\napp.include_router(router)\n",
    "on_include": _factory(_OFF) + "router = APIRouter()\n@router.post('/admin')\ndef p():\n    return 1\n"
    "app.include_router(router, dependencies=[Depends(require('x'))])\n",
    "on_app": _factory(_OFF) + "app = FastAPI(dependencies=[Depends(require('x'))])\n"
    "@app.post('/admin')\ndef p():\n    return 1\n",
    "through_dependency": _factory(_OFF) + "def outer(x=Depends(require('x'))):\n    return x\n" + _route("Depends(outer)"),
    "class_new": _class(extra="    def __new__(cls, role):\n        if settings.DEBUG:\n            return lambda: None\n"
                              "        return super().__new__(cls)\n") + _route("Depends(Require('x'))"),
    "class_new_bound": _class(extra="    def __new__(cls, role):\n        if settings.DEBUG:\n            return lambda: None\n"
                                    "        return super().__new__(cls)\n")
    + "admin = Require('x')\n" + _route("Depends(admin)"),
    "factory_denies_itself": "def require(role):\n    if role not in settings.ROLES:\n"
    "        raise HTTPException(status_code=403)\n    return lambda: None\n" + _route(_USE),
}

GOOD = {
    "plain": _factory() + _route(_USE),
    "async": _factory(dep=_dep(kw="async ")) + _route(_USE),
    "named_later": _factory(after="    dep.__name__ = role\n    return dep\n") + _route(_USE),
    "literal_off": _factory("    if off:\n        return lambda: None\n", sig="role, off=False") + _route(_USE),
    "literal_given": _factory("    if not enabled:\n        return lambda: None\n", sig="role, enabled")
    + _route("Depends(require('x', True))"),
    "raises_at_start": _factory("    if role not in settings.ROLES:\n        raise ValueError(role)\n") + _route(_USE),
    "two_checks": _factory("    if role == 'admin':\n" + _dep("strict", 2) + "        return strict\n") + _route(_USE),
    "cached": "@lru_cache\n" + _factory() + _route(_USE),
    "cached_call": "@lru_cache(maxsize=None)\n" + _factory() + _route(_USE),
    "method_factory": "class Perms:\n    @staticmethod\n" + _in(_factory()) + _route("Depends(Perms.require('x'))"),
    "bound_name": _factory() + "admin = require('admin')\n" + _route("Depends(admin)"),
    "annotated": _factory() + "@app.post('/admin')\ndef p(user: Annotated[dict, Depends(require('x'))]):\n    return 1\n",
    "alias": _factory() + "Admin = Annotated[dict, Depends(require('admin'))]\n"
    "@app.post('/admin')\ndef p(user: Admin):\n    return 1\n",
    "on_router": _factory() + "router = APIRouter(dependencies=[Depends(require('x'))])\n"
    "@router.post('/admin')\ndef p():\n    return 1\napp.include_router(router)\n",
    "on_app": _factory() + "api = FastAPI(dependencies=[Security(require('x'))])\n"
    "@api.post('/admin')\ndef p():\n    return 1\n",
    "instance": _class() + _route("Depends(Require('x'))"),
    "instance_bound": _class() + "admin = Require('admin')\n" + _route("Depends(admin)"),
    "returns_instance": _class() + "def require(role):\n    return Require(role)\n" + _route(_USE),
}

# Correct forms this scan did not read as a check before the rule either: unchanged by it, neither way.
AS_BEFORE = {
    "with_user": _factory(dep=_user_dep()) + _route(_USE),
    "two_levels": _factory(dep=_user_dep()) + "def admin():\n    return require('admin')\n" + _route("Depends(admin())"),
    "second_name": _factory(after="    checker = dep\n    return checker\n") + _route(_USE),
    "literal_inside": "def require(role, enforce=True):\n    def dep(request: Request):\n        if enforce:\n"
    "            if not request.headers.get('authorization'):\n                raise HTTPException(status_code=401)\n"
    "    return dep\n" + _route(_USE),
    "module_function": _dep("check", 0) + "def require(role):\n    return check\n" + _route(_USE),
    "module_user": "def require(role):\n    return get_current_user\n" + _route(_USE),
    "partial": "def check(role, user=Depends(get_current_user)):\n    if user['role'] != role:\n"
    "        raise HTTPException(status_code=403)\ndef require(role):\n    return partial(check, role)\n" + _route(_USE),
    "custom_error": "class NotEnough(Exception):\n    pass\ndef require_role(role):\n"
    "    def checker(user=Depends(get_current_user)):\n        if user['role'] != role:\n            raise NotEnough()\n"
    "    return checker\n" + _route("Depends(require_role('x'))"),
    "instance_helper": _class("    def check(self, request):\n        if not request.headers.get('authorization'):\n"
                              "            raise HTTPException(status_code=401)\n"
                              "    def __call__(self, request: Request):\n        self.check(request)\n")
    + _route("Depends(Require('x'))"),
    "instance_user": _class("    def __call__(self, user=Depends(get_current_user)):\n"
                            "        if user['role'] != self.role:\n            raise HTTPException(status_code=403)\n")
    + _route("Depends(Require('x'))"),
    "returns_bound": _factory() + "admin = require('admin')\ndef pick():\n    return admin\n" + _route("Depends(pick())"),
}


def _state(tmp_path, source, extra=None):
    files = {"requirements.txt": "fastapi\n", "app.py": _HEAD + source, **(extra or {})}
    results = run_results(tmp_path, files, ["fastapi"])
    routes = [r for res in results for r in res.routes]
    assert len(routes) == 1
    auth = [f for res in results for f in res.findings if f.check_id == "AUTH-001"]
    return routes[0].meta["auth_state"], routes[0].meta.get("auth_lowered", False), [f.confidence for f in auth]


_REVIEW = ("unknown", True, ["REVIEW"])
# The reading of the factory as one function refused these already.
_REFUSED_BEFORE = {"conditional", "no_return", "or", "second_name"}


@pytest.mark.parametrize("name", sorted(BAD))
def test_factory_that_can_hand_back_nothing_is_review(tmp_path, name):
    expected = ("unknown", False, ["REVIEW"]) if name in _REFUSED_BEFORE else _REVIEW
    assert _state(tmp_path, BAD[name]) == expected


@pytest.mark.parametrize("name", sorted(GOOD))
def test_correct_factory_stays_protected(tmp_path, name):
    assert _state(tmp_path, GOOD[name]) == ("protected", False, [])


_UNREAD = {"instance_helper": ('unknown', False), "instance_user": ('unknown', False), "literal_inside": ('unknown', True), "custom_error": ('unknown', True), "module_function": ('unprotected', False), "module_user": ('unprotected', False), "partial": ('unprotected', False), "returns_bound": ('unprotected', False), "second_name": ('unknown', False), "two_levels": ('unknown', True), "with_user": ('unknown', True)}


@pytest.mark.parametrize("name", sorted(AS_BEFORE))
def test_factory_never_read_as_a_check_is_as_before(tmp_path, name):
    assert _state(tmp_path, AS_BEFORE[name])[:2] == _UNREAD[name]


@pytest.mark.parametrize("off, state", [(_OFF, _REVIEW), ("", ("protected", False, []))])
@pytest.mark.parametrize("use", ["Depends(admin)", "Depends(require('x'))"])
def test_factory_in_another_file(tmp_path, off, state, use):
    deps = _HEAD + _factory(off) + "admin = require('admin')\n"
    source = "from deps import admin, require\n" + _route(use)
    assert _state(tmp_path, source, {"deps.py": deps}) == state


def test_a_choice_of_dependencies_is_review(tmp_path):
    source = _factory() + _route("Depends(require('x') if settings.STRICT else require('y'))")
    assert _state(tmp_path, source) == _REVIEW


@pytest.mark.parametrize("scheme", ["HTTPBearer()", "OAuth2PasswordBearer(tokenUrl='t')"])
def test_library_security_object_is_as_before(tmp_path, scheme):
    assert _state(tmp_path, _route(f"Depends({scheme})"))[:2] == ("unknown", False)


def test_a_factory_that_depends_on_itself_ends(tmp_path):
    source = ("def require(role):\n    def dep(x=Depends(require(role))):\n        raise HTTPException(status_code=401)\n"
              "    return dep\n" + _route(_USE))
    assert _state(tmp_path, source)[0] in ("protected", "unknown")


@pytest.mark.parametrize("default", ["x=Depends(require('x'))", "x: Annotated[dict, Depends(require('x'))]"])
def test_a_factory_in_a_signature_is_not_what_the_function_runs(tmp_path, default):
    outer = f"def outer({default}):\n    return x\n" + _route("Depends(outer)")
    assert _state(tmp_path, _factory(_OFF) + outer) == _REVIEW


@pytest.mark.parametrize("body", ["    return x\n",
                                  "    if not x:\n        raise HTTPException(status_code=401)\n    return x\n"])
def test_a_correct_factory_in_a_signature_stays_protected(tmp_path, body):
    outer = "def outer(x=Depends(require('x'))):\n" + body + _route("Depends(outer)")
    assert _state(tmp_path, _factory() + outer)[0] == "protected"


@pytest.mark.parametrize("off, state", [(_OFF, "protected"), ("", "protected")])
def test_an_own_check_beside_a_factory_still_counts(tmp_path, off, state):
    outer = ("def outer(request: Request, x=Depends(require('x'))):\n"
             "    token = request.headers.get('authorization')\n"
             "    if not token:\n        raise HTTPException(status_code=401)\n"
             "    jwt.decode(token, settings.KEY, algorithms=['HS256'])\n"
             + _route("Depends(outer)"))
    assert _state(tmp_path, _factory(off) + outer)[0] == state


_VERIFIES = ("        token = request.headers.get('authorization')\n        if not token:\n"
             "            raise HTTPException(status_code=401)\n"
             "        jwt.decode(token, settings.KEY, algorithms=['HS256'])\n")
_PRESENT = ("        if not request.headers.get('authorization'):\n"
            "            raise HTTPException(status_code=401)\n")


def _checker(body, inherited):
    """A class whose instances are the dependency, with `__call__` its own or its base's."""
    call = "    def __call__(self, request: Request):\n" + body
    init = "    def __init__(self, role=None):\n        self.role = role\n"
    return "class Base:\n" + call + "class Checker(Base):\n" + init if inherited else "class Checker:\n" + init + call


_MADE = {"argument": "def require(role):\n    return Checker(role)\n",
         "default": "def require(role=None):\n    return Checker(role)\n",
         "collected": "def require(*roles):\n    return Checker(list(roles))\n"}


@pytest.mark.parametrize("inherited", [False, True])
@pytest.mark.parametrize("made", sorted(_MADE))
def test_factory_of_a_checking_object_stays_protected(tmp_path, made, inherited):
    source = _checker(_VERIFIES, inherited) + _MADE[made] + _route(_USE)
    assert _state(tmp_path, source) == ("protected", False, [])


@pytest.mark.parametrize("source, lowered", [
    (_MADE["argument"] + _route(_USE), True),
    (_route("Depends(Checker('x'))"), False),
])
def test_a_header_presence_object_is_review_made_by_a_factory_or_not(tmp_path, source, lowered):
    assert _state(tmp_path, _checker(_PRESENT, False) + source) == ("unknown", lowered, ["REVIEW"])


# -- a class as the dependency: the constructor is what runs ------------------------------------------------

def _context(params="user=Depends(require('x'))", body="        self.user = user\n", name="Ctx"):
    return f"class {name}:\n    def __init__(self, {params}):\n" + body


_FAKE_USER = "    if settings.DEBUG:\n        return lambda: {'role': 'admin'}\n"
_USES_CTX = _route("Depends(Ctx)")

CONSTRUCTOR_BAD = {
    "param": _factory(_OFF) + _context() + _USES_CTX,
    "annotated_param": _factory(_OFF) + _context("user: Annotated[dict, Depends(require('x'))]") + _USES_CTX,
    "annotated_use": _factory(_OFF) + _context()
    + "@app.post('/admin')\ndef p(c: Annotated[Ctx, Depends(Ctx)]):\n    return 1\n",
    "security": _factory(_OFF) + _context("user=Security(require('x'), scopes=['a'])") + _route("Security(Ctx)"),
    "on_route": _factory(_OFF) + _context() + "@app.post('/admin', dependencies=[Depends(Ctx)])\ndef p():\n    return 1\n",
    "on_router": _factory(_OFF) + _context() + "router = APIRouter(dependencies=[Depends(Ctx)])\n"
    "@router.post('/admin')\ndef p():\n    return 1\napp.include_router(router)\n",
    "subclass": _factory(_OFF) + _context(name="Base") + "class Ctx(Base):\n    pass\n" + _USES_CTX,
    "extra_parameters": _factory(_OFF) + _context("request: Request, q: str = '', user=Depends(require('x'))")
    + _USES_CTX,
    "through_function": _factory(_OFF) + _context() + "def outer(c=Depends(Ctx)):\n    return c\n"
    + _route("Depends(outer)"),
    "fake_user": _factory(_FAKE_USER) + _context() + _USES_CTX,
    "with_a_checking_call": _factory(_OFF) + _context() + _dep("__call__").replace("(request", "(self, request")
    + _USES_CTX,
    "swallowed_check": _factory(_OFF) + _context("request: Request, user=Depends(require('x'))",
                                                 "        try:\n            jwt.decode(request.headers['a'], settings.KEY)\n"
                                                 "        except Exception:\n            pass\n") + _USES_CTX,
}

CONSTRUCTOR_GOOD = {
    "proven_dependency": _factory() + _context() + _USES_CTX,
    "proven_annotated": _factory() + _context("user: Annotated[dict, Depends(require('x'))]") + _USES_CTX,
    "proven_beside_another": _factory() + _context("who=Depends(get_current_user), user=Depends(require('x'))")
    + _USES_CTX,
    "subclass": _factory() + _context(name="Base") + "class Ctx(Base):\n    pass\n" + _USES_CTX,
    "checks_itself": _factory(_OFF) + _context(
        "request: Request, user=Depends(require('x'))",
        "        token = request.headers.get('authorization')\n        if not token:\n"
        "            raise HTTPException(status_code=401)\n"
        "        jwt.decode(token, settings.KEY, algorithms=['HS256'])\n") + _USES_CTX,
    "strict_name_raises": _factory(_OFF) + _context("request: Request, user=Depends(require('x'))",
                                                    "        if request.headers.get('a') != settings.KEY:\n"
                                                    "            raise ValueError()\n", "RequireAuth")
    + _route("Depends(RequireAuth)"),
}


@pytest.mark.parametrize("name", sorted(CONSTRUCTOR_BAD))
def test_constructor_that_takes_an_unproven_dependency_is_review(tmp_path, name):
    state = _state(tmp_path, CONSTRUCTOR_BAD[name])
    assert state[0] == "unknown" and state[2] == ["REVIEW"]


@pytest.mark.parametrize("name", sorted(CONSTRUCTOR_GOOD))
def test_constructor_that_is_proven_stays_protected(tmp_path, name):
    assert _state(tmp_path, CONSTRUCTOR_GOOD[name]) == ("protected", False, [])


@pytest.mark.parametrize("off, state", [(_OFF, _REVIEW), ("", ("protected", False, []))])
def test_constructor_in_another_file(tmp_path, off, state):
    deps = _HEAD + _factory(off) + _context()
    assert _state(tmp_path, "from deps import Ctx\n" + _USES_CTX, {"deps.py": deps}) == state


# -- a decorator on the class whose object is handed back ---------------------------------------------------

_MAYBE = ("def noop():\n    return None\n"
          "def maybe(c):\n    return (lambda *a: noop) if settings.DEBUG else c\n")
_KEEP = "def keep(c):\n    return c\n"
_DATA = "from dataclasses import dataclass\n"
_CLASS_DECORATORS = {"maybe": (_MAYBE, "@maybe\n", False), "keep": (_KEEP, "@keep\n", True),
                     "dataclass": (_DATA, "@dataclass\n", True), "dataclass_call": (_DATA, "@dataclass(eq=False)\n", True)}
_OBJECT_USES = {
    "made": _route("Depends(Require('x'))"),
    "factory": "def require(role):\n    return Require(role)\n" + _route(_USE),
    "bound": "admin = Require('x')\n" + _route("Depends(admin)"),
}


@pytest.mark.parametrize("use", sorted(_OBJECT_USES))
@pytest.mark.parametrize("name", sorted(_CLASS_DECORATORS))
def test_the_decorator_of_a_class_is_read_for_its_object(tmp_path, name, use):
    head, decorator, keeps = _CLASS_DECORATORS[name]
    state = _state(tmp_path, head + decorator + _class() + _OBJECT_USES[use])
    if keeps:
        assert state == ("protected", False, [])
    else:
        assert state[0] == "unknown" and state[2] == ["REVIEW"]


@pytest.mark.parametrize("site", _SITES)
@pytest.mark.parametrize("name", sorted(_CLASS_DECORATORS))
def test_the_decorator_of_a_handed_back_object_is_read(tmp_path, site, name):
    head, decorator, keeps = _CLASS_DECORATORS[name]
    guard = (head + decorator + "class Checked:\n    def __init__(self, f):\n        self.f = f\n"
             "    def __call__(self, request, *a, **k):\n        if not {w}:\n            raise PermissionDenied\n"
             "        return self.f(request, *a, **k)\ndef guard(f):\n    return Checked(f)\n")
    state = _decorated_state(tmp_path, site(guard, "@guard"))
    if keeps:
        assert state == ("protected", False, [])
    else:
        assert state == ("unknown", True, ["REVIEW"])
