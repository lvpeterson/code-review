"""A login decorator protects only when every path out of it hands back something that runs the check. A path
that gives back the function it was handed, under any name, or nothing, leaves the route for review."""
import ast

import pytest

from checks.py import callargs, guards
from checks.py.project import clear_project_cache, get_project
from languages.python.flask_analyzer import _PROFILE, KNOWN_AUTH_INDICATORS
from pyfix import make_tree
from pytaint import run_results

_HEAD = "import functools\nfrom functools import wraps, partial, update_wrapper\nimport asyncio\nimport settings\n"
_FL = (_HEAD + "from errors import PermissionDenied\n" "from flask import Flask, abort, request, g, redirect\nfrom flask_login import current_user\n"
       "from flask_login import login_required as lib_login\napp = Flask(__name__)\n")
_FA = _HEAD + "from errors import PermissionDenied\n" + "from fastapi import FastAPI, HTTPException, Request\napp = FastAPI()\n"
_DJ = (_HEAD + "from django.core.exceptions import PermissionDenied\nfrom django.http import HttpResponse\n"
       "from django.utils.decorators import method_decorator\nfrom django.views import View\n"
       "from django.views.decorators.csrf import csrf_exempt\n")


def _in(block, levels=1):
    return "".join("    " * levels + line + "\n" for line in block.splitlines())


def _check(name="wrapper", kw="", f="f", levels=1):
    """A wrapper that denies before it runs the function; `{w}` is the check of the framework."""
    wait, kw = ("await ", "async ") if kw else ("", "")
    return _in(f"@wraps({f})\n{kw}def {name}(request, *a, **k):\n    if not {{w}}:\n        raise PermissionDenied\n"
               f"    return {wait}{f}(request, *a, **k)", levels)


def _deco(tail, head=""):
    return "def guard(f):\n" + head + _check() + tail


_PASSING = "    def passing(*a, **k):\n        return f(*a, **k)\n    if settings.DEBUG:\n        return passing\n"
_BARE = {
    "if": _deco("    return wrapper\n", "    if settings.DEBUG:\n        return f\n"),
    "if_after": _deco("    if settings.DEBUG:\n        return f\n    return wrapper\n"),
    "second_name": _deco("    out = wrapper\n    if settings.DEBUG:\n        out = f\n    return out\n"),
    "alias": _deco("    if settings.DEBUG:\n        return inner\n    return wrapper\n", "    inner = f\n"),
    "wraps_self": _deco("    if settings.DEBUG:\n        return functools.wraps(f)(f)\n    return wrapper\n"),
    "update_wrapper": _deco("    if settings.DEBUG:\n        return update_wrapper(f, f)\n    return wrapper\n"),
    "conditional": _deco("    return f if settings.DEBUG else wrapper\n"),
    "or": _deco("    return (settings.DEBUG and f) or wrapper\n"),
    "helper": "def same(x):\n    return x\n" + _deco("    if settings.DEBUG:\n        return same(f)\n    return wrapper\n"),
    "helper_decides": ("def pick(plain, checked):\n    if settings.DEBUG:\n        return plain\n    return checked\n"
                       + _deco("    return pick(f, wrapper)\n")),
    "no_return": _deco("    if not settings.DEBUG:\n        return wrapper\n"),
    "bare_return": _deco("    return wrapper\n", "    if settings.DEBUG:\n        return\n"),
    "noop_wrapper": _deco(_PASSING + "    return wrapper\n"),
    "bound_again_bare": _deco("    if settings.DEBUG:\n        wrapper = f\n    return wrapper\n"),
    "unpacked": _deco("    out, other = f, wrapper\n    return out if settings.DEBUG else other\n"),
    "table": _deco("    return {True: f, False: wrapper}[settings.DEBUG]\n"),
    "library_given_bare": _deco("    if settings.DEBUG:\n        return csrf_exempt(f)\n    return wrapper\n"),
    "lambda": _deco("    if settings.DEBUG:\n        return (lambda x: x)(f)\n    return wrapper\n"),
    "in_try": _deco("    try:\n        if settings.DEBUG:\n            return f\n    finally:\n        pass\n"
                    "    return wrapper\n"),
}

_CLASS = ("class guard:\n    def __init__(self, f):\n        self.f = f\n    def __call__(self, request, *a, **k):\n"
          "        if not {w}:\n            raise PermissionDenied\n        return self.f(request, *a, **k)\n")
_CLASS_BARE = {
    "new": _CLASS + ("    def __new__(cls, f):\n        if settings.DEBUG:\n            return f\n"
                     "        return super().__new__(cls)\n"),
}

_GOOD = {
    "plain": _deco("    return wrapper\n"),
    "optional": ("def guard(f=None, *, role=None):\n    def decorator(f):\n" + _check(levels=2)
                 + "        return wrapper\n    if f is None:\n        return decorator\n    return decorator(f)\n"),
    "optional_partial": ("def guard(f=None, role=None):\n    if f is None:\n        return partial(guard, role=role)\n"
                         + _check() + "    return wrapper\n"),
    "optional_lambda": ("def guard(f=None, role=None):\n    if f is None:\n"
                        "        return lambda func: guard(func, role)\n" + _check() + "    return wrapper\n"),
    "optional_callable": ("def guard(arg=None):\n    def decorator(f):\n" + _check(levels=2)
                          + "        return wrapper\n    return decorator(arg) if callable(arg) else decorator\n"),
    "helper_builds": "def build(f):\n" + _check() + "    return wrapper\ndef guard(f):\n    return build(f)\n",
    "async_pair": ("def guard(f):\n    if asyncio.iscoroutinefunction(f):\n" + _check(kw="async", levels=2)
                   + "    else:\n" + _check(levels=2) + "    return wrapper\n"),
    "two_wrappers": ("def guard(f):\n" + _check("awrapper", "async") + _check()
                     + "    if asyncio.iscoroutinefunction(f):\n        return awrapper\n    return wrapper\n"),
    "update_wrapper": _deco("    return update_wrapper(wrapper, f)\n"),
    "named_after": _deco("    wrapper.__name__ = f.__name__\n    wrapper.required = True\n    return wrapper\n"),
    "bound_again": _deco("    wrapper = csrf_exempt(wrapper)\n    return wrapper\n"),
    "bound_factory": _deco("    protect = jwt_required()\n    return protect(wrapper)\n"),
    "literal_switch": _deco("    return wrapper\n", "    if False:\n        return f\n"),
    "class_based": _CLASS,
}

# Review before this rule too (the check is not read through these): the rule must not be what says so.
_REVIEW_ALREADY = {"async_pair", "bound_factory", "optional", "optional_callable", "update_wrapper"}

_FACTORY_HEAD = "def guard(role):\n    def decorator(f):\n"
_FACTORY_TAIL = "        return wrapper\n    return decorator\n"
_ROLE_CLASS = "class guard:\n    def __init__(self, role):\n        self.role = role\n    def __call__(self, f):\n"
_FACTORY_BARE = {
    "inner": (_FACTORY_HEAD + "        if settings.DEBUG:\n            return f\n" + _check(levels=2) + _FACTORY_TAIL),
    "outer": ("def guard(role):\n    if settings.DEBUG:\n        return lambda f: f\n    def decorator(f):\n"
              + _check(levels=2) + _FACTORY_TAIL),
    "class_call": (_ROLE_CLASS + "        if settings.DEBUG:\n            return f\n" + _check(levels=2)
                   + "        return wrapper\n"),
}

_FACTORY_GOOD = {
    "factory": _FACTORY_HEAD + _check(levels=2) + _FACTORY_TAIL,
    "switch_literal": ("def guard(role, enabled=True):\n    def decorator(f):\n        if not enabled:\n"
                       "            return f\n" + _check(levels=2) + _FACTORY_TAIL),
    "class_call": _ROLE_CLASS + _check(levels=2) + "        return wrapper\n",
}


def _flask(guard, use="@guard"):
    body = guard.replace("{w}", "g.user")
    return "flask", {"requirements.txt": "flask\n",
                     "app.py": _FL + body + f"@app.route('/admin', methods=['POST'])\n{use}\ndef p():\n    return 'x'\n"}


def _fastapi(guard, use="@guard"):
    body = guard.replace("{w}", "verify_token(request)")
    return "fastapi", {"requirements.txt": "fastapi\n",
                       "app.py": _FA + body + f"@app.post('/admin')\n{use}\ndef p():\n    return 1\n"}


def _django(guard, use="@guard", urls="path('admin', views.p)", view="def p(request):\n    return HttpResponse('x')\n",
            imports=""):
    body = guard.replace("{w}", "request.user.is_authenticated")
    return "django", {"requirements.txt": "django\n", "manage.py": "import django\n",
                      "urls.py": f"from django.urls import path\nimport views\n{imports}urlpatterns = [{urls}]\n",
                      "views.py": _DJ + body + (f"{use}\n" if use else "") + view}


def _url_wrapper(guard, use):
    return _django(guard, use="", urls=f"path('admin', {use[1:]}(views.p))", imports="from views import guard\n")


_METHOD_VIEW = "class P(View):\n    def post(self, request):\n        return HttpResponse('x')\n"


def _on_method(guard, use):
    return _django(guard, use=f"@method_decorator({use[1:]}, name='dispatch')",
                   urls="path('admin', views.P.as_view())", view=_METHOD_VIEW)


_SITES = [_flask, _fastapi, _django, _url_wrapper, _on_method]


def _state(tmp_path, built):
    framework, files = built
    results = run_results(tmp_path, files, [framework])
    routes = [r for res in results for r in res.routes]
    assert routes
    route = routes[0]
    auth = [f for res in results for f in res.findings if f.check_id == "AUTH-001"]
    return route.meta["auth_state"], route.meta.get("auth_lowered", False), [f.confidence for f in auth]


@pytest.mark.parametrize("site", _SITES)
@pytest.mark.parametrize("name", sorted(_BARE) + sorted(_CLASS_BARE))
def test_bare_function_handed_back_is_review(tmp_path, site, name):
    guard = {**_BARE, **_CLASS_BARE}[name]
    assert _state(tmp_path, site(guard, "@guard")) == ("unknown", True, ["REVIEW"])


@pytest.mark.parametrize("site", _SITES)
@pytest.mark.parametrize("name", sorted(_FACTORY_BARE))
def test_factory_that_can_hand_back_bare_is_review(tmp_path, site, name):
    assert _state(tmp_path, site(_FACTORY_BARE[name], "@guard('admin')")) == ("unknown", True, ["REVIEW"])


@pytest.mark.parametrize("site", _SITES)
@pytest.mark.parametrize("name", sorted(set(_GOOD) - _REVIEW_ALREADY))
def test_correct_decorator_stays_protected(tmp_path, site, name):
    assert _state(tmp_path, site(_GOOD[name], "@guard"))[0] == "protected"


@pytest.mark.parametrize("name", sorted(_GOOD) + sorted(_FACTORY_GOOD))
def test_the_rule_accepts_every_correct_form(tmp_path, name):
    clear_project_cache()
    source = _FL + {**_GOOD, **_FACTORY_GOOD}[name].replace("{w}", "g.user")
    make_tree(tmp_path, {"app.py": source})
    project = get_project(tmp_path)
    sym = project.resolve("app", "guard")
    if name == "switch_literal":  # read with the argument the call gives
        call = ast.parse("guard('admin')").body[0].value
        sym = callargs.specialise(project, sym, callargs.bind(project, None, "app", call, sym))
    assert guards.always_wraps(project, sym, _PROFILE, KNOWN_AUTH_INDICATORS)


@pytest.mark.parametrize("site", _SITES)
@pytest.mark.parametrize("name", sorted(_FACTORY_GOOD))
def test_correct_factory_stays_protected(tmp_path, site, name):
    assert _state(tmp_path, site(_FACTORY_GOOD[name], "@guard('admin')"))[0] == "protected"


def test_library_guard_and_registration_decorators_are_not_judged(tmp_path):
    guard = ("from flask_login import login_required\nREGISTRY = []\n"
             "def register(f):\n    REGISTRY.append(f)\n    return f\n")
    assert _state(tmp_path, _flask(guard, "@register\n@login_required"))[0] == "protected"


def test_a_dependency_that_returns_its_argument_is_not_a_decorator(tmp_path):
    body = ("from fastapi import Depends, Header\n"
            "def current(token: str = Header()):\n    if not verify_token(token):\n"
            "        raise HTTPException(401)\n    return token\n")
    built = "fastapi", {"requirements.txt": "fastapi\n",
                        "app.py": _FA + body + "@app.post('/admin')\ndef p(u=Depends(current)):\n    return 1\n"}
    assert _state(tmp_path, built)[0] == "protected"


@pytest.mark.parametrize("name", sorted(_REVIEW_ALREADY))
def test_the_rule_adds_nothing_to_a_form_already_for_review(tmp_path, name):
    assert _state(tmp_path, _flask(_GOOD[name]))[:2] == ("unknown", False)


def test_a_guard_that_a_library_turns_into_a_decorator_is_the_wrapper(tmp_path):
    guard = ("import wrapt\n@wrapt.decorator\ndef require_login(f, instance, args, kwargs):\n"
             "    if not g.user:\n        raise PermissionDenied\n    return f(*args, **kwargs)\n")
    assert _state(tmp_path, _flask(guard, "@require_login"))[0] == "protected"


def _flask_app(tail):
    body = _BARE["if"].replace("{w}", "g.user")
    return "flask", {"requirements.txt": "flask\n", "app.py": _FL + "from flask.views import MethodView\n" + body + tail}


@pytest.mark.parametrize("tail", [
    "def p():\n    return 'x'\napp.add_url_rule('/admin', view_func=guard(p), methods=['POST'])\n",
    "class P(MethodView):\n    decorators = [guard]\n    def post(self):\n        return 'x'\n"
    "app.add_url_rule('/admin', view_func=P.as_view('p'))\n",
    "class P(MethodView):\n    def post(self):\n        return 'x'\n"
    "app.add_url_rule('/admin', view_func=guard(P.as_view('p')))\n",
], ids=["add_url_rule", "decorators", "wrapped_as_view"])
def test_flask_registrations_without_decorator_syntax(tmp_path, tail):
    # A wrapper call in `view_func` is not read as a login at all, so that route stays open, as before.
    assert _state(tmp_path, _flask_app(tail))[0] != "protected"

