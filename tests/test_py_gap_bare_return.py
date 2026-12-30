"""A login decorator protects only when every path out of it hands back something that runs the check. A path
that gives back the function it was handed, under any name, or nothing, leaves the route for review."""
import ast
import time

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



# -- review round: what else is read, both ways ---------------------------------

def _pre(head, deco_lines="", tail="    return wrapper\n", before="", inner=""):
    """`guard` with `deco_lines` above its wrapper, `head` above it and `tail` after it."""
    check = _check()
    if deco_lines:
        check = _in(deco_lines) + check
    return head + "def guard(f):\n" + before + check + inner + tail


_PICK = "def toggle(d):\n    def g(f):\n        if settings.DEBUG:\n            return f\n        return d(f)\n    return g\n"
_WHEN = ("def when_enabled(f):\n    def d(w):\n        if settings.AUTH_ENABLED:\n            return w\n"
         "        return f\n    return d\n")
_STRIP = ("class Strip:\n    def __init__(self, w):\n        self.w = w\n    def __call__(self, *a, **k):\n"
          "        return self.w.__wrapped__(*a, **k)\n")
_ELSE = "    if settings.DEBUG:\n        return {}\n    return wrapper\n"

_OPEN = {
    # C1: a project name called `decorator` is read like any other
    "own_decorator": "def decorator(d):\n    return d\n@decorator\n" + _BARE["if"],
    "imported_decorator": "from helpers import decorator\n@decorator\n" + _BARE["if"],
    "attribute_decorator": "import tools\n@tools.decorator\n" + _BARE["if"],
    # C2: decorators on the wrapper and on the guard
    "wrapper_switched": _pre(_WHEN, "@when_enabled(f)\n"),
    "wrapper_toggle": _pre("def toggle(w):\n    if settings.DEBUG:\n        return lambda *a: None\n    return w\n", "@toggle\n"),
    "wrapper_local_toggle": _pre("", "@pick\n", before="    def pick(w):\n        return f\n"),
    "guard_toggle": _PICK + "@toggle\n" + _deco("    return wrapper\n"),
    "helper_decorated": (_PICK + "@toggle\ndef build(f):\n" + _check() + "    return wrapper\n"
                         "def guard(f):\n    return build(f)\n"),
    # C3: project code given the wrapper
    "class_call_second": _pre("class Pick:\n    def __init__(self, a, b):\n        self.b = b\n"
                              "    def __call__(self, *a):\n        return self.b(*a)\n",
                              tail=_ELSE.format("Pick(wrapper, f)")),
    "class_new_second": _pre("class Pick:\n    def __new__(cls, a, b):\n        return b\n",
                             tail=_ELSE.format("Pick(wrapper, f)")),
    "class_unwraps": _pre(_STRIP, tail=_ELSE.format("Strip(wrapper)")),
    "static_pick": _pre("class A:\n    @staticmethod\n    def pick(checked, plain):\n        return plain\n",
                        tail=_ELSE.format("A.pick(wrapper, f)")),
    "self_calling": _pre("def pick(a, b):\n    if settings.X:\n        return a\n    return pick(b, None)\n",
                         tail=_ELSE.format("pick(wrapper, f)")),
    "only_recursion": _pre("def pick(a, b):\n    return pick(a, b)\n", tail=_ELSE.format("pick(wrapper, f)")),
    "object_method": _pre("class H:\n    def pick(self, a, b):\n        return b\nhelper = H()\n",
                          tail=_ELSE.format("helper.pick(wrapper, f)")),
    "made_identity": _pre("def make():\n    def second(a, b):\n        return b\n    return second\n",
                          tail=_ELSE.format("make()(wrapper, f)")),
    "other_name": _pre("def second(a, b):\n    return b\nchoose = second\n", tail=_ELSE.format("choose(wrapper, f)")),
    "bare_parameter": _pre("def use(a, b):\n    return b(a)\n", tail=_ELSE.format("use(wrapper, f)")),
    "partial_helper": _pre("def second(a, b):\n    return b\n", tail=_ELSE.format("partial(second, wrapper)(f)")),
    "new_given": _CLASS + "    def __new__(cls, f):\n        return f.__new__(f)\n",
    # I1-I3 the other way
    "cast_bare": "from typing import cast\n" + _deco("    if settings.DEBUG:\n        return cast(object, f)\n    return wrapper\n"),
    "attribute_on_bare": _deco("    out = f\n    out.role = 'x'\n    return out\n"),
    "switch_on_by_default": ("def guard(f=None, *, optional=True):\n    if f is None:\n"
                             "        return partial(guard, optional=optional)\n    if optional:\n        return f\n"
                             + _check() + "    return wrapper\n"),
    "switch_from_setting": ("def guard(f, optional=settings.OPTIONAL):\n    if optional:\n        return f\n"
                            + _check() + "    return wrapper\n"),
    "switch_changed": ("def guard(f, optional=False):\n    optional = settings.OPTIONAL\n    if optional:\n"
                       "        return f\n" + _check() + "    return wrapper\n"),
    "switch_given_inside": ("def guard(f):\n    def decorator(fn, optional=False):\n        if optional:\n"
                            "            return fn\n" + _check(f="fn", levels=2) + "        return wrapper\n"
                            "    return decorator(f, optional=settings.OPTIONAL)\n"),
}
_INNER = ("def inner(f, optional=False):\n    if optional:\n        return f\n" + _check() + "    return wrapper\n"
          "def guard(f):\n    if settings.DEBUG:\n        return partial(inner, optional=SWITCH)(f)\n    return inner(f)\n")
_OPEN["partial_turns_switch_on"] = _INNER.replace("SWITCH", "True")
_OPEN["switch_bound_by_import"] = ("def guard(f, optional=False):\n    from settings import optional\n    if optional:\n"
                                   "        return f\n" + _check() + "    return wrapper\n")
_OPEN["switch_bound_deep"] = ("def guard(f, optional=False):\n    (a, (optional, b)) = settings.X\n    if optional:\n"
                              "        return f\n" + _check() + "    return wrapper\n")

_OPEN["static_under_another_name"] = _pre("class A:\n    @staticmethod\n    def pick(a, b):\n        return b\nB = A\n",
                                          tail=_ELSE.format("B.pick(wrapper, f)"))
_OPEN["function_under_class_alias"] = _pre("class A:\n    def pick(a, b):\n        return b\nB = A\n",
                                           tail=_ELSE.format("B.pick(wrapper, f)"))
_CAST = "from typing import cast\n"
_CLOSED = {
    "library_on_wrapper": _pre("", "@csrf_exempt\n"),
    "registry_on_wrapper": _pre("def register(w):\n    REG.append(w)\n    return w\nREG = []\n", "@register\n"),
    "log_on_wrapper": _pre("def logged(g):\n    @wraps(g)\n    def inner(*a, **k):\n        print('x')\n"
                           "        return g(*a, **k)\n    return inner\n", "@logged\n"),
    "factory_on_wrapper": _pre("def named(n):\n    def d(w):\n        w.n = n\n        return w\n    return d\n",
                               "@named('x')\n"),
    "registry_on_guard": "def register(d):\n    return d\n@register\n" + _deco("    return wrapper\n"),
    "forwarding_on_guard": ("def logged(d):\n    def g(f):\n        print('x')\n        return d(f)\n    return g\n"
                            "@logged\n" + _deco("    return wrapper\n")),
    "registry_call": _pre("def register(w):\n    return w\n", tail="    return register(wrapper)\n"),
    "registry_factory_call": _pre("def register(n):\n    def d(w):\n        return w\n    return d\n",
                                  tail="    return register('x')(wrapper)\n"),
    "static_checked": _pre("class A:\n    @staticmethod\n    def pick(plain, checked):\n        return checked\n",
                           tail="    return A.pick(f, wrapper)\n"),
    "cast_assign": _CAST + _pre("", tail="    wrapper = cast(object, wrapper)\n    return wrapper\n"),
    "wraps_then_attribute": _pre("", tail="    wrapper = wraps(f)(wrapper)\n    wrapper.role = 'x'\n    return wrapper\n"),
    "update_then_attribute": _pre("", tail="    update_wrapper(wrapper, f)\n    wrapper = csrf_exempt(wrapper)\n"
                                           "    wrapper.role = 'x'\n    return wrapper\n"),
    "new_with_state": (_CLASS + "    def __new__(cls, f):\n        o = super().__new__(cls)\n        o.f = f\n"
                                "        return o\n"),
    "new_object": _CLASS + "    def __new__(cls, f):\n        o = object.__new__(cls)\n        o.f = f\n        return o\n",
    "switch_off": ("def guard(f=None, *, optional=False):\n    if f is None:\n        return partial(guard, optional=optional)\n"
                   "    if optional:\n        return f\n" + _check() + "    return wrapper\n"),
    "switch_on": ("def guard(f, enabled=True):\n    if not enabled:\n        return f\n" + _check() + "    return wrapper\n"),
    "switch_derived": ("def guard(f=None, enabled=True):\n    off = not enabled\n    if f is None:\n"
                       "        return partial(guard, enabled=enabled)\n    if off:\n        return f\n"
                       + _check() + "    return wrapper\n"),
    "switch_inner": ("def guard(f=None, *, optional=False):\n    def decorator(fn):\n        if optional:\n"
                     "            return fn\n" + _check(f="fn", levels=2) + "        return wrapper\n"
                     "    if f is None:\n        return decorator\n    return decorator(f)\n"),
    "switch_expression": ("def guard(f, optional=False):\n" + _check() + "    return f if optional else wrapper\n"),
}
_CLOSED["class_new_switch"] = (_CLASS + "    def __new__(cls, f, skip=False):\n        if skip:\n"
                               "            return f\n        return super().__new__(cls)\n")

_CLOSED["partial_keeps_switch_off"] = _INNER.replace("SWITCH", "False")

# The check is not read through these forms (before this rule too), so here only the rule itself is asked.
_CLOSED_RULE_ONLY = {"partial_keeps_switch_off", "registry_call", "registry_factory_call", "static_checked", "switch_inner", "switch_expression"}


@pytest.mark.parametrize("site", _SITES)
@pytest.mark.parametrize("name", sorted(_OPEN))
def test_project_code_is_read_and_is_review(tmp_path, site, name):
    state = _state(tmp_path, site(_OPEN[name], "@guard"))
    assert state[0] == "unknown" and state[2] == ["REVIEW"]


@pytest.mark.parametrize("site", _SITES)
@pytest.mark.parametrize("name", sorted(set(_CLOSED) - _CLOSED_RULE_ONLY))
def test_project_code_that_keeps_the_check_stays_protected(tmp_path, site, name):
    assert _state(tmp_path, site(_CLOSED[name], "@guard"))[0] == "protected"


def _asked(tmp_path, source, known=KNOWN_AUTH_INDICATORS, profile=_PROFILE, plain=True):
    clear_project_cache()
    make_tree(tmp_path, {"app.py": _FL + source.replace("{w}", "g.user")})
    project = get_project(tmp_path)
    return guards.always_wraps(project, project.resolve("app", "guard"), profile, known, plain)


@pytest.mark.parametrize("name", sorted(_CLOSED))
def test_the_rule_accepts_what_keeps_the_check(tmp_path, name):
    assert _asked(tmp_path, _CLOSED[name])


@pytest.mark.parametrize("name", sorted(_OPEN))
def test_the_rule_refuses_what_may_lose_the_check(tmp_path, name):
    assert not _asked(tmp_path, _OPEN[name])


def test_a_url_wrapper_given_an_option_is_not_read_with_the_defaults(tmp_path):
    built = _django(_CLOSED["switch_off"], use="", urls="path('admin', guard(views.p, optional=True))",
                    imports="from views import guard\n")
    assert _state(tmp_path, built)[0] == "unknown"


@pytest.mark.parametrize("head, state", [("lambda u: True", "unknown"), ("lambda u: u.is_staff", "protected")])
def test_user_passes_test_counts_only_through_its_test(tmp_path, head, state):
    guard = ("from django.contrib.auth.decorators import user_passes_test\n"
             "def guard(f):\n    if settings.DEBUG:\n        return user_passes_test(" + head + ")(f)\n"
             + _check() + "    return wrapper\n")
    assert _state(tmp_path, _django(guard))[0] == state


@pytest.mark.parametrize("line", ["w{i} = h(w{p}, w{p})", "w{i} = w{p} or w{p}"])
def test_a_long_chain_is_answered_at_once(tmp_path, line):
    chain = "".join("    " + line.format(i=i, p=i - 1) + "\n" for i in range(1, 41))
    source = _pre("def h(a, b):\n    return a\n", tail="    w0 = wrapper\n" + chain
                  + "    if settings.B:\n        return w40\n    return wrapper\n")
    start = time.perf_counter()
    assert _asked(tmp_path, source)
    assert time.perf_counter() - start < 1


@pytest.mark.parametrize("tail", ["    w = wrapper\n" + "    w = h(w, w)\n" * 40 + "    return w\n",
                                  "    if settings.B:\n        return wrapper\n" * 500 + "    return wrapper\n"])
def test_many_bindings_and_returns_are_quick(tmp_path, tail):
    start = time.perf_counter()
    _asked(tmp_path, _pre("def h(a, b):\n    return a\n", tail=tail))
    assert time.perf_counter() - start < 3


def test_names_that_lead_to_each_other_end_in_review(tmp_path):
    tail = ("    w0 = wrapper\n" + "".join(f"    w{i} = h(w{i - 1}, w{(i + 1) % 30})\n" for i in range(1, 30))
            + "    w15 = h(w14, f)\n    return w29\n")
    start = time.perf_counter()
    assert not _asked(tmp_path, _pre("def h(a, b):\n    return a if settings.X else b\n", tail=tail))
    assert time.perf_counter() - start < 3


def test_a_callable_kept_on_the_object_is_not_taken_for_a_library(tmp_path):
    source = ("class guard:\n    def __call__(self, f):\n" + _check(levels=2)
              + "        if settings.DEBUG:\n            return self.pick(wrapper, f)\n        return wrapper\n")
    clear_project_cache()
    make_tree(tmp_path, {"app.py": _FL + source.replace("{w}", "g.user")})
    project = get_project(tmp_path)
    assert not guards.always_wraps(project, project.resolve("app", "guard"), _PROFILE, KNOWN_AUTH_INDICATORS)
