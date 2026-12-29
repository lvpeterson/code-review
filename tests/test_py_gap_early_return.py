"""A helper that returns before its check, and an error answer that never reaches the client, are no proof of
a login check."""
import ast

import pytest

from checks.py import auth as pyauth
from checks.py.project import Symbol, clear_project_cache, get_project
from pyfix import make_tree
from pytaint import run_results

_FL = ("import os\nimport jwt\nimport logging\nfrom flask import Flask, abort, request, g, session, redirect, url_for, jsonify\n"
       "from flask_login import current_user\napp = Flask(__name__)\nlog = logging.getLogger(__name__)\n"
       "KEY = os.environ['KEY']\nPUBLIC = {'/health', '/login'}\n")
_DJ = ("import os\nimport jwt\nimport logging\nfrom django.core.exceptions import PermissionDenied\n"
       "from django.http import HttpResponse, HttpResponseForbidden, JsonResponse\n"
       "from django.shortcuts import redirect\nlog = logging.getLogger(__name__)\n"
       "KEY = os.environ['KEY']\nPUBLIC = {'/health', '/login'}\n")
_FA = ("import os\nimport jwt\nimport logging\nfrom fastapi import FastAPI, Depends, HTTPException, Request, Response\n"
       "from fastapi.responses import JSONResponse, RedirectResponse\n"
       "from starlette.middleware.base import BaseHTTPMiddleware\napp = FastAPI()\n"
       "log = logging.getLogger(__name__)\nKEY = os.environ['KEY']\nPUBLIC = {'/health', '/login'}\n")
_WEB = ("flask", "django", "fastapi")
_TOK = "request.headers.get('X')"


def _in(block, levels=1):
    return "".join("    " * levels + line + "\n" for line in block.splitlines())


def _files(fw, helper, hook):
    """`helper`: module source; `hook`: body of the hook. `{D}` denies, `{U}` is a logged-in user."""
    deny = {"flask": "abort(401)", "django": "raise PermissionDenied", "fastapi": "raise HTTPException(status_code=401)"}
    user = {"flask": "current_user.is_authenticated", "django": "request.user.is_authenticated",
            "fastapi": "request.user.is_authenticated"}
    helper, hook = (s.replace("{D}", deny[fw]).replace("{U}", user[fw]) for s in (helper, hook))
    if fw == "flask":
        return {"app.py": _FL + helper + "\n@app.before_request\ndef gate():\n" + _in(hook)
                + "\n@app.route('/x', methods=['POST'])\ndef x():\n    return 'ok'\n"}
    if fw == "django":
        return {
            "mw.py": _DJ + helper + "\nclass Gate:\n    def __init__(self, get_response):\n"
                     "        self.get_response = get_response\n\n    def __call__(self, request):\n"
                     + _in(hook, 2) + "        return self.get_response(request)\n",
            "settings.py": "MIDDLEWARE = ['mw.Gate']\nROOT_URLCONF = 'urls'\n",
            "urls.py": "from django.urls import path\nimport views\nurlpatterns = [path('x', views.x)]\n",
            "views.py": "from django.http import HttpResponse\n\ndef x(request):\n    return HttpResponse('ok')\n",
        }
    return {"app.py": _FA + helper + "\nclass Gate(BaseHTTPMiddleware):\n    async def dispatch(self, request, call_next):\n"
            + _in(hook, 2) + "        return await call_next(request)\n\napp.add_middleware(Gate)\n"
            "\n@app.post('/x')\ndef x():\n    return 'ok'\n"}


def _states(tmp_path, fw, files):
    states = {r.meta.get("auth_state") for res in run_results(tmp_path, files, [fw]) for r in res.routes}
    assert states
    return states


def _check(body):
    return "def check(request):\n" + _in(body)


_REAL = "if not {U}:\n    {D}"
_DECODE = "jwt.decode(tok, KEY, algorithms=['HS256'])"

_SKIPS = {
    "missing_header": _check(f"if not {_TOK}:\n    return\n{_REAL}"),
    "implicit": _check(f"if {_TOK}:\n" + _in(_REAL)),
    "implicit_decode": _check(f"tok = {_TOK}\nif tok:\n    {_DECODE}"),
    "missing_token": _check(f"tok = {_TOK}\nif not tok:\n    return\n{_DECODE}"),
    "method": _check(f"if request.method == 'GET':\n    return\n{_REAL}"),
    "debug_header": _check(f"if request.headers.get('X-Debug') == '1':\n    return\n{_REAL}"),
    "caller_path": _check(f"if request.path.endswith('.json'):\n    return\n{_REAL}"),
    "method_and": _check("if request.method == 'POST' and not {U}:\n    {D}"),
    "token_and": _check(f"tok = {_TOK}\nif tok and not {{U}}:\n    {{D}}"),
    "early_after_other": _check(f"if request.headers.get('X-Block'):\n    {{D}}\nif not {_TOK}:\n    return\n{_REAL}"),
    "deep": "def inner(request):\n" + _in(f"if not {_TOK}:\n    return\n{_REAL}")
            + "def check(request):\n    inner(request)\n",
    "outer": "def inner(request):\n" + _in(_REAL)
             + "def check(request):\n" + _in(f"if not {_TOK}:\n    return\ninner(request)"),
    "made": "def require():\n    def dep(request):\n" + _in(f"if not {_TOK}:\n    return\n{_REAL}", 2)
            + "    return dep\ndef check(request):\n    require()(request)\n",
    "in_loop": _check(f"for k in request.args:\n    if k == 'skip':\n        return\n{_REAL}"),
}

_KEPT = {
    "plain": _check(_REAL),
    "logs": _check(f"log.info('x')\n{_REAL}\nlog.info('y')\nreturn True"),
    "missing_denies": _check(f"tok = {_TOK}\nif not tok:\n    {{D}}\n{_DECODE}"),
    "user_ok": _check("if {U}:\n    return\n{D}"),
    "user_ok_true": _check("if {U}:\n    return True\n{D}"),
    "if_else": _check("if {U}:\n    log.info('x')\nelse:\n    {D}"),
    "options": _check(f"if request.method == 'OPTIONS':\n    return\n{_REAL}"),
    "after_check": _check(f"{_REAL}\nif request.method == 'GET':\n    return\nlog.info('x')"),
    "decode_in_try": _check(f"try:\n    jwt.decode({_TOK}, KEY, algorithms=['HS256'])\n"
                            "except jwt.InvalidTokenError:\n    {D}"),
    "made": "def require():\n    def dep(request):\n" + _in(_REAL, 2)
            + "    return dep\ndef check(request):\n    require()(request)\n",
    "loader": ("def load(request):\n" + _in(f"tok = {_TOK}\nif not tok:\n    return None\ntry:\n"
               "    return jwt.decode(tok, KEY, algorithms=['HS256'])\nexcept jwt.InvalidTokenError:\n    {D}")
               + "def check(request):\n    user = load(request)\n    if user is None:\n        {D}\n"),
}


@pytest.mark.parametrize("fw", _WEB)
@pytest.mark.parametrize("name", sorted(_SKIPS))
def test_helper_that_skips_its_check(tmp_path, fw, name):
    assert _states(tmp_path, fw, _files(fw, _SKIPS[name], "check(request)")) == {"unknown"}


@pytest.mark.parametrize("fw", _WEB)
@pytest.mark.parametrize("name", sorted(_KEPT))
def test_helper_that_always_checks(tmp_path, fw, name):
    assert _states(tmp_path, fw, _files(fw, _KEPT[name], "check(request)")) == {"protected"}


@pytest.mark.parametrize("path", ["request.path == '/login'", "request.path in PUBLIC",
                                  "request.path.startswith('/static/')"])
def test_helper_with_a_literal_exemption(tmp_path, path):
    """A route exemption inside a helper is not read, so the route stays for review, as before this rule."""
    got = _states(tmp_path, "flask", _files("flask", _check(f"if {path}:\n    return\n{_REAL}"), "check(request)"))
    assert got == {"unknown"}


def test_method_helper_of_a_middleware_class(tmp_path):
    files = _files("fastapi", "", "await self.load(request)")
    skip = f"    async def load(self, request):\n" + _in(f"if not {_TOK}:\n    return\nif not request.user.is_authenticated:\n"
                                                      "    raise HTTPException(status_code=401)", 2)
    files["app.py"] = files["app.py"].replace("    async def dispatch", skip + "\n    async def dispatch")
    assert _states(tmp_path, "fastapi", files) == {"unknown"}


# -- an answer that never reaches the client -----------------------------------

_ANSWER = {"flask": ["return jsonify(error='no'), 401", "return redirect(url_for('login'))"],
           "django": ["return HttpResponse(status=401)", "return HttpResponseForbidden()", "return redirect('/login')"],
           "fastapi": ["return JSONResponse({}, status_code=401)", "return Response(status_code=403)"]}
_CASES = [(fw, a) for fw in _WEB for a in _ANSWER[fw]]
_SENT = {
    "returned": "return check(request)",
    "named": "r = check(request)\nif r:\n    return r",
    "not_none": "r = check(request)\nif r is not None:\n    return r",
    "walrus": "if (r := check(request)):\n    return r",
    "handed_on": "return outer(request)",
}


def _answering(answer):
    return _check(f"if not {{U}}:\n    {answer}") + "def outer(request):\n    return check(request)\n"


@pytest.mark.parametrize("fw,answer", _CASES)
@pytest.mark.parametrize("hook", ["check(request)", "outer(request)", "r = check(request)\nlog.info(r)"])
def test_answer_that_is_dropped(tmp_path, fw, answer, hook):
    assert _states(tmp_path, fw, _files(fw, _answering(answer), hook)) == {"unknown"}


@pytest.mark.parametrize("fw,answer", _CASES)
@pytest.mark.parametrize("name", ["returned", "handed_on"])
def test_answer_that_is_sent(tmp_path, fw, answer, name):
    assert _states(tmp_path, fw, _files(fw, _answering(answer), _SENT[name])) == {"protected"}


@pytest.mark.parametrize("fw,answer", _CASES)
@pytest.mark.parametrize("name", ["named", "not_none", "walrus"])
def test_answer_that_is_sent_on_one_branch(tmp_path, fw, answer, name):
    """The hook leaves early under a test of the answer, which is not proven to be the login: for review, as
    before this rule. The answer itself counts, so the hook is still read as one that denies."""
    files = _files(fw, _answering(answer), _SENT[name])
    assert _states(tmp_path, fw, files) == {"unknown"}
    name = "mw.py" if fw == "django" else "app.py"
    clear_project_cache()
    project = get_project(make_tree(tmp_path / "read", files) or tmp_path / "read")
    mod = next(m for m in project.iter_modules() if m.pf.rel.endswith(name))
    wanted = {"flask": "gate", "django": "__call__", "fastapi": "dispatch"}[fw]
    fn = next(n for n in ast.walk(mod.pf.tree) if getattr(n, "name", "") == wanted)
    assert pyauth.body_denies(project, Symbol(mod.name, wanted, "function", fn), sent=True)


@pytest.mark.parametrize("fw", _WEB)
def test_hook_that_builds_an_answer_and_drops_it(tmp_path, fw):
    answer = _ANSWER[fw][-1].replace("return ", "")
    assert _states(tmp_path, fw, _files(fw, "", f"if not {{U}}:\n    {answer}")) == {"unknown"}


def _dep(source, dep="Depends(auth)"):
    return {"app.py": _FA + source + f"\n@app.post('/x', dependencies=[{dep}])\ndef x():\n    return 'ok'\n"}


_DENY = "if not request.headers.get('X') == KEY:\n    "
_RETURNED = {
    "function": "def auth(request: Request):\n" + _in(_DENY + "return JSONResponse({}, status_code=401)"),
    "response": "def auth(request: Request):\n" + _in(_DENY + "return Response(status_code=403)"),
    "tuple": "def auth(request: Request):\n" + _in(_DENY + "return {}, 401"),
    "helper": "def check(request):\n" + _in(_DENY + "return JSONResponse({}, status_code=401)")
              + "def auth(request: Request):\n    return check(request)\n",
    "dropped": "def check(request):\n" + _in(_DENY + "return JSONResponse({}, status_code=401)")
               + "def auth(request: Request):\n    check(request)\n",
    "nested": "def inner(request: Request):\n" + _in(_DENY + "return JSONResponse({}, status_code=401)")
              + "def auth(user=Depends(inner)):\n    return user\n",
}
_RAISED = {
    "function": "def auth(request: Request):\n" + _in(_DENY + "raise HTTPException(status_code=401)"),
    "named": "def auth(request: Request):\n    err = HTTPException(status_code=401)\n" + _in(_DENY + "raise err"),
    "made": "def fail():\n    return HTTPException(status_code=401)\ndef auth(request: Request):\n"
            + _in(_DENY + "raise fail()"),
    "helper": "def check(request):\n" + _in(_DENY + "raise HTTPException(status_code=401)")
              + "def auth(request: Request):\n    check(request)\n",
    "answer_raised": "def check(request):\n" + _in(_DENY + "return HTTPException(status_code=401)")
                     + "def auth(request: Request):\n    r = check(request)\n    if r:\n        raise r\n",
}


@pytest.mark.parametrize("name", sorted(_RETURNED))
def test_dependency_that_returns_its_denial(tmp_path, name):
    # A dependency above one that only returns its denial has nothing that stops the request.
    assert _states(tmp_path, "fastapi", _dep(_RETURNED[name])) == {"unprotected" if name == "nested" else "unknown"}


@pytest.mark.parametrize("name", sorted(_RAISED))
def test_dependency_that_raises(tmp_path, name):
    assert _states(tmp_path, "fastapi", _dep(_RAISED[name])) == {"protected"}


def test_class_dependency(tmp_path):
    source = "class Check:\n    def __call__(self, request: Request):\n" + _in(_DENY + "ANSWER", 2) + "\ncheck = Check()\n"
    for n, (answer, state) in enumerate((("return JSONResponse({}, status_code=401)", "unknown"),
                                         ("raise HTTPException(status_code=401)", "protected"))):
        got = _states(tmp_path / str(n), "fastapi", _dep(source.replace("ANSWER", answer), "Depends(check)"))
        assert got == {state}


# -- a returned denial beside one that is raised --------------------------------

_DEC = "jwt.decode(token, KEY, algorithms=['HS256'])"
_NO = "return JSONResponse({}, status_code=401)"
_TAKE = "token = request.headers.get('X')\n"
_NOT_IN = "if not request.session.get('user_id'):\n    "
_MIXED = {
    "handler": f"{_TAKE}try:\n    return {_DEC}\nexcept jwt.InvalidTokenError:\n    {_NO}",
    "handler_exception": f"{_TAKE}try:\n    return {_DEC}\nexcept jwt.InvalidTokenError:\n    return HTTPException(401)",
    "handler_tuple": f"{_TAKE}try:\n    return {_DEC}\nexcept jwt.InvalidTokenError:\n    return {{}}, 401",
    "missing_then_decode": f"{_TAKE}if not token:\n    {_NO}\ntry:\n    return {_DEC}\n"
                           "except jwt.InvalidTokenError:\n    raise HTTPException(status_code=401)",
    "missing_raises_handler_returns": f"{_TAKE}if not token:\n    raise HTTPException(status_code=401)\n"
                                      f"try:\n    return {_DEC}\nexcept jwt.InvalidTokenError:\n    {_NO}",
    "one_handler_returns": f"{_TAKE}try:\n    return {_DEC}\nexcept jwt.ExpiredSignatureError:\n    {_NO}\n"
                           "except jwt.InvalidTokenError:\n    raise HTTPException(status_code=401)",
    "returned_then_role": f"{_NOT_IN}{_NO}\nif request.session.get('banned'):\n    raise HTTPException(status_code=403)",
}
_AFTER_LOGIN = {
    "raise_plus_return": f"{_NOT_IN}raise HTTPException(status_code=401)\nif request.session.get('locked'):\n"
                         "    return JSONResponse({}, status_code=403)\nreturn 1",
    "after_decode": f"{_TAKE}data = {_DEC}\nif request.session.get('locked'):\n    {_NO}\nreturn data",
}


def _cur(body):
    return "def auth(request: Request):\n" + _in(body)


@pytest.mark.parametrize("name", sorted(_MIXED))
def test_dependency_with_an_unchecked_returned_denial(tmp_path, name):
    assert _states(tmp_path, "fastapi", _dep(_cur(_MIXED[name]))) == {"unknown"}


@pytest.mark.parametrize("name", sorted(_MIXED))
def test_dependency_helper_with_an_unchecked_returned_denial(tmp_path, name):
    source = _cur(_MIXED[name]).replace("def auth", "def verify") + "def auth(request: Request):\n    return verify(request)\n"
    assert _states(tmp_path, "fastapi", _dep(source)) == {"unknown"}


@pytest.mark.parametrize("name", sorted(_AFTER_LOGIN))
def test_dependency_that_returns_a_denial_after_its_login(tmp_path, name):
    assert _states(tmp_path, "fastapi", _dep(_cur(_AFTER_LOGIN[name]))) == {"protected"}


@pytest.mark.parametrize("fw,answer", _CASES)
def test_dropped_answer_beside_a_role_check(tmp_path, fw, answer):
    helper = _check(f"if not {{U}}:\n    {answer}\nif not request.headers.get('Admin'):\n    {{D}}")
    assert _states(tmp_path / "a", fw, _files(fw, helper, "check(request)")) == {"unknown"}
    assert _states(tmp_path / "b", fw, _files(fw, helper, "return check(request)")) == {"protected"}


@pytest.mark.parametrize("fw,answer", _CASES)
def test_hook_that_drops_an_answer_beside_a_role_check(tmp_path, fw, answer):
    admin = "current_user.is_admin" if fw == "flask" else "request.user.is_staff"
    hook = f"if not {{U}}:\n    {answer.replace('return ', '')}\nelif not {admin}:\n    {{D}}"
    assert _states(tmp_path, fw, _files(fw, "", hook)) == {"unknown"}


# -- a second way out beside a login test ---------------------------------------

_X = "request.headers.get('X-Internal')"
_SECOND = {
    "after_login_test": _check(f"if {{U}}:\n    return\nif {_X}:\n    return\n{{D}}"),
    "token_present": _check(f"if {{U}}:\n    return\nif {_TOK}:\n    return\n{{D}}"),
    "method": _check("if {U}:\n    return\nif request.method == 'GET':\n    return\n{D}"),
    "in_or": _check(f"if {{U}} or {_X}:\n    return\n{{D}}"),
    "elif_else": _check(f"if {{U}}:\n    return\nelif {_X}:\n    return\nelse:\n    {{D}}"),
    "nested": _check(f"if not {{U}}:\n    if not {_X}:\n        {{D}}"),
}


@pytest.mark.parametrize("fw", _WEB)
@pytest.mark.parametrize("name", sorted(_SECOND))
def test_helper_with_a_second_way_out(tmp_path, fw, name):
    assert _states(tmp_path, fw, _files(fw, _SECOND[name], "check(request)")) == {"unknown"}


@pytest.mark.parametrize("fw", _WEB)
def test_user_looked_up_in_a_conditional_expression(tmp_path, fw):
    helper = ("from models import User\n" + _check(
        "uid = request.session.get('uid')\nuser = User.query.get(uid) if uid else None\n"
        "if user is None:\n    request.session.clear()\n    {D}"))
    files = _files(fw, helper.replace("request.session", "session") if fw == "flask" else helper, "check(request)")
    files["models.py"] = "class User:\n    pass\n"
    assert _states(tmp_path, fw, files) == {"protected"}


# -- an answer kept on an object is not sent ------------------------------------

def test_answer_stored_on_the_request(tmp_path):
    helper = ("def account(request):\n    if not request.user.is_authenticated:\n"
              "        return JsonResponse({}, status=401)\n    return request.user.pk\n")
    files = _files("django", helper, "request.account = account(request)")
    assert _states(tmp_path, "django", files) == {"unknown"}


@pytest.mark.parametrize("target", ["request.state.err", "request.state.seen['err']"])
def test_answer_stored_on_request_state(tmp_path, target):
    helper = ("async def account(request):\n    if not request.user.is_authenticated:\n"
              "        return JSONResponse({}, status_code=401)\n")
    files = _files("fastapi", helper, f"{target} = await account(request)")
    assert _states(tmp_path, "fastapi", files) == {"unknown"}


@pytest.mark.parametrize("fw", _WEB)
def test_very_long_expression_in_a_helper(tmp_path, fw):
    helper = _check("x = " + " + ".join(["'a'"] * 1000) + "\n" + _REAL)
    states = _states(tmp_path, fw, _files(fw, helper, "check(request)"))
    assert states <= {"protected", "unknown"}
