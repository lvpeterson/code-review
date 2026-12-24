"""PY-ERR-001..003 and PY-LOG-002, -003: error handling and logging rules."""
import textwrap
import time

import pytest

from pytaint import run, run_results

FLASK_HEAD = """\
import logging
import traceback
import sys
from flask import Flask, jsonify, abort, request, current_app
app = Flask(__name__)
logger = logging.getLogger(__name__)
"""


def _flask(tmp_path, body: str, extra: dict = None) -> list:
    files = {"app.py": FLASK_HEAD + textwrap.dedent(body)}
    files.update({k: textwrap.dedent(v) for k, v in (extra or {}).items()})
    return run(tmp_path, files, "flask")


def _ids(findings, cid):
    return [f for f in findings if f.check_id == cid]


def _route(body: str, path: str = "/a") -> str:
    return f"\n@app.route('{path}')\ndef view():\n" + textwrap.indent(textwrap.dedent(body), "    ")


def _guarded(handler: str) -> str:
    return _route("try:\n    work()\nexcept Exception as e:\n" + textwrap.indent(handler, "    ") + "\n")


# -- PY-ERR-001 ------------------------------------------------------------------------------


@pytest.mark.parametrize("handler,severity", [
    ("return str(e)", "low"),
    ("return repr(e), 500", "low"),
    ("return jsonify(error=e.args)", "low"),
    ("return e", "low"),
    ("return f'failed: {e}'", "low"),
    ("return jsonify({'error': 'x %s' % e})", "low"),
    ("return 'failed: {}'.format(e)", "low"),
    ("return traceback.format_exc()", "medium"),
    ("return jsonify(info=str(sys.exc_info()))", "medium"),
    ("abort(500, description=str(e))", "low"),
    ("abort(500, str(e))", "low"),
])
def test_error_detail_positive(tmp_path, handler, severity):
    hits = _ids(_flask(tmp_path, _guarded(handler)), "PY-ERR-001")
    assert [(f.severity, f.confidence) for f in hits] == [(severity, None)]
    assert hits[0].route is not None and hits[0].route.path == "/a"


@pytest.mark.parametrize("handler", [
    "return 'internal error', 500",
    "logger.exception('failed %s', e)\nreturn jsonify(error='internal error'), 500",
    "print(traceback.format_exc())\nreturn 'error', 500",
    "return jsonify(code=e.code), 500",
    "return type(e).__name__, 500",
    "raise",
    "raise RuntimeError(str(e)) from e",
    "msg = str(e)\nlogger.error(msg)\nreturn 'error', 500",
])
def test_error_detail_negative(tmp_path, handler):
    assert not _ids(_flask(tmp_path, _guarded(handler)), "PY-ERR-001")


def test_error_via_local_and_helper(tmp_path):
    body = """
    def fail(exc):
        return jsonify(error=str(exc)), 500

    def fixed(exc):
        logger.error('%s', exc)
        return 'error', 500

    def load():
        try:
            return work()
        except Exception as e:
            return {'error': str(e)}

    @app.route('/local')
    def local():
        try:
            work()
        except Exception as e:
            msg = 'bad: ' + str(e)
            payload = {}
            payload['error'] = msg
            return jsonify(payload)

    @app.route('/after')
    def after():
        error = None
        try:
            work()
        except Exception as e:
            error = str(e)
        return jsonify(error=error)

    @app.route('/helper')
    def helper():
        try:
            work()
        except Exception as e:
            return fail(e)

    @app.route('/returned')
    def returned():
        return jsonify(load())

    @app.route('/fixed')
    def fixed_view():
        try:
            work()
        except Exception as e:
            return fixed(e)
    """
    hits = _ids(_flask(tmp_path, body), "PY-ERR-001")
    text = (tmp_path / "app.py").read_text().split("\n")
    lines = sorted(text[f.line - 1].strip() for f in hits)
    assert lines == sorted(["return jsonify(payload)", "return jsonify(error=error)", "return fail(e)",
                            "return {'error': str(e)}"])


def test_logged_exception_generic_response_is_clean(tmp_path):
    out = _flask(tmp_path, _guarded("logger.exception(e)\nreturn jsonify(error='something went wrong'), 500"))
    assert not _ids(out, "PY-ERR-001")


def test_registered_error_handler_detail(tmp_path):
    body = """
    class AppError(Exception):
        pass

    @app.errorhandler(Exception)
    def boom(err):
        return jsonify(error=str(err)), 500

    @app.errorhandler(AppError)
    def app_error(err):
        return jsonify(error='request failed'), 400

    @app.errorhandler(404)
    def missing(err):
        return jsonify(error=str(err)), 404

    def late(err):
        return traceback.format_exc(), 500

    app.register_error_handler(500, late)

    @app.route('/a')
    def view():
        return 'ok'
    """
    hits = _ids(_flask(tmp_path, body), "PY-ERR-001")
    assert sorted(f.severity for f in hits) == ["low", "medium"]


def test_fastapi_exception_handler_and_http_exception(tmp_path):
    files = {"main.py": textwrap.dedent("""
    from fastapi import FastAPI, HTTPException
    from fastapi.responses import JSONResponse
    app = FastAPI()

    @app.exception_handler(Exception)
    async def boom(request, exc):
        return JSONResponse({'error': str(exc)}, status_code=500)

    @app.get('/a')
    def a():
        try:
            work()
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))

    @app.get('/b')
    def b():
        try:
            work()
        except Exception as e:
            raise HTTPException(500, 'failed')
    """)}
    hits = _ids(run(tmp_path, files, "fastapi"), "PY-ERR-001")
    assert len(hits) == 2


def test_django_handler500_and_http404(tmp_path):
    files = {
        "urls.py": "from django.urls import path\nimport views\nhandler500 = 'views.server_error'\n"
                   "urlpatterns = [path('a/', views.a)]\n",
        "views.py": textwrap.dedent("""
        import traceback
        from django.http import Http404, HttpResponse

        def server_error(request):
            return HttpResponse(traceback.format_exc(), status=500)

        def a(request):
            try:
                work()
            except Exception as e:
                raise Http404(str(e))
        """)}
    hits = _ids(run(tmp_path, files, "django"), "PY-ERR-001")
    assert sorted(f.severity for f in hits) == ["low", "medium"]


# -- PY-ERR-002 ------------------------------------------------------------------------------


@pytest.mark.parametrize("call,clause,body", [
    ("verify_signature(data)", "except:", "pass"),
    ("jwt.decode(t, k)", "except Exception:", "pass"),
    ("self.validateToken(t)", "except BaseException as e:", "..."),
    ("check_permission(u)", "except (ValueError, Exception):", "pass"),
    ("payments.charge(card)", "except Exception:", "pass"),
    ("work()", "except PermissionDenied:", "pass"),
])
def test_swallowed_positive(tmp_path, call, clause, body):
    if clause == "except PermissionDenied:":
        call = "check_csrf(request)"
    src = f"def run(self, data, t, k, u, card, request):\n    try:\n        {call}\n    {clause}\n        {body}\n"
    hits = _ids(_flask(tmp_path, src), "PY-ERR-002")
    assert [f.severity for f in hits] == ["medium"]


def test_swallowed_continue(tmp_path):
    src = "def run(ts):\n    for t in ts:\n        try:\n            verify(t)\n        except Exception:\n            continue\n"
    assert len(_ids(_flask(tmp_path, src), "PY-ERR-002")) == 1


@pytest.mark.parametrize("call,clause,body", [
    ("cleanup()", "except Exception:", "pass"),
    ("os.remove(path)", "except:", "pass"),
    ("authors.load()", "except Exception:", "pass"),
    ("raw.decode('utf-8')", "except Exception:", "pass"),
    ("verify(t)", "except ValueError:", "pass"),
    ("verify(t)", "except Exception:", "logger.exception('x')"),
    ("verify(t)", "except Exception:", "raise"),
])
def test_swallowed_negative(tmp_path, call, clause, body):
    src = f"def run(t, raw, path):\n    try:\n        {call}\n    {clause}\n        {body}\n"
    assert not _ids(_flask(tmp_path, src), "PY-ERR-002")


def test_suppress_contextmanager(tmp_path):
    src = """
    import contextlib
    from contextlib import suppress

    def a(t):
        with contextlib.suppress(Exception):
            verify_token(t)

    def b(t):
        with suppress(Exception):
            cleanup(t)

    def c(t):
        with suppress(KeyError):
            verify_token(t)
    """
    assert len(_ids(_flask(tmp_path, src), "PY-ERR-002")) == 1


# -- PY-ERR-003 ------------------------------------------------------------------------------


def _auth(handler: str, name: str = "check_auth", tail: str = "") -> str:
    return (f"def {name}(request, user):\n    try:\n        verify(request)\n        return True\n"
            f"    except Exception:\n" + textwrap.indent(handler, "        ") + "\n" + tail)


@pytest.mark.parametrize("handler", [
    "return True", "return 1", "return 'ok'", "return user", "return request.user", "return True, None",
    "logger.error('x')\nreturn True", "ok = True\nreturn ok", "if request:\n    return True\nreturn False",
])
def test_fail_open_positive(tmp_path, handler):
    out = _flask(tmp_path, _auth(handler))
    hits = _ids(out, "PY-ERR-003")
    assert [(f.severity, f.confidence) for f in hits] == [("high", None)]
    assert not _ids(out, "PY-ERR-002")


@pytest.mark.parametrize("name", ["has_permission", "has_object_permission", "test_func", "require_login"])
def test_fail_open_names(tmp_path, name):
    assert _ids(_flask(tmp_path, _auth("return True", name)), "PY-ERR-003")


def test_fail_open_unreadable_call_is_review(tmp_path):
    hits = _ids(_flask(tmp_path, _auth("return fallback(request)")), "PY-ERR-003")
    assert [(f.severity, f.confidence) for f in hits] == [("medium", "REVIEW")]


@pytest.mark.parametrize("handler", [
    "return False", "return None", "return", "raise", "raise PermissionError()", "abort(401)",
    "return abort(403)", "return False, 'bad token'", "return jsonify(error='no'), 401",
    "return HttpResponseForbidden()", "return redirect(url_for('login'))", "return deny()",
    "ok = False\nreturn ok", "return {}",
])
def test_fail_closed_is_clean(tmp_path, handler):
    src = "def deny():\n    return False\n\n" + _auth(handler)
    assert not _ids(_flask(tmp_path, src), "PY-ERR-003")


def test_fail_open_not_auth_named(tmp_path):
    assert not _ids(_flask(tmp_path, _auth("return True", "is_cached")), "PY-ERR-003")


def test_fail_open_fallthrough(tmp_path):
    src = """
    def verify_request(r):
        try:
            verify(r)
        except Exception:
            pass
        return True

    def authorize(r):
        allowed = True
        try:
            allowed = check(r)
        except Exception:
            logger.error('x')
        return allowed

    def check_token(tokens):
        for t in tokens:
            try:
                return verify(t)
            except Exception:
                continue
        return False

    def check_login(r):
        user = None
        try:
            user = load(r)
        except Exception:
            pass
        if user is None:
            return False
        return True

    def check_role(r):
        with suppress(Exception):
            verify(r)
        return True
    """
    out = _flask(tmp_path, "from contextlib import suppress\n" + textwrap.dedent(src))
    text = (tmp_path / "app.py").read_text().split("\n")
    lines = [f.line for f in _ids(out, "PY-ERR-003")]
    names = sorted(next(t for t in reversed(text[:n]) if t.startswith("def ")).split("(")[0][4:] for n in lines)
    assert names == ["authorize", "check_role", "verify_request"]
    assert not [f for f in _ids(out, "PY-ERR-002") if f.line in lines]


def test_fail_open_nested_try(tmp_path):
    src = """
    def check_auth(r):
        try:
            return verify(r)
        except KeyError:
            try:
                return verify_legacy(r)
            except (ValueError, TypeError):
                return True
    """
    hits = _ids(_flask(tmp_path, src), "PY-ERR-003")
    assert [f.severity for f in hits if f.confidence is None] == ["high"]


# -- PY-LOG-002 ------------------------------------------------------------------------------


@pytest.mark.parametrize("stmt", [
    "logger.info(password)",
    "logging.warning('pw %s', user.passwd)",
    "app.logger.debug(f'key={api_key}')",
    "current_app.logger.error(data['card_number'])",
    "logger.info('x %s', data.get('cvv'))",
    "logger.info(request.headers)",
    "logger.info(request.get_json())",
    "logger.info(dict(request.form))",
    "logger.info(request.headers['Authorization'])",
    "logger.debug('%s', request.cookies)",
    "body = request.json\nlogger.info(body)",
    "msg = 'token=' + token\nlogger.info(msg)",
    "logger.info(token[:8])",
    "logger.info(get_secret())",
    "logging.getLogger('x').info(private_key)",
])
def test_sensitive_logging_positive(tmp_path, stmt):
    src = _route(f"{stmt}\nreturn 'ok'\n")
    hits = _ids(_flask(tmp_path, src), "PY-LOG-002")
    assert [f.severity for f in hits] == ["medium"]


@pytest.mark.parametrize("stmt", [
    "logger.info('password reset requested')",
    "logger.info(user.id)",
    "logger.info(token_count)",
    "logger.info(token_type)",
    "logger.info('%s %s', token.id, secret_name)",
    "logger.info(response.usage.total_tokens)",
    "logger.info(request.headers.get('User-Agent'))",
    "logger.info(request.path)",
    "logger.info(data['email'])",
    "logger.info(token is None)",
    "logger.info('set' if token else 'unset')",
    "math.log(token)",
])
def test_sensitive_logging_negative(tmp_path, stmt):
    src = _route(f"{stmt}\nreturn 'ok'\n")
    assert not _ids(_flask(tmp_path, src), "PY-LOG-002")


def test_lazy_logging_args_and_extra(tmp_path):
    src = _route("logger.info('%s %s', user.name, password)\nlogger.info('x', extra={'api_key': key})\n"
                 "logger.info('y', extra={'request_id': rid})\nreturn 'ok'\n")
    assert len(_ids(_flask(tmp_path, src), "PY-LOG-002")) == 2


def test_masked_value_is_clean(tmp_path):
    src = _route("logger.info(mask(token))\nlogger.info(redact_secrets(request.headers))\n"
                 "logger.info(hash_value(password))\nlogger.info(len(password))\nlogger.info(bool(secret))\n"
                 "logger.info(scrub(request.json))\nreturn 'ok'\n")
    assert not _ids(_flask(tmp_path, src), "PY-LOG-002")


def test_logger_alias(tmp_path):
    src = """
    import structlog
    from loguru import logger as ll
    from logging import getLogger
    audit = getLogger('audit')
    slog = structlog.get_logger()

    def a(password):
        audit.info(password)

    def b(password):
        ll.success(password)

    def c(password):
        slog.info('x', password=password)
    """
    assert len(_ids(_flask(tmp_path, src), "PY-LOG-002")) == 3


def test_print_only_inside_handler(tmp_path):
    src = "def cli(password):\n    print(password)\n" + _route("print(token)\nreturn 'ok'\n")
    assert len(_ids(_flask(tmp_path, src), "PY-LOG-002")) == 1


# -- PY-LOG-003 ------------------------------------------------------------------------------


@pytest.mark.parametrize("failure", [
    "return 'no', 401", "return jsonify(error='x'), 403", "abort(401)", "raise Unauthorized()",
    "return jsonify(error='x'), 400",
])
def test_auth_failure_unlogged(tmp_path, failure):
    src = _route(f"if not ok():\n    {failure}\nif not other():\n    {failure}\nreturn 'ok'\n", "/login")
    hits = _ids(_flask(tmp_path, src), "PY-LOG-003")
    assert [(f.severity, f.confidence) for f in hits] == [("low", "REVIEW")]


@pytest.mark.parametrize("path,body", [
    ("/login", "if not ok():\n    logger.warning('failed')\n    return 'no', 401\nreturn 'ok'\n"),
    ("/login", "if ok():\n    return 'ok'\nlogger.warning('failed')\nreturn 'no', 401\n"),
    ("/items", "if not ok():\n    return 'no', 401\nreturn 'ok'\n"),
    ("/authors", "if not ok():\n    return 'no', 401\nreturn 'ok'\n"),
    ("/login", "if not ok():\n    return 'missing', 404\nreturn 'ok'\n"),
])
def test_auth_failure_clean(tmp_path, path, body):
    assert not _ids(_flask(tmp_path, _route(body, path)), "PY-LOG-003")


def test_auth_failure_logged_in_helper_is_clean(tmp_path):
    src = "def fail():\n    logger.warning('failed')\n    return 'no', 401\n" + _route(
        "if not ok():\n    return fail()\nif not other():\n    note_failure()\n    return 'no', 401\nreturn 'ok'\n",
        "/reset") + "\ndef note_failure():\n    app.logger.warning('failed')\n"
    assert not _ids(_flask(tmp_path, src), "PY-LOG-003")


# -- Lambda precedence -----------------------------------------------------------------------


def test_lambda_ids_replace_web_ids(tmp_path):
    files = {"handler.py": textwrap.dedent("""
    import logging
    import traceback
    logger = logging.getLogger()

    def lambda_handler(event, context):
        logger.info('%s %s', event, event['token'])
        try:
            work()
        except Exception as e:
            return {'statusCode': 500, 'body': str(e)}
    """), "app.py": textwrap.dedent("""
    from flask import Flask
    import traceback
    app = Flask(__name__)

    @app.route('/a')
    def a():
        return 'ok'
    """)}
    results = run_results(tmp_path, files, ["flask", "lambda"])
    got = sorted((f.check_id, f.severity) for r in results for f in r.findings
                 if f.check_id.startswith(("LMB-", "PY-LOG", "PY-ERR")))
    assert got == [("LMB-007", "medium"), ("LMB-012", "low")]


def test_lmb_012_covers_the_except_block():
    from checks.py import merge
    from core.models import Finding, ScanResult

    def finding(cid, sev, line):
        return Finding(cid, sev, "t", "d", "h.py", line)

    web_in, web_out = finding("PY-ERR-001", "medium", 5), finding("PY-ERR-001", "low", 20)
    web_in._except_span = (4, 8)
    web_out._except_span = (18, 22)
    result = ScanResult.__new__(ScanResult)
    result.findings = [finding("LMB-012", "low", 7), web_in, web_out]
    merge._apply_lmb_precedence([result])
    assert [(f.check_id, f.line, f.severity) for f in result.findings] == [
        ("LMB-012", 7, "medium"), ("PY-ERR-001", 20, "low")]


# -- bypass probes ---------------------------------------------------------------------------


def test_error_detail_via_nested_def(tmp_path):
    out = _flask(tmp_path, _guarded("def body():\n    return str(e)\nreturn body()"))
    assert len(_ids(out, "PY-ERR-001")) == 1


@pytest.mark.parametrize("value", ["set()", "dict()", "list()"])
def test_fail_closed_empty_containers(tmp_path, value):
    assert not _ids(_flask(tmp_path, _auth(f"return {value}")), "PY-ERR-003")


@pytest.mark.parametrize("stmt", ["logger.info(vars(request))", "logger.info(request.__dict__)"])
def test_whole_request_object_dumped(tmp_path, stmt):
    assert len(_ids(_flask(tmp_path, _route(f"{stmt}\nreturn 'ok'\n")), "PY-LOG-002")) == 1


@pytest.mark.parametrize("chain", ["e" + ".a()" * 60, "Q" + ".filter(x)" * 60, "f(" * 60 + "e" + ")" * 60])
def test_long_call_chain_is_linear(tmp_path, chain):
    started = time.monotonic()
    _flask(tmp_path, _guarded(f"logger.info('x')\nv = {chain}\nreturn v"))
    assert time.monotonic() - started < 10


# -- fix round 1: client errors raised anywhere (P49) ------------------------------------------

FASTAPI_HEAD = """\
from fastapi import FastAPI, Depends, Security, HTTPException
app = FastAPI()
"""


def _err(findings):
    return [(f.severity, f.confidence) for f in _ids(findings, "PY-ERR-001")]


@pytest.mark.parametrize("marker", ["Depends", "Security"])
def test_client_error_in_dependency(tmp_path, marker):
    src = FASTAPI_HEAD + textwrap.dedent(f"""
    def current_user(token: str):
        try:
            return decode(token)
        except ValueError as e:
            raise HTTPException(401, detail=f'bad token: {{e}}')

    @app.get('/a')
    def a(user={marker}(current_user)):
        return user
    """)
    assert _err(run(tmp_path, {"app.py": src}, "fastapi")) == [("low", None)]


def test_dependency_return_is_a_response(tmp_path):
    src = FASTAPI_HEAD + textwrap.dedent("""
    def status():
        try:
            return ping()
        except ValueError as e:
            return str(e)

    @app.get('/a')
    def a(s=Depends(status)):
        return s
    """)
    assert _err(run(tmp_path, {"app.py": src}, "fastapi")) == [("low", None)]


@pytest.mark.parametrize("raised", [
    "raise HTTPException(500, detail=str(e))",
    "raise HTTPException(500, str(e))",
    "msg = str(e)\n            raise HTTPException(status_code=500, detail=msg)",
    "abort(500, description=str(e))",
    "raise Http404(str(e))",
])
def test_client_error_in_service_function(tmp_path, raised):
    service = f"""
    from flask import abort
    from fastapi import HTTPException
    from django.http import Http404

    def save():
        try:
            work()
        except Exception as e:
            {raised}
    """
    src = _route("save()\nreturn 'ok'\n")
    out = _flask(tmp_path, "from service import save\n" + src, {"service.py": service})
    assert [(f.file, f.severity) for f in _ids(out, "PY-ERR-001")] == [("service.py", "low")]


@pytest.mark.parametrize("raised", [
    "raise HTTPException(401, detail='bad token')",
    "logger.error('%s', e)\n            abort(500)",
    "raise RuntimeError(str(e))",
    "tx.abort(e)",
])
def test_client_error_fixed_text_is_clean(tmp_path, raised):
    service = f"""
    import logging
    from flask import abort
    from fastapi import HTTPException
    logger = logging.getLogger(__name__)

    def save(tx):
        try:
            work()
        except Exception as e:
            {raised}
    """
    assert not _ids(_flask(tmp_path, _route("return 'ok'\n"), {"service.py": service}), "PY-ERR-001")


def test_client_error_in_test_module_is_clean(tmp_path):
    test = """
    from fastapi import HTTPException

    def test_x():
        try:
            work()
        except Exception as e:
            raise HTTPException(500, str(e))
    """
    out = _flask(tmp_path, _route("return 'ok'\n"), {"tests/test_app.py": test})
    assert not _ids(out, "PY-ERR-001")


@pytest.mark.parametrize("hook", [
    "@app.before_request", "@app.after_request", "@app.teardown_request", "@app.before_app_request",
])
def test_request_hook_response(tmp_path, hook):
    src = f"""
    {hook}
    def check(r=None):
        try:
            work()
        except Exception as e:
            return jsonify(error=str(e)), 500
    """
    assert _err(_flask(tmp_path, src)) == [("low", None)]


def test_request_hook_registered_by_call(tmp_path):
    src = """
    def check():
        try:
            work()
        except Exception as e:
            return jsonify(error=str(e)), 500

    app.before_request(check)
    """
    assert _err(_flask(tmp_path, src)) == [("low", None)]


# -- fix round 1: failure shapes for PY-LOG-003 -------------------------------------------------

_SHAPES = {
    "local_exception": "err = HTTPException(status_code=401, detail='no')\nif not ok():\n{log}    raise err\nreturn 'ok'\n",
    "module_exception": "if not ok():\n{log}    raise credentials_exception\nreturn 'ok'\n",
    "imported_exception": "if not ok():\n{log}    raise imported_exception\nreturn 'ok'\n",
    "make_response": "if not ok():\n{log}    return make_response('no', 401)\nreturn 'ok'\n",
    "local_response": "if not ok():\n{log}    resp = make_response('no', 403)\n    return resp\nreturn 'ok'\n",
    "status_attr": "resp = jsonify(x=1)\nif not ok():\n{log}    resp.status_code = 401\n    return resp\nreturn 'ok'\n",
    "status_attr_later_return": "resp = jsonify(x=1)\nif not ok():\n{log}    resp.status_code = 400\nreturn resp\n",
    "status_local": "if not ok():\n{log}    code = 401\n    return 'no', code\nreturn 'ok'\n",
    "status_local_later_return": "code = 200\nif not ok():\n{log}    code = 401\nreturn 'r', code\n",
    "status_keyword_local": "code = 403\nif not ok():\n{log}    return jsonify(x=1), code\nreturn 'ok'\n",
}


def _shape(tmp_path, shape: str, log: str, path: str):
    head = ("from fastapi import HTTPException\nfrom flask import make_response\n"
            "from errors import imported_exception\n"
            "credentials_exception = HTTPException(status_code=401, detail='no')\n")
    errors = "from fastapi import HTTPException\nimported_exception = HTTPException(401)\n"
    body = _SHAPES[shape].format(log=log)
    return _flask(tmp_path, head + _route(body, path), {"errors.py": errors})


@pytest.mark.parametrize("path", ["/login", "/token"])
@pytest.mark.parametrize("shape", sorted(_SHAPES))
def test_auth_failure_shapes_unlogged(tmp_path, shape, path):
    hits = _ids(_shape(tmp_path, shape, "", path), "PY-LOG-003")
    assert [(f.severity, f.confidence) for f in hits] == [("low", "REVIEW")]


@pytest.mark.parametrize("shape", sorted(_SHAPES))
def test_auth_failure_shapes_logged(tmp_path, shape):
    assert not _ids(_shape(tmp_path, shape, "    logger.warning('failed')\n", "/login"), "PY-LOG-003")


def test_auth_failure_status_on_injected_response(tmp_path):
    src = """
    from fastapi import FastAPI, Response
    app = FastAPI()

    @app.post('/login')
    def login(response: Response):
        if not ok():
            response.status_code = 401
            return {'error': 'no'}
        return {'ok': True}
    """
    assert len(_ids(run(tmp_path, {"app.py": textwrap.dedent(src)}, "fastapi"), "PY-LOG-003")) == 1


@pytest.mark.parametrize("body", [
    "code = 200\nreturn 'ok', code\n",
    "resp = make_response('ok', 200)\nreturn resp\n",
    "resp = jsonify(x=1)\nresp.status_code = 201\nreturn resp\n",
])
def test_auth_success_status_is_clean(tmp_path, body):
    src = "from flask import make_response\n" + _route(body, "/login")
    assert not _ids(_flask(tmp_path, src), "PY-LOG-003")


# -- fix round 1: whole bodies and models for PY-LOG-002 ----------------------------------------


@pytest.mark.parametrize("stmt", [
    "logger.info(request.get_data(as_text=True))",
    "logger.info(request.get_data())",
    "logger.info(request.values)",
    "raw = request.get_data()\nlogger.info(raw)",
    "vals = request.values\nlogger.info('%s', vals)",
    "logger.info(request.get_data().decode())",
    "logger.info(request.values['password'])",
])
def test_whole_body_reads(tmp_path, stmt):
    assert len(_ids(_flask(tmp_path, _route(f"{stmt}\nreturn 'ok'\n")), "PY-LOG-002")) == 1


_MODELS = """
from dataclasses import dataclass
from typing import Optional
from pydantic import BaseModel, SecretStr

class Login(BaseModel):
    username: str
    password: str

class Admin(Login):
    level: int

@dataclass
class Reset:
    email: str
    reset_token: Optional[str] = None

class Item(BaseModel):
    name: str
    token_count: int

class Masked(BaseModel):
    password: SecretStr

class Plain:
    password: str
"""


def _model(tmp_path, model: str, stmt: str) -> list:
    src = (f"from fastapi import FastAPI\nfrom models import {model}\nimport logging\napp = FastAPI()\n"
           f"logger = logging.getLogger(__name__)\n\n@app.post('/a')\ndef a(creds: {model}):\n"
           + textwrap.indent(stmt, "    ") + "\n    return 'ok'\n")
    return _ids(run(tmp_path, {"app.py": src, "models.py": _MODELS}, "fastapi"), "PY-LOG-002")


@pytest.mark.parametrize("model", ["Login", "Admin", "Reset", "Optional[Login]"])
@pytest.mark.parametrize("stmt", [
    "logger.info(creds)", "logger.info('%s', creds.dict())", "logger.info(creds.model_dump())",
    "logger.info(creds.json())", "logger.info(vars(creds))", "logger.info(f'{creds}')",
    "data = creds.model_dump()\nlogger.info(data)", "copy = creds\nlogger.info(copy)",
])
def test_sensitive_model_logged_whole(tmp_path, model, stmt):
    if model == "Optional[Login]":
        src = ("from typing import Optional\n", model)
        files = {"app.py": "from typing import Optional\nfrom fastapi import FastAPI\nfrom models import Login\n"
                 "import logging\napp = FastAPI()\nlogger = logging.getLogger(__name__)\n\n@app.post('/a')\n"
                 "def a(creds: Optional[Login] = None):\n" + textwrap.indent(stmt, "    ") + "\n",
                 "models.py": _MODELS}
        assert len(_ids(run(tmp_path, files, "fastapi"), "PY-LOG-002")) == 1
    else:
        assert [f.severity for f in _model(tmp_path, model, stmt)] == ["medium"]


@pytest.mark.parametrize("model,stmt", [
    ("Login", "logger.info(creds.username)"),
    ("Login", "logger.info(creds.username.lower())"),
    ("Login", "logger.info(creds.model_dump(exclude={'password'}))"),
    ("Login", "logger.info(creds.dict(include={'username'}))"),
    ("Login", "logger.info(creds.dict()['username'])"),
    ("Login", "logger.info(mask(creds))"),
    ("Item", "logger.info(creds)"),
    ("Masked", "logger.info(creds)"),
    ("Plain", "logger.info(creds)"),
])
def test_sensitive_model_clean(tmp_path, model, stmt):
    assert not _model(tmp_path, model, stmt)


# -- fix round 1: auth names by segment (P50) ----------------------------------------------------


@pytest.mark.parametrize("name", [
    "get_author", "get_token_count", "get_admin_url", "count_tokens", "tokenize", "load_role_name",
    "auth_header_label", "get_user_id", "permission_ids", "getAuthorTitle",
])
def test_fail_open_names_without_auth_meaning(tmp_path, name):
    assert not _ids(_flask(tmp_path, _auth("return 'anon'", name)), "PY-ERR-003")


@pytest.mark.parametrize("name", [
    "authenticate", "check_token", "verify_signature", "validate_session", "check_access", "isAdmin",
    "current_user", "login_required",
])
def test_fail_open_names_with_auth_meaning(tmp_path, name):
    hits = _ids(_flask(tmp_path, _auth("return True", name)), "PY-ERR-003")
    assert [f.severity for f in hits] == ["high"]


@pytest.mark.parametrize("name", [
    "is_token_expired", "is_token_invalid", "is_token_revoked", "is_user_blocked", "is_user_banned",
    "is_admin_locked", "check_access_denied",
])
def test_fail_closed_for_deny_meaning_names(tmp_path, name):
    assert not _ids(_flask(tmp_path, _auth("return True", name)), "PY-ERR-003")


def test_fail_closed_deny_name_after_pass(tmp_path):
    src = """
    def is_token_revoked(t):
        try:
            return lookup_token(t)
        except Exception:
            pass
        return True
    """
    assert not _ids(_flask(tmp_path, src), "PY-ERR-003")


def test_deny_name_returning_the_user_is_still_open(tmp_path):
    assert _ids(_flask(tmp_path, _auth("return user", "check_token_expired")), "PY-ERR-003")


# -- fix round 1: a long method chain must not crash the scan ------------------------------------


@pytest.mark.parametrize("statement", [
    "v = e{chain}\n    return v",
    "logger.info(password{chain})\n    return 'x'",
    "Q.f(1){chain}.autoescape = False\n    return 'x'",
])
def test_500_link_chain_scans(tmp_path, statement):
    from checks.py.project import get_project
    from checks.py.rulebase import failed_rules
    out = _flask(tmp_path, _guarded(statement.format(chain=".f(e)" * 500).replace("\n    ", "\n")))
    # other rule modules' recursion limits are not this file's subject
    assert not failed_rules(get_project(tmp_path)) & {
        "error_detail", "auth_failure_logging", "sensitive_logging", "swallowed_errors", "fail_open"}
    if statement.startswith("v = "):
        assert _ids(out, "PY-ERR-001")
    if statement.startswith("logger"):
        assert _ids(out, "PY-LOG-002")


# -- fix round 2: a name followed once is still judged when it is logged again ---------------------


@pytest.mark.parametrize("pre,args", [
    ("data = request.get_json()", "'user %s payload %s', data.get('id'), data"),
    ("h = request.headers", "'%s %s', h.get('Host'), h"),
    ("x = request.json", "x.id, x"),
    ("x = request.json", "x['id'], x"),
    ("x = request.json", "f\"{x.get('id')} {x}\""),
])
def test_name_logged_after_a_member_of_it(tmp_path, pre, args):
    hits = _ids(_flask(tmp_path, _route(f"{pre}\nlogger.info({args})\nreturn 'x'\n")), "PY-LOG-002")
    assert [f.severity for f in hits] == ["medium"]


def test_self_referring_name_is_not_followed_forever(tmp_path):
    src = _route("x = 'a'\ny = x + x\nx = y + y\nlogger.info('%s %s', x, x)\nreturn 'x'\n")
    assert not _ids(_flask(tmp_path, src), "PY-LOG-002")


# -- fix round 2: the suffix exemption never silences a verification name (P58) --------------------


@pytest.mark.parametrize("name", [
    "verify_signed_url", "check_token_id", "verify_user_id", "verify_api_key_id", "validate_token_name",
    "authenticate_user_by_id", "check_permission_by_path", "authorize_path",
])
def test_fail_open_verify_word_with_exempt_suffix(tmp_path, name):
    hits = _ids(_flask(tmp_path, _auth("return True", name)), "PY-ERR-003")
    assert [(f.severity, f.confidence) for f in hits] == [("high", None)]


@pytest.mark.parametrize("name,handler", [
    ("isauthenticated", "return True"), ("isauthenticated", "return user"),
    ("isauthenticated", "return jwt.decode(request, verify=False)"), ("get_author", "return True"),
    ("get_admin_url", "return True"),
])
def test_fail_open_substring_only_name_is_review_low(tmp_path, name, handler):
    hits = _ids(_flask(tmp_path, _auth(handler, name)), "PY-ERR-003")
    assert [(f.severity, f.confidence) for f in hits] == [("low", "REVIEW")]


@pytest.mark.parametrize("handler", ["return False", "return 'guest'", "return fallback(request)", "raise"])
def test_fail_open_substring_only_name_otherwise_clean(tmp_path, handler):
    assert not _ids(_flask(tmp_path, _auth(handler, "isauthenticated")), "PY-ERR-003")


def test_review_low_does_not_hide_the_swallowed_exception(tmp_path):
    src = """
    def isauthenticated(r):
        try:
            verify(r)
        except Exception:
            pass
        return True
    """
    out = _flask(tmp_path, src)
    assert [f.severity for f in _ids(out, "PY-ERR-003")] == ["low"]
    assert [f.severity for f in _ids(out, "PY-ERR-002")] == ["medium"]


# -- fix round 2: a deny-meaning name that answers False when it fails (P59) ------------------------


@pytest.mark.parametrize("name", [
    "is_token_expired", "is_token_revoked", "is_user_blocked", "is_token_invalid", "is_banned",
])
@pytest.mark.parametrize("handler", ["return False", "return False, 'lookup failed'", "r = False\nreturn r"])
def test_deny_name_answering_false_is_open(tmp_path, name, handler):
    hits = _ids(_flask(tmp_path, _auth(handler, name)), "PY-ERR-003")
    assert [(f.severity, f.confidence) for f in hits] == [("high", None)]


@pytest.mark.parametrize("body", [
    "r = False\ntry:\n    r = lookup_token(t)\nexcept Exception:\n    logger.error('x')\nreturn r",
    "try:\n    return lookup_token(t)\nexcept Exception:\n    pass\nreturn False",
])
def test_deny_name_false_after_the_except_is_open(tmp_path, body):
    src = "\ndef is_token_revoked(t):\n" + textwrap.indent(body, "    ") + "\n"
    assert [f.severity for f in _ids(_flask(tmp_path, src), "PY-ERR-003")] == ["high"]


@pytest.mark.parametrize("body", [
    "r = True\ntry:\n    r = lookup_token(t)\nexcept Exception:\n    logger.error('x')\nreturn r",
    "r = False\ntry:\n    r = lookup_token(t)\nexcept Exception:\n    r = True\nreturn r",
    "try:\n    return lookup_token(t)\nexcept Exception:\n    return None",
])
def test_deny_name_refusing_or_none_is_clean(tmp_path, body):
    src = "\ndef is_token_revoked(t):\n" + textwrap.indent(body, "    ") + "\n"
    assert not _ids(_flask(tmp_path, src), "PY-ERR-003")


@pytest.mark.parametrize("handler,hit", [("return True", True), ("return False", False)])
def test_negated_deny_word_is_allow_meaning(tmp_path, handler, hit):
    out = _flask(tmp_path, _auth(handler, "verify_token_not_expired"))
    assert [f.severity for f in _ids(out, "PY-ERR-003")] == (["high"] if hit else [])


def test_helper_inside_a_substring_only_name_is_review_low(tmp_path):
    src = "\ndef isauthenticated(r):\n" + textwrap.indent(_auth("return True", "run_it"), "    ")
    assert [f.severity for f in _ids(_flask(tmp_path, src), "PY-ERR-003")] == ["low"]


# -- fix round 3: not-found lookups, deny names need an auth meaning, mixed fallbacks (P61, P61b) ---


def _deny_fn(name: str, body: str) -> str:
    return f"\ndef {name}(jti):\n" + textwrap.indent(body, "    ") + "\n"


def _err3(tmp_path, src: str) -> list:
    return [(f.severity, f.confidence) for f in _ids(_flask(tmp_path, src), "PY-ERR-003")]


def _lookup(clause: str, call: str = "RevokedToken.objects.get(jti=jti)") -> str:
    return f"try:\n    {call}\n    return True\nexcept {clause}:\n    return False"


@pytest.mark.parametrize("name,clause", [
    ("is_token_revoked", "RevokedToken.DoesNotExist"), ("is_token_revoked", "ObjectDoesNotExist"),
    ("is_token_revoked", "DoesNotExist"), ("is_user_blocked", "KeyError"), ("is_banned", "NoResultFound"),
    ("is_banned", "(KeyError, LookupError)"), ("is_port_blocked", "KeyError"),
])
def test_not_found_lookup_is_clean(tmp_path, name, clause):
    assert not _err3(tmp_path, _deny_fn(name, _lookup(clause)))


@pytest.mark.parametrize("clause", ["Exception", "(KeyError, RedisError)", "MyKeyError"])
def test_broad_handler_around_a_lookup_is_open(tmp_path, clause):
    assert _err3(tmp_path, _deny_fn("is_token_revoked", _lookup(clause))) == [("high", None)]


def test_not_found_without_a_literal_true_is_open(tmp_path):
    body = "try:\n    return lookup_token(jti)\nexcept KeyError:\n    return False"
    assert _err3(tmp_path, _deny_fn("is_token_revoked", body)) == [("high", None)]


@pytest.mark.parametrize("name", [
    "is_file_locked", "is_cache_expired", "is_row_locked", "is_license_expired", "is_expired", "is_locked",
])
def test_plain_resource_state_is_clean(tmp_path, name):
    assert not _err3(tmp_path, _auth("return False", name))


@pytest.mark.parametrize("name", [
    "is_port_blocked", "is_job_blocked", "is_host_blocklisted", "is_region_restricted", "is_host_blacklisted",
    "is_host_suspended", "is_feature_disabled", "is_path_forbidden", "is_blocked_host",
])
def test_access_word_without_auth_noun_is_review_low(tmp_path, name):
    assert _err3(tmp_path, _auth("return False", name)) == [("low", "REVIEW")]


@pytest.mark.parametrize("name", [
    "is_token_revoked", "is_account_suspended", "is_ip_blocklisted", "is_jti_expired", "access_denied",
    "is_revoked",
])
def test_deny_name_with_auth_meaning_is_high(tmp_path, name):
    assert _err3(tmp_path, _auth("return False", name)) == [("high", None)]


def test_access_word_before_an_allow_word_keeps_its_polarity(tmp_path):
    assert _err3(tmp_path, _auth("return True", "is_disabled_auth_allowed")) == [("high", None)]


@pytest.mark.parametrize("handler", [
    "return db_revoked(jti)", "return True if jti in LOCAL else False", "return False if jti else True",
    "return jti and True or False", "r = db_revoked(jti)\nreturn r",
])
@pytest.mark.parametrize("name", ["is_token_revoked", "is_banned"])
def test_mixed_fallback_is_review(tmp_path, name, handler):
    helper = "\ndef db_revoked(j):\n    if j in LOCAL:\n        return True\n    return False\n"
    body = "try:\n    return redis.exists(jti)\nexcept RedisError:\n" + textwrap.indent(handler, "    ")
    assert _err3(tmp_path, helper + _deny_fn(name, body)) == [("medium", "REVIEW")]


@pytest.mark.parametrize("name", [
    "verified_user_id", "get_verified_user_id", "token_verification_path", "validates_token_id",
    "checks_permission_path",
])
def test_verify_word_forms_beat_the_exempt_suffix(tmp_path, name):
    assert _err3(tmp_path, _auth("return True", name)) == [("high", None)]


def test_not_found_lookup_answering_true_from_else_is_clean(tmp_path):
    body = ("def is_token_revoked(j):\n    try:\n        RevokedToken.objects.get(jti=j)\n"
            "    except RevokedToken.DoesNotExist:\n        return False\n    else:\n        return True\n")
    assert not _ids(_flask(tmp_path, body), "PY-ERR-003")
