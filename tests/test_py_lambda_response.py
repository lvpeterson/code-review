"""Event data in a Lambda proxy response: HTML body (PY-XSS-003) and Location header (REDIRECT-001)."""
import time

import pytest

import pytaint

SURE_XSS = ("PY-XSS-003", "high", "sure")
REVIEW_XSS = ("PY-XSS-003", "low", "REVIEW")
SURE_GO = ("REDIRECT-001", "medium", "sure")
REVIEW_GO = ("REDIRECT-001", "low", "REVIEW")

_HEAD = ("import asyncio, base64, copy, html, json\nimport boto3\nfrom markupsafe import escape\n"
         "from django.utils.http import url_has_allowed_host_and_scheme\n"
         "from web import respond, HTML, add_type, passthrough\n"
         "s3 = boto3.client('s3')\nPAGE = {'Content-Type': 'text/html'}\n")
_WEB = ("HTML = {'content-type': 'text/html; charset=utf-8'}\n"
        "def respond(body, ctype='text/html'):\n"
        "    return {'statusCode': 200, 'headers': {'Content-Type': ctype}, 'body': body}\n"
        "def add_type(resp, value):\n    resp['headers']['Content-Type'] = value\n"
        "def passthrough(resp):\n    return resp\n")
H = "{'Content-Type': 'text/html'}"
J = "{'Content-Type': 'application/json'}"


def _got(tmp_path, code: str):
    body = "".join(f"    {line}\n" for line in code.split("\n"))
    files = {"web.py": _WEB,
             "handler.py": _HEAD + "def handler(event, context):\n    v = event['queryStringParameters']['v']\n"
                           "    w = event['queryStringParameters']['w']\n" + body}
    return sorted((f.check_id, f.severity, f.confidence or "sure") for f in pytaint.run(tmp_path, files, "lambda")
                  if f.check_id in ("PY-XSS-003", "REDIRECT-001", "PY-CONSUME-001"))


@pytest.mark.parametrize("code", [
    f"return {{'statusCode': 200, 'headers': {H}, 'body': '<p>' + v + '</p>'}}",
    "return {'statusCode': 200, 'headers': {'CONTENT-TYPE': 'TEXT/HTML'}, 'body': f'<p>{v}</p>'}",
    "return {'statusCode': 200, 'multiValueHeaders': {'content-type': ['text/html']}, 'body': v}",
    f"return dict(statusCode=200, headers=dict({H}), body=v)",
    f"resp = {{'statusCode': 200, 'headers': {{}}}}\nresp['headers']['Content-Type'] = 'text/html'\nresp['body'] = v\nreturn resp",
    f"h = {{}}\nresp = {{'headers': h, 'body': v}}\nh['Content-Type'] = 'text/html'\nreturn resp",
    f"resp = {{'headers': {J}, 'body': v}}\nresp['headers'].update({H})\nreturn resp",
    f"resp = {{'headers': {J}, 'body': v}}\nadd_type(resp, 'text/html')\nreturn resp",
    "kind = 'text/html'\nreturn {'headers': {'Content-Type': kind}, 'body': v}",
    "return {'headers': PAGE, 'body': v}",
    "return {'headers': HTML, 'body': v}",
    "return {'headers': {**PAGE, 'X-A': '1'}, 'body': v}",
    f"base = {{'statusCode': 200, 'headers': {H}}}\nreturn {{**base, 'body': v}}",
    f"base = {{'statusCode': 200, 'headers': {H}}}\nreturn base | {{'body': v}}",
    "return respond('<p>' + v)",
    "r = {'body': v}\ntry:\n    return r\nfinally:\n    r['headers'] = PAGE",
    "def r(**kw):\n    return {'headers': PAGE, **kw}\nreturn r(body=v)",
    "body = html.escape(v)\nbody += w\nreturn {'headers': PAGE, 'body': body}",
    "return respond(body=v, ctype='text/html')",
    "return passthrough(respond(v))",
    "resp = respond(v)\nreturn resp",
    "def page(x):\n    return {'headers': PAGE, 'body': x}\nreturn page(v)",
    f"return {{'headers': {H}, 'body': base64.b64encode(v.encode()).decode(), 'isBase64Encoded': True}}",
    f"safe = html.escape(w)\nreturn {{'headers': {H}, 'body': safe + v}}",
    f"if w:\n    v = html.escape(v)\nreturn {{'headers': {H}, 'body': v}}",
    f"if w:\n    return {{'headers': {H}, 'body': v}}\nreturn {{'headers': {J}, 'body': '{{}}'}}",
    f"body = 'x'\nif w:\n    body = v\nreturn {{'headers': {H}, 'body': body}}",
    f"try:\n    return {{'headers': {H}, 'body': v}}\nexcept Exception:\n    return {{'statusCode': 500}}",
    f"out = []\nfor x in v.split():\n    out.append(x)\nreturn {{'headers': {H}, 'body': ''.join(out)}}",
])
def test_html_body_is_sure(tmp_path, code):
    assert _got(tmp_path, code) == [SURE_XSS]


@pytest.mark.parametrize("code", [
    "return {'statusCode': 200, 'body': v}",
    "return {'statusCode': 200, 'headers': {'Content-Type': w}, 'body': v}",
    "return {'statusCode': 200, 'headers': event['headers'] if False else None, 'body': v}",
    f"resp = {{'headers': {H}, 'body': v}}\nif w:\n    resp['headers']['Content-Type'] = 'application/json'\n"
    "else:\n    resp['headers'] = other()\nreturn resp",
    f"return {{'headers': {{'Content-Type': 'application/json', **other()}}, 'body': v}}",
    "resp = other()\nresp['body'] = v\nreturn resp",
    "return respond(v, w)",
    "return {'statusCode': 200, 'body': '<p>' + v}",
    "return {'statusCode': 200, 'body': json.dumps(w) if w else v}",
    "b = json.dumps(w)\nb += v\nreturn {'statusCode': 200, 'body': b}",
    "return {'statusCode': 200, 'headers': json.loads(w), 'body': json.dumps(v)}",
    "return {**json.loads(w), 'body': json.dumps(v)}",
])
def test_unproven_type_is_review(tmp_path, code):
    got = _got(tmp_path, code)
    assert REVIEW_XSS in got and SURE_XSS not in got, got


@pytest.mark.parametrize("code", [
    f"return {{'statusCode': 200, 'headers': {J}, 'body': json.dumps(event)}}",
    f"return {{'statusCode': 200, 'headers': {J}, 'body': v}}",
    f"return {{'statusCode': 200, 'headers': {H}, 'body': html.escape(v)}}",
    f"return {{'statusCode': 200, 'headers': {H}, 'body': f'<p>{{escape(v)}}</p>'}}",
    f"return {{'statusCode': 200, 'headers': {H}, 'body': '<p>ok</p>'}}",
    f"v = 'x'\nreturn {{'headers': {H}, 'body': v}}",
    "return respond(v, 'application/json')",
    "return respond(html.escape(v))",
    f"resp = {{'headers': {H}, 'body': v}}\nresp['headers']['Content-Type'] = 'application/json'\nreturn resp",
    f"resp = {{'headers': {H}, 'body': v}}\nadd_type(resp, 'application/json')\nreturn resp",
    f"resp = {{'headers': {H}, 'body': v}}\nresp['body'] = 'ok'\nreturn resp",
    f"if w:\n    return {{'headers': {J}, 'body': v}}\nreturn {{'headers': {H}, 'body': 'ok'}}",
    f"unused = {{'headers': {H}, 'body': v}}\nreturn {{'statusCode': 204}}",
    "return {'batchItemFailures': [{'itemIdentifier': v}]}",
    "return v",
    "return {'statusCode': 200, 'body': json.dumps({'v': v})}",
    "return {'body': json.dumps(event)}",
    "b = json.dumps(v)\nreturn {'statusCode': 200, 'headers': {'Access-Control-Allow-Origin': '*'}, 'body': b}",
    "return {'statusCode': 200, 'body': json.dumps(v) if w else json.dumps(w)}",
])
def test_body_clean(tmp_path, code):
    assert _got(tmp_path, code) == []


@pytest.mark.parametrize("code", [
    "return {'statusCode': 302, 'headers': {'Location': v}}",
    "return {'statusCode': 301, 'headers': {'location': 'https://' + v}}",
    "return {'statusCode': 302, 'multiValueHeaders': {'Location': [v]}}",
    "r = {'statusCode': 302, 'headers': {}}\nr['headers']['Location'] = v\nreturn r",
    "k = 'Location'\nreturn {'statusCode': 302, 'headers': {k: v}}",
    "r = {'statusCode': 302}\nr.setdefault('headers', {})['Location'] = v\nreturn r",
    "h = {}\ndef fill():\n    h['Location'] = v\nfill()\nreturn {'statusCode': 302, 'headers': h}",
    "PAGE['Location'] = v\nreturn {'statusCode': 302, 'headers': PAGE}",
    "if url_has_allowed_host_and_scheme(w, None):\n    return {'statusCode': 302, 'headers': {'Location': v}}\nreturn {}",
    "if url_has_allowed_host_and_scheme(v, None):\n    pass\nreturn {'statusCode': 302, 'headers': {'Location': v}}",
    "url = s3.generate_presigned_url('get_object')\nif w:\n    url = v\nreturn {'statusCode': 302, 'headers': {'Location': url}}",
])
def test_location_is_sure(tmp_path, code):
    assert _got(tmp_path, code) == [SURE_GO]


@pytest.mark.parametrize("code", [
    "return {'statusCode': 302, 'headers': {w: v}}",
    "return {'statusCode': 302, 'headers': json.loads(v)}",
    "h = {}\nsomething_external(h, v)\nreturn {'headers': h}",
    "return {'statusCode': 302, 'headers': {'Location': other().generate_presigned_url(v)}}",
])
def test_location_unproven_is_review(tmp_path, code):
    assert REVIEW_GO in _got(tmp_path, code)


@pytest.mark.parametrize("code", [
    "return {'statusCode': 302, 'headers': {'Location': '/home'}}",
    "url = s3.generate_presigned_url('get_object', Params={'Bucket': 'b', 'Key': v})\n"
    "return {'statusCode': 302, 'headers': {'Location': url}}",
    "if not url_has_allowed_host_and_scheme(v, None):\n    v = '/'\nreturn {'headers': {'Location': v}}",
    "if not url_has_allowed_host_and_scheme(v, None):\n    return {'statusCode': 400}\n"
    "return {'headers': {'Location': v}}",
    "return {'headers': {'Location': '/items/' + str(int(v))}}",
])
def test_location_clean(tmp_path, code):
    assert _got(tmp_path, code) == []


@pytest.mark.parametrize("handler", [
    "async def handler(event, context):\n    return page(event['q'])\n",
    "async def build(q):\n    return page(q)\ndef handler(event, context):\n    return asyncio.run(build(event['q']))\n",
    "def wrap(f):\n    return f\n@wrap\ndef handler(event, context):\n    return page(event['q'])\n",
    "class Views:\n    def show(self, q):\n        return page(q)\n"
    "def handler(event, context):\n    return Views().show(event['q'])\n",
])
def test_handler_shapes(tmp_path, handler):
    files = {"handler.py": "import asyncio\nfrom web import page\n" + handler,
             "web.py": "def page(q):\n    return {'headers': {'Content-Type': 'text/html'}, 'body': q}\n"}
    got = [(f.check_id, f.file, f.line, f.confidence) for f in pytaint.run(tmp_path, files, "lambda")
           if f.check_id == "PY-XSS-003"]
    assert got == [("PY-XSS-003", "web.py", 2, None)]


def test_many_branches_stay_fast_and_flagged(tmp_path):
    lines = "".join(f"    if event.get('a{i}'):\n        r = {{'headers': {H}, 'body': event['a{i}']}}\n"
                    for i in range(60))
    files = {"handler.py": "def handler(event, context):\n    r = {}\n" + lines + "    return r\n"}
    got = [f.check_id for f in pytaint.run(tmp_path, files, "lambda") if f.check_id == "PY-XSS-003"]
    assert got


_DEFAULTS = ("def reply(body, headers=None):\n"
             "    resp = {'headers': {'Content-Type': 'application/json', **(headers or {})}, 'body': body}\n"
             "    if headers is not None:\n        resp['headers'].update(headers)\n"
             "    return resp\n")


@pytest.mark.parametrize("call,want", [
    ("reply(v)", []),
    ("reply(v, None)", []),
    (f"reply(v, {H})", [SURE_XSS]),
    ("reply(v, event['h'])", [REVIEW_XSS]),
])
def test_helper_with_optional_headers(tmp_path, call, want):
    got = _got(tmp_path, f"{_DEFAULTS}return {call}")
    assert [g for g in got if g[0] == "PY-XSS-003"] == want


def test_a_stale_constant_does_not_prune_a_branch(tmp_path):
    code = ("def none():\n    return None\nflag = none()\nflag = event['f']\n"
            f"if flag:\n    return {{'headers': {H}, 'body': v}}\nreturn {{}}")
    assert _got(tmp_path, code) == [SURE_XSS]


def test_more_paths_than_the_cap_are_joined_not_dropped(tmp_path):
    keys = ", ".join(f"'k{i}': 'a' if w else 'b'" for i in range(8))
    code = f"return {{'headers': PAGE, 'body': 'ok' if w else v, {keys}}}"
    assert [g[0] for g in _got(tmp_path, code)] == ["PY-XSS-003"]


_KINDS = ("class R:\n"
          "    @staticmethod\n    def s(body):\n        return {'headers': PAGE, 'body': body}\n"
          "    @staticmethod\n    def s2(status, body):\n        return {'statusCode': status, 'headers': PAGE, 'body': body}\n"
          "    @classmethod\n    def c(cls, body):\n        return {'headers': PAGE, 'body': body}\n"
          "    def m(self, body):\n        return {'headers': PAGE, 'body': body}\n")


@pytest.mark.parametrize("call", [
    "return R.s(v)", "return R().s(v)", "f = R.s\nreturn f(v)", "r = R()\nf = r.s\nreturn f(v)", "Q = R\nreturn Q.s(v)",
    "return R.s2(200, v)", "return R.c(v)", "return R().c(v)", "f = R.c\nreturn f(v)",
    "return R().m(v)", "r = R()\nreturn r.m(v)", "r = R()\nf = r.m\nreturn f(v)", "return R.m(R(), v)",
])
def test_helper_arguments_follow_the_kind_of_method(tmp_path, call):
    files = {"handler.py": "PAGE = {'Content-Type': 'text/html'}\n" + _KINDS
             + "def handler(event, context):\n    v = event['q']\n    w = event['w']\n"
             + "".join(f"    {line}\n" for line in call.split("\n"))}
    got = [(f.check_id, f.severity, f.confidence or "sure") for f in pytaint.run(tmp_path, files, "lambda")
           if f.check_id == "PY-XSS-003"]
    assert got == [SURE_XSS]


_RESP = ("class Resp:\n"
         "    def __init__(self, body):\n        self.body = body\n"
         "    def to_dict(self):\n        return {'statusCode': 200, 'headers': {'Content-Type': 'text/html'}, 'body': self.body}\n"
         "    def go(self):\n        return {'statusCode': 302, 'headers': {'Location': self.body}}\n")


@pytest.mark.parametrize("call,want", [
    ("return Resp(v).to_dict()", SURE_XSS),
    ("r = Resp(v)\nreturn r.to_dict()", SURE_XSS),
    ("return Resp(v).go()", SURE_GO),
])
def test_constructor_state_is_carried(tmp_path, call, want):
    files = {"web.py": _RESP, "handler.py": "from web import Resp\ndef handler(event, context):\n    v = event['q']\n"
             + "".join(f"    {line}\n" for line in call.split("\n"))}
    got = [(f.check_id, f.severity, f.confidence or "sure") for f in pytaint.run(tmp_path, files, "lambda")
           if f.check_id in ("PY-XSS-003", "REDIRECT-001")]
    assert got == [want]


@pytest.mark.parametrize("code", [
    "routes = {'a': {'headers': PAGE, 'body': v}}\nreturn routes[w]",
    "routes = {'a': {'headers': PAGE, 'body': v}}\nreturn routes.get(w)",
    "out = [{'headers': PAGE, 'body': v}]\nreturn out[0]",
    "routes = {'a': lambda x: {'headers': PAGE, 'body': x}}\nreturn routes[w](v)",
    "build = lambda x: {'headers': PAGE, 'body': x}\nreturn build(v)",
    "build = functools.partial(respond, v)\nreturn build()",
    "async def b(x):\n    return {'headers': PAGE, 'body': x}\nasync def main():\n"
    "    t = asyncio.create_task(b(v))\n    return await t\nreturn asyncio.run(main())",
    "return unknown_builder(v)",
    "return dict(unknown_builder(v))",
    "return unknown_builder(v)['response']",
    "return Unknown(v).to_dict()",
])
def test_a_reply_that_cannot_be_followed_is_review(tmp_path, code):
    assert _got(tmp_path, "import functools\n" + code) == [REVIEW_XSS]


@pytest.mark.parametrize("code,want", [
    ("if (r := {'headers': PAGE, 'body': v}):\n    return r", SURE_XSS),
    ("r = {'headers': PAGE}\nr.__setitem__('body', v)\nreturn r", SURE_XSS),
    ("r = {'statusCode': 302, 'headers': {}}\nr['headers'].__setitem__('Location', v)\nreturn r", SURE_GO),
    ("r = {'headers': {'Content-Type': 'application/json'}, 'body': v}\nh = r.get('headers')\n"
     "h['Content-Type'] = 'text/html'\nreturn r", SURE_XSS),
    ("r = {'headers': {'Content-Type': 'application/json'}, 'body': v}\nh = r.setdefault('headers', {})\n"
     "h['Content-Type'] = 'text/html'\nreturn r", SURE_XSS),
])
def test_stores_the_reader_used_to_miss(tmp_path, code, want):
    assert want in _got(tmp_path, code)


def test_a_store_into_an_unread_reply_keeps_it_unread(tmp_path):
    assert REVIEW_XSS in _got(tmp_path, "resp = unknown_builder(v)\nresp['headers']['X'] = '1'\nreturn resp")


@pytest.mark.parametrize("status,want", [
    ("301", [SURE_GO]), ("302", [SURE_GO]), ("308", [SURE_GO]), ("'302'", [SURE_GO]), ("HTTPStatus.FOUND", [SURE_GO]),
    ("302 if w else 200", [SURE_GO]),
    ("HTTPStatus.FOUND.value", [SURE_GO]), ("int(HTTPStatus.FOUND)", [SURE_GO]), ("int(HTTPStatus.FOUND.value)", [SURE_GO]),
    ("HTTPStatus.CREATED.value", []), ("int(HTTPStatus.CREATED)", []), ("HTTPStatus.FOUND.name", [REVIEW_GO]),
    ("200", []), ("201", []), ("HTTPStatus.CREATED", []), ("201 if w else 200", []),
    ("w", [REVIEW_GO]), ("int(w)", [REVIEW_GO]), ("201 if w else int(w)", [REVIEW_GO]),
])
def test_location_needs_a_redirect_status(tmp_path, status, want):
    code = f"from http import HTTPStatus\nreturn {{'statusCode': {status}, 'headers': {{'Location': v}}}}"
    assert _got(tmp_path, code) == want


@pytest.mark.parametrize("code", [
    "return {'headers': {'Location': v}}",
    "r = {'headers': {'Location': v}}\nif w:\n    r['statusCode'] = 201\nreturn r",
    "return {**json.loads(w), 'headers': {'Location': v}}",
])
def test_location_with_no_readable_status_is_review(tmp_path, code):
    assert REVIEW_GO in _got(tmp_path, code) and SURE_GO not in _got(tmp_path, code)


def _scan(tmp_path, files):
    results = pytaint.run_results(tmp_path, files, ["lambda"])
    return ([n for r in results for n in r.notes if "could not be followed" in n],
            [f for r in results for f in r.findings])


def test_unfollowed_replies_make_one_note(tmp_path):
    handlers = "".join(f"def h{i}(event, context):\n    return app.resolve(event, context)\n" for i in range(7))
    files = {"handler.py": "from aws_lambda_powertools.event_handler import APIGatewayRestResolver\n"
                           "app = APIGatewayRestResolver()\n" + handlers}
    notes, found = _scan(tmp_path, files)
    assert len(notes) == 1 and notes[0].startswith("7 Lambda replies")
    assert "handler.py:4" in notes[0] and "handler.py:12" in notes[0] and "handler.py:14" not in notes[0]
    assert not [f for f in found if f.check_id in ("PY-XSS-003", "REDIRECT-001")]


@pytest.mark.parametrize("source", [
    "from aws_lambda_powertools.event_handler import Response\ndef handler(event, context):\n    return Response(200)\n",
    "from x import render\ndef handler(event, context):\n    return render()\n",
    "from x import cors\n@cors\ndef handler(event, context):\n    return {'statusCode': 200}\n",
    "def wrap(f):\n    return f\n@wrap\ndef handler(event, context):\n    return {'statusCode': 200}\n",
])
def test_note_reasons(tmp_path, source):
    notes, _ = _scan(tmp_path, {"handler.py": source})
    assert len(notes) == 1 and notes[0].startswith("1 Lambda repl"), notes


@pytest.mark.parametrize("source", [
    "from aws_lambda_powertools import Logger, Tracer, Metrics\nfrom aws_lambda_powertools.utilities.validation import validator\n"
    "logger, tracer, metrics = Logger(), Tracer(), Metrics()\n@logger.inject_lambda_context\n@tracer.capture_lambda_handler\n"
    "@metrics.log_metrics\n@validator(inbound_schema={})\ndef handler(event, context):\n    return {'statusCode': 200}\n",
    "import json\nimport boto3\ntable = boto3.resource('dynamodb').Table('t')\n"
    "def handler(event, context):\n    return table.get_item(Key={'id': event['id']})\n",
    "import json\ndef handler(event, context):\n    return json.loads(event['body']).get('x')\n",
])
def test_no_note_when_every_reply_is_read(tmp_path, source):
    notes, found = _scan(tmp_path, {"handler.py": source})
    assert notes == [] and not [f for f in found if f.check_id in ("PY-XSS-003", "REDIRECT-001")]


@pytest.mark.parametrize("body", [
    "b = ''\n" + "b += v\n" * 1000 + "return {'headers': PAGE, 'body': b}",
    "b = ''\n" + "".join(f"b += event['k{i}']\n" for i in range(1000)) + "return {'headers': PAGE, 'body': b}",
    "if w:\n    return {'statusCode': 302, 'headers': {'Location': v}}\nb = ''\n" + "b += v\n" * 1000
    + "return {'headers': PAGE, 'body': b}",
], ids=["one-source", "many-sources", "beside-a-redirect"])
def test_a_long_build_chain_keeps_every_finding(tmp_path, body):
    got = _got(tmp_path, body)
    assert SURE_XSS in got and (SURE_GO in got) == ("Location" in body), got


def test_many_sequential_ifs_stay_fast(tmp_path):
    body = "r = {'headers': {}, 'body': v}\n" + "".join(
        f"if event.get('{i}'):\n    r['headers']['X-{i}'] = 'a'\n" for i in range(800)) + "return r"
    started = time.monotonic()
    assert REVIEW_XSS in _got(tmp_path, body)
    assert time.monotonic() - started < 10


def test_a_large_module_dict_is_read_once(tmp_path):
    files = {"handler.py": "D = {" + ",".join(f"'k{i}': 'v'" for i in range(800)) + "}\n"
             "def handler(event, context):\n    v = event['q']\n" + "    x = dict(D)\n" * 800
             + "    return {'body': v, **x}\n"}
    started = time.monotonic()
    assert [f.check_id for f in pytaint.run(tmp_path, files, "lambda") if f.check_id == "PY-XSS-003"]
    assert time.monotonic() - started < 10


_FILL = "".join(f"if event.get('a{i}'):\n    pad{i} = {{'n': '1'}}\n    r['pad'] = pad{i}\n" for i in range(30))


@pytest.mark.parametrize("code,want", [
    # past the path cap the states are joined: "sure" may go, the finding may not
    ("if w:\n    r = {'headers': PAGE}\nelse:\n    r = {'headers': {}}\nr['body'] = v\nreturn r", "PY-XSS-003"),
    ("r = {'headers': {}}\nif w:\n    t = {'headers': {}}\nelse:\n    t = r\nt['headers']['Location'] = v\n"
     "return t", "REDIRECT-001"),
    ("r = {}\nout = []\nif w:\n    out.append(v)\nr = {'headers': PAGE, 'body': ''.join(out)}\nreturn r",
     "PY-XSS-003"),
])
def test_joined_paths_keep_later_stores(tmp_path, code, want):
    fill = "r = {}\n" + _FILL
    assert want in [g[0] for g in _got(tmp_path, fill + code)]


_HELD = ("class Held:\n    def set(self, x):\n        self.b = x\n"
         "    def reply(self):\n        return {'headers': PAGE, 'body': self.b}\n"
         "    def chain(self):\n        return self.reply()\n"
         "    @property\n    def shown(self):\n        return {'headers': PAGE, 'body': self.b}\n")


@pytest.mark.parametrize("last,want", [("h.chain()", SURE_XSS), ("h.shown", REVIEW_XSS)])
def test_state_reaches_a_method_of_a_method_and_a_property_is_not_silent(tmp_path, last, want):
    files = {"handler.py": "PAGE = {'Content-Type': 'text/html'}\n" + _HELD + "def handler(event, context):\n"
             f"    h = Held()\n    h.set(event['q'])\n    return {last}\n"}
    got = [(f.check_id, f.severity, f.confidence or "sure") for f in pytaint.run(tmp_path, files, "lambda")
           if f.check_id == "PY-XSS-003"]
    assert got == [want]
