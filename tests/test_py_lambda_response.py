"""Event data in a Lambda proxy response: HTML body (PY-XSS-003) and Location header (REDIRECT-001)."""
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
    "return {'statusCode': 200, 'body': json.dumps({'v': v})}",
    "return {'statusCode': 200, 'headers': {'Content-Type': w}, 'body': v}",
    "return {'statusCode': 200, 'headers': event['headers'] if False else None, 'body': v}",
    f"resp = {{'headers': {H}, 'body': v}}\nif w:\n    resp['headers']['Content-Type'] = 'application/json'\n"
    "else:\n    resp['headers'] = other()\nreturn resp",
    f"return {{'headers': {{'Content-Type': 'application/json', **other()}}, 'body': v}}",
    "resp = other()\nresp['body'] = v\nreturn resp",
    "return respond(v, w)",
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
])
def test_body_clean(tmp_path, code):
    assert _got(tmp_path, code) == []


@pytest.mark.parametrize("code", [
    "return {'statusCode': 302, 'headers': {'Location': v}}",
    "return {'statusCode': 301, 'headers': {'location': 'https://' + v}}",
    "return {'statusCode': 302, 'multiValueHeaders': {'Location': [v]}}",
    "r = {'statusCode': 302, 'headers': {}}\nr['headers']['Location'] = v\nreturn r",
    "k = 'Location'\nreturn {'statusCode': 302, 'headers': {k: v}}",
    "r = {}\nr.setdefault('headers', {})['Location'] = v\nreturn r",
    "h = {}\ndef fill():\n    h['Location'] = v\nfill()\nreturn {'headers': h}",
    "PAGE['Location'] = v\nreturn {'headers': PAGE}",
    "if url_has_allowed_host_and_scheme(w, None):\n    return {'headers': {'Location': v}}\nreturn {}",
    "if url_has_allowed_host_and_scheme(v, None):\n    pass\nreturn {'headers': {'Location': v}}",
    "url = s3.generate_presigned_url('get_object')\nif w:\n    url = v\nreturn {'headers': {'Location': url}}",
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
    ("r = {'headers': {}}\nr['headers'].__setitem__('Location', v)\nreturn r", SURE_GO),
    ("r = {'headers': {'Content-Type': 'application/json'}, 'body': v}\nh = r.get('headers')\n"
     "h['Content-Type'] = 'text/html'\nreturn r", SURE_XSS),
    ("r = {'headers': {'Content-Type': 'application/json'}, 'body': v}\nh = r.setdefault('headers', {})\n"
     "h['Content-Type'] = 'text/html'\nreturn r", SURE_XSS),
])
def test_stores_the_reader_used_to_miss(tmp_path, code, want):
    assert want in _got(tmp_path, code)


def test_a_store_into_an_unread_reply_keeps_it_unread(tmp_path):
    assert REVIEW_XSS in _got(tmp_path, "resp = unknown_builder(v)\nresp['headers']['X'] = '1'\nreturn resp")
