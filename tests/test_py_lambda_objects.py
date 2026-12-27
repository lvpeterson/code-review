"""Lambda replies built from object state: class-based handlers and builders (lambda_objects)."""
import time

import pytest

import pytaint

SURE_XSS = ("PY-XSS-003", "high", "sure")
REVIEW_XSS = ("PY-XSS-003", "low", "REVIEW")
SURE_GO = ("REDIRECT-001", "medium", "sure")
REVIEW_GO = ("REDIRECT-001", "low", "REVIEW")

_HEAD = ("import html, json\nfrom http import HTTPStatus\nfrom dataclasses import dataclass, field\n"
         "PAGE = {'Content-Type': 'text/html'}\n")
# {PUT} is the reply's use of the value: an HTML body or a Location header
_HTML = "{'statusCode': 200, 'headers': PAGE, 'body': %s}"
_GO = "{'statusCode': 302, 'headers': {'Location': %s}}"
_KINDS = [(_HTML, SURE_XSS), (_GO, SURE_GO)]
_IDS = ["html", "location"]


def _scan(tmp_path, files):
    results = pytaint.run_results(tmp_path, files, ["lambda"])
    got = sorted((f.check_id, f.severity, f.confidence or "sure") for r in results for f in r.findings
                 if f.check_id in ("PY-XSS-003", "REDIRECT-001"))
    return got, [n for r in results for n in r.notes if "could not be followed" in n]


def _run(tmp_path, classes: str, body: str, **more):
    src = (_HEAD + classes + "def handler(event, context):\n    v = event['queryStringParameters']['v']\n"
           + "".join(f"    {line}\n" for line in body.split("\n")))
    return _scan(tmp_path, {"handler.py": src, **{k.replace("__", "/") + ".py": t for k, t in more.items()}})


def _cls(reply: str, *methods: str, name: str = "A", base: str = "", head: str = "") -> str:
    text = f"class {name}{'(' + base + ')' if base else ''}:\n"
    for block in (head,) + methods:
        text += "".join(f"    {line.replace('REPLY', reply)}\n" for line in block.split("\n") if line)
    return text


_HANDLE = "def handle(self, event):\n    self.v = event['q']\n    return self._page()"
_PAGE = "def _page(self):\n    return " + "REPLY"

# -- S1: class-based handlers ----------------------------------------------

_S1 = {
    "call": ([_HANDLE, _PAGE], "return A().handle(event)"),
    "name": ([_HANDLE, _PAGE], "a = A()\nreturn a.handle(event)"),
    "init-event": (["def __init__(self, event):\n    self.event = event",
                    "def run(self):\n    self.v = self.event['q']\n    return self._page()", _PAGE],
                   "return A(event).run()"),
    "init-value": (["def __init__(self, event):\n    self.v = event['q']",
                    "def run(self):\n    return self._page()", _PAGE], "return A(event).run()"),
    "event-in-handle": (["def handle(self, event):\n    self.event = event\n    return self._page()",
                         "def _page(self):\n    self.v = self.event['q']\n    return REPLY"],
                        "return A().handle(event)"),
    "setter": (["def load(self, event):\n    self.v = event['q']", "def render(self):\n    return REPLY"],
               "a = A()\na.load(event)\nreturn a.render()"),
    "setter-value": (["def set(self, x):\n    self.v = x", "def render(self):\n    return REPLY"],
                     "a = A()\na.set(v)\nreturn a.render()"),
    "tuple": (["def handle(self, event):\n    self.v, self.w = event['q'], 1\n    return self._page()", _PAGE],
              "return A().handle(event)"),
    "attribute-store": (["def render(self):\n    return REPLY"], "a = A()\na.v = v\nreturn a.render()"),
    "augmented": (["def __init__(self):\n    self.v = 'x'", "def add(self, x):\n    self.v += x",
                   "def render(self):\n    return REPLY"], "a = A()\na.add(v)\nreturn a.render()"),
    "list": (["def __init__(self):\n    self.parts = []", "def add(self, x):\n    self.parts.append(x)",
              "def render(self):\n    self.v = ''.join(self.parts)\n    return REPLY"],
             "a = A()\na.add(v)\nreturn a.render()"),
    "read-attribute": (["def __init__(self, x):\n    self.v = x"], "a = A(v)\nx = a.v\nreturn REPLY_X"),
    "property": (["def __init__(self, x):\n    self.v = x", "@property\ndef reply(self):\n    return REPLY"],
                 "return A(v).reply"),
    "property-setter": (["@property\ndef v(self):\n    return self._v", "@v.setter\ndef v(self, x):\n    self._v = x",
                         "def render(self):\n    return REPLY"], "a = A()\na.v = v\nreturn a.render()"),
    "classmethod-factory": (["def __init__(self, x):\n    self.v = x",
                             "@classmethod\ndef of(cls, event):\n    return cls(event['q'])",
                             "def render(self):\n    return REPLY"], "return A.of(event).render()"),
    "call-dunder": (["def __call__(self, event):\n    self.v = event['q']\n    return self._page()", _PAGE],
                    "a = A()\nreturn a(event)"),
    "bound-method": ([_HANDLE, _PAGE], "run = A().handle\nreturn run(event)"),
    "set-in-condition": (["def load(self, event):\n    self.v = event['q']\n    return True",
                          "def render(self):\n    return REPLY"],
                         "a = A()\nif not a.load(event):\n    return None\nreturn a.render()"),
    "branch": (["def __init__(self, x):\n    self.v = 'none'\n    if x:\n        self.v = x",
                "def render(self):\n    return REPLY"], "return A(v).render()"),
    "async": (["async def handle(self, event):\n    self.v = event['q']\n    return await self._page()",
               "async def _page(self):\n    return REPLY"],
              "import asyncio\nreturn asyncio.run(A().handle(event))"),
    "with": (["def __init__(self, x):\n    self.v = x", "def __enter__(self):\n    return self",
              "def __exit__(self, *a):\n    pass", "def render(self):\n    return REPLY"],
             "with A(v) as a:\n    return a.render()"),
    "composed": (["def __init__(self, x):\n    self.inner = B(x)", "def render(self):\n    return self.inner.render()"],
                 "return A(v).render()"),
}


@pytest.mark.parametrize("kind", _KINDS, ids=_IDS)
@pytest.mark.parametrize("shape", _S1)
def test_state_stored_in_one_method_and_used_in_another(tmp_path, shape, kind):
    reply, want = kind[0] % "self.v", kind[1]
    methods, body = _S1[shape]
    classes = _cls(reply, *methods)
    if shape == "composed":
        classes = _cls(reply, "def __init__(self, x):\n    self.v = x", "def render(self):\n    return REPLY",
                       name="B") + classes
    got, _ = _run(tmp_path, classes, body.replace("REPLY_X", kind[0] % "x"))
    assert got == [want]


@pytest.mark.parametrize("kind", _KINDS, ids=_IDS)
def test_module_level_instance(tmp_path, kind):
    got, _ = _run(tmp_path, _cls(kind[0] % "self.v", _HANDLE, _PAGE) + "app = A()\n", "return app.handle(event)")
    assert got == [kind[1]]


@pytest.mark.parametrize("kind", _KINDS, ids=_IDS)
def test_base_class_in_another_module_and_an_override(tmp_path, kind):
    base = ("PAGE = {'Content-Type': 'text/html'}\n"
            + _cls(kind[0] % "self.v", "def __init__(self, event):\n    self.event = event",
                   "def run(self):\n    self.v = self.pick()\n    return self._page()",
                   "def pick(self):\n    return 'none'", _PAGE, name="Base"))
    got, _ = _run(tmp_path, "from web.base import Base\n"
                  + _cls("", "def pick(self):\n    return self.event['q']", base="Base"),
                  "return A(event).run()", web__base=base, web____init__="")
    assert got == [kind[1]]


@pytest.mark.parametrize("kind", _KINDS, ids=_IDS)
def test_super_init_carries_the_event(tmp_path, kind):
    classes = (_cls("", "def __init__(self, event):\n    self.event = event", name="Base")
               + _cls(kind[0] % "self.event['q']",
                      "def __init__(self, event):\n    super().__init__(event)",
                      "def run(self):\n    return REPLY", base="Base"))
    assert _run(tmp_path, classes, "return A(event).run()")[0] == [kind[1]]


# -- per field, per object --------------------------------------------------

_SAFE = {
    "escaped-on-write": (["def __init__(self, x):\n    self.v = html.escape(x)", "def render(self):\n    return REPLY"],
                         "return A(v).render()"),
    "escaped-in-another-method": (["def load(self, x):\n    self.v = html.escape(x)", "def render(self):\n    return REPLY"],
                                  "a = A()\na.load(v)\nreturn a.render()"),
    "constant": (["def __init__(self, x):\n    self.raw = x\n    self.v = 'ok'", "def render(self):\n    return REPLY"],
                 "return A(v).render()"),
    "other-field": (["def __init__(self, event):\n    self.event = event\n    self.v = 'ok'",
                     "def render(self):\n    return REPLY"], "return A(event).render()"),
    "overwritten": (["def load(self, x):\n    self.v = x", "def clean(self):\n    self.v = 'ok'",
                     "def render(self):\n    return REPLY"], "a = A()\na.load(v)\na.clean()\nreturn a.render()"),
    "set-after-reply": (["def __init__(self):\n    self.v = 'ok'", "def load(self, x):\n    self.v = x",
                         "def render(self):\n    return REPLY"],
                        "a = A()\nr = a.render()\na.load(v)\nreturn r"),
    "two-instances": (["def __init__(self, x):\n    self.v = x", "def render(self):\n    return REPLY"],
                      "a = A(v)\nb = A('ok')\nreturn b.render()"),
    "never-written": (["def load(self, x):\n    self.other = x", "def render(self):\n    return REPLY",
                       "v = 'ok'"], "a = A()\na.load(v)\nreturn a.render()"),
    "class-constant": (["def handle(self, event):\n    self.q = event['q']\n    return REPLY", "v = 'ok'"],
                       "return A().handle(event)"),
}


@pytest.mark.parametrize("kind", _KINDS, ids=_IDS)
@pytest.mark.parametrize("shape", _SAFE)
def test_a_safe_field_stays_clean(tmp_path, shape, kind):
    methods, body = _SAFE[shape]
    if shape.startswith("escaped") and kind[1] == SURE_GO:
        pytest.skip("html.escape does not make a URL safe")
    assert _run(tmp_path, _cls(kind[0] % "self.v", *methods), body) == ([], [])


def test_an_escape_on_one_write_only(tmp_path):
    classes = _cls(_HTML % "self.v", "def plain(self, x):\n    self.v = x",
                   "def clean(self, x):\n    self.v = html.escape(x)", "def render(self):\n    return REPLY")
    body = "a = A()\nif event.get('h'):\n    a.clean(v)\nelse:\n    a.plain(v)\nreturn a.render()"
    assert _run(tmp_path, classes, body)[0] == [SURE_XSS]


def test_escaped_in_one_method_used_raw_from_another_field(tmp_path):
    classes = _cls(_HTML % "self.title + self.raw", "def load(self, x):\n    self.title = html.escape(x)\n    self.raw = x",
                   "def render(self):\n    return REPLY")
    assert _run(tmp_path, classes, "a = A()\na.load(v)\nreturn a.render()")[0] == [SURE_XSS]


# -- S2: builders ------------------------------------------------------------

_SET = {"html": "self.response['body'] = x", "location": "self.response['headers']['Location'] = x"}
_DICT = {"html": "{'statusCode': 200, 'headers': {'Content-Type': 'text/html'}}",
         "location": "{'statusCode': 302, 'headers': {}}"}
_WRITES = {
    "html": ["self.response['body'] = x", "self.response.update({'body': x})", "self.response.update(body=x)",
             "self.response.setdefault('body', x)", "self.response['body'] = ''\nself.response['body'] += x", "r = self.response\nr['body'] = x"],
    "location": ["self.response['headers']['Location'] = x", "self.response['headers'].update({'Location': x})",
                 "self.response['headers'].setdefault('Location', x)", "self.response['headers'] = {'Location': x}",
                 "self.response.setdefault('headers', {})['Location'] = x",
                 "h = self.response['headers']\nh['Location'] = x"],
}
_WANT = {"html": "PY-XSS-003", "location": "REDIRECT-001"}
_ORIGIN = {
    "init": "def __init__(self):\n    self.response = DICT",
    "class-attribute": "response = DICT",
    "other-method": "def start(self):\n    self.response = DICT",
}


def _builder(kind: str, origin: str, write: str) -> str:
    lines = "\n".join(f"    {line}" for line in write.split("\n"))
    return _cls("", _ORIGIN[origin].replace("DICT", _DICT[kind]), "def add(self, x):\n" + lines + "\n    return self",
                "def build(self):\n    return self.response", name="B")


def _use(origin: str, body: str) -> str:
    return ("b = B()\nb.start()\n" if origin == "other-method" else "b = B()\n") + body


@pytest.mark.parametrize("kind", ["html", "location"])
@pytest.mark.parametrize("index", range(6))
@pytest.mark.parametrize("origin", _ORIGIN)
def test_a_reply_held_on_the_object(tmp_path, origin, index, kind):
    got, _ = _run(tmp_path, _builder(kind, origin, _WRITES[kind][index]), _use(origin, "b.add(v)\nreturn b.build()"))
    assert [g[0] for g in got] == [_WANT[kind]], got


@pytest.mark.parametrize("kind", ["html", "location"])
@pytest.mark.parametrize("use", ["b.add(v)\nreturn b.response", "return B().add(v).build()",
                                 "return B().add(v).add('x').response", "c = b.add(v)\nreturn c.build()",
                                 "B.add(b, v)\nreturn b.build()", "b.add(v)\nreturn dict(b.response)",
                                 "b.add(v)\nreturn {**b.response}"])
def test_builder_read_and_chain_forms(tmp_path, use, kind):
    got, _ = _run(tmp_path, _builder(kind, "init", _SET[kind]), _use("init", use))
    if use == "return B().add(v).add('x').response":
        assert got == []  # the second write replaces the first
        return
    assert [g[0] for g in got] == [_WANT[kind]], got


@pytest.mark.parametrize("kind", ["html", "location"])
def test_module_level_builder(tmp_path, kind):
    classes = _builder(kind, "init", _SET[kind]) + "out = B()\n"
    assert [g[0] for g in _run(tmp_path, classes, "out.add(v)\nreturn out.build()")[0]] == [_WANT[kind]]
    assert [g[0] for g in _run(tmp_path, classes, "if event.get('x'):\n    out.add(v)\nreturn out.build()")[0]] \
        == [_WANT[kind]]


@pytest.mark.parametrize("kind", ["html", "location"])
def test_class_dict_is_shared_by_instances(tmp_path, kind):
    classes = _builder(kind, "class-attribute", _SET[kind])
    got, _ = _run(tmp_path, classes, "a = B()\nb = B()\na.add(v)\nreturn b.build()")
    assert [g[0] for g in got] == [_WANT[kind]]


@pytest.mark.parametrize("kind", ["html", "location"])
def test_dataclass_builder(tmp_path, kind):
    classes = ("@dataclass\n" + _cls("", "def add(self, x):\n    " + _SET[kind], name="B",
                                     head=f"response: dict = field(default_factory=lambda: {_DICT[kind]})"))
    got, _ = _run(tmp_path, classes, "b = B()\nb.add(v)\nreturn b.response")
    assert [g[0] for g in got] == [_WANT[kind]]


@pytest.mark.parametrize("classes,body", [
    # escaped on the way in
    (_builder("html", "init", "self.response['body'] = html.escape(x)"), "return B().add(v).build()"),
    # a JSON type and json.dumps
    (_cls("", "def __init__(self):\n    self.response = {'headers': {'Content-Type': 'application/json'}}",
          "def add(self, x):\n    self.response['body'] = json.dumps(x)\n    return self.response", name="B"),
     "return B().add(v)"),
    # constants only, the event kept in another field
    (_cls("", "def __init__(self, event):\n    self.event = event\n    self.response = {'headers': PAGE}",
          "def ok(self):\n    self.response['body'] = '<p>ok</p>'\n    return self.response", name="B"),
     "return B(event).ok()"),
    # two builders, the event goes into the one not returned
    (_builder("html", "init", _SET["html"]), "a = B()\nb = B()\na.add(v)\nb.add('x')\nreturn b.build()"),
    # a dataclass with safe values
    ("@dataclass\n" + _cls("", "def out(self):\n    return {'headers': PAGE, 'body': self.body}", name="R",
                           head="body: str = 'ok'\nseen: str = ''"), "return R(seen=v).out()"),
    # a status code and a JSON body
    (_cls("", "def __init__(self):\n    self.status = 200\n    self.headers = {'Content-Type': 'application/json'}",
          "def done(self, data):\n    return {'statusCode': self.status, 'headers': self.headers,"
          " 'body': json.dumps(data)}", name="R"), "return R().done(v)"),
    # a fixed redirect
    (_cls("", "def __init__(self, event):\n    self.event = event",
          "def go(self):\n    return {'statusCode': 302, 'headers': {'Location': '/home'}}", name="R"),
     "return R(event).go()"),
    # a created resource, not a redirect
    (_cls("", "def __init__(self, x):\n    self.x = x",
          "def done(self):\n    return {'statusCode': HTTPStatus.CREATED.value, 'headers': {'Location': '/i/' + self.x}}",
          name="R"), "return R(v).done()"),
    # a number
    (_cls("", "def __init__(self, x):\n    self.n = int(x)",
          "def out(self):\n    return {'headers': PAGE, 'body': '<b>%d</b>' % self.n}", name="R"),
     "return R(v).out()"),
    # an error reply with no event data
    (_cls("", "def __init__(self):\n    self.errors = []", "def fail(self):\n    self.errors.append('bad')",
          "def out(self):\n    return {'headers': PAGE, 'body': ', '.join(self.errors)}", name="R"),
     "r = R()\nif not v:\n    r.fail()\nreturn r.out()"),
    # an abstract base with no state
    (_cls("", "def out(self):\n    return {'headers': PAGE, 'body': 'ok'}", name="R", base="ABC"),
     "return R().out()"),
    # an unknown base that never sees event data
    (_cls("", "def out(self):\n    return {'headers': PAGE, 'body': 'ok'}", name="R", base="Lib"),
     "return R().out()"),
    # the service object is handed the event but its reply holds none of it
    (_cls("", "def __init__(self, event):\n    self.event = event",
          "def out(self):\n    return {'statusCode': 204}", name="R"), "return R(event).out()"),
    # a list builder
    (_cls("", "def __init__(self):\n    self.rows = []", "def add(self, x):\n    self.rows.append(x)\n    return self",
          "def out(self):\n    return {'headers': {'Content-Type': 'application/json'}, 'body': json.dumps(self.rows)}",
          name="R"), "return R().add(v).add(v).out()"),
    # a logger-like collaborator
    (_cls("", "def note(self, x):\n    print(x)", name="Log")
     + _cls("", "def __init__(self):\n    self.log = Log()",
            "def out(self, x):\n    self.log.note(x)\n    return {'headers': PAGE, 'body': 'ok'}", name="R"),
     "return R().out(v)"),
    # an escaping property
    (_cls("", "def __init__(self, x):\n    self.raw = x", "@property\ndef safe(self):\n    return html.escape(self.raw)",
          "def out(self):\n    return {'headers': PAGE, 'body': self.safe}", name="R"), "return R(v).out()"),
], ids=["escaped", "json", "other-field", "two-builders", "dataclass", "status", "fixed-redirect", "created",
        "number", "errors", "abc", "unknown-base", "no-content", "list-json", "collaborator", "escaping-property"])
def test_ordinary_safe_classes_stay_quiet(tmp_path, classes, body):
    assert _run(tmp_path, "from abc import ABC\nfrom somewhere import Lib\n" + classes, body) == ([], [])


# -- what cannot be proven is REVIEW -----------------------------------------

_OUT = "def out(self):\n    return {'headers': PAGE, 'body': self.v}"


# the solver already taints these receivers and they were reported sure before objects were followed:
# that strength is kept
@pytest.mark.parametrize("classes,body", [
    (_cls("", "def add(self, x):\n    setattr(self, 'v', x)", _OUT, head="v = ''"), "a = A()\na.add(v)\nreturn a.out()"),
    (_cls("", "def add(self, x):\n    self.__dict__['v'] = x", _OUT, head="v = ''"),
     "a = A()\na.add(v)\nreturn a.out()"),
    (_cls("", "def add(self, **kw):\n    self.__dict__.update(kw)", _OUT), "a = A()\na.add(v=v)\nreturn a.out()"),
    (_cls("", "def __init__(self, data):\n    for k, x in data.items():\n        setattr(self, k, x)", _OUT),
     "return A(event).out()"),
    (_cls("", _OUT, base="Lib"), "a = A(v)\nreturn a.out()"),
    (_cls("", "def add(self, x):\n    [self.put(i) for i in x]", "def put(self, i):\n    self.v = i", _OUT,
          head="v = ''"), "a = A()\na.add(v)\nreturn a.out()"),
    (_cls("", "def add(self, x, n):\n    self.v = x\n    if n:\n        self.add(x, n - 1)", _OUT),
     "a = A()\na.add(v, 3)\nreturn a.out()"),
], ids=['setattr', 'dict-item', 'dict-update', 'setattr-loop', 'unknown-base', 'comprehension', 'recursion'])
def test_a_tainted_unproven_object_stays_reported(tmp_path, classes, body):
    got, _ = _run(tmp_path, "from somewhere import Lib, fill\n" + classes, body)
    assert got == [SURE_XSS], got


@pytest.mark.parametrize("classes,body", [
    (_cls("", _OUT, base="Lib"), "a = A()\na.configure(v)\nreturn a.out()"),
    (_cls("", _OUT, head="v = ''"), "a = A()\nsetattr(a, 'v', v)\nreturn a.out()"),
    (_cls("", _OUT, head="v = ''"), "a = A()\nfill(a, v)\nreturn a.out()"),
    (_cls("", "def add(self, x):\n    self.v = x", "def out(self):\n    return self.__dict__"),
     "a = A()\na.add(v)\nreturn a.out()"),
    (_cls("", "def add(self, x):\n    self.v = x"), "a = A()\na.add(v)\nreturn vars(a)"),
    (_cls("", "def add(self, x):\n    self.v = x"), "a = A()\na.add(v)\nreturn a"),
], ids=['library-method', 'setattr-outside', 'handed-away', 'dunder-dict', 'vars', 'the-object'])
def test_unproven_state_is_review_and_noted(tmp_path, classes, body):
    got, notes = _run(tmp_path, "from somewhere import Lib, fill\n" + classes, body)
    assert got == [REVIEW_XSS] and len(notes) == 1, (got, notes)


@pytest.fixture
def reader_time(monkeypatch):
    """Seconds spent in the reply reader alone (the rest of a scan is measured elsewhere)."""
    from checks.py import lambda_response
    spent: list = []
    read = lambda_response.response_findings

    def timed(*args):
        started = time.monotonic()
        try:
            return read(*args)
        finally:
            spent.append(time.monotonic() - started)

    monkeypatch.setattr(lambda_response, "response_findings", timed)
    return lambda: sum(spent)


def test_past_the_call_cap_the_finding_stays(tmp_path, reader_time):
    methods = [f"def m{i}(self, x):\n    self.f{i} = x\n    return self" for i in range(500)]
    classes = _cls("", *methods, "def out(self):\n    return {'headers': PAGE, 'body': self.f499}")
    body = "a = A()\n" + "".join(f"a.m{i}(v)\n" for i in range(500)) + "return a.out()"
    assert [g[0] for g in _run(tmp_path, classes, body)[0]] == ["PY-XSS-003"]
    assert 0 < reader_time() < 5


def test_many_fields_stay_fast(tmp_path, reader_time):
    init = "def __init__(self, x):\n" + "".join(f"    self.f{i} = x\n" for i in range(500))
    out = "def out(self):\n    return {'headers': PAGE, 'body': f'" + "".join(f"{{self.f{i}}}" for i in range(500)) + "'}"
    assert _run(tmp_path, _cls("", init, out), "return A(v).out()")[0] == [SURE_XSS]
    assert 0 < reader_time() < 5


def test_a_long_chain_stays_fast_and_flagged(tmp_path, reader_time):
    classes = _cls("", "def __init__(self):\n    self.parts = []",
                   "def add(self, x):\n    self.parts.append(x)\n    return self",
                   "def out(self):\n    return {'headers': PAGE, 'body': ''.join(self.parts)}")
    got, _ = _run(tmp_path, classes, "return A()" + ".add(v)" * 500 + ".out()")
    assert [g[0] for g in got] == ["PY-XSS-003"], got
    assert 0 < reader_time() < 5


_LOAD = ("def __init__(self):\n    self.v = 'k'", "def load(self, x):\n    self.v = x", "def out(self):\n    return REPLY")


@pytest.mark.parametrize("kind", _KINDS, ids=_IDS)
@pytest.mark.parametrize("body", [
    "a = A()\n[a.load(i) for i in [v]]\nreturn a.out()",
    "a = A()\nlist(map(a.load, [v]))\nreturn a.out()",
], ids=["comprehension", "bound-method-handed-away"])
def test_a_write_the_reader_does_not_run_is_not_silent(tmp_path, body, kind):
    got, _ = _run(tmp_path, _cls(kind[0] % "self.v", *_LOAD), body)
    assert [g[0] for g in got] == [kind[1][0]], got


@pytest.mark.parametrize("reply", ["getattr(self, 'v')", "'{0.v}'.format(self)"])
def test_the_whole_self_used_as_a_value(tmp_path, reply):
    classes = _cls(_HTML % reply, "def __init__(self, x):\n    self.v = x", "def out(self):\n    return REPLY")
    assert _run(tmp_path, classes, "return A(v).out()")[0] == [SURE_XSS]


@pytest.mark.parametrize("kind", _KINDS, ids=_IDS)
def test_module_level_instance_from_a_factory(tmp_path, kind):
    classes = _cls(kind[0] % "self.v", *_LOAD) + "def make():\n    return A()\napp = make()\n"
    assert _run(tmp_path, classes, "app.load(v)\nreturn app.out()")[0] == [kind[1]]


def test_a_field_is_reported_where_it_is_used(tmp_path):
    src = (_HEAD + _cls(_HTML % "self.v", "def __init__(self, x):\n    self.v = x", "def out(self):\n    return REPLY")
           + "def handler(event, context):\n    return A(event['q']).out()\n")
    line = src.split("\n").index(next(l for l in src.split("\n") if "'body': self.v" in l)) + 1
    found = pytaint.run(tmp_path, {"handler.py": src}, "lambda")
    assert [f.line for f in found if f.check_id == "PY-XSS-003"] == [line]


@pytest.mark.parametrize("head,want", [("resp = {'headers': PAGE}", [SURE_XSS]),
                                       ("resp = {'headers': JSON}", [])])
def test_a_class_attribute_names_a_module_constant(tmp_path, head, want):
    classes = "JSON = {'Content-Type': 'application/json'}\n" + _cls(
        "", "def set(self, x):\n    self.resp['body'] = x", "def out(self):\n    return self.resp", head=head)
    assert _run(tmp_path, classes, "A().set(v)\nreturn A().out()")[0] == want


@pytest.mark.parametrize("run,want", [
    ("def run(self):\n    body = self.render()\n    return " + _HTML % "body", [SURE_XSS]),
    ("def run(self):\n    return " + _HTML % "self.render()", [SURE_XSS]),
    ("def run(self):\n    return " + _HTML % "f'<p>{self.render()}</p>'", [REVIEW_XSS]),
    ("def run(self):\n    body = '<p>' + self.render()\n    return " + _HTML % "body", [REVIEW_XSS]),
], ids=["local", "direct", "fstring", "concatenated"])
def test_a_base_method_reads_what_an_override_returns(tmp_path, run, want):
    classes = (_cls("", run, "def render(self):\n    raise NotImplementedError", name="B")
               + _cls("", "def __init__(self, x):\n    self.v = x", "def render(self):\n    return self.v", base="B"))
    assert _run(tmp_path, classes, "return A(v).run()")[0] == want


# -- every path of a constructor, chain step, argument and factory -----------

_DEFAULT = ("def __init__(self, x):\n    self.v = x.get('v')\n    if not self.v:\n        self.v = 'anon'",
            "def out(self):\n    return REPLY")


@pytest.mark.parametrize("kind", _KINDS, ids=_IDS)
@pytest.mark.parametrize("methods,extra,body", [
    (_DEFAULT, "", "return A(event).out()"),
    (_DEFAULT, "", "return A(event).me().out()"),
    (_DEFAULT, "def make(x):\n    return A(x)\n", "return make(event).out()"),
    (_DEFAULT, "def make(x):\n    if not x.get('v'):\n        return A({'v': 'a'})\n    return A(x)\n",
     "return make(event).out()"),
    (("def __init__(self):\n    self.v = 'k'", "def set(self, x):\n    if x:\n        self.v = 'a'\n    else:\n"
      "        self.v = x\n    return self", "def out(self):\n    return REPLY"), "", "return A().set(v).out()"),
    (("def title(self, x):\n    if not x:\n        return 'anon'\n    return x", "def put(self, t):\n    self.v = t\n"
      "    return self.out()", "def run(self, x):\n    return self.put(self.title(x))", "def out(self):\n    return REPLY"),
     "", "return A().run(v)"),
], ids=["init", "chain", "factory", "factory-returns", "chain-step", "argument"])
def test_every_path_is_kept(tmp_path, kind, methods, extra, body):
    classes = _cls(kind[0] % "self.v", "def me(self):\n    return self", *methods) + extra
    assert _run(tmp_path, classes, body)[0] == [kind[1]]


@pytest.mark.parametrize("count", [4, 12])
@pytest.mark.parametrize("form", [
    "self.fN = ''\nif 'kN' in p:\n    self.fN = p['kN']", "if 'kN' in p:\n    self.fN = p['kN']",
    "self.fN = p.get('kN') or ''", "self.fN = p['kN'] if 'kN' in p else ''",
], ids=["default", "if", "or", "ifexp"])
def test_optional_parameters_stay_sure(tmp_path, count, form):
    lines = "\n".join(form.replace("N", str(i)) for i in range(count))
    init = "def __init__(self, e):\n    p = e.get('queryStringParameters') or {}\n" + "".join(
        f"    {line}\n" for line in lines.split("\n"))
    classes = _cls(_HTML % "self.f0", init, "def out(self):\n    return REPLY")
    assert _run(tmp_path, classes, "a = A(event)\nreturn a.out()")[0] == [SURE_XSS]


# -- the net: what the reader does not run is not clean ----------------------

_ROUTER = ("def __init__(self, event):\n    self.event = event\n    self.routes = {'a': self.a}",
           "def a(self):\n    return REPLY")


@pytest.mark.parametrize("run", [
    "def run(self):\n    return self.routes[self.event['p']]()",
    "def run(self):\n    routes = {'a': self.a}\n    return routes[self.event['p']]()",
    "def run(self):\n    fn = self.a if self.event['p'] else self.a\n    return fn()",
    "def run(self):\n    self.pick = self.a\n    return self.pick()",
    "def run(self):\n    for name, fn in (('a', self.a),):\n        return fn()",
    "def run(self):\n    fn = getattr(self, self.event['p'])\n    return fn()",
], ids=["self-dict", "local-dict", "conditional", "field", "loop", "getattr"])
def test_a_method_picked_at_run_time_is_review(tmp_path, run):
    classes = _cls(_HTML % "self.event['q']", *_ROUTER, run)
    got, _ = _run(tmp_path, classes, "return A(event).run()")
    assert got and got[0][0] == "PY-XSS-003", got


_WRITER = ("def __init__(self):\n    self.v = 'k'", "def load(self, x):\n    self.v = x\n    return 1",
           "def out(self):\n    return REPLY")


@pytest.mark.parametrize("kind", _KINDS, ids=_IDS)
@pytest.mark.parametrize("body", [
    "a = A()\nassert a.load(v)\nreturn a.out()",
    "a = A()\nn = 0\nn += a.load(v)\nreturn a.out()",
    "a = A()\nreturn a.load(v) and a.out()",
    "a = A()\nreturn a.out() if a.load(v) else {}",
    "a = A()\nfn = a.load\nfn(v)\nreturn a.out()",
    "a = A()\na.load('k')\nfns = {'x': a.load}\nfns[v](v)\nreturn a.out()",
    "a = A()\nfor x in [a]:\n    x.load(v)\nreturn a.out()",
    "a = A()\na.load('k')\nfor x in [a]:\n    x.load(v)\nreturn a.out()",
    "a = A()\nwith a.load(v):\n    pass\nreturn a.out()",
    "a = A()\nmatch a.load(v):\n    case _:\n        return a.out()",
], ids=["assert", "augmented", "and", "conditional", "bound-name", "bound-dict", "unread-receiver",
        "unread-receiver-again", "with", "match"])
def test_a_write_in_a_position_the_reader_may_skip_is_not_silent(tmp_path, body, kind):
    got, _ = _run(tmp_path, _cls(kind[0] % "self.v", *_WRITER), body)
    assert got and got[0][0] == kind[1][0], got


@pytest.mark.parametrize("kind", _KINDS, ids=_IDS)
def test_a_field_shifted_through_others_in_a_loop(tmp_path, kind):
    classes = _cls(kind[0] % "self.a", "def __init__(self):\n    self.a = self.b = self.c = 'k'",
                   "def load(self, x, rows):\n    for _ in rows:\n        self.a = self.b\n        self.b = self.c\n"
                   "        self.c = x", "def out(self):\n    return REPLY")
    got, notes = _run(tmp_path, classes, "a = A()\na.load(v, event['rows'])\nreturn a.out()")
    assert got and got[0][0] == kind[1][0] and notes, (got, notes)


@pytest.mark.parametrize("kind", _KINDS, ids=_IDS)
def test_an_unrun_writer_beside_a_run_one_is_review_and_noted(tmp_path, kind):
    got, notes = _run(tmp_path, _cls(kind[0] % "self.v", *_WRITER), "a = A()\nreturn a.out()")
    assert got == [(kind[1][0], "low", "REVIEW")] and len(notes) == 1, (got, notes)


def test_a_call_on_a_new_instance_is_followed(tmp_path):
    classes = _cls(_HTML % "x", "def __call__(self, x):\n    return REPLY")
    assert _run(tmp_path, classes, "return A()(v)")[0] == [SURE_XSS]


def test_many_unrun_writers_stay_fast(tmp_path, reader_time):
    methods = [f"def m{i}(self, x):\n    self.f{i} = x" for i in range(500)]
    out = "def out(self):\n    return {'headers': PAGE, 'body': f'" + "".join(f"{{self.f{i}}}" for i in range(500)) + "'}"
    got, _ = _run(tmp_path, _cls("", *methods, out), "return A().out()")
    assert got == [REVIEW_XSS]
    assert 0 < reader_time() < 5


# -- an object handed to code outside its class --------------------------------

# every place a call can stand; {C} is a call that returns True and fills the object
_POSITIONS = {
    "statement": "{C}",
    "assignment": "ok = {C}",
    "if": "if {C}:\n    pass",
    "if-not": "if not {C}:\n    return {'statusCode': 400}",
    "is-false": "if {C} is False:\n    return {'statusCode': 400}",
    "while": "while not {C}:\n    break",
    "and": "ok = event and {C}",
    "if-or": "if not event or {C}:\n    pass",
    "not": "bad = not {C}",
    "assert": "assert {C}",
    "conditional": "x = 1 if {C} else 2",
    "walrus": "if (ok := {C}):\n    pass",
    "comprehension": "x = [{C} for _ in range(1)]",
    "return-value": "return {C} and form.page()",
    "argument": "print(bool({C}))",
    "match": "match {C}:\n    case True:\n        pass",
    "match-guard": "match 1:\n    case 1 if {C}:\n        pass",
    "with": "with nullcontext({C}):\n    pass",
}
_FILL = "def validate(form, event):\n    form.name = event['n']\n    return True\n"
_CHECKER = ("class Val:\n    def check(self, form, event):\n        form.name = event['n']\n        return True\n")
# form of the helper -> (module text, the call)
_HELPERS = {
    "function": (_FILL, "validate(form, event)"),
    "imported": ("from helpers import validate\n", "validate(form, event)"),
    "other-object": (_CHECKER + "val = Val()\n", "val.check(form, event)"),
    "self-method": ("", "self.parse(form, event)"),
    "own-method": ("", "form.load(event)"),
}


def _filled(position: str, helper: str, reply: str) -> dict:
    text, call = _HELPERS[helper]
    lines = ["form = Form()"] + _POSITIONS[position].replace("{C}", call).split("\n") + ["return form.page()"]
    src = (_HEAD + "from contextlib import nullcontext\n" + text
           + _cls(reply % "self.name", "def __init__(self):\n    self.name = ''",
                  "def load(self, event):\n    self.name = event['n']\n    return True",
                  "def page(self):\n    return REPLY", name="Form"))
    if helper == "self-method":
        src += ("class Run:\n    def parse(self, form, event):\n        form.name = event['n']\n        return True\n"
                "    def run(self, event):\n" + "".join(f"        {line}\n" for line in lines)
                + "def handler(event, context):\n    return Run().run(event)\n")
    else:
        src += "def handler(event, context):\n" + "".join(f"    {line}\n" for line in lines)
    return {"handler.py": src, **({"helpers.py": _FILL} if helper == "imported" else {})}


@pytest.mark.parametrize("kind", _KINDS, ids=_IDS)
@pytest.mark.parametrize("helper", _HELPERS)
@pytest.mark.parametrize("position", _POSITIONS)
def test_a_helper_that_fills_the_object_counts_wherever_it_stands(tmp_path, position, helper, kind):
    assert _scan(tmp_path, _filled(position, helper, kind[0]))[0] == [kind[1]]


# a field set or read under a name that is not written in the source
_DYNAMIC = {
    "setattr-items": "for k, x in event['b'].items():\n    setattr(self, k, x)",
    "setattr-json": "for k, x in json.loads(event['body']).items():\n    setattr(self, k, x)",
    "vars-update": "vars(self).update(event['b'])",
    "vars-alias": "d = vars(self)\nfor k in event['b']:\n    d[k] = event['b'][k]",
    "dict-update": "self.__dict__.update(event['b'])",
    "dict-item": "for k in event['b']:\n    self.__dict__[k] = event['b'][k]",
    "dunder-setattr": "for k, x in event['b'].items():\n    self.__setattr__(k, x)",
    "object-setattr": "for k, x in event['b'].items():\n    object.__setattr__(self, k, x)",
}
_PAGES = {"bare": "self.title", "plus": "'<h1>' + self.title", "f-string": "f'<h1>{self.title}</h1>'",
          "local": "t = self.title\n    return {'headers': PAGE, 'body': '<h1>' + t}"}


@pytest.mark.parametrize("page", _PAGES)
@pytest.mark.parametrize("write", _DYNAMIC)
def test_a_dynamic_write_is_not_silent(tmp_path, write, page):
    out = (f"def page(self):\n    {_PAGES[page]}" if page == "local"
           else "def page(self):\n    return {'headers': PAGE, 'body': " + _PAGES[page] + "}")
    classes = _cls("", "def __init__(self):\n    self.title = 'Form'",
                   "def load(self, event):\n" + "".join(f"    {x}\n" for x in _DYNAMIC[write].split("\n")), out, name="F")
    got, _ = _run(tmp_path, classes, "f = F()\nf.load(event)\nreturn f.page()")
    assert got in ([REVIEW_XSS], [SURE_XSS])


@pytest.mark.parametrize("classes,body", [
    (_cls("", "def title(self, x):\n    self.t = x", "def build(self):\n    return {'headers': PAGE, 'body': '<b>' + self.t}",
          name="R"), "r = R()\nr.title('Home')\nfor k, x in event['q'].items():\n    getattr(r, k)(x)\nreturn r.build()"),
    (_cls("", "def __init__(self):\n    self.title = 'Form'",
          "def page(self):\n    return {'headers': PAGE, 'body': '<h1>' + self.title}", name="F", base="Lib"),
     "f = F()\nf.load(event)\nreturn f.page()"),
], ids=["getattr-call", "unknown-base"])
def test_a_name_picked_at_run_time_is_not_silent(tmp_path, classes, body):
    got, notes = _run(tmp_path, "from somewhere import Lib\n" + classes, body)
    assert got == [REVIEW_XSS] and len(notes) == 1, (got, notes)


_BOX = ("class Form:\n    def __init__(self):\n        self.name = ''\n        self.ok = '<p>ok</p>'\n"
        "    def page(self):\n        return {'headers': PAGE, 'body': '<p>' + self.name}\n")


@pytest.mark.parametrize("body", [
    "form = Form()\nfill(form, event)\nreturn form.page()",
    "form = Form()\nf = form\nfill(f, event)\nreturn form.page()",
    "form = Form()\nfill([form], event)\nreturn form.page()",
    "form = Form()\nbox = {'f': form}\nif fill(box, event):\n    pass\nreturn form.page()",
    "form = Form()\nbox = []\nbox.append(form)\nfill(box[0], event)\nreturn form.page()",
    "form = Form()\ndef go():\n    fill(form, event)\ngo()\nreturn form.page()",
    "form = Form()\ndef go():\n    form.name = event['n']\nrun_later(go)\nreturn form.page()",
    "form = Form()\ngo = lambda: fill(form, event)\ngo()\nreturn form.page()",
    "form = Form()\nfor f in [form]:\n    fill(f, event)\nreturn form.page()",
    "form = Form()\nx = [fill(f, event) for f in [form]]\nreturn form.page()",
    "form = Form()\nif SHARED_fill(event):\n    pass\nreturn SHARED.page()",
    "form = Form()\ntry:\n    fill(form, event)\nexcept Exception:\n    pass\nreturn form.page()",
    "form = Form()\nfill(form, event)\nn = form.name\nreturn {'headers': PAGE, 'body': '<p>' + n}",
    "form = Form()\nfill(form, event)\nreturn {'headers': PAGE, 'body': f'<p>{form.name.upper()}'}",
], ids=["unread", "alias", "list", "dict", "appended", "closure", "callback", "lambda", "loop", "comprehension",
        "module-global", "try", "local", "composed"])
def test_an_escaped_object_is_not_silent(tmp_path, body):
    classes = ("from somewhere import fill, run_later\n" + _BOX + "SHARED = Form()\n"
               "def SHARED_fill(event):\n    SHARED.name = event['n']\n    return True\n")
    got, _ = _run(tmp_path, classes, body)
    assert got in ([REVIEW_XSS], [SURE_XSS]), got


@pytest.mark.parametrize("body", [
    "form = Form()\nlogger.info(form)\nlogger.info(event)\nreturn form.page()",
    "form = Form()\nx = json.dumps(form.name), len(form.name), str(form), isinstance(form, Form), event['n']\nreturn form.page()",
    "form = Form()\nif not check(form, event):\n    return {'statusCode': 400}\nreturn form.page()",
    "form = Form()\nif check(form, event) and form.ok:\n    pass\nreturn form.page()",
    "form = Form()\nsend(form)\nreturn form.page()",
    "form = Form()\nform.event = event\nreturn form.page()",
], ids=["logger", "readers", "followed-reads-only", "followed-in-and", "no-event-data", "event-field"])
def test_an_object_that_is_only_read_stays_clean(tmp_path, body):
    classes = ("from somewhere import send\nimport logging\nlogger = logging.getLogger()\n" + _BOX
               + "def check(form, event):\n    name = event.get('n')\n    logger.info(form.name)\n"
                 "    return bool(name) and len(form.name) < 3 and isinstance(form, Form)\n")
    assert _run(tmp_path, classes, body) == ([], [])
