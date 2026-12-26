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
