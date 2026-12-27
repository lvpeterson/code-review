"""Class-based Lambda handlers with a real flaw that the reply reader and the taint engine report: any
change to how object state is read must keep every one of them."""
import pytest

import pytaint
from py_lambda_reported_cases import CASES, HEADS

_RULE = {"X": "PY-XSS-003", "R": "REDIRECT-001"}
# Safe handlers that are reported as well (known false alarms): a finding is not demanded here.
_SAFE = {
    "rev-safe:s05_template_json": "json.dumps under a JSON content type",
    "rev-safe:s32_context_json_error": "json.dumps under a JSON content type",
    "c8-safe:29 class self.response": "json.dumps under a JSON content type",
    "rev-safe:s07_escape_in_init": "every write of the field read is escaped",
    "rev-safe:s09_escape_property": "every write of the field read is escaped",
    "rev-p8:safe_opt5": "every write of the field read is escaped",
    "rev-p8:safe_opt2": "every write of the field read is escaped",
    "rev-p8:u_unknownbase_escaped": "every write of the field read is escaped",
    "own-probes:dataclass-escape-postinit": "every write of the field read is escaped",
    "rev-safe:s10_int_field": "the field is a number",
    "rev-safe:s11_const_page": "the reply reads only constants; the event is in another field",
    "rev-safe:s15_const_redirect": "the reply reads only constants; the event is in another field",
    "rev-safe:s27_other_field": "the reply reads only constants; the event is in another field",
    "rev-p8:u_unknownbase_const": "the reply reads only constants; the event is in another field",
    "own-probes:dataclass-pos-safe": "the reply reads only constants; the event is in another field",
    "own-probes:helper-reads-safe": "the reply reads only constants; the event is in another field",
    "rev-p2:e4_overwrite_earlier": "overwritten with a constant before the reply reads it",
    "rev-p8:al_obj": "overwritten with a constant before the reply reads it",
    "own-probes:overwrite-safe": "overwritten with a constant before the reply reads it",
    "own-probes:headers-field-ct-json": "the content type is JSON on the only path",
    "own-probes:ctor-dict-arg": "the content type is JSON on the only path",
    "own-probes:status-field-201": "the status is a proven 201, not a redirect",
    "r2-v4:S03_escape_page": "every write of the field read is escaped",
    "r2-v4:S08_int_page": "the field is a number",
    "r2-v4:S13_shared_json_unused_setter": "json.dumps under a JSON content type",
}
_FLAWS = [c for c in CASES if c[0] not in _SAFE]


@pytest.mark.parametrize("name,rules,head,rest,files", [(*c, {})[:5] for c in _FLAWS], ids=[c[0] for c in _FLAWS])
def test_a_reported_handler_is_not_silent(tmp_path, name, rules, head, rest, files):
    results = pytaint.run_results(tmp_path, {"handler.py": HEADS[head] + rest, **files}, ["lambda"])
    got = {f.check_id for r in results for f in r.findings}
    assert got & set(_RULE.values()), f"silent, was {[_RULE[c] for c in rules]}"


_PAGE = "    def show(self):\n        return {'headers': {'Content-Type': 'text/html'}, 'body': '<p>' + self.v}\n"
_LOGIN = "    def show(self):\n        return {'statusCode': 302, 'headers': {'Location': self.v + '/login'}}\n"


@pytest.mark.parametrize("method,rule", [(_PAGE, "PY-XSS-003"), (_LOGIN, "REDIRECT-001")], ids=["html", "location"])
@pytest.mark.parametrize("extra,write", [
    ("", "A.v = event['q']; a = A()"),
    ("    @classmethod\n    def load(cls, event):\n        cls.v = event['q']\n", "A.load(event); a = A()"),
    ("    def __init__(self, v):\n        A.v = v\n", "a = A(event['q'])"),
], ids=["class-name", "classmethod", "init"])
def test_event_data_on_the_class_read_through_self(tmp_path, method, rule, extra, write):
    code = (f"class A:\n    v = 'https://app.example.com'\n{extra}{method}\n"
            f"def handler(event, context):\n    {write}\n    return a.show()\n")
    results = pytaint.run_results(tmp_path, {"handler.py": code}, ["lambda"])
    assert rule in {f.check_id for r in results for f in r.findings}
