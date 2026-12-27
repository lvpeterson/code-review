"""What the Lambda reply reader reported before it followed objects (546b7d2) must not be silent."""
import pytest

import pytaint
from py_lambda_reported_cases import CASES, HEADS

_RULE = {"X": "PY-XSS-003", "R": "REDIRECT-001"}
# Reported then, proven false positives: silent on purpose.
_PROVEN_FALSE = {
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


@pytest.mark.parametrize("name,rules,head,rest,files", [(*c, {})[:5] for c in CASES], ids=[c[0] for c in CASES])
def test_a_reported_handler_is_not_silent(tmp_path, name, rules, head, rest, files):
    results = pytaint.run_results(tmp_path, {"handler.py": HEADS[head] + rest, **files}, ["lambda"])
    got = {f.check_id for r in results for f in r.findings}
    if name in _PROVEN_FALSE:
        assert not got & set(_RULE.values()), "now reported: take it off the list"
    else:
        assert got & set(_RULE.values()), f"silent, was {[_RULE[c] for c in rules]}"
