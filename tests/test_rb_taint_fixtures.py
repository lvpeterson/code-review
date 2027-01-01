"""The request-flow rules on the `taint_rails` and `taint_rack` fixtures: the marked lines and two long flows.

A marker is `sink: RB-X-000` or `safe:` in a comment. At the end of a line it speaks for that line; on a line of its
own (Haml) for the next one. The full list of findings is compared in `test_rb_fixtures.py`."""
import json
import re
from pathlib import Path

import pytest

from enumerator import enumerate_target
from languages.ruby.engine.project import reset_cache
from languages.ruby.engine.rules_taint import RULE_FOR_KIND

FIXTURES = Path(__file__).parent / "fixtures" / "ruby"
NAMES = ["taint_rails", "taint_rack"]
_MARKER = re.compile(r"(?:<%#|-#|#(?!\{))\s*(?:sink: (?P<rule>RB-[A-Z]+-\d+)|(?P<safe>safe:))")
_COMMENT_LINE = re.compile(r"^\s*(?:<%#|-#|#)")
# the rules that never give a finding without REVIEW
REVIEW_ONLY = {"RB-LOG-003", "RB-CONSUME-001", "RB-XSS-003"}


def _markers(name) -> dict:
    """{(file, line): rule, or "" for a safe line}."""
    out = {}
    for path in sorted((FIXTURES / name).rglob("*")):
        if not path.is_file() or path.name == "expected.json":
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            found = _MARKER.search(line)
            if found:
                at = number + 1 if _COMMENT_LINE.match(line) else number
                out[path.relative_to(FIXTURES / name).as_posix(), at] = found["rule"] or ""
    return out


@pytest.fixture(scope="module")
def scans():
    out = {}
    for name in NAMES:
        reset_cache()
        out[name] = [f for r in enumerate_target(FIXTURES / name, force_language="ruby") for f in r.findings]
    reset_cache()
    return out


@pytest.mark.parametrize("name", NAMES)
def test_marked_lines(scans, name):
    markers = _markers(name)
    assert "" in markers.values()
    for (file, line), rule in markers.items():
        got = [f.check_id for f in scans[name] if (f.file, f.line) == (file, line)]
        assert got == ([rule] if rule else []), (file, line)


def test_every_request_flow_rule_has_its_cases():
    rules = {r[0] for r in RULE_FOR_KIND.values()} | {"RB-CONSUME-001", "RB-XSS-003", "RB-MASS-001", "RB-IDOR-001"}
    marked = {rule for name in NAMES for rule in _markers(name).values()}
    assert rules <= marked, sorted(rules - marked)
    certain = set()
    for name in NAMES:
        expected = json.loads((FIXTURES / name / "expected.json").read_text(encoding="utf-8"))["findings"]
        certain |= {rule for rule, _, _, confidence in expected if confidence is None}
    assert rules - certain == REVIEW_ONLY, sorted(rules - certain)


def _hops(findings, check_id, file) -> list:
    """The files of the flow a finding names, source first."""
    (found,) = [f for f in findings if (f.check_id, f.file) == (check_id, file)]
    flow = found.description.split("Flow: ", 1)[1].split(". Sources:")[0].split(". Reached from")[0]
    files = [step.split(":", 1)[0] for step in flow.split(" -> ")]
    return [f for i, f in enumerate(files) if i == 0 or f != files[i - 1]]


def test_the_flow_from_a_callback_through_a_service_into_a_model(scans):
    assert _hops(scans["taint_rails"], "RB-INJ-001", "app/models/post.rb") == [
        "app/controllers/posts_controller.rb", "app/services/search_service.rb", "app/models/post.rb"]


def test_the_flow_from_an_action_into_a_partial(scans):
    assert _hops(scans["taint_rails"], "RB-XSS-001", "app/views/posts/_note.html.erb") == [
        "app/controllers/posts_controller.rb", "app/views/posts/_note.html.erb"]
