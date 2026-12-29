"""Follow-ups to the safety net: the failures that could still look clean."""
import json
import sys

import pytest

import main
from checks import sca
from checks.py import merge
from core import failures
from enumerator import enumerate_target
from languages.sql import adapter
from test_py_rule_runner import crashing_rule, inject
from test_scan_failure import boom, catching, check_failed, others, project, scan  # noqa: F401  (fixtures)


def failed_of(text):
    return [r for r in json.loads(text["json"]) if r.get("failed")]


# -- 1: Python steps that catch their own errors ------------------------------------------------


@pytest.mark.parametrize("reraise", [False, True])   # the switch is for part() only
def test_failed_python_rules_are_one_failed_part(project, tmp_path, monkeypatch, capsys, reraise):
    monkeypatch.setattr(failures, "RERAISE", reraise)
    inject(monkeypatch, code=(crashing_rule("bad_code"),), framework=(crashing_rule("bad_framework"),))
    code, std, text = scan(project, tmp_path, monkeypatch, capsys)
    results = check_failed(code, std, text, "python/all frameworks", kind="")
    r, = failed_of(text)
    assert "bad_code" in r["failed"] and "bad_framework" in r["failed"]
    assert any(n.startswith("Python rule(s) failed") for x in results for n in x["notes"])
    assert {("python", "flask"), ("python", "fastapi")} <= others(results)


@pytest.mark.parametrize("step, named", [("_one_per_place", "_one_per_place"), ("_flow_note", "_flow_note"),
                                         ("_owner_notes", "merging the taint findings")])
def test_failed_merge_step_is_a_failed_part(project, tmp_path, monkeypatch, capsys, step, named):
    broken = boom()
    broken.__name__ = step   # the step is named from the function
    monkeypatch.setattr(merge, step, broken)
    code, std, text = scan(project, tmp_path, monkeypatch, capsys)
    results = check_failed(code, std, text, named)
    assert "Traceback" in std.err
    assert any("failed; " in n for x in results if not x.get("failed") for n in x["notes"])
