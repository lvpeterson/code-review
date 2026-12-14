"""A SARIF reader must see what the scan could not analyse, not only its findings."""

from core.models import ScanResult
from core.sarif_report import build_sarif


def _result(framework, notes=(), degraded=None):
    r = ScanResult(language="go", framework=framework, routes=[], findings=[])
    r.notes = list(notes)
    r.degraded = degraded
    return r


def _notifications(run):
    return run["invocations"][0]["toolExecutionNotifications"]


def test_notes_become_warnings_once_each():
    run = build_sarif([_result("gin", ["taint limited", "unresolved"]),
                       _result("echo", ["taint limited", "excluded files"])])["runs"][0]
    assert [n["message"]["text"] for n in _notifications(run)] == ["taint limited", "unresolved", "excluded files"]
    assert {n["level"] for n in _notifications(run)} == {"warning"}
    assert run["invocations"][0]["executionSuccessful"] is True


def test_every_degraded_reason_is_kept():
    run = build_sarif([_result("gin", degraded="A"), _result("echo", degraded="B"),
                       _result("chi", degraded="A")])["runs"][0]
    assert run["properties"]["degraded"] == "A; B"


def test_a_scan_with_nothing_to_say_is_unchanged():
    run = build_sarif([_result("gin")])["runs"][0]
    assert "invocations" not in run and "properties" not in run
