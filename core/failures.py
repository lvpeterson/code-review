"""SCAN-FAIL-001: one part of a scan failed. The rest keeps running and the part is reported as its own result, so
that an incomplete scan is never mistaken for a clean one.

The exception's message is never put in a report: it can hold scanned source or a local path. It goes to stderr with
the traceback.
"""
from __future__ import annotations

import copy
import os
import sys
import traceback
from contextlib import contextmanager
from pathlib import Path

from checks.dnl.helper import PreflightError
from checks.jsengine.helper import JsPreflightError
from core.models import Finding, ScanResult
from core.owasp_web import owasp_for

# True re-raises instead. Our own tests turn it on (tests/conftest.py), so that a crash still fails them.
RERAISE = False

_REPO = Path(__file__).resolve().parents[1]


def _where(ex: BaseException) -> str:
    """The deepest line of the scanner's own code in the traceback, repo-relative."""
    for frame in reversed(traceback.extract_tb(ex.__traceback__)):
        path = Path(frame.filename)
        if frame.filename != __file__ and os.path.isabs(frame.filename) and path.is_relative_to(_REPO) and "site-packages" not in path.parts:
            return f"{path.relative_to(_REPO).as_posix()}:{frame.lineno}"
    return "an unknown place"


def _failed_result(language: str, framework: str, step: str, not_checked: str, ex: Exception | None) -> ScanResult:
    whose = "Other results" if language == "scanner" else f"Other {language} results"
    if language in ("dotnet", "dotnet_legacy"):
        whose = "Other dotnet and dotnet_legacy results"   # they share one model
    kind = "" if ex is None else f" with {type(ex).__name__} at {_where(ex)}"
    text = (f"{language}/{framework}: the step '{step}' failed{kind}. "
            f"Not checked: {not_checked}. {whose} can also be missing findings (analyzers share caches and hand "
            "work to each other).")
    note = f"Scan incomplete. {text}"
    return ScanResult(
        language=language,
        framework=framework,
        failed=text,
        degraded=text,
        notes=[note],
        findings=[Finding(
            check_id="SCAN-FAIL-001",
            severity="high",
            title="Scan incomplete: part of the scan failed",
            description=f"{note} The absence of other findings does not mean this code is safe.",
            file=".",
            line=1,
            owasp=owasp_for("SCAN-FAIL-001"),
        )],
    )


def noted_failure(language: str, framework: str, step: str, not_checked: str,
                  ex: Exception | None = None) -> ScanResult:
    """The failed result for a step that caught its own error and carried on. RERAISE does not apply here."""
    if ex is not None:
        traceback.print_exception(ex, file=sys.stderr)
    return _failed_result(language, framework, step, not_checked, ex)


def expect(value, kinds, items=None):
    """`value`, or TypeError when it is not of `kinds` (nor its members of `items`): inside part(), a wrong answer is
    a failed part, never an empty one."""
    if not isinstance(value, kinds) or (items and not all(isinstance(v, items) for v in value)):
        raise TypeError("wrong return type")
    return value


@contextmanager
def part(results: list[ScanResult], language: str, framework: str, step: str, not_checked: str):
    """Run one part of the scan. If it fails, add the result that says so and carry on."""
    try:
        yield
    except (PreflightError, JsPreflightError, MemoryError):
        raise
    except Exception as ex:
        if RERAISE:
            raise
        traceback.print_exc(file=sys.stderr)
        results.append(_failed_result(language, framework, step, not_checked, ex))


def copies(results: list[ScanResult]) -> list[ScanResult]:
    """Results with lists of their own, for a step that must not lose anything if it fails half way."""
    out = []
    for result in results:
        new = copy.copy(result)   # keeps what analyzers hang on a result, which dataclasses.replace() drops
        for name in ("routes", "findings", "notes", "entry_points"):
            setattr(new, name, list(getattr(result, name)))
        out.append(new)
    return out
