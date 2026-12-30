"""An error in the scanner's own code, kept to the file, the function or the page where it happened. The analyzer hands
what is collected here to core/failures.py, which reports it as SCAN-FAIL-001."""
from __future__ import annotations

from contextlib import contextmanager

from checks.dnl.helper import PreflightError
from core import failures
from core.models import ScanResult

_SHOWN = 10


class Failed:
    def __init__(self):
        self.steps: dict = {}       # step -> (what was lost, the first error)

    def add(self, step: str, lost: str, ex: Exception, deep: bool = False) -> None:
        """To be called while the error is handled: goes on raising it when it is not one to carry on after."""
        # Code that is nested too deeply ends the whole step, and the analyzer says so in a note; with `deep` it is an
        # error like any other.
        if isinstance(ex, (PreflightError, MemoryError)) or failures.RERAISE \
                or isinstance(ex, RecursionError) and not deep:
            raise ex
        what, _ = self.steps.setdefault(step, ([], ex))
        if lost not in what:
            what.append(lost)

    @contextmanager
    def only(self, step: str, lost: str):
        """An error in this block costs only the block."""
        try:
            yield
        except Exception as ex:
            self.add(step, lost, ex)

    def results(self) -> list[ScanResult]:
        out = []
        for step, (lost, ex) in self.steps.items():
            more = f" and {len(lost) - _SHOWN} more" if len(lost) > _SHOWN else ""
            out.append(failures.noted_failure("php", "code", step, "; ".join(lost[:_SHOWN]) + more, ex))
        return out
