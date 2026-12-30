"""The .NET packages raise Python's recursion limit. No other language may run under the raised one, and one that
hits the restored limit is reported as failed."""
import sys
from types import SimpleNamespace

import pytest

import enumerator
from core import failures


def language(seen, name, effect=lambda: None):
    def detect(_):
        seen[name] = sys.getrecursionlimit()
        effect()
        return False
    return SimpleNamespace(detector=SimpleNamespace(detect_language=detect, detect_frameworks=lambda _: []))


def raise_limit():
    sys.setrecursionlimit(10_000)


def scan(monkeypatch, tmp_path, effects):
    seen = {}
    monkeypatch.setattr(enumerator, "LANGUAGE_MODULES", {k: language(seen, k, v) for k, v in effects.items()})
    return enumerator._enumerate(tmp_path, None, None, False), seen


def test_each_language_after_dotnet_gets_the_first_limit_back(monkeypatch, tmp_path):
    limit = sys.getrecursionlimit()
    effects = {"java": lambda: None, "dotnet": raise_limit, "dotnet_legacy": lambda: None, "sql": raise_limit,
               "infra": lambda: None, "crypto": raise_limit}
    _, seen = scan(monkeypatch, tmp_path, effects)
    assert seen == {"java": limit, "dotnet": limit, "dotnet_legacy": 10_000, "sql": limit, "infra": limit,
                    "crypto": limit}
    assert sys.getrecursionlimit() == limit


def test_a_language_that_hits_the_restored_limit_is_reported(monkeypatch, tmp_path):
    def deep(n=0):
        return deep(n + 1) if n < 5_000 else n      # fits under the raised limit only

    monkeypatch.setattr(failures, "RERAISE", False)
    results, _ = scan(monkeypatch, tmp_path, {"dotnet": raise_limit, "infra": deep})
    assert [r.language for r in results] == ["infra"] and "RecursionError" in results[0].failed
    assert [f.check_id for f in results[0].findings] == ["SCAN-FAIL-001"]


@pytest.mark.parametrize("_", range(2))
def test_a_raised_limit_does_not_reach_the_next_test(_):
    assert sys.getrecursionlimit() < 4_000
    sys.setrecursionlimit(9_999)
