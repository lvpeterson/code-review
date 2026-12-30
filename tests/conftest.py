"""Shared pytest fixtures.

`roslyn_helper` builds the tools/roslyn-ir .NET helper once per session
(controller ruling R1) and hands tests the published binary path. Tests
that need it are skipped -- not failed -- on machines without the .NET SDK.
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from core import failures

# A crash in a part of the scan fails the test instead of becoming a SCAN-FAIL-001 result.
failures.RERAISE = True

RECURSION_LIMIT = sys.getrecursionlimit()

REPO_ROOT = Path(__file__).resolve().parent.parent
ROSLYN_PROJECT = REPO_ROOT / "tools" / "roslyn-ir" / "src" / "RoslynIr.csproj"
ROSLYN_BIN_DIR = REPO_ROOT / "tools" / "roslyn-ir" / "bin"


@pytest.fixture(scope="session")
def roslyn_helper() -> str:
    if shutil.which("dotnet") is None:
        pytest.skip("dotnet SDK not on PATH; roslyn-ir helper cannot be built")
    # Publish into the gitignored tools/roslyn-ir/bin; a failed build is a
    # real failure (the helper source is part of the repo), not a skip.
    subprocess.run(
        ["dotnet", "publish", str(ROSLYN_PROJECT), "-c", "Release",
         "-o", str(ROSLYN_BIN_DIR), "--nologo"],
        check=True, cwd=REPO_ROOT,
    )
    name = "roslyn-ir.exe" if os.name == "nt" else "roslyn-ir"
    binary = ROSLYN_BIN_DIR / name
    assert binary.exists(), f"publish did not produce {binary}"
    return str(binary)


@pytest.fixture(scope="session")
def ts_helper() -> Path:
    """Node path with tools/ts-ir installed; skips without Node 18+. A failed
    install is a real failure, not a skip."""
    from checks.jsengine import helper

    node = helper.find_node()
    if node is None:
        pytest.skip("node not on PATH; ts-ir helper cannot run")
    major = helper.node_major(node)
    if major is None or major < 18:
        pytest.skip("node 18+ required for the ts-ir helper")
    if not helper.helper_installed():
        helper.install_helper()
    return node


@pytest.fixture(params=["helper", "degraded"])
def js_mode(request, monkeypatch) -> str:
    """Run a test once per JS frontend: the Node helper, then tree-sitter only.
    The model cache is cleared so each mode builds its own model."""
    from checks.jsengine import helper, project

    project.reset_cache()
    if request.param == "helper":
        request.getfixturevalue("ts_helper")
    else:
        monkeypatch.setattr(helper, "find_node", lambda: None)
    yield request.param
    project.reset_cache()


GO_IR_DIR = REPO_ROOT / "tools" / "go-ir"


@pytest.fixture(scope="session")
def go_helper() -> str:
    if shutil.which("go") is None:
        pytest.skip("Go toolchain not on PATH; go-ir helper cannot be built")
    name = "go-ir.exe" if os.name == "nt" else "go-ir"
    binary = GO_IR_DIR / "bin" / name
    # Vendored once x/tools is added; until then the module has no requires.
    flags = ["-mod=vendor"] if (GO_IR_DIR / "vendor").is_dir() else []
    subprocess.run(
        ["go", "build", *flags, "-o", str(binary), "."],
        check=True, cwd=GO_IR_DIR,
    )
    assert binary.exists(), f"go build did not produce {binary}"
    return str(binary)


@pytest.fixture(scope="session")
def apps() -> Path:
    """Synthetic Go apps (stub vendor trees) used by the go-ir helper tests."""
    return REPO_ROOT / "tests" / "fixtures" / "go" / "apps"


@pytest.fixture
def pinned_today(monkeypatch):
    """Pin the run date of the ASP.NET Core SCA (end-of-support comparison) so the tests that depend on
    which target frameworks are past end of support do not shift as the calendar moves."""
    import datetime
    from checks.dnl import rules_sca_core
    day = datetime.date(2026, 11, 16)
    monkeypatch.setattr(rules_sca_core, "_today", lambda: day)
    return day


@pytest.fixture(autouse=True)
def pinned_python_today(monkeypatch):
    """Pin the run date of the Python end-of-life check, so that which lines are past end of life, and whether the
    bundled table counts as out of date, do not shift as the calendar moves."""
    import datetime
    from checks.py import rules_sca
    monkeypatch.setattr(rules_sca, "_today", lambda: datetime.date(2026, 12, 24), raising=False)


@pytest.fixture(autouse=True)
def same_recursion_limit():
    """The .NET rules raise Python's recursion limit and leave it raised. A long expression in a later test of another
    language then takes minutes, or passes where a scan on its own would not."""
    # not the limit found at the start of the test: a module-wide fixture runs earlier and may have raised it
    sys.setrecursionlimit(RECURSION_LIMIT)
    yield
    sys.setrecursionlimit(RECURSION_LIMIT)


@pytest.fixture(autouse=True)
def ruby_memory_of_this_test(monkeypatch):
    """The Ruby engine stops, and calls routes unknown, when the whole process holds too much memory. A test process
    also holds what the tests before left, of any language: only what this test adds counts."""
    identity = sys.modules.get("languages.ruby.engine.identity")
    if identity is not None:
        before, read = identity.process_memory_mb() or 0, identity.process_memory_mb

        def out_of_memory(self):
            mb = identity.process_memory_mb()
            if mb is not None and identity.process_memory_mb is read:       # a test may put its own reader there
                mb = max(0, mb - before)
            return mb is not None and mb >= self.memory_limit_mb

        monkeypatch.setattr(identity._Engine, "_out_of_memory", out_of_memory)
    yield
