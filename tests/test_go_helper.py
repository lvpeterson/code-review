import json
import subprocess
from pathlib import Path

import pytest

from checks.dnl.helper import PreflightError
from languages.go import helper


def _write(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _fake_go(monkeypatch, version):
    monkeypatch.setattr(helper, "find_go", lambda: "go")
    monkeypatch.setattr(helper, "go_version", lambda go: version)
    monkeypatch.setattr(helper, "find_helper", lambda *a, **k: Path("go-ir"))
    monkeypatch.setattr(helper, "probe", lambda binary: None)


@pytest.mark.needs_go
def test_probe_reports_schema_and_go_version(go_helper):
    out = subprocess.run([go_helper, "probe"], capture_output=True, text=True, check=True).stdout
    doc = json.loads(out)
    assert doc["schema_version"] == 1 and doc["ok"] is True
    assert doc["go_version"].startswith("go1.")


def test_no_go_without_flag_exits_with_install_steps(tmp_path, monkeypatch):
    _write(tmp_path, "go.mod", "module example.com/app\n\ngo 1.26\n")
    monkeypatch.setattr(helper, "find_go", lambda: None)
    with pytest.raises(PreflightError, match="Go toolchain"):
        helper.preflight(tmp_path, allow_degraded=False)


def test_no_go_with_flag_degrades_everything(tmp_path, monkeypatch):
    monkeypatch.setattr(helper, "find_go", lambda: None)
    out = helper.preflight(tmp_path, allow_degraded=True)
    assert out.binary is None and out.reason == helper.DEGRADED_REASON


def test_target_needing_newer_go_is_named(tmp_path, monkeypatch):
    _write(tmp_path, "svc/go.mod", "module example.com/svc\n\ngo 1.99\n")
    _fake_go(monkeypatch, (1, 26, 2))
    with pytest.raises(PreflightError, match=r"install Go 1\.99 or newer"):
        helper.preflight(tmp_path, allow_degraded=False)
    out = helper.preflight(tmp_path, allow_degraded=True)
    assert out.degraded_dirs == ["svc"] and "svc" in out.reason


def test_hermetic_env_strips_dangerous_goflags():
    env = helper.hermetic_env({"GOFLAGS": "-mod=mod -toolexec=/x -v", "GOPROXY": "https://proxy"},
                              Path("/c"), {"GOMODCACHE": "/m", "GOPATH": "/p"}, False, False)
    assert env["GOPROXY"] == "off" and env["GOTOOLCHAIN"] == "local" and env["CGO_ENABLED"] == "0"
    assert env["GOENV"] == "off" and env["GOWORK"] == "off" and env["GOCACHE"] == str(Path("/c"))
    assert env["GOFLAGS"].split() == ["-v", "-mod=readonly"]


def test_hermetic_env_workspace_vendor_and_overrides():
    base = {"GOFLAGS": "-exec=/x", "GOWORK": "/evil", "GOPRIVATE": "x", "GOINSECURE": "y",
            "GONOSUMDB": "z", "GONOPROXY": "w", "GOSUMDB": "keep"}
    env = helper.hermetic_env(base, Path("/c"), {"GOMODCACHE": "/m", "GOPATH": "/p"}, True, True)
    assert "GOWORK" not in env and "GOFLAGS" not in env
    for k in ("GOPRIVATE", "GOINSECURE", "GONOSUMDB", "GONOPROXY"):
        assert k not in env
    assert env["GOSUMDB"] == "keep" and env["GOMODCACHE"] == "/m" and env["GOPATH"] == "/p"
    assert base["GOWORK"] == "/evil"  # input not mutated


@pytest.mark.parametrize("text,expected", [
    ("go1.26.2", (1, 26, 2)), ("go1.27rc1", (1, 27, 0)), ("go1.26", (1, 26, 0)),
    ("go1.28beta2\n", (1, 28, 0)),
])
def test_parse_go_version(text, expected):
    assert helper.parse_go_version(text) == expected


def test_modules_needing_newer_go_covers_toolchain_and_skips_vendor(tmp_path):
    _write(tmp_path, "a/go.mod", "module a\n\ngo 1.21\n\ntoolchain go1.30.1\n")
    _write(tmp_path, "b/go.mod", "module b\n\ngo 1.21.3\n")
    _write(tmp_path, "vendor/x/go.mod", "module x\n\ngo 1.99\n")
    _write(tmp_path, "testdata/go.mod", "module t\n\ngo 1.99\n")
    got = helper.modules_needing_newer_go(tmp_path, (1, 26, 2))
    assert got == [("a", "1.30.1")]


def test_old_go_on_path_is_rejected(tmp_path, monkeypatch):
    _fake_go(monkeypatch, (1, 24, 0))
    with pytest.raises(PreflightError, match="1.26"):
        helper.preflight(tmp_path, allow_degraded=False)


def test_run_facts_builds_command_and_parses_json(tmp_path, monkeypatch):
    calls = []

    def fake_run(cmd, **kw):
        calls.append((cmd, kw))
        if cmd[1:3] == ["env", "-json"]:
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"GOMODCACHE": "/m", "GOPATH": "/p"}), "")
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"schema_version": 1}), "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    out = helper.PreflightOutcome(Path("go-ir"), "go", ["svc"], None)
    assert helper.run_facts(out, tmp_path) == {"schema_version": 1}
    cmd, kw = calls[-1]
    assert cmd[1] == "facts" and cmd[cmd.index("--root") + 1] == str(tmp_path)
    assert cmd[cmd.index("--tables") + 1].endswith("go_tables.json")
    assert cmd[cmd.index("--skip") + 1] == "svc"
    assert kw["env"]["GOPROXY"] == "off" and kw["env"]["GOWORK"] == "off"


def test_run_facts_failure_is_preflight_error(tmp_path, monkeypatch):
    def fake_run(cmd, **kw):
        if cmd[1:3] == ["env", "-json"]:
            return subprocess.CompletedProcess(cmd, 0, "{}", "")
        return subprocess.CompletedProcess(cmd, 3, "", "boom")

    monkeypatch.setattr(subprocess, "run", fake_run)
    out = helper.PreflightOutcome(Path("go-ir"), "go", [], None)
    with pytest.raises(PreflightError, match="boom"):
        helper.run_facts(out, tmp_path)


@pytest.mark.needs_go
def test_preflight_builds_and_probes_real_helper(go_helper, tmp_path):
    outcome = helper.preflight(tmp_path, allow_degraded=False)
    assert outcome.binary is not None and outcome.binary.exists()
    assert outcome.degraded_dirs == []
