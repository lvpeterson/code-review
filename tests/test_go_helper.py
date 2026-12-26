import json
import os
import subprocess
import sys
import tempfile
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
    assert doc["schema_version"] == 4 and doc["ok"] is True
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
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"schema_version": 4}), "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    out = helper.PreflightOutcome(Path("go-ir"), "go", ["svc"], None)
    assert helper.run_facts(out, tmp_path) == {"schema_version": 4}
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


# ---- fix round 1: false-safe paths -------------------------------------


def _repo(tmp_path, with_binary=True):
    root = tmp_path / "repo"
    _write(root, "tools/go-ir/go.mod", "module x\n")
    _write(root, "tools/go-ir/main.go", "package main\n")
    binp = root / "tools" / "go-ir" / "bin" / helper._binary_name()
    if with_binary:
        binp.parent.mkdir(parents=True, exist_ok=True)
        binp.write_text("bin")
        newer = os.path.getmtime(root / "tools/go-ir/main.go") + 100
        os.utime(binp, (newer, newer))  # newer than sources
    return root, binp


def _touch_newer(path, binp):
    t = os.path.getmtime(binp) + 1000
    os.utime(path, (t, t))


def _run_result(rc=0, out="", err=""):
    return lambda cmd, **kw: subprocess.CompletedProcess(cmd, rc, out, err)


def _raise_oserror(*a, **k):
    raise OSError("nope")


def test_binary_names():
    assert helper._binary_name("win32") == "go-ir.exe"
    assert helper._binary_name("linux") == "go-ir"


def test_find_helper_env_var_wins(tmp_path, monkeypatch):
    root, _ = _repo(tmp_path)
    envbin = tmp_path / "custom-ir"
    envbin.write_text("x")
    monkeypatch.setenv(helper.HELPER_ENV, str(envbin))
    assert helper.find_helper(root) == envbin


def test_find_helper_bad_env_var_is_ignored_with_warning(tmp_path, monkeypatch, capsys):
    root, binp = _repo(tmp_path)
    monkeypatch.setenv(helper.HELPER_ENV, str(tmp_path / "missing"))
    monkeypatch.setattr(helper, "find_go", lambda: "go")
    assert helper.find_helper(root) == binp
    assert "is not a file" in capsys.readouterr().err


def test_find_helper_fresh_local_beats_path(tmp_path, monkeypatch):
    root, binp = _repo(tmp_path)
    monkeypatch.delenv(helper.HELPER_ENV, raising=False)
    monkeypatch.setattr(helper, "find_go", lambda: "go")
    monkeypatch.setattr(helper, "_which", lambda n: "/usr/bin/go-ir")
    assert helper.find_helper(root) == binp


def test_find_helper_stale_local_with_go_returns_none_not_path(tmp_path, monkeypatch):
    root, binp = _repo(tmp_path)
    monkeypatch.delenv(helper.HELPER_ENV, raising=False)
    monkeypatch.setattr(helper, "find_go", lambda: "go")
    monkeypatch.setattr(helper, "_which", lambda n: "/usr/bin/go-ir")
    _touch_newer(root / "tools" / "go-ir" / "main.go", binp)
    assert helper.find_helper(root) is None


def test_find_helper_stale_local_without_go_is_still_used(tmp_path, monkeypatch):
    root, binp = _repo(tmp_path)
    monkeypatch.delenv(helper.HELPER_ENV, raising=False)
    monkeypatch.setattr(helper, "find_go", lambda: None)
    _touch_newer(root / "tools" / "go-ir" / "go.mod", binp)
    assert helper.find_helper(root) == binp


def test_find_helper_falls_back_to_path_only_without_local(tmp_path, monkeypatch):
    root, _ = _repo(tmp_path, with_binary=False)
    monkeypatch.delenv(helper.HELPER_ENV, raising=False)
    monkeypatch.setattr(helper, "_which", lambda n: "/usr/bin/go-ir")
    assert helper.find_helper(root) == Path("/usr/bin/go-ir")
    monkeypatch.setattr(helper, "_which", lambda n: None)
    assert helper.find_helper(root) is None


def test_build_helper_failure_is_preflight_error(tmp_path, monkeypatch):
    root, _ = _repo(tmp_path, with_binary=False)
    monkeypatch.setattr(subprocess, "run", _run_result(1, "", "compile error"))
    with pytest.raises(PreflightError, match="compile error"):
        helper.build_helper("go", root)


def test_build_helper_success_without_binary_is_error(tmp_path, monkeypatch):
    root, _ = _repo(tmp_path, with_binary=False)
    monkeypatch.setattr(subprocess, "run", _run_result(0))
    with pytest.raises(PreflightError, match="building"):
        helper.build_helper("go", root)


def test_build_helper_oserror(tmp_path, monkeypatch):
    root, _ = _repo(tmp_path, with_binary=False)
    monkeypatch.setattr(subprocess, "run", _raise_oserror)
    with pytest.raises(PreflightError, match="nope"):
        helper.build_helper("go", root)


@pytest.mark.parametrize("result,match", [
    (_run_result(2, "", "bad"), "probe exited 2"),
    (_run_result(0, "not json"), "no valid result"),
    (_run_result(0, json.dumps({"ok": False, "schema_version": 1})), "no valid result"),
    (_run_result(0, json.dumps({"ok": True, "schema_version": 99})), "outdated"),
])
def test_probe_bad_output(monkeypatch, result, match):
    monkeypatch.setattr(subprocess, "run", result)
    with pytest.raises(PreflightError, match=match):
        helper.probe(Path("go-ir"))


def test_probe_oserror_and_good(monkeypatch):
    monkeypatch.setattr(subprocess, "run", _raise_oserror)
    with pytest.raises(PreflightError, match="broken"):
        helper.probe(Path("go-ir"))
    monkeypatch.setattr(subprocess, "run", _run_result(0, json.dumps({"ok": True, "schema_version": 4})))
    helper.probe(Path("go-ir"))


def test_probe_rebuild_hint_uses_platform_binary_name(monkeypatch):
    monkeypatch.setattr(subprocess, "run", _run_result(2))
    with pytest.raises(PreflightError, match=helper._binary_name().replace(".", r"\.")):
        helper.probe(Path("go-ir"))


def test_broken_helper_degrades_with_flag_and_raises_without(tmp_path, monkeypatch, capsys):
    _fake_go(monkeypatch, (1, 26, 2))

    def bad_probe(binary):
        raise PreflightError("error: helper broken")

    monkeypatch.setattr(helper, "probe", bad_probe)
    with pytest.raises(PreflightError, match="helper broken"):
        helper.preflight(tmp_path, allow_degraded=False)
    out = helper.preflight(tmp_path, allow_degraded=True)
    assert out.binary is None and out.reason == helper.DEGRADED_REASON
    assert f"DEGRADED: {helper.DEGRADED_REASON}" in capsys.readouterr().err


def test_missing_helper_is_built(tmp_path, monkeypatch):
    _fake_go(monkeypatch, (1, 26, 2))
    monkeypatch.setattr(helper, "find_helper", lambda *a, **k: None)
    monkeypatch.setattr(helper, "build_helper", lambda go, *a, **k: Path("built-ir"))
    assert helper.preflight(tmp_path, allow_degraded=False).binary == Path("built-ir")


def test_go_version_failure(monkeypatch):
    monkeypatch.setattr(subprocess, "run", _run_result(1, "", "boom"))
    with pytest.raises(PreflightError, match="boom"):
        helper.go_version("go")
    monkeypatch.setattr(subprocess, "run", _run_result(0, "garbage"))
    with pytest.raises(PreflightError, match="Go version"):
        helper.go_version("go")


def test_go_version_failure_degrades_with_flag(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(helper, "find_go", lambda: "go")
    monkeypatch.setattr(subprocess, "run", _run_result(1, "", "boom"))
    with pytest.raises(PreflightError):
        helper.preflight(tmp_path, allow_degraded=False)
    out = helper.preflight(tmp_path, allow_degraded=True)
    assert out.binary is None and out.reason == helper.DEGRADED_REASON
    assert "DEGRADED:" in capsys.readouterr().err


def test_go_version_probe_is_hermetic(monkeypatch):
    seen = {}

    def fake_run(cmd, **kw):
        seen.update(kw)
        return subprocess.CompletedProcess(cmd, 0, "go1.26.2\n", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setenv("GOFLAGS", "-mod=mod")
    assert helper.go_version("go") == (1, 26, 2)
    assert seen["env"]["GOTOOLCHAIN"] == "local" and seen["env"]["GOFLAGS"] == ""
    assert seen["cwd"] is not None and Path(seen["cwd"]).resolve() != Path.cwd().resolve()
    assert Path(seen["cwd"]).resolve().parent == Path(tempfile.gettempdir()).resolve()


def test_partial_degrade_exact_reason_and_stderr(tmp_path, monkeypatch, capsys):
    _write(tmp_path, "svc/go.mod", "module s\n\ngo 1.99\n")
    _write(tmp_path, "old/go.mod", "module o\n\ngo 1.98\n")
    _write(tmp_path, "ok/go.mod", "module k\n\ngo 1.21\n")
    _fake_go(monkeypatch, (1, 26, 2))
    out = helper.preflight(tmp_path, allow_degraded=True)
    expected = ("Go modules analysed without the helper (need a newer Go): old, svc; "
                "their findings are marked REVIEW.")
    assert out.degraded_dirs == ["old", "svc"] and out.reason == expected
    assert out.binary is not None
    assert f"DEGRADED: {expected}" in capsys.readouterr().err


def test_no_go_degraded_prints_to_stderr(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(helper, "find_go", lambda: None)
    helper.preflight(tmp_path, allow_degraded=True)
    assert f"DEGRADED: {helper.DEGRADED_REASON}" in capsys.readouterr().err


def test_run_facts_schema_mismatch(tmp_path, monkeypatch):
    def fake_run(cmd, **kw):
        if cmd[1:3] == ["env", "-json"]:
            return subprocess.CompletedProcess(cmd, 0, "{}", "")
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"schema_version": 7}), "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    out = helper.PreflightOutcome(Path("go-ir"), "go", [], None)
    with pytest.raises(PreflightError, match="schema mismatch"):
        helper.run_facts(out, tmp_path)


def test_run_facts_env_failure_warns_and_uses_target_cwd(tmp_path, monkeypatch, capsys):
    seen = {}

    def fake_run(cmd, **kw):
        if cmd[1:3] == ["env", "-json"]:
            seen["env_kw"] = kw
            return subprocess.CompletedProcess(cmd, 1, "", "no go env")
        seen["facts_kw"] = kw
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"schema_version": 4}), "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    out = helper.PreflightOutcome(Path("go-ir"), "go", [], None)
    helper.run_facts(out, tmp_path)
    assert "go env -json" in capsys.readouterr().err
    assert seen["facts_kw"]["cwd"] == tmp_path
    assert seen["env_kw"]["env"]["GOTOOLCHAIN"] == "local" and seen["env_kw"]["cwd"] != tmp_path


def _plant(directory, name="go-ir"):
    directory.mkdir(parents=True, exist_ok=True)
    p = directory / (name + (".exe" if sys.platform == "win32" else ""))
    p.write_text("x")
    p.chmod(0o755)
    return p


def test_which_skips_cwd_copy_and_finds_path_copy(tmp_path, monkeypatch):
    cwd = tmp_path / "scanned"
    _plant(cwd)
    real = _plant(tmp_path / "bin")
    monkeypatch.chdir(cwd)
    monkeypatch.setenv("PATH", os.pathsep.join([str(cwd), str(tmp_path / "bin")]))
    got = helper._which("go-ir")
    assert got is not None and Path(got).resolve() == real.resolve()


def test_which_cwd_only_copy_is_none(tmp_path, monkeypatch):
    cwd = tmp_path / "scanned"
    _plant(cwd)
    monkeypatch.chdir(cwd)
    monkeypatch.setenv("PATH", str(cwd))
    assert helper._which("go-ir") is None
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    assert helper._which("go-ir") is None


def test_run_facts_relative_target_is_resolved(tmp_path, monkeypatch):
    (tmp_path / "sub" / "repo").mkdir(parents=True)
    monkeypatch.chdir(tmp_path)
    seen = {}

    def fake_run(cmd, **kw):
        if cmd[1:3] == ["env", "-json"]:
            return subprocess.CompletedProcess(cmd, 0, "{}", "")
        seen["cmd"], seen["kw"] = cmd, kw
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"schema_version": 4}), "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    helper.run_facts(helper.PreflightOutcome(Path("go-ir"), "go", [], None), Path("sub/repo"))
    root = seen["cmd"][seen["cmd"].index("--root") + 1]
    assert Path(root).is_absolute() and Path(root) == Path(seen["kw"]["cwd"])
    assert Path(root) == (tmp_path / "sub" / "repo").resolve()


def test_probe_schema_1_is_outdated(monkeypatch):
    monkeypatch.setattr(subprocess, "run", _run_result(0, json.dumps({"ok": True, "schema_version": 1})))
    with pytest.raises(PreflightError, match=r"outdated \(schema 1, expected 4\)"):
        helper.probe(Path("go-ir"))


def test_probe_schema_3_helper_is_outdated(monkeypatch):
    # a helper that predates the alloc class would silently miss GO-RES-004: the schema bump reports it
    monkeypatch.setattr(subprocess, "run", _run_result(0, json.dumps({"ok": True, "schema_version": 3})))
    with pytest.raises(PreflightError, match=r"outdated \(schema 3, expected 4\)"):
        helper.probe(Path("go-ir"))


def test_run_facts_schema_1_document_is_a_mismatch(tmp_path, monkeypatch):
    def fake_run(cmd, **kw):
        if cmd[1:3] == ["env", "-json"]:
            return subprocess.CompletedProcess(cmd, 0, "{}", "")
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"schema_version": 1}), "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    out = helper.PreflightOutcome(Path("go-ir"), "go", [], None)
    with pytest.raises(PreflightError, match="facts schema mismatch"):
        helper.run_facts(out, tmp_path)


def _taint_seconds_arg(tmp_path, monkeypatch, value):
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        if cmd[1:3] == ["env", "-json"]:
            return subprocess.CompletedProcess(cmd, 0, "{}", "")
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"schema_version": 4}), "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    if value is None:
        monkeypatch.delenv(helper.TAINT_SECONDS_ENV, raising=False)
    else:
        monkeypatch.setenv(helper.TAINT_SECONDS_ENV, value)
    helper.run_facts(helper.PreflightOutcome(Path("go-ir"), "go", [], None), tmp_path)
    cmd = calls[-1]
    return cmd[cmd.index("--taint-seconds") + 1]


@pytest.mark.parametrize("value, expected, warns", [
    (None, "300", False),   # unset: the default, silently
    ("", "300", True),
    ("x", "300", True),
    ("-1", "300", True),
    ("1.5", "300", True),
    ("60 ", "300", True),
    ("0", "0", False),      # unlimited
    ("60", "60", False),
    ("99999999999999999999", "10000000", False),  # clamped, never overflows the helper's int
])
def test_run_facts_passes_the_taint_budget(tmp_path, monkeypatch, capsys, value, expected, warns):
    assert _taint_seconds_arg(tmp_path, monkeypatch, value) == expected
    err = capsys.readouterr().err
    assert (helper.TAINT_SECONDS_ENV in err) is warns
