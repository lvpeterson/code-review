"""--sca on an untrusted project: the project must not choose the program that runs, hide its own vulnerabilities,
run code or name a server. No test starts osv-scanner; `ran` records how it would be started."""
import json
import os
import subprocess
from pathlib import Path

import pytest

from checks import sca

EXE = "osv-scanner.exe" if os.name == "nt" else "osv-scanner"


def _program(folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    p = folder / EXE
    p.write_text("")
    p.chmod(0o755)
    return p


@pytest.fixture
def root(tmp_path):
    (tmp_path / "repo").mkdir()
    return tmp_path / "repo"


@pytest.fixture
def ran(tmp_path, monkeypatch):
    calls = []

    def run(cmd, **kw):
        config = next(a.split("=", 1)[1] for a in cmd if a.startswith("--config="))
        calls.append({"cmd": cmd, "cwd": kw.get("cwd"), "config": Path(config).read_text(), "config_path": config})
        return subprocess.CompletedProcess(cmd, 0, run.out.pop(0) if run.out else '{"results": []}', "")
    run.out = []
    run.calls = calls
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    run.binary = _program(tmp_path / "bin")
    return run


# -- which program is started ------------------------------------------------

def test_program_in_the_current_folder_is_not_started(root, ran, tmp_path, monkeypatch):
    _program(root)
    monkeypatch.chdir(root)
    sca.run(root)
    assert Path(ran.calls[0]["cmd"][0]) == ran.binary


@pytest.mark.parametrize("path", [".", "", "tools", "{root}", "{root}/tools", "{cwd}"])
def test_untrusted_path_entry_is_skipped(root, ran, tmp_path, monkeypatch, path):
    cwd = tmp_path / "cwd"
    for d in (root, root / "tools", cwd, cwd / "tools"):
        _program(d)
    monkeypatch.chdir(cwd)
    monkeypatch.setenv("PATH", path.format(root=root, cwd=cwd))
    result = sca.run(root)
    assert ran.calls == []
    assert "isn't on PATH" in result.notes[0] and "no dependency vulnerabilities were checked" in result.notes[0]


def test_it_does_not_run_inside_the_project(root, ran):
    sca.run(root)
    cwd = Path(ran.calls[0]["cwd"])
    assert cwd.is_absolute() and not cwd.is_relative_to(root) and cwd != Path.cwd()


def test_a_relative_target_is_passed_as_a_full_path(root, ran, monkeypatch):
    monkeypatch.chdir(root.parent)
    sca.run(Path("repo"))
    assert Path(ran.calls[0]["cmd"][-1]) == root.resolve()


# -- what the project can influence ------------------------------------------

@pytest.mark.parametrize("offline", [False, True])
def test_every_attempt_carries_the_protections(root, ran, offline):
    ran.out += ["", ""]    # neither command form works
    result = sca.run(root, offline=offline)
    assert len(ran.calls) == 2
    for call in ran.calls:
        assert "--no-call-analysis=all" in call["cmd"] and "--no-ignore" in call["cmd"]
        assert {"--no-resolve", "--experimental-no-resolve"} & set(call["cmd"])
        assert call["config"] == "" and not Path(call["config_path"]).is_relative_to(root)
    assert result.findings == []
    [note] = result.notes
    assert "no dependency vulnerabilities were checked" in note and "too old" in note


def test_notes_say_what_was_not_checked(root, ran):
    notes = " ".join(sca.run(root).notes).lower()
    assert "indirect" in notes and "pom.xml" in notes


def test_a_settings_file_in_the_project_is_named_as_not_applied(root, ran):
    (root / "sub").mkdir()
    (root / "sub" / "osv-scanner.toml").write_text('[[IgnoredVulns]]\nid = "X"\n')
    notes = sca.run(root).notes
    assert any("sub/osv-scanner.toml" in n and "not applied" in n for n in notes)


def test_results_are_still_reported(root, ran):
    ran.out.append(json.dumps({"results": [{"source": {"path": str(root / "go.sum")}, "packages": [
        {"package": {"name": "p", "version": "1", "ecosystem": "Go"}, "vulnerabilities": [{"id": "GO-1"}]}]}]}))
    assert [f.check_id for f in sca.run(root).findings] == ["SCA-001"]
