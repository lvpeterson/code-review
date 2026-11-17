from pathlib import Path
import pytest
from checks.jsengine import helper


def test_node_major_parses_version(monkeypatch):
    monkeypatch.setattr(helper, "_run", lambda cmd, **kw: (0, "v24.19.0\n", ""))
    assert helper.node_major(Path("node")) == 24


def test_preflight_without_node_raises_with_install_steps(monkeypatch, tmp_path):
    monkeypatch.setattr(helper, "find_node", lambda: None)
    with pytest.raises(helper.JsPreflightError) as ex:
        helper.preflight(tmp_path, allow_degraded=False)
    assert str(ex.value).startswith("error: JavaScript/TypeScript code detected but the TypeScript helper is not available.")
    assert "npm ci --omit=dev" in str(ex.value) and "--allow-degraded" in str(ex.value)


def test_preflight_degraded_returns_none(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(helper, "find_node", lambda: None)
    assert helper.preflight(tmp_path, allow_degraded=True) is None
    assert "DEGRADED:" in capsys.readouterr().err


def test_old_node_counts_as_unavailable(monkeypatch, tmp_path):
    monkeypatch.setattr(helper, "find_node", lambda: Path("node"))
    monkeypatch.setattr(helper, "node_major", lambda n: 16)
    with pytest.raises(helper.JsPreflightError):
        helper.preflight(tmp_path, allow_degraded=False)


def test_probe_rejects_other_schema(monkeypatch):
    monkeypatch.setattr(helper, "_run", lambda cmd, **kw: (0, '{"ok": true, "schema": 99}', ""))
    with pytest.raises(helper.JsPreflightError, match="schema 99"):
        helper.probe(Path("node"))


def test_install_instructions_per_platform():
    assert "winget install OpenJS.NodeJS.LTS" in helper.install_instructions("win32")
    linux = helper.install_instructions("linux")
    assert "sudo apt install nodejs npm" in linux and "sudo dnf install nodejs npm" in linux
    assert "https://nodejs.org/" in linux


@pytest.mark.requires_node
def test_real_probe(ts_helper):
    data = helper.probe(ts_helper)
    assert data["ok"] is True and data["schema"] == 1 and data["typescript"] == "5.6.3"
