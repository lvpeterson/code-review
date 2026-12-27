"""The scanner never runs git in a scanned project: that project's own .git settings can run commands."""
import hashlib
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from checks import repo_files

NUL = "NUL" if os.name == "nt" else "/dev/null"


def _entry(name: str, mode: int = 0o100644, flags: int = 0, extra: bytes = b"") -> bytes:
    raw = name.encode()
    body = struct.pack(">10I", 0, 0, 0, 0, 0, 0, mode, 0, 0, 0) + b"\1" * 20
    body += struct.pack(">H", flags | min(len(raw), 0xFFF)) + extra + raw
    return body + b"\0" * (8 - len(body) % 8)


def _index(names=(), version=2, count=None, tail=b"", entries=None) -> bytes:
    body = b"".join(entries if entries is not None else [_entry(n) for n in names])
    n = count if count is not None else len(entries if entries is not None else names)
    data = struct.pack(">4sII", b"DIRC", version, n) + body + tail
    return data + hashlib.sha1(data).digest()


def _repo(root: Path, index: bytes | None) -> Path:
    (root / ".git").mkdir()
    if index is not None:
        (root / ".git" / "index").write_bytes(index)
    (root / ".env").write_text("A=1")
    (root / "id_rsa").write_text("key")
    return root


def _by_file(root):
    return {f.file: f for f in repo_files.scan_project(root)}


@pytest.fixture(autouse=True)
def _no_programs(monkeypatch, request):
    if "real_git" in request.keywords:
        return
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail(f"started {a}"))


def test_tracked_and_untracked_files_are_told_apart(tmp_path):
    found = _by_file(_repo(tmp_path, _index([".env", "src/a.py"])))
    assert found[".env"].severity == "medium" and "tracked in git --" in found[".env"].description
    assert found["id_rsa"].severity == "medium" and "not tracked by git" in found["id_rsa"].description


def test_version_3_extended_entry_and_optional_extension_are_read(tmp_path):
    entries = [_entry(".env", flags=0x4000, extra=b"\0\0")]
    tail = b"TREE" + struct.pack(">I", 3) + b"abc"
    found = _by_file(_repo(tmp_path, _index(version=3, entries=entries, tail=tail)))
    assert "tracked in git --" in found[".env"].description
    assert "not tracked by git" in found["id_rsa"].description


def test_name_that_is_not_utf8_is_not_dropped():
    entry = _entry("x").replace(b"x\0", b"\xff\0")
    assert len(repo_files._index_names(_index(entries=[entry])).pop()) == 1


def _flip(data: bytes) -> bytes:
    return data[:70] + bytes([data[70] ^ 1]) + data[71:]


UNREADABLE = {
    "missing": None,
    "empty": b"",
    "truncated": _index([".env"])[:40],
    "bad checksum": _flip(_index([".env"])),
    "version 4": _index([".env"], version=4),
    "count too high": _index([".env"], count=2),
    "count huge": _index([".env"], count=0xFFFFFFFF),
    "split index": _index([".env"], tail=b"link" + struct.pack(">I", 20) + b"\1" * 20),
    "sparse index": _index([".env"], tail=b"sdir" + struct.pack(">I", 0)),
    "bad extension size": _index([".env"], tail=b"TREE" + struct.pack(">I", 99)),
    "v2 extended flag": _index(entries=[_entry(".env", flags=0x4000, extra=b"\0\0")]),
}


@pytest.mark.parametrize("name", UNREADABLE)
def test_unreadable_index_keeps_the_higher_severity_and_says_so(tmp_path, name):
    found = _by_file(_repo(tmp_path, UNREADABLE[name]))
    for file, sev in ((".env", "medium"), ("id_rsa", "high")):
        assert found[file].severity == sev
        assert "could not be read" in found[file].description
        assert "not a git checkout" not in found[file].description


@pytest.mark.parametrize("limit", ["_MAX_INDEX_BYTES", "_MAX_INDEX_ENTRIES"])
def test_index_over_a_limit_is_unknown(tmp_path, monkeypatch, limit):
    monkeypatch.setattr(repo_files, limit, 1)
    found = _by_file(_repo(tmp_path, _index([".env", "a"])))
    assert "could not be read" in found[".env"].description


def test_git_file_pointing_elsewhere_is_not_followed(tmp_path):
    other, root = tmp_path / "other", tmp_path / "root"
    other.mkdir(), root.mkdir()
    (other / "index").write_bytes(_index([".env", "id_rsa"]))
    (root / ".git").write_text(f"gitdir: {other}")
    (root / ".env").write_text("A=1")
    assert "could not be read" in _by_file(root)[".env"].description


def test_folder_without_git_is_not_a_checkout(tmp_path):
    (tmp_path / ".env").write_text("A=1")
    assert "not a git checkout" in _by_file(tmp_path)[".env"].description


# -- against the real git program, on repositories these tests make ----------

def _git(root, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=NUL, GIT_CONFIG_NOSYSTEM="1")
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, env=env)


needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


@needs_git
@pytest.mark.real_git
def test_index_written_by_git_is_read(tmp_path):
    (tmp_path / "sub").mkdir()
    long = "sub/" + "x" * 90 + ".txt"
    for n in (".env", long, "sub/é.txt"):
        (tmp_path / n).write_text("1")
    (tmp_path / "id_rsa").write_text("key")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", ".env", "sub")
    _git(tmp_path, "update-index", "--index-version", "2")
    assert repo_files._tracked(tmp_path) == {".env", long, "sub/é.txt"}


@needs_git
@pytest.mark.real_git
def test_command_in_the_projects_git_settings_never_runs(tmp_path):
    root, marker = tmp_path / "root", tmp_path / "marker"
    root.mkdir()
    (root / ".env").write_text("A=1")
    _git(root, "init", "-q")
    _git(root, "add", ".env")
    hook = tmp_path / "hook.py"
    hook.write_text(f"open({marker.as_posix()!r}, 'w').write('ran')\n")
    _git(root, "config", "core.fsmonitor", f'"{Path(sys.executable).as_posix()}" "{hook.as_posix()}"')
    _git(root, "update-index", "--fsmonitor")
    # The trap works: git itself does run the command.
    _git(root, "status")
    assert marker.exists()
    marker.unlink()
    found = _by_file(root)
    assert not marker.exists()
    assert "tracked in git --" in found[".env"].description
