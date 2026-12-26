"""Paths written in scanned code never reach the filesystem when they lead to a network or a device, or out of the
scan root."""
from __future__ import annotations

import os

import pytest
from fs_standin import Standin


@pytest.fixture
def standin(monkeypatch, tmp_path):
    return Standin(monkeypatch, tmp_path / "scan")


def test_standin_blocks_a_local_path_outside_the_allowed_folders(standin, tmp_path):
    outside = tmp_path / "outside-probe"                   # harmless: a local path that is simply not allowed
    for call in (lambda: os.stat(outside), outside.stat, outside.resolve, lambda: open(outside),
                 lambda: os.scandir(outside), lambda: os.path.realpath(outside), outside.read_text,
                 lambda: os.path.isfile(outside), lambda: os.path.isdir(outside), outside.is_file, outside.is_dir,
                 outside.exists, lambda: os.lstat(outside)):
        with pytest.raises(PermissionError):
            call()
    assert len(standin.calls) == 13
    assert all(path == str(outside) for _name, path in standin.calls)
