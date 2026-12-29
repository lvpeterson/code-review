"""Files and Terraform that cannot be read must not leave a scan looking clean."""
from __future__ import annotations

import builtins
import io
import os

import pytest

from checks import tf_graph
from enumerator import enumerate_target

FLASK = "from flask import Flask\napp = Flask(__name__)\n"
TF = 'locals {\n  a = 1\n}\n'
LAMBDA_TF = 'resource "aws_lambda_function" "f" {\n  handler = "app.handler"\n  filename = "f.zip"\n}\n'
LAMBDA_PY = "import os\ndef handler(event, context):\n    os.system(event['c'])\n"


def make(root, files):
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
    return root


def unread(results):
    return sorted(f.file.replace("\\", "/") for r in results for f in r.findings if f.check_id == "SCAN-READ-001")


@pytest.mark.parametrize("name", [
    "app.py", "templates/a.html", "C.java", "app.js", "a.ts", "app.rb", "index.php", "main.go", "C.cs", "a.csproj",
    "main.tf", "a.sh", ".gitlab-ci.yml",
])
def test_utf16_file_is_reported(tmp_path, name):
    other = {"templates/a.html": {"app.py": FLASK}}.get(name, {})
    make(tmp_path, {**other, name: "x = 1\ny = 2\n".encode("utf-16")})
    results = enumerate_target(tmp_path, allow_degraded=True)
    assert unread(results) == [name]
    finding = next(f for r in results for f in r.findings if f.check_id == "SCAN-READ-001")
    assert (finding.severity, finding.confidence, finding.line) == ("medium", "REVIEW", 1)
    assert "UTF-16" in finding.description and "not checked" in finding.description
    assert not any(r.failed for r in results)


@pytest.mark.parametrize("data", [
    "x = 1\ny = 2\n".encode("utf-16-le"), "x = 1\ny = 2\n".encode("utf-16-be"), "x = 1\n".encode("utf-32"),
    "x = 1\ny = 2\n".encode("utf-32-le"),
])
def test_other_wide_encodings_are_reported(tmp_path, data):
    make(tmp_path, {"app.py": data})
    assert unread(enumerate_target(tmp_path)) == ["app.py"]


def test_private_key_in_utf16_is_reported(tmp_path):
    make(tmp_path, {"main.tf": TF, "k.pem": "-----BEGIN PRIVATE KEY-----\n".encode("utf-16")})
    assert unread(enumerate_target(tmp_path)) == ["k.pem"]


@pytest.mark.parametrize("name", ["app.py", "a.sql", "main.tf"])
def test_file_that_cannot_be_opened_is_reported(tmp_path, monkeypatch, name):
    make(tmp_path, {name: "x = 1\n"})
    real = io.open

    def refuse(file, *args, **kwargs):
        if isinstance(file, (str, os.PathLike)) and os.path.basename(file) == name:
            raise PermissionError(13, "denied")
        return real(file, *args, **kwargs)

    monkeypatch.setattr(io, "open", refuse)
    monkeypatch.setattr(builtins, "open", refuse)
    results = enumerate_target(tmp_path)
    assert unread(results) == [name]
    assert "could not be opened" in next(f.description for r in results for f in r.findings
                                         if f.check_id == "SCAN-READ-001")


def test_what_is_not_reported(tmp_path):
    utf16 = "x = 1\n".encode("utf-16")
    make(tmp_path, {
        "app.py": FLASK.encode() + "# caf\u00e9\n".encode("latin-1"),
        "a.sql": "SELECT 1;\nGO\n".encode("utf-16"),       # the SQL reader decodes it
        "requirements.txt": "flask\n".encode("utf-16"),    # so does the manifest reader
        "video.ts": b"G\x00\x00\x10" + bytes(range(256)) * 8,
        "node_modules/a.js": utf16, ".venv/a.py": utf16, "env2/pyvenv.cfg": "home = x\n", "env2/a.py": utf16,
        "data.json": utf16, "notes.xml": utf16, "logo.png": b"\x89PNG\x00\x00\x00", "empty.py": "",
    })
    assert unread(enumerate_target(tmp_path)) == []


def test_forced_language_reports_only_its_own_files(tmp_path):
    utf16 = "x = 1\n".encode("utf-16")
    make(tmp_path, {"app.py": utf16, "a.js": utf16})
    assert unread(enumerate_target(tmp_path, force_language="python")) == ["app.py"]


def test_nothing_detected_still_reports_a_policy_file(tmp_path):
    make(tmp_path, {"policy.json": '{"Statement": []}'.encode("utf-16")})
    assert unread(enumerate_target(tmp_path)) == ["policy.json"]


def test_a_link_out_of_the_target_is_not_followed(tmp_path):
    make(tmp_path, {"out/a.py": "x = 1\n".encode("utf-16"), "scan/app.py": FLASK})
    try:
        os.symlink(tmp_path / "out" / "a.py", tmp_path / "scan" / "b.py")
    except OSError:
        pytest.skip("no symlinks here")
    assert unread(enumerate_target(tmp_path / "scan")) == []


def broken_terraform(monkeypatch, root):
    make(root, {"main.tf": LAMBDA_TF, "app.py": LAMBDA_PY})
    tf_graph.clear_cache()

    def boom(_root):
        raise ValueError("secret text")

    monkeypatch.setattr(tf_graph, "load", boom)
    monkeypatch.setattr("core.failures.RERAISE", False)


@pytest.mark.parametrize("language", [None, "python"])
def test_unread_terraform_is_one_failed_part(tmp_path, monkeypatch, language):
    broken_terraform(monkeypatch, tmp_path)
    results = enumerate_target(tmp_path, force_language=language)
    failed = [r for r in results if r.failed]
    assert len(failed) == 1
    for text in (failed[0].failed, failed[0].notes[0], failed[0].findings[0].description):
        assert "Lambda triggers and execution roles" in text and "route paths taken from Terraform" in text
        assert "secret text" not in text
    assert any(f.check_id.startswith("LMB-") for r in results for f in r.findings)
