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
    "app.py", "templates/a.html", "C.java", "app.js", "a.ts", "b.mjs", "b.cjs", "b.mts", "b.cts",
    "app.rb", "index.php", "main.go", "C.cs", "a.csproj",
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


GO = "package main\nfunc main() {}\n"
WIDE = "x = 1\ny = 2\n".encode("utf-16")
APP = {"app.py": FLASK}


@pytest.mark.parametrize("files, name", [
    ({"main.go": GO, "go.mod": "module m\n"}, "internal/build/h.go"),
    ({"main.go": GO}, "target/h.go"),
    ({"A.cs": "class A {}\n"}, "dist/B.cs"),
    ({"q.sql": "SELECT 1;\n"}, "vendor/a.pks"),
    ({"C.java": "class C {}\n"}, "src/main/resources/application.properties"),
    ({"C.java": "class C {}\n"}, "application-prod.yml"),
    ({"C.java": "class C {}\n"}, "application.yaml"),
    ({"A.csproj": "<Project Sdk=\"Microsoft.NET.Sdk.Web\"></Project>\n", "A.cs": "class A {}\n"}, "appsettings.Production.json"),
    ({"index.php": "<?php\n"}, ".env.production"),
    ({"main.go": GO, "go.mod": "module m\n"}, "go.sum"),
])
def test_what_a_reader_reads_is_swept(tmp_path, files, name):
    make(tmp_path, {**files, name: WIDE if name.split(".")[-1] not in ("pks",) else b"\xff\xfe\x00\x00" + WIDE})
    assert unread(enumerate_target(tmp_path, allow_degraded=True)) == [name]


@pytest.mark.parametrize("suffix", [".inc", ".module", ".install", ".theme", ".profile", ".engine"])
def test_php_by_tag(tmp_path, suffix):
    make(tmp_path, {"index.php": "<?php echo 1;\n", "db" + suffix: "<?php\n$a = 1;\n".encode("utf-16"),
                    "asm" + suffix: "mov ax, 1\n".encode("utf-16")})
    assert unread(enumerate_target(tmp_path)) == ["db" + suffix]


@pytest.mark.parametrize("name, text", [
    ("deploy", "#!/bin/sh\necho 1\n"), ("run", "#!/usr/bin/env bash\necho 1\n"),
    ("console", "#!/usr/bin/env php\n<?php\n"),
    ("policy.json", '{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}'),
])
def test_told_by_content(tmp_path, name, text):
    make(tmp_path, {**APP, name: text.encode("utf-16"), "LICENSE": WIDE, "data.json": WIDE})
    assert unread(enumerate_target(tmp_path)) == [name]


def cannot_list(monkeypatch, name, error=PermissionError(13, "denied")):
    real = os.scandir

    def scandir(path="."):
        if os.path.basename(os.fspath(path)) == name:
            raise type(error)(error.errno, error.strerror, os.fspath(path))
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)


@pytest.mark.parametrize("name", ["more", "sub/more"])
def test_a_folder_that_cannot_be_listed(tmp_path, monkeypatch, name):
    make(tmp_path, {**APP, name + "/a.py": "x = 1\n"})
    cannot_list(monkeypatch, "more")
    results = enumerate_target(tmp_path)
    assert unread(results) == [name]
    finding = next(f for r in results for f in r.findings if f.check_id == "SCAN-READ-001")
    assert "could not be opened; nothing in it was checked" in finding.description
    assert not any(r.failed for r in results)


@pytest.mark.parametrize("name, error", [
    ("node_modules", PermissionError(13, "denied")), (".venv", PermissionError(13, "denied")),
    ("more", FileNotFoundError(2, "gone")),
])
def test_folders_that_are_not_reported(tmp_path, monkeypatch, name, error):
    make(tmp_path, {**APP, name + "/a.py": "x = 1\n"})
    cannot_list(monkeypatch, name, error)
    assert unread(enumerate_target(tmp_path)) == []


def test_healthy_readers_folders_and_names(tmp_path):
    make(tmp_path, {
        **APP, "main.go": GO, "go.mod": "module m\n", "A.cs": "class A {}\n", "C.java": "class C {}\n",
        "index.php": "<?php\n", "application.properties": "a=b\n", "a.inc": "mov ax, 1\n", "bin/tool": "#!/bin/sh\n",
        "LICENSE": "text\n", "blob": bytes(range(256)) * 8, "build/a.py": WIDE, "build/a.js": WIDE,
        "vendor/a.go": WIDE, "node_modules/a.cs": WIDE, "obj/a.cs": WIDE,
    })
    assert unread(enumerate_target(tmp_path, allow_degraded=True)) == []


def test_every_reader_list_is_in_the_sweep():
    """A name added to a reader's list must be swept too."""
    from checks.dnl import project, rules_integrity, templates as dnl_templates
    from checks.iam_policy import POLICY_FILE_SUFFIXES
    from checks.php import files as php
    from checks.py.templates import TEMPLATE_EXTS
    from checks.shell import SHELL_EXTENSIONS
    from checks.sqlcode.files import SQL_EXTENSIONS
    from core import unread as sweep

    def lacking(names, *languages):
        have = set(sweep._SOURCE)
        for language in languages:
            have |= set(sweep._EXTRA[language])
        return sorted(n for n in names if n not in have and os.path.splitext(n)[1] not in have)

    assert lacking(php.EXTENSIONS | php._WITH_TAG, "php") == []
    assert lacking(SQL_EXTENSIONS, "sql") == []
    assert lacking(SHELL_EXTENSIONS) == []
    assert lacking(tf_graph.TF_EXTENSIONS) == []
    assert lacking(TEMPLATE_EXTS, "python") == []
    assert lacking(POLICY_FILE_SUFFIXES, "iam_policy") == []
    assert lacking([*rules_integrity.EXTS, *dnl_templates.TEMPLATE_EXT, *project._PROJ_LANG,
                    *project._LANG_EXT.values()], "dotnet") == []
