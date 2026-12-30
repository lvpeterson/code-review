"""PHP is never silently left out: LANG-COV-001 and the notes say what was not checked."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from checks.php import coverage, files
from enumerator import enumerate_target

ROOT = Path(__file__).resolve().parents[1]
CONTROLLER = "<?php\nclass U { function show($r) { DB::select('select * from u where id=' . $_GET['id']); } }\n"


def _write(root, rel, content):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _cov(results):
    return [(r, f) for r in results for f in r.findings if f.check_id == "LANG-COV-001"]


def _laravel(root):
    _write(root, "composer.json", json.dumps({"require": {"php": "^8.2", "laravel/framework": "^12.0"}}))
    _write(root, "routes/web.php", "<?php\nRoute::get('/u/{id}', [U::class, 'show']);\n")
    _write(root, "app/Http/Controllers/U.php", CONTROLLER)


@pytest.mark.parametrize("extra", ["", "<?php $t = random_bytes(16);\n"])
def test_app_says_what_was_not_checked(tmp_path, extra):
    _laravel(tmp_path)
    if extra:
        _write(tmp_path, "app/Token.php", extra)
    ((result, f),) = _cov(enumerate_target(tmp_path))
    assert (result.language, result.framework) == ("php", "code")
    assert (f.severity, f.confidence, f.file, f.line) == ("medium", "REVIEW", "composer.json", 1)
    assert f"{3 if extra else 2} PHP files (uses Laravel)" in f.description
    for text in ("routes", "login and permission checks", "SQL", "uploads", "Composer dependencies"):
        assert text in f.description
    assert f.owasp


@pytest.mark.parametrize("name, content, php", [
    ("A.PHP", "<?php\n", True), ("a.phtml", "<b>x</b>", True), ("a.php5", "<?php\n", True),
    ("tool", "#!/usr/bin/env php\n<?php echo 1;\n", True), ("tool", "#!/usr/bin/php8.3\n<?php\n", True),
    ("tool", "#!/bin/sh\necho php\n", False), ("LICENSE", "for php\n", False),
    ("a.inc", "<?php $a = 1;\n", True), ("a.inc", "<? $a = 1;\n", True), ("a.inc", "mov ax, bx\n", False),
    ("a.inc", "<?//x\n", True), ("foo.module", "<?php\n", True), ("go.module", "x\n", False),
    ("a.inc", '<?xml version="1.0"?>\n', False), ("vendor/x/a.php", "<?php\n", False),
    ("node_modules/x/a.php", "<?php\n", False), ("composer.json", "{}", True), ("a.txt", "<?php\n", False),
])
def test_what_counts_as_php(tmp_path, name, content, php):
    _write(tmp_path, name, content)
    assert bool(_cov(enumerate_target(tmp_path))) == php


def test_php_in_a_skipped_folder_is_detected_and_noted(tmp_path):
    _write(tmp_path, "build/page.php", "<?php echo $_GET['a'];\n")
    ((result, f),) = _cov(enumerate_target(tmp_path))
    assert "no PHP file was checked" in f.description and f.title.endswith("not checked")
    (note,) = [n for n in result.notes if "bin, build, dist or target" in n]
    assert "(1)" in note and "page.php" in note


def test_project_below_a_folder_named_build_is_read(tmp_path):
    root = tmp_path / "build" / "app"
    _write(root, "a.php", "<?php\nmd5($password);\n")
    results = enumerate_target(root)
    assert "1 PHP file:" in _cov(results)[0][1].description
    assert "PHP-006" in {f.check_id for r in results for f in r.findings}


@pytest.mark.parametrize("text", ["{", "[]", "3", "null", '{"require": []}', '{"require": {"a": 1}, "require-dev": 4}',
                                  "[" * 100000])
def test_odd_composer_json_does_not_stop_the_scan(tmp_path, text):
    _write(tmp_path, "composer.json", text)
    _write(tmp_path, "a.php", "<?php\n")
    assert len(_cov(enumerate_target(tmp_path))) == 1


def test_framework_names(tmp_path):
    _write(tmp_path, "api/composer.json", '{"require": {"Symfony/Framework-Bundle": "7.*"}}')
    _write(tmp_path, "blog/wp-config.php", "<?php\n")
    assert coverage.frameworks(files.collect(tmp_path)) == ["Symfony", "WordPress"]


def test_forced_scans(tmp_path):
    _laravel(tmp_path)
    ((_, f),) = _cov(enumerate_target(tmp_path, force_language="php"))
    assert "followed within and across functions and files" in f.description
    ((_, f),) = _cov(enumerate_target(tmp_path, force_language="php", force_framework="laravel"))
    assert "no analyzer exists for the framework 'laravel'" in f.description and f.file == "composer.json"
    empty = tmp_path / "empty"
    empty.mkdir()
    assert len(_cov(enumerate_target(empty, force_language="php"))) == 1


def test_finding_does_not_claim_crypto_rules_that_did_not_run(tmp_path):
    """--language php runs php / code only, so the finding may point to the crypto section but not say that it ran."""
    _write(tmp_path, "a.php", "<?php\n$h = md5($password);\n")
    forced = enumerate_target(tmp_path, force_language="php")
    full = enumerate_target(tmp_path)
    ids = [{f.check_id for r in results for f in r.findings} for results in (forced, full)]
    assert "PHP-006" not in ids[0] and "PHP-006" in ids[1]
    for results in (forced, full):
        ((_, f),) = _cov(results)
        assert "cryptography" not in f.title
        assert "in a full scan the cryptography rules (section crypto / php)" in f.description


def test_fail_on_medium_fails(tmp_path):
    _laravel(tmp_path)
    run = subprocess.run([sys.executable, "main.py", str(tmp_path), "--fail-on", "medium"], cwd=ROOT,
                         capture_output=True, text=True, encoding="utf-8")
    assert run.returncode == 1 and "LANG-COV-001" in run.stdout


def test_file_that_cannot_be_opened_is_noted(tmp_path, monkeypatch):
    path = _write(tmp_path, "a.php", "<?php\n")
    real = open

    def refuse(p, *a, **k):
        if Path(p) == path:
            raise PermissionError(13, "no")
        return real(p, *a, **k)
    monkeypatch.setattr(files, "open", refuse, raising=False)
    ((result, _),) = _cov(enumerate_target(tmp_path))
    assert any("a.php (could not be opened)" in n for n in result.notes)
