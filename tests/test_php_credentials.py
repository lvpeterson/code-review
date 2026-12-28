"""Credential and crypto rules on every PHP project, once each, in bounded time."""
import time

import pytest

from checks.php import credentials, files
from core.owasp_isr import isr_for
from enumerator import enumerate_target


def _write(root, rel, content):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _all(results, prefix=""):
    return [(r.language, f.check_id, f.line) for r in results for f in r.findings if f.check_id.startswith(prefix)]


def _secrets(text, file="config/app.php"):
    return [(f.check_id, f.line, f.severity, f.confidence) for f in credentials.scan_php_text("<?php\n" + text, file)]


def test_crypto_rules_run_without_a_trigger_word(tmp_path):
    _write(tmp_path, "a.php", "<?php\n$h = md5($password);\n$token = uniqid();\n"
                              "curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);\n")
    assert {("crypto", "PHP-006", 2), ("crypto", "PHP-001", 3), ("crypto", "PHP-012", 4)} <= \
        set(_all(enumerate_target(tmp_path), "PHP-"))


def test_each_credential_once(tmp_path):
    _write(tmp_path, "a.php", "<?php\n$t = random_bytes(4);\n$dbPassword = 'Sup3rS3cretValue';\n")
    assert _all(enumerate_target(tmp_path), "SECRET-") == [("php", "SECRET-005", 3)]
    assert _all(enumerate_target(tmp_path, force_language="crypto"), "SECRET-") == [("crypto", "SECRET-005", 3)]


def test_env_files(tmp_path):
    _write(tmp_path, "a.php", "<?php\n")
    _write(tmp_path, ".env", "# DB_PASSWORD=Commented1\nDB_PASSWORD=Sup3rS3cretValue\nMAIL_PASSWORD=null\n"
                             "REDIS_PASSWORD=secret\n")
    _write(tmp_path, ".env.example", "DB_PASSWORD=Sup3rS3cretValue\n")
    got = [(f.check_id, f.file, f.line) for r in enumerate_target(tmp_path) for f in r.findings
           if f.check_id.startswith("SECRET-")]
    assert sorted(got) == [("SECRET-005", ".env", 2), ("SECRET-006", ".env", 4)]


@pytest.mark.parametrize("line", [
    "'password' => 'hashed',", "'token' => 'encrypted',", "'password' => 'required',",
    "'password' => 'required|string|min:8|confirmed',", "'api_token' => 'nullable|exists:tokens,id',",
    "'password' => ['required', 'min:8'],", "'password' => env('DB_PASSWORD'),", "'password' => env('DB_PASSWORD', ''),",
])
def test_ordinary_code_is_quiet(line):
    assert _secrets(line) == []


def test_translations_are_quiet_but_not_blind():
    text = "'password' => 'The provided password is incorrect.',\n'password' => 'Password',\n'api_key' => 'Xk29fjQ81mZp',\n"
    assert [(i, n) for i, n, *_ in _secrets(text, "resources/lang/en/auth.php")] == [("SECRET-005", 4)]
    assert [n for _, n, *_ in _secrets(text)] == [2, 3, 4]


@pytest.mark.parametrize("line, expected", [
    ("'password' => 'admin123',", ("SECRET-006", 2, "high", None)),
    ("'password' => 'secret',", ("SECRET-006", 2, "high", None)),
    ("'password' => 'password',", ("SECRET-006", 2, "medium", "REVIEW")),
    ("$password = 'password';", ("SECRET-006", 2, "high", None)),
    ("'password' => 'Sup3rS3cret',", ("SECRET-005", 2, "medium", "REVIEW")),
    ("'password' => 'required!2024',", ("SECRET-005", 2, "medium", "REVIEW")),
    ("$a = ['password' => 'hashed']; $password = 'admin123';", ("SECRET-006", 2, "high", None)),
    ("['password' => 'password', 'root_password' => 'toor']", ("SECRET-006", 2, "high", None)),
    ("$k = 'AKIAABCDEFGHIJKLMNOP'; $r = ['password' => 'hashed'];", ("SECRET-001", 2, "high", None)),
])
def test_real_credentials_are_kept(line, expected):
    assert expected in _secrets(line)


def test_long_words_and_lines_are_bounded_and_noted(tmp_path):
    _write(tmp_path, "word.php", "<?php\n$x = '" + "a" * 200_000 + "';\n$password = 'Sup3rS3cret';\n")
    _write(tmp_path, "line.php", "<?php\n" + "md5(a) " * 20_000 + "\n$password = 'Sup3rS3cret';\n")
    _write(tmp_path, "value.php", "<?php\n$password = '" + "b9" * 400 + "';\n")
    start = time.perf_counter()
    results = enumerate_target(tmp_path)
    assert time.perf_counter() - start < 20
    got = sorted((f.file, f.line) for r in results for f in r.findings if f.check_id == "SECRET-005")
    assert got == [("line.php", 3), ("value.php", 2), ("word.php", 3)]
    (note,) = [n for r in results for n in r.notes if "not read in full" in n]
    assert "line.php" in note and "value.php" not in note


def test_large_file_is_noted(tmp_path):
    _write(tmp_path, "a.php", "<?php\n" + "// x\n" * (files.MAX_BYTES // 5) + "$password = 'Sup3rS3cret';\n")
    assert any("a.php (larger than 2 MB" in n for r in enumerate_target(tmp_path) for n in r.notes)


def test_isr_label_is_only_for_the_crypto_rules():
    assert all(isr_for(f"PHP-{n:03d}") for n in range(1, 16))
    assert isr_for("PHP-001").startswith("ISR05")
    assert isr_for("PHP-INJ-001") is None
