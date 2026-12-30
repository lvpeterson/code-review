"""Credential and crypto rules on every PHP project, once each, in bounded time."""
import time

import pytest

from checks.php import credentials, files
from core.html_report import render_html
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


@pytest.mark.parametrize("line, found", [
    ('"password" => "Contrase\u00f1a",', False), ('"password" => "\u8bf7\u8f93\u5165\u5bc6\u7801",', False), ('"api_key" => "API\u30ad\u30fc",', False),
    ('"password" => "Passwort",', False), ('"password" => "Mot-de-passe",', False), ('"token" => "Token:",', False),
    ('"password" => "hunter22",', True), ('"password" => "Hunter22",', True), ('"password" => "correcthorse",', True),
    ('"password" => "Contrase\u00f1a1",', True), ('"password" => "S\u00f1cret!pw",', True), ('"api_key" => "XkQfjQmZpTbVw",', True),
    ('"api_key" => "XKQFJQMZPTBVW",', True), ('"password" => "Secret",', True),
    ('"password" => "Correct-Horse-Battery",', True), ('$password = "Contrase\u00f1a";', True),
])
def test_only_a_word_is_a_label_in_a_translation(line, found):
    assert bool(_secrets(line, "includes/i18n/es.php")) == found
    assert _secrets(line)                       # anywhere else each of them is reported


@pytest.mark.parametrize("line, found", [
    ('$addLoginTokens = "INSERT INTO login_tokens (user_id, token) VALUES (:u, :t)";', False),
    ('$removeOldCredentials = "DELETE FROM google WHERE user_id = :u";', False),
    ('$tokens = "SELECT token FROM t WHERE id = ?";', False),
    ("$u = curl_init($g . '/message?token=' . $g['appToken']);", False),
    ("$u = $a . '?email=' . $m . '&token=' . $t . '\">x</a>';", False),
    ('$password = "SELECTed4Pass";', True), ('$password = "UPDATE me 2024";', True), ('$password = "Update2024!";', True),
    ("$password = '.$ecret.99';", True), ("$q = \"UPDATE user SET password = 'hunter22' WHERE id = 1\";", True),
])
def test_statements_and_code_between_two_texts_are_no_secrets(line, found):
    assert bool(_secrets(line)) == found


@pytest.mark.parametrize("line, confidence", [
    ("$auth['db_ext']['column_name_password'] = 'password';", "REVIEW"), ("$passwordColumn = 'password';", "REVIEW"),
    ("'field_password' => 'pass',", "REVIEW"), ("$columnist_password = 'password';", None), ("$db_password = 'password';", None),
    ("$auth['column_name_password'] = 'admin123';", None),
])
def test_a_column_named_password_is_no_certain_default(line, confidence):
    assert [(i, c) for i, _, _, c in _secrets(line)] == [("SECRET-006", confidence)]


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


HOSTILE = {
    "word": "$x = '" + "a" * 200_000 + "';", "pwd dots": "pwd." * 50_000, "passwords": ("password" * 24 + " ") * 1000,
    "spaces": "password" + " " * 200_000, "word and spaces": ("password" + " " * 90) * 2000, "quotes": "'" * 200_000,
    "arrows": "'password' => " * 14_000, "pairs": "'password' => 'hashed', " * 8000, "md5": "md5(" * 50_000,
    "iv": "$" + "iv" * 100_000, "echo": "echo $a " * 25_000, "colons": "password:" * 20_000,
    "values": ("$a = '" + "b" * 190 + "';\n") * 2500, "names": ("$" + "b" * 190 + " = 'xxxxxx';\n") * 2400,
    "secret names": ("$" + "password" * 24 + " = 'xxxxxx';\n") * 2400,
    "define": "define('password'," * 11_000, "openssl": "openssl_encrypt(" + "(a)," * 50_000,
}


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_line_is_bounded_and_hides_nothing(tmp_path, name):
    _write(tmp_path, "a.php", "<?php\n" + HOSTILE[name] + "\n$password = 'Sup3rS3cret';\n")
    start = time.perf_counter()
    credentials.scan(tmp_path)
    assert time.perf_counter() - start < 10
    start = time.perf_counter()
    got = _all(enumerate_target(tmp_path), "SECRET-005")
    assert time.perf_counter() - start < 25     # the parser may take its own limit on broken input
    assert ("php", "SECRET-005", HOSTILE[name].count("\n") + 3) in got


def test_credentials_in_a_long_line_are_found(tmp_path):
    line = "$a = 1; " * 1230 + "$password = 'Sup3rS3cret'; $k = 'AKIAABCDEFGHIJKLMNOP'; // " + "x" * 5000
    assert {(i, n) for i, n, *_ in _secrets(line)} == {("SECRET-005", 2), ("SECRET-001", 2)}


@pytest.mark.parametrize("line, ids", [
    ("define('DB_PASSWORD', 'Sup3rS3cret');", ["SECRET-005"]), ('define( "DB_PASSWORD", "admin123" );', ["SECRET-006"]),
    ("$config['password'] = 'Sup3rS3cret';", ["SECRET-005"]), ("$e['password'] = 'Please enter a password';", []),
    ("define('DB_PASSWORD', getenv('DB_PASSWORD'));", []), ("// $password = 'Sup3rS3cret';", []),
    ("$s = ['password' => 'The ghp_" + "a1" * 18 + " key'];", ["SECRET-003"]),
])
def test_php_forms(line, ids):
    assert sorted(i for i, *_ in _secrets(line)) == ids


def test_token_in_a_translation_is_found():
    assert [i for i, *_ in _secrets("'token' => 'use ghp_" + "a1" * 18 + "',", "lang/en.php")] == ["SECRET-003"]


@pytest.mark.parametrize("line, ids", [
    ("DB_PASSWORD=Sup3r#S3cret", ["SECRET-005"]), ("export DB_PASSWORD='two words'", ["SECRET-005"]),
    ('DB_PASSWORD="admin123" # local', ["SECRET-006"]), ("DB_PASSWORD=", []), ("DB_PASSWORD=${OTHER}", []),
    ("DB_PASSWORD=it's\"odd", ["SECRET-005"]), ("KEY=AKIAABCDEFGHIJKLMNOP", ["SECRET-001"]), ("APP_NAME=Sup3rS3", []),
])
def test_env_forms(line, ids):
    assert [f.check_id for f in credentials.scan_env_text(line, ".env")] == ids


def test_env_lines_are_not_quoted_in_the_html_report(tmp_path):
    _write(tmp_path, "a.php", "<?php\n")
    _write(tmp_path, ".env", "APP_KEY=base64:Neighbour77\nDB_PASSWORD=Sup3rS3cretValue\n")
    results = enumerate_target(tmp_path)
    assert _all(results, "SECRET-")
    html = render_html(results, tmp_path)
    assert "Sup3rS3cretValue" not in html and "Neighbour77" not in html


def test_crypto_alone_has_the_notes_and_a_full_scan_has_them_once(tmp_path):
    _write(tmp_path, "a.php", "<?php\n")
    _write(tmp_path, "bin/b.php", "<?php\n")
    _write(tmp_path, "build/.env", "A=1\n")
    (alone,) = enumerate_target(tmp_path, force_language="crypto")
    assert len(alone.notes) == 1 and "(2)" in alone.notes[0]
    assert [n for r in enumerate_target(tmp_path) for n in r.notes] == alone.notes


def test_large_file_is_noted(tmp_path):
    _write(tmp_path, "a.php", "<?php\n" + "// x\n" * (files.MAX_BYTES // 5) + "$password = 'Sup3rS3cret';\n")
    assert any("a.php (larger than 2 MB" in n for r in enumerate_target(tmp_path) for n in r.notes)


def test_isr_label_is_only_for_the_crypto_rules():
    assert all(isr_for(f"PHP-{n:03d}") for n in range(1, 16))
    assert isr_for("PHP-001").startswith("ISR05")
    assert isr_for("PHP-INJ-001") is None
