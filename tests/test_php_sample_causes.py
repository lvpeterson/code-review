"""Causes of wrong "certain" findings that a hand check of a sample found, each with a twin that has to stay certain."""
import time
from pathlib import Path

import pytest

from checks.crypto import PHP_RULES, scan_php
from checks.php.rules_taint import scan
from tests.test_php_limits import php

GET = "$_" + "GET"
FILES = "$_" + "FILES"
SQL = "mysqli_query($c, 'SELECT a FROM t WHERE id IN (' . implode(',', $i) . ')');\n"
LANGS = "$l = ['a' => 1, 'b' => 2];\n"


def levels(tmp_path, code, *rules):
    """The confidence of the findings of these rules: "C" certain, "R" for review."""
    (tmp_path / "z.php").write_text("<?php\n" + code, encoding="utf-8")
    found, _ = scan(php.build(Path(str(tmp_path))))      # build() keeps a model per object
    return "".join(sorted({"C" if f.confidence is None else "R" for f in found if f.check_id in rules}))


PATHS = {
    # the server makes up tmp_name, also when the upload may be missing
    "a default": (f"$f = {FILES}['f'] ?? null;\n$x = file_get_contents($f['tmp_name']);\n", ""),
    "a condition": (f"$f = isset({FILES}['f']) ? {FILES}['f'] : [];\n$x = file_get_contents($f['tmp_name']);\n", ""),
    "the client's name": (f"$f = {FILES}['f'] ?? null;\n$x = file_get_contents($f['name']);\n", "C"),
    "one of two arrays": (f"$f = $a ? {FILES}['f'] : {GET};\n$x = file_get_contents($f['tmp_name']);\n", "C"),
}


@pytest.mark.parametrize("code, level", PATHS.values(), ids=PATHS)
def test_the_temporary_name_of_an_upload_is_the_servers(tmp_path, code, level):
    assert levels(tmp_path, code, "PATH-001", "SSRF-001") == level


NUMBERS = {
    "array_values": (f"$i = array_values(array_map('intval', explode(',', {GET}['a'])));\n" + SQL, ""),
    "array_slice": (f"$i = array_slice(array_map('intval', explode(',', {GET}['a'])), 0, 5);\n" + SQL, ""),
    "keys of a split text": (f"$i = array_keys(explode(',', {GET}['a']));\n" + SQL, ""),
    "names made of such keys": (f"$i = array_map(function ($k) {{ return \":p{{$k}}\"; }}, array_keys(explode(',', {GET}['a'])));\n"
                                + SQL, ""),
    "keys in a loop": (f"$i = [];\nforeach (explode(',', {GET}['a']) as $k => $v) {{ $i[] = \":p$k\"; }}\n" + SQL, ""),
    "values only": (f"$i = array_values(explode(',', {GET}['a']));\n" + SQL, "C"),
    "values in a loop": (f"$i = [];\nforeach (explode(',', {GET}['a']) as $k => $v) {{ $i[] = $v; }}\n" + SQL, "C"),
    "keys of the request": (f"$i = array_keys({GET}['a']);\n" + SQL, "C"),
    "a split text turned round": (f"$i = array_keys(array_flip(explode(',', {GET}['a'])));\n" + SQL, "C"),
    "a split text as keys": (f"$i = array_keys(array_combine(explode(',', {GET}['a']), explode(',', {GET}['a'])));\n" + SQL, "C"),
    "a key added": (f"$i = explode(',', {GET}['a']);\n$i[{GET}['k']] = 1;\n$i = array_keys($i);\n" + SQL, "C"),
    "merged with the request": (f"$i = array_keys(array_merge(explode(',', {GET}['a']), {GET}['b']));\n" + SQL, "C"),
    "replaced by the request": (f"$i = array_keys(array_replace(explode(',', {GET}['a']), {GET}['b']));\n" + SQL, "C"),
    "a key added in a static property": (f"class A {{ static $s;\nfunction f($c) {{ self::$s = explode(',', {GET}['a']);\n"
                                        f"self::$s[{GET}['k']] = 1;\n$i = array_keys(self::$s);\n" + SQL + "} }\n", "C"),
    "a key added in a property": (f"class A {{ private $s;\nfunction f($c) {{ $this->s = explode(',', {GET}['a']);\n"
                                  f"$this->s[{GET}['k']] = 1;\n$i = array_keys($this->s);\n" + SQL + "} }\n", "C"),
    "a key added by reference": (f"$i = explode(',', {GET}['a']);\n$r = &$i;\n$r[{GET}['k']] = 1;\n$i = array_keys($i);\n" + SQL, "C"),
    "a key added in another object": (f"$o = new stdClass;\n$o->s = explode(',', {GET}['a']);\n$o->s[{GET}['k']] = 1;\n"
                                      "$i = array_keys($o->s);\n" + SQL, "C"),
    "keys beside numbers": (f"$i = array_keys(array_map('intval', {GET}['a']));\n" + SQL, "C"),
    "keys beside numbers, own function": (f"$i = array_keys(array_map(fn($x) => intval($x), {GET}['a']));\n" + SQL, "C"),
    "keys beside numbers, a part": (f"$i = array_keys(array_slice(array_map('intval', {GET}['a']), 0));\n" + SQL, "C"),
    "keys beside numbers, in a loop": (f"$i = [];\nforeach (array_slice(array_map('intval', {GET}['a']), 0, 5, true) as $k => $v) "
                                       "{ $i[] = $k; }\n" + SQL, "C"),
    "keys beside numbers, renumbered": (f"$i = array_keys(array_values(array_map('intval', {GET}['a'])));\n" + SQL, ""),
    "added to the request": (f"$i = array_keys(explode(',', {GET}['a']) + {GET}['b']);\n" + SQL, "C"),
}


@pytest.mark.parametrize("code, level", NUMBERS.values(), ids=NUMBERS)
def test_numbers_in_an_array_stay_numbers(tmp_path, code, level):
    assert levels(tmp_path, code, "SQLI-001") == level


CHECKED = {
    "a global list": (LANGS + "function r($v) { global $l; if (isset($l[$v])) { return $v; } return 'en'; }\n"
                      + f"require 'x/' . r({GET}['l']) . '.php';\n", "R"),
    "a global list, in_array": (LANGS + "function r($v) { global $l; if (in_array($v, $l, true)) { return $v; } return 'en'; }\n"
                                + f"require 'x/' . r({GET}['l']) . '.php';\n", "R"),
    "a global list, array_key_exists": (LANGS + "function r($v) { global $l; if (array_key_exists($v, $l)) { return $v; } "
                                        + f"return 'en'; }}\nrequire 'x/' . r({GET}['l']) . '.php';\n", "R"),
    "a list of the client": (f"$v = {GET}['l'];\nif (isset({GET}[$v])) {{ require 'x/' . $v . '.php'; }}\n", "C"),
    "no check": (LANGS + f"function r($v) {{ global $l; return $v; }}\nrequire 'x/' . r({GET}['l']) . '.php';\n", "C"),
}


@pytest.mark.parametrize("code, level", CHECKED.values(), ids=CHECKED)
def test_a_check_against_a_list_that_is_not_known_leaves_a_doubt(tmp_path, code, level):
    assert levels(tmp_path, code, "PHP-INJ-002") == level


OBJECTS = {
    "a number formatter": (f"$n = new NumberFormatter({GET}['l'], 2);\necho $n->formatCurrency(1.5, 'EUR');\n", "R"),
    "a date": (f"$n = new DateTime({GET}['l']);\necho $n->format('Y-m-d');\n", "R"),
    "kept in a static property": ("class F { private static $n;\nstatic function get() { if (self::$n === null) { "
                                  f"self::$n = new NumberFormatter({GET}['l'], 2); }} return self::$n; }}\n"
                                  "static function f($a) { return self::get()->formatCurrency($a, 'EUR'); } }\necho F::f(1.5);\n", "R"),
    "a class of the project": (f"class A {{ private $v; function __construct($v) {{ $this->v = $v; }}\n"
                               f"function get() {{ return $this->v; }} }}\n$n = new A({GET}['l']);\necho $n->get();\n", "RC"),
    "a pattern": (f"$n = new NumberFormatter('en', 0, {GET}['p']);\necho $n->format(1);\n", "C"),
    "a setter": (f"$n = new Widget({GET}['l']);\n$n->setTitle({GET}['t']);\necho $n->render();\n", "C"),
    "a class that is not known": (f"$n = new Widget({GET}['l']);\necho $n->render();\n", "C"),
    "an exception": (f"$n = new Exception({GET}['l']);\necho $n->getMessage();\n", "C"),
    "another argument": (f"$n = new Foo({GET}['l']);\necho $n->wrap({GET}['n']);\n", "C"),
    "an array in an object": (f"$n = new ArrayObject({GET});\necho $n->offsetGet('x');\n", "C"),
    "the request itself": (f"echo {GET}['l'];\n", "C"),
}


@pytest.mark.parametrize("code, level", OBJECTS.values(), ids=OBJECTS)
def test_what_an_object_of_another_library_answers_is_not_certain(tmp_path, code, level):
    found = levels(tmp_path, code, "PHP-XSS-001")
    assert found and found in level


# ------------------------------------------------------------------ the line rules for crypto

LINES = {
    'an IV': ('$iv = "1234567890123456";', "PHP-005"),
    'a named IV': ('$aes_iv = "1234567890123456";', "PHP-005"),
    'an IV in hex': ('$ivHex = "00112233";', "PHP-005"),
    'camel case': ('$cipherIv = "00112233";', "PHP-005"),
    'capitals': ('$cipherIV = str_repeat("0", 16);', "PHP-005"),
    'numbered': ('$iv2 = "00112233";', "PHP-005"),
    'invalid': ('$slot_invalid_color = "#d1d9de";', None),
    'one word': ('$aesiv = "1234567890123456";', "PHP-005"),
    'one word, hex': ('$ivhex = "00112233";', "PHP-005"),
    'after a d': ('$fixediv = "1234567890123456";', "PHP-005"),
    'as OpenSSL names it': ('$ivec = "1234567812345678";', "PHP-005"),
    'for AES': ('$ivaes = "1234567812345678";', "PHP-005"),
    'to encrypt': ('$cipher_ivencrypt = "1234567812345678";', "PHP-005"),
    'ivory': ('$ivory = "#fffff0";', None),
    'a key that replaces another': ('echo $private_key_override;', "PHP-009"),
    'a vector': ('$ivector = "1234567890123456";', "PHP-005"),
    'a div': ('$div = "<div>";', None),
    'a div, two words': ('$top_div = "<div>";', None),
    'a short key name': ('$privPem = "x";', None),
    'private': ('$private_override = "none";', None),
    'relative': ('$relativePath = "images/" . $file;', None),
    'expensive': ('$mostExpensiveLogo = "images/x.png";', None),
    'a printed key': ('echo $private_key;', "PHP-009"),
    'a printed key, camel case': ('print_r($privateKey);', "PHP-009"),
    'a short name': ('error_log($priv);', "PHP-009"),
    'private in PEM': ('echo "x" . $privPem;', "PHP-009"),
    'the whole word': ('var_dump($private);', "PHP-009"),
    'a key pair': ('echo $rsa_private;', "PHP-009"),
    'a printed RSA key': ('echo $private_rsa_key;', "PHP-009"),
    'a printed SSH key': ('error_log($privateSshKey);', "PHP-009"),
    'printed bytes': ('echo $privBytes;', "PHP-009"),
    'a printed string': ('echo $private_string;', "PHP-009"),
    'privileges': ('print_r($privileges);', None),
    'a secret': ('echo $client_secret;', "PHP-009"),
    'a passphrase': ('echo $passphrase;', "PHP-009"),
    'a private event': ('echo $is_private_field["x"] ? "a" : "b";', None),
    'kept private': ('echo details($row, $keep_private);', None),
    'a colour': ('echo $slot_private_type_color;', None),
}


@pytest.mark.parametrize("line, rule", LINES.values(), ids=LINES)
def test_a_part_of_a_word_is_no_iv_and_no_key(tmp_path, line, rule):
    (tmp_path / "a.php").write_text(f"<?php\n// key\n{line}\n", encoding="utf-8")
    found = {f.check_id for f in scan_php(tmp_path)} & {"PHP-005", "PHP-009"}
    assert found == ({rule} if rule else set())


RANDOM = {
    "a token": ("$token = md5(uniqid(rand(), true));", "C"),
    "a password": ("$new_password = substr(str_shuffle($all), 0, 8);", "C"),
    "a reset key": ("return ['reset_key' => mt_rand()];", "C"),
    "a new password": ("$newpass = substr(str_shuffle($all), 0, 8);", "C"),
    "a user's key": ("$userkey = md5(uniqid());", "C"),
    "an AES key": ("$aeskey = md5(mt_rand());", "C"),
    "an animal": ("$monkey = $turkey[array_rand($turkey)];", "R"),
    "a compass": ("$compass = $bypass[mt_rand(0, 3)];", "R"),
    "one word": ("$apikey = md5(uniqid(rand()));", "C"),
    "a mail boundary": ("$boundary = '=_' . md5(rand() . microtime());", "R"),
    "a clock": ("list($a, $b) = explode(' ', microtime());", "R"),
    "a word around it": ("$monkey = rand(0, 3);", "R"),
}


@pytest.mark.parametrize("line, level", RANDOM.values(), ids=RANDOM)
def test_weak_random_numbers_are_certain_only_where_the_line_names_a_secret(tmp_path, line, level):
    (tmp_path / "a.php").write_text(f"<?php\n$secret = 1;\n{line}\n", encoding="utf-8")
    found = ["C" if f.confidence is None else "R" for f in scan_php(tmp_path) if f.check_id == "PHP-001"]
    assert found == [level]


@pytest.mark.parametrize("line", ["$" + "div" * 30_000, "echo $" + "priva" * 20_000, "$" + "iv" * 50_000, "echo $" + "a" * 100_000,
                                  "$iv" + " " * 100_000, "key" * 30_000], ids=str.__len__)
def test_no_line_holds_up_these_rules(line):
    begun = time.monotonic()
    for rule in PHP_RULES:
        if rule.id in ("PHP-001", "PHP-005", "PHP-009"):
            rule.rx().search(line)
    assert time.monotonic() - begun < 3


# ------------------------------------------------------------------ more causes of wrong "certain" findings

MONEY = ("class M { private static $n;\nprivate static function get() { if (self::$n === null) { "
         "self::$n = new NumberFormatter(Locale::acceptFromHttp($_SERVER['HTTP_ACCEPT_LANGUAGE']), 2); } "
         "return self::$n; }\n"
         "static function f($a, $c) { return self::get()->formatCurrency((float) $a, $c); } }\n")
FORMATTED = {
    "a number of the request": (f"echo M::f({GET}['a'], 'EUR');\n", "R"),
    "numbers of a list": (f"echo M::f(array_map('intval', explode(',', {GET}['a']))[0], 'EUR');\n", "R"),
    "the client's currency": (f"echo M::f(1, {GET}['c']);\n", "C"),
    "both of the request": (f"echo M::f({GET}['a'], {GET}['c']);\n", "C"),
}


@pytest.mark.parametrize("code, level", FORMATTED.values(), ids=FORMATTED)
def test_a_formatted_number_is_not_certain(tmp_path, code, level):
    assert levels(tmp_path, MONEY + code, "PHP-XSS-001") == level


PICK = ("function stop($m) { echo $m; exit; }\n"
        "function pick($v, array $l) { if (!is_string($v) || !isset($l[$v])) { stop('no'); } return $l[$v]; }\n"
        "function note($v, array $l) { if (!isset($l[$v])) { echo 'no'; } return 1; }\n")
TABLE = "mysqli_query($db, \"UPDATE {$t}_x SET a = 1\");\n"
PICKED = {
    "the value picked": (f"pick({GET}['c'], ['a' => 1]);\n$t = {GET}['c'];\n" + TABLE, "R"),
    "one of two places": (f"pick({GET}['c'] ?? $_POST['c'] ?? null, ['a' => 1]);\n"
                          f"$t = {GET}['c'] ?? $_POST['c'];\n" + TABLE, "R"),
    "the other place alone": (f"pick({GET}['c'] ?? $_POST['c'], ['a' => 1]);\n$t = $_POST['c'];\n" + TABLE, "C"),
    "another value": (f"pick({GET}['c'] ?? null, ['a' => 1]);\n$t = {GET}['d'];\n" + TABLE, "C"),
    "another pair": (f"pick({GET}['c'] ?? $_POST['c'], ['a' => 1]);\n$t = {GET}['c'] ?? $_POST['d'];\n" + TABLE, "C"),
    "changed afterwards": (f"pick({GET}['c'] ?? $_POST['c'], ['a' => 1]);\n$_POST['c'] = {GET}['d'];\n"
                           f"$t = {GET}['c'] ?? $_POST['c'];\n" + TABLE, "C"),
    "picked in one branch": (f"if ($x) {{ pick({GET}['c'] ?? $_POST['c'], ['a' => 1]); }}\n"
                             f"$t = {GET}['c'] ?? $_POST['c'];\n" + TABLE, "C"),
    "picked in a branch that ends": (f"if ($x) {{ pick({GET}['c'] ?? $_POST['c'], ['a' => 1]); exit; }}\n"
                                     f"$t = {GET}['c'] ?? $_POST['c'];\n" + TABLE, "C"),
    "picked in a loop": (f"foreach ($l as $i) {{ pick({GET}['c'] ?? $_POST['c'], ['a' => 1]); }}\n"
                         f"$t = {GET}['c'] ?? $_POST['c'];\n" + TABLE, "C"),
    "picked in a branch, nothing written": (
        f"$z = 1;\nif ($x) {{ pick($u ?? {GET}['c'], ['a' => 1]); }}\n$a = 1;\n$b = 2;\n$d = 3;\n$e = 4;\n"
        f"$t = $u ?? {GET}['c'];\n" + TABLE, "C"),
    "a function that goes on": (f"note({GET}['c'], ['a' => 1]);\n$t = {GET}['c'];\n" + TABLE, "C"),
}


@pytest.mark.parametrize("code, level", PICKED.values(), ids=PICKED)
def test_a_check_that_ends_the_request_through_another_function(tmp_path, code, level):
    assert levels(tmp_path, PICK + code, "SQLI-001") == level


ADD = ("function add($db, $t, array $v) { $c = array_keys($v);\n"
       "mysqli_query($db, \"INSERT INTO $t (\" . implode(', ', $c) . ') VALUES (1)'); }\n")
MAKE = "$m = function (callable $f) use ($db) {{ $row = $f({GET}['r']);\n{}}};\n$m(fn($r) => ['a' => $r]);\n"
KEYS = {
    "a row of an unknown function": (MAKE.format("add($db, 't', $row);\n", GET=GET), "R"),
    "with a key added": (MAKE.format("add($db, 't', $row + ['u' => 1]);\n", GET=GET), "R"),
    "the request's keys": (f"add($db, 't', {GET});\n", "C"),
    "the request's keys added": (MAKE.format(f"add($db, 't', $row + {GET});\n", GET=GET), "C"),
    "a function of the request's keys": (f"add($db, 't', array_merge({GET}));\n", "C"),
    "the value of an unknown function": (MAKE.format("mysqli_query($db, 'SELECT ' . $row);\n", GET=GET), "CR"),
}


@pytest.mark.parametrize("code, level", KEYS.values(), ids=KEYS)
def test_the_keys_of_what_an_unknown_function_gave_are_not_certain(tmp_path, code, level):
    assert levels(tmp_path, ADD + code, "SQLI-001") == level


IDS = ("function g($c, array $s) {{ $i = {};\n" + SQL + "}}\ng($c, $_REQUEST);\n")
LISTS = {
    "numbers or none": ("array_values(array_filter(array_map(fn($s) => isset($s['id']) ? intval($s['id']) : 0, $s)))", ""),
    "a part of them": ("array_slice(array_map(fn($s) => $s ? intval($s) : 0, $s), 0, 3)", ""),
    "text or none": ("array_values(array_filter(array_map(fn($s) => $s ? $s['id'] : 0, $s)))", "C"),
    "a number or text": ("array_values(array_map(fn($s) => $s ? intval($s) : $s, $s))", "C"),
}


@pytest.mark.parametrize("code, level", LISTS.values(), ids=LISTS)
def test_a_list_of_numbers_or_constants_stays_numbers(tmp_path, code, level):
    assert levels(tmp_path, IDS.format(code), "SQLI-001") == level


OPEN = ("function det($f) { $r = [];\nif (is_string($f)) { $r['w'] = parse_url($f, PHP_URL_SCHEME); $r['t'] = $f; }\n"
        "else { $r['w'] = 'file'; $r['t'] = $f['tmp_name']; }\nreturn $r; }\n")
OPENED = "$d = det({});\n$x = fopen($d['w'] . '://' . $d['t'], 'rb');\n"
WRAPPED = {
    "an upload is never a text": (OPENED.format(f"{FILES}['f']"), "R"),
    "also when it may be missing": (OPENED.format(f"{FILES}['f'] ?? null"), "R"),
    "a value of the request may be": (OPENED.format(f"{GET}['f']"), "C"),
    "an upload or a value of the request": (OPENED.format(f"$a ? {FILES}['f'] : {GET}['f']"), "C"),
    "the client's name of an upload": (OPENED.format(f"{FILES}['f']['name']"), "C"),
    "the name read from the upload": (f"$f = {FILES}['f'];\n$x = fopen('file://' . $f['name'], 'rb');\n", "C"),
}


@pytest.mark.parametrize("code, level", WRAPPED.values(), ids=WRAPPED)
def test_what_is_done_for_a_text_is_not_certain_for_an_upload(tmp_path, code, level):
    assert levels(tmp_path, OPEN + code, "PATH-001", "SSRF-001") == level


HOST = ("function check($u) { $p = parse_url($u); if (!$p || !isset($p['host'])) { die('x'); } return $p; }\n"
        f"$u = {GET}['u'];\ncheck($u);\n")
ADDRESS = {
    "an address": (HOST + "$x = curl_init($u);\n", "SSRF-001", "R"),
    "its SQL": (HOST + "mysqli_query($c, 'SELECT ' . $u);\n", "SQLI-001", "C"),
    "another value": (HOST + f"$x = curl_init({GET}['v']);\n", "SSRF-001", "C"),
    "a part that nothing tests": (f"function check($u) {{ $p = parse_url($u); die(); }}\n"
                                  f"$u = {GET}['u'];\ncheck($u);\n$x = curl_init($u);\n", "SSRF-001", "C"),
}


@pytest.mark.parametrize("code, rule, level", ADDRESS.values(), ids=ADDRESS)
def test_a_check_of_the_parts_of_an_address(tmp_path, code, rule, level):
    assert levels(tmp_path, code, rule) == level


PARTS = "function chk($v) {{ $u = parse_url($v); {} }}\n$p = " + GET + "['p'];\nchk($p);\nfile_get_contents($p);\n"
OTHER = "if ($u['host'] != 'a.com') { echo 'x'; } "
NO_CHECK = {
    "a die under another condition": OTHER + "if ($_GET['x']) die();",
    "a branch that only prints": OTHER + "die();",
    "a die inside, under another condition": "if ($u['host'] != 'a.com') { if ($_GET['x']) die(); }",
    "checked only under another condition": "if ($_GET['x']) { if ($u['host'] != 'a.com') die(); }",
    "checked only in an else": "if ($_GET['x']) { } else { if ($u['host'] != 'a.com') die(); }",
    "a throw that is caught": "try { if ($u['host'] != 'a.com') throw new Exception(); } catch (Exception $e) { }",
    "a return that stops nothing": "if ($u['host'] != 'a.com') { return 1; }",
    "a return, and a die under another condition": "if ($u['host'] != 'a.com') { return 1; } if ($_GET['x']) die();",
}


@pytest.mark.parametrize("body", NO_CHECK.values(), ids=NO_CHECK)
def test_a_branch_that_does_not_stop_is_no_check(tmp_path, body):
    assert levels(tmp_path, PARTS.format(body), "SSRF-001", "PATH-001") == "C"


STOPPED = {
    "its own branch dies": "if ($u['host'] != 'a.com') { echo 'x'; die(); }",
    "its own branch throws": "if ($u['host'] != 'a.com') { throw new Exception(); }",
    "the other branch dies": "if ($u['host'] == 'a.com') { log_it(); } else { die(); }",
    "a die after a passing return": "if ($u['host'] == 'a.com') { return 1; } die();",
    "or die": "$u['host'] == 'a.com' or die();",
    "under a condition of the value": "if ($v) { if ($u['host'] != 'a.com') die(); }",
}


@pytest.mark.parametrize("body", STOPPED.values(), ids=STOPPED)
def test_a_branch_that_stops_is_a_check(tmp_path, body):
    assert levels(tmp_path, PARTS.format(body), "SSRF-001", "PATH-001") == "R"


ASKED = "function ok($v) {{ {} }}\n$p = " + GET + "['p'];\nif (!ok($p)) {{ die(); }}\nmysqli_query($c, \"SELECT '$p'\");\n"
ANSWERS = {
    "no by its own branch": ("if (!ctype_alnum($v)) { return false; } return true;", "R"),
    "yes by its own branch": ("if (ctype_alnum($v)) { return true; } return false;", "R"),
    "a switch": ("switch ($v) { case 'a': return true; default: return false; }", "R"),
    "no under another condition": ("if (!ctype_alnum($v)) { echo 'x'; } if ($_GET['x']) { return false; } return true;",
                                   "C"),
}


@pytest.mark.parametrize("body, level", ANSWERS.values(), ids=ANSWERS)
def test_an_answer_of_no_has_to_follow_the_check(tmp_path, body, level):
    assert levels(tmp_path, ASKED.format(body), "SQLI-001") == level


SHAPES = {
    "a case that dies": "switch ($v) { case 'a': break; default: die(); }",
    "an arm that throws": "$x = match ($v) { 'a' => 1, default => throw new Exception() };",
    "one of two": "$x = ctype_alnum($v) ? $v : die();",
    "a loop": "foreach ($rules as $r) { if (!preg_match($r, $v)) die(); }",
    "a helper that never returns": "if (!ctype_alnum($v)) { stop(); }",
    "handed to a check": "inner($v);",
}
INNER = "function stop() { exit; }\nfunction inner($i) { if (!ctype_alnum($i)) { die(); } }\n"


@pytest.mark.parametrize("body", SHAPES.values(), ids=SHAPES)
def test_the_other_ways_to_refuse_are_checks_still(tmp_path, body):
    code = INNER + f"function ok($v) {{ {body} }}\n$p = {GET}['p'];\nok($p);\nmysqli_query($c, \"SELECT '$p'\");\n"
    assert levels(tmp_path, code, "SQLI-001") == "R"


def test_a_check_handed_over_under_another_condition_is_none(tmp_path):
    code = INNER + (f"function ok($v) {{ if ($_GET['x']) {{ inner($v); }} }}\n$p = {GET}['p'];\nok($p);\n"
                    "mysqli_query($c, \"SELECT '$p'\");\n")
    assert levels(tmp_path, code, "SQLI-001") == "C"


KEEP = (f"$e = pathinfo({FILES}['p']['name'], PATHINFO_EXTENSION);\n$e = ok($e) ? $e : 'png';\n"
        f"move_uploaded_file({FILES}['p']['tmp_name'], 'd/x.' . $e);\n")
CHECKS = {
    "two checks": ("return in_array($e, ['png']);", "return in_array($e, ['jpg']);", "R"),
    "one that checks nothing": ("return in_array($e, ['png']);", "return true;", "C"),
}


@pytest.mark.parametrize("first, second, level", CHECKS.values(), ids=CHECKS)
def test_a_name_that_two_functions_have_is_a_check_when_both_are(tmp_path, first, second, level):
    (tmp_path / "other.php").write_text(f"<?php\nfunction ok($e) {{ {second} }}\n", encoding="utf-8")
    assert levels(tmp_path, f"function ok($e) {{ {first} }}\n" + KEEP, "PHP-UPL-001") == level


ESC = ("function esc($v) {{ switch ($t = gettype($v)) {{\n{}\ncase 'string': return htmlspecialchars($v);\n"
       "default: throw new TypeError($t); }} }}\n")
TYPES = {
    "numbers as they are": ("case 'double': case 'integer': return $v;", ""),
    "an array as it is": ("case 'array': return $v[0];", "C"),
    "one that falls into numbers": ("case 'array': case 'integer': return $v;", "C"),
    "falling after statements": ("case 'array': $n = 1; case 'integer': return $v;", "C"),
}


@pytest.mark.parametrize("cases, level", TYPES.values(), ids=TYPES)
def test_a_value_is_a_number_under_the_case_of_its_type(tmp_path, cases, level):
    assert levels(tmp_path, ESC.format(cases) + f"echo esc({GET}['a']);\n", "PHP-XSS-001") == level


@pytest.mark.parametrize("head", ["case 'string': return $v;", "default: return $v;"], ids=["string", "default"])
def test_a_text_as_it_is_stays_certain(tmp_path, head):
    code = f"function esc($v) {{ switch (gettype($v)) {{ {head} }} }}\necho esc({GET}['a']);\n"
    assert levels(tmp_path, code, "PHP-XSS-001") == "C"


QUERY = {
    "a token behind a checked address": (HOST + f"$x = curl_init($u . '/m?t=' . {GET}['t']);\n", "R"),
    "more than one": (HOST + f"$x = curl_init($u . '?a=' . {GET}['a'] . '&b=' . {GET}['b']);\n", "R"),
    "behind a path only": (HOST + f"$x = curl_init($u . '/' . {GET}['t']);\n", "C"),
    "the address itself": (f"$x = curl_init({GET}['u'] . '?a=1');\n", "C"),
    "a host of the request": (f"$x = curl_init('http://' . {GET}['h'] . '?a=' . {GET}['a']);\n", "C"),
}


@pytest.mark.parametrize("code, level", QUERY.values(), ids=QUERY)
def test_a_value_in_the_query_behind_a_checked_address(tmp_path, code, level):
    assert levels(tmp_path, code, "SSRF-001") == level


LABELS = {
    "falls in without a check of a key": "case 'array': case 'integer': echo $v;",
    "given another value above": "case 'integer': $v = $_GET['b']; case 'double': echo $v;",
    "a constant that is named so": "case XNULLX: echo $v;",
}


@pytest.mark.parametrize("cases", LABELS.values(), ids=LABELS)
def test_a_case_that_other_values_reach_stays_certain(tmp_path, cases):
    code = f"$v = {GET}['a'];\nswitch (gettype($v)) {{ {cases} }}\n"
    assert levels(tmp_path, code, "PHP-XSS-001") == "C"


# ------------------------------------------------------------------ a reply is certain only where the request picks the server

CURL = "$c = curl_init({});\n{}$r = curl_exec($c);\necho $r;\n"
HERE = "'https://api.example.com/x'"
ASK = GET + "['u']"
# a helper for every handle, and somewhere else in the project a certificate check is switched off
HELPER = ("function via($h) {{ curl_setopt($h, CURLOPT_PROXY, $GLOBALS['hop']); curl_setopt($h, CURLOPT_RESOLVE, $GLOBALS['pin']); }}\n"
          "function off($h) { curl_setopt($h, CURLOPT_SSL_VERIFYPEER, false); }\n")
SAVED = "$s = $db->querySingle('SELECT * FROM s', true);\n"
ASKS = "curl_setopt($c, CURLOPT_RETURNTRANSFER, true);\nvia($c);\n"
CHOSEN_BY_THE_APP = {
    "a token for a code": SAVED + CURL.format("$s['token_url']", ASKS + "curl_setopt($c, CURLOPT_POSTFIELDS, $body);\n"),
    "who the token is for": SAVED + CURL.format("$s['user_url']",
                                                ASKS + "curl_setopt($c, CURLOPT_HTTPHEADER, ['A: ' . $k]);\n"),
    "rates, the key in the query": CURL.format(f"'https://rates.example.com/?key=' . $key . '&to=' . {ASK}", ASKS),
    "rates, the key in a header": "$c = curl_init();\ncurl_setopt($c, CURLOPT_URL, 'https://rates.example.com/x');\n"
                                  "curl_setopt($c, CURLOPT_HTTPHEADER, ['apikey: ' . $key]);\nvia($c);\n"
                                  "$r = curl_exec($c);\necho $r;\n",
    "an address as a parameter": "function get($u) { $c = curl_init($u); via($c); return curl_exec($c); }\n"
                                 "echo get('https://rates.example.com/x');\n",
    "a discovery document": SAVED + CURL.format("rtrim($s['issuer'], '/') . '/.well-known/x'", ASKS),
    "where to sign out": "$c = curl_init(getenv('ISSUER') . '/.well-known/x');\nvia($c);\n$r = curl_exec($c);\n"
                         "header('Location: ' . json_decode($r)->end);\n",
}


@pytest.mark.parametrize("code", CHOSEN_BY_THE_APP.values(), ids=CHOSEN_BY_THE_APP)
def test_the_reply_of_a_server_the_app_chose_is_for_review(tmp_path, code):
    assert levels(tmp_path, HELPER + code, "PHP-CONSUME-001") == "R"


PICKS = {
    "the whole address": CURL.format(ASK, ""),
    "the host": CURL.format(f"'https://' . {ASK} . '/v1'", ""),
    "no scheme": CURL.format(f"'//' . {ASK} . '/v1'", ""),
    "an option": f"$c = curl_init();\ncurl_setopt($c, CURLOPT_URL, {ASK});\n$r = curl_exec($c);\necho $r;\n",
    "options in an array": (f"$c = curl_init();\ncurl_setopt_array($c, [CURLOPT_URL => {ASK}]);\n"
                            "$r = curl_exec($c);\necho $r;\n"),
    "a handle in a property": (f"$this->c = curl_init({ASK});\n$r = curl_exec($this->c);\necho $r;\n"),
    "a handle used at once": f"echo curl_exec(curl_init({ASK}));\n",
    "one of two addresses": CURL.format(f"$a ? {HERE} : {ASK}", ""),
    "an address given to a function": (f"function get($u) {{ $c = curl_init($u); return curl_exec($c); }}\n"
                                       f"echo get({ASK});\n"),
    "a plain fetch": f"echo file_get_contents('https://' . {ASK});\n",
    "the client of the framework": f"echo Http::get({ASK})->body();\n",
    "a client": f"$g = new \\GuzzleHttp\\Client();\n$r = $g->request('GET', {ASK});\necho $r->getBody();\n",
    "the certificate not checked too": CURL.format(ASK, "curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);\n"),
    "an address that such a server replied": (CURL.format(ASK, "") + "$d = curl_init(json_decode($r)->u);\n"
                                              "$s = curl_exec($d);\necho $s;\n"),
    "harmless calls on the handle": (f"$c = curl_init({ASK});\nif ($c === false) {{ exit; }}\n"
                                     "curl_setopt($c, CURLOPT_RETURNTRANSFER, true);\n"
                                     "curl_setopt_array($c, [CURLOPT_TIMEOUT => 5, CURLOPT_HTTPHEADER => $h]);\n"
                                     "$r = curl_exec($c);\n$e = curl_errno($c) . curl_error($c);\n"
                                     "curl_close($c);\necho $r;\n"),
    "a handle for many": f"$c = curl_init({ASK});\ncurl_multi_add_handle($m, $c);\necho curl_multi_getcontent($c);\n",
    "a fixed handle, then a new one": (CURL.format(HERE, "").replace("echo $r;\n", "") + CURL.format(ASK, "")),
    "an include before": "require 'config.php';\n" + CURL.format(ASK, ""),
}


@pytest.mark.parametrize("code", PICKS.values(), ids=PICKS)
def test_the_reply_of_a_server_the_request_picks_is_certain(tmp_path, code):
    assert levels(tmp_path, code, "PHP-CONSUME-001") == "C"


NOT_PICKED = {
    "a part of the query": CURL.format(f"'https://api.example.com/?q=' . {ASK}", ""),
    "a part of the path": CURL.format(f"'https://api.example.com/' . {ASK}", ""),
    "a relative address": f"echo Http::get('u?q=' . {ASK})->body();\n",
    "a fixed address": CURL.format(HERE, ""),
    "an address that is not known": CURL.format("$u", ""),
    "a handle that is not known": "echo curl_exec($c);\n",
    "a helper that sets the address": (f"function to($h) {{ curl_setopt($h, CURLOPT_URL, {ASK}); }}\n"
                                       f"$c = curl_init({HERE});\nto($c);\necho curl_exec($c);\n"),
    "a checked address": f"$u = {ASK};\nif (!filter_var($u, FILTER_VALIDATE_URL)) {{ exit; }}\n" + CURL.format("$u", ""),
    "a proxy of the request": CURL.format(HERE, f"curl_setopt($c, CURLOPT_PROXY, {ASK});\n"),
    "a base address of the request": f"echo Http::baseUrl({ASK})->get(config('a.path'))->body();\n",
    "the certificate not checked": CURL.format(HERE, "curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);\n"),
    "no check by a context": ("$x = stream_context_create(['ssl' => ['verify_peer' => false]]);\n"
                              f"echo file_get_contents({HERE}, false, $x);\n"),
    "a new handle under the name": (f"$c = curl_init({ASK});\ncurl_exec($c);\n" + CURL.format(HERE, "")),
    "another handle under the name": f"$c = curl_init({ASK});\ncurl_exec($c);\n$c = make();\necho curl_exec($c);\n",
    "a new address for the handle": (f"$c = curl_init({ASK});\ncurl_setopt($c, CURLOPT_URL, {HERE});\n"
                                     "$r = curl_exec($c);\necho $r;\n"),
    "a chosen server replied the address": (CURL.format(HERE, "") + "$d = curl_init(json_decode($r)->u);\n"
                                            "echo curl_exec($d);\n"),
}


@pytest.mark.parametrize("code", NOT_PICKED.values(), ids=NOT_PICKED)
def test_the_reply_of_any_other_server_is_for_review(tmp_path, code):
    assert levels(tmp_path, code, "PHP-CONSUME-001") == "R"


def _later(lines, head=""):
    return f"{head}$c = curl_init({ASK});\n{lines}\necho curl_exec($c);\n"


FIXED = "'https://a.example.com/'"
SETS = f"curl_setopt($c, CURLOPT_URL, {FIXED});"
STALE = {
    "reset": _later("curl_reset($c);\ncurl_setopt($c, CURLOPT_PORT, 1);"),
    "given to a function": _later("s($c);", f"function s($h) {{ curl_setopt($h, CURLOPT_URL, {FIXED}); }}\n"),
    "given to an unknown function": _later("s($c);"),
    "given by reference": _later("s($c);", "function s(&$h) { $h = curl_init(); }\n"),
    "given in an array": _later("s([$c]);"),
    "given to a method": _later("$o->s($c);"),
    "given to a closure": _later("$f($c);"),
    "used by a closure": _later("$f = function () use ($c) { s($c); };\n$f();"),
    "used by a closure written first": (f"$f = function () use (&$c) {{ curl_setopt($c, CURLOPT_URL, {FIXED}); }};\n"
                                        f"$c = curl_init({ASK});\n$f();\necho curl_exec($c);\n"),
    "an option in a variable": _later(f"$k = CURLOPT_URL;\ncurl_setopt($c, $k, {FIXED});"),
    "an option by constant()": _later(f"curl_setopt($c, constant('CURLOPT_URL'), {FIXED});"),
    "an option as a number": _later(f"curl_setopt($c, 10002, {FIXED});"),
    "an array not written out": _later("curl_setopt_array($c, $options);"),
    "an array that is added to": _later("curl_setopt_array($c, [CURLOPT_TIMEOUT => 1] + $options);"),
    "an array with a spread": _later("curl_setopt_array($c, [...$options, CURLOPT_TIMEOUT => 1]);"),
    "an array with a computed key": _later(f"curl_setopt_array($c, [$k => {FIXED}]);"),
    "a proxy": _later("curl_setopt($c, CURLOPT_PROXY, 'p:1');"),
    "a resolve": _later("curl_setopt($c, CURLOPT_RESOLVE, $pin);"),
    "a connect-to": _later("curl_setopt($c, CURLOPT_CONNECT_TO, $pin);"),
    "a port": _later("curl_setopt_array($c, [CURLOPT_PORT => 1]);"),
    "another value": _later("$c = mk();"),
    "list()": _later("list($c) = mk();"),
    "brackets": _later("[$c] = mk();"),
    "foreach": f"$c = curl_init({ASK});\ncurl_exec($c);\nforeach (mk() as $c) {{ echo curl_exec($c); }}\n",
    "a reference to it": _later(f"$d = &$c;\ncurl_setopt($d, CURLOPT_URL, {FIXED});"),
    "a reference of it": _later("$c = &$other;"),
    "a copy through ??": _later("s($c ?? null);"),
    "an array in a constant": _later("curl_setopt_array($c, OPTIONS);"),
    "a copy of the name": _later(f"$d = $c;\ncurl_setopt($d, CURLOPT_URL, {FIXED});"),
    "global": "function f() {\nglobal $c;\n" + _later("") + "}\n",
    "global elsewhere": _later("s();", f"function s() {{ global $c; curl_setopt($c, CURLOPT_URL, {FIXED}); }}\n"),
    "static": "function f() {\nstatic $c;\n" + _later("") + "}\n",
    "unset": _later("unset($c);"),
    "extract": _later("extract($a);"),
    "a variable variable": _later("$$n = mk();"),
    "compact": _later("s(compact('c'));"),
    "an include": _later("include 'x.php';"),
    "catch": _later("try { s(); } catch (Exception $c) { }"),
    "set only in one branch": _later(f"if ($d) {{ {SETS} }}"),
    "a request address in one branch": (f"$c = curl_init({FIXED});\nif ($d) {{ curl_setopt($c, CURLOPT_URL, {ASK}); }}\n"
                                        "echo curl_exec($c);\n"),
    "a new handle in the first branch only": (f"if ($d) {{ $c = curl_init({FIXED}); }} else {{ $c = curl_init({ASK}); }}\n"
                                              "echo curl_exec($c);\n"),
    "a property, then a method": f"$this->c = curl_init({ASK});\n$this->setUp();\necho curl_exec($this->c);\n",
    "a property, then the object": f"$this->c = curl_init({ASK});\ns($this);\necho curl_exec($this->c);\n",
    "a property, then the parent": f"$this->c = curl_init({ASK});\nparent::setUp();\necho curl_exec($this->c);\n",
    "an element of an array": f"$h['a'] = curl_init({ASK});\ns($h);\necho curl_exec($h['a']);\n",
}


@pytest.mark.parametrize("code", STALE.values(), ids=STALE)
def test_a_handle_that_may_have_another_address_is_for_review(tmp_path, code):
    assert levels(tmp_path, code, "PHP-CONSUME-001") == "R"


ONE_OF_TWO = CURL.format(HERE, "") + CURL.format(ASK, "").replace("$c", "$d").replace("$r", "$s")
EITHER = {"the picked one first": "$x = $a ? $s : $r;\necho $x;\n", "the picked one last": "$x = $a ? $r : $s;\necho $x;\n",
          "gathered in a loop": "$x = '';\nforeach ($l as $i) { $x .= $r; $x .= $s; }\necho $x;\n"}


@pytest.mark.parametrize("use", EITHER.values(), ids=EITHER)
def test_one_of_two_replies_is_certain_where_one_server_is_picked(tmp_path, use):
    code = ONE_OF_TWO.replace("echo $r;\n", "").replace("echo $s;\n", "") + use
    assert levels(tmp_path, code, "PHP-CONSUME-001") == "C"


def _found(tmp_path, code):
    (tmp_path / "z.php").write_text("<?php\n" + code, encoding="utf-8")
    return scan(php.build(Path(str(tmp_path))))[0]      # build() keeps a model per object


def test_the_cause_keeps_its_own_finding(tmp_path):
    code = CURL.format(ASK, "curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);\n")
    found = _found(tmp_path, code) + scan_php(tmp_path)
    certain = {f.check_id for f in found if f.confidence is None}
    assert {"SSRF-001", "PHP-012", "PHP-CONSUME-001"} <= certain


def test_the_text_of_a_reply_for_review(tmp_path):
    (said,) = [f.description for f in _found(tmp_path, CURL.format(HERE, "")) if f.check_id == "PHP-CONSUME-001"]
    assert "the reply to curl_exec()" in said and "Check who chooses that server's address" in said
    assert "certificate" in said and "who can save it" not in said


STORED = {
    "a record": "$row = $db->query('SELECT u FROM s')->fetchArray();\n" + CURL.format("$row['u']", ""),
    "a column": "$u = $db->querySingle('SELECT u FROM s');\n" + CURL.format("$u", ""),
    "a record, fetched plainly": ("$row = $db->query('SELECT u FROM s')->fetchArray();\n"
                                  "echo file_get_contents('https://' . $row['u']);\n"),
    "a reply of a stored server": ("$u = $db->querySingle('SELECT u FROM s');\n" + CURL.format("$u", "")
                                   + "$d = curl_init(json_decode($r)->u);\necho curl_exec($d);\n"),
}


@pytest.mark.parametrize("code", STORED.values(), ids=STORED)
def test_a_stored_address_says_to_check_who_can_save_it(tmp_path, code):
    said = [f for f in _found(tmp_path, code) if f.check_id == "PHP-CONSUME-001"]
    assert said and all("who can save it" in f.description and f.confidence == "REVIEW" for f in said)


MIXED = {
    "a reply before the request": CURL.format(HERE, "") + f"mysqli_query($db, 'SELECT ' . $r . {ASK});\n",
    "a reply after the request": (f"$a = {ASK};\n" + CURL.format(HERE, "")
                                  + "mysqli_query($db, 'SELECT ' . $a . $r);\n"),
}


@pytest.mark.parametrize("code", MIXED.values(), ids=MIXED)
def test_request_data_beside_a_reply_stays_certain(tmp_path, code):
    (f,) = [f for f in _found(tmp_path, code) if f.check_id == "SQLI-001"]
    assert f.confidence is None and f.description.startswith(f"Request data from {ASK}")
    assert "reply" not in f.description and "other source" not in f.description


MADE = "$n = new NumberFormatter($_GET['l'], 2);\n"
HOSTILE = {
    "the currency symbol": MADE + "$n->setSymbol(8, $_GET['s']);\necho $n->formatCurrency(1.5, 'EUR');\n",
    "a pattern": MADE + "$n->setPattern($_GET['p']);\necho $n->format(1);\n",
    "a text of the formatter": MADE + "$n->setTextAttribute(0, $_GET['p']);\necho $n->format(1);\n",
    "the currency beside a number": MADE + "echo $n->formatCurrency((int) $_GET['a'], $_GET['c']);\n",
    "the format of a date": "$d = new DateTime($_GET['l']);\necho $d->format($_GET['f']);\n",
    "given back when it fails": ("function f($n, $a) { $r = $n->formatCurrency((float) $a, 'EUR'); "
                                 "return $r === false ? $a : $r; }\n" + MADE + "echo f($n, $_GET['a']);\n"),
    "given back for some": ("function f($n, $a) { if (!is_numeric($a)) { return $a; } return $n->format($a); }\n"
                            + MADE + "echo $_GET['a'] . f($n, 1);\n"),
}


@pytest.mark.parametrize("code", HOSTILE.values(), ids=HOSTILE)
def test_a_formatter_that_may_give_back_a_text_of_the_client_stays_certain(tmp_path, code):
    assert "C" in levels(tmp_path, code, "PHP-XSS-001")


# ------------------------------------------------------------------ a check is one by which function it is

QUEUE = "class Queue { function send($v) { if (!ctype_alnum($v)) { return false; } return true; } }\n"
USE = f"$p = {GET}['p'];\nif (!{{}}) {{{{ log_it(); }}}}\nmysqli_query($c, \"SELECT '$p'\");\n"


@pytest.mark.parametrize("call", ["$mailer->send($p)", "$mailer::send($p)", "$a->b->send($p)"])
def test_a_method_of_the_same_name_is_no_check(tmp_path, call):
    assert levels(tmp_path, QUEUE + USE.format(call), "SQLI-001") == "C"
    assert levels(tmp_path, QUEUE + QUEUE.replace("Queue", "Other") + USE.format(call), "SQLI-001") == "C"


def test_the_method_that_is_known_is_a_check(tmp_path):
    assert levels(tmp_path, QUEUE + USE.format("(new Queue)->send($p)"), "SQLI-001") == "R"


# ------------------------------------------------------------------ hostile sizes

SLOW = {
    "many handles": "function f() {\n" + "".join(f"$a{i}=curl_init(1);curl_exec($a{i});\n" for i in range(2800)) + "}\n",
    "one handle, many times": "function f() {\n" + "$a=curl_init(1);curl_exec($a);\n" * 2800 + "}\n",
    "a long chain after a check": ("function no($v) { if (!$v) { exit; } }\nno($_GET['a'] ?? $_GET['b']);\n$x = "
                                   + " ?? ".join(f"$_GET['a{i}']" for i in range(3000)) + ";\n"),
}


@pytest.mark.parametrize("code", SLOW.values(), ids=SLOW)
def test_many_handles_and_long_chains_stay_fast(tmp_path, code):
    begun = time.monotonic()
    levels(tmp_path, code, "PHP-CONSUME-001")
    assert time.monotonic() - begun < 6


# ------------------------------------------------------------------ each rule that makes something quieter is held

ASKING = "$n = new NumberFormatter({GET}['l'], 2);\n".format(GET=GET)
NOTE = ("function log_it() { echo 'x'; }\nfunction note($v) { if (!ctype_alnum($v)) { log_it(); } return 1; }\n"
        f"note({GET}['c']);\n$t = {GET}['c'];\n" + TABLE)
HELD = {
    "only what formats": (ASKING + "echo $n->getLocale();\n", "PHP-XSS-001", "C"),
    "a symbol that was given": (ASKING + "$n->setSymbol(8, $symbol);\necho $n->formatCurrency(1.5, 'EUR');\n",
                                "PHP-XSS-001", "C"),
    "a helper that returns is no stop": (NOTE, "SQLI-001", "C"),
    "parts need a stop": ("function check($u) { $p = parse_url($u); if (!isset($p['host'])) { echo 'x'; } }\n"
                          f"$u = {GET}['u'];\ncheck($u);\n$x = curl_init($u);\n", "SSRF-001", "C"),
    "the client's name is a text": (f"$f = {FILES}['f'];\n$n = $f['name'];\nif (is_string($n)) {{ $x = file_get_contents($n); }}\n",
                                    "PATH-001", "C"),
    "an upload or another value": (f"$f = $a ? {FILES}['f'] : {GET}['f'];\n"
                                   "if (is_string($f)) { $x = file_get_contents($f); }\n", "PATH-001", "C"),
    "gettype of the namespace": ("namespace A;\nfunction gettype($v) { return 'integer'; }\n"
                                 f"$v = {GET}['a'];\nswitch (gettype($v)) {{ case 'integer': echo $v; }}\n",
                                 "PHP-XSS-001", "C"),
    "made of the request too": (ADD + MAKE.format(f"add($db, 't', array_combine($row, {GET}));\n", GET=GET),
                                "SQLI-001", "C"),
    "gathered with the request": (ADD + MAKE.format(f"$o = [];\nforeach ($l as $i) {{ $o += $row; $o += {GET}; }}\n"
                                                    "add($db, 't', $o);\n", GET=GET), "SQLI-001", "C"),
    "escaped, then a part of them": (f"echo implode(',', array_slice(array_map('htmlspecialchars', {GET}['a']), 0, 3));\n",
                                     "PHP-XSS-001", ""),
}


@pytest.mark.parametrize("code, rule, level", HELD.values(), ids=HELD)
def test_a_quieter_rule_stays_narrow(tmp_path, code, rule, level):
    assert levels(tmp_path, code, rule) == level
