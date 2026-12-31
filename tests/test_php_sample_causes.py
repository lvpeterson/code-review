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


# ------------------------------------------------------------------ the reply of a server that the app chose

CURL = "$c = curl_init({});\n{}$r = curl_exec($c);\necho $r;\n"
HERE = "'https://api.example.com/x'"
GIVEN = "$c = curl_init(" + HERE + ");\n{}\n$r = curl_exec($c);\necho $r;\n"
REPLIES = {
    "a constant address": (CURL.format(HERE, ""), "R"),
    "the environment": (CURL.format("getenv('ISSUER') . '/.well-known/x'", ""), "R"),
    "a record of the database": ("$row = $db->query('SELECT u FROM s')->fetchArray();\n"
                                 + CURL.format("rtrim($row['u'], '/')", ""), "R"),
    "the address as an option": (f"$c = curl_init();\ncurl_setopt($c, CURLOPT_URL, {HERE});\n"
                                 "$r = curl_exec($c);\necho $r;\n", "R"),
    "options in an array": (GIVEN.format("curl_setopt_array($c, [CURLOPT_TIMEOUT => 3, CURLOPT_SSL_VERIFYPEER => true]);"),
                            "R"),
    "through a function of the project": (f"function get($u) {{ $c = curl_init($u); return curl_exec($c); }}\n"
                                          f"echo get({HERE});\n", "R"),
    "a helper, whatever it sets": ("function proxy($h) { curl_setopt($h, CURLOPT_PROXY, ''); }\n"
                                   + GIVEN.format("proxy($c);"), "C"),
    "a fixed file address": (f"echo file_get_contents({HERE});\n", "R"),
    "an address that a chosen server replied": (CURL.format(HERE, "") + "$d = curl_init(json_decode($r)->u);\n"
                                                "echo curl_exec($d);\n", "R"),
    "a column of the database": ("$u = $db->querySingle('SELECT u FROM s');\n" + CURL.format("$u", ""), "R"),
    "a column, trimmed": ("$row = $db->query('SELECT u FROM s')->fetchArray();\n"
                          + CURL.format("rtrim($row['u'], '/') . '/x'", ""), "R"),
    "a name of the environment": ("function env($n) { return $_SERVER[$n] ?? null; }\n"
                                  + CURL.format("env('ISSUER')", ""), "R"),
    "a header by its name": ("function env($n) { return $_SERVER[$n] ?? null; }\n"
                             + CURL.format("env('HTTP_X')", ""), "C"),
    "a key that is not known": ("function env($n) { return $_SERVER[$n] ?? null; }\n"
                                + CURL.format("env($u)", ""), "C"),
    "a list of the database": ("$rows = $db->query('SELECT c FROM s');\n$l = '';\n"
                               "while ($row = $rows->fetchArray()) { $l .= $row['c'] . ','; }\n"
                               + CURL.format(HERE + " . '?s=' . rtrim($l, ',')", ""), "R"),
    "a written server, then what was not followed": (CURL.format("'https://a.example.com/?s=' . $x->list()", ""), "R"),
    "a written server, then a request value": (CURL.format(f"'https://a.example.com/?s=' . $x . {GET}['q']", ""), "C"),
    "a host that is not finished": (CURL.format("'https://api.' . $u", ""), "C"),
    "a method that only sounds like it": (CURL.format("$x->fetchThing()", ""), "C"),
    "a request value in it": (CURL.format(f"'https://api.example.com/?q=' . {GET}['q']", ""), "C"),
    "an address of the request": (CURL.format(f"{GET}['u']", ""), "C"),
    "an address that may be either": (CURL.format(f"$a ? {HERE} : {GET}['u']", ""), "C"),
    "an address that is not known": (CURL.format("$u", ""), "C"),
    "a handle that is not known": ("echo curl_exec($c);\n", "C"),
    "the certificate not checked": (CURL.format(HERE, "curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);\n"), "C"),
    "the host not checked": (GIVEN.format("curl_setopt_array($c, [CURLOPT_SSL_VERIFYHOST => 0]);"), "C"),
    "checked only sometimes": (CURL.format(HERE, "curl_setopt($c, CURLOPT_SSL_VERIFYPEER, !$x);\n"), "C"),
    "options that are not written out": (GIVEN.format("curl_setopt_array($c, $options);"), "C"),
    "an option that is not named": (GIVEN.format("curl_setopt($c, $k, $v);"), "C"),
    "a helper that switches the check off": ("function off($h) { curl_setopt($h, CURLOPT_SSL_VERIFYPEER, 0); }\n"
                                             + GIVEN.format("off($c);"), "C"),
    "a helper of a helper": ("function off($h) { curl_setopt($h, CURLOPT_SSL_VERIFYPEER, 0); }\n"
                             "function set($h) { off($h); }\n" + GIVEN.format("set($c);"), "C"),
    "the handle under another name": (GIVEN.format("$h = $c;\ncurl_setopt($h, CURLOPT_SSL_VERIFYPEER, 0);"), "C"),
    "a helper that is not known": (GIVEN.format("$x->prepare($c);"), "C"),
    "a context that checks nothing": ("$x = stream_context_create(['ssl' => ['verify_peer' => false]]);\n"
                                      f"echo file_get_contents({HERE}, false, $x);\n", "C"),
}


@pytest.mark.parametrize("code, level", REPLIES.values(), ids=REPLIES)
def test_the_reply_of_a_chosen_server_is_for_review(tmp_path, code, level):
    assert levels(tmp_path, code, "PHP-CONSUME-001") == level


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


CHECKING = {"a check left on": ("'verify' => true", "R"), "a check switched off": ("'verify' => false", "C"),
            "a check set by a variable": ("'verify_peer' => $v", "C")}


@pytest.mark.parametrize("option, level", CHECKING.values(), ids=CHECKING)
def test_a_check_that_is_switched_off_anywhere_keeps_client_replies_certain(tmp_path, option, level):
    code = f"$o = [{option}];\necho file_get_contents('https://api.example.com/x');\n"
    assert levels(tmp_path, code, "PHP-CONSUME-001") == level


# ------------------------------------------------------------------ a reply is lowered only by an accept-list

ASK = "$c = curl_init(" + HERE + ");\n{}\n$r = curl_exec($c);\necho $r;\n"
HANDLE = {
    "harmless options": ("curl_setopt($c, CURLOPT_RETURNTRANSFER, true);\ncurl_setopt($c, \\CURLOPT_TIMEOUT, $t);\n"
                         "curl_setopt($c, CURLOPT_HTTPHEADER, ['Accept: a/b', 'Authorization: Bearer ' . $k]);\n"
                         "curl_setopt($c, CURLOPT_POSTFIELDS, $body);\ncurl_setopt($c, CURLOPT_SSL_VERIFYHOST, 2);", "R"),
    "a test of the handle": ("if (!$c || $c === false) { exit; }\nif ($c) { $e = curl_error($c); }", "R"),
    "a proxy of the request": (f"curl_setopt($c, CURLOPT_PROXY, {GET}['p']);", "C"),
    "a fixed proxy": ("curl_setopt($c, CURLOPT_PROXY, 'p:1');", "C"),
    "connect to": (f"curl_setopt($c, CURLOPT_CONNECT_TO, [{GET}['p']]);", "C"),
    "resolve": (f"curl_setopt($c, CURLOPT_RESOLVE, [{GET}['p']]);", "C"),
    "a port": (f"curl_setopt($c, CURLOPT_PORT, {GET}['p']);", "C"),
    "a header that names the host": (f"curl_setopt($c, CURLOPT_HTTPHEADER, ['Host: ' . {GET}['h']]);", "C"),
    "headers from a variable": ("curl_setopt($c, CURLOPT_HTTPHEADER, $h);", "C"),
    "a method of the request": (f"curl_setopt($c, CURLOPT_CUSTOMREQUEST, {GET}['m']);", "C"),
    "a callback": ("curl_setopt($c, CURLOPT_HEADERFUNCTION, 'f');", "C"),
    "a numbered option": ("curl_setopt($c, 10004, $p);", "C"),
    "options from an element": ("curl_setopt_array($c, $all['curl']);", "C"),
    "spread options": ("curl_setopt_array($c, [CURLOPT_TIMEOUT => 1, ...$more]);", "C"),
    "a parenthesized copy": (f"$h = ($c);\ncurl_setopt($h, CURLOPT_SSL_VERIFYPEER, false);", "C"),
    "a ternary": (f"$h = $a ? $c : null;\ncurl_setopt($h, CURLOPT_URL, {GET}['u']);", "C"),
    "a reference": (f"$h = &$c;\ncurl_setopt($h, CURLOPT_URL, {GET}['u']);", "C"),
    "a copied handle": (f"$h = curl_copy_handle($c);\ncurl_setopt($h, CURLOPT_URL, {GET}['u']);", "C"),
    "a foreach": (f"foreach ([$c] as $h) curl_setopt($h, CURLOPT_URL, {GET}['u']);", "C"),
    "a closure": (f"$f = function () use ($c) {{ curl_setopt($c, CURLOPT_URL, {GET}['u']); }};\n$f();", "C"),
    "an arrow function": (f"$f = fn() => curl_setopt($c, CURLOPT_URL, {GET}['u']);\n$f();", "C"),
    "a variable variable": ("$$name = 1;", "C"),
    "packed by name": ("$a = compact('c');", "C"),
    "an include": ("require 'opts.php';", "C"),
    "kept in a property": ("$this->handles[] = $c;", "C"),
}


@pytest.mark.parametrize("extra, level", HANDLE.values(), ids=HANDLE)
def test_every_use_of_the_handle_is_read(tmp_path, extra, level):
    assert levels(tmp_path, ASK.format(extra), "PHP-CONSUME-001") == level


def _fn(body):
    return "function f($x) {\n" + body + "}\n"


PLACES = {
    "a local of a function": (_fn(ASK.format("")), "R"),
    "a global of a function": (_fn("global $c;\n" + ASK.format("")), "C"),
    "a parameter": ("function f($c) { if (!$c) { $c = curl_init(" + HERE + "); } $r = curl_exec($c); echo $r; }\n", "C"),
    "a static": (_fn("static $c;\n" + ASK.format("")), "C"),
    "a top variable that a function takes": (f"function f() {{ global $c; curl_setopt($c, CURLOPT_URL, {GET}['u']); }}\n"
                                             + ASK.format("f();"), "C"),
    "a top variable through GLOBALS": (f"function f() {{ curl_setopt($GLOBALS['c'], CURLOPT_URL, {GET}['u']); }}\n"
                                       + ASK.format("f();"), "C"),
    "GLOBALS of another name": ("function f() { $GLOBALS['other'] = 1; }\n" + ASK.format("f();"), "R"),
    "an address set later": (CURL.format(HERE, "") + f"curl_setopt($c, CURLOPT_URL, {GET}['u']);\ncurl_exec($c);\n", "R"),
    "an address set later in a loop": ("$c = curl_init(" + HERE + ");\nforeach ($l as $i) { $r = curl_exec($c); echo $r;\n"
                                       f"curl_setopt($c, CURLOPT_URL, {GET}['u']); }}\n", "C"),
    "set later, in a loop that changes nothing else": (
        "$c = curl_init(" + HERE + ");\nwhile ($x) { mysqli_query($db, curl_exec($c));\n"
        f"curl_setopt($c, CURLOPT_URL, {GET}['u']); }}\n", "C"),
    "a bad address before": (f"$c = curl_init();\ncurl_setopt($c, CURLOPT_URL, {GET}['u']);\n"
                             f"curl_setopt($c, CURLOPT_URL, {HERE});\n$r = curl_exec($c);\necho $r;\n", "C"),
    "an include before the handle": ("require 'setup.php';\n" + CURL.format(HERE, ""), "R"),
    "an include after the last use": (CURL.format(HERE, "") + "require 'footer.php';\n", "R"),
    "an include in the loop of the use": ("$c = curl_init(" + HERE + ");\nforeach ($l as $i) { $r = curl_exec($c); "
                                          "echo $r; require 'o.php'; }\n", "C"),
    "no address": ("$c = curl_init();\n$r = curl_exec($c);\necho $r;\n", "C"),
    "two blocks of one name": (CURL.format(HERE, "") + CURL.format(HERE, ""), "R"),
}


@pytest.mark.parametrize("code, level", PLACES.values(), ids=PLACES)
def test_the_handle_is_a_plain_local_variable(tmp_path, code, level):
    assert levels(tmp_path, code, "PHP-CONSUME-001") == level


OFF = {
    "a key set in an array": "$o['ssl']['verify_peer'] = false;",
    "verify in an array": "$o['verify'] = false;",
    "the constant of the client": "$o = [RequestOptions::VERIFY => false];",
    "an option of a context": "stream_context_set_option($x, 'ssl', 'verify_peer_name', false);",
    "self signed": "$o = ['ssl' => ['allow_self_signed' => true]];",
    "a curl option anywhere": "curl_setopt($other, CURLOPT_SSL_VERIFYPEER, $v);",
}


@pytest.mark.parametrize("line", OFF.values(), ids=OFF)
def test_no_reply_is_lowered_where_a_certificate_check_is_touched(tmp_path, line):
    (tmp_path / "other.php").write_text(f"<?php\n{line}\n", encoding="utf-8")
    assert levels(tmp_path, CURL.format(HERE, ""), "PHP-CONSUME-001") == "C"
    assert levels(tmp_path, f"echo file_get_contents({HERE});\n", "PHP-CONSUME-001") == "C"
    assert levels(tmp_path, f"echo Http::get({HERE})->body();\n", "PHP-CONSUME-001") == "C"


@pytest.mark.parametrize("line", ["$o['verify'] = true;", "$o = ['ssl' => ['verify_peer' => true, 'allow_self_signed' => false]];",
                                  "curl_setopt($x, CURLOPT_SSL_VERIFYHOST, 2);", "if ($action === 'verify') {}"])
def test_a_check_that_is_surely_on_changes_nothing(tmp_path, line):
    (tmp_path / "other.php").write_text(f"<?php\n{line}\n", encoding="utf-8")
    assert levels(tmp_path, CURL.format(HERE, ""), "PHP-CONSUME-001") == "R"


GUZZLE = "$g = new \\GuzzleHttp\\Client({});\n"
SAID = "echo $r->getBody();\n"
CLIENTS = {
    "the facade": (f"echo Http::get({HERE})->body();\n", "R"),
    "a harmless chain": (f"echo Http::withToken($t)->timeout(3)->get({HERE}, $q)->body();\n", "R"),
    "a plain client": (GUZZLE.format("") + f"$r = $g->get({HERE}, ['timeout' => 2, 'verify' => true]);\n" + SAID, "R"),
    "a base address of the request": (f"echo Http::baseUrl({GET}['u'])->get(config('a.path'))->body();\n", "C"),
    "a fixed base address": (f"echo Http::baseUrl('https://a.example.com')->get({HERE})->body();\n", "C"),
    "options of the chain": (f"echo Http::withOptions(['proxy' => {GET}['p']])->get({HERE})->body();\n", "C"),
    "a host header": (f"echo Http::withHeaders(['Host' => {GET}['h']])->get({HERE})->body();\n", "C"),
    "a proxy in the call": (GUZZLE.format("") + f"$r = $g->get({HERE}, ['proxy' => {GET}['p']]);\n" + SAID, "C"),
    "options that are not written": (GUZZLE.format("") + f"$r = $g->get({HERE}, $o);\n" + SAID, "C"),
    "a client given options": (GUZZLE.format("$o") + f"$r = $g->get({HERE});\n" + SAID, "C"),
    "a client with a base": (GUZZLE.format("['base_uri' => config('a')]") + f"$r = $g->get({HERE});\n" + SAID, "C"),
    "a client that is passed on": (GUZZLE.format("") + f"prepare($g);\n$r = $g->get({HERE});\n" + SAID, "C"),
    "a client of a caller": (f"function f(\\GuzzleHttp\\Client $g) {{ $r = $g->get({HERE});\n{SAID}}}\n", "C"),
    "options for every client": ("Http::globalOptions($o);\n" + f"echo Http::get({HERE})->body();\n", "C"),
    "a relative address": ("echo Http::get('u')->body();\n", "C"),
    "a plain fetch": (f"echo file_get_contents({HERE});\n", "R"),
    "a written context": (f"$x = stream_context_create(['http' => ['method' => 'GET', 'header' => 'apikey: ' . $k]]);\n"
                          f"echo file_get_contents({HERE}, false, $x);\n", "R"),
    "a proxy in the context": (f"$x = stream_context_create(['http' => ['proxy' => {GET}['p']]]);\n"
                               f"echo file_get_contents({HERE}, false, $x);\n", "C"),
    "a context from elsewhere": (f"echo file_get_contents({HERE}, false, $x);\n", "C"),
    "a context that is changed": ("$x = stream_context_create([]);\nprepare($x);\n"
                                  f"echo file_get_contents({HERE}, false, $x);\n", "C"),
    "a default context": (f"stream_context_set_default($o);\necho file_get_contents({HERE});\n", "C"),
}


@pytest.mark.parametrize("code, level", CLIENTS.values(), ids=CLIENTS)
def test_every_use_of_the_client_is_read(tmp_path, code, level):
    assert levels(tmp_path, code, "PHP-CONSUME-001") == level


STORED = {
    "a record": "$row = $db->query('SELECT u FROM s')->fetchArray();\n" + CURL.format("$row['u']", ""),
    "a column, trimmed": "$u = $db->querySingle('SELECT u FROM s');\n" + CURL.format("rtrim($u, '/') . '/x'", ""),
    "a record, fetched plainly": "$row = $db->query('SELECT u FROM s')->fetchArray();\necho file_get_contents('https://' . $row['u']);\n",
    "a reply of a stored server": ("$u = $db->querySingle('SELECT u FROM s');\n" + CURL.format("$u", "")
                                   + "$d = curl_init(json_decode($r)->u);\necho curl_exec($d);\n"),
}


def _consume(tmp_path, code):
    (tmp_path / "z.php").write_text("<?php\n" + code, encoding="utf-8")
    found, _ = scan(php.build(Path(str(tmp_path))))      # build() keeps a model per object
    return [f.description for f in found if f.check_id == "PHP-CONSUME-001"]


@pytest.mark.parametrize("code", STORED.values(), ids=STORED)
def test_a_stored_address_says_to_check_who_can_save_it(tmp_path, code):
    said = _consume(tmp_path, code)
    assert said and all("who can save it" in text for text in said)


def test_a_written_address_is_not_called_stored(tmp_path):
    said = _consume(tmp_path, CURL.format(HERE, ""))
    assert said and "who can save it" not in said[0]


ASKED = {
    "a key of the request": "getenv($_GET['k'])",
    "a header by a part of the request": "getenv('HTTP_' . $_GET['k'])",
    "what an unknown function gives": "choose($db->querySingle('SELECT u FROM s'))",
}


@pytest.mark.parametrize("address", ASKED.values(), ids=ASKED)
def test_an_address_that_is_not_known_to_be_the_apps_stays_certain(tmp_path, address):
    assert levels(tmp_path, CURL.format(address, ""), "PHP-CONSUME-001") == "C"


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
    assert time.monotonic() - begun < 12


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
    "a setting and something unknown": (CURL.format("str_replace('a', $u, getenv('X'))", ""), "PHP-CONSUME-001", "C"),
    "gathered with something unknown": (
        "$s = getenv('X');\nforeach ($l as $i) { $s .= $u; }\n" + CURL.format("$s", ""), "PHP-CONSUME-001", "C"),
    "one of two addresses": (CURL.format("$a ? 'https://a.example.com/' : $u", ""), "PHP-CONSUME-001", "C"),
    "a reply beside the request": (CURL.format(HERE, "") + f"mysqli_query($db, 'SELECT ' . $r . {GET}['a']);\n",
                                   "SQLI-001", "C"),
}


@pytest.mark.parametrize("code, rule, level", HELD.values(), ids=HELD)
def test_a_quieter_rule_stays_narrow(tmp_path, code, rule, level):
    assert levels(tmp_path, code, rule) == level
