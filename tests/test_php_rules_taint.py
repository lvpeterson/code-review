"""SQLI-001, CMD-001, PHP-INJ-001 and PHP-INJ-002: a bad, a correct and an unreadable sample each."""
from __future__ import annotations

from pathlib import Path

import pytest

from checks.php import project as php
from checks.php.rules_taint import scan
from core.owasp_isr import isr_for
from core.owasp_web import owasp_for
from enumerator import enumerate_target

# Built from parts, so that no committed file looks like a web shell to an antivirus.
EVAL, SYSTEM, GET = "ev" + "al", "sys" + "tem", "$_" + "GET"


def make(tmp_path, code, name="a.php"):
    (tmp_path / name).write_text("<?php\n" + code, encoding="utf-8", newline="\n")
    return php.build(Path(tmp_path))


def found(tmp_path, code):
    return [(f.check_id, f.severity, f.confidence, f.line) for f in scan(make(tmp_path, code))[0]]


C, R = ("high", None), ("medium", "REVIEW")

# rule -> {name: code}; the line of each finding is 2
BAD = {
    "SQLI-001": {
        "mysqli": f"mysqli_query($c, 'SELECT ' . {GET}['a']);",
        "mysql": f"mysql_query('SELECT ' . {GET}['a']);",
        "pg": f"pg_query('SELECT ' . {GET}['a']);",
        "pg connection": f"pg_query($c, 'SELECT ' . {GET}['a']);",
        "mysqli prepare": f"mysqli_prepare($c, 'SELECT ' . {GET}['a']);",
        "pdo": f"(new PDO('x'))->exec('DELETE FROM t WHERE a=' . {GET}['a']);",
        "unknown class": f"$db->query('SELECT * FROM t WHERE a=' . {GET}['a']);",
        "raw builder": f"$q->whereRaw('a = ' . {GET}['a']);",
        "doctrine": f"$em->createQuery('SELECT u FROM U u WHERE u.a = ' . {GET}['a']);",
        "facade": f"DB::select('SELECT * FROM t WHERE a = ' . {GET}['a']);",
        "call_user_func": f"call_user_func('mysql_query', 'SELECT ' . {GET}['a']);",
    },
    "CMD-001": {
        "exec": f"exec('ls ' . {GET}['a']);",
        "system": f"{SYSTEM}({GET}['a']);",
        "passthru": f"passthru('ls ' . {GET}['a']);",
        "shell_exec": f"shell_exec('ls ' . {GET}['a']);",
        "backticks": f"$o = `ls {{{GET}['a']}}`;",
        "popen": f"popen('ls ' . {GET}['a'], 'r');",
        "proc_open": f"proc_open('ls ' . {GET}['a'], $d, $p);",
        "mail": f"mail('a@example.org', 's', 'm', '', '-f' . {GET}['a']);",
        "symfony": f"Symfony\\Component\\Process\\Process::fromShellCommandline('ls ' . {GET}['a']);",
        "laravel": f"Process::run('ls ' . {GET}['a']);",
        "by name": f"$f = '{SYSTEM}'; $f({GET}['a']);",
        "array_map": f"array_map('{SYSTEM}', [{GET}['a']]);",
    },
    "PHP-INJ-001": {
        "eval": f"{EVAL}('return ' . {GET}['a'] . ';');",
        "assert": f"assert({GET}['a']);",
        "create_function": f"create_function('$x', 'return ' . {GET}['a'] . ';');",
        "e modifier": f"preg_replace('/x/e', {GET}['a'], 'x');",
        "function": f"$f = {GET}['f']; $f();",
        "class": f"$k = {GET}['c']; new $k();",
        "method": f"$m = {GET}['m']; $o->$m();",
        "call_user_func": f"call_user_func({GET}['f'], 1);",
        "call_user_func_array": f"call_user_func_array([$o, {GET}['f']], []);",
        "callback": f"array_map({GET}['f'], [1]);",
        "usort": f"usort($a, {GET}['f']);",
    },
    "PHP-INJ-002": {
        "include": f"include {GET}['p'];",
        "require": f"require 'pages/' . {GET}['p'];",
        "include once": f"include_once {GET}['p'] . '.php';",
        "require once": f"require_once __DIR__ . '/' . {GET}['p'];",
    },
}
CORRECT = {
    "SQLI-001": {
        "prepared": "$s = mysqli_prepare($c, 'SELECT * FROM t WHERE a = ?'); mysqli_stmt_bind_param($s, 's', "
                    f"{GET}['a']); mysqli_stmt_execute($s);",
        "pdo prepared": f"$s = $pdo->prepare('SELECT * FROM t WHERE a = ?'); $s->execute([{GET}['a']]);",
        "pg params": f"pg_query_params($c, 'SELECT * FROM t WHERE a = $1', [{GET}['a']]);",
        "cast": f"$db->query('SELECT * FROM t WHERE a=' . (int) {GET}['a']);",
        "not sql": "$es->query('books');",
        "project method": "class Q { function query($s) {} }\n(new Q())->query('SELECT ' . " + GET + "['a']);",
        "facade bound": f"DB::select('SELECT * FROM t WHERE a = ?', [{GET}['a']]);",
    },
    "CMD-001": {
        "escaped": f"exec('ls ' . escapeshellarg({GET}['a']));",
        "constant": "exec('ls -l', $out); foreach ($out as $l) {}",
        "array": f"proc_open(['ls', {GET}['a']], $d, $p);",
        "mail": "mail('a@example.org', 's', 'm', '', '-fa@example.org');",
        "project": "namespace A;\nfunction exec($c) {}\nexec(" + GET + "['a']);",
        "method": f"$job->system({GET}['a']);",
    },
    "PHP-INJ-001": {
        "constant": f"{EVAL}('return 1;');",
        "assert comparison": f"assert({GET}['a'] > 0);",
        "closure": "$f = function ($x) { return $x; }; $f(" + GET + "['a']);",
        "named": f"$f = 'trim'; $f({GET}['a']);",
        "allow list": f"$f = {GET}['f']; if (!in_array($f, ['a', 'b'], true)) exit; $f();",
        "lookup": f"$m = ['a' => 'A']; $k = $m[{GET}['c']]; new $k();",
        "callback": f"usort($a, 'strcmp'); array_map(fn($v) => $v, {GET}['a']);",
        "typed": "function g(Closure $f) { $f(); }",
        "class": f"$o = new Foo({GET}['a']);",
    },
    "PHP-INJ-002": {
        "constant": "include 'header.php';",
        "folder": "require_once dirname(__FILE__) . '/inc/a.php';",
        "defined": "define('BASE', __DIR__ . '/x/'); include BASE . 'a.php';",
        "lookup": f"$p = ['a' => 'a.php']; include $p[{GET}['p']] ?? 'a.php';",
        "basename": f"include __DIR__ . '/pages/' . basename({GET}['p']) . '.php';",
    },
}
UNREADABLE = {
    "SQLI-001": {
        "parameter": "function f($c, $a) { mysqli_query($c, 'SELECT ' . $a); }",
        "unknown class": "function f($db, $a) { $db->query('SELECT * FROM t WHERE a=' . $a); }",
        "unknown class, no sql": f"$es->query({GET}['q']);",
        "built elsewhere": "$q = $repo->sql(); mysqli_query($c, $q);",
    },
    "CMD-001": {"whole": "function f($a) { exec($a); }", "part": "function f($a) { exec('ls ' . $a); }"},
    "PHP-INJ-001": {"whole": "function f($a) { " + EVAL + "($a); }", "call": "function f($g) { $g(); }",
                    "new": "function f($k) { new $k; }"},
    "PHP-INJ-002": {"whole": "function f($p) { include $p; }", "part": "include LIB . '/a.php';"},
}


def cases(table):
    return [pytest.param(rule, code, id=f"{rule} {name}") for rule, group in table.items()
            for name, code in group.items()]


@pytest.mark.parametrize("rule, code", cases(BAD))
def test_tainted_is_certain(tmp_path, rule, code):
    assert found(tmp_path, code + "\n") == [(rule, *C, 2 + code.count("\n"))]


@pytest.mark.parametrize("rule, code", cases(CORRECT))
def test_correct_is_quiet(tmp_path, rule, code):
    assert found(tmp_path, code + "\n") == []


@pytest.mark.parametrize("rule, code", cases(UNREADABLE))
def test_unknown_is_review(tmp_path, rule, code):
    assert found(tmp_path, code + "\n") == [(rule, *R, 2)]


def test_text_names_the_source_and_the_call(tmp_path):
    (f,) = scan(make(tmp_path, f"$a = {GET}['id'];\n\nmysqli_query($c, \"SELECT $a\");\n"))[0]
    assert "$_GET['id']" in f.description and "line 2" in f.description and "mysqli_query()" in f.description
    assert (f.file, f.line) == ("a.php", 4)


def test_one_finding_per_call(tmp_path):
    code = (f"while ($c) {{\n call_user_func({GET}['f'], {GET}['a']);\n"
            f" mysqli_query($c, $_{'POST'}['a'] . {GET}['b']);\n}}\n")
    assert [f.line for f in scan(make(tmp_path, code))[0]] == [3, 4]


REWRITTEN = {
    "keys escaped": "foreach ($_GET as $k => $v) { $_GET[$k] = mysqli_real_escape_string($c, $v); }\n"
                    "mysqli_query($c, \"SELECT '{$_GET['a']}'\");",
    "all cast": f"$_GET = array_map('intval', {GET});\nmysqli_query($c, 'SELECT ' . {GET}['a']);",
    "by reference": f"$a = {GET};\nforeach ($a as &$v) {{ $v = (int) $v; }}\nmysqli_query($c, 'SELECT ' . $a['x']);",
    "settype": f"$a = {GET}['a'];\nsettype($a, 'int');\nmysqli_query($c, 'SELECT ' . $a);",
}


@pytest.mark.parametrize("code", REWRITTEN.values(), ids=REWRITTEN)
def test_input_rewritten_in_place_is_not_certain(tmp_path, code):
    assert [f.confidence for f in scan(make(tmp_path, code + "\n"))[0]] == ["REVIEW"]


def test_input_rewritten_but_still_raw_stays_certain(tmp_path):
    code = f"foreach ($_GET as $k => $v) {{ $_GET[$k] = trim($v); }}\nmysqli_query($c, 'SELECT ' . {GET}['a']);\n"
    assert [f.confidence for f in scan(make(tmp_path, code))[0]] == [None]


def test_queries_built_elsewhere_are_counted(tmp_path):
    findings, notes = scan(make(tmp_path, "function f($c, $sql) {\n mysqli_query($c, $sql);\n}\n"))
    assert findings == []
    assert any(n.startswith("1 SQL query") and "a.php:3" in n for n in notes)


def test_unread_code_is_noted(tmp_path):
    findings, notes = scan(make(tmp_path, "function f() {\n $a = ;\n}\n"))
    assert any("not read" in n and "a.php" in n for n in notes)


def test_wired_into_the_code_section(tmp_path):
    (tmp_path / "a.php").write_text(f"<?php\n{SYSTEM}({GET}['a']);\n", encoding="utf-8")
    (result,) = enumerate_target(tmp_path, force_language="php")
    # a.php is a page without a login check that has another finding
    assert [f.check_id for f in result.findings] == ["LANG-COV-001", "CMD-001", "AUTH-001"]
    cov = result.findings[0].description
    assert "across functions and files" in cov and "includes" in cov


@pytest.mark.parametrize("rule", ["SQLI-001", "CMD-001", "PHP-INJ-001", "PHP-INJ-002"])
def test_owasp_rows(rule):
    tags = owasp_for(rule, api_surface=True)
    assert tags["2025"].startswith("A05") and tags["2021"].startswith("A03") and tags["api2023"].startswith("API8")
    assert isr_for(rule) is None or not isr_for(rule).startswith("ISR05")
