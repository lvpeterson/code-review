"""Following values inside one function: how they travel, and what `safe_for` calls harmless.

Each snippet ends in a query, a command, code or an include. "C" is a certain finding, "R" a REVIEW one, None nothing.
"""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from checks.php import project as php
from checks.php.flow import Use, analyse, safe_for, values_of
from checks.php.rules_taint import scan


def make(tmp_path, code, **files):
    (tmp_path / "a.php").write_text("<?php\n" + code, encoding="utf-8", newline="\n")
    for name, text in files.items():
        (tmp_path / f"{name}.php").write_text("<?php\n" + text, encoding="utf-8", newline="\n")
    return php.build(Path(tmp_path))


def verdict(tmp_path, code, **files):
    findings = scan(make(tmp_path, code, **files))[0]
    found = [f for f in findings if f.file == "a.php"]
    if not found:
        return None
    return "R" if all(f.confidence == "REVIEW" for f in found) else "C"


def q(expression):
    return f"mysqli_query($c, {expression});\n"


RAW = "$x = $_GET['a'];\n"
SEL = '"SELECT * FROM t WHERE a = '

TRAVEL = {
    "assignment": RAW + "$y = $x;\n" + q(SEL + '" . $y'),
    "interpolation": RAW + q(SEL + '$x"'),
    "braces": "$r = $_GET;\n" + q(SEL + "{$r['a']}\""),
    "heredoc": RAW + q("<<<SQL\nSELECT * FROM t\nWHERE a = $x\nSQL\n"),
    "whole value": q("$_POST['q']"),
    "compound": RAW + "$s = 'SELECT 1 WHERE a=';\n$s .= $x;\n" + q("$s"),
    "array element": "$a = ['k' => $_GET['a']];\n" + q(SEL + "\" . $a['k']"),
    "array append": "$a = [];\n$a[] = $_GET['a'];\n" + q(SEL + '" . implode(",", $a)'),
    "array key": "$a = [];\n$a[$_GET['a']] = 1;\n" + q(SEL + '" . implode(",", array_keys($a))'),
    "list": "list($x, $y) = [$_GET['a'], 1];\n" + q(SEL + '$x"'),
    "short list": "[$x, $y] = explode(',', $_GET['a']);\n" + q(SEL + '$y"'),
    "foreach": "foreach ($_POST['ids'] as $k => $v) {\n" + q(SEL + '$v"') + "}\n",
    "foreach key": "foreach ($_POST as $k => $v) {\n" + q('"UPDATE t SET $k = 1"') + "}\n",
    "match": "$x = match (1) { 1 => $_GET['a'], default => 'b' };\n" + q(SEL + '$x"'),
    "ternary": "$x = rand() ? $_GET['a'] : 'b';\n" + q(SEL + '$x"'),
    "short ternary": "$x = $_GET['a'] ?: 'b';\n" + q(SEL + '$x"'),
    "coalesce": "$x = $_GET['a'] ?? 'b';\n" + q(SEL + '$x"'),
    "coalesce assign": "$x = null;\n$x ??= $_GET['a'];\n" + q(SEL + '$x"'),
    "pipe": "$x = $_GET['a'] |> trim(...);\n" + q(SEL + '$x"'),
    "closure use": RAW + "$f = function () use ($x, $c) {\n" + q(SEL + '$x"') + "};\n",
    "arrow": RAW + "$f = fn () => mysqli_query($c, 'SELECT ' . $x);\n",
    "reference": "$y = 'a';\n$x = &$y;\n$y = $_GET['a'];\n" + q(SEL + '$y"'),
    "property": "$this->v = $_GET['a'];\n" + q(SEL + '" . $this->v'),
    "object property": "$d = json_decode(file_get_contents('php://input'));\n" + q(SEL + "'{$d->name}'\""),
    "compact": RAW + "$a = compact('x');\n" + q(SEL + '" . $a["x"]'),
    "call result": "$x = trim($_GET['a']);\n" + q(SEL + '$x"'),
    "project call": "function h($v) { return $v; }\n$x = h($_GET['a']);\n" + q(SEL + '$x"'),
    "sprintf": q("sprintf('SELECT * FROM t WHERE a = %s', $_GET['a'])"),
    "implode": q('"SELECT * FROM t WHERE a IN (" . implode(",", $_GET["ids"]) . ")"'),
    "array map": "$ids = array_map('trim', $_GET['ids']);\n" + q(SEL + '" . implode(",", $ids)'),
    "server": q(SEL + "\" . $_SERVER['HTTP_HOST']"),
    "server uri": q(SEL + "\" . $_SERVER['REQUEST_URI']"),
    "headers": "$h = getallheaders();\n" + q(SEL + "\" . $h['X']"),
    "filter_input": "$x = filter_input(INPUT_GET, 'a');\n" + q(SEL + '$x"'),
    "request": "$x = $request->input('a');\n" + q(SEL + '$x"'),
    "env request key": q(SEL + "\" . getenv('HTTP_X')"),
    "default argument": q(SEL + "\" . config('a', $_GET['a'])"),
    "env default": q(SEL + "\" . env('A', $_GET['a'])"),
    "if join": "$x = 'a';\nif ($c) { $x = $_GET['a']; }\n" + q(SEL + '$x"'),
    "else join": "if ($c) { $x = $_GET['a']; } else { $x = 'a'; }\n" + q(SEL + '$x"'),
    "elseif join": "if ($c) { $x = 1; } elseif ($d) { $x = $_GET['a']; } else { $x = 2; }\n" + q(SEL + '$x"'),
    "switch join": "$x = 1;\nswitch ($c) { case 1: $x = $_GET['a']; break; default: $x = 2; }\n" + q(SEL + '$x"'),
    "loop carried": "$p = 'a';\nwhile ($c) {\n" + q(SEL + '$p"') + "$p = $_GET['a'];\n}\n",
    "loop chain": "$a = 1; $b = 1; $d = 1;\nfor ($i = 0; $i < 3; $i++) { $d = $b; $b = $a; $a = $_GET['a']; }\n"
                  + q(SEL + '$d"'),
    "deep loop": "$p = 'a';\nwhile ($c) { while ($c) { while ($c) {\n" + q(SEL + '$p"') + "$p = $_GET['a'];\n} } }\n",
    "break": "$x = 'a';\nwhile ($c) { if ($d) { $x = $_GET['a']; break; } }\n" + q(SEL + '$x"'),
    "catch": "$x = 'a';\ntry { $x = $_GET['a']; f(); $x = 'b'; } catch (E $e) {\n" + q(SEL + '$x"') + "}\n",
    "raw next to safe": RAW + q(SEL + '" . (int) $x . " AND b = " . $x'),
    "safe joined with raw": RAW + "$y = intval($x) . $x;\n" + q(SEL + '$y"'),
    "global": "function f() {\n global $x;\n $x = $_GET['a'];\n" + q(SEL + '$x"') + "}\n",
    "static method form": "$x = $_GET['a'];\n$db = new mysqli();\n$db->query(\"SELECT $x\");\n",
}


@pytest.mark.parametrize("code", TRAVEL.values(), ids=TRAVEL)
def test_travel(tmp_path, code):
    assert verdict(tmp_path, code) == "C"


UNKNOWN = {
    "parameter": "function f($c, $x) {\n" + q(SEL + '$x"') + "}\n",
    "database row": "$r = mysqli_fetch_assoc($res);\n" + q(SEL + "\" . $r['id']"),
    "undefined at top": q(SEL + '$x"'),
    "variable variable": "function f($c, $n) {\n $x = 'a';\n $$n = 1;\n" + q(SEL + '$x"') + "}\n",
    "extract": "function f($c, $d) {\n $x = 'a';\n extract($d);\n" + q(SEL + '$x"') + "}\n",
    "include scope": "$x = 'a';\ninclude 'b.php';\n" + q(SEL + '$x"'),
    "parse_str": "function f($c, $s) {\n $x = 'a';\n parse_str($s);\n" + q(SEL + '$x"') + "}\n",
    "by ref project": "function g(&$v) {}\nfunction f($c) {\n $x = 'a';\n g($x);\n" + q(SEL + '$x"') + "}\n",
    "by ref builtin": "function f($c, $s) {\n $m = 'a';\n preg_match('/x/', $s, $m);\n" + q(SEL + '" . $m[0]') + "}\n",
    "by ref unknown method": "function f($c, $s) {\n $s->bind_result($n);\n" + q(SEL + '$n"') + "}\n",
    "global": "function f($c) {\n global $x;\n" + q(SEL + '$x"') + "}\n",
    "static": "function f($c) {\n static $x = 'a';\n" + q(SEL + '$x"') + "}\n",
    "reference": "function f($c, &$o) {\n $x = 'a';\n $o = &$x;\n g();\n" + q(SEL + '$x"') + "}\n",
    "goto": "function f($c) {\n $x = 'a';\n l: goto l;\n" + q(SEL + '$x"') + "}\n",
    "arithmetic": q(SEL + "\" . ($_GET['a'] + 1)"),
    "digest": q(SEL + "'\" . md5($_GET['a']) . \"'\""),
    "length": q(SEL + "\" . strlen($_GET['a'])"),
    "sprintf number": q("sprintf('SELECT * FROM t WHERE a = %d', $_GET['a'])"),
    "branch": "$x = 'a';\nif ($c) { $x = $unknown; }\n" + q(SEL + '$x"'),
    "project result": "function h($r) { return mysqli_fetch_row($r)[0]; }\n$sql = h($res);\n" + q('"SELECT $sql"'),
    "unresolved result": "$sql = $this->build();\n" + q("$sql"),
    "env key": q(SEL + "\" . getenv($k)"),
    "globals array": q(SEL + "\" . $GLOBALS['t']"),
}


@pytest.mark.parametrize("code", UNKNOWN.values(), ids=UNKNOWN)
def test_unknown(tmp_path, code):
    assert verdict(tmp_path, code, b="$y = 1;\n") == "R"


QUIET = {
    "constant": q('"SELECT 1"'),
    "constants joined": "$t = 'users';\n" + q('"SELECT * FROM $t"'),
    "defined": "define('P', 'wp_');\n" + q('"SELECT * FROM " . P . "users"'),
    "class constant": "class A { const T = 'x';\n function f($c) {\n" + q('"SELECT * FROM " . self::T') + "}\n}\n",
    "whole unknown query": "function f($c, $sql) {\n" + q("$sql") + "}\n",
    "config": q(SEL + "\" . config('a') . env('B') . getenv('C') . $_ENV['D'] . __DIR__ . PHP_EOL"),
    "auth id": q(SEL + '" . auth()->id() . Auth::id() . $request->user()->id'),
    "local undefined": "function f($c) {\n" + q(SEL + "'$x'\"") + "}\n",
    "overwritten": RAW + "$x = 'b';\n" + q(SEL + '$x"'),
    "unset": RAW + "unset($x);\n$x = 'a';\n" + q(SEL + '$x"'),
    "predicate": q(SEL + "\" . (int) isset($_GET['a']) . ($_GET['a'] == 1)"),
    "constant lookup": "$m = ['a' => 'name', 'b' => 'date'];\n$col = $m[$_GET['s']] ?? 'name';\n"
                       + q('"SELECT * FROM t ORDER BY $col"'),
    "constant lookup class": "class A { const M = ['a' => 'name'];\n function f($c) {\n"
                             + q('"SELECT * FROM t ORDER BY " . self::M[$_GET["s"]]') + "}\n}\n",
    "match constants": "$col = match ($_GET['s']) { 'a' => 'name', default => 'id' };\n"
                       + q('"SELECT * FROM t ORDER BY $col"'),
    "ternary constants": "$d = $_GET['d'] == 'a' ? 'asc' : 'desc';\n" + q('"SELECT * FROM t ORDER BY id $d"'),
    "project constant": "function h() { return 1; }\n$sql = h();\n" + q("$sql"),
    "pure of constants": "$t = strtolower('A');\n" + q('"SELECT * FROM " . trim($t)'),
}


@pytest.mark.parametrize("code", QUIET.values(), ids=QUIET)
def test_quiet(tmp_path, code):
    assert verdict(tmp_path, code) is None


ESC = "mysqli_real_escape_string($c, $_GET['a'])"
LIST = "['a', 'b']"
GUARD = "$s = $_GET['s'];\nif (!in_array($s, " + LIST + ", true)) { die('no'); }\n"
ORDER = '"SELECT * FROM t ORDER BY $s"'

# (code, expected)
SAFE = {
    "int cast": (RAW + q(SEL + '" . (int) $x'), None),
    "integer cast": (RAW + q(SEL + '" . (integer) $x'), None),
    "float bool": (RAW + q(SEL + '" . (float) $x . (bool) $x'), None),
    "intval floatval": (RAW + q(SEL + '" . intval($x) . floatval($x)'), None),
    "int quoted": (RAW + q(SEL + "'\" . (int) $x . \"'\""), None),
    "int command": ("system('kill ' . (int) $_GET['p']);\n", None),
    "int code": ("eval('$v = ' . intval($_GET['p']) . ';');\n", None),
    "int include": ("include 'pages/' . (int) $_GET['p'] . '.php';\n", None),
    "int param": ("function f($c, int $x, ?float $y, bool $z) {\n" + q(SEL + '$x $y $z"') + "}\n", None),
    "string param": ("function f($c, string $x) {\n" + q(SEL + '$x"') + "}\n", "R"),
    "int param changed": ("function f($c, int $x) {\n $x = $_GET['a'];\n" + q(SEL + '$x"') + "}\n", "C"),
    "framework int": (q(SEL + "\" . $request->integer('a') . $request->query->getInt('b')"), None),
    "framework int, project's": ("class R { function integer($k) { return $_GET[$k]; } }\n"
                                 + q(SEL + "\" . $request->integer($_GET['a'])"), "R"),     # one of these
    "project intval": ("namespace App;\nfunction intval($v) { return $v; }\n" + q(SEL + "\" . intval($_GET['a'])"),
                       "C"),
    "project escaper": ("function e($v) { return $v; }\n$y = e($_GET['a']);\n" + q(SEL + '$y"'), "C"),
    "filter int": ("$x = filter_var($_GET['a'], FILTER_VALIDATE_INT);\n" + q(SEL + '$x"'), None),
    "filter input int": ("$x = filter_input(INPUT_GET, 'a', FILTER_VALIDATE_INT);\n" + q(SEL + '$x"'), None),
    "filter int constant default": ("$x = filter_var($_GET['a'], FILTER_VALIDATE_INT, ['options' => "
                                    "['default' => 1]]);\n" + q(SEL + '$x"'), None),
    "filter int default": ("$x = filter_var($_GET['a'], FILTER_VALIDATE_INT, ['options' => "
                           "['default' => $_GET['b']]]);\n" + q(SEL + '$x"'), "C"),
    "filter int options unknown": ("$x = filter_var($_GET['a'], FILTER_VALIDATE_INT, $o);\n" + q(SEL + '$x"'), "C"),
    "filter url": ("$x = filter_var($_GET['a'], FILTER_VALIDATE_URL);\n" + q(SEL + "'$x'\""), "C"),
    "enum from": ("enum S: string { case A = 'a'; }\n$x = S::from($_GET['a']);\n" + q(SEL + "'{$x->value}'\""), None),
    "class from": ("class S { static function from($v) { return $v; } }\n$x = S::from($_GET['a']);\n"
                   + q(SEL + '$x"'), "C"),
    "in_array leaves": (GUARD + q(ORDER), None),
    "in_array throws": ("$s = $_GET['s'];\nif (!in_array($s, " + LIST + ", true)) throw new E();\n" + q(ORDER), None),
    "in_array returns": ("function f($c) {\n$s = $_GET['s'];\nif (false === in_array($s, " + LIST
                         + ", true)) { return; }\n" + q(ORDER) + "}\n", None),
    "in_array else leaves": ("$s = $_GET['s'];\nif (in_array($s, " + LIST + ", true)) {\n" + q(ORDER)
                             + "} else { exit; }\n" + q(ORDER), None),
    "in_array or die": ("$s = $_GET['s'];\nin_array($s, " + LIST + ", true) or die();\n" + q(ORDER), None),
    "in_array or condition": ("$s = $_GET['s'];\nif (!$s || !in_array($s, " + LIST + ", true)) exit;\n"
                              + q(ORDER), None),
    "in_array on the superglobal": ("if (!in_array($_GET['s'], " + LIST + ", true)) exit;\n"
                                    + q("\"SELECT * FROM t ORDER BY {$_GET['s']}\""), None),
    "in_array and condition": ("$s = $_GET['s'];\nif ($d && !in_array($s, " + LIST + ", true)) exit;\n" + q(ORDER),
                               "C"),
    "in_array does not leave": ("$s = $_GET['s'];\nif (!in_array($s, " + LIST + ", true)) { header('x'); }\n"
                                + q(ORDER), "C"),
    "in_array throw in try": ("$s = $_GET['s'];\ntry { if (!in_array($s, " + LIST + ", true)) throw new E(); }\n"
                              "catch (E $e) {}\n" + q(ORDER), "C"),
    "in_array then changed": (GUARD + "$s = $_GET['s'];\n" + q(ORDER), "C"),
    "in_array loose": ("$s = $_GET['s'];\nif (!in_array($s, " + LIST + ")) exit;\n" + q(ORDER), "R"),
    "in_array client list": ("$s = $_GET['s'];\nif (!in_array($s, $_GET['l'], true)) exit;\n" + q(ORDER), "C"),
    "in_array inside only": ("$s = $_GET['s'];\nif (in_array($s, " + LIST + ", true)) {\n" + q(ORDER) + "}\n", "R"),
    "in_array inside, used after": ("$s = $_GET['s'];\nif (in_array($s, " + LIST + ", true)) { }\n" + q(ORDER), "C"),
    "numeric guard": ("$s = $_GET['s'];\nif (!is_numeric($s)) exit;\n" + q(ORDER), "R"),
    "escape in quotes": (q(SEL + "'\" . " + ESC + " . \"'\""), None),
    "escape in double quotes": (q(SEL + '\\"" . ' + ESC + ' . "\\""'), None),
    "escape unquoted": (q(SEL + '" . ' + ESC), "C"),
    "escape in backticks": (q('"SELECT `" . ' + ESC + ' . "` FROM t"'), "C"),
    "escape in comment": (q('"SELECT 1 -- \'" . ' + ESC), "C"),
    "escape after closed quote": (q(SEL + "'b' AND c = \" . " + ESC), "C"),
    "escape after escaped quote": (q(SEL + "'it\\\\'s \" . " + ESC + " . \"'\""), None),
    "escape interpolated": ("$x = " + ESC + ";\n" + q(SEL + "'$x'\""), None),
    "escape interpolated raw": ("$x = " + ESC + ";\n" + q(SEL + '$x"'), "C"),
    "escape heredoc": ("$x = " + ESC + ";\n" + q("<<<SQL\nSELECT * FROM t WHERE a = '$x'\nSQL\n"), None),
    "escape method": ("$db = new mysqli();\n$x = $db->real_escape_string($_GET['a']);\n$db->query(\"SELECT '$x'\");\n",
                      None),
    "escape sprintf": (q("sprintf(\"SELECT * FROM t WHERE a = '%s'\", " + ESC + ")"), None),
    "escape sprintf unquoted": (q("sprintf('SELECT * FROM t WHERE a = %s', " + ESC + ")"), "C"),
    "escape implode": ("$v = [];\nforeach ($_POST['v'] as $i) { $v[] = mysqli_real_escape_string($c, $i); }\n"
                       + q("\"SELECT * FROM t WHERE a IN ('\" . implode(\"','\", $v) . \"')\""), None),
    "escape implode unquoted": ("$v = [" + ESC + "];\n" + q(SEL + '" . implode(",", $v)'), "C"),
    "escape compound": ("$s = \"SELECT * FROM t WHERE a = '\";\n$s .= " + ESC + ";\n$s .= \"'\";\n" + q("$s"), None),
    "escape in loop": ("$s = 'SELECT 1';\nforeach ($_POST as $v) {\n $s .= \" OR a = '\" . "
                       "mysqli_real_escape_string($c, $v) . \"'\";\n}\n" + q("$s"), None),
    "escape in loop unquoted": ("$s = 'SELECT 1';\nforeach ($_POST as $v) {\n $s .= ' OR a = ' . "
                                "mysqli_real_escape_string($c, $v);\n}\n" + q("$s"), "C"),
    "escape branches": ("if ($d) { $w = \" a = '\" . " + ESC + " . \"'\"; } else { $w = ' 1'; }\n"
                        + q('"SELECT * FROM t WHERE $w"'), None),
    "int loop": ("$in = '';\nforeach ($_GET['i'] as $v) { $in .= (int) $v . ','; }\n" + q('"SELECT $in 0"'), None),
    "int map": ("$i = array_map('intval', $_GET['i']);\n" + q('"SELECT " . implode(",", $i)'), None),
    "int map arrow": ("$i = array_map(fn($v) => (int) $v, $_GET['i']);\n" + q('"SELECT " . implode(",", $i)'), None),
    "int list": ("$i = [];\nforeach ($_GET['i'] as $v) { $i[] = (int) $v; }\n"
                 + q('"SELECT " . implode(",", $i)'), None),
    "pdo quote": ("$p = new PDO('x');\n$x = $p->quote($_GET['a']);\n$p->query(\"SELECT $x\");\n", None),
    "pdo quote typed": ("function f(PDO $p) {\n $p->query('SELECT ' . $p->quote($_GET['a']));\n}\n", None),
    "pdo quote inside quotes": ("$p = new PDO('x');\n$x = $p->quote($_GET['a']);\n$p->query(\"SELECT '$x'\");\n", "C"),
    "quote of unknown object": ("$x = $db->quote($_GET['a']);\n" + q('"SELECT $x"'), "R"),
    "mysql escape quoted": ("$x = mysql_real_escape_string($_GET['a']);\nmysql_query(\"SELECT '$x'\");\n", "R"),
    "mysql escape unquoted": ("$x = mysql_real_escape_string($_GET['a']);\nmysql_query(\"SELECT $x\");\n", "C"),
    "project escape": ("namespace A;\nfunction mysqli_real_escape_string($c, $v) { return $v; }\n"
                       + q("\"SELECT '\" . mysqli_real_escape_string($c, $_GET['a']) . \"'\""), "C"),
}
CHANGED = {f"escaped then {name}": (f"$x = {call};\n" + q(SEL + "'$x'\""), "C") for name, call in {
    "substr": f"substr({ESC}, 0, 5)", "replaced": f"str_replace('a', 'b', {ESC})",
    "urldecode": f"urldecode({ESC})", "stripslashes": f"stripslashes({ESC})",
    "decoded": f"html_entity_decode({ESC})", "trim": f"trim({ESC})", "sliced": f"{ESC}[0]",
}.items()}
NOT_SAFE = {f"{f} is not safe": (q(SEL + f"'\" . {f}($_GET['a']) . \"'\""), "C")
            for f in ("strip_tags", "trim", "escapeshellcmd", "realpath", "htmlspecialchars", "clean",
                      "escapeshellarg", "basename", "preg_quote")}
NOT_SAFE["addslashes in quotes is soft"] = (q(SEL + "'\" . addslashes($_GET['a']) . \"'\""), "R")
NOT_SAFE["addslashes outside quotes"] = (q(SEL + "\" . addslashes($_GET['a'])"), "C")
NOT_SAFE["addslashes in a command"] = ("system('ls ' . addslashes($_GET['a']));\n", "C")
NOT_SAFE["preg_replace filter"] = (q(SEL + "\" . preg_replace('/x/', '', $_GET['a'])"), "C")
ARG = "escapeshellarg($_GET['a'])"
COMMAND = {
    "shellarg": (f"system('ping ' . {ARG});\n", None),
    "shellarg option": (f"exec('convert --size=' . {ARG} . ' x');\n", None),
    "shellarg interpolated": (f"$a = {ARG};\nexec(\"ls -l $a\");\n", None),
    "shellarg backticks": (f"$a = {ARG};\n$o = `ls $a`;\n", None),
    "shellarg in quotes": (f"system(\"ping '\" . {ARG} . \"'\");\n", "C"),
    "shellarg in double quotes": (f"$a = {ARG};\nsystem('ping \"' . $a . '\"');\n", "C"),
    "shellarg is the program": (f"system({ARG});\n", "C"),
    "shellarg ends the program": (f"system('/usr/bin/' . {ARG});\n", "C"),
    "shellarg after separator": (f"system('ls -l; ' . {ARG});\n", "C"),
    "shellarg to a shell": (f"system('sh -c ' . {ARG});\n", "C"),
    "shellarg for sql": (q(SEL + f"\" . {ARG}"), "C"),
    "sql escape in command": (f"system(\"ping '\" . {ESC} . \"'\");\n", "C"),
    "html escape in command": ("system('ping ' . htmlspecialchars($_GET['a']));\n", "C"),
    "array safe program": ("proc_open(['/bin/ls', '-l', $_GET['a']], $d, $p);\n", None),
    "array safe program exe": (
        "new Symfony\\Component\\Process\\Process(['C:\\\\x\\\\ping.exe', $_GET['a']]);\n", None),
    "array other program": ("proc_open(['git', 'log', $_GET['a']], $d, $p);\n", "R"),
    "array shell": ("proc_open(['sh', '-c', $_GET['a']], $d, $p);\n", "C"),
    "array interpreter": ("$cmd = ['python3', '-c', $_GET['a']];\nproc_open($cmd, $d, $p);\n", "C"),
    "array client program": ("proc_open([$_GET['a']], $d, $p);\n", "C"),
    "array constants": ("proc_open(['git', 'status'], $d, $p);\n", None),
    "array built": ("$cmd = ['git'];\n$cmd[] = $_GET['a'];\nproc_open($cmd, $d, $p);\n", "R"),
}


@pytest.mark.parametrize("code, expected", {**SAFE, **CHANGED, **NOT_SAFE, **COMMAND}.values(),
                         ids={**SAFE, **CHANGED, **NOT_SAFE, **COMMAND})
def test_safe_forms(tmp_path, code, expected):
    assert verdict(tmp_path, code) == expected


# (code that sets $v, safe uses, unsafe uses)
USES = {
    "int": ("$v = (int) $_GET['a'];", [Use.SQL, Use.SQL_QUOTED, Use.COMMAND, Use.HTML, Use.HTML_ATTR, Use.URL,
                                        Use.PATH_READ, Use.REGEX, Use.CODE, Use.INCLUDE], [Use.PATH_WRITE]),
    "html": ("$v = htmlspecialchars($_GET['a']);", [Use.HTML], [Use.HTML_ATTR, Use.SQL, Use.COMMAND, Use.URL]),
    "html quotes": ("$v = htmlentities($_GET['a'], ENT_QUOTES);", [Use.HTML, Use.HTML_ATTR], [Use.SQL, Use.CODE]),
    "html no quotes": ("$v = htmlspecialchars($_GET['a'], ENT_NOQUOTES);", [], [Use.HTML, Use.HTML_ATTR]),
    "e": ("$v = e($_GET['a']);", [Use.HTML], [Use.SQL, Use.URL]),
    "basename path": ("$v = __DIR__ . '/f/' . basename($_GET['a']) . '.txt';", [Use.PATH_READ, Use.INCLUDE],
                      [Use.PATH_WRITE, Use.SQL]),
    "basename alone": ("$v = basename($_GET['a']);", [], [Use.PATH_READ, Use.INCLUDE]),
    "basename no extension": ("$v = '/srv/f/' . basename($_GET['a']);", [], [Use.PATH_READ]),
    "basename no folder": ("$v = basename($_GET['a']) . '.txt';", [], [Use.PATH_READ]),
    "basename client folder": ("$v = $_GET['d'] . '/' . basename($_GET['a']) . '.txt';", [], [Use.PATH_READ]),
    "basename interpolated": ("$n = basename($_GET['a']); $v = \"/srv/f/$n.txt\";", [Use.PATH_READ], [Use.PATH_WRITE]),
    "realpath": ("$v = realpath($_GET['a']);", [], [Use.PATH_READ]),
    "url": ("$v = 'https://example.org/p?x=' . $_GET['a'];", [Use.URL], [Use.SQL]),
    "url no delimiter": ("$v = 'https://example.org' . $_GET['a'];", [], [Use.URL]),
    "url no host": ("$v = 'https://' . $_GET['a'] . '/';", [], [Use.URL]),
    "url slash": ("$v = '/' . $_GET['a'];", [], [Use.URL]),
    "url whole": ("$v = $_GET['a'];", [], [Use.URL]),
    "route": ("$v = route('home');", [Use.URL], []),
    "route prefix": ("$v = url('/a') . '?x=' . $_GET['a'];", [Use.URL], []),
    "route prefix bare": ("$v = url('/a') . $_GET['a'];", [], [Use.URL]),
    "regex": ("$v = '/' . preg_quote($_GET['a'], '/') . '/';", [Use.REGEX], [Use.SQL]),
    "regex no delimiter": ("$v = '~' . preg_quote($_GET['a']) . '~';", [], [Use.REGEX]),
    "regex other delimiter": ("$v = '~' . preg_quote($_GET['a'], '/') . '~';", [], [Use.REGEX]),
}


@pytest.mark.parametrize("code, safe, unsafe", USES.values(), ids=USES)
def test_uses(tmp_path, code, safe, unsafe):
    project = make(tmp_path, code + "\n")
    value = values_of(project.files["a.php"].top, project)["v"]
    assert [u for u in safe if not safe_for(value, u)] == []
    assert [u for u in unsafe if safe_for(value, u)] == []


def test_hits_carry_parameters_and_the_function(tmp_path):
    project = make(tmp_path, "function f($c, $x) {\n" + q(SEL + '$x"') + "}\n")
    (func,) = project.files["a.php"].funcs[1:]
    (hit,) = analyse(func, project)
    assert hit.use is Use.SQL and hit.func is func and "x" in hit.value.params and hit.call == "mysqli_query()"


def test_an_untouched_parameter_differs_from_a_changed_one(tmp_path):
    project = make(tmp_path, "function f($x) {\n $same = $x;\n $cut = trim($x);\n}\n")
    values = values_of(project.files["a.php"].funcs[1], project)
    assert ("param", "x") in values["same"].marks and ("param", "x") not in values["cut"].marks
    assert values["cut"].params == {"x"}


def timed(tmp_path, code):
    project = make(tmp_path, code)
    start = time.perf_counter()
    findings, notes = scan(project)
    return time.perf_counter() - start, findings, notes


HOSTILE = {
    "long concatenation": "$s = 'SELECT '" + " . $_GET['a']" * 5000 + ";\n" + q("$s"),
    "many appends": "$s = 'SELECT ';\n" + "$s .= $_GET['a'] . ',';\n" * 5000 + q("$s"),
    "elseif chain": "if ($a) {}" + " elseif ($a) { $x = $_GET['a']; }" * 3000 + "\n" + q('"SELECT $x"'),
    "many ifs": "".join(f"if ($c) {{ $v{i} = $_GET['a']; }}\n" for i in range(4000)) + q('"SELECT $v7"'),
    "nested ifs": "if ($a) { " * 800 + "$x = $_GET['a'];" + " }" * 800 + "\n" + q('"SELECT $x"'),
    "nested loops": "while ($a) { " * 40 + "$x = $_GET['a'];" + " }" * 40 + "\n" + q('"SELECT $x"'),
    "nested parentheses": "$x = " + "(" * 3000 + "$_GET['a']" + ")" * 3000 + ";\n" + q('"SELECT $x"'),
    "many variables and calls": "".join(f"extract($d); $v{i} = f($v{i});\n" for i in range(2000))
                                + q('"SELECT " . $_GET["a"]'),
}


@pytest.mark.parametrize("code", HOSTILE.values(), ids=HOSTILE)
def test_hostile_functions_are_bounded(tmp_path, code):
    took, findings, notes = timed(tmp_path, code)
    assert took < 8
    assert findings or notes


def test_a_spent_budget_is_noted(tmp_path, monkeypatch):
    from checks.php import flow

    monkeypatch.setattr(flow, "FUNCTION_STEPS", 50)
    findings, notes = scan(make(tmp_path, "function f() {\n" + "$a = 1;\n" * 200 + "system($_GET['a']);\n}\n"))
    assert any("not followed to the end" in n and "a.php" in n for n in notes)


# ------------------------------------------------------------------ a case that falls into the next one

def falling(first, second, third="", subject="$s"):
    return ("$s = $_GET['s'];\n$y = $_GET['y'];\n" + f"switch ({subject}) {{\ncase 'a': {first}\ncase 'b': {second} break;\n"
            f"case 'c': {third} break;\n}}\n")


@pytest.mark.parametrize("place", ["function f($o) {\n%s}\nf($thing);\n", "%s",
                                   "class A { function f($o) {\n%s} }\n(new A)->f($thing);\n"], ids=["function", "file", "method"])
@pytest.mark.parametrize("first", ["include $o;", "extract($_GET);"])
def test_a_case_that_can_change_every_variable_falls_through(tmp_path, first, place):
    # what such a case changes includes the engine's own counters, which are no variables
    assert verdict(tmp_path, place % falling(first, "", q(SEL + '" . $_GET[\'z\']'))) == "C"


# name -> (code, what the query in it gives): the labels say something about the switched value and about nothing else
FALLING = {
    "another variable": (falling("$y .= 'x';", q(SEL + '$y"')), "C"),
    "another variable, a case later": (falling("$y .= 'x';", "", q(SEL + '$y"')), "C"),
    "another variable, nothing named is switched": (falling("$y .= 'x';", q(SEL + '$y"'), subject="f()"), "C"),
    "the switched value": (falling("$y .= 'x';", q(SEL + '$s"')), "R"),
    "the switched value, a case later": (falling("$y .= 'x';", "", q(SEL + '$s"')), "R"),
    # what the case above passes on is proven on its own path, whatever the label says of the other
    "the switched value, taken again in the case above": (falling("$s = $_GET['z'];", q(SEL + '$s"')), "C"),
    "the switched value, after the default": (
        "$s = $_GET['s'];\n" + "switch ($s) { default: $y = 1; case 'b': " + q(SEL + '$s"') + " }\n", "C"),
    "the switched value, after an empty default": ("$s = $_GET['s'];\n" + "switch ($s) { default: case 'b': " + q(SEL + '$s"') + " }\n", "C"),
    "the switched value, after another label": ("$s = $_GET['s'];\n" + "switch ($s) { case 'x': case 'b': " + q(SEL + '$s"') + " }\n", "R"),
    "the switched value, after a default that ends": (
        "$s = $_GET['s'];\n" + "switch ($s) { default: exit; case 'b': " + q(SEL + '$s"') + " }\n", "R"),
    **{f"the switched value, after {name}": ("$s = $_GET['s'];\n" + f"switch ($s) {{ {above} case 'b': " + q(SEL + '$s"') + " }\n", "R")
       for name, above in {
           "a negative number": "case -1:", "a computed label": "case $x:", "a break in braces": "default: { break; }",
           "a break on every way": "default: if ($z) break; else break;", "a break and nothing": "default: break;;",
           "a jump": "default: goto end;", "a computed label two cases up": "case $x: case 'a':"}.items()},
    "the switched value, set to text in the case above": (falling("$s = 'x';", q(SEL + '$s"')), "R"),
}


@pytest.mark.parametrize("name", FALLING)
def test_a_label_limits_the_switched_value_only(tmp_path, name):
    code, expected = FALLING[name]
    assert verdict(tmp_path, code) == expected


# ------------------------------------------------------------------ correct code and its unsafe twin

S = "$s = $_GET['s'];\n"
SYSTEM = "sys" + "tem"
STRICT = "in_array($s, " + LIST + ", true)"
ROWS = "$rows = [];\nforeach ($_POST['ids'] as $i) { $rows[] = ['id' => (int) $i, 'n' => $i]; }\n"
MIXED = "$d = ['id' => (int) $_GET['id'], 'q' => $_GET['q']];\n"
OWN = "$d = $_GET;\nif (!in_array($d['s'], " + LIST + ", true)) exit;\n"


def guarded(leave, before=""):
    return before + S + f"if (!{STRICT}) {{ {leave} }}\n" + q(ORDER)


def switch(default, labels="case 'name': case 'age': break;\n"):
    return S + "switch ($s) {\n" + labels + default + "}\n" + q(ORDER)


def preg(test):
    return S + f"if ({test}) die;\n" + q(ORDER)


PREG = "preg_match('/^a+$/', $s)"

# name -> (correct code, what it gives, the unsafe twin, which stays certain)
TWINS = {
    "abort": (guarded("abort(404);"), None, guarded("abort_log(404);")),
    "abort_if": (S + f"abort_if(!{STRICT}, 404);\n" + q(ORDER), None, S + f"abort_if($d, 404);\n" + q(ORDER)),
    "abort_unless": (S + f"abort_unless({STRICT}, 404);\n" + q(ORDER), None,
                     S + f"abort_unless($d || {STRICT}, 404);\n" + q(ORDER)),
    "wp_die": (guarded("wp_die('no');"), None, guarded("wp_log('no');")),
    "redirect and exit": (guarded("redirect('/')->send(); exit;"), None, guarded("redirect('/')->send();")),
    "one of two": (S + "if ($s === 'asc' || $s === 'desc') {\n" + q(ORDER) + "}\n", "R",
                   S + "if ($s === 'asc' || $d) {\n" + q(ORDER) + "}\n"),
    "replaced unless one of two": (S + "if ($s !== 'asc' && $s !== 'desc') { $s = 'asc'; }\n" + q(ORDER), "R",
                                   S + "if ($s !== 'asc' && $d) { $s = 'asc'; }\n" + q(ORDER)),
    "leaves unless one of two": (S + "if ($s != 'asc' && $s != 'desc') { exit; }\n" + q(ORDER), "R",
                                 S + "if ($s != 'asc' && $d) { exit; }\n" + q(ORDER)),
    "switch": (switch("default: die();\n"), "R", switch("default: echo 1;\n")),
    "switch replaces": (switch("default: $s = 'name';\n"), "R", switch("")),
    "switch of a computed label": (switch("default: die();\n"), "R",
                                   switch("default: die();\n", "case $other: break;\n")),
    "switch default falls in": (switch("default: die();\n"), "R",
                                switch("", "default: case 'name': break;\n")),
    "preg not one": (preg(PREG + " !== 1"), "R", preg(PREG + " === 1")),
    "preg equals zero": (preg(PREG + " == 0"), "R", preg(PREG + " == 1")),
    "preg identical zero": (preg(PREG + " === 0"), "R", preg(PREG + " > 0")),
    "preg below one": (preg(PREG + " < 1"), "R", preg("1 <= " + PREG)),
    "not preg": (preg("!" + PREG), "R", preg(PREG)),
    "literal element": (MIXED + q(SEL + "\" . $d['id']"), None, MIXED + q(SEL + "\" . $d['q']")),
    "element written": ("$d = [];\n$d['id'] = (int) $_GET['id'];\n$d['q'] = $_GET['q'];\n" + q(SEL + "\" . $d['id']"),
                        None, "$d = [];\n$d['id'] = (int) $_GET['id'];\n$d['id'] = $_GET['q'];\n"
                        + q(SEL + "\" . $d['id']")),
    "element and a computed write": (MIXED + q(SEL + "\" . $d['id']"), None,
                                     MIXED + "$d[$_GET['k']] = $_GET['v'];\n" + q(SEL + "\" . $d['id']")),
    "element and a merge": (MIXED + "if ($c) { $d['id'] = 1; }\n" + q(SEL + "\" . $d['id']"), None,
                            MIXED + "if ($c) { $d = $_GET; }\n" + q(SEL + "\" . $d['id']")),
    "element and a whole merge": (MIXED + q(SEL + "\" . $d['id']"), None,
                                  MIXED + "$d = array_merge($d, $_GET);\n" + q(SEL + "\" . $d['id']")),
    "element by reference": (MIXED + q(SEL + "\" . $d['id']"), None,
                             MIXED + "$r = &$d['id'];\n$r = $_GET['z'];\n" + q(SEL + "\" . $d['id']")),
    "element parsed into": (MIXED + q(SEL + "\" . $d['id']"), None,
                            MIXED + "parse_str($_GET['z'], $d);\n" + q(SEL + "\" . $d['id']")),
    "rows": (ROWS + "foreach ($rows as $r) {\n" + q(SEL + "\" . $r['id']") + "}\n", None,
             ROWS + "foreach ($rows as $r) {\n" + q(SEL + "\" . $r['n']") + "}\n"),
    "rows and a raw one": (ROWS + "foreach ($rows as $r) {\n" + q(SEL + "\" . $r['id']") + "}\n", None,
                           ROWS + "$rows[] = $_GET;\nforeach ($rows as $r) {\n" + q(SEL + "\" . $r['id']") + "}\n"),
    "checked element": (OWN + q(SEL + "\" . $d['s']"), None, OWN + q(SEL + "\" . $d['q']")),
    "checked element, then changed": (OWN + q(SEL + "\" . $d['s']"), None,
                                      OWN + "$d['s'] = $_GET['s'];\n" + q(SEL + "\" . $d['s']")),
    "superglobal cast, then replaced": (
        "$_GET['a'] = (int) $_GET['a'];\n" + q(SEL + "\" . $_GET['a']"), None,
        "$_GET['a'] = (int) $_GET['a'];\n$_GET = array_merge($_GET, $_POST);\n" + q(SEL + "\" . $_GET['a']")),
    "superglobal assigned": (
        "$_GET['a'] = (int) $_GET['a'];\n$_GET = array_map('intval', $_GET);\n" + q(SEL + "\" . $_GET['a']"), None,
        "$_GET['a'] = (int) $_GET['a'];\n$_GET = $_POST;\n" + q(SEL + "\" . $_GET['a']")),
    "superglobal parsed into": (
        "$_GET['a'] = (int) $_GET['a'];\nparse_str($_POST['x'], $o);\n" + q(SEL + "\" . $_GET['a']"), None,
        "$_GET['a'] = (int) $_GET['a'];\nparse_str($_POST['x'], $_GET);\n" + q(SEL + "\" . $_GET['a']")),
    "superglobal copied over": (
        "$_GET['a'] = (int) $_GET['a'];\nforeach ($_POST as $k => $v) { $o[$k] = $v; }\n" + q(SEL + "\" . $_GET['a']"),
        None,
        "$_GET['a'] = (int) $_GET['a'];\nforeach ($_POST as $k => $v) { $_GET[$k] = $v; }\n"
        + q(SEL + "\" . $_GET['a']")),
    "superglobal checked, then a computed key": (
        "if (!in_array($_GET['a'], " + LIST + ", true)) exit;\n" + q(SEL + "\" . $_GET['a']"), None,
        "if (!in_array($_GET['a'], " + LIST + ", true)) exit;\n$_GET[$k] = $_POST['v'];\n"
        + q(SEL + "\" . $_GET['a']")),
    "default for a superglobal": (
        "if (empty($_GET['q'])) { $_GET['q'] = 'x'; }\n" + q(SEL + "\" . (int) $_GET['q']"), None,
        "if (empty($_GET['q'])) { $_GET['q'] = 'x'; }\n$pdo->query($_GET['q']);\n"),
    "connection": ("DB::connection('x')->select('SELECT ?', [$_GET['a']]);\n", None,
                   "DB::connection('x')->select('SELECT ' . $_GET['a']);\n"),
    "connection statement": ("DB::connection()->statement('SELECT ?', [$_GET['a']]);\n", None,
                             "DB::connection()->statement('SELECT ' . $_GET['a']);\n"),
    "connection unprepared": ("DB::connection()->unprepared('SELECT 1');\n", None,
                              "DB::connection()->unprepared('SELECT ' . $_GET['a']);\n"),
    "connection raw": ("DB::connection()->raw('1');\n", None, "DB::connection()->raw('a=' . $_GET['a']);\n"),
    "connection from app": ("app('db')->connection()->select('SELECT 1');\n", None,
                            "app('db')->connection()->select('SELECT ' . $_GET['a']);\n"),
    "connection held": ("$q = DB::connection('x');\n$q->select('SELECT 1');\n", None,
                        "$q = DB::connection('x');\n$q->select('SELECT ' . $_GET['a']);\n"),
    "connection table": ("DB::connection()->table('t')->select('a', $_GET['a']);\n", None,
                         "DB::connection()->table('t')->whereRaw('a=' . $_GET['a']);\n"),
    "process timeout": ("Process::timeout(10)->run('ls');\n", None, "Process::timeout(10)->run('x ' . $_GET['f']);\n"),
    "process path": ("Process::path('/a')->run(['ls', $_GET['f']]);\n", None,
                     "Process::path('/a')->run('ls ' . $_GET['f']);\n"),
    "process forever": ("Process::forever()->start('ls');\n", None,
                        "Process::forever()->start('ls ' . $_GET['f']);\n"),
    "process command": ("Process::command('ls')->run();\n", None, "Process::command('ls ' . $_GET['f'])->run();\n"),
    "process chain": ("Process::timeout(1)->env([])->run('ls');\n", None,
                      "Process::timeout(1)->env([])->run('ls ' . $_GET['f']);\n"),
    "callable method": ("$db = new PDO('x');\ncall_user_func([$db, 'quote'], $_GET['a']);\n", None,
                        "$db = new PDO('x');\ncall_user_func([$db, 'query'], $_GET['a']);\n"),
    "callable static": ("call_user_func_array('DB::select', ['SELECT ?', [$_GET['a']]]);\n", None,
                        "call_user_func_array('DB::select', ['SELECT ' . $_GET['a']]);\n"),
    "callable pair": ("call_user_func([DB::class, 'table'], $_GET['a']);\n", None,
                      "call_user_func([DB::class, 'unprepared'], $_GET['a']);\n"),
    "callable function": ("call_user_func('" + SYSTEM + "', 'ls');\n", None,
                          "call_user_func('" + SYSTEM + "', $_GET['a']);\n"),
    "callable map": ("$db = new PDO('x');\narray_map([$db, 'query'], ['SELECT 1']);\n", None,
                     "$db = new PDO('x');\narray_map([$db, 'query'], $_GET['a']);\n"),
    "unset element": (MIXED + "unset($d['q']);\n" + q(SEL + "\" . $d['q']"), None,
                      MIXED + "unset($d['id']);\n" + q(SEL + "\" . $d['q']")),
    "unset superglobal element": ("unset($_GET['a']);\n" + q(SEL + "\" . $_GET['a']"), None,
                                  "unset($_GET['b']);\n" + q(SEL + "\" . $_GET['a']")),
    "merge, the last wins": (q(SEL + "\" . array_merge(['k' => $_GET['a']], ['k' => 'safe'])['k']"), None,
                             q(SEL + "\" . array_merge(['k' => 'safe'], ['k' => $_GET['a']])['k']")),
    "replace, the last wins": (q(SEL + "\" . array_replace(['k' => $_GET['a']], ['k' => 'safe'])['k']"), None,
                               q(SEL + "\" . array_replace(['k' => 'safe'], ['k' => $_GET['a']])['k']")),
    "union, the first wins": ("$a = ['k' => $_GET['a']];\n$b = ['k' => 'safe'];\n" + q(SEL + "\" . ($b + $a)['k']"),
                              None, "$a = ['k' => $_GET['a']];\n$b = ['k' => 'safe'];\n"
                              + q(SEL + "\" . ($a + $b)['k']")),
    "merge of defaults and the request": (
        "$d = ['sort' => 'id'];\n" + q(SEL + "\" . array_merge($_GET, $d)['sort']"), None,
        "$d = ['sort' => 'id'];\n" + q(SEL + "\" . array_merge($d, $_GET)['sort']")),
    "union with the request": ("$d = ['sort' => 'id'];\n" + q(SEL + "\" . ($d + $_GET)['sort']"), None,
                               "$d = ['sort' => 'id'];\n" + q(SEL + "\" . ($_GET + $d)['sort']")),
    "mb_ereg": ("$m = 'a';\nmb_ereg('x', $_GET['s'], $o);\n" + q(SEL + '$m"'), None,
                "$m = 'a';\nmb_ereg('(.*)', $_GET['s'], $m);\n$m = $_GET['s'];\n" + q(SEL + '$m"')),
}


@pytest.mark.parametrize("code, expected, twin", TWINS.values(), ids=TWINS)
def test_correct_code_and_its_twin(tmp_path, code, expected, twin):
    (tmp_path / "ok").mkdir()
    (tmp_path / "bad").mkdir()
    assert verdict(tmp_path / "ok", code) == expected
    assert verdict(tmp_path / "bad", twin) == "C"


NOT_SILENT = {
    "mb_ereg": "$m = 'a';\nmb_ereg('(.*)', $_GET['s'], $m);\n" + q(SEL + '" . $m[1]'),
    "ereg": "$m = 'a';\nereg('(.*)', $_GET['s'], $m);\n" + q(SEL + '" . $m[1]'),
    "eregi": "$m = 'a';\neregi('(.*)', $_GET['s'], $m);\n" + q(SEL + '" . $m[1]'),
    "socket": "$a = 'a';\nstream_socket_recvfrom($s, 9, 0, $a);\n" + q(SEL + '$a"'),
    "unknown callable": "function f($cb) { array_map($cb, $_GET['a']); }\n",
    "extract": "$_GET['a'] = (int) $_GET['a'];\nextract($_POST);\n" + q(SEL + "\" . $_GET['a']"),
    "sorted": "$d = ['b' => 1, 'a' => $_GET['q']];\nsort($d);\n" + q(SEL + "\" . $d['b']"),
    "shuffled": "$d = [0 => 1, 1 => $_GET['q']];\nshuffle($d);\n" + q(SEL + "\" . $d[0]"),
    "shifted": "$d = [0 => 1, 1 => $_GET['q']];\narray_shift($d);\n" + q(SEL + "\" . $d[0]"),
    "spliced": "$d = [0 => 1];\narray_splice($d, 0, 1, $_GET['q']);\n" + q(SEL + "\" . $d[0]"),
}


@pytest.mark.parametrize("code", NOT_SILENT.values(), ids=NOT_SILENT)
def test_not_silent(tmp_path, code):
    assert verdict(tmp_path, code) is not None


# a function of the project that the branch calls: without a finding only when it certainly never returns
LEAVERS = {
    "exits": ("fail();", "function fail() { echo 1; exit; }", None),
    "throws": ("fail();", "function fail() { throw new E(); }", None),
    "exits through another": ("fail();", "function fail() { stop(); }\nfunction stop() { die(); }", None),
    "static method": ("F::fail();", "class F { static function fail() { exit; } }", None),
    "own abort": ("abort(404);", "function abort($c) { exit; }", None),
    "may return": ("fail();", "function fail() { if (rand()) { return; } exit; }", "R"),
    "returns": ("fail();", "function fail() { echo 1; }", "R"),
    "own abort that returns": ("abort(404);", "function abort($c) { echo $c; }", "R"),
    "calls itself": ("fail();", "function fail() { fail(); }", "R"),
}


@pytest.mark.parametrize("call, functions, expected", LEAVERS.values(), ids=LEAVERS)
def test_a_guard_that_calls_a_function_of_the_project(tmp_path, call, functions, expected):
    assert verdict(tmp_path, guarded(call, functions + "\n")) == expected


@pytest.mark.parametrize("leave", ["abort(404);", "fail();"])
def test_a_throw_inside_try_does_not_leave(tmp_path, leave):
    code = S + f"try {{ if (!{STRICT}) {{ {leave} }} }} catch (E $e) {{}}\n" + q(ORDER)
    assert verdict(tmp_path, "function fail() { throw new E(); }\n" + code if leave == "fail();" else code) == "C"


EDGES = {
    "connection from a branch": ("$q = null;\nif ($c) { $q = DB::connection('x'); }\n$q->select('SELECT ' . $_GET['a']);\n",
                                 "C"),
    "element of an object": ("$d = new ArrayObject();\n$d['id'] = 1;\n$d->offsetSet('id', $_GET['a']);\n"
                             + q(SEL + "\" . $d['id']"), "R"),
    "elements written at top level": ("$d['id'] = (int) $_GET['id'];\n$d['q'] = $_GET['q'];\n"
                                      + q(SEL + "\" . $d['q']"), "C"),
    "appends in a loop": ("$a = [];\nforeach ($_POST as $v) { $a[] = (int) $v; }\n"
                          + q('"SELECT " . implode(",", $a)'), None),
}


@pytest.mark.parametrize("code, expected", EDGES.values(), ids=EDGES)
def test_edges(tmp_path, code, expected):
    assert verdict(tmp_path, code) == expected


def test_a_superglobal_with_a_default_is_still_client_input(tmp_path):
    code = "if (empty($_GET['q'])) { $_GET['q'] = 'x'; }\n$pdo->query($_GET['q']);\n"
    (f,) = scan(make(tmp_path, code))[0]
    assert f.description.startswith("Request data from $_GET['q']")


def test_the_note_for_a_spent_scan_counts_the_files(tmp_path, monkeypatch):
    from checks.php import rules_taint

    monkeypatch.setattr(rules_taint, "SCAN_SECONDS", -1.0)
    notes = scan(make(tmp_path, "$a = 1;\n", b="$b = 1;\n"))[1]
    (note,) = [n for n in notes if "limit for the scan" in n]
    assert "(2)" in note and "follows" not in note
