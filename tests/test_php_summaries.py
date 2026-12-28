"""Following values across functions and files.

Each case is a project of a few files. "C" is a certain finding, "R" a REVIEW one; the file and line are those of the
dangerous call.
"""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from checks.php import project as php
from checks.php.flow import Use
from checks.php.rules_taint import scan
from checks.php.summaries import DEPTH, depth_limit, summary

GET, SYSTEM = "$_" + "GET", "sys" + "tem"      # in parts, so that no committed file looks like a web shell
SEL = '"SELECT * FROM t WHERE a = '


def make(tmp_path, files):
    for name, code in files.items():
        path = tmp_path / (name if "." in name else f"{name}.php")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("<?php\n" + code, encoding="utf-8", newline="\n")
    return php.build(Path(tmp_path))


def run(tmp_path, files):
    return scan(make(tmp_path, files))


def found(tmp_path, files):
    return [(f.file, "R" if f.confidence else "C") for f in run(tmp_path, files)[0]]


def q(expression):
    return f"mysqli_query($c, {expression});\n"


def fn(name, body, params="$v"):
    return f"function {name}({params}) {{\n{body}}}\n"


SINK = fn("run", "global $c;\n" + q(SEL + '" . $v'))
CALL = f"run({GET}['a']);\n"


def test_source_helper_and_sink_in_three_files(tmp_path):
    files = {"page": f"$id = {GET}['id'];\nshow($id);\n",
             "helper": fn("show", "run(trim($v));\n"),
             "db": SINK}
    (f,), _ = run(tmp_path, files)
    assert (f.check_id, f.file, f.line, f.severity, f.confidence) == ("SQLI-001", "db.php", 4, "high", None)
    for part in ("$_GET['id']", "page.php line 2", "show()", "run()", "mysqli_query()", "db.php line 4"):
        assert part in f.description, part


def test_one_helper_many_callers(tmp_path):
    files = {"db": SINK, **{f"p{i:02}": f"run({GET}['k{i}']);\n" for i in range(20)}}
    (f,), _ = run(tmp_path, files)
    assert "$_GET['k0'] (p00.php line 2) (and 19 other sources)" in f.description
    assert all(f"p{i:02}.php" in f.description for i in range(20))


def test_every_page_behind_a_shared_reader_and_query_helper_is_named(tmp_path):
    files = {"lib": fn("param", f"return {GET}[$k];\n", "$k"), "db": SINK,
             **{f"v{i}": "run(param('id'));\n" for i in range(3)}}
    (f,), _ = run(tmp_path, files)
    assert f.file == "db.php" and "Reached from: v0.php, v1.php, v2.php." in f.description


def test_pages_are_not_listed_when_the_text_names_the_only_one(tmp_path):
    (f,), _ = run(tmp_path, {"db": SINK, "page": CALL})
    assert "page.php" in f.description and "Reached from" not in f.description


def test_the_result_does_not_depend_on_the_order_of_files(tmp_path):
    """The same project twice, with names that are walked in the opposite order."""
    def results(names, root):
        cls = ("class S { private $q = '1';\n function a($x) { $this->q = $x; }\n function b() { global $c;\n"
               + q(SEL + '" . $this->q') + "}\n}\n")
        files = {names["db"]: SINK, names["class"]: cls, names["keep"]: "$_" + "GET['id'] = (int) $_" + "GET['id'];\n",
                 names["read"]: q(SEL + '" . ' + GET + "['id']"),
                 names["set"]: f"$s = new S();\n$s->a({GET}['z']);\n",
                 names["call"]: CALL, names["const"]: "run('1');\n$s = new S();\n$s->a('2');\n$s->b();\n"}
        root.mkdir()
        back = {f"{new}.php": old for old, new in names.items()}
        return sorted((back[f.file], f.line, f.check_id, f.confidence or "") for f in run(root, files)[0])

    keys = ("db", "class", "keep", "read", "set", "call", "const")
    one = results({k: f"a{i}_{k}" for i, k in enumerate(keys)}, tmp_path / "one")
    two = results({k: f"z{len(keys) - i}_{k}" for i, k in enumerate(keys)}, tmp_path / "two")
    assert one == two
    assert [(name, how) for name, _, _, how in one] == [("class", "REVIEW"), ("db", ""), ("read", "REVIEW")]


# name -> (files, what is found, as (file, "C" or "R"))
CASES = {
    "called helper with constants only": ({"db": SINK, "a": "run('1');\n"}, [("db.php", "R")]),
    "request returned": ({"a": "function input() { return " + GET + "['q']; }\n", "b": q(SEL + '" . input()')},
                         [("b.php", "C")]),
    "number returned": ({"a": "function id() { return (int) " + GET + "['id']; }\n", "b": q(SEL + '" . id()')}, []),
    "helper returns a safe form": ({"a": fn("esc", "global $c;\nreturn mysqli_real_escape_string($c, $v);\n"),
                                    "b": q(SEL + "'\" . esc(" + GET + "['a']) . \"'\"")}, []),
    "safe form used unquoted": ({"a": fn("esc", "global $c;\nreturn mysqli_real_escape_string($c, $v);\n"),
                                 "b": q(SEL + '" . esc(' + GET + "['a'])")}, [("b.php", "C")]),
    "one path returns it raw": ({"a": fn("esc", "if ($v > 1) { return $v; }\nreturn (int) $v;\n"),
                                 "b": q(SEL + '" . esc(' + GET + "['a'])")}, [("b.php", "C")]),
    "quoted here, run there": ({"a": fn("run", "global $c;\n" + q("$v")),
                                "b": "run(\"SELECT * FROM t WHERE a = '\" . mysqli_real_escape_string($c, " + GET
                                     + "['a']) . \"'\");\n"}, []),
    "quoted here, run there, raw": ({"a": fn("run", "global $c;\n" + q("$v")),
                                     "b": "run(\"SELECT * FROM t WHERE a = '\" . " + GET + "['a'] . \"'\");\n"},
                                    [("a.php", "C")]),
    "escaped there, quoted here": ({"a": fn("run", "global $c;\n" + q(SEL + "'$v'\"")),
                                    "b": "run(mysqli_real_escape_string($c, " + GET + "['a']));\n"}, [("a.php", "R")]),
    "default value": ({"a": fn("run", q(SEL + '" . $v'), "$c, $v = 'x'") + "run($c);\n"}, [("a.php", "R")]),
    "int parameter": ({"a": fn("run", q(SEL + '" . $v'), "int $v"), "b": CALL}, []),
    "by reference out": ({"a": fn("read", "$out = " + GET + "['a'];\n", "&$out"),
                          "b": "read($x);\n" + q(SEL + '" . $x')}, [("b.php", "C")]),
    "by reference cleaned": ({"a": fn("clean", "$v = (int) $v;\n", "&$v"),
                              "b": "$x = " + GET + "['a'];\nclean($x);\n" + q(SEL + '" . $x')}, []),
    "global written": ({"a": "function load() { global $x;\n $x = " + GET + "['a']; }\n",
                        "b": "load();\n" + q(SEL + '" . $x')}, [("b.php", "C")]),
    "global read": ({"a": "function show() { global $x, $c;\n" + q(SEL + '" . $x') + "}\n",
                     "b": "$x = " + GET + "['a'];\nshow();\n"}, [("a.php", "C")]),
    "shared with an include": ({"page": "$id = " + GET + "['id'];\ninclude 'query.php';\n",
                                "query": q(SEL + '" . $id')}, [("query.php", "C")]),
    "set by an include": ({"page": "require_once 'load.php';\n" + q(SEL + '" . $id'),
                           "load": "$id = " + GET + "['id'];\n"}, [("page.php", "C")]),
    "made safe by an include": ({"page": "$id = " + GET + "['id'];\ninclude 'load.php';\n" + q(SEL + '" . $id'),
                                 "load": "$id = (int) $id;\n"}, []),
    "include in a function": ({"page": fn("show", "$id = $v;\ninclude 'query.php';\n") + f"show({GET}['a']);\n",
                               "query": q(SEL + '" . $id')}, [("query.php", "C")]),
    "constructor injection": ({"a": "class R { private $db;\n function __construct($db) { $this->db = $db; }\n"
                                    " function find($v) { $this->db->query(\"SELECT * FROM t WHERE a = $v\"); }\n}\n",
                               "b": "$r = new R(new PDO('x'));\n$r->find(" + GET + "['a']);\n"}, [("a.php", "C")]),
    "property from the constructor": ({"a": "class R { private $v;\n function __construct($v) { $this->v = $v; }\n"
                                            " function run() { global $c;\n" + q(SEL + '" . $this->v') + "}\n}\n",
                                       "b": "$r = new R(" + GET + "['a']);\n$r->run();\n"}, [("a.php", "C")]),
    "promoted property": ({"a": "class R { function __construct(private $v) {}\n function run() { global $c;\n"
                                + q(SEL + '" . $this->v') + "}\n}\n",
                           "b": "$r = new R(" + GET + "['a']);\n$r->run();\n"}, [("a.php", "C")]),
    "builder": ({"a": "class B { private $sql = 'SELECT * FROM t';\n"
                      " function where($v) { $this->sql .= \" WHERE a = $v\"; return $this; }\n"
                      " function get() { global $c;\n" + q("$this->sql") + "}\n}\n",
                 "b": "$b = new B();\n$b->where(" + GET + "['a']);\n$b->get();\n"}, [("a.php", "C")]),
    "connection kept": ({"a": "class R { private $db;\n function __construct() { $this->db = DB::connection('x'); }\n"
                              " function f() { $this->db->select('SELECT ' . " + GET + "['a']); }\n}\n"},
                        [("a.php", "C")]),
    "private and constant": ({"a": "class R { private $t = 'users';\n function f() { global $c;\n"
                                   + q('"SELECT * FROM {$this->t}"') + "}\n}\n"}, []),
    "private set to constants": ({"a": "class R { private $t;\n function __construct() { $this->t = 'users'; }\n"
                                       " function f() { global $c;\n" + q('"SELECT * FROM {$this->t}"') + "}\n}\n"},
                                  []),
    "public property": ({"a": "class R { public $t = 'users';\n function f() { global $c;\n"
                              + q('"SELECT * FROM {$this->t}"') + "}\n}\n"}, [("a.php", "R")]),
    "private written by name": ({"a": "class R { private $t = 'users';\n function __set($n, $v) { $this->$n = $v; }\n"
                                      " function f() { global $c;\n" + q('"SELECT * FROM {$this->t}"') + "}\n}\n"},
                                 [("a.php", "R")]),
    "private written by a parameter": ({"a": "class R { private $t = 'users';\n function set($t) { $this->t = $t; }\n"
                                             " function f() { global $c;\n" + q('"SELECT * FROM {$this->t}"')
                                             + "}\n}\n"}, [("a.php", "R")]),
    "private by reference": ({"a": "class R { private $t = 'users';\n function set() { fill($this->t); }\n"
                                   " function f() { global $c;\n" + q('"SELECT * FROM {$this->t}"') + "}\n}\n"
                                   "function fill(&$x) { $x = " + GET + "['a']; }\n"}, [("a.php", "C")]),
    "property of a parent": ({"a": "class P { protected $v;\n function __construct($v) { $this->v = $v; } }\n",
                              "b": "class K extends P { function run() { global $c;\n" + q(SEL + '" . $this->v')
                                   + "} }\n$k = new K(" + GET + "['a']);\n$k->run();\n"}, [("b.php", "C")]),
    "static method": ({"a": "class R { static function run($v) { global $c;\n" + q(SEL + '" . $v') + "} }\n",
                       "b": "R::run(" + GET + "['a']);\n"}, [("a.php", "C")]),
    "method of a new object": ({"a": "class R { function run($v) { global $c;\n" + q(SEL + '" . $v') + "} }\n",
                                "b": "(new R())->run(" + GET + "['a']);\n"}, [("a.php", "C")]),
    "one of several methods": ({"a": "class R { function run($v) { global $c;\n" + q(SEL + '" . $v') + "} }\n",
                                "b": "function f($o) { $o->run(" + GET + "['a']); }\n"}, [("a.php", "R")]),
    "result of one of several": ({"a": "class R { function get($v) { return $v; } }\n",
                                  "b": "$x = $o->get(" + GET + "['a']);\n" + q(SEL + '" . trim($x)')},
                                 [("b.php", "R")]),
    "unresolved call": ({"b": "$x = $o->nobody(" + GET + "['a']);\n" + q(SEL + '" . $x')}, [("b.php", "C")]),
    "unresolved call, by reference": ({"a": "class R { function run(&$v) {} }\n",
                                       "b": "function f($c, $o) { $v = 'a';\n$o->run($v);\n" + q(SEL + '$v"') + "}\n"},
                                      [("b.php", "R")]),
    "unread function": ({"a": "function esc($v) { $a = ; return (int) $v; }\n",
                         "b": q(SEL + '" . esc(' + GET + "['a'])")}, [("b.php", "R")]),
    "not understood on the way": ({"a": fn("pick", "$n = 'v';\nreturn $$n;\n"),
                                   "b": q(SEL + '" . pick(' + GET + "['a'])")}, [("b.php", "R")]),
    "all arguments": ({"a": fn("run", "$a = func_get_args();\n" + SYSTEM + "($a[0]);\n", ""), "b": CALL},
                      [("a.php", "C")]),
    "variadic and spread": ({"a": fn("run", SYSTEM + "($v[0]);\n", "...$v"), "b": f"run(...{GET}['a']);\n"},
                            [("a.php", "C")]),
    "named argument": ({"a": fn("run", SYSTEM + "($v);\n", "$u, $v"), "b": f"run(v: {GET}['a'], u: 1);\n"},
                       [("a.php", "C")]),
    "call_user_func": ({"a": fn("echoed", "return $v;\n"),
                        "b": q(SEL + "\" . call_user_func('echoed', " + GET + "['a'])")}, [("b.php", "C")]),
    "callable of an object": ({"a": "class R { function run($v) { global $c;\n" + q(SEL + '" . $v') + "}\n"
                                    " function go() { array_map([$this, 'run'], " + GET + "['a']); }\n}\n"},
                              [("a.php", "C")]),
    "array_map": ({"a": fn("num", "return (int) $v;\n"),
                   "b": "$i = array_map('num', " + GET + "['i']);\n" + q('"SELECT " . implode(",", $i)')}, []),
    "closure": ({"a": "$run = function ($v) use ($c) {\n" + q(SEL + '" . $v') + "};\n$run(" + GET + "['a']);\n"},
                [("a.php", "C")]),
    "generator": ({"a": fn("each", "yield $v;\n"),
                   "b": "foreach (each(" + GET + "['a']) as $x) {\n" + q(SEL + '" . $x') + "}\n"}, [("b.php", "C")]),
    "recursion": ({"a": fn("walk", "global $c;\n" + q(SEL + '" . $v') + "walk($v);\n"), "b": f"walk({GET}['a']);\n"},
                  [("a.php", "C")]),
    "recursion returns the raw value": ({"a": fn("last", "if ($v) { return last($v); }\nreturn $v;\n"),
                                        "b": q(SEL + '" . last(' + GET + "['a'])")}, [("b.php", "C")]),
    "only recursion returns it": ({"a": fn("last", "if ($v) { return last(trim($v)); }\nreturn 'x';\n"),
                           "b": q(SEL + '" . last(' + GET + "['a'])")}, [("b.php", "R")]),
    "mutual recursion": ({"a": fn("odd", "even($v);\n"),
                          "b": fn("even", "global $c;\n" + q(SEL + '" . $v') + "odd($v);\n"),
                          "c": f"odd({GET}['a']);\n"}, [("b.php", "R")]),
}


@pytest.mark.parametrize("files, expected", CASES.values(), ids=CASES)
def test_across(tmp_path, files, expected):
    assert found(tmp_path, files) == expected


def chain(length, last):
    """f1 calls f2 ... calls f<length>, which holds `last`."""
    return "".join(fn(f"f{i}", f"f{i + 1}($v);\n") for i in range(1, length)) + fn(f"f{length}", last)


@pytest.mark.parametrize("length, expected", [(DEPTH, "C"), (DEPTH + 1, "R")])
def test_five_calls_deep(tmp_path, length, expected):
    files = {"a": chain(length, SYSTEM + "($v);\n"), "b": f"f1({GET}['a']);\n"}
    findings, notes = run(tmp_path, files)
    assert [("R" if f.confidence else "C") for f in findings] == [expected]
    assert any("Calls that were not followed" in n for n in notes) == (expected == "R")


def test_a_value_returned_through_too_many_calls(tmp_path):
    code = "".join(f"function r{i}($v) {{ return r{i + 1}($v); }}\n" for i in range(1, 7))
    code += "function r7($v) { return $v; }\n"
    assert found(tmp_path, {"a": code, "b": q(SEL + '" . r1(' + GET + "['a'])")}) == [("b.php", "R")]


def test_the_depth_setting(tmp_path, monkeypatch):
    for value, expected in [("7", 7), ("0", 0), ("-1", DEPTH), ("deep", DEPTH), ("", DEPTH)]:
        monkeypatch.setenv("CODE_REVIEW_PHP_DEPTH", value)
        assert depth_limit() == expected
    monkeypatch.setenv("CODE_REVIEW_PHP_DEPTH", "9")
    files = {"a": chain(8, SYSTEM + "($v);\n"), "b": f"f1({GET}['a']);\n"}
    assert found(tmp_path, files) == [("a.php", "C")]


def test_thousands_of_calls_deep(tmp_path, monkeypatch):
    monkeypatch.setenv("CODE_REVIEW_PHP_DEPTH", "1000")
    files = {"a": chain(3000, SYSTEM + "($v);\n"), "b": f"f1({GET}['a']);\n"}
    findings, notes = run(tmp_path, files)
    assert findings and any("not followed" in n for n in notes)


def test_the_summary_of_one_function(tmp_path):
    project = make(tmp_path, {"a": "function g($v) { " + SYSTEM + "($v); }\n"
                                   "function f($v, &$out) { $out = $v; g($v); return 'a'; }\n"})
    f = project.files["a.php"].funcs[2]
    got = summary(f, project)
    assert got.returns.const == "a" and ("ref", "out") in got.writes
    assert [(h.use, h.chain) for h in got.hits] == [(Use.COMMAND, ("g()",))]


def test_a_spent_scan_keeps_what_was_found(tmp_path, monkeypatch):
    from checks.php import rules_taint

    class Short:
        def __init__(self, seconds):
            self.asked = 0

        def spent(self):
            self.asked += 1
            return self.asked > 1

        def left(self):
            return 0.0

    monkeypatch.setattr(rules_taint, "Budget", Short)
    findings, notes = run(tmp_path, {"a": f"{SYSTEM}({GET}['a']);\n", "b": "$x = 1;\n"})
    assert [f.file for f in findings] == ["a.php"]
    assert any("time for the scan was spent" in n and "b.php" in n for n in notes)


# a private property that PHP's own functions or a check may change is not taken for what was assigned to it
PROP = ("class R { private $t = 'users';\n function f() { global $c;\n" + q('"SELECT * FROM {$this->t}"') + "}\n%s}\n")


@pytest.mark.parametrize("method", ["function g($s) { preg_match('/(.*)/', $s, $this->t); }",
                                    "function g($s) { array_push($this->t, $s); }",
                                    "function g() { settype($this->t, 'string'); }",
                                    "function g(array $s) { foreach ($s as $this->t) {} }"])
def test_a_property_written_in_another_way(tmp_path, method):
    assert found(tmp_path, {"a": PROP % (method + "\n")}) == [("a.php", "R")]


def test_a_checked_property_is_not_certain(tmp_path):
    code = ("class R { private $s;\n function __construct($v) { $this->s = $v;\n"
            "  if (!in_array($this->s, ['a'], true)) die; }\n function f() { global $c;\n" + q(SEL + '" . $this->s')
            + "}\n}\nnew R(" + GET + "['x']);\n")
    assert found(tmp_path, {"a": code}) == [("a.php", "R")]


def test_a_walk_that_ran_out_proves_nothing(tmp_path, monkeypatch):
    from checks.php import flow

    monkeypatch.setattr(flow, "FUNCTION_STEPS", 60)
    files = {"a": fn("esc", "if ($v) { return 1; }\n" + "$a = 1;\n" * 100 + "return $v;\n"),
             "b": q(SEL + '" . esc(' + GET + "['a'])")}
    findings, notes = run(tmp_path, files)
    assert [(f.file, f.confidence) for f in findings] == [("b.php", "REVIEW")]
    assert any("not followed to the end" in n and "a.php" in n for n in notes)


def test_two_hundred_files(tmp_path):
    files = {}
    for i in range(200):
        files[f"d{i % 10}/m{i}"] = (
            f"class M{i} {{ private $t = 't{i}';\n function find($id) {{ global $c;\n"
            f"  return mysqli_query($c, \"SELECT * FROM {{$this->t}} WHERE id = \" . h{i}($id)); }}\n}}\n"
            f"function h{i}($v) {{ return h{(i + 1) % 200}_x(trim($v), 'k{i}'); }}\n"
            f"function h{i}_x($v, $k) {{ return shared($v); }}\n"
            f"(new M{i}())->find({GET}['id']);\n")
    files["shared"] = "function shared($v) { return $v; }\n"
    start = time.perf_counter()
    findings, _ = run(tmp_path, files)
    assert time.perf_counter() - start < 60
    assert len(findings) == 200 and all(f.confidence is None for f in findings)


# ---------------------------------------------------------------- each correct project has an unsafe twin

M = "class M {{ private $f;\n function set($v) {{ $this->f = {}; }}\n function run() {{ {} }}\n}}\n"
ARG, ESC = "escapeshellarg($v)", "mysqli_real_escape_string($c, $v)"
CMD, QUOTED = SYSTEM + '("convert " . $this->f);', 'global $c; mysqli_query($c, "SELECT \'" . $this->f . "\'");'
USE = f"$m = new M;\n$m->set({GET}['a']);\n$m->run();\n"


def prop(value, sink, extra=""):
    return {"m": M.format(value, sink).replace(" function run", f"{extra} function run"), "p": USE}


FRAG = ("class W {{ private $w{};\n function add($v) {{ global $c; {} }}\n function run() {{ global $c;\n" + q("{}")
        + "}}\n}}\n$w = new W;\n$w->add(" + GET + "['a']);\n$w->run();\n")
WHERE = '"SELECT * FROM t WHERE " . $this->w'
JOINED = '"SELECT * FROM t WHERE " . implode(" AND ", $this->w)'
DOT, PUSH = '$this->w .= " AND a=\'" . {} . "\'";', '$this->w[] = "a=\'" . {} . "\'";'
SIBLING = ("class B {{ protected $w;\n function count() {{ return mysql_query(\"SELECT * FROM t WHERE \" . $this->w); }}"
           "\n}}\nclass F extends B {{ function __construct() {{ $this->w = '1'; }} }}\n"
           "class S extends B {{ function __construct() {{ $this->w = \"a='\" . {} . \"'\"; }} }}\n")
CALLED = ("class F {{ private $w;\n public function add($v = '') {{ $this->w .= \" AND a='\" . {} . \"'\"; }}\n"
          " public function run() {{ $this->w = '1'; {} mysql_query(\"SELECT * FROM t WHERE \" . $this->w); }}\n}}\n")
RAW = GET + "['w']"
FIELD = ("class Field {{ private $v{};\n function __construct($v) {{ $this->v = $v; }}\n"
         " function order() {{ mysql_query(\"SELECT * FROM t ORDER BY \" . $this->v); }}\n}}\n")
NUM = "function must_num($v) {{ {} }}\n"
ID = 'mysql_query("SELECT * FROM t WHERE id=$id");\n'
GIVEN = f"$id = {GET}['id'];\n"


def guard(body, call="must_num($id);"):
    return {"p": NUM.format(body) + GIVEN + call + "\n" + ID}


ORDER = 'mysql_query("SELECT * FROM t ORDER BY $col");\n'
INTS = ("$ids = " + GET + "['ids'];\nforeach ($ids as $k => $v) {{ $ids[$k] = {}; }}\n"
        "mysql_query(\"SELECT * FROM t WHERE id IN (\" . implode(',', $ids) . \")\");\n")
CAST = "$_" + "GET['id'] = {};\n"
SHOW = {"h": "function show() { " + 'mysql_query("SELECT * FROM t WHERE id=" . ' + GET + "['id']); }\n"}
C_, R_ = "C", "R"

PAIRS = {
    # 1: what a property holds keeps its escaping
    "escaped for a command": (prop(ARG, CMD), []),
    "one writer does not escape": ({**prop(ARG, CMD, " function raw($v) { $this->f = $v; }\n"),
                                    "q": f"(new M)->raw({GET}['b']);\n"}, [("m.php", C_)]),
    "escaped for a command, used in SQL": (prop(ARG, QUOTED), [("m.php", C_)]),
    "escaped, then quoted": (prop(ESC.replace("($c,", "($GLOBALS['c'],"), QUOTED), []),
    "escaped, put outside quotes": (prop(ESC, QUOTED.replace("'\" . $this->f . \"'\"", "\" . $this->f")),
                                    [("m.php", C_)]),
    "appended and escaped": ({"w": FRAG.format(" = '1'", DOT.format(ESC), WHERE)}, []),
    "appended raw": ({"w": FRAG.format(" = '1'", DOT.format("$v"), WHERE)}, [("w.php", C_)]),
    "elements escaped": ({"w": FRAG.format(" = []", PUSH.format(ESC), JOINED)}, []),
    "elements raw": ({"w": FRAG.format(" = []", PUSH.format("$v"), JOINED)}, [("w.php", C_)]),
    "sibling writes a constant": ({"m": SIBLING.format("mysql_real_escape_string(" + GET + "['q'])")},
                                  [("m.php", R_)]),
    "sibling writes beside raw": ({"m": SIBLING.format(GET + "['q']")}, [("m.php", C_)]),
    # 2: a method that is run through a callable
    "callable that casts": ({"f": CALLED.format("(int) $v", "call_user_func([$this, 'add'], " + RAW + ");")}, []),
    **{f"run by {name}": ({"f": CALLED.format(RAW, call)}, [("f.php", C_)]) for name, call in {
        "call_user_func": "call_user_func([$this, 'add']);",
        "call_user_func_array": "call_user_func_array([$this, 'add'], []);",
        "array_walk": "array_walk($x, [$this, 'add']);", "array_map": "array_map([$this, 'add'], [1]);",
        "usort": "usort($x, [$this, 'add']);", "iterator_apply": "iterator_apply($x, [$this, 'add']);",
        "shutdown": "register_shutdown_function([$this, 'add']);",
        "a closure": "array_walk($x, function () { $this->add(); });"}.items()},
    # what runs is not known: that is a finding of its own, and the property is what the class writes to it
    **{f"run by {name}": ({"f": CALLED.format(RAW, call)}, [("f.php", R_), ("f.php", C_)]) for name, call in {
        "a callable not known": "call_user_func($this->cb);", "a computed call": "$f = $this->cb; $f();"}.items()},
    # 3: a value that the program also sets itself
    "superglobal cast elsewhere": ({**SHOW, "p": CAST.format("(int) $_" + "GET['id']") + "show();\n"},
                                   [("h.php", R_)]),
    "superglobal trimmed elsewhere": ({**SHOW, "p": CAST.format("trim($_" + "GET['id'])") + "show();\n"},
                                      [("h.php", C_)]),
    "cast in an included file": ({"init": CAST.format("(int) $_" + "GET['id']"),
                                  "p": "include 'init.php';\n" + q(SEL + '" . ' + GET + "['id']")}, [("p.php", R_)]),
    "another key cast": ({"init": CAST.format("(int) $_" + "GET['id']").replace("['id']", "['n']"),
                          "p": "include 'init.php';\n" + q(SEL + '" . ' + GET + "['id']")}, [("p.php", C_)]),
    "every key escaped elsewhere": ({"init": "foreach ($_" + "GET as $k => $v) { $_" + "GET[$k] = "
                                             "mysql_real_escape_string($v); }\n",
                                     "p": "include 'init.php';\n" + q(SEL + "'\" . " + GET + "['id'] . \"'\"")},
                                    [("p.php", R_)]),
    "cast here after the read": ({"p": q(SEL + '" . ' + GET + "['id']") + CAST.format("(int) $_" + "GET['id']")},
                                 [("p.php", C_)]),
    "one object gets a constant": ({"h": FIELD.format(""), "p": f"$u = new Field({GET}['q']);\n"
                                    "$s = new Field('id'); $s->order();\n"}, [("h.php", R_)]),
    "every object gets input": ({"h": FIELD.format(""), "p": f"$u = new Field({GET}['q']);\n"
                                 f"$s = new Field({GET}['z']); $s->order();\n"}, [("h.php", C_)]),
    "only the default is constant": ({"h": FIELD.format(" = 'id'"), "p": f"(new Field({GET}['q']))->order();\n"},
                                     [("h.php", C_)]),
    # 4: the project's own checks
    "guard that dies": (guard("if (!is_numeric($v)) die();"), [("p.php", R_)]),
    "guard that throws": (guard("if (!is_numeric($v)) throw new Exception();"), [("p.php", R_)]),
    "whitelist guard": (guard("if (!in_array($v, ['1'], true)) exit;"), [("p.php", R_)]),
    "guard with or": (guard("ctype_digit($v) or die();"), [("p.php", R_)]),
    "guard through a guard": ({"p": NUM.format("if (!is_numeric($v)) die();") + "function both($w) { must_num($w); }\n"
                               + GIVEN + "both($id);\n" + ID}, [("p.php", R_)]),
    "guard method": ({"p": "class C { function assertInt($v) { if (!ctype_digit($v)) { exit; } }\n"
                           " function show() { $id = " + GET + "['id']; $this->assertInt($id); " + ID + "} }\n"},
                     [("p.php", R_)]),
    "a check that answers": (guard("return ctype_digit($v);", "if (!must_num($id)) die();"), [("p.php", R_)]),
    "the answer is ignored": (guard("return ctype_digit($v);"), [("p.php", C_)]),
    "the answer is ignored, may exit": (guard("if ($v === 'x') die(); if (!$v) return false; return true;"),
                                        [("p.php", C_)]),
    "helper tests nothing": (guard("if (!is_numeric($v)) echo 'no';"), [("p.php", C_)]),
    "helper dies on a failed query": (guard('mysql_query("SELECT 1") or die(); echo htmlspecialchars($v);'),
                                      [("p.php", C_)]),
    # 5: elements keep their own values
    "destructured": ({"p": "[$x, $col] = [" + GET + "['q'], 'id'];\n" + ORDER}, []),
    "destructured, the other one": ({"p": "[$col, $x] = [" + GET + "['q'], 'id'];\n" + ORDER}, [("p.php", C_)]),
    "destructured by name": ({"p": "function p() { return ['q' => " + GET + "['q'], 'col' => 'id']; }\n"
                                   "['col' => $col] = p();\n" + ORDER}, []),
    "destructured by the raw name": ({"p": "function p() { return ['q' => " + GET + "['q'], 'col' => 'id']; }\n"
                                           "['q' => $col] = p();\n" + ORDER}, [("p.php", C_)]),
    "element of a returned list": ({"p": "function p() { return [" + GET + "['q'], 'id']; }\n$r = p();\n"
                                         "$col = $r[1];\n" + ORDER}, []),
    "all made ints": ({"p": INTS.format("(int) $v")}, []),
    "all trimmed": ({"p": INTS.format("trim($v)")}, [("p.php", C_)]),
    "some made ints": ({"p": INTS.format("(int) $v").replace("$ids[$k]", "if ($v) $ids[$k]")}, [("p.php", C_)]),
    # 9: a property given to code that is not the project's
    "not given away": ({"c": "class C { private $w = '1';\n function go() { mysql_query(\"SELECT \" . $this->w); "
                             "strlen($this->w); } }\n"}, []),
    "given to a vendor method": ({"c": "class C { private $w = '1';\n function load($lib) { $lib->fill($this->w); }\n"
                                       " function go() { mysql_query(\"SELECT \" . $this->w); } }\n"},
                                 [("c.php", R_)]),
    "given to a vendor function": ({"c": "class C { private $w = '1';\n function load() { vendor_fill($this->w); }\n"
                                         " function go() { mysql_query(\"SELECT \" . $this->w); } }\n"},
                                   [("c.php", R_)]),
}


@pytest.mark.parametrize("files, expected", PAIRS.values(), ids=PAIRS)
def test_pairs(tmp_path, files, expected):
    assert found(tmp_path, files) == expected


def test_too_many_candidates_are_counted(tmp_path):
    classes = "".join(f"class R{i} {{ function go($v) {{}} }}\n" for i in range(4))
    _, notes = run(tmp_path, {"a": classes, "b": f"$o->go({GET}['a']);\n"})
    assert any("Calls that were not followed" in n and "b.php:2" in n for n in notes)


def test_one_read_returned_two_ways_is_one_source(tmp_path):
    code = (f"function p() {{ return {GET}['a']; }}\nfunction r() {{ return p(); }}\n"
            f"function run($v) {{ {SYSTEM}(\"ls \" . $v); }}\nrun(p());\nrun(r());\n")
    (f,), _ = run(tmp_path, {"a": code})
    assert "other source" not in f.description
    (f,), _ = run(tmp_path, {"a": code + f"run({GET}['b']);\n"})
    assert "(and 1 other source)" in f.description


# what is added to a property is judged after what the class put there, and does not get lost when nothing else did
BUILT = ("class K {{ {} $cmd{};\n function add($p) {{ $this->cmd .= \" \" . {}; }}\n function run() {{ " + SYSTEM
         + "($this->cmd); }}\n}}\n$k = new K;\n$k->add(" + GET + "['p']);\n$k->run();\n")


@pytest.mark.parametrize("visibility, default, added, expected", [
    ("private", " = 'ls'", "escapeshellarg($p)", []),
    ("private", " = 'ls'", "$p", [("k.php", "C")]),
    ("public", "", "$p", [("k.php", "C")]),
])
def test_added_to_a_property(tmp_path, visibility, default, added, expected):
    assert found(tmp_path, {"k": BUILT.format(visibility, default, added)}) == expected


@pytest.mark.parametrize("files", [
    {f"i{i}": f"$v{i} = {GET}['a'];\n" + (f"include 'i{i + 1}.php';\n" if i < 399 else "") + q(f"$v{i}")
     for i in range(400)},
    {"a": "class C0 { protected $p; function s($v) { $this->p = $v; } }\n" + "".join(
        f"class C{i} extends C{i - 1} {{ function m{i}() {{ $this->s({GET}['a']); {q('$this->p')} }} }}\n"
        for i in range(1, 401))},
], ids=["chained includes", "deep subclasses"])
def test_long_lines_of_files_and_classes(tmp_path, files):
    project = make(tmp_path, files)
    start = time.perf_counter()
    assert len(scan(project)[0]) >= 400
    assert time.perf_counter() - start < 15


def test_a_page_is_named_though_its_name_ends_another(tmp_path):
    (f,), _ = run(tmp_path, {"b": SINK, "xa": CALL, "a": CALL})
    assert "Reached from: a.php, xa.php." in f.description


def test_two_functions_of_one_name_only_may_be_reached(tmp_path):
    one = f"<?php\nfunction run($q) {{ global $c; mysqli_query($c, {SEL}' . $q); }}\n".replace(SEL, "'SELECT ")
    for rel, text in {"a/db.php": one, "b/db.php": one,
                      "p.php": f"<?php\nrequire 'b/db.php';\nrun({GET}['x']);\n",
                      "q.php": f"<?php\nrequire 'b/db.php';\nrun({GET}['x']);\n"}.items():
        (tmp_path / rel).parent.mkdir(exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    found, _ = scan(php.build(tmp_path))
    assert found
    for f in found:
        assert f.confidence is None or " Reached from" not in f.description, f.description
