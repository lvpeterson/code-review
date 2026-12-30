"""The PHP grammar, checked: what it reads, and that whatever it cannot read is marked."""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
import tracemalloc

import pytest

from checks.php import parse as php
from checks.php.files import collect, read
from checks.php.parse import node_text, parse, walk
from checks.php.rewrite import prepare


def _nodes(tree, kind):
    return [n for n in walk(tree.root) if n.type == kind]


def _function(tree, name):
    for n in walk(tree.root):
        if n.type in ("function_definition", "method_declaration"):
            if node_text(tree, n.child_by_field_name("name")) == name:
                return n
    raise AssertionError(f"no function {name}")


def _call(tree, name):
    for n in _nodes(tree, "function_call_expression"):
        if node_text(tree, n.child_by_field_name("function")) == name:
            return n
    raise AssertionError(f"no call of {name}")


READ = [
    ("<? f(); ?>", "function_call_expression"),
    ("<?= $x ?>", "php_tag"),
    ("<?PHP f();", "function_call_expression"),
    ("<p>a</p>\n<?php f(); ?>\n<p>b</p>\n", "text"),
    ("#!/usr/bin/env php\n<?php f();\n", "function_call_expression"),
    ("<?php if ($a): f(); elseif ($b): else: endif;", "colon_block"),
    ("<?php foreach ($a as $b): ?>\n<li><?= $b ?></li>\n<?php endforeach; ?>", "foreach_statement"),
    ("<?php for (;;): endfor; switch ($a): case 1: break; endswitch; declare(ticks=1): enddeclare;",
     "switch_statement"),
    ("<?php # [x]\n#[A(1, ']')]\nfunction f() {}\n# [y]\n", "attribute_list"),
    ("<?php class C { #[B] public $p; function m(#[C] $x) {} }", "attribute_list"),
    ("<?php $a = match(true) { $x > 1, $x < 0 => 'a', default => throw new E() };", "match_expression"),
    ("<?php enum S: string implements I { case A = 'a'; public function f(): static {} }", "enum_declaration"),
    ("<?php final readonly class A { public function __construct(public readonly int $x = 0) {} }",
     "readonly_modifier"),
    ("<?php class H { public string $n { get => $this->n; set(string $v) { $this->n = $v; } } }", "property_hook"),
    ("<?php class A { public private(set) static int $x = 1; }", "property_declaration"),
    ("<?php $a = $x |> trim(...) |> (fn($s) => $s);", "arrow_function"),
    ("<?php $a = strlen(...); $b = $o->m(...); $c = A::m(...);", "variadic_placeholder"),
    ("<?php $a = f(?, 1);", "argument_placeholder"),
    ("<?php $a = clone($x, ['p' => 1]); $b = new A()->b(); $c = A::{'x'};", "clone_expression"),
    ("<?php $a?->b?->c(); f(name: 1, ...$rest); function g(): (A&B)|null {}", "nullsafe_member_call_expression"),
    ("<?php class P { use T1, T2 { T1::a insteadof T2; T2::b as protected c; } }", "use_instead_of_clause"),
    ("<?php class A { var $x; function A() { global $y; list($a, $b) = each($_GET); $$a = &new F; f(&$b); } }",
     "list_literal"),
    ("<?php exit; EXIT(1); IF ($a): ENDIF; $x = (INT) $a;", "exit_statement"),
    ('<?php $a = "x ?> $b ?>"; $c = \'?>\'; $d = `ls ?>`;', "encapsed_string"),
    ('<?php "{$a[\'}\']} $a->b $a?->c ${x} {$$y} $z[-1] $z[k] \\{$q} $ {w}";', "subscript_expression"),
    ("<?php // a ? > b ?\n# c ?\nf();\n", "comment"),
    ("<?php /* ?> <b> <?php */ f();", "function_call_expression"),
    ("<?php // c ?> <b>hi</b> <?php f();", "text_interpolation"),
    ("<?php # c ?>\n<b>hi</b> <?php f();", "text_interpolation"),
    ("<?php\r\n$a = <<<EOT\r\n x\r\nEOT;\r\nf(); //?\r\n", "heredoc"),
    ("<?php $a = <<<EOT\n  x\n  EOT;\nf();\n", "heredoc"),
    ("<?php $a = <<<'EOT'\n$x EOTx\n EOT . 'y';\n", "nowdoc"),
    ('<?php $a = <<<"EOT"\n$x\nEOT;\n', "heredoc"),
    ("<?php $a = <<<EOT\nEOTx\nEOT1\nEOT_\nEOTé\nEOT;\n", "heredoc"),
    ("<?php f(<<<A\none\nA, <<<A\n  two\n  A);\n", "heredoc"),
    ("<?php f(<<<A\nx\nA, 1);\n$b = 'y';\n", "heredoc"),
    ("<?php $a = <<<EOT\n {$x['a']} $y->b {$o->m(<<<IN\n in $q\n IN\n)}\n EOT;\n", "member_call_expression"),
    ("<?xml version=\"1.0\"?>\n<a><?php f(); ?></a>\n", "function_call_expression"),
    ('<?XML v="<?= $x ?>"?>\n<?xml-stylesheet href="a"?>\n', "text"),
    ("<?php $a = 1 ?>", "assignment_expression"),
    ("<<?php f(); ?><<?= $g ?>", "function_call_expression"),
    ("<?php f(); $é = 'ü'; // é\n", "comment"),
    ("", "program"),
    ("plain text, no PHP\n", "text"),
]


@pytest.mark.parametrize("code, kind", READ)
def test_read(code, kind):
    tree = parse(code)
    assert tree.unread == []
    assert _nodes(tree, kind)
    assert not any(tree.is_unread(n) for n in walk(tree.root))


def test_the_call_after_a_comment_that_ends_at_the_close_tag_is_html():
    tree = parse("<?php // ?> system($x); <?php f();")
    assert [node_text(tree, c) for c in _nodes(tree, "function_call_expression")] == ["f()"]


_AROUND = "<?php\nfunction before() {{ a(); }}\n{}\nfunction after() {{ b(); }}\n"


@pytest.mark.parametrize("body", [
    "$x = ;",
    "if ( ",
    "(void) g();",
    "readonly($x);",
    "$a = b<<<X\ny\nX;",
    'echo "$x[\'a\']";',
    "$a = <<<EOT\nfirst\nEOT, x\nEOT;",
    "$a = <<<EOT\nfirst\nEOT)\nEOT;",
    "$a = 1;\x00",
    "// a\x00 exit;",
    "g(1)\u00a0;",
    "print 1 and g();",
])
def test_one_function_unread_and_its_neighbours_not(body):
    tree = parse(_AROUND.format("function bad() {\n" + body + "\n}"))
    assert [s.owner for s in tree.unread] == ["bad"]
    assert tree.is_unread(_function(tree, "bad"))
    for name in ("before", "after"):
        assert not tree.is_unread(_function(tree, name))
        assert not tree.is_unread(_function(tree, name).child_by_field_name("body"))
    assert not tree.is_unread(tree.root)


def test_method_and_closure_owners():
    tree = parse("<?php class C { function d() { $ } function e() { f(); } }\n$g = function () { $x = ; };\nh();\n")
    assert [s.owner for s in tree.unread] == ["C::d", "{closure}"]
    assert not tree.is_unread(_function(tree, "e"))
    assert not tree.is_unread(_call(tree, "h"))
    assert tree.is_unread(_nodes(tree, "anonymous_function")[0])


def test_span_of_a_function():
    tree = parse("<?php\n\nfunction bad() {\n  $x = ;\n}\n")
    (span,) = tree.unread
    assert (span.start_line, span.end_line, span.owner) == (3, 5, "bad")
    assert "line 4" in span.why


def test_top_level_unread_leaves_functions_read():
    tree = parse("<?php\nfunction good() { a(); }\n$x = ;\nb();\n")
    (span,) = tree.unread
    assert (span.start_line, span.end_line, span.owner) == (1, 4, None)
    assert tree.is_unread(_call(tree, "b")) and tree.is_unread(tree.root)
    assert not tree.is_unread(_function(tree, "good"))
    assert not tree.is_unread(_call(tree, "a"))


def test_a_function_swallowed_by_an_error_is_unread():
    tree = parse("<?php function a() { { return 1; }\nfunction b() { return 1; }\n")
    assert tree.is_unread(_function(tree, "b"))


# Nothing from the misread place to the end of the file can be trusted: the grammar is out of step with PHP there.
MISREAD_TO_THE_END = [
    "// a ??>",
    "# a ??>",
    "//??> <p>",
    "$a = <<<EOT\n  EOT;\nexit;\nEOT;",          # before PHP 7.3 the indented word is still text
    "$a = <<<EOT\nx\nEOT . 'y';\nexit;\nEOT;",
    "$a = <<<'EOT'\nx\n EOT;\nexit;\nEOT\n;",
]


@pytest.mark.parametrize("body", MISREAD_TO_THE_END)
def test_misreadings_without_an_error_node(body):
    tree = parse("<?php\nfunction before() { a(); }\nif (!x()) { z(); }\n" + body + "\nfunction after() { b(); }\n")
    assert tree.unread and tree.unread[-1].owner is None
    assert tree.unread[-1].start_line >= 4
    assert tree.is_unread(_function(tree, "after"))
    assert not tree.is_unread(_function(tree, "before"))
    assert not tree.is_unread(_call(tree, "x"))


@pytest.mark.parametrize("code", [
    "<?phpfoo(); f();",
    "<?php(1); f();",
    '<script language="php">exit();</script>\n<?php f();',
    "<SCRIPT LANGUAGE = php >exit();</SCRIPT>\n<?php f();",
    "<?php $x = '<?xml'; ?>\n<script language='php'>exit();</script><?php f();",
])
def test_open_tags_the_grammar_reads_differently(code):
    tree = parse(code)
    assert tree.unread
    assert tree.is_unread(_call(tree, "f"))


@pytest.mark.parametrize("code", [
    "<?= $a, $b ?>",
    "<?<?php f();",
    "<?php /* never closed",
    "<?php $a = 'never closed; f();",
    "<?php $a = <<<EOT\nnever closed\n",
    "<?php $a = <<<EOT\nfoo $x EOT\nEOT;\n",
    "<?php class A { public function __construct(final public int $z) {} }",
    "<?php enum('a');",
    "<?php #[A] ?> html <?php f();",
    "<?php $a = $b ??> x <?php f();",
    "<?php\n$x\x0c= 1;",
    "<?php $a = '\x00';",
])
def test_cannot_read(code):
    tree = parse(code)
    assert tree.unread
    assert all(s.why for s in tree.unread)


@pytest.mark.parametrize("end", [";", ";\n", " ?>"])
def test_nothing_after_halt_compiler_is_read(end):
    tree = parse("<?php f(); __HALT_compiler ()" + end + "\x00\x01 <?php g(); ( \"")
    assert tree.unread == []
    assert [node_text(tree, c.child_by_field_name("function")) for c in _nodes(tree, "function_call_expression")] == [
        "f", "__HALT_compiler"]
    assert b"g()" not in tree.text


def test_halt_compiler_in_a_string_stops_nothing():
    tree = parse("<?php $a = '__halt_compiler();'; // __halt_compiler();\n$o->__halt_compiler(); g();\n")
    assert tree.unread == [] and _call(tree, "g")


def test_text_is_unchanged_by_the_xml_declaration():
    tree = parse('<?xml version="1.0"?>\n<?php f();\n')
    assert tree.text.startswith(b"<?xml")


def test_lines_with_bom_crlf_nul_and_bad_utf8(tmp_path):
    path = tmp_path / "a.php"
    path.write_bytes(b"\xef\xbb\xbf<?php\r\n// \xff\xfe\r\n$a = \"\x00\";\r\nf();\r\n")
    text, why = read(path)
    tree = parse(text)
    assert why is None and tree.unread == []
    assert _call(tree, "f").start_point[0] + 1 == 4
    assert not tree.text.startswith(b"\xef\xbb\xbf")


def test_a_lone_surrogate_does_not_crash():
    assert _call(parse("<?php $a = '\udcff'; f();"), "f")


def test_walk_is_in_source_order():
    tree = parse("<?php a(b(1), c(2)); d();")
    starts = [n.start_byte for n in walk(tree.root)]
    assert starts == sorted(starts)
    assert [node_text(tree, n) for n in walk(tree.root) if n.type == "name"] == ["a", "b", "c", "d"]
    inner = _call(tree, "b")
    assert [node_text(tree, n) for n in walk(inner) if n.type == "name"] == ["b"]


@pytest.mark.parametrize("code", [
    "<?php $x = " + "(" * 5_000 + "1" + ")" * 5_000 + ";",
    "<?php $x = [" + "1," * 100_000 + "];",
    "<?php if (1) {}" + " elseif (1) {}" * 10_000,
], ids=["parentheses", "array", "elseif"])
def test_deep_and_long_input(code):
    started = time.monotonic()
    tree = parse(code)
    assert sum(1 for _ in walk(tree.root)) > 5_000
    assert tree.unread == []
    assert time.monotonic() - started < 10


def test_nesting_that_overflows_a_small_stack():
    tree = parse("<?php " + '"{$' * 60_000)
    assert tree.unread


def test_a_file_that_takes_too_long_is_unread(monkeypatch):
    monkeypatch.setattr(php, "LARGE_SECONDS", 0.2)
    started = time.monotonic()
    code = "<?php\n" + "<?php /*" * 40_000
    tree = parse(code)
    assert time.monotonic() - started < 10
    (span,) = tree.unread
    assert (span.start_line, span.end_line, span.owner) == (1, 2, None)
    assert "too long" in span.why
    assert tree.is_unread(tree.root) and tree.text == code.encode()


@pytest.mark.parametrize("code", [
    "<?php " + "$f = function () {" * 20_000 + "};" * 20_000,
    "<script " * 100_000 + "\n<?php f();",
], ids=["closures", "script-tags"])
def test_checks_of_our_own_stay_linear(code):
    started = time.monotonic()
    parse(code)
    assert time.monotonic() - started < 10


# `$s{0}` is how PHP before 8 read one character; the grammar is given `$s[0]`.
CURLY = [
    "$s{0};", "$s{$i} = 'a';", "$s{strlen($s) - 1};", "$s[1]{2};", "$s{1}{2};", "$this->name{0};",
    "$this->rows[1]{$a['}']};", "$o?->p{0};", "A::$s{0};", "$$s{0};", "$a{$b{0}};", "$s{ /* ; */ 0 };",
    "if ($s{0} == '{') { g(); }", "?><p>{</p><?php $s{0};", "# $s{\n$s{0};",
]


@pytest.mark.parametrize("code", CURLY)
def test_curly_offsets_are_read(code):
    text = "<?php " + code
    tree = parse(text)
    assert tree.unread == []
    assert _nodes(tree, "subscript_expression")
    assert tree.text == text.encode()


def test_curly_offsets_in_two_functions_swallow_nothing():
    body = "function %s($s, $i) { if ($s{$i} == 'a') { return $s{$i + 1}; } return 1; }\n"
    tree = parse("<?php\n" + body % "a" + "function between() { g(); }\n" + body % "b")
    assert tree.unread == [] and not tree.is_unread(_call(tree, "g"))


@pytest.mark.parametrize("code", [
    "if ($a) { f(); } match ($x) { default => 1 }; $g = function () use ($a) { f(); };",
    "switch ($a) { case 1: break; } foreach ($a as $v) { f(); } if ($x instanceof $y) {}",
    "class A { public $x { get; set; } public $y{ get => 1; } public int $z{ get { return 1; } } }",
    "$a = '$s{0}'; $b = \"$s{0} \\\" $s{1}\"; // $s{0}\n/* $s{0} */ # $s{0}\n$c = <<<E\n$s{0}\nE;\n$d = <<<'E'\n$s{0}\nE;\n",
    "?>$s{0}<?php f();",
])
def test_braces_that_are_not_offsets_stay(code):
    text = ("<?php " + code).encode()
    assert php._rewrite(text) == (text, None)


@pytest.mark.parametrize("code", [
    "<?xml(); system($x); ?>",
    "<?xml_set_object($p, $o); system($x); ?>",
    "<?xml::a(); system($x);",
])
def test_a_short_tag_before_a_name_that_starts_with_xml_is_php(code):
    tree = parse(code)
    assert _call(tree, "system") and tree.unread == []


def test_an_inc_file_with_a_short_tag_before_xml_is_php(tmp_path):
    (tmp_path / "a.inc").write_bytes(b"<?xml_parse($p, $d); ?>")
    (tmp_path / "b.inc").write_bytes(b'<?xml version="1.0"?>\n<a/>\n')
    assert [p.name for p in collect(tmp_path).sources] == ["a.inc"]


def test_bad_utf8_is_not_dropped(tmp_path):
    path = tmp_path / "a.php"
    path.write_bytes(b"<?php // ?\xff> <p>\nf();\n")
    text, why = read(path)
    assert why is None and "?>" not in text and text.count("\n") == 2
    assert _call(parse(text), "f")


@pytest.mark.parametrize("fake", ["// <<<EOT\n", "/* <<<EOT */\n", "$c = '<<<EOT';\n"])
def test_a_heredoc_opener_in_a_comment_or_string_does_not_hide_a_late_end(fake):
    tree = parse("<?php $a = <<<EOT\n  EOT;\n" + fake + "exit;\nEOT;\nfunction f() { g(); }\n")
    assert tree.unread and tree.is_unread(_call(tree, "g"))


@pytest.mark.parametrize("body", [
    "yield $a or die();", "yield $k => $v and g();", "$x = yield $a xor $b;", "yield from $a or die();",
])
def test_yield_with_and_or_is_unread(body):
    tree = parse(_AROUND.format("function bad() {\n" + body + "\n}"))
    assert [s.owner for s in tree.unread] == ["bad"]


def test_stack_size_is_restored_between_threads(monkeypatch):
    real = threading.stack_size

    def slow(*size):
        before = real(*size)
        if size:
            time.sleep(0.05)
        return before

    monkeypatch.setattr(threading, "stack_size", slow)
    before = real()
    code = "<?php " + "f();" * 10_000
    threads = [threading.Thread(target=parse, args=(code,)) for _ in range(3)]
    for t in threads:
        t.start()
        time.sleep(0.02)
    for t in threads:
        t.join()
    after = real()
    real(before)
    assert after == before


def _dense(unit: str, size: int) -> str:
    return "<?php\n" + unit * (size // len(unit))


# `$ ; ` takes the parser quadratic time, with long stretches in which it cannot be stopped from inside.
@pytest.mark.parametrize("size, seconds", [(120_000, 14), (2 * 1024 * 1024, 22)], ids=["120k", "2MB"])
def test_broken_input_ends_in_time(size, seconds):
    code = _dense("$ ; ", size)
    started = time.monotonic()
    tree = parse(code)
    assert time.monotonic() - started < seconds
    (span,) = tree.unread
    assert "parsing took too " in span.why and tree.is_unread(tree.root) and tree.text == code.encode()
    again = parse("<?php " + "f();" * 10_000)    # the next file is read as usual
    assert again.unread == []


def test_a_large_good_file_is_read():
    unit = "function f%d($a) { $b = $a{0} . 'x'; if ($b) { return g($b, [1, 2]); } return 1; }\n"
    code = "<?php\n" + "".join(unit % i for i in range(2 * 1024 * 1024 // len(unit % 10000)))
    started = time.monotonic()
    tree = parse(code)
    assert tree.unread == []
    assert time.monotonic() - started < 20


def test_a_busy_machine_does_not_cut_off_a_small_file(monkeypatch):
    now = [0.0]

    def jumping():          # the clock runs on while this process gets no processor
        now[0] += 100.0
        return now[0]

    monkeypatch.setattr(time, "monotonic", jumping)
    tree = parse("<?php function f() { $a = ; }\n" + "function g() { h(); }\n" * 1000)
    assert [s.owner for s in tree.unread] == ["f"]


def test_a_slow_clock_does_not_cut_off_a_large_file(monkeypatch):
    monkeypatch.setattr(php, "LARGE_SECONDS", 1.0)
    monkeypatch.setattr(php, "_cpu_seconds", lambda pid: 0.0)      # the parser process got no processor yet
    assert parse("<?php " + '"abc {$x ' * 6_000).unread[0].why.startswith("syntax error")


def test_the_scanner_for_old_offsets_needs_little_memory():
    source = b"<?php a{ /*" + b"x" * 500_000 + b"*/ //" + b"x" * 500_000 + b"\n'" + b"\\\\" * 250_000 + b"';"
    tracemalloc.start()
    try:
        php._rewrite(source)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 20_000_000


_SLOW = "<?php\n" + "$ ; " * 30_000      # seconds of parsing, in the parser process


def _alive(pid: int) -> bool:
    for _ in range(50):
        if os.name == "nt":     # a process that has ended can still be asked its times, so ask for the list
            listed = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True)
            if str(pid) not in listed.stdout.split():
                return False
        else:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return False
        time.sleep(0.1)
    return True


def test_a_process_that_is_stopped_leaves_no_interpreter(monkeypatch):
    monkeypatch.setattr(php, "LARGE_SECONDS", 0.3)
    php._TRIAL.why_not(b"<?php f();", 5)
    pid = php._TRIAL.pid        # not the launcher's, where there is one
    assert "too long" in parse(_SLOW).unread[0].why
    assert php._TRIAL.process is None and not _alive(pid)


def test_an_interrupted_scan_stops_the_parser_process(monkeypatch):
    php._TRIAL.why_not(b"<?php f();", 5)
    process, pid, asked = php._TRIAL.process, php._TRIAL.pid, []

    def interrupt(of):
        asked.append(of)
        if len(asked) > 1:
            raise KeyboardInterrupt
        return 0.0

    with monkeypatch.context() as patch:
        patch.setattr(php, "_cpu_seconds", interrupt)
        with pytest.raises(KeyboardInterrupt):
            parse(_SLOW)
    assert process.poll() is not None and php._TRIAL.process is None and not _alive(pid)


def test_the_parser_process_ends_by_itself_when_its_parent_is_gone():
    paths = [p for p in sys.path if os.path.isabs(p)]
    process = subprocess.Popen([sys.executable, "-I", php._WORKER, "1", *paths], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        source = _SLOW.encode()
        process.stdin.write(len(source).to_bytes(4, "little") + source)     # and no one stops it
        process.stdin.flush()
        process.wait(timeout=6)
        assert process.stdout.read()[5:] == b""      # it was not done
    finally:
        process.kill()
        process.stdin.close()
        process.stdout.close()


@pytest.mark.parametrize("name, value", [
    ("_WORKER", "no-such-file.py"),
    ("executable", "no-such-interpreter"),
])
def test_a_parser_process_that_cannot_start(monkeypatch, name, value):
    php._TRIAL.stop()
    monkeypatch.setattr(sys if name == "executable" else php, name, value)
    monkeypatch.setattr(php._TRIAL, "refused", False)
    started = time.monotonic()
    for count in (10_000, 1, 1, 1):         # a large file, then small ones
        tree = parse("<?php " + "f();" * count)
        (span,) = tree.unread
        assert "parser process did not start" in span.why and tree.is_unread(tree.root)
    assert php._TRIAL.process is None
    assert time.monotonic() - started < 8


def test_a_parser_process_that_takes_too_much_memory(monkeypatch):
    monkeypatch.setattr(php, "_MEMORY", 1)
    (span,) = parse(_SLOW).unread
    assert "too much memory" in span.why and php._TRIAL.process is None
    monkeypatch.undo()
    assert parse("<?php f();").unread == []        # the next file is read


def test_a_small_file_that_takes_too_long_costs_no_other_file(monkeypatch):
    monkeypatch.setattr(php, "PARSE_SECONDS", 0.0)
    monkeypatch.setattr(php, "_MEMORY", 1 << 40)
    assert "too long" in parse("<?php\n" + "$ ; " * 8_000).unread[0].why
    monkeypatch.undo()
    assert parse("<?php f();").unread == []


@pytest.mark.parametrize("source", [
    "<?php class A { function __construct(readonly int $x, readonly B|C $y = new B(1, 2)) {} }",
    "<?php class A { public function __CONSTRUCT(/* , */ #[X(1, 2)] readonly ?B $b = null) {} }",
])
def test_promotion_with_only_readonly(source):
    tree = parse(source)
    assert not tree.unread and tree.text == source.encode()


@pytest.mark.parametrize("source", [
    "<?php class A { function __construct(public readonly int $x, readonly private int $y) {} }",
    "<?php class A { function __construct(protected(set) readonly int $x) {} }",
    "<?php $s = 'function __construct(readonly $x)'; // function __construct(readonly $y)",
    "<?php function f(readonly $x) {}",
])
def test_readonly_elsewhere_is_left(source):
    assert prepare(source.encode())[0] == source.encode()
