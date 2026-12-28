"""The PHP grammar, checked: what it reads, and that whatever it cannot read is marked."""
from __future__ import annotations

import time

import pytest

from checks.php import parse as php
from checks.php.files import read
from checks.php.parse import node_text, parse, walk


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
    "$s{0};",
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
    monkeypatch.setattr(php, "PARSE_SECONDS", 0.2)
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
