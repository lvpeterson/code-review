"""The project model: which function or method a call runs, and which file an include reads.

A wrong answer here is a wrong security verdict later, so whatever is not certain must be unresolved.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from checks.php import project as php
from checks.php.parse import node_text, walk

_CALLS = frozenset({"function_call_expression", "member_call_expression", "nullsafe_member_call_expression",
                    "scoped_call_expression", "object_creation_expression"})
_INCLUDES = frozenset({"include_expression", "include_once_expression", "require_expression",
                       "require_once_expression"})


def make(tmp_path, files):
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return php.build(Path(tmp_path))


def node_of(project, rel, text):
    tree = project.files[rel].tree
    for node in walk(tree.root):
        if node.type in _CALLS and node_text(tree, node) == text:
            return node
    raise AssertionError(f"no call {text!r} in {rel}")


def say(target):
    if target.kind == "unresolved":
        return "unresolved"
    if target.kind == "closure":
        return "closure"
    name = target.func.qualname if target.func else f"{target.cls}::{target.name}" if target.cls else target.name
    return f"{target.kind} {name}"


def resolve(project, rel, text):
    node = node_of(project, rel, text)
    return project.resolve_call(node, project.scope_at(rel, node))


A = "class A { public function m() {} public static function s() {} }\n"

# (source of a.php without the open tag, the call, the answer)
ONE_FILE = {
    # functions and names
    "plain function": ("function f() {} f();", "f()", "project f"),
    "names ignore case": ("function Foo() {} fOO();", "fOO()", "project Foo"),
    "class and method ignore case": (A + "$a = new a; $a->M();", "$a->M()", "project A::m"),
    "variables do not": (A + "$a = new A; $A->m();", "$A->m()", "unresolved"),
    "two definitions": ("function f() {} function F() {} f();", "f()", "unresolved"),
    "conditional beside another": ("function f() {} if (!function_exists('f')) { function f() {} } f();", "f()",
                                   "unresolved"),
    "conditional alone, may be a built-in": ("if (!function_exists('str_contains')) { function str_contains() {} }"
                                             " str_contains('a');", "str_contains('a')", "unresolved"),
    "defined inside a function": ("function o() { function i() {} } i();", "i()", "unresolved"),
    "built-in": ("strlen('a');", "strlen('a')", "builtin strlen"),
    "language construct": ("namespace N; function isset() {} isset($a);", "isset($a)", "builtin isset"),
    "namespace fallback": ("namespace N; strlen('a');", "strlen('a')", "builtin strlen"),
    "namespace own before global": ("namespace N; function strlen($a) {} strlen('a');", "strlen('a')",
                                    "project N\\strlen"),
    "namespaced two": ("namespace N; function f() {} function f() {} f();", "f()", "unresolved"),
    "qualified, not defined": ("\\Vendor\\helper(1);", "\\Vendor\\helper(1)", "unresolved"),
    "fully qualified built-in": ("namespace N; function strlen($a) {} \\strlen('a');", "\\strlen('a')",
                                 "builtin strlen"),
    "namespace blocks": ("namespace L { class A { static function s() {} } A::s(); } namespace M { A::s(); }",
                         "A::s()", "project L\\A::s"),
    "relative name": ("namespace N; function f() {} namespace\\f();", "namespace\\f()", "project N\\f"),
    "use function": ("namespace L { function f() {} } namespace M { use function L\\f as g; g(); }", "g()",
                     "project L\\f"),
    "group use": ("namespace L { function f() {} class C { static function s() {} } }"
                  " namespace M { use L\\{C as D}; use function L\\{f}; D::s(); f(); }", "D::s()", "project L\\C::s"),
    "namespace alias": ("namespace L\\Sub { function f() {} } namespace M { use L\\Sub as S; S\\f(); }", "S\\f()",
                        "project L\\Sub\\f"),
    "variable function": ("function f() {} $f = 'f'; $f();", "$f()", "unresolved"),
    "string method": (A + "$c = 'A::s'; $c();", "$c()", "unresolved"),
    "array callable": (A + "$o = new A; [$o, 'm']();", "[$o, 'm']()", "unresolved"),
    "dynamic class": (A + "$c = 'A'; new $c;", "new $c", "unresolved"),
    "dynamic method": (A + "$o = new A; $m = 'm'; $o->$m();", "$o->$m()", "unresolved"),
    "dynamic static class": (A + "$c::s();", "$c::s()", "unresolved"),
    "closure": ("$f = function ($x) {}; $f(1);", "$f(1)", "closure"),
    "arrow closure": ("$f = fn($x) => $x; $f(1);", "$f(1)", "closure"),
    "two closures": ("$f = fn() => 1; if ($x) { $f = fn() => 2; } $f();", "$f()", "unresolved"),
    "first class callable": ("function f() {} f(...);", "f(...)", "partial f"),
    "partial application": ("function f($a, $b) {} f(?, 1);", "f(?, 1)", "partial f"),
    "partial method": (A + "$a = new A; $a->m(...);", "$a->m(...)", "partial A::m"),

    # objects
    "new": (A + "$a = new A(); $a->m();", "$a->m()", "project A::m"),
    "new in place": (A + "(new A)->m();", "(new A)->m()", "project A::m"),
    "nullsafe": (A + "$a = new A; $a?->m();", "$a?->m()", "project A::m"),
    "nullsafe unknown": ("$a?->m();", "$a?->m()", "unresolved"),
    "reassigned": (A + "$a = new A; $a = get(); $a->m();", "$a->m()", "unresolved"),
    "reassigned later": (A + "$a = new A; $a->m(); $a = get();", "$a->m()", "unresolved"),
    "reassigned in a branch": (A + "$a = new A; if ($x) { $a = get(); } $a->m();", "$a->m()", "unresolved"),
    "reassigned in a loop": (A + "$a = new A; while ($x) { $a->m(); $a = get(); }", "$a->m()", "unresolved"),
    "two classes": (A + "class B { function m() {} } $a = new A; if ($x) $a = new B; $a->m();", "$a->m()",
                    "unresolved"),
    "same class twice": (A + "$a = new A; if ($x) $a = new A(); $a->m();", "$a->m()", "project A::m"),
    "by reference": (A + "$a = new A; $b = &$a; $b = get(); $a->m();", "$a->m()", "unresolved"),
    "by reference in an array": (A + "$a = new A; $l = [&$a]; $a->m();", "$a->m()", "unresolved"),
    "by reference in a closure": (A + "$a = new A; $f = function () use (&$a) { $a = get(); }; $a->m();", "$a->m()",
                                  "unresolved"),
    "by reference parameter": (A + "function r(&$x) { $x = get(); } $a = new A; r($a); $a->m();", "$a->m()",
                               "unresolved"),
    "by value parameter": (A + "function r($x) {} $a = new A; r($a); $a->m();", "$a->m()", "project A::m"),
    "foreach": (A + "$a = new A; foreach ($l as $a) {} $a->m();", "$a->m()", "unresolved"),
    "list": (A + "$a = new A; [$a] = $l; $a->m();", "$a->m()", "unresolved"),
    "variable variable": (A + "$a = new A; $$n = 1; $a->m();", "$a->m()", "unresolved"),
    "extract": (A + "$a = new A; extract($_GET); $a->m();", "$a->m()", "unresolved"),
    "include after": (A + "$a = new A; include 'x.php'; $a->m();", "$a->m()", "unresolved"),
    "include before": (A + "include 'x.php'; $a = new A; $a->m();", "$a->m()", "project A::m"),
    "include before, set only sometimes": (A + "include 'x.php'; if (!$a) $a = new A; $a->m();", "$a->m()",
                                           "unresolved"),
    "set only when missing": (A + "if (!isset($a)) { $a = new A; } $a->m();", "$a->m()", "unresolved"),
    "set only when missing, in a function": (A + "function g() { if (!isset($a)) $a = new A; $a->m(); }",
                                             "$a->m()", "project A::m"),
    "set in a branch": (A + "if ($x) { $a = new A; $a->m(); }", "$a->m()", "project A::m"),
    "goto": (A + "$a = new A; l: $a->m(); $a = get(); goto l;", "$a->m()", "unresolved"),
    "global": (A + "function g() { global $a; $a = new A; $a->m(); }", "$a->m()", "unresolved"),
    "global written elsewhere": (A + "function g() { global $a; $a = get(); } $a = new A; g(); $a->m();", "$a->m()",
                                 "unresolved"),
    "global only read": (A + "function g() { global $a; $a->x(); } $a = new A; $a->m();", "$a->m()",
                         "project A::m"),
    "GLOBALS written": (A + "function g() { $GLOBALS['a'] = get(); } $a = new A; g(); $a->m();", "$a->m()",
                        "unresolved"),
    "static variable": (A + "function g() { static $a; $a->m(); $a = new A; }", "$a->m()", "unresolved"),
    "arrow function reads": (A + "function g() { $a = new A; return fn() => $a->m(); }", "$a->m()", "project A::m"),
    "closure use": (A + "function g() { $a = new A; return function () use ($a) { $a->m(); }; }", "$a->m()",
                    "project A::m"),
    "closure without use": (A + "function g() { $a = new A; return function () { $a->m(); }; }", "$a->m()",
                            "unresolved"),
    "duplicate class": (A + "class a {} $a = new A; $a->m();", "$a->m()", "unresolved"),
    "conditional class": ("if ($x) { class A { function m() {} } } $a = new A; $a->m();", "$a->m()", "unresolved"),
    "external class": ("$db = new PDO('x'); $db->query('q');", "$db->query('q')", "builtin PDO::query"),
    "external static": ("namespace N; use Lib\\DB; DB::raw('q');", "DB::raw('q')", "builtin Lib\\DB::raw"),
    "extends unknown": ("class B extends Vendor {} $b = new B; $b->m();", "$b->m()", "unresolved"),
    "own method, parent unknown": ("class B extends Vendor { function m() {} } $b = new B; $b->m();", "$b->m()",
                                   "project B::m"),
    "inherited": (A + "class B extends A {} $b = new B; $b->m();", "$b->m()", "project A::m"),
    "overridden": (A + "class B extends A { function m() {} } $b = new B; $b->m();", "$b->m()", "project B::m"),
    "missing": (A + "$a = new A; $a->nothing();", "$a->nothing()", "unresolved"),
    "__call": ("class C { function __call($n, $a) {} } $c = new C; $c->x();", "$c->x()", "unresolved"),
    "__callStatic": ("class C { static function __callStatic($n, $a) {} } C::x();", "C::x()", "unresolved"),
    "private from outside": ("class C { private function m() {} } $c = new C; $c->m();", "$c->m()", "unresolved"),
    "constructor": ("class C { function __construct($a) {} } new C(1);", "new C(1)", "project C::__construct"),
    "PHP 4 constructor": ("class C { function C($a) {} } new C(1);", "new C(1)", "unresolved"),

    # inside classes
    "this": ("class C { function m() {} function go() { $this->m(); } }", "$this->m()", "project C::m"),
    "this, overridden below": ("class C { function m() {} function go() { $this->m(); } }"
                               " class D extends C { function m() {} }", "$this->m()", "unresolved"),
    "this, not overridden below": ("class C { function m() {} function go() { $this->m(); } }"
                                   " class D extends C {}", "$this->m()", "project C::m"),
    "this, anonymous subclass": ("class C { function m() {} function go() { $this->m(); } }"
                                 " $x = new class extends C { function m() {} };", "$this->m()", "unresolved"),
    "self ignores overrides": ("class C { static function m() {} static function go() { self::m(); } }"
                               " class D extends C { static function m() {} }", "self::m()", "project C::m"),
    "static, overridden": ("class C { static function m() {} static function go() { static::m(); } }"
                           " class D extends C { static function m() {} }", "static::m()", "unresolved"),
    "static, not overridden": ("class C { static function m() {} static function go() { static::m(); } }",
                               "static::m()", "project C::m"),
    "new static, overridden": ("class C { function m() {} static function go() { (new static)->m(); } }"
                               " class D extends C { function m() {} }", "(new static)->m()", "unresolved"),
    "new self": ("class C { function m() {} static function go() { (new self)->m(); } }"
                 " class D extends C { function m() {} }", "(new self)->m()", "project C::m"),
    "parent": (A + "class B extends A { function m() { parent::m(); } }", "parent::m()", "project A::m"),
    "parent unknown": ("class B extends Model { function m() { parent::m(); } }", "parent::m()", "unresolved"),
    "private stays": ("class C { private function m() {} function go() { $this->m(); } }"
                      " class D extends C { function m() {} }", "$this->m()", "project C::m"),
    "private, static call by a subclass name": ("class C { private static function m() {} static function go() "
                                                "{ D::m(); } } class D extends C { static function m() {} }",
                                                "D::m()", "project D::m"),
    "private, static:: with an override": ("class C { private static function m() {} static function go() "
                                           "{ static::m(); } } class D extends C { static function m() {} }",
                                           "static::m()", "unresolved"),
    "private of the parent": ("class C { private function m() {} } class D extends C { function go() "
                              "{ $this->m(); } }", "$this->m()", "unresolved"),
    "protected": ("class C { protected function m() {} } class D extends C { function go() { $this->m(); } }",
                  "$this->m()", "project C::m"),
    "this in a closure": ("class C { function m() {} function go() { return function () { $this->m(); }; } }",
                          "$this->m()", "project C::m"),
    "this, closures are rebound": ("class C { function m() {} function go() { $f = function () { $this->m(); }; "
                                   "Closure::bind($f, new D); } }", "$this->m()", "unresolved"),
    "this in a static method": ("class C { function m() {} static function go() { $this->m(); } }", "$this->m()",
                                "unresolved"),

    # types of parameters and properties
    "typed parameter": (A + "function g(A $a) { $a->m(); }", "$a->m()", "project A::m"),
    "nullable parameter": (A + "function g(?A $a) { $a?->m(); }", "$a?->m()", "project A::m"),
    "union parameter": (A + "function g(A|B $a) { $a->m(); }", "$a->m()", "unresolved"),
    "typed parameter, overridden": (A + "class B extends A { function m() {} } function g(A $a) { $a->m(); }",
                                    "$a->m()", "unresolved"),
    "typed parameter reassigned": (A + "function g(A $a) { $a = get(); $a->m(); }", "$a->m()", "unresolved"),
    "parameter by reference": (A + "function g(A &$a) { $a->m(); }", "$a->m()", "unresolved"),
    "typed property": (A + "class C { private A $a; function go() { $this->a->m(); } }", "$this->a->m()",
                       "project A::m"),
    "promoted property": (A + "class C { function __construct(private A $a) {} function go() { $this->a->m(); } }",
                          "$this->a->m()", "project A::m"),
    "untyped property": (A + "class C { private $a; function go() { $this->a->m(); } }", "$this->a->m()",
                         "unresolved"),
    "property names keep case": (A + "class C { private A $a; function go() { $this->A->m(); } }", "$this->A->m()",
                                 "unresolved"),
    "private property of the parent": (A + "class C { private A $a; } class D extends C { function go() "
                                       "{ $this->a->m(); } }", "$this->a->m()", "unresolved"),
    "app()": (A + "app(A::class)->m();", "app(A::class)->m()", "project A::m"),
    "app() into a variable": (A + "$a = app(A::class); $a->m();", "$a->m()", "project A::m"),
    "app() of a bound class": (A + "$this->app->bind(A::class, B::class); app(A::class)->m();",
                               "app(A::class)->m()", "unresolved"),

    # interfaces and abstract classes
    "one implementation": ("interface I { function m(); } class C implements I { function m() {} }"
                           " function g(I $i) { $i->m(); }", "$i->m()", "project C::m"),
    "two implementations": ("interface I { function m(); } class C implements I { function m() {} }"
                            " class D implements I { function m() {} } function g(I $i) { $i->m(); }", "$i->m()",
                            "unresolved"),
    "anonymous implementation": ("interface I { function m(); } class C implements I { function m() {} }"
                                 " $x = new class implements I { function m() {} }; function g(I $i) { $i->m(); }",
                                 "$i->m()", "unresolved"),
    "no implementation": ("interface I { function m(); } function g(I $i) { $i->m(); }", "$i->m()", "unresolved"),
    "bound elsewhere": ("interface I { function m(); } class C implements I { function m() {} }"
                        " app()->singleton(I::class, fn() => make()); function g(I $i) { $i->m(); }", "$i->m()",
                        "unresolved"),
    "bound to it": ("interface I { function m(); } class C implements I { function m() {} }"
                    " $this->app->bind(I::class, C::class); function g(I $i) { $i->m(); }", "$i->m()",
                    "project C::m"),
    "bindings property": ("interface I { function m(); } class C implements I { function m() {} }"
                          " class P { public $bindings = [I::class => Other::class]; }"
                          " function g(I $i) { $i->m(); }", "$i->m()", "unresolved"),
    "binding with a computed name": ("interface I { function m(); } class C implements I { function m() {} }"
                                     " foreach ($l as $k => $v) { $this->app->bind($k, $v); }"
                                     " function g(I $i) { $i->m(); }", "$i->m()", "unresolved"),
    "abstract with one": ("abstract class B { abstract function m(); function go() { $this->m(); } }"
                          " class C extends B { function m() {} }", "$this->m()", "project C::m"),
    "abstract with two": ("abstract class B { abstract function m(); function go() { $this->m(); } }"
                          " class C extends B { function m() {} } class D extends B { function m() {} }",
                          "$this->m()", "unresolved"),

    # traits
    "trait method": ("trait T { function m() {} } class C { use T; } $c = new C; $c->m();", "$c->m()", "project T::m"),
    "own over trait": ("trait T { function m() {} } class C { use T; function m() {} } $c = new C; $c->m();",
                       "$c->m()", "project C::m"),
    "trait over parent": ("trait T { function m() {} } " + A + "class C extends A { use T; } $c = new C; $c->m();",
                          "$c->m()", "project T::m"),
    "insteadof": ("trait T { function m() {} } trait U { function m() {} } class C { use T, U "
                  "{ U::m insteadof T; } } $c = new C; $c->m();", "$c->m()", "project U::m"),
    "as": ("trait T { function m() {} } trait U { function m() {} } class C { use T, U "
           "{ U::m insteadof T; T::m as n; } } $c = new C; $c->n();", "$c->n()", "project T::m"),
    "as private": ("trait T { function m() {} } class C { use T { m as private; } } $c = new C; $c->m();",
                   "$c->m()", "unresolved"),
    "trait collision": ("trait T { function m() {} } trait U { function m() {} } class C { use T, U; }"
                        " $c = new C; $c->m();", "$c->m()", "unresolved"),
    "unknown trait": ("class C extends D { use Vendor; } class D { function m() {} } $c = new C; $c->m();", "$c->m()",
                      "unresolved"),
    "this in a trait": ("trait T { function m() {} function go() { $this->m(); } }", "$this->m()", "unresolved"),
    "self in a trait": ("trait T { static function m() {} static function go() { self::m(); } }", "self::m()",
                        "unresolved"),

    # aliases made at run time
    "class_alias": (A + "class_alias('Other', 'A'); $a = new A; $a->m();", "$a->m()", "unresolved"),
}


@pytest.mark.parametrize("source, call, expected", ONE_FILE.values(), ids=ONE_FILE.keys())
def test_call(tmp_path, source, call, expected):
    project = make(tmp_path, {"a.php": "<?php " + source})
    assert say(resolve(project, "a.php", call)) == expected


def test_unresolved_keeps_the_candidates(tmp_path):
    project = make(tmp_path, {"a.php": "<?php function f() {} f();", "b.php": "<?php function f() {}",
                              "c.php": "<?php interface I { function m(); } class C implements I { function m() {} }"
                                       " class D implements I { function m() {} } function g(I $i) { $i->m(); }"})
    assert sorted(f.file for f in resolve(project, "a.php", "f()").candidates) == ["a.php", "b.php"]
    assert sorted(f.qualname for f in resolve(project, "c.php", "$i->m()").candidates) == ["C::m", "D::m"]


def test_an_unresolved_method_names_the_class_it_left_the_project_at(tmp_path):
    project = make(tmp_path, {"a.php": "<?php class C extends PDO { function go() { $this->query('q'); } }"})
    target = resolve(project, "a.php", "$this->query('q')")
    assert (target.kind, target.cls, target.name) == ("unresolved", "PDO", "query")


def test_an_unread_function_is_never_certain(tmp_path):
    broken = "<?php function f() { $a = ; } function ok() {} class C { function m() { $b = ; } function n() {} }"
    project = make(tmp_path, {"a.php": broken,
                              "b.php": "<?php f(); ok(); $c = new C; $c->m(); $c->n();"})
    assert say(resolve(project, "b.php", "f()")) == "unresolved"
    assert say(resolve(project, "b.php", "ok()")) == "project ok"
    assert say(resolve(project, "b.php", "$c->m()")) == "unresolved"
    assert project.unread and project.function("f").unread


def test_a_call_inside_unread_code_is_not_resolved(tmp_path):
    project = make(tmp_path, {"a.php": "<?php function g() {} function f() { g(); $a = ; }"})
    assert say(resolve(project, "a.php", "g()")) == "unresolved"


def test_an_unread_file_never_makes_another_certain(tmp_path):
    # a syntax error at the top level: the class in that file may not be what it seems
    project = make(tmp_path, {"a.php": "<?php class A { function m() {} } $x = ;",
                              "b.php": "<?php $a = new A; $a->m();"})
    assert say(resolve(project, "b.php", "$a->m()")) == "unresolved"


def test_a_name_the_parser_lost_is_still_a_definition(tmp_path, monkeypatch):
    monkeypatch.setattr(php, "parse", _lose("lost.php"))
    project = make(tmp_path, {"lost.php": "<?php namespace N; function strlen($a) {} class K extends B {}",
                              "a.php": "<?php namespace N; strlen('a'); count([]); "
                                       "class B { function m() {} function go() { $this->m(); } }"})
    assert say(resolve(project, "a.php", "strlen('a')")) == "unresolved"
    assert say(resolve(project, "a.php", "count([])")) == "builtin count"
    assert say(resolve(project, "a.php", "$this->m()")) == "unresolved"


def _lose(name):
    from checks.php import parse as parser

    def lossy(text):
        return parser._not_parsed(text.encode(), "parsing took too long") if "lost" in text or "K extends" in text \
            else parser.parse(text)
    return lossy


def test_a_file_cut_short_hides_definitions_of_its_namespace(tmp_path, monkeypatch):
    monkeypatch.setattr(php.files, "MAX_BYTES", 200)
    project = make(tmp_path, {"big.php": "<?php namespace N;\n" + "// x\n" * 100 + "function strlen() {}\n",
                              "a.php": "<?php namespace N; strlen('a');",
                              "b.php": "<?php namespace M; strlen('b');"})
    assert say(resolve(project, "a.php", "strlen('a')")) == "unresolved"
    assert say(resolve(project, "b.php", "strlen('b')")) == "builtin strlen"
    assert [(p.name, why) for p, why in project.not_read] == [("big.php", "larger than 2 MB, the rest was not read")]


def test_a_spent_budget_leaves_the_rest_unread(tmp_path, monkeypatch):
    monkeypatch.setattr(php, "SCAN_SECONDS", 0.0)
    project = make(tmp_path, {"a.php": "<?php function f() {}", "b.php": "<?php f();"})
    assert not project.files and len(project.unread) == 2 and project.budget.spent()


def test_services_files_bind(tmp_path):
    code = ("<?php namespace App; interface I { function m(); } class C implements I { function m() {} }"
            " function g(I $i) { $i->m(); }")
    project = make(tmp_path, {"src/a.php": code, "config/services.yaml": "services:\n    App\\I: '@app.other'\n"})
    assert say(resolve(project, "src/a.php", "$i->m()")) == "unresolved"
    project = make(tmp_path / "two", {"src/a.php": code,
                                      "config/services.yaml": "services:\n    App\\:\n        resource: '../src/'\n"})
    assert say(resolve(project, "src/a.php", "$i->m()")) == "project App\\C::m"


def test_vendor_is_not_read(tmp_path):
    project = make(tmp_path, {"vendor/l/a.php": "<?php function helper() {}", "a.php": "<?php helper();"})
    assert list(project.files) == ["a.php"]


def test_built_once_for_a_root_object(tmp_path):
    (tmp_path / "a.php").write_text("<?php f();", encoding="utf-8")
    root = Path(tmp_path)
    assert php.build(root) is php.build(root)
    assert php.build(root) is not php.build(Path(str(tmp_path)))


def test_every_function_has_its_node(tmp_path):
    project = make(tmp_path, {"a.php": "<?php namespace N; $f = fn() => 1; function g(int &...$x) {}"
                                       " class C { public function m($a = 1) {} }"})
    names = sorted(f.qualname for f in project.funcs)
    assert names == ["N\\C::m", "N\\g", "{closure}", "{top}"]
    g = project.function("n\\G")
    assert (g.params[0].name, g.params[0].type, g.params[0].by_ref, g.params[0].variadic) == ("x", "int", True, True)
    assert project.files["a.php"].top.node.type == "program"


def test_resolve_name(tmp_path):
    project = make(tmp_path, {"a.php": "<?php namespace N; use L\\M as A; use const L\\K; function f() {}"})
    scope = project.function("N\\f")
    assert project.resolve_name("A\\B", scope, "class") == "L\\M\\B"
    assert project.resolve_name("a", scope, "class") == "L\\M"
    assert project.resolve_name("B", scope, "class") == "N\\B"
    assert project.resolve_name("\\B", scope, "class") == "B"
    assert project.resolve_name("K", scope, "const") == "L\\K"
    assert project.resolve_name("strlen", scope, "function") == "strlen"
    assert project.resolve_name("F", scope, "function") == "N\\F"


# ------------------------------------------------------------------ include paths

FILES = ["a.php", "inc/b.php", "inc/deep/c.php", "lib/only.php", "two.php", "inc/two.php", "lib/elsewhere.php"]

# (the file that includes, the expression, the target)
INCLUDES = {
    "__DIR__": ("inc/b.php", "__DIR__ . '/deep/c.php'", "inc/deep/c.php"),
    "__DIR__ up": ("inc/deep/c.php", "__DIR__ . '/../b.php'", "inc/b.php"),
    "__DIR__ without a slash": ("inc/b.php", "__DIR__ . 'b.php'", None),
    "dirname(__FILE__)": ("inc/b.php", "dirname(__FILE__) . '/two.php'", "inc/two.php"),
    "dirname(__DIR__, 2)": ("inc/deep/c.php", "dirname(__DIR__, 2) . '/a.php'", "a.php"),
    "dirname twice": ("inc/deep/c.php", "dirname(dirname(__DIR__)) . '/a.php'", "a.php"),
    "above the root": ("a.php", "dirname(__DIR__) . '/a.php'", None),
    "out and back": ("a.php", "__DIR__ . '/../x/a.php'", None),
    "literal join": ("a.php", "__DIR__ . '/inc' . '/' . 'b.php'", "inc/b.php"),
    "parentheses": ("a.php", "(__DIR__ . \"/inc/b.php\")", "inc/b.php"),
    "interpolated": ("a.php", "__DIR__ . \"/inc/$n.php\"", None),
    "variable": ("a.php", "$path . '/b.php'", None),
    "absolute": ("a.php", "'/var/www/a.php'", None),
    "wrong case": ("a.php", "__DIR__ . '/Inc/b.php'", None),
    "missing": ("a.php", "__DIR__ . '/nothing.php'", None),
    "through a missing folder": ("a.php", "__DIR__ . '/nothing/../a.php'", None),
    "relative": ("a.php", "'inc/b.php'", "inc/b.php"),
    "relative with a dot": ("inc/b.php", "'./deep/c.php'", "inc/deep/c.php"),
    "relative up": ("inc/deep/c.php", "'../b.php'", "inc/b.php"),
    "relative from the top": ("inc/deep/c.php", "'a.php'", "a.php"),
    "two candidates": ("inc/b.php", "'two.php'", None),
    "one candidate, but not where PHP looks": ("inc/b.php", "'only.php'", None),
    "constant": ("a.php", "APP . '/inc/b.php'", "inc/b.php"),
    "constant, two definitions": ("a.php", "TWICE . '/inc/b.php'", None),
    "constant not defined": ("a.php", "NOPE . '/inc/b.php'", None),
    "constants keep case": ("a.php", "app . '/inc/b.php'", None),
    "DIRECTORY_SEPARATOR": ("a.php", "__DIR__ . DIRECTORY_SEPARATOR . 'a.php'", "a.php"),
}


@pytest.mark.parametrize("rel, expression, expected", INCLUDES.values(), ids=INCLUDES.keys())
def test_include_target(tmp_path, rel, expression, expected):
    files = {name: "<?php\n" for name in FILES}
    files["config.php"] = ("<?php if (!defined('APP')) define('APP', __DIR__);\n"
                           "define('TWICE', __DIR__); define('TWICE', '/x');\n")
    files[rel] = f"<?php require_once {expression};\n"
    project = make(tmp_path, files)
    tree = project.files[rel].tree
    node = next(n for n in walk(tree.root) if n.type in _INCLUDES)
    assert project.include_target(node, project.files[rel]) == expected
    assert project.include_target(node, rel) == expected


def test_a_define_with_a_computed_name_leaves_constants_unknown(tmp_path):
    project = make(tmp_path, {"a.php": "<?php define($k, $v); define('APP', __DIR__); require APP . '/a.php';"})
    tree = project.files["a.php"].tree
    node = next(n for n in walk(tree.root) if n.type in _INCLUDES)
    assert project.include_target(node, "a.php") is None


def test_nothing_through_a_link(tmp_path):
    outside, root = tmp_path / "outside", tmp_path / "root"
    outside.mkdir()
    (outside / "x.php").write_text("<?php\n", encoding="utf-8")
    root.mkdir()
    if os.name == "nt":
        done = subprocess.run(["cmd", "/c", "mklink", "/J", str(root / "l"), str(outside)], capture_output=True)
        if done.returncode:
            pytest.skip("no junctions here")
    else:
        os.symlink(outside, root / "l")
    project = make(root, {"a.php": "<?php require __DIR__ . '/l/x.php';"})
    tree = project.files["a.php"].tree
    node = next(n for n in walk(tree.root) if n.type in _INCLUDES)
    assert project.include_target(node, "a.php") is None


@pytest.mark.parametrize("source", [
    "<?php $a = " + "(" * 3000 + "1" + ")" * 3000 + "; f($a);",
    "<?php require " + "__DIR__ . " * 3000 + "'x';",
    "<?php " + "if ($a) { " * 2000 + "function f() {} " + "}" * 2000 + " f();",
    "<?php class A extends B {} class B extends A {} $a = new A; $a->m(); trait T { use T; } class C { use T; } "
    "$c = new C; $c->m();",
], ids=["parentheses", "joins", "nesting", "cycles"])
def test_hostile_input_ends(tmp_path, source):
    project = make(tmp_path, {"a.php": source})
    tree = project.files["a.php"].tree
    for node in walk(tree.root):
        if node.type in _CALLS:
            project.resolve_call(node, project.scope_at("a.php", node))
        elif node.type == "require_expression":
            assert project.include_target(node, "a.php") is None
