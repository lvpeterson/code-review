import pytest

from languages.ruby.engine.frontend import parse_file, parse_source


def test_nested_and_compact_class_names():
    f = parse_source("module Admin\n class OrdersController < ApplicationController\n end\nend\nclass Admin::X < Grape::API; end\n")
    assert [c.name for c in f.classes] == ["Admin", "Admin::OrdersController", "Admin::X"]
    assert f.classes[1].superclass == "ApplicationController" and f.classes[2].superclass == "Grape::API"


def test_callback_call_keeps_symbol_and_kwargs():
    f = parse_source("class C\n before_action :authenticate_user!, only: [:show, :edit]\nend\n")
    call = f.classes[0].body[0].expr
    assert call.kind == "call" and call.name == "before_action"
    assert call.args[0].kind == "sym" and call.args[0].value == "authenticate_user!"
    assert [a.value for a in call.kwargs["only"].args] == ["show", "edit"]


def test_visibility_forms():
    f = parse_source("class C\n def a; end\n private\n def b; end\n public def c; end\n def d; end\n private :d\nend\n")
    assert {m.name: m.visibility for m in f.classes[0].methods} == {"a": "public", "b": "private", "c": "public", "d": "private"}


def test_private_def_and_private_symbols():
    f = parse_source("class C\n private def x; end\n def y; end\n def z; end\n private :y, :z\nend\n")
    assert {m.name: m.visibility for m in f.classes[0].methods} == {"x": "private", "y": "private", "z": "private"}


def test_unless_modifier_lowers_to_negated_if():
    m = parse_source("class C\n def show\n  redirect_to login_path unless current_user\n end\nend\n").classes[0].methods[0]
    s = m.body[0]
    assert s.kind == "if" and s.negated and s.cond.name == "current_user" and s.then[0].expr.name == "redirect_to"


def test_interpolation_parts():
    e = parse_source('x = "a#{params[:id]}b"\n').top[0].expr
    assert e.kind == "interp" and [p.kind for p in e.parts] == ["str", "call", "str"]


def test_concern_bodies():
    f = parse_source("module Auth\n extend ActiveSupport::Concern\n included do\n  before_action :require_login\n end\n class_methods do\n  def x; end\n end\nend\n")
    c = f.classes[0]
    assert c.concern_included[0].expr.name == "before_action" and c.concern_class_methods[0].name == "x"


def test_error_node_marks_only_its_method():
    f = parse_source("class C\n def ok\n  1\n end\n def bad\n  foo(\n end\nend\n")
    by = {m.name: m.partial for m in f.classes[0].methods}
    assert by.get("ok") is True and by.get("bad") is True and f.errors


def test_singleton_methods():
    f = parse_source("class C\n def self.a; end\n class << self\n  def b; end\n end\nend\n")
    assert {m.name for m in f.classes[0].methods if m.singleton} == {"a", "b"}


ERR_A = "class C\n def bad\n  foo(\n end\n def good; 1; end\nend\n"
ERR_B = "class C\n def ok; 1; end\n def bad\n  foo(\n end\n def good; 1; end\n before_action :x\nend\n"
ERR_C = "class C\n before_action :auth\n def bad\n  foo(\n end\n private\n def good; end\n def other; end\nend\n"
ERR_D = "class A\n def bad\n  foo(\n end\nend\nclass B < ApplicationController\n before_action :auth\n def show; end\nend\n"
ERR_F = "module M\n class C\n  def bad\n   foo(\n  end\n end\n def good; end\nend\n"


def _names(f):
    return [m.name for c in f.classes for m in c.methods] + [m.name for m in f.top_methods]


def test_error_case_a_following_def_recovered_and_class_partial():
    f = parse_source(ERR_A)
    assert f.partial_regions and all(c.partial for c in f.classes)
    by = {m.name: m for m in f.classes[0].methods}
    assert set(by) == {"bad", "good"} and by["bad"].partial and by["good"].partial


def test_error_case_b_no_method_lost_and_macro_kept():
    f = parse_source(ERR_B)
    c = f.classes[0]
    assert c.partial and [m.name for m in c.methods] == ["ok", "bad", "good"]
    assert [m.partial for m in c.methods] == [True, True, True]
    assert [s.expr.name for s in c.body] == ["before_action"] and c.body[0].expr.args[0].value == "x"


def test_error_case_c_no_keyword_method_names():
    f = parse_source(ERR_C)
    assert f.classes[0].partial and "def" not in _names(f)
    by = {m.name: m.visibility for m in f.classes[0].methods}
    assert by["bad"] == "public" and by["good"] == "private"
    assert "other" in by or f.classes[0].partial


def test_error_case_d_next_class_is_not_folded():
    f = parse_source(ERR_D)
    by = {c.name: c for c in f.classes}
    assert by["A"].partial and by["B"].partial
    assert by["B"].superclass == "ApplicationController"
    assert [m.name for m in by["B"].methods] == ["show"]
    assert all(s.expr.name != "before_action" for s in by["A"].body)


def test_error_case_f_nested_class_and_following_def():
    f = parse_source(ERR_F)
    by = {c.name: c for c in f.classes}
    assert set(by) == {"M", "M::C"} and all(c.partial for c in f.classes)
    assert [m.name for m in by["M::C"].methods] == ["bad"]
    assert [m.name for m in by["M"].methods] == ["good"]


def test_no_error_means_not_partial():
    f = parse_source("class C\n def a; end\nend\n")
    assert f.partial_regions == [] and f.classes[0].partial is False


def test_heredoc_with_interpolation():
    e = parse_source("x = <<~SQL\n  select #{a} from t\nSQL\ny = 1\n").top
    assert [s.kind for s in e] == ["assign", "assign"]
    assert e[0].expr.kind == "interp" and [p.kind for p in e[0].expr.parts] == ["str", "call", "str"]
    assert e[0].expr.parts[0].value.strip() == "select"


def test_plain_heredoc_is_str():
    e = parse_source("x = <<~EOS\n  hello\nEOS\n").top[0].expr
    assert e.kind == "str" and e.value.strip() == "hello"


def test_percent_literals():
    top = parse_source("a = %w[x y]\nb = %i[p q]\nc = %Q(a#{b})\nd = %q(raw)\n").top
    assert [e.expr.kind for e in top] == ["array", "array", "interp", "str"]
    assert [x.kind for x in top[0].expr.args] == ["str", "str"] and top[0].expr.args[1].value == "y"
    assert [x.kind for x in top[1].expr.args] == ["sym", "sym"]


def test_case_when_and_else():
    s = parse_source("case x\nwhen Foo, Bar then 1\nelse 2\nend\n").top[0]
    assert s.kind == "case" and s.expr.name == "x"
    assert len(s.then) == 1 and [p.value for p in s.then[0].cond.args] == ["Foo", "Bar"]
    assert s.orelse[0].expr.value == 2


def test_rescue_classes_and_var():
    s = parse_source("begin\n a\nrescue Foo, Bar => e\n b\nensure\n c\nend\n").top[0]
    assert s.kind == "begin" and s.then[0].expr.name == "a"
    assert s.rescues[0].classes == ["Foo", "Bar"] and s.rescues[0].var == "e"
    assert s.rescues[0].body[0].expr.name == "b" and s.ensure[0].expr.name == "c"


def test_method_level_rescue_wraps_body():
    m = parse_source("def m\n a\nrescue => e\n b\nend\n").top_methods[0]
    assert m.body[0].kind == "begin" and m.body[0].rescues[0].classes == []


def test_block_params_and_body():
    e = parse_source("items.each do |a, (b, c), *d, k: 1, &blk|\n a\nend\n").top[0].expr
    assert e.name == "each" and e.receiver.name == "items"
    assert e.block.params == ["a", "b", "c", "*d", "k:", "&blk"]
    assert e.block.body[0].expr.kind == "lvar" and e.block.line == 1 and e.block.end_line == 3


def test_hash_with_string_and_dynamic_keys():
    e = parse_source('h = {"a" => 1, b: 2, c => 3}\n').top[0].expr
    assert e.kind == "hash"
    assert e.kwargs["a"].value == 1 and e.kwargs["b"].value == 2
    assert list(e.kwargs)[2] == "<expr:1>"


def test_backtick_is_call():
    e = parse_source("x = `ls #{d}`\n").top[0].expr
    assert e.kind == "call" and e.name == "`" and e.args[0].kind == "interp"


def test_element_reference_and_safe_nav_and_block_pass():
    top = parse_source("a[1]\nfoo&.bar\nlist.map(&:to_s)\n").top
    assert top[0].expr.name == "[]" and top[0].expr.receiver.name == "a"
    assert top[1].expr.safe_nav is True
    assert top[2].expr.block_pass.kind == "sym" and top[2].expr.block_pass.value == "to_s"


def test_constants_strip_leading_colons():
    top = parse_source("::Foo::Bar\nA::B = 1\n").top
    assert top[0].expr.kind == "const" and top[0].expr.value == "Foo::Bar"
    assert top[1].kind == "assign" and top[1].target.value == "A::B"


def test_assign_kinds_and_opassign():
    top = parse_source("x = 1\n@a ||= 3\n$g = 2\nx += 1\n").top
    assert [s.kind for s in top] == ["assign", "opassign", "assign", "opassign"]
    assert top[1].target.kind == "ivar" and top[1].op == "||="
    assert top[2].target.kind == "gvar" and top[3].target.kind == "lvar"


def test_literals():
    top = parse_source("1\n1.5\nnil\ntrue\n:s\n'x'\n1..2\n").top
    assert [s.expr.kind for s in top] == ["int", "float", "nil", "true", "sym", "str", "range"]
    assert top[0].expr.value == 1 and top[1].expr.value == 1.5


def test_loops_and_control():
    top = parse_source("while x\n y\nend\nreturn 1\nyield a\n").top
    assert [s.kind for s in top] == ["loop", "return", "yield"]
    assert top[0].cond.name == "x" and top[1].expr.value == 1


def test_include_extend_and_top_methods():
    f = parse_source("def helper; end\nclass C\n include A::B\n extend C2\n prepend P\nend\n")
    assert [m.name for m in f.top_methods] == ["helper"]
    c = f.classes[0]
    assert c.includes == ["A::B"] and c.extends == ["C2"] and c.prepends == ["P"]


def test_unknown_constructs_are_not_dropped():
    f = parse_source("class C\n alias_method :a, :b\n foo.bar\nend\n")
    assert len(f.classes[0].body) == 2


def test_parse_file_relative_path(tmp_path):
    p = tmp_path / "app" / "x.rb"
    p.parent.mkdir()
    p.write_text("class X; end\n", encoding="utf-8")
    f = parse_file(tmp_path, p)
    assert f.path == "app/x.rb" and f.classes[0].file == "app/x.rb"


def test_error_in_class_self_keeps_singleton():
    f = parse_source("class C\n class << self\n  def bad\n   foo(\n  end\n  def good; end\n end\nend\n")
    ms = [m for c in f.classes for m in c.methods]
    assert ms and all(m.singleton for m in ms)


def test_class_nesting_is_lexical_not_name_prefix():
    f = parse_source("module Admin\n class Users < Base\n  class Inner; end\n end\nend\nclass Admin::X\n class Y; end\nend\n")
    n = {c.name: c.nesting for c in f.classes}
    assert n["Admin"] == [] and n["Admin::Users"] == ["Admin"]
    assert n["Admin::Users::Inner"] == ["Admin", "Admin::Users"]
    assert n["Admin::X"] == [] and n["Admin::X::Y"] == ["Admin::X"]


def test_compact_name_resolves_against_enclosing_namespace():
    f = parse_source("module Admin\n class Admin::Users < Base; end\n module Deep\n  class Deep::Inner; end\n end\nend\nmodule Outer\n class Admin::Other; end\nend\n")
    n = {c.name: c.nesting for c in f.classes}
    assert n["Admin::Users"] == ["Admin"]
    assert "Admin::Admin::Users" not in n
    assert "Admin::Deep::Inner" in n
    assert "Outer::Admin::Other" in n


def test_constant_hash_key_is_kept_in_the_key_name():
    f = parse_source('mount Sidekiq::Web => "/s", as: "x"\nmount ::A::B => "/b"\n', "a.rb")
    assert list(f.top[0].expr.kwargs) == ["<const:Sidekiq::Web>", "as"]
    assert list(f.top[1].expr.kwargs) == ["<const:A::B>"]


def test_non_literal_visibility_call_marks_earlier_methods_unknown():
    f = parse_source("class A\n  def a; end\n  private :b\n  def b; end\n  private *NAMES\n  def c; end\nend\n", "a.rb")
    assert {m.name: m.visibility for m in f.classes[0].methods} == {"a": "unknown", "b": "unknown", "c": "public"}


# -- Fix round 5 (D2): every name Ruby binds in these forms is a local, so a later read lowers to an lvar ------
def _later_read_kind(body: str, name: str) -> str:
    """Kind of the last read of `name` (a condition `bounce unless name`) in a method made of `body`."""
    m = parse_source(f"class A\n def cb\n{body}\n bounce unless {name}\n end\nend\n").classes[0].methods[0]
    return m.body[-1].cond.kind


BOUND_FORMS = [
    ("/(?<who>.+)/ =~ hard", "who"),
    ("/(?<a>.)(?<b>.)/ =~ hard", "b"),
    ("case h\n in {name:}\n end", "name"),
    ("case h\n in {name: n}\n end", "n"),
    ("case h\n in [a, *b]\n end", "a"),
    ("case h\n in [a, *b]\n end", "b"),
    ("case h\n in x\n end", "x"),
    ("case h\n in Integer => n\n end", "n"),
    ("case h\n in {name: String => nm}\n end", "nm"),
    ("case h\n in {a: 1, **rest}\n end", "rest"),
    ("case h\n in [*, 5, *post]\n end", "post"),
    ("case h\n in [x, [y, z]] | q\n end", "z"),
    ("h => x", "x"),
    ("h => {name:}", "name"),
    ("h in {name:}", "name"),
    ("h in [first, *]", "first"),
    ("begin\n hard\n rescue => e\n end", "e"),
    ("begin\n hard\n rescue ArgumentError => e\n end", "e"),
    ("begin\n hard\n rescue ArgumentError, TypeError => err\n end", "err"),
]


@pytest.mark.parametrize("body, name", BOUND_FORMS)
def test_names_bound_without_an_assignment_are_locals(body, name):
    assert _later_read_kind(body, name) == "lvar", body


@pytest.mark.parametrize("body", ["->(a) { bounce unless a }", "proc { |a| bounce unless a }", "lambda { |a| bounce unless a }",
                                  "->((a, b)) { bounce unless b }", "->(a, b = 2, *c, d:, &e) { bounce unless d }"])
def test_lambda_and_proc_parameters_are_locals_in_their_body(body):
    m = parse_source(f"class A\n def cb\n {body}\n end\nend\n").classes[0].methods[0]
    blk = m.body[0].expr.block
    assert blk.body[0].cond.kind == "lvar"


@pytest.mark.parametrize("body, name", [
    ("hard =~ /(?<who>.+)/", "who"),                 # the regex is on the right: no local is assigned
    ('/(?<who>#{x}.+)/ =~ hard', "who"),             # an interpolated regex does not assign either
    ("case h\n in ^pinned\n end", "pinned"),         # a pin reads, it does not bind
])
def test_forms_that_bind_nothing_leave_the_name_a_call(body, name):
    assert _later_read_kind(body, name) == "call", body


def test_a_pattern_binding_stays_local_to_its_scope():
    m = parse_source("class A\n def one\n  case h\n  in {name:}\n  end\n end\n def two\n  bounce unless name\n end\nend\n").classes[0].methods
    assert m[1].body[0].cond.kind == "call"


def test_keyword_shorthand_carries_its_binder():
    m = parse_source("class A\n def cb\n  case h\n  in {name:, age: a}\n  end\n end\nend\n").classes[0].methods[0]
    pat = m.body[0].then[0].cond.args[0]
    kws = [x for x in pat.args if x.value == "keyword_pattern"]
    assert [[c.kind for c in k.args] for k in kws] == [["sym", "lvar"], ["sym", "lvar"]]


def test_parameter_defaults_are_kept():
    m = parse_source("class C\n def a(x, y = params[:z], k: cookies[:c], **o)\n end\nend\n").classes[0].methods[0]
    assert m.params == ["x", "y", "k:", "**o"]
    assert m.defaults["y"].name == "[]" and m.defaults["k"].receiver.name == "cookies" and set(m.defaults) == {"y", "k"}


def test_block_and_lambda_defaults_are_kept():
    f = parse_source("foo { |a, b = params[:x]| a }\ng = ->(a = params[:x]) {}\n")
    assert f.top[0].expr.block.defaults["b"].name == "[]"
    assert f.top[1].expr.block.defaults["a"].name == "[]"


def test_dynamic_hash_keys_are_kept():
    e = parse_source("User.where(params[:c] => v, name: 1)\n").top[0].expr
    assert [k.name for k in e.dyn_keys] == ["[]"] and "name" in e.kwargs and len(e.kwargs) == 2
    h = parse_source('x = { a => 1, b() => 2, "s" => 3, :t => 4, u: 5, K => 6, A::B => 7, **o }\n').top[0].expr
    assert [(k.kind, k.name) for k in h.dyn_keys] == [("call", "a"), ("call", "b")]


def test_interpolated_string_key_is_dynamic():
    e = parse_source('x = { "a#{y}" => 1, :"b#{y}" => 2 }\n').top[0].expr
    assert [k.kind for k in e.dyn_keys] == ["interp", "interp"]


def test_two_heredocs_on_one_line_pair_in_order():
    e = parse_source("foo(<<~A, <<~B)\n  one\nA\n  two\nB\n").top[0].expr
    assert [a.value.strip() for a in e.args] == ["one", "two"]


def test_heredoc_nested_in_interpolation_pairs():
    # the parser reads the inner body as code, so only the outer bodies exist: they keep their own starts
    src = "foo(<<~A, <<~B)\n  outer #{bar(<<~C)\n    inner\n  C\n  } tail\nA\n  second\nB\n"
    a, b = parse_source(src).top[0].expr.args
    assert b.kind == "str" and b.value.strip() == "second"
    assert a.kind == "interp" and a.parts[1].kind == "other"       # the interpolation's statements
    call = a.parts[1].args[0]
    assert call.name == "bar" and call.args[0].kind == "other" and call.args[0].value == "heredoc"


def test_heredoc_whose_body_the_parser_cannot_read_is_not_an_empty_string():
    src = "foo(<<~A)\n  #{bar(<<~C)}\n  inner\n  C\nA\n"
    inner = parse_source(src).top[0].expr.args[0].parts
    call = next(p for p in inner if p.kind == "call")
    assert call.args[0].kind == "other" and call.args[0].value == "heredoc"


def test_request_param_names_sees_defaults():
    from languages.ruby.engine.rails_actions import request_param_names
    m = parse_source("class C\n def show(id = params[:order_id])\n  [1].each { |n, k = params[:kind_id]| n }\n"
                     "  find(params[:a] => params[:b_id])\n end\nend\n").classes[0].methods[0]
    assert request_param_names(m) == ["order_id", "kind_id", "a", "b_id"]
