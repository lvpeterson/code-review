"""`guards.py`: the checks that make a value safe for a sink. Every form is paired with the broken look-alikes that must
stay reported."""
import pytest

from languages.ruby.engine.project import get_project, reset_cache
from languages.ruby.engine.solver import get_solver
from languages.ruby.engine.taint import Env, Frame, evaluate

BASE = {"Gemfile.lock": "GEM\n  specs:\n    rails (7.1.0)\n",
        "app/models/post.rb": "class Post < ApplicationRecord\nend\n",
        "app/controllers/application_controller.rb":
            "class ApplicationController < ActionController::Base\nend\n"}
LISTS = ("  ALLOWED = %w[a b].freeze\n  HOSTS = [\"example.com\", \"example.org\"].freeze\n"
         "  MAP = { \"a\" => 1, \"b\" => 2 }.freeze\n  SET = Set.new(%w[a b])\n  SLUG = /\\A[a-z_]+\\z/\n"
         "  TWICE = %w[a]\n  GROWN = %w[a]\n  OPEN = [\"a\", ENV[\"X\"]]\n")
OTHER = "  TWICE = %w[a b]\n  def add\n    GROWN << params[:n]\n  end\n"

SQL = 'Post.where("a = #{x}")'
CMD = "system(x)"
EVAL = "eval(x)"
READ = "File.read(x)"
AWAY = "redirect_to x"


def run(tmp_path, body, extra="", head="", files=None):
    source = (f"class PostsController < ApplicationController\n{LISTS}{OTHER}{head}\n  def show\n"
              f"    x = params[:q]\n    y = params[:r]\n{body}\n  end\n{extra}\nend\n")
    for rel, text in {**BASE, "app/controllers/posts_controller.rb": source, **(files or {})}.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    reset_cache()
    project = get_project(tmp_path)
    solver = get_solver(project)
    m = project.find_method("PostsController", "show")
    frame = Frame(project, "PostsController", False, m.file, "rails", call=solver.hook, guard=solver.guard)
    return evaluate(m.body, frame, Env())


def verdict(out):
    if not out.hits:
        return "silent"
    return "review" if all(h.review for h in out.hits) else "firm"


def lines(*parts):
    return "\n".join("    " + p for p in parts)


# -- membership in a fixed list -------------------------------------------------------------------------------------

@pytest.mark.parametrize("test", [
    "ALLOWED.include?(x)", "%w[a b].include?(x)", "[\"a\", :b, 1].include?(x)", "x.in?(ALLOWED)", "MAP.key?(x)",
    "MAP.has_key?(x)", "SET.include?(x)", "SET.member?(x)", "x == \"a\"", "\"a\" == x", "x == \"a\" || x == \"b\"",
    "ALLOWED.include?(x) && y", "ALLOWED.include?(x) && !y.nil?", "PostsController::ALLOWED.include?(x)"])
def test_a_fixed_list_cleans_under_if(tmp_path, test):
    assert verdict(run(tmp_path, lines(f"if {test}", "  " + SQL, "end"))) == "silent"


@pytest.mark.parametrize("test", [
    "TWICE.include?(x)", "GROWN.include?(x)", "OPEN.include?(x)", "[\"a\", y].include?(x)", "UNKNOWN.include?(x)",
    "Post.column_names.include?(x)", "ALLOWED.include?(x) || y", "y.include?(x)", "x.include?(\"a\")",
    "x == y", "ALLOWED.include?(x.to_s.downcase)", "!ALLOWED.include?(x)", "x != \"a\""])
def test_what_is_no_fixed_list_does_not(tmp_path, test):
    assert verdict(run(tmp_path, lines(f"if {test}", "  " + SQL, "end"))) != "silent"


def test_a_check_of_another_variable_or_key_does_not(tmp_path):
    assert verdict(run(tmp_path, lines("if ALLOWED.include?(y)", "  " + SQL, "end"))) == "firm"
    assert verdict(run(tmp_path, lines("if ALLOWED.include?(params[:other])", "  " + SQL, "end"))) == "firm"


def test_a_key_of_params_is_cleaned_until_params_change(tmp_path):
    sink = 'Post.where("a = #{params[:k]}")'
    check = "return unless ALLOWED.include?(params[:k])"
    assert verdict(run(tmp_path, lines(check, sink))) == "silent"
    assert verdict(run(tmp_path, lines(check, "params[:k] = y", sink))) == "review"   # asked about: not certain
    assert verdict(run(tmp_path, lines(check, "params.merge!(other: y)", sink))) != "silent"
    assert verdict(run(tmp_path, lines("if ALLOWED.include?(params[:k])", "  y = 1", "end", sink))) == "review"


SHAPES = {
    "if": ("if ALLOWED.include?(x)", "  " + SQL, "end"),
    "unless-exit": ("unless ALLOWED.include?(x)", "  return", "end", SQL),
    "modifier-return": ("return unless ALLOWED.include?(x)", SQL),
    "modifier-raise": ("raise ArgumentError unless ALLOWED.include?(x)", SQL),
    "fail": ("fail 'no' if !ALLOWED.include?(x)", SQL),
    "head-and-return": ("head :bad_request and return unless ALLOWED.include?(x)", SQL),
    "redirect-and-return": ("unless ALLOWED.include?(x)", "  redirect_to root_path and return", "end", SQL),
    "head-return": ("unless ALLOWED.include?(x)", "  head :bad_request", "  return", "end", SQL),
    "render-and-return": ("render plain: 'no' and return unless ALLOWED.include?(x)", SQL),
    "or-return": ("ALLOWED.include?(x) or return", SQL),
    "or-raise": ("ALLOWED.include?(x) || raise(ArgumentError)", SQL),
    "and": ("ALLOWED.include?(x) && " + SQL,),
    "ternary": ("ALLOWED.include?(x) ? " + SQL + " : nil",),
    "modifier-if": (SQL + " if ALLOWED.include?(x)",),
    "default": ("x = \"a\" unless ALLOWED.include?(x)", SQL),
    "else-raise": ("if ALLOWED.include?(x)", "  y = 1", "else", "  raise 'no'", "end", SQL),
    "next": ("[1].each do", "  next unless ALLOWED.include?(x)", "  " + SQL, "end"),
    "case": ("case x", "when \"a\", \"b\"", "  " + SQL, "end"),
    "case-splat": ("case x", "when *ALLOWED then " + SQL, "end"),
    "case-exit": ("case x", "when \"a\" then y = 1", "else", "  return", "end", SQL),
    "case-no-subject": ("case", "when ALLOWED.include?(x) then " + SQL, "end"),
}

BROKEN = {
    "after-if": ("if ALLOWED.include?(x)", "  y = 1", "end", SQL),
    "redirect-alone": ("unless ALLOWED.include?(x)", "  redirect_to root_path", "end", SQL),
    "head-alone": ("head :bad_request unless ALLOWED.include?(x)", SQL),
    "log-only": ("logger.warn('no') unless ALLOWED.include?(x)", SQL),
    "return-on-success": ("return if ALLOWED.include?(x)", SQL),
    "wrong-side-raise": ("raise 'no' if ALLOWED.include?(x)", SQL),
    "check-after": (SQL, "return unless ALLOWED.include?(x)"),
    "reassigned": ("return unless ALLOWED.include?(x)", "x = y", SQL),
    "appended": ("return unless ALLOWED.include?(x)", "x << y", SQL),
    "or-exit-both": ("return unless ALLOWED.include?(x) || y", SQL),
    "and-exit": ("return if !ALLOWED.include?(x) && y", SQL),
    "or-and-go-on": ("ALLOWED.include?(x) || y.size", SQL),
    "and-then-after": ("ALLOWED.include?(x) && y", SQL),
    "rescued": ("begin", "  raise 'no' unless ALLOWED.include?(x)", "rescue StandardError", "  y = 1", "end", SQL),
    "case-open": ("case x", "when \"a\" then y = 1", "end", SQL),
    "case-const": ("case x", "when String then " + SQL, "end"),
    "case-mixed": ("case x", "when \"a\", y then " + SQL, "end"),
    "case-else": ("case x", "when \"a\" then y = 1", "else", "  " + SQL, "end"),
    "block": ("[].each do", "  raise 'no' unless ALLOWED.include?(x)", "end", SQL),
}


@pytest.mark.parametrize("shape", SHAPES)
def test_every_shape_of_a_dominating_check(tmp_path, shape):
    assert verdict(run(tmp_path, lines(*SHAPES[shape]))) == "silent"


@pytest.mark.parametrize("shape", BROKEN)
def test_a_check_that_does_not_dominate_leaves_the_hit(tmp_path, shape):
    assert verdict(run(tmp_path, lines(*BROKEN[shape]))) != "silent"


# -- anchored patterns ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("test", [
    r"x.match?(/\A[a-z]+\z/)", r"x =~ /\A[a-zA-Z0-9_\-]+\z/", r"/\A\d{4}\z/.match?(x)", r"/\A\w+\z/ === x",
    r"x.match(/\A[\w-]{1,32}\z/)", r"x.match?(SLUG)", r"x.match?(/\A\d+\z/)"])
def test_an_anchored_pattern_cleans(tmp_path, test):
    assert verdict(run(tmp_path, lines(f"return unless {test}", SQL, CMD, READ, AWAY))) == "silent"


@pytest.mark.parametrize("test", [
    r"x =~ /^[a-z]+$/", r"x.match?(/\A[a-z]+$/)", r"x.match?(/^[a-z]+\z/)", r"x.match?(/\A[a-z]+\Z/)",
    r"x.match?(/\A[a-z.]+\z/)", r"x.match?(/\A[a-z\/]+\z/)", r"x.match?(/\A[^a]+\z/)", r"x.match?(/\A[a-z]+\z/i)",
    r"x.match?(/\A[a-z]+\z/m)", r"x.match?(/\A[a-z]*\z|./)", r"x.match?(/\A.+\z/)", r"x.match?(/[a-z]+/)",
    r"x.match?(/\A\S+\z/)", r"x.match?(/\A[a-z]+\z#{y}/)", r"x !~ /\A[a-z]+\z/", r"y.match?(/\A[a-z]+\z/)"])
def test_a_loose_pattern_does_not(tmp_path, test):
    assert verdict(run(tmp_path, lines(f"return unless {test}", SQL))) != "silent"


def test_a_negated_match_guards_the_other_side(tmp_path):
    assert verdict(run(tmp_path, lines(r"return if x !~ /\A\w+\z/", SQL))) == "silent"


def test_a_pattern_is_not_a_guard_for_code(tmp_path):
    out = run(tmp_path, lines(r"return unless x.match?(/\A\w+\z/)", EVAL))
    assert verdict(out) == "review"


def test_a_pattern_in_a_case_cleans(tmp_path):
    assert verdict(run(tmp_path, lines("case x", r"when /\A\d+\z/ then " + SQL, "end"))) == "silent"
    assert verdict(run(tmp_path, lines("case x", r"when /\d+/ then " + SQL, "end"))) != "silent"


# -- conversions ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("code", [
    ("Integer(x)", SQL), ("Float(x)", SQL), ("Integer(x, 10)", SQL), ("x = x.to_i", SQL), ("x = Integer(x)", SQL),
    ("return unless Integer(x, exception: false)", SQL)])
def test_a_conversion_that_must_pass_cleans(tmp_path, code):
    assert verdict(run(tmp_path, lines(*code))) == "silent"


@pytest.mark.parametrize("code", [
    ("Integer(x) rescue nil", SQL), ("Integer(x, exception: false)", SQL), ("Integer(y)", SQL), ("x.to_i", SQL),
    ("begin", "  Integer(x)", "rescue ArgumentError", "  y = 1", "end", SQL), ("y && Integer(x)", SQL),
    (SQL, "Integer(x)")])
def test_a_conversion_that_may_be_skipped_does_not(tmp_path, code):
    assert verdict(run(tmp_path, lines(*code))) != "silent"


def test_a_project_method_of_a_library_name_is_not_the_library(tmp_path):
    own = "  def Integer(v)\n    v\n  end\n  def shellescape(v)\n    v\n  end"
    assert verdict(run(tmp_path, lines("Integer(x)", SQL), extra=own)) == "firm"
    assert verdict(run(tmp_path, lines("system(shellescape(x))"), extra=own)) == "firm"
    module = {"lib/shellwords.rb": "module Shellwords\n  def self.escape(v)\n    v\n  end\nend\n"}
    assert verdict(run(tmp_path, lines("system(Shellwords.escape(x))"), files=module)) == "firm"


def test_a_redefinition_that_is_not_certainly_called_is_not_trusted(tmp_path):
    module = {"lib/helpers.rb": "module Helpers\n  def shellescape(v)\n    v\n  end\nend\n"}
    assert verdict(run(tmp_path / "a", lines("system(shellescape(x))"), files=module)) != "silent"
    assert verdict(run(tmp_path / "b", lines("system(shellescape(x))"))) == "silent"


# -- quoting in the right place ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("sink", [
    'Post.where("a = #{Post.connection.quote(x)}")', "Post.where(\"a = '#{Post.connection.quote_string(x)}'\")",
    'Post.where("a = #{x.to_i}")', 'system("ls #{x.shellescape}")',
    'Post.order("#{Post.connection.quote_column_name(x)} asc")'])
def test_quoting_in_its_place_cleans(tmp_path, sink):
    assert verdict(run(tmp_path, lines(sink))) == "silent"


@pytest.mark.parametrize("sink", [
    "Post.where(\"a = '#{Post.connection.quote(x)}'\")", 'Post.where("a = #{Post.connection.quote_string(x)}")',
    'system("ls \'#{x.shellescape}\'")', 'system("ls \\"#{x.shellescape}\\"")',
    "Post.where(\"a = '#{Post.connection.quote_column_name(x)}'\")",
    "v = Post.connection.quote_string(x)\n    Post.where(\"a = #{v}\")",
    'system(Post.connection.quote(x))', 'Post.where("a = #{x.shellescape}")',
    'Post.where("a = \'%s\'" % Post.connection.quote(x))', 'Post.where(format("a = \'%s\'", Post.connection.quote(x)))',
    'Post.where("a = %s and b = \'%s\'" % [1, Post.connection.quote(x)])'])
def test_quoting_for_the_wrong_place_does_not(tmp_path, sink):
    assert verdict(run(tmp_path, lines(sink))) != "silent"


# -- hosts ------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("test", [
    'URI.parse(x).host == "example.com"', 'URI(x).host == "example.com"', "HOSTS.include?(URI.parse(x).host)",
    "URI.parse(x).host.in?(HOSTS)", '"example.com" == URI.parse(x).host'])
def test_a_host_compared_whole_cleans_redirects_and_requests(tmp_path, test):
    assert verdict(run(tmp_path, lines(f"return unless {test}", AWAY, "Net::HTTP.get(URI(x))"))) == "silent"


@pytest.mark.parametrize("test", [
    'URI.parse(x).host.end_with?("example.com")', 'URI.parse(x).host.start_with?("example")',
    'URI.parse(x).host.include?("example.com")', "URI.parse(x).host =~ /\\Aexample\\z/", "URI.parse(x).host == y",
    'x.start_with?("https://example.com")', "URI.parse(y).host == \"example.com\"", 'URI.parse(x).path == "/a"',
    'URI.parse(x).host != "example.com"'])
def test_a_partial_host_test_does_not(tmp_path, test):
    assert verdict(run(tmp_path, lines(f"return unless {test}", AWAY))) != "silent"


def test_a_host_check_is_only_a_doubt_for_other_sinks(tmp_path):
    assert verdict(run(tmp_path, lines('return unless URI(x).host == "example.com"', SQL))) == "review"


# -- containment of paths ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("base", ['"/srv/data/"', 'BASE', '"#{Rails.root}/files/"', 'Rails.root.to_s + "/"',
                                  'root + File::SEPARATOR'])
def test_an_expanded_path_under_a_base_is_contained(tmp_path, base):
    body = lines('root = "/srv/data"', 'path = File.expand_path(x, root)',
                 f"raise 'no' unless path.start_with?({base})", "File.read(path)")
    assert verdict(run(tmp_path, body, head='  BASE = "/srv/data/"')) == "silent"


@pytest.mark.parametrize("body", [
    ('path = File.expand_path(x)', 'raise unless path.start_with?("/srv/data")'),
    ('path = File.expand_path(x)', 'raise unless path.start_with?("/")'),
    ('path = File.expand_path(x)', 'raise unless path.start_with?(y)'),
    ('path = File.expand_path(x)', 'raise unless path.start_with?("#{y}/")'),
    ('path = File.expand_path(x)', 'raise unless path.include?("/srv/data/")'),
    ('path = File.join("/srv/data", x)', 'raise unless path.start_with?("/srv/data/")'),
    ('path = x', 'raise unless path.start_with?("/srv/data/")'),
    ('path = File.expand_path(x)', 'raise unless path.start_with?("/srv/data/")', "path << y"),
    ('path = File.expand_path(x)', 'raise unless path.start_with?("/srv/data/")', 'path = "#{path}/#{y}"')])
def test_a_containment_test_that_contains_nothing(tmp_path, body):
    assert verdict(run(tmp_path, lines(*body, "File.read(path)"))) != "silent"


def test_an_expanded_path_alone_is_reported_firm(tmp_path):
    assert verdict(run(tmp_path, lines("File.read(File.expand_path(x))"))) == "firm"


# -- a check in a called method -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("method, call", [
    ("def ok?(v)\n    ALLOWED.include?(v)\n  end", "return unless ok?(x)"),
    ("def ok?(v)\n    return ALLOWED.include?(v)\n  end", "return unless ok?(x)"),
    ("def ok?(v)\n    return false unless ALLOWED.include?(v)\n    true\n  end", "return unless ok?(x)"),
    ("def ok?(v)\n    ALLOWED.include?(v)\n  end", "raise 'no' if !ok?(x)"),
    ("def need(v)\n    raise ArgumentError unless ALLOWED.include?(v)\n  end", "need(x)"),
    ("def need(v)\n    unless ALLOWED.include?(v)\n      raise ArgumentError\n    end\n    v\n  end", "need(x)"),
    ("def check_q!(v)\n    raise ArgumentError unless v =~ /\\A\\w+\\z/\n  end", "check_q!(x)"),
    ("def need(v)\n    ALLOWED.include?(v) || raise(ArgumentError)\n  end", "need(x)"),
    ("def need(v)\n    Integer(v)\n  end", "need(x)"),
    ("def clean(v)\n    raise 'no' unless ALLOWED.include?(v)\n    v\n  end", "x = clean(x)")])
def test_a_guard_in_a_called_method(tmp_path, method, call):
    assert verdict(run(tmp_path, lines(call, SQL), extra="  " + method)) == "silent"


@pytest.mark.parametrize("method, call", [
    ("def ok?(v)\n    ALLOWED.include?(v)\n  end", "ok?(x)"),
    ("def ok?(v)\n    ALLOWED.include?(v) || true\n  end", "return unless ok?(x)"),
    ("def ok?(v)\n    return true if v\n    ALLOWED.include?(v)\n  end", "return unless ok?(x)"),
    ("def ok?(v)\n    v = 'a'\n    ALLOWED.include?(v)\n  end", "return unless ok?(x)"),
    ("def need(v)\n    return false unless ALLOWED.include?(v)\n    true\n  end", "need(x)"),
    ("def need(v)\n    return if v.size > 2\n    raise ArgumentError unless ALLOWED.include?(v)\n  end", "need(x)"),
    ("def need(v)\n    raise ArgumentError if ALLOWED.include?(v)\n  end", "need(x)"),
    ("def need(v)\n    v = 'a'\n    raise ArgumentError unless ALLOWED.include?(v)\n  end", "need(x)"),
    ("def need(v)\n    redirect_to root_path unless ALLOWED.include?(v)\n  end", "need(x)"),
    ("def need(v)\n    raise ArgumentError unless ALLOWED.include?(v)\n  end", "need(y)")])
def test_a_called_method_that_does_not_guard(tmp_path, method, call):
    assert verdict(run(tmp_path, lines(call, SQL), extra="  " + method)) != "silent"


# -- what must not lower a proven hit -----------------------------------------------------------------------------------

@pytest.mark.parametrize("code, method", [
    (("x.gsub(/a/, '')",), ""), (("x =~ /a/",), ""), (("x.scan(/a/)",), ""), (("y = x.delete('a')",), ""),
    (("check_q(x)",), "def check_q(v)\n    ALLOWED.include?(v)\n  end"),
    (("check_q(x)",), "def check_q(v)\n    logger.info(v)\n  end"),
    (("check_q(x)",), "def check_q(v)\n    Rails.logger.info(\"got #{v}\")\n  end"),
    (("validate_other(x)",), "def validate_other(v)\n    raise 'no' unless current_user\n  end"),
    (("y = sanitize(x)",), ""),
    (("return if x.nil?",), ""), (("return unless x",), ""), (("return unless x.present?",), ""),
    (("return if x.blank?",), ""), (("return unless x.is_a?(String)",), ""),
    (("if x", "  y = 1", "end"), ""), (("while x.present?", "  break", "end"), "")])
def test_what_checks_nothing_keeps_the_hit_firm(tmp_path, code, method):
    assert verdict(run(tmp_path, lines(*code, SQL), extra="  " + method)) == "firm"


@pytest.mark.parametrize("code, method", [
    (("check_q(x)",), ""), (("validate!(x)",), ""), (("PathPolicy.check!(x)",), ""),
    (("check_q(x)",), "def check_q(v)\n    Policy.enforce(v)\n  end"),
    (("check_q(x)",), "def check_q(v)\n    raise 'no' unless v.start_with?('a')\n  end"),
    (("return unless x.is_a?(Integer)",), ""), (("return if x.length > 3",), ""), (("return if x.include?('..')",), ""),
    (("until ok?(x)", "  x = gets", "end"), ""), (("while bad?(x)", "  raise 'no'", "end"), ""),
    (("i = 0", "while i < x.to_i", "  i += 1", "end"), "")])
def test_what_may_be_a_check_lowers_to_review(tmp_path, code, method):
    assert verdict(run(tmp_path, lines(*code, SQL), extra="  " + method)) == "review"


def test_a_loop_that_ends_only_on_a_listed_value_cleans(tmp_path):
    assert verdict(run(tmp_path, lines("until ALLOWED.include?(x)", "  x = gets", "end", SQL))) == "silent"
    assert verdict(run(tmp_path, lines("until ALLOWED.include?(x)", "  break", "end", SQL))) != "silent"


# -- saving through a model checks nothing that is relied on ------------------------------------------------------------

@pytest.mark.parametrize("save", ["u.update_column(:name, x)", "u.save(validate: false)", "u.save"])
def test_a_model_validation_is_not_taken_to_clean(tmp_path, save):
    files = {"app/models/user.rb": "class User < ApplicationRecord\n  validates :name, format: { with: /\\A\\w+\\z/ }\n"
                                   "end\n"}
    out = run(tmp_path, lines("u = User.new(name: x)", save, 'system("ls #{u.name}")'), files=files)
    assert verdict(out) != "silent"


# -- ways a check stops holding ---------------------------------------------------------------------------------------

LISTED = "return unless ALLOWED.include?(x)"
WORD = r"return unless x.match?(/\A[\w-]+\z/)"


def test_every_name_of_a_checked_object_is_checked(tmp_path):
    assert verdict(run(tmp_path, lines("z = x", LISTED, 'Post.where("a = #{z}")'))) == "silent"


@pytest.mark.parametrize("code", [
    (WORD, 'x.gsub!("-", ".")', READ), (WORD, 'x = x.tr("-", ".")', READ), (WORD, "x = Base64.decode64(x)", SQL),
    (WORD, "x = CGI.unescape(x)", SQL), ("x = CGI.escapeHTML(x)", 'x = x.gsub("&lt;", "<")', "x.html_safe"),
    ("y ||= Integer(x)", SQL), ("y &&= Integer(x)", SQL),
    ("begin", "  " + SQL, "end while ALLOWED.include?(x)"),
    ("begin", "  raise 'no' unless ALLOWED.include?(x)", "ensure", "  " + SQL, "end")])
def test_a_check_does_not_survive(tmp_path, code):
    assert verdict(run(tmp_path, lines(*code))) != "silent"


@pytest.mark.parametrize("code", [
    (WORD, 'x = x.gsub("-", "")', SQL), (WORD, 'x = x.tr("-", "_")', SQL), (WORD, "x = x.strip.downcase", SQL),
    (SQL + " while ALLOWED.include?(x)",), ("until ALLOWED.include?(x)", "  x = gets", "end", SQL)])
def test_a_check_survives_what_adds_nothing(tmp_path, code):
    assert verdict(run(tmp_path, lines(*code))) == "silent"


@pytest.mark.parametrize("method, call", [
    ("def need(v)\n    [1].each { return }\n    raise ArgumentError unless ALLOWED.include?(v)\n  end", "need(x)"),
    ("def need(v)\n    raise ArgumentError unless ALLOWED.include?(v)\n  rescue ArgumentError\n    nil\n  end",
     "need(x)"),
    ("def ok?(v, w)\n    ALLOWED.include?(v) && w.start_with?('a')\n  end", "return unless ok?(y, x)")])
def test_a_callee_that_may_not_check(tmp_path, method, call):
    assert verdict(run(tmp_path, lines(call, SQL), extra="  " + method)) != "silent"


def test_a_callee_that_checks_one_argument_leaves_the_other_in_doubt(tmp_path):
    method = "  def ok?(v, w)\n    ALLOWED.include?(v) && w.start_with?('a')\n  end"
    assert verdict(run(tmp_path, lines("return unless ok?(y, x)", SQL), extra=method)) == "review"
