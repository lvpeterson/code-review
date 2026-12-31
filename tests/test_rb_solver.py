"""`solver.py`: calls across methods, objects and files through method summaries."""
import pytest

from languages.ruby.engine import solver as solving
from languages.ruby.engine.project import get_project, reset_cache
from languages.ruby.engine.solver import Budget, Solver, get_solver
from languages.ruby.engine.taint import Env, Frame, evaluate

BASE = {"Gemfile.lock": "GEM\n  specs:\n    rails (7.1.0)\n",
        "app/models/post.rb": "class Post < ApplicationRecord\nend\n",
        "app/controllers/application_controller.rb":
            "class ApplicationController < ActionController::Base\nend\n"}

SINK = 'Post.where("a = #{%s}")'


def controller(body, extra="", name="PostsController", head=""):
    return f"class {name} < ApplicationController\n{head}\n  def show\n{body}\n  end\n{extra}\nend\n"


def build(tmp_path, files):
    for rel, text in {**BASE, **files}.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text, encoding="utf-8")
    reset_cache()
    return get_project(tmp_path)


def act(project, cls="PostsController", name="show", solver=None, env=None):
    solver = solver or get_solver(project)
    m = project.find_method(cls, name)
    frame = Frame(project, cls, False, m.file, "rails", call=solver.hook)
    return evaluate(m.body, frame, env or Env())


def found(out):
    return sorted({(h.kind, h.review, h.file.rsplit("/", 1)[-1], h.line) for h in out.hits})


def kinds(out):
    return sorted({(h.kind, h.review) for h in out.hits})


def run(tmp_path, body, extra="", files=None, head=""):
    project = build(tmp_path, {"app/controllers/posts_controller.rb": controller(body, extra, head=head),
                               **(files or {})})
    return project, act(project)


def gaps(project):
    return [g.reason for g in project.gaps]


# -- resolution ----------------------------------------------------------------------------------------------------

def test_sink_two_files_away_with_the_full_path(tmp_path):
    _, out = run(tmp_path, "    Finder.run(params[:q])", files={
        "app/services/finder.rb": "class Finder\n  def self.run(q)\n    Query.new.where_name(q)\n  end\nend\n",
        "app/services/query.rb": "class Query\n  def where_name(name)\n    " + SINK % "name" + "\n  end\nend\n"})
    assert found(out) == [("sql", False, "query.rb", 3)]
    hit = out.hits[0]
    assert hit.origin.detail == "params[:q]"
    assert [(f.rsplit("/", 1)[-1], line) for f, line, _ in hit.flow.path] == [("posts_controller.rb", 4),
                                                                            ("finder.rb", 3)]


def test_return_value_flows_back(tmp_path):
    _, out = run(tmp_path, "    q = term\n    " + SINK % "q", "  def term\n    params[:q].strip\n  end")
    assert kinds(out) == [("sql", False)]


def test_a_clean_argument_and_a_cleaning_callee_report_nothing(tmp_path):
    _, out = run(tmp_path, "    find('x')\n    " + SINK % "num(params[:q])",
                 "  def find(q)\n    " + SINK % "q" + "\n  end\n  def num(v)\n    v.to_i\n  end")
    assert out.hits == []


def test_a_cleanser_inside_a_callee_cleans_only_that_kind(tmp_path):
    _, out = run(tmp_path, "    q = esc(params[:q])\n    system(q)\n    q.html_safe",
                 "  def esc(v)\n    v.shellescape\n  end")
    assert kinds(out) == [("html", False)]


@pytest.mark.parametrize("call", [
    "Runner.new(params[:q]).call",
    "r = Runner.new(params[:q])\n    r.call",
    "Runner.call(params[:q])"])
def test_constructor_and_fields(tmp_path, call):
    _, out = run(tmp_path, "    " + call, files={"app/services/runner.rb": (
        "class Runner\n  def self.call(x)\n    new(x).call\n  end\n  def initialize(x)\n    @x = x\n  end\n"
        "  def call\n    run\n  end\n  def run\n    system(@x)\n  end\nend\n")})
    assert kinds(out) == [("cmd", False)]


def test_a_new_object_without_the_tainted_value_reports_nothing(tmp_path):
    _, out = run(tmp_path, "    a = Runner.new('ls')\n    b = Runner.new(params[:q])\n    a.call", files={
        "app/services/runner.rb": "class Runner\n  def initialize(x)\n    @x = x\n  end\n  def call\n"
                                  "    system(@x)\n  end\nend\n"})
    assert out.hits == []


def test_ivars_set_by_one_method_and_read_by_another(tmp_path):
    _, out = run(tmp_path, "    load_term\n    search", "  def load_term\n    @term ||= params[:q]\n  end\n"
                 "  def search\n    go\n  end\n  def go\n    " + SINK % "@term" + "\n  end")
    assert kinds(out) == [("sql", False)]


@pytest.mark.parametrize("files,head", [
    ({"app/controllers/application_controller.rb":
        "class ApplicationController < ActionController::Base\n  def go(q)\n    system(q)\n  end\nend\n"}, ""),
    ({"app/controllers/concerns/goes.rb": "module Goes\n  def go(q)\n    system(q)\n  end\nend\n"}, "  include Goes"),
    ({"app/controllers/concerns/goes.rb": "module Goes\n  def go(q)\n    system(q)\n  end\nend\n"}, "  prepend Goes")])
def test_inherited_and_concern_methods(tmp_path, files, head):
    _, out = run(tmp_path, "    go(params[:q])", files=files, head=head)
    assert kinds(out) == [("cmd", False)]


def test_super_with_and_without_arguments(tmp_path):
    base = "class ApplicationController < ActionController::Base\n  def go(q)\n    system(q)\n  end\nend\n"
    for call in ("super", "super(q)", "super q"):
        project, out = run(tmp_path, "    go(params[:q])", f"  def go(q)\n    {call}\n  end",
                           files={"app/controllers/application_controller.rb": base})
        assert kinds(out) == [("cmd", False)], call
    _, out = run(tmp_path, "    go(params[:q])", "  def go(q)\n    super('ls')\n  end",
                 files={"app/controllers/application_controller.rb": base})
    assert out.hits == []


def test_a_subclass_override_wins_in_a_base_method(tmp_path):
    base = ("class ApplicationController < ActionController::Base\n  def go\n    act(params[:q])\n  end\n"
            "  def act(q)\n    system(q)\n  end\nend\n")
    _, out = run(tmp_path, "    go", "  def act(q)\n    q.to_i\n  end",
                 files={"app/controllers/application_controller.rb": base})
    assert out.hits == []


def test_a_library_call_is_not_matched_by_name(tmp_path):
    _, out = run(tmp_path, "    Zed.ping(params[:q])\n    params[:q].strip", files={
        "app/services/a.rb": "class A\n  def ping(q)\n    system(q)\n  end\n  def strip\n    system('x')\n  end\nend\n"})
    assert out.hits == []


# -- arguments ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("sig,use,call", [
    ("a, b", "b", "go(1, params[:q])"),
    ("a, b = 'x'", "b", "go(1, params[:q])"),
    ("a, b = params[:q]", "b", "go(1)"),
    ("a, *rest", "rest.join", "go(1, 2, params[:q])"),
    ("*rest, z", "z", "go(1, 2, params[:q])"),
    ("k:", "k", "go(k: params[:q])"),
    ("a, k: 'x'", "k", "go(1, k: params[:q])"),
    ("**opts", "opts[:z]", "go(z: params[:q])"),
    ("opts = {}", "opts[:z]", "go(z: params[:q])"),
    ("k:", "k", "go({ k: params[:q] })"),
    ("a, b", "b", "go(*[1, params[:q]])")])
def test_parameter_kinds(tmp_path, sig, use, call):
    _, out = run(tmp_path, "    " + call, f"  def go({sig})\n    system({use})\n  end")
    assert {h.kind for h in out.hits} == {"cmd"}


@pytest.mark.parametrize("sig,use,call", [
    ("a, b", "a", "go('ls', params[:q])"),
    ("a, b = params[:q]", "b", "go(1, 'ls')"),
    ("k:, j: 'x'", "j", "go(k: params[:q])")])
def test_the_other_parameter_stays_clean(tmp_path, sig, use, call):
    _, out = run(tmp_path, "    " + call, f"  def go({sig})\n    system({use})\n  end")
    assert out.hits == []


@pytest.mark.parametrize("arg,expected", [
    ("{ name: params[:q] }", []), ("params[:q]", [("sql", False)])])
def test_the_kind_of_an_argument_reaches_the_callee(tmp_path, arg, expected):
    _, out = run(tmp_path, f"    go({arg})", "  def go(cond)\n    Post.where(cond)\n  end")
    assert kinds(out) == expected


def test_a_literal_start_reaches_the_callee(tmp_path):
    _, out = run(tmp_path, '    go("/posts/#{params[:q]}")', "  def go(to)\n    redirect_to to\n  end")
    assert out.hits == []


# -- effects on the caller ---------------------------------------------------------------------------------------

def test_param_out_taints_the_argument(tmp_path):
    _, out = run(tmp_path, "    list = []\n    fill(list)\n    system(list.join)",
                 "  def fill(l)\n    l << params[:q]\n  end")
    assert kinds(out) == [("cmd", False)]
    _, out = run(tmp_path, "    list = []\n    fill(list, params[:q])\n    system(list.join)",
                 "  def fill(l, v)\n    add(l, v)\n  end\n  def add(x, y)\n    x << y\n  end")
    assert kinds(out) == [("cmd", False)]


def test_field_changes_of_an_object(tmp_path):
    _, out = run(tmp_path, "    b = Box.new\n    b.put(params[:q])\n    b.run", files={
        "app/services/box.rb": "class Box\n  def put(v)\n    @v = v\n  end\n  def run\n    system(@v)\n  end\nend\n"})
    assert kinds(out) == [("cmd", False)]


@pytest.mark.parametrize("args", ["", "params[:a]"])
def test_what_is_put_into_an_object_in_place_is_not_lost(tmp_path, args):
    box = ("class Box\n  attr_reader :items\n  def initialize(v = nil)\n    @v = v\n    @items = []\n  end\n"
           "  def run\n    system(@items.join)\n  end\nend\n")
    for use in ("system(b.items.join)", "b.run", "fill(b)\n    b.run"):
        _, out = run(tmp_path, f"    q = params[:q]\n    b = Box.new({args or 'q'})\n    b.items << q\n    {use}",
                     "  def fill(x)\n    x.items << params[:z]\n  end", files={"app/services/box.rb": box})
        assert ("cmd", True) in kinds(out), use


def test_yield_in_both_directions(tmp_path):
    _, out = run(tmp_path, "    each_term { |t| system(t) }", "  def each_term\n    yield params[:q]\n  end")
    assert kinds(out) == [("cmd", False)]
    _, out = run(tmp_path, "    x = wrap { params[:q] }\n    system(x)", "  def wrap\n    yield\n  end")
    assert kinds(out) == [("cmd", False)]
    _, out = run(tmp_path, "    with(params[:q]) { |t| system(t) }", "  def with(v, &blk)\n    blk.call(v)\n  end")
    assert [h.kind for h in out.hits] == ["cmd"]


def test_a_check_inside_a_callee_demotes_the_caller(tmp_path):
    _, out = run(tmp_path, "    q = params[:q]\n    must!(q)\n    system(q)",
                 "  def must!(v)\n    raise 'no' unless v.start_with?('a')\n  end")
    assert kinds(out) == [("cmd", True)]


# -- macros ----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("cls", [
    "class Box\n  attr_accessor :v\n  def initialize(v)\n    self.v = v\n  end\n  def run\n    system(v)\n  end\nend\n",
    "class Box\n  attr_reader :v\n  def initialize(v)\n    @v = v\n  end\n  alias value v\n  def run\n"
    "    system(value)\n  end\nend\n",
    "class Box\n  attr_writer :w\n  def initialize(v)\n    self.w = v\n  end\n  def peek\n    @w\n  end\n"
    "  alias_method :value, :peek\n  def run\n    system(value)\n  end\nend\n",
    "class Box < Struct.new(:v)\n  def run\n    system(v)\n  end\nend\n",
    "Box = Struct.new(:v) do\n  def run\n    system(v)\n  end\nend\n",
    "class Box\n  delegate :exec_it, to: :runner\n  def initialize(v)\n    @v = v\n  end\n  def runner\n"
    "    Runner.new\n  end\n  def run\n    exec_it(@v)\n  end\nend\n"
    "class Runner\n  def exec_it(x)\n    system(x)\n  end\nend\n"])
def test_attribute_macros_struct_delegate_alias(tmp_path, cls):
    _, out = run(tmp_path, "    Box.new(params[:q]).run", files={"app/services/box.rb": cls})
    assert [h.kind for h in out.hits] == ["cmd"]


def test_struct_members_outside(tmp_path):
    _, out = run(tmp_path, "    b = Pair.new('ls', params[:q])\n    system(b.left)\n    b.right.html_safe",
                 files={"app/services/pair.rb": "class Pair < Struct.new(:left, :right)\nend\n"})
    assert [h.kind for h in out.hits] == ["html"]


# -- certainty -------------------------------------------------------------------------------------------------------

def test_one_name_only_candidate_is_weak(tmp_path):
    _, out = run(tmp_path, "    thing.launch(params[:q])", files={
        "app/services/a.rb": "class A\n  def launch(q)\n    system(q)\n  end\nend\n"})
    assert kinds(out) == [("cmd", True)]


def test_a_name_only_match_keeps_the_sink_and_the_taint_of_the_call(tmp_path):
    _, out = run(tmp_path, "    r = thing.launch(params[:q])\n    system(r)\n    db.execute(params[:q])", files={
        "app/services/a.rb": "class A\n  def launch(q)\n    1\n  end\n  def execute(q)\n  end\nend\n"})
    assert sorted((h.kind, h.review, h.line) for h in out.hits) == [("cmd", True, 5), ("sql", True, 6)]


def many(n):
    return {f"app/services/c{i}.rb": f"class C{i}\n  def launch(q)\n    system(q)\n  end\nend\n" for i in range(n)}


def test_several_candidates_are_joined_and_weak(tmp_path):
    _, out = run(tmp_path, "    thing.launch(params[:q])", files=many(3))
    assert len(out.hits) == 3 and all(h.review for h in out.hits)


def test_too_many_candidates(tmp_path):
    project, out = run(tmp_path, "    r = thing.launch(params[:q])\n    system(r)", files=many(9))
    assert kinds(out) == [("cmd", True)]
    assert "call to launch: too many candidates" in gaps(project)


@pytest.mark.parametrize("head", ["  prepend Mystery", "  include Mystery"])
def test_an_opaque_ancestor_that_could_win_weakens(tmp_path, head):
    body = "class ApplicationController < ActionController::Base\n  def go(q)\n    system(q)\n  end\nend\n"
    _, out = run(tmp_path, "    go(params[:q])", head=head, files={"app/controllers/application_controller.rb": body})
    assert kinds(out) == [("cmd", True)]


def test_a_reopened_method_is_weak(tmp_path):
    _, out = run(tmp_path, "    Finder.run(params[:q])", files={
        "app/services/finder.rb": "class Finder\n  def self.run(q)\n    system(q)\n  end\nend\n",
        "config/initializers/patch.rb": "class Finder\n  def self.run(q)\n    q.to_i\n  end\nend\n"})
    assert kinds(out) == [("cmd", True)]


def test_a_module_function_is_certain_and_a_plain_instance_method_is_not(tmp_path):
    for head, review in (("  module_function\n", False), ("  extend self\n", False), ("", True)):
        _, out = run(tmp_path, "    Tool.go(params[:q])", files={
            "app/services/tool.rb": f"module Tool\n{head}  def go(q)\n    system(q)\n  end\nend\n"})
        assert kinds(out) == [("cmd", review)], head


# -- cycles, depth and limits -------------------------------------------------------------------------------------

def test_recursion_and_mutual_recursion_converge(tmp_path):
    project, out = run(tmp_path, "    walk(params[:q], 3)\n    ping(params[:q])\n    system(echo(params[:q], 2))", (
        "  def walk(v, n)\n    return system(v) if n == 0\n    walk(v + 'x', n - 1)\n  end\n"
        "  def ping(v)\n    pong(v)\n  end\n  def pong(v)\n    ping(v)\n    " + SINK % "v" + "\n  end\n"
        "  def echo(v, n)\n    n > 0 ? echo(v, n - 1) : v\n  end"))
    assert {h.kind for h in out.hits} == {"cmd", "sql"}
    assert len([h for h in out.hits if h.kind == "cmd"]) == 2
    assert not [g for g in gaps(project) if "fixed point" in g]


def chain(n):
    defs = "".join(f"  def m{i}(v)\n    m{i + 1}(v)\n  end\n" for i in range(n))
    return defs + f"  def m{n}(v)\n    system(v)\n  end"


def test_a_1500_method_chain_keeps_its_sink(tmp_path):
    project, out = run(tmp_path, "    m0(params[:q])", chain(1500))
    assert kinds(out) == [("cmd", False)]
    assert get_solver(project).evaluations <= 2 * 1501 + 5
    assert not gaps(project)


def test_summaries_are_computed_only_when_asked_for(tmp_path):
    unused = {f"app/services/u{i}.rb": f"class U{i}\n  def zz{i}\n  end\nend\n" for i in range(30)}
    project, _ = run(tmp_path, "    go(params[:q])", "  def go(v)\n    system(v)\n  end", files=unused)
    assert get_solver(project).evaluations == 1


def test_the_budget_ends_in_a_weak_fallback_and_one_gap(tmp_path):
    project = build(tmp_path, {"app/controllers/posts_controller.rb": controller(
        "    system(m0(params[:q]))\n    system(m3(params[:a]))", chain(20))})
    solver = Solver(project, budget=Budget(5))
    out = act(project, solver=solver)
    assert kinds(out) == [("cmd", True)]
    assert all(h.file.endswith("posts_controller.rb") for h in out.hits)
    assert [g for g in gaps(project) if "budget" in g] == [solving.BUDGET_GAP]
    assert solver.budget.used <= 5 + 2


def test_the_memory_limit_stops_like_the_budget(tmp_path, monkeypatch):
    project = build(tmp_path, {"app/controllers/posts_controller.rb": controller("    system(m0(params[:q]))",
                                                                                 chain(5))})
    monkeypatch.setattr(solving, "MEM_CHECK_EVERY", 1)
    monkeypatch.setattr(solving, "process_memory_mb", lambda: 10 ** 9)
    out = act(project)
    assert kinds(out) == [("cmd", True)] and solving.BUDGET_GAP in gaps(project)


def test_a_forced_cap_stays_review_with_a_gap(tmp_path, monkeypatch):
    monkeypatch.setattr(solving, "MIN_ROUNDS", 0)
    monkeypatch.setattr(solving, "ROUNDS_PER_MEMBER", 0)
    project, out = run(tmp_path, "    system(ping(params[:q]))",
                       "  def ping(v)\n    return v if v.blank?\n    pong(v)\n  end\n  def pong(v)\n    ping(v)\n  end")
    assert kinds(out) == [("cmd", True)]
    assert any(g.startswith("taint: no fixed point for ") for g in gaps(project))
    assert any(s.capped for s in get_solver(project).done.values())


def test_a_forced_failure_stays_review_with_a_gap(tmp_path, monkeypatch):
    real = solving.evaluate

    def broken(stmts, frame, env):
        if "v" in env.locals:
            raise ValueError("boom")
        return real(stmts, frame, env)

    monkeypatch.setattr(solving, "evaluate", broken)
    project, out = run(tmp_path, "    system(go(params[:q]))", "  def go(v)\n    v\n  end")
    assert kinds(out) == [("cmd", True)]
    assert any("taint: method not summarised" in g for g in gaps(project))


def test_too_many_hits_and_fields_are_joined_not_dropped(tmp_path, monkeypatch):
    monkeypatch.setattr(solving, "MAX_HITS", 2)
    monkeypatch.setattr(solving, "MAX_SUMMARY_FIELDS", 2)
    body = "\n".join(f"    system(a{i})" for i in range(5))
    project, out = run(tmp_path, "    go(params[:a], params[:b], params[:c], params[:d], params[:e])\n"
                       "    b = Big.new(params[:q])\n    b.run",
                       f"  def go(a0, a1, a2, a3, a4)\n{body}\n  end", files={
                           "app/services/big.rb": "class Big\n  def initialize(v)\n    @a = 1\n    @b = 2\n"
                                                  "    @y = v\n    @z = v\n  end\n  def run\n    system(@z)\n"
                                                  "  end\nend\n"})
    assert {h.line for h in out.hits if h.file.endswith("posts_controller.rb")} == set(range(9, 14))
    assert [h for h in out.hits if h.file.endswith("big.rb")]
    assert any("more " in g and "than a summary keeps" in g for g in gaps(project))


def test_a_recursion_that_wraps_its_argument_ends(tmp_path):
    _, out = run(tmp_path, "    wrap(params[:q], 3).run", "  def wrap(v, n)\n    n > 0 ? wrap(Box.new(v), n - 1) : v\n  end",
                 files={"app/services/box.rb": "class Box\n  def initialize(v)\n    @v = v\n  end\n  def run\n"
                                               "    system(@v)\n  end\nend\n"})
    assert {h.kind for h in out.hits} <= {"cmd"}


def test_nested_blocks_are_walked_once(tmp_path):
    body = "    [1].each do |a|\n" * 40 + "    x = 1\n" + "    end\n" * 40
    _, out = run(tmp_path, "    go(params[:q])", "  def go(v)\n" + body + "    system(v)\n  end")
    assert kinds(out) == [("cmd", False)]


def test_two_runs_give_identical_results(tmp_path):
    files = {**many(4), "app/controllers/posts_controller.rb": controller(
        "    thing.launch(params[:q])\n    ping(params[:a], params[:b])",
        "  def ping(v, w)\n    pong(w, v)\n  end\n  def pong(v, w)\n    ping(v, w)\n    system(v + w)\n  end")}
    runs = []
    for _ in range(2):
        project = build(tmp_path, files)
        out = act(project)
        runs.append((out.hits, sorted(gaps(project)), get_solver(project).evaluations))
    assert runs[0] == runs[1]


def test_summary_and_prepare(tmp_path):
    project = build(tmp_path, {"app/controllers/posts_controller.rb": controller(
        "    go(params[:q])", "  def go(v)\n    system(v)\n    v\n  end")})
    solver = get_solver(project)
    method = project.find_method("PostsController", "go")
    solver.prepare([(method, "PostsController")])
    s = solver.summary(method, "PostsController")
    assert solver.evaluations == 1 and not s.failed and not s.capped
    assert [o.kind for o in s.ret.flows] == ["param"] and [h.origin.detail for h in s.hits] == ["v"]


# -- state on the class, and readers that hand out the object's own collection --------------------------------------

CLASS_GAP = "class-level"


@pytest.mark.parametrize("name", ["@q", "@@q"])
def test_class_level_state_read_by_another_method_is_not_silent(tmp_path, name):
    project, out = run(tmp_path, "    Store.set(params[:q])\n    Store.run", files={"app/services/store.rb": (
        f"class Store\n  def self.set(v)\n    {name} = v\n  end\n  def self.run\n    " + SINK % name + "\n  end\nend\n")})
    assert out.hits or any(CLASS_GAP in g for g in gaps(project))


@pytest.mark.parametrize("body", [
    "def self.client\n    @client ||= Object.new\n  end\n  def self.run\n    client.call\n    @client\n  end",
    "def self.run(v)\n    @q = v\n    " + SINK % "@q" + "\n  end"])
def test_class_level_state_without_a_second_reader_of_input_is_no_gap(tmp_path, body):
    project, _ = run(tmp_path, "    Store.run(params[:q])", files={"app/services/store.rb": (
        f"class Store\n  {body}\nend\n")})
    assert not any(CLASS_GAP in g for g in gaps(project))


READERS = ["attr_reader :items",
           "def items\n    @items ||= []\n  end",
           "def items\n    @list ||= []\n  end",
           "def items\n    @items\n  end",
           "def items\n    return @list if @list\n    @list = []\n  end"]


@pytest.mark.parametrize("reader", READERS)
@pytest.mark.parametrize("add", ["items << params[:q]", "items.push(params[:q])", "items[:a] = params[:q]",
                                 "self.items.concat([params[:q]])"])
def test_adding_to_what_a_reader_returns_keeps_the_data(tmp_path, reader, add):
    _, out = run(tmp_path, f"    {add}\n    " + SINK % "items", "", head="  " + reader)
    assert [h.kind for h in out.hits] == ["sql"]


@pytest.mark.parametrize("reader", READERS)
def test_adding_a_constant_to_what_a_reader_returns_reports_nothing(tmp_path, reader):
    project, out = run(tmp_path, "    items << 'x'\n    " + SINK % "items", head="  " + reader)
    assert out.hits == [] and not any("returns" in g for g in gaps(project))


@pytest.mark.parametrize("reader", ["def items\n    Basket.items\n  end", ""])
def test_adding_to_what_cannot_be_followed_is_a_gap(tmp_path, reader):
    project, _ = run(tmp_path, "    items << params[:q]", head="  " + reader)
    assert any("returns" in g for g in gaps(project))
