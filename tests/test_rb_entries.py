"""`entries.py`: taint run per route with its callbacks and filters, then over the code no route reaches."""
from languages.ruby._base import engine_for
from languages.ruby.engine.entries import taint_results
from languages.ruby.engine.project import get_project, reset_cache

LOCK = {"rails": "rails (7.1.0)", "sinatra": "sinatra (4.0.0)", "grape": "grape (2.0.0)"}
SINK = 'Post.where("a = #{%s}")'
BASE = {"app/models/post.rb": "class Post < ApplicationRecord\nend\n",
        "app/controllers/application_controller.rb":
            "class ApplicationController < ActionController::Base\nend\n"}


def routes(body):
    return f"Rails.application.routes.draw do\n{body}\nend\n"


def controller(body, head="", extra="", name="PostsController", sup="ApplicationController"):
    return f"class {name} < {sup}\n{head}\n  def show\n{body}\n  end\n{extra}\nend\n"


def scan(tmp_path, files, fws=("rails",), **kw):
    base = {"Gemfile.lock": "GEM\n  specs:\n" + "".join(f"    {LOCK[f]}\n" for f in fws), **BASE}
    if "rails" not in fws:
        del base["app/controllers/application_controller.rb"]
    for rel, body in {**base, **files}.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(body, encoding="utf-8")
    reset_cache()
    project = get_project(tmp_path)
    engine_for(project, fws[0])
    if kw:      # a clock of the test's own: run again what the scan has run
        project.cache.pop("rb_taint")
    results, unreached = taint_results(project, project.cache.get("rb_runs", []), **kw)
    return project, results, unreached


def rails(tmp_path, ctl, files=None, route='  get "posts/show", to: "posts#show"', **kw):
    return scan(tmp_path, {"config/routes.rb": routes(route),
                           "app/controllers/posts_controller.rb": ctl, **(files or {})}, **kw)


def of(hits):
    return sorted({(h.kind, h.review, h.file.rsplit("/", 1)[-1], h.line) for h in hits})


def routed(results):
    return of([h for r in results for h in r.hits])


def firm(results):
    return [h for h in routed(results) if not h[1]]


def lines(results):
    return sorted({h[3] for h in routed(results)})


def gaps(project):
    return [g.reason for g in project.gaps]


# -- Rails callbacks ------------------------------------------------------------------------------------------------

def test_an_ivar_set_in_a_callback_reaches_the_action(tmp_path):
    _, results, unreached = rails(tmp_path, controller(
        "    " + SINK % "@q", head="  before_action :load",
        extra="  private\n  def load\n    @q = params[:q]\n  end"))
    assert routed(results) == [("sql", False, "posts_controller.rb", 4)]
    assert unreached == []


def test_callback_only_and_except(tmp_path):
    body = "    " + SINK % "@q"
    extra = "  private\n  def load\n    @q = params[:q]\n  end"
    for head, want in (("  before_action :load, only: :show", 1), ("  before_action :load, only: :index", 0),
                       ("  before_action :load, except: [:show]", 0), ("  before_action :load, except: :index", 1)):
        _, results, _ = rails(tmp_path, controller(body, head=head, extra=extra))
        assert len(routed(results)) == want, head


def test_inherited_concern_and_prepended_callbacks_in_order(tmp_path):
    files = {
        "app/controllers/application_controller.rb":
            "class ApplicationController < ActionController::Base\n  before_action :first\n"
            "  def first\n    @a = params[:a]\n  end\nend\n",
        "app/controllers/concerns/loads.rb":
            "module Loads\n  extend ActiveSupport::Concern\n  included do\n    before_action :second\n  end\n"
            "  def second\n    @b = @a\n    @c = @z\n  end\nend\n"}
    ctl = controller("    " + SINK % "@b" + "\n    " + SINK % "@c", head=(
        "  include Loads\n  prepend_before_action :zero"), extra="  def zero\n    @z = params[:z]\n  end")
    _, results, _ = rails(tmp_path, ctl, files)
    assert [h.origin.detail for r in results for h in r.hits] == ["params[:a]", "params[:z]"]


def test_a_skipped_callback_does_not_run(tmp_path):
    files = {"app/controllers/application_controller.rb":
             "class ApplicationController < ActionController::Base\n  before_action :load\n"
             "  def load\n    @q = params[:q]\n  end\nend\n"}
    _, results, _ = rails(tmp_path, controller("    " + SINK % "@q", head="  skip_before_action :load"), files)
    assert routed(results) == []


def test_a_conditional_callback_is_joined_with_not_running_it(tmp_path):
    _, results, _ = rails(tmp_path, controller(
        "    " + SINK % "@q", head="  before_action :load\n  before_action :reset, if: :old?",
        extra='  def load\n    @q = params[:q]\n  end\n  def reset\n    @q = "x"\n  end'))
    assert firm(results) == [("sql", False, "posts_controller.rb", 5)]


def test_around_action_sinks_before_and_after_yield(tmp_path):
    ctl = controller("    @b = params[:b]\n    " + SINK % "@a", head="  around_action :wrap", extra=(
        "  def wrap\n    @a = params[:a]\n    " + SINK % "params[:c]" + "\n    yield\n    " + SINK % "@b"
        + "\n  end"))
    _, results, _ = rails(tmp_path, ctl)
    assert [h.origin.detail for r in results for h in r.hits] == ["params[:c]", "params[:a]", "params[:b]"]


def test_block_callbacks(tmp_path):
    ctl = controller("    " + SINK % "@a" + "\n    " + SINK % "@b", head=(
        "  before_action { @a = params[:a] }\n  before_action ->(c) { @b = c.params[:b] }"))
    _, results, _ = rails(tmp_path, ctl)
    assert [h.origin.detail for r in results for h in r.hits] == ["params[:a]", "params[:b]"]


def test_after_action_runs_last(tmp_path):
    ctl = controller("    @a = params[:a]", head="  after_action :log",
                     extra="  def log\n    " + SINK % "@a" + "\n  end")
    _, results, _ = rails(tmp_path, ctl)
    assert routed(results) == [("sql", False, "posts_controller.rb", 7)]


def test_an_unresolved_callback_weakens_and_keeps_the_taint(tmp_path):
    ctl = controller("    " + SINK % "@q",
                     head="  before_action :load\n  before_action :from_a_gem",
                     extra="  def load\n    @q = params[:q]\n  end")
    project, results, _ = rails(tmp_path, ctl)
    assert routed(results) == [("sql", True, "posts_controller.rb", 5)]
    assert not results[0].complete
    assert any("from_a_gem" in g and "1 route" in g for g in gaps(project))


def test_one_note_per_unresolved_cause_not_per_route(tmp_path):
    ctl = ("class PostsController < ApplicationController\n  before_action :from_a_gem\n"
           "  def show\n  end\n  def index\n  end\nend\n")
    route = '  get "posts/show", to: "posts#show"\n  get "posts", to: "posts#index"'
    project, _, _ = rails(tmp_path, ctl, route=route)
    notes = [g for g in gaps(project) if "from_a_gem" in g]
    assert len(notes) == 1 and "2 route" in notes[0]


CHECK = "  def check\n    %s\n  end"


def guarded(tmp_path, check):
    return rails(tmp_path, controller("    " + SINK % "params[:id]", head="  before_action :check",
                                      extra=CHECK % check))[1]


def test_a_halting_callback_guards_the_action(tmp_path):
    ok = 'params[:id] =~ /\\A\\d+\\z/'
    for check in (f"redirect_to root_path unless {ok}", f"head :bad_request unless {ok}",
                  f"unless {ok}\n      render plain: 'no'\n    end", f"raise 'no' unless {ok}",
                  f"redirect_to(root_path) and return unless {ok}", f"return head(:no) unless {ok}",
                  f"unless {ok}\n      render plain: 'no'\n      return\n    end"):
        assert routed(guarded(tmp_path, check)) == [], check


def test_a_callback_that_does_not_end_the_request_is_no_guard(tmp_path):
    ok = 'params[:id] =~ /\\A\\d+\\z/'
    for check in (f"log_it unless {ok}", f"return unless {ok}", f"render_later unless {ok}",
                  f"redirect_to root_path if params[:x]",
                  f"unless {ok}\n      redirect_to root_path\n    end\n    Post.where(\"b = #{{params[:id]}}\")"):
        assert routed(guarded(tmp_path, check)) != [], check


def test_the_guard_holds_only_on_the_path_that_halts(tmp_path):
    check = "if params[:strict]\n      head :no unless params[:id] =~ /\\A\\d+\\z/\n    end"
    assert routed(guarded(tmp_path, check)) == [("sql", True, "posts_controller.rb", 4)]    # asked about: not certain


# -- route constraints ----------------------------------------------------------------------------------------------

def constrained(tmp_path, route, body="    " + SINK % "params[:id]"):
    return rails(tmp_path, controller(body), route=route)[1]


def test_a_complete_route_constraint_makes_the_path_parameter_safe(tmp_path):
    to = 'to: "posts#show"'
    for route in (f'  get "posts/:id", {to}, constraints: {{ id: /\\d+/ }}',
                  f'  get "posts/:id", {to}, id: /[a-z0-9_-]+/',
                  f'  constraints(id: /\\d+/) do\n    get "posts/:id", {to}\n  end'):
        assert routed(constrained(tmp_path, route)) == [], route


def test_an_incomplete_route_constraint_does_not(tmp_path):
    to = 'to: "posts#show"'
    for route in (f'  get "posts/:id", {to}', f'  get "posts/:id", {to}, constraints: {{ id: /\\d+.*/ }}',
                  f'  get "posts/:id", {to}, constraints: {{ id: /\\d+|.+/ }}',
                  f'  get "posts(/:id)", {to}, constraints: {{ id: /\\d+/ }}',
                  f'  get "posts/:key", {to}, constraints: {{ id: /\\d+/ }}',
                  f'  get "posts/:id", {to}, constraints: {{ id: /\\d+/ }}\n  get "p/:id", {to}'):
        assert firm(constrained(tmp_path, route)) != [], route


def test_a_constraint_is_void_when_the_run_writes_params(tmp_path):
    route = '  get "posts/:id", to: "posts#show", constraints: { id: /\\d+/ }'
    for write in ("params[:id] = request.headers['X']", "params.merge!(id: request.headers['X'])"):
        body = "    " + write + "\n    " + SINK % "params[:id]"
        assert routed(constrained(tmp_path, route, body)) != [], write


# -- request data ---------------------------------------------------------------------------------------------------

def test_forms_of_request_data(tmp_path):
    for read in ("params.expect(:q)", "params.require(:p).permit(:q)[:q]", "params.fetch(:q)", "params.dig(:a, :b)",
                 "params.to_unsafe_h[:q]", "request.headers['X']", "request.body.read", "request.path_info",
                 "request.query_string", "request.host", "request.remote_ip", "cookies[:c]",
                 "params[:file].original_filename", "request.env['HTTP_X']"):
        _, results, _ = rails(tmp_path, controller("    " + SINK % read))
        assert len(routed(results)) == 1, read


def test_weak_request_data_is_review(tmp_path):
    for read in ("request.host", "request.remote_ip", "request.ip"):
        _, results, _ = rails(tmp_path, controller("    " + SINK % read))
        assert [h[1] for h in routed(results)] == [True], read


def test_signed_and_encrypted_cookies_are_never_firm(tmp_path):
    for read in ("cookies.signed[:c]", "cookies.encrypted[:c]", "cookies.permanent.signed[:c]",
                 "request.cookie_jar.signed[:c]", "cookies.signed.fetch(:c)"):
        _, results, _ = rails(tmp_path, controller("    " + SINK % read))
        assert [h[1] for h in routed(results)] == [True], read


# -- Sinatra --------------------------------------------------------------------------------------------------------

def sinatra(tmp_path, body, **kw):
    return scan(tmp_path, {"app.rb": f"require 'sinatra/base'\nclass App < Sinatra::Base\n{body}\nend\n"},
                fws=("sinatra",), **kw)


def test_sinatra_filters_helpers_and_route(tmp_path):
    _, results, unreached = sinatra(tmp_path, (
        "  helpers do\n    def term\n      params[:q]\n    end\n  end\n"
        "  before do\n    @a = params[:a]\n  end\n"
        "  before '/other/*' do\n    @a = 'x'\n  end\n"
        "  after do\n    " + SINK % "@b" + "\n  end\n"
        "  get '/s' do\n    @b = term\n    " + SINK % "@a" + "\n  end"))
    assert sorted(h.origin.detail for r in results for h in r.hits) == ["params[:a]", "params[:q]"]
    assert firm(results) and unreached == []


def test_sinatra_before_filter_that_halts_guards(tmp_path):
    _, results, unreached = sinatra(tmp_path, (
        "  before do\n    halt 400 unless params[:id] =~ /\\A\\d+\\z/\n  end\n"
        "  get '/s' do\n    " + SINK % "params[:id]" + "\n  end"))
    assert routed(results) == [] and unreached == []


def test_sinatra_captures_and_splats(tmp_path):
    _, results, _ = sinatra(tmp_path, (
        "  get '/a/:name/*' do |n, rest|\n    " + SINK % "n" + "\n    " + SINK % "rest" + "\n  end"))
    assert [h.origin.detail for r in results for h in r.hits] == ["params[:name]", "params[:splat]"]
    assert len(firm(results)) == 2


def test_sinatra_regex_captures(tmp_path):
    _, results, _ = sinatra(tmp_path, (
        "  get %r{/a/(\\d+)/(.+)} do |n, rest|\n    " + SINK % "n" + "\n    " + SINK % "rest" + "\n  end"))
    assert [h.origin.detail for r in results for h in r.hits] == ["params[:captures]"]
    assert lines(results) == [5]


# -- Grape ----------------------------------------------------------------------------------------------------------

def grape(tmp_path, body, **kw):
    return scan(tmp_path, {"api.rb": f"class Api < Grape::API\n{body}\nend\n"}, fws=("grape",), **kw)


def test_grape_filters_helpers_and_declared(tmp_path):
    _, results, unreached = grape(tmp_path, (
        "  helpers do\n    def term\n      params[:q]\n    end\n  end\n"
        "  before do\n    @a = params[:a]\n  end\n"
        "  after do\n    " + SINK % "@b" + "\n  end\n"
        "  get '/s' do\n    @b = term\n    " + SINK % "@a" + "\n    " + SINK % "declared(params)[:d]" + "\n  end"))
    assert sorted(h.origin.detail for r in results for h in r.hits) == ["declared(params)[:d]", "params[:a]",
                                                                        "params[:q]"]
    assert unreached == []


TYPED = ("  helpers do\n    def pick\n      " + SINK % "params[:n]" + "\n    end\n  end\n"
         "  params do\n    requires :n, type: %s\n    optional :s, type: String\n  end\n"
         "  get '/s' do\n    pick\n    " + SINK % "params['n']" + "\n    " + SINK % "declared(params)[:n]"
         + "\n    " + SINK % "params[:s]" + "\n  end")


def test_grape_typed_parameters_are_clean(tmp_path):
    for kind in ("Integer", "Float", "Date", "Grape::API::Boolean"):
        _, results, unreached = grape(tmp_path, TYPED % kind)
        assert [h.origin.detail for r in results for h in r.hits] == ["params[:s]"], kind
        assert unreached == []


def test_grape_untyped_or_string_parameters_are_not(tmp_path):
    for kind in ("String", "Array[String]", "Object"):
        _, results, _ = grape(tmp_path, TYPED % kind)
        assert len(routed(results)) == 4, kind


def test_grape_rescued_validation_errors_void_the_types(tmp_path):
    rescued = "  rescue_from Grape::Exceptions::ValidationErrors do |e|\n    %s\n  end\n"
    _, results, _ = grape(tmp_path, rescued % "log(e)" + TYPED % "Integer")
    assert len(routed(results)) == 4
    _, results, _ = grape(tmp_path, rescued % "error!(e, 400)" + TYPED % "Integer")
    assert len(routed(results)) == 1


# -- what no route reaches ------------------------------------------------------------------------------------------

def test_an_unrouted_controller_method_is_reported(tmp_path):
    for route in ('  get "x", to: proc { [200, {}, []] }', "", '  get "posts/other", to: "posts#other"'):
        _, results, unreached = rails(tmp_path, controller("    " + SINK % "params[:q]"), route=route)
        assert routed(results) == [] and of(unreached) == [("sql", False, "posts_controller.rb", 4)], route


def test_a_job_that_reads_params_is_review(tmp_path):
    job = "class CleanJob\n  def perform\n    " + SINK % "params[:q]" + "\n  end\nend\n"
    _, _, unreached = rails(tmp_path, controller(""), {"app/jobs/clean_job.rb": job})
    assert of(unreached) == [("sql", True, "clean_job.rb", 3)]


def test_dangerous_calls_nothing_reaches_are_counted_not_reported(tmp_path):
    job = ("class CleanJob\n  def perform(a, b)\n    " + SINK % "a" + "\n    system(b)\n  end\nend\n")
    lib = ('class Tool\n  def run(x)\n    system(x)\n  end\n  def fixed\n    system("ls")\n  end\nend\n')
    project, _, unreached = rails(tmp_path, controller(""), {"app/jobs/clean_job.rb": job, "lib/tool.rb": lib})
    assert unreached == []
    notes = [g for g in gaps(project) if "no entry point" in g]
    assert len(notes) == 1 and "3 dangerous call" in notes[0] and "2 method" in notes[0]


def test_data_sent_to_a_job_is_followed(tmp_path):
    job = "class CleanJob\n  include Sidekiq::Job\n  def perform(a, b = nil)\n    " + SINK % "a" + "\n  end\nend\n"
    for call in ("CleanJob.perform_later(params[:q])", "CleanJob.perform_async(params[:q])",
                 "CleanJob.perform_now(params[:q])", "CleanJob.perform_in(5, params[:q])",
                 "CleanJob.set(wait: 1).perform_later(params[:q])"):
        project, results, unreached = rails(tmp_path, controller("    " + call), {"app/jobs/clean_job.rb": job})
        assert routed(results) == [("sql", False, "clean_job.rb", 4)], call
        assert unreached == [] and not any("no entry point" in g for g in gaps(project)), call


def test_fixed_data_sent_to_a_job_is_clean(tmp_path):
    job = "class CleanJob\n  def perform(a)\n    " + SINK % "a" + "\n  end\nend\n"
    _, results, _ = rails(tmp_path, controller("    CleanJob.perform_later('x')"), {"app/jobs/clean_job.rb": job})
    assert routed(results) == []


def test_no_hit_is_reported_by_both_passes(tmp_path):
    ctl = controller("    Finder.run(params[:q])", extra="  def other\n    Finder.run(params[:r])\n  end")
    finder = "class Finder\n  def self.run(q)\n    " + SINK % "q" + "\n  end\nend\n"
    _, results, unreached = rails(tmp_path, ctl, {"app/services/finder.rb": finder})
    assert routed(results) == [("sql", False, "finder.rb", 3)]
    assert unreached == []


def test_class_bodies_and_top_level_code(tmp_path):
    _, _, unreached = rails(tmp_path, controller(""), {
        "lib/boot.rb": "system(ENV['X'])\nsystem(params[:c])\n"})
    assert of(unreached) == [("cmd", True, "boot.rb", 2)]


def test_views_and_rake_files_get_one_note_each(tmp_path):
    project, _, _ = rails(tmp_path, controller(""), {
        "app/views/posts/show.html.erb": "<%= 1 %>\n", "app/views/posts/index.html.erb": "x\n",
        "lib/tasks/a.rake": "task :a do\nend\n"})
    assert len([g for g in gaps(project) if "view template" in g and "2 " in g]) == 1
    assert len([g for g in gaps(project) if "rake" in g and "1 " in g]) == 1


def test_routes_without_an_action_get_one_note(tmp_path):
    route = '  get "a", to: "nope#a"\n  get "b", to: "nope#b"'
    project, _, _ = rails(tmp_path, controller(""), route=route)
    notes = [g for g in gaps(project) if "without a found action" in g]
    assert len(notes) == 1 and "2 route" in notes[0]


# -- cost -----------------------------------------------------------------------------------------------------------

def test_identical_runs_are_evaluated_once(tmp_path):
    route = "\n".join(f'  get "p{i}", to: "posts#show"' for i in range(20))
    project, results, _ = rails(tmp_path, controller("    " + SINK % "params[:q]"), route=route)
    assert len(results) == 20 and len(routed(results)) == 1
    assert project.cache["rb_taint_evaluated"] == 1
    assert len({id(r.hits) for r in results}) == 1


def test_many_routes_with_callbacks_share_bodies(tmp_path):
    route = "\n".join(f'  get "p{i}", to: "posts#show"' for i in range(300))
    project, results, _ = rails(tmp_path, controller(
        "    " + SINK % "@q", head="  before_action :load", extra="  def load\n    @q = params[:q]\n  end"),
        route=route)
    assert project.cache["rb_taint_evaluated"] == 1
    assert len({id(b) for r in results for b in r.run.bodies}) == 2


def test_the_time_budget_keeps_what_was_found(tmp_path):
    ctl = ("class PostsController < ApplicationController\n  def show\n    " + SINK % "params[:q]"
           + "\n  end\n  def index\n    " + SINK % "params[:r]" + "\n  end\n"
           + "  def other\n    " + SINK % "params[:s]" + "\n  end\nend\n")
    ticks = iter([0, 1] + [1000] * 1000)
    route = '  get "posts/show", to: "posts#show"\n  get "posts", to: "posts#index"'
    project, results, unreached = rails(tmp_path, ctl, route=route, clock=lambda: next(ticks))
    assert [r.complete for r in results] == [True, False]
    assert len(routed(results)) == 1 and unreached == []
    notes = [g for g in gaps(project) if "time budget" in g and "not analyzed" in g]
    assert len(notes) == 1 and "1 route(s) and 2 method(s)" in notes[0]


def test_one_failed_run_does_not_lose_the_others(tmp_path, monkeypatch):
    from languages.ruby.engine import entries
    real = entries.evaluate

    def boom(stmts, frame, env):
        if any(s.line == 3 for s in stmts):
            raise RuntimeError("x")
        return real(stmts, frame, env)

    monkeypatch.setattr(entries, "evaluate", boom)
    ctl = ("class PostsController < ApplicationController\n  def show\n    1\n  end\n  def index\n    "
           + SINK % "params[:r]" + "\n  end\nend\n")
    route = '  get "posts/show", to: "posts#show"\n  get "posts", to: "posts#index"'
    project, results, _ = rails(tmp_path, ctl, route=route)
    assert [r.complete for r in results] == [False, True]
    assert lines(results) == [6]
    assert any("taint analysis failed" in g for g in gaps(project))


# -- shapes that must not lose a flow or claim too much ---------------------------------------------------------------

def test_a_callback_of_a_skipped_or_excluded_action_is_still_looked_at(tmp_path):
    ctl = controller("", head="  before_action :load, only: :index", extra="  def load\n    " + SINK % "params[:q]"
                     + "\n  end")
    _, results, unreached = rails(tmp_path, ctl)
    assert routed(results) == [] and [h[:2] for h in of(unreached)] == [("sql", False)]


def test_a_rescue_from_handler_is_looked_at(tmp_path):
    ctl = controller("", head="  rescue_from StandardError do\n    " + SINK % "params[:q]" + "\n  end")
    _, _, unreached = rails(tmp_path, ctl)
    assert [h[0] for h in of(unreached)] == ["sql"]


def test_the_callback_condition_does_not_make_the_guard_certain(tmp_path):
    ctl = controller("    " + SINK % "params[:id]", head="  before_action :check, if: :strict?",
                     extra=CHECK % "head :no unless params[:id] =~ /\\A\\d+\\z/")
    _, results, _ = rails(tmp_path, ctl)
    assert routed(results) == [("sql", True, "posts_controller.rb", 4)]


def test_an_unread_callback_after_a_guard_voids_it(tmp_path):
    ctl = controller("    " + SINK % "params[:id]",
                     head="  before_action :check\n  before_action :from_a_gem",
                     extra=CHECK % "head :no unless params[:id] =~ /\\A\\d+\\z/")
    _, results, _ = rails(tmp_path, ctl)
    assert lines(results) == [5]


def test_two_controllers_sharing_an_inherited_action_are_both_run(tmp_path):
    files = {"app/controllers/base_controller.rb":
             "class BaseController < ApplicationController\n  def show\n    " + SINK % "@q" + "\n  end\nend\n",
             "app/controllers/a_controller.rb": "class AController < BaseController\nend\n",
             "app/controllers/b_controller.rb":
             "class BController < BaseController\n  before_action { @q = params[:q] }\nend\n"}
    _, results, _ = scan(tmp_path, {"config/routes.rb": routes(
        '  get "a", to: "a#show"\n  get "b", to: "b#show"'), **files})
    assert [len(r.hits) for r in results] == [0, 1]


def test_a_mounted_grape_api_is_run(tmp_path):
    files = {"config/routes.rb": routes('  mount Api => "/api"'),
             "app/api/api.rb": "class Api < Grape::API\n  get '/s' do\n    " + SINK % "params[:q]" + "\n  end\nend\n"}
    _, results, unreached = scan(tmp_path, files, fws=("rails", "grape"))
    assert routed(results) == [("sql", False, "api.rb", 3)] and unreached == []


def test_classic_sinatra_is_run_once(tmp_path):
    body = ("require 'sinatra'\nhelpers do\n  def term\n    params[:q]\n  end\nend\n"
            "get '/s' do\n  " + SINK % "term" + "\nend\n")
    _, results, unreached = scan(tmp_path, {"app.rb": body}, fws=("sinatra",))
    assert len(routed(results)) == 1 and unreached == []


def test_a_job_argument_sent_from_a_callback_and_a_service(tmp_path):
    job = "class CleanJob\n  def perform(a)\n    " + SINK % "a" + "\n  end\nend\n"
    svc = "class Sender\n  def self.go(x)\n    CleanJob.perform_later(x)\n  end\nend\n"
    _, results, _ = rails(tmp_path, controller("    Sender.go(params[:q])"),
                          {"app/jobs/clean_job.rb": job, "app/services/sender.rb": svc})
    assert routed(results) == [("sql", False, "clean_job.rb", 3)]


def test_yield_in_a_guard_branch(tmp_path):
    wrap = ("  def wrap\n    if params[:id] =~ /\\A\\d+\\z/\n      yield\n    else\n      head :no\n    end\n  end")
    ctl = controller("    " + SINK % "params[:id]", head="  around_action :wrap", extra=wrap)
    _, results, _ = rails(tmp_path, ctl)
    assert firm(results) == []


def test_a_block_around_callback(tmp_path):
    ctl = controller("    " + SINK % "@a", head=(
        "  around_action do |c, action|\n    @a = params[:a]\n    action.call\n    " + SINK % "@b" + "\n  end"),
        extra="")
    ctl = ctl.replace("  def show\n", "  def show\n    @b = params[:b]\n")
    _, results, _ = rails(tmp_path, ctl)
    assert [h.origin.detail for r in results for h in r.hits] == ["params[:a]", "params[:b]"]


def test_the_body_cache_keeps_the_object_it_is_keyed_by():
    """An id can be given to a new object once the old one is gone: the cache must not answer for the old one."""
    from types import SimpleNamespace

    from languages.ruby.engine.entry_builders import _cached
    project = SimpleNamespace(cache={})
    answers = [_cached(project, [i], ("writes",), lambda i=i: i) for i in range(200)]      # each list is a temporary
    assert answers == list(range(200))
    held = ["x"]
    assert _cached(project, held, ("k",), lambda: 1) == 1 and _cached(project, held, ("k",), lambda: 2) == 1
    assert _cached(project, held, ("other",), lambda: 2) == 2


def test_a_constraint_is_void_when_a_controller_method_writes_params(tmp_path):
    route = '  get "posts/:id", to: "posts#show", constraints: { id: /\\d+/ }'
    for extra in ("  def pick\n    params[:id] = params[:raw]\n  end",
                  "  private\n  def pick\n    params.merge!(id: params[:raw])\n  end"):
        _, results, _ = rails(tmp_path, controller("    pick\n    " + SINK % "params[:id]", extra=extra), route=route)
        assert routed(results) != [], extra


def test_a_constraint_is_void_when_an_inherited_method_writes_params(tmp_path):
    files = {"app/controllers/application_controller.rb":
             "class ApplicationController < ActionController::Base\n  def pick\n    params[:id] = params[:raw]\n"
             "  end\nend\n"}
    _, results, _ = rails(tmp_path, controller("    pick\n    " + SINK % "params[:id]"), files,
                          route='  get "posts/:id", to: "posts#show", constraints: { id: /\\d+/ }')
    assert routed(results) != []


def test_a_guard_on_an_ivar_in_a_halting_callback_reaches_the_action(tmp_path):
    check = "@n = params[:n]\n    redirect_to root_path unless @n =~ /\\A\\d+\\z/"
    ctl = controller("    " + SINK % "@n", head="  before_action :check", extra=CHECK % check)
    _, results, _ = rails(tmp_path, ctl)
    assert routed(results) == []


def test_grape_route_param_types(tmp_path):
    body = "  route_param :id%s do\n    get do\n      " + SINK % "params[:id]" + "\n    end\n  end"
    _, results, _ = grape(tmp_path, body % ", type: Integer")
    assert routed(results) == []
    _, results, _ = grape(tmp_path, body % "")
    assert len(routed(results)) == 1


def test_sinks_in_the_rescue_and_ensure_of_an_around_callback(tmp_path):
    wrap = ("  def wrap\n    begin\n      value = yield\n    rescue StandardError\n      " + SINK % "params[:a]"
            + "\n    ensure\n      " + SINK % "@q" + "\n    end\n    value\n  end")
    _, results, _ = rails(tmp_path, controller("    @q = params[:q]", head="  around_action :wrap", extra=wrap))
    assert sorted({h.origin.detail for r in results for h in r.hits}) == ["params[:a]", "params[:q]"]
