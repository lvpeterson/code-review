"""Records in loops, common names, and what may have rejected or left before a sink."""
import pytest

from test_rb_flow2 import CMD, REDIR, ROUTES, SCHEMA, XSS, of, quiet, review, run

LOG = "RB-LOG-003"
MODEL = """class User < ApplicationRecord
  has_many :posts
  scope :active, -> { where(a: 1) }
  def full
    "#{first} #{last}"
  end
  def name
    "#{first} #{last}"
  end
end
"""
FILES = {"db/schema.rb": SCHEMA.replace('create_table "posts" do |t|', 'create_table "users" do |t|'),
         "app/models/user.rb": MODEL,
         "app/models/post.rb": "class Post < ApplicationRecord\nend\n",
         "app/models/team.rb": "class Team < ApplicationRecord\n  has_many :users\nend\n"}
HELPER = {"extra": "  private\n  def users\n    @users ||= User.where(a: 1)\n  end\n  def listed\n    User.all.to_a\n  end"}

LOOPS = [
    "User.find_each", "User.each", "User.where.not(a: 1).find_each", "User.all.to_a.each", "User.all.sort_by { |a| a.id }.each",
    "User.all.map", "User.find_each.map", "User.active.find_each", "policy_scope(User).each",
    "policy_scope(User).find_each", "User.accessible_by(current_ability).find_each",
    "current_account.users.each", "users.each", "listed.each", "Rails.cache.fetch('u') { User.all.to_a }.each",
    "User.page(params[:p]).each", "User.all.each_with_index", "[User.first, User.last].compact.each",
    "User.where(a: 1).order(:id).to_a.reverse.each",
]


def block(loop, use, var="x"):
    return f"    {loop} {{ |{var}| {use} }}"


@pytest.mark.parametrize("name", ["title", "name", "full"])
@pytest.mark.parametrize("loop", LOOPS)
def test_a_loop_over_records_gives_records(tmp_path, loop, name):
    found = review(tmp_path, block(loop, f'system("ls #{{x.{name}}}")'), CMD, FILES, **HELPER)
    assert "stored data" in found.description or "params" in loop, found.description


SHAPES = [
    "    User.find_in_batches { |g| g.each { |x| system(x.name) } }",
    "    User.in_batches.each_record { |x| system(x.name) }",
    "    User.in_batches { |g| g.each { |x| system(x.name) } }",
    "    User.all.each_slice(10) { |g| g.each { |x| system(x.name) } }",
    "    User.all.group_by(&:team_id).each { |k, v| v.each { |x| system(x.name) } }",
    "    for x in User.all\n      system(x.name)\n    end",
    "    for x in User.all\n      system(x.title)\n    end",
    "    User.where.not(a: 1).find_each { system(it.name) }",
    "    system(User.all.map(&:name).join)",
    "    system(User.all.map(&:title).join)",
    "    rows = User.all.to_a\n    rows.each { |x| system(x.name) }",
    "    go(User.all.to_a)",
    "    User.all.to_a.first.then { |x| system(x.name) }",
    "    system(current_user.name)",
    "    system(current_user.title)",
]


@pytest.mark.parametrize("code", SHAPES)
def test_other_shapes_of_a_record(tmp_path, code):
    extra = "  private\n  def go(list)\n    list.each { |x| system(x.name) }\n  end" if "go(" in code else ""
    review(tmp_path, code, CMD, FILES, extra=extra)


@pytest.mark.parametrize("body", [
    "def name\n    \"#{self[:first]} #{attributes['last']}\"\n  end", "def name\n    super.presence || 'none'\n  end",
    "def name = self[:name]",
])
def test_other_computed_names(tmp_path, body):
    files = {**FILES, "app/models/user.rb": f"class User < ApplicationRecord\n  {body}\nend\n"}
    review(tmp_path, block("User.find_each", "system(x.name)"), CMD, files)


def test_a_job_that_loops(tmp_path):
    files = {**FILES, "app/jobs/j_job.rb": "class JJob < ApplicationJob\n  def perform\n"
                                           "    User.find_each { |x| system(x.name) }\n  end\nend\n"}
    assert [f.confidence for f in of(tmp_path, "    JJob.perform_later", CMD, files)] == ["REVIEW"]


QUIET = [
    "system(x.id)", "system(\"ls #{x.id}\")", "system(x.size)", "system(x.created_at)", "Rails.logger.info(x.title)",
    "Rails.logger.info(\"u #{x.name}\")", "redirect_to x", "redirect_to user_path(x)", "link_to 'go', x",
    "link_to 'go', edit_user_path(x)", "Post.where(user: x)", "Post.where(user_id: x.id)", "render x",
]


@pytest.mark.parametrize("use", QUIET)
def test_the_limits_of_a_record_in_a_loop(tmp_path, use):
    schema = FILES["db/schema.rb"].replace('t.integer "size"', 't.integer "size"\n    t.datetime "created_at"')
    quiet(tmp_path, block("User.find_each", use), {**FILES, "db/schema.rb": schema}, route=ROUTES)


@pytest.mark.parametrize("use", [
    "redirect_to current_user", "redirect_to user_path(current_user)", "link_to 'me', current_user",
    "Rails.logger.info(current_user.title)", "system(current_user.id)", "Post.where(user: current_user)",
])
def test_the_limits_of_the_current_user(tmp_path, use):
    quiet(tmp_path, "    " + use, FILES, route=ROUTES)


@pytest.mark.parametrize("code", [
    "    User.column_names.each { |c| system(c) }", "    User.count.times { |i| system(i) }",
    "    ['a'].each { |x| system(x.title) }", "    User.all.map(&:id).each { |x| system(x) }",
])
def test_what_is_no_record(tmp_path, code):
    quiet(tmp_path, code, FILES)


# -- 2: a common name is skipped only for what is provably no record of that model ----------------------------------------

NAMED = {"db/schema.rb": SCHEMA, "app/models/post.rb":
         "class Post < ApplicationRecord\n  def name\n    title\n  end\n  def path\n    url\n  end\nend\n"}


@pytest.mark.parametrize("use", [
    "system(thing.name)", "system(queue.name)", "@tools.each { |t| system(t.name) }", "system(event.name)",
    "items.each { |i| system(i.name) }", "system(@box.fetch(:a).name)", "system(load_it(1).name)",
])
def test_a_common_name_on_an_object_that_may_be_the_record_is_followed(tmp_path, use):
    review(tmp_path, "    " + use, CMD, NAMED)


@pytest.mark.parametrize("use", [
    "system(Post.arel_table.name)", "system(Post.arel_table[:a].name)", "system(job.name)", "system(self.class.name)",
    "system(@thing.class.name)", "system(Sidekiq::Queue.new.name)", "Post.columns.each { |c| system(c.name) }",
    "Post.reflect_on_all_associations.each { |r| system(r.name) }", "system(Post.column_for_attribute(:x).name)",
    "Post.reflections.values.each { |r| system(r.name) }",
    "ActiveSupport::Notifications.subscribe('a') { |event| system(event.name) }",
    "system(ActiveSupport::Notifications::Event.new(1, 2).name)",
])
def test_a_common_name_on_what_is_provably_something_else_is_not(tmp_path, use):
    quiet(tmp_path, "    " + use, NAMED)


def test_an_event_name_in_a_subscriber(tmp_path):
    files = {**NAMED, "app/subscribers/a_subscriber.rb": "class ASubscriber < ActiveSupport::LogSubscriber\n"
                                                         "  def go(event)\n    system(event.name)\n  end\nend\n"}
    quiet(tmp_path, "    ASubscriber.new.go(1)", files)


def test_a_job_that_is_a_model_is_followed(tmp_path):
    files = {"db/schema.rb": SCHEMA.replace('"posts"', '"jobs"'),
             "app/models/job.rb": "class Job < ApplicationRecord\n  def name\n    title\n  end\nend\n"}
    review(tmp_path, "    system(job.name)", CMD, files)


# -- 3: a value handed to what may reject it, and a call that leaves outside development ----------------------------------

def private(body, head=""):
    return {"head": head, "extra": f"  private\n  {body}"}


USE = '    system("ls #{params[:q]}")'
REJECTS = [
    "r = reject_bad(params[:q])", "r = Rules.run(params[:q])", "r = verify!(params[:q])", "@r = Search.call(params)",
    "r = reject_bad(value: params[:q])", "x = 1 if reject_bad(params[:q])", "r = self.screen(params[:q])",
]


@pytest.mark.parametrize("use", REJECTS)
def test_a_value_handed_to_an_unknown_call_that_may_reject_it(tmp_path, use):
    review(tmp_path, f"    {use}\n{USE}", CMD)


@pytest.mark.parametrize("body", [
    "def screen(v)\n    raise 'no' unless v =~ /a/\n    v\n  end", "def screen(v)\n    head(400) if v.size > 3\n    v\n  end",
    "def screen(v)\n    deny(v)\n  end", "def screen(v)\n    v.gsub!('a', '')\n    v\n  end",
    "def screen(v)\n    redirect_to '/' unless v == 'a'\n    v\n  end", "def screen(v)\n    Gate.open(v)\n  end",
    "def screen(v)\n    inner(v)\n  end\n  def inner(v)\n    raise 'no' if v\n    v\n  end",
])
def test_a_project_method_that_may_reject_it(tmp_path, body):
    review(tmp_path, f"    r = screen(params[:q])\n{USE}", CMD, **private(body))


HARMLESS = [
    "logger.info(params[:q])", "Rails.logger.info(params[:q])", "n = Post.count", "p = Post.find(params[:id])",
    "p = Post.find(params[:q])", "x = params[:q].to_s", "x = File.basename(params[:q])", "x = t('.a', name: params[:q])",
    "p = Post.new(title: params[:q])", "x = keep(params[:q])", "x = both(params[:q])", "s = Post.where(title: params[:q])",
    "x = CGI.escape(params[:q])", "x = h(params[:q])", "x = posts_path(q: params[:q])",
]


@pytest.mark.parametrize("use", HARMLESS)
def test_after_harmless_calls_a_plain_use_stays_certain(tmp_path, use):
    body = ("def keep(v)\n    v.to_s.strip\n  end\n  def both(v)\n    Rails.logger.info(v)\n    keep(v)\n  end")
    found = of(tmp_path, f"    {use}\n{USE}", CMD, {"app/models/post.rb": "class Post < ApplicationRecord\nend\n"},
               **private(body))
    assert [f.confidence for f in found] == [None], use


LEAVES = [
    "raise 'no' unless Rails.env.development?", "head(404) unless Rails.env.local?\n    return",
    "return head(404) unless Rails.env.test?", "redirect_to('/') and return if Rails.env.production?",
]


@pytest.mark.parametrize("body", [
    "raise 'no' unless Rails.env.development?", "head 404 unless Rails.env.local?", "redirect_to '/' if Rails.env.production?",
])
def test_after_a_call_that_leaves_in_production_nothing_is_certain(tmp_path, body):
    kw = private(f"def dev_only\n    {body}\n  end")
    review(tmp_path, f"    dev_only\n{USE}", CMD, **kw)
    review(tmp_path / "b", f"    x = dev_only\n{USE}", CMD, **kw)


@pytest.mark.parametrize("body", [
    "head 404 unless Rails.env.production?", "@x = 1", "raise 'no' if params[:x]",
])
def test_after_a_call_that_production_passes_it_stays_certain(tmp_path, body):
    found = of(tmp_path, f"    dev_only\n{USE}", CMD, **private(f"def dev_only\n    {body}\n  end"))
    assert [f.confidence for f in found] == [None], body


# -- 4: def_delegators ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("macro", ["def_delegators :runner, :run_it", "def_delegator :runner, :run_it"])
def test_a_delegated_bare_call_is_followed(tmp_path, macro):
    files = {"app/services/runner.rb": "class Runner\n  def run_it(x)\n    system(\"ls #{x}\")\n  end\nend\n"}
    found = of(tmp_path, "    run_it(params[:q])", CMD, files, head=f"  extend Forwardable\n  {macro}\n",
               extra="  private\n  def runner\n    Runner.new\n  end")
    assert any("params" in f.description for f in found), found


def test_a_method_added_to_every_object_is_reached_by_a_bare_call(tmp_path):
    files = {"lib/core_ext.rb": "class Object\n  def run_it(x)\n    system(\"ls #{x}\")\n  end\nend\n"}
    assert any("params" in f.description for f in of(tmp_path, "    run_it(params[:q])", CMD, files))


@pytest.mark.parametrize("sink", ["system(\"ls #{q}\")", "`ls #{q}`", "exec(q)", "send_file(q)"])
def test_a_method_that_only_runs_the_sink_is_no_check(tmp_path, sink):
    files = {"app/services/r.rb": f"class R\n  def call(q)\n    yield step(q)\n  end\n  private\n  def step(q)\n    {sink}\n  end\nend\n"}
    found = of(tmp_path, "    R.new.call(params[:q])", "RB-PATH-001" if "send_file" in sink else CMD, files)
    assert [f.confidence for f in found] == [None], sink
