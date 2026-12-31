"""Blind spots and noise of the second review round, each beside its neighbour."""
import pytest

from test_rb_rules_taint import SHOW, rails

CMD, SQL, XSS, REDIR, LINK, CODE, PATH, LOG = ("RB-INJ-002", "RB-INJ-001", "RB-XSS-001", "RB-REDIR-001", "RB-XSS-002",
                                               "RB-INJ-003", "RB-PATH-001", "RB-LOG-003")
SCHEMA = """ActiveRecord::Schema.define do
  create_table "posts" do |t|
    t.string "title"
    t.string "url"
    t.string "cmd"
    t.integer "size"
  end
end
"""


ROUTES = SHOW + "\n  resources :posts, :users, :repos"     # the names a quiet link uses


def post(body, extra=""):
    return {"db/schema.rb": SCHEMA, "app/models/post.rb": f"class Post < ApplicationRecord\n{extra}  {body}\nend\n"}


def run(tmp_path, code, files=None, **kw):
    return rails(tmp_path, code, files=files or {}, **kw)


def of(tmp_path, code, rule, files=None, **kw):
    return [f for f in run(tmp_path, code, files, **kw) if f.check_id == rule]


def review(tmp_path, code, rule, files=None, at_controller=False, **kw):
    found = [f for f in of(tmp_path, code, rule, files, **kw) if "controller" in f.file or not at_controller]
    assert [f.confidence for f in found] == ["REVIEW"], (code, [(f.check_id, f.confidence) for f in found])
    return found[0]


def quiet(tmp_path, code, files=None, **kw):
    assert [(f.check_id, f.description) for f in run(tmp_path, code, files, **kw)] == [], code


# -- 1: a column read through `[]`, `read_attribute`, `attributes` --------------------------------------------------------

READS = ["self[:title]", "self['title']", "read_attribute(:title)", "self.read_attribute('title')",
         "_read_attribute(:title)", "attributes['title']", "self.attributes['title']", "read_attribute(:title).to_s.strip",
         "self[:title] || '/'"]


@pytest.mark.parametrize("read", READS)
def test_a_column_read_is_the_column(tmp_path, read):
    files = post(f"def label\n    {read}\n  end")
    made = review(tmp_path, "    p = Post.new(title: params[:u])\n    system(\"ls #{p.label}\")", CMD, files)
    assert "params" in made.description, made.description
    review(tmp_path / "b", "    p = Post.find(params[:id])\n    redirect_to p.label", REDIR, files)
    for i, give in enumerate(("@post.update(title: params[:u])", "@post.assign_attributes(params[:post])",
                              "@post.title = params[:u]")):
        found = review(tmp_path / f"c{i}", f"    @post = Post.find(1)\n    {give}\n    system(\"ls #{{@post.label}}\")",
                       CMD, files)
        assert "params" in found.description, give


@pytest.mark.parametrize("read", ["self[:title]", "read_attribute(:title)", "attributes['title']", "title"])
def test_the_request_attributes_reach_every_sink(tmp_path, read):
    files = post(f"def label\n    {read}\n  end\n  def run_it\n    system({read})\n  end")
    made = "    p = Post.new(title: params[:u])\n"
    review(tmp_path, made + "    p.run_it", CMD, files)
    review(tmp_path / "b", made + "    Rails.logger.info(p.label)", LOG, files)
    review(tmp_path / "c", "    Post.where(id: params[:ids]).map(&:label).each { |x| system(x) }", CMD, files,
           at_controller=True)
    review(tmp_path / "d", "    p = Post.new(params.require(:post).permit(:title))\n    p.label.html_safe", XSS, files)


def test_a_column_read_inside_a_model_method_is_stored(tmp_path):
    for i, read in enumerate(("read_attribute(:cmd)", "self[:cmd]", "attributes['cmd']")):
        files = post(f"def go\n    system({read})\n  end", extra="  before_save :go\n")
        found = review(tmp_path / str(i), "    Post.create(cmd: params[:u])", CMD, files)
        assert "stored data" in found.description, found.description


def test_delegate_and_concern(tmp_path):
    files = {**post("include Labelled"),
             "app/models/concerns/labelled.rb": "module Labelled\n  def label\n    self[:title]\n  end\nend\n",
             "app/models/note.rb": "class Note < ApplicationRecord\n  belongs_to :post\n"
                                   "  delegate :label, to: :post\nend\n"}
    review(tmp_path, "    system(Post.find(params[:id]).label)", CMD, files)
    review(tmp_path / "b", "    system(Note.find(params[:id]).label)", CMD, files)
    review(tmp_path / "c", "    system(Post.new(title: params[:u]).label)", CMD, files)


@pytest.mark.parametrize("read", ["self[:size]", "read_attribute(:size)", "attributes['size']", "self[:id]"])
def test_a_column_without_text_stays_clean(tmp_path, read):
    quiet(tmp_path, "    system(\"ls #{Post.find(params[:id]).label}\")", post(f"def label\n    {read}\n  end"))


def test_an_unknown_column_is_any_column(tmp_path):
    review(tmp_path, "    system(Post.find(params[:id]).label(params[:k]))", CMD,
           post("def label(k)\n    self[k]\n  end"))


@pytest.mark.parametrize("read", ["@post[:title]", "@post.read_attribute(:title)", "@post.attributes['title']"])
def test_the_same_reads_from_outside(tmp_path, read):
    review(tmp_path, f"    @post = Post.find(params[:id])\n    system({read})", CMD, post("def x\n  end"))
    review(tmp_path / "b", f"    @post = Post.first\n    system({read})", CMD, post("def x\n  end"))


# -- 2: a link that starts "/" or with a scheme --------------------------------------------------------------------------

@pytest.mark.parametrize("target", [
    '"/#{params[:p]}/about"', "'/' + params[:p]", '"/%s" % params[:p]', '"https://a.com#{params[:p]}"',
    '"https://#{params[:p]}"', '"//cdn.example/#{params[:p]}"', '"http://a.com" + params[:p]',
])
def test_a_link_behind_a_slash_or_a_scheme_is_never_certain(tmp_path, target):
    for i, verb in enumerate(("link_to", "button_to")):
        review(tmp_path / str(i), f'    {verb} "x", {target}', LINK)


@pytest.mark.parametrize("target", ['"/docs/#{params[:p]}"', "'/a' + params[:p]", '"https://a.com/#{params[:p]}"'])
def test_a_link_into_a_fixed_path_is_quiet(tmp_path, target):
    quiet(tmp_path, f'    link_to "x", {target}')


def test_a_link_through_a_local_and_a_redirect(tmp_path):
    review(tmp_path, "    to = '/' + params[:p]\n    link_to 'x', to", LINK)
    assert [f.confidence for f in of(tmp_path / "b", "    redirect_to '/' + params[:p], allow_other_host: true", REDIR)] == [None]
    assert [f.confidence for f in of(tmp_path / "c", "    link_to 'x', params[:p]", LINK)] == [None]


# -- 3: code that a guard lets through only outside production -----------------------------------------------------------

GUARDS = [
    "return head(404) unless Rails.env.development?", "head(404) and return unless Rails.env.test?",
    "raise 'no' unless Rails.env.local?", "return redirect_to('/') if Rails.env.production?",
    "Rails.env.development? or return head(404)", "return head(404) unless Rails.env.development? || Rails.env.test?",
    "return head(404) unless Rails.env == 'development'", "return head(404) if Rails.env != 'development'",
    "unless Rails.env.development?\n      return head(404)\n    end",
    "if Rails.env.development?\n      x = 1\n    else\n      raise 'no'\n    end",
]


@pytest.mark.parametrize("guard", GUARDS)
def test_after_a_guard_that_leaves_in_production_nothing_is_certain(tmp_path, guard):
    review(tmp_path, f'    {guard}\n    system("ls #{{params[:q]}}")', CMD)


@pytest.mark.parametrize("guard", [
    "head 404 unless Rails.env.development?", "return head(404) unless Rails.env.production?",
    "return head(404) if Rails.env.development?", "return head(404) unless params[:x]",
    "if params[:x]\n      return head(404) unless Rails.env.development?\n    end",
])
def test_a_guard_that_production_passes_changes_nothing(tmp_path, guard):
    (f,) = of(tmp_path, f'    {guard}\n    system("ls #{{params[:q]}}")', CMD)
    assert f.confidence is None, guard


@pytest.mark.parametrize("body", [
    "head 404 unless Rails.env.development?", "return head(404) unless Rails.env.development?",
    "redirect_to '/' unless Rails.env.local?", "raise 'no' if Rails.env.production?",
    "unless Rails.env.development?\n      render plain: 'no', status: 404\n    end",
])
def test_a_before_action_that_halts_in_production(tmp_path, body):
    kw = {"head": "  before_action :dev_only\n", "extra": f"  private\n  def dev_only\n    {body}\n  end"}
    review(tmp_path, '    system("ls #{params[:q]}")', CMD, **kw)


@pytest.mark.parametrize("body", ["head 404 unless Rails.env.production?", "head 404 if params[:x]", "@x = 1"])
def test_a_before_action_that_production_passes(tmp_path, body):
    kw = {"head": "  before_action :dev_only\n", "extra": f"  private\n  def dev_only\n    {body}\n  end"}
    (f,) = of(tmp_path, '    system("ls #{params[:q]}")', CMD, **kw)
    assert f.confidence is None, body


# -- 4: cheap blind spots ------------------------------------------------------------------------------------------------

def private(body, head=""):
    return {"head": head, "extra": f"  private\n  {body}"}


def keeps(value, how="="):
    return private(f"def keep\n    session[:return_to] {how} {value}\n  end", "  before_action :keep\n")


@pytest.mark.parametrize("value", ["request.referer", "params[:r]", "request.url", "request.original_url"])
@pytest.mark.parametrize("read", ["session.delete(:return_to)", "session[:return_to]"])
def test_a_kept_address_comes_back(tmp_path, value, read):
    review(tmp_path, f"    redirect_to {read}", REDIR, **keeps(value))
    review(tmp_path / "b", f"    redirect_to {read} || root_path", REDIR, **keeps(value, "||="))


@pytest.mark.parametrize("value", ["request.fullpath", "request.path", "root_path"])
def test_an_own_path_kept_is_quiet(tmp_path, value):
    quiet(tmp_path, "    redirect_to session.delete(:return_to)", **keeps(value))


@pytest.mark.parametrize("target", [
    "posts_url(opts)", "posts_url(request.query_parameters)", "posts_url(request.query_parameters.merge(page: 2))",
    "url_for(opts)", "posts_url(params[:o].presence)", "posts_url(build_options)",
])
def test_a_url_helper_given_options_from_the_request(tmp_path, target):
    kw = private("def build_options\n    params[:o]\n  end")
    code = f"    opts = params[:o]\n    redirect_to {target}"
    review(tmp_path, code, REDIR, **kw)
    review(tmp_path / "b", f"    opts = params[:o]\n    link_to 'x', {target}", LINK, **kw)


@pytest.mark.parametrize("target", [
    "post_url(@post)", "post_url(params[:id])", "posts_url(page: params[:p])", "posts_path(opts)",
    "post_url(@post, anchor: params[:a])", "posts_url(q)", "url_for(@post)", "post_url(params[:id].to_i)",
])
def test_a_url_helper_given_ids_is_quiet(tmp_path, target):
    code = f"    @post = Post.find(params[:id])\n    opts = params[:o]\n    q = {{ page: params[:p] }}\n    redirect_to {target}"
    quiet(tmp_path, code, post("def x\n  end"), route=ROUTES)


@pytest.mark.parametrize("recv", ["helpers", "view_context"])
def test_a_helper_of_the_project_is_no_route(tmp_path, recv):
    files = {"app/helpers/posts_helper.rb": "module PostsHelper\n  def back_url\n    params[:back]\n  end\nend\n"}
    review(tmp_path, f"    redirect_to {recv}.back_url", REDIR, files)
    quiet(tmp_path / "b", f"    redirect_to {recv}.posts_path", files)


def test_a_reader_named_like_a_route(tmp_path):
    kw = private("attr_reader :return_url\n  def keep\n    @return_url = params[:r]\n  end", "  before_action :keep\n")
    review(tmp_path, "    redirect_to return_url", REDIR, **kw)
    assert of(tmp_path / "b", "    link_to 'x', return_url", LINK, **kw)
    quiet(tmp_path / "d", "    redirect_to posts_url")


def test_a_reader_of_a_module_named_like_a_route(tmp_path):
    files = {"app/controllers/concerns/returning.rb":
             "module Returning\n  attr_reader :return_url\n  def keep\n    @return_url = params[:r]\n  end\nend\n"}
    review(tmp_path, "    redirect_to return_url", REDIR, files,
           head="  include Returning\n  before_action :keep\n")


@pytest.mark.parametrize("cut", ["first(200)", "last(200)", "[0, 200]", "truncate(200)", "slice(0, 9)", "first(params[:n])"])
def test_a_part_of_a_string_is_still_it(tmp_path, cut):
    files = post("def x\n  end")
    review(tmp_path, f"    p = Post.find(params[:id])\n    redirect_to p.url.{cut}", REDIR, files)
    assert of(tmp_path / "c", f"    system(params[:q].{cut})", CMD)


def test_the_first_records_stay_records(tmp_path):
    quiet(tmp_path, "    redirect_to Post.where(id: params[:id]).first(2)", post("def x\n  end"))
    quiet(tmp_path / "b", "    @account = current_user\n    redirect_to @account.docs.first", post("def x\n  end"))


def test_url_for_a_column(tmp_path):
    files = post("def x\n  end")
    review(tmp_path, "    p = Post.find(params[:id])\n    redirect_to url_for(p.url)", REDIR, files)
    review(tmp_path / "b", "    p = Post.find(params[:id])\n    link_to 'x', url_for(p.url)", LINK, files)
    quiet(tmp_path / "c", "    p = Post.find(params[:id])\n    redirect_to url_for(p)", files)


@pytest.mark.parametrize("declared, certain", [
    ("values: { except: ['a'] }", True), ("values: { except_values: ['a'] }", True), ("values: ('a'..)", True),
    ("values: (..'z')", True), ("values: { value: ['a'], except: ['b'] }", True),
])
def test_a_deny_list_is_no_allow_list(tmp_path, declared, certain):
    body = f"  params do\n    requires :q, type: String, {declared}\n  end\n  get '/x' do\n    system(params[:q])\n  end"
    from test_rb_rules_taint import app
    found = [f for f in app(tmp_path, body, "grape") if f.check_id == CMD]
    assert len(found) == 1, declared
    if "value:" in declared or "except" in declared or ".." in declared:
        assert found[0].confidence == "REVIEW", declared


@pytest.mark.parametrize("declared", ["values: ['a', 'b']", "values: ('a'..'f')", "values: { value: ['a'] }"])
def test_a_written_list_is_an_allow_list(tmp_path, declared):
    body = f"  params do\n    requires :q, type: String, {declared}\n  end\n  get '/x' do\n    system(params[:q])\n  end"
    from test_rb_rules_taint import app
    assert [f for f in app(tmp_path, body, "grape") if f.check_id == CMD] == [], declared


GEMS = {"Gemfile": "gem 'rails'\ngem 'pg'\n"}


@pytest.mark.parametrize("setup, use", [
    ("set :db, PG.connect", "settings.db.exec"), ("$db = PG.connect", "$db.execute2"), ("", "database.exec"),
    ("POOL = ConnectionPool.new { PG.connect }", "POOL.with { |c| c.exec"), ("DB = Sequel.connect('x')", "DB <<"),
    ("database = SQLite3::Database.new('x')", "database.execute2"),
])
def test_a_database_client_under_another_name(tmp_path, setup, use):
    call = f'{use}("select #{{params[:q]}}")' if "{" not in use else f'{use}("select #{{params[:q]}}") }}'
    if use == "DB <<":
        call = 'DB << "delete #{params[:q]}"'
    files = {**GEMS, "config/initializers/db.rb": setup + "\n"}
    review(tmp_path, "    " + call, SQL, files)


@pytest.mark.parametrize("call", ['list << "a #{params[:q]}"', 'settings.names.exec("#{params[:q]}")',
                                  'items.with { |c| c.exec(params[:q]) }'])
def test_other_receivers_are_no_database(tmp_path, call):
    assert of(tmp_path, "    list = []\n    " + call, SQL, {"config/initializers/db.rb": "DB = Sequel.connect('x')\n"}) == []


@pytest.mark.parametrize("call", ["policy_scope(Post).search(params[:q])", "scoped(Post).search(params[:q])",
                                  "s = policy_scope(Post)\n    s.search(params[:q])"])
def test_a_class_method_on_an_unresolved_receiver_is_followed(tmp_path, call):
    files = post('def self.search(q)\n    where("title = \'#{q}\'")\n  end')
    review(tmp_path, "    " + call, SQL, files)


# -- 5: noise, each beside its neighbour ---------------------------------------------------------------------------------

def routes_module(body, include="  include Rails.application.routes.url_helpers\n  extend self\n"):
    return {**post("def x\n  end"), "app/lib/links.rb": f"module Links\n{include}  {body}\nend\n"}


@pytest.mark.parametrize("body", [
    "def title_path(post)\n    post_path(post, title: post.title)\n  end",
    "def title_path(post)\n    if post.title\n      post_path(post)\n    else\n      posts_path\n    end\n  end",
    "def title_path(post)\n    return posts_path unless post\n    short_path(post)\n  end\n  def short_path(p)\n    post_path(p)\n  end",
])
def test_a_helper_that_only_builds_routes_is_one(tmp_path, body):
    files = routes_module(body)
    quiet(tmp_path, "    redirect_to Links.title_path(Post.find(params[:id]))", files, route=ROUTES)
    quiet(tmp_path / "b", "    link_to 'x', Links.title_path(Post.find(params[:id]))", files, route=ROUTES)


@pytest.mark.parametrize("body", [
    "def title_path(post)\n    post.url\n  end", "def title_path(post)\n    \"#{post.title}/x\"\n  end",
    "def title_path(post)\n    return post.url if post.url\n    posts_path\n  end",
    "def title_path(post)\n    post_url(post, host: post.url)\n  end",
    "def title_path(post)\n    begin\n      posts_path\n    rescue\n      post.url\n    end\n  end",
    "def title_path(post)\n    post.url || posts_path\n  end",
    "def title_path(post)\n    super(post, title: post.title)\n  end",      # the route table names no `title_path`
])
def test_a_helper_that_builds_anything_else_stays(tmp_path, body):
    review(tmp_path, "    redirect_to Links.title_path(Post.find(params[:id]))", REDIR, routes_module(body))


@pytest.mark.parametrize("call", ["repo_path(params[:q])", "repo_path(Post.find(params[:id]))"])
def test_a_bare_call_does_not_reach_an_unrelated_class(tmp_path, call):
    files = post("def repo_path(x = nil)\n    url\n  end")
    found = review(tmp_path, f"    redirect_to {call}", REDIR, files, route=ROUTES)      # a name with two meanings
    assert "post.rb" not in found.description
    files = {"app/helpers/repos_helper.rb": "module ReposHelper\n  def repo_path(x)\n    x\n  end\nend\n"}
    assert of(tmp_path / "b", "    redirect_to repo_path(params[:q])", REDIR, files)


@pytest.mark.parametrize("body", [
    "if @user.update(permitted)\n      redirect_to @user\n    end",
    "@user = current_user\n    if @user.update(permitted)\n      redirect_to @user\n    else\n      render :edit\n    end",
    "if !@user.save\n      render :edit\n    else\n      redirect_to @user\n    end",
])
def test_the_saved_record_is_the_target(tmp_path, body):
    quiet(tmp_path, "    " + body, **private("def permitted\n    params.require(:user).permit(:name, :site)\n  end"))


def test_beside_the_saved_record(tmp_path):
    kw = private("def permitted\n    params.require(:user).permit(:name, :site)\n  end")
    review(tmp_path, "    if @user.update(permitted)\n      redirect_to @user.site\n    end", REDIR, **kw)
    assert of(tmp_path / "c", "    u = params[:u]\n    if u.save\n      redirect_to u\n    end", REDIR, **kw)


@pytest.mark.parametrize("use", [
    "Post.select(Post.find(params[:id]))", "Post.where(Post.where(title: params[:q]))",
    "s = Post.where(title: params[:q])\n    Post.from(s, :v)",
])
def test_a_relation_is_no_text(tmp_path, use):
    assert of(tmp_path, "    " + use, SQL, post("def x\n  end")) == [], use


@pytest.mark.parametrize("use", [
    "Post.where(Post.find(params[:id]).title)",
    "s = Post.where(title: params[:q])\n    Post.where(\"x = #{s.pluck(:title).first}\")",
])
def test_a_text_column_in_sql_stays(tmp_path, use):
    assert of(tmp_path, "    " + use, SQL, post("def x\n  end")), use


NAMED = post("def name\n    title\n  end\n  def path\n    url\n  end")


@pytest.mark.parametrize("use", [
    "system(Post.arel_table.name)", "system(job.name)", "system(Sidekiq::Queue.new.name)",
])
def test_a_common_name_on_an_unknown_object_is_not_a_model_column(tmp_path, use):
    quiet(tmp_path, "    " + use, NAMED)


@pytest.mark.parametrize("use", [
    "record = current_user.posts.first\n    system(record.name)", "system(Post.find(params[:id]).name)",
    "system(Post.new(title: params[:t]).name)",
])
def test_a_record_name_stays(tmp_path, use):
    review(tmp_path, "    " + use, CMD, {**NAMED, "app/models/user.rb": "class User < ApplicationRecord\n  has_many :posts\nend\n"})


@pytest.mark.parametrize("cls", [
    "class Builder\n  def slug\n    params[:p]\n  end\nend\n",
    "class Builder < ApplicationRecord\n  def slug\n    cookies[:p]\n  end\nend\n",
])
def test_a_name_that_reads_the_request_is_followed(tmp_path, cls):
    assert of(tmp_path, "    system(builder.slug)", CMD, {"app/models/builder.rb": cls}), cls


def test_an_object_of_a_known_class_is_followed(tmp_path):
    files = {"app/services/builder.rb": "class Builder\n  def initialize(p)\n    @p = p\n  end\n  def name\n    @p\n  end\nend\n"}
    assert of(tmp_path, "    system(Builder.new(params[:p]).name)", CMD, files)


@pytest.mark.parametrize("name, use", [("t", "raw t('.text_html')"), ("t", "t('.text_html').html_safe"),
                                       ("t", "raw I18n.t(:text_html)"), ("t", "raw translate('.a_html')")])
def test_a_translation_by_a_written_key_is_fixed_text(tmp_path, name, use):
    body = f"def {name}(k)\n    I18n.t(k, site: Post.find(session[:s]).title)\n  end"
    quiet(tmp_path, "    " + use, post("def x\n  end"), **private(body))


@pytest.mark.parametrize("use, body", [
    ("raw t('.text_html')", "def t(k)\n    I18n.t(k, name: params[:n])\n  end"),
    ("raw t('.text_html', name: params[:n])", "def x\n  end"), ("raw t(params[:k])", "def t(k)\n    k\n  end"),
    ("raw label('.text_html')", "def label(k)\n    Post.find(session[:s]).title\n  end"),
])
def test_a_translation_that_carries_data_stays(tmp_path, use, body):
    assert of(tmp_path, "    " + use, XSS, post("def x\n  end"), **private(body)), use


@pytest.mark.parametrize("item", ["Post.arel_table[x].to_s + params[:d]", "Post.arel_table[x].to_sql + x",
                                  "Post.arel_table.name + x"])
def test_text_made_from_an_arel_node_is_sql(tmp_path, item):
    assert of(tmp_path, f"    Post.select(*params[:c].map {{ |x| {item} }})", SQL), item


# -- dangerous neighbours of the quiet rules -----------------------------------------------------------------------------

USERS = {"db/schema.rb": SCHEMA, "app/models/user.rb": "class User < ApplicationRecord\n  def name\n    nick\n  end\nend\n",
         "app/models/post.rb": "class Post < ApplicationRecord\n  belongs_to :author, class_name: 'User'\nend\n",
         "app/models/event.rb": "class Event < ApplicationRecord\n  def title\n    heading\n  end\n  def url\n    link\n  end\nend\n"}


@pytest.mark.parametrize("use", [
    "system(current_user.name)", "system(@user.name)", "system(user.name)", "system(@new_user.name)",
    "system(story.author.name)", "system(User.cached.name)", "@users.each { |user| system(user.name) }",
    "system(event.title)",
])
def test_a_common_name_on_what_looks_like_the_model_is_followed(tmp_path, use):
    assert of(tmp_path, "    " + use, CMD, USERS), use


@pytest.mark.parametrize("use", ["system(job.name)", "system(Post.arel_table.name)", "system(self.class.title)"])
def test_a_common_name_on_something_else_is_not(tmp_path, use):
    quiet(tmp_path, "    " + use, USERS)


def test_a_controller_that_hands_missing_calls_on(tmp_path):
    files = {"app/models/repo.rb": "class Repo < ApplicationRecord\n  def repo_path\n    url\n  end\nend\n"}
    assert of(tmp_path, "    redirect_to repo_path", REDIR, files, head="  delegate_missing_to :repo\n")


def test_a_relation_of_no_known_model_is_still_text(tmp_path):
    assert of(tmp_path, "    Post.order(current_user.defaults.merge(by: params[:s]))", SQL, post("def x\n  end"))


@pytest.mark.parametrize("body", [
    "def title_url(post)\n    post_url(post.options)\n  end", "def title_url(post)\n    post_url(post)\n  end",
])
def test_a_url_helper_of_the_project_with_an_argument_stays(tmp_path, body):
    review(tmp_path, "    redirect_to Links.title_url(Post.find(params[:id]))", REDIR, routes_module(body))


@pytest.mark.parametrize("body", [
    "def t(key)\n    Post.find(session[:s]).title\n  end",
    "def t(key)\n    Post.find_by(title: key)&.url || I18n.t(key)\n  end",
])
def test_a_t_that_reads_something_else_is_no_wrapper(tmp_path, body):
    assert of(tmp_path, "    raw t('.text_html')", XSS, post("def x\n  end"), **private(body)), body
