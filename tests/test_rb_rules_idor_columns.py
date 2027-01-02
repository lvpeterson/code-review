"""RB-IDOR-001, records found through another column (slug, name ..): reported only when the record is changed."""
import pytest

from test_rb_entries import routes
from languages.ruby.engine.project import get_project
from test_rb_rules_idor import ctl, build, lookups, of, run

SLUG = "params[:slug]"
FIND = f"Post.find_by!(slug: {SLUG})"
PUT = '  put "posts/:slug", to: "posts#show"'


def put(tmp_path, body, **kw):
    return run(tmp_path, body + "\n    head :ok", route=PUT, **kw)


def review(found):
    assert [(f.severity, f.confidence) for f in found] == [("medium", "REVIEW")], [f.description for f in found]
    return found[0]


FORMS = [
    f"    @post = Post.find_by(slug: {SLUG})\n    @post.update(title: params[:title])",
    f"    Post.find_by!(slug: {SLUG}).update(title: params[:title])",
    f"    Post.where(slug: {SLUG}).first.destroy",
    f"    Post.where(slug: {SLUG}).first!.destroy",
    f"    Post.where(slug: {SLUG}).take.delete",
    f"    Post.where(slug: {SLUG}).take!.destroy!",
    f"    Post.where(slug: {SLUG}).last.update!(title: 'x')",
    f"    Post.where(slug: {SLUG}).sole.update_column(:title, 'x')",
    f"    Post.where(slug: {SLUG}).destroy_all",
    f"    Post.where(slug: {SLUG}).update_all(title: 'x')",
    f"    Post.where(\"slug = ?\", {SLUG}).first.destroy",
    f"    Post.destroy_by(slug: {SLUG})",
    f"    Post.find_by_slug({SLUG}).destroy",
    f"    Post.find_by_slug!({SLUG}).destroy",
    "    Post.find_by(name: params[:n]).destroy",
    f"    Post.find_by(\"slug\" => {SLUG}).destroy",
    f"    Post.find_by(category_id: 3, slug: {SLUG}).destroy",
    f"    slug = {SLUG}\n    Post.find_by!(slug: slug).destroy",
    f"    post = {FIND}\n    post.update_attribute(:title, 'x')",
    f"    post = {FIND}\n    post.update_attributes(title: 'x')",
    f"    post = {FIND}\n    post.update_columns(title: 'x')",
    f"    post = {FIND}\n    post.assign_attributes(title: params[:t])\n    post.save",
    f"    post = {FIND}\n    post.title = params[:t]\n    post.save!",
    f"    post = {FIND}\n    post.toggle!(:hidden)",
    f"    post = {FIND}\n    post.increment!(:views)",
    f"    post = {FIND}\n    post&.destroy",
    f"    post = {FIND}\n    post.comments.create(body: params[:b])",
    f"    post = {FIND}\n    c = post.comments.build(body: params[:b])\n    c.save",
    f"    post = {FIND}\n    post.comments.destroy_all",
    f"    post = {FIND}\n    post.comments.each(&:destroy)",
    f"    post = {FIND}\n    post.comments.each {{ |c| c.destroy }}",
    f"    post = {FIND}\n    post.comments << Comment.new",
    f"    if (post = Post.find_by(slug: {SLUG}))\n      post.destroy\n    end",
    f"    post = {FIND}\n    post.publish!",
    f"    post = {FIND}\n    remove(post)",
]


@pytest.mark.parametrize("body", FORMS)
def test_a_record_found_by_another_column_and_changed_is_review(tmp_path, body):
    extra = "  private\n  def remove(it)\n    it.destroy\n  end"
    f = review(put(tmp_path, body, extra=extra))
    assert "params[:" in f.description and f.route.path == "/posts/:slug"


READS = [
    f"    @post = {FIND}",
    f"    @post = Post.where(slug: {SLUG}).first",
    f"    @post = Post.find_by_slug!({SLUG})",
    f"    @post = {FIND}\n    @comments = @post.comments.order(:id)",
    f"    @post = {FIND}\n    render json: @post.as_json",
    f"    @post = {FIND}\n    x = @post.title.dup\n    x << 'a'",
    f"    @post = {FIND}\n    h = @post.attributes\n    h.delete('id')",
    f"    @post = {FIND}\n    @post.title = params[:t]",
    f"    @post = {FIND}\n    @comment = Comment.new\n    @comment.save",
    f"    @post = {FIND}\n    current_user.likes.create(post: @post)",
    f"    @ok = Post.exists?(slug: {SLUG})",
    f"    @posts = Post.where(slug: {SLUG}).order(:id)",
]


@pytest.mark.parametrize("body", READS)
def test_a_read_by_another_column_stays_quiet(tmp_path, body):
    assert lookups(put(tmp_path, body)) == []


OWNED = [
    f"    current_user.posts.find_by!(slug: {SLUG}).update(title: 'x')",
    f"    current_user.posts.where(slug: {SLUG}).first.destroy",
    f"    Post.find_by(slug: {SLUG}, user: current_user).destroy",
    f"    Post.where(slug: {SLUG}).where(user_id: current_user.id).destroy_all",
    f"    post = {FIND}\n    return head(:forbidden) unless post.user == current_user\n    post.destroy",
    f"    post = {FIND}\n    authorize post, :update?\n    post.destroy",
]


@pytest.mark.parametrize("body", OWNED)
def test_an_owned_record_is_quiet(tmp_path, body):
    assert lookups(put(tmp_path, body)) == []


NOT_OWNED = [
    f"    post = {FIND}\n    if params[:x]\n      return head(:forbidden) unless post.user == current_user\n    end\n"
    "    post.destroy",
    f"    post = {FIND}\n    return head(:forbidden) unless current_user.admin?\n    post.destroy",
    f"    post = {FIND}\n    post.destroy\n    return head(:forbidden) unless post.user == current_user",
]


@pytest.mark.parametrize("body", NOT_OWNED)
def test_a_check_that_is_no_proof_is_reported(tmp_path, body):
    review(put(tmp_path, body))


def test_a_policy_that_never_compares_is_reported(tmp_path):
    policy = "class PostPolicy\n  def update?\n    true\n  end\nend\n"
    review(put(tmp_path, f"    post = {FIND}\n    authorize post, :update?\n    post.destroy",
               files={"app/policies/post_policy.rb": policy}))


SECRETS = ["token", "invite_token", "password_digest", "api_key", "secret"]


@pytest.mark.parametrize("column", SECRETS)
def test_a_lookup_by_a_secret_is_the_check(tmp_path, column):
    assert lookups(put(tmp_path, f"    Post.find_by({column}: params[:t]).update(title: 'x')")) == []
    assert lookups(put(tmp_path, f"    Post.find_by_{column}(params[:t]).destroy")) == []


def test_a_uuid_stays_an_id_lookup(tmp_path):
    found = lookups(put(tmp_path, "    Post.find_by(uuid: params[:t]).destroy"))
    assert len(found) == 1 and "as the id of a record" in found[0].description


def test_sql_text_with_the_value_written_in_is_no_column_lookup(tmp_path):
    assert lookups(put(tmp_path, f"    Post.where(\"slug = '#{{{SLUG}}}'\").first.destroy")) == []
    review(put(tmp_path, f"    Post.where(\"lower(slug) = :s\", s: {SLUG}).first.destroy"))


def test_a_fixed_secret_beside_a_slug_is_no_check(tmp_path):
    review(put(tmp_path, f"    Post.find_by(slug: {SLUG}, code: 'a').destroy"))


USER = "User.find_by(email: params[:email])"
LOGINS = [
    f"    user = {USER}\n    if user&.authenticate(params[:password])\n      user.update(seen: true)\n    end",
    f"    user = {USER}\n    return head(:no) unless user && user.valid_password?(params[:password])\n"
    "    user.increment!(:logins)",
    f"    user = {USER}\n    if user.nil? || !user.authenticated?(:reset, params[:t])\n      return head(:no)\n    end\n"
    "    user.update(password: params[:password])",
    f"    user = {USER}\n    return head(:no) unless user.reset_token == params[:t]\n    user.update(password: 'x')",
    f"    user = {USER}&.authenticate(params[:password])\n    user.update(seen: true) if user",
    "    user = User.find_by(username: params[:u])\n"
    "    user.authenticate(params[:password]) && user.update(seen: true)",
]


@pytest.mark.parametrize("body", LOGINS)
def test_a_login_lookup_that_is_then_checked_is_quiet(tmp_path, body):
    assert lookups(put(tmp_path, body)) == []


UNCHECKED = [
    f"    user = {USER}\n    user.update(password: params[:password])",
    f"    user = {USER}\n    if user.authenticate(params[:password])\n      head :ok\n    end\n"
    "    user.update(password: params[:password])",
    f"    user = {USER}\n    user.update(password: params[:password]) unless user.authenticate(params[:old])",
    "    user = User.find_by(slug: params[:slug])\n"
    "    user.update(seen: true) if user.authenticate(params[:password])",
]


@pytest.mark.parametrize("body", UNCHECKED)
def test_a_login_column_without_a_check_is_reported(tmp_path, body):
    review(put(tmp_path, body))


def test_a_set_callback_shared_by_show_and_destroy_names_the_writing_route(tmp_path):
    body = ("class PostsController < ApplicationController\n  before_action :set_post\n\n  def show\n  end\n\n"
            f"  def destroy\n    @post.destroy\n  end\n\n  private\n\n  def set_post\n    @post = {FIND}\n  end\nend\n")
    found = of(build(tmp_path, {"config/routes.rb": routes('  get "posts/:slug", to: "posts#show"\n'
                                                           '  delete "posts/:slug", to: "posts#destroy"'),
                                "app/controllers/posts_controller.rb": body,
                                "app/views/posts/show.html.erb": "<%= @post.title %>\n"}))
    f = review(lookups(found))
    assert f.route.methods == ["DELETE"] and "GET" not in f.description


def test_a_loader_method_and_the_action_that_writes(tmp_path):
    extra = f"  private\n  def post\n    @post ||= {FIND}\n  end"
    review(put(tmp_path, "    post.destroy", extra=extra))
    assert lookups(put(tmp_path, "    @title = post.title", extra=extra)) == []


SERVICE = "class Finder\n  def self.by_slug(slug)\n    Post.find_by!(slug: slug)\n  end\nend\n"


def test_a_lookup_in_another_class_is_followed_to_the_write(tmp_path):
    files = {"app/services/finder.rb": SERVICE}
    review(put(tmp_path, f"    Finder.by_slug({SLUG}).destroy", files=files))
    assert lookups(put(tmp_path, f"    @post = Finder.by_slug({SLUG})", files=files)) == []


def test_a_write_in_the_model(tmp_path):
    model = ("class Post < ApplicationRecord\n  belongs_to :user\n  def publish\n    update(public: true)\n  end\n"
             "  def label\n    title\n  end\nend\n")
    review(put(tmp_path, f"    {FIND}.publish", files={"app/models/post.rb": model}))
    assert lookups(put(tmp_path, f"    @x = {FIND}.label", files={"app/models/post.rb": model})) == []


def test_without_a_login_the_write_is_reported(tmp_path):
    base = {"app/controllers/application_controller.rb": "class ApplicationController < ActionController::Base\nend\n"}
    review(put(tmp_path, f"    {FIND}.destroy", files=base))
    assert lookups(put(tmp_path, f"    @post = {FIND}", files=base)) == []


def test_an_id_and_a_column_stay_the_id_finding(tmp_path):
    found = lookups(put(tmp_path, f"    Post.find_by(id: params[:id], slug: {SLUG}).destroy"))
    assert [f.confidence for f in found] == ["REVIEW"] and "as the id of a record" in found[0].description


def test_an_id_and_a_column_lookup_on_one_line_are_one_id_finding(tmp_path):
    found = lookups(put(tmp_path, f"    Post.find_by(slug: {SLUG}).destroy; Post.find(params[:slug])"))
    assert len(found) == 1 and "as the id of a record" in found[0].description


def test_a_friendly_find_is_the_id_lookup(tmp_path):
    found = lookups(put(tmp_path, "    Post.friendly.find(params[:id]).destroy"))
    assert len(found) == 1 and "as the id of a record" in found[0].description


@pytest.mark.parametrize("fw, app", [
    ("sinatra", "require 'sinatra/base'\nclass App < Sinatra::Base\n  delete '/posts/:slug' do\n"
                "    Post.find_by(slug: params[:slug]).destroy\n  end\n  get '/posts/:slug' do\n"
                "    Post.find_by(slug: params[:slug]).title\n  end\nend\n"),
    ("grape", "class Api < Grape::API\n  delete 'posts/:slug' do\n    Post.find_by(slug: params[:slug]).destroy\n  end\n"
              "  get 'posts/:slug' do\n    Post.find_by(slug: params[:slug])\n  end\nend\n"),
])
def test_sinatra_and_grape(tmp_path, fw, app):
    found = lookups(of(build(tmp_path, {"app.rb": app, "Gemfile.lock": "GEM\n  specs:\n    %s (3.0.0)\n" % fw},
                             fws=(fw,))))
    assert [(f.line, f.confidence) for f in found] == [(app[:app.index("destroy")].count("\n") + 1, "REVIEW")]


@pytest.mark.parametrize("line", ["Rails.cache.delete(post)", "session.delete(post)", "logger.info(post)"])
def test_handing_the_record_to_a_cache_or_the_session_is_no_change(tmp_path, line):
    assert lookups(put(tmp_path, f"    post = {FIND}\n    {line}")) == []


COMPARED = [
    f"    user = {USER}\n    return head(:no) unless user.reset_token != nil\n    user.update(password: 'x')",
    f"    user = {USER}\n    return head(:no) if user.reset_token != nil\n    user.update(password: 'x')",
    f"    user = {USER}\n    return head(:no) unless user.code == 'a'\n    user.update(password: 'x')",
]


@pytest.mark.parametrize("body", COMPARED)
def test_a_secret_compared_with_no_value_of_the_person_is_no_check(tmp_path, body):
    review(put(tmp_path, body))


def test_a_refusal_written_with_and_return_is_a_check(tmp_path):
    body = (f"    user = {USER}\n    redirect_to '/' and return unless user&.authenticate(params[:password])\n"
            "    user.update(seen: true)")
    assert lookups(put(tmp_path, body)) == []


@pytest.mark.parametrize("body", [
    f"    PostArchiver.call(Post.find_by(slug: {SLUG}))",
    f"    post = {FIND}\n    DeletePostJob.perform_later(post)",
    f"    Post.where(slug: {SLUG}).each(&:destroy)",
    f"    Post.where(slug: {SLUG}).find_each {{ |p| p.update(hidden: true) }}",
])
def test_a_change_by_other_code_or_over_a_relation_is_review(tmp_path, body):
    review(put(tmp_path, body))


def test_a_failure_while_following_is_a_gap_and_keeps_the_id_findings(tmp_path, monkeypatch):
    from languages.ruby.engine import idor_writes
    monkeypatch.setattr(idor_writes, "written", lambda *a: 1 / 0)
    found = lookups(put(tmp_path, f"    Post.find(params[:id]).destroy\n    @p = {FIND}"))
    assert [(f.line, f.confidence) for f in found] == [(4, None)]
    assert len(not_followed(tmp_path)) == 1


def test_a_creating_finder_counts_when_the_record_is_then_changed(tmp_path):
    assert lookups(put(tmp_path, f"    Post.find_or_create_by(slug: {SLUG})")) == []
    review(put(tmp_path, f"    Post.find_or_initialize_by(slug: {SLUG}).update(title: params[:t])"))


@pytest.mark.parametrize("test, quiet", [("@post.user == current_user", True), ("current_user.admin?", False)])
def test_a_check_in_a_callback(tmp_path, test, quiet):
    head = "  before_action :set_post\n  before_action :guard"
    extra = (f"  private\n  def set_post\n    @post = {FIND}\n  end\n  def guard\n"
             f"    head :forbidden unless {test}\n  end")
    assert (lookups(put(tmp_path, "    @post.destroy", head=head, extra=extra)) == []) is quiet


def test_a_service_that_keeps_the_record_in_a_variable(tmp_path):
    service = ("class Closer\n  def initialize(slug)\n    @slug = slug\n  end\n\n  def call\n    post.destroy\n  end\n\n"
               "  def post\n    @post ||= Post.find_by(slug: @slug)\n  end\nend\n")
    review(put(tmp_path, f"    Closer.new({SLUG}).call", files={"app/services/closer.rb": service}))


BY_MAIL = f"    user = {USER}\n"
CHECK = "    return head(:no) unless user.authenticate(params[:password])\n"

REASSIGNED = [
    "    user = current_user\n" + CHECK + BY_MAIL + "    user.update(a: 1)",
    BY_MAIL + CHECK + "    user = User.find_by(email: params[:other])\n    user.update(a: 1)",
    BY_MAIL + CHECK + "    if params[:x]\n      user = User.find_by(email: params[:other])\n    end\n    user.update(a: 1)",
    BY_MAIL + CHECK + "    begin\n      user = User.find_by(email: params[:other])\n    end\n    user.update(a: 1)",
    BY_MAIL + CHECK + "    (user = User.find_by(email: params[:other])) && user.destroy",
    BY_MAIL + CHECK + "    others.each { |user| user.destroy }\n    user.update(a: 1)",
]


@pytest.mark.parametrize("body", REASSIGNED)
def test_an_assignment_to_a_name_of_the_record_ends_the_proof(tmp_path, body):
    assert [f.confidence for f in lookups(put(tmp_path, body))] in (["REVIEW"], ["REVIEW", "REVIEW"])


@pytest.mark.parametrize("body", [
    "    user = current_user\n" + BY_MAIL + CHECK + "    user.update(a: 1)",
    BY_MAIL + CHECK + "    other = User.new\n    user.update(a: 1)",
    f"    unless (user = {USER}) && user.authenticate(params[:password])\n      return head(:no)\n    end\n"
    "    user.update(a: 1)",
])
def test_an_assignment_before_the_check_keeps_it(tmp_path, body):
    assert lookups(put(tmp_path, body)) == []


@pytest.mark.parametrize("action, quiet", [("@user.update(a: 1)", True),
                                           (f"@user = {USER}\n    @user.update(a: 1)", False)])
def test_a_callback_check_and_a_reassigning_action(tmp_path, action, quiet):
    first = "@user = current_user" if not quiet else f"@user = {USER}"
    extra = f"  private\n  def chk\n    {first}\n    raise 'no' unless @user.authenticate(params[:password])\n  end"
    found = lookups(put(tmp_path, f"    {action}", head="  before_action :chk", extra=extra))
    assert (found == []) is quiet


@pytest.mark.parametrize("check, quiet", [
    ("head(401) unless @user.authenticate(params[:password])", True),
    ("raise 'no' unless @user.authenticate(params[:password])", True),
    ("return head(401) unless @user.authenticate(params[:password])", True),
    ("unless @user.authenticate(params[:password])\n      redirect_to '/'\n      return\n    end", True),
    ("return unless @user.authenticate(params[:password])\n    session[:seen] = 1", False),
    ("return if @user.authenticate(params[:password])\n    session[:tries] = 1", False),
    ("@user.authenticate(params[:password]) or return\n    session[:seen] = 1", False),
    ("return if params[:skip]\n    raise 'no' unless @user.authenticate(params[:password])", False),
])
def test_a_plain_return_in_a_callback_is_no_refusal(tmp_path, check, quiet):
    extra = f"  private\n  def set_u\n    @user = {USER}\n  end\n  def chk\n    {check}\n  end"
    found = lookups(put(tmp_path, "    @user.update(a: 1)", head="  before_action :set_u, :chk", extra=extra))
    assert (found == []) is quiet


@pytest.mark.parametrize("fw, halt, quiet", [("sinatra", "halt 401", True), ("sinatra", "return", False),
                                             ("grape", "error!('no', 401)", True), ("grape", "return", False)])
def test_a_filter_must_halt(tmp_path, fw, halt, quiet):
    check = f"  before do\n    @user = {USER}\n    {halt} unless @user.authenticate(params[:password])\n  end\n"
    top = "class App < Sinatra::Base\n" if fw == "sinatra" else "class Api < Grape::API\n"
    app = top + check + "  delete '/u' do\n    @user.destroy\n  end\nend\n"
    if fw == "sinatra":
        app = "require 'sinatra/base'\n" + app
    found = lookups(of(build(tmp_path, {"app.rb": app, "Gemfile.lock": "GEM\n  specs:\n    %s (3.0.0)\n" % fw},
                             fws=(fw,))))
    assert (found == []) is quiet


NOT_THEIR_SECRET = [
    f"    Post.find_by(slug: {SLUG}, code: I18n.locale).destroy",
    f"    Post.find_by(slug: {SLUG}, token: Post::NONE).destroy",
    f"    Post.where(slug: {SLUG}, token: [nil, '']).first.destroy",
    f"    Post.where(\"slug = ? AND token = ?\", {SLUG}, I18n.locale).first.destroy",
]


@pytest.mark.parametrize("body", NOT_THEIR_SECRET)
def test_a_secret_column_the_visitor_does_not_fill_is_no_check(tmp_path, body):
    review(put(tmp_path, body))


@pytest.mark.parametrize("body", [
    f"    Post.find_by(slug: {SLUG}, token: params[:t]).destroy",
    f"    t = params[:t].to_s\n    Post.find_by(slug: {SLUG}, token: t).destroy",
    f"    Post.where(\"slug = ? AND token = ?\", {SLUG}, params[:t]).first.destroy",
    f"    Post.where(\"slug = :s AND token = :t\", s: {SLUG}, t: params[:t]).first.destroy",
])
def test_a_secret_the_visitor_gives_is_the_check(tmp_path, body):
    assert lookups(put(tmp_path, body)) == []


WRAPPED = [
    f"begin\n      {FIND}\n    rescue ActiveRecord::RecordNotFound\n      nil\n    end",
    f"begin\n      nil\n    rescue ActiveRecord::RecordNotFound\n      {FIND}\n    end",
    f"({FIND} rescue nil)",
    f"{FIND} rescue nil",
    f"if params[:a]\n      {FIND}\n    else\n      nil\n    end",
    f"if params[:a]\n      nil\n    elsif params[:b]\n      nil\n    else\n      {FIND}\n    end",
    f"case params[:a]\n    when '1' then {FIND}\n    else nil\n    end",
    f"params[:a] ? {FIND} : nil",
]


@pytest.mark.parametrize("value", WRAPPED)
def test_a_record_out_of_a_wrapping_expression(tmp_path, value):
    review(put(tmp_path, f"    post = {value}\n    post.destroy"))
    review(put(tmp_path, f"    @post ||= {value}\n    @post.destroy"))
    assert lookups(put(tmp_path, f"    post = {value}\n    @title = post.title")) == []


@pytest.mark.parametrize("loader", [
    f"    begin\n      {FIND}\n    rescue ActiveRecord::RecordNotFound\n      nil\n    end",
    f"    {FIND}\n  rescue ActiveRecord::RecordNotFound\n    nil",
    f"    if params[:x]\n      {FIND}\n    else\n      Post.new\n    end",
    f"    case params[:t]\n    when 'a' then {FIND}\n    end",
    f"    @post ||= begin\n      {FIND}\n    rescue StandardError\n      nil\n    end",
])
def test_a_loader_method_ending_in_a_wrapping_statement(tmp_path, loader):
    extra = f"  private\n  def post\n{loader}\n  end"
    review(put(tmp_path, "    post.destroy", extra=extra))
    assert lookups(put(tmp_path, "    @title = post.title", extra=extra)) == []


def test_the_condition_of_a_wrapping_expression_is_not_its_value(tmp_path):
    assert lookups(put(tmp_path, f"    ok = if {FIND}\n      Post.new\n    end\n    ok.destroy")) == []


TRIED = [
    f"    {FIND}.try(:destroy)",
    f"    post = {FIND}\n    post.try(:update, a: 1)",
    f"    post = {FIND}\n    post.try!(:destroy)",
    f"    Post.find_by(\"slug = ?\", {SLUG}).destroy",
    f"    Post.find_by!(\"lower(slug) = ?\", {SLUG}.downcase).destroy",
    f"    s = {SLUG}\n    Post.where([\"slug = ?\", s]).first.destroy",
    f"    Post.where(\"lower(slug) = lower(?)\", {SLUG}).first.destroy",
    f"    Post.where(\"slug LIKE ?\", {SLUG}).first.destroy",
    f"    Post.where(\"slug ILIKE ?\", {SLUG}).first.destroy",
    f"    Post.find_by(\"slug = :s\", s: {SLUG}).destroy",
    f"    Post.where(\"slug LIKE :s\", {{ s: {SLUG} }}).first.destroy",
]


@pytest.mark.parametrize("body", TRIED)
def test_try_and_sql_text_with_a_placeholder(tmp_path, body):
    review(put(tmp_path, body))


@pytest.mark.parametrize("body", [
    f"    post = {FIND}\n    @t = post.try(:title)",
    f"    @post = Post.find_by(\"slug = ?\", {SLUG})",
    f"    Post.where(\"slug NOT LIKE ?\", {SLUG}).destroy_all",
    f"    Post.where(\"views >= ?\", {SLUG}).destroy_all",
    f"    Post.find_by(\"token = ?\", params[:t]).destroy",
])
def test_try_and_sql_look_alikes(tmp_path, body):
    assert lookups(put(tmp_path, body)) == []


@pytest.mark.parametrize("column", ["code", "country_code", "product_code", "zip_code"])
def test_a_code_that_is_no_secret(tmp_path, column):
    review(put(tmp_path, f"    Post.find_by({column}: params[:t]).destroy"))


@pytest.mark.parametrize("column", ["invite_code", "reset_code", "otp", "otp_code", "verification_code",
                                    "confirmation_code", "access_token"])
def test_a_code_that_says_secret(tmp_path, column):
    assert lookups(put(tmp_path, f"    Post.find_by({column}: params[:t]).destroy")) == []


MINOR = [
    "    post.tag_ids = params[:tags]", "    post.comments = []", "    Post.destroy(post.id)",
    "    Post.where(id: post.id).update_all(a: 1)", "    Post.where(id: post.id).delete_all",
    "    [post].each(&:destroy)", "    [post].each { |p| p.destroy }",
]


@pytest.mark.parametrize("line", MINOR)
def test_other_ways_of_writing(tmp_path, line):
    review(put(tmp_path, f"    post = {FIND}\n{line}"))


@pytest.mark.parametrize("line", [
    "    post.user = current_user", "    post.title = params[:t]", "    Post.where(id: post.id).count",
    "    Like.where(post_id: post.id, user: current_user).delete_all", "    [post].each { |p| p.title }",
    "    current_user.likes.where(post_id: post.id).delete_all", "    AuditLog.create(post_id: post.id)",
])
def test_other_writing_look_alikes(tmp_path, line):
    assert lookups(put(tmp_path, f"    post = {FIND}\n{line}")) == []


@pytest.mark.parametrize("test", ["user.code == user.name", "user.team.code == params[:code]",
                                  "user.reset_token == user.email"])
def test_a_comparison_that_is_no_login_check(tmp_path, test):
    review(put(tmp_path, BY_MAIL + f"    return head(:no) unless {test}\n    user.update(a: 1)"))


def test_a_code_of_the_person_compared_with_the_request_stays_a_check(tmp_path):
    body = BY_MAIL + "    return head(:no) unless user.code == params[:code]\n    user.update(a: 1)"
    assert lookups(put(tmp_path, body)) == []


def not_followed(tmp_path):
    return [g.reason for g in get_project(tmp_path).gaps if "other than an id could not be followed" in g.reason]


HASHED = ["hashed_key", "hashed_token", "hashed_api_key", "key_digest", "token_hash"]


@pytest.mark.parametrize("column", HASHED)
def test_a_hashed_secret_the_visitor_gives_is_the_check(tmp_path, column):
    value = "Digest::SHA256.hexdigest(params[:t])"
    assert lookups(put(tmp_path, f"    Post.find_by({column}: {value}).destroy")) == []
    assert lookups(put(tmp_path, f"    Post.find_by_{column}({value}).destroy")) == []


@pytest.mark.parametrize("column", ["hashed_token", "token_hash"])
def test_a_hashed_secret_the_visitor_does_not_fill_is_no_check(tmp_path, column):
    review(put(tmp_path, f"    Post.find_by(slug: {SLUG}, {column}: Post::NONE).destroy"))


SCOPE = ("class Post < ApplicationRecord\n  scope :named, ->(n) { where(slug: n) }\n"
         "  scope :titled, ->(n) { where(title: n) }\nend\n")


def test_a_change_that_is_not_visible_is_a_gap_and_no_finding(tmp_path):
    files = {"app/models/post.rb": SCOPE}
    body = f"    @a = Post.named({SLUG})\n    @b = Post.titled(params[:t])"
    assert lookups(put(tmp_path, body, files=files)) == []
    reasons = not_followed(tmp_path)
    assert len(reasons) == 1 and reasons[0].startswith("2 lookup(s) by a request value")
    assert "app/models/post.rb:2" in reasons[0] and "app/models/post.rb:3" in reasons[0]


@pytest.mark.parametrize("body", [f"    @post = {FIND}", f"    {FIND}.destroy"])
def test_a_followed_lookup_leaves_no_such_gap(tmp_path, body):
    put(tmp_path, body)
    assert not_followed(tmp_path) == []


# -- a reader, an inherited loader, finders of the model, and where the record goes on ------------------------------------

LOADER = f"  private\n  def set_post\n    @post = {FIND}\n  end"
PERSON = "class ApplicationController < ActionController::Base\n  before_action :authenticate_user!\n%s\nend\n"


@pytest.mark.parametrize("head", [
    "  attr_reader :post\n  before_action :set_post",
    "  attr_accessor :post\n  before_action :set_post",
    "  private attr_reader :post\n  before_action :set_post",
])
def test_a_reader_gives_the_record(tmp_path, head):
    review(put(tmp_path, "    post.destroy", head=head, extra=LOADER))
    assert lookups(put(tmp_path, "    @t = post.title", head=head, extra=LOADER)) == []


def test_a_reader_of_the_base_controller(tmp_path):
    files = {"app/controllers/application_controller.rb": PERSON % "  attr_reader :post"}
    review(put(tmp_path, "    post.destroy", head="  before_action :set_post", extra=LOADER, files=files))


def test_another_name_than_the_reader_is_not_the_record(tmp_path):
    head = "  attr_reader :page\n  before_action :set_post"
    assert lookups(put(tmp_path, "    post.destroy", head=head, extra=LOADER)) == []


def test_a_writer_that_is_declared_keeps_the_record(tmp_path):
    extra = LOADER.replace("@post =", "self.post =")
    review(put(tmp_path, "    post.destroy", head="  attr_accessor :post\n  before_action :set_post", extra=extra))


WIPER = ("class Wiper\n  attr_reader :post\n\n%s\n\n  def initialize(post)\n    @post = post\n  end\n\n"
         "  def call\n    %s\n  end\nend\n")


def test_a_service_that_gets_the_record_and_uses_its_reader(tmp_path):
    builder = f"  def self.call(slug)\n    new(Post.find_by!(slug: slug)).call\n  end"
    body = f"    Wiper.call({SLUG})"
    review(put(tmp_path, body, files={"app/services/wiper.rb": WIPER % (builder, "post.destroy")}))
    assert lookups(put(tmp_path, body, files={"app/services/wiper.rb": WIPER % (builder, "post.title")})) == []


def test_a_service_that_loads_and_changes_through_its_reader(tmp_path):
    code = ("class Wiper\n  attr_reader :post\n\n  def call(slug)\n    @post = Post.find_by!(slug: slug)\n    wipe\n"
            "  end\n\n  def wipe\n    post.destroy\n  end\nend\n")
    review(put(tmp_path, f"    Wiper.new.call({SLUG})", files={"app/services/wiper.rb": code}))


def test_a_record_given_to_a_writing_class_by_an_unread_method_is_noted(tmp_path):
    files = {"app/services/wiper.rb": WIPER.replace("def call", "def wipe") % ("", "post.destroy")}
    assert lookups(put(tmp_path, f"    Wiper.new({FIND}).wipe", files=files)) == []
    assert len(not_followed(tmp_path)) == 1


@pytest.mark.parametrize("where", ["parent", "concern"])
def test_a_loader_from_the_base_class(tmp_path, where):
    loader = f"  def set_post\n    @post = {FIND}\n  end\n"
    if where == "parent":
        files = {"app/controllers/application_controller.rb": PERSON % ("  private\n" + loader)}
        head = "  before_action :set_post"
    else:
        files = {"app/controllers/concerns/loads.rb": "module Loads\n" + loader + "end\n"}
        head = "  include Loads\n  before_action :set_post"
    review(put(tmp_path, "    @post.destroy", head=head, files=files))
    assert lookups(put(tmp_path, "    @t = @post.title", head=head, files=files)) == []


MODEL = "class Post < ApplicationRecord\n  belongs_to :user\n  %s\nend\n"
BY_CLASS = ("def self.by_slug!(x)\n    find_by_slug(x) || raise(ActiveRecord::RecordNotFound)\n  end\n"
            "  def self.find_by_slug(x)\n    where(slug: x).first\n  end")
FINDERS = [
    (BY_CLASS, f"Post.by_slug!({SLUG})"),
    ("def self.by_slug!(x)\n    find_by_slug(x) || raise(ActiveRecord::RecordNotFound)\n  end", f"Post.by_slug!({SLUG})"),
    ("class << self\n    def look(x)\n      find_by!(slug: x)\n    end\n  end", f"Post.look({SLUG})"),
    ("scope :slugged, ->(s) { where(slug: s) }", f"Post.slugged({SLUG}).first"),
    ("scope :slugged, lambda { |s|\n    where(slug: s)\n  }", f"Post.order(:id).slugged({SLUG}).first"),
]


@pytest.mark.parametrize("model, found", FINDERS)
def test_a_finder_of_the_model(tmp_path, model, found):
    files = {"app/models/post.rb": MODEL % model}
    f = review(put(tmp_path, f"    {found}.destroy", files=files))
    assert f.file.endswith("post.rb") and not_followed(tmp_path) == []
    assert lookups(put(tmp_path, f"    @t = {found}.title", files=files)) == []


def test_a_scope_that_is_only_read_stays_in_the_note(tmp_path):
    files = {"app/models/post.rb": MODEL % "scope :slugged, ->(s) { where(slug: s) }"}
    assert lookups(put(tmp_path, f"    @posts = Post.slugged({SLUG})", files=files)) == []
    assert len(not_followed(tmp_path)) == 1


def test_a_scope_reached_through_the_person_is_not_followed(tmp_path):
    files = {"app/models/post.rb": MODEL % "scope :slugged, ->(s) { where(slug: s) }"}
    assert lookups(put(tmp_path, f"    current_user.posts.slugged({SLUG}).destroy_all", files=files)) == []


GOES_ON = [
    "    self.pick = post", "    context.post = post", "    h = {post: post}\n    h[:post].destroy",
    "    opts = {}\n    opts[:post] = post", "    first, _ = post, 1\n    first.destroy",
    "    instance_variable_set(:@kept, post)", "    CleanupJob.perform_later(post.id)",
    "    CleanupWorker.perform_async(post.id)",
]


@pytest.mark.parametrize("line", GOES_ON)
def test_a_record_that_goes_on_unfollowed_is_noted(tmp_path, line):
    assert lookups(put(tmp_path, f"    post = {FIND}\n{line}")) == []
    assert len(not_followed(tmp_path)) == 1


def test_a_record_yielded_is_noted(tmp_path):
    extra = f"  private\n  def with_post\n    yield {FIND}\n  end"
    assert lookups(put(tmp_path, "    with_post { |q| q.destroy }", extra=extra)) == []
    assert len(not_followed(tmp_path)) == 1


@pytest.mark.parametrize("line", [
    "    session[:post] = post", "    render json: {post: post}", "    CleanupJob.perform_later(params[:t])",
    "    @title = post.title", "    h = {title: post.title}", "    @count, _ = post.views, 1",
])
def test_a_read_that_goes_nowhere_leaves_no_note(tmp_path, line):
    assert lookups(put(tmp_path, f"    post = {FIND}\n{line}")) == []
    assert not_followed(tmp_path) == []


def test_a_checked_login_that_is_kept_leaves_no_note(tmp_path):
    body = BY_MAIL + "    return head(:no) unless user.authenticate(params[:password])\n    self.current_user = user"
    assert lookups(put(tmp_path, body)) == []
    assert not_followed(tmp_path) == []


@pytest.mark.parametrize("line", [
    "    list = [post]\n    list.each(&:destroy)", "    list = [post]\n    list.each { |p| p.destroy }",
])
def test_a_list_of_the_record_iterated(tmp_path, line):
    review(put(tmp_path, f"    post = {FIND}\n{line}"))


@pytest.mark.parametrize("line", ["    list = [post]\n    list.delete(1)", "    list = [post]\n    list.each(&:title)"])
def test_a_list_of_the_record_only_read(tmp_path, line):
    assert lookups(put(tmp_path, f"    post = {FIND}\n{line}")) == []


# -- SQL text ------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("sql", [
    "Post.where(\"slug = ? OR token = ?\", params[:s], params[:t])",
    "User.find_by(\"email = ? or api_key = ?\", params[:e], params[:k])",
    "Post.where(\"token = :t OR slug = :s\", t: params[:t], s: params[:s])",
])
def test_an_or_is_not_covered_by_its_secret(tmp_path, sql):
    tail = ".update(a: 1)" if "find_by" in sql else ".first.destroy"
    review(put(tmp_path, f"    {sql}{tail}"))


@pytest.mark.parametrize("sql", [
    f"Post.where([\"slug = :s\", {{s: {SLUG}}}])", f"Post.where([\"slug = :s\", s: {SLUG}])",
    f"Post.where(\"slug LIKE '%' || ? || '%'\", {SLUG})",
])
def test_values_in_an_array_and_a_concatenated_like(tmp_path, sql):
    review(put(tmp_path, f"    {sql}.first.destroy"))


def test_sql_text_limited_to_the_person(tmp_path):
    # `where` with `user_id = ?` is also read as an id lookup, which is judged as before; `find_by` is not
    sql = f"Post.find_by(\"slug = ? AND user_id = ?\", {SLUG}, %s).destroy"
    assert lookups(put(tmp_path, "    " + sql % "current_user.id")) == []
    review(put(tmp_path, "    " + sql % "params[:u]"))
    review(put(tmp_path, "    " + (sql % "current_user.id").replace("AND", "OR")))


# -- a code that says what it is for --------------------------------------------------------------------------------------

@pytest.mark.parametrize("found", [
    "Invitation.find_by(code: params[:code])", "InvitationRequest.where(code: params[:t]).first",
    "Post.find_by(code: params[:invitation_code])", "PasswordReset.find_by_code(params[:t])",
    "Post.find_by(confirm_code: params[:t])", "Post.find_by(code: params[:magic])",
    "current_user.team.login_links.find_by(code: params[:t])",
])
def test_a_code_that_says_what_it_is_for(tmp_path, found):
    assert lookups(put(tmp_path, f"    {found}.destroy")) == []
    assert not_followed(tmp_path) == []


@pytest.mark.parametrize("found", [
    "Coupon.find_by(code: params[:code])", "Product.find_by(code: params[:t])", "Country.find_by(code: params[:t])",
    "Invitation.find_by(code: DEFAULT, slug: params[:slug])", "Post.find_by(zip_code: params[:footprint])",
])
def test_a_code_that_says_nothing(tmp_path, found):
    review(put(tmp_path, f"    {found}.destroy"))


@pytest.mark.parametrize("lookup", [
    "Coupon.activated.find_by(code: params[:code])", "Coupon.verified.find_by!(code: params[:code])",
    "Product.confirmed.find_by(code: params[:code])", "ActivatedCoupon.find_by(code: params[:code])",
    "LoginBonus.find_by(code: params[:code])", "MagicCard.find_by(code: params[:code])",
    "current_user.shop.coupons.activated.find_by(code: params[:code])",
])
def test_a_coupon_code_is_no_secret_whatever_its_scope_is_called(tmp_path, lookup):
    assert review(put(tmp_path, f"    {lookup}.update(a: 1)"))


@pytest.mark.parametrize("lookup", [
    "Invitation.unused.find_by(code: params[:code])", "InvitationRequest.where(code: params[:code]).first",
    "Ticket.find_by(code: params[:invitation_code])",
])
def test_an_invitation_code_stays_the_check(tmp_path, lookup):
    assert put(tmp_path, f"    {lookup}.update(a: 1)") == []


@pytest.mark.parametrize("lookup", [
    'Post.joins(:likes).find_by("posts.slug = ? AND likes.user_id = ?", params[:slug], current_user.id)',
    'Post.joins(:likes).find_by("slug = ? AND user_id = ?", params[:slug], current_user.id)',
    'Post.find_by("slug = ? AND id IN (SELECT post_id FROM likes WHERE user_id = ?)", params[:slug], current_user.id)',
    'Post.find_by("slug = ? AND (user_id = ?) = false", params[:slug], current_user.id)',
    'Post.find_by("slug = ? AND CASE WHEN user_id = ? THEN 1 ELSE 1 END", params[:slug], current_user.id)',
])
def test_an_owner_of_something_else_in_sql_is_no_proof(tmp_path, lookup):
    assert review(put(tmp_path, f"    {lookup}.destroy"))


def test_a_plain_owner_condition_in_sql_is_a_proof(tmp_path):
    lookup = 'Post.find_by("slug = ? AND user_id = ?", params[:slug], current_user.id)'
    assert put(tmp_path, f"    {lookup}.destroy") == []


def test_an_own_finder_behind_a_cache_is_still_reported(tmp_path):
    model = ("class Post < ApplicationRecord\n  def self.look(s)\n    find_by_slug(s)\n  end\n"
             "  def self.find_by_slug(s)\n    Rails.cache.fetch(s) { find_by(slug: s) }\n  end\nend\n")
    assert review(put(tmp_path, "    Post.look(params[:slug]).destroy", files={"app/models/post.rb": model}))
