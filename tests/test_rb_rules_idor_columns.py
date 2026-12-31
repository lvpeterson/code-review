"""RB-IDOR-001, records found through another column (slug, name ..): reported only when the record is changed."""
import pytest

from test_rb_entries import routes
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


SECRETS = ["token", "invite_token", "password_digest", "api_key", "secret", "code"]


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


def test_a_failure_while_following_keeps_the_finding_and_the_id_findings(tmp_path, monkeypatch):
    from languages.ruby.engine import idor_writes
    monkeypatch.setattr(idor_writes, "written", lambda *a: 1 / 0)
    found = lookups(put(tmp_path, f"    Post.find(params[:id]).destroy\n    @p = {FIND}"))
    assert sorted((f.line, f.confidence) for f in found) == [(4, None), (5, "REVIEW")]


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
