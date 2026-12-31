"""A link is quieted by a name only when the app's route table certainly defines that helper, never by `direct` /
`resolve`; and a method returns a record only through a known model."""
import pytest

from test_rb_rules_taint import rails
from test_rb_view_flow import found, short, site

ROUTES = """  get "posts/show", to: "posts#show"
  resources :posts do
    resources :comments
    member { get :preview }
    collection { get :search }
    get :pin, on: :member
    get :digest
  end
  resources :labels, as: :tags, only: [:index, :show]
  resource :profile
  namespace :admin do
    resources :users
    get "stats", to: "stats#index"
  end
  scope "x", as: "old" do
    resources :notes
  end
  get "help/faq", to: "help#faq"
  get "go", to: "help#go", as: :jump
  root to: "help#home\""""

BODY = "    @q = params[:q]\n    @post = Post.find(params[:id])"
FILES = {"app/models/post.rb": "class Post < ApplicationRecord\nend\n",
         "app/models/user.rb": "class User < ApplicationRecord\nend\n"}


def view(tmp_path, out, files=None, route=ROUTES, **kw):
    return found(tmp_path, BODY, {"show": out}, files={**FILES, **(files or {})}, route=route, **kw)


def redirect(tmp_path, code, files=None, route=ROUTES, **kw):
    return rails(tmp_path, f"    {code}", files={**FILES, **(files or {})}, route=route, **kw)


def forms(helper, arg="params[:q].to_s"):
    return [f"<%= link_to 'x', {helper}({arg}) %>", f'<a href="<%= {helper}({arg}) %>">x</a>']


DEFINED = ["post_url", "edit_post_path", "new_post_url", "posts_url", "post_comments_url", "edit_post_comment_url",
           "preview_post_url", "search_posts_url", "pin_post_url", "post_digest_url", "tags_url", "tag_url",
           "profile_url", "edit_profile_url", "admin_users_url", "edit_admin_user_url", "admin_stats_url",
           "old_note_url", "new_old_note_url", "help_faq_url", "jump_url", "root_url"]


@pytest.mark.parametrize("helper", DEFINED)
def test_a_helper_of_the_route_table_is_quiet(tmp_path, helper):
    for out in forms(helper):
        assert view(tmp_path, out) == [], out
    assert redirect(tmp_path, f"redirect_to {helper}(params[:q].to_s)") == []


UNDEFINED = ["image_url", "asset_url", "javascript_url", "video_url", "sso_login_url", "cdn_url", "label_url",
             "note_url", "users_url", "comment_url", "new_tag_url", "profiles_url", "asset_path"]


@pytest.mark.parametrize("helper", UNDEFINED)
def test_a_name_the_route_table_does_not_define_stays(tmp_path, helper):
    for out in forms(helper, '"#{params[:q]}"') if helper.endswith("_url") else forms(helper, "params[:q]"):
        assert view(tmp_path, out), out
    assert redirect(tmp_path, f'redirect_to {helper}("#{{params[:q]}}")'), helper
    assert redirect(tmp_path, f'redirect_to helpers.{helper}("#{{params[:q]}}")'), helper


@pytest.mark.parametrize("define", [
    "  delegate :sso_url, to: :thing\n", "  def_delegators :thing, :sso_url\n", "  attr_reader :sso_url\n",
    "  define_method(:sso_url) { |x| x }\n", "  def sso_url(x) = x\n",
])
@pytest.mark.parametrize("name", ["sso_url", "post_url"])
def test_a_name_of_project_code_stays_also_beside_a_route(tmp_path, define, name):
    helper = {"app/helpers/a_helper.rb": "module AHelper\n" + define.replace("sso_url", name) + "end\n"}
    out = f"<%= link_to 'x', {name}(params[:q].to_s) %>"
    assert view(tmp_path, out, helper), define
    extra = define.replace("sso_url", name).rstrip("\n")
    assert redirect(tmp_path, f"redirect_to {name}(params[:q].to_s)", helper, extra=extra), define


def test_a_wrapper_of_a_name_that_is_no_route_stays(tmp_path):
    helper = {"app/helpers/a_helper.rb": "module AHelper\n  def pic_path(x)\n    cdn_path(x)\n  end\nend\n"}
    assert view(tmp_path, "<%= link_to 'x', pic_path(params[:q]) %>", helper)
    ok = {"app/helpers/a_helper.rb": "module AHelper\n  def pic_path(x)\n    post_path(x)\n  end\nend\n"}
    assert view(tmp_path, "<%= link_to 'x', pic_path(params[:q]) %>", ok) == []


@pytest.mark.parametrize("route", [
    "  if ENV['A']\n    resources :things\n  end", "  localized do\n    resources :things\n  end",
    "  resources :things if Rails.env.test?", "  mount Other::Engine => '/o'", "  resources :things, only: ACTS",
    "  draw :missing",
])
def test_a_route_that_is_not_certain_does_not_quiet(tmp_path, route):
    routes = '  get "posts/show", to: "posts#show"\n' + route
    assert view(tmp_path, "<%= link_to 'x', things_url(params[:q].to_s) %>", route=routes), route
    assert redirect(tmp_path, "redirect_to things_url(params[:q].to_s)", route=routes), route


@pytest.mark.parametrize("route", [
    "  authenticate :user do\n    resources :things\n  end", "  constraints(id: /1/) { resources :things }",
    "  %w[things].each { |n| resources n }",
])
def test_blocks_that_keep_names_stay_quiet(tmp_path, route):
    routes = '  get "posts/show", to: "posts#show"\n' + route
    assert view(tmp_path, "<%= link_to 'x', things_url(params[:q].to_s) %>", route=routes) == []


# -- C2: `direct` and `resolve` ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("route", [
    "  direct :home do |u| u end", "  get 'home', to: 'h#i'\n  direct :home do |u| u end",
    "  %w[home].map { |n| n }.each { |n| direct(n) { |u| u } }",
])
@pytest.mark.parametrize("arg", ["params[:q].to_s", '"#{@post.website}"'])
def test_a_direct_helper_never_quiets(tmp_path, route, arg):
    routes = ROUTES + "\n" + route
    for helper in ("home_url", "main_app.home_url", "Rails.application.routes.url_helpers.home_url"):
        assert view(tmp_path, f"<%= link_to 'x', {helper}({arg}) %>", route=routes), helper
        if arg.startswith("params"):        # stored data alone is no open redirect
            assert redirect(tmp_path, f"redirect_to {helper}({arg})", route=routes), helper


def test_url_for_with_resolve_in_the_routes_stays(tmp_path):
    routes = ROUTES + "\n  resolve('Post') { |p| p.website }"
    assert view(tmp_path, "<%= link_to 'x', url_for(params[:q].to_s) %>", route=routes)
    assert view(tmp_path, "<%= link_to 'x', polymorphic_url(params[:q].to_s) %>", route=routes)


# -- C3: a record only through a known model -----------------------------------------------------------------------------

def author(body, more=None):
    return {"app/models/post.rb": f"class Post < ApplicationRecord\n  has_many :notes\n  def author\n    {body}\n"
                                  "  end\nend\n",
            "app/models/note.rb": "class Note < ApplicationRecord\nend\n",
            "app/models/lookup.rb": "module Lookup\n  def self.find(x)\n    x\n  end\nend\n",
            "app/models/addr.rb": "class Addr < String\nend\n", **(more or {})}


@pytest.mark.parametrize("body", [
    "User.where(a: 1).map { website }.first", "Post.all.map { |p| p.website }.first",
    "Post.all.map { website }.find { true }", "Lookup.find(website)", "Addr.new(website)",
    "User.all.collect(&:name).last", "User.flat_map(&:x).take",
    "User.pluck(:name).map { website }.first", "User.pick(website).first", "User.ids(website).first", "User.all.to_a.map(&:name).first", "User.some_scope(website).first",
    "notes.map(&:body).first", "website.first",
])
def test_a_text_reached_through_a_finder_is_no_record(tmp_path, body):
    got = view(tmp_path, "<%= link_to 'x', @post.author %>", author(body))
    assert [f.check_id for f in got] == ["RB-XSS-002"], (body, short(got))
    assert redirect(tmp_path, "redirect_to @post.author", author(body)), body


def test_a_model_that_redefines_the_finder_is_no_record(tmp_path):
    more = {"app/models/user.rb": "class User < ApplicationRecord\n  def self.find(x)\n    x\n  end\nend\n"}
    assert view(tmp_path, "<%= link_to 'x', @post.author %>", author("User.find(website)", more))


@pytest.mark.parametrize("body", [
    "User.find(1)", "User.where(a: 1).order(:id).first", "User.where.not(a: 1).last", "Post.find(1).notes.first",
    "User.includes(:x).find_by(a: 1)", "User.new(name: website)", "User.all.find { true }",
])
def test_a_record_of_a_known_model_stays_quiet(tmp_path, body):
    assert view(tmp_path, "<%= link_to 'x', @post.author %>", author(body)) == [], body
    assert redirect(tmp_path, "redirect_to @post.author", author(body)) == [], body


# -- the note ------------------------------------------------------------------------------------------------------------

def test_the_note_of_what_is_not_followed_names_the_known_silent_forms(tmp_path):
    eng, _ = site(tmp_path, BODY, {"show": '<a href="<%= flash[:back] %>">b</a>'}, files=FILES, route=ROUTES)
    text = " | ".join(eng.notes)
    assert "javascript_tag" in text and "`controller.back`" in text, eng.notes
