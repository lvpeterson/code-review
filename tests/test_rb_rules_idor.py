"""`rules_idor.py` (RB-IDOR-001): records looked up by an id from the request without an ownership check."""
import shutil
from pathlib import Path

import pytest

from checks import idor as old_idor
from languages.ruby._base import engine_for
from languages.ruby.engine import entries
from languages.ruby.engine.project import get_project, reset_cache
from test_rb_entries import routes

LOCK = "GEM\n  specs:\n    rails (7.1.0)\n    devise (4.9.3)\n    pundit (2.3.1)\n    cancancan (3.5.0)\n"
AR = "class %s < ApplicationRecord\n%send\n"
BASE = {
    "Gemfile.lock": LOCK,
    "app/controllers/application_controller.rb":
        "class ApplicationController < ActionController::Base\n  before_action :authenticate_user!\nend\n",
    "app/models/application_record.rb": "class ApplicationRecord < ActiveRecord::Base\n  primary_abstract_class\nend\n",
    "app/models/post.rb": AR % ("Post", "  belongs_to :user\n  has_many :comments\n"),
    "app/models/comment.rb": AR % ("Comment", "  belongs_to :post\n"),
    "app/models/team.rb": AR % ("Team", "  has_many :posts\n"),
    "app/models/user.rb": AR % ("User", "  has_many :posts\n  has_many :comments\n"),
    "app/policies/post_policy.rb":
        "class PostPolicy\n  attr_reader :user, :record\n\n  def show?\n    record.user == user\n  end\n\n"
        "  def update?\n    record.user_id == user.id\n  end\n\n  class Scope\n    def resolve\n"
        "      scope.where(user: user)\n    end\n  end\nend\n",
    "app/models/ability.rb":
        "class Ability\n  include CanCan::Ability\n\n  def initialize(user)\n"
        "    can :manage, Post, user_id: user.id\n  end\nend\n",
}
SHOW = '  get "posts/:id", to: "posts#show"'
DEL = '  delete "posts/:id", to: "posts#show"'


def build(tmp_path, files, fws=("rails",)):
    for rel, body in {**BASE, **files}.items():
        if body is None:
            continue
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(body, encoding="utf-8")
    reset_cache()
    return engine_for(get_project(tmp_path), fws[0])


def every(eng):
    return [f for fs in eng.findings.values() for f in fs] + eng.routeless


def of(eng):
    return sorted((f for f in every(eng) if f.check_id == "RB-IDOR-001"), key=lambda f: (f.file, f.line))


def ctl(body, head="", extra="", name="PostsController"):
    return f"class {name} < ApplicationController\n{head}\n  def show\n{body}\n  end\n{extra}\nend\n"


def run(tmp_path, body, route=SHOW, files=None, **kw):
    return of(build(tmp_path, {"config/routes.rb": routes(route),
                               "app/controllers/posts_controller.rb": ctl(body, **kw), **(files or {})}))


def lookups(found):
    """The findings at a lookup (medium), not the low ones at a route."""
    return [f for f in found if f.severity == "medium"]


def where(found):
    return [(f.file.rsplit("/", 1)[-1], f.line, f.confidence) for f in found]


# -- lookup forms ----------------------------------------------------------------------------------------------------

FORMS = [
    "    @post = Post.find(params[:id])",
    "    @post = Post.find_by(id: params[:id])",
    "    @post = Post.find_by!(id: params[:id])",
    "    @post = Post.find_by_id(params[:id])",
    "    @post = Post.where(id: params[:id]).first",
    "    @post = Post.includes(:user).find(params[:id])",
    "    @post = Post.find(params[:id].to_i)",
    "    @ok = Post.exists?(params[:id])",
    "    Post.destroy(params[:id])",
    "    Post.delete(params[:id])",
    '    Post.update(params[:id], title: "x")',
    '    Post.where(id: params[:id]).update_all(title: "x")',
    '    @post = Post.where("id = ?", params[:id]).first',
    "    @post = Post.friendly.find(params[:id])",
]


@pytest.mark.parametrize("line", FORMS)
def test_each_lookup_form_is_reported(tmp_path, line):
    found = run(tmp_path, line + "\n    head :ok")
    assert [(f.severity, f.line) for f in found] == [("medium", 4)], [f.description for f in found]
    assert found[0].route.path == "/posts/:id" and "params[:id]" in found[0].description


def test_a_lookup_without_request_data_is_not_reported(tmp_path):
    assert run(tmp_path, "    @post = Post.find(current_user.last_post_id)\n    head :ok",
               route='  get "posts/last", to: "posts#show"') == []


@pytest.mark.parametrize("line", ["    Net::HTTP.get(URI(params[:q]))", "    HTTP.get(params[:q])",
                                  "    Faraday.get(params[:q])", "    Cache.get(params[:q])"])
def test_a_get_that_is_no_record_lookup(tmp_path, line):
    assert lookups(run(tmp_path, line + "\n    head :ok")) == []


# -- certain or review -----------------------------------------------------------------------------------------------

WRITES = [
    "    @post = Post.find(params[:id])\n    @post.destroy\n    head :ok",
    "    Post.find(params[:id]).destroy\n    head :ok",
    "    Post.destroy(params[:id])\n    head :ok",
    "    post = Post.find_by(id: params[:id])\n    post.update(title: params[:title])\n    head :ok",
]


@pytest.mark.parametrize("body", WRITES)
def test_a_write_on_a_record_found_by_a_raw_id_is_certain(tmp_path, body):
    (f,) = run(tmp_path, body, route=DEL)
    assert (f.confidence, f.severity, f.line) == (None, "medium", 4), f.description
    assert "DELETE /posts/:id" in f.description


def test_a_callback_that_loads_the_record_and_an_action_that_destroys_it_is_certain(tmp_path):
    (f,) = run(tmp_path, "    @post.destroy\n    head :ok", route=DEL, head="  before_action :load",
               extra="  private\n\n  def load\n    @post = Post.find(params[:id])\n  end")
    assert f.confidence is None, f.description


@pytest.mark.parametrize("route", [SHOW, DEL, '  post "posts/:id", to: "posts#show"'])
def test_a_read_is_review_whatever_the_verb(tmp_path, route):
    (f,) = run(tmp_path, "    @post = Post.find(params[:id])\n    render json: @post", route=route)
    assert f.confidence == "REVIEW" and "may be public" in f.description


DOUBTS = {
    "condition": dict(body="    @post = Post.find(params[:id])\n    return head(:forbidden) if locked\n"
                           "    @post.destroy\n    head :ok"),
    "condition after": dict(body="    @post = Post.find(params[:id])\n    if @post.locked?\n      head :ok\n"
                                 "    else\n      @post.destroy\n      head :ok\n    end"),
    "unknown call": dict(body="    @post = Post.find(params[:id])\n    ensure_allowed(@post)\n    @post.destroy\n"
                              "    head :ok"),
    "custom callback": dict(head="  before_action :gate",
                            extra="  private\n\n  def gate\n    head(:forbidden) unless request.local?\n  end"),
    "missing callback": dict(head="  before_action :require_owner"),
    "block callback": dict(head="  before_action { head :forbidden unless Flags.on? }"),
    "role elsewhere": dict(head="  before_action :authenticate_admin!"),
    "current_user": dict(body="    @post = Post.find(params[:id])\n    Audit.note(current_user, @post)\n"
                              "    @post.destroy\n    head :ok"),
    "no login": dict(head="  skip_before_action :authenticate_user!"),
    "default_scope": dict(files={"app/models/post.rb": AR % ("Post", "  default_scope { where(a: Current.id) }\n")}),
    "unknown macro": dict(files={"app/models/post.rb": AR % ("Post", "  acts_as_tenant :account\n")}),
    "model callback": dict(files={"app/models/post.rb": AR % ("Post", "  before_destroy :mine!\n")}),
    "model unread": dict(files={"app/models/post.rb": None}),
    "controller macro": dict(head="  set_current_tenant_through_filter"),
    "rescued": dict(body="    begin\n      Post.find(params[:id]).destroy\n    rescue StandardError\n      nil\n"
                         "    end\n    head :ok"),
}


@pytest.mark.parametrize("name", DOUBTS)
def test_anything_that_could_be_a_check_is_review(tmp_path, name):
    case = dict(DOUBTS[name])
    body = case.pop("body", "    @post = Post.find(params[:id])\n    @post.destroy\n    head :ok")
    (f,) = lookups(run(tmp_path, body, route=DEL, **case))
    assert f.confidence == "REVIEW", f.description


def test_an_admin_route_is_review_and_says_so(tmp_path):
    body = "class Admin::PostsController < ApplicationController\n  def destroy\n" \
           "    Post.find(params[:id]).destroy\n    head :ok\n  end\nend\n"
    (f,) = of(build(tmp_path, {"config/routes.rb": routes("  namespace :admin do\n    resources :posts, only: "
                                                          "[:destroy]\n  end"),
                               "app/controllers/admin/posts_controller.rb": body}))
    assert f.confidence == "REVIEW" and "admin" in f.description


# -- scoped ----------------------------------------------------------------------------------------------------------

SCOPED = {
    "association": "    @post = current_user.posts.find(params[:id])",
    "where on association": "    @post = current_user.posts.where(id: params[:id]).first",
    "chain": "    @post = current_user.posts.includes(:comments).find_by!(id: params[:id])",
    "local scope": "    scope = current_user.posts\n    @post = scope.find(params[:id])",
    "policy_scope": "    @post = policy_scope(Post).find(params[:id])",
    "accessible_by": "    @post = Post.accessible_by(current_ability).find(params[:id])",
    "owner condition": "    @post = Post.where(user: current_user).find(params[:id])",
    "owner key": "    @post = Post.find_by(id: params[:id], user_id: current_user.id)",
    "authorize": "    @post = Post.find(params[:id])\n    authorize @post",
    "authorize query": "    @post = Post.find(params[:id])\n    authorize @post, :update?\n    @post.destroy",
    "authorize!": "    @post = Post.find(params[:id])\n    authorize! :read, @post",
    "authorize inline": "    @post = authorize Post.find(params[:id])",
    "guard": "    @post = Post.find(params[:id])\n    return head(:forbidden) if @post.user != current_user\n"
             "    @post.destroy",
    "guard unless": "    @post = Post.find(params[:id])\n    raise 'no' unless @post.user_id == current_user.id\n"
                    "    @post.destroy",
    "nested": "    @post = current_user.posts.find(params[:post_id])\n    @comment = @post.comments.find(params[:id])",
    "own record": "    @user = User.find(params[:id])\n    return head(:forbidden) unless @user == current_user",
}
NESTED = '  get "posts/:post_id/comments/:id", to: "posts#show"'


@pytest.mark.parametrize("name", SCOPED)
def test_each_scoped_form_is_quiet(tmp_path, name):
    found = run(tmp_path, SCOPED[name] + "\n    head :ok", route=NESTED if name == "nested" else SHOW)
    assert found == [], [f.description for f in found]


BROKEN = {
    "guard or admin": "    @post = Post.find(params[:id])\n"
                      "    raise 'no' unless @post.user == current_user || current_user.admin?",
    "authorize another": "    @post = Post.find(params[:id])\n    authorize @other",
    "authorize class": "    @post = Post.find(params[:id])\n    authorize Post",
    "authorize one branch": "    @post = Post.find(params[:id])\n    authorize @post if params[:check]",
    "authorize after destroy": "    @post = Post.find(params[:id])\n    @post.destroy\n    authorize @post",
    "authorize after render": "    @post = Post.find(params[:id])\n    render json: @post\n    authorize @post",
    "authorize after return": "    @post = Post.find(params[:id])\n    return if flag\n    authorize @post",
    "authorize rescued": "    @post = Post.find(params[:id])\n    authorize @post rescue nil",
    "authorize in begin": "    @post = Post.find(params[:id])\n    begin\n      authorize @post\n    rescue\n"
                          "    end",
    "allowed_to ignored": "    @post = Post.find(params[:id])\n    allowed_to?(:show?, @post)",
    "one branch current_user": "    scope = Post\n    if params[:mine]\n      scope = current_user.posts\n    end\n"
                               "    @post = scope.find(params[:id])",
    "param owner": "    @post = Post.where(user_id: params[:user_id]).find(params[:id])",
    "non owner condition": "    @post = Post.find_by(id: params[:id], locale: current_user.locale)",
    "not owner": "    @post = Post.where.not(user_id: current_user.id).find(params[:id])",
    "unscoped": "    @post = current_user.posts.unscoped.find(params[:id])",
    "class of current": "    @post = current_user.class.find(params[:id])",
    "admin ternary": "    scope = current_user.admin? ? Post : current_user.posts\n"
                     "    @post = scope.find(params[:id])",
    "guard only logs": "    @post = Post.find(params[:id])\n    Rails.logger.warn('x') if @post.user != current_user",
    "guard goes on": "    @post = Post.find(params[:id])\n    redirect_to '/' if @post.user != current_user\n"
                     "    @post.destroy",
    "guard other": "    @post = Post.find(params[:id])\n    return head(:forbidden) if @other.user != current_user",
    "guard and more": "    @post = Post.find(params[:id])\n"
                      "    return head(:forbidden) if @post.user != current_user && params[:strict]",
    "nested child by id": "    @post = current_user.posts.find(params[:post_id])\n"
                          "    @comment = Comment.find(params[:id])",
}


@pytest.mark.parametrize("name", BROKEN)
def test_each_broken_scope_is_reported(tmp_path, name):
    found = run(tmp_path, BROKEN[name] + "\n    head :ok", route=NESTED if name.startswith("nested") else SHOW)
    assert any(f.severity == "medium" for f in found), (name, [f.description for f in found])


OWNERS = {
    "from params": ("def current_team\n    @current_team ||= Team.find(params[:team_id])\n  end", False),
    "session or params": ("def current_team\n    Team.find(session[:team_id] || params[:team_id])\n  end", False),
    "first": ("def current_team\n    Team.first\n  end", False),
    "session": ("def current_team\n    Team.find(session[:team_id])\n  end", True),
    "from the user": ("def current_team\n    current_user.team\n  end", True),
}


@pytest.mark.parametrize("name", OWNERS)
def test_current_noun_is_an_owner_only_when_it_comes_from_the_login(tmp_path, name):
    method, scoped = OWNERS[name]
    found = lookups(run(tmp_path, "    @post = current_team.posts.find(params[:id])\n    head :ok",
                        extra="  private\n\n  " + method))
    assert any(f.line == 4 for f in found) is not scoped, [f.description for f in found]


def test_a_session_key_written_from_params_is_no_login(tmp_path):
    found = run(tmp_path, "    @post = current_team.posts.find(params[:id])\n    head :ok",
                extra="  def pick\n    session[:team_id] = params[:team_id]\n    head :ok\n  end\n\n"
                      "  private\n\n  def current_team\n    Team.find(session[:team_id])\n  end")
    assert any(f.line == 4 for f in lookups(found))


def test_a_project_authorize_that_cannot_reject_does_not_count(tmp_path):
    body = "    @post = Post.find(params[:id])\n    authorize @post\n    head :ok"
    assert lookups(run(tmp_path, body, extra="  private\n\n  def authorize(x)\n    true\n  end"))


def test_a_project_authorize_that_raises_counts(tmp_path):
    body = "    @post = Post.find(params[:id])\n    authorize @post\n    head :ok"
    assert run(tmp_path, body, extra="  private\n\n  def authorize(x)\n"
               "    raise 'no' unless x.user == current_user\n  end") == []


def test_a_policy_scope_that_gives_everything_does_not_count(tmp_path):
    policy = "class PostPolicy\n  class Scope\n    def resolve\n      scope.all\n    end\n  end\nend\n"
    found = run(tmp_path, "    @post = policy_scope(Post).find(params[:id])\n    head :ok",
                files={"app/policies/post_policy.rb": policy})
    assert lookups(found)


@pytest.mark.parametrize("macro, quiet", [("load_and_authorize_resource", True),
                                          ("load_and_authorize_resource only: [:show]", True),
                                          ("load_and_authorize_resource only: [:index]", False),
                                          ("load_and_authorize_resource except: [:show]", False),
                                          ("load_and_authorize_resource :team", False),
                                          ("authorize_resource", False)])
def test_cancan_covers_its_own_action_and_model(tmp_path, macro, quiet):
    found = run(tmp_path, "    @post = Post.find(params[:id])\n    head :ok", head="  " + macro)
    assert (found == []) is quiet, [f.description for f in found]


def test_cancan_that_loads_the_record_itself_is_quiet(tmp_path):
    assert run(tmp_path, "    head :ok", head="  load_and_authorize_resource") == []


def test_a_scoped_lookup_in_one_route_does_not_clear_another(tmp_path):
    body = ("class PostsController < ApplicationController\n  before_action :load\n\n  def show\n    authorize @post\n"
            "    head :ok\n  end\n\n  def edit\n    head :ok\n  end\n\n  private\n\n  def load\n"
            "    @post = Post.find(params[:id])\n  end\nend\n")
    (f,) = of(build(tmp_path, {"config/routes.rb": routes('  get "posts/:id", to: "posts#show"\n'
                                                          '  get "posts/:id/edit", to: "posts#edit"'),
                               "app/controllers/posts_controller.rb": body}))
    assert f.line == 16 and "/posts/:id/edit" in f.description


def test_many_routes_through_one_callback_are_one_finding(tmp_path):
    body = ("class PostsController < ApplicationController\n  before_action :load\n\n  def show\n    head :ok\n  end\n"
            "\n  def edit\n    head :ok\n  end\n\n  private\n\n  def load\n    @post = Post.find(params[:id])\n"
            "  end\nend\n")
    (f,) = of(build(tmp_path, {"config/routes.rb": routes('  get "posts/:id", to: "posts#show"\n'
                                                          '  get "posts/:id/edit", to: "posts#edit"'),
                               "app/controllers/posts_controller.rb": body}))
    assert "/posts/:id" in f.description and "/posts/:id/edit" in f.description


# -- lookups elsewhere ----------------------------------------------------------------------------------------------

def test_a_lookup_in_a_service_object(tmp_path):
    service = "class Finder\n  def call(id)\n    Post.find(id)\n  end\nend\n"
    (f,) = run(tmp_path, "    @post = Finder.new.call(params[:id])\n    head :ok",
               files={"app/services/finder.rb": service})
    assert (f.file.endswith("finder.rb"), f.line, f.confidence) == (True, 3, "REVIEW")


def test_a_lookup_in_a_model_method(tmp_path):
    model = "class Post < ApplicationRecord\n  def self.open(id)\n    find(id)\n  end\nend\n"
    (f,) = run(tmp_path, "    @post = Post.open(params[:id])\n    head :ok",
               files={"app/models/post.rb": model})
    assert (f.file.endswith("post.rb"), f.line) == (True, 3)


def test_a_constrained_id_is_still_a_lookup(tmp_path):
    (f,) = run(tmp_path, "    Post.find(params[:id]).destroy\n    head :ok",
               route='  delete "posts/:id", to: "posts#show", constraints: { id: /\\d+/ }')
    assert f.severity == "medium" and f.line == 4


def test_an_extra_id_field_is_reported(tmp_path):
    (f,) = run(tmp_path, "    @team = Team.find(params[:team_id])\n    head :ok",
               route='  post "posts", to: "posts#show"')
    assert "team_id" in f.description


# -- coverage: a route keeps a finding unless it is proven ------------------------------------------------------------

def one_low(found):
    assert [(f.severity, f.confidence, f.file.endswith("routes.rb")) for f in found] == [("low", "REVIEW", True)], \
        [(f.file, f.line, f.description) for f in found]
    return found[0]


KEPT = {
    "gem call": "    @post = SomeGem.fetch(params[:id])\n    head :ok",
    "bare unknown call": "    @post = load_record\n    head :ok",
    "alias": "    key = params[:id]\n    @thing = Lookup.run(key)\n    head :ok",
    "whole params": "    Lookup.run(params)\n    head :ok",
    "params.values": "    Lookup.run(params.values.first)\n    head :ok",
    "request": "    Lookup.run(request.path_parameters)\n    head :ok",
    "permit": "    current_user.posts.create(params.permit(:id))\n    head :ok",
    "condition": "    head :ok if params[:id]",
    "scoped and more": "    @post = current_user.posts.find(params[:id])\n    Lookup.run(params[:id])\n    head :ok",
    "send": "    send(params[:kind])\n    head :ok",
    "missing template": "    @post = current_user.posts.find(params[:id])",
    "missing action body": "    super\n    head :ok",
}


@pytest.mark.parametrize("name", KEPT)
def test_an_unproven_route_keeps_a_finding(tmp_path, name):
    f = one_low(run(tmp_path, KEPT[name]))
    assert "id" in f.description and f.route.path == "/posts/:id"


@pytest.mark.parametrize("name, kw", [
    ("missing callback", dict(head="  before_action :set_thing")),
    ("unknown macro", dict(head="  expose :post")),
    ("unknown superclass", dict(files={"app/controllers/application_controller.rb":
                                       "class ApplicationController < Gem::Base\nend\n"})),
    ("view reads it", dict(files={"app/views/posts/show.html.erb": "<%= Post.find(params[:id]).title %>\n"})),
    ("layout reads params", dict(files={"app/views/layouts/a.html.erb": "<%= x(params) %>\n"})),
    ("helper reads it", dict(files={"app/helpers/a_helper.rb":
                                    "module AHelper\n  def a\n    Post.find(params[:id])\n  end\nend\n"})),
    ("partial file", dict(extra="  def broken(\n")),
])
def test_what_is_not_followed_keeps_the_route_finding(tmp_path, name, kw):
    found = run(tmp_path, "    head :ok", **kw)
    assert [f for f in found if f.file.endswith("routes.rb")], [(f.file, f.line) for f in found]


def test_an_unresolved_action_keeps_the_route_finding(tmp_path):
    one_low(of(build(tmp_path, {"config/routes.rb": routes('  get "posts/:id", to: "nope#show"')})))


def test_a_run_over_budget_keeps_the_route_finding(tmp_path, monkeypatch):
    monkeypatch.setattr(entries, "TAINT_BUDGET_S", -1)
    one_low(run(tmp_path, "    @post = current_user.posts.find(params[:id])\n    head :ok"))


@pytest.mark.parametrize("body", [
    "    head :ok",
    "    @post = current_user.posts.find(params[:id])\n    render json: @post",
    "    @post = current_user.posts.find(params[:id])\n    head :ok\n    render json: { page: params[:page] }",
    "    @post = current_user.posts.find(params[:id])\n    @post.update(post_params)\n    redirect_to posts_path",
])
def test_a_proven_route_is_quiet(tmp_path, body):
    found = run(tmp_path, body, extra="  private\n\n  def post_params\n    params.require(:post).permit(:title)\n"
                                      "  end",
                files={"app/views/layouts/a.html.erb": "<%= params[:controller] %>\n"})
    assert found == [], [f.description for f in found]


def test_a_sinatra_block_parameter_keeps_the_route_finding(tmp_path):
    app = "class Web < Sinatra::Base\n  get '/notes/:id' do |id|\n    Note.get(id).to_s\n  end\nend\n"
    files = {"Gemfile.lock": "GEM\n  specs:\n    sinatra (4.0.0)\n", "web.rb": app,
             "app/controllers/application_controller.rb": None}
    found = of(build(tmp_path, files, ("sinatra",)))
    assert [f.line for f in found] and all(f.confidence == "REVIEW" for f in found)


@pytest.mark.parametrize("fw, app", [
    ("sinatra", "class Web < Sinatra::Base\n  delete '/notes/:id' do\n    Note.get(params[:id]).destroy\n  end\nend\n"),
    ("grape", "class Api < Grape::API\n  delete 'notes/:id' do\n    Note.find(params[:id]).destroy\n  end\nend\n"),
])
def test_sinatra_and_grape_lookups(tmp_path, fw, app):
    files = {"Gemfile.lock": f"GEM\n  specs:\n    {fw} (4.0.0)\n", "web.rb": app,
             "app/controllers/application_controller.rb": None}
    (f,) = of(build(tmp_path, files, (fw,)))
    assert (f.file, f.line, f.severity, f.confidence) == ("web.rb", 3, "medium", "REVIEW")


# -- old against new ------------------------------------------------------------------------------------------------

FIXTURES = Path(__file__).parent / "fixtures" / "ruby"
# routes IDOR-001 reported that are proven quiet now, with the scoped lookup that clears each
CLEARED = {
    # no fixture has views, so no implicit render is proven: every route keeps a finding
    "rails42": {},
    "rails7": {},
    "sinatra_classic": {},
    "sinatra_modular": {},
}


@pytest.mark.parametrize("name", CLEARED)
def test_every_route_idor_001_reported_is_reported_or_proven(name):
    reset_cache()
    eng = engine_for(get_project(FIXTURES / name), "rails" if name.startswith("rails") else "sinatra")
    everything = [r for rs in eng.routes.values() for r in rs]
    found = of(eng)
    assert not [f for f in every(eng) if f.check_id == "IDOR-001"]
    cleared = set()
    for old in old_idor.check_id_param_routes(everything):
        route = f"{'/'.join(old.route.methods)} {old.route.path}"
        if not any(f.route is old.route or route + "," in f.description or route + "." in f.description
                   for f in found):
            cleared.add(route)
    assert cleared == set(CLEARED[name])


def test_scoped_lookups_clear_the_fixture_routes_once_their_templates_exist(tmp_path):
    shutil.copytree(FIXTURES / "rails42", tmp_path, dirs_exist_ok=True)
    for view in ("articles/edit", "articles/update", "articles/destroy", "articles/publish", "comments/edit",
                 "comments/update", "comments/destroy"):
        (tmp_path / f"app/views/{view}.html.erb").parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / f"app/views/{view}.html.erb").write_text("<p>ok</p>\n", encoding="utf-8")
    # the fixture has no model of the person: what it has is what `has_many` there says
    (tmp_path / "app/models").mkdir(parents=True, exist_ok=True)
    (tmp_path / "app/models/user.rb").write_text(AR % ("User", "  has_many :articles\n  has_many :comments\n"),
                                                 encoding="utf-8")
    reset_cache()
    eng = engine_for(get_project(tmp_path), "rails")
    kept = " ".join(f.description for f in of(eng))
    for route in ("/comments/:id/edit", "/comments/:id", "/articles/:id/edit", "/articles/:id"):
        for verb in ("PATCH", "PUT", "DELETE"):
            assert f"{verb} {route}." not in kept, route
    assert "GET /articles/:id/edit." not in kept and "POST /articles/:id/publish." not in kept
    assert "GET /articles/:id." in kept and "GET /comments/:id." in kept


# -- look-alikes of a scope ------------------------------------------------------------------------------------------

FIND = "    @post = Post.find(params[:id])\n"
TRICKS = {
    "write before authorize": "    @post = Post.find(params[:id]).destroy\n    authorize @post",
    "destroyed then authorized": "    @post = Post.destroy(params[:id])\n    authorize @post",
    "authorize a part": "    @post = authorize Post.find(params[:id]).user",
    "gem helper first": FIND + "    publish_resource\n    authorize @post",
    "super first": FIND + "    super\n    authorize @post",
    "any predicate": FIND + "    raise 'no' unless @post.user == current_user || current_user.active?",
    "account is a user id": "    @post = Post.find_by(id: params[:id], account_id: current_user.id)",
    "a later other record": "    @post = Post.where(id: params[:id]).first.comments.where(user: current_user)",
    "out through another record": "    @post = Post.find_by(user: current_user).category.posts.find(params[:id])",
    "a later or": "    @post = current_user.posts.where(id: params[:id]).or(Post.where(open: true))",
    "not an association": "    @post = current_user.every_post.find(params[:id])",
    "parameter scope": "    @post = lookup(Post, params[:id])",
    "block parameter": "    scope = current_user.posts\n    [Post].each { |scope| @post = scope.find(params[:id]) }",
}


@pytest.mark.parametrize("name", TRICKS)
def test_what_only_looks_like_a_scope_is_reported(tmp_path, name):
    extra = "  private\n\n  def lookup(scope, id)\n    scope ||= current_user.posts\n    scope.find(id)\n  end"
    found = run(tmp_path, TRICKS[name] + "\n    head :ok", extra=extra if name == "parameter scope" else "")
    assert lookups(found), [f.description for f in found]


def test_a_return_in_a_callback_does_not_stop_the_action(tmp_path):
    found = run(tmp_path, "    @post.destroy\n    head :ok", head="  before_action :load", route=DEL,
                extra="  private\n\n  def load\n    @post = Post.find(params[:id])\n"
                      "    return if @post.user != current_user\n  end")
    assert lookups(found)


def test_a_redirect_that_ends_a_callback_does_stop_it(tmp_path):
    found = run(tmp_path, "    @post.destroy\n    head :ok", head="  before_action :load", route=DEL,
                extra="  private\n\n  def load\n    @post = Post.find(params[:id])\n"
                      "    redirect_to root_path if @post.user != current_user\n  end")
    assert found == [], [f.description for f in found]


@pytest.mark.parametrize("method", [
    "User.find_by(email: params[:email])", "User.find(params[:author_id])",
    "User.find(session[:user_id] || request.headers['X-User-Id'])", "User.find(cookies[:user_id])",
    "p = params\n    User.find(session[:user_id] || p[:id])"])
def test_a_current_user_the_request_picks_is_no_owner(tmp_path, method):
    found = run(tmp_path, "    @post = current_user.posts.find(params[:id])\n    head :ok",
                extra=f"  private\n\n  def current_user\n    {method}\n  end")
    assert any(f.line == 4 for f in lookups(found)), [f.description for f in found]


def test_a_cancan_that_loads_by_another_column_does_not_cover_find(tmp_path):
    assert run(tmp_path, FIND + "    head :ok", head="  load_and_authorize_resource find_by: :slug")


@pytest.mark.parametrize("kw", [
    dict(files={"app/views/posts/show.json.jbuilder": "json.a Post.find(params[:id])\n"}),
    dict(files={"app/components/a.rb": "class A\n  def x\n    helpers.params[:id]\n  end\nend\n"}),
    dict(head="  before_action :authenticate_project!"),
])
def test_what_else_may_read_the_id_keeps_the_route_finding(tmp_path, kw):
    assert [f for f in run(tmp_path, "    head :ok", **kw) if f.file.endswith("routes.rb")]


@pytest.mark.parametrize("body, extra", [
    ("    Lookup.run(self)\n    head :ok", ""),
    ("    a\n    head :ok", "  private\n\n" + "".join(f"  def {a}\n    {b}\n  end\n" for a, b in
                                                     zip("abcdef", ["b", "c", "d", "e", "f", "params[:id]"]))),
])
def test_what_is_handed_on_or_too_deep_keeps_the_route_finding(tmp_path, body, extra):
    assert run(tmp_path, body, extra=extra)


@pytest.mark.parametrize("files", [
    {"config/initializers/t.rb": "ActiveSupport.on_load(:active_record) { include Tenant }\n"},
    {"app/models/post.rb": AR % ("Post", "  validates :user_id, mine: true\n")},
])
def test_what_may_refuse_from_the_model_is_review(tmp_path, files):
    (f,) = lookups(run(tmp_path, "    Post.find(params[:id]).destroy\n    head :ok", route=DEL, files=files))
    assert f.confidence == "REVIEW"
