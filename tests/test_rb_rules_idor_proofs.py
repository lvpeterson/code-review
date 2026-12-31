"""RB-IDOR-001: quiet and certain are short closed lists; each look-alike that is not on them stays reported."""
import pytest

from checks import idor as old_idor
from test_rb_rules_idor import AR, DEL, SHOW, build, ctl, lookups, of, routes

PRIVATE = "  private\n\n"
FIND = "    @post = Post.find(params[:id])\n"
OK = "\n    head :ok"
POLICY = "app/policies/post_policy.rb"
ABILITY = "app/models/ability.rb"
CTL = "app/controllers/posts_controller.rb"
APP = "app/controllers/application_controller.rb"
BASE_APP = ("class ApplicationController < ActionController::Base\n  before_action :authenticate_user!\n%send\n")


def policy(body):
    return "class PostPolicy < ApplicationPolicy\n%s\nend\n" % body


def ability(rule):
    return ("class Ability\n  include CanCan::Ability\n  def initialize(user)\n    %s\n  end\nend\n" % rule)


POST = AR % ("Post", "  belongs_to :user\n  belongs_to :category\n  has_many :comments\n")
MORE = {
    "app/models/category.rb": AR % ("Category", "  has_many :posts\n"),
    "app/models/post.rb": POST,
    "app/models/comment.rb": AR % ("Comment", "  belongs_to :post\n  belongs_to :user\n"),
    "app/models/team.rb": AR % ("Team", "  has_many :posts\n  has_many :users\n"),
    "app/models/user.rb": AR % ("User", "  belongs_to :team\n  has_many :posts\n  has_many :comments\n"),
    POLICY: policy("  def show?\n    record.user == user\n  end\n\n  def destroy?\n    record.user_id == user.id\n"
                   "  end\n\n  class Scope < ApplicationPolicy::Scope\n    def resolve\n"
                   "      scope.where(user: user)\n    end\n  end"),
    ABILITY: ability("can :manage, Post, user_id: user.id"),
}


def engine(tmp_path, body, route=SHOW, files=None, **kw):
    return build(tmp_path, {**MORE, "config/routes.rb": routes(route), CTL: ctl(body + OK, **kw), **(files or {})})


def reported(tmp_path, body, **kw):
    """The route IDOR-001 reported is still reported."""
    eng = engine(tmp_path, body, **kw)
    assert old_idor.check_id_param_routes([r for rs in eng.routes.values() for r in rs])
    found = [f for f in of(eng) if "/posts/:id" in f.description]     # not of another action's own lookup
    assert found, "wrongly quiet"
    return found


def quiet(tmp_path, body, **kw):
    found = of(engine(tmp_path, body, **kw))
    assert found == [], [f.description for f in found]


def review(tmp_path, body="    @post = Post.find(params[:id])\n    @post.destroy", route=DEL, **kw):
    found = lookups(of(engine(tmp_path, body, route=route, **kw)))
    assert found and all(f.confidence == "REVIEW" for f in found), [(f.confidence, f.description) for f in found]


def certain(tmp_path, body="    @post = Post.find(params[:id])\n    @post.destroy", route=DEL, **kw):
    (f,) = lookups(of(engine(tmp_path, body, route=route, **kw)))
    assert f.confidence is None, f.description


# -- 1: a doubt inside a chain's receiver -------------------------------------------------------------------------------

CHAINS = {
    "unknown service": "    @t = Lookup.run(params[:id]).title",
    "new then call": "    PostFinder.new(params[:id]).call",
    "dataset": "    @o = DB[:orders].where(id: params[:id]).first",
    "find_by_sql": "    @p = Post.find_by_sql(['select * from posts where id = ?', params[:id]]).first",
    "other column": "    @p = Post.where(slug: params[:id]).first",
    "unknown bare": "    @p = load_thing(params[:id]).x",
    "handed self": "    X.go(self).y",
    "super": "    super.x",
    "method params": "    method(:params).call[:id]",
    "sliced": "    @p = Post.where(params.slice(:id)).first",
}


@pytest.mark.parametrize("name", CHAINS)
def test_a_doubt_in_a_receiver_is_not_lost(tmp_path, name):
    reported(tmp_path, CHAINS[name])


@pytest.mark.parametrize("body", [
    "    @t = current_user.posts.find(params[:id]).title.upcase",
    "    @t = current_user.posts.where(id: params[:id]).first.title"])
def test_a_scoped_chain_with_more_calls_stays_quiet(tmp_path, body):
    quiet(tmp_path, body)


# -- 2: a check on one branch only --------------------------------------------------------------------------------------

MEMO = PRIVATE + "  def post\n    @post ||= Post.find(params[:id])\n  end\n"
BRANCHES = {
    "if": "    if params[:check]\n      authorize post\n    end\n    post.destroy",
    "modifier": "    authorize post if params[:check]\n    post.destroy",
    "unless": "    authorize post unless current_user.admin?\n    post.destroy",
    "format": "    respond_to do |f|\n      f.html { authorize post }\n      f.json { render json: post }\n    end",
    "case": "    case params[:x]\n    when 'a' then authorize post\n    end\n    post.destroy",
    "guard in if": "    if params[:x]\n      raise 'no' if post.user != current_user\n    end\n    post.destroy",
}


@pytest.mark.parametrize("name", BRANCHES)
def test_a_check_on_one_branch_is_no_proof(tmp_path, name):
    reported(tmp_path, BRANCHES[name], extra=MEMO)


@pytest.mark.parametrize("body", ["    authorize post\n    post.destroy",
                                  "    raise 'no' if post.user != current_user\n    post.destroy"])
def test_a_check_on_every_path_of_a_memo_loader_is_quiet(tmp_path, body):
    quiet(tmp_path, body, extra=MEMO)


def test_a_loader_that_may_return_something_else_is_no_proof(tmp_path):
    reported(tmp_path, "    authorize load_all\n    @post.destroy",
             extra=PRIVATE + "  def load_all\n    @post = Post.find(params[:id])\n    current_user\n  end\n")


# -- 3: a policy, ability or scope that lets everyone through -----------------------------------------------------------

AUTHZ = FIND + "    authorize @post"
SCOPE = "    @post = policy_scope(Post).find(params[:id])"
APOLICY = "class ApplicationPolicy\n  attr_reader :user, :record\n%s\nend\n"


def rscope(body):
    return policy("  class Scope < ApplicationPolicy::Scope\n    def resolve\n%s\n    end\n  end" % body)


OPEN = {
    "true": (AUTHZ, {POLICY: policy("  def show?\n    true\n  end")}),
    "endless true": (AUTHZ, {POLICY: policy("  def show? = true")}),
    "inherited true": (AUTHZ, {POLICY: policy(""), "app/policies/application_policy.rb":
                               APOLICY % "  def show?\n    true\n  end"}),
    "no policy": (AUTHZ, {POLICY: None}),
    "no method": (AUTHZ, {POLICY: policy("")}),
    "one branch": (AUTHZ, {POLICY: policy("  def show?\n    if record.draft?\n      record.user == user\n    else\n"
                                          "      true\n    end\n  end")}),
    "or open": (AUTHZ, {POLICY: policy("  def show?\n    record.open? || record.user == user\n  end")}),
    "early true": (AUTHZ, {POLICY: policy("  def show?\n    return true if record.open?\n"
                                          "    record.user == user\n  end")}),
    "policy_class": (FIND + "    authorize @post, policy_class: OpenPolicy", {}),
    "scope all": (SCOPE, {POLICY: rscope("      scope.all")}),
    "scope bare": (SCOPE, {POLICY: rscope("      scope")}),
    "scope order": (SCOPE, {POLICY: rscope("      scope.order(:id)")}),
    "scope branch": (SCOPE, {POLICY: rscope("      if user\n        scope.all\n      end")}),
    "scope inherited": (SCOPE, {POLICY: policy("  class Scope < ApplicationPolicy::Scope\n  end"),
                                "app/policies/application_policy.rb":
                                APOLICY % "  class Scope\n    def resolve\n      scope.all\n    end\n  end"}),
    "scope missing": (SCOPE, {POLICY: None}),
    "ability all": ("    @post = Post.find(params[:id])\n    authorize! :destroy, @post",
                    {ABILITY: ability("can :manage, :all")}),
    "ability open rule": ("    @post = Post.find(params[:id])\n    authorize! :read, @post",
                          {ABILITY: ability("can :read, Post\n    can :update, Post, user_id: user.id")}),
    "ability missing": ("    @post = Post.find(params[:id])\n    authorize! :read, @post", {ABILITY: None}),
    "accessible all": ("    @post = Post.accessible_by(current_ability).find(params[:id])",
                       {ABILITY: ability("can :manage, :all")}),
    "cancan all": ("    @post.destroy", {ABILITY: ability("can :manage, :all")}),
    "own authorize nil": (AUTHZ, {}),
}


@pytest.mark.parametrize("name", OPEN)
def test_an_authorizer_that_lets_everyone_through_is_no_proof(tmp_path, name):
    body, files = OPEN[name]
    kw = {}
    if name == "cancan all":
        kw["head"] = "  load_and_authorize_resource"
    if name == "own authorize nil":
        kw["extra"] = PRIVATE + "  def authorize(x)\n    raise 'no' if x.nil?\n  end\n"
    reported(tmp_path, body, files=files, **kw)


NARROW = {
    "policy method": (AUTHZ, {}),
    "scope": (SCOPE, {}),
    "accessible": ("    @post = Post.accessible_by(current_ability).find(params[:id])", {}),
}


@pytest.mark.parametrize("name", NARROW)
def test_an_authorizer_that_names_the_user_is_quiet(tmp_path, name):
    body, files = NARROW[name]
    quiet(tmp_path, body, files=files)


ROLES_OR_HELPERS = {
    "policy helper": (AUTHZ, {POLICY: policy("  def show?\n    owner?\n  end\n\n  def owner?\n"
                                             "    record.user_id == user.id\n  end")}),
    "admin or owner": (AUTHZ, {POLICY: policy("  def show?\n    user.admin? || record.user == user\n  end")}),
    "role branch": ("    @post = Post.find(params[:id])\n    authorize! :read, @post",
                    {ABILITY: ability("if user.admin?\n      can :manage, :all\n    else\n"
                                      "      can :read, Post, user_id: user.id\n    end")}),
}


@pytest.mark.parametrize("name", ROLES_OR_HELPERS)
def test_a_role_or_a_helper_in_an_authorizer_is_no_proof(tmp_path, name):
    body, files = ROLES_OR_HELPERS[name]
    reported(tmp_path, body, files=files)


# -- 4: CanCan ----------------------------------------------------------------------------------------------------------

LAAR = "  load_and_authorize_resource"
CANCAN = {
    "skip authorize": dict(body="    @post.destroy", head=LAAR + "\n  skip_authorize_resource only: :show"),
    "skip nobody": dict(body="", head=LAAR + "\n  skip_authorize_resource only: :show"),
    "skip load": dict(body="    @post.destroy", head=LAAR + "\n  skip_load_and_authorize_resource only: :show"),
    "load only": dict(body="    @post.destroy", head="  load_resource"),
    "id_param": dict(body="    @post.destroy", head=LAAR + " id_param: :post_id"),
    "condition": dict(body="    @post.destroy", head=LAAR + " if: :html?"),
    "in the parent": dict(body="    @post.destroy", files={APP: BASE_APP % (LAAR + "\n")}),
}


@pytest.mark.parametrize("name", CANCAN)
def test_cancan_that_is_skipped_or_changed_is_no_proof(tmp_path, name):
    kw = dict(CANCAN[name])
    reported(tmp_path, kw.pop("body"), **kw)


def test_cancan_of_a_parent_resource_covers_its_own_parameter_only(tmp_path):
    files = {CTL: ctl("    Post.find(params[:id]).destroy\n    head :ok", head=LAAR + " :post",
                      name="CommentsController"),
             "app/controllers/comments_controller.rb": ctl("    Post.find(params[:id]).destroy\n    head :ok",
                                                           head=LAAR + " :post", name="CommentsController")}
    found = of(build(tmp_path, {**MORE, "config/routes.rb": routes('  delete "posts/:id", to: "comments#show"'),
                                **files}))
    assert found


def test_cancan_loading_its_own_record_is_quiet(tmp_path):
    quiet(tmp_path, "    @post.destroy", head=LAAR, route=DEL)


# -- 5 / 6: an owner that request data chooses ----------------------------------------------------------------------------

def cur(noun, methods, public="", head=""):
    return dict(body=f"    @post = current_{noun}.posts.find(params[:id])", head=head,
                extra=public + "\n" + PRIVATE + methods)


USER_BY_SESSION = "  def current_user\n    User.find_by(id: session[:uid])\n  end\n"
CURRENT = "  def current_team\n    Current.team\n  end\n"
SET = "  before_action :set_team"
OWNED = {
    "session in two steps": cur("user", USER_BY_SESSION, public="  def become\n    u = User.find(params[:id])\n"
                                "    session[:uid] = u.id\n    head :ok\n  end\n"),
    "team switch": cur("team", "  def current_team\n    @current_team ||= Team.find(session[:team_id])\n  end\n",
                       public="  def switch\n    @team = Team.find(params[:team_id])\n"
                              "    session[:team_id] = @team.id\n    head :ok\n  end\n"),
    "through session twice": cur("user", USER_BY_SESSION, public="  def a\n    session[:t] = params[:u]\n  end\n"
                                 "  def b\n    session[:uid] = session[:t]\n  end\n"),
    "through a helper": cur("user", USER_BY_SESSION + "\n  def keep(x)\n    session[:uid] = x\n  end\n",
                            public="  def become\n    keep(params[:id])\n  end\n"),
    "Current slug": cur("team", "  def set_team\n    Current.team = Team.find_by(slug: params[:team_slug])\n  end\n"
                        + CURRENT, head=SET),
    "Current two steps": cur("team", "  def set_team\n    t = Team.find(params[:team_id])\n"
                             "    Current.team = t\n  end\n" + CURRENT, head=SET),
    "Current subdomain": cur("team", "  def set_team\n    Current.team = Team.find_by(subdomain: request.subdomain)\n"
                             "  end\n" + CURRENT, head=SET),
    "subdomain": cur("team", "  def current_team\n    @current_team ||= Team.find_by(subdomain: request.subdomain)\n"
                     "  end\n"),
    "cookie": cur("user", "  def current_user\n    User.find_by(username: cookies[:username])\n  end\n"),
    "header": cur("user", "  def current_user\n    User.find_by(email: request.headers['X-Email'])\n  end\n"),
    "callback ivar": cur("user", "  def set_u\n    @current_user = User.find_by(username: params[:username])\n"
                         "  end\n  def current_user\n    @current_user ||= User.find_by(id: session[:user_id])\n"
                         "  end\n", head="  before_action :set_u"),
    "callback local": cur("user", "  def set_u\n    u = User.find(params[:as])\n    @current_user = u\n  end\n"
                          "  def current_user\n    @current_user ||= User.find_by(id: session[:user_id])\n  end\n",
                          head="  before_action :set_u"),
    "block callback": cur("user", "", head="  attr_reader :current_user\n"
                          "  before_action { @current_user = User.find_by(name: params[:name]) }"),
}


@pytest.mark.parametrize("name", OWNED)
def test_an_owner_the_request_chooses_is_no_owner(tmp_path, name):
    kw = dict(OWNED[name])
    found = reported(tmp_path, kw.pop("body"), **kw)
    at = next(n for n, line in enumerate((tmp_path / CTL).read_text().splitlines(), 1) if "current_" in line
              and ".posts.find" in line)
    assert any(f.severity == "medium" and f.line == at for f in found), [(f.line, f.description) for f in found]


LOGINS = {
    "password": "    user = User.find_by(email: params[:email])\n    if user&.authenticate(params[:password])\n"
                "      session[:uid] = user.id\n    end",
    "authenticate class": "    user = User.authenticate(params[:email], params[:password])\n"
                          "    session[:uid] = user.id",
    "sign up": "    @user = User.new(params.require(:user).permit(:email))\n    session[:uid] = @user.id if @user.save",
}


@pytest.mark.parametrize("name", LOGINS)
def test_a_checked_login_keeps_the_owner(tmp_path, name):
    kw = cur("user", USER_BY_SESSION, public="  def login\n" + LOGINS[name] + "\n    head :ok\n  end\n")
    quiet(tmp_path, kw.pop("body"), **kw)


def test_a_token_login_keeps_the_owner(tmp_path):
    kw = cur("user", "  def current_user\n    User.find_by(api_token: request.headers['Authorization'])\n  end\n")
    found = lookups(of(engine(tmp_path, kw.pop("body"), **kw)))     # the header read keeps the route finding
    assert found == [], [f.description for f in found]


# -- 7: a chain stays inside what the owner has -------------------------------------------------------------------------

OUT = {
    "category": "    @post = current_user.posts.first.category.posts.find(params[:id])",
    "through a variable": "    @p = current_user.posts.find(params[:post_id])\n"
                          "    @post = @p.category.posts.find(params[:id])",
    "post comments": "    @post = current_user.comments.find(params[:c]).post.comments.find(params[:id])",
    "a user's belongs_to record": "    @post = current_user.team.find(params[:id])",
    "raw sql": "    @post = current_user.posts.where('1=1) OR (1=1').find(params[:id])",
    "raw sql beside owner": "    @post = Post.where(user: current_user).where('a OR b').find(params[:id])",
    "not declared": "    @post = current_user.every_post.find(params[:id])",
    "through belongs_to after finder": "    @post = current_user.posts.find(params[:post_id]).category",
    "optional person": "    @post = Post.find_by(id: params[:id], user_id: current_user&.id)",
}


@pytest.mark.parametrize("name", OUT)
def test_a_chain_that_leaves_the_owner_is_no_proof(tmp_path, name):
    kw = {"head": "  skip_before_action :authenticate_user!"} if name == "optional person" else {}
    body = OUT[name]
    if name == "through belongs_to after finder":
        body += "\n    @x = @post.posts.find(params[:id])"
    reported(tmp_path, body, **kw)


INSIDE = {
    "team": "    @post = current_user.team.posts.find(params[:id])",
    "team users": "    @u = current_user.team.users.find(params[:id])",
    "nested": "    @p = current_user.posts.find(params[:id])\n    @c = @p.comments.find(params[:id])",
    "model scope": "    @post = current_user.posts.recent.find(params[:id])",
    "through": "    @c = current_user.post_comments.find(params[:id])",
}


@pytest.mark.parametrize("name", INSIDE)
def test_a_chain_inside_what_the_owner_has_is_quiet(tmp_path, name):
    files = {"app/models/post.rb": AR % ("Post", "  belongs_to :user\n  has_many :comments\n"
                                                 "  scope :recent, -> { order(:id) }\n"),
             "app/models/user.rb": AR % ("User", "  belongs_to :team\n  has_many :posts\n"
                                         "  has_many :post_comments, through: :posts, source: :comments\n")}
    quiet(tmp_path, INSIDE[name], files=files)


# -- 8: a deny branch that uses the record ------------------------------------------------------------------------------

LEAK = {
    "render record": "    return render(json: @post) if @post.user != current_user\n    @post.destroy",
    "render template": "    return render(:limited) if @post.user != current_user",
    "destroys first": "    if @post.user != current_user\n      @post.destroy\n      return\n    end",
    "message": "    raise \"no #{@post.body}\" if @post.user != current_user\n    @post.destroy",
    "handed on": "    if @post.user != current_user\n      Audit.note(@post)\n      return\n    end\n    @post.destroy",
    "else": "    if @post.user == current_user\n      @post.destroy\n    else\n      return render(json: @post)\n"
            "    end",
    "changes": "    if @post.user != current_user\n      @post.title = 'x'\n      return\n    end",
}


@pytest.mark.parametrize("name", LEAK)
def test_a_deny_branch_that_uses_the_record_is_no_guard(tmp_path, name):
    reported(tmp_path, FIND + LEAK[name])


@pytest.mark.parametrize("deny", [
    "return head(:forbidden)", "return redirect_to(root_path, alert: 'no')",
    "return render(plain: 'no', status: :forbidden)", "raise ActiveRecord::RecordNotFound"])
def test_a_plain_refusal_is_a_guard(tmp_path, deny):
    quiet(tmp_path, FIND + f"    {deny} if @post.user != current_user\n    @post.destroy")


# -- 9: code that is not examined ---------------------------------------------------------------------------------------

SCOPED = "    @post = current_user.posts.find(params[:id])"
VIEW = "app/views/posts/show.html.erb"
UNSEEN = {
    "layout method": dict(body="    render :show", head="  layout :pick",
                          extra=PRIVATE + "  def pick\n    Lookup.run(params[:id])\n  end\n", files={VIEW: "x"}),
    "url options": dict(extra="  def default_url_options\n    { p: Lookup.run(params[:id]) }\n  end\n"),
    "view request index": dict(files={VIEW: "<%= Post.find(request[:id]).title %>\n"}),
    "view request path": dict(files={VIEW: "<%= Post.find(request.path.split('/').last).title %>\n"}),
    "view class": dict(files={"app/views/posts/show.rb": "class Posts::Show < Phlex::HTML\n  def view_template\n"
                                                         "    Post.find(helpers.params[:id])\n  end\nend\n",
                              VIEW: "x"}),
}


@pytest.mark.parametrize("name", UNSEEN)
def test_code_that_is_not_examined_leaves_the_route_unproven(tmp_path, name):
    kw = dict(UNSEEN[name])
    reported(tmp_path, kw.pop("body", SCOPED), **kw)


SINATRA = "class Web < Sinatra::Base\n%send\n"
GET = "  get '/posts/:id' do\n    %s\n  end\n"


@pytest.mark.parametrize("app, extra", [
    (SINATRA % (GET % "erb :show"), {}),
    ("require 'sinatra'\n" + GET % "erb :show" + "__END__\n@@ show\n<%= Post.find(params[:id]) %>\n", {}),
    (SINATRA % ("  error do\n    Lookup.run(params[:id])\n  end\n" + GET % "'x'"), {}),
    (SINATRA % (GET % "erb :show"), {"views/show.erb": "<%= Post.find(request[:id]) %>\n"}),
])
def test_sinatra_code_that_is_not_examined(tmp_path, app, extra):
    files = {"Gemfile.lock": "GEM\n  specs:\n    sinatra (4.0.0)\n", "web.rb": app, APP: None, **extra}
    assert of(build(tmp_path, files, ("sinatra",)))


# -- 10, 11, 12: certain ------------------------------------------------------------------------------------------------

DELETE = 'delete "posts/:id", to: "posts#show"'


@pytest.mark.parametrize("opener", [
    "authenticate :user, ->(u) { u.boss? } do", "authenticate :user do", "authenticate :admin do",
    "authenticated :user, ->(u) { u.boss? } do", "constraints ->(r) { r.env['warden'].user.boss? } do",
    "constraints OwnerConstraint.new do", "constraints subdomain: 'ops' do"])
def test_a_route_under_a_condition_is_never_certain(tmp_path, opener):
    review(tmp_path, route=f"  {opener}\n    {DELETE}\n  end")


@pytest.mark.parametrize("who", ["employee", "admin_user", "member"])
def test_another_kind_of_login_is_never_certain(tmp_path, who):
    review(tmp_path, head=f"  before_action :authenticate_{who}!")


@pytest.mark.parametrize("line", ["@post.increment!(:views)", "@post.decrement!(:stock)", "@post.toggle!(:seen)",
                                  "@post.touch", "@post.update_columns(seen_at: Time.current)",
                                  "@post.update_column(:views, @post.views + 1)"])
def test_a_counter_or_touch_write_is_never_certain(tmp_path, line):
    review(tmp_path, FIND + "    " + line)


def test_update_columns_of_a_request_value_is_certain(tmp_path):
    certain(tmp_path, FIND + "    @post.update_columns(title: params[:title])")


OUTSIDE = {
    "class_eval": {"config/initializers/x.rb": "Post.class_eval do\n  default_scope { where(a: 1) }\nend\n"},
    "include": {"config/initializers/x.rb": "Rails.application.config.to_prepare do\n  Post.include(Tenanted)\nend\n"},
    "send": {"lib/x.rb": "Post.send(:prepend, Tenanted)\n"},
    "observer": {"app/models/post_observer.rb": "class PostObserver < ActiveRecord::Observer\n"
                                                "  def before_destroy(p)\n    raise 'x'\n  end\nend\n"},
    "readonly": {"app/models/post.rb": AR % ("Post", "  def readonly?\n    true\n  end\n")},
}


@pytest.mark.parametrize("name", OUTSIDE)
def test_a_model_changed_from_outside_is_never_certain(tmp_path, name):
    review(tmp_path, files=OUTSIDE[name])


@pytest.mark.parametrize("find", ["Post.find_by(id: params[:id], token: params[:token])",
                                  "Post.where(token: params[:token]).find(params[:id])",
                                  "Post.where(public: true).find(params[:id])",
                                  "Post.joins(:user).find(params[:id])"])
def test_a_second_condition_is_never_certain(tmp_path, find):
    review(tmp_path, f"    @post = {find}\n    @post.destroy")


def test_the_plain_case_is_still_certain(tmp_path):
    certain(tmp_path)


# -- found by the second look -------------------------------------------------------------------------------------------

def test_an_undefined_current_thing_that_is_no_person_may_read_the_id(tmp_path):
    reported(tmp_path, "    @p = current_post")


def test_a_guard_without_a_login_is_no_proof(tmp_path):
    reported(tmp_path, FIND + "    return head(403) if @post.user != current_user",
             head="  skip_before_action :authenticate_user!")


def test_a_project_authorize_that_only_asks_for_a_login_is_no_proof(tmp_path):
    reported(tmp_path, AUTHZ,
             extra=PRIVATE + "  def authorize(x)\n    raise 'no' if current_user.nil?\n  end\n")


def test_a_method_that_replaces_the_association_is_no_proof(tmp_path):
    user = AR % ("User", "  has_many :posts\n\n  def posts\n    Post.all\n  end\n")
    reported(tmp_path, "    @post = current_user.posts.find(params[:id])", files={"app/models/user.rb": user})


@pytest.mark.parametrize("files", [
    {"Gemfile.lock": "GEM\n  specs:\n    rails (7.1.0)\n    devise (4.9.3)\n    apartment (2.2.1)\n"},
    {"config/initializers/rls.rb": "ActiveRecord::Base.connection.execute('SET app.user = 1')\n"},
    {"config/application.rb": "module A\n  class Application < Rails::Application\n"
                              "    config.middleware.use TenantSetter\n  end\nend\n"}])
def test_a_tenant_switch_outside_the_model_is_never_certain(tmp_path, files):
    review(tmp_path, files=files)


def test_a_timestamp_alone_is_a_touch(tmp_path):
    review(tmp_path, FIND + "    @post.update(seen_at: Time.current)")


@pytest.mark.parametrize("scope", ["user.admin? ? scope.all : scope.where(user: user)",
                                   "if user.admin?\n        scope.all\n      else\n"
                                   "        scope.where(user_id: user.id)\n      end"])
def test_a_scope_with_a_role_choice_is_no_proof(tmp_path, scope):
    reported(tmp_path, SCOPE, files={POLICY: rscope("      " + scope)})


def test_a_check_in_a_method_called_on_one_branch_is_no_proof(tmp_path):
    reported(tmp_path, "    if params[:check]\n      show_it\n    end\n    post.destroy",
             extra=MEMO + "\n  def show_it\n    authorize post\n  end\n")


def test_an_owner_a_service_sets_from_the_request_is_no_owner(tmp_path):
    service = ("class Switch\n  def initialize(session, id)\n    @session = session\n    @id = id\n  end\n\n"
               "  def call\n    @session[:uid] = @id\n  end\nend\n")
    kw = cur("user", USER_BY_SESSION, public="  def switch\n    Switch.new(session, params[:u]).call\n  end\n")
    found = reported(tmp_path, kw.pop("body"), files={"app/services/switch.rb": service}, **kw)
    assert any(f.severity == "medium" for f in found), [f.description for f in found]


def test_a_hash_of_the_same_key_is_not_the_session(tmp_path):
    kw = cur("user", USER_BY_SESSION,
             public="  def search\n    opts = {}\n    opts[:uid] = params[:u]\n    head :ok\n  end\n")
    quiet(tmp_path, kw.pop("body"), **kw)


def test_a_refusal_that_is_rescued_beside_the_lookup_is_no_proof(tmp_path):
    reported(tmp_path, "    begin\n      @post = Post.find(params[:id])\n      authorize @post\n"
                       "    rescue Pundit::NotAuthorizedError\n      flash[:alert] = 'no'\n    end\n    @post.destroy")


# -- no proven login: `nil == nil` owns the records nobody owns ---------------------------------------------------------

ANON = "  skip_before_action :authenticate_user!"
ACCESSIBLE = "    @post = Post.accessible_by(current_ability).find(params[:id])"
NO_LOGIN_PROOFS = {
    "policy": dict(body=AUTHZ),
    "can guard": dict(body=FIND + "    return head(403) unless can?(:read, @post)"),
    "policy scope": dict(body=SCOPE),
    "accessible_by": dict(body=ACCESSIBLE),
    "cancan": dict(body="", head="\n  load_and_authorize_resource"),
}


@pytest.mark.parametrize("name", NO_LOGIN_PROOFS)
def test_no_policy_scope_or_rule_is_proof_without_a_login(tmp_path, name):
    kw = dict(NO_LOGIN_PROOFS[name])
    reported(tmp_path, kw.pop("body"), head=ANON + kw.pop("head", ""))


@pytest.mark.parametrize("name", NO_LOGIN_PROOFS)
def test_the_same_policy_scope_or_rule_behind_a_login_is_quiet(tmp_path, name):
    kw = dict(NO_LOGIN_PROOFS[name])
    quiet(tmp_path, kw.pop("body"), **kw)


@pytest.mark.parametrize("body", [AUTHZ, SCOPE])
def test_a_controller_that_never_asks_for_a_login_has_no_policy_proof(tmp_path, body):
    reported(tmp_path, body, files={APP: "class ApplicationController < ActionController::Base\n"
                                         "  include Pundit::Authorization\nend\n"})


OWN_RULE = "can :manage, Post, user_id: user.id"
STAND_INS = {
    "ability new user": (ACCESSIBLE, {ABILITY: ability("user ||= User.new\n    " + OWN_RULE)}),
    "ability or user": (ACCESSIBLE, {ABILITY: ability("user = user || User.new\n    " + OWN_RULE)}),
    "ability safe id": (ACCESSIBLE, {ABILITY: ability("can :manage, Post, user_id: user&.id")}),
    "ability safe role": (ACCESSIBLE, {ABILITY: ability("@admin = user&.admin?\n    " + OWN_RULE)}),
    "policy safe id": (AUTHZ, {POLICY: policy("  def show?\n    record.user_id == user&.id\n  end")}),
    "policy new user": (AUTHZ, {"app/policies/application_policy.rb":
                                APOLICY % "  def initialize(user, record)\n    @user = user || User.new\n"
                                          "    @record = record\n  end"}),
    "scope safe id": (SCOPE, {POLICY: rscope("      scope.where(user_id: user&.id)")}),
}


@pytest.mark.parametrize("name", STAND_INS)
def test_a_stand_in_for_a_missing_user_is_no_proof(tmp_path, name):
    body, files = STAND_INS[name]
    reported(tmp_path, body, files=files)


# -- CanCan loads no record by id for a new or collection action --------------------------------------------------------

def action(tmp_path, name, verb="get", macro="load_and_authorize_resource"):
    body = (f"class PostsController < ApplicationController\n  {macro}\n  def {name}\n"
            f"    @post = Post.find(params[:id])\n    head :ok\n  end\nend\n")
    return lookups(of(build(tmp_path, {**MORE, CTL: body, "config/routes.rb":
                                       routes(f'  {verb} "posts/:id/x", to: "posts#{name}"')})))


@pytest.mark.parametrize("name, verb", [("new", "get"), ("create", "post"), ("index", "get")])
def test_cancan_loads_no_record_for_a_new_or_collection_action(tmp_path, name, verb):
    found = action(tmp_path, name, verb)
    assert found and all(f.confidence == "REVIEW" for f in found)


@pytest.mark.parametrize("name, macro", [("new", "authorize_resource"),
                                         ("publish", "load_and_authorize_resource new: :publish"),
                                         ("search", "load_and_authorize_resource collection: :search")])
def test_cancan_with_other_collection_forms_is_no_proof(tmp_path, name, macro):
    assert action(tmp_path, name, macro=macro)


@pytest.mark.parametrize("name, verb", [("show", "get"), ("update", "patch"), ("destroy", "delete"),
                                        ("publish", "post")])
def test_cancan_loading_a_member_record_is_quiet(tmp_path, name, verb):
    assert action(tmp_path, name, verb) == []


# -- an ability that hands itself on ------------------------------------------------------------------------------------

HANDS_ITSELF = {
    "new": "EditorRules.new(self, user)",
    "class method": "Abilities::Member.apply(self, user)",
    "in a condition": "EditorRules.new(self, user) if user.editor?",
    "keyword": "EditorRules.new(ability: self)",
    "in a variable": "rules = self\n    EditorRules.new(rules)",
    "merge": "self.merge(EditorAbility.new(user))",
}


@pytest.mark.parametrize("name", HANDS_ITSELF)
def test_an_ability_that_hands_itself_on_is_unreadable(tmp_path, name):
    reported(tmp_path, ACCESSIBLE, files={ABILITY: ability(OWN_RULE + "\n    " + HANDS_ITSELF[name])})


def test_an_ability_that_calls_itself_is_read(tmp_path):
    quiet(tmp_path, ACCESSIBLE, files={ABILITY: ability("self." + OWN_RULE)})


def test_a_stand_in_inside_a_block_of_the_ability_is_no_proof(tmp_path):
    reported(tmp_path, ACCESSIBLE, files={ABILITY: ability("[1].each { user ||= User.new }\n    " + OWN_RULE)})
