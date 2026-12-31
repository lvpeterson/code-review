"""RB-IDOR-001: the limits of the quiet and certain lists. A form that is not strictly on them stays REVIEW."""
import pytest

from test_rb_rules_idor import AR
from test_rb_rules_idor_proofs import (APP, AUTHZ, CURRENT, FIND, PRIVATE, POLICY, SCOPE, SET, USER_BY_SESSION,
                                       ability, certain, cur, policy, quiet, reported, review, rscope)

# -- A: a creating finder a request value reaches --------------------------------------------------------------------

JOIN = {
    "app/models/membership.rb": AR % ("Membership", "  belongs_to :user\n  belongs_to :team\n"),
    "app/models/like.rb": AR % ("Like", "  belongs_to :user\n  belongs_to :post\n"),
    "app/models/user.rb": AR % ("User", "  belongs_to :team\n  has_many :posts\n  has_many :memberships\n"
                                        "  has_many :likes\n"),
    "app/models/team.rb": AR % ("Team", "  has_many :posts\n  has_many :memberships\n"),
}
MINE = "current_user.memberships"
CREATING = {
    "find_or_create_by": f"    {MINE}.find_or_create_by(team_id: params[:id])",
    "find_or_create_by!": f"    {MINE}.find_or_create_by!(team_id: params[:id])",
    "find_or_initialize_by": f"    {MINE}.find_or_initialize_by(team_id: params[:id])",
    "owner beside the id": "    Membership.find_or_create_by(user: current_user, team_id: params[:id])",
    "first_or_create": f"    {MINE}.where(team_id: params[:id]).first_or_create",
    "first_or_initialize": f"    {MINE}.where(team_id: params[:id]).first_or_initialize",
    "create": f"    {MINE}.where(team_id: params[:id]).create!",
    "build": f"    {MINE}.where(team_id: params[:id]).build",
    "through a variable": f"    m = {MINE}.where(team_id: params[:id])\n    m.first_or_create",
    "team's": "    current_user.team.memberships.find_or_create_by(user_id: params[:id])",
    "likes": "    current_user.likes.find_or_create_by(post_id: params[:id])",
}


@pytest.mark.parametrize("name", CREATING)
def test_a_creating_finder_is_never_quiet(tmp_path, name):
    reported(tmp_path, CREATING[name], files=JOIN)


def test_a_relation_a_method_returns_may_be_created_on(tmp_path):
    reported(tmp_path, "    joined.first_or_create", files=JOIN,
             extra=PRIVATE + f"  def joined\n    {MINE}.where(team_id: params[:id])\n  end\n")


def test_a_relation_handed_to_another_variable_may_be_created_on(tmp_path):
    reported(tmp_path, f"    a = {MINE}.where(team_id: params[:id])\n    b = a\n    b.first_or_create", files=JOIN)


# -- B: the body that applies is one comparison with the person -----------------------------------------------------


def shown(body):
    return {POLICY: policy("  def show?\n%s\n  end" % body)}


BODIES = ["user.present?", "!user.nil?", "user.persisted?", "user", "!!user", "user.active?", "user != nil",
          "user.has_role?(:member)", "user.admin?", "record.user.present?", "record.user.active?",
          "record.account.active?", "record.user == record.user", "record.user != user",
          "user.admin? || record.user == user", "record.public? || record.user == user",
          "record.tags.each { |t| return true if t.public? }\n    record.user == user",
          "return true if record.open?\n    record.user == user", "owner?", "record.user_id == user.account_id"]


@pytest.mark.parametrize("body", BODIES)
def test_a_policy_that_is_not_one_owner_comparison_is_no_proof(tmp_path, body):
    reported(tmp_path, AUTHZ, files=shown("    " + body))


def test_a_policy_with_its_own_user_is_no_proof(tmp_path):
    reported(tmp_path, AUTHZ, files={POLICY: policy("  def user\n    record.user\n  end\n\n"
                                                    "  def show?\n    record.user == user\n  end")})


@pytest.mark.parametrize("body", ["record.user == user", "user == record.user", "record.user_id == user.id",
                                  "user.id == record.user_id", "record.user == user && record.published?",
                                  "record.draft? && record.user_id == user.id && user.active?"])
def test_an_owner_comparison_in_a_policy_is_quiet(tmp_path, body):
    quiet(tmp_path, AUTHZ, files=shown("    " + body))


RESOLVE = ["scope.where.not(user_id: user.blocked_ids)", "scope.where(locale: user.locale)", "scope.order(user.sort)",
           "scope.limit(user.page_size)", "scope.where('user_id = ? OR public', user.id)",
           "Post.where(user: user) && Post.all", "scope.where(user: user).or(scope.where(public: true))",
           "scope.where(user: user, **user.filters)", "scope.where(user_id: user.id, **params.permit(:user_id))",
           "user.admin? ? scope.all : scope.where(user: user)", "scope.all if user.admin?\n      scope.where(user: user)"]


@pytest.mark.parametrize("body", RESOLVE)
def test_a_scope_that_is_not_an_owner_condition_is_no_proof(tmp_path, body):
    reported(tmp_path, SCOPE, files={POLICY: rscope("      " + body)})


@pytest.mark.parametrize("body", ["scope.where(user: user)", "scope.where(user_id: user.id).order(:id)",
                                  "scope.includes(:comments).where(user: user, hidden: false)"])
def test_an_owner_condition_in_a_scope_is_quiet(tmp_path, body):
    quiet(tmp_path, SCOPE, files={POLICY: rscope("      " + body)})


CAN = "    @post = Post.find(params[:id])\n    authorize! :read, @post"
RULES = ["can :manage, Post if user.has_role?(:member)", "can :manage, Post if user.role?(:user)",
         "can(:manage, Post) { user.present? }", "can :manage, Post, locale: user.locale",
         "can(:manage, Post) { |p| p.public? || p.user == user }", "can :manage, Post, user_id: user.id, **user.extra",
         "can :manage, :all if user.admin?\n    can :read, Post, user_id: user.id",
         "self.can :manage, :all\n    can :read, Post, user_id: user.id"]


@pytest.mark.parametrize("rule", RULES)
def test_an_ability_rule_without_an_owner_hash_is_no_proof(tmp_path, rule):
    reported(tmp_path, CAN, files={"app/models/ability.rb": ability(rule)})


@pytest.mark.parametrize("rule", ["can :manage, Post, user_id: user.id", "can :read, Post, user: user",
                                  "can :read, Post, hidden: false, user: user"])
def test_an_owner_hash_in_an_ability_is_quiet(tmp_path, rule):
    quiet(tmp_path, CAN, files={"app/models/ability.rb": ability(rule)})


# -- C: the policy is the one that surely applies --------------------------------------------------------------------


def own(methods):
    return {"extra": PRIVATE + methods}


def rescued(handler, name="Pundit::NotAuthorizedError"):
    return {"head": f"  rescue_from {name}, with: :denied", "extra": PRIVATE + f"  def denied\n    {handler}\n  end\n"}


OTHER = {
    "array": (FIND + "    authorize [:admin, @post]", {}),
    "policy_class option": (FIND + "    authorize @post, policy_class: OpenPolicy", {}),
    "policy_class method": (AUTHZ, {"files": {"app/models/post.rb": AR % (
        "Post", "  belongs_to :user\n\n  def self.policy_class\n    OpenPolicy\n  end\n")}}),
    "own policy": (AUTHZ, own("  def policy(record)\n    OpenPolicy.new(current_user, record)\n  end\n")),
    "own pundit_user": (AUTHZ, own("  def pundit_user\n    params\n  end\n")),
    "own current_ability": (CAN, own("  def current_ability\n    Wide.new(current_user)\n  end\n")),
    "asks for a login": (AUTHZ, own("  def authorize(x)\n    raise 'no' if current_user.nil? || x.nil?\n  end\n")),
    "asks for both": (AUTHZ, own("  def authorize(x)\n    raise 'no' unless current_user && x\n  end\n")),
    "returns first": (AUTHZ, own("  def authorize(x)\n    return if params[:force]\n"
                                 "    raise 'no' unless x.user == current_user\n  end\n")),
    "inverted": (AUTHZ, own("  def authorize(x)\n    raise 'no' if x.user == current_user\n  end\n")),
    "rescue renders": (AUTHZ, rescued("render json: @post")),
    "rescue of cancan renders": (CAN, rescued("render json: @post", "CanCan::AccessDenied")),
    "rescue block": (AUTHZ, {"head": "  rescue_from(Pundit::NotAuthorizedError) { render json: @post }"}),
    "rescue unfound": (AUTHZ, {"head": "  rescue_from Pundit::NotAuthorizedError, with: :gone"}),
}


@pytest.mark.parametrize("name", OTHER)
def test_an_authorizer_that_may_not_apply_is_no_proof(tmp_path, name):
    body, kw = OTHER[name]
    reported(tmp_path, body, **kw)


@pytest.mark.parametrize("handler", ["head :forbidden", "redirect_to root_path, alert: 'no'",
                                     "render plain: 'no', status: :forbidden"])
def test_a_plain_refusal_in_rescue_from_keeps_the_proof(tmp_path, handler):
    quiet(tmp_path, AUTHZ, **rescued(handler))


def test_an_own_authorize_that_is_an_owner_guard_is_quiet(tmp_path):
    quiet(tmp_path, AUTHZ, **own("  def authorize(x)\n    raise 'no' unless x.user == current_user\n  end\n"))


# -- D: a role never proves ownership --------------------------------------------------------------------------------


@pytest.mark.parametrize("test", ["current_user.has_role?(:member)", "current_user.role?(:user)", "current_user.admin?"])
def test_a_role_in_an_owner_guard_is_no_proof(tmp_path, test):
    reported(tmp_path, FIND + f"    raise 'no' unless @post.user == current_user || {test}\n    @post.destroy")
    reported(tmp_path, FIND + f"    raise 'no' if @post.user != current_user && !{test}\n    @post.destroy")


# -- E: a named scope starts with a query step of its own ------------------------------------------------------------

VISIBLE = "    @post = current_user.posts.visible.find(params[:id])"


def scoped(body):
    return {"app/models/post.rb": AR % ("Post", f"  belongs_to :user\n  scope :visible, {body}\n")}


@pytest.mark.parametrize("body", ["-> { Post.where(hidden: false) }", "-> { Post.all }",
                                  "-> { VisibleQuery.new.call }", "-> { where(hidden: false).or(all) }",
                                  "-> { where(team: Current.team) }", "-> { where(id: Pick.ids) }", "VisibleQuery",
                                  "-> { x = 1\n  where(a: x) }", "-> { elsewhere.where(a: 1) }"])
def test_a_scope_that_may_leave_the_chain_is_no_proof(tmp_path, body):
    reported(tmp_path, VISIBLE, files=scoped(body))


@pytest.mark.parametrize("body", ["-> { where(hidden: false) }", "-> { order(:id) }",
                                  "-> { where.not(hidden: true).order(:id) }", "->(v) { where(kind: v) }"])
def test_a_scope_of_own_query_steps_is_quiet(tmp_path, body):
    quiet(tmp_path, VISIBLE, files=scoped(body))


# -- F: an association that may be something else ---------------------------------------------------------------------

LIST = "    @post = current_user.posts.find(params[:id])"


def user(body, **more):
    return {"app/models/user.rb": AR % ("User", body), **more}


REDEFINED = {
    "block": user("  has_many :posts do\n    def find(id)\n      Post.find(id)\n    end\n  end\n"),
    "extending in a lambda": user("  has_many :posts, -> { extending(Wide) }\n"),
    "extend option": user("  has_many :posts, extend: Wide\n"),
    "define_method": user("  has_many :posts\n  define_method(:posts) { Post.all }\n"),
    "dynamic define_method": user("  has_many :posts\n  NAMES.each { |n| define_method(n) { Post.all } }\n"),
    "class_eval": user("  has_many :posts\n", **{"config/initializers/x.rb":
                                                 "User.class_eval do\n  def posts\n    Post.all\n  end\nend\n"}),
    "delegate": user("  has_many :posts\n  delegate :posts, to: :team\n"),
    "alias_method": user("  has_many :posts\n", **{"config/initializers/x.rb":
                                                   "User.send(:alias_method, :posts, :all_posts)\n"}),
    "alias": user("  has_many :posts\n  alias posts all_posts\n"),
    "computed def": user("  has_many :posts\n  %w[a].each { |n| class_eval \"def #{n}; end\" }\n"),
    "def_delegators": user("  has_many :posts\n  def_delegators :team, :posts\n"),
    "a second declaration with a block": user("  has_many :posts do\n    def mine\n    end\n  end\n  has_many :posts\n"),
}


@pytest.mark.parametrize("name", REDEFINED)
def test_an_association_defined_elsewhere_too_is_not_declared(tmp_path, name):
    reported(tmp_path, LIST, files=REDEFINED[name])


# -- G: a session write with a request value --------------------------------------------------------------------------

TEAM = "  def current_team\n    Team.find(session[:team_id])\n  end\n"
FROM_CURRENT = "  def set_team\n    Current.team = Team.find(session[:other])\n  end\n" + CURRENT
WRITES = {
    "store": "session.store(:team_id, params[:t])", "merge!": "session.merge!(team_id: params[:t])",
    "update": "session.update(team_id: params[:t])", "replace": "session.replace(team_id: params[:t])",
    "computed key": "session[KEY] = params[:t]", "other key": "session[:locale] = params[:t]",
    "request.session": "request.session.store(:x, params[:t])",
}


@pytest.mark.parametrize("name", WRITES)
def test_a_session_write_ends_a_session_team(tmp_path, name):
    kw = cur("team", TEAM, public=f"  def pick\n    {WRITES[name]}\n    head :ok\n  end\n")
    reported(tmp_path, kw.pop("body"), **kw)


def test_a_session_write_ends_a_current_team_from_the_session(tmp_path):
    kw = cur("team", FROM_CURRENT, head=SET,
             public=f"  def pick\n    {WRITES['store']}\n    head :ok\n  end\n")
    reported(tmp_path, kw.pop("body"), **kw)


@pytest.mark.parametrize("write", ["session.store(:team_id, current_user.team_id)", "opts.merge!(t: params[:t])",
                                   "session[:seen] = true"])
def test_a_write_without_a_request_value_keeps_the_team(tmp_path, write):
    kw = cur("team", TEAM, public=f"  def pick\n    opts = {{}}\n    {write}\n    head :ok\n  end\n")
    quiet(tmp_path, kw.pop("body"), **kw)


def test_a_session_write_keeps_the_logged_in_user(tmp_path):
    kw = cur("user", USER_BY_SESSION, public=f"  def pick\n    {WRITES['store']}\n    head :ok\n  end\n")
    quiet(tmp_path, kw.pop("body"), **kw)


# -- H: an app class that reads the request ----------------------------------------------------------------------------

SCOPED_LOOKUP = "    @post = current_user.posts.find(params[:id])"


@pytest.mark.parametrize("folder, read", [
    ("presenters", "@v.params[:id]"), ("decorators", "h.params[:id]"), ("components", "@view.params[:id]"),
    ("serializers", "@controller.request.path"), ("queries", "params[:id]")])
def test_an_app_class_that_reads_the_request_leaves_the_route_unproven(tmp_path, folder, read):
    reported(tmp_path, SCOPED_LOOKUP, files={f"app/{folder}/x.rb": f"class X\n  def t\n    Post.find({read})\n"
                                                                   "  end\nend\n"})


def test_an_app_class_that_reads_nothing_of_the_request_keeps_the_proof(tmp_path):
    quiet(tmp_path, SCOPED_LOOKUP, files={"app/presenters/x.rb": "class X\n  def t\n    @post.title\n  end\nend\n"})


# -- I: a splat in an owner condition ----------------------------------------------------------------------------------


@pytest.mark.parametrize("body", [
    "    @post = Post.where(user_id: current_user.id, **params.permit(:user_id)).find(params[:id])",
    "    @post = Post.find_by(id: params[:id], user: current_user, **opts)",
    "    @post = Post.where({ user: current_user, **opts }).find(params[:id])"])
def test_a_splat_in_an_owner_condition_is_no_proof(tmp_path, body):
    reported(tmp_path, body, extra=PRIVATE + "  def opts\n    {}\n  end\n")


# -- certain -----------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("write", [
    "@post.update(views: @post.views + 1)", "@post.update_attribute(:likes, @post.likes + 1)",
    "@post.update!(views_count: @post.views_count + 1)", "@post.update(reported: true)",
    "@post.update(title: 'x')", "@post.update(seen: params[:s] && true)", "@post.update(post_params)"])
def test_an_update_without_a_request_value_is_not_certain(tmp_path, write):
    review(tmp_path, FIND + "    " + write, extra=PRIVATE + "  def post_params\n    { views: 1 }\n  end\n")


@pytest.mark.parametrize("write", [
    "@post.update(title: params[:title])", "@post.update(params.require(:post).permit(:title))",
    "@post.update(post_params)", "@post.update_attribute(:title, params[:title])", "@post.destroy!", "@post.delete"])
def test_a_destroy_or_an_update_from_the_request_is_certain(tmp_path, write):
    certain(tmp_path, FIND + "    " + write,
            extra=PRIVATE + "  def post_params\n    params.require(:post).permit(:title)\n  end\n")


def test_an_update_by_id_needs_more_than_the_id(tmp_path):
    review(tmp_path, "    Post.update(params[:id], title: 'x')")
    certain(tmp_path, "    Post.update(params[:id], title: params[:title])")


def model(body, name="Post"):
    return {f"app/models/{name.lower()}.rb": AR % (name, body)}


@pytest.mark.parametrize("files", [
    model(""), model("  belongs_to :category\n"),
    model("  belongs_to :user\n  validates :a, inclusion: { in: ->(p) { [Current.user.id] } }\n"),
    model("  belongs_to :user\n  delegate :destroy, to: :category\n"),
    model("  belongs_to :user\n  scope :find, ->(i) { where(id: i) }\n"),
    model("  belongs_to :user\n\n  def mine?\n    user == Current.user\n  end\n")])
def test_a_model_without_a_plain_declared_owner_is_not_certain(tmp_path, files):
    review(tmp_path, files=files)


def test_a_record_of_nobody_is_not_certain(tmp_path):
    review(tmp_path, "    @c = Category.find(params[:id])\n    @c.destroy")
    review(tmp_path, "    Category.destroy(params[:id])")


def test_the_person_model_is_certain(tmp_path):
    certain(tmp_path, "    @u = User.find(params[:id])\n    @u.destroy")


@pytest.mark.parametrize("head", [
    "  http_basic_authenticate_with name: 'a', password: 'b'",
    "  before_action do\n    authenticate_or_request_with_http_basic { |u, p| u == p }\n  end"])
def test_a_second_login_mechanism_is_not_certain(tmp_path, head):
    review(tmp_path, head=head)


# -- found by running the second review's probes again --------------------------------------------------------------


def test_a_current_user_whose_id_the_request_sets_is_no_owner(tmp_path):
    reported(tmp_path, "    current_user.id = params[:u]\n    @post = current_user.posts.find(params[:id])")


def test_an_ability_rule_for_a_constant_that_is_no_model_is_no_proof(tmp_path):
    reported(tmp_path, CAN, files={"app/models/ability.rb":
                                   ability("can :manage, Post, user_id: user.id\n    can :manage, ALL")})


@pytest.mark.parametrize("body", [FIND + "    raise 'no' if @post.user != current_user\n    @post.destroy", AUTHZ, CAN])
def test_a_model_that_defines_its_own_owner_is_no_proof(tmp_path, body):
    reported(tmp_path, body, files=model("  def user\n    Current.user\n  end\n"))


def test_a_model_that_defines_its_own_owner_is_not_certain(tmp_path):
    review(tmp_path, files=model("  belongs_to :user\n\n  def user\n    nil\n  end\n"))


@pytest.mark.parametrize("files", [
    {APP: "class ApplicationController < ActionController::Base\n  before_action :authenticate_user!\n"
          "  def current_user\n    @current_user ||= Staff.find_by(id: session[:staff_id])\n  end\nend\n",
     "app/models/staff.rb": AR % ("Staff", "")},
    {"config/initializers/routes_staff.rb": "Rails.application.routes.draw do\n"
                                            "  devise_for :users, class_name: 'Staff'\nend\n"}])
def test_a_login_of_another_person_model_is_not_certain(tmp_path, files):
    review(tmp_path, files=files)
