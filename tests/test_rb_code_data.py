"""RB-MASS-001/002, RB-RES-001/004, RB-INT-001."""
import pytest

from tests.rb_code_util import found, klass, levels, scan

C = "app/controllers/users_controller.rb"


def ctl(body, name="UsersController", path=C):
    return {path: klass(body, name, "ApplicationController")}


USER = {"app/models/user.rb": klass("", "User", "ApplicationRecord")}


def action(body, name="update"):
    return ctl(f"  def {name}\n{body}\n  end")


@pytest.mark.parametrize("body", [
    "    current_user.update(params.permit!)",
    "    User.create(params.require(:user).permit!)",
    "    @user = User.find(params[:id])\n    @user.update(params[:user].permit!)",
    "    current_user.update_attributes(params[:user].to_unsafe_h)",
])
def test_mass_assignment_certain(tmp_path, body):
    assert levels(tmp_path, {**USER, **action(body)}, "RB-MASS-001") == ["certain"]


@pytest.mark.parametrize("body", [
    "    redirect_to url_for(params.permit!)",
    "    x = params.permit!",
    "    p = params.require(:user).permit(:name, :role)",
    "    p = params.require(:user).permit(:name, role_ids: [])",
    "    p = params.permit(:user_id)",
    "    p = params.permit! if x",
])
def test_mass_assignment_review(tmp_path, body):
    assert levels(tmp_path, action(body), "RB-MASS-001") == ["review"]


@pytest.mark.parametrize("body", [
    "    p = params.require(:user).permit(:name, :email, :category_id)",
    "    p = params.to_unsafe_h.keys",
    "    mailer.permit!",
])
def test_mass_assignment_harmless(tmp_path, body):
    assert levels(tmp_path, {"app/services/x.rb": klass(f"  def run\n{body}\n  end", "X")}, "RB-MASS-001") == []


def test_admin_only_controller_may_set_a_role(tmp_path):
    files = {
        "config/routes.rb": "Rails.application.routes.draw do\n  namespace :admin do\n    resources :users\n  end\nend\n",
        "app/controllers/admin/users_controller.rb":
            "class Admin::UsersController < ApplicationController\n  before_action :authenticate_admin!\n"
            "  def update\n    params.require(:user).permit(:role)\n  end\nend\n",
        "Gemfile": "gem 'rails', '~> 7.1'\ngem 'devise'\n",
        "app/controllers/application_controller.rb": klass("", "ApplicationController", "ActionController::Base"),
        "app/models/admin.rb": klass("  devise :database_authenticatable", "Admin", "ApplicationRecord"),
    }
    assert scan(tmp_path, files, "RB-MASS-001") == []


SCHEMA = ('ActiveRecord::Schema[7.1].define(version: 1) do\n  create_table "accounts" do |t|\n    t.string "name"\n'
          '    t.string "api_token"\n    t.datetime "token_sent_at"\n  end\nend\n')


def model(body=""):
    return {"db/schema.rb": SCHEMA, "app/models/account.rb": klass(body, "Account", "ApplicationRecord")}


@pytest.mark.parametrize("line", [
    "    render json: @account",
    "    render json: Account.find(params[:id])",
    "    render json: { account: current_account }",
    "    render json: @accounts.to_json",
])
def test_whole_model_rendered(tmp_path, line):
    assert levels(tmp_path, {**model(), **action(line, "show")}, "RB-MASS-002") == ["review"]


@pytest.mark.parametrize("body,line", [
    ("", "    render json: @account, only: [:name]"),
    ("", "    render json: @account.as_json(only: :name)"),
    ("", "    render json: @account.name"),
    ("", "    render json: @other"),
    ("  def as_json(*)\n    { name: name }\n  end", "    render json: @account"),
    ("  def serializable_hash(*)\n    super(only: :name)\n  end", "    render json: @account"),
])
def test_model_that_is_filtered(tmp_path, body, line):
    assert levels(tmp_path, {**model(body), **action(line, "show")}, "RB-MASS-002") == []


ROUTES = "Rails.application.routes.draw do\n  resources :posts\nend\n"
POST = {"app/models/post.rb": klass("", "Post", "ApplicationRecord"), "config/routes.rb": ROUTES,
        "Gemfile": "gem 'rails', '~> 7.1'\n", "app/models/country.rb": klass("", "Country", "ApplicationRecord")}


def index(line):
    return {**POST, "app/controllers/posts_controller.rb":
            klass(f"  def index\n{line}\n  end", "PostsController", "ApplicationController")}


@pytest.mark.parametrize("line", [
    "    @posts = Post.all",
    "    render json: Post.where(public: true).order(:id)",
])
def test_unbounded_index(tmp_path, line):
    got = scan(tmp_path, index(line), "RB-RES-001")
    assert [(fw, level) for fw, _, _, level in got] == [("rails", "review")]


@pytest.mark.parametrize("line", [
    "    @posts = Post.all.page(params[:page])",
    "    @posts = Post.order(:id).limit(20)",
    "    @pagy, @posts = pagy(Post.all)",
    "    @countries = Country.all",
    "    @posts = current_user.posts",
    "    @count = Post.where(x: 1).count",
    "    @post = Post.find(params[:id])",
])
def test_bounded_index(tmp_path, line):
    assert scan(tmp_path, index(line), "RB-RES-001") == []


def client(body, name="Client"):
    return {f"app/services/{name.lower()}.rb": klass(body, name)}


def test_calls_without_a_timeout_are_one_finding_per_class(tmp_path):
    files = client("  def a\n    Net::HTTP.get(uri)\n  end\n  def b\n    HTTParty.post(url)\n  end")
    from languages.ruby.engine.rules_code import code_findings
    from tests.rb_config_util import build
    (f,) = [f for f in code_findings(build(tmp_path, files), []) if f.check_id == "RB-RES-004"]
    assert f.line == 3 and f.confidence == "REVIEW" and ":3" in f.description and ":6" in f.description


@pytest.mark.parametrize("body", [
    "  def a\n    http = Net::HTTP.new(h, 443)\n    http.read_timeout = 5\n    http.get('/')\n  end",
    "  def a\n    Net::HTTP.start(h, 443, open_timeout: 5, read_timeout: 5) { |x| x }\n  end",
    "  def a\n    HTTParty.get(url, timeout: 3)\n  end",
    "  include HTTParty\n  default_timeout 5\n  def a\n    self.class.get('/x')\n  end",
    "  def a\n    Faraday.new(url) { |f| f.options.timeout = 5 }\n  end",
    "  def a\n    RestClient::Request.execute(url: u, timeout: 5)\n  end",
    "  def a\n    thing.get(url)\n  end",
])
def test_calls_with_a_timeout(tmp_path, body):
    assert levels(tmp_path, client(body), "RB-RES-004") == []


@pytest.mark.parametrize("body", [
    "    javascript_include_tag 'https://cdn.example.com/lib.js'",
    "    stylesheet_link_tag '//cdn.example.com/a.css', media: 'all'",
    "    '<script src=\"https://cdn.example.com/a.js\"></script>'",
])
def test_third_party_script_without_integrity(tmp_path, body):
    assert levels(tmp_path, action(body, "show"), "RB-INT-001") == ["review"]


@pytest.mark.parametrize("body", [
    "    javascript_include_tag 'application'",
    "    javascript_include_tag 'https://cdn.example.com/lib.js', integrity: 'sha384-x'",
    "    '<script src=\"https://cdn.example.com/a.js\" integrity=\"sha384-x\"></script>'",
    "    javascript_include_tag 'https://js.stripe.com/v3/'",
    "    '<a href=\"https://cdn.example.com\">x</a>'",
])
def test_scripts_that_are_fine(tmp_path, body):
    assert levels(tmp_path, action(body, "show"), "RB-INT-001") == []


def test_a_controller_anyone_can_use_may_not_set_a_role(tmp_path):
    files = {**action("    params.require(:user).permit(:role)"),
             "config/routes.rb": "Rails.application.routes.draw do\n  resources :users\nend\n",
             "app/controllers/application_controller.rb": klass("", "ApplicationController", "ActionController::Base")}
    assert [level for *_, level in scan(tmp_path, files, "RB-MASS-001")] == ["review"]


def test_code_findings_land_in_the_config_result_once(tmp_path):
    files = {"Gemfile": "gem 'rails'\ngem 'sinatra'\n",
             "lib/client.rb": "HTTParty.get(u, verify: false)\n",
             "app.rb": "require 'sinatra'\nget '/' do\n  'x'\nend\n"}
    assert scan(tmp_path, files, "RB-INT-002") == [("config", "lib/client.rb", 1, "certain")]


def test_no_snippet_for_a_line_that_may_hold_a_secret(tmp_path):
    from core.html_report import _render_finding_snippet
    from core.models import Finding
    from tests.rb_config_util import write
    write(tmp_path, {"a.rb": "c.iv = 'Zq8vLmN3pRs7TuWx'\n"})
    f = Finding("RB-CRY-002", "high", "t", "d", "a.rb", 1)
    assert _render_finding_snippet(f, tmp_path, "ruby") == ""


def test_a_failing_rule_is_a_gap(tmp_path, monkeypatch):
    from languages.ruby.engine import rules_code, rules_crypto
    from tests.rb_config_util import build

    def boom(project, routes, out):
        raise RuntimeError("x")

    monkeypatch.setattr(rules_crypto, "RULES", (boom,))
    project = build(tmp_path, {"a.rb": "x = 1\n"})
    assert rules_code.code_findings(project, []) == []
    assert any("boom rule failed" in g.reason for g in project.gaps)
