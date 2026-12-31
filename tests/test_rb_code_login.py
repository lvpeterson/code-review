"""RB-AUTH-002, RB-AUTH-005, RB-INT-003."""
import pytest

from tests.rb_code_util import found, klass, levels, scan

C = "app/controllers/sessions_controller.rb"


def ctl(body, name="SessionsController", parent="ApplicationController"):
    return {f"app/controllers/{name[:-len('Controller')].lower()}_controller.rb": klass(body, name, parent)}


def action(body, name="create"):
    return ctl(f"  def {name}\n{body}\n  end")


@pytest.mark.parametrize("body", [
    "    head :forbidden unless params[:token] == ENV['API_TOKEN']",
    "    ok = request.headers['X-Api-Key'] != ENV.fetch('API_KEY')",
    "    ok = params[:key] == Rails.application.credentials.webhook_secret",
    "    sign_on(user) if user.password == params[:password]",
])
def test_compare_with_a_stored_secret(tmp_path, body):
    assert levels(tmp_path, action(body), "RB-AUTH-002") == ["review"]


@pytest.mark.parametrize("body", [
    "    ok = user.reset_token == params[:t]",
    "    given = params[:s]\n    ok = expected_signature == given",
])
def test_compare_review(tmp_path, body):
    assert levels(tmp_path, action(body), "RB-AUTH-002") == ["review"]


@pytest.mark.parametrize("body", [
    "    ok = params[:password] == params[:password_confirmation]",
    "    ok = password == password_confirmation",
    "    ok = params[:type] == 'token'",
    "    ok = params[:token_type] == ENV['TOKEN_TYPE']",
    "    ok = ActiveSupport::SecurityUtils.secure_compare(params[:token], ENV['API_TOKEN'])",
    "    ok = user.token == nil",
    "    ok = params[:id] == ENV['ADMIN_ID']",
    "    ok = token.length == 32",
    "    ok = params[:token] == 'letmein'",
])
def test_compare_harmless(tmp_path, body):
    assert levels(tmp_path, action(body), "RB-AUTH-002") == []


SCHEMA = ('ActiveRecord::Schema[7.1].define(version: 1) do\n  create_table "users" do |t|\n    t.string "email"\n'
          '    t.string "password"\n  end\nend\n')


def test_plain_password_column(tmp_path):
    files = {"db/schema.rb": SCHEMA, "app/models/user.rb": klass("", "User", "ApplicationRecord")}
    assert found(tmp_path, files, "RB-AUTH-002") == [(4, "review")]


@pytest.mark.parametrize("body", ["  has_secure_password", "  devise :database_authenticatable",
                                  "  def password=(v)\n    super(hash_of(v))\n  end", "  before_save :hash_password",
                                  "  encrypts :password"])
def test_password_column_that_is_handled(tmp_path, body):
    files = {"db/schema.rb": SCHEMA, "app/models/user.rb": klass(body, "User", "ApplicationRecord")}
    assert levels(tmp_path, files, "RB-AUTH-002") == []


LOGIN = "    user = User.find_by(email: params[:email])\n    if user&.authenticate(params[:password])\n"


@pytest.mark.parametrize("files", [
    action(LOGIN + "      session[:user_id] = user.id\n    end"),
    ctl("  def create\n    user = User.authenticate(params[:e], params[:p])\n    log_in(user)\n  end\n\n  private\n\n  def log_in(u)\n    session[:user_id] = u.id\n  end"),
])
def test_fixation_at_a_password_login(tmp_path, files):
    assert levels(tmp_path, files, "RB-AUTH-005") == ["review"]


@pytest.mark.parametrize("files", [
    action("    session[:admin_id] = Admin.check(params).id", "login"),
    action("    session.clear\n    session[:user_id] = user.id"),
    action("    session[:user_id] = user.id", "impersonate"),
    action("    session[:user_id] ||= guest.id"),
    {"app.rb": "require 'sinatra'\npost '/login' do\n  session[:user_id] = user.id\nend\n"},
])
def test_fixation_review(tmp_path, files):
    assert levels(tmp_path, files, "RB-AUTH-005") == ["review"]


@pytest.mark.parametrize("files", [
    action("    reset_session\n    session[:user_id] = user.id"),
    ctl("  def create\n    renew\n    session[:user_id] = user.id\n  end\n  def renew\n    reset_session\n  end"),
    ctl("  def create\n    reset_session\n    log_in(user)\n  end\n  def log_in(u)\n    session[:user_id] = u.id\n  end"),
    action("    request.session_options[:renew] = true\n    session[:user_id] = user.id"),
    action("    sign_in(user)\n    session[:account_id] = user.account_id"),
    action("    session[:user_id] = nil", "destroy"),
    action("    session[:return_to] = request.url"),
    action("    session[:otp_user_id_attempts] = 1"),
])
def test_fixation_harmless(tmp_path, files):
    assert levels(tmp_path, files, "RB-AUTH-005") == []


ROUTES = "Rails.application.routes.draw do\n  post '/webhooks/pay', to: 'hooks#create'\nend\n"
HOOK = "app/controllers/hooks_controller.rb"


def hook(body, routes=ROUTES):
    return {"config/routes.rb": routes, HOOK: klass(body, "HooksController", "ActionController::API"),
            "Gemfile": "gem 'rails', '~> 7.1'\n"}


def test_webhook_without_a_check(tmp_path):
    got = scan(tmp_path, hook("  def create\n    Order.paid!(params[:id])\n  end"), "RB-INT-003")
    assert [(fw, level) for fw, _, _, level in got] == [("rails", "review")]


@pytest.mark.parametrize("body", [
    "  def create\n    Stripe::Webhook.construct_event(request.body.read, sig, key)\n  end",
    "  def create\n    head :ok if ok?\n  end\n  private\n  def ok?\n    OpenSSL::HMAC.hexdigest('SHA256', k, b) == x\n  end",
    "  before_action :verify_sender\n  def create\n  end\n  private\n  def verify_sender\n    OpenSSL::HMAC.hexdigest('SHA256', k, b)\n  end",
    "  before_action :check\n  def create\n  end\n  private\n  def check\n    head 401 unless params[:key] == ENV['HOOK_SECRET']\n  end",
    "  def create\n    event = Stripe::Event.retrieve(params[:id])\n  end",
    "  http_basic_authenticate_with name: 'a', password: ENV['P']\n  def create\n  end",
])
def test_webhook_with_a_check(tmp_path, body):
    assert scan(tmp_path, hook(body), "RB-INT-003") == []


@pytest.mark.parametrize("path", ["/auth/google/callback", "/orders", "/oauth/callback"])
def test_other_routes_are_not_webhooks(tmp_path, path):
    routes = ROUTES.replace("/webhooks/pay", path)
    assert scan(tmp_path, hook("  def create\n    x\n  end", routes), "RB-INT-003") == []


def test_sinatra_webhook(tmp_path):
    files = {"app.rb": "require 'sinatra'\npost '/webhook' do\n  Order.paid!(params[:id])\nend\n"}
    assert [(fw, ln) for fw, _, ln, _ in scan(tmp_path, files, "RB-INT-003")] == [("sinatra", 2)]
