"""The allow-list: what may be certain, what drops to REVIEW and what is not reported at all."""
import pytest

from tests.rb_code_util import found, klass, levels, method, scan

C = "app/controllers/things_controller.rb"
F = "app/models/thing.rb"
USER = {"app/models/user.rb": klass("", "User", "ApplicationRecord")}
NONE = "OpenSSL::SSL::VERIFY_NONE"


def ctl(body, name="ThingsController", path=C):
    return {**USER, path: klass(body, name, "ApplicationController")}


def action(body, name="update"):
    return ctl(f"  def {name}\n{body}\n  end")


# -- unconditional ---------------------------------------------------------------
@pytest.mark.parametrize("before", [
    "    return t unless ENV['INSECURE']",
    "    raise Error unless t",
    "    t or return",
    "    head(403) and return unless t",
    "    if t\n      return if t.x\n    end",
])
def test_after_a_guard_clause_nothing_is_certain(tmp_path, before):
    body = f"{before}\n    Faraday.new(t, ssl: {{ verify: false }})"
    assert levels(tmp_path, {F: method(body, "run", "t")}, "RB-INT-002") == ["review"]


def test_an_uncalled_method_is_not_certain(tmp_path):
    files = {F: klass("  def run(t)\n    HTTParty.get(t, verify: false)\n  end")}
    assert levels(tmp_path, files, "RB-INT-002") == ["review"]


# -- INT-002 ---------------------------------------------------------------------
@pytest.mark.parametrize("body", [
    f"    http = Net::HTTP.new(t, 443)\n    http.verify_mode = {NONE}",
    f"    Net::HTTP.start(t, 443) do |web|\n      web.verify_mode = {NONE}\n    end",
    f"    ctx = OpenSSL::SSL::SSLContext.new\n    ctx.verify_mode = {NONE}\n    OpenSSL::SSL::SSLSocket.new(t, ctx)",
    f"    Redis.new(url: t, ssl_params: {{ verify_mode: {NONE} }})",
    f"    Sidekiq.configure_server do |config|\n      config.redis = {{ url: t, ssl_params: {{ verify_mode: {NONE} }} }}\n    end",
    "    Excon.defaults[:ssl_verify_peer] = false",
])
def test_client_connections_certain(tmp_path, body):
    assert levels(tmp_path, {F: method(body, "run", "t")}, "RB-INT-002") == ["certain"]


@pytest.mark.parametrize("body", [
    "  include HTTParty\n  default_options.update(verify: false)",
    "  include HTTParty\n  default_options[:verify] = false",
])
def test_httparty_class_default(tmp_path, body):
    assert levels(tmp_path, {F: klass(body)}, "RB-INT-002") == ["certain"]


@pytest.mark.parametrize("files", [
    {"config/puma.rb": "ssl_bind '0.0.0.0', '9292', key: k, cert: c, verify_mode: 'none'\n"},
    {"config/puma.rb": f"ssl_bind '0.0.0.0', '9292', verify_mode: {NONE}\n"},
    {"lib/server.rb": f"ctx = OpenSSL::SSL::SSLContext.new\nctx.verify_mode = {NONE}\n"
                      "OpenSSL::SSL::SSLServer.new(tcp, ctx)\n"},
])
def test_a_server_that_asks_for_no_client_certificate(tmp_path, files):
    assert levels(tmp_path, files, "RB-INT-002") == []


# -- MASS-001 --------------------------------------------------------------------
@pytest.mark.parametrize("body", [
    "  def create\n    User.create(user_params)\n  end\n  private\n  def user_params\n    params[:user].to_unsafe_h\n  end",
    "  def create\n    User.new(user_params)\n  end\n  private\n  def user_params\n    params.require(:user).permit!\n  end",
    "  def update\n    attrs = params[:user].to_unsafe_h\n    current_user.update(attrs)\n  end",
    "  def update\n    current_user.update_columns(params[:user].to_unsafe_h)\n  end",
    "  def update\n    current_user.update(params[:user].to_h)\n  end",
    "  def create\n    User.create(params.require(:user).permit(User.column_names))\n  end",
    "  def create\n    User.create(params.require(:user).permit(*User.attribute_names))\n  end",
    "  before_action :set_user\n  def update\n    @user.update(params[:user].permit!)\n  end\n"
    "  private\n  def set_user\n    @user = User.find(params[:id])\n  end",
    "  expose :widget\n  def update\n    widget.save\n  end\n  private\n  def widget_params\n"
    "    params.require(:widget).permit!\n  end",
])
def test_mass_assignment_through_one_step(tmp_path, body):
    assert levels(tmp_path, ctl(body), "RB-MASS-001") == ["certain"]


@pytest.mark.parametrize("body", [
    "    q = params.permit!.to_h\n    redirect_to things_path(q)",
    "    p = {}\n    p[:settings] = params[:thing][:settings].permit!",
    "    current_user.update(filters: params[:filters].to_unsafe_h)",
    "    SearchForm.new(params.to_unsafe_h)",
    "    thing.update(params[:user].permit!)",
    "    return head(403) unless admin\n    current_user.update(params[:user].permit!)",
    "    current_user.update(params[:user].permit!) if ok",
    "    attrs = params[:user].to_unsafe_h\n    attrs.delete('role')\n    current_user.update(attrs)",
    "    current_user.update(params[:user].permit(params[:user].keys))",
    "    current_user.update(params[:user].to_unsafe_h.except(:role))",
    "    attrs = params[:user].to_unsafe_h\n    current_user.update(attrs) if ok",
    "    thing.update(params[:user].to_h)",
])
def test_mass_assignment_not_proven(tmp_path, body):
    assert levels(tmp_path, action(body), "RB-MASS-001") == ["review"]


@pytest.mark.parametrize("body", [
    "    params.permit!.to_h.slice('q', 'sort')",
    "    params.permit!.slice(:q)",
    "    User.new(params.to_unsafe_h.slice(:name))",
    "    opts = {}\n    opts.update(params.to_unsafe_h.slice(:q))",
    "    current_user.update(params[:user].permit(:name).to_h)",
])
def test_filtered_parameters(tmp_path, body):
    assert levels(tmp_path, action(body), "RB-MASS-001") == []


# -- AUTH-004 --------------------------------------------------------------------
PEEK = "JWT.decode(t, nil, false).first"


@pytest.mark.parametrize("body", [
    f"    data = {PEEK}\n    session[:user_id] = data['sub']",
    f"    data = {PEEK}\n    id = data['sub']\n    @current_user = User.find(id)",
    f"    sign_in(User.find_by(email: {PEEK}['email']))",
    "    data = JWT.decode(t, key, true, algorithm: 'none').first\n    session[:user_id] = data['sub']",
])
def test_unverified_token_logs_in(tmp_path, body):
    assert levels(tmp_path, {**USER, F: method(body, "run", "t")}, "RB-AUTH-004") == ["review"]


@pytest.mark.parametrize("body", [
    "    JWT.decode(t, nil, false)",
    f"    claims = {PEEK}\n    record(claims)",
    "    data = JWT.decode(tokens.params['id_token'], nil, false).first\n    session[:user_id] = data['sub']",
])
def test_unverified_token_not_proven_to_log_in(tmp_path, body):
    assert levels(tmp_path, {**USER, F: method(body, "run", "t")}, "RB-AUTH-004") == ["review"]


def test_the_caller_verifies_the_token(tmp_path):
    files = {**USER,
             F: method("    session[:user_id] = JWT.decode(t, nil, false).first['sub']", "finish", "t"),
             "app/models/other.rb": klass("  def go(t)\n    JWT.decode(t, key, true)\n    Thing.new.finish(t)\n  end",
                                          "Other")}
    assert levels(tmp_path, files, "RB-AUTH-004") == ["review"]


# -- CRY-001 ---------------------------------------------------------------------
@pytest.mark.parametrize("body", [
    "    Rack::Utils.secure_compare(Digest::SHA256.hexdigest(password), Digest::SHA256.hexdigest(ENV['P']))",
    "    self.password_digest = BCrypt::Password.create(Digest::SHA256.hexdigest(password))",
    "    BCrypt::Password.new(password_digest) == Digest::SHA256.base64digest(password)",
    "    session[:digest] = Digest::MD5.hexdigest(user.encrypted_password)",
    "    cookies[:pw_digest] = Digest::SHA256.hexdigest(current_user.encrypted_password)",
])
def test_correct_digest_code(tmp_path, body):
    assert levels(tmp_path, {F: method(body, "run", "password")}, "RB-CRY-001") == []


@pytest.mark.parametrize("body", [
    "    Digest::SHA1.hexdigest(password)[0, 5] == prefix",
    "    body = {}\n    body[:password_digest] = Digest::MD5.hexdigest(password)",
    "    password_hash = Digest::MD5.hexdigest(password)",
])
def test_digest_not_proven_to_be_the_stored_password(tmp_path, body):
    assert levels(tmp_path, {F: method(body, "run", "password")}, "RB-CRY-001") == ["review"]


# -- AUTH-002 --------------------------------------------------------------------
@pytest.mark.parametrize("body", [
    "    ok = user.token == params[:t]",
    "    given = params[:t]\n    ok = given == user.api_key",
    "    ok = code == stored_secret",
])
def test_compare_is_only_review(tmp_path, body):
    assert levels(tmp_path, {F: method(body, "run", "code")}, "RB-AUTH-002") == ["review"]


@pytest.mark.parametrize("body", [
    "    ok = key == value",
    "    ok = params[:key] == record.value",
    "    ok = token == other.token",
    "    ok = BCrypt::Password.new(user.password_digest) == params[:password]",
    "    ok = user.id == session[:password_user]",
    "    ok = params[:token] == TOKEN_STEP",
    "    ok = params[:name] == SESSION_COOKIE_TOKEN",
    "    ok = cookies[:x] == token_cookie_name",
    "    data = message_verifier(:x).verified(params[:t])\n    ok = data == user.token",
    "    ok = params[:key] == ENV['PUBLIC_API_KEY']",
    "    ok = params[:k] == ENV['RECAPTCHA_SITE_KEY']",
    "    ok = params[:k] == publishable_api_key",
])
def test_not_a_secret_comparison(tmp_path, body):
    assert levels(tmp_path, {F: method(body, "run", "code")}, "RB-AUTH-002") == []


# -- AUTH-005 --------------------------------------------------------------------
CHECKED = "    user = User.find_by(email: params[:email])\n    if user&.authenticate(params[:password])\n"
WRITE = "      session[:user_id] = user.id\n    end"


@pytest.mark.parametrize("body", [
    "  def create\n" + CHECKED + "      session[:customer_id] = user.id\n    end\n  end",
    "  def create\n    user = User.authenticate(params[:e], params[:p])\n    return head(401) unless user\n"
    "    session[:user_id] = user.id\n  end",
    "  before_action :reset_session, only: :destroy\n  def create\n" + CHECKED + WRITE + "\n  end",
])
def test_password_login_without_reset(tmp_path, body):
    assert levels(tmp_path, ctl(body), "RB-AUTH-005") == ["review"]


@pytest.mark.parametrize("body", [
    "  before_action :reset_session, only: :create\n  def create\n" + CHECKED + WRITE + "\n  end",
    "  before_action :renew, only: [:create]\n  def create\n" + CHECKED + WRITE
    + "\n  end\n  private\n  def renew\n    reset_session\n  end",
])
def test_reset_in_a_callback(tmp_path, body):
    assert levels(tmp_path, ctl(body), "RB-AUTH-005") == []


@pytest.mark.parametrize("body", [
    "  def create\n    account = current_user.accounts.find(params[:id])\n    session[:account_id] = account.id\n  end",
    "  def create\n    @user = User.find(params[:id])\n    session[:user_id] = @user.id\n  end",
    "  def create\n    return if params[:x]\n" + CHECKED + WRITE + "\n  end",
])
def test_other_session_writes_are_review(tmp_path, body):
    assert levels(tmp_path, ctl(body), "RB-AUTH-005") == ["review"]


# -- errors and logs -------------------------------------------------------------
def rescued(body):
    return action(f"    work\n  rescue => e\n{body}", "create")


def test_development_only_text(tmp_path):
    body = "    render json: { error: Rails.env.production? ? 'x' : e.message }"
    assert levels(tmp_path, rescued(body), "RB-ERR-002") == []


@pytest.mark.parametrize("body", [
    "    raise unless e.is_a?(PaymentError)\n    render json: { error: e.message }",
    "    render_error(e.message)\n  end\n  def render_error(m)\n    render json: { error: m }",
    "    msg = e.message\n    render json: { error: msg }",
    "    render json: { error: e }",
    "    render json: e",
    "    render json: { error: \"failed: #{e}\" }",
    "    render json: { error: params[:x] ? e.message : 'x' }",
    "    render :new, alert: e.message",
])
def test_detail_not_proven(tmp_path, body):
    assert levels(tmp_path, rescued(body), "RB-ERR-002") == ["review"]


def test_detail_outside_an_action_is_review(tmp_path):
    body = "  private\n  def helper\n    work\n  rescue => e\n    render json: e.message\n  end"
    assert levels(tmp_path, ctl(body), "RB-ERR-002") == ["review"]


@pytest.mark.parametrize("body,name", [
    ("    x.go\n  rescue\n    true", "crawl_allowed?"),
    ("    x.verify\n  rescue\n    true", "verify_cache"),
    ("    x.check\n  ensure\n    return true", "authorized?"),
])
def test_fail_open_without_being_a_callback(tmp_path, body, name):
    assert levels(tmp_path, ctl(f"  def {name}\n{body}\n  end"), "RB-ERR-003") == ["review"]


@pytest.mark.parametrize("body", [
    "    logger.info(params) if params[:x]",
    "    return unless params[:x]\n    logger.info(params)",
])
def test_conditional_logging_is_review(tmp_path, body):
    assert levels(tmp_path, action(body), "RB-LOG-002") == ["review"]


@pytest.mark.parametrize("files", [
    action("    authorize! :x, y rescue nil", "find_thing"),
    action("    begin\n      verify!(x)\n    rescue\n      false\n    end", "authenticate_thing"),
    action("    @host = URI.parse(params[:u]).host rescue nil"),
    action("    begin\n      @at = Date.strptime(x)\n      note(@at)\n    rescue ArgumentError\n    end"),
])
def test_swallowing_that_denies_or_skips_an_extra(tmp_path, files):
    assert levels(tmp_path, files, "RB-ERR-001") == []


# -- XXE, MASS-002, RES-001 ------------------------------------------------------
def test_noent_on_nodes_is_not_a_parser_option(tmp_path):
    body = "    Nokogiri::XML(t).css('a').map { |n| n.noent }"
    assert levels(tmp_path, {F: method(body, "run", "t")}, "RB-XXE-001") == []


SCHEMA = ('ActiveRecord::Schema[7.1].define(version: 1) do\n  create_table "accounts" do |t|\n'
          '    t.string "api_token"\n  end\nend\n')


@pytest.mark.parametrize("body", [
    "  delegate :as_json, to: :presenter",
    "  alias as_json public_fields",
    "  alias_method :serializable_hash, :public_fields",
    "  define_method(:as_json) { |*| {} }",
])
def test_model_json_that_cannot_be_read(tmp_path, body):
    files = {"db/schema.rb": SCHEMA, "app/models/account.rb": klass(body, "Account", "ApplicationRecord"),
             **action("    render json: @account", "show")}
    assert levels(tmp_path, files, "RB-MASS-002") == ["review"]


@pytest.mark.parametrize("body", [
    "  include Presentable",
])
def test_model_that_defines_its_json(tmp_path, body):
    files = {"db/schema.rb": SCHEMA, "app/models/account.rb": klass(body, "Account", "ApplicationRecord"),
             "app/models/concerns/presentable.rb":
                 "module Presentable\n  def as_json(*)\n    {}\n  end\nend\n",
             **action("    render json: @account", "show")}
    assert levels(tmp_path, files, "RB-MASS-002") == []


@pytest.mark.parametrize("line", [
    "    @posts = Post.where(created_at: 1.week.ago..)",
    "    @posts = Post.where('created_at > ?', 30.days.ago)",
    "    @posts = Post.where(day: Date.today.all_month)",
    "    @posts = Post.where(user_id: current_user.id)",
    "    @posts = Post.where(author: current_user).order(:id)",
])
def test_bounded_by_a_window_or_the_user(tmp_path, line):
    files = {"app/models/post.rb": klass("", "Post", "ApplicationRecord"),
             "config/routes.rb": "Rails.application.routes.draw do\n  resources :posts\nend\n",
             "Gemfile": "gem 'rails', '~> 7.1'\n",
             "app/controllers/posts_controller.rb":
                 klass(f"  def index\n{line}\n  end", "PostsController", "ApplicationController")}
    assert scan(tmp_path, files, "RB-RES-001") == []


# -- INT-003 ---------------------------------------------------------------------
ROUTES = "Rails.application.routes.draw do\n  post '/webhooks/pay', to: 'hooks#pay'\nend\n"


def hook(body):
    return {"config/routes.rb": ROUTES, "app/controllers/hooks_controller.rb":
            klass(body, "HooksController", "ActionController::Base"), "Gemfile": "gem 'rails', '~> 7.1'\n"}


@pytest.mark.parametrize("body", [
    "  before_action :authenticate_user!, except: :pay\n  def pay\n    x\n  end",
    "  before_action :authenticate_admin!, only: :index\n  def pay\n    x\n  end",
    "  before_action :check, only: [:index]\n  def pay\n  end\n  private\n  def check\n    verify!\n  end",
    "  def pay\n    Slack.post(token: ENV['SLACK_TOKEN'])\n  end",
    "  def pay\n    client.send_it\n  end\n  private\n  def client\n"
    "    PayClient.new(Rails.application.credentials.pay_secret_key)\n  end",
    "  def pay\n    logger.info(params[:token])\n    Thing.create(token: params[:token])\n  end",
])
def test_webhook_still_unchecked(tmp_path, body):
    assert len(scan(tmp_path, hook(body), "RB-INT-003")) == 1


@pytest.mark.parametrize("body", [
    "  before_action :authenticate_user!, only: :pay\n  def pay\n  end",
    "  def pay\n    return head(401) unless valid_token?\n  end\n  private\n  def valid_token?\n"
    "    params[:token] == ENV['T']\n  end",
    "  def pay\n    return head(401) unless Shop.find_by(token: params[:token])\n  end",
    "  def pay\n    return head(401) unless request.headers['X-Signature'] == expected\n  end",
])
def test_webhook_checked(tmp_path, body):
    assert scan(tmp_path, hook(body), "RB-INT-003") == []
