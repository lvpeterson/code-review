"""What may still be certain, what is never reported, and what a silencer has to prove."""
import pytest

from tests.rb_code_util import found, klass, levels, method, scan

C = "app/controllers/things_controller.rb"
F = "app/models/thing.rb"
USER = {"app/models/user.rb": klass("", "User", "ApplicationRecord")}
OFF = "Faraday.new(U, ssl: { verify: false })"


def ctl(body, name="ThingsController", path=C):
    return {**USER, path: klass(body, name, "ApplicationController")}


def action(body, name="update"):
    return ctl(f"  def {name}\n{body}\n  end")


def guard(rescued, extra="", name="require_admin"):
    return ctl(f"  before_action :{name}\n\n  def {name}\n    head :forbidden unless ok\n"
               f"  rescue StandardError\n{rescued}\n  end\n{extra}")


# -- only four rules are ever certain -------------------------------------------
@pytest.mark.parametrize("rule,files", [
    ("RB-ERR-002", action("    work\n  rescue => e\n    render json: { error: e.message }", "create")),
    ("RB-ERR-002", {"app.rb": "require 'sinatra'\nerror do\n  env['sinatra.error'].message\nend\n"}),
    ("RB-ERR-003", guard("    true")),
    ("RB-AUTH-004", {**USER, F: method("    session[:user_id] = JWT.decode(t, nil, false).first['sub']", "run", "t")}),
    ("RB-AUTH-005", action("    user = User.find_by(email: params[:e])\n    if user&.authenticate(params[:p])\n"
                           "      session[:user_id] = user.id\n    end", "create")),
    ("RB-LOG-002", action("    logger.info(params)")),
])
def test_review_only_rules(tmp_path, rule, files):
    assert levels(tmp_path, files, rule) == ["review"]


# -- conditions around a block ----------------------------------------------------
def sinatra(body):
    return {"app.rb": f"require 'sinatra/base'\nclass App < Sinatra::Base\n{body}\nend\n"}


@pytest.mark.parametrize("env", [":development", ":test", ":development, :test"])
def test_configure_for_development_is_not_production(tmp_path, env):
    body = (f"  configure {env} do\n    set :http, {OFF}\n"
            "    error do\n      env['sinatra.error'].message\n    end\n  end")
    assert levels(tmp_path, sinatra(body), "RB-INT-002") == []
    assert levels(tmp_path, sinatra(body), "RB-ERR-002") == []


@pytest.mark.parametrize("body,level", [
    (f"  configure :staging do\n    set :http, {OFF}\n  end", "review"),
    (f"  configure :production do\n    set :http, {OFF}\n  end", "certain"),
    (f"  configure do\n    set :http, {OFF}\n  end", "certain"),
    (f"  if ENV['X']\n    configure do\n      set :http, {OFF}\n    end\n  end", "review"),
])
def test_configure_and_outer_conditions(tmp_path, body, level):
    assert levels(tmp_path, sinatra(body), "RB-INT-002") == [level]


@pytest.mark.parametrize("src", [
    f"if ENV['X']\n  X = {OFF}\nend\n",
    f"X = ({OFF} if ENV['X'])\n",
    f"class A\n  if ENV['X']\n    def self.run\n      {OFF}\n    end\n  end\nend\nA.run\n",
])
def test_top_and_class_level_conditions(tmp_path, src):
    assert levels(tmp_path, {F: src}, "RB-INT-002") == ["review"]


# -- MASS-001 and filters that run first -----------------------------------------
UPDATE = "  def update\n    current_user.update(params[:user].to_unsafe_h)\n  end\n"


@pytest.mark.parametrize("body", [
    "  before_action :clean, only: :update\n" + UPDATE
    + "  private\n  def clean\n    params[:user] = params.require(:user).permit(:name)\n  end",
    "  before_action -> { params[:user]&.delete(:admin) }\n" + UPDATE,
    "  before_action do\n    params.delete(:admin)\n  end\n" + UPDATE,
    "  before_action :clean\n" + UPDATE + "  private\n  def clean\n    strip\n  end\n"
    "  def strip\n    h = params[:user]\n    h.delete(:admin)\n  end",
    "  before_action :clean\n" + UPDATE + "  private\n  def clean\n    Scrubber.run(params)\n  end",
    "  before_action ParamCleaner\n" + UPDATE,
    UPDATE + "  private\n  def params\n    super.slice(:user)\n  end",
])
def test_params_may_be_filtered_first(tmp_path, body):
    assert levels(tmp_path, ctl(body), "RB-MASS-001") == ["review"]


def test_params_filtered_by_a_parent_callback(tmp_path):
    files = {**USER,
             "app/controllers/base_controller.rb": klass(
                 "  before_action :scrub\n  def scrub\n    params[:user].delete(:admin)\n  end",
                 "BaseController", "ApplicationController"),
             C: klass(UPDATE, "ThingsController", "BaseController")}
    assert levels(tmp_path, files, "RB-MASS-001") == ["review"]


def test_callbacks_that_only_read_params(tmp_path):
    body = ("  before_action :set_thing\n" + UPDATE
            + "  private\n  def set_thing\n    @thing = User.find(params[:id]) if params[:id].present?\n  end")
    assert levels(tmp_path, ctl(body), "RB-MASS-001") == ["certain"]


# -- ERR-003: a rescue that denies -----------------------------------------------
@pytest.mark.parametrize("rescued", [
    "    access_denied", "    authentication_failed", "    user_not_authorized", "    respond_unauthorized",
    "    authenticate_user!", "    json_response({}, :unauthorized)", "    self.status = 401",
    "    response.status = 403", "    throw :halt", "    reject_request\n    false", "    invalid_token",
    "    logger.warn('x')\n    deny_access and return",
])
def test_rescue_that_denies(tmp_path, rescued):
    extra = "  def invalid_token\n    head(:unauthorized)\n  end\n"
    assert levels(tmp_path, guard(rescued, extra), "RB-ERR-003") == []


@pytest.mark.parametrize("rescued", [
    "    true", "    report_failure", "    log_denied_request\n    true", "    metrics.increment('failed')",
    "    access_denied\n    true",
])
def test_rescue_that_does_not_deny(tmp_path, rescued):
    assert levels(tmp_path, guard(rescued), "RB-ERR-003") == ["review"]


# -- ERR-002: only outside production ---------------------------------------------
def rescued(body):
    return action(f"    work\n  rescue => e\n{body}", "create")


@pytest.mark.parametrize("body", [
    "    render json: { error: 'x', detail: (e.message if Rails.env.development?) }",
    "    render json: { detail: (e.message unless Rails.env.production?) }",
    "    render json: { detail: \"#{e.message if Rails.env.test?}\" }",
    "    render json: { detail: (e.backtrace if Rails.env.local?) }",
    "    render json: { detail: (e.message if !Rails.env.production?) }",
    "    render json: { detail: Rails.env.development? && e.message }",
    "    render(json: { detail: e.message }) if Rails.env.development?",
])
def test_detail_only_in_development(tmp_path, body):
    assert levels(tmp_path, rescued(body), "RB-ERR-002") == []


def test_detail_under_a_runtime_modifier(tmp_path):
    body = "    render json: { detail: (e.message if current_user&.admin?) }"
    assert levels(tmp_path, rescued(body), "RB-ERR-002") == ["review"]


# -- AUTH-004: a verified decode somewhere ----------------------------------------
PEEK = "    claims = JWT.decode(t, nil, false).first\n"
LOGIN = "    session[:user_id] = User.find_by(sub: claims['sub']).id"


@pytest.mark.parametrize("verify", [
    "    JWT.decode(t, nil, true, algorithms: ['RS256'], jwks: JWKS)\n",
    "    JWT.decode(t, nil, true) { |header| key_for(header) }\n",
    "    JWT.decode(t, key, true)\n",
])
@pytest.mark.parametrize("after", [True, False])
def test_verified_in_the_same_method(tmp_path, verify, after):
    body = PEEK + verify + LOGIN if after else verify + PEEK + LOGIN
    assert levels(tmp_path, {**USER, F: method(body, "run", "t")}, "RB-AUTH-004") == []


@pytest.mark.parametrize("body", [
    "    if fast\n      claims = JWT.decode(t, nil, false).first\n    else\n      claims = JWT.decode(t, key)\n    end\n"
    + LOGIN,
    "    begin\n      claims = JWT.decode(t, key)\n    rescue JWT::DecodeError\n      claims = JWT.decode(t, nil, false)\n"
    "    end\n" + LOGIN,
    "    claims = JWT.decode(t, key) rescue JWT.decode(t, nil, false)\n" + LOGIN,
    "    claims = fast ? JWT.decode(t, nil, false) : JWT.decode(t, key)\n" + LOGIN,
])
def test_verification_on_another_path(tmp_path, body):
    assert levels(tmp_path, {**USER, F: method(body, "run", "t")}, "RB-AUTH-004") == ["review"]


def test_verification_elsewhere_is_named(tmp_path):
    from languages.ruby.engine.rules_code import code_findings
    from tests.rb_config_util import build
    files = {**USER, F: method(PEEK + LOGIN, "run", "t"),
             "app/middleware/jwt_auth.rb": "class JwtAuth\n  def call(env)\n    JWT.decode(env['t'], KEY)\n  end\nend\n"}
    (f,) = [f for f in code_findings(build(tmp_path, files), []) if f.check_id == "RB-AUTH-004"]
    assert f.confidence == "REVIEW" and "app/middleware/jwt_auth.rb:3" in f.description


# -- AUTH-002 ---------------------------------------------------------------------
@pytest.mark.parametrize("cond", [
    "params[:x] == API_SECRET",
    "params[:x] == Config::WEBHOOK_SECRET_KEY",
    "params[:secret] == Rails.application.config.webhook_secret",
    "params[:t] == Rails.configuration.x.api_token",
    "request.headers['Authorization'] == \"Bearer #{ENV['API_TOKEN']}\"",
    "request.headers['Authorization'] == 'Token ' + ENV['API_TOKEN']",
    "request.headers['Authorization'] != \"Bearer #{Rails.application.credentials.api_token}\"",
    "params[:token] == 'letmein-please'",
    "request.headers['X-Api-Key'] == 'abcdefgh'",
    "params[:password].eql?('hunter2hunter2')",
    "params[:signature].casecmp?(ENV['HOOK_SECRET'])",
    "'s3cr3t-value' == params[:client_secret]",
])
def test_secret_comparisons(tmp_path, cond):
    assert levels(tmp_path, action(f"    head 401 unless {cond}"), "RB-AUTH-002") == ["review"]


@pytest.mark.parametrize("cond", [
    "cookies[:x] == SESSION_COOKIE",
    "params[:type] == TOKEN_TYPE",
    "params[:step] == TOKEN_STEP",
    "params[:q] == 'a-long-enough-literal'",
    "params[:token_type] == 'access_token'",
    "params[:token] == 'short'",
    "request.headers['Accept'] == \"application/#{FORMAT}\"",
    "token == 'a-long-enough-literal'",
])
def test_not_secret_comparisons(tmp_path, cond):
    assert levels(tmp_path, action(f"    head 401 unless {cond}"), "RB-AUTH-002") == []


# -- INT-003: a check is a check by what it does ----------------------------------
ROUTES = "Rails.application.routes.draw do\n  post '/webhooks/pay', to: 'hooks#pay'\nend\n"


def hook(body, extra=None):
    return {"config/routes.rb": ROUTES, "app/controllers/hooks_controller.rb":
            klass(body, "HooksController", "ActionController::Base"), "Gemfile": "gem 'rails', '~> 7.1'\n",
            **(extra or {})}


def before(name, body=None):
    private = f"\n  private\n  def {name}\n{body}\n  end" if body is not None else ""
    return f"  before_action :{name}\n  def pay\n    Thing.paid!\n  end{private}"


@pytest.mark.parametrize("body", [
    before("check_content_type", "    head 415 unless request.content_type == 'application/json'"),
    before("validate_payload", "    head 400 unless params[:id].present?"),
    before("check_event_type", "    head 200 unless params[:type] == 'token.created'"),
    before("set_token", "    @token = params[:token]"),
    before("verify_token", "    head 401 unless params[:token] != nil"),
    before("check_signature", "    @sig = request.headers['X-Signature']"),
    before("find_it", "    t = request.headers['Authorization']\n    @key = ApiKey.find_by_token(t)"),
    before("find_it", "    t = ENV['T']\n    head 401 unless ApiKey.find_by_token(t)"),
    before("find_it", "    t = params[:id]\n    head :not_found unless Thing.find_by_slug(t)"),
])
def test_named_like_a_check(tmp_path, body):
    assert len(scan(tmp_path, hook(body), "RB-INT-003")) == 1


@pytest.mark.parametrize("body", [
    before("verify_it", "    check_two"
           "\n  end\n  def check_two\n    head 401 unless ActiveSupport::SecurityUtils.secure_compare(a, b)"),
    before("auth", "    head 401 unless params[:token] == ENV['HOOK_TOKEN']"),
    before("auth", "    Stripe::Webhook.construct_event(request.raw_post, a, b)"),
    before("auth", "    Svix::Webhook.new(ENV['K']).verify(request.raw_post, request.headers)"),
    before("auth", "    validator = Twilio::Security::RequestValidator.new(k)\n    head 401 unless validator.validate(u, p, s)"),
    before("auth", "    authenticate_or_request_with_http_token { |t, _| t == ENV['T'] }"),
    before("auth", "    t = request.headers['Authorization'] || ''\n    h = Digest::SHA256.hexdigest(t)\n"
                   "    @key = ApiKey.live.find_by_hashed_key(h)\n    return render_unauthorized unless @key"),
    before("auth", "    t = params[:token]\n    head :unauthorized unless ApiKey.find_by(token: t)"),
    before("authenticate_user!"),
    before("doorkeeper_authorize!"),
])
def test_real_check(tmp_path, body):
    assert scan(tmp_path, hook(body), "RB-INT-003") == []


@pytest.mark.parametrize("name", ["verify_sender", "validate_webhook", "authenticate_webhook!"])
def test_check_that_cannot_be_read_is_named(tmp_path, name):
    from enumerator import enumerate_target
    from tests.rb_config_util import write
    write(tmp_path, hook(before(name)))
    (f,) = [f for r in enumerate_target(tmp_path, force_language="ruby") for f in r.findings
            if f.check_id == "RB-INT-003"]
    assert f.confidence == "REVIEW" and name in f.description


# -- MASS-002 ---------------------------------------------------------------------
SCHEMA = ('ActiveRecord::Schema[7.1].define(version: 1) do\n  create_table "accounts" do |t|\n'
          '    t.string "api_token"\n    t.string "password_digest"\n  end\nend\n')


def model(body):
    return {"db/schema.rb": SCHEMA, "app/models/account.rb": klass(body, "Account", "ApplicationRecord"),
            **action("    render json: @account", "show")}


@pytest.mark.parametrize("body", [
    "  def as_json(options = {}) = super(options.merge(methods: [:avatar_url]))",
    "  def as_json(*)\n    super.merge(x: 1)\n  end",
    "  def as_json(options = nil)\n    super\n  end",
    "  def as_json(*)\n    super(except: [:api_token])\n  end",
    "  def as_json(*)\n    attributes.merge('x' => 1)\n  end",
    "  def as_json(*)\n    super(only: FIELDS)\n  end",
    "  def serializable_hash(o = nil)\n    super\n  end",
    "  delegate :as_json, to: :presenter",
    "  delegate :as_json, to: :payload\n  def payload\n    attributes\n  end",
    "  delegate :as_json, to: :payload\n  def payload\n    self\n  end",
    "  delegate :as_json, to: :payload\n  alias to_json inspect\n  def payload\n    { 'id' => id }\n  end",
    "  delegate :as_json, to: :payload, allow_nil: true, prefix: true\n  def payload\n    { 'id' => id }\n  end",
    "  def as_json(*)\n    list = [:id]\n    list << :api_token\n    super(only: list)\n  end",
    "  def as_json(*)\n    list = [:id]\n    list += [:api_token]\n    super(only: list)\n  end",
    "  def as_json(*)\n    list = [:id] if small?\n    super(only: list)\n  end",
    "  def as_json(*)\n    list = [:id, :api_token]\n    super(only: list)\n  end",
    "  def as_json(*)\n    public_hash\n  end\n  def public_hash\n    attributes\n  end",
])
def test_json_that_still_sends_secrets(tmp_path, body):
    assert levels(tmp_path, model(body), "RB-MASS-002") == ["review"]


@pytest.mark.parametrize("body", [
    "  def as_json(*)\n    super(only: [:id, :name])\n  end",
    "  def as_json(*)\n    list = [:id, :name]\n    h = super(only: list)\n    h[:x] = 1\n    h\n  end",
    "  def payload\n    attrs = { 'id' => id }\n    attrs\n  end\n  delegate :as_json, :to_yaml, to: :payload",
    "  def as_json(options = {})\n    super(options.merge(except: [:api_token, :password_digest]))\n  end",
    "  def as_json(*)\n    super.except('api_token', 'password_digest')\n  end",
    "  def as_json(*)\n    attributes.slice('id')\n  end",
    "  def as_json(*)\n    { id: id }\n  end",
    "  def serializable_hash(o = nil)\n    super(only: :id)\n  end",
    "  def as_json(*)\n    super\n  end\n  def serializable_hash(o = nil)\n    super(only: :id)\n  end",
])
def test_json_without_secrets(tmp_path, body):
    assert levels(tmp_path, model(body), "RB-MASS-002") == []


# -- RES-001 ----------------------------------------------------------------------
def index(lines):
    return {"app/models/post.rb": klass("", "Post", "ApplicationRecord"), **USER,
            "config/routes.rb": "Rails.application.routes.draw do\n  resources :posts\nend\n",
            "Gemfile": "gem 'rails', '~> 7.1'\n",
            "app/controllers/posts_controller.rb":
                klass(f"  def index\n{lines}\n  end", "PostsController", "ApplicationController")}


@pytest.mark.parametrize("lines", [
    "    @posts = Post.where('published_at <= ?', Time.current)",
    "    @posts = Post.where(deleted_at: nil).where('created_at < ?', Time.now)",
    "    @posts = Post.where(created_at: ..Time.current)",
    "    @me = User.first\n    @posts = Post.all",
    "    @n = User.all.take\n    @posts = Post.all",
])
def test_unbounded_list(tmp_path, lines):
    assert len(scan(tmp_path, index(lines), "RB-RES-001")) == 1


@pytest.mark.parametrize("lines", [
    "    @posts = Post.where('created_at >= ?', 1.week.ago)",
    "    @posts = Post.where(created_at: 1.week.ago..Time.current)",
    "    @posts = Post.where(day: Date.today)",
    "    @posts = Post.all.first(10)",
    "    @posts = Post.order(:id)\n    @posts = @posts.first(10)",
])
def test_bounded_list(tmp_path, lines):
    assert scan(tmp_path, index(lines), "RB-RES-001") == []


# -- ERR-001 ----------------------------------------------------------------------
@pytest.mark.parametrize("name,body", [
    ("load_thing", "    authorize!(:read, @x) rescue nil"),
    ("authenticate_thing", "    authorize!(:read, @x) rescue nil"),
    ("current_thing", "    @t = verify!(x) rescue nil"),
    ("load_thing", "    begin\n      verify!(x)\n    rescue\n      false\n    end"),
])
def test_swallowed_in_a_callback(tmp_path, name, body):
    files = ctl(f"  before_action :{name}\n\n  def {name}\n{body}\n  end")
    assert levels(tmp_path, files, "RB-ERR-001") == ["review"]


@pytest.mark.parametrize("verify,level", [
    ("    raise Bad unless claims['kid']\n    JWT.decode(t, key)\n", []),
    ("    JWT.decode(t, key) if ENV['VERIFY']\n", ["review"]),
    ("    return unless ENV['VERIFY']\n    JWT.decode(t, key)\n", ["review"]),
])
def test_verification_that_may_be_skipped(tmp_path, verify, level):
    body = PEEK + verify + LOGIN
    assert levels(tmp_path, {**USER, F: method(body, "run", "t")}, "RB-AUTH-004") == level
