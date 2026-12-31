"""RB-AUTH-003, RB-RES-003 and RB-DES-001 over whole scans: what is reported and, mostly, what is not."""
import pytest

from enumerator import enumerate_target
from languages.ruby.engine import rules_routes
from languages.ruby.engine.project import get_project, reset_cache


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


GEMFILE = 'source "https://rubygems.org"\ngem "rails"\n'
ATTACK_GEM = 'gem "rack-attack"\n'
APP_BASE = "class ApplicationController < ActionController::Base\nend\n"
API_BASE = "class ApiController < ActionController::API\nend\n"


def routes(body):
    return f"Rails.application.routes.draw do\n{body}\nend\n"


def ctl(name, body="def create\n    head :ok\n  end", parent="ApplicationController"):
    return f"class {name} < {parent}\n  {body}\nend\n"


def scan(root, files, gemfile=GEMFILE):
    files = {"Gemfile": gemfile, "app/controllers/application_controller.rb": APP_BASE, **files}
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    reset_cache()
    return enumerate_target(root, force_language="ruby")


def hits(results, rule):
    return [f for r in results for f in r.findings if f.check_id == rule]


def login_app(controller_body="def create\n    head :ok\n  end", extra=None):
    return {"config/routes.rb": routes('  post "/login", to: "sessions#create"'),
            "app/controllers/sessions_controller.rb": ctl("SessionsController", controller_body), **(extra or {})}


def attack(body):
    return {"config/initializers/rack_attack.rb": body}


# -- AUTH-003 -------------------------------------------------------------------------------------------------------------
def test_login_without_limit_is_one_review_finding(tmp_path):
    res = scan(tmp_path, {"config/routes.rb": routes('  post "/login", to: "sessions#create"\n'
                                                     '  post "/session", to: "sessions#create"'),
                          "app/controllers/sessions_controller.rb": ctl("SessionsController")})
    [f] = hits(res, "RB-AUTH-003")
    assert f.confidence == "REVIEW" and "POST /login" in f.description and "POST /session" in f.description
    assert f.file == "app/controllers/sessions_controller.rb"
    assert f.owasp["2025"].startswith("A07")


@pytest.mark.parametrize("route", [
    'post "/api/token", to: "tokens#create"', 'post "/users/two_factor", to: "two_factor#verify"',
    'post "/auth/sign-in", to: "gate#enter"', 'post "/x", to: "gate#log_in"', 'post "/sign_in/otp", to: "gate#enter"'])
def test_login_token_and_second_factor_words(tmp_path, route):
    res = scan(tmp_path, {"config/routes.rb": routes(route)})
    assert len(hits(res, "RB-AUTH-003")) == 1


@pytest.mark.parametrize("route", [
    'delete "/session", to: "sessions#destroy"', 'post "/logout", to: "sessions#destroy"',
    'post "/auth/:provider/callback", to: "sessions#create"', 'get "/login", to: "sessions#new"',
    'post "/blogins", to: "posts#create"', 'post "/design_ins", to: "posts#create"',
    'post "/device_tokens", to: "device_tokens#create"', 'post "/token/refresh", to: "tokens#refresh"',
    'post "/hotpot", to: "posts#create"', 'post "/saml/acs", to: "sessions#create"',
    'post "/settings/two_factor", to: "two_factor#disable"'])
def test_not_a_login(tmp_path, route):
    res = scan(tmp_path, {"config/routes.rb": routes(route)})
    assert not hits(res, "RB-AUTH-003")


def test_a_login_that_needs_a_login_is_not_reported(tmp_path):
    res = scan(tmp_path, {"config/routes.rb": routes('  post "/tokens", to: "tokens#create"'),
                          "app/controllers/tokens_controller.rb": ctl(
                              "TokensController", "before_action :check\n  def create\n  end\n  private\n  def check\n"
                              "    head :unauthorized unless session[:user_id]\n  end")})
    assert not hits(res, "RB-AUTH-003")


@pytest.mark.parametrize("line", [
    "rate_limit to: 10, within: 3.minutes, only: :create",
    "rate_limit to: 10, within: 3.minutes, only: %i[create update]",
    "rate_limit to: 10, within: 3.minutes",
    "rate_limit to: 10, within: 1.minute, except: [:new]",
])
def test_rails_rate_limit_covers(tmp_path, line):
    res = scan(tmp_path, login_app(line + "\n  def create\n  end"))
    assert not hits(res, "RB-AUTH-003")


def test_rate_limit_in_a_parent_or_concern_covers(tmp_path):
    files = login_app("include Limited\n  def create\n  end", {
        "app/controllers/concerns/limited.rb":
            "module Limited\n  extend ActiveSupport::Concern\n  included do\n    rate_limit to: 5, within: 60\n  end\nend\n"})
    assert not hits(scan(tmp_path, files), "RB-AUTH-003")


def test_rate_limit_on_another_action_does_not_cover(tmp_path):
    res = scan(tmp_path, login_app("rate_limit to: 10, within: 60, only: :new\n  def create\n  end"))
    assert len(hits(res, "RB-AUTH-003")) == 1


def test_rate_limit_under_an_unknown_condition_is_said(tmp_path):
    res = scan(tmp_path, login_app("rate_limit to: 1, within: 60, if: :busy?\n  def create\n  end"))
    [f] = hits(res, "RB-AUTH-003")
    assert "condition" in f.description


@pytest.mark.parametrize("body", [
    'Rack::Attack.throttle("logins", limit: 5, period: 20) do |req|\n  req.ip if req.path == "/login" && req.post?\nend\n',
    'class Rack::Attack\n  throttle("req/ip", limit: 300, period: 300) { |req| req.ip }\nend\n',
    'class Rack::Attack\n  PATHS = %w[/login /signup].freeze\n'
    '  throttle("p", limit: 5, period: 9) { |req| req.ip if PATHS.include?(req.path) && req.post? }\nend\n',
    'Rack::Attack.throttle("r", limit: 5, period: 9) do |req|\n'
    '  if req.path.match?(%r{\\A/(login|signup)\\z}) && req.request_method == "POST"\n    req.remote_ip\n  end\nend\n',
    '%w[/login /other].each do |path|\n  Rack::Attack.throttle("t#{path}", limit: 5, period: 9) do |req|\n'
    '    req.ip if req.path == path\n  end\nend\n',
])
def test_rack_attack_covers(tmp_path, body):
    res = scan(tmp_path, login_app(extra=attack(body)), GEMFILE + ATTACK_GEM)
    assert not hits(res, "RB-AUTH-003")


@pytest.mark.parametrize("body,said", [
    ('Rack::Attack.throttle("o", limit: 5, period: 9) { |req| req.ip if req.path == "/other" }\n', "no limit"),
    ('Rack::Attack.throttle("g", limit: 5, period: 9) { |req| req.ip if req.get? }\n', "no limit"),
    ('Rack::Attack.blocklist("bad") { |req| BAD.include?(req.ip) }\n', "no limit"),
    ('Rack::Attack.throttle("d", limit: 5, period: 9) { |req| req.ip if req.path == Settings.login }\n',
     "could not be read"),
    ('Rack::Attack.throttle("h", limit: 5, period: 9) { |req| req.ip if login?(req) }\n', "could not be read"),
    ('Rack::Attack.track("t") { |req| req.path == "/login" }\n', "does not block"),
    ('Rack::Attack.enabled = false\nRack::Attack.throttle("a", limit: 5, period: 9) { |req| req.ip }\n', "switched off"),
])
def test_rack_attack_that_does_not_cover(tmp_path, body, said):
    res = scan(tmp_path, login_app(extra=attack(body)), GEMFILE + ATTACK_GEM)
    [f] = hits(res, "RB-AUTH-003")
    assert said in f.description, f.description


def devise_app(model, controller=None, extra=None):
    opts = ', controllers: { sessions: "users/sessions" }' if controller else ""
    files = {"config/routes.rb": routes(f"  devise_for :users{opts}"), "app/models/user.rb": model, **(extra or {})}
    if controller:
        files["app/controllers/users/sessions_controller.rb"] = controller
    return files


LOCKABLE = "class User < ApplicationRecord\n  devise :database_authenticatable, :lockable\nend\n"
PLAIN = "class User < ApplicationRecord\n  devise :database_authenticatable\nend\n"


def test_devise_lockable_covers(tmp_path):
    assert not hits(scan(tmp_path, devise_app(LOCKABLE)), "RB-AUTH-003")


def test_devise_without_lockable_is_reported(tmp_path):
    [f] = hits(scan(tmp_path, devise_app(PLAIN)), "RB-AUTH-003")
    assert "/users/sign_in" in f.description


def test_devise_lockable_without_a_lock_strategy_does_not_cover(tmp_path):
    files = devise_app(LOCKABLE, extra={"config/initializers/devise.rb":
                                        "Devise.setup do |config|\n  config.lock_strategy = :none\nend\n"})
    assert len(hits(scan(tmp_path, files), "RB-AUTH-003")) == 1


def test_project_devise_controller_that_calls_super_is_lockable(tmp_path):
    c = "class Users::SessionsController < Devise::SessionsController\n  def create\n    super\n  end\nend\n"
    assert not hits(scan(tmp_path, devise_app(LOCKABLE, c)), "RB-AUTH-003")


def test_hand_written_password_check_bypasses_lockable(tmp_path):
    files = login_app("def create\n    u = User.find_by(email: params[:email])\n"
                      "    head :ok if u.valid_password?(params[:password])\n  end", {"app/models/user.rb": LOCKABLE})
    [f] = hits(scan(tmp_path, files), "RB-AUTH-003")
    assert "lockable" in f.description


@pytest.mark.parametrize("body", [
    "def create\n    return head :forbidden unless verify_recaptcha\n  end",
    "def create\n    unless verify_recaptcha\n      return head(:forbidden)\n    end\n    head :ok\n  end",
    "def create\n    @u = User.new\n    if verify_recaptcha(model: @u)\n      @u.save\n    else\n      render :new\n    end\n  end",
    "before_action :check_captcha, only: :create\n  def create\n  end\n  private\n  def check_captcha\n"
    "    head :forbidden unless verify_recaptcha\n  end",
    "invisible_captcha only: :create\n  def create\n  end",
])
def test_captcha_covers(tmp_path, body):
    assert not hits(scan(tmp_path, login_app(body)), "RB-AUTH-003")


def test_throttling_middleware_covers(tmp_path):
    files = login_app(extra={"config/application.rb": "module A\n  class Application < Rails::Application\n"
                             "    config.middleware.use Rack::Throttle::Minute, max: 20\n  end\nend\n"})
    assert not hits(scan(tmp_path, files), "RB-AUTH-003")


SINATRA = 'require "sinatra"\n{}post "/login" do\n  "x"\nend\n'
SINATRA_GEMS = 'source "https://rubygems.org"\ngem "sinatra"\n'


def test_sinatra_login(tmp_path):
    res = scan(tmp_path, {"app.rb": SINATRA.format("")}, SINATRA_GEMS)
    assert len(hits(res, "RB-AUTH-003")) == 1


def test_sinatra_needs_use_rack_attack(tmp_path):
    conf = attack('Rack::Attack.throttle("a", limit: 5, period: 9) { |req| req.ip }\n')
    res = scan(tmp_path / "a", {"app.rb": SINATRA.format(""), **conf}, SINATRA_GEMS + ATTACK_GEM)
    assert "use Rack::Attack" in hits(res, "RB-AUTH-003")[0].description
    res = scan(tmp_path / "b", {"app.rb": SINATRA.format("use Rack::Attack\n"), **conf}, SINATRA_GEMS + ATTACK_GEM)
    assert not hits(res, "RB-AUTH-003")


def test_grape_login(tmp_path):
    api = ('class API < Grape::API\n  post :login do\n    {}\n  end\nend\n')
    res = scan(tmp_path, {"config/routes.rb": routes('  mount API => "/api"'), "app/api/api.rb": api},
               GEMFILE + 'gem "grape"\n')
    [f] = hits(res, "RB-AUTH-003")
    assert "/api/login" in f.description


# -- RES-003 --------------------------------------------------------------------------------------------------------------
def api_app(extra=None, body=""):
    return {"config/routes.rb": routes('  resources :things, only: :index\n  get "/other", to: "things#other"'),
            "app/controllers/api_controller.rb": API_BASE,
            "app/controllers/things_controller.rb": ctl("ThingsController", body + "def index\n  end", "ApiController"),
            **(extra or {})}


def test_api_without_any_limit_is_one_finding(tmp_path):
    [f] = hits(scan(tmp_path, api_app()), "RB-RES-003")
    assert f.confidence == "REVIEW" and f.owasp["api2023"].startswith("API4")


def test_rate_limit_anywhere_silences_res003(tmp_path):
    assert not hits(scan(tmp_path, api_app(body="rate_limit to: 1, within: 1\n  ")), "RB-RES-003")


def test_rack_attack_silences_res003(tmp_path):
    files = api_app(attack('Rack::Attack.throttle("a", limit: 5, period: 9) { |req| req.ip if req.path == "/z" }\n'))
    assert not hits(scan(tmp_path, files, GEMFILE + ATTACK_GEM), "RB-RES-003")


def test_rack_attack_gem_without_a_throttle_does_not(tmp_path):
    [f] = hits(scan(tmp_path, api_app(), GEMFILE + ATTACK_GEM), "RB-RES-003")
    assert "rack-attack" in f.description


def test_pages_only_app_has_no_res003(tmp_path):
    files = {"config/routes.rb": routes("  resources :pages, only: :index"),
             "app/controllers/pages_controller.rb": ctl("PagesController", "def index\n    render :index\n  end"),
             "app/views/pages/index.html.erb": "<p>x</p>"}
    assert not hits(scan(tmp_path, files), "RB-RES-003")


# -- DES-001 --------------------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("route,kind", [
    ('post "/signup", to: "accounts#make"', "sign-up"),
    ('resources :registrations, only: :create', "sign-up"),
    ('post "/password_resets", to: "password_resets#create"', "password reset"),
    ('post "/forgot-password", to: "accounts#make"', "password reset"),
    ('resources :invitations, only: :create', "invitation"),
    ('post "/checkout", to: "carts#make"', "checkout"),
    ('resources :payments, only: :create', "checkout"),
    ('post "/coupons/redeem", to: "coupons#redeem"', "voucher"),
    ('post "/cart/voucher", to: "carts#make"', "voucher"),
    ('post "/verify_code", to: "phones#make"', "code verification"),
])
def test_flow_kinds(tmp_path, route, kind):
    [f] = hits(scan(tmp_path, {"config/routes.rb": routes("  " + route)}), "RB-DES-001")
    assert kind in f.title and f.confidence == "REVIEW"
    assert f.owasp["api2023"].startswith("API6")


def test_one_finding_per_flow_kind(tmp_path):
    res = scan(tmp_path, {"config/routes.rb": routes('  post "/checkout", to: "a#make"\n'
                                                     '  post "/payments", to: "b#make"\n'
                                                     '  post "/signup", to: "c#make"')})
    assert len(hits(res, "RB-DES-001")) == 2


@pytest.mark.parametrize("route", [
    'post "/posts/order", to: "posts#order"', 'patch "/items/reorder", to: "items#order"',
    'post "/code", to: "source_code#create"', 'post "/encodes", to: "encodes#create"',
    'get "/coupons", to: "coupons#index"', 'get "/checkout", to: "carts#show"',
    'resources :coupons', 'namespace(:admin) { resources :payments, only: :create }',
    'post "/payments/webhook", to: "payments#webhook"', 'delete "/invitations/:id", to: "invitations#destroy"',
    'post "/verify_domain", to: "domains#verify_domain"', 'post "/signups_report", to: "reports#create"'])
def test_not_a_business_flow(tmp_path, route):
    assert not hits(scan(tmp_path, {"config/routes.rb": routes("  " + route)}), "RB-DES-001")


def test_flow_with_limit_or_captcha_is_not_reported(tmp_path):
    files = {"config/routes.rb": routes('  post "/signup", to: "signups#create"'),
             "app/controllers/signups_controller.rb": ctl("SignupsController",
                                                          "def create\n    head :forbidden unless verify_recaptcha\n  end")}
    assert not hits(scan(tmp_path, files), "RB-DES-001")


def test_login_and_code_route_is_reported_once(tmp_path):
    res = scan(tmp_path, {"config/routes.rb": routes('  post "/otp/verify", to: "otp#verify"')})
    assert hits(res, "RB-AUTH-003") and not hits(res, "RB-DES-001")


def test_many_routes_are_listed_ten_then_counted(tmp_path):
    body = "\n".join(f'  post "/checkout/s{i}", to: "carts#s{i}"' for i in range(14))
    [f] = hits(scan(tmp_path, {"config/routes.rb": routes(body)}), "RB-DES-001")
    assert "and 4 more" in f.description


# -- codes behind a login, logins under any name ----------------------------------------------------------------------------
LOGGED_IN = ("before_action :check\n  def create\n    {}\n  end\n  private\n  def check\n"
             "    head :unauthorized unless session[:user_id]\n  end")


@pytest.mark.parametrize("route,name,rule", [
    ('post "/two_factor", to: "two_factor#create"', "TwoFactorController", "RB-AUTH-003"),
    ('post "/verify_code", to: "phones#create"', "PhonesController", "RB-DES-001")])
def test_a_code_check_behind_a_login_is_reported(tmp_path, route, name, rule):
    res = scan(tmp_path, {"config/routes.rb": routes("  " + route),
                          f"app/controllers/{route.split(chr(34))[3].split('#')[0]}_controller.rb":
                              ctl(name, LOGGED_IN.format("head :ok"))})
    assert len(hits(res, rule)) == 1


def thing_login(body, route='post "/user_session", to: "user_sessions#create"'):
    return {"config/routes.rb": routes("  " + route),
            "app/controllers/user_sessions_controller.rb": ctl("UserSessionsController", body)}


@pytest.mark.parametrize("body", [
    "def create\n    u = User.find_by(email: params[:email])\n    head :ok if u.authenticate(params[:password])\n  end",
    "def create\n    u = User.find_by(email: params[:email])\n    head :ok if u&.valid_password?(params[:user][:password])\n  end",
    "def create\n    User.authenticate_by(email: params[:email], password: params[:password])\n  end",
    "def create\n    head :ok if User.authenticate(params[:email], params[:password])\n  end",
    "def create\n    u = find_user(params.require(:session).permit(:password))\n    sign_in(u)\n  end",
    "def create\n    head :ok if User.authenticate(data[:email], data[:password])\n  end\n  private\n"
    "  def data\n    params.require(:s).permit(:email, :password)\n  end",
])
def test_a_password_check_is_a_login_under_any_name(tmp_path, body):
    assert len(hits(scan(tmp_path, thing_login(body)), "RB-AUTH-003")) == 1


@pytest.mark.parametrize("body", [
    "def create\n    User.authenticate(params[:api_key])\n  end",
    "def create\n    sign_in(User.first)\n  end",
    "def create\n    u = User.create!(params.permit(:password))\n    sign_in(u)\n  end",
    "def create\n    head :ok if params[:password].blank?\n  end",
])
def test_not_a_password_check(tmp_path, body):
    assert not hits(scan(tmp_path, thing_login(body)), "RB-AUTH-003")


# -- things that are not a limit ------------------------------------------------------------------------------------------
THROTTLE = 'Rack::Attack.throttle("a", limit: 5, period: 9) { |req| req.ip }\n'


@pytest.mark.parametrize("files", [
    {"config/environments/development.rb": THROTTLE},
    {"config/environments/test.rb": THROTTLE},
    attack("if Rails.env.development?\n  " + THROTTLE + "end\n"),
    attack('case Rails.env\nwhen "development"\n  ' + THROTTLE + "end\n"),
    attack("return unless Rails.env.development?\n" + THROTTLE),
    attack(THROTTLE + "Rack::Attack.enabled = !Rails.env.production?\n"),
    attack(THROTTLE + 'Rack::Attack.enabled = ENV["RL"] == "1"\n'),
    attack('Rack::Attack.throttle("k", limit: 5, period: 9) { |req| req.ip if req.params["api_key"] }\n'),
    attack('Rack::Attack.throttle("k", limit: 5, period: 9) { |req| req.ip if req.params["a"].present? }\n'),
    attack('Rack::Attack.throttle("k", limit: 5, period: 9) { |req| req.params["api_key"] }\n'),
    {"config.ru": "use Rack::Throttle::Daily if Rails.env.development?\nrun Rails.application\n"},
    {"config/environments/development.rb": "Rails.application.configure do\n"
                                           "  config.middleware.use Rack::Throttle::Daily\nend\n"},
])
def test_these_are_no_confirmed_limit(tmp_path, files):
    res = scan(tmp_path, {**login_app(), **files}, GEMFILE + ATTACK_GEM)
    [f] = hits(res, "RB-AUTH-003")
    assert "no limit could be confirmed" in f.description, f.description
    assert f.confidence == "REVIEW"


@pytest.mark.parametrize("extra", [
    "Rack::Attack.enabled = true\n", "Rack::Attack.enabled = Rails.env.production?\n",
    "Rack::Attack.enabled = !Rails.env.test?\n"])
def test_enabled_certainly(tmp_path, extra):
    res = scan(tmp_path, {**login_app(), **attack(THROTTLE + extra)}, GEMFILE + ATTACK_GEM)
    assert not hits(res, "RB-AUTH-003")


def test_development_only_limits_do_not_silence_res003(tmp_path):
    files = api_app({"config/environments/development.rb": THROTTLE})
    assert len(hits(scan(tmp_path, files, GEMFILE + ATTACK_GEM), "RB-RES-003")) == 1


@pytest.mark.parametrize("body", [
    "def create\n    verify_recaptcha\n    head :ok\n  end",
    "before_action :check_captcha\n  def create\n  end\n  private\n  def check_captcha\n    verify_recaptcha\n  end",
    "def create\n    head :forbidden unless valid_captcha?\n  end\n  private\n  def valid_captcha?\n    true\n  end",
    "before_action :check_captcha_config\n  def create\n  end\n  private\n  def check_captcha_config\n"
    "    redirect_to \"/\" unless Setting.captcha\n  end",
])
def test_captcha_that_stops_nothing(tmp_path, body):
    assert len(hits(scan(tmp_path, login_app(body)), "RB-AUTH-003")) == 1


@pytest.mark.parametrize("body", [
    "def create\n    verify_recaptcha!\n  end",
    "def create\n    head :ok if verify_recaptcha(model: @u) && @u.save\n  end",
    "def create\n    head :forbidden unless human?\n  end\n  private\n  def human?\n    verify_recaptcha\n  end",
    "before_action :check_captcha\n  def create\n  end\n  private\n  def check_captcha\n"
    "    head :forbidden unless verify_recaptcha\n  end",
])
def test_captcha_that_counts(tmp_path, body):
    assert not hits(scan(tmp_path, login_app(body)), "RB-AUTH-003")


ADMIN_LOCK = {"app/models/admin.rb": "class Admin < ApplicationRecord\n  devise :database_authenticatable\nend\n",
              "app/models/user.rb": LOCKABLE}


def test_lockable_of_another_model_does_not_cover(tmp_path):
    files = {"config/routes.rb": routes('  devise_for :users, class_name: "Admin"'), **ADMIN_LOCK}
    [f] = hits(scan(tmp_path, files), "RB-AUTH-003")
    assert "no limit could be confirmed" in f.description and "Admin" in f.description


def test_lockable_of_the_class_name_model_covers(tmp_path):
    files = {"config/routes.rb": routes('  devise_for :admins, class_name: "User"'), **ADMIN_LOCK}
    assert not hits(scan(tmp_path, files), "RB-AUTH-003")


# -- limits written as lists of routes ------------------------------------------------------------------------------------
PAIR = '{ controller: "sessions", action: "create" }'
HIT = ("class Rack::Attack\n  def self.hit?(req, list)\n"
       "    r = Rails.application.routes.recognize_path(req.path, method: req.request_method)\n"
       "    list.any? { |x| x[:controller] == r[:controller] && x[:action] == r[:action] }\n  end\nend\n")


@pytest.mark.parametrize("body", [
    'class Rack::Attack\n  throttle("a", limit: 5, period: 9) do |req|\n    req.ip if hit?(req, [' + PAIR + "])\n"
    "  end\nend\n",
    "class Rack::Attack\n  LOGINS = [" + PAIR + "].freeze\n  OTHER = [].freeze\n"
    '  throttle("a", limit: 5, period: 9) do |req|\n    req.ip if hit?(req, LOGINS + OTHER)\n  end\nend\n',
    "one = " + PAIR + "\n"
    'Rack::Attack.throttle("a", limit: 5, period: 9) do |req|\n  req.ip if hit?(req, [one])\nend\n',
    "class Rack::Attack\n  LOGIN = " + PAIR + "\n  (1..3).each do |level|\n"
    '    throttle("a/#{level}", limit: 5 * level, period: 9) do |req|\n'
    "      req.ip if hit?(req, [LOGIN])\n    end\n  end\nend\n",
])
def test_a_listed_route_pair_is_limited(tmp_path, body):
    body = HIT + body.replace('Rack::Attack.throttle("a", limit: 5, period: 9) do |req|\n  req.ip if hit?',
                              'Rack::Attack.throttle("a", limit: 5, period: 9) do |req|\n  req.ip if Rack::Attack.hit?')
    res = scan(tmp_path, login_app(extra=attack(body)), GEMFILE + ATTACK_GEM)
    assert not hits(res, "RB-AUTH-003")


@pytest.mark.parametrize("body", [
    'Rack::Attack.throttle("a", limit: 5, period: 9) do |req|\n'
    '  req.ip if hit?(req, [{ controller: "sessions", action: "new" }])\nend\n',
    'Rack::Attack.throttle("a", limit: 5, period: 9) do |req|\n  req.ip unless hit?(req, [' + PAIR + "])\nend\n",
    'Rack::Attack.throttle("a", limit: 5, period: 9) do |req|\n  next if hit?(req, [' + PAIR + "])\n  req.ip if x?\n"
    "end\n",
])
def test_a_pair_that_does_not_limit(tmp_path, body):
    res = scan(tmp_path, login_app(extra=attack(HIT + body)), GEMFILE + ATTACK_GEM)
    assert len(hits(res, "RB-AUTH-003")) == 1


def test_unreadable_throttles_make_one_finding_per_rule(tmp_path):
    routes_text = "\n".join(f'  post "/s{i}/login", to: "a{i}#create"\n  post "/s{i}/checkout", to: "b{i}#create"'
                            for i in range(3)) + '\n  post "/signup", to: "c#make"'
    throttles = "".join(f'Rack::Attack.throttle("t{i}", limit: 5, period: 9) {{ |req| req.ip if hit?(req) }}\n'
                        for i in range(7))
    res = scan(tmp_path, {"config/routes.rb": routes(routes_text), **attack(throttles)}, GEMFILE + ATTACK_GEM)
    [a] = hits(res, "RB-AUTH-003")
    [d] = hits(res, "RB-DES-001")
    assert "/s0/login" in a.description and "/s2/login" in a.description
    assert "rack_attack.rb:5" in a.description and "rack_attack.rb:6" not in a.description
    assert "2 more" in a.description and a.description.count("could not be read") == 1
    assert "sign-up" in d.title and "checkout" in d.title


@pytest.mark.parametrize("route", ["devise_for :users"])
def test_unreadable_devise_modules_say_the_route_may_not_exist(tmp_path, route):
    model = "class User < ApplicationRecord\n  devise(*AUTH_MODULES)\nend\n"
    res = scan(tmp_path, {"config/routes.rb": routes("  " + route), "app/models/user.rb": model})
    found = hits(res, "RB-DES-001")
    assert found and all("may not exist" in f.description for f in found)


def test_readable_devise_modules_do_not_say_that(tmp_path):
    model = "class User < ApplicationRecord\n  devise :database_authenticatable, :registerable\nend\n"
    res = scan(tmp_path, {"config/routes.rb": routes("  devise_for :users"), "app/models/user.rb": model})
    found = hits(res, "RB-DES-001")
    assert found and not any("may not exist" in f.description for f in found)


def test_sign_up_as_users_create(tmp_path):
    res = scan(tmp_path, {"config/routes.rb": routes("  resources :users, only: [:new, :create]")})
    [f] = hits(res, "RB-DES-001")
    assert "sign-up" in f.title


def test_users_create_behind_a_login_is_no_sign_up(tmp_path):
    res = scan(tmp_path, {"config/routes.rb": routes("  resources :users, only: :create"),
                          "app/controllers/users_controller.rb": ctl("UsersController", LOGGED_IN.format("head :ok"))})
    assert not hits(res, "RB-DES-001")


# -- only the allow-listed forms are a limit -------------------------------------------------------------------------------
def one_throttle(block, before=""):
    return attack(HIT + before + 'Rack::Attack.throttle("a", limit: 5, period: 9) do |req|\n  ' + block + "\nend\n")


LIMITED = "LIMITED = [" + PAIR + "]\n"
CALL = "Rack::Attack.hit?(req, LIMITED)"


def assert_unconfirmed(res, rule="RB-AUTH-003"):
    [f] = hits(res, rule)
    assert "no limit could be confirmed" in f.description and f.confidence == "REVIEW", f.description
    return f


@pytest.mark.parametrize("block", [
    "req.ip unless req.path.start_with?(\"/assets\")",
    'req.params["email"].to_s.downcase if req.path == "/login"',
    'req.params["api_key"] if ' + CALL,
    'req.ip if !req.get?',
    'req.ip if req.path != "/x"',
    'req.ip if req.path == "/login" && req.host == "api.example.com"',
    'req.ip if req.path == "/login" || req.get?',
    'req.post? ? req.ip : nil',
    'if req.post?\n    req.ip\n  else\n    nil\n  end',
    'next unless req.env["HTTP_X_APP"]\n  req.ip',
    'req.ip if ' + CALL + ' && req.host == "api.example.com"',
    'req.ip if ' + CALL + ' && req.env["HTTP_X_MOBILE"]',
    'req.ip if ' + CALL + " == false",
    'req.ip unless ' + CALL,
    CALL + " ? nil : req.ip",
    "if " + CALL + " then nil else req.ip end",
    'r = 1\n  req.ip if ' + CALL,
    'req.ip if LIMITED.exclude?(req.path)',
    'req.ip if LIMITED.none? { |x| x == req.path }',
    'req.ip if Rack::Attack.missing?(req, LIMITED)',
    'req.ip if Rack::Attack.hit?(req, LIMITED - [LIMITED.first])',
    'req.ip if Rack::Attack.hit?(req, LIMITED.reject { |x| x[:action] == "create" })',
    'req.ip if Rack::Attack.hit?(req.params, LIMITED)',
])
def test_any_other_throttle_form_is_unconfirmed(tmp_path, block):
    res = scan(tmp_path, login_app(extra=one_throttle(block, LIMITED)), GEMFILE + ATTACK_GEM)
    assert "rack_attack.rb" in assert_unconfirmed(res).description


@pytest.mark.parametrize("change", [
    "LIMITED.delete(" + PAIR + ")\n", "LIMITED << " + PAIR + "\n", "LIMITED.reject! { |x| x }\n",
    "LIMITED = LIMITED - [" + PAIR + "]\n", "LIMITED.clear\n"])
def test_a_list_that_is_changed_is_unconfirmed(tmp_path, change):
    res = scan(tmp_path, login_app(extra=one_throttle("req.ip if " + CALL, LIMITED + change)), GEMFILE + ATTACK_GEM)
    assert_unconfirmed(res)


@pytest.mark.parametrize("helper", [
    "  def self.hit?(req, list)\n    true\n  end\n",
    "  def self.hit?(req, list)\n    r = Rails.application.routes.recognize_path(req.path, method: req.request_method)\n"
    "    list.none? { |x| x[:controller] == r[:controller] && x[:action] == r[:action] }\n  end\n",
    "  def self.hit?(req, list)\n    r = Rails.application.routes.recognize_path(req.path, method: req.request_method)\n"
    "    !list.any? { |x| x[:controller] == r[:controller] && x[:action] == r[:action] }\n  end\n",
    "  def self.hit?(req, list)\n    r = Rails.application.routes.recognize_path(req.path, method: req.request_method)\n"
    "    list.any? { |x| x[:controller] == r[:controller] }\n  end\n",
    # without the verb, Rails recognises the GET route of the path
    "  def self.hit?(req, list)\n    r = Rails.application.routes.recognize_path(req.path)\n"
    "    list.any? { |x| x[:controller] == r[:controller] && x[:action] == r[:action] }\n  end\n",
])
def test_a_helper_of_another_shape_is_unconfirmed(tmp_path, helper):
    body = "class Rack::Attack\n" + helper + "end\n" + LIMITED + \
        'Rack::Attack.throttle("a", limit: 5, period: 9) { |req| req.ip if ' + CALL + " }\n"
    assert_unconfirmed(scan(tmp_path, login_app(extra=attack(body)), GEMFILE + ATTACK_GEM))


@pytest.mark.parametrize("helper,call", [
    ("module Routes\n  def self.listed?(path, verb, list)\n"
     "    found = Rails.application.routes.recognize_path(path, method: verb)\n"
     "    list.include?({ controller: found[:controller], action: found[:action] })\n"
     "  rescue ActionController::RoutingError\n    false\n  end\nend\n",
     "Routes.listed?(req.path, req.request_method, LIMITED)"),
    ("def listed?(req, list)\n"
     "  r = Rails.application.routes.recognize_path(req.path, method: req.request_method)\n"
     "  list.include?(r.slice(:controller, :action))\nend\n", "listed?(req, LIMITED)"),
])
def test_a_helper_of_the_plain_shape_counts(tmp_path, helper, call):
    body = helper + LIMITED + 'Rack::Attack.throttle("a", limit: 5, period: 9) { |req| req.ip if ' + call + " }\n"
    assert not hits(scan(tmp_path, login_app(extra=attack(body)), GEMFILE + ATTACK_GEM), "RB-AUTH-003")


@pytest.mark.parametrize("block", [
    'req.ip if req.path == "/login"', 'if req.post? && req.path.end_with?("login")\n    req.ip\n  end',
    'req.ip if ["/login"].include?(req.path)'])
def test_a_condition_of_path_and_method_counts(tmp_path, block):
    assert not hits(scan(tmp_path, login_app(extra=one_throttle(block)), GEMFILE + ATTACK_GEM), "RB-AUTH-003")


def test_a_path_with_a_parameter_needs_a_prefix(tmp_path):
    files = {"config/routes.rb": routes('  post "/users/:id/otp", to: "otp#verify"')}
    res = scan(tmp_path / "a", {**files, **one_throttle('req.ip if req.path == "/users/1/otp"')}, GEMFILE + ATTACK_GEM)
    assert_unconfirmed(res)
    res = scan(tmp_path / "b", {**files, **one_throttle('req.ip if req.path.start_with?("/users/")')},
               GEMFILE + ATTACK_GEM)
    assert not hits(res, "RB-AUTH-003")


@pytest.mark.parametrize("line", [
    "rate_limit to: 5, within: 60, if: -> { request.format.json? }",
    "rate_limit to: 5, within: 60, unless: -> { Rails.env.test? }",
    "rate_limit to: 5, within: 60, if: -> { }",
    "rate_limit to: 5, within: 60, if: -> { Rails.env.production? }",
    "rate_limit to: 5, within: 60 if ENV['LIMIT']",
    "rate_limit to: 5, within: 60, only: ACTIONS",
    "with_options only: :new do\n    rate_limit to: 5, within: 60\n  end",
])
def test_a_rate_limit_that_is_not_plain(tmp_path, line):
    res = scan(tmp_path, {**login_app(line + "\n  def create\n  end")})
    assert_unconfirmed(res)
    assert not [f for r in res for f in r.findings if "failed" in f.description]


def test_rate_limit_that_production_always_runs(tmp_path):
    res = scan(tmp_path, login_app("rate_limit to: 5, within: 60 unless Rails.env.test?\n  def create\n  end"))
    assert not hits(res, "RB-AUTH-003")


@pytest.mark.parametrize("body", [
    "def create\n    ok = verify_recaptcha\n    head :ok\n  end",
    "def create\n    @human = verify_recaptcha(model: @u)\n    head :ok\n  end",
    "def create\n    head :forbidden unless verify_recaptcha\n    User.create!(x: 1)\n  end",
    "def create\n    @u.save\n    head :ok if verify_recaptcha\n  end",
    "def create\n    if verify_recaptcha\n      log\n    end\n    @u.save\n  end",
    "def create\n    head :ok if verify_recaptcha || @trusted\n  end",
    "def create\n    head :forbidden unless valid_captcha?\n  end",
    "def create\n    head :forbidden unless verify_turnstile(params[:t])\n  end",
    "before_action :check, if: :busy?\n  def create\n  end\n  private\n  def check\n"
    "    head :forbidden unless verify_recaptcha\n  end",
    "before_action :check\n  def create\n  end\n  private\n  def check\n    flash[:x] = 1 unless verify_recaptcha\n  end",
    "def create\n    head :forbidden unless human?\n  end\n  private\n  def human?\n    return true if params[:app]\n"
    "    verify_recaptcha\n  end",
    "invisible_captcha except: [:create]\n  def create\n  end",
    "invisible_captcha only: :create, if: :busy?\n  def create\n  end",
])
def test_a_captcha_that_is_not_the_condition(tmp_path, body):
    assert_unconfirmed(scan(tmp_path, login_app(body)))


def test_invisible_captcha_except_another_action(tmp_path):
    res = scan(tmp_path, login_app("invisible_captcha except: [:new]\n  def create\n  end"))
    assert not hits(res, "RB-AUTH-003")


SINATRA_APPS = ('require "sinatra/base"\nclass Public < Sinatra::Base\n{}  get "/" do\n    "x"\n  end\nend\n'
                'class Admin < Sinatra::Base\n{}  post "/login" do\n    "x"\n  end\nend\n')
USE = "  use Rack::Throttle::Hourly\n"


def test_middleware_of_one_sinatra_app_covers_only_that_app(tmp_path):
    res = scan(tmp_path / "a", {"app.rb": SINATRA_APPS.format(USE, "")}, SINATRA_GEMS)
    assert_unconfirmed(res)
    res = scan(tmp_path / "b", {"app.rb": SINATRA_APPS.format("", USE)}, SINATRA_GEMS)
    assert not hits(res, "RB-AUTH-003")


@pytest.mark.parametrize("ru", [
    'map "/api" do\n  use Rack::Throttle::Hourly\n  run Api\nend\nrun Rails.application\n',
    'use Rack::Throttle::Hourly if ENV["X"]\nrun Rails.application\n'])
def test_middleware_in_a_map_or_under_a_condition(tmp_path, ru):
    res = scan(tmp_path, {**login_app(), "config.ru": ru})
    assert "config.ru" in assert_unconfirmed(res).description


def test_top_level_use_in_config_ru_covers(tmp_path):
    res = scan(tmp_path, {**login_app(), "config.ru": "use Rack::Throttle::Hourly\nrun Rails.application\n"})
    assert not hits(res, "RB-AUTH-003")


@pytest.mark.parametrize("body", [
    "def create\n    s = params.expect(session: [:email, :password])\n    u.authenticate(s[:password])\n  end",
    "def create\n    s = params[:session]\n    u.authenticate(s[:password])\n  end",
    "def create\n    User.authenticate_by(login_params)\n  end\n  private\n  def login_params\n"
    "    params.expect(session: [:email, :password])\n  end",
    "def create\n    u.authenticate(credentials[:password])\n  end\n  private\n  def credentials\n"
    "    params[:session]\n  end",
])
def test_usual_param_forms_are_a_login(tmp_path, body):
    assert len(hits(scan(tmp_path, thing_login(body)), "RB-AUTH-003")) == 1


@pytest.mark.parametrize("broken,kept", [
    ("_logins", ["RB-DES-001", "RB-RES-003"]), ("_flows", ["RB-AUTH-003", "RB-RES-003"]),
    ("_api_limit", ["RB-AUTH-003", "RB-DES-001"])])
def test_one_rule_crashing_keeps_the_others(tmp_path, monkeypatch, broken, kept):
    def boom(*a, **k):
        raise NameError("x")
    monkeypatch.setattr(rules_routes, broken, boom)
    files = api_app()
    files["config/routes.rb"] = routes('  resources :things, only: :index\n  post "/login", to: "sessions#create"\n'
                                       '  post "/signup", to: "c#make"')
    res = scan(tmp_path, files)
    assert all(hits(res, rule) for rule in kept)
    name = {"_logins": "RB-AUTH-003", "_flows": "RB-DES-001", "_api_limit": "RB-RES-003"}[broken]
    assert any(name in g.reason and "NameError" in g.reason for g in get_project(tmp_path).gaps)
