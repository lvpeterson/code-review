"""RB-INV-001 (development tools in production) and RB-INV-002 (an older API version with weaker login)."""
import pytest

from enumerator import enumerate_target
from languages.ruby.engine.project import reset_cache


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


def routes(body):
    return f"Rails.application.routes.draw do\n{body}\nend\n"


def scan(root, files, gems=""):
    files = {"Gemfile": 'source "https://rubygems.org"\ngem "rails"\n' + gems, **files}
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    reset_cache()
    return enumerate_target(root, force_language="ruby")


def hits(results, rule):
    return [f for r in results for f in r.findings if f.check_id == rule]


MOUNT = '  mount LetterOpenerWeb::Engine, at: "/letters"'


# -- INV-001 --------------------------------------------------------------------------------------------------------------
def test_dev_tool_in_production_and_mounted_is_review(tmp_path):
    res = scan(tmp_path, {"config/routes.rb": routes(MOUNT)}, 'gem "letter_opener_web"\n')
    [f] = hits(res, "RB-INV-001")
    assert f.confidence == "REVIEW" and f.file == "Gemfile" and f.owasp["api2023"].startswith("API9")
    assert "config/routes.rb:2" in f.description and "outside any group" in f.description


@pytest.mark.parametrize("gems,body", [
    ('group :development do\n  gem "letter_opener_web"\nend\n', f"  if Rails.env.development?\n  {MOUNT}\n  end"),
    ('gem "letter_opener_web", group: :development\n', f"{MOUNT} if Rails.env.development?"),
    ('gem "letter_opener_web"\n', f"  if Rails.env.development?\n  {MOUNT}\n  end"),     # gem only
    ('gem "letter_opener_web"\n', f"{MOUNT} if Rails.env.local?"),
    ('gem "letter_opener_web"\n', f"  authenticate :user do\n  {MOUNT}\n  end"),
    ('group :development, :test do\n  gem "web-console"\n  gem "better_errors"\n  gem "binding_of_caller"\nend\n', ""),
])
def test_development_only_tools_are_not_reported(tmp_path, gems, body):
    assert not hits(scan(tmp_path, {"config/routes.rb": routes(body)}, gems), "RB-INV-001")


@pytest.mark.parametrize("gems,body", [
    ('gem "web-console"\n', ""),                                                           # shipped, not switched on
    ('group :development do\n  gem "letter_opener_web"\nend\n', MOUNT),                    # mounted only
    ('gem "letter_opener_web", group: :staging\n', MOUNT),
    ('gem "letter_opener_web"\n', f"  if ENV['MAIL_UI']\n  {MOUNT}\n  end"),
])
def test_only_one_half_is_review(tmp_path, gems, body):
    user = "class User < ApplicationRecord\n  devise :database_authenticatable\nend\n"
    res = scan(tmp_path, {"config/routes.rb": routes(body), "app/models/user.rb": user}, gems)
    [f] = hits(res, "RB-INV-001")
    assert f.confidence == "REVIEW"


def test_web_console_switched_on_outside_development_names_the_address_limit(tmp_path):
    env = "Rails.application.configure do\n  config.web_console.development_only = false\nend\n"
    res = scan(tmp_path, {"config/routes.rb": routes(""), "config/environments/production.rb": env},
               'gem "web-console"\n')
    [f] = hits(res, "RB-INV-001")
    assert f.confidence == "REVIEW" and "local addresses" in f.description
    assert "config.web_console.permissions" in f.description


def test_better_errors_used_without_condition_names_the_address_limit(tmp_path):
    app = 'require "sinatra"\nuse BetterErrors::Middleware\nget "/" do\n  "x"\nend\n'
    [f] = hits(scan(tmp_path, {"app.rb": app}, 'gem "better_errors"\n'), "RB-INV-001")
    assert f.confidence == "REVIEW" and "allow_ip!" in f.description and "local addresses" in f.description


def test_basic_auth_in_front_of_the_app_is_not_certain(tmp_path):
    ru = "use Rack::Auth::Basic\nrun Rails.application\n"
    res = scan(tmp_path, {"config/routes.rb": routes(MOUNT), "config.ru": ru}, 'gem "letter_opener_web"\n')
    [f] = hits(res, "RB-INV-001")
    assert f.confidence == "REVIEW"


def test_better_errors_used_for_development_only(tmp_path):
    app = ('require "sinatra"\nconfigure :development do\n  use BetterErrors::Middleware\nend\nget "/" do\n  "x"\nend\n')
    res = scan(tmp_path, {"app.rb": app}, 'group :development do\n  gem "better_errors"\nend\n')
    assert not hits(res, "RB-INV-001")


@pytest.mark.parametrize("engine", ["GraphiQL::Rails::Engine", "Rswag::Ui::Engine"])
def test_api_console_without_condition_or_login_is_review(tmp_path, engine):
    res = scan(tmp_path, {"config/routes.rb": routes(f'  mount {engine}, at: "/console"')})
    [f] = hits(res, "RB-INV-001")
    assert f.confidence == "REVIEW" and "/console" in f.description


def test_api_console_behind_basic_auth_or_development(tmp_path):
    files = {"config/routes.rb": routes('  mount Rswag::Ui::Engine => "/docs"\n'
                                        '  mount GraphiQL::Rails::Engine, at: "/g" unless Rails.env.production?'),
             "config/initializers/rswag.rb": "Rswag::Ui.configure do |c|\n  c.basic_auth_enabled = true\nend\n"}
    assert not hits(scan(tmp_path, files), "RB-INV-001")


LETTERS = 'gem "letter_opener_web"\n'


@pytest.mark.parametrize("files", [
    {"config/routes.rb": routes("  draw :dev if Rails.env.development?"), "config/routes/dev.rb": MOUNT + "\n"},
    {"config/routes.rb": routes("  if Rails.env.local?\n  draw(:dev)\n  end"), "config/routes/dev.rb": MOUNT + "\n"},
    {"config/routes.rb": routes(f"  return unless Rails.env.development?\n{MOUNT}")},
    {"config/routes.rb": routes(f"  return if Rails.env.production?\n{MOUNT}")},
    {"config/routes.rb": routes(f'  case Rails.env\n  when "development", "test"\n  {MOUNT}\n  end')},
    {"config/routes.rb": routes(f'  {MOUNT} if Rails.env == "development"')},
])
def test_surely_development_only_is_quiet(tmp_path, files):
    assert not hits(scan(tmp_path, files, LETTERS), "RB-INV-001")


@pytest.mark.parametrize("files", [
    {"config/routes.rb": routes("  draw :dev"), "config/routes/dev.rb": MOUNT + "\n"},
    {"config/routes.rb": routes(f"  return unless ENV['X']\n{MOUNT}")},
    {"config/routes.rb": routes(f'  case Rails.env\n  when "production"\n  {MOUNT}\n  end')},
    {"config/routes.rb": routes(f"  scope constraints: AdminConstraint.new do\n  {MOUNT}\n  end")},
    {"config/routes.rb": routes(f"  admin_only do\n  {MOUNT}\n  end")},
])
def test_any_other_mount_is_review_and_names_the_line(tmp_path, files):
    [f] = hits(scan(tmp_path, files, LETTERS), "RB-INV-001")
    assert f.confidence == "REVIEW" and "mounts or switches it on" in f.description
    assert "no login of its own" in f.description


@pytest.mark.parametrize("gem,line", [
    ("web-console", "config.web_console.development_only = false"),
    ("better_errors", "config.middleware.use BetterErrors::Middleware")])
def test_only_in_staging_says_staging(tmp_path, gem, line):
    env = f"Rails.application.configure do\n  {line}\nend\n"
    res = scan(tmp_path, {"config/routes.rb": routes(""), "config/environments/staging.rb": env}, f'gem "{gem}"\n')
    [f] = hits(res, "RB-INV-001")
    assert f.confidence == "REVIEW" and "staging" in f.title and "config/environments/staging.rb" in f.description


BASIC = "LetterOpenerWeb::Engine.middleware.use Rack::Auth::Basic"


@pytest.mark.parametrize("files,said", [
    ({"config/initializers/letters.rb": BASIC + " if Rails.env.staging?\n"}, "under a condition"),
    ({"config/initializers/letters.rb": BASIC + ' if ENV["LOCK"]\n'}, "under a condition"),
    ({"config.ru": 'map "/jobs" do\n  use Rack::Auth::Basic\n  run Jobs\nend\nrun Rails.application\n'},
     'inside `map "/jobs"`'),
    ({"config.ru": 'use Rack::Auth::Basic if ENV["X"]\nrun Rails.application\n'}, "under a condition"),
])
def test_a_login_that_may_not_cover_the_mount(tmp_path, files, said):
    res = scan(tmp_path, {"config/routes.rb": routes(MOUNT), **files}, LETTERS)
    [f] = hits(res, "RB-INV-001")
    assert said in f.description and "in front of the" not in f.description, f.description


def test_an_engine_login_that_is_unconditional_is_quiet(tmp_path):
    files = {"config/routes.rb": routes(MOUNT), "config/initializers/letters.rb": BASIC + "\n"}
    assert not hits(scan(tmp_path, files, LETTERS), "RB-INV-001")


def test_swagger_basic_auth_under_a_condition_is_review(tmp_path):
    files = {"config/routes.rb": routes('  mount Rswag::Ui::Engine => "/docs"'),
             "config/initializers/rswag.rb": "Rswag::Ui.configure do |c|\n"
                                             "  c.basic_auth_enabled = true if Rails.env.staging?\nend\n"}
    [f] = hits(scan(tmp_path, files), "RB-INV-001")
    assert "under a condition" in f.description


# -- INV-002 --------------------------------------------------------------------------------------------------------------
GUARD = ("before_action :check\n  def show\n  end\n  private\n  def check\n"
         "    head :unauthorized unless session[:user_id]\n  end")
OPEN = "def show\n  end"


def versions(tmp_path, v1, v2, body=None):
    def c(mod, code):
        return f"class {mod}::UsersController < ActionController::API\n  {code}\nend\n"
    return scan(tmp_path, {
        "config/routes.rb": routes(body or "  namespace :api do\n    namespace :v1 do\n      resources :users, only: :show\n"
                                   "    end\n    namespace :v2 do\n      resources :users, only: :show\n    end\n  end"),
        "app/controllers/api/v1/users_controller.rb": c("Api::V1", v1),
        "app/controllers/api/v2/users_controller.rb": c("Api::V2", v2)})


def test_older_version_open_newer_protected(tmp_path):
    [f] = hits(versions(tmp_path, OPEN, GUARD), "RB-INV-002")
    assert f.confidence == "REVIEW" and "/api/v1/users/:id" in f.description and "/api/v2/users/:id" in f.description


@pytest.mark.parametrize("v1,v2", [(GUARD, GUARD), (OPEN, OPEN), (GUARD, OPEN),
                                   (OPEN, "before_action :mystery\n  def show\n  end")])
def test_equal_stricter_or_unknown_newer_is_not_reported(tmp_path, v1, v2):
    assert not hits(versions(tmp_path, v1, v2), "RB-INV-002")


def test_one_finding_per_older_controller(tmp_path):
    body = ("  namespace :api do\n    namespace :v1 do\n      resources :users, only: :show\n      "
            "get 'users/:id/card', to: 'users#show'\n    end\n    namespace :v2 do\n      resources :users, only: :show\n"
            "      get 'users/:uid/card', to: 'users#show'\n    end\n  end")
    [f] = hits(versions(tmp_path, OPEN, GUARD, body), "RB-INV-002")
    assert "card" in f.description
