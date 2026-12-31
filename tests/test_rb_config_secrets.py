import pytest

from languages.ruby.engine.project import reset_cache
from languages.ruby.engine.rules_secrets import secret_findings
from tests.rb_config_util import CLEAN, DEVISE_3, DEVISE_5, NEW_42, NEW_71, build, ini, prod
from tests.test_repo_files_git import _index


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


def run(root, files, base=CLEAN):
    return secret_findings(build(root, {**base, **files}))


def hits(findings):
    return ["review" if f.confidence == "REVIEW" else "certain" for f in findings]


HEX = "4f1c2a9d8e7b6a5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c"
SK = "sk_live_" + "a1B2c3D4e5F6g7H8i9J0k1L2"
X = "config/initializers/x.rb"
YML = "config/secrets.yml"
DB = "config/database.yml"


@pytest.mark.parametrize("files,expected", [
    ({X: ini(f"Rails.application.config.secret_key_base = '{HEX}'")}, ["certain"]),
    ({X: ini(f"Shop::Application.config.secret_token = '{HEX}'")}, ["certain"]),
    ({X: ini(f"Stripe.api_key = '{SK}'")}, ["certain"]),
    ({"app/services/pay.rb": f"class Pay\n  KEY = '{SK}'\nend\n"}, ["certain"]),
    ({"config/initializers/devise.rb": f"Devise.setup do |config|\n  config.pepper = '{HEX}'\nend\n"}, ["certain"]),
    ({X: ini("Mailer.smtp_password = 'winter-garden-42'")}, ["review"]),
    ({X: ini("Aws.config.update(secret_access_key: 'wJalrXUtnFEMIK7MDENGbPxRfiCY0123456789ab')")}, ["review"]),
    ({"app/controllers/a_controller.rb":
      "class AController < ApplicationController\n  http_basic_authenticate_with name: 'ops', password: 'winter42'\nend\n"},
     ["certain"]),
    ({YML: f"production:\n  secret_key_base: {HEX}\n"}, ["certain"]),
    ({YML: f"shared:\n  stripe_key: {SK}\n"}, ["certain"]),
    ({YML: "production:\n  api_token: 'winter-garden-42'\n"}, ["review"]),
    ({DB: "production:\n  password: winter-garden-42\n"}, ["review"]),
    ({DB: "production:\n  password: root\n"}, ["review"]),
    ({DB: "default: &default\n  password: winter-garden-42\nproduction:\n  <<: *default\n  database: shop\n"},
     ["review"]),
    ({DB: "production:\n  url: postgres://shop:winter42@db.internal/shop\n"}, ["review"]),
    ({"config/storage.yml": "amazon:\n  service: S3\n  access_key_id: " + "AKIA" + "Q3EGH7ZKLMN4PWXY\n"}, ["certain"]),
])
def test_sec001_hardcoded(tmp_path, files, expected):
    out = run(tmp_path, files)
    assert hits(out) == expected
    for f in out:
        assert f.check_id == "RB-SEC-001"
        for value in (HEX, SK, "winter", "wJalr", "AKIAQ3"):
            assert value not in f.title + f.description


@pytest.mark.parametrize("files", [
    {X: ini("Rails.application.config.secret_key_base = ENV['SECRET_KEY_BASE']")},
    {X: ini("Rails.application.config.secret_key_base = ENV.fetch('SECRET_KEY_BASE')")},
    {X: ini("Stripe.api_key = Rails.application.credentials.stripe_key")},
    {X: ini(f"# Stripe.api_key = '{SK}'")},
    {X: ini("Stripe.api_key = 'sk_" + "test_a1B2c3D4e5F6g7H8i9J0k1L2'")},
    {X: ini("Mailer.smtp_password = 'changeme'")},
    {X: ini("Stripe.api_key = 'sk_" + "live_xxxxxxxxxxxxxxxxxxxxxxxx'")},
    {X: ini(f"Rails.application.config.secret_key_base = Rails.env.production? ? ENV['K'] : '{HEX}'")},
    {X: ini("Rails.application.config.x.password_reset_subject = 'Reset your password'")},
    {X: ini("Rails.application.config.x.token_header = 'X-Auth-Token'")},
    {X: ini("Rails.application.config.x.password_field = 'password_confirmation'")},
    {X: ini("Rails.application.config.x.secret = 'x' if Rails.env.development?")},
    {"config/environments/development.rb": prod(f"  config.secret_key_base = '{HEX}'")},
    {"spec/support/keys.rb": f"KEY = '{SK}'\n"},
    {"db/seeds.rb": "User.create(password: 'winter42')\n"},
    {YML: f"development:\n  secret_key_base: {HEX}\ntest:\n  secret_key_base: {HEX}\n"
          "production:\n  secret_key_base: <%= ENV['SECRET_KEY_BASE'] %>\n"},
    {YML: f"production:\n  # secret_key_base: {HEX}\n  api_token: ''\n"},
    {DB: "production:\n  password: <%= ENV['DB_PASSWORD'] %>\n  url: <%= ENV['DATABASE_URL'] %>\n"},
    {DB: "default: &default\n  password: winter42\nproduction:\n  <<: *default\n  password: <%= ENV['P'] %>\n"},
    {DB: "development:\n  password: winter42\n"},
    {"config/locales/en.yml": "en:\n  password: 'Password'\n  token: 'winter42'\n"},
])
def test_sec001_look_alikes(tmp_path, files):
    assert run(tmp_path, files) == []


@pytest.mark.parametrize("base", [NEW_71, NEW_42])
def test_generated_apps_hold_no_secret(tmp_path, base):
    assert run(tmp_path, {}, base) == []


@pytest.mark.parametrize("devise", [DEVISE_3, DEVISE_5])
def test_generated_devise_initializer_holds_no_secret(tmp_path, devise):
    assert run(tmp_path, {"config/initializers/devise.rb": devise}) == []


def make_index(root, names):
    (root / ".git").mkdir()
    (root / ".git" / "index").write_bytes(_index(sorted(names)))


KEY = {"config/master.key": "0123456789abcdef0123456789abcdef\n"}


def test_master_key_tracked_by_git_is_certain(tmp_path):
    make_index(tmp_path, ["config/master.key", "config/credentials/production.key"])
    out = run(tmp_path, {**KEY, "config/credentials/production.key": "ab" * 16})
    assert hits(out) == ["certain", "certain"]
    assert not any("0123456789abcdef" in f.description for f in out)


def test_master_key_not_tracked_is_quiet(tmp_path):
    make_index(tmp_path, ["Gemfile"])
    assert run(tmp_path, KEY) == []


@pytest.mark.parametrize("files,expected", [
    (KEY, ["review"]),
    ({**KEY, ".gitignore": "/config/master.key\n"}, []),
    ({**KEY, ".gitignore": "*.key\n"}, []),
    ({"config/credentials/development.key": "ab" * 16, "config/credentials/test.key": "cd" * 16}, []),
])
def test_master_key_without_a_checkout(tmp_path, files, expected):
    assert hits(run(tmp_path, files)) == expected


def test_secrets_are_found_without_a_web_app(tmp_path):
    out = secret_findings(build(tmp_path, {"Gemfile": "gem 'rake'\n", "lib/tool.rb": f"KEY = '{SK}'\n"}))
    assert hits(out) == ["certain"]
