"""RB-SEC-001: names and values that only look like a secret, next to the real ones they resemble."""
import pytest

from languages.ruby.engine.rules_secrets import secret_findings
from tests.rb_config_util import CLEAN, build

LIVE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"


def found(root, rel, text):
    return [f.confidence or "CERTAIN" for f in secret_findings(build(root, {**CLEAN, rel: text}))]


@pytest.mark.parametrize("rel,text", [
    ("config/routes.rb", 'Rails.application.routes.draw do\n  get "login/by-token/:token" => "logins#show"\nend\n'),
    ("config/routes.rb", 'Rails.application.routes.draw do\n  get "/credentials" => "credentials#index"\nend\n'),
    ("config/routes.rb", 'Rails.application.routes.draw do\n  get "forgot_password" => "logins#forgot"\nend\n'),
    ("config/routes.rb", 'Rails.application.routes.draw do\n  get "secret" => "admin/pages#show", id: "x"\nend\n'),
    ("lib/hooks.rb", 'Hooks::Engine.routes.draw { post "run/:token" => "hooks#run" }\n'),
    ("lib/names.rb", "TOKENS = %w[year month slug].freeze\n"),
    ("lib/names.rb", 'KINDS = { credential_types: ["basic_auth", "bearer"] }\n'),
    ("lib/names.rb", 'API_KEY_ENV = "MY_SHOP_API"\n'),
    ("lib/names.rb", 'SECRET_KEY = "OVERWRITE_ME"\n'),
    ("lib/names.rb", 'def link(mail_token)\n  mail_token += "?plain_mode=on"\nend\n'),
])
def test_not_a_secret(tmp_path, rel, text):
    assert found(tmp_path, rel, text) == []


@pytest.mark.parametrize("rel,text,expected", [
    ("config/routes.rb", f'Rails.application.routes.draw do\n  get "/:token" => "{LIVE}"\nend\n', ["CERTAIN"]),
    ("config/routes.rb", 'PASSWORD = "sunshine"\n', ["REVIEW"]),
    ("lib/names.rb", 'TOKENS = ["9fk2LmQ8xw", "slug"]\n', ["REVIEW"]),
    ("lib/names.rb", "PASSWORDS = %w[sunshine dragon]\n", ["REVIEW"]),
    ("lib/names.rb", 'TOKEN = "sunshine"\n', ["REVIEW"]),
    ("lib/names.rb", f'API_KEY_ENV = "{LIVE}"\n', ["CERTAIN"]),
    ("lib/names.rb", 'PASSWORD = "logins#forgot"\n', ["REVIEW"]),
    ("lib/names.rb", 'PASSWORD = "?a=b"\n', ["REVIEW"]),
    ("lib/names.rb", 'API_KEY = "?k9=fk2LmQ8xw"\n', ["REVIEW"]),
])
def test_still_a_secret(tmp_path, rel, text, expected):
    assert found(tmp_path, rel, text) == expected


@pytest.mark.parametrize("value", ["/k3J9sLq0Zx8VbN2mQw7", "/k3j9slq0zx8vbn2mqw7", "/kJsLqZxVbNmQwRtYuIo", "/9aX+f/Lq0Zx8VbN2mQw="])
@pytest.mark.parametrize("name", ["api_token", "SECRET_KEY", "DB_PASSWORD"])
def test_random_value_that_starts_with_a_slash(tmp_path, name, value):
    assert found(tmp_path, "lib/names.rb", f"{name} = '{value}'\n") == ["REVIEW"]


@pytest.mark.parametrize("line", [
    "PASSWORD_PATH = '/users/password/edit'", "RESET_PASSWORD = '/users/password/edit'", "TOKEN = '/api/v2/tokens/:id'",
    "SECRET = '/run/secrets/db_password'", "CREDENTIAL = '/etc/my-shop/credentials.json'", "TOKEN = '/oauth2/accessToken'",
    "SECRET = '/'", "TOKEN = '/var/lib/API/token.txt'", "TOKEN = '/admin/*path'",
])
def test_real_path(tmp_path, line):
    assert found(tmp_path, "lib/names.rb", line + "\n") == []


@pytest.mark.parametrize("line,expected", [
    ("JWT.encode({ id: 1 }, 'q8Zt9xKw2LbN4mVr7', 'HS256')", ["REVIEW"]),
    ("JWT.encode(data, 'sunshine')", ["REVIEW"]),
    ("JWT.decode(t, 'my_secret', true, algorithm: 'HS256')", ["REVIEW"]),
    ("OpenSSL::HMAC.hexdigest('SHA256', 'q8Zt9xKw2LbN4mVr7', data)", ["REVIEW"]),
    ("ActiveSupport::MessageVerifier.new('q8Zt9xKw2LbN4mVr7')", ["REVIEW"]),
    ("ActiveSupport::MessageEncryptor.new('q8Zt9xKw2LbN4mVr7' * 2)", ["REVIEW"]),
    (f"JWT.encode(data, '{LIVE}')", ["CERTAIN"]),
    ("JWT.encode(data, nil, 'none')", []),
    ("JWT.encode(data, ENV.fetch('JWT_KEY'), 'HS256')", []),
    ("JWT.encode(data, '', 'HS256')", []),
    ("JWT.encode(data, Rails.application.secret_key_base, 'HS256')", []),
    ("OpenSSL::HMAC.hexdigest('SHA256', key, 'v1')", []),
    ("Base64.encode('q8Zt9xKw2LbN4mVr7', 'x')", []),
])
def test_signing_key_as_an_argument(tmp_path, line, expected):
    assert found(tmp_path, "app/services/sign.rb", f"class Sign\n  def call(data, t, key)\n    {line}\n  end\nend\n") == expected


def test_the_result_says_what_the_secret_rule_leaves_out(tmp_path):
    from enumerator import enumerate_target
    build(tmp_path, {**CLEAN, "lib/names.rb": "PASSWORD = 'correct horse battery staple'\n"})
    (res,) = [r for r in enumerate_target(tmp_path) if r.framework == "config"]
    assert any("with spaces" in n for n in res.notes)
