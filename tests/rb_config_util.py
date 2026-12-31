"""Small Rails app builders and the files `rails new` / `rails g devise:install` generate (shortened, same shape)."""
from languages.ruby.engine.project import get_project, reset_cache


def write(root, files):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def build(root, files):
    write(root, files)
    reset_cache()
    return get_project(root)


def app(body="", defaults="7.1"):
    head = f"    config.load_defaults {defaults}\n" if defaults else ""
    return f"module Shop\n  class Application < Rails::Application\n{head}{body}\n  end\nend\n"


def prod(body=""):
    return f"Rails.application.configure do\n{body}\nend\n"


def ini(body):
    return body + "\n"


# A tidy production app: nothing to report. Tests add or replace one file.
CLEAN = {
    "Gemfile": "gem 'rails', '~> 7.1'\n",
    "config/application.rb": app(),
    "config/environments/production.rb": prod(
        "  config.force_ssl = true\n  config.consider_all_requests_local = false"),
    "config/initializers/filter_parameter_logging.rb":
        "Rails.application.config.filter_parameters += [\n  :passw, :secret, :token, :_key\n]\n",
    "config/initializers/content_security_policy.rb":
        "Rails.application.configure do\n  config.content_security_policy do |policy|\n"
        "    policy.default_src :self\n    policy.script_src :self\n  end\nend\n",
}

CSP_COMMENTED = """# Be sure to restart your server when you modify this file.
# Rails.application.configure do
#   config.content_security_policy do |policy|
#     policy.default_src :self, :https
#     policy.script_src  :self, :https, :unsafe_inline
#   end
#   config.content_security_policy_report_only = true
# end
"""

DEVISE_5 = """# frozen_string_literal: true
Devise.setup do |config|
  # config.secret_key = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
  config.mailer_sender = 'please-change-me-at-config-initializers-devise@example.com'
  require 'devise/orm/active_record'
  config.case_insensitive_keys = [:email]
  config.strip_whitespace_keys = [:email]
  config.skip_session_storage = [:http_auth]
  config.stretches = Rails.env.test? ? 1 : 12
  # config.pepper = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
  # config.send_password_change_notification = false
  config.reconfirmable = true
  config.expire_all_remember_me_on_sign_out = true
  config.password_length = 6..128
  config.email_regexp = /\\A[^@\\s]+@[^@\\s]+\\z/
  # config.lock_strategy = :failed_attempts
  # config.paranoid = true
  config.reset_password_within = 6.hours
  config.sign_out_via = :delete
end
"""

DEVISE_3 = """Devise.setup do |config|
  # config.secret_key = '0123456789abcdef0123456789abcdef'
  config.mailer_sender = 'please-change-me-at-config-initializers-devise@example.com'
  config.case_insensitive_keys = [ :email ]
  config.stretches = Rails.env.test? ? 1 : 10
  # config.pepper = '0123456789abcdef0123456789abcdef'
  config.reconfirmable = true
  config.password_length = 8..128
  config.reset_password_within = 6.hours
  config.sign_out_via = :delete
end
"""

USER = "class User < ApplicationRecord\n  devise :database_authenticatable, :registerable, :validatable\nend\n"

# `rails new` of 4.2 and of 7.1, shortened to the lines that set something.
NEW_42 = {
    "Gemfile": "gem 'rails', '4.2.11'\n",
    "config/application.rb": "require File.expand_path('../boot', __FILE__)\nrequire 'rails/all'\n"
        "Bundler.require(*Rails.groups)\n" + app("    config.active_record.raise_in_transactional_callbacks = true",
                                                defaults=None),
    "config/environments/production.rb": prod("""  config.cache_classes = true
  config.eager_load = true
  config.consider_all_requests_local       = false
  config.action_controller.perform_caching = true
  config.serve_static_files = ENV['RAILS_SERVE_STATIC_FILES'].present?
  config.assets.js_compressor = :uglifier
  # config.force_ssl = true
  config.log_level = :debug
  config.i18n.fallbacks = true
  config.log_formatter = ::Logger::Formatter.new"""),
    "config/initializers/cookies_serializer.rb": "Rails.application.config.action_dispatch.cookies_serializer = :json\n",
    "config/initializers/filter_parameter_logging.rb": "Rails.application.config.filter_parameters += [:password]\n",
    "config/initializers/session_store.rb": "Rails.application.config.session_store :cookie_store, key: '_shop_session'\n",
    "config/secrets.yml": """development:
  secret_key_base: 4f1c2a9d8e7b6a5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c4f1c2a9d8e7b6a5c4d3e2f1a0b9c8d7e
test:
  secret_key_base: 9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d
# Do not keep production secrets in the repository,
# instead read values from the environment.
production:
  secret_key_base: <%= ENV["SECRET_KEY_BASE"] %>
""",
    "config/database.yml": """default: &default
  adapter: postgresql
  pool: 5
development:
  <<: *default
  database: shop_development
  password:
production:
  <<: *default
  database: shop_production
  username: shop
  password: <%= ENV['SHOP_DATABASE_PASSWORD'] %>
""",
}

NEW_71 = {
    "Gemfile": "gem 'rails', '~> 7.1.0'\n",
    ".gitignore": "/config/master.key\n",
    "config/master.key": "0123456789abcdef0123456789abcdef",
    "config/credentials.yml.enc": "c2VjcmV0--aXY=--dGFn\n",
    "config/application.rb": "require_relative \"boot\"\nrequire \"rails/all\"\n" + app(defaults="7.1"),
    "config/environments/production.rb": prod("""  config.enable_reloading = false
  config.eager_load = true
  config.consider_all_requests_local = false
  config.action_controller.perform_caching = true
  # config.require_master_key = true
  config.active_storage.service = :local
  config.force_ssl = true
  config.logger = ActiveSupport::Logger.new(STDOUT)
    .tap  { |logger| logger.formatter = ::Logger::Formatter.new }
  config.log_tags = [ :request_id ]
  config.log_level = ENV.fetch("RAILS_LOG_LEVEL", "info")
  config.i18n.fallbacks = true
  # config.hosts = [
  #   "example.com",
  # ]"""),
    "config/initializers/filter_parameter_logging.rb":
        "Rails.application.config.filter_parameters += [\n"
        "  :passw, :secret, :token, :_key, :crypt, :salt, :certificate, :otp, :ssn\n]\n",
    "config/initializers/content_security_policy.rb": CSP_COMMENTED,
    "config/initializers/permissions_policy.rb": "# Rails.application.config.permissions_policy do |f|\n# end\n",
    "config/database.yml": NEW_42["config/database.yml"],
}
