import pytest

from languages.ruby.engine.config import app_roots, rails_settings, sinatra_settings
from languages.ruby.engine.config_values import evaluate
from languages.ruby.engine.project import get_project, reset_cache


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


def build(root, files):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    reset_cache()
    return get_project(root)


def app(body):
    return f"module Shop\n  class Application < Rails::Application\n{body}\n  end\nend\n"


def prod(body):
    return f"Rails.application.configure do\n{body}\nend\n"


def got(project, path):
    s = rails_settings(project)
    return [(x.file.split("/")[-1], evaluate(project, x.value).value, x.certain) for x in s.get(path)]


def test_order_application_production_initializers_after_initialize(tmp_path):
    p = build(tmp_path, {
        "config/application.rb": app("    config.x = 1\n    config.after_initialize do\n      config.y = 9\n    end"),
        "config/environments/production.rb": prod("  config.x = 2\n  config.y = 1"),
        "config/initializers/b.rb": "Rails.application.config.x = 4\nRails.application.config.y = 2\n",
        "config/initializers/a.rb": "Rails.application.config.x = 3\n",
    })
    assert [s.value.value for s in rails_settings(p).history("config.x")] == [1, 2, 3, 4]
    assert got(p, "config.x") == [("b.rb", 4, True)]
    assert got(p, "config.y") == [("application.rb", 9, True)]


def test_conditions_on_the_environment(tmp_path):
    p = build(tmp_path, {"config/application.rb": app("""
    config.a = 1 if Rails.env.production?
    config.b = 1 if Rails.env.development?
    config.c = 1 unless Rails.env.test?
    if ENV["X"]
      config.d = 1
    end
    config.e = Rails.env.production? ? 1 : 2
    ENV["Y"] && config.f = 1
    case Rails.env
    when "production" then config.g = 1
    else config.g = 2
    end""")})
    assert got(p, "config.a") == [("application.rb", 1, True)]
    assert got(p, "config.b") == []
    assert got(p, "config.c") == [("application.rb", 1, True)]
    assert got(p, "config.d") == [("application.rb", 1, False)]
    assert got(p, "config.e") == [("application.rb", 1, True)]
    assert got(p, "config.f") == [("application.rb", 1, False)]
    assert got(p, "config.g") == [("application.rb", 1, True)]


def test_uncertain_later_write_keeps_the_certain_one_first(tmp_path):
    p = build(tmp_path, {
        "config/application.rb": app("    config.force_ssl = true"),
        "config/initializers/ssl.rb": "Rails.application.config.force_ssl = false if ENV['PLAIN']\n",
    })
    assert got(p, "config.force_ssl") == [("application.rb", True, True), ("ssl.rb", False, False)]


def test_list_and_class_writes(tmp_path):
    p = build(tmp_path, {
        "config/application.rb": app("    config.hosts << 'a.example'\n    config.hosts.clear"),
        "config/initializers/x.rb":
            "ActionController::Base.permit_all_parameters = true\n"
            "Rails.application.config.action_dispatch.default_headers.delete('X-Frame-Options')\n"
            "Rails.application.config.filter_parameters += [:passw]\n"
            "ActiveSupport.on_load(:action_controller) do\n  self.allow_forgery_protection = false\nend\n",
        "config/initializers/devise.rb": "Devise.setup do |config|\n  config.stretches = Rails.env.test? ? 1 : 12\nend\n",
    })
    s = rails_settings(p)
    assert [x.op for x in s.history("config.hosts")] == ["<<", "clear"]
    assert s.get("config.action_controller.permit_all_parameters")[0].via_config is False
    assert [x.op for x in s.history("config.action_dispatch.default_headers")] == ["delete"]
    assert [x.op for x in s.history("config.filter_parameters")] == ["+="]
    assert got(p, "devise.stretches") == [("devise.rb", 12, True)]
    assert s.history("config.action_controller.allow_forgery_protection")


def test_engine_and_dummy_settings_do_not_count(tmp_path):
    p = build(tmp_path, {
        "config/application.rb": app("    config.x = 1"),
        "engines/e/lib/e/engine.rb": "module E\n  class Engine < Rails::Engine\n    config.x = 2\n  end\nend\n",
        "engines/e/config/initializers/y.rb": "Rails.application.config.x = 3\n",
        "spec/dummy/config/application.rb": app("    config.x = 4"),
    })
    assert app_roots(p) == [""]
    assert [x.value.value for x in rails_settings(p).history("config.x")] == [1]


def test_sinatra_settings(tmp_path):
    p = build(tmp_path, {"app.rb": """require 'sinatra/base'
class Web < Sinatra::Base
  set :show_exceptions, true
  disable :protection
  configure :development do
    set :dump_errors, true
  end
  configure :production do
    enable :logging
  end
end
"""})
    assert [(s.name, s.certain) for s in sinatra_settings(p)] == \
        [("set:show_exceptions", True), ("set:protection", True), ("set:logging", True)]
