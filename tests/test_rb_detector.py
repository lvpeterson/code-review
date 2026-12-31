from languages.ruby.detector import detect_frameworks, detect_language


def _w(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def test_sprockets_rails_alone_is_not_rails(tmp_path):
    _w(tmp_path, "Gemfile", 'source "https://rubygems.org"\ngem "sprockets-rails"\n')
    assert "rails" not in detect_frameworks(tmp_path)


def test_gemfile_rails_is_detected(tmp_path):
    _w(tmp_path, "Gemfile", "gem 'rails', '~> 7.1'\n")
    assert detect_frameworks(tmp_path) == ["rails", "config", "deps"]


def test_railties_in_lockfile_is_detected(tmp_path):
    _w(tmp_path, "Gemfile.lock", "GEM\n  specs:\n    railties (7.1.0)\n")
    assert "rails" in detect_frameworks(tmp_path)


def test_rails_by_routes_or_application_file(tmp_path):
    _w(tmp_path, "config/application.rb", "module X; end\n")
    assert detect_frameworks(tmp_path) == ["rails", "config", "deps"]


def test_grape_gem(tmp_path):
    _w(tmp_path, "Gemfile", 'gem "grape"\n')
    assert detect_frameworks(tmp_path) == ["grape", "config", "deps"]


def test_grape_swagger_alone_is_not_grape(tmp_path):
    _w(tmp_path, "Gemfile", 'gem "grape-swagger"\n')
    assert "grape" not in detect_frameworks(tmp_path)


def test_grape_by_source(tmp_path):
    _w(tmp_path, "api.rb", "class API < Grape::API\nend\n")
    assert detect_frameworks(tmp_path) == ["grape", "config", "deps"]


def test_sinatra_by_source_and_gem(tmp_path):
    _w(tmp_path, "app.rb", "require 'sinatra'\nget '/' do\nend\n")
    assert detect_frameworks(tmp_path) == ["sinatra", "config", "deps"]
    _w(tmp_path, "Gemfile", "gem 'sinatra'\n")
    assert detect_frameworks(tmp_path) == ["sinatra", "config", "deps"]


def test_sinatra_base_in_source(tmp_path):
    _w(tmp_path, "app.rb", "class A < Sinatra::Base\nend\n")
    assert detect_frameworks(tmp_path) == ["sinatra", "config", "deps"]


def test_order_with_routeless_last(tmp_path):
    _w(tmp_path, "Gemfile", "gem 'rails'\ngem 'sinatra'\ngem 'grape'\n")
    assert detect_frameworks(tmp_path) == ["rails", "sinatra", "grape", "config", "deps"]


def test_detect_language(tmp_path):
    assert not detect_language(tmp_path)
    _w(tmp_path, "Gemfile", "")
    assert detect_language(tmp_path)


def test_parenthesized_gem_and_leading_colons(tmp_path):
    _w(tmp_path, "Gemfile", "gem('rails')\n")
    assert detect_frameworks(tmp_path) == ["rails", "config", "deps"]


def test_leading_colons_grape_source(tmp_path):
    _w(tmp_path, "api.rb", "class Root < ::Grape::API\nend\n")
    assert detect_frameworks(tmp_path) == ["grape", "config", "deps"]


def test_config_is_detected_without_a_web_framework(tmp_path):
    _w(tmp_path, "Gemfile", "gem 'rake'\n")
    assert detect_frameworks(tmp_path) == ["config", "deps"]


def test_deps_for_ruby_without_a_framework(tmp_path):
    _w(tmp_path, "lib/a.rb", "puts 1\n")
    assert detect_frameworks(tmp_path) == ["config", "deps"]
