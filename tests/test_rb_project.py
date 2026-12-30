import pytest

from languages.ruby.engine.project import RubyProject, get_project, reset_cache
from languages.ruby.engine.versions import read_versions, version_at_least


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


def w(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def test_reopened_class_merges(tmp_path):
    w(tmp_path, "app/controllers/orders_controller.rb", "class OrdersController < ApplicationController\n before_action :a\nend\n")
    w(tmp_path, "app/decorators/orders_decorator.rb", "class OrdersController\n before_action :b\nend\n")
    p = get_project(tmp_path)
    names = [s.expr.args[0].value for _, s in p.class_body("OrdersController") if s.expr is not None and s.expr.name == "before_action"]
    assert sorted(names) == ["a", "b"]
    assert p.classes["OrdersController"].superclass == "ApplicationController"


def test_reopened_defs_ordered_by_path(tmp_path):
    w(tmp_path, "z/c.rb", "class C\n before_action :z\n def m; 1; end\nend\n")
    w(tmp_path, "a/c.rb", "class C\n before_action :a\n def m; 2; end\nend\n")
    p = get_project(tmp_path)
    assert [d.file for d in p.classes["C"].defs] == ["a/c.rb", "z/c.rb"]
    names = [s.expr.args[0].value for _, s in p.class_body("C")]
    assert names == ["a", "z"]
    assert p.find_method("C", "m").file == "z/c.rb"


def test_ancestors_with_concern(tmp_path):
    w(tmp_path, "app/controllers/concerns/auth.rb", "module Auth\n extend ActiveSupport::Concern\n included do\n  before_action :require_login\n end\nend\n")
    w(tmp_path, "app/controllers/application_controller.rb", "class ApplicationController < ActionController::Base\n include Auth\nend\n")
    w(tmp_path, "app/controllers/x_controller.rb", "class XController < ApplicationController; end\n")
    p = get_project(tmp_path)
    assert p.ancestors("XController")[:3] == ["XController", "ApplicationController", "Auth"]
    assert p.ancestors("XController")[-1] == "ActionController::Base"
    assert any(s.expr.name == "before_action" for owner, s in p.class_body("XController") if owner == "Auth")


def test_class_body_concern_at_include_position(tmp_path):
    w(tmp_path, "c.rb", "module Auth\n extend ActiveSupport::Concern\n included do\n  before_action :c\n end\nend\n")
    w(tmp_path, "d.rb", "class D\n before_action :first\n include Auth\n before_action :last\nend\n")
    p = get_project(tmp_path)
    order = [s.expr.args[0].value for _, s in p.class_body("D") if s.expr is not None and s.expr.name == "before_action"]
    assert order == ["first", "c", "last"]


def test_lexical_const_resolution(tmp_path):
    w(tmp_path, "a.rb", "module Admin\n class Base; end\n class Users < Base; end\nend\n")
    p = get_project(tmp_path)
    assert p.resolve_const("Base", ["Admin"]) == "Admin::Base"
    assert p.resolve_const("Nope", ["Admin"]) is None
    assert p.ancestors("Admin::Users")[1] == "Admin::Base"


def test_find_method_instance_singleton_and_concern(tmp_path):
    w(tmp_path, "m.rb", "module M\n extend ActiveSupport::Concern\n included do\n  def helper; end\n end\n class_methods do\n  def build; end\n end\nend\n")
    w(tmp_path, "b.rb", "class Base\n def hi; end\n def self.make; end\nend\nclass K < Base\n include M\n def own; end\nend\n")
    p = get_project(tmp_path)
    assert p.find_method("K", "hi").owner == "Base"
    assert p.find_method("K", "own").name == "own"
    assert p.find_method("K", "helper") is not None
    assert p.find_method("K", "make", singleton=True) is not None
    assert p.find_method("K", "build", singleton=True) is not None
    assert p.find_method("K", "build") is None
    assert p.find_method("K", "missing") is None


def test_partial_flag_and_gap(tmp_path):
    w(tmp_path, "app/x.rb", "class X\n def a(\nend\n")
    p = get_project(tmp_path)
    assert any(g.file == "app/x.rb" and "parse" in g.reason for g in p.gaps)
    assert p.classes["X"].partial is True


def test_is_dynamic(tmp_path):
    w(tmp_path, "a.rb", "class A\n def method_missing(n, *a); end\nend\nclass B < A; end\nclass C\n %w[x].each { |n| define_method(n) { 1 } }\nend\nclass D; end\n")
    p = get_project(tmp_path)
    assert p.is_dynamic("A") and p.is_dynamic("B") and p.is_dynamic("C") and not p.is_dynamic("D")


def test_gap_dedup(tmp_path):
    p = get_project(tmp_path)
    p.gap("a.rb", 1, "r"); p.gap("a.rb", 1, "r"); p.gap("a.rb", 2, "r")
    assert len(p.gaps) == 2


def test_controller_for():
    assert RubyProject.controller_for("admin/user_roles") == "Admin::UserRolesController"
    assert RubyProject.controller_for("orders") == "OrdersController"


def test_versions_from_lockfile(tmp_path):
    w(tmp_path, "Gemfile.lock", "GEM\n  specs:\n    rails (7.1.3)\n    sinatra (3.2.0)\n\nRUBY VERSION\n   ruby 3.2.2p53\n")
    w(tmp_path, "config/application.rb", "module App\n class Application < Rails::Application\n  config.load_defaults 7.0\n end\nend\n")
    v = read_versions(tmp_path)
    assert (v.rails, v.sinatra, v.ruby, v.load_defaults) == ("7.1.3", "3.2.0", "3.2.2", "7.0")
    assert version_at_least("5.1.7", "5.2") is False and version_at_least(None, "5.2") is None
    assert version_at_least("5.2.0", "5.2") is True


def test_versions_fallbacks(tmp_path):
    w(tmp_path, "Gemfile", 'ruby "3.1.4"\ngem "rails", "~> 6.1.0"\n')
    w(tmp_path, ".ruby-version", "ruby-3.3.0\n")
    v = read_versions(tmp_path)
    assert v.rails == "6.1.0" and v.ruby == "3.3.0"
    w(tmp_path, "Gemfile.lock", "GEM\n  specs:\n    railties (7.0.8)\n    grape (2.0.0)\n")
    v = read_versions(tmp_path)
    assert v.rails == "7.0.8" and v.grape == "2.0.0"


def test_parse_error_recorded_as_gap(tmp_path):
    w(tmp_path, "app/x.rb", "class X\n def a(\nend\n")
    assert any(g.file == "app/x.rb" and "parse" in g.reason for g in get_project(tmp_path).gaps)


def test_skips_spec_and_vendor(tmp_path):
    w(tmp_path, "spec/x_spec.rb", "class XSpec; end\n"); w(tmp_path, "vendor/g/y.rb", "class Y; end\n")
    assert get_project(tmp_path).classes == {}


def test_skip_dirs_relative_to_root(tmp_path):
    root = tmp_path / "test" / "proj"
    w(root, "app/a.rb", "class A; end\n")
    assert "A" in get_project(root).classes


def test_engines_walked(tmp_path):
    w(tmp_path, "engines/blog/lib/blog/engine.rb", "module Blog\n class Engine < Rails::Engine; end\nend\n")
    w(tmp_path, "engines/blog/app/controllers/blog/posts_controller.rb", "module Blog\n class PostsController < ApplicationController; end\nend\n")
    p = get_project(tmp_path)
    assert "Blog::PostsController" in p.classes and "Blog::Engine" in p.classes


def test_get_project_cached(tmp_path):
    w(tmp_path, "a.rb", "class A; end\n")
    assert get_project(tmp_path) is get_project(tmp_path)


def test_compact_name_does_not_search_outer_namespace(tmp_path):
    w(tmp_path, "a.rb", "class ApplicationController; end\nmodule Admin\n class ApplicationController\n  before_action :require_admin\n end\nend\nclass Safe; end\nmodule Admin; class Safe; end; end\n")
    w(tmp_path, "b.rb", "class Admin::UsersController < ApplicationController; end\nclass Admin::K\n include Safe\nend\n")
    w(tmp_path, "c.rb", "module Admin\n class NestedController < ApplicationController; end\n class K2\n  include Safe\n end\nend\n")
    p = get_project(tmp_path)
    assert p.ancestors("Admin::UsersController")[1] == "ApplicationController"
    assert p.ancestors("Admin::NestedController")[1] == "Admin::ApplicationController"
    assert "Safe" in p.ancestors("Admin::K") and "Admin::Safe" not in p.ancestors("Admin::K")
    assert "Admin::Safe" in p.ancestors("Admin::K2")


def test_ruby_skip_dirs_only_at_top(tmp_path):
    w(tmp_path, "app/controllers/public/x_controller.rb", "class Public::XController; end\n")
    w(tmp_path, "app/models/log/entry.rb", "class Log::Entry; end\n")
    w(tmp_path, "spec/s.rb", "class S; end\n")
    w(tmp_path, "tmp/t.rb", "class T; end\n")
    w(tmp_path, "engines/e/lib/e/engine.rb", "module E; class Engine; end; end\n")
    w(tmp_path, "engines/e/spec/s.rb", "class ES; end\n")
    w(tmp_path, "app/vendor/v.rb", "class V; end\n")
    assert set(get_project(tmp_path).classes) == {"Public::XController", "Log::Entry", "E", "E::Engine"}


def test_unreadable_file_gap(tmp_path, monkeypatch):
    import languages.ruby.engine.project as proj
    w(tmp_path, "a.rb", "class A; end\n")
    monkeypatch.setattr(proj, "read_text_safe", lambda p: "")
    p = get_project(tmp_path)
    assert any(g.file == "a.rb" and "unreadable" in g.reason for g in p.gaps)


def test_conflicting_superclass_gap(tmp_path):
    w(tmp_path, "a.rb", "class P; end\nclass Q; end\nclass C < P; end\n")
    w(tmp_path, "b.rb", "class C < Q; end\n")
    assert any("conflicting superclass" in g.reason for g in get_project(tmp_path).gaps)


def test_unpinned_requirements_are_unknown(tmp_path):
    w(tmp_path, "Gemfile", 'gem "rails", ">= 4.2"\n')
    w(tmp_path, ".ruby-version", "jruby-9.4.0.0\n")
    v = read_versions(tmp_path)
    assert v.rails is None and v.ruby is None
    w(tmp_path, "Gemfile", 'gem "rails", "< 8"\n')
    assert read_versions(tmp_path).rails is None
    w(tmp_path, "Gemfile", 'gem "rails", "7.0.1", require: false\n')
    assert read_versions(tmp_path).rails == "7.0.1"
