import pytest

from languages.ruby.engine.project import get_project, reset_cache
from languages.ruby.engine.sinatra_routes import sinatra_apps


@pytest.fixture(autouse=True)
def _reset():
    reset_cache()
    yield
    reset_cache()


def w(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def run(root, files):
    if not any(k.endswith(".rb") and "require 'sinatra'" in v for k, v in files.items()):
        files = {**files, "Gemfile": "gem 'sinatra'\n"}
    for rel, text in files.items():
        w(root, rel, text)
    reset_cache()
    p = get_project(root)
    apps, routes = sinatra_apps(p)
    return p, {a.name: a for a in apps}, routes


def rset(routes):
    return {(r.verb, r.path, r.app) for r in routes}


def reasons(p):
    return [g.reason for g in p.gaps]


def test_classic_route_and_lines(tmp_path):
    p, apps, routes = run(tmp_path, {"app.rb": "require 'sinatra'\nget '/users/:id' do\n  x\nend\n"})
    assert rset(routes) == {("GET", "/users/:id", "<classic>")}
    r = routes[0]
    assert (r.file, r.line, r.end_line) == ("app.rb", 2, 4)
    assert "<classic>" in apps


def test_file_without_verbs_contributes_settings_to_classic(tmp_path):
    p, apps, routes = run(tmp_path, {"lib/util.rb": "set :x, 1\nputs 1\n"})
    assert routes == [] and apps["<classic>"].settings["x"].value == 1


def test_all_verbs_and_patterns(tmp_path):
    src = ("get '/a' do\nend\npost '/b' do\nend\nput '/c' do\nend\npatch '/d' do\nend\ndelete '/e' do\nend\n"
           "options '/f' do\nend\nhead '/g' do\nend\nlink '/h' do\nend\nunlink '/i' do\nend\n"
           "get %r{/r/(\\d+)} do\nend\nget Mustermann.new('/m/:x') do\nend\n")
    p, apps, routes = run(tmp_path, {"app.rb": src})
    got = rset(routes)
    for v, path in [("GET", "/a"), ("POST", "/b"), ("PUT", "/c"), ("PATCH", "/d"), ("DELETE", "/e"),
                    ("OPTIONS", "/f"), ("HEAD", "/g"), ("LINK", "/h"), ("UNLINK", "/i"),
                    ("GET", "regex:/r/(\\d+)"), ("GET", "/m/:x")]:
        assert (v, path, "<classic>") in got


def test_conditions_kept(tmp_path):
    p, apps, routes = run(tmp_path, {"app.rb": "get '/c', :provides => :json, auth: :user do\nend\n"})
    assert set(routes[0].conditions) == {"provides", "auth"}


def test_modular_namespace(tmp_path):
    src = "class Api < Sinatra::Base\n  namespace '/v1' do\n    get '/x' do\n    end\n  end\nend\n"
    p, apps, routes = run(tmp_path, {"api.rb": src})
    assert rset(routes) == {("GET", "/v1/x", "Api")}
    assert "<classic>" not in apps


def test_nested_namespace_and_filter_prefix(tmp_path):
    src = ("class Api < Sinatra::Base\n  namespace '/a', auth: :u do\n    before { halt 401 }\n"
           "    namespace '/b' do\n      get '/c' do\n      end\n    end\n  end\nend\n")
    p, apps, routes = run(tmp_path, {"api.rb": src})
    assert routes[0].path == "/a/b/c" and routes[0].conditions["auth"].value == "u"
    assert [f[1] for f in apps["Api"].filters] == ["/a", "/a/*"]


def test_sinatra_application_subclass_and_inherited_routes(tmp_path):
    src = ("class Base < Sinatra::Base\n  get '/base' do\n  end\n  use Rack::Foo\nend\n"
           "class Child < Base\n  get '/child' do\n  end\nend\n")
    p, apps, routes = run(tmp_path, {"a.rb": src})
    assert {("GET", "/base", "Base"), ("GET", "/base", "Child"), ("GET", "/child", "Child")} == rset(routes)
    assert apps["Child"].middleware[0][0] == "Rack::Foo"
    w(tmp_path, "b.rb", "class App2 < Sinatra::Application\n  get '/z' do\n  end\nend\n")
    reset_cache()
    assert ("GET", "/z", "App2") in rset(sinatra_apps(get_project(tmp_path))[1])


def test_filter_pattern_helpers_module(tmp_path):
    src = ("module AuthHelpers\n  def ok?; true; end\n  def current_user; 1; end\nend\n"
           "class App < Sinatra::Base\n  helpers AuthHelpers\n  helpers do\n    def own; end\n  end\n"
           "  before '/admin/*' do\n    halt 401 unless ok?\n  end\n  after do\n  end\nend\n")
    p, apps, routes = run(tmp_path, {"a.rb": src})
    a = apps["App"]
    assert [f[:2] for f in a.filters] == [("before", "/admin/*"), ("after", None)]
    assert a.filters[0][3] == 10
    assert sorted(m.name for m in a.helpers) == ["current_user", "ok?", "own"]
    assert not reasons(p)


def test_helpers_missing_module_gaps(tmp_path):
    p, apps, routes = run(tmp_path, {"a.rb": "class App < Sinatra::Base\n  helpers Nope::Mod\nend\n"})
    assert "sinatra: helpers Nope::Mod not found" in reasons(p)


def test_settings_and_middleware(tmp_path):
    src = ("class App < Sinatra::Base\n  set :x, 'y'\n  set :a => 1, :b => 2\n  enable :sessions\n  disable :protection\n"
           "  use Rack::Auth::Basic do |u, p|\n  end\n  use Rack::Deflater, level: 1\nend\n")
    p, apps, routes = run(tmp_path, {"a.rb": src})
    a = apps["App"]
    assert a.settings["x"].value == "y" and a.settings["b"].value == 2
    assert a.settings["sessions"].kind == "true" and a.settings["protection"].kind == "false"
    assert a.middleware == [("Rack::Auth::Basic", 6, "a.rb", False), ("Rack::Deflater", 8, "a.rb", False)]


def test_config_ru_map_and_use(tmp_path):
    files = {
        "admin.rb": "class AdminApp < Sinatra::Base\n  get '/users' do\n  end\nend\n",
        "pub.rb": "class PubApp < Sinatra::Base\n  get '/home' do\n  end\nend\n",
        "config.ru": ("require './admin'\nuse Rack::Deflater\nmap '/admin' do\n"
                      "  use Rack::Auth::Basic do |u, p|\n    ok\n  end\n  run AdminApp\nend\nrun PubApp\n"),
    }
    p, apps, routes = run(tmp_path, files)
    assert ("GET", "/admin/users", "AdminApp") in rset(routes)
    assert ("GET", "/home", "PubApp") in rset(routes)
    mw = apps["AdminApp"].middleware
    assert ("Rack::Deflater", 2, "config.ru", False) in mw and ("Rack::Auth::Basic", 4, "config.ru", False) in mw
    assert apps["AdminApp"].prefix == "/admin" and apps["PubApp"].prefix == ""
    assert [m[0] for m in apps["PubApp"].middleware] == ["Rack::Deflater"]


def test_config_ru_classic_and_urlmap(tmp_path):
    files = {"app.rb": "get '/x' do\nend\n",
             "b.rb": "class B < Sinatra::Base\n  get '/y' do\n  end\nend\n",
             "config.ru": "run Rack::URLMap.new('/c' => Sinatra::Application, '/b' => B.new)\n"}
    p, apps, routes = run(tmp_path, files)
    assert {("GET", "/c/x", "<classic>"), ("GET", "/b/y", "B")} == rset(routes)


def test_unmounted_app_unprefixed(tmp_path):
    files = {"a.rb": "class A < Sinatra::Base\n  get '/a' do\n  end\nend\n",
             "config.ru": "map '/zzz' do\n  run Other\nend\n"}
    p, apps, routes = run(tmp_path, files)
    assert rset(routes) == {("GET", "/a", "A")}


def test_multiple_mounts(tmp_path):
    files = {"a.rb": "class A < Sinatra::Base\n  get '/a' do\n  end\nend\n",
             "config.ru": "map '/one' do\n  use Rack::X\n  run A\nend\nmap '/two' do\n  run A\nend\n"}
    p, apps, routes = run(tmp_path, files)
    assert rset(routes) == {("GET", "/one/a", "A"), ("GET", "/two/a", "A")}
    assert apps["A"].middleware == []
    assert any("different middleware stacks" in r for r in reasons(p))


def test_unresolved_path_and_conditional_and_loop_gap(tmp_path):
    src = ("get \"/#{x}\" do\nend\nif ENV['X']\n  get '/c' do\n  end\nend\n"
           "%w[a b].each do |n|\n  get '/l' do\n  end\nend\nget '/h', &handler\n")
    p, apps, routes = run(tmp_path, {"app.rb": src})
    got = rset(routes)
    assert ("GET", "{unresolved}", "<classic>") in got and ("GET", "/c", "<classic>") in got
    assert ("GET", "/h", "<classic>") in got
    rs = reasons(p)
    assert any("route path not a literal" in r for r in rs)
    assert any("route GET /c inside a non-literal if" in r for r in rs)
    h = [r for r in routes if r.path == "/h"][0]
    assert h.block.body == [] and any("no literal block" in r for r in rs)


def test_use_non_constant_and_register(tmp_path):
    src = ("class A < Sinatra::Base\n  use make_mw\n  register Sinatra::Namespace\n  register MyExt\n"
           "  namespace '/n' do\n    get '/x' do\n    end\n  end\nend\n")
    p, apps, routes = run(tmp_path, {"a.rb": src})
    assert apps["A"].middleware[0][0] == "{unresolved}"
    assert routes[0].path == "/n/x"
    rs = reasons(p)
    assert any("non-constant middleware" in r for r in rs) and "sinatra: register MyExt not evaluated" in rs
    assert not any("Namespace" in r for r in rs)


def test_configure_with_env_is_conditional(tmp_path):
    src = ("class A < Sinatra::Base\n  configure do\n    set :a, 1\n  end\n  configure :production do\n    use Rack::SSL\n  end\nend\n")
    p, apps, routes = run(tmp_path, {"a.rb": src})
    assert apps["A"].settings["a"].value == 1 and apps["A"].middleware[0][0] == "Rack::SSL"
    rs = reasons(p)
    assert any("middleware Rack::SSL inside configure" in r for r in rs)
    assert not any("setting a" in r for r in rs)


def test_partial_modular_app_gaps(tmp_path):
    src = "class A < Sinatra::Base\n  get '/ok' do\n  end\n  def broken(\nend\n"
    p, apps, routes = run(tmp_path, {"a.rb": src})
    assert ("GET", "/ok", "A") in rset(routes)
    assert "sinatra: app A partially parsed" in reasons(p)


def test_each_block_in_modular_class_is_conditional(tmp_path):
    src = "class A < Sinatra::Base\n  %w[a b].each do |n|\n    get '/l' do\n    end\n  end\nend\n"
    p, apps, routes = run(tmp_path, {"a.rb": src})
    assert ("GET", "/l", "A") in rset(routes)
    assert any("route GET /l inside a each block" in r for r in reasons(p))


def test_rails_only_project_has_no_sinatra(tmp_path):
    files = {"config/routes.rb": "Rails.application.routes.draw do\n  get 'x', to: 'a#b'\n  namespace :api do\n    get 'y', to: 'a#c'\n  end\nend\n",
             "Gemfile": "gem 'rails'\n"}
    p, apps, routes = run(tmp_path, files)
    assert apps == {} and routes == []
    assert not [r for r in reasons(p) if r.startswith("sinatra")]


def test_classic_not_enabled_without_sinatra(tmp_path):
    w(tmp_path, "app.rb", "get '/x' do\nend\n")
    reset_cache()
    apps, routes = sinatra_apps(get_project(tmp_path))
    assert apps == [] and routes == []


def test_classic_enabled_by_require_and_no_descent_into_other_blocks(tmp_path):
    src = "require \"sinatra\"\nRails.application.routes.draw do\n  get 'x'\nend\nget '/ok' do\nend\n"
    w(tmp_path, "app.rb", src)
    reset_cache()
    apps, routes = sinatra_apps(get_project(tmp_path))
    assert rset(routes) == {("GET", "/ok", "<classic>")}


def test_classic_filters_helpers_use_set_without_verbs_in_file(tmp_path):
    files = {"routes.rb": "require 'sinatra'\nget '/a' do\nend\n",
             "filters.rb": "before '/admin/*' do\n  halt 401\nend\nuse Rack::Auth::Basic\nset :x, 1\nhelpers do\n  def h; end\nend\n"}
    p, apps, routes = run(tmp_path, files)
    a = apps["<classic>"]
    assert a.filters[0][:2] == ("before", "/admin/*")
    assert a.middleware[0][0] == "Rack::Auth::Basic" and a.settings["x"].value == 1
    assert [m.name for m in a.helpers] == ["h"]


def test_sinatra_new_and_receiver_verbs_gap(tmp_path):
    files = {"app.rb": "require 'sinatra'\nApp = Sinatra.new do\n  get '/in' do\n  end\nend\n"
                       "Sinatra::Application.get '/r' do\nend\nget '/ok' do\nend\n",
             "m.rb": "class M < Sinatra::Base\nend\nM.post '/q' do\nend\n"}
    p, apps, routes = run(tmp_path, files)
    assert rset(routes) == {("GET", "/ok", "<classic>")}
    rs = reasons(p)
    assert "sinatra: Sinatra.new not evaluated" in rs
    assert "sinatra: Sinatra::Application.get not evaluated" in rs
    assert "sinatra: M.post not evaluated" in rs


def test_same_prefix_mounts_with_different_middleware(tmp_path):
    files = {"a.rb": "class A < Sinatra::Base\n  get '/a' do\n  end\nend\n",
             "config.ru": "map '/p' do\n  use Rack::Auth::Basic\n  run A\nend\nmap '/p' do\n  run A\nend\n"}
    p, apps, routes = run(tmp_path, files)
    assert apps["A"].middleware == []
    assert "sinatra: app A mounted with different middleware stacks" in reasons(p)


def test_route_prefix_and_app_path(tmp_path):
    files = {"a.rb": "class A < Sinatra::Base\n  namespace '/n' do\n    get '/a' do\n    end\n  end\nend\n",
             "config.ru": "map '/one' do\n  run A\nend\nmap '/two' do\n  run A\nend\n"}
    p, apps, routes = run(tmp_path, files)
    got = {(r.path, r.prefix, r.app_path) for r in routes}
    assert got == {("/one/n/a", "/one", "/n/a"), ("/two/n/a", "/two", "/n/a")}


def test_unmounted_route_prefix_empty(tmp_path):
    p, apps, routes = run(tmp_path, {"app.rb": "require 'sinatra'\nget '/x' do\nend\n"})
    assert (routes[0].prefix, routes[0].app_path) == ("", "/x")


def test_namespace_filter_two_entries_and_regex_filter_gap(tmp_path):
    src = ("class A < Sinatra::Base\n  namespace '/api' do\n    before do\n    end\n    before %r{/z} do\n    end\n  end\nend\n")
    p, apps, routes = run(tmp_path, {"a.rb": src})
    pats = [f[1] for f in apps["A"].filters]
    assert pats[:2] == ["/api", "/api/*"]
    assert any("regex filter" in r for r in reasons(p))


def test_regex_filter_under_mount_gaps(tmp_path):
    files = {"a.rb": "class A < Sinatra::Base\n  before %r{/z} do\n  end\nend\n",
             "config.ru": "map '/m' do\n  run A\nend\n"}
    p, apps, routes = run(tmp_path, files)
    assert any("regex filter" in r for r in reasons(p))


def test_use_logic_shared():
    from languages.ruby.engine import sinatra_routes as sr
    assert hasattr(sr, "_use_entry")


APP_A = "class A < Sinatra::Base\n  get '/a' do\n  end\nend\n"
USE_B = "use Rack::Auth::Basic do |u, p|\n  u == 'a' && p == ENV['P']\nend\n"


def _ru_flags(tmp_path, ru):
    p, apps, routes = run(tmp_path, {"a.rb": APP_A, "config.ru": ru + "run A\n"})
    return {m[0]: m[3] for m in apps["A"].middleware}, p


def test_middleware_entries_carry_conditional_flag(tmp_path):
    flags, _ = _ru_flags(tmp_path, USE_B)
    assert flags == {"Rack::Auth::Basic": False}


def test_config_ru_conditional_forms_are_flagged(tmp_path):
    forms = [
        "use Rack::Auth::Basic if ENV['A']\n",
        "use Rack::Auth::Basic unless ENV['A']\n",
        "if ENV['A']\n  " + USE_B + "else\n  use Rack::Deflater\nend\n",
        "configure :production do\n  " + USE_B + "end\n",
        "[1].each do\n  " + USE_B + "end\n",
        "ENV['A'] && use(Rack::Auth::Basic) { |u, p| u == 'a' }\n",
    ]
    for i, ru in enumerate(forms):
        sub = tmp_path / f"f{i}"
        sub.mkdir()
        flags, p = _ru_flags(sub, ru)
        assert flags.get("Rack::Auth::Basic") is True, (i, flags)
        assert any("Rack::Auth::Basic" in g.reason for g in p.gaps), i


def test_config_ru_plain_configure_is_unconditional(tmp_path):
    flags, _ = _ru_flags(tmp_path, "configure do\n  " + USE_B + "end\n")
    assert flags == {"Rack::Auth::Basic": False}


def test_class_level_unmodelled_use_forms_are_flagged(tmp_path):
    src = ("class A < Sinatra::Base\n  ENV['A'] && use(Rack::Auth::Basic)\n  def self.setup\n    use Rack::Deflater\n  end\n"
           "  get '/a' do\n  end\nend\n")
    p, apps, routes = run(tmp_path, {"a.rb": src})
    flags = {m[0]: m[3] for m in apps["A"].middleware}
    assert flags == {"Rack::Auth::Basic": True, "Rack::Deflater": True}
    assert any("Rack::Deflater" in g.reason for g in p.gaps)


# -- final review: silent drops become gaps ------------------------------------
@pytest.mark.parametrize("src", [
    "require 'sinatra'\nFoo.each_thing do\n  if ready?\n    get '/x' do\n      1\n    end\n  end\nend\n",
    "require 'sinatra'\nFoo.each_thing do\n  begin\n    get '/x' do\n      1\n    end\n  rescue StandardError\n  end\nend\n",
    "require 'sinatra'\nFoo.each_thing do\n  Sinatra::Application.get '/x' do\n    1\n  end\nend\n",
])
def test_classic_dsl_nested_in_foreign_block_is_a_gap(tmp_path, src):
    p, _, _ = run(tmp_path, {"app.rb": src})
    assert any("not evaluated" in r and "each_thing" in r for r in reasons(p)), reasons(p)


def test_nested_require_sinatra_still_enables_classic(tmp_path):
    src = "begin\n  require 'sinatra'\nrescue LoadError\n  nil\nend\nget '/x' do\n  1\nend\n"
    files = {"app.rb": src}
    for rel, text in files.items():
        w(tmp_path, rel, text)
    reset_cache()
    p = get_project(tmp_path)
    apps, routes = sinatra_apps(p)
    assert rset(routes) == {("GET", "/x", "<classic>")}
    assert any("require 'sinatra'" in r for r in reasons(p))
