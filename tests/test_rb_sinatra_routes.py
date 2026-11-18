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


def test_file_without_toplevel_verbs_is_not_classic(tmp_path):
    p, apps, routes = run(tmp_path, {"lib/util.rb": "set :x, 1\nputs 1\n"})
    assert apps == {} and routes == []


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
    assert apps["Api"].filters[0][1] == "/a/*"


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
    assert a.middleware == [("Rack::Auth::Basic", 6, "a.rb"), ("Rack::Deflater", 8, "a.rb")]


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
    assert ("Rack::Deflater", 2, "config.ru") in mw and ("Rack::Auth::Basic", 4, "config.ru") in mw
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
    assert any("several prefixes" in r for r in reasons(p))


def test_unresolved_path_and_conditional_and_loop_gap(tmp_path):
    src = ("get \"/#{x}\" do\nend\nif ENV['X']\n  get '/c' do\n  end\nend\n"
           "%w[a b].each do |n|\n  get '/l' do\n  end\nend\nget '/h', &handler\n")
    p, apps, routes = run(tmp_path, {"app.rb": src})
    got = rset(routes)
    assert ("GET", "{unresolved}", "<classic>") in got and ("GET", "/c", "<classic>") in got
    assert ("GET", "/l", "<classic>") in got and ("GET", "/h", "<classic>") in got
    rs = reasons(p)
    assert any("route path not a literal" in r for r in rs)
    assert any("route GET /c inside a non-literal if" in r for r in rs)
    assert any("route GET /l inside a each block" in r for r in rs)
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
