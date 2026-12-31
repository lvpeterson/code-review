import pytest

from languages.ruby.engine.frontend import parse_source
from languages.ruby.engine.ir import kw_exprs
from languages.ruby.engine.project import RubyProject
from languages.ruby.engine.sinks import SinkCtx, match_sinks
from languages.ruby.engine.taint_values import CLEAN, KEYS, Flow, Origin, Value, join
from languages.ruby.engine.versions import Versions

_T = Origin("source", "params[:t]", "a.rb", 1)
TAINT = Value({_T: Flow()})


def _text(e):
    if e is None:
        return ""
    if e.kind in ("const", "lvar", "ivar"):
        return str(e.value)
    if e.kind == "call":
        return (f"{_text(e.receiver)}." if e.receiver is not None else "") + e.name
    return ""


def _value(e, env):
    """A stand-in for the evaluator: `T` and anything built from request reads are tainted."""
    if e is None:
        return CLEAN
    if e.kind == "call" and e.receiver is None and (e.name in env or e.name in ("params", "request", "cookies")):
        return env.get(e.name, TAINT)
    if e.kind in ("lvar", "const") and str(e.value) in env:
        return env[str(e.value)]
    if e.kind == "str":
        return Value({}, literal=str(e.value))
    if e.kind == "array":
        items = [_value(a, env) for a in e.args]
        return Value(join(*items).flows if items else {}, "array", fields={str(i): x for i, x in enumerate(items)})
    if e.kind == "hash":
        keys = [_value(k, env) for k in e.dyn_keys]
        flows = join(*[_value(a, env) for a in kw_exprs(e)]).flows if kw_exprs(e) else {}
        return Value(flows, "hash", fields={KEYS: join(*keys)} if keys else {})
    kids = [x for x in (e.receiver, *e.args, *e.parts, *kw_exprs(e)) if x is not None]
    flows = join(*[_value(k, env) for k in kids]).flows if kids else {}
    literal = e.parts[0].value if e.kind == "interp" and e.parts and e.parts[0].kind == "str" else None
    return Value(flows, literal=literal)


def _calls(e):
    if e is None:
        return
    for x in (e.receiver, *e.args, *e.parts, *kw_exprs(e)):
        yield from _calls(x)
    if e.kind == "call":
        yield e


@pytest.fixture(scope="module")
def project(tmp_path_factory):
    root = tmp_path_factory.mktemp("app")
    models = root / "app" / "models"
    models.mkdir(parents=True)
    (models / "application_record.rb").write_text("class ApplicationRecord < ActiveRecord::Base\nend\n")
    (models / "user.rb").write_text("class User < ApplicationRecord\nend\n")
    (models / "report.rb").write_text("class Report\nend\nmodule Runner\nend\n")
    (root / "config").mkdir()
    (root / "config" / "routes.rb").write_text(    # the url helpers the rows name
        'Rails.application.routes.draw do\n  resources :things\n  root to: "a#b"\nend\n')
    return RubyProject(root).build()


def sinks(project, src, *, cls=None, framework="rails", env=None, resolved=False, versions=None, review_why=False):
    project.versions = versions or Versions(rails="6.0.1", load_defaults="6.0", ruby="3.0.0")
    env = {"T": TAINT, **(env or {})}
    ctx = SinkCtx(project, cls, framework, _text, resolved)
    fir = parse_source(src + "\n")
    out = []
    for st in fir.top:
        for call in _calls(st.expr):
            block = TAINT if call.block is not None and "T }" in src else CLEAN
            found = match_sinks(call, _value(call.receiver, env), [_value(a, env) for a in call.args],
                                {k: _value(a, env) for k, a in call.kwargs.items()}, ctx,
                                keys=join(*[_value(k, env) for k in call.dyn_keys]) if call.dyn_keys else CLEAN,
                                block=block)
            out += [(s.kind, s.review) for s in found]
    return out


F, R = False, True


@pytest.mark.parametrize("src,expected", [
    # sql
    ("User.where(T)", [("sql", F)]), ("User.where('a = ?', T)", []), ("User.where([T, 1])", [("sql", F)]),
    ("User.where(['a = ?', T])", []), ("User.where(name: T)", []), ("thing.where(T)", [("sql", R)]),
    ("Report.where(T)", [("sql", R)]), ("[1].where(T)", []), ("User.where(params[:c] => 1)", [("sql", R)]),
    ("User.where({ params[:c] => 1 })", [("sql", R)]), ("User.where({ name: T })", []),
    ('User.where("a = #{T}")', [("sql", F)]), ('User.where("a = " + T)', [("sql", F)]),
    ("User.where.not(T)", [("sql", F)]), ("flag.not(T)", []), ("User.active.where(T)", [("sql", R)]),
    ("User.joins(:a).where(T)", [("sql", F)]), ("ActiveRecord::Base.where(T)", [("sql", F)]),
    ("User.where(*T)", [("sql", R)]), ("User.where(params.permit(:a))", []), ("User.where(params.to_unsafe_h)", []),
    ("User.order(T)", [("sql", F)]), ("User.order(:name, T)", [("sql", F)]), ("User.order(T.to_sym)", []),
    ("User.order(name: T)", []), ("User.order(Arel.sql(T))", [("sql", F)]), ("Sequel.lit(T)", [("sql", F)]),
    ("User.group(T)", [("sql", F)]), ("User.having(T)", [("sql", F)]), ("User.pluck(:id, T)", [("sql", F)]),
    ("User.joins(T)", [("sql", F)]), ("User.from(T)", [("sql", F)]), ("User.lock(T)", [("sql", F)]),
    ("User.select(T)", [("sql", F)]), ("User.select { |u| T }", []), ("redis.lock(T)", [("sql", R)]),
    ("select(T, choices)", []), ("User.calculate(:sum, T)", [("sql", F)]), ("User.calculate(T, :id)", []),
    ("User.update_all(T)", [("sql", F)]), ("User.update_all(name: T)", []),
    ("User.find_by_sql(T)", [("sql", F)]), ("User.find_by_sql(['a = ?', T])", []),
    ("User.find_by_sql([T, 1])", [("sql", F)]), ("User.count_by_sql(T)", [("sql", F)]),
    ("User.find_by(T)", [("sql", F)]), ("User.find_by(email: T)", []), ("User.find(T)", []),
    ("User.exists?(T)", [("sql", R)]), ('User.exists?("a = #{T}")', []), ("User.exists?(id: T)", []),
    ("User.exists?([T])", [("sql", F)]), ("File.exists?(T)", []),
    ("ActiveRecord::Base.connection.execute(T)", [("sql", F)]), ("conn.execute(T)", [("sql", R)]),
    ("job.execute(T)", []), ('runner.execute("DELETE FROM a WHERE b = #{T}")', [("sql", R)]),
    ("ActiveRecord::Base.connection.select_all(T)", [("sql", F)]), ("x.exec_query(T)", [("sql", R)]),
    # cmd
    ("system(T)", [("cmd", F)]), ("system('ls', T)", []), ("system('sh', '-c', T)", [("cmd", F)]),
    ("system({'A' => '1'}, T)", [("cmd", F)]), ("IO.popen(['ls', T])", []), ("IO.popen([T, 'a'])", [("cmd", F)]),
    ("system('/bin/bash', '-c', T)", [("cmd", F)]), ('system("ls #{T}")', [("cmd", F)]), ("exec(T)", [("cmd", F)]),
    ("spawn(T, chdir: '/')", [("cmd", F)]), ('`ls #{T}`', [("cmd", F)]), ("Kernel.system(T)", [("cmd", F)]),
    ("Process.spawn(T)", [("cmd", F)]), ("obj.system(T)", []), ("redis.exec(T)", []), ("IO.popen(T, 'r')", [("cmd", F)]),
    ("Open3.capture3(T)", [("cmd", F)]), ("Open3.capture3('ls', T)", []), ("Open3.pipeline(T, 'wc')", [("cmd", F)]),
    ("system(T, 'a')", [("cmd", F)]), ("system('git', '-c', T)", []), ("system('cmd.exe', '/c', 'x', T)", [("cmd", F)]),
    ("system('sh', '-c', 'echo \"$1\"', 'x', T)", [("cmd", R)]), ("system(T, '-c', 'x')", [("cmd", F)]),
    ("system(SHELL, '-c', T)", [("cmd", R)]), ("system(*T)", [("cmd", R)]),
    ("open(T)", [("cmd", F), ("path", F)]), ("open('/srv/' + T)", [("path", F)]),
    ('open("|" + T)', [("cmd", F), ("path", F)]), ('open("#{Rails.root}/a/#{T}")', [("path", F)]),
    ("IO.read(T)", [("cmd", F), ("path", F)]), ("IO.readlines('a/' + T)", [("path", F)]), ("File.open(T)", [("path", F)]),
    ("project.open(T)", []),
    # code
    ("eval(T)", [("code", F)]), ("eval('1')", []), ("redis.eval(T)", []), ("thing.eval(T)", [("code", R)]),
    ("x.instance_eval(T)", [("code", F)]), ("x.instance_eval { T }", []), ("User.class_eval(T)", [("code", F)]),
    ("x.module_eval(T)", [("code", F)]), ("x.send(T)", [("code", F)]), ("x.send(:a, T)", []),
    ('x.send("by_#{T}")', [("code", R)]), ('x.public_send("#{T}_url")', [("code", R)]), ("socket.send(T)", [("code", R)]),
    ("x.__send__(T)", [("code", F)]), ("method(T)", [("code", F)]), ("Object.const_get(T)", [("code", F)]),
    ("Reports.const_get(T)", [("code", R)]), ("define_method(T)", [("code", F)]), ("require(T)", [("code", F)]),
    ("load(T)", [("code", F)]), ("require_relative(T)", [("code", F)]), ("params.require(T)", []),
    ("T.constantize", [("code", F)]), ("T.classify.safe_constantize", [("code", F)]),
    ('"Reports::#{T}".constantize', [("code", R)]), ('"#{T}Report".classify.constantize', [("code", R)]),
    ('"User".constantize', []),
    # template
    ("render inline: T", [("template", F)]), ("render inline: '<b>'", []), ("ERB.new(T)", [("template", F)]),
    ("ERB.new('a')", []), ("Liquid::Template.parse(T)", [("template", R)]), ("Haml::Engine.new(T)", [("template", F)]),
    ("Slim::Template.new(T)", [("template", F)]), ("erb(T)", []),
    # ldap
    ("Net::LDAP::Filter.construct(T)", [("ldap", F)]), ("Net::LDAP::Filter.eq('a', T)", [("ldap", R)]),
    ("Net::LDAP::Filter.equals('a', T)", []),
    ("ldap.search(filter: T)", [("ldap", F)]), ("index.search(filter: T)", []),
    ("ldap.search(filter: Net::LDAP::Filter.eq('a', T))", [("ldap", R)]),
    # path
    ("File.read(T)", [("path", F)]), ("File.write('a', T)", []), ("File.join('a', T)", []), ("File.basename(T)", []),
    ("File.exist?(T)", []), ("File.expand_path(T)", []), ("File.rename('a', T)", [("path", F)]),
    ("File.chmod(0600, T)", [("path", F)]), ("Dir.glob(T)", [("path", F)]), ("Dir[T]", [("path", F)]),
    ("FileUtils.rm_rf(T)", [("path", F)]), ("FileUtils.cp('a', T)", [("path", F)]), ("Pathname.new(T)", []),
    ("Rails.root.join(T)", []), ("send_file(T)", [("path", F)]), ("send_file '/a', filename: T", []),
    ("send_data(T)", []), ("File.read(params[:f].path)", []), ("File.open(params[:f].tempfile)", []),
    ("File.read(params[:f].original_filename)", [("path", R)]), ("File.read(params[:f])", [("path", F)]),
    ("File.read(request.path)", [("path", F)]), ("YAML.load_file(T)", [("path", F)]),
    ("render file: T", [("path", F)]), ("render template: T", [("path", R)]), ("render T", [("path", R)]),
    ("render partial: T", [("path", R)]), ("render :show", []), ("render json: T", []),
    ("render status: 200, plain: T", []),
    # redirect
    ('redirect_to("/#{T}")', [("redirect", F)]), ('redirect_to("/a/#{T}")', []),
    ('redirect_to("https://example.com#{T}")', [("redirect", F)]), ('redirect_to("https://example.com/#{T}")', []),
    ("redirect_to(T)", [("redirect", F)]), ("redirect(T)", [("redirect", F)]), ("x.redirect_to(T)", []),
    ("redirect_to(params[:u] || '/')", [("redirect", F)]), ('redirect_to("#{params[:u]}/a")', [("redirect", F)]),
    ("redirect_back(fallback_location: T)", [("redirect", F)]), ("redirect_back(fallback_location: '/')", []),
    ('redirect_to("#{BASE}/a?b=#{T}")', [("redirect", R)]), ('redirect_to(root_url + "?q=" + T)', []),
    ('redirect_to("#{things_path}?q=#{T}")', []), ('redirect_to("#{root_path}#{T}")', [("redirect", R)]),
    ("redirect_to thing_path(T)", []), ("redirect_to thing_url(T)", []), ("redirect_to root_url(host: params[:h])", [("redirect", F)]),
    ("redirect_to root_url(host: 'a', q: params[:h])", []), ("redirect_to url_for(params)", [("redirect", F)]),
    ("redirect_to url_for(params[:u])", [("redirect", F)]), ("redirect_to url_for(controller: 'a', id: T)", []),
    ("redirect_to things_url(params.merge(a: 1))", [("redirect", F)]),
    ("redirect_to url_for(a: 1, **params)", [("redirect", F)]), ("redirect_to controller: 'a', id: T", []),
    ("redirect_to host: T", [("redirect", R)]), ("redirect_to({ action: 'a', id: T })", []),
    ("redirect_to '/', notice: T", []), ("redirect_to [:admin, T]", []), ("redirect_to URI.parse(T).path", [("redirect", R)]),
    ("redirect_to(T, allow_other_host: true)", [("redirect", F)]), ("redirect_to params", [("redirect", R)]),
    ("redirect_to params.merge(page: 2)", [("redirect", R)]),
    # ssrf
    ('Net::HTTP.get("https://example.com/#{T}")', [("ssrf", R)]), ("Net::HTTP.get(T)", [("ssrf", F)]),
    ("Net::HTTP.get('example.com', T)", []), ("Net::HTTP.get(URI.parse(T))", [("ssrf", F)]),
    ('Net::HTTP.get(URI("https://example.com/#{T}"))', [("ssrf", R)]), ('HTTParty.get("#{API}/a/#{T}")', [("ssrf", R)]),
    ('HTTParty.get("https://#{T}/a")', [("ssrf", F)]), ("URI.open(T)", [("ssrf", F)]),
    ("URI.parse(T).open", [("ssrf", F)]), ("URI.parse(T)", []), ("OpenURI.open_uri(T)", [("ssrf", F)]),
    ("Faraday.get(T)", [("ssrf", F)]), ("Faraday.new(url: T)", [("ssrf", F)]), ("Faraday.new(T)", [("ssrf", F)]),
    ("HTTParty.post('https://a.test/', body: T)", []), ("HTTParty.get(url, base_uri: T)", [("ssrf", F)]),
    ("RestClient.post(T, {})", [("ssrf", F)]), ("RestClient::Request.execute(method: :get, url: T)", [("ssrf", F)]),
    ("RestClient::Resource.new(T)", [("ssrf", F)]), ("Excon.get(T)", [("ssrf", F)]), ("Typhoeus.get(T)", [("ssrf", F)]),
    ("Typhoeus::Request.new(T)", [("ssrf", F)]), ("HTTP.get(T)", [("ssrf", F)]),
    ("HTTP.headers(a: 1).get(T)", [("ssrf", R)]), ("cache.get(T)", []), ("Faraday.new('a').post('/x', T)", []),
    # deser
    ("Marshal.load(T)", [("deser", F)]), ("Marshal.restore(T)", [("deser", F)]), ("Marshal.dump(T)", []),
    ("Marshal.load(Marshal.dump(T))", []), ("YAML.unsafe_load(T)", [("deser", F)]), ("YAML.safe_load(T)", []),
    ("YAML.load(T)", [("deser", F)]), ("Oj.load(T)", [("deser", R)]), ("Oj.load(T, mode: :object)", [("deser", F)]),
    ("Oj.load(T, mode: :strict)", []), ("Oj.load(T, mode: :compat)", []), ("Oj.load(T, mode: :null)", []),
    ("Oj.load(T, mode: :json)", []), ("Oj.load(T, mode: :rails)", []), ("Oj.load(T, mode: :wab)", []),
    ("Oj.object_load(T)", [("deser", F)]), ("JSON.load(T)", [("deser", R)]), ("JSON.parse(T)", []),
    ("JSON.parse(T, create_additions: true)", [("deser", F)]),
    # html, url, script
    ("T.html_safe", [("html", F)]), ("'<b>'.html_safe", []), ("T.to_json.html_safe", [("html", R)]),
    ("raw(T)", [("html", F)]), ("raw('a')", []), ("x.safe_concat(T)", [("html", F)]),
    ("content_tag(:b, T, escape: false)", [("html", F)]), ("content_tag(:b, T)", []),
    ("tag.div(T, escape: false)", [("html", F)]), ("tag(:br, {a: T}, false, false)", []),
    ("render html: T", [("html", R)]), ("render plain: T", []), ("render plain: T, content_type: 'text/html'", [("html", F)]),
    ("render body: T, content_type: 'text/html'", [("html", F)]), ("render body: T, content_type: 'text/csv'", []),
    ("link_to 'x', T", [("url", F)]), ("link_to T, '/a'", []), ("link_to(T) { 'x' }", [("url", F)]),
    ("link_to 'x', thing_path(T)", []), ('link_to "x", "/a/#{T}"', []), ('link_to "x", "https://a.test/#{T}"', []),
    ('link_to "x", "#{BASE}/#{T}"', [("url", R)]), ("button_to 'x', T", [("url", F)]),
    ("image_tag T", []), ("iframe(T)", [("url", F)]),
    ("render json: x, callback: T", [("script", R)]), ("render json: T, callback: 'f'", []),
    # log
    ("Rails.logger.info(T)", [("log", F)]), ('logger.warn("a #{T}")', [("log", F)]), ("logger.info('a', T)", [("log", F)]),
    ("logger.info { T }", [("log", F)]), ("logger.info(params)", []), ("logger.info({ a: T })", []),
    ("logger.info([T])", []), ('logger.info("got #{params}")', []), ('logger.info("got #{params[:a]}")', [("log", F)]), ("console.info(T)", []), ("Rails.logger.add(1, T)", []),
])
def test_sink_rows(project, src, expected):
    assert sinks(project, src) == expected


@pytest.mark.parametrize("src", ["erb(T)", "haml(T)", "slim(T)", "liquid(T)"])
def test_sinatra_template_strings(project, src):
    assert sinks(project, src, framework="sinatra") == [("template", src.startswith("liquid"))]
    assert sinks(project, src.replace("(T)", "(:index, locals: { a: T })"), framework="sinatra") == []


def test_where_on_self_is_certain_only_in_a_model(project):
    assert sinks(project, "where(T)", cls="User") == [("sql", F)]
    assert sinks(project, "order(T)", cls="User") == [("sql", F)]
    assert sinks(project, "where(T)", cls="Report") == [("sql", R)]
    assert sinks(project, "select(T)", cls="Report") == []


@pytest.mark.parametrize("src,tag,expected", [
    ("x.where(y)", "hash", []), ("User.where(y)", "hash", []), ("User.where(y)", "", [("sql", F)]),
    ("x.where(T)", "relation", [("sql", F)]), ("x.select(T)", "params", []),
])
def test_value_tags_decide_sql(project, src, tag, expected):
    env = {"x": Value({}, tag), "y": Value(TAINT.flows, tag)}
    if tag == "hash" and src.startswith("x."):
        env["x"] = CLEAN
    assert sinks(project, src, env=env) == expected


def test_arrays_built_by_mutation_are_doubtful(project):
    built = Value(TAINT.flows, "array")
    assert sinks(project, "system(y)", env={"y": built}) == [("cmd", R)]
    assert sinks(project, "User.where(y)", env={"y": built}) == [("sql", R)]
    listed = Value(TAINT.flows, "array", fields={"0": Value({}, literal="a = ?"), "1": TAINT})
    assert sinks(project, "User.where(y)", env={"y": listed}) == []
    assert sinks(project, "IO.popen(y)", env={"y": listed}) == []


@pytest.mark.parametrize("src,value,expected", [
    ("redirect_to y", Value(TAINT.flows, "record"), []), ("redirect_to y", Value(TAINT.flows, literal="/a/"), []),
    ("redirect_to y", Value(TAINT.flows, literal="\x00"), [("redirect", R)]),
    ("redirect_to y", TAINT, [("redirect", F)]), ("y.read", Value(TAINT.flows, "pathname"), [("path", F)]),
    ("y.read", TAINT, []), ("open(y)", Value(TAINT.flows, "pathname"), [("path", F)]),
    ("y.get('/a')", Value({}, "http_client"), []), ("y.get(T)", Value({}, "http_client"), [("ssrf", R)]),
])
def test_value_tags_and_prefixes(project, src, value, expected):
    assert sinks(project, src, env={"y": value}) == expected


@pytest.mark.parametrize("rails,expected", [("6.0.3", F), ("6.1.0", R), ("7.1.2", R), (None, R)])
def test_order_and_pluck_depend_on_the_rails_version(project, rails, expected):
    for src in ("User.order(T)", "User.reorder(T)", "User.pluck(T)"):
        assert sinks(project, src, versions=Versions(rails=rails)) == [("sql", expected)]
    assert sinks(project, "User.where(T)", versions=Versions(rails=rails)) == [("sql", F)]


@pytest.mark.parametrize("rails,defaults,expected", [
    ("7.0.4", "7.0", R), ("7.0.4", "6.1", F), ("6.1.0", None, F), ("7.0.4", None, R), (None, None, R),
    (None, "7.1", R), (None, "5.2", F),
])
def test_redirect_depends_on_load_defaults(project, rails, defaults, expected):
    versions = Versions(rails=rails, load_defaults=defaults)
    assert sinks(project, "redirect_to(T)", versions=versions) == [("redirect", expected)]
    assert sinks(project, "redirect_to(T, allow_other_host: true)", versions=versions) == [("redirect", F)]
    assert sinks(project, "redirect(T)", framework="sinatra", versions=versions) == [("redirect", F)]


@pytest.mark.parametrize("psych,ruby,expected", [
    ("4.0.0", "2.7.0", []), ("3.3.0", "3.2.0", [("deser", F)]), (None, "3.1.0", []), (None, "3.0.5", [("deser", F)]),
    (None, None, [("deser", R)]),
])
def test_yaml_load_depends_on_psych_then_ruby(project, psych, ruby, expected):
    assert sinks(project, "YAML.load(T)", versions=Versions(psych=psych, ruby=ruby)) == expected


def test_ruby_4_drops_the_pipe_in_open(project):
    assert sinks(project, "open(T)", versions=Versions(ruby="4.0.0")) == [("path", F)]


def test_psych_version_is_read_from_the_lockfile(tmp_path):
    (tmp_path / "Gemfile.lock").write_text("GEM\n  specs:\n    psych (4.0.1)\n")
    assert RubyProject(tmp_path).build().versions.psych == "4.0.1"


def test_a_resolved_call_matches_only_full_constant_paths(project):
    assert sinks(project, "Runner.execute(T)", resolved=True) == []
    for src in ("system(T)", "IO.popen(T)", "ERB.new(T)", "Marshal.load(T)", "File.read(T)", "HTTP.get(T)"):
        assert sinks(project, src, resolved=True) == ([] if src == "system(T)" else sinks(project, src))
    for src in ("User.where(T)", "open(T)", "redirect_to(T)", "link_to('a', T)", "render(T)", "x.execute(T)"):
        assert sinks(project, src, resolved=True) == []


def test_a_library_constant_the_project_defines_is_doubtful(tmp_path):
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "marshal.rb").write_text("module Marshal\n  def self.load(x)\n  end\nend\n")
    own = RubyProject(tmp_path).build()
    for resolved in (False, True):
        assert sinks(own, "Marshal.load(T)", resolved=resolved) == [("deser", R)]


def test_untainted_arguments_are_never_reported(project):
    for src in ("User.where(a)", "system(b)", "eval(c)", "redirect_to(d)", "File.read(e)", "Marshal.load(f)"):
        assert sinks(project, src) == []
