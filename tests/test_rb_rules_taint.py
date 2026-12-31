"""`rules_taint.py`: taint hits become findings; only a proven chain is certain."""
import pytest

from enumerator import enumerate_target
from languages.ruby._base import engine_for
from languages.ruby.engine import rules_taint
from languages.ruby.engine.project import get_project, reset_cache
from test_rb_entries import BASE, LOCK, controller, routes

SHOW = '  get "posts/show", to: "posts#show"'
PREFIXES = ("RB-INJ", "RB-XSS", "RB-PATH", "RB-REDIR", "RB-SSRF", "RB-DESER", "RB-LOG", "RB-CONSUME")


def write(tmp_path, files, fws=("rails",)):
    base = {"Gemfile.lock": "GEM\n  specs:\n" + "".join(f"    {LOCK[f]}\n" for f in fws), **BASE}
    if "rails" not in fws:
        del base["app/controllers/application_controller.rb"]
    for rel, body in {**base, **files}.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(body, encoding="utf-8")


def engine(tmp_path, files, fws=("rails",)):
    write(tmp_path, files, fws)
    reset_cache()
    return engine_for(get_project(tmp_path), fws[0])


def taint_of(eng):
    found = [f for fs in eng.findings.values() for f in fs] + eng.routeless
    return sorted((f for f in found if f.check_id.startswith(PREFIXES)), key=lambda f: (f.file, f.line, f.check_id))


def rails(tmp_path, body, files=None, route=SHOW, **kw):
    return taint_of(engine(tmp_path, {"config/routes.rb": routes(route),
                                      "app/controllers/posts_controller.rb": controller(body, **kw), **(files or {})}))


def app(tmp_path, body, fws="sinatra"):
    head = "class Api < Grape::API\n" if fws == "grape" else "class Web < Sinatra::Base\n"
    name = "api.rb" if fws == "grape" else "web.rb"
    return taint_of(engine(tmp_path, {name: head + body + "\nend\n"}, (fws,)))


def verdicts(found):
    return [(f.check_id, f.confidence) for f in found]


# -- the table --------------------------------------------------------------------------------------------------------

KINDS = [
    ('    Post.where("a = #{params[:q]}")', "RB-INJ-001", "high"),
    ('    system("ls #{params[:q]}")', "RB-INJ-002", "high"),
    ("    eval(params[:q])", "RB-INJ-003", "high"),
    ("    render inline: params[:q]", "RB-INJ-004", "high"),
    ('    Net::LDAP::Filter.construct("(uid=#{params[:q]})")', "RB-INJ-005", "high"),
    ("    render html: params[:q].html_safe", "RB-XSS-001", "high"),
    ('    link_to "x", params[:q]', "RB-XSS-002", "medium"),
    ('    render json: {}, callback: params[:q]', "RB-XSS-004", "medium"),
    ("    File.read(params[:q])", "RB-PATH-001", "high"),
    ("    redirect_to params[:q], allow_other_host: true", "RB-REDIR-001", "medium"),
    ("    Net::HTTP.get(URI(params[:q]))", "RB-SSRF-001", "high"),
    ("    Marshal.load(params[:q])", "RB-DESER-001", "high"),
    ('    Rails.logger.info("q #{params[:q]}")', "RB-LOG-003", "low"),
]


@pytest.mark.parametrize("line, rule, severity", KINDS, ids=[k[1] for k in KINDS])
def test_each_sink_kind_has_its_rule(tmp_path, line, rule, severity):
    (f,) = rails(tmp_path, line)
    assert (f.check_id, f.severity, f.line) == (rule, severity, 4)
    assert f.route is not None and f.route.path == "/posts/show"
    assert "posts_controller.rb:4" in f.description and "params" in f.description


def test_the_kind_table_is_complete():
    from languages.ruby.engine.taint_tables import SINK_KINDS
    assert set(rules_taint.RULE_FOR_KIND) == set(SINK_KINDS)


CERTAIN = ['    Post.where("a = #{params[:q]}")', '    system("ls #{params[:q]}")', "    eval(params[:q])",
           "    File.read(params[:q])", "    Net::HTTP.get(URI(params[:q]))",
           '    Post.where("a = #{request.headers["X-Name"]}")', '    Post.where("a = #{cookies[:a]}")',
           "    Marshal.load(request.body.read)"]


@pytest.mark.parametrize("line", CERTAIN)
def test_a_raw_request_value_at_a_known_sink_is_certain(tmp_path, line):
    found = rails(tmp_path, line, files={"Gemfile.lock": "GEM\n  specs:\n    rails (7.1.0)\n"})
    assert [f.confidence for f in found] == [None], line


def test_external_data_is_consume_and_review(tmp_path):
    body = '    r = HTTParty.get("https://example.com/a").body\n    Post.where("a = #{r}")'
    assert verdicts(rails(tmp_path, body)) == [("RB-CONSUME-001", "REVIEW")]
    assert rails(tmp_path, '    r = HTTParty.get("https://example.com/a").body\n    File.read(r)') == []


def test_stored_data_is_review(tmp_path):
    body = '    post = Post.find(params[:id])\n    system("ls #{post.name}")'
    assert verdicts(rails(tmp_path, body)) == [("RB-INJ-002", "REVIEW")]


# -- never reported ---------------------------------------------------------------------------------------------------

HARMLESS = [
    '    Post.where("a = #{params[:q].to_i}")',
    '    Post.where("a = #{Integer(params[:q])}")',
    '    Post.where(a: params[:q])',
    '    Post.where("a = ?", params[:q])',
    '    Post.order(%w[a b].include?(params[:s]) ? params[:s] : "a")',
    '    Post.order({ "a" => "a asc" }.fetch(params[:s], "a asc"))',
    '    redirect_to url_from(params[:back]) || "/"',
    '    redirect_to params.permit(:page).merge(only_path: true)',
    '    redirect_to url_for(params.permit(:page).merge(only_path: true))',
    '    redirect_to post_path(params[:id])',
    '    send_file Rails.root.join("files", File.basename(params[:f]))',
    '    send_file "#{Rails.root}/files/#{File.basename(params[:f])}"',
    '    system("ls", "/srv")',
    '    system("ls", params[:q])',
]


@pytest.mark.parametrize("line", HARMLESS)
def test_harmless_look_alikes_are_not_reported(tmp_path, line):
    assert rails(tmp_path, line, route=SHOW + "\n  resources :posts") == [], line


def test_a_numeric_route_constraint(tmp_path):
    body = '    Post.where("id = #{params[:id]}")'
    route = '  get "posts/:id", to: "posts#show", constraints: { id: /\\d+/ }'
    assert rails(tmp_path, body, route=route) == []


def test_a_grape_typed_or_listed_param_is_not_reported(tmp_path):
    for declared in ("type: Integer", "type: Array[Integer]", "type: String, values: %w[a b]", "values: %w[a b]"):
        body = (f"  params do\n    requires :s, {declared}\n  end\n  get '/x' do\n"
                '    system("ls #{params[:s]}")\n  end')
        assert app(tmp_path, body, "grape") == [], declared


def test_a_grape_values_proc_is_not_read_so_review(tmp_path):
    body = ("  params do\n    requires :s, type: String, values: ->(v) { true }\n  end\n  get '/x' do\n"
            '    system("ls #{params[:s]}")\n  end')
    assert verdicts(app(tmp_path, body, "grape")) == [("RB-INJ-002", "REVIEW")]


# -- what stops a finding being certain --------------------------------------------------------------------------------

SINK = '    system("ls #{params[:q]}")'
DOUBTFUL = {
    "signed cookie": '    system("ls #{cookies.signed[:q]}")',
    "encrypted cookie": '    system("ls #{cookies.encrypted[:q]}")',
    "unknown call between": '    system("ls #{Cleaner.run(params[:q])}")',
    "filtered": '    system("ls #{params[:q].gsub(";", "")}")',
    "condition around": '    if params[:q].length < 5\n' + SINK + "\n    end",
    "early exit": "    return head(:bad_request) if params[:q].include?(\";\")\n" + SINK,
    "exit on a regex": "    raise ArgumentError unless params[:q] =~ /^a+$/\n" + SINK,
    "a key of the value": '    return head(:x) if params[:q][:a] == "b"\n' + SINK,
    "condition that does not exit": '    @ok = false if params[:q].include?(";")\n    return unless @ok\n' + SINK,
    "a bare check of another name": "    reject_bad_input(params[:q])\n" + SINK,
    "an object check": "    Rules.new.confirm!(params[:q])\n" + SINK,
    "params rewritten": '    params[:q] = params[:q].to_s.delete(";")\n' + SINK,
    "predicate of the class": "    return head(:x) unless params[:q] =~ /a/ ? true : false\n" + SINK,
    "stored test result": "    ok = params[:q] =~ /a/\n    return head(:x) unless ok\n" + SINK,
    "answer of an unknown call": "    ok = Guard.ok?(params[:q])\n    return head(:x) unless ok\n" + SINK,
    "exception that leaves": ("    begin\n      d = Date.parse(params[:q])\n    rescue ArgumentError\n"
                              "      return head(:x)\n    end\n" + SINK),
    "rescue modifier": "    Date.parse(params[:q]) rescue return\n" + SINK,
    "parse for its error": "    URI.parse(params[:q])\n" + SINK,
    "params handed on": "    Cleanup.new(params).run\n" + SINK,
}


@pytest.mark.parametrize("name", sorted(DOUBTFUL))
def test_any_doubt_is_review(tmp_path, name):
    found = [f for f in rails(tmp_path, DOUBTFUL[name]) if f.check_id == "RB-INJ-002"]
    assert [f.confidence for f in found] == ["REVIEW"], name


def test_a_private_predicate(tmp_path):
    found = rails(tmp_path, "    return head(:x) unless ok_q?\n" + SINK,
                  extra="  def ok_q?\n    params[:q] =~ /a/\n  end")
    assert verdicts(found) == [("RB-INJ-002", "REVIEW")]


def test_file_join_is_understood(tmp_path):
    assert verdicts(rails(tmp_path, '    File.read(File.join("a", params[:f]))')) == [("RB-PATH-001", None)]
    assert rails(tmp_path, '    File.read(File.join("a", File.basename(params[:f])))') == []


def test_an_upload_name_is_not_certain_in_a_path(tmp_path):
    for body in ('    File.read(params[:f].original_filename)',
                 '    n = params[:f].original_filename\n    File.read("files/#{n}")'):
        assert verdicts(rails(tmp_path, body)) == [("RB-PATH-001", "REVIEW")], body


def test_a_presence_test_is_no_doubt(tmp_path):
    body = "    return head(:bad_request) unless params[:q].present?\n" + SINK
    assert verdicts(rails(tmp_path, body)) == [("RB-INJ-002", None)]


def test_logging_the_value_first_is_no_doubt(tmp_path):
    body = "    Rails.logger.info(params[:q].inspect)\n" + SINK
    assert verdicts(rails(tmp_path, body)) == [("RB-INJ-002", None)]


def test_a_check_in_a_callback_reaches_the_action(tmp_path):
    found = rails(tmp_path, SINK, head="  before_action :check",
                  extra='  private\n  def check\n    head(:bad_request) and return if params[:q].include?(";")\n  end')
    assert verdicts(found) == [("RB-INJ-002", "REVIEW")]


def test_a_callback_that_is_not_in_the_project(tmp_path):
    assert verdicts(rails(tmp_path, SINK, head="  before_action :scrub_input")) == [("RB-INJ-002", "REVIEW")]
    assert verdicts(rails(tmp_path, SINK, head="  before_action :authenticate_user!")) == [("RB-INJ-002", None)]


def test_a_conditional_callback(tmp_path):
    found = rails(tmp_path, "    1", head="  before_action :run, if: :debug?",
                  extra="  private\n  def run\n" + SINK + "\n  end")
    assert verdicts(found) == [("RB-INJ-002", "REVIEW")]
    found = rails(tmp_path, '    system("ls #{@q}")', head="  before_action :load, if: :debug?",
                  extra="  private\n  def load\n    @q = params[:q]\n  end")
    assert verdicts(found) == [("RB-INJ-002", "REVIEW")]


def test_a_route_constraint_that_reads_the_request(tmp_path):
    route = ('  get "posts/show", to: "posts#show", constraints: ->(r) { r.params[:q] == "a" }')
    assert verdicts(rails(tmp_path, SINK, route=route)) == [("RB-INJ-002", "REVIEW")]
    route = '  get "posts/:q", to: "posts#show", constraints: { q: /[a-z.]+/ }'
    assert verdicts(rails(tmp_path, SINK, route=route)) == [("RB-INJ-002", "REVIEW")]


def test_code_no_route_reaches_is_review(tmp_path):
    files = {"app/controllers/other_controller.rb":
             "class OtherController < ApplicationController\n  def run\n" + SINK + "\n  end\nend\n"}
    (f,) = rails(tmp_path, "    1", files)
    assert (f.confidence, f.route) == ("REVIEW", None)
    assert "no route reaches" in f.description


def test_safe_keys_are_doubted_when_params_is_handed_on(tmp_path):
    route = '  get "posts/:id", to: "posts#show", constraints: { id: /\\d+/ }'
    body = '    Loader.new(params).call\n    Post.where("id = #{params[:id]}")'
    files = {"app/services/loader.rb": "class Loader\n  def initialize(p)\n    @p = p\n  end\n"
                                       "  def call\n    @p[:id] = @p[:raw]\n  end\nend\n"}
    assert verdicts(rails(tmp_path, body, files, route=route)) == [("RB-INJ-001", "REVIEW")]
    body = '    Post.where("id = #{params[:id]}")'
    assert rails(tmp_path, body, files, route=route) == []


# -- one finding per sink ----------------------------------------------------------------------------------------------

def test_one_finding_per_sink_names_a_few_routes(tmp_path):
    route = "\n".join(f'  get "posts/a{i}", to: "posts#show"' for i in range(6))
    (f,) = rails(tmp_path, SINK, route=route)
    assert f.route.path == "/posts/a0"
    assert "GET /posts/a1" in f.description and "3 more" in f.description and "/posts/a5" not in f.description


def test_a_certain_flow_wins_over_a_doubtful_one(tmp_path):
    body = "    x = params[:a]\n    x = Cleaner.run(params[:b]) if params[:c]\n" '    system("ls #{x}")'
    (f,) = rails(tmp_path, body)
    assert f.confidence is None and "params[:a]" in f.description


def test_the_unprotected_route_is_named_first(tmp_path):
    files = {"app/controllers/admin_controller.rb":
             "class AdminController < ApplicationController\n  http_basic_authenticate_with name: 'a', password: 'b'\n"
             "  def run\n    Tool.go(params[:q])\n  end\nend\n",
             "app/controllers/open_controller.rb":
             "class OpenController < ApplicationController\n  def run\n    Tool.go(params[:q])\n  end\nend\n",
             "app/services/tool.rb": 'class Tool\n  def self.go(q)\n    system("ls #{q}")\n  end\nend\n'}
    found = rails(tmp_path, "    1", files, route='  get "a", to: "admin#run"\n  get "b", to: "open#run"')
    assert [(f.route.path, f.confidence) for f in found] == [("/b", None)]
    assert "tool.rb:3" in found[0].description


def test_no_literal_from_the_code_is_in_the_text(tmp_path):
    body = '    key = "hunter2-not-real"\n    system("tool --pass hunter2-not-real #{params[:q]} #{key}")'
    (f,) = rails(tmp_path, body)
    assert "hunter2" not in f.description + f.title


def test_two_runs_give_the_same_findings(tmp_path):
    body = '    system("ls #{params[:q]} #{params[:b]}")\n    File.read(params[:p])'
    one = [(f.check_id, f.line, f.description, f.confidence) for f in rails(tmp_path, body)]
    two = [(f.check_id, f.line, f.description, f.confidence) for f in rails(tmp_path, body)]
    assert one == two and len(one) == 2


def test_a_forced_framework_still_reports_the_flow(tmp_path):
    write(tmp_path, {"web.rb": "class Web < Sinatra::Base\n  get '/x' do\n    system(\"ls #{params[:q]}\")\n  end\nend\n",
                     "config/routes.rb": routes("")}, ("rails", "sinatra"))
    results = enumerate_target(tmp_path, force_language="ruby", force_framework="rails")
    found = [f for r in results for f in r.findings if f.check_id == "RB-INJ-002"]
    assert [(f.route, f.confidence) for f in found] == [(None, None)]


def test_a_failed_rule_keeps_the_other_findings_and_says_so(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("x")

    monkeypatch.setattr(rules_taint, "taint_findings", boom)
    eng = engine(tmp_path, {"config/routes.rb": routes(SHOW),
                            "app/controllers/posts_controller.rb": controller(SINK)})
    assert taint_of(eng) == []
    assert any(f.check_id.startswith(("AUTH", "RB-AUTH")) for fs in eng.findings.values() for f in fs)
    assert any("no injection" in reason for _, _, reason in eng.gaps)


def test_a_failed_run_names_the_route(tmp_path, monkeypatch):
    from languages.ruby.engine import entries

    def boom(*a, **k):
        raise RuntimeError("x")

    monkeypatch.setattr(entries._Chain, "go", boom)
    eng = engine(tmp_path, {"config/routes.rb": routes(SHOW),
                            "app/controllers/posts_controller.rb": controller(SINK)})
    assert any("GET /posts/show" in reason and "not checked" in reason for _, _, reason in eng.gaps)


# -- Sinatra response bodies -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("body", [
    "    \"<p>#{params[:q]}</p>\"", "    params[:q]", "    '<p>' + params[:q]", "    return params[:q]",
    "    halt 200, params[:q]", "    body params[:q]\n    nil", "    if true\n      params[:q]\n    end"])
def test_a_sinatra_response_body_is_html(tmp_path, body):
    found = app(tmp_path, f"  get '/x' do\n{body}\n  end")
    assert [f.check_id for f in found] == ["RB-XSS-001"], body


def test_a_plain_sinatra_body_is_certain(tmp_path):
    assert verdicts(app(tmp_path, "  get '/x' do\n    \"<p>#{params[:q]}</p>\"\n  end")) == [("RB-XSS-001", None)]


@pytest.mark.parametrize("body", [
    "    params[:q].to_json", "    { q: params[:q] }.to_json", "    json(q: params[:q])", "    erb :x, locals: { q: params[:q] }",
    "    content_type :json\n    params[:q]", "    content_type 'text/plain'\n    \"#{params[:q]}\"",
    "    \"<p>#{h(params[:q])}</p>\"", "    \"<p>#{params[:q].to_i}</p>\"", "    JSON.generate(q: params[:q])",
    "    x = params[:q]\n    'ok'"])
def test_bodies_that_are_not_html(tmp_path, body):
    assert app(tmp_path, f"  get '/x' do\n{body}\n  end") == [], body


def test_a_content_type_before_every_route(tmp_path):
    assert app(tmp_path, "  before do\n    content_type :json\n  end\n  get '/x' do\n    params[:q]\n  end") == []


def test_a_conditional_content_type_is_review(tmp_path):
    body = "  get '/x' do\n    content_type :json if params[:f]\n    \"#{params[:q]}\"\n  end"
    assert verdicts(app(tmp_path, body)) == [("RB-XSS-001", "REVIEW")]


def test_a_grape_body_is_not_html(tmp_path):
    assert app(tmp_path, "  get '/x' do\n    params[:q]\n  end", "grape") == []


# -- OWASP tags --------------------------------------------------------------------------------------------------------

def test_owasp_tags_follow_the_api_surface(tmp_path):
    body = '    system("ls #{params[:q]}")\n    Net::HTTP.get(URI(params[:u]))'
    write(tmp_path, {"config/routes.rb": routes(SHOW), "app/controllers/posts_controller.rb": controller(body)})
    found = {f.check_id: f.owasp for r in enumerate_target(tmp_path, force_language="ruby") for f in r.findings
             if f.check_id in ("RB-INJ-002", "RB-SSRF-001")}
    assert found["RB-INJ-002"]["2025"].startswith("A05") and "api2023" not in found["RB-INJ-002"]
    assert found["RB-SSRF-001"]["api2023"].startswith("API7")


def test_owasp_tags_on_grape(tmp_path):
    write(tmp_path, {"api.rb": "class Api < Grape::API\n  get '/x' do\n    system(\"ls #{params[:q]}\")\n  end\nend\n"},
          ("grape",))
    (f,) = [f for r in enumerate_target(tmp_path, force_language="ruby") for f in r.findings if f.check_id == "RB-INJ-002"]
    assert f.owasp["api2023"].startswith("API8")
