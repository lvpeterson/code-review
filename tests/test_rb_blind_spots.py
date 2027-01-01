"""Forms the request flow once passed over in silence, or called certain without proof. Each has its look-alike."""
import time

import pytest

from test_rb_rules_taint import app, engine, rails, taint_of
from languages.ruby.engine.project import get_project
from test_rb_entries import controller, routes

SQL, CMD, XSS = "RB-INJ-001", "RB-INJ-002", "RB-XSS-001"


def of(found, rule):
    return [f.confidence for f in found if f.check_id == rule]


def model(body, name="Post", sup="ApplicationRecord"):
    return {f"app/models/{name.lower()}.rb": f"class {name} < {sup}\n{body}\nend\n"}


def gaps_of(root):
    return [g.reason for g in get_project(root).gaps]


# -- B1: scopes -------------------------------------------------------------------------------------------------------

SCOPES = [
    "  scope :named, ->(n) { where(\"name = '#{n}'\") }",
    "  scope :named, lambda { |n| where(\"name = '#{n}'\") }",
    "  scope :named, proc { |n| where(\"name = '#{n}'\") }",
    "  scope :named, ->(n) do\n    where(\"name = '#{n}'\")\n  end",
    "  scope :named, ->(n) { where(\"name = '#{n}'\") if n.present? }",
    "  scope :live, -> { where(live: true) }\n  scope :named, ->(n) { live.where(\"name = '#{n}'\") }",
    "  scope :raw, ->(n) { where(\"name = '#{n}'\") }\n  scope :named, ->(n) { where(live: true).raw(n) }",
]


@pytest.mark.parametrize("body", SCOPES)
def test_a_scope_body_is_read_with_its_parameters(tmp_path, body):
    assert of(rails(tmp_path, "    Post.named(params[:q])", files=model(body)), SQL) == [None], body


def test_a_scope_in_a_concern_and_chained_on_another(tmp_path):
    files = {**model("  include Named"),
             "app/models/concerns/named.rb":
                 "module Named\n  extend ActiveSupport::Concern\n  included do\n"
                 "    scope :named, ->(n) { where(\"name = '#{n}'\") }\n  end\nend\n"}
    assert of(rails(tmp_path, "    Post.all.named(params[:q])", files=files), SQL)
    assert of(rails(tmp_path / "b", "    Post.named(params[:q])", files=files), SQL) == [None]


def test_a_scope_with_placeholders_is_quiet(tmp_path):
    files = model('  scope :named, ->(n) { where("name = ?", n) }')
    assert of(rails(tmp_path, "    Post.named(params[:q])", files=files), SQL) == []


# -- class methods on a relation or association ------------------------------------------------------------------------

SEARCH = "  def self.search(q)\n    where(\"name = '#{q}'\")\n  end"


@pytest.mark.parametrize("line", [
    "    Post.where(live: true).search(params[:q])",
    "    Post.published.search(params[:q])",
    "    current_user.posts.search(params[:q])",
    "    posts = Post.order(:id)\n    posts.search(params[:q])",
    "    Post.find(1).comments.search(params[:q])",
])
def test_a_class_method_called_on_a_relation_is_followed(tmp_path, line):
    files = model("  scope :published, -> { where(live: true) }\n" + SEARCH)
    eng = engine(tmp_path, {"config/routes.rb": routes('  get "posts/show", to: "posts#show"'),
                            "app/controllers/posts_controller.rb": controller(line), **files})
    assert of(taint_of(eng), SQL), line
    assert not any("no entry point" in g for g in gaps_of(tmp_path)), line


def test_a_name_many_models_define_is_named_in_a_note(tmp_path):
    files = {}
    for i in range(12):
        files.update(model(SEARCH, name=f"Thing{i}"))
    eng = engine(tmp_path, {"config/routes.rb": routes('  get "posts/show", to: "posts#show"'),
                            "app/controllers/posts_controller.rb":
                                controller("    current_user.things.search(params[:q])"), **files})
    gaps = gaps_of(tmp_path)
    assert any("search" in g and "posts_controller" not in g for g in gaps) or any("search" in g for g in gaps)
    assert not any("no entry point" in g for g in gaps)


def test_a_method_on_request_data_is_no_model_method(tmp_path):
    assert of(rails(tmp_path, "    params[:q].search(params[:q])", files=model(SEARCH)), SQL) == []


def test_a_method_called_on_a_record_of_an_unknown_model_is_followed(tmp_path):
    files = model("  def export(f)\n    system(\"tar #{f}\")\n  end")
    body = "    doc = current_user.things.find(1)\n    doc.export(params[:q])"
    assert of(rails(tmp_path, body, files=files), CMD)


# -- B2: a swallowed raise ----------------------------------------------------------------------------------------------

CHECK = ("  private\n  def check!(x)\n    raise ArgumentError unless %w[a b].include?(x)\n  end")


@pytest.mark.parametrize("body", [
    "    begin\n      check!(params[:q])\n    rescue ArgumentError => e\n      flash[:error] = e.message\n    end\n"
    "    system(\"ls #{params[:q]}\")",
    "    check!(params[:q]) rescue nil\n    system(\"ls #{params[:q]}\")",
    "    begin\n      check!(params[:q])\n    rescue ArgumentError\n      system(\"ls #{params[:q]}\")\n    end",
    "    begin\n      check!(params[:q])\n    ensure\n      system(\"ls #{params[:q]}\")\n    end",
    "    key = Integer(params[:q]) rescue params[:q]\n    system(\"ls #{key}\")",
    "    begin\n      Integer(params[:q])\n    rescue ArgumentError\n      system(\"ls #{params[:q]}\")\n    end",
    "    begin\n      Integer(params[:q])\n    rescue ArgumentError\n    end\n    system(\"ls #{params[:q]}\")",
])
def test_a_check_whose_raise_is_swallowed_is_no_check(tmp_path, body):
    assert of(rails(tmp_path, body, extra=CHECK), CMD), body


@pytest.mark.parametrize("body", [
    "    check!(params[:q])\n    system(\"ls #{params[:q]}\")",
    "    begin\n      check!(params[:q])\n    rescue ArgumentError\n      return head(400)\n    end\n"
    "    system(\"ls #{params[:q]}\")",
    "    begin\n      check!(params[:q])\n      system(\"ls #{params[:q]}\")\n    rescue ArgumentError\n    end",
])
def test_a_check_that_has_passed_holds(tmp_path, body):
    assert of(rails(tmp_path, body, extra=CHECK), CMD) == [], body


# -- B3: raw database clients ------------------------------------------------------------------------------------------

def sinatra(tmp_path, head, line, gem="sequel (5.0.0)"):
    files = {"web.rb": f"{head}\nclass Web < Sinatra::Base\n  get('/a') do\n    {line}\n    'ok'\n  end\nend\n",
             "Gemfile.lock": f"GEM\n  specs:\n    sinatra (4.0.0)\n    {gem}\n"}
    return taint_of(engine(tmp_path, files, ("sinatra",)))


@pytest.mark.parametrize("head, line, gem", [
    ("DB = Sequel.connect(ENV['U'])", 'DB.fetch("select * from x where a = #{params[:q]}").all', "sequel (5.0.0)"),
    ("DB = Sequel.sqlite", 'DB["select * from x where a = #{params[:q]}"].all', "sequel (5.0.0)"),
    ("DB = Sequel.sqlite", 'DB.run("delete from x where a = #{params[:q]}")', "sequel (5.0.0)"),
    ("DB = Sequel.sqlite", 'DB.execute("delete from x where a = #{params[:q]}")', "sequel (5.0.0)"),
    ("DB = Sequel.sqlite", 'DB[:x].with_sql("select #{params[:q]}").all', "sequel (5.0.0)"),
    ("PG_LINK = PG.connect", 'PG_LINK.exec("select #{params[:q]}")', "pg (1.5.0)"),
    ("", 'conn.exec_params("select #{params[:q]}", [])', "pg (1.5.0)"),
    ("", 'conn.async_exec("select #{params[:q]}")', "pg (1.5.0)"),
    ("", 'conn.prepare("s1", "select #{params[:q]}")', "pg (1.5.0)"),
    ("", 'client.query("select #{params[:q]}")', "mysql2 (0.5.0)"),
    ("", 'client.prepare("select #{params[:q]}")', "mysql2 (0.5.0)"),
    ("STORE = SQLite3::Database.new('x')", 'STORE.execute("select #{params[:q]}")', "sqlite3 (1.7.0)"),
    ("", 'db.query("select #{params[:q]}")', "sqlite3 (1.7.0)"),
])
def test_raw_sql_through_a_database_client_is_review(tmp_path, head, line, gem):
    assert of(sinatra(tmp_path, head, line, gem), SQL) == ["REVIEW"], line


def test_a_sequel_literal_is_sql(tmp_path):
    line = 'DB[:x].where(Sequel.lit("a = #{params[:q]}")).all'
    assert of(sinatra(tmp_path, "DB = Sequel.sqlite", line), SQL)


@pytest.mark.parametrize("head, line, gem", [
    ("", 'search.query("select #{params[:q]}")', "pg (1.5.0)"),
    ("", 'client.query("select #{params[:q]}")', "rack (3.0.0)"),
    ("DB = Sequel.sqlite", 'DB[:x].where(a: params[:q]).all', "sequel (5.0.0)"),
    ("", 'conn.exec_params("select $1", [params[:q]])', "pg (1.5.0)"),
])
def test_what_is_no_raw_sql(tmp_path, head, line, gem):
    assert of(sinatra(tmp_path, head, line, gem), SQL) == [], line


# -- cheap sinks -------------------------------------------------------------------------------------------------------

CHEAP = [
    ("    head 302, location: params[:q]", "RB-REDIR-001"),
    ('    response.headers["Location"] = params[:q]', "RB-REDIR-001"),
    ('    headers["Location"] = params[:q]', "RB-REDIR-001"),
    ("    self.response_body = params[:q]", XSS),
    ('    PTY.spawn("ls #{params[:q]}")', CMD),
    ("    CSV.foreach(params[:q]) { |r| r }", "RB-PATH-001"),
    ("    CSV.open(params[:q])", "RB-PATH-001"),
    ("    CSV.read(params[:q])", "RB-PATH-001"),
    ("    Post.sum(params[:q])", SQL),
    ("    Post.where(a: 1).average(params[:q])", SQL),
    ('    Post.maximum("#{params[:q]}")', SQL),
    ("    Fetcher.get(params[:q])", "RB-SSRF-001"),
]


@pytest.mark.parametrize("line, rule", CHEAP)
def test_a_sink_that_was_silent_is_review(tmp_path, line, rule):
    files = {"app/lib/fetcher.rb": "class Fetcher\n  include HTTParty\nend\n"}
    assert of(rails(tmp_path, line, files=files), rule) == ["REVIEW"], line


def test_a_verb_inside_a_class_with_httparty(tmp_path):
    files = {"app/lib/fetcher.rb":
             "class Fetcher\n  include HTTParty\n  def self.load(u)\n    get(u)\n  end\nend\n"}
    assert of(rails(tmp_path, "    Fetcher.load(params[:q])", files=files), "RB-SSRF-001") == ["REVIEW"]


@pytest.mark.parametrize("line", [
    "    head 302, location: posts_path", '    response.headers["X-Name"] = params[:q]',
    "    [1, 2].sum(params[:q].to_i)", "    Post.sum(:views)", "    Other.get(params[:q])",
])
def test_the_look_alikes_are_quiet(tmp_path, line):
    files = {"app/lib/other.rb": "class Other\n  def self.get(x)\n    1\n  end\nend\n"}
    assert rails(tmp_path, line, files=files) == [], line


# -- values passed on by context, Current and the session ---------------------------------------------------------------

def test_an_interactor_reads_what_it_was_called_with(tmp_path):
    files = {"app/interactors/run.rb":
             "class Run\n  include Interactor\n  def call\n    system(\"ls #{context.dir}\")\n  end\nend\n"}
    assert of(rails(tmp_path, "    Run.call(dir: params[:q])", files=files), CMD) == ["REVIEW"]
    assert of(rails(tmp_path / "b", "    Run.call(dir: 'x')", files=files), CMD) == []


@pytest.mark.parametrize("write, read", [
    ("Current.q = params[:q]", "Current.q"), ("session[:q] = params[:q]", "session[:q]"),
])
def test_a_plain_round_trip_is_review(tmp_path, write, read):
    other = f"  def other\n    system(\"ls #{{{read}}}\")\n  end"
    files = {"app/controllers/posts_controller.rb": controller(f"    {write}", extra=other),
             "config/routes.rb": routes('  get "posts/show", to: "posts#show"\n  get "posts/other", to: "posts#other"')}
    assert of(taint_of(engine(tmp_path, files)), CMD) == ["REVIEW"]
    files["app/controllers/posts_controller.rb"] = controller(f"    {write.split('=')[0]}= 'x'", extra=other)
    assert of(taint_of(engine(tmp_path / "b", files)), CMD) == []


def test_an_indirect_round_trip_is_a_note(tmp_path):
    files = {"app/controllers/posts_controller.rb": controller("    q = params[:q]\n    session[:q] = q"),
             "config/routes.rb": routes('  get "posts/show", to: "posts#show"')}
    engine(tmp_path, files)
    assert any("session" in g for g in gaps_of(tmp_path))


# -- B4: what Grape validates -------------------------------------------------------------------------------------------

def grape(tmp_path, declared, use="params[:sort]", head='  SORTS = %w[a b].freeze'):
    body = f"{head}\n  params do\n    {declared}\n  end\n  get('/a') {{ system(\"ls #{{{use}}}\") }}"
    return of(app(tmp_path, body, "grape"), CMD)


@pytest.mark.parametrize("declared", [
    "optional :sort, type: String, values: SORTS", "optional :sort, type: String, values: %w[a b].freeze",
    "optional :sort, type: String, values: 1..9",
])
def test_a_readable_list_of_values_is_clean(tmp_path, declared):
    assert grape(tmp_path, declared) == [], declared


@pytest.mark.parametrize("declared", [
    "optional :sort, type: String, values: -> { names }", "optional :sort, type: String, values: names",
    "optional :sort, type: String, regexp: /a/", "optional :sort, type: Slug",
])
def test_an_unread_validator_is_review(tmp_path, declared):
    assert grape(tmp_path, declared) == ["REVIEW"], declared


def test_an_anchored_pattern_cleans_all_but_code(tmp_path):
    declared = "optional :sort, type: String, regexp: /\\A\\w+\\z/"
    assert grape(tmp_path, declared) == []
    body = f"  params do\n    {declared}\n  end\n  get('/a') {{ send(params[:sort]) }}"
    assert of(app(tmp_path / "b", body, "grape"), "RB-INJ-003")


def test_nested_typed_params(tmp_path):
    declared = "requires :o, type: Hash do\n      requires :q, type: Integer\n      requires :s, type: String\n    end"
    assert grape(tmp_path, declared, "params[:o][:q]") == []
    assert grape(tmp_path / "b", declared, "params[:o][:s]") != []
    assert grape(tmp_path / "c", "requires :o, type: String", "params[:o]") == [None]
    listed = "requires :o, type: Array do\n      requires :q, type: Integer\n    end"
    assert grape(tmp_path / "d", listed, "params[:o][0][:q]") == ["REVIEW"]


# -- never certain -------------------------------------------------------------------------------------------------------

LS = 'system("ls #{params[:q]}")'


@pytest.mark.parametrize("body", [
    f"    if Rails.env.development?\n      {LS}\n    end", f"    {LS} if Rails.env.test?",
    f"    unless Rails.env.production?\n      {LS}\n    end", f"    if false\n      {LS}\n    end",
    f"    return head(410)\n    {LS}", f"    raise 'no'\n    {LS}",
])
def test_dead_or_development_code_is_review(tmp_path, body):
    assert of(rails(tmp_path, body), CMD) == ["REVIEW"], body


def test_production_code_stays_certain(tmp_path):
    assert of(rails(tmp_path, f"    if Rails.env.production?\n      {LS}\n    end"), CMD) == [None]
    assert of(rails(tmp_path / "b", f"    return head(410) if params[:x]\n    {LS}"), CMD) == [None]


def test_behind_a_callback_that_always_halts(tmp_path):
    for i, halt in enumerate(("head :gone", "redirect_to root_path", "raise 'no'")):
        found = rails(tmp_path / str(i), f"    {LS}", head="  before_action :stop",
                      extra=f"  private\n  def stop\n    {halt}\n  end")
        assert of(found, CMD) == ["REVIEW"], halt
    for i, halt in enumerate(("head :gone if params[:x]", "return if params[:x]\n    head :gone", "@a = 1")):
        found = rails(tmp_path / f"n{i}", f"    {LS}", head="  before_action :stop",
                      extra=f"  private\n  def stop\n    {halt}\n  end")
        assert of(found, CMD) == [None], halt


@pytest.mark.parametrize("line", [
    "    render plain: params[:q].html_safe", "    render json: { a: params[:q].html_safe }",
    "    render body: raw(params[:q])", '    render html: params[:q].html_safe, content_type: "text/plain"',
])
def test_a_body_that_is_not_html_is_no_xss(tmp_path, line):
    assert of(rails(tmp_path, line), XSS) == [], line


def test_an_html_body_still_is(tmp_path):
    assert of(rails(tmp_path, "    render html: params[:q].html_safe"), XSS)


def test_a_sinatra_body_after_another_content_type_is_no_xss(tmp_path):
    body = "  get('/a') do\n    content_type :json\n    params[:q].html_safe\n  end"
    assert of(app(tmp_path, body), XSS) == []


@pytest.mark.parametrize("line", [
    '    system(format("ls %d", params[:n]))', '    system(sprintf("ls %i %.2f", params[:n], params[:m]))',
    '    system("ls %x" % params[:n])', '    system("ls %d %d" % [params[:n], params[:m]])',
])
def test_a_number_format_gives_a_number(tmp_path, line):
    assert of(rails(tmp_path, line), CMD) == [], line


@pytest.mark.parametrize("line", [
    '    system(format("ls %s", params[:n]))', '    system(format("ls %d %s", params[:n], params[:m]))',
    '    system("ls %d %s" % [params[:n], params[:m]])',
])
def test_a_text_format_keeps_the_text(tmp_path, line):
    assert of(rails(tmp_path, line), CMD), line


# -- speed ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("body", [
    "\n".join(f'    system("a #{{params[:k{i}]}}")' for i in range(300)),
    "    s = 'x'\n" + "\n".join(f"    s << params[:k{i}] if params[:c{i}]" for i in range(600)) + "\n    system(s)",
], ids=["300 sinks", "600 appends"])
def test_a_very_long_method_is_scanned_in_time_and_the_cut_is_named(tmp_path, body):
    start = time.monotonic()
    assert of(rails(tmp_path, body), CMD)
    assert time.monotonic() - start < 15       # about 3 s here; the margin is for a busy machine
    assert any("first 120 statements of show" in g for g in gaps_of(tmp_path))
