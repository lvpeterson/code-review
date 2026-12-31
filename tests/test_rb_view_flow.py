"""`view_flow.py`: which template an action renders, with which values, and what reaches its outputs."""
import pytest

from test_rb_entries import controller, gaps, routes
from test_rb_rules_taint import app, engine, taint_of

SHOW = '  get "posts/show", to: "posts#show"'
VIEW = "app/views/posts/show.html.erb"
CTL = "app/controllers/posts_controller.rb"


def site(tmp_path, body, views=None, files=None, route=SHOW, **kw):
    views = {VIEW if k == "show" else f"app/views/{k}": v for k, v in (views or {}).items()}
    eng = engine(tmp_path, {"config/routes.rb": routes(route), CTL: controller(body, **kw), **views, **(files or {})})
    return eng, taint_of(eng)


def found(tmp_path, body, views=None, **kw):
    return site(tmp_path, body, views, **kw)[1]


def short(findings):
    """(rule, certain, template, line)"""
    return sorted((f.check_id, f.confidence is None, f.file.split("app/", 1)[-1], f.line) for f in findings)


def said(eng):
    return [reason for _, _, reason in eng.gaps]


CERTAIN = ("RB-XSS-001", True, "views/posts/show.html.erb", 1)
REVIEW = ("RB-XSS-001", False, "views/posts/show.html.erb", 1)
ASSIGN = "    @q = params[:q]"


# -- the implicit view ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("out", ["<%== @q %>", "<%= raw @q %>", "<%= @q.html_safe %>", '<%= "<b>#{@q}".html_safe %>',
                                 '<div title="<%== @q %>">', "<%== params[:q] %>", "<%== request.params[:q] %>"])
def test_request_data_unescaped_in_a_rendered_view_is_certain(tmp_path, out):
    (f,) = found(tmp_path, ASSIGN, {"show": out})
    assert short([f]) == [CERTAIN]
    assert f.route.path == "/posts/show" and "params" in f.description


@pytest.mark.parametrize("out", [
    "<%= @q %>", '<div title="<%= @q %>">', "<p class='<%= @q %>'><%= params[:q] %></p>", "<%= h @q %>",
    "<%== h @q %>", "<%= raw sanitize(@q) %><%# %>".replace("raw ", ""), "<%== @q.to_i %>",
    '<script>var a = "<%= j @q %>";</script>', "<title><%= t('.x', name: @q) %></title>",
    '<a href="/posts/<%= @q %>">', '<a href="https://h.test/<%= @q %>">', '<a href="<%= root_path %><%= x %>">',
    '<a href="<%= posts_path(q: @q) %>">', '<a href="#<%= @q %>">', '<img src="<%= @q %>">', '<a href="?q=<%= @q %>">',
    "<%= link_to 'x', posts_path(q: @q) %>",
])
def test_escaped_and_harmless_output_is_quiet(tmp_path, out):
    route = '  get "posts/show", to: "posts#show"\n  resources :posts'
    assert found(tmp_path, ASSIGN, {"show": out}, route=route) == []


@pytest.mark.parametrize("out, rule", [
    ('<a href="<%= @q %>">', "RB-XSS-002"),
    ('<a href="<%= "/#{@q}" %>">', "RB-XSS-002"),
    ('<a href="<% if @x %>/p<% end %><%= @q %>">', "RB-XSS-002"),
    ('<iframe src="<%= @q %>">', "RB-XSS-002"),
    ("<a href=<%= @q %>>", "RB-XSS-001"),
    ("<div class=<%= @q %>>", "RB-XSS-001"),
    ("<div class=<%= h @q %>>", "RB-XSS-001"),
    ("<div <%= @q %>>", "RB-XSS-001"),
    ('<iframe srcdoc="<%= @q %>"></iframe>', "RB-XSS-001"),
    ('<script>var a = "<%= @q %>";</script>', "RB-XSS-004"),
    ("<script>var a = <%= h @q %>;</script>", "RB-XSS-004"),
    ('<a onclick="go(\'<%= @q %>\')">', "RB-XSS-004"),
    ('<a href="javascript:go(\'<%= @q %>\')">', "RB-XSS-004"),
    ("<%= javascript_tag do %>var a = '<%= @q %>';<% end %>", "RB-XSS-004"),
])
def test_dangerous_places_are_reported(tmp_path, out, rule):
    got = found(tmp_path, ASSIGN, {"show": out})
    assert rule in [f.check_id for f in got], short(got)
    if rule != "RB-XSS-002":
        assert all(f.confidence == "REVIEW" for f in got), short(got)


def test_a_link_that_is_all_request_data_is_certain(tmp_path):
    assert short(found(tmp_path, ASSIGN, {"show": '<a href="<%= @q %>">'})) == [
        ("RB-XSS-002", False, "views/posts/show.html.erb", 1)]


@pytest.mark.parametrize("out, certain", [
    ("<script>var a = <%== @q %>;</script>", True),
    ("<script>var a = <%= raw @q.to_json %>;</script>", False),       # to_json escapes `<`, `>` and `&`
])
def test_unescaped_output_in_a_script(tmp_path, out, certain):
    assert short(found(tmp_path, ASSIGN, {"show": out})) == [
        ("RB-XSS-004", certain, "views/posts/show.html.erb", 1)]


def test_to_json_with_escaping_switched_off_is_certain(tmp_path):
    off = {"config/initializers/json.rb": "ActiveSupport.escape_html_entities_in_json = false\n"}
    got = found(tmp_path, ASSIGN, {"show": "<script>var a = <%= raw @q.to_json %>;</script>"}, files=off)
    assert short(got) == [("RB-XSS-004", True, "views/posts/show.html.erb", 1)]


def test_stored_data_is_review_and_escaped_stored_data_is_quiet(tmp_path):
    body = "    @post = Post.find(params[:id])"
    got = found(tmp_path, body, {"show": "<%= @post.title %>\n<%= raw @post.body %>\n<%= link_to @post.title, @post %>"})
    assert short(got) == [("RB-XSS-001", False, "views/posts/show.html.erb", 2)]


@pytest.mark.parametrize("fmt", ["json", "text", "csv"])
def test_a_template_that_is_no_page_reports_no_html(tmp_path, fmt):
    assert found(tmp_path, ASSIGN, {f"posts/show.{fmt}.erb": "<%== @q %> <%= raw @q %>"}) == []


def test_a_js_template_is_a_script(tmp_path):
    got = found(tmp_path, ASSIGN, {"posts/show.js.erb": "go('<%= @q %>');\nstop('<%= j @q %>');"})
    assert short(got) == [("RB-XSS-004", False, "views/posts/show.js.erb", 1)]


def test_every_format_variant_is_read(tmp_path):
    got = found(tmp_path, ASSIGN, {"show": "<%== @q %>", "posts/show.js.erb": "<%== @q %>"})
    assert [f[2] for f in short(got)] == ["views/posts/show.html.erb", "views/posts/show.js.erb"]


def test_an_ivar_from_a_callback_reaches_the_view(tmp_path):
    got = found(tmp_path, "    head_only = 1", {"show": "<%== @q %>"}, head="  before_action :load",
                extra="  private\n  def load\n    @q = params[:q]\n  end")
    assert short(got) == [CERTAIN]


@pytest.mark.parametrize("body, views", [
    (ASSIGN + "\n    redirect_to posts_path", 0),
    (ASSIGN + "\n    return redirect_to(posts_path) if params[:x]", 1),
    (ASSIGN + "\n    redirect_to posts_path and return if params[:x]", 1),
    (ASSIGN + "\n    if params[:x]\n      redirect_to posts_path\n    else\n      head :ok\n    end", 0),
    (ASSIGN + "\n    render json: { a: @q }", 0),
    (ASSIGN + "\n    render plain: 'x'", 0),
    (ASSIGN + "\n    head :ok", 0),
    (ASSIGN + "\n    send_data 'x'", 0),
    (ASSIGN + "\n    respond_to do |format|\n      format.json { render json: {} }\n    end", 0),
    (ASSIGN + "\n    respond_to do |format|\n      format.html\n      format.json { render json: {} }\n    end", 1),
    (ASSIGN + "\n    render status: 422", 1),
    (ASSIGN + "\n    render :show if params[:x]", 1),
    (ASSIGN, 1),
])
def test_the_implicit_view_runs_only_when_the_action_may_not_have_answered(tmp_path, body, views):
    got = found(tmp_path, body, {"show": "<%== @q %>"})       # not rendered: the template is only read on its own
    assert len([f for f in got if f.check_id == "RB-XSS-001"]) == views, short(got)


def test_a_view_only_listed_for_json_is_not_certain_as_html(tmp_path):
    body = ASSIGN + "\n    respond_to do |format|\n      format.json\n    end"
    assert short(found(tmp_path, body, {"show": "<%== @q %>"})) == [REVIEW]


# -- render forms -----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("call, path", [
    ("render :other", "posts/other.html.erb"),
    ('render "other"', "posts/other.html.erb"),
    ("render action: :other", "posts/other.html.erb"),
    ('render "shared/other"', "shared/other.html.erb"),
    ('render template: "shared/other"', "shared/other.html.erb"),
    ('render partial: "other"', "posts/_other.html.erb"),
    ('render partial: "shared/other"', "shared/_other.html.erb"),
    ("render(:other, status: 422)", "posts/other.html.erb"),
    ('render_to_string "other"', "posts/other.html.erb"),
])
def test_each_render_form(tmp_path, call, path):
    got = found(tmp_path, ASSIGN + f"\n    {call}", {path: "<%== @q %>"})
    assert short(got) == [("RB-XSS-001", True, "views/" + path, 1)]


@pytest.mark.parametrize("call", [
    "render :other, locals: { a: params[:q] }",
    'render partial: "other", locals: { a: params[:q] }',
])
def test_locals_from_the_controller(tmp_path, call):
    name = "posts/_other.html.erb" if "partial" in call else "posts/other.html.erb"
    got = found(tmp_path, f"    {call}", {name: "<%== a %>\n<%== local_assigns[:a] %>"})
    assert [(f[3], f[1]) for f in short(got)] == [(1, True), (2, True)]


def test_an_inherited_view_folder(tmp_path):
    got = found(tmp_path, ASSIGN, {"application/show.html.erb": "<%== @q %>"})
    assert short(got) == [("RB-XSS-001", True, "views/application/show.html.erb", 1)]


def test_a_template_in_an_engine_and_in_the_app_is_not_certain(tmp_path):
    got = found(tmp_path, ASSIGN, {"show": "<%== @q %>"},
                files={"engines/e/app/views/posts/show.html.erb": "<%== @q %>"})
    assert [f.confidence for f in got] == ["REVIEW", "REVIEW"]


def test_nested_partials_and_their_locals(tmp_path):
    got = found(tmp_path, ASSIGN, {"show": '<%= render "a", x: @q %>', "posts/_a.html.erb": '<%= render "b", y: x %>',
                                   "posts/_b.html.erb": "<%= y %>\n<%== y %>"})
    assert short(got) == [("RB-XSS-001", True, "views/posts/_b.html.erb", 2)]


@pytest.mark.parametrize("call", [
    '<%= render partial: "item", collection: [params[:q]] %>',
    '<%= render partial: "item", collection: [params[:q]], as: :thing %>',
    '<%= render partial: "item", object: params[:q] %>',
    '<%= render "item", item: params[:q] %>',
])
def test_collections_objects_and_as(tmp_path, call):
    name = "thing" if "as:" in call else "item"
    got = found(tmp_path, ASSIGN, {"show": call, "posts/_item.html.erb": f"<%== {name} %>"})
    assert [f[2] for f in short(got)] == ["views/posts/_item.html.erb"]


def test_a_record_and_a_collection_render_their_model_partial(tmp_path):
    body = "    @post = Post.find(params[:id])\n    @posts = Post.where(a: 1)"
    got = found(tmp_path, body, {"show": "<%= render @posts %>\n<%= render @post %>",
                                 "posts/_post.html.erb": "<%== post.body %>"})
    assert short(got) == [("RB-XSS-001", False, "views/posts/_post.html.erb", 1)]
    assert "stored" in got[0].description


def test_a_partial_cycle_is_a_gap(tmp_path):
    eng, got = site(tmp_path, ASSIGN, {"show": '<%= render "a" %>', "posts/_a.html.erb": '<%= render "a" %>\n<%== @q %>'})
    assert [f[3] for f in short(got)] == [2]
    assert any("renders itself" in g for g in said(eng))


def test_layouts_yield_and_content_for(tmp_path):
    views = {"show": "<% content_for :head do %><%== @q %><% end %>\n<% @title = params[:t] %>",
             "layouts/application.html.erb": "<%= yield :head %>\n<%== @title %>\n<%= yield %>"}
    assert short(found(tmp_path, ASSIGN, views)) == [
        ("RB-XSS-001", True, "views/layouts/application.html.erb", 2), CERTAIN]


@pytest.mark.parametrize("head, layout, certain", [
    ('  layout "bare"', "layouts/bare.html.erb", True),
    ("", "layouts/posts.html.erb", True),
    ('  layout "bare", only: :index', "layouts/bare.html.erb", False),
])
def test_the_controller_s_layout(tmp_path, head, layout, certain):
    got = found(tmp_path, ASSIGN, {"show": "x", layout: "<%== @q %>"}, head=head)
    assert short(got) == [("RB-XSS-001", certain, "views/" + layout, 1)]


def test_the_layout_of_the_parent_controller(tmp_path):
    base = "class ApplicationController < ActionController::Base\n  layout 'bare'\nend\n"
    got = found(tmp_path, ASSIGN, {"show": "x", "layouts/bare.html.erb": "<%== @q %>"},
                files={"app/controllers/application_controller.rb": base})
    assert [f[2] for f in short(got)] == ["views/layouts/bare.html.erb"]


@pytest.mark.parametrize("call", ["render :show, layout: false", "render layout: false"])
def test_no_layout(tmp_path, call):
    got = found(tmp_path, ASSIGN + f"\n    {call}", {"show": "x", "layouts/application.html.erb": "<%== params[:z] %>"})
    assert all(f.confidence == "REVIEW" for f in got), short(got)      # read on its own, not on the route


# -- helpers ----------------------------------------------------------------------------------------------------------

def test_helper_methods_and_app_helpers(tmp_path):
    helper = {"app/helpers/posts_helper.rb": "module PostsHelper\n  def bold(x)\n    x.html_safe\n  end\nend\n"}
    got = found(tmp_path, ASSIGN, {"show": "<%= bold(@q) %>\n<%= term %>"}, files=helper,
                head="  helper_method :term", extra="  private\n  def term\n    params[:t].html_safe\n  end")
    assert [(f[2], f[1]) for f in short(got)] == [("controllers/posts_controller.rb", True),
                                                  ("helpers/posts_helper.rb", True)]


def test_two_helpers_with_one_name_are_both_read_and_not_certain(tmp_path):
    one = "module AHelper\n  def fmt(x)\n    x.html_safe\n  end\nend\n"
    two = "module BHelper\n  def fmt(x)\n    system(x)\n  end\nend\n"
    got = found(tmp_path, ASSIGN, {"show": "<%= fmt(@q) %>"},
                files={"app/helpers/a_helper.rb": one, "app/helpers/b_helper.rb": two})
    assert [(f.check_id, f.confidence) for f in got] == [("RB-XSS-001", "REVIEW"), ("RB-INJ-002", "REVIEW")]


def test_a_controller_method_that_is_no_helper_is_not_callable_from_a_view(tmp_path):
    got = found(tmp_path, ASSIGN, {"show": "<%= term(@q) %>"}, extra="  private\n  def term(x)\n    x\n  end")
    assert got == []


def test_a_helper_reads_the_view_s_ivars(tmp_path):
    helper = {"app/helpers/posts_helper.rb": "module PostsHelper\n  def term\n    @q.html_safe\n  end\nend\n"}
    got = found(tmp_path, ASSIGN, {"show": "<%= term %>"}, files=helper)
    assert [f[2] for f in short(got)] == ["helpers/posts_helper.rb"]


# -- components ------------------------------------------------------------------------------------------------------

def test_a_view_component_s_template_sees_its_ivars(tmp_path):
    card = "class CardComponent < ViewComponent::Base\n  def initialize(title:)\n    @title = title\n  end\nend\n"
    got = found(tmp_path, ASSIGN, {"show": "<%= render CardComponent.new(title: @q) %>"}, files={
        "app/components/card_component.rb": card,
        "app/components/card_component.html.erb": "<%= @title %>\n<%== @title %>"})
    assert short(got) == [("RB-XSS-001", True, "components/card_component.html.erb", 2)]


# -- checks, doubts, verdicts ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("body, head, extra", [
    (ASSIGN + '\n    raise "no" unless @q.match?(/x/)', "", ""),
    (ASSIGN, "  before_action :nope", ""),
    (ASSIGN, "  before_action :gone", "  private\n  def gone\n    head :not_found\n  end"),
    ("    return head(404) unless Rails.env.development?\n" + ASSIGN, "", ""),
    (ASSIGN + "\n    head :ok\n    render :show if Rails.env.development?", "", ""),
])
def test_what_makes_a_view_finding_doubtful(tmp_path, body, head, extra):
    assert short(found(tmp_path, body, {"show": "<%== @q %>"}, head=head, extra=extra)) == [REVIEW]


def test_an_ivar_written_on_a_path_that_redirects_is_not_certain(tmp_path):
    body = "    @q = 'a'\n    if params[:x]\n      @q = params[:q]\n      redirect_to posts_path and return\n    end"
    assert short(found(tmp_path, body, {"show": "<%== @q %>"})) == [REVIEW]


def test_one_template_shared_by_two_routes(tmp_path):
    route = SHOW + '\n  get "posts/other", to: "posts#other"'
    got = found(tmp_path, ASSIGN, {"show": "x", "posts/other.html.erb": '<%= render "a" %>',
                                   "posts/_a.html.erb": "<%== @q %>"}, route=route,
                extra="  def other\n    @q = params[:q]\n  end")
    assert [f.route.path for f in got] == ["/posts/other"]


# -- Sinatra and Grape ------------------------------------------------------------------------------------------------

def sinatra(tmp_path, body, files):
    eng = engine(tmp_path, {"web.rb": "class Web < Sinatra::Base\n" + body + "\nend\n", **files}, ("sinatra",))
    return eng, taint_of(eng)


def test_sinatra_erb_with_locals_and_layout(tmp_path):
    body = "  get '/a' do\n    @q = params[:q]\n    erb :a, locals: { z: params[:z] }\n  end"
    _, got = sinatra(tmp_path, body, {"views/a.erb": "<%== @q %>\n<%== z %>\n<%= @q %>",
                                      "views/layout.erb": "<%== @q %>\n<%= yield %>"})
    assert sorted((f.file, f.line, f.confidence) for f in got) == [
        ("views/a.erb", 1, None), ("views/a.erb", 2, None), ("views/a.erb", 3, None), ("views/layout.erb", 1, None)]


def test_sinatra_inline_templates_keep_their_lines(tmp_path):
    body = "  get '/a' do\n    @q = params[:q]\n    erb :a\n  end"
    eng = engine(tmp_path, {"web.rb": "class Web < Sinatra::Base\n" + body +
                            "\nend\n__END__\n\n@@ a\n<p>\n<%== @q %>\n"}, ("sinatra",))
    (f,) = taint_of(eng)
    assert (f.file, f.line, f.confidence) == ("web.rb", 11, None)


def test_a_sinatra_literal_template(tmp_path):
    body = "  get '/a' do\n    @q = params[:q]\n    erb '<%== @q %>'\n  end"
    _, got = sinatra(tmp_path, body, {})
    assert [(f.file, f.line) for f in got] == [("web.rb", 4)]


def test_grape_has_no_views(tmp_path):
    got = app(tmp_path, "  get '/a' do\n    @q = params[:q]\n  end", "grape")
    assert got == []


# -- gaps (Review Focus 5) ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize("call, say", [
    ('render "missing"', "was not found"),
    ('render partial: "missing"', "was not found"),
    ("render params[:page]", "chosen at run time"),
    ('render "posts/#{params[:page]}"', "chosen at run time"),
])
def test_missing_and_dynamic_targets_are_gaps(tmp_path, call, say):
    eng, got = site(tmp_path, f"    {call}\n    system(params[:c])")
    assert any(say in g for g in said(eng)), said(eng)
    assert "RB-INJ-002" in [f.check_id for f in got]


def test_a_missing_implicit_view_is_not_a_gap(tmp_path):
    eng, _ = site(tmp_path, ASSIGN)
    assert not any("template" in g for g in said(eng))


def test_a_broken_template_is_a_gap_and_nothing_in_it_is_certain(tmp_path):
    eng, got = site(tmp_path, ASSIGN, {"show": "<%== @q %>\n<% if ) %>"})
    assert any("could not be parsed" in g for g in said(eng))
    assert all(f.confidence == "REVIEW" for f in got) and got


def test_an_unreadable_template_is_a_gap(tmp_path, monkeypatch):
    from languages.ruby.engine import views
    real = views.read_text
    monkeypatch.setattr(views, "read_text", lambda root, rel: None if rel.endswith(".erb") else real(root, rel))
    eng, got = site(tmp_path, ASSIGN + "\n    system(params[:c])", {"show": "<%== @q %>"})
    assert any("could not be read" in g for g in said(eng))
    assert [f.check_id for f in got] == ["RB-INJ-002"]


# -- unreached templates and mail ---------------------------------------------------------------------------------------

def test_an_unreached_template_reports_direct_sources_for_review(tmp_path):
    got = found(tmp_path, "", {"other/page.html.erb": "<%== params[:q] %>\n<%== @q %>"})
    assert sorted((f.check_id, f.confidence, f.line) for f in got) == [
        ("RB-XSS-001", "REVIEW", 1), ("RB-XSS-003", "REVIEW", 2)]


def test_mail_views_get_values_and_stay_review(tmp_path):
    mailer = ("class UserMailer < ApplicationMailer\n  def hello(name)\n    @name = name\n    mail to: 'a@b.test'\n"
              "  end\nend\n")
    got = found(tmp_path, "    UserMailer.hello(params[:q]).deliver_later", {
        "user_mailer/hello.html.erb": "<%= @name %>\n<%== @name %>", "user_mailer/hello.text.erb": "<%== @name %>"},
        files={"app/mailers/user_mailer.rb": mailer})
    assert short(got) == [("RB-XSS-001", False, "views/user_mailer/hello.html.erb", 2)]


def test_auth_verdicts_do_not_change_with_views(tmp_path):
    head = "  before_action :authenticate_user!"
    one, _ = site(tmp_path / "a", ASSIGN, head=head)
    two, _ = site(tmp_path / "b", ASSIGN, {"show": "<%== @q %>"}, head=head)
    auth = lambda eng: [r.meta["auth"]["state"] for rs in eng.routes.values() for r in rs]     # noqa: E731
    assert auth(one) == auth(two)


def test_a_view_is_not_proven_when_a_method_the_action_calls_answers(tmp_path):
    got = found(tmp_path, ASSIGN + "\n    finish", {"show": "<%== @q %>", "posts/other.html.erb": "x"},
                extra="  private\n  def finish\n    render :other\n  end")
    assert short(got) == [REVIEW]


def test_an_api_controller_s_implicit_view_is_not_proven(tmp_path):
    got = found(tmp_path, ASSIGN, {"show": "<%== @q %>"}, sup="ActionController::API")
    assert short(got) == [REVIEW]


@pytest.mark.parametrize("name", ["config/database.yml.erb", "lib/generators/a/templates/b.rb.erb",
                                  "deploy/site.conf.erb", "lib/generators/a/templates/page.html.erb"])
def test_erb_that_makes_no_page_is_not_a_view(tmp_path, name):
    eng, got = site(tmp_path, "", files={name: "<%== thing %>\n<% if %>\n"})
    assert got == [] and not any("template" in g for g in said(eng))


def test_two_literal_sinatra_templates_are_kept_apart(tmp_path):
    body = ("  get '/a' do\n    @q = params[:q]\n    erb '<%= @q %>'\n  end\n"
            "  get '/b' do\n    @q = params[:q]\n    erb '<%== @q %>'\n  end")
    _, got = sinatra(tmp_path, body, {})
    assert [f.line for f in got] == [4, 8]      # Sinatra's ERB escapes neither
