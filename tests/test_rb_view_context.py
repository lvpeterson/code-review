"""Where an output lands when it is reached through a partial, a yield, a helper option or a script's own quoting."""
import pytest

from test_rb_rules_taint import engine, taint_of
from test_rb_view_flow import ASSIGN, found, said, short, site


def app_found(tmp_path, files):
    return taint_of(engine(tmp_path, files, ("sinatra",)))

POST = "    @post = Post.find(params[:id])"
LAYOUT = "layouts/application.html.erb"


def rules(findings):
    return {(f.check_id, f.confidence is None) for f in findings}


def partial(tmp_path, show, part, body=ASSIGN, name="posts/_c.html.erb", **views):
    return found(tmp_path, body, {"show": show, name: part, **views})


# -- a partial, a yield and a layout take the context of the place they land in ----------------------------------------

@pytest.mark.parametrize("show, part, rule", [
    ("<script><%= render 'c' %></script>", "var q = '<%= @q %>';", "RB-XSS-004"),
    ("<script><%= render 'c' %></script>", "var q = '<%= params[:q] %>';", "RB-XSS-004"),
    ("<%= javascript_tag do %><%= render 'c' %><% end %>", "var q = '<%= @q %>';", "RB-XSS-004"),
    ('<a href="<%= render \'c\' %>">x</a>', "<%= @q %>", "RB-XSS-002"),
    ("<a <%= render 'c' %>>x</a>", 'href="<%= @q %>"', "RB-XSS-002"),
    ("<div class=<%= render 'c' %>>x</div>", "<%= @q %>", "RB-XSS-001"),
])
def test_a_partial_takes_the_context_it_lands_in(tmp_path, show, part, rule):
    got = partial(tmp_path, show, part)
    assert rules(got) == {(rule, False)}, short(got)


def test_stored_data_in_a_partial_inside_a_script(tmp_path):
    got = partial(tmp_path, "<script><%= render 'c' %></script>", "a('<%= @post.title %>')", body=POST)
    assert rules(got) == {("RB-XSS-004", False)}


@pytest.mark.parametrize("show, part", [
    ("<p><%= render 'c' %></p>", "<%= @q %>"),
    ("<script>$('#a').html('<%= j render('c') %>')</script>", "<p><%= @q %></p>"),
])
def test_a_partial_in_text_stays_quiet(tmp_path, show, part):
    assert partial(tmp_path, show, part) == []


def test_a_rendered_string_escaped_for_a_js_template_is_html(tmp_path):
    got = found(tmp_path, ASSIGN, {"posts/show.js.erb": "$('#a').html('<%= j render('c') %>');",
                                   "posts/_c.html.erb": "<p><%= @q %></p>"})
    assert got == []


@pytest.mark.parametrize("show, layout", [
    ("<% content_for :js do %>var q = '<%= @q %>';<% end %>", "<script><%= yield :js %></script><%= yield %>"),
    ("<% content_for :js do %>var q = '<%= @q %>';<% end %>", "<script><%= content_for(:js) %></script><%= yield %>"),
    ("var q = '<%= @q %>';", "<script><%= yield %></script>"),
])
def test_a_yield_in_a_script_makes_the_body_a_script(tmp_path, show, layout):
    got = found(tmp_path, ASSIGN, {"show": show, LAYOUT: layout})
    assert rules(got) == {("RB-XSS-004", False)}, short(got)


def test_a_yield_in_text_stays_quiet(tmp_path):
    views = {"show": "<% content_for :side do %><%= @q %><% end %><%= @q %>", LAYOUT: "<%= yield :side %><%= yield %>"}
    assert found(tmp_path, ASSIGN, views) == []


@pytest.mark.parametrize("out, rule", [
    ('<a href="<%= yield :back %>">b</a>', "RB-XSS-002"),
    ('<a href="<%= content_for(:back) %>">b</a>', "RB-XSS-002"),
    ("<script>var a = <%= yield :back %>;</script>", "RB-XSS-004"),
    ('<a onclick="f(\'<%= yield :back %>\')">b</a>', "RB-XSS-004"),
])
def test_a_value_given_to_content_for_is_followed_to_its_yield(tmp_path, out, rule):
    got = found(tmp_path, "    head_only = 1", {"show": "<% content_for :back, params[:r] %>", LAYOUT: out})
    assert rules(got) == {(rule, False)}, short(got)


@pytest.mark.parametrize("out", ["<%= yield :back %>", "<%== yield :back %>", "<%= raw content_for(:back) %>"])
def test_content_for_escapes_what_it_is_given(tmp_path, out):
    assert found(tmp_path, "    head_only = 1", {"show": "<% content_for :back, params[:r] %>", LAYOUT: out}) == []


def test_content_for_raw_is_reported_at_the_raw(tmp_path):
    got = found(tmp_path, "    head_only = 1", {"show": "<% content_for :t, raw(params[:r]) %>",
                                                LAYOUT: "<%= yield :t %>"})
    assert [(f.check_id, f.file.rsplit("/", 1)[-1]) for f in got] == [("RB-XSS-001", "show.html.erb")]


# -- layout partials ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("show, box", [
    ("<%= render layout: 'box' do %>x<% end %>", '<a href="<%= @q %>">y</a><%= yield %>'),
    ("<%= render layout: 'box', locals: { v: params[:q] } do %>x<% end %>", '<a href="<%= v %>">y</a><%= yield %>'),
    ("<%= render partial: 'a', layout: 'box' %>", "<a href=\"<%= @q %>\">y</a><%= yield %>"),
])
def test_a_layout_partial_is_followed(tmp_path, show, box):
    got = found(tmp_path, ASSIGN, {"show": show, "posts/_a.html.erb": "x", "posts/_box.html.erb": box})
    assert [(f.check_id, f.file.rsplit("/", 1)[-1]) for f in got] == [("RB-XSS-002", "_box.html.erb")], short(got)


def test_a_missing_layout_partial_is_a_gap(tmp_path):
    eng, _ = site(tmp_path, ASSIGN, {"show": "<%= render layout: 'box' do %>x<% end %>"})
    assert any("was not found" in r for r in said(eng))


# -- inside a script ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("out", [
    "<script>var a = <%= j @q %>;</script>",
    "<script>var a = 'x', b = <%= escape_javascript @q %>;</script>",
    "<script>var a = <%= raw j(@q) %>;</script>",
    "<script>// it's\nvar a = <%= j @q %>;</script>",
    "<script>var r = /'/; var a = <%= j @q %>;</script>",
    "<a onclick=\"f(<%= j @q %>)\">x</a>",
    "<% v = j(@q) %><script>var a = <%= v %>;</script>",
])
def test_j_outside_quotes_does_not_protect(tmp_path, out):
    got = found(tmp_path, ASSIGN, {"show": out})
    assert ("RB-XSS-004", False) in rules(got), short(got)


@pytest.mark.parametrize("out", [
    "<script>var a = '<%= j @q %>';</script>",
    '<script>var a = "x <%= j @q %>", b = `<%= j @q %>`;</script>',
    "<a onclick=\"f('<%= j @q %>')\">x</a>",
    "<script>var a = <%= j params[:q].to_i %>;</script>",
])
def test_j_inside_quotes_is_quiet(tmp_path, out):
    assert found(tmp_path, ASSIGN, {"show": out}) == []


@pytest.mark.parametrize("out", ['<script>var a = "<%= raw h(@q) %>";</script>', "<script>var a = <%== h @q %>;</script>"])
def test_html_escaping_in_a_script_is_never_certain(tmp_path, out):
    got = found(tmp_path, ASSIGN, {"show": out})
    assert rules(got) <= {("RB-XSS-004", False)}, short(got)


# -- an escaper counts only where it was made for ----------------------------------------------------------------------

@pytest.mark.parametrize("out", ["<%= raw j(@q) %>", "<%= j(@q).html_safe %>", "<%== escape_javascript(@q) %>"])
def test_j_does_not_make_html_safe(tmp_path, out):
    got = found(tmp_path, ASSIGN, {"show": out})
    assert rules(got) == {("RB-XSS-001", True)}, short(got)


def test_stored_data_through_j_into_html_is_reported(tmp_path):
    got = found(tmp_path, POST, {"show": "<%= raw j(@post.title) %>"})
    assert rules(got) == {("RB-XSS-001", False)}
    assert "stored data" in got[0].description


# -- addresses that are read as a page ---------------------------------------------------------------------------------

@pytest.mark.parametrize("out, rule", [
    ('<iframe src="data:text/html,<%= @q %>"></iframe>', "RB-XSS-001"),
    ('<a href="data:text/html;charset=utf-8,<p><%= @q %>">x</a>', "RB-XSS-001"),
    ('<meta http-equiv="refresh" content="0;url=<%= @q %>">', "RB-XSS-002"),
    ('<meta content="0; URL=\'<%= @q %>\'" http-equiv="refresh">', "RB-XSS-002"),
])
def test_data_pages_and_meta_refresh(tmp_path, out, rule):
    got = found(tmp_path, ASSIGN, {"show": out})
    assert rules(got) == {(rule, False)}, short(got)


@pytest.mark.parametrize("out", ['<img src="data:image/png;base64,<%= @q %>">', '<meta name="x" content="<%= @q %>">',
                                 '<meta http-equiv="refresh" content="0;url=/p/<%= @q %>">'])
def test_their_harmless_look_alikes(tmp_path, out):
    assert found(tmp_path, ASSIGN, {"show": out}) == []


# -- on* given as an option --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("out", [
    '<%= link_to "x", "#", onclick: "pick(\'#{@post.title}\')" %>',
    '<%= link_to "x", "#", :onclick => "pick(\'#{params[:q]}\')" %>',
    '<%= link_to "x", "#", { "onclick" => "pick(\'#{@q}\')" } %>',
    '<%= content_tag :div, "x", onclick: "pick(\'#{@q}\')" %>',
    '<%= tag.div "x", onclick: "pick(\'#{@q}\')" %>',
    '<%= submit_tag "x", onclick: "pick(\'#{@q}\')" %>',
    '<%= button_to "x", "#", form: { onsubmit: "pick(\'#{@q}\')" } %>',
])
def test_an_event_handler_option_is_a_script(tmp_path, out):
    got = found(tmp_path, ASSIGN + "\n" + POST, {"show": out})
    assert rules(got) == {("RB-XSS-004", False)}, short(got)


@pytest.mark.parametrize("out", [
    '<%= link_to "x", "#", title: @q, data: { id: @q } %>',
    '<%= link_to "x", "#", onclick: "pick(\'#{j @q}\')" %>',
    '<%= link_to "x", "#", onclick: "pick(#{@q.to_i})" %>',
])
def test_other_options_stay_quiet(tmp_path, out):
    assert found(tmp_path, ASSIGN, {"show": out}) == []


# -- html_safe through try, and other helpers that write raw or take an address ----------------------------------------

@pytest.mark.parametrize("out", ["<%= @q.try(:html_safe) %>", "<%= @q.try!(:html_safe) %>"])
def test_try_html_safe_is_html_safe(tmp_path, out):
    assert rules(found(tmp_path, ASSIGN, {"show": out})) == {("RB-XSS-001", True)}


def test_try_html_safe_of_stored_data(tmp_path):
    got = found(tmp_path, POST, {"show": "<%= @post.title.try(:html_safe) %>"})
    assert rules(got) == {("RB-XSS-001", False)}


@pytest.mark.parametrize("out", ["<%= x.try(:html_safe) %>"])
def test_try_html_safe_of_an_unknown_value_is_listed(tmp_path, out):
    assert rules(found(tmp_path, ASSIGN, {"show": out})) == {("RB-XSS-003", False)}


@pytest.mark.parametrize("out, rule", [
    ("<%= truncate(@q, escape: false) %>", "RB-XSS-001"),
    ("<%= simple_format(@q, {}, sanitize: false) %>", "RB-XSS-001"),
    ('<%= content_tag(:a, "x", href: @q) %>', "RB-XSS-002"),
    ('<%= tag.a("x", href: @q) %>', "RB-XSS-002"),
    ('<%= link_to_if true, "x", @q %>', "RB-XSS-002"),
    ('<%= link_to_unless false, "x", @q %>', "RB-XSS-002"),
    ("<%= form_with url: @q do |f| %><% end %>", "RB-XSS-002"),
    ("<%= form_tag @q do %><% end %>", "RB-XSS-002"),
    ("<%= form_for :x, url: @q do |f| %><% end %>", "RB-XSS-002"),
])
def test_other_helpers_that_are_dangerous(tmp_path, out, rule):
    got = found(tmp_path, ASSIGN, {"show": out})
    assert rule in {f.check_id for f in got}, short(got)


@pytest.mark.parametrize("out", [
    "<%= truncate(@q) %>", "<%= simple_format(@q) %>", '<%= content_tag(:a, "x", href: "/p/#{@q}") %>',
    '<%= tag.a("x", href: posts_path(q: @q)) %>', '<%= link_to_if @q, "x", posts_path %>',
    "<%= form_with url: posts_path(q: @q) do |f| %><% end %>", "<%= form_with model: @q do |f| %><% end %>",
])
def test_their_safe_uses(tmp_path, out):
    route = '  get "posts/show", to: "posts#show"\n  resources :posts'
    assert found(tmp_path, ASSIGN, {"show": out}, route=route) == []


# -- a view that cannot render is not certain --------------------------------------------------------------------------

@pytest.mark.parametrize("tail", [
    "\n    respond_to do |format|\n      format.html { redirect_to '/' }\n      format.js\n    end",
    "\n    respond_to do |format|\n      format.html { render :other }\n      format.js\n    end",
    "\n    @q ? redirect_to('/') : head(:ok)",
])
def test_a_view_that_cannot_render_is_not_certain(tmp_path, tail):
    got = found(tmp_path, ASSIGN + tail, {"show": "<%== params[:q] %>", "posts/other.html.erb": "x"})
    assert got and all(f.confidence == "REVIEW" for f in got), short(got)


def test_the_js_view_beside_an_answered_html_format_is_still_certain(tmp_path):
    tail = "\n    respond_to do |format|\n      format.html { redirect_to '/' }\n      format.js\n    end"
    got = found(tmp_path, ASSIGN + tail, {"posts/show.js.erb": "<%== @q %>"})
    assert rules(got) == {("RB-XSS-004", True)}


# -- what is not followed is named -------------------------------------------------------------------------------------

def notes(eng):
    return " | ".join(n for n in eng.notes if "not followed into views" in n)


COMPONENT = {"app/components/card_component.rb": "class CardComponent < ViewComponent::Base\n"
             "  erb_template <<~ERB\n    <%== @title %>\n  ERB\nend\n"}
PHLEX = {"app/views/card.rb": "class Card < Phlex::HTML\n  def view_template\n    plain @title\n  end\nend\n"}


@pytest.mark.parametrize("files, show, word", [
    (COMPONENT, "x", "erb_template"),
    (PHLEX, "x", "Phlex"),
    ({"app/services/m.rb": "class M\n  def go(x)\n    ApplicationController.render(partial: 'a', locals: {v: x})\n"
      "  end\nend\n"}, "x", "ApplicationController.render"),
    ({}, "<%= helpers.render 'a' %>", "helpers.render"),
    ({}, "<%= form_for :x do |f| %><%= f.render 'a' %><% end %>", ".render"),
    ({}, '<a href="<%= flash[:back] %>">b</a>', "flash"),
    ({}, "<div title=<%= flash[:back] %>>x</div>", "flash"),
    ({}, '<script>var a = "<%= flash[:back] %>";</script>', "flash"),
])
def test_what_is_not_followed_is_named(tmp_path, files, show, word):
    eng, _ = site(tmp_path, ASSIGN, {"show": show}, files=files)
    assert word in notes(eng), eng.notes


def test_nothing_is_named_when_nothing_of_it_is_used(tmp_path):
    eng, _ = site(tmp_path, ASSIGN, {"show": "<p><%= flash[:notice] %></p><%= render 'a' %>",
                                     "posts/_a.html.erb": "x"})
    assert notes(eng) == ""


# -- a yield behind a partial, in Sinatra, and what a helper stores ----------------------------------------------------

@pytest.mark.parametrize("views", [
    {"show": "var q = '<%= @q %>';", LAYOUT: "<%= render 'shared/s' %>",
     "shared/_s.html.erb": "<script><%= yield %></script>"},
    {"show": "<% content_for :js do %>var q = '<%= @q %>';<% end %>", LAYOUT: "<script><%= render 'shared/s' %></script>",
     "shared/_s.html.erb": "<%= yield :js %>"},
])
def test_a_yield_written_in_a_partial_of_the_layout(tmp_path, views):
    got = found(tmp_path, ASSIGN, views)
    assert rules(got) == {("RB-XSS-004", False)}, short(got)


def test_a_sinatra_layout_that_yields_in_a_script(tmp_path):
    web = ("class Web < Sinatra::Base\n  get '/a' do\n    @q = params[:q]\n    erb :a\n  end\nend\n")
    got = app_found(tmp_path, {"web.rb": web, "views/a.erb": "var q = '<%= @q %>';",
                               "views/layout.erb": "<script><%= yield %></script>"})
    assert rules(got) == {("RB-XSS-004", True)}, short(got)     # raw in Sinatra


def test_content_for_in_a_helper_is_named(tmp_path):
    helper = {"app/helpers/a_helper.rb": "module AHelper\n  def back(x)\n    content_for :back, x\n  end\nend\n"}
    eng, _ = site(tmp_path, ASSIGN, {"show": "<% back @q %>"}, files=helper)
    assert "content_for" in notes(eng), eng.notes


def test_content_for_is_no_check_of_what_it_keeps(tmp_path):
    got = found(tmp_path, ASSIGN, {"show": "<% content_for :t, @q %><%== @q %>"})
    assert rules(got) == {("RB-XSS-001", True)}, short(got)


def test_a_partial_given_to_content_for_is_read_where_it_is_yielded(tmp_path):
    views = {"show": "<% content_for :js, render('c') %>", "posts/_c.html.erb": "var q = '<%= @q %>';",
             LAYOUT: "<script><%= yield :js %></script><%= yield %>"}
    got = found(tmp_path, ASSIGN, views)
    assert rules(got) == {("RB-XSS-004", False)}, short(got)
