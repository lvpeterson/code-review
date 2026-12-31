"""Sinatra ERB: `<%= %>` writes raw unless escaping is proven on."""
import pytest

from test_rb_rules_taint import engine, taint_of

LOCK = "GEM\n  specs:\n    sinatra (4.0.0)\n"
ERUBI = LOCK + "    erubi (1.12.0)\n"
ON = "set :erb, escape_html: true"


def classic(route="erb :p", head=""):
    return f"require 'sinatra'\n{head}\nget '/p' do\n  {route}\nend\n"


def modular(route="erb :p", head="", top=""):
    return f"require 'sinatra/base'\n{top}\nclass Web < Sinatra::Base\n  {head}\n  get '/p' do\n    {route}\n  end\nend\n"


def run(tmp_path, web, view=None, files=None, lock=LOCK, fws=("sinatra",)):
    views = {} if view is None else {"views/p.erb": view}
    eng = engine(tmp_path, {"web.rb": web, **views, **(files or {}), "Gemfile.lock": lock}, fws)
    return eng, taint_of(eng)


def got(findings):
    return sorted((f.check_id, f.confidence is None, f.file, f.line) for f in findings)


CERTAIN = [("RB-XSS-001", True, "views/p.erb", 1)]
REVIEW = [("RB-XSS-001", False, "views/p.erb", 1)]
STYLES = [classic, modular]


@pytest.mark.parametrize("app", STYLES)
@pytest.mark.parametrize("route, view", [
    ("erb :p", "<%= params[:q] %>"),
    ("@q = params[:q]\n    erb :p", "<%= @q %>"),
    ("erb :p, locals: {q: params[:q]}", "<%= q %>"),
    ("erb :p", '<a title="<%= params[:q] %>">x</a>'),
    ("erb :p", "<%== params[:q] %>"),
    ("erb :p", '<%= "<b>#{params[:q]}</b>" %>'),
    ("erb :p", "<%- x = 1 -%><%= params[:q] -%>"),
])
def test_an_output_tag_is_raw(tmp_path, app, route, view):
    _, found = run(tmp_path, app(route), view)
    assert got(found) == CERTAIN


@pytest.mark.parametrize("app", STYLES)
def test_layout_partial_end_and_literal_templates(tmp_path, app):
    _, found = run(tmp_path / "a", app(), "x", {"views/layout.erb": "<%= params[:q] %>\n<%= yield %>"})
    assert got(found) == [("RB-XSS-001", True, "views/layout.erb", 1)]
    _, found = run(tmp_path / "b", app(), "<%= erb :part, locals: {z: params[:q]} %>", {"views/part.erb": "<%= z %>"})
    assert got(found) == [("RB-XSS-001", True, "views/part.erb", 1)]
    _, found = run(tmp_path / "c", app() + "__END__\n\n@@ p\n<%= params[:q] %>\n")
    assert [(f.check_id, f.confidence, f.file) for f in found] == [("RB-XSS-001", None, "web.rb")]
    _, found = run(tmp_path / "d", app("erb '<%= params[:q] %>'"))
    assert [(f.check_id, f.confidence, f.file) for f in found] == [("RB-XSS-001", None, "web.rb")]


@pytest.mark.parametrize("view, rule", [
    ("<script>var a = '<%= params[:q] %>';</script>", "RB-XSS-004"),
    ('<a href="<%= params[:q] %>">x</a>', "RB-XSS-001"),
])
def test_a_script_and_an_address_are_like_the_raw_tag(tmp_path, view, rule):
    _, found = run(tmp_path, classic(), view)
    assert [(f.check_id, f.confidence) for f in found] == [(rule, None)]


def test_stored_and_unfollowed_values_are_review(tmp_path):
    _, found = run(tmp_path, classic("@u = User.find(1)\n    erb :p"), "<%= @u.name %>",
                   {"user.rb": "class User < ActiveRecord::Base\nend\n"})
    assert found and all(f.confidence == "REVIEW" for f in found)


@pytest.mark.parametrize("app", STYLES)
@pytest.mark.parametrize("out", [
    "h(params[:q])", "h params[:q]", "Rack::Utils.escape_html(params[:q])", "escape_html(params[:q])",
    "ERB::Util.html_escape(params[:q])", "CGI.escapeHTML(params[:q])", "CGI.escape_html(params[:q])",
    "url_encode(params[:q])", "ERB::Util.url_encode(params[:q])", "CGI.escape(params[:q])",
    "Rack::Utils.escape(params[:q])", "params[:q].to_i", "'<br>'", "7", "url('/a')", '"#{h params[:q]}!"',
    "h(params[:q]) if true", "true ? h(params[:q]) : ''",
    '"<b>#{Rack::Utils.escape_html(params[:q])}</b>"',
])
def test_safe_forms_are_quiet(tmp_path, app, out):
    _, found = run(tmp_path, app(), f"<%= {out} %>")
    assert got(found) == []


def test_an_escaped_address_is_still_an_address(tmp_path):
    _, found = run(tmp_path, classic(), '<a href="<%= h params[:q] %>">x</a>')
    assert got(found) == [("RB-XSS-002", False, "views/p.erb", 1)]


@pytest.mark.parametrize("body, quiet", [
    ("Rack::Utils.escape_html(t)", True), ("t", False),
])
def test_the_app_s_own_h_is_followed(tmp_path, body, quiet):
    head = f"helpers do\n    def h(t)\n      {body}\n    end\n  end"
    _, found = run(tmp_path, modular(head=head), "<%= h params[:q] %>")
    assert (got(found) == []) if quiet else found
    assert not quiet or not found


def test_the_rack_escaper_in_route_code_is_review(tmp_path):
    _, found = run(tmp_path, classic("@q = Rack::Utils.escape_html(params[:q])\n    erb :p"), "<%= @q %>")
    assert got(found) == REVIEW


@pytest.mark.parametrize("markup", ["<a title=#{%s}>", "<a href=#{%s}>", "<script>var a=#{%s}</script>"])
def test_the_rack_escaper_in_a_string_body_is_review(tmp_path, markup):
    body = '"%s"' % (markup % "Rack::Utils.escape_html(params[:q])")
    _, found = run(tmp_path, classic(body))
    assert found and all(f.confidence == "REVIEW" for f in found)


@pytest.mark.parametrize("body", ["Rack::Utils.escape_html(t)", "Rack::Utils.escape_html(t.to_s)"])
@pytest.mark.parametrize("view, quiet", [
    ("<b><%= h params[:q] %></b>", True), ('<a title="<%= h params[:q] %>">x</a>', True),
    ("<% x = h(params[:q]) %><%= x %>", True), ("<a title=<%= h params[:q] %>>x</a>", False),
    ("<script>var a = '<%= h params[:q] %>';</script>", False), ('<a href="<%= h params[:q] %>">x</a>', False),
])
def test_an_own_h_on_the_rack_escaper_in_a_template(tmp_path, body, view, quiet):
    head = f"helpers do\n    def h(t)\n      {body}\n    end\n  end"
    _, found = run(tmp_path, modular(head=head), view)
    assert (got(found) == []) == quiet


NOT_A_PAGE = "content type"
BOTH = "<%= params[:q] %>\n<%== params[:q] %>"
DOUBTED = [("RB-XSS-001", False, "views/p.erb", 1), ("RB-XSS-001", False, "views/p.erb", 2)]


@pytest.mark.parametrize("app", STYLES)
@pytest.mark.parametrize("route", [
    "content_type :json\n    erb :p", "content_type :text\n    erb :p", "content_type :xml\n    erb :p",
    "content_type :rss\n    erb :p", "content_type :js\n    erb :p", 'content_type "text/plain"\n    erb :p',
    "erb :p, content_type: :json", "erb :p, {}, {content_type: :json}", "erb :p, content_type: params[:f]",
    "content_type params[:f]\n    erb :p", "content_type :json if params[:j]\n    erb :p",
    "if params[:j]\n      content_type :json\n    end\n    erb :p",
    "headers 'Content-Type' => 'text/plain'\n    erb :p", "response.content_type = 'text/plain'\n    erb :p",
])
def test_a_template_that_may_not_be_html_is_review(tmp_path, app, route):
    _, found = run(tmp_path, app(route), BOTH)
    assert got(found) == DOUBTED
    assert all(NOT_A_PAGE in str(f) for f in found)


@pytest.mark.parametrize("head", [
    "before do\n    content_type :json\n  end", "set :default_content_type, :json",
])
def test_a_type_set_outside_the_route_is_review(tmp_path, head):
    _, found = run(tmp_path, modular(head=head), BOTH)
    assert got(found) == DOUBTED


def test_a_type_set_in_a_helper_is_review(tmp_path):
    head = "helpers do\n    def as_text\n      content_type :text\n    end\n  end"
    _, found = run(tmp_path, modular("as_text\n    erb :p", head=head), BOTH)
    assert got(found) == DOUBTED


@pytest.mark.parametrize("route", [
    "content_type :html\n    erb :p", "content_type 'text/html'\n    erb :p", "erb :p, content_type: :html",
    "headers 'X-Frame-Options' => 'DENY'\n    erb :p", "x = request.content_type\n    erb :p",
])
def test_html_and_an_unset_type_stay_certain(tmp_path, route):
    _, found = run(tmp_path, classic(route), BOTH)
    assert got(found) == CERTAIN + [("RB-XSS-001", True, "views/p.erb", 2)]


@pytest.mark.parametrize("name, text", [
    ("config.ru", "require './web'\nWeb.set :erb, escape_html: true\nrun Web\n"),
    ("config.ru", "require './web'\nWeb.set(:erb, {escape_html: true})\nrun Web\n"),
    ("config.ru", "require './web'\nWeb.erb = {escape_html: true}\nrun Web\n"),
    ("config.ru", "require './web'\nWeb.configure do\n  set :erb, escape_html: true\nend\nrun Web\n"),
    ("config.ru", "require './web'\nWeb.settings.erb[:escape_html] = true\nrun Web\n"),
    ("boot.rb", "Web.erb = {escape_html: true}\n"),
])
def test_a_setting_made_from_outside_is_review(tmp_path, name, text):
    _, found = run(tmp_path, modular(), "<%= params[:q] %>", {name: text}, lock=ERUBI)
    assert got(found) == REVIEW


def test_a_config_ru_that_sets_nothing_of_erb_stays_certain(tmp_path):
    ru = "require './web'\nWeb.set :logging, true\nrun Web\n"
    _, found = run(tmp_path, modular(), "<%= params[:q] %>", {"config.ru": ru}, lock=ERUBI)
    assert got(found) == CERTAIN


@pytest.mark.parametrize("web", [
    classic(head=ON), modular(head=ON), modular(head="set :erb, :escape_html => true"),
    modular(head="set :erb, {escape_html: true}"), modular(head=f"configure do\n    {ON}\n  end"),
    classic("erb :p, escape_html: true"), modular("erb :p, {:escape_html => true}"),
    modular("erb :p", top=f"class Base < Sinatra::Base\n  {ON}\nend").replace("Web < Sinatra::Base", "Web < Base"),
])
def test_escaping_proven_on(tmp_path, web):
    eng, found = run(tmp_path, web, "<%= params[:q] %>\n<%== params[:q] %>", lock=ERUBI)
    assert got(found) == [("RB-XSS-001", True, "views/p.erb", 2)]
    assert not any("without a value" in g for _, _, g in eng.gaps)


def test_erubi_in_the_gemfile_is_enough(tmp_path):
    _, found = run(tmp_path, classic(head=ON), "<%= params[:q] %>",
                   {"Gemfile": "gem 'sinatra'\ngem 'erubi'\n"})
    assert got(found) == []


@pytest.mark.parametrize("web, lock", [
    (modular(head=ON), LOCK),
    (classic("erb :p, escape_html: true"), LOCK),
    (modular(head=f"configure :production do\n    {ON}\n  end"), ERUBI),
    (modular(head=f"{ON} if ENV['X']"), ERUBI),
    (modular(head="set :erb, escape_html: ENV['X']"), ERUBI),
    (modular(head="set :erb, OPTIONS"), ERUBI),
    (modular(head=ON, top="Sinatra::Base.set :erb, escape_html: false"), ERUBI),
    (modular(f"settings.erb[:escape_html] = false\n    erb :p", head=ON), ERUBI),
    (modular("erb :p, escape_html: params[:e]"), ERUBI),
    (modular("erb :p, OPTIONS", head=ON), ERUBI),
])
def test_an_unclear_setting_is_review(tmp_path, web, lock):
    _, found = run(tmp_path, web, "<%= params[:q] %>\n<%== params[:q] %>", lock=lock)
    assert got(found) == [("RB-XSS-001", False, "views/p.erb", 1), ("RB-XSS-001", True, "views/p.erb", 2)]


@pytest.mark.parametrize("head", [
    f"{ON}\n  set :erb, escape_html: false", "set :erb, trim: '-'", f"{ON}\n  set :erb, trim: '-'",
    "set :erb, escape: false, escape_html: true",
])
def test_escaping_changed_or_off_is_certain(tmp_path, head):
    _, found = run(tmp_path, modular(head=head), "<%= params[:q] %>", lock=ERUBI)
    assert got(found) == CERTAIN


def test_another_app_s_setting_does_not_count(tmp_path):
    web = modular(top=f"class Other < Sinatra::Base\n  {ON}\nend")
    _, found = run(tmp_path, web, "<%= params[:q] %>", lock=ERUBI)
    assert got(found) == CERTAIN


def test_rails_templates_are_unchanged_beside_a_mounted_sinatra(tmp_path):
    ctl = "class PController < ActionController::Base\n  def s\n  end\nend\n"
    files = {"config/routes.rb": "Rails.application.routes.draw do\n  get '/s', to: 'p#s'\n  mount Web => '/w'\nend\n",
             "app/controllers/p_controller.rb": ctl, "app/views/p/s.html.erb": "<%= params[:q] %>"}
    _, found = run(tmp_path, modular(), "<%= params[:q] %>", files, fws=("rails", "sinatra"))
    assert got(found) == CERTAIN


def test_a_template_both_render_keeps_the_sinatra_finding(tmp_path):
    ctl = ("class PController < ActionController::Base\n  def s\n    render template: 'shared/x'\n  end\nend\n")
    files = {"config/routes.rb": "Rails.application.routes.draw do\n  get '/s', to: 'p#s'\n  mount Web => '/w'\nend\n",
             "app/controllers/p_controller.rb": ctl, "app/views/shared/x.html.erb": "<%= params[:q] %>",
             "views/x.erb": "x"}
    web = modular("erb File.read('app/views/shared/x.html.erb')")
    _, found = run(tmp_path, web, None, files, fws=("rails", "sinatra"))
    assert not any(f.confidence is None and f.file.startswith("app/views") for f in found)


def test_the_rack_escaper_is_not_touched_in_a_rails_app(tmp_path):
    ctl = ("class PController < ActionController::Base\n  def s\n    @q = Rack::Utils.escape_html(params[:q])\n  end\nend\n")
    files = {"config/routes.rb": "Rails.application.routes.draw do\n  get '/s', to: 'p#s'\nend\n",
             "app/controllers/p_controller.rb": ctl, "app/views/p/s.html.erb": "<%== @q %>"}
    _, found = run(tmp_path, "x = 1\n", None, files, fws=("rails",))
    assert [f.check_id for f in found] == ["RB-XSS-001"]


def test_a_namespaced_app_s_setting_counts(tmp_path):
    web = f"require 'sinatra/base'\nmodule A\n  class Web < Sinatra::Base\n    {ON}\n    get '/p' do\n      erb :p\n    end\n  end\nend\n"
    _, found = run(tmp_path, web, "<%= params[:q] %>", lock=ERUBI)
    assert got(found) == []


def test_an_unrendered_sinatra_template_is_review(tmp_path):
    _, found = run(tmp_path, classic("'ok'"), "<%= params[:q] %>")
    assert got(found) == REVIEW
