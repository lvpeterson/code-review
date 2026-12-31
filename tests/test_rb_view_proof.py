"""What makes a form quiet is proof (the receiver's class, or every meaning of a name), never one lucky name; and
what an action or a helper hands to a shared template is never lost."""
import pytest

from test_rb_rules_taint import engine, rails, taint_of
from test_rb_view_flow import ASSIGN, found, said, short, site

LAYOUT = "layouts/application.html.erb"


def kinds(findings):
    return sorted({f.check_id for f in findings})


# -- N1: a layout or shared partial is read again for every action's own values ----------------------------------------

@pytest.mark.parametrize("out, rule", [
    ('<a href="<%= nav %>">x</a>', "RB-XSS-002"), ("<%== nav %>", "RB-XSS-001"),
    ('<script>var a = "<%= nav %>";</script>', "RB-XSS-004"),
])
def test_a_value_read_behind_a_helper_is_kept_after_a_clean_action(tmp_path, out, rule):
    extra = ("  helper_method :nav\n  def index\n    @x = 'k'\n  end\n  private\n  def nav\n    back\n  end\n"
             "  def back\n    @x\n  end")
    got = found(tmp_path, "    @x = params[:x]", {LAYOUT: out + "<%= yield %>", "posts/index.html.erb": "i",
                                                 "show": "s"},
                extra=extra, route='  get "posts/index", to: "posts#index"\n  get "posts/show", to: "posts#show"')
    assert rule in kinds(got), short(got)


# -- N2 / V3: a record of a record ---------------------------------------------------------------------------------------

SITE = {
    "app/models/company.rb": "class Company < ApplicationRecord\nend\n",
    "app/models/page.rb": "class Page < ApplicationRecord\n  belongs_to :website\n  belongs_to :homepage\nend\n",
}
EMPTY = {"db/schema.rb": 'ActiveRecord::Schema.define do\n  create_table "companies" do |t|\n  end\nend\n'}


@pytest.mark.parametrize("schema", [{}, EMPTY])
@pytest.mark.parametrize("out", ["<%= link_to 'x', @c.website %>", '<a href="<%= @c.website %>">x</a>',
                                 "<%= link_to 'x', @c.homepage %>"])
def test_another_models_association_does_not_quiet(tmp_path, schema, out):
    got = found(tmp_path, "    @c = Company.find(1)", {"show": out}, files={**SITE, **schema})
    assert kinds(got) == ["RB-XSS-002"]


def test_another_models_association_does_not_quiet_a_helper(tmp_path):
    helper = {"app/helpers/a_helper.rb": "module AHelper\n  def t1\n    c = Company.find(params[:id])\n"
                                         "    link_to 'x', c.website\n  end\nend\n"}
    got = found(tmp_path, "    @a = 1", {"show": "<%= t1 %>"}, files={**SITE, **helper})
    assert kinds(got) == ["RB-XSS-002"]


SCHEMA = {
    "db/schema.rb": 'ActiveRecord::Schema.define do\n  create_table "posts" do |t|\n    t.string "slug"\n'
                    '    t.string "title"\n    t.string "kind"\n    t.json "meta"\n    t.string "packed"\n  end\n'
                    '  create_table "users" do |t|\n    t.string "name"\n  end\nend\n',
    "app/models/concerns/owned.rb": "module Owned\n  extend ActiveSupport::Concern\n  included do\n"
                                    "    belongs_to :owner,\n               class_name: 'User'\n"
                                    "    has_many :keys\n  end\nend\n",
    "app/models/post.rb": "class Post < ApplicationRecord\n  include Owned\n"
                          "  belongs_to :target, polymorphic: true\n  serialize :packed\n"
                          "  def label\n    \"#{id}-#{title.parameterize}\"\n  end\n"
                          "  def options\n    { host: title }\n  end\n"
                          "  def short\n    return nil unless title\n    title.delete_prefix('a') || kind\n  end\n"
                          "  def mixed\n    return meta if title\n    'x'\n  end\nend\n",
    "app/models/user.rb": "class User < ApplicationRecord\nend\n",
    "app/models/key.rb": "class Key < ApplicationRecord\nend\n",
}
# a Post that is known, and `@any` of which nothing is known
BODY = "    @post = Post.find(params[:id])\n    @any = Post.find(1).title\n    @q = params[:q]"


POSTS = '  get "posts/show", to: "posts#show"\n  resources :posts'     # the names a quiet link uses


def view(tmp_path, out, files=None, **views):
    return found(tmp_path, BODY, {"show": out, **views}, files={**SCHEMA, **(files or {})}, route=POSTS)


@pytest.mark.parametrize("out", [
    "<%= link_to 'x', @post.owner %>", "<%= link_to 'x', @post.target %>", "<%= link_to 'x', @any.owner %>",
    "<%= form_with url: @post.owner do %><% end %>",
])
def test_an_association_of_a_concern_is_a_record(tmp_path, out):
    assert view(tmp_path, out) == []


@pytest.mark.parametrize("other", [
    "class Presenter\n  def owner\n    @h\n  end\nend\n",
    "class Presenter\n  attr_reader :owner\nend\n",
    "class Presenter\n  delegate :owner, to: :thing\nend\n",
])
def test_a_text_meaning_of_the_name_counts_where_the_class_is_unknown(tmp_path, other):
    extra = {"app/models/presenter.rb": other}
    assert view(tmp_path, "<%= link_to 'x', @post.owner %>", extra) == []
    got = view(tmp_path, "<%= link_to 'x', @any.owner %>", extra)
    assert kinds(got) == ["RB-XSS-002"]


def test_a_method_returning_a_record_is_a_record_meaning(tmp_path):
    extra = {"app/models/presenter.rb": "class Presenter\n  def owner\n    User.find_by(id: @i)\n  end\nend\n"}
    assert view(tmp_path, "<%= link_to 'x', @any.owner %>", extra) == []


@pytest.mark.parametrize("extra", [
    "class Post\n  def owner\n    title\n  end\nend\n",
    "class Post\n  attr_accessor :owner\nend\n",
])
def test_an_association_overridden_by_text_stays(tmp_path, extra):
    got = view(tmp_path, "<%= link_to 'x', @post.owner %>", {"app/models/note.rb": extra})
    assert kinds(got) == ["RB-XSS-002"]


# -- V2: an argument that cannot be a hash ------------------------------------------------------------------------------

@pytest.mark.parametrize("out", [
    "<%= link_to 'x', post_url(@post.slug) %>", "<%= link_to 'x', post_url(@post.label) %>",
    "<%= link_to 'x', post_url(@post.short) %>", "<%= link_to 'x', post_url(params[:q].to_s) %>",
    "<%= link_to 'x', post_url(@post.slug, \"a-#{@q}\", 1) %>",
    "<%= link_to 'x', @q ? post_url(@post.slug) : posts_path(q: @q) %>",
    "<%= form_with url: (@q ? post_url(@post.label) : posts_path) do %><% end %>",
    "<%= form_with url: post_url(id: params[:q]) do %><% end %>",
    '<a href="<%= @q ? post_url(@post.slug) : posts_path %>">x</a>',
])
def test_an_argument_that_cannot_be_a_hash_is_quiet(tmp_path, out):
    other = {"app/models/presenter.rb": "class Presenter\n  def slug\n    { host: @h }\n  end\n"
                                        "  attr_reader :label, :short\nend\n"}
    assert view(tmp_path, out, other) == []


@pytest.mark.parametrize("out", [
    "<%= link_to 'x', post_url(@post.meta) %>", "<%= link_to 'x', post_url(@post.packed) %>",
    "<%= link_to 'x', post_url(@post.options) %>", "<%= link_to 'x', post_url(@post.mixed) %>",
    "<%= link_to 'x', post_url(params.permit(:host)) %>", "<%= link_to 'x', post_url(1, host: @post.slug) %>",
    "<%= link_to 'x', url_for(params[:q].to_s) %>",
    "<%= link_to 'x', @q ? post_url(@post.options) : posts_path %>",
    "<%= link_to 'x', @q ? post_url(@post.slug) : @post.title %>",
])
def test_an_argument_that_may_bring_a_host_stays(tmp_path, out):
    assert view(tmp_path, out), out


@pytest.mark.parametrize("out", ["<%= link_to 'x', post_url(@any.slug) %>",
                                 "<%= link_to 'x', post_url(@any.label) %>"])
def test_unknown_class_needs_every_meaning_to_be_text(tmp_path, out):
    assert view(tmp_path, out) == []
    other = {"app/models/presenter.rb": "class Presenter\n  def slug\n    @h\n  end\n  def label\n    @h\n  end\nend\n"}
    assert view(tmp_path, out, other), out


def test_a_redirect_with_a_request_string_is_quiet(tmp_path):
    assert rails(tmp_path, "    redirect_to post_url(params[:id].to_s)", SCHEMA, route=POSTS) == []


# -- V4: render of a has_many ---------------------------------------------------------------------------------------------

KEY = {"keys/_key.html.erb": "x"}


def test_render_of_a_has_many_from_a_concern_is_no_path(tmp_path):
    assert view(tmp_path, "<%= render @post.keys %><%= render @any.keys %>", **KEY) == []


@pytest.mark.parametrize("out", ["<%= render @post.parts %>", "<%= render params[:q] %>"])
def test_render_of_a_known_class_method_that_is_text_stays(tmp_path, out):
    other = {"app/models/part.rb": "class Post\n  def parts\n    params[:k]\n  end\nend\n"}
    got = view(tmp_path, out, other, **KEY)
    assert "RB-PATH-001" in kinds(got), short(got)


# -- V7: a constant of literals mapped into markup ------------------------------------------------------------------------

LINKS = "module AHelper\n  LINKS = { 'a' => ['x', 'y'] }.freeze\n  def bar\n    %s\n  end\nend\n"


@pytest.mark.parametrize("code, quiet", [
    ('LINKS.map { |k, v| "<b>#{k}</b>#{v[1..]}" }.join.html_safe', True),
    ('LINKS.map { |k, v| "<b>#{k}</b>#{v[0]}" }.join(" ").html_safe', True),
    ('LINKS.map { |k, v| "<b>#{k}</b>#{@x}" }.join.html_safe', False),
    ('LINKS.map { |k, v| "<b>#{k}</b>#{v[0]}" }.join(@sep).html_safe', False),
    ('@links.map { |k, v| "<b>#{k}</b>" }.join.html_safe', False),
    ('OTHER.map { |k| "<b>#{k}</b>" }.join.html_safe', False),
])
def test_a_constant_of_literals_mapped(tmp_path, code, quiet):
    helper = {"app/helpers/a_helper.rb": LINKS % code, "app/models/o.rb": "class O\n  OTHER = [ENV['A']]\nend\n"}
    got = view(tmp_path, "<%= bar %>", helper)
    assert (got == []) is quiet, short(got)


# -- N3: text given to a script element is script ---------------------------------------------------------------------------

@pytest.mark.parametrize("out", [
    '<%= javascript_tag "var a=\'#{@q}\'" %>', '<%= javascript_tag("var a=\'#{@post.title}\'", nonce: true) %>',
    '<%= content_tag(:script, "var a=\'#{@q}\'") %>', '<%= tag.script("var a=\'#{@q}\'") %>',
    "<%= javascript_tag render('c') %>", "<%= content_tag :script, render('c') %>",
    '<%= javascript_tag "var a=#{j @q}" %>', '<%= javascript_tag "var a=" + j(@q) %>',
    '<%= javascript_tag "var a=%s" % j(@q) %>',
])
def test_text_given_to_a_script_element(tmp_path, out):
    got = view(tmp_path, out, **{"posts/_c.html.erb": "var a='<%= @q %>';"})
    assert "RB-XSS-004" in kinds(got), short(got)


@pytest.mark.parametrize("out", [
    '<%= javascript_tag "var a=\'#{j @q}\'" %>', '<%= javascript_tag "var a=\'" + j(@q) + "\'" %>',
    "<%= javascript_tag \"var a=1\" %>",
    '<%= javascript_tag "var a=#{@post.meta.to_json}" %>', "<%= content_tag(:div, \"a #{@q}\") %>",
    '<%= content_tag(:script, "#{@q}", type: "text/template") %>',
])
def test_their_harmless_script_look_alikes(tmp_path, out):
    assert view(tmp_path, out) == [], out


def test_a_script_element_written_in_a_helper(tmp_path):
    helper = {"app/helpers/a_helper.rb": "module AHelper\n  def cfg\n    javascript_tag \"var a='#{params[:q]}'\"\n"
                                         "  end\nend\n"}
    assert "RB-XSS-004" in kinds(view(tmp_path, "<%= cfg %>", helper))


# -- N4: helper shapes that read the controller's variables ---------------------------------------------------------------

@pytest.mark.parametrize("out, rule", [('<a href="<%= x %>">', "RB-XSS-002"),
                                       ('<script>a("<%= x %>")</script>', "RB-XSS-004")])
def test_a_reader_made_a_helper_method_is_followed(tmp_path, out, rule):
    got = found(tmp_path, "    @x = params[:x]", {"show": out}, extra="  attr_reader :x\n  helper_method :x")
    assert rule in kinds(got), short(got)


NAV = {"app/helpers/a_helper.rb": "module AHelper\n  def nav\n    back\n  end\nend\n"}


def test_an_app_helper_calling_a_controller_helper_is_named(tmp_path):
    eng, got = site(tmp_path, "    @x = params[:x]", {"show": '<a href="<%= nav %>">'}, files=NAV,
                    extra="  helper_method :back\n  def back\n    @x\n  end")
    assert got or any("`back`" in r for r in said(eng)), said(eng)


def test_a_controller_helper_reading_nothing_of_the_request_is_no_gap(tmp_path):
    eng, got = site(tmp_path, "    @x = params[:x]", {"show": '<a href="<%= nav %>">'}, files=NAV,
                    extra="  helper_method :back\n  def back\n    @me ||= 'a'\n  end")
    assert got == [] and not any("`back`" in r for r in said(eng)), said(eng)
