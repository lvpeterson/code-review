"""Forms real apps write that are plainly harmless, each beside its dangerous neighbour."""
import pytest

from test_rb_rules_taint import rails
from test_rb_view_flow import ASSIGN, found, short

POST = "    @post = Post.find(params[:id])\n    @user = User.find(1)\n    @q = params[:q]\n    @item = @post.homepage"
MODELS = {
    "db/schema.rb": 'ActiveRecord::Schema.define do\n  create_table "posts" do |t|\n    t.string "slug"\n'
                    '    t.string "title"\n    t.string "homepage"\n    t.string "template_name"\n    t.json "options"\n'
                    '    t.datetime "made_at"\n  end\n  create_table "users" do |t|\n    t.string "name"\n  end\n'
                    "  create_table \"bans\" do |t|\n    t.integer \"banned_by_id\"\n  end\nend\n",
    "app/models/user.rb": "class User < ApplicationRecord\n  has_many :keys\n  belongs_to :invited_by, "
                          "class_name: 'User'\nend\n",
    "app/models/ban.rb": "class Ban < ApplicationRecord\n  belongs_to :banned_by, class_name: 'User'\nend\n",
    "app/models/key.rb": "class Key < ApplicationRecord\nend\n",
}


ROUTES = '  get "posts/show", to: "posts#show"\n  resources :posts\n  resource :profile\n  resources :pairs'


def view(tmp_path, out, **views):
    return found(tmp_path, POST, {"show": out, **views}, files=MODELS, route=ROUTES)


def kinds(findings):
    return sorted({f.check_id for f in findings})


# -- V1: a form's `select` is no SQL -----------------------------------------------------------------------------------

@pytest.mark.parametrize("out", [
    "<%= form_with url: '/p' do |f| %><%= f.select :role, options_for_select(['a'], params[:q]) %><% end %>",
    "<%= fields_for :x do |g| %><%= g.select :role, ['a', params[:q]] %><% end %>",
    "<%= form.select :role, @choices, {}, class: params[:q] %>",
    "<%= user_fields.select :role, User.pluck(:name), { selected: params[:q] } %>",
    "<%= builder.select :role, options_for_select(['a'], params[:q]) %>",
])
def test_a_form_select_is_no_sql(tmp_path, out):
    assert "RB-INJ-001" not in kinds(view(tmp_path, out))


@pytest.mark.parametrize("out", [
    '<%= Post.select("#{params[:q]}").size %>',
    "<% f = Post.where(a: 1) %><%= f.select(:id, params[:q]).size %>",
    '<%= f.select("#{params[:q]}").size %>',
    "<%= Post.select(:id, \"#{params[:q]}\").size %>",
    "<%= @user.keys.select(:id, params[:q]).size %>",
])
def test_a_select_of_records_is_sql(tmp_path, out):
    assert "RB-INJ-001" in kinds(view(tmp_path, out))


# -- V2: a route helper given columns cannot change the host -----------------------------------------------------------

@pytest.mark.parametrize("out", [
    "<%= link_to 'x', post_url(@post.slug) %>",
    "<%= link_to 'x', profile_url(@item.name) %>",
    "<%= link_to 'x', pair_url(@item.slug, @item.name, params: { q: @q }, anchor: @q, format: @q) %>",
    '<a href="<%= profile_url(@item.name) %>">x</a>',
])
def test_a_route_helper_with_columns_is_quiet(tmp_path, out):
    assert view(tmp_path, out) == []


@pytest.mark.parametrize("out", [
    "<%= link_to 'x', post_url(@item.settings) %>",
    "<%= link_to 'x', post_url(1, host: @post.slug) %>",
    "<%= link_to 'x', post_url(params.permit(:host)) %>",
    "<%= link_to 'x', url_for(params.permit(:host)) %>",
])
def test_a_route_helper_that_may_be_given_a_host(tmp_path, out):
    assert view(tmp_path, out), out


def test_a_column_name_the_project_defines_as_a_method_stays(tmp_path):
    files = {**MODELS, "app/models/presenter.rb": "class Presenter\n  def slug\n    { host: @h }\n  end\nend\n"}
    got = found(tmp_path, POST, {"show": "<%= link_to 'x', post_url(@item.slug) %>"}, files=files)
    assert kinds(got) == ["RB-XSS-002"]


def test_a_redirect_to_a_route_helper_with_a_column_is_quiet(tmp_path):
    assert rails(tmp_path, "    redirect_to post_url(@item.name)", MODELS) == []


# -- V3: a record of a record is the app's own page --------------------------------------------------------------------

@pytest.mark.parametrize("out", [
    "<%= link_to 'x', @item.banned_by %>",
    "<%= link_to 'x', @user.invited_by %>",
    "<% Ban.all.each do |ban| %><%= link_to 'x', ban.banned_by %><% end %>",
])
def test_an_association_is_a_page_of_the_app(tmp_path, out):
    assert view(tmp_path, out) == []


@pytest.mark.parametrize("out", ["<%= link_to 'x', @post.homepage %>", "<%= link_to 'x', @item.website %>"])
def test_a_column_or_an_unknown_method_stays(tmp_path, out):
    assert kinds(view(tmp_path, out)) == ["RB-XSS-002"]


def test_an_association_name_the_project_also_defines_stays(tmp_path):
    files = {**MODELS, "app/models/presenter.rb": "class Presenter\n  def banned_by\n    @h\n  end\nend\n"}
    got = found(tmp_path, POST, {"show": "<%= link_to 'x', @item.banned_by %>"}, files=files)
    assert kinds(got) == ["RB-XSS-002"]


# -- V4: `render` of records is no path --------------------------------------------------------------------------------

def test_render_of_an_association_is_no_path(tmp_path):
    assert view(tmp_path, "<%= render @user.keys %>", **{"keys/_key.html.erb": "x"}) == []


@pytest.mark.parametrize("out", ["<%= render params[:q] %>", "<%= render @post.template_name %>"])
def test_render_of_a_name_from_input_stays(tmp_path, out):
    assert "RB-PATH-001" in kinds(view(tmp_path, out))


# -- V5: an image address is never a script ----------------------------------------------------------------------------

@pytest.mark.parametrize("out", ["<%= image_tag @q %>", "<%= image_tag @post.homepage %>", "<%= avatar %>",
                                 '<img src="<%= @q %>">'])
def test_an_image_address_is_quiet(tmp_path, out):
    helper = {"app/helpers/a_helper.rb": "module AHelper\n  def avatar\n    image_tag(params[:q])\n  end\nend\n"}
    assert found(tmp_path, POST, {"show": out}, files={**MODELS, **helper}) == []


def test_a_project_image_tag_is_followed_like_any_helper(tmp_path):
    helper = {"app/helpers/a_helper.rb": "module AHelper\n  def image_tag(x)\n    link_to 'i', x\n  end\nend\n"}
    got = found(tmp_path, POST, {"show": "<%= image_tag @q %>"}, files={**MODELS, **helper})
    assert kinds(got) == ["RB-XSS-002"]


# -- V6: only what can come out counts ---------------------------------------------------------------------------------

@pytest.mark.parametrize("out", [
    '<div <%= "hidden" unless @q %>>x</div>',
    '<div <%= "hidden" if params[:q] %>>x</div>',
    '<div class=<%= params[:q] ? "a" : "b" %>>x</div>',
    '<div <%= params[:q] && "hidden" %>>x</div>',
    '<div <%= ("hidden" unless @post.title) %>>x</div>',
])
def test_a_condition_does_not_come_out(tmp_path, out):
    assert view(tmp_path, out) == []


@pytest.mark.parametrize("out", [
    '<div class=<%= @c ? params[:q] : "" %>>x</div>',
    "<div <%= params[:q] if @c %>>x</div>",
    '<div class=<%= @c && params[:q] %>>x</div>',
    '<div class=<%= params[:q] || "a" %>>x</div>',
])
def test_what_can_come_out_stays(tmp_path, out):
    assert kinds(view(tmp_path, out)) == ["RB-XSS-001"]


# -- V7: text built of numbers, formatted dates and constant literals --------------------------------------------------

LISTS = "<% LABELS = { a: '<b>a</b>' } %>"


@pytest.mark.parametrize("out", [
    '<%= "Page #{@page - 1}".html_safe %>', '<%= "Page #{@page + 1}".html_safe %>', "<%= raw(@n / 2) %>",
    '<%= "#{@post.made_at.strftime("%Y")}".html_safe %>', "<%= raw PostsController::LABELS[@k] %>",
    "<%= raw PostsController::LABELS.fetch(@k, 'x') %>", '<%= "#{@a.count} of #{@b.size}".html_safe %>',
])
def test_numbers_dates_and_constants_are_quiet(tmp_path, out):
    got = found(tmp_path, ASSIGN, {"show": out}, extra="  LABELS = { a: '<b>a</b>' }.freeze")
    assert got == [], short(got)


@pytest.mark.parametrize("out", [
    '<%= "Page #{@page}".html_safe %>', "<%= raw(@name + @other) %>", "<%= raw(@name * 2) %>",
    '<%= "#{@made.strftime(@fmt)}".html_safe %>', "<%= raw PostsController::OTHER[@k] %>",
    "<%= raw PostsController::LABELS.fetch(@k, @d) %>",
])
def test_their_neighbours_are_listed(tmp_path, out):
    got = found(tmp_path, ASSIGN, {"show": out},
                extra="  LABELS = { a: '<b>a</b>' }.freeze\n  OTHER = { a: ENV['A'] }.freeze")
    assert kinds(got) == ["RB-XSS-003"]


# -- V8: a target made of the current controller and action ------------------------------------------------------------

@pytest.mark.parametrize("out", [
    "<%= link_to 'x', { controller: controller_name, action: action_name, page: @q }.merge(q: @q) %>",
    "<%= link_to 'x', { controller: controller_name, action: action_name, page: @q.to_i - 1 }.merge(@extra) %>",
])
def test_a_target_without_an_address_of_its_own(tmp_path, out):
    assert view(tmp_path, out) == []


@pytest.mark.parametrize("out", [
    "<%= link_to 'x', { controller: controller_name }.merge(params.permit!) %>",
    "<%= link_to 'x', { controller: controller_name, host: @q }.merge(page: 1) %>",
    "<%= link_to 'x', { controller: controller_name }.merge(host: @q) %>",
])
def test_one_that_may_be_given_a_host_stays(tmp_path, out):
    assert view(tmp_path, out), out
