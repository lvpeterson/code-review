"""Four places where request or stored data was lost silently: names that look like model metadata, the
`sanitize_sql` family, the route keys of `params` outside Rails and unescaped LDAP filter values."""
import pytest

from test_rb_flow2 import CMD, SQL, of, quiet, review, run
from test_rb_rules_taint import app, engine, rails, taint_of, verdicts

LDAP = "RB-INJ-005"

# -- 1: `columns` and `reflections` are metadata only of a model class ---------------------------------------------------

BOARDS = {
    "db/schema.rb": 'ActiveRecord::Schema.define do\n  create_table "boards" do |t|\n    t.string "title"\n  end\n'
                    '  create_table "columns" do |t|\n    t.string "name"\n  end\n'
                    '  create_table "reflections" do |t|\n    t.string "name"\n  end\n'
                    '  create_table "sheets" do |t|\n    t.string "columns"\n    t.string "reflections"\n'
                    '    t.string "columns_hash"\n  end\nend\n',
    "app/models/board.rb": "class Board < ApplicationRecord\n  has_many :columns\n  has_many :reflections\nend\n",
    "app/models/user.rb": "class User < ApplicationRecord\n  has_many :columns\nend\n",
    "app/models/sheet.rb": "class Sheet < ApplicationRecord\nend\n",
    "app/models/column.rb": "class Column < ApplicationRecord\nend\n",
    "app/models/reflection.rb": "class Reflection < ApplicationRecord\nend\n",
}

OF_A_RECORD = [
    "system(Board.first.columns.map(&:name).join)",
    "Board.find(params[:id]).columns.each { |c| system(c.name) }",
    "@board = Board.find_by(title: 'a')\n    system(@board.reflections.first.name)",
    "current_user.columns.each { |c| system(c.name) }",
    "Board.find_each { |b| b.reflections.each { |r| system(r.name) } }",
    "system(Sheet.first.columns)",
    "system(Sheet.find(params[:id]).reflections)",
    "sheet = Sheet.last\n    system(sheet.columns_hash)",
]


@pytest.mark.parametrize("code", OF_A_RECORD)
def test_columns_of_a_record_are_stored_data(tmp_path, code):
    assert "stored data" in review(tmp_path, "    " + code, CMD, BOARDS).description


@pytest.mark.parametrize("code", [
    "Board.columns.each { |c| system(c.name) }",
    "Board.reflections.values.each { |r| system(r.name) }",
    "system(Board.columns_hash['title'].name)",
    "Board.first.class.columns.each { |c| system(c.name) }",
    "Sheet.columns.each { |c| system(c.name) }",
    "system(Board.column_for_attribute(:title).name)",
])
def test_metadata_of_a_model_class_stays_quiet(tmp_path, code):
    quiet(tmp_path, "    " + code, BOARDS)


def test_metadata_in_a_class_method_of_the_model_stays_quiet(tmp_path):
    files = {**BOARDS, "app/models/board.rb": "class Board < ApplicationRecord\n  has_many :columns\n"
             "  def self.go\n    self.columns.each { |c| system(c.name) }\n  end\nend\n"}
    quiet(tmp_path, "    Board.go", files)


@pytest.mark.parametrize("define", [
    "def self.columns\n    Sheet.all\n  end", "scope :columns, -> { where(a: 1) }",
])
def test_a_model_class_that_defines_the_name_is_not_metadata(tmp_path, define):
    files = {**BOARDS, "app/models/sheet.rb": f"class Sheet < ApplicationRecord\n  {define}\nend\n"}
    review(tmp_path, "    Sheet.columns.each { |c| system(c.columns) }", CMD, files)


def test_columns_of_a_request_value_is_not_certain(tmp_path):
    review(tmp_path, "    system(params[:f].columns.first)", CMD, BOARDS)


# -- 2: `sanitize_sql` gives a string back unchanged --------------------------------------------------------------------

POSTS = {"app/models/post.rb": "class Post < ApplicationRecord\nend\n"}
STRING = "\"a = '#{params[:q]}'\""

UNCHANGED = [
    f"Post.where(Post.sanitize_sql({STRING}))",
    f"Post.where(Post.sanitize_sql_for_conditions({STRING}))",
    f"Post.where(ActiveRecord::Base.sanitize_sql({STRING}))",
    f"Post.where(Post.sanitize_sql_array([{STRING}]))",
    "Post.where(Post.sanitize_sql_array([\"a = '#{params[:q]}' AND b = ?\", 1]))",
    f"Post.update_all(Post.sanitize_sql_for_assignment({STRING}))",
    f"s = {STRING}\n    Post.where(Post.sanitize_sql(s))",
    f"a = [{STRING}]\n    Post.where(Post.sanitize_sql_array(a))",
    f"Post.where(Post.send(:sanitize_sql_array, [{STRING}]))",
    "Post.where(Post.sanitize_sql_array(params[:q]))",
    "Post.where(Post.sanitize_sql(params[:q]))",
    "Post.where(Post.sanitize_sql_array([\"a = %s\", params[:q]]))",
    "Post.where(Post.sanitize_sql_array([params[:q], 1]))",
    f"Post.connection.execute(Post.sanitize_sql({STRING}))",
    f"Post.where('b AND ' + Post.sanitize_sql({STRING}))",
]


@pytest.mark.parametrize("code", UNCHANGED)
def test_sanitize_sql_of_a_string_is_as_certain_as_without_it(tmp_path, code):
    assert [f.confidence for f in of(tmp_path, "    " + code, SQL, POSTS)] == [None], code


@pytest.mark.parametrize("given", ["params[:q]", STRING, f"[{STRING}]"])
def test_sanitize_sql_for_order_changes_nothing_without_a_question_mark(tmp_path, given):
    def seen(name, code):
        return [f.confidence for f in of(tmp_path / name, "    " + code, SQL, POSTS)]
    plain = seen("a", f"Post.order({given})")
    assert plain and seen("b", f"Post.order(Post.sanitize_sql_for_order({given}))") == plain


BOUND = [
    "Post.where(Post.sanitize_sql(['a = ?', params[:q]]))",
    "Post.where(Post.sanitize_sql_array(['a = ?', params[:q]]))",
    "Post.where(Post.sanitize_sql_array(['a = :q', { q: params[:q] }]))",
    "Post.where(Post.sanitize_sql_array(['a = :q', q: params[:q]]))",
    "Post.where(Post.sanitize_sql_array([\"a = '%s'\", params[:q]]))",
    "Post.where(Post.sanitize_sql_array([\"a LIKE '%x%' AND b = ?\", params[:q]]))",
    "Post.where(Post.sanitize_sql_array(['a IN (?)', *params[:ids]]))",
    "a = ['a = ?', params[:q]]\n    Post.where(Post.sanitize_sql_array(a))",
    "Post.where(Post.sanitize_sql_array([\"a = #{params[:n].to_i} AND b = ?\", params[:q]]))",
    "Post.where(Post.sanitize_sql_for_conditions(['a = ?', params[:q]]))",
    "Post.where(Post.sanitize_sql_for_conditions({ a: params[:q] }))",
    "Post.order(Post.sanitize_sql_for_order([Arel.sql('field(id, ?)'), params[:ids]]))",
    "Post.update_all(Post.sanitize_sql_for_assignment(['a = ?', params[:q]]))",
    "Post.update_all(Post.sanitize_sql_for_assignment({ a: params[:q] }))",
    "Post.where(Post.sanitize_sql_array(['a = ?', Post.first.title]))",
]


@pytest.mark.parametrize("code", BOUND)
def test_sanitize_sql_cleans_what_it_binds(tmp_path, code):
    assert of(tmp_path, "    " + code, SQL, POSTS) == [], code


UNSURE = [
    "Post.update_all(Post.sanitize_sql_for_assignment({ params[:k] => 1 }))",
    "Post.where(Post.sanitize_sql_for_conditions({ params[:k] => 1 }))",
    "Post.update_all(Post.sanitize_sql_for_assignment(params[:post].permit(:a).to_h))",
    "a = ['a = ?'] + [params[:q]]\n    Post.where(Post.sanitize_sql_array(a))",
    f"Post.where(Post.sanitize_sql_array([{STRING}, *@binds]))",
    "Post.where(Post.sanitize_sql(\"a = '#{Post.first.title}'\"))",
    "Post.where(Post.sanitize_sql(params[:post].permit(:a).to_h))",
    "Post.update_all(Post.sanitize_sql_for_assignment(params.permit(:a)))",
    "h = {}\n    h[params[:k]] = 1\n    Post.update_all(Post.sanitize_sql_for_assignment(h))",
]


@pytest.mark.parametrize("code", UNSURE)
def test_sanitize_sql_of_an_unknown_shape_is_review(tmp_path, code):
    review(tmp_path, "    " + code, SQL, POSTS)


@pytest.mark.parametrize("given", [
    "[\"name LIKE '%%%s%%' LIMIT %s\", params[:q], 10]", "[\"a = '%s' AND b = %s\", params[:q], params[:n].to_i]",
    "[\"%s = '%s'\", 'title', params[:q]]", "[\"a = %s AND b = '%s'\", params[:q], 1]", "[\"a = %s\", *params[:q]]",
])
def test_sanitize_sql_with_an_unquoted_place_among_several_is_review(tmp_path, given):
    # which value lands outside the quotes is not worked out
    review(tmp_path, f"    Post.where(Post.sanitize_sql_array({given}))", SQL, POSTS)


def test_request_data_in_the_statement_stays_certain_beside_several_values(tmp_path):
    code = f"    Post.where(Post.sanitize_sql_array([{STRING} + \" AND b = %s AND c = %s\", 1, 2]))"
    assert [f.confidence for f in of(tmp_path, code, SQL, POSTS)] == [None]


@pytest.mark.parametrize("call, found", [("clean(params[:q])", []), ("whole(params[:q])", [None])])
def test_sanitize_sql_in_a_model_method(tmp_path, call, found):
    files = {"app/models/post.rb": "class Post < ApplicationRecord\n"
             "  def self.clean(v)\n    where(sanitize_sql_array(['a = ?', v]))\n  end\n"
             "  def self.whole(v)\n    where(sanitize_sql_array([\"a = '#{v}'\"]))\n  end\nend\n"}
    assert [f.confidence for f in of(tmp_path, "    Post." + call, SQL, files)] == found


@pytest.mark.parametrize("code", [
    f"a = ['a = ?', params[:x]]\n    a[0] = {STRING}\n    Post.where(Post.sanitize_sql_array(a))",
    f"a = ['a = ?']\n    a << {STRING}\n    a.reverse!\n    Post.where(Post.sanitize_sql_array(a))",
    "Post.update_all(Post.sanitize_sql_for_assignment(params[:k] => 1))",
])
def test_sanitize_sql_of_a_changed_array_or_a_bare_hash_is_reported(tmp_path, code):
    assert of(tmp_path, "    " + code, SQL, POSTS), code


# -- 3: the route keys of `params` are request data outside Rails --------------------------------------------------------

ROUTE_KEYS = [
    "params[:action]", "params['action']", "params[:controller]", "params['controller']", "params.fetch(:action)",
    "params.dig(:action)", "params.values_at(:action).first", "params.slice(:action)", "params[:action][:x]",
    "params.fetch('controller', 'a')",
]


@pytest.mark.parametrize("read", ROUTE_KEYS)
@pytest.mark.parametrize("fws", ["sinatra", "grape"])
def test_route_keys_are_request_data_in_sinatra_and_grape(tmp_path, fws, read):
    found = app(tmp_path, f"  get '/a' do\n    system(\"x #{{{read}}}\")\n  end", fws)
    assert CMD in [f.check_id for f in found], (read, verdicts(found))      # a Sinatra body is also HTML


@pytest.mark.parametrize("fws", ["sinatra", "grape"])
def test_a_route_key_is_as_certain_as_another_key(tmp_path, fws):
    def seen(key):
        return verdicts(app(tmp_path / key, f"  get '/a' do\n    system(\"x #{{params[:{key}]}}\")\n  end", fws))
    assert seen("action") == seen("q")


@pytest.mark.parametrize("read", ROUTE_KEYS)
def test_route_keys_stay_quiet_in_a_rails_controller(tmp_path, read):
    quiet(tmp_path, f"    system(\"x #{{{read}}}\")")


@pytest.mark.parametrize("read", ["params.values_at(:action, :q)", "params.slice(:controller, :q)"])
def test_another_key_beside_a_route_key_is_reported_in_rails(tmp_path, read):
    assert [f.check_id for f in run(tmp_path, f"    system(\"x #{{{read}}}\")")] == [CMD]


def test_a_grape_api_in_a_rails_app_decides_by_its_class(tmp_path):
    files = {"app/api/api.rb": "class Api < Grape::API\n  get '/a' do\n    system(\"x #{params[:action]}\")\n  end\nend\n",
             "app/controllers/posts_controller.rb": "class PostsController < ApplicationController\n  def show\n"
                                                    "    system(\"x #{params[:action]}\")\n  end\nend\n",
             "config/routes.rb": "Rails.application.routes.draw do\n  get 'posts/show', to: 'posts#show'\n"
                                 "  mount Api => '/api'\nend\n"}
    found = taint_of(engine(tmp_path, files, ("rails", "grape")))
    assert [(f.check_id, f.file) for f in found] == [(CMD, "app/api/api.rb")]


@pytest.mark.parametrize("read", ["params[:action]", "params.values_at(:controller)"])
def test_a_route_key_in_a_rails_helper_stays_quiet(tmp_path, read):
    helper = f"module PostsHelper\n  def go\n    system(\"x #{{{read}}}\")\n  end\nend\n"
    quiet(tmp_path, "    go", {"app/helpers/posts_helper.rb": helper})


def test_a_route_key_in_a_class_that_serves_no_request_is_review(tmp_path):
    files = {"app/services/run.rb": "class Run\n  def go\n    system(\"x #{params[:action]}\")\n  end\nend\n"}
    review(tmp_path, "    Run.new.go", CMD, files)


# -- 4: `Net::LDAP::Filter.eq` does not escape --------------------------------------------------------------------------

def ldap(tmp_path, code):
    return of(tmp_path, "    " + code, LDAP)


@pytest.mark.parametrize("code", [
    "Net::LDAP::Filter.eq('uid', params[:q])",
    "Net::LDAP::Filter.ne('uid', params[:q])",
    "Net::LDAP::Filter.ge('uid', params[:q])",
    "Net::LDAP::Filter.le('uid', params[:q])",
    "Net::LDAP::Filter.eq('uid', \"#{params[:q]}*\")",
    "v = params[:q]\n    ldap.search(filter: Net::LDAP::Filter.eq('uid', v))",
    "f = Net::LDAP::Filter.eq('a', 'b') & Net::LDAP::Filter.eq(:uid, params[:q])",
    "::Net::LDAP::Filter.eq('uid', params[:q])",
    "Net::LDAP::Filter.eq(params[:attr], 'x')",
    "Net::LDAP::Filter.ne(params[:attr], 'x')",
])
def test_an_unescaped_ldap_filter_part_is_review(tmp_path, code):
    assert [f.confidence for f in ldap(tmp_path, code)] == ["REVIEW"], code


def test_the_ldap_review_says_why(tmp_path):
    assert "wildcard" in ldap(tmp_path, "Net::LDAP::Filter.eq('uid', params[:q])")[0].description


@pytest.mark.parametrize("code", [
    "Net::LDAP::Filter.equals('uid', params[:q])",
    "Net::LDAP::Filter.begins('uid', params[:q])",
    "Net::LDAP::Filter.ends('uid', params[:q])",
    "Net::LDAP::Filter.contains('uid', params[:q])",
    "Net::LDAP::Filter.eq('uid', Net::LDAP::Filter.escape(params[:q]))",
    "v = Net::LDAP::Filter.escape(params[:q])\n    Net::LDAP::Filter.eq('uid', \"#{v}*\")",
    "Net::LDAP::Filter.eq('uid', params[:q].to_i)",
    "Net::LDAP::Filter.eq('uid', '*')",
    "Net::LDAP::Filter.construct(\"(uid=#{Net::LDAP::Filter.escape(params[:q])})\")",
])
def test_an_escaped_or_fixed_ldap_filter_stays_quiet(tmp_path, code):
    assert ldap(tmp_path, code) == [], code


def test_an_escaped_ldap_value_is_still_request_data_elsewhere(tmp_path):
    assert [f.check_id for f in run(tmp_path, "    system(Net::LDAP::Filter.escape(params[:q]))")] == [CMD]


@pytest.mark.parametrize("read", ["params.fetch(:action, params[:q])", "params.fetch(:controller) { params[:q] }"])
def test_the_default_of_a_route_key_is_request_data_in_rails(tmp_path, read):
    assert of(tmp_path, f"    system(\"x #{{{read}}}\")", CMD), read


def test_a_colon_in_the_text_does_not_make_percent_s_safe(tmp_path):
    code = "    Post.where(Post.sanitize_sql_array([\"t <> '1:am' AND a = %s\", params[:q]]))"
    assert [f.confidence for f in of(tmp_path, code, SQL, POSTS)] == [None]


@pytest.mark.parametrize("code", [
    "Post.where(Post.sanitize_sql_array(['a = :q AND b = %s', { q: params[:q] }]))",
    "t = 'a = ?'\n    Post.where(Post.sanitize_sql_array([t, params[:q]]))",
])
def test_named_and_local_statements_clean_what_they_bind(tmp_path, code):
    assert of(tmp_path, "    " + code, SQL, POSTS) == [], code
