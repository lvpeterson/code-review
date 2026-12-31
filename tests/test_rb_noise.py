"""What real apps showed to be noise, each beside its dangerous neighbour, which must stay."""
import pytest

from test_rb_rules_taint import SHOW, rails

CMD, SQL, XSS, REDIR, LINK, CODE, PATH = ("RB-INJ-002", "RB-INJ-001", "RB-XSS-001", "RB-REDIR-001", "RB-XSS-002",
                                          "RB-INJ-003", "RB-PATH-001")
SCHEMA = """ActiveRecord::Schema.define do
  create_table "docs" do |t|
    t.string "title"
    t.text "body"
    t.integer "size"
    t.boolean "live"
    t.datetime "sent_at"
    t.bigint "owner_id"
    t.string "external_id"
    t.string "url"
  end
end
"""
FILES = {"db/schema.rb": SCHEMA,
         "app/models/doc.rb": "class Doc < ApplicationRecord\n  belongs_to :owner\n  def address\n    url\n  end\nend\n",
         "app/models/owner.rb": "class Owner < ApplicationRecord\n  has_many :docs\nend\n",
         "app/components/card_component.rb": "class CardComponent\n  def initialize(x)\n    @x = x\n  end\nend\n"}
FIND = "    doc = Doc.find(params[:id])\n"


def of(tmp_path, body, rule, **kw):
    return [f for f in rails(tmp_path, body, files={**FILES, **kw.pop("files", {})}, **kw) if f.check_id == rule]


def confidences(found):
    return [f.confidence for f in found]


def quiet(tmp_path, body, **kw):
    kw.setdefault("route", SHOW + "\n  resources :docs, :posts")     # the names a quiet link uses
    found = rails(tmp_path, body, files={**FILES, **kw.pop("files", {})}, **kw)
    assert [(f.check_id, f.description) for f in found] == [], body


# -- N1: a record found by a request value ------------------------------------------------------------------------------

@pytest.mark.parametrize("finder", [
    "Doc.find(params[:id])", "Doc.find_by(title: params[:id])", "Doc.where(title: params[:id]).first",
    "current_user.docs.find(params[:id])", "Owner.find(1).docs.find(params[:id])", "@account.docs.find(params[:id])",
    "@account.docs.where(title: params[:id]).first",
])
def test_a_found_record_is_not_the_request(tmp_path, finder):
    quiet(tmp_path, f"    doc = {finder}\n    redirect_to doc")
    found = of(tmp_path / "b", f"    doc = {finder}\n    system(\"ls #{{doc.title}}\")", CMD)
    assert confidences(found) == ["REVIEW"], finder
    assert "stored data" in found[0].description and "not the request" in found[0].description


@pytest.mark.parametrize("use, rule", [
    ('system("ls #{doc.title}")', CMD), ('Doc.where("a = \'#{doc.title}\'")', SQL), ("eval(doc.body)", CODE),
    ("File.read(doc.title)", PATH), ("redirect_to doc.url, allow_other_host: true", REDIR),
    ("Net::HTTP.get(URI(doc.url))", "RB-SSRF-001"), ("doc.body.html_safe", XSS), ("Marshal.load(doc.body)", "RB-DESER-001"),
    ('system("ls #{doc.anything}")', CMD), ('system("ls #{doc.external_id}")', CMD),
])
def test_stored_text_at_a_dangerous_place_is_review(tmp_path, use, rule):
    assert confidences(of(tmp_path, FIND + "    " + use, rule)) == ["REVIEW"], use


@pytest.mark.parametrize("use", [
    "redirect_to doc", 'Rails.logger.info("d #{doc.title}")', 'link_to "x", doc',
    'Doc.where("a = #{doc.size}")', 'Doc.where("a = #{doc.live} and b = #{doc.sent_at}")',
    'Doc.where("a = #{doc.owner_id} and b = #{doc.id}")', 'Doc.where("a = #{doc.parent_id}")',
    'Doc.where("a in (#{Doc.where(live: true).map(&:id).join(\',\')})")',
])
def test_a_harmless_use_of_a_record_is_quiet(tmp_path, use):
    quiet(tmp_path, FIND + "    " + use)


@pytest.mark.parametrize("make", [
    "doc = Doc.new(title: params[:t])", "doc = Doc.create(title: params[:t])",
    "doc = Doc.find(1)\n    doc.update(title: params[:t])", "doc = Doc.find(1)\n    doc.assign_attributes(params[:doc])",
    "doc = Doc.find(1)\n    doc.title = params[:t]",
])
def test_a_record_keeps_the_request_attributes_it_was_given(tmp_path, make):
    found = of(tmp_path, f"    {make}\n    system(\"ls #{{doc.title}}\")", CMD)
    assert found and "params" in found[0].description, make


# -- N2: redirects to the app's own addresses ---------------------------------------------------------------------------

@pytest.mark.parametrize("target", [
    "doc", "doc.owner", "[:admin, doc]", "doc_path(doc)", "doc_url(doc)",
    "Rails.application.routes.url_helpers.doc_path(doc)", "main_app.doc_path(doc)", "request.original_url",
])
def test_a_redirect_to_the_apps_own_address_is_quiet(tmp_path, target):
    quiet(tmp_path, FIND + f"    redirect_to {target}")


@pytest.mark.parametrize("target", ["doc.url", "doc.homepage", "doc.address", "doc.website_url", "back_url"])
def test_an_address_the_app_does_not_build_from_routes_stays(tmp_path, target):
    extra = "  private\n  def back_url\n    params[:back]\n  end"
    assert of(tmp_path, FIND + f"    redirect_to {target}", REDIR, extra=extra), target


# -- N3: render of an object --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("body", [
    "    render CardComponent.new(params[:q])", "    c = CardComponent.new(params[:q])\n    render c",
    "    render OtherComponent.new(title: params[:q])", "    render link_to('x', posts_path(q: params[:q]))",
])
def test_render_of_a_new_object_is_quiet(tmp_path, body):
    quiet(tmp_path, body)


@pytest.mark.parametrize("body", [
    "    render params[:x]", "    x = params[:x]\n    render x", "    render component.new(params[:x])",
    "    render String.new(params[:x])", "    c = CardComponent.new(1)\n    c = params[:x] if params[:y]\n    render c",
])
def test_render_of_an_unknown_value_stays(tmp_path, body):
    assert of(tmp_path, body, PATH), body


# -- N4: link targets ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("target", [
    "doc_path(params[:q])", '"/docs/#{params[:q]}"', '"https://example.org/#{params[:q]}"',
    '"#{request.path}?q=#{params[:q]}"', "request.fullpath", '"#{doc_path(1)}?q=#{params[:q]}"',
])
def test_a_link_with_a_fixed_start_is_quiet(tmp_path, target):
    for i, verb in enumerate(("link_to", "button_to")):
        quiet(tmp_path / str(i), f'    {verb} "x", {target}')


@pytest.mark.parametrize("target", [
    "params[:q]", '"/#{params[:q]}"', '"//#{params[:q]}"', '"https://#{params[:q]}"', '"#{params[:q]}/x"',
])
def test_a_link_that_may_start_anywhere_stays(tmp_path, target):
    assert of(tmp_path, f'    link_to "x", {target}', LINK), target


# -- N5: names from a literal -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("body", [
    "    Post.send(:recent)", "    [:a, :b].each { |m| Post.public_send(m) }",
    "    %w[a b].each { |m| \"#{m}_post\".classify.constantize }",
    "    { title: params[:t], body: params[:b] }.each { |k, v| @post.send(\"#{k}=\", v) }",
    "    { a: :x, b: :y }.each { |k, v| Post.send(v) }", "    Post.send({ 'a' => :x }[params[:k]])",
    "    h = { title: params[:t] }\n    h.keys.each { |k| Post.send(k) }",
])
def test_a_name_from_a_literal_is_quiet(tmp_path, body):
    assert of(tmp_path, body, CODE) == [], body


@pytest.mark.parametrize("body", [
    "    Post.send(params[:m])", "    [params[:m]].each { |m| Post.public_send(m) }",
    "    { a: params[:m] }.each { |k, v| Post.send(v) }", "    params[:h].each { |k, v| Post.send(k) }",
    "    params[:c].constantize",
])
def test_a_name_from_the_request_stays(tmp_path, body):
    assert of(tmp_path, body, CODE), body


# -- N8: Arel and symbols -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("body", [
    "    Doc.select(*params[:f].map { |c| Doc.arel_table[c] })", "    Doc.select(*params[:f].map(&:to_sym))",
    "    Doc.order(Doc.arel_table[params[:c]].asc)", "    Doc.where(Doc.arel_table[:title].matches(params[:q]))",
    "    cols = params[:f].map { |c| Doc.arel_table[c] }\n    Doc.select(*cols)",
])
def test_arel_nodes_and_symbols_are_no_sql_text(tmp_path, body):
    assert of(tmp_path, body, SQL) == [], body


@pytest.mark.parametrize("body", [
    "    Doc.select(*params[:f])", "    Doc.select(*params[:f].map { |c| \"d.#{c}\" })",
    "    Doc.where(Arel.sql(params[:q]))",
])
def test_text_among_them_is_sql(tmp_path, body):
    assert of(tmp_path, body, SQL), body


# -- N9: one key of a built hash ----------------------------------------------------------------------------------------

def test_a_hash_read_by_key_gives_that_value(tmp_path):
    head = "    h = { dur: { 'a' => '1' }[params[:d]], name: params[:n] }\n"
    quiet(tmp_path, head + '    system("sleep #{h[:dur]}")')
    assert of(tmp_path / "b", head + '    system("sleep #{h[:name]}")', CMD)
    assert of(tmp_path / "c", head + '    h[:dur] = params[:x]\n    system("sleep #{h[:dur]}")', CMD)
    assert of(tmp_path / "d", head + '    system("sleep #{h[params[:k]]}")', CMD)
    assert of(tmp_path / "e", head + '    h = {} if params[:z]\n    h[:dur] = params[:x] if params[:y]\n'
              '    system("sleep #{h[:dur]}")', CMD)


# -- kept: what the trial found right -----------------------------------------------------------------------------------

def test_the_useful_findings_stay(tmp_path):
    body = "    doc = Doc.find(params[:id])\n    doc.body.html_safe"
    assert of(tmp_path, body, XSS)
    assert of(tmp_path / "b", "    File.read(\"cache/#{params[:id]}\")", PATH)
    assert of(tmp_path / "c", "    render json: {}, callback: params[:cb]", "RB-XSS-004")


# -- the found record itself --------------------------------------------------------------------------------------------

@pytest.mark.parametrize("body", [
    "    y = thing.docs.find(params[:q])\n    system(y)", "    system(Doc.find(params[:id]).to_s)",
    "    Doc.where(title: params[:id]).each { |d| system(d) }",
])
def test_the_record_itself_at_a_dangerous_place_is_review(tmp_path, body):
    assert confidences(of(tmp_path, body, CMD)) == ["REVIEW"], body


@pytest.mark.parametrize("body", [
    "    doc = Doc.find_by(title: params[:id]) || raise('x')\n    redirect_to doc",
    "    doc = Doc.find(params[:id])\n    \"#{doc.class}Policy\".constantize",
    "    rel = Doc.where(title: params[:id])\n    Doc.where(\"id in (#{rel.to_sql})\")",
    "    rel = Doc.where(title: params[:id])\n    Doc.where(\"id in (#{rel.pluck(:id).join(',')})\")",
    "    rel = Doc.where(title: params[:id])\n    Doc.where(\"id in (#{rel.ids.join(',')})\")",
])
def test_what_of_a_found_record_carries_no_text(tmp_path, body):
    quiet(tmp_path, body)


@pytest.mark.parametrize("make", ["find_or_create_by", "find_or_initialize_by"])
def test_a_finder_that_may_build_keeps_the_request_attributes(tmp_path, make):
    found = of(tmp_path, f"    doc = Doc.{make}(title: params[:t])\n    system(\"ls #{{doc.title}}\")", CMD)
    assert found and "params[:t]" in found[0].description
