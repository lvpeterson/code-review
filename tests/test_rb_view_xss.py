"""RB-XSS-003: unescaped output of something that is no literal, where no request data was followed to it."""
import pytest

from languages.ruby._base import engine_for
from languages.ruby.engine.project import get_project
from test_rb_rules_taint import taint_of
from test_rb_view_flow import VIEW, site


def unproven(found):
    return sorted((f.file.rsplit("/", 1)[-1], f.line) for f in found if f.check_id == "RB-XSS-003")


def view(tmp_path, text, files=None, body="    @x = helper_thing"):
    return site(tmp_path, body, {"show": text}, files=files)


@pytest.mark.parametrize("out", [
    "<%== @x %>", "<%= raw @x %>", "<%= @x.html_safe %>", '<%= "<b>#{@x}</b>".html_safe %>',
    "<%= raw name %>", "<%= raw File.read(@x) %>", "<%= raw t(@x) %>", '<%= raw t("a.b", name: @x) %>',
    "<%= raw content_tag(:p, @x, nil, false) %>", "<%= raw simple_format(@x, {}, sanitize: false) %>",
    '<div data-v="<%== @x.to_json %>">', "<%= raw j(@x) %>", "<% a = @x %><%= raw a %>",
])
def test_unescaped_non_literals_are_review(tmp_path, out):
    _, got = view(tmp_path, out)
    assert [(f.check_id, f.confidence, f.severity) for f in got] == [("RB-XSS-003", "REVIEW", "medium")]


@pytest.mark.parametrize("out", [
    "<%= @x %>", '<%= raw "<br>" %>', "<%= '&nbsp;'.html_safe %>", '<%= raw(@x ? "a" : "b") %>',
    '<%= raw t("a.b") %>', '<%= I18n.t(".c_html", name: "x").html_safe %>',
    "<%= raw content_tag(:p, @x) %>", "<%= raw tag.p(@x) %>", "<%= link_to(@x, root_path).html_safe %>",
    "<%= raw safe_join([@x, @x]) %>", "<%= raw sanitize(@x) %>", "<%= raw simple_format(@x) %>",
    "<%= raw button_tag(@x) %>", "<%= raw image_tag('a.png') %>", "<%= raw render('a') %>",
    "<%= raw capture { @x } %>", "<%= raw content_for(:head) %>", "<%= raw yield %>", "<%= raw h(@x) %>",
    "<script>var a = <%== @x.to_json %>;</script>", "<%= raw json_escape(@x.to_json) %>",
    '<%= raw File.read(Rails.root.join("app", "assets", "a.svg")) %>',
    "<%= Rails.application.assets['a.svg'].to_s.html_safe %>", "<%= raw @x.to_i %>",
    '<% a = "<br>" %><%= raw a %>',
])
def test_what_is_safe_by_construction_is_quiet(tmp_path, out):
    _, got = view(tmp_path, out, files={"app/views/posts/_a.html.erb": "a"})
    assert unproven(got) == []


def test_to_json_is_not_proven_when_escaping_is_off(tmp_path):
    off = {"config/initializers/json.rb": "ActiveSupport.escape_html_entities_in_json = false\n"}
    _, got = view(tmp_path, "<script>var a = <%== @x.to_json %>;</script>", files=off)
    assert unproven(got) == [("show.html.erb", 1)]


def test_one_finding_per_line_and_none_beside_a_followed_value(tmp_path):
    _, got = view(tmp_path, "<%== @x %> <%== @y %>\n<%== params[:q] %> <%== @x %>")
    assert sorted((f.check_id, f.line) for f in got) == [("RB-XSS-001", 2), ("RB-XSS-003", 1)]


def test_ruby_code_is_covered_too(tmp_path):
    lib = {"lib/a.rb": "class A\n  def b(x)\n    x.html_safe\n  end\n\n  def c\n    'ok'.html_safe\n  end\nend\n"}
    _, got = view(tmp_path, "x", files=lib)
    assert unproven(got) == [("a.rb", 3)]


def test_a_template_that_is_no_page_is_not_counted(tmp_path):
    _, got = site(tmp_path, "", {"posts/show.text.erb": "<%== @x %>", "posts/show.json.erb": "<%== @x %>"})
    assert got == []


def test_many_findings_are_all_kept_and_counted_once(tmp_path):
    eng, got = view(tmp_path, "\n".join(["<%== @x %>"] * 51))
    assert len(unproven(got)) == 51
    assert len([n for n in eng.notes if "RB-XSS-003" in n and "51" in n]) == 1


def test_fifty_need_no_note(tmp_path):
    eng, _ = view(tmp_path, "\n".join(["<%== @x %>"] * 50))
    assert not any("RB-XSS-003" in n for n in eng.notes)


@pytest.mark.parametrize("name", ["show.html.haml", "show.html.slim"])
def test_haml_and_slim_are_a_gap_and_pattern_checked(tmp_path, name):
    text = ("%p!= @a\n"
            "!= @b\n"
            "== @c\n"
            "= @d.html_safe\n"
            "= raw(@e)\n"
            "- if @f == @g\n"
            "= @h\n"
            "!= \"<br>\"\n"
            "= t('.x').html_safe\n"
            "== render 'y'\n")
    eng, got = site(tmp_path, "", {f"posts/{name}": text})
    assert [line for _, line in unproven(got)] == [1, 2, 3, 4, 5]
    assert any("template language not modelled" in reason for _, _, reason in eng.gaps)
