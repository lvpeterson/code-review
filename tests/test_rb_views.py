"""`views.py`: ERB becomes Ruby with the same line numbers, and every output knows where in the page it lands."""
import re

import pytest

from languages.ruby.engine.frontend import parse_source
from languages.ruby.engine.views import erb_to_ruby


def code(text, fmt="html"):
    out, gaps = erb_to_ruby(text, fmt)
    assert gaps == []
    assert not parse_source(out, "v.rb").errors, out
    return out


def contexts(text, fmt="html"):
    return [(kind, ctx) for kind, ctx in re.findall(r'__rb_(out|raw)\("(\w+)"', code(text, fmt))]


def line_of(out, word):
    return [i for i, line in enumerate(out.split("\n"), 1) if word in line]


@pytest.mark.parametrize("text, line", [
    ("<%= a_name %>", 1),
    ("x\ny\n<%= a_name %>", 3),
    ("<%\n  a = 1\n  b = 2\n%>\n<%= a_name %>", 5),
    ("<%= foo(1,\n       2) %>\n<%= a_name %>", 3),
    ("<%- if x -%>\n\n<%- end -%>\n<%= a_name %>", 4),
    ("<%# one\n two %>\n<%= a_name %>", 3),
    ("<%%\n literal %%>\n<%= a_name %>", 3),
    ('<%= "<div>" %>\n<%= a_name %>', 2),
    ("<% x = 1 # note %>\n<% y = 2 # other\n%>\n<%= a_name # why %>", 4),
])
def test_line_numbers_are_the_template_s(text, line):
    out = code(text)
    assert line_of(out, "a_name") == [line]
    assert out.count("\n") == text.count("\n")


def test_comments_and_escaped_tags_are_not_code():
    out = code("<%# secret(params) %> <%% other(params) %>")
    assert "secret" not in out and "other" not in out


def test_a_trailing_comment_does_not_eat_the_tags_after_it():
    out = code('<% x = 1 # note %><%= tail_name %> <%= "#{a} # not a comment" %>')
    assert "tail_name" in out and "not a comment" in out


@pytest.mark.parametrize("text, want", [
    ("<p><%= x %></p>", [("out", "html")]),
    ("<p><%== x %></p>", [("raw", "html")]),
    ('<div class="a <%= x %>">', [("out", "attr")]),
    ("<div title='<%= x %>'>", [("out", "attr")]),
    ('<a href="<%= x %>">', [("out", "url")]),
    ('<a href="  <%= x %>">', [("out", "url")]),
    ('<form action="<%= x %>">', [("out", "url")]),
    ('<button formaction="<%= x %>">', [("out", "url")]),
    ('<img src="<%= x %>">', [("out", "attr")]),
    ('<video src="<%= x %>">', [("out", "attr")]),
    ('<iframe src="<%= x %>">', [("out", "url")]),
    ("<img src=<%= x %>>", [("out", "url_unquoted")]),
    ('<object data="<%= x %>">', [("out", "url")]),
    ('<a data-url="<%= x %>">', [("out", "attr")]),
    ('<a href="/p/<%= x %>">', [("out", "attr")]),
    ('<a href="https://h.test/<%= x %>">', [("out", "attr")]),
    ('<a href="/p?q=<%= x %>">', [("out", "attr")]),
    ('<a href="<%= a %><%= x %>">', [("out", "url"), ("out", "urlmaybe")]),
    ('<a href="<% if a %>/p<% end %><%= x %>">', [("out", "urlmaybe")]),
    ('<a href="java<%= x %>">', [("out", "urlmaybe")]),
    ('<a href="javascript:go(\'<%= x %>\')">', [("out", "script")]),
    ('<a\n  href=\n  "\n<%= x %>"\n>', [("out", "url")]),
    ('<a\n  title="one\n  two <%= x %>">', [("out", "attr")]),
    ("<a title=<%= x %>>", [("out", "unquoted")]),
    ("<a title=a<%= x %>>", [("out", "unquoted")]),
    ("<a href=<%= x %>>", [("out", "url_unquoted")]),
    ("<div <%= x %>>", [("out", "unquoted")]),
    ('<iframe srcdoc="<%= x %>"></iframe>', [("out", "srcdoc")]),
    ('<a onclick="go(\'<%= x %>\')">', [("out", "script")]),
    ('<script>var a = "<%= x %>";</script><p><%= y %></p>', [("out", "script"), ("out", "html")]),
    ('<script type="text/javascript">\n<%= x %>\n</script >\n<%= y %>', [("out", "jsbare"), ("out", "html")]),
    ('<script src="<%= x %>"></script><%= y %>', [("out", "url"), ("out", "html")]),
    ('<script type="application/json"><%= x %></script>', [("out", "html")]),
    ('<script>a()</script><script>b(<%== x %>)</script>', [("raw", "jsbare")]),
    ("<!-- <script> --><%= x %>", [("out", "html")]),
    ("<p>a < b</p><%= x %>", [("out", "html")]),
    ("<style>a { color: <%= x %> }</style><%= y %>", [("out", "html"), ("out", "html")]),
    ('<%= javascript_tag do %>\n  var a = "<%= x %>";\n  <% if y %><%= z %><% end %>\n<% end %>\n<%= w %>',
     [("out", "script"), ("out", "jsbare"), ("out", "html")]),
])
def test_contexts(text, want):
    assert contexts(text) == want


def test_a_js_template_is_all_script_strings_told_apart_and_other_formats_are_plain():
    assert contexts("$('#a').html('<%= x %>'); <%== y %>", "js") == [("out", "script"), ("raw", "jsbare")]
    for fmt in ("json", "text"):
        assert contexts('<a href="<%= x %>"><script><%= y %></script>', fmt) == [("out", "html"), ("out", "html")]


@pytest.mark.parametrize("text", [
    "<%= form_with url: a do |f| %>\n  <%= f.text_field :x %>\n<% end %>",
    "<%= link_to a do %>x<% end %>",
    "<% items.each { |i| %>\n<%= i %>\n<% } %>",
    "<%= items.each do |i| -%>\n<%= i %>\n<%- end -%>",
    "<% if a %>\n<%= b %>\n<% elsif c %>\n<% else %>\n<%= d %>\n<% end %>",
    "<% case a %>\n<% when 1 %><%= b %><% end %>",
    "<%= x if y %> <%= link_to 'a', b unless c %> <%= yield %> <%= yield :head %>",
    "<% content_for :head do %><%= raw x %><% end %>",
    "<%= render 'a', b: 1 %>",
])
def test_blocks_stay_valid_ruby(text):
    out = code(text)
    assert out.count("\n") == text.count("\n")


def test_an_unclosed_tag_is_a_gap():
    out, gaps = erb_to_ruby("<p>\n<%= a_name", "html")
    assert [line for line, _ in gaps] == [2]
