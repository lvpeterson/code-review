"""decent_exposure: an `expose` is followed like a helper method of the controller that declares it."""
import pytest

from test_rb_entries import controller, routes
from test_rb_rules_taint import engine, taint_of, verdicts

SHOW = '  get "posts/show", to: "posts#show"'
CTL = "app/controllers/posts_controller.rb"
VIEW = "app/views/posts/show.html.erb"
FORMS = {
    "brace": "  expose(:u) {{ {0} }}",
    "do": "  expose :u do\n    {0}\n  end",
    "lambda": "  expose :u, -> {{ {0} }}",
    "bang": "  expose!(:u) {{ {0} }}",
}


GEM = {"Gemfile": "gem 'decent_exposure'\n"}
NO_GEM = {"Gemfile": "gem 'rails'\n"}


def run(tmp_path, head, body="", files=None, extra=""):
    eng = engine(tmp_path, {**GEM, "config/routes.rb": routes(SHOW), CTL: controller(body, head=head, extra=extra),
                            **(files or {})})
    return eng


def found(tmp_path, head, body="", files=None, **kw):
    return verdicts(taint_of(run(tmp_path, head, body, files, **kw)))


def plain_def(value):
    return f"  helper_method :u\n  def u\n    {value}\n  end"


USES = [("    redirect_to u, allow_other_host: true", "RB-REDIR-001"), ("    system(u)", "RB-INJ-002"),
        ("    File.read(u)", "RB-PATH-001"), ('    Post.where("a = #{u}")', "RB-INJ-001")]


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("use, rule", USES, ids=[u[1] for u in USES])
def test_every_form_reaches_the_sink_like_a_def(tmp_path, form, use, rule):
    value = "params[:u]"
    assert found(tmp_path, FORMS[form].format(value), use) == [(rule, None)]


def test_the_def_it_is_measured_against(tmp_path):
    assert found(tmp_path, plain_def("params[:u]"), "    system(u)") == [("RB-INJ-002", None)]


@pytest.mark.parametrize("form", FORMS)
@pytest.mark.parametrize("value", ['"fixed"', "params[:u].to_i"])
def test_a_harmless_value_is_quiet(tmp_path, form, value):
    assert found(tmp_path, FORMS[form].format(value), "    system(\"ls #{u}\")") == []


@pytest.mark.parametrize("files", [
    {VIEW: "<%= raw u %>"},
    {VIEW: "<%= render 'box' %>", "app/views/posts/_box.html.erb": "<%= u.html_safe %>"},
    {VIEW: "<p>x</p>", "app/views/layouts/application.html.erb": "<%= raw u %><%= yield %>"},
], ids=["view", "partial", "layout"])
def test_views_read_it(tmp_path, files):
    assert found(tmp_path, FORMS["brace"].format("params[:u]"), files=files) == [("RB-XSS-001", None)]


def test_escaped_in_a_view_is_quiet(tmp_path):
    assert found(tmp_path, FORMS["brace"].format("params[:u]"), files={VIEW: "<%= u %>"}) == []


def test_a_callback_and_another_expose_use_it(tmp_path):
    head = ("  before_action :check\n  expose(:u) { params[:u] }\n  expose(:v) { u }\n"
            "  def check\n    system(v)\n  end")
    assert found(tmp_path, head) == [("RB-INJ-002", None)]


def test_a_callback_may_be_the_expose(tmp_path):
    head = "  before_action :u\n  expose(:u) { system(params[:u]) }"
    assert found(tmp_path, head) == [("RB-INJ-002", None)]


@pytest.mark.parametrize("files, sup, head", [
    ({"app/controllers/base_controller.rb":
      "class BaseController < ApplicationController\n  expose(:u) { params[:u] }\nend\n"}, "BaseController", ""),
    ({"app/controllers/concerns/takes.rb":
      "module Takes\n  extend ActiveSupport::Concern\n  included do\n    expose(:u) { params[:u] }\n  end\nend\n"},
     "ApplicationController", "  include Takes"),
], ids=["parent", "concern"])
def test_inherited_and_concern_exposes(tmp_path, files, sup, head):
    eng = engine(tmp_path, {**GEM, "config/routes.rb": routes(SHOW), VIEW: "<%= raw u %>",
                            CTL: controller("    system(u)", head=head, sup=sup), **files})
    assert sorted(verdicts(taint_of(eng))) == [("RB-INJ-002", None), ("RB-XSS-001", None)]


@pytest.mark.parametrize("head, body", [
    ("  expose(:u) { params[:u] }", "    u = 'fixed'\n    system(u)"),
    ("  expose(:u) { params[:u] }\n  def u\n    'fixed'\n  end", "    system(u)"),
], ids=["local", "method"])
def test_a_local_or_a_def_of_the_same_name_wins(tmp_path, head, body):
    assert found(tmp_path, head, body) == []


def test_a_bare_expose_is_a_stored_record(tmp_path):
    got = found(tmp_path, "  expose :post", "    system(post.title)", files={VIEW: "<%= raw post.title %>"})
    assert sorted(got) == [("RB-INJ-002", "REVIEW"), ("RB-XSS-001", "REVIEW")]
    assert found(tmp_path, "  expose :post", "    system('ls')", files={VIEW: "<%= post.title %>"}) == []


def test_a_bare_plural_expose_is_stored_records(tmp_path):
    got = found(tmp_path, "  expose :posts", files={VIEW: "<% posts.each do |p| %><%= raw p.title %><% end %>"})
    assert got == [("RB-XSS-001", "REVIEW")]


def test_a_bare_expose_built_from_its_params(tmp_path):
    got = found(tmp_path, "  expose :post", "    redirect_to post.url, allow_other_host: true",
                extra="  def post_params\n    params.require(:post).permit(:url)\n  end")
    assert got == [("RB-REDIR-001", "REVIEW")]


def gaps(eng):
    return [r for _, _, r in eng.gaps if "`expose" in r and "decent_exposure:" not in r]


@pytest.mark.parametrize("head", [
    "  expose(:u, decorate: ->(x) { x }) { params[:u] }",
    "  expose(:u, scope: -> { Post }) { params[:u] }",
], ids=["decorate", "scope"])
def test_a_block_under_an_unread_option_is_review_and_named(tmp_path, head):
    eng = run(tmp_path, head, "    system(u)")
    assert verdicts(taint_of(eng)) == [("RB-INJ-002", "REVIEW")]
    assert len(gaps(eng)) == 1


@pytest.mark.parametrize("head", [
    "  expose :post, from: :holder", "  expose :post, scope: :mine", "  expose :thing", "  expose NAME",
    "  expose :u, MAKER",
], ids=["from", "scope", "no model", "name", "maker"])
def test_what_cannot_be_read_is_named(tmp_path, head):
    assert len(gaps(run(tmp_path, head))) == 1


@pytest.mark.parametrize("head", ["  expose :post", "  expose :post, id: :key", "  expose :thing, model: Post",
                                  "  expose :posts"])
def test_readable_forms_have_no_gap_of_their_own(tmp_path, head):
    assert gaps(run(tmp_path, head)) == []


def test_a_grape_entity_expose_is_no_method(tmp_path):
    entity = "class PostEntity < Grape::Entity\n  expose :title\n  expose(:u) { system(object.u) }\nend\n"
    eng = run(tmp_path, "", files={"app/entities/post_entity.rb": entity})
    assert gaps(eng) == []
    assert taint_of(eng) == []


ASSIGNS = {
    "action": ("", "    self.u = 'ok'\n"),
    "or_assign": ("", "    self.u ||= 'ok'\n"),
    "callback": ("  before_action :pin\n  def pin\n    self.u = 'ok'\n  end\n", ""),
    "callback block": ("  before_action { self.u = 'ok' }\n", ""),
    "send": ("", "    send(:u=, 'ok')\n"),
}


@pytest.mark.parametrize("assign", ASSIGNS)
@pytest.mark.parametrize("use, rule", USES[:2], ids=[u[1] for u in USES[:2]])
def test_a_name_that_is_also_assigned_is_review(tmp_path, assign, use, rule):
    head, before = ASSIGNS[assign]
    got = found(tmp_path, "  expose(:u) { params[:u] }\n" + head, before + use)
    assert got == [(rule, "REVIEW")]


def test_an_assigned_name_in_a_view_is_review(tmp_path):
    got = found(tmp_path, "  expose(:u) { params[:u] }", "    self.u = 'ok'", files={VIEW: "<%= raw u %>"})
    assert got == [("RB-XSS-001", "REVIEW")]


@pytest.mark.parametrize("files", [{}, {VIEW: "<%= raw u %>"}], ids=["action", "view"])
def test_what_is_assigned_is_read_back(tmp_path, files):
    body = "    self.u = params[:u]\n" + ("" if files else "    system(u)")
    got = found(tmp_path, "  expose(:u) { 'x' }", body, files=files)
    assert got == [("RB-XSS-001" if files else "RB-INJ-002", "REVIEW")]


def test_a_fixed_value_assigned_to_a_fixed_one_is_quiet(tmp_path):
    assert found(tmp_path, "  expose(:u) { 'x' }", "    self.u = 'ok'\n    system(u)") == []


@pytest.mark.parametrize("body", ["    self.other = 'ok'\n    system(u)", "    @u = 'ok'\n    system(u)"])
def test_another_name_assigned_changes_nothing(tmp_path, body):
    assert found(tmp_path, "  expose(:u) { params[:u] }", body) == [("RB-INJ-002", None)]


def test_an_assignment_in_an_unrelated_class_changes_nothing(tmp_path):
    model = {"app/models/post.rb": "class Post < ApplicationRecord\n  def a\n    self.u = 1\n  end\nend\n"}
    assert found(tmp_path, "  expose(:u) { params[:u] }", "    system(u)", files=model) == [("RB-INJ-002", None)]


@pytest.mark.parametrize("files", [{}, {VIEW: "<%= raw u %>"}], ids=["action", "view"])
def test_without_the_gem_nothing_is_certain(tmp_path, files):
    got = found(tmp_path, "  expose(:u) { params[:u] }", "" if files else "    system(u)", files={**NO_GEM, **files})
    assert got == [("RB-XSS-001" if files else "RB-INJ-002", "REVIEW")]


def test_without_the_gem_a_sink_inside_the_block_is_review(tmp_path):
    got = found(tmp_path, "  before_action :check\n  expose(:u) { system(params[:u]) }\n  def check\n    u\n  end",
                files=NO_GEM)
    assert got == [("RB-INJ-002", "REVIEW")]


@pytest.mark.parametrize("first, last", [("params[:u]", "'x'"), ("'x'", "params[:u]")], ids=["first", "last"])
@pytest.mark.parametrize("files", [{}, {VIEW: "<%= raw u %>"}], ids=["action", "view"])
def test_two_exposes_of_one_name_are_both_judged_as_review(tmp_path, first, last, files):
    head = f"  expose(:u) {{ {first} }}\n  expose(:u) {{ {last} }}"
    got = found(tmp_path, head, "" if files else "    system(u)", files=files)
    assert got == [("RB-XSS-001" if files else "RB-INJ-002", "REVIEW")]


def test_two_harmless_exposes_of_one_name_are_quiet(tmp_path):
    assert found(tmp_path, "  expose(:u) { 'x' }\n  expose(:u) { 'y' }", "    system(u)") == []


def test_the_same_name_in_a_parent_is_overridden(tmp_path):
    base = {"app/controllers/base_controller.rb":
            "class BaseController < ApplicationController\n  expose(:u) { 'x' }\nend\n"}
    eng = engine(tmp_path, {**GEM, "config/routes.rb": routes(SHOW), **base,
                            CTL: controller("    system(u)", head="  expose(:u) { params[:u] }", sup="BaseController")})
    assert verdicts(taint_of(eng)) == [("RB-INJ-002", None)]


def test_an_unread_option_is_review_in_a_view(tmp_path):
    got = found(tmp_path, "  expose(:u, scope: -> { Post }) { params[:u] }", files={VIEW: "<%= raw u %>"})
    assert got == [("RB-XSS-001", "REVIEW")]
