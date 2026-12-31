"""decent_exposure: an `expose` is followed like a helper method of the controller that declares it."""
import time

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


def run(tmp_path, head, body="", files=None, extra="", sup="ApplicationController"):
    eng = engine(tmp_path, {**GEM, "config/routes.rb": routes(SHOW), CTL: controller(body, head=head, extra=extra, sup=sup),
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


def test_the_same_name_in_a_parent_is_review(tmp_path):
    base = {"app/controllers/base_controller.rb":
            "class BaseController < ApplicationController\n  expose(:u) { 'x' }\nend\n"}
    eng = engine(tmp_path, {**GEM, "config/routes.rb": routes(SHOW), **base,
                            CTL: controller("    system(u)", head="  expose(:u) { params[:u] }", sup="BaseController")})
    assert verdicts(taint_of(eng)) == [("RB-INJ-002", "REVIEW")]


POST = {"app/models/post.rb": "class Post < ApplicationRecord\nend\n",
        "db/schema.rb": 'ActiveRecord::Schema.define do\n  create_table "posts" do |t|\n'
                        '    t.string "link"\n  end\nend\n'}
CREATE = "  def create\n    self.post = Post.new\n  end"
# every value a name may have is judged by itself: none hides another
HIDERS = {
    "written elsewhere": ("  expose :post", CREATE),
    "written by a callback": ("  expose :post\n  before_action :pin\n  def pin\n    self.post = Post.find(1)\n  end", ""),
    "written fixed": ("  expose(:post) { Post.first }", "  def create\n    self.post = 'x'\n  end"),
    "two blocks": ("  expose(:post) { Post.first }\n  expose(:post) { Post.last }", ""),
    "bare twice": ("  expose :post\n  expose :post", ""),
    "bare and block": ("  expose :post\n  expose(:post) { 'x' }", ""),
}


@pytest.mark.parametrize("case", HIDERS)
@pytest.mark.parametrize("use, rule", [("    system(post.link)", "RB-INJ-002"), ("    redirect_to post.link", "RB-REDIR-001"),
                                       ("    render html: post.link.html_safe", "RB-XSS-001")],
                         ids=["inj", "redirect", "html"])
def test_no_value_of_a_name_hides_another(tmp_path, case, use, rule):
    head, extra = HIDERS[case]
    got = found(tmp_path, head, use, files=POST, extra=extra)
    assert (rule, "REVIEW") in got and all(c == "REVIEW" for _, c in got)


@pytest.mark.parametrize("head, extra", [
    ("  expose(:post) { 'a' }", "  def create\n    self.post = 'b'\n  end"),
    ("  expose(:post) { 'a' }\n  expose(:post) { 'b' }", ""),
], ids=["written", "twice"])
def test_fixed_alternatives_are_quiet(tmp_path, head, extra):
    assert found(tmp_path, head, "    system(post)\n    redirect_to post", files=POST, extra=extra) == []


@pytest.mark.parametrize("head, files", [
    ("  before_action :u\n  expose(:u) { system(params[:u]) }", NO_GEM),
    ("  before_action :u\n  expose(:u) { system(params[:u]) }\n  expose(:u) { 1 }", {}),
    ("  before_action :u\n  expose(:u) { 1 }\n  expose(:u) { system(params[:u]) }", {}),
    ("  before_action { self.u = 1 }\n  before_action :u\n  expose(:u) { system(params[:u]) }", {}),
], ids=["no gem", "sink first", "sink last", "written"])
def test_a_callback_that_is_a_doubtful_expose_is_review(tmp_path, head, files):
    assert found(tmp_path, head, files=files) == [("RB-INJ-002", "REVIEW")]


@pytest.mark.parametrize("files", [NO_GEM, {}], ids=["no gem", "gem"])
def test_a_harmless_callback_that_is_an_expose_is_quiet(tmp_path, files):
    head = "  before_action :u\n  expose(:u) { system('ls') }\n  expose(:u) { 1 }"
    assert found(tmp_path, head, files=files) == []


def concern(name, line):
    return (f"module {name}\n  extend ActiveSupport::Concern\n  included do\n    {line}\n  end\nend\n")


def writes(value):
    return f"module Sets\n  def pin\n    self.u = {value}\n  end\nend\n"


def spread(tmp_path, block, other):
    """A concern exposes `u`; `other` (parent, concern or the class itself) writes it or exposes it again."""
    files = {"app/controllers/concerns/takes.rb": concern("Takes", f"expose(:u) {{ {block} }}")}
    head, sup = "  include Takes", "ApplicationController"
    kind, value = other
    if kind == "parent writes":
        sup = "BaseController"
        files["app/controllers/base_controller.rb"] = ("class BaseController < ApplicationController\n"
                                                       f"  before_action {{ self.u = {value} }}\nend\n")
    elif kind == "parent exposes":
        sup = "BaseController"
        files["app/controllers/base_controller.rb"] = ("class BaseController < ApplicationController\n"
                                                       f"  expose(:u) {{ {value} }}\nend\n")
    elif kind == "concern writes":
        head += "\n  include Sets"
        files["app/controllers/concerns/sets.rb"] = writes(value)
    elif kind == "concern exposes":
        head += "\n  include Again"
        files["app/controllers/concerns/again.rb"] = concern("Again", f"expose(:u) {{ {value} }}")
    elif kind == "class writes":
        head += f"\n  before_action {{ self.u = {value} }}"
    else:
        head += f"\n  expose(:u) {{ {value} }}"
    return found(tmp_path, head, "    system(u)", files=files, sup=sup)


OTHERS = ["parent writes", "parent exposes", "concern writes", "concern exposes", "class writes", "class exposes"]


@pytest.mark.parametrize("kind", OTHERS)
def test_a_concern_expose_shared_with_the_hierarchy_is_review(tmp_path, kind):
    assert spread(tmp_path, "params[:u]", (kind, "'f'")) == [("RB-INJ-002", "REVIEW")]


@pytest.mark.parametrize("kind", OTHERS)
def test_a_harmless_concern_expose_shared_with_the_hierarchy_is_quiet(tmp_path, kind):
    assert spread(tmp_path, "'g'", (kind, "'f'")) == []


def test_an_unread_option_is_review_in_a_view(tmp_path):
    got = found(tmp_path, "  expose(:u, scope: -> { Post }) { params[:u] }", files={VIEW: "<%= raw u %>"})
    assert got == [("RB-XSS-001", "REVIEW")]


@pytest.mark.parametrize("use, rule", [("    redirect_to post", "RB-REDIR-001"), ("    system(post.link)", "RB-INJ-002")],
                         ids=["redirect", "column"])
def test_a_request_value_beside_a_record_is_still_reported(tmp_path, use, rule):
    head = "  expose(:post) { Post.first }\n  expose(:post) { params[:x] }"
    assert found(tmp_path, head, use, files=POST) == [(rule, "REVIEW")]


def test_the_other_model_does_not_hide_a_column(tmp_path):
    files = {"app/models/post.rb": POST["app/models/post.rb"], "app/models/note.rb":
             "class Note < ApplicationRecord\nend\n",
             "db/schema.rb": POST["db/schema.rb"].replace("end\n", 'end\n  create_table "notes" do |t|\n'
                                                                  '    t.integer "link"\n  end\n', 1)}
    head = "  expose(:post) { Note.first }\n  expose(:post) { Post.first }"
    assert found(tmp_path, head, "    system(post.link)", files=files) == [("RB-INJ-002", "REVIEW")]


@pytest.mark.parametrize("body, confidence", [
    ("    self.u, b = 'ok', 1\n    system(u)", "REVIEW"),
    ("    b, self.u = 1, 'ok'\n    system(u)", "REVIEW"),
    ("    self.other, b = 'ok', 1\n    system(u)", None),
], ids=["first", "second", "another name"])
def test_a_name_among_several_assigned_at_once_is_written(tmp_path, body, confidence):
    assert found(tmp_path, "  expose(:u) { params[:u] }", body) == [("RB-INJ-002", confidence)]


def circle(names, values):
    return "\n".join(f"  expose(:n{i}) {{ n{(i + 1) % names} + n{(i + 7) % names} + n{i * 3 % names} + params[:x{v}] }}"
                     for i in range(names) for v in range(values))


def test_exposes_that_use_each_other_in_a_circle_are_cut_with_a_gap(tmp_path):
    started = time.process_time()
    eng = run(tmp_path, circle(12, 4), "    system(n0)")
    assert verdicts(taint_of(eng)) == [("RB-INJ-002", "REVIEW")]
    assert time.process_time() - started < 4
    assert any("no fixed point" in str(g) for g in eng.gaps)


def test_a_small_circle_of_exposes_still_carries_request_data(tmp_path):
    head = "  expose(:a) { b || params[:x] }\n  expose(:a) { 1 }\n  expose(:b) { a }"
    assert found(tmp_path, head, "    system(b)") == [("RB-INJ-002", "REVIEW")]
