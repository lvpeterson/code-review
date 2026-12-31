"""`taint.evaluate` on one body: sources, propagation, sinks and how sure each finding is."""
import pytest

from languages.ruby.engine import taint
from languages.ruby.engine.frontend import parse_source
from languages.ruby.engine.project import get_project, reset_cache
from languages.ruby.engine.taint import CallResult, Env, Frame, evaluate
from languages.ruby.engine.taint_values import Origin, Value, Flow, cleanse

MODELS = {"app/models/post.rb": "class Post < ApplicationRecord\nend\n",
          "app/models/user.rb": "class User < ApplicationRecord\nend\n"}


@pytest.fixture(scope="module")
def root(tmp_path_factory):
    root = tmp_path_factory.mktemp("app")
    for rel, text in MODELS.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")
    (root / "Gemfile.lock").write_text("GEM\n  specs:\n    rails (7.1.0)\n", encoding="utf-8")
    return root


@pytest.fixture
def project(root):
    reset_cache()
    p = get_project(root)
    yield p
    reset_cache()


def frame(project, **kw):
    kw = {"cls": "PostsController", "singleton": False, "file": "c.rb", "framework": "rails", **kw}
    return Frame(project, **kw)


def run(project, src, env=None, **kw):
    f = parse_source(src, "c.rb")
    return evaluate(f.top, frame(project, **kw), env or Env())


def hits(project, src, **kw):
    out = run(project, src, **kw)
    return sorted({(h.kind, h.review, h.line) for h in out.hits if h.kind != "lookup"},     # record lookups: test_rb_rules_idor
                  key=lambda t: (t[2], t[0], t[1]))


def gaps(project):
    return [g.reason for g in project.gaps]


SQL = 'User.where("a = #{%s}")\n'

# -- sources and propagation ------------------------------------------------------------------------------------------


@pytest.mark.parametrize("src,expected", [
    (SQL % "params[:q]", [("sql", False, 1)]),
    ("User.where(params[:q])\n", [("sql", False, 1)]),
    ("q = params[:q]\nsql = 'a = ' + q\nUser.where(sql)\n", [("sql", False, 3)]),
    ("User.where(params[:a] || 'x')\n", [("sql", False, 1)]),
    ("User.where(flag ? params[:a] : 'x')\n", [("sql", False, 1)]),
    ("q = case kind\n    when 1 then params[:a]\n    else 'x'\n    end\nUser.where(q)\n", [("sql", False, 5)]),
    ("q = if flag\n      params[:a]\n    end\nUser.where(q)\n", [("sql", False, 4)]),
    ("q = begin\n      load\n    rescue\n      params[:a]\n    end\nUser.where(q)\n", [("sql", False, 6)]),
    ("q = 'x'\nq = params[:a] if flag\nUser.where(q)\n", [("sql", False, 3)]),
    ("User.where(\"#{params[:a].to_s.strip}\")\n", [("sql", False, 1)]),
    ("x = gem_call(params[:a])\nUser.where(x)\n", [("sql", True, 2)]),
    ("x = Thing.strip(params[:a])\nUser.where(x)\n", [("sql", True, 2)]),
    ("x = client.strip(params[:a])\nUser.where(x)\n", [("sql", True, 2)]),
    ("x = Rails.cache.fetch(params[:a])\nUser.where(x)\n", [("sql", True, 2)]),
    ("User.where(format('a = %s', params[:a]))\n", [("sql", False, 1)]),
    ("User.where(JSON.parse(request.body.read)['q'])\n", [("sql", False, 1)]),
    ("a, b = params[:a], 'x'\nUser.where(b)\nUser.where(a)\n", [("sql", False, 3)]),
    ("a, b = gem(params[:a])\nUser.where(b)\n", [("sql", True, 2)]),
])
def test_propagation(project, src, expected):
    assert hits(project, src) == expected


@pytest.mark.parametrize("src", [
    "User.where('a = ?', params[:q])\n", "User.where(name: params[:q])\n", SQL % "params[:q].to_i",
    SQL % "params[:controller]", SQL % "User.quote(params[:q])", "n = params[:q].length\nUser.where(\"#{n}\")\n",
    "User.where(\"#{params[:q] == 'a'}\")\n", "TABLE = {a: 'x'}\nUser.where(TABLE[params[:q]])\n",
    "User.where(settings[params[:q]])\n", "x = params[:q] && 'on'\nUser.where(x)\n",
    "x = params[:q] ? 'a' : 'b'\nUser.where(x)\n", "User.where(request.env['warden'].to_s)\n",
    "User.where(session[:q])\n", "q = params[:q]\nq = 'x'\nUser.where(q)\n",
])
def test_harmless(project, src):
    assert hits(project, src) == []


# -- mutation, aliases, branches, loops --------------------------------------------------------------------------------


@pytest.mark.parametrize("change", [
    "sql << params[:q]", "sql.concat(params[:q])", "sql += params[:q]", "sql << 'a' << params[:q]",
    "sql.insert(0, params[:q])", "sql.replace(params[:q])", "sql.prepend(params[:q])",
])
def test_string_mutators(project, change):
    assert hits(project, f"sql = 'x'\n{change}\nUser.where(sql)\n") == [("sql", False, 3)]


@pytest.mark.parametrize("src", [
    "a = []\nb = a\nb << params[:q]\nsystem(a[0])\n",
    "a = []\nb = a\na << params[:q]\nsystem(b[0])\n",
    "h = {}\nh[:a] = params[:q]\nsystem(h[:a])\n",
    "h = {}\nh[:a] ||= params[:q]\nsystem(h[:a])\n",
    "h = {x: {}}\nh[:x][:y] = params[:q]\nsystem(h)\n",
    "o = thing\no.cmd = params[:q]\nsystem(o.cmd)\n",
    "@list.push(params[:q])\nsystem(@list.first)\n",
])
def test_containers(project, src):
    assert hits(project, src) == [("cmd", "thing" in src, 4 if src.count("\n") == 4 else 3 if src.count("\n") == 3
                                   else 2)]


def test_merge_bang_taints_options(project):
    assert hits(project, "opts = {}\nopts.merge!(params.to_unsafe_h)\nsystem(opts[:cmd])\n") == [("cmd", False, 3)]


def test_rebinding_ends_an_alias(project):
    assert hits(project, "a = 'x'\nb = a\nb = 'y'\nb << params[:q]\nsystem(a)\n") == []


def test_mutated_array_is_review(project):
    assert hits(project, "a = ['ls']\na << params[:q]\nsystem(a)\n") == [("cmd", True, 3)]


def test_branches_do_not_see_each_other(project):
    src = "x = 'a'\nif flag\n  x = params[:q]\nelse\n  system(x)\nend\n"
    assert hits(project, src) == []


def test_a_branch_that_returns_does_not_flow_on_but_its_ivars_do(project):
    src = "x = 'a'\nif flag\n  x = params[:q]\n  @y = params[:y]\n  return\nend\nsystem(x)\n"
    out = run(project, src)
    assert out.hits == [] and [o.detail for o in out.env.ivars["@y"].flows] == ["params[:y]"]


def test_loop_carried_taint(project):
    src = "a = 'x'\nb = 'x'\n3.times do\n  system(b)\n  b = a\n  a = params[:q]\nend\n"
    assert hits(project, src) == []         # two passes carry one step
    assert hits(project, "a = 'x'\nwhile more\n  system(a)\n  a = params[:q]\nend\n") == [("cmd", False, 3)]
    assert hits(project, "a = 'x'\nfor i in list\n  system(a)\n  a = params[:q]\nend\n") == [("cmd", False, 3)]


def test_next_value_reaches_the_next_pass(project):
    src = "a = 'x'\nlist.each do |i|\n  system(a)\n  if i\n    a = params[:q]\n    next\n  end\nend\n"
    assert hits(project, src) == [("cmd", False, 3)]


def test_rescue_sees_every_intermediate_state(project):
    src = "x = 'a'\nbegin\n  x = params[:q]\n  work\n  x = 'b'\nrescue\n  system(x)\nend\nsystem(x)\n"
    assert hits(project, src) == [("cmd", False, 7), ("cmd", False, 9)]


def test_ensure_runs_after_everything(project):
    src = "x = 'a'\nbegin\n  x = params[:q]\n  x = 'b'\nensure\n  system(x)\nend\n"
    assert hits(project, src) == [("cmd", False, 6)]


# -- blocks and lambdas --------------------------------------------------------------------------------------------------


def test_blocks_see_and_change_outer_locals(project):
    src = "q = params[:q]\nout = ''\nlist.each do |i|\n  system(q)\n  out << params[:o]\nend\nsystem(out)\n"
    assert hits(project, src) == [("cmd", False, 4), ("cmd", False, 7)]


@pytest.mark.parametrize("src,expected", [
    ("params[:ids].each do |i|\n  system(i)\nend\n", [("cmd", False, 2)]),
    ("params[:ids].map { |i| system(i) }\n", [("cmd", False, 1)]),
    ("params[:h].each_pair { |k, v| system(v) }\n", [("cmd", False, 1)]),
    ("params[:ids].each_with_index { |v, i| system(i) }\n", []),
    ("params[:q].then { |v| system(v) }\n", [("cmd", False, 1)]),
    ("[1].inject(params[:q]) { |acc, i| system(acc) }\n", [("cmd", False, 1)]),
    ("a = params[:ids].each_with_object([]) { |i, acc| acc << i }\nsystem(a[0])\n", [("cmd", False, 2)]),
    ("gem_call(params[:q]) { |v| system(v) }\n", [("cmd", True, 1)]),
    ("params[:ids].each { system(it) }\n", [("cmd", False, 1)]),
    ("system(params[:ids].map(&:to_i).join)\n", []),
    ("system(params[:ids].map(&:strip).join)\n", [("cmd", False, 1)]),
    ("system(params[:ids].map { |i| i.to_i }.join)\n", []),
])
def test_block_parameters(project, src, expected):
    assert hits(project, src) == expected


def test_stored_lambda_called_later(project):
    src = "q = 'x'\nf = ->(v) { system(v + q) }\nq = params[:q]\nf.call('a')\n"
    assert hits(project, src) == [("cmd", False, 2)]
    assert hits(project, "f = ->(v) { system(v) }\nf.(params[:q])\n") == [("cmd", False, 1)]
    assert hits(project, "f = lambda { |v| system(v) }\nf[params[:q]]\n") == [("cmd", False, 1)]
    assert hits(project, "f = proc { |v| system(v) }\n[params[:q]].each(&f)\n") == [("cmd", False, 1)]


def test_lambda_never_called_still_reads_captured_values(project):
    assert hits(project, "q = params[:q]\nf = -> { system(q) }\n") == [("cmd", False, 2)]
    assert hits(project, "scope :x, ->(v) { system(v) }\n") == []
    assert hits(project, "q = params[:q]\ndef f\n  system(q)\nend\n") == []


def test_recursive_lambda_ends(project):
    hits(project, "f = ->(v) { f.call(v) }\nf.call(params[:q])\n")
    assert any("lambda" in g for g in gaps(project))


# -- returns and defaults ------------------------------------------------------------------------------------------------


def test_implicit_and_explicit_returns(project):
    out = run(project, "if flag\n  return params[:a]\nend\nparams[:b]\n")
    assert sorted(o.detail for o in out.ret.flows) == ["params[:a]", "params[:b]"]
    assert not run(project, "params[:a]\n'x'\n").ret.flows


def test_yields_are_recorded(project):
    out = run(project, "yield params[:a]\n")
    assert [o.detail for o in out.yields[0][0].flows] == ["params[:a]"]


def test_parameter_and_block_defaults(project):
    from languages.ruby.engine.ir import default_stmts
    m = parse_source("class C\n  def f(a = params[:a])\n    system(a)\n  end\nend\n").classes[0].methods[0]
    out = evaluate(default_stmts(m) + m.body, frame(project), Env())
    assert [(h.kind, h.review) for h in out.hits] == [("cmd", False)]
    assert hits(project, "list.each { |i, q = params[:q]| system(q) }\n") == [("cmd", False, 1)]


def test_splats_and_safe_navigation(project):
    env = Env({"opts": Value({Origin("param", "**opts", "c.rb", 1): Flow()}),
               "args": Value({Origin("param", "*args", "c.rb", 1): Flow()})})
    m = parse_source("def f(*args, **opts)\n  system(opts[:c])\n  system(*args)\nend\n").top_methods[0]
    out = evaluate(m.body, frame(project), env)
    assert [(h.origin.detail, h.review) for h in out.hits] == [("**opts", False), ("*args", True)]
    assert hits(project, "system(params[:q]&.strip)\n") == [("cmd", False, 1)]


def test_env_is_not_changed_by_evaluate(project):
    env = Env({"a": Value({})})
    run(project, "a = params[:q]\n@b = 1\n", env=env)
    assert not env.locals["a"].flows and env.ivars == {}


def test_env_join_keeps_both():
    a, b = Env({"x": Value({Origin("source", "a", "f", 1): Flow()})}), Env({"x": Value({}), "y": Value({}, "record")})
    j = a.join(b)
    assert j.locals["x"].flows and j.locals["y"].tag == "record" and "y" not in a.locals


def test_memoised_ivar_keeps_its_tag(project):
    out = run(project, "@c ||= Faraday.new\n@c.get(params[:u])\n")
    assert [(h.kind, h.review) for h in out.hits] == [("ssrf", True)]


# -- sources ---------------------------------------------------------------------------------------------------------------


def test_firm_weak_and_shadowed_sources(project):
    assert hits(project, "system(params[:q])\n") == [("cmd", False, 1)]
    assert hits(project, "system(params[:q])\n", framework="") == [("cmd", True, 1)]
    assert hits(project, "params = fixed\nsystem(params[:q])\n") == []
    helper = parse_source("def params\n  {}\nend\n").top_methods[0]
    assert hits(project, "system(params[:q])\n", framework="sinatra", helpers={"params": helper}) == [("cmd", True, 1)]


@pytest.mark.parametrize("src,expected", [
    ("system(request.user_agent)", [("cmd", False, 1)]), ("system(request.headers['X-A'])", [("cmd", False, 1)]),
    ("system(request.host)", [("cmd", True, 1)]), ("system(request.env['HTTP_X'])", [("cmd", False, 1)]),
    ("system(request.env['app.name'])", []), ("system(env['HTTP_X'])", [("cmd", False, 1)]),
    ("system(cookies[:a])", [("cmd", False, 1)]), ("system(cookies.signed[:a])", [("cmd", True, 1)]),
    ("system(params[:f].original_filename)", [("cmd", False, 1)]), ("system(params[:f].tempfile)", []),
    ("system(headers['X'])", [("cmd", True, 1)]), ("system(request.remote_ip)", [("cmd", True, 1)]),
    ("r = request\nsystem(r.query_string)", [("cmd", False, 2)]),
])
def test_request_sources(project, src, expected):
    assert hits(project, src + "\n") == expected


def test_grape_sources(project):
    assert hits(project, "system(declared(params)[:a])\n", framework="grape") == [("cmd", False, 1)]
    assert hits(project, "system(headers['X'])\n", framework="grape") == [("cmd", False, 1)]


def test_origin_names_hold_no_literal_values(project):
    out = run(project, "x = params['q']\ny = lookup('s3cret', x)\nsystem(y)\n")
    hops = [hop for h in out.hits for hop in h.flow.path]
    assert out.hits[0].origin.detail == 'params["q"]' and hops and not any("s3cret" in hop[2] for hop in hops)


# -- records, redirects and links (review focus 2) -----------------------------------------------------------------------


@pytest.mark.parametrize("src,expected", [
    ("@post = Post.find(params[:id])\nredirect_to @post\nlink_to @post.title, @post\n", []),
    ("@post = Post.find(params[:id])\nraw @post.body\nsystem(@post.command)\n", [("html", True, 2), ("cmd", True, 3)]),
    ("@post = Post.new(params[:post])\nredirect_to @post\n", []),
    ("@post = current_user.posts.find(params[:id])\nredirect_to @post\n", []),
    ("posts = Post.where(a: 1)\nposts.each do |p|\n  raw p.body\nend\n", [("html", True, 3)]),
    ("p = Post.find(1)\nraw p.id\nraw p.created_at\nraw p.draft?\nlogger.info(p.title)\n", []),
    ("p = Post.find(1)\nq = p.comments.first\nraw q.body\n", [("html", True, 3)]),
])
def test_records(project, src, expected):
    assert hits(project, src) == expected


def test_relation_receiver_is_firm(project):
    assert hits(project, "s = Post.where(a: 1)\ns.order(params[:o])\n") == [("sql", True, 2)]     # Rails 7.1 order
    assert hits(project, "s = Post.all\ns.where(params[:o])\n") == [("sql", False, 2)]


def test_http_response_is_external(project):
    out = run(project, "res = Net::HTTP.get(URI('https://api.example.com/x'))\nsystem(res)\n")
    assert [(h.kind, h.origin.kind, h.review) for h in out.hits] == [("cmd", "external", False)]


def test_html_safe_and_pathname(project):
    assert hits(project, "params[:a].html_safe\n") == [("html", False, 1)]
    assert hits(project, "p = Rails.root.join(params[:a])\np.read\n") == [("path", False, 2)]


# -- checks on the value (not understood until guards say otherwise) ---------------------------------------------------


def why(project, src, **kw):
    return sorted({(h.line, h.review, h.why) for h in run(project, src, **kw).hits})


@pytest.mark.parametrize("src,line", [
    ("x = params[:a]\nif ok?(x)\n  system(x)\nend\n", 3),
    ("x = params[:a]\nsystem(x) if x.match(/a/)\n", 2),
    ("x = params[:a]\nreturn unless valid?(x)\nsystem(x)\n", 3),
    ("x = params[:a]\nunless LIST.include?(x)\n  head 400\n  return\nend\nsystem(x)\n", 6),
    ("x = params[:a]\nraise 'no' unless x =~ /a/\nsystem(x)\n", 3),
    ("x = params[:a]\nif x == 'a'\n  system(x)\nend\n", 3),
    ("x = params[:a]\nok = LIST.include?(x)\nif ok\n  system(x)\nend\n", 4),
    ("x = params[:a]\nn = x.length\nif n < 5\n  system(x)\nend\n", 4),
    ("x = params[:a]\ncase x\nwhen 'a' then system(x)\nend\n", 3),
    ("x = params[:a]\nx = 'id' unless LIST.include?(x)\nsystem(x)\n", 3),
    ("x = params[:a]\ny = LIST.include?(x) ? x : 'id'\nsystem(y)\n", 3),
    ("x = params[:a]\nvalid?(x) || halt\nsystem(x)\n", 3),
    ("x = params[:a]\nvalid?(x) && system(x)\n", 2),
    ("if params[:a].start_with?('a')\n  system(params[:a])\nend\n", 2),
])
def test_unrecognised_check_is_review(project, src, line):
    assert why(project, src) == [(line, True, taint.NOT_CHECKED)]


@pytest.mark.parametrize("src", [
    "x = params[:a]\nif x.present?\n  system(x)\nend\n", "x = params[:a]\nsystem(x) if x\n",
    "x = params[:a]\nreturn if x.blank?\nsystem(x)\n", "x = params[:a]\nif flag\n  system(x)\nend\n",
    "x = params[:a]\nif params[:b] == '1'\n  system(x)\nend\n", "x = params[:a]\nsystem(x)\nreturn unless ok?(x)\n",
    "x = params[:a]\nhead 400 unless flag\nsystem(x)\n",
])
def test_no_check_stays_firm(project, src):
    assert [r for _, r, _ in why(project, src)] == [False]


def test_a_value_a_condition_asked_about_is_not_certain_later(project):
    assert [r for _, r, _ in why(project, "x = params[:a]\nif ok?(x)\n  log\nend\nsystem(x)\n")] == [True]


def test_checked_values_are_reported_to_the_caller(project):
    out = run(project, "x = params[:a]\nreturn unless ok?(x)\n")
    assert out.checked == {("source", "params[:a]")}


def test_guard_hook_cleans_one_branch(project):
    class Effect:
        target, kinds = "x", frozenset({"*"})

    def guard(cond, negated, f, env):
        return ([Effect()], []) if cond.name == "safe?" else ([], [])
    src = "x = params[:a]\nif safe?(x)\n  system(x)\nelse\n  system(x)\nend\n"
    assert hits(project, src, guard=guard) == [("cmd", True, 5)]
    early = "x = params[:a]\nreturn unless safe?(x)\nsystem(x)\n"
    assert hits(project, early, guard=guard) == []


# -- the call hook ---------------------------------------------------------------------------------------------------------


def test_call_hook_result_is_applied(project):
    o = Origin("source", "params[:z]", "other.rb", 9)
    inner = taint.Hit("sql", "where", "other.rb", 9, o, Flow(), False)

    def hook(f, e, recv, args, kwargs, env):
        if e.name != "helper":
            return None
        return CallResult(ret=args[0], hits=[inner], yields=[[args[0]]], arg_out={1: args[0]},
                          ivars_out={"@v": args[0]})
    src = "list = []\nr = helper(params[:a], list) { |v| system(v) }\nsystem(r)\nsystem(list)\nsystem(@v)\n"
    out = run(project, src, call=hook)
    assert [(h.kind, h.file, h.line) for h in out.hits] == [("sql", "other.rb", 9), ("cmd", "c.rb", 2),
                                                             ("cmd", "c.rb", 3), ("cmd", "c.rb", 4),
                                                             ("cmd", "c.rb", 5)]


def test_resolved_call_still_checks_library_sinks(project):
    def hook(f, e, recv, args, kwargs, env):
        return CallResult()
    assert hits(project, "Marshal.load(params[:a])\nRunner.execute(params[:a])\n", call=hook) == [("deser", False, 1)]


def test_a_check_before_the_call_covers_the_callee_hit(project):
    def hook(f, e, recv, args, kwargs, env):
        if e.name != "go":
            return None
        return CallResult(hits=[taint.Hit("cmd", "system", "o.rb", 1, o, f2, False) for o, f2 in args[0].flows.items()])
    assert why(project, "x = params[:a]\ngo(x) if ok?(x)\n", call=hook) == [(1, True, taint.NOT_CHECKED)]


# -- dynamic dispatch, errors, partial frames ------------------------------------------------------------------------


def test_literal_send_is_a_direct_call(project):
    assert hits(project, "send(:system, params[:a])\n") == [("cmd", False, 1)]


def test_dynamic_send_gap_and_weak_result(project):
    assert hits(project, "v = thing.send(pick, params[:a])\nsystem(v)\n") == [("cmd", True, 2)]
    assert any("dynamic dispatch" in g for g in gaps(project))


def test_heredoc_that_cannot_be_read_is_a_gap(project):
    from languages.ruby.engine.ir import Expr, Stmt
    body = [Stmt("assign", 1, target=Expr("lvar", 1, value="x"), expr=Expr("other", 1, value="heredoc"))]
    evaluate(body, frame(project), Env())
    assert any("heredoc" in g for g in gaps(project))


def test_an_internal_error_keeps_the_other_hits(project, monkeypatch):
    from languages.ruby.engine import taint_calls
    real = taint_calls.match_sinks

    def boom(call, *a):
        if call.name == "bad":
            raise ValueError("x")
        return real(call, *a)
    monkeypatch.setattr(taint_calls, "match_sinks", boom)
    src = "system(params[:a])\ny = bad(params[:b])\nif flag\n  bad\n  system(params[:c])\nend\nsystem(y)\n"
    assert hits(project, src) == [("cmd", False, 1), ("cmd", False, 5), ("cmd", True, 7)]
    assert any("statement not evaluated (ValueError)" in g for g in gaps(project))


def test_partial_frame_is_review(project):
    assert hits(project, "system(params[:a])\n", partial=True) == [("cmd", True, 1)]


# -- cost and determinism ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("open_,depth", [("list.each do |x%d|", 12), ("while more%d", 12), ("if flag%d", 40),
                                         ("x%d = -> do", 6)])
def test_nesting_is_not_exponential(project, open_, depth):
    src = "a = 'x'\n" + "".join(open_ % i + "\n" + f"v{i} = a\na = params[:q]\n" for i in range(depth)) \
          + "system(a)\n" + "end\n" * depth
    out = run(project, src)
    assert out.hits and out.steps <= 12 * (3 * depth + 3)


def test_very_long_chains_do_not_recurse_out(project):
    for op in (" || ", " + "):
        src = "x = " + op.join(f"v{i}" for i in range(3000)) + op + "params[:q]\nsystem(x)\nUser.where(x)\n"
        run(project, src)           # no RecursionError
    assert hits(project, "x = " + " || ".join(["a"] * 300) + " || params[:q]\nsystem(x)\n") == [("cmd", False, 2)]
    hits(project, "x = 'a'\nx" + " << 'b'" * 3000 + " << params[:q]\nsystem(x)\n")


def test_deep_nesting_is_a_gap_not_an_error(project):
    src = "x = params[:q]\n" + "foo(" * 200 + "x" + ")" * 200 + "\ny = a" + ".b" * 400 + "\nsystem(x)\n"
    assert ("cmd", True, 4) in hits(project, src)      # `foo(...)` may have rejected it
    assert any("nested too deeply" in g or "not evaluated" in g for g in gaps(project))


def test_same_result_every_time(project):
    src = ("a = params[:a] + params[:b]\nb = a\nb << params[:c]\nif ok?(a)\n  system(a)\nend\n"
           "list.each { |i| system(i + b) }\nf = -> { system(params[:d]) }\n")
    first, second = run(project, src), run(project, src)
    assert first.hits == second.hits and len(first.hits) > 3


# -- look-alikes of a check: never firm ------------------------------------------------------------------------------------


@pytest.mark.parametrize("src", [
    "allowed = %w[a b]\nx = allowed.include?(params[:x]) && params[:x]\nsystem(x)\n",
    "x = params[:x]\nvalidate!(x)\nsystem(x)\n",
    "x = params[:x]\nraise 'no' unless x.is_a?(Integer)\nsystem(x)\n",
    "x = params[:x]\nx = x.gsub(/[^a-z]/, '')\nsystem(x)\n",
    "x = params[:x]\nx.gsub!(/[^a-z]/, '')\nsystem(x)\n",
    "x = params[:x].tr('^a-z', '')\n\nsystem(x)\n",
    "x = params[:x][/[a-z]+/]\n\nsystem(x)\n",
    "x = params[:x].scan(/[a-z]/).join\n\nsystem(x)\n",
])
def test_filtered_or_validated_values_are_review(project, src):
    assert hits(project, src) == [("cmd", True, 3)]


@pytest.mark.parametrize("src", [
    "x = params[:x]\nx = x.to_i if x\nsystem(x)\n", "x = params[:x]\nx = x.to_i if x.present?\nsystem(x)\n",
    "x = params[:x]\nx = x.to_i unless x.blank?\nsystem(x)\n",
])
def test_the_absent_side_of_a_presence_test_holds_nothing(project, src):
    assert hits(project, src) == []


def test_a_presence_test_keeps_the_present_side(project):
    assert hits(project, "x = params[:x]\nif x.blank?\n  x = 'a'\nend\nsystem(x)\n") == [("cmd", False, 5)]


@pytest.mark.parametrize("src,line", [
    ("x = params[:x]\nbegin\n  check(x)\nrescue StandardError\n  x = 'a'\nend\nsystem(x)\n", 7),
    ("x = params[:x]\nsystem(x) if (valid?(x) && a) || b\n", 2),
])
def test_other_shapes_of_a_check(project, src, line):
    assert why(project, src) == [(line, True, taint.NOT_CHECKED)]


def test_nested_boolean_operands_are_evaluated_once(project):
    cond = "ok?(x)"
    for i in range(30):
        cond = f"(({cond} && a) || b)"
    assert hits(project, f"x = params[:x]\nif {cond}\n  system(x)\nend\n") == [("cmd", True, 3)]


def test_a_loop_condition_is_a_check_for_what_follows(project):
    src = "x = params[:x]\nwhile !ALLOWED.include?(x)\n  x = params[:y]\nend\nsystem(x)\n"
    assert {(line, review) for line, review, _ in why(project, src)} == {(5, True)}


@pytest.mark.parametrize("src", [
    "x = params[:x]\nreturn head(400) unless x && ALLOWED.include?(x)\nsystem(x)\n",
    "x = params[:x]\nok = ALLOWED.include?(x)\nreturn unless ok\nsystem(x)\n",
    "x = params[:x]\nALLOWED.include?(x) or raise 'no'\nsystem(x)\n",
    "x = params[:x]\nraise 'n' if BAD.any? { |b| x.include?(b) }\nsystem(x)\n",
])
def test_indirect_checks_are_review(project, src):
    assert {review for _, review, _ in why(project, src)} == {True}
