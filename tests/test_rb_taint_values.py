from languages.ruby.engine.taint_values import (
    CLEAN, MAX_HOPS, Flow, Origin, Value, add_hop, cleanse, join, state_key, substitute, weaken)

A = Origin("source", "params[:a]", "a.rb", 1)
B = Origin("source", "params[:b]", "a.rb", 2)
P = Origin("param", "x", "s.rb", 3)


def v(origin=A, *, cleansed=(), weak=False, path=(), **kw):
    return Value({origin: Flow(frozenset(cleansed), weak, tuple(path))}, **kw)


def test_join_keeps_the_dirtier_state_of_each_origin():
    hop = ("a.rb", 1, "h")
    out = join(v(cleansed=["sql", "html"], weak=True, path=[hop, hop]), v(cleansed=["sql"], path=[hop]), v(B))
    assert out.flows[A] == Flow(frozenset({"sql"}), False, (hop,)) and B in out.flows
    assert join(v(cleansed=["*"]), v(cleansed=["sql"])).flows[A].cleansed == {"sql"}
    assert join(v(cleansed=["*"]), v()).flows[A].cleansed == frozenset()


def test_join_does_not_make_a_doubtful_path_certain():
    # the only path that reaches sql is weak; the firm one is already safe for sql
    out = join(v(cleansed=["sql"]), v(weak=True))
    assert out.flows[A].weak and out.flows[A].cleansed == frozenset()
    assert not join(v(), v(cleansed=["sql"], weak=True)).flows[A].weak


def test_join_keeps_tag_class_and_literal_only_when_all_agree():
    same = join(v(tag="record", cls="Post", literal="/a"), v(B, tag="record", cls="Post", literal="/a"))
    assert (same.tag, same.cls, same.literal) == ("record", "Post", "/a")
    other = join(same, CLEAN)
    assert (other.tag, other.cls, other.literal) == ("", None, None) and set(other.flows) == {A, B}


def test_join_joins_fields():
    out = join(Value({}, fields={"a": v()}), Value({}, fields={"a": v(B), "b": v()}))
    assert set(out.fields["a"].flows) == {A, B} and set(out.fields["b"].flows) == {A}


def test_cleanse_weaken_and_hops_reach_fields_and_leave_the_original_alone():
    x = v(fields={"f": v(B)})
    y = add_hop(weaken(cleanse(x, "sql", "html")), "c.rb", 4, "call")
    assert y.fields["f"].flows[B] == Flow(frozenset({"sql", "html"}), True, (("c.rb", 4, "call"),))
    assert cleanse(x, "*").flows[A].cleansed == {"*"} and x.flows[A] == Flow()


def test_hops_are_capped_at_twelve():
    out = v()
    for i in range(30):
        out = add_hop(out, "a.rb", i, "h")
    path = out.flows[A].path
    assert len(path) == MAX_HOPS == 12 and [h[1] for h in path] == [0, 1, 2, 3, 4, 5, 24, 25, 26, 27, 28, 29]


def test_substitute_composes_cleansed_weak_and_paths():
    inside = Value({P: Flow(frozenset({"sql"}), False, (("s.rb", 4, "in"),))}, literal="/x")
    arg = v(cleansed=["html"], weak=True, path=[("a.rb", 1, "out")])
    out = substitute(inside, {P: arg})
    assert out.flows == {A: Flow(frozenset({"sql", "html"}), True, (("a.rb", 1, "out"), ("s.rb", 4, "in")))}
    assert out.literal == "/x" and substitute(inside, {}).flows == inside.flows
    assert substitute(inside, {P: CLEAN}).flows == {}


def test_substitute_keeps_the_fields_of_the_argument():
    out = substitute(Value({P: Flow(frozenset({"html"}))}), {P: Value({}, fields={"name": v()})})
    assert out.fields["name"].flows[A].cleansed == {"html"}


def test_state_key_ignores_paths():
    assert state_key(v(path=[("a.rb", 1, "h")])) == state_key(v())
    assert state_key(v()) != state_key(v(weak=True)) != state_key(v(cleansed=["sql"]))
    assert state_key(v(fields={"f": v()})) != state_key(v())
