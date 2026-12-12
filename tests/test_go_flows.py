"""Flow attribution to routes and flow selection."""
from languages.go import flows
from languages.go.facts import Flow, FlowSink, FlowSource, RouteFact


def _route(handler, file="a.go", line=10, path="/x"):
    return RouteFact(router="r", framework="gin", methods=["GET"], path=path, handler=handler,
                     handler_name="h", middleware=[], seq=1, file=file, line=line, resolution="type",
                     snippet="", handler_auth="none", response_kind=None, extra_params=[])


class _F:
    def __init__(self, routes):
        self.routes = routes


def _pt(function=None, closure_line=None, file="a.go", line=1):
    return FlowSink(arg=0, api="x", file=file, line=line, function=function, closure_line=closure_line)


def test_route_for_handler_function():
    r1, r2 = _route("h1", line=10), _route("h2", line=20)
    assert flows.route_for(_pt("h2"), _F([r1, r2])) is r2


def test_route_for_helper_function_has_no_route():
    assert flows.route_for(_pt("util"), _F([_route("h1")])) is None
    assert flows.route_for(_pt(None), _F([_route("h1")])) is None


def test_route_for_inline_handler_uses_nearest_route_above_within_three_lines():
    r_far, r_near = _route(None, line=10), _route(None, line=14)
    f = _F([r_far, r_near])
    assert flows.route_for(_pt("main", closure_line=15), f) is r_near     # 1 line below
    assert flows.route_for(_pt("main", closure_line=14), f) is r_near     # same line
    assert flows.route_for(_pt("main", closure_line=17), f) is r_near     # 3 lines
    assert flows.route_for(_pt("main", closure_line=18), f) is None       # 4 lines
    assert flows.route_for(_pt("main", closure_line=13), f) is r_far      # route below does not count
    assert flows.route_for(_pt("main", closure_line=12), f) is r_far


def test_route_for_inline_requires_same_file_and_null_handler():
    f = _F([_route(None, file="b.go", line=10), _route("named", line=10)])
    assert flows.route_for(_pt("main", closure_line=11), f) is None
    assert flows.route_for(_pt(None, closure_line=None), f) is None


def test_route_for_handler_match_wins_over_inline():
    inline, named = _route(None, line=10), _route("h")
    assert flows.route_for(_pt("h", closure_line=11), _F([inline, named])) is named


def test_route_for_handler_with_closure_inside_still_belongs_to_the_handler():
    named = _route("h", line=50)
    assert flows.route_for(_pt("h", closure_line=60), _F([named])) is named


# --------------------------------------------------------------------------
# select

def _flow(cls="sql", kind="request", sink=(("a.go", 5, "(*sql.DB).Query")), hops=0, resolution="type",
          via_unknown=False, detail=None, identity=None, type=None, src_line=1, src_file="a.go"):
    from languages.go.facts import Hop
    return Flow(
        cls=cls,
        source=FlowSource(kind=kind, name="id" if cls == "object_id" else None, api="s", file=src_file, line=src_line, function=None,
                          closure_line=None),
        sink=FlowSink(arg=0, api=sink[2], file=sink[0], line=sink[1], function=None, closure_line=None),
        hops=[Hop("a.go", 2, "h")] * hops, resolution=resolution, via_unknown=via_unknown, detail=detail,
        identity=identity, type=type)


def _sel(fl):
    return flows.select(fl)


def test_select_merges_same_rule_sink_and_counts_others():
    a, b, c = _flow(src_line=1), _flow(src_line=2), _flow(src_line=3)
    out = _sel([a, b, c])
    assert len(out) == 1 and out[0][1] == 2


def test_select_keeps_different_sinks_and_rules_apart():
    out = _sel([_flow(), _flow(sink=("a.go", 6, "(*sql.DB).Query")), _flow(sink=("b.go", 5, "(*sql.DB).Query")),
                _flow(sink=("a.go", 5, "(*sql.DB).Exec")), _flow(cls="command")])
    assert len(out) == 5 and all(n == 0 for _, n in out)


def test_select_preference_order():
    unk = _flow(via_unknown=True)
    name = _flow(resolution="name")
    good = _flow(hops=3)
    assert _sel([unk, name, good])[0][0] is good
    unp = _flow(kind="unproven")
    req = _flow(hops=5)
    assert _sel([unp, req])[0][0] is req


def test_select_fewer_hops_then_location():
    a, b = _flow(hops=2, src_line=9), _flow(hops=1, src_line=8)
    assert _sel([a, b])[0][0] is b
    c, d = _flow(src_line=9), _flow(src_line=3)
    assert _sel([c, d])[0][0] is d
    e, f = _flow(src_line=3, src_file="z.go"), _flow(src_line=9, src_file="a.go")
    assert _sel([e, f])[0][0] is f


def test_select_review_flow_never_replaces_a_proven_one():
    proven = _flow(hops=9)
    for review in (_flow(via_unknown=True), _flow(resolution="name"), _flow(kind="unproven"),
                   _flow(cls="command", detail="content_type_unknown")):
        if review.cls == "command":
            proven_c = _flow(cls="command", hops=9)
            assert _sel([review, proven_c])[0][0] is proven_c
        else:
            assert _sel([review, proven])[0][0] is proven
            assert _sel([proven, review])[0][0] is proven


def test_select_outbound_uses_its_own_key():
    req, outb = _flow(), _flow(kind="outbound")
    out = _sel([req, outb])
    assert len(out) == 2 and all(n == 0 for _, n in out)
    two = _sel([_flow(kind="outbound", src_line=1), _flow(kind="outbound", src_line=2)])
    assert len(two) == 1 and two[0][1] == 1


def test_select_xss_html_and_context_share_a_rule():
    out = _sel([_flow(cls="xss_html"), _flow(cls="xss_context")])
    assert len(out) == 1 and out[0][1] == 1
    assert len(_sel([_flow(cls="xss_html"), _flow(cls="xss_write")])) == 2


def test_select_object_id_least_safe_identity_first_before_everything_else():
    none = _flow(cls="object_id", identity="none", via_unknown=True, resolution="name", hops=9)
    unknown = _flow(cls="object_id", identity="unknown")
    compare = _flow(cls="object_id", identity="compare")
    query = _flow(cls="object_id", identity="query")
    for perm in ([query, compare, unknown, none], [none, query], [compare, none, query]):
        assert _sel(perm)[0][0] is none
    assert _sel([query, compare, unknown])[0][0] is unknown
    assert _sel([query, compare])[0][0] is compare
    # equal identity: the other preferences apply
    a, b = _flow(cls="object_id", identity="none", via_unknown=True), _flow(cls="object_id", identity="none")
    assert _sel([a, b])[0][0] is b


def test_select_keeps_model_write_types_apart():
    harmless = _flow(cls="model_write", type="app.Harmless")
    mapw = _flow(cls="model_write", type="map")
    unknown = _flow(cls="model_write", type=None)
    other = _flow(cls="model_write", type="app.Admin")
    out = _sel([harmless, mapw, unknown, other, _flow(cls="model_write", type="map", src_line=7)])
    assert len(out) == 4
    assert sorted(n for _, n in out) == [0, 0, 0, 1]


def test_select_keeps_object_id_and_other_classes_apart_at_the_same_sink():
    out = _sel([_flow(cls="object_id", identity="none"), _flow(cls="sql"), _flow(cls="model_write", type="map")])
    assert len(out) == 3


def test_select_never_hides_a_shell_command_behind_a_non_shell_one():
    plain, shell = _flow(cls="command", hops=0), _flow(cls="command", detail="shell", hops=4)
    assert _sel([plain, shell])[0][0] is shell


def test_select_is_deterministic_and_total():
    fl = [_flow(src_line=i % 3, hops=i % 2) for i in range(6)]
    assert _sel(fl) == _sel(list(reversed(fl)))
    assert _sel([]) == []


def _outcome(f):
    """What the report does with a flow, as a severity: 1 silent, 2 REVIEW, 3 a finding."""
    review = bool(flows.review_causes(f))
    if f.cls == "object_id":
        if f.identity == "none":
            return 2 if review else 3
        if f.identity == "unknown":
            return 2
        return 2 if review else 1
    return 2 if review else 3


def test_review_causes_are_stable_keys():
    assert flows.review_causes(_flow()) == []
    f = _flow(resolution="name", via_unknown=True, kind="unproven", detail="content_type_unknown")
    assert flows.review_causes(f) == ["name", "via_unknown", "unproven", "content_type_unknown"]
    assert flows.review_causes(_flow(detail="shell")) == []


def test_select_never_picks_a_flow_safer_than_the_worst_one():
    import itertools
    for cls in ("object_id", "sql"):
        idents = ["none", "unknown", "compare", "query"] if cls == "object_id" else [None]
        space = [(i, r, v, k, c) for i in idents for r in ("type", "name") for v in (False, True)
                 for k in ("request", "unproven") for c in (False, True)]

        def mk(s):
            return _flow(cls=cls, identity=s[0], resolution=s[1], via_unknown=s[2], kind=s[3],
                         detail="content_type_unknown" if s[4] else None)
        for a, b in itertools.combinations(space, 2):
            fa, fb = mk(a), mk(b)
            for pair in ([fa, fb], [fb, fa]):
                chosen = _sel(pair)[0][0]
                assert _outcome(chosen) >= max(_outcome(fa), _outcome(fb)), (cls, a, b)


def test_select_object_id_clean_compare_does_not_hide_a_review_query_flow():
    clean = _flow(cls="object_id", identity="compare")
    review = _flow(cls="object_id", identity="query", via_unknown=True)
    assert _sel([clean, review])[0][0] is review
    assert _sel([review, clean])[0][0] is review


# -- Fix 1, B4: an object id whose source is neither named like an id nor marked as one is REVIEW

def _oid(name=None, api="(*http.Request).Body", kind="request"):
    f = _flow(cls="object_id", kind=kind, identity="none")
    f.source.name = name
    f.source.api = api
    return f


def test_unnamed_unmarked_object_id_source_is_review():
    for api in ("(*http.Request).Body", "(*http.Request).URL", "(*http.Request).BasicAuth",
                "(*gin.Context).MustBindWith", "(*gin.Context).Bind"):
        assert flows.review_causes(_oid(api=api)) == ["object_source"], api
    assert flows.review_causes(_oid(name="page", api="(*http.Request).FormValue")) == ["object_source"]


def test_named_id_like_or_marked_object_id_source_stays_firm():
    assert flows.review_causes(_oid(name="id", api="(*http.Request).FormValue")) == []
    assert flows.review_causes(_oid(name="req.OrgID", api="(*gin.Context).Bind")) == []
    assert flows.review_causes(_oid(api="(*http.Request).PathValue")) == []          # the catalog marks it
    assert flows.review_causes(_oid(api="(gin.Context).Param")) == []
    assert flows.review_causes(_oid(api="mux.Vars")) == []


def test_the_source_rule_applies_only_to_request_object_ids():
    assert flows.review_causes(_oid(kind="outbound")) == []
    f = _flow(cls="sql")
    f.source.api = "(*http.Request).Body"
    assert flows.review_causes(f) == []
