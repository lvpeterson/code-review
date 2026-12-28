"""Three-state auth resolution over hand-built facts."""
from languages.go.auth import classify, effective_chain, resolve
from languages.go.facts import MiddlewareRef, load_facts
from languages.go.tables import load_tables

TABLES = load_tables()


def ref(name, behaviour=None, resolution="type", function="f", import_path=None,
        symbol=None, reason=None, fail_open=None):
    return {"name": name, "function": function, "import_path": import_path, "symbol": symbol,
            "resolution": resolution, "behaviour": behaviour, "reads_credentials": False, "fail_open": fail_open,
            "reason": reason, "file": "main.go", "line": 1}


def router(rid, fw="gin", kind="engine", parent=None, prefix="", mw=(), complete=True, seq=None):
    return {"id": rid, "framework": fw, "kind": kind, "parent": parent, "prefix": prefix,
            "middleware": list(mw), "complete": complete, "seq": seq, "file": "main.go", "line": 1,
            "resolution": "type"}


def route(rtr="r1", fw="gin", path="/x", seq=1, mw=(), handler_auth="none", methods=("GET",)):
    return {"router": rtr, "framework": fw, "methods": list(methods) if methods else None,
            "path": path, "handler": "h", "handler_name": "h", "middleware": list(mw),
            "seq": seq, "file": "main.go", "line": 5, "resolution": "type", "snippet": "",
            "handler_auth": handler_auth, "response_kind": "json", "extra_params": []}


def use(rtr="r1", mw=None, seq=1, kind="use", prefix="", conditional=False):
    return {"router": rtr, "kind": kind, "prefix": prefix, "middleware": mw, "seq": seq,
            "conditional": conditional, "file": "main.go", "line": 2}


def facts(routers, routes, uses=(), wrappers=()):
    return load_facts({
        "schema_version": 4, "producer": "go-ir", "go_version": "go1.26", "modules": [],
        "unresolved_modules": [], "diagnostics": [],
        "functions": [{"id": "h", "name": "h", "receiver": None, "file": "main.go",
                       "start_line": 5, "end_line": 9, "body": ""}],
        "routers": list(routers), "routes": list(routes), "middleware_uses": list(uses),
        "root_wrappers": list(wrappers), "notes": [], "flows": [], "structs": [], "responses": [], "limited_functions": [],
        "calls": [], "composites": [], "compares": [], "assigns": [],
    })


DENY = ref("Auth", "denies")


def verdict(f):
    return resolve(f.routes[0], f, TABLES)


def test_gin_use_after_route_does_not_protect_it():
    f = facts([router("r1")], [route(seq=1)], [use(mw=DENY, seq=2)])
    v = verdict(f)
    assert v.state == "unprotected" and v.reasons == []


def test_gin_use_before_route_protects():
    f = facts([router("r1")], [route(seq=2)], [use(mw=DENY, seq=1)])
    v = verdict(f)
    assert v.state == "protected" and "global use" in v.source and "Auth" in v.source


def test_gin_use_with_null_seq_is_unknown():
    f = facts([router("r1")], [route(seq=None)], [use(mw=DENY, seq=1)])
    v = verdict(f)
    assert v.state == "unknown"
    assert any("order unknown" in r for r in v.reasons)
    f = facts([router("r1")], [route(seq=1)], [use(mw=DENY, seq=None)])
    assert verdict(f).state == "unknown"


def test_echo_use_applies_regardless_of_order():
    f = facts([router("r1", "echo", "app")], [route(fw="echo", seq=1)],
              [use(mw=DENY, seq=5)])
    v = verdict(f)
    assert v.state == "protected" and "global use" in v.source


def test_echo_pre_counts():
    f = facts([router("r1", "echo", "app")], [route(fw="echo")], [use(mw=DENY, kind="pre")])
    assert verdict(f).state == "protected"


def test_fiber_use_prefix_must_match():
    f = facts([router("r1", "fiber", "app")], [route(fw="fiber", path="/api/x", seq=2)],
              [use(mw=DENY, seq=1, prefix="/admin")])
    assert verdict(f).state == "unprotected"
    f = facts([router("r1", "fiber", "app")], [route(fw="fiber", path="/admin/x", seq=2)],
              [use(mw=DENY, seq=1, prefix="/admin")])
    assert verdict(f).state == "protected"
    # "/adm" is not a path-segment prefix of "/admin/x"
    f = facts([router("r1", "fiber", "app")], [route(fw="fiber", path="/admin/x", seq=2)],
              [use(mw=DENY, seq=1, prefix="/adm")])
    assert verdict(f).state == "unprotected"


def test_incomplete_router_is_unknown_not_unprotected():
    f = facts([router("r1", complete=False)], [route()])
    v = verdict(f)
    assert v.state == "unknown" and any("incomplete" in r for r in v.reasons)


def test_missing_router_is_unknown():
    f = facts([], [route(rtr=None)])
    assert verdict(f).state == "unknown"


def test_conditional_use_is_unknown():
    f = facts([router("r1")], [route(seq=2)], [use(mw=DENY, seq=1, conditional=True)])
    v = verdict(f)
    assert v.state == "unknown" and any("conditionally" in r for r in v.reasons)


def test_name_only_middleware_is_unknown():
    mw = ref("requireAuth", None, resolution="name", function=None)
    f = facts([router("r1")], [route(mw=[mw])])
    v = verdict(f)
    assert v.state == "unknown" and any("name-only" in r for r in v.reasons)


def test_unresolved_unnamed_middleware_is_unknown():
    mw = ref("Something", None, resolution="name", function=None,
             import_path="example.com/lib", symbol="Something")
    f = facts([router("r1")], [route(mw=[mw])])
    v = verdict(f)
    assert v.state == "unknown" and any("not analysed" in r for r in v.reasons)


def test_benign_only_chain_is_unprotected():
    mws = [ref("Logger", None, function=None, import_path="github.com/gin-gonic/gin", symbol="Logger"),
           ref("Recovery", None, function=None, import_path="github.com/gin-gonic/gin", symbol="Recovery")]
    f = facts([router("r1", mw=mws)], [route()])
    v = verdict(f)
    assert v.state == "unprotected" and [m.name for m in v.middleware] == ["Logger", "Recovery"]


def test_jwtauth_verifier_alone_does_not_protect():
    mw = ref("Verifier", None, function=None, import_path="github.com/go-chi/jwtauth/v5",
             symbol="Verifier")
    f = facts([router("r1", "chi", "mux")], [route(fw="chi")], [use(mw=mw, seq=None)])
    assert verdict(f).state == "unprotected"
    auth = ref("Authenticator", None, function=None, import_path="github.com/go-chi/jwtauth/v5",
               symbol="Authenticator")
    f = facts([router("r1", "chi", "mux")], [route(fw="chi")],
              [use(mw=mw, seq=None), use(mw=auth, seq=None)])
    assert verdict(f).state == "protected"


def test_fail_open_middleware_is_unknown():
    f = facts([router("r1")], [route(mw=[ref("Soft", "fail_open")])])
    v = verdict(f)
    assert v.state == "unknown" and "middleware Soft fails open" in v.reasons


def test_fail_open_with_a_denier_is_protected():
    f = facts([router("r1")], [route(mw=[ref("Soft", "fail_open"), DENY])])
    assert verdict(f).state == "protected"


def test_handler_denies_counts_as_protected():
    f = facts([router("r1")], [route(handler_auth="denies")])
    v = verdict(f)
    assert v.state == "protected" and v.source.startswith("handler")


def test_handler_auth_unknown_is_unknown():
    f = facts([router("r1")], [route(handler_auth="unknown")])
    assert verdict(f).state == "unknown"


def test_net_http_root_wrapper_protects_mounted_routes():
    rtrs = [router("m", "net_http", "mux"),
            router("sub", "net_http", "subrouter", parent="m", prefix="/api")]
    wrap = {"router": "m", "middleware": [DENY], "conditional": False, "file": "main.go", "line": 3}
    f = facts(rtrs, [route(rtr="sub", fw="net_http")], wrappers=[wrap])
    v = verdict(f)
    assert v.state == "protected" and "wrapper" in v.source


def test_net_http_route_wrapper_and_submux_creation():
    rtrs = [router("m", "net_http", "mux"),
            router("sub", "net_http", "subrouter", parent="m", mw=[DENY])]
    f = facts(rtrs, [route(rtr="sub", fw="net_http")])
    assert verdict(f).state == "protected"
    f = facts([router("m", "net_http", "mux")], [route(rtr="m", fw="net_http", mw=[DENY])])
    assert verdict(f).state == "protected"


def test_grpc_interceptor_protects_methods():
    wrap = {"router": "s", "middleware": [DENY], "conditional": False, "file": "main.go", "line": 3}
    f = facts([router("s", "grpc", "grpc_server")], [route(rtr="s", fw="grpc", methods=None)],
              wrappers=[wrap])
    v = verdict(f)
    assert v.state == "protected" and "interceptor" in v.source


def test_chi_with_and_group_use_apply():
    rtrs = [router("r", "chi", "mux"), router("g", "chi", "group", parent="r")]
    f = facts(rtrs, [route(rtr="g", fw="chi")], [use(rtr="r", mw=DENY, seq=None)])
    assert verdict(f).state == "protected"
    f = facts(rtrs, [route(rtr="r", fw="chi")], [use(rtr="g", mw=DENY, seq=None)])
    assert verdict(f).state == "unprotected"


def test_fiber_dynamic_prefix_is_unknown_not_unprotected():
    for pre in ("/:lang", "/api/*", "/a(b)", "/a+"):
        f = facts([router("r1", "fiber", "app")], [route(fw="fiber", path="/api/x", seq=2)],
                  [use(mw=DENY, seq=1, prefix=pre)])
        v = verdict(f)
        assert v.state == "unknown", pre
        assert f"unmatched dynamic prefix {pre}" in v.reasons


def test_fiber_prefix_is_segment_and_case_insensitive():
    def v(prefix, path):
        f = facts([router("r1", "fiber", "app")], [route(fw="fiber", path=path, seq=2)],
                  [use(mw=DENY, seq=1, prefix=prefix)])
        return verdict(f).state
    assert v("/api", "/apix/y") == "unprotected"
    assert v("/api", "/API/y") == "protected"
    assert v("/Api", "/api") == "protected"


def test_fiber_group_use_prefix_is_relative_to_group():
    rtrs = [router("r1", "fiber", "app"), router("g", "fiber", "group", parent="r1", prefix="/:lang")]
    f = facts(rtrs, [route(rtr="g", fw="fiber", path="/admin/x", seq=3)],
              [use(rtr="g", mw=DENY, seq=2, prefix="/admin")])
    assert verdict(f).state == "protected"


def test_gin_ancestor_use_after_group_creation_does_not_apply():
    # api := r.Group("/api"); r.Use(auth); api.GET("/x", h)
    rtrs = [router("r", seq=0), router("api", kind="group", parent="r", prefix="/api", seq=1)]
    f = facts(rtrs, [route(rtr="api", seq=3)], [use(rtr="r", mw=DENY, seq=2)])
    assert verdict(f).state == "unprotected"


def test_gin_ancestor_use_before_group_creation_applies():
    # r.Use(auth); api := r.Group("/api"); api.GET("/x", h)
    rtrs = [router("r", seq=0), router("api", kind="group", parent="r", prefix="/api", seq=2)]
    f = facts(rtrs, [route(rtr="api", seq=3)], [use(rtr="r", mw=DENY, seq=1)])
    assert verdict(f).state == "protected"


def test_gin_null_router_seq_is_order_unknown():
    rtrs = [router("r", seq=0), router("api", kind="group", parent="r", seq=None)]
    f = facts(rtrs, [route(rtr="api", seq=3)], [use(rtr="r", mw=DENY, seq=1)])
    v = verdict(f)
    assert v.state == "unknown" and any("order unknown" in r for r in v.reasons)


def test_echo_group_use_only_covers_later_routes():
    # g.GET("/a", h); g.Use(auth); g.GET("/b", h)
    rtrs = [router("e", "echo", "app", seq=0), router("g", "echo", "group", parent="e", seq=1)]
    uses = [use(rtr="g", mw=DENY, seq=3)]
    f = facts(rtrs, [route(rtr="g", fw="echo", path="/a", seq=2),
                     route(rtr="g", fw="echo", path="/b", seq=4)], uses)
    assert resolve(f.routes[0], f, TABLES).state == "unprotected"
    assert resolve(f.routes[1], f, TABLES).state == "protected"


def test_echo_instance_use_after_routes_still_protects():
    rtrs = [router("e", "echo", "app", seq=0)]
    f = facts(rtrs, [route(rtr="e", fw="echo", seq=1)], [use(rtr="e", mw=DENY, seq=5)])
    assert verdict(f).state == "protected"


def test_echo_group_use_with_null_seq_is_order_unknown():
    rtrs = [router("e", "echo", "app", seq=0), router("g", "echo", "group", parent="e", seq=1)]
    f = facts(rtrs, [route(rtr="g", fw="echo", seq=2)], [use(rtr="g", mw=DENY, seq=None)])
    v = verdict(f)
    assert v.state == "unknown" and any("order unknown" in r for r in v.reasons)


def test_echo_parentless_group_is_not_instance_level():
    # an unlinked parameter *echo.Group: kind group, no parent, incomplete
    rtrs = [router("g", "echo", "group", parent=None, complete=False, seq=None)]
    f = facts(rtrs, [route(rtr="g", fw="echo", seq=None)], [use(rtr="g", mw=DENY, seq=None)])
    assert verdict(f).state == "unknown"
    f = facts(rtrs, [route(rtr="g", fw="echo", seq=None)], [use(rtr="g", mw=DENY, seq=1)])
    v = verdict(f)
    assert v.state == "unknown" and any("order unknown" in r for r in v.reasons)
    # ordered and complete, but still a group: only covers later routes
    rtrs = [router("g", "echo", "group", parent=None, seq=0)]
    f = facts(rtrs, [route(rtr="g", fw="echo", seq=1)], [use(rtr="g", mw=DENY, seq=2)])
    assert verdict(f).state == "unprotected"


def test_producer_benign_is_not_trusted():
    f = facts([router("r1")], [route(mw=[ref("Odd", "benign")])])
    assert verdict(f).state == "unknown"


def test_group_creation_middleware_of_ancestor():
    rtrs = [router("r1"), router("g", kind="group", parent="r1", mw=[DENY]),
            router("g2", kind="group", parent="g")]
    f = facts(rtrs, [route(rtr="g2")])
    v = verdict(f)
    assert v.state == "protected" and v.source.startswith("group")


def mref(*a, **k):
    return MiddlewareRef(**ref(*a, **k))


def test_classify_catalog_first_and_never_overridden():
    jwt = mref("Auth", "unknown", function=None, import_path="github.com/go-chi/jwtauth", symbol="Verifier")
    assert classify(jwt, TABLES) == "never_denies"  # catalog wins over the producer
    ambiguous = mref("wrap", "unknown")
    assert classify(ambiguous, TABLES) == "unknown"
    assert classify(mref("x", "never_denies"), TABLES) == "never_denies"


def test_classify_delegating_catalog_entry(monkeypatch):
    entry = {"import_path": "example.com/d", "symbol": "Wrap", "behaviour": "unknown",
             "note": None, "delegates_to_arg": 0, "caveat": None}
    tables = load_tables().__class__(**{**load_tables().__dict__,
                                        "middleware_catalog": [entry]})
    analysed = mref("Wrap", "denies", import_path="example.com/d", symbol="Wrap")
    assert classify(analysed, tables) == "denies"
    bare = ref("Wrap", None, import_path="example.com/d", symbol="Wrap")
    f = facts([router("r1")], [route(mw=[bare])])
    v = resolve(f.routes[0], f, tables)
    assert v.state == "unknown" and any("auth function not analysed" in r for r in v.reasons)


def test_caveat_is_reported_on_a_protected_route():
    mw = ref("JWT", None, function=None, import_path="github.com/labstack/echo-jwt/v4", symbol="JWT")
    f = facts([router("r1", "echo", "app")], [route(fw="echo", mw=[mw])])
    v = verdict(f)
    assert v.state == "protected" and any("Skipper option not analysed" in r for r in v.reasons)


def test_effective_chain_reports_incompleteness_once():
    f = facts([router("r1", complete=False)], [route(seq=None)], [use(mw=DENY, seq=1)])
    chain, reasons = effective_chain(f.routes[0], f)
    assert chain == [] and len(reasons) == len(set(reasons)) == 2


def test_order_unknown_and_incomplete_do_not_hide_a_denier():
    f = facts([router("r1", complete=False)], [route(mw=[DENY])])
    assert verdict(f).state == "protected"


def test_unlinked_router_middleware_makes_other_routes_unknown():
    rtrs = [router("r1", seq=0), router("p", parent=None, complete=False)]
    f = facts(rtrs, [route(rtr="r1", seq=1)], [use(rtr="p", mw=DENY, seq=None)])
    v = verdict(f)
    assert v.state == "unknown"
    assert v.reasons == ["middleware registered on an unlinked router at main.go:2"]


def test_unlinked_router_with_benign_middleware_adds_no_reason():
    benign = ref("Logger", None, import_path="github.com/gin-gonic/gin", symbol="Logger")
    rtrs = [router("r1", seq=0), router("p", parent=None, complete=False)]
    f = facts(rtrs, [route(rtr="r1", seq=1)], [use(rtr="p", mw=benign, seq=None)])
    v = verdict(f)
    assert not any("unlinked router" in r for r in v.reasons)


def test_linked_helper_router_adds_no_unlinked_reason():
    # the helper's facts: the parameter router IS linked (parent set, complete)
    rtrs = [router("r1", seq=0), router("p", kind="group", parent="r1", seq=None)]
    f = facts(rtrs, [route(rtr="r1", seq=1)], [use(rtr="p", mw=DENY, seq=2)])
    v = verdict(f)
    assert not any("unlinked router" in r for r in v.reasons)
    assert v.state == "unprotected"


def test_unlinked_router_reason_skipped_when_chain_has_denier_and_other_framework():
    rtrs = [router("r1", seq=0), router("p", parent=None, complete=False),
            router("e", "echo", "app", complete=False)]
    f = facts(rtrs, [route(rtr="r1", seq=1, mw=[DENY])], [use(rtr="p", mw=DENY, seq=None)])
    assert verdict(f).state == "protected"
    f = facts(rtrs, [route(rtr="r1", seq=1)], [use(rtr="e", mw=DENY, seq=None)])
    assert not any("unlinked" in r for r in verdict(f).reasons)


def _wrapper(router_id, mw, line):
    return {"router": router_id, "middleware": list(mw), "conditional": False,
            "file": "main.go", "line": line}


def test_router_served_bare_and_wrapped_is_unknown():
    rtrs = [router("m", "net_http", "mux"),
            router("sub", "net_http", "subrouter", parent="m", prefix="/b")]
    wrappers = [_wrapper("m", [DENY], 3), _wrapper("m", [], 4)]
    for rtr in ("m", "sub"):
        f = facts(rtrs, [route(rtr=rtr, fw="net_http")], wrappers=wrappers)
        v = verdict(f)
        assert v.state == "unknown", rtr
        assert "also served without the wrapper at main.go:4" in v.reasons


def test_router_served_through_a_wrapper_that_does_not_deny_is_unknown():
    wrappers = [_wrapper("m", [DENY], 3), _wrapper("m", [ref("Log", "never_denies")], 4)]
    f = facts([router("m", "net_http", "mux")], [route(rtr="m", fw="net_http")], wrappers=wrappers)
    v = verdict(f)
    assert v.state == "unknown" and "also served without the wrapper at main.go:4" in v.reasons


def test_every_serve_wrapped_or_a_route_level_denier_stays_protected():
    mux = [router("m", "net_http", "mux")]
    both = [_wrapper("m", [DENY], 3), _wrapper("m", [DENY], 4)]
    assert verdict(facts(mux, [route(rtr="m", fw="net_http")], wrappers=both)).state == "protected"
    mixed = [_wrapper("m", [DENY], 3), _wrapper("m", [], 4)]
    f = facts(mux, [route(rtr="m", fw="net_http", mw=[DENY])], wrappers=mixed)
    assert verdict(f).state == "protected"


def test_a_single_bare_serve_is_unprotected_as_before():
    f = facts([router("m", "net_http", "mux")], [route(rtr="m", fw="net_http")],
              wrappers=[_wrapper("m", [], 4)])
    v = verdict(f)
    assert v.state == "unprotected" and v.reasons == []


def test_jwtauth_verify_alone_is_unprotected_not_unknown():
    """Verify only parses a token with the extractors it is given; Authenticator denies. A chain with Verify and no
    Authenticator therefore authenticates nothing (this was ``unknown`` before the catalog row)."""
    mw = ref("Verify", None, function=None, import_path="github.com/go-chi/jwtauth/v5", symbol="Verify")
    f = facts([router("r1", "chi", "mux")], [route(fw="chi")], [use(mw=mw, seq=None)])
    v = verdict(f)
    assert v.state == "unprotected" and v.reasons == []
