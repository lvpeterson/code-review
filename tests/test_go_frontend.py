"""Degraded Go front end (tree-sitter): router, route and middleware facts."""
import json

import jsonschema

from languages.go.facts import SCHEMA_PATH, load_facts
from languages.go.frontend_ts import extract_facts


def _write(root, name, content):
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")


def _facts(root):
    doc = extract_facts(root)
    jsonschema.validate(doc, json.loads(SCHEMA_PATH.read_text()))
    return load_facts(doc)


GIN = 'package main\n\nimport "github.com/gin-gonic/gin"\n\n'
NETHTTP = 'package main\n\nimport "net/http"\n\n'


def test_gin_group_prefix_and_group_middleware(tmp_path):
    _write(tmp_path, "main.go", GIN + (
        "func main() {\n"
        "\tr := gin.Default()\n"
        '\tapi := r.Group("/api", authMiddleware)\n'
        '\tapi.GET("/orders/:id", getOrder)\n'
        "}\n\n"
        "func getOrder(c *gin.Context) {}\n"
        "func authMiddleware(c *gin.Context) {}\n"))
    f = _facts(tmp_path)
    route = f.routes[0]
    grp = f.routers[route.router]
    assert grp.prefix == "/api" and f.routers[grp.parent].kind == "engine"
    assert [m.name for m in grp.middleware] == ["authMiddleware"]
    assert route.path == "/orders/:id" and route.methods == ["GET"]
    assert route.resolution == "name"
    assert f.producer == "frontend_ts" and f.go_version is None


def test_gin_use_order_is_recorded(tmp_path):
    _write(tmp_path, "main.go", GIN + (
        "func main() {\n"
        "\tr := gin.Default()\n"
        '\tr.GET("/a", h)\n'
        "\tr.Use(auth)\n"
        '\tr.GET("/b", h)\n'
        "}\n\n"
        "func h(c *gin.Context) {}\n"
        "func auth(c *gin.Context) {}\n"))
    f = _facts(tmp_path)
    use = f.middleware_uses[0]
    assert f.routes[0].seq < use.seq < f.routes[1].seq
    assert use.conditional is False


def test_router_passed_to_another_function_is_incomplete(tmp_path):
    _write(tmp_path, "main.go", GIN + (
        "func main() {\n\tr := gin.Default()\n\tsetup(r)\n}\n"))
    _write(tmp_path, "routes.go", GIN + (
        'func setup(r *gin.Engine) {\n\tr.GET("/x", h)\n}\n\n'
        "func h(c *gin.Context) {}\n"))
    f = _facts(tmp_path)
    router = f.routers[f.routes[0].router]
    assert router.complete is False and router.parent is None


def test_conditional_use_is_flagged(tmp_path):
    _write(tmp_path, "main.go", GIN + (
        "func main() {\n"
        "\tr := gin.Default()\n"
        "\tif cfg.Auth {\n\t\tr.Use(auth)\n\t}\n"
        '\tr.GET("/a", h)\n'
        "}\n\n"
        "func h(c *gin.Context) {}\n"
        "func auth(c *gin.Context) {}\n"))
    assert _facts(tmp_path).middleware_uses[0].conditional is True


def test_middleware_classification(tmp_path):
    _write(tmp_path, "main.go", NETHTTP + (
        'import "log"\n\n'
        "func denyingMW(next http.Handler) http.Handler {\n"
        "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
        '\t\tif r.Header.Get("Authorization") == "" {\n'
        '\t\t\thttp.Error(w, "no", 401)\n\t\t\treturn\n\t\t}\n'
        "\t\tnext.ServeHTTP(w, r)\n\t})\n}\n\n"
        "func passMW(next http.Handler) http.Handler {\n"
        "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
        "\t\tlog.Println(r.URL)\n\t\tnext.ServeHTTP(w, r)\n\t})\n}\n\n"
        "func failOpen(next http.Handler) http.Handler {\n"
        "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
        '\t\ttok, err := parse(r.Header.Get("Authorization"))\n'
        "\t\tif err != nil {\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}\n"
        '\t\tif !tok.Valid {\n\t\t\thttp.Error(w, "x", 403)\n\t\t\treturn\n\t\t}\n'
        "\t\tnext.ServeHTTP(w, r)\n\t})\n}\n\n"
        "func main() {\n"
        "\tmux := http.NewServeMux()\n"
        '\tmux.HandleFunc("/a", denyingMW(h))\n'
        '\tmux.HandleFunc("/b", passMW(h))\n'
        '\tmux.HandleFunc("/c", failOpen(h))\n'
        "}\n\n"
        "func h(w http.ResponseWriter, r *http.Request) {}\n"))
    f = _facts(tmp_path)
    by = {m.name: m for r in f.routes for m in r.middleware}
    assert by["denyingMW"].behaviour == "denies" and by["denyingMW"].reads_credentials
    assert by["passMW"].behaviour == "never_denies" and not by["passMW"].reads_credentials
    assert by["failOpen"].behaviour == "fail_open" and by["failOpen"].reads_credentials
    assert by["denyingMW"].function == "..denyingMW"


def test_gin_middleware_classification_and_handler_auth(tmp_path):
    _write(tmp_path, "main.go", GIN + (
        "func gate(c *gin.Context) {\n"
        '\tif c.GetHeader("Authorization") == "" {\n\t\tc.AbortWithStatus(401)\n\t\treturn\n\t}\n'
        "\tc.Next()\n}\n\n"
        "func logger() gin.HandlerFunc {\n"
        "\treturn func(c *gin.Context) {\n\t\tc.Next()\n\t}\n}\n\n"
        "func guarded(c *gin.Context) {\n"
        '\tif c.Query("api_key") != "k" {\n\t\tc.JSON(401, nil)\n\t\treturn\n\t}\n}\n\n'
        "func open(c *gin.Context) {\n\tc.JSON(200, nil)\n}\n\n"
        "func main() {\n"
        "\tr := gin.Default()\n"
        '\tr.GET("/g", gate, guarded)\n'
        '\tr.GET("/o", logger(), open)\n'
        "}\n"))
    f = _facts(tmp_path)
    g, o = f.routes
    assert g.middleware[0].behaviour == "denies" and g.handler_auth == "denies"
    assert o.middleware[0].behaviour == "never_denies" and o.handler_auth == "none"
    assert o.response_kind == "json"


def test_net_http_go122_pattern_wrappers_and_strip_prefix(tmp_path):
    _write(tmp_path, "main.go", NETHTTP + (
        "func main() {\n"
        "\tmux := http.NewServeMux()\n"
        '\tmux.HandleFunc("GET /items/{id}", requireToken(log(getItem)))\n'
        "\troot := http.NewServeMux()\n"
        '\troot.Handle("/api/", http.StripPrefix("/api", mux))\n'
        '\thttp.ListenAndServe(":8080", authMW(root))\n'
        "}\n\n"
        "func getItem(w http.ResponseWriter, r *http.Request) {}\n"))
    f = _facts(tmp_path)
    r = f.routes[0]
    assert r.methods == ["GET"] and r.path == "/items/{id}" and r.handler_name == "getItem"
    assert r.handler == "..getItem"
    assert [m.name for m in r.middleware] == ["requireToken", "log"]
    assert f.routers[r.router].prefix == "/api"
    assert [m.name for w in f.root_wrappers for m in w.middleware] == ["authMW"]
    assert f.root_wrappers[0].router == f.routers[r.router].parent


def test_default_serve_mux_is_one_router(tmp_path):
    _write(tmp_path, "main.go", NETHTTP + (
        "func main() {\n"
        '\thttp.HandleFunc("/a", a)\n\thttp.HandleFunc("POST /b", a)\n'
        "}\n\nfunc a(w http.ResponseWriter, r *http.Request) {}\n"))
    f = _facts(tmp_path)
    assert len(f.routers) == 1
    router = next(iter(f.routers.values()))
    assert router.kind == "mux" and router.complete is True
    assert {r.router for r in f.routes} == {router.id}


def test_method_sniffing_and_default(tmp_path):
    _write(tmp_path, "main.go", NETHTTP + (
        "func main() {\n"
        "\tmux := http.NewServeMux()\n"
        '\tmux.HandleFunc("/sniff", sniff)\n\tmux.HandleFunc("/any", anyH)\n'
        "}\n\n"
        "func sniff(w http.ResponseWriter, r *http.Request) {\n"
        '\tif r.Method == "GET" {\n\t}\n}\n\n'
        "func anyH(w http.ResponseWriter, r *http.Request) {}\n"))
    f = _facts(tmp_path)
    assert f.routes[0].methods == ["GET"]
    assert f.routes[1].methods is None


def test_receiver_method_handler_resolves(tmp_path):
    _write(tmp_path, "main.go", GIN + (
        "type Server struct{}\n\n"
        "func (s *Server) setup() {\n"
        "\trouter := gin.Default()\n"
        '\trouter.GET("/orders/:orderId", s.getOrder)\n'
        "}\n\n"
        "func (s *Server) getOrder(c *gin.Context) {\n"
        '\tid := c.Query("includeArchived")\n\t_ = id\n}\n'))
    f = _facts(tmp_path)
    r = f.routes[0]
    assert r.handler == "..(Server).getOrder" and r.handler_name == "getOrder"
    assert "includeArchived" in f.functions[r.handler].body
    assert r.extra_params == ["includeArchived"]


def test_receiver_qualified_middleware_resolves(tmp_path):
    _write(tmp_path, "main.go", GIN + (
        "type Server struct{}\n\n"
        "func (s *Server) setup() {\n"
        "\trouter := gin.Default()\n"
        '\trouter.POST("/orders", s.authMiddleware, s.createOrder)\n'
        "}\n\n"
        "func (s *Server) createOrder(c *gin.Context) {}\n"
        "func (s *Server) authMiddleware(c *gin.Context) {}\n"))
    f = _facts(tmp_path)
    assert [m.name for m in f.routes[0].middleware] == ["authMiddleware"]
    assert f.routes[0].middleware[0].function == "..(Server).authMiddleware"


def test_query_params_are_extra_params(tmp_path):
    _write(tmp_path, "main.go", GIN + (
        "func main() {\n\trouter := gin.Default()\n"
        '\trouter.GET("/search", search)\n}\n\n'
        'func search(c *gin.Context) {\n\tuserId := c.Query("page")\n\t_ = userId\n}\n'))
    assert _facts(tmp_path).routes[0].extra_params == ["page"]


def test_stacked_wrapping_and_inline_handler(tmp_path):
    _write(tmp_path, "main.go", NETHTTP + (
        "func main() {\n"
        "\tmux := http.NewServeMux()\n"
        '\tmux.HandleFunc("/w", log(requireToken(h)))\n'
        '\tmux.HandleFunc("/i", func(w http.ResponseWriter, r *http.Request) {})\n'
        "}\n\nfunc h(w http.ResponseWriter, r *http.Request) {}\n"))
    f = _facts(tmp_path)
    assert [m.name for m in f.routes[0].middleware] == ["log", "requireToken"]
    assert f.routes[0].handler_name == "h"
    assert f.routes[1].handler is None and f.routes[1].handler_auth == "none"


def test_unconfirmed_identifier_is_not_a_router(tmp_path):
    _write(tmp_path, "main.go", (
        "package main\n\nfunc main() {\n"
        '\tclient.GET("/users/:userId", getUser)\n}\n'))
    f = _facts(tmp_path)
    assert f.routes == [] and f.routers == {}
    assert f.notes == ["possible route on unresolved router at main.go:4"]


def test_syntax_error_file_is_a_diagnostic(tmp_path):
    _write(tmp_path, "main.go", GIN + (
        'func main() {\n\tr := gin.Default()\n\tr.GET("/ok", h)\n}\n\n'
        "func h(c *gin.Context) {}\n"))
    _write(tmp_path, "broken.go", "package main\n\nfunc broken( {{{\n")
    f = _facts(tmp_path)
    assert [r.path for r in f.routes] == ["/ok"]
    assert any("broken.go" in d for d in f.diagnostics)
    assert not any("main.go" in d for d in f.diagnostics)


def test_vendor_generated_and_test_files_give_no_routes(tmp_path):
    body = GIN + 'func reg() {\n\tr := gin.Default()\n\tr.GET("/hidden", h)\n}\n\nfunc h(c *gin.Context) {}\n'
    _write(tmp_path, "vendor/x/x.go", body)
    _write(tmp_path, "testdata/t.go", body)
    _write(tmp_path, "gen.go", "// Code generated by tool. DO NOT EDIT.\n\n" + body)
    _write(tmp_path, "a_test.go", body)
    _write(tmp_path, "real.go", GIN + 'func reg() {\n\tr := gin.Default()\n\tr.GET("/seen", h)\n}\n\nfunc h(c *gin.Context) {}\n')
    f = _facts(tmp_path)
    assert [r.path for r in f.routes] == ["/seen"]
    assert f.diagnostics == []


def test_modules_and_dirs_filter(tmp_path):
    _write(tmp_path, "go.mod", 'module example.com/app\n\ngo 1.22\n\ntoolchain go1.22.3\n\n'
           'require (\n\tgithub.com/gin-gonic/gin v1.9.1 // indirect\n)\n')
    _write(tmp_path, "svc/go.mod", "module example.com/svc\n\ngo 1.21\n")
    _write(tmp_path, "svc/main.go", GIN + 'func main() {\n\tr := gin.Default()\n\tr.GET("/s", h)\n}\n\nfunc h(c *gin.Context) {}\n')
    _write(tmp_path, "main.go", GIN + 'func main() {\n\tr := gin.Default()\n\tr.GET("/m", h)\n}\n\nfunc h(c *gin.Context) {}\n')
    doc = extract_facts(tmp_path)
    mods = {m["dir"]: m for m in doc["modules"]}
    assert mods["."]["path"] == "example.com/app" and mods["."]["toolchain"] == "go1.22.3"
    assert mods["."]["requires"] == [["github.com/gin-gonic/gin", "v1.9.1"]]
    assert mods["svc"]["go"] == "1.21" and mods["svc"]["producer"] == "frontend_ts"
    only = load_facts(extract_facts(tmp_path, ["svc"]))
    assert [r.path for r in only.routes] == ["/s"]
    assert "svc.h" in only.functions


MW_HEAD = NETHTTP + (
    "func mw(next http.Handler) http.Handler {\n"
    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n")
MW_TAIL = (
    "\t})\n}\n\nfunc main() {\n\tmux := http.NewServeMux()\n"
    '\tmux.Handle("/a", mw(h))\n}\n\n'
    "func h(w http.ResponseWriter, r *http.Request) {}\n")


def _mw(tmp_path, body):
    _write(tmp_path, "main.go", MW_HEAD + body + MW_TAIL)
    return _facts(tmp_path).routes[0].middleware[0]


def test_fail_open_with_err_equals_nil_form(tmp_path):
    ref = _mw(tmp_path, (
        '\t\ttok, err := parse(r.Header.Get("Authorization"))\n'
        '\t\tif err == nil && !tok.Valid {\n\t\t\thttp.Error(w, "x", 403)\n\t\t\treturn\n\t\t}\n'
        "\t\tnext.ServeHTTP(w, r)\n"))
    assert ref.behaviour == "fail_open"


def test_deny_on_non_credential_header_is_unknown(tmp_path):
    ref = _mw(tmp_path, (
        '\t\tif r.Header.Get("X-Debug") == "1" {\n\t\t\thttp.Error(w, "x", 403)\n\t\t\treturn\n\t\t}\n'
        "\t\tnext.ServeHTTP(w, r)\n"))
    assert ref.behaviour == "unknown" and ref.reason == "deny not tied to credentials"


def test_deny_on_credential_header_name_variants(tmp_path):
    ref = _mw(tmp_path, (
        '\t\tk := r.Header.Get("X-Api-Key")\n'
        '\t\tif k == "" {\n\t\t\thttp.Error(w, "x", 401)\n\t\t\treturn\n\t\t}\n'
        "\t\tnext.ServeHTTP(w, r)\n"))
    assert ref.behaviour == "denies"


def test_non_literal_strip_prefix_makes_mount_incomplete(tmp_path):
    _write(tmp_path, "main.go", NETHTTP + (
        "func main() {\n"
        "\tmux := http.NewServeMux()\n\troot := http.NewServeMux()\n"
        '\tmux.HandleFunc("/x", h)\n'
        '\troot.Handle("/api/", http.StripPrefix(prefix, mux))\n'
        "}\n\nfunc h(w http.ResponseWriter, r *http.Request) {}\n"))
    f = _facts(tmp_path)
    router = f.routers[f.routes[0].router]
    assert router.complete is False and router.prefix == "" and router.parent is not None


def test_user_defined_router_constructor_yields_routes(tmp_path):
    _write(tmp_path, "main.go", GIN + (
        "func build() *gin.Engine {\n\treturn gin.Default()\n}\n\n"
        "func main() {\n\tr := build()\n"
        '\tr.GET("/x", h)\n}\n\nfunc h(c *gin.Context) {}\n'))
    f = _facts(tmp_path)
    assert [r.path for r in f.routes] == ["/x"]
    router = f.routers[f.routes[0].router]
    assert router.framework == "gin" and router.kind == "engine"
    assert router.complete is False and router.parent is None


def test_handler_with_parse_errors_is_unknown_auth(tmp_path):
    _write(tmp_path, "main.go", GIN + (
        'func main() {\n\tr := gin.Default()\n\tr.GET("/b", broken)\n}\n\n'
        "func broken(c *gin.Context) {\n\tif (( {\n}\n"))
    f = _facts(tmp_path)
    assert f.routes[0].handler_auth == "unknown"
    assert any("main.go" in d for d in f.diagnostics)


def test_camel_case_err_variables_are_err_branches(tmp_path):
    ref = _mw(tmp_path, (
        '\t\ttok, tokErr := parse(r.Header.Get("Authorization"))\n'
        "\t\tif tokErr != nil {\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}\n"
        '\t\tif !tok.Valid {\n\t\t\thttp.Error(w, "x", 403)\n\t\t\treturn\n\t\t}\n'
        "\t\tnext.ServeHTTP(w, r)\n"))
    assert ref.behaviour == "fail_open"
    ref = _mw(tmp_path, (
        '\t\ttok, parseErr := parse(r.Header.Get("Authorization"))\n'
        '\t\tif parseErr == nil && !tok.Valid {\n\t\t\thttp.Error(w, "x", 403)\n\t\t\treturn\n\t\t}\n'
        "\t\tnext.ServeHTTP(w, r)\n"))
    assert ref.behaviour == "fail_open"


def test_err_tracked_by_assignment_not_name(tmp_path):
    # `bad` is the error result of a credential-taking call; `parseErr` is not
    ref = _mw(tmp_path, (
        '\t\ttok, bad := parse(r.Header.Get("Authorization"))\n'
        "\t\tif bad != nil {\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}\n"
        '\t\tif !tok.Valid {\n\t\t\thttp.Error(w, "x", 403)\n\t\t\treturn\n\t\t}\n'
        "\t\tnext.ServeHTTP(w, r)\n"))
    assert ref.behaviour == "fail_open"
    ref = _mw(tmp_path, (
        '\t\ttok, bad := parse(r.Header.Get("Authorization"))\n'
        '\t\tif bad != nil || !tok.Valid {\n\t\t\thttp.Error(w, "x", 401)\n\t\t\treturn\n\t\t}\n'
        "\t\tnext.ServeHTTP(w, r)\n"))
    assert ref.behaviour == "denies"


def test_credential_names_match_by_token(tmp_path):
    def deny_on(read):
        return _mw(tmp_path, (
            f"\t\tv := {read}\n"
            '\t\tif v == "" {\n\t\t\thttp.Error(w, "x", 403)\n\t\t\treturn\n\t\t}\n'
            "\t\tnext.ServeHTTP(w, r)\n"))
    for read in ('r.Header.Get("X-Author")', 'r.URL.Query().Get("keyword")'):
        ref = deny_on(read)
        assert ref.behaviour == "unknown" and ref.reason == "deny not tied to credentials", read
    for read in ('r.Header.Get("Authorization")', 'r.Header.Get("X-Api-Key")',
                 'r.Header.Get("X-Auth-Token")', 'r.URL.Query().Get("session_id")',
                 'r.Header.Get("apiKey")'):
        assert deny_on(read).behaviour == "denies", read


def test_reassigned_variable_stops_being_credential(tmp_path):
    ref = _mw(tmp_path, (
        '\t\tv := r.Header.Get("Authorization")\n\t\t_ = v\n'
        '\t\tv = r.Header.Get("X-Debug")\n'
        '\t\tif v == "1" {\n\t\t\thttp.Error(w, "x", 403)\n\t\t\treturn\n\t\t}\n'
        "\t\tnext.ServeHTTP(w, r)\n"))
    assert ref.behaviour == "unknown" and ref.reason == "deny not tied to credentials"
    ref = _mw(tmp_path, (
        '\t\tv := r.Header.Get("X-Debug")\n\t\t_ = v\n'
        '\t\tv = r.Header.Get("Authorization")\n'
        '\t\tif v == "" {\n\t\t\thttp.Error(w, "x", 403)\n\t\t\treturn\n\t\t}\n'
        "\t\tnext.ServeHTTP(w, r)\n"))
    assert ref.behaviour == "denies"
