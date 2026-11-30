"""Degraded Go front end (tree-sitter): router, route and middleware facts."""
import json

import jsonschema
import pytest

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


ECHO = 'package main\n\nimport "github.com/labstack/echo/v4"\n\n'
CHI = 'package main\n\nimport (\n\t"net/http"\n\n\t"github.com/go-chi/chi/v5"\n)\n\n'
GORILLA = 'package main\n\nimport (\n\t"net/http"\n\n\t"github.com/gorilla/mux"\n)\n\n'
FIBER = 'package main\n\nimport "github.com/gofiber/fiber/v2"\n\n'
GRPC = ('package main\n\nimport (\n\t"context"\n\n\t"google.golang.org/grpc"\n'
        '\t"google.golang.org/grpc/codes"\n\t"google.golang.org/grpc/reflection"\n'
        '\t"google.golang.org/grpc/status"\n\n\tpb "example.com/app/pb"\n)\n\n')
HTTP_H = "func h(w http.ResponseWriter, r *http.Request) {}\n"


def test_echo_group_pre_and_route_middleware(tmp_path):
    _write(tmp_path, "main.go", ECHO + (
        "func main() {\n"
        "\te := echo.New()\n"
        "\te.Pre(mw0)\n"
        '\tg := e.Group("/v1", mw1)\n'
        '\tg.GET("/u/:id", h, mw2)\n'
        "}\n\n"
        "func h(c echo.Context) error { return nil }\n"
        "func mw0(next echo.HandlerFunc) echo.HandlerFunc { return next }\n"
        "func mw1(next echo.HandlerFunc) echo.HandlerFunc { return next }\n"
        "func mw2(next echo.HandlerFunc) echo.HandlerFunc { return next }\n"))
    f = _facts(tmp_path)
    route = f.routes[0]
    grp = f.routers[route.router]
    assert grp.framework == "echo" and grp.prefix == "/v1" and grp.complete is True
    assert f.routers[grp.parent].kind == "app"
    assert [m.name for m in grp.middleware] == ["mw1"]
    assert route.handler_name == "h" and route.methods == ["GET"] and route.path == "/u/:id"
    assert [m.name for m in route.middleware] == ["mw2"]
    pre = [u for u in f.middleware_uses if u.kind == "pre"]
    assert [u.middleware.name for u in pre] == ["mw0"]
    assert f.routers[pre[0].router].parent is None


def test_chi_route_group_mount_with(tmp_path):
    _write(tmp_path, "main.go", CHI + (
        "func main() {\n"
        "\tr := chi.NewRouter()\n"
        '\tr.Route("/api", func(r chi.Router) {\n'
        "\t\tr.Use(a)\n"
        '\t\tr.With(b).Get("/x", h)\n'
        "\t})\n"
        '\tr.Mount("/admin", adminRouter())\n'
        '\tr.Get("/top", h)\n'
        "}\n\n"
        "func adminRouter() chi.Router {\n"
        "\tr := chi.NewRouter()\n"
        '\tr.Get("/inner", h)\n'
        "\treturn r\n"
        "}\n\n"
        + HTTP_H +
        "func a(next http.Handler) http.Handler { return next }\n"
        "func b(next http.Handler) http.Handler { return next }\n"))
    f = _facts(tmp_path)
    by = {r.path: r for r in f.routes}
    x = by["/x"]
    assert [m.name for m in x.middleware] == ["b"]
    sub = f.routers[x.router]
    while sub.prefix == "" and sub.parent is not None:
        sub = f.routers[sub.parent]
    assert sub.prefix == "/api" and sub.complete is True
    assert f.routers[sub.parent].kind == "mux" and f.routers[sub.parent].complete is True
    use = f.middleware_uses[0]
    assert use.middleware.name == "a" and use.conditional is False
    assert f.routers[use.router].prefix == "/api"
    top = f.routers[by["/top"].router]
    assert top.prefix == "" and top.complete is True
    mount = [rt for rt in f.routers.values() if rt.prefix == "/admin"][0]
    assert mount.complete is False and mount.parent is not None
    assert f.routers[by["/inner"].router].complete is False


def test_chi_group_adds_no_prefix(tmp_path):
    _write(tmp_path, "main.go", CHI + (
        "func main() {\n"
        "\tr := chi.NewRouter()\n"
        "\tr.Group(func(r chi.Router) {\n"
        "\t\tr.Use(a)\n"
        '\t\tr.Get("/g", h)\n'
        "\t})\n"
        "}\n\n"
        + HTTP_H +
        "func a(next http.Handler) http.Handler { return next }\n"))
    f = _facts(tmp_path)
    grp = f.routers[f.routes[0].router]
    assert grp.prefix == "" and grp.complete is True and f.routers[grp.parent].kind == "mux"
    assert f.middleware_uses[0].router == f.routes[0].router


def test_gorilla_methods_subrouter_use(tmp_path):
    _write(tmp_path, "main.go", GORILLA + (
        "func main() {\n"
        "\tr := mux.NewRouter()\n"
        '\ts := r.PathPrefix("/api").Subrouter()\n'
        "\ts.Use(auth)\n"
        '\ts.HandleFunc("/x", h).Methods("POST")\n'
        '\tr.HandleFunc("/y", h)\n'
        "}\n\n"
        + HTTP_H +
        "func auth(next http.Handler) http.Handler { return next }\n"))
    f = _facts(tmp_path)
    by = {r.path: r for r in f.routes}
    assert len(f.routes) == 2
    x = by["/x"]
    assert x.methods == ["POST"]
    sub = f.routers[x.router]
    assert sub.framework == "gorilla_mux" and sub.kind == "subrouter"
    assert sub.prefix == "/api" and sub.complete is True and f.routers[sub.parent].kind == "mux"
    assert f.middleware_uses[0].router == x.router and f.middleware_uses[0].middleware.name == "auth"
    assert by["/y"].methods is None


def test_gorilla_path_chain_registration(tmp_path):
    _write(tmp_path, "main.go", GORILLA + (
        "func main() {\n"
        "\tr := mux.NewRouter()\n"
        '\tr.Path("/p").Methods("GET", "HEAD").HandlerFunc(h)\n'
        "}\n\n" + HTTP_H))
    f = _facts(tmp_path)
    assert [(r.path, r.methods, r.handler_name) for r in f.routes] == [("/p", ["GET", "HEAD"], "h")]


def test_fiber_use_prefix_and_order(tmp_path):
    _write(tmp_path, "main.go", FIBER + (
        "func main() {\n"
        "\tapp := fiber.New()\n"
        '\tapp.Get("/a", h)\n'
        '\tapp.Use("/api", auth)\n'
        "\tapp.Use(logger)\n"
        '\tapp.Get("/b", mw2, h)\n'
        "}\n\n"
        "func h(c *fiber.Ctx) error { return nil }\n"
        "func mw2(c *fiber.Ctx) error { return c.Next() }\n"
        "func auth(c *fiber.Ctx) error { return c.Next() }\n"
        "func logger(c *fiber.Ctx) error { return c.Next() }\n"))
    f = _facts(tmp_path)
    u_api, u_all = f.middleware_uses
    assert (u_api.prefix, u_api.kind, u_api.middleware.name) == ("/api", "use", "auth")
    assert (u_all.prefix, u_all.middleware.name) == ("", "logger")
    ra, rb = f.routes
    assert ra.seq < u_api.seq < u_all.seq < rb.seq
    assert [m.name for m in rb.middleware] == ["mw2"] and rb.handler_name == "h"
    assert f.routers[ra.router].kind == "app" and f.routers[ra.router].complete is True


GRPC_SRV = (
    "type srv struct{}\n\n"
    "func (s *srv) Get(ctx context.Context, r *pb.Req) (*pb.Resp, error) { return nil, nil }\n"
    "func (s *srv) List(ctx context.Context, r *pb.Req) (*pb.Resp, error) { return nil, nil }\n"
    "func (s *srv) helper() {}\n\n")


def test_grpc_services_and_interceptors(tmp_path):
    _write(tmp_path, "main.go", GRPC + (
        "func main() {\n"
        "\ts := grpc.NewServer(grpc.ChainUnaryInterceptor(authUnary))\n"
        "\tpb.RegisterOrdersServer(s, &srv{})\n"
        "\treflection.Register(s)\n"
        "}\n\n"
        + GRPC_SRV +
        "func authUnary(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {\n"
        '\tif len(md.Get("authorization")) == 0 {\n'
        '\t\treturn nil, status.Error(codes.Unauthenticated, "no token")\n'
        "\t}\n"
        "\treturn handler(ctx, req)\n"
        "}\n"))
    f = _facts(tmp_path)
    assert sorted(r.path for r in f.routes) == ["/pb.Orders/Get", "/pb.Orders/List"]
    rt = f.routes[0]
    srv = f.routers[rt.router]
    assert srv.framework == "grpc" and srv.kind == "grpc_server" and srv.complete is True
    assert rt.handler is not None and rt.resolution == "name"
    [w] = f.root_wrappers
    assert w.router == rt.router and [m.name for m in w.middleware] == ["authUnary"]
    assert w.middleware[0].behaviour == "denies"
    assert any(n.startswith("grpc reflection registered at main.go:") for n in f.notes)


def test_grpc_unresolved_server_options_are_incomplete(tmp_path):
    _write(tmp_path, "main.go", GRPC + (
        "func main() {\n"
        "\ts := grpc.NewServer(opts...)\n"
        "\tpb.RegisterOrdersServer(s, &srv{})\n"
        "}\n\n" + GRPC_SRV))
    f = _facts(tmp_path)
    assert f.routers[f.routes[0].router].complete is False


def test_import_alias_is_followed(tmp_path):
    _write(tmp_path, "main.go", (
        'package main\n\nimport (\n\t"net/http"\n\n\tr "github.com/go-chi/chi/v5"\n)\n\n'
        "func main() {\n\tm := r.NewRouter()\n"
        '\tm.Get("/x", h)\n}\n\n' + HTTP_H))
    f = _facts(tmp_path)
    assert [(x.path, f.routers[x.router].framework) for x in f.routes] == [("/x", "chi")]


def _ctor_router(d, header, ret_type, stmt, handler):
    d.mkdir()
    _write(d, "main.go", header + (
        f"func build() {ret_type} {{\n\treturn nil\n}}\n\n"
        f"func main() {{\n\tr := build()\n\t{stmt}\n}}\n\n" + handler))
    f = _facts(d)
    router = f.routers[f.routes[0].router]
    assert router.complete is False and router.parent is None
    return router


def test_local_constructor_routers_per_framework(tmp_path):
    std = HTTP_H
    ech = "func h(c echo.Context) error { return nil }\n"
    fib = "func h(c *fiber.Ctx) error { return nil }\n"
    r = _ctor_router(tmp_path / "a", CHI, "chi.Router", 'r.Get("/x", h)', std)
    assert (r.framework, r.kind) == ("chi", "mux")
    r = _ctor_router(tmp_path / "b", CHI, "*chi.Mux", 'r.Get("/x", h)', std)
    assert r.framework == "chi"
    r = _ctor_router(tmp_path / "c", GORILLA, "*mux.Router", 'r.HandleFunc("/x", h)', std)
    assert (r.framework, r.kind) == ("gorilla_mux", "mux")
    r = _ctor_router(tmp_path / "d", ECHO, "*echo.Echo", 'r.GET("/x", h)', ech)
    assert (r.framework, r.kind) == ("echo", "app")
    r = _ctor_router(tmp_path / "e", ECHO, "*echo.Group", 'r.GET("/x", h)', ech)
    assert (r.framework, r.kind) == ("echo", "group")
    r = _ctor_router(tmp_path / "f", FIBER, "*fiber.App", 'r.Get("/x", h)', fib)
    assert (r.framework, r.kind) == ("fiber", "app")
    r = _ctor_router(tmp_path / "g", FIBER, "fiber.Router", 'r.Get("/x", h)', fib)
    assert r.framework == "fiber"


def test_local_constructor_grpc_server(tmp_path):
    _write(tmp_path, "main.go", GRPC + (
        "func build() *grpc.Server {\n\treturn nil\n}\n\n"
        "func main() {\n\ts := build()\n\tpb.RegisterOrdersServer(s, &srv{})\n}\n\n" + GRPC_SRV))
    f = _facts(tmp_path)
    router = f.routers[f.routes[0].router]
    assert router.framework == "grpc" and router.kind == "grpc_server"
    assert router.complete is False and router.parent is None


def test_returned_router_is_incomplete(tmp_path):
    _write(tmp_path, "main.go", CHI + (
        "func build() http.Handler {\n"
        "\tr := chi.NewRouter()\n"
        '\tr.Get("/x", h)\n'
        "\treturn r\n}\n\n" + HTTP_H))
    f = _facts(tmp_path)
    assert f.routers[f.routes[0].router].complete is False


def test_unresolved_receiver_route_notes_for_new_frameworks(tmp_path):
    _write(tmp_path, "main.go", CHI + (
        "func main() {\n"
        '\tmystery().Get("/x", h)\n'
        "}\n\n" + HTTP_H))
    f = _facts(tmp_path)
    assert f.routes == []
    assert any(n.startswith("possible route on unresolved router at main.go:") for n in f.notes)


def test_chi_conditional_use_is_flagged(tmp_path):
    _write(tmp_path, "main.go", CHI + (
        "func main() {\n"
        "\tr := chi.NewRouter()\n"
        "\tif cfg.Auth {\n\t\tr.Use(a)\n\t}\n"
        '\tr.Get("/x", h)\n'
        "}\n\n" + HTTP_H +
        "func a(next http.Handler) http.Handler { return next }\n"))
    f = _facts(tmp_path)
    assert f.middleware_uses[0].conditional is True


def test_chi_mount_of_local_router_is_complete(tmp_path):
    _write(tmp_path, "main.go", CHI + (
        "func main() {\n"
        "\tr := chi.NewRouter()\n\tsub := chi.NewRouter()\n"
        '\tsub.Get("/x", h)\n'
        '\tr.Mount("/admin", sub)\n'
        "}\n\n" + HTTP_H))
    f = _facts(tmp_path)
    sub = f.routers[f.routes[0].router]
    assert sub.prefix == "/admin" and sub.complete is True and f.routers[sub.parent].complete is True


def test_grpc_register_service_descriptor(tmp_path):
    _write(tmp_path, "main.go", GRPC + (
        "func main() {\n"
        "\ts := grpc.NewServer()\n"
        "\timpl := &srv{}\n"
        "\ts.RegisterService(&pb.Orders_ServiceDesc, impl)\n"
        "}\n\n" + GRPC_SRV))
    f = _facts(tmp_path)
    assert sorted(r.path for r in f.routes) == ["/pb.Orders/Get", "/pb.Orders/List"]
    assert f.root_wrappers == []


GRPC_STREAM_SRV = (
    "type srv struct{}\n\n"
    "func (s *srv) Get(ctx context.Context, r *pb.Req) (*pb.Resp, error) { return nil, nil }\n"
    "func (s *srv) Watch(r *pb.Req, stream pb.Orders_WatchServer) error { return nil }\n\n")
GRPC_AUTH = (
    "func authUnary(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {\n"
    "\treturn handler(ctx, req)\n}\n")


def _grpc_app(tmp_path, option, srv):
    _write(tmp_path, "main.go", GRPC + (
        f"func main() {{\n\ts := grpc.NewServer({option})\n"
        "\tpb.RegisterOrdersServer(s, &srv{})\n}\n\n" + srv + GRPC_AUTH))
    return _facts(tmp_path)


def test_grpc_unary_interceptor_does_not_cover_stream_methods(tmp_path):
    f = _grpc_app(tmp_path, "grpc.UnaryInterceptor(authUnary)", GRPC_STREAM_SRV)
    assert sorted(r.path for r in f.routes) == ["/pb.Orders/Get", "/pb.Orders/Watch"]
    [w] = f.root_wrappers
    assert w.conditional is True
    assert any(n.startswith("gRPC interceptors cover only unary RPCs; main.go:") for n in f.notes)


def test_grpc_unary_interceptor_with_only_unary_methods_is_unconditional(tmp_path):
    f = _grpc_app(tmp_path, "grpc.UnaryInterceptor(authUnary)", GRPC_SRV)
    [w] = f.root_wrappers
    assert w.conditional is False
    assert not any("interceptors cover only" in n for n in f.notes)


def test_grpc_stream_interceptor_does_not_cover_unary_methods(tmp_path):
    f = _grpc_app(tmp_path, "grpc.StreamInterceptor(authUnary)", GRPC_STREAM_SRV)
    [w] = f.root_wrappers
    assert w.conditional is True
    assert any(n.startswith("gRPC interceptors cover only stream RPCs;") for n in f.notes)


def test_handler_position_comes_from_the_catalog():
    from languages.go.tables import load_tables
    pos = {fw: spec["handler_position"] for fw, spec in load_tables().frameworks.items()}
    assert pos["echo"] == "first"
    assert all(v == "last" for k, v in pos.items() if k != "echo")


def test_sub_router_function_reference_is_noted(tmp_path):
    _write(tmp_path, "main.go", CHI + (
        "func main() {\n\tr := chi.NewRouter()\n"
        '\tr.Route("/api", apiRoutes)\n}\n\n'
        "func apiRoutes(r chi.Router) {\n\tr.Get(\"/x\", h)\n}\n\n" + HTTP_H))
    f = _facts(tmp_path)
    assert any(n.startswith("sub-router function apiRoutes not followed at main.go:") for n in f.notes)
    assert f.routers[f.routes[0].router].complete is False
    _write(tmp_path / "fb", "main.go", FIBER + (
        "func main() {\n\tapp := fiber.New()\n"
        '\tapp.Route("/api", apiRoutes)\n}\n\n'
        "func apiRoutes(r fiber.Router) {}\n"))
    f = _facts(tmp_path / "fb")
    assert any(n.startswith("sub-router function apiRoutes not followed at main.go:") for n in f.notes)


# --------------------------------------------------------------------------
# parity with the go-ir helper (Task 9b)

def _by_name(f):
    return {u.middleware.name: u.conditional for u in f.middleware_uses}


def test_early_exit_makes_later_registrations_conditional(tmp_path):
    _write(tmp_path, "main.go", GIN + (
        "var cfg struct{ Auth bool }\n\n"
        "func main() {\n\tr := gin.Default()\n\taddAuth(r)\n\tpanics(r)\n}\n\n"
        "func addAuth(r *gin.Engine) {\n\tif !cfg.Auth {\n\t\treturn\n\t}\n\tr.Use(auth)\n}\n\n"
        "func panics(r *gin.Engine) {\n\tif cfg.Auth {\n\t\tpanic(\"x\")\n\t}\n\tr.Use(mw2)\n}\n\n"
        "func jumps(r *gin.Engine) {\n\tif cfg.Auth {\n\t\tgoto end\n\t}\n\tr.Use(mw3)\nend:\n}\n\n"
        "func inSwitch(r *gin.Engine, n int) {\n\tswitch n {\n\tcase 1:\n\t\treturn\n\t}\n\tr.Use(mw4)\n}\n\n"
        "func auth(c *gin.Context) {}\nfunc mw2(c *gin.Context) {}\nfunc mw3(c *gin.Context) {}\n"
        "func mw4(c *gin.Context) {}\n"))
    by = _by_name(_facts(tmp_path))
    assert by["auth"] is True and by["mw3"] is True and by["mw4"] is True
    assert by["mw2"] is False   # a branch that panics does not make the rest conditional


def test_loop_exits_make_later_registrations_conditional(tmp_path):
    _write(tmp_path, "main.go", GIN + (
        "func withReturn(r *gin.Engine, xs []bool) {\n\tfor _, x := range xs {\n\t\tif x {\n\t\t\treturn\n\t\t}\n\t}\n"
        "\tr.Use(auth)\n}\n\n"
        "func withBreak(r *gin.Engine, xs []bool) {\n\tfor _, x := range xs {\n\t\tif x {\n\t\t\tbreak\n\t\t}\n\t}\n"
        "\tr.Use(mw2)\n}\n\n"
        "func nestedBreak(r *gin.Engine, xs []bool) {\n\tif len(xs) > 0 {\n\t\tfor range xs {\n\t\t\tbreak\n\t\t}\n\t}\n"
        "\tr.Use(mw3)\n}\n\n"
        "func switchBreak(r *gin.Engine, n int) {\n\tswitch n {\n\tcase 1:\n\t\tbreak\n\t}\n\tr.Use(bare)\n}\n\n"
        "func labelled(r *gin.Engine, xs []bool) {\n\tfor range xs {\n\t\tfor range xs {\n\t\t\tbreak outer\n\t\t}\n\t}\n"
        "\tr.Use(mw5)\n}\n\n"
        "func auth(c *gin.Context) {}\nfunc mw2(c *gin.Context) {}\nfunc mw3(c *gin.Context) {}\n"
        "func bare(c *gin.Context) {}\nfunc mw5(c *gin.Context) {}\n"))
    by = _by_name(_facts(tmp_path))
    assert by["auth"] is True and by["mw5"] is True   # return, labelled break leave the block
    # break/continue only leave their own loop or switch
    assert by["mw2"] is False and by["mw3"] is False and by["bare"] is False


_EXIT_SHAPES = [
    ("labelled loop return", "outer:\n for _, x := range xs { if x { return } }", True),
    ("bare block return", "{\n if off { return }\n}", True),
    ("nested bare blocks", "{ { if off { return } } }", True),
    ("labelled switch return", "sw:\n switch { case off: return }", True),
    ("labelled block return", "blk:\n {\n if off { return }\n }", True),
    ("break to outer label from bare block",
     "outer:\n for _, x := range xs {\n { if x { break outer } }\n }\n", False),
    ("break to own label", "outer:\n for _, x := range xs { for { if x { break outer } } }", False),
    ("continue own label", "outer:\n for _, x := range xs { if x { continue outer } }", False),
    ("bare block no exit", "{\n log.Println(off)\n}", False),
    ("func literal return in block", "{\n f := func() { return }\n f()\n}", False),
    ("bare block goto", "{\n if off { goto end }\n}\nend:", True),
    ("line comment after label", "outer: // c\n for _, x := range xs { if x { return } }", True),
    ("block comment before statement", "outer:\n /* c */ for _, x := range xs { if x { return } }", True),
    ("two comments after label", "outer: // c\n /* d */\n // e\n for _, x := range xs { if x { return } }", True),
    ("comment before the colon", "outer /* c */ : for _, x := range xs { if x { return } }", True),
    ("stacked labels", "l1:\n l2:\n for _, x := range xs { if x { return } }", True),
    ("stacked labels with comment", "l1: // c\n /* d */ l2: // e\n for _, x := range xs { if x { return } }", True),
    ("comment after label, break own label",
     "outer: // c\n for _, x := range xs { for { if x { break outer } } }", False),
]


@pytest.mark.parametrize("name,shape,want", _EXIT_SHAPES, ids=[c[0] for c in _EXIT_SHAPES])
def test_early_exit_in_labelled_statement_or_bare_block(tmp_path, name, shape, want):
    _write(tmp_path, "main.go", (
        'package main\n\nimport (\n\t"log"\n\n\t"github.com/gin-gonic/gin"\n)\n\nvar _ = log.Println\n\n'
        "func main() {\n\tr := gin.Default()\n\txs := []bool{}\n\toff := false\n\t_, _ = xs, off\n"
        + shape + '\n\tr.Use(auth)\n\tr.GET("/x", h)\n}\n\n'
        "func h(c *gin.Context) {}\nfunc auth(c *gin.Context) {}\n"))
    assert _by_name(_facts(tmp_path))["auth"] is want


@pytest.mark.parametrize("name,body,want", [
    ("bare block after exit", "{\n\t\tif off { return }\n\t\tr.Use(auth)\n\t}", True),
    ("labelled block after exit", "blk:\n\t{\n\t\tif off { return }\n\t\tr.Use(auth)\n\t}", True),
    ("plain bare block", "{\n\t\tr.Use(auth)\n\t}", False),
])
def test_use_inside_block_after_early_exit(tmp_path, name, body, want):
    _write(tmp_path, "main.go", GIN + (
        "func main() {\n\tr := gin.Default()\n\toff := false\n\t" + body +
        '\n\tr.GET("/x", h)\n\t_ = off\n}\n\n'
        "func h(c *gin.Context) {}\nfunc auth(c *gin.Context) {}\n"))
    f = _facts(tmp_path)
    assert len(f.middleware_uses) == 1 and f.middleware_uses[0].conditional is want


def test_route_after_conditional_use_keeps_its_order(tmp_path):
    _write(tmp_path, "main.go", GIN + (
        "func main() {\n\tr := gin.Default()\n\tsetup(r, []bool{true})\n}\n\n"
        "func setup(r *gin.Engine, xs []bool) {\n\tfor _, x := range xs {\n\t\tif x {\n\t\t\treturn\n\t\t}\n\t}\n"
        '\tr.Use(auth)\n\tr.GET("/g", h)\n}\n\n'
        "func h(c *gin.Context) {}\nfunc auth(c *gin.Context) {}\n"))
    f = _facts(tmp_path)
    assert len(f.middleware_uses) == 1 and f.middleware_uses[0].conditional is True
    assert f.routes[0].seq is None or f.middleware_uses[0].seq is None \
        or f.routes[0].seq > f.middleware_uses[0].seq


NETHTTP_NET = 'package main\n\nimport (\n\t"net"\n\t"net/http"\n)\n\n'
SERVER = NETHTTP +"var cfg struct{ Auth bool }\n\n"
SERVER_FUNCS = ("func authMW(next http.Handler) http.Handler { return next }\n"
                "func chain(a, b http.Handler) http.Handler { return b }\n" + HTTP_H)


def test_conditional_server_handler_write_is_conditional_wrapper(tmp_path):
    _write(tmp_path / "a", "main.go", SERVER + (
        "func main() {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"/a\", h)\n"
        "\tsrv := &http.Server{Handler: mux}\n\tif cfg.Auth {\n\t\tsrv.Handler = authMW(mux)\n\t}\n"
        "\t_ = srv.ListenAndServe()\n}\n\n" + SERVER_FUNCS))
    f = _facts(tmp_path / "a")
    # the literal's bare handler and the wrapped write are both possible: two wrappers,
    # the bare one with an empty middleware list, both conditional
    assert sorted(len(w.middleware) for w in f.root_wrappers) == [0, 1]
    assert all(w.conditional for w in f.root_wrappers)
    assert [m.name for w in f.root_wrappers for m in w.middleware] == ["authMW"]
    # several unconditional writes: the last may not be the one that runs
    _write(tmp_path / "b", "main.go", SERVER + (
        "func main() {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"/a\", h)\n"
        "\tsrv := &http.Server{Handler: authMW(mux)}\n\tsrv.Handler = authMW(mux)\n"
        "\t_ = srv.ListenAndServe()\n}\n\n" + SERVER_FUNCS))
    f = _facts(tmp_path / "b")
    assert f.root_wrappers and all(w.conditional for w in f.root_wrappers)
    # a single unconditional literal handler stays unconditional
    _write(tmp_path / "c", "main.go", SERVER + (
        "func main() {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"/a\", h)\n"
        "\tsrv := &http.Server{Addr: \":80\", Handler: authMW(mux)}\n\t_ = srv.ListenAndServe()\n}\n\n"
        + SERVER_FUNCS))
    f = _facts(tmp_path / "c")
    assert len(f.root_wrappers) == 1 and f.root_wrappers[0].conditional is False


def test_serve_function_handler_argument_index(tmp_path):
    for name, call in (
            ("tls", 'http.ListenAndServeTLS(":443", "c", "k", authMW(mux))'),
            ("serve", "http.Serve(l, authMW(mux))"),
            ("servetls", 'http.ServeTLS(l, authMW(mux), "c", "k")')):
        _write(tmp_path / name, "main.go", NETHTTP_NET + (
            "func main() {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"/a\", h)\n\tvar l net.Listener\n"
            f"\t{call}\n}}\n\n" + SERVER_FUNCS))
        f = _facts(tmp_path / name)
        assert len(f.root_wrappers) == 1, name
        assert f.root_wrappers[0].middleware[0].name == "authMW" and f.root_wrappers[0].conditional is False


def test_server_handler_not_followed_is_noted(tmp_path):
    _write(tmp_path / "field", "main.go", NETHTTP + (
        "type app struct{ srv *http.Server }\n\nfunc (a *app) run() { _ = a.srv.ListenAndServe() }\n\n"
        "func main() {}\n"))
    f = _facts(tmp_path / "field")
    assert any(n.startswith("server handler not followed at main.go:") for n in f.notes)
    _write(tmp_path / "param", "main.go", NETHTTP + (
        "func run(srv *http.Server) {\n\t_ = srv.ListenAndServe()\n}\n\nfunc main() {}\n"))
    f = _facts(tmp_path / "param")
    assert any(n.startswith("server handler not followed at main.go:") for n in f.notes)


def test_root_wrapper_with_several_handler_arguments_is_conditional(tmp_path):
    _write(tmp_path, "main.go", NETHTTP + (
        "func main() {\n\tmux := http.NewServeMux()\n\tother := http.NewServeMux()\n\tmux.HandleFunc(\"/a\", h)\n"
        '\thttp.ListenAndServe(":80", chain(other, mux))\n}\n\n' + SERVER_FUNCS))
    f = _facts(tmp_path)
    assert len(f.root_wrappers) == 1 and f.root_wrappers[0].conditional is True


def test_route_level_ambiguous_wrapper_is_unknown(tmp_path):
    _write(tmp_path, "main.go", NETHTTP + (
        "func main() {\n\tmux := http.NewServeMux()\n\tother := http.HandlerFunc(h)\n"
        '\tmux.HandleFunc("/x", chain(other, h))\n}\n\n'
        "func chain(a, b http.HandlerFunc) http.HandlerFunc { return b }\n" + HTTP_H))
    f = _facts(tmp_path)
    mws = f.routes[0].middleware
    assert len(mws) == 1 and mws[0].behaviour == "unknown"
    assert mws[0].reason == "ambiguous wrapper: more than one handler argument"
    assert any(n.startswith("ambiguous wrapper chain at main.go:") for n in f.notes)


FIBER_APP = FIBER + ("type cfg struct {\n\tPrefix string\n\tMw fiber.Handler\n}\n\n"
                     "func main() {\n\tapp := fiber.New()\n\tconf := cfg{}\n\t_ = conf\n")
FIBER_FUNCS = ("}\n\nfunc auth(c *fiber.Ctx) error { return c.Next() }\n"
               "func logger(c *fiber.Ctx) error { return c.Next() }\n"
               "func mk() fiber.Handler { return auth }\n"
               "func mk2() string { return \"x\" }\n")


def _fiber_uses(tmp_path, name, body):
    _write(tmp_path / name, "main.go", FIBER_APP + body + FIBER_FUNCS)
    return _facts(tmp_path / name).middleware_uses


def test_fiber_lone_use_argument_shapes(tmp_path):
    assert _fiber_uses(tmp_path, "s", '\tapp.Use("/a")\n') == []
    assert _fiber_uses(tmp_path, "l", '\tapp.Use([]string{"/a"})\n') == []
    for name, body, mw in (("n", "\tapp.Use(auth)\n", "auth"), ("f", "\tapp.Use(conf.Mw)\n", "Mw"),
                           ("p", "\tapp.Use(conf.Prefix)\n", "Prefix"), ("c", "\tapp.Use(mk())\n", "mk"),
                           ("x", "\tapp.Use(func(c *fiber.Ctx) error { return c.Next() })\n",
                            "<inline middleware>")):
        uses = _fiber_uses(tmp_path, name, body)
        assert [(u.middleware.name, u.prefix, u.conditional) for u in uses] == [(mw, "", False)], name


def test_fiber_use_with_unknown_first_argument_is_conditional(tmp_path):
    for name, body in (("sel", "\tapp.Use(conf.Prefix, auth)\n"),
                       ("var", '\tprefix := "/" + mk2()\n\tapp.Use(prefix, auth)\n'),
                       ("lit", '\tapp.Use([]string{"/a", "/b"}, auth)\n')):
        uses = _fiber_uses(tmp_path, name, body)
        assert [(u.middleware.name, u.conditional) for u in uses] == [("auth", True)], name
    # functions and calls stay middleware
    uses = _fiber_uses(tmp_path, "fns", "\tapp.Use(logger, auth)\n\tapp.Use(mk(), auth)\n")
    assert [(u.middleware.name, u.conditional) for u in uses] == [
        ("logger", False), ("auth", False), ("mk", False), ("auth", False)]


def test_chi_chained_with_reaches_mounted_routers_without_duplicates(tmp_path):
    _write(tmp_path / "chain", "main.go", CHI + (
        "func main() {\n\tr := chi.NewRouter()\n\tx := r.With(a).With(b)\n\tsetup(x)\n"
        '\tsub := chi.NewRouter()\n\tsub.Get("/m", h)\n\tx.Mount("/mnt", sub)\n\tx.Get("/own", h)\n}\n\n'
        'func setup(r chi.Router) {\n\tr.Get("/p", h)\n}\n\n' + HTTP_H +
        "func a(next http.Handler) http.Handler { return next }\n"
        "func b(next http.Handler) http.Handler { return next }\n"))
    f = _facts(tmp_path / "chain")
    by = {r.path: r for r in f.routes}
    assert [m.name for m in by["/own"].middleware] == ["a", "b"]
    sub = f.routers[by["/m"].router]
    assert sorted(m.name for m in sub.middleware) == ["a", "b"]
    assert f.routers[by["/p"].router].complete is False   # a parameter router is never linked
    _write(tmp_path / "group", "main.go", CHI + (
        "func main() {\n\tr := chi.NewRouter()\n\tx := r.With(a)\n"
        '\tg := x.Route("/g", func(rr chi.Router) {\n\t\trr.Get("/m", h)\n\t})\n\tx.Mount("/h", g)\n}\n\n'
        + HTTP_H + "func a(next http.Handler) http.Handler { return next }\n"))
    f = _facts(tmp_path / "group")
    assert [m.name for m in f.routers[f.routes[0].router].middleware] == ["a"]


def test_static_routes_are_noted(tmp_path):
    cases = (("gin", GIN, 'r := gin.Default()\n\tr.Static("/assets", "./public")', "/assets"),
             ("echo", ECHO, 'r := echo.New()\n\tr.Static("/img", "i")', "/img"),
             ("fiber", FIBER, 'r := fiber.New()\n\tr.Static("/f", "./f")', "/f"),
             ("dyn", GIN, 'r := gin.Default()\n\tr.StaticFile(p(), "./x")', "<dynamic>"))
    for name, head, body, path in cases:
        _write(tmp_path / name, "main.go",
               head + f'func main() {{\n\t{body}\n}}\n\nfunc p() string {{ return "" }}\n')
        f = _facts(tmp_path / name)
        assert any(n.startswith(f"static route {path} at main.go:") for n in f.notes), (name, f.notes)


SHAPE_APPS = ["nethttp_shapes", "gin_shapes", "fiber_shapes"]


def _shapes(app):
    from pathlib import Path
    root = Path(__file__).resolve().parent / "fixtures" / "go" / "apps" / app
    return root, {k: tuple(v) for k, v in json.loads((root / "expected.json").read_text()).items()}


@pytest.mark.parametrize("app", SHAPE_APPS)
def test_classification_shapes_in_the_front_end(app):
    root, shapes = _shapes(app)
    f = _facts(root)
    refs = [m for r in f.routes for m in r.middleware] + [u.middleware for u in f.middleware_uses]
    assert {m.name: (m.behaviour, m.reason) for m in refs} == shapes


def test_gin_factory_shapes_and_abort_without_return(tmp_path):
    _write(tmp_path, "main.go", GIN + (
        "func twoLiterals(on bool) gin.HandlerFunc {\n"
        "\tif !on {\n\t\treturn func(c *gin.Context) { c.Next() }\n\t}\n"
        "\treturn func(c *gin.Context) {\n"
        '\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.AbortWithStatus(401)\n\t\t\treturn\n\t\t}\n'
        "\t\tc.Next()\n\t}\n}\n\n"
        "func earlyReturn(on bool) gin.HandlerFunc {\n"
        "\tif !on {\n\t\treturn nil\n\t}\n"
        "\treturn func(c *gin.Context) {\n"
        '\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.AbortWithStatus(401)\n\t\t\treturn\n\t\t}\n'
        "\t\tc.Next()\n\t}\n}\n\n"
        "func single(on bool) gin.HandlerFunc {\n"
        "\treturn func(c *gin.Context) {\n"
        '\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.AbortWithStatus(401)\n\t\t\treturn\n\t\t}\n'
        "\t\tc.Next()\n\t}\n}\n\n"
        "func abortFallsOff(c *gin.Context) {\n"
        '\tif c.GetHeader("Authorization") == "" {\n\t\tc.AbortWithStatus(401)\n\t}\n}\n\n'
        "func h(c *gin.Context) {}\n\n"
        "func main() {\n\tr := gin.Default()\n"
        '\tr.GET("/a", twoLiterals(true), h)\n'
        '\tr.GET("/b", earlyReturn(true), h)\n'
        '\tr.GET("/c", single(true), h)\n'
        '\tr.GET("/d", abortFallsOff, h)\n}\n'))
    f = _facts(tmp_path)
    by = {m.name: (m.behaviour, m.reason) for r in f.routes for m in r.middleware}
    assert by["twoLiterals"] == ("unknown", "factory has multiple return paths")
    assert by["earlyReturn"] == ("unknown", "factory has multiple return paths")
    assert by["single"] == ("denies", None)
    assert by["abortFallsOff"] == ("denies", None)


def test_router_creation_seq_shares_the_order_counter(tmp_path):
    _write(tmp_path, "main.go", GIN + (
        "func main() {\n"
        "\tr := gin.Default()\n"
        "\tr.Use(auth)\n"
        '\tapi := r.Group("/api")\n'
        '\tapi.GET("/x", h)\n'
        "}\n\n"
        "func h(c *gin.Context) {}\n"
        "func auth(c *gin.Context) {}\n"))
    f = _facts(tmp_path)
    route = f.routes[0]
    api = f.routers[route.router]
    root = f.routers[api.parent]
    use = f.middleware_uses[0]
    assert root.seq < use.seq < api.seq < route.seq


def test_registrations_in_other_functions_have_null_seq(tmp_path):
    _write(tmp_path, "main.go", GIN + (
        "func main() {\n"
        "\tr := gin.Default()\n"
        "\tsetupA(r)\n"
        "\tsetupB(r)\n"
        "}\n\n"
        "func setupA(r *gin.Engine) { r.Use(auth) }\n"
        'func setupB(r *gin.Engine) { r.GET("/x", h) }\n'
        "func h(c *gin.Context) {}\n"
        "func auth(c *gin.Context) { c.AbortWithStatus(401) }\n"))
    from languages.go.auth import resolve
    from languages.go.tables import load_tables
    f = _facts(tmp_path)
    assert f.middleware_uses[0].seq is None and f.routes[0].seq is None
    v = resolve(f.routes[0], f, load_tables())
    assert v.state == "unknown"
    # not only the route router's own incompleteness: setupA's Use sits on an
    # unlinked router and may reach the route
    assert any("unlinked router" in r for r in v.reasons)


def test_use_in_unlinked_helper_after_route_is_unknown_not_unprotected(tmp_path):
    _write(tmp_path, "main.go", GIN + (
        "func main() {\n"
        "\tr := gin.Default()\n"
        '\tr.GET("/x", h)\n'
        "\tsetupA(r)\n"
        "}\n\n"
        "func setupA(r *gin.Engine) { r.Use(auth) }\n"
        "func h(c *gin.Context) {}\n"
        "func auth(c *gin.Context) { c.AbortWithStatus(401) }\n"))
    from languages.go.auth import resolve
    from languages.go.tables import load_tables
    f = _facts(tmp_path)
    assert f.routes[0].seq == 1
    v = resolve(f.routes[0], f, load_tables())
    assert v.state == "unknown"
    assert any("middleware registered on an unlinked router at" in r for r in v.reasons)


SCOPED = "deny condition is conjunctive, path-scoped or inverted"
_DENY = '{\n\t\t\thttp.Error(w, "x", 401)\n\t\t\treturn\n\t\t}\n'


@pytest.mark.parametrize("cond", [
    'tok := r.Header.Get("Authorization"); tok != "" && tok != "secret"',
    'strings.HasPrefix(r.URL.Path, "/admin") && r.Header.Get("Authorization") == ""',
    'r.Header.Get("Authorization") == "" || r.Method == "TRACE"',
    'r.Header.Get("Authorization") != ""',
    'len(r.Header.Get("Authorization")) > 0',
])
def test_deny_condition_not_an_absence_test_is_unknown(tmp_path, cond):
    ref = _mw(tmp_path, f"\t\tif {cond} " + _DENY + "\t\tnext.ServeHTTP(w, r)\n")
    assert ref.behaviour == "unknown" and ref.reason == SCOPED, (ref.behaviour, ref.reason)


def test_deny_nested_under_a_non_credential_condition_is_unknown(tmp_path):
    ref = _mw(tmp_path, (
        '\t\tif r.Method == "POST" {\n'
        '\t\t\tif r.Header.Get("Authorization") == "" {\n\t\t\t\thttp.Error(w, "x", 401)\n\t\t\t\treturn\n\t\t\t}\n'
        "\t\t}\n\t\tnext.ServeHTTP(w, r)\n"))
    assert ref.behaviour == "unknown" and ref.reason == SCOPED


def test_deny_in_else_of_a_non_credential_condition_is_unknown(tmp_path):
    ref = _mw(tmp_path, (
        '\t\tif r.Method == "OPTIONS" {\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n'
        '\t\t} else if r.Header.Get("Authorization") == "" {\n\t\t\thttp.Error(w, "x", 401)\n\t\t\treturn\n\t\t}\n'
        "\t\tnext.ServeHTTP(w, r)\n"))
    assert ref.behaviour == "unknown" and ref.reason == SCOPED


@pytest.mark.parametrize("body", [
    # every term is a credential test and each means absent or invalid
    ('\t\tif user, pass, ok := r.BasicAuth(); !ok || user != "admin" || pass != "s" '
     + _DENY + "\t\tnext.ServeHTTP(w, r)\n"),
    ('\t\ttok := r.Header.Get("Authorization")\n'
     '\t\tif tok == "" || !strings.HasPrefix(tok, "Bearer ") || len(tok) < 8 ' + _DENY
     + "\t\tnext.ServeHTTP(w, r)\n"),
    # the deny sits in the else branch of a validity test
    ('\t\ttok := r.Header.Get("Authorization")\n'
     '\t\tif tok != "" {\n\t\t\tnext.ServeHTTP(w, r)\n\t\t} else {\n\t\t\thttp.Error(w, "x", 401)\n\t\t}\n'),
])
def test_deny_on_credential_absence_terms_still_denies(tmp_path, body):
    ref = _mw(tmp_path, body)
    assert ref.behaviour == "denies", (ref.behaviour, ref.reason)


def test_handler_deny_nested_under_a_method_test_is_unknown(tmp_path):
    _write(tmp_path, "main.go", GIN + (
        "func main() {\n\tr := gin.Default()\n"
        '\tr.POST("/a", nested)\n\tr.POST("/b", clean)\n}\n\n'
        "func nested(c *gin.Context) {\n"
        '\tif c.Request.Method == "POST" {\n'
        '\t\tif c.GetHeader("Authorization") == "" {\n\t\t\tc.AbortWithStatus(401)\n\t\t\treturn\n\t\t}\n\t}\n}\n\n'
        "func clean(c *gin.Context) {\n"
        '\tif c.GetHeader("Authorization") == "" {\n\t\tc.AbortWithStatus(401)\n\t\treturn\n\t}\n}\n'))
    f = _facts(tmp_path)
    assert {r.handler_name: r.handler_auth for r in f.routes} == {"nested": "unknown", "clean": "denies"}


GUARD = (
    "func guard(next http.Handler) http.Handler {\n"
    "\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n"
    '\t\tif r.Header.Get("Authorization") == "" {\n\t\t\thttp.Error(w, "no", 401)\n\t\t\treturn\n\t\t}\n'
    "\t\tnext.ServeHTTP(w, r)\n\t})\n}\n\n")


def test_router_served_bare_gets_an_empty_root_wrapper(tmp_path):
    from languages.go.auth import resolve
    from languages.go.tables import load_tables
    _write(tmp_path, "main.go", NETHTTP + (
        "func main() {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"/a\", h)\n"
        '\tgo http.ListenAndServe(":81", mux)\n'
        '\tsrv := &http.Server{Addr: ":80", Handler: guard(mux)}\n\t_ = srv.ListenAndServe()\n}\n\n'
        + GUARD + SERVER_FUNCS))
    f = _facts(tmp_path)
    assert sorted((w.router, len(w.middleware)) for w in f.root_wrappers) == [("r1", 0), ("r1", 1)]
    v = resolve(f.routes[0], f, load_tables())
    assert v.state == "unknown"
    assert any(r.startswith("also served without the wrapper at main.go:") for r in v.reasons)


def test_mounted_sub_mux_of_a_bare_and_wrapped_mux_is_unknown(tmp_path):
    from languages.go.auth import resolve
    from languages.go.tables import load_tables
    _write(tmp_path, "main.go", NETHTTP + (
        "func main() {\n\tmux := http.NewServeMux()\n\tsub := http.NewServeMux()\n"
        '\tsub.HandleFunc("/b", h)\n\tmux.Handle("/sub/", sub)\n\tmux.HandleFunc("/a", h)\n'
        '\tgo http.ListenAndServe(":81", mux)\n'
        '\tsrv := &http.Server{Addr: ":80", Handler: guard(mux)}\n\t_ = srv.ListenAndServe()\n}\n\n'
        + GUARD + SERVER_FUNCS))
    f = _facts(tmp_path)
    states = {r.path: resolve(r, f, load_tables()).state for r in f.routes}
    assert states and set(states.values()) == {"unknown"}, states


def test_single_bare_serve_records_an_empty_wrapper_and_stays_unprotected(tmp_path):
    from languages.go.auth import resolve
    from languages.go.tables import load_tables
    _write(tmp_path, "main.go", NETHTTP + (
        "func main() {\n\tmux := http.NewServeMux()\n\tmux.HandleFunc(\"/a\", h)\n"
        '\thttp.ListenAndServe(":80", mux)\n}\n\n' + SERVER_FUNCS))
    f = _facts(tmp_path)
    assert [(len(w.middleware), w.conditional) for w in f.root_wrappers] == [(0, False)]
    assert resolve(f.routes[0], f, load_tables()).state == "unprotected"


GRPC_ODD_SRV = (
    "type srv struct{}\n\n"
    "func (s *srv) Get(ctx context.Context, r *pb.Req) (*pb.Resp, error) { return nil, nil }\n"
    "func (s *srv) Watch(a, b, c string) {}\n\n")


def test_grpc_unclassifiable_method_is_never_covered(tmp_path):
    # an RPC whose signature is neither unary nor stream has kind "unknown": the stream
    # interceptor (and the unary one) must not be taken as covering it
    f = _grpc_app(tmp_path, "grpc.UnaryInterceptor(authUnary), grpc.StreamInterceptor(authUnary)",
                  GRPC_ODD_SRV)
    [w] = f.root_wrappers
    assert w.conditional is True
    assert any(n.startswith("gRPC interceptors cover only stream/unary RPCs; main.go:") for n in f.notes)


def test_grpc_stream_interceptor_alone_does_not_cover_an_unclassifiable_method(tmp_path):
    odd_only = ("type srv struct{}\n\n"
                "func (s *srv) Watch(a, b, c string) {}\n\n")
    f = _grpc_app(tmp_path, "grpc.StreamInterceptor(authUnary)", odd_only)
    [w] = f.root_wrappers
    assert w.conditional is True
    assert any(n.startswith("gRPC interceptors cover only stream RPCs;") for n in f.notes)


# -- bare default-mux serve ------------------------------------------------------------

@pytest.mark.parametrize("name,body,wrappers", [
    ("nil beside wrapped DefaultServeMux",
     'http.HandleFunc("/a", h)\n\tgo http.ListenAndServe(":81", nil)\n'
     '\t_ = http.ListenAndServe(":80", guard(http.DefaultServeMux))', [0, 1]),
    ("nil beside wrapped nil",
     'http.HandleFunc("/a", h)\n\tgo http.ListenAndServe(":81", nil)\n'
     '\t_ = http.ListenAndServe(":80", guard(nil))', [0, 1]),
    ("TLS nil",
     'http.HandleFunc("/a", h)\n\tgo http.ListenAndServeTLS(":81", "c", "k", nil)\n'
     '\t_ = http.ListenAndServe(":80", guard(nil))', [0, 1]),
    ("Serve nil",
     'http.HandleFunc("/a", h)\n\tgo http.Serve(nil, nil)\n\t_ = http.ListenAndServe(":80", guard(nil))', [0, 1]),
    ("ServeTLS nil",
     'http.HandleFunc("/a", h)\n\tgo http.ServeTLS(nil, nil, "c", "k")\n'
     '\t_ = http.ListenAndServe(":80", guard(nil))', [0, 1]),
    ("server literal without Handler",
     'http.HandleFunc("/a", h)\n\tsrv := &http.Server{Addr: ":81"}\n\tgo srv.ListenAndServe()\n'
     '\t_ = http.ListenAndServe(":80", guard(nil))', [0, 1]),
    ("server literal with nil Handler",
     'http.HandleFunc("/a", h)\n\tsrv := &http.Server{Addr: ":81", Handler: nil}\n\tgo srv.ListenAndServe()\n'
     '\t_ = http.ListenAndServe(":80", guard(nil))', [0, 1]),
    ("single wrapped serve",
     'http.HandleFunc("/a", h)\n\t_ = http.ListenAndServe(":80", guard(http.DefaultServeMux))', [1]),
])
def test_bare_default_mux_serve_is_recorded(tmp_path, name, body, wrappers):
    from languages.go.auth import resolve
    from languages.go.tables import load_tables
    _write(tmp_path, "main.go", NETHTTP + f"func main() {{\n\t{body}\n}}\n\n" + GUARD + SERVER_FUNCS)
    f = _facts(tmp_path)
    [route] = f.routes
    assert sorted(len(w.middleware) for w in f.root_wrappers) == wrappers, name
    assert {w.router for w in f.root_wrappers} == {route.router}, name
    v = resolve(route, f, load_tables())
    if len(wrappers) == 1:
        assert v.state == "protected", (name, v.reasons)
    else:
        assert v.state == "unknown", (name, v.state)
        assert any(r.startswith("also served without the wrapper at main.go:") for r in v.reasons), name


# -- a pass before the credential check -----------------------------------------------

def _mw_behaviours(tmp_path, head, funcs):
    _write(tmp_path, "main.go", head + funcs)
    f = _facts(tmp_path)
    return {m.name: (m.behaviour, m.reason) for r in f.routes for m in r.middleware}


def test_pass_before_the_credential_check_is_unknown_not_denies(tmp_path):
    body = ("func {n}(next http.Handler) http.Handler {{\n\treturn http.HandlerFunc("
            "func(w http.ResponseWriter, r *http.Request) {{\n{pre}"
            '\t\tif r.Header.Get("Authorization") != "good" {{\n\t\t\thttp.Error(w, "no", 401)\n'
            "\t\t\treturn\n\t\t}}\n\t\tnext.ServeHTTP(w, r)\n\t}})\n}}\n\n")
    options = ('\t\tif r.Method == "OPTIONS" {\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}\n')
    health = ('\t\tif r.URL.Path == "/health" {\n\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}\n')
    optional = ('\t\ttok := r.Header.Get("Authorization")\n\t\tif tok == "" {\n'
                "\t\t\tnext.ServeHTTP(w, r)\n\t\t\treturn\n\t\t}\n")
    funcs = (body.format(n="options", pre=options) + body.format(n="health", pre=health)
             + body.format(n="optional", pre=optional).replace('r.Header.Get("Authorization") != "good"', 'tok != "good"')
             + body.format(n="normal", pre="") + HTTP_H)
    main = ("func main() {\n\tmux := http.NewServeMux()\n"
            + "".join(f'\tmux.Handle("/{n}", {n}(http.HandlerFunc(h)))\n' for n in ("options", "health", "optional", "normal"))
            + "}\n\n")
    got = _mw_behaviours(tmp_path, NETHTTP, main + funcs)
    for n in ("options", "health", "optional"):
        beh, why = got[n]
        assert beh == "unknown" and why.startswith("requests can pass before the credential check at main.go:"), (n, got[n])
    assert got["normal"] == ("denies", None)


def test_gin_pass_before_the_credential_check_is_unknown_not_denies(tmp_path):
    funcs = (
        'func options(c *gin.Context) {\n\tif c.Request.Method == "OPTIONS" {\n\t\tc.Next()\n\t\treturn\n\t}\n'
        '\tif c.GetHeader("Authorization") == "" {\n\t\tc.AbortWithStatus(401)\n\t\treturn\n\t}\n\tc.Next()\n}\n\n'
        'func bare(c *gin.Context) {\n\tif c.Request.URL.Path == "/health" {\n\t\treturn\n\t}\n'
        '\tif c.GetHeader("Authorization") == "" {\n\t\tc.AbortWithStatus(401)\n\t\treturn\n\t}\n\tc.Next()\n}\n\n'
        'func normal(c *gin.Context) {\n'
        '\tif c.GetHeader("Authorization") == "" {\n\t\tc.AbortWithStatus(401)\n\t\treturn\n\t}\n\tc.Next()\n}\n\n'
        "func h(c *gin.Context) {}\n\n"
        'func main() {\n\tr := gin.Default()\n\tr.GET("/a", options, h)\n\tr.GET("/b", bare, h)\n'
        '\tr.GET("/c", normal, h)\n}\n')
    got = _mw_behaviours(tmp_path, GIN, funcs)
    for n in ("options", "bare"):
        beh, why = got[n]
        assert beh == "unknown" and why.startswith("requests can pass before the credential check at main.go:"), (n, got[n])
    assert got["normal"] == ("denies", None)


def test_conditional_handler_assignment_keeps_the_bare_default_mux_serve(tmp_path):
    from languages.go.auth import resolve
    from languages.go.tables import load_tables
    _write(tmp_path, "main.go", SERVER + (
        'func main() {\n\thttp.HandleFunc("/a", h)\n\tsrv := &http.Server{Addr: ":81"}\n'
        "\tif cfg.Auth {\n\t\tsrv.Handler = guard(http.DefaultServeMux)\n\t}\n"
        "\t_ = srv.ListenAndServe()\n"
        '\t_ = http.ListenAndServe(":80", guard(http.DefaultServeMux))\n}\n\n') + GUARD + SERVER_FUNCS)
    f = _facts(tmp_path)
    assert sorted(len(w.middleware) for w in f.root_wrappers) == [0, 1, 1]
    v = resolve(f.routes[0], f, load_tables())
    assert v.state == "unknown", v.reasons


def test_unconditional_handler_assignment_is_not_a_bare_serve(tmp_path):
    _write(tmp_path, "main.go", SERVER + (
        'func main() {\n\thttp.HandleFunc("/a", h)\n\tsrv := &http.Server{Addr: ":81"}\n'
        "\tsrv.Handler = guard(http.DefaultServeMux)\n\t_ = srv.ListenAndServe()\n}\n\n") + GUARD + SERVER_FUNCS)
    f = _facts(tmp_path)
    assert [len(w.middleware) for w in f.root_wrappers] == [1]


def test_nil_argument_of_an_unrelated_call_is_not_a_default_mux_reference(tmp_path):
    _write(tmp_path, "main.go", NETHTTP + (
        "func main() {\n\tcleanup(nil)\n\tmux := http.NewServeMux()\n"
        '\tmux.Handle("/x", http.HandlerFunc(h))\n\tmux.HandleFunc("/y", wrapH(nil))\n'
        '\t_ = http.ListenAndServe(":80", mux)\n}\n\n'
        "func cleanup(x any) {}\nfunc wrapH(f http.HandlerFunc) http.HandlerFunc { return f }\n") + HTTP_H)
    f = _facts(tmp_path)
    assert [r.kind for r in f.routers.values()] == ["mux"]
    assert {r.router for r in f.routes} == {f.routes[0].router}
    assert [w.router for w in f.root_wrappers] == [f.routes[0].router]


def test_label_with_empty_body_at_end_of_block_does_not_leave():
    # parsed only: the compiler rejects an unused label, so no fixture can hold it
    from tree_sitter import Parser

    from languages.go.frontend_flow import exits_early
    from languages.go.frontend_ts import _GO
    tree = Parser(_GO).parse(b"package main\nfunc f() {\n\t{ L: }\n\tM:\n}\n")
    labelled, stack = [], [tree.root_node]
    while stack:
        n = stack.pop()
        if n.type == "labeled_statement":
            labelled.append(n)
        stack.extend(n.children)
    assert len(labelled) == 2
    assert all(exits_early(n) is False for n in labelled)
