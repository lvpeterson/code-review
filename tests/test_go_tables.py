from dataclasses import replace

from languages.go.tables import load_tables


def test_all_frameworks_present():
    assert set(load_tables().frameworks) == {"net_http", "gin", "echo", "chi", "gorilla_mux", "fiber", "grpc"}


def test_jwtauth_verifier_alone_never_denies():
    t = load_tables()
    assert t.catalog_behaviour("github.com/go-chi/jwtauth/v5", "Verifier") == "never_denies"
    assert t.catalog_behaviour("github.com/go-chi/jwtauth/v5", "Authenticator") == "denies"


def test_benign_and_unknown_entries():
    t = load_tables()
    assert t.catalog_behaviour("github.com/gin-gonic/gin", "Logger") == "benign"
    assert t.catalog_behaviour("example.com/unknown", "Thing") is None


def test_auth_vocabulary():
    t = load_tables()
    assert t.looks_like_auth("requireToken") and t.looks_like_auth("JWTAuth")
    assert not t.looks_like_auth("gzipHandler")


def test_framework_for_import_handles_major_versions():
    assert load_tables().framework_for_import("github.com/go-chi/chi/v5") == "chi"


def test_auth_vocabulary_no_substring_false_positives():
    t = load_tables()
    for n in ("author", "authorsHandler", "tokenize", "oracle", "logInfo", "guardian", "sessionStore"):
        assert not t.looks_like_auth(n), n
    for n in ("requireAuth", "JWTAuth", "bearerAuth", "apiKeyAuth", "AuthzMiddleware", "checkPermissions",
              "require_session", "login", "oauthMiddleware", "Authenticator"):
        assert t.looks_like_auth(n), n


def test_catalog_entry_delegation_and_caveat():
    t = load_tables()
    g = t.catalog_entry("github.com/grpc-ecosystem/go-grpc-middleware/v2/interceptors/auth", "UnaryServerInterceptor")
    assert g["behaviour"] == "denies" and g["delegates_to_arg"] == 0
    e = t.catalog_entry("github.com/labstack/echo/v4/middleware", "KeyAuth")
    assert e["behaviour"] == "denies" and "Skipper" in e["caveat"] and e["delegates_to_arg"] is None
    assert t.catalog_entry("github.com/labstack/echo/v5/middleware", "JWTWithConfig")["behaviour"] == "denies"
    assert t.catalog_entry("github.com/go-chi/chi/v5/middleware", "BasicAuth")["behaviour"] == "denies"
    assert t.catalog_entry("github.com/gin-gonic/gin", "Logger")["behaviour"] == "benign"
    assert t.catalog_entry("example.com/x", "Y") is None


def test_verbs_position_objects():
    fw = load_tables().frameworks
    assert fw["gin"]["verbs"]["GET"] == {"methods": ["GET"], "path_arg": 0, "method_arg": None}
    assert fw["gin"]["verbs"]["Handle"] == {"methods": None, "path_arg": 1, "method_arg": 0}
    assert fw["gin"]["verbs"]["NoRoute"]["path_arg"] is None
    assert fw["echo"]["verbs"]["Add"]["method_arg"] == 0
    assert fw["chi"]["verbs"]["Method"] == {"methods": None, "path_arg": 1, "method_arg": 0}
    assert fw["chi"]["verbs"]["HandleFunc"]["method_arg"] is None
    assert fw["fiber"]["verbs"]["Add"]["path_arg"] == 1
    assert fw["net_http"]["pattern_embeds_method"] is True and fw["gin"]["pattern_embeds_method"] is False
    for spec in fw.values():
        for v in spec["verbs"].values():
            assert set(v) == {"methods", "path_arg", "method_arg"}


def test_next_and_deny_shapes():
    fw = load_tables().frameworks
    for spec in fw.values():
        for n in spec["next_calls"]:
            assert "param_type" in n and "name" in n and "form" in n
        for d in spec["deny_calls"]:
            assert d["receiver_kind"] in ("package", "type", "none")
    assert not any(d["name"] == "ServeFile" for d in fw["net_http"]["deny_calls"])
    assert {d["name"] for d in fw["echo"]["deny_values"]} == {"ErrUnauthorized", "ErrForbidden"}
    assert {"Data", "HTML", "IndentedJSON", "Render", "AbortWithStatus"} <= {d["name"] for d in fw["gin"]["deny_calls"]}
    assert "Mount" not in fw["echo"]["mount_methods"]


def test_framework_for_import_rejects_lookalikes():
    t = load_tables()
    assert t.framework_for_import("github.com/gin-gonic/ginx") is None
    assert t.framework_for_import("github.com/labstack/echo-jwt/v4") is None
    assert t.framework_for_import("github.com/labstack/echo/v4/middleware") == "echo"


def test_watch_call_matches_every_major_version_of_the_package():
    row = {"pkg": "github.com/golang-jwt/jwt", "recv": None, "name": "Parse", "rules": ["X"]}
    t = replace(load_tables(), watch={"calls": [row], "types": [], "secret_names": []})
    assert t.watch_call("github.com/golang-jwt/jwt/v5", None, "Parse") == row
    assert t.watch_call("github.com/golang-jwt/jwt", None, "Parse") == row
    assert t.watch_call("github.com/other/jwt", None, "Parse") is None
    assert t.watch_call("github.com/golang-jwt/jwt/v5", None, "Other") is None
    assert t.watch_call("github.com/golang-jwt/jwt/v5", "Parser", "Parse") is None


def test_watch_type_matches_by_package_and_name():
    row = {"pkg": "crypto/tls", "name": "Config", "rules": ["X"]}
    t = replace(load_tables(), watch={"calls": [], "types": [row], "secret_names": []})
    assert t.watch_type("crypto/tls", "Config") == row
    assert t.watch_type("crypto/tls", "Certificate") is None
    assert t.watch_type("example.com/tls", "Config") is None


def test_secret_names_match_on_tokens():
    t = load_tables()
    for name in ("dbPassword", "API_KEY", "signingSecret", "apiKey", "private_key", "AuthToken"):
        assert t.is_secret_name(name), name
    for name in ("passwordless", "tokenizer", "keyboard", "", "count"):
        assert not t.is_secret_name(name), name


def test_shipped_watch_table_has_the_three_sections():
    w = load_tables().watch
    assert {(r["pkg"], r["name"]) for r in w["calls"]} >= {
        ("crypto/aes", "NewCipher"), ("golang.org/x/crypto/bcrypt", "GenerateFromPassword"),
        ("crypto/rand", "Read"), ("net/http", "Error"), ("github.com/golang-jwt/jwt", "Parse")}
    assert {(r["pkg"], r["name"]) for r in w["types"]} >= {("crypto/tls", "Config"), ("net/http", "Transport")}
    assert all(r["rules"] and all(x.startswith("GO-") for x in r["rules"]) for r in w["calls"] + w["types"])
    assert {"password", "apikey", "api_key", "dsn", "ssn", "card"} <= set(w["secret_names"])


def test_watch_rows_of_the_error_and_logging_rules():
    t = load_tables()
    rules = lambda pkg, recv, name: t.watch_call(pkg, recv, name)["rules"]
    assert "GO-ERR-001" in rules("golang.org/x/crypto/bcrypt", None, "CompareHashAndPassword")
    assert "GO-ERR-001" in rules("github.com/golang-jwt/jwt/v5", "Parser", "ParseWithClaims")
    assert "GO-JWT-001" in rules("github.com/golang-jwt/jwt/v5", None, "Parse")        # the row keeps its first rule
    assert rules("github.com/gin-gonic/gin", "Context", "AbortWithStatusJSON") == ["GO-ERR-002"]
    assert "GO-ERR-003" in rules("github.com/labstack/echo/v4", None, "New")
    assert rules("log", None, "Printf") == ["GO-LOG-002", "GO-LOG-003"]
    assert rules("net/http/httputil", None, "DumpRequest") == ["GO-LOG-002"]


def test_every_taint_log_sink_is_a_watch_row_of_the_logging_rules():
    t = load_tables()
    for s in t.taint["sinks"]:
        if s["class"] == "log":
            row = t.watch_call(s["pkg"], s["recv"], s["name"])
            assert row and {"GO-LOG-002", "GO-LOG-003"} <= set(row["rules"]), (s["pkg"], s["recv"], s["name"])


def test_the_login_vocabulary_lives_in_the_watch_table():
    assert load_tables().watch["flows"]["login_words"] == ["login", "signin", "logon", "auth", "session", "token"]


def test_watch_rows_of_the_inventory_and_request_size_rules():
    t = load_tables()
    rules = lambda pkg, recv, name: t.watch_call(pkg, recv, name)["rules"]
    assert rules("github.com/swaggo/gin-swagger", None, "WrapHandler") == ["GO-INV-002"]
    assert rules("github.com/swaggo/http-swagger/v2", None, "Handler") == ["GO-INV-002"]
    assert rules("github.com/gin-gonic/gin", "RouterGroup", "StaticFile") == ["GO-INV-002"]
    assert rules("google.golang.org/grpc/reflection", None, "Register") == ["GO-INV-004"]
    assert rules("io", None, "ReadAll") == ["GO-RES-002"]
    assert rules("net/http", "Request", "ParseMultipartForm") == ["GO-RES-002"]
    assert rules("net/http", None, "MaxBytesHandler") == ["GO-RES-002"]
    assert t.watch_type("github.com/gin-gonic/gin", "Engine")["rules"] == ["GO-RES-002"]
    assert t.watch_type("github.com/gofiber/fiber/v2", "Config")["rules"] == ["GO-RES-001", "GO-RES-002"]


def test_the_limiter_libraries_live_in_the_watch_table():
    lim = load_tables().watch["flows"]["limiters"]
    assert lim == ["golang.org/x/time/rate", "github.com/ulule/limiter", "github.com/didip/tollbooth",
                   "github.com/go-chi/httprate", "github.com/gofiber/fiber/middleware/limiter",
                   "github.com/labstack/echo/middleware#RateLimiter",
                   "github.com/labstack/echo/middleware#RateLimiterWithConfig", "github.com/throttled/throttled",
                   "github.com/sethvargo/go-limiter"]
