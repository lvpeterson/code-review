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
