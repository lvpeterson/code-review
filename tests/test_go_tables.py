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
