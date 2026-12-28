"""GO-ERR-001..003, GO-LOG-002 and GO-LOG-003 over hand-written facts (watch_errors.json), then over config_errors.

Each fact sits at its own file and line. The source files in watch_errors_src/ are read by the rules that look at
a function or a handler (goroutines, login handlers, the logged-dump check). Each test reads the findings at that spot.
"""
import json
from dataclasses import replace
from pathlib import Path

import pytest

from languages.go import frontend_ts, model as go_model, rules_errors
from languages.go.analyzers import PROJECT_CHECKS
from languages.go.facts import load_facts
from languages.go.model import GoModel
from languages.go.tables import load_tables

FIXTURES = Path(__file__).parent / "fixtures" / "go" / "facts"
FACTS = FIXTURES / "watch_errors.json"
SRC = FIXTURES / "watch_errors_src"
APP = "config_errors"
RULES = {"GO-ERR-001", "GO-ERR-002", "GO-ERR-003", "GO-LOG-002", "GO-LOG-003"}


def _facts():
    return load_facts(json.loads(FACTS.read_text(encoding="utf-8")))


def _run(model):
    return [f for f in rules_errors.check_project(model) if f.check_id in RULES]


@pytest.fixture(scope="module")
def findings():
    return _run(GoModel(root=SRC, facts=_facts(), degraded=None))


@pytest.fixture(scope="module")
def degraded_findings():
    facts = _facts()
    facts.calls = [replace(c, resolution="name") for c in facts.calls]
    facts.routers = {k: replace(r, resolution="name") for k, r in facts.routers.items()}
    facts.routes = [replace(r, resolution="name") for r in facts.routes]
    return _run(GoModel(root=SRC, facts=facts, degraded="no helper"))


def at(fs, file, line, rule=None):
    return [f for f in fs if f.line == line and f.file == file and (rule is None or f.check_id == rule)]


def one(fs, file, line, rule, conf, severity=None):
    got = at(fs, file, line, rule)
    assert len(got) == 1, [(f.check_id, f.file, f.line, f.confidence) for f in fs if f.file == file and f.line == line]
    assert got[0].confidence == conf, got[0].description
    if severity:
        assert got[0].severity == severity, got[0].description
    return got[0]


def none_at(fs, file, line, rule=None):
    assert not at(fs, file, line, rule), [(f.check_id, f.severity, f.confidence, f.description)
                                          for f in at(fs, file, line, rule)]


# -- registration and table rows ----------------------------------------------------------------------------------
def test_rules_errors_is_registered_with_the_config_analyzer():
    assert rules_errors.check_project in PROJECT_CHECKS


def test_the_watch_table_has_the_rows_these_rules_read():
    t = load_tables()
    for pkg, recv, name in (("crypto/rand", None, "Read"), ("golang.org/x/crypto/bcrypt", None, "CompareHashAndPassword"),
                            ("github.com/golang-jwt/jwt/v5", None, "Parse"), ("github.com/golang-jwt/jwt/v5", "Parser", "Parse"),
                            ("github.com/dgrijalva/jwt-go", None, "ParseWithClaims"),
                            ("github.com/golang-jwt/jwt", None, "ParseUnverified"),
                            ("database/sql", "Tx", "Commit"), ("os", None, "Chmod"), ("os", None, "Chown"),
                            ("crypto/tls", "Conn", "Handshake"), ("github.com/gorilla/sessions", "Session", "Save")):
        assert "GO-ERR-001" in t.watch_call(pkg, recv, name)["rules"], (pkg, recv, name)
    for pkg, recv, name in (("net/http", None, "Error"), ("github.com/gin-gonic/gin", "Context", "JSON"),
                            ("github.com/gin-gonic/gin", "Context", "String"),
                            ("github.com/gin-gonic/gin", "Context", "AbortWithStatusJSON"),
                            ("github.com/labstack/echo/v4", "Context", "JSON"),
                            ("github.com/labstack/echo/v4", "Context", "String"),
                            ("github.com/gofiber/fiber/v2", "Ctx", "JSON"), ("github.com/gofiber/fiber/v2", "Ctx", "SendString"),
                            ("github.com/gofiber/fiber/v2", "Ctx", "Status")):
        assert "GO-ERR-002" in t.watch_call(pkg, recv, name)["rules"], (pkg, recv, name)
    for pkg, name in (("github.com/gin-gonic/gin", "New"), ("github.com/gin-gonic/gin", "Default"),
                      ("github.com/labstack/echo/v4", "New"), ("github.com/gofiber/fiber/v2", "New")):
        assert "GO-ERR-003" in t.watch_call(pkg, None, name)["rules"], (pkg, name)
    assert t.watch_call("log/slog", None, "Info")["rules"] == ["GO-LOG-002", "GO-LOG-003"]
    assert "GO-LOG-002" in t.watch_call("net/http/httputil", None, "DumpRequest")["rules"]


def test_every_taint_log_sink_has_a_watch_row():
    t = load_tables()
    sinks = {(s["pkg"], s["recv"], s["name"]) for s in t.taint["sinks"] if s["class"] == "log"}
    assert len(sinks) > 100
    for pkg, recv, name in sorted(sinks, key=str):
        row = t.watch_call(pkg, recv, name)
        assert row and {"GO-LOG-002", "GO-LOG-003"} <= set(row["rules"]), (pkg, recv, name)


def test_the_login_vocabulary_is_in_the_watch_table():
    assert load_tables().watch["flows"]["login_words"] == ["login", "signin", "logon", "auth", "session", "token"]


# -- GO-ERR-001 ignored errors -----------------------------------------------------------------------------------
@pytest.mark.parametrize("line", [5, 6, 7, 8, 9, 10, 11, 12, 13, 17, 18, 19])
def test_err001_an_ignored_error_of_a_listed_call_is_medium(findings, line):
    one(findings, "errs.go", line, "GO-ERR-001", None, "medium")


@pytest.mark.parametrize("line", [14, 15])
def test_err001_the_same_calls_with_the_error_checked_are_not_reported(findings, line):
    none_at(findings, "errs.go", line)


def test_err001_a_name_matched_call_is_review(findings):
    one(findings, "errs.go", 16, "GO-ERR-001", "REVIEW", "medium")


# -- GO-ERR-002 leaked error text --------------------------------------------------------------------------------
@pytest.mark.parametrize("line", [5, 6, 8, 9, 10, 11, 12, 13, 15, 20])
def test_err002_error_text_in_a_response_is_medium(findings, line):
    one(findings, "leak.go", line, "GO-ERR-002", None, "medium")


@pytest.mark.parametrize("line", [7, 14, 19])
def test_err002_a_constant_4xx_status_is_low(findings, line):
    one(findings, "leak.go", line, "GO-ERR-002", None, "low")


def test_err002_the_error_text_may_sit_at_any_depth_of_a_composite(findings):
    one(findings, "leak.go", 8, "GO-ERR-002", None, "medium")


@pytest.mark.parametrize("line", [16, 17])
def test_err002_a_fixed_message_is_not_reported(findings, line):
    none_at(findings, "leak.go", line)


def test_err002_a_name_matched_call_is_review(findings):
    one(findings, "leak.go", 18, "GO-ERR-002", "REVIEW", "medium")


def test_err002_the_fiber_status_call_alone_is_not_a_finding(findings):
    assert [f.line for f in findings if f.file == "leak.go" and f.check_id == "GO-ERR-002"] == [
        5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 18, 19, 20, 21, 22]


@pytest.mark.parametrize("line", [21, 22])
def test_err002_a_composite_whose_text_calls_error_is_review_when_the_producer_did_not_flag_it(findings, line):
    # the front end does not read inside gin.H{...}; the argument text stands in for it
    one(findings, "leak.go", line, "GO-ERR-002", "REVIEW", "medium")


# -- GO-ERR-003 panic recovery -----------------------------------------------------------------------------------
@pytest.mark.parametrize("line", [5, 45, 55, 70])
def test_err003_an_engine_with_no_recovery_is_medium(findings, line):
    one(findings, "eng.go", line, "GO-ERR-003", None, "medium")


@pytest.mark.parametrize("line", [10, 15, 20, 25, 50, 60])
def test_err003_an_engine_with_recovery_or_gin_default_is_not_reported(findings, line):
    none_at(findings, "eng.go", line, "GO-ERR-003")


def test_err003_the_safe_engine_does_not_hide_the_unsafe_one(findings):
    one(findings, "eng.go", 5, "GO-ERR-003", None)
    none_at(findings, "eng.go", 10)
    one(findings, "eng.go", 45, "GO-ERR-003", None)              # echo with none, next to echo with Recover
    none_at(findings, "eng.go", 50)
    one(findings, "eng.go", 55, "GO-ERR-003", None)              # fiber with none, next to fiber with recover


@pytest.mark.parametrize("line", [30, 35, 40, 65, 75, 80])
def test_err003_an_engine_the_scanner_cannot_judge_is_review(findings, line):
    one(findings, "eng.go", line, "GO-ERR-003", "REVIEW", "medium")


def test_err003_two_engines_in_different_packages_are_each_judged(tmp_path):
    facts = _facts()
    keep = {"e5", "e10"}
    facts.routers = {k: replace(r, file="a/main.go" if k == "e5" else "b/main.go") for k, r in facts.routers.items()
                     if k in keep}
    facts.calls = [replace(c, file="a/main.go" if c.line == 5 else "b/main.go") for c in facts.calls
                   if c.file == "eng.go" and c.line in (5, 10)]
    facts.middleware_uses = [u for u in facts.middleware_uses if u.router == "e10"]
    facts.routes = []
    fs = _run(GoModel(root=tmp_path, facts=facts, degraded=None))
    assert [(f.check_id, f.file, f.line) for f in fs if f.check_id == "GO-ERR-003"] == [("GO-ERR-003", "a/main.go", 5)]


def test_err003_a_go_statement_in_a_handler_without_recover_is_medium(findings):
    one(findings, "go.go", 4, "GO-ERR-003", None, "medium")
    one(findings, "go.go", 26, "GO-ERR-003", None, "medium")        # go plain(): plain has no recover
    one(findings, "routes.go", 5, "GO-ERR-003", None, "medium")     # an inline handler
    one(findings, "go.go", 69, "GO-ERR-003", None, "medium")        # go http.Get(...): the call is the goroutine


@pytest.mark.parametrize("line", [10, 17, 44, 63, 38, 39])
def test_err003_a_goroutine_that_recovers_or_is_not_in_a_handler_is_not_reported(findings, line):
    none_at(findings, "go.go", line)


def test_err003_a_goroutine_whose_body_the_scanner_cannot_see_is_review(findings):
    one(findings, "go.go", 34, "GO-ERR-003", "REVIEW", "medium")    # go lib.Do()
    one(findings, "go.go", 56, "GO-ERR-003", "REVIEW", "medium")    # defer lib.Guard()


# -- GO-LOG-002 secrets in logs ----------------------------------------------------------------------------------
@pytest.mark.parametrize("line", [5, 6, 18])
def test_log002_a_log_call_with_a_secret_named_argument_is_medium(findings, line):
    one(findings, "logs.go", line, "GO-LOG-002", None, "medium")


@pytest.mark.parametrize("line", [7, 8, 9, 10, 11, 12, 13, 17, 19])
def test_log002_a_length_count_hash_flag_or_unrelated_name_is_not_reported(findings, line):
    none_at(findings, "logs.go", line, "GO-LOG-002")


def test_log002_a_name_matched_log_call_and_a_key_value_pair_are_review(findings):
    one(findings, "logs.go", 15, "GO-LOG-002", "REVIEW", "medium")
    one(findings, "logs.go", 16, "GO-LOG-002", "REVIEW", "low")


def test_log002_a_dumped_request_that_is_logged_in_the_same_function_is_medium(findings):
    one(findings, "logs.go", 22, "GO-LOG-002", None, "medium")


def test_log002_a_dump_logged_elsewhere_or_not_logged_is_not_reported(findings):
    none_at(findings, "logs.go", 25, "GO-LOG-002")
    none_at(findings, "logs.go", 28, "GO-LOG-002")
    none_at(findings, "dump.go", 9, "GO-LOG-002")


def test_log002_a_dump_passed_to_an_unseen_logger_is_review(findings):
    one(findings, "dump.go", 4, "GO-LOG-002", "REVIEW", "medium")


def test_log002_a_name_matched_dump_is_review(findings):
    one(findings, "logs.go", 32, "GO-LOG-002", "REVIEW", "medium")


# -- GO-LOG-003 no log of a denial -------------------------------------------------------------------------------
def test_log003_a_denying_project_middleware_with_no_log_call_is_low_review(findings):
    one(findings, "mw.go", 12, "GO-LOG-003", "REVIEW", "low")


def test_log003_a_denying_middleware_with_a_log_call_a_library_or_a_passive_one_is_not_reported(findings):
    none_at(findings, "mw.go", 3)
    none_at(findings, "mw.go", 21)
    none_at(findings, "reg.go", 51)


def test_log003_a_denying_middleware_the_scanner_cannot_read_is_review(findings):
    one(findings, "reg.go", 52, "GO-LOG-003", "REVIEW", "low")


@pytest.mark.parametrize("file,line", [("login.go", 3), ("login.go", 21), ("login.go", 29), ("routes.go", 9)])
def test_log003_a_login_handler_that_denies_with_no_log_call_is_low_review(findings, file, line):
    one(findings, file, line, "GO-LOG-003", "REVIEW", "low")


@pytest.mark.parametrize("file,line", [("login.go", 10), ("login.go", 17), ("login.go", 25), ("routes.go", 12)])
def test_log003_a_login_handler_with_a_log_call_no_denial_or_another_path_is_not_reported(findings, file, line):
    none_at(findings, file, line, "GO-LOG-003")


# -- degraded run ----------------------------------------------------------------------------------------------------
def test_a_degraded_run_gives_the_same_findings_all_review(findings, degraded_findings):
    key = lambda fs: sorted((f.check_id, f.file, f.line) for f in fs)
    assert key(degraded_findings) == key(findings)
    assert {f.confidence for f in degraded_findings} == {"REVIEW"}


def test_a_degraded_ignored_error_is_review_not_dropped(degraded_findings):
    one(degraded_findings, "errs.go", 6, "GO-ERR-001", "REVIEW", "medium")


# -- fixture app -------------------------------------------------------------------------------------------------------
def _expected(name):
    path = Path(__file__).parent / "fixtures" / "go" / "apps" / APP / name
    return sorted((e["rule"], e["file"], e["line"], e["confidence"]) for e in json.loads(path.read_text("utf-8")))


def _got(fs):
    return sorted((f.check_id, f.file, f.line, f.confidence) for f in fs)


def test_front_end_gives_the_degraded_expected_findings_on_the_app(apps):
    target = apps / APP
    go_model.clear_cache()
    facts = load_facts(frontend_ts.extract_facts(target))
    m = GoModel(root=target, facts=facts, degraded="front end")
    assert _got(_run(m)) == _expected("expected_findings_degraded.json")


@pytest.mark.needs_go
def test_helper_gives_the_expected_findings_on_the_app(apps, go_helper):
    target = apps / APP
    go_model.clear_cache()
    m = go_model.prepare(target, True)
    go_model.clear_cache()
    assert m.facts.producer == "go-ir" and m.degraded is None
    assert _got(_run(m)) == _expected("expected_findings.json")


# -- wrapped and unresolved handlers ---------------------------------------------------------------------------------
def _wrapped(tmp_path, wrapper, handler_src, path, name="login", handler_name="HandlerFunc", handler=None,
             handler_auth=None):
    """One route at wrap.go:6 whose handler the producer could not resolve, plus one function ``name``."""
    src = ('package main\n\nimport (\n\t"log"\n\t%s "net/http"\n)\n\nfunc routes(mux *http.ServeMux) {\n'
           '\tmux.Handle("%s", %s)\n}\n\n%s\n') % ("h" if "h." in wrapper else "", path, wrapper, handler_src)
    (tmp_path / "wrap.go").write_text(src, encoding="utf-8")
    start = src.split("\n").index(next(l for l in src.split("\n") if l.startswith("func " + name))) + 1
    end = src.count("\n") + 1 - 1
    facts = _facts()
    base = facts.routes[0]
    facts.routes = [replace(base, router=None, framework="net/http", path=path, handler=handler,
                            handler_name=handler_name, file="wrap.go", line=9, resolution="type",
                            **({"handler_auth": handler_auth} if handler_auth else {}))]
    facts.calls = []
    fn = replace(facts.functions["main.dump1"], id=f"main.{name}", name=name, file="wrap.go", start_line=start,
                 end_line=end, body="")
    facts.functions = {fn.id: fn}
    if "func send(" in src:
        facts.functions["main.send"] = replace(fn, id="main.send", name="send", start_line=15, end_line=15, body="func send() {}")
    facts.routers = {}
    facts.middleware_uses = []
    return _run(GoModel(root=tmp_path, facts=facts, degraded=None))


GO_BODY = "func work(w http.ResponseWriter, r *http.Request) {\n\tgo send(r)\n}\n\nfunc send(r *http.Request) {}\n"
LOGIN_BODY = "func login(w http.ResponseWriter, r *http.Request) {\n\tw.WriteHeader(401)\n}\n"


def test_err003_a_handlerfunc_wrapped_handler_is_judged_as_the_function(tmp_path):
    fs = _wrapped(tmp_path, "http.HandlerFunc(work)", GO_BODY, "/work", name="work")
    got = at(fs, "wrap.go", 13, "GO-ERR-003")
    assert len(got) == 1 and got[0].severity == "medium" and got[0].confidence is None, [(f.line, f.severity) for f in fs]


def test_err003_a_wrapper_through_an_import_alias_is_judged_the_same(tmp_path):
    fs = _wrapped(tmp_path, "h.HandlerFunc(work)", GO_BODY, "/work", name="work")
    assert len(at(fs, "wrap.go", 13, "GO-ERR-003")) == 1


def test_log003_a_wrapped_login_handler_that_denies_with_no_log_is_low_review(tmp_path):
    fs = _wrapped(tmp_path, "http.HandlerFunc(login)", LOGIN_BODY, "/login")
    one(fs, "wrap.go", 12, "GO-LOG-003", "REVIEW", "low")


def test_err003_an_unresolved_route_handler_is_low_review(tmp_path):
    fs = _wrapped(tmp_path, "makeHandler()", "func makeHandler() http.Handler { return nil }\n", "/x",
                  name="makeHandler", handler_name="makeHandler")
    one(fs, "wrap.go", 9, "GO-ERR-003", "REVIEW", "low")


def test_log003_an_unresolved_login_route_is_low_review_and_another_is_not(tmp_path):
    fs = _wrapped(tmp_path, "makeHandler()", "func makeHandler() http.Handler { return nil }\n", "/login",
                  name="makeHandler", handler_name="makeHandler")
    one(fs, "wrap.go", 9, "GO-LOG-003", "REVIEW", "low")
    fs = _wrapped(tmp_path, "makeHandler()", "func makeHandler() http.Handler { return nil }\n", "/items",
                  name="makeHandler", handler_name="makeHandler")
    none_at(fs, "wrap.go", 9, "GO-LOG-003")


# -- noise fix B4..B6 ------------------------------------------------------------------------------------------------------
def _v(text, const=None, names=None, returns=None):
    return {"kind": "const" if const is not None else "other", "text": text, "const": const, "items": [],
            "names": names if names is not None else ([] if const is not None else [text]), "type": None,
            "error_text": False, "returns": returns, "span": None}


def _call(file, line, pkg, recv, name, args=(), assigned_to=(), error_ignored=False):
    return {"pkg": pkg, "recv": recv, "name": name, "args": list(args), "assigned_to": list(assigned_to),
            "error_ignored": error_ignored, "in_go": False, "deferred": False, "file": file, "line": line,
            "function": "main.f", "closure_line": None, "resolution": "type"}


def _calls_scene(calls):
    doc = json.loads(FACTS.read_text(encoding="utf-8"))
    doc.update(calls=list(calls), routes=[], routers=[], middleware_uses=[], root_wrappers=[])
    return _run(GoModel(root=SRC, facts=load_facts(doc), degraded=None))


_BCRYPT = "golang.org/x/crypto/bcrypt"


def test_b4_an_explicit_blank_assignment_of_compare_hash_and_password_is_review_low():
    c = _call("x.go", 5, _BCRYPT, None, "CompareHashAndPassword", [_v("h"), _v("pw")], ["_"], True)
    one(_calls_scene([c]), "x.go", 5, "GO-ERR-001", "REVIEW", "low")


def test_b4_a_bare_call_statement_of_compare_hash_and_password_stays_definite():
    c = _call("x.go", 5, _BCRYPT, None, "CompareHashAndPassword", [_v("h"), _v("pw")], [], True)
    one(_calls_scene([c]), "x.go", 5, "GO-ERR-001", None, "medium")


def test_b4_a_blank_assignment_of_another_security_call_stays_definite():
    c = _call("x.go", 5, "crypto/rand", None, "Read", [_v("b")], ["_"], True)
    one(_calls_scene([c]), "x.go", 5, "GO-ERR-001", None, "medium")


def test_b5_a_logout_route_and_handler_are_reported_only_when_a_login_word_is_in_the_path(tmp_path):
    body = "func logout(w http.ResponseWriter, r *http.Request) {\n\tw.WriteHeader(401)\n}\n"
    fs = _wrapped(tmp_path, "http.HandlerFunc(logout)", body, "/session/logout", name="logout")
    one(fs, "wrap.go", 12, "GO-LOG-003", "REVIEW", "low")        # `session` is a login word: a downgrade, not a skip
    none_at(fs, "wrap.go", 9, "GO-LOG-003")
    (tmp_path / "b").mkdir()
    (tmp_path / "c").mkdir()
    fs = _wrapped(tmp_path / "b", "http.HandlerFunc(login)", LOGIN_BODY, "/signoff", name="login")
    one(fs, "wrap.go", 12, "GO-LOG-003", "REVIEW", "low")        # a login handler on a logout path: still a downgrade
    fs = _wrapped(tmp_path / "c", "http.HandlerFunc(handleSignOut)", LOGIN_BODY.replace("login", "handleSignOut"),
                  "/auth/x", name="handleSignOut")
    one(fs, "wrap.go", 12, "GO-LOG-003", "REVIEW", "low")        # an auth path with a sign-out handler: a downgrade


def test_b5_a_login_handler_with_only_400_responses_and_no_denies_tag_is_not_reported(tmp_path):
    body = "func login(w http.ResponseWriter, r *http.Request) {\n\tw.WriteHeader(400)\n}\n"
    fs = _wrapped(tmp_path, "http.HandlerFunc(login)", body, "/login", handler_auth="allows")
    none_at(fs, "wrap.go", 12, "GO-LOG-003")


def test_b5_a_login_handler_with_a_401_is_still_reported(tmp_path):
    fs = _wrapped(tmp_path, "http.HandlerFunc(login)", LOGIN_BODY, "/login", handler_auth="denies")
    one(fs, "wrap.go", 12, "GO-LOG-003", "REVIEW", "low")


def _log(args, name="Println", pkg="log"):
    return _calls_scene([_call("x.go", 5, pkg, None, name, args)])


@pytest.mark.parametrize("arg", [
    _v("c.HasAttestedCredentialData()", names=["c", "HasAttestedCredentialData"]),
    _v("u.IsPasswordExpired()", names=["u", "IsPasswordExpired"]),
    _v("p.CanReadSecret()", names=["p", "CanReadSecret"]),
    _v("x.ShouldRotateToken()", names=["x", "ShouldRotateToken"]),
    _v("cred.Valid()", names=["cred", "Valid"], returns=["bool"]),
])
def test_b6_a_bool_returning_call_is_not_a_secret(arg):
    none_at(_log([arg]), "x.go", 5, "GO-LOG-002")


@pytest.mark.parametrize("name", ["tokenID", "tokenIds", "tokenType", "secretKind", "passwordName", "tokenCount",
                                  "tokenExp", "tokenExpiry", "tokenExpires", "tokenAt", "tokenURL", "token_length"])
def test_b6_a_secret_word_with_an_id_like_last_token_is_not_a_secret(name):
    none_at(_log([_v(name)]), "x.go", 5, "GO-LOG-002")
    none_at(_log([_v('"m"', "m"), _v(f'"{name}"', name), _v("v")], "Info", "log/slog"), "x.go", 5, "GO-LOG-002")


def test_b6_a_secret_key_literal_with_a_field_value_is_review_low():
    arg = _v('slog.String("token", e.Parsed)', names=["slog", "String", "e", "Parsed"])
    one(_log([_v('"m"', "m"), arg], "Info", "log/slog"), "x.go", 5, "GO-LOG-002", "REVIEW", "low")


def test_b6_a_secret_key_literal_with_a_plain_value_is_review_low():
    fs = _log([_v('"login"', "login"), _v('"password"', "password"), _v("pw")], "Info", "log/slog")
    one(fs, "x.go", 5, "GO-LOG-002", "REVIEW", "low")
    arg = _v('slog.String("password", pw)', names=["slog", "String", "pw"])
    one(_log([_v('"m"', "m"), arg], "Info", "log/slog"), "x.go", 5, "GO-LOG-002", "REVIEW", "low")


def test_b6_a_secret_named_variable_in_a_log_call_stays_definite():
    fs = _log([_v('"pw=%s"', "pw=%s"), _v("password")], "Printf")
    one(fs, "x.go", 5, "GO-LOG-002", None, "medium")
    arg = _v('slog.String("token", token)', names=["slog", "String", "token"])
    one(_log([_v('"m"', "m"), arg], "Info", "log/slog"), "x.go", 5, "GO-LOG-002", None, "medium")


# -- noise fix B round 2 (I1..I3) ----------------------------------------------------------------------------------------
def test_i1_a_login_and_logout_route_is_still_a_login(tmp_path):
    fs = _wrapped(tmp_path, "http.HandlerFunc(login)", LOGIN_BODY, "/auth/logout-and-login")
    one(fs, "wrap.go", 12, "GO-LOG-003", "REVIEW", "low")


def test_i1_a_handler_named_for_logout_and_login_is_still_a_login(tmp_path):
    body = LOGIN_BODY.replace("login", "logoutAndLogin")
    fs = _wrapped(tmp_path, "http.HandlerFunc(logoutAndLogin)", body, "/x", name="logoutAndLogin")
    one(fs, "wrap.go", 12, "GO-LOG-003", "REVIEW", "low")


def test_i1_a_logout_word_in_an_earlier_segment_does_not_exclude_the_route(tmp_path):
    fs = _wrapped(tmp_path, "http.HandlerFunc(login)", LOGIN_BODY, "/logout/login")
    one(fs, "wrap.go", 12, "GO-LOG-003", "REVIEW", "low")


def test_i2_a_denies_handler_with_a_400_branch_and_a_helper_denial_is_review_low(tmp_path):
    body = ("func login(w http.ResponseWriter, r *http.Request) {\n\tif r == nil {\n\t\tw.WriteHeader(400)\n"
            "\t\treturn\n\t}\n\tdeny(w)\n}\n")
    fs = _wrapped(tmp_path, "http.HandlerFunc(login)", body, "/login", handler_auth="denies")
    one(fs, "wrap.go", 12, "GO-LOG-003", "REVIEW", "low")


def test_i2_a_denies_handler_with_only_a_400_is_review_low(tmp_path):
    body = "func login(w http.ResponseWriter, r *http.Request) {\n\tw.WriteHeader(400)\n}\n"
    fs = _wrapped(tmp_path, "http.HandlerFunc(login)", body, "/login", handler_auth="denies")
    one(fs, "wrap.go", 12, "GO-LOG-003", "REVIEW", "low")


@pytest.mark.parametrize("text,names", [
    ('slog.String("password", user.Password)', ["slog", "String", "user", "Password"]),
    ('slog.Any("hdr", r.Header.Get("Authorization"))', ["slog", "Any", "r", "Header", "Get"]),
    ('slog.String("token", e.Token)', ["slog", "String", "e", "Token"]),
    ('slog.String("who", e.Token)', ["slog", "String", "e", "Token"]),
])
def test_i3_a_value_whose_own_name_is_secret_stays_definite(text, names):
    one(_log([_v('"m"', "m"), _v(text, names=names)], "Info", "log/slog"), "x.go", 5, "GO-LOG-002", None, "medium")


def test_i3_a_secret_key_over_a_value_with_a_plain_name_is_review_low():
    arg = _v('slog.String("token", e.Parsed)', names=["slog", "String", "e", "Parsed"])
    one(_log([_v('"m"', "m"), arg], "Info", "log/slog"), "x.go", 5, "GO-LOG-002", "REVIEW", "low")
    arg = _v('slog.Any("token", r.Header.Get("X-Request-Id"))', names=["slog", "Any", "r", "Header", "Get"])
    one(_log([_v('"m"', "m"), arg], "Info", "log/slog"), "x.go", 5, "GO-LOG-002", "REVIEW", "low")


# -- revert pass: a logout word never silences a login route or handler ---------------------------------------------------
def test_rv_i_b_login_route_with_a_logout_named_handler_is_review_low(tmp_path):
    body = LOGIN_BODY.replace("login", "logoutHandler")
    fs = _wrapped(tmp_path, "http.HandlerFunc(logoutHandler)", body, "/login", name="logoutHandler")
    one(fs, "wrap.go", 12, "GO-LOG-003", "REVIEW", "low")
    (tmp_path / "b").mkdir()
    body = LOGIN_BODY.replace("login", "Logout")
    fs = _wrapped(tmp_path / "b", "http.HandlerFunc(Logout)", body, "/auth/login", name="Logout")
    one(fs, "wrap.go", 12, "GO-LOG-003", "REVIEW", "low")


def test_rv_i_c_logout_looking_route_serving_a_login_handler_is_review_low(tmp_path):
    fs = _wrapped(tmp_path, "http.HandlerFunc(login)", LOGIN_BODY, "/signout")
    one(fs, "wrap.go", 12, "GO-LOG-003", "REVIEW", "low")
    (tmp_path / "b").mkdir()
    fs = _wrapped(tmp_path / "b", "http.HandlerFunc(login)", LOGIN_BODY, "/auth/logout")
    one(fs, "wrap.go", 12, "GO-LOG-003", "REVIEW", "low")
