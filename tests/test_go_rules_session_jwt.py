"""GO-SESS-001..003, GO-JWT-001 and 002 over hand-written facts (watch_session.json), then over the config_session app.

The JSON file gives one fact per case at its own line of session.go (and a few other files); each test reads the
findings at that line. The keyfunc spans are read from the source files in watch_session_src/.
"""
import json
from dataclasses import replace
from pathlib import Path

import pytest

from languages.go import frontend_ts, model as go_model, rules_session
from languages.go.analyzers import PROJECT_CHECKS
from languages.go.facts import load_facts
from languages.go.model import GoModel
from languages.go.tables import load_tables

FIXTURES = Path(__file__).parent / "fixtures" / "go" / "facts"
FACTS = FIXTURES / "watch_session.json"
SRC = FIXTURES / "watch_session_src"
APP = "config_session"
RULES = {"GO-SESS-001", "GO-SESS-002", "GO-SESS-003", "GO-JWT-001", "GO-JWT-002"}


def _facts():
    return load_facts(json.loads(FACTS.read_text(encoding="utf-8")))


def _run(model):
    return [f for f in rules_session.check_project(model) if f.check_id in RULES]


@pytest.fixture(scope="module")
def findings():
    return _run(GoModel(root=SRC, facts=_facts(), degraded=None))


@pytest.fixture(scope="module")
def degraded_findings():
    facts = _facts()
    facts.calls = [replace(c, resolution="name") for c in facts.calls]
    facts.compares = [replace(c, resolution="name") for c in facts.compares]
    facts.composites = [replace(c, resolution="name") for c in facts.composites]
    return _run(GoModel(root=SRC, facts=facts, degraded="no helper"))


def at(fs, line, rule=None, file="session.go"):
    return [f for f in fs if f.line == line and f.file == file and (rule is None or f.check_id == rule)]


def one(fs, line, rule, conf, file="session.go"):
    got = at(fs, line, rule, file)
    assert len(got) == 1, [(f.check_id, f.file, f.line, f.confidence) for f in fs if f.line == line]
    assert got[0].confidence == conf, got[0].description
    return got[0]


def none_at(fs, line, rule=None, file="session.go"):
    assert not at(fs, line, rule, file), [(f.check_id, f.confidence, f.description) for f in at(fs, line, rule, file)]


# -- registration and table rows --------------------------------------------------------------------------------
def test_rules_session_is_registered_with_the_config_analyzer():
    assert rules_session.check_project in PROJECT_CHECKS


def test_the_watch_table_has_the_rows_these_rules_read():
    t = load_tables()
    assert t.watch_type("net/http", "Cookie")["rules"] == ["GO-SESS-001"]
    assert t.watch_type("github.com/gofiber/fiber/v2", "Cookie")
    assert t.watch_type("github.com/gorilla/sessions", "Options")
    assert t.watch_call("github.com/gin-gonic/gin", "Context", "SetCookie")
    assert t.watch_call("github.com/gorilla/sessions", None, "NewCookieStore")["rules"] == ["GO-SESS-002"]
    assert t.watch_call("github.com/gorilla/securecookie", None, "New")
    assert t.watch_call("bytes", None, "Equal")["rules"] == ["GO-SESS-003"]
    assert t.watch_call("strings", None, "Compare")
    for pkg in ("github.com/golang-jwt/jwt/v4", "github.com/golang-jwt/jwt/v5", "github.com/dgrijalva/jwt-go"):
        assert t.watch_call(pkg, None, "ParseWithClaims")["rules"] == ["GO-JWT-001", "GO-ERR-001"]
        assert t.watch_call(pkg, "Parser", "ParseUnverified")
    assert t.watch_call("github.com/golang-jwt/jwt/v4", "MapClaims", "VerifyExpiresAt")
    assert t.watch_call("github.com/lestrrat-go/jwx/v2/jws", None, "WithInsecureNoSignature")


# -- GO-SESS-001 ------------------------------------------------------------------------------------------------
def test_a_cookie_literal_without_secure_and_httponly_is_one_finding_naming_both(findings):
    f = one(findings, 10, "GO-SESS-001", None)
    assert f.severity == "medium" and "`Secure`" in f.description and "`HttpOnly`" in f.description


def test_a_cookie_literal_missing_one_flag_names_only_that_flag(findings):
    f = one(findings, 11, "GO-SESS-001", None)
    assert "`HttpOnly`" in f.description and "`Secure`" not in f.description


@pytest.mark.parametrize("line", [12, 13, 27, 28])
def test_a_cookie_with_both_flags_is_not_reported(findings, line):
    none_at(findings, line, "GO-SESS-001")


def test_samesite_none_without_secure_is_reported_and_says_so(findings):
    f = one(findings, 14, "GO-SESS-001", None)
    assert "SameSite" in f.description


def test_a_fiber_cookie_is_checked_the_same_way_with_its_own_spelling(findings):
    f = one(findings, 15, "GO-SESS-001", None)
    assert "`Secure`" in f.description and "`HttpOnly`" not in f.description and "fiber.Cookie" in f.title


def test_gorilla_session_options_are_checked_the_same_way(findings):
    f = one(findings, 16, "GO-SESS-001", None)
    assert "sessions.Options" in f.title and "`Secure`" in f.description and "`HttpOnly`" in f.description


def test_a_flag_that_comes_from_a_config_variable_is_review(findings):
    f = one(findings, 17, "GO-SESS-001", "REVIEW")
    assert "not a constant" in f.description


def test_a_false_that_a_later_assignment_seems_to_undo_is_review(findings):
    f = one(findings, 18, "GO-SESS-001", "REVIEW")
    assert "later assignment" in f.description
    none_at(findings, 19)


def test_a_later_assignment_to_false_is_reported_at_the_assignment(findings):
    one(findings, 21, "GO-SESS-001", None)
    none_at(findings, 20)


def test_a_cookie_matched_by_import_path_and_name_only_is_review(findings):
    one(findings, 22, "GO-SESS-001", "REVIEW")


def test_gin_set_cookie_with_a_false_secure_or_httponly_is_reported(findings):
    f = one(findings, 23, "GO-SESS-001", None)
    assert "argument 5" in f.description and "argument 6" not in f.description
    f = one(findings, 29, "GO-SESS-001", None)
    assert "argument 6" in f.description


def test_gin_set_cookie_with_true_flags_or_echo_one_argument_form_is_not_reported(findings):
    none_at(findings, 24)
    none_at(findings, 26)


def test_gin_set_cookie_with_a_variable_flag_is_review(findings):
    one(findings, 25, "GO-SESS-001", "REVIEW")


def test_a_literal_false_is_definite_even_when_the_call_is_matched_by_name_only(findings):
    one(findings, 30, "GO-SESS-001", None)


# -- GO-SESS-002 ------------------------------------------------------------------------------------------------
def test_a_constant_key_is_reported_high_and_never_printed(findings):
    f = one(findings, 31, "GO-SESS-002", None)
    assert f.severity == "high" and "fx-sess-key-0001" not in f.description
    assert "starts with `fx`, 16 characters" in f.description


def test_an_empty_or_nil_key_is_reported(findings):
    assert "empty" in one(findings, 32, "GO-SESS-002", None).description
    assert "empty" in one(findings, 39, "GO-SESS-002", None).description
    assert "no key" in one(findings, 44, "GO-SESS-002", None).description


def test_two_keys_from_the_environment_are_not_reported(findings):
    for line in (33, 38, 43):
        none_at(findings, line, "GO-SESS-002")


def test_a_hash_key_without_an_encryption_key_is_review(findings):
    f = one(findings, 34, "GO-SESS-002", "REVIEW")
    assert "not encrypted" in f.title
    one(findings, 37, "GO-SESS-002", "REVIEW")             # securecookie.New(hash, nil)
    one(findings, 46, "GO-SESS-002", "REVIEW")             # securecookie.New(hash)


def test_securecookie_new_with_a_constant_hash_key_is_reported(findings):
    one(findings, 36, "GO-SESS-002", None)


def test_filesystem_store_and_gin_contrib_store_keys_are_checked(findings):
    one(findings, 41, "GO-SESS-002", None)
    one(findings, 42, "GO-SESS-002", None)


def test_a_named_constant_key_matched_by_name_only_is_review_and_a_literal_is_definite(findings):
    one(findings, 40, "GO-SESS-002", "REVIEW")
    one(findings, 45, "GO-SESS-002", None)


# -- GO-SESS-003 ------------------------------------------------------------------------------------------------
def test_a_secret_compared_with_equals_is_reported(findings):
    f = one(findings, 50, "GO-SESS-003", None)
    assert f.severity == "medium" and "`token`" in f.description
    one(findings, 57, "GO-SESS-003", None)
    one(findings, 58, "GO-SESS-003", None)                  # the secret is on the right
    one(findings, 63, "GO-SESS-003", None)


@pytest.mark.parametrize("line", [51, 52])
def test_a_comparison_with_the_empty_string_or_nil_is_an_emptiness_check(findings, line):
    none_at(findings, line, "GO-SESS-003")


@pytest.mark.parametrize("line", [54, 56, 60, 61])
def test_a_comparison_of_a_number_a_bool_or_an_error_is_not_reported(findings, line):
    none_at(findings, line, "GO-SESS-003")


@pytest.mark.parametrize("line", [55, 59])
def test_a_name_that_describes_a_secret_is_not_compared_as_one(findings, line):
    none_at(findings, line, "GO-SESS-003")


def test_a_comparison_without_type_information_or_of_an_unknown_named_type_is_review(findings):
    one(findings, 53, "GO-SESS-003", "REVIEW")
    one(findings, 62, "GO-SESS-003", "REVIEW")


def test_bytes_equal_and_strings_compare_of_secret_names_are_reported(findings):
    one(findings, 64, "GO-SESS-003", None)
    one(findings, 65, "GO-SESS-003", None)
    one(findings, 68, "GO-SESS-003", "REVIEW")


@pytest.mark.parametrize("line", [66, 67, 69])
def test_bytes_equal_against_nil_or_of_other_names_is_not_reported(findings, line):
    none_at(findings, line, "GO-SESS-003")


# -- GO-JWT-001 -------------------------------------------------------------------------------------------------
def test_a_keyfunc_that_never_reads_method_is_reported_high(findings):
    f = one(findings, 70, "GO-JWT-001", None)
    assert f.severity == "high" and "WithValidMethods" in f.description


def test_a_keyfunc_that_reads_method_is_not_reported(findings):
    none_at(findings, 73)


def test_with_valid_methods_makes_a_method_less_keyfunc_safe(findings):
    none_at(findings, 78)


def test_a_named_keyfunc_is_review(findings):
    f = one(findings, 80, "GO-JWT-001", "REVIEW")
    assert "keyFunc" in f.description


def test_jwt_go_v3_and_golang_jwt_v4_paths_match(findings):
    one(findings, 82, "GO-JWT-001", None)
    f = one(findings, 85, "GO-JWT-001", None)              # a comment that names t.Method does not count
    assert "ParseWithClaims" in f.title


def test_a_keyfunc_whose_source_cannot_be_read_is_review(findings):
    one(findings, 89, "GO-JWT-001", "REVIEW")


def test_a_literal_keyfunc_is_definite_even_when_matched_by_name_only(findings):
    one(findings, 90, "GO-JWT-001", None)


def test_a_parser_method_call_follows_the_parser_built_in_the_same_file(findings):
    none_at(findings, 11, "GO-JWT-001", "parser_ok.go")
    one(findings, 11, "GO-JWT-001", None, "parser_bad.go")
    one(findings, 11, "GO-JWT-001", "REVIEW", "parser_other.go")


def test_parse_unverified_in_a_route_handler_is_reported_and_elsewhere_review(findings):
    f = one(findings, 95, "GO-JWT-001", None)
    assert "ParseUnverified" in f.title and "/me" in f.description
    one(findings, 96, "GO-JWT-001", "REVIEW")
    one(findings, 97, "GO-JWT-001", "REVIEW")


def test_unsafe_allow_none_signature_type_is_reported_and_a_comment_is_not(findings):
    f = one(findings, 101, "GO-JWT-001", None)
    assert "none" in f.title
    none_at(findings, 106)


def test_with_insecure_no_signature_is_reported(findings):
    one(findings, 110, "GO-JWT-001", None)
    one(findings, 111, "GO-JWT-001", "REVIEW")


# -- GO-JWT-002 -------------------------------------------------------------------------------------------------
def test_verify_expires_at_with_false_is_reported(findings):
    f = one(findings, 120, "GO-JWT-002", None)
    assert f.severity == "medium"
    none_at(findings, 121)
    one(findings, 122, "GO-JWT-002", "REVIEW")
    one(findings, 123, "GO-JWT-002", None)


def test_a_v5_parser_without_expiration_required_in_a_module_that_mints_without_exp_is_reported(findings):
    f = one(findings, 130, "GO-JWT-002", None, "mint.go")
    assert "mint.go:131" in f.description


def test_expiration_required_or_a_v4_parser_is_not_reported(findings):
    none_at(findings, 134, file="mint.go")
    none_at(findings, 135, file="mint.go")


def test_a_parser_in_a_module_that_mints_nothing_or_always_with_exp_is_not_reported(findings):
    none_at(findings, 140, file="svc2/p.go")
    none_at(findings, 143, file="svc3/p.go")


def test_claims_held_in_a_variable_or_matched_by_name_only_are_review(findings):
    one(findings, 145, "GO-JWT-002", "REVIEW", "svc4/p.go")
    one(findings, 147, "GO-JWT-002", "REVIEW", "svc5/p.go")


def test_a_lifetime_over_30_days_next_to_a_mint_is_review(findings):
    f = one(findings, 132, "GO-JWT-002", "REVIEW", "mint.go")
    assert "365 days" in f.description
    none_at(findings, 133, file="mint.go")
    none_at(findings, 136, file="mint.go")


# -- fix round 1 ------------------------------------------------------------------------------------------------
def _all(model):
    return rules_session.check_project(model)


def test_f1_a_cookie_built_field_by_field_with_no_literal_is_review_for_the_flags_it_never_sets(findings):
    f = one(findings, 150, "GO-SESS-001", "REVIEW")
    assert "`Secure`" in f.description and "`HttpOnly`" in f.description
    none_at(findings, 151, "GO-SESS-001")
    none_at(findings, 152, "GO-SESS-001")                  # Secure and HttpOnly are set to true
    none_at(findings, 153, "GO-SESS-001")
    f = one(findings, 154, "GO-SESS-001", "REVIEW")
    assert "`HttpOnly`" in f.description and "`Secure`" not in f.description


def test_f2_a_variable_reused_for_two_cookie_literals_is_judged_per_literal(findings):
    none_at(findings, 160, "GO-SESS-001")
    f = one(findings, 161, "GO-SESS-001", None)             # the assignment at 162 belongs to this literal
    assert "`HttpOnly`" in f.description and "`Secure`" not in f.description
    none_at(findings, 163, "GO-SESS-001")                   # made safe by the assignment at 164
    one(findings, 165, "GO-SESS-001", None)


@pytest.mark.parametrize("line", [170, 171, 172])
def test_f3_a_mac_signature_or_digest_compared_with_bytes_equal_is_reported(findings, line):
    one(findings, line, "GO-SESS-003", None)


@pytest.mark.parametrize("line", [173, 174, 175, 176, 177])
def test_f3_words_that_only_contain_a_mac_token_are_not_secrets(findings, line):
    none_at(findings, line, "GO-SESS-003")


def test_f3_equals_on_a_byte_array_mac_is_reported_and_look_alikes_are_not(findings):
    one(findings, 178, "GO-SESS-003", None)
    for line in (179, 180, 181):
        none_at(findings, line, "GO-SESS-003")


def test_f3_mac_and_sig_names_are_not_credentials_for_go_sec_001(apps):
    fs = _all(GoModel(root=SRC, facts=_facts(), degraded=None))
    none_at(fs, 182, "GO-SEC-001")
    none_at(fs, 183, "GO-SEC-001")
    one(fs, 184, "GO-SEC-001", None)                        # hmacKey is still a credential


def test_f4_a_parser_is_matched_to_the_variable_it_was_built_into(findings):
    one(findings, 11, "GO-JWT-001", None, "parser_mix.go")      # p2 has no valid methods
    none_at(findings, 12, "GO-JWT-001", "parser_mix.go")        # p1 has


def test_f4_an_unmatched_receiver_with_mixed_parsers_in_the_file_is_review(findings):
    one(findings, 11, "GO-JWT-001", "REVIEW", "parser_unmatched.go")


def test_f4_a_variable_reassigned_in_the_function_is_not_matched_to_one_parser(findings):
    one(findings, 8, "GO-JWT-001", "REVIEW", "parser_reassigned.go")   # p was built safe, then p = q (unsafe)


def test_f4_a_variable_assigned_in_both_branches_is_not_matched_to_one_parser(findings):
    one(findings, 10, "GO-JWT-001", "REVIEW", "parser_branches.go")    # the else branch is safe, the if branch is not


def test_f4_a_variable_assigned_once_still_matches_its_safe_parser(findings):
    none_at(findings, 6, "GO-JWT-001", "parser_single.go")


def _run_with(resolution, degraded, lines):
    facts = _facts()
    facts.calls = [replace(c, resolution=resolution) if c.line in lines and c.file == "session.go" else c
                   for c in facts.calls]
    return _run(GoModel(root=SRC, facts=facts, degraded=degraded))


def test_f5_an_empty_or_nil_key_follows_the_shared_confidence_rule(findings):
    one(findings, 190, "GO-SESS-002", None)                    # a literal nil written at that spot, run not degraded
    one(findings, 191, "GO-SESS-002", None)
    one(findings, 192, "GO-SESS-002", None)


def test_f5_an_empty_or_nil_key_matched_by_name_in_a_degraded_run_is_review():
    fs = _run_with("name", "no helper", {190, 191, 192})
    for line in (190, 191, 192):
        one(fs, line, "GO-SESS-002", "REVIEW")


def test_f5_a_degraded_run_never_reports_a_name_matched_keyfunc_as_definite():
    facts = _facts()
    facts.calls = [replace(c, resolution="name") if c.file == "session.go" and c.line == 70 else c for c in facts.calls]
    fs = _run(GoModel(root=SRC, facts=facts, degraded="no helper"))
    one(fs, 70, "GO-JWT-001", "REVIEW")


# -- degraded run -----------------------------------------------------------------------------------------------
def test_a_degraded_run_gives_the_same_findings_all_review(findings, degraded_findings):
    key = lambda fs: sorted((f.check_id, f.file, f.line) for f in fs)
    assert key(degraded_findings) == key(findings)
    assert {f.confidence for f in degraded_findings} == {"REVIEW"}


def test_descriptions_never_print_a_key_or_a_cookie_value(findings):
    text = " ".join(f.description + f.title for f in findings)
    for secret in ("fx-sess-key-0001", "fx-hash-key-0001", "fx-fs-key-00001", "fx-gin-key-0001", "fx-named-key", "fx-sess-key-0002"):
        assert secret not in text


# -- fixture app ------------------------------------------------------------------------------------------------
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
