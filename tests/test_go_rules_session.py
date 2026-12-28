"""GO-CRY-001, 002, 004 and GO-SEC-001 over hand-written facts (watch_secrets.json), then over the config_secrets app.

The JSON file gives one fact per case at its own line of secrets.go; each test reads the findings at that line.
"""
import json
from dataclasses import replace
from pathlib import Path

import pytest

from checks.secrets import is_placeholder
from languages.go import frontend_ts, model as go_model, rules_crypto, rules_session, watch
from languages.go.analyzers import PROJECT_CHECKS
from languages.go.facts import load_facts
from languages.go.model import GoModel
from languages.go.tables import load_tables

FACTS = Path(__file__).parent / "fixtures" / "go" / "facts" / "watch_secrets.json"
APP = "config_secrets"
RULES = {"GO-CRY-001", "GO-CRY-002", "GO-CRY-004", "GO-SEC-001"}


def _facts():
    return load_facts(json.loads(FACTS.read_text(encoding="utf-8")))


def _run(model):
    return [f for f in rules_crypto.check_project(model) + rules_session.check_project(model) if f.check_id in RULES]


@pytest.fixture(scope="module")
def findings():
    return _run(GoModel(root=Path("."), facts=_facts(), degraded=None))


@pytest.fixture(scope="module")
def degraded_findings():
    facts = _facts()
    facts.calls = [replace(c, resolution="name") for c in facts.calls]
    facts.assigns = [replace(a, resolution="name") for a in facts.assigns]
    facts.composites = [replace(c, resolution="name") for c in facts.composites]
    return _run(GoModel(root=Path("."), facts=facts, degraded="no helper"))


def at(fs, line, rule=None):
    return [f for f in fs if f.line == line and (rule is None or f.check_id == rule)]


def one(fs, line, rule, conf):
    got = at(fs, line, rule)
    assert len(got) == 1, [(f.check_id, f.line, f.confidence) for f in fs if f.line == line]
    assert got[0].confidence == conf, got[0].description
    return got[0]


def none_at(fs, line):
    assert not at(fs, line), [(f.check_id, f.confidence, f.description) for f in at(fs, line)]


# -- registration and shared pieces -----------------------------------------------------------------------------
def test_both_check_projects_are_registered_with_the_config_analyzer():
    assert rules_crypto.check_project in PROJECT_CHECKS
    assert rules_session.check_project in PROJECT_CHECKS


def test_the_watch_table_has_the_rows_these_rules_read():
    t = load_tables()
    assert t.watch_call("crypto/md5", None, "Sum")["rules"] == ["GO-CRY-001"]
    assert t.watch_call("crypto/sha1", None, "New")
    assert t.watch_call("math/rand/v2", None, "IntN")["rules"] == ["GO-CRY-002"]     # v2 matches the math/rand row
    assert t.watch_call("math/rand", "Rand", "Intn")
    assert t.watch_call("crypto/hmac", None, "New")["rules"] == ["GO-CRY-004"]
    assert t.watch_call("github.com/golang-jwt/jwt/v5", "Token", "SignedString")
    assert t.watch_call("github.com/dgrijalva/jwt-go", "Token", "SignedString")
    assert t.watch_call("database/sql", None, "Open")["rules"] == ["GO-SEC-001"]


def test_is_placeholder_is_shared_from_checks_secrets():
    for v in ("", "  ", "${DB_PASS}", "<password>", "xxxx", "{{ .Password }}", "os.Getenv(x)", "example"):
        assert is_placeholder(v), v
    for v in ("hunter22", "s3cr3t!", "12345678", "abc123def"):
        assert not is_placeholder(v), v


def test_map_composites_returns_only_map_literals():
    m = GoModel(root=Path("."), facts=_facts(), degraded=None)
    got = watch.map_composites(m)
    assert got and all(c.type_name == "map" for c in got)
    assert [c.line for c in got] == [70, 71, 72, 73]


def test_redact_shows_two_characters_and_the_length():
    assert watch.redact("s3cr3t!") == "starts with `s3`, 7 characters"
    assert watch.redact("ab") == "2 characters"


# -- GO-CRY-001 -------------------------------------------------------------------------------------------------
def test_md5_of_a_password_is_reported_definite(findings):
    f = one(findings, 10, "GO-CRY-001", None)
    assert f.severity == "medium" and "MD5" in f.title and "`password`" in f.description


def test_sha1_assigned_to_a_token_name_is_reported(findings):
    f = one(findings, 11, "GO-CRY-001", None)
    assert "SHA1" in f.title and "`tokenHash`" in f.description


@pytest.mark.parametrize("line", [12, 13, 19])
def test_md5_and_sha1_for_etags_checksums_and_cache_keys_are_not_reported(findings, line):
    none_at(findings, line)


def test_md5_with_no_clue_is_one_low_review_per_function(findings):
    f = one(findings, 14, "GO-CRY-001", "REVIEW")
    assert f.severity == "low" and "purpose not known" in f.title
    one(findings, 17, "GO-CRY-001", "REVIEW")
    none_at(findings, 18)             # second md5/sha1 use in the same function is the same finding


def test_a_hash_in_a_function_named_for_passwords_is_review(findings):
    f = one(findings, 15, "GO-CRY-001", "REVIEW")
    assert f.severity == "medium" and "hashPassword" in f.description and "enclosing function" in f.description


def test_a_hash_of_a_signature_matched_by_name_only_is_review(findings):
    f = one(findings, 16, "GO-CRY-001", "REVIEW")
    assert f.severity == "medium" and "import path and name" in f.description


# -- GO-CRY-002 -------------------------------------------------------------------------------------------------
def test_math_rand_assigned_to_a_token_is_reported(findings):
    f = one(findings, 20, "GO-CRY-002", None)
    assert f.severity == "medium" and "`token`" in f.description


def test_math_rand_v2_assigned_to_an_id_or_salt_is_reported(findings):
    one(findings, 21, "GO-CRY-002", None)
    one(findings, 28, "GO-CRY-002", None)


def test_math_rand_in_a_function_named_for_a_token_is_reported(findings):
    f = one(findings, 23, "GO-CRY-002", None)
    assert "newSessionToken" in f.description


def test_math_rand_method_on_a_rand_value_is_reported(findings):
    one(findings, 24, "GO-CRY-002", None)


def test_math_rand_filling_a_token_buffer_is_reported(findings):
    one(findings, 26, "GO-CRY-002", None)


@pytest.mark.parametrize("line", [22, 27])
def test_math_rand_for_shuffling_cards_or_dice_is_not_reported(findings, line):
    none_at(findings, line)


def test_math_rand_matched_by_name_only_is_review(findings):
    f = one(findings, 25, "GO-CRY-002", "REVIEW")
    assert "import path and name" in f.description


# -- GO-CRY-004 -------------------------------------------------------------------------------------------------
def test_a_literal_aes_key_is_reported_high_and_definite(findings):
    f = one(findings, 30, "GO-CRY-004", None)
    assert f.severity == "high" and "aes.NewCipher" in f.title


def test_a_key_from_a_parameter_or_the_environment_or_nil_is_not_reported(findings):
    for line in (31, 33, 38):
        none_at(findings, line)


def test_a_named_constant_hmac_key_is_reported_at_hmac_new_arg_1(findings):
    f = one(findings, 32, "GO-CRY-004", None)
    assert "HMAC" in f.title and "`hmacKey`" in f.description


def test_chacha20poly1305_and_jwt_signed_string_keys_are_reported(findings):
    assert "chacha20poly1305" in one(findings, 34, "GO-CRY-004", None).title
    assert "JWT" in one(findings, 35, "GO-CRY-004", None).title
    assert "JWT" in one(findings, 40, "GO-CRY-004", None).title       # github.com/dgrijalva/jwt-go


def test_a_constant_key_matched_by_name_only_is_review_unless_written_at_the_spot(findings):
    one(findings, 36, "GO-CRY-004", "REVIEW")           # a named constant, no type information
    one(findings, 37, "GO-CRY-004", None)               # []byte("...") written at that spot


def test_a_call_the_front_end_gives_once_per_candidate_package_is_one_finding(findings):
    one(findings, 41, "GO-CRY-004", None)


def test_a_constant_byte_list_key_is_reported(findings):
    f = one(findings, 39, "GO-CRY-004", None)
    assert "byte list" in f.description


def test_key_descriptions_never_print_the_key(findings):
    text = " ".join(f.description + f.title for f in at_rule(findings, "GO-CRY-004"))
    for secret in ("0123456789abcdef", "hmac-secret-value", "chacha-key", "jwtsecret", "named-key-value",
                   "literalkey1234", "oldjwtsecret", "twinjwtsecret"):
        assert secret not in text
    assert "starts with `01`, 16 characters" in one(findings, 30, "GO-CRY-004", None).description


def at_rule(fs, rule):
    return [f for f in fs if f.check_id == rule]


# -- GO-SEC-001 -------------------------------------------------------------------------------------------------
def test_a_constant_password_is_reported_high_and_definite(findings):
    f = one(findings, 50, "GO-SEC-001", None)
    assert f.severity == "high" and "`dbPassword`" in f.description
    assert "starts with `s3`, 7 characters" in f.description and "s3cr3t!" not in f.description


@pytest.mark.parametrize("line", [51, 52, 53, 64])
def test_placeholders_are_not_reported(findings, line):
    none_at(findings, line)


def test_a_struct_field_with_a_secret_name_is_reported(findings):
    f = one(findings, 54, "GO-SEC-001", None)
    assert "struct field" in f.description and "`apiKey`" in f.description


@pytest.mark.parametrize("line", [55, 56, 65, 66])
def test_the_names_card_ssn_cookie_and_authorization_are_ignored(findings, line):
    none_at(findings, line)


def test_a_dsn_constant_is_reported_only_when_it_holds_a_password(findings):
    one(findings, 57, "GO-SEC-001", None)
    none_at(findings, 58)


def test_a_name_that_describes_a_secret_is_not_reported(findings):
    none_at(findings, 59)


def test_an_environment_variable_name_or_a_sentence_is_review(findings):
    f = one(findings, 60, "GO-SEC-001", "REVIEW")
    assert "environment variable" in f.description
    f = one(findings, 61, "GO-SEC-001", "REVIEW")
    assert "sentence" in f.description


def test_a_literal_is_definite_even_when_matched_by_name_only_and_a_named_constant_is_review(findings):
    one(findings, 62, "GO-SEC-001", None)
    f = one(findings, 63, "GO-SEC-001", "REVIEW")
    assert "not a literal written at that spot" in f.description


def test_a_map_literal_with_a_secret_key_and_a_constant_is_reported(findings):
    f = one(findings, 70, "GO-SEC-001", None)
    assert "map literal key" in f.description and "`password`" in f.description
    none_at(findings, 71)
    none_at(findings, 72)
    f = one(findings, 73, "GO-SEC-001", None)
    assert "`apiKey`" in f.description


def test_a_connection_string_with_a_password_is_reported_at_the_call(findings):
    f = one(findings, 80, "GO-SEC-001", None)
    assert "connection string" in f.title and "pw1234" not in f.description
    assert "starts with `po`, 24 characters" in f.description
    one(findings, 81, "GO-SEC-001", None)                  # user=... password=...
    one(findings, 85, "GO-SEC-001", None)                  # user:pass@tcp(...)
    one(findings, 88, "GO-SEC-001", None)                  # sqlx matched by name only, but the string is a literal here


@pytest.mark.parametrize("line", [82, 83, 86, 87])
def test_a_connection_string_without_a_password_or_with_a_placeholder_is_not_reported(findings, line):
    none_at(findings, line)


def test_a_dsn_constant_is_reported_once_at_its_declaration(findings):
    one(findings, 57, "GO-SEC-001", None)
    none_at(findings, 84)


def test_credential_descriptions_never_print_the_value(findings):
    text = " ".join(f.description for f in at_rule(findings, "GO-SEC-001"))
    for secret in ("s3cr3t!", "abc123def", "hunter2", "hunter22", "pw1234", "k-12345678", "pass1", "abc123\""):
        assert secret not in text


def test_a_pem_private_key_literal_is_reported_definite(findings):
    f = one(findings, 90, "GO-SEC-001", None)
    assert "BEGIN" not in f.description and "MIIfx" not in f.description


@pytest.mark.parametrize("line", [91, 92, 93])
def test_pass_and_passphrase_names_are_credential_names(findings, line):
    one(findings, line, "GO-SEC-001", None)


@pytest.mark.parametrize("line", [94, 95, 96])
def test_passport_bypass_and_compass_are_not_credential_names(findings, line):
    none_at(findings, line)


def test_is_secret_name_matches_pass_as_a_token_only():
    t = load_tables()
    for n in ("dbPass", "DB_PASS", "passphrase", "pass", "userPassphrase"):
        assert t.is_secret_name(n), n
    for n in ("passport", "bypass", "compass", "passed", "passthrough"):
        assert not t.is_secret_name(n), n


@pytest.mark.parametrize("line", [97, 98, 99, 100, 101])
def test_a_real_looking_value_with_a_leading_symbol_or_a_common_word_is_reported(findings, line):
    one(findings, line, "GO-SEC-001", None)


@pytest.mark.parametrize("line", [102, 103, 104])
def test_go_references_and_masks_are_placeholders(findings, line):
    none_at(findings, line)


def test_a_multi_line_value_is_never_a_sentence(findings):
    one(findings, 105, "GO-SEC-001", None)


def test_an_interpolation_marker_inside_a_value_is_a_placeholder(findings):
    none_at(findings, 106)


# -- degraded run -----------------------------------------------------------------------------------------------
def test_a_degraded_run_gives_the_same_findings_all_review(findings, degraded_findings):
    key = lambda fs: sorted((f.check_id, f.line) for f in fs)
    assert key(degraded_findings) == key(findings)
    assert {f.confidence for f in degraded_findings} == {"REVIEW"}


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
