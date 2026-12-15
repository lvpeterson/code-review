"""GO-CRY-003, 005, 006, 007, 008 over hand-written facts (watch_crypto.json), then over the config_crypto app.

The JSON file gives one fact per case at its own line of crypto.go; each test reads the findings at that line.
"""
import json
from dataclasses import replace
from pathlib import Path

import pytest

from languages.go import frontend_ts, model as go_model, rules_crypto
from languages.go.analyzers import PROJECT_CHECKS
from languages.go.facts import load_facts
from languages.go.model import GoModel
from languages.go.tables import load_tables

FACTS = Path(__file__).parent / "fixtures" / "go" / "facts" / "watch_crypto.json"
APP = "config_crypto"


def _facts():
    return load_facts(json.loads(FACTS.read_text(encoding="utf-8")))


@pytest.fixture(scope="module")
def findings():
    return rules_crypto.check_project(GoModel(root=Path("."), facts=_facts(), degraded=None))


@pytest.fixture(scope="module")
def degraded_findings():
    facts = _facts()
    facts.calls = [replace(c, resolution="name") for c in facts.calls]
    facts.composites = [replace(c, resolution="name") for c in facts.composites]
    return rules_crypto.check_project(GoModel(root=Path("."), facts=facts, degraded="no helper"))


def at(fs, line, rule=None):
    return [f for f in fs if f.line == line and (rule is None or f.check_id == rule)]


def one(fs, line, rule, conf):
    got = at(fs, line, rule)
    assert len(got) == 1, [(f.check_id, f.line, f.confidence) for f in fs if f.line == line]
    assert got[0].confidence == conf, got[0].description
    return got[0]


def none_at(fs, line):
    assert not at(fs, line), [(f.check_id, f.confidence, f.description) for f in at(fs, line)]


# -- registration -----------------------------------------------------------------------------------------------
def test_check_project_is_registered_with_the_config_analyzer():
    assert rules_crypto.check_project in PROJECT_CHECKS


def test_the_watch_table_has_the_rows_these_rules_read():
    t = load_tables()
    assert t.watch_call("crypto/des", None, "NewCipher")["rules"] == ["GO-CRY-003"]
    assert t.watch_call("crypto/cipher", "AEAD", "Seal")
    assert "GO-CRY-003" in t.watch_call("crypto/rand", None, "Read")["rules"]
    assert t.watch_call("golang.org/x/crypto/argon2/v2", None, "IDKey")      # every major version matches
    suites = t.watch["cipher_suites"]
    assert len(suites["insecure"]) == 12 and not set(suites["insecure"]) & set(suites["secure"])


# -- GO-CRY-006 -------------------------------------------------------------------------------------------------
def test_insecure_skip_verify_literal_true_is_reported_high_and_definite(findings):
    f = one(findings, 10, "GO-CRY-006", None)
    assert f.severity == "high" and "InsecureSkipVerify" in f.title
    assert "literal `true`" in f.description and "`Config` literal" in f.description


def test_insecure_skip_verify_from_a_named_constant_is_reported(findings):
    f = one(findings, 12, "GO-CRY-006", None)
    assert "constant `skip`" in f.description


def test_a_named_constant_matched_by_name_only_is_review(findings):
    f = one(findings, 13, "GO-CRY-006", "REVIEW")
    assert "matched by import path and name" in f.description


def test_insecure_skip_verify_false_is_not_reported(findings):
    none_at(findings, 14)


def test_insecure_skip_verify_from_an_unknown_value_is_review(findings):
    f = one(findings, 16, "GO-CRY-006", "REVIEW")
    assert "not a constant" in f.description and "insecure" in f.description


def test_a_later_field_assignment_is_judged_like_a_literal_field(findings):
    none_at(findings, 18)
    f = one(findings, 19, "GO-CRY-006", None)
    assert "assignment to `c2.InsecureSkipVerify`" in f.description


def test_a_verify_callback_that_only_returns_nil_is_reported(findings):
    f = one(findings, 21, "GO-CRY-006", None)
    assert "VerifyPeerCertificate" in f.title and "every return is nil" in f.description


def test_a_verify_callback_with_unknown_returns_is_review_and_nil_is_ignored(findings):
    one(findings, 22, "GO-CRY-006", "REVIEW")
    none_at(findings, 23)


def test_a_tls_config_given_to_grpc_is_reported_once_at_the_config(findings):
    assert len([f for f in findings if f.check_id == "GO-CRY-006" and f.line == 10]) == 1


def test_an_unsafe_literal_in_one_closure_survives_a_safe_assignment_in_another(findings):
    one(findings, 40, "GO-CRY-006", None)
    none_at(findings, 41)
    none_at(findings, 42)


def test_an_unsafe_literal_that_a_later_assignment_undoes_is_review(findings):
    f = one(findings, 50, "GO-CRY-006", "REVIEW")
    assert "later assignment at line 51" in f.description
    none_at(findings, 51)


# -- GO-CRY-005 -------------------------------------------------------------------------------------------------
def test_min_version_below_tls12_is_reported(findings):
    f = one(findings, 24, "GO-CRY-005", None)
    assert f.severity == "medium" and "MinVersion" in f.title and "0x0301" in f.description


def test_min_version_tls12_zero_and_missing_are_not_reported(findings):
    for line in (25, 26, 27):
        none_at(findings, line)


def test_a_non_constant_min_version_is_review(findings):
    one(findings, 28, "GO-CRY-005", "REVIEW")


def test_min_version_set_by_a_later_assignment_is_reported_at_the_assignment(findings):
    none_at(findings, 29)
    one(findings, 30, "GO-CRY-005", None)


def test_an_insecure_cipher_suite_is_reported(findings):
    f = one(findings, 31, "GO-CRY-005", None)
    assert "CipherSuites" in f.title and "TLS_RSA_WITH_RC4_128_SHA" in f.description


def test_a_secure_cipher_suite_is_not_reported(findings):
    none_at(findings, 32)


def test_an_insecure_suite_known_by_name_only_is_review(findings):
    f = one(findings, 33, "GO-CRY-005", "REVIEW")
    assert "TLS_RSA_WITH_3DES_EDE_CBC_SHA" in f.description


def test_a_cipher_suite_list_that_is_not_a_literal_or_not_known_is_review(findings):
    one(findings, 34, "GO-CRY-005", "REVIEW")
    f = one(findings, 35, "GO-CRY-005", "REVIEW")
    assert "TLS_MYSTERY" in f.description


def test_an_insecure_suite_written_as_a_number_is_matched_by_id(findings):
    one(findings, 36, "GO-CRY-005", None)


# -- GO-CRY-003 -------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("line", [60, 61, 62])
def test_des_3des_and_rc4_are_reported_definite(findings, line):
    f = one(findings, line, "GO-CRY-003", None)
    assert f.severity == "medium" and f.title.startswith("Weak ")


def test_a_constant_iv_is_reported(findings):
    f = one(findings, 63, "GO-CRY-003", None)
    assert "the IV" in f.description and "0123456789abcdef" in f.description


def test_an_unfilled_make_iv_is_reported(findings):
    f = one(findings, 64, "GO-CRY-003", None)
    assert "make([]byte, 16)" in f.description


def test_an_iv_filled_from_crypto_rand_is_not_reported(findings):
    none_at(findings, 70)
    none_at(findings, 71)


def test_a_nonce_filled_by_io_readfull_of_rand_reader_is_not_reported(findings):
    none_at(findings, 72)
    none_at(findings, 74)
    none_at(findings, 82)
    none_at(findings, 83)


def test_an_iv_with_no_visible_fill_is_review(findings):
    f = one(findings, 76, "GO-CRY-003", "REVIEW")
    assert "did not see it filled from crypto/rand" in f.description
    one(findings, 80, "GO-CRY-003", "REVIEW")        # a fill in another function does not count


def test_gcm_seal_with_a_constant_nonce_is_reported(findings):
    f = one(findings, 77, "GO-CRY-003", None)
    assert "nonce" in f.title.lower() and "000000000000" in f.description
    one(findings, 78, "GO-CRY-003", None)


def test_a_seal_matched_by_name_only_is_review(findings):
    one(findings, 81, "GO-CRY-003", "REVIEW")


# -- GO-CRY-007 -------------------------------------------------------------------------------------------------
def test_rsa_1024_is_reported_and_2048_is_not(findings):
    f = one(findings, 90, "GO-CRY-007", None)
    assert f.severity == "medium" and "1024 bits" in f.description
    none_at(findings, 91)
    none_at(findings, 94)


def test_rsa_with_a_constant_name_is_reported_and_an_unknown_size_is_review(findings):
    one(findings, 95, "GO-CRY-007", None)
    one(findings, 92, "GO-CRY-007", "REVIEW")


def test_p224_is_reported(findings):
    f = one(findings, 93, "GO-CRY-007", None)
    assert "P-224" in f.title
    one(findings, 96, "GO-CRY-007", "REVIEW")


# -- GO-CRY-008 -------------------------------------------------------------------------------------------------
def test_low_bcrypt_cost_is_reported_and_default_cost_is_not(findings):
    f = one(findings, 100, "GO-CRY-008", None)
    assert f.severity == "medium" and "cost is 4" in f.description
    none_at(findings, 101)
    none_at(findings, 103)
    none_at(findings, 104)       # bcrypt.DefaultCost in a front-end fact (value unknown, name known)


def test_unknown_bcrypt_cost_and_min_cost_by_name_are_review(findings):
    one(findings, 102, "GO-CRY-008", "REVIEW")
    f = one(findings, 105, "GO-CRY-008", "REVIEW")
    assert "constant name" in f.description


def test_a_bcrypt_cost_expression_naming_a_constant_is_review_not_safe(findings):
    f = one(findings, 130, "GO-CRY-008", "REVIEW")      # bcrypt.DefaultCost-8, not the constant itself
    assert "could not tell" in f.description
    f = one(findings, 131, "GO-CRY-008", "REVIEW")      # bcrypt.MinCost+1
    assert "could not tell" in f.description


def test_plain_bcrypt_default_cost_by_name_is_not_reported(findings):
    none_at(findings, 132)


def test_scrypt_n_below_32768_is_reported(findings):
    f = one(findings, 110, "GO-CRY-008", None)
    assert "scrypt N is 16384" in f.description
    none_at(findings, 111)
    one(findings, 112, "GO-CRY-008", "REVIEW")


def test_argon2_memory_below_19456_kib_is_reported(findings):
    f = one(findings, 115, "GO-CRY-008", None)
    assert "argon2 memory is 4096 KiB" in f.description
    none_at(findings, 116)
    one(findings, 117, "GO-CRY-008", None)
    one(findings, 118, "GO-CRY-008", "REVIEW")


def test_plain_sha2_of_a_password_is_reported(findings):
    f = one(findings, 120, "GO-CRY-008", None)
    assert "Plain SHA-2" in f.title and "`password`" in f.description
    one(findings, 122, "GO-CRY-008", None)
    one(findings, 124, "GO-CRY-008", "REVIEW")


def test_sha2_of_other_data_is_not_reported(findings):
    none_at(findings, 121)
    none_at(findings, 123)       # "passwordless" is one token that is not a password token


# -- degraded run -----------------------------------------------------------------------------------------------
def test_a_degraded_run_gives_the_same_findings_all_review_except_the_syntactic_ones(findings, degraded_findings):
    key = lambda fs: sorted((f.check_id, f.line) for f in fs)
    assert key(degraded_findings) == key(findings)
    definite = {(f.check_id, f.line) for f in degraded_findings if f.confidence is None}
    assert definite == {("GO-CRY-006", 10), ("GO-CRY-006", 40), ("GO-CRY-003", 60), ("GO-CRY-003", 61), ("GO-CRY-003", 62)}
    assert {f.confidence for f in degraded_findings} == {None, "REVIEW"}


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
    assert _got(rules_crypto.check_project(m)) == _expected("expected_findings_degraded.json")


@pytest.mark.needs_go
def test_helper_gives_the_expected_findings_on_the_app(apps, go_helper):
    target = apps / APP
    go_model.clear_cache()
    m = go_model.prepare(target, True)
    go_model.clear_cache()
    assert m.facts.producer == "go-ir" and m.degraded is None
    assert _got(rules_crypto.check_project(m)) == _expected("expected_findings.json")
