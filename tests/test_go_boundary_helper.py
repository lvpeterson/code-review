"""Task 12 fix 1, part A, over the real helper: values that cross an unanalysed function (both directions),
a file outside the build, and the model-write and response cases are REVIEW, never silent."""
import pytest

from enumerator import enumerate_target
from languages.go import model

pytestmark = pytest.mark.needs_go


@pytest.fixture(scope="module")
def scan(apps, go_helper):
    model.clear_cache()
    res = enumerate_target(apps / "taint_boundary", allow_degraded=False)
    model.clear_cache()
    go = [r for r in res if r.language == "go"]
    assert go and not any(r.degraded for r in go)
    return go


def _at(scan, rid, file, line):
    return [f for r in scan for f in r.findings if (f.check_id, f.file, f.line) == (rid, file, line)]


def test_limited_caller_into_an_analysed_function_is_review(scan):
    # web.Direct (limited) -> repo.SQLDirect(q string): the helper analysed the callee and saw no caller
    sql = _at(scan, "GO-INJ-001", "repo/repo.go", 13)
    assert len(sql) == 1 and sql[0].confidence == "REVIEW" and "could not be determined" in sql[0].description


def test_analysed_caller_of_a_limited_function_is_review_and_has_its_route(scan):
    # handlers.Current -> exec.Command(lim.Current()), lim.Current limited
    cmd = _at(scan, "GO-INJ-002", "handlers/handlers.go", 13)
    assert len(cmd) == 1 and cmd[0].confidence == "REVIEW"
    assert cmd[0].route is not None and cmd[0].route.path == "/current"


def test_a_sink_the_helper_proved_gets_no_second_unproven_finding(scan):
    proven = _at(scan, "GO-INJ-002", "handlers/handlers.go", 19)
    assert len(proven) == 1 and proven[0].confidence is None and "request value" in proven[0].description


def test_persist_call_fed_by_a_parameter_is_a_model_write_review(scan):
    w = _at(scan, "GO-AUTHZ-005", "repo/repo.go", 19)
    assert len(w) == 1 and w[0].confidence == "REVIEW"


def test_response_of_a_struct_persisted_through_a_limited_handler_is_judged(scan):
    r = _at(scan, "GO-AUTHZ-006", "web/web.go", 28)
    assert len(r) == 1 and "PasswordHash" in r[0].description and r[0].route.path == "/u/{id}"


def test_object_id_into_an_analysed_repository_from_a_limited_handler_is_visible(scan):
    # the id parameter of an analysed repository called from a limited handler: reported at the call
    ids = _at(scan, "GO-AUTHZ-003", "web/web.go", 21)
    assert len(ids) == 1 and ids[0].route.path == "/orders/{id}"


def test_file_outside_the_build_is_analysed_and_named(scan):
    cmd = _at(scan, "GO-INJ-002", "tagged/a_windows.go", 8)
    assert len(cmd) == 1
    notes = [n for r in scan for n in r.notes]
    note = next(n for n in notes if "excluded from the build" in n)
    assert "tagged/a_windows.go" in note and "routes are not listed" in note
    assert "tagged/b.go" not in note


def test_limited_functions_are_named_with_file_and_line(scan):
    note = next(n for r in scan for n in r.notes if n.startswith("taint limited to single functions for"))
    assert "web.Direct (web/web.go:14)" in note and "lim.Current (lim/lim.go:7)" in note


# -- fix round 2, part A --------------------------------------------------------------

def test_r1_generic_and_receiver_writes_are_reviewed_although_an_analysed_caller_binds_a_safe_type(scan):
    for line in (7, 11):            # SaveT[T] (analysed caller binds Safe), (*Rec).Save
        w = _at(scan, "GO-AUTHZ-005", "repo/more.go", line)
        assert len(w) == 1 and w[0].confidence == "REVIEW", line


def test_r2_outbound_value_from_an_analysed_caller_does_not_hide_the_limited_callers_request_value(scan):
    s = _at(scan, "GO-SSRF-001", "repo/more.go", 13)
    assert len(s) == 1 and s[0].confidence == "REVIEW"


def test_r3_value_of_a_limited_callee_next_to_request_taint_is_reviewed(scan):
    c = _at(scan, "GO-INJ-002", "handlers/more.go", 19)
    assert len(c) >= 1 and all(f.confidence == "REVIEW" for f in c)


def test_r5_file_with_only_a_package_variable_outside_the_build_is_analysed_and_named(scan):
    assert len(_at(scan, "GO-INJ-002", "tagged/c_windows.go", 11)) == 1
    note = next(n for r in scan for n in r.notes if "excluded from the build" in n)
    assert "tagged/c_windows.go" in note


def test_r7_nested_any_field_in_a_limited_handler_gives_a_response_review(scan):
    r = _at(scan, "GO-AUTHZ-006", "web/more.go", 23)
    assert len(r) >= 1 and all(f.confidence == "REVIEW" for f in r)
