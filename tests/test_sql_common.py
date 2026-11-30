"""Dialect-neutral helpers (checks/sqlcode/common.py) and the engine's
first-surviving-match behaviour."""
import random
import re

import pytest

from checks.sqlcode import common, engine, plsql_rules
from checks.sqlcode.dialect import PLSQL
from sql_growth import assert_growth


def unit(body: str) -> str:
    """A clean Oracle procedure (AUTHID set, handler re-raises) around `body`."""
    return ("CREATE OR REPLACE PROCEDURE p(p_in VARCHAR2) AUTHID CURRENT_USER IS\n"
            "  v VARCHAR2(4000);\n  v_resp VARCHAR2(32767);\nBEGIN\n" + body +
            "EXCEPTION\n  WHEN OTHERS THEN RAISE;\nEND;\n")


def scan(tmp_path, text, rules=None, name="x.sql"):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return engine.scan_files([p], plsql_rules.RULES if rules is None else rules, PLSQL)


def oracle_ids(tmp_path, body):
    out = set()
    for h in scan(tmp_path, unit(body)).hits:
        out.add(h.rule.id)
        out.update(h.also_matched)
    return out


def oracle_hit(tmp_path, body, rule_id):
    (hit,) = [h for h in scan(tmp_path, unit(body)).hits if h.rule.id == rule_id]
    return hit


def scan_only(rule_id):
    (rule,) = [r for r in plsql_rules.RULES if r.id == rule_id]

    def run(text):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            return scan(Path(d), text, [rule])
    return run


# -- First surviving match ------------------------------------------------------
def test_second_match_on_a_line_is_checked_when_the_first_is_safe(tmp_path):
    body = "  HTP.P('a' || 'b'); HTP.P('a' || p_in);\n"
    assert "PLSQL-XSS-001" in oracle_ids(tmp_path, body)


def test_first_match_unsafe_still_reports_once(tmp_path):
    body = "  HTP.P('a' || p_in); HTP.P('a' || p_in);\n"
    out = scan(tmp_path, unit(body))
    assert [h.rule.id for h in out.hits if h.line_no == 5] == ["PLSQL-XSS-001"]


def test_candidate_cap_keeps_a_review_hit(tmp_path):
    body = "  " + "HTP.P('a'); " * 250 + "\n"
    hit = oracle_hit(tmp_path, body, "PLSQL-XSS-001")
    assert hit.confidence == "REVIEW" and engine.CANDIDATE_CAP_NOTE in hit.block_note


def test_candidate_cap_does_not_hide_a_real_hit_within_the_cap(tmp_path):
    body = "  " + "HTP.P('a'); " * 150 + "HTP.P('a' || p_in);\n"
    hit = oracle_hit(tmp_path, body, "PLSQL-XSS-001")
    assert hit.confidence == "CONFIRM"


def test_block_checked_rule_grows_linearly(tmp_path):
    assert_growth(lambda n: unit("  r := UTL_HTTP.REQUEST(u);\n" * n), scan_only("PLSQL-NET-001"))


def test_handler_checked_rule_grows_linearly(tmp_path):
    assert_growth(lambda n: unit("  NULL;\nEXCEPTION\n" + "  WHEN OTHERS THEN NULL;\n" * n),
                  scan_only("PLSQL-EXC-002"), small=8000, big=32000, slack=0.1)


def test_in_string_is_right_far_into_a_statement(tmp_path):
    body = "  v := '" + "pad " * 1500 + "NOAUDIT ALL';\n"   # the opening quote is over 4,000 characters back
    assert "PLSQL-LOG-001" not in oracle_ids(tmp_path, body)


def test_post_check_names_carry_their_dialect():
    assert all(name.startswith(("plsql_", "tsql_")) for name in engine.POST_CHECKS)


# -- Temporary rules ------------------------------------------------------------
def _temp_rule(monkeypatch, name, fn, **kw):
    monkeypatch.setitem(engine.POST_CHECKS, name, fn)
    base = dict(id="TEST-001", category="Test", severity="LOW", description="d",
                pattern=r"\bFOO\b", post_check=name)
    base.update(kw)
    return engine.Rule(**base)


def test_review_note_downgrades_without_degrading(tmp_path, monkeypatch):
    def check(match, line_idx, view, facts):
        view.review_note = "check me"
        return True
    rule = _temp_rule(monkeypatch, "plsql_test_review_note", check)
    out = scan(tmp_path, "FOO;\n", [rule])
    (hit,) = out.hits
    assert hit.confidence == "REVIEW" and "check me" in hit.block_note
    assert out.degraded_files == []


def test_review_note_is_cleared_before_each_post_check(tmp_path, monkeypatch):
    calls = []

    def check(match, line_idx, view, facts):
        calls.append(view.review_note)
        view.review_note = "check me" if len(calls) == 1 else None
        return len(calls) == 2   # first candidate rejected, second kept
    rule = _temp_rule(monkeypatch, "plsql_test_cleared", check)
    out = scan(tmp_path, "FOO FOO;\n", [rule])
    assert calls == [None, None]
    (hit,) = out.hits
    assert hit.confidence == "CONFIRM" and hit.block_note is None


def test_statement_candidates_on_later_lines_are_tried(tmp_path, monkeypatch):
    def check(match, line_idx, view, facts):
        return view.fully_masked[line_idx][match.end():].startswith("x")
    rule = _temp_rule(monkeypatch, "plsql_test_stmt", check,
                      pattern=r"\bFOO\(", match_statement=True)
    out = scan(tmp_path, "FOO(a)\n  FOO(x);\n", [rule])
    assert [h.line_no for h in out.hits] == [2]


def test_rejected_candidate_unsound_mark_is_undone_but_the_file_stays_degraded(tmp_path, monkeypatch):
    def reject_after_unit_lookup(match, line_idx, view, facts):
        common.unit_span(view, line_idx)    # the unit never closes: marks the line
        return False
    first = _temp_rule(monkeypatch, "plsql_test_unsound", reject_after_unit_lookup,
                       id="TEST-001")
    second = engine.Rule("TEST-002", "Test", "LOW", "d", r"\bFOO\b")
    out = scan(tmp_path, "CREATE PROCEDURE p AS\nBEGIN\n  FOO;\n", [first, second])
    (hit,) = out.hits
    assert hit.rule.id == "TEST-002" and hit.confidence == "CONFIRM"
    assert out.degraded_files == [str(tmp_path / "x.sql")]


def test_kept_candidate_unsound_mark_stays(tmp_path, monkeypatch):
    def keep_after_unit_lookup(match, line_idx, view, facts):
        common.unit_span(view, line_idx)
        return True
    rule = _temp_rule(monkeypatch, "plsql_test_kept", keep_after_unit_lookup)
    out = scan(tmp_path, "CREATE PROCEDURE p AS\nBEGIN\n  FOO;\n", [rule])
    (hit,) = out.hits
    assert hit.confidence == "REVIEW" and engine.DEGRADED_NOTE in hit.block_note


def test_scan_files_passes_build_facts_the_paths(tmp_path):
    p = tmp_path / "x.sql"
    p.write_text("NOAUDIT ALL;\n", encoding="utf-8")
    seen = []

    def build(paths):
        seen.append(paths)
        return engine.ProjectFacts(values={"k": {"v"}})
    engine.scan_files([p], plsql_rules.RULES, PLSQL, build)
    assert seen == [[p]]


# -- Cached block checks --------------------------------------------------------
def test_block_answers_are_cached_per_unit_and_pattern(tmp_path, monkeypatch):
    calls = []
    real = re.search

    def counting(pattern, string, *a, **k):
        if pattern == r"(?i)\bACL\b|DBMS_NETWORK_ACL":
            calls.append(1)
        return real(pattern, string, *a, **k)
    monkeypatch.setattr(engine.re, "search", counting)
    scan_only("PLSQL-NET-001")(unit("  r := UTL_HTTP.REQUEST(u);\n" * 50))
    assert len(calls) == 1


# -- statement_text -------------------------------------------------------------
_OLD_SLASH_LINE_RE = re.compile(r"(?m)^[ \t]*/[ \t]*$")


def _old_statement_text(view, line_idx, max_scan=4000, *, col=None):
    """The 3e3632e version, verbatim, as the reference."""
    fm = view.joined_fm
    pos = view.offsets[line_idx] + (col or 0)
    lo = max(0, pos - max_scan)
    back = fm[lo:pos]
    start = lo
    semi = back.rfind(";")
    if semi >= 0:
        start = lo + semi + 1
    slash = None
    for slash in _OLD_SLASH_LINE_RE.finditer(back):
        pass
    if slash is not None:
        start = max(start, lo + slash.end())
    hi = min(len(fm), pos + max_scan)
    end = hi
    semi = fm.find(";", pos, hi)
    if semi >= 0:
        end = semi + 1
    m = _OLD_SLASH_LINE_RE.search(fm, pos, end)
    if m is not None:
        end = m.start()
    return start, fm[start:end]


def make_view(text):
    lines = text.splitlines()
    cm, _ = PLSQL.mask(lines, False)
    fm, _ = PLSQL.mask(lines, True)
    offsets, off = [], 0
    for ln in cm:
        offsets.append(off)
        off += len(ln) + 1
    return engine.FileView(fully_masked=fm, comment_masked=cm, joined_fm="\n".join(fm),
                           joined_cm="\n".join(cm), offsets=offsets, dialect=PLSQL)


_PIECES = [";", ";", "\n", "\n", "/\n", "  /  \n", "'str;ing'", "'a''b'", "-- note;\n",
           "/* c;\n d */", "word", "x := 1", "BEGIN", "END", " ", "  "]


def _random_text(rng):
    return "".join(rng.choice(_PIECES) for _ in range(rng.randint(1, 40)))


def test_statement_text_matches_the_previous_version():
    rng = random.Random(20261129)
    checked = 0
    for _ in range(200):
        view = make_view(_random_text(rng))
        for i, line in enumerate(view.fully_masked):
            for col in (None, 0, 3, 7):
                if col is not None and col >= len(line):
                    continue
                if _OLD_SLASH_LINE_RE.fullmatch(line):
                    continue
                assert common.statement_text(view, i, col=col) == \
                    _old_statement_text(view, i, col=col), (view.joined_fm, i, col)
                checked += 1
    assert checked > 1000


def test_statement_text_cuts_to_max_scan():
    view = make_view("a" * 100 + ";\n" + "b" * 100 + ";\n")
    start, text = common.statement_text(view, 1, max_scan=10, col=50)
    assert text == "b" * 20 and start == view.offsets[1] + 40


def test_statement_text_cost_is_independent_of_the_position():
    # one 40,000-character statement: every lookup is a bisect plus a bounded slice
    view = make_view("x := " + " + ".join("a" for _ in range(8000)) + ";\n")
    start, text = common.statement_text(view, 0, col=30000)
    assert len(text) <= 8000 and start >= 26000


# -- in_string / unit_span / operands ------------------------------------------
def test_in_string_parity():
    view = make_view("a := 'x;y' || b;\n")
    fm = view.joined_fm
    quote = fm.index("'")
    assert not common.in_string(view, fm.index("a"))
    assert not common.in_string(view, quote)          # before the opening quote
    assert common.in_string(view, quote + 1) and common.in_string(view, quote + 3)
    assert not common.in_string(view, fm.index("||"))


def test_string_prefix_returns_the_text_before_the_match():
    view = make_view("a := 1;\nv := 'NOAUDIT';\n")
    col = view.fully_masked[1].index("'") + 3
    inside, before = common.string_prefix(view, 1, col)
    assert inside and before.strip().startswith("v := '")


def test_unit_span_marks_a_guessed_unit_and_returns_the_whole_file():
    view = make_view("CREATE PROCEDURE p AS\nBEGIN\n  x;\n")
    start, end = common.unit_span(view, 2)
    assert (start, end) == (0, len(view.joined_fm)) and 2 in view.unsound_lines


def test_unit_span_of_a_closed_unit_is_not_marked():
    view = make_view("CREATE PROCEDURE p AS\nBEGIN\n  x;\nEND;\nSELECT 1;\n")
    start, end = common.unit_span(view, 2)
    assert start == 0 and end < len(view.joined_fm) and not view.unsound_lines


def test_top_level_operands_split_on_the_dialect_concat_op():
    view = make_view("x := 'a' || f(b || c) || d;\n")
    start = view.joined_fm.index(":=") + 2
    ops = common.top_level_operands(view, start)
    assert [o.strip() for o in ops] == ["'a'", "f(b || c)", "d"]
    assert common.top_level_operands(view, start, limit=start + 3) is None


def test_log_table_and_secret_names():
    assert common.is_log_table("app.error_logs") and not common.is_log_table("user_logins")
    assert common.SECRET_NAME_RE.search("v_password") and not common.SECRET_NAME_RE.search("v_pwd_hash")
    assert "etl_log" in " ".join(common.CUSTOM_LOG_CALLS)
    assert re.search(r"(?i)\b(?:" + common.PII_COLUMNS + r")\b", "select ssn from t")


def test_flow_spec_cache_keys_include_the_spec_key():
    view = make_view("CREATE PROCEDURE p AS\nBEGIN\n  x := 1;\nEND;\n")
    spec_a = common.FlowSpec("a", re.compile("INSERT"), re.compile(r"CHK\s*\("),
                             re.compile(r"\s+IS JSON"), re.compile(r"\w+"))
    spec_b = common.FlowSpec("b", re.compile("SELECT"), re.compile(r"CHK\s*\("),
                             re.compile(r"\s+IS JSON"), re.compile(r"\w+"))
    common.reaches_unvalidated_sink(view, 2, 0, "x", spec_a)
    common.reaches_unvalidated_sink(view, 2, 0, "x", spec_b)
    keys = [k for k in view.cache if isinstance(k, tuple) and k[0] == "flow_unit"]
    assert {k[1] for k in keys} == {"a", "b"}
    assert {k[1] for k in view.cache if isinstance(k, tuple) and k[0] == "sink_memo"} == {"a", "b"}


# -- Hostile input ----------------------------------------------------------------
@pytest.mark.parametrize("rep", ["HTP.P(", "HTP.P('a' || ", "HTP.P(f("])
def test_many_candidates_on_one_long_line_scan_quickly(tmp_path, rep):
    import time
    text = unit((rep * (19000 // len(rep))) + "\n")
    t0 = time.process_time()
    scan(tmp_path, text)
    assert time.process_time() - t0 < 5


# -- Fix round 1 ------------------------------------------------------------------
def _lookbehind_rule(monkeypatch):
    # The lookbehind sees ';' in the flat text but a blank in the re-run slice, so
    # the match cannot be reproduced there.
    def never(match, line_idx, view, facts):
        raise AssertionError("gates must not run for an unplaced candidate")
    return _temp_rule(monkeypatch, "plsql_test_unplaced", never,
                      pattern=r"(?<=;) FOO", match_statement=True)


def test_unplaced_candidate_is_kept_as_review_without_gates(tmp_path, monkeypatch):
    rule = _lookbehind_rule(monkeypatch)
    out = scan(tmp_path, "X;\nY; FOO;\n", [rule])
    (hit,) = out.hits
    assert hit.line_no == 2 and hit.confidence == "REVIEW"
    assert engine.UNPLACED_NOTE in hit.block_note


def test_unplaced_candidate_in_a_huge_statement_is_still_kept(tmp_path, monkeypatch):
    rule = _lookbehind_rule(monkeypatch)
    filler = "".join("a" * 19000 + "\n" for _ in range(8))
    out = scan(tmp_path, "X; FOO\n" + filler + ";\n", [rule])
    (hit,) = out.hits
    assert hit.line_no == 1 and engine.UNPLACED_NOTE in hit.block_note


def test_many_unplaced_candidates_grow_linearly(monkeypatch):
    rule = _lookbehind_rule(monkeypatch)

    def run(text):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            return scan(Path(d), text, [rule])
    assert_growth(lambda n: "X; FOO;\n" * n, run, small=16000, big=64000, slack=0.1)


def test_rejected_candidate_marks_on_other_lines_are_undone(tmp_path, monkeypatch):
    def mark_other_line(match, line_idx, view, facts):
        view.unsound_lines.add(line_idx + 1)
        return False
    first = _temp_rule(monkeypatch, "plsql_test_other", mark_other_line)
    second = engine.Rule("TEST-002", "Test", "LOW", "d", r"\bBAR\b")
    out = scan(tmp_path, "FOO;\nBAR;\n", [first, second])
    (hit,) = out.hits
    assert hit.rule.id == "TEST-002" and hit.confidence == "CONFIRM"
    assert out.degraded_files == [str(tmp_path / "x.sql")]


def test_limit_reached_means_the_expression_ended_there():
    view = make_view("x := a || b || c;\n")
    start = view.joined_fm.index(":=") + 2
    limit = view.joined_fm.index("c")
    assert [o.strip() for o in common.top_level_operands(view, start, limit=limit)] == ["a", "b", ""]


def test_limit_beyond_max_scan_is_unknown():
    view = make_view("x := a || b || c;\n")
    start = view.joined_fm.index(":=") + 2
    assert common.top_level_operands(view, start, max_scan=4, limit=start + 12) is None


def test_limit_inside_a_string_or_open_paren_is_unknown():
    view = make_view("x := f(a || b) || 'abc';\n")
    start = view.joined_fm.index(":=") + 2
    assert common.top_level_operands(view, start, limit=view.joined_fm.index("a")) is None
    assert common.top_level_operands(view, start, limit=view.joined_fm.index("'") + 2) is None


def test_terminator_before_limit_still_wins():
    view = make_view("x := a || b; y;\n")
    start = view.joined_fm.index(":=") + 2
    ops = common.top_level_operands(view, start, limit=len(view.joined_fm))
    assert [o.strip() for o in ops] == ["a", "b"]
