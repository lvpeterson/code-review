"""Task 11: the T-SQL analyzer end to end (detector, enumerate_target, scan notes, owasp tags),
the combined report for files both dialects scan, and engine.merge_by_family."""
from __future__ import annotations

import dataclasses
import random

import pytest

from checks.sqlcode import dialect, engine, plsql_rules, tsql_rules
from enumerator import enumerate_target
from languages.sql import detector
from tsql_cases import REST, first_positive, proc, rule_by_id


@pytest.fixture(autouse=True)
def _clear():
    dialect.classify_project.cache_clear()
    yield
    dialect.classify_project.cache_clear()


def w(root, name, text):
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def sql_results(root):
    dialect.classify_project.cache_clear()
    return [r for r in enumerate_target(root) if r.language == "sql"]


def findings(root):
    return [f for r in sql_results(root) for f in r.findings]


ORA_INJ = ("CREATE OR REPLACE PROCEDURE drop_it(p_name VARCHAR2) AUTHID CURRENT_USER IS\nBEGIN\n"
           "  EXECUTE IMMEDIATE 'DELETE FROM t WHERE name = ''' || p_name || '''';\n"
           "EXCEPTION\n  WHEN NO_DATA_FOUND THEN RAISE;\nEND;\n")
INJ = proc("  EXEC('SELECT * FROM t WHERE n = ''' + @p + '''');\n")   # the EXEC is on line 6
PUBLIC = "GRANT SELECT ON t TO PUBLIC;\n"


# -- a T-SQL-only repo ---------------------------------------------------------------------------
def test_tsql_only_repo_is_analysed_and_not_reported_as_coverage_gap(tmp_path):
    w(tmp_path, "p.sql", INJ)
    assert detector.detect_language(tmp_path)
    assert detector.detect_frameworks(tmp_path) == ["tsql"]
    (res,) = sql_results(tmp_path)
    assert (res.language, res.framework) == ("sql", "tsql") and res.routes == []
    assert not [f for f in res.findings if f.check_id == "SQL-COV-001"]
    (f,) = [f for f in res.findings if f.check_id == "TSQL-INJ-001"]
    assert (f.file, f.line, f.severity, f.confidence) == ("p.sql", 6, "high", "CONFIRM")
    assert f.route is None
    assert f.title.startswith("SQL Injection: ")
    assert f.owasp["2025"].startswith("A05") and f.owasp["2021"].startswith("A03")
    assert "api2023" not in f.owasp


def test_a_rest_call_carries_api7_and_injection_carries_no_api_tag(tmp_path):
    w(tmp_path, "rest.sql", first_positive("TSQL-NET-001"))
    w(tmp_path, "inj.sql", INJ)
    by_id = {f.check_id: f for f in findings(tmp_path)}
    assert by_id["TSQL-NET-001"].owasp["api2023"].startswith("API7")
    assert "api2023" not in by_id["TSQL-INJ-001"].owasp


def test_a_tsql_text_file_is_scanned(tmp_path):
    w(tmp_path, "delivered.txt", INJ)
    (f,) = [f for f in findings(tmp_path) if f.check_id == "TSQL-INJ-001"]
    assert f.file == "delivered.txt" and f.line == 6


def test_utf16_tsql_file_is_scanned(tmp_path):
    (tmp_path / "u.sql").write_bytes(INJ.encode("utf-16"))
    (tmp_path / "v.sql").write_bytes(INJ.encode("utf-16-le"))      # no BOM
    got = sorted(f.file for f in findings(tmp_path) if f.check_id == "TSQL-INJ-001")
    assert got == ["u.sql", "v.sql"]


# -- scan notes ---------------------------------------------------------------------------------
def _notes(root):
    return [n for r in sql_results(root) for n in r.notes]


def test_unterminated_string_is_a_note_and_review(tmp_path):
    w(tmp_path, "u.sql", proc("  EXEC('SELECT ' + @p);\n") + "PRINT 'abc\n")
    notes = _notes(tmp_path)
    assert any(n.startswith("u.sql: an unterminated string literal or comment") for n in notes), notes
    got = [f for f in findings(tmp_path) if f.file == "u.sql"]
    assert got and {f.confidence for f in got} == {"REVIEW"}


def test_unterminated_block_comment_is_a_note(tmp_path):
    w(tmp_path, "u.sql", INJ + "/* never closed\n")
    assert any("u.sql: an unterminated string literal or comment" in n for n in _notes(tmp_path))


def test_a_line_over_20000_characters_is_a_note(tmp_path):
    w(tmp_path, "long.sql", INJ + "SELECT '" + "x" * (engine.MAX_LINE_CHARS + 5) + "';\n")
    notes = _notes(tmp_path)
    assert any(n.startswith("long.sql: a line longer than 20000 characters was not pattern-matched")
               for n in notes), notes


def test_unit_structure_degraded_is_a_note(tmp_path, monkeypatch):
    # a file whose unit structure could not be parsed: the engine reports it as degraded only
    real = engine.scan_file

    def fake(path, rules, dialect_, facts):
        hits, deg, unt, lng = real(path, rules, dialect_, facts)
        return hits, True, False, False

    monkeypatch.setattr(engine, "scan_file", fake)
    w(tmp_path, "d.sql", INJ)
    assert any(n.startswith("d.sql: unit structure could not be parsed") for n in _notes(tmp_path))


def test_a_file_that_cannot_be_read_by_the_scan_is_a_note(tmp_path, monkeypatch):
    bad = w(tmp_path, "bad.sql", INJ)
    w(tmp_path, "ok.sql", INJ)
    real = engine.read_sql_text

    def fake(path):
        if path.name == "bad.sql":
            raise PermissionError("denied")
        return real(path)

    monkeypatch.setattr(engine, "read_sql_text", fake)
    monkeypatch.setattr(tsql_rules, "read_sql_text", fake)
    notes = _notes(tmp_path)
    assert any(n.startswith("bad.sql: the file could not be read and was not scanned") for n in notes), notes
    assert bad.exists() and not any(n.startswith("ok.sql") for n in notes)
    assert [f.file for f in findings(tmp_path) if f.check_id == "TSQL-INJ-001"] == ["ok.sql"]


def test_inferred_and_mixed_notes(tmp_path):
    w(tmp_path, "pkg.pkb", ORA_INJ)
    w(tmp_path, "p.sql", INJ)
    w(tmp_path, "grants.sql", PUBLIC)
    notes = _notes(tmp_path)
    assert notes.count("dialect inferred from the rest of the repo: grants.sql") == 2
    assert notes.count("mixed dialect markers: grants.sql") == 2


# -- both dialects in one repo -----------------------------------------------------------------
def test_each_marked_file_is_scanned_by_its_own_rules_only(tmp_path):
    w(tmp_path, "pkg.pkb", ORA_INJ)
    w(tmp_path, "p.sql", INJ)
    got: dict[str, set[str]] = {}
    for f in findings(tmp_path):
        got.setdefault(f.file, set()).add(f.check_id)
    assert got["pkg.pkb"] and all(i.startswith("PLSQL-") for i in got["pkg.pkb"]), got
    assert got["p.sql"] and all(i.startswith("TSQL-") for i in got["p.sql"]), got
    assert "PLSQL-INJ-001" in got["pkg.pkb"] and "TSQL-INJ-001" in got["p.sql"]


def test_an_inferred_file_gives_one_finding_across_both_analyzers(tmp_path):
    w(tmp_path, "pkg.pkb", ORA_INJ)
    w(tmp_path, "p.sql", INJ)
    w(tmp_path, "grants.sql", PUBLIC)
    got = [f for f in findings(tmp_path) if f.file == "grants.sql"]
    (f,) = got
    assert f.check_id == "PLSQL-AUTHZ-003" and f.line == 1 and f.severity == "high"   # a tie goes to Oracle
    assert "also matched: TSQL-AUTHZ-002" in f.title


def test_a_file_marked_for_one_dialect_is_not_merged(tmp_path):
    w(tmp_path, "pkg.pkb", ORA_INJ)
    w(tmp_path, "p.sql", INJ + PUBLIC.replace("t TO", "x TO"))
    ids = [f.check_id for f in findings(tmp_path) if f.file == "p.sql"]
    assert "TSQL-AUTHZ-002" in ids and not any(i.startswith("PLSQL-") for i in ids)


def test_the_other_dialect_wins_when_its_severity_is_higher(tmp_path, monkeypatch):
    # PL/SQL AUTHZ-003 drops to MEDIUM: the T-SQL hit (HIGH) is the one reported, and it names the Oracle id
    lowered = [dataclasses.replace(r, severity="MEDIUM") if r.id == "PLSQL-AUTHZ-003" else r
               for r in plsql_rules.RULES]
    monkeypatch.setattr(plsql_rules, "RULES", lowered)
    w(tmp_path, "pkg.pkb", ORA_INJ)
    w(tmp_path, "p.sql", INJ)
    w(tmp_path, "grants.sql", PUBLIC)
    (f,) = [f for f in findings(tmp_path) if f.file == "grants.sql"]
    assert f.check_id == "TSQL-AUTHZ-002" and f.severity == "high"
    assert "also matched: PLSQL-AUTHZ-003" in f.title


def test_analyzers_do_not_scan_the_other_dialect_without_shared_files(tmp_path, monkeypatch):
    calls = []
    real = tsql_rules.scan_paths
    monkeypatch.setattr(tsql_rules, "scan_paths", lambda paths: calls.append(list(paths)) or real(paths))
    w(tmp_path, "pkg.pkb", ORA_INJ)
    w(tmp_path, "p.sql", INJ)
    findings(tmp_path)
    assert len(calls) == 1          # the T-SQL analyzer's own scan; the Oracle analyzer shares no file


# -- merge_by_family ----------------------------------------------------------------------------
def hit(rid, sev=None, file="f.sql", line=1, also=()):
    rule = rule_by_id(rid) if rid.startswith("TSQL-") else next(r for r in plsql_rules.RULES if r.id == rid)
    if sev:
        rule = dataclasses.replace(rule, severity=sev)
    return engine.SqlHit(rule=rule, file=file, line_no=line, line="x", also_matched=list(also))


def key(h):
    return h.rule.id, h.line_no


def test_merge_tie_goes_to_oracle():
    o, t = hit("PLSQL-AUTHZ-003"), hit("TSQL-AUTHZ-002")
    assert [(h.rule.id, h.also_matched) for h in engine.merge_by_family([o], [t])] == [("PLSQL-AUTHZ-003", ["TSQL-AUTHZ-002"])]
    assert engine.merge_by_family([t], [o]) == []


@pytest.mark.parametrize("o_sev,t_sev,winner", [("HIGH", "MEDIUM", "o"), ("MEDIUM", "HIGH", "t"),
                                                ("LOW", "HIGH", "t"), ("HIGH", "LOW", "o"),
                                                ("MEDIUM", "MEDIUM", "o")])
def test_merge_keeps_the_higher_severity_whichever_side_it_is_on(o_sev, t_sev, winner):
    o, t = hit("PLSQL-AUTHZ-003", o_sev), hit("TSQL-AUTHZ-002", t_sev)
    from_o, from_t = engine.merge_by_family([o], [t]), engine.merge_by_family([t], [o])
    if winner == "o":
        assert [h.rule.id for h in from_o] == ["PLSQL-AUTHZ-003"] and from_t == []
        assert from_o[0].also_matched == ["TSQL-AUTHZ-002"]
    else:
        assert [h.rule.id for h in from_t] == ["TSQL-AUTHZ-002"] and from_o == []
        assert from_t[0].also_matched == ["PLSQL-AUTHZ-003"]


def test_merge_does_not_merge_other_families_lines_or_files():
    o = hit("PLSQL-AUTHZ-003")
    for other in (hit("TSQL-INJ-001"), hit("TSQL-AUTHZ-002", line=2), hit("TSQL-AUTHZ-002", file="g.sql")):
        (kept,) = engine.merge_by_family([o], [other])
        assert kept.rule.id == "PLSQL-AUTHZ-003" and kept.also_matched == []
        assert engine.merge_by_family([other], [o])[0].also_matched == []


def test_merge_keeps_every_id_including_those_already_folded():
    o = hit("PLSQL-AUTHZ-003", also=["PLSQL-EXC-003"])
    t = hit("TSQL-AUTHZ-002", also=["TSQL-EXC-001", "TSQL-CFG-001"])
    (kept,) = engine.merge_by_family([o], [t])
    assert kept.also_matched == ["PLSQL-EXC-003", "TSQL-AUTHZ-002", "TSQL-EXC-001", "TSQL-CFG-001"]
    assert o.also_matched == ["PLSQL-EXC-003"] and t.also_matched == ["TSQL-EXC-001", "TSQL-CFG-001"]   # inputs untouched
    assert kept is not o
    assert kept.title.endswith("[also matched: PLSQL-EXC-003, TSQL-AUTHZ-002, TSQL-EXC-001, TSQL-CFG-001]")


def test_merge_with_nothing_on_the_other_side_returns_the_hits_as_they_are():
    hs = [hit("PLSQL-AUTHZ-003"), hit("PLSQL-INJ-001", line=3)]
    assert engine.merge_by_family(hs, []) == hs
    assert engine.merge_by_family([], hs) == []


def test_merge_random_never_loses_an_id_and_reports_each_group_once():
    rng = random.Random(11)
    o_ids = [("PLSQL-AUTHZ-003", "AUTHZ"), ("PLSQL-INJ-001", "INJ"), ("PLSQL-EXC-003", "EXC")]
    t_ids = [("TSQL-AUTHZ-002", "AUTHZ"), ("TSQL-INJ-001", "INJ"), ("TSQL-EXC-001", "EXC")]
    sevs = ["HIGH", "MEDIUM", "LOW"]
    for _ in range(300):
        def make(ids):
            seen, out = set(), []
            for _ in range(rng.randint(0, 6)):
                rid, fam = rng.choice(ids)
                file, line = rng.choice(["a", "b"]), rng.randint(1, 3)
                if (fam, file, line) in seen:       # one hit per family and line on each side, as dedup leaves it
                    continue
                seen.add((fam, file, line))
                out.append((hit(rid, rng.choice(sevs), file + ".sql", line), fam))
            return out
        mine, other = make(o_ids), make(t_ids)
        a = engine.merge_by_family([h for h, _ in mine], [h for h, _ in other])
        b = engine.merge_by_family([h for h, _ in other], [h for h, _ in mine])
        # expectation from how the data was built
        groups: dict = {}
        for h, fam in mine + other:
            groups.setdefault((fam, h.file, h.line_no), []).append(h)
        reported = {(h.rule.id, h.file, h.line_no): h for h in a + b}
        assert len(reported) == len(a) + len(b)
        for (fam, file, line), hs in groups.items():
            winners = [h for h in a + b if h.file == file and h.line_no == line and h.rule.id.split("-")[1] == fam]
            assert len(winners) == 1, (fam, file, line)
            top = min(engine.SEV_ORDER[h.rule.severity] for h in hs)
            (win,) = winners
            assert engine.SEV_ORDER[win.rule.severity] == top
            if len(hs) == 2 and len({engine.SEV_ORDER[h.rule.severity] for h in hs}) == 1:
                assert win.rule.id.startswith("PLSQL-")
            assert {win.rule.id, *win.also_matched} == {h.rule.id for h in hs}


# -- no scan reuse across runs ------------------------------------------------------------------
def _key(fs):
    return sorted((f.file, f.line, f.check_id) for f in fs)


def test_absolute_then_relative_path_gives_the_same_findings(tmp_path, monkeypatch):
    import os
    from pathlib import Path
    repo = tmp_path / "repo"
    w(repo, "p.sql", INJ)
    w(repo, "pkg.pkb", ORA_INJ)
    w(repo, "grants.sql", PUBLIC)
    dialect.classify_project.cache_clear()
    first = [f for r in enumerate_target(repo) if r.language == "sql" for f in r.findings]
    monkeypatch.chdir(tmp_path)      # restored by monkeypatch
    again = [f for r in enumerate_target(Path("repo")) if r.language == "sql" for f in r.findings]
    assert first and _key(first) == _key(again)
    assert os.getcwd() == str(tmp_path)


def test_a_changed_file_is_scanned_again_in_the_next_run(tmp_path):
    w(tmp_path, "p.sql", INJ)
    before = findings(tmp_path)
    assert any(f.check_id == "TSQL-INJ-001" for f in before)
    w(tmp_path, "p.sql", proc("  SELECT 1;\n"))
    dialect.classify_project.cache_clear()
    after = [f for r in enumerate_target(tmp_path) if r.language == "sql" for f in r.findings]
    assert not any(f.check_id == "TSQL-INJ-001" for f in after)


def test_rule_results_are_not_kept_between_runs_even_with_classification_cached(tmp_path):
    w(tmp_path, "p.sql", INJ)
    dialect.classify_project.cache_clear()
    first = [f for r in enumerate_target(tmp_path) if r.language == "sql" for f in r.findings]
    w(tmp_path, "p.sql", proc("  SELECT 1;\n"))     # classification stays cached; the scan must not
    second = [f for r in enumerate_target(tmp_path) if r.language == "sql" for f in r.findings]
    assert first and not any(f.check_id == "TSQL-INJ-001" for f in second)


def test_combined_report_lists_one_finding_per_file_line_and_family(tmp_path):
    w(tmp_path, "pkg.pkb", ORA_INJ)
    w(tmp_path, "p.sql", INJ)
    w(tmp_path, "grants.sql", PUBLIC)
    fs = findings(tmp_path)
    shared = [f for f in fs if f.file == "grants.sql"]
    assert len(shared) == 1
    assert "also matched: TSQL-AUTHZ-002" in shared[0].title and shared[0].check_id == "PLSQL-AUTHZ-003"
