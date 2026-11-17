import re
from pathlib import Path
from checks.sqlcode import engine, plsql_rules
from checks.sqlcode.dialect import PLSQL


def test_scan_files_returns_outcome_with_hits(tmp_path):
    p = tmp_path / "p.prc"
    p.write_text("CREATE OR REPLACE PROCEDURE p AUTHID CURRENT_USER IS\nBEGIN\n"
                 "  EXECUTE IMMEDIATE 'DELETE FROM t WHERE c = ''' || x || '''';\n"
                 "EXCEPTION WHEN OTHERS THEN RAISE;\nEND;\n", encoding="utf-8")
    out = engine.scan_files([p], plsql_rules.RULES, PLSQL)
    assert isinstance(out, engine.ScanOutcome)
    assert any(h.rule.id == "PLSQL-INJ-001" for h in out.hits)
    assert out.degraded_files == []


def test_post_checks_take_project_facts():
    import inspect
    for fn in engine.POST_CHECKS.values():
        assert list(inspect.signature(fn).parameters) == ["match", "line_idx", "view", "facts"]


def test_old_module_is_gone():
    assert not (Path(engine.__file__).parent.parent / "plsql.py").exists()


def test_every_oracle_rule_id_is_prefixed():
    ids = [r.id for r in plsql_rules.RULES]
    assert len(ids) == 34 and len(set(ids)) == 34
    assert all(re.fullmatch(r"PLSQL-[A-Z]+-\d{3}", i) for i in ids), ids
