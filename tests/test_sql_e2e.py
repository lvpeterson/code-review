"""End-to-end: enumerate_target over a small invented repo (Oracle package, T-SQL procedure, DBA script,
ORDS install script, a PL/pgSQL file and two safe files).

The expected list below was worked out from the rules, file by file (see the comment before each group),
not copied from a run."""
from pathlib import Path

import pytest

from checks.sqlcode import dialect
from enumerator import enumerate_target

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "sql"


@pytest.fixture(scope="module")
def results():
    dialect.classify_project.cache_clear()
    out = enumerate_target(FIXTURE)
    dialect.classify_project.cache_clear()
    return out


def rel(f):
    return Path(f.file).as_posix()   # findings carry paths relative to the scanned target


EXPECTED = sorted([
    # oracle/orders_pkg.pkb: EXECUTE IMMEDIATE with a || operand (line 5), WHEN OTHERS THEN NULL (line 7).
    ("PLSQL-INJ-001", "oracle/orders_pkg.pkb", 5, "CONFIRM"),
    ("PLSQL-EXC-001", "oracle/orders_pkg.pkb", 7, "CONFIRM"),
    # tsql/usp_search.sql: EXEC('...' + @term) (line 5), xp_cmdshell (line 6).
    ("TSQL-INJ-001", "tsql/usp_search.sql", 5, "CONFIRM"),
    ("TSQL-CMD-001", "tsql/usp_search.sql", 6, "CONFIRM"),
    # dba/audit_setup.sql: GRANT TO PUBLIC, a * ANY grant, NOAUDIT.
    ("PLSQL-AUTHZ-003", "dba/audit_setup.sql", 2, "CONFIRM"),
    ("PLSQL-AUTHZ-004", "dba/audit_setup.sql", 3, "CONFIRM"),
    ("PLSQL-LOG-001", "dba/audit_setup.sql", 4, "CONFIRM"),
    # pg/refresh.sql: no analyzer for PL/pgSQL, but in a repo with both dialects an unmarked file is scanned
    # by both rule sets (documented); a function with no EXCEPTION section gets PLSQL-EXC-003. It is also
    # listed in SQL-COV-001.
    ("PLSQL-EXC-003", "pg/refresh.sql", 1, "REVIEW"),
    ("SQL-COV-001", "pg/refresh.sql", 1, "REVIEW"),
    # ords/install_ords.sql
    ("ORDS-AUTHZ-001", "ords/install_ords.sql", 5, "REVIEW"),     # :id in WHERE, no caller identity
    ("PLSQL-DATA-001", "ords/install_ords.sql", 10, "REVIEW"),    # SELECT * in the handler source
    ("PLSQL-INJ-001", "ords/install_ords.sql", 18, "CONFIRM"),    # embedded, reported once, on the real line
    ("ORDS-AUTH-001", "ords/install_ords.sql", 26, "CONFIRM"),    # /sales/orders: privileges exist, none covers
    ("ORDS-RES-001", "ords/install_ords.sql", 26, "CONFIRM"),     # items_per_page => 0 on a collection feed
    ("PLSQL-DATA-001", "ords/install_ords.sql", 32, "REVIEW"),
    ("ORDS-AUTH-001", "ords/install_ords.sql", 33, "REVIEW"),     # dynamic pattern: may be covered, unknown
    ("ORDS-CFG-001", "ords/install_ords.sql", 39, "CONFIRM"),     # ENABLE_SCHEMA, auto-REST auth off
    ("ORDS-EXPOSE-001", "ords/install_ords.sql", 40, "REVIEW"),   # ENABLE_OBJECT on a table
])


def test_frameworks(results):
    assert sorted(r.framework for r in results) == ["ords", "plsql", "tsql", "unsupported"]
    assert {r.language for r in results} == {"sql"}


def test_findings_exact_and_once(results):
    got = sorted((f.check_id, rel(f), f.line, f.confidence) for r in results for f in r.findings)
    assert got == EXPECTED


def test_safe_files_have_no_findings(results):
    files = {rel(f) for r in results for f in r.findings if f.file}
    assert not [x for x in files if x.startswith("safe/")]


def test_ords_routes_are_api_surface(results):
    ords = next(r for r in results if r.framework == "ords")
    assert sorted(r.path for r in ords.routes) == ["/hr/employees/:id", "/hr/search", "/sales/<dynamic>", "/sales/orders"]
    assert all(r.meta["api_surface"] is True for r in ords.routes)
    assert all(r.routes == [] for r in results if r.framework != "ords")


def test_embedded_and_rule_findings_carry_their_route(results):
    ords = next(r for r in results if r.framework == "ords")
    by = {(f.check_id, f.line): f for f in ords.findings}
    assert by[("PLSQL-INJ-001", 18)].route.path == "/hr/search"
    assert by[("ORDS-RES-001", 26)].route.path == "/sales/orders"
    assert by[("ORDS-CFG-001", 39)].route is None
    assert any("dynamic" in n for n in ords.notes)


def test_coverage_finding_names_the_pgsql_file(results):
    cov = [f for r in results for f in r.findings if f.check_id == "SQL-COV-001"]
    assert len(cov) == 1 and "PL/pgSQL" in cov[0].title + (cov[0].description or "")
