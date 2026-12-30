import dataclasses
import pytest
from checks.sqlcode import plsql_rules
from checks.sqlcode.dialect import classify_project
from core.owasp_web import RULES

@pytest.fixture(autouse=True)
def _clear():
    classify_project.cache_clear(); yield; classify_project.cache_clear()

def unit(body: str) -> str:
    """A clean Oracle procedure (AUTHID set, handler re-raises) around `body`."""
    return ("CREATE OR REPLACE PROCEDURE p(p_in VARCHAR2) AUTHID CURRENT_USER IS\n"
            "  v VARCHAR2(4000);\n  v_resp VARCHAR2(32767);\nBEGIN\n" + body +
            "EXCEPTION\n  WHEN OTHERS THEN RAISE;\nEND;\n")

def hits(tmp_path, text, name="x.sql"):
    (tmp_path / "anchor.pkb").write_text("CREATE PACKAGE BODY a AS END;\n", encoding="utf-8")
    (tmp_path / name).write_text(text, encoding="utf-8")
    return [h for h in plsql_rules.scan_project(tmp_path) if h.file.endswith(name)]

def ids(tmp_path, text, name="x.sql"):
    out = set()
    for h in hits(tmp_path, text, name):
        out.add(h.rule.id); out.update(h.also_matched)
    return out

EXPECTED_MAPPINGS: dict[str, tuple] = {
    **{f"PLSQL-INJ-00{n}": ("A05", "A03", "API8", "api_surface") for n in range(1, 7)},
    **{f"PLSQL-AUTHZ-00{n}": ("A01", "A01", "API5", "api_surface") for n in range(1, 6)},
    **{f"PLSQL-CRED-00{n}": ("A07", "A07", "API2", "api_surface") for n in range(1, 4)},
    "PLSQL-NET-001": ("A01", "A10", "API7", "always"),
    "PLSQL-DATA-001": ("A06", "A04", "API3", "api_surface"),
    "PLSQL-EXC-004": ("A10", "A05", "API8", "api_surface"),
    "PLSQL-AUTHZ-006": ("A01", "A01", "API1", "api_surface"),
    "PLSQL-CRED-004": ("A07", "A07", "API2", "api_surface"),
    **{f"PLSQL-CFG-00{n}": ("A02", "A05", "API8", "api_surface") for n in range(1, 4)},
    "PLSQL-SC-001": ("A03", "A08", None, "api_surface"),
    "PLSQL-SC-002": ("A03", "A08", None, "api_surface"),
    "PLSQL-SC-003": ("A03", "A06", "API9", "always"),
    **{f"PLSQL-INT-00{n}": ("A08", "A08", None, "api_surface") for n in range(1, 5)},
    **{f"PLSQL-LOG-00{n}": ("A09", "A09", None, "api_surface") for n in range(1, 6)},
    "PLSQL-CONSUME-001": ("A08", "A08", "API10", "always"),
}

def test_expected_mappings():
    for rid, want in EXPECTED_MAPPINGS.items():
        assert RULES[rid] == want, rid

CASES: list[tuple[str, str, bool]] = [    # (rule id, file text, should fire), filled task by task
    ("PLSQL-EXC-004", unit("  HTP.P('Error: ' || SQLERRM);\n"), True),
    ("PLSQL-EXC-004", "CREATE OR REPLACE FUNCTION f RETURN VARCHAR2 AUTHID CURRENT_USER IS\nBEGIN\n  RETURN 1;\nEXCEPTION WHEN OTHERS THEN RETURN SQLERRM;\nEND;\n", True),
    ("PLSQL-EXC-004", "CREATE OR REPLACE PROCEDURE p(o_err OUT VARCHAR2) AUTHID CURRENT_USER IS\nBEGIN\n  NULL;\nEXCEPTION WHEN OTHERS THEN o_err := SQLERRM;\nEND;\n", True),
    ("PLSQL-EXC-004", unit("  log_error(SQLERRM);\n"), False),
    ("PLSQL-EXC-004", "CREATE OR REPLACE PROCEDURE p(i_x IN VARCHAR2) AUTHID CURRENT_USER IS\n  v_msg VARCHAR2(400);\nBEGIN\n  NULL;\nEXCEPTION WHEN OTHERS THEN v_msg := SQLERRM; RAISE;\nEND;\n", False),
    ("PLSQL-AUTHZ-006", "BEGIN\n  DBMS_RLS.DROP_POLICY('HR', 'EMP', 'EMP_POL');\nEND;\n/\n", True),
    ("PLSQL-AUTHZ-006", "BEGIN\n  DBMS_RLS.ENABLE_POLICY('HR', 'EMP', 'EMP_POL', FALSE);\nEND;\n/\n", True),
    ("PLSQL-AUTHZ-006", "BEGIN\n  DBMS_RLS.ENABLE_POLICY('HR', 'EMP', 'EMP_POL', TRUE);\nEND;\n/\n", False),
    ("PLSQL-CRED-004", "CREATE PROFILE app LIMIT\n  FAILED_LOGIN_ATTEMPTS UNLIMITED\n  PASSWORD_LIFE_TIME 90;\n", True),
    ("PLSQL-CRED-004", "ALTER PROFILE DEFAULT LIMIT PASSWORD_VERIFY_FUNCTION NULL;\n", True),
    ("PLSQL-CRED-004", "CREATE PROFILE app LIMIT FAILED_LOGIN_ATTEMPTS 5 PASSWORD_LIFE_TIME 90;\n", False),
    ("PLSQL-CRED-004", "-- FAILED_LOGIN_ATTEMPTS UNLIMITED was the old setting\nSELECT 1 FROM dual;\n", False),
    ("PLSQL-CRED-004", "SELECT 'a;b' FROM d; CREATE PROFILE p LIMIT FAILED_LOGIN_ATTEMPTS UNLIMITED;\n", True),
    ("PLSQL-CRED-004", "CREATE PROFILE p LIMIT SESSIONS_PER_USER 2; SELECT 1 FROM dual; -- FAILED_LOGIN_ATTEMPTS UNLIMITED\n", False),
    ("PLSQL-AUTHZ-006", "COMMIT; DBMS_RLS.ENABLE_POLICY('HR','EMP','P', FALSE);\n", True),
    ("PLSQL-EXC-004", "CREATE OR REPLACE PROCEDURE p(o OUT VARCHAR2) AUTHID CURRENT_USER IS\n  g rec_t;\nBEGIN\n  NULL;\nEXCEPTION WHEN OTHERS THEN g.o := SQLERRM; RAISE;\nEND;\n", False),
    ("PLSQL-CFG-001", "BEGIN\n  DBMS_NETWORK_ACL_ADMIN.APPEND_HOST_ACE(\n    host => '*',\n    ace  => xs$ace_type(privilege_list => xs$name_list('connect'), principal_name => 'APP', principal_type => xs_acl.ptype_db));\nEND;\n/\n", True),
    ("PLSQL-CFG-001", "BEGIN\n  DBMS_NETWORK_ACL_ADMIN.APPEND_HOST_ACE(host => 'api.example.com', ace => a);\nEND;\n/\n", False),
    ("PLSQL-CFG-001", "BEGIN\n  DBMS_NETWORK_ACL_ADMIN.ASSIGN_ACL('a.xml', '*');\nEND;\n/\n", True),
    ("PLSQL-CFG-002", "ALTER SYSTEM SET remote_os_authent = TRUE SCOPE = SPFILE;\n", True),
    ("PLSQL-CFG-002", unit("  EXECUTE IMMEDIATE 'ALTER SYSTEM SET sec_case_sensitive_logon = FALSE';\n"), True),
    ("PLSQL-CFG-002", "ALTER SYSTEM SET remote_os_authent = FALSE SCOPE = SPFILE;\n", False),
    ("PLSQL-CFG-002", "ALTER SYSTEM SET processes = 300 SCOPE = SPFILE;\n", False),
    ("PLSQL-CFG-003", "ALTER USER scott ACCOUNT UNLOCK;\n", True),
    ("PLSQL-CFG-003", "ALTER USER app_owner ACCOUNT UNLOCK;\n", False),
    ("PLSQL-CFG-003", "ALTER USER scott ACCOUNT LOCK;\n", False),
    ("PLSQL-SC-001", "CREATE OR REPLACE LIBRARY ext_lib AS '/opt/app/lib/libext.so';\n/\n", True),
    ("PLSQL-SC-001", "-- CREATE LIBRARY was removed\nSELECT 1 FROM dual;\n", False),
    ("PLSQL-SC-002", "CREATE OR REPLACE AND RESOLVE JAVA CLASS\n  USING BFILE (java_dir, 'Helper.class');\n/\n", True),
    ("PLSQL-SC-002", unit("  DBMS_JAVA.LOADJAVA('-resolve /tmp/x.jar');\n"), True),
    ("PLSQL-SC-002", "CREATE OR REPLACE AND COMPILE JAVA SOURCE NAMED \"Hello\" AS\npublic class Hello { }\n/\n", False),
    ("PLSQL-SC-003", unit("  DBMS_JOB.SUBMIT(v_job, 'p;', SYSDATE, 'SYSDATE+1');\n"), True),
    ("PLSQL-SC-003", unit("  DBMS_SCHEDULER.CREATE_JOB(job_name => 'J', job_type => 'PLSQL_BLOCK', job_action => 'p;');\n"), False),
    ("PLSQL-INT-001", "CREATE OR REPLACE PACKAGE BODY secret_pkg wrapped\na000000\nb2\nabcd\n/\n", True),
    ("PLSQL-INT-001", "CREATE OR REPLACE PACKAGE BODY p AS\n  -- the old version was wrapped\nEND;\n/\n", False),
    ("PLSQL-INT-002", unit("  DBMS_DDL.CREATE_WRAPPED(v);\n"), True),
    ("PLSQL-INT-003", unit("  EXECUTE IMMEDIATE 'CREATE OR REPLACE PROCEDURE ' || p_in || ' AS BEGIN NULL; END;';\n"), True),
    ("PLSQL-INT-003", unit("  EXECUTE IMMEDIATE 'CREATE OR REPLACE VIEW v AS SELECT 1 x FROM dual';\n"), False),
    ("PLSQL-INT-003", unit("  EXECUTE IMMEDIATE 'CREATE OR REPLACE PROCEDURE fixed AS BEGIN NULL; END;';\n"), False),
    ("PLSQL-INT-004", "ALTER TRIGGER audit_emp DISABLE;\n", True),
    ("PLSQL-INT-004", unit("  EXECUTE IMMEDIATE 'ALTER TABLE emp DISABLE CONSTRAINT emp_fk';\n"), True),
    ("PLSQL-INT-004", "ALTER TRIGGER audit_emp ENABLE;\n", False),
    ("PLSQL-LOG-001", "NOAUDIT SELECT ON hr.emp;\n", True),
    ("PLSQL-LOG-001", "ALTER SYSTEM SET audit_trail = NONE SCOPE = SPFILE;\n", True),
    ("PLSQL-LOG-001", unit("  EXECUTE IMMEDIATE 'NOAUDIT ALL';\n"), True),
    ("PLSQL-LOG-001", "ALTER SYSTEM SET audit_trail = DB, EXTENDED SCOPE = SPFILE;\n", False),
    ("PLSQL-LOG-002", "DELETE FROM sys.aud$ WHERE ntimestamp# < SYSDATE - 1;\n", True),
    ("PLSQL-LOG-002", "TRUNCATE TABLE fga_log$;\n", True),
    ("PLSQL-LOG-002", "DELETE FROM app_audit WHERE created < SYSDATE - 365;\n", False),
    ("PLSQL-LOG-003", "BEGIN\n  DBMS_FGA.DROP_POLICY('HR', 'EMP', 'SAL_POL');\nEND;\n/\n", True),
    ("PLSQL-LOG-004", unit("  DBMS_OUTPUT.PUT_LINE('pw=' || p_password);\n"), True),
    ("PLSQL-LOG-004", unit("  INSERT INTO app_log (msg) VALUES ('token ' || v_api_token);\n"), True),
    ("PLSQL-LOG-004", unit("  DBMS_OUTPUT.PUT_LINE('Password reset sent');\n"), False),
    ("PLSQL-LOG-004", unit("  INSERT INTO orders (pwd_hash) VALUES (v_hash);\n"), False),
    ("PLSQL-CONSUME-001", unit("  UTL_HTTP.READ_TEXT(resp, v_resp);\n  EXECUTE IMMEDIATE 'INSERT INTO t VALUES (''' || v_resp || ''')';\n"), True),
    ("PLSQL-CONSUME-001", unit("  v_resp := APEX_WEB_SERVICE.MAKE_REST_REQUEST(p_url => u, p_http_method => 'GET');\n  HTP.P(v_resp);\n"), True),
    ("PLSQL-CONSUME-001", unit("  UTL_HTTP.READ_TEXT(resp, v_resp);\n  IF REGEXP_LIKE(v_resp, '^[0-9]+$') THEN\n    INSERT INTO t (n) VALUES (v_resp);\n  END IF;\n"), False),
    ("PLSQL-CONSUME-001", unit("  UTL_HTTP.READ_TEXT(resp, v_resp);\n  DBMS_OUTPUT.PUT_LINE(LENGTH(v_resp));\n"), False),
    ("PLSQL-CONSUME-001", unit("  UTL_HTTP.READ_TEXT(resp, v_resp);\n  EXECUTE IMMEDIATE 'DELETE FROM t WHERE id = ' || v_resp2;\n"), False),
    ("PLSQL-LOG-005", "BEGIN\n  DBMS_AUDIT_MGMT.CLEAN_AUDIT_TRAIL(audit_trail_type => DBMS_AUDIT_MGMT.AUDIT_TRAIL_UNIFIED);\nEND;\n/\n", True),
    ("PLSQL-CFG-002", unit("  DBMS_OUTPUT.PUT_LINE('ALTER SYSTEM SET remote_os_authent = TRUE');\n"), False),
    ("PLSQL-INT-004", unit("  v := 'Do not ALTER TABLE emp DISABLE CONSTRAINT fk';\n"), False),
    ("PLSQL-INT-001", "CREATE TABLE t (wrapped NUMBER);\n", False),
    ("PLSQL-CFG-002", unit("  v := 'ALTER SYSTEM SET remote_os_authent = TRUE'; EXECUTE IMMEDIATE v;\n"), True),
    ("PLSQL-INT-004", unit("  v := 'ALTER TRIGGER t DISABLE'; EXECUTE IMMEDIATE v;\n"), True),
    ("PLSQL-LOG-001", unit("  v := 'NOAUDIT ALL'; EXECUTE IMMEDIATE v;\n"), True),
    ("PLSQL-LOG-002", unit("  v := 'DELETE FROM sys.aud$'; EXECUTE IMMEDIATE v;\n"), True),
    ("PLSQL-LOG-001", unit("  v := 'NOAUDIT ALL'; DBMS_OUTPUT.PUT_LINE(v);\n"), False),
    ("PLSQL-LOG-004", unit("  INSERT INTO app_log (msg) VALUES (v_pwd_hash);\n"), False),
    ("PLSQL-LOG-004", unit("  INSERT INTO app_log (msg) VALUES (v_selenium_token);\n"), True),
    ("PLSQL-LOG-004", unit("  DBMS_OUTPUT.PUT_LINE(helen_password);\n"), True),
    ("PLSQL-LOG-004", unit("  INSERT INTO app_log (msg) VALUES (v_token_len);\n"), False),
    ("PLSQL-LOG-004", unit("  DBMS_OUTPUT.PUT_LINE(v_password_masked);\n"), False),
    ("PLSQL-LOG-004", unit("  DBMS_OUTPUT.PUT_LINE(v_pwd_hash);\n"), False),
]

@pytest.mark.parametrize("rid,text,fires", CASES)
def test_rule_case(tmp_path, rid, text, fires):
    assert (rid in ids(tmp_path, text)) is fires


def test_dynamic_code_creation_wins_dedup_over_injection(tmp_path):
    (h,) = [h for h in hits(tmp_path, unit("  EXECUTE IMMEDIATE 'CREATE OR REPLACE PROCEDURE ' || p_in || ' AS BEGIN NULL; END;';\n"))
            if h.line_no == 5]
    assert h.rule.id == "PLSQL-INT-003" and "PLSQL-INJ-001" in h.also_matched


def test_noaudit_in_a_message_string_is_not_flagged(tmp_path):
    assert "PLSQL-LOG-001" not in ids(tmp_path, unit("  DBMS_OUTPUT.PUT_LINE('run NOAUDIT later');\n"))


# -- Final-review fixes ---------------------------------------------------------
import time

from checks.sqlcode import engine
from checks.sqlcode.dialect import PLSQL
from enumerator import enumerate_target
from sql_growth import assert_growth


def _timed_scan(tmp_path, text):
    t0 = time.process_time()
    found = ids(tmp_path, text)
    return time.process_time() - t0, found


def _consume_001_text(n):
    return unit("".join(f"  UTL_HTTP.READ_TEXT(r, v{i});\n" for i in range(n))
                + "".join("  INSERT INTO t VALUES (1);\n" for _ in range(n)))


def _consume_001_shared_text(n):
    return unit("".join("  UTL_HTTP.READ_TEXT(r, v_resp);\n" for _ in range(n))
                + "".join("  INSERT INTO t VALUES (v_resp);\n" for _ in range(n)))


@pytest.mark.parametrize("shape", [_consume_001_text, _consume_001_shared_text])
def test_consume_001_many_hits_and_sinks_grow_no_faster_than_the_bound(tmp_path, shape):
    runs = iter(range(1000))

    def scan(text):
        d = tmp_path / f"run{next(runs)}"
        d.mkdir()
        return ids(d, text)
    assert_growth(shape, scan)


def test_consume_001_reads_the_names_once_per_file(tmp_path, monkeypatch):
    # In a unit too long to be matched, every hit gets a window of its own. Reading all the names
    # again for each window made this scan twice as slow.
    reads = []

    class Counting:
        def finditer(self, *args):
            reads.append(len(args))
            return plsql_rules._IDENT_RE.finditer(*args)

    monkeypatch.setattr(plsql_rules, "_CONSUME_SPEC",
                        dataclasses.replace(plsql_rules._CONSUME_SPEC, ident_re=Counting()))
    assert "PLSQL-CONSUME-001" not in ids(tmp_path, _consume_001_text(4000))
    assert len(reads) == 1


@pytest.mark.parametrize("gap,found", [(58, True), (59, True), (60, False)])
def test_consume_001_window_ends_59_lines_after_the_read(tmp_path, gap, found):
    # No enclosing unit: only the 60 lines before the read and the 59 after it count, whatever else the file holds.
    text = ("  INSERT INTO t VALUES (v_resp);\n" + "  NULL;\n" * 200 + "  UTL_HTTP.READ_TEXT(r, v_resp);\n"
            + "  NULL;\n" * (gap - 1) + "  INSERT INTO t VALUES (v_resp);\n" + "  NULL;\n" * 200)
    assert ("PLSQL-CONSUME-001" in ids(tmp_path, text)) is found


@pytest.mark.parametrize("rep", [
    "DBMS_OUTPUT.PUT_LINE(",
    "EXECUTE IMMEDIATE 'a' || ",
    "ALTER SYSTEM SET ",
    "HTP.P(",
])
def test_long_repeated_line_scans_quickly(tmp_path, rep):
    elapsed, _ = _timed_scan(tmp_path, rep * 2000 + "\n")
    assert elapsed < 1, (rep, elapsed)


@pytest.mark.parametrize("rep", [
    "DBMS_OUTPUT.PUT_LINE(", "EXECUTE IMMEDIATE 'a' || ", "ALTER SYSTEM SET ", "HTP.P(",
    "GRANT x ", "UTL_HTTP.GET(", "DBMS_CRYPTO.ENCRYPT(", "EXECUTE IMMEDIATE x FROM ",
])
def test_line_just_under_the_guard_scans_quickly(tmp_path, rep):
    elapsed, _ = _timed_scan(tmp_path, rep * (19000 // len(rep)) + "\n")
    assert elapsed < 2, (rep, elapsed)


def test_over_long_line_marks_the_file_degraded(tmp_path):
    (tmp_path / "anchor.pkb").write_text("CREATE PACKAGE BODY a AS END;\n", encoding="utf-8")
    p = tmp_path / "long.sql"
    p.write_text("SELECT '" + "x" * 30000 + "' FROM dual;\nNOAUDIT ALL;\n", encoding="utf-8")
    out = engine.scan_files([p], plsql_rules.RULES, PLSQL)
    assert str(p) in out.degraded_files
    assert str(p) in out.long_line_files
    # the other lines in the file are still scanned
    assert any(h.rule.id == "PLSQL-LOG-001" for h in out.hits)


def test_over_long_line_gets_an_analyzer_note(tmp_path):
    (tmp_path / "long.sql").write_text(
        "CREATE OR REPLACE PROCEDURE p AUTHID CURRENT_USER IS\nBEGIN\n  v := '" + "x" * 30000
        + "';\nEND;\n", encoding="utf-8")
    (res,) = [r for r in enumerate_target(tmp_path) if r.framework == "plsql"]
    assert any("long.sql" in n and "20000" in n for n in res.notes)


# 3. validator must wrap the variable itself; every sink is evaluated
def test_consume_001_validator_on_another_variable_does_not_suppress(tmp_path):
    t = unit("  UTL_HTTP.READ_TEXT(r, v_resp);\n"
             "  IF REGEXP_LIKE(p_in,'^a') THEN EXECUTE IMMEDIATE 'x '||v_resp; END IF;\n")
    assert "PLSQL-CONSUME-001" in ids(tmp_path, t)


def test_consume_001_raw_second_sink_is_not_masked_by_an_escaped_first(tmp_path):
    t = unit("  UTL_HTTP.READ_TEXT(r, v_resp);\n  HTP.P(HTF.ESCAPE_SC(v_resp));\n"
             "  INSERT INTO t VALUES (v_resp);\n")
    assert "PLSQL-CONSUME-001" in ids(tmp_path, t)


def test_consume_001_escaped_only_sink_still_suppressed(tmp_path):
    t = unit("  UTL_HTTP.READ_TEXT(r, v_resp);\n  HTP.P(HTF.ESCAPE_SC(v_resp));\n")
    assert "PLSQL-CONSUME-001" not in ids(tmp_path, t)


def test_consume_001_validator_around_the_variable_still_suppresses(tmp_path):
    t = unit("  UTL_HTTP.READ_TEXT(r, v_resp);\n"
             "  IF REGEXP_LIKE(v_resp,'^a') THEN EXECUTE IMMEDIATE 'x '||v_resp; END IF;\n")
    assert "PLSQL-CONSUME-001" not in ids(tmp_path, t)


# 4. multi-line statements on the CONFIRM rules
@pytest.mark.parametrize("rid,text", [
    ("PLSQL-CFG-002", "ALTER SYSTEM SET\n  remote_os_authent = TRUE;\n"),
    ("PLSQL-CFG-003", "ALTER USER scott\n  ACCOUNT UNLOCK;\n"),
    ("PLSQL-INT-003", unit("  EXECUTE IMMEDIATE\n    'CREATE OR REPLACE PROCEDURE ' || p_in || ' AS BEGIN NULL; END;';\n")),
    ("PLSQL-SC-001", "CREATE OR REPLACE LIBRARY x\n  AS '/opt/x.so';\n"),
    ("PLSQL-LOG-001", "NOAUDIT\n  SELECT ON hr.emp;\n"),
    ("PLSQL-LOG-001", "ALTER SYSTEM SET\n  audit_trail = NONE SCOPE = SPFILE;\n"),
])
def test_multi_line_statement_fires(tmp_path, rid, text):
    assert rid in ids(tmp_path, text)


def test_multi_line_hit_is_reported_at_the_statement_start_line(tmp_path):
    hs = [h for h in hits(tmp_path, "COMMIT;\n\nALTER SYSTEM SET\n  remote_os_authent = TRUE;\n")
          if h.rule.id == "PLSQL-CFG-002"]
    assert [h.line_no for h in hs] == [3]


def test_multi_line_statement_gives_one_hit(tmp_path):
    hs = [h for h in hits(tmp_path, "NOAUDIT\n  SELECT ON hr.emp,\n  UPDATE ON hr.emp;\n")
          if h.rule.id == "PLSQL-LOG-001"]
    assert len(hs) == 1


def test_two_multi_line_statements_each_fire(tmp_path):
    hs = [h for h in hits(tmp_path, "NOAUDIT\n  ALL;\nNOAUDIT\n  SELECT ON t;\n") if h.rule.id == "PLSQL-LOG-001"]
    assert [h.line_no for h in hs] == [1, 3]


def test_multi_line_safe_statements_stay_clean(tmp_path):
    t = ("ALTER SYSTEM SET\n  remote_os_authent = FALSE;\nALTER USER app_owner\n  ACCOUNT UNLOCK;\n"
         "EXECUTE IMMEDIATE\n 'CREATE OR REPLACE VIEW v AS SELECT 1 x FROM dual';\n")
    got = ids(tmp_path, unit(t))
    assert not got & {"PLSQL-CFG-002", "PLSQL-CFG-003", "PLSQL-INT-003"}


# 5. PLSQL-LOG-002 forms
@pytest.mark.parametrize("stmt", [
    "DELETE sys.aud$;", 'DELETE FROM "SYS"."AUD$";', "DELETE FROM sys.aud$ WHERE 1=1;",
    'TRUNCATE TABLE "SYS"."FGA_LOG$";', 'DELETE "SYS"."AUD$";',
])
def test_log_002_delete_forms(tmp_path, stmt):
    assert "PLSQL-LOG-002" in ids(tmp_path, stmt + "\n")


def test_log_002_other_table_still_clean(tmp_path):
    assert "PLSQL-LOG-002" not in ids(tmp_path, "DELETE FROM app_audit;\nDELETE aud$x;\n")


# 7. log-table segments
@pytest.mark.parametrize("stmt,fires", [
    ("INSERT INTO user_logins (t) VALUES (v_token);", False),
    ("INSERT INTO catalog_items (n) VALUES (p_token);", False),
    ("INSERT INTO app_log (t) VALUES (v_token);", True),
    ("INSERT INTO audit_trail (t) VALUES (v_token);", True),
    ("INSERT INTO app.error_logs (t) VALUES (v_token);", True),
    ('INSERT INTO "TRACE" (t) VALUES (v_token);', True),
])
def test_log_004_table_name_segments(tmp_path, stmt, fires):
    assert ("PLSQL-LOG-004" in ids(tmp_path, unit("  " + stmt + "\n"))) is fires


# 8. INT-004 forms
@pytest.mark.parametrize("stmt", [
    "ALTER TABLE x MODIFY CONSTRAINT c DISABLE;",
    "ALTER TABLE x DISABLE PRIMARY KEY;",
    "ALTER TABLE x DISABLE UNIQUE (a, b);",
    "ALTER TABLE x DISABLE ALL TRIGGERS;",
])
def test_int_004_more_forms(tmp_path, stmt):
    assert "PLSQL-INT-004" in ids(tmp_path, stmt + "\n")


def test_int_004_modify_enable_is_clean(tmp_path):
    assert "PLSQL-INT-004" not in ids(tmp_path, "ALTER TABLE x MODIFY CONSTRAINT c ENABLE;\n")


# 9. wrapped header primary hit
def test_wrapped_header_primary_hit_is_int_001(tmp_path):
    hs = hits(tmp_path, "CREATE OR REPLACE PROCEDURE secret_p wrapped\na000000\nb2\nabcd\n/\n")
    first = [h for h in hs if h.line_no == 1]
    assert first and first[0].rule.id == "PLSQL-INT-001"


# 10. rule table
SPEC = {
    "PLSQL-EXC-004": ("MEDIUM", "CONFIRM"), "PLSQL-AUTHZ-006": ("HIGH", "REVIEW"),
    "PLSQL-CRED-004": ("MEDIUM", "CONFIRM"), "PLSQL-CFG-001": ("HIGH", "CONFIRM"),
    "PLSQL-CFG-002": ("HIGH", "CONFIRM"), "PLSQL-CFG-003": ("MEDIUM", "CONFIRM"),
    "PLSQL-SC-001": ("HIGH", "REVIEW"), "PLSQL-SC-002": ("MEDIUM", "REVIEW"),
    "PLSQL-SC-003": ("MEDIUM", "CONFIRM"), "PLSQL-INT-001": ("MEDIUM", "REVIEW"),
    "PLSQL-INT-002": ("HIGH", "REVIEW"), "PLSQL-INT-003": ("HIGH", "CONFIRM"),
    "PLSQL-INT-004": ("MEDIUM", "REVIEW"), "PLSQL-LOG-001": ("HIGH", "CONFIRM"),
    "PLSQL-LOG-002": ("HIGH", "CONFIRM"), "PLSQL-LOG-003": ("MEDIUM", "REVIEW"),
    "PLSQL-LOG-004": ("MEDIUM", "CONFIRM"), "PLSQL-LOG-005": ("HIGH", "REVIEW"),
    "PLSQL-CONSUME-001": ("MEDIUM", "REVIEW"),
}


@pytest.mark.parametrize("rid,want", sorted(SPEC.items()))
def test_plan_2_rule_severity_and_confidence(rid, want):
    (rule,) = [r for r in plsql_rules.RULES if r.id == rid]
    assert (rule.severity, rule.confidence) == want


def test_consume_001_guard_in_a_different_branch_still_suppresses(tmp_path):
    # documented limit (README "Guard dominance"): no dominance check
    t = unit("  UTL_HTTP.READ_TEXT(r, v_resp);\n"
             "  IF REGEXP_LIKE(v_resp, '^a') THEN NULL; ELSE EXECUTE IMMEDIATE 'x' || v_resp; END IF;\n")
    assert "PLSQL-CONSUME-001" not in ids(tmp_path, t)
