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
