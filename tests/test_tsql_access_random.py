"""Random tests of the access control and credential rules. Every statement is built from pieces whose kind is
known, and the expected result is worked out from how it was built (never from the scanner): a principal list
with or without public or guest, a role that is or is not privileged, a REVERT that is real or only text, a
value that is a secret, empty, a placeholder or unknown. Each rule is scanned alone (so that its own
confidence shows) over one file of many statements, and the hits are matched to the statements by line.
The seeds are fixed, so a failure can be repeated."""
from __future__ import annotations

import random
import re

import pytest

from checks.sqlcode import engine, tsql_rules
from checks.sqlcode.tsql_dialect import TSQL
from tsql_cases import is_cut, rule_by_id

CONFIRM, REVIEW = "CONFIRM", "REVIEW"


def scan_blocks(tmp_path, rid, blocks, others=None):
    """`blocks` is a list of (text, expected) with expected None, CONFIRM or REVIEW. The file is the blocks, each
    followed by a GO line. Returns the list of (block number, expected, got) where got is the confidence of the
    hit whose line is inside the block (None for no hit); a block with two hits is reported."""
    text = ""
    spans = []
    for block, _exp in blocks:
        first = text.count("\n") + 1
        text += block if block.endswith("\n") else block + "\n"
        spans.append((first, text.count("\n")))
        text += "GO\n"
    paths = []
    for stem, t in {"x": text, **(others or {})}.items():
        p = tmp_path / f"{stem}.sql"
        p.write_text(t, encoding="utf-8")
        paths.append(p)
    out = engine.scan_files(paths, [rule_by_id(rid)], TSQL, tsql_rules.build_facts)
    mine = [h for h in out.hits if h.file.endswith("x.sql")]
    result = []
    for n, ((lo, hi), (_t, exp)) in enumerate(zip(spans, blocks)):
        inside = [h for h in mine if lo <= h.line_no <= hi]
        assert len(inside) <= 1, (rid, blocks[n][0])
        result.append((n, exp, inside[0].confidence if inside else None))
    # nothing outside the blocks (the GO lines) may be reported
    assert len(mine) == sum(1 for _n, _e, g in result if g is not None)
    return result


def check(tmp_path, rid, blocks, others=None):
    bad = [(blocks[n][0], exp, got) for n, exp, got in scan_blocks(tmp_path, rid, blocks, others) if exp != got]
    assert not bad, bad[:3]


def gap(rng):
    return rng.choice([" ", " ", " ", "\n  ", "\n", " /* c */ ", "\t", " -- c\n", "  "])


def join(rng, words):
    return "".join(w + (gap(rng) if i < len(words) - 1 else "") for i, w in enumerate(words))


def case(rng, word):
    return rng.choice([word, word.upper(), word.lower(), word.title()])


# -- AUTHZ-002 -----------------------------------------------------------------------------------------------
FLAGGED = ["public", "[public]", '"guest"', "PUBLIC", "Guest", "[GUEST]", "[Public]"]
HARMLESS = ["app", "[app user]", "public_reader", "guest2", "[public x]", "dbo", "db_datareader", "[corp\\public]"]
PREFIXES = ["", "", "SELECT 1;\n", "SELECT 1\n", "DENY SELECT ON t TO public;\n", "DENY SELECT ON t TO public\n",
            "REVOKE SELECT ON t FROM guest\n", "GRANT SELECT ON t TO app\n", "lbl:\n", "IF 1 = 1\n", "BEGIN\n",
            "REVOKE GRANT OPTION FOR SELECT ON t FROM public CASCADE\n", "CREATE ROLE public_role;\n"]


def grant_block(rng):
    items = [(rng.choice(FLAGGED), True) if rng.random() < 0.3 else (rng.choice(HARMLESS), False)
             for _ in range(rng.randint(1, 4))]
    perm = rng.choice(["SELECT", "EXECUTE", "SELECT (a, b)", "CONNECT", "VIEW DEFINITION", "SELECT, INSERT"])
    on = rng.choice(["", " ON dbo.t", " ON OBJECT::dbo.[public]", " ON SCHEMA::dbo", " ON public.t"])
    names = (", " if rng.random() < 0.5 else ",\n  ").join(n for n, _f in items)
    tail = rng.choice(["", " WITH GRANT OPTION", " AS public", " AS guest", " WITH GRANT OPTION AS dbo"])
    body = join(rng, [case(rng, "GRANT"), perm + on, case(rng, "TO"), names]) + tail
    return rng.choice(PREFIXES) + body + rng.choice(["", ";", "\n"]), CONFIRM if any(f for _n, f in items) else None


@pytest.mark.parametrize("seed", range(6))
def test_random_grants_to_public_or_guest(tmp_path, seed):
    rng = random.Random(seed)
    check(tmp_path, "TSQL-AUTHZ-002", [grant_block(rng) for _ in range(70)])


# -- AUTHZ-003 -----------------------------------------------------------------------------------------------
PRIVILEGED = ["sysadmin", "securityadmin", "db_owner", "db_securityadmin"]
ORDINARY = ["db_datareader", "dbcreator", "db_owner2", "myrole", "public", "db_ddladmin"]
MEMBERS = ["app", "[CORP\\x]", "db_owner", "sysadmin", "[db_owner]"]
PERMISSIONS = [("CONTROL SERVER", True), ("IMPERSONATE ANY LOGIN", True), ("ALTER ANY LOGIN", True),
               ("SELECT", False), ("VIEW SERVER STATE", False), ("CONNECT SQL", False), ("ALTER ANY USER", False),
               ("IMPERSONATE", False), ("ALTER ANY CREDENTIAL", False)]


def quote(rng, name):
    return rng.choice([f"'{name}'", f"N'{name}'", f"N'{name.upper()}'"])


def proc_name(rng, proc):
    return rng.choice([proc, proc, f"[{proc}]", f"sys.{proc}", f"master.dbo.{proc}", f"[master].[sys].[{proc}]",
                       f"srv.master.dbo.{proc}"])


def role_block(rng):
    kind = rng.choice(["alter", "alter", "drop", "rolemember", "rolemember", "srvrole", "srvrole", "var", "param",
                       "many", "grant", "deny", "swapped"])
    priv = rng.random() < 0.5
    role = rng.choice(PRIVILEGED if priv else ORDINARY)
    role = rng.choice([role, role.upper()])
    member = rng.choice(MEMBERS)
    if kind in ("alter", "drop"):
        verb = "ADD" if kind == "alter" else "DROP"
        r = rng.choice([role, f"[{role}]"])
        head = rng.choice(["ALTER ROLE", "ALTER SERVER ROLE"])
        text = join(rng, [head, r, verb, "MEMBER", member])
        return text, (CONFIRM if priv and kind == "alter" else None)
    if kind in ("rolemember", "srvrole"):
        proc = "sp_addrolemember" if kind == "rolemember" else "sp_addsrvrolemember"
        # the documented order: (role, member) and (login, role)
        a = rng.choice([quote(rng, role), role]) if kind == "rolemember" else quote(rng, member.strip("[]"))
        m = quote(rng, member.strip("[]")) if kind == "rolemember" else rng.choice([quote(rng, role), role])
        if rng.random() < 0.4:
            names = ("@rolename", "@membername") if kind == "rolemember" else ("@loginame", "@rolename")
            args = [f"{names[0]} = {a}", f"{names[1]} = {m}"]
            rng.shuffle(args)
            argtext = ", ".join(args)
        else:
            argtext = f"{a}, {m}"
        call = rng.choice(["EXEC ", "EXECUTE ", "EXEC @rc = ", ""]) + proc_name(rng, proc) + " " + argtext
        return call, (CONFIRM if priv else None)
    if kind == "swapped":
        # (login, role) with a privileged name as the login: nothing is added to that role
        return f"EXEC sp_addsrvrolemember '{role}', 'dbcreator'", None
    if kind == "var":
        decl = rng.choice([f"DECLARE @r SYSNAME = N'{role}';", f"DECLARE @r SYSNAME;\nSET @r = N'{role}';",
                           f"DECLARE @r SYSNAME;\nSELECT @r = '{role}';"])
        use = rng.choice(["EXEC sp_addrolemember @r, 'app'", "EXEC sp_addrolemember @rolename = @r, @membername = 'app'",
                          "ALTER ROLE db_datareader ADD MEMBER app; EXEC sp_addrolemember @r, 'x'"])
        return decl + "\n" + use, (CONFIRM if priv else None)
    if kind == "param":
        return "CREATE PROC p @r SYSNAME AS\nBEGIN\n  EXEC sp_addrolemember @r, 'app';\nEND", REVIEW
    if kind == "many":
        other = rng.choice(PRIVILEGED if rng.random() < 0.5 else ORDINARY)
        any_priv = priv or other in PRIVILEGED
        return (f"DECLARE @r SYSNAME = N'{role}';\nSET @r = N'{other}';\nEXEC sp_addrolemember @r, 'app'",
                REVIEW if any_priv else None)
    # grant / deny with a permission list
    chosen = rng.sample(PERMISSIONS, rng.randint(1, 3))
    head = "GRANT" if kind == "grant" else rng.choice(["DENY", "REVOKE"])
    sep = " TO " if head != "REVOKE" else " FROM "
    perms = join(rng, [", ".join(p for p, _f in chosen)])
    on = " ON LOGIN::sa" if any(p == "IMPERSONATE" for p, _f in chosen) else ""
    return head + " " + perms + on + sep + "app", (CONFIRM if kind == "grant" and any(f for _p, f in chosen) else None)


@pytest.mark.parametrize("seed", range(6))
def test_random_privileged_roles_and_permissions(tmp_path, seed):
    rng = random.Random(100 + seed)
    check(tmp_path, "TSQL-AUTHZ-003", [role_block(rng) for _ in range(70)])


# -- AUTHZ-005: EXECUTE AS and REVERT ---------------------------------------------------------------------
def unit_block(rng):
    """One unit (module or batch): items in order, with the expected result of each EXECUTE AS line. REVERT is
    real, or only text (a string, a comment, a bracketed name), or in another unit."""
    items = []
    for _ in range(rng.randint(1, 6)):
        items.append(rng.choice(["ea", "ea", "ea_nr", "rv", "rv", "fake_str", "fake_comment", "fake_ident", "fill"]))
    lines, expect = [], []
    for it in items:
        if it == "ea":
            lines.append(rng.choice(["EXECUTE AS USER = 'a';", "EXEC AS LOGIN = N'a'", "EXECUTE AS USER = @u WITH COOKIE INTO @c;"]))
        elif it == "ea_nr":
            lines.append(rng.choice(["EXECUTE AS USER = 'a' WITH NO REVERT;", "EXECUTE AS USER = 'a' WITH\n  NO\n  REVERT"]))
        elif it == "rv":
            lines.append(rng.choice(["REVERT;", "REVERT", "REVERT WITH COOKIE = @c;"]))
        elif it == "fake_str":
            lines.append("PRINT 'REVERT';")
        elif it == "fake_comment":
            lines.append(rng.choice(["-- REVERT", "/* REVERT; */"]))
        elif it == "fake_ident":
            lines.append("SELECT 1 AS [revert];")
        else:
            lines.append("SELECT 1;")
    first_real_after = {}
    reverts = [i for i, it in enumerate(items) if it == "rv"]
    for i, it in enumerate(items):
        if it in ("ea", "ea_nr"):
            has_rv = any(r > i for r in reverts)
            expect.append((i, it == "ea_nr" or not has_rv))
    return items, lines, expect


@pytest.mark.parametrize("seed", range(6))
def test_random_execute_as_and_revert(tmp_path, seed):
    rng = random.Random(200 + seed)
    text, want = "", set()
    for _ in range(60):
        items, lines, expect = unit_block(rng)
        wrapper = rng.choice(["batch", "proc"])
        if wrapper == "proc":
            text += "CREATE OR ALTER PROCEDURE dbo.p AS\nBEGIN\n"
        for i, ln in enumerate(lines):
            if any(i == k and flag for k, flag in expect):
                want.add(text.count("\n") + 1)
            text += ln + "\n"
        if wrapper == "proc":
            text += "END\n"
        text += "GO\n"
    p = tmp_path / "x.sql"
    p.write_text(text, encoding="utf-8")
    out = engine.scan_files([p], [rule_by_id("TSQL-AUTHZ-005")], TSQL, tsql_rules.build_facts)
    got = {h.line_no for h in out.hits}
    assert got == want, (sorted(got - want)[:5], sorted(want - got)[:5])
    assert all(h.confidence == REVIEW for h in out.hits)


# -- AUTHZ-004 ----------------------------------------------------------------------------------------------
CONDITIONS = [
    "IF {F} = 'x' SELECT 1", "SELECT 1 FROM t WHERE c = {F}", "SELECT a FROM t GROUP BY a HAVING MAX(a) = {F}",
    "SELECT 1 FROM a JOIN b ON b.x = {F}", "SELECT CASE WHEN {F} = 'x' THEN 1 END", "SELECT CASE {F} WHEN 'x' THEN 1 END",
    "SELECT IIF({F} = 'x', 1, 0)", "SELECT NULLIF({F}, '')", "WHILE {F} = 'x' SELECT 1",
    "ALTER TABLE t ADD CONSTRAINT c CHECK ({F} = 'x')", "SELECT 1 WHERE 1 = (SELECT 1 WHERE {F} = 'x')",
    "DELETE FROM t WHERE c = {F}", "UPDATE t SET a = 1 WHERE b = {F}", "SELECT 1 WHERE 'x' = {F}",
    "SELECT 1 FROM t WHERE EXISTS (SELECT 1 FROM u WHERE u.a = {F})",
    "MERGE t USING s ON t.a = {F} WHEN MATCHED THEN UPDATE SET a = 1;",
]
VALUES = [
    "SELECT {F} AS v", "SET @v = {F}", "DECLARE @v SYSNAME = {F}", "INSERT INTO t (c) VALUES ({F})",
    "UPDATE t SET c = {F}", "PRINT {F}", "SELECT IIF(1 = 1, {F}, 'x')", "SELECT CASE WHEN 1 = 1 THEN {F} END",
    "RETURN {F}", "INSERT INTO t (c) SELECT {F}",
]
CALLS = [("APP_NAME()", True), ("HOST_NAME()", True), ("CONTEXT_INFO()", True), ("SESSION_CONTEXT(N'rw')", True),
         ("SESSION_CONTEXT(N'ro')", False), ("dbo.APP_NAME()", False), ("@app_name", False), ("t.host_name", False)]
WRAPS = ["{F}", "{F}", "UPPER(CAST({F} AS NVARCHAR(50)))", "ISNULL({F}, N'')", "({F})"]


@pytest.mark.parametrize("seed", range(6))
def test_random_client_controlled_identity(tmp_path, seed):
    rng = random.Random(300 + seed)
    blocks = []
    for _ in range(80):
        call, fires = rng.choice(CALLS)
        in_cond = rng.random() < 0.5
        template = rng.choice(CONDITIONS if in_cond else VALUES)
        text = template.replace("{F}", rng.choice(WRAPS).replace("{F}", call))
        blocks.append((text, REVIEW if (in_cond and fires) else None))
    # one safe and one unsafe call in the same condition: the unsafe one stays
    blocks.append(("IF SESSION_CONTEXT(N'ro') = 1 AND SESSION_CONTEXT(N'rw') = 1 SELECT 1", REVIEW))
    blocks.append(("IF SESSION_CONTEXT(N'ro') = 1 AND APP_NAME() = 'x' SELECT 1", REVIEW))
    ro = "EXEC sys.sp_set_session_context @key = N'ro', @value = 1, @read_only = 1;\nGO\n"
    check(tmp_path, "TSQL-AUTHZ-004", blocks, {"o": ro})


# -- CRED-003 ---------------------------------------------------------------------------------------------
@pytest.mark.parametrize("seed", range(4))
def test_random_login_policy(tmp_path, seed):
    rng = random.Random(400 + seed)
    blocks = []
    for _ in range(80):
        verb = rng.choice(["CREATE", "ALTER"])
        opts = []
        off = False
        for name in rng.sample(["CHECK_POLICY", "CHECK_EXPIRATION"], rng.randint(1, 2)):
            val = rng.choice(["ON", "OFF"])
            off = off or val == "OFF"
            opts.append(join(rng, [case(rng, name), "=", case(rng, val)]))
        if verb == "CREATE" and rng.random() < 0.7:
            opts.insert(rng.randint(0, len(opts)), "PASSWORD = '$(P)'")
        if rng.random() < 0.15:
            blocks.append((rng.choice(["ALTER LOGIN a ENABLE", "CREATE USER u WITH PASSWORD = '$(P)'",
                                       "ALTER DATABASE d SET CHECK_POLICY = OFF"]), None))
            continue
        text = f"{verb} LOGIN a WITH " + ",\n  ".join(opts)
        blocks.append((rng.choice(["", "IF 1 = 1 ", "SELECT 1\n"]) + text, CONFIRM if off else None))
    check(tmp_path, "TSQL-CRED-003", blocks)


# -- CRED-002 ---------------------------------------------------------------------------------------------
SECRET_NAMES = ["password", "pwd", "token", "api_key", "db_secret", "my_passwd", "apikey"]
OTHER_NAMES = ["user", "port", "password_hash", "token_len", "name", "mask_secret", "pwd_hashed"]
LITERALS = ["'abc12'", "N'abc12'", "CAST(N'abc12' AS NVARCHAR(20))", "CONVERT(NVARCHAR(20), 'abc12')", "('ab' + 'c12')",
            "(N'abc12')", "N'abc12' COLLATE Latin1_General_CI_AS", "CONCAT('ab', 'c12')"]
NOT_LITERALS = ["''", "N''", "'$(Pw)'", "N'$(Pw)'", "@p", "NULL", "@p + 'a'", "'a' + @p", "(SELECT TOP 1 p FROM t)", "0x01"]


def cred2_block(rng):
    secret = rng.random() < 0.7
    name = "@" + rng.choice(SECRET_NAMES if secret else OTHER_NAMES)
    lit = rng.random() < 0.55
    value = rng.choice(LITERALS if lit else NOT_LITERALS)
    kind = rng.choice(["declare", "declare2", "set", "plus", "select", "update", "param", "named", "cmp_if", "cmp_where", "cmp_case"])
    sep = rng.choice([" = ", "\n  =\n  ", " ="])
    if kind == "declare":
        text = f"DECLARE {name} NVARCHAR(50){sep}{value}"
    elif kind == "declare2":
        text = f"DECLARE @a INT, {name} NVARCHAR(50){sep}{value}, @b INT"
    elif kind == "set":
        text = f"SET {name}{sep}{value}"
    elif kind == "plus":
        text = f"SET {name} += {value}"
    elif kind == "select":
        text = f"SELECT @a = 1, {name}{sep}{value} FROM t WHERE @a = 1"
    elif kind == "update":
        text = f"UPDATE t SET col = 'x', {name}{sep}{value} WHERE id = 1"
    elif kind == "param":
        text = f"CREATE PROC p @x INT, {name} NVARCHAR(50){sep}{value} AS SELECT 1"
    elif kind == "named":
        text = f"EXEC dbo.p @user = 'u', {name}{sep}{value}"
    elif kind == "cmp_if":
        return f"IF {name} = {value} SELECT 1", None
    elif kind == "cmp_where":
        return f"SELECT 1 FROM t WHERE {name} = {value}", None
    else:
        return f"SELECT CASE WHEN {name} = {value} THEN 1 END", None
    return text, CONFIRM if (secret and lit) else None


@pytest.mark.parametrize("seed", range(6))
def test_random_secret_literals(tmp_path, seed):
    rng = random.Random(500 + seed)
    check(tmp_path, "TSQL-CRED-002", [cred2_block(rng) for _ in range(80)])


# -- CRED-001 in code -------------------------------------------------------------------------------------
HEADS = [("CREATE LOGIN n WITH", "PASSWORD"), ("ALTER LOGIN n WITH", "PASSWORD"), ("CREATE USER n WITH", "PASSWORD"),
         ("ALTER USER n WITH", "PASSWORD"), ("CREATE APPLICATION ROLE n WITH", "PASSWORD"),
         ("CREATE CREDENTIAL n WITH IDENTITY = 'i',", "SECRET"),
         ("ALTER DATABASE SCOPED CREDENTIAL n WITH IDENTITY = 'i',", "SECRET"),
         ("CREATE MASTER KEY", "ENCRYPTION BY PASSWORD"), ("ALTER MASTER KEY ADD", "ENCRYPTION BY PASSWORD"),
         ("ALTER MASTER KEY REGENERATE WITH", "ENCRYPTION BY PASSWORD"),
         ("ALTER MASTER KEY DROP", "ENCRYPTION BY PASSWORD")]
DECOYS = ["SELECT * FROM u WHERE password = 'abc12'", "UPDATE u SET password = 'abc12'",
          "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY PASSWORD = 'abc12'",
          "CREATE CERTIFICATE c ENCRYPTION BY PASSWORD = 'abc12' WITH SUBJECT = 's'",
          "OPEN MASTER KEY DECRYPTION BY PASSWORD = 'abc12'", "DECLARE @x INT = 1", "EXEC dbo.p @password = 'abc12'",
          "CREATE TABLE t (password VARCHAR(10) DEFAULT 'abc12')"]
SECRETS = ["'abc12'", "N'S3cret!x'", "''", "N''", "'$(P)x'", "'x$(P)'", "'$(P) '"]
SAFE_VALUES = ["'$(P)'", "N'$(AppPassword)'", "@p"]
HASHES = ["0x0200ABCD HASHED", "0x0200ABCD", "N'0x0200' HASHED"]


def cred1_block(rng):
    kind = rng.choices(["ddl", "decoy", "linked"], [6, 2, 3])[0]
    if kind == "decoy":
        return rng.choice(DECOYS), None
    if kind == "linked":
        # (rmtsrvname, useself, locallogin, rmtuser, rmtpassword)
        secret = rng.random() < 0.5
        pw = rng.choice(SECRETS[:2] + ["pw12", "N'x'"]) if secret else rng.choice(SAFE_VALUES + ["NULL", "DEFAULT"])
        if rng.random() < 0.5:
            call = f"sp_addlinkedsrvlogin 's', 'false', NULL, 'u', {pw}"
        else:
            parts = ["@rmtsrvname = 's'", "@useself = 'false'", "@rmtuser = 'u'", f"@rmtpassword = {pw}"]
            rng.shuffle(parts)
            call = "sp_addlinkedsrvlogin " + ", ".join(parts)
        call = rng.choice(["EXEC ", "EXECUTE ", "EXEC @rc = ", ""]) + rng.choice(["", "master.dbo.", "sys."]) + call
        return call, CONFIRM if secret else None
    head, kw = rng.choice(HEADS)
    values = []
    for _ in range(rng.choice([1, 1, 2])):
        r = rng.random()
        values.append((rng.choice(SECRETS), CONFIRM) if r < 0.4 else (rng.choice(SAFE_VALUES), None) if r < 0.8
                      else (rng.choice(HASHES), REVIEW))
    first = join(rng, [kw, "=", values[0][0]])
    text = f"{head} {first}"
    if len(values) == 2:
        if kw == "PASSWORD":
            text += rng.choice([" OLD_PASSWORD", ", OLD_PASSWORD"]) + f" = {values[1][0]}"
        else:
            values = values[:1]
    text += rng.choice(["", " MUST_CHANGE", ", CHECK_POLICY = ON", ", DEFAULT_SCHEMA = dbo"]) if kw == "PASSWORD" else ""
    exp = None
    for _v, e in values:
        if e == CONFIRM:
            exp = CONFIRM
        elif e == REVIEW and exp is None:
            exp = REVIEW
    return rng.choice(["", "", "IF 1 = 1 ", "SELECT 1\n", "lbl: "]) + text + rng.choice(["", ";"]), exp


@pytest.mark.parametrize("seed", range(6))
def test_random_secrets_in_ddl(tmp_path, seed):
    rng = random.Random(600 + seed)
    check(tmp_path, "TSQL-CRED-001", [cred1_block(rng) for _ in range(80)])


# -- CRED-001 in executed text -------------------------------------------------------------------------------
# The inner statement is built from pieces; the outer code spells it as literals cut at random places (any
# character), joined with + and with unknown operands where the builder put one. What the result must be:
#   head other (SELECT ...)                      no hit
#   value empty, a placeholder, only unknown     no hit
#   value a secret                               CONFIRM, unless the keyword has an unknown operand beside it,
#                                                the statement is not known (an unknown operand starts it), or
#                                                the chain is cut (the keyword comes after the 4,000 characters
#                                                that are read): REVIEW
#   value known text mixed with unknown          REVIEW
#   value not there yet (open end)               REVIEW
VALUE_KINDS = ["secret", "secret", "empty", "placeholder", "placeholder_x", "unknown_only", "mixed", "open"]


def split_literal_pieces(rng, text, unknown_at):
    """`text` with the NUL characters standing for unknown operands, as outer SQL: literal pieces cut at random
    places, joined with +, each NUL an unknown operand (@v, QUOTENAME(@v), CAST(@v AS NVARCHAR(10)))."""
    parts, cur = [], ""
    for ch in text:
        if ch == "\x00":
            if cur:
                parts.append(cur)
            parts.append(None)
            cur = ""
        else:
            cur += ch
            if rng.random() < 0.08:
                parts.append(cur)
                cur = ""
    if cur:
        parts.append(cur)
    out = []
    for part in parts:
        if part is None:
            out.append(rng.choice(["@v", "@v", "QUOTENAME(@v)", "CAST(@v AS NVARCHAR(10))"]))
        else:
            out.append(rng.choice(["N'", "N'", "'"]) + part.replace("'", "''") + "'")
    return out


def exec_block(rng):
    head_kind = rng.choice(["known", "known", "known", "unknown", "other"])
    value = rng.choice(VALUE_KINDS)
    adjacent = rng.random() < 0.15
    padded = rng.random() < 0.15           # the keyword is after the 4,000 characters of the chain that are read
    head, kw = rng.choice([("CREATE LOGIN n WITH ", "PASSWORD"), ("ALTER LOGIN n WITH ", "PASSWORD"),
                           ("CREATE USER n WITH ", "PASSWORD"), ("CREATE CREDENTIAL n WITH IDENTITY = 'i', ", "SECRET"),
                           ("ALTER MASTER KEY ADD ENCRYPTION BY ", "PASSWORD")])
    valtext = {"secret": "'s3cretw0rd'", "empty": "''", "placeholder": "'$(P)'", "placeholder_x": "'$(P)x'",
               "unknown_only": "'\x00'", "mixed": "'ab\x00'", "open": ""}[value]
    if head_kind == "other":
        head = "SELECT * FROM u WHERE "
    elif head_kind == "unknown":
        head = "\x00 WITH "
    inner = head + ("\x00" if adjacent else "") + kw + " = " + valtext
    pieces = split_literal_pieces(rng, inner, None)
    if padded:
        # the keyword goes into a literal of its own after a literal of more than 4,000 characters
        k = inner.index(kw) if not adjacent else inner.index("\x00" + kw)
        before, after = inner[:k], inner[k:]
        pieces = (split_literal_pieces(rng, before, None) + ["N'" + " " * 4000 + "'"]
                  + split_literal_pieces(rng, after, None))
    chain = " + ".join(pieces)
    if padded:
        assert is_cut(chain)
    style = "open" if value == "open" else rng.choice(["direct", "var", "sp"])
    if style == "direct":
        text = f"EXEC({chain});"
    elif style == "sp":
        text = f"EXEC sp_executesql {chain};"
    elif style == "var":
        text = f"DECLARE @s NVARCHAR(MAX);\nSET @s = {chain};\nEXEC(@s);"
    else:
        text = f"DECLARE @s NVARCHAR(MAX);\nSET @s = {chain};\nSET @s += N' x';\nEXEC(@s);"
    # what must be reported (a statement that starts before the 4,000 characters that are read is not known
    # when the keyword is after them, so SELECT before the cut does not excuse it)
    if value == "unknown_only" and padded and head_kind != "other":
        # after the cut the literals are joined as a guess, without the unknown operand between them: the value
        # reads as a literal that does not close, which is REVIEW
        return text, REVIEW
    if value in ("empty", "placeholder", "unknown_only"):
        return text, None
    if head_kind == "other" and not padded and not adjacent:
        return text, None                  # (an unknown operand before the keyword could end the SELECT)
    if value in ("open", "mixed"):
        return text, REVIEW
    if adjacent or head_kind in ("unknown", "other") or padded:
        return text, REVIEW
    return text, CONFIRM


@pytest.mark.parametrize("seed", range(6))
def test_random_secrets_in_executed_text(tmp_path, seed):
    rng = random.Random(700 + seed)
    check(tmp_path, "TSQL-CRED-001", [exec_block(rng) for _ in range(60)])


# -- AUTHZ-001: module headers -------------------------------------------------------------------------------
def header_block(rng):
    kind = rng.choice(["proc", "proc", "function", "trigger", "ddl_trigger", "logon", "queue", "decoy"])
    value = rng.choice(["CALLER", "OWNER", "SELF", "'svc'", "N'svc'", "[svc]", "caller", "Owner"])
    fires = value.upper() != "CALLER"
    ea = join(rng, [case(rng, rng.choice(["EXECUTE", "EXEC"])), "AS", value])
    others = rng.sample(["RECOMPILE", "ENCRYPTION", "SCHEMABINDING"], rng.randint(0, 2))
    if kind == "queue":
        inner = rng.sample(["STATUS = ON", "PROCEDURE_NAME = dbo.p", "MAX_QUEUE_READERS = 1"], rng.randint(0, 3)) + [ea]
        verb = rng.choice(["CREATE", "ALTER"])
        return (f"{verb} QUEUE q WITH ACTIVATION ({', '.join(inner)})", REVIEW if fires else None)
    if kind == "decoy":
        body = rng.choice(["EXECUTE AS USER = 'x';\n  SELECT 1;\n  REVERT;", "-- WITH EXECUTE AS OWNER\n  SELECT 1;",
                           "PRINT 'WITH EXECUTE AS OWNER';", "/* WITH EXECUTE AS SELF */ SELECT 1;"])
        return f"CREATE PROCEDURE dbo.p AS\nBEGIN\n  {body}\nEND", None
    opts = others[:]
    opts.insert(rng.randint(0, len(opts)), ea)
    withs = "WITH " + ",\n  ".join(opts)
    verb = rng.choice(["CREATE", "ALTER", "CREATE OR ALTER"])
    if kind == "proc":
        text = f"{verb} {rng.choice(['PROC', 'PROCEDURE'])} dbo.p @a INT = 1\n{withs}\nAS\n  SELECT @a;"
    elif kind == "function":
        text = f"{verb} FUNCTION dbo.f() RETURNS INT {withs}\nAS BEGIN RETURN 1 END"
    elif kind == "trigger":
        text = f"{verb} TRIGGER dbo.t ON dbo.x AFTER INSERT {withs} AS SELECT 1;"
    elif kind == "ddl_trigger":
        text = f"{verb} TRIGGER t ON DATABASE {withs} FOR CREATE_TABLE AS SELECT 1;"
    else:
        text = f"{verb} TRIGGER lg ON ALL SERVER {withs} FOR LOGON AS BEGIN SELECT 1 END"
    return text, REVIEW if fires else None


@pytest.mark.parametrize("seed", range(5))
def test_random_module_headers(tmp_path, seed):
    rng = random.Random(800 + seed)
    check(tmp_path, "TSQL-AUTHZ-001", [header_block(rng) for _ in range(70)])


# -- the project facts: files with calls of sp_set_session_context --------------------------------------------
KEYS = ["role", "tenant", "uid", "a", "Role", "o'k"]


def esc(key):
    return key.replace("'", "''")


def call_text(rng, key, read_only):
    """A call of sp_set_session_context for `key`, spelled in one of the ways T-SQL allows; `read_only` is the
    text of the third argument (None: left out)."""
    k = rng.choice([f"N'{esc(key)}'", f"'{esc(key)}'"])
    name = rng.choice(["sp_set_session_context", "sys.sp_set_session_context", "[sys].[sp_set_session_context]",
                       "master.sys.sp_set_session_context"])
    if rng.random() < 0.5:
        args = [f"@key = {k}", "@value = N'v'"] + ([f"@read_only = {read_only}"] if read_only is not None else [])
        rng.shuffle(args)
    else:
        args = [k, "N'v'"] + ([read_only] if read_only is not None else [])
    prefix = rng.choice(["EXEC ", "EXECUTE ", "EXEC @rc = ", ""])
    return prefix + name + " " + ", ".join(args)


def nm(key):
    """What removal compares: the key without the blanks around it, in lower case (the test's own copy)."""
    return key.strip().lower()


def vary(rng, key):
    """The same key spelled with other case and other blanks around it."""
    k = "".join(rng.choice([c.upper(), c.lower()]) for c in key)
    return rng.choice(["", " ", "  ", "\t"]) + k + rng.choice(["", " ", "  "])


POISON = {"varkey", "exec_var", "epvar_bad", "incomplete", "unknown_text", "bare_runner", "eol_text", "key_form"}


def facts_file(rng, safe=False):
    """One file: its text and what it does to the project: (keys set read-only, keys that are set some other way,
    removes every key, makes the project incomplete)."""
    text = []
    ro, rw, all_gone, incomplete = set(), set(), False, False
    uid = [0]
    for _ in range(rng.randint(1, 5)):
        ev = rng.choice(["ro", "ro", "ro", "rw0", "rwleft", "rwvar", "varkey", "comment", "inert", "exec", "exec_var",
                         "grant", "epvar_ok", "epvar_bad", "filler", "incomplete", "known_lit", "known_lit", "known_call",
                         "known_call", "unknown_text", "rw_variant", "bare_runner", "granted_runner", "eol_text", "crlf_text",
                         "declared_length", "declared_length", "key_form"])
        if safe and ev in POISON:
            ev = "ro"
        key = rng.choice(KEYS)
        uid[0] += 1
        v = f"@v{uid[0]}"
        if ev == "ro":
            text.append(call_text(rng, key, "1") + ";")
            ro.add(key)
        elif ev == "rw0":
            text.append(call_text(rng, key, "0") + ";")
            rw.add(nm(key))
        elif ev == "rwleft":
            text.append(call_text(rng, key, None) + ";")
            rw.add(nm(key))
        elif ev == "rwvar":
            text.append(call_text(rng, key, "@ro") + ";")
            rw.add(nm(key))
        elif ev == "varkey":
            text.append("EXEC sp_set_session_context @key = @k, @value = N'v', @read_only = 1;")
            all_gone = True
        elif ev == "comment":
            c = call_text(rng, key, None)
            text.append(rng.choice(["-- " + c, "/* " + c + " */"]))
        elif ev == "inert":
            text.append("PRINT 'EXEC sp_set_session_context N''" + esc(esc(key)) + "'', 1';")
        elif ev == "exec":
            inner = "EXEC sys.sp_set_session_context N'" + esc(key) + "', N'v', 1"
            text.append("EXEC(N'" + esc(inner) + "');")
            rw.add(nm(key))
        elif ev == "exec_var":
            text.append("EXEC(N'EXEC sys.sp_set_session_context @k, N''v'', 1');")
            all_gone = True
        elif ev == "grant":
            text.append("GRANT EXECUTE ON sys.sp_set_session_context TO app;")
        elif ev == "epvar_ok":
            text.append("DECLARE @pv SYSNAME = N'dbo.other_proc';\nEXEC @pv 1;")
        elif ev == "epvar_bad":
            text.append(rng.choice(["DECLARE @pv SYSNAME = N'sys.sp_set_session_context';\nEXEC @pv N'a', 1, 1;",
                                    "CREATE PROC q @pv SYSNAME AS\nBEGIN\n  EXEC @pv 1;\nEND"]))
            all_gone = True
        elif ev == "incomplete":
            text.append(rng.choice(["PRINT 'never closed", "/* never closed", "SELECT 1 " + "x" * 20100]))
            incomplete = True
            break
        elif ev == "known_lit":
            text.append(rng.choice([
                "EXEC(N'SELECT 1');", f"DECLARE {v} nvarchar(50) = N'SELECT 1'; EXEC({v});",
                f"DECLARE {v} nvarchar(50); SET {v} = N'SELECT ' + N'1'; EXEC sp_executesql {v};",
                "EXEC(N'SELECT ' + CHAR(49));", "EXEC (N'SELECT 1') AT srv;", "EXEC sp_MSforeachdb N'SELECT 1';",
                f"DECLARE {v} nvarchar(50) = N'SELECT 1'; EXEC ({v}) AT srv;",
                "EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @command = N'SELECT 1';"]))
        elif ev == "known_call":
            k = vary(rng, key)
            inner = "EXEC sys.sp_set_session_context N'" + esc(k) + "', N'v', " + rng.choice(["1", "0"])
            how = rng.choice(["direct", "var", "split", "runner", "char", "at"])
            if how == "direct":
                text.append("EXEC(N'" + esc(inner) + "');")
            elif how == "var":
                text.append(f"DECLARE {v} nvarchar(300) = N'" + esc(inner) + f"'; EXEC({v});")
            elif how == "split":
                cut = len("EXEC sys.sp_set_")
                text.append("EXEC(N'" + esc(inner[:cut]) + "' + N'" + esc(inner[cut:]) + "');")
            elif how == "runner":
                text.append("EXEC sp_executesql N'" + esc(inner) + "';")
            elif how == "char":
                name = " + ".join(f"CHAR({ord(c)})" for c in "sp_set_session_context")
                text.append("EXEC(N'EXEC ' + " + name + " + N' N''" + esc(esc(k)) + "'', N''v'', 1');")
            else:
                text.append("EXEC (N'" + esc(inner) + "') AT srv;")
            rw.add(nm(key))
        elif ev == "unknown_text":
            text.append(rng.choice([
                "EXEC(N'SELECT ' + @unk);", "EXEC sp_executesql @unk;", "EXEC (@unk) AT srv;",
                f"DECLARE {v} nvarchar(50) = N'EXEC sp_set_'; SET {v} += @unk; EXEC({v});",
                f"DECLARE {v}a nvarchar(50) = N'SELECT ', {v}b nvarchar(50) = N'1'; EXEC({v}a + {v}b);",
                f"DECLARE {v} nvarchar(50) = N'SELECT 1'; SET {v} = N'SELECT 2'; EXEC({v});",
                f"DECLARE {v} nvarchar(50) = N'SELECT 1'; EXEC dbo.more {v} OUTPUT; EXEC({v});",
                f"DECLARE {v} nvarchar(50); EXEC({v});", "EXEC sp_MSforeachdb @unk;",
                "EXEC sp_MSforeachdb N'EXEC sp_set_session_context N''?'', 1, 1';",
                "EXEC msdb.dbo.sp_add_jobstep @job_name = N'j', @command = @unk;",
                f"CREATE PROC p{uid[0]} @q nvarchar(max) AS EXEC(@q);"]))
            all_gone = True
        elif ev == "bare_runner":
            runner = rng.choice(["sp_executesql", "sp_MSforeachdb", "sys.sp_executesql", "[sp_executesql]", "sp_prepexec",
                                 "[sys].[sp_executesql]"])
            after = rng.choice([" ", "\n"])
            text.append(f"CREATE PROC p{uid[0]} @q nvarchar(max) AS{after}{runner} @q;")
            all_gone = True
        elif ev == "granted_runner":
            text.append(rng.choice(["GRANT EXECUTE ON sys.sp_executesql TO app;", "DENY EXECUTE ON OBJECT::sp_prepare TO app;",
                                    "REVOKE EXECUTE ON [sp_MSforeachdb] FROM app;", "PRINT 'sp_executesql @q'; -- sp_prepexec"]))
        elif ev == "eol_text":
            odd = rng.choice(["CHAR(13)", "NCHAR(13)", "CHAR(11)", "CHAR(12)", "CHAR(28)", "CHAR(29)", "CHAR(30)",
                              "NCHAR(133)", "NCHAR(8232)", "NCHAR(8233)"])
            if rng.random() < 0.7:
                text.append(f"EXEC(N'-- x' + {odd} + N'EXEC sp_set_session_context N''{esc(esc(key))}'', 1, 0');")
            else:
                text.append(f"DECLARE {v} nvarchar(max) = N'-- x' + {odd} + N'SELECT 1'; EXEC({v});")
            all_gone = True
        elif ev == "crlf_text":
            text.append(rng.choice(["EXEC(N'-- x' + CHAR(13) + CHAR(10) + N'SELECT 1');",
                                    "EXEC(N'-- x' + CHAR(13) + N'' + CHAR(10) + N'SELECT 1');",
                                    "EXEC(N'-- x' + CHAR(10) + N'SELECT 1');"]))
        elif ev == "declared_length":
            n_text = rng.randint(8, 40 if safe else 60)
            body = "SELECT " + "x" * (n_text - 7)
            kind = rng.choice(["nvarchar", "nvarchar", "varchar", "nchar", "sysname", "max", "none"])
            if safe and kind == "none":
                kind = "max"
            if kind == "max":
                typ, holds = "nvarchar(max)", True
            elif kind == "none":
                typ, holds = "nvarchar", False
            elif kind == "sysname":
                typ, holds = "sysname", True
            else:
                size = n_text + rng.choice([0, 1, 20] if safe else [-3, -1, 0, 0, 1, 20])
                typ, holds = f"{kind}({size})", size >= n_text
            text.append(f"DECLARE {v} {typ} = N'{body}'; EXEC({v});")
            if not holds:
                all_gone = True
        elif ev == "key_form":
            form = rng.choice(["plain", "plain128", "concat", "cast", "long129", "collate", "exec_concat"])
            if form == "plain":
                text.append("EXEC sp_set_session_context N'plain k', 1, 1;")
                ro.add("plain k")
            elif form == "plain128":
                text.append("EXEC sp_set_session_context N'" + "z" * 128 + "', 1, 1;")
                ro.add("z" * 128)
            elif form == "concat":
                text.append("EXEC sp_set_session_context N'a' + N'b', 1, 1;")
                all_gone = True
            elif form == "cast":
                text.append("EXEC sp_set_session_context CAST(N'a' AS nvarchar(5)), 1, 1;")
                all_gone = True
            elif form == "long129":
                text.append("EXEC sp_set_session_context N'" + "z" * 129 + "', 1, 1;")
                all_gone = True
            elif form == "collate":
                text.append("EXEC sp_set_session_context N'a' COLLATE Latin1_General_CI_AS, 1, 1;")
                all_gone = True
            else:
                text.append("EXEC(N'EXEC sp_set_session_context N''a'' + N''b'', 1, 1');")
                all_gone = True
        elif ev == "rw_variant":
            text.append(call_text(rng, vary(rng, key), rng.choice([None, "0", "@ro"])) + ";")
            rw.add(nm(key))
        else:
            text.append("SELECT 1;")
    return "\n".join(text) + "\n", ro, rw, all_gone, incomplete


def check_project(tmp_path, files):
    paths = []
    for n, (text, _ro, _rw, _g, _i) in enumerate(files):
        p = tmp_path / f"f{n}.sql"
        p.write_text(text, encoding="utf-8")
        paths.append(p)
    ro = set().union(*(f[1] for f in files))
    rw = set().union(*(f[2] for f in files))
    all_gone = any(f[3] for f in files)
    incomplete = any(f[4] for f in files)
    want = set() if all_gone else {k for k in ro if nm(k) not in rw}
    facts = tsql_rules.build_facts(paths)
    assert facts.values["readonly_context_keys"] == want
    assert bool(facts.values.get("incomplete")) is incomplete
    # the rule: SESSION_CONTEXT(N'key') in a condition is reported unless the key is read-only and nothing is open
    probe = tmp_path / "probe.sql"
    probe.write_text("".join(f"IF SESSION_CONTEXT(N'{esc(k)}') = 1 SELECT 1;\n" for k in KEYS), encoding="utf-8")
    out = engine.scan_files(paths + [probe], [rule_by_id("TSQL-AUTHZ-004")], TSQL, tsql_rules.build_facts)
    lines = {h.line_no for h in out.hits if h.file.endswith("probe.sql")}
    wanted = {n + 1 for n, k in enumerate(KEYS) if incomplete or k not in want}
    assert lines == wanted
    return want


@pytest.mark.parametrize("seed", range(60))
def test_random_projects_readonly_context_keys(tmp_path, seed):
    rng = random.Random(900 + seed)
    check_project(tmp_path, [facts_file(rng) for _ in range(rng.randint(1, 6))])


def test_random_projects_with_only_text_the_scanner_can_read_keep_their_keys(tmp_path):
    """Projects with no unknown text, no unreadable file and no variable key: known executed text, comments,
    inert strings, writable calls. The check must stay off for the keys that stay read-only, so that the
    suppression is not switched off by accident."""
    kept = 0
    for seed in range(40):
        rng = random.Random(5000 + seed)
        d = tmp_path / f"p{seed}"
        d.mkdir()
        want = check_project(d, [facts_file(rng, safe=True) for _ in range(rng.randint(1, 5))])
        kept += bool(want)
    assert kept >= 30, kept
