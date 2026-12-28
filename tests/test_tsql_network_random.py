"""Task 10: random scripts for CONSUME-001, XSS-001 and DATA-001. Each script is built from parts; the expected answer is worked
out from the parts that were chosen (what the builder put in), never from the scanner. The seeds are fixed, so a failure repeats."""
from __future__ import annotations

import random

import pytest

from tsql_cases import proc, scan_only


def found(rid, text):
    return bool(scan_only(rid)(text).hits)


# -- CONSUME-001 -----------------------------------------------------------------------------------------------------
def consume_script(rng: random.Random):
    var = rng.choice(["@r", "@resp", "@Json", "@body2", "@x"])
    use = rng.choice([var, var.upper(), var.lower()])
    head = rng.choice(["EXEC", "EXECUTE", "exec", "EXEC @rc ="])
    name = rng.choice(["sp_invoke_external_rest_endpoint", "sys.sp_invoke_external_rest_endpoint",
                       "[sys].[sp_invoke_external_rest_endpoint]", "SP_INVOKE_EXTERNAL_REST_ENDPOINT"])
    out = rng.choice(["OUTPUT", "OUT", "output"])
    named = rng.random() < 0.7
    if named:
        args = rng.choice(["@url = N'https://x.example.com', ", "@method = 'POST', @payload = @b, @url = @u, ", ""])
        args += f"@response = {var} {out}"
        if rng.random() < 0.3:
            args += ", @timeout = 30"
    else:
        args = f"N'https://x.example.com', NULL, NULL, 'GET', 30, NULL, {var} {out}"
    call = f"  {head} {name} {args};\n"
    sink, uses_var, validated_inside = rng.choice([
        (f"INSERT INTO t (v) VALUES ({use});", True, False),
        (f"INSERT INTO t (v) SELECT v FROM OPENJSON({use}) WITH (v INT);", True, False),
        (f"UPDATE t SET v = JSON_VALUE({use}, '$.a');", True, False),
        (f"EXEC({use});", True, False),
        (f"EXEC sp_executesql {use};", True, False),
        (f"MERGE t AS d USING (SELECT {use} AS v) AS s ON d.v = s.v WHEN NOT MATCHED THEN INSERT (v) VALUES (s.v);", True, False),
        (f"INSERT INTO t (v) VALUES (TRY_CAST({use} AS INT));", True, True),
        (f"UPDATE t SET v = TRY_CONVERT(INT, {use});", True, True),
        ("INSERT INTO t (v) VALUES (@other);", False, False),
        (f"SELECT JSON_VALUE({use}, '$.a');", True, False),            # not a sink
        (f"PRINT {use};", True, False),                                 # not a sink
    ])
    is_sink = sink.startswith(("INSERT", "UPDATE", "EXEC", "MERGE"))
    guard, real = rng.choice([
        ("", False),
        (f"IF ISJSON({use}) = 1 PRINT 1;", True),
        (f"SELECT @ok = TRY_CONVERT(INT, {use});", True),
        (f"IF dbo.VALIDATE_RESPONSE({use}) = 1 PRINT 1;", True),
        ("IF ISJSON(@other) = 1 PRINT 1;", False),
        (f"-- IF ISJSON({use}) = 1", False),
        (f"PRINT 'ISJSON({use})';", False),
        (f"IF MYISJSON({use}) = 1 PRINT 1;", False),
    ])
    after = rng.random() < 0.3 and guard and real
    body = "  DECLARE @r NVARCHAR(MAX);\n" if var == "@r" else f"  DECLARE {var} NVARCHAR(MAX);\n"
    body += call
    if guard and not after:
        body += f"  {guard}\n"
    body += f"  {sink}\n"
    if guard and after:
        body += f"  {guard}\n"
    guarded = real and not after
    expected = is_sink and uses_var and not validated_inside and not guarded
    return body, expected


@pytest.mark.parametrize("seed", range(6))
def test_consume_001_random_scripts(seed):
    rng = random.Random(1000 + seed)
    bad = []
    for _ in range(40):
        body, expected = consume_script(rng)
        if found("TSQL-CONSUME-001", proc(body)) != expected:
            bad.append((expected, body))
    assert not bad, bad[:2]


# -- XSS-001 ----------------------------------------------------------------------------------------------------------
def xss_script(rng: random.Random):
    fmt_kind = rng.choice(["html", "HTML", "N'Html'", "text", "none", "var", "TEXT", "html2"])
    fmt = {"html": "'html'", "HTML": "'HTML'", "N'Html'": "N'Html'", "text": "'text'", "none": None, "var": "@f",
           "TEXT": "N'TEXT'", "html2": "'HTML'"}[fmt_kind]
    html = fmt_kind in ("html", "HTML", "N'Html'", "html2")
    unknown = fmt_kind == "var"
    body_kind = rng.choice(["tainted var", "tainted inline", "literal var", "literal inline", "tainted concat var"])
    decl = ""
    if body_kind == "tainted var":
        decl, body_arg, tainted = "  DECLARE @h NVARCHAR(MAX) = N'<p>' + @p;\n", "@h", True
    elif body_kind == "tainted concat var":
        decl, body_arg, tainted = "  DECLARE @h NVARCHAR(MAX) = N'<p>';\n  SET @h += @p;\n", "@h", True
    elif body_kind == "tainted inline":
        body_arg, tainted = "N'<p>' + @p + N'</p>'", True
    elif body_kind == "literal var":
        decl, body_arg, tainted = "  DECLARE @h NVARCHAR(MAX) = N'<p>ok</p>';\n", "@h", False
    else:
        body_arg, tainted = "N'<p>' + N'ok'", False
    if fmt_kind == "var":
        decl += "  DECLARE @f VARCHAR(20) = 'HTML';\n"
    parts = [f"@body = {body_arg}", "@recipients = 'a@example.com'", "@subject = N'x'"]
    if fmt is not None:
        parts.append(f"@body_format = {fmt}")
    rng.shuffle(parts)
    name = rng.choice(["msdb.dbo.sp_send_dbmail", "sp_send_dbmail", "[msdb].[dbo].[sp_send_dbmail]", "msdb..sp_send_dbmail"])
    head = rng.choice(["EXEC", "EXECUTE", "exec", "EXEC @rc ="])
    sep = rng.choice([", ", ",\n    ", ",", " /* c */, "])
    call = f"  {head} {name} " + sep.join(parts) + ";\n"
    # a second call that must not change the answer: TEXT with a tainted body, or HTML with a literal one
    extra = rng.choice(["", "  EXEC sp_send_dbmail @body = N'<p>ok</p>', @body_format = 'HTML';\n",
                        "  EXEC sp_send_dbmail @body = @p, @body_format = 'TEXT';\n"])
    return decl + call + extra, (html or unknown) and tainted


@pytest.mark.parametrize("seed", range(6))
def test_xss_001_random_scripts(seed):
    rng = random.Random(2000 + seed)
    bad = []
    for _ in range(40):
        body, expected = xss_script(rng)
        if found("TSQL-XSS-001", proc(body)) != expected:
            bad.append((expected, body))
    assert not bad, bad[:2]


# -- DATA-001 -----------------------------------------------------------------------------------------------------------
def data_script(rng: random.Random):
    stmts = []
    expected = False
    for _ in range(rng.randint(1, 4)):
        opt = rng.choice(["", "DISTINCT ", "ALL ", "TOP 5 ", "TOP (@n) ", "DISTINCT TOP (10) ", "TOP 10 PERCENT "])
        kind = rng.choice(["star", "qualified", "list", "count", "arith", "exists_star", "exists_not", "in_string", "grant"])
        if kind == "star":
            stmts.append(f"SELECT {opt}* FROM t;")
            expected = True
        elif kind == "qualified":
            stmts.append(f"SELECT {opt}{rng.choice(['t', '[t]', 'dbo.t'])}.* FROM dbo.t;")
            expected = True
        elif kind == "list":
            stmts.append(f"SELECT {opt}a, b FROM t;")
        elif kind == "count":
            stmts.append("SELECT COUNT(*), SUM(a * 2) FROM t;")
        elif kind == "arith":
            stmts.append("SELECT a * b, 2 * 3 FROM t;")
        elif kind == "exists_star":
            stmts.append(rng.choice(["IF EXISTS (SELECT * FROM t) PRINT 1;", "IF NOT EXISTS(SELECT * FROM t) PRINT 1;",
                                     "SELECT a FROM t WHERE EXISTS (SELECT * FROM u WHERE u.a = t.a);",
                                     "SELECT a FROM t WHERE EXISTS ((SELECT * FROM u));"]))
        elif kind == "exists_not":
            stmts.append("SELECT a FROM t WHERE EXISTS (SELECT 1 FROM u);")
        elif kind == "in_string":
            stmts.append("PRINT 'SELECT * FROM t'; /* SELECT * FROM t */")
        else:
            stmts.append("GRANT SELECT ON dbo.t TO u1;")
    sep = rng.choice(["\n  ", " ", "\n  ", "\n\n  "])
    return "  " + sep.join(stmts) + "\n", expected


@pytest.mark.parametrize("seed", range(6))
def test_data_001_random_scripts(seed):
    rng = random.Random(3000 + seed)
    bad = []
    for _ in range(40):
        body, expected = data_script(rng)
        if found("TSQL-DATA-001", proc(body)) != expected:
            bad.append((expected, body))
    assert not bad, bad[:2]
