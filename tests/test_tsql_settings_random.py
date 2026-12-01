"""Task 8: random tests of the settings, auditing and cryptography rules.

Every statement is built from known parts (a head, a name, a value, a list of options), and the expected
result comes from how it was built (a model of T-SQL written here, never the scanner): CONFIRM when a part
is the problem, NONE when every part is safe, REVIEW when a part is unknown (an unknown operand, a value
that is neither 0 nor 1, a name that can mean two options). The same statement is then scanned as code, in
EXEC('...') with every quote doubled, split between literals at random places, with a comment at a random
blank, with one part replaced by an unknown operand (`' + @p + '`) and with the 4,000-character cut of a
chain at every alignment. Code and executed text must give the same decision. test_tsql_cut.py's builders
make the cut alignments."""
from __future__ import annotations

import random

import pytest

from tsql_cases import scan_only
from test_tsql_cut import FORMS as CUT_FORMS, cases as cut_cases, scan_modules

UNK = "unknown"


def lit(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def result(rid: str, text: str) -> str:
    got = {h.confidence for h in scan_only(rid)(text).hits}
    return "CONFIRM" if "CONFIRM" in got else "REVIEW" if got else "NONE"


class Stmt:
    """A statement made of segments: a plain string, or a slot (id) whose text and kind are in `slots`. `model`
    gets {slot id: kind} (kind UNK for an unknown operand) and returns the expected result."""

    def __init__(self, segs, slots, model):
        self.segs, self.slots, self.model = segs, slots, model

    def text(self) -> str:
        return "".join(self.slots[s][0] if isinstance(s, int) else s for s in self.segs)

    def kinds(self, unknown=None):
        return {i: (UNK if i == unknown else k) for i, (_t, k) in self.slots.items()}

    def expect(self, unknown=None) -> str:
        return self.model(self.kinds(unknown))

    def exec_unknown(self, unknown: int) -> str:
        """EXEC('...' + @p + '...'): the slot is an unknown operand."""
        pieces, cur = [], ""
        for s in self.segs:
            if s == unknown:
                pieces.append(lit(cur))
                pieces.append("@p")
                cur = ""
            else:
                cur += self.slots[s][0] if isinstance(s, int) else s
        pieces.append(lit(cur))
        return "EXEC(" + " + ".join(pieces) + ");\nGO\n"


def code_form(st: Stmt, rng: random.Random) -> str:
    return st.text() + rng.choice([";", "", " ;", "\nRECONFIGURE;"]) + "\nGO\n"


def exec_form(s: str) -> str:
    return "EXEC(" + lit(s) + ");\nGO\n"


def split_form(s: str, rng: random.Random) -> str:
    cuts = sorted({rng.randrange(1, len(s)) for _ in range(rng.randrange(1, 4))})
    pieces = [s[a:b] for a, b in zip([0] + cuts, cuts + [len(s)])]
    return "EXEC(" + " + ".join(lit(p) for p in pieces) + ");\nGO\n"


def comment_form(s: str, rng: random.Random) -> str:
    """A comment at a random blank of the statement (the statement has one: every one has a blank)."""
    blanks = [i for i, c in enumerate(s) if c == " " and s.count("'", 0, i) % 2 == 0]     # not inside a literal
    i = rng.choice(blanks)
    return s[:i] + rng.choice([" /* c */ ", " /* a */ /* b */ ", "\n-- c\n"]) + s[i:]


# -- the builders: one for each rule (and for each kind of statement of a rule) ----------------------------------
OPTION_TARGETS = {"xp_cmdshell": 1, "clr enabled": 1, "ole automation procedures": 1, "ad hoc distributed queries": 1,
                  "external scripts enabled": 1, "cross db ownership chaining": 1, "remote admin connections": 1,
                  "clr strict security": 0}
LOG2_TARGETS = {"default trace enabled": 0, "c2 audit mode": 0}
VALUES_CFG = [("1", "one"), ("'1'", "one"), ("N'1'", "one"), ("01", "one"), ("0", "zero"), ("'0'", "zero"), ("N'0'", "zero"),
              ("@v", "var"), ("2", "other"), ("-1", "other"), ("0x1", "odd1"), ("1.0", "odd1"), ("0x0", "odd0")]
OTHER_NAMES = ["show advanced options", "max degree of parallelism", "remote access", "backup compression default",
               "xp_cmdshell2", "clr enabled2", "optimize for ad hoc workloads", "cost threshold for parallelism"]


def name_kind(inner, targets):
    """The kind of an option name written as `inner` (the model of the task: the full name of a target, ignoring case and
    surrounding blanks, is full:<bad value>; any other text that is part of a target name is part:<bad values of the
    targets that hold it>; anything else, and an empty name, is n)."""
    name = inner.strip().lower()
    if name in targets:
        return "full:%d" % targets[name]
    if name:
        vals = sorted({targets[t] for t in targets if name in t})
        if vals:
            return "part:" + "".join(str(v) for v in vals)
    return "n"


def random_name(rng, targets):
    """(text of the argument, kind): a full target name, a random part of a target name (every length, any place), another
    option, a variable, or blanks."""
    r = rng.random()
    if r < 0.2:
        inner = rng.choice(list(targets))
    elif r < 0.7:
        full = rng.choice(list(targets))
        length = rng.randrange(1, len(full) + 1)
        start = rng.randrange(0, len(full) - length + 1)
        inner = full[start:start + length]
    elif r < 0.8:
        return "@n", "var"
    elif r < 0.85:
        inner = rng.choice(["", "   "])
    else:
        inner = rng.choice(OTHER_NAMES)
    shown = rng.choice([inner, inner.upper(), " " + inner + " ", inner.title()])
    arg = rng.choice(["'%s'" % shown, "N'%s'" % shown])
    return arg, name_kind(shown, targets)


def number_of(kind):
    return {"one": (1, True), "zero": (0, True), "other": (2, True), "odd1": (1, False), "odd0": (0, False)}[kind]


def name_model(k):
    """The expected result of sp_configure for a name kind and a value kind (UNK for an unknown operand)."""
    n, v = k["name"], k["value"]
    if n == UNK:                           # the name may be any target: CFG-001 has targets bad at 0 and at 1, LOG-002 only at 0
        if v == "var":
            return "NONE"
        return "NONE" if k.get("log") and v in ("one", "odd1") else "REVIEW"
    if v == UNK:
        return "NONE" if n in ("n", "var") else "REVIEW"
    if n in ("n", "var") or v == "var":
        return "NONE"
    num, plain = number_of(v)
    what, _, bads = n.partition(":")
    if what == "full":
        if num == int(bads):
            return "CONFIRM" if plain else "REVIEW"
        return "NONE" if num in (0, 1) else "REVIEW"
    # a part of a name: REVIEW when a target that holds it is unsafe at this value, and for an unusual value
    if num in (0, 1):
        return "REVIEW" if str(num) in bads else "NONE"
    return "REVIEW"


def cfg001(rng):
    name = random_name(rng, OPTION_TARGETS)
    value = rng.choice(VALUES_CFG)
    head = rng.choice(["EXEC sp_configure ", "EXECUTE sp_configure ", "exec SP_CONFIGURE ", "sp_configure ",
                       "EXEC master.dbo.sp_configure ", "EXEC [sp_configure] ", "EXEC @rc = sp_configure "])
    style = rng.choice(["pos", "named", "named_rev", "mixed"])
    n, v = 0, 1
    if style == "pos":
        segs = [head, n, ", ", v]
    elif style == "named":
        segs = [head, "@configname = ", n, ", @configvalue = ", v]
    elif style == "named_rev":
        segs = [head, "@configvalue = ", v, ", @configname = ", n]
    else:
        segs = [head, n, ", @configvalue = ", v]
    return Stmt(segs, {0: name, 1: value}, lambda k: name_model({"name": k[0], "value": k[1]}))


def log002_config(rng):
    name = random_name(rng, LOG2_TARGETS)
    value = rng.choice(VALUES_CFG)
    segs = [rng.choice(["EXEC sp_configure ", "sp_configure ", "EXEC master..sp_configure "]), 0, ", ", 1]
    return Stmt(segs, {0: name, 1: value}, lambda k: name_model({"name": k[0], "value": k[1], "log": True}))


def log002_trace(rng):
    tid = rng.choice([("1", "id"), ("@tid", "id"), ("0", "id"), ("42", "id")])
    status = rng.choice([("0", "stop"), ("2", "close"), ("1", "start"), ("'0'", "stop"), ("N'2'", "close"), ("@s", "var"),
                         ("3", "other"), ("00", "stop")])
    style = rng.choice(["pos", "named", "named_rev", "mixed"])
    head = rng.choice(["EXEC sp_trace_setstatus ", "exec SP_TRACE_SETSTATUS ", "sp_trace_setstatus ", "EXEC master.dbo.sp_trace_setstatus "])
    if style == "pos":
        segs = [head, 0, ", ", 1]
    elif style == "named":
        segs = [head, "@traceid = ", 0, ", @status = ", 1]
    elif style == "named_rev":
        segs = [head, "@status = ", 1, ", @traceid = ", 0]
    else:
        segs = [head, 0, ", @status = ", 1]

    def model(k):
        s = k[1]
        if s == UNK:
            return "REVIEW"
        return {"stop": "CONFIRM", "close": "CONFIRM", "start": "NONE", "var": "NONE", "other": "REVIEW"}[s]
    return Stmt(segs, {0: tid, 1: status}, model)


def cfg002(rng):
    items = [("RECOVERY SIMPLE", "n"), ("AUTO_CLOSE OFF", "n"), ("READ_COMMITTED_SNAPSHOT ON", "n"), ("TRUSTWORTHY ON", "bad"),
             ("TRUSTWORTHY OFF", "n"), ("DB_CHAINING ON", "bad"), ("DB_CHAINING OFF", "n"), ("QUERY_STORE = ON (OPERATION_MODE = READ_WRITE)", "n")]
    k = rng.randrange(1, 5)
    chosen = [rng.choice(items) for _ in range(k)]
    db = rng.choice(["x", "[x y]", "\"x\"", "CURRENT", "[TRUSTWORTHY]", "trustworthy_db", "[$(Db)]"])
    segs = ["ALTER DATABASE " + db + " SET "]
    slots = {}
    for i, it in enumerate(chosen):
        if i:
            segs.append(", ")
        segs.append(i)
        slots[i] = it
    segs.append(rng.choice(["", " WITH ROLLBACK IMMEDIATE", " WITH NO_WAIT"]))

    def model(kinds):
        vals = list(kinds.values())
        return "CONFIRM" if "bad" in vals else "REVIEW" if UNK in vals else "NONE"
    return Stmt(segs, slots, model)


def cfg003(rng):
    name = rng.choice([("sa", "sa"), ("[sa]", "sa"), ("\"sa\"", "sa"), ("SA", "sa"), ("[Sa]", "sa"), ("sales", "o"), ("[sa2]", "o"),
                      ("app", "o"), ("[sa x]", "o"), ("sa_2", "o")])
    clause = rng.choice([("ENABLE", "bad"), ("DISABLE", "ok"), ("WITH PASSWORD = 'x1'", "bad"), ("WITH PASSWORD = '$(P)'", "bad"),
                         ("WITH PASSWORD = @p", "bad"), ("WITH DEFAULT_DATABASE = x", "ok"), ("WITH NAME = [y]", "ok"),
                         ("WITH CHECK_POLICY = ON", "ok"), ("WITH DEFAULT_DATABASE = x, PASSWORD = 'p1'", "bad"),
                         ("WITH PASSWORD = 'p1' OLD_PASSWORD = 'q1'", "bad")])
    segs = ["ALTER LOGIN ", 0, " ", 1]

    def model(k):
        n, c = k[0], k[1]
        if n == "o":
            return "NONE"
        if n == UNK:
            return "REVIEW" if c in ("bad", UNK) else "NONE"
        if c == UNK:
            return "REVIEW"
        return "CONFIRM" if c == "bad" else "NONE"
    return Stmt(segs, {0: name, 1: clause}, model)


def log001(rng):
    kind = rng.choice(["drop", "alter", "other"])
    obj = rng.choice(["SERVER AUDIT", "SERVER AUDIT SPECIFICATION", "DATABASE AUDIT SPECIFICATION"])
    nm = rng.choice(["a", "[a b]", "\"a\"", "spec1"])
    if kind == "drop":
        return Stmt(["DROP " + obj + " ", 0], {0: (nm, "x")}, lambda k: "CONFIRM")
    if kind == "other":
        stmt = rng.choice(["DROP SERVER ROLE r", "DROP TABLE t", "DROP DATABASE d", "ALTER SERVER ROLE r ADD MEMBER m",
                           "CREATE SERVER AUDIT a TO FILE (FILEPATH = 'x') WITH (STATE = OFF)", "ALTER SERVER AUDIT a MODIFY NAME = b"])
        return Stmt([stmt], {}, lambda k: "NONE")
    opts = [("QUEUE_DELAY = 1000", "n"), ("ON_FAILURE = CONTINUE", "n"), ("STATE = OFF", "bad"), ("STATE = ON", "ok")]
    chosen = rng.sample(opts, rng.randrange(1, 4))
    if ("STATE = OFF", "bad") in chosen and ("STATE = ON", "ok") in chosen:
        chosen.remove(("STATE = ON", "ok"))
    segs = ["ALTER " + obj + " " + nm + " WITH ("]
    slots = {}
    for i, it in enumerate(chosen):
        if i:
            segs.append(", ")
        segs.append(i)
        slots[i] = it
    segs.append(")")

    def model(k):
        v = list(k.values())
        return "CONFIRM" if "bad" in v else "NONE" if "ok" in v else "REVIEW" if UNK in v else "NONE"
    return Stmt(segs, slots, model)


def crypto001(rng):
    algs = [("'MD5'", "bad"), ("N'sha1'", "bad"), ("'MD2'", "bad"), ("'Md4'", "bad"), ("'SHA'", "bad"), ("'SHA1'", "bad"),
            ("'SHA2_256'", "ok"), ("N'sha2_512'", "ok"), ("@a", "ok"), ("'M' + 'D5'", "rev"), ("' MD5'", "rev"),
            ("CASE WHEN @x = 1 THEN 'MD5' ELSE 'SHA2_256' END", "rev"), ("'SHA3'", "ok")]
    outer = rng.choice(algs)
    inner = rng.choice(algs + [None])
    second = rng.choice(["@p", "'MD5'", "CAST(@p AS VARBINARY(10))", "0x01"])
    if inner is None:
        segs = ["SELECT HASHBYTES(", 0, ", " + second + ")"]
        slots = {0: outer}
    else:
        segs = ["SELECT HASHBYTES(", 0, ", HASHBYTES(", 1, ", @p))"]
        slots = {0: outer, 1: inner}

    def model(k):
        v = list(k.values())
        return "CONFIRM" if "bad" in v else "REVIEW" if ("rev" in v or UNK in v) else "NONE"
    return Stmt(segs, slots, model)


def crypto002(rng):
    alg = rng.choice([("DES", "bad"), ("DESX", "bad"), ("TRIPLE_DES", "bad"), ("TRIPLE_DES_3KEY", "bad"), ("RC2", "bad"),
                      ("RC4", "bad"), ("RC4_128", "bad"), ("AES_128", "ok"), ("AES_192", "ok"), ("AES_256", "ok"), ("rc4", "bad")])
    others = [("KEY_SOURCE = 'ALGORITHM = DES'", "d"), ("IDENTITY_VALUE = 'a b'", "d"), ("KEY_SOURCE = 'k1', IDENTITY_VALUE = 'i1'", "d")]
    pre = rng.choice([None] + others)
    post = rng.choice([None] + others)
    parts = [x for x in (pre, ("ALGORITHM = ", alg), post) if x]
    segs = ["CREATE SYMMETRIC KEY k WITH "]
    slots = {}
    for i, p in enumerate(parts):
        if i:
            segs.append(", ")
        if isinstance(p[0], str) and p[0] == "ALGORITHM = ":
            segs.append("ALGORITHM = ")
            segs.append(0)
            slots[0] = alg
        else:
            segs.append(p[0])
    segs.append(rng.choice([" ENCRYPTION BY CERTIFICATE c", " ENCRYPTION BY PASSWORD = '$(P)'", ""]))
    return Stmt(segs, slots, lambda k: {"bad": "CONFIRM", "ok": "NONE", UNK: "REVIEW"}[k[0]])


def crypto003_function(rng):
    arg = rng.choice([("N'k1'", "lit"), ("'k1'", "lit"), ("''", "lit"), ("'a' + 'b'", "lit"), ("CAST('k' AS NVARCHAR(9))", "lit"),
                      ("UPPER('k')", "lit"), ("('k')", "lit"), ("'$(Phrase)'", "ph"), ("@k", "none"), ("@k + 'x'", "mixed"),
                      ("'x' + @k", "mixed"), ("CONCAT(@k, 'x')", "mixed"), ("ISNULL(@k, 'd')", "mixed"), ("NEWID()", "none"),
                      ("dbo.f('a')", "none"), ("CONVERT(VARCHAR(36), NEWID())", "none")])
    fn = rng.choice(["ENCRYPTBYPASSPHRASE", "DECRYPTBYPASSPHRASE", "encryptbypassphrase", "EncryptByPassPhrase"])
    later = rng.choice(["@p", "N'later'", "@p, 1, N'x'"])
    return Stmt(["SELECT " + fn + "(", 0, ", " + later + ")"], {0: arg},
                lambda k: {"lit": "CONFIRM", "ph": "REVIEW", "none": "NONE", "mixed": "REVIEW", UNK: "NONE"}[k[0]])


def crypto003_ddl(rng):
    val = rng.choice([("'x1'", "lit"), ("N'x1'", "lit"), ("''", "lit"), ("'$(P)'", "ph"), ("@pw", "var"), ("0x0102", "hash")])
    head = rng.choice([("OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD = ", "", "key"),
                       ("CREATE CERTIFICATE c ENCRYPTION BY PASSWORD = ", " WITH SUBJECT = 's'", "key"),
                       ("BACKUP CERTIFICATE c TO FILE = 'f' WITH PRIVATE KEY (FILE = 'k', ENCRYPTION BY PASSWORD = ", ")", "key"),
                       ("ALTER SYMMETRIC KEY k ADD ENCRYPTION BY PASSWORD = ", "", "key"),
                       ("CREATE ASYMMETRIC KEY a WITH ALGORITHM = RSA_2048 ENCRYPTION BY PASSWORD = ", "", "key"),
                       ("OPEN MASTER KEY DECRYPTION BY PASSWORD = ", "", "key"),
                       ("CREATE MASTER KEY ENCRYPTION BY PASSWORD = ", "", "master"),
                       ("ALTER MASTER KEY ADD ENCRYPTION BY PASSWORD = ", "", "master")])
    segs = [head[0], 0, head[1]]

    def model(k):
        if head[2] == "master":
            return "NONE"
        return {"lit": "CONFIRM", "ph": "NONE", "var": "NONE", "hash": "REVIEW", UNK: "NONE"}[k[0]]
    return Stmt(segs, {0: val}, model)


def crypto003_list(rng):
    """ENCRYPTION BY <mechanism list>: certificates, keys and passwords in any order; the model is the list that was built."""
    pool = [("CERTIFICATE c", "n"), ("CERTIFICATE [c d]", "n"), ("ASYMMETRIC KEY a", "n"), ("SYMMETRIC KEY \"s\"", "n"),
            ("PASSWORD = 'x1'", "lit"), ("PASSWORD = N'x1'", "lit"), ("PASSWORD = N''", "lit"), ("PASSWORD = '$(P)'", "ph"),
            ("PASSWORD = @pw", "var"), ("PASSWORD = 0x0102", "hash")]
    items = [rng.choice(pool) for _ in range(rng.randrange(1, 6))]
    head, tail = rng.choice([("CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY ", ""),
                             ("ALTER SYMMETRIC KEY k ADD ENCRYPTION BY ", ""),
                             ("ALTER SYMMETRIC KEY k DROP ENCRYPTION BY ", ""),
                             ("CREATE CERTIFICATE c ENCRYPTION BY ", " WITH SUBJECT = 's'"),
                             ("CREATE ASYMMETRIC KEY a WITH ALGORITHM = RSA_2048 ENCRYPTION BY ", ""),
                             ("OPEN SYMMETRIC KEY k DECRYPTION BY ", "")])
    after = rng.choice(["", "", "\nCREATE LOGIN l WITH PASSWORD = 'z1'", "\nSELECT 1 AS PASSWORD",
                        ", PASSWORD = 'z1'" if tail else ""])
    segs, slots = [head], {}
    for i, it in enumerate(items):
        if i:
            segs.append(rng.choice([", ", ",\n  ", " , "]))
        segs.append(i)
        slots[i] = it
    segs.append(tail + after)

    def model(k):
        v = list(k.values())
        if "lit" in v:
            return "CONFIRM"
        return "REVIEW" if ("hash" in v or UNK in v) else "NONE"
    return Stmt(segs, slots, model)


def crypto004(rng):
    name = rng.choice([("PWDENCRYPT", "call"), ("pwdcompare", "call"), ("PwdEncrypt", "call"), ("dbo.PWDENCRYPT", "qual"),
                       ("[PWDCOMPARE]", "qual"), ("my_pwdencrypt", "no"), ("PWDENCRYPT_x", "no"), ("x_pwdcompare", "no")])
    return Stmt(["SELECT ", 0, "(@p, @h)"], {0: name},
                lambda k: {"call": "CONFIRM", "qual": "REVIEW", "no": "NONE", UNK: "NONE"}[k[0]])   # a name that is an unknown operand is not found (a limit)


BUILDERS = {
    "TSQL-CFG-001": [cfg001],
    "TSQL-CFG-002": [cfg002],
    "TSQL-CFG-003": [cfg003],
    "TSQL-LOG-001": [log001],
    "TSQL-LOG-002": [log002_config, log002_trace],
    "TSQL-CRYPTO-001": [crypto001],
    "TSQL-CRYPTO-002": [crypto002],
    "TSQL-CRYPTO-003": [crypto003_function, crypto003_ddl, crypto003_list],
    "TSQL-CRYPTO-004": [crypto004],
}
N = 70


def statements(rid):
    for seed in range(N):
        rng = random.Random(f"{rid}/{seed}")
        for b in BUILDERS[rid]:
            yield seed, b(rng), rng


@pytest.mark.parametrize("rid", sorted(BUILDERS))
def test_code_exec_split_and_comment_forms_agree_with_the_model(rid):
    bad = []
    for seed, st, rng in statements(rid):
        want = st.expect()
        s = st.text()
        forms = {"code": code_form(st, rng), "exec": exec_form(s), "split": split_form(s, rng)}
        if " " in s:
            forms["comment"] = code_form(Stmt([comment_form(s, rng)], {}, None), rng)
            forms["exec comment"] = exec_form(comment_form(s, rng))
        got = {tag: result(rid, t) for tag, t in forms.items()}
        for tag, g in got.items():
            if g != want:
                bad.append((seed, tag, want, g, forms[tag][:90]))
        assert got["code"] == got["exec"], (seed, got)       # code and executed text give the same decision
    assert not bad, bad[:6]


@pytest.mark.parametrize("rid", sorted(BUILDERS))
def test_an_unknown_operand_for_one_part_follows_the_model(rid):
    bad, n = [], 0
    for seed, st, rng in statements(rid):
        for slot in st.slots:
            want = st.expect(unknown=slot)
            got = result(rid, st.exec_unknown(slot))
            n += 1
            if got != want:
                bad.append((seed, slot, want, got, st.exec_unknown(slot)[:100]))
    assert n > 40
    assert not bad, bad[:6]


@pytest.mark.parametrize("rid", sorted(BUILDERS))
def test_the_cut_at_random_alignments_makes_a_hit_review_and_leaves_the_rest(rid):
    """Each statement that is a hit is scanned in a chain of two or more literals that the 4,000-character limit
    cuts at a random alignment (the builders of test_tsql_cut.py): REVIEW when a token of the chain starts after
    the limit (the chain is cut), its own result when none does."""
    rng = random.Random(f"cut/{rid}")
    items = []
    for seed, st, _r in statements(rid):
        want = st.expect()
        if want == "NONE":
            continue
        form = rng.choice(CUT_FORMS)
        cs = list(cut_cases(form, st.text() + ";", 0, len(st.text()) + 1, rid))
        for group in ([c for c in cs if c[2]], [c for c in cs if not c[2]]):
            for label, body, cut in rng.sample(group, min(3, len(group))):
                items.append((seed, label, body, cut, want))
    got = scan_modules(rid, [b for _s, _l, b, _c, _w in items])
    bad = [(seed, label, cut, want, confs, _b[-150:]) for (seed, label, _b, cut, want), confs in zip(items, got)
           if confs != [("REVIEW" if cut else want)]]
    assert sum(c for _s, _l, _b, c, _w in items) > 20 and sum(not c for _s, _l, _b, c, _w in items) > 20
    assert not bad, bad[:6]



# -- the cut at every alignment of one keyword of each rule (the builders of test_tsql_cut.py) ------------------
CUT_TEXTS = [
    ("TSQL-CFG-001", "EXEC sp_configure 'xp_cmdshell', 1;"),
    ("TSQL-CFG-001", "EXEC sp_configure 'clr strict security', 0;"),
    ("TSQL-CFG-002", "ALTER DATABASE d SET RECOVERY SIMPLE, TRUSTWORTHY ON"),
    ("TSQL-CFG-003", "ALTER LOGIN [sa] ENABLE"),
    ("TSQL-LOG-001", "ALTER SERVER AUDIT a WITH (STATE = OFF)"),
    ("TSQL-LOG-001", "DROP DATABASE AUDIT SPECIFICATION s"),
    ("TSQL-LOG-002", "EXEC sp_trace_setstatus 1, 0;"),
    ("TSQL-LOG-002", "EXEC sp_configure 'default trace enabled', 0;"),
    ("TSQL-CRYPTO-001", "SELECT HASHBYTES('MD5', c) FROM t"),
    ("TSQL-CRYPTO-002", "CREATE SYMMETRIC KEY k WITH ALGORITHM = DES ENCRYPTION BY CERTIFICATE c"),
    ("TSQL-CRYPTO-003", "SELECT ENCRYPTBYPASSPHRASE(N'key1', c) FROM t"),
    ("TSQL-CRYPTO-003", "OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD = 'x1'"),
    ("TSQL-CRYPTO-004", "SELECT PWDENCRYPT(c) FROM t"),
]


@pytest.mark.parametrize("form", CUT_FORMS)
@pytest.mark.parametrize("rid,text", CUT_TEXTS, ids=[f"{r[5:]}-{t[:20].replace(' ', '_')}" for r, t in CUT_TEXTS])
def test_a_condition_at_every_alignment_with_the_cut_gives_a_hit(rid, text, form):
    cs = list(cut_cases(form, text, 0, len(text), rid))
    assert any(c for _, _, c in cs) and any(not c for _, _, c in cs)
    got = scan_modules(rid, [b for _, b, _ in cs])
    bad = []
    for (label, _body, cut), confs in zip(cs, got):
        want = ["REVIEW"] if cut else ["CONFIRM"]
        if confs != want:
            bad.append((label, "cut" if cut else "inside", confs))
    assert not bad, bad[:12]
