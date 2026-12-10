"""Task 8, fix round 3: random tests of an unknown operand (`' + @p + '`) inside a word or a quoted name, at every position,
for all nine rules. A statement is built from words (the true one, kept in `text`), and an unknown operand is put into one of
them at a random position. The expected result comes from how the text was built (a model written here, with its own
prefix/suffix check), never from the scanner:
  - the operand adds text to the true word, so a statement that is a hit with the true words is at least REVIEW;
  - a word with the operand that can still become a keyword of the rule (prefix and suffix agree) is REVIEW;
  - one that cannot is NONE or REVIEW (a superset is allowed, a hit lost is not);
  - a statement with no operand gives its exact result, and an exact hit elsewhere in the statement stays CONFIRM."""
from __future__ import annotations

import random

import pytest

from tsql_cases import proc, scan_only

OP = "\x01"          # the place of an unknown operand in a model text
NR = "NONE_OR_REVIEW"


def result(rid: str, text: str) -> str:
    got = {h.confidence for h in scan_only(rid)(text).hits}
    return "CONFIRM" if "CONFIRM" in got else "REVIEW" if got else "NONE"


def exec_text(sql: str) -> str:
    """EXEC of the statement; each OP becomes `' + @p + '`."""
    return proc("  EXEC('" + sql.replace("'", "''").replace(OP, "' + @p + '") + "');\n")


def can(prefix: str, suffix: str, target: str) -> bool:
    """The word `prefix <anything> suffix` can be `target` (the operand can be any text, also none)."""
    t, p, s = target.upper(), prefix.upper(), suffix.upper()
    return len(p) + len(s) <= len(t) and t.startswith(p) and t.endswith(s)


def holed(rng: random.Random, word: str, inner_from: int = 0):
    """(text with an operand at a random position of `word`, prefix, suffix)."""
    k = rng.randrange(inner_from, len(word) + 1)
    return word[:k] + OP + word[k:], word[:k], word[k:]


# Each builder returns (rule, sql, want). want is CONFIRM, REVIEW, NONE or NR.
def cfg002(rng):
    opt = rng.choice(["TRUSTWORTHY", "DB_CHAINING", "RECOVERY", "AUTO_CLOSE", "READ_ONLY"])
    val = rng.choice(["ON", "OFF"])
    hit_opts = ("TRUSTWORTHY", "DB_CHAINING")
    orig_hit = opt in hit_opts and val == "ON"
    slot = rng.choice(["opt", "val", "db", "none", "extra"])
    o, v, d = opt, val, rng.choice(["d", "[d e]", '"d e"'])
    can_hit = orig_hit
    if slot == "opt":
        o, p, s = holed(rng, opt)
        can_hit = orig_hit or (any(can(p, s, x) for x in hit_opts) and val == "ON")
    elif slot == "val":
        v, p, s = holed(rng, val)
        can_hit = orig_hit or (opt in hit_opts and can(p, s, "ON"))
    elif slot == "db":
        d = rng.choice(["d" + OP + "x", "[d" + OP + " e]", '"d' + OP + '"'])
    sql = f"ALTER DATABASE {d} SET {o} {v}"
    if slot == "extra":
        o2, _p, _s = holed(rng, "TRUSTWORTHY")
        return "TSQL-CFG-002", f"ALTER DATABASE d SET TRUSTWORTHY ON, {o2} {val}", "CONFIRM"
    if slot == "none":
        return "TSQL-CFG-002", sql, "CONFIRM" if orig_hit else "NONE"
    if slot == "db":                       # the hit is visible whatever the name holds; a non-hit may hide `SET TRUSTWORTHY ON` in the operand
        return "TSQL-CFG-002", sql, "CONFIRM" if orig_hit else NR
    return "TSQL-CFG-002", sql, "REVIEW" if can_hit else NR


def cfg003(rng):
    name, true_sa = rng.choice([("sa", True), ("SA", True), ("[sa]", True), ('"sa"', True), ("bob", False), ("sb", False),
                                ("[s a]", False), ("sam", False)])
    verb = rng.choice(["ENABLE", "DISABLE"])
    orig_hit = true_sa and verb == "ENABLE"
    slot = rng.choice(["name", "verb", "none"])
    n, v, can_hit = name, verb, orig_hit
    if slot == "name":
        inner = name.strip('[]"')
        k = len(name) - len(inner)
        lo = 1 if k else 0                                     # inside the brackets or quotes
        pos = rng.randrange(lo, lo + len(inner) + 1)
        n = name[:pos] + OP + name[pos:]
        pre, suf = name[:pos].strip('[]"'), name[pos:].strip('[]"')
        can_hit = orig_hit or (can(pre, suf, "SA") and verb == "ENABLE")
    elif slot == "verb":
        v, p, s = holed(rng, verb)
        can_hit = orig_hit or (true_sa and can(p, s, "ENABLE"))
    sql = f"ALTER LOGIN {n} {v}"
    if slot == "none":
        return "TSQL-CFG-003", sql, "CONFIRM" if orig_hit else "NONE"
    return "TSQL-CFG-003", sql, "REVIEW" if can_hit else NR


def log001(rng):
    val = rng.choice(["OFF", "ON"])
    slot = rng.choice(["state", "val", "name", "none"])
    st, v, a = "STATE", val, "a"
    can_hit = val == "OFF"
    if slot == "state":
        st, p, s = holed(rng, "STATE")
        can_hit = val == "OFF" or (can(p, s, "STATE") and val == "OFF")
    elif slot == "val":
        v, p, s = holed(rng, val)
        can_hit = val == "OFF" or can(p, s, "OFF")
    elif slot == "name":
        a = rng.choice(["a" + OP + "b", "[a" + OP + " b]"])
    sql = f"ALTER SERVER AUDIT {a} WITH ({st} = {v})"
    if slot in ("none", "name"):
        return "TSQL-LOG-001", sql, "CONFIRM" if val == "OFF" else "NONE"
    return "TSQL-LOG-001", sql, "REVIEW" if can_hit else NR


def crypto002(rng):
    alg = rng.choice(["DES", "RC4", "TRIPLE_DES", "RC2", "DESX", "AES_256", "AES_128"])
    weak = ("DES", "DESX", "TRIPLE_DES", "TRIPLE_DES_3KEY", "RC2", "RC4", "RC4_128")
    orig_hit = alg in weak
    slot = rng.choice(["alg", "key", "name", "none"])
    a, kw, k = alg, "ALGORITHM", "k"
    can_hit = orig_hit
    if slot == "alg":
        a, p, s = holed(rng, alg)
        can_hit = orig_hit or any(can(p, s, w) for w in weak)
    elif slot == "key":
        kw, p, s = holed(rng, "ALGORITHM")
    elif slot == "name":
        k = "k" + OP + "k"
    sql = f"CREATE SYMMETRIC KEY {k} WITH {kw} = {a} ENCRYPTION BY CERTIFICATE c"
    if slot in ("none", "name"):
        return "TSQL-CRYPTO-002", sql, "CONFIRM" if orig_hit else "NONE"
    if slot == "key":
        return "TSQL-CRYPTO-002", sql, "REVIEW" if orig_hit else NR
    return "TSQL-CRYPTO-002", sql, "REVIEW" if can_hit else NR


def crypto001(rng):
    alg = rng.choice(["MD5", "MD2", "SHA1", "SHA", "SHA2_256", "SHA2_512"])
    weak = ("MD2", "MD4", "MD5", "SHA", "SHA1")
    orig_hit = alg in weak
    slot = rng.choice(["alg", "col", "none"])
    a, c = alg, "c"
    can_hit = orig_hit
    if slot == "alg":
        a, p, s = holed(rng, alg)
        can_hit = orig_hit or any(can(p, s, w) for w in weak)
    elif slot == "col":
        c = rng.choice(["c" + OP, OP + "c", "[c" + OP + " d]"])
    sql = f"SELECT HASHBYTES('{a}', {c}) FROM t"
    if slot in ("none", "col"):
        return "TSQL-CRYPTO-001", sql, "CONFIRM" if orig_hit else "NONE"
    return "TSQL-CRYPTO-001", sql, "REVIEW" if can_hit else NR


def cfg001(rng):
    opt, val, hit = rng.choice([("xp_cmdshell", "1", True), ("clr strict security", "0", True), ("xp_cmdshell", "0", False),
                                ("show advanced options", "1", False)])
    slot = rng.choice(["opt", "none"])
    o = opt
    if slot == "opt":
        o, _p, _s = holed(rng, opt)
        return "TSQL-CFG-001", f"EXEC sp_configure '{o}', {val}", "REVIEW" if hit else NR
    return "TSQL-CFG-001", f"EXEC sp_configure '{o}', {val}", "CONFIRM" if hit else "NONE"


def log002(rng):
    slot = rng.choice(["opt", "none", "other"])
    if slot == "opt":
        o, _p, _s = holed(rng, "default trace enabled")
        return "TSQL-LOG-002", f"EXEC sp_configure '{o}', 0", "REVIEW"
    if slot == "other":
        o, _p, _s = holed(rng, "show advanced options")
        return "TSQL-LOG-002", f"EXEC sp_configure '{o}', 0", NR
    return "TSQL-LOG-002", "EXEC sp_configure 'default trace enabled', 0", "CONFIRM"


def crypto004(rng):
    arg = rng.choice(["c" + OP, OP + "c", "[c" + OP + " d]", "c"])
    return "TSQL-CRYPTO-004", f"SELECT PWDENCRYPT({arg}) FROM t" + rng.choice(["", OP + "x"]), "CONFIRM"


def crypto003_list(rng):
    """A list of items after ENCRYPTION BY. An item is a certificate (name), a literal password, a placeholder or a variable.
    An operand in a name or in the word PASSWORD makes what follows uncertain: a literal password before it is CONFIRM, one
    after it is REVIEW (the operand may have been an item of its own kind), and a literal password with a word that can be PASSWORD
    is REVIEW."""
    m = rng.randrange(1, 6)
    kinds = [rng.choice(["cert", "sym", "lit", "ph", "var"]) for _ in range(m)]
    holes = {rng.randrange(m)} if rng.random() < 0.75 else set()
    if rng.random() < 0.2:
        holes.add(rng.randrange(m))
    items, unc_before, want = [], False, None
    maybe_lit = False                       # a PASSWORD = literal whose word may be PASSWORD (it has the operand)
    for i, k in enumerate(kinds):
        h = i in holes
        if k == "cert":
            nm = "c" + rng.choice(["x", "yz"])
            if h:
                kk = rng.randrange(len(nm) + 1)
                nm = nm[:kk] + OP + nm[kk:]
            if rng.random() < 0.5:
                nm = "[" + nm + "]"
            items.append("CERTIFICATE " + nm)
            unc_before = unc_before or h
        elif k == "sym":
            w = "SYMMETRIC KEY s1"
            if h:
                kk = rng.randrange(len(w) + 1)
                w = w[:kk] + OP + w[kk:]
            items.append(w)
            unc_before = unc_before or h
        elif k == "lit":
            w = "PASSWORD"
            if h:
                w = holed(rng, "PASSWORD")[0]
            items.append(f"{w} = 'x1'")
            if h:
                maybe_lit = True
                unc_before = True
            elif want is None:
                want = "REVIEW" if unc_before else "CONFIRM"
        else:
            w = "PASSWORD"
            if h:
                w = holed(rng, "PASSWORD")[0]
                unc_before = True
            items.append(w + (" = '$(P)'" if k == "ph" else " = @p"))
    if want is None:
        want = "REVIEW" if maybe_lit else NR
    elif want == "CONFIRM":
        pass
    sql = "CREATE SYMMETRIC KEY k WITH ALGORITHM = AES_256 ENCRYPTION BY " + ", ".join(items)
    return "TSQL-CRYPTO-003", sql, want


def crypto003_func(rng):
    """ENCRYPTBYPASSPHRASE with a passphrase that is partly literal and partly an operand: a hit, never NONE. A passphrase of
    operands only is no hit (nothing hard coded)."""
    pass_ = rng.choice(["key1", "Secret_9", "hunter22"])
    k = rng.randrange(len(pass_) + 1)
    if rng.random() < 0.2:
        return "TSQL-CRYPTO-003", f"SELECT ENCRYPTBYPASSPHRASE({OP}, c) FROM t", "NONE"
    return "TSQL-CRYPTO-003", f"SELECT ENCRYPTBYPASSPHRASE(N'{pass_[:k]}{OP}{pass_[k:]}', c) FROM t", "HIT"


BUILDERS = [cfg002, cfg003, log001, crypto002, crypto001, cfg001, log002, crypto004, crypto003_list, crypto003_func]


def acceptable(got: str, want: str) -> bool:
    if want == NR:
        return got in ("NONE", "REVIEW")
    if want == "HIT":
        return got in ("CONFIRM", "REVIEW")
    return got == want


@pytest.mark.parametrize("builder", BUILDERS, ids=[b.__name__ for b in BUILDERS])
@pytest.mark.parametrize("seed", range(3))
def test_an_unknown_operand_inside_a_word_or_a_name_gives_the_modelled_result(builder, seed):
    rng = random.Random(f"{builder.__name__}/{seed}")
    bad = []
    for n in range(80):
        rid, sql, want = builder(rng)
        got = result(rid, exec_text(sql))
        if not acceptable(got, want):
            bad.append((want, got, sql.replace(OP, "<?>")))
    assert not bad, bad[:5]


@pytest.mark.parametrize("builder", BUILDERS, ids=[b.__name__ for b in BUILDERS])
def test_no_hit_of_the_true_words_is_lost_when_an_operand_is_added_inside_a_word(builder):
    """The operand only adds text to the true statement, so a statement that is a CONFIRM without it is not NONE with it."""
    rng = random.Random(f"lost/{builder.__name__}")
    bad, seen = [], 0
    for n in range(80):
        rid, sql, _want = builder(rng)
        if OP not in sql or "$(" in sql:
            continue
        if result(rid, proc("  " + sql.replace(OP, "") + ";\n")) != "CONFIRM":
            continue
        seen += 1
        got = result(rid, exec_text(sql))
        if got == "NONE":
            bad.append((rid, sql.replace(OP, "<?>")))
    assert seen > 0 or builder in (crypto003_func, crypto004)
    assert not bad, bad[:5]
