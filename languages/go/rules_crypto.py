"""Go crypto and TLS configuration rules: GO-CRY-001 to 008.

The rules read the watch facts (``calls`` and ``composites``) and never skip one because a type did not resolve.
A finding is definite (``confidence=None``) only when the fact was resolved by the type checker or the deciding
value is a literal written at that spot in a run that is not degraded (``watch.confidence``). Anything the scanner
cannot decide is reported at ``"REVIEW"`` with the reason in the description. A value that is not a constant is
never taken as safe.
"""
from __future__ import annotations

import re

from core.models import Finding
from languages.go import watch
from languages.go.facts import CallFact, CompositeFact, Value
from languages.go.model import GoModel
from languages.go.tables import _tokens, load_tables, pkg_candidates

REVIEW = watch.REVIEW

_MIN_TLS = 0x0303                   # TLS 1.2
_MIN_RSA_BITS = 2048
_MIN_BCRYPT_COST = 10
_MIN_SCRYPT_N = 32768
_MIN_ARGON2_KIB = 19456
_BCRYPT_NAMES = {"DefaultCost": 10, "MinCost": 4, "MaxCost": 31}   # bcrypt's own constants, when the value is unknown
_PASSWORD_TOKENS = frozenset({"password", "passwd", "pwd", "passphrase"})
_MAKE_BYTES = re.compile(r"^make\(\s*\[\]byte\s*,")

# A judgement of one setting: (state, confidence, detail). state is True (risky), False (fine) or None (unknown).
Judged = tuple["bool | None", "str | None", str]


# -- small readers ----------------------------------------------------------------------------------------------
def _num(v: Value) -> int | None:
    c = v.const
    if c is None or isinstance(c, bool):
        return None
    if isinstance(c, (int, float)):
        return int(c) if c == int(c) else None
    s = str(c).strip()
    for base in (10, 0):
        try:
            return int(s, base)
        except ValueError:
            continue
    return None


def _bool(v: Value) -> bool | None:
    c = v.const
    if isinstance(c, bool):
        return c
    return {"true": True, "false": False}.get(c) if isinstance(c, str) else None


def _how(v: Value) -> str:
    """Where a value came from, for the description."""
    if v.const is None:
        return f"an expression that is not a constant (`{v.text}`)"
    if watch._is_literal(v):
        return f"the literal `{v.text}`"
    return f"the constant `{v.text}` (value {v.const})"


def _why_review(fact, degraded: bool, *values: Value) -> str:
    """Why a risky setting is not definite."""
    if any(v.const is None for v in values):
        return " It is REVIEW because the value is not a constant the scanner can read."
    if degraded:
        return " It is REVIEW because this run is degraded (no type information) and the value is not a literal at that spot."
    if fact.resolution != "type":
        return " It is REVIEW because the code was matched by import path and name only; the type checker did not resolve it."
    return " It is REVIEW because the value is not a literal written at that spot and the type checker gave no constant."


def _make(rule: str, severity: str, title: str, detail: str, fact, conf: str | None, note: str = "") -> Finding:
    return watch.finding(rule, severity, title, detail + (note if conf == REVIEW else ""), fact, conf)


# -- composites: tls.Config -------------------------------------------------------------------------------------
def _settings(comps: list[CompositeFact], field: str):
    """Every setting of ``field``: ``(value, fact, later values of the same variable)``."""
    out = []
    for fields in watch.facts_by_var(comps).values():
        sets = fields.get(field, [])
        for i, (v, c) in enumerate(sets):
            out.append((v, c, [x for x, _ in sets[i + 1:]], [f.line for _, f in sets[i + 1:]]))
    out += [(c.fields[field], c, [], []) for c in comps if not c.var and field in c.fields]
    return sorted(out, key=lambda t: (t[1].file, t[1].line))


def _set_where(c: CompositeFact, field: str) -> str:
    if c.origin == "assign":
        return f"an assignment to `{c.var}.{field}`"
    return f"a `{c.type_name}` literal"


def _field_findings(model: GoModel, rule: str, severity: str, field: str, title: str, judge) -> list[Finding]:
    """Judge every setting of ``field`` in the ``tls.Config`` values of ``rule``.

    A setting is judged on its own, so one that a later assignment seems to undo is still reported, at REVIEW:
    the assignment may sit on another path.
    """
    degraded = bool(model.degraded)
    out = []
    for v, c, later, later_lines in _settings(watch.composites_for(model, rule), field):
        state, conf, detail = judge(v, c, degraded)
        if state is False:
            continue
        note = ""
        if state is True and later and any(judge(x, c, degraded)[0] is not True for x in later):
            conf = REVIEW
            note = (f" A later assignment at line {later_lines[0]} sets it again, and the scanner cannot tell "
                    f"which one is in force.")
        if state is None:
            conf = REVIEW
        out.append(_make(rule, severity, title, f"{detail} Found in {_set_where(c, field)}.{note}", c, conf,
                         _why_review(c, degraded, *([v] if v.kind in ("const", "other") else []))
                         if state is True else ""))
    return out


def _judge_skip(v: Value, c: CompositeFact, degraded: bool) -> Judged:
    b = _bool(v)
    if b is False:
        return False, None, ""
    if b is None:
        return None, REVIEW, (f"`InsecureSkipVerify` is set from {_how(v)}, so the scanner could not tell whether "
                              f"certificate verification is off.")
    # A literal `true` in a composite literal is read from the source, so it stays definite in a degraded run.
    conf = watch.confidence(c, v, degraded=False if c.origin == "literal" else degraded)
    return True, conf, f"`InsecureSkipVerify` is true (from {_how(v)}): the client does not verify the server certificate."


def _judge_verify(v: Value, c: CompositeFact, degraded: bool) -> Judged:
    if v.kind == "nil":
        return False, None, ""
    if v.kind == "func" and v.returns and all(r == "nil" for r in v.returns):
        return (True, REVIEW if degraded else None,
                "`VerifyPeerCertificate` is a function whose every return is nil, so it accepts any certificate chain.")
    return None, REVIEW, (f"`VerifyPeerCertificate` is set to `{v.text}`; the scanner could not prove that it rejects "
                          f"an invalid certificate chain.")


def _judge_min_version(v: Value, c: CompositeFact, degraded: bool) -> Judged:
    n = _num(v)
    if n is None:
        return None, REVIEW, (f"`MinVersion` is set from {_how(v)}, so the scanner could not tell whether it is "
                              f"below TLS 1.2.")
    if n == 0 or n >= _MIN_TLS:      # 0 selects the default, which is TLS 1.2
        return False, None, ""
    return (True, watch.confidence(c, v, degraded=degraded),
            f"`MinVersion` is {n:#06x} (from {_how(v)}), below TLS 1.2 (0x0303).")


def _suite_tables() -> tuple[dict[str, int], dict[str, int]]:
    data = load_tables().watch.get("cipher_suites") or {}
    return data.get("insecure", {}), data.get("secure", {})


def _judge_suites(v: Value, c: CompositeFact, degraded: bool) -> Judged:
    insecure, secure = _suite_tables()
    ids = set(insecure.values())
    if v.kind == "nil":
        return False, None, ""
    if v.kind != "composite":
        return None, REVIEW, (f"`CipherSuites` is set from `{v.text}`, not a list written at that spot, so the scanner "
                              f"could not check it against Go's insecure suites.")
    weak: list[tuple[Value, str]] = []
    unknown: list[Value] = []
    for item in v.items:
        n = _num(item)
        name = item.names[-1] if item.names else ""
        if n is not None:
            if n in ids:
                weak.append((item, next((k for k, x in insecure.items() if x == n), item.text)))
        elif name in insecure and len(item.names) <= 2:
            weak.append((item, name))          # matched by name: the id is unknown, so never definite
        elif name not in secure:
            unknown.append(item)
    if not weak and not unknown:
        return False, None, ""
    parts = []
    if weak:
        parts.append("`CipherSuites` lists suites that `tls.InsecureCipherSuites()` returns: "
                     + ", ".join(f"`{n}`" for _, n in weak) + ".")
    if unknown:
        parts.append("It also lists " + ", ".join(f"`{u.text}`" for u in unknown)
                     + ", which the scanner could not match to a known suite.")
    if not weak or unknown:
        return (True if weak else None), REVIEW, " ".join(parts)
    return True, watch.confidence(c, *[w for w, _ in weak], degraded=degraded), " ".join(parts)


def _check_tls(model: GoModel) -> list[Finding]:
    return (
        _field_findings(model, "GO-CRY-006", "high", "InsecureSkipVerify",
                        "TLS certificate verification is disabled (InsecureSkipVerify)", _judge_skip)
        + _field_findings(model, "GO-CRY-006", "high", "VerifyPeerCertificate",
                          "TLS peer certificate callback accepts everything (VerifyPeerCertificate)", _judge_verify)
        + _field_findings(model, "GO-CRY-005", "medium", "MinVersion",
                          "TLS minimum version below 1.2 (MinVersion)", _judge_min_version)
        + _field_findings(model, "GO-CRY-005", "medium", "CipherSuites",
                          "TLS configured with insecure cipher suites (CipherSuites)", _judge_suites))


# -- calls ------------------------------------------------------------------------------------------------------
def _arg(c: CallFact, i: int) -> Value | None:
    return c.args[i] if len(c.args) > i else None


def _no_arg(c: CallFact, what: str) -> str:
    return f"`{c.name}` is used without its arguments in view (a function value), so {what} could not be read."


def _fills(calls: list[CallFact], c: CallFact, root: str) -> bool:
    """True when ``root`` is filled from crypto/rand earlier in the same function."""
    for f in calls:
        if (f.file, f.function) != (c.file, c.function) or f.line > c.line:
            continue
        if f.pkg == "crypto/rand" and f.name == "Read":
            target = _arg(f, 0)
        elif f.pkg == "io" and f.name == "ReadFull":
            src, target = _arg(f, 0), _arg(f, 1)
            if src is None or not src.names or src.names[-1] != "Reader":
                continue
        else:
            continue
        if target is not None and target.names and target.names[0] == root:
            return True
    return False


def _judge_iv(c: CallFact, v: Value, calls: list[CallFact], degraded: bool, what: str) -> Judged:
    if v.const is not None:
        return True, watch.confidence(c, v, degraded=degraded), f"{what} is {_how(v)}, the same value every time."
    if _MAKE_BYTES.match(v.text.strip()) or v.kind == "composite":
        return (True, None if c.resolution == "type" else REVIEW,
                f"{what} is `{v.text}`, a buffer that is never filled from crypto/rand, so it is the same every time.")
    root = v.names[0] if v.names else None
    if root and _fills(calls, c, root):
        return False, None, ""
    return None, REVIEW, (f"{what} is `{v.text}`; the scanner did not see it filled from crypto/rand "
                          f"(`rand.Read` or `io.ReadFull(rand.Reader, ...)`) earlier in this function.")


def _check_cipher(model: GoModel) -> list[Finding]:
    calls = watch.calls_for(model, "GO-CRY-003")
    degraded = bool(model.degraded)
    out = []
    for c in calls:
        title = detail = None
        state: bool | None = True
        conf: str | None = None
        if (c.pkg, c.name) in (("crypto/des", "NewCipher"), ("crypto/des", "NewTripleDESCipher")):
            title, detail = ("Weak block cipher: DES or 3DES",
                             f"`des.{c.name}` creates a DES cipher (56-bit key, or 3DES with a 64-bit block).")
        elif (c.pkg, c.name) == ("crypto/rc4", "NewCipher"):
            title, detail = "Weak stream cipher: RC4", "`rc4.NewCipher` creates an RC4 cipher, which is broken."
        elif c.pkg == "crypto/cipher" and c.name in ("NewCBCEncrypter", "NewCFBEncrypter"):
            title = "Constant or unproven IV (CBC and CFB)"
            v = _arg(c, 1)
            what = "the IV"
            state, conf, detail = (_judge_iv(c, v, calls, degraded, what) if v is not None
                                   else (None, REVIEW, _no_arg(c, "the IV")))
        elif c.pkg == "crypto/cipher" and c.recv == "AEAD" and c.name == "Seal":
            title = "Constant or unproven AEAD nonce (Seal)"
            v = _arg(c, 1)
            state, conf, detail = (_judge_iv(c, v, calls, degraded, "the nonce") if v is not None
                                   else (None, REVIEW, _no_arg(c, "the nonce")))
        else:
            continue
        if state is False:
            continue
        if state is None:
            conf = REVIEW
        # DES and RC4 are weak whatever the arguments are: a call is definite wherever it is found.
        iv = _arg(c, 1)
        out.append(_make("GO-CRY-003", "medium", title, detail, c, conf,
                         _why_review(c, degraded, *([iv] if iv is not None and iv.const is not None else []))
                         if state is True else ""))
    return out


# -- key sizes --------------------------------------------------------------------------------------------------
def _check_keys(model: GoModel) -> list[Finding]:
    degraded = bool(model.degraded)
    out = []
    for c in watch.calls_for(model, "GO-CRY-007"):
        if (c.pkg, c.name) == ("crypto/elliptic", "P224"):
            out.append(_make("GO-CRY-007", "medium", "Small elliptic curve (P-224)",
                             "`elliptic.P224()` selects the P-224 curve, about 112 bits of security; use P-256 or larger.",
                             c, None if c.resolution == "type" else REVIEW,
                             " It is REVIEW because the call was matched by import path and name only."))
        elif (c.pkg, c.name) == ("crypto/rsa", "GenerateKey"):
            v = _arg(c, 1)
            title = "RSA key shorter than 2048 bits (rsa.GenerateKey)"
            if v is None:
                out.append(_make("GO-CRY-007", "medium", title, _no_arg(c, "the key size"), c, REVIEW))
                continue
            n = _num(v)
            if n is None:
                out.append(_make("GO-CRY-007", "medium", title,
                                 f"The RSA key size is {_how(v)}, so the scanner could not tell whether it is below 2048 bits.",
                                 c, REVIEW))
            elif n < _MIN_RSA_BITS:
                out.append(_make("GO-CRY-007", "medium", title, f"The RSA key size is {n} bits (from {_how(v)}).",
                                 c, watch.confidence(c, v, degraded=degraded), _why_review(c, degraded, v)))
    return out


# -- password hashing -------------------------------------------------------------------------------------------
def _password_name(v: Value) -> str | None:
    for n in v.names:
        if _PASSWORD_TOKENS & set(_tokens(n)):
            return n
    return None


def _low(model: GoModel, c: CallFact, idx: int, what: str, minimum: int, unit: str, title: str,
         names: dict[str, int] | None = None) -> list[Finding]:
    degraded = bool(model.degraded)
    v = _arg(c, idx)
    if v is None:
        return [_make("GO-CRY-008", "medium", title, _no_arg(c, what), c, REVIEW)]
    n = _num(v)
    by_name = False
    if (n is None and names and len(v.names) == 2 and v.names[-1] in names
            and re.sub(r"\s+", "", v.text) == f"{v.names[0]}.{v.names[-1]}"):
        n, by_name = names[v.names[-1]], True       # bcrypt.MinCost and friends: the front end has no values
    if n is None:
        return [_make("GO-CRY-008", "medium", title,
                      f"The {what} is {_how(v)}, so the scanner could not tell whether it is below {minimum}{unit}.",
                      c, REVIEW)]
    if n >= minimum:
        return []
    conf = REVIEW if by_name else watch.confidence(c, v, degraded=degraded)
    return [_make("GO-CRY-008", "medium", title, f"The {what} is {n}{unit}, below {minimum}{unit} (from {_how(v)}).",
                  c, conf, _why_review(c, degraded, v) if not by_name else
                  " It is REVIEW because the value comes from a constant name the scanner could not evaluate.")]


def _check_hashing(model: GoModel) -> list[Finding]:
    out = []
    for c in watch.calls_for(model, "GO-CRY-008"):
        key = (c.pkg, c.name)
        if key == ("golang.org/x/crypto/bcrypt", "GenerateFromPassword"):
            out += _low(model, c, 1, "bcrypt cost", _MIN_BCRYPT_COST, "", "bcrypt cost below 10", _BCRYPT_NAMES)
        elif key == ("golang.org/x/crypto/scrypt", "Key"):
            out += _low(model, c, 2, "scrypt N", _MIN_SCRYPT_N, "", "scrypt cost N below 32768")
        elif c.pkg == "golang.org/x/crypto/argon2" and c.name in ("IDKey", "Key"):
            out += _low(model, c, 3, "argon2 memory", _MIN_ARGON2_KIB, " KiB", "argon2 memory below 19456 KiB")
        elif c.pkg in ("crypto/sha256", "crypto/sha512") and c.name.startswith("Sum"):
            v = _arg(c, 0)
            name = _password_name(v) if v is not None else None
            if name:
                out.append(_make("GO-CRY-008", "medium", "Plain SHA-2 used to hash a password",
                                 f"`{c.pkg.rpartition('/')[2]}.{c.name}` hashes `{v.text}`, a value named like a "
                                 f"password (`{name}`), with no salt and no work factor; use bcrypt, scrypt or argon2.",
                                 c, None if c.resolution == "type" else REVIEW,
                                 " It is REVIEW because the call was matched by import path and name only."))
    return out


# -- weak hashes ------------------------------------------------------------------------------------------------
_HASH_SENSITIVE = frozenset({"password", "passwd", "pwd", "passphrase", "token", "tokens", "signature", "sig",
                             "secret", "credential", "credentials", "otp", "apikey"})
_HASH_BENIGN = frozenset({"etag", "checksum", "cache", "fingerprint", "dedupe", "dedup", "gravatar", "avatar",
                          "integrity"})
_RAND_TOKENS = frozenset({"token", "id", "key", "nonce", "password", "passwd", "pwd", "secret", "otp", "salt", "uuid",
                          "guid", "session", "csrf", "sid", "apikey", "credential", "iv"})


def _name_tokens(names) -> set[str]:
    out: set[str] = set()
    for n in names:
        out.update(_tokens(n))
    return out


def _fn_name(c) -> str:
    """The last element of the enclosing function's name (``pkg.(*T).newToken`` gives ``newToken``)."""
    return (c.function or "").rpartition(".")[2]


def _sensitive_in(names, vocab) -> list[str]:
    return [n for n in names if vocab & set(_tokens(n))]


def _check_hashes(model: GoModel) -> list[Finding]:
    out: list[Finding] = []
    unclassified: dict[tuple, CallFact] = {}
    for c in watch.calls_for(model, "GO-CRY-001"):
        what = f"{c.pkg.rpartition('/')[2]}.{c.name}"
        direct = [n for a in c.args for n in a.names] + list(c.assigned_to)
        hit = _sensitive_in(direct, _HASH_SENSITIVE)
        fn_hit = _sensitive_in([_fn_name(c)], _HASH_SENSITIVE) if not hit else []
        if hit or fn_hit:
            algo = "MD5" if c.pkg == "crypto/md5" else "SHA1"
            title = f"{algo} used for a password, token or signature"
            where = f"a value named `{hit[0]}`" if hit else f"the function `{_fn_name(c)}`, whose name suggests it"
            detail = (f"`{what}` hashes {where}; {algo} is broken for this use (collisions, fast brute force). Use "
                      f"HMAC-SHA-256 or SHA-256 for tokens and signatures and bcrypt, scrypt or argon2 for passwords.")
            conf = None if (c.resolution == "type" and hit) else REVIEW
            note = ("" if conf is None else
                    " It is REVIEW because the call was matched by import path and name only." if c.resolution != "type"
                    else " It is REVIEW because only the name of the enclosing function suggests a password, token or signature.")
            out.append(_make("GO-CRY-001", "medium", title, detail, c, conf, note))
            continue
        if _name_tokens(direct + [_fn_name(c)]) & _HASH_BENIGN:
            continue
        key = (c.file, c.function) if c.function else (c.file, c.line)
        unclassified.setdefault(key, c)
    for c in unclassified.values():
        algo = "MD5" if c.pkg == "crypto/md5" else "SHA1"
        out.append(_make("GO-CRY-001", "low", f"{algo} used (purpose not known)",
                         f"`{c.pkg.rpartition('/')[2]}.{c.name}` is used in `{_fn_name(c) or 'package scope'}` and the "
                         f"scanner could not tell what it is for. It is fine for an ETag or a cache key, and not for a "
                         f"password, token or signature. REVIEW: check what the hash protects.", c, REVIEW))
    return out


# -- math/rand --------------------------------------------------------------------------------------------------
def _check_rand(model: GoModel) -> list[Finding]:
    out: list[Finding] = []
    for c in watch.calls_for(model, "GO-CRY-002"):
        direct = list(c.assigned_to)
        if c.name in ("Read", "Shuffle", "Perm"):
            direct += [n for a in c.args for n in a.names]
        hit = _sensitive_in(direct, _RAND_TOKENS)
        fn_hit = [] if hit else _sensitive_in([_fn_name(c)], _RAND_TOKENS)
        if not hit and not fn_hit:
            continue
        what = f"{c.pkg.rpartition('/')[2]}.{c.name}" if not c.recv else f"(*rand.Rand).{c.name}"
        where = f"`{hit[0]}`" if hit else f"the function `{_fn_name(c)}`"
        conf = None if c.resolution == "type" else REVIEW
        out.append(_make("GO-CRY-002", "medium", "math/rand used for a token, id or key",
                         f"`{what}` is a predictable generator, and its value goes to {where}. Anyone who sees a few "
                         f"outputs can predict the next ones. Use crypto/rand for tokens, ids, keys, nonces, "
                         f"passwords, one-time codes and salts.", c, conf,
                         " It is REVIEW because the call was matched by import path and name only; the type checker "
                         "did not resolve it."))
    return out


# -- hardcoded keys ---------------------------------------------------------------------------------------------
_KEY_CALLS = {                      # (pkg, recv, name) -> (argument index, title, what the key is for)
    ("crypto/aes", None, "NewCipher"): (0, "Hardcoded encryption key (aes.NewCipher)", "an AES key"),
    ("crypto/hmac", None, "New"): (1, "Hardcoded HMAC key (hmac.New)", "an HMAC key"),
    ("golang.org/x/crypto/chacha20poly1305", None, "New"): (0, "Hardcoded encryption key (chacha20poly1305)", "a ChaCha20-Poly1305 key"),
    ("golang.org/x/crypto/chacha20poly1305", None, "NewX"): (0, "Hardcoded encryption key (chacha20poly1305)", "a ChaCha20-Poly1305 key"),
    ("github.com/golang-jwt/jwt", "Token", "SignedString"): (0, "Hardcoded JWT signing key (SignedString)", "a JWT signing key"),
    ("github.com/dgrijalva/jwt-go", "Token", "SignedString"): (0, "Hardcoded JWT signing key (SignedString)", "a JWT signing key"),
}
_BYTES_LITERAL = re.compile(r'^(?:\[\]byte|string)\(\s*(?:"(?:[^"\\\n]|\\.)*"|`[^`]*`)\s*\)$')


def _key_row(c: CallFact):
    for (pkg, recv, name), row in _KEY_CALLS.items():
        if c.name == name and (c.recv or None) == recv and pkg in pkg_candidates(c.pkg or ""):
            return row
    return None


def _written_here(v: Value) -> bool:
    return watch._is_literal(v) or bool(_BYTES_LITERAL.match(v.text.strip()))


def _hardcoded(v: Value) -> tuple[bool, str]:
    """(True, redacted description of the value) when ``v`` is a constant key."""
    if v.const is not None:
        return True, watch.redact(v.const)
    if v.kind == "composite" and v.items and all(i.const is not None for i in v.items):
        return True, f"a byte list of {len(v.items)} constant values"
    return False, ""


def _check_keys_hardcoded(model: GoModel) -> list[Finding]:
    degraded = bool(model.degraded)
    out = []
    seen: set[tuple] = set()
    for c in watch.calls_for(model, "GO-CRY-004"):
        row = _key_row(c)
        if row is None or (c.file, c.line, c.name, c.closure_line) in seen:
            continue        # the front end gives one fact per candidate receiver package (golang-jwt and jwt-go)
        seen.add((c.file, c.line, c.name, c.closure_line))
        idx, title, what = row
        v = _arg(c, idx)
        if v is None or v.kind == "nil":
            continue
        is_const, shown_value = _hardcoded(v)
        if not is_const:
            continue
        spot = _written_here(v) or (v.kind == "composite" and all(_written_here(i) or watch._is_literal(i) for i in v.items))
        conf = None if (c.resolution == "type" or (not degraded and spot)) else REVIEW
        out.append(_make("GO-CRY-004", "high", title,
                         f"`{c.name}` is given {what} that is a constant in the source ({watch.shown(v)}; {shown_value}). "
                         f"Anyone with the code or the binary has the key. Load it from the environment or a secret "
                         f"store at start-up.", c, conf,
                         " It is REVIEW because the call was matched by import path and name only and the key is not a "
                         "literal written at that spot."))
    return out


def check_project(model: GoModel) -> list[Finding]:
    """Findings of GO-CRY-001 to 008 over the whole project."""
    return (_check_hashes(model) + _check_rand(model) + _check_keys_hardcoded(model)
            + _check_tls(model) + _check_cipher(model) + _check_keys(model) + _check_hashing(model))
