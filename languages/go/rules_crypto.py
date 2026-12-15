"""Go crypto and TLS configuration rules: GO-CRY-003, 005, 006, 007, 008.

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
from languages.go.tables import _tokens, load_tables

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


def check_project(model: GoModel) -> list[Finding]:
    """Findings of GO-CRY-003, 005, 006, 007 and 008 over the whole project."""
    return _check_tls(model) + _check_cipher(model) + _check_keys(model) + _check_hashing(model)
