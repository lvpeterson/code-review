"""JAVA-SEC-001 (hardcoded secret or credential), JAVA-CRY-003 (credentials sent over plain http://) and
JAVA-CRY-004 (short or literal HMAC signing secret).

Token formats are the patterns of checks/secrets.py, which the crypto family also uses; only the patterns are
taken, no SECRET-* id is emitted here. The crypto family reports literal JCA keys (SecretKeySpec, PBEKeySpec,
keystore passwords), so those are left to it. No finding holds more than the first two characters of a value.

A finding is certain when the value looks like a real credential, its target is named as one (or is a proven
signing call), or the value itself is a provider key or a password in a connection string, and it applies in
production. Samples, hashes, defaults behind a placeholder, other profiles, values that may be replaced and
anything linked by name only are REVIEW. JAVA-CRY-003 is always REVIEW."""
from __future__ import annotations

import re
from collections import defaultdict

from checks import secrets
from checks.javaengine import sites
from checks.javaengine.config import _profile_matches
from checks.javaengine.findings import java_finding
from checks.javaengine.ir import iter_types
from core.fsutil import read_text_safe
from core.rulescan import mask_comments

# -- names ------------------------------------------------------------------

# the last words of a name that holds a credential
_SECRET_END = re.compile(
    r"(?:password|passwd|passphrase|pwd|secret|secretkey|secretaccesskey|apikey|privatekey|signingkey|signkey|"
    r"encryptionkey|encryptkey|cipherkey|remembermekey|hmackey|jwtkey|token|credential|credentials)$")
_TOKEN_END = re.compile(r"token$")
_JWT_NAME = re.compile(r"jwt|jws|signingkey|signkey|hmac|tokensecret|tokenkey")


def _squash(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


def secret_name(name: str) -> bool:
    """`name` (an identifier, a property key, a header or field name) is one that holds a credential. It must
    END with the word: `passwordPattern`, `token-expiration` and `secret-name` describe one."""
    flat = _squash(name.rstrip("]0123456789["))
    # "pass" counts only as a word of its own (DB_PASS, db.pass), not inside "compass" or "bypass"
    return bool(_SECRET_END.search(flat)) or bool(re.search(r"(?:^|[._-])(?:jwt[._-]key|pass)$", name.lower()))


def _signing_name(name: str) -> bool:
    flat = _squash(name)
    return bool(_JWT_NAME.search(flat)) and bool(re.search(r"(?:secret|key|secretkey)$", flat))


# -- values -----------------------------------------------------------------

# in secrets.secret_rules() order: AWS key ID, private key, platform token, AWS secret key, then the name rules.
# They are picked by position: a quoted SECRET id here would count that rule as one of this family.
_LINE_RULES = secrets.secret_rules()
_BY_VALUE, _AWS_SECRET = _LINE_RULES[:3], _LINE_RULES[3]
_TOKEN_FORMAT = re.compile("|".join(
    [r.pattern for r in _BY_VALUE]
    + [r"\bsk_live_[0-9A-Za-z]{16}", r"\bAIza[0-9A-Za-z_-]{35}"]))
# "$NAME", "$a_name" and "$env.X" are references; "$ecretPass12" may be a password
_REFERENCE = re.compile(r"(?i:\{cipher\}|ENC\(|vault:|configserver:|secret:|sm:|ssm:|arn:|classpath:|file:|"
                        r"env:|keyvault:|%[A-Za-z_]+%|#\{|\{\{|@[\w.]+@$)|"
                        r"\$(?:[A-Z_][A-Z0-9_]*$|[a-z0-9]*_[a-z0-9_]*$|env[.:]|\()")
_HASH = re.compile(r"(?i)\{(?:bcrypt|argon2[^}]{0,20}|pbkdf2[^}]{0,20}|scrypt[^}]{0,20}|sha-?\d{0,3}|ssha\d{0,3}|md[45]|"
                   r"ldap)\}|\$2[abxy]\$\d\d\$|\$argon2")
# words of a name that say it describes a credential (a message, a code, a page) and does not hold one
_DESCRIBING = frozenset(
    "wrong invalid incorrect bad expired missing empty illegal mismatch error err msg message code regex regexp "
    "pattern rule format change reset update forgot modify perm permission authority column col field param "
    "header attr attribute url uri path page view route endpoint get find query check verify validate cache prefix "
    "label title".split())
_SENTENCE = re.compile(r"(?i)[,.!?:;]\s|[.!?]$|\b(?:password|passwd|secret|token|key|must|not|is|are|the|please|your|"
                       r"cannot|invalid|wrong|required|enter)\b")
_UPPER_CODE = re.compile(r"[A-Z]{2,}(?:[-_][A-Z0-9]+){1,8}")           # AUTH_NEEDED, ERR-4012
_KEY_PART = re.compile(r"[a-z][A-Za-z]*\d{0,3}|\d{1,3}")               # one part of user.resetPwd or api/v1
_CREDENTIAL_WORD = re.compile(r"pass|pwd|secret|token|key|credential")
_PEM = re.compile(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_KEY_BODY = re.compile(r"[A-Za-z0-9+/]{16}")
_PAGE = re.compile(r"(?i)\.(?:html?|jsp|ftl|vm|json|xml|do|action|css|js)$")
_KEY_FILE = re.compile(r"(?i)\.(?:pem|key|p12|pfx|jks|der|pub|crt|cer|keystore)$")
_CLASS_NAME = re.compile(r"(?:[a-z_][a-z0-9_]*\.){2,}[A-Z]\w*")
_PATH = re.compile(r"\.{0,2}/[\w./{}*-]*")
_HEADERS = {"authorization", "bearer", "basic", "cookie", "setcookie", "xauthtoken", "xcsrftoken", "xxsrftoken",
            "xapikey", "true", "false", "null", "none", "undefined", "required", "optional", "enabled", "disabled"}
_SAMPLES = {
    "admin", "administrator", "password", "password1", "passwd1", "password123", "passw0rd", "p@ssw0rd", "changeme",
    "changeit", "secret", "root", "toor", "default", "letmein", "welcome", "welcome1", "12345678", "123456",
    "qwerty", "postgres", "mysql", "oracle", "guest", "test", "test123", "admin123", "pass", "master", "demo",
    "user", "secretkey", "apikey", "token", "key", "example", "sample", "dummy", "sa",
}
_SAMPLE_PART = re.compile(r"(?i)change.?me|your[-_ ]|example|sample|dummy|placeholder|replace|redacted|todo|"
                          r"x{4}|\*{3}|^<.*>$|^test|[-_]test|test[-_]|abcdefg|1234567|secret.?key.?here")
_SAMPLE_WORD = re.compile(r"(?i)password|passwd|secret|token|apikey|api[-_]key|demo|test")


def _words(name: str) -> set:
    return {w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", name)}


def _random_like(part: str) -> bool:
    return len(part) >= 20 and all(re.search(c, part) for c in ("[a-z]", "[A-Z]", r"\d"))


def _field_name(v: str) -> bool:
    """A camel-case identifier with a credential word in it: confirmPwd, userPwd."""
    return bool(re.fullmatch(r"[A-Z]?[a-z]+(?:[A-Z][a-z]*)+", v)) \
        and bool(_words(v) & {"pwd", "pass", "passwd", "password", "secret", "token", "key"})


def _is_path(v: str) -> bool:
    if _KEY_FILE.search(v) and " " not in v:
        return True
    return bool(_PATH.fullmatch(v)) and not any(_random_like(x) for x in v.split("/"))


def _is_regex(v: str) -> bool:
    return bool(re.search(r"\[\^?(?:a-z|A-Z|0-9)", v)) or \
        (v.startswith("^") and v.endswith("$") and bool(re.search(r"[\[\]\\{}()*+?.|]", v[1:-1])))


def _is_file(v: str) -> bool:
    """The name of a key file. A bare `x.key` may just as well be a password."""
    return " " not in v and bool(_KEY_FILE.search(v)) and ("/" in v or "\\" in v or not v.lower().endswith(".key"))


def _bare_header(v: str) -> bool:
    """PEM header text with no key after it: code that strips or tests for the header."""
    found = list(_PEM.finditer(v))
    return bool(found) and not any(_KEY_BODY.search(v, m.end(), m.end() + 400) for m in found)


def _codeish(v: str) -> bool:
    """It may be a key, code, path, page, class, pattern or template rather than a secret."""
    if _PAGE.search(v) or _KEY_FILE.search(v) or _CLASS_NAME.fullmatch(v) or _UPPER_CODE.fullmatch(v) \
            or _is_regex(v) or re.search(r"%[sd]|\{\d\}", v) or not _squash(v):
        return True
    if v.startswith(("/", "./", "../")):
        return not any(_random_like(x) for x in v.split("/"))
    parts = re.split(r"[._:/\-]", v)
    return len(parts) > 1 and all(not p or _KEY_PART.fullmatch(p) for p in parts)


def judge(name: str, value: str) -> str | None:
    """None: not a credential (empty, a mask, a reference, a URL, a key file, or a case the README names). "sample":
    hardcoded, but it looks like a stand-in or a default. "hash": a password hash. "unsure": it may be a
    credential. "real"."""
    v = value.strip()
    if not v or set(v) <= {"*"} or "${" in v or _REFERENCE.match(v) or v.lower().startswith(("http://", "https://", "jdbc:")) \
            or _is_file(v) or _bare_header(v):
        return None
    token = _TOKEN_FORMAT.search(v)
    if token:
        if "EXAMPLE" in v:
            return None
        found = token.group(0)
        return "sample" if _SAMPLE_PART.search(found) or len(set(found[6:])) < 3 else "real"
    if _HASH.match(v):
        return "hash"
    flat = _squash(v)
    if flat in _HEADERS:
        return None
    if len(v.split()) >= 3:                                         # a message, or a passphrase
        return None if _SENTENCE.search(v) else "unsure"
    word = _squash(name)
    # a "token" is often the name of one (a header, an attribute, a session key): a real one has digits
    if _TOKEN_END.search(word) and not word.endswith("secrettoken") and not any(c.isdigit() for c in v) \
            and (len(v) < 20 or "_" in v or "-" in v):
        return None
    if _words(name) & _DESCRIBING:
        return "unsure"
    if flat in _SAMPLES or _SAMPLE_PART.search(v) or len(set(v)) < 3 or len(v) < 6 or " " in v \
            or v.isdigit() or flat == word:
        return "sample"
    if re.fullmatch(r"[A-Za-z_.\-]+", v) and _SAMPLE_WORD.search(v):
        return "sample"
    if v.startswith("$") or _codeish(v) or _PORT_LIKE.match(v) or _field_name(v):
        return "unsure"
    return "real"


def _names_itself(name: str, value: str) -> bool:
    """A constant that holds the NAME of a parameter or attribute: PASSWORD = "password"."""
    if any(c.isdigit() for c in value):
        return False
    a, b = _squash(name), _squash(value)
    # ADMIN_PASSWORD = "admin" is a password: only a value with the credential word in it is a name
    return bool(_CREDENTIAL_WORD.search(b)) and (a == b or (bool(re.fullmatch(r"[A-Za-z_.:\-]+", value)) and (b in a or a in b)))


def mask(value: str) -> str:
    shown = 2 if len(value) > 3 else 1 if len(value) > 1 else 0
    return f"'{value[:shown]}...' ({len(value)} characters)"


# -- collecting -------------------------------------------------------------

_DOUBT = {
    "sample": "The value looks like a sample or a default: check that no running system accepts it.",
    "unsure": "The name or the value may describe a message, a code or a reference: check that it is a credential.",
}


_REVOKE = " It has the format of a platform token or key: revoke it."


class _Out:
    """One finding per place and flaw: a secret (JAVA-SEC-001 or JAVA-CRY-004) and plain HTTP (JAVA-CRY-003) on one
    line are both kept. Of two secret findings certain wins over REVIEW, then JAVA-CRY-004 over JAVA-SEC-001."""

    def __init__(self):
        self.found: dict[tuple[str, int, bool], dict] = defaultdict(dict)     # place: {value: its strongest}
        self.taken: set[tuple[str, int, str]] = set()      # values the crypto family reports, where it does
        self.replaced: set[tuple[str, int]] = set()   # initial values of fields that something else sets
        self.reported: dict[tuple[str, str], list] = defaultdict(list)     # (file, value): [(line, certain)]

    def add(self, check_id, severity, title, text, file, line, confidence, value=None, weight=0):
        """`weight`: of several JAVA-CRY-003 on one line the heaviest stays."""
        if (file, line) in self.replaced and check_id != "JAVA-CRY-003":
            if check_id == "JAVA-SEC-001":
                severity = "medium"
            confidence = "REVIEW"
            text += " This is an initial value that may be replaced at start-up: check what is used."
        if value is not None:
            self.reported[(file, value)].append((line, confidence is None))
        key = (file, line, check_id == "JAVA-CRY-003")
        rank = (confidence is None, check_id == "JAVA-CRY-004", weight)
        old = self.found[key].get(value)
        if old is None or rank > old[0]:
            self.found[key][value] = (rank, check_id, severity, title, text, confidence)

    def known(self, value, file, line, certain, literal_lines) -> bool:
        """This literal is already reported, at least as strongly: on its line, or a line or two away at the
        declaration that holds it (a line with no literal of this value of its own)."""
        return any(was >= certain and (at == line or (abs(at - line) <= 2 and at not in literal_lines))
                   for at, was in self.reported.get((file, value), ()))

    def secret(self, name, value, where, file, line, *, confidence=None, why=""):
        """JAVA-SEC-001 for `value` given to `name`, if the value can be a credential."""
        verdict = judge(name, value)
        if verdict is None:
            return
        if verdict != "real":
            confidence = "REVIEW"
            why = f"{why} {_DOUBT.get(verdict, '')}".strip()
        token = _REVOKE if verdict == "real" and _TOKEN_FORMAT.search(value) else ""
        if verdict == "hash":
            text = (f"{where} holds a password hash, {mask(value)}. Whoever reads it can try to guess the password "
                    f"offline. Keep hashes out of the source and check that the password is strong. {why}")
        else:
            text = (f"{where} holds the literal value {mask(value)}.{token} Anyone who can read the source or the "
                    f"build can use it. Load it from the environment or a secret store and change the value. {why}")
        self.add("JAVA-SEC-001", "high" if confidence is None else "medium", "Hardcoded secret or credential",
                 text.strip(), file, line, confidence, value)

    def findings(self, model):
        out, texts = [], {}
        for key, entries in sorted(self.found.items()):
            file, line, _ = key
            entries = {v: e for v, e in entries.items()
                       if e[1] != "JAVA-SEC-001" or (file, line, v) not in self.taken}
            if not entries:
                continue
            first = max(entries, key=lambda v: entries[v][0])
            rank, check_id, severity, title, text, confidence = entries[first]
            for other in entries:
                if other != first:
                    token = _REVOKE if _TOKEN_FORMAT.search(other) and judge("secret", other) == "real" else ""
                    text += f" Another secret on this line: {mask(other)}.{token}"
            # an older finding may go only for a value that is reported here as strongly as this finding
            values = {v for v, e in entries.items() if v is not None and e[0] == rank}
            finding = java_finding(check_id, severity, title, text, file, line, confidence=confidence)
            if check_id != "JAVA-CRY-003" and file.endswith(".java"):
                if file not in texts:
                    texts[file] = mask_comments(read_text_safe(model.root / file), "c").split("\n")
                if 0 < line <= len(texts[file]):
                    finding.covers = _covers(finding, texts[file][line - 1], values)
            out.append(finding)
        return out


_SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3}


def _covers(finding, text: str, values: set) -> frozenset:
    """The SECRET-* line rules whose every hit on this line is a secret of this finding, which is as strong."""
    covered, kept = set(), set()
    for rule in _LINE_RULES:
        exclude = rule.rx("exclude")
        hits = [m for m in rule.rx().finditer(text) if not rule.keep or rule.keep(m)]
        if not hits or (exclude and exclude.search(text)):
            continue
        strong = (finding.confidence is None or rule.confidence is not None) \
            and _SEVERITY[finding.severity] >= _SEVERITY[rule.severity]
        for m in hits:
            if "value" in m.groupdict():
                found = m.group("value")
                same = any(found == v or found.endswith("}" + v) for v in values)
            elif rule is _AWS_SECRET:
                same = any(m.group(0).endswith(v) for v in values)
            else:
                same = any(m.group(0) in v for v in values)
            (covered if strong and same else kept).add(rule.id)
    return frozenset(covered - kept)


# -- application config -----------------------------------------------------

# the password runs to the last "@" before the path, so that one holding "@" is read whole
_URL_USER = re.compile(r"(?i)^[a-z][a-z0-9+.:-]{1,30}://[^/@\s:]{0,100}:([^/\s]{1,200})@(?=[^/@\s]*(?:[/?#;]|$))")
_URL_PARAM = re.compile(r"(?i)[?&;](?:password|pwd)=([^&;\s]{1,200})")
_ORACLE = re.compile(r"(?i)^jdbc:oracle:[a-z0-9]{1,10}:[^/@\s:]{1,100}/([^@\s]{1,200})@")
_PORT = re.compile(r"\d{1,5}[?#;][^=]{0,200}=")            # host:8080?mail=a@b.io is a port, not a password
_PORT_LIKE = re.compile(r"\d{1,5}[?#;]")                    # it may be either
_DEV_PROFILE = re.compile(r"(?i)(?:^|[-_,&| (])(?:dev|development|test|testing|local|ci|it|e2e|h2|demo)(?:$|[-_,&| )0-9])")
_DEFAULTED = re.compile(r"\$\{([^${}:]{1,200}):([^${}]{0,500})\}")
_TEMPLATE = re.compile(r"\{\w{0,30}\}|%[sdv]|<[^<>]{0,30}>|\$\w+|#\{.*|\$\{.*|:\w+")


def _resolve(text: str) -> str:
    """`text` with every `${x:default}` replaced by its default, nested ones included."""
    for _ in range(6):
        new = _DEFAULTED.sub(lambda m: m.group(2), text)
        if new == text:
            break
        text = new
    return text


def _defaulted(text: str):
    """(setting, default) when `text` is one placeholder with a literal default, else None."""
    m = re.match(r"\$\{([^${}:]{1,200}):", text)
    if not m or not text.endswith("}"):
        return None
    default = _resolve(text)
    return None if "${" in default else (m.group(1), default)


def _url_password(value: str) -> str | None:
    """The password written inside a URL or connection string."""
    user = _URL_USER.match(value)
    if user and _PORT.match(user.group(1)):
        user = None
    m = user or _ORACLE.match(value) or _URL_PARAM.search(value)
    return None if not m or _TEMPLATE.fullmatch(m.group(1)) else m.group(1)


class _Entry:
    def __init__(self, cv, key, confidence, why):
        self.cv, self.key, self.confidence, self.why = cv, key, confidence, why
        self.value, self.default_of = cv.value.strip(), None
        got = _defaulted(self.value)
        if got:
            self.default_of, self.value = got[0], got[1].strip()
            self.confidence = "REVIEW"
            self.why = (f"{self.why} It is the default behind ${{{self.default_of}}}: it is used where that "
                        "is not set.").strip()


def _config_entries(model) -> dict[str, list]:
    """{module dir: [_Entry]} of every literal-bearing setting, with what applies in production."""
    out = {}
    for module in model.modules:
        config = model.config_for(module.dir)
        all_entries = config.entries()
        active = set()
        for cv in all_entries:
            if cv.profile is None and _normal(cv.raw_key) in ("spring.profiles.active", "spring.profiles.include"):
                active |= {p.strip() for p in cv.value.split(",")}
        entries = []
        for cv in all_entries:
            key = cv.raw_key.partition(".")[2] if cv.raw_key.startswith("%") else cv.raw_key
            confidence, why = None, ""
            profile = cv.profile
            if profile is not None and not (profile in active and not _DEV_PROFILE.search(profile)) \
                    and not _profile_matches(profile):
                confidence, why = "REVIEW", f"It is set for the profile '{profile}', not for production."
            else:
                winner = config.get(key)
                if winner is not None and winner is not cv and winner.profile is not None \
                        and winner.value != cv.value:
                    confidence, why = "REVIEW", "The production profile replaces this value."
            entries.append(_Entry(cv, key, confidence, why))
        out[module.dir] = entries
    return out


def _normal(key: str) -> str:
    return ".".join(re.sub(r"[_\-]", "", part) for part in key.lower().split("."))


def _config_findings(entries: dict, used: dict, out: _Out) -> None:
    for module_dir, settings in entries.items():
        for e in settings:
            cv, value = e.cv, e.value
            sink = used.get((module_dir, _normal(e.key)))
            why = e.why
            if sink or _signing_name(e.key):
                size = len(value.encode())
                if sink and sink[2]:
                    size = min(size, _decoded(value))
                need = sink[1] if sink else 32
                if value and "${" not in value and not _REFERENCE.match(value) and not _is_path(value) \
                        and size < need:
                    confidence = e.confidence if sink and sink[0] else "REVIEW"
                    note = "" if sink else (" No call that uses it was found: check that it is the key of an HMAC "
                                            "algorithm.")
                    _short_key(out, f"The setting '{e.key}'", value, size, need, cv.file, cv.line, confidence,
                               f"{e.why}{note}")
                    if confidence is None:
                        continue
                    # a certain hardcoded secret is the stronger finding
                    why = f"{why} It is {size} bytes: an HMAC signing key needs {need}.".strip()
            resolved = _resolve(value)
            password = _url_password(resolved)
            if password:
                confidence, note = e.confidence, why
                if resolved != value and _url_password(value) != password:
                    confidence = "REVIEW"
                    note = f"{why} It is a default behind a placeholder.".strip()
                out.secret("password", password, f"The URL in the setting '{e.key}'", cv.file, cv.line,
                           confidence=confidence, why=note)
                continue
            if secret_name(e.key):
                name = e.key.rsplit(".", 1)[-1]
                name = name if secret_name(name) else e.key
            elif _TOKEN_FORMAT.search(value):
                name = "secret"
            else:
                continue
            out.secret(name, value, f"The setting '{e.key}'", cv.file, cv.line, confidence=e.confidence, why=why)


def _short_key(out, what, value, size, need, file, line, confidence, why=""):
    out.add("JAVA-CRY-004", "high", "Short or hardcoded HMAC signing secret",
            f"{what} is the signing secret {mask(value)}, {size} bytes where the algorithm needs {need}. A short "
            "key can be guessed from one signed token, and a key in the source lets its readers sign tokens and "
            f"sessions. Use at least {need} random bytes from a secret store. {why}".strip(), file, line, confidence,
            value)


def _decoded(text: str) -> int:
    return len(re.sub(r"[^A-Za-z0-9+/_-]", "", text)) * 3 // 4


# -- code -------------------------------------------------------------------

_VALUE = re.compile(r"\$\{([^${}:]{1,200})(?::([^${}]{0,500}))?\}")
_HMAC = {"HMAC256": 32, "HMAC384": 48, "HMAC512": 64, "HS256": 32, "HS384": 48, "HS512": 64}
_AUTH0 = "com.auth0.jwt.algorithms.Algorithm"
_JJWT_KEYS = "io.jsonwebtoken.security.Keys"
_SETTERS = re.compile(r"(?i)^(?:set|with)?(?:password|passwd|pwd|secret|clientsecret|apikey|apisecret|secretkey|"
                      r"accesskeysecret|secretaccesskey|privatekey|passphrase|credentials|storepassword|keypassword)$")
# constructors: qualified type -> (argument index of the secret, argument count)
_CONSTRUCTED = {
    "org.apache.http.auth.UsernamePasswordCredentials": (1, 2),
    "org.apache.hc.client5.http.auth.UsernamePasswordCredentials": (1, 2),
    "org.springframework.security.authentication.UsernamePasswordAuthenticationToken": (1, None),
    "org.springframework.security.core.userdetails.User": (1, None),
    "java.net.PasswordAuthentication": (1, 2),
    "javax.mail.PasswordAuthentication": (1, 2),
    "com.amazonaws.auth.BasicAWSCredentials": (1, 2),
}
_CRYPTO_OWNS = {"SecretKeySpec": (0,), "PBEKeySpec": (0,), "PasswordProtection": (0,)}


def _unwrap(expr):
    """(the expression behind the byte conversion, True when it was base64-decoded)."""
    decoded = False
    for _ in range(6):
        if not isinstance(expr, dict):
            break
        k, name = expr.get("k"), expr.get("name")
        if k == "cast":
            expr = expr.get("e")
        elif k == "call" and name in ("getBytes", "toCharArray", "trim") and expr.get("obj"):
            expr = expr.get("obj")
        elif k == "call" and name in ("decode", "parseBase64Binary", "decodeBase64") and len(expr.get("args") or []) == 1:
            decoded = True
            expr = expr["args"][0]
        else:
            break
    return expr, decoded


def _ref_name(expr) -> str | None:
    if not isinstance(expr, dict):
        return None
    if expr.get("k") == "name":
        return expr.get("id")
    if expr.get("k") == "field":
        return expr.get("name")
    return None


def _by_value(value: str):
    """(name, secret, what, confidence) for a literal that is known by its value alone, else None."""
    text = _resolve(value).strip()
    confidence = None if text == value.strip() else "REVIEW"
    password = _url_password(text) if "://" in text or text.startswith("jdbc:") else None
    if password:
        return "password", password, "A URL or connection string", confidence
    if _TOKEN_FORMAT.search(text) and not _bare_header(text):
        return "secret", text, "A string literal", confidence
    return None


class _Code:
    def __init__(self, model, entries: dict, out: _Out):
        self.model, self.entries, self.out = model, entries, out
        self.used: dict[tuple[str, str], tuple] = {}     # (module, key) -> (proven, bytes needed, base64 decoded)
        self._locals: dict[int, dict] = {}
        self._declared: dict[int, set] = {}
        self._fields: dict[int, dict] = {}
        self._types: dict[str, list] | None = None

    # where a value was written

    def locals_of(self, body) -> dict:
        """{name: (init expression, line)} of the locals that are never assigned again."""
        got = self._locals.get(id(body))
        if got is None:
            got, assigned, declared = {}, set(), set()
            for n in sites.walk(body.m.body or []):
                if n.get("k") == "local" and "name" in n:
                    declared.add(n["name"])
                if n.get("k") == "local" and n.get("init") is not None:
                    if n["name"] in got:
                        assigned.add(n["name"])
                    got[n["name"]] = (n["init"], n.get("line") or n["init"].get("line"))
                elif n.get("k") == "assign":
                    assigned.add(_ref_name(n.get("target")))
            self._declared[id(body)] = declared
            got = self._locals[id(body)] = {k: v for k, v in got.items() if k not in assigned}
        return got

    def declared_locals(self, body) -> set:
        self.locals_of(body)
        return self._declared[id(body)]

    def field_of(self, body, expr):
        name = _ref_name(expr)
        if name is None or (expr["k"] == "field" and (expr.get("obj") or {}).get("k") != "this"):
            return None
        fields = self._fields.get(id(body.t))
        if fields is None:
            fields = self._fields[id(body.t)] = {f.name: f for f in body.t.fields}
        return fields.get(name)

    def source(self, body, expr):
        """What an expression holds: ("literal", text, file, line, name), ("config", key, default, line) or None."""
        expr, _ = _unwrap(expr)
        if not isinstance(expr, dict):
            return None
        path = body.f.path
        if expr.get("k") == "lit":
            return ("literal", expr["v"], path, expr.get("line"), "") if expr.get("t") == "str" else None
        name = _ref_name(expr)
        if name is not None:
            if expr["k"] == "name":
                for p in body.m.params:
                    if p.name == name:
                        return self.from_value(body, p.annotations, p.line)
                local = self.locals_of(body).get(name)
                if local is not None:
                    init, line = local
                    init, _ = _unwrap(init)
                    values = sites.strings(body, init, self.model) if init.get("k") != "name" else None
                    if init.get("k") == "lit" and init.get("t") == "str":
                        values = [init["v"]]
                    if values and len(values) == 1:
                        return "literal", values[0], path, line, name
                    return self.source(body, init) if init.get("k") == "field" else None
                if name in self.declared_locals(body):
                    return None
            field = self.field_of(body, expr)
            if field is not None:
                got = self.from_value(body, field.annotations, field.line)
                if got:
                    return got
                # an assignment from a parameter carries its @Value (constructor injection)
                for n in self.assigned(body.t, name):
                    for p in n[0].params:
                        if p.name == n[1]:
                            got = self.from_value(body, p.annotations, p.line)
                            if got:
                                return got
                init = field.init
                if isinstance(init, dict) and init.get("k") == "lit" and init.get("t") == "str":
                    return "literal", init["v"], path, field.line, name
        values = sites.strings(body, expr, self.model)
        if values and len(values) == 1:
            line, file = expr.get("line"), path
            declared = self.declaration(body, expr)
            if declared:
                file, line = declared
            return "literal", values[0], file, line, name or ""
        return None

    def declaration(self, body, expr):
        """(file, line) of the constant a name or `Type.NAME` refers to."""
        field = self.field_of(body, expr)
        if field is not None:
            return body.f.path, field.line
        if expr.get("k") == "field":
            if self._types is None:
                self._types = {}
                for f in self.model.files:
                    for t in iter_types(f):
                        self._types.setdefault(t.name, []).append((f, t))
            for f, t in self._types.get(_ref_name(expr.get("obj")), ()):
                for fld in t.fields:
                    if fld.name == expr.get("name"):
                        return f.path, fld.line
        return None

    def assigned(self, t, field_name):
        """(constructor, name) of each `this.field = name` in the constructors of `t`."""
        for m in t.methods:
            if m.is_constructor:
                for n in sites.walk(m.body or []):
                    if n.get("k") == "assign" and _ref_name(n.get("target")) == field_name \
                            and (n.get("value") or {}).get("k") == "name":
                        yield m, n["value"]["id"]

    def from_value(self, body, annotations, line):
        a = sites.annotation(annotations, "Value")
        values = sites.strings(body, (a.args or {}).get("value"), self.model) if a else None
        text = values[0].strip() if values else ""
        m = _VALUE.fullmatch(text)
        got = _defaulted(text) or ((m.group(1), m.group(2)) if m else None)
        return ("config", got[0], got[1], line) if got else None

    # declarations

    def replaced_fields(self, f, t) -> None:
        """Mark the fields whose initial value a constructor, a setter binding or @Value can replace."""
        set_in_constructor = set()
        for m in t.methods:
            if m.is_constructor:
                params = {p.name for p in m.params}
                for n in sites.walk(m.body or []):
                    target = n.get("target") if n.get("k") == "assign" else None
                    if target and (target.get("k") == "field" or target.get("id") not in params):
                        set_in_constructor.add(_ref_name(target))
        bound = sites.annotation(t.annotations, "ConfigurationProperties") is not None
        lombok = sites.annotation(t.annotations, "Data", "Setter") is not None
        setters = {m.name for m in t.methods}
        for field in t.fields:
            if {"static", "final"} <= field.modifiers or t.kind == "interface":
                continue
            setter = lombok or sites.annotation(field.annotations, "Setter") is not None \
                or f"set{field.name[:1].upper()}{field.name[1:]}" in setters
            if field.name in set_in_constructor or (bound and setter) \
                    or sites.annotation(field.annotations, "Value") is not None:
                self.out.replaced.add((f.path, field.line))

    def declarations(self) -> None:
        for f in self.model.files:
            for t in iter_types(f):
                self.replaced_fields(f, t)
                for field in t.fields:
                    constant = t.kind == "interface" or {"static", "final"} <= field.modifiers
                    self.declared(f, t, None, field.name, field.init, field.line, field.annotations, constant)
                for m in t.methods:
                    for p in m.params:
                        self.declared(f, t, m, p.name, None, p.line, p.annotations, False)
                self.annotated(f, t.annotations)
                for x in (*t.fields, *t.methods):
                    self.annotated(f, x.annotations)
                for m in t.methods:
                    for p in m.params:
                        self.annotated(f, p.annotations)
        for body in sites.bodies(self.model):
            if body.m.name.startswith("<field "):
                continue
            for n in sites.walk(body.m.body or []):
                k = n.get("k")
                if k == "local" and n.get("init") is not None:
                    self.declared(body.f, body.t, body.m, n["name"], n["init"], n.get("line") or body.m.line, [], False)
                elif k == "assign" and n.get("op") == "=":
                    name = _ref_name(n.get("target"))
                    if name:
                        self.declared(body.f, body.t, body.m, name, n.get("value"), n.get("line") or body.m.line,
                                      [], False)
                elif k == "call" and n.get("name") == "equals" and len(n.get("args") or []) == 1:
                    self.compared(body, n)
                elif k == "return":
                    self.returned(body, n)

    def returned(self, body, n) -> None:
        """getPassword() { return "..."; }"""
        name, e = body.m.name, n.get("e") or {}
        if name.startswith("get") and e.get("k") == "lit" and e.get("t") == "str" and secret_name(name[3:]) \
                and not _names_itself(name[3:], e["v"]):
            self.out.secret(name[3:], e["v"], f"The value returned by {name}()", body.f.path,
                            n.get("line") or body.m.line, confidence="REVIEW",
                            why="Check that this method supplies a credential.")

    def literals(self) -> None:
        """Provider keys and passwords in connection strings are known by the value, wherever the literal stands."""
        hits = []
        for body in sites.bodies(self.model):
            joined = set()
            for n in sites.walk(body.m.body or []):
                if n.get("k") == "lit" and n.get("t") == "str":
                    got = _by_value(n["v"])
                    if got:
                        hits.append((got, body.f.path, n.get("line") or body.m.line))
                elif n.get("k") == "bin" and id(n) not in joined:          # a PEM key written over several literals
                    inner = list(sites.walk(n))
                    joined.update(map(id, inner))
                    parts = [x for x in inner if x.get("k") == "lit" and x.get("t") == "str"]
                    whole = "".join(x["v"] for x in parts)
                    if _PEM.search(whole) and not _bare_header(whole) \
                            and all(_bare_header(x["v"]) or not _PEM.search(x["v"]) for x in parts):
                        line = next(x.get("line") for x in parts if "-----" in x["v"]) or body.m.line
                        hits.append((("secret", whole, "A string literal", None), body.f.path, line))
        lines = defaultdict(set)
        for got, file, line in hits:
            lines[(file, got[1])].add(line)
        for got, file, line in hits:
            self.by_value(got, file, line, lines[(file, got[1])])

    def by_value(self, got, file, line, literal_lines=()) -> None:
        name, found, where, confidence = got
        if not self.out.known(found, file, line, confidence is None, literal_lines):
            self.out.secret(name, found, where, file, line, confidence=confidence)

    def declared(self, f, t, m, name, init, line, annotations, constant) -> None:
        for annotation_name, key in (("Value", "value"), ("ConfigProperty", "defaultValue")):
            a = sites.annotation(annotations, annotation_name)
            expr = (a.args or {}).get(key) if a else None
            values = self.model.index.string_values(expr, f, t) if expr else None
            if not values:
                continue
            text = values[0].strip()
            match = _defaulted(text) if annotation_name == "Value" else None
            if match:
                setting, default = match
                if default and (secret_name(setting) or secret_name(name)):
                    self.out.secret(name if secret_name(name) else setting, default,
                                    f"The default of @Value(\"${{{setting}}}\")", f.path, a.line, confidence="REVIEW",
                                    why="The default is used wherever the setting is missing.")
            elif annotation_name == "ConfigProperty":
                if secret_name(name):
                    self.out.secret(name, text, f"The defaultValue of @ConfigProperty on '{name}'", f.path, a.line,
                                    confidence="REVIEW", why="The default is used where the setting is missing.")
            elif "${" not in text and not text.startswith("#{") and secret_name(name):
                self.out.secret(name, text, f"@Value on '{name}'", f.path, a.line)
        if init is None or not secret_name(name):
            return
        expr, _ = _unwrap(init)
        if isinstance(expr, dict) and expr.get("k") == "cond":
            for arm in (expr.get("a") or {}, expr.get("b") or {}):
                if arm.get("k") == "lit" and arm.get("t") == "str" and not _names_itself(name, arm["v"]):
                    self.out.secret(name, arm["v"], f"One choice for '{name}'", f.path, line, confidence="REVIEW",
                                    why="Check when this literal is used.")
            return
        if not isinstance(expr, dict) or expr.get("k") not in ("lit", "bin"):
            return
        values = [expr["v"]] if expr.get("k") == "lit" and expr.get("t") == "str" else \
            self.model.index.string_values(expr, f, t, m) if expr.get("k") == "bin" else None
        if not values or len(values) != 1 or (constant and _names_itself(name, values[0])):
            return
        self.out.secret(name, values[0], f"'{name}'", f.path, line)

    def annotated(self, f, annotations) -> None:
        """Attributes such as @DataSourceDefinition(password = "...")."""
        for a in annotations:
            for key, expr in (a.args or {}).items():
                for n in sites.walk(expr):
                    got = _by_value(n["v"]) if n.get("k") == "lit" and n.get("t") == "str" else None
                    if got:
                        self.by_value(got, f.path, n.get("line") or a.line)
                if key != "value" and secret_name(key) and expr.get("k") == "lit" and expr.get("t") == "str":
                    self.out.secret(key, expr["v"], f"@{a.name}({key} = ...)", f.path, expr.get("line") or a.line)

    def compared(self, body, call) -> None:
        sides = [call.get("obj"), call["args"][0]]
        for literal, other in (sides, sides[::-1]):
            other, _ = _unwrap(other)
            name = _ref_name(other) or (other or {}).get("name") or ""
            if (literal or {}).get("k") == "lit" and literal.get("t") == "str" and secret_name(name) \
                    and not _names_itself(name, literal["v"]):
                self.out.secret(name, literal["v"], f"The comparison with '{name}'", body.f.path,
                                call.get("line") or body.m.line, confidence="REVIEW",
                                why="A credential compared with a literal is a password written into the code.")

    # calls

    def calls(self) -> None:
        for body in sites.bodies(self.model):
            for site in body.calls:
                if site.node["k"] == "new":
                    self.created(site)
                else:
                    self.called(site)

    def given(self, site, expr, name, what, *, confidence=None, why="") -> None:
        """A credential passed to a call."""
        expr, _ = _unwrap(expr)
        if not isinstance(expr, dict) or expr.get("k") not in ("lit", "name", "field", "bin"):
            return
        ref = _ref_name(expr)
        got = self.source(site.body, expr)
        if not got or got[0] != "literal":
            return
        value = got[1].removeprefix("{noop}")
        file, line = got[2], got[3] or site.line
        if ref is not None and secret_name(ref):
            if not _names_itself(ref, value):
                return                              # reported where it is declared
            file, line = site.file, site.line       # skipped there as a name, but used as the value here
        self.out.secret(name, value, what, file, line, confidence=confidence, why=why)

    def created(self, site) -> None:
        if site.name in _CRYPTO_OWNS:
            self.crypto_owned(site, site.args)
            return
        for qualified, (index, count) in _CONSTRUCTED.items():
            if site.name == qualified.rsplit(".", 1)[-1] and site.on(qualified) and len(site.args) > index \
                    and (count is None or len(site.args) == count):
                self.given(site, site.args[index], "password", f"The password of new {site.name}(...)")
        if site.name in ("MACSigner", "MACVerifier") and len(site.args) == 1:
            self.signing(site, site.args[0], 32, site.on("com.nimbusds.jose.crypto." + site.name), False)

    def crypto_owned(self, site, args) -> None:
        for index in _CRYPTO_OWNS[site.name]:
            if len(args) > index:
                got = self.source(site.body, args[index])
                if got and got[0] == "literal":
                    self.out.taken.add((got[2], got[3] or site.line, got[1]))
                elif got:
                    self.config_use(site, got, 32, False, False)

    def called(self, site) -> None:
        name, args = site.name, site.args
        if name in _HMAC and len(args) == 1:
            if site.on(_AUTH0):
                self.signing(site, args[0], _HMAC[name], True, False)
        elif name == "hmacShaKeyFor" and len(args) == 1:
            self.signing(site, args[0], 32, site.on(_JJWT_KEYS), False)
        elif name in ("signWith", "setSigningKey", "verifyWith") and args:
            self.jjwt(site)
        elif name == "getConnection" and len(args) == 3:
            if site.on("java.sql.DriverManager"):
                self.given(site, args[2], "password", "The password of DriverManager.getConnection")
        elif name in ("load", "getKey", "store", "setKeyEntry") and site.on("java.security.KeyStore"):
            for a in args:
                if a.get("k") == "call" and a.get("name") == "toCharArray":
                    got = self.source(site.body, a)
                    if got and got[0] == "literal":
                        self.out.taken.add((got[2], got[3] or site.line, got[1]))
        elif name == "setBasicAuth" and len(args) >= 2 or name in ("basicAuth", "basicAuthentication") and len(args) >= 2:
            self.given(site, args[1], "password", f"The password of {name}(...)")
        elif name == "basic" and len(args) >= 2 and site.on("okhttp3.Credentials"):
            self.given(site, args[1], "password", "The password of Credentials.basic(...)")
        elif name in ("setBearerAuth", "bearerAuth") and len(args) == 1:
            self.given(site, args[0], "accesstoken", f"The token of {name}(...)")
        elif name in ("getOrDefault", "getProperty") and len(args) == 2:
            self.defaulted(site, args[0], args[1])
        elif name == "orElse" and len(args) == 1:
            for n in sites.walk(site.node.get("obj") or {}):
                if n.get("k") == "call" and n.get("name") in ("getenv", "getProperty") and n.get("args"):
                    self.defaulted(site, n["args"][0], args[0])
                    break
        elif name == "encode" and len(args) == 1:
            outer = next((n.get("name") for n in site.inside if n.get("k") == "call"), "")
            if _SETTERS.match(outer) or site.on("org.springframework.security.crypto.password.PasswordEncoder",
                                                "org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder"):
                self.given(site, args[0], "password", "The password given to the password encoder")
        elif len(args) == 1 and _SETTERS.match(name):
            what = re.sub(r"^(?:set|with)", "", name)
            self.given(site, args[0], what, f"The argument of {name}(...)")
        elif name == "create" and len(args) == 2 \
                and site.on("software.amazon.awssdk.auth.credentials.AwsBasicCredentials"):
            self.given(site, args[1], "password", "The secret of AwsBasicCredentials.create")
        elif name in ("of", "entry") and len(args) % 2 == 0 \
                and (sites.simple(site.owner) or _ref_name(site.node.get("obj")) or "").endswith("Map"):
            for key_expr, value_expr in zip(args[::2], args[1::2]):
                self.put(site, key_expr, value_expr)
        elif name in ("put", "add", "param", "setParameter", "setProperty", "addFormDataPart") and len(args) == 2:
            self.put(site, args[0], args[1])
        elif name in ("header", "setHeader", "addHeader", "defaultHeader", "setRequestProperty") and len(args) == 2:
            key = sites.strings(site, args[0], self.model)
            got = self.source(site.body, args[1])
            if key and key[0].lower() == "authorization" and got and got[0] == "literal":
                m = re.match(r"(?i)(?:bearer|basic|token|apikey)\s+(\S+)$", got[1])
                if m:
                    self.out.secret("secret", m.group(1), "The Authorization header", got[2], got[3] or site.line)

    def put(self, site, key_expr, value_expr) -> None:
        key = sites.strings(site, key_expr, self.model)
        if key and secret_name(key[0]):
            self.given(site, value_expr, key[0], f"The value put under '{key[0]}'", confidence="REVIEW",
                       why="Check that this value is used as a credential.")

    def defaulted(self, site, key_expr, value_expr) -> None:
        key = sites.strings(site, key_expr, self.model)
        value = sites.strings(site, value_expr, self.model)
        if key and value and len(value) == 1 and secret_name(key[0]):
            self.out.secret(key[0], value[0], f"The fallback for '{key[0]}'", site.file, site.line,
                            confidence="REVIEW", why="The fallback is used wherever the variable or property is "
                                                     "not set.")

    def jjwt(self, site) -> None:
        args = site.args
        algorithm = next((a.get("name") or a.get("id") for a in args
                          if a.get("k") in ("field", "name") and (a.get("name") or a.get("id")) in _HMAC), None)
        key = args[0]
        if len(args) == 2:      # signWith(SignatureAlgorithm.HS256, key) or signWith(key, Jwts.SIG.HS256)
            key = args[1] if (args[0].get("name") or args[0].get("id")) in _HMAC else args[0]
        proven = any(_mentions_jjwt(n) for n in (site.node, *site.inside)) and \
            any(imp.startswith("io.jsonwebtoken.") for imp in site.body.f.imports)
        _, decoded = _unwrap(key)
        self.signing(site, key, _HMAC.get(algorithm, 32), proven, not decoded and _is_string(site, key, self))

    def signing(self, site, expr, need, proven, base64_string) -> None:
        inner, decoded = _unwrap(expr)
        got = self.source(site.body, inner)
        if got is None:
            return
        if got[0] == "config":
            self.config_use(site, got, need, proven, decoded or base64_string)
            return
        _, value, file, line, _name = got
        line = line or site.line
        if _REFERENCE.match(value) or "${" in value or not value:
            return
        size = _decoded(value) if decoded or base64_string else len(value.encode())
        where = f"The key of {site.name}(...) at line {site.line}"
        confidence = None if proven else "REVIEW"
        why = "" if proven else "The signing library could not be proven: check what this call does with the key."
        if size < need:
            _short_key(self.out, where, value, size, need, file, line, confidence, why)
        else:
            self.out.add("JAVA-CRY-004", "high", "Short or hardcoded HMAC signing secret",
                         f"{where} is a literal in the source, {mask(value)}. Anyone who can read the code can sign "
                         f"tokens and sessions that this application accepts. Load the key from a secret store and "
                         f"change it. {why}".strip(), file, line, confidence, value)

    def config_use(self, site, got, need, proven, base64_string) -> None:
        """A signing key read from a setting: judged on the literal in the config."""
        _, setting, default, line = got
        module = self.model.module_of(site.file).dir
        wanted = _normal(setting)
        self.used[(module, wanted)] = (proven, need, base64_string)
        if default and not any(_normal(e.key) == wanted for e in self.entries.get(module, ())):
            size = _decoded(default) if base64_string else len(default.encode())
            if size < need:
                _short_key(self.out, f"The default of ${{{setting}}}", default, size, need, site.file, line, "REVIEW",
                           "The default is used wherever the setting is missing.")


def _mentions_jjwt(node) -> bool:
    for n in sites.walk(node.get("obj") or {}):
        if n.get("k") == "name" and n.get("id") == "Jwts":
            return True
    return False


def _is_string(site, expr, code) -> bool:
    """JJWT's deprecated signWith/setSigningKey(String) base64-decodes the string."""
    if site.name == "verifyWith":
        return False
    if (expr or {}).get("k") == "lit":
        return expr.get("t") == "str"
    if site.body.type_of(expr) == "java.lang.String":
        return True
    name = _ref_name(expr)
    field = code.field_of(site.body, expr) if name else None
    return field is not None and field.type == "String"


# -- JAVA-CRY-003 -----------------------------------------------------------

_HTTP = re.compile(r"(?i)http://(?:([^/\s?#]{1,200})@)?(\[[0-9a-fA-F:]{2,45}\]|[^/:\s?#@\[\]]{1,253})")
_AUTH_CALLS = {"setBasicAuth", "setBearerAuth", "basicAuth", "bearerAuth", "basicAuthentication",
               "BasicAuthenticationInterceptor", "BasicAuthentication", "UsernamePasswordCredentials"}
_HEADER_CALLS = {"header", "setHeader", "addHeader", "defaultHeader", "setRequestProperty", "add", "set",
                 "addRequestProperty", "BasicHeader"}
_FORM_CALLS = {"add", "put", "param", "setParameter", "addFormDataPart", "addParameter", "BasicNameValuePair"}
# calls whose second argument is a value, not the request URL; calls whose URL is only text
_VALUE_CALLS = _HEADER_CALLS | _FORM_CALLS | {"setProperty", "addProperty", "setAttribute", "addAttribute"}
_NOT_REQUESTS = {"QName", "createElementNS", "addNamespaceDeclaration", "setNamespace", "queryParam",
                 "addQueryParameter", "equals", "equalsIgnoreCase", "startsWith", "contains", "replace",
                 "trace", "debug", "info", "warn", "error"}
# calls that set the URL of a request: a statement with one builds a request of its own
_TARGETS = {"uri", "url", "getForObject", "getForEntity", "postForObject", "postForEntity", "patchForObject",
            "exchange", "HttpGet", "HttpPost", "HttpPut", "HttpDelete", "HttpPatch", "URL"}
# calls whose first argument is the address the request goes to
_ADDRESS = {"uri", "url", "baseUrl", "target", "newBuilder", "getForObject", "getForEntity", "postForObject",
            "postForEntity", "postForLocation", "patchForObject", "exchange", "HttpGet", "HttpPost", "HttpPut",
            "HttpDelete", "HttpPatch", "HttpHead"}
_REST_ONLY = {"put", "delete", "execute"}                  # an address only on a RestTemplate
_WRAPPERS = {"create", "parse", "get", "of"}
# static request factories whose first argument is the address: simple name -> qualified types
_FACTORIES = {
    "RequestEntity": ("org.springframework.http.RequestEntity",),
    "RequestBuilder": ("org.apache.http.client.methods.RequestBuilder",),
    "Request": ("org.apache.http.client.fluent.Request", "org.apache.hc.client5.http.fluent.Request"),
    "Unirest": ("kong.unirest.Unirest", "kong.unirest.core.Unirest", "com.mashape.unirest.http.Unirest"),
}
_VERBS = {"get", "post", "put", "delete", "patch", "head", "options", "Get", "Post", "Put", "Delete", "Patch", "Head",
          "Options"}
_CLIENT_BUILDERS = {"WebClient", "RestClient", "HttpClient", "HttpRequest"}
_CRED_FIELDS = {"password", "passwd", "clientsecret", "token", "accesstoken", "refreshtoken", "apikey"}


def _wrapped(expr):
    """The text inside URI.create(x), new URL(x) and the like."""
    if len(expr.get("args") or []) == 1 and (expr.get("k") == "call" and expr.get("name") in _WRAPPERS
                                             or expr.get("k") == "new"
                                             and sites.simple(expr.get("type") or "") in ("URL", "URI")):
        return expr["args"][0]
    return expr


def _is_address(site, index) -> bool:
    """The argument is shown to be where the request goes."""
    if index:
        return False
    if site.name == "create":
        return _ref_name(site.node.get("obj")) in ("WebClient", "RestClient")
    return site.name in _ADDRESS or (site.name in _REST_ONLY
                                     and site.on("org.springframework.web.client.RestTemplate"))


def _builds_object(code, body, site) -> bool:
    """url(..), uri(..) and the like on an object that is being built set one of its fields, not an address."""
    if site.name not in ("url", "uri", "baseUrl", "target"):
        return False
    e = site.node.get("obj")
    for _ in range(60):
        e = _behind(code, body, e)
        if not isinstance(e, dict):
            return False
        if e.get("k") == "new":
            return site.name == "url" and not sites.simple(e.get("type") or "").endswith("Builder")
        if e.get("k") != "call":
            return False
        if e.get("name") in ("builder", "toBuilder") and _ref_name(e.get("obj")) not in _CLIENT_BUILDERS:
            return True
        e = e.get("obj")
    return False


def _http_url(body, expr, code):
    """(host, user info) when the expression is, or starts with, a fixed plain http:// URL."""
    if not isinstance(expr, dict):
        return None
    expr = _wrapped(expr)
    prefix_only = False
    while expr.get("k") == "bin":
        whole = sites.strings(body, expr, code.model)
        if whole:
            break
        expr, prefix_only = expr.get("l") or {}, True
    local = code.locals_of(body).get(expr.get("id")) if expr.get("k") == "name" else None
    if local:
        expr = _wrapped(local[0])
    values = sites.strings(body, expr, code.model)
    for value in values or ():
        m = _HTTP.match(value)
        # a host that the next part of the string could still extend is not known
        if m and (not prefix_only or len(value) > m.end()):
            return m.group(2), m.group(1)
    return None


def _credential(site, code) -> bool:
    name, args = site.name, site.args
    if name in _AUTH_CALLS:
        return bool(args)
    if not args:
        return False
    first = args[0]
    key = sites.strings(site, first, code.model)
    key = key[0] if key else ("authorization" if _ref_name(first) == "AUTHORIZATION" else "")
    if name in _HEADER_CALLS and key.lower() == "authorization":
        return len(args) >= 2
    return name in _FORM_CALLS and len(args) >= 2 and _squash(key) in _CRED_FIELDS


def _names(node) -> set:
    return {n["id"] for n in sites.walk(node) if n.get("k") == "name"} | \
        {n["name"] for n in sites.walk(node) if n.get("k") == "local" and "name" in n}


def _statements(body) -> list:
    """(ids of the nodes, local names used) of each simple statement of a body."""
    fields = {f.name for f in body.t.fields}
    out = []
    for s in sites.walk(body.m.body or []):
        if s.get("k") in ("local", "expr", "return", "throw"):
            out.append(({id(n) for n in sites.walk(s)}, _names(s) - fields))
    return out


class _Links:
    """Whether a URL and a credential are in one fluent chain or statement, or share a local variable. A statement
    that sets the URL of another request does not carry a link: two requests may share one client."""

    def __init__(self, body, creds):
        self.statements = _statements(body)
        nodes = {id(c.node) for c in creds}
        targets = {id(c.node) for c in body.calls if c.name in _TARGETS and c.args
                   and not str(sites.literal(c.args[0]) or "").startswith("/")}
        self.holding, self.parent, cred_names, self.with_cred = defaultdict(list), {}, set(), set()
        for index, (ids, names) in enumerate(self.statements):
            for node in ids:
                self.holding[node].append(index)
            if ids & nodes:
                self.with_cred.add(index)
            if ids & targets:
                continue
            first = None
            for name in names:
                if first is None:
                    first = name
                else:
                    self.parent[self.root(name)] = self.root(first)
            if ids & nodes:
                cred_names |= names
        self.cred_names = cred_names
        self.cred_roots = {self.root(n) for n in cred_names}

    def root(self, name):
        parent = self.parent
        while parent.setdefault(name, name) != name:
            parent[name] = name = parent[parent[name]]
        return name

    def linked(self, url_site) -> bool:
        own = self.holding.get(id(url_site.node), ())
        if any(i in self.with_cred for i in own):
            return True
        return any(name in self.cred_names or self.root(name) in self.cred_roots
                   for i in own for name in self.statements[i][1])


def _behind(code, body, expr):
    """The expression a local name stands for."""
    local = code.locals_of(body).get(expr.get("id")) if (expr or {}).get("k") == "name" else None
    return local[0] if local else expr


def _plain_http(code, out) -> None:
    for body in sites.bodies(code.model):
        urls, creds, opened, sent = [], [], set(), set()
        for site in body.calls:
            if site.name in ("openConnection", "openStream"):
                target = _behind(code, body, site.node.get("obj"))
                if (target or {}).get("name") == "toURL":
                    target = _behind(code, body, target.get("obj"))
                opened.add(id(target))
        for site in body.calls:
            if _credential(site, code):
                creds.append(site)
            if site.name in _NOT_REQUESTS:
                continue
            for index, a in enumerate(site.args[:2]):
                if index == 1 and len(site.args) == 2 and site.name in _VALUE_CALLS:
                    continue
                got = _http_url(body, a, code)
                address = _is_address(site, index) and not _builds_object(code, body, site)
                factory = _ref_name(site.node.get("obj")) if not index and site.name in _VERBS else None
                if factory not in _FACTORIES:
                    factory = None
                elif site.on(*_FACTORIES[factory]):
                    address = True
                if got and (address or factory or id(site.node) in opened
                            or not (site.name in _WRAPPERS and len(site.args) == 1)):
                    urls.append((site, got, address))
                    if address or factory:
                        sent.add(id(_behind(code, body, a)))     # new URI(..) behind it is not reported again
                    break
        links = None
        for site, (host, user), address in urls:
            if id(site.node) in sent and not address:
                continue
            address = address or id(site.node) in opened
            flat = host.strip("[]").lower()
            if flat in ("localhost", "0.0.0.0", "::1") or flat.startswith("127."):
                continue
            own = bool(user) and ":" in user
            if not own and not creds:
                continue
            inside_network = "." not in flat and ":" not in flat or flat.endswith((".local", ".internal", ".svc"))
            if links is None:
                links = _Links(body, creds)
            linked = own or links.linked(site)
            why = ""
            if inside_network:
                why = (" The host looks like a name inside one network or container setup: check whether the "
                       "traffic can leave a trusted link or a TLS proxy.")
            elif not linked:
                why = (" The URL and the credential are in the same method, but it could not be shown that they "
                       "go out in the same request: check that.")
            elif not address:
                why = " The http:// text is not shown to be the address of the request: check where it is sent."
            out.add("JAVA-CRY-003", "low" if inside_network else "high", "Credentials sent over plain HTTP",
                    f"A request to http://{host} carries credentials ({'in the URL' if own else 'header or form'}). "
                    f"Anyone on the path can read them. Use https.{why}", site.file, site.line, "REVIEW",   # never certain
                    weight=0 if inside_network else 2 if address and linked else 1)


def check(model, routes) -> list:
    out = _Out()
    entries = _config_entries(model)
    code = _Code(model, entries, out)
    code.declarations()
    code.calls()
    code.literals()
    _plain_http(code, out)
    _config_findings(entries, code.used, out)
    return out.findings(model)
