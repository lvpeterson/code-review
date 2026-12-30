"""SECRET-* over PHP and .env files.

The token rules (SECRET-001..004) read the whole text. The two rules for a secret-sounding name with a value
(SECRET-005, 006) get one line per name and value found here, for three reasons: their pattern takes far too long on
long words, a rule looks at the first match of a line only, and PHP has forms the pattern does not know
(`define('DB_PASSWORD', '...')`, `$config['password'] = '...'`).
"""
from __future__ import annotations

import re
from contextlib import nullcontext
from pathlib import Path

from checks import secrets
from checks.php.failed import Failed
from checks.php.files import PhpFiles, collect, read, scan_masked
from core.models import Finding
from core.rulescan import dedupe, mask_comments, rel, scan_text

_GENERIC = frozenset({"SECRET-005", "SECRET-006"})
_MAX_NAME = 200      # characters of a name (its end) and of a value (its start) that are judged
# the lookbehind makes a search start at the first character of a word only, so a long word is read once
_ASSIGNED = re.compile(r"""(?<![\w.-])(?P<name>[\w.-]+)["']?(?P<sep>\s*(?:\]\s*)?(?::=|=>|=|:))\s*"""
                       r"""(?P<q>["'])(?P<value>[^"'\n]{4,})(?P=q)""")
_DEFINED = re.compile(r"""(?i)\bdefine\s{0,20}\(\s{0,20}["'](?P<name>[\w.-]{1,200})["']\s{0,20},\s{0,20}"""
                      r"""(?P<q>["'])(?P<value>[^"'\n]{4,})(?P=q)""")
_SECRET_WORD = re.compile(secrets._SECRET_NAME, re.I)
_ENV_LINE = re.compile(r"\s*(?:export\s+)?(?P<name>[\w.-]+)\s*=(?P<value>.*)")
_CASTS = frozenset({"hashed", "encrypted"})
_RULE = re.compile(r"(?:required|nullable|sometimes|filled|present|confirmed|string|current_password|bail)"
                   r"(?:\|[a-z_]+(?::[^|]*)?)*\Z")
_LANG_FOLDERS = frozenset({"lang", "langs", "language", "languages", "translations", "locale", "locales", "i18n"})

_FOREIGN_WORDS = re.compile(r"[A-Za-z \-':.,()/\u0080-\U0010ffff]+")
_WORD = re.compile(r"[A-Z][a-z]+(?:-[A-Za-z]?[a-z]+)*:?")
_SQL = re.compile(r"(?i)\s*(?:SELECT\s.{1,150}?\sFROM|INSERT\s+INTO|DELETE\s+FROM|UPDATE\s+\S+\s+SET)\s")
# `'&token=' . $token . '`: what stands between the two texts
_BETWEEN = re.compile(r"\s*\.\s*(?:\$|\w+\().*[.\[(]\s*")
_COLUMN = re.compile(r"(?:^|_)(?:column|col|field)(?:_name)?_|(?:Column|Field)(?:Name)?$")
_COLUMN_NAMES = frozenset({"password", "passwd", "pass", "secret"})


def _label(value: str) -> bool:
    """One capitalised word, or words of another script or with accents: nothing with a digit or a sign in it, and
    no default password. A lower-case word stays, for it may be a password."""
    value = value.strip()
    if value.lower() in secrets._DEFAULT_CREDS:
        return False
    return len(value) <= 30 and bool(_WORD.fullmatch(value)) or (
        any(c > "\x7f" and c.isalpha() for c in value) and bool(_FOREIGN_WORDS.fullmatch(value)))


def _harmless(name: str, value: str, translated: bool) -> bool:
    """For `name => value`: a cast, a validation rule, or (in a translation file) a sentence or label."""
    return value in _CASTS or bool(_RULE.match(value)) or (
        translated and (" " in value.strip() or value.lower() == name.lower() or _label(value)))


def _judge(items: list, file: str) -> list[Finding]:
    """SECRET-005 and 006 for (line, name, value) items, each rewritten as one plain assignment."""
    rules = [r for r in secrets.secret_rules() if r.id in _GENERIC]
    items = [i for i in items if _SECRET_WORD.search(i[1][-_MAX_NAME:])]
    text = "\n".join(f'{name[-_MAX_NAME:]} = "{value[:_MAX_NAME]}"' for _, name, value in items)
    findings = scan_text(text, rules, file, "none")
    for f in findings:
        f.line = items[f.line - 1][0]
    return findings


def _named(masked: str, file: str) -> list[Finding]:
    """SECRET-005 and 006 for every secret-sounding name that PHP code gives a literal."""
    translated = bool(_LANG_FOLDERS & {p.lower() for p in Path(file).parts[:-1]})
    sure, review = [], []        # (line, name, value)
    for number, line in enumerate(masked.split("\n"), start=1):
        for m in _ASSIGNED.finditer(line):
            name, value, sep = m.group("name"), m.group("value"), m.group("sep")
            if "]" in sep and re.search(r"\s", value.strip()):
                continue         # $errors['password'] = 'Please enter a password'
            if sep.endswith("=>") and _harmless(name, value, translated):
                continue
            if _SQL.match(value) or line[max(0, m.start() - 1):m.start()] in ("?", "&") and _BETWEEN.fullmatch(value):
                continue
            # 'password' => 'password' is a field name as often as it is a default password
            same = sep.endswith("=>") and name.lower() == value.lower()
            same = same or value.lower() in _COLUMN_NAMES and bool(_COLUMN.search(name))
            (review if same else sure).append((number, name, value))
        sure += [(number, m.group("name"), m.group("value")) for m in _DEFINED.finditer(line)]
    out: dict[tuple, Finding] = {}
    for items, certain in ((sure, True), (review, False)):
        for f in _judge(items, file):
            if not certain and f.check_id == "SECRET-006":
                f.severity, f.confidence = "medium", "REVIEW"
            out.setdefault((f.check_id, f.line), f)
    return list(out.values())


def scan_env_text(text: str, file: str) -> list[Finding]:
    items = []
    for number, line in enumerate(text.split("\n"), start=1):
        m = _ENV_LINE.match(line)
        if not m:
            continue
        value = m.group("value").strip()
        if value[:1] in ("'", '"'):
            value = value[1:].partition(value[0])[0]
        else:
            value = re.split(r"\s#", value, maxsplit=1)[0].strip()
        items.append((number, m.group("name"), re.sub(r"[\"']", "x", value)))
    return sorted(dedupe(scan_masked(mask_comments(text, "hash"), _token_rules(), file) + _judge(items, file)),
                  key=lambda f: f.line)


def _token_rules() -> list:
    return [r for r in secrets.secret_rules() if r.id not in _GENERIC]


def scan_php_text(text: str, file: str) -> list[Finding]:
    masked = mask_comments(text, "hcl")
    return sorted(scan_masked(masked, _token_rules(), file) + _named(masked, file), key=lambda f: f.line)


def scan(root: Path, found: PhpFiles | None = None, failed: Failed | None = None) -> tuple[list[Finding], list]:
    """(findings, [(path, why)] for the files that were not read in full). With `failed`, an error costs one file."""
    found = found or collect(root)
    findings, cut = [], []
    for i, path in enumerate(found.sources + found.env):
        text, why = read(path)
        if why:
            cut.append((path, why))
        judge = scan_php_text if i < len(found.sources) else scan_env_text
        with failed.only("looking for stored credentials", rel(path, root)) if failed else nullcontext():
            findings += judge(text, rel(path, root))
    return findings, cut
