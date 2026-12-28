"""SECRET-* over PHP and .env files.

The shared rules read any `'password' => 'text'` as a credential. In PHP that is also how a validation rule, a cast, a
form label or a translation is written, so those exact forms are left out here, and nothing that only looks like them.
"""
from __future__ import annotations

import re
from pathlib import Path

from checks import secrets
from checks.php.files import PhpFiles, collect, read
from core.models import Finding
from core.rulescan import rel, scan_text

_PAIR = re.compile(r"""(?P<q>['"])(?P<name>[\w.*-]{1,200})(?P=q)\s*=>\s*(?P<v>['"])(?P<value>[^'"\n]*)(?P=v)""")
_CASTS = frozenset({"hashed", "encrypted"})
_RULE = re.compile(r"(?:required|nullable|sometimes|filled|present|confirmed|string|current_password|bail)"
                   r"(?:\|[a-z_]+(?::[^|]*)?)*\Z")
_LANG_FOLDERS = frozenset({"lang", "langs", "language", "languages", "translations", "locale", "locales", "i18n"})


def _harmless(pair: re.Match, translated: bool) -> bool:
    value = pair.group("value")
    if value in _CASTS or _RULE.match(value):
        return True
    # a sentence or a label; a translation file has no other use for the value
    return translated and (" " in value.strip() or _same(pair))


def _same(pair: re.Match) -> bool:
    return pair.group("name").lower() == pair.group("value").lower()


def scan_php_text(text: str, file: str) -> list[Finding]:
    """The harmless pairs are blanked before the scan: a rule looks at the first match of a line only, so one of them
    could hide a real credential behind it."""
    translated = bool(_LANG_FOLDERS & {p.lower() for p in Path(file).parts[:-1]})
    text = _PAIR.sub(lambda m: " " * len(m.group()) if _harmless(m, translated) else m.group(), text)
    # 'password' => 'password' is a field name as often as it is a default password: what only it causes is for review
    sure = scan_text(_PAIR.sub(lambda m: " " * len(m.group()) if _same(m) else m.group(), text),
                     secrets.secret_rules(), file, "hcl")
    have = {(f.check_id, f.line) for f in sure}
    review = [f for f in scan_text(text, secrets.secret_rules(), file, "hcl") if (f.check_id, f.line) not in have]
    for f in review:
        if f.check_id == "SECRET-006":
            f.severity, f.confidence = "medium", "REVIEW"
    return sorted(sure + review, key=lambda f: f.line)


def scan(root: Path, found: PhpFiles | None = None) -> tuple[list[Finding], list]:
    """(findings, [(path, why)] for the files that were not read in full)."""
    found = found or collect(root)
    findings, cut = [], []
    for path in found.sources + found.env:
        text, why = read(path)
        if why:
            cut.append((path, why))
        if path in found.env:
            findings += scan_text(text, secrets.secret_rules(bare_assignments=True), rel(path, root), "hash")
        else:
            findings += scan_php_text(text, rel(path, root))
    return findings, cut
