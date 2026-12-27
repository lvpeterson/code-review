"""Parsing for the Python engine: ast.parse, classification of
why a file did not parse, and a regex REVIEW fallback for unparsed files.

A file that cannot be parsed is never reported clean: it gets pattern checks
only (every finding confidence="REVIEW") and is listed in unparsed_note().
"""
from __future__ import annotations

import ast
import re
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from checks import secrets
from core.fsutil import read_text_safe
from core.models import Finding
from core.rulescan import LineRule, mask_comments, rel, scan_text

_TAIL = " This file could not be parsed, so this is a pattern match: verify by hand."


@dataclass
class ParsedFile:
    path: Path
    rel: str
    text: str
    tree: Optional[ast.Module]
    error: Optional[str]  # "python2" | "newer-syntax" | "syntax" | None


def quiet_parse(text: str, filename: str = "<unknown>", mode: str = "exec"):
    """``ast.parse`` for scanned text. Python's own warnings about it are silenced: they print the source line, which
    can hold a password."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(text, filename=filename, mode=mode)


def _try_parse(text: str, rel: str) -> Optional[ast.Module]:
    try:
        return quiet_parse(text, rel)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


_PY2 = [re.compile(p, re.MULTILINE) for p in (
    r"^\s*print\s+[^\s(=]",
    r"except\s+[\w.]+\s*,\s*\w+\s*:",
    r"^\s*exec\s+[\"'\w]",
    r"`[^`\n]+`",
    r"\bur[\"']",
    r"\b0[0-7]+\b",
    r"<>",
)]
_NEWER = [re.compile(p, re.MULTILINE) for p in (
    r"^\s*type\s+\w+(\[.*\])?\s*=",
    r"def\s+\w+\[",
    r"class\s+\w+\[",
    r"except\*",
)]


# `except A, B:` without parentheses is valid from Python 3.14. Each repetition needs a comma: linear.
_EXCEPT_LIST = re.compile(r"^[ \t]*except[ \t]+([\w.]+(?:[ \t]*,[ \t]*[\w.]+)+)[ \t]*:", re.MULTILINE)


def _classify(text: str) -> str:
    masked = mask_comments(text, "hash")
    listed = []

    def types(m: re.Match) -> str:
        """Blank a list of exception types; `except ValueError, e:` stays."""
        names = [n.strip() for n in m.group(1).split(",")]
        if len(names) < 3 and not all("." in n or n[:1].isupper() for n in names[1:]):
            return m.group(0)
        listed.append(m.start())
        return ""

    rest = _EXCEPT_LIST.sub(types, masked)
    if any(rx.search(rest) for rx in _PY2):
        return "python2"
    if listed or any(rx.search(masked) for rx in _NEWER):
        return "newer-syntax"
    return "syntax"


def parse_text(text: str, rel: str, path: Optional[Path] = None) -> ParsedFile:
    if text.startswith("﻿"):
        text = text[1:]
    p = path if path is not None else Path(rel)
    tree = _try_parse(text, rel)
    if tree is not None:
        return ParsedFile(p, rel, text, tree, None)
    return ParsedFile(p, rel, text, None, _classify(text))


def parse_file(path: Path, root: Path) -> ParsedFile:
    from core.rulescan import rel as _rel
    return parse_text(read_text_safe(path), _rel(path, root), path)


def _rule(rid: str, title: str, pattern: str, note: str, exclude: Optional[str] = None) -> LineRule:
    return LineRule(rid, "medium", title, pattern, note + _TAIL, confidence="REVIEW", exclude=exclude)


FALLBACK_RULES: list[LineRule] = [
    _rule("SQLI-001", "Possible SQL built from strings",
          r"""execute(many)?\(\s*(f["']|["'][^"']*["']\s*(%|\+|\.format))""",
          "A query assembled by formatting or concatenation is injectable. Use parameterized queries."),
    _rule("DESER-001", "Unsafe deserialization call",
          r"(c?pickle|marshal|dill|jsonpickle)\.(loads?|decode)\(",
          "Deserializing untrusted data with this library can execute code."),
    _rule("DESER-001", "Unsafe YAML load",
          r"yaml\.(load|unsafe_load|full_load)\(",
          "yaml.load without a safe loader can construct arbitrary objects. Use yaml.safe_load.",
          exclude=r"SafeLoader|CSafeLoader"),
    _rule("CMD-001", "Possible OS command execution",
          r"shell\s*=\s*True|os\.(system|popen)\(",
          "Shell command execution is injectable if any part of the command is user-controlled."),
    _rule("PY-INJ-001", "Dynamic code execution",
          r"\b(eval|exec)\(",
          "eval/exec on user-influenced input is code injection."),
    _rule("PY-CRY-006", "TLS certificate verification disabled",
          r"verify\s*=\s*False|_create_unverified_context|CERT_NONE",
          "Disabling certificate verification allows man-in-the-middle attacks."),
    _rule("CONFIG-001", "Debug mode enabled",
          r"^\s*DEBUG\s*=\s*True\b",
          "Debug mode exposes stack traces and internals."),
    _rule("PY-SSTI-001", "Template rendered from a string",
          r"render_template_string\(",
          "Rendering a user-influenced string as a template allows server-side template injection."),
    _rule("PY-XSS-001", "Output marked safe without escaping",
          r"\b(mark_safe|Markup)\(",
          "Marking data safe bypasses auto-escaping and can lead to cross-site scripting."),
]


def fallback_findings(pf: ParsedFile) -> list[Finding]:
    if pf.tree is not None:
        return []
    out = scan_text(pf.text, FALLBACK_RULES, pf.rel, "hash")
    out += scan_text(pf.text, secrets.secret_rules(), pf.rel, "hash")
    for f in out:
        f.confidence = "REVIEW"
    return out


def unparsed_note(files: list[ParsedFile]) -> Optional[str]:
    bad = [f for f in files if f.error]
    if not bad:
        return None
    n = len(bad)
    note = (f"{n} Python file(s) could not be parsed and got pattern checks only (findings marked REVIEW): "
            + ", ".join(f"{f.rel} ({f.error})" for f in bad[:20]))
    if n > 20:
        note += f", and {n - 20} more"
    return note + ". Python 2 files and syntax newer than this interpreter cannot be analyzed in depth."
