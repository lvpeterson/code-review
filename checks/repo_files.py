"""Sensitive files sitting in the scanned tree -- REPO-xxx.

Presence-based: a file on disk isn't necessarily committed. When the target
is a git checkout, its `.git/index` says which ones are tracked (those are
the ones in every clone and in history); untracked ones are still reported at
lower severity since they tend to leak via CI artifacts/images.

git itself is never started: it obeys the settings in the scanned `.git`, and
those can run commands or point at another machine.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
import struct
from pathlib import Path

from core.fsutil import _SKIP_DIRS, is_link, read_text_safe, walk_files
from core.models import Finding
from core.rulescan import make_finding, rel

_KEY_EXTS = {".key", ".p12", ".pfx", ".jks", ".jceks", ".bcfks", ".keystore", ".p8", ".ppk"}
_KEY_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
_PLAN = re.compile(r"(?i)(?:\.tfplan|^tfplan(?:\.\w+)?|^plan\.(?:out|cache|bin))$")


_MAX_INDEX_BYTES = 256 * 1024 * 1024
_MAX_INDEX_ENTRIES = 2_000_000


def _index_names(data: bytes) -> set[str] | None:
    """The file names in a git index (versions 2 and 3, SHA-1). None for anything else: a damaged file, another
    version, or an extension that must be understood to read it (split and sparse indexes)."""
    end = len(data) - 20
    if end < 12 or hashlib.sha1(data[:end], usedforsecurity=False).digest() != data[end:]:
        return None
    magic, version, count = struct.unpack_from(">4sII", data)
    if magic != b"DIRC" or version not in (2, 3) or count > _MAX_INDEX_ENTRIES:
        return None
    names: set[str] = set()
    pos = 12
    for _ in range(count):
        if pos + 62 > end:
            return None
        extended = struct.unpack_from(">H", data, pos + 60)[0] & 0x4000
        if extended and version == 2:
            return None
        start = pos + (64 if extended else 62)
        stop = data.find(b"\0", start, end)
        if stop <= start:
            return None
        names.add(data[start:stop].decode("utf-8", "surrogateescape"))
        pos += (stop - pos) // 8 * 8 + 8  # NUL-padded to a multiple of 8
    while pos < end:
        # An extension whose name starts with a capital letter may be skipped; any other may not.
        if pos + 8 > end or not data[pos:pos + 1].isupper():
            return None
        pos += 8 + struct.unpack_from(">I", data, pos + 4)[0]
    return names if pos == end else None


def _tracked(root: Path) -> set[str] | None:
    """Names tracked by the checkout at root; None when that cannot be told. A `.git` that is a file or a link
    points somewhere else and is not followed."""
    git = root / ".git"
    try:
        d, f = os.lstat(git), os.lstat(git / "index")
        if is_link(d) or is_link(f) or not stat.S_ISDIR(d.st_mode) or not stat.S_ISREG(f.st_mode) \
                or f.st_size > _MAX_INDEX_BYTES:
            return None
        return _index_names((git / "index").read_bytes())
    except OSError:
        return None


def scan_project(root: Path) -> list[Finding]:
    tracked = _tracked(root)
    checkout = os.path.lexists(root / ".git")
    findings: list[Finding] = []
    has_tf = False

    def sev(path: Path, high: str, low: str) -> tuple[str, str]:
        r = rel(path, root)
        if tracked is None and checkout:
            return high, ("present in the scanned tree (its .git file list could not be read -- confirm whether "
                          "it's committed)")
        if tracked is None:
            return high, "present in the scanned tree (not a git checkout -- confirm whether it's committed)"
        if r.replace("\\", "/") in tracked:
            return high, "tracked in git -- it's in every clone and stays in history after deletion"
        return low, "present on disk but not tracked by git -- check it doesn't ship in artifacts or images"

    for path in walk_files(root, _SKIP_DIRS | {".terraform"}):
        parts = path.parts
        if any(p in _SKIP_DIRS for p in parts):
            continue
        if path.is_dir():
            continue
        if ".terraform" in parts:
            continue
        name = path.name
        if path.suffix == ".tf":
            has_tf = True
        if name.endswith((".tfstate", ".tfstate.backup")):
            s, where = sev(path, "high", "medium")
            findings.append(make_finding(
                "REPO-001", s, f"Terraform state file: {name}",
                f"State holds every resource attribute in plaintext, including passwords, keys and "
                f"tokens marked sensitive. File is {where}. Move state to an encrypted remote backend, "
                "rotate anything it contains, and purge it from history.", rel(path, root), 1))
        elif path.suffix.lower() in _KEY_EXTS or name in _KEY_NAMES or (
                path.suffix.lower() in (".pem", ".crt", ".cer") and "PRIVATE KEY" in read_text_safe(path)[:20000]):
            s, where = sev(path, "high", "medium")
            findings.append(make_finding(
                "REPO-002", s, f"Private key / keystore file: {name}",
                f"Key material is {where}. Rotate the key/certificate and load it at runtime from a "
                "secrets manager, KMS or HSM.", rel(path, root), 1, "REVIEW" if path.suffix.lower() in (".jks", ".p12", ".pfx", ".bcfks", ".keystore") else None))
        elif name == ".env" or (name.startswith(".env.") and not name.endswith((".example", ".sample", ".template", ".dist"))):
            s, where = sev(path, "medium", "low")
            findings.append(make_finding(
                "REPO-003", s, f"Environment file: {name}",
                f"dotenv files usually hold credentials; this one is {where}.", rel(path, root), 1, "REVIEW"))
        elif _PLAN.search(name) or name == "crash.log":
            s, where = sev(path, "high", "medium")
            findings.append(make_finding(
                "REPO-004", s, f"Terraform plan / crash file: {name}",
                f"Saved plans and crash logs contain variable and resource values in plaintext. File is {where}.",
                rel(path, root), 1))

    if has_tf:
        gi = root / ".gitignore"
        text = read_text_safe(gi) if gi.exists() else ""
        missing = [p for p, rx in (("*.tfstate", r"tfstate"), (".terraform/", r"\.terraform\b"), ("*.tfplan", r"tfplan|plan"))
                   if not re.search(rx, text)]
        if missing:
            findings.append(make_finding(
                "REPO-005", "low", f".gitignore doesn't exclude {', '.join(missing)}",
                "One `git add .` away from committing state/plans/provider caches. Add them to .gitignore "
                "(nested .gitignore files aren't checked -- verify by hand if the repo uses them).",
                ".gitignore" if gi.exists() else ".", 1, "REVIEW"))
    return findings
