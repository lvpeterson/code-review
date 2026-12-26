"""A path written in scanned code, judged on its text before any filesystem call.

On Windows, resolving, testing or listing `\\\\host\\share` contacts that host and offers it the login hash, so a
string read from the code under review must never name such a path. Nothing here touches the filesystem for the
text being judged. A refused path is recorded on the project, for one note per scan."""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Optional

# Never handed to the filesystem: UNC and device paths, drive-relative paths and file: URLs.
NEVER_OPENED = re.compile(r"[\\/]{2}|\\\?\?\\|file:|[A-Za-z]:(?![\\/])", re.IGNORECASE)
_NT_OBJECT = re.compile(r"[\\/]\?\?[\\/]")                  # \??\ in any mix of separators
DEVICE = re.compile("(?:con|prn|aux|nul|conin\\$|conout\\$|(?:com|lpt)[0-9\u00b9\u00b2\u00b3]) *(?:[.:].*)?",
                    re.IGNORECASE)
MAX_TEXT = 1000
_REFUSED = "_refused_paths"
_SHOWN = 5


def outward(text: str) -> bool:
    """A spelling that can name a network, a device, another drive or a stream."""
    return ":" in text or "\0" in text or bool(NEVER_OPENED.match(text) or _NT_OBJECT.match(text))


def safe_name(part: str) -> bool:
    """One path component that means the same on every system: no drive or stream, no device, and no trailing dot
    or space, which Windows drops."""
    return not (":" in part or "\0" in part or part.endswith((".", " ")) or DEVICE.fullmatch(part))


def spellings(root: Path) -> set:
    """The ways the scan root itself is written. The root is the user's own choice, not scanned text."""
    return {os.path.normcase(str(Path(root).resolve())), os.path.normcase(os.path.abspath(root))}


def under(roots: set, path: str) -> Optional[str]:
    """What follows the root in `path` (normalised already), or None when it is not the root or under it."""
    folded = os.path.normcase(path)
    for r in roots:
        if folded == r:
            return ""
        prefix = r.rstrip(os.sep) + os.sep
        if folded.startswith(prefix):
            return path[len(prefix):]
    return None


def local_path(root: Path, base: Path, text: str) -> Optional[Path]:
    """The path `text` names from `base`, when its text alone keeps it under the scan root, else None.

    The same on every system: a backslash is a separator, and ".." is worked out on the text. The result is the
    very text that was judged, so the caller must use it and not join again."""
    if not text or len(text) > MAX_TEXT or "\0" in text or NEVER_OPENED.match(text) or _NT_OBJECT.match(text):
        return None
    text = text.replace("\\", "/")
    if os.name == "nt" and re.match(r"[A-Za-z]:/", text):
        joined = text                                       # it replaces the base: judged like any other
    elif text.startswith("/"):
        joined = os.path.splitdrive(os.path.abspath(base))[0] + text
    else:
        joined = os.path.join(os.path.abspath(base), text)
    joined = os.path.normpath(joined)
    rest = under(spellings(root), joined)
    if rest is None or not all(safe_name(p) for p in rest.split(os.sep) if p):
        return None
    return Path(joined)


def refuse(project, file: str, line: int, text: str) -> None:
    """Remember a path that was not opened."""
    project.__dict__.setdefault(_REFUSED, set()).add((str(file).replace("\\", "/"), line, text))


def refused_note(project) -> Optional[str]:
    got = project.__dict__.get(_REFUSED)
    if not got:
        return None
    places = sorted({(f, n) for f, n, _ in got})
    shown = ", ".join(f"{f}:{n}" for f, n in places[:_SHOWN])
    if len(places) > _SHOWN:
        shown += f", and {len(places) - _SHOWN} more"
    return (f"{REFUSED_NOTE}{len(got)}. Each points outside the project, or to a network or device path; it was "
            f"not opened, so its contents were not checked: {shown}.")


REFUSED_NOTE = "Paths written in scanned code that were not opened: "
