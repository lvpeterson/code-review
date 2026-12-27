"""Links in the scanned tree that lead to a network host.

On Windows, merely asking what such a link points at (is_file, stat, resolve, a folder walk) connects to the host
and can send the user's login hash to it. Every part of the scanner, and the outside programs it starts, follow
links, so this check runs before any of them. It lists folders without following links and judges the text of each
link; a target is never opened unless every step to it is known to be local.
"""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from core.fsutil import is_link

UNREADABLE = "(its target cannot be read)"
_MAX_OUTSIDE = 500_000  # files listed in folders outside the scan root that links lead to
_MAX_HOPS = 40
_NT_PREFIX = re.compile(r"\\\\[?.]\\|\\\?\?\\")
# Other names under which Windows itself reaches devices: an absolute link may be stored in this form.
_NT_NAMESPACE = re.compile(r"\\(?:device|dosdevices|global\?\?|\?\?|sessions)(?:\\|$)", re.I)


def _link_text(path: str, st: os.stat_result) -> str | None:
    """Where the entry at path points, as written in the link; None when it is not a link."""
    if not is_link(st):
        return None
    try:
        return os.readlink(path) or UNREADABLE
    except (OSError, ValueError):
        return UNREADABLE


def _drive_device(letter: str) -> str:
    """The device behind a Windows drive letter ('' if none). A local table lookup: no drive is contacted."""
    if os.name != "nt":
        return ""
    import ctypes
    buf = ctypes.create_unicode_buffer(4096)
    if not ctypes.WinDLL("kernel32").QueryDosDeviceW(f"{letter}:", buf, len(buf)):
        return ""
    return buf.value


def _drive_is_network(letter: str) -> bool:
    for _ in range(26):
        device = _drive_device(letter)
        if device.startswith("\\??\\") and device[5:6] == ":":  # `subst`: a name for a folder on another drive
            letter = device[4]
            continue
        return bool(re.search(r"\\mup\\|redirector|\\unc\\|;", device, re.I))
    return True


def _is_network(text: str) -> bool:
    """True when a link with this text can lead to another machine. The same on every platform, so that a tree is
    judged alike wherever it is scanned."""
    if text == UNREADABLE:
        return True
    text = text.replace("/", "\\")
    prefix = _NT_PREFIX.match(text)
    if prefix:
        text = text[prefix.end():]
        if text[1:2] != ":":
            return not text.lower().startswith("volume{")
    elif text.startswith("\\\\") or _NT_NAMESPACE.match(text):
        return True
    return text[1:2] == ":" and _drive_is_network(text[0])


def _split(path: str) -> tuple[str, list[str]]:
    drive, rest = os.path.splitdrive(path)
    return drive + os.sep, re.split(r"[\\/]" if os.name == "nt" else "/", rest)


def _follow(path: str, found: dict[str, str]) -> str | None:
    """The real path behind `path`, one step at a time, or None if a step is missing, loops or is on the network
    (then added to found). Only paths whose every parent is a real local folder are looked at."""
    cur, parts = _split(path)
    pending = parts[::-1]
    hops = 0
    while pending:
        part = pending.pop()
        if part in ("", "."):
            continue
        if part == "..":
            cur = os.path.dirname(cur)
            continue
        step = cur.rstrip(os.sep) + os.sep + part
        try:
            text = _link_text(step, os.lstat(step))
        except (OSError, ValueError):
            return None
        if text is None:
            cur = step
            continue
        if _is_network(text):
            found[step] = text
            return None
        hops += 1
        if hops > _MAX_HOPS:
            return None
        if os.name == "nt":
            prefix = _NT_PREFIX.match(text)
            text = text[prefix.end():] if prefix else text
            if prefix and text[1:2] != ":":  # a mounted local volume: it has no other name
                cur = step
                continue
        if os.path.splitdrive(text)[0] or text[:1] in (os.sep, "/"):
            cur, parts = _split(os.path.join(cur, text))
        else:
            _, parts = _split(text)
        pending += parts[::-1]
    return cur


def network_links(root: Path) -> list[tuple[str, str]]:
    """(link, where it points) for each link under root that leads to a network host. Folders outside root that a
    link leads to are checked as well, up to a limit; one too large to check is reported like a network link."""
    top = os.path.realpath(root)
    found: dict[str, str] = {}
    seen = {os.path.normcase(top)}
    todo = [top]
    outside = 0
    while todo:
        folder = todo.pop()
        try:
            with os.scandir(folder) as it:
                entries = list(it)
        except OSError:
            continue
        if not Path(folder).is_relative_to(top):
            outside += len(entries)
            if outside > _MAX_OUTSIDE:
                found[folder] = "(a link leads to this folder outside the project; too many files to check)"
                break
        for entry in entries:
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            path: str | None = entry.path
            if _link_text(entry.path, st) is not None:
                path = _follow(entry.path, found)
                try:
                    st = os.lstat(path) if path else st
                except OSError:
                    continue
            if path and (stat.S_ISDIR(st.st_mode) or is_link(st)) and os.path.normcase(path) not in seen:
                seen.add(os.path.normcase(path))
                todo.append(path)
    return sorted((os.path.relpath(p, top) if Path(p).is_relative_to(top) else p, t) for p, t in found.items())


def refusal(links: list[tuple[str, str]]) -> str:
    """The message for a scan stopped because of these links."""
    shown = [f"  {link} -> {text}" for link, text in links[:10]]
    if len(links) > 10:
        shown.append(f"  (+{len(links) - 10} more)")
    lines = ["error: scan stopped before reading any files: a link here leads to a network location, or could not be "
             "checked.", *shown,
             "Opening such a link can send your Windows login to that machine. Remove the link and scan again."]
    return "\n".join("".join(c if c.isprintable() else "?" for c in line) for line in lines)
