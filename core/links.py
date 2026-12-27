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
from typing import Iterator

from core.fsutil import is_link

UNREADABLE = "(its target cannot be read)"
_MAX_OUTSIDE = 500_000  # files listed in folders outside the scan root that links lead to
_MAX_HOPS = 40
# Nothing there, or nothing this process may open: the scan cannot go through it either.
_ABSENT = (FileNotFoundError, NotADirectoryError, PermissionError)
_WINDOWS = os.name == "nt"
_NT_PREFIX = re.compile(r"\\\\[?.]\\|\\\?\?\\")


def exact(path: str) -> str:
    """The form of a full Windows path that is opened exactly as written: otherwise Windows drops a trailing dot or
    space, which names a different folder, and may refuse more than 260 characters."""
    if os.name != "nt" or path.startswith("\\\\?\\"):
        return path
    return "\\\\?\\UNC" + path[1:] if path.startswith("\\\\") else "\\\\?\\" + path


def _link_text(path: str, st: os.stat_result) -> str | None:
    """Where the entry at path points, as written in the link; None when it is not a link."""
    if not is_link(st):
        return None
    try:
        return os.readlink(exact(path)) or UNREADABLE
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


def drive_is_network(letter: str) -> bool:
    for _ in range(26):
        device = _drive_device(letter)
        if device.startswith("\\??\\") and device[5:6] == ":":  # `subst`: a name for a folder on another drive
            letter = device[4]
            continue
        return bool(re.search(r"\\mup\\|redirector|\\unc\\|;", device, re.I))
    return True


def _is_network(text: str) -> bool:
    """True when a link with this text can lead to another machine. On Windows that includes every link that starts
    with a single backslash: it may be a name in the kernel's own root (`\\Device\\Mup\\host`, `\\Dfs\\host`), and the
    text does not tell that from a folder in the root of the drive."""
    if text == UNREADABLE:
        return True
    written, text = text, text.replace("/", "\\")
    prefix = _NT_PREFIX.match(text)
    if prefix:
        text = text[prefix.end():]
        # Windows may retry a link in one of these forms with its `..` parts folded away, past the drive.
        if not written.startswith(("\\\\?\\", "\\??\\")) or any(
                part and not part.strip(" .") for part in text.split("\\")):
            return True
        if text[1:2] != ":":
            return not text.lower().startswith("volume{")
    elif text.startswith("\\\\" if not _WINDOWS else "\\"):
        return True
    return text[1:2] == ":" and drive_is_network(text[0])


def _split(path: str) -> tuple[str, list[str]]:
    drive, rest = os.path.splitdrive(path)
    return drive + os.sep, re.split(r"[\\/]" if os.name == "nt" else "/", rest)


def _follow(path: str, found: dict[str, str]) -> str | None:
    """The real path behind `path`, one step at a time, or None if a step is missing, loops, may not be opened, or
    is on the network or cannot be checked (then added to found). Only paths whose every parent is a real local
    folder are looked at."""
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
            text = _link_text(step, os.lstat(exact(step)))
        except _ABSENT:
            return None
        except (OSError, ValueError):
            found[step] = UNREADABLE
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
        if os.path.isabs(text) or os.path.splitdrive(text)[0]:
            cur, parts = _split(text)
        else:
            _, parts = _split(text)
        pending += parts[::-1]
    return cur


def _inside(path: str, top: str) -> bool:
    path, top = os.path.normcase(path), os.path.normcase(top)
    return path == top or path.startswith(top.rstrip(os.sep) + os.sep)


def target_links(target: Path) -> list[tuple[str, str]]:
    """(link, where it points) if the scan target is, or is reached through, a link to a network host. A network path
    the user typed is not a link, so it is allowed."""
    found: dict[str, str] = {}
    _follow(os.path.abspath(target), found)
    return sorted(found.items())


def network_links(root: Path) -> list[tuple[str, str]]:
    """(link, where it points) for each link under root that leads to a network host. Folders outside root that a
    link leads to are checked as well, up to a limit; one too large to check is reported like a network link."""
    on_the_way = target_links(root)
    if on_the_way:
        return on_the_way
    found: dict[str, str] = {}
    for _ in folders(root, found):
        pass
    top = os.path.realpath(root)
    cut = len(top.rstrip(os.sep)) + 1
    return sorted((p[cut:] if _inside(p, top) and p != top else p, t) for p, t in found.items())


def folders(root: Path, found: dict[str, str] | None = None) -> Iterator[tuple[str, list[str]]]:
    """(folder, names in it) for root and every folder below it or reached by a local link, each once even when links
    form a circle. What must not or cannot be opened goes to found. Open a file in it with exact()."""
    found = {} if found is None else found
    top = os.path.realpath(root)
    seen = {top}  # as spelled: a Windows folder can hold both `Lib` and `lib`
    todo = [top]
    outside = 0
    while todo:
        folder = todo.pop()
        try:
            with os.scandir(exact(folder)) as it:
                entries = list(it)
        except _ABSENT:
            continue
        except OSError:
            found[folder] = "(this folder cannot be listed)"
            continue
        if not _inside(folder, top):
            outside += len(entries)
            if outside > _MAX_OUTSIDE:
                found[folder] = "(a link leads to this folder outside the project; too many files to check)"
                break
        yield folder, sorted(e.name for e in entries)
        for entry in entries:
            try:
                st = entry.stat(follow_symlinks=False)
                path: str | None = folder.rstrip(os.sep) + os.sep + entry.name
                if _link_text(path, st) is not None:
                    path = _follow(path, found)
                    st = os.lstat(exact(path)) if path else st
            except _ABSENT:
                continue
            except OSError:
                found[folder + os.sep + entry.name] = UNREADABLE
                continue
            if path and (stat.S_ISDIR(st.st_mode) or is_link(st)) and path not in seen:
                seen.add(path)
                todo.append(path)


def refusal(links: list[tuple[str, str]]) -> str:
    """The message for a scan stopped because of these links."""
    shown = [f"  {link} -> {text}" for link, text in links[:10]]
    if len(links) > 10:
        shown.append(f"  (+{len(links) - 10} more)")
    lines = ["error: scan stopped before reading any files: a link here leads to a network location, or could not be "
             "checked.", *shown,
             "Opening such a link can send your Windows login to that machine. Remove the link and scan again."]
    return "\n".join("".join(c if c.isprintable() else "?" for c in line) for line in lines)
