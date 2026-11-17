"""Language + framework detection for Go targets.

Detection is deliberately cheap: imports and go.mod requires are parsed with
regexes, so no tree-sitter or Go toolchain is needed to decide which
analyzers apply.
"""
from __future__ import annotations

import re
from pathlib import Path

from core.fsutil import iter_files, read_text_safe
from languages.go.tables import load_tables

# Directories skipped in addition to core.fsutil's noise dirs.
_EXTRA_SKIP = {"vendor", "testdata"}

_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_LINE_COMMENT = re.compile(r"//[^\n]*")
_IMPORT_BLOCK = re.compile(r"^\s*import\s*\((.*?)\)", re.DOTALL | re.MULTILINE)
_IMPORT_SINGLE = re.compile(r'^\s*import\s+(?:[A-Za-z_.][\w]*\s+)?"([^"\n]+)"', re.MULTILINE)
_IMPORT_SPEC = re.compile(r'^\s*(?:[A-Za-z_.][\w]*\s+)?"([^"\n]+)"', re.MULTILINE)
_REQ_BLOCK = re.compile(r"^\s*require\s*\((.*?)\)", re.DOTALL | re.MULTILINE)
_REQ_SINGLE = re.compile(r"^\s*require\s+(\S+)\s+v\S+", re.MULTILINE)
_REQ_LINE = re.compile(r"^\s*(\S+)\s+v\S+", re.MULTILINE)
_NET_HTTP_CALL = re.compile(
    r"\.\s*(?:HandleFunc|Handle|NewServeMux|ListenAndServe|ListenAndServeTLS)\s*\("
)
_ROUTE_METHOD = re.compile(
    r"\.\s*(?:GET|Get|POST|Post|PUT|Put|DELETE|Delete|PATCH|Patch|HEAD|Head|OPTIONS|Options|Any|Handle)\s*\("
)
_ROUTERISH = ("router", "mux", "http", "web")


def _skipped(path: Path, root: Path) -> bool:
    try:
        parts = path.relative_to(root).parts[:-1]
    except ValueError:
        parts = path.parts[:-1]
    return any(p in _EXTRA_SKIP or p.startswith(".") for p in parts)


def _go_files(root: Path):
    for p in iter_files(root, (".go",)):
        if not _skipped(p, root):
            yield p


def _go_mods(root: Path):
    for p in root.rglob("go.mod"):
        if p.is_file() and not _skipped(p, root):
            yield p


def _strip_comments(text: str) -> str:
    return _LINE_COMMENT.sub("", _BLOCK_COMMENT.sub("", text))


def _imports(text: str) -> list[str]:
    text = _strip_comments(text)
    found = [m.group(1) for m in _IMPORT_SINGLE.finditer(text)]
    for block in _IMPORT_BLOCK.finditer(text):
        found.extend(m.group(1) for m in _IMPORT_SPEC.finditer(block.group(1)))
    return found


def _requires(text: str) -> list[str]:
    text = _strip_comments(text)
    found = [m.group(1) for m in _REQ_SINGLE.finditer(text)]
    for block in _REQ_BLOCK.finditer(text):
        found.extend(m.group(1) for m in _REQ_LINE.finditer(block.group(1)))
    return found


def detect_language(target_path: Path) -> bool:
    if (target_path / "go.mod").exists() or (target_path / "go.work").exists():
        return True
    return any(True for _ in _go_files(target_path))


def detect_frameworks(target_path: Path) -> list[str]:
    """Return every detected framework (sorted). Not mutually exclusive: a
    real app can use gin for its API and still register a raw net/http
    handler somewhere (health check, pprof, ...)."""
    tables = load_tables()
    found: set[str] = set()

    for mod in _go_mods(target_path):
        for req in _requires(read_text_safe(mod)):
            fw = tables.framework_for_import(req)
            if fw:
                found.add(fw)

    for go_file in _go_files(target_path):
        text = read_text_safe(go_file)
        imports = _imports(text)
        for imp in imports:
            fw = tables.framework_for_import(imp)
            if fw and fw != "net_http":
                found.add(fw)
        if "net/http" in imports and _NET_HTTP_CALL.search(_strip_comments(text)):
            found.add("net_http")

    return sorted(found)


def unrecognised_routers(target_path: Path) -> list[str]:
    """Third-party imports that look like routers/web frameworks but are not
    in the catalog, from files that also call route-style methods."""
    tables = load_tables()
    found: set[str] = set()
    for go_file in _go_files(target_path):
        text = read_text_safe(go_file)
        candidates = []
        for imp in _imports(text):
            if "." not in imp.split("/")[0]:
                continue  # stdlib
            if tables.framework_for_import(imp):
                continue
            if any(k in imp.lower() for k in _ROUTERISH):
                candidates.append(imp)
        if candidates and _ROUTE_METHOD.search(_strip_comments(text)):
            found.update(candidates)
    return sorted(found)
