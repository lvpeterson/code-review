"""Language + framework detection for Go targets.

Detection is deliberately cheap: imports and go.mod requires are parsed with
regexes, so no tree-sitter or Go toolchain is needed to decide which
analyzers apply.
"""
from __future__ import annotations

import re
from pathlib import Path

from core.fsutil import read_text_safe
from languages.go.files import iter_go_files, iter_go_mods
from languages.go.tables import load_tables

_IMPORT_BLOCK = re.compile(r"^\s*import\s*\((.*?)\)", re.DOTALL | re.MULTILINE)
_IMPORT_SINGLE = re.compile(r'^\s*import\s+(?:[A-Za-z_.][\w]*\s+)?"([^"\n]+)"', re.MULTILINE)
_IMPORT_SPEC = re.compile(r'^\s*(?:[A-Za-z_.][\w]*\s+)?"([^"\n]+)"', re.MULTILINE)
_REQ_BLOCK = re.compile(r"^\s*require\s*\((.*?)\)", re.DOTALL | re.MULTILINE)
_REQ_SINGLE = re.compile(r"^\s*require\s+(\S+)\s+v\S+", re.MULTILINE)
_REQ_LINE = re.compile(r"^\s*(\S+)\s+v\S+", re.MULTILINE)
_NET_HTTP_CALL = re.compile(
    r"\.\s*(?:HandleFunc|Handle|NewServeMux|ListenAndServe|ListenAndServeTLS)\s*\("
)
_NET_HTTP_BARE_CALL = re.compile(
    r"(?<![\w.])(?:HandleFunc|Handle|NewServeMux|ListenAndServe|ListenAndServeTLS)\s*\("
)
_DOT_IMPORT_NET_HTTP = re.compile(r'^\s*(?:import\s+)?\.\s+"net/http"', re.MULTILINE)
_ROUTE_METHOD = re.compile(
    r"\.\s*(?:GET|Get|POST|Post|PUT|Put|DELETE|Delete|PATCH|Patch|HEAD|Head|OPTIONS|Options|Any|Handle)\s*\("
)
_ROUTERISH = ("router", "mux", "http", "web")


def _strip_comments(src: str) -> str:
    """Remove // and /* */ comments, leaving string, raw-string and rune
    literals intact (so "/static/*" never opens a fake block comment)."""
    out: list[str] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        two = src[i:i + 2]
        if two == "//":
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif two == "/*":
            j = src.find("*/", i + 2)
            out.append(" ")
            i = n if j < 0 else j + 2
        elif c in "\"'":
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            out.append(src[i:j + 1])
            i = j + 1
        elif c == "`":
            j = src.find("`", i + 1)
            j = n if j < 0 else j + 1
            out.append(src[i:j])
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _imports(text: str) -> list[str]:
    found = [m.group(1) for m in _IMPORT_SINGLE.finditer(text)]
    for block in _IMPORT_BLOCK.finditer(text):
        found.extend(m.group(1) for m in _IMPORT_SPEC.finditer(block.group(1)))
    return found


def _requires(text: str) -> list[str]:
    found = [m.group(1) for m in _REQ_SINGLE.finditer(text)]
    for block in _REQ_BLOCK.finditer(text):
        found.extend(m.group(1) for m in _REQ_LINE.finditer(block.group(1)))
    return found


def detect_language(target_path: Path) -> bool:
    if (target_path / "go.mod").exists() or (target_path / "go.work").exists():
        return True
    return any(True for _ in iter_go_files(target_path))


def detect_frameworks(target_path: Path) -> list[str]:
    """Return every detected framework (sorted). Not mutually exclusive: a
    real app can use gin for its API and still register a raw net/http
    handler somewhere (health check, pprof, ...)."""
    tables = load_tables()
    found: set[str] = set()

    for mod in iter_go_mods(target_path):
        for req in _requires(_strip_comments(read_text_safe(mod))):
            fw = tables.framework_for_import(req)
            if fw:
                found.add(fw)

    for go_file in iter_go_files(target_path):
        text = _strip_comments(read_text_safe(go_file))
        imports = _imports(text)
        for imp in imports:
            fw = tables.framework_for_import(imp)
            if fw and fw != "net_http":
                found.add(fw)
        if "net/http" in imports and (
            _NET_HTTP_CALL.search(text)
            or (_DOT_IMPORT_NET_HTTP.search(text) and _NET_HTTP_BARE_CALL.search(text))
        ):
            found.add("net_http")

    if found or detect_language(target_path):
        found.add("config")   # the project-wide config rules run on every Go project
    return sorted(found)


def unrecognised_routers(target_path: Path) -> list[str]:
    """Third-party imports that look like routers/web frameworks but are not
    in the catalog, from files that also call route-style methods."""
    tables = load_tables()
    found: set[str] = set()
    for go_file in iter_go_files(target_path):
        text = _strip_comments(read_text_safe(go_file))
        candidates = []
        for imp in _imports(text):
            if "." not in imp.split("/")[0]:
                continue  # stdlib
            if tables.framework_for_import(imp):
                continue
            if any(k in imp.lower() for k in _ROUTERISH):
                candidates.append(imp)
        if candidates and _ROUTE_METHOD.search(text):
            found.update(candidates)
    return sorted(found)
