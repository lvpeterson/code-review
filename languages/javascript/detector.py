"""Language + framework detection for JavaScript/TypeScript targets."""
from __future__ import annotations

import re
from pathlib import Path

from core.fsutil import any_file_exists, iter_files, read_text_safe

_NEXT_CONFIGS = ("next.config.js", "next.config.mjs", "next.config.cjs", "next.config.ts")
_KOA_DEPS = {"koa", "@koa/router", "koa-router"}
_SOURCES = (".js", ".ts", ".mjs", ".cjs", ".mts", ".cts", ".jsx", ".tsx")
_IMPORTS = {
    name: re.compile(rf"""(?:require\(|from )(?:'(?:{specs})'|"(?:{specs})")""")
    for name, specs in (("express", "express"), ("hono", "hono"), ("fastify", "fastify"),
                        ("koa", "koa|@koa/router|koa-router"), ("nestjs", "@nestjs/core"))
}
_CREATE_SERVER = re.compile(r"\bcreate(?:Secure)?Server\s*\(")
# the last argument, when it is a name or `name.callback()`
_SERVER_ARGUMENT = re.compile(r"\s*(?:[\w$.]+\s*,\s*)?([A-Za-z_$][\w$]*)(?:\.callback\(\))?\s*\)")
_APP_MADE = r"(?:express\s*\(|new\s+(?:Koa|Hono|OpenAPIHono)\b|(?:[Ff]astify|next)\s*\()"


def detect_language(target_path: Path) -> bool:
    if any_file_exists(target_path, "package.json"):
        return True
    return any(True for _ in iter_files(target_path, (".js", ".ts")))


def _frameworks_of(deps: set[str]) -> set[str]:
    found: set[str] = set()
    if "express" in deps:
        found.add("express")
    # Any @hono/* adapter (node-server, zod-validator, ...) implies Hono's own
    # routing API, which is what the engine analyzes.
    if "hono" in deps or any(d.startswith("@hono/") for d in deps):
        found.add("hono")
    if "next" in deps:
        found.add("nextjs")
    if "fastify" in deps:
        found.add("fastify")
    if deps & _KOA_DEPS:
        found.add("koa")
    if "@nestjs/core" in deps:
        found.add("nestjs")
    return found


def _is_app_argument(text: str, name: str) -> bool:
    """Is `name` bound in this file to an app of a framework the scanner reads?"""
    return re.search(rf"\b(?:const|let|var)\s+{re.escape(name)}\b[^=\n]*=\s*(?:await\s+)?{_APP_MADE}", text) is not None


def _plain_server(text: str) -> bool:
    """A `createServer(..)` that may not be given a framework app, which lists its own routes.
    Text only: the engine decides what the server is."""
    for m in _CREATE_SERVER.finditer(text):
        given = _SERVER_ARGUMENT.match(text, m.end())
        if not given or not _is_app_argument(text, given.group(1)):
            return True
    return False


def detect_frameworks(target_path: Path) -> list[str]:
    """Return every framework detected, sorted: any of "express", "hono", "nextjs",
    "fastify", "koa", "nestjs", "node". Reads the root and every workspace package.json,
    and falls back to a source scan for the imports when no manifest signal is found.
    "node" is a server the engine does not model: a package in that list, or a
    `createServer(..)` in the source, which needs no IR to find."""
    from checks.jsengine import project, routes_node
    from checks.jsengine.common import is_test_file

    found: set[str] = set()
    node = False
    for pkg in project.discover(target_path).packages:
        found |= _frameworks_of(pkg.deps)
        node = node or bool(pkg.deps & set(routes_node._UNMODELLED))
        if any_file_exists(pkg.dir, *_NEXT_CONFIGS):
            found.add("nextjs")
    if any_file_exists(target_path, *_NEXT_CONFIGS):
        found.add("nextjs")

    imports = not found
    for src_file in iter_files(target_path, _SOURCES):
        if not imports and node:
            break
        text = read_text_safe(src_file)
        if imports:
            found |= {name for name, pattern in _IMPORTS.items() if pattern.search(text)}
        if not node and "Server" in text and not is_test_file(src_file.relative_to(target_path).as_posix()):
            node = _plain_server(text)

    return sorted(found | ({"node"} if node else set()))
