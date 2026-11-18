"""Language + framework detection for JavaScript/TypeScript targets."""
from __future__ import annotations

from pathlib import Path

from core.fsutil import any_file_exists, iter_files, read_text_safe

_NEXT_CONFIGS = ("next.config.js", "next.config.mjs", "next.config.cjs", "next.config.ts")
_KOA_DEPS = {"koa", "@koa/router", "koa-router"}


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


def detect_frameworks(target_path: Path) -> list[str]:
    """Return every framework detected, sorted: any of "express", "hono", "nextjs",
    "fastify", "koa", "nestjs". Reads the root and every workspace package.json;
    fastify, koa and nestjs have no analyzer yet. Falls back to a source scan for
    express and hono when no manifest signal is found."""
    from checks.jsengine import project

    found: set[str] = set()
    for pkg in project.discover(target_path).packages:
        found |= _frameworks_of(pkg.deps)
        if any_file_exists(pkg.dir, *_NEXT_CONFIGS):
            found.add("nextjs")
    if any_file_exists(target_path, *_NEXT_CONFIGS):
        found.add("nextjs")

    if found:
        return sorted(found)

    for src_file in iter_files(target_path, (".js", ".ts")):
        text = read_text_safe(src_file)
        if "require('express')" in text or 'require("express")' in text or "from 'express'" in text or 'from "express"' in text:
            found.add("express")
        if "require('hono')" in text or 'require("hono")' in text or "from 'hono'" in text or 'from "hono"' in text:
            found.add("hono")

    return sorted(found)
