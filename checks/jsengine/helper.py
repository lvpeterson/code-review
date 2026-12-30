"""Discovery, install-on-first-use and probing of the ts-ir Node helper.

JS/TS analysis needs the TypeScript compiler (tools/ts-ir). `preflight` finds
Node, installs the helper's dependencies on first use and proves the helper
works before any analysis starts, so a broken setup fails fast with install
steps (CLI exit 2) instead of silently producing thin results.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
HELPER_DIR = REPO_ROOT / "tools" / "ts-ir"
SCHEMA_VERSION = 1
MIN_NODE_MAJOR = 18

DEGRADED_REASON = (
    "TypeScript helper not available (--allow-degraded): JS/TS parsed with tree-sitter "
    "(no resolved symbols or types, single-file data flow); every JS/TS finding is REVIEW."
)


class JsPreflightError(Exception):
    """The message is the full user-facing text."""


def _which(name: str) -> str | None:
    """shutil.which, minus hits directly in the current directory. Windows searches the
    cwd before PATH, so a scanned repo could plant a node / npm that we would then
    execute."""
    found = shutil.which(name)
    if not found:
        return None
    p = Path(found)
    if not p.is_absolute():
        return None  # a bare / relative hit can only have come from the cwd
    try:
        resolved, cwd = p.resolve(), Path.cwd().resolve()
        # Only a binary sitting directly in the cwd is the planted-binary risk; a hit
        # deeper below (or cwd being an ancestor such as the drive root) is a real install.
        if os.path.normcase(str(resolved.parent)) == os.path.normcase(str(cwd)):
            return None
    except OSError:
        return None
    return found


def find_node() -> Path | None:
    found = _which("node")
    return Path(found) if found else None


def _run(cmd: list[str], *, cwd: Path | None = None, input: str | None = None,
         timeout: int = 300) -> tuple[int, str, str]:
    """The single subprocess wrapper (tests monkeypatch it)."""
    try:
        proc = subprocess.run(cmd, cwd=cwd, input=input, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout)
    except (OSError, subprocess.SubprocessError) as ex:
        raise JsPreflightError(f"error: could not run {cmd[0]} ({ex}).") from ex
    return proc.returncode, proc.stdout, proc.stderr


def node_major(node: Path) -> int | None:
    try:
        code, out, _ = _run([str(node), "--version"], timeout=60)
    except JsPreflightError:
        return None
    m = re.match(r"v?(\d+)\.", out.strip())
    return int(m.group(1)) if code == 0 and m else None


def helper_installed(helper_dir: Path = HELPER_DIR) -> bool:
    return (helper_dir / "node_modules" / "typescript" / "package.json").is_file()


def install_helper(helper_dir: Path = HELPER_DIR) -> None:
    """Run `npm ci --omit=dev` in the helper directory."""
    npm = _which("npm")
    if npm is None:
        raise JsPreflightError("error: installing the TypeScript helper failed (npm not found on PATH).")
    print("[javascript] installing TypeScript helper (first run)...", file=sys.stderr, flush=True)
    code, out, err = _run([npm, "ci", "--omit=dev"], cwd=helper_dir, timeout=900)
    if code != 0:
        raise JsPreflightError(
            "error: installing the TypeScript helper failed (npm ci --omit=dev).\n"
            + (out + err).strip()[-2000:]
        )


def probe(node: Path, helper_dir: Path = HELPER_DIR) -> dict:
    """Run `node src/index.mjs probe`; JsPreflightError if broken or a different schema."""
    code, out, err = _run([str(node), str(helper_dir / "src" / "index.mjs"), "probe"],
                          cwd=helper_dir, timeout=300)
    fix = "Reinstall it: cd tools/ts-ir && npm ci --omit=dev"
    if code != 0:
        raise JsPreflightError(
            f"error: TypeScript helper is broken (probe exited {code}): {err.strip()}\n{fix}")
    try:
        data = json.loads(out)
    except ValueError:
        data = None
    if not isinstance(data, dict) or not data.get("ok"):
        raise JsPreflightError(f"error: TypeScript helper is broken (probe gave no valid result). {fix}")
    if data.get("schema") != SCHEMA_VERSION:
        raise JsPreflightError(
            f"error: TypeScript helper is outdated (schema {data.get('schema')}, "
            f"expected {SCHEMA_VERSION}). {fix}")
    return data


def install_instructions(platform: str = sys.platform) -> str:
    if platform == "win32":
        node = "Install Node.js 18 or newer:\n  winget install OpenJS.NodeJS.LTS"
    else:
        node = (
            "Install Node.js 18 or newer:\n"
            "  Debian/Ubuntu: sudo apt install nodejs npm\n"
            "  Fedora/RHEL:   sudo dnf install nodejs npm\n"
            "  Any distro:    https://nodejs.org/"
        )
    return (
        f"{node}\n"
        "Then install the helper's dependencies:\n"
        "  cd tools/ts-ir && npm ci --omit=dev\n"
        "Then re-run this command. To proceed without the TypeScript helper, pass --allow-degraded."
    )


def preflight(target: Path, allow_degraded: bool) -> Path | None:
    """Return a probed node binary, installing the helper on first use if npm exists.
    None only when unavailable and allow_degraded; otherwise JsPreflightError."""
    problem = ""
    try:
        node = find_node()
        if node is None:
            problem = "Node.js was not found on PATH."
        else:
            major = node_major(node)
            if major is None or major < MIN_NODE_MAJOR:
                problem = f"Node.js 18 or newer is required (found {major if major else 'unknown version'})."
            else:
                if not helper_installed() and _which("npm") is not None:
                    install_helper()
                if helper_installed():
                    probe(node)
                    return node
                problem = "The helper's dependencies are not installed and npm was not found."
    except JsPreflightError as ex:
        # A failed install or broken helper is as unavailable as a missing one.
        if not allow_degraded:
            raise
        print(f"warning: {ex}", file=sys.stderr)
        print(f"DEGRADED: {DEGRADED_REASON}", file=sys.stderr)
        return None
    if allow_degraded:
        print(f"DEGRADED: {DEGRADED_REASON}", file=sys.stderr)
        return None
    raise JsPreflightError(
        "error: JavaScript/TypeScript code detected but the TypeScript helper is not available.\n"
        f"{problem}\n"
        "The helper is needed for resolved symbols, types and cross-file data flow.\n"
        f"{install_instructions()}"
    )


DEFAULT_BUDGET = {"max_files": 20000, "max_seconds": 600}


def build_request(model, budget: dict | None = None) -> dict:
    """The helper's `ir` request: absolute POSIX root plus root-relative file lists."""
    root = Path(model.root).resolve()
    tsconfigs = []
    for p in model.tsconfigs:
        try:
            tsconfigs.append(Path(p).resolve().relative_to(root).as_posix())
        except ValueError:
            continue
    return {
        "root": root.as_posix(),
        "files": list(model.files),
        "tsconfigs": sorted(tsconfigs),
        "workspaces": dict(model.workspace_entries),
        "budget": dict(budget) if budget else dict(DEFAULT_BUDGET),
    }


def run_ir(node: Path, request: dict, helper_dir: Path = HELPER_DIR) -> dict:
    """Run `node src/index.mjs ir` with the request on stdin; return the parsed Response.
    JsPreflightError only when the process fails, emits no JSON, or speaks another
    schema; per-file problems come back in the Response's `failed`."""
    seconds = int((request.get("budget") or DEFAULT_BUDGET).get("max_seconds", 600))
    code, out, err = _run([str(node), str(helper_dir / "src" / "index.mjs"), "ir"],
                          cwd=helper_dir, input=json.dumps(request), timeout=seconds + 120)
    if code != 0 and "heap out of memory" in err:
        raise JsPreflightError(
            "error: the TypeScript helper ran out of memory, so nothing was scanned.\n"
            "Give it more, for example 8 GB, with the environment variable NODE_OPTIONS=--max-old-space-size=8192,\n"
            "scan a part of the project, or re-run with --allow-degraded to analyse with tree-sitter instead.")
    if code != 0:
        raise JsPreflightError(f"error: TypeScript helper failed (ir exited {code}): {err.strip()[-2000:]}\n"
                               "Re-run with --allow-degraded to analyse with tree-sitter instead.")
    try:
        data = json.loads(out)
    except ValueError:
        data = None
    if not isinstance(data, dict):
        raise JsPreflightError("error: TypeScript helper produced no valid IR response.")
    if data.get("schema") != SCHEMA_VERSION:
        raise JsPreflightError(
            f"error: TypeScript helper is outdated (schema {data.get('schema')}, "
            f"expected {SCHEMA_VERSION}). Reinstall it: cd tools/ts-ir && npm ci --omit=dev")
    return data
