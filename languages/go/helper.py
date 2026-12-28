"""Discovery, build-on-first-use and invocation of the go-ir helper.

The Go analyzer needs type information and data flow, which only the Go
helper (tools/go-ir) provides. `preflight` finds or builds it and proves it
works before analysis starts, so a broken setup fails fast with install steps
(CLI exit 2) instead of silently producing thin results.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping

from checks.dnl.helper import PreflightError
from core.fsutil import walk
from languages.go.gomod import network_paths

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SCHEMA_VERSION = 4
HELPER_ENV = "CODE_REVIEW_GO_IR"
MIN_GO = (1, 26)
TABLES_PATH = Path(__file__).resolve().parent / "data" / "go_tables.json"

DEGRADED_REASON = (
    "Go helper not available (--allow-degraded): Go parsed with tree-sitter "
    "(no types, single-function data flow); findings may be incomplete and are marked REVIEW."
)

TAINT_SECONDS_ENV = "CODE_REVIEW_GO_TAINT_SECONDS"
DEFAULT_TAINT_SECONDS = 300
_MAX_TAINT_SECONDS = 10**7  # about 115 days: keeps the value inside the helper's int

_SKIP_DIRS = {"vendor", "testdata", ".git", "node_modules"}
_STRIP_ENV = ("GOINSECURE", "GONOSUMDB", "GONOSUMCHECK", "GOPRIVATE", "GONOPROXY")


def _binary_name(platform: str = sys.platform) -> str:
    return "go-ir.exe" if platform == "win32" else "go-ir"


def _which(name: str) -> str | None:
    """Search PATH for name, skipping hits directly in the current directory.
    Windows searches the cwd before PATH, so a scanned repo could plant a go /
    go-ir that we would then execute. A cwd hit is skipped and the search
    continues; the repo's own tools/go-ir/bin is the exception."""
    try:
        cwd = Path.cwd().resolve()
    except OSError:
        return None
    local_bin = (REPO_ROOT / "tools" / "go-ir" / "bin").resolve()
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if not d or not os.path.isabs(d):
            continue
        try:
            in_cwd = os.path.normcase(str(Path(d).resolve())) == os.path.normcase(str(cwd))
            if in_cwd and not Path(d).resolve().is_relative_to(local_bin):
                continue
        except OSError:
            continue
        # Test each candidate directly: shutil.which(path=...) on Windows may
        # consult the current directory first, which would defeat the skip above.
        for cand in _candidates(name):
            p = os.path.join(d, cand)
            if os.path.isfile(p) and os.access(p, os.X_OK):
                return p
    return None


def _candidates(name: str) -> list[str]:
    if sys.platform != "win32":
        return [name]
    exts = [e for e in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(os.pathsep) if e]
    if os.path.splitext(name)[1].lower() in (e.lower() for e in exts):
        return [name]
    return [name + e for e in exts]


def find_go() -> str | None:
    return _which("go")


def parse_go_version(text: str) -> tuple[int, int, int]:
    """`go1.26.2` -> (1, 26, 2); `go1.27rc1` / `go1.26` -> patch 0."""
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text)
    if not m:
        raise ValueError(f"unrecognised Go version: {text!r}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)


def _neutral_go_env() -> dict[str, str]:
    """Probe environment: never switch or download toolchains, ignore GOFLAGS."""
    return dict(os.environ, GOTOOLCHAIN="local", GOFLAGS="")


def go_version(go: str) -> tuple[int, int, int]:
    try:
        with tempfile.TemporaryDirectory(prefix="go-ir-probe-") as neutral:
            proc = subprocess.run([go, "env", "GOVERSION"], capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", timeout=60,
                                  env=_neutral_go_env(), cwd=neutral)
        if proc.returncode != 0:
            raise PreflightError(f"error: `go env GOVERSION` failed: {proc.stderr.strip()}")
        return parse_go_version(proc.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as ex:
        raise PreflightError(f"error: could not determine the Go version ({ex}).") from ex


def _src_newer_than(src_dir: Path, binary: Path) -> bool:
    built = binary.stat().st_mtime
    for dirpath, dirnames, filenames in os.walk(src_dir):
        dirnames[:] = [d for d in dirnames if d.lower() not in ("bin", "vendor")]
        for name in filenames:
            if (name.endswith(".go") or name == "go.mod") and (Path(dirpath) / name).stat().st_mtime > built:
                return True
    return False


def find_helper(repo_root: Path = REPO_ROOT) -> Path | None:
    """Order: $CODE_REVIEW_GO_IR, repo-local build dir, PATH. A repo-local binary
    older than its sources counts as missing when Go can rebuild it."""
    env = os.environ.get(HELPER_ENV)
    if env and Path(env).is_file():
        return Path(env)
    if env:
        print(f"warning: {HELPER_ENV}={env} is not a file; ignoring it", file=sys.stderr)

    src = repo_root / "tools" / "go-ir"
    local = src / "bin" / _binary_name()
    if local.is_file():
        stale = src.is_dir() and _src_newer_than(src, local)
        # Stale and Go present: report missing so it is rebuilt, never fall
        # through to an unrelated go-ir on PATH.
        return None if stale and find_go() is not None else local

    on_path = _which("go-ir")
    return Path(on_path) if on_path else None


def build_helper(go: str, repo_root: Path = REPO_ROOT) -> Path:
    """Build the helper into tools/go-ir/bin and return the binary."""
    print("[go] building go-ir helper (first run)...", flush=True)
    src = repo_root / "tools" / "go-ir"
    out = src / "bin" / _binary_name()
    flags = ["-mod=vendor"] if (src / "vendor").is_dir() else []
    env = dict(os.environ, GOTOOLCHAIN="local", CGO_ENABLED="0")
    try:
        proc = subprocess.run([go, "build", *flags, "-o", str(out), "."],
                              cwd=src, env=env, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=900)
    except (OSError, ValueError, subprocess.SubprocessError) as ex:
        raise PreflightError(f"error: building the go-ir helper failed ({ex}).") from ex
    if proc.returncode != 0 or not out.is_file():
        raise PreflightError(
            "error: building the go-ir helper failed.\n"
            + (proc.stdout + proc.stderr).strip()[-2000:]
            + "\nFix the build, or see tools/go-ir/README.md."
        )
    return out


def probe(binary: Path) -> None:
    """Run `go-ir probe`; PreflightError if broken or a different schema."""
    rebuild = f"Rebuild it: cd tools/go-ir && go build -o bin/{_binary_name()} ."
    try:
        proc = subprocess.run([str(binary), "probe"], capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=300)
    except (OSError, ValueError, subprocess.SubprocessError) as ex:
        raise PreflightError(f"error: go-ir helper at {binary} is broken ({ex}). {rebuild}") from ex
    if proc.returncode != 0:
        raise PreflightError(
            f"error: go-ir helper at {binary} is broken (probe exited {proc.returncode}): "
            f"{proc.stderr.strip()}\n{rebuild}"
        )
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        data = None
    if not isinstance(data, dict) or not data.get("ok"):
        raise PreflightError(f"error: go-ir helper at {binary} is broken (probe gave no valid result). {rebuild}")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise PreflightError(
            f"error: go-ir helper at {binary} is outdated (schema {data.get('schema_version')}, "
            f"expected {SCHEMA_VERSION}). {rebuild}"
        )


def hermetic_env(base: Mapping[str, str], gocache: Path, host: dict[str, str],
                 use_workspace: bool, vendored: bool) -> dict[str, str]:
    """Environment for running the helper on an untrusted repo: no network, no
    toolchain download, no user go.env, no exec hooks from GOFLAGS."""
    env = dict(base)
    for key in _STRIP_ENV:
        env.pop(key, None)
    tokens = []
    for tok in env.get("GOFLAGS", "").split():
        bare = tok.lstrip("-")
        if tok == "-mod=mod" or bare.startswith(("toolexec", "exec")):
            continue
        tokens.append(tok)
    if not vendored:
        tokens.append("-mod=readonly")
    if tokens:
        env["GOFLAGS"] = " ".join(tokens)
    else:
        env.pop("GOFLAGS", None)
    env.update(GOPROXY="off", GOTOOLCHAIN="local", CGO_ENABLED="0", GOENV="off", GOCACHE=str(gocache))
    for key in ("GOMODCACHE", "GOPATH"):
        if key in host:
            env[key] = host[key]
    if use_workspace:
        env.pop("GOWORK", None)
    else:
        env["GOWORK"] = "off"
    return env


def _fmt(v: tuple[int, int, int]) -> str:
    return f"{v[0]}.{v[1]}" + (f".{v[2]}" if v[2] else "")


def _go_mod_required(text: str) -> tuple[tuple[int, int, int], str] | None:
    """Highest of the `go` and `toolchain` directives, with its text form."""
    best: tuple[tuple[int, int, int], str] | None = None
    for m in re.finditer(r"^\s*(go|toolchain)\s+(?:go)?(\d+\.\d+(?:\.\d+)?)", text, re.M):
        ver = parse_go_version(m.group(2))
        if best is None or ver > best[0]:
            best = (ver, m.group(2))
    return best


def modules_needing_newer_go(target: Path, installed: tuple[int, int, int]) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in walk(target):
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in _SKIP_DIRS)
        if "go.mod" not in filenames:
            continue
        try:
            text = (Path(dirpath) / "go.mod").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        req = _go_mod_required(text)
        if req and req[0] > installed:
            rel = Path(dirpath).relative_to(target).as_posix()
            found.append((rel, req[1]))
    return found


@dataclass
class PreflightOutcome:
    binary: Path | None
    go: str | None
    degraded_dirs: list[str] = field(default_factory=list)
    reason: str | None = None


def _degrade(outcome: PreflightOutcome) -> PreflightOutcome:
    print(f"DEGRADED: {outcome.reason}", file=sys.stderr)
    return outcome


def preflight(target: Path, allow_degraded: bool) -> PreflightOutcome:
    go = find_go()
    if go is None:
        if allow_degraded:
            return _degrade(PreflightOutcome(None, None, [], DEGRADED_REASON))
        raise PreflightError(
            "error: Go code detected but the Go toolchain is not on PATH.\n"
            "The go-ir helper needs Go 1.26 or newer to load packages (types, data flow).\n"
            "Install Go from https://go.dev/dl/ or rerun with --allow-degraded."
        )
    try:
        installed = go_version(go)
    except PreflightError as ex:
        if not allow_degraded:
            raise
        print(f"warning: {ex}", file=sys.stderr)
        return _degrade(PreflightOutcome(None, go, [], DEGRADED_REASON))
    if installed[:2] < MIN_GO:
        msg = (f"error: Go {_fmt(installed)} found, but the go-ir helper needs Go "
               f"{MIN_GO[0]}.{MIN_GO[1]} or newer.\nInstall Go from https://go.dev/dl/ or rerun with --allow-degraded.")
        if allow_degraded:
            print(f"warning: {msg}", file=sys.stderr)
            return _degrade(PreflightOutcome(None, go, [], DEGRADED_REASON))
        raise PreflightError(msg)

    hostile = network_paths(target)
    if hostile:
        where = ", ".join(hostile[:5]) + (f" (+{len(hostile) - 5} more)" if len(hostile) > 5 else "")
        what = f"the Go toolchain was not started, because it could open a network path: see {where}"
        if not allow_degraded:
            raise PreflightError(f"error: {what}.\nRemove the path and scan again, or rerun with --allow-degraded.")
        return _degrade(PreflightOutcome(None, go, [], f"{DEGRADED_REASON[:-1]} ({what})."))

    newer = modules_needing_newer_go(target, installed)
    if newer and not allow_degraded:
        raise PreflightError("\n".join(
            f"module {d} needs Go {v}: install Go {v} or newer" for d, v in newer
        ) + "\nOr rerun with --allow-degraded to analyse those modules without the helper.")

    try:
        binary = find_helper()
        if binary is None:
            binary = build_helper(go)
        probe(binary)
    except PreflightError as ex:
        if not allow_degraded:
            raise
        print(f"warning: {ex}", file=sys.stderr)
        return _degrade(PreflightOutcome(None, go, [], DEGRADED_REASON))

    dirs = [d for d, _ in newer]
    reason = None
    if dirs:
        reason = ("Go modules analysed without the helper (need a newer Go): "
                  f"{', '.join(dirs)}; their findings are marked REVIEW.")
        print(f"DEGRADED: {reason}", file=sys.stderr)
    return PreflightOutcome(binary, go, dirs, reason)


def taint_seconds(environ: Mapping[str, str] | None = None) -> int:
    """Per-module taint budget in seconds for `go-ir facts --taint-seconds`.

    CODE_REVIEW_GO_TAINT_SECONDS counts when it is a whole number of 0 or more (0 is unlimited). An unset
    variable gives the default silently; anything else (empty, text, negative, a decimal) gives the default
    with a warning on stderr.
    """
    env = os.environ if environ is None else environ
    raw = env.get(TAINT_SECONDS_ENV)
    if raw is None:
        return DEFAULT_TAINT_SECONDS
    if re.fullmatch(r"[0-9]+", raw):
        return min(int(raw), _MAX_TAINT_SECONDS)
    print(f"warning: {TAINT_SECONDS_ENV}={raw!r} is not a whole number of seconds (0 or more); "
          f"using {DEFAULT_TAINT_SECONDS}.", file=sys.stderr)
    return DEFAULT_TAINT_SECONDS


def run_facts(outcome: PreflightOutcome, target: Path, timeout: int = 1800) -> dict:
    """Run `go-ir facts` hermetically on target and return the decoded fact document."""
    if outcome.binary is None or outcome.go is None:
        raise PreflightError("error: run_facts needs a probed go-ir helper (preflight was degraded).")
    target = target.resolve()  # cwd=target below; a relative path must not resolve against itself
    try:
        # Keep the user's go env (GOENV, GOMODCACHE, GOPATH) but never switch toolchains.
        with tempfile.TemporaryDirectory(prefix="go-ir-probe-") as neutral:
            proc = subprocess.run([outcome.go, "env", "-json", "GOMODCACHE", "GOPATH"],
                                  capture_output=True, text=True, encoding="utf-8", errors="replace",
                                  timeout=60, env=_neutral_go_env(), cwd=neutral)
        if proc.returncode != 0:
            raise ValueError(f"exit {proc.returncode}: {proc.stderr.strip()}")
        host = json.loads(proc.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as ex:
        print(f"warning: `go env -json` failed ({ex}); using default module cache locations.", file=sys.stderr)
        host = {}
    host = {k: v for k, v in host.items() if k in ("GOMODCACHE", "GOPATH") and isinstance(v, str) and v}
    use_workspace = (target / "go.work").is_file()
    vendored = (target / "vendor" / "modules.txt").is_file()
    try:
        with tempfile.TemporaryDirectory(prefix="go-ir-cache-") as gocache:
            env = hermetic_env(os.environ, Path(gocache), host, use_workspace, vendored)
            cmd = [str(Path(outcome.binary).resolve()), "facts", "--root", str(target), "--tables", str(TABLES_PATH),
                   "--taint-seconds", str(taint_seconds())]
            for d in outcome.degraded_dirs:
                cmd += ["--skip", d]
            proc = subprocess.run(cmd, env=env, cwd=target, capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as ex:
        raise PreflightError(f"error: go-ir facts could not run or timed out ({ex}).") from ex
    out, err = proc.stdout, proc.stderr
    stdout = out.decode("utf-8", "replace") if isinstance(out, bytes) else out
    stderr = err.decode("utf-8", "replace") if isinstance(err, bytes) else err
    if proc.returncode != 0:
        raise PreflightError(f"error: go-ir facts failed (exit {proc.returncode}): {stderr.strip()}")
    try:
        doc = json.loads(stdout)
    except ValueError as ex:
        raise PreflightError(f"error: go-ir facts produced invalid output ({ex}).") from ex
    if not isinstance(doc, dict) or doc.get("schema_version") != SCHEMA_VERSION:
        got = doc.get("schema_version") if isinstance(doc, dict) else None
        raise PreflightError(
            f"error: go-ir facts schema mismatch (got {got}, expected {SCHEMA_VERSION}); "
            "rebuild the helper."
        )
    return doc
