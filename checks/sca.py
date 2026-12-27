"""Optional dependency vulnerability scan (SCA-001) via osv-scanner.

Opt-in with `main.py <target> --sca`. Runs the external `osv-scanner`
binary (https://google.github.io/osv-scanner/) over every lockfile /
manifest it recognises (requirements.txt, poetry.lock, pom.xml,
build.gradle lockfiles, package-lock.json, go.sum, composer.lock...) and
turns each vulnerable package into one finding in the Infrastructure tab
(ISR01 Outdated Software).

Confidentiality: by default osv-scanner sends package names + versions to
api.osv.dev. Use `--sca-offline` to download the OSV databases once and
match locally instead (osv-scanner v2 flags --offline-vulnerabilities
--download-offline-databases).

The scanned project is not trusted. osv-scanner is started with options that keep the project from hiding its
own vulnerabilities (its osv-scanner.toml and .gitignore), running code (call analysis starts the Go toolchain in
the project) or naming a server to contact (<repositories> in pom.xml, when indirect dependencies are looked up).
A version that does not know these options fails and is reported as "nothing checked"; it is never run without them.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Optional

from core.links import folders
from core.models import Finding, ScanResult
from core.rulescan import make_finding, rel


def _severity(group_max: Optional[str], db_sev: list[str]) -> str:
    try:
        score = float(group_max) if group_max else None
    except ValueError:
        score = None
    if score is not None:
        return "high" if score >= 7 else "medium" if score >= 4 else "low"
    s = {x.upper() for x in db_sev}
    if s & {"CRITICAL", "HIGH"}:
        return "high"
    if "MODERATE" in s or "MEDIUM" in s:
        return "medium"
    return "low"


def _find(root: Path) -> Optional[str]:
    """osv-scanner on PATH, never from the current folder (which Windows searches first), a relative PATH entry or
    the scanned project: a project could ship its own."""
    cwd = os.path.realpath(os.getcwd())
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if not os.path.isabs(d):
            continue
        real = Path(os.path.realpath(d))
        if real == Path(cwd) or real.is_relative_to(root):
            continue
        p = os.path.join(d, "osv-scanner.exe" if os.name == "nt" else "osv-scanner")
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


def _run(binary: str, root: Path, offline: bool) -> Optional[dict]:
    with tempfile.TemporaryDirectory(prefix="osv-") as neutral:
        config = Path(neutral) / "osv-scanner.toml"
        config.write_text("")  # empty, and used in place of every settings file in the project
        return _attempt(binary, root, offline, neutral, [f"--config={config}", "--no-ignore", "--no-call-analysis=all"])


def _attempt(binary: str, root: Path, offline: bool, cwd: str, safe: list[str]) -> Optional[dict]:
    attempts = [[binary, "scan", "source", "-r", "--format", "json", *safe, "--no-resolve"],      # v2
                [binary, "--format", "json", "-r", *safe, "--experimental-no-resolve"]]           # v1
    if offline:
        attempts[0] += ["--offline-vulnerabilities", "--download-offline-databases"]
        attempts[1] += ["--experimental-offline", "--experimental-download-offline-databases"]
    for cmd in attempts:
        try:
            proc = subprocess.run(cmd + [str(root)], capture_output=True, encoding="utf-8", errors="replace",
                                  timeout=900, cwd=cwd)
        except (OSError, subprocess.TimeoutExpired):
            continue
        out = proc.stdout.strip()
        if out.startswith("{"):
            try:
                return json.loads(out)
            except ValueError:
                continue
    return None


def _line_of(path: Path, name: str) -> int:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 1
    m = re.search(re.escape(name), text, re.I)
    return text.count("\n", 0, m.start()) + 1 if m else 1


def parse(data: dict, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for res in data.get("results", []) or []:
        src = Path((res.get("source") or {}).get("path", ""))
        for pkg in res.get("packages", []) or []:
            p = pkg.get("package", {}) or {}
            vulns = pkg.get("vulnerabilities", []) or []
            if not vulns:
                continue
            groups = pkg.get("groups", []) or []
            max_sev = max((g.get("max_severity") or "" for g in groups), default="", key=lambda x: float(x) if x else -1)
            sev = _severity(max_sev, [str((v.get("database_specific") or {}).get("severity", "")) for v in vulns])
            ids = []
            for v in vulns:
                cve = next((a for a in v.get("aliases", []) or [] if a.startswith("CVE-")), None)
                ids.append(cve or v.get("id", "?"))
            ids = list(dict.fromkeys(ids))
            summaries = "; ".join(f"{v.get('id')}: {v.get('summary', '')}".strip() for v in vulns[:3])
            name, version = p.get("name", "?"), p.get("version", "?")
            findings.append(make_finding(
                "SCA-001", sev, f"{name} {version} ({p.get('ecosystem', '')}) has {len(ids)} known "
                f"vulnerabilit{'y' if len(ids) == 1 else 'ies'}: {', '.join(ids[:4])}",
                f"{summaries}. Upgrade to a fixed version (see https://osv.dev/list?q={name}), or confirm the "
                "vulnerable code path isn't reachable and record the exception.",
                rel(src, root) if src.is_absolute() else str(src), _line_of(src, name) if src.is_file() else 1))
    return findings


def _ignored_settings(root: Path) -> list[str]:
    """Every osv-scanner.toml in the project, for the note that says they were not applied."""
    return sorted(rel(Path(folder) / n, root).replace("\\", "/") for folder, names in folders(root)
                  for n in names if n.lower() == "osv-scanner.toml")


def run(root: Path, offline: bool = False) -> ScanResult:
    result = ScanResult(language="infra", framework="dependencies")
    root = root.resolve()
    binary = _find(root)
    if not binary:
        result.notes.append("--sca requested but osv-scanner isn't on PATH (the current folder and the "
                            "scanned project are not searched). Install it "
                            "(https://google.github.io/osv-scanner/installation/) and re-run; no dependency "
                            "vulnerabilities were checked.")
        return result
    data = _run(binary, root, offline)
    if data is None:
        result.notes.append("osv-scanner ran but produced no JSON output; no dependency vulnerabilities were checked. "
                            "Either there are no supported lockfiles, the scan failed, or this version is too old for "
                            "the options that make it safe on an untrusted project (update it).")
        return result
    result.findings = parse(data, root)
    result.notes.append(f"osv-scanner{' (offline databases)' if offline else ' (queries api.osv.dev)'}: "
                        f"{len(result.findings)} vulnerable package(s). Indirect dependencies that only a pom.xml or "
                        "requirements.txt implies were not looked up, because that can contact servers the project "
                        "names.")
    ignored = _ignored_settings(root)
    if ignored:
        result.notes.append(f"osv-scanner settings in the project were not applied, so nothing they ignore is hidden: "
                            f"{', '.join(ignored[:5])}" + (f" (+{len(ignored) - 5} more)" if len(ignored) > 5 else ""))
    return result
