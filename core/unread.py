"""What a scan could not read, so that it is never taken for clean: source files (SCAN-READ-001) and Terraform.

The readers of the analyzers return "" for a file they cannot open and drop the bytes of another encoding, so one
pass over the tree looks for both. It reads the first few KB of each file that an analyzer reads.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path

from checks import tf_graph
from checks.dnl import project as dnl_project
from checks.php.files import EXTENSIONS as PHP_EXTENSIONS
from checks.py.templates import TEMPLATE_EXTS
from checks.shell import SHELL_EXTENSIONS
from checks.sqlcode.files import SQL_EXTENSIONS
from core.failures import noted_failure
from core.fsutil import _SKIP_DIRS, walk
from core.models import Finding, ScanResult
from core.owasp_web import owasp_for

_HEAD = 4096
_UTF16, _UTF32 = "UTF" "-16", "UTF" "-32"    # in two parts: the rule-id inventory takes the whole name for an id
_DOTNET = (".cs", ".vb", ".cshtml", ".vbhtml", ".aspx", ".ascx", ".master", ".asmx", ".svc", ".csproj", ".vbproj")
# Source of each language: looked at whether or not its detector saw it (it cannot see into a UTF-16 file).
_SOURCE = {
    **dict.fromkeys((".py",), "Python"), **dict.fromkeys((".java", ".kt"), "Java"),
    **dict.fromkeys((".js", ".jsx", ".ts", ".tsx"), "JavaScript"), ".rb": "Ruby", ".go": "Go",
    **dict.fromkeys(PHP_EXTENSIONS, "PHP"), **dict.fromkeys(_DOTNET, ".NET"),
    **dict.fromkeys(SQL_EXTENSIONS - {".txt"}, "SQL"), **dict.fromkeys(tf_graph.TF_EXTENSIONS, "Terraform"),
    **dict.fromkeys(SHELL_EXTENSIONS, "shell"), ".gitlab-ci.yml": "GitLab CI",
}
# Other files an analyzer reads, by suffix or whole name: looked at only when it ran (ordinary projects hold many
# such files that are nothing to it), or when nothing at all was detected.
_EXTRA = {
    "python": {**dict.fromkeys(TEMPLATE_EXTS, "Python")},
    "java": dict.fromkeys(("pom.xml", "build.gradle", "build.gradle.kts", "libs.versions.toml"), "Java"),
    "javascript": {"package.json": "JavaScript"},
    "ruby": {"gemfile": "Ruby"},
    "go": {"go.mod": "Go"},
    "php": dict.fromkeys(("composer.json", ".env"), "PHP"),
    "dotnet": {".config": ".NET"},
    "dotnet_legacy": {".config": ".NET"},
    "sql": {".txt": "SQL"},
    "gitlab_ci": dict.fromkeys((".yml", ".yaml"), "GitLab CI"),
    "iam_policy": dict.fromkeys((".json", ".tpl", ".tftpl", ".policy"), "IAM policy"),
    "repo_files": dict.fromkeys((".pem", ".crt", ".cer"), "repository file"),
}
_FORCED = {"python": {"Python"}, "java": {"Java"}, "javascript": {"JavaScript"}, "ruby": {"Ruby"}, "go": {"Go"},
           "php": {"PHP"}, "dotnet": {".NET"}, "dotnet_legacy": {".NET"}, "sql": {"SQL"},
           "infra": {"Terraform", "shell", "GitLab CI"}, "crypto": {"Java", "PHP"}}
_SKIP = _SKIP_DIRS | {".terraform", "site-packages", "__pypackages__", ".tox", ".nox", ".eggs"}
_TEXT_BYTES = frozenset((9, 10, 12, 13, *range(32, 127)))


def _wide(head: bytes) -> str | None:
    """The wide encoding that the first bytes show, or None: a byte-order mark, or ASCII text padded with NULs."""
    if head.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return _UTF32
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return _UTF16
    if len(head) < 8 or 0 not in head:
        return None
    for name, width in ((_UTF32, 4), (_UTF16, 2)):
        lanes = [head[i:len(head) - len(head) % width:width] for i in range(width)]
        for text in (lanes[0], lanes[-1]):
            rest = [lane for lane in lanes if lane is not text]
            if sum(b in _TEXT_BYTES for b in text) >= 0.9 * len(text) \
                    and all(lane.count(0) >= (0.95 if width == 4 else 0.7) * len(lane) for lane in rest):
                return name
    return None


def _kinds(results: list[ScanResult], language: str | None) -> dict[str, str]:
    ran = {r.framework if r.language == "infra" else r.language for r in results}
    kinds = dict(_SOURCE)
    for name, extra in _EXTRA.items():
        if name in ran or not results:
            kinds.update(extra)
    if language:
        own = _FORCED.get(language, set())
        kinds = {k: v for k, v in kinds.items() if v in own or k in _EXTRA.get(language, ())
                 or (language == "infra" and any(k in _EXTRA[fw] for fw in ran if fw in _EXTRA))}
    return kinds


def _problem(path: str, kind: str, rel: str, parsed: set[str]) -> str | None:
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            return None
        with open(path, "rb") as f:
            head = f.read(_HEAD)
    except FileNotFoundError:
        return None
    except OSError:
        return "could not be opened"
    wide = _wide(head)
    # The SQL reader decodes UTF-16, and the Roslyn helper does so for the code it parsed, given a byte-order mark.
    if not wide or wide == _UTF16 and (kind == "SQL" or head[:2] in (b"\xff\xfe", b"\xfe\xff") and rel in parsed):
        return None
    return f"is {wide} text, which this scanner does not decode"


def unread_files(root: Path, results: list[ScanResult], language: str | None = None) -> ScanResult | None:
    """One SCAN-READ-001 for each file an analyzer reads that it could not have read. Links are not followed out of
    the target (a link to a network host has stopped the scan before this)."""
    kinds = _kinds(results, language)
    model = dnl_project._CACHE.get(root.resolve())
    parsed = set(model.files) if model is not None and model.degraded is None else set()
    real_root = os.path.join(os.path.realpath(root), "")
    findings: list[Finding] = []
    for folder, dirs, names in walk(root):
        inside = os.path.join(os.path.realpath(folder), "").startswith(real_root)
        if not inside or "pyvenv.cfg" in names:
            dirs[:] = []
            continue
        dirs[:] = sorted(d for d in dirs if d not in _SKIP)
        for name in sorted(names):
            low = name.lower()
            kind = kinds.get(low) or kinds.get(os.path.splitext(low)[1])
            if kind is None and low.endswith(".tfvars.json"):
                kind = kinds.get(".tfvars")
            if kind is None:
                continue
            path = os.path.join(folder, name)
            rel = Path(path).relative_to(root).as_posix()
            if kind == "Go" and any(p == "testdata" or p.startswith(".") for p in rel.split("/")[:-1]):
                continue
            if kind == ".NET" and any(p.lower() == "packages" or p.lower().startswith("precompiled")
                                      for p in rel.split("/")[:-1]):
                continue
            if os.path.islink(path) and not os.path.realpath(path).startswith(real_root):
                continue
            why = _problem(path, kind, rel, parsed)
            if why:
                findings.append(Finding(
                    check_id="SCAN-READ-001",
                    severity="medium",
                    title="File not checked: it could not be read",
                    description=f"This file {why}. It was not checked by the {kind} rules. Save it as UTF-8 or "
                                "make it readable, then scan again.",
                    file=rel,
                    line=1,
                    confidence="REVIEW",
                    owasp=owasp_for("SCAN-READ-001"),
                ))
    if not findings:
        return None
    return ScanResult(language="scanner", framework="unread files", findings=findings)


def terraform_unread(root: Path, results: list[ScanResult]) -> None:
    """Python and GitLab CI read Terraform for context and carry on without it when it cannot be loaded. Say what
    was left out: in the failed Terraform step when there is one, else as one failed part."""
    ran = {r.framework if r.language == "infra" else r.language for r in results}
    lost = []
    if "python" in ran:
        lost += ["Lambda triggers and execution roles", "route paths taken from Terraform"]
    if "gitlab_ci" in ran:
        lost.append("the trust policies of the roles that GitLab CI jobs assume")
    if not lost or next(tf_graph.iter_tf_files(root), None) is None:
        return
    try:
        tf_graph.load(root)
        return
    except MemoryError:
        raise
    except Exception as ex:
        not_checked = ", ".join(lost)
        step = next((r for r in results if (r.language, r.framework) == ("infra", "terraform") and r.failed), None)
        if step is None:
            results.append(noted_failure("scanner", "Terraform", "reading Terraform", not_checked, ex))
            return
    more = f" Also not checked: {not_checked}."
    step.failed += more
    step.degraded = step.failed
    step.notes = [n + more if n.startswith("Scan incomplete. ") else n for n in step.notes]
    for finding in step.findings:
        if finding.check_id == "SCAN-FAIL-001":
            finding.description += more
