"""What a scan could not read, so that it is never taken for clean: source files (SCAN-READ-001) and Terraform.

The readers of the analyzers return "" for a file they cannot open and drop the bytes of another encoding, so one
pass over the tree looks for both. It reads the first few KB of each file that an analyzer reads.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Callable

from checks import shell, tf_graph
from checks.dnl import files as dnl_files
from checks.dnl import project as dnl_project
from checks.dnl.rules_sca import _BUNDLE_DIRS
from checks.iam_policy import POLICY_FILE_SUFFIXES
from checks.jsengine.project import SOURCE_EXTS as JS_EXTS
from checks.php import files as php_files
from checks.py.project import _EXTRA_SKIP, _VENV_NAMES, _is_venv_dir
from checks.py.templates import _SKIP_WALK, TEMPLATE_EXTS
from checks.shell import SHELL_EXTENSIONS
from checks.sqlcode import files as sql_files
from core.failures import noted_failure
from core.fsutil import _SKIP_DIRS, walk
from core.models import Finding, ScanResult
from core.owasp_web import owasp_for
from languages.go import buildfiles as go_build
from languages.go import files as go_files

_HEAD = 4096
_UTF16, _UTF32 = "UTF" "-16", "UTF" "-32"    # in two parts: the rule-id inventory takes the whole name for an id
_DOTNET = (".cs", ".vb", ".cshtml", ".vbhtml", ".aspx", ".ascx", ".master", ".asmx", ".svc", ".csproj", ".vbproj")
# Source of each language: looked at whether or not its detector saw it (it cannot see into a UTF-16 file).
_SOURCE = {
    **dict.fromkeys((".py",), "Python"), **dict.fromkeys((".java", ".kt"), "Java"),
    **dict.fromkeys(JS_EXTS, "JavaScript"), ".rb": "Ruby", ".go": "Go",
    **dict.fromkeys(php_files.EXTENSIONS, "PHP"), **dict.fromkeys(_DOTNET, ".NET"),
    **dict.fromkeys(sql_files.SQL_EXTENSIONS - {".txt"}, "SQL"), **dict.fromkeys(tf_graph.TF_EXTENSIONS, "Terraform"),
    **dict.fromkeys(SHELL_EXTENSIONS, "shell"), ".gitlab-ci.yml": "GitLab CI",
}
# Other files an analyzer reads, by suffix or whole name: looked at only when it ran (ordinary projects hold many
# such files that are nothing to it), or when nothing at all was detected.
_DOTNET_EXTRA = {
    **dict.fromkeys((".config", ".html", ".htm", ".props", ".targets", "launchsettings.json", "packages.lock.json"),
                    ".NET"),
}
_EXTRA = {
    "python": dict.fromkeys(TEMPLATE_EXTS, "template"),
    "java": dict.fromkeys(("pom.xml", "build.gradle", "build.gradle.kts", "libs.versions.toml", ".gradle", "ivy.xml",
                           "java.security", "jvm.config"), "Java"),
    "javascript": {"package.json": "JavaScript"},
    "ruby": {"gemfile": "Ruby"},
    "go": dict.fromkeys(("go.mod", "go.sum", "go.work", "go.work.sum", ".env"), "Go"),
    "php": {"composer.json": "PHP", ".env": "PHP", **dict.fromkeys(php_files._WITH_TAG, "PHP tag")},
    "dotnet": _DOTNET_EXTRA,
    "dotnet_legacy": _DOTNET_EXTRA,
    "sql": {".txt": "SQL"},
    "gitlab_ci": dict.fromkeys((".yml", ".yaml"), "GitLab CI"),
    "iam_policy": dict.fromkeys(("." + x.rsplit(".", 1)[1] for x in POLICY_FILE_SUFFIXES), "IAM policy"),
    "repo_files": dict.fromkeys((".pem", ".crt", ".cer"), "repository file"),
}


def _dotnet_name(low: str, parts: tuple[str, ...]) -> str | None:
    if low.endswith(".json") and low.startswith(("appsettings", "serilog", "nlog")):
        return ".NET"
    if low.endswith(".js") and any(p.lower() in _BUNDLE_DIRS for p in parts):
        return ".NET"
    return None


# Files that a reader picks by the shape of their name: (lower-case name, folder parts) -> kind or None.
_PATTERNS: dict[str, Callable[[str, tuple[str, ...]], str | None]] = {
    "java": lambda low, parts: "Java" if low.startswith("application")
    and low.endswith((".properties", ".yml", ".yaml")) else None,
    "go": lambda low, parts: "Go build" if go_build._is_build_name(low) or low.endswith((".yml", ".yaml"))
    and (not parts or parts[0] in go_build._CI_DIRS) else None,
    "php": lambda low, parts: "PHP" if low.startswith(".env.") and not low.endswith(php_files._ENV_EXAMPLES) else None,
    "dotnet": _dotnet_name,
    "dotnet_legacy": _dotnet_name,
}
# The kinds whose folders count for a language that ran, and what a kind is called in the finding.
_OWN = {"python": "Python", "java": "Java", "javascript": "JavaScript", "ruby": "Ruby", "go": "Go", "php": "PHP",
        "dotnet": ".NET", "dotnet_legacy": ".NET", "sql": "SQL", "terraform": "Terraform", "shell": "shell",
        "gitlab_ci": "GitLab CI", "iam_policy": "IAM policy"}
_SHOWN = {"template": "Python", "Go build": "Go", "PHP tag": "PHP", "IAM if policy": "IAM policy"}
_FORCED = {"python": {"Python"}, "java": {"Java"}, "javascript": {"JavaScript"}, "ruby": {"Ruby"}, "go": {"Go"},
           "php": {"PHP"}, "dotnet": {".NET"}, "dotnet_legacy": {".NET"}, "sql": {"SQL"},
           "infra": {"Terraform", "shell", "GitLab CI"}, "crypto": {"Java", "PHP"}}
_SKIP = _SKIP_DIRS | {".terraform"} | _EXTRA_SKIP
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


def _enters(root: Path) -> dict[str, Callable[[tuple[str, ...]], bool]]:
    """For each kind: whether its reader goes into the folder with these parts, by the reader's own skip list."""
    def plain(parts):
        return _SKIP_DIRS.isdisjoint(parts)

    def no_tf(parts):
        return plain(parts) and ".terraform" not in parts

    def python(parts):
        return plain(parts) and not any(
            p in _EXTRA_SKIP or p.endswith(".egg-info")
            or p in _VENV_NAMES and _is_venv_dir(root.joinpath(*parts[:i + 1]))
            or os.path.isfile(root.joinpath(*parts[:i + 1], "pyvenv.cfg"))
            for i, p in enumerate(parts))

    def template(parts):
        if "templates" not in parts:
            return python(parts)
        return _SKIP_WALK.isdisjoint(parts) and _EXTRA_SKIP.isdisjoint(parts)

    return {
        **dict.fromkeys(("Java", "JavaScript", "Ruby", "PHP", "PHP tag", "shell", "GitLab CI"), plain),
        **dict.fromkeys(("Terraform", "IAM policy", "IAM if policy", "repository file"), no_tf),
        "Python": python,
        "template": template,
        "Go": lambda parts: not go_files.is_skipped(Path(*parts, "_")),
        "Go build": lambda parts: go_build._NEVER.isdisjoint(parts),
        ".NET": lambda parts: not any(dnl_files._skip(p) for p in parts),
        "SQL": lambda parts: sql_files.IGNORE_DIRS.isdisjoint(parts),
    }


def _wanted(results: list[ScanResult], language: str | None):
    """(tables by name or suffix, name patterns, languages that ran) for this scan."""
    ran = {r.framework if r.language == "infra" else r.language for r in results}
    active = [k for k in _EXTRA if k in ran or not results]
    source = _SOURCE
    if language:
        own = _FORCED.get(language, set())
        source = {k: v for k, v in _SOURCE.items() if v in own}
        active = [k for k in _EXTRA if k == language or language == "infra" and k in ran]
    patterns = [_PATTERNS[k] for k in active if k in _PATTERNS]
    return [source, *(_EXTRA[k] for k in active)], patterns, ran


def _head_of(path: str, size: int = _HEAD) -> bytes | None:
    """The first bytes; b"" for what is gone or not a regular file, None for what cannot be opened."""
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            return b""
        with open(path, "rb") as f:
            return f.read(size)
    except FileNotFoundError:
        return b""
    except OSError:
        return None


def _without_nuls(path: str) -> bytes:
    """The ASCII of a UTF-16 or UTF-32 file, to tell what it holds."""
    return (_head_of(path, php_files.MAX_BYTES) or b"").replace(b"\0", b"")


def _problem(path: str, kind: str, rel: str, parsed: set[str]) -> str | None:
    head = _head_of(path)
    if head is None:
        return None if kind == "IAM if policy" else "could not be opened"     # cannot tell that it is one
    wide = _wide(head)
    # The SQL reader decodes UTF-16, and the Roslyn helper does so for the code it parsed, given a byte-order mark.
    if not wide or wide == _UTF16 and (kind == "SQL" or head[:2] in (b"\xff\xfe", b"\xfe\xff") and rel in parsed):
        return None
    if kind == "PHP tag" and not php_files._OPEN_TAG.search(_without_nuls(path)):
        return None
    if kind == "IAM if policy":
        text = _without_nuls(path)
        if b'"Statement"' not in text or b'"Effect"' not in text:
            return None
    return f"is {wide} text, which this scanner does not decode"


def _script_kind(path: str, ran: set[str], results: list[ScanResult]) -> str | None:
    """The kind of a file with no extension: shell and PHP readers take it by its shebang line."""
    head = _head_of(path, 200)
    if head is None:
        return "shell" if "shell" in ran or not results else None
    if not _wide(head):
        return None
    text = head.replace(b"\0", b"").lstrip(b"\xff\xfe\xef\xbb\xbf")
    if shell._SHEBANG.match(text.decode("ascii", "ignore")):
        return "shell"
    return "PHP" if php_files._SHEBANG.match(text) else None


def _finding(rel: str, title: str, description: str) -> Finding:
    return Finding(check_id="SCAN-READ-001", severity="medium", title=title, description=description, file=rel,
                   line=1, confidence="REVIEW", owasp=owasp_for("SCAN-READ-001"))


def unread_files(root: Path, results: list[ScanResult], language: str | None = None) -> ScanResult | None:
    """One SCAN-READ-001 for each file an analyzer reads that it could not have read, and for each folder of theirs
    that cannot be listed. Links are not followed out of the target (a link to a network host has stopped the scan
    before this)."""
    tables, patterns, ran = _wanted(results, language)
    enters = _enters(root)
    kinds = {kind for table in tables for kind in table.values()} | ({"Go build"} if "go" in ran else set())
    walked = [enters[kind] for kind in kinds if kind in enters]
    own = [enters[_OWN[name]] for name in ran if name in _OWN]
    model = dnl_project._CACHE.get(root.resolve())
    parsed = set(model.files) if model is not None and model.degraded is None else set()
    real_root = os.path.join(os.path.realpath(root), "")
    findings: list[Finding] = []

    def inside(path: str) -> bool:
        return os.path.join(os.path.realpath(path), "").startswith(real_root)

    def unlisted(ex: OSError) -> None:
        if isinstance(ex, (FileNotFoundError, NotADirectoryError)):     # gone since its parent was listed
            return
        path = Path(ex.filename)
        parts = path.relative_to(root).parts
        if inside(os.fspath(path)) and (_SKIP.isdisjoint(parts) or any(enter(parts) for enter in own)):
            findings.append(_finding(path.relative_to(root).as_posix(), "Folder not checked: it could not be read",
                                     "This folder could not be opened; nothing in it was checked. Make it "
                                     "readable, then scan again."))

    for folder, dirs, names in walk(root, onerror=unlisted):
        if not inside(folder):
            dirs[:] = []
            continue
        parts = Path(folder).relative_to(root).parts
        dirs[:] = sorted(d for d in dirs if any(enter(parts + (d,)) for enter in walked))
        for name in sorted(names):
            low = name.lower()
            suffix = os.path.splitext(low)[1]
            found = [table.get(low) or table.get(suffix) for table in tables]
            found += [pattern(low, parts) for pattern in patterns]
            if low.endswith(".tfvars.json"):
                found += [table.get(".tfvars") for table in tables]
            if low.endswith((".gitlab-ci.yml", ".gitlab-ci.yaml")) and language in (None, "infra"):
                found.append("GitLab CI")
            if low.endswith(POLICY_FILE_SUFFIXES) and language in (None, "infra"):
                found.append("IAM if policy")
            path = os.path.join(folder, name)
            if not suffix and not any(found) and language in (None, "infra", "php") and _SKIP_DIRS.isdisjoint(parts):
                kind = _script_kind(path, ran, results)
                found = [kind] if kind and (not language or kind in _FORCED[language]) else []
            found = [kind for kind in found if kind and enters[kind](parts)]
            if not found:
                continue
            if os.path.islink(path) and not inside(path):
                continue
            rel = Path(path).relative_to(root).as_posix()
            for kind in found:
                why = _problem(path, kind, rel, parsed)
                if why:
                    findings.append(_finding(rel, "File not checked: it could not be read",
                                             f"This file {why}. It was not checked by the "
                                             f"{_SHOWN.get(kind, kind)} rules. Save it as UTF-8 or make it "
                                             "readable, then scan again."))
                    break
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
