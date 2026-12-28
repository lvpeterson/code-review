"""LANG-COV-001: a language is present, but no analyzer here covers how it is used (no known
framework, or a framework without an analyzer). Reported so that a codebase this scanner did
not analyse is never mistaken for a clean one.

sql, infra and crypto are not listed: their detectors look at the files themselves, and SQL
files no analyzer covers have their own finding (SQL-COV-001).
"""
from __future__ import annotations

import os
from pathlib import Path

from core.fsutil import iter_files, walk
from core.models import Finding, ScanResult

# language -> (project files looked for at the target root, source file extensions)
_SOURCES = {
    "python": (("pyproject.toml", "requirements.txt", "setup.py", "Pipfile"), (".py",)),
    "java": (("pom.xml", "build.gradle", "build.gradle.kts"), (".java",)),
    "javascript": (("package.json",), (".js", ".ts")),
    "go": (("go.mod", "go.work"), (".go",)),
    "ruby": (("Gemfile",), (".rb",)),
    "php": (("composer.json",), (".php", ".phtml")),
    "dotnet": ((), (".csproj", ".cs")),
    "dotnet_legacy": ((), (".csproj", ".vbproj", ".cs", ".vb", ".ascx", ".asmx")),
}


def linked_folders(target_path: Path) -> str | None:
    """The note for folder links whose files are reported under another path, or not at all. Links below a folder that
    every scanner leaves out are not in it."""
    not_read: list[tuple[str, str | None]] = []
    for _folder, dirs, _names in walk(target_path, not_read):
        dirs[:] = sorted(d for d in dirs if d not in ("node_modules", ".git"))
    if not not_read:
        return None
    top = Path(os.path.realpath(target_path))

    def show(link: str, real: str | None) -> str:
        where = "a folder that cannot be told" if real is None else (
            os.path.relpath(real, top) if Path(real).is_relative_to(top) else real)
        return f"{os.path.relpath(link, target_path)} ({'the project itself' if where == '.' else where})"
    more = f"; and {len(not_read) - 10} more" if len(not_read) > 10 else ""
    return ("Linked folders not read a second time (rules that go by a folder's name see only the path that was read): "
            + "; ".join(show(*n) for n in not_read[:10]) + more + ".")


def not_analysed(target_path: Path, language: str, framework: str | None = None) -> ScanResult | None:
    """The result that says `language` was not analysed; with `framework`, that this framework
    of it was not. None for a language whose detector already works file by file."""
    if language not in _SOURCES:
        return None
    manifests, extensions = _SOURCES[language]
    sources = sorted(iter_files(target_path, extensions))
    where = next((target_path / m for m in manifests if (target_path / m).exists()), None)
    where = where or (sources[0] if sources else target_path)

    reason = (f"no analyzer exists for the framework '{framework}'" if framework
              else "no web framework this scanner knows was found in it")
    count = f" ({len(sources)} source file{'s' if len(sources) != 1 else ''})" if sources else ""
    note = f"The {language} code{count} was not analysed: {reason}."
    return ScanResult(
        language=language,
        framework=framework or "unsupported",
        notes=[note],
        findings=[Finding(
            check_id="LANG-COV-001",
            severity="medium",
            title=f"Language Coverage: {language} code was not analysed",
            description=f"{note} No {language} framework rules ran for it, so the absence of other "
                        f"{language} findings says nothing about its security. Review this code by hand.",
            file=str(where.relative_to(target_path)),
            line=1,
            confidence="REVIEW",
        )],
    )
