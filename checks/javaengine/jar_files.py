"""The line for committed jar files in a scan where no Java analyzer ran (no pom.xml or build.gradle at the root and
no .java file). Where one ran, ``sca`` speaks about the jars. A jar is never opened here: only its name is read."""
from __future__ import annotations

from pathlib import Path

from core.fsutil import _SKIP_DIRS, walk_files
from core.models import ScanResult

from checks.javaengine.sca import _VENDORED, BUILD_OUTPUT, jar_finding, not_counted

_MAX_SHOWN = 5


def not_checked(target: Path) -> ScanResult | None:
    """A result that says the project's jar files were not checked, or None when it has none."""
    paths = [target] if target.is_file() else walk_files(target, (_SKIP_DIRS - _VENDORED) | BUILD_OUTPUT)
    count = 0
    shown: list = []
    for path in paths:                                # one pass; only the first few paths are kept
        if path.suffix.lower() != ".jar":
            continue
        rel = path.name if path == target else path.relative_to(target).as_posix()
        if not_counted(rel):
            continue
        count += 1
        if len(shown) < _MAX_SHOWN:
            shown.append(rel)
    if not count:
        return None
    more = f" and {count - len(shown)} more" if count > len(shown) else ""
    text = (f"{count} jar file(s) in this project: {', '.join(shown)}{more}. Their versions and known "
            "vulnerabilities were not checked: no Java build file or source was found, so the Java checks did not "
            "run.")
    return ScanResult(language="java", framework="jars",
                      findings=[jar_finding("Jar files not checked", text, shown[0], single=target.is_file())])
