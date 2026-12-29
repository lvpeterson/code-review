"""Language + framework detection for Java targets."""
from __future__ import annotations

from pathlib import Path

from core.fsutil import any_file_exists, iter_files, read_text_safe

_LANGUAGE_SIGNAL_FILES = ("pom.xml", "build.gradle", "build.gradle.kts")


def detect_language(target_path: Path) -> bool:
    if any_file_exists(target_path, *_LANGUAGE_SIGNAL_FILES):
        return True
    return any(True for _ in iter_files(target_path, (".java",)))


def reset_cache() -> None:
    """Drop the model of an earlier scan: detection does it, and so must a forced framework."""
    from checks.javaengine import project

    project.clear_cache()


def detect_frameworks(target_path: Path) -> list[str]:
    """The Java analyzers to run, in the order spring, webflux, jaxrs, servlet, java. They are the
    ones the engine has something for (see `engine_analyzers.kinds`), plus `spring` for any project
    that names Spring, so its older checks run also without a web layer. `java` is the fallback."""
    from checks.javaengine import project

    from . import engine_analyzers

    if not detect_language(target_path):
        return []
    reset_cache()   # one model per scan, shared by the analyzers
    found = engine_analyzers.kinds(project.get_model(target_path))
    if "spring" not in found and _names_spring(target_path):
        found.insert(0, "spring")
    return found


def _names_spring(target_path: Path) -> bool:
    manifest_text = ""
    for name in _LANGUAGE_SIGNAL_FILES:
        manifest_text += read_text_safe(target_path / name).lower()

    if "spring-boot" in manifest_text or "springframework" in manifest_text:
        return True

    for java_file in iter_files(target_path, (".java",)):
        text = read_text_safe(java_file)
        if "org.springframework" in text or "@SpringBootApplication" in text:
            return True

    return False
