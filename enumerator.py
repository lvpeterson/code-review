"""Top-level enumeration: figure out what languages/frameworks a target
uses, and dispatch to the matching deep-dive analyzer for each.
"""
from __future__ import annotations

import sys
from pathlib import Path

from checks.dnl import project
from checks.jsengine import project as jsproject
from checks.dnl.helper import PreflightError
import languages  # noqa: F401  (import triggers analyzer registration)
from languages.go import model as go_model
from languages.javascript import analyzers as js_analyzers
from core.coverage import linked_folders, not_analysed
from core.failures import copies, expect, part
from core.links import network_links, refusal
from core.models import ScanResult
from core.owasp_web import tag_results
from core.registry import get_analyzer
from core.unread import terraform_unread, unread_files
from checks.javaengine import jar_files
from languages.sql.adapter import scan_run, set_reporting
from languages import crypto, dotnet, dotnet_legacy, go, infra, java, javascript, php, python, ruby, sql

# Maps a language name to its package (which exposes .detector).
# Add an entry here whenever you add a new languages/<name>/ package.
LANGUAGE_MODULES = {
    "python": python,
    "java": java,
    "javascript": javascript,
    "go": go,
    "ruby": ruby,
    "php": php,
    "dotnet": dotnet,
    "dotnet_legacy": dotnet_legacy,
    "sql": sql,
    "infra": infra,
    "crypto": crypto,
}


# Packages that read the shared .NET project model (checks.dnl.project).
_DOTNET_PACKAGES = ("dotnet", "dotnet_legacy")


def enumerate_target(
    target_path: Path,
    force_language: str | None = None,
    force_framework: str | None = None,
    allow_degraded: bool = False,
) -> list[ScanResult]:
    """Detect language(s)/framework(s) present in target_path and run the
    matching deep-dive analyzer for each. A codebase can trip more than one
    language (e.g. a Python backend + a JS frontend), and more than one
    framework within a language (e.g. a Flask app growing FastAPI services
    alongside it) -- all matches run, each as its own ScanResult.

    A link to a network host stops the scan (PreflightError -> CLI exit 2) before anything else looks at the tree.
    """
    links = network_links(target_path)
    if links:
        raise PreflightError(refusal(links))
    with scan_run():
        results = _enumerate(target_path, force_language, force_framework, allow_degraded)
    with part(results, "scanner", "Terraform", "checking that Terraform was read",
              "whether Terraform context is missing from the other results"):
        terraform_unread(target_path, results)
    with part(results, "scanner", "linked folders", "listing linked folders that were not read a second time",
              "whether any linked folder was left unread"):
        note = linked_folders(target_path)
        if note and results:
            results[0].notes.append(note)
    with part(results, "scanner", "unread files", "looking for files that could not be read",
              "whether every file could be read"):
        unread = unread_files(target_path, results, force_language)
        if unread is not None:
            results.append(unread)
    if force_language in (None, "java"):
        with part(results, "scanner", "jar files", "looking for committed jar files",
                  "whether there are jar files that no check looked at"):
            # where a Java analyzer ran, it has spoken about them
            if not any(r.language == "java" and r.framework != "unsupported" and not r.failed for r in results):
                jars = jar_files.not_checked(target_path)
                if jars is not None:
                    _tag([jars])
                    results.append(jars)
    return results


def _enumerate(target_path, force_language, force_framework, allow_degraded) -> list[ScanResult]:
    results: list[ScanResult] = []
    prepared = False

    if force_language:
        module = LANGUAGE_MODULES.get(force_language)
        if module is None:
            raise ValueError(f"Unknown --language '{force_language}'. Known: {', '.join(LANGUAGE_MODULES)}")
        if force_framework and hasattr(module.detector, "reset_cache"):
            module.detector.reset_cache()    # detection, which would do it, is skipped
        frameworks = [force_framework] if force_framework else None
        if frameworks is None:
            with part(results, force_language, "all frameworks", "framework detection",
                      f"any of the {force_language} code"):
                frameworks = expect(module.detector.detect_frameworks(target_path), (list, tuple))
        if frameworks is not None:
            _run_frameworks(target_path, force_language, frameworks, results, allow_degraded,
                            forced=bool(force_framework))
        _tag(results)
        return results

    # The .NET packages raise the recursion limit and leave it raised. Every other language runs with the
    # limit it has in a project without .NET: a very long expression takes minutes under a higher one.
    limit = sys.getrecursionlimit()
    for language_name, module in LANGUAGE_MODULES.items():
        if language_name not in _DOTNET_PACKAGES:
            sys.setrecursionlimit(limit)
        frameworks = None
        # A detection that fails is a failed language, never "not present".
        with part(results, language_name, "all frameworks", "language and framework detection",
                  f"any of the {language_name} code, if the project has some"):
            if module.detector.detect_language(target_path):
                frameworks = expect(module.detector.detect_frameworks(target_path), (list, tuple))
        if frameworks is None:
            continue
        # One preparation (one helper run) serves every .NET package in this scan.
        prepared = _run_frameworks(target_path, language_name, frameworks, results, allow_degraded, prepared) or prepared

    sys.setrecursionlimit(limit)
    with part(results, "scanner", "duplicate removal", "removing repeated PHP findings",
              "nothing is left out, but some PHP findings can be listed twice"):
        kept = copies(results)
        _drop_repeated_php(kept)
        _drop_repeated_ruby_keys(kept)
        results[:] = kept
    with part(results, "scanner", "Java secret duplicates", "removing repeated Java secret findings",
              "nothing is left out, but a secret in Java code can be listed twice"):
        kept = copies(results)
        _drop_repeated_java_secrets(kept)
        results[:] = kept
    _tag(results)
    return results


def _tag(results: list[ScanResult]) -> None:
    with part(results, "scanner", "OWASP tagging", "adding OWASP categories to findings",
              "the OWASP categories of the findings"):
        tag_results(results)


def _drop_repeated_php(results: list[ScanResult]) -> None:
    """php / code and crypto / php both run the credential rules, so that each is complete when it runs alone. In a
    full scan a finding or note that both have stays in php / code only."""
    code = [r for r in results if (r.language, r.framework) == ("php", "code")]
    noted = {n for r in code for n in r.notes}
    seen = {(f.check_id, f.file, f.line) for r in code
            for f in r.findings if f.check_id.startswith("SECRET-")}
    tls = {(f.file, f.line): f.confidence for r in code for f in r.findings if f.check_id == "PHP-012"}
    for r in results:
        if (r.language, r.framework) == ("crypto", "php"):
            r.findings = [f for f in r.findings if (f.check_id, f.file, f.line) not in seen
                          # a certain one is not given up for one that is for review
                          and not (f.check_id == "PHP-012" and (f.file, f.line) in tls
                                   and (tls[f.file, f.line] is None or f.confidence is not None))]
            r.notes = [n for n in r.notes if n not in noted]


def _drop_repeated_java_secrets(results: list[ScanResult]) -> None:
    """crypto / java runs the credential line rules over Java files of projects that use JCA. A SECRET-* finding is
    left out only where a JAVA-* finding on the same line says it covers it: the same secret, at least as strong."""
    covered = {(f.file.replace("\\", "/"), f.line, check_id) for r in results if r.language == "java"
               for f in r.findings for check_id in getattr(f, "covers", ())}
    for r in results:
        if (r.language, r.framework) == ("crypto", "java"):
            r.findings = [f for f in r.findings
                          if (f.file.replace("\\", "/"), f.line, f.check_id) not in covered]


def _drop_repeated_ruby_keys(results: list[ScanResult]) -> None:
    """A committed Rails key is also a key file for infra / repo_files: it stays in the Ruby result only."""
    seen = {(f.file, f.line) for r in results if r.language == "ruby"
            for f in r.findings if f.check_id == "RB-SEC-001"}
    for r in results:
        if (r.language, r.framework) == ("infra", "repo_files"):
            r.findings = [f for f in r.findings if f.check_id != "REPO-002" or (f.file.replace("\\", "/"), f.line) not in seen]


def _report_not_analysed(results: list[ScanResult], target_path: Path, language_name: str,
                         framework: str | None = None) -> None:
    """Put the skip in the results: the console line alone leaves every report file empty."""
    result = not_analysed(target_path, language_name, framework)
    if result is not None:
        results.append(result)


def _report_without_failed(results: list[ScanResult], start: int, frameworks: list[str], run) -> None:
    """A SQL dialect leaves out a hit that another dialect reports. When that other one failed, the hit would be
    in no report: the rest report again without it as a partner."""
    reporting = list(frameworks)
    while True:
        failed = {r.framework for r in results[start:] if r.failed}
        if not failed.intersection(reporting):
            return
        reporting = [fw for fw in reporting if fw not in failed]
        set_reporting(reporting)
        for i in range(start, len(results)):
            if results[i].framework in reporting and not results[i].failed and get_analyzer("sql", results[i].framework):
                again: list[ScanResult] = []
                run(results[i].framework, again)
                if again[0].failed:
                    results.append(again[0])   # the first answer stays
                else:
                    results[i] = again[0]


def _run_frameworks(target_path: Path, language_name: str, frameworks: list[str], results: list[ScanResult],
                    allow_degraded: bool = False, prepared: bool = False, forced: bool = False) -> bool:
    """Run the analyzers of one language. Returns True when the shared .NET model is
    prepared (here or by an earlier call), so the caller does not prepare it again."""
    if not frameworks:
        print(f"[{language_name}] language detected but no known framework matched -- skipping deep-dive")
        with part(results, language_name, "unsupported", "reporting code that was not analysed",
                  f"any of the {language_name} code"):
            _report_not_analysed(results, target_path, language_name)
        return False

    # A language whose detector adds results that have no routes: with only those, its code was still not analysed.
    module = LANGUAGE_MODULES.get(language_name)
    route_less = getattr(getattr(module, "detector", None), "ROUTELESS", ())
    if not forced and set(frameworks) <= set(route_less):
        with part(results, language_name, "unsupported", "reporting code that was not analysed",
                  f"any of the {language_name} code"):
            _report_not_analysed(results, target_path, language_name)

    start = len(results)
    ready = False

    with part(results, language_name, "all frameworks", "preparing the model", f"any of the {language_name} code"):
        if language_name in _DOTNET_PACKAGES and not prepared:
            # Fail fast (PreflightError -> CLI exit 2) before any analyzer runs.
            project.prepare(target_path, allow_degraded)
            prepared = True
        if language_name in _DOTNET_PACKAGES:
            # The analyzers route work to a framework that actually runs (see languages/dotnet/analyzers).
            project.get_model(target_path).cache.setdefault("running", {})[language_name] = list(frameworks)

        if language_name == "go":
            # Same fail-fast contract: PreflightError -> CLI exit 2.
            go_model.prepare(target_path, allow_degraded).cache["enumerated"] = [
                fw for fw in frameworks if fw != "config" and get_analyzer(language_name, fw) is not None]

        if language_name == "javascript" and any(get_analyzer(language_name, fw) for fw in frameworks):
            # Same contract: JsPreflightError -> CLI exit 2.
            jsproject.prepare(target_path, allow_degraded)

        if language_name == "sql":
            set_reporting(frameworks)   # the dialects that report: a hit is merged only with these
        ready = True
    if not ready:
        return prepared and language_name in _DOTNET_PACKAGES

    def run(framework: str, out: list[ScanResult]) -> None:
        with part(out, language_name, framework, "running the analyzer",
                  f"the {language_name} code with the {framework} rules"):
            analyzer_cls = get_analyzer(language_name, framework)
            if analyzer_cls is None:
                print(f"[{language_name}/{framework}] detected but no analyzer registered yet")
                _report_not_analysed(out, target_path, language_name, framework)
                return

            analyzer = analyzer_cls(target_path)
            analyzer.peer_frameworks = list(frameworks)
            out.append(expect(analyzer.analyze(), ScanResult))

    if language_name == "javascript" and not forced and any(get_analyzer(language_name, fw) for fw in frameworks):
        # No manifest has to name a framework: a NestJS app may bring its own express().
        with part(results, language_name, "all frameworks", "looking for frameworks that no manifest names",
                  "the routes of frameworks other than " + ", ".join(frameworks)):
            frameworks = sorted(set(frameworks) | js_analyzers.frameworks_with_routes(target_path, frameworks))

    # Analyzers that share one engine per scan (Ruby) learn here which of them
    # run, so project-level gaps and findings are reported exactly once.
    for framework in frameworks:
        begin = getattr(get_analyzer(language_name, framework), "begin_scan", None)
        if begin is not None:
            begin(target_path, frameworks)
            break

    for framework in frameworks:
        run(framework, results)
    if language_name == "sql":
        _report_without_failed(results, start, frameworks, run)

    module = LANGUAGE_MODULES.get(language_name)
    if module is not None and hasattr(module, "postprocess"):
        with part(results, language_name, "all frameworks", "postprocess",
                  "the pass across the analyzers' results (merging, adding routes and notes)"):
            done = copies([r for r in results[start:] if not r.failed])
            results[start:] = expect(module.postprocess(done), list, ScanResult) + [r for r in results[start:] if r.failed]
    return prepared and language_name in _DOTNET_PACKAGES
