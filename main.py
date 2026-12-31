"""CLI entry point for the appsec code review skeleton.

Usage:
    python main.py <target_path>
    python main.py <target_path> --json out.json
    python main.py <target_path> --html report.html
    python main.py <target_path> --sarif report.sarif
    python main.py <target_path> --language python --framework flask
    python main.py <target_path> --allow-path "/health" --allow-path "/api/public/*"
    python main.py <target_path> --fail-on medium   # exit 1 if any medium+ finding exists (CI use)
    python main.py <target_path> --allow-degraded   # continue without the Roslyn (.NET Framework) or TypeScript (JS/TS) helper
    python main.py <target_path> --sca              # + osv-scanner dependency CVEs (needs osv-scanner on PATH)

Exit 3 means part of the scan failed and the reports are incomplete (see README.md).
"""
from __future__ import annotations

import argparse
import sys
import traceback
from pathlib import Path

from checks.dnl.helper import PreflightError
from checks.jsengine.helper import JsPreflightError
from core.allowlist import apply_allowlist
from core.failures import expect, noted_failure, part
from core.html_report import write_html
from core.links import refusal, target_links
from core.models import ScanResult
from core.owasp_web import tag_results
from core.registry import all_registered
from core.report import meets_or_exceeds, print_console, worst_severity, write_json
from core.sarif_report import write_sarif
from enumerator import LANGUAGE_MODULES, enumerate_target


def main() -> int:
    parser = argparse.ArgumentParser(description="Baseline appsec code review scaffold")
    parser.add_argument("target", type=Path, help="Path to the codebase to analyze")
    parser.add_argument("--json", type=Path, default=None, help="Write results as JSON to this path")
    parser.add_argument("--html", type=Path, default=None, help="Write an interactive HTML report to this path")
    parser.add_argument(
        "--sarif", type=Path, default=None,
        help="Write results as a SARIF 2.1.0 report to this path -- for GitHub Code "
        "Scanning upload, VS Code's SARIF Viewer extension, or other SARIF-aware tools",
    )
    parser.add_argument("--language", default=None, help="Skip detection, force this language (e.g. python)")
    parser.add_argument("--framework", default=None, help="Skip detection, force this framework (e.g. flask)")
    parser.add_argument(
        "--allow-path",
        action="append",
        default=None,
        metavar="GLOB",
        help="Glob pattern (repeatable) for routes that are intentionally public -- "
        "suppresses AUTH-001 findings on matching routes, e.g. --allow-path '/health'",
    )
    parser.add_argument(
        "--fail-on",
        choices=["high", "medium", "low", "info"],
        default=None,
        help="Exit 1 if any finding at or above this severity exists (for CI use)",
    )
    parser.add_argument(
        "--sca", action="store_true",
        help="Also run osv-scanner (must be on PATH) for known-vulnerable dependencies. Sends package "
        "names/versions to api.osv.dev unless --sca-offline is given",
    )
    parser.add_argument("--sca-offline", action="store_true",
                        help="With --sca: download the OSV databases and match locally")
    parser.add_argument(
        "--allow-degraded", action="store_true",
        help="Proceed without the Roslyn helper (.NET Framework) or the TypeScript helper "
        "(JavaScript/TypeScript): code is parsed with tree-sitter and findings may be incomplete "
        "(REVIEW); without this flag a missing helper exits 2 with install steps",
    )
    args = parser.parse_args()

    if args.language and args.language not in LANGUAGE_MODULES:
        print(f"error: unknown --language '{args.language}'. Known: {', '.join(LANGUAGE_MODULES)}", file=sys.stderr)
        return 2
    # Without --language the option is not used, but a name that no language knows is still a typo.
    known = sorted({name for language, name in all_registered() if args.language in (None, "", language)})
    if args.framework and args.framework not in known:
        print(f"error: unknown --framework '{args.framework}'. Known: {', '.join(known)}", file=sys.stderr)
        return 2

    # Before exists(): that alone would open what a link points at.
    links = target_links(args.target)
    if links:
        print(refusal(links), file=sys.stderr)
        return 2

    if not args.target.exists():
        print(f"error: target path does not exist: {args.target}", file=sys.stderr)
        return 1

    target_path = args.target.resolve()
    try:
        results = enumerate_target(
            target_path,
            force_language=args.language,
            force_framework=args.framework,
            allow_degraded=args.allow_degraded,
        )
    except (PreflightError, JsPreflightError) as ex:
        print(ex, file=sys.stderr)
        return 2

    if args.sca or args.sca_offline:
        with part(results, "infra", "dependencies", "the --sca dependency check",
                  "dependencies for known vulnerabilities"):
            from checks import sca
            found = expect(sca.run(target_path, offline=args.sca_offline), ScanResult)
            # checks/sca.py answers a missing program with a note only (tests/test_scan_failure_more.py pins it).
            # Only the start of the note and no findings: other notes quote folder names of the scanned project.
            if not found.findings and any(note.startswith("--sca requested but osv-scanner isn't on PATH")
                                          for note in found.notes):
                missing = noted_failure("infra", "dependencies", "the --sca dependency check",
                                        "dependencies for known vulnerabilities (osv-scanner was not found)")
                missing.notes = found.notes + missing.notes
                found = missing
            results.append(found)
        with part(results, "scanner", "OWASP tagging", "adding OWASP categories to findings",
                  "the OWASP categories of the findings"):
            tag_results(results)  # the SCA findings arrive after enumerate_target tagged the rest

    if args.allow_path:
        apply_allowlist(results, args.allow_path)

    unwritten = []
    for name, path, write in (
            ("console", None, lambda: print_console(results)),
            ("JSON", args.json, lambda: write_json(results, args.json)),
            ("HTML", args.html, lambda: write_html(results, target_path, args.html)),
            ("SARIF", args.sarif, lambda: write_sarif(results, args.sarif))):
        if name != "console" and not path:
            continue
        try:   # each on its own: one that fails must not keep the next from being written
            write()
        except MemoryError:
            raise
        except Exception:
            traceback.print_exc(file=sys.stderr)
            unwritten.append("the console report is incomplete" if path is None else
                             f"the {name} report was not written; the file at {path} is missing or incomplete "
                             "(a file already there can be from an earlier run)")
        else:
            if path:   # the report is written: a path the console cannot show is not a failed report
                encoding = sys.stdout.encoding or "utf-8"
                line = f"\nwrote {name} report to {path}"
                print(line.encode(encoding, "backslashreplace").decode(encoding))

    # A degraded run can look clean on the console; repeat the reason last so it is not missed.
    degraded = list(dict.fromkeys(r.degraded for r in results if r.degraded))
    for reason in degraded:
        print(f"DEGRADED: {reason}", file=sys.stderr)

    for line in unwritten:
        print(f"REPORT FAILED: {line}", file=sys.stderr)

    failed = sum(1 for r in results if r.failed)
    if args.fail_on:
        worst = worst_severity(results)
        if worst and meets_or_exceeds(worst, args.fail_on):
            print(f"\nfail-on threshold '{args.fail_on}' met (worst finding: {worst})", file=sys.stderr)
            if not failed and not unwritten:
                return 1

    if failed:
        print(f"SCAN INCOMPLETE: {failed} part(s) of the scan failed; see SCAN-FAIL-001 in the report",
              file=sys.stderr)
        return 3
    return 3 if unwritten else 0


if __name__ == "__main__":
    raise SystemExit(main())
