"""The taint rules end to end: one Boot app with a flow of each family through a service and a DAO or
helper, its fixed twin, the scan note that names what is not followed, and the README counts."""
import time
from pathlib import Path

import pytest

import owasp_inventory as inv
from checks.javaengine import project, rules_taint
from core.owasp_web import RULES
from tests import test_java_taint_corpus as corpus
from tests.test_java_plan2_e2e import ALL, FIX

TAINT_RULES = corpus.TAINT_RULES
README = Path(__file__).resolve().parent.parent / "README.md"


def scan(name):
    project.clear_cache()
    return [c(FIX / name).analyze() for c in ALL]


def taint_findings(results):
    return [f for r in results for f in r.findings if f.check_id in TAINT_RULES]


def at(app, file, marker):
    """(file, line) of the fixture line carrying `// sink: <marker>`, or of the text itself."""
    rel = f"src/main/{file}"
    lines = (FIX / app / rel).read_text(encoding="utf-8").splitlines()
    found = [i for i, line in enumerate(lines, 1) if marker in line]
    assert len(found) == 1, (rel, marker, found)
    return rel, found[0]


def java(app, name, marker):
    return at(app, f"java/com/example/{name}.java", f"// sink: {marker}")


def test_taint_app_reports_each_family_once():
    found = taint_findings(scan("taint_app"))
    mapper_call = at("taint_app", "java/com/example/ProductService.java", "mapper.byOwner(owner)")
    want = {
        ("JAVA-INJ-001", *java("taint_app", "ProductDao", "sql")): "/products",
        ("JAVA-INJ-001", *mapper_call): "/products/search",
        ("JAVA-INJ-003", *java("taint_app", "CommandRunner", "cmd")): "/tools/ping",
        ("JAVA-PATH-001", *java("taint_app", "FileStore", "path")): "/files",
        ("JAVA-PATH-001", *java("taint_app", "FileStore", "zip")): "/files/import",
        ("JAVA-SSRF-001", *java("taint_app", "RemoteClient", "ssrf")): "/remote",
    }
    assert sorted((f.check_id, f.file, f.line) for f in found) == sorted(want)
    for f in found:
        assert f.confidence is None, (f.check_id, f.line, f.description)
        assert f.route is not None and f.route.path == want[(f.check_id, f.file, f.line)], (f.check_id, f.line)


def test_fixed_app_is_silent_for_all_four():
    found = taint_findings(scan("taint_app_fixed"))
    # The one thing left: the request fills the path of a configured base URL, which is REVIEW.
    assert [(f.check_id, f.file, f.line, f.confidence) for f in found] == [
        ("JAVA-SSRF-001", *java("taint_app_fixed", "RemoteClient", "configured"), "REVIEW")]
    assert "the host comes from configuration" in found[0].description


def test_all_corpus_families_strict():
    assert corpus.STRICT and all(corpus.STRICT.values())


@pytest.mark.parametrize("app", ["taint_app", "taint_app_fixed"])
def test_scan_time_under_budget(app):
    start = time.monotonic()
    scan(app)
    assert time.monotonic() - start < 20


def test_limits_note_is_present_and_stable():
    for app in ("taint_app", "taint_app_fixed", "servlet_app"):
        first, second = ([n for r in scan(app) for n in r.notes if n == rules_taint.LIMITS_NOTE]
                         for _ in range(2))
        assert first == second == [rules_taint.LIMITS_NOTE], app
    for name in ("second-order", "URI", "ORDER BY", "@Builder",
                 "exception messages (from library calls or helpers) are not followed into sinks", "statically imported",
                 "Supplier", "c = b; c.host(q)", "Files existence", "reflection"):
        assert name in rules_taint.LIMITS_NOTE, name


def test_every_scan_says_a_certain_finding_may_be_blocked_by_the_apps_own_filter():
    note, = {n for r in scan("taint_app") for n in r.notes if n == rules_taint.LIMITS_NOTE}
    assert note.startswith("A certain injection finding may still be blocked by the app's own filter or check: "
                           "the scanner recognises only some of those (they give REVIEW)")


def test_readme_counts_the_injection_rules():
    java_row = next(row for row in inv.coverage_rows(RULES) if row.startswith("| java |"))
    assert java_row in README.read_text(encoding="utf-8")
    for rule in TAINT_RULES:
        assert "java" in inv._family_map()[rule], rule
