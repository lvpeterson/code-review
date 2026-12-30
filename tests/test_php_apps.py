"""The PHP sample apps of Part 2, whole, through main.py: what each must give, that the three reports say the same, that
hostile input ends, and that the order of the files changes nothing.

A level is the severity, with REVIEW after it when a person has to decide."""
from __future__ import annotations

import html
import json
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

import main as cli
from checks.php import files as php_files
from core.html_report import render_html
from core.models import Route, ScanResult
from enumerator import enumerate_target
from test_php_credentials import HOSTILE

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures" / "php"
BAD, TWIN = "plain_app", "plain_app_fixed"
APPS = (BAD, TWIN, "mixed_html", "broken")
_SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "none"}

# every rule of this part, and one of the credential rules and the coverage finding of Part 1
PART_2 = frozenset({
    "AUTH-001", "PHP-AUTHZ-004", "PHP-XSS-001", "PHP-XSS-002", "SQLI-001", "CMD-001", "PHP-INJ-001", "PHP-INJ-002",
    "PHP-INJ-003", "PHP-INJ-004", "PHP-INJ-005", "PATH-001", "PHP-UPL-001", "DESER-001", "SSRF-001", "XML-001",
    "REDIRECT-001", "SORT-001", "PHP-CMP-001", "PHP-LOG-001", "PHP-RES-002", "PHP-CONSUME-001",
})

EXPECTED = {
    BAD: [
        ("LANG-COV-001", "composer.json", 1, "medium REVIEW"),
        ("SECRET-005", "config.php", 5, "medium REVIEW"),
        ("SSRF-001", "includes/api_client.php", 4, "high"),
        ("CMD-001", "includes/tools.php", 4, "high"),
        ("PHP-INJ-001", "includes/tools.php", 9, "high"),
        ("AUTH-001", "public/admin/index.php", 1, "medium REVIEW"),
        ("PHP-AUTHZ-004", "public/admin/index.php", 4, "high"),
        ("AUTH-001", "public/admin/tools.php", 1, "medium REVIEW"),
        ("PHP-INJ-003", "public/admin/tools.php", 13, "high"),
        ("SORT-001", "public/admin/tools.php", 17, "medium"),
        ("PHP-INJ-005", "public/admin/tools.php", 21, "high"),
        ("PHP-XSS-001", "public/admin/tools.php", 22, "high"),
        ("XML-001", "public/admin/tools.php", 26, "medium REVIEW"),       # the text of an upload is not followed
        ("PHP-INJ-004", "public/admin/tools.php", 30, "high"),
        ("PHP-INJ-002", "public/admin/tools.php", 33, "high"),
        ("AUTH-001", "public/api/stock.php", 1, "medium REVIEW"),
        ("PHP-CONSUME-001", "public/api/stock.php", 9, "medium"),
        ("AUTH-001", "public/download.php", 1, "medium REVIEW"),
        ("PATH-001", "public/download.php", 8, "high"),
        ("AUTH-001", "public/index.php", 1, "low REVIEW"),
        ("DESER-001", "public/index.php", 7, "high"),
        ("SQLI-001", "public/index.php", 10, "high"),
        ("PHP-XSS-001", "public/index.php", 17, "low REVIEW"),            # a name from the database, printed raw
        ("AUTH-001", "public/login.php", 1, "low REVIEW"),
        ("SQLI-001", "public/login.php", 9, "high"),
        ("REDIRECT-001", "public/login.php", 15, "medium"),
        ("PHP-LOG-001", "public/login.php", 18, "medium"),
        ("PHP-XSS-001", "public/login.php", 25, "high"),
        ("AUTH-001", "public/product.php", 1, "low REVIEW"),
        ("SQLI-001", "public/product.php", 5, "high"),
        ("PHP-XSS-002", "public/product.php", 14, "medium"),
        ("PHP-XSS-002", "public/product.php", 16, "low REVIEW"),
        ("AUTH-001", "public/reset.php", 1, "medium REVIEW"),
        ("PHP-CMP-001", "public/reset.php", 7, "high"),
        ("SQLI-001", "public/reset.php", 9, "medium REVIEW"),             # a password hash in the text
        ("AUTH-001", "public/search.php", 1, "low REVIEW"),
        ("SQLI-001", "public/search.php", 6, "high"),
        ("PHP-XSS-001", "public/search.php", 11, "high"),
        ("PHP-RES-002", "public/search.php", 13, "medium"),
        ("AUTH-001", "public/upload.php", 1, "medium REVIEW"),
        ("PHP-UPL-001", "public/upload.php", 11, "medium"),
        ("PHP-XSS-001", "templates/header.php", 5, "high"),
    ],
    # The same site written correctly. Every line here but the first is a REVIEW item, with why it is one.
    TWIN: [
        ("LANG-COV-001", "composer.json", 1, "medium REVIEW"),            # what was not checked
        # the width is cast and then clamped with max() and min(), which are not on the list
        ("CMD-001", "includes/tools.php", 5, "medium REVIEW"),
        # ldap_escape() is not on the list of safe forms
        ("PHP-INJ-003", "public/admin/tools.php", 15, "medium REVIEW"),
        # in_array() with a fallback instead of leaving
        ("SORT-001", "public/admin/tools.php", 19, "low REVIEW"),
        # what a Twig template file prints is not read
        ("PHP-XSS-001", "public/admin/tools.php", 23, "low REVIEW"),
        # basename() and a test of the extension, not the listed form with a constant extension
        ("PATH-001", "public/download.php", 14, "medium REVIEW"),
        # the page that logs in is open by its nature; it tests a password, so it is "unknown"
        ("AUTH-001", "public/login.php", 1, "low REVIEW"),
        # a public page: it leaves when there is no such product, which may be a check
        ("AUTH-001", "public/product.php", 1, "low REVIEW"),
        # in_array() with a fallback instead of leaving
        ("PHP-XSS-002", "public/product.php", 24, "low REVIEW"),
        # the password reset is open by its nature; it compares a token
        ("AUTH-001", "public/reset.php", 1, "medium REVIEW"),
        # a public page that searches by what the client names
        ("AUTH-001", "public/search.php", 1, "low REVIEW"),
        # preg_quote() is listed, but the include of the header in between makes the pattern unknown
        ("PHP-RES-002", "public/search.php", 17, "low REVIEW"),
        # the extension is checked with in_array() in the condition around the move, not by leaving
        ("PHP-UPL-001", "public/upload.php", 14, "low REVIEW"),
    ],
    "mixed_html": [
        ("LANG-COV-001", "list.phtml", 1, "medium REVIEW"),
        ("AUTH-001", "list.phtml", 1, "low REVIEW"),
        ("PHP-XSS-001", "list.phtml", 5, "high"),
        ("PHP-XSS-002", "list.phtml", 19, "medium"),
        ("AUTH-001", "mail.php", 1, "low REVIEW"),
        ("PHP-XSS-001", "mail.php", 5, "high"),                           # a heredoc is one echo: its first line
        ("PHP-XSS-002", "mail.php", 5, "low REVIEW"),
        ("AUTH-001", "scripts.php", 1, "low REVIEW"),
        ("PHP-XSS-001", "scripts.php", 9, "high"),
        ("PHP-XSS-002", "scripts.php", 16, "low REVIEW"),
        ("AUTH-001", "short.php", 1, "low REVIEW"),
        ("PHP-XSS-001", "short.php", 2, "high"),
        ("PHP-XSS-002", "short.php", 5, "medium"),
    ],
    # not found, and only named by the note on unread code: the UPDATE of half_file.php (the line patterns do not see a
    # variable inside a string); utf16.php has a finding of its own
    "broken": [
        ("LANG-COV-001", "bom_crlf.php", 1, "medium REVIEW"),
        ("AUTH-001", "bom_crlf.php", 1, "low REVIEW"),
        ("SQLI-001", "bom_crlf.php", 3, "high"),
        ("AUTH-001", "half_file.php", 1, "low REVIEW"),
        ("AUTH-001", "latin1.php", 1, "low REVIEW"),
        ("PHP-XSS-001", "latin1.php", 4, "high"),
        ("AUTH-001", "open_comment.php", 1, "low REVIEW"),
        ("AUTH-001", "open_string.php", 1, "low REVIEW"),
        ("SQLI-001", "php4_old.php", 16, "medium REVIEW"),
        ("SQLI-001", "php4_old.php", 18, "high"),
        ("PHP-XSS-001", "php4_old.php", 19, "high"),
        ("AUTH-001", "syntax_error.php", 1, "low REVIEW"),
        ("SQLI-001", "syntax_error.php", 5, "high"),
        ("SQLI-001", "syntax_error.php", 11, "medium REVIEW"),            # in the unread function, by its line
        ("PHP-XSS-001", "syntax_error.php", 14, "high"),
        ("SCAN-READ-001", "utf16.php", 1, "medium REVIEW"),
    ],
}


def _level(severity: str, confidence) -> str:
    return f"{severity} REVIEW" if confidence == "REVIEW" else severity


def _run(target: Path, out: Path) -> int:
    argv = sys.argv
    sys.argv = ["main.py", str(target), "--json", str(out / "r.json"), "--html", str(out / "r.html"),
                "--sarif", str(out / "r.sarif")]
    try:
        return cli.main()
    finally:
        sys.argv = argv


@pytest.fixture(scope="module")
def reports(tmp_path_factory):
    out = {}
    for app in APPS:
        folder = tmp_path_factory.mktemp(app)
        assert _run(FIXTURES / app, folder) == 0
        out[app] = (json.loads((folder / "r.json").read_text(encoding="utf-8")),
                    (folder / "r.html").read_text(encoding="utf-8"),
                    json.loads((folder / "r.sarif").read_text(encoding="utf-8")))
    return out


def _findings(payload) -> list:
    return [f for result in payload for f in result["findings"]]


@pytest.mark.parametrize("app", APPS)
def test_findings(reports, app):
    got = sorted((f["check_id"], f["file"], f["line"], _level(f["severity"], f["confidence"]))
                 for f in _findings(reports[app][0]))
    assert got == sorted(EXPECTED[app])


def test_the_bad_app_has_every_rule_of_this_part():
    assert PART_2 | {"SECRET-005", "LANG-COV-001"} == {row[0] for row in EXPECTED[BAD]}


def test_the_correct_app_has_nothing_certain():
    assert all(row[3].endswith("REVIEW") for row in EXPECTED[TWIN])


def test_logins(reports):
    def states(app):
        return {route["path"]: route["meta"]["auth_state"]
                for result in reports[app][0] for route in result["routes"]}

    assert states(TWIN) == {
        "/admin/index.php": "protected", "/admin/tools.php": "protected", "/api/stock.php": "protected",
        "/download.php": "protected", "/index.php": "protected", "/upload.php": "protected",
        "/login.php": "unknown", "/product.php": "unknown", "/reset.php": "unknown",
        "/logout.php": "unprotected", "/search.php": "unprotected"}
    # extract($_POST) in one page may write any key of the session, so the bad app proves no login at all
    assert "protected" not in states(BAD).values()


@pytest.mark.parametrize("app", APPS)
def test_sarif_agrees_with_json(reports, app):
    payload, _, sarif = reports[app]
    want = sorted((f["check_id"], f["file"].replace("\\", "/"), max(f["line"], 1), _SARIF_LEVEL[f["severity"]],
                   f["confidence"] or "") for f in _findings(payload))
    got = []
    for r in sarif["runs"][0]["results"]:
        where = r["locations"][0]["physicalLocation"]
        got.append((r["ruleId"], where["artifactLocation"]["uri"], where["region"]["startLine"], r["level"],
                    r.get("properties", {}).get("confidence", "")))
    assert sorted(got) == want


def _standalone(page: str) -> list:
    """(rule, file, line, level) of each finding the HTML report shows with its place."""
    out = []
    # the OWASP tab, the last one, shows each finding a second time
    for block in page.partition('id="tab-panel-owasp"')[0].split('<div class="finding sev-')[1:]:
        head = block.partition('<p class="finding-title">')[0]
        place = re.search(r'class="ide-link finding-loc" href="[^"]*">([^<]*):(\d+) &rarr;', head)
        if place:
            rule = re.search(r'<span class="finding-tag">([^<]*)</span>', head)[1]
            out.append((rule, html.unescape(place[1]).replace("\\", "/"), int(place[2]),
                        _level(block.partition('"')[0], "REVIEW" if 'class="finding-confidence"' in head else None)))
    return out


def _login_rows(page: str) -> list:
    """(title or status, severity, file, line) of each row of the table of pages."""
    out = []
    for block in page.split('<tr class="auth-row sev-')[1:]:
        row = block.partition("</tr>")[0]
        status = re.search(r'<td class="auth-status sev-[^"]*">(.*?)</td>', row, re.S)[1]
        file, line = re.search(r'class="ide-link" href="[^"]*">([^<]*):(\d+) &rarr;', row).groups()
        out.append((html.unescape(status), row.partition('"')[0], html.unescape(file).replace("\\", "/"), int(line)))
    return out


@pytest.mark.parametrize("app", APPS)
def test_html_agrees_with_json(reports, app):
    payload, page, _ = reports[app]
    findings = _findings(payload)
    want = sorted((f["check_id"], f["file"].replace("\\", "/"), f["line"], _level(f["severity"], f["confidence"]))
                  for f in findings if f["check_id"] != "AUTH-001")
    assert sorted(_standalone(page)) == want
    # AUTH-001 is a row of the table of pages: with the severity, and as its status the title or what is not known
    rows = {(file, line): (status, severity) for status, severity, file, line in _login_rows(page)}
    for f in findings:
        if f["check_id"] == "AUTH-001":
            status, severity = rows[f["file"].replace("\\", "/"), f["line"]]
            assert severity == f["severity"]
            assert status == f["title"] or status.startswith("unresolved: ") and status.endswith("(REVIEW)")


def test_an_open_php_page_is_not_called_allowlisted(reports):
    page = reports[TWIN][1]
    open_rows = [status for status, *_ in _login_rows(page) if status.startswith("unprotected")]
    assert open_rows == ["unprotected (public page, listed without a login finding)"]      # logout.php
    assert "allowlisted?" not in page


@pytest.mark.parametrize("language, label", [
    ("php", "unprotected (public page, listed without a login finding)"),
    ("python", "unprotected (no finding linked -- allowlisted?)"),
])
def test_the_label_of_an_open_route_without_a_finding(tmp_path, language, label):
    route = Route(path="/x", methods=["GET"], handler_name="x", file="x", line=1, meta={"auth_state": "unprotected"})
    page = render_html([ScanResult(language=language, framework="code", routes=[route])], tmp_path)
    assert [row[0] for row in _login_rows(page)] == [label]


def _everything(target: Path) -> tuple:
    results = enumerate_target(target)
    # LANG-COV-001 is about the project: its file is only the first one of the list, so it is left out here
    return (sorted((f.check_id, "" if f.check_id == "LANG-COV-001" else f.file, f.line, f.severity,
                    f.confidence or "", f.title, f.description)
                   for r in results for f in r.findings),
            sorted((route.path, route.meta["auth_state"]) for r in results for route in r.routes))


@pytest.mark.parametrize("app", APPS)
def test_the_order_of_the_files_changes_nothing(monkeypatch, app):
    forward = _everything(FIXTURES / app)
    collect = php_files.collect

    def backward(root):
        found = collect(root)
        for name in ("sources", "env", "composer", "skipped"):
            getattr(found, name).reverse()
        return found

    monkeypatch.setattr(php_files, "collect", backward)
    assert _everything(FIXTURES / app) == forward


# ------------------------------------------------------------ hostile input, through main.py

# the long words and lines of Part 1
LINES = {f"{name.replace(' ', '_')}.php": "<?php\n" + text + "\n" for name, text in HOSTILE.items()}
# the inputs of the parser (Part 2, Task 1) and of the design: deep, long, broken
GRAMMAR = {
    "parentheses.php": "<?php $x = " + "(" * 5_000 + "1" + ")" * 5_000 + ";",
    "array.php": "<?php $x = [" + "1," * 100_000 + "];",
    "elseif.php": "<?php if (1) {}" + " elseif (1) {}" * 10_000,
    "branches.php": "<?php function f($a) {" + " if ($a) { $a = $a . 'x'; }" * 10_000 + " return $a; } f($_GET['a']);",
    "nesting.php": "<?php " + '"{$' * 60_000,
    "closures.php": "<?php " + "$f = function () {" * 20_000 + "};" * 20_000,
    "scripts.php": "<script " * 100_000 + "\n<?php f();",
    "comments.php": "<?php\n" + "<?php /*" * 40_000,
    "broken.php": "<?php\n" + "$ ; " * 30_000,
    "binary.php": "<?php \x00\x01\x02" + "\x00{" * 5_000,
    "joins.php": "<?php require " + "__DIR__ . " * 3_000 + "'x';",
    "cycles.php": "<?php class A extends B {} class B extends A {} $a = new A; $a->m(); include 'cycles.php';",
}


@pytest.mark.parametrize("files", [LINES, GRAMMAR], ids=["lines", "grammar"])
def test_hostile_input_ends_without_a_crash(tmp_path, files):
    target = tmp_path / "app"
    target.mkdir()
    for name, text in files.items():
        (target / name).write_text(text, encoding="utf-8")
    # its own process: a crash of the interpreter must not take the tests with it
    done = subprocess.run(
        [sys.executable, str(ROOT / "main.py"), str(target), "--json", str(tmp_path / "r.json"),
         "--html", str(tmp_path / "r.html"), "--sarif", str(tmp_path / "r.sarif")],
        capture_output=True, timeout=600)
    assert done.returncode == 0, done.stderr[-2000:]
    payload = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert any(f["check_id"] == "LANG-COV-001" for f in _findings(payload))


def test_closures_inside_closures_are_not_walked_once_for_each(tmp_path):
    (tmp_path / "a.php").write_text("<?php " + "$f = function () {" * 3_000 + "};" * 3_000, encoding="utf-8")
    started = time.monotonic()
    enumerate_target(tmp_path)
    assert time.monotonic() - started < 30      # 3 seconds; 70 when each function walked all that is inside it
