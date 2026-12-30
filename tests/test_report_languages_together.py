"""One HTML report with PHP, Ruby and .NET results keeps what each language says about logins and unfinished scans."""
import re

from checks.php import rules_taint
from core.html_report import render_html
from core.models import Finding, Route, ScanResult
from core.report import print_console
from languages.php.analyzers import PhpCodeAnalyzer

PAGES = {"a.php": "<?php\nrequire_login();\necho 'members';\n",
         "b.php": "<?php\necho 'public';\n",
         "c.php": "<?php\n" + "$a = $b . 'x';\n" * 100,
         "d.php": "<?php\n" + "$a = $b . 'x';\n" * 100}


def _route(path, state, why=None):
    auth = {"state": state, "source": "none", "reasons": ["why"], "notes": []}
    if why:
        auth["why_unknown"] = why
    return Route(path=path, methods=["GET"], handler_name="x", file="app/x", line=2, meta={"auth": auth})


def _results(root, monkeypatch):
    monkeypatch.setattr(rules_taint, "SCAN_STEPS", 300)     # the last pages are not followed any more
    for name, text in PAGES.items():
        (root / name).write_text(text, encoding="utf-8", newline="\n")
    php = PhpCodeAnalyzer(root).analyze()
    ruby = ScanResult("ruby", "rails", routes=[_route("/orders", "unknown", {
        "check_found": {"name": "check_user", "file": "app/a.rb", "line": 9},
        "causes": [{"key": "k", "text": "the check is called dynamically", "file": "app/a.rb", "line": 9}]})])
    bare, named = _route("/bare", "unprotected"), _route("/named", "unprotected")
    dotnet = ScanResult("dotnet", "aspnetcore", routes=[bare, named], findings=[
        Finding("DNL-AUTHZ-001", "high", "Unauthenticated action C.A", "d", "app/x", 2, route=named)])
    return [php, ruby, dotnet]


def _row(page, path):
    return next(r for r in re.findall(r'<tr class="auth-row.*?</tr>', page, re.S) if f'<td class="path">{path}</td>' in r)


def test_each_language_keeps_its_text_in_one_report(tmp_path, monkeypatch):
    page = render_html(_results(tmp_path, monkeypatch), tmp_path)
    banner = page.index("Degraded scan: ")
    assert "of the app&#x27;s own 4 PHP files" in page[banner:banner + 400]
    assert banner < page.index('<table class="auth-table">')

    assert "Login check seen: check_user (app/a.rb:9)" in _row(page, "/orders")
    assert "no authentication" in _row(page, "/bare")
    assert "Unauthenticated action C.A" in _row(page, "/named")

    unknown = _row(page, "/a.php")
    assert "unresolved: " in unknown and "require_login" in unknown and "(REVIEW)" in unknown
    assert "unprotected (public page, listed without a login finding)" in _row(page, "/b.php")
    assert "covered" not in "".join(_row(page, p) for p in ("/orders", "/bare", "/named", "/a.php", "/b.php"))

    # the summary above the table counts the routes of each language on its own
    notes = re.findall(r'<div class="group-note unknown-auth">(.*?)</div>', page, re.S)
    assert ["on 1 of 2 routes" in n for n in notes] == [True, False] and "on 1 of 1 route" in notes[1]


def test_the_console_says_the_same(tmp_path, monkeypatch, capsys):
    print_console(_results(tmp_path, monkeypatch))
    text = capsys.readouterr().out
    assert "DEGRADED: " in text and text.count("Login check not confirmed on") == 2
    assert "auth states: unprotected 2" in text
