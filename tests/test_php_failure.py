"""An error in one file, one function or one page of PHP costs only that part. It is named in a SCAN-FAIL-001 result
of its own, the scan ends with exit code 3, and nothing gets safer because of it."""
import pytest

from checks.php import coverage, credentials, flow, login_seen, parse, plain_login, rules_taint, rules_uses, session_writes
from checks.php import pages, project as php_project
from core import failures
from enumerator import enumerate_target
from tests.test_php_login import ADMIN, CHECK, DB, LOGIN
from tests.test_scan_failure import SECRET, boom, check_failed, scan

GET = "$_" + "GET"
QUERY = f"mysqli_query($c, 'SELECT ' . {GET}['a']);\n"
KEY = "$aws = 'AKIA" + "Z7XK2M4QWP9RT5LB';\n"
SITE = {"login.php": LOGIN, "db.php": DB, "admin.php": ADMIN, "bad.php": "<?php\n" + QUERY + KEY,
        "good.php": "<?php\n" + QUERY + KEY,
        "f.php": f"<?php\nfunction bad() {{ {QUERY.strip()} $BOOM = 1; }}\nfunction good() {{ {QUERY.strip()} }}\nbad();\n"}


@pytest.fixture(autouse=True)
def catching(monkeypatch):
    monkeypatch.setattr(failures, "RERAISE", False)


@pytest.fixture
def site(tmp_path):
    root = tmp_path / "site"
    root.mkdir()
    for rel, text in SITE.items():
        (root / rel).write_text(text, encoding="utf-8", newline="\n")
    return root


def fails_when(monkeypatch, owner, name, when, kind=RuntimeError):
    """Makes one function of the scanner fail for the arguments that `when` picks."""
    real = getattr(owner, name)

    def maybe(*args, **kwargs):
        if when(*args, **kwargs):
            raise kind(SECRET)
        return real(*args, **kwargs)
    monkeypatch.setattr(owner, name, maybe)


def parts(root):
    results = enumerate_target(root)
    code = next(r for r in results if (r.language, r.framework) == ("php", "code") and not r.failed)
    return code, [r.failed for r in results if r.failed and r.language == "php"]


def ids(result, file):
    return {f.check_id for f in result.findings if f.file == file}


def states(result):
    return {r.path: r.meta["auth_state"] for r in result.routes}


def test_nothing_fails_without_a_fault(site):
    code, failed = parts(site)
    assert failed == []
    assert states(code)["/admin.php"] == "protected"
    assert {"SQLI-001", "SECRET-001"} <= ids(code, "bad.php") and "SQLI-001" in ids(code, "f.php")


def test_every_report_and_the_exit_code_say_it(site, tmp_path, monkeypatch, capsys):
    fails_when(monkeypatch, credentials, "scan_php_text", lambda text, file: file == "bad.php")
    check_failed(*scan(site, tmp_path, monkeypatch, capsys), "bad.php")


def test_a_file_that_cannot_be_parsed(site, monkeypatch):
    fails_when(monkeypatch, php_project, "parse", lambda text: text == SITE["bad.php"])
    code, failed = parts(site)
    assert len(failed) == 1 and "bad.php" in failed[0]
    assert "SQLI-001" in ids(code, "good.php") and "SECRET-001" in ids(code, "bad.php")
    assert any("not read" in n and "bad.php" in n for n in code.notes)


@pytest.mark.parametrize("owner, name", [(php_project, "parse"), (php_project.Project, "_name_file")])
def test_a_lost_file_that_writes_the_login_leaves_no_page_protected(site, monkeypatch, owner, name):
    (site / "bad.php").write_text(f"<?php\nsession_start();\n$_SESSION['uid'] = {GET}['uid'];\n", encoding="utf-8")
    if name == "parse":
        fails_when(monkeypatch, owner, name, lambda text: "= $_" + "GET['uid']" in text)
    else:
        fails_when(monkeypatch, owner, name, lambda self, path, rel, text, tree: rel == "bad.php" and tree._from != -1)
    code, failed = parts(site)
    assert len(failed) == 1 and "bad.php" in failed[0]
    assert states(code)["/admin.php"] == "unknown"


def test_a_file_whose_names_cannot_be_read(site, monkeypatch):
    fails_when(monkeypatch, php_project.Project, "_name_file", lambda self, path, rel, text, tree: rel == "bad.php" and tree._from != -1)
    code, failed = parts(site)
    assert len(failed) == 1 and "bad.php" in failed[0]
    assert "SQLI-001" in ids(code, "good.php")


def test_no_model_at_all_still_gives_the_credentials(site, monkeypatch):
    monkeypatch.setattr(php_project.Project, "_globals_written", boom())
    code, failed = parts(site)
    assert len(failed) == 1 and code.routes == []
    assert "SECRET-001" in ids(code, "good.php") and "LANG-COV-001" in {f.check_id for f in code.findings}


def test_one_function_that_is_followed(site, monkeypatch):
    fails_when(monkeypatch, flow._Walker, "write", lambda self, key, value: key == "BOOM")
    code, failed = parts(site)
    assert len(failed) == 1 and "bad() (f.php:2)" in failed[0]
    lines = [f.line for f in code.findings if f.check_id == "SQLI-001" and f.file == "f.php"]
    assert lines == [2, 3]                      # what was found before the error stays
    assert "SQLI-001" in ids(code, "good.php")
    assert states(code)["/admin.php"] == "protected"


def test_one_function_of_the_other_rules(site, monkeypatch):
    (site / "good.php").write_text(f"<?php\nif ({GET}['token'] == $secret) {{ run(); }}\n", encoding="utf-8")
    (site / "bad.php").write_text(f"<?php\nif ({GET}['token'] == $secret) {{ run(); }}\n", encoding="utf-8")
    before = ids(parts(site)[0], "good.php")
    fails_when(monkeypatch, rules_uses._Scope, "comparisons", lambda self: self.file.rel == "bad.php")
    code, failed = parts(site)
    assert len(failed) == 1 and "bad.php" in failed[0]
    assert ids(code, "good.php") == before != ids(code, "bad.php")


def test_one_page_that_cannot_be_judged(site, monkeypatch):
    fails_when(monkeypatch, plain_login._Proof, "page", lambda self, file: file.rel == "bad.php")
    code, failed = parts(site)
    assert len(failed) == 1 and "bad.php" in failed[0]
    assert states(code)["/bad.php"] == "unknown" and states(code)["/admin.php"] == "protected"
    text = next(f.description for f in code.findings if f.check_id == "AUTH-001" and f.file == "bad.php")
    assert "failed" in text and "No login check found" not in text


def test_a_fault_in_every_page_ends_soon_and_none_is_protected(site, monkeypatch):
    for n in range(20):
        (site / f"p{n}.php").write_text(CHECK + "echo 'a';\n", encoding="utf-8")
    made = []
    real = session_writes.SessionWrites.__init__
    monkeypatch.setattr(session_writes.SessionWrites, "__init__", lambda self, *a: made.append(1) or real(self, *a))
    monkeypatch.setattr(session_writes.SessionWrites, "doubt", boom())
    code, failed = parts(site)
    assert "protected" not in states(code).values() and len(code.routes) > 20
    assert len(failed) == 1 and "more" in failed[0]
    assert len(made) < 8


def test_the_name_of_a_check(site, monkeypatch):
    (site / "x.php").write_text("<?php\nsession_start();\ninclude $x;\necho 'a';\n", encoding="utf-8")
    monkeypatch.setattr(login_seen.LoginSeen, "find", boom())
    code, failed = parts(site)
    assert len(failed) == 1 and "x.php" in failed[0]
    assert states(code)["/x.php"] == "unknown" and states(code)["/admin.php"] == "protected"
    assert not any("No login check found" in f.description for f in code.findings)


STEPS = {
    "taint": (rules_taint, "scan"), "uses": (rules_uses, "scan"), "credentials": (credentials, "scan"),
    "login": (plain_login, "judged"), "login findings": (plain_login, "findings"), "routes": (plain_login, "routes"),
    "redirects": (plain_login, "_ignored_checks"), "coverage": (coverage, "notes"), "merge": (rules_uses, "merged"),
}


@pytest.mark.parametrize("name", STEPS)
def test_a_whole_step(site, monkeypatch, name):
    owner, what = STEPS[name]
    monkeypatch.setattr(owner, what, boom())
    code, failed = parts(site)
    assert len(failed) == 1 and "RuntimeError" in failed[0] and SECRET not in failed[0]
    assert "LANG-COV-001" in {f.check_id for f in code.findings}
    kept = {f.check_id for f in code.findings} & {"SQLI-001", "SECRET-001", "AUTH-001"}
    assert len(kept) >= 2


def test_our_own_tests_still_see_a_crash(site, monkeypatch):
    monkeypatch.setattr(failures, "RERAISE", True)
    fails_when(monkeypatch, flow._Walker, "write", lambda self, key, value: key == "BOOM")
    with pytest.raises(RuntimeError):
        enumerate_target(site)


def test_running_out_of_memory_is_not_swallowed(site, monkeypatch):
    fails_when(monkeypatch, flow._Walker, "write", lambda self, key, value: key == "BOOM", MemoryError)
    with pytest.raises(MemoryError):
        enumerate_target(site)


BEFORE = {"included": {"p.php": "<?php\nrequire __DIR__ . '/setup.php';\n" + CHECK.removeprefix("<?php\n") + "echo 'a';\n"},
          "runs before each page": {".user.ini": "auto_prepend_file=setup.php\n", "p.php": CHECK + "echo 'a';\n"}}


@pytest.mark.parametrize("name", BEFORE)
@pytest.mark.parametrize("lost", ["error", "name error", "too deep", "time"])
def test_a_lost_file_that_runs_before_the_check(site, monkeypatch, name, lost):
    for rel, text in {**BEFORE[name], "setup.php": "<?php\necho 'secret list';\n"}.items():
        (site / rel).write_text(text, encoding="utf-8")
    here = lambda text: "secret list" in text
    if lost == "time":
        real = php_project.parse
        monkeypatch.setattr(php_project, "parse", lambda text: parse._not_parsed(text.encode(), "too long")
                            if here(text) else real(text))
    elif lost == "name error":
        fails_when(monkeypatch, php_project.Project, "_name_file",
                   lambda self, path, rel, text, tree: here(text) and tree._from != -1)
    else:
        fails_when(monkeypatch, php_project, "parse", here, RecursionError if lost == "too deep" else RuntimeError)
    code, failed = parts(site)
    assert states(code)["/p.php"] == "unknown"
    assert len(failed) == (lost != "time") and all("setup.php" in f for f in failed)
    assert "SQLI-001" in ids(code, "good.php")


def test_reading_that_ends_for_code_too_deep_is_a_failed_part(site, monkeypatch):
    monkeypatch.setattr(php_project.Project, "_globals_written", boom(RecursionError))
    code, failed = parts(site)
    assert len(failed) == 1 and "RecursionError" in failed[0]


# ------------------------------------------------------------------ the list of pages survives

BROKEN = {
    "an error": lambda monkeypatch: fails_when(monkeypatch, php_project, "parse", lambda t: t == SITE["bad.php"]),
    "an error in its names": lambda monkeypatch: fails_when(
        monkeypatch, php_project.Project, "_name_file",
        lambda self, path, rel, text, tree: rel == "bad.php" and tree._from != -1),
    "too long to parse": lambda monkeypatch: monkeypatch.setattr(
        php_project, "parse", lambda t, real=php_project.parse: parse._not_parsed(t.encode(), "too long")
        if t == SITE["bad.php"] else real(t)),
}


@pytest.mark.parametrize("how", BROKEN)
def test_a_file_that_was_not_read_stays_a_page(site, monkeypatch, how):
    (site / "defs.php").write_text("<?php\nfunction help() {}\n", encoding="utf-8")
    (site / "entry.php").write_text("<?php\nrequire __DIR__ . '/bad.php';\n", encoding="utf-8")
    BROKEN[how](monkeypatch)
    code, failed = parts(site)
    assert states(code)["/bad.php"] == "unknown" and states(code)["/entry.php"] == "unknown"
    assert "/defs.php" not in states(code) and states(code)["/admin.php"] == "protected"
    assert len(failed) == (how != "too long to parse")
    reason = next(r for r in code.routes if r.path == "/bad.php").meta["auth_unresolved"]
    assert "was not read" in reason and SECRET not in reason
    text = next(f.description for f in code.findings if f.check_id == "AUTH-001" and f.file == "bad.php")
    assert "No login check found" not in text


ALL_PAGES = {"/login.php", "/db.php", "/admin.php", "/bad.php", "/good.php", "/f.php"}
LOSES_THE_JUDGES = {
    "the judges": (session_writes.SessionWrites, "__init__"), "judged": (plain_login, "judged"),
    "the pages": (pages, "_top"), "the check's name": (login_seen.LoginSeen, "__init__"),
    "routes": (plain_login, "routes"), "why unknown": (plain_login, "_why_unknown"),
}


@pytest.mark.parametrize("name", LOSES_THE_JUDGES)
def test_the_list_of_pages_is_never_lost(site, monkeypatch, name):
    before = set(states(parts(site)[0]))
    owner, what = LOSES_THE_JUDGES[name]
    if name == "why unknown":
        (site / "x.php").write_text("<?php\nsession_start();\ninclude $x;\necho 'a';\n", encoding="utf-8")
        before = set(states(parts(site)[0]))
    monkeypatch.setattr(owner, what, boom())
    php_project._LAST.clear()       # the scan above must leave nothing behind
    code, failed = parts(site)
    assert set(states(code)) >= before and set(states(code)) <= ALL_PAGES | {"/x.php"}
    assert set(states(code).values()) == {"unknown"}
    assert len(failed) == 1 and SECRET not in failed[0]
    assert {f.file for f in code.findings if f.check_id == "AUTH-001"} >= {path[1:] for path in before}


@pytest.mark.parametrize("text, listed", [
    ("if ($x) { require __DIR__ . '/bad.php'; }\n", True),
    ("if ($x) { if ($y) require 'bad.php'; }\n", True),
    ("function help() {}\nrequire 'bad.php';\n", True),
    ("function help() {}\n{ require $dir . '/bad.php'; }\n", True),
    ("function help() { require 'bad.php'; }\n", False),        # opening the file does not run it
    ("class A { function f() { require 'bad.php'; } }\n", False),
], ids=["in a condition", "in two", "beside a function", "a folder that is not known", "in a function", "in a method"])
def test_a_file_that_includes_an_unread_one_when_opened_stays_a_page(site, monkeypatch, text, listed):
    (site / "entry.php").write_text("<?php\n" + text, encoding="utf-8")
    (site / "outer.php").write_text("<?php\nfunction o() {}\n{ require 'entry.php'; }\n", encoding="utf-8")
    BROKEN["too long to parse"](monkeypatch)
    found = states(parts(site)[0])
    assert (found.get("/entry.php"), found.get("/outer.php")) == (("unknown", "unknown") if listed else (None, None))


def test_a_page_that_fails_leaves_the_reasons_of_the_next(site, monkeypatch):
    BROKEN["too long to parse"](monkeypatch)
    fails_when(monkeypatch, plain_login, "_judge_page", lambda project, page, *rest: page.file == "admin.php")
    code, failed = parts(site)
    reason = next(r for r in code.routes if r.path == "/bad.php").meta["auth_unresolved"]
    assert reason.startswith("this file was not read")
    assert len(failed) == 1
