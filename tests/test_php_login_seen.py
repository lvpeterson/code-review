"""An unknown page says which login check was found on the way, and where. It stays unknown: a check that was found is
not a check that was proven, and one that never runs is not named."""
import pytest

from tests.test_php_login import BODY, scan, state

DENY = "header('Location: login.php'); exit;"
# the include makes each page unknown, whatever else it holds
DOUBT = "include $plugin;\n"


def why_unknown(result, path="/p.php"):
    return next(r.meta["auth"]["why_unknown"] for r in result.routes if r.path == path)


def text(result, file="p.php"):
    return next(f.description for f in result.findings if f.check_id == "AUTH-001" and f.file == file)


def page(body, **files):
    return {"p.php": "<?php\nsession_start();\n" + DOUBT + body + BODY,
            **{f"{name}.php": "<?php\n" + code for name, code in files.items()}}


def check(condition, body=DENY, other=""):
    return page(f"if ({condition}) {{ {body} }}{other}\n")


IN_FUNCTION = "function need() {\n    if (!isset($_SESSION['uid'])) { " + DENY + " }\n}\n"

# name -> (site, name of the check, file, line)
SEEN = {
    "isset": (check("!isset($_SESSION['uid'])"), "session check of 'uid'", "p.php", 4),
    "empty": (check("empty($_SESSION['uid'])"), "session check of 'uid'", "p.php", 4),
    "not": (check("!$_SESSION['uid']"), "session check of 'uid'", "p.php", 4),
    "or not true": (check("!isset($_SESSION['in']) || $_SESSION['in'] !== true"), "session check of 'in'", "p.php", 4),
    "equals null": (check("($_SESSION['uid'] ?? null) === null"), "session check of 'uid'", "p.php", 4),
    "null first": (check("null == $_SESSION['uid']"), "session check of 'uid'", "p.php", 4),
    "strlen": (check("strlen($_SESSION['uid']) == 0"), "session check of 'uid'", "p.php", 4),
    "is_null": (check("is_null($_SESSION['uid'])"), "session check of 'uid'", "p.php", 4),
    "a role": (check("$_SESSION['role'] != 'admin'"), "session check of 'role'", "p.php", 4),
    "stops otherwise": (check("isset($_SESSION['uid'])", "$a = 1;", " else { " + DENY + " }"),
                        "session check of 'uid'", "p.php", 4),
    "logged in, stops otherwise": (check("isset($_SESSION['in']) && $_SESSION['in'] === true", "$a = 1;",
                                         " else { " + DENY + " }"), "session check of 'in'", "p.php", 4),
    "elseif": (page("if ($x) { $a = 1; }\nelseif (!isset($_SESSION['uid'])) { " + DENY + " }\n"),
               "session check of 'uid'", "p.php", 5),
    "return in the page": (check("!isset($_SESSION['uid'])", "header('Location: login.php'); return;"),
                           "session check of 'uid'", "p.php", 4),
    "an included file": (page("require 'auth.php';\n", auth="\n\nif (!isset($_SESSION['uid'])) { " + DENY + " }\n"),
                         "session check of 'uid'", "auth.php", 4),
    "a function that is called": (page(IN_FUNCTION + "need();\n"), "session check of 'uid' in need()", "p.php", 5),
    "a function of another file": (page("require 'f.php';\nneed();\n", f=IN_FUNCTION),
                                   "session check of 'uid' in need()", "f.php", 3),
    "after an exit on a condition": (page("if ($x) exit;\nif ($y) { exit; }\nif ($z): exit; endif;\n"
                                          "if (!isset($_SESSION['uid'])) { " + DENY + " }\n"),
                                     "session check of 'uid'", "p.php", 7),
    "a key that has a word in it": (check("!isset($_SESSION['estate_user'])"), "session check of 'estate_user'", "p.php", 4),
    "a stop in a function": (page("function no() { " + DENY + " }\nif (!isset($_SESSION['uid'])) { no(); }\n"),
                             "session check of 'uid'", "p.php", 5),
    "a function by its name": (page("function checkAuthorised() {\n    if (!who()->ok()) { " + DENY + " }\n}\n"
                                    "checkAuthorised();\n"), "checkAuthorised()", "p.php", 4),
    "by its name, stops further on": (page("function no() { " + DENY + " }\nfunction require_login() {\n"
                                           "    if (!who()->ok()) { no(); }\n}\nrequire_login();\n"),
                                      "require_login()", "p.php", 5),
    "a session check goes before a name": (page(
        "function check_login() { if (!who()->ok()) { " + DENY + " } }\ncheck_login();\n"
        "if (!isset($_SESSION['uid'])) { " + DENY + " }\n"), "session check of 'uid'", "p.php", 6),
}


@pytest.mark.parametrize("name", SEEN)
def test_an_unknown_page_names_the_login_check(tmp_path, name):
    site, what, file, line = SEEN[name]
    result = scan(tmp_path, site)
    assert state(result) == "unknown"
    assert why_unknown(result)["check_found"] == {"name": what, "file": file, "line": line}
    assert (f"Login check seen: {what} ({file}:{line}), but the scanner could not confirm that it stops visitors "
            "who are not logged in.") in text(result)


UNSEEN = {
    "nothing": page(""),
    "a function that is never called": page(IN_FUNCTION),
    "a function of an included file that is never called": page("require 'f.php';\n", f=IN_FUNCTION),
    "a file that is never included": page("", auth="if (!isset($_SESSION['uid'])) { " + DENY + " }\n"),
    "called by a function that is never called": page(IN_FUNCTION + "function all() { need(); }\n"),
    "a method that only has the name": page("class A { function need() { if (!isset($_SESSION['uid'])) { " + DENY
                                            + " } } }\n$thing->need();\n"),
    "stops no one": check("!isset($_SESSION['uid'])", "$guest = true;"),
    "redirects and goes on": check("!isset($_SESSION['uid'])", "header('Location: login.php');"),
    "stops who is logged in": check("isset($_SESSION['uid'])"),
    "stops who is logged in, not empty": check("!empty($_SESSION['uid'])"),
    "return in an included file": page("require 'auth.php';\n",
                                       auth="if (!isset($_SESSION['uid'])) { return; }\n"),
    "a form token": check("$_POST['csrf'] !== $_SESSION['csrf']"),
    "a form token that is set": check("!isset($_SESSION['csrf_token'])"),
    "a captcha": check("empty($_SESSION['captcha'])"),
    "a second step": check("!isset($_SESSION['totp_user_id'])"),
    "an expiry": check("!isset($_SESSION['_expiry'])"),
    "a cart": check("empty($_SESSION['cart'])"),
    "after an exit": page("exit;\nif (!isset($_SESSION['uid'])) { " + DENY + " }\n"),
    "after a return": page("return;\nif (!isset($_SESSION['uid'])) { " + DENY + " }\n"),
    "after a throw": page("throw new Exception('a');\nif (!isset($_SESSION['uid'])) { " + DENY + " }\n"),
    "included after an exit": page("die();\nrequire 'auth.php';\n",
                                   auth="if (!isset($_SESSION['uid'])) { " + DENY + " }\n"),
    "if false": page("if (false) { if (!isset($_SESSION['uid'])) { " + DENY + " } }\n"),
    "if zero": page(IN_FUNCTION + "if (0) { need(); }\n"),
    "else of true": page(IN_FUNCTION + "if (true) { $a = 1; } else { need(); }\n"),
    "after a return in a function": page("function need() { return; if (!isset($_SESSION['uid'])) { " + DENY
                                         + " } }\nneed();\n"),
    "a method that is called exit": check("!isset($_SESSION['uid'])", "$log->exit('a');"),
    "a comment": page("// if (!isset($_SESSION['uid'])) { exit; }\n"),
    "a name that stops no one": page("function check_login() { return isset($_SESSION['uid']); }\ncheck_login();\n"),
    "a name about something else": page("function check_input() { if (!$x) { exit; } }\ncheck_input();\n"),
    "the login itself": page("function do_login() { if (!who()->ok()) { exit; } }\ndo_login();\n"),
}


@pytest.mark.parametrize("name", UNSEEN)
def test_no_check_is_named_that_does_not_run_or_does_not_stop(tmp_path, name):
    result = scan(tmp_path, UNSEEN[name])
    assert state(result) == "unknown"
    assert why_unknown(result)["check_found"] is None
    assert "No login check found." in text(result) and "seen" not in text(result)


def test_the_causes_are_apart_with_their_place(tmp_path):
    result = scan(tmp_path, page("wp_unknown();\n"))
    causes = why_unknown(result)["causes"]
    assert causes[0] == {"key": "an include that is not one file of the project",
                         "text": "an include that is not one file of the project", "file": "p.php", "line": 3}
    assert 1 <= len(causes) <= 2


def test_only_unknown_pages_get_it(tmp_path):
    result = scan(tmp_path, {"open.php": "<?php\necho 'a';\n",
                             "in.php": "<?php\nsession_start();\nif (!isset($_SESSION['uid'])) { " + DENY + " }\n"})
    for path, expected in (("/open.php", "unprotected"), ("/in.php", "protected")):
        assert state(result, path) == expected
        assert "why_unknown" not in next(r for r in result.routes if r.path == path).meta["auth"]


def test_a_page_that_was_not_looked_through_does_not_say_that_no_check_was_found(tmp_path, monkeypatch):
    monkeypatch.setattr("checks.php.plain_login.SCAN_SECONDS", 0.0)
    result = scan(tmp_path, SEEN["isset"][0])
    assert state(result) == "unknown"
    assert "why_unknown" not in result.routes[0].meta["auth"]
    assert "No login check found" not in text(result) and "check seen" not in text(result)


def test_the_note_counts_them_and_never_calls_them_safe(tmp_path):
    result = scan(tmp_path, {**SEEN["isset"][0], "q.php": page("")["p.php"]}, login=False)
    note = next(n for n in result.notes if n.startswith("Login of plain PHP pages"))
    assert "2 unknown (1 of them with a login check that was seen but not confirmed)" in note
    said = (text(result) + text(result, "q.php")).lower()
    assert not any(word in said for word in ("protected", "likely", "probably", "safe"))
