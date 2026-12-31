"""Which files are followed first, where following stops, and what the report says about the files it did not reach."""
import json
import time

import pytest

from checks.php import flow, order, rules_taint, summaries
from checks.php import project as php
from checks.php.rules_taint import scan
from checks.php.summaries import Engine
from core.html_report import render_html
from languages.php.analyzers import PhpCodeAnalyzer

GET = "$_" + "GET"
QUERY = f"<?php\nmysqli_query($c, 'SELECT ' . {GET}['a']);\n"
BUSY = "<?php\n" + "$a = $b . 'x';\n" * 100
LICENCE = {"AAA/LICENSE": "MIT"}
LIBRARY = {f"AAA/f{i}.php": BUSY for i in range(10)} | LICENCE


@pytest.fixture
def write(tmp_path):
    def make(files):
        for rel, text in files.items():
            path = tmp_path / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
        return tmp_path
    return make


def found(project):
    return [(f.file, f.confidence) for f in scan(project)[0]]


def not_followed(notes):
    return next((n for n in notes if n.startswith("Files whose values were not all followed")), "")


# ------------------------------------------------------------------ which files are the app's own

BUNDLED = {
    "a licence": LICENCE,
    "a licence with a name": {"AAA/LICENSE.TXT": "MIT"},
    "British spelling": {"AAA/licence.md": "MIT"},
    "copying": {"AAA/COPYING": "GPL"},
    "which licence": {"AAA/LICENSE-MIT": "MIT"},
    "its version": {"AAA/COPYING.LESSER.v3.txt": "LGPL"},
    "a package with a byte order mark": {"AAA/composer.json": "\ufeff" + json.dumps({"name": "x/y"})},
    "a package": {"AAA/composer.json": json.dumps({"name": "x/y"})},
}
OWN = {
    "nothing says so": {},
    "a project of its own": {"AAA/composer.json": json.dumps({"name": "x/y", "type": "project"})},
    "no name": {"AAA/composer.json": json.dumps({"require": {}})},
    "not JSON": {"AAA/composer.json": "{"},
    "a list": {"AAA/composer.json": "[]"},
    "a page named after it": {"AAA/license.php": "<?php"},
    "a template named after it": {"AAA/license.phtml": "<?php"},
    "an include named after it": {"AAA/license.inc": "<?php"},
    "a folder named after it": {"AAA/license-keys/f.txt": "x"},
    "a folder with just that name": {"AAA/license/f.txt": "x"},
    "a file about copying": {"AAA/copying_files.txt": "x"},
}


@pytest.mark.parametrize("marks", BUNDLED.values(), ids=BUNDLED)
def test_a_folder_that_carries_a_licence_or_a_package_is_a_library(write, marks):
    project = php.build(write({"AAA/x/f.php": "<?php", "z.php": "<?php"} | marks))
    assert order.bundled(project) == {"AAA/x/f.php"}


@pytest.mark.parametrize("marks", OWN.values(), ids=OWN)
def test_other_folders_are_the_apps_own(write, marks):
    assert not order.bundled(php.build(write({"AAA/x/f.php": "<?php", "z.php": "<?php"} | marks)))


@pytest.mark.parametrize("folder", ["lib", "Libs", "third_party", "tests", "examples"])
def test_a_folder_with_such_a_name_comes_last(write, folder):
    assert order.bundled(php.build(write({f"in/{folder}/f.php": "<?php", "z.php": "<?php"}))) == {f"in/{folder}/f.php"}


NAMED = "<?php\nnamespace %s;\nclass A {}\n"


def test_the_apps_own_classes_in_a_lib_folder_are_its_own(write):
    project = php.build(write({"z.php": NAMED % "Shop", "lib/Shop/a.php": NAMED % "shop\\Mail",
                               "lib/Log/a.php": NAMED % "Log", "lib/b.php": "<?php",
                               # these say more than the name of the folder
                               "lib/Fork/a.php": NAMED % "Shop", "lib/Fork/LICENSE": "MIT",
                               "tests/a.php": NAMED % "Shop\\Tests", "lib/Shop/tests/a.php": NAMED % "Shop"}))
    assert order.bundled(project) == {"lib/Log/a.php", "lib/b.php", "lib/Fork/a.php", "tests/a.php", "lib/Shop/tests/a.php"}


def test_the_licence_of_the_app_itself_says_nothing(write):
    assert not order.bundled(php.build(write({"LICENSE": "MIT", "composer.json": '{"name": "x/y"}', "z.php": "<?php"})))


def test_when_everything_looks_like_a_library_it_is_the_app(write):
    assert not order.bundled(php.build(write({"AAA/f.php": "<?php"} | LICENCE)))


# ------------------------------------------------------------------ the order, and a limit that counts work

def test_the_apps_own_pages_are_followed_before_a_library(write, monkeypatch):
    monkeypatch.setattr(rules_taint, "LIBRARY_STEPS", 600)
    project = php.build(write(LIBRARY | {"z.php": QUERY}))
    findings, notes = scan(project)
    assert [(f.file, f.confidence) for f in findings] == [("z.php", None)]
    assert "AAA/f9.php" in not_followed(notes) and "z.php" not in not_followed(notes)
    assert not project.short


def test_library_code_that_a_page_calls_is_still_followed(write, monkeypatch):
    monkeypatch.setattr(rules_taint, "LIBRARY_STEPS", 600)
    files = {"AAA/z.php": f"<?php\nfunction ask($v) {{ global $c;\nmysqli_query($c, 'SELECT ' . $v); }}\n",
             "z.php": f"<?php\nrequire 'AAA/z.php';\nask({GET}['a']);\n"}
    assert found(php.build(write(LIBRARY | files))) == [("AAA/z.php", None)]


def test_a_page_keeps_what_a_property_gives_it(write, monkeypatch):
    # pages that read a property are followed again, once all files that may write it were; that work is kept back
    monkeypatch.setattr(rules_taint, "SCAN_STEPS", 3000)
    monkeypatch.setattr(rules_taint, "LIBRARY_STEPS", 1500)
    code = (f"<?php\nclass R {{ private $s;\n function __construct() {{ $this->s = {GET}['x']; }}\n"
            "  function f() { global $c;\n mysqli_query($c, 'SELECT ' . $this->s); } }\n")
    project = php.build(write(LIBRARY | {"z.php": code}))
    findings, notes = scan(project)
    assert [f.file for f in findings] == ["z.php"]
    assert "AAA/" in not_followed(notes) and "z.php" not in not_followed(notes) and not project.short


def test_every_page_that_was_not_followed_again_is_named(write, monkeypatch):
    code = (f"<?php\nclass R%d {{ private $s;\n function __construct() {{ $this->s = {GET}['x']; }}\n"
            "  function f() { global $c;\n mysqli_query($c, 'SELECT ' . $this->s); } }\n")
    project = php.build(write({f"p{i}.php": code % i for i in range(4)}))
    engine = Engine(project, 5)
    engine.run()
    first = Engine(project, 5)
    monkeypatch.setattr(summaries, "_PASSES", 0)
    first.run()
    monkeypatch.undo()
    # the limit falls in the second pass
    monkeypatch.setattr(rules_taint, "SCAN_STEPS", first.walked + 1)
    assert first.walked + 1 < engine.walked
    scan(project)
    assert project.short == ["p1.php", "p2.php", "p3.php"]


def test_the_limit_does_not_depend_on_the_speed_of_the_computer(write, monkeypatch):
    monkeypatch.setattr(rules_taint, "LIBRARY_STEPS", 1500)
    root = write(LIBRARY | {"z.php": QUERY})
    first = scan(php.build(root))
    real, late = time.monotonic, [0.0]

    def slow():
        late[0] += 0.05
        return real() + late[0]
    project = php.build(root)
    monkeypatch.setattr(time, "monotonic", slow)
    assert scan(project)[1] == first[1] and not project.clocked


# ------------------------------------------------------------------ what the report says

def analysed(root):
    return PhpCodeAnalyzer(root).analyze()


def test_an_own_page_that_was_not_followed_is_shown_above_the_findings(write, monkeypatch):
    monkeypatch.setattr(rules_taint, "SCAN_STEPS", 1500)
    root = write({f"p{i}.php": BUSY for i in range(5)} | {"z.php": QUERY} | LIBRARY)
    result = analysed(root)
    assert "3 of the app's own 6 PHP files" in result.degraded
    assert "p3.php, p4.php, z.php" in result.degraded and "AAA/" not in result.degraded
    assert "between runs" not in result.degraded
    page = render_html([result], root)
    assert page.index("Degraded scan") < page.index("LANG-COV-001") and "p3.php, p4.php, z.php" in page


def test_a_function_that_was_not_followed_to_the_end_counts_too(write, monkeypatch):
    monkeypatch.setattr(flow, "FUNCTION_STEPS", 50)
    assert "1 of the app's own 2 PHP files" in analysed(write({"p.php": BUSY, "z.php": "<?php $a = 1;"})).degraded


CALLED = {"AAA/a.php": f"<?php\nfunction ask($v) {{ busy(); sink($v); }}\nfunction busy() {{ {'$a = 1; ' * 100} }}\n"
                       "function sink($v) { global $c; mysqli_query($c, 'SELECT ' . $v); }\n",
          "z.php": f"<?php\nrequire 'AAA/a.php';\nask({GET}['a']);\n",
          "zz.php": f"<?php\nrequire 'AAA/a.php';\nask({GET}['a']);\n"} | LICENCE


@pytest.mark.parametrize("owner, name", [(rules_taint, "SCAN_STEPS"), (flow, "FUNCTION_STEPS")])
def test_a_page_that_was_cut_short_inside_a_library_counts(write, monkeypatch, owner, name):
    root = write(CALLED)
    assert analysed(root).degraded is None
    monkeypatch.setattr(owner, name, 100)
    # with the limit of one function, the second page gets what was kept of the first
    assert "2 of the app's own 2 PHP files" in analysed(root).degraded


def test_a_library_that_was_not_followed_is_only_noted(write, monkeypatch):
    monkeypatch.setattr(rules_taint, "LIBRARY_STEPS", 600)
    result = analysed(write(LIBRARY | {"z.php": QUERY}))
    assert result.degraded is None
    assert "libraries" in next(n for n in result.notes if n.startswith("Files whose values were not all followed"))


@pytest.mark.parametrize("folder, guessed", [("AAA", True), ("lib", True), ("tests", False), ("third_party", False)])
def test_the_note_says_when_a_cut_off_library_is_only_a_guess(write, monkeypatch, folder, guessed):
    monkeypatch.setattr(rules_taint, "LIBRARY_STEPS", 600)
    files = {name.replace("AAA", folder): text for name, text in LIBRARY.items()}
    note = not_followed(analysed(write(files | {"z.php": QUERY})).notes)
    assert f"{folder}/f9.php" in note
    assert ("may be the app's own code" in note) is guessed


def test_the_note_names_the_files_that_are_only_guessed(write, monkeypatch):
    monkeypatch.setattr(rules_taint, "LIBRARY_STEPS", 0)
    note = not_followed(analysed(write({"tests/a.php": BUSY, "in/a.php": BUSY, "in/LICENSE": "MIT", "z.php": QUERY})).notes)
    assert "1 of them may be the app's own code, as only a licence, a composer.json or the name of a folder " \
           "says otherwise: in/a.php." in note


def test_a_whole_scan_is_not_degraded(write):
    result = analysed(write(LIBRARY | {"z.php": QUERY}))
    assert result.degraded is None and not not_followed(result.notes)


CLOCKS = {
    "following values": (rules_taint, "SCAN_SECONDS"),
    "one function": (flow, "FUNCTION_SECONDS"),
    "reading": (php, "SCAN_SECONDS"),
    "the login": (__import__("checks.php.plain_login", fromlist=["x"]), "SCAN_SECONDS"),
}


@pytest.mark.parametrize("clock", CLOCKS)
def test_when_the_clock_ends_a_part_results_may_differ(write, monkeypatch, clock):
    owner, name = CLOCKS[clock]
    monkeypatch.setattr(owner, name, -1.0)
    root = write({"z.php": "<?php\n" + "$a = $b . 'x';\n" * 400 + "echo 'x';\n"})
    assert "may differ between runs" in analysed(root).degraded


def test_a_clock_that_ended_nothing_is_not_mentioned(write, monkeypatch):
    project = php.build(write({"z.php": QUERY}))
    scan(project)
    assert not project.clocked


# ------------------------------------------------------------------ an app in a folder of its own

PACKAGE = json.dumps({"name": "acme/backend"})
READS = f"<?php\n$a = {GET}['a'];\n"
READS_INSIDE = f"<?php\nclass R {{ function f() {{ return {GET}['a']; }} }}\n"
APPS = {
    "a composer.json without a type": {"in/composer.json": PACKAGE, "in/index.php": "<?php", "in/src/Page.php": NAMED % "Acme"},
    "a licence": {"in/LICENSE": "MIT", "in/index.php": "<?php"},
    "a public folder": {"in/LICENSE": "MIT", "in/public/index.php": "<?php", "in/src/a.php": "<?php"},
    "Laravel": {"in/composer.json": PACKAGE, "in/artisan": "<?php", "in/app/a.php": "<?php"},
    "Symfony": {"in/composer.json": PACKAGE, "in/bin/console": "<?php", "in/src/a.php": "<?php"},
    "routes": {"in/composer.json": PACKAGE, "in/routes/web.php": "<?php", "in/app/a.php": "<?php"},
    "a page that reads the request": {"in/LICENSE": "MIT", "in/admin/user.php": READS, "in/src/a.php": "<?php"},
    "below a folder with a licence": {"all/LICENSE": "MIT", "all/in/index.php": "<?php", "all/in/src/a.php": "<?php"},
    "a page that reads it in a block": {"in/LICENSE": "MIT", "in/user.php": f"<?php\nif ({GET}) {{ echo 1; }}\n"},
}
LIBRARIES = {
    "it reads the request in a class": ({"in/LICENSE": "MIT", "in/a.php": "<?php", "in/R.php": READS_INSIDE}, {"in/a.php"}),
    "a comment names it": ({"in/LICENSE": "MIT", "in/a.php": f"<?php\n// {GET}\n/** {GET} */\n# {GET}\n"}, {"in/a.php"}),
    "only its examples are pages": ({"in/LICENSE": "MIT", "in/a.php": "<?php", "in/examples/index.php": READS,
                                     "in/third_party/user.php": READS, "in/tests/user.php": READS},
                                    {"in/a.php", "in/examples/index.php", "in/third_party/user.php", "in/tests/user.php"}),
    "third_party with an entry file": ({"third_party/x/LICENSE": "MIT", "third_party/x/index.php": READS},
                                       {"third_party/x/index.php"}),
    "a lib folder with a page": ({"lib/x/LICENSE": "MIT", "lib/x/token.php": READS, "lib/x/a.php": "<?php"}, {"lib/x/a.php"}),
}


@pytest.mark.parametrize("files", APPS.values(), ids=APPS)
def test_an_app_in_a_folder_of_its_own_is_no_library(write, files):
    assert not order.bundled(php.build(write(files | {"tools/deploy.php": "<?php"})))


@pytest.mark.parametrize("files, last", LIBRARIES.values(), ids=LIBRARIES)
def test_what_is_no_sign_of_an_app(write, files, last):
    assert order.bundled(php.build(write(files | {"z.php": "<?php"}))) == last


@pytest.mark.parametrize("read", [f"{GET}['a']", "$_" + "POST", "$_" + "COOKIE['a']", "$_" + "FILES['a']", "$_" + "REQUEST['a']",
                                  "filter_input(INPUT_GET, 'a')", "file_get_contents('php://input')"])
def test_a_file_that_reads_the_request_is_the_apps_own(write, read):
    project = php.build(write({"lib/a.php": f"<?php\nfunction f() {{ return {read}; }}\n", "lib/b.php": "<?php", "z.php": "<?php"}))
    assert order.bundled(project) == {"lib/b.php"}


def test_an_app_in_a_folder_that_was_cut_off_is_in_the_banner(write, monkeypatch):
    monkeypatch.setattr(rules_taint, "SCAN_STEPS", 1500)
    monkeypatch.setattr(rules_taint, "LIBRARY_STEPS", 600)
    pages = {f"in/p{i}.php": BUSY for i in range(8)}
    result = analysed(write(pages | {"in/composer.json": PACKAGE, "in/index.php": "<?php", "tools/deploy.php": "<?php"}))
    assert "of the app's own 10 PHP files" in result.degraded and "in/p7.php" in result.degraded


def test_a_file_in_a_library_that_reads_the_request_is_in_the_banner(write, monkeypatch):
    monkeypatch.setattr(rules_taint, "SCAN_STEPS", 700)
    monkeypatch.setattr(rules_taint, "LIBRARY_STEPS", 600)
    result = analysed(write(LIBRARY | {"a.php": BUSY, "b.php": BUSY, "AAA/g.php": READS_INSIDE, "tests/g.php": READS_INSIDE}))
    assert "AAA/g.php" in result.degraded and "tests/" not in result.degraded and "AAA/f1.php" not in result.degraded


SLOW = {
    "many reads": {"lib/a.php": f"<?php\nfunction f() {{\n{'{' * 400}{f'{GET};' * 60_000}{'}' * 400}\n}}\n"},
    "one deep expression": {"lib/a.php": f"<?php\nfunction f() {{ $x = {GET}['a']{f' . {GET}[1]' * 99}{' . 1' * 5_000}; }}\n"},
}


@pytest.mark.parametrize("files", SLOW.values(), ids=SLOW)
def test_a_hostile_file_does_not_hold_up_the_guess(write, files):
    project = php.build(write(files | {"z.php": "<?php"}))
    begun = time.monotonic()
    order.bundled(project)
    assert time.monotonic() - begun < 5


def test_a_hostile_file_name_does_not_hold_up_the_guess():
    begun = time.monotonic()
    assert not order._LICENCE.fullmatch("license-1" + ".1" * 24 + "x")
    assert time.monotonic() - begun < 1
    assert order._LICENCE.fullmatch("LICENSE-2.0.1.txt") and order._LICENCE.fullmatch("COPYING.LESSER.v3")


@pytest.mark.parametrize("entry", ["Index.php", "Public/INDEX.php", "Artisan"])
def test_the_case_of_an_entry_file_does_not_matter(write, monkeypatch, entry):
    # Windows finds a file in any case and Linux does not: what a folder holds is listed, not asked for by name
    exact = type(write({}))
    real = exact.is_file
    monkeypatch.setattr(exact, "is_file", lambda self, **kw: real(self, **kw)
                        and self.name in {p.name for p in self.parent.iterdir()}
                        and self.parent.name in {p.name for p in self.parent.parent.iterdir()})
    project = php.build(write({"in/LICENSE": "MIT", f"in/{entry}": "<?php", "in/src/a.php": "<?php", "z.php": "<?php"}))
    assert not order.bundled(project)


def test_a_namespace_after_declare_on_one_line_is_read(write):
    assert not order.bundled(php.build(write({"z.php": NAMED % "Shop",
                                              "lib/a.php": "<?php declare(strict_types=1); namespace Shop\\Mail;\n"})))


# ------------------------------------------------------------------ the time of one function, within that of the scan

SLOW = ("<?php\nfunction inner() { " + "$b = 1; " * 600 + "}\nfunction outer() { inner(); " + "$a = 1; " * 600
        + "}\n")


def test_one_function_never_gets_more_than_the_scan_has_left(write, monkeypatch):
    project = php.build(write({"z.php": SLOW}))
    monkeypatch.setattr(rules_taint, "SCAN_SECONDS", 100.0)
    monkeypatch.setattr(flow, "FUNCTION_SECONDS", 100_000.0)
    ends, visit, now = [], flow._Walker.visit, [time.monotonic()]
    monkeypatch.setattr(flow._Walker, "visit", lambda self, node: ends.append(self.end) or visit(self, node))

    def clock():
        now[0] += 7.0
        return now[0]
    monkeypatch.setattr(time, "monotonic", clock)
    notes = scan(project)[1]
    assert max(ends) <= project.clocks[-1].end
    assert project.clocked and any("not followed to the end" in n and "z.php" in n for n in notes)


def test_a_function_within_the_time_of_the_scan_is_followed_to_its_end(write):
    project = php.build(write({"z.php": SLOW}))
    notes = scan(project)[1]
    assert not project.clocked and not any("not followed to the end" in n for n in notes)


# ------------------------------------------------------------------ a property that a method was not followed for again

def kept(visibility="public", copied="raw"):
    """A library class where one method keeps a value and another copies it on: that one is read before the first
    is known, and has to be followed again. The request is read by the page: a file that reads it is no library."""
    return {"AAA/a.php": ("<?php\nclass Req { %s $raw = 'ls'; private $other = 'ls'; %s $data = 'ls';\n"
                          " function load($v) { $this->raw = $v; }\n"
                          " function fill() { $this->data = $this->%s; } }\n") % (visibility, visibility,
                                                                                copied),
            "z.php": "<?php\nrequire 'AAA/a.php';\nclass Page extends Req { function show($c) { mysqli_query($c, $this->data); } }\n"
                     f"$r = new Page();\n$r->load({GET}['x']);\n$r->show($db);\n"}


def shown(findings):
    return [(f.check_id, f.confidence) for f in findings]


@pytest.mark.parametrize("visibility", ["public", "protected"])
def test_a_value_that_was_not_worked_out_again_is_not_trusted(write, monkeypatch, visibility):
    root = write(LIBRARY | kept(visibility))
    assert shown(scan(php.build(root))[0]) == [("SQLI-001", None)]
    monkeypatch.setattr(rules_taint, "LIBRARY_STEPS", 600)
    findings, notes = scan(php.build(root))
    assert "AAA/a.php" in not_followed(notes)
    assert shown(findings) == [("SQLI-001", "REVIEW")]


@pytest.mark.parametrize("steps", [600, 100_000])
def test_a_property_that_copies_nothing_new_stays_quiet(write, monkeypatch, steps):
    monkeypatch.setattr(rules_taint, "LIBRARY_STEPS", steps)
    files = LIBRARY | kept("protected", "other")
    assert shown(scan(php.build(write(files)))[0]) == []
