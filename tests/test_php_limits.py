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
