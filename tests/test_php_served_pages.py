"""Files of a Laravel or Symfony application outside its web root stay pages, and share one finding about the login."""
import pytest

from checks.php.pages import not_served, pages
from checks.php.project import build
from languages.php.analyzers import PhpCodeAnalyzer

BOOT = "<?php\n$app = require __DIR__.'/../bootstrap/app.php';\n$app->handle();\n"
SETTINGS = "<?php\nreturn ['key' => env('KEY')];\n"
DELETE = "<?php\n(new PDO('x'))->exec('delete from a');\n"
READS = "<?php\necho $_" + "GET['a'];\n"


def _site(tmp_path, files):
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    project = build(tmp_path)
    return [p.file for p in pages(project)], sorted(f for files in not_served(project).values() for f in files)


def test_a_settings_file_outside_the_web_root_stays_a_page(tmp_path):
    assert _site(tmp_path, {"public/index.php": BOOT, "config/app.php": SETTINGS}) == (["config/app.php"], ["config/app.php"])


def test_the_application_may_lie_in_a_folder(tmp_path):
    listed, left = _site(tmp_path, {"site/public/index.php": BOOT, "site/config/app.php": SETTINGS,
                                    "old/config/app.php": SETTINGS})
    assert (listed, left) == (["old/config/app.php", "site/config/app.php"], ["site/config/app.php"])


@pytest.mark.parametrize("files", [
    {"public/index.php": BOOT, "tools/show.php": READS},            # reads the request: written to be opened
    {"public/index.php": BOOT, "public/show.php": SETTINGS},        # served
    {"public/index.php": "<?php\necho 'a';\n", "tools/show.php": SETTINGS},     # no framework
    {"tools/index.php": BOOT, "tools/show.php": SETTINGS},          # no web root
    {"public/other.php": BOOT, "tools/show.php": SETTINGS},         # not the file that the server starts with
], ids=["reads the request", "served", "no framework", "no web root", "not the front file"])
def test_every_other_page_stays(tmp_path, files):
    listed, left = _site(tmp_path, files)
    assert left == [] and any(f.endswith("show.php") for f in listed)


@pytest.mark.parametrize("text", [
    "<?php\nreturn new class extends Migration { public function up() { Schema::drop('a'); } };\n",
    "<?php\nuse A\\B;\ndeclare(strict_types=1);\nreturn ['a' => storage_path('x'), 'b' => (int) env('B', 5),\n"
    "        'c' => dirname(__DIR__) . '/x', 'd' => PDO::ATTR_ERRMODE, 'e' => fn () => time(), 'f' => X::class];\n",
], ids=["migration", "settings"])
def test_a_harmless_shape_shares_a_finding(tmp_path, text):
    assert _site(tmp_path, {"public/index.php": BOOT, "config/a.php": text}) == (["config/a.php"], ["config/a.php"])


@pytest.mark.parametrize("files", [
    {"tools/x.php": DELETE},                                        # changes data without any input
    {"tools/x.php": "<?php\nphpinfo();\n"},
    {"tools/x.php": "<?php\nreturn ['a' => phpinfo()];\n"},
    {"tools/x.php": "<?php\nreturn ['a' => shell_exec('ls')];\n"},
    {"tools/x.php": "<?php\nreturn ['a' => `ls`];\n"},
    {"tools/x.php": "<?php\nreturn ['a' => print 'x'];\n"},
    {"tools/x.php": "<?php\nreturn ['a' => xdebug_info()];\n"},
    {"tools/x.php": "<?php\nreturn ['a' => 'a.db' |> (function ($f) { unlink($f); })];\n"},
    {"tools/x.php": "<?php\nreturn ['a' => (function () { unlink('a'); })()];\n"},
    {"tools/x.php": "<?php\nreturn new class { function __destruct() { unlink('a'); } };\n"},
    {"tools/x.php": "<?php\nreturn new class { use Wipes; };\n"},
    {"tools/x.php": "<?php\nreturn ['a' => new PDO('x')];\n"},
    {"tools/x.php": "<?php\nreturn ['a' => Cache::clear()];\n"},
    {"tools/x.php": "<?php\nreturn ['a' => $run()];\n"},
    {"tools/x.php": "<?php\nuse function system as env;\nreturn ['a' => env('ls')];\n"},
    {"tools/x.php": "<?php\nreturn ['a' => purge()];\n", "lib.php": "<?php\nfunction purge() {}\n"},
    {"tools/x.php": "<?php\nreturn new class { function __construct() { unlink('a'); } };\n"},
    {"tools/x.php": "<?php\nreturn new class(unlink('a')) {};\n"},
    {"tools/x.php": "<?php\nphpinfo();\nreturn [];\n"},
    {"tools/x.php": "<p>a</p>\n<?php\nreturn ['a' => env('A')];\n"},
    {"tools/x.php": "<?php\nreturn require 'y.php';\n", "tools/y.php": READS},
    {"tools/x.php": "<?php\nrequire 'h.php';\nrun();\n",                 # input only through a helper
     "tools/h.php": "<?php\nfunction run() { unlink($_" + "GET['a']); }\n"},
    {"tools/x.php": "<?php\nrequire 'y.php';\n", "tools/y.php": READS},     # input only through an include
], ids=["delete", "phpinfo", "phpinfo in an array", "shell", "backticks", "print", "an extension", "a pipe", "a closure called at once", "destructor", "trait", "new", "static", "variable call",
        "imported name", "project function", "constructor", "argument", "call before", "output", "include in return",
        "helper", "include"])
def test_what_may_do_something_is_not_grouped(tmp_path, files):
    listed, left = _site(tmp_path, {"public/index.php": BOOT, **files})
    assert left == [] and "tools/x.php" in listed


@pytest.mark.parametrize("front", [
    "<?php\n// not using Symfony\\Component\\HttpKernel here\necho 'hi';\n",
    "<?php\n/* require 'bootstrap/app.php'; new AppKernel */\necho 'hi';\n",
    "<?php\necho 'bootstrap/app.php and Illuminate\\Http';\n",
], ids=["comment", "block comment", "words"])
def test_a_project_that_only_names_the_framework_is_none(tmp_path, front):
    listed, left = _site(tmp_path, {"public/index.php": front, "config/app.php": SETTINGS})
    assert left == [] and listed == ["config/app.php", "public/index.php"]


@pytest.mark.parametrize("front", [
    "<?php\nuse App\\Kernel;\nrequire_once dirname(__DIR__).'/vendor/autoload_runtime.php';\n",
    "<?php\nuse Illuminate\\Contracts\\Http\\Kernel;\n",
    "<?php\n(require __DIR__.\"/../bootstrap/app.php\")->handle();\n",
    "<?php\n$k = new AppKernel('prod', false);\n",
], ids=["symfony", "a use", "require", "old symfony"])
def test_how_a_front_file_boots(tmp_path, front):
    assert _site(tmp_path, {"public/index.php": front, "config/app.php": SETTINGS}) == (["config/app.php"], ["config/app.php"])


def test_an_application_started_from_the_project_folder_is_not_grouped(tmp_path):
    root = "<?php\n$app = require __DIR__.'/bootstrap/app.php';\n"
    listed, left = _site(tmp_path, {"public/index.php": BOOT, "index.php": root, "config/app.php": SETTINGS})
    assert left == [] and "config/app.php" in listed


def test_a_second_application_beside_it_is_not_touched(tmp_path):
    listed, left = _site(tmp_path, {"public/index.php": BOOT, "config/app.php": SETTINGS,
                                    "legacy/index.php": "<?php\necho 'a';\n", "legacy/conf.php": SETTINGS})
    assert left == ["config/app.php"] and "legacy/conf.php" in listed


MIGRATION = ("<?php\nreturn new class extends Migration { public function up() { $this->db->exec('drop table a'); } };\n")


def _login(tmp_path, files):
    _site(tmp_path, files)
    result = PhpCodeAnalyzer(tmp_path).analyze()
    return result, {f.file: f for f in result.findings if f.check_id == "AUTH-001"}


def test_one_finding_for_each_application_names_its_files(tmp_path):
    result, found = _login(tmp_path, {
        "a/public/index.php": BOOT, **{f"a/database/c{i:02}.php": MIGRATION for i in range(22)},
        "b/web/app.php": BOOT, "b/database/x.php": MIGRATION})
    assert sorted(found) == ["a/public/index.php", "b/web/app.php"]
    text = found["a/public/index.php"].description
    assert "22 files" in text and "a/database/c19.php and 2 more" in text and "c20.php" not in text
    assert "a/public/" in text and "not proven" in text and found["a/public/index.php"].confidence == "REVIEW"
    notes = " ".join(result.notes)
    assert "outside its web root (23) share" in notes and "and 3 more." in notes
    assert {r.file for r in result.routes} >= {f"a/database/c{i:02}.php" for i in range(22)} | {"b/database/x.php"}


def test_a_file_with_another_finding_keeps_its_own(tmp_path):
    secret = "<?php\nreturn new class extends M { function a() { system($_" + "COOKIE['a']); } };\n"
    _, found = _login(tmp_path, {"public/index.php": BOOT, "database/x.php": secret, "database/y.php": MIGRATION})
    assert "database/x.php" in found and "database/y.php" not in found
