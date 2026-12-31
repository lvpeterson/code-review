"""Files of a Laravel or Symfony application outside its web root are no pages, and none of them vanishes in silence."""
import pytest

from checks.php.pages import not_served, pages
from checks.php.project import build
from languages.php.analyzers import PhpCodeAnalyzer

BOOT = "<?php\n$app = require __DIR__.'/../bootstrap/app.php';\n$app->handle();\n"
SETTINGS = "<?php\nreturn ['key' => env('KEY')];\n"
READS = "<?php\necho $_" + "GET['a'];\n"


def _site(tmp_path, files):
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    project = build(tmp_path)
    return [p.file for p in pages(project)], not_served(project)


def test_a_settings_file_outside_the_web_root_is_no_page(tmp_path):
    assert _site(tmp_path, {"public/index.php": BOOT, "config/app.php": SETTINGS}) == ([], ["config/app.php"])


def test_the_application_may_lie_in_a_folder(tmp_path):
    listed, left = _site(tmp_path, {"site/public/index.php": BOOT, "site/config/app.php": SETTINGS,
                                    "old/config/app.php": SETTINGS})
    assert (listed, left) == (["old/config/app.php"], ["site/config/app.php"])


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


def test_the_note_counts_what_was_left_out(tmp_path):
    _site(tmp_path, {"public/index.php": BOOT, "config/app.php": SETTINGS})
    notes = " ".join(PhpCodeAnalyzer(tmp_path).analyze().notes)
    assert "outside its web root (1) are not pages" in notes and "config/app.php" in notes
