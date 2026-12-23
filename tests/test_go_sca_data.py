"""The bundled advisory table (the only test file that reads it) and what the loader does with a damaged one."""
import json
from datetime import date
from urllib.parse import urlparse

import pytest

from languages.go import rules_sca

DATA = rules_sca.TABLE_PATH
HOSTS = {"pkg.go.dev", "vuln.go.dev", "github.com", "go.dev"}


@pytest.fixture(scope="module")
def raw():
    return json.loads(DATA.read_text(encoding="utf-8"))


def _https_official(url):
    u = urlparse(url)
    return u.scheme == "https" and u.hostname in HOSTS


def test_file_parses_with_a_date(raw):
    assert isinstance(raw, dict)
    date.fromisoformat(raw["as_of"])
    assert raw["modules"] and raw["unmaintained"] and raw["go_releases"]


def test_every_range_parses_and_the_fix_is_outside_it(raw):
    for r in raw["modules"]:
        assert rules_sca.parse_range(r["affected"]) is not None, r
        if r["fixed"]:
            assert rules_sca.version_in(r["affected"], r["fixed"]) is False, r
        else:
            assert rules_sca.version_in(r["affected"], "v0.0.0-20200101000000-abcdef123456") is True, r


def test_urls_are_https_on_official_hosts(raw):
    for r in raw["modules"] + raw["unmaintained"]:
        assert _https_official(r["url"]), r
    for r in raw["go_releases"]:
        assert _https_official(r["source"]), r


def test_no_duplicate_module_advisory(raw):
    keys = [(r["module"], r["advisory"]) for r in raw["modules"]]
    assert len(keys) == len(set(keys))


def test_rows_have_the_fields_the_rules_read(raw):
    for r in raw["modules"]:
        assert r["module"] and r["advisory"] and r["severity"] in ("critical", "high", "medium", "moderate", "low"), r
        assert "ghsa" in r and r.get("rated", True) in (True, False)
    for r in raw["unmaintained"]:
        assert r["module"] and "use" in r
    for r in raw["go_releases"]:
        assert rules_sca._family(r["version"]) is not None
        if r.get("eol"):
            date.fromisoformat(r["eol"])


def test_the_loader_accepts_the_real_file_without_notes():
    table, notes = rules_sca.load_table(DATA)
    assert table is not None and notes == []
    assert table["modules"] and table["unmaintained"] and table["go"]


@pytest.mark.parametrize("text", ["", "{", "[]", "null", "42", '"x"', '{"as_of": 5, "modules": "no"}'])
def test_a_broken_file_gives_a_note_and_no_exception(tmp_path, text):
    p = tmp_path / "t.json"
    p.write_text(text, encoding="utf-8")
    table, notes = rules_sca.load_table(p)
    assert notes
    assert table is None or (table["modules"] == {} and table["unmaintained"] == {})


def test_a_missing_file_gives_a_note(tmp_path):
    table, notes = rules_sca.load_table(tmp_path / "none.json")
    assert table is None and "no module was checked" in notes[0]
