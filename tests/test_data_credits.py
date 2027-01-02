"""Every bundled data file taken from somebody else's records says so, in the file and in CREDITS.md."""
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CC_BY = "https://creativecommons.org/licenses/by/4.0/"

# file -> the part of the file -> (host of its rows' URLs, licence is CC BY 4.0)
FILES = {
    "checks/dnl/data/dnl_advisories.json": {
        "nuget": ("https://github.com/advisories/", True),
        "js": ("https://github.com/advisories/", True),
        "eol": ("https://dotnet.microsoft.com/", False)},
    "checks/py/data/py_advisories.json": {"advisories": ("https://github.com/advisories/", True)},
    "checks/py/data/py_eol.json": {"products": ("https://", False)},
    "languages/ruby/engine/data/rb_advisories.json": {
        "advisories": ("https://github.com/rubysec/ruby-advisory-db/", False),
        "eol": ("https://", False)},
    "languages/go/data/go_advisories.json": {
        "modules": ("https://pkg.go.dev/vuln/", True),
        "go_releases": ("https://go.dev/", True),
        "unmaintained": ("https://", False)},
}


def _rows(part):
    if isinstance(part, list):
        return part
    return [row for rows in part.values() for row in (rows if isinstance(rows, list) else [rows])]


@pytest.mark.parametrize("name", FILES)
def test_data_file_carries_its_credit(name):
    data = json.loads((ROOT / name).read_text(encoding="utf-8"))
    assert next(iter(data)) == "credit"
    assert "CREDITS.md" in data["credit"]["see"] and "changed" in data["credit"]["note"]
    for part, (host, cc_by) in FILES[name].items():
        credit = data["credit"]["parts"][part]
        assert credit["source"] and credit["licence"]
        assert (CC_BY in credit["licence"]) is cc_by
        # a row from another source needs its own credit
        assert all((row.get("url") or row["source"]).startswith(host) for row in _rows(data[part])), part


def test_no_part_is_without_credit():
    for name in FILES:
        data = json.loads((ROOT / name).read_text(encoding="utf-8"))
        parts = {key for key, value in data.items() if key != "credit" and isinstance(value, (list, dict))}
        assert parts == set(FILES[name]) == set(data["credit"]["parts"]), name


def test_credits_page_lists_every_file_and_is_linked():
    page = (ROOT / "CREDITS.md").read_text(encoding="utf-8")
    for name, parts in FILES.items():
        section = page.split(f"`{name}`", 1)[1].split("\n## ", 1)[0]
        for part in parts:
            assert part == "products" or f"`{part}`" in section, (name, part)
    assert CC_BY in page
    assert re.search(r"\]\(CREDITS\.md\)", (ROOT / "README.md").read_text(encoding="utf-8"))
