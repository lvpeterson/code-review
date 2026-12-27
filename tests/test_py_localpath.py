"""checks/py/localpath.py judges a path written in scanned code on its text. Only text is handled here."""
from __future__ import annotations

import os

import pytest

from checks.py.localpath import local_path, outward, safe_name

REFUSED = [
    "//h/s", "\\\\h\\s", "/\\h/s", "\\/h/s", "//h", "\\\\?\\C:\\x", "\\\\.\\pipe\\x", "//?/UNC/h/s", "//./C:/x",
    "\\??\\C:\\x", "/??/C:/x", "C:x", "c:", "Q:/x", "file://h/s", "FILE:x", "http://h/s", "a:b", "d/a.txt:stream",
    "d/C:/x", "d\\C:\\x", "x\0y", "..", "../x", "d/../../x", "..\\..\\x", "d\\..\\..\\x", "NUL", "d/con.html",
    "COM1", "d/... /x", "d /x", "d./x", ".. /x", "x" * 1001, "",
]


@pytest.fixture
def root(tmp_path):
    return tmp_path / "scan"


@pytest.mark.parametrize("text", REFUSED, ids=lambda t: repr(t[:30]))
def test_refused(root, text):
    assert local_path(root, root, text) is None


def test_refused_absolute_outside_and_the_filesystem_root(root):
    for text in (str(root.parent), str(root.parent / "scan-2" / "x"), str(root / ".." / "x"), "/", "C:/", "/etc"):
        assert local_path(root, root, text) is None, text


@pytest.mark.parametrize("text, parts", [
    ("views", ("views",)), ("./a/b", ("a", "b")), ("a/../b", ("b",)), ("a\\b", ("a", "b")), ("a//b/", ("a", "b")),
    ("a/..", ()), (".", ()), (" x", (" x",)), ('"//h/s"', ('"', "h", 's"')), ("%2f%2fh", ("%2f%2fh",)),
    ("~", ("~",)),
])
def test_kept(root, text, parts):
    assert local_path(root, root, text) == root.joinpath(*parts)


def test_relative_to_a_base_under_the_root(root):
    assert local_path(root, root / "a" / "b", "../c") == root / "a" / "c"
    assert local_path(root, root / "a", "../../x") is None
    assert local_path(root, root.parent, "scan/views") == root / "views"


def test_absolute_inside_the_root_is_kept(root):
    assert local_path(root, root, str(root / "views")) == root / "views"
    assert local_path(root, root, (root / "views").as_posix()) == root / "views"
    assert local_path(root, root, str(root)) == root


def test_an_absolute_text_is_judged_before_it_replaces_the_base(root):
    assert local_path(root, root / "a", "/x") is None
    if os.name == "nt":
        assert local_path(root, root / "a", "C:\\Windows") is None


def test_names_and_outward_spellings():
    for text in ("//h/s", "\\\\h\\s", "C:x", "file:x", "\\??\\x", "a:b", "x\0"):
        assert outward(text), text
    for text in ("a/b.html", "../b.html", "/b.html"):
        assert not outward(text), text
    assert safe_name("b.html") and not safe_name("C:") and not safe_name("nul") and not safe_name("a.")
