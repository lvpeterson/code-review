"""PEP 440 version comparison used by the Python SCA rules."""
from __future__ import annotations

import random

import pytest

from checks.py.pep440 import Clause, Version, in_range, lowest_allowed, matches, parse_specifier, parse_version, pinned

ORDER = ["1.0.dev456", "1.0a1", "1.0a2.dev456", "1.0a12.dev456", "1.0a12", "1.0b1.dev456", "1.0b2",
         "1.0b2.post345.dev456", "1.0b2.post345", "1.0rc1.dev456", "1.0rc1", "1.0", "1.0+abc.5", "1.0+abc.7",
         "1.0+5", "1.0.post456.dev34", "1.0.post456", "1.1.dev1", "1!0.5"]


def v(text):
    got = parse_version(text)
    assert got is not None, text
    return got


def test_order():
    got = [parse_version(s) for s in ORDER]
    assert None not in got and sorted(reversed(got)) == got and len(set(got)) == len(got)


@pytest.mark.parametrize("a,b", [("v1.0", "1.0.0"), ("1.0ALPHA1", "1.0a1"), ("1.0beta", "1.0b0"),
    ("1.0c1", "1.0rc1"), ("1.0preview2", "1.0rc2"), ("1.0-1", "1.0.post1"), ("1.0rev2", "1.0.post2"),
    ("1.0_dev", "1.0.dev0"), ("01.002", "1.2"), ("1.0RC1", "1.0rc1"), ("1.0.post-1", "1.0.post1"),
    ("1.0pre1", "1.0rc1"), ("1.0r3", "1.0.post3"), ("1.0.a.1", "1.0a1"), ("  V1.0\n", "1.0"),
    ("0!1.0", "1.0"), ("1.0+Ubuntu-01_x", "1.0+ubuntu.1.x")])
def test_normalisation(a, b):
    assert v(a) == v(b) and hash(v(a)) == hash(v(b))


@pytest.mark.parametrize("text,normal", [("v1.0.0", "1.0.0"), ("1!2.0ALPHA.post-dev+A_01", "1!2.0a0.post0.dev0+a.1"),
    ("1.0-1", "1.0.post1")])
def test_str(text, normal):
    assert str(v(text)) == normal


@pytest.mark.parametrize("text", ["banana", "", "1.0.x", "9" * 5000, "1." + "9" * 13, "1.0+" + "9" * 13,
    "1.0rc" + "1" * 13, "1." * 100 + "1", "1.0 1", "1.0+", "-1.0", "1..0", "\u0661.0", "1.0.po\u017ft1", None, 1.0])
def test_unreadable(text):
    assert parse_version(text) is None


@pytest.mark.parametrize("spec,version,expected", [("<4.2.16", "4.2.15", True), ("<4.2.16", "4.2.16", False),
    ("<4.2", "4.2rc1", True), ("==1.0", "1.0+vendor1", True), ("==1.2.*", "1.2.9", True),
    ("==1.2.*", "1.20", False), ("!=1.2.*", "1.3", True), ("~=2.2", "2.9", True), ("~=2.2", "3.0", False),
    ("~=1.4.5", "1.5.0", False), (">=1,<2 || >=3,<3.1", "3.0.5", True), ("<2.0", "1!1.0", False),
    ("<1.0", "1.0+local", False), ("<=1.0", "1.0+local", True), ("==1.0+a", "1.0+b", False),
    ("==1.0+a", "1.0", False), ("!=1.0", "1.0+a", False), (">1.0", "1.0.post1", True), ("==1.2.*", "1.2rc1", True),
    ("==1.0.*", "1", True), ("==1!1.*", "1.5", False), ("===1.0", "1.0", True), ("===1.0", "1.0.0", False),
    (" >= 1.0 , < 2.0 ", "1.5", True), ("~=1.4.5", "1.4.9", True), ("~=1.4.5", "1.4.4", False),
    (">=1,<2 || >=3,<3.1", "2.5", False)])
def test_ranges(spec, version, expected):
    assert in_range(spec, v(version)) is expected


@pytest.mark.parametrize("spec", ["~1.2", "", "  ", "1.0", "^1.2", "=1.0", ">=1.*", "==1.0rc1.*", "==1.0+a.*", "~=1",
    ">=1.0+local", "<2 || banana", "<2 ||", ">=1,", ",", ">=", "==*", "<" + "9" * 5000, "=== ", None])
def test_unreadable_range(spec):
    assert in_range(spec, v("1.0")) is None


def test_specifier():
    assert parse_specifier("") == () == parse_specifier("  ")
    assert matches((), v("1.0"))
    assert parse_specifier("banana") is None
    assert parse_specifier("===foobar") == (Clause("===", "foobar"),)
    assert parse_specifier("==1.2.*") == (Clause("==", v("1.2"), True),)
    assert in_range("<2", None) is None


@pytest.mark.parametrize("spec,low,excluded", [(">=2.0,<3", "2.0", False), (">2.0", "2.0", True),
    ("~=2.2.1", "2.2.1", False), ("==3.*", "3", False), ("<3", None, False), (">=1,>=2", "2", False),
    (">=2,>2", "2", True), (">=2.0,!=2.0", "2.0", True), (">=2.0,!=2.0.*", "2.0", True),
    (">=2.0,!=2.1", "2.0", False), (">1,>=2", "2", False), ("==2.0", None, False), ("", None, False)])
def test_lowest_allowed(spec, low, excluded):
    got = lowest_allowed(parse_specifier(spec))
    assert got == (None if low is None else v(low), excluded)


def test_pinned():
    assert pinned(parse_specifier("==2.0")) == v("2.0")
    assert pinned(parse_specifier("===2.0")) == v("2.0")
    assert pinned(parse_specifier(">=1,==2.0")) == v("2.0")
    assert pinned(parse_specifier("==2.*")) is None
    assert pinned(parse_specifier("===foobar")) is None
    assert pinned(parse_specifier(">=2.0")) is None


def test_agrees_with_packaging():
    packaging_version = pytest.importorskip("packaging.version")
    rng = random.Random(440)

    def random_version():
        sep = lambda: rng.choice(["", ".", "-", "_"])
        text = rng.choice(["", "", "v"]) + rng.choice(["", "", "0!", "1!"])
        text += ".".join(rng.choice(["0", "1", "2", "01"]) for _ in range(rng.randint(1, 4)))
        if rng.random() < 0.4:
            text += sep() + rng.choice(["a", "b", "c", "RC", "alpha", "beta", "pre", "preview"])
            text += rng.choice(["", sep() + str(rng.randint(0, 3))])
        if rng.random() < 0.3:
            text += rng.choice(["-" + str(rng.randint(0, 3)), sep() + rng.choice(["post", "rev", "r"]),
                                sep() + "post" + sep() + str(rng.randint(0, 3))])
        if rng.random() < 0.3:
            text += sep() + "dev" + rng.choice(["", str(rng.randint(0, 3))])
        if rng.random() < 0.3:
            text += "+" + ".".join(rng.choice(["abc", "ABD", "0", "5", "07"]) for _ in range(rng.randint(1, 3)))
        return text

    texts = ORDER + [random_version() for _ in range(200)]
    ours = [v(t) for t in texts]
    theirs = [packaging_version.Version(t) for t in texts]
    for i, text in enumerate(texts):
        assert str(ours[i]) == str(theirs[i]), text
        for j in range(len(texts)):
            assert (ours[i] < ours[j], ours[i] == ours[j]) == (theirs[i] < theirs[j], theirs[i] == theirs[j]), (
                text, texts[j])
