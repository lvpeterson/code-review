import pytest

from languages.ruby.engine import gem_versions as gv


@pytest.mark.parametrize("low, high", [
    ("1.0", "1.0.1"), ("2.0.9", "2.0.10"), ("7.1.0.beta1", "7.1.0"), ("7.1.0.beta1", "7.1.0.rc1"),
    ("6.0.0.beta2", "6.0.0.beta3"), ("1.0.0-alpha", "1.0.0"), ("7.0.3", "7.0.3.1"),
])
def test_order(low, high):
    assert gv.cmp(gv.parse(low), gv.parse(high)) == -1
    assert gv.cmp(gv.parse(high), gv.parse(low)) == 1


def test_trailing_zeros_are_equal():
    assert gv.cmp(gv.parse("1.0"), gv.parse("1.0.0")) == 0


@pytest.mark.parametrize("text", ["", "abc", "1..2", "v1.0", "1" * 5000])
def test_not_a_version(text):
    assert gv.parse(text) is None


@pytest.mark.parametrize("version, requirement, expected", [
    ("5.2.8.1", "~> 5.2.8, >= 5.2.8.1", True),
    ("5.2.8", "~> 5.2.8, >= 5.2.8.1", False),
    ("5.3.0", "~> 5.2.8, >= 5.2.8.1", False),
    ("6.0.0.beta3", ">= 6.0.0.beta3", True),
    ("6.0.0.beta2", ">= 6.0.0.beta3", False),
    ("7.1.0.beta1", ">= 7.0.3.1", True),
    ("2.2.14", "~> 2.2.14", True),
    ("2.3.0", "~> 2.2.14", False),
    ("1.0", "!= 1.0", False),
    ("1.0", "1.0.0", True),
    ("3.0", "< 3", False),
    ("3.0", "<= 3", True),
])
def test_satisfies(version, requirement, expected):
    assert gv.satisfies(gv.parse(version), requirement) is expected


def test_unreadable_requirement_is_none():
    assert gv.satisfies(gv.parse("1.0"), ">= x") is None
    assert gv.interval([">= x"]) is None


@pytest.mark.parametrize("allowed, safe, overlap", [
    (["~> 6.0.0"], "~> 6.0.5, >= 6.0.5.1", True),       # a patched release is allowed
    (["= 6.0.1"], "~> 6.0.5, >= 6.0.5.1", False),
    (["~> 6.0.0"], ">= 6.1.0", False),
    ([">= 1.0"], ">= 6.1.0", True),
    (["< 2.0"], ">= 2.0", False),
    (["<= 2.0"], ">= 2.0", True),
    (["~> 1.2", "< 1.5"], ">= 1.5", False),
])
def test_requirement_overlap(allowed, safe, overlap):
    assert gv.overlaps(gv.interval(allowed), gv.interval(safe.split(","))) is overlap


def test_platform_suffix_is_split():
    assert gv.split_platform("1.15.4-x86_64-linux") == ("1.15.4", "x86_64-linux")
    assert gv.split_platform("1.12.4-java") == ("1.12.4", "java")
    assert gv.split_platform("7.1.0.beta1") == ("7.1.0.beta1", "")
