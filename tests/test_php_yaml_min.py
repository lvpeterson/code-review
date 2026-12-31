"""The small YAML reader for Symfony's config. What it cannot read must never come out as a value."""
import time

import pytest

from checks.php.yaml_min import UNREAD, Tag, load


def one(text):
    found = load(text)
    assert found.error is None, found.error
    return found.documents[0]


def test_maps_lists_and_scalars():
    text = """# a comment
security:
    firewalls:
        dev:
            pattern: ^/(_(profiler|wdt)|css|images|js)/   # a comment
            security: false
        main:
            lazy: true
    access_control:
        - { path: ^/admin, roles: ROLE_ADMIN }
        - path: '^/a#b'
          roles: [ROLE_A, "ROLE_B"]
    count: 3
    nothing: ~
"""
    got = one(text)["security"]
    assert got["firewalls"]["dev"] == {"pattern": "^/(_(profiler|wdt)|css|images|js)/", "security": False}
    assert got["firewalls"]["main"] == {"lazy": True}
    assert got["access_control"] == [{"path": "^/admin", "roles": "ROLE_ADMIN"},
                                     {"path": "^/a#b", "roles": ["ROLE_A", "ROLE_B"]}]
    assert (got["count"], got["nothing"]) == (3, None)
    assert got.lines["access_control"] == 9
    assert got["access_control"].lines == [10, 11]


def test_quotes():
    got = one("""a: 'it''s'\nb: "x\\\\y\\"z"\n"c d": 'false'\n""")
    assert got == {"a": "it's", "b": 'x\\y"z', "c d": "false"}


def test_tags():
    got = one("""a: !php/const App\\X::Y
b: !tagged_iterator app.tag
c: !service { class: Foo }
d: !service
    class: Foo
""")
    assert got["a"] == Tag("php/const", "App\\X::Y")
    assert got["b"] == Tag("tagged_iterator", "app.tag")
    assert got["c"] == Tag("service", {"class": "Foo"})
    assert got["d"] == Tag("service", {"class": "Foo"})


def test_anchors_merges_and_when():
    got = one("""base: &b
    x: 1
    y: 2
other:
    <<: *b
    y: 3
list: &l [a]
again: *l
when@prod:
    security: {}
""")
    assert got["other"] == {"x": 1, "y": 3}
    assert got["again"] == ["a"]
    assert got["when@prod"] == {"security": {}}


def test_inline_over_lines_and_documents():
    found = load("a: [x,\n   y]\n---\nb: 1\n")
    assert found.documents == [{"a": ["x", "y"]}, {"b": 1}]


@pytest.mark.parametrize("text", [
    "a: |\n  text\nb: 1\n", "a: >\n  text\nb: 1\n", "a: *nothing\nb: 1\n", "a: first\n  second\nb: 1\n",
    "a: 'open\nb: 1\n", "a: x: y\nb: 1\n", "a: {b: }}\nb: 1\n", "a: [\"\\q\"]\nb: 1\n",
])
def test_an_unread_value_is_marked_and_listed(text):
    found = load(text)
    assert found.error is None
    assert found.documents[0]["a"] is UNREAD
    assert found.documents[0]["b"] == 1
    assert found.problems


@pytest.mark.parametrize("text", [
    "a:\n\tb: 1\n", "a:\n    b: 1\n  c: 2\n", "a: 1\na: 2\n", "a: 1\njust words\n", "? a\n: b\n", "- a\nb: 1\n",
    "a: " + "x" * 30_000, "a:\n" + "".join(" " * i + "b:\n" for i in range(1, 100)),
])
def test_a_file_that_cannot_be_followed_gives_nothing(text):
    found = load(text)
    assert found.documents == [] and found.error


def test_a_merge_of_something_unread_leaves_the_whole_map_unread():
    assert load("a:\n    <<: *x\n    y: 1\n").documents[0]["a"] is UNREAD


@pytest.mark.parametrize("text", [
    "a: " + "[" * 19_000, "a: {" + "b: " * 6_000 + "}", "a: '" + "x" * 19_000, "a: " + "!t " * 6_000 + "x",
    "\n".join(f"k{i}: v" for i in range(40_000)),
    "x: &a {" + ", ".join(f"k{i}: 1" for i in range(1000)) + "}\n" + "".join(f"m{i}:\n  <<: *a\n" for i in range(5000)),
], ids=["open brackets", "keys", "open quote", "tags", "many lines", "merges"])
def test_hostile_input_is_quick(text):
    start = time.monotonic()
    load(text)
    assert time.monotonic() - start < 10
