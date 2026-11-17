import json
from pathlib import Path

import jsonschema
import pytest

from languages.go.facts import (
    SCHEMA_PATH,
    SCHEMA_VERSION,
    FactsError,
    load_facts,
    merge_facts,
)

FIXTURES = Path(__file__).parent / "fixtures" / "go" / "facts"


def _doc(name, **over):
    d = json.loads((FIXTURES / name).read_text())
    d.update(over)
    return d


def test_every_fixture_validates_against_the_schema():
    schema = json.loads(SCHEMA_PATH.read_text())
    paths = sorted(FIXTURES.glob("*.json"))
    assert len(paths) >= 3
    for p in paths:
        jsonschema.validate(json.loads(p.read_text()), schema)


def test_load_facts_round_trips_gin_groups():
    f = load_facts(_doc("gin_groups.json"))
    assert f.routers["r2"].parent == "r1" and f.routers["r2"].prefix == "/api"
    assert f.routes[0].middleware[0].resolution in ("type", "name")
    assert SCHEMA_VERSION == 1
    assert "h1" in f.functions


def test_unknown_is_explicit_not_absent():
    doc = _doc("unknowns.json")
    ref = doc["middleware_uses"][0]["middleware"]
    assert ref["behaviour"] == "unknown" and ref["reason"]
    f = load_facts(json.loads(json.dumps(doc)))
    assert f.routes[0].router is None
    assert f.middleware_uses[0].conditional is True
    assert f.middleware_uses[0].seq is None
    assert f.unresolved_modules == ["github.com/gin-gonic/gin"]
    del doc["routes"][0]["handler_auth"]
    with pytest.raises(FactsError, match="handler_auth"):
        load_facts(doc)


def test_wrong_schema_version_is_rejected():
    with pytest.raises(FactsError, match="schema_version"):
        load_facts({"schema_version": 2})


def test_missing_top_level_key_is_named():
    doc = _doc("minimal.json")
    del doc["notes"]
    with pytest.raises(FactsError, match="notes"):
        load_facts(doc)


def test_merge_marks_mixed_producer_and_rejects_duplicate_ids():
    a = load_facts(_doc("minimal.json"))
    b = load_facts(_doc("minimal.json", producer="go-ir"))
    with pytest.raises(FactsError, match="duplicate"):
        merge_facts(a, b)


def test_merge_unions_and_mixes_producers():
    a = load_facts(_doc("minimal.json"))
    b = load_facts(_doc("gin_groups.json", producer="go-ir"))
    m = merge_facts(a, b)
    assert m.producer == "mixed"
    assert set(b.routers) <= set(m.routers)
    assert len(m.routes) == len(a.routes) + len(b.routes)
