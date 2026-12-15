import json
from dataclasses import replace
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
    assert SCHEMA_VERSION == 3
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
    with pytest.raises(FactsError, match="expected 3"):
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


FLOW_CLASSES = ["sql", "command", "nosql", "ldap", "template", "xss_html", "xss_context",
                "xss_text_template", "xss_write", "path", "redirect", "ssrf", "log", "deser",
                "object_id", "model_write"]


def test_flows_fixture_round_trips():
    f = load_facts(_doc("flows.json"))
    assert [fl.cls for fl in f.flows] == FLOW_CLASSES
    first = f.flows[0]
    assert [(h.file, h.line, h.note) for h in first.hops] == [
        ("main.go", 20, "assigned to q"), ("util.go", 3, "passed to helper")]
    assert first.source.kind == "request" and first.source.name == "id"
    assert first.source.closure_line is None and first.sink.arg == 0
    by_class = {fl.cls: fl for fl in f.flows}
    assert by_class["command"].detail == "shell"
    assert by_class["xss_write"].detail == "content_type_unknown"
    assert by_class["object_id"].identity == "query"
    assert by_class["sql"].identity is None
    assert by_class["model_write"].type == "map"
    assert by_class["sql"].type is None
    st = f.structs["min.Order"]
    assert st.persisted is True and st.fields[1].binding_hidden is True
    assert st.fields[1].type_ref == "min.User" and st.fields[2].embedded is True
    assert st.fields[0].json == "id" and st.fields[1].json is None
    assert f.responses[0].type == "min.Order" and f.responses[0].api.endswith(".JSON")
    assert f.limited_functions[0].reason == "taint budget reached"


def test_flows_fixture_validates_and_uses_every_class():
    doc = _doc("flows.json")
    assert [fl["class"] for fl in doc["flows"]] == FLOW_CLASSES
    jsonschema.validate(doc, json.loads(SCHEMA_PATH.read_text()))


def test_missing_flow_key_names_its_location():
    doc = _doc("flows.json")
    del doc["flows"][0]["source"]["closure_line"]
    with pytest.raises(FactsError, match=r"flows\[0\]\.source.*closure_line"):
        load_facts(doc)
    doc = _doc("flows.json")
    del doc["flows"][0]["hops"][1]["note"]
    with pytest.raises(FactsError, match=r"flows\[0\]\.hops\[1\].*note"):
        load_facts(doc)
    doc = _doc("flows.json")
    del doc["structs"][0]["fields"][1]["binding_hidden"]
    with pytest.raises(FactsError, match=r"structs\[0\]\.fields\[1\].*binding_hidden"):
        load_facts(doc)
    doc = _doc("flows.json")
    del doc["limited_functions"][0]["reason"]
    with pytest.raises(FactsError, match=r"limited_functions\[0\].*reason"):
        load_facts(doc)
    doc = _doc("flows.json")
    del doc["flows"]
    with pytest.raises(FactsError, match="flows"):
        load_facts(doc)


def test_schema_rejects_bad_flow_shapes():
    schema = json.loads(SCHEMA_PATH.read_text())
    doc = _doc("flows.json")
    doc["flows"][0]["class"] = "nope"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(doc, schema)
    doc = _doc("flows.json")
    doc["flows"][0]["hops"] = [{"file": "a.go", "line": 1, "note": "x"}] * 21
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(doc, schema)
    doc = _doc("flows.json")
    doc["flows"][0]["source"]["extra"] = 1
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(doc, schema)
    doc = _doc("flows.json")
    doc["limited_functions"][0]["reason"] = "other"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(doc, schema)


def _object_flow_index(doc):
    return next(i for i, fl in enumerate(doc["flows"]) if fl["class"] == "object_id")


def test_flow_entries_are_optional_and_validated():
    doc = _doc("flows.json")
    assert all(fl.entries is None for fl in load_facts(doc).flows)
    i = _object_flow_index(doc)
    doc["flows"][i]["entries"] = [{"function": "app.H", "called": False}, {"function": "app.G", "called": True}]
    jsonschema.validate(doc, json.loads(SCHEMA_PATH.read_text()))
    got = load_facts(doc).flows[i].entries
    assert [(e.function, e.called) for e in got] == [("app.H", False), ("app.G", True)]
    doc["flows"][i]["entries"] = None
    jsonschema.validate(doc, json.loads(SCHEMA_PATH.read_text()))
    assert load_facts(doc).flows[i].entries is None


@pytest.mark.parametrize("bad", [{"function": "a"}, {"function": 1, "called": True},
                                 {"function": "a", "called": "no"}, "a", {"function": "a", "called": True, "x": 1}])
def test_bad_flow_entries_are_rejected(bad):
    doc = _doc("flows.json")
    i = _object_flow_index(doc)
    doc["flows"][i]["entries"] = [bad]
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(doc, json.loads(SCHEMA_PATH.read_text()))
    if not (isinstance(bad, dict) and set(bad) > {"function", "called"}):
        with pytest.raises(FactsError, match=r"flows\[%d\]\.entries" % i):
            load_facts(doc)


def test_schema_v1_is_rejected():
    doc = _doc("minimal.json", schema_version=1)
    with pytest.raises(FactsError, match="schema_version"):
        load_facts(doc)


def test_merge_concatenates_flows_and_rejects_duplicate_struct():
    a = load_facts(_doc("flows.json"))
    b = load_facts(_doc("minimal.json", producer="go-ir"))
    b2 = load_facts(_doc("flows.json", producer="go-ir"))
    b2.structs = {"other.T": replace(a.structs["min.Order"], id="other.T")}
    b2.functions, b2.routers = {}, {}
    m = merge_facts(a, b2)
    assert len(m.flows) == 2 * len(a.flows)
    assert set(m.structs) == {"min.Order", "other.T"}
    assert len(m.responses) == 2 and len(m.limited_functions) == 2
    b.functions, b.routers = {}, {}
    assert merge_facts(a, b).flows == a.flows
    dup = load_facts(_doc("minimal.json", producer="go-ir"))
    dup.functions, dup.routers = {}, {}
    dup.structs = dict(a.structs)
    with pytest.raises(FactsError, match="duplicate struct id 'min.Order'"):
        merge_facts(a, dup)


def test_duplicate_struct_id_in_a_document_is_rejected():
    doc = _doc("flows.json")
    doc["structs"].append(json.loads(json.dumps(doc["structs"][0])))
    with pytest.raises(FactsError, match="duplicate struct id"):
        load_facts(doc)


def test_response_type_may_be_null():
    doc = _doc("flows.json")
    doc["responses"][0]["type"] = None
    jsonschema.validate(doc, json.loads(SCHEMA_PATH.read_text()))
    assert load_facts(doc).responses[0].type is None
    doc["responses"][0]["type"] = 5
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(doc, json.loads(SCHEMA_PATH.read_text()))


def test_watch_basic_loads_every_field():
    f = load_facts(_doc("watch_basic.json"))
    c = f.calls[0]
    assert (c.pkg, c.recv, c.name, c.assigned_to, c.resolution) == (
        "github.com/golang-jwt/jwt/v5", None, "Parse", ["tok", "err"], "type")
    assert (c.error_ignored, c.in_go, c.deferred, c.line, c.function, c.closure_line) == (
        False, False, False, 9, "min.main", None)
    fn = c.args[1]
    assert fn.kind == "func" and fn.span == [10, 12] and fn.returns is None and fn.names == ["key"]
    assert c.args[0].type == "string" and c.args[0].error_text is False
    s = f.composites[0]
    assert (s.pkg, s.type_name, s.origin, s.var) == ("net/http", "Server", "literal", "srv")
    assert s.fields["Addr"].const == ":8080"
    nested = s.fields["TLSConfig"]
    assert nested.kind == "composite" and nested.items[0].kind == "composite"
    assert nested.items[0].type == "crypto/tls.Config"
    k = f.compares[0]
    assert (k.op, k.left.names, k.right.names, k.resolution) == ("==", ["token"], ["expected"], "name")
    a = f.assigns[0]
    assert (a.target, a.scope, a.value.const, a.file, a.line) == ("apiKey", "package", "abc", "main.go", 3)


def test_watch_basic_validates_against_the_schema():
    jsonschema.validate(_doc("watch_basic.json"), json.loads(SCHEMA_PATH.read_text()))


def test_value_without_const_is_rejected_by_schema_and_loader():
    doc = _doc("watch_basic.json")
    del doc["compares"][0]["left"]["const"]
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(doc, json.loads(SCHEMA_PATH.read_text()))
    with pytest.raises(FactsError, match="const"):
        load_facts(doc)


@pytest.mark.parametrize("key", ["calls", "composites", "compares", "assigns"])
def test_missing_watch_array_raises(key):
    doc = _doc("watch_basic.json")
    del doc[key]
    with pytest.raises(FactsError, match=key):
        load_facts(doc)


def test_merge_concatenates_watch_facts():
    a = load_facts(_doc("watch_basic.json"))
    b = load_facts(_doc("watch_basic.json"))
    b.functions, b.routers, b.structs = {}, {}, {}
    m = merge_facts(a, b)
    assert len(m.calls) == len(m.composites) == len(m.compares) == len(m.assigns) == 2
