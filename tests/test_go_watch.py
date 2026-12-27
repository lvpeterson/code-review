"""languages.go.watch: confidence, fact matching and object merging."""
from languages.go import watch
from languages.go.facts import CallFact, CompositeFact, Value
from languages.go.model import GoModel
from languages.go.facts import Facts
from pathlib import Path


def V(kind="other", text="x", const=None, names=()):
    return Value(kind=kind, text=text, const=const, items=[], names=list(names), type=None,
                 error_text=False, returns=None, span=None)


class F:
    def __init__(self, resolution):
        self.resolution = resolution


def test_typed_fact_with_constant_values_is_definite():
    assert watch.confidence(F("type"), V("const", "skip", True, ["skip"]), degraded=True) is None


def test_typed_fact_with_a_non_constant_value_is_review():
    assert watch.confidence(F("type"), V("const", "true", True), V(), degraded=False) == "REVIEW"


def test_name_resolved_literal_in_a_clean_run_is_definite():
    assert watch.confidence(F("name"), V("const", "true", True), V("const", '"k"', "k"), degraded=False) is None


def test_name_resolved_named_constant_is_review():
    assert watch.confidence(F("name"), V("const", "skip", True, ["skip"]), degraded=False) == "REVIEW"
    assert watch.confidence(F("name"), V("const", "tls.VersionTLS10", 769, ["tls", "VersionTLS10"]),
                            degraded=False) == "REVIEW"


def test_literal_in_a_degraded_run_is_review():
    assert watch.confidence(F("name"), V("const", "true", True), degraded=True) == "REVIEW"


def test_no_values_is_review():
    assert watch.confidence(F("type"), degraded=False) == "REVIEW"


def comp(origin, var, fields, line, pkg="crypto/tls", name="Config"):
    return CompositeFact(pkg=pkg, type_name=name, origin=origin, var=var, fields=fields, file="a.go", line=line,
                         function="main", closure_line=None, resolution="type")


def test_objects_by_var_merges_literal_then_later_assignment_wins():
    a, b, c = V("const", "false", False), V("const", "true", True), V("const", "1", 1)
    comps = [comp("assign", "cfg", {"Skip": b}, 9), comp("literal", "cfg", {"Skip": a, "Min": c}, 5),
             comp("assign", "cfg", {"Skip": a}, 7), comp("literal", None, {"Skip": b}, 3)]
    assert watch.objects_by_var(comps) == {("a.go", "main", None, "cfg"): {"Skip": b, "Min": c}}


def test_objects_by_var_keeps_two_closures_that_reuse_a_name_apart():
    """An unsafe literal in closure A and a safe assignment in closure B (same function, same variable name)."""
    unsafe, safe = V("const", "true", "true"), V("const", "false", "false")
    a = CompositeFact(**{**comp("literal", "cfg", {"Skip": unsafe}, 5).__dict__, "closure_line": 4})
    b = CompositeFact(**{**comp("assign", "cfg", {"Skip": safe}, 9).__dict__, "closure_line": 8})
    merged = watch.objects_by_var([b, a])
    assert merged == {("a.go", "main", 4, "cfg"): {"Skip": unsafe}, ("a.go", "main", 8, "cfg"): {"Skip": safe}}
    by_var = watch.facts_by_var([b, a])
    assert [(v.const, f.line) for v, f in by_var[("a.go", "main", 4, "cfg")]["Skip"]] == [("true", 5)]


def test_facts_by_var_lists_every_setting_in_force_order():
    a, b, c = V("const", "false", "false"), V("const", "true", "true"), V("const", "1", "1")
    comps = [comp("assign", "cfg", {"Skip": b}, 9), comp("literal", "cfg", {"Skip": a, "Min": c}, 5)]
    fields = watch.facts_by_var(comps)[("a.go", "main", None, "cfg")]
    assert [(v.const, f.line) for v, f in fields["Skip"]] == [("false", 5), ("true", 9)]


def test_calls_and_composites_for_follow_the_watch_rows():
    call = CallFact(pkg="golang.org/x/crypto/bcrypt", recv=None, name="GenerateFromPassword", args=[],
                    assigned_to=[], error_ignored=False, in_go=False, deferred=False, file="a.go", line=1,
                    function=None, closure_line=None, resolution="type")
    other = CallFact(**{**call.__dict__, "name": "Nope"})
    f = Facts(producer="t", go_version=None, calls=[call, other],
              composites=[comp("literal", "c", {}, 1), comp("literal", "c", {}, 2, "x/y", "Z")])
    m = GoModel(root=Path("."), facts=f, degraded=None)
    assert watch.calls_for(m, "GO-CRY-008") == [call]
    assert watch.calls_for(m, "GO-CRY-004") == []
    assert [c.line for c in watch.composites_for(m, "GO-CRY-005")] == [1]


def test_finding_takes_file_and_line_from_the_fact():
    fnd = watch.finding("GO-X-001", "low", "t", "d", comp("literal", "c", {}, 4), "REVIEW")
    assert (fnd.file, fnd.line, fnd.route, fnd.confidence, fnd.check_id) == ("a.go", 4, None, "REVIEW", "GO-X-001")
