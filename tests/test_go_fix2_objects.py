"""Task 13 fix 2, Agent B: degraded response typing never makes an unknown value silent.

B1: a local type that is not a struct (interface, func, map of any) is an unknown response type, not "nothing".
B2: an import names a scanned package only through a scanned module path (go.mod), never by directory suffix.
B3: object-id flows from id-like names are firm again once the helper names the source."""
import pytest

from languages.go import flows
from languages.go.facts import Flow, FlowSink, FlowSource
from languages.go.frontend_objects import extract_objects
from tests.test_go_routes import _write

HEAD = ('package main\n\nimport (\n\t"encoding/json"\n\t"net/http"\n\n\t"gorm.io/gorm"\n\t"{imp}"\n)\n\n'
        'var db *gorm.DB\n\ntype Animal interface{{ Foo() }}\n\ntype List []Animal\n\ntype ID string\n\n'
        'type Hook func()\n\ntype Dict map[string]any\n\ntype Alias = Animal\n\n'
        'func init() {{ db.Create(&models.User{{}}) }}\n\n')

HANDLER = ('func {name}(w http.ResponseWriter, r *http.Request) {{\n\tu := &models.User{{}}\n\tdb.First(u)\n'
           '{body}\n\tjson.NewEncoder(w).Encode(out)\n}}\n\n')

MODELS = 'package models\n\ntype User struct {\n\tID int\n\tPasswordHash string\n}\n'


def _types(tmp_path, bodies, imp="example.test/app/models", gomod="module example.test/app\n\ngo 1.24\n",
           models_dir="models"):
    src = HEAD.format(imp=imp)
    for name, body in bodies.items():
        src += HANDLER.format(name=name, body=body)
    _write(tmp_path, "main.go", src)
    _write(tmp_path, models_dir + "/m.go", MODELS)
    if gomod is not None:
        _write(tmp_path, "go.mod", gomod)
    _structs, responses = extract_objects(tmp_path)
    out: dict = {}
    for r in responses:
        out.setdefault(r["function"].rsplit(".", 1)[-1], set()).add(r["type"])
    return out


UNKNOWN = {
    "append_iface": "\tout := append([]Animal{}, u)",
    "append_nil": "\tout := append([]Animal(nil), u)",
    "append_named": "\tvar l List\n\tout := append(l, u)",
    "slice_iface": "\tx := []Animal{u}\n\tout := x[:1]",
    "slice_lit": "\tout := []Animal{u}[:1]",
    "make_iface": "\tout := make([]Animal, 1)\n\tout[0] = u",
    "make_hook": "\tout := make([]Hook, 1)",
    "make_dict": "\tout := make([]Dict, 1)",
    "alias_iface": "\tout := []Alias{u}",
}


@pytest.mark.parametrize("name", sorted(UNKNOWN))
def test_b1_a_local_non_struct_element_type_is_an_unknown_response(tmp_path, name):
    got = _types(tmp_path, {name: UNKNOWN[name]})
    assert None in got[name], (name, got)


def test_b1_named_basic_types_stay_silent(tmp_path):
    got = _types(tmp_path, {"ids": "\tout := make([]ID, 1)", "ids2": "\tout := append([]ID{}, ID(\"a\"))"})
    assert got.get("ids", set()) == set() and got.get("ids2", set()) == set()


def test_b1_a_struct_element_type_is_still_named(tmp_path):
    got = _types(tmp_path, {"users": "\tout := append([]models.User{}, *u)"})
    assert {t for t in got["users"] if t is not None} and None not in got["users"]


# -- B2

def test_b2_an_import_under_the_scanned_module_path_is_the_scanned_package(tmp_path):
    got = _types(tmp_path, {"one": "\tvar out models.User\n\tdb.First(&out)"})
    assert got["one"] and None not in got["one"]


def test_b2_a_third_party_path_with_the_same_trailing_directory_is_not_the_scanned_package(tmp_path):
    got = _types(tmp_path, {"one": "\tvar out models.User\n\tdb.First(&out)"}, imp="github.com/other/lib/models")
    assert None in got["one"]


def test_b2_a_path_that_only_shares_the_module_prefix_text_is_not_in_the_module(tmp_path):
    got = _types(tmp_path, {"one": "\tvar out models.User\n\tdb.First(&out)"}, imp="example.test/application/models")
    assert None in got["one"]


@pytest.mark.parametrize("gomod", [None, "go 1.24\n"])
def test_b2_without_a_module_path_an_import_is_unknown(tmp_path, gomod):
    got = _types(tmp_path, {"one": "\tvar out models.User\n\tdb.First(&out)"}, gomod=gomod)
    assert None in got["one"]


def test_b2_a_nested_module_resolves_by_its_own_path(tmp_path):
    got = _types(tmp_path, {"one": "\tvar out models.User\n\tdb.First(&out)"}, imp="example.test/svc/models",
                 gomod="module example.test/app\n\ngo 1.24\n", models_dir="svc/models")
    assert None in got["one"]            # svc has no go.mod of its own: example.test/svc is not under example.test/app
    _write(tmp_path, "svc/go.mod", "module example.test/svc\n\ngo 1.24\n")
    _structs, responses = extract_objects(tmp_path)
    assert all(r["type"] is not None for r in responses if r["function"].endswith("one"))


# -- B3: hand-made facts

def _oflow(name, api):
    return Flow(cls="object_id",
                source=FlowSource(kind="request", name=name, api=api, file="a.go", line=1, function=None,
                                  closure_line=None),
                sink=FlowSink(arg=0, api="(*sql.DB).Query", file="a.go", line=5, function=None, closure_line=None),
                hops=[], resolution="type", via_unknown=False, detail=None, identity="none", type=None)


@pytest.mark.parametrize("api", ["(*net/url.Values).Get", "(*http.Request).FormValue", "(*http.Request).PostFormValue",
                                 "(*gin.Context).ShouldBindJSON", "(*gin.Context).Query"])
@pytest.mark.parametrize("name", ["id", "AccountID", "account_id", "req.AccountID"])
def test_b3_an_id_like_name_is_firm(api, name):
    assert flows.review_causes(_oflow(name, api)) == []


@pytest.mark.parametrize("api", ["(*net/url.Values).Get", "(*gin.Context).ShouldBindJSON"])
@pytest.mark.parametrize("name", [None, "q", "page"])
def test_b3_a_nameless_or_plain_name_is_review(api, name):
    assert flows.review_causes(_oflow(name, api)) == ["object_source"]
