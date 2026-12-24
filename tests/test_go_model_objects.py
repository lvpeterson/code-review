"""Task 12 model changes: objects of limited functions (T12-c) and named front-end limits (T12-d)."""
import pytest

from languages.go import frontend_objects, helper, model
from tests.test_go_routes import _INCOMPLETE, _fake_helper, _helper_doc, _lim, _write


@pytest.fixture(autouse=True)
def _clean_cache():
    model.clear_cache()
    yield
    model.clear_cache()


# User at line 8; limited at 16-20 (response line 19); fine at 22-26 (response line 25)
SRC = ('package main\n\nimport (\n\t"github.com/gin-gonic/gin"\n\t"gorm.io/gorm"\n)\n\n'
       'type User struct {\n\tgorm.Model\n\tName string\n\tPassword string `json:"password"`\n}\n\n'
       'var db *gorm.DB\n\n'
       'func limited(c *gin.Context) {\n'
       '\tvar u User\n\tdb.First(&u, c.Param("id"))\n'
       '\tc.JSON(200, u)\n}\n\n'
       'func fine(c *gin.Context) {\n'
       '\tvar u User\n\tdb.First(&u, c.Param("id"))\n'
       '\tc.JSON(200, u)\n}\n')
LIM = "example.test/app.limited"


def _helper_struct(persisted=False):
    return {"id": "example.test/app.User", "name": "User", "file": "main.go", "line": 8,
            "persisted": persisted, "resolution": "type",
            "fields": [{"name": "Name", "json": None, "json_hidden": False, "binding_hidden": False,
                        "type_ref": None, "embedded": False}]}


def _setup(tmp_path, monkeypatch, structs=(), responses=(), reason="types unresolved"):
    _write(tmp_path, "main.go", SRC)
    doc = _helper_doc()
    doc["limited_functions"] = [_lim(LIM, "main.go", 16, 20, reason)]
    doc["structs"] = list(structs)
    doc["responses"] = list(responses)
    _fake_helper(monkeypatch, doc)
    return model.prepare(tmp_path, allow_degraded=False)


def test_limited_function_responses_come_from_the_front_end_with_helper_function_id(tmp_path, monkeypatch):
    m = _setup(tmp_path, monkeypatch)
    assert [(r.line, r.function, r.resolution) for r in m.facts.responses] == [(19, LIM, "name")]
    r = m.facts.responses[0]
    assert r.type in m.facts.structs and m.facts.structs[r.type].persisted
    assert m.degraded is None


def test_responses_outside_limited_declarations_are_not_added(tmp_path, monkeypatch):
    m = _setup(tmp_path, monkeypatch)
    assert all(r.line != 25 for r in m.facts.responses)


def test_helper_struct_is_kept_and_made_persisted_when_the_limited_function_persists_it(tmp_path, monkeypatch):
    m = _setup(tmp_path, monkeypatch, structs=[_helper_struct(False)])
    assert list(m.facts.structs) == ["example.test/app.User"]
    assert m.facts.structs["example.test/app.User"].persisted is True
    assert [r.type for r in m.facts.responses] == ["example.test/app.User"]
    # the helper's own fields are never replaced
    assert [f.name for f in m.facts.structs["example.test/app.User"].fields] == ["Name"]


def test_budget_limited_function_responses_the_helper_has_are_not_duplicated(tmp_path, monkeypatch):
    resp = {"api": "(*gin.Context).JSON", "file": "main.go", "line": 19, "function": LIM,
            "closure_line": None, "type": "example.test/app.User", "resolution": "type"}
    m = _setup(tmp_path, monkeypatch, structs=[_helper_struct(True)], responses=[resp],
               reason="taint budget reached")
    assert [(r.line, r.resolution) for r in m.facts.responses] == [(19, "type")]


def test_declaration_the_object_extraction_cannot_prepare_is_a_named_miss(tmp_path, monkeypatch):
    real = frontend_objects.DeclAnalyzer

    class Broken(real):
        def prepare(self):
            raise RuntimeError("no")
    monkeypatch.setattr(frontend_objects, "DeclAnalyzer", Broken)
    m = _setup(tmp_path, monkeypatch)
    assert m.degraded == _INCOMPLETE
    assert any(LIM in n and "not analysed" in n for n in m.notes)


# -- T12-d ---------------------------------------------------------------------------

def _fe_limit_all(monkeypatch):
    from languages.go import frontend_taint as ft
    monkeypatch.setattr(ft, "_MAX_NODES", 5)


def test_pure_front_end_scan_names_its_limited_functions_and_says_not_analysed(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", SRC)
    monkeypatch.setattr(helper, "find_go", lambda: None)
    _fe_limit_all(monkeypatch)
    m = model.prepare(tmp_path, allow_degraded=True)
    note = " | ".join(n for n in m.notes if "front end" in n)
    assert "main.go:16" in note and "not analysed" in note


def test_front_end_limited_with_flows_is_named_but_not_called_unanalysed(tmp_path, monkeypatch):
    from languages.go import frontend_taint as ft
    _write(tmp_path, "main.go", SRC)
    monkeypatch.setattr(helper, "find_go", lambda: None)

    def capped(self):
        raise ft._WorkCap()
    monkeypatch.setattr(ft.DeclAnalyzer, "solve", capped)
    m = model.prepare(tmp_path, allow_degraded=True)
    note = " | ".join(n for n in m.notes if "front end" in n)
    unanalysed = next((n for n in m.notes if "not analysed" in n), "")
    assert "main.go:16" in note and "main.go:16" not in unanalysed


def test_degraded_dir_front_end_limits_are_named_too(tmp_path, monkeypatch):
    _write(tmp_path, "main.go", SRC)
    _fake_helper(monkeypatch, _helper_doc(notes=["load-failed ."]), degraded_dirs=["."], reason="r.")
    _fe_limit_all(monkeypatch)
    m = model.prepare(tmp_path, allow_degraded=True)
    assert any("front end" in n and "main.go:16" in n and "not analysed" in n for n in m.notes)
