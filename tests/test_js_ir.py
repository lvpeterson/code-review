from checks.jsengine import ir


def _call(line, callee="f", args=None):
    return {"k": "call", "line": line, "callee": {"k": "name", "line": line, "id": callee, "sym": None, "type": None},
            "args": args or [], "sym": None, "type": None}


def _file():
    nested = {"id": "a.js#f1", "name": None, "line": 3, "end_line": 4, "async": True, "params": [],
              "decorators": [], "body": [{"k": "expr", "line": 4, "e": _call(4, "inner")}], "class": None}
    top = {"id": "a.js#f0", "name": None, "line": 1, "end_line": 5, "async": False, "params": [], "decorators": [],
           "class": None,
           "body": [{"k": "if", "line": 2, "cond": {"k": "bool", "line": 2, "v": True},
                     "then": [{"k": "expr", "line": 3, "e": _call(3, "outer", [{"k": "func", "line": 3, "ref": "a.js#f1"}])}],
                     "else": []}]}
    return {"path": "a.js", "lang": "js", "approx": False, "imports": [], "exports": [], "classes": [],
            "functions": [top, nested], "top": "a.js#f0"}


def test_load_round_trip():
    f = ir.load_file(_file())
    assert f.path == "a.js" and f.top == "a.js#f0"
    fn = f.function("a.js#f1")
    assert fn is not None and fn.is_async and fn.end_line == 4
    assert f.function("nope") is None
    kinds = [e["k"] for e in ir.iter_exprs(f.function(f.top).body)]
    assert "call" in kinds and "func" in kinds


def test_iter_calls_skips_nested_function_bodies():
    f = ir.load_file(_file())
    names = [c["callee"]["id"] for c in ir.iter_calls(f.function(f.top))]
    assert names == ["outer"]
    assert [c["callee"]["id"] for c in ir.iter_calls(f.function("a.js#f1"))] == ["inner"]


def test_iter_exprs_reaches_template_parts_and_object_values():
    stmt = {"k": "expr", "line": 1, "e": {"k": "tpl", "line": 1, "tag": None, "parts": [
        "x", {"k": "name", "line": 1, "id": "a", "sym": None, "type": None},
        {"k": "obj", "line": 1, "props": [{"key": "k", "computed": None, "spread": False,
                                           "value": {"k": "str", "line": 1, "v": "z"}}]}]}}
    kinds = [e["k"] for e in ir.iter_exprs([stmt])]
    assert kinds == ["tpl", "name", "obj", "str"]


def test_load_response_returns_failed_and_not_done():
    files, failed, not_done = ir.load_response({
        "schema": 1, "files": [_file()], "failed": [{"file": "b.js", "reason": "syntax"}],
        "not_done": ["c.js"], "approx": False})
    assert list(files) == ["a.js"]
    assert failed == [{"file": "b.js", "reason": "syntax"}] and not_done == ["c.js"]
