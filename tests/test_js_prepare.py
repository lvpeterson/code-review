"""Model preparation, preflight wiring and --allow-degraded for JavaScript."""
import sys

import pytest

import main
from checks.jsengine import helper, project


@pytest.fixture(autouse=True)
def _fresh_cache():
    project.reset_cache()
    yield
    project.reset_cache()


@pytest.fixture
def express_app(tmp_path):
    (tmp_path / "package.json").write_text('{"name": "app", "dependencies": {"express": "^4.18.0"}}')
    (tmp_path / "server.js").write_text(
        "const app = require('express')();\napp.get('/a', (req,res)=>res.json({}))\n")
    return tmp_path


def test_cli_exits_2_without_node(monkeypatch, express_app, capsys):
    monkeypatch.setattr(helper, "find_node", lambda: None)
    monkeypatch.setattr(sys, "argv", ["main.py", str(express_app)])
    assert main.main() == 2
    assert capsys.readouterr().err.startswith(
        "error: JavaScript/TypeScript code detected but the TypeScript helper is not available.")


def test_cli_allow_degraded_marks_results(monkeypatch, express_app, capsys):
    monkeypatch.setattr(helper, "find_node", lambda: None)
    monkeypatch.setattr(sys, "argv", ["main.py", str(express_app), "--allow-degraded"])
    assert main.main() == 0
    err = capsys.readouterr().err
    assert any(line.startswith("DEGRADED:") for line in err.splitlines())
    # Per-result ScanResult.degraded stamping is done by the analyzers (Task 12).
    assert project.get_model(express_app).degraded == helper.DEGRADED_REASON


def test_failed_file_falls_back_and_is_noted(ts_helper, tmp_path):
    (tmp_path / "bad.js").write_text("const x = ;\nfunction (\n")
    (tmp_path / "good.js").write_text(
        "const app = require('express')();\napp.get('/a', (req,res)=>res.json({}))\n")
    model = project.prepare(tmp_path, False)
    assert set(model.ir) == {"bad.js", "good.js"}
    assert model.ir["bad.js"].approx is True
    assert model.ir["good.js"].approx is False
    assert any(n.startswith("bad.js: TypeScript helper could not process this file") for n in model.notes)
    assert not any(n.startswith("good.js:") for n in model.notes)
    assert model.degraded is None
    assert project.is_review(model, "bad.js") and not project.is_review(model, "good.js")


def test_degraded_model_lowers_everything_with_tree_sitter(monkeypatch, express_app):
    monkeypatch.setattr(helper, "find_node", lambda: None)
    model = project.prepare(express_app, True)
    assert model.degraded == helper.DEGRADED_REASON
    assert model.ir["server.js"].approx is True
    assert project.is_review(model, "server.js")


def test_get_model_is_cached_per_root(monkeypatch, express_app):
    monkeypatch.setattr(helper, "find_node", lambda: None)
    m1 = project.get_model(express_app)
    assert m1.degraded == helper.DEGRADED_REASON
    assert project.get_model(express_app) is m1
    assert project.get_model(express_app / ".") is m1
    project.reset_cache()
    assert project.get_model(express_app) is not m1


def test_file_omitted_by_helper_is_lowered_and_noted(monkeypatch, tmp_path):
    (tmp_path / "a.js").write_text("const x = 1;\n")
    (tmp_path / "b.js").write_text("const y = 2;\n")
    node = tmp_path / "fake-node"
    monkeypatch.setattr(helper, "preflight", lambda target, allow: node)

    def fake_run_ir(_node, request):
        assert sorted(request["files"]) == ["a.js", "b.js"]
        return {"schema": 1, "files": [{"path": "a.js"}], "failed": [], "not_done": [], "approx": False}

    from checks.jsengine import ir as irmod
    monkeypatch.setattr(helper, "run_ir", fake_run_ir)
    monkeypatch.setattr(irmod, "load_response", lambda d: ({"a.js": irmod.FileIR(path="a.js")}, [], []))
    model = project.prepare(tmp_path, False)
    assert model.ir["b.js"].approx is True
    assert any(n.startswith("b.js: TypeScript helper could not process this file (no result from helper)")
               for n in model.notes)


def test_malformed_helper_response_is_a_preflight_error_when_strict(monkeypatch, express_app):
    monkeypatch.setattr(helper, "preflight", lambda target, allow: express_app / "fake-node")
    monkeypatch.setattr(helper, "run_ir", lambda _node, request: "garbage")
    with pytest.raises(helper.JsPreflightError, match="unusable"):
        project.prepare(express_app, False)


def test_malformed_helper_response_degrades_when_allowed(monkeypatch, express_app):
    monkeypatch.setattr(helper, "preflight", lambda target, allow: express_app / "fake-node")
    monkeypatch.setattr(helper, "run_ir", lambda _node, request: "garbage")
    model = project.prepare(express_app, True)
    assert model.degraded


@pytest.fixture
def next_app(tmp_path):
    (tmp_path / "package.json").write_text('{"name": "web", "dependencies": {"next": "15.5.18"}}')
    (tmp_path / "app/api/a").mkdir(parents=True)
    (tmp_path / "app/api/a/route.ts").write_text("export async function GET() { return Response.json({}); }\n")
    return tmp_path


def test_nextjs_only_target_exits_2_without_node(monkeypatch, next_app, capsys):
    monkeypatch.setattr(helper, "find_node", lambda: None)
    monkeypatch.setattr(sys, "argv", ["main.py", str(next_app)])
    assert main.main() == 2
    assert capsys.readouterr().err.startswith(
        "error: JavaScript/TypeScript code detected but the TypeScript helper is not available.")


def test_nextjs_only_target_allow_degraded_is_all_review(monkeypatch, next_app, capsys):
    from enumerator import enumerate_target
    monkeypatch.setattr(helper, "find_node", lambda: None)
    (result,) = enumerate_target(next_app, allow_degraded=True)
    assert (result.framework, result.degraded) == ("nextjs", helper.DEGRADED_REASON)
    assert [r.path for r in result.routes] == ["/api/a"]
    assert result.findings and all(f.confidence == "REVIEW" for f in result.findings)


@pytest.fixture
def out_of_memory(ts_helper, monkeypatch):
    real = helper._run

    def run(cmd, **kw):
        if cmd[-1] == "ir":
            return 134, "", "<--- Last few GCs --->\nFATAL ERROR: Allocation failed - JavaScript heap out of memory\n"
        return real(cmd, **kw)

    monkeypatch.setattr(helper, "_run", run)


def test_helper_out_of_memory_leaves_no_report(out_of_memory, monkeypatch, express_app, tmp_path_factory, capsys):
    out = tmp_path_factory.mktemp("out")
    monkeypatch.setattr(sys, "argv", ["main.py", str(express_app), "--json", str(out / "r.json"), "--html", str(out / "r.html")])
    assert main.main() == 2
    shown = capsys.readouterr()
    assert shown.err.startswith("error: the TypeScript helper ran out of memory, so nothing was scanned.")
    assert "--max-old-space-size" in shown.err and "--allow-degraded" in shown.err
    assert not list(out.iterdir()) and "/a" not in shown.out


def test_helper_out_of_memory_with_allow_degraded_says_so(out_of_memory, monkeypatch, express_app, tmp_path_factory, capsys):
    page = tmp_path_factory.mktemp("out") / "r.html"
    monkeypatch.setattr(sys, "argv", ["main.py", str(express_app), "--allow-degraded", "--html", str(page)])
    main.main()
    assert "DEGRADED: TypeScript helper failed (error: the TypeScript helper ran out of memory" in capsys.readouterr().out
    assert "Degraded scan: TypeScript helper failed" in page.read_text(encoding="utf-8")
    model = project.get_model(express_app)
    assert model.degraded and project.is_review(model, "server.js")
